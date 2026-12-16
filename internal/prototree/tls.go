/*
Copyright © 2026 Atom Pi <coder.atompi@gmail.com>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/

package prototree

import (
	"fmt"
	"strings"
	"time"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

func init() {
	decoders[layers.LayerTypeTLS] = decodeTLS
}

// tlsReader reads the records of a TLS layer and collects the entries of its Info column.
type tlsReader struct {
	b    *builder
	info []string
}

func decodeTLS(b *builder) {
	r := &tlsReader{b: b}
	for at := 0; at < len(b.buf) && b.ok(); {
		if !b.has(at, 5) {
			break
		}
		typ, version, size := b.u8(at), b.u16(at+1), int(b.u16(at+3))
		if _, known := tlsContentTypes[typ]; !known {
			// Bytes that do not start with a content type are not a record this decoder can read; they are often
			// the rest of a record the segment before this one started. Wireshark shows them as a whole, without
			// a record header, and so does this.
			unknown := b.add(b.node, &model.Node{Name: "Unknown Record"}, at, len(b.buf)-at)
			raw := b.buf[at:]
			b.field(unknown, at, len(raw), "TLS segment data", "tls.segment.data", blob(raw), blob(raw))
			r.info = append(r.info, "Unknown Record")
			break
		}
		rec := b.add(b.node, &model.Node{Name: "Record Layer", Field: "tls.record"}, at, min(at+5+size, len(b.buf))-at)
		b.field(rec, at, 1, "Content Type", "tls.record.content_type", dec(typ), named(tlsContentTypes, typ, dec(typ)))
		b.field(rec, at+1, 2, "Version", "tls.record.version", hexOf(version, 4), named(tlsVersions, version, hexOf(version, 4)))
		b.field(rec, at+3, 2, "Length", "tls.record.length", dec(size), dec(size))
		r.record(rec, at+5, at+5+size, typ, version)
		at += 5 + size
	}
	b.node.Show = strings.Join(r.info, ", ")
}

// record fills the node of the record whose body is [at, end) and labels it.
func (r *tlsReader) record(rec *model.Node, at, end int, typ uint8, version uint16) {
	b := r.b
	name := tlsContentTypes[typ]
	detail := name
	switch {
	case end > len(b.buf):
		// The end of the segment cuts the record. Wireshark shows the bytes and waits for the rest; without
		// reassembly there is nothing to say about the record in the Info column.
		r.segmentData(rec, at, end)
	case typ == 20:
		detail = "Change Cipher Spec Protocol: Change Cipher Spec"
		if end > at {
			raw := b.buf[at : at+1]
			b.field(rec, at, 1, "Change Cipher Spec Message", "tls.change_cipher_spec", colonHex(raw), colonHex(raw))
		}
		r.info = append(r.info, "Change Cipher Spec")
	case typ == 21:
		detail = r.alert(rec, at, end-at)
	case typ == 22:
		detail = r.handshake(rec, at, end, version)
	case typ == 23:
		detail = "Application Data Protocol: Application Data"
		raw := b.buf[at:end]
		b.field(rec, at, end-at, "Encrypted Application Data", "tls.app_data", blob(raw), blob(raw))
		r.info = append(r.info, "Application Data")
	default:
		// Heartbeat and Connection ID are not read.
		r.segmentData(rec, at, end)
		r.info = append(r.info, name)
	}
	short, ok := tlsVersionShortNames[version]
	if !ok {
		short = "TLS"
	}
	rec.Show = short + " Record Layer: " + detail
}

// segmentData adds the bytes that are not read to the record.
func (r *tlsReader) segmentData(rec *model.Node, at, end int) {
	end = min(end, len(r.b.buf))
	if end > at {
		raw := r.b.buf[at:end]
		r.b.field(rec, at, end-at, "TLS segment data", "tls.segment.data", blob(raw), blob(raw))
	}
}

func (r *tlsReader) alert(rec *model.Node, at, size int) string {
	b := r.b
	al := b.add(rec, &model.Node{Name: "Alert Message", Field: "tls.alert_message"}, at, size)
	if size != 2 {
		al.Show = "Alert Message: Encrypted Alert"
		r.info = append(r.info, "Encrypted Alert")
		return "Encrypted Alert"
	}
	level, desc := b.u8(at), b.u8(at+1)
	b.field(al, at, 1, "Level", "tls.alert_message.level", dec(level), named(tlsAlertLevels, level, dec(level)))
	b.field(al, at+1, 1, "Description", "tls.alert_message.desc", dec(desc), named(tlsAlertDescriptions, desc, dec(desc)))
	text := fmt.Sprintf("Alert (Level: %s, Description: %s)", alertName(tlsAlertLevels, level), alertName(tlsAlertDescriptions, desc))
	r.info = append(r.info, text)
	return text
}

// handshake reads the handshake messages of the record body [at, end) and returns what the record is labelled with.
func (r *tlsReader) handshake(rec *model.Node, at, end int, version uint16) string {
	b := r.b
	label, count := "", 0
	for at < end {
		typ := b.u8(at)
		name, known := tlsHandshakeTypes[typ]
		size := 0
		if end-at >= 4 {
			size = r.u24(at + 1)
		}
		fits := end-at >= 4 && at+4+size <= end
		switch {
		case count == 0 && (!known || size >= 0x10000 || (end-at >= 16 && r.zero5(at))):
			// Wireshark takes a handshake record whose first message it cannot make sense of for an encrypted one:
			// one of a type it does not know, of 64 KiB and more, or one that starts with two empty hello requests.
			b.add(rec, &model.Node{Name: "Handshake Protocol", Field: "tls.handshake", Show: "Handshake Protocol: Encrypted Handshake Message"}, at, end-at)
			r.info = append(r.info, "Encrypted Handshake Message")
			return "Handshake Protocol: Encrypted Handshake Message"
		case !fits:
			// The message goes on in another record; without reassembly all there is to show is that it starts here.
			if !known {
				name = "Encrypted Handshake Message"
			}
			b.add(rec, &model.Node{Name: "Handshake Protocol", Field: "tls.handshake", Show: "Handshake Protocol: " + name + " (fragment)"}, at, end-at)
			if count == 0 {
				label = name + " (fragment)"
				r.info = append(r.info, "["+name+" Fragment]")
			} else {
				label = "Multiple Handshake Messages"
			}
			return "Handshake Protocol: " + label
		case !known:
			// Wireshark leaves out a message of an unknown type that follows another one.
			at += 4 + size
			continue
		}
		node := b.add(rec, &model.Node{Name: "Handshake Protocol", Field: "tls.handshake", Show: "Handshake Protocol: " + name}, at, 4+size)
		b.field(node, at, 1, "Handshake Type", "tls.handshake.type", dec(typ), named(tlsHandshakeTypes, typ, dec(typ)))
		b.field(node, at+1, 3, "Length", "tls.handshake.length", dec(size), dec(size))
		r.info = append(r.info, name)
		switch typ {
		case 1:
			r.clientHello(node, at+4, at+4+size, version)
		case 2:
			r.serverHello(node, at+4, at+4+size, version)
		case 11:
			r.certificate(node, at+4, at+4+size)
		}
		count++
		label = name
		if count > 1 {
			label = "Multiple Handshake Messages"
		}
		at += 4 + size
		if !b.ok() {
			break
		}
	}
	if label == "" {
		return "Handshake Protocol"
	}
	return "Handshake Protocol: " + label
}

func (r *tlsReader) clientHello(n *model.Node, at, end int, version uint16) {
	b := r.b
	at = r.hello(n, at, end, version)
	if at < 0 || !r.fits(at, 2, end, "the cipher suites length") {
		return
	}
	size := int(b.u16(at))
	b.field(n, at, 2, "Cipher Suites Length", "tls.handshake.cipher_suites_length", dec(size), dec(size))
	at += 2
	if !r.fits(at, size, end, "the cipher suites") {
		return
	}
	r.cipherSuites(n, at, at+size)
	at += size
	if !r.fits(at, 1, end, "the compression methods length") {
		return
	}
	size = int(b.u8(at))
	b.field(n, at, 1, "Compression Methods Length", "tls.handshake.comp_methods_length", dec(size), dec(size))
	at++
	if !r.fits(at, size, end, "the compression methods") {
		return
	}
	r.compressionMethods(n, at, at+size)
	at += size
	if at < end {
		r.extensions(n, at, end, false)
	}
}

func (r *tlsReader) serverHello(n *model.Node, at, end int, version uint16) {
	b := r.b
	at = r.hello(n, at, end, version)
	if at < 0 || !r.fits(at, 3, end, "the cipher suite and the compression method") {
		return
	}
	v, c := b.u16(at), b.u8(at+2)
	b.field(n, at, 2, "Cipher Suite", "tls.handshake.ciphersuite", hexOf(v, 4), named(tlsCipherSuites, v, hexOf(v, 4)))
	b.field(n, at+2, 1, "Compression Method", "tls.handshake.comp_method", dec(c), compressionMethod(c))
	at += 3
	if at < end {
		r.extensions(n, at, end, true)
	}
}

// certificate reads a Certificate message. TLS 1.3 puts a certificate request context in front of the list and
// extensions behind every certificate. The version of the session is not known here, so the layout that fits the
// bytes is the one that is read.
func (r *tlsReader) certificate(n *model.Node, at, end int) {
	mark := len(n.Children)
	if r.certificate13(n, at, end) {
		return
	}
	// What the layout that did not fit added to the tree is not part of the message.
	n.Children = n.Children[:mark]
	if r.certificate12(n, at, end) {
		return
	}
	n.Children = n.Children[:mark]
	r.b.fail(at, "the message is not a certificate list")
}

// alertName is the name Wireshark puts into the Info column for an alert level or description.
func alertName(names map[uint8]string, v uint8) string {
	if name, ok := names[v]; ok {
		return name
	}
	return "Unknown"
}

// zero5 reports whether the five bytes at at are zero.
func (r *tlsReader) zero5(at int) bool {
	for _, v := range r.b.buf[at : at+5] {
		if v != 0 {
			return false
		}
	}
	return true
}

// u24 reads the three-byte big-endian integer at at.
func (r *tlsReader) u24(at int) int {
	return int(r.b.buf[at])<<16 | int(r.b.buf[at+1])<<8 | int(r.b.buf[at+2])
}

// fits reports whether the message holds n bytes from at; when it does not, that is what makes the layer malformed.
func (r *tlsReader) fits(at, n, end int, what string) bool {
	if n < 0 || at+n > end {
		r.b.fail(at, "the message is too short for %s", what)
		return false
	}
	return true
}

// nameOr returns the name a table holds for v, or the fallback format with v when it holds none.
func nameOr[V unsigned](names map[V]string, v V, fallback string) string {
	if name, ok := names[v]; ok {
		return name
	}
	return fmt.Sprintf(fallback, v)
}

var tlsServerNameTypes = map[uint8]string{0: "host_name"}

// hello reads what a Client Hello and a Server Hello have in common up to the session ID and returns where the
// session ID ends, or -1 when the message ends before that.
func (r *tlsReader) hello(n *model.Node, at, end int, version uint16) int {
	b := r.b
	if !r.fits(at, 35, end, "the version, the random and the session ID length") {
		return -1
	}
	v := b.u16(at)
	b.field(n, at, 2, "Version", "tls.handshake.version", hexOf(v, 4), named(tlsVersions, v, hexOf(v, 4)))
	r.random(n, at+2, version)
	at += 34
	size := int(b.u8(at))
	b.field(n, at, 1, "Session ID Length", "tls.handshake.session_id_length", dec(size), dec(size))
	at++
	if !r.fits(at, size, end, "the session ID") {
		return -1
	}
	if size > 0 {
		raw := b.buf[at : at+size]
		b.field(n, at, size, "Session ID", "tls.handshake.session_id", blob(raw), blob(raw))
	}
	return at + size
}

func (r *tlsReader) random(n *model.Node, at int, version uint16) {
	b := r.b
	raw := b.buf[at : at+32]
	f := b.field(n, at, 32, "Random", "tls.handshake.random", blob(raw), blob(raw))
	if version == 0x0304 {
		// TLS 1.3 has no time in the random.
		return
	}
	secs := b.u32(at)
	b.field(f, at, 4, "GMT Unix Time", "tls.handshake.random_time", dec(secs), time.Unix(int64(secs), 0).UTC().Format("Jan 2, 2006 15:04:05 MST"))
	b.field(f, at+4, 28, "Random Bytes", "tls.handshake.random_bytes", blob(raw[4:]), blob(raw[4:]))
}

func (r *tlsReader) cipherSuites(n *model.Node, at, end int) {
	b := r.b
	count := (end - at) / 2
	g := r.group(n, at, end-at, "Cipher Suites", "tls.handshake.ciphersuites", fmt.Sprintf("Cipher Suites (%d suite%s)", count, plural(count)))
	for ; at+2 <= end; at += 2 {
		v := b.u16(at)
		b.field(g, at, 2, "Cipher Suite", "tls.handshake.ciphersuite", hexOf(v, 4), named(tlsCipherSuites, v, hexOf(v, 4)))
	}
}

func (r *tlsReader) compressionMethods(n *model.Node, at, end int) {
	b := r.b
	count := end - at
	g := r.group(n, at, count, "Compression Methods", "tls.handshake.comp_methods", fmt.Sprintf("Compression Methods (%d method%s)", count, plural(count)))
	for ; at < end; at++ {
		v := b.u8(at)
		b.field(g, at, 1, "Compression Method", "tls.handshake.comp_method", dec(v), compressionMethod(v))
	}
}

// compressionMethod is how Wireshark shows a compression method: by number below the reserved range, by range above.
func compressionMethod(v uint8) string {
	switch {
	case v < 64:
		return dec(v)
	case v < 193:
		return fmt.Sprintf("Reserved - to be assigned by IANA (%d)", v)
	default:
		return fmt.Sprintf("Private use range (%d)", v)
	}
}

// extensions reads the extension list that starts at at and ends at end.
func (r *tlsReader) extensions(n *model.Node, at, end int, server bool) {
	b := r.b
	if !r.fits(at, 2, end, "the extensions length") {
		return
	}
	total := int(b.u16(at))
	b.field(n, at, 2, "Extensions Length", "tls.handshake.extensions_length", dec(total), dec(total))
	at += 2
	if !r.fits(at, total, end, "the extensions") {
		return
	}
	end = at + total
	for end-at >= 4 {
		typ, size := b.u16(at), int(b.u16(at+2))
		ext := b.add(n, &model.Node{Name: "Extension", Field: "tls.handshake.extension",
			Show: fmt.Sprintf("Extension: %s (len=%d)", nameOr(tlsExtensionTypes, typ, "Unknown (%d)"), size)}, at, min(4+size, end-at))
		b.field(ext, at, 2, "Type", "tls.handshake.extension.type", dec(typ), named(tlsExtensionTypes, typ, dec(typ)))
		b.field(ext, at+2, 2, "Length", "tls.handshake.extension.len", dec(size), dec(size))
		at += 4
		if !r.fits(at, size, end, "the extension data") {
			return
		}
		// Wireshark appends what some extensions tell to the title of the extension.
		var more string
		switch typ {
		case 0:
			more = r.serverName(ext, at, at+size)
		case 16:
			r.alpn(ext, at, at+size)
		case 10:
			r.supportedGroups(ext, at, at+size)
		case 43:
			more = r.supportedVersions(ext, at, at+size, server)
		case 40, 51:
			more = r.keyShare(ext, at, at+size, server)
		default:
			raw := b.buf[at : at+size]
			b.field(ext, at, size, "Data", "tls.handshake.extension.data", blob(raw), blob(raw))
		}
		ext.Show += more
		at += size
		if !b.ok() {
			return
		}
	}
}

// serverName reads the server names of a server_name extension; the first host name goes into the Info column.
func (r *tlsReader) serverName(ext *model.Node, at, end int) string {
	b := r.b
	sub := b.add(ext, &model.Node{Name: "Server Name Indication extension"}, at, end-at)
	if !r.fits(at, 2, end, "the server name list length") {
		return ""
	}
	total := int(b.u16(at))
	b.field(sub, at, 2, "Server Name list length", "tls.handshake.extensions_server_name_list_len", dec(total), dec(total))
	at += 2
	if !r.fits(at, total, end, "the server name list") {
		return ""
	}
	end = at + total
	more := ""
	for at < end {
		if !r.fits(at, 3, end, "a server name") {
			return more
		}
		typ, size := b.u8(at), int(b.u16(at+1))
		b.field(sub, at, 1, "Server Name Type", "tls.handshake.extensions_server_name_type", dec(typ), named(tlsServerNameTypes, typ, dec(typ)))
		b.field(sub, at+1, 2, "Server Name length", "tls.handshake.extensions_server_name_len", dec(size), dec(size))
		at += 3
		if !r.fits(at, size, end, "a server name") {
			return more
		}
		name := printable(string(b.buf[at : at+size]))
		b.field(sub, at, size, "Server Name", "tls.handshake.extensions_server_name", name, name)
		if typ == 0 {
			more = " name=" + name
			r.info[len(r.info)-1] += " (SNI=" + name + ")"
		}
		at += size
	}
	return more
}

func (r *tlsReader) alpn(ext *model.Node, at, end int) {
	b := r.b
	if !r.fits(at, 2, end, "the ALPN length") {
		return
	}
	total := int(b.u16(at))
	b.field(ext, at, 2, "ALPN Extension Length", "tls.handshake.extensions_alpn_len", dec(total), dec(total))
	at += 2
	if !r.fits(at, total, end, "the ALPN protocols") {
		return
	}
	end = at + total
	g := r.group(ext, at, total, "ALPN Protocol", "tls.handshake.extensions_alpn_list", "")
	for at < end {
		if !r.fits(at, 1, end, "an ALPN protocol") {
			return
		}
		size := int(b.u8(at))
		b.field(g, at, 1, "ALPN string length", "tls.handshake.extensions_alpn_str_len", dec(size), dec(size))
		at++
		if !r.fits(at, size, end, "an ALPN protocol") {
			return
		}
		name := printable(string(b.buf[at : at+size]))
		b.field(g, at, size, "ALPN Next Protocol", "tls.handshake.extensions_alpn_str", name, name)
		at += size
	}
}

func (r *tlsReader) supportedGroups(ext *model.Node, at, end int) {
	b := r.b
	if !r.fits(at, 2, end, "the supported groups length") {
		return
	}
	total := int(b.u16(at))
	b.field(ext, at, 2, "Supported Groups List Length", "tls.handshake.extensions_supported_groups_length", dec(total), dec(total))
	at += 2
	if !r.fits(at, total, end, "the supported groups") {
		return
	}
	end = at + total
	count := (end - at) / 2
	g := r.group(ext, at, total, "Supported Groups", "tls.handshake.extensions_supported_groups", fmt.Sprintf("Supported Groups (%d group%s)", count, plural(count)))
	for ; at+2 <= end; at += 2 {
		v := b.u16(at)
		b.field(g, at, 2, "Supported Group", "tls.handshake.extensions_supported_group", dec(v), named(tlsGroups, v, dec(v)))
	}
}

// supportedVersions reads a supported_versions extension: a list in a Client Hello, one version in a Server Hello.
func (r *tlsReader) supportedVersions(ext *model.Node, at, end int, server bool) string {
	b := r.b
	var names []string
	add := func(at int) {
		v := b.u16(at)
		b.field(ext, at, 2, "Supported Version", "tls.handshake.extensions.supported_version", hexOf(v, 4), named(tlsVersions, v, hexOf(v, 4)))
		if !isGREASE(v) {
			names = append(names, nameOr(tlsVersions, v, "Unknown (0x%04x)"))
		}
	}
	if server {
		if !r.fits(at, 2, end, "the supported version") {
			return ""
		}
		add(at)
	} else {
		if !r.fits(at, 1, end, "the supported versions length") {
			return ""
		}
		total := int(b.u8(at))
		b.field(ext, at, 1, "Supported Versions length", "tls.handshake.extensions.supported_versions_len", dec(total), dec(total))
		at++
		if !r.fits(at, total, end, "the supported versions") {
			return ""
		}
		for end = at + total; at+2 <= end; at += 2 {
			add(at)
		}
	}
	if len(names) == 0 {
		return ""
	}
	return " " + strings.Join(names, ", ")
}

// keyShare reads a key_share extension: a list of entries in a Client Hello, one entry in a Server Hello.
func (r *tlsReader) keyShare(ext *model.Node, at, end int, server bool) string {
	b := r.b
	sub := b.add(ext, &model.Node{Name: "Key Share extension"}, at, end-at)
	var names []string
	if server {
		if next, name := r.keyShareEntry(sub, at, end); next > 0 {
			names = append(names, name)
		}
	} else {
		if !r.fits(at, 2, end, "the client key share length") {
			return ""
		}
		total := int(b.u16(at))
		b.field(sub, at, 2, "Client Key Share Length", "tls.handshake.extensions_key_share_client_length", dec(total), dec(total))
		at += 2
		if !r.fits(at, total, end, "the client key shares") {
			return ""
		}
		for end = at + total; end-at >= 4; {
			next, name := r.keyShareEntry(sub, at, end)
			if next < 0 {
				break
			}
			names = append(names, name)
			at = next
		}
	}
	if len(names) == 0 {
		return ""
	}
	return " " + strings.Join(names, ", ")
}

// keyShareEntry reads the entry [at, end) and returns where it ends and the name of its group.
func (r *tlsReader) keyShareEntry(sub *model.Node, at, end int) (int, string) {
	b := r.b
	if !r.fits(at, 4, end, "a key share entry") {
		return -1, ""
	}
	group, size := b.u16(at), int(b.u16(at+2))
	if !r.fits(at+4, size, end, "a key exchange") {
		return -1, ""
	}
	name := nameOr(tlsGroups, group, "Unknown (%d)")
	e := b.add(sub, &model.Node{Name: "Key Share Entry", Show: fmt.Sprintf("Key Share Entry: Group: %s, Key Exchange length: %d", name, size)}, at, 4+size)
	b.field(e, at, 2, "Group", "tls.handshake.extensions_key_share_group", dec(group), named(tlsGroups, group, dec(group)))
	b.field(e, at+2, 2, "Key Exchange Length", "tls.handshake.extensions_key_share_key_exchange_length", dec(size), dec(size))
	raw := b.buf[at+4 : at+4+size]
	b.field(e, at+4, size, "Key Exchange", "tls.handshake.extensions_key_share_key_exchange", blob(raw), blob(raw))
	return at + 4 + size, name
}

func (r *tlsReader) certificate13(n *model.Node, at, end int) bool {
	b := r.b
	if end-at < 4 {
		return false
	}
	size := int(b.u8(at))
	if at+4+size > end {
		return false
	}
	b.field(n, at, 1, "Certificate Request Context Length", "tls.handshake.certificate_request_context_length", dec(size), dec(size))
	at++
	if size > 0 {
		raw := b.buf[at : at+size]
		b.field(n, at, size, "Certificate Request Context", "tls.handshake.certificate_request_context", blob(raw), blob(raw))
	}
	return r.certificates(n, at+size, end, true)
}

func (r *tlsReader) certificate12(n *model.Node, at, end int) bool {
	if end-at < 3 {
		return false
	}
	return r.certificates(n, at, end, false)
}

// certificates reads the list that starts at at: its length and one entry per certificate. It reports false when
// the bytes are not such a list.
func (r *tlsReader) certificates(n *model.Node, at, end int, extensions bool) bool {
	b := r.b
	total := r.u24(at)
	if at+3+total != end {
		return false
	}
	b.field(n, at, 3, "Certificates Length", "tls.handshake.certificates_length", dec(total), dec(total))
	at += 3
	var list *model.Node
	if total > 0 {
		list = r.group(n, at, total, "Certificates", "tls.handshake.certificates", fmt.Sprintf("Certificates (%d bytes)", total))
	}
	for at < end {
		if end-at < 3 {
			return false
		}
		size := r.u24(at)
		b.field(list, at, 3, "Certificate Length", "tls.handshake.certificate_length", dec(size), dec(size))
		at += 3
		if at+size > end {
			return false
		}
		raw := b.buf[at : at+size]
		b.field(list, at, size, "Certificate", "tls.handshake.certificate", blob(raw), blob(raw))
		at += size
		if extensions {
			if end-at < 2 || at+2+int(b.u16(at)) > end {
				return false
			}
			size = int(b.u16(at))
			r.extensions(list, at, at+2+size, false)
			if !b.ok() {
				return true
			}
			at += 2 + size
		}
	}
	return true
}

func (r *tlsReader) group(parent *model.Node, at, size int, name, id, show string) *model.Node {
	return r.b.add(parent, &model.Node{Name: name, Field: id, Show: show}, at, size)
}

// isGREASE reports whether v is one of the values RFC 8701 reserves for keeping implementations honest.
func isGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && v>>8 == v&0xff
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
