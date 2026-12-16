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

func (r *tlsReader) clientHello(n *model.Node, at, end int, version uint16) {}

func (r *tlsReader) serverHello(n *model.Node, at, end int, version uint16) {}

func (r *tlsReader) certificate(n *model.Node, at, end int) {}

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
