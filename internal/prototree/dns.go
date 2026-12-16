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
	"net"
	"strings"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

func init() {
	decoders[layers.LayerTypeDNS] = decodeDNS
	decoders[LayerTypeMDNS] = decodeDNS
}

// dnsTypes and dnsTypeText are Wireshark's tables of record types: the name and the text shown after it.
var dnsTypes = map[uint16]string{
	1: "A", 2: "NS", 3: "MD", 4: "MF", 5: "CNAME", 6: "SOA", 7: "MB", 8: "MG", 9: "MR", 10: "NULL", 11: "WKS",
	12: "PTR", 13: "HINFO", 14: "MINFO", 15: "MX", 16: "TXT", 17: "RP", 18: "AFSDB", 19: "X25", 20: "ISDN",
	21: "RT", 22: "NSAP", 24: "SIG", 25: "KEY", 26: "PX", 27: "GPOS", 28: "AAAA", 29: "LOC", 33: "SRV",
	35: "NAPTR", 36: "KX", 37: "CERT", 39: "DNAME", 41: "OPT", 43: "DS", 44: "SSHFP", 45: "IPSECKEY", 46: "RRSIG",
	47: "NSEC", 48: "DNSKEY", 49: "DHCID", 50: "NSEC3", 51: "NSEC3PARAM", 52: "TLSA", 53: "SMIMEA", 55: "HIP",
	59: "CDS", 60: "CDNSKEY", 61: "OPENPGPKEY", 62: "CSYNC", 63: "ZONEMD", 64: "SVCB", 65: "HTTPS", 99: "SPF",
	104: "NID", 105: "L32", 106: "L64", 107: "LP", 108: "EUI48", 109: "EUI64", 249: "TKEY", 250: "TSIG",
	251: "IXFR", 252: "AXFR", 253: "MAILB", 254: "MAILA", 255: "ANY", 256: "URI", 257: "CAA", 258: "AVC",
	32768: "TA", 32769: "DLV",
}

var dnsTypeText = map[uint16]string{
	1: "(Host Address)", 2: "(authoritative Name Server)", 3: "(Mail Destination)", 4: "(Mail Forwarder)",
	5: "(Canonical NAME for an alias)", 6: "(Start Of a zone of Authority)", 7: "(MailBox domain name)",
	8: "(Mail Group member)", 9: "(Mail Rename domain)", 10: "(RR)", 11: "(Well Known Service)",
	12: "(domain name PoinTeR)", 13: "(host information)", 14: "(Mailbox or mail list information)",
	15: "(Mail eXchange)", 16: "(Text strings)", 17: "(Responsible Person)", 18: "(AFS Data Base location)",
	19: "(XX.25 PSDN address)", 20: "(ISDN address)", 21: "(Route Through)", 22: "(NSAP address)",
	24: "(security signature)", 25: "(security key)", 26: "(X.400 mail mapping information)", 27: "(Geographical Position)",
	28: "(IP6 Address)", 29: "(Location Information)", 33: "(Server Selection)", 35: "(Naming Authority Pointer)",
	36: "(Key Exchanger)", 43: "(Delegation Signer)", 44: "(SSH Key Fingerprint)", 46: "(Resource Record Signature)",
	47: "(Next Secure)", 48: "(DNS Public Key)", 53: "(S/MIME cert association)", 55: "(Host Identity Protocol)",
	59: "(Child DS)", 60: "(DNSKEY(s) the Child wants reflected in DS)", 61: "(OpenPGP Key)",
	62: "(Child-to-Parent Synchronization)", 64: "(General Purpose Service Endpoints)",
	65: "(HTTPS Specific Service Endpoints)", 104: "(NodeID)", 105: "(Locator32)", 106: "(Locator64)",
	107: "(Locator FQDN)", 249: "(Transaction Key)", 250: "(Transaction Signature)", 251: "(incremental transfer)",
	252: "(transfer of an entire zone)", 253: "(mailbox-related RRs)", 254: "(mail agent RRs)",
	255: "(A request for all records the server/cache has available)", 257: "(Certification Authority Restriction)",
	258: "(Application Visibility and Control)", 32768: "(DNSSEC Trust Authorities)", 32769: "(DNSSEC Lookaside Validation)",
}

var dnsClasses = map[uint16]string{1: "IN", 2: "CS", 3: "CH", 4: "HS", 254: "NONE", 255: "ANY"}

var dnsOpcodes = map[uint16]string{
	0: "Standard query", 1: "Inverse query", 2: "Server status request", 4: "Zone change notification",
	5: "Dynamic update", 6: "DNS Stateful operations (DSO)",
}

var dnsRcodes = map[uint16]string{
	0: "No error", 1: "Format error", 2: "Server failure", 3: "No such name", 4: "Not implemented", 5: "Refused",
	6: "Name exists", 7: "RRset exists", 8: "RRset does not exist", 9: "Not authoritative", 10: "Name out of zone",
	11: "DSO-Type not implemented", 16: "Bad OPT Version or TSIG Signature Failure", 17: "Key not recognized",
	18: "Signature out of time window", 19: "Bad TKEY Mode", 20: "Duplicate key name", 21: "Algorithm not supported",
	22: "Bad Truncation", 23: "Bad/missing Server Cookie",
}

func decodeDNS(b *builder) {
	if !b.has(0, 12) {
		return
	}
	n := b.node
	r := &dnsReader{b: b, mdns: n.Abbr == "mdns"}
	if b.lead > 0 {
		// Over TCP the two bytes in front of the message are its length.
		b.field(n, -b.lead, b.lead, "Message Length", "dns.length", dec(len(b.buf)), dec(len(b.buf)))
	}
	id, flags := b.u16(0), b.u16(2)
	response, opcode, rcode := flags&0x8000 != 0, flags>>11&0xf, flags&0xf
	b.field(n, 0, 2, "Transaction ID", "dns.id", hexOf(id, 4), hexOf(id, 4))
	opcodeText, known := dnsOpcodes[opcode]
	if !known {
		opcodeText = "Unknown operation"
	}
	flagText := hexOf(flags, 4) + " " + opcodeText
	if response {
		flagText += " response, " + dnsRcodeName(rcode, "Unknown error")
	}
	f := b.field(n, 2, 2, "Flags", "dns.flags", hexOf(flags, 4), flagText)
	r.flag(f, "Response", "dns.flags.response", response, "Message is a response", "Message is a query")
	b.field(f, 2, 2, "Opcode", "dns.flags.opcode", dec(opcode), named(dnsOpcodes, opcode, dec(opcode)))
	if response {
		r.flag(f, "Authoritative", "dns.flags.authoritative", flags&0x0400 != 0, "Server is an authority for domain", "Server is not an authority for domain")
	}
	r.flag(f, "Truncated", "dns.flags.truncated", flags&0x0200 != 0, "Message is truncated", "Message is not truncated")
	r.flag(f, "Recursion desired", "dns.flags.recdesired", flags&0x0100 != 0, "Do query recursively", "Don't do query recursively")
	if response {
		r.flag(f, "Recursion available", "dns.flags.recavail", flags&0x0080 != 0, "Server can do recursive queries", "Server can't do recursive queries")
	}
	r.flag(f, "Z", "dns.flags.z", flags&0x0040 != 0, "reserved - incorrect!", "reserved (0)")
	if response {
		r.flag(f, "Answer authenticated", "dns.flags.authenticated", flags&0x0020 != 0,
			"Answer/authority portion was authenticated by the server", "Answer/authority portion was not authenticated by the server")
	} else if flags&0x0020 != 0 {
		b.field(f, 2, 2, "AD bit", "dns.flags.ad", bit(true), setOrNot(true))
	}
	r.flag(f, "Non-authenticated data", "dns.flags.checkdisable", flags&0x0010 != 0, "Acceptable", "Unacceptable")
	if response {
		b.field(f, 2, 2, "Reply code", "dns.flags.rcode", dec(rcode), named(dnsRcodes, rcode, dec(rcode)))
	}
	questions, answers, authority, additional := int(b.u16(4)), int(b.u16(6)), int(b.u16(8)), int(b.u16(10))
	// A dynamic update names its sections after what they hold: the zone, the prerequisites, the updates.
	titles := []string{"Questions", "Answer RRs", "Authority RRs", "Additional RRs"}
	ids := []string{"dns.count.queries", "dns.count.answers", "dns.count.auth_rr", "dns.count.add_rr"}
	sections := []string{"Queries", "Answers", "Authoritative nameservers", "Additional records"}
	if opcode == 5 {
		titles = []string{"Zones", "Prerequisites", "Updates", "Additional RRs"}
		ids = []string{"dns.count.zones", "dns.count.prerequisites", "dns.count.updates", "dns.count.add_rr"}
		sections = []string{"Zone", "Prerequisites", "Updates", "Additional records"}
	}
	for i, count := range []int{questions, answers, authority, additional} {
		b.field(n, 4+i*2, 2, titles[i], ids[i], dec(count), dec(count))
	}

	infoText := opcodeText
	if !known {
		infoText = fmt.Sprintf("Unknown operation (%d)", opcode)
	}
	if response {
		infoText += " response"
	}
	fmt.Fprintf(&r.info, "%s 0x%04x", infoText, id)
	if response && rcode != 0 {
		r.info.WriteString(" " + dnsRcodeName(rcode, fmt.Sprintf("Unknown error (%d)", rcode)))
	}
	at := 12
	at = r.section(n, at, questions, sections[0], r.question)
	at = r.section(n, at, answers, sections[1], r.record)
	at = r.section(n, at, authority, sections[2], r.record)
	at = r.section(n, at, additional, sections[3], r.record)
	if at < len(b.buf) {
		rest := b.buf[at:]
		ext := b.group(n, at, len(rest), fmt.Sprintf("Extraneous Data (%d bytes)", len(rest)), "")
		b.field(ext, at, len(rest), "Extraneous Data Bytes", "dns.extraneous.data", blob(rest), blob(rest))
	}
	n.Show = r.info.String()
}

// dnsReader reads one message; it collects the Info text as it goes.
type dnsReader struct {
	b         *builder
	mdns      bool
	info      strings.Builder
	questions int
	names     map[int]dnsNameResult
}

func dnsRcodeName(rcode uint16, unknown string) string {
	if name, ok := dnsRcodes[rcode]; ok {
		return name
	}
	return unknown
}

func (r *dnsReader) flag(f *model.Node, name, id string, set bool, yes, no string) {
	text := no
	if set {
		text = yes
	}
	r.b.field(f, 2, 2, name, id, bit(set), text)
}

// section adds the records of one section under a node of its own and returns where the section ends.
func (r *dnsReader) section(n *model.Node, at, count int, title string, add func(*model.Node, int) int) int {
	if count == 0 {
		return at
	}
	start := at
	sec := r.b.group(n, at, 0, title, "")
	for i := 0; i < count; i++ {
		next := add(sec, at)
		if next < 0 {
			// The record could not be read; what is left of the message is unread.
			at = len(r.b.buf)
			break
		}
		at = next
	}
	sec.Length = at - start
	return at
}

// question adds the question at at and returns where the next one starts, or -1 when it could not be read.
func (r *dnsReader) question(sec *model.Node, at int) int {
	b := r.b
	name, used := r.name(at)
	if used < 0 || !b.has(at+used, 4) {
		return -1
	}
	typ, class := b.u16(at+used), b.u16(at+used+2)
	qu := r.mdns && class&0x8000 != 0
	if r.mdns {
		class &^= 0x8000
	}
	title := fmt.Sprintf("%s: type %s, class %s", name, dnsTypeName(typ), dnsClassName(class))
	if r.mdns {
		title += fmt.Sprintf(", %q question", map[bool]string{false: "QM", true: "QU"}[qu])
	}
	q := b.group(sec, at, used+4, title, "")
	b.field(q, at, used, "Name", "dns.qry.name", name, name)
	b.field(q, at+used, 2, "Type", "dns.qry.type", dec(typ), dnsTypeShow(typ))
	b.field(q, at+used+2, 2, "Class", "dns.qry.class", hexOf(class, 4), dnsClassShow(class))
	if r.mdns {
		b.field(q, at+used+2, 2, "\"QU\" question", "dns.qry.qu", bit(qu), map[bool]string{false: "False", true: "True"}[qu])
	}
	if r.questions == 0 {
		r.info.WriteString(" ")
	} else {
		r.info.WriteString(", ")
	}
	r.questions++
	r.info.WriteString(dnsTypeName(typ) + " " + name)
	if r.mdns {
		fmt.Fprintf(&r.info, ", %q question", map[bool]string{false: "QM", true: "QU"}[qu])
	}
	return at + used + 4
}

// record adds the resource record at at and returns where the next one starts, or -1 when it could not be read.
func (r *dnsReader) record(sec *model.Node, at int) int {
	b := r.b
	name, used := r.name(at)
	if used < 0 || !b.has(at+used, 10) {
		return -1
	}
	typ, class := b.u16(at+used), b.u16(at+used+2)
	flush := r.mdns && class&0x8000 != 0
	if r.mdns {
		class &^= 0x8000
	}
	ttl := b.u32(at + used + 4)
	rdlen := int(b.u16(at + used + 8))
	data := at + used + 10
	title := fmt.Sprintf("%s: type %s, class %s", name, dnsTypeName(typ), dnsClassName(class))
	if typ == 41 {
		title = fmt.Sprintf("%s: type %s", name, dnsTypeName(typ))
	}
	if flush {
		title += ", cache flush"
	}
	rr := b.group(sec, at, used+10+rdlen, title, "")
	b.field(rr, at, used, "Name", "dns.resp.name", name, name)
	b.field(rr, at+used, 2, "Type", "dns.resp.type", dec(typ), dnsTypeShow(typ))
	if typ == 41 {
		// An OPT record holds the UDP payload size in the class and the extended RCODE, version and Z flags in the TTL.
		b.field(rr, at+used+2, 2, "UDP payload size", "dns.rr.udp_payload_size", hexOf(class, 4), hexOf(class, 4))
		ext := (ttl >> 24) & 0xff
		b.field(rr, at+used+4, 1, "Higher bits in extended RCODE", "dns.resp.ext_rcode", hexOf(ext, 2), hexOf(ext, 2))
		version := (ttl >> 16) & 0xff
		b.field(rr, at+used+5, 1, "EDNS0 version", "dns.resp.edns0_version", dec(version), dec(version))
		z := b.field(rr, at+used+6, 2, "Z", "dns.resp.z", hexOf(ttl&0xffff, 4), hexOf(ttl&0xffff, 4))
		b.field(z, at+used+6, 2, "DO bit", "dns.resp.z.do", bit(ttl&0x8000 != 0), setOrNot(ttl&0x8000 != 0))
	} else {
		b.field(rr, at+used+2, 2, "Class", "dns.resp.class", hexOf(class, 4), dnsClassShow(class))
		if r.mdns {
			b.field(rr, at+used+2, 2, "Cache flush", "dns.resp.cache_flush", bit(flush), map[bool]string{false: "False", true: "True"}[flush])
		}
		b.field(rr, at+used+4, 4, "Time to live", "dns.resp.ttl", dec(ttl), dec(ttl)+" ("+humanSeconds(int64(ttl))+")")
	}
	b.field(rr, at+used+8, 2, "Data length", "dns.resp.len", dec(rdlen), dec(rdlen))
	r.info.WriteString(" " + dnsTypeName(typ))
	if flush {
		r.info.WriteString(", cache flush")
	}
	if r.rdata(rr, data, rdlen, typ) < 0 {
		return -1
	}
	return data + rdlen
}

// rdata adds the data of a record, which is rdlen bytes at at, and returns 0, or -1 when it could not be read.
func (r *dnsReader) rdata(rr *model.Node, at, rdlen int, typ uint16) int {
	b := r.b
	end := at + rdlen
	if end > len(b.buf) {
		b.fail(at, "the record data is %d bytes long, the message holds %d", rdlen, len(b.buf)-at)
		return -1
	}
	name := func(from int, title, id string) bool {
		text, used := r.name(from)
		if used < 0 {
			return false
		}
		if from+used > end {
			b.fail(from, "the name runs past the record data")
			return false
		}
		b.field(rr, from, used, title, id, text, text)
		r.info.WriteString(" " + text)
		return true
	}
	switch typ {
	case 1:
		if rdlen == 4 {
			addr := net.IP(b.buf[at:end]).String()
			b.field(rr, at, 4, "Address", "dns.a", addr, addr)
			r.info.WriteString(" " + addr)
			return 0
		}
	case 28:
		if rdlen == 16 {
			addr := net.IP(b.buf[at:end]).String()
			b.field(rr, at, 16, "AAAA Address", "dns.aaaa", addr, addr)
			r.info.WriteString(" " + addr)
			return 0
		}
	case 2:
		if !name(at, "Name Server", "dns.ns") {
			return -1
		}
		return 0
	case 5:
		if !name(at, "CNAME", "dns.cname") {
			return -1
		}
		return 0
	case 12:
		if !name(at, "Domain Name", "dns.ptr.domain_name") {
			return -1
		}
		return 0
	case 15:
		if rdlen >= 3 {
			pref := b.u16(at)
			b.field(rr, at, 2, "Preference", "dns.mx.preference", dec(pref), dec(pref))
			r.info.WriteString(" " + dec(pref))
			if !name(at+2, "Mail Exchange", "dns.mx.mail_exchange") {
				return -1
			}
			return 0
		}
	case 16:
		for p := at; p < end; {
			length := int(b.buf[p])
			if p+1+length > end {
				b.fail(p, "a text string of %d bytes runs past the record data", length)
				return -1
			}
			text := printable(string(b.buf[p+1 : p+1+length]))
			b.field(rr, p, 1, "TXT Length", "dns.txt.length", dec(length), dec(length))
			b.field(rr, p+1, length, "TXT", "dns.txt", text, text)
			p += 1 + length
		}
		return 0
	case 6:
		used := 0
		for _, f := range []struct{ title, id string }{{"Primary name server", "dns.soa.mname"}, {"Responsible authority's mailbox", "dns.soa.rname"}} {
			text, n := r.name(at + used)
			if n < 0 || at+used+n > end-20 {
				if n >= 0 {
					b.fail(at+used, "the record is too short for its names and five numbers")
				}
				return -1
			}
			b.field(rr, at+used, n, f.title, f.id, text, text)
			used += n
		}
		for _, f := range []struct{ title, id string }{
			{"Serial Number", "dns.soa.serial_number"}, {"Refresh Interval", "dns.soa.refresh_interval"},
			{"Retry Interval", "dns.soa.retry_interval"}, {"Expire limit", "dns.soa.expire_limit"}, {"Minimum TTL", "dns.soa.minimum_ttl"},
		} {
			v := b.u32(at + used)
			b.field(rr, at+used, 4, f.title, f.id, dec(v), dec(v))
			used += 4
		}
		return 0
	case 33:
		if rdlen >= 7 {
			for i, f := range []struct{ title, id string }{{"Priority", "dns.srv.priority"}, {"Weight", "dns.srv.weight"}, {"Port", "dns.srv.port"}} {
				v := b.u16(at + i*2)
				b.field(rr, at+i*2, 2, f.title, f.id, dec(v), dec(v))
			}
			if !name(at+6, "Target", "dns.srv.target") {
				return -1
			}
			return 0
		}
	}
	if rdlen > 0 {
		// Wireshark shows nothing for a record that holds no data.
		raw := b.buf[at:end]
		b.field(rr, at, rdlen, "Data", "dns.data", blob(raw), blob(raw))
	}
	return 0
}

type dnsNameResult struct {
	raw     string
	total   int
	used    int
	ok      bool
	failAt  int
	failMsg string
}

type dnsNameFrame struct {
	off     int
	segment dnsNameSegment
}

type dnsNameSegment struct {
	raw     string
	total   int
	used    int
	kind    int
	target  int
	failAt  int
	failMsg string
}

const (
	dnsSegmentEnd = iota
	dnsSegmentPointer
	dnsSegmentError
)

// name reads the name at at. It returns the name as text and how many bytes it takes up in place, which is negative
// when the name could not be read. Labels after a compression pointer do not add to the bytes in place.
func (r *dnsReader) name(at int) (string, int) {
	res := r.resolveName(at)
	if !res.ok {
		r.b.fail(res.failAt, "%s", res.failMsg)
		return "", -1
	}
	if res.raw == "" {
		return "<Root>", res.used
	}
	return printable(res.raw), res.used
}

// resolveName resolves each offset at most once, so shared pointer chains cost one walk for the whole message.
func (r *dnsReader) resolveName(at int) dnsNameResult {
	if res, ok := r.names[at]; ok {
		return res
	}
	if r.names == nil {
		r.names = map[int]dnsNameResult{}
	}
	var frames []dnsNameFrame
	var seen map[int]bool
	pos := at
	var res dnsNameResult
	for {
		if cached, ok := r.names[pos]; ok {
			res = cached
			break
		}
		seg := r.nameSegment(pos)
		switch seg.kind {
		case dnsSegmentEnd:
			res = dnsNameResult{raw: seg.raw, total: seg.total, used: seg.used, ok: true}
			r.names[pos] = res
		case dnsSegmentError:
			res = dnsNameResult{failAt: seg.failAt, failMsg: seg.failMsg}
			r.names[pos] = res
		case dnsSegmentPointer:
			target := seg.target
			if target >= len(r.b.buf) || seen[target] {
				res = dnsNameResult{
					failAt:  pos + seg.used - 2,
					failMsg: fmt.Sprintf("the name points at byte %d, which holds no name it can use", target),
				}
				r.names[pos] = res
			} else {
				if seen == nil {
					seen = map[int]bool{}
				}
				seen[target] = true
				frames = append(frames, dnsNameFrame{off: pos, segment: seg})
				pos = target
				continue
			}
		}
		break
	}
	for i := len(frames) - 1; i >= 0; i-- {
		f := frames[i]
		seg := f.segment
		var own dnsNameResult
		switch {
		case !res.ok:
			own = dnsNameResult{failAt: res.failAt, failMsg: res.failMsg}
		case seg.total+res.total > 255:
			own = dnsNameResult{failAt: f.off, failMsg: "the name is longer than the 255 bytes it may have"}
		default:
			raw := seg.raw
			if raw == "" {
				raw = res.raw
			} else if res.raw != "" {
				raw += "." + res.raw
			}
			own = dnsNameResult{raw: raw, total: seg.total + res.total, used: seg.used, ok: true}
		}
		r.names[f.off] = own
		res = own
	}
	return res
}

// nameSegment reads the labels at at up to the first zero octet, pointer, or error.
func (r *dnsReader) nameSegment(at int) dnsNameSegment {
	b := r.b
	var labels []string
	pos, total := at, 0
	for {
		if pos >= len(b.buf) {
			return dnsNameSegment{kind: dnsSegmentError, failAt: pos, failMsg: "the name runs past the end of the message"}
		}
		length := int(b.buf[pos])
		switch {
		case length == 0:
			return dnsNameSegment{raw: strings.Join(labels, "."), total: total, used: pos + 1 - at, kind: dnsSegmentEnd}
		case length < 64:
			if pos+1+length > len(b.buf) {
				return dnsNameSegment{kind: dnsSegmentError, failAt: pos, failMsg: "the name runs past the end of the message"}
			}
			labels = append(labels, string(b.buf[pos+1:pos+1+length]))
			total += length + 1
			if total > 255 {
				return dnsNameSegment{kind: dnsSegmentError, failAt: pos, failMsg: "the name is longer than the 255 bytes it may have"}
			}
			pos += 1 + length
		case length >= 192:
			if pos+1 >= len(b.buf) {
				return dnsNameSegment{kind: dnsSegmentError, failAt: pos, failMsg: "the name runs past the end of the message"}
			}
			target := (length&0x3f)<<8 | int(b.buf[pos+1])
			return dnsNameSegment{raw: strings.Join(labels, "."), total: total, used: pos + 2 - at, kind: dnsSegmentPointer, target: target}
		default:
			return dnsNameSegment{kind: dnsSegmentError, failAt: pos, failMsg: fmt.Sprintf("label length %d is not a length", length)}
		}
	}
}

func dnsTypeName(t uint16) string {
	if name, ok := dnsTypes[t]; ok {
		return name
	}
	return "Unknown (" + dec(t) + ")"
}

func dnsTypeShow(t uint16) string {
	if text := dnsTypeText[t]; text != "" {
		return dnsTypes[t] + " (" + dec(t) + ") " + text
	}
	return named(dnsTypes, t, dec(t))
}

func dnsClassName(c uint16) string {
	if name, ok := dnsClasses[c]; ok {
		return name
	}
	return "Unknown"
}

func dnsClassShow(c uint16) string { return named(dnsClasses, c, hexOf(c, 4)) }
