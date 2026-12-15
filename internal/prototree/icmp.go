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
	decoders[layers.LayerTypeICMPv4] = decodeICMPv4
}

var icmpTypes = map[uint8]string{
	0: "Echo (ping) reply", 1: "Reserved", 2: "Reserved", 3: "Destination unreachable",
	4: "Source quench (flow control)", 5: "Redirect", 6: "Alternate host address",
	8: "Echo (ping) request", 9: "Router advertisement", 10: "Router solicitation",
	11: "Time-to-live exceeded", 12: "Parameter problem", 13: "Timestamp request",
	14: "Timestamp reply", 15: "Information request", 16: "Information reply",
	17: "Address mask request", 18: "Address mask reply", 19: "Reserved (for security)",
	30: "Traceroute", 31: "Datagram Conversion Error", 32: "Mobile Host Redirect",
	33: "IPv6 Where-Are-You", 34: "IPv6 I-Am-Here", 35: "Mobile Registration Request",
	36: "Mobile Registration Reply", 37: "Domain Name Request", 38: "Domain Name Reply",
	39: "SKIP", 40: "Photuris", 41: "Experimental mobility protocols",
	42: "Extended Echo request", 43: "Extended Echo reply",
}

var icmpUnreachCodes = map[uint8]string{
	0: "Network unreachable", 1: "Host unreachable", 2: "Protocol unreachable", 3: "Port unreachable",
	4: "Fragmentation needed", 5: "Source route failed", 6: "Destination network unknown",
	7: "Destination host unknown", 8: "Source host isolated", 9: "Network administratively prohibited",
	10: "Host administratively prohibited", 11: "Network unreachable for TOS", 12: "Host unreachable for TOS",
	13: "Communication administratively filtered", 14: "Host precedence violation", 15: "Precedence cutoff in effect",
}

var icmpRedirectCodes = map[uint8]string{
	0: "Redirect for network", 1: "Redirect for host", 2: "Redirect for TOS and network", 3: "Redirect for TOS and host",
}

var icmpRouterAdvertCodes = map[uint8]string{
	0: "Normal router advertisement", 16: "Does not route common traffic",
}

var icmpTTLCodes = map[uint8]string{
	0: "Time to live exceeded in transit", 1: "Fragment reassembly time exceeded",
}

var icmpParamCodes = map[uint8]string{
	0: "Pointer indicates the error", 1: "Required option missing", 2: "Bad length",
}

var icmpPhoturisCodes = map[uint8]string{
	0: "Bad SPI", 1: "Authentication Failed", 2: "Decompression Failed", 3: "Decryption Failed",
	4: "Need Authentication", 5: "Need Authorization",
}

func decodeICMPv4(b *builder) {
	if !b.has(0, 8) {
		return
	}
	n := b.node
	typ, code := b.u8(0), b.u8(1)
	b.field(n, 0, 1, "Type", "icmp.type", dec(typ), named(icmpTypes, typ, dec(typ)))
	b.field(n, 1, 1, "Code", "icmp.code", dec(code), icmpCodeShow(typ, code))
	sum := b.u16(2)
	b.field(n, 2, 2, "Checksum", "icmp.checksum", hexOf(sum, 4), hexOf(sum, 4))

	switch typ {
	case 0, 8, 15, 16:
		icmpIdentSeq(b, n)
		icmpData(b, n, 8)
	case 17, 18:
		icmpIdentSeq(b, n)
		if mask := b.bytes(8, 4); mask != nil {
			b.field(n, 8, 4, "Address Mask", "icmp.address_mask", net.IP(mask).String(), net.IP(mask).String())
		}
		icmpData(b, n, 12)
	case 13, 14:
		icmpIdentSeq(b, n)
		icmpTimestamps(b, n)
		icmpData(b, n, 20)
	case 3:
		icmpUnused(b, n, code, true)
		icmpEmbeddedIP(b, n)
	case 4:
		icmpEmbeddedIP(b, n)
	case 5:
		gw := net.IP(b.bytes(4, 4)).String()
		b.field(n, 4, 4, "Gateway Address", "icmp.redir_gw", gw, gw)
		icmpEmbeddedIP(b, n)
	case 11:
		icmpUnused(b, n, code, false)
		icmpEmbeddedIP(b, n)
	case 12:
		pointer := b.u8(4)
		b.field(n, 4, 1, "Pointer", "icmp.pointer", dec(pointer), dec(pointer))
		if b.u8(5) > 0 {
			length := b.u8(5)
			b.field(n, 5, 1, "Length", "icmp.length", dec(length), dec(length))
			text := colonHex(b.bytes(6, 2))
			b.field(n, 6, 2, "Unused", "icmp.unused", text, text)
		} else {
			text := colonHex(b.bytes(5, 3))
			b.field(n, 5, 3, "Unused", "icmp.unused", text, text)
		}
		icmpEmbeddedIP(b, n)
	case 9:
		icmpRouterAdvertisement(b, n)
	default:
		icmpData(b, n, 8)
	}
}

// icmpCodeShow shows a code with the name its type's table gives it; a type without a table keeps the bare number.
func icmpCodeShow(typ, code uint8) string {
	var codes map[uint8]string
	switch typ {
	case 3:
		codes = icmpUnreachCodes
	case 5:
		codes = icmpRedirectCodes
	case 9:
		codes = icmpRouterAdvertCodes
	case 11:
		codes = icmpTTLCodes
	case 12:
		codes = icmpParamCodes
	case 40:
		codes = icmpPhoturisCodes
	default:
		return dec(code)
	}
	if name, ok := codes[code]; ok {
		return dec(code) + " (" + name + ")"
	}
	return dec(code) + " (Unknown code: " + dec(code) + ")"
}

// icmpDecHex shows a 16-bit value the way Wireshark's DEC_HEX display does: "47 (0x002f)".
func icmpDecHex(v uint16) string {
	return dec(v) + " (" + hexOf(v, 4) + ")"
}

func icmpIdentSeq(b *builder, n *model.Node) {
	ident := b.u16(4)
	b.field(n, 4, 2, "Identifier (BE)", "icmp.ident", dec(ident), icmpDecHex(ident))
	le := ident<<8 | ident>>8
	b.field(n, 4, 2, "Identifier (LE)", "icmp.ident_le", dec(le), icmpDecHex(le))
	seq := b.u16(6)
	b.field(n, 6, 2, "Sequence Number (BE)", "icmp.seq", dec(seq), icmpDecHex(seq))
	le = seq<<8 | seq>>8
	b.field(n, 6, 2, "Sequence Number (LE)", "icmp.seq_le", dec(le), icmpDecHex(le))
}

func icmpTimestamps(b *builder, n *model.Node) {
	for _, f := range []struct {
		at    int
		title string
		id    string
	}{
		{8, "Originate Timestamp", "icmp.originate_timestamp"},
		{12, "Receive Timestamp", "icmp.receive_timestamp"},
		{16, "Transmit Timestamp", "icmp.transmit_timestamp"},
	} {
		if !b.has(f.at, 4) {
			return
		}
		ts := b.u32(f.at)
		b.field(n, f.at, 4, f.title, f.id, dec(ts), dec(ts)+" ("+humanMilliseconds(int64(ts))+" after midnight UTC)")
	}
}

// icmpUnused adds the four bytes after the common header. An RFC 4884 length byte splits them into an unused byte, the
// length and two more bytes; fragmentation-needed reports the MTU of the next hop in the last two.
func icmpUnused(b *builder, n *model.Node, code uint8, mtu bool) {
	switch {
	case b.u8(5) > 0:
		text := colonHex(b.bytes(4, 1))
		b.field(n, 4, 1, "Unused", "icmp.unused", text, text)
		length := b.u8(5)
		b.field(n, 5, 1, "Length", "icmp.length", dec(length), dec(length))
		if mtu && code == 4 {
			m := b.u16(6)
			b.field(n, 6, 2, "MTU of next hop", "icmp.mtu", dec(m), dec(m))
		} else {
			text := colonHex(b.bytes(6, 2))
			b.field(n, 6, 2, "Unused", "icmp.unused", text, text)
		}
	case mtu && code == 4:
		text := colonHex(b.bytes(4, 2))
		b.field(n, 4, 2, "Unused", "icmp.unused", text, text)
		m := b.u16(6)
		b.field(n, 6, 2, "MTU of next hop", "icmp.mtu", dec(m), dec(m))
	default:
		text := colonHex(b.bytes(4, 4))
		b.field(n, 4, 4, "Unused", "icmp.unused", text, text)
	}
}

// icmpEmbeddedIP hands the bytes an error message carries behind its header to the IPv4 decoder, the way Wireshark
// dissects the embedded packet as IP from the ninth byte of the message.
func icmpEmbeddedIP(b *builder, n *model.Node) {
	inner := b.inside(n, 8, len(b.buf)-8, "Embedded IPv4 packet")
	ipv4Fields(inner, inner.node)
}

func icmpRouterAdvertisement(b *builder, n *model.Node) {
	num, size := int(b.u8(4)), int(b.u8(5))
	b.field(n, 4, 1, "Number of addresses", "icmp.num_addrs", dec(num), dec(num))
	b.field(n, 5, 1, "Address entry size", "icmp.addr_entry_size", dec(size), dec(size))
	life := b.u16(6)
	b.field(n, 6, 2, "Lifetime", "icmp.lifetime", dec(life), dec(life)+" ("+humanSeconds(int64(life))+")")
	at := 8
	if size == 2 {
		for i := 0; i < num && b.has(at, 8); i++ {
			addr := net.IP(b.buf[at : at+4]).String()
			b.field(n, at, 4, "Router address", "icmp.router_address", addr, addr)
			pref := int32(b.u32(at + 4))
			b.field(n, at+4, 4, "Preference level", "icmp.pref_level", dec(int(pref)), dec(int(pref)))
			at += 8
		}
	}
	icmpData(b, n, at)
}

// icmpData adds the bytes the reference file leaves undecoded as one data field.
func icmpData(b *builder, n *model.Node, at int) {
	if at >= len(b.buf) {
		return
	}
	data := b.buf[at:]
	b.field(n, at, len(data), "ICMP Data", "icmp.data", dec(len(data)), fmt.Sprintf("%d bytes", len(data)))
}

// humanSeconds spells a duration in seconds the way Wireshark does: "2 hours, 30 minutes".
func humanSeconds(v int64) string {
	if v == 0 {
		return "0 seconds"
	}
	sign := ""
	if v < 0 {
		sign, v = "-", -v
	}
	return sign + humanTimeParts(uint64(v), 0)
}

// humanMilliseconds spells a duration in milliseconds the way Wireshark does: "10 hours, 0.500 seconds".
func humanMilliseconds(v int64) string {
	if v == 0 {
		return "0 seconds"
	}
	sign := ""
	if v < 0 {
		sign, v = "-", -v
	}
	return sign + humanTimeParts(uint64(v/1000), uint32(v%1000))
}

func humanTimeParts(secs uint64, msecs uint32) string {
	plural := func(n uint64) string {
		if n == 1 {
			return ""
		}
		return "s"
	}
	var parts []string
	if days := secs / 86400; days > 0 {
		parts = append(parts, fmt.Sprintf("%d day%s", days, plural(days)))
	}
	if hours := secs / 3600 % 24; hours > 0 {
		parts = append(parts, fmt.Sprintf("%d hour%s", hours, plural(hours)))
	}
	if mins := secs / 60 % 60; mins > 0 {
		parts = append(parts, fmt.Sprintf("%d minute%s", mins, plural(mins)))
	}
	switch s := secs % 60; {
	case s > 0 && msecs > 0:
		parts = append(parts, fmt.Sprintf("%d.%03d seconds", s, msecs))
	case s > 0:
		parts = append(parts, fmt.Sprintf("%d second%s", s, plural(s)))
	case msecs > 0:
		parts = append(parts, fmt.Sprintf("%d millisecond%s", msecs, plural(uint64(msecs))))
	}
	return strings.Join(parts, ", ")
}
