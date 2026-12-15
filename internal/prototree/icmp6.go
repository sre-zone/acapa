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

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

func init() {
	decoders[layers.LayerTypeICMPv6] = decodeICMPv6
}

var icmpv6TypeNames = map[uint8]string{
	1:   "Destination Unreachable",
	2:   "Packet Too Big",
	3:   "Time Exceeded",
	4:   "Parameter Problem",
	100: "Private experimentation",
	101: "Private experimentation",
	127: "Reserved for expansion of ICMPv6 error messages",
	128: "Echo (ping) request",
	129: "Echo (ping) reply",
	130: "Multicast Listener Query",
	131: "Multicast Listener Report",
	132: "Multicast Listener Done",
	133: "Router Solicitation",
	134: "Router Advertisement",
	135: "Neighbor Solicitation",
	136: "Neighbor Advertisement",
	137: "Redirect",
	138: "Router Renumbering",
	139: "Node Information Query",
	140: "Node Information Reply",
	141: "Inverse Neighbor Discovery Solicitation",
	142: "Inverse Neighbor Discovery Advertisement",
	143: "Multicast Listener Report Message v2",
	144: "Home Agent Address Discovery Request",
	145: "Home Agent Address Discovery Reply",
	146: "Mobile Prefix Solicitation",
	147: "Mobile Prefix Advertisement",
	148: "Certification Path Solicitation",
	149: "Certification Path Advertisement",
	150: "Experimental Mobility",
	151: "Multicast Router Advertisement",
	152: "Multicast Router Solicitation",
	153: "Multicast Router Termination",
	154: "FMIPv6",
	155: "RPL Control",
	156: "Locator Update",
	157: "Duplicate Address Request",
	158: "Duplicate Address Confirmation",
	159: "MPL Control Message",
	160: "Extended Echo request",
	161: "Extended Echo reply",
	200: "Private experimentation",
	201: "Private experimentation",
	255: "Reserved for expansion of ICMPv6 informational messages",
}

var icmpv6UnreachCodes = map[uint8]string{
	0: "No route to destination",
	1: "Administratively prohibited",
	2: "Beyond scope of source address",
	3: "Address unreachable",
	4: "Port unreachable",
	5: "Source address failed ingress/egress policy",
	6: "Reject route to destination",
	7: "Error in Source Routing Header",
	8: "Headers too long",
}

var icmpv6TimeExceededCodes = map[uint8]string{
	0: "Hop limit exceeded in transit",
	1: "Fragment reassembly time exceeded",
}

var icmpv6ParamProblemCodes = map[uint8]string{
	0:  "Erroneous header field encountered",
	1:  "Unrecognized Next Header type encountered",
	2:  "Unrecognized IPv6 option encountered",
	3:  "IPv6 First Fragment has incomplete IPv6 Header Chain",
	4:  "SR Upper-layer Header Error",
	5:  "Unrecognized Next Header type encountered by intermediate node",
	6:  "Extension header too big",
	7:  "Extension header chain too long",
	8:  "Too many extension headers",
	9:  "Too many options in extension header",
	10: "Option too big",
}

var icmpv6RouterPrefs = map[uint8]string{0: "Medium", 1: "High", 2: "Reserved", 3: "Low"}

// icmpv6OptionNames is Wireshark's value table for the type byte of a neighbor-discovery option.
var icmpv6OptionNames = map[uint8]string{
	1: "Source link-layer address", 2: "Target link-layer address", 3: "Prefix information", 4: "Redirected header",
	5: "MTU", 6: "NBMA Shortcut Limit Option", 7: "Advertisement Interval", 8: "Home Agent Information",
	9: "Source Address List", 10: "Target Address List", 11: "CGA", 12: "RSA Signature", 13: "Timestamp", 14: "Nonce",
	15: "Trust Anchor", 16: "Certificate", 17: "IP Address/Prefix Option", 18: "New Router Prefix Information",
	19: "Link-layer Address", 20: "Neighbor Advertisement Acknowledgment", 21: "PvD ID", 23: "MAP",
	24: "Route Information", 25: "Recursive DNS Server", 26: "RA Flags Extension", 27: "Handover Key Request",
	28: "Handover Key Reply", 29: "Handover Assist Information", 30: "Mobile Node Identifier Option",
	31: "DNS Search List Option", 32: "Proxy Signature (PS)", 33: "Address Registration Option",
	34: "6LoWPAN Context Option", 35: "Authoritative Border Router", 36: "6LoWPAN Capability Indication Option",
	37: "DHCP Captive-Portal", 38: "PREF64 Option", 39: "Crypto-ID Parameters Option (CIPO)",
	40: "NDP Signature Option (NDPSO)", 41: "Resource Directory Address Option", 42: "Consistent Uptime Option",
	138: "CARD Request", 139: "CARD Reply", 144: "Encrypted DNS Option",
	253: "RFC3692-style Experiment 1", 254: "RFC3692-style Experiment 2",
}

func decodeICMPv6(b *builder) {
	if !b.has(0, 4) {
		return
	}
	n := b.node
	typ, code := b.u8(0), b.u8(1)
	b.field(n, 0, 1, "Type", "icmpv6.type", dec(typ), named(icmpv6TypeNames, typ, dec(typ)))
	b.field(n, 1, 1, "Code", "icmpv6.code", dec(code), icmpv6CodeShow(typ, code))
	b.field(n, 2, 2, "Checksum", "icmpv6.checksum", hexOf(b.u16(2), 4), hexOf(b.u16(2), 4))
	switch typ {
	case 1, 3:
		icmpv6ErrorBody(b, n)
	case 2:
		if !b.has(4, 4) {
			return
		}
		mtu := b.u32(4)
		b.field(n, 4, 4, "MTU", "icmpv6.mtu", dec(mtu), dec(mtu))
		icmpv6EmbeddedPacket(b, n, 8)
	case 4:
		if !b.has(4, 4) {
			return
		}
		pointer := b.u32(4)
		b.field(n, 4, 4, "Pointer", "icmpv6.pointer", dec(pointer), dec(pointer))
		icmpv6EmbeddedPacket(b, n, 8)
	case 128, 129:
		icmpv6Echo(b, n)
	case 133:
		icmpv6RouterSolicitation(b, n)
	case 134:
		icmpv6RouterAdvertisement(b, n)
	case 135:
		icmpv6NeighborSolicitation(b, n)
	case 136:
		icmpv6NeighborAdvertisement(b, n)
	case 137:
		icmpv6Redirect(b, n)
	default:
		icmpv6Data(b, n, 4)
	}
}

// icmpv6CodeShow shows a code with the name its type's table gives it; a type without a table keeps the bare number.
func icmpv6CodeShow(typ, code uint8) string {
	var codes map[uint8]string
	switch typ {
	case 1:
		codes = icmpv6UnreachCodes
	case 3:
		codes = icmpv6TimeExceededCodes
	case 4:
		codes = icmpv6ParamProblemCodes
	default:
		return dec(code)
	}
	if name, ok := codes[code]; ok {
		return dec(code) + " (" + name + ")"
	}
	return dec(code)
}

// icmpv6ErrorBody adds the body of destination-unreachable and time-exceeded messages: the original-datagram
// length of RFC 4884 when it is set, the reserved bytes, then the embedded IPv6 packet.
func icmpv6ErrorBody(b *builder, n *model.Node) {
	if !b.has(4, 4) {
		return
	}
	if length := b.u8(4); length != 0 {
		b.field(n, 4, 1, "Length of original datagram", "icmpv6.length", dec(length), dec(length))
		r := colonHex(b.bytes(5, 3))
		b.field(n, 5, 3, "Reserved", "icmpv6.reserved", r, r)
	} else {
		r := colonHex(b.bytes(4, 4))
		b.field(n, 4, 4, "Reserved", "icmpv6.reserved", r, r)
	}
	icmpv6EmbeddedPacket(b, n, 8)
}

// icmpv6EmbeddedPacket adds the IPv6 header an error message carries from at.
func icmpv6EmbeddedPacket(b *builder, n *model.Node, at int) {
	inner := b.inside(n, at, 40, "Embedded IPv6 packet")
	ipv6Fields(inner, inner.node)
}

// icmpv6Data adds one Data field over whatever the message still holds from at.
func icmpv6Data(b *builder, n *model.Node, at int) {
	if rest := len(b.buf) - at; rest > 0 {
		b.field(n, at, rest, "Data", "icmpv6.data", dec(rest), fmt.Sprintf("%d bytes", rest))
	}
}

func icmpv6Echo(b *builder, n *model.Node) {
	if !b.has(4, 4) {
		return
	}
	id := b.u16(4)
	b.field(n, 4, 2, "Identifier", "icmpv6.echo.identifier", hexOf(id, 4), hexOf(id, 4))
	b.field(n, 6, 2, "Sequence", "icmpv6.echo.sequence_number", dec(b.u16(6)), dec(b.u16(6)))
	icmpv6Data(b, n, 8)
}

func icmpv6RouterSolicitation(b *builder, n *model.Node) {
	if !b.has(4, 4) {
		return
	}
	r := colonHex(b.bytes(4, 4))
	b.field(n, 4, 4, "Reserved", "icmpv6.reserved", r, r)
	icmpv6Options(b, n, 8)
}

func icmpv6RouterAdvertisement(b *builder, n *model.Node) {
	if !b.has(4, 12) {
		return
	}
	b.field(n, 4, 1, "Cur hop limit", "icmpv6.nd.ra.cur_hop_limit", dec(b.u8(4)), dec(b.u8(4)))
	flags := b.u8(5)
	f := b.field(n, 5, 1, "Flags", "icmpv6.nd.ra.flag", hexOf(flags, 2), hexOf(flags, 2))
	b.field(f, 5, 1, "Managed address configuration", "icmpv6.nd.ra.flag.m", bit(flags&0x80 != 0), setOrNot(flags&0x80 != 0))
	b.field(f, 5, 1, "Other configuration", "icmpv6.nd.ra.flag.o", bit(flags&0x40 != 0), setOrNot(flags&0x40 != 0))
	b.field(f, 5, 1, "Home Agent", "icmpv6.nd.ra.flag.h", bit(flags&0x20 != 0), setOrNot(flags&0x20 != 0))
	prf := (flags & 0x18) >> 3
	b.field(f, 5, 1, "Prf (Default Router Preference)", "icmpv6.nd.ra.flag.prf", dec(prf), named(icmpv6RouterPrefs, prf, dec(prf)))
	b.field(f, 5, 1, "ND Proxy", "icmpv6.nd.ra.flag.p", bit(flags&0x04 != 0), setOrNot(flags&0x04 != 0))
	b.field(f, 5, 1, "SNAC Router", "icmpv6.nd.ra.flag.s", bit(flags&0x02 != 0), setOrNot(flags&0x02 != 0))
	rsv := flags & 0x01
	b.field(f, 5, 1, "Reserved", "icmpv6.nd.ra.flag.rsv", dec(rsv), dec(rsv))
	b.field(n, 6, 2, "Router lifetime (s)", "icmpv6.nd.ra.router_lifetime", dec(b.u16(6)), dec(b.u16(6)))
	b.field(n, 8, 4, "Reachable time (ms)", "icmpv6.nd.ra.reachable_time", dec(b.u32(8)), dec(b.u32(8)))
	b.field(n, 12, 4, "Retrans timer (ms)", "icmpv6.nd.ra.retrans_timer", dec(b.u32(12)), dec(b.u32(12)))
	icmpv6Options(b, n, 16)
}

func icmpv6NeighborSolicitation(b *builder, n *model.Node) {
	if !b.has(4, 20) {
		return
	}
	r := colonHex(b.bytes(4, 4))
	b.field(n, 4, 4, "Reserved", "icmpv6.reserved", r, r)
	target := net.IP(b.buf[8:24]).String()
	b.field(n, 8, 16, "Target Address", "icmpv6.nd.ns.target_address", target, target)
	icmpv6Options(b, n, 24)
}

func icmpv6NeighborAdvertisement(b *builder, n *model.Node) {
	if !b.has(4, 20) {
		return
	}
	flags := b.u32(4)
	f := b.field(n, 4, 4, "Flags", "icmpv6.nd.na.flag", hexOf(flags, 8), hexOf(flags, 8))
	b.field(f, 4, 4, "Router", "icmpv6.nd.na.flag.r", bit(flags&0x80000000 != 0), setOrNot(flags&0x80000000 != 0))
	b.field(f, 4, 4, "Solicited", "icmpv6.nd.na.flag.s", bit(flags&0x40000000 != 0), setOrNot(flags&0x40000000 != 0))
	b.field(f, 4, 4, "Override", "icmpv6.nd.na.flag.o", bit(flags&0x20000000 != 0), setOrNot(flags&0x20000000 != 0))
	rsv := flags & 0x1fffffff
	b.field(f, 4, 4, "Reserved", "icmpv6.nd.na.flag.rsv", dec(rsv), dec(rsv))
	target := net.IP(b.buf[8:24]).String()
	b.field(n, 8, 16, "Target Address", "icmpv6.nd.na.target_address", target, target)
	icmpv6Options(b, n, 24)
}

func icmpv6Redirect(b *builder, n *model.Node) {
	if !b.has(4, 36) {
		return
	}
	r := colonHex(b.bytes(4, 4))
	b.field(n, 4, 4, "Reserved", "icmpv6.reserved", r, r)
	target := net.IP(b.buf[8:24]).String()
	b.field(n, 8, 16, "Target Address", "icmpv6.nd.rd.target_address", target, target)
	dest := net.IP(b.buf[24:40]).String()
	b.field(n, 24, 16, "Destination Address", "icmpv6.nd.rd.destination_address", dest, dest)
	icmpv6Options(b, n, 40)
}

// icmpv6Options adds the neighbor-discovery options the message holds from at, one node per option, stopping at
// the first that does not fit.
func icmpv6Options(b *builder, n *model.Node, at int) {
	for at < len(b.buf) {
		if !b.has(at, 2) {
			return
		}
		t := b.u8(at)
		length := int(b.u8(at+1)) * 8
		if length == 0 {
			b.fail(at, "option %d has a length of 0", t)
			return
		}
		if at+length > len(b.buf) {
			b.fail(at, "option %d is %d bytes long, which does not fit into the %d bytes left", t, length, len(b.buf)-at)
			return
		}
		o := b.add(n, &model.Node{Name: "ICMPv6 Option", Show: "ICMPv6 Option (" + icmpv6OptionShow(b.buf, at, length) + ")"}, at, length)
		b.field(o, at, 1, "Type", "icmpv6.opt.type", dec(t), named(icmpv6OptionNames, t, dec(t)))
		b.field(o, at+1, 1, "Length", "icmpv6.opt.length", dec(length/8), fmt.Sprintf("%d (%d bytes)", length/8, length))
		icmpv6OptionBody(b, o, at, length)
		at += length
	}
}

// icmpv6OptionShow is what Wireshark puts inside the parentheses of an option's line: the option's name and, for the
// options that carry addresses or a number at their top, those too. The option is [at, at+length) of buf.
func icmpv6OptionShow(buf []byte, at, length int) string {
	t := buf[at]
	name, known := icmpv6OptionNames[t]
	if !known {
		return "Unknown " + dec(t)
	}
	switch t {
	case 1, 2:
		if addr := icmpv6LinkAddr(buf, at, length); addr != nil {
			return name + " : " + addr.String()
		}
	case 3:
		if length >= 32 {
			return fmt.Sprintf("%s : %s/%d", name, net.IP(buf[at+16:at+32]).String(), buf[at+2])
		}
	case 5:
		if length >= 8 {
			return fmt.Sprintf("%s : %d", name, uint32(buf[at+4])<<24|uint32(buf[at+5])<<16|uint32(buf[at+6])<<8|uint32(buf[at+7]))
		}
	case 24:
		if length < 8 {
			return name
		}
		text := fmt.Sprintf("%s : %s", name, icmpv6RouterPrefs[buf[at+3]>>3&3])
		switch length {
		case 8:
			text += fmt.Sprintf(" ::/%d", buf[at+2])
		case 16, 24:
			text += fmt.Sprintf(" %s/%d", icmpv6Prefix(buf, at+8, length-8), buf[at+2])
		}
		return text
	case 25:
		text := name
		for p := at + 8; p+16 <= at+length; p += 16 {
			text += " " + net.IP(buf[p:p+16]).String()
		}
		return text
	}
	return name
}

// icmpv6Prefix is the text of the prefix that starts at at and has size bytes in buf, the way Wireshark prints it
// for a Route Information option: the prefix is an IPv6 address, so the bytes it does not have are zero.
func icmpv6Prefix(buf []byte, at, size int) string {
	prefix := make([]byte, 16)
	copy(prefix, buf[at:at+size])
	return net.IP(prefix).String()
}

func icmpv6OptionBody(b *builder, o *model.Node, at, length int) {
	switch b.u8(at) {
	case 1, 2:
		addr := icmpv6LinkAddr(b.buf, at, length)
		if addr == nil {
			raw := colonHex(b.buf[at+2 : at+length])
			b.field(o, at+2, length-2, "Link-layer address", "icmpv6.opt.linkaddr", raw, raw)
			break
		}
		b.field(o, at+2, len(addr), "Link-layer address", "icmpv6.opt.linkaddr", addr.String(), addr.String())
		if len(addr) == 8 {
			b.group(o, at+10, 6, "Padding", "")
		}
	case 3:
		icmpv6PrefixInfo(b, o, at, length)
	case 4:
		icmpv6RedirectedHeader(b, o, at, length)
	case 5:
		// Wireshark shows the reserved bytes of an option as a title only.
		b.group(o, at+2, 2, "Reserved", "")
		mtu := b.u32(at + 4)
		b.field(o, at+4, 4, "MTU", "icmpv6.opt.mtu", dec(mtu), dec(mtu))
	case 24:
		icmpv6RouteInfo(b, o, at, length)
	case 25:
		b.group(o, at+2, 2, "Reserved", "")
		lifetime := b.u32(at + 4)
		b.field(o, at+4, 4, "Lifetime", "icmpv6.opt.rdnss.lifetime", lifetimeShow(lifetime), lifetimeShow(lifetime))
		for p := at + 8; p+16 <= at+length; p += 16 {
			addr := net.IP(b.buf[p : p+16]).String()
			b.field(o, p, 16, "Recursive DNS Servers", "icmpv6.opt.rdnss", addr, addr)
		}
		if (length-8)%16 != 0 {
			b.fail(at, "recursive DNS server option of %d bytes does not hold whole addresses", length)
		}
	default:
		icmpv6Data(b, o, at+2)
	}
}

// icmpv6LinkAddr returns the link-layer address of an option of one of Wireshark's two sized forms: a MAC in an
// 8-byte option, or an EUI-64 in a 16-byte option padded with zeros. An option of any other shape has none here.
func icmpv6LinkAddr(buf []byte, at, length int) net.HardwareAddr {
	switch {
	case length == 8:
		return net.HardwareAddr(buf[at+2 : at+8])
	case length == 16 && icmpv6IsZero(buf[at+10:at+16]):
		return net.HardwareAddr(buf[at+2 : at+10])
	}
	return nil
}

func icmpv6IsZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func icmpv6PrefixInfo(b *builder, o *model.Node, at, length int) {
	if length < 32 {
		b.fail(at, "prefix information option is %d bytes long, which does not hold the 32 bytes its fields need", length)
		return
	}
	plen := b.u8(at + 2)
	b.field(o, at+2, 1, "Prefix Length", "icmpv6.opt.prefix.length", dec(plen), dec(plen))
	flags := b.u8(at + 3)
	f := b.field(o, at+3, 1, "Flag", "icmpv6.opt.prefix.flag", hexOf(flags, 2), hexOf(flags, 2))
	b.field(f, at+3, 1, "On-link Flag (L)", "icmpv6.opt.prefix.flag.l", bit(flags&0x80 != 0), setOrNot(flags&0x80 != 0))
	b.field(f, at+3, 1, "Autonomous Address Configuration Flag (A)", "icmpv6.opt.prefix.flag.a", bit(flags&0x40 != 0), setOrNot(flags&0x40 != 0))
	b.field(f, at+3, 1, "Router Address Flag (R)", "icmpv6.opt.prefix.flag.r", bit(flags&0x20 != 0), setOrNot(flags&0x20 != 0))
	b.field(f, at+3, 1, "DHCPv6-PD Preferred Flag (P)", "icmpv6.opt.prefix.flag.p", bit(flags&0x10 != 0), setOrNot(flags&0x10 != 0))
	rsv := flags & 0x0f
	b.field(f, at+3, 1, "Reserved", "icmpv6.opt.prefix.flag.reserved", dec(rsv), dec(rsv))
	valid, preferred := b.u32(at+4), b.u32(at+8)
	b.field(o, at+4, 4, "Valid Lifetime", "icmpv6.opt.prefix.valid_lifetime", lifetimeShow(valid), lifetimeShow(valid))
	b.field(o, at+8, 4, "Preferred Lifetime", "icmpv6.opt.prefix.preferred_lifetime", lifetimeShow(preferred), lifetimeShow(preferred))
	b.group(o, at+12, 4, "Reserved", "")
	prefix := net.IP(b.buf[at+16 : at+32]).String()
	b.field(o, at+16, 16, "Prefix", "icmpv6.opt.prefix", prefix, prefix)
}

// icmpv6RouteInfo adds a Route Information option: the prefix length, the preference and the lifetime of a route,
// and the prefix as far as the option holds it.
func icmpv6RouteInfo(b *builder, o *model.Node, at, length int) {
	plen := b.u8(at + 2)
	b.field(o, at+2, 1, "Prefix Length", "icmpv6.opt.prefix.length", dec(plen), dec(plen))
	flags := b.u8(at + 3)
	f := b.field(o, at+3, 1, "Flag", "icmpv6.opt.route_info.flag", hexOf(flags, 2), hexOf(flags, 2))
	prf := flags >> 3 & 3
	b.field(f, at+3, 1, "Route Preference", "icmpv6.opt.route_info.flag.route_preference", dec(prf), icmpv6RouterPrefs[prf]+" ("+dec(prf)+")")
	rsv := flags & 0xe7
	b.field(f, at+3, 1, "Reserved", "icmpv6.opt.route_info.flag.reserved", dec(rsv), dec(rsv))
	lifetime := b.u32(at + 4)
	b.field(o, at+4, 4, "Route Lifetime", "icmpv6.opt.route_lifetime", lifetimeShow(lifetime), lifetimeShow(lifetime))
	switch {
	case length == 8:
	case length == 16 || length == 24:
		prefix := icmpv6Prefix(b.buf, at+8, length-8)
		b.field(o, at+8, length-8, "Prefix", "icmpv6.opt.prefix", prefix, prefix)
	default:
		b.fail(at, "route information option is %d bytes long, not 8, 16 or 24", length)
	}
}

// icmpv6RedirectedHeader adds the packet a redirected-header option carries; Wireshark dissects it as IPv6 when its
// first nibble says 6 and shows it as data otherwise.
func icmpv6RedirectedHeader(b *builder, o *model.Node, at, length int) {
	b.group(o, at+2, 6, "Reserved", "")
	if length <= 8 {
		return
	}
	b.group(o, at+8, length-8, "Redirected Packet", "")
	if b.u8(at+8)&0xf0 == 0x60 {
		inner := b.inside(o, at+8, length-8, "Embedded IPv6 packet")
		ipv6Fields(inner, inner.node)
		return
	}
	data := b.buf[at+8 : at+length]
	b.field(o, at+8, len(data), "Data", "icmpv6.data", dec(len(data)), fmt.Sprintf("%d bytes", len(data)))
}

// lifetimeShow shows a lifetime the way Wireshark does: Infinity when every bit is set, else the seconds and their
// spelling.
func lifetimeShow(v uint32) string {
	if v == 0xffffffff {
		return "Infinity"
	}
	return fmt.Sprintf("%d (%s)", v, humanSeconds(int64(v)))
}
