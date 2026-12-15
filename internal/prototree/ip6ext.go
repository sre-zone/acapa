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
	decoders[layers.LayerTypeIPv6HopByHop] = decodeHopByHop
	decoders[layers.LayerTypeIPv6Destination] = decodeDestinationOptions
	decoders[layers.LayerTypeIPv6Routing] = decodeRouting
	decoders[layers.LayerTypeIPv6Fragment] = decodeFragment
}

// ipv6OptionTypes is Wireshark's value table for the type byte of a Hop-by-Hop or Destination Options option.
var ipv6OptionTypes = map[uint8]string{
	0x00: "Pad1", 0x01: "PadN", 0x04: "Tunnel Encapsulation Limit", 0x05: "Router Alert", 0x07: "CALIPSO",
	0x08: "SMF_DPD", 0x0f: "Performance and Diagnostic Metrics", 0x13: "Application-Aware IPv6 Networking (APN6)",
	0x1e: "Experimental (0x1E)", 0x23: "RPL Option", 0x26: "Quick-Start", 0x30: "Path MTU Option", 0x31: "IOAM Option",
	0x3e: "Experimental (0x3E)", 0x41: "Tunnel Payload Forwarding (TPF) Information", 0x5e: "Experimental (0x5E)",
	0x63: "RPL Option (deprecated)", 0x6d: "MPL Option", 0x7e: "Experimental (0x7E)", 0x8a: "Endpoint Identification",
	0x8b: "ILNP Nonce", 0x8c: "Line-Identification Option", 0x9e: "Experimental (0x9E)", 0xbe: "Experimental (0xBE)",
	0xc2: "Jumbo Payload", 0xc9: "Home Address", 0xde: "Experimental (0xDE)", 0xee: "IP_DFF", 0xfe: "Experimental (0xFE)",
}

var ipv6OptionActions = [4]string{
	"Skip and continue", "Discard", "Discard and send ICMP Parameter Problem", "Discard and send ICMP if not multicast",
}

var ipv6RoutingTypes = map[uint8]string{
	0: "Source Route", 1: "Nimrod", 2: "Type 2 Routing", 3: "RPL Source Route", 4: "Segment Routing",
	5: "Compact Routing Header 16", 6: "Compact Routing Header 32", 253: "Experiment 1", 254: "Experiment 2",
}

func decodeHopByHop(b *builder) {
	decodeIPv6Options(b, "ipv6.hopopts")
}

func decodeDestinationOptions(b *builder) {
	decodeIPv6Options(b, "ipv6.dstopts")
}

// decodeIPv6Options reads a Hop-by-Hop or a Destination Options header; prefix is the filter-name prefix of its fields.
func decodeIPv6Options(b *builder, prefix string) {
	if !b.has(0, 2) {
		return
	}
	n := b.node
	next := b.u8(0)
	b.field(n, 0, 1, "Next Header", prefix+".nxt", dec(next), named(ipProtocols, next, dec(next)))
	b.field(n, 1, 1, "Length", prefix+".len", dec(b.u8(1)), fmt.Sprintf("%d (%d bytes)", b.u8(1), (int(b.u8(1))+1)*8))
	ipv6Options(b, n, 2, len(b.buf))
}

// ipv6Options adds the options between from and end, each under a node of its own as in Wireshark.
func ipv6Options(b *builder, n *model.Node, from, end int) {
	for at := from; at < end; {
		kind := b.u8(at)
		if kind == 0 {
			b.add(n, &model.Node{Name: "Pad1", Field: "ipv6.opt.pad1"}, at, 1)
			at++
			continue
		}
		if !b.has(at, 2) {
			return
		}
		length := int(b.u8(at + 1))
		if at+2+length > end {
			b.fail(at, "option 0x%02x is %d bytes long, which does not fit into the %d bytes left", kind, length+2, end-at)
			return
		}
		o := b.add(n, &model.Node{Name: ipv6OptionName(kind)}, at, 2+length)
		t := b.field(o, at, 1, "Type", "ipv6.opt.type", hexOf(kind, 2), ipv6OptionShow(kind))
		action := kind >> 6
		b.field(t, at, 1, "Action", "ipv6.opt.type.action", dec(action), ipv6OptionActions[action]+" ("+dec(action)+")")
		change := kind&0x20 != 0
		b.field(t, at, 1, "May Change", "ipv6.opt.type.change", bit(change), yesNo(change))
		b.field(t, at, 1, "Low-Order Bits", "ipv6.opt.type.rest", hexOf(kind&0x1f, 2), hexOf(kind&0x1f, 2))
		b.field(o, at+1, 1, "Length", "ipv6.opt.length", dec(length), dec(length))
		ipv6OptionValue(b, o, kind, at+2, length)
		at += 2 + length
	}
}

// ipv6OptionValue adds the value of the option kinds Wireshark decodes, then the bytes it does not.
func ipv6OptionValue(b *builder, o *model.Node, kind uint8, at, length int) {
	used := 0
	switch kind {
	case 0x01:
		if padding := b.bytes(at, length); len(padding) > 0 {
			b.field(o, at, length, "PadN", "ipv6.opt.padn", colonHex(padding), colonHex(padding))
		}
		return
	case 0x04:
		if length >= 1 {
			b.field(o, at, 1, "Tunnel Encapsulation Limit", "ipv6.opt.tel", dec(b.u8(at)), dec(b.u8(at)))
			used = 1
		}
	case 0x05:
		if length >= 2 {
			alert := b.u16(at)
			b.field(o, at, 2, "Router Alert", "ipv6.opt.router_alert", dec(alert), named(routerAlerts, alert, dec(alert)))
			used = 2
		}
	case 0xc2:
		if length >= 4 {
			b.field(o, at, 4, "Payload Length", "ipv6.opt.jumbo", dec(b.u32(at)), dec(b.u32(at)))
			used = 4
		}
	case 0xc9:
		if length >= 16 {
			home := b.buf[at : at+16]
			b.field(o, at, 16, "MIPv6 Home Address", "ipv6.opt.mipv6.home_address", net.IP(home).String(), net.IP(home).String())
			used = 16
		}
	}
	if rest := b.bytes(at+used, length-used); len(rest) > 0 {
		b.field(o, at+used, len(rest), "Data", "ipv6.opt.unknown_data", colonHex(rest), colonHex(rest))
	}
}

// ipv6OptionName is the line Wireshark gives an option: the name of its type, or a notice that it is unknown.
func ipv6OptionName(kind uint8) string {
	if name, ok := ipv6OptionTypes[kind]; ok {
		return name
	}
	return fmt.Sprintf("Unknown IPv6 Option (%d)", kind)
}

// ipv6OptionShow is how the option's Type field shows its value.
func ipv6OptionShow(kind uint8) string {
	if name, ok := ipv6OptionTypes[kind]; ok {
		return name + " (" + hexOf(kind, 2) + ")"
	}
	return "Unknown (" + hexOf(kind, 2) + ")"
}

func decodeRouting(b *builder) {
	if !b.has(0, 4) {
		return
	}
	n := b.node
	next := b.u8(0)
	b.field(n, 0, 1, "Next Header", "ipv6.routing.nxt", dec(next), named(ipProtocols, next, dec(next)))
	b.field(n, 1, 1, "Length", "ipv6.routing.len", dec(b.u8(1)), fmt.Sprintf("%d (%d bytes)", b.u8(1), (int(b.u8(1))+1)*8))
	kind := b.u8(2)
	b.field(n, 2, 1, "Type", "ipv6.routing.type", dec(kind), named(ipv6RoutingTypes, kind, dec(kind)))
	b.field(n, 3, 1, "Segments Left", "ipv6.routing.segleft", dec(b.u8(3)), dec(b.u8(3)))
	switch kind {
	case 2:
		if reserved := b.bytes(4, 4); reserved != nil {
			b.field(n, 4, 4, "Reserved", "ipv6.routing.mipv6.reserved", colonHex(reserved), colonHex(reserved))
		}
		if home := b.bytes(8, 16); home != nil {
			b.field(n, 8, 16, "Home Address", "ipv6.routing.mipv6.home_address", net.IP(home).String(), net.IP(home).String())
		}
	case 4:
		last := b.u8(4)
		b.field(n, 4, 1, "Last Entry", "ipv6.routing.srh.last_entry", dec(last), dec(last))
		b.field(n, 5, 1, "Flags", "ipv6.routing.srh.flags", hexOf(b.u8(5), 2), hexOf(b.u8(5), 2))
		if tag := b.bytes(6, 2); tag != nil {
			b.field(n, 6, 2, "Tag", "ipv6.routing.srh.tag", colonHex(tag), colonHex(tag))
		}
		// The segment list holds the addresses of last + 1 entries; whatever follows it is not decoded here.
		for i := 0; i <= int(last) && 8+(i+1)*16 <= len(b.buf); i++ {
			address := net.IP(b.buf[8+i*16 : 8+(i+1)*16]).String()
			b.field(n, 8+i*16, 16, "Address", "ipv6.routing.srh.addr", address, address)
		}
		// The list holds last + 1 addresses; a header that ends earlier is reported.
		if 8+(int(last)+1)*16 > len(b.buf) {
			b.fail(8, "a segment list of %d byte(s) does not fit into the %d bytes left", (int(last)+1)*16, max(len(b.buf)-8, 0))
		}
	default:
		if data := b.bytes(4, len(b.buf)-4); len(data) > 0 {
			b.field(n, 4, len(data), "Type-Specific Data", "ipv6.routing.unknown_data", colonHex(data), colonHex(data))
		}
	}
}

func decodeFragment(b *builder) {
	if !b.has(0, 8) {
		return
	}
	n := b.node
	next := b.u8(0)
	b.field(n, 0, 1, "Next header", "ipv6.fraghdr.nxt", dec(next), named(ipProtocols, next, dec(next)))
	b.field(n, 1, 1, "Reserved octet", "ipv6.fraghdr.reserved_octet", hexOf(b.u8(1), 2), hexOf(b.u8(1), 2))
	// The offset counts 8-byte blocks on the wire; Wireshark's field keeps them and its line adds the bytes.
	word := b.u16(2)
	offset := int(word>>3) & 0x1fff
	b.field(n, 2, 2, "Offset", "ipv6.fraghdr.offset", dec(offset), fmt.Sprintf("%d (%d bytes)", offset, offset*8))
	b.field(n, 2, 2, "Reserved bits", "ipv6.fraghdr.reserved_bits", dec(word&0x0006>>1), dec(word&0x0006>>1))
	more := word&0x0001 != 0
	b.field(n, 2, 2, "More Fragments", "ipv6.fraghdr.more", bit(more), yesNo(more))
	b.field(n, 4, 4, "Identification", "ipv6.fraghdr.ident", hexOf(b.u32(4), 8), hexOf(b.u32(4), 8))
}

// routerAlerts is Wireshark's value table for the Router Alert option of a Hop-by-Hop or Destination Options header.
var routerAlerts = map[uint16]string{0: "MLD", 1: "RSVP", 2: "Active Network"}
