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
	"net"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

func init() {
	decoders[layers.LayerTypeLinuxSLL] = decodeLinuxSLL
	decoders[layers.LayerTypeLinuxSLL2] = decodeLinuxSLL2
	decoders[layers.LayerTypeLoopback] = decodeLoopback
}

var sllPacketTypes = map[uint16]string{
	0: "Unicast to us", 1: "Broadcast", 2: "Multicast", 3: "Unicast to another host", 4: "Sent by us",
}

var sllLTypes = map[uint16]string{
	0x0001: "Raw 802.3", 0x0003: "Ethernet", 0x0004: "802.2 LLC", 0x0007: "PPP (HDLC)", 0x000c: "CAN",
	0x000d: "CAN FD", 0x0017: "IrDA LAP", 0x00f5: "ISI", 0x00f6: "IEEE 802.15.4", 0x00fa: "MCTP",
}

var loopbackFamilies = map[uint32]string{
	2: "IP", 7: "OSI", 16: "Appletalk", 23: "Netware IPX/SPX", 24: "IPv6", 28: "IPv6", 30: "IPv6",
}

func decodeLinuxSLL(b *builder) {
	if !b.has(0, 16) {
		return
	}
	n := b.node
	pktType := b.u16(0)
	b.field(n, 0, 2, "Packet type", "sll.pkttype", dec(pktType), named(sllPacketTypes, pktType, dec(pktType)))
	hatype := b.u16(2)
	b.field(n, 2, 2, "Link-layer address type", "sll.hatype", dec(hatype), named(arpHwTypes, hatype, dec(hatype)))
	halen := int(b.u16(4))
	b.field(n, 4, 2, "Link-layer address length", "sll.halen", dec(b.u16(4)), dec(b.u16(4)))
	sllAddress(b, n, 6, halen)
	sllProtocol(b, n, 14, hatype)
}

func decodeLinuxSLL2(b *builder) {
	if !b.has(0, 20) {
		return
	}
	n := b.node
	hatype := b.u16(8)
	sllProtocol(b, n, 0, hatype)
	reserved := colonHex(b.bytes(2, 2))
	b.field(n, 2, 2, "Reserved", "sll.reserved", reserved, reserved)
	ifindex := b.u32(4)
	b.field(n, 4, 4, "Interface index", "sll.ifindex", dec(ifindex), dec(ifindex))
	b.field(n, 8, 2, "Link-layer address type", "sll.hatype", dec(hatype), named(arpHwTypes, hatype, dec(hatype)))
	pktType := uint16(b.u8(10))
	b.field(n, 10, 1, "Packet type", "sll.pkttype", dec(pktType), named(sllPacketTypes, pktType, dec(pktType)))
	halen := int(b.u8(11))
	b.field(n, 11, 1, "Link-layer address length", "sll.halen", dec(b.u8(11)), dec(b.u8(11)))
	sllAddress(b, n, 12, halen)
}

// sllAddress adds the Source field for a link-layer address of halen bytes at at, and the Unused bytes that follow
// within the fixed 8-byte address window.
func sllAddress(b *builder, n *model.Node, at, halen int) {
	switch {
	case halen == 0:
	case halen == 4:
		addr := net.IP(b.bytes(at, 4)).String()
		b.field(n, at, 4, "Source", "sll.src.ipv4", addr, addr)
	case halen == 6:
		mac := net.HardwareAddr(b.bytes(at, 6)).String()
		b.field(n, at, 6, "Source", "sll.src.eth", mac, mac)
	default:
		// The address field is 8 bytes wide; Wireshark shows 8 bytes of a longer address too.
		size := min(halen, 8)
		raw := b.bytes(at, size)
		b.field(n, at, size, "Source", "sll.src.other", colonHex(raw), colonHex(raw))
	}
	if halen < 8 {
		raw := b.bytes(at+halen, 8-halen)
		b.field(n, at+halen, 8-halen, "Unused", "sll.unused", colonHex(raw), colonHex(raw))
	}
}

// sllProtocol adds the Protocol field at at: a Linux internal protocol type when the value is small, a GRE protocol
// type for the GRE hardware types, and an EtherType otherwise.
func sllProtocol(b *builder, n *model.Node, at int, hatype uint16) {
	t := b.u16(at)
	switch {
	case t <= 1536:
		b.field(n, at, 2, "Protocol", "sll.ltype", hexOf(t, 4), named(sllLTypes, t, hexOf(t, 4)))
	case hatype == 778 || hatype == 823:
		b.field(n, at, 2, "Protocol", "sll.gretype", hexOf(t, 4), etherType(t))
	default:
		b.field(n, at, 2, "Protocol", "sll.etype", hexOf(t, 4), etherType(t))
	}
}

func decodeLoopback(b *builder) {
	if !b.has(0, 4) {
		return
	}
	n := b.node
	// The family word is host byte order; gopacket reads it big-endian when the first two bytes are zero.
	family := uint32(b.buf[0]) | uint32(b.buf[1])<<8 | uint32(b.buf[2])<<16 | uint32(b.buf[3])<<24
	if b.buf[0] == 0 && b.buf[1] == 0 {
		family = b.u32(0)
	}
	b.field(n, 0, 4, "Family", "null.family", dec(family), named(loopbackFamilies, family, dec(family)))
}
