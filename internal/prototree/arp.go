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
	decoders[layers.LayerTypeARP] = decodeARP
}

// arpHwTypes names the ARP hardware types the way Wireshark does; its table is longer.
var arpHwTypes = map[uint16]string{
	0: "NET/ROM pseudo", 1: "Ethernet", 2: "Experimental Ethernet", 3: "AX.25", 6: "IEEE 802", 7: "ARCNET",
	15: "Frame Relay DLCI", 16: "ATM", 17: "HDLC", 18: "Fibre Channel", 19: "ATM (RFC 2225)", 20: "Serial Line",
	23: "Metricom STRIP", 24: "IEEE 1394.1995", 27: "EUI-64", 32: "InfiniBand", 512: "PPP", 518: "Raw HDLC",
	519: "Raw IP", 772: "Loopback", 778: "GRE over IP", 800: "Magic type ident for TR", 801: "IEEE 802.11",
	802: "IEEE 802.11 + Prism2 header", 803: "IEEE 802.11 + radiotap header", 804: "IEEE 802.15.4",
	823: "GRE over IPv6", 824: "Netlink", 0xfffe: "zero header length",
}

var arpOpcodes = map[uint16]string{
	0: "reserved", 1: "request", 2: "reply", 3: "reverse request", 4: "reverse reply", 5: "drarp request",
	6: "drarp reply", 7: "drarp error", 8: "inverse request", 9: "inverse reply", 10: "arp nak",
	11: "mars request", 12: "mars multi", 13: "mars mserv", 14: "mars join", 15: "mars leave", 16: "mars nak",
	17: "mars unserv", 18: "mars sjoin", 19: "mars sleave", 20: "mars grouplist request", 21: "mars grouplist reply",
	22: "mars redirect map", 23: "mapos unarp", 24: "experimental 1", 25: "experimental 2", 65535: "reserved",
}

func decodeARP(b *builder) {
	if !b.has(0, 8) {
		return
	}
	n := b.node
	hwType := b.u16(0)
	b.field(n, 0, 2, "Hardware type", "arp.hw.type", dec(hwType), named(arpHwTypes, hwType, dec(hwType)))
	protoType := b.u16(2)
	b.field(n, 2, 2, "Protocol type", "arp.proto.type", hexOf(protoType, 4), etherType(protoType))
	hln := int(b.u8(4))
	b.field(n, 4, 1, "Hardware size", "arp.hw.size", dec(b.u8(4)), dec(b.u8(4)))
	pln := int(b.u8(5))
	b.field(n, 5, 1, "Protocol size", "arp.proto.size", dec(b.u8(5)), dec(b.u8(5)))
	op := b.u16(6)
	b.field(n, 6, 2, "Opcode", "arp.opcode", dec(op), named(arpOpcodes, op, dec(op)))
	if !b.has(8, 2*hln+2*pln) {
		return
	}
	etherAddr := hwType == 1 || hwType == 6
	ipAddr := (protoType == 0x0800 || protoType == 0xcc) && pln == 4
	arpHardwareAddress(b, n, 8, hln, etherAddr, "Sender", "src")
	arpProtocolAddress(b, n, 8+hln, pln, ipAddr, "Sender", "src")
	arpHardwareAddress(b, n, 8+hln+pln, hln, etherAddr, "Target", "dst")
	arpProtocolAddress(b, n, 8+2*hln+pln, pln, ipAddr, "Target", "dst")
}

func arpHardwareAddress(b *builder, n *model.Node, at, size int, ether bool, side, dir string) {
	if size == 0 {
		return
	}
	if ether && size == 6 {
		mac := net.HardwareAddr(b.bytes(at, size)).String()
		b.field(n, at, size, side+" MAC address", "arp."+dir+".hw_mac", mac, mac)
		return
	}
	raw := b.bytes(at, size)
	b.field(n, at, size, side+" hardware address", "arp."+dir+".hw", colonHex(raw), colonHex(raw))
}

func arpProtocolAddress(b *builder, n *model.Node, at, size int, ip bool, side, dir string) {
	if size == 0 {
		return
	}
	if ip {
		addr := net.IP(b.bytes(at, size)).String()
		b.field(n, at, size, side+" IP address", "arp."+dir+".proto_ipv4", addr, addr)
		return
	}
	raw := b.bytes(at, size)
	b.field(n, at, size, side+" protocol address", "arp."+dir+".proto", colonHex(raw), colonHex(raw))
}
