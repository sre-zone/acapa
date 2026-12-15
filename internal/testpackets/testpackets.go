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

package testpackets

import (
	"encoding/binary"
	"net"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// Addresses shared by every packet these helpers build.
const (
	SrcMAC = "b8:27:eb:11:22:33"
	DstMAC = "aa:bb:cc:dd:ee:ff"
	SrcIP  = "10.0.0.1"
	DstIP  = "10.0.0.2"
	SrcIP6 = "2001:db8::1"
	DstIP6 = "2001:db8::2"
)

// Build serializes layers, outermost first, with each layer's length fields set to fit the layers inside it.
func Build(ls ...gopacket.SerializableLayer) []byte {
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, ls...); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// Ethernet returns an Ethernet II header from SrcMAC to DstMAC.
func Ethernet(et layers.EthernetType) *layers.Ethernet {
	return &layers.Ethernet{SrcMAC: parseMAC(SrcMAC), DstMAC: parseMAC(DstMAC), EthernetType: et}
}

// IPv4 returns an IPv4 header from SrcIP to DstIP with TTL 64 and no options.
func IPv4(proto layers.IPProtocol) *layers.IPv4 {
	return &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: proto, SrcIP: net.ParseIP(SrcIP).To4(), DstIP: net.ParseIP(DstIP).To4()}
}

// IPv6 returns an IPv6 header from SrcIP6 to DstIP6 with hop limit 64.
func IPv6(next layers.IPProtocol) *layers.IPv6 {
	return &layers.IPv6{Version: 6, NextHeader: next, HopLimit: 64, SrcIP: net.ParseIP(SrcIP6), DstIP: net.ParseIP(DstIP6)}
}

// TCP returns a TCP header without flags and with a 65535 window.
func TCP(sport, dport uint16) *layers.TCP {
	return &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), Window: 65535}
}

// UDP returns a UDP header.
func UDP(sport, dport uint16) *layers.UDP {
	return &layers.UDP{SrcPort: layers.UDPPort(sport), DstPort: layers.UDPPort(dport)}
}

// Loopback prefixes an IP packet with the 4-byte header of the BSD loopback encapsulation. Family 2 is IPv4.
func Loopback(family uint32, ip []byte) []byte {
	head := make([]byte, 4)
	binary.LittleEndian.PutUint32(head, family)
	return append(head, ip...)
}

// SLL prefixes an IP packet with the 16-byte Linux cooked capture header.
func SLL(et layers.EthernetType, ip []byte) []byte {
	head := []byte{0, 0, 0, 1, 0, 6, 0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33, 0, 0, byte(et >> 8), byte(et)}
	return append(head, ip...)
}

// SLL2 prefixes an IP packet with the 20-byte Linux cooked capture v2 header.
func SLL2(et layers.EthernetType, ip []byte) []byte {
	head := []byte{byte(et >> 8), byte(et), 0, 0, 0, 0, 0, 1, 0, 1, 0, 6, 0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33, 0, 0}
	return append(head, ip...)
}

// HopByHop wraps an IPv6 payload in an 8-byte hop-by-hop header whose only options are padding.
func HopByHop(next layers.IPProtocol, payload []byte) []byte {
	return append([]byte{byte(next), 0, 1, 1, 1, 1, 1, 1}, payload...)
}

func parseMAC(s string) net.HardwareAddr {
	mac, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return mac
}

// ARPRequest returns an ARP request asking for 10.0.0.9, sent by SrcIP from SrcMAC.
func ARPRequest() *layers.ARP {
	return &layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4, Operation: 1,
		SourceHwAddress: []byte{0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33}, SourceProtAddress: []byte{10, 0, 0, 1},
		DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: []byte{10, 0, 0, 9}}
}

// ARPReply returns the ARP reply from 10.0.0.9 at DstMAC to SrcIP at SrcMAC.
func ARPReply() *layers.ARP {
	return &layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4, Operation: 2,
		SourceHwAddress: parseMAC(DstMAC), SourceProtAddress: []byte{10, 0, 0, 9},
		DstHwAddress: parseMAC(SrcMAC), DstProtAddress: []byte{10, 0, 0, 1}}
}

// Beacon returns an 802.11 beacon frame with three information elements, behind an 8-byte radiotap header.
func Beacon() []byte {
	radiotap := []byte{0, 0, 8, 0, 0, 0, 0, 0}
	header := []byte{0x80, 0x00, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0, 0}
	fixed := make([]byte, 12)
	ies := []byte{0, 3, 'a', 'b', 'c', 1, 4, 0x82, 0x84, 0x8b, 0x96, 3, 1, 6}
	return append(append(append(append([]byte{}, radiotap...), header...), fixed...), ies...)
}

// TLSClientHello returns one TLS handshake record carrying a minimal Client Hello without extensions.
func TLSClientHello() []byte {
	hello := []byte{0x03, 0x03}
	hello = append(hello, make([]byte, 32)...)
	hello = append(hello, 0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00, 0x00, 0x00)
	handshake := append([]byte{0x01, 0x00, 0x00, byte(len(hello))}, hello...)
	return append([]byte{0x16, 0x03, 0x01, 0x00, byte(len(handshake))}, handshake...)
}

// DNSQuery returns a standard DNS query for the A record of a dotted name such as "example.com".
func DNSQuery(id uint16, name string) []byte {
	msg := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	for _, label := range strings.Split(name, ".") {
		msg = append(append(msg, byte(len(label))), label...)
	}
	return append(msg, 0x00, 0x00, 0x01, 0x00, 0x01)
}
