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
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestICMPv6(t *testing.T) {
	// The original datagram an error message carries back: an IPv6 header and a UDP header.
	inner := testpackets.Build(testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(40000, 40001))
	mac, _ := net.ParseMAC(testpackets.SrcMAC)
	prefix := layers.ICMPv6Option{Type: layers.ICMPv6OptPrefixInfo, Data: append([]byte{64, 0xc0, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x00, 0x00, 0x00}, net.ParseIP("2001:db8:1::").To16()...)}
	mtu := layers.ICMPv6Option{Type: layers.ICMPv6OptMTU, Data: []byte{0, 0, 0x00, 0x00, 0x05, 0xdc}}
	// gopacket prepends every option it serializes, so the options appear on the wire in the reverse of this order.
	raOptions := []layers.ICMPv6Option{mtu, prefix}
	solicit := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
		&layers.ICMPv6{TypeCode: 135 << 8, Checksum: 0x3c3c}, &layers.ICMPv6NeighborSolicitation{TargetAddress: net.ParseIP("fe80::1")})
	solicit = append(solicit, []byte{1, 3}...)
	solicit = append(solicit, mac...)
	solicit[19] = 32 // the option went in by hand, so the IPv6 payload length needs the 8 extra bytes counted
	// gopacket rejects an option of a length it cannot read itself, so only the 4-byte header reaches the decoder.
	eui64 := net.HardwareAddr{0x52, 0x54, 0x00, 0xff, 0xfe, 0x12, 0x34, 0x56}
	routes := []layers.ICMPv6Option{
		{Type: 25, Data: append([]byte{0, 0, 0, 0, 0x0e, 0x10}, net.ParseIP("2001:db8::53").To16()...)},
		{Type: 24, Data: append([]byte{32, 0x18, 0, 0, 0x07, 0x08}, net.ParseIP("2001:db8::").To16()...)},
		{Type: 24, Data: append([]byte{64, 0x08, 0xff, 0xff, 0xff, 0xff}, make([]byte, 8)...)},
	}
	extension := []layers.ICMPv6Option{{Type: layers.ICMPv6OptSourceAddress, Data: mac}, {Type: 26, Data: make([]byte, 6)}}
	checkGolden(t, "icmpv6.json", []goldenCase{
		{"Echo request", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 128 << 8, Checksum: 0x8c9b}, &layers.ICMPv6Echo{Identifier: 1, SeqNumber: 1}, gopacket.Payload([]byte("hello"))), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Echo reply", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 129 << 8, Checksum: 0x8d9b}, &layers.ICMPv6Echo{Identifier: 1, SeqNumber: 1}, gopacket.Payload([]byte("hello"))), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Destination unreachable", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 0x0104, Checksum: 0x2121}, gopacket.Payload(append([]byte{6, 0, 0, 0}, inner...))), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Packet Too Big", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 2 << 8, Checksum: 0x0e88}, gopacket.Payload(append([]byte{0, 0, 0x05, 0xdc}, inner...))), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Time exceeded", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 3 << 8, Checksum: 0x3131}, gopacket.Payload(append(make([]byte, 4), inner...))), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Parameter problem", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 4 << 8, Checksum: 0x4040}, gopacket.Payload(append([]byte{0, 0, 0, 40}, inner...))), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Router solicitation", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 133 << 8, Checksum: 0x8c9b}, &layers.ICMPv6RouterSolicitation{}), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Router solicitation with an option that has no decoder of its own, then a source link-layer address option", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6),
			testpackets.IPv6(layers.IPProtocolICMPv6), &layers.ICMPv6{TypeCode: 133 << 8, Checksum: 0x8d9b},
			&layers.ICMPv6RouterSolicitation{Options: extension}), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Router advertisement with options", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 134 << 8, Checksum: 0x2f2f}, &layers.ICMPv6RouterAdvertisement{HopLimit: 64, Flags: 0xc8, RouterLifetime: 1800, ReachableTime: 60000, RetransTimer: 0, Options: raOptions}), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Neighbor solicitation with a source link-layer address option", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 135 << 8, Checksum: 0x3c3c}, &layers.ICMPv6NeighborSolicitation{TargetAddress: net.ParseIP("fe80::1"), Options: []layers.ICMPv6Option{{Type: layers.ICMPv6OptSourceAddress, Data: mac}}}), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Router advertisement with route information and RDNSS options", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6),
			testpackets.IPv6(layers.IPProtocolICMPv6), &layers.ICMPv6{TypeCode: 134 << 8, Checksum: 0x6a6a},
			&layers.ICMPv6RouterAdvertisement{HopLimit: 64, RouterLifetime: 0, ReachableTime: 0, RetransTimer: 0, Options: routes}), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Neighbor solicitation with an EUI-64 source link-layer address option", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6),
			testpackets.IPv6(layers.IPProtocolICMPv6), &layers.ICMPv6{TypeCode: 135 << 8, Checksum: 0x3d3d},
			&layers.ICMPv6NeighborSolicitation{TargetAddress: net.ParseIP("fe80::1"), Options: []layers.ICMPv6Option{
				{Type: layers.ICMPv6OptSourceAddress, Data: append(append([]byte{}, eui64...), make([]byte, 6)...)}}}),
			layers.LinkTypeEthernet, "icmpv6", 0},
		{"Neighbor advertisement", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 136 << 8, Checksum: 0x4b4b}, &layers.ICMPv6NeighborAdvertisement{Flags: 0xe0, TargetAddress: net.ParseIP("fe80::2")}), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Redirect with a target link-layer address option", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 137 << 8, Checksum: 0x5a5a}, &layers.ICMPv6Redirect{TargetAddress: net.ParseIP("fe80::9"), DestinationAddress: net.ParseIP("2001:db8::9"), Options: []layers.ICMPv6Option{{Type: layers.ICMPv6OptTargetAddress, Data: mac}}}), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Redirect carrying a redirected IPv6 header", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 137 << 8, Checksum: 0x5b5b}, &layers.ICMPv6Redirect{TargetAddress: net.ParseIP("fe80::9"), DestinationAddress: net.ParseIP("2001:db8::9"), Options: []layers.ICMPv6Option{{Type: layers.ICMPv6OptRedirectedHeader, Data: append(make([]byte, 6), inner[:40]...)}}}), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Redirect carrying a redirected packet that is not IPv6", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 137 << 8, Checksum: 0x5c5c}, &layers.ICMPv6Redirect{TargetAddress: net.ParseIP("fe80::9"), DestinationAddress: net.ParseIP("2001:db8::9"), Options: []layers.ICMPv6Option{{Type: layers.ICMPv6OptRedirectedHeader, Data: append(make([]byte, 6), 0x45, 1, 2, 3, 4, 5, 6, 7)}}}), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Unknown type", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 222<<8 | 5, Checksum: 0x6969}, gopacket.Payload([]byte{1, 2, 3, 4})), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Neighbor solicitation with an option whose length runs past the message", solicit, layers.LinkTypeEthernet, "icmpv6", 0},
		{"Destination unreachable with a truncated embedded packet", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 0x0104, Checksum: 0x2121}, gopacket.Payload(append([]byte{6, 0, 0, 0}, inner[:16]...))), layers.LinkTypeEthernet, "icmpv6", 0},
	})
}
