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

package decode

import (
	"reflect"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestLayerSummaries(t *testing.T) {
	eth, ip6 := "eth=Src: b8:27:eb:11:22:33, Dst: aa:bb:cc:dd:ee:ff", "ipv6=Src: 2001:db8::1, Dst: 2001:db8::2"
	cases := []struct {
		name string
		data []byte
		want []string
	}{
		{"TCP over IPv4", ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!"))),
			[]string{eth, "ipv4=Src: 10.0.0.1, Dst: 10.0.0.2", "tcp=40000 → 40001 [.] Seq=0 Ack=0 Win=65535 Len=6", "data=6 byte(s)"}},
		{"VLAN tag", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeDot1Q), &layers.Dot1Q{Priority: 3, DropEligible: true, VLANIdentifier: 100, Type: layers.EthernetTypeIPv4}, testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001)),
			[]string{eth, "vlan=PRI: 3, DEI: 1, ID: 100", "ipv4=Src: 10.0.0.1, Dst: 10.0.0.2", "tcp=40000 → 40001 [.] Seq=0 Ack=0 Win=65535 Len=0", "data=2 byte(s)"}},
		{"ARP request", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()),
			[]string{eth, "arp=Who has 10.0.0.9? Tell 10.0.0.1", "data=18 byte(s)"}},
		{"UDP over IPv6", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi!"))),
			[]string{eth, ip6, "udp=40000 → 40001 Len=3", "data=3 byte(s)"}},
		{"IPv4 fragment", func() []byte {
			ip := testpackets.IPv4(layers.IPProtocolUDP)
			ip.Flags, ip.FragOffset, ip.Id = layers.IPv4MoreFragments, 185, 0x1a2b
			return ethernet(ip, gopacket.Payload(make([]byte, 100)))
		}(),
			[]string{eth, "ipv4=Fragmented IP protocol (proto=UDP 17, off=1480, ID=0x1a2b)", "data=100 byte(s)"}},
		{"IPv6 fragment", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolIPv6Fragment), &layers.IPv6Fragment{NextHeader: layers.IPProtocolUDP, FragmentOffset: 185, MoreFragments: true, Identification: 0xdeadbeef}, gopacket.Payload(make([]byte, 8))),
			[]string{eth, ip6, "ipv6_frag=Fragmented IPv6 protocol (proto=UDP 17, off=1480, ID=0xdeadbeef)", "data=8 byte(s)"}},
		// The last node is the padding that makes the frame 60 bytes long; the echo data belongs to the ICMP node.
		{"ICMP echo", ethernet(testpackets.IPv4(layers.IPProtocolICMPv4), &layers.ICMPv4{TypeCode: 8 << 8, Id: 1, Seq: 256}, gopacket.Payload([]byte("ping"))),
			[]string{eth, "ipv4=Src: 10.0.0.1, Dst: 10.0.0.2", "icmp=Echo (ping) request id=0x0001 seq=256 (ttl=64)", "data=14 byte(s)"}},
		{"ICMPv6 echo", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6), &layers.ICMPv6{TypeCode: 128 << 8}, gopacket.Payload([]byte{0, 1, 0, 2, 0xaa})),
			[]string{eth, ip6, "icmpv6=Echo (ping) request id=0x0001 seq=2 (hop limit=64)"}},
		{"TCP header that could not be read", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), gopacket.Payload(make([]byte, 6))),
			[]string{eth, "ipv4=Src: 10.0.0.1, Dst: 10.0.0.2", "tcp=", "malformed=Malformed Packet: Invalid TCP header. Length 6 less than 20"}},
	}
	for _, c := range cases {
		var got []string
		for _, n := range decodeFrame(t, c.data, layers.LinkTypeEthernet).Tree.Children {
			if n.Abbr != "" && n.Abbr != "frame" {
				got = append(got, n.Abbr+"="+n.Show)
			}
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}
