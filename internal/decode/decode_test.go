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
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

var captured = time.Date(2026, 7, 29, 11, 58, 42, 123456789, time.UTC)

// want is the set of packet columns a test expects.
type want struct {
	src, dst           string
	srcMAC, dstMAC     string
	srcIP, dstIP       string
	srcPort, dstPort   int
	network, transport string
	protocol           string
	layers             []string
}

// portNumber is 0 for a packet without a port; no test uses port 0.
func portNumber(p *uint16) int {
	if p == nil {
		return 0
	}
	return int(*p)
}

// ethernet wraps layers in an Ethernet II header from SrcMAC to DstMAC.
func ethernet(payload ...gopacket.SerializableLayer) []byte {
	return testpackets.Build(append([]gopacket.SerializableLayer{testpackets.Ethernet(layers.EthernetTypeIPv4)}, payload...)...)
}

func decodeFrame(t *testing.T, data []byte, linkType layers.LinkType) Result {
	t.Helper()
	return Packet(data, linkType, model.Frame{Seq: 1, Timestamp: captured, CapLen: len(data), WireLen: len(data)})
}

func TestPacketColumns(t *testing.T) {
	rawIP := testpackets.Build(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(1, 2))
	ethHeader := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4))[:14]
	ipHeader := testpackets.Build(testpackets.IPv4(layers.IPProtocolTCP))
	cutIP := append(append([]byte{}, ethHeader...), ipHeader[:10]...)
	cutTCP := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), gopacket.Payload(make([]byte, 6)))
	cases := []struct {
		name string
		data []byte
		link layers.LinkType
		want want
	}{
		{"TCP over IPv4", ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!"))), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 40000, 40001, "IPv4", "TCP", "TCP", []string{"eth", "ipv4", "tcp"}}},
		{"UDP over IPv6", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi!"))), layers.LinkTypeEthernet,
			want{"2001:db8::1", "2001:db8::2", testpackets.SrcMAC, testpackets.DstMAC, "2001:db8::1", "2001:db8::2", 40000, 40001, "IPv6", "UDP", "UDP", []string{"eth", "ipv6", "udp"}}},
		{"ARP request", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.9", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.9", 0, 0, "ARP", "", "ARP", []string{"eth", "arp"}}},
		{"ICMPv4 echo request", ethernet(testpackets.IPv4(layers.IPProtocolICMPv4), &layers.ICMPv4{TypeCode: 8 << 8, Id: 1, Seq: 256}, gopacket.Payload([]byte("ping!"))), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 0, 0, "IPv4", "ICMP", "ICMP", []string{"eth", "ipv4", "icmp"}}},
		{"ICMPv6 neighbor solicitation", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6), &layers.ICMPv6{TypeCode: 135 << 8}, gopacket.Payload(make([]byte, 20))), layers.LinkTypeEthernet,
			want{"2001:db8::1", "2001:db8::2", testpackets.SrcMAC, testpackets.DstMAC, "2001:db8::1", "2001:db8::2", 0, 0, "IPv6", "ICMPv6", "ICMPv6", []string{"eth", "ipv6", "icmpv6"}}},
		{"VLAN tagged TCP", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeDot1Q), &layers.Dot1Q{VLANIdentifier: 20, Type: layers.EthernetTypeIPv4}, testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001)), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 40000, 40001, "IPv4", "TCP", "TCP", []string{"eth", "vlan", "ipv4", "tcp"}}},
		{"QinQ tagged TCP", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeQinQ), &layers.Dot1Q{VLANIdentifier: 10, Type: layers.EthernetTypeQinQ}, &layers.Dot1Q{VLANIdentifier: 20, Type: layers.EthernetTypeIPv4}, testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001)), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 40000, 40001, "IPv4", "TCP", "TCP", []string{"eth", "vlan", "vlan", "ipv4", "tcp"}}},
		{"raw IP link type", rawIP, layers.LinkType(101),
			want{"10.0.0.1", "10.0.0.2", "", "", "10.0.0.1", "10.0.0.2", 1, 2, "IPv4", "TCP", "TCP", []string{"ipv4", "tcp"}}},
		{"BSD loopback link type", testpackets.Loopback(2, rawIP), layers.LinkType(0),
			want{"10.0.0.1", "10.0.0.2", "", "", "10.0.0.1", "10.0.0.2", 1, 2, "IPv4", "TCP", "TCP", []string{"null", "ipv4", "tcp"}}},
		{"Linux cooked capture", testpackets.SLL(layers.EthernetTypeIPv4, rawIP), layers.LinkType(113),
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, "", "10.0.0.1", "10.0.0.2", 1, 2, "IPv4", "TCP", "TCP", []string{"sll", "ipv4", "tcp"}}},
		{"Linux cooked capture v2", testpackets.SLL2(layers.EthernetTypeIPv4, rawIP), layers.LinkType(276),
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, "", "10.0.0.1", "10.0.0.2", 1, 2, "IPv4", "TCP", "TCP", []string{"sll2", "ipv4", "tcp"}}},
		{"TLS handshake on port 443", ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 443), gopacket.Payload(testpackets.TLSClientHello())), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 40000, 443, "IPv4", "TCP", "TLS", []string{"eth", "ipv4", "tcp", "tlsv1.2"}}},
		{"DNS query on port 53", ethernet(testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 53), gopacket.Payload(testpackets.DNSQuery(0x1234, "example.com"))), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 40000, 53, "IPv4", "UDP", "DNS", []string{"eth", "ipv4", "udp", "dns"}}},
		{"IPv4 header cut short", cutIP, layers.LinkTypeEthernet,
			// Without a readable IP address the endpoints shown are the MAC addresses.
			want{testpackets.SrcMAC, testpackets.DstMAC, testpackets.SrcMAC, testpackets.DstMAC, "", "", 0, 0, "IPv4", "", "IPv4", []string{"eth", "ipv4"}}},
		{"TCP header cut short", cutTCP, layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 0, 0, "IPv4", "TCP", "TCP", []string{"eth", "ipv4", "tcp"}}},
		{"TCP payload gopacket cannot decode", ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 53), gopacket.Payload([]byte("hello"))), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 40000, 53, "IPv4", "TCP", "TCP", []string{"eth", "ipv4", "tcp"}}},
		{"TCP payload that is not TLS on port 443", ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 443), gopacket.Payload([]byte("hello"))), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 40000, 443, "IPv4", "TCP", "TLS", []string{"eth", "ipv4", "tcp", "data"}}},
		{"IPv4 protocol without a decoder", ethernet(testpackets.IPv4(200), gopacket.Payload(make([]byte, 8))), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 0, 0, "IPv4", "", "IPv4", []string{"eth", "ipv4"}}},
		{"Ethernet type without a decoder", testpackets.Build(testpackets.Ethernet(layers.EthernetType(0x88b5)), gopacket.Payload([]byte{1, 2, 3, 4})), layers.LinkTypeEthernet,
			// Without an IP layer the endpoints shown are the MAC addresses.
			want{testpackets.SrcMAC, testpackets.DstMAC, testpackets.SrcMAC, testpackets.DstMAC, "", "", 0, 0, "", "", "Ethernet", []string{"eth"}}},
		{"frame shorter than an Ethernet header", []byte{1, 2, 3}, layers.LinkTypeEthernet,
			want{"", "", "", "", "", "", 0, 0, "", "", "Ethernet", []string{}}},
		{"link type without a decoder", rawIP, layers.LinkType(999),
			want{"", "", "", "", "", "", 0, 0, "", "", "LinkType 999", []string{}}},
		{"empty frame", nil, layers.LinkTypeEthernet,
			want{"", "", "", "", "", "", 0, 0, "", "", "Ethernet", []string{}}},
	}
	for _, c := range cases {
		p := decodeFrame(t, c.data, c.link).Packet
		got := want{p.Src, p.Dst, p.SrcMAC, p.DstMAC, p.SrcIP, p.DstIP, portNumber(p.SrcPort), portNumber(p.DstPort), p.Network, p.Transport, p.Protocol, p.Layers}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
}

func TestPacketCopiesTheFrame(t *testing.T) {
	data := ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!")))
	frame := model.Frame{Seq: 9, Timestamp: captured, CapLen: 40, WireLen: 60}
	p := Packet(data[:40], layers.LinkTypeEthernet, frame).Packet
	if p.Seq != 9 || p.CapLen != 40 || p.WireLen != 60 || p.ID != 0 || p.CaptureID != 0 {
		t.Errorf("frame fields = seq %d, %d of %d bytes, id %d, capture %d", p.Seq, p.CapLen, p.WireLen, p.ID, p.CaptureID)
	}
	if p.Timestamp != model.NewNanoTime(captured) || int64(p.TSNs) != captured.UnixNano() {
		t.Errorf("timestamp = %v, %d; want %v, %d", p.Timestamp, p.TSNs, model.NewNanoTime(captured), captured.UnixNano())
	}
}

func TestPacketIgnoresThePortsOfAHeaderItCouldNotRead(t *testing.T) {
	// gopacket still lists a layer whose header is cut off. It names the protocol, but its fields are all zero.
	cases := []struct {
		name string
		data []byte
	}{
		{"TCP", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), gopacket.Payload(make([]byte, 6)))},
		{"UDP", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), gopacket.Payload(make([]byte, 3)))},
	}
	for _, c := range cases {
		p := decodeFrame(t, c.data, layers.LinkTypeEthernet).Packet
		if p.Transport != c.name || p.Protocol != c.name {
			t.Errorf("%s: transport and protocol = %q, %q; the IP header still names them %s", c.name, p.Transport, p.Protocol, c.name)
		}
		if p.SrcPort != nil || p.DstPort != nil {
			t.Errorf("%s: ports = %d, %d; want none, there was no header to read them from", c.name, portNumber(p.SrcPort), portNumber(p.DstPort))
		}
	}
}

func TestPacketBuildsATree(t *testing.T) {
	data := ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!")))
	frame := model.Frame{Seq: 9, Timestamp: captured, CapLen: 40, WireLen: 60}
	tree := Packet(data[:40], layers.LinkTypeEthernet, frame).Tree
	if tree == nil || tree.Name != "Frame" || len(tree.Children) < 6 {
		t.Fatalf("tree = %+v; want a Frame root with its fields and layer nodes", tree)
	}
	last := tree.Children[len(tree.Children)-1]
	if last.Abbr != "malformed" || last.Offset != 34 {
		t.Errorf("last node = %s@%d; want the malformed node where the capture ends", last.Abbr, last.Offset)
	}
}

func TestLinkTypeName(t *testing.T) {
	for linkType, want := range map[layers.LinkType]string{1: "Ethernet", 101: "Raw", 113: "Linux SLL", 999: "LinkType 999"} {
		if got := LinkTypeName(linkType); got != want {
			t.Errorf("LinkTypeName(%d) = %q, want %q", linkType, got, want)
		}
	}
}
