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
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func layerTypes(data []byte, linkType layers.LinkType) []string {
	p := gopacket.NewPacket(data, linkType, gopacket.DecodeOptions{NoCopy: true, DecodeStreamsAsDatagrams: true})
	var names []string
	for _, l := range p.Layers() {
		names = append(names, l.LayerType().String())
	}
	return names
}

func TestBuildEthernetIPv4TCP(t *testing.T) {
	data := Build(Ethernet(layers.EthernetTypeIPv4), IPv4(layers.IPProtocolTCP), TCP(1234, 80), gopacket.Payload([]byte("hello")))
	if got := layerTypes(data, layers.LinkTypeEthernet); len(got) != 4 || got[3] != "Payload" {
		t.Errorf("layers = %v, want Ethernet, IPv4, TCP, Payload", got)
	}
	p := gopacket.NewPacket(data, layers.LinkTypeEthernet, gopacket.DecodeOptions{NoCopy: true})
	ip := p.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	tcp := p.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if ip.SrcIP.String() != SrcIP || ip.DstIP.String() != DstIP || uint16(tcp.SrcPort) != 1234 || uint16(tcp.DstPort) != 80 {
		t.Errorf("addresses = %s → %s, ports = %d → %d", ip.SrcIP, ip.DstIP, tcp.SrcPort, tcp.DstPort)
	}
}

func TestBuildIPv6UDP(t *testing.T) {
	data := Build(Ethernet(layers.EthernetTypeIPv6), IPv6(layers.IPProtocolUDP), UDP(40000, 40001), gopacket.Payload([]byte("hi")))
	p := gopacket.NewPacket(data, layers.LinkTypeEthernet, gopacket.DecodeOptions{NoCopy: true})
	ip := p.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
	if ip.SrcIP.String() != SrcIP6 || ip.DstIP.String() != DstIP6 {
		t.Errorf("addresses = %s → %s, want %s → %s", ip.SrcIP, ip.DstIP, SrcIP6, DstIP6)
	}
	if got := layerTypes(data, layers.LinkTypeEthernet); len(got) != 4 || got[3] != "Payload" {
		t.Errorf("layers = %v, want Ethernet, IPv6, UDP, Payload", got)
	}
}

func TestLinkHeaders(t *testing.T) {
	ip := Build(IPv4(layers.IPProtocolTCP), TCP(1, 2))
	cases := []struct {
		name     string
		linkType layers.LinkType
		data     []byte
		first    string
	}{
		{"BSD loopback", 0, Loopback(2, ip), "Loopback"},
		{"Linux SLL", 113, SLL(layers.EthernetTypeIPv4, ip), "Linux SLL"},
		{"Linux SLL2", 276, SLL2(layers.EthernetTypeIPv4, ip), "Linux SLL2"},
	}
	for _, c := range cases {
		got := layerTypes(c.data, c.linkType)
		if len(got) != 3 || got[0] != c.first || got[1] != "IPv4" || got[2] != "TCP" {
			t.Errorf("%s: layers = %v, want %s, IPv4, TCP", c.name, got, c.first)
		}
	}
}

func TestHopByHop(t *testing.T) {
	udp := Build(UDP(40000, 40001), gopacket.Payload([]byte("dhcp")))
	data := Build(Ethernet(layers.EthernetTypeIPv6), IPv6(layers.IPProtocolIPv6HopByHop), gopacket.Payload(HopByHop(layers.IPProtocolUDP, udp)))
	got := layerTypes(data, layers.LinkTypeEthernet)
	if len(got) != 5 || got[2] != "IPv6HopByHop" || got[3] != "UDP" {
		t.Errorf("layers = %v, want Ethernet, IPv6, IPv6HopByHop, UDP, Payload", got)
	}
}

func TestApplicationPayloads(t *testing.T) {
	hello := Build(Ethernet(layers.EthernetTypeIPv4), IPv4(layers.IPProtocolTCP), TCP(40000, 443), gopacket.Payload(TLSClientHello()))
	if got := layerTypes(hello, layers.LinkTypeEthernet); len(got) != 4 || got[3] != "TLS" {
		t.Errorf("layers of the Client Hello = %v, want Ethernet, IPv4, TCP, TLS", got)
	}
	query := Build(Ethernet(layers.EthernetTypeIPv4), IPv4(layers.IPProtocolUDP), UDP(40000, 53), gopacket.Payload(DNSQuery(0x1234, "example.com")))
	p := gopacket.NewPacket(query, layers.LinkTypeEthernet, gopacket.DecodeOptions{NoCopy: true})
	dns, ok := p.Layer(layers.LayerTypeDNS).(*layers.DNS)
	if !ok || len(dns.Questions) != 1 || string(dns.Questions[0].Name) != "example.com" || dns.ID != 0x1234 {
		t.Errorf("DNS query decodes to %+v, want one question for example.com with ID 0x1234", dns)
	}
}
