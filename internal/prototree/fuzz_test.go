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
	"encoding/json"
	"fmt"
	"sort"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func FuzzDecoders(f *testing.F) {
	var types []gopacket.LayerType
	for t := range decoders {
		types = append(types, t)
	}
	sort.Slice(types, func(i, j int) bool { return types[i].String() < types[j].String() })
	at := map[gopacket.LayerType]uint8{}
	for i, t := range types {
		at[t] = uint8(i)
	}

	// Every header of the seed frames is a seed for the decoder that reads it.
	rawIP := testpackets.Build(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(1, 2))
	ip6 := testpackets.Build(testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(40000, 40001))
	syn := &layers.TCP{SrcPort: 40000, DstPort: 40001, SYN: true, Options: []layers.TCPOption{
		{OptionType: layers.TCPOptionKindMSS, OptionData: []byte{5, 0xb4}}, {OptionType: layers.TCPOptionKindNop},
		{OptionType: layers.TCPOptionKindSACKPermitted}, {OptionType: layers.TCPOptionKindTimestamps, OptionData: []byte{0, 0, 0, 5, 0, 0, 0, 0}},
	}}
	frames := []struct {
		data []byte
		link layers.LinkType
	}{
		{testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), syn, gopacket.Payload([]byte("hello!"))), layers.LinkTypeEthernet},
		{testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi"))), layers.LinkTypeEthernet},
		{testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()), layers.LinkTypeEthernet},
		{testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolIPv6HopByHop), gopacket.Payload(testpackets.HopByHop(layers.IPProtocolUDP, ip6))), layers.LinkTypeEthernet},
		{testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolICMPv4), &layers.ICMPv4{TypeCode: 8 << 8, Id: 1, Seq: 2}, gopacket.Payload([]byte("ping"))), layers.LinkTypeEthernet},
		{testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6), &layers.ICMPv6{TypeCode: 135 << 8}, gopacket.Payload(make([]byte, 20))), layers.LinkTypeEthernet},
		{testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolIPv6Fragment), &layers.IPv6Fragment{NextHeader: layers.IPProtocolUDP, FragmentOffset: 185, MoreFragments: true}, gopacket.Payload(make([]byte, 8))), layers.LinkTypeEthernet},
		{testpackets.SLL(layers.EthernetTypeIPv4, rawIP), layers.LinkType(113)},
		{testpackets.SLL2(layers.EthernetTypeIPv4, rawIP), layers.LinkType(276)},
		{testpackets.Loopback(2, rawIP), layers.LinkType(0)},
		{testpackets.Beacon(), layers.LinkType(127)},
		// The application protocols: their layers are seeds for the decoders that read them.
		{dnsOverUDP(40000, 53, testpackets.DNSQuery(0x1234, "example.com")), layers.LinkTypeEthernet},
		{dnsOverUDP(40000, 53, dnsWireMessage(0x1a2b, 0x8180, [][]byte{dnsWireQuestion("www.example.com", 1, 1)},
			[][]byte{dnsWireRecord("example.com", 5, 1, 300, dnsWireName("www.example.com"))}, nil, nil)), layers.LinkTypeEthernet},
		{dnsOverUDP(5353, 5353, testpackets.DNSQuery(0, "printer.local")), layers.LinkTypeEthernet},
		{httpOverTCP(40000, 80, httpText("GET / HTTP/1.1\nHost: example.com\n\n")), layers.LinkTypeEthernet},
		{httpOverTCP(80, 40000, httpText("HTTP/1.1 200 OK\nContent-Type: text/html\n\nhi")), layers.LinkTypeEthernet},
		{tlsOverTCP(40000, 443, tlsRecord(22, 0x0303, tlsHandshake(1, tlsClientHello(0x0303, 1700000000, nil, []uint16{0x1301, 0xc02f}, []byte{0}, tlsExtensions(
			tlsExt(0, append(append(be16(14), 0), append(be16(11), "example.com"...)...)),
			tlsALPN("h2", "http/1.1"),
			tlsExt(10, be16(6, 0x001d, 0x0017, 0x3a3a)),
			tlsExt(43, append([]byte{6}, be16(0x0304, 0x0303, 0x3a3a)...)),
			tlsExt(51, append(be16(8), append(be16(0x001d, 4), 1, 2, 3, 4)...)),
		))))), layers.LinkTypeEthernet},
		{tlsOverTCP(443, 40000, tlsRecord(22, 0x0303, tlsHandshake(2, tlsServerHello(0x0303, 1700000001, nil, 0x1301, tlsExtensions(tlsExt(43, be16(0x0304)), tlsExt(51, be16(0x001d, 4, 1, 2, 3, 4))))))),
			layers.LinkTypeEthernet},
		{tlsOverTCP(443, 40000, tlsRecord(22, 0x0303, tlsHandshake(11, append(be24(8), append(be24(5), 1, 2, 3, 4, 5)...)))), layers.LinkTypeEthernet},
		{tlsOverTCP(40000, 443, append(tlsRecord(20, 0x0303, []byte{1}), tlsRecord(21, 0x0303, []byte{1, 0})...)), layers.LinkTypeEthernet},
		{tlsOverTCP(40000, 443, append([]byte{23, 3, 3, 1, 44}, 1, 2, 3)), layers.LinkTypeEthernet},
	}
	for _, frame := range frames {
		for _, l := range decode(frame.data, frame.link) {
			if i, ok := at[l.LayerType()]; ok {
				f.Add(append(append([]byte{}, l.LayerContents()...), l.LayerPayload()...), i)
			}
		}
	}

	f.Fuzz(func(t *testing.T, header []byte, pick uint8) {
		lt := types[int(pick)%len(types)]
		b := newBuilder(&model.Node{Name: DisplayName(lt), Abbr: Abbr(lt)}, header, 0, header)
		decoders[lt](b)
		root := b.finish()
		if err := withinFrame(root, len(header)); err != nil {
			t.Fatal(err)
		}
		if _, err := json.Marshal(root); err != nil {
			t.Fatal(err)
		}
	})
}

// withinFrame fails when a node claims bytes outside the header the decoder was given, or outside its parent.
func withinFrame(n *model.Node, size int) error {
	if n.Offset < 0 || n.Length < 0 || n.Offset+n.Length > size {
		return fmt.Errorf("node %q covers %d+%d of a %d-byte header", n.Field, n.Offset, n.Length, size)
	}
	for _, c := range n.Children {
		if c.Offset < n.Offset || c.Offset+c.Length > n.Offset+n.Length {
			return fmt.Errorf("node %q (%d+%d) lies outside its parent %q (%d+%d)", c.Field, c.Offset, c.Length, n.Field, n.Offset, n.Length)
		}
		if err := withinFrame(c, size); err != nil {
			return err
		}
	}
	return nil
}
