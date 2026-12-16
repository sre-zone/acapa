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
	"encoding/json"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func FuzzPacket(f *testing.F) {
	raw := testpackets.Build(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(1, 2))
	seeds := [][]byte{
		nil,
		raw,
		ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 443), gopacket.Payload(testpackets.TLSClientHello())),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6), &layers.ICMPv6{TypeCode: 128 << 8}, gopacket.Payload([]byte{0, 1, 0, 2})),
		testpackets.Beacon(),
		appUDP(40000, 53, testpackets.DNSQuery(0x1234, "example.com")),
		appTCP(40000, 53, append([]byte{0, 29}, testpackets.DNSQuery(0x1234, "example.com")...)),
		appUDP(5353, 5353, testpackets.DNSQuery(0, "printer.local")),
		appTCP(40000, 80, []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")),
		appTCP(80, 40000, []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nhi")),
		appTCP(40000, 443, []byte{20, 3, 3, 0, 1, 1, 21, 3, 3, 0, 2, 1, 0}),
		appTCP(40000, 443, []byte{22, 3, 3, 1, 44, 0, 0}),
	}
	for _, linkType := range []uint32{0, 1, 101, 105, 113, 127, 276, 999} {
		for _, seed := range seeds {
			f.Add(seed, linkType)
		}
	}
	f.Fuzz(func(t *testing.T, data []byte, linkType uint32) {
		// A wire length that differs from the captured one now and then exercises truncated frames.
		frame := model.Frame{Seq: 1, Timestamp: time.Unix(0, int64(len(data))), CapLen: len(data), WireLen: len(data) + len(data)%97}
		res := Packet(data, layers.LinkType(linkType%300), frame)
		if res.Tree == nil {
			t.Fatal("no tree")
		}
		checkRanges(t, res.Tree, len(data))
		if _, err := json.Marshal(res.Tree); err != nil {
			t.Fatalf("the tree does not serialize: %v", err)
		}
		if _, err := json.Marshal(res.Packet); err != nil {
			t.Fatalf("the columns do not serialize: %v", err)
		}
	})
}

// checkRanges fails when a node claims bytes outside the captured frame, which would break the hex view.
func checkRanges(t *testing.T, n *model.Node, size int) {
	t.Helper()
	if n.Offset < 0 || n.Offset+n.Length > size {
		t.Fatalf("node %s covers %d+%d of a %d-byte frame", n.Abbr, n.Offset, n.Length, size)
	}
	for _, c := range n.Children {
		checkRanges(t, c, size)
	}
}

func BenchmarkPacket(b *testing.B) {
	cases := []struct {
		name string
		data []byte
	}{
		{"tcp", ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!")))},
		{"tls", ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 443), gopacket.Payload(testpackets.TLSClientHello()))},
		{"arp", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest())},
	}
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			frame := model.Frame{Seq: 1, Timestamp: captured, CapLen: len(c.data), WireLen: len(c.data)}
			b.ReportAllocs()
			b.SetBytes(int64(len(c.data)))
			for i := 0; i < b.N; i++ {
				Packet(c.data, layers.LinkTypeEthernet, frame)
			}
		})
	}
}
