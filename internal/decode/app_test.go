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

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func appTCP(sport, dport uint16, payload []byte) []byte {
	return ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(sport, dport), gopacket.Payload(payload))
}

func appUDP(sport, dport uint16, payload []byte) []byte {
	return ethernet(testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(sport, dport), gopacket.Payload(payload))
}

// nodeWithAbbr returns the first node of the tree that has the given abbreviation.
func nodeWithAbbr(n *model.Node, abbr string) *model.Node {
	if n.Abbr == abbr {
		return n
	}
	for _, c := range n.Children {
		if found := nodeWithAbbr(c, abbr); found != nil {
			return found
		}
	}
	return nil
}

func TestApplicationProtocols(t *testing.T) {
	query := testpackets.DNSQuery(0x1234, "example.com")
	response := append([]byte{}, query...)
	response[2], response[3] = 0x81, 0x83
	overTCP := append([]byte{0, byte(len(query))}, query...)
	cases := []struct {
		name     string
		data     []byte
		protocol string
		layers   []string
		info     string
		// node is the protocol node of the tree that shows the Info; show is what it shows, when that is not the Info.
		node string
		show *string
	}{
		{"DNS query", appUDP(40000, 53, query), "DNS", []string{"eth", "ipv4", "udp", "dns"}, "Standard query 0x1234 A example.com", "dns", nil},
		{"DNS response", appUDP(53, 40000, response), "DNS", []string{"eth", "ipv4", "udp", "dns"}, "Standard query response 0x1234 No such name A example.com", "dns", nil},
		{"DNS query over TCP", appTCP(40000, 53, overTCP), "DNS", []string{"eth", "ipv4", "tcp", "dns"}, "Standard query 0x1234 A example.com", "dns", nil},
		{"mDNS query", appUDP(5353, 5353, testpackets.DNSQuery(0, "printer.local")), "mDNS", []string{"eth", "ipv4", "udp", "mdns"},
			"Standard query 0x0000 A printer.local, \"QM\" question", "mdns", nil},
		{"HTTP request", appTCP(40000, 80, []byte("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")), "HTTP", []string{"eth", "ipv4", "tcp", "http"},
			"GET /index.html HTTP/1.1", "http", nil},
		{"HTTP response", appTCP(80, 40000, []byte("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\n")), "HTTP", []string{"eth", "ipv4", "tcp", "http"},
			"HTTP/1.1 404 Not Found (text/plain)", "http", nil},
		{"TLS Client Hello", appTCP(40000, 443, testpackets.TLSClientHello()), "TLS", []string{"eth", "ipv4", "tcp", "tlsv1.2"}, "Client Hello", "tls", nil},
		{"TLS records", appTCP(40000, 443, []byte{20, 3, 3, 0, 1, 1, 21, 3, 3, 0, 2, 1, 0}), "TLS", []string{"eth", "ipv4", "tcp", "tlsv1.2"},
			"Change Cipher Spec, Alert (Level: Warning, Description: Close Notify)", "tls", nil},
		// A record the end of the segment cuts says nothing in the Info column, which falls back to the TCP line.
		{"TLS record cut by the end of the segment", appTCP(40000, 443, []byte{22, 3, 3, 1, 44, 0, 0}), "TLS", []string{"eth", "ipv4", "tcp", "tlsv1.2"},
			"40000 → 443 [.] Seq=0 Ack=0 Win=65535 Len=7", "tls", ptr("")},
		{"bytes that are not TLS on port 443", appTCP(40000, 443, []byte("hello")), "TLS", []string{"eth", "ipv4", "tcp", "data"}, "Unknown Record", "tls", nil},
		{"the middle of an HTTP message on port 80", appTCP(40000, 80, []byte("the middle of a message")), "TCP", []string{"eth", "ipv4", "tcp"},
			"40000 → 80 [.] Seq=0 Ack=0 Win=65535 Len=23", "", nil},
		{"an HTTP request on another port", appTCP(40000, 8080, []byte("GET / HTTP/1.1\r\n\r\n")), "TCP", []string{"eth", "ipv4", "tcp"},
			"40000 → 8080 [.] Seq=0 Ack=0 Win=65535 Len=18", "", nil},
		{"a DNS query on another port", appUDP(40000, 5354, query), "UDP", []string{"eth", "ipv4", "udp"}, "40000 → 5354 Len=29", "", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := decodeFrame(t, c.data, layers.LinkTypeEthernet)
			if res.Packet.Protocol != c.protocol {
				t.Errorf("protocol = %q, want %q", res.Packet.Protocol, c.protocol)
			}
			if !reflect.DeepEqual(res.Packet.Layers, c.layers) {
				t.Errorf("layers = %v, want %v", res.Packet.Layers, c.layers)
			}
			if res.Packet.Info != c.info {
				t.Errorf("info = %q, want %q", res.Packet.Info, c.info)
			}
			if c.node == "" {
				return
			}
			node := nodeWithAbbr(res.Tree, c.node)
			if node == nil {
				t.Fatalf("the tree has no %s node", c.node)
			}
			want := res.Packet.Info
			if c.show != nil {
				want = *c.show
			}
			if node.Show != want {
				t.Errorf("the %s node shows %q, want %q", c.node, node.Show, want)
			}
		})
	}
}

func ptr(s string) *string { return &s }
