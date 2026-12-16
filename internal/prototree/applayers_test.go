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
	"bytes"
	"reflect"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func applayersTCP(sport, dport uint16, payload []byte) []byte {
	return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(sport, dport), gopacket.Payload(payload))
}

func applayersUDP(sport, dport uint16, payload []byte) []byte {
	return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(sport, dport), gopacket.Payload(payload))
}

func TestApplicationLayersTurnsPayloadsIntoProtocols(t *testing.T) {
	eth, ip4, tcp, udp, payload := layers.LayerTypeEthernet, layers.LayerTypeIPv4, layers.LayerTypeTCP, layers.LayerTypeUDP, gopacket.LayerTypePayload
	hello := testpackets.TLSClientHello()
	cut := []byte{23, 3, 3, 0, 200, 1, 2, 3}
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	response := []byte("HTTP/1.1 200 OK\r\n\r\n")
	notTLS := []byte("hello")
	cases := []struct {
		name string
		data []byte
		want []gopacket.LayerType
		// own is what the last layer is expected to hold when it is one of this package's own layers.
		own []byte
	}{
		{"mDNS to port 5353", applayersUDP(40000, 5353, testpackets.DNSQuery(0, "printer.local")), []gopacket.LayerType{eth, ip4, udp, LayerTypeMDNS}, testpackets.DNSQuery(0, "printer.local")},
		{"mDNS from port 5353", applayersUDP(5353, 40000, testpackets.DNSQuery(0, "printer.local")), []gopacket.LayerType{eth, ip4, udp, LayerTypeMDNS}, testpackets.DNSQuery(0, "printer.local")},
		{"DNS on port 53 stays gopacket's", applayersUDP(40000, 53, testpackets.DNSQuery(0x1234, "example.com")), []gopacket.LayerType{eth, ip4, udp, layers.LayerTypeDNS}, nil},
		{"UDP payload on another port", applayersUDP(40000, 40001, []byte("hi!")), []gopacket.LayerType{eth, ip4, udp, payload}, nil},
		{"HTTP request to port 80", applayersTCP(40000, 80, request), []gopacket.LayerType{eth, ip4, tcp, LayerTypeHTTPRequest}, request},
		{"HTTP response from port 80", applayersTCP(80, 40000, response), []gopacket.LayerType{eth, ip4, tcp, LayerTypeHTTPResponse}, response},
		{"bytes on port 80 that do not start an HTTP message", applayersTCP(40000, 80, []byte("the middle of a message")), []gopacket.LayerType{eth, ip4, tcp, payload}, nil},
		{"an HTTP request on another port", applayersTCP(40000, 8080, request), []gopacket.LayerType{eth, ip4, tcp, payload}, nil},
		{"TLS records gopacket decodes", applayersTCP(40000, 443, hello), []gopacket.LayerType{eth, ip4, tcp, layers.LayerTypeTLS}, hello},
		{"a TLS record gopacket cannot decode", applayersTCP(40000, 443, cut), []gopacket.LayerType{eth, ip4, tcp, layers.LayerTypeTLS}, cut},
		{"bytes that are not TLS on port 443", applayersTCP(40000, 443, notTLS), []gopacket.LayerType{eth, ip4, tcp, layers.LayerTypeTLS}, notTLS},
		{"TCP payload on a port of no application", applayersTCP(40000, 40001, []byte("hello!")), []gopacket.LayerType{eth, ip4, tcp, payload}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ls := decode(c.data, layers.LinkTypeEthernet)
			var got []gopacket.LayerType
			for _, l := range ls {
				got = append(got, l.LayerType())
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("layers = %v, want %v", got, c.want)
			}
			if c.own == nil {
				return
			}
			if m, ok := ls[len(ls)-1].(*Message); !ok || !bytes.Equal(m.LayerContents(), c.own) {
				t.Errorf("last layer = %#v, want a layer of this package over %d bytes", ls[len(ls)-1], len(c.own))
			}
		})
	}
}

func TestNamesOfTheApplicationLayers(t *testing.T) {
	for _, c := range []struct {
		typ               gopacket.LayerType
		name, abbr, short string
	}{
		{LayerTypeMDNS, "Multicast Domain Name System", "mdns", "mDNS"},
		{LayerTypeHTTPRequest, "Hypertext Transfer Protocol", "http", "HTTP"},
		{LayerTypeHTTPResponse, "Hypertext Transfer Protocol", "http", "HTTP"},
		{layers.LayerTypeTLS, "Transport Layer Security", "tls", "TLS"},
		{layers.LayerTypeDNS, "Domain Name System", "dns", "DNS"},
	} {
		if got := DisplayName(c.typ); got != c.name {
			t.Errorf("DisplayName(%v) = %q, want %q", c.typ, got, c.name)
		}
		if got := Abbr(c.typ); got != c.abbr {
			t.Errorf("Abbr(%v) = %q, want %q", c.typ, got, c.abbr)
		}
		if got := ShortName(c.typ); got != c.short {
			t.Errorf("ShortName(%v) = %q, want %q", c.typ, got, c.short)
		}
	}
}

func TestSummaryIsTheShowOfTheTopmostApplicationLayer(t *testing.T) {
	node := func(abbr, show string) *model.Node { return &model.Node{Abbr: abbr, Show: show} }
	for _, c := range []struct {
		name string
		tree *model.Node
		want string
	}{
		{"no application layer", &model.Node{Children: []*model.Node{node("eth", ""), node("tcp", "40000 → 443 [.] Seq=0 Ack=0 Win=65535 Len=0")}}, ""},
		{"an application layer", &model.Node{Children: []*model.Node{node("tcp", "40000 → 443 [.] Seq=0 Ack=0 Win=65535 Len=52"), node("tls", "Client Hello")}}, "Client Hello"},
		{"one above undecoded bytes", &model.Node{Children: []*model.Node{node("tcp", "40000 → 80 [.] Seq=0 Ack=0 Win=65535 Len=20"), node("http", "GET / HTTP/1.1"), node("data", "2 byte(s)")}}, "GET / HTTP/1.1"},
		{"the topmost of two", &model.Node{Children: []*model.Node{node("dns", "Standard query 0x0001 A example.com"), node("tls", "Application Data")}}, "Application Data"},
		{"one that says nothing", &model.Node{Children: []*model.Node{node("tls", "")}}, ""},
	} {
		if got := Summary(c.tree); got != c.want {
			t.Errorf("%s: Summary = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestOwnSummary(t *testing.T) {
	for typ, want := range map[gopacket.LayerType]bool{
		layers.LayerTypeDNS: true, LayerTypeMDNS: true, LayerTypeHTTPRequest: true, LayerTypeHTTPResponse: true, layers.LayerTypeTLS: true,
		layers.LayerTypeTCP: false, layers.LayerTypeUDP: false, gopacket.LayerTypePayload: false,
	} {
		if got := OwnSummary(typ); got != want {
			t.Errorf("OwnSummary(%v) = %v, want %v", typ, got, want)
		}
	}
}
