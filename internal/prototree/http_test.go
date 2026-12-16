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
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

// httpText turns the lines of s into an HTTP message: every line ends with CR LF.
func httpText(s string) []byte {
	return []byte(strings.ReplaceAll(s, "\n", "\r\n"))
}

func httpOverTCP(sport, dport uint16, message []byte) []byte {
	return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(sport, dport), gopacket.Payload(message))
}

func TestHTTP(t *testing.T) {
	checkGolden(t, "http.json", []goldenCase{
		{"Request without a body", httpOverTCP(40000, 80, httpText(`GET /index.html HTTP/1.1
Host: example.com
User-Agent: curl/8.5.0
Accept: */*

`)), layers.LinkTypeEthernet, "http", 0},
		{"Request with a body", httpOverTCP(40000, 80, httpText(`POST /api/items HTTP/1.1
Host: example.com
Content-Type: application/json
Content-Length: 13

{"a":1,"b":2}`)), layers.LinkTypeEthernet, "http", 0},
		{"Response with a body", httpOverTCP(80, 40000, httpText(`HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Length: 13
Connection: keep-alive

<html></html>`)), layers.LinkTypeEthernet, "http", 0},
		{"Response without a phrase", httpOverTCP(80, 40000, httpText(`HTTP/1.1 204

`)), layers.LinkTypeEthernet, "http", 0},
		{"Request with an unknown header and a folded header", httpOverTCP(40000, 80, httpText(`GET / HTTP/1.1
X-Trace-Id: abc
X-Folded: one
 two
Host: example.com

`)), layers.LinkTypeEthernet, "http", 0},
		{"Request whose headers end where the segment ends", httpOverTCP(40000, 80, httpText(`GET / HTTP/1.1
Host: example.com`)), layers.LinkTypeEthernet, "http", 0},
		{"Response cut inside a header line", httpOverTCP(80, 40000, httpText(`HTTP/1.1 200 OK
Content-Type: text/ht`)), layers.LinkTypeEthernet, "http", 0},
		{"Request with a line that is not a header", httpOverTCP(40000, 80, httpText(`GET / HTTP/1.1
Host: example.com
nonsense

`)), layers.LinkTypeEthernet, "http", 0},
		{"Request over IPv6", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolTCP), testpackets.TCP(40000, 80),
			gopacket.Payload([]byte("OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n"))), layers.LinkTypeEthernet, "http", 0},
	})
}

func TestHTTPStaysDataWhenTheSegmentDoesNotStartAMessage(t *testing.T) {
	for _, c := range []struct {
		name         string
		sport, dport uint16
		payload      string
	}{
		{"a request line the segment cuts", 40000, 80, "GET /index.html HTTP/1."},
		{"a method Wireshark does not know", 40000, 80, "FOO / HTTP/1.1\r\n\r\n"},
		{"a status code of two digits", 80, 40000, "HTTP/1.1 20 OK\r\n\r\n"},
		{"a status code of four digits", 80, 40000, "HTTP/1.1 2000 OK\r\n\r\n"},
		{"a status code that is not a number", 80, 40000, "HTTP/1.1 2O0 OK\r\n\r\n"},
		{"a request without a target", 40000, 80, "GET  HTTP/1.1\r\n\r\n"},
		{"a request without a version", 40000, 80, "GET / \r\n\r\n"},
		{"a request with a version of two digits", 40000, 80, "GET / HTTP/1.10\r\n\r\n"},
		{"the middle of a message", 40000, 80, "the middle of a message\r\n"},
		{"a request on another port", 40000, 8080, "GET / HTTP/1.1\r\n\r\n"},
		{"a response on another port", 8000, 40000, "HTTP/1.1 200 OK\r\n\r\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			data := httpOverTCP(c.sport, c.dport, []byte(c.payload))
			root := Build(data, frameOf(data), decode(data, layers.LinkTypeEthernet), nil)
			want := []string{"eth@0+14", "ipv4@14+20", "tcp@34+20", fmt.Sprintf("data@54+%d", len(c.payload))}
			if got := outline(root); !reflect.DeepEqual(got, want) {
				t.Errorf("outline = %v, want %v", got, want)
			}
		})
	}
}
