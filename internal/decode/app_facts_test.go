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
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func dnsResponse(id uint16, name string, rcode byte, ip [4]byte) []byte {
	msg := []byte{byte(id >> 8), byte(id), 0x81, rcode, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}
	// question: example.com A IN
	msg = append(msg, 0x07)
	msg = append(msg, []byte("example")...)
	msg = append(msg, 0x03)
	msg = append(msg, []byte("com")...)
	msg = append(msg, 0x00, 0x00, 0x01, 0x00, 0x01)
	// answer: pointer to question name, A, IN, TTL 60, 4-byte IP
	msg = append(msg, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04)
	msg = append(msg, ip[:]...)
	return msg
}

func TestDecodeAppFacts(t *testing.T) {
	query := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolUDP),
		testpackets.UDP(40000, 53),
		gopacket.Payload(testpackets.DNSQuery(0x1234, "example.com")),
	)
	res := decodeFrame(t, query, layers.LinkTypeEthernet)
	if res.DNS == nil {
		t.Fatal("DNS query message is nil")
	}
	if res.DNS.Seq != 1 || res.DNS.ID != 0x1234 || res.DNS.IsResponse || res.DNS.QName != "example.com" || res.DNS.QType != "A" ||
		res.DNS.SrcIP != "10.0.0.1" || res.DNS.DstIP != "10.0.0.2" {
		t.Errorf("DNS query message = %+v", res.DNS)
	}
	if res.Packet.DNSQName != "example.com" || res.Packet.DNSQType != "A" || res.HTTP != nil {
		t.Errorf("packet DNS columns = %+v", res.Packet)
	}

	response := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolUDP),
		testpackets.UDP(53, 40000),
		gopacket.Payload(dnsResponse(0x1234, "example.com", 0x83, [4]byte{93, 184, 216, 34})),
	)
	res = decodeFrame(t, response, layers.LinkTypeEthernet)
	if res.DNS == nil || !res.DNS.IsResponse || res.DNS.RCode != "NXDOMAIN" || res.DNS.QName != "example.com" ||
		len(res.DNS.Answers) != 1 || res.DNS.Answers[0] != "example.com A 93.184.216.34" {
		t.Errorf("DNS response message = %+v", res.DNS)
	}
	if res.Packet.DNSQName != "example.com" || res.Packet.DNSQType != "A" {
		t.Errorf("packet DNS response columns = %+v", res.Packet)
	}

	tcp := func(sport, dport uint16) *layers.TCP {
		v := testpackets.TCP(sport, dport)
		v.PSH, v.ACK = true, true
		return v
	}
	request := []byte("GET /x HTTP/1.1\r\nHost: example.com\r\nUser-Agent: ua\r\n\r\n")
	httpFrame := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		tcp(40000, 80),
		gopacket.Payload(request),
	)
	res = decodeFrame(t, httpFrame, layers.LinkTypeEthernet)
	if res.HTTP == nil || !res.HTTP.IsRequest || res.HTTP.Method != "GET" || res.HTTP.URI != "/x" || res.HTTP.Host != "example.com" ||
		res.HTTP.UserAgent != "ua" || res.HTTP.SrcPort == nil || *res.HTTP.SrcPort != 40000 || *res.HTTP.DstPort != 80 || res.HTTP.BodyLen != 0 {
		t.Errorf("HTTP request message = %+v", res.HTTP)
	}
	if res.Packet.HTTPMethod != "GET" || res.Packet.HTTPHost != "example.com" || res.Packet.HTTPURI != "/x" || res.Packet.HTTPStatus != 0 {
		t.Errorf("packet HTTP request columns = %+v", res.Packet)
	}
	if res.Packet.AppFlags&model.AppFlagHTTPRequest == 0 {
		t.Errorf("HTTP request app flags = %d", res.Packet.AppFlags)
	}
	if res.DNS != nil {
		t.Errorf("HTTP packet has DNS message: %+v", res.DNS)
	}

	responseFrame := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		tcp(80, 40000),
		gopacket.Payload([]byte("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nnope!")),
	)
	res = decodeFrame(t, responseFrame, layers.LinkTypeEthernet)
	if res.HTTP == nil || res.HTTP.IsRequest || res.HTTP.StatusCode != 404 || res.HTTP.Reason != "Not Found" ||
		res.HTTP.ContentType != "text/plain" || res.HTTP.ContentLength != 5 || res.HTTP.BodyLen != 5 {
		t.Errorf("HTTP response message = %+v", res.HTTP)
	}
	if res.Packet.HTTPStatus != 404 || res.Packet.HTTPMethod != "" || res.Packet.HTTPHost != "" {
		t.Errorf("packet HTTP response columns = %+v", res.Packet)
	}
	if res.Packet.AppFlags&model.AppFlagHTTPResponse == 0 {
		t.Errorf("HTTP response app flags = %d", res.Packet.AppFlags)
	}
}
