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

func TestDecodeHTTPExtractionFacts(t *testing.T) {
	tcp := func(sport, dport uint16) *layers.TCP {
		v := testpackets.TCP(sport, dport)
		v.PSH, v.ACK = true, true
		return v
	}
	request := []byte("POST /login HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer tok-123\r\n" +
		"Cookie: session=cookie-123\r\nContent-Type: application/x-www-form-urlencoded\r\n" +
		"Content-Length: 26\r\n\r\nuser=alice&password=secret")
	reqFrame := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		tcp(40000, 80),
		gopacket.Payload(request),
	)
	res := decodeFrame(t, reqFrame, layers.LinkTypeEthernet)
	if len(res.Credentials) != 3 {
		t.Fatalf("request credentials = %+v, want 3", res.Credentials)
	}
	if res.Credentials[0].Source != "http_bearer" || res.Credentials[0].Token != "tok-123" ||
		res.Credentials[0].Seq != 1 || res.Credentials[0].TSNs == 0 || res.Credentials[0].SrcIP != "10.0.0.1" ||
		res.Credentials[0].DstIP != "10.0.0.2" || res.Credentials[0].SrcPort == nil || *res.Credentials[0].SrcPort != 40000 ||
		res.Credentials[0].DstPort == nil || *res.Credentials[0].DstPort != 80 {
		t.Errorf("decoded bearer credential = %+v", res.Credentials[0])
	}
	if res.Credentials[1].Source != "http_cookie" || res.Credentials[2].Source != "http_form" ||
		res.Credentials[2].Username != "alice" || res.Credentials[2].Password != "secret" {
		t.Errorf("decoded request credentials = %+v", res.Credentials)
	}
	if res.File != nil {
		t.Errorf("request file = %+v, want nil", res.File)
	}
	if res.Packet.AppFlags&model.AppFlagHTTPRequest == 0 {
		t.Errorf("request app flags = %d", res.Packet.AppFlags)
	}

	response := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" +
		"Content-Disposition: attachment; filename=\"secret.txt\"\r\nSet-Cookie: sid=abc; HttpOnly\r\n" +
		"Content-Length: 11\r\n\r\nhello world")
	respFrame := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		tcp(80, 40000),
		gopacket.Payload(response),
	)
	res = decodeFrame(t, respFrame, layers.LinkTypeEthernet)
	if res.File == nil {
		t.Fatal("response file is nil")
	}
	if res.File.Seq != 1 || res.File.TSNs == 0 || res.File.Source != "http" || res.File.Filename != "secret.txt" ||
		res.File.ContentType != "text/plain" || res.File.Size != 11 ||
		res.File.SHA256 != "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9" ||
		res.File.Magic != "text/plain; charset=utf-8" || string(res.File.Data) != "hello world" {
		t.Errorf("decoded file = %+v", res.File)
	}
	if len(res.Credentials) != 1 || res.Credentials[0].Source != "http_set_cookie" || res.Credentials[0].Token != "sid=abc; HttpOnly" ||
		res.Credentials[0].SrcPort == nil || *res.Credentials[0].SrcPort != 80 || res.Credentials[0].DstPort == nil || *res.Credentials[0].DstPort != 40000 {
		t.Errorf("decoded response credentials = %+v", res.Credentials)
	}

	unnamed := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nabc")
	unnamedFrame := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		tcp(80, 40001),
		gopacket.Payload(unnamed),
	)
	res = decodeFrame(t, unnamedFrame, layers.LinkTypeEthernet)
	if res.File == nil || res.File.Filename != "response-1" || res.File.Size != 3 {
		t.Errorf("unnamed decoded file = %+v", res.File)
	}
}

func TestDecodeFTPCredentials(t *testing.T) {
	ftp := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		testpackets.TCP(40000, 21),
		gopacket.Payload([]byte("USER bob\r\nPASS hunter2\r\n")),
	)
	res := decodeFrame(t, ftp, layers.LinkTypeEthernet)
	if res.Packet.Service != "ftp" {
		t.Fatalf("FTP service = %q, want ftp", res.Packet.Service)
	}
	if len(res.Credentials) != 1 {
		t.Fatalf("FTP credentials = %+v, want 1", res.Credentials)
	}
	cred := res.Credentials[0]
	if cred.Source != "ftp" || cred.Username != "bob" || cred.Password != "hunter2" || cred.Detail != "USER,PASS" ||
		cred.Seq != 1 || cred.TSNs == 0 || cred.SrcIP != "10.0.0.1" || cred.DstIP != "10.0.0.2" ||
		cred.SrcPort == nil || *cred.SrcPort != 40000 || cred.DstPort == nil || *cred.DstPort != 21 {
		t.Errorf("decoded FTP credential = %+v", cred)
	}

	reply := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		testpackets.TCP(21, 40000),
		gopacket.Payload([]byte("331 Password required\r\n")),
	)
	res = decodeFrame(t, reply, layers.LinkTypeEthernet)
	if len(res.Credentials) != 0 {
		t.Errorf("FTP server reply credentials = %+v, want none", res.Credentials)
	}
}
