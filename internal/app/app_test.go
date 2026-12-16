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

package app

import (
	"net"
	"reflect"
	"testing"

	"github.com/gopacket/gopacket/layers"
)

func TestParseDNS(t *testing.T) {
	resp := &layers.DNS{
		ID: 0x1234, QR: true, ResponseCode: layers.DNSResponseCodeNXDomain,
		Questions: []layers.DNSQuestion{{Name: []byte("example.com"), Type: layers.DNSTypeAAAA}},
		Answers: []layers.DNSResourceRecord{
			{Name: []byte("example.com"), Type: layers.DNSTypeA, IP: net.ParseIP("93.184.216.34")},
			{Name: []byte("www.example.com"), Type: layers.DNSTypeCNAME, CNAME: []byte("example.com")},
			{Name: []byte("example.com"), Type: layers.DNSTypeTXT, TXTs: [][]byte{[]byte("v=spf1"), []byte("-all")}},
			{Name: []byte("example.com"), Type: layers.DNSTypeMX, MX: layers.DNSMX{Preference: 10, Name: []byte("mail.example.com")}},
			{Name: []byte("_svc._tcp.example.com"), Type: layers.DNSTypeSRV, SRV: layers.DNSSRV{Priority: 1, Weight: 2, Port: 443, Name: []byte("host.example.com")}},
		},
	}
	msg := ParseDNS(resp)
	if msg.ID != 0x1234 || !msg.IsResponse || msg.QName != "example.com" || msg.QType != "AAAA" || msg.RCode != "NXDOMAIN" {
		t.Fatalf("ParseDNS header = %+v", msg)
	}
	wantAnswers := []string{
		"example.com A 93.184.216.34",
		"www.example.com CNAME example.com",
		"example.com TXT v=spf1 -all",
		"example.com MX 10 mail.example.com",
		"_svc._tcp.example.com SRV 1 2 443 host.example.com",
	}
	if !reflect.DeepEqual(msg.Answers, wantAnswers) {
		t.Errorf("ParseDNS answers = %v, want %v", msg.Answers, wantAnswers)
	}
	query := ParseDNS(&layers.DNS{ID: 9, Questions: []layers.DNSQuestion{{Name: []byte("a.test"), Type: layers.DNSTypeA}}})
	if query == nil || query.IsResponse || query.RCode != "" || query.QName != "a.test" || query.QType != "A" {
		t.Errorf("query message = %+v", query)
	}
	if ParseDNS(nil) != nil {
		t.Error("ParseDNS(nil) != nil")
	}
	other := ParseDNS(&layers.DNS{ID: 1, QR: true, ResponseCode: layers.DNSResponseCode(99), Questions: []layers.DNSQuestion{{Name: []byte("x"), Type: layers.DNSType(999)}}})
	if other.QType != "999" || other.RCode != "99" {
		t.Errorf("unknown types = %+v", other)
	}
	for code, want := range map[layers.DNSResponseCode]string{
		layers.DNSResponseCodeNoErr: "NOERROR", layers.DNSResponseCodeFormErr: "FORMERR",
		layers.DNSResponseCodeServFail: "SERVFAIL", layers.DNSResponseCodeRefused: "REFUSED",
		layers.DNSResponseCodeNotImp: "NOTIMP",
	} {
		if got := ParseDNS(&layers.DNS{QR: true, ResponseCode: code}).RCode; got != want {
			t.Errorf("rcode %d = %q, want %q", code, got, want)
		}
	}
}

func TestParseHTTP(t *testing.T) {
	request := []byte("POST /submit?x=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test/1.0\r\nContent-Type: application/json\r\nContent-Length: 7\r\nX-Other: ignored\r\n\r\n{\"a\":1}")
	req := ParseHTTP(request, true)
	if req == nil || !req.IsRequest || req.Method != "POST" || req.URI != "/submit?x=1" || req.Version != "HTTP/1.1" ||
		req.Host != "example.com" || req.UserAgent != "test/1.0" || req.ContentType != "application/json" ||
		req.ContentLength != 7 || req.BodyLen != 7 || req.StatusCode != 0 {
		t.Errorf("Parsed request = %+v", req)
	}
	response := []byte("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nnope!")
	res := ParseHTTP(response, false)
	if res == nil || res.IsRequest || res.Version != "HTTP/1.1" || res.StatusCode != 404 || res.Reason != "Not Found" ||
		res.ContentType != "text/plain" || res.ContentLength != 5 || res.BodyLen != 5 {
		t.Errorf("Parsed response = %+v", res)
	}
	noContentLength := ParseHTTP([]byte("HTTP/1.0 200 OK\r\nContent-Length: bad\r\n\r\n"), false)
	if noContentLength == nil || noContentLength.StatusCode != 200 || noContentLength.ContentLength != 0 || noContentLength.Reason != "OK" {
		t.Errorf("response with bad content length = %+v", noContentLength)
	}
	for _, tc := range []struct {
		data      string
		isRequest bool
	}{
		{"", true},
		{"GET / HTTP/1.1\r\nHost: example.com\r\n", true},
		{"GET /only-two HTTP/1.1", true},
		{"GET / NOPE\r\n\r\n", true},
		{"GET / HTTP/1.1 extra\r\n\r\n", true},
		{"GET / HTTP/1.11\r\n\r\n", true},
		{"GET / HTTP/1\r\n\r\n", true},
		{"HTTP/1.1 999 Bad\r\n\r\n", false},
		{"HTTP/1.1 99 Bad\r\n\r\n", false},
		{"NOPE 200 OK\r\n\r\n", false},
		{"HTTP/1.1\r\n\r\n", false},
		{"HTTP/x 200 OK\r\n\r\n", false},
		{"HTTP/1.11 200 OK\r\n\r\n", false},
		{"HTTP/1 200 OK\r\n\r\n", false},
	} {
		if got := ParseHTTP([]byte(tc.data), tc.isRequest); got != nil {
			t.Errorf("ParseHTTP(%q, %v) = %+v, want nil", tc.data, tc.isRequest, got)
		}
	}
}

func TestParseHTTPHeaders(t *testing.T) {
	request := []byte("GET / HTTP/1.1\r\nHost: first.example\r\nHost: second.example\r\nContent-Type: text/plain\r\n \tfolded-continuation\r\n\tstill-continuation\r\nUser-Agent: agent/1.0\r\n\r\n")
	req := ParseHTTP(request, true)
	if req == nil {
		t.Fatal("ParseHTTP(request) = nil")
	}
	if req.Host != "first.example" {
		t.Errorf("duplicate Host = %q, want first.example", req.Host)
	}
	if req.ContentType != "text/plain" {
		t.Errorf("folded Content-Type = %q, want text/plain", req.ContentType)
	}
	if req.UserAgent != "agent/1.0" {
		t.Errorf("User-Agent = %q, want agent/1.0", req.UserAgent)
	}

	response := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Type: text/plain\r\n\tignored: value\r\n\r\n")
	res := ParseHTTP(response, false)
	if res == nil {
		t.Fatal("ParseHTTP(response) = nil")
	}
	if res.ContentType != "text/html" {
		t.Errorf("duplicate Content-Type = %q, want text/html", res.ContentType)
	}
}
