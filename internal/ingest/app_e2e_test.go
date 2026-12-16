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

package ingest_test

import (
	"context"
	"net/http"
	"reflect"
	"strconv"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func appDNSResponse(id uint16, ip [4]byte) []byte {
	msg := []byte{byte(id >> 8), byte(id), 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}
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

func reversedIPv4(proto layers.IPProtocol) *layers.IPv4 {
	ip := testpackets.IPv4(proto)
	ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
	return ip
}

func TestE2EAppReportsPairDNSAndHTTP(t *testing.T) {
	e := newEnv(t)
	svc := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	srv := e.serve(t, svc)
	e.run(t, svc)

	tcp := func(sport, dport uint16) *layers.TCP {
		v := testpackets.TCP(sport, dport)
		v.PSH, v.ACK = true, true
		return v
	}
	request := []byte("GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: app-e2e/1.0\r\n\r\n")
	response := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nok")
	frames := [][]byte{
		testpackets.Build(
			testpackets.Ethernet(layers.EthernetTypeIPv4),
			testpackets.IPv4(layers.IPProtocolUDP),
			testpackets.UDP(40000, 53),
			gopacket.Payload(testpackets.DNSQuery(0x1234, "example.com")),
		),
		testpackets.Build(
			testpackets.Ethernet(layers.EthernetTypeIPv4),
			reversedIPv4(layers.IPProtocolUDP),
			testpackets.UDP(53, 40000),
			gopacket.Payload(appDNSResponse(0x1234, [4]byte{93, 184, 216, 34})),
		),
		testpackets.Build(
			testpackets.Ethernet(layers.EthernetTypeIPv4),
			testpackets.IPv4(layers.IPProtocolTCP),
			tcp(40000, 80),
			gopacket.Payload(request),
		),
		testpackets.Build(
			testpackets.Ethernet(layers.EthernetTypeIPv4),
			reversedIPv4(layers.IPProtocolTCP),
			tcp(80, 40000),
			gopacket.Payload(response),
		),
	}
	c := e.upload(t, srv, "app.pcap", buildPcap(t, frames), "")
	e.waitStatus(t, srv, c.ID, model.StatusCompleted)

	base := "/api/v1/captures/" + strconv.FormatInt(c.ID, 10)
	var dnsReport model.DNSReport
	if code := getJSON(t, srv, http.MethodGet, base+"/app/dns", &dnsReport); code != http.StatusOK {
		t.Fatalf("GET app/dns = %d, want 200", code)
	}
	if dnsReport.Total != 1 || len(dnsReport.Items) != 1 || dnsReport.Summary.Matched != 1 || dnsReport.Summary.Queries != 1 || dnsReport.Summary.Responses != 1 {
		t.Fatalf("DNS report = %+v, want 1 matched transaction", dnsReport)
	}
	tx := dnsReport.Items[0]
	if tx.ID != 0x1234 || !tx.Responded || tx.ClientIP != testpackets.SrcIP || tx.ServerIP != testpackets.DstIP ||
		tx.QName != "example.com" || tx.QType != "A" || tx.RCode != "NOERROR" ||
		!reflect.DeepEqual(tx.Answers, []string{"example.com A 93.184.216.34"}) || tx.LatencyMS <= 0 || tx.QuerySeq == 0 || tx.ResponseSeq == 0 {
		t.Errorf("DNS transaction = %+v", tx)
	}

	var httpReport model.HTTPReport
	if code := getJSON(t, srv, http.MethodGet, base+"/app/http", &httpReport); code != http.StatusOK {
		t.Fatalf("GET app/http = %d, want 200", code)
	}
	if httpReport.Total != 1 || len(httpReport.Items) != 1 || httpReport.Summary.Matched != 1 || httpReport.Summary.Requests != 1 || httpReport.Summary.Responses != 1 {
		t.Fatalf("HTTP report = %+v, want 1 matched transaction", httpReport)
	}
	htx := httpReport.Items[0]
	if !htx.Responded || htx.ClientIP != testpackets.SrcIP || htx.ServerIP != testpackets.DstIP ||
		htx.ClientPort == nil || *htx.ClientPort != 40000 || htx.ServerPort == nil || *htx.ServerPort != 80 ||
		htx.Method != "GET" || htx.URI != "/index.html" || htx.StatusCode != 200 || htx.Reason != "OK" ||
		htx.Host != "example.com" || htx.ContentType != "text/html" || htx.ResponseBodyLen != 2 || htx.DurationMS <= 0 {
		t.Errorf("HTTP transaction = %+v", htx)
	}

	page, err := e.st.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 4 {
		t.Fatalf("ListPackets = %+v, %v", page, err)
	}
	if page.Items[0].DNSQName != "example.com" || page.Items[1].DNSQName != "example.com" || page.Items[1].DNSQType != "A" {
		t.Errorf("DNS packet columns = %+v / %+v", page.Items[0], page.Items[1])
	}
	if page.Items[2].HTTPMethod != "GET" || page.Items[2].HTTPURI != "/index.html" || page.Items[2].HTTPHost != "example.com" ||
		page.Items[3].HTTPStatus != 200 {
		t.Errorf("HTTP packet columns = %+v / %+v", page.Items[2], page.Items[3])
	}
}
