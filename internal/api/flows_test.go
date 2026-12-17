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

package api

import (
	"context"
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func flowTestTCPFrame(t *testing.T, sport, dport uint16, seq uint32, syn, psh, ack bool, payload []byte) []byte {
	t.Helper()
	tcp := testpackets.TCP(sport, dport)
	tcp.Seq = seq
	tcp.SYN, tcp.PSH, tcp.ACK = syn, psh, ack
	return testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		tcp,
		gopacket.Payload(payload),
	)
}

func flowTestUDPFrame(t *testing.T, sport, dport uint16, payload []byte) []byte {
	t.Helper()
	return testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolUDP),
		testpackets.UDP(sport, dport),
		gopacket.Payload(payload),
	)
}

func seedFlowAPICapture(t *testing.T, st *store.Store) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "flows.pcap", Filename: "flows.pcap", Size: 1000, SHA256: "flowsha", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StartCapture(ctx, c.ID, "pcap", uint32(layers.LinkTypeEthernet), "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(ms int64) time.Time { return ts.Add(time.Duration(ms) * time.Millisecond) }
	port := func(p uint16) *uint16 { return &p }
	makeRow := func(seq int64, when time.Time, srcIP, dstIP string, sport, dport uint16, transport string, flags uint16, anomalies uint8, payloadLen int, service string, raw []byte) store.PacketRow {
		return store.PacketRow{
			Packet: model.Packet{
				Seq: seq, Timestamp: model.NewNanoTime(when), TSNs: model.Int64(when.UnixNano()),
				CapLen: int64(len(raw)), WireLen: 60, SrcIP: srcIP, DstIP: dstIP, SrcPort: port(sport), DstPort: port(dport),
				Network: "IPv4", Transport: transport, TCPFlags: flags, TCPAnomalies: anomalies, PayloadLen: int64(payloadLen), Service: service,
			},
			Tree: []byte(`{}`),
			Raw:  raw,
		}
	}
	rows := []store.PacketRow{
		makeRow(1, at(0), "10.0.0.1", "10.0.0.2", 40000, 80, "TCP", model.TCPFlagSYN, 0, 0, "http", flowTestTCPFrame(t, 40000, 80, 1000, true, false, false, nil)),
		makeRow(2, at(5), "10.0.0.2", "10.0.0.1", 80, 40000, "TCP", model.TCPFlagSYN|model.TCPFlagACK, 0, 0, "", flowTestTCPFrame(t, 80, 40000, 5000, true, false, true, nil)),
		makeRow(3, at(6), "10.0.0.1", "10.0.0.2", 40000, 80, "TCP", model.TCPFlagACK, 0, 0, "", flowTestTCPFrame(t, 40000, 80, 1001, false, false, true, nil)),
		makeRow(4, at(10), "10.0.0.1", "10.0.0.2", 40000, 80, "TCP", model.TCPFlagPSH|model.TCPFlagACK, 0, 6, "", flowTestTCPFrame(t, 40000, 80, 1001, false, true, true, []byte("hello "))),
		makeRow(5, at(11), "10.0.0.2", "10.0.0.1", 80, 40000, "TCP", model.TCPFlagPSH|model.TCPFlagACK, 0, 5, "", flowTestTCPFrame(t, 80, 40000, 5001, false, true, true, []byte("world"))),
		makeRow(6, at(12), "10.0.0.1", "10.0.0.2", 40000, 80, "TCP", model.TCPFlagPSH|model.TCPFlagACK, model.TCPAnomalyRetransmission, 6, "", flowTestTCPFrame(t, 40000, 80, 1001, false, true, true, []byte("hello "))),
		makeRow(7, at(13), "10.0.0.1", "8.8.8.8", 53000, 9999, "UDP", 0, 0, 8, "", flowTestUDPFrame(t, 53000, 9999, []byte("datagram"))),
	}
	if err := st.InsertPackets(ctx, c.ID, rows, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	return c
}

func decodeStreamBase64(t *testing.T, text string) string {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		t.Fatalf("decode stream base64 %q: %v", text, err)
	}
	return string(data)
}

func TestFlowsAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedFlowAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID)

	var report model.FlowReport
	res := call(t, h, http.MethodGet, base+"/flows")
	if res.status != http.StatusOK {
		t.Fatalf("flows = %d %s", res.status, res.body)
	}
	decode(t, res, &report)
	if report.Total != 2 || len(report.Items) != 2 || report.Summary.Flows != 2 || report.Summary.TCP != 1 ||
		report.Summary.UDP != 1 || report.Summary.Established != 1 || report.Summary.Retrans != 1 || report.Summary.AvgRTTMS != 5 {
		t.Errorf("flow report = %+v", report)
	}
	if report.Items[0].Transport != "TCP" || report.Items[0].State != "ESTABLISHED" || report.Items[0].RTTMS == nil ||
		*report.Items[0].RTTMS != 5 || report.Items[0].Retrans != 1 || report.Items[1].Transport != "UDP" {
		t.Errorf("flow items = %+v", report.Items)
	}
	var tcpOnly model.FlowReport
	res = call(t, h, http.MethodGet, base+"/flows?transport=tcp&sort=packets&order=asc&limit=1&offset=0")
	if res.status != http.StatusOK {
		t.Fatalf("TCP flows = %d %s", res.status, res.body)
	}
	decode(t, res, &tcpOnly)
	if tcpOnly.Total != 1 || len(tcpOnly.Items) != 1 || tcpOnly.Items[0].Transport != "TCP" || tcpOnly.Summary.UDP != 0 {
		t.Errorf("TCP flows = %+v", tcpOnly)
	}
	var empty model.FlowReport
	res = call(t, h, http.MethodGet, base+"/flows?limit=1&offset=5")
	if res.status != http.StatusOK {
		t.Fatalf("offset flows = %d %s", res.status, res.body)
	}
	decode(t, res, &empty)
	if empty.Total != 2 || empty.Items == nil || len(empty.Items) != 0 || empty.Summary.Flows != 2 {
		t.Errorf("offset flows = %+v", empty)
	}
	var maxOffset model.FlowReport
	res = call(t, h, http.MethodGet, base+"/flows?offset=1073741824")
	if res.status != http.StatusOK {
		t.Fatalf("max offset flows = %d %s", res.status, res.body)
	}
	decode(t, res, &maxOffset)
	if maxOffset.Total != 2 || maxOffset.Items == nil || len(maxOffset.Items) != 0 {
		t.Errorf("max offset flows = %+v", maxOffset)
	}
	wantError(t, call(t, h, http.MethodGet, base+"/flows?offset=1073741825"), http.StatusBadRequest, "bad_request")

	streamURL := base + "/flows/stream?transport=tcp&a_ip=10.0.0.1&a_port=40000&b_ip=10.0.0.2&b_port=80"
	var stream model.FlowStream
	res = call(t, h, http.MethodGet, streamURL+"&direction=both")
	if res.status != http.StatusOK {
		t.Fatalf("flow stream = %d %s", res.status, res.body)
	}
	decode(t, res, &stream)
	if stream.Transport != "TCP" || stream.AIP != "10.0.0.1" || stream.APort != 40000 || stream.Direction != "both" ||
		decodeStreamBase64(t, stream.AToB) != "hello " || decodeStreamBase64(t, stream.BToA) != "world" ||
		stream.AToBBytes != 6 || stream.BToABytes != 5 || stream.Truncated {
		t.Errorf("flow stream = %+v", stream)
	}
	var reverse model.FlowStream
	res = call(t, h, http.MethodGet, base+"/flows/stream?transport=tcp&a_ip=10.0.0.2&a_port=80&b_ip=10.0.0.1&b_port=40000&direction=b_to_a")
	if res.status != http.StatusOK {
		t.Fatalf("reverse flow stream = %d %s", res.status, res.body)
	}
	decode(t, res, &reverse)
	if reverse.AIP != "10.0.0.1" || reverse.APort != 40000 || reverse.Direction != "b_to_a" ||
		reverse.AToB != "" || reverse.AToBBytes != 0 || decodeStreamBase64(t, reverse.BToA) != "world" {
		t.Errorf("reverse/direction flow stream = %+v", reverse)
	}
	var udp model.FlowStream
	res = call(t, h, http.MethodGet, base+"/flows/stream?transport=udp&a_ip=10.0.0.1&a_port=53000&b_ip=8.8.8.8&b_port=9999")
	if res.status != http.StatusOK {
		t.Fatalf("UDP flow stream = %d %s", res.status, res.body)
	}
	decode(t, res, &udp)
	if udp.Transport != "UDP" || udp.Direction != "both" || decodeStreamBase64(t, udp.AToB) != "datagram" || udp.AToBBytes != 8 {
		t.Errorf("UDP flow stream = %+v", udp)
	}

	for _, target := range []string{
		base + "/flows?transport=icmp", base + "/flows?sort=nope", base + "/flows?order=up",
		base + "/flows?limit=0", base + "/flows?limit=1001", base + "/flows?offset=-1",
		base + "/flows/stream?transport=icmp&a_ip=10.0.0.1&a_port=1&b_ip=10.0.0.2&b_port=2",
		base + "/flows/stream?transport=tcp&a_ip=bad&a_port=1&b_ip=10.0.0.2&b_port=2",
		base + "/flows/stream?transport=tcp&a_ip=10.0.0.1&a_port=1&b_ip=bad&b_port=2",
		base + "/flows/stream?transport=tcp&a_ip=10.0.0.1&b_ip=10.0.0.2&b_port=2",
		base + "/flows/stream?transport=tcp&a_ip=10.0.0.1&a_port=1&b_ip=10.0.0.2",
		base + "/flows/stream?transport=tcp&a_ip=10.0.0.1&a_port=70000&b_ip=10.0.0.2&b_port=2",
		base + "/flows/stream?transport=tcp&a_ip=10.0.0.1&a_port=x&b_ip=10.0.0.2&b_port=2",
		base + "/flows/stream?transport=tcp&a_ip=10.0.0.1&a_port=1&b_ip=10.0.0.2&b_port=2&direction=nope",
	} {
		wantError(t, call(t, h, http.MethodGet, target), http.StatusBadRequest, "bad_request")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/flows"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/flows/stream?transport=tcp&a_ip=10.0.0.1&a_port=1&b_ip=10.0.0.2&b_port=2"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, base+"/flows/stream?transport=tcp&a_ip=10.9.9.9&a_port=1&b_ip=10.9.9.8&b_port=2"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/abc/flows"), http.StatusBadRequest, "bad_request")
	for _, path := range []string{"/flows", "/flows/stream"} {
		post := call(t, h, http.MethodPost, base+path)
		wantError(t, post, http.StatusMethodNotAllowed, "method_not_allowed")
		if allow := post.header.Get("Allow"); allow != "GET" {
			t.Errorf("POST %s Allow = %q, want GET", path, allow)
		}
		res := call(t, h, http.MethodDelete, base+path)
		if allow := res.header.Get("Allow"); allow != "GET" {
			t.Errorf("DELETE %s Allow = %q, want GET", path, allow)
		}
	}
}
