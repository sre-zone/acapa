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

package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/flow"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func flowTCPFrame(t *testing.T, sport, dport uint16, seq uint32, syn bool, psh bool, ack bool, payload []byte) []byte {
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

func flowUDPFrame(t *testing.T, sport, dport uint16, payload []byte) []byte {
	t.Helper()
	return testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolUDP),
		testpackets.UDP(sport, dport),
		gopacket.Payload(payload),
	)
}

func flowRow(seq int64, ts time.Time, srcIP, dstIP string, sport, dport *uint16, transport string, flags uint16, anomalies uint8, payloadLen int, wireLen int64, service string, raw []byte) PacketRow {
	return PacketRow{
		Packet: model.Packet{
			Seq: seq, Timestamp: model.NewNanoTime(ts), TSNs: model.Int64(ts.UnixNano()),
			CapLen: wireLen, WireLen: wireLen, SrcIP: srcIP, DstIP: dstIP, SrcPort: sport, DstPort: dport,
			Network: "IPv4", Transport: transport, TCPFlags: flags, TCPAnomalies: anomalies,
			PayloadLen: int64(payloadLen), Service: service,
		},
		Tree: []byte(`{}`),
		Raw:  raw,
	}
}

func seedFlowCapture(t *testing.T, s *Store) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c := createCapture(t, s, "flows")
	if err := s.StartCapture(ctx, c.ID, "pcap", uint32(layers.LinkTypeEthernet), "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(ms int64) time.Time { return ts.Add(time.Duration(ms) * time.Millisecond) }
	port := func(p uint16) *uint16 { return &p }
	rows := []PacketRow{
		flowRow(1, at(0), "10.0.0.1", "10.0.0.2", port(40000), port(80), "TCP", model.TCPFlagSYN, 0, 0, 60, "http", flowTCPFrame(t, 40000, 80, 1000, true, false, false, nil)),
		flowRow(2, at(5), "10.0.0.2", "10.0.0.1", port(80), port(40000), "TCP", model.TCPFlagSYN|model.TCPFlagACK, 0, 0, 60, "", flowTCPFrame(t, 80, 40000, 5000, true, false, true, nil)),
		flowRow(3, at(6), "10.0.0.1", "10.0.0.2", port(40000), port(80), "TCP", model.TCPFlagACK, 0, 0, 54, "", flowTCPFrame(t, 40000, 80, 1001, false, false, true, nil)),
		flowRow(4, at(10), "10.0.0.1", "10.0.0.2", port(40000), port(80), "TCP", model.TCPFlagPSH|model.TCPFlagACK, 0, 6, 60, "", flowTCPFrame(t, 40000, 80, 1001, false, true, true, []byte("hello "))),
		flowRow(5, at(11), "10.0.0.2", "10.0.0.1", port(80), port(40000), "TCP", model.TCPFlagPSH|model.TCPFlagACK, 0, 5, 60, "", flowTCPFrame(t, 80, 40000, 5001, false, true, true, []byte("world"))),
		flowRow(6, at(12), "10.0.0.1", "10.0.0.2", port(40000), port(80), "TCP", model.TCPFlagPSH|model.TCPFlagACK, model.TCPAnomalyRetransmission, 6, 60, "", flowTCPFrame(t, 40000, 80, 1001, false, true, true, []byte("hello "))),
		flowRow(7, at(13), "10.0.0.1", "8.8.8.8", port(53000), port(9999), "UDP", 0, 0, 8, 60, "", flowUDPFrame(t, 53000, 9999, []byte("datagram"))),
		flowRow(8, at(14), "10.0.0.1", "10.0.0.9", nil, port(80), "TCP", model.TCPFlagSYN, 0, 0, 60, "", flowTCPFrame(t, 40001, 80, 1, true, false, false, nil)),
	}
	if err := s.InsertPackets(ctx, c.ID, rows, nil); err != nil {
		t.Fatal(err)
	}
	return c
}

func seedFlowCaptureRows(t *testing.T, s *Store, name string, rows []PacketRow) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c := createCapture(t, s, name)
	if err := s.StartCapture(ctx, c.ID, "pcap", uint32(layers.LinkTypeEthernet), "Ethernet"); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertPackets(ctx, c.ID, rows, nil); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestFlowReport(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := seedFlowCapture(t, s)

	report, err := s.FlowReport(ctx, c.ID, "all", model.FlowSortBytes, true, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 2 || len(report.Items) != 2 {
		t.Fatalf("flow report = %+v, want 2 flows", report)
	}
	wantSummary := model.FlowSummary{Flows: 2, TCP: 1, UDP: 1, Established: 1, Retrans: 1, AvgRTTMS: 5}
	if report.Summary != wantSummary {
		t.Errorf("flow summary = %+v, want %+v", report.Summary, wantSummary)
	}
	tcpFlow := report.Items[0]
	if tcpFlow.Transport != "TCP" || tcpFlow.AIP != "10.0.0.1" || tcpFlow.APort != 40000 || tcpFlow.BIP != "10.0.0.2" || tcpFlow.BPort != 80 ||
		tcpFlow.Service != "http" || tcpFlow.State != flow.StateEstablished || tcpFlow.Packets != 6 || tcpFlow.Bytes != 354 ||
		tcpFlow.PacketsAB != 4 || tcpFlow.BytesAB != 234 || tcpFlow.PacketsBA != 2 || tcpFlow.BytesBA != 120 ||
		tcpFlow.RTTMS == nil || *tcpFlow.RTTMS != 5 || tcpFlow.Retrans != 1 || tcpFlow.DurationS != 0.012 ||
		tcpFlow.FirstTS == nil || !tcpFlow.FirstTS.Time.Equal(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)) {
		t.Errorf("TCP flow = %+v (rtt=%v)", tcpFlow, tcpFlow.RTTMS)
	}
	udpFlow := report.Items[1]
	if udpFlow.Transport != "UDP" || udpFlow.AIP != "10.0.0.1" || udpFlow.APort != 53000 || udpFlow.BIP != "8.8.8.8" || udpFlow.BPort != 9999 ||
		udpFlow.State != "" || udpFlow.RTTMS != nil || udpFlow.Packets != 1 || udpFlow.Bytes != 60 {
		t.Errorf("UDP flow = %+v", udpFlow)
	}

	tcpOnly, err := s.FlowReport(ctx, c.ID, "tcp", model.FlowSortPackets, true, 10, 0)
	if err != nil || tcpOnly.Total != 1 || len(tcpOnly.Items) != 1 || tcpOnly.Items[0].Transport != "TCP" ||
		tcpOnly.Summary.Flows != 1 || tcpOnly.Summary.TCP != 1 || tcpOnly.Summary.UDP != 0 {
		t.Errorf("TCP-only flow report = %+v, %v", tcpOnly, err)
	}
	udpOnly, err := s.FlowReport(ctx, c.ID, "udp", model.FlowSortBytes, true, 10, 0)
	if err != nil || udpOnly.Total != 1 || len(udpOnly.Items) != 1 || udpOnly.Items[0].Transport != "UDP" {
		t.Errorf("UDP-only flow report = %+v, %v", udpOnly, err)
	}
	rttSorted, err := s.FlowReport(ctx, c.ID, "all", model.FlowSortRTT, true, 10, 0)
	if err != nil || len(rttSorted.Items) != 2 || rttSorted.Items[0].Transport != "TCP" || rttSorted.Items[1].Transport != "UDP" {
		t.Errorf("RTT-desc flow report = %+v, %v", rttSorted, err)
	}
	page, err := s.FlowReport(ctx, c.ID, "all", model.FlowSortBytes, true, 1, 1)
	if err != nil || page.Total != 2 || len(page.Items) != 1 || page.Items[0].Transport != "UDP" ||
		page.Summary != wantSummary {
		t.Errorf("paged flow report = %+v, %v", page, err)
	}
	zero, err := s.FlowReport(ctx, c.ID, "all", model.FlowSortBytes, true, 0, 0)
	if err != nil || zero.Total != 2 || zero.Items == nil || len(zero.Items) != 0 || zero.Summary != wantSummary {
		t.Errorf("zero-limit flow report = %+v, %v", zero, err)
	}
	negOffset, err := s.FlowReport(ctx, c.ID, "all", model.FlowSortBytes, true, 1, -3)
	if err != nil || negOffset.Total != 2 || len(negOffset.Items) != 1 || negOffset.Items[0].Transport != "TCP" {
		t.Errorf("negative-offset flow report = %+v, %v", negOffset, err)
	}
	empty, err := s.FlowReport(ctx, createCapture(t, s, "empty").ID, "all", model.FlowSortBytes, true, 10, 0)
	if err != nil || empty.Total != 0 || empty.Items == nil || len(empty.Items) != 0 || empty.Summary != (model.FlowSummary{}) {
		t.Errorf("empty flow report = %+v, %v", empty, err)
	}
	if _, err := s.FlowReport(ctx, 999, "all", model.FlowSortBytes, true, 10, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture flow report error = %v, want ErrNotFound", err)
	}
}

func decodeBase64(t *testing.T, text string) string {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		t.Fatalf("decode base64 %q: %v", text, err)
	}
	return string(data)
}

func TestFlowStream(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := seedFlowCapture(t, s)

	stream, err := s.FlowStream(ctx, c.ID, "tcp", "10.0.0.2", 80, "10.0.0.1", 40000, "both")
	if err != nil {
		t.Fatal(err)
	}
	if stream.Transport != "TCP" || stream.AIP != "10.0.0.1" || stream.APort != 40000 || stream.BIP != "10.0.0.2" || stream.BPort != 80 ||
		stream.Direction != "both" || stream.Truncated || stream.AToBBytes != 6 || stream.BToABytes != 5 {
		t.Errorf("TCP stream metadata = %+v", stream)
	}
	if got := decodeBase64(t, stream.AToB); got != "hello " {
		t.Errorf("a_to_b = %q, want hello (retransmission deduped)", got)
	}
	if got := decodeBase64(t, stream.BToA); got != "world" {
		t.Errorf("b_to_a = %q, want world", got)
	}
	for _, tc := range []struct {
		direction      string
		aToB, bToA     string
		aBytes, bBytes int64
	}{
		{"a_to_b", "hello ", "", 6, 0},
		{"b_to_a", "", "world", 0, 5},
		{"", "hello ", "world", 6, 5},
	} {
		got, err := s.FlowStream(ctx, c.ID, "tcp", "10.0.0.1", 40000, "10.0.0.2", 80, tc.direction)
		if err != nil {
			t.Fatalf("FlowStream direction %q: %v", tc.direction, err)
		}
		if (tc.aToB == "" && got.AToB != "") || (tc.aToB != "" && decodeBase64(t, got.AToB) != tc.aToB) ||
			(tc.bToA == "" && got.BToA != "") || (tc.bToA != "" && decodeBase64(t, got.BToA) != tc.bToA) ||
			got.AToBBytes != tc.aBytes || got.BToABytes != tc.bBytes {
			t.Errorf("direction %q stream = %+v", tc.direction, got)
		}
	}

	udp, err := s.FlowStream(ctx, c.ID, "udp", "10.0.0.1", 53000, "8.8.8.8", 9999, "both")
	if err != nil {
		t.Fatal(err)
	}
	if udp.Transport != "UDP" || udp.AIP != "10.0.0.1" || udp.APort != 53000 || udp.BIP != "8.8.8.8" || udp.BPort != 9999 ||
		decodeBase64(t, udp.AToB) != "datagram" || udp.AToBBytes != 8 || udp.BToA != "" || udp.BToABytes != 0 || udp.Truncated {
		t.Errorf("UDP stream = %+v", udp)
	}

	if _, err := s.FlowStream(ctx, c.ID, "tcp", "10.9.9.9", 1, "10.9.9.8", 2, "both"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing flow error = %v, want ErrNotFound", err)
	}
	if _, err := s.FlowStream(ctx, 999, "tcp", "10.0.0.1", 40000, "10.0.0.2", 80, "both"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture stream error = %v, want ErrNotFound", err)
	}
	if _, err := s.FlowStream(ctx, c.ID, "icmp", "10.0.0.1", 40000, "10.0.0.2", 80, "both"); err == nil {
		t.Error("unsupported transport stream succeeded")
	}
	if _, err := s.FlowStream(ctx, c.ID, "tcp", "10.0.0.1", 40000, "10.0.0.2", 80, "nope"); err == nil {
		t.Error("invalid direction stream succeeded")
	}

	// Oversized streams are bounded by the input budget and output cap.
	port := func(p uint16) *uint16 { return &p }
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	chunk := bytes.Repeat([]byte("x"), 60000)
	bigRows := make([]PacketRow, 0, 37)
	for i := range 37 {
		raw := flowTCPFrame(t, 40000, 80, uint32(1000+i*len(chunk)), false, true, true, chunk)
		bigRows = append(bigRows, flowRow(int64(i+1), ts.Add(time.Duration(i)*time.Millisecond), "10.0.0.1", "10.0.0.2",
			port(40000), port(80), "TCP", model.TCPFlagPSH|model.TCPFlagACK, 0, len(chunk), 60, "", raw))
	}
	bigCapture := seedFlowCaptureRows(t, s, "bigflow", bigRows)
	big, err := s.FlowStream(ctx, bigCapture.ID, "tcp", "10.0.0.1", 40000, "10.0.0.2", 80, "both")
	if err != nil {
		t.Fatalf("big flow stream: %v", err)
	}
	if big.AToBBytes != int64(flow.MaxStreamBytes) || !big.Truncated || big.BToABytes != 0 || big.BToA != "" {
		t.Errorf("big flow stream metadata = %+v (truncated=%v)", big, big.Truncated)
	}
	bigData, err := base64.StdEncoding.DecodeString(big.AToB)
	if err != nil || len(bigData) != flow.MaxStreamBytes {
		t.Errorf("big flow decoded bytes = %d, err=%v, want %d", len(bigData), err, flow.MaxStreamBytes)
	}

	// Garbage raw frames must not decode into bogus payloads or turn into ErrNotFound.
	garbageRows := []PacketRow{
		flowRow(1, ts, "10.0.0.1", "10.0.0.2", port(41000), port(80), "TCP", model.TCPFlagPSH|model.TCPFlagACK, 0, 10, 60, "",
			[]byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}),
		flowRow(2, ts.Add(time.Millisecond), "10.0.0.1", "10.0.0.2", port(41000), port(80), "TCP", model.TCPFlagPSH|model.TCPFlagACK, 0, 0, 60, "",
			[]byte{}),
	}
	garbageCapture := seedFlowCaptureRows(t, s, "garbageflow", garbageRows)
	garbageStream, err := s.FlowStream(ctx, garbageCapture.ID, "tcp", "10.0.0.1", 41000, "10.0.0.2", 80, "both")
	if err != nil {
		t.Fatalf("garbage flow stream: %v", err)
	}
	if garbageStream.AToB != "" || garbageStream.AToBBytes != 0 || garbageStream.BToA != "" || garbageStream.BToABytes != 0 || garbageStream.Truncated {
		t.Errorf("garbage flow stream = %+v, want empty payload", garbageStream)
	}

	// SYN payload consumes the sequence number after SYN itself: seq 100 SYN payload
	// byte starts at 101, and the following data segment starts at 102.
	synRows := []PacketRow{
		flowRow(1, ts, "10.0.0.1", "10.0.0.2", port(42000), port(80), "TCP", model.TCPFlagSYN, 0, 1, 60, "",
			flowTCPFrame(t, 42000, 80, 100, true, false, false, []byte("X"))),
		flowRow(2, ts.Add(time.Millisecond), "10.0.0.1", "10.0.0.2", port(42000), port(80), "TCP", model.TCPFlagPSH|model.TCPFlagACK, 0, 1, 60, "",
			flowTCPFrame(t, 42000, 80, 102, false, true, true, []byte("Y"))),
	}
	synCapture := seedFlowCaptureRows(t, s, "synflow", synRows)
	synStream, err := s.FlowStream(ctx, synCapture.ID, "tcp", "10.0.0.1", 42000, "10.0.0.2", 80, "both")
	if err != nil {
		t.Fatalf("SYN payload flow stream: %v", err)
	}
	if got := decodeBase64(t, synStream.AToB); got != "XY" || synStream.AToBBytes != 2 || synStream.Truncated {
		t.Errorf("SYN payload a_to_b = %q (bytes=%d, truncated=%v), want XY", got, synStream.AToBBytes, synStream.Truncated)
	}
}
