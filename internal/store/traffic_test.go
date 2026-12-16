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
	"context"
	"math"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func seedTrafficPackets(t *testing.T, s *Store) (*model.Capture, time.Time) {
	t.Helper()
	ctx := context.Background()
	c := createCapture(t, s, "traffic")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	row := func(seq int64, offset time.Duration, p model.Packet) PacketRow {
		p.Seq = seq
		at := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(at)
		p.TSNs = model.Int64(at.UnixNano())
		p.Layers = []string{"eth"}
		return PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: []byte{byte(seq)}}
	}
	rows := []PacketRow{
		row(1, 0, model.Packet{
			WireLen: 100, CapLen: 100, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			SrcPort: port(1234), DstPort: port(80), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			SrcMAC: "aa:aa:aa:aa:aa:aa", DstMAC: "bb:bb:bb:bb:bb:bb", TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, Service: "http",
		}),
		row(2, time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.0.2", Dst: "10.0.0.1", SrcIP: "10.0.0.2", DstIP: "10.0.0.1",
			SrcPort: port(80), DstPort: port(1234), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			SrcMAC: "bb:bb:bb:bb:bb:bb", DstMAC: "aa:aa:aa:aa:aa:aa", TCPFlags: model.TCPFlagACK,
			TCPAnomalies: model.TCPAnomalyRetransmission, Service: "http",
		}),
		row(3, 2*time.Second, model.Packet{
			WireLen: 80, CapLen: 80, Src: "10.0.0.1", Dst: "8.8.8.8", SrcIP: "10.0.0.1", DstIP: "8.8.8.8",
			SrcPort: port(53000), DstPort: port(53), Network: "IPv4", Transport: "UDP", Protocol: "DNS",
			SrcMAC: "aa:aa:aa:aa:aa:aa", DstMAC: "cc:cc:cc:cc:cc:cc", Service: "dns",
		}),
		row(4, 3*time.Second, model.Packet{
			WireLen: 120, CapLen: 120, Src: "8.8.8.8", Dst: "10.0.0.1", SrcIP: "8.8.8.8", DstIP: "10.0.0.1",
			SrcPort: port(53), DstPort: port(53000), Network: "IPv4", Transport: "UDP", Protocol: "DNS",
			SrcMAC: "cc:cc:cc:cc:cc:cc", DstMAC: "aa:aa:aa:aa:aa:aa", Service: "dns",
		}),
		row(5, 4*time.Second, model.Packet{
			WireLen: 200, CapLen: 200, Src: "2001:db8::1", Dst: "2001:db8::2", SrcIP: "2001:db8::1", DstIP: "2001:db8::2",
			SrcPort: port(443), DstPort: port(50000), Network: "IPv6", Transport: "TCP", Protocol: "TLS",
			SrcMAC: "dd:dd:dd:dd:dd:dd", DstMAC: "ee:ee:ee:ee:ee:ee", TCPFlags: model.TCPFlagSYN, Service: "tls",
		}),
	}
	first, last := ts.UnixNano(), ts.Add(4*time.Second).UnixNano()
	progress := CaptureProgress{
		BytesRead: 1000, PacketCount: 5, TotalBytes: 560, FirstTSNs: &first, LastTSNs: &last,
		Protocols: []model.ProtocolStat{{Name: "HTTP", Packets: 2, Bytes: 160}, {Name: "DNS", Packets: 2, Bytes: 200}, {Name: "TLS", Packets: 1, Bytes: 200}},
	}
	facts := model.BatchFacts{Hosts: []model.HostDelta{
		{IP: "10.0.0.1", Packets: 4, Bytes: 360, PacketsTx: 2, BytesTx: 180, PacketsRx: 2, BytesRx: 180, TTL: 64, FirstTSNs: ts.UnixNano(), LastTSNs: ts.Add(3 * time.Second).UnixNano()},
		{IP: "10.0.0.2", Packets: 2, Bytes: 160, PacketsTx: 1, BytesTx: 60, PacketsRx: 1, BytesRx: 100, TTL: 64, FirstTSNs: ts.UnixNano(), LastTSNs: ts.Add(time.Second).UnixNano()},
		{IP: "8.8.8.8", Packets: 2, Bytes: 200, PacketsTx: 1, BytesTx: 120, PacketsRx: 1, BytesRx: 80, TTL: 64, FirstTSNs: ts.Add(2 * time.Second).UnixNano(), LastTSNs: ts.Add(3 * time.Second).UnixNano()},
		{IP: "2001:db8::1", Packets: 1, Bytes: 200, PacketsTx: 1, BytesTx: 200, TTL: 64, FirstTSNs: ts.Add(4 * time.Second).UnixNano(), LastTSNs: ts.Add(4 * time.Second).UnixNano()},
		{IP: "2001:db8::2", Packets: 1, Bytes: 200, PacketsRx: 1, BytesRx: 200, TTL: 64, FirstTSNs: ts.Add(4 * time.Second).UnixNano(), LastTSNs: ts.Add(4 * time.Second).UnixNano()},
	}}
	if err := s.InsertBatch(ctx, c.ID, rows, &progress, &facts); err != nil {
		t.Fatal(err)
	}
	return c, ts
}

func near(a, b float64) bool { return math.Abs(a-b) < 0.001 }

func TestTrafficConversations(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, ts := seedTrafficPackets(t, s)

	ipv4, err := s.TrafficConversations(ctx, c.ID, model.ConversationKindIPv4, model.TrafficSortBytes, true, 10)
	if err != nil {
		t.Fatal(err)
	}
	if ipv4.Total != 2 || len(ipv4.Items) != 2 {
		t.Fatalf("ipv4 conversations = %+v, want total 2", ipv4)
	}
	first := ipv4.Items[0]
	if first.A != "10.0.0.1" || first.B != "8.8.8.8" || first.APort != nil || first.BPort != nil || first.Transport != "" ||
		first.Packets != 2 || first.Bytes != 200 || first.PacketsAB != 1 || first.BytesAB != 80 || first.PacketsBA != 1 || first.BytesBA != 120 ||
		first.FirstTS == nil || first.LastTS == nil || !first.FirstTS.Time.Equal(ts.Add(2*time.Second)) || !first.LastTS.Time.Equal(ts.Add(3*time.Second)) ||
		!near(first.DurationS, 1) || !near(first.RateBps, 1600) {
		t.Errorf("first ipv4 conversation = %+v", first)
	}
	second := ipv4.Items[1]
	if second.A != "10.0.0.1" || second.B != "10.0.0.2" || second.Bytes != 160 || second.BytesAB != 100 || second.BytesBA != 60 || !near(second.RateBps, 1280) {
		t.Errorf("second ipv4 conversation = %+v", second)
	}

	limitOne, err := s.TrafficConversations(ctx, c.ID, model.ConversationKindIPv4, model.TrafficSortBytes, true, 1)
	if err != nil || limitOne.Total != 2 || len(limitOne.Items) != 1 {
		t.Errorf("limited ipv4 conversations = %+v, %v; want total 2 with 1 item", limitOne, err)
	}
	startAsc, err := s.TrafficConversations(ctx, c.ID, model.ConversationKindIPv4, model.TrafficSortStart, false, 10)
	if err != nil || len(startAsc.Items) != 2 || startAsc.Items[0].B != "10.0.0.2" || startAsc.Items[1].B != "8.8.8.8" {
		t.Errorf("ipv4 conversations by start asc = %+v, %v", startAsc, err)
	}

	ipv6, err := s.TrafficConversations(ctx, c.ID, model.ConversationKindIPv6, model.TrafficSortBytes, true, 10)
	if err != nil || ipv6.Total != 1 || ipv6.Items[0].A != "2001:db8::1" || ipv6.Items[0].B != "2001:db8::2" || ipv6.Items[0].Bytes != 200 {
		t.Errorf("ipv6 conversations = %+v, %v", ipv6, err)
	}

	tcp, err := s.TrafficConversations(ctx, c.ID, model.ConversationKindTCP, model.TrafficSortBytes, true, 10)
	if err != nil || tcp.Total != 2 {
		t.Fatalf("tcp conversations = %+v, %v", tcp, err)
	}
	if tcp.Items[0].A != "2001:db8::1" || tcp.Items[0].B != "2001:db8::2" || tcp.Items[0].Transport != "TCP" ||
		tcp.Items[0].APort == nil || *tcp.Items[0].APort != 443 || tcp.Items[0].BPort == nil || *tcp.Items[0].BPort != 50000 || tcp.Items[0].Bytes != 200 {
		t.Errorf("first tcp conversation = %+v", tcp.Items[0])
	}
	if tcp.Items[1].A != "10.0.0.1" || tcp.Items[1].APort == nil || *tcp.Items[1].APort != 1234 || tcp.Items[1].BPort == nil || *tcp.Items[1].BPort != 80 || tcp.Items[1].Bytes != 160 {
		t.Errorf("second tcp conversation = %+v", tcp.Items[1])
	}
	udp, err := s.TrafficConversations(ctx, c.ID, model.ConversationKindUDP, model.TrafficSortBytes, true, 10)
	if err != nil || udp.Total != 1 || udp.Items[0].Transport != "UDP" || udp.Items[0].Bytes != 200 ||
		udp.Items[0].APort == nil || *udp.Items[0].APort != 53000 || udp.Items[0].BPort == nil || *udp.Items[0].BPort != 53 {
		t.Errorf("udp conversations = %+v, %v", udp, err)
	}
	eth, err := s.TrafficConversations(ctx, c.ID, model.ConversationKindEth, model.TrafficSortBytes, true, 10)
	if err != nil || eth.Total != 3 {
		t.Fatalf("eth conversations = %+v, %v", eth, err)
	}
	var pairs []string
	for _, item := range eth.Items {
		pairs = append(pairs, item.A+"|"+item.B+"|"+strconv.FormatInt(item.Bytes, 10))
	}
	wantPairs := []string{"aa:aa:aa:aa:aa:aa|cc:cc:cc:cc:cc:cc|200", "dd:dd:dd:dd:dd:dd|ee:ee:ee:ee:ee:ee|200", "aa:aa:aa:aa:aa:aa|bb:bb:bb:bb:bb:bb|160"}
	if !reflect.DeepEqual(pairs, wantPairs) {
		t.Errorf("eth conversation order = %v, want %v", pairs, wantPairs)
	}
	if _, err := s.TrafficConversations(ctx, c.ID, model.ConversationKind("bogus"), model.TrafficSortBytes, true, 10); err == nil {
		t.Error("invalid conversation kind succeeded")
	}
	if _, err := s.TrafficConversations(ctx, 999, model.ConversationKindIPv4, model.TrafficSortBytes, true, 10); err == nil {
		t.Error("missing capture succeeded")
	}
}

func TestTrafficEndpoints(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, ts := seedTrafficPackets(t, s)
	all, err := s.TrafficEndpoints(ctx, c.ID, model.EndpointFamilyAll, model.TrafficSortBytes, true, 10)
	if err != nil {
		t.Fatal(err)
	}
	if all.Total != 5 || len(all.Items) != 5 {
		t.Fatalf("endpoints = %+v, want total 5", all)
	}
	first := all.Items[0]
	if first.IP != "10.0.0.1" || first.Packets != 4 || first.Bytes != 360 || first.PacketsTx != 2 || first.BytesTx != 180 ||
		first.PacketsRx != 2 || first.BytesRx != 180 || first.FirstTS == nil || !first.FirstTS.Time.Equal(ts) ||
		first.LastTS == nil || !first.LastTS.Time.Equal(ts.Add(3*time.Second)) || !near(first.DurationS, 3) {
		t.Errorf("top endpoint = %+v", first)
	}
	var order []string
	for _, item := range all.Items {
		order = append(order, item.IP)
	}
	want := []string{"10.0.0.1", "2001:db8::1", "2001:db8::2", "8.8.8.8", "10.0.0.2"}
	if !reflect.DeepEqual(order, want) {
		t.Errorf("endpoint order = %v, want %v", order, want)
	}
	ipv4, err := s.TrafficEndpoints(ctx, c.ID, model.EndpointFamilyIPv4, model.TrafficSortBytes, true, 10)
	if err != nil || ipv4.Total != 3 || len(ipv4.Items) != 3 {
		t.Errorf("ipv4 endpoints = %+v, %v", ipv4, err)
	}
	ipv6, err := s.TrafficEndpoints(ctx, c.ID, model.EndpointFamilyIPv6, model.TrafficSortPackets, false, 10)
	if err != nil || ipv6.Total != 2 || len(ipv6.Items) != 2 {
		t.Errorf("ipv6 endpoints = %+v, %v", ipv6, err)
	}
	if _, err := s.TrafficEndpoints(ctx, c.ID, model.EndpointFamily("bogus"), model.TrafficSortBytes, true, 10); err == nil {
		t.Error("invalid family succeeded")
	}
	if _, err := s.TrafficEndpoints(ctx, 999, model.EndpointFamilyAll, model.TrafficSortBytes, true, 10); err == nil {
		t.Error("missing capture succeeded")
	}
}

func TestServiceStats(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, _ := seedTrafficPackets(t, s)
	items, err := s.ServiceStats(ctx, c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 {
		t.Fatalf("services = %+v, want 3 rows", items)
	}
	want := []model.ServiceStat{
		{Transport: "UDP", Port: 53, Service: "dns", Packets: 2, Bytes: 200},
		{Transport: "TCP", Port: 443, Service: "tls", Packets: 1, Bytes: 200},
		{Transport: "TCP", Port: 80, Service: "http", Packets: 2, Bytes: 160},
	}
	if !reflect.DeepEqual(items, want) {
		t.Errorf("services = %+v, want %+v", items, want)
	}
	limited, err := s.ServiceStats(ctx, c.ID, 2)
	if err != nil || len(limited) != 2 || limited[0].Port != 53 || limited[1].Port != 443 {
		t.Errorf("limited services = %+v, %v", limited, err)
	}
	if _, err := s.ServiceStats(ctx, 999, 10); err == nil {
		t.Error("missing capture succeeded")
	}
}
