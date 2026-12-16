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
	"encoding/base64"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func ptr[T any](v T) *T { return &v }

var seedBase = time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)

// seedPackets stores five packets with distinct endpoints, ports, protocols and times. They are the fixture for the packet and statistics tests.
func seedPackets(t *testing.T, s *Store, captureID int64) []model.Packet {
	t.Helper()
	at := func(seconds int64) model.NanoTime {
		return model.NewNanoTime(seedBase.Add(time.Duration(seconds) * time.Second))
	}
	packets := []model.Packet{
		{Seq: 1, Timestamp: at(0), TSNs: model.Int64(at(0).UnixNano()), CapLen: 74, WireLen: 100,
			Src: "10.0.0.1", Dst: "10.0.0.2", SrcMAC: "b8:27:eb:11:22:33", DstMAC: "aa:bb:cc:dd:ee:ff",
			SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: ptr(uint16(1234)), DstPort: ptr(uint16(80)),
			Network: "IPv4", Transport: "TCP", Protocol: "HTTP", Info: "GET / HTTP/1.1", Layers: []string{"eth", "ipv4", "tcp", "http"}},
		{Seq: 2, Timestamp: at(1), TSNs: model.Int64(at(1).UnixNano()), CapLen: 74, WireLen: 200,
			Src: "10.0.0.2", Dst: "10.0.0.1", SrcMAC: "aa:bb:cc:dd:ee:ff", DstMAC: "b8:27:eb:11:22:33",
			SrcIP: "10.0.0.2", DstIP: "10.0.0.1", SrcPort: ptr(uint16(80)), DstPort: ptr(uint16(1234)),
			Network: "IPv4", Transport: "TCP", Protocol: "HTTP", Info: "HTTP/1.1 200 OK", Layers: []string{"eth", "ipv4", "tcp", "http"}},
		{Seq: 3, Timestamp: at(2), TSNs: model.Int64(at(2).UnixNano()), CapLen: 80, WireLen: 300,
			Src: "10.0.0.1", Dst: "224.0.0.251", SrcMAC: "b8:27:eb:11:22:33", DstMAC: "01:00:5e:00:00:fb",
			SrcIP: "10.0.0.1", DstIP: "224.0.0.251", SrcPort: ptr(uint16(5353)), DstPort: ptr(uint16(5353)),
			Network: "IPv4", Transport: "UDP", Protocol: "DNS", Info: "Standard query 0x0000 A x.local", Layers: []string{"eth", "ipv4", "udp", "dns"}},
		{Seq: 4, Timestamp: at(3), TSNs: model.Int64(at(3).UnixNano()), CapLen: 42, WireLen: 60,
			Src: "b8:27:eb:11:22:33", Dst: "ff:ff:ff:ff:ff:ff", SrcMAC: "b8:27:eb:11:22:33", DstMAC: "ff:ff:ff:ff:ff:ff",
			Network: "ARP", Protocol: "ARP", Info: "Who has 10.0.0.9? Tell 10.0.0.1", Layers: []string{"eth", "arp"}},
		{Seq: 5, Timestamp: at(4), TSNs: model.Int64(at(4).UnixNano()), CapLen: 60, WireLen: 42,
			Src: "10.0.0.3", Dst: "10.0.0.1", SrcMAC: "0c:29:00:00:00:01", DstMAC: "b8:27:eb:11:22:33",
			SrcIP: "10.0.0.3", DstIP: "10.0.0.1", Network: "IPv4", Transport: "ICMP", Protocol: "ICMP",
			Info: "Echo (ping) request id=0x0001 seq=1/256 (ttl=64)", Layers: []string{"eth", "ipv4", "icmp"}},
	}
	rows := make([]PacketRow, 0, len(packets))
	for _, p := range packets {
		rows = append(rows, PacketRow{Packet: p, Tree: []byte(`{"name":"frame","offset":0,"length":0}`), Raw: []byte{0x00, 0x01, byte(p.Seq)}})
	}
	if err := s.InsertPackets(context.Background(), captureID, rows, nil); err != nil {
		t.Fatalf("InsertPackets: %v", err)
	}
	return packets
}

func seqs(page model.Page[model.Packet]) []int64 {
	out := make([]int64, 0, len(page.Items))
	for _, p := range page.Items {
		out = append(out, p.Seq)
	}
	return out
}

func TestInsertPacketsStoresRowsAndProgress(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "demo")
	first, last := seedBase.UnixNano(), seedBase.Add(4*time.Second).UnixNano()

	seedPackets(t, s, c.ID)
	progress := CaptureProgress{
		BytesRead: 50, PacketCount: 5, TotalBytes: 702, FirstTSNs: &first, LastTSNs: &last,
		Protocols: []model.ProtocolStat{{Name: "HTTP", Packets: 2, Bytes: 300}},
	}
	if err := s.InsertPackets(ctx, c.ID, nil, &progress); err != nil {
		t.Fatalf("InsertPackets with only progress: %v", err)
	}

	stored, err := s.GetCapture(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	// The capture was created with Size 100, so 50 bytes read is half of it.
	if stored.BytesRead != 50 || stored.PacketCount != 5 || stored.TotalBytes != 702 || stored.Progress != 0.5 || stored.DurationS != 4 {
		t.Errorf("capture after progress update: BytesRead=%d PacketCount=%d TotalBytes=%d Progress=%v DurationS=%v",
			stored.BytesRead, stored.PacketCount, stored.TotalBytes, stored.Progress, stored.DurationS)
	}
	if stored.FirstTS == nil || stored.FirstTS.UnixNano() != first || stored.LastTS == nil || stored.LastTS.UnixNano() != last {
		t.Errorf("capture time range = %v .. %v", stored.FirstTS, stored.LastTS)
	}
	if len(stored.Protocols) != 1 || stored.Protocols[0].Name != "HTTP" {
		t.Errorf("capture protocols = %+v", stored.Protocols)
	}
}

func TestInsertPacketsRejectsUnknownCapture(t *testing.T) {
	s := newTestStore(t)
	err := s.InsertPackets(context.Background(), 999, []PacketRow{{Packet: model.Packet{Seq: 1}, Tree: []byte(`{}`), Raw: []byte{0}}}, nil)
	if err == nil {
		t.Fatal("InsertPackets into a missing capture succeeded, want error")
	}
}

func TestInsertPacketsIsAtomicOnFailure(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "demo")
	batch := func(seqs ...int64) []PacketRow {
		rows := make([]PacketRow, 0, len(seqs))
		for _, seq := range seqs {
			rows = append(rows, PacketRow{Packet: model.Packet{Seq: seq}, Tree: []byte(`{}`), Raw: []byte{0}})
		}
		return rows
	}
	if err := s.InsertPackets(ctx, c.ID, batch(1, 2), nil); err != nil {
		t.Fatal(err)
	}

	if err := s.InsertPackets(ctx, c.ID, batch(3, 1), nil); err == nil {
		t.Fatal("inserting a duplicate seq succeeded, want error")
	}
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM packets WHERE capture_id = ?`, c.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Errorf("packets after a failed batch = %d, want 2; the whole batch must roll back", count)
	}
}

func TestListPacketsFilters(t *testing.T) {
	s := newTestStore(t)
	c := createCapture(t, s, "demo")
	seedPackets(t, s, c.ID)
	from, to := seedBase.Add(time.Second).UnixNano(), seedBase.Add(3*time.Second).UnixNano()

	cases := []struct {
		name string
		f    model.PacketFilter
		want []int64
	}{
		{"no filter", model.PacketFilter{}, []int64{1, 2, 3, 4, 5}},
		{"protocol is case-insensitive", model.PacketFilter{Protocols: []string{"dns"}}, []int64{3}},
		{"protocols match any", model.PacketFilter{Protocols: []string{"DNS", "arp"}}, []int64{3, 4}},
		{"ip matches either side", model.PacketFilter{IP: "10.0.0.2"}, []int64{1, 2}},
		{"src_ip", model.PacketFilter{SrcIP: "10.0.0.1"}, []int64{1, 3}},
		{"dst_ip", model.PacketFilter{DstIP: "10.0.0.1"}, []int64{2, 5}},
		{"ip and src_ip combine with AND", model.PacketFilter{IP: "224.0.0.251", SrcIP: "10.0.0.1"}, []int64{3}},
		{"port matches either side", model.PacketFilter{Port: ptr(uint16(80))}, []int64{1, 2}},
		{"src_port", model.PacketFilter{SrcPort: ptr(uint16(80))}, []int64{2}},
		{"dst_port", model.PacketFilter{DstPort: ptr(uint16(5353))}, []int64{3}},
		{"q searches info, src and dst ignoring case", model.PacketFilter{Q: "WHO HAS"}, []int64{4}},
		{"q matches an address", model.PacketFilter{Q: "10.0.0.3"}, []int64{5}},
		{"q treats LIKE wildcards literally", model.PacketFilter{Q: "GET %"}, []int64{}},
		{"time window is inclusive on both ends", model.PacketFilter{FromTSNs: &from, ToTSNs: &to}, []int64{2, 3, 4}},
	}
	for _, tc := range cases {
		tc.f.Page, tc.f.PageSize = 1, 50
		page, err := s.ListPackets(context.Background(), c.ID, tc.f)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if page.Total != int64(len(tc.want)) || !reflect.DeepEqual(seqs(page), tc.want) {
			t.Errorf("%s: total=%d seqs=%v, want %d %v", tc.name, page.Total, seqs(page), len(tc.want), tc.want)
		}
	}
}

func TestListPacketsPaginatesInSeqOrder(t *testing.T) {
	s := newTestStore(t)
	c := createCapture(t, s, "demo")
	seedPackets(t, s, c.ID)

	page, err := s.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 2, PageSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 5 || page.Page != 2 || page.PageSize != 2 || !reflect.DeepEqual(seqs(page), []int64{3, 4}) {
		t.Errorf("page 2 = %+v, want seqs [3 4]", page)
	}
	first := page.Items[0]
	if first.ID == 0 || first.CaptureID != c.ID || first.Timestamp.UnixNano() != int64(first.TSNs) || first.TSNs != model.Int64(seedBase.Add(2*time.Second).UnixNano()) {
		t.Errorf("first item was not scanned back correctly: %+v", first)
	}
}

func TestListPacketsUnknownCapture(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.ListPackets(context.Background(), 999, model.PacketFilter{Page: 1, PageSize: 10}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ListPackets on a missing capture error = %v, want ErrNotFound", err)
	}
}

func TestGetPacketReturnsDetail(t *testing.T) {
	s := newTestStore(t)
	c := createCapture(t, s, "demo")
	seedPackets(t, s, c.ID)

	page, err := s.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 1, PageSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.GetPacket(context.Background(), page.Items[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if string(d.Tree) != `{"name":"frame","offset":0,"length":0}` {
		t.Errorf("Tree = %s", d.Tree)
	}
	if want := hex.EncodeToString([]byte{0x00, 0x01, 0x01}); d.RawHex != want {
		t.Errorf("RawHex = %s, want %s", d.RawHex, want)
	}
	if want := base64.StdEncoding.EncodeToString([]byte{0x00, 0x01, 0x01}); d.RawBase64 != want {
		t.Errorf("RawBase64 = %s, want %s", d.RawBase64, want)
	}
	if d.Seq != 1 || d.Protocol != "HTTP" || !reflect.DeepEqual(d.Layers, []string{"eth", "ipv4", "tcp", "http"}) {
		t.Errorf("summary columns = %+v", d.Packet)
	}

	page, err = s.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 1, PageSize: 5})
	if err != nil {
		t.Fatal(err)
	}
	d, err = s.GetPacket(context.Background(), page.Items[3].ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.SrcPort != nil || d.DstPort != nil || d.Layers == nil {
		t.Errorf("ARP packet should have nil ports and a non-nil Layers: %+v", d.Packet)
	}
}

func TestGetPacketNotFound(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.GetPacket(context.Background(), 999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetPacket(999) error = %v, want ErrNotFound", err)
	}
}

func TestDeleteCaptureRemovesMoreThanOneChunk(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "big")
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	for batch := 0; batch < 3; batch++ {
		rows := make([]PacketRow, 0, 10000)
		for i := 0; i < 10000; i++ {
			seq := int64(batch*10000 + i + 1)
			rows = append(rows, PacketRow{Packet: model.Packet{Seq: seq, Layers: []string{"eth"}}, Tree: []byte(`{}`), Raw: []byte{0}})
		}
		if err := s.InsertPackets(ctx, c.ID, rows, nil); err != nil {
			t.Fatalf("InsertPackets batch %d: %v", batch, err)
		}
	}
	if err := s.DeleteCapture(ctx, c.ID); err != nil {
		t.Fatalf("DeleteCapture: %v", err)
	}
	for _, table := range []string{"packets", "packet_details", "captures"} {
		var count int
		if err := s.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Errorf("%s still has %d rows", table, count)
		}
	}
}

func TestGetPacketHandlesEmptyRaw(t *testing.T) {
	s := newTestStore(t)
	c := createCapture(t, s, "demo")
	rows := []PacketRow{{Packet: model.Packet{Seq: 1}, Tree: []byte(`{}`), Raw: []byte{}}}
	if err := s.InsertPackets(context.Background(), c.ID, rows, nil); err != nil {
		t.Fatalf("InsertPackets with an empty raw payload: %v", err)
	}
	d, err := s.GetPacket(context.Background(), 1)
	if err != nil || d.RawHex != "" || !strings.HasPrefix(string(d.Tree), "{") {
		t.Errorf("GetPacket = %+v, %v", d, err)
	}
}

func TestProtocolFilterUsesItsIndex(t *testing.T) {
	s := newTestStore(t)
	where, args := packetWhere(model.PacketFilter{Protocols: []string{"dns"}})
	rows, err := s.db.Query(`EXPLAIN QUERY PLAN SELECT id FROM packets WHERE capture_id = ?`+where+` ORDER BY seq LIMIT ?`, append(prepend(1, args), 10)...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(plan, "; "); !strings.Contains(got, "packets_capture_protocol") {
		t.Errorf("query plan for a protocol filter = %q; want it to use packets_capture_protocol", got)
	}
}
