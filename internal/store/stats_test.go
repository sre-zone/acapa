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
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestProtocolStatsReadsCaptureRow(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "demo")
	want := []model.ProtocolStat{{Name: "HTTP", Packets: 2, Bytes: 300}, {Name: "DNS", Packets: 1, Bytes: 300}}
	if err := s.InsertPackets(ctx, c.ID, nil, &CaptureProgress{Protocols: want}); err != nil {
		t.Fatal(err)
	}

	got, err := s.ProtocolStats(ctx, c.ID)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("ProtocolStats = %+v, %v", got, err)
	}
}

func TestProtocolStatsOfNewCaptureIsEmptyArray(t *testing.T) {
	s := newTestStore(t)
	c := createCapture(t, s, "demo")
	got, err := s.ProtocolStats(context.Background(), c.ID)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("ProtocolStats = %+v, %v; want an empty non-nil slice", got, err)
	}
	if encoded, _ := json.Marshal(got); string(encoded) != "[]" {
		t.Errorf("ProtocolStats JSON = %s, want []", encoded)
	}
}

func TestEndpointStats(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "demo")
	seedPackets(t, s, c.ID)

	want := model.EndpointStats{Total: 4, Items: []model.EndpointStat{
		{IP: "10.0.0.1", Packets: 4, Bytes: 642, PacketsTx: 2, BytesTx: 400, PacketsRx: 2, BytesRx: 242},
		{IP: "10.0.0.2", Packets: 2, Bytes: 300, PacketsTx: 1, BytesTx: 200, PacketsRx: 1, BytesRx: 100},
		{IP: "10.0.0.3", Packets: 1, Bytes: 42, PacketsTx: 1, BytesTx: 42},
		{IP: "224.0.0.251", Packets: 1, Bytes: 300, PacketsRx: 1, BytesRx: 300},
	}}
	for name, by := range map[string]model.SortBy{"packets": model.SortByPackets, "default": ""} {
		got, err := s.EndpointStats(ctx, c.ID, by, 10)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("EndpointStats(by=%s) = %+v, %v", name, got, err)
		}
	}

	got, err := s.EndpointStats(ctx, c.ID, model.SortByBytes, 3)
	wantBytes := model.EndpointStats{Total: 4, Items: []model.EndpointStat{
		want.Items[0], want.Items[1], want.Items[3],
	}}
	if err != nil || !reflect.DeepEqual(got, wantBytes) {
		t.Errorf("EndpointStats(by=bytes, limit=3) = %+v, %v", got, err)
	}
}

func TestConversationStats(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "demo")
	seedPackets(t, s, c.ID)

	want := []model.ConversationStat{
		{A: "10.0.0.1:1234", B: "10.0.0.2:80", Transport: "TCP", Packets: 2, Bytes: 300, PacketsAB: 1, BytesAB: 100, PacketsBA: 1, BytesBA: 200},
		{A: "10.0.0.1:0", B: "10.0.0.3:0", Transport: "ICMP", Packets: 1, Bytes: 42, PacketsBA: 1, BytesBA: 42},
		{A: "10.0.0.1:5353", B: "224.0.0.251:5353", Transport: "UDP", Packets: 1, Bytes: 300, PacketsAB: 1, BytesAB: 300},
	}
	got, err := s.ConversationStats(ctx, c.ID, model.SortByPackets, 10)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("ConversationStats = %+v, %v", got, err)
	}
	// By bytes the two 300-byte conversations come first, ordered by their smaller endpoint.
	got, err = s.ConversationStats(ctx, c.ID, model.SortByBytes, 2)
	if wantByBytes := []model.ConversationStat{want[0], want[2]}; err != nil || !reflect.DeepEqual(got, wantByBytes) {
		t.Errorf("ConversationStats(by=bytes, limit=2) = %+v, %v", got, err)
	}
}

func TestTimeline(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "demo")
	seedPackets(t, s, c.ID)
	first, last := seedBase.UnixNano(), seedBase.Add(4*time.Second).UnixNano()
	if err := s.InsertPackets(ctx, c.ID, nil, &CaptureProgress{FirstTSNs: &first, LastTSNs: &last}); err != nil {
		t.Fatal(err)
	}

	tl, err := s.Timeline(ctx, c.ID, 4)
	if err != nil {
		t.Fatal(err)
	}
	if tl.StartTS.UnixNano() != first || tl.BucketNS != int64(time.Second) || len(tl.Items) != 5 {
		t.Fatalf("Timeline(4) start=%v bucket_ns=%d items=%d, want start=seedBase bucket_ns=1s items=5", tl.StartTS, tl.BucketNS, len(tl.Items))
	}
	wantBytes := []int64{100, 200, 300, 60, 42}
	for i, item := range tl.Items {
		if item.Packets != 1 || item.Bytes != wantBytes[i] || item.TS.UnixNano() != first+int64(i)*int64(time.Second) {
			t.Errorf("Timeline(4) item %d = %+v", i, item)
		}
	}

	tl, err = s.Timeline(ctx, c.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	if tl.BucketNS != 40000000 || len(tl.Items) != 101 {
		t.Fatalf("Timeline(100) bucket_ns=%d items=%d, want 40000000 and 101", tl.BucketNS, len(tl.Items))
	}
	if tl.Items[1].Packets != 0 || tl.Items[25].Packets != 1 || tl.Items[25].Bytes != 200 {
		t.Errorf("Timeline(100): item 1 = %+v (want 0 packets), item 25 = %+v (want 1 packet, 200 bytes)", tl.Items[1], tl.Items[25])
	}
}

func TestTimelineOfSinglePacket(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "single")
	at := seedBase.Add(90 * time.Millisecond)
	ns := at.UnixNano()
	rows := []PacketRow{{Packet: model.Packet{Seq: 1, Timestamp: model.NewNanoTime(at), TSNs: model.Int64(ns), WireLen: 60, Layers: []string{"eth"}}, Tree: []byte(`{}`), Raw: []byte{0}}}
	if err := s.InsertPackets(ctx, c.ID, rows, &CaptureProgress{PacketCount: 1, TotalBytes: 60, FirstTSNs: &ns, LastTSNs: &ns}); err != nil {
		t.Fatal(err)
	}

	tl, err := s.Timeline(ctx, c.ID, 120)
	if err != nil {
		t.Fatal(err)
	}
	if tl.StartTS.UnixNano() != ns || tl.BucketNS != 1 || len(tl.Items) != 1 || tl.Items[0].Packets != 1 || tl.Items[0].Bytes != 60 {
		t.Errorf("Timeline of one packet = %+v, want a single bucket holding that packet", tl)
	}
}

func TestStatsOfUnknownCapture(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if _, err := s.EndpointStats(ctx, 999, "", 10); !errors.Is(err, ErrNotFound) {
		t.Errorf("EndpointStats error = %v, want ErrNotFound", err)
	}
	if _, err := s.ConversationStats(ctx, 999, "", 10); !errors.Is(err, ErrNotFound) {
		t.Errorf("ConversationStats error = %v, want ErrNotFound", err)
	}
	if _, err := s.Timeline(ctx, 999, 120); !errors.Is(err, ErrNotFound) {
		t.Errorf("Timeline error = %v, want ErrNotFound", err)
	}
}

func TestStatsOfCaptureWithoutPackets(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "empty")

	endpoints, err := s.EndpointStats(ctx, c.ID, "", 10)
	if err != nil || endpoints.Total != 0 || endpoints.Items == nil || len(endpoints.Items) != 0 {
		t.Errorf("EndpointStats = %+v, %v; want total 0 and an empty Items", endpoints, err)
	}
	conversations, err := s.ConversationStats(ctx, c.ID, "", 10)
	if err != nil || conversations == nil || len(conversations) != 0 {
		t.Errorf("ConversationStats = %+v, %v; want an empty non-nil slice", conversations, err)
	}
	tl, err := s.Timeline(ctx, c.ID, 120)
	if err != nil || tl.Items == nil || len(tl.Items) != 0 {
		t.Errorf("Timeline = %+v, %v; want an empty Items", tl, err)
	}
}

func TestTimelineRejectsInvertedTimeRange(t *testing.T) {
	s := newTestStore(t)
	c := createCapture(t, s, "inverted")
	first, last := seedBase.UnixNano(), seedBase.Add(-time.Second).UnixNano()
	if err := s.InsertPackets(context.Background(), c.ID, nil, &CaptureProgress{FirstTSNs: &first, LastTSNs: &last}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Timeline(context.Background(), c.ID, 120); err == nil {
		t.Fatal("Timeline with the last timestamp before the first succeeded, want error")
	}
}
