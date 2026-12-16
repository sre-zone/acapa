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
	"errors"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestNextQueued(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if id, ok, err := s.NextQueued(ctx); err != nil || ok {
		t.Fatalf("NextQueued on an empty store = %d, %v, %v; want 0, false, nil", id, ok, err)
	}
	first := createCapture(t, s, "first")
	second := createCapture(t, s, "second")
	if err := s.StartCapture(ctx, second.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	id, ok, err := s.NextQueued(ctx)
	if err != nil || !ok || id != first.ID {
		t.Fatalf("NextQueued = %d, %v, %v; want %d, true, nil", id, ok, err, first.ID)
	}
	if err := s.StartCapture(ctx, first.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	if id, ok, err := s.NextQueued(ctx); err != nil || ok {
		t.Fatalf("NextQueued with nothing queued = %d, %v, %v; want 0, false, nil", id, ok, err)
	}
	third := createCapture(t, s, "third")
	if id, ok, err := s.NextQueued(ctx); err != nil || !ok || id != third.ID {
		t.Fatalf("NextQueued = %d, %v, %v; want %d, true, nil", id, ok, err, third.ID)
	}
}

func TestStartCaptureResetsACapture(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "demo")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC).UnixNano()
	progress := CaptureProgress{BytesRead: 50, PacketCount: 1, TotalBytes: 64, FirstTSNs: &ts, LastTSNs: &ts,
		Protocols: []model.ProtocolStat{{Name: "TCP", Packets: 1, Bytes: 64}}}
	if err := s.InsertPackets(ctx, c.ID, []PacketRow{{Packet: model.Packet{Seq: 1, TSNs: model.Int64(ts), WireLen: 64, Protocol: "TCP"}, Tree: []byte(`{}`), Raw: []byte{1}}}, &progress); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusFailed, "broken"); err != nil {
		t.Fatal(err)
	}
	page, err := s.ListPackets(ctx, c.ID, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("before StartCapture: %d packets, %v; want 1", len(page.Items), err)
	}
	oldPacket := page.Items[0].ID

	if err := s.StartCapture(ctx, c.ID, "pcapng", 101, "Raw IP"); err != nil {
		t.Fatalf("StartCapture: %v", err)
	}
	got, err := s.GetCapture(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusProcessing || got.Error != "" || got.Format != "pcapng" || got.LinkType != 101 || got.LinkTypeName != "Raw IP" {
		t.Errorf("after StartCapture: status %q error %q format %q link type %d %q", got.Status, got.Error, got.Format, got.LinkType, got.LinkTypeName)
	}
	if got.PacketCount != 0 || got.TotalBytes != 0 || got.BytesRead != 0 || got.Progress != 0 || got.DurationS != 0 || got.FirstTS != nil || got.LastTS != nil {
		t.Errorf("after StartCapture the counters should be cleared: %+v", got)
	}
	if len(got.Protocols) != 0 || got.Protocols == nil {
		t.Errorf("after StartCapture protocols = %#v, want an empty slice", got.Protocols)
	}
	if got.StartedAt == nil || got.FinishedAt != nil {
		t.Errorf("after StartCapture started_at = %v finished_at = %v", got.StartedAt, got.FinishedAt)
	}
	page, err = s.ListPackets(ctx, c.ID, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 0 || len(page.Items) != 0 {
		t.Errorf("after StartCapture packets = %d total %d, %v; want none", len(page.Items), page.Total, err)
	}
	if _, err := s.GetPacket(ctx, oldPacket); !errors.Is(err, ErrNotFound) {
		t.Errorf("old packet detail error = %v, want ErrNotFound", err)
	}
	if err := s.StartCapture(ctx, 999, "pcap", 1, "Ethernet"); !errors.Is(err, ErrNotFound) {
		t.Errorf("StartCapture on a missing capture error = %v, want ErrNotFound", err)
	}
}

func TestRequeueActive(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	queued := createCapture(t, s, "queued")
	processing := createCapture(t, s, "processing")
	if err := s.StartCapture(ctx, processing.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	completed := createCapture(t, s, "completed")
	if err := s.FinishCapture(ctx, completed.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	failed := createCapture(t, s, "failed")
	if err := s.FinishCapture(ctx, failed.ID, model.StatusFailed, "broken"); err != nil {
		t.Fatal(err)
	}
	if err := s.RequeueActive(ctx); err != nil {
		t.Fatalf("RequeueActive: %v", err)
	}
	for id, want := range map[int64]model.CaptureStatus{
		queued.ID: model.StatusQueued, processing.ID: model.StatusQueued, completed.ID: model.StatusCompleted, failed.ID: model.StatusFailed,
	} {
		got, err := s.GetCapture(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != want {
			t.Errorf("capture %d status = %q, want %q", id, got.Status, want)
		}
	}
}

func TestRequeueCapture(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "demo")
	if err := s.RequeueCapture(ctx, c.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("RequeueCapture on a queued capture error = %v, want ErrNotFound", err)
	}
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	if err := s.RequeueCapture(ctx, c.ID); err != nil {
		t.Fatalf("RequeueCapture: %v", err)
	}
	got, err := s.GetCapture(ctx, c.ID)
	if err != nil || got.Status != model.StatusQueued {
		t.Fatalf("after RequeueCapture status = %q, %v; want queued", got.Status, err)
	}
	if err := s.RequeueCapture(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("RequeueCapture on a missing capture error = %v, want ErrNotFound", err)
	}
}
