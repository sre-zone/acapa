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

func createCapture(t *testing.T, s *Store, name string) *model.Capture {
	t.Helper()
	c, err := s.CreateCapture(context.Background(), NewCapture{Name: name, Filename: name + ".pcap", Size: 100, SHA256: "sha-" + name, Format: "pcap"})
	if err != nil {
		t.Fatalf("CreateCapture(%q): %v", name, err)
	}
	return c
}

func TestFinishCapture(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	failed := createCapture(t, s, "broken")

	if err := s.FinishCapture(ctx, failed.ID, model.StatusFailed, "truncated file"); err != nil {
		t.Fatalf("FinishCapture: %v", err)
	}
	got, err := s.GetCapture(ctx, failed.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusFailed || got.Error != "truncated file" || got.FinishedAt == nil {
		t.Errorf("capture after FinishCapture = status %q error %q finished %v", got.Status, got.Error, got.FinishedAt)
	}
	if err := s.FinishCapture(ctx, failed.ID, model.StatusQueued, ""); err == nil {
		t.Error("FinishCapture with a non-terminal status succeeded, want error")
	}
	if err := s.FinishCapture(ctx, 999, model.StatusCompleted, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("FinishCapture on a missing capture error = %v, want ErrNotFound", err)
	}
}

func TestCaptureWarning(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "damaged")
	const warning = "file offset 24: 817 bytes are not a packet record and were skipped"

	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCaptureWarning(ctx, c.ID, warning); err != nil {
		t.Fatalf("SetCaptureWarning: %v", err)
	}
	got, err := s.GetCapture(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusCompleted || got.Error != "" || got.Warning != warning {
		t.Errorf("capture = status %q error %q warning %q", got.Status, got.Error, got.Warning)
	}
	page, err := s.ListCaptures(ctx, model.CaptureFilter{Page: 1, PageSize: 10})
	if err != nil || len(page.Items) != 1 || page.Items[0].Warning != warning {
		t.Errorf("ListCaptures = %+v, %v; want the warning kept", page.Items, err)
	}
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	if got, err = s.GetCapture(ctx, c.ID); err != nil || got.Warning != "" {
		t.Errorf("warning after StartCapture = %q, %v; want it cleared with the rest of the parse", got.Warning, err)
	}
	if err := s.SetCaptureWarning(ctx, 999, warning); !errors.Is(err, ErrNotFound) {
		t.Errorf("SetCaptureWarning on a missing capture error = %v, want ErrNotFound", err)
	}
}

func TestCreateCaptureReturnsQueuedRow(t *testing.T) {
	s := newTestStore(t)
	c := createCapture(t, s, "demo")

	if c.ID == 0 || c.Name != "demo" || c.Filename != "demo.pcap" || c.Size != 100 || c.SHA256 != "sha-demo" || c.Format != "pcap" {
		t.Errorf("stored fields are wrong: %+v", c)
	}
	if c.Status != model.StatusQueued || c.Error != "" || c.PacketCount != 0 || c.Progress != 0 || c.DurationS != 0 {
		t.Errorf("a new capture should be empty and queued: %+v", c)
	}
	if c.Protocols == nil {
		t.Error("Protocols is nil, want an empty slice so JSON renders []")
	}
	if c.CreatedAt.IsZero() {
		t.Error("CreatedAt is zero")
	}
}

func TestGetCaptureNotFound(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.GetCapture(context.Background(), 999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetCapture(999) error = %v, want ErrNotFound", err)
	}
}

func TestListCapturesIsNewestFirstAndPaged(t *testing.T) {
	s := newTestStore(t)
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		createCapture(t, s, name)
	}

	page, err := s.ListCaptures(context.Background(), model.CaptureFilter{Page: 1, PageSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 5 || len(page.Items) != 2 || page.Items[0].Name != "e" || page.Items[1].Name != "d" {
		t.Errorf("page 1 = %+v, want total 5 and items [e d]", page)
	}

	page, err = s.ListCaptures(context.Background(), model.CaptureFilter{Page: 3, PageSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 5 || len(page.Items) != 1 || page.Items[0].Name != "a" {
		t.Errorf("page 3 = %+v, want total 5 and the last remaining item a", page)
	}

	page, err = s.ListCaptures(context.Background(), model.CaptureFilter{Page: 4, PageSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 5 || page.Items == nil || len(page.Items) != 0 {
		t.Errorf("page 4 = %+v, want total 5 and an empty, non-nil Items", page)
	}
}

func TestListCapturesFiltersByQAndStatus(t *testing.T) {
	s := newTestStore(t)
	failed := createCapture(t, s, "http-one")
	createCapture(t, s, "http-two")
	createCapture(t, s, "dns-one")
	if err := s.FinishCapture(context.Background(), failed.ID, model.StatusFailed, "boom"); err != nil {
		t.Fatal(err)
	}

	page, err := s.ListCaptures(context.Background(), model.CaptureFilter{Q: "http", Page: 1, PageSize: 10})
	if err != nil || page.Total != 2 {
		t.Fatalf("Q=http = %+v, %v; want total 2", page, err)
	}
	page, err = s.ListCaptures(context.Background(), model.CaptureFilter{Status: model.StatusFailed, Page: 1, PageSize: 10})
	if err != nil || page.Total != 1 || page.Items[0].Name != "http-one" {
		t.Fatalf("Status=failed = %+v, %v; want only http-one", page, err)
	}
	page, err = s.ListCaptures(context.Background(), model.CaptureFilter{Q: "http", Status: model.StatusCompleted, Page: 1, PageSize: 10})
	if err != nil || page.Total != 0 {
		t.Fatalf("Q=http Status=completed = %+v, %v; want total 0", page, err)
	}
}

func TestListCapturesTreatsLikeWildcardsLiterally(t *testing.T) {
	s := newTestStore(t)
	createCapture(t, s, "100% done")
	createCapture(t, s, "100 x done")

	for q, want := range map[string]int64{"100%": 1, "10_": 0, "100": 2} {
		page, err := s.ListCaptures(context.Background(), model.CaptureFilter{Q: q, Page: 1, PageSize: 10})
		if err != nil || page.Total != want {
			t.Errorf("Q=%q total = %d, %v; want %d", q, page.Total, err, want)
		}
	}
}

func TestDeleteCaptureRemovesRowAndCascades(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "demo")
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO packets (capture_id, seq, ts_ns, cap_len, wire_len, src, dst, network, transport, protocol, info, layers)
		VALUES (?, 1, 0, 10, 10, 'a', 'b', 'IPv4', 'TCP', 'TCP', '', '[]')`, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO packet_details (packet_id, tree, raw) VALUES (1, '{}', X'00')`); err != nil {
		t.Fatal(err)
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
			t.Errorf("%s still has %d rows after delete", table, count)
		}
	}
	if err := s.DeleteCapture(ctx, c.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting twice error = %v, want ErrNotFound", err)
	}
}

func TestDeleteCaptureRefusesActiveCaptures(t *testing.T) {
	s := newTestStore(t)
	queued := createCapture(t, s, "queued")
	if err := s.DeleteCapture(context.Background(), queued.ID); !errors.Is(err, ErrBusy) {
		t.Fatalf("deleting a queued capture error = %v, want ErrBusy", err)
	}

	processing := createCapture(t, s, "processing")
	if _, err := s.db.Exec(`UPDATE captures SET status = 'processing' WHERE id = ?`, processing.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCapture(context.Background(), processing.ID); !errors.Is(err, ErrBusy) {
		t.Fatalf("deleting a processing capture error = %v, want ErrBusy", err)
	}
}

func TestCreateCaptureWaitsForAnotherWriter(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	locker, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Close()
	if _, err := locker.ExecContext(ctx, `BEGIN EXCLUSIVE`); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := s.CreateCapture(context.Background(), NewCapture{Name: "x", Filename: "x", Format: "pcap"})
		done <- err
	}()

	select {
	case err := <-done:
		t.Fatalf("CreateCapture returned while another connection held the write lock (err=%v); it must wait", err)
	case <-time.After(300 * time.Millisecond):
	}
	if _, err := locker.ExecContext(ctx, `COMMIT`); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("CreateCapture after the lock was released: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("CreateCapture did not finish after the lock was released")
	}
	if elapsed := time.Since(start); elapsed < 300*time.Millisecond {
		t.Errorf("CreateCapture returned after %v; it should have waited for the lock", elapsed)
	}
}
