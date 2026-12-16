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

package ingest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

func TestRecoverClearsTempAndRequeuesActive(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	ctx := context.Background()
	content := buildPcap(t, sampleFrames()[:1])
	queued := env.upload("queued.pcap", content)
	processing := env.upload("processing.pcap", content)
	if err := env.st.StartCapture(ctx, processing.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	completed := env.upload("completed.pcap", content)
	if err := env.st.FinishCapture(ctx, completed.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	failed := env.upload("failed.pcap", content)
	if err := env.st.FinishCapture(ctx, failed.ID, model.StatusFailed, "broken"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.dir, "tmp", "piece"), []byte("half an upload"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(env.dir, "tmp", "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.dir, "tmp", "dir", "inner"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := env.svc.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if names := env.entries("tmp"); len(names) != 0 {
		t.Errorf("tmp still holds %v after Recover, want empty", names)
	}
	for id, want := range map[int64]model.CaptureStatus{
		queued.ID: model.StatusQueued, processing.ID: model.StatusQueued, completed.ID: model.StatusCompleted, failed.ID: model.StatusFailed,
	} {
		got, err := env.st.GetCapture(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != want {
			t.Errorf("capture %d status = %q, want %q", id, got.Status, want)
		}
	}
	// Processing a requeued capture again parses it from the start.
	env.svc.process(ctx, processing.ID)
	if got, err := env.st.GetCapture(ctx, processing.ID); err != nil || got.Status != model.StatusCompleted || got.PacketCount != 1 {
		t.Errorf("requeued capture after process = %+v, %v; want completed with 1 packet", got, err)
	}
}

func TestDeleteCaptureRemovesTheUploadFile(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	ctx := context.Background()
	c := env.upload("demo.pcap", buildPcap(t, sampleFrames()[:1]))

	if err := env.svc.DeleteCapture(ctx, c.ID); !errors.Is(err, store.ErrBusy) {
		t.Fatalf("DeleteCapture of a queued capture error = %v, want ErrBusy", err)
	}
	if _, err := os.Stat(env.uploadPath(c.ID)); err != nil {
		t.Errorf("upload file after a refused delete: %v, want it kept", err)
	}
	if err := env.st.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	if err := env.svc.DeleteCapture(ctx, c.ID); err != nil {
		t.Fatalf("DeleteCapture: %v", err)
	}
	if _, err := os.Stat(env.uploadPath(c.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("upload file after deletion: %v, want it removed", err)
	}
	if _, err := env.st.GetCapture(ctx, c.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("capture after deletion error = %v, want ErrNotFound", err)
	}
	if err := env.svc.DeleteCapture(ctx, c.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("second DeleteCapture error = %v, want ErrNotFound", err)
	}

	withoutFile := env.upload("gone.pcap", buildPcap(t, sampleFrames()[:1]))
	if err := env.st.FinishCapture(ctx, withoutFile.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(env.uploadPath(withoutFile.ID)); err != nil {
		t.Fatal(err)
	}
	if err := env.svc.DeleteCapture(ctx, withoutFile.ID); err != nil {
		t.Errorf("DeleteCapture of a finished capture without an upload file: %v", err)
	}
}
