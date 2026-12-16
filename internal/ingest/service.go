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
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"github.com/sre-zone/acapa/internal/store"
)

// Service receives uploaded capture files and runs the single parsing worker.
type Service struct {
	store      *store.Store
	uploadsDir string
	tmpDir     string
	maxSize    int64
	mu         sync.Mutex
	wake       chan struct{}
}

// New creates a service over st. Uploads are streamed into tmpDir while they arrive and moved to uploadsDir once stored; maxSize is the largest upload accepted, in bytes. mu keeps the worker from picking up a capture between its record being inserted and its upload file being moved into place.
func New(st *store.Store, uploadsDir, tmpDir string, maxSize int64) *Service {
	return &Service{store: st, uploadsDir: uploadsDir, tmpDir: tmpDir, maxSize: maxSize, wake: make(chan struct{}, 1)}
}

// Notify wakes the worker, which waits when the queue is empty.
func (s *Service) Notify() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Service) uploadPath(id int64) string {
	return filepath.Join(s.uploadsDir, strconv.FormatInt(id, 10))
}

// Recover clears the temporary upload directory and moves every queued or processing capture back to the queue. It runs at startup, before the worker.
func (s *Service) Recover(ctx context.Context) error {
	entries, err := os.ReadDir(s.tmpDir)
	if err != nil {
		return fmt.Errorf("read temp directory %s: %w", s.tmpDir, err)
	}
	for _, entry := range entries {
		path := filepath.Join(s.tmpDir, entry.Name())
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("clear temp path %s: %w", path, err)
		}
	}
	if err := s.store.RequeueActive(ctx); err != nil {
		return fmt.Errorf("recover captures: %w", err)
	}
	return nil
}

// DeleteCapture removes a capture and its packets; a queued or processing capture is refused with store.ErrBusy. The upload file, if one is left behind, is removed too.
func (s *Service) DeleteCapture(ctx context.Context, id int64) error {
	if err := s.store.DeleteCapture(ctx, id); err != nil {
		return err
	}
	if err := os.Remove(s.uploadPath(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.WarnContext(ctx, "ingest: remove upload file", "capture", id, "err", err)
	}
	return nil
}
