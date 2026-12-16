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
