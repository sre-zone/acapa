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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"os"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/pcapfile"
	"github.com/sre-zone/acapa/internal/store"
)

// Upload errors the API turns into client errors.
var (
	ErrBadMultipart = errors.New("malformed multipart upload")
	ErrNoFile       = errors.New("the upload has no file part")
	ErrTooManyFiles = errors.New("the upload has more than one file part")
	ErrEmptyFile    = errors.New("the uploaded file is empty")
	ErrTooLarge     = errors.New("the uploaded file is too large")
)

const (
	headBytes   = 12
	maxNameSize = 1024
)

// upload is the temporary file of one multipart file part while it is being received.
type upload struct {
	path     string
	file     *os.File
	filename string
	size     int64
	sum      string
	head     [headBytes]byte
	headN    int
}

// cleanup closes and removes the temporary file; after a successful rename path is empty and nothing is removed.
func (u *upload) cleanup() {
	if u.file != nil {
		u.file.Close()
		u.file = nil
	}
	if u.path != "" {
		os.Remove(u.path)
		u.path = ""
	}
}

// readFile streams part into a new temporary file in tmpDir, hashing it, counting its bytes and keeping the first headBytes for Sniff. A file larger than maxSize is refused.
func (u *upload) readFile(part *multipart.Part, tmpDir string, maxSize int64) error {
	f, err := os.CreateTemp(tmpDir, "upload-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	u.path, u.file, u.filename = f.Name(), f, part.FileName()
	hasher := sha256.New()
	var buf [32 * 1024]byte
	limited := &io.LimitedReader{R: part, N: maxSize + 1}
	for {
		n, rerr := limited.Read(buf[:])
		if n > 0 {
			u.size += int64(n)
			if u.size > maxSize {
				return fmt.Errorf("%w: more than %d bytes", ErrTooLarge, maxSize)
			}
			if _, werr := f.Write(buf[:n]); werr != nil {
				return fmt.Errorf("write temp file: %w", werr)
			}
			hasher.Write(buf[:n])
			if u.headN < headBytes {
				u.headN += copy(u.head[u.headN:], buf[:n])
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return fmt.Errorf("%w: read file part: %v", ErrBadMultipart, rerr)
		}
	}
	u.sum = hex.EncodeToString(hasher.Sum(nil))
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	u.file = nil
	return nil
}

// Receive reads a multipart/form-data upload from body. The file part is streamed into a temporary file in the temp directory while its SHA-256 and size are computed and its first bytes kept for format sniffing; the name part may come before or after it. After the whole body has been read a queued capture record is created, the file is moved to uploads/{id} and the worker is woken. Any failure removes the temporary file.
func (s *Service) Receive(ctx context.Context, contentType string, body io.Reader) (*model.Capture, error) {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType != "multipart/form-data" || params["boundary"] == "" {
		return nil, fmt.Errorf("%w: Content-Type must be multipart/form-data", ErrBadMultipart)
	}
	mr := multipart.NewReader(body, params["boundary"])
	var (
		a     upload
		name  string
		files int
	)
	defer a.cleanup()
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrBadMultipart, err)
		}
		err = s.handlePart(part, &a, &name, &files)
		part.Close()
		if err != nil {
			return nil, err
		}
	}
	if files == 0 {
		return nil, ErrNoFile
	}
	if a.size == 0 {
		return nil, ErrEmptyFile
	}
	format, err := pcapfile.Sniff(a.head[:a.headN])
	if err != nil {
		return nil, err
	}
	if name == "" {
		name = a.filename
	}
	// The worker may not see the queued record until its upload file is in place.
	s.mu.Lock()
	defer s.mu.Unlock()
	capture, err := s.store.CreateCapture(ctx, store.NewCapture{
		Name: name, Filename: a.filename, Size: a.size, SHA256: a.sum, Format: string(format),
	})
	if err != nil {
		return nil, err
	}
	if err := os.Rename(a.path, s.uploadPath(capture.ID)); err != nil {
		a.cleanup()
		if ferr := s.store.FinishCapture(context.WithoutCancel(ctx), capture.ID, model.StatusFailed, fmt.Sprintf("store the upload file: %v", err)); ferr != nil {
			slog.Error("ingest: mark capture failed after a rename error", "capture", capture.ID, "err", ferr)
		}
		return nil, fmt.Errorf("store upload file of capture %d: %w", capture.ID, err)
	}
	a.path = ""
	s.Notify()
	return capture, nil
}

// handlePart receives one part: the file part goes to a temporary file and the name part to name. Other parts are ignored.
func (s *Service) handlePart(part *multipart.Part, a *upload, name *string, files *int) error {
	switch part.FormName() {
	case "file":
		*files++
		if *files > 1 {
			return ErrTooManyFiles
		}
		return a.readFile(part, s.tmpDir, s.maxSize)
	case "name":
		value, err := io.ReadAll(io.LimitReader(part, maxNameSize+1))
		if err != nil {
			return fmt.Errorf("%w: read name part: %v", ErrBadMultipart, err)
		}
		if len(value) > maxNameSize {
			return fmt.Errorf("%w: the name part is longer than %d bytes", ErrBadMultipart, maxNameSize)
		}
		*name = strings.TrimSpace(string(value))
	}
	return nil
}
