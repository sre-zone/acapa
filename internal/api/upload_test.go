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

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

type uploadPart struct {
	field    string
	filename string // non-empty makes a file part
	content  []byte
}

// uploadMultipart encodes parts into a multipart/form-data body and returns its Content-Type.
func uploadMultipart(t *testing.T, parts ...uploadPart) (string, []byte) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for _, part := range parts {
		if part.filename != "" {
			fw, err := w.CreateFormFile(part.field, part.filename)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fw.Write(part.content); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := w.WriteField(part.field, string(part.content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return w.FormDataContentType(), buf.Bytes()
}

// callUpload posts a multipart body to the captures endpoint.
func callUpload(t *testing.T, h http.Handler, contentType string, body []byte) response {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/captures", bytes.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	h.ServeHTTP(rec, req)
	res := response{status: rec.Code, header: rec.Header()}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &res.body); err != nil {
			t.Fatalf("upload response is not a JSON object: %q", rec.Body.String())
		}
	}
	return res
}

// pcapContent builds a one-packet pcap file with an HTTP request over IPv4.
func pcapContent(t *testing.T) []byte {
	t.Helper()
	frame := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 80),
		gopacket.Payload([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")))
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(frame), Length: len(frame)}, frame); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestUploadCapture(t *testing.T) {
	api, _, uploads, tmp := newTestAPIWithSize(t, 1<<20)
	h := api.Routes()
	content := pcapContent(t)
	sum := sha256.Sum256(content)
	ct, body := uploadMultipart(t,
		uploadPart{field: "file", filename: "demo.pcap", content: content},
		uploadPart{field: "name", content: []byte("my capture")})
	res := callUpload(t, h, ct, body)
	if res.status != http.StatusAccepted {
		t.Fatalf("upload status = %d, want 202; body %s", res.status, res.body)
	}
	if got := res.header.Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Errorf("upload response Content-Type = %q, want application/json", got)
	}
	var c model.Capture
	decode(t, res, &c)
	if c.ID == 0 || c.Name != "my capture" || c.Filename != "demo.pcap" || c.Status != model.StatusQueued || c.Size != int64(len(content)) ||
		c.SHA256 != hex.EncodeToString(sum[:]) || c.Format != "pcap" || c.Progress != 0 {
		t.Errorf("upload response = %+v", c)
	}
	stored, err := os.ReadFile(filepath.Join(uploads, id(c.ID)))
	if err != nil || !bytes.Equal(stored, content) {
		t.Errorf("upload file: %v, equal = %v", err, bytes.Equal(stored, content))
	}
	if entries, err := os.ReadDir(tmp); err != nil || len(entries) != 0 {
		t.Errorf("tmp holds %d entries, %v; want empty", len(entries), err)
	}

	// Without a name part the display name is the uploaded file name.
	ct, body = uploadMultipart(t, uploadPart{field: "file", filename: "other.pcap", content: content})
	res = callUpload(t, h, ct, body)
	if res.status != http.StatusAccepted {
		t.Fatalf("upload without a name status = %d, want 202; body %s", res.status, res.body)
	}
	var other model.Capture
	decode(t, res, &other)
	if other.Name != "other.pcap" {
		t.Errorf("name without a name part = %q, want other.pcap", other.Name)
	}
}

func TestUploadCaptureRejectsBadRequests(t *testing.T) {
	content := pcapContent(t)
	for _, c := range []struct {
		name        string
		contentType string
		body        []byte
		parts       []uploadPart
		maxSize     int64
		status      int
		code        string
	}{
		{"not multipart", "application/json", []byte(`{}`), nil, 1 << 20, http.StatusBadRequest, "bad_request"},
		{"malformed body", "multipart/form-data; boundary=xyz", []byte("--xyz\r\nnot a header\r\n\r\nbody\r\n--xyz--\r\n"), nil, 1 << 20, http.StatusBadRequest, "bad_request"},
		{"no file part", "", nil, []uploadPart{{field: "name", content: []byte("only a name")}}, 1 << 20, http.StatusBadRequest, "bad_request"},
		{"two file parts", "", nil, []uploadPart{{field: "file", filename: "a.pcap", content: content}, {field: "file", filename: "b.pcap", content: content}}, 1 << 20, http.StatusBadRequest, "bad_request"},
		{"empty file", "", nil, []uploadPart{{field: "file", filename: "a.pcap"}}, 1 << 20, http.StatusBadRequest, "bad_request"},
		{"not a capture", "", nil, []uploadPart{{field: "file", filename: "a.pcap", content: []byte("hello")}}, 1 << 20, http.StatusBadRequest, "unsupported_format"},
		{"over the limit", "", nil, []uploadPart{{field: "file", filename: "a.pcap", content: content}}, int64(len(content)) - 1, http.StatusRequestEntityTooLarge, "payload_too_large"},
	} {
		t.Run(c.name, func(t *testing.T) {
			api, st, uploads, tmp := newTestAPIWithSize(t, c.maxSize)
			ct, body := c.contentType, c.body
			if len(c.parts) > 0 {
				ct, body = uploadMultipart(t, c.parts...)
			}
			wantError(t, callUpload(t, api.Routes(), ct, body), c.status, c.code)
			page, err := st.ListCaptures(context.Background(), model.CaptureFilter{Page: 1, PageSize: 10})
			if err != nil || page.Total != 0 {
				t.Errorf("captures = %d, %v; want none", page.Total, err)
			}
			for _, dir := range []string{uploads, tmp} {
				if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
					t.Errorf("%s holds %d entries, %v; want empty", dir, len(entries), err)
				}
			}
		})
	}
}

func TestDeleteCaptureRemovesTheUploadFile(t *testing.T) {
	api, st, uploads, _ := newTestAPIWithSize(t, 1<<20)
	h := api.Routes()
	content := pcapContent(t)
	ct, body := uploadMultipart(t, uploadPart{field: "file", filename: "demo.pcap", content: content})
	res := callUpload(t, h, ct, body)
	if res.status != http.StatusAccepted {
		t.Fatalf("upload status = %d, want 202", res.status)
	}
	var c model.Capture
	decode(t, res, &c)

	wantError(t, call(t, h, http.MethodDelete, "/api/v1/captures/"+id(c.ID)), http.StatusConflict, "conflict")
	if _, err := os.Stat(filepath.Join(uploads, id(c.ID))); err != nil {
		t.Errorf("upload file after a refused delete: %v, want it kept", err)
	}
	if err := st.FinishCapture(context.Background(), c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	res = call(t, h, http.MethodDelete, "/api/v1/captures/"+id(c.ID))
	if res.status != http.StatusNoContent || res.body != nil {
		t.Errorf("DELETE of a finished capture = %d %s, want 204 without a body", res.status, res.body)
	}
	if _, err := os.Stat(filepath.Join(uploads, id(c.ID))); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("upload file after deletion: %v, want it removed", err)
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/"+id(c.ID)), http.StatusNotFound, "not_found")
}
