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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"mime/multipart"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/pcapfile"
	"github.com/sre-zone/acapa/internal/store"
	"github.com/sre-zone/acapa/internal/testpackets"
)

var testBase = time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)

// testEnv is a service over a fresh store with uploads and temp directories under one temporary directory.
type testEnv struct {
	t   *testing.T
	svc *Service
	st  *store.Store
	dir string
}

func newTestEnv(t *testing.T, maxSize int64) *testEnv {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "acapa.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	for _, name := range []string{"uploads", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return &testEnv{t: t, svc: New(st, filepath.Join(dir, "uploads"), filepath.Join(dir, "tmp"), maxSize), st: st, dir: dir}
}

func (e *testEnv) uploadPath(id int64) string {
	return filepath.Join(e.dir, "uploads", strconv.FormatInt(id, 10))
}

// entries lists the file names in one of the data directories.
func (e *testEnv) entries(dir string) []string {
	items, err := os.ReadDir(filepath.Join(e.dir, dir))
	if err != nil {
		e.t.Fatal(err)
	}
	names := make([]string, len(items))
	for i, item := range items {
		names[i] = item.Name()
	}
	return names
}

// sampleFrames returns three Ethernet frames: an HTTP request over IPv4, an ARP request and an mDNS query over IPv6.
func sampleFrames() [][]byte {
	return [][]byte{
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 80),
			gopacket.Payload([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(5353, 5353),
			gopacket.Payload(testpackets.DNSQuery(0, "printer.local"))),
	}
}

// buildPcap encodes frames into pcap bytes, each frame one second after the one before.
func buildPcap(t *testing.T, frames [][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for i, data := range frames {
		info := gopacket.CaptureInfo{Timestamp: testBase.Add(time.Duration(i) * time.Second), CaptureLength: len(data), Length: len(data)}
		if err := w.WritePacket(info, data); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

type formPart struct {
	field    string
	filename string // non-empty makes a file part
	content  []byte
}

// multipartUpload encodes parts into a multipart/form-data body and returns its Content-Type.
func multipartUpload(t *testing.T, parts ...formPart) (string, []byte) {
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

// assertNoCapture checks that no capture was stored and that neither data directory holds a file.
func assertNoCapture(t *testing.T, env *testEnv) {
	t.Helper()
	page, err := env.st.ListCaptures(context.Background(), model.CaptureFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 0 {
		t.Errorf("captures stored = %d, %v; want none", page.Total, err)
	}
	for _, dir := range []string{"tmp", "uploads"} {
		if names := env.entries(dir); len(names) != 0 {
			t.Errorf("%s holds %v, want no files", dir, names)
		}
	}
}

func TestReceiveStoresAQueuedCapture(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	content := buildPcap(t, sampleFrames())
	sum := sha256.Sum256(content)
	ct, body := multipartUpload(t,
		formPart{field: "file", filename: "demo.pcap", content: content},
		formPart{field: "name", content: []byte("  My demo  ")})
	c, err := env.svc.Receive(context.Background(), ct, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("Receive: %v", err)
	}
	if c.Status != model.StatusQueued || c.Name != "My demo" || c.Filename != "demo.pcap" || c.Size != int64(len(content)) ||
		c.SHA256 != hex.EncodeToString(sum[:]) || c.Format != "pcap" {
		t.Errorf("capture = %+v", c)
	}
	stored, err := os.ReadFile(env.uploadPath(c.ID))
	if err != nil || !bytes.Equal(stored, content) {
		t.Errorf("upload file: %v, equal = %v", err, bytes.Equal(stored, content))
	}
	if names := env.entries("tmp"); len(names) != 0 {
		t.Errorf("tmp holds %v after Receive, want empty", names)
	}
	select {
	case <-env.svc.wake:
	default:
		t.Error("Receive did not notify the worker")
	}
	row, err := env.st.GetCapture(context.Background(), c.ID)
	if err != nil || row.Status != model.StatusQueued {
		t.Errorf("stored capture = %+v, %v; want queued", row, err)
	}
}

func TestReceiveAcceptsTheNamePartAnywhere(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	content := buildPcap(t, sampleFrames()[:1])
	for _, c := range []struct {
		name  string
		parts []formPart
		want  string
	}{
		{"name before the file", []formPart{{field: "name", content: []byte("first")}, {field: "file", filename: "a.pcap", content: content}}, "first"},
		{"no name part", []formPart{{field: "file", filename: "b.pcap", content: content}}, "b.pcap"},
		{"blank name part", []formPart{{field: "file", filename: "c.pcap", content: content}, {field: "name", content: []byte("   ")}}, "c.pcap"},
	} {
		ct, body := multipartUpload(t, c.parts...)
		got, err := env.svc.Receive(context.Background(), ct, bytes.NewReader(body))
		if err != nil {
			t.Fatalf("%s: Receive: %v", c.name, err)
		}
		if got.Name != c.want {
			t.Errorf("%s: name = %q, want %q", c.name, got.Name, c.want)
		}
	}
}

func TestReceiveSniffsTheFormat(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	content := []byte{0x0a, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0}
	ct, body := multipartUpload(t, formPart{field: "file", filename: "demo.pcapng", content: content})
	c, err := env.svc.Receive(context.Background(), ct, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("Receive: %v", err)
	}
	if c.Format != string(pcapfile.PCAPNG) {
		t.Errorf("format = %q, want pcapng", c.Format)
	}
}

func TestReceiveAcceptsAFileAtTheSizeLimit(t *testing.T) {
	content := buildPcap(t, sampleFrames()[:1])
	env := newTestEnv(t, int64(len(content)))
	ct, body := multipartUpload(t, formPart{field: "file", filename: "demo.pcap", content: content})
	if _, err := env.svc.Receive(context.Background(), ct, bytes.NewReader(body)); err != nil {
		t.Fatalf("Receive of a file at the size limit: %v", err)
	}
}

func TestReceiveRejectsBadUploads(t *testing.T) {
	good := buildPcap(t, sampleFrames())
	for _, c := range []struct {
		name        string
		contentType string
		body        []byte
		parts       []formPart
		maxSize     int64
		want        error
	}{
		{"not multipart", "application/json", []byte(`{}`), nil, 1 << 20, ErrBadMultipart},
		{"no boundary", "multipart/form-data", nil, nil, 1 << 20, ErrBadMultipart},
		{"malformed body", "multipart/form-data; boundary=xyz", []byte("--xyz\r\nnot a header\r\n\r\nbody\r\n--xyz--\r\n"), nil, 1 << 20, ErrBadMultipart},
		{"no file part", "", nil, []formPart{{field: "name", content: []byte("only a name")}}, 1 << 20, ErrNoFile},
		{"two file parts", "", nil, []formPart{{field: "file", filename: "a.pcap", content: good}, {field: "file", filename: "b.pcap", content: good}}, 1 << 20, ErrTooManyFiles},
		{"empty file", "", nil, []formPart{{field: "file", filename: "a.pcap"}}, 1 << 20, ErrEmptyFile},
		{"not a capture", "", nil, []formPart{{field: "file", filename: "a.pcap", content: []byte("hello")}}, 1 << 20, pcapfile.ErrUnsupportedFormat},
		{"too short to sniff", "", nil, []formPart{{field: "file", filename: "a.pcap", content: []byte{0xd4, 0xc3, 0xb2}}}, 1 << 20, pcapfile.ErrUnsupportedFormat},
		{"name too long", "", nil, []formPart{{field: "file", filename: "a.pcap", content: good}, {field: "name", content: bytes.Repeat([]byte("a"), maxNameSize+1)}}, 1 << 20, ErrBadMultipart},
		{"over the limit", "", nil, []formPart{{field: "file", filename: "a.pcap", content: good}}, int64(len(good)) - 1, ErrTooLarge},
	} {
		t.Run(c.name, func(t *testing.T) {
			env := newTestEnv(t, c.maxSize)
			ct, body := c.contentType, c.body
			if len(c.parts) > 0 {
				ct, body = multipartUpload(t, c.parts...)
			}
			if _, err := env.svc.Receive(context.Background(), ct, bytes.NewReader(body)); !errors.Is(err, c.want) {
				t.Fatalf("Receive error = %v, want %v", err, c.want)
			}
			assertNoCapture(t, env)
		})
	}
}
