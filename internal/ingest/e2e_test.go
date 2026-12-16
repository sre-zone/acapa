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

package ingest_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/api"
	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestMain(m *testing.M) {
	// The request logger writes one line per request; keep test output readable.
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	os.Exit(m.Run())
}

var testBase = time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)

// packetItem is the part of a packet in the list response the tests check; ts_ns comes as a string and model.Packet cannot decode it directly.
type packetItem struct {
	ID        int64    `json:"id"`
	CaptureID int64    `json:"capture_id"`
	Seq       int64    `json:"seq"`
	Protocol  string   `json:"protocol"`
	Info      string   `json:"info"`
	Layers    []string `json:"layers"`
}

type packetPage struct {
	Total int64        `json:"total"`
	Items []packetItem `json:"items"`
}

// env is the data directory and store of one end-to-end test.
type env struct {
	dir          string
	uploads, tmp string
	st           *store.Store
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "acapa.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	e := &env{dir: dir, uploads: filepath.Join(dir, "uploads"), tmp: filepath.Join(dir, "tmp"), st: st}
	for _, d := range []string{e.uploads, e.tmp} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// serve exposes the API for svc and closes the server when the test ends.
func (e *env) serve(t *testing.T, svc *ingest.Service) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(api.New(e.st, svc).Routes())
	t.Cleanup(srv.Close)
	return srv
}

// run starts the worker of svc and stops it when the test ends.
func (e *env) run(t *testing.T, svc *ingest.Service) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

type formPart struct {
	field    string
	filename string
	content  []byte
}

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

func sampleFrames() [][]byte {
	return [][]byte{
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 80),
			gopacket.Payload([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(5353, 5353),
			gopacket.Payload(testpackets.DNSQuery(0, "printer.local"))),
	}
}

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

func (e *env) upload(t *testing.T, srv *httptest.Server, filename string, content []byte, name string) model.Capture {
	t.Helper()
	parts := []formPart{{field: "file", filename: filename, content: content}}
	if name != "" {
		parts = append(parts, formPart{field: "name", content: []byte(name)})
	}
	ct, body := multipartUpload(t, parts...)
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/captures", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", ct)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("upload = %d %s, want 202", resp.StatusCode, data)
	}
	var c model.Capture
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatalf("upload response: %v; body %s", err, data)
	}
	return c
}

func (e *env) uploadDirect(t *testing.T, svc *ingest.Service, filename string, content []byte) model.Capture {
	t.Helper()
	ct, body := multipartUpload(t, formPart{field: "file", filename: filename, content: content})
	c, err := svc.Receive(context.Background(), ct, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("Receive: %v", err)
	}
	return *c
}

func getJSON(t *testing.T, srv *httptest.Server, method, path string, out any) int {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if out != nil && len(body) > 0 {
		if err := json.Unmarshal(body, out); err != nil {
			t.Fatalf("%s %s: %v; body %s", method, path, err, body)
		}
	}
	return resp.StatusCode
}

func (e *env) waitStatus(t *testing.T, srv *httptest.Server, id int64, want model.CaptureStatus) model.Capture {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var c model.Capture
		if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(id, 10), &c); code != http.StatusOK {
			t.Fatalf("GET capture %d = %d", id, code)
		}
		if c.Status == want {
			return c
		}
		if time.Now().After(deadline) {
			t.Fatalf("capture %d did not reach %q: %+v", id, want, c)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (e *env) uploadFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(e.uploads)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(entries))
	for i, entry := range entries {
		names[i] = entry.Name()
	}
	return names
}

func TestE2EUploadParseAndRetrieve(t *testing.T) {
	e := newEnv(t)
	svc := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	srv := e.serve(t, svc)
	e.run(t, svc)
	frames := sampleFrames()
	c := e.upload(t, srv, "demo.pcap", buildPcap(t, frames), "e2e demo")
	if c.Status != model.StatusQueued || c.ID == 0 {
		t.Fatalf("upload response = %+v, want queued", c)
	}
	got := e.waitStatus(t, srv, c.ID, model.StatusCompleted)
	var wire int64
	for _, f := range frames {
		wire += int64(len(f))
	}
	if got.Name != "e2e demo" || got.Error != "" || got.Format != "pcap" || got.LinkType != 1 || got.LinkTypeName != "Ethernet" {
		t.Errorf("capture = %+v", got)
	}
	if got.PacketCount != 3 || got.TotalBytes != wire || got.Progress != 1 || got.DurationS != 2 {
		t.Errorf("counters = count %d bytes %d progress %v duration %v", got.PacketCount, got.TotalBytes, got.Progress, got.DurationS)
	}
	if len(got.Protocols) != 3 || got.Protocols[0].Name != "ARP" || got.Protocols[1].Name != "HTTP" || got.Protocols[2].Name != "mDNS" {
		t.Errorf("protocols = %+v", got.Protocols)
	}
	if len(e.uploadFiles(t)) != 0 {
		t.Errorf("uploads holds %v after completion, want empty", e.uploadFiles(t))
	}

	var page packetPage
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/packets?page_size=10", &page); code != http.StatusOK || page.Total != 3 {
		t.Fatalf("packets = %d items %d, code %d; want 3", page.Total, len(page.Items), code)
	}
	if page.Items[0].Info != "GET / HTTP/1.1" || page.Items[1].Protocol != "ARP" || page.Items[2].Protocol != "mDNS" {
		t.Errorf("packet list = %+v", page.Items)
	}
	var filtered packetPage
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/packets?protocol=http", &filtered); code != http.StatusOK || filtered.Total != 1 || filtered.Items[0].Protocol != "HTTP" {
		t.Errorf("protocol=HTTP filter = total %d items %+v, code %d", filtered.Total, filtered.Items, code)
	}

	var detail struct {
		Tree      json.RawMessage `json:"tree"`
		RawHex    string          `json:"raw_hex"`
		RawBase64 string          `json:"raw_base64"`
	}
	packetID := page.Items[0].ID
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/packets/"+strconv.FormatInt(packetID, 10), &detail); code != http.StatusOK {
		t.Fatalf("GET packet %d = %d", packetID, code)
	}
	var tree model.Node
	if err := json.Unmarshal(detail.Tree, &tree); err != nil || tree.Name != "Frame" || len(tree.Children) == 0 {
		t.Errorf("packet tree = %q (%d children), %v", tree.Name, len(tree.Children), err)
	}
	if detail.RawHex != hex.EncodeToString(frames[0]) || detail.RawBase64 == "" {
		t.Error("packet raw bytes do not match the first frame")
	}

	var protocols struct {
		Items []model.ProtocolStat `json:"items"`
	}
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/protocols", &protocols); code != http.StatusOK || len(protocols.Items) != 3 {
		t.Errorf("protocol stats = %+v, code %d", protocols.Items, code)
	}
	var endpoints model.EndpointStats
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/endpoints", &endpoints); code != http.StatusOK || endpoints.Total != 4 {
		t.Errorf("endpoint stats = total %d items %d, code %d; want 4", endpoints.Total, len(endpoints.Items), code)
	}
	var conversations struct {
		Items []model.ConversationStat `json:"items"`
	}
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/conversations", &conversations); code != http.StatusOK || len(conversations.Items) != 2 {
		t.Errorf("conversation stats = %+v, code %d; want 2", conversations.Items, code)
	}
	var timeline model.Timeline
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/timeline", &timeline); code != http.StatusOK || len(timeline.Items) == 0 {
		t.Fatalf("timeline = %+v, code %d", timeline, code)
	}
	var inBuckets int64
	for _, b := range timeline.Items {
		inBuckets += b.Packets
	}
	if inBuckets != 3 {
		t.Errorf("timeline buckets hold %d packets, want 3", inBuckets)
	}

	if code := getJSON(t, srv, http.MethodDelete, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10), nil); code != http.StatusNoContent {
		t.Errorf("DELETE capture = %d, want 204", code)
	}
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10), nil); code != http.StatusNotFound {
		t.Errorf("GET deleted capture = %d, want 404", code)
	}
}

func TestE2EFailedCaptureKeepsPartialPackets(t *testing.T) {
	e := newEnv(t)
	svc := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	srv := e.serve(t, svc)
	e.run(t, svc)
	full := buildPcap(t, sampleFrames())
	c := e.upload(t, srv, "cut.pcap", full[:len(full)-10], "")
	got := e.waitStatus(t, srv, c.ID, model.StatusFailed)
	if !strings.Contains(got.Error, "read packet 3") || got.PacketCount != 2 || got.FinishedAt == nil {
		t.Errorf("failed capture = error %q count %d finished_at %v", got.Error, got.PacketCount, got.FinishedAt)
	}
	var page packetPage
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/packets", &page); code != http.StatusOK || page.Total != 2 {
		t.Errorf("kept packets = total %d, code %d; want 2", page.Total, code)
	}
	if len(e.uploadFiles(t)) != 0 {
		t.Errorf("uploads holds %v after a failure, want empty", e.uploadFiles(t))
	}
	if code := getJSON(t, srv, http.MethodDelete, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10), nil); code != http.StatusNoContent {
		t.Errorf("DELETE of a failed capture = %d, want 204", code)
	}
}

func TestE2EDeleteWhileQueuedReturns409(t *testing.T) {
	e := newEnv(t)
	svc := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	srv := e.serve(t, svc)
	c := e.upload(t, srv, "demo.pcap", buildPcap(t, sampleFrames()[:1]), "")
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if code := getJSON(t, srv, http.MethodDelete, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10), &body); code != http.StatusConflict || body.Error.Code != "conflict" {
		t.Errorf("DELETE of a queued capture = %d %+v, want 409 conflict", code, body)
	}
	if len(e.uploadFiles(t)) != 1 {
		t.Errorf("uploads holds %v after a refused delete, want the upload file", e.uploadFiles(t))
	}
}

func TestE2EStartupRecoveryReparsesFromScratch(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	first := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	frames := sampleFrames()
	full := buildPcap(t, frames)
	parsed := e.uploadDirect(t, first, "first.pcap", full)
	queued := e.uploadDirect(t, first, "second.pcap", buildPcap(t, frames[:1]))

	// State a crashed run leaves behind: the capture is processing with one packet stored, and the temp directory holds half an upload.
	if err := e.st.StartCapture(ctx, parsed.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := testBase.UnixNano()
	progress := store.CaptureProgress{BytesRead: 50, PacketCount: 1, TotalBytes: 60, FirstTSNs: &ts, LastTSNs: &ts,
		Protocols: []model.ProtocolStat{{Name: "HTTP", Packets: 1, Bytes: 60}}}
	if err := e.st.InsertPackets(ctx, parsed.ID, []store.PacketRow{{Packet: model.Packet{Seq: 1, TSNs: model.Int64(ts), WireLen: 60, Protocol: "HTTP"}, Tree: []byte(`{"name":"Frame"}`), Raw: []byte{1}}}, &progress); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.tmp, "half"), []byte("half an upload"), 0o644); err != nil {
		t.Fatal(err)
	}

	// A new process: recover, then run the worker and the API.
	second := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	if err := second.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if entries, err := os.ReadDir(e.tmp); err != nil || len(entries) != 0 {
		t.Errorf("tmp holds %d entries after Recover, %v; want empty", len(entries), err)
	}
	srv := e.serve(t, second)
	e.run(t, second)

	got := e.waitStatus(t, srv, parsed.ID, model.StatusCompleted)
	if got.PacketCount != 3 || got.TotalBytes != int64(len(frames[0])+len(frames[1])+len(frames[2])) {
		t.Errorf("recovered capture = count %d bytes %d; want 3 packets", got.PacketCount, got.TotalBytes)
	}
	other := e.waitStatus(t, srv, queued.ID, model.StatusCompleted)
	if other.PacketCount != 1 {
		t.Errorf("second capture = count %d, want 1", other.PacketCount)
	}
	var page packetPage
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(parsed.ID, 10)+"/packets?page_size=10", &page); code != http.StatusOK || page.Total != 3 {
		t.Fatalf("recovered packets = total %d, code %d; want 3", page.Total, code)
	}
	for i, p := range page.Items {
		if p.Seq != int64(i+1) {
			t.Errorf("packet %d has seq %d; want no duplicates after the reparse", i, p.Seq)
		}
	}
	if len(e.uploadFiles(t)) != 0 {
		t.Errorf("uploads holds %v after recovery, want empty", e.uploadFiles(t))
	}
}
