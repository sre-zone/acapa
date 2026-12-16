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
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

func TestMain(m *testing.M) {
	// The request logger writes one line per request; keep test output readable.
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	os.Exit(m.Run())
}

func newTestAPI(t *testing.T) (*API, *store.Store) {
	api, st, _, _ := newTestAPIWithSize(t, 1<<20)
	return api, st
}

// newTestAPIWithSize builds the API over a fresh store and ingest service and returns the uploads and temp directories.
func newTestAPIWithSize(t *testing.T, maxSize int64) (*API, *store.Store, string, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "acapa.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	uploads, tmp := filepath.Join(dir, "uploads"), filepath.Join(dir, "tmp")
	for _, d := range []string{uploads, tmp} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return New(st, ingest.New(st, uploads, tmp, maxSize)), st, uploads, tmp
}

type response struct {
	status int
	header http.Header
	body   map[string]json.RawMessage
}

func call(t *testing.T, h http.Handler, method, target string) response {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	res := response{status: rec.Code, header: rec.Header()}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &res.body); err != nil {
			t.Fatalf("%s %s: body is not a JSON object: %q", method, target, rec.Body.String())
		}
	}
	return res
}

// decode unmarshals a response body into v.
func decode(t *testing.T, res response, v any) {
	t.Helper()
	raw, err := json.Marshal(res.body)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("decode response %s: %v", raw, err)
	}
}

// wantError checks the status and the error code of a failed response.
func wantError(t *testing.T, res response, status int, code string) {
	t.Helper()
	if res.status != status {
		t.Fatalf("status = %d, want %d; body = %s", res.status, status, res.body)
	}
	var detail struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(res.body["error"], &detail); err != nil || detail.Code != code || detail.Message == "" {
		t.Errorf("error = %s, want code %q with a message", res.body["error"], code)
	}
}

var seedTS = time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)

// seedAPICapture stores a capture with two packets: HTTP over TCP and DNS over UDP, one second apart.
// status is empty to leave it queued, or a terminal status to set before returning.
func seedAPICapture(t *testing.T, st *store.Store, status model.CaptureStatus) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "demo.pcap", Filename: "demo.pcap", Size: 1000, SHA256: "abc", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	port := func(p uint16) *uint16 { return &p }
	later := seedTS.Add(time.Second)
	rows := []store.PacketRow{
		{Packet: model.Packet{Seq: 1, Timestamp: model.NewNanoTime(seedTS), TSNs: model.Int64(seedTS.UnixNano()), CapLen: 74, WireLen: 100,
			Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(1234), DstPort: port(80),
			Network: "IPv4", Transport: "TCP", Protocol: "HTTP", Info: "GET / HTTP/1.1", Layers: []string{"eth", "ipv4", "tcp", "http"}},
			Tree: []byte(`{"name":"frame","offset":0,"length":0}`), Raw: []byte{0xde, 0xad}},
		{Packet: model.Packet{Seq: 2, Timestamp: model.NewNanoTime(later), TSNs: model.Int64(later.UnixNano()), CapLen: 80, WireLen: 300,
			Src: "10.0.0.1", Dst: "224.0.0.251", SrcIP: "10.0.0.1", DstIP: "224.0.0.251", SrcPort: port(5353), DstPort: port(5353),
			Network: "IPv4", Transport: "UDP", Protocol: "DNS", Info: "Standard query 0x0000 A x.local", Layers: []string{"eth", "ipv4", "udp", "dns"}},
			Tree: []byte(`{"name":"frame","offset":0,"length":0}`), Raw: []byte{0x00}},
	}
	first, last := seedTS.UnixNano(), later.UnixNano()
	progress := store.CaptureProgress{BytesRead: 1000, PacketCount: 2, TotalBytes: 400, FirstTSNs: &first, LastTSNs: &last,
		Protocols: []model.ProtocolStat{{Name: "DNS", Packets: 1, Bytes: 300}, {Name: "HTTP", Packets: 1, Bytes: 100}}}
	if err := st.InsertPackets(ctx, c.ID, rows, &progress); err != nil {
		t.Fatal(err)
	}
	if status != "" {
		if err := st.FinishCapture(ctx, c.ID, status, ""); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func id(n int64) string { return strconv.FormatInt(n, 10) }

func TestHealth(t *testing.T) {
	api, _ := newTestAPI(t)
	res := call(t, api.Routes(), http.MethodGet, "/api/v1/health")
	if res.status != http.StatusOK || string(res.body["status"]) != `"ok"` {
		t.Errorf("health = %d %s, want 200 {\"status\":\"ok\"}", res.status, res.body)
	}
	if res.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("API responses must carry X-Content-Type-Options: nosniff")
	}
}

func TestUnknownAPIPathReturnsJSON404(t *testing.T) {
	api, _ := newTestAPI(t)
	h := api.Routes()
	for _, target := range []string{"/api/v1/nope", "/api/v1/captures/1/stats/nothing", "/api/"} {
		res := call(t, h, http.MethodGet, target)
		wantError(t, res, http.StatusNotFound, "not_found")
		if ct := res.header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("GET %s Content-Type = %q, want application/json", target, ct)
		}
	}
}

func TestWrongMethodReturnsJSON405(t *testing.T) {
	api, _ := newTestAPI(t)
	h := api.Routes()

	res := call(t, h, http.MethodPost, "/api/v1/captures/1")
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET, DELETE" {
		t.Errorf("Allow = %q, want GET, DELETE", allow)
	}
	res = call(t, h, http.MethodPut, "/api/v1/captures")
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET, POST" {
		t.Errorf("Allow = %q, want GET, POST", allow)
	}
	wantError(t, call(t, h, http.MethodPut, "/api/v1/captures/1/packets"), http.StatusMethodNotAllowed, "method_not_allowed")
}

func TestListCaptures(t *testing.T) {
	api, st := newTestAPI(t)
	ctx := context.Background()
	h := api.Routes()
	type page struct {
		Total    int64             `json:"total"`
		Page     int               `json:"page"`
		PageSize int               `json:"page_size"`
		Items    []json.RawMessage `json:"items"`
	}
	list := func(target string) page {
		t.Helper()
		res := call(t, h, http.MethodGet, target)
		if res.status != http.StatusOK {
			t.Fatalf("GET %s = %d %s", target, res.status, res.body)
		}
		var p page
		decode(t, res, &p)
		return p
	}

	if empty := list("/api/v1/captures"); empty.Total != 0 || empty.Items == nil || empty.Page != 1 || empty.PageSize != 20 {
		t.Errorf("empty list = %+v, want total 0, an empty Items, page 1, page_size 20", empty)
	}

	httpCap, err := st.CreateCapture(ctx, store.NewCapture{Name: "http.pcap", Filename: "http.pcap", Size: 10, Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	dns, err := st.CreateCapture(ctx, store.NewCapture{Name: "dns.pcap", Filename: "dns.pcap", Size: 20, Format: "pcapng"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.FinishCapture(ctx, httpCap.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}

	all := list("/api/v1/captures")
	if all.Total != 2 || len(all.Items) != 2 {
		t.Fatalf("list = %+v, want total 2", all)
	}
	var first struct {
		ID     int64  `json:"id"`
		Name   string `json:"name"`
		Status string `json:"status"`
		Format string `json:"format"`
	}
	if err := json.Unmarshal(all.Items[0], &first); err != nil || first.ID != dns.ID || first.Name != "dns.pcap" || first.Status != "queued" || first.Format != "pcapng" {
		t.Errorf("first item = %+v (%v), want the newest capture", first, err)
	}
	if got := list("/api/v1/captures?q=dns&status=queued"); got.Total != 1 {
		t.Errorf("q=dns status=queued total = %d, want 1", got.Total)
	}
	if got := list("/api/v1/captures?status=completed"); got.Total != 1 {
		t.Errorf("status=completed total = %d, want 1", got.Total)
	}
	if got := list("/api/v1/captures?page=2&page_size=1"); got.Total != 2 || len(got.Items) != 1 || got.Page != 2 {
		t.Errorf("page 2 of size 1 = %+v", got)
	}
}

func TestListCapturesRejectsInvalidParameters(t *testing.T) {
	api, _ := newTestAPI(t)
	for _, target := range []string{"/api/v1/captures?status=done", "/api/v1/captures?page=0", "/api/v1/captures?page_size=101"} {
		res := call(t, api.Routes(), http.MethodGet, target)
		wantError(t, res, http.StatusBadRequest, "bad_request")
		if res.header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("GET %s lacks X-Content-Type-Options: nosniff", target)
		}
	}
}

func TestGetCapture(t *testing.T) {
	api, st := newTestAPI(t)
	h := api.Routes()
	c := seedAPICapture(t, st, model.StatusCompleted)

	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/abc"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/0"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999"), http.StatusNotFound, "not_found")

	res := call(t, h, http.MethodGet, "/api/v1/captures/"+id(c.ID))
	var got struct {
		Status     string               `json:"status"`
		Progress   float64              `json:"progress"`
		DurationS  float64              `json:"duration_s"`
		FirstTS    string               `json:"first_ts"`
		LastTS     string               `json:"last_ts"`
		Protocols  []model.ProtocolStat `json:"protocols"`
		FinishedAt string               `json:"finished_at"`
	}
	decode(t, res, &got)
	if res.status != http.StatusOK || got.Status != "completed" || got.Progress != 1 || got.DurationS != 1 {
		t.Errorf("capture = %d %+v", res.status, got)
	}
	if got.FirstTS != "2026-07-29T11:58:42.000000000Z" || got.LastTS != "2026-07-29T11:58:43.000000000Z" || got.FinishedAt == "" {
		t.Errorf("capture times = %+v", got)
	}
	if len(got.Protocols) != 2 || got.Protocols[0].Name != "DNS" || got.Protocols[1].Packets != 1 {
		t.Errorf("capture protocols = %+v", got.Protocols)
	}
	if _, exposed := res.body["bytes_read"]; exposed {
		t.Error("bytes_read must not be part of the API response")
	}
}

func TestDeleteCapture(t *testing.T) {
	api, st := newTestAPI(t)
	h := api.Routes()
	queued := seedAPICapture(t, st, "")
	done := seedAPICapture(t, st, model.StatusFailed)

	res := call(t, h, http.MethodDelete, "/api/v1/captures/"+id(queued.ID))
	wantError(t, res, http.StatusConflict, "conflict")

	res = call(t, h, http.MethodDelete, "/api/v1/captures/"+id(done.ID))
	if res.status != http.StatusNoContent || res.body != nil {
		t.Errorf("DELETE of a finished capture = %d %s, want 204 without a body", res.status, res.body)
	}
	wantError(t, call(t, h, http.MethodDelete, "/api/v1/captures/"+id(done.ID)), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodDelete, "/api/v1/captures/0"), http.StatusBadRequest, "bad_request")
}

func TestListPackets(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedAPICapture(t, st, model.StatusCompleted)
	h := api.Routes()
	type packetJSON struct {
		ID        int64    `json:"id"`
		CaptureID int64    `json:"capture_id"`
		Seq       int64    `json:"seq"`
		Timestamp string   `json:"timestamp"`
		TSNs      string   `json:"ts_ns"`
		SrcIP     string   `json:"src_ip"`
		SrcPort   *uint16  `json:"src_port"`
		Protocol  string   `json:"protocol"`
		Info      string   `json:"info"`
		Layers    []string `json:"layers"`
	}
	type page struct {
		Total    int64        `json:"total"`
		Page     int          `json:"page"`
		PageSize int          `json:"page_size"`
		Items    []packetJSON `json:"items"`
	}
	base := "/api/v1/captures/" + id(c.ID) + "/packets"
	list := func(query string) page {
		t.Helper()
		res := call(t, h, http.MethodGet, base+query)
		if res.status != http.StatusOK {
			t.Fatalf("GET %s%s = %d %s", base, query, res.status, res.body)
		}
		var p page
		decode(t, res, &p)
		return p
	}

	all := list("")
	if all.Total != 2 || len(all.Items) != 2 || all.Page != 1 || all.PageSize != 100 {
		t.Fatalf("default list = %+v, want total 2, page 1, page_size 100", all)
	}
	first := all.Items[0]
	if first.CaptureID != c.ID || first.Seq != 1 || first.Timestamp != "2026-07-29T11:58:42.000000000Z" ||
		first.TSNs != strconv.FormatInt(seedTS.UnixNano(), 10) || first.SrcIP != "10.0.0.1" || first.SrcPort == nil || *first.SrcPort != 1234 ||
		first.Protocol != "HTTP" || first.Info != "GET / HTTP/1.1" || !reflect.DeepEqual(first.Layers, []string{"eth", "ipv4", "tcp", "http"}) {
		t.Errorf("first packet = %+v", first)
	}

	if p := list("?protocol=dns"); p.Total != 1 || p.Items[0].Protocol != "DNS" {
		t.Errorf("protocol=dns = %+v", p)
	}
	if p := list("?protocol=%20dns%20,http"); p.Total != 2 {
		t.Errorf("protocol=dns,http = %+v, want both packets", p)
	}
	if p := list("?protocol=dns,arp"); p.Total != 1 || p.Items[0].Protocol != "DNS" {
		t.Errorf("protocol=dns,arp = %+v, want only DNS", p)
	}
	// Structured filters are trimmed before matching.
	if p := list("?ip=%2010.0.0.2%20"); p.Total != 1 || p.Items[0].Seq != 1 {
		t.Errorf("ip with surrounding spaces = %+v, want only seq 1", p)
	}
	if p := list("?ip=224.0.0.251&port=5353"); p.Total != 1 || p.Items[0].Seq != 2 {
		t.Errorf("ip+port = %+v, want only seq 2", p)
	}
	if p := list("?q=who"); p.Total != 0 || p.Items == nil {
		t.Errorf("q=who = %+v, want total 0 and an empty Items", p)
	}
	if p := list("?from=" + url.QueryEscape(seedTS.Format(time.RFC3339Nano)) + "&to=" + url.QueryEscape(seedTS.Add(time.Second).Format(time.RFC3339Nano))); p.Total != 2 {
		t.Errorf("time window = %+v, want both packets", p)
	}
	if p := list("?page=2&page_size=1"); p.Total != 2 || len(p.Items) != 1 || p.Items[0].Seq != 2 || p.Page != 2 {
		t.Errorf("page 2 of size 1 = %+v", p)
	}
}

func TestListPacketsRejectsInvalidParameters(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedAPICapture(t, st, model.StatusCompleted)
	h := api.Routes()
	for _, query := range []string{"page=0", "page_size=1001", "port=70000", "src_port=-1", "from=yesterday"} {
		wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/"+id(c.ID)+"/packets?"+query), http.StatusBadRequest, "bad_request")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/packets"), http.StatusNotFound, "not_found")
}

func TestGetPacket(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedAPICapture(t, st, model.StatusCompleted)
	h := api.Routes()

	res := call(t, h, http.MethodGet, "/api/v1/captures/"+id(c.ID)+"/packets")
	var list struct {
		Items []struct {
			ID int64 `json:"id"`
		} `json:"items"`
	}
	decode(t, res, &list)

	res = call(t, h, http.MethodGet, "/api/v1/packets/"+id(list.Items[0].ID))
	var got struct {
		Seq  int64 `json:"seq"`
		Tree struct {
			Name string `json:"name"`
		} `json:"tree"`
		RawHex    string `json:"raw_hex"`
		RawBase64 string `json:"raw_base64"`
	}
	decode(t, res, &got)
	if res.status != http.StatusOK || got.Seq != 1 || got.Tree.Name != "frame" || got.RawHex != "dead" || got.RawBase64 != base64.StdEncoding.EncodeToString([]byte{0xde, 0xad}) {
		t.Errorf("packet detail = %d %+v", res.status, got)
	}

	wantError(t, call(t, h, http.MethodGet, "/api/v1/packets/abc"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/packets/999"), http.StatusNotFound, "not_found")
}

func TestStatsEndpoints(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedAPICapture(t, st, model.StatusCompleted)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/stats/"

	var protocols struct {
		Items []model.ProtocolStat `json:"items"`
	}
	decode(t, call(t, h, http.MethodGet, base+"protocols"), &protocols)
	if len(protocols.Items) != 2 || protocols.Items[0].Name != "DNS" {
		t.Errorf("protocols = %+v", protocols)
	}

	var endpoints model.EndpointStats
	decode(t, call(t, h, http.MethodGet, base+"endpoints"), &endpoints)
	if endpoints.Total != 3 || len(endpoints.Items) != 3 || endpoints.Items[0].IP != "10.0.0.1" || endpoints.Items[0].Packets != 2 || endpoints.Items[0].Bytes != 400 {
		t.Errorf("endpoints = %+v", endpoints)
	}
	endpoints = model.EndpointStats{}
	decode(t, call(t, h, http.MethodGet, base+"endpoints?by=bytes&limit=1"), &endpoints)
	if len(endpoints.Items) != 1 || endpoints.Total != 3 {
		t.Errorf("endpoints by=bytes limit=1 = %+v, want one item and total 3", endpoints)
	}

	var conversations struct {
		Items []model.ConversationStat `json:"items"`
	}
	decode(t, call(t, h, http.MethodGet, base+"conversations"), &conversations)
	if len(conversations.Items) != 2 || conversations.Items[0].Transport != "TCP" || conversations.Items[0].Packets != 1 {
		t.Errorf("conversations = %+v", conversations)
	}

	var timeline struct {
		BucketNS int64 `json:"bucket_ns"`
		Items    []struct {
			Packets int64 `json:"packets"`
		} `json:"items"`
	}
	decode(t, call(t, h, http.MethodGet, base+"timeline"), &timeline)
	// One second of traffic split into 120 buckets: each bucket is ceil(1e9 / 120) ns wide.
	if timeline.BucketNS != 8333334 || len(timeline.Items) != 120 || timeline.Items[0].Packets != 1 || timeline.Items[119].Packets != 1 || timeline.Items[1].Packets != 0 {
		t.Errorf("timeline = bucket_ns %d, %d items", timeline.BucketNS, len(timeline.Items))
	}

	for _, target := range []string{
		base + "endpoints?by=speed", base + "endpoints?limit=101", base + "endpoints?limit=0",
		base + "timeline?buckets=0", base + "timeline?buckets=1001",
	} {
		wantError(t, call(t, h, http.MethodGet, target), http.StatusBadRequest, "bad_request")
	}
	for _, name := range []string{"protocols", "endpoints", "conversations", "timeline"} {
		wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/stats/"+name), http.StatusNotFound, "not_found")
	}
}

func TestPanicReturnsJSON500(t *testing.T) {
	h := recoverPanics(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic("boom") }))
	res := call(t, h, http.MethodGet, "/api/v1/health")
	wantError(t, res, http.StatusInternalServerError, "internal")
	if strings.Contains(string(res.body["error"]), "boom") {
		t.Error("the panic value leaked to the client")
	}
}

func TestRequestLoggerRecordsPanickingRequests(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)

	rec := httptest.NewRecorder()
	h := chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic("boom") }))
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	if rec.Code != http.StatusInternalServerError || !strings.Contains(logs.String(), "status=500") {
		t.Errorf("code = %d, logs = %q; want 500 and an access-log line with status=500", rec.Code, logs.String())
	}
}

func TestMiddlewareChainKeepsResponseControllerWorking(t *testing.T) {
	h := chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Errorf("Flush through the middleware chain: %v", err)
		}
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
}

func TestRecoverPanicsLetsErrAbortHandlerThrough(t *testing.T) {
	defer func() {
		if v := recover(); v != http.ErrAbortHandler {
			t.Errorf("recovered %v; want http.ErrAbortHandler to propagate", v)
		}
	}()
	h := recoverPanics(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic(http.ErrAbortHandler) }))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	t.Error("ServeHTTP returned; the panic should have propagated")
}
