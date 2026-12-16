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
	"encoding/csv"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

func rawGet(t *testing.T, h http.Handler, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func TestExportPacketsCSV(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedQueryAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/packets/export"

	query := "?" + url.Values{"format": {"csv"}, "filter": {"tcp.port==80"}}.Encode()
	rec := rawGet(t, h, base+query)
	if rec.Code != http.StatusOK {
		t.Fatalf("export CSV status = %d body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/csv; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="capture-`+id(c.ID)+`-packets.csv"` {
		t.Errorf("Content-Disposition = %q", cd)
	}
	rows, err := csv.NewReader(bytes.NewReader(rec.Body.Bytes())).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("CSV rows = %d (%v), want header + 2 packets", len(rows), rows)
	}
	if want := []string{"seq", "time", "src", "src_port", "dst", "dst_port", "protocol", "length", "info"}; !reflect.DeepEqual(rows[0], want) {
		t.Errorf("CSV header = %v, want %v", rows[0], want)
	}
	first := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	wantFirst := []string{"1", first.Format(time.RFC3339Nano), "10.0.0.1", "1234", "10.0.0.2", "80", "HTTP", "100", "GET / HTTP/1.1"}
	if !reflect.DeepEqual(rows[1], wantFirst) {
		t.Errorf("first CSV row = %v, want %v", rows[1], wantFirst)
	}
	wantSecond := []string{"2", first.Add(time.Second).Format(time.RFC3339Nano), "10.0.0.2", "80", "10.0.0.1", "1234", "HTTP", "60", "HTTP/1.1 200 OK"}
	if !reflect.DeepEqual(rows[2], wantSecond) {
		t.Errorf("second CSV row = %v, want %v", rows[2], wantSecond)
	}

	// Paging parameters do not limit an export; it is always the full filtered result in sequence order.
	rec = rawGet(t, h, base+"?"+url.Values{"format": {"csv"}, "protocol": {"HTTP"}, "page": {"2"}, "page_size": {"1"}}.Encode())
	rows, err = csv.NewReader(bytes.NewReader(rec.Body.Bytes())).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Errorf("paged export rows = %d, %v; want header + 2 HTTP packets", len(rows), err)
	}
}

func TestExportPacketsPCAP(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedQueryAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/packets/export"
	target := base + "?" + url.Values{"format": {"pcap"}, "filter": {"ip.addr==10.0.0.0/24"}}.Encode()
	rec := rawGet(t, h, target)
	if rec.Code != http.StatusOK {
		t.Fatalf("export PCAP status = %d body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/vnd.tcpdump.pcap" {
		t.Errorf("Content-Type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="capture-`+id(c.ID)+`-packets.pcap"` {
		t.Errorf("Content-Disposition = %q", cd)
	}
	reader, err := pcapgo.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("parse exported PCAP: %v", err)
	}
	if reader.LinkType() != layers.LinkTypeEthernet {
		t.Errorf("link type = %v, want Ethernet", reader.LinkType())
	}
	baseTime := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	want := []struct {
		raw    []byte
		length int
		offset time.Duration
	}{
		{[]byte{0x01}, 100, 0},
		{[]byte{0x02}, 60, time.Second},
		{[]byte{0x04}, 200, 3 * time.Second},
	}
	for i, w := range want {
		data, ci, err := reader.ReadPacketData()
		if err != nil {
			t.Fatalf("read exported packet %d: %v", i+1, err)
		}
		if !bytes.Equal(data, w.raw) || ci.CaptureLength != len(w.raw) || ci.Length != w.length {
			t.Errorf("packet %d = raw %v capture %d length %d, want %v %d %d", i+1, data, ci.CaptureLength, ci.Length, w.raw, len(w.raw), w.length)
		}
		if got := ci.Timestamp.UTC().UnixNano(); got != baseTime.Add(w.offset).UnixNano() {
			t.Errorf("packet %d timestamp = %s, want %s", i+1, ci.Timestamp.UTC(), baseTime.Add(w.offset))
		}
	}
	if _, _, err := reader.ReadPacketData(); err != io.EOF {
		t.Errorf("extra packet after expected 3: %v", err)
	}
}

func TestExportPacketsValidation(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedQueryAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/packets/export"
	wantError(t, call(t, h, http.MethodGet, base), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"?format=json"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"?"+url.Values{"format": {"csv"}, "filter": {"bogus"}}.Encode()), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"?format=pcap&sort=nope"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/packets/export?format=csv"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodPost, base+"?format=csv"), http.StatusMethodNotAllowed, "method_not_allowed")
	res := call(t, h, http.MethodGet, base+"?format=weird")
	if res.header.Get("Content-Type") == "" {
		t.Errorf("validation error has no content type")
	}
}
