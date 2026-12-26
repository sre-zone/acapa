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
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

// loadIntelLib writes the files given into a fresh library directory and has the store read it. A name and a content given
// in pairs after the map add a text file.
func loadIntelLib(t *testing.T, st *store.Store, files map[string][]byte, text ...string) {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i+1 < len(text); i += 2 {
		if err := os.WriteFile(filepath.Join(dir, text[i]), []byte(text[i+1]), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	st.LoadIntelLibraries(dir)
}

func TestIntelEndpoints(t *testing.T) {
	api, st := newTestAPI(t)
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "intel.pcap", Filename: "intel.pcap", Size: 1000, SHA256: "intel", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	facts := &model.BatchFacts{
		Hosts: []model.HostDelta{
			{IP: "8.8.8.8", Packets: 2, Bytes: 120, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano()},
			{IP: "10.0.0.1", Packets: 2, Bytes: 60, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano()},
		},
		DNSMessages: []model.DNSMessage{{Seq: 1, TSNs: ts.UnixNano(), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 1, QName: "evil.example", QType: "A"}},
	}
	if err := st.InsertBatch(ctx, c.ID, nil, nil, facts); err != nil {
		t.Fatal(err)
	}
	loadIntelLib(t, st, nil,
		"all.php", "evil.example\n8.8.8.8\n",
		"allowlist.txt", "10.0.0.1\n",
		"geoip.txt", "8.8.8.0/24,United States,US,AS15169,Google LLC\n")
	h := api.Routes()

	base := "/api/v1/captures/" + id(c.ID) + "/intel"
	res := call(t, h, http.MethodGet, base+"?limit=50")
	if res.status != http.StatusOK {
		t.Fatalf("intel report status = %d body=%v", res.status, res.body)
	}
	var report model.IntelReport
	decode(t, res, &report)
	if report.Total != 3 || report.Libraries != (model.IntelLibraries{IoCs: 2, Allowlist: 1, GeoIP: 1}) {
		t.Fatalf("intel report = %+v", report)
	}
	if report.Summary.LocalMatches != 2 || report.Summary.Allowlisted != 1 {
		t.Errorf("summary = %+v", report.Summary)
	}
	byValue := map[string]model.IntelIndicator{}
	for _, item := range report.Items {
		byValue[item.Value] = item
	}
	if ind := byValue["8.8.8.8"]; ind.Level != "critical" || ind.Country != "United States" || ind.ASN != "AS15169" {
		t.Errorf("8.8.8.8 = %+v", ind)
	}
	if ind := byValue["10.0.0.1"]; !ind.Allowlisted || ind.Level != "allow" || !ind.Internal {
		t.Errorf("10.0.0.1 = %+v", ind)
	}

	res = call(t, h, http.MethodGet, base+"?kind=domain&q=evil")
	decode(t, res, &report)
	if report.Total != 1 || len(report.Items) != 1 || report.Items[0].Value != "evil.example" {
		t.Errorf("filtered report = %+v", report)
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/intel"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, base+"?limit=0"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"?kind=ip&limit=10&offset=bad"), http.StatusBadRequest, "bad_request")

	res = call(t, h, http.MethodGet, "/api/v1/intel/libraries")
	if res.status != http.StatusOK {
		t.Fatalf("intel libraries status = %d body=%v", res.status, res.body)
	}
	var status model.IntelLibraryStatus
	decode(t, res, &status)
	if status.Dir == "" || len(status.Libraries) != 5 {
		t.Fatalf("intel libraries = %+v", status)
	}
	for i, want := range []model.IntelLibraryState{
		{Name: "country", State: "missing", Files: []string{}},
		{Name: "asn", State: "missing", Files: []string{}},
		{Name: "ioc", State: "ready", Files: []string{"all.php"}, Entries: 2},
		{Name: "allowlist", State: "ready", Files: []string{"allowlist.txt"}, Entries: 1},
		{Name: "geoip", State: "ready", Files: []string{"geoip.txt"}, Entries: 1},
	} {
		if got := status.Libraries[i]; got.Name != want.Name || got.State != want.State || strings.Join(got.Files, ",") != strings.Join(want.Files, ",") ||
			got.Entries != want.Entries || got.Error != "" || got.BuiltAt != nil {
			t.Errorf("library %d = %+v; want %+v", i, got, want)
		}
	}
	wantError(t, call(t, h, http.MethodPost, "/api/v1/intel/libraries"), http.StatusMethodNotAllowed, "method_not_allowed")

	// A library comes from the library directory alone: the import endpoints are gone.
	for _, req := range [][2]string{
		{http.MethodPost, "/api/v1/intel/iocs"}, {http.MethodDelete, "/api/v1/intel/iocs"},
		{http.MethodPost, "/api/v1/intel/allowlist"}, {http.MethodDelete, "/api/v1/intel/allowlist"},
		{http.MethodPost, "/api/v1/intel/geoip"}, {http.MethodDelete, "/api/v1/intel/geoip"},
		{http.MethodPost, "/api/v1/intel/mmdb"},
	} {
		wantError(t, call(t, h, req[0], req[1]), http.StatusNotFound, "not_found")
	}
}
