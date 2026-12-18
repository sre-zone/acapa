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
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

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
	h := api.Routes()
	res := callJSON(t, h, http.MethodPost, "/api/v1/intel/iocs", `{"text":"evil.example\n8.8.8.8\n","mode":"replace"}`)
	if res.status != http.StatusOK {
		t.Fatalf("import iocs status = %d body=%v", res.status, res.body)
	}
	var imported model.IntelImportResult
	decode(t, res, &imported)
	if imported.Imported != 2 || imported.Total != 2 || imported.Skipped != 0 {
		t.Errorf("import iocs = %+v", imported)
	}
	res = callJSON(t, h, http.MethodPost, "/api/v1/intel/allowlist", `{"text":"10.0.0.1\n","mode":"replace"}`)
	if res.status != http.StatusOK {
		t.Fatalf("import allowlist status = %d body=%v", res.status, res.body)
	}
	res = callJSON(t, h, http.MethodPost, "/api/v1/intel/geoip", `{"text":"8.8.8.0/24,United States,US,AS15169,Google LLC\n","mode":"replace"}`)
	if res.status != http.StatusOK {
		t.Fatalf("import geoip status = %d body=%v", res.status, res.body)
	}

	base := "/api/v1/captures/" + id(c.ID) + "/intel"
	res = call(t, h, http.MethodGet, base+"?limit=50")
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
	wantError(t, call(t, h, http.MethodGet, "/api/v1/intel/iocs"), http.StatusMethodNotAllowed, "method_not_allowed")
	wantError(t, callJSON(t, h, http.MethodPost, "/api/v1/intel/iocs", `{"text":""}`), http.StatusBadRequest, "bad_request")
	wantError(t, callJSON(t, h, http.MethodPost, "/api/v1/intel/iocs", `{"text":"evil.example","mode":"nope"}`), http.StatusBadRequest, "bad_request")
	wantError(t, callJSON(t, h, http.MethodPost, "/api/v1/intel/iocs", `{"text":"not valid !!"}`), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"?limit=0"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"?kind=ip&limit=10&offset=bad"), http.StatusBadRequest, "bad_request")

	if res := callJSON(t, h, http.MethodDelete, "/api/v1/intel/iocs", ""); res.status != http.StatusOK {
		t.Fatalf("clear iocs status = %d body=%v", res.status, res.body)
	}
	if res := callJSON(t, h, http.MethodDelete, "/api/v1/intel/allowlist", ""); res.status != http.StatusOK {
		t.Fatalf("clear allowlist status = %d body=%v", res.status, res.body)
	}
	if res := callJSON(t, h, http.MethodDelete, "/api/v1/intel/geoip", ""); res.status != http.StatusOK {
		t.Fatalf("clear geoip status = %d body=%v", res.status, res.body)
	}
	res = call(t, h, http.MethodGet, base)
	decode(t, res, &report)
	if report.Libraries != (model.IntelLibraries{}) {
		t.Errorf("libraries after clear = %+v", report.Libraries)
	}
}
