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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func postMMDB(t *testing.T, h http.Handler, target string, body []byte) response {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, target, bytes.NewReader(body)))
	res := response{status: rec.Code, header: rec.Header()}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &res.body); err != nil {
			t.Fatalf("POST %s: body is not JSON: %q", target, rec.Body.String())
		}
	}
	return res
}

func TestIntelMMDBEndpoint(t *testing.T) {
	api, st := newTestAPI(t)
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "mmdb.pcap", Filename: "mmdb.pcap", Size: 1000, SHA256: "mmdb", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	facts := &model.BatchFacts{Hosts: []model.HostDelta{{
		IP: "203.0.113.5", Packets: 2, Bytes: 120, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano(),
	}}}
	if err := st.InsertBatch(ctx, c.ID, nil, nil, facts); err != nil {
		t.Fatal(err)
	}
	country := testpackets.BuildMMDB(4, "GeoLite2-Country", []testpackets.MMDBEntry{{
		Prefix: "203.0.113.0/24",
		Value:  map[string]any{"country": map[string]any{"iso_code": "US", "names": map[string]any{"en": "United States"}}},
	}})
	asn := testpackets.BuildMMDB(4, "GeoLite2-ASN", []testpackets.MMDBEntry{{
		Prefix: "203.0.113.0/24",
		Value:  map[string]any{"autonomous_system_number": uint64(15169), "autonomous_system_organization": "Google LLC"},
	}})
	h := api.Routes()
	res := postMMDB(t, h, "/api/v1/intel/mmdb?filename=GeoLite2-Country.mmdb", country)
	if res.status != http.StatusOK {
		t.Fatalf("import country status = %d body=%v", res.status, res.body)
	}
	var imported model.IntelImportResult
	decode(t, res, &imported)
	if imported.Imported != 1 || imported.Total != 1 {
		t.Errorf("import country = %+v", imported)
	}
	res = postMMDB(t, h, "/api/v1/intel/mmdb?filename=GeoLite2-ASN.mmdb", asn)
	if res.status != http.StatusOK {
		t.Fatalf("import asn status = %d body=%v", res.status, res.body)
	}
	decode(t, res, &imported)
	if imported.Imported != 1 || imported.Total != 2 {
		t.Errorf("import asn = %+v", imported)
	}

	base := "/api/v1/captures/" + id(c.ID) + "/intel"
	res = call(t, h, http.MethodGet, base+"?limit=50")
	if res.status != http.StatusOK {
		t.Fatalf("intel report status = %d body=%v", res.status, res.body)
	}
	var report model.IntelReport
	decode(t, res, &report)
	if report.Libraries.MMDB != 2 {
		t.Errorf("libraries = %+v", report.Libraries)
	}
	found := false
	for _, item := range report.Items {
		if item.Value == "203.0.113.5" {
			found = true
			if item.Country != "United States" || item.CountryCode != "US" || item.ASN != "AS15169" || item.Org != "Google LLC" {
				t.Errorf("enriched indicator = %+v", item)
			}
		}
	}
	if !found {
		t.Errorf("indicator 203.0.113.5 missing: %+v", report.Items)
	}

	wantError(t, postMMDB(t, h, "/api/v1/intel/mmdb", nil), http.StatusBadRequest, "bad_request")
	wantError(t, postMMDB(t, h, "/api/v1/intel/mmdb", []byte("not mmdb")), http.StatusBadRequest, "bad_request")
	wantError(t, postMMDB(t, h, "/api/v1/intel/mmdb?filename=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.mmdb", country), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/intel/mmdb"), http.StatusMethodNotAllowed, "method_not_allowed")

	if res := callJSON(t, h, http.MethodDelete, "/api/v1/intel/geoip", ""); res.status != http.StatusOK {
		t.Fatalf("clear geoip status = %d body=%v", res.status, res.body)
	}
	res = call(t, h, http.MethodGet, base)
	decode(t, res, &report)
	if report.Libraries.MMDB != 0 || report.Libraries.GeoIP != 0 {
		t.Errorf("libraries after clear = %+v", report.Libraries)
	}
}
