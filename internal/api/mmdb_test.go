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
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestIntelLibrariesEndpoint(t *testing.T) {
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
	loadIntelLib(t, st, map[string][]byte{"GeoLite2-Country.mmdb": country, "GeoLite2-ASN.mmdb": asn})
	h := api.Routes()

	res := call(t, h, http.MethodGet, "/api/v1/intel/libraries")
	if res.status != http.StatusOK {
		t.Fatalf("intel libraries status = %d body=%v", res.status, res.body)
	}
	var status model.IntelLibraryStatus
	decode(t, res, &status)
	built := model.NewNanoTime(time.Unix(1700000000, 0).UTC())
	for i, want := range []model.IntelLibraryState{
		{Name: "country", State: "ready", Files: []string{"GeoLite2-Country.mmdb"}, BuiltAt: &built},
		{Name: "asn", State: "ready", Files: []string{"GeoLite2-ASN.mmdb"}, BuiltAt: &built},
	} {
		got := status.Libraries[i]
		if got.Name != want.Name || got.State != want.State || strings.Join(got.Files, ",") != strings.Join(want.Files, ",") || got.Entries != 0 ||
			got.Error != "" || got.BuiltAt == nil || !got.BuiltAt.Time.Equal(want.BuiltAt.Time) {
			t.Errorf("library %d = %+v; want %+v", i, got, want)
		}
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
}
