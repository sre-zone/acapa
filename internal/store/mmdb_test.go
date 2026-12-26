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

package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func mmdbCountryEntry(prefix, code, name string) testpackets.MMDBEntry {
	return testpackets.MMDBEntry{
		Prefix: prefix,
		Value: map[string]any{
			"country": map[string]any{"iso_code": code, "names": map[string]any{"en": name}},
		},
	}
}

func mmdbASNEntry(prefix string, asn uint64, org string) testpackets.MMDBEntry {
	return testpackets.MMDBEntry{
		Prefix: prefix,
		Value: map[string]any{
			"autonomous_system_number":       asn,
			"autonomous_system_organization": org,
		},
	}
}

func TestMMDBLibrariesAndGeoEnrichment(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	country := testpackets.BuildMMDB(4, "GeoLite2-Country", []testpackets.MMDBEntry{
		mmdbCountryEntry("203.0.113.0/24", "US", "United States"),
	})
	asn := testpackets.BuildMMDB(4, "GeoLite2-ASN", []testpackets.MMDBEntry{
		mmdbASNEntry("203.0.113.0/24", 15169, "Google LLC"),
	})
	updated := testpackets.BuildMMDB(4, "GeoLite2-Country", []testpackets.MMDBEntry{
		mmdbCountryEntry("203.0.113.0/24", "CA", "Canada"),
	})
	// Of two databases of one kind the first by name is read; a file that is no database says so.
	databases := map[string][]byte{
		"GeoLite2-Country.mmdb": country, "GeoLite2-Country-v2.mmdb": updated, "GeoLite2-ASN.mmdb": asn,
	}
	loadIntelLib(t, s, databases)
	status := s.IntelLibraryStatus()
	for name, want := range map[string]model.IntelLibraryState{
		"country": {State: "ready", Files: []string{"GeoLite2-Country-v2.mmdb"}, Error: ""},
		"asn":     {State: "ready", Files: []string{"GeoLite2-ASN.mmdb"}, Error: ""},
	} {
		var got model.IntelLibraryState
		for _, state := range status.Libraries {
			if state.Name == name {
				got = state
			}
		}
		if got.State != want.State || strings.Join(got.Files, ",") != strings.Join(want.Files, ",") || got.BuiltAt == nil {
			t.Errorf("library %s = %+v; want state %q read from %v", name, got, want.State, want.Files)
		}
	}

	c := createCapture(t, s, "mmdb")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	facts := model.BatchFacts{Hosts: []model.HostDelta{{
		IP: "203.0.113.5", Packets: 1, Bytes: 60, PacketsTx: 1, BytesTx: 60,
		FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano(),
	}}}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &facts); err != nil {
		t.Fatal(err)
	}
	hosts, err := s.HostStats(ctx, c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, host := range hosts.Items {
		if host.IP == "203.0.113.5" {
			found = true
			if host.Country != "Canada" || host.CountryCode != "CA" || host.ASN != "AS15169" || host.Org != "Google LLC" || host.Internal {
				t.Errorf("mmdb enriched host = %+v", host)
			}
		}
	}
	if !found {
		t.Fatalf("HostStats missing 203.0.113.5: %+v", hosts.Items)
	}
	report, err := s.IntelReport(ctx, c.ID, "", "", "", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Libraries.MMDB != 2 || report.Libraries.GeoIP != 0 {
		t.Errorf("libraries = %+v", report.Libraries)
	}
	for _, item := range report.Items {
		if item.Value == "203.0.113.5" && (item.Country != "Canada" || item.CountryCode != "CA" || item.ASN != "AS15169" || item.Org != "Google LLC") {
			t.Errorf("mmdb enriched indicator = %+v", item)
		}
	}

	// A line of the GeoIP list stands over the databases.
	loadIntelLib(t, s, databases, "geoip.txt", "203.0.113.0/24,Customland,CX,AS999,Custom Org")
	hosts, err = s.HostStats(ctx, c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if hosts.Items[0].CountryCode != "CX" || hosts.Items[0].ASN != "AS999" || hosts.Items[0].Org != "Custom Org" {
		t.Errorf("CSV should override MMDB = %+v", hosts.Items[0])
	}

	// A damaged database is reported and leaves its kind to the other file.
	loadIntelLib(t, s, nil, "GeoLite2-ASN.mmdb", "not mmdb")
	report, err = s.IntelReport(ctx, c.ID, "", "", "", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Libraries.GeoIP != 0 || report.Libraries.MMDB != 0 {
		t.Errorf("libraries without a readable database = %+v", report.Libraries)
	}
	hosts, err = s.HostStats(ctx, c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if hosts.Items[0].CountryCode != "" || hosts.Items[0].ASN != "" {
		t.Errorf("host still enriched without libraries: %+v", hosts.Items[0])
	}
	status = s.IntelLibraryStatus()
	if len(status.Libraries) != 5 || status.Libraries[1].State != "invalid" || status.Libraries[1].Error == "" || status.Dir == "" {
		t.Errorf("library status = %+v; want the ASN library invalid with an error", status)
	}
}
