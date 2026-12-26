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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

// loadIntelLib writes the files given into a fresh library directory and has the store read it. A name and a content given
// in pairs after the map add a text file.
func loadIntelLib(t *testing.T, s *Store, files map[string][]byte, text ...string) {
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
	s.LoadIntelLibraries(dir)
}

func TestLibrariesAndIntelReport(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "intel")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	certHash := strings.Repeat("b", 64)
	fileHash := strings.Repeat("c", 64)
	ja3 := strings.Repeat("a", 32)
	facts := &model.BatchFacts{
		Hosts: []model.HostDelta{
			{IP: "10.0.0.1", Packets: 5, Bytes: 1000, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano()},
			{IP: "8.8.8.8", Packets: 3, Bytes: 500, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano()},
		},
		DNSMessages:  []model.DNSMessage{{Seq: 1, TSNs: ts.UnixNano(), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 1, QName: "evil.example", QType: "A"}},
		HTTPMessages: []model.HTTPMessage{{Seq: 2, TSNs: ts.UnixNano(), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", IsRequest: true, Method: "GET", URI: "/path", Version: "HTTP/1.1", Host: "example.com"}},
		TLSMessages:  []model.TLSMessage{{Seq: 3, TSNs: ts.UnixNano(), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", IsClient: true, SNI: "tls.example", Version: "TLS 1.3", JA3: ja3, JA4: "t13d1516h2_8daaf6152771_b0da82dd1658"}},
		Certificates: []model.Certificate{{
			SHA256: certHash, Seq: 4, Timestamp: model.NewNanoTime(ts), SubjectCN: "example.com",
			NotBefore: model.NewNanoTime(ts.Add(-24 * time.Hour)), NotAfter: model.NewNanoTime(ts.Add(365 * 24 * time.Hour)),
			SignatureAlgorithm: "SHA256-RSA", PublicKeyAlgorithm: "RSA", KeyBits: 2048, DER: []byte("der"),
		}},
		Files: []model.ExtractedFile{{Seq: 5, TSNs: ts.UnixNano(), Source: "http", Filename: "payload.exe", ContentType: "application/octet-stream", Size: 3, SHA256: fileHash, Magic: "application/x-dosexec", Data: []byte("MZ!")}},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, facts); err != nil {
		t.Fatal(err)
	}
	loadIntelLib(t, s, map[string][]byte{
		"geoip.txt":     []byte("cidr,country,country_code,asn,org\n8.8.8.0/24,United States,US,AS15169,Google LLC\n"),
		"all.php":       []byte("evil.example\n8.8.8.8\n"),
		"allowlist.txt": []byte("10.0.0.1\n"),
	})

	report, err := s.IntelReport(ctx, c.ID, "", "", "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 11 || len(report.Items) != 11 {
		t.Fatalf("intel report = %+v", report)
	}
	if report.Libraries != (model.IntelLibraries{IoCs: 2, Allowlist: 1, GeoIP: 1}) {
		t.Errorf("libraries = %+v", report.Libraries)
	}
	if report.Summary.Total != 11 || report.Summary.LocalMatches != 2 || report.Summary.Allowlisted != 1 || report.Summary.Internal != 1 || report.Summary.Public != 1 {
		t.Errorf("summary = %+v", report.Summary)
	}
	byValue := map[string]model.IntelIndicator{}
	for _, ind := range report.Items {
		byValue[ind.Value] = ind
		if len(ind.ExternalURLs) == 0 {
			t.Errorf("indicator %s has no external links", ind.Value)
		}
	}
	if ind := byValue["10.0.0.1"]; !ind.Allowlisted || ind.Level != "allow" || !ind.Internal || ind.Country != "Private" {
		t.Errorf("allowlisted internal indicator = %+v", ind)
	}
	if ind := byValue["8.8.8.8"]; !ind.LocalMatch || ind.Level != "critical" || ind.Score != 100 || ind.Country != "United States" || ind.CountryCode != "US" || ind.ASN != "AS15169" || ind.Org != "Google LLC" {
		t.Errorf("public IoC indicator = %+v", ind)
	}
	if ind := byValue["evil.example"]; !ind.LocalMatch || ind.Level != "critical" || ind.Kind != "domain" {
		t.Errorf("domain IoC indicator = %+v", ind)
	}
	if ind := byValue["example.com"]; len(ind.Sources) != 2 || ind.Level != "clean" {
		t.Errorf("merged domain indicator = %+v", ind)
	}
	if ind := byValue["payload.exe"]; ind.Kind != "file" || ind.Level != "high" || len(ind.Techniques) == 0 {
		t.Errorf("file indicator = %+v", ind)
	}
	if ind := byValue[fileHash]; ind.Kind != "hash" || ind.Level != "high" {
		t.Errorf("hash indicator = %+v", ind)
	}
	if ind := byValue["http://example.com/path"]; ind.Kind != "url" {
		t.Errorf("url indicator = %+v", ind)
	}

	filtered, err := s.IntelReport(ctx, c.ID, "ip", "", "", 50, 0)
	if err != nil || filtered.Total != 2 {
		t.Errorf("kind filter = %+v, %v", filtered, err)
	}
	critical, err := s.IntelReport(ctx, c.ID, "", "critical", "", 50, 0)
	if err != nil || critical.Total != 2 {
		t.Errorf("level filter = %+v, %v", critical, err)
	}
	query, err := s.IntelReport(ctx, c.ID, "", "", "Google", 50, 0)
	if err != nil || query.Total != 1 || len(query.Items) != 1 || query.Items[0].Value != "8.8.8.8" {
		t.Errorf("query filter = %+v, %v", query, err)
	}
	page, err := s.IntelReport(ctx, c.ID, "", "", "", 2, 1)
	if err != nil || page.Total != 11 || len(page.Items) != 2 {
		t.Errorf("pagination = %+v, %v", page, err)
	}
	empty, err := s.IntelReport(ctx, c.ID, "", "", "", 0, 0)
	if err != nil || empty.Total != 11 || len(empty.Items) != 0 || empty.Items == nil {
		t.Errorf("limit 0 = %+v, %v", empty, err)
	}

	hosts, err := s.HostStats(ctx, c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range hosts.Items {
		if host.IP == "8.8.8.8" && (host.Country != "United States" || host.ASN != "AS15169" || host.Org != "Google LLC" || host.Internal) {
			t.Errorf("enriched public host = %+v", host)
		}
		if host.IP == "10.0.0.1" && (!host.Internal || host.Country != "Private") {
			t.Errorf("private host = %+v", host)
		}
	}

	// Reading a directory without library files leaves nothing to match or enrich with.
	loadIntelLib(t, s, nil)
	cleared, err := s.IntelReport(ctx, c.ID, "", "", "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if cleared.Libraries != (model.IntelLibraries{}) || cleared.Summary.LocalMatches != 0 || cleared.Summary.Allowlisted != 0 ||
		cleared.Summary.Internal != 1 || cleared.Summary.Public != 1 {
		t.Errorf("report without libraries = libraries %+v summary %+v", cleared.Libraries, cleared.Summary)
	}
	if ind := cleared.Items[0]; ind.Country != "" && ind.Kind == "domain" {
		t.Errorf("indicator still enriched without libraries: %+v", ind)
	}
	if _, err := s.IntelReport(ctx, 999, "", "", "", 10, 0); err == nil {
		t.Error("IntelReport on missing capture succeeded")
	}
}
