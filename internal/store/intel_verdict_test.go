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
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestIntelVerdicts(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "intel-verdict")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	facts := &model.BatchFacts{
		Hosts: []model.HostDelta{
			{IP: "8.8.8.8", Packets: 2, Bytes: 120, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano()},
			{IP: "10.0.0.1", Packets: 2, Bytes: 60, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano()},
		},
		DNSMessages: []model.DNSMessage{{Seq: 1, TSNs: ts.UnixNano(), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 1, QName: "example.com", QType: "A"}},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, facts); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportAllowlist(ctx, "10.0.0.1\n", "replace"); err != nil {
		t.Fatal(err)
	}
	if v, err := s.SetIntelVerdict(ctx, c.ID, "IP", "10.0.0.1", "malicious", "  manual review  "); err != nil {
		t.Fatal(err)
	} else if v.Kind != "ip" || v.Value != "10.0.0.1" || v.Verdict != "malicious" || v.Note != "manual review" || v.UpdatedAt.IsZero() {
		t.Errorf("malicious verdict = %+v", v)
	}
	if _, err := s.SetIntelVerdict(ctx, c.ID, "domain", "Example.COM", "benign", "verified"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetIntelVerdict(ctx, c.ID, "ip", "8.8.8.8", "suspicious", ""); err != nil {
		t.Fatal(err)
	}
	report, err := s.IntelReport(ctx, c.ID, "", "", "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	byValue := map[string]model.IntelIndicator{}
	for _, ind := range report.Items {
		byValue[ind.Value] = ind
	}
	if ind := byValue["10.0.0.1"]; ind.Verdict != "malicious" || ind.VerdictNote != "manual review" || ind.Level != "critical" ||
		ind.Score != 100 || ind.Confidence != 95 || !ind.Allowlisted ||
		len(ind.Signals) == 0 || ind.Signals[len(ind.Signals)-1] == "" {
		t.Errorf("malicious override = %+v", ind)
	} else if !containsString(ind.Signals, "analyst_malicious") || !containsString(ind.Signals, "allowlisted") {
		t.Errorf("malicious override signals = %v", ind.Signals)
	}
	if ind := byValue["example.com"]; ind.Verdict != "benign" || ind.Level != "benign" || ind.Score != 0 || ind.Confidence != 100 || !containsString(ind.Signals, "analyst_benign") {
		t.Errorf("benign override = %+v", ind)
	}
	if ind := byValue["8.8.8.8"]; ind.Verdict != "suspicious" || ind.Level != "high" || ind.Score != 80 || ind.Confidence != 85 || !containsString(ind.Signals, "analyst_suspicious") {
		t.Errorf("suspicious override = %+v", ind)
	}
	if report.Summary.ByLevel["benign"] != 1 {
		t.Errorf("by_level = %+v", report.Summary.ByLevel)
	}
	benignOnly, err := s.IntelReport(ctx, c.ID, "", "benign", "", 50, 0)
	if err != nil || benignOnly.Total != 1 || benignOnly.Items[0].Value != "example.com" {
		t.Errorf("benign filter = %+v, %v", benignOnly, err)
	}

	cleared, err := s.SetIntelVerdict(ctx, c.ID, "ip", "10.0.0.1", "", "")
	if err != nil || cleared.Verdict != "" || cleared.Kind != "ip" || cleared.Value != "10.0.0.1" {
		t.Errorf("clear verdict = %+v, %v", cleared, err)
	}
	report, err = s.IntelReport(ctx, c.ID, "", "", "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, ind := range report.Items {
		if ind.Value == "10.0.0.1" && (ind.Verdict != "" || ind.Level != "allow" || ind.Score != 0) {
			t.Errorf("indicator after clear = %+v", ind)
		}
	}

	for name, tc := range map[string]struct {
		kind, value, verdict, note string
	}{
		"bad kind":    {"mac", "aa:bb", "benign", ""},
		"empty value": {"ip", " ", "benign", ""},
		"long value":  {"domain", string(make([]byte, 513)), "benign", ""},
		"bad verdict": {"ip", "8.8.8.8", "maybe", ""},
		"long note":   {"ip", "8.8.8.8", "benign", string(make([]byte, 2001))},
	} {
		if _, err := s.SetIntelVerdict(ctx, c.ID, tc.kind, tc.value, tc.verdict, tc.note); err == nil {
			t.Errorf("%s: SetIntelVerdict succeeded, want error", name)
		}
	}
	if _, err := s.SetIntelVerdict(ctx, 999, "ip", "8.8.8.8", "benign", ""); err == nil {
		t.Error("missing capture SetIntelVerdict succeeded")
	}

	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM capture_intel_verdicts WHERE capture_id = ?`, c.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Errorf("verdicts remain after StartCapture: %d", count)
	}
}

func containsString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}
