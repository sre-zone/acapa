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
)

func TestAdvancedSuppressionStore(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, _ := seedSecurityWorkflowCapture(t, s)
	future := time.Now().UTC().Add(time.Hour)
	past := time.Now().UTC().Add(-time.Hour)

	sup, err := s.CreateSuppressionRule(ctx, c.ID, "port_scan", "cidr", "10.0.0.0/8", "range", &future)
	if err != nil {
		t.Fatal(err)
	}
	if sup.MatchType != "cidr" || sup.Value != "10.0.0.0/8" || sup.Note != "range" || sup.ExpiresAt == nil || !sup.ExpiresAt.Time.Equal(future) {
		t.Errorf("created suppression = %+v", sup)
	}
	report, err := s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Summary.Suppressed != 1 || report.Total != 3 {
		t.Errorf("suppressed report = summary %+v total %d", report.Summary, report.Total)
	}
	items, err := s.Suppressions(ctx, c.ID)
	if err != nil || len(items) != 1 || items[0].MatchType != "cidr" || items[0].ExpiresAt == nil {
		t.Fatalf("suppressions = %+v, %v", items, err)
	}

	if _, err := s.CreateSuppressionRule(ctx, c.ID, "arp_spoof", "entity", "", "expired", &past); err != nil {
		t.Fatal(err)
	}
	report, err = s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Summary.Suppressed != 1 {
		t.Errorf("expired suppression should not suppress: %+v", report.Summary)
	}
	updated, err := s.CreateSuppressionRule(ctx, c.ID, "arp_spoof", "entity", "", "future", &future)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Note != "future" || updated.ExpiresAt == nil || len(items) != 1 {
		t.Errorf("updated suppression = %+v", updated)
	}
	report, err = s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Summary.Suppressed != 2 || report.Total != 2 {
		t.Errorf("updated suppression report = summary %+v total %d", report.Summary, report.Total)
	}
	if _, err := s.CreateSuppressionRule(ctx, c.ID, "port_scan", "bogus", "x", "", nil); err == nil {
		t.Errorf("invalid match type succeeded")
	}
	if _, err := s.CreateSuppressionRule(ctx, c.ID, "port_scan", "cidr", "bad", "", nil); err == nil {
		t.Errorf("invalid cidr succeeded")
	}
	pastDate := time.Date(1969, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := s.CreateSuppressionRule(ctx, c.ID, "port_scan", "entity", "x", "", &pastDate); err == nil {
		t.Errorf("out-of-range expiry succeeded")
	}
	clear, err := s.CreateSuppressionRule(ctx, c.ID, "cleartext_credentials", "domain_suffix", "example.com", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if clear.MatchType != "domain_suffix" || clear.ExpiresAt != nil {
		t.Errorf("domain suffix suppression = %+v", clear)
	}
}
