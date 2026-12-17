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
	"errors"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func seedSecurityWorkflowCapture(t *testing.T, s *Store) (*model.Capture, string) {
	t.Helper()
	ctx := context.Background()
	c := createCapture(t, s, "workflow")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	row := func(seq int64, offset time.Duration, p model.Packet) PacketRow {
		p.Seq = seq
		when := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(when)
		p.TSNs = model.Int64(when.UnixNano())
		p.Layers = []string{"eth"}
		return PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: []byte{byte(seq)}}
	}
	var rows []PacketRow
	for p := 1; p <= 10; p++ {
		rows = append(rows, row(int64(p), time.Duration(p)*time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.0.9", Dst: "10.0.0.2", SrcIP: "10.0.0.9", DstIP: "10.0.0.2",
			SrcPort: port(50000), DstPort: port(uint16(p)), Network: "IPv4", Transport: "TCP", Protocol: "TCP", Info: "SYN",
		}))
	}
	rows = append(rows, row(11, 11*time.Second, model.Packet{
		WireLen: 60, CapLen: 60, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
		Network: "ARP", Protocol: "ARP", Info: "Who has 10.0.0.2? Tell 10.0.0.1",
	}))
	facts := model.BatchFacts{
		ARP: []model.ARPDelta{
			{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:01", Packets: 1, FirstTSNs: ts.Add(11 * time.Second).UnixNano(), LastTSNs: ts.Add(11 * time.Second).UnixNano()},
			{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:02", Packets: 1, FirstTSNs: ts.Add(11 * time.Second).UnixNano(), LastTSNs: ts.Add(11 * time.Second).UnixNano()},
		},
		Credentials: []model.Credential{{
			Seq: 12, TSNs: ts.Add(12 * time.Second).UnixNano(), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40000), DstPort: port(80),
			Source: "http_basic", Username: "alice", Password: "secret", Detail: "Authorization: Basic",
		}},
		Files: []model.ExtractedFile{{
			Seq: 13, TSNs: ts.Add(13 * time.Second).UnixNano(), Source: "http", Filename: "payload.exe",
			ContentType: "application/octet-stream", Size: 123, SHA256: "file-sha-1", Magic: "application/octet-stream", Data: []byte{1},
		}},
	}
	if err := s.InsertBatch(ctx, c.ID, rows, nil, &facts); err != nil {
		t.Fatal(err)
	}
	report, err := s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 4 {
		t.Fatalf("seed workflow report total = %d, want 4", report.Total)
	}
	for _, a := range report.Items {
		if a.Status != model.TriagePending {
			t.Fatalf("seed alert status = %q", a.Status)
		}
	}
	scanID := ""
	for _, a := range report.Items {
		if a.RuleID == "port_scan" {
			scanID = a.ID
		}
	}
	if scanID == "" {
		t.Fatal("seed report missing port_scan alert")
	}
	return c, scanID
}

func TestSecurityWorkflowPersistence(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, scanID := seedSecurityWorkflowCapture(t, s)

	triage, err := s.SetAlertTriage(ctx, c.ID, scanID, model.TriageConfirmed, "verified scan")
	if err != nil {
		t.Fatal(err)
	}
	if triage.AlertID != scanID || triage.Status != model.TriageConfirmed || triage.Note != "verified scan" || triage.UpdatedAt.IsZero() {
		t.Errorf("triage = %+v", triage)
	}
	report, err := s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range report.Items {
		if a.ID == scanID {
			found = true
			if a.Status != model.TriageConfirmed || a.Note != "verified scan" {
				t.Errorf("report alert status/note = %+v", a)
			}
		} else if a.Status != model.TriagePending || a.Note != "" {
			t.Errorf("unrelated alert triage default = %+v", a)
		}
	}
	if !found {
		t.Fatal("triaged alert missing from report")
	}
	if _, err := s.SetAlertTriage(ctx, c.ID, scanID, model.TriageInvestigating, "second pass"); err != nil {
		t.Fatal(err)
	}
	report, err = s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range report.Items {
		if a.ID == scanID && (a.Status != model.TriageInvestigating || a.Note != "second pass") {
			t.Errorf("updated triage = %+v", a)
		}
	}
	if _, err := s.SetAlertTriage(ctx, c.ID, scanID, "bogus", "x"); err == nil {
		t.Error("invalid triage status succeeded")
	}
	if _, err := s.SetAlertTriage(ctx, c.ID, "missing-alert", model.TriageConfirmed, "x"); !errors.Is(err, ErrAlertNotFound) {
		t.Errorf("missing alert triage err = %v, want ErrAlertNotFound", err)
	}
	if _, err := s.SetAlertTriage(ctx, 999, scanID, model.TriageConfirmed, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture triage err = %v, want ErrNotFound", err)
	}

	sup, err := s.CreateSuppression(ctx, c.ID, "port_scan", "", "noise")
	if err != nil {
		t.Fatal(err)
	}
	if sup.ID <= 0 || sup.RuleID != "port_scan" || sup.Value != "" || sup.Note != "noise" || sup.CreatedAt.IsZero() {
		t.Errorf("created suppression = %+v", sup)
	}
	suppressedReport, err := s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if suppressedReport.Total != 3 || len(suppressedReport.Items) != 3 || suppressedReport.Summary.Total != 3 ||
		suppressedReport.Summary.Suppressed != 1 {
		t.Fatalf("suppressed report = total %d items %d summary %+v", suppressedReport.Total, len(suppressedReport.Items), suppressedReport.Summary)
	}
	for _, a := range suppressedReport.Items {
		if a.RuleID == "port_scan" {
			t.Errorf("suppressed alert still present: %+v", a)
		}
	}
	for _, asset := range suppressedReport.Assets {
		if asset.Asset == "10.0.0.9" {
			t.Errorf("suppressed asset still ranked: %+v", asset)
		}
	}

	dup, err := s.CreateSuppression(ctx, c.ID, "port_scan", "", "updated noise")
	if err != nil {
		t.Fatal(err)
	}
	if dup.ID != sup.ID || dup.Note != "updated noise" || !dup.CreatedAt.Time.Equal(sup.CreatedAt.Time) {
		t.Errorf("duplicate suppression = %+v, want id %d with updated note", dup, sup.ID)
	}
	if _, err := s.CreateSuppression(ctx, c.ID, "cleartext_credentials", "10.0.0.1", "value match"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateSuppression(ctx, c.ID, "bogus_rule", "", "x"); err == nil {
		t.Error("unknown rule suppression succeeded")
	}
	if _, err := s.CreateSuppression(ctx, 999, "port_scan", "", "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture suppression err = %v, want ErrNotFound", err)
	}
	list, err := s.Suppressions(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].RuleID != "port_scan" || list[0].Note != "updated noise" ||
		list[1].RuleID != "cleartext_credentials" || list[1].Value != "10.0.0.1" {
		t.Errorf("suppressions = %+v", list)
	}
	if _, err := s.Suppressions(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture suppressions err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteSuppression(ctx, c.ID, sup.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSuppression(ctx, c.ID, sup.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete missing suppression err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteSuppression(ctx, 999, 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete suppression missing capture err = %v, want ErrNotFound", err)
	}
	restored, err := s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil || restored.Total != 3 || restored.Summary.Suppressed != 1 {
		t.Errorf("after deleting one suppression = %+v, %v", restored, err)
	}

	// Reparse clears workflow state along with facts.
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"capture_alert_triage", "capture_suppressions"} {
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE capture_id = ?", c.ID).Scan(&count); err != nil || count != 0 {
			t.Errorf("%s rows after StartCapture = %d, %v; want 0", table, count, err)
		}
	}
}

func TestSecurityWorkflowCascade(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, scanID := seedSecurityWorkflowCapture(t, s)
	if _, err := s.SetAlertTriage(ctx, c.ID, scanID, model.TriageConfirmed, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateSuppression(ctx, c.ID, "port_scan", "", "x"); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCapture(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"capture_alert_triage", "capture_suppressions"} {
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE capture_id = ?", c.ID).Scan(&count); err != nil || count != 0 {
			t.Errorf("%s rows after DeleteCapture = %d, %v; want 0", table, count, err)
		}
	}
}
