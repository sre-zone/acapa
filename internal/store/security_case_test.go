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
	"strconv"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
)

func TestSecurityCaseAndAuditStore(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, scanID := seedSecurityWorkflowCapture(t, s)
	report, err := s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, a := range report.Items {
		ids[a.RuleID] = a.ID
	}
	arpID := ids["arp_spoof"]
	if arpID == "" || scanID == "" {
		t.Fatalf("seed alert ids = %+v", ids)
	}

	if cases, err := s.Cases(ctx, c.ID); err != nil || cases == nil || len(cases) != 0 {
		t.Errorf("empty cases = %+v, %v", cases, err)
	}
	audit, err := s.AuditEvents(ctx, c.ID, 100, 0)
	if err != nil || audit == nil || audit.Items == nil || audit.Total != 0 || len(audit.Items) != 0 {
		t.Errorf("empty audit = %+v, %v", audit, err)
	}
	if _, err := s.Cases(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture cases err = %v", err)
	}
	if _, err := s.AuditEvents(ctx, 999, 10, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture audit err = %v", err)
	}

	if _, err := s.SetAlertTriage(ctx, c.ID, scanID, model.TriageConfirmed, "verified"); err != nil {
		t.Fatal(err)
	}
	sup, err := s.CreateSuppression(ctx, c.ID, "port_scan", "", "noise")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSuppression(ctx, c.ID, sup.ID); err != nil {
		t.Fatal(err)
	}

	created, err := s.CreateCase(ctx, c.ID, "  Incident 1  ", "investigate", []string{arpID, scanID, arpID})
	if err != nil {
		t.Fatal(err)
	}
	if created.ID <= 0 || created.CaptureID != c.ID || created.Title != "Incident 1" || created.Note != "investigate" ||
		len(created.AlertIDs) != 2 || created.AlertIDs[0] != arpID || created.AlertIDs[1] != scanID ||
		created.CreatedAt.IsZero() || created.UpdatedAt.IsZero() {
		t.Errorf("created case = %+v", created)
	}
	cases, err := s.Cases(ctx, c.ID)
	if err != nil || len(cases) != 1 || cases[0].ID != created.ID || len(cases[0].AlertIDs) != 2 ||
		cases[0].AlertIDs[0] != arpID || cases[0].AlertIDs[1] != scanID {
		t.Errorf("cases = %+v, %v", cases, err)
	}
	gotCase, err := s.Case(ctx, c.ID, created.ID)
	if err != nil || gotCase.Title != "Incident 1" || len(gotCase.AlertIDs) != 2 {
		t.Errorf("case = %+v, %v", gotCase, err)
	}
	if _, err := s.Case(ctx, c.ID, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing case err = %v", err)
	}
	export, err := s.CaseExport(ctx, c.ID, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(export.Alerts) != 2 || export.Alerts[0].RuleID != "arp_spoof" || export.Alerts[1].RuleID != "port_scan" ||
		export.Alerts[0].Status != model.TriagePending || export.Alerts[1].Status != model.TriageConfirmed ||
		export.Alerts[1].Note != "verified" || export.Case.ID != created.ID {
		t.Errorf("case export = %+v", export)
	}
	if _, err := s.CaseExport(ctx, c.ID, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing case export err = %v", err)
	}

	if _, err := s.CreateCase(ctx, c.ID, " ", "note", []string{arpID}); err == nil {
		t.Error("empty title case succeeded")
	}
	if _, err := s.CreateCase(ctx, c.ID, "T", "note", nil); err == nil {
		t.Error("empty alerts case succeeded")
	}
	if _, err := s.CreateCase(ctx, c.ID, "T", "note", []string{"missing"}); !errors.Is(err, ErrAlertNotFound) {
		t.Errorf("unknown alert case err = %v", err)
	}
	if _, err := s.CreateCase(ctx, c.ID, "T", "note", []string{" "}); err == nil {
		t.Error("blank alert id case succeeded")
	}
	if _, err := s.CreateCase(ctx, 999, "T", "note", []string{arpID}); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture case err = %v", err)
	}
	if err := s.DeleteCase(ctx, c.ID, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete missing case err = %v", err)
	}
	if err := s.DeleteCase(ctx, 999, created.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete case missing capture err = %v", err)
	}
	if err := s.DeleteCase(ctx, c.ID, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Case(ctx, c.ID, created.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted case still exists: %v", err)
	}

	audit, err = s.AuditEvents(ctx, c.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantActions := []string{"case.delete", "case.create", "suppression.delete", "suppression.create", "triage"}
	if audit.Total != int64(len(wantActions)) || len(audit.Items) != len(wantActions) {
		t.Fatalf("audit total = %d items = %+v", audit.Total, audit.Items)
	}
	for i, action := range wantActions {
		if audit.Items[i].Action != action || audit.Items[i].Actor != "analyst" || audit.Items[i].ID <= 0 || audit.Items[i].CreatedAt.IsZero() {
			t.Errorf("audit[%d] = %+v, want action %s", i, audit.Items[i], action)
		}
	}
	if audit.Items[0].Target != itoa(created.ID) || audit.Items[0].Detail != "Incident 1" {
		t.Errorf("case.delete audit = %+v", audit.Items[0])
	}
	if audit.Items[1].Target != itoa(created.ID) || audit.Items[1].Detail != "Incident 1" {
		t.Errorf("case.create audit = %+v", audit.Items[1])
	}
	if audit.Items[2].Target != "port_scan" || audit.Items[2].Detail != "value=" {
		t.Errorf("suppression.delete audit = %+v", audit.Items[2])
	}
	if audit.Items[4].Target != scanID || audit.Items[4].Detail != "status=confirmed" {
		t.Errorf("triage audit = %+v", audit.Items[4])
	}
	page, err := s.AuditEvents(ctx, c.ID, 2, 1)
	if err != nil || page.Total != 5 || len(page.Items) != 2 || page.Items[0].Action != "case.create" || page.Items[1].Action != "suppression.delete" {
		t.Errorf("audit page = %+v, %v", page, err)
	}
	zero, err := s.AuditEvents(ctx, c.ID, 0, 0)
	if err != nil || zero.Total != 5 || zero.Items == nil || len(zero.Items) != 0 {
		t.Errorf("audit limit 0 = %+v, %v", zero, err)
	}
	neg, err := s.AuditEvents(ctx, c.ID, 2, -3)
	if err != nil || len(neg.Items) != 2 || neg.Items[0].Action != "case.delete" {
		t.Errorf("audit negative offset = %+v, %v", neg, err)
	}

	if _, err := s.CreateCase(ctx, c.ID, "Keep", "", []string{arpID}); err != nil {
		t.Fatal(err)
	}
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"capture_cases", "capture_audit_events"} {
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE capture_id = ?", c.ID).Scan(&count); err != nil || count != 0 {
			t.Errorf("%s rows after StartCapture = %d, %v; want 0", table, count, err)
		}
	}
	var links int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM capture_case_alerts").Scan(&links); err != nil || links != 0 {
		t.Errorf("capture_case_alerts rows after StartCapture = %d, %v; want 0", links, err)
	}
}

func TestSecurityCaseCascade(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, scanID := seedSecurityWorkflowCapture(t, s)
	if _, err := s.SetAlertTriage(ctx, c.ID, scanID, model.TriageConfirmed, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateCase(ctx, c.ID, "Cascade", "", []string{scanID}); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCapture(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"capture_cases", "capture_audit_events"} {
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE capture_id = ?", c.ID).Scan(&count); err != nil || count != 0 {
			t.Errorf("%s rows after DeleteCapture = %d, %v; want 0", table, count, err)
		}
	}
	var links int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM capture_case_alerts").Scan(&links); err != nil || links != 0 {
		t.Errorf("capture_case_alerts rows after DeleteCapture = %d, %v; want 0", links, err)
	}
}

func itoa(n int64) string {
	return strconv.FormatInt(n, 10)
}
