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

package model

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSecurityWorkflowJSON(t *testing.T) {
	now := NewNanoTime(time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC))
	if !ValidTriageStatus(TriagePending) || !ValidTriageStatus(TriageInvestigating) ||
		!ValidTriageStatus(TriageConfirmed) || !ValidTriageStatus(TriageDismissed) ||
		!ValidTriageStatus(TriageEscalated) || ValidTriageStatus("bogus") || ValidTriageStatus("") {
		t.Error("ValidTriageStatus mismatch")
	}
	alert := Alert{ID: "port_scan-1", RuleID: "port_scan", Title: "端口扫描嫌疑", Status: TriageConfirmed, Note: "checked"}
	summary := SecuritySummary{Total: 1, Suppressed: 2, KillChain: map[string]int64{}}
	triage := AlertTriage{AlertID: alert.ID, Status: TriageConfirmed, Note: "checked", UpdatedAt: now}
	suppression := Suppression{ID: 3, RuleID: "port_scan", Value: "10.0.0.9", Note: "noise", CreatedAt: now}
	got, err := json.Marshal(struct {
		Alert       Alert           `json:"alert"`
		Summary     SecuritySummary `json:"summary"`
		Triage      AlertTriage     `json:"triage"`
		Suppression Suppression     `json:"suppression"`
	}{alert, summary, triage, suppression})
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	for _, fragment := range []string{
		`"status":"confirmed"`, `"note":"checked"`, `"suppressed":2`, `"alert_id":"port_scan-1"`,
		`"updated_at":"2026-07-29T12:00:00.000000000Z"`, `"rule_id":"port_scan"`, `"value":"10.0.0.9"`,
		`"created_at":"2026-07-29T12:00:00.000000000Z"`,
	} {
		if !strings.Contains(text, fragment) {
			t.Errorf("security workflow JSON %s is missing %s", text, fragment)
		}
	}
}
