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

package security

import (
	"strings"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
)

func TestCaseExportSelectionAndMarkdown(t *testing.T) {
	facts := testFacts()
	all := Evaluate(facts)
	arp := alertByRule(t, Report(facts, Options{Limit: 100}), "arp_spoof")
	scan := alertByRule(t, Report(facts, Options{Limit: 100}), "port_scan")
	triage := map[string]model.AlertTriage{
		arp.ID: {AlertID: arp.ID, Status: model.TriageConfirmed, Note: "verified mitm"},
	}
	c := model.Case{
		ID: 3, CaptureID: 9, Title: "Incident 1", Note: "investigate",
		AlertIDs: []string{scan.ID, arp.ID, "missing-alert", scan.ID},
	}
	export := BuildCaseExport(c, all, triage)
	if export.Case.Title != "Incident 1" || len(export.Alerts) != 2 ||
		export.Alerts[0].RuleID != "arp_spoof" || export.Alerts[1].RuleID != "port_scan" {
		t.Fatalf("case export = %+v", export)
	}
	if export.Alerts[0].Status != model.TriageConfirmed || export.Alerts[0].Note != "verified mitm" ||
		export.Alerts[1].Status != model.TriagePending || export.Alerts[1].Note != "" {
		t.Errorf("case export triage = %+v %+v", export.Alerts[0], export.Alerts[1])
	}
	md := FormatCaseMarkdown(export)
	for _, fragment := range []string{
		"# Case: Incident 1", "- Capture: #9", "- Case ID: 3", "- Alerts: 2", "- Note: investigate",
		"### 1. [CRITICAL] ARP 欺骗嫌疑 (arp_spoof)", "- Status: confirmed", "- Triage note: verified mitm",
		"- ATT&CK: T1557 Adversary-in-the-Middle (Credential Access)", "- Kill chain: credential-access",
		"- Evidence packet: #12", "- Filter: `arp && ip.addr==10.0.0.1`",
		"- Entities: ip:10.0.0.1, mac:aa:aa:aa:aa:aa:01, mac:aa:aa:aa:aa:aa:02",
		"### 2. [HIGH] 端口扫描嫌疑 (port_scan)", "- Status: pending",
	} {
		if !strings.Contains(md, fragment) {
			t.Errorf("markdown is missing %q:\n%s", fragment, md)
		}
	}
	empty := FormatCaseMarkdown(model.CaseExport{Case: model.Case{ID: 1, CaptureID: 2, Title: "Empty", AlertIDs: []string{}}, Alerts: []model.Alert{}})
	if !strings.Contains(empty, "# Case: Empty") || !strings.Contains(empty, "_No alerts in this case._") || !strings.Contains(empty, "- Alerts: 0") {
		t.Errorf("empty markdown = %s", empty)
	}

	singleLine := FormatCaseMarkdown(model.CaseExport{
		Case: model.Case{ID: 4, CaptureID: 9, Title: "Incident\nOne", Note: "line1\r\nline2"},
		Alerts: []model.Alert{{
			ID: "a1", RuleID: "arp_spoof", Title: "ARP\nTitle", Severity: "high",
			Status: model.TriageConfirmed, Note: "first\nsecond", Description: "desc\nline",
			Remediation: "fix\r\nnow", Filter: "",
			Entities: []model.SecurityEntity{{Kind: "ip", Value: "10.0.0.1\n10.0.0.2"}},
		}},
	})
	for _, fragment := range []string{
		"# Case: Incident One\n", "- Note: line1 line2\n",
		"### 1. [HIGH] ARP Title (arp_spoof)\n", "- Triage note: first second\n",
		"- Description: desc line\n", "- Remediation: fix now\n",
		"- Filter: ``\n", "- Entities: ip:10.0.0.1 10.0.0.2\n",
	} {
		if !strings.Contains(singleLine, fragment) {
			t.Errorf("single-line markdown is missing %q:\n%s", fragment, singleLine)
		}
	}
	headings := 0
	for _, line := range strings.Split(singleLine, "\n") {
		if strings.HasPrefix(line, "#") {
			headings++
		}
	}
	if headings != 3 {
		t.Errorf("markdown has %d headings, want 3:\n%s", headings, singleLine)
	}
	if strings.Contains(singleLine, "\r") {
		t.Errorf("markdown contains bare carriage return:\n%q", singleLine)
	}
}
