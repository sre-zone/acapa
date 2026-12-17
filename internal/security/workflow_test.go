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
	"testing"

	"github.com/sre-zone/acapa/internal/model"
)

func alertByRule(t *testing.T, report model.SecurityReport, ruleID string) model.Alert {
	t.Helper()
	for _, a := range report.Items {
		if a.RuleID == ruleID {
			return a
		}
	}
	t.Fatalf("rule %s not found in %+v", ruleID, report.Items)
	return model.Alert{}
}

func hasEntity(report model.SecurityReport, kind, value string) bool {
	for _, item := range report.IoCs {
		if item.Kind == kind && item.Value == value {
			return true
		}
	}
	return false
}

func TestWorkflowTriageAndSuppression(t *testing.T) {
	facts := testFacts()
	base := Report(facts, Options{Limit: 100})
	if base.Total != 9 || base.Summary.Suppressed != 0 {
		t.Fatalf("base report = total %d suppressed %d", base.Total, base.Summary.Suppressed)
	}
	for _, a := range base.Items {
		if a.Status != model.TriagePending || a.Note != "" {
			t.Errorf("default triage of %s = status %q note %q", a.RuleID, a.Status, a.Note)
		}
	}
	portScan := alertByRule(t, base, "port_scan")
	arp := alertByRule(t, base, "arp_spoof")
	triage := map[string]model.AlertTriage{
		portScan.ID: {AlertID: portScan.ID, Status: model.TriageConfirmed, Note: "verified scan"},
	}
	triaged := Report(facts, Options{Limit: 100, Triage: triage})
	if len(triaged.Items) != 9 || alertByRule(t, triaged, "port_scan").Status != model.TriageConfirmed ||
		alertByRule(t, triaged, "port_scan").Note != "verified scan" ||
		alertByRule(t, triaged, "arp_spoof").Status != model.TriagePending ||
		alertByRule(t, triaged, "arp_spoof").Note != "" {
		t.Errorf("triage report = %+v", triaged.Items)
	}
	if alertByRule(t, triaged, "arp_spoof").ID != arp.ID {
		t.Error("unexpected arp alert id")
	}

	byRule := Report(facts, Options{Limit: 100, Suppressions: []model.Suppression{{RuleID: "dga_domain"}}})
	if byRule.Total != 8 || len(byRule.Items) != 8 || byRule.Summary.Suppressed != 1 ||
		byRule.Summary.Total != 8 || byRule.Summary.Medium != 2 {
		t.Fatalf("rule suppression report = total %d items %d summary %+v", byRule.Total, len(byRule.Items), byRule.Summary)
	}
	for _, a := range byRule.Items {
		if a.RuleID == "dga_domain" {
			t.Errorf("suppressed alert still present: %+v", a)
		}
	}
	if hasEntity(byRule, model.EntityDomain, "xq7v9k2m4z8b1n6p3.bad") || hasEntity(byRule, model.EntityIP, "10.0.0.3") {
		t.Error("suppressed alert entities leaked into IoCs")
	}
	if !hasEntity(byRule, model.EntityIP, "10.0.0.1") {
		t.Error("non-suppressed entity missing from IoCs")
	}

	byValue := Report(facts, Options{Limit: 100, Suppressions: []model.Suppression{{RuleID: "cleartext_credentials", Value: "10.0.0.1"}}})
	if byValue.Total != 8 || byValue.Summary.Suppressed != 1 {
		t.Errorf("value suppression = total %d suppressed %d", byValue.Total, byValue.Summary.Suppressed)
	}
	for _, a := range byValue.Items {
		if a.RuleID == "cleartext_credentials" {
			t.Errorf("value-suppressed alert present: %+v", a)
		}
	}
	wrongValue := Report(facts, Options{Limit: 100, Suppressions: []model.Suppression{{RuleID: "cleartext_credentials", Value: "9.9.9.9"}}})
	if wrongValue.Total != 9 || wrongValue.Summary.Suppressed != 0 {
		t.Errorf("wrong value suppression = total %d suppressed %d", wrongValue.Total, wrongValue.Summary.Suppressed)
	}
	multi := Report(facts, Options{Limit: 100, Suppressions: []model.Suppression{
		{RuleID: "port_scan"},
		{RuleID: "suspicious_port"},
	}})
	if multi.Total != 7 || multi.Summary.Suppressed != 2 || multi.Summary.High != 3 {
		t.Errorf("multi suppression = total %d summary %+v", multi.Total, multi.Summary)
	}
	filtered := Report(facts, Options{Severity: "low", Limit: 100, Suppressions: []model.Suppression{{RuleID: "port_scan"}}})
	if filtered.Total != 0 || filtered.Summary.Total != 8 || filtered.Summary.Suppressed != 1 {
		t.Errorf("filtered suppressed report = total %d summary %+v", filtered.Total, filtered.Summary)
	}
}

func TestEvaluateAndValidators(t *testing.T) {
	all := Evaluate(testFacts())
	if len(all) != 9 || all[0].RuleID != "arp_spoof" || all[0].Status != model.TriagePending {
		t.Errorf("Evaluate = %+v", all)
	}
	for _, id := range []string{"port_scan", "suspicious_port", "arp_spoof", "cleartext_credentials", "dns_tunnel", "dga_domain", "weak_tls", "suspicious_cert", "suspicious_file"} {
		if !ValidRuleID(id) {
			t.Errorf("ValidRuleID(%q) = false", id)
		}
	}
	for _, id := range []string{"", "bogus", "PORT_SCAN"} {
		if ValidRuleID(id) {
			t.Errorf("ValidRuleID(%q) = true", id)
		}
	}
	empty := Report(Facts{}, Options{Limit: 10, Suppressions: []model.Suppression{{RuleID: "port_scan"}}})
	if empty.Total != 0 || empty.Summary.Suppressed != 0 || len(empty.Summary.KillChain) != len(KillChainStages) {
		t.Errorf("empty workflow report = %+v", empty)
	}
}
