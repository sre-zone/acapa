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

func TestSecurityReportJSON(t *testing.T) {
	ts := NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	report := SecurityReport{
		Total: 1,
		Items: []Alert{{
			ID: "port_scan-abcd", RuleID: "port_scan", Title: "端口扫描", Severity: "high", Category: "recon",
			Description: "desc", Remediation: "fix", Technique: "T1046", TechniqueName: "Network Service Discovery",
			Tactic: "Discovery", KillChain: "reconnaissance",
			Entities:    []SecurityEntity{{Kind: EntityIP, Value: "10.0.0.9"}},
			EvidenceSeq: 2, Filter: "ip.addr==10.0.0.9", Count: 10, FirstTS: &ts, LastTS: &ts,
		}},
		Summary: SecuritySummary{Total: 1, High: 1, Assets: 1, IoCs: 1, KillChain: map[string]int64{"reconnaissance": 1}},
		Assets:  []AssetRisk{{Asset: "10.0.0.9", Kind: EntityIP, Score: 80, Level: "high", Alerts: 1, Signals: []string{"端口扫描"}, Techniques: []string{"T1046"}}},
		IoCs:    []IoC{{Value: "10.0.0.9", Kind: EntityIP, Score: 80, Level: "high", Alerts: 1, Signals: []string{"端口扫描"}, Techniques: []string{"T1046"}}},
	}
	got, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	for _, fragment := range []string{
		`"rule_id":"port_scan"`, `"technique":"T1046"`, `"technique_name":"Network Service Discovery"`,
		`"tactic":"Discovery"`, `"kill_chain":"reconnaissance"`, `"kind":"ip"`, `"evidence_seq":2`,
		`"filter":"ip.addr==10.0.0.9"`, `"assets":`, `"iocs":`, `"kill_chain":{"reconnaissance":1}`,
	} {
		if !strings.Contains(text, fragment) {
			t.Errorf("security report JSON %s is missing %s", text, fragment)
		}
	}
}
