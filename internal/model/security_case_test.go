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

func TestSecurityCaseJSON(t *testing.T) {
	ts := NewNanoTime(time.Date(2026, 7, 29, 12, 30, 0, 0, time.UTC))
	c := Case{
		ID: 4, CaptureID: 2, Title: "Incident 1", Note: "check", AlertIDs: []string{"arp_spoof-x", "port_scan-y"},
		CreatedAt: ts, UpdatedAt: ts,
	}
	export := CaseExport{Case: c, Alerts: []Alert{{ID: "arp_spoof-x", RuleID: "arp_spoof", Title: "ARP 欺骗嫌疑", Status: TriageConfirmed, Note: "verified"}}}
	event := AuditEvent{ID: 7, Actor: "analyst", Action: "case.create", Target: "4", Detail: "Incident 1", CreatedAt: ts}
	report := AuditReport{Total: 1, Items: []AuditEvent{event}}
	got, err := json.Marshal(struct {
		Case   Case        `json:"case"`
		Export CaseExport  `json:"export"`
		Report AuditReport `json:"report"`
	}{c, export, report})
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	for _, fragment := range []string{
		`"capture_id":2`, `"title":"Incident 1"`, `"alert_ids":["arp_spoof-x","port_scan-y"]`,
		`"created_at":"2026-07-29T12:30:00.000000000Z"`, `"updated_at":"2026-07-29T12:30:00.000000000Z"`,
		`"alerts":[{"id":"arp_spoof-x"`, `"status":"confirmed"`, `"action":"case.create"`, `"actor":"analyst"`,
		`"target":"4"`, `"detail":"Incident 1"`, `"total":1`,
	} {
		if !strings.Contains(text, fragment) {
			t.Errorf("security case JSON %s is missing %s", text, fragment)
		}
	}
}
