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

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

func callBody(t *testing.T, h http.Handler, method, target, body string) response {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)
	res := response{status: rec.Code, header: rec.Header()}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &res.body); err != nil {
			t.Fatalf("%s %s: body is not a JSON object: %q", method, target, rec.Body.String())
		}
	}
	return res
}

func seedWorkflowCapture(t *testing.T, st *store.Store) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "workflow.pcap", Filename: "workflow.pcap", Size: 1000, SHA256: "abc", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	row := func(seq int64, offset time.Duration, p model.Packet) store.PacketRow {
		p.Seq = seq
		when := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(when)
		p.TSNs = model.Int64(when.UnixNano())
		p.Layers = []string{"eth"}
		return store.PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: []byte{byte(seq)}}
	}
	var rows []store.PacketRow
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
	if err := st.InsertBatch(ctx, c.ID, rows, nil, &facts); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSecurityWorkflowEndpoints(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedWorkflowCapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/security"

	var report model.SecurityReport
	res := call(t, h, http.MethodGet, base)
	decode(t, res, &report)
	if res.status != http.StatusOK || report.Total != 4 || report.Summary.Suppressed != 0 {
		t.Fatalf("initial report = status %d %+v", res.status, report)
	}
	var scanID string
	for _, a := range report.Items {
		if a.RuleID == "port_scan" {
			scanID = a.ID
		}
		if a.Status != model.TriagePending || a.Note != "" {
			t.Errorf("initial alert status/note = %+v", a)
		}
	}
	if scanID == "" {
		t.Fatal("missing port_scan alert")
	}

	var triage model.AlertTriage
	res = callBody(t, h, http.MethodPatch, base+"/alerts/"+scanID, `{"status":"confirmed","note":"  checked  "}`)
	decode(t, res, &triage)
	if res.status != http.StatusOK || triage.AlertID != scanID || triage.Status != model.TriageConfirmed ||
		triage.Note != "checked" || triage.UpdatedAt.IsZero() {
		t.Errorf("patch triage = status %d %+v", res.status, triage)
	}
	res = call(t, h, http.MethodGet, base)
	decode(t, res, &report)
	for _, a := range report.Items {
		if a.ID == scanID && (a.Status != model.TriageConfirmed || a.Note != "checked") {
			t.Errorf("persisted triage = %+v", a)
		}
	}
	res = callBody(t, h, http.MethodPatch, base+"/alerts/"+scanID, `{"status":"investigating","note":""}`)
	decode(t, res, &triage)
	if res.status != http.StatusOK || triage.Status != model.TriageInvestigating || triage.Note != "" {
		t.Errorf("second patch triage = status %d %+v", res.status, triage)
	}
	for _, body := range []string{
		`{"status":"bogus","note":""}`,
		`{"status":"","note":""}`,
		`{"status":"confirmed","note":"` + strings.Repeat("x", 2001) + `"}`,
		`{`,
		`{"status":"confirmed","note":""}{"x":1}`,
	} {
		wantError(t, callBody(t, h, http.MethodPatch, base+"/alerts/"+scanID, body), http.StatusBadRequest, "bad_request")
	}
	wantError(t, callBody(t, h, http.MethodPatch, base+"/alerts/missing-alert", `{"status":"confirmed","note":""}`), http.StatusNotFound, "not_found")
	wantError(t, callBody(t, h, http.MethodPatch, "/api/v1/captures/999/security/alerts/"+scanID, `{"status":"confirmed","note":""}`), http.StatusNotFound, "not_found")
	wantError(t, callBody(t, h, http.MethodPatch, "/api/v1/captures/abc/security/alerts/"+scanID, `{"status":"confirmed","note":""}`), http.StatusBadRequest, "bad_request")
	res = call(t, h, http.MethodGet, base+"/alerts/"+scanID)
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "PATCH" {
		t.Errorf("alert Allow = %q, want PATCH", allow)
	}

	var list struct {
		Items []model.Suppression `json:"items"`
	}
	res = call(t, h, http.MethodGet, base+"/suppressions")
	decode(t, res, &list)
	if res.status != http.StatusOK || list.Items == nil || len(list.Items) != 0 {
		t.Errorf("initial suppressions = status %d %+v", res.status, list)
	}
	var sup model.Suppression
	res = callBody(t, h, http.MethodPost, base+"/suppressions", `{"rule_id":"port_scan","note":"noise"}`)
	decode(t, res, &sup)
	if res.status != http.StatusCreated || sup.ID <= 0 || sup.RuleID != "port_scan" || sup.Value != "" || sup.Note != "noise" || sup.CreatedAt.IsZero() {
		t.Errorf("create suppression = status %d %+v", res.status, sup)
	}
	firstID := sup.ID
	res = callBody(t, h, http.MethodPost, base+"/suppressions", `{"rule_id":"port_scan","value":"","note":"updated"}`)
	decode(t, res, &sup)
	if res.status != http.StatusCreated || sup.ID != firstID || sup.Note != "updated" {
		t.Errorf("upsert suppression = status %d %+v", res.status, sup)
	}
	var second model.Suppression
	res = callBody(t, h, http.MethodPost, base+"/suppressions", `{"rule_id":"cleartext_credentials","value":"10.0.0.1","note":"ip"}`)
	decode(t, res, &second)
	if res.status != http.StatusCreated || second.ID <= 0 || second.ID == firstID || second.Value != "10.0.0.1" {
		t.Errorf("value suppression = status %d %+v", res.status, second)
	}
	res = call(t, h, http.MethodGet, base+"/suppressions")
	decode(t, res, &list)
	if res.status != http.StatusOK || len(list.Items) != 2 || list.Items[0].ID != firstID || list.Items[1].ID != second.ID {
		t.Errorf("suppressions list = status %d %+v", res.status, list.Items)
	}
	res = call(t, h, http.MethodGet, base)
	decode(t, res, &report)
	if res.status != http.StatusOK || report.Total != 2 || len(report.Items) != 2 || report.Summary.Total != 2 || report.Summary.Suppressed != 2 {
		t.Errorf("suppressed report = status %d total %d summary %+v", res.status, report.Total, report.Summary)
	}
	for _, a := range report.Items {
		if a.RuleID == "port_scan" || a.RuleID == "cleartext_credentials" {
			t.Errorf("suppressed alert present: %+v", a)
		}
	}

	for _, body := range []string{
		`{"rule_id":"bogus","note":"x"}`,
		`{"rule_id":"","note":"x"}`,
		`{"rule_id":"port_scan","value":"` + strings.Repeat("x", 513) + `"}`,
		`{"rule_id":"port_scan","note":"` + strings.Repeat("x", 1001) + `"}`,
		`{`,
	} {
		wantError(t, callBody(t, h, http.MethodPost, base+"/suppressions", body), http.StatusBadRequest, "bad_request")
	}
	wantError(t, callBody(t, h, http.MethodPost, "/api/v1/captures/999/security/suppressions", `{"rule_id":"port_scan"}`), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/security/suppressions"), http.StatusNotFound, "not_found")
	res = call(t, h, http.MethodDelete, base+"/suppressions")
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET, POST" {
		t.Errorf("suppressions Allow = %q, want GET, POST", allow)
	}
	res = call(t, h, http.MethodPut, base+"/suppressions/"+itoa(firstID))
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "DELETE" {
		t.Errorf("suppression Allow = %q, want DELETE", allow)
	}

	res = call(t, h, http.MethodDelete, base+"/suppressions/"+itoa(firstID))
	if res.status != http.StatusNoContent || len(res.body) != 0 {
		t.Errorf("delete suppression = status %d body %+v, want 204 empty", res.status, res.body)
	}
	wantError(t, call(t, h, http.MethodDelete, base+"/suppressions/"+itoa(firstID)), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodDelete, "/api/v1/captures/999/security/suppressions/"+itoa(second.ID)), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodDelete, base+"/suppressions/abc"), http.StatusBadRequest, "bad_request")
	res = call(t, h, http.MethodGet, base)
	decode(t, res, &report)
	if res.status != http.StatusOK || report.Total != 3 || report.Summary.Suppressed != 1 {
		t.Errorf("report after delete = status %d total %d summary %+v", res.status, report.Total, report.Summary)
	}
	// Triaged alert re-appears with persisted status once its suppression is removed.
	res = call(t, h, http.MethodDelete, base+"/suppressions/"+itoa(second.ID))
	if res.status != http.StatusNoContent {
		t.Fatalf("delete second suppression = %d", res.status)
	}
	res = call(t, h, http.MethodGet, base)
	decode(t, res, &report)
	if res.status != http.StatusOK || report.Total != 4 || report.Summary.Suppressed != 0 {
		t.Errorf("report after all deletions = status %d total %d summary %+v", res.status, report.Total, report.Summary)
	}
	found := false
	for _, a := range report.Items {
		if a.ID == scanID {
			found = true
			if a.Status != model.TriageInvestigating || a.Note != "" {
				t.Errorf("triaged alert after restore = %+v", a)
			}
		}
	}
	if !found {
		t.Error("triaged alert missing after restore")
	}
}

func itoa(n int64) string {
	return strconv.FormatInt(n, 10)
}
