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
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

func TestIntelVerdictEndpoint(t *testing.T) {
	api, st := newTestAPI(t)
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "verdict.pcap", Filename: "verdict.pcap", Size: 1000, SHA256: "verdict", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	facts := &model.BatchFacts{
		Hosts: []model.HostDelta{
			{IP: "8.8.8.8", Packets: 2, Bytes: 120, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano()},
			{IP: "10.0.0.1", Packets: 2, Bytes: 60, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano()},
		},
	}
	if err := st.InsertBatch(ctx, c.ID, nil, nil, facts); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ImportAllowlist(ctx, "10.0.0.1\n", "replace"); err != nil {
		t.Fatal(err)
	}
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/intel"
	verdictURL := base + "/verdicts"

	res := callJSON(t, h, http.MethodPatch, verdictURL, `{"kind":"ip","value":"10.0.0.1","verdict":"malicious","note":"manual review"}`)
	if res.status != http.StatusOK {
		t.Fatalf("set verdict status = %d body=%v", res.status, res.body)
	}
	var verdict model.IntelVerdict
	decode(t, res, &verdict)
	if verdict.Kind != "ip" || verdict.Value != "10.0.0.1" || verdict.Verdict != "malicious" || verdict.Note != "manual review" || verdict.UpdatedAt.IsZero() {
		t.Errorf("verdict response = %+v", verdict)
	}
	res = call(t, h, http.MethodGet, base)
	var report model.IntelReport
	decode(t, res, &report)
	byValue := map[string]model.IntelIndicator{}
	for _, item := range report.Items {
		byValue[item.Value] = item
	}
	if ind := byValue["10.0.0.1"]; ind.Verdict != "malicious" || ind.VerdictNote != "manual review" || ind.Level != "critical" ||
		ind.Score != 100 || !containsSignal(ind.Signals, "analyst_malicious") {
		t.Errorf("indicator after malicious verdict = %+v", ind)
	}

	res = callJSON(t, h, http.MethodPatch, verdictURL, `{"kind":"ip","value":"8.8.8.8","verdict":"benign","note":"verified benign"}`)
	if res.status != http.StatusOK {
		t.Fatalf("benign verdict status = %d body=%v", res.status, res.body)
	}
	res = call(t, h, http.MethodGet, base+"?level=benign")
	decode(t, res, &report)
	if report.Total != 1 || len(report.Items) != 1 || report.Items[0].Value != "8.8.8.8" || report.Items[0].Level != "benign" {
		t.Errorf("benign filter report = %+v", report)
	}

	res = callJSON(t, h, http.MethodPatch, verdictURL, `{"kind":"ip","value":"10.0.0.1","verdict":"","note":""}`)
	if res.status != http.StatusOK {
		t.Fatalf("clear verdict status = %d body=%v", res.status, res.body)
	}
	decode(t, res, &verdict)
	if verdict.Verdict != "" {
		t.Errorf("clear verdict response = %+v", verdict)
	}
	res = call(t, h, http.MethodGet, base)
	decode(t, res, &report)
	for _, item := range report.Items {
		if item.Value == "10.0.0.1" && (item.Verdict != "" || item.Level != "allow" || item.Score != 0) {
			t.Errorf("indicator after clear = %+v", item)
		}
	}

	for _, body := range []string{
		`{"kind":"mac","value":"aa:bb","verdict":"benign"}`,
		`{"kind":"ip","value":"","verdict":"benign"}`,
		`{"kind":"ip","value":"8.8.8.8","verdict":"maybe"}`,
		`{"kind":"ip","value":"8.8.8.8","verdict":"benign","note":"` + strings.Repeat("a", 2001) + `"}`,
		`{"kind":"ip","value":"8.8.8.8"} trailing`,
		`not json`,
	} {
		wantError(t, callJSON(t, h, http.MethodPatch, verdictURL, body), http.StatusBadRequest, "bad_request")
	}
	wantError(t, callJSON(t, h, http.MethodPatch, "/api/v1/captures/999/intel/verdicts", `{"kind":"ip","value":"8.8.8.8","verdict":"benign"}`), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, verdictURL), http.StatusMethodNotAllowed, "method_not_allowed")
}

func containsSignal(signals []string, want string) bool {
	for _, s := range signals {
		if s == want {
			return true
		}
	}
	return false
}
