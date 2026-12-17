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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
)

func rawCall(t *testing.T, h http.Handler, method, target string) (int, http.Header, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec.Code, rec.Header(), rec.Body.String()
}

func TestSecurityCaseAndAuditEndpoints(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedWorkflowCapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/security"

	var report model.SecurityReport
	res := call(t, h, http.MethodGet, base)
	decode(t, res, &report)
	ids := map[string]string{}
	for _, a := range report.Items {
		ids[a.RuleID] = a.ID
	}
	arpID, scanID := ids["arp_spoof"], ids["port_scan"]
	if arpID == "" || scanID == "" {
		t.Fatalf("seed alert ids = %+v", ids)
	}

	res = callBody(t, h, http.MethodPatch, base+"/alerts/"+scanID, `{"status":"confirmed","note":"verified"}`)
	if res.status != http.StatusOK {
		t.Fatalf("triage setup status = %d %s", res.status, res.body)
	}
	var sup model.Suppression
	res = callBody(t, h, http.MethodPost, base+"/suppressions", `{"rule_id":"port_scan","note":"noise"}`)
	decode(t, res, &sup)
	if res.status != http.StatusCreated {
		t.Fatalf("suppression setup status = %d", res.status)
	}
	if res := call(t, h, http.MethodDelete, base+"/suppressions/"+strconv.FormatInt(sup.ID, 10)); res.status != http.StatusNoContent {
		t.Fatalf("suppression delete setup status = %d", res.status)
	}

	var cases struct {
		Items []model.Case `json:"items"`
	}
	res = call(t, h, http.MethodGet, base+"/cases")
	decode(t, res, &cases)
	if res.status != http.StatusOK || cases.Items == nil || len(cases.Items) != 0 {
		t.Errorf("empty cases = status %d %+v", res.status, cases)
	}
	var created model.Case
	res = callBody(t, h, http.MethodPost, base+"/cases",
		`{"title":"  Incident 1  ","note":" investigate ","alert_ids":["`+arpID+`","`+scanID+`","`+arpID+`"]}`)
	decode(t, res, &created)
	if res.status != http.StatusCreated || created.ID <= 0 || created.CaptureID != c.ID || created.Title != "Incident 1" ||
		created.Note != "investigate" || len(created.AlertIDs) != 2 || created.AlertIDs[0] != arpID || created.AlertIDs[1] != scanID ||
		created.CreatedAt.IsZero() || created.UpdatedAt.IsZero() {
		t.Errorf("created case = status %d %+v", res.status, created)
	}
	caseBase := base + "/cases/" + strconv.FormatInt(created.ID, 10)
	res = call(t, h, http.MethodGet, base+"/cases")
	decode(t, res, &cases)
	if res.status != http.StatusOK || len(cases.Items) != 1 || cases.Items[0].ID != created.ID || len(cases.Items[0].AlertIDs) != 2 {
		t.Errorf("cases = status %d %+v", res.status, cases)
	}
	var gotCase model.Case
	res = call(t, h, http.MethodGet, caseBase)
	decode(t, res, &gotCase)
	if res.status != http.StatusOK || gotCase.Title != "Incident 1" || len(gotCase.AlertIDs) != 2 {
		t.Errorf("case = status %d %+v", res.status, gotCase)
	}
	wantError(t, call(t, h, http.MethodGet, base+"/cases/999"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/security/cases/"+strconv.FormatInt(created.ID, 10)), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, base+"/cases/abc"), http.StatusBadRequest, "bad_request")
	res = call(t, h, http.MethodPut, caseBase)
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET, DELETE" {
		t.Errorf("case Allow = %q, want GET, DELETE", allow)
	}
	res = call(t, h, http.MethodDelete, base+"/cases")
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET, POST" {
		t.Errorf("cases Allow = %q, want GET, POST", allow)
	}

	for _, body := range []string{
		`{`,
		`{"title":"x","alert_ids":["` + arpID + `"]}{"x":1}`,
		`{"title":"","alert_ids":["` + arpID + `"]}`,
		`{"title":"   ","alert_ids":["` + arpID + `"]}`,
		`{"title":"` + strings.Repeat("x", 201) + `","alert_ids":["` + arpID + `"]}`,
		`{"title":"x","note":"` + strings.Repeat("x", 2001) + `","alert_ids":["` + arpID + `"]}`,
		`{"title":"x","alert_ids":[]}`,
		`{"title":"x","alert_ids":[" "]}`,
	} {
		wantError(t, callBody(t, h, http.MethodPost, base+"/cases", body), http.StatusBadRequest, "bad_request")
	}
	wantError(t, callBody(t, h, http.MethodPost, base+"/cases", `{"title":"x","alert_ids":["missing-alert"]}`), http.StatusNotFound, "not_found")
	wantError(t, callBody(t, h, http.MethodPost, "/api/v1/captures/999/security/cases", `{"title":"x","alert_ids":["`+arpID+`"]}`), http.StatusNotFound, "not_found")

	status, header, body := rawCall(t, h, http.MethodGet, caseBase+"/export")
	if status != http.StatusOK || header.Get("Content-Type") != "text/markdown; charset=utf-8" ||
		header.Get("Content-Disposition") != `attachment; filename="capture-`+strconv.FormatInt(c.ID, 10)+`-case-`+strconv.FormatInt(created.ID, 10)+`.md"` ||
		header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("markdown export headers = %d %v", status, header)
	}
	for _, fragment := range []string{
		"# Case: Incident 1", "- Capture: #" + strconv.FormatInt(c.ID, 10), "- Alerts: 2", "- Note: investigate",
		"ARP 欺骗嫌疑", "端口扫描嫌疑", "- Status: confirmed", "- Triage note: verified",
		"T1557 Adversary-in-the-Middle", "Evidence packet: #11", "Filter: `arp && ip.addr==10.0.0.1`",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("markdown export missing %q:\n%s", fragment, body)
		}
	}
	status, header, body = rawCall(t, h, http.MethodGet, caseBase+"/export?format=json")
	if status != http.StatusOK || header.Get("Content-Type") != "application/json; charset=utf-8" ||
		header.Get("Content-Disposition") != `attachment; filename="capture-`+strconv.FormatInt(c.ID, 10)+`-case-`+strconv.FormatInt(created.ID, 10)+`.json"` {
		t.Errorf("json export headers = %d %v", status, header)
	}
	var export model.CaseExport
	if err := json.Unmarshal([]byte(body), &export); err != nil {
		t.Fatalf("json export body: %v\n%s", err, body)
	}
	if export.Case.ID != created.ID || export.Case.Title != "Incident 1" || len(export.Alerts) != 2 ||
		export.Alerts[0].RuleID != "arp_spoof" || export.Alerts[1].RuleID != "port_scan" ||
		export.Alerts[1].Status != model.TriageConfirmed || export.Alerts[1].Note != "verified" {
		t.Errorf("json export = %+v", export)
	}
	wantError(t, call(t, h, http.MethodGet, caseBase+"/export?format=xml"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"/cases/999/export"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/security/cases/"+strconv.FormatInt(created.ID, 10)+"/export"), http.StatusNotFound, "not_found")
	res = call(t, h, http.MethodPost, caseBase+"/export")
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET" {
		t.Errorf("export Allow = %q, want GET", allow)
	}

	var audit model.AuditReport
	res = call(t, h, http.MethodGet, base+"/audit")
	decode(t, res, &audit)
	wantActions := []string{"case.create", "suppression.delete", "suppression.create", "triage"}
	if res.status != http.StatusOK || audit.Total != 4 || len(audit.Items) != 4 {
		t.Fatalf("audit = status %d %+v", res.status, audit)
	}
	for i, action := range wantActions {
		if audit.Items[i].Action != action || audit.Items[i].Actor != "analyst" || audit.Items[i].CreatedAt.IsZero() {
			t.Errorf("audit[%d] = %+v, want %s", i, audit.Items[i], action)
		}
	}
	if audit.Items[0].Target != strconv.FormatInt(created.ID, 10) || audit.Items[0].Detail != "Incident 1" {
		t.Errorf("case.create audit = %+v", audit.Items[0])
	}
	var auditPage model.AuditReport
	res = call(t, h, http.MethodGet, base+"/audit?limit=2&offset=1")
	decode(t, res, &auditPage)
	if res.status != http.StatusOK || auditPage.Total != 4 || len(auditPage.Items) != 2 ||
		auditPage.Items[0].Action != "suppression.delete" || auditPage.Items[1].Action != "suppression.create" {
		t.Errorf("audit page = status %d %+v", res.status, auditPage)
	}
	for _, query := range []string{"limit=0", "limit=1001", "offset=-1", "offset=1073741825"} {
		wantError(t, call(t, h, http.MethodGet, base+"/audit?"+query), http.StatusBadRequest, "bad_request")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/security/audit"), http.StatusNotFound, "not_found")
	res = call(t, h, http.MethodPost, base+"/audit")
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET" {
		t.Errorf("audit Allow = %q, want GET", allow)
	}

	res = call(t, h, http.MethodDelete, caseBase)
	if res.status != http.StatusNoContent || len(res.body) != 0 {
		t.Errorf("delete case = status %d body %+v", res.status, res.body)
	}
	wantError(t, call(t, h, http.MethodDelete, caseBase), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodDelete, "/api/v1/captures/999/security/cases/"+strconv.FormatInt(created.ID, 10)), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodDelete, base+"/cases/abc"), http.StatusBadRequest, "bad_request")
	res = call(t, h, http.MethodGet, base+"/audit")
	decode(t, res, &audit)
	if res.status != http.StatusOK || audit.Total != 5 || len(audit.Items) != 5 || audit.Items[0].Action != "case.delete" {
		t.Errorf("audit after delete = status %d %+v", res.status, audit)
	}
}
