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
	"net/http"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
)

func TestAdvancedSuppressionEndpoint(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedWorkflowCapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/security"

	res := callBody(t, h, http.MethodPost, base+"/suppressions",
		`{"rule_id":"port_scan","match_type":"cidr","value":"10.0.0.0/8","note":"range","expires_at":"2099-01-01T00:00:00Z"}`)
	if res.status != http.StatusCreated {
		t.Fatalf("create advanced suppression status = %d body=%v", res.status, res.body)
	}
	var sup model.Suppression
	decode(t, res, &sup)
	if sup.MatchType != "cidr" || sup.Value != "10.0.0.0/8" || sup.Note != "range" || sup.ExpiresAt == nil {
		t.Errorf("created suppression = %+v", sup)
	}
	if got := sup.ExpiresAt.Time.UTC().Format("2006-01-02"); got != "2099-01-01" {
		t.Errorf("expires_at = %s", got)
	}

	var report model.SecurityReport
	res = call(t, h, http.MethodGet, base)
	decode(t, res, &report)
	if res.status != http.StatusOK || report.Total != 3 || report.Summary.Suppressed != 1 {
		t.Errorf("report after advanced suppression = %+v", report)
	}
	res = call(t, h, http.MethodGet, base+"/suppressions")
	if res.status != http.StatusOK {
		t.Fatalf("list suppressions status = %d", res.status)
	}
	var list struct {
		Items []model.Suppression `json:"items"`
	}
	decode(t, res, &list)
	if len(list.Items) != 1 || list.Items[0].MatchType != "cidr" || list.Items[0].ExpiresAt == nil {
		t.Errorf("suppression list = %+v", list.Items)
	}

	wantError(t, callBody(t, h, http.MethodPost, base+"/suppressions",
		`{"rule_id":"port_scan","match_type":"bogus","value":"x"}`), http.StatusBadRequest, "bad_request")
	wantError(t, callBody(t, h, http.MethodPost, base+"/suppressions",
		`{"rule_id":"port_scan","match_type":"cidr","value":"not-cidr"}`), http.StatusBadRequest, "bad_request")
	wantError(t, callBody(t, h, http.MethodPost, base+"/suppressions",
		`{"rule_id":"port_scan","match_type":"port","value":"70000"}`), http.StatusBadRequest, "bad_request")
	wantError(t, callBody(t, h, http.MethodPost, base+"/suppressions",
		`{"rule_id":"port_scan","match_type":"domain_suffix","value":"bad domain"}`), http.StatusBadRequest, "bad_request")
	wantError(t, callBody(t, h, http.MethodPost, base+"/suppressions",
		`{"rule_id":"port_scan","match_type":"entity","value":"x","expires_at":"not-a-time"}`), http.StatusBadRequest, "bad_request")
	wantError(t, callBody(t, h, http.MethodPost, base+"/suppressions",
		`{"rule_id":"port_scan","match_type":"entity","value":"x","expires_at":"1969-01-01T00:00:00Z"}`), http.StatusBadRequest, "bad_request")
	wantError(t, callBody(t, h, http.MethodPost, base+"/suppressions",
		`{"rule_id":"port_scan","match_type":"entity","value":"x","expires_at":"2300-01-01T00:00:00Z"}`), http.StatusBadRequest, "bad_request")
}
