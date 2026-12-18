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
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/security"
	"github.com/sre-zone/acapa/internal/store"
)

func (a *API) securityReport(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	limit, apiErr := queryInt(r, "limit", 200, 1, 1000)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	offset, apiErr := queryInt(r, "offset", 0, 0, 1<<30)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	severity := strings.ToLower(queryText(r, "severity"))
	if !security.ValidSeverityFilter(severity) {
		writeError(w, r, badRequest("invalid severity %q: want critical, high, medium, low, info or all", queryText(r, "severity")))
		return
	}
	category := strings.ToLower(queryText(r, "category"))
	if !security.ValidCategoryFilter(category) {
		writeError(w, r, badRequest("invalid category %q: want recon, credential, c2, tls, file, exfiltration or all", queryText(r, "category")))
		return
	}
	report, err := a.store.SecurityReport(r.Context(), captureID, severity, category, limit, offset)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, report)
}

type alertTriageRequest struct {
	Status string `json:"status"`
	Note   string `json:"note"`
}

type suppressionRequest struct {
	RuleID    string          `json:"rule_id"`
	MatchType string          `json:"match_type"`
	Value     string          `json:"value"`
	Note      string          `json:"note"`
	ExpiresAt *model.NanoTime `json:"expires_at"`
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) *Error {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return badRequest("invalid JSON body")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return badRequest("invalid JSON body")
	}
	return nil
}

func (a *API) securityAlertTriage(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	alertID := strings.TrimSpace(r.PathValue("alert_id"))
	if alertID == "" || len(alertID) > 128 {
		writeError(w, r, badRequest("invalid alert_id %q", alertID))
		return
	}
	var req alertTriageRequest
	if apiErr := decodeJSONBody(w, r, &req); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	status := strings.ToLower(strings.TrimSpace(req.Status))
	if !model.ValidTriageStatus(status) {
		writeError(w, r, badRequest("invalid status %q: want pending, investigating, confirmed, dismissed or escalated", req.Status))
		return
	}
	note := strings.TrimSpace(req.Note)
	if len(note) > 2000 {
		writeError(w, r, badRequest("note is too long (max 2000 bytes)"))
		return
	}
	triage, err := a.store.SetAlertTriage(r.Context(), captureID, alertID, status, note)
	if err != nil {
		if errors.Is(err, store.ErrAlertNotFound) {
			writeError(w, r, &Error{Status: http.StatusNotFound, Code: "not_found",
				Message: fmt.Sprintf("alert %s not found in capture %d", alertID, captureID)})
			return
		}
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, triage)
}

func validateSuppression(ruleID, matchType, value, note string, expiresAt *time.Time) (string, string, string, string, *Error) {
	ruleID = strings.TrimSpace(ruleID)
	if ruleID == "" || !security.ValidRuleID(ruleID) {
		return "", "", "", "", badRequest("invalid rule_id %q", ruleID)
	}
	mt, normalized, err := security.NormalizeSuppression(matchType, value)
	if err != nil {
		return "", "", "", "", badRequest("%v", err)
	}
	note = strings.TrimSpace(note)
	if len(note) > 1000 {
		return "", "", "", "", badRequest("note is too long (max 1000 bytes)")
	}
	if err := security.ValidateSuppressionExpiry(expiresAt); err != nil {
		return "", "", "", "", badRequest("%v", err)
	}
	return ruleID, mt, normalized, note, nil
}

func (a *API) securitySuppressions(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	items, err := a.store.Suppressions(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Items []model.Suppression `json:"items"`
	}{Items: items})
}

func (a *API) createSecuritySuppression(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	var req suppressionRequest
	if apiErr := decodeJSONBody(w, r, &req); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	var expiresAt *time.Time
	if req.ExpiresAt != nil && !req.ExpiresAt.IsZero() {
		t := req.ExpiresAt.Time
		expiresAt = &t
	}
	ruleID, matchType, value, note, apiErr := validateSuppression(req.RuleID, req.MatchType, req.Value, req.Note, expiresAt)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	sup, err := a.store.CreateSuppressionRule(r.Context(), captureID, ruleID, matchType, value, note, expiresAt)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusCreated, sup)
}

func (a *API) deleteSecuritySuppression(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	suppressionID, apiErr := pathID(r, "sid")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if err := a.store.DeleteSuppression(r.Context(), captureID, suppressionID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, &Error{Status: http.StatusNotFound, Code: "not_found",
				Message: fmt.Sprintf("suppression %d not found in capture %d", suppressionID, captureID)})
			return
		}
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
