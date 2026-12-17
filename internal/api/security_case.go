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
	"net/http"
	"strconv"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/security"
	"github.com/sre-zone/acapa/internal/store"
)

type caseRequest struct {
	Title    string   `json:"title"`
	Note     string   `json:"note"`
	AlertIDs []string `json:"alert_ids"`
}

func (a *API) securityCases(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	items, err := a.store.Cases(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Items []model.Case `json:"items"`
	}{Items: items})
}

func (a *API) createSecurityCase(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	var req caseRequest
	if apiErr := decodeJSONBody(w, r, &req); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		writeError(w, r, badRequest("title is required"))
		return
	}
	if len(title) > 200 {
		writeError(w, r, badRequest("title is too long (max 200 bytes)"))
		return
	}
	note := strings.TrimSpace(req.Note)
	if len(note) > 2000 {
		writeError(w, r, badRequest("note is too long (max 2000 bytes)"))
		return
	}
	if len(req.AlertIDs) == 0 {
		writeError(w, r, badRequest("alert_ids is required"))
		return
	}
	for _, raw := range req.AlertIDs {
		id := strings.TrimSpace(raw)
		if id == "" || len(id) > 128 {
			writeError(w, r, badRequest("invalid alert_id %q", raw))
			return
		}
	}
	created, err := a.store.CreateCase(r.Context(), captureID, title, note, req.AlertIDs)
	if err != nil {
		if errors.Is(err, store.ErrAlertNotFound) {
			writeError(w, r, &Error{Status: http.StatusNotFound, Code: "not_found",
				Message: fmt.Sprintf("one or more alerts not found in capture %d", captureID)})
			return
		}
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (a *API) securityCase(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	caseID, apiErr := pathID(r, "case_id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	c, err := a.store.Case(r.Context(), captureID, caseID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, &Error{Status: http.StatusNotFound, Code: "not_found",
				Message: fmt.Sprintf("case %d not found in capture %d", caseID, captureID)})
			return
		}
		writeError(w, r, storeError(err, "case", caseID))
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (a *API) deleteSecurityCase(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	caseID, apiErr := pathID(r, "case_id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if err := a.store.DeleteCase(r.Context(), captureID, caseID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, &Error{Status: http.StatusNotFound, Code: "not_found",
				Message: fmt.Sprintf("case %d not found in capture %d", caseID, captureID)})
			return
		}
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) exportSecurityCase(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	caseID, apiErr := pathID(r, "case_id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	format := strings.ToLower(queryText(r, "format"))
	if format == "" {
		format = "markdown"
	}
	if format != "markdown" && format != "json" {
		writeError(w, r, badRequest("invalid format %q: want markdown or json", queryText(r, "format")))
		return
	}
	export, err := a.store.CaseExport(r.Context(), captureID, caseID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, &Error{Status: http.StatusNotFound, Code: "not_found",
				Message: fmt.Sprintf("case %d not found in capture %d", caseID, captureID)})
			return
		}
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	baseName := "capture-" + strconv.FormatInt(captureID, 10) + "-case-" + strconv.FormatInt(caseID, 10)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if format == "json" {
		data, err := json.MarshalIndent(export, "", "  ")
		if err != nil {
			writeError(w, r, internal(err))
			return
		}
		data = append(data, '\n')
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+baseName+`.json"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
		return
	}
	body := security.FormatCaseMarkdown(*export)
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+baseName+`.md"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

func (a *API) securityAudit(w http.ResponseWriter, r *http.Request) {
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
	report, err := a.store.AuditEvents(r.Context(), captureID, limit, offset)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, report)
}
