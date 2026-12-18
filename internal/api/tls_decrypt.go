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
	"io"
	"net/http"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

type tlsKeyImportRequest struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

func decodeKeylogBody(w http.ResponseWriter, r *http.Request, dst any) *Error {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return badRequest("invalid JSON body or body too large")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return badRequest("invalid JSON body")
	}
	return nil
}

func (a *API) appTLSKeys(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	summary, err := a.store.TLSKeySummary(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (a *API) importAppTLSKeys(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	var req tlsKeyImportRequest
	if apiErr := decodeKeylogBody(w, r, &req); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	name := strings.TrimSpace(req.Name)
	if len(name) > 200 {
		writeError(w, r, badRequest("name is too long (max 200 bytes)"))
		return
	}
	if name == "" {
		name = "keylog"
	}
	if req.Content == "" || strings.TrimSpace(req.Content) == "" {
		writeError(w, r, badRequest("keylog content is empty"))
		return
	}
	if len(req.Content) > tlsdec.MaxKeylogBytes {
		writeError(w, r, badRequest("keylog content is too large (max 1 MiB)"))
		return
	}
	parsed := tlsdec.ParseKeylog(req.Content, name)
	if len(parsed.Keys) == 0 {
		writeError(w, r, badRequest("no valid TLS keylog entries"))
		return
	}
	if err := a.store.ImportTLSKeys(r.Context(), captureID, parsed.Keys); err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	summary, err := a.store.TLSKeySummary(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, model.TLSKeyImportResult{
		Name: name, Lines: parsed.Lines, Accepted: parsed.Accepted, Skipped: parsed.Skipped, Summary: summary,
	})
}

func (a *API) clearAppTLSKeys(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if err := a.store.ClearTLSKeys(r.Context(), captureID); err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) appTLSDecrypt(w http.ResponseWriter, r *http.Request) {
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
	report, err := a.store.TLSDecryptReport(r.Context(), captureID, limit, offset)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, report)
}
