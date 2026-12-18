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

	"github.com/sre-zone/acapa/internal/intel"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

type intelImportRequest struct {
	Text string `json:"text"`
	Mode string `json:"mode"`
}

type intelVerdictRequest struct {
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	Verdict string `json:"verdict"`
	Note    string `json:"note"`
}

var intelVerdictKinds = map[string]bool{
	intel.KindIP: true, intel.KindDomain: true, intel.KindURL: true, intel.KindHash: true,
	intel.KindJA3: true, intel.KindJA4: true, intel.KindFile: true, intel.KindCert: true,
}

func decodeIntelBody(w http.ResponseWriter, r *http.Request, dst any) *Error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return badRequest("invalid JSON body")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return badRequest("invalid JSON body")
	}
	return nil
}

func (a *API) intelReport(w http.ResponseWriter, r *http.Request) {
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
	report, err := a.store.IntelReport(r.Context(), captureID, queryText(r, "kind"), queryText(r, "level"), queryText(r, "q"), limit, offset)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (a *API) importIntel(w http.ResponseWriter, r *http.Request, which string) {
	var req intelImportRequest
	if apiErr := decodeIntelBody(w, r, &req); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	text := strings.TrimSpace(req.Text)
	if text == "" {
		writeError(w, r, badRequest("text is required"))
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "append"
	}
	if mode != "append" && mode != "replace" {
		writeError(w, r, badRequest("invalid mode %q: want append or replace", req.Mode))
		return
	}
	var (
		res model.IntelImportResult
		err error
	)
	switch which {
	case "iocs":
		entries, skipped := intel.ParseList(text)
		if len(entries) == 0 {
			writeError(w, r, badRequest("no valid indicators found (skipped %d lines)", skipped))
			return
		}
		res, err = a.store.ImportIocs(r.Context(), text, mode)
	case "allowlist":
		entries, skipped := intel.ParseList(text)
		if len(entries) == 0 {
			writeError(w, r, badRequest("no valid allowlist entries found (skipped %d lines)", skipped))
			return
		}
		res, err = a.store.ImportAllowlist(r.Context(), text, mode)
	case "geoip":
		entries, skipped := intel.ParseGeoIP(text)
		if len(entries) == 0 {
			writeError(w, r, badRequest("no valid geoip entries found (skipped %d lines)", skipped))
			return
		}
		res, err = a.store.ImportGeoIP(r.Context(), text, mode)
	}
	if err != nil {
		writeError(w, r, internal(err))
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *API) importIntelIocs(w http.ResponseWriter, r *http.Request) {
	a.importIntel(w, r, "iocs")
}

func (a *API) importIntelAllowlist(w http.ResponseWriter, r *http.Request) {
	a.importIntel(w, r, "allowlist")
}

func (a *API) importIntelGeoIP(w http.ResponseWriter, r *http.Request) {
	a.importIntel(w, r, "geoip")
}

const maxMMDBUploadBytes = 32 << 20

func (a *API) importIntelMMDB(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMMDBUploadBytes)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, r, &Error{Status: http.StatusRequestEntityTooLarge, Code: "payload_too_large", Message: "MMDB file exceeds 32 MiB"})
			return
		}
		writeError(w, r, badRequest("read MMDB file: %v", err))
		return
	}
	if len(data) == 0 {
		writeError(w, r, badRequest("MMDB file is required"))
		return
	}
	filename := strings.TrimSpace(queryText(r, "filename"))
	if filename == "" {
		filename = "database.mmdb"
	}
	if len(filename) > 255 {
		writeError(w, r, badRequest("filename is longer than 255 bytes"))
		return
	}
	if _, err := intel.ParseMMDB(data); err != nil {
		writeError(w, r, badRequest("invalid MMDB file: %v", err))
		return
	}
	res, err := a.store.ImportMMDB(r.Context(), filename, data)
	if err != nil {
		writeError(w, r, internal(err))
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *API) clearIntel(w http.ResponseWriter, r *http.Request, which string) {
	var err error
	switch which {
	case "iocs":
		err = a.store.ClearIocs(r.Context())
	case "allowlist":
		err = a.store.ClearAllowlist(r.Context())
	case "geoip":
		err = a.store.ClearGeoIP(r.Context())
	}
	if err != nil {
		writeError(w, r, internal(err))
		return
	}
	writeJSON(w, http.StatusOK, model.IntelImportResult{})
}

func (a *API) clearIntelIocs(w http.ResponseWriter, r *http.Request) {
	a.clearIntel(w, r, "iocs")
}

func (a *API) clearIntelAllowlist(w http.ResponseWriter, r *http.Request) {
	a.clearIntel(w, r, "allowlist")
}

func (a *API) clearIntelGeoIP(w http.ResponseWriter, r *http.Request) {
	a.clearIntel(w, r, "geoip")
}

func (a *API) setIntelVerdict(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	var req intelVerdictRequest
	if apiErr := decodeIntelBody(w, r, &req); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	value := strings.TrimSpace(req.Value)
	verdict := strings.ToLower(strings.TrimSpace(req.Verdict))
	note := strings.TrimSpace(req.Note)
	if !intelVerdictKinds[kind] {
		writeError(w, r, badRequest("invalid indicator kind %q", req.Kind))
		return
	}
	if value == "" {
		writeError(w, r, badRequest("value is required"))
		return
	}
	if len(value) > 512 {
		writeError(w, r, badRequest("value is longer than 512 bytes"))
		return
	}
	if len(note) > 2000 {
		writeError(w, r, badRequest("note is longer than 2000 bytes"))
		return
	}
	if verdict != "" && !model.ValidIntelVerdict(verdict) {
		writeError(w, r, badRequest("invalid verdict %q: want benign, suspicious or malicious", req.Verdict))
		return
	}
	res, err := a.store.SetIntelVerdict(r.Context(), captureID, kind, value, verdict, note)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, storeError(err, "capture", captureID))
			return
		}
		writeError(w, r, internal(err))
		return
	}
	writeJSON(w, http.StatusOK, res)
}
