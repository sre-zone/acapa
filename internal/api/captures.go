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
	"net/http"

	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/pcapfile"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *API) health(w http.ResponseWriter, r *http.Request) {
	if err := a.store.Ping(r.Context()); err != nil {
		writeError(w, r, internal(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *API) listCaptures(w http.ResponseWriter, r *http.Request) {
	page, size, apiErr := pagination(r, 20, 100)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	status := model.CaptureStatus(queryText(r, "status"))
	if status != "" && !status.Valid() {
		writeError(w, r, badRequest("invalid status %q", status))
		return
	}
	result, err := a.store.ListCaptures(r.Context(), model.CaptureFilter{Q: queryText(r, "q"), Status: status, Page: page, PageSize: size})
	if err != nil {
		writeError(w, r, internal(err))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) getCapture(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	c, err := a.store.GetCapture(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// uploadCapture accepts a multipart upload with one file part and an optional name part, stores the capture as queued and returns it; the worker parses it later.
func (a *API) uploadCapture(w http.ResponseWriter, r *http.Request) {
	c, err := a.ingest.Receive(r.Context(), r.Header.Get("Content-Type"), r.Body)
	if err != nil {
		writeError(w, r, uploadError(err))
		return
	}
	writeJSON(w, http.StatusAccepted, c)
}

func uploadError(err error) *Error {
	switch {
	case errors.Is(err, pcapfile.ErrUnsupportedFormat):
		return &Error{Status: http.StatusBadRequest, Code: "unsupported_format", Message: err.Error()}
	case errors.Is(err, ingest.ErrTooLarge):
		return &Error{Status: http.StatusRequestEntityTooLarge, Code: "payload_too_large", Message: err.Error()}
	case errors.Is(err, ingest.ErrBadMultipart), errors.Is(err, ingest.ErrNoFile), errors.Is(err, ingest.ErrTooManyFiles), errors.Is(err, ingest.ErrEmptyFile):
		return badRequest("%v", err)
	default:
		return internal(err)
	}
}

func (a *API) deleteCapture(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if err := a.ingest.DeleteCapture(r.Context(), captureID); err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
