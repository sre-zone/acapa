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
)

func (a *API) protocolStats(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	stats, err := a.store.ProtocolStats(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": stats})
}

func (a *API) endpointStats(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	by, apiErr := sortBy(r)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	limit, apiErr := queryInt(r, "limit", 20, 1, 100)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.EndpointStats(r.Context(), captureID, by, limit)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) conversationStats(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	by, apiErr := sortBy(r)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	limit, apiErr := queryInt(r, "limit", 20, 1, 100)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.ConversationStats(r.Context(), captureID, by, limit)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": result})
}

func (a *API) timelineStats(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	buckets, apiErr := queryInt(r, "buckets", 120, 1, 1000)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.Timeline(r.Context(), captureID, buckets)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}
