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
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

func (a *API) flows(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	transport := strings.ToLower(queryText(r, "transport"))
	if transport == "" {
		transport = "all"
	}
	if transport != "all" && transport != "tcp" && transport != "udp" {
		writeError(w, r, badRequest("invalid transport %q: want all, tcp or udp", transport))
		return
	}
	sortRaw := strings.ToLower(queryText(r, "sort"))
	if sortRaw == "" {
		sortRaw = string(model.FlowSortBytes)
	}
	sortKey := model.FlowSort(sortRaw)
	if !sortKey.Valid() {
		writeError(w, r, badRequest("invalid sort %q: want bytes, packets, start, duration, retrans or rtt", sortRaw))
		return
	}
	desc := true
	switch order := strings.ToLower(queryText(r, "order")); order {
	case "", "desc":
	case "asc":
		desc = false
	default:
		writeError(w, r, badRequest("invalid order %q: want asc or desc", order))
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
	report, err := a.store.FlowReport(r.Context(), captureID, transport, sortKey, desc, limit, offset)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (a *API) flowStream(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	transport := strings.ToLower(queryText(r, "transport"))
	if transport != "tcp" && transport != "udp" {
		writeError(w, r, badRequest("invalid transport %q: want tcp or udp", transport))
		return
	}
	aIP := queryText(r, "a_ip")
	if _, err := netip.ParseAddr(aIP); err != nil {
		writeError(w, r, badRequest("invalid a_ip %q", aIP))
		return
	}
	bIP := queryText(r, "b_ip")
	if _, err := netip.ParseAddr(bIP); err != nil {
		writeError(w, r, badRequest("invalid b_ip %q", bIP))
		return
	}
	aPortPtr, apiErr := queryPort(r, "a_port")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if aPortPtr == nil {
		writeError(w, r, badRequest("missing a_port"))
		return
	}
	bPortPtr, apiErr := queryPort(r, "b_port")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if bPortPtr == nil {
		writeError(w, r, badRequest("missing b_port"))
		return
	}
	direction := strings.ToLower(queryText(r, "direction"))
	if direction == "" {
		direction = "both"
	}
	if direction != "both" && direction != "a_to_b" && direction != "b_to_a" {
		writeError(w, r, badRequest("invalid direction %q: want both, a_to_b or b_to_a", direction))
		return
	}
	stream, err := a.store.FlowStream(r.Context(), captureID, transport, aIP, *aPortPtr, bIP, *bPortPtr, direction)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, &Error{Status: http.StatusNotFound, Code: "not_found",
				Message: fmt.Sprintf("flow not found in capture %d", captureID)})
			return
		}
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, stream)
}
