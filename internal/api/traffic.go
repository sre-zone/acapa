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
	"strings"

	"github.com/sre-zone/acapa/internal/model"
)

func (a *API) trafficConversations(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	rawKind := strings.ToLower(queryText(r, "kind"))
	if rawKind == "" {
		rawKind = string(model.ConversationKindIPv4)
	}
	kind := model.ConversationKind(rawKind)
	if !kind.Valid() {
		writeError(w, r, badRequest("invalid kind %q: want ipv4, ipv6, tcp, udp or eth", rawKind))
		return
	}
	sortRaw := strings.ToLower(queryText(r, "sort"))
	if sortRaw == "" {
		sortRaw = string(model.TrafficSortBytes)
	}
	sort := model.TrafficSort(sortRaw)
	if !sort.Valid() {
		writeError(w, r, badRequest("invalid sort %q: want bytes, packets, start or duration", sortRaw))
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
	limit, apiErr := queryInt(r, "limit", 200, 1, 5000)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.TrafficConversations(r.Context(), captureID, kind, sort, desc, limit)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) trafficEndpoints(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	rawFamily := strings.ToLower(queryText(r, "family"))
	if rawFamily == "" {
		rawFamily = string(model.EndpointFamilyAll)
	}
	family := model.EndpointFamily(rawFamily)
	if !family.Valid() {
		writeError(w, r, badRequest("invalid family %q: want all, ipv4 or ipv6", rawFamily))
		return
	}
	sortRaw := strings.ToLower(queryText(r, "sort"))
	if sortRaw == "" {
		sortRaw = string(model.TrafficSortBytes)
	}
	sort := model.TrafficSort(sortRaw)
	if sort != model.TrafficSortBytes && sort != model.TrafficSortPackets {
		writeError(w, r, badRequest("invalid sort %q: want bytes or packets", sortRaw))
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
	limit, apiErr := queryInt(r, "limit", 500, 1, 5000)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.TrafficEndpoints(r.Context(), captureID, family, sort, desc, limit)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) trafficServices(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	limit, apiErr := queryInt(r, "limit", 20, 1, 500)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	items, err := a.store.ServiceStats(r.Context(), captureID, limit)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) trafficTopology(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	nodes, apiErr := queryInt(r, "nodes", 50, 1, 200)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	edges, apiErr := queryInt(r, "edges", 100, 1, 500)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.Topology(r.Context(), captureID, nodes, edges)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) protocolTimelineStats(w http.ResponseWriter, r *http.Request) {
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
	top, apiErr := queryInt(r, "top", 8, 1, 16)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.ProtocolTimeline(r.Context(), captureID, buckets, top)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) lengthStats(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.LengthHistogram(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) tcpEventsStats(w http.ResponseWriter, r *http.Request) {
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
	result, err := a.store.TCPEvents(r.Context(), captureID, buckets)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) tcpFlagsStats(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	items, err := a.store.TCPFlagStats(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}
