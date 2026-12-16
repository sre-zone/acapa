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

	"github.com/sre-zone/acapa/internal/model"
)

func (a *API) listPackets(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	f := model.PacketFilter{
		Protocols: queryList(r, "protocol"),
		IP:        queryText(r, "ip"),
		SrcIP:     queryText(r, "src_ip"),
		DstIP:     queryText(r, "dst_ip"),
		Q:         queryText(r, "q"),
	}
	if f.Port, apiErr = queryPort(r, "port"); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if f.SrcPort, apiErr = queryPort(r, "src_port"); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if f.DstPort, apiErr = queryPort(r, "dst_port"); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if f.FromTSNs, apiErr = queryTime(r, "from"); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if f.ToTSNs, apiErr = queryTime(r, "to"); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if f.Page, f.PageSize, apiErr = pagination(r, 100, 1000); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.ListPackets(r.Context(), captureID, f)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) getPacket(w http.ResponseWriter, r *http.Request) {
	packetID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	d, err := a.store.GetPacket(r.Context(), packetID)
	if err != nil {
		writeError(w, r, storeError(err, "packet", packetID))
		return
	}
	writeJSON(w, http.StatusOK, d)
}
