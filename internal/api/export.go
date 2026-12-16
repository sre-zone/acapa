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
	"encoding/csv"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/model"
)

const (
	exportCSVHeader = "seq,time,src,src_port,dst,dst_port,protocol,length,info"
	exportSnaplen   = 262144
)

func (a *API) exportPackets(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	format := strings.ToLower(queryText(r, "format"))
	if format != "csv" && format != "pcap" {
		writeError(w, r, badRequest("invalid format %q: want csv or pcap", format))
		return
	}
	f, apiErr := parsePacketFilter(r)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	capture, err := a.store.GetCapture(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	switch format {
	case "csv":
		a.exportCSV(w, r, captureID, f)
	case "pcap":
		a.exportPCAP(w, r, capture, f)
	}
}

func (a *API) exportCSV(w http.ResponseWriter, r *http.Request, captureID int64, f model.PacketFilter) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="capture-`+strconv.FormatInt(captureID, 10)+`-packets.csv"`)
	w.WriteHeader(http.StatusOK)
	out := csv.NewWriter(w)
	if err := out.Write(strings.Split(exportCSVHeader, ",")); err != nil {
		slog.ErrorContext(r.Context(), "api export csv", "capture", captureID, "err", err)
		return
	}
	err := a.store.StreamPackets(r.Context(), captureID, f, func(p model.Packet, _ []byte) error {
		port := func(v *uint16) string {
			if v == nil {
				return ""
			}
			return strconv.FormatUint(uint64(*v), 10)
		}
		return out.Write([]string{
			strconv.FormatInt(p.Seq, 10),
			time.Unix(0, int64(p.TSNs)).UTC().Format(time.RFC3339Nano),
			p.Src, port(p.SrcPort), p.Dst, port(p.DstPort),
			p.Protocol, strconv.FormatInt(p.WireLen, 10), p.Info,
		})
	})
	if err != nil {
		slog.ErrorContext(r.Context(), "api export csv", "capture", captureID, "err", err)
	}
	out.Flush()
	if err := out.Error(); err != nil {
		slog.ErrorContext(r.Context(), "api export csv flush", "capture", captureID, "err", err)
	}
}

func (a *API) exportPCAP(w http.ResponseWriter, r *http.Request, capture *model.Capture, f model.PacketFilter) {
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", `attachment; filename="capture-`+strconv.FormatInt(capture.ID, 10)+`-packets.pcap"`)
	w.WriteHeader(http.StatusOK)
	writer := pcapgo.NewWriterNanos(w)
	if err := writer.WriteFileHeader(exportSnaplen, layers.LinkType(capture.LinkType)); err != nil {
		slog.ErrorContext(r.Context(), "api export pcap header", "capture", capture.ID, "err", err)
		return
	}
	err := a.store.StreamPackets(r.Context(), capture.ID, f, func(p model.Packet, raw []byte) error {
		length := int(p.WireLen)
		if len(raw) > length {
			length = len(raw)
		}
		return writer.WritePacket(gopacket.CaptureInfo{
			Timestamp:     time.Unix(0, int64(p.TSNs)).UTC(),
			CaptureLength: len(raw),
			Length:        length,
		}, raw)
	})
	if err != nil {
		slog.ErrorContext(r.Context(), "api export pcap", "capture", capture.ID, "err", err)
	}
}
