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
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/report"
)

type reportFormat struct {
	suffix      string
	contentType string
}

var reportFormats = map[string]reportFormat{
	"markdown":   {suffix: "-report.md", contentType: "text/markdown; charset=utf-8"},
	"html":       {suffix: "-report.html", contentType: "text/html; charset=utf-8"},
	"json":       {suffix: "-report.json", contentType: "application/json; charset=utf-8"},
	"csv":        {suffix: "-findings.csv", contentType: "text/csv; charset=utf-8"},
	"ioc":        {suffix: "-iocs.txt", contentType: "text/plain; charset=utf-8"},
	"ioccsv":     {suffix: "-iocs.csv", contentType: "text/csv; charset=utf-8"},
	"assets":     {suffix: "-assets.csv", contentType: "text/csv; charset=utf-8"},
	"pcap":       {suffix: "-report.pcap", contentType: "application/vnd.tcpdump.pcap"},
	"manifest":   {suffix: "-manifest.json", contentType: "application/json; charset=utf-8"},
	"manifestmd": {suffix: "-manifest.md", contentType: "text/markdown; charset=utf-8"},
}

func (a *API) captureReport(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	rep, err := a.store.CaptureReport(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (a *API) exportReport(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	raw := queryText(r, "format")
	format := strings.ToLower(raw)
	if format == "" {
		format = "markdown"
	}
	spec, ok := reportFormats[format]
	if !ok {
		writeError(w, r, badRequest("invalid format %q: want markdown, html, json, csv, ioc, ioccsv, assets, pcap, manifest or manifestmd", raw))
		return
	}
	if format == "pcap" {
		capture, err := a.store.GetCapture(r.Context(), captureID)
		if err != nil {
			writeError(w, r, storeError(err, "capture", captureID))
			return
		}
		a.exportReportPCAP(w, r, capture, spec)
		return
	}
	if format == "manifest" || format == "manifestmd" {
		manifest, err := a.store.CaptureManifest(r.Context(), captureID)
		if err != nil {
			writeError(w, r, storeError(err, "capture", captureID))
			return
		}
		var body []byte
		if format == "manifest" {
			body, err = report.ManifestJSON(*manifest)
			if err != nil {
				writeError(w, r, internal(err))
				return
			}
		} else {
			body = []byte(report.ManifestMarkdown(*manifest))
		}
		writeReportDownload(w, captureID, spec, body)
		return
	}
	rep, err := a.store.CaptureReport(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	var body []byte
	switch format {
	case "markdown":
		body = []byte(report.Markdown(*rep))
	case "html":
		body = []byte(report.HTML(*rep))
	case "json":
		body, err = report.JSON(*rep)
		if err != nil {
			writeError(w, r, internal(err))
			return
		}
	case "csv":
		body = []byte(report.FindingsCSV(*rep))
	case "ioc":
		body = []byte(report.IoCs(*rep))
	case "ioccsv":
		body = []byte(report.IoCCSV(*rep))
	case "assets":
		body = []byte(report.AssetsCSV(*rep))
	}
	writeReportDownload(w, captureID, spec, body)
}

func writeReportDownload(w http.ResponseWriter, captureID int64, spec reportFormat, body []byte) {
	filename := "capture-" + strconv.FormatInt(captureID, 10) + spec.suffix
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", spec.contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (a *API) exportReportPCAP(w http.ResponseWriter, r *http.Request, capture *model.Capture, spec reportFormat) {
	filename := "capture-" + strconv.FormatInt(capture.ID, 10) + spec.suffix
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", spec.contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.WriteHeader(http.StatusOK)
	writer := pcapgo.NewWriterNanos(w)
	if err := writer.WriteFileHeader(exportSnaplen, layers.LinkType(capture.LinkType)); err != nil {
		slog.ErrorContext(r.Context(), "api report pcap header", "capture", capture.ID, "err", err)
		return
	}
	err := a.store.StreamPackets(r.Context(), capture.ID, model.PacketFilter{}, func(p model.Packet, raw []byte) error {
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
		slog.ErrorContext(r.Context(), "api report pcap", "capture", capture.ID, "err", err)
	}
}
