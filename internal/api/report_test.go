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
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/model"
)

func TestReportEndpointAndExports(t *testing.T) {
	api, st := newTestAPI(t)
	ctx := context.Background()
	c := seedWorkflowCapture(t, st)
	base := "/api/v1/captures/" + id(c.ID)
	sec, err := st.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	scanID := ""
	var allIDs []string
	for _, a := range sec.Items {
		allIDs = append(allIDs, a.ID)
		if a.RuleID == "port_scan" {
			scanID = a.ID
		}
	}
	if scanID == "" {
		t.Fatal("seed workflow capture missing port_scan alert")
	}
	if _, err := st.SetAlertTriage(ctx, c.ID, scanID, model.TriageConfirmed, "verified"); err != nil {
		t.Fatal(err)
	}
	created, err := st.CreateCase(ctx, c.ID, "Incident 1", "note", allIDs)
	if err != nil {
		t.Fatal(err)
	}
	sup, err := st.CreateSuppression(ctx, c.ID, "port_scan", "no-match", "noise")
	if err != nil {
		t.Fatal(err)
	}

	h := api.Routes()
	var rep model.CaptureReport
	res := call(t, h, http.MethodGet, base+"/report")
	decode(t, res, &rep)
	if res.status != http.StatusOK || rep.Capture.ID != c.ID || rep.Capture.Name != "workflow.pcap" {
		t.Fatalf("report = status %d header %+v", res.status, rep.Capture)
	}
	if rep.Security.Total != 4 || len(rep.Security.Items) != 4 || rep.Credentials.Total != 1 ||
		rep.Files.Total != 1 || rep.Flows.Total == 0 {
		t.Errorf("report content = security %d/%d creds %d files %d flows %d",
			rep.Security.Total, len(rep.Security.Items), rep.Credentials.Total, rep.Files.Total, rep.Flows.Total)
	}
	if len(rep.Cases) != 1 || rep.Cases[0].ID != created.ID || len(rep.Suppressions) != 1 ||
		rep.Suppressions[0].ID != sup.ID || rep.GeneratedAt.IsZero() {
		t.Errorf("report workflow = cases %+v suppressions %+v generated %v", rep.Cases, rep.Suppressions, rep.GeneratedAt)
	}
	foundTriage := false
	for _, a := range rep.Security.Items {
		if a.ID == scanID && a.Status == model.TriageConfirmed && a.Note == "verified" {
			foundTriage = true
		}
	}
	if !foundTriage {
		t.Errorf("report missing triage on %s", scanID)
	}

	exportBase := base + "/report/export"
	for _, tc := range []struct {
		query       string
		filename    string
		contentType string
		check       func(t *testing.T, recBody []byte)
	}{
		{
			query:       "",
			filename:    "capture-" + id(c.ID) + "-report.md",
			contentType: "text/markdown; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				text := string(body)
				for _, want := range []string{"# 流量分析报告：workflow.pcap", "## 安全态势", "端口扫描嫌疑", "Incident 1"} {
					if !strings.Contains(text, want) {
						t.Errorf("markdown missing %q", want)
					}
				}
			},
		},
		{
			query:       "?format=markdown",
			filename:    "capture-" + id(c.ID) + "-report.md",
			contentType: "text/markdown; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				if !strings.Contains(string(body), "# 流量分析报告：workflow.pcap") {
					t.Errorf("explicit markdown body = %q", body)
				}
			},
		},
		{
			query:       "?format=MARKDOWN",
			filename:    "capture-" + id(c.ID) + "-report.md",
			contentType: "text/markdown; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				if !strings.Contains(string(body), "# 流量分析报告：workflow.pcap") {
					t.Errorf("uppercase markdown body = %q", body)
				}
			},
		},
		{
			query:       "?format=html",
			filename:    "capture-" + id(c.ID) + "-report.html",
			contentType: "text/html; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				text := string(body)
				if !strings.Contains(text, "<!DOCTYPE html>") || !strings.Contains(text, "workflow.pcap") ||
					!strings.Contains(text, "端口扫描嫌疑") {
					t.Errorf("html body missing report content")
				}
			},
		},
		{
			query:       "?format=json",
			filename:    "capture-" + id(c.ID) + "-report.json",
			contentType: "application/json; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				var decoded model.CaptureReport
				if err := json.Unmarshal(body, &decoded); err != nil {
					t.Fatalf("report json: %v", err)
				}
				if decoded.Capture.ID != c.ID || decoded.Security.Total != 4 || decoded.Credentials.Total != 1 {
					t.Errorf("report json content = %+v", decoded.Capture)
				}
			},
		},
		{
			query:       "?format=csv",
			filename:    "capture-" + id(c.ID) + "-findings.csv",
			contentType: "text/csv; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				rows, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
				if err != nil {
					t.Fatalf("report csv: %v", err)
				}
				if len(rows) != 5 {
					t.Fatalf("report csv rows = %d, want header + 4 alerts", len(rows))
				}
				if strings.Join(rows[0], ",") != "severity,rule_id,title,status,category,technique,technique_name,tactic,kill_chain,evidence_seq,count,filter,entities,description,remediation,note" {
					t.Errorf("report csv header = %v", rows[0])
				}
				foundPortScan := false
				for _, row := range rows[1:] {
					if row[1] == "port_scan" && row[3] == "confirmed" && row[12] == "ip:10.0.0.9" {
						foundPortScan = true
					}
				}
				if !foundPortScan {
					t.Errorf("report csv missing triaged port_scan row: %v", rows)
				}
			},
		},
		{
			query:       "?format=ioc",
			filename:    "capture-" + id(c.ID) + "-iocs.txt",
			contentType: "text/plain; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				text := string(body)
				if !strings.Contains(text, "# IoC list for capture "+id(c.ID)+": workflow.pcap") ||
					!strings.Contains(text, "ip\t10.0.0.1\tcritical\t100\t100") {
					t.Errorf("ioc body = %q", text)
				}
			},
		},
		{
			query:       "?format=ioccsv",
			filename:    "capture-" + id(c.ID) + "-iocs.csv",
			contentType: "text/csv; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				rows, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
				if err != nil {
					t.Fatalf("ioccsv: %v", err)
				}
				if len(rows) < 2 || strings.Join(rows[0], ",") != "value,kind,level,score,confidence,alerts,techniques" ||
					rows[1][0] != "10.0.0.1" || rows[1][1] != "ip" {
					t.Errorf("ioccsv rows = %v", rows)
				}
			},
		},
		{
			query:       "?format=assets",
			filename:    "capture-" + id(c.ID) + "-assets.csv",
			contentType: "text/csv; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				rows, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
				if err != nil {
					t.Fatalf("assets csv: %v", err)
				}
				if len(rows) < 2 || strings.Join(rows[0], ",") !=
					"ip,hostname,os_guess,country,country_code,asn,org,internal,packets,bytes,risk_score,risk_level,risk_confidence,risk_alerts,risk_techniques,macs" ||
					rows[1][0] != "10.0.0.1" {
					t.Errorf("assets csv rows = %v", rows)
				}
			},
		},
		{
			query:       "?format=manifest",
			filename:    "capture-" + id(c.ID) + "-manifest.json",
			contentType: "application/json; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				var manifest model.EvidenceManifest
				if err := json.Unmarshal(body, &manifest); err != nil {
					t.Fatalf("manifest json: %v", err)
				}
				if manifest.Schema != model.EvidenceManifestSchema || manifest.Capture.ID != c.ID ||
					manifest.Counts.Alerts != 4 || manifest.Counts.Files != 1 || manifest.Counts.Credentials != 1 ||
					len(manifest.Alerts) != 4 || len(manifest.Files) != 1 || manifest.Files[0].Filename != "payload.exe" ||
					manifest.Files[0].SHA256 == "" || manifest.Tool.Name != "acapa" || len(manifest.Limits.Notes) == 0 {
					t.Errorf("manifest content = %+v", manifest)
				}
				if strings.Contains(string(body), `"password"`) || strings.Contains(string(body), `"alice"`) {
					t.Errorf("manifest leaked credential details: %s", body)
				}
			},
		},
		{
			query:       "?format=manifestmd",
			filename:    "capture-" + id(c.ID) + "-manifest.md",
			contentType: "text/markdown; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				text := string(body)
				for _, want := range []string{
					"# 证据清单：workflow.pcap", model.EvidenceManifestSchema, "## 文件哈希",
					"payload.exe", "## 告警", "端口扫描嫌疑", "## 证据边界与限制",
				} {
					if !strings.Contains(text, want) {
						t.Errorf("manifest markdown missing %q\n%s", want, text)
					}
				}
			},
		},
	} {
		rec := rawGet(t, h, exportBase+tc.query)
		if rec.Code != http.StatusOK {
			t.Fatalf("export %q status = %d body=%s", tc.query, rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); ct != tc.contentType {
			t.Errorf("export %q Content-Type = %q, want %q", tc.query, ct, tc.contentType)
		}
		if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="`+tc.filename+`"` {
			t.Errorf("export %q Content-Disposition = %q", tc.query, cd)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("export %q missing nosniff", tc.query)
		}
		tc.check(t, rec.Body.Bytes())
	}

	rec := rawGet(t, h, exportBase+"?format=pcap")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/vnd.tcpdump.pcap" ||
		rec.Header().Get("Content-Disposition") != `attachment; filename="capture-`+id(c.ID)+`-report.pcap"` {
		t.Fatalf("pcap export = status %d headers %v", rec.Code, rec.Header())
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("pcap export missing nosniff")
	}
	reader, err := pcapgo.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("parse report pcap: %v", err)
	}
	count := 0
	for {
		if _, _, err := reader.ReadPacketData(); err != nil {
			break
		}
		count++
	}
	if count != 11 {
		t.Errorf("report pcap packets = %d, want 11", count)
	}

	invalid := call(t, h, http.MethodGet, exportBase+"?format=pdf")
	if invalid.status != http.StatusBadRequest {
		t.Errorf("invalid format status = %d", invalid.status)
	}
	if msg := string(invalid.body["error"]); !strings.Contains(msg, "want markdown, html, json, csv, ioc, ioccsv, assets, pcap, manifest or manifestmd") {
		t.Errorf("invalid format error = %s", msg)
	}
	for _, target := range []string{"/api/v1/captures/999/report", "/api/v1/captures/999/report/export"} {
		res := call(t, h, http.MethodGet, target)
		if res.status != http.StatusNotFound {
			t.Errorf("%s status = %d, want 404", target, res.status)
		}
	}
	for _, target := range []string{base + "/report", exportBase} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, target, nil))
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET" {
			t.Errorf("POST %s = %d Allow %q, want 405 GET", target, rec.Code, rec.Header().Get("Allow"))
		}
	}
}
