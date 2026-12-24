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

package report

import (
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func sampleReport() model.CaptureReport {
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	rtt := 5.25
	return model.CaptureReport{
		GeneratedAt: model.NewNanoTime(ts),
		Capture: model.Capture{
			ID: 7, Name: "evil|name\n#", Filename: "evil.pcap", Format: "pcap", LinkTypeName: "Ethernet",
			Status: model.StatusCompleted, PacketCount: 20, TotalBytes: 4096, DurationS: 12.5,
			FirstTS: ptrNT(ts), LastTS: ptrNT(ts.Add(12500 * time.Millisecond)), SHA256: "abc123",
		},
		Protocols: []model.ProtocolStat{{Name: "TCP", Packets: 10, Bytes: 3000}},
		Layers:    []model.LayerStat{{Parent: "eth", Layer: "ipv4", Packets: 20, Bytes: 4096}},
		Conversations: []model.ConversationStat{
			{A: "10.0.0.1:80", B: "10.0.0.2:40000", Transport: "TCP", Packets: 10, Bytes: 2000},
		},
		Endpoints: model.EndpointStats{Total: 1, Items: []model.EndpointStat{
			{IP: "10.0.0.1", Packets: 10, Bytes: 2000, PacketsTx: 4, PacketsRx: 6},
		}},
		Hosts: model.HostStats{Total: 1, Items: []model.HostStat{
			{IP: "10.0.0.1", Hostname: "alice", OSGuess: "Linux", Packets: 10, Bytes: 2000, MACs: []model.HostMAC{{MAC: "aa:bb:cc:dd:ee:ff"}}},
		}},
		Flows: model.FlowReport{Total: 1, Items: []model.Flow{
			{Transport: "TCP", AIP: "10.0.0.1", APort: 80, BIP: "10.0.0.2", BPort: 40000, Service: "http",
				State: "ESTABLISHED", Packets: 10, Bytes: 2000, Retrans: 1, RTTMS: &rtt},
		}},
		DNS: model.DNSReport{Total: 1, Summary: model.DNSSummary{Queries: 1, Responses: 1, Matched: 1},
			Items: []model.DNSTransaction{{QuerySeq: 1, ClientIP: "10.0.0.1", ServerIP: "8.8.8.8", QName: "example.com",
				QType: "A", RCode: "NOERROR", Answers: []string{"93.184.216.34"}, LatencyMS: 1.5}}},
		HTTP: model.HTTPReport{Total: 1, Summary: model.HTTPSummary{Requests: 1, Responses: 1, Matched: 1},
			Items: []model.HTTPTransaction{{RequestSeq: 2, Method: "GET", URI: "/", Host: "example.com",
				StatusCode: 200, ClientIP: "10.0.0.1", ServerIP: "10.0.0.2", DurationMS: 3.25}}},
		TLS: model.TLSReport{Total: 1, Summary: model.TLSSummary{ClientHellos: 1, ServerHellos: 1, Matched: 1},
			Items: []model.TLSSession{{SNI: "example.com", Version: "TLS 1.2", Cipher: "0x1301", ALPN: "h2",
				ClientIP: "10.0.0.1", ServerIP: "10.0.0.2", JA3: "ja3-hash", JA3S: "ja3s-hash", KeyExchange: "X25519MLKEM768", PQCSupport: true}}},
		Certificates: model.CertificateReport{Total: 1, SelfSigned: 1, Items: []model.Certificate{
			{SubjectCN: "example.com", IssuerCN: "example.com", Serial: "01", NotBefore: model.NewNanoTime(ts),
				NotAfter: model.NewNanoTime(ts.Add(24 * time.Hour)), SelfSigned: true, SHA256: "cert-sha"},
		}},
		Credentials: model.CredentialReport{Total: 1, WithPassword: 1, Items: []model.CredentialInfo{
			{Seq: 3, Source: "http_basic", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40000),
				DstPort: port(80), Username: "alice", Password: "secret", Detail: "Authorization: Basic"},
		}},
		Files: model.FileReport{Total: 1, TotalBytes: 123, Items: []model.FileInfo{
			{Seq: 4, Source: "http", Filename: "payload.exe", ContentType: "application/octet-stream", Size: 123, SHA256: "file-sha"},
		}},
		Security: model.SecurityReport{
			Total: 1,
			Summary: model.SecuritySummary{Total: 1, Critical: 1, Assets: 1, IoCs: 1, Suppressed: 1,
				KillChain: map[string]int64{"reconnaissance": 1}},
			Items: []model.Alert{{
				ID: "arp_spoof-x", RuleID: "arp_spoof", Title: "ARP 欺骗|标题\n<script>alert(1)</script>",
				Severity: "critical", Category: "credential", Technique: "T1557", TechniqueName: "Adversary-in-the-Middle",
				Tactic: "Credential Access", KillChain: "credential-access", Status: model.TriageConfirmed,
				EvidenceSeq: 11, Count: 2, Filter: "arp", Note: "ok",
				Entities: []model.SecurityEntity{{Kind: "ip", Value: "10.0.0.1"}, {Kind: "mac", Value: "aa:aa:aa:aa:aa:01"}},
			}},
			Assets: []model.AssetRisk{{Asset: "10.0.0.1", Kind: "ip", Score: 100, Level: "critical", Alerts: 1, Confidence: 95}},
			IoCs:   []model.IoC{{Value: "10.0.0.1", Kind: "ip", Score: 100, Level: "critical", Alerts: 1, Confidence: 95, Techniques: []string{"T1557"}}},
		},
		Cases:        []model.Case{{ID: 1, Title: "Incident", Note: "check", AlertIDs: []string{"arp_spoof-x"}}},
		Suppressions: []model.Suppression{{ID: 1, RuleID: "port_scan", Value: "", Note: "noise"}},
	}
}

func ptrNT(t time.Time) *model.NanoTime {
	n := model.NewNanoTime(t)
	return &n
}

func TestReportJSONRoundTrip(t *testing.T) {
	r := sampleReport()
	data, err := JSON(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(data), "\n") || !strings.Contains(string(data), "\"confidence\": 95") {
		t.Errorf("JSON output = %s", data)
	}
	var got model.CaptureReport
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Capture.ID != 7 || got.Capture.Name != r.Capture.Name || got.Security.Total != 1 ||
		len(got.Security.Items) != 1 || got.Security.Items[0].RuleID != "arp_spoof" ||
		len(got.Security.Assets) != 1 || got.Security.Assets[0].Confidence != 95 ||
		got.DNS.Items[0].QName != "example.com" || got.Credentials.Items[0].Username != "alice" ||
		len(got.Cases) != 1 || got.Cases[0].Title != "Incident" {
		t.Errorf("round trip = %+v", got)
	}
	empty, err := JSON(model.CaptureReport{})
	if err != nil || !strings.Contains(string(empty), "\"capture\"") {
		t.Errorf("empty JSON = %s, %v", empty, err)
	}
}

func TestReportMarkdown(t *testing.T) {
	out := Markdown(sampleReport())
	for _, want := range []string{
		"# 流量分析报告：evil\\|name #", "## 基本信息", "## 安全态势", "### 告警", "### 资产风险", "### IoC 指标",
		"## 流量概览", "### 协议分布", "### 主机", "### 流", "## 应用层", "### DNS 事务", "### 明文凭据",
		"| example.com | TLS 1.2 | 0x1301 | h2 | 10.0.0.1 | 10.0.0.2 | ja3-hash | ja3s-hash | X25519MLKEM768 | PQC |",
		"## 案件与抑制规则", "告警总数 1（严重 1 / 高危 0 / 中危 0 / 低危 0 / 信息 0）；已抑制 1；资产 1；IoC 1",
		"| 严重 | arp_spoof | ARP 欺骗\\|标题 <script>alert(1)</script> | 已确认 | credential | T1557 Adversary-in-the-Middle | 11 | ip:10.0.0.1; mac:aa:aa:aa:aa:aa:01 | arp |",
		"| 10.0.0.1 | IP | 100 | critical | 95% | 1 |  |",
		"HTTP 事务 1（请求 1 / 响应 1 / 匹配 1 / 4xx 0 / 5xx 0）",
		"| 4 | payload.exe | http | application/octet-stream | 123 | file-sha |",
		"| 1 | Incident | 1 | check |",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Markdown missing %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "ARP 欺骗|标题\n") {
		t.Errorf("Markdown table leaked raw newline/pipe:\n%s", out)
	}
	empty := Markdown(model.CaptureReport{Capture: model.Capture{Name: "empty"}})
	if !strings.Contains(empty, "_无记录_") || !strings.Contains(empty, "告警总数 0") {
		t.Errorf("empty Markdown = %s", empty)
	}
}

func TestReportListsTheParseWarning(t *testing.T) {
	const warning = "file offset 24: 817 bytes are not a packet record and were skipped"
	if out := Markdown(sampleReport()); strings.Contains(out, "解析告警") {
		t.Errorf("Markdown shows a parse warning for a capture that has none:\n%s", out)
	}
	r := sampleReport()
	r.Capture.Warning = warning
	out := Markdown(r)
	if !strings.Contains(out, "| 解析告警 | "+warning+" |") {
		t.Errorf("Markdown has no parse warning row in the capture metadata:\n%s", out)
	}
}

func TestReportMarkdownEscapesBackslashBeforePipe(t *testing.T) {
	r := model.CaptureReport{
		Capture: model.Capture{ID: 1, Name: `cap\|name`},
		Security: model.SecurityReport{
			Items: []model.Alert{{RuleID: "r1", Title: `alert\|title`, Severity: "low"}},
		},
	}
	out := Markdown(r)
	if !strings.Contains(out, `| 名称 | cap\\\|name |`) {
		t.Errorf("Markdown metadata row did not escape backslash before pipe:\n%s", out)
	}
	if !strings.Contains(out, `| 低危 | r1 | alert\\\|title |`) {
		t.Errorf("Markdown alert row did not escape backslash before pipe:\n%s", out)
	}
}

func TestReportHTML(t *testing.T) {
	out := HTML(sampleReport())
	for _, want := range []string{
		"<!DOCTYPE html>", "<html lang=\"zh-CN\">", "<h1>流量分析报告：evil|name",
		"<h2>安全态势</h2>", "<h3>告警</h3>", "<td>严重</td>", "<td>arp_spoof</td>",
		"95%", "<td>10.0.0.1</td>", "<p>HTTP 事务 1（请求 1 / 响应 1 / 匹配 1 / 4xx 0 / 5xx 0）</p>",
		"<td>payload.exe</td>", "<td>Incident</td>",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
	if strings.Contains(out, "<script>alert(1)</script>") || !strings.Contains(out, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Errorf("HTML did not escape alert title:\n%s", out)
	}
	if !strings.Contains(out, "<title>流量分析报告 - evil|name #</title>") {
		t.Errorf("HTML title not normalized properly:\n%s", out)
	}
	empty := HTML(model.CaptureReport{})
	if !strings.Contains(empty, "<h3>告警</h3>") || !strings.Contains(empty, "<p class=\"empty\">无记录</p>") {
		t.Errorf("empty HTML table not rendered as empty: %s", empty)
	}
}

func TestReportFindingsCSV(t *testing.T) {
	out := FindingsCSV(sampleReport())
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("CSV rows = %d (%v), want header + alert", len(rows), rows)
	}
	if got := strings.Join(rows[0], ","); got != strings.Join(findingsCSVHeader, ",") {
		t.Errorf("CSV header = %v", rows[0])
	}
	row := rows[1]
	if len(row) != len(findingsCSVHeader) {
		t.Fatalf("CSV row columns = %d, want %d", len(row), len(findingsCSVHeader))
	}
	if row[0] != "critical" || row[1] != "arp_spoof" || row[3] != "confirmed" ||
		row[9] != "11" || row[10] != "2" || row[11] != "arp" ||
		row[12] != "ip:10.0.0.1; mac:aa:aa:aa:aa:aa:01" || row[15] != "ok" {
		t.Errorf("CSV alert row = %v", row)
	}
	empty := FindingsCSV(model.CaptureReport{})
	emptyRows, err := csv.NewReader(strings.NewReader(empty)).ReadAll()
	if err != nil || len(emptyRows) != 1 {
		t.Errorf("empty CSV rows = %v, %v; want header only", emptyRows, err)
	}
}

func TestReportFindingsCSVFormulaGuard(t *testing.T) {
	r := sampleReport()
	alert := &r.Security.Items[0]
	alert.Title = "=SUM(A1:A2)"
	alert.Note = "+cmd|' /C calc'!A0"
	alert.Description = "-1+1"
	alert.Remediation = "@SUM(1,2)"
	out := FindingsCSV(r)
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("CSV rows = %d, want header + alert", len(rows))
	}
	if strings.Join(rows[0], ",") != strings.Join(findingsCSVHeader, ",") {
		t.Errorf("CSV header changed = %v", rows[0])
	}
	row := rows[1]
	if !strings.HasPrefix(row[2], "'=") || row[2] != "'=SUM(A1:A2)" {
		t.Errorf("CSV title not formula-guarded = %q", row[2])
	}
	if !strings.HasPrefix(row[15], "'+") {
		t.Errorf("CSV note not formula-guarded = %q", row[15])
	}
	if !strings.HasPrefix(row[13], "'-") {
		t.Errorf("CSV description not formula-guarded = %q", row[13])
	}
	if !strings.HasPrefix(row[14], "'@") {
		t.Errorf("CSV remediation not formula-guarded = %q", row[14])
	}
	if row[0] != "critical" || row[1] != "arp_spoof" || row[11] != "arp" {
		t.Errorf("CSV non-formula cells changed = %v", row)
	}
}

func TestReportIoCs(t *testing.T) {
	out := IoCs(sampleReport())
	for _, want := range []string{
		"# IoC list for capture 7: evil|name #",
		"# kind\tvalue\tlevel\tscore\tconfidence\ttechniques",
		"ip\t10.0.0.1\tcritical\t100\t95\tT1557",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("IoC text missing %q\n%s", want, out)
		}
	}
	if strings.Count(out, "\n") != 3 {
		t.Errorf("IoC text line count = %d, want 3:\n%s", strings.Count(out, "\n"), out)
	}
	empty := IoCs(model.CaptureReport{Capture: model.Capture{ID: 1, Name: "x"}})
	if strings.Count(empty, "\n") != 2 {
		t.Errorf("empty IoC text = %q", empty)
	}
}

func TestReportIoCsOneLineFolding(t *testing.T) {
	r := model.CaptureReport{
		Capture: model.Capture{ID: 9, Name: "cap\tname\nline"},
		Security: model.SecurityReport{IoCs: []model.IoC{{
			Kind: "domain\tx", Value: "evil.com\nnext", Level: "high\r\nx",
			Score: 10, Confidence: 20, Techniques: []string{"T1\tT2", "T3"},
		}}},
	}
	out := IoCs(r)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("IoC lines = %d, want 3:\n%q", len(lines), out)
	}
	if lines[0] != "# IoC list for capture 9: cap name line" {
		t.Errorf("IoC header = %q", lines[0])
	}
	if lines[1] != "# kind\tvalue\tlevel\tscore\tconfidence\ttechniques" {
		t.Errorf("IoC column header = %q", lines[1])
	}
	fields := strings.Split(lines[2], "\t")
	if len(fields) != 6 {
		t.Fatalf("IoC row fields = %d (%q), want 6", len(fields), lines[2])
	}
	want := []string{"domain x", "evil.com next", "high x", "10", "20", "T1 T2,T3"}
	for i, f := range fields {
		if strings.ContainsAny(f, "\t\n\r") {
			t.Errorf("IoC field %d contains raw whitespace: %q", i, f)
		}
		if f != want[i] {
			t.Errorf("IoC field %d = %q, want %q", i, f, want[i])
		}
	}
}

func TestIoCAndAssetsCSV(t *testing.T) {
	r := sampleReport()
	iocRows, err := csv.NewReader(strings.NewReader(IoCCSV(r))).ReadAll()
	if err != nil {
		t.Fatalf("parse IoC csv: %v", err)
	}
	if len(iocRows) != 2 || strings.Join(iocRows[0], ",") != "value,kind,level,score,confidence,alerts,techniques" {
		t.Fatalf("IoC csv rows = %v", iocRows)
	}
	if strings.Join(iocRows[1], ",") != "10.0.0.1,ip,critical,100,95,1,T1557" {
		t.Errorf("IoC row = %v", iocRows[1])
	}
	assetRows, err := csv.NewReader(strings.NewReader(AssetsCSV(r))).ReadAll()
	if err != nil {
		t.Fatalf("parse assets csv: %v", err)
	}
	if len(assetRows) != 2 || strings.Join(assetRows[0], ",") !=
		"ip,hostname,os_guess,country,country_code,asn,org,internal,packets,bytes,risk_score,risk_level,risk_confidence,risk_alerts,risk_techniques,macs" {
		t.Fatalf("assets csv rows = %v", assetRows)
	}
	if strings.Join(assetRows[1], ",") != "10.0.0.1,alice,Linux,,,,,false,10,2000,100,critical,95,1,,aa:bb:cc:dd:ee:ff" {
		t.Errorf("asset row = %v", assetRows[1])
	}
	guarded := model.CaptureReport{Security: model.SecurityReport{IoCs: []model.IoC{{Value: "=cmd", Kind: "+kind", Level: "-level"}}}}
	if got := IoCCSV(guarded); !strings.Contains(got, "'=cmd,'+kind,'-level") {
		t.Errorf("IoC csv formula guard = %q", got)
	}
	empty := model.CaptureReport{}
	if lines := strings.Split(strings.TrimRight(IoCCSV(empty), "\n"), "\n"); len(lines) != 1 {
		t.Errorf("empty IoC csv lines = %v", lines)
	}
	if lines := strings.Split(strings.TrimRight(AssetsCSV(empty), "\n"), "\n"); len(lines) != 1 {
		t.Errorf("empty assets csv lines = %v", lines)
	}
}
