# 综合报告导出与报告页面 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 PacketLens 阶段 6a：聚合一次捕获的流量、应用层、主机/流与安全研判数据，提供 `GET /api/v1/captures/{id}/report` JSON 报告与 `GET /api/v1/captures/{id}/report/export?format=markdown|html|json|csv|ioc|pcap` 六种下载；前端新增“分析报告”页面展示预览与导出入口，并补充第 10 个 Playwright 验收。

**Architecture:** 不新增数据库迁移与依赖。`internal/model/report.go` 定义 `CaptureReport` 快照；`internal/report` 提供纯函数 `JSON`/`Markdown`/`HTML`/`FindingsCSV`/`IoCs` 渲染，Markdown 与 HTML 共享同一组内容块；`Store.CaptureReport` 复用既有查询方法组装固定 Top-N 报告；API 新增两个 GET 端点并按 `format` 输出下载；前端新增 `api/report.ts`、`lib/report.ts`、`pages/workspace/Report`，接入路由/侧栏并在活动→终态时失效 `['report']`；e2e 复用 `buildSecurityPcap()` 上传为 `report.pcap` 校验页面与六种下载。

**Tech Stack:** Go 1.27.5、`modernc.org/sqlite` v1.64.0、`github.com/gopacket/gopacket` v1.8.1；React 19 + TypeScript + antd 6 + TanStack Query 5 + Vitest 5 + Playwright。不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md` 第 17.13 节（阶段 6a），以及第 17.9–17.12 节既有安全研判/工作流数据契约。

**验证记录:** 计划写完后把本文档中的代码块原样抽出，在仓库外的临时副本按任务重放：每个任务的 RED 检查点按预期失败，GREEN 检查点通过；各任务结束时 Go 顶层 `--- PASS` 行数依次为 328、330、330、330（起点 323）；Vitest 在任务 3/4 为 19 个文件 76 个通过（起点 18 个文件 73 个通过）；任务 4 的 Playwright 验收 10 个通过（约 37 秒）。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 17.13.1 `model.CaptureReport` 与 `internal/report` 的 JSON/Markdown/HTML/FindingsCSV/IoCs 渲染、转义与测试 | 任务 1 |
| 17.13.2 `Store.CaptureReport` 聚合、Top-N 上限、`GET /report` 与 `/report/export` 六格式/错误码/下载头、store/API 测试 | 任务 2 |
| 17.13.3 前端 `CaptureReport` 类型、`api/report.ts`、`lib/report.ts` 与 Vitest 测试 | 任务 3 |
| 17.13.3/17.13.4 分析报告页、路由/侧栏、活动→终态失效 `['report']`、第 10 个 Playwright 验收与既有验收保留 | 任务 4 |

## Global Constraints

- 模块路径 `github.com/sre-zone/acapa`，Go 1.27.5；不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改；本阶段无数据库迁移。
- 所有新建 Go 文件使用仓库既有 MIT 许可头（见代码块）；既有 Go 文件保留许可头；`web/` 文件不加许可头。
- Go 代码通过 `gofmt -l internal cmd`（无输出）与 `go vet ./...`；前端通过 `npx tsc --noEmit`、`pnpm test`、`pnpm build`，验收前构建前端再 `pnpm e2e`。
- 不改既有 API 路径、请求/响应错误结构、入库解析与表语义；仅新增 `GET /api/v1/captures/{id}/report` 与 `GET /api/v1/captures/{id}/report/export`；报告 JSON 空数组返回 `[]`，导出在写响应头前校验格式与捕获存在。
- 报告内容为请求时实时聚合；Markdown/HTML/CSV/IoC 必须转义用户可控文本（换行、`|`、HTML 元字符、CSV 引号/逗号/换行）；不把文件原始字节放入报告。
- 默认不写代码注释；只在原因不明显时写一行。提交信息用英文：`feat:`、`test:`、`fix:`；每次只 `git add` 任务里列出的文件。
- 每个任务结束时保持全仓测试通过；构建产物 `internal/webui/dist/` 与 `web/.e2e-data`、`web/test-results`、`web/tsconfig.tsbuildinfo` 不入库。

## Review Focus

以下是主流程测试不会自然覆盖、但很容易出错的输入或情形。每一条都在对应任务里补了测试。

1. **报告格式与注入转义**：捕获名/告警标题含换行、`|`、`<script>` 时，Markdown 表格不破列、HTML 转义且 `<title>` 单行化、CSV 正确引用/换行、IoC 文本折叠制表符；空报告渲染 `_无记录_` / `<p class="empty">无记录</p>` 与仅表头 CSV。测试在任务 1 的 `TestReportMarkdown`、`TestReportHTML`、`TestReportFindingsCSV`、`TestReportIoCs`。
2. **空数据与缺失捕获**：空捕获报告所有切片非 nil（JSON 为 `[]` 而非 `null`）；`CaptureReport` 对缺失捕获返回包装 `ErrNotFound`；API 对 `/report` 与 `/report/export` 返回 404；非法数字/路径参数 400。测试在任务 2 的 `TestCaptureReportStore`、`TestReportEndpointAndExports`。
3. **跨段聚合与工作流状态**：报告包含研判后的告警状态/备注、案件、抑制规则、明文凭据、提取文件、流/端点/会话，空应用层为 0；告警上限 1000 与其他 Top-N 不破坏小数据断言；JSON/CSV/Markdown/HTML 内容一致。测试在任务 2 的 `TestCaptureReportStore`、`TestReportEndpointAndExports` 与任务 4 的 Playwright JSON/CSV/Markdown 校验。
4. **导出契约与下载头**：`format` 缺省 markdown、大小写不敏感、非法值 400 且消息列出全部格式；六种格式的 Content-Type、`capture-<id>-report.md/.html/.json`、`-findings.csv`、`-iocs.txt`、`-report.pcap`、`Content-Disposition` 与 `nosniff` 正确；pcap 可读出全部包；POST 返回 405 且 `Allow: GET`。测试在任务 2 的 `TestReportEndpointAndExports` 与任务 4 的六次下载断言。
5. **前端路由与真实下载**：侧栏新增“分析报告”并可进入 `/captures/:id/report`；页面显示告警表与“告警 9”KPI；六个导出按钮均触发真实下载且文件名/内容正确；活动→终态失效 `['report']`；既有 9 个 Playwright 用例不回归。测试在任务 3 的 `report.test.ts` 与任务 4 的第 10 个 Playwright 用例。

---

### Task 1: 报告模型与格式化渲染

**Files:**
- Create: `internal/model/report.go`
- Create: `internal/report/report.go`
- Test: `internal/report/report_test.go`

**Interfaces:**
- Consumes: 既有 `model` 的 `Capture`/`ProtocolStat`/`LayerStat`/`ConversationStat`/`EndpointStats`/`HostStats`/`FlowReport`/`DNSReport`/`HTTPReport`/`TLSReport`/`CertificateReport`/`CredentialReport`/`FileReport`/`SecurityReport`/`Case`/`Suppression`/`NanoTime`。
- Produces: `model.CaptureReport`；`report.JSON(model.CaptureReport) ([]byte, error)`、`report.Markdown(model.CaptureReport) string`、`report.HTML(model.CaptureReport) string`、`report.FindingsCSV(model.CaptureReport) string`、`report.IoCs(model.CaptureReport) string`。

先写失败测试并确认 RED，再实现模型与渲染器。渲染器只依赖 `model`，不访问数据库。

- [ ] **Step 1: 写失败测试**

`internal/report/report_test.go`（完整文件）：

```go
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
				ClientIP: "10.0.0.1", ServerIP: "10.0.0.2", JA3: "ja3-hash"}}},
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

func TestReportHTML(t *testing.T) {
	out := HTML(sampleReport())
	for _, want := range []string{
		"<!DOCTYPE html>", "<html lang=\"zh-CN\">", "<h1>流量分析报告：evil|name",
		"<h2>安全态势</h2>", "<h3>告警</h3>", "<td>严重</td>", "<td>arp_spoof</td>",
		"95%", "<td>10.0.0.1</td>", "<p>HTTP 事务 1（请求 1 / 响应 1 / 匹配 1 / 4xx 0 / 5xx 0）</p>",
		"<td>payload.exe</td>", "<td>Incident</td>", "BODY",
	} {
		if want != "BODY" && !strings.Contains(out, want) {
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
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/report/`

Expected: FAIL（编译失败：`undefined: model.CaptureReport` 等）；此时尚未创建 `internal/model/report.go` 与 `internal/report/report.go`。

- [ ] **Step 3: 实现报告模型与格式化渲染**

`internal/model/report.go`（完整文件）：

```go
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

package model

// CaptureReport is the full analysis snapshot of one capture used by the report view and exporters.
type CaptureReport struct {
	GeneratedAt   NanoTime           `json:"generated_at"`
	Capture       Capture            `json:"capture"`
	Protocols     []ProtocolStat     `json:"protocols"`
	Layers        []LayerStat        `json:"layers"`
	Conversations []ConversationStat `json:"conversations"`
	Endpoints     EndpointStats      `json:"endpoints"`
	Hosts         HostStats          `json:"hosts"`
	Flows         FlowReport         `json:"flows"`
	DNS           DNSReport          `json:"dns"`
	HTTP          HTTPReport         `json:"http"`
	TLS           TLSReport          `json:"tls"`
	Certificates  CertificateReport  `json:"certificates"`
	Credentials   CredentialReport   `json:"credentials"`
	Files         FileReport         `json:"files"`
	Security      SecurityReport     `json:"security"`
	Cases         []Case             `json:"cases"`
	Suppressions  []Suppression      `json:"suppressions"`
}
```

`internal/report/report.go`（完整文件）：

```go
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
	"fmt"
	"html"
	"strconv"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

type table struct {
	title   string
	headers []string
	rows    [][]string
}

type block struct {
	title      string
	paragraphs []string
	tables     []table
}

var findingsCSVHeader = []string{
	"severity", "rule_id", "title", "status", "category", "technique", "technique_name",
	"tactic", "kill_chain", "evidence_seq", "count", "filter", "entities",
	"description", "remediation", "note",
}

// JSON renders the structured report as indented JSON terminated by a newline.
func JSON(r model.CaptureReport) ([]byte, error) {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// Markdown renders the human-readable Markdown report.
func Markdown(r model.CaptureReport) string {
	var b strings.Builder
	b.WriteString("# 流量分析报告：")
	b.WriteString(mdInline(r.Capture.Name))
	b.WriteString("\n\n")
	for _, blk := range buildBlocks(r) {
		b.WriteString("## ")
		b.WriteString(blk.title)
		b.WriteString("\n\n")
		for _, p := range blk.paragraphs {
			b.WriteString(mdInline(p))
			b.WriteString("\n\n")
		}
		for _, t := range blk.tables {
			b.WriteString("### ")
			b.WriteString(t.title)
			b.WriteString("\n\n")
			b.WriteString(mdTable(t.headers, t.rows))
			b.WriteString("\n")
		}
	}
	return b.String()
}

// HTML renders the self-contained printable HTML report.
func HTML(r model.CaptureReport) string {
	name := htmlesc(oneLine(r.Capture.Name))
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"utf-8\">\n")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	b.WriteString("<title>流量分析报告 - ")
	b.WriteString(name)
	b.WriteString("</title>\n<style>\n")
	b.WriteString(htmlStyle)
	b.WriteString("</style>\n</head>\n<body>\n<header>\n<h1>流量分析报告：")
	b.WriteString(name)
	b.WriteString("</h1>\n</header>\n")
	for _, blk := range buildBlocks(r) {
		b.WriteString("<section>\n<h2>")
		b.WriteString(htmlesc(blk.title))
		b.WriteString("</h2>\n")
		for _, p := range blk.paragraphs {
			b.WriteString("<p>")
			b.WriteString(htmlesc(p))
			b.WriteString("</p>\n")
		}
		for _, t := range blk.tables {
			b.WriteString("<h3>")
			b.WriteString(htmlesc(t.title))
			b.WriteString("</h3>\n")
			b.WriteString(htmlTable(t.headers, t.rows))
		}
		b.WriteString("</section>\n")
	}
	b.WriteString("</body>\n</html>\n")
	return b.String()
}

// FindingsCSV renders the security alerts as one CSV row per alert.
func FindingsCSV(r model.CaptureReport) string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write(findingsCSVHeader)
	for _, a := range r.Security.Items {
		_ = w.Write([]string{
			a.Severity, a.RuleID, a.Title, a.Status, a.Category,
			a.Technique, a.TechniqueName, a.Tactic, a.KillChain,
			strconv.FormatInt(a.EvidenceSeq, 10), strconv.FormatInt(a.Count, 10),
			a.Filter, formatEntities(a.Entities), a.Description, a.Remediation, a.Note,
		})
	}
	w.Flush()
	return b.String()
}

// IoCs renders the indicator list as tab-separated text with leading comment lines.
func IoCs(r model.CaptureReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# IoC list for capture %d: %s\n", r.Capture.ID, oneLine(r.Capture.Name))
	b.WriteString("# kind\tvalue\tlevel\tscore\tconfidence\ttechniques\n")
	for _, ioc := range r.Security.IoCs {
		fmt.Fprintf(&b, "%s\t%s\t%s\t%d\t%d\t%s\n",
			oneLine(ioc.Kind), oneLine(ioc.Value), oneLine(ioc.Level),
			ioc.Score, ioc.Confidence, oneLine(strings.Join(ioc.Techniques, ",")))
	}
	return b.String()
}

const htmlStyle = `body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Noto Sans SC",sans-serif;color:#1f2328;background:#fff;margin:0;padding:32px;line-height:1.5}
header{border-bottom:1px solid #d0d7de;margin-bottom:24px}
h1{font-size:26px;margin:0 0 16px}
h2{font-size:20px;margin:28px 0 12px;border-bottom:1px solid #eaeef2;padding-bottom:6px}
h3{font-size:15px;margin:18px 0 8px}
p{margin:6px 0;color:#424a53}
.table-wrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:12px;margin-bottom:8px}
th,td{border:1px solid #d0d7de;padding:4px 8px;text-align:left;vertical-align:top;word-break:break-word}
th{background:#f6f8fa}
.empty{color:#6e7781;font-style:italic}
@media print{body{padding:12px}}`

func buildBlocks(r model.CaptureReport) []block {
	return []block{metadataBlock(r), securityBlock(r), trafficBlock(r), applicationBlock(r), workflowBlock(r)}
}

func metadataBlock(r model.CaptureReport) block {
	return block{
		title: "基本信息",
		tables: []table{{
			title:   "捕获元数据",
			headers: []string{"项目", "值"},
			rows: [][]string{
				{"捕获 ID", strconv.FormatInt(r.Capture.ID, 10)},
				{"名称", r.Capture.Name},
				{"文件名", r.Capture.Filename},
				{"格式", strings.ToUpper(r.Capture.Format)},
				{"链路层", r.Capture.LinkTypeName},
				{"状态", string(r.Capture.Status)},
				{"起始时间", formatTimePtr(r.Capture.FirstTS)},
				{"结束时间", formatTimePtr(r.Capture.LastTS)},
				{"数据包数", strconv.FormatInt(r.Capture.PacketCount, 10)},
				{"字节数", strconv.FormatInt(r.Capture.TotalBytes, 10)},
				{"时长（秒）", strconv.FormatFloat(r.Capture.DurationS, 'f', 3, 64)},
				{"SHA-256", r.Capture.SHA256},
				{"生成时间", formatNano(r.GeneratedAt)},
			},
		}},
	}
}

func securityBlock(r model.CaptureReport) block {
	s := r.Security.Summary
	summary := fmt.Sprintf("告警总数 %d（严重 %d / 高危 %d / 中危 %d / 低危 %d / 信息 %d）；已抑制 %d；资产 %d；IoC %d",
		s.Total, s.Critical, s.High, s.Medium, s.Low, s.Info, s.Suppressed, s.Assets, s.IoCs)
	alertRows := make([][]string, 0, len(r.Security.Items))
	for _, a := range r.Security.Items {
		alertRows = append(alertRows, []string{
			severityName(a.Severity), a.RuleID, a.Title, triageName(a.Status), a.Category,
			techniqueText(a.Technique, a.TechniqueName), strconv.FormatInt(a.EvidenceSeq, 10),
			formatEntities(a.Entities), a.Filter,
		})
	}
	assetRows := make([][]string, 0, len(r.Security.Assets))
	for _, a := range r.Security.Assets {
		assetRows = append(assetRows, []string{
			a.Asset, entityKindName(a.Kind), strconv.Itoa(a.Score), a.Level,
			strconv.Itoa(a.Confidence) + "%", strconv.FormatInt(a.Alerts, 10),
			strings.Join(a.Techniques, ", "),
		})
	}
	iocRows := make([][]string, 0, len(r.Security.IoCs))
	for _, i := range r.Security.IoCs {
		iocRows = append(iocRows, []string{
			i.Value, entityKindName(i.Kind), strconv.Itoa(i.Score), i.Level,
			strconv.Itoa(i.Confidence) + "%", strconv.FormatInt(i.Alerts, 10),
			strings.Join(i.Techniques, ", "),
		})
	}
	return block{
		title:      "安全态势",
		paragraphs: []string{summary},
		tables: []table{
			{title: "告警", headers: []string{"级别", "规则", "标题", "状态", "分类", "ATT&CK", "证据包", "实体", "过滤器"}, rows: alertRows},
			{title: "资产风险", headers: []string{"资产", "类型", "分值", "等级", "置信度", "告警数", "技术"}, rows: assetRows},
			{title: "IoC 指标", headers: []string{"指标", "类型", "分值", "等级", "置信度", "告警数", "技术"}, rows: iocRows},
		},
	}
}

func trafficBlock(r model.CaptureReport) block {
	protocolRows := make([][]string, 0, len(r.Protocols))
	for _, p := range r.Protocols {
		protocolRows = append(protocolRows, []string{p.Name, strconv.FormatInt(p.Packets, 10), strconv.FormatInt(p.Bytes, 10)})
	}
	layerRows := make([][]string, 0, len(r.Layers))
	for _, l := range r.Layers {
		layerRows = append(layerRows, []string{l.Parent, l.Layer, strconv.FormatInt(l.Packets, 10), strconv.FormatInt(l.Bytes, 10)})
	}
	conversationRows := make([][]string, 0, len(r.Conversations))
	for _, c := range r.Conversations {
		conversationRows = append(conversationRows, []string{
			c.A, c.B, c.Transport, strconv.FormatInt(c.Packets, 10), strconv.FormatInt(c.Bytes, 10),
		})
	}
	endpointRows := make([][]string, 0, len(r.Endpoints.Items))
	for _, e := range r.Endpoints.Items {
		endpointRows = append(endpointRows, []string{
			e.IP, strconv.FormatInt(e.Packets, 10), strconv.FormatInt(e.Bytes, 10),
			strconv.FormatInt(e.PacketsTx, 10), strconv.FormatInt(e.PacketsRx, 10),
		})
	}
	hostRows := make([][]string, 0, len(r.Hosts.Items))
	for _, h := range r.Hosts.Items {
		macs := make([]string, 0, len(h.MACs))
		for _, m := range h.MACs {
			macs = append(macs, m.MAC)
		}
		hostRows = append(hostRows, []string{
			h.IP, h.Hostname, h.OSGuess, strconv.FormatInt(h.Packets, 10),
			strconv.FormatInt(h.Bytes, 10), strings.Join(macs, ", "),
		})
	}
	flowRows := make([][]string, 0, len(r.Flows.Items))
	for _, f := range r.Flows.Items {
		flowRows = append(flowRows, []string{
			f.Transport, fmt.Sprintf("%s:%d", f.AIP, f.APort), fmt.Sprintf("%s:%d", f.BIP, f.BPort),
			f.Service, f.State, strconv.FormatInt(f.Packets, 10), strconv.FormatInt(f.Bytes, 10),
			strconv.FormatInt(f.Retrans, 10), formatFloatPtr(f.RTTMS),
		})
	}
	return block{
		title: "流量概览",
		tables: []table{
			{title: "协议分布", headers: []string{"协议", "包数", "字节数"}, rows: protocolRows},
			{title: "协议分层", headers: []string{"父层", "层", "包数", "字节数"}, rows: layerRows},
			{title: "会话", headers: []string{"A", "B", "传输", "包数", "字节数"}, rows: conversationRows},
			{title: "端点", headers: []string{"IP", "包数", "字节数", "发送包数", "接收包数"}, rows: endpointRows},
			{title: "主机", headers: []string{"IP", "主机名", "OS 猜测", "包数", "字节数", "MAC"}, rows: hostRows},
			{title: "流", headers: []string{"传输", "A", "B", "服务", "状态", "包数", "字节数", "重传", "RTT(ms)"}, rows: flowRows},
		},
	}
}

func applicationBlock(r model.CaptureReport) block {
	paragraphs := []string{
		fmt.Sprintf("DNS 事务 %d（查询 %d / 响应 %d / 匹配 %d / NXDOMAIN %d / 未应答 %d / 孤立 %d）",
			r.DNS.Total, r.DNS.Summary.Queries, r.DNS.Summary.Responses, r.DNS.Summary.Matched,
			r.DNS.Summary.NXDomain, r.DNS.Summary.Unanswered, r.DNS.Summary.Orphans),
		fmt.Sprintf("HTTP 事务 %d（请求 %d / 响应 %d / 匹配 %d / 4xx %d / 5xx %d）",
			r.HTTP.Total, r.HTTP.Summary.Requests, r.HTTP.Summary.Responses, r.HTTP.Summary.Matched,
			r.HTTP.Summary.Status4xx, r.HTTP.Summary.Status5xx),
		fmt.Sprintf("TLS 会话 %d（ClientHello %d / ServerHello %d / 匹配 %d / 旧版本 %d）",
			r.TLS.Total, r.TLS.Summary.ClientHellos, r.TLS.Summary.ServerHellos, r.TLS.Summary.Matched,
			r.TLS.Summary.OldVersions),
		fmt.Sprintf("证书 %d（自签名 %d）", r.Certificates.Total, r.Certificates.SelfSigned),
		fmt.Sprintf("明文凭据 %d（含密码 %d / 含令牌 %d）", r.Credentials.Total, r.Credentials.WithPassword, r.Credentials.WithToken),
		fmt.Sprintf("提取文件 %d（共 %d 字节）", r.Files.Total, r.Files.TotalBytes),
	}
	dnsRows := make([][]string, 0, len(r.DNS.Items))
	for _, d := range r.DNS.Items {
		dnsRows = append(dnsRows, []string{
			strconv.FormatInt(d.QuerySeq, 10), d.ClientIP, d.ServerIP, d.QName, d.QType,
			d.RCode, strconv.FormatFloat(d.LatencyMS, 'f', 3, 64), strings.Join(d.Answers, "; "),
		})
	}
	httpRows := make([][]string, 0, len(r.HTTP.Items))
	for _, h := range r.HTTP.Items {
		httpRows = append(httpRows, []string{
			strconv.FormatInt(h.RequestSeq, 10), h.Method, h.URI, h.Host, strconv.Itoa(h.StatusCode),
			h.ClientIP, h.ServerIP, strconv.FormatFloat(h.DurationMS, 'f', 3, 64),
		})
	}
	tlsRows := make([][]string, 0, len(r.TLS.Items))
	for _, s := range r.TLS.Items {
		tlsRows = append(tlsRows, []string{
			s.SNI, s.Version, s.Cipher, s.ALPN, s.ClientIP, s.ServerIP, s.JA3,
		})
	}
	certRows := make([][]string, 0, len(r.Certificates.Items))
	for _, c := range r.Certificates.Items {
		certRows = append(certRows, []string{
			c.SubjectCN, c.IssuerCN, c.Serial, formatNano(c.NotBefore), formatNano(c.NotAfter),
			strconv.FormatBool(c.SelfSigned), c.SHA256,
		})
	}
	credentialRows := make([][]string, 0, len(r.Credentials.Items))
	for _, c := range r.Credentials.Items {
		credentialRows = append(credentialRows, []string{
			strconv.FormatInt(c.Seq, 10), c.Source, c.SrcIP, c.DstIP, c.Username, c.Password, c.Token, c.Detail,
		})
	}
	fileRows := make([][]string, 0, len(r.Files.Items))
	for _, f := range r.Files.Items {
		fileRows = append(fileRows, []string{
			strconv.FormatInt(f.Seq, 10), f.Filename, f.Source, f.ContentType,
			strconv.FormatInt(f.Size, 10), f.SHA256,
		})
	}
	return block{
		title:      "应用层",
		paragraphs: paragraphs,
		tables: []table{
			{title: "DNS 事务", headers: []string{"序号", "客户端", "服务端", "查询", "类型", "响应码", "延迟(ms)", "应答"}, rows: dnsRows},
			{title: "HTTP 事务", headers: []string{"请求序号", "方法", "URI", "主机", "状态码", "客户端", "服务端", "耗时(ms)"}, rows: httpRows},
			{title: "TLS 会话", headers: []string{"SNI", "版本", "套件", "ALPN", "客户端", "服务端", "JA3"}, rows: tlsRows},
			{title: "证书", headers: []string{"CN", "颁发者 CN", "序列号", "生效时间", "过期时间", "自签名", "SHA-256"}, rows: certRows},
			{title: "明文凭据", headers: []string{"序号", "来源", "源", "目的", "用户名", "密码", "令牌", "详情"}, rows: credentialRows},
			{title: "提取文件", headers: []string{"序号", "文件名", "来源", "类型", "大小", "SHA-256"}, rows: fileRows},
		},
	}
}

func workflowBlock(r model.CaptureReport) block {
	caseRows := make([][]string, 0, len(r.Cases))
	for _, c := range r.Cases {
		caseRows = append(caseRows, []string{
			strconv.FormatInt(c.ID, 10), c.Title, strconv.Itoa(len(c.AlertIDs)), c.Note,
		})
	}
	suppressionRows := make([][]string, 0, len(r.Suppressions))
	for _, s := range r.Suppressions {
		suppressionRows = append(suppressionRows, []string{
			strconv.FormatInt(s.ID, 10), s.RuleID, s.Value, s.Note,
		})
	}
	return block{
		title: "案件与抑制规则",
		tables: []table{
			{title: "案件", headers: []string{"ID", "标题", "关联告警数", "备注"}, rows: caseRows},
			{title: "抑制规则", headers: []string{"ID", "规则", "实体值", "备注"}, rows: suppressionRows},
		},
	}
}

func mdTable(headers []string, rows [][]string) string {
	if len(rows) == 0 {
		return "_无记录_"
	}
	var b strings.Builder
	writeRow := func(cells []string) {
		b.WriteString("|")
		for _, cell := range cells {
			b.WriteString(" ")
			b.WriteString(mdInline(cell))
			b.WriteString(" |")
		}
		b.WriteString("\n")
	}
	writeRow(headers)
	b.WriteString("|")
	for range headers {
		b.WriteString(" --- |")
	}
	b.WriteString("\n")
	for _, row := range rows {
		writeRow(row)
	}
	return b.String()
}

func htmlTable(headers []string, rows [][]string) string {
	if len(rows) == 0 {
		return "<p class=\"empty\">无记录</p>\n"
	}
	var b strings.Builder
	b.WriteString("<div class=\"table-wrap\"><table>\n<thead><tr>")
	for _, h := range headers {
		b.WriteString("<th>")
		b.WriteString(htmlesc(h))
		b.WriteString("</th>")
	}
	b.WriteString("</tr></thead>\n<tbody>\n")
	for _, row := range rows {
		b.WriteString("<tr>")
		for _, cell := range row {
			b.WriteString("<td>")
			b.WriteString(htmlesc(cell))
			b.WriteString("</td>")
		}
		b.WriteString("</tr>\n")
	}
	b.WriteString("</tbody>\n</table></div>\n")
	return b.String()
}

func mdInline(s string) string {
	s = oneLine(s)
	s = strings.ReplaceAll(s, "|", "\\|")
	return s
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	return s
}

func htmlesc(s string) string { return html.EscapeString(s) }

func formatEntities(entities []model.SecurityEntity) string {
	if len(entities) == 0 {
		return ""
	}
	parts := make([]string, 0, len(entities))
	for _, e := range entities {
		parts = append(parts, e.Kind+":"+e.Value)
	}
	return strings.Join(parts, "; ")
}

func techniqueText(technique, name string) string {
	switch {
	case technique != "" && name != "":
		return technique + " " + name
	case technique != "":
		return technique
	default:
		return name
	}
}

func severityName(s string) string {
	switch s {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	case "info":
		return "信息"
	default:
		return s
	}
}

func triageName(s string) string {
	switch s {
	case "", model.TriagePending:
		return "待研判"
	case model.TriageInvestigating:
		return "调查中"
	case model.TriageConfirmed:
		return "已确认"
	case model.TriageDismissed:
		return "已排除"
	case model.TriageEscalated:
		return "已升级"
	default:
		return s
	}
}

func entityKindName(kind string) string {
	switch kind {
	case model.EntityIP:
		return "IP"
	case model.EntityDomain:
		return "域名"
	case model.EntityMAC:
		return "MAC"
	case model.EntityHash:
		return "哈希"
	case model.EntityFile:
		return "文件"
	case model.EntityOther:
		return "其他"
	default:
		return kind
	}
}

func formatTimePtr(ts *model.NanoTime) string {
	if ts == nil || ts.IsZero() {
		return "—"
	}
	return ts.UTC().Format(time.RFC3339)
}

func formatNano(ts model.NanoTime) string {
	if ts.IsZero() {
		return "—"
	}
	return ts.UTC().Format(time.RFC3339)
}

func formatFloatPtr(v *float64) string {
	if v == nil {
		return "—"
	}
	return strconv.FormatFloat(*v, 'f', 3, 64)
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test ./internal/report/ ./internal/model/`

Expected: PASS（无输出 gofmt/vet；`internal/report` 5 个顶层测试通过，全仓 Go 顶层 `--- PASS` 328 行）。

- [ ] **Step 5: 提交**

```bash
git add internal/model/report.go internal/report/report.go internal/report/report_test.go
git commit -m "feat: add capture report model and formatters"
```

---

### Task 2: 存储聚合与报告导出 API

**Files:**
- Create: `internal/store/report.go`
- Create: `internal/store/report_test.go`
- Create: `internal/api/report.go`
- Create: `internal/api/report_test.go`
- Modify: `internal/api/api.go`

**Interfaces:**
- Consumes: 任务 1 的 `model.CaptureReport` 与 `report.JSON`/`Markdown`/`HTML`/`FindingsCSV`/`IoCs`；既有 `Store` 查询方法（`GetCapture`/`ProtocolStats`/`LayerStats`/`ConversationStats`/`EndpointStats`/`HostStats`/`FlowReport`/`DNSReport`/`HTTPReport`/`TLSReport`/`CertificateReport`/`CredentialReport`/`FileReport`/`SecurityReport`/`Cases`/`Suppressions`/`StreamPackets`）与 API 辅助（`pathID`/`queryText`/`storeError`/`badRequest`/`writeJSON`/`writeError`/`exportSnaplen`）。
- Produces: `Store.CaptureReport(ctx, captureID) (*model.CaptureReport, error)`；`GET /api/v1/captures/{id}/report`；`GET /api/v1/captures/{id}/report/export?format=markdown|html|json|csv|ioc|pcap`。

先写失败测试并确认 RED，再实现存储聚合与 API 路由。

- [ ] **Step 1: 写失败测试**

`internal/store/report_test.go`（完整文件）：

```go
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

package store

import (
	"context"
	"errors"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
)

func TestCaptureReportStore(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, scanID := seedSecurityWorkflowCapture(t, s)
	if _, err := s.SetAlertTriage(ctx, c.ID, scanID, model.TriageConfirmed, "verified"); err != nil {
		t.Fatal(err)
	}
	created, err := s.CreateCase(ctx, c.ID, "Incident 1", "note", []string{scanID})
	if err != nil {
		t.Fatal(err)
	}
	sup, err := s.CreateSuppression(ctx, c.ID, "port_scan", "no-match", "noise")
	if err != nil {
		t.Fatal(err)
	}

	rep, err := s.CaptureReport(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rep.GeneratedAt.IsZero() || rep.Capture.ID != c.ID || rep.Capture.Name != "workflow" {
		t.Errorf("report header = %+v", rep)
	}
	if rep.Security.Total != 4 || len(rep.Security.Items) != 4 || rep.Security.Summary.Total != 4 ||
		rep.Security.Summary.Suppressed != 0 {
		t.Errorf("report security = total %d items %d summary %+v", rep.Security.Total, len(rep.Security.Items), rep.Security.Summary)
	}
	var scan *model.Alert
	for i := range rep.Security.Items {
		if rep.Security.Items[i].ID == scanID {
			scan = &rep.Security.Items[i]
		}
	}
	if scan == nil || scan.Status != model.TriageConfirmed || scan.Note != "verified" {
		t.Errorf("report triaged alert = %+v", scan)
	}
	if len(rep.Cases) != 1 || rep.Cases[0].ID != created.ID || rep.Cases[0].Title != "Incident 1" {
		t.Errorf("report cases = %+v", rep.Cases)
	}
	if len(rep.Suppressions) != 1 || rep.Suppressions[0].ID != sup.ID || rep.Suppressions[0].Value != "no-match" {
		t.Errorf("report suppressions = %+v", rep.Suppressions)
	}
	if rep.Credentials.Total != 1 || len(rep.Credentials.Items) != 1 || rep.Credentials.Items[0].Username != "alice" {
		t.Errorf("report credentials = %+v", rep.Credentials)
	}
	if rep.Files.Total != 1 || len(rep.Files.Items) != 1 || rep.Files.Items[0].Filename != "payload.exe" {
		t.Errorf("report files = %+v", rep.Files)
	}
	if rep.Flows.Total == 0 || len(rep.Flows.Items) == 0 {
		t.Errorf("report flows = %+v", rep.Flows)
	}
	if rep.Endpoints.Total == 0 || len(rep.Endpoints.Items) == 0 || len(rep.Conversations) == 0 {
		t.Errorf("report traffic = endpoints %+v conversations %+v", rep.Endpoints, rep.Conversations)
	}
	if rep.DNS.Total != 0 || rep.HTTP.Total != 0 || rep.TLS.Total != 0 || rep.Certificates.Total != 0 {
		t.Errorf("report app should be empty = dns %d http %d tls %d certs %d",
			rep.DNS.Total, rep.HTTP.Total, rep.TLS.Total, rep.Certificates.Total)
	}

	empty := createCapture(t, s, "empty")
	emptyRep, err := s.CaptureReport(ctx, empty.ID)
	if err != nil {
		t.Fatal(err)
	}
	if emptyRep.Protocols == nil || emptyRep.Cases == nil || emptyRep.Suppressions == nil ||
		emptyRep.Security.Items == nil || emptyRep.Flows.Items == nil || emptyRep.Security.Assets == nil {
		t.Errorf("empty report has nil slices: %+v", emptyRep)
	}
	if _, err := s.CaptureReport(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture report error = %v, want ErrNotFound", err)
	}
}
```

`internal/api/report_test.go`（完整文件）：

```go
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
	if msg := string(invalid.body["error"]); !strings.Contains(msg, "want markdown, html, json, csv, ioc or pcap") {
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
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/store/ ./internal/api/`

Expected: FAIL（`internal/store` 编译失败：`s.CaptureReport undefined`；`internal/api` 新测试请求 `/report` 得到 404 而非 200）。

- [ ] **Step 3: 实现存储聚合与报告 API**

`internal/store/report.go`（完整文件）：

```go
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

package store

import (
	"context"
	"fmt"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

const (
	reportConversationLimit = 20
	reportEndpointLimit     = 20
	reportHostLimit         = 200
	reportFlowLimit         = 100
	reportAppLimit          = 100
	reportAlertLimit        = 1000
)

// CaptureReport assembles the cross-section analysis snapshot and exported report model of one capture.
func (s *Store) CaptureReport(ctx context.Context, captureID int64) (*model.CaptureReport, error) {
	capture, err := s.GetCapture(ctx, captureID)
	if err != nil {
		return nil, fmt.Errorf("capture report: %w", err)
	}
	protocols, err := s.ProtocolStats(ctx, captureID)
	if err != nil {
		return nil, fmt.Errorf("capture report protocols: %w", err)
	}
	layers, err := s.LayerStats(ctx, captureID)
	if err != nil {
		return nil, fmt.Errorf("capture report layers: %w", err)
	}
	conversations, err := s.ConversationStats(ctx, captureID, model.SortByBytes, reportConversationLimit)
	if err != nil {
		return nil, fmt.Errorf("capture report conversations: %w", err)
	}
	endpoints, err := s.EndpointStats(ctx, captureID, model.SortByBytes, reportEndpointLimit)
	if err != nil {
		return nil, fmt.Errorf("capture report endpoints: %w", err)
	}
	hosts, err := s.HostStats(ctx, captureID, reportHostLimit)
	if err != nil {
		return nil, fmt.Errorf("capture report hosts: %w", err)
	}
	flows, err := s.FlowReport(ctx, captureID, "all", model.FlowSortBytes, true, reportFlowLimit, 0)
	if err != nil {
		return nil, fmt.Errorf("capture report flows: %w", err)
	}
	dns, err := s.DNSReport(ctx, captureID, reportAppLimit, 0)
	if err != nil {
		return nil, fmt.Errorf("capture report dns: %w", err)
	}
	http, err := s.HTTPReport(ctx, captureID, reportAppLimit, 0)
	if err != nil {
		return nil, fmt.Errorf("capture report http: %w", err)
	}
	tls, err := s.TLSReport(ctx, captureID, reportAppLimit, 0)
	if err != nil {
		return nil, fmt.Errorf("capture report tls: %w", err)
	}
	certificates, err := s.CertificateReport(ctx, captureID, reportAppLimit, 0)
	if err != nil {
		return nil, fmt.Errorf("capture report certificates: %w", err)
	}
	credentials, err := s.CredentialReport(ctx, captureID, reportAppLimit, 0)
	if err != nil {
		return nil, fmt.Errorf("capture report credentials: %w", err)
	}
	files, err := s.FileReport(ctx, captureID, reportAppLimit, 0)
	if err != nil {
		return nil, fmt.Errorf("capture report files: %w", err)
	}
	securityReport, err := s.SecurityReport(ctx, captureID, "all", "all", reportAlertLimit, 0)
	if err != nil {
		return nil, fmt.Errorf("capture report security: %w", err)
	}
	cases, err := s.Cases(ctx, captureID)
	if err != nil {
		return nil, fmt.Errorf("capture report cases: %w", err)
	}
	suppressions, err := s.Suppressions(ctx, captureID)
	if err != nil {
		return nil, fmt.Errorf("capture report suppressions: %w", err)
	}
	return &model.CaptureReport{
		GeneratedAt:   model.NewNanoTime(time.Now().UTC()),
		Capture:       *capture,
		Protocols:     protocols,
		Layers:        layers,
		Conversations: conversations,
		Endpoints:     endpoints,
		Hosts:         hosts,
		Flows:         *flows,
		DNS:           *dns,
		HTTP:          *http,
		TLS:           *tls,
		Certificates:  *certificates,
		Credentials:   *credentials,
		Files:         *files,
		Security:      *securityReport,
		Cases:         cases,
		Suppressions:  suppressions,
	}, nil
}
```

`internal/api/report.go`（完整文件）：

```go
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
	"markdown": {suffix: "-report.md", contentType: "text/markdown; charset=utf-8"},
	"html":     {suffix: "-report.html", contentType: "text/html; charset=utf-8"},
	"json":     {suffix: "-report.json", contentType: "application/json; charset=utf-8"},
	"csv":      {suffix: "-findings.csv", contentType: "text/csv; charset=utf-8"},
	"ioc":      {suffix: "-iocs.txt", contentType: "text/plain; charset=utf-8"},
	"pcap":     {suffix: "-report.pcap", contentType: "application/vnd.tcpdump.pcap"},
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
		writeError(w, r, badRequest("invalid format %q: want markdown, html, json, csv, ioc or pcap", raw))
		return
	}
	capture, err := a.store.GetCapture(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	if format == "pcap" {
		a.exportReportPCAP(w, r, capture)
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
	}
	filename := "capture-" + strconv.FormatInt(captureID, 10) + spec.suffix
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", spec.contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (a *API) exportReportPCAP(w http.ResponseWriter, r *http.Request, capture *model.Capture) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", reportFormats["pcap"].contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="capture-`+strconv.FormatInt(capture.ID, 10)+`-report.pcap"`)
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
```

同步修改 `internal/api/api.go`，注册两个新 GET 路由并加入 405 `Allow` 表（完整文件如下）：

`internal/api/api.go`（完整文件）：

```go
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

	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/store"
)

type API struct {
	store  *store.Store
	ingest *ingest.Service
}

// New creates the JSON API backed by st; uploads and deletions go through the ingest service.
func New(st *store.Store, svc *ingest.Service) *API {
	return &API{store: st, ingest: svc}
}

// Routes returns the handler for the API tree. Every response under /api/, including 404 and 405, is JSON.
func (a *API) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", a.health)
	mux.HandleFunc("GET /api/v1/captures", a.listCaptures)
	mux.HandleFunc("POST /api/v1/captures", a.uploadCapture)
	mux.HandleFunc("GET /api/v1/captures/{id}", a.getCapture)
	mux.HandleFunc("DELETE /api/v1/captures/{id}", a.deleteCapture)
	mux.HandleFunc("GET /api/v1/captures/{id}/packets", a.listPackets)
	mux.HandleFunc("GET /api/v1/captures/{id}/packets/export", a.exportPackets)
	mux.HandleFunc("GET /api/v1/packets/{id}", a.getPacket)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/protocols", a.protocolStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/endpoints", a.endpointStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/conversations", a.conversationStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/timeline", a.timelineStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/protocol-timeline", a.protocolTimelineStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/lengths", a.lengthStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/tcp-events", a.tcpEventsStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/tcp-flags", a.tcpFlagsStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/layers", a.layerStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/traffic/conversations", a.trafficConversations)
	mux.HandleFunc("GET /api/v1/captures/{id}/traffic/endpoints", a.trafficEndpoints)
	mux.HandleFunc("GET /api/v1/captures/{id}/traffic/services", a.trafficServices)
	mux.HandleFunc("GET /api/v1/captures/{id}/traffic/topology", a.trafficTopology)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/dns", a.appDNS)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/http", a.appHTTP)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/tls", a.appTLS)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/certs", a.appCerts)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/certs/{sha}/download", a.appCertDownload)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/credentials", a.appCredentials)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/files", a.appFiles)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/files/{sha}/download", a.appFileDownload)
	mux.HandleFunc("GET /api/v1/captures/{id}/flows", a.flows)
	mux.HandleFunc("GET /api/v1/captures/{id}/flows/stream", a.flowStream)
	mux.HandleFunc("GET /api/v1/captures/{id}/hosts", a.hostStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/hosts/arp", a.hostARP)
	mux.HandleFunc("GET /api/v1/captures/{id}/hosts/dhcp", a.hostDHCP)
	mux.HandleFunc("GET /api/v1/captures/{id}/security", a.securityReport)
	mux.HandleFunc("PATCH /api/v1/captures/{id}/security/alerts/{alert_id}", a.securityAlertTriage)
	mux.HandleFunc("GET /api/v1/captures/{id}/security/suppressions", a.securitySuppressions)
	mux.HandleFunc("POST /api/v1/captures/{id}/security/suppressions", a.createSecuritySuppression)
	mux.HandleFunc("DELETE /api/v1/captures/{id}/security/suppressions/{sid}", a.deleteSecuritySuppression)
	mux.HandleFunc("GET /api/v1/captures/{id}/security/cases", a.securityCases)
	mux.HandleFunc("POST /api/v1/captures/{id}/security/cases", a.createSecurityCase)
	mux.HandleFunc("GET /api/v1/captures/{id}/security/cases/{case_id}", a.securityCase)
	mux.HandleFunc("DELETE /api/v1/captures/{id}/security/cases/{case_id}", a.deleteSecurityCase)
	mux.HandleFunc("GET /api/v1/captures/{id}/security/cases/{case_id}/export", a.exportSecurityCase)
	mux.HandleFunc("GET /api/v1/captures/{id}/security/audit", a.securityAudit)
	mux.HandleFunc("GET /api/v1/captures/{id}/report", a.captureReport)
	mux.HandleFunc("GET /api/v1/captures/{id}/report/export", a.exportReport)

	// Without a method-less twin, a wrong-method request would fall through to the catch-all 404.
	for path, allow := range map[string]string{
		"/api/v1/health":                                        "GET",
		"/api/v1/captures":                                      "GET, POST",
		"/api/v1/captures/{id}":                                 "GET, DELETE",
		"/api/v1/captures/{id}/packets":                         "GET",
		"/api/v1/captures/{id}/packets/export":                  "GET",
		"/api/v1/packets/{id}":                                  "GET",
		"/api/v1/captures/{id}/stats/protocols":                 "GET",
		"/api/v1/captures/{id}/stats/endpoints":                 "GET",
		"/api/v1/captures/{id}/stats/conversations":             "GET",
		"/api/v1/captures/{id}/stats/timeline":                  "GET",
		"/api/v1/captures/{id}/stats/protocol-timeline":         "GET",
		"/api/v1/captures/{id}/stats/lengths":                   "GET",
		"/api/v1/captures/{id}/stats/tcp-events":                "GET",
		"/api/v1/captures/{id}/stats/tcp-flags":                 "GET",
		"/api/v1/captures/{id}/stats/layers":                    "GET",
		"/api/v1/captures/{id}/traffic/conversations":           "GET",
		"/api/v1/captures/{id}/traffic/endpoints":               "GET",
		"/api/v1/captures/{id}/traffic/services":                "GET",
		"/api/v1/captures/{id}/traffic/topology":                "GET",
		"/api/v1/captures/{id}/app/dns":                         "GET",
		"/api/v1/captures/{id}/app/http":                        "GET",
		"/api/v1/captures/{id}/app/tls":                         "GET",
		"/api/v1/captures/{id}/app/certs":                       "GET",
		"/api/v1/captures/{id}/app/certs/{sha}/download":        "GET",
		"/api/v1/captures/{id}/app/credentials":                 "GET",
		"/api/v1/captures/{id}/app/files":                       "GET",
		"/api/v1/captures/{id}/app/files/{sha}/download":        "GET",
		"/api/v1/captures/{id}/flows":                           "GET",
		"/api/v1/captures/{id}/flows/stream":                    "GET",
		"/api/v1/captures/{id}/hosts":                           "GET",
		"/api/v1/captures/{id}/hosts/arp":                       "GET",
		"/api/v1/captures/{id}/hosts/dhcp":                      "GET",
		"/api/v1/captures/{id}/security":                        "GET",
		"/api/v1/captures/{id}/security/alerts/{alert_id}":      "PATCH",
		"/api/v1/captures/{id}/security/suppressions":           "GET, POST",
		"/api/v1/captures/{id}/security/suppressions/{sid}":     "DELETE",
		"/api/v1/captures/{id}/security/cases":                  "GET, POST",
		"/api/v1/captures/{id}/security/cases/{case_id}":        "GET, DELETE",
		"/api/v1/captures/{id}/security/cases/{case_id}/export": "GET",
		"/api/v1/captures/{id}/security/audit":                  "GET",
		"/api/v1/captures/{id}/report":                          "GET",
		"/api/v1/captures/{id}/report/export":                   "GET",
	} {
		mux.HandleFunc(path, methodNotAllowed(allow))
	}
	mux.HandleFunc("/api/", notFound)
	return chain(mux)
}

// chain applies the middleware every response passes through. Logging sits outside panic recovery so that a panicking request is still logged.
func chain(next http.Handler) http.Handler {
	return requestLogger(recoverPanics(next))
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test ./...`

Expected: PASS（无输出 gofmt/vet；全仓 Go 顶层 `--- PASS` 330 行）。

- [ ] **Step 5: 提交**

```bash
git add internal/store/report.go internal/store/report_test.go internal/api/report.go internal/api/report_test.go internal/api/api.go
git commit -m "feat: expose capture report API and export formats"
```

---

### Task 3: 前端报告类型、导出 API 与辅助函数

**Files:**
- Modify: `web/src/api/types.ts`
- Create: `web/src/api/report.ts`
- Create: `web/src/lib/report.ts`
- Test: `web/src/lib/report.test.ts`

**Interfaces:**
- Consumes: 任务 2 的 `GET /report` JSON 字段与 `/report/export?format=` 参数；既有 `apiGet` 与 `types.ts` 中全部报告子类型。
- Produces: TypeScript `CaptureReport`；`ReportFormat`、`getCaptureReport(captureId)`、`reportExportURL(captureId, format)`；`REPORT_FORMATS`、`reportFormatLabel(format)`。

先写失败测试并确认 RED，再补类型与辅助模块。

- [ ] **Step 1: 写失败测试**

`web/src/lib/report.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import { reportExportURL } from '../api/report';
import { REPORT_FORMATS, reportFormatLabel } from './report';

describe('report helpers', () => {
  it('lists every export format in the expected order', () => {
    expect(REPORT_FORMATS.map((item) => item.format)).toEqual([
      'markdown',
      'html',
      'json',
      'csv',
      'pcap',
      'ioc',
    ]);
    expect(REPORT_FORMATS.map((item) => item.label)).toEqual([
      '导出 Markdown',
      '导出 HTML',
      '导出 JSON',
      '导出 CSV',
      '导出 PCAP',
      '导出 IoC',
    ]);
    for (const item of REPORT_FORMATS) {
      expect(item.description.length).toBeGreaterThan(0);
    }
  });

  it('returns labels and falls back for unknown formats', () => {
    expect(reportFormatLabel('markdown')).toBe('导出 Markdown');
    expect(reportFormatLabel('ioc')).toBe('导出 IoC');
    expect(reportFormatLabel('pdf' as never)).toBe('pdf');
  });

  it('builds export URLs with the format query parameter', () => {
    expect(reportExportURL(12, 'markdown')).toBe('/api/v1/captures/12/report/export?format=markdown');
    expect(reportExportURL(3, 'pcap')).toBe('/api/v1/captures/3/report/export?format=pcap');
  });
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm test`

Expected: FAIL（无法解析 `../api/report` 或 `./report` 模块 / 测试失败）；此时尚未创建辅助模块。

- [ ] **Step 3: 实现类型、API 与辅助函数**

`web/src/api/types.ts`（完整文件）：

```ts
export type CaptureStatus = 'queued' | 'processing' | 'completed' | 'failed';

export interface ProtocolStat {
  name: string;
  packets: number;
  bytes: number;
}

export interface Capture {
  id: number;
  name: string;
  filename: string;
  status: CaptureStatus;
  error: string;
  size: number;
  sha256: string;
  format: string;
  link_type: number;
  link_type_name: string;
  packet_count: number;
  total_bytes: number;
  progress: number;
  duration_s: number;
  first_ts: string | null;
  last_ts: string | null;
  protocols: ProtocolStat[];
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface Page<T> {
  total: number;
  page: number;
  page_size: number;
  items: T[];
}

export interface Packet {
  id: number;
  capture_id: number;
  seq: number;
  timestamp: string;
  ts_ns: string;
  cap_len: number;
  wire_len: number;
  src: string;
  dst: string;
  src_mac: string;
  dst_mac: string;
  src_ip: string;
  dst_ip: string;
  src_port: number | null;
  dst_port: number | null;
  network: string;
  transport: string;
  protocol: string;
  info: string;
  layers: string[];
  tcp_flags: number;
  tcp_anomalies: number;
  payload_len: number;
  malformed: boolean;
  checksum_bad: boolean;
  service: string;
  app_flags: number;
  dns_qname: string;
  dns_qtype: string;
  http_method: string;
  http_host: string;
  http_uri: string;
  http_status: number;
  tls_sni: string;
  tls_version: string;
}

export interface TreeNode {
  name: string;
  abbr?: string;
  show?: string;
  field?: string;
  value?: string;
  offset: number;
  length: number;
  children?: TreeNode[];
}

export interface PacketDetail extends Packet {
  tree: TreeNode;
  raw_hex: string;
  raw_base64: string;
}

export interface EndpointStat {
  ip: string;
  packets: number;
  bytes: number;
  packets_tx: number;
  bytes_tx: number;
  packets_rx: number;
  bytes_rx: number;
}

export interface EndpointStats {
  total: number;
  items: EndpointStat[];
}

export interface ConversationStat {
  a: string;
  b: string;
  transport: string;
  packets: number;
  bytes: number;
  packets_ab: number;
  bytes_ab: number;
  packets_ba: number;
  bytes_ba: number;
}

export interface TimelineBucket {
  ts: string | null;
  packets: number;
  bytes: number;
}

export interface Timeline {
  start_ts: string | null;
  bucket_ns: number;
  items: TimelineBucket[];
}

export interface ErrorDetail {
  code: string;
  message: string;
}

export interface ErrorBody {
  error: ErrorDetail;
}

export interface LayerStat {
  parent: string;
  layer: string;
  packets: number;
  bytes: number;
}

export interface TrafficConversation {
  a: string;
  b: string;
  a_port: number | null;
  b_port: number | null;
  transport: string;
  packets: number;
  bytes: number;
  packets_ab: number;
  bytes_ab: number;
  packets_ba: number;
  bytes_ba: number;
  first_ts: string | null;
  last_ts: string | null;
  duration_s: number;
  rate_bps: number;
}

export interface TrafficConversations {
  total: number;
  items: TrafficConversation[];
}

export interface TrafficEndpoint {
  ip: string;
  packets: number;
  bytes: number;
  packets_tx: number;
  bytes_tx: number;
  packets_rx: number;
  bytes_rx: number;
  first_ts: string | null;
  last_ts: string | null;
  duration_s: number;
}

export interface TrafficEndpoints {
  total: number;
  items: TrafficEndpoint[];
}

export interface ServiceStat {
  transport: string;
  port: number;
  service: string;
  packets: number;
  bytes: number;
}

export interface LengthBucket {
  range: string;
  packets: number;
  bytes: number;
}

export interface LengthHistogram {
  items: LengthBucket[];
}

export interface ProtocolSeries {
  protocol: string;
  packets: number[];
  bytes: number[];
}

export interface ProtocolTimeline {
  start_ts: string | null;
  bucket_ns: number;
  bucket_count: number;
  series: ProtocolSeries[];
}

export interface TCPEventBucket {
  ts: string;
  syn: number;
  fin: number;
  rst: number;
  retrans: number;
  dup_ack: number;
  zero_window: number;
  gap: number;
}

export interface TCPEvents {
  start_ts: string | null;
  bucket_ns: number;
  items: TCPEventBucket[];
}

export interface TCPFlagStat {
  flags: number;
  packets: number;
  bytes: number;
}

export interface TopologyNode {
  ip: string;
  packets: number;
  bytes: number;
  kind: 'loopback' | 'multicast' | 'internal' | 'external';
  hostname: string;
  os_guess: string;
  ttl: number;
}

export interface TopologyEdge {
  a: string;
  b: string;
  packets: number;
  bytes: number;
}

export interface Topology {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  total_hosts: number;
}

export interface DNSTransaction {
  id: number;
  client_ip: string;
  server_ip: string;
  qname: string;
  qtype: string;
  rcode: string;
  answers: string[];
  query_seq: number;
  response_seq: number;
  query_ts: string | null;
  response_ts: string | null;
  latency_ms: number;
  responded: boolean;
}

export interface DNSSummary {
  queries: number;
  responses: number;
  matched: number;
  nxdomain: number;
  servfail: number;
  unanswered: number;
  orphans: number;
  avg_latency_ms: number;
}

export interface DNSReport {
  total: number;
  items: DNSTransaction[];
  summary: DNSSummary;
}

export interface HTTPTransaction {
  client_ip: string;
  client_port: number | null;
  server_ip: string;
  server_port: number | null;
  request_seq: number;
  response_seq: number;
  request_ts: string | null;
  response_ts: string | null;
  method: string;
  uri: string;
  version: string;
  host: string;
  status_code: number;
  reason: string;
  content_type: string;
  content_length: number;
  user_agent: string;
  request_body_len: number;
  response_body_len: number;
  duration_ms: number;
  responded: boolean;
}

export interface HTTPSummary {
  requests: number;
  responses: number;
  matched: number;
  incomplete: number;
  orphans: number;
  status_4xx: number;
  status_5xx: number;
  avg_duration_ms: number;
}

export interface HTTPReport {
  total: number;
  items: HTTPTransaction[];
  summary: HTTPSummary;
}

export interface TLSSession {
  client_ip: string;
  client_port: number | null;
  server_ip: string;
  server_port: number | null;
  sni: string;
  version: string;
  cipher: string;
  alpn: string;
  ja3: string;
  ja4: string;
  client_seq: number;
  server_seq: number;
  client_ts: string | null;
  server_ts: string | null;
  responded: boolean;
}

export interface TLSSummary {
  client_hellos: number;
  server_hellos: number;
  matched: number;
  incomplete: number;
  orphans: number;
  unique_sni: number;
  old_versions: number;
}

export interface TLSReport {
  total: number;
  items: TLSSession[];
  summary: TLSSummary;
}

export interface Certificate {
  sha256: string;
  seq: number;
  timestamp: string | null;
  subject: string;
  subject_cn: string;
  issuer: string;
  issuer_cn: string;
  serial: string;
  not_before: string | null;
  not_after: string | null;
  signature_algorithm: string;
  public_key_algorithm: string;
  key_bits: number;
  self_signed: boolean;
  sans: string[];
}

export interface CertificateReport {
  total: number;
  self_signed: number;
  items: Certificate[];
}

export interface CredentialInfo {
  seq: number;
  timestamp: string | null;
  src_ip: string;
  dst_ip: string;
  src_port: number | null;
  dst_port: number | null;
  source: string;
  username: string;
  password: string;
  token: string;
  detail: string;
}

export interface CredentialReport {
  total: number;
  with_password: number;
  with_token: number;
  items: CredentialInfo[];
}

export interface FileInfo {
  seq: number;
  timestamp: string | null;
  source: string;
  filename: string;
  content_type: string;
  size: number;
  sha256: string;
  magic: string;
}

export interface FileReport {
  total: number;
  total_bytes: number;
  items: FileInfo[];
}

export interface Flow {
  transport: string;
  a_ip: string;
  a_port: number;
  b_ip: string;
  b_port: number;
  service: string;
  state: string;
  packets: number;
  bytes: number;
  packets_ab: number;
  bytes_ab: number;
  packets_ba: number;
  bytes_ba: number;
  first_ts: string | null;
  last_ts: string | null;
  duration_s: number;
  rate_bps: number;
  rtt_ms: number | null;
  retrans: number;
  dup_ack: number;
  zero_window: number;
  gap: number;
}

export interface FlowSummary {
  flows: number;
  tcp: number;
  udp: number;
  established: number;
  retrans: number;
  avg_rtt_ms: number;
}

export interface FlowReport {
  total: number;
  items: Flow[];
  summary: FlowSummary;
}

export interface FlowStream {
  transport: string;
  a_ip: string;
  a_port: number;
  b_ip: string;
  b_port: number;
  direction: string;
  a_to_b: string;
  b_to_a: string;
  a_to_b_bytes: number;
  b_to_a_bytes: number;
  truncated: boolean;
}

export interface HostMAC {
  mac: string;
  vendor: string;
  packets: number;
}

export interface HostPort {
  transport: string;
  port: number;
  packets: number;
  bytes: number;
}

export interface HostStat {
  ip: string;
  packets: number;
  bytes: number;
  packets_tx: number;
  bytes_tx: number;
  packets_rx: number;
  bytes_rx: number;
  ttl: number;
  macs: HostMAC[];
  hostname: string;
  os_guess: string;
  ports: HostPort[];
  first_ts: string | null;
  last_ts: string | null;
}

export interface HostStats {
  total: number;
  items: HostStat[];
}

export interface ARPPair {
  ip: string;
  mac: string;
  vendor: string;
  packets: number;
  first_ts: string | null;
  last_ts: string | null;
}

export interface DHCPEvent {
  seq: number;
  timestamp: string;
  kind: string;
  mac: string;
  hostname: string;
  ip: string;
  vendor: string;
}

export interface SecurityEntity {
  kind: string;
  value: string;
}

export interface SecurityAlert {
  id: string;
  rule_id: string;
  title: string;
  severity: string;
  category: string;
  description: string;
  remediation: string;
  technique: string;
  technique_name: string;
  tactic: string;
  kill_chain: string;
  entities: SecurityEntity[];
  evidence_seq: number;
  filter: string;
  count: number;
  status: string;
  note: string;
  first_ts: string | null;
  last_ts: string | null;
}

export interface AssetRisk {
  asset: string;
  kind: string;
  score: number;
  level: string;
  alerts: number;
  confidence: number;
  signals: string[];
  techniques: string[];
}

export interface IoC {
  value: string;
  kind: string;
  score: number;
  level: string;
  alerts: number;
  confidence: number;
  signals: string[];
  techniques: string[];
}

export interface SecuritySummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  assets: number;
  iocs: number;
  suppressed: number;
  kill_chain: Record<string, number>;
}

export interface SecurityReport {
  total: number;
  items: SecurityAlert[];
  summary: SecuritySummary;
  assets: AssetRisk[];
  iocs: IoC[];
}


export interface AlertTriage {
  alert_id: string;
  status: string;
  note: string;
  updated_at: string | null;
}

export interface Suppression {
  id: number;
  rule_id: string;
  value: string;
  note: string;
  created_at: string | null;
}

export interface Case {
  id: number;
  capture_id: number;
  title: string;
  note: string;
  alert_ids: string[];
  created_at: string | null;
  updated_at: string | null;
}

export interface CaseExport {
  case: Case;
  alerts: SecurityAlert[];
}

export interface AuditEvent {
  id: number;
  actor: string;
  action: string;
  target: string;
  detail: string;
  created_at: string | null;
}

export interface AuditReport {
  total: number;
  items: AuditEvent[];
}

export interface CaptureReport {
  generated_at: string;
  capture: Capture;
  protocols: ProtocolStat[];
  layers: LayerStat[];
  conversations: ConversationStat[];
  endpoints: EndpointStats;
  hosts: HostStats;
  flows: FlowReport;
  dns: DNSReport;
  http: HTTPReport;
  tls: TLSReport;
  certificates: CertificateReport;
  credentials: CredentialReport;
  files: FileReport;
  security: SecurityReport;
  cases: Case[];
  suppressions: Suppression[];
}
```

`web/src/api/report.ts`（完整文件）：

```ts
import { apiGet } from './client';
import type { CaptureReport } from './types';

export type ReportFormat = 'markdown' | 'html' | 'json' | 'csv' | 'ioc' | 'pcap';

export function getCaptureReport(captureId: number): Promise<CaptureReport> {
  return apiGet<CaptureReport>(`/api/v1/captures/${captureId}/report`);
}

export function reportExportURL(captureId: number, format: ReportFormat): string {
  const qs = new URLSearchParams({ format });
  return `/api/v1/captures/${captureId}/report/export?${qs.toString()}`;
}
```

`web/src/lib/report.ts`（完整文件）：

```ts
import type { ReportFormat } from '../api/report';

export interface ReportFormatOption {
  format: ReportFormat;
  label: string;
  description: string;
}

export const REPORT_FORMATS: ReportFormatOption[] = [
  { format: 'markdown', label: '导出 Markdown', description: '可读文本报告，适合粘贴到工单或笔记' },
  { format: 'html', label: '导出 HTML', description: '自包含离线 HTML 报告，可直接打印或另存为 PDF' },
  { format: 'json', label: '导出 JSON', description: '完整结构化分析数据，供外部系统消费' },
  { format: 'csv', label: '导出 CSV', description: '安全告警明细 CSV，每行一条告警' },
  { format: 'pcap', label: '导出 PCAP', description: '整次捕获的原始数据包（经典 pcap）' },
  { format: 'ioc', label: '导出 IoC', description: 'IoC 指标清单（制表符分隔文本）' },
];

export function reportFormatLabel(format: ReportFormat): string {
  return REPORT_FORMATS.find((item) => item.format === format)?.label ?? format;
}
```

- [ ] **Step 4: 运行检查确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build`

Expected: PASS（TypeScript 无错误；Vitest 19 个文件 76 个测试通过；构建成功）。

- [ ] **Step 5: 提交**

```bash
git add web/src/api/types.ts web/src/api/report.ts web/src/lib/report.ts web/src/lib/report.test.ts
git commit -m "feat: add report client types and export helpers"
```

---

### Task 4: 分析报告页面、路由与 Playwright 验收

**Files:**
- Create: `web/src/pages/workspace/Report/index.tsx`
- Modify: `web/src/App.tsx`
- Modify: `web/src/pages/workspace/index.tsx`
- Test: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: 任务 3 的 `CaptureReport`/`getCaptureReport`/`reportExportURL`/`REPORT_FORMATS`；既有 `lib/format` 的 `formatBytes`/`formatCount`/`formatDuration`、`lib/security` 的 `severityLabel`/`severityColor`/`ruleLabel`/`triageStatusLabel`/`triageStatusColor`/`entityKindLabel`、`isActiveStatus`、`errorMessage`；e2e 夹具 `buildSecurityPcap()`。
- Produces: `/captures/:id/report` 页面与侧栏“报告 → 分析报告”；工作区活动→终态时失效 `['report']`；第 10 个 Playwright 验收。

先写验收测试并确认 RED（页面尚未实现），再实现页面、路由与导航。

- [ ] **Step 1: 写失败验收测试**

`web/e2e/acceptance.spec.ts`（完整文件）：

```ts
import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { buildCredsPcap, buildDemoPcap, buildExtendedPcap, buildFlowsPcap, buildHostsPcap, buildSecurityPcap, buildTLSPcap } from './fixtures';

test('upload, browse, link tree and hex, and delete a capture', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'acapa' })).toBeVisible();

  await page.locator('input[type="file"]').setInputFiles({
    name: 'not-a-capture.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('this is not a pcap file'),
  });
  await expect(page.locator('.ant-message')).toContainText('not-a-capture.txt');
  await expect(page.locator('.ant-message')).toContainText('失败');

  await page.locator('input[type="file"]').setInputFiles({
    name: 'demo.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildDemoPcap(105),
  });

  const row = page.locator('tr', { hasText: 'demo.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('105', { timeout: 15_000 });
  await expect(row).toContainText('DNS');

  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);
  await expect(page.getByText('TOP 会话')).toBeVisible();
  await expect(page.getByText('TOP 端点')).toBeVisible();
  await expect(page.locator('canvas')).toHaveCount(2);
  await expect(page.locator('.donut-legend')).toContainText('HTTP');

  await page.locator('.workspace-view-switch').getByText('数据包', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/packets$/);
  const rows = page.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(100);
  await expect(page.getByText('共 105 个包')).toBeVisible();

  await page.locator('.ant-pagination-next button').click();
  await expect(page).toHaveURL(/page=2/);
  await expect(rows).toHaveCount(5);

  await page.locator('.filter-bar .ant-select').click();
  await page.locator('.ant-select-item-option', { hasText: 'DNS' }).click();
  await page.keyboard.press('Escape');
  await page.getByRole('button', { name: '应用' }).click();
  await expect(page).toHaveURL(/protocols=DNS/);
  await expect(rows).toHaveCount(35);
  await expect(page.getByText('共 35 个包')).toBeVisible();

  await page.reload();
  await expect(rows).toHaveCount(35);
  await expect(page.getByText('共 35 个包')).toBeVisible();

  await page.getByRole('button', { name: '重置' }).click();
  await expect(rows).toHaveCount(100);
  await expect(page.getByText('共 105 个包')).toBeVisible();

  // Quick chips and the Wireshark-style display filter drive the same URL state.
  await page.getByRole('button', { name: 'TCP', exact: true }).click();
  await expect.poll(() => new URL(page.url()).searchParams.get('filter')).toBe('tcp');
  await expect(page.getByText('共 70 个包')).toBeVisible();
  await expect(rows).toHaveCount(70);

  await page.getByRole('button', { name: 'HTTP 请求', exact: true }).click();
  await expect.poll(() => new URL(page.url()).searchParams.get('filter')).toBe('http.request');
  await expect(page.getByText('共 35 个包')).toBeVisible();
  await expect(rows).toHaveCount(35);

  await page.getByRole('button', { name: '全部', exact: true }).click();
  await expect(page.getByText('共 105 个包')).toBeVisible();

  const filterInput = page.getByPlaceholder('显示过滤器，例如 tcp.port==443 && ip.addr==192.168.1.0/24');
  await filterInput.fill('tcp.port==8080');
  await filterInput.press('Enter');
  await expect.poll(() => new URL(page.url()).searchParams.get('filter')).toBe('tcp.port==8080');
  await expect(page.getByText('共 35 个包')).toBeVisible();
  await expect(rows).toHaveCount(35);

  await page.getByRole('button', { name: '重置' }).click();
  await expect(page.getByText('共 105 个包')).toBeVisible();

  // Clicking a column header sorts on the server; the tie-breaker keeps paging stable.
  await page.getByRole('columnheader', { name: /长度/ }).click();
  await expect(page).toHaveURL(/sort=length/);
  await expect(rows.first().locator('td').nth(7)).toHaveText('60');
  await page.getByRole('columnheader', { name: /长度/ }).click();
  await expect(page).toHaveURL(/order=desc/);
  await expect.poll(async () => Number(await rows.first().locator('td').nth(7).textContent())).toBeGreaterThan(
    Number(await rows.last().locator('td').nth(7).textContent()),
  );

  await page.getByRole('button', { name: '重置' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/packets$/);
  await expect(rows).toHaveCount(100);

  // Exports use the current filters in capture sequence order.
  await page.getByRole('button', { name: 'TCP', exact: true }).click();
  await expect(page.getByText('共 70 个包')).toBeVisible();
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    (async () => {
      await page.getByRole('button', { name: '导出结果' }).click();
      await page.getByText('导出 CSV', { exact: true }).click();
    })(),
  ]);
  expect(download.suggestedFilename()).toMatch(/^capture-\d+-packets\.csv$/);
  const csvText = await readFile((await download.path()) as string, 'utf8');
  expect(csvText).toContain('seq,time,src,src_port,dst,dst_port,protocol,length,info');
  expect(csvText.trim().split('\n')).toHaveLength(71);

  const [pcapDownload] = await Promise.all([
    page.waitForEvent('download'),
    (async () => {
      await page.getByRole('button', { name: '导出结果' }).click();
      await page.getByText('导出 PCAP', { exact: true }).click();
    })(),
  ]);
  expect(pcapDownload.suggestedFilename()).toMatch(/^capture-\d+-packets\.pcap$/);
  const pcapBytes = await readFile((await pcapDownload.path()) as string);
  expect(pcapBytes.length).toBeGreaterThan(24);

  await page.getByRole('button', { name: '重置' }).click();
  await expect(rows).toHaveCount(100);
  await expect(page.getByText('共 105 个包')).toBeVisible();

  await expect(rows.first().locator('td').nth(1)).toHaveText(/^0\.000000$/);
  await rows.first().click();
  await expect(page).toHaveURL(/packet=\d+/);
  const treePanel = page.locator('.tree-panel');
  const hexPanel = page.locator('.hex-panel');
  await expect(treePanel.locator('.tree-row').first()).toBeVisible();
  await expect(hexPanel.locator('.hex-byte').first()).toBeVisible();

  await page.locator('.table-toolbar').getByText('绝对时间', { exact: true }).click();
  await expect(rows.first().locator('td').nth(1)).toHaveText(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{6}$/);

  const ethernetRow = treePanel.locator('.tree-row', { hasText: 'Ethernet II:' }).first();
  await ethernetRow.hover();
  await expect.poll(async () => hexPanel.locator('.hex-byte.highlighted').count()).toBe(14);

  await treePanel.locator('.tree-row', { hasText: 'Destination:' }).first().click();
  await expect.poll(async () => hexPanel.locator('.hex-byte.highlighted').count()).toBe(6);
  await expect(treePanel.locator('.tree-row.selected')).toContainText('Destination:');

  await treePanel.locator('.tree-row', { hasText: 'Source:' }).first().click();
  await expect(treePanel.locator('.tree-row.selected')).toContainText('Source:');

  await hexPanel.locator('[data-hex-byte="0"]').click();
  await expect(treePanel.locator('.tree-row.selected')).toContainText('Destination:');

  await page.keyboard.press('ArrowDown');
  await expect(page).toHaveURL(/packet=2(?:&|$)/);

  // Traffic overview pages: hierarchy, conversations/endpoints, charts, topology.
  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('协议分层', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/layers$/);
  await expect(page.locator('.ant-card-head-title', { hasText: '协议分层' })).toBeVisible();
  const layerRows = page.locator('.packet-table tbody tr.ant-table-row');
  await expect(layerRows.first()).toBeVisible();
  await expect(page.locator('.packet-table')).toContainText('http');

  await nav.getByText('会话 / 端点', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/conversations$/);
  const convRows = page.locator('.packet-table tbody tr.ant-table-row');
  await expect(convRows).toHaveCount(3);
  await expect(page.locator('.packet-table')).toContainText('10.0.0.1');
  await convRows.first().click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 35 个包')).toBeVisible();

  await nav.getByText('会话 / 端点', { exact: true }).click();
  await page.getByRole('tab', { name: 'TCP 会话' }).click();
  await expect(convRows.first()).toBeVisible();
  await page.getByRole('tab', { name: 'IPv4 端点' }).click();
  await expect(page.locator('.packet-table')).toContainText('10.0.0.1');
  await page.getByRole('tab', { name: '服务端口' }).click();
  await expect(page.locator('.packet-table')).toContainText('http');

  await nav.getByText('图表', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/charts$/);
  for (const title of ['协议吞吐', '包长分布', 'TCP 事件', 'TCP 标志分布', 'TOP 服务端口']) {
    await expect(page.locator('.ant-card-head-title', { hasText: title })).toBeVisible();
  }
  await expect(page.locator('canvas')).toHaveCount(5, { timeout: 10_000 });
  await page.getByRole('button', { name: '对数坐标', exact: true }).click();
  await expect(page.locator('canvas')).toHaveCount(5, { timeout: 10_000 });
  await expect(page.locator('.ant-alert-error')).toHaveCount(0);
  await page.getByRole('button', { name: '对数坐标', exact: true }).click();
  await expect(page.locator('canvas')).toHaveCount(5, { timeout: 10_000 });

  await nav.getByText('拓扑', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/topology$/);
  await expect(page.locator('.topology-legend')).toContainText('内网');
  await expect(page.getByText(/显示主机/)).toBeVisible();
  await expect(page.locator('canvas')).toHaveCount(1, { timeout: 10_000 });

  // Application-layer views: DNS transactions and HTTP transactions.
  await nav.getByText('DNS 分析', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/dns$/);
  await expect(page.locator('.ant-card-head-title', { hasText: 'DNS 分析' })).toBeVisible();
  const appRows = page.locator('.packet-table tbody tr.ant-table-row');
  await expect(page.getByText('共 35 条')).toBeVisible();
  await expect(appRows).toHaveCount(35);
  await expect(page.locator('.packet-table')).toContainText('example.com');
  await appRows.first().click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 35 个包')).toBeVisible();

  await nav.getByText('HTTP 事务', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/http$/);
  await expect(page.locator('.ant-card-head-title', { hasText: 'HTTP 事务' })).toBeVisible();
  await expect(page.getByText('共 35 条')).toBeVisible();
  await expect(appRows).toHaveCount(35);
  await expect(page.locator('.packet-table')).toContainText('GET');
  await appRows.first().click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 1 个包')).toBeVisible();

  await nav.getByText('数据包', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/packets$/);
  await expect(page.getByText('共 105 个包')).toBeVisible();
  const brush = page.locator('.time-range-brush');
  await expect(brush).toBeVisible();
  const box = await brush.boundingBox();
  expect(box).not.toBeNull();
  if (!box) throw new Error('time range brush has no bounding box');
  await page.mouse.move(box.x + box.width * 0.2, box.y + box.height / 2);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width * 0.45, box.y + box.height / 2, { steps: 5 });
  await page.mouse.up();
  await expect.poll(() => new URL(page.url()).searchParams.get('from')).not.toBeNull();
  await expect.poll(() => new URL(page.url()).searchParams.get('to')).not.toBeNull();
  await expect(page.getByText('共 105 个包')).toHaveCount(0);
  const totalText = await page.locator('.ant-pagination-total-text').textContent();
  const filteredTotal = Number((totalText ?? '').replace(/[^0-9]/g, ''));
  expect(filteredTotal).toBeGreaterThan(0);
  expect(filteredTotal).toBeLessThan(105);
  await brush.dblclick();
  await expect.poll(() => new URL(page.url()).searchParams.get('from')).toBeNull();
  await expect.poll(() => new URL(page.url()).searchParams.get('to')).toBeNull();
  await expect(page.getByText('共 105 个包')).toBeVisible();

  await page.getByRole('link', { name: '← 返回列表' }).click();
  await expect(page).toHaveURL(/\/$/);
  const listRow = page.locator('tr', { hasText: 'demo.pcap' });
  await listRow.getByRole('button', { name: '删除' }).click();
  await page.locator('.ant-popconfirm').getByRole('button', { name: '删除' }).click();
  await expect(listRow).toHaveCount(0);
  await expect(page.getByText('还没有上传任何抓包文件')).toBeVisible();
});

test('TLS analysis and certificate download', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'tls.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildTLSPcap(),
  });
  const row = page.locator('tr', { hasText: 'tls.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('2', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('TLS / 证书', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/tls$/);
  const tlsCard = page.locator('.ant-card', { hasText: 'TLS 分析' });
  await expect(tlsCard.locator('.ant-card-head-title', { hasText: 'TLS 分析' })).toBeVisible();
  await expect(tlsCard.locator('.kpi-grid')).toContainText('匹配握手');
  await expect(tlsCard.locator('.packet-table tbody tr.ant-table-row')).toHaveCount(1);
  await expect(tlsCard.locator('.packet-table')).toContainText('example.com');
  await expect(tlsCard.locator('.packet-table')).toContainText('TLS 1.3');
  await expect(tlsCard.locator('.packet-table')).toContainText('0x1302');
  await expect(tlsCard.locator('.packet-table')).toContainText('h2');
  await expect(tlsCard.locator('.packet-table')).toContainText('匹配');

  const certCard = page.locator('.ant-card', { hasText: '证书' }).filter({ has: page.locator('.ant-card-head-title', { hasText: '证书' }) });
  await expect(certCard.locator('.packet-table tbody tr.ant-table-row')).toHaveCount(1);
  await expect(certCard.locator('.packet-table')).toContainText('example.com');
  await expect(certCard.locator('.packet-table')).toContainText('ECDSA');
  await expect(certCard.locator('.packet-table')).toContainText('自签');

  const [download] = await Promise.all([
    page.waitForEvent('download'),
    certCard.getByRole('link', { name: '下载' }).click(),
  ]);
  expect(download.suggestedFilename()).toMatch(/^capture-\d+-cert-[0-9a-f]{64}\.der$/);
  const bytes = await readFile((await download.path()) as string);
  expect(bytes.length).toBeGreaterThan(200);

  await tlsCard.locator('.packet-table tbody tr.ant-table-row').click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 2 个包')).toBeVisible();

  await nav.getByText('TLS / 证书', { exact: true }).click();
  await expect(tlsCard.locator('.packet-table tbody tr.ant-table-row')).toHaveCount(1);
});

test('extract plaintext credentials and files', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'creds.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildCredsPcap(),
  });
  const row = page.locator('tr', { hasText: 'creds.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('4', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('明文凭据', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/credentials$/);
  const credCard = page.locator('.ant-card', { hasText: '明文凭据' });
  await expect(credCard.locator('.ant-card-head-title', { hasText: '明文凭据' })).toBeVisible();
  await expect(credCard.locator('.kpi-grid')).toContainText('凭据总数');
  await expect(credCard.locator('.kpi-grid')).toContainText('含密码');
  await expect(credCard.locator('.kpi-grid')).toContainText('含令牌');
  const credRows = credCard.locator('.packet-table tbody tr.ant-table-row');
  await expect(credRows).toHaveCount(6);
  await expect(page.getByText('共 6 条')).toBeVisible();
  await expect(credCard.locator('.packet-table')).toContainText('HTTP Bearer');
  await expect(credCard.locator('.packet-table')).toContainText('tok-123');
  await expect(credCard.locator('.packet-table')).toContainText('HTTP 表单');
  await expect(credCard.locator('.packet-table')).toContainText('alice');
  await expect(credCard.locator('.packet-table')).toContainText('secret');
  await expect(credCard.locator('.packet-table')).toContainText('HTTP Set-Cookie');
  await expect(credCard.locator('.packet-table')).toContainText('FTP');
  await expect(credCard.locator('.packet-table')).toContainText('bob');
  await expect(credCard.locator('.packet-table')).toContainText('hunter2');

  // Response credentials orient client/server by direction: Set-Cookie packet is server -> client.
  const setCookieRow = credRows.filter({ hasText: 'HTTP Set-Cookie' });
  await expect(setCookieRow.locator('td').nth(2)).toContainText('10.0.0.1:40000');
  await expect(setCookieRow.locator('td').nth(3)).toContainText('10.0.0.2:80');

  await credRows.first().click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 2 个包')).toBeVisible();

  await nav.getByText('明文凭据', { exact: true }).click();
  await expect(credCard.locator('.packet-table tbody tr.ant-table-row')).toHaveCount(6);
  await credRows.filter({ hasText: 'FTP' }).click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 1 个包')).toBeVisible();

  await nav.getByText('明文凭据', { exact: true }).click();
  await expect(credCard.locator('.packet-table tbody tr.ant-table-row')).toHaveCount(6);
  await nav.getByText('提取的文件', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/files$/);
  const fileCard = page.locator('.ant-card', { hasText: '提取的文件' });
  await expect(fileCard.locator('.ant-card-head-title', { hasText: '提取的文件' })).toBeVisible();
  await expect(fileCard.locator('.packet-table tbody tr.ant-table-row')).toHaveCount(1);
  await expect(page.getByText('共 1 条')).toBeVisible();
  await expect(fileCard.locator('.packet-table')).toContainText('secret.txt');
  await expect(fileCard.locator('.packet-table')).toContainText('text/plain');
  await expect(fileCard.locator('.packet-table')).toContainText('11 B');
  await expect(fileCard.locator('.packet-table')).toContainText('text/plain; charset=utf-8');

  const [download] = await Promise.all([
    page.waitForEvent('download'),
    fileCard.getByRole('link', { name: '下载' }).click(),
  ]);
  expect(download.suggestedFilename()).toMatch(/^capture-\d+-file-[0-9a-f]{64}-secret\.txt$/);
  const bytes = await readFile((await download.path()) as string, 'utf8');
  expect(bytes).toBe('hello world');

  // The TCP-only capture has no UDP flows; the transport tabs must stay usable on an empty result.
  await nav.getByText('流分析', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/flows$/);
  const flowCard = page.locator('.ant-card', { hasText: 'TCP/UDP 流' });
  const flowRows = flowCard.locator('.packet-table tbody tr.ant-table-row');
  await expect(flowRows.first()).toBeVisible();
  await flowCard.getByRole('tab', { name: 'UDP', exact: true }).click();
  await expect(flowCard.getByText('暂无流数据')).toBeVisible();
  await expect(flowCard.getByRole('tab', { name: '全部', exact: true })).toBeVisible();
  await flowCard.getByRole('tab', { name: '全部', exact: true }).click();
  await expect(flowRows.first()).toBeVisible();
});

test('analyze flows and follow stream', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'flows.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildFlowsPcap(),
  });
  const row = page.locator('tr', { hasText: 'flows.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('7', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('流分析', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/flows$/);
  const flowCard = page.locator('.ant-card', { hasText: 'TCP/UDP 流' });
  await expect(flowCard.locator('.ant-card-head-title', { hasText: 'TCP/UDP 流' })).toBeVisible();
  await expect(flowCard.locator('.kpi-grid')).toContainText('流总数');
  await expect(flowCard.locator('.kpi-grid')).toContainText('重传包');
  await expect(flowCard.locator('.kpi-grid')).toContainText('平均 RTT');
  const rows = flowCard.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(2);
  await expect(flowCard.locator('.packet-table')).toContainText('ESTABLISHED');
  await expect(flowCard.locator('.packet-table')).toContainText('10.0.0.1:40000');
  await expect(flowCard.locator('.packet-table')).toContainText('10.0.0.2:80');
  await expect(flowCard.locator('.packet-table')).toContainText('5.0 ms');
  await expect(flowCard.locator('.packet-table')).toContainText('UDP');

  await rows.filter({ hasText: 'ESTABLISHED' }).click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 6 个包')).toBeVisible();

  await nav.getByText('流分析', { exact: true }).click();
  await expect(rows).toHaveCount(2);
  await rows.filter({ hasText: 'ESTABLISHED' }).getByRole('button', { name: '追踪流' }).click();
  const drawer = page.getByRole('dialog');
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText('追踪流');
  await expect(drawer).toContainText('hello');
  await expect(drawer).toContainText('world');
  await expect(drawer).toContainText('6 B');
  await expect(drawer).toContainText('5 B');
  await drawer.getByRole('tab', { name: 'B → A' }).click();
  await expect(drawer.getByRole('tabpanel')).toContainText('world');
  await expect(drawer.getByRole('tabpanel')).not.toContainText('hello');
  await drawer.getByRole('button', { name: '关闭' }).click();
  await expect(drawer).toHaveCount(0);

  await rows.filter({ hasText: 'UDP' }).getByRole('button', { name: '追踪流' }).click();
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText('datagram');
});


test('inventory hosts, ARP bindings and DHCP events', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'hosts.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildHostsPcap(),
  });
  const row = page.locator('tr', { hasText: 'hosts.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('5', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('主机清单', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/hosts$/);
  const card = page.locator('.ant-card', { hasText: '主机清单与取证' });
  await expect(card.locator('.ant-card-head-title', { hasText: '主机清单与取证' })).toBeVisible();
  await expect(card.locator('.kpi-grid')).toContainText('主机总数');
  await expect(card.locator('.kpi-grid')).toContainText('ARP 绑定');
  await expect(card.locator('.kpi-grid')).toContainText('DHCP 事件');

  let panel = card.getByRole('tabpanel');
  let rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(4);
  await expect(panel.locator('.packet-table')).toContainText('10.0.0.1');
  await expect(panel.locator('.packet-table')).toContainText('alice-laptop');
  await expect(panel.locator('.packet-table')).toContainText('Raspberry Pi Foundation');
  await expect(panel.locator('.packet-table')).toContainText('UDP/9000');

  const search = panel.getByPlaceholder('搜索 IP、主机名、操作系统、厂商、MAC 或端口');
  await search.fill('10.0.0.1');
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText('alice-laptop');
  await search.fill('no-such-host');
  await expect(panel.getByText('没有匹配的主机')).toBeVisible();
  await search.fill('');
  await expect(rows).toHaveCount(4);

  await rows.filter({ hasText: '10.0.0.1' }).click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 3 个包')).toBeVisible();

  await nav.getByText('主机清单', { exact: true }).click();
  await expect(rows).toHaveCount(4);
  await card.getByRole('tab', { name: 'ARP 绑定' }).click();
  panel = card.getByRole('tabpanel');
  rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(2);
  await expect(panel.locator('.packet-table')).toContainText('10.0.0.1');
  await expect(panel.locator('.packet-table')).toContainText('b8:27:eb:11:22:33');
  await expect(panel.locator('.packet-table')).toContainText('Raspberry Pi Foundation');
  await expect(panel.locator('.packet-table')).toContainText('10.0.0.2');
  await rows.filter({ hasText: '10.0.0.1' }).click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 3 个包')).toBeVisible();

  await nav.getByText('主机清单', { exact: true }).click();
  await expect(rows).toHaveCount(4);
  await card.getByRole('tab', { name: 'DHCP 事件' }).click();
  panel = card.getByRole('tabpanel');
  rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(2);
  await expect(panel.locator('.packet-table')).toContainText('发现');
  await expect(panel.locator('.packet-table')).toContainText('提供');
  await expect(panel.locator('.packet-table')).toContainText('alice-laptop');
  await expect(panel.locator('.packet-table')).toContainText('MSFT 5.0');
  await expect(panel.locator('.packet-table')).toContainText('10.0.0.50');
  await rows.filter({ hasText: '发现' }).click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 2 个包')).toBeVisible();
});


test('diagnose security findings and triage posture', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'security.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildSecurityPcap(),
  });
  const row = page.locator('tr', { hasText: 'security.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('20', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('态势研判', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/security$/);
  const card = page.locator('.ant-card', { hasText: '安全分析与态势研判' });
  await expect(card.locator('.ant-card-head-title', { hasText: '安全分析与态势研判' })).toBeVisible();
  await expect(card.locator('.kpi-grid')).toContainText('告警总数');
  await expect(card.locator('.kpi-grid')).toContainText('资产风险');
  await expect(card.locator('.kpi-grid')).toContainText('威胁指标');
  await expect(card.locator('.kill-chain-strip')).toContainText('命令与控制');
  await expect(card.locator('.kill-chain-strip')).toContainText('凭据访问');

  let panel = card.getByRole('tabpanel');
  let rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(9);
  await expect(panel.locator('.packet-table')).toContainText('ARP 欺骗嫌疑');
  await expect(panel.locator('.packet-table')).toContainText('端口扫描嫌疑');
  await expect(panel.locator('.packet-table')).toContainText('T1046 Network Service Discovery');
  await expect(panel.locator('.packet-table')).toContainText('严重');
  await expect(panel.locator('.packet-table')).toContainText('高危');

  const filters = card.locator('.security-filters');
  await filters.locator('.ant-select').nth(0).click();
  await page.locator('.ant-select-item-option', { hasText: '严重' }).click();
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText('ARP 欺骗嫌疑');

  await filters.locator('.ant-select').nth(0).click();
  await page.locator('.ant-select-item-option', { hasText: '低危' }).click();
  await expect(rows).toHaveCount(0);
  await expect(panel.getByText('暂无告警数据')).toBeVisible();
  await expect(filters).toBeVisible();

  await filters.locator('.ant-select').nth(0).click();
  await page.locator('.ant-select-item-option', { hasText: '全部级别' }).click();
  await expect(rows).toHaveCount(9);
  await rows.filter({ hasText: 'ARP 欺骗嫌疑' }).click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 2 个包')).toBeVisible();

  await nav.getByText('态势研判', { exact: true }).click();
  await expect(rows).toHaveCount(9);
  await card.getByRole('tab', { name: '资产风险榜' }).click();
  panel = card.getByRole('tabpanel');
  await expect(panel.locator('.packet-table')).toContainText('10.0.0.1');
  await expect(panel.locator('.packet-table')).toContainText('100');
  await expect(panel.locator('.packet-table')).toContainText('MAC');
  await expect(panel.locator('.packet-table')).toContainText('ARP 欺骗嫌疑');

  await card.getByRole('tab', { name: 'IoC 指标' }).click();
  panel = card.getByRole('tabpanel');
  await expect(panel.locator('.packet-table')).toContainText('payload.exe');
  await expect(panel.locator('.packet-table')).toContainText('文件');
  await expect(panel.locator('.packet-table')).toContainText('T1105');
});

test('triage alerts and manage suppression rules', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'workflow.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildSecurityPcap(),
  });
  const row = page.locator('tr', { hasText: 'workflow.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('20', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('态势研判', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/security$/);
  const card = page.locator('.ant-card', { hasText: '安全分析与态势研判' });
  let panel = card.getByRole('tabpanel');
  let rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(9);

  await rows.filter({ hasText: 'dga_domain' }).getByRole('button', { name: '研判' }).click();
  const drawer = page.getByRole('dialog');
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText('疑似 DGA 域名');
  await drawer.locator('.ant-select').click();
  await page.locator('.ant-select-item-option', { hasText: '已确认' }).click();
  await drawer.getByPlaceholder('研判备注（可选）').fill('confirmed in review');
  await drawer.getByRole('button', { name: '保存研判' }).click();
  await expect(drawer).toHaveCount(0);
  await expect(rows.filter({ hasText: 'dga_domain' })).toContainText('已确认');

  await page.reload();
  await expect(page).toHaveURL(/\/captures\/\d+\/security$/);
  panel = card.getByRole('tabpanel');
  rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(9);
  await expect(rows.filter({ hasText: 'dga_domain' })).toContainText('已确认');

  await card.getByRole('tab', { name: '抑制规则' }).click();
  panel = card.getByRole('tabpanel');
  await expect(panel.getByText('暂无抑制规则')).toBeVisible();
  const form = panel.locator('.suppression-form');
  await form.locator('.ant-select').click();
  await page.locator('.ant-select-item-option', { hasText: '疑似 DGA 域名' }).click();
  await form.getByPlaceholder('抑制备注（可选）').fill('known test noise');
  await form.getByRole('button', { name: '添加抑制' }).click();
  let supRows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(supRows).toHaveCount(1);
  await expect(panel.locator('.packet-table')).toContainText('疑似 DGA 域名');
  await expect(panel.locator('.packet-table')).toContainText('known test noise');

  await card.getByRole('tab', { name: '告警队列' }).click();
  panel = card.getByRole('tabpanel');
  rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(8);
  await expect(panel.locator('.packet-table')).not.toContainText('dga_domain');
  await expect(card.locator('.kpi-grid')).toContainText('已抑制');
  await expect(card.locator('.kpi-card', { hasText: '已抑制' })).toContainText('1');

  await card.getByRole('tab', { name: '抑制规则' }).click();
  panel = card.getByRole('tabpanel');
  supRows = panel.locator('.packet-table tbody tr.ant-table-row');
  await supRows.filter({ hasText: '疑似 DGA 域名' }).getByRole('button', { name: '删除' }).click();
  await page.locator('.ant-popconfirm').getByRole('button', { name: '删除' }).click();
  await expect(panel.getByText('暂无抑制规则')).toBeVisible();

  await card.getByRole('tab', { name: '告警队列' }).click();
  panel = card.getByRole('tabpanel');
  rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(9);
  await expect(card.locator('.kpi-card', { hasText: '已抑制' })).toContainText('0');
  await expect(rows.filter({ hasText: 'dga_domain' })).toContainText('已确认');
});

test('export case evidence and audit actions', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'issue.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildSecurityPcap(),
  });
  const row = page.locator('tr', { hasText: 'issue.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('20', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('态势研判', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/security$/);
  const card = page.locator('.ant-card', { hasText: '安全分析与态势研判' });
  let panel = card.getByRole('tabpanel');
  let rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(9);

  await rows.filter({ hasText: 'ARP 欺骗嫌疑' }).getByRole('button', { name: '研判' }).click();
  const drawer = page.getByRole('dialog');
  await expect(drawer).toBeVisible();
  await drawer.locator('.ant-select').click();
  await page.locator('.ant-select-item-option', { hasText: '已确认' }).click();
  await drawer.getByPlaceholder('研判备注（可选）').fill('case evidence');
  await drawer.getByRole('button', { name: '保存研判' }).click();
  await expect(drawer).toHaveCount(0);
  await expect(rows.filter({ hasText: 'ARP 欺骗嫌疑' })).toContainText('已确认');

  await card.getByRole('tab', { name: '案件' }).click();
  panel = card.getByRole('tabpanel');
  await expect(panel.getByText('暂无案件')).toBeVisible();
  const caseForm = panel.locator('.case-form');
  await caseForm.getByPlaceholder('案件标题').fill('Incident-1');
  await caseForm.getByPlaceholder('案件备注（可选）').fill('investigate arp');
  await caseForm.locator('.ant-select').click();
  await page.locator('.ant-select-item-option', { hasText: 'ARP 欺骗嫌疑' }).click();
  await page.locator('.ant-select-item-option', { hasText: '端口扫描嫌疑' }).click();
  await page.keyboard.press('Escape');
  await caseForm.getByRole('button', { name: '创建案件' }).click();
  const caseRows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(caseRows).toHaveCount(1);
  await expect(panel.locator('.packet-table')).toContainText('Incident-1');
  await expect(panel.locator('.packet-table')).toContainText('investigate arp');

  const [mdDownload] = await Promise.all([
    page.waitForEvent('download'),
    panel.getByRole('link', { name: 'Markdown' }).click(),
  ]);
  expect(mdDownload.suggestedFilename()).toMatch(/^capture-\d+-case-\d+\.md$/);
  const md = await readFile((await mdDownload.path()) as string, 'utf8');
  expect(md).toContain('# Case: Incident-1');
  expect(md).toContain('ARP 欺骗嫌疑');
  expect(md).toContain('端口扫描嫌疑');
  expect(md).toContain('Status: confirmed');
  expect(md).toContain('Triage note: case evidence');

  const [jsonDownload] = await Promise.all([
    page.waitForEvent('download'),
    panel.getByRole('link', { name: 'JSON' }).click(),
  ]);
  expect(jsonDownload.suggestedFilename()).toMatch(/^capture-\d+-case-\d+\.json$/);
  const exported = JSON.parse(await readFile((await jsonDownload.path()) as string, 'utf8'));
  expect(exported.case.title).toBe('Incident-1');
  expect(exported.alerts).toHaveLength(2);
  const arpAlert = exported.alerts.find((alert: { rule_id: string }) => alert.rule_id === 'arp_spoof');
  expect(arpAlert).toBeDefined();
  expect(arpAlert?.status).toBe('confirmed');
  expect(arpAlert?.note).toBe('case evidence');

  await caseRows.getByRole('button', { name: '删除' }).click();
  await page.locator('.ant-popconfirm').getByRole('button', { name: '删除' }).click();
  await expect(panel.getByText('暂无案件')).toBeVisible();

  await card.getByRole('tab', { name: '审计日志' }).click();
  panel = card.getByRole('tabpanel');
  const auditRows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(auditRows.first()).toBeVisible();
  await expect(panel.locator('.packet-table')).toContainText('创建案件');
  await expect(panel.locator('.packet-table')).toContainText('删除案件');
  await expect(panel.locator('.packet-table')).toContainText('研判更新');
});

test('flag ICMP sweep and show confidence', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'extended.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildExtendedPcap(),
  });
  const row = page.locator('tr', { hasText: 'extended.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('5', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('态势研判', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/security$/);
  const card = page.locator('.ant-card', { hasText: '安全分析与态势研判' });
  let panel = card.getByRole('tabpanel');
  const rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText('ICMP 扫描嫌疑');
  await expect(rows.first()).toContainText('T1018');
  await expect(rows.first()).toContainText('中危');

  await card.getByRole('tab', { name: '资产风险榜' }).click();
  panel = card.getByRole('tabpanel');
  await expect(panel.locator('.packet-table')).toContainText('10.0.9.9');
  await expect(panel.locator('.packet-table')).toContainText('置信度');
  await expect(panel.locator('.packet-table')).toContainText('70%');

  await card.getByRole('tab', { name: 'IoC 指标' }).click();
  panel = card.getByRole('tabpanel');
  await expect(panel.locator('.packet-table')).toContainText('置信度');
  await expect(panel.locator('.packet-table')).toContainText('10.0.9.9');
  await expect(panel.locator('.packet-table')).toContainText('70%');
});

test('export analysis report in all formats', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'report.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildSecurityPcap(),
  });
  const row = page.locator('tr', { hasText: 'report.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('20', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('分析报告', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/report$/);
  await expect(page.locator('.ant-card-head-title', { hasText: '分析报告' })).toBeVisible();
  await expect(page.locator('.packet-table').first()).toContainText('ARP 欺骗嫌疑');
  await expect(page.locator('.packet-table').first()).toContainText('端口扫描嫌疑');
  await expect(page.locator('.kpi-card', { hasText: '告警' })).toContainText('9');

  const download = async (label: string) => {
    const [item] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('link', { name: label }).click(),
    ]);
    return item;
  };

  const markdown = await download('导出 Markdown');
  expect(markdown.suggestedFilename()).toMatch(/^capture-\d+-report\.md$/);
  const markdownText = await readFile((await markdown.path()) as string, 'utf8');
  expect(markdownText).toContain('# 流量分析报告：report.pcap');
  expect(markdownText).toContain('ARP 欺骗嫌疑');
  expect(markdownText).toContain('端口扫描嫌疑');
  expect(markdownText).toContain('明文凭据');

  const html = await download('导出 HTML');
  expect(html.suggestedFilename()).toMatch(/^capture-\d+-report\.html$/);
  const htmlText = await readFile((await html.path()) as string, 'utf8');
  expect(htmlText).toContain('<!DOCTYPE html>');
  expect(htmlText).toContain('report.pcap');
  expect(htmlText).toContain('ARP 欺骗嫌疑');

  const json = await download('导出 JSON');
  expect(json.suggestedFilename()).toMatch(/^capture-\d+-report\.json$/);
  const report = JSON.parse(await readFile((await json.path()) as string, 'utf8'));
  expect(report.capture.name).toBe('report.pcap');
  expect(report.security.summary.total).toBe(9);
  expect(report.security.items).toHaveLength(9);
  expect(report.files.total).toBe(1);
  expect(report.credentials.total).toBe(1);

  const csv = await download('导出 CSV');
  expect(csv.suggestedFilename()).toMatch(/^capture-\d+-findings\.csv$/);
  const csvText = await readFile((await csv.path()) as string, 'utf8');
  expect(csvText).toContain('severity,rule_id,title,status,category,technique,technique_name,tactic,kill_chain,evidence_seq,count,filter,entities,description,remediation,note');
  expect(csvText).toContain(',arp_spoof,');
  expect(csvText.trim().split('\n')).toHaveLength(10);

  const ioc = await download('导出 IoC');
  expect(ioc.suggestedFilename()).toMatch(/^capture-\d+-iocs\.txt$/);
  const iocText = await readFile((await ioc.path()) as string, 'utf8');
  expect(iocText).toContain('# IoC list for capture ');
  expect(iocText).toContain('report.pcap');
  expect(iocText).toContain('10.0.0.1');
  expect(iocText).toContain('payload.exe');

  const pcap = await download('导出 PCAP');
  expect(pcap.suggestedFilename()).toMatch(/^capture-\d+-report\.pcap$/);
  const pcapBytes = await readFile((await pcap.path()) as string);
  expect(pcapBytes.length).toBeGreaterThan(24);
});
```

- [ ] **Step 2: 运行验收确认 RED**

Run: `cd web && pnpm build && pnpm exec playwright test -g "export analysis report"`

Expected: FAIL（侧栏找不到“分析报告”，测试超时/断言失败）；此时页面尚未实现。

- [ ] **Step 3: 实现分析报告页、路由与导航**

`web/src/pages/workspace/Report/index.tsx`（完整文件）：

```tsx
import { Alert, Button, Card, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import { getCaptureReport, reportExportURL } from '../../../api/report';
import type {
  AssetRisk,
  Capture,
  Case,
  Flow,
  HostStat,
  IoC,
  ProtocolStat,
  SecurityAlert,
  Suppression,
} from '../../../api/types';
import { formatBytes, formatCount, formatDuration } from '../../../lib/format';
import { REPORT_FORMATS } from '../../../lib/report';
import {
  entityKindLabel,
  ruleLabel,
  severityColor,
  severityLabel,
  triageStatusColor,
  triageStatusLabel,
} from '../../../lib/security';

interface SummaryRow {
  key: string;
  label: string;
  value: string;
}

export default function Report() {
  const capture = useOutletContext<Capture>();
  const query = useQuery({
    queryKey: ['report', capture.id],
    queryFn: () => getCaptureReport(capture.id),
  });
  const data = query.data;

  const alertColumns: TableProps<SecurityAlert>['columns'] = [
    {
      title: '级别',
      key: 'severity',
      width: 80,
      render: (_, alert) => <Tag color={severityColor(alert.severity)}>{severityLabel(alert.severity)}</Tag>,
    },
    { title: '规则', key: 'rule', width: 150, render: (_, alert) => ruleLabel(alert.rule_id) },
    { title: '标题', key: 'title', ellipsis: true, render: (_, alert) => alert.title },
    {
      title: '状态',
      key: 'status',
      width: 90,
      render: (_, alert) => (
        <Tag color={triageStatusColor(alert.status)}>{triageStatusLabel(alert.status)}</Tag>
      ),
    },
    { title: 'ATT&CK', key: 'technique', width: 120, render: (_, alert) => alert.technique || '—' },
    {
      title: '证据包',
      key: 'evidence',
      width: 80,
      align: 'right',
      render: (_, alert) => <span className="mono">{alert.evidence_seq}</span>,
    },
    {
      title: '过滤器',
      key: 'filter',
      width: 240,
      ellipsis: true,
      render: (_, alert) => <span className="mono">{alert.filter || '—'}</span>,
    },
  ];

  const assetColumns: TableProps<AssetRisk>['columns'] = [
    { title: '资产', key: 'asset', render: (_, item) => <span className="mono">{item.asset}</span> },
    { title: '类型', key: 'kind', width: 80, render: (_, item) => entityKindLabel(item.kind) },
    { title: '分值', key: 'score', width: 80, align: 'right', render: (_, item) => <span className="mono">{item.score}</span> },
    {
      title: '等级',
      key: 'level',
      width: 90,
      render: (_, item) => <Tag color={severityColor(item.level)}>{severityLabel(item.level)}</Tag>,
    },
    {
      title: '置信度',
      key: 'confidence',
      width: 90,
      render: (_, item) => <span className="mono">{item.confidence}%</span>,
    },
    { title: '告警数', key: 'alerts', width: 80, align: 'right', render: (_, item) => <span className="mono">{item.alerts}</span> },
    { title: '技术', key: 'techniques', render: (_, item) => item.techniques.join(', ') || '—' },
  ];

  const iocColumns: TableProps<IoC>['columns'] = [
    { title: '指标', key: 'value', render: (_, item) => <span className="mono">{item.value}</span> },
    { title: '类型', key: 'kind', width: 80, render: (_, item) => entityKindLabel(item.kind) },
    { title: '分值', key: 'score', width: 80, align: 'right', render: (_, item) => <span className="mono">{item.score}</span> },
    {
      title: '等级',
      key: 'level',
      width: 90,
      render: (_, item) => <Tag color={severityColor(item.level)}>{severityLabel(item.level)}</Tag>,
    },
    {
      title: '置信度',
      key: 'confidence',
      width: 90,
      render: (_, item) => <span className="mono">{item.confidence}%</span>,
    },
    { title: '告警数', key: 'alerts', width: 80, align: 'right', render: (_, item) => <span className="mono">{item.alerts}</span> },
    { title: '技术', key: 'techniques', render: (_, item) => item.techniques.join(', ') || '—' },
  ];

  const protocolColumns: TableProps<ProtocolStat>['columns'] = [
    { title: '协议', key: 'name', render: (_, item) => item.name },
    { title: '包数', key: 'packets', align: 'right', render: (_, item) => <span className="mono">{formatCount(item.packets)}</span> },
    { title: '字节数', key: 'bytes', align: 'right', render: (_, item) => <span className="mono">{formatBytes(item.bytes)}</span> },
  ];

  const hostColumns: TableProps<HostStat>['columns'] = [
    { title: 'IP', key: 'ip', render: (_, host) => <span className="mono">{host.ip}</span> },
    { title: '主机名', key: 'hostname', render: (_, host) => host.hostname || '—' },
    { title: 'OS 猜测', key: 'os', render: (_, host) => host.os_guess || '—' },
    { title: '包数', key: 'packets', align: 'right', render: (_, host) => <span className="mono">{formatCount(host.packets)}</span> },
    { title: '字节数', key: 'bytes', align: 'right', render: (_, host) => <span className="mono">{formatBytes(host.bytes)}</span> },
  ];

  const flowColumns: TableProps<Flow>['columns'] = [
    { title: '传输', key: 'transport', width: 70, render: (_, flow) => flow.transport },
    {
      title: 'A',
      key: 'a',
      render: (_, flow) => <span className="mono">{flow.a_ip}:{flow.a_port}</span>,
    },
    {
      title: 'B',
      key: 'b',
      render: (_, flow) => <span className="mono">{flow.b_ip}:{flow.b_port}</span>,
    },
    { title: '服务', key: 'service', width: 90, render: (_, flow) => flow.service || '—' },
    { title: '状态', key: 'state', width: 120, render: (_, flow) => flow.state || '—' },
    { title: '包数', key: 'packets', width: 90, align: 'right', render: (_, flow) => <span className="mono">{formatCount(flow.packets)}</span> },
    { title: '字节数', key: 'bytes', width: 110, align: 'right', render: (_, flow) => <span className="mono">{formatBytes(flow.bytes)}</span> },
  ];

  const caseColumns: TableProps<Case>['columns'] = [
    { title: 'ID', key: 'id', width: 70, render: (_, item) => <span className="mono">{item.id}</span> },
    { title: '标题', key: 'title', render: (_, item) => item.title },
    {
      title: '关联告警数',
      key: 'alerts',
      width: 110,
      align: 'right',
      render: (_, item) => <span className="mono">{item.alert_ids.length}</span>,
    },
    { title: '备注', key: 'note', ellipsis: true, render: (_, item) => item.note || '—' },
  ];

  const suppressionColumns: TableProps<Suppression>['columns'] = [
    { title: 'ID', key: 'id', width: 70, render: (_, item) => <span className="mono">{item.id}</span> },
    { title: '规则', key: 'rule', render: (_, item) => ruleLabel(item.rule_id) },
    { title: '实体值', key: 'value', render: (_, item) => item.value || '全部实体' },
    { title: '备注', key: 'note', ellipsis: true, render: (_, item) => item.note || '—' },
  ];

  const summaryColumns: TableProps<SummaryRow>['columns'] = [
    { title: '项目', dataIndex: 'label', key: 'label' },
    { title: '数量', dataIndex: 'value', key: 'value', align: 'right', render: (value: string) => <span className="mono">{value}</span> },
  ];

  const staleErrorAlert = query.isError && data && (
    <Alert
      type="error"
      showIcon
      message="刷新报告失败"
      description={errorMessage(query.error)}
      style={{ marginBottom: 12 }}
    />
  );

  let body;
  if (query.isPending && !data) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (query.isError && !data) {
    body = (
      <Alert
        type="error"
        showIcon
        message="加载分析报告失败"
        description={errorMessage(query.error)}
        action={
          <Button size="small" onClick={() => query.refetch()}>
            重试
          </Button>
        }
      />
    );
  } else if (!data) {
    body = <Alert type="warning" showIcon message="暂无报告数据" />;
  } else {
    const summaryRows: SummaryRow[] = [
      { key: 'dns', label: 'DNS 事务', value: formatCount(data.dns.total) },
      { key: 'http', label: 'HTTP 事务', value: formatCount(data.http.total) },
      { key: 'tls', label: 'TLS 会话', value: formatCount(data.tls.total) },
      { key: 'certs', label: '证书', value: formatCount(data.certificates.total) },
      { key: 'credentials', label: '明文凭据', value: formatCount(data.credentials.total) },
      { key: 'files', label: '提取文件', value: formatCount(data.files.total) },
    ];
    body = (
      <>
        {staleErrorAlert}
        {isActiveStatus(capture.status) && (
          <Alert
            type="info"
            showIcon
            message="文件正在解析，报告数据可能不完整；解析完成后会自动刷新。"
            style={{ marginBottom: 12 }}
          />
        )}
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 16 }}>
          {REPORT_FORMATS.map((item) => (
            <Button key={item.format} href={reportExportURL(capture.id, item.format)} title={item.description}>
              {item.label}
            </Button>
          ))}
          <Button onClick={() => query.refetch()} loading={query.isFetching}>
            刷新
          </Button>
        </div>
        <div className="kpi-grid">
          <div className="kpi-card">
            <div className="kpi-label">数据包</div>
            <div className="kpi-value mono">{formatCount(data.capture.packet_count)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">字节数</div>
            <div className="kpi-value mono">{formatBytes(data.capture.total_bytes)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">时长</div>
            <div className="kpi-value mono">{formatDuration(data.capture.duration_s)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">告警</div>
            <div className="kpi-value mono">{formatCount(data.security.summary.total)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">资产</div>
            <div className="kpi-value mono">{formatCount(data.security.summary.assets)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">IoC</div>
            <div className="kpi-value mono">{formatCount(data.security.summary.iocs)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">明文凭据</div>
            <div className="kpi-value mono">{formatCount(data.credentials.total)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">提取文件</div>
            <div className="kpi-value mono">{formatCount(data.files.total)}</div>
          </div>
        </div>
        <Card size="small" title="安全态势" style={{ marginBottom: 12 }}>
          <Table<SecurityAlert>
            rowKey={(alert) => alert.id}
            size="small"
            className="packet-table"
            columns={alertColumns}
            dataSource={data.security.items}
            scroll={{ x: 1000 }}
            pagination={{
              pageSize: 20,
              showSizeChanger: false,
              showTotal: (total) => `共 ${formatCount(total)} 条`,
            }}
          />
        </Card>
        <Card size="small" title="资产风险与 IoC" style={{ marginBottom: 12 }}>
          <div className="page-subtitle" style={{ marginBottom: 8 }}>
            资产风险榜
          </div>
          <Table<AssetRisk>
            rowKey={(item) => `${item.kind}:${item.asset}`}
            size="small"
            className="packet-table"
            columns={assetColumns}
            dataSource={data.security.assets}
            scroll={{ x: 900 }}
            pagination={{
              pageSize: 10,
              showSizeChanger: false,
              showTotal: (total) => `共 ${formatCount(total)} 条`,
            }}
          />
          <div className="page-subtitle" style={{ margin: '16px 0 8px' }}>
            IoC 指标
          </div>
          <Table<IoC>
            rowKey={(item) => `${item.kind}:${item.value}`}
            size="small"
            className="packet-table"
            columns={iocColumns}
            dataSource={data.security.iocs}
            scroll={{ x: 900 }}
            pagination={{
              pageSize: 10,
              showSizeChanger: false,
              showTotal: (total) => `共 ${formatCount(total)} 条`,
            }}
          />
        </Card>
        <Card size="small" title="流量概览" style={{ marginBottom: 12 }}>
          <div className="page-subtitle" style={{ marginBottom: 8 }}>
            协议分布
          </div>
          <Table<ProtocolStat>
            rowKey={(item) => item.name}
            size="small"
            className="packet-table"
            columns={protocolColumns}
            dataSource={data.protocols}
            pagination={false}
            scroll={{ x: 600 }}
          />
          <div className="page-subtitle" style={{ margin: '16px 0 8px' }}>
            主机清单
          </div>
          <Table<HostStat>
            rowKey={(item) => item.ip}
            size="small"
            className="packet-table"
            columns={hostColumns}
            dataSource={data.hosts.items}
            pagination={false}
            scroll={{ x: 800 }}
          />
          <div className="page-subtitle" style={{ margin: '16px 0 8px' }}>
            流（按字节数降序）
          </div>
          <Table<Flow>
            rowKey={(item) => `${item.transport}:${item.a_ip}:${item.a_port}:${item.b_ip}:${item.b_port}`}
            size="small"
            className="packet-table"
            columns={flowColumns}
            dataSource={data.flows.items}
            pagination={false}
            scroll={{ x: 900 }}
          />
        </Card>
        <Card size="small" title="应用层摘要" style={{ marginBottom: 12 }}>
          <Table<SummaryRow>
            rowKey={(item) => item.key}
            size="small"
            columns={summaryColumns}
            dataSource={summaryRows}
            pagination={false}
          />
        </Card>
        <Card size="small" title="案件与抑制规则">
          <div className="page-subtitle" style={{ marginBottom: 8 }}>
            案件
          </div>
          <Table<Case>
            rowKey={(item) => item.id}
            size="small"
            className="packet-table"
            columns={caseColumns}
            dataSource={data.cases}
            pagination={false}
            scroll={{ x: 600 }}
          />
          <div className="page-subtitle" style={{ margin: '16px 0 8px' }}>
            抑制规则
          </div>
          <Table<Suppression>
            rowKey={(item) => item.id}
            size="small"
            className="packet-table"
            columns={suppressionColumns}
            dataSource={data.suppressions}
            pagination={false}
            scroll={{ x: 600 }}
          />
        </Card>
      </>
    );
  }

  return (
    <Card
      title="分析报告"
      extra={<span className="page-subtitle">汇总当前捕获的流量、应用层与安全研判结果；报告按需生成</span>}
    >
      {body}
    </Card>
  );
}
```

`web/src/App.tsx`（完整文件）：

```tsx
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { App as AntdApp, ConfigProvider, theme } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router';
import CapturesPage from './pages/CapturesPage';
import Workspace from './pages/workspace';
import AppCredentials from './pages/workspace/AppCredentials';
import AppDNS from './pages/workspace/AppDNS';
import AppFiles from './pages/workspace/AppFiles';
import AppHTTP from './pages/workspace/AppHTTP';
import AppTLS from './pages/workspace/AppTLS';
import Charts from './pages/workspace/Charts';
import Conversations from './pages/workspace/Conversations';
import Flows from './pages/workspace/Flows';
import Hosts from './pages/workspace/Hosts';
import Layers from './pages/workspace/Layers';
import Overview from './pages/workspace/Overview';
import Packets from './pages/workspace/Packets';
import Report from './pages/workspace/Report';
import Security from './pages/workspace/Security';
import Topology from './pages/workspace/Topology';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

export function App() {
  return (
    <ConfigProvider
      locale={zhCN}
      button={{ autoInsertSpace: false }}
      theme={{
        algorithm: theme.darkAlgorithm,
        token: {
          colorBgLayout: '#0f1216',
          colorBgContainer: '#161b22',
          colorBgElevated: '#1c222b',
          colorBorderSecondary: '#2a313a',
          colorText: '#c9d1d9',
          colorTextSecondary: '#8b949e',
          colorPrimary: '#3b82f6',
          borderRadius: 6,
        },
      }}
    >
      <AntdApp>
        <QueryClientProvider client={queryClient}>
          <BrowserRouter>
            <Routes>
              <Route path="/" element={<CapturesPage />} />
              <Route path="/captures/:id" element={<Workspace />}>
                <Route index element={<Navigate to="overview" replace />} />
                <Route path="overview" element={<Overview />} />
                <Route path="packets" element={<Packets />} />
                <Route path="layers" element={<Layers />} />
                <Route path="conversations" element={<Conversations />} />
                <Route path="flows" element={<Flows />} />
                <Route path="charts" element={<Charts />} />
                <Route path="topology" element={<Topology />} />
                <Route path="app/dns" element={<AppDNS />} />
                <Route path="app/http" element={<AppHTTP />} />
                <Route path="app/tls" element={<AppTLS />} />
                <Route path="app/credentials" element={<AppCredentials />} />
                <Route path="app/files" element={<AppFiles />} />
                <Route path="hosts" element={<Hosts />} />
                <Route path="security" element={<Security />} />
                <Route path="report" element={<Report />} />
              </Route>
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </BrowserRouter>
        </QueryClientProvider>
      </AntdApp>
    </ConfigProvider>
  );
}
```

`web/src/pages/workspace/index.tsx`（完整文件）：

```tsx
import { useEffect, useRef } from 'react';
import { Alert, Button, Progress, Spin, Tag } from 'antd';
import { useQueryClient } from '@tanstack/react-query';
import { Link, NavLink, Outlet, useNavigate, useParams } from 'react-router';
import { errorMessage } from '../../api/client';
import { isActiveCapture, useCapture } from '../../api/hooks';
import { formatBytes, formatCount, formatDuration } from '../../lib/format';

const NAV_SECTIONS: Array<{ title: string; items: Array<{ path: string; label: string }> }> = [
  { title: '概况', items: [{ path: 'overview', label: '总览' }] },
  {
    title: '流量',
    items: [
      { path: 'packets', label: '数据包' },
      { path: 'layers', label: '协议分层' },
      { path: 'conversations', label: '会话 / 端点' },
      { path: 'flows', label: '流分析' },
      { path: 'charts', label: '图表' },
      { path: 'topology', label: '拓扑' },
    ],
  },
  {
    title: '应用层',
    items: [
      { path: 'app/dns', label: 'DNS 分析' },
      { path: 'app/http', label: 'HTTP 事务' },
      { path: 'app/tls', label: 'TLS / 证书' },
      { path: 'app/credentials', label: '明文凭据' },
      { path: 'app/files', label: '提取的文件' },
    ],
  },
  { title: '安全', items: [{ path: 'security', label: '态势研判' }] },
  { title: '取证', items: [{ path: 'hosts', label: '主机清单' }] },
  { title: '报告', items: [{ path: 'report', label: '分析报告' }] },
];

export default function Workspace() {
  const params = useParams();
  const captureId = Number(params.id);
  const query = useCapture(captureId);
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const wasActive = useRef(false);
  const active = isActiveCapture(query.data);

  useEffect(() => {
    if (wasActive.current && !active && query.data) {
      queryClient.invalidateQueries({ queryKey: ['stats'] });
      queryClient.invalidateQueries({ queryKey: ['packets', captureId] });
      queryClient.invalidateQueries({ queryKey: ['traffic'] });
      queryClient.invalidateQueries({ queryKey: ['app'] });
      queryClient.invalidateQueries({ queryKey: ['hosts'] });
      queryClient.invalidateQueries({ queryKey: ['security'] });
      queryClient.invalidateQueries({ queryKey: ['report'] });
    }
    wasActive.current = active;
  }, [active, query.data, captureId, queryClient]);

  if (query.isPending) {
    return (
      <div className="page" style={{ textAlign: 'center', paddingTop: 64 }}>
        <Spin />
      </div>
    );
  }
  if (query.isError || !query.data) {
    return (
      <div className="page">
        <Alert
          type="error"
          showIcon
          message="无法加载文件"
          description={query.isError ? errorMessage(query.error) : '文件不存在'}
          action={
            <Button size="small" onClick={() => navigate('/')}>
              返回列表
            </Button>
          }
        />
      </div>
    );
  }
  const capture = query.data;
  const percent = Math.round(capture.progress * 100);

  return (
    <div className="page">
      <div className="workspace-shell">
        <aside className="workspace-sidebar">
          <Link to="/" className="workspace-back-link">
            ← 返回列表
          </Link>
          <div className="workspace-sidebar-title" title={capture.name}>
            {capture.name}
          </div>
          <nav className="workspace-view-switch">
            {NAV_SECTIONS.map((section) => (
              <div key={section.title}>
                <div className="nav-section">{section.title}</div>
                {section.items.map((item) => (
                  <NavLink
                    key={item.path}
                    to={`/captures/${captureId}/${item.path}`}
                    className={({ isActive }) =>
                      isActive ? 'workspace-nav-link active' : 'workspace-nav-link'
                    }
                  >
                    {item.label}
                  </NavLink>
                ))}
              </div>
            ))}
          </nav>
        </aside>
        <div className="workspace-main">
          <div className="workspace-top">
            <div className="workspace-title-row">
              <h4>{capture.name}</h4>
              {capture.status === 'failed' && <Tag color="error">失败</Tag>}
            </div>
            <div className="workspace-meta">
              <span>
                格式/链路层：<strong>{capture.format ? capture.format.toUpperCase() : '—'}</strong>
                {capture.link_type_name ? ` · ${capture.link_type_name}` : ''}
              </span>
              <span>
                数据包：<strong className="mono">{formatCount(capture.packet_count)}</strong>
              </span>
              <span>
                字节数：<strong className="mono">{formatBytes(capture.total_bytes)}</strong>
              </span>
              <span>
                时长：<strong className="mono">{formatDuration(capture.duration_s)}</strong>
              </span>
            </div>
            {capture.status === 'queued' && (
              <div className="progress-row">
                <Tag color="processing" style={{ marginInlineEnd: 0 }}>
                  排队中
                </Tag>
                <span className="progress-label">等待后台解析</span>
              </div>
            )}
            {capture.status === 'processing' && (
              <div className="progress-row">
                <Progress percent={percent} status="active" showInfo={false} />
                <span className="progress-label">
                  解析中 · {percent}% · 已入库 {formatCount(capture.packet_count)} 个包
                </span>
              </div>
            )}
            {capture.status === 'failed' && (
              <Alert
                type="error"
                showIcon
                message="解析失败"
                description={capture.error || '未知错误'}
                style={{ marginTop: 12 }}
              />
            )}
          </div>
          {active && (
            <div style={{ marginBottom: 12, color: '#8b949e', fontSize: 13 }}>
              文件正在解析，视图中的数据会随进度自动刷新。
            </div>
          )}
          <Outlet context={capture} />
        </div>
      </div>
    </div>
  );
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build && pnpm e2e`

Expected: PASS（TypeScript 无错误；Vitest 19 个文件 76 个测试通过；构建成功；Playwright 10 个验收通过，约 37 秒）。

- [ ] **Step 5: 提交**

```bash
git add web/src/pages/workspace/Report/index.tsx web/src/App.tsx web/src/pages/workspace/index.tsx web/e2e/acceptance.spec.ts
git commit -m "feat: add analysis report page and e2e export test"
```

---

## 执行后修订（2026-12-17）

按 Subagent-driven 方式在 worktree `app-report` 执行 4 个任务并 fast-forward 合并到本地 `main`。实现提交为 `e2434e0`（Task 1 报告模型与格式化渲染）、`d53f559`（Task 2 存储聚合与报告导出 API）、`2e611fe`（Task 3 前端类型/导出 API/辅助函数）、`2182415`（Task 4 分析报告页/路由与第 10 个 Playwright 验收），收尾修复 `e9e810b`（加固转义与导出校验测试）及 `59ead4a`（缩短 `csvGuard` 注释）。任务评审 Task 1–4 均 Spec Compliance PASS / Quality APPROVED；整分支终审结论 **READY TO MERGE**（无 Critical/Important，5 个 Minor），随后进行一轮小幅加固修复并经定向复审：5 项全部 ADDRESSED，无新增 Critical/Important。合并后 `main` 代码提交为 `59ead4a`。

### 最终验证（合并后 main，`59ead4a`）

- Go：`gofmt -l internal cmd` 无输出，`go vet ./...` 无输出，`go test -count=1 ./...` 全通过，顶层 `--- PASS` 333 行（起点 323；新增 5 个 report 单测、1 个 store 测试、1 个 API 测试及修复轮 3 个 report 测试）；`go.mod`、`go.sum`、`web/pnpm-lock.yaml`、`web/package.json` 未变化；无新增数据库迁移。
- 前端：`npx tsc --noEmit` 通过；`pnpm test` 19 个文件 76 个测试通过（起点 18 个文件 73 个测试）；`pnpm build` 成功；`pnpm e2e` 10 个 Playwright 验收通过（约 35.7 秒）。
- 任务评审：Task 1–4 均 Approved；终审 READY TO MERGE；修复轮定向复审通过。

### 裁决与修复记录

1. **终审 5 个 Minor 全部修复（`e9e810b` + `59ead4a`）**：
   - `mdInline` 先转义 `\` 为 `\\` 再转义 `|`，避免含 `\|` 的用户可控值破坏 Markdown 表格列；新增 `TestReportMarkdownEscapesBackslashBeforePipe` 覆盖元数据与告警标题。
   - `FindingsCSV` 增加 `csvGuard`：以 `=`、`+`、`-`、`@` 开头的字符串单元格前缀单引号 `'`，防止电子表格公式注入；表头不变；新增 `TestReportFindingsCSVFormulaGuard` 覆盖四种触发字符、正常单元格不变与表头稳定。
   - `exportReport` 校验格式后：仅 `pcap` 分支调用 `GetCapture` 并传入已验证的 `reportFormat` spec 给 `exportReportPCAP`（复用 `spec.suffix`/`spec.contentType`）；非 pcap 分支直接调用 `Store.CaptureReport`，消除重复捕获查询且保持 404 在写头前返回。
   - 测试补充：pcap 分支 `nosniff` 断言；大小写不敏感 `?format=MARKDOWN`；`TestReportIoCsOneLineFolding` 覆盖捕获名与 IoC 字段中的 tab/换行/CRLF 折叠与字段计数。
   - 移除 `TestReportHTML` 中无意义的 `"BODY"` 哨兵条目。
   - 定向复审：5 项全部 ADDRESSED，无新增 Critical/Important。
2. **接受的非阻塞 Minor / Declined-to-judge**：
   - 报告导出按钮仅在数据成功分支渲染（预览 GET 失败时只能重试，无法使用独立 `/report/export` 链接）；Report 组件无单独 Vitest 单测（由 Playwright 覆盖主路径）；按计划保持。
   - `csvGuard` 只检查首字节，前导空白/控制字符后接公式前缀（如 `" =1+1"`）未加固，记录为后续可选加固。
   - 流式 pcap 在发送 200 头后若读取失败只能记录日志（与既有 `/packets/export` 一致）；报告聚合 16 个查询未放入同一只读事务（按 spec 为实时聚合，页面解析中显示提示）；Top-N 无截断提示；新 GET 端点无鉴权/缓存头（与既有 API 一致且超鉴权范围）；Markdown 保留原始 `<script>`（计划仅要求换行/管道转义，HTML 已转义）；Unicode 行分隔符不折叠；既有 `/packets/export` 无 `nosniff` 未在本次改动范围。
3. **产物与清理**：worktree 的 `web/node_modules` 符号链接与构建/e2e 产物未入库，合并前已清理；合并后清理 worktree、分支、SDD 工作区与 `/tmp/acapa-plan19`。

### 明确阶段限制

见 spec §17.13.4：报告在请求时实时聚合既有事实表（无缓存/预计算），大捕获或活动捕获可能较慢；固定 Top-N 上限（会话/端点 20、主机 200、流 100、应用层各 100、告警 1000），案件/抑制全量；pcap 导出为整次捕获未过滤包（过滤导出仍用既有 `/packets/export`）；报告含凭据/文件元数据（不含文件原始字节），凭据文本沿用既有明文展示；无数据库迁移，旧捕获无需重解析即可生成报告；不包含工作区换文件、顶部吞吐缩略时间轴、帮助、中/英文切换、TLS 密钥导入/解密与 HTTP/2 明文还原（后续 6b/6c）。

### 下一阶段交接

阶段 6a 已交付 `model.CaptureReport`、`internal/report` 五种文本/结构化渲染、`Store.CaptureReport` 聚合、`/report` 与 `/report/export` 六种下载、前端“分析报告”页与第十个 Playwright 验收。下一步建议第 20 份计划实现阶段 6b：工作区换文件、顶部吞吐缩略时间轴、帮助页面、中/英文切换；再下一份计划 6c 实现 TLS 密钥导入与解密、HTTP/2 明文还原。
