# 案件管理、证据导出与审计追踪 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 PacketLens 阶段 5b-2：在告警研判与抑制规则之上增加案件管理（关联当前告警 ID）、实时证据导出（Markdown 与 JSON，含案件元数据、告警证据及最新研判状态/备注）与操作审计追踪（研判、抑制规则增删、案件创建/删除），并提供案件/导出/审计 API 与前端“案件”“审计日志”页签及第八个 Playwright 验收。

**Architecture:** 新增迁移 `008_cases.sql`（`capture_cases`、`capture_case_alerts`、`capture_audit_events`），重解析与删除级联清理；`model/security_case.go` 定义 `Case`/`CaseExport`/`AuditEvent`/`AuditReport`；`internal/security/case_export.go` 纯函数构建导出并按引擎顺序选择告警、渲染 Markdown；`Store` 新增 `Cases`/`Case`/`CreateCase`/`DeleteCase`/`CaseExport`/`AuditEvents` 并在既有 triage/抑制写操作同事务写入审计事件；`internal/api/security_case.go` 暴露案件 CRUD、导出下载与审计分页；前端扩展类型/API/标签辅助，在安全态势页增加案件表单/列表/下载/删除与审计日志页签，并补充第八个 Playwright 用例。

**Tech Stack:** Go 1.27.5、`modernc.org/sqlite` v1.64.0；React 19 + TypeScript + antd 6 + TanStack Query 5 + Vitest + Playwright。不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md` 第 17.11 节（阶段 5b-2），以及第 17.9/17.10 节既有安全引擎、研判/抑制契约与第 5、9、10、11、12 节。

**验证记录:** 计划写完后把本文档中的代码块原样抽出，在仓库外的临时副本按任务重放：每个任务的 RED 检查点按预期失败，GREEN 检查点通过；各任务结束时 Go 顶层 `--- PASS` 行数依次为 314、316、317、317、317（起点 312）；Vitest 在任务 4/5 均为 18 个文件 73 个通过；任务 5 的 Playwright 验收 8 个通过（约 34 秒）。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 17.11.1 `Case`/`CaseExport`/`AuditEvent`/`AuditReport` 类型、`BuildCaseExport` 选择/排序/triage 与 `FormatCaseMarkdown` | 任务 1 |
| 17.11.2 迁移 `008_cases.sql`、`StartCapture` 清理、triage/抑制/案件写操作审计、`Cases`/`Case`/`CreateCase`/`DeleteCase`/`CaseExport`/`AuditEvents` 与 schema 测试 | 任务 2 |
| 17.11.3 案件 GET/POST、案件 GET/DELETE、导出 Markdown/JSON 下载、审计分页及校验/404/405 | 任务 3 |
| 17.11.4 前端案件/审计类型、API 封装、审计动作标签/颜色与 Vitest | 任务 4 |
| 17.11.4 安全态势页“案件”与“审计日志”页签、创建/导出/删除与第八个 Playwright 验收、既有验收保留 | 任务 5 |

## Global Constraints

- 模块路径 `github.com/sre-zone/acapa`，Go 1.27.5；不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改；本阶段新增迁移 `008_cases.sql`。
- 新建 Go 文件以 `cmd/root.go` 顶部的 MIT 许可头开头（第 1–21 行，后跟空行）；本计划的 Go 新文件代码块已包含许可头。`web/` 下的文件不加许可头。
- Go 代码通过 `gofmt -l internal cmd`（无输出）与 `go vet ./...`；前端通过 `npx tsc --noEmit`、`pnpm test`、`pnpm build`，验收前构建前端再 `pnpm e2e`。
- 不改诊断规则语义与既有 `/security`、triage、抑制规则 API 契约；仅增量新增案件/导出/审计路由与方法表；错误结构保持 `{"error":{"code","message"}}`，数组为空返回 `[]`，缺失资源 404 `not_found`，参数非法 400 `bad_request`，错误方法 405 且带 `Allow`。
- SQL 仅使用固定表名/列名与参数绑定；事务内 `rows` 必须关闭并检查 `Err()`；工作流/案件/审计表随 `StartCapture` 重解析清空并随捕获删除级联；审计写入与对应写操作在同一事务中提交。
- 默认不写代码注释；只在原因不明显时写一行。提交信息用英文：`feat:`、`test:`、`fix:`；每次只 `git add` 任务里列出的文件。
- 每个任务结束时保持全仓测试通过；构建产物 `internal/webui/dist/` 与 `web/.e2e-data`、`web/test-results`、`web/tsconfig.tsbuildinfo` 不入库。

## Review Focus

以下是主流程测试不会自然覆盖、但很容易出错的输入或情形。每一条都在对应任务里补了测试。

1. **案件导出选择/顺序/渲染边界**：`BuildCaseExport` 按引擎告警顺序选择（不按 `AlertIDs` 输入顺序）、去重、跳过未知 ID、应用 triage 的 status/note、未命中保持 pending；`FormatCaseMarkdown` 含标题/捕获/数量/时间/备注/每条告警的级别、状态、triage 备注、ATT&CK、杀伤链、证据包、过滤器、实体，无告警输出 `_No alerts in this case._`。测试在任务 1 的 `TestSecurityCaseJSON` 与 `TestCaseExportSelectionAndMarkdown`。
2. **迁移/案件/审计事务与清理**：schema 测试版本 8 与表清单；`CreateCase` 校验标题/非空告警/未知告警 `ErrAlertNotFound`/去重保序/时间戳/`case.create` 审计；`DeleteCase` 缺失 `ErrNotFound`/关联级联/`case.delete` 审计；triage/抑制增删均写对应审计事件（target/detail）；`AuditEvents` 按 id DESC、分页/limit<=0/负 offset/缺失捕获；`StartCapture` 清空案件（含 link 级联）与审计，`DeleteCapture` 级联。测试在任务 2 的 `TestSecurityCaseAndAuditStore`、`TestSecurityCaseCascade` 与更新后的 `TestOpen*`。
3. **案件/导出/审计 API 契约**：POST 案件 64 KiB/单对象/标题≤200/备注≤2000/alert_ids 非空与 ID≤128、201/400/404；GET/DELETE 案件 200/204/400/404 与 405 `Allow: GET, DELETE`；导出默认 Markdown 与 `?format=json` 的 Content-Type/Content-Disposition/nosniff/正文内容、非法 format 400、缺失 404；审计参数校验与 405；导出 JSON 保留研判状态且告警按引擎顺序。测试在任务 3 的 `TestSecurityCaseAndAuditEndpoints`。
4. **前端辅助与页面交互**：审计动作标签/颜色空值、未知、原型键回退；案件表单校验（标题必填/至少一条告警）、多选告警选项、创建后失效 `['security']`、Markdown/JSON 下载链接、Popconfirm 删除、空/加载/错误/陈旧状态；审计表动作标签/对象/详情/操作者/截断总数显示；活动捕获轮询与终态失效；既有告警研判/抑制规则操作仍刷新审计。测试在任务 4 的 `securityCase.test.ts` 与任务 5 的第八个 Playwright 用例。
5. **真实入库与回归**：同一 20 帧 `buildSecurityPcap()` 经真实上传/解析后，研判 ARP 告警为已确认并写备注，创建含 ARP/端口扫描两条告警的案件；Markdown/JSON 下载内容包含案件标题/两条告警/研判状态与备注（文件名 `capture-<id>-case-<id>.md|.json`）；删除案件后空态；审计页签显示创建案件/删除案件/研判更新；既有 7 个 Playwright 用例（含安全态势与研判/抑制）全部保持通过。测试在任务 5 的 `web/e2e/acceptance.spec.ts`。

---

### Task 1: 案件/审计模型与导出渲染

**Files:**
- Create: `internal/model/security_case.go`
- Create: `internal/model/security_case_test.go`
- Create: `internal/security/case_export.go`
- Create: `internal/security/case_export_test.go`

**Interfaces:**
- Consumes: 既有 `model.NanoTime`、`model.Alert`/`AlertTriage` 与安全引擎排序告警；测试复用 `testFacts`/`alertByRule`。
- Produces: `model.Case`、`model.CaseExport`、`model.AuditEvent`、`model.AuditReport`；`security.BuildCaseExport(c, all, triage)` 与 `security.FormatCaseMarkdown(export)`。

先写失败测试，再实现案件/审计模型与 Markdown 导出纯函数。

- [ ] **Step 1: 写失败测试**

模型测试校验 `Case`/`CaseExport`/`AuditEvent`/`AuditReport` JSON 字段；导出测试覆盖选择顺序（按引擎顺序而非输入顺序）、去重/跳过未知 ID、triage 应用、Markdown 关键章节/字段与空案件文案。RED 时新类型与函数缺失导致编译失败。

`internal/model/security_case_test.go`（完整文件）：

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

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSecurityCaseJSON(t *testing.T) {
	ts := NewNanoTime(time.Date(2026, 7, 29, 12, 30, 0, 0, time.UTC))
	c := Case{
		ID: 4, CaptureID: 2, Title: "Incident 1", Note: "check", AlertIDs: []string{"arp_spoof-x", "port_scan-y"},
		CreatedAt: ts, UpdatedAt: ts,
	}
	export := CaseExport{Case: c, Alerts: []Alert{{ID: "arp_spoof-x", RuleID: "arp_spoof", Title: "ARP 欺骗嫌疑", Status: TriageConfirmed, Note: "verified"}}}
	event := AuditEvent{ID: 7, Actor: "analyst", Action: "case.create", Target: "4", Detail: "Incident 1", CreatedAt: ts}
	report := AuditReport{Total: 1, Items: []AuditEvent{event}}
	got, err := json.Marshal(struct {
		Case   Case        `json:"case"`
		Export CaseExport  `json:"export"`
		Report AuditReport `json:"report"`
	}{c, export, report})
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	for _, fragment := range []string{
		`"capture_id":2`, `"title":"Incident 1"`, `"alert_ids":["arp_spoof-x","port_scan-y"]`,
		`"created_at":"2026-07-29T12:30:00.000000000Z"`, `"updated_at":"2026-07-29T12:30:00.000000000Z"`,
		`"alerts":[{"id":"arp_spoof-x"`, `"status":"confirmed"`, `"action":"case.create"`, `"actor":"analyst"`,
		`"target":"4"`, `"detail":"Incident 1"`, `"total":1`,
	} {
		if !strings.Contains(text, fragment) {
			t.Errorf("security case JSON %s is missing %s", text, fragment)
		}
	}
}
```

`internal/security/case_export_test.go`（完整文件）：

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

package security

import (
	"strings"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
)

func TestCaseExportSelectionAndMarkdown(t *testing.T) {
	facts := testFacts()
	all := Evaluate(facts)
	arp := alertByRule(t, Report(facts, Options{Limit: 100}), "arp_spoof")
	scan := alertByRule(t, Report(facts, Options{Limit: 100}), "port_scan")
	triage := map[string]model.AlertTriage{
		arp.ID: {AlertID: arp.ID, Status: model.TriageConfirmed, Note: "verified mitm"},
	}
	c := model.Case{
		ID: 3, CaptureID: 9, Title: "Incident 1", Note: "investigate",
		AlertIDs: []string{scan.ID, arp.ID, "missing-alert", scan.ID},
	}
	export := BuildCaseExport(c, all, triage)
	if export.Case.Title != "Incident 1" || len(export.Alerts) != 2 ||
		export.Alerts[0].RuleID != "arp_spoof" || export.Alerts[1].RuleID != "port_scan" {
		t.Fatalf("case export = %+v", export)
	}
	if export.Alerts[0].Status != model.TriageConfirmed || export.Alerts[0].Note != "verified mitm" ||
		export.Alerts[1].Status != model.TriagePending || export.Alerts[1].Note != "" {
		t.Errorf("case export triage = %+v %+v", export.Alerts[0], export.Alerts[1])
	}
	md := FormatCaseMarkdown(export)
	for _, fragment := range []string{
		"# Case: Incident 1", "- Capture: #9", "- Case ID: 3", "- Alerts: 2", "- Note: investigate",
		"### 1. [CRITICAL] ARP 欺骗嫌疑 (arp_spoof)", "- Status: confirmed", "- Triage note: verified mitm",
		"- ATT&CK: T1557 Adversary-in-the-Middle (Credential Access)", "- Kill chain: credential-access",
		"- Evidence packet: #12", "- Filter: `arp && ip.addr==10.0.0.1`",
		"- Entities: ip:10.0.0.1, mac:aa:aa:aa:aa:aa:01, mac:aa:aa:aa:aa:aa:02",
		"### 2. [HIGH] 端口扫描嫌疑 (port_scan)", "- Status: pending",
	} {
		if !strings.Contains(md, fragment) {
			t.Errorf("markdown is missing %q:\n%s", fragment, md)
		}
	}
	empty := FormatCaseMarkdown(model.CaseExport{Case: model.Case{ID: 1, CaptureID: 2, Title: "Empty", AlertIDs: []string{}}, Alerts: []model.Alert{}})
	if !strings.Contains(empty, "# Case: Empty") || !strings.Contains(empty, "_No alerts in this case._") || !strings.Contains(empty, "- Alerts: 0") {
		t.Errorf("empty markdown = %s", empty)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/model ./internal/security`

Expected: FAIL，编译错误提示 `Case`/`CaseExport`/`AuditEvent`/`AuditReport`/`BuildCaseExport`/`FormatCaseMarkdown` 等新符号未定义。

- [ ] **Step 3: 实现案件/审计模型与导出渲染**

实现对应生产文件（完整文件如下）：`internal/model/security_case.go` 定义案件、导出与审计类型；`internal/security/case_export.go` 实现 `BuildCaseExport` 与 `FormatCaseMarkdown`。

`internal/model/security_case.go`（完整文件）：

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

// Case is one analyst case grouping selected alert IDs of a capture.
type Case struct {
	ID        int64    `json:"id"`
	CaptureID int64    `json:"capture_id"`
	Title     string   `json:"title"`
	Note      string   `json:"note"`
	AlertIDs  []string `json:"alert_ids"`
	CreatedAt NanoTime `json:"created_at"`
	UpdatedAt NanoTime `json:"updated_at"`
}

// CaseExport is the live evidence snapshot of a case with its selected alerts (and triage status/notes).
type CaseExport struct {
	Case   Case    `json:"case"`
	Alerts []Alert `json:"alerts"`
}

// AuditEvent is one security workflow action recorded for a capture.
type AuditEvent struct {
	ID        int64    `json:"id"`
	Actor     string   `json:"actor"`
	Action    string   `json:"action"`
	Target    string   `json:"target"`
	Detail    string   `json:"detail"`
	CreatedAt NanoTime `json:"created_at"`
}

// AuditReport is one page of audit events plus the total count.
type AuditReport struct {
	Total int64        `json:"total"`
	Items []AuditEvent `json:"items"`
}
```

`internal/security/case_export.go`（完整文件）：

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

package security

import (
	"fmt"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

// BuildCaseExport selects the alerts referenced by c (preserving engine alert order), applying triage status/notes.
func BuildCaseExport(c model.Case, all []model.Alert, triage map[string]model.AlertTriage) model.CaseExport {
	triaged := applyTriage(all, triage)
	wanted := make(map[string]bool, len(c.AlertIDs))
	for _, id := range c.AlertIDs {
		wanted[id] = true
	}
	selected := []model.Alert{}
	seen := map[string]bool{}
	for _, a := range triaged {
		if wanted[a.ID] && !seen[a.ID] {
			selected = append(selected, a)
			seen[a.ID] = true
		}
	}
	if c.AlertIDs == nil {
		c.AlertIDs = []string{}
	}
	return model.CaseExport{Case: c, Alerts: selected}
}

func formatNano(t model.NanoTime) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// FormatCaseMarkdown renders a Markdown evidence report of a case and its alerts.
func FormatCaseMarkdown(export model.CaseExport) string {
	var b strings.Builder
	c := export.Case
	fmt.Fprintf(&b, "# Case: %s\n\n", c.Title)
	fmt.Fprintf(&b, "- Capture: #%d\n", c.CaptureID)
	fmt.Fprintf(&b, "- Case ID: %d\n", c.ID)
	fmt.Fprintf(&b, "- Alerts: %d\n", len(export.Alerts))
	fmt.Fprintf(&b, "- Created: %s\n", formatNano(c.CreatedAt))
	fmt.Fprintf(&b, "- Updated: %s\n", formatNano(c.UpdatedAt))
	if c.Note != "" {
		fmt.Fprintf(&b, "- Note: %s\n", c.Note)
	}
	b.WriteString("\n## Alerts\n")
	if len(export.Alerts) == 0 {
		b.WriteString("\n_No alerts in this case._\n")
		return b.String()
	}
	for i, a := range export.Alerts {
		fmt.Fprintf(&b, "\n### %d. [%s] %s (%s)\n", i+1, strings.ToUpper(a.Severity), a.Title, a.RuleID)
		fmt.Fprintf(&b, "- Status: %s\n", a.Status)
		if a.Note != "" {
			fmt.Fprintf(&b, "- Triage note: %s\n", a.Note)
		}
		fmt.Fprintf(&b, "- ATT&CK: %s %s (%s)\n", a.Technique, a.TechniqueName, a.Tactic)
		fmt.Fprintf(&b, "- Kill chain: %s\n", a.KillChain)
		fmt.Fprintf(&b, "- Description: %s\n", a.Description)
		fmt.Fprintf(&b, "- Remediation: %s\n", a.Remediation)
		if a.EvidenceSeq > 0 {
			fmt.Fprintf(&b, "- Evidence packet: #%d\n", a.EvidenceSeq)
		}
		if a.Filter != "" {
			fmt.Fprintf(&b, "- Filter: `%s`\n", a.Filter)
		}
		if len(a.Entities) > 0 {
			parts := make([]string, 0, len(a.Entities))
			for _, e := range a.Entities {
				parts = append(parts, e.Kind+":"+e.Value)
			}
			fmt.Fprintf(&b, "- Entities: %s\n", strings.Join(parts, ", "))
		}
	}
	return b.String()
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test -count=1 ./...`

Expected: PASS（gofmt/vet 无输出；所有 Go 测试通过；顶层 `--- PASS` 行数 314，起点 312，新增 `TestSecurityCaseJSON`、`TestCaseExportSelectionAndMarkdown`）

- [ ] **Step 5: 提交**

```bash
git add internal/model/security_case.go internal/model/security_case_test.go internal/security/case_export.go internal/security/case_export_test.go
git commit -m "feat: add case export and audit models"
```

---

### Task 2: 迁移 008 与案件/审计存储

**Files:**
- Create: `internal/store/migrations/008_cases.sql`
- Modify: `internal/store/ingest.go`
- Modify: `internal/store/security.go`
- Modify: `internal/store/store_test.go`
- Create: `internal/store/security_case.go`
- Test: `internal/store/security_case_test.go`

**Interfaces:**
- Consumes: 任务 1 的 `model.Case`/`CaseExport`/`AuditReport`、`security.BuildCaseExport`；既有 `loadSecurityFacts`、`loadSecurityTriage`、`security.Evaluate`、`ErrAlertNotFound`、`ErrNotFound`、`captureExistsTx`。
- Produces: 表 `capture_cases`/`capture_case_alerts`/`capture_audit_events`；`StartCapture` 清理它们；triage/抑制方法同事务写审计；`Store.Cases`、`Store.Case`、`Store.CreateCase`、`Store.DeleteCase`、`Store.CaseExport`、`Store.AuditEvents`。

实现迁移、重解析清理、审计写入与案件/导出/审计存储方法，先写失败测试并更新 schema 断言。

- [ ] **Step 1: 写失败测试**

更新 `internal/store/store_test.go` 表清单与迁移计数到 8；新增 `internal/store/security_case_test.go` 覆盖案件创建/去重/校验/未知告警、列表/读取/导出（含 triage 状态与顺序）、删除与缺失、审计事件顺序/分页/limit/负 offset、triage 与抑制增删的审计、`StartCapture` 清空与 `DeleteCapture` 级联。RED 时新存储方法缺失编译失败且 schema 断言不符。

`internal/store/store_test.go`（完整文件）：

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
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "acapa.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestOpenCreatesSchemaAndAppliesPragmas(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	for pragma, want := range map[string]string{
		"journal_mode":       "wal",
		"foreign_keys":       "1",
		"busy_timeout":       "5000",
		"journal_size_limit": "67108864",
	} {
		var got string
		if err := s.db.QueryRowContext(ctx, "PRAGMA "+pragma).Scan(&got); err != nil {
			t.Fatalf("PRAGMA %s: %v", pragma, err)
		}
		if got != want {
			t.Errorf("PRAGMA %s = %q, want %q", pragma, got, want)
		}
	}

	rows, err := s.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	if got, want := strings.Join(tables, ","), "capture_alert_triage,capture_arp,capture_audit_events,capture_case_alerts,capture_cases,capture_certs,capture_credentials,capture_dhcp,capture_dns_messages,capture_files,capture_host_macs,capture_host_ports,capture_hosts,capture_http_messages,capture_layers,capture_suppressions,capture_tls_messages,captures,packet_details,packets,schema_migrations"; got != want {
		t.Errorf("tables = %q, want %q", got, want)
	}
}

func TestOpenReusesExistingDatabase(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "nested", "acapa.db")

	s1, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	if _, err := s1.db.ExecContext(ctx, `INSERT INTO captures (name, filename, status, created_at) VALUES ('a.pcap', 'a.pcap', 'queued', '2026-12-14T08:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	s1.Close()

	s2, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	defer s2.Close()
	for table, want := range map[string]int{"captures": 1, "schema_migrations": 8} {
		var count int
		if err := s2.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != want {
			t.Errorf("%s has %d rows after reopening, want %d", table, count, want)
		}
	}
}

func TestOpenRejectsUnwritableLocation(t *testing.T) {
	if _, err := Open(context.Background(), "/dev/null/acapa.db"); err == nil {
		t.Fatal("Open under /dev/null succeeded, want error")
	}
}

func TestOpenRejectsDatabaseFromANewerBinary(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "acapa.db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (999, '2026-12-14T08:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	s.Close()

	if _, err := Open(ctx, path); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("Open on a database with a newer schema version error = %v, want one mentioning newer", err)
	}
}

func TestOpenUpgradesVersion1Database(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "acapa.db")
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	initSQL, err := migrations.ReadFile("migrations/001_init.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, string(initSQL)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (1, '2026-12-14T08:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO captures (name, filename, status, created_at) VALUES ('old.pcap', 'old.pcap', 'completed', '2026-12-14T08:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO packets (capture_id, seq, ts_ns, cap_len, wire_len, src, dst, network, transport, protocol, info, layers)
		VALUES (1, 1, 100, 60, 60, '10.0.0.1', '10.0.0.2', 'IPv4', 'TCP', 'TCP', 'old', '["eth","ipv4","tcp"]')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open after version 1: %v", err)
	}
	defer s.Close()
	var applied int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&applied); err != nil || applied != 8 {
		t.Fatalf("schema_migrations count = %d, %v; want 8", applied, err)
	}
	page, err := s.ListPackets(ctx, 1, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("ListPackets after upgrade = %+v, %v; want the old packet", page, err)
	}
	p := page.Items[0]
	if p.Info != "old" || p.TCPFlags != 0 || p.TCPAnomalies != 0 || p.PayloadLen != 0 || p.Malformed || p.ChecksumBad || p.Service != "" || p.AppFlags != 0 || p.DNSQName != "" || p.DNSQType != "" || p.HTTPMethod != "" || p.HTTPHost != "" || p.HTTPURI != "" || p.HTTPStatus != 0 || p.TLSSNI != "" || p.TLSVersion != "" {
		t.Errorf("packet after upgrade = %+v", p)
	}
	for _, table := range []string{"capture_layers", "capture_dns_messages", "capture_http_messages", "capture_tls_messages", "capture_certs", "capture_credentials", "capture_files"} {
		if _, err := s.db.ExecContext(ctx, `SELECT COUNT(*) FROM `+table); err != nil {
			t.Errorf("%s missing after upgrade: %v", table, err)
		}
	}
}
```

`internal/store/security_case_test.go`（完整文件）：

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
	"strconv"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
)

func TestSecurityCaseAndAuditStore(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, scanID := seedSecurityWorkflowCapture(t, s)
	report, err := s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, a := range report.Items {
		ids[a.RuleID] = a.ID
	}
	arpID := ids["arp_spoof"]
	if arpID == "" || scanID == "" {
		t.Fatalf("seed alert ids = %+v", ids)
	}

	if cases, err := s.Cases(ctx, c.ID); err != nil || cases == nil || len(cases) != 0 {
		t.Errorf("empty cases = %+v, %v", cases, err)
	}
	audit, err := s.AuditEvents(ctx, c.ID, 100, 0)
	if err != nil || audit == nil || audit.Items == nil || audit.Total != 0 || len(audit.Items) != 0 {
		t.Errorf("empty audit = %+v, %v", audit, err)
	}
	if _, err := s.Cases(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture cases err = %v", err)
	}
	if _, err := s.AuditEvents(ctx, 999, 10, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture audit err = %v", err)
	}

	if _, err := s.SetAlertTriage(ctx, c.ID, scanID, model.TriageConfirmed, "verified"); err != nil {
		t.Fatal(err)
	}
	sup, err := s.CreateSuppression(ctx, c.ID, "port_scan", "", "noise")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSuppression(ctx, c.ID, sup.ID); err != nil {
		t.Fatal(err)
	}

	created, err := s.CreateCase(ctx, c.ID, "  Incident 1  ", "investigate", []string{arpID, scanID, arpID})
	if err != nil {
		t.Fatal(err)
	}
	if created.ID <= 0 || created.CaptureID != c.ID || created.Title != "Incident 1" || created.Note != "investigate" ||
		len(created.AlertIDs) != 2 || created.AlertIDs[0] != arpID || created.AlertIDs[1] != scanID ||
		created.CreatedAt.IsZero() || created.UpdatedAt.IsZero() {
		t.Errorf("created case = %+v", created)
	}
	cases, err := s.Cases(ctx, c.ID)
	if err != nil || len(cases) != 1 || cases[0].ID != created.ID || len(cases[0].AlertIDs) != 2 ||
		cases[0].AlertIDs[0] != arpID || cases[0].AlertIDs[1] != scanID {
		t.Errorf("cases = %+v, %v", cases, err)
	}
	gotCase, err := s.Case(ctx, c.ID, created.ID)
	if err != nil || gotCase.Title != "Incident 1" || len(gotCase.AlertIDs) != 2 {
		t.Errorf("case = %+v, %v", gotCase, err)
	}
	if _, err := s.Case(ctx, c.ID, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing case err = %v", err)
	}
	export, err := s.CaseExport(ctx, c.ID, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(export.Alerts) != 2 || export.Alerts[0].RuleID != "arp_spoof" || export.Alerts[1].RuleID != "port_scan" ||
		export.Alerts[0].Status != model.TriagePending || export.Alerts[1].Status != model.TriageConfirmed ||
		export.Alerts[1].Note != "verified" || export.Case.ID != created.ID {
		t.Errorf("case export = %+v", export)
	}
	if _, err := s.CaseExport(ctx, c.ID, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing case export err = %v", err)
	}

	if _, err := s.CreateCase(ctx, c.ID, " ", "note", []string{arpID}); err == nil {
		t.Error("empty title case succeeded")
	}
	if _, err := s.CreateCase(ctx, c.ID, "T", "note", nil); err == nil {
		t.Error("empty alerts case succeeded")
	}
	if _, err := s.CreateCase(ctx, c.ID, "T", "note", []string{"missing"}); !errors.Is(err, ErrAlertNotFound) {
		t.Errorf("unknown alert case err = %v", err)
	}
	if _, err := s.CreateCase(ctx, c.ID, "T", "note", []string{" "}); err == nil {
		t.Error("blank alert id case succeeded")
	}
	if _, err := s.CreateCase(ctx, 999, "T", "note", []string{arpID}); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture case err = %v", err)
	}
	if err := s.DeleteCase(ctx, c.ID, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete missing case err = %v", err)
	}
	if err := s.DeleteCase(ctx, 999, created.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete case missing capture err = %v", err)
	}
	if err := s.DeleteCase(ctx, c.ID, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Case(ctx, c.ID, created.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted case still exists: %v", err)
	}

	audit, err = s.AuditEvents(ctx, c.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantActions := []string{"case.delete", "case.create", "suppression.delete", "suppression.create", "triage"}
	if audit.Total != int64(len(wantActions)) || len(audit.Items) != len(wantActions) {
		t.Fatalf("audit total = %d items = %+v", audit.Total, audit.Items)
	}
	for i, action := range wantActions {
		if audit.Items[i].Action != action || audit.Items[i].Actor != "analyst" || audit.Items[i].ID <= 0 || audit.Items[i].CreatedAt.IsZero() {
			t.Errorf("audit[%d] = %+v, want action %s", i, audit.Items[i], action)
		}
	}
	if audit.Items[0].Target != itoa(created.ID) || audit.Items[0].Detail != "Incident 1" {
		t.Errorf("case.delete audit = %+v", audit.Items[0])
	}
	if audit.Items[1].Target != itoa(created.ID) || audit.Items[1].Detail != "Incident 1" {
		t.Errorf("case.create audit = %+v", audit.Items[1])
	}
	if audit.Items[2].Target != "port_scan" || audit.Items[2].Detail != "value=" {
		t.Errorf("suppression.delete audit = %+v", audit.Items[2])
	}
	if audit.Items[4].Target != scanID || audit.Items[4].Detail != "status=confirmed" {
		t.Errorf("triage audit = %+v", audit.Items[4])
	}
	page, err := s.AuditEvents(ctx, c.ID, 2, 1)
	if err != nil || page.Total != 5 || len(page.Items) != 2 || page.Items[0].Action != "case.create" || page.Items[1].Action != "suppression.delete" {
		t.Errorf("audit page = %+v, %v", page, err)
	}
	zero, err := s.AuditEvents(ctx, c.ID, 0, 0)
	if err != nil || zero.Total != 5 || zero.Items == nil || len(zero.Items) != 0 {
		t.Errorf("audit limit 0 = %+v, %v", zero, err)
	}
	neg, err := s.AuditEvents(ctx, c.ID, 2, -3)
	if err != nil || len(neg.Items) != 2 || neg.Items[0].Action != "case.delete" {
		t.Errorf("audit negative offset = %+v, %v", neg, err)
	}

	if _, err := s.CreateCase(ctx, c.ID, "Keep", "", []string{arpID}); err != nil {
		t.Fatal(err)
	}
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"capture_cases", "capture_audit_events"} {
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE capture_id = ?", c.ID).Scan(&count); err != nil || count != 0 {
			t.Errorf("%s rows after StartCapture = %d, %v; want 0", table, count, err)
		}
	}
	var links int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM capture_case_alerts").Scan(&links); err != nil || links != 0 {
		t.Errorf("capture_case_alerts rows after StartCapture = %d, %v; want 0", links, err)
	}
}

func TestSecurityCaseCascade(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, scanID := seedSecurityWorkflowCapture(t, s)
	if _, err := s.SetAlertTriage(ctx, c.ID, scanID, model.TriageConfirmed, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateCase(ctx, c.ID, "Cascade", "", []string{scanID}); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCapture(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"capture_cases", "capture_audit_events"} {
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE capture_id = ?", c.ID).Scan(&count); err != nil || count != 0 {
			t.Errorf("%s rows after DeleteCapture = %d, %v; want 0", table, count, err)
		}
	}
	var links int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM capture_case_alerts").Scan(&links); err != nil || links != 0 {
		t.Errorf("capture_case_alerts rows after DeleteCapture = %d, %v; want 0", links, err)
	}
}

func itoa(n int64) string {
	return strconv.FormatInt(n, 10)
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/store -run TestSecurityCaseAndAuditStore`

Expected: FAIL，编译错误提示 `s.Cases`/`s.CreateCase`/`s.AuditEvents` 等方法未定义（schema 测试也会因迁移数与表清单不符失败）。

- [ ] **Step 3: 实现迁移 008 与案件/审计存储**

实现对应生产文件（完整文件如下）：新增迁移 `008_cases.sql`；`internal/store/ingest.go` 在清理列表加入 `capture_cases` 与 `capture_audit_events`（关联随外键级联）；`internal/store/security.go` 在 triage/抑制写操作同事务写审计；新增 `internal/store/security_case.go` 实现案件/导出/审计方法。

`internal/store/migrations/008_cases.sql`（完整文件）：

```sql
CREATE TABLE capture_cases (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  capture_id    INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  title         TEXT    NOT NULL,
  note          TEXT    NOT NULL DEFAULT '',
  created_at_ns INTEGER NOT NULL DEFAULT 0,
  updated_at_ns INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_capture_cases_capture ON capture_cases(capture_id, id);

CREATE TABLE capture_case_alerts (
  case_id  INTEGER NOT NULL REFERENCES capture_cases(id) ON DELETE CASCADE,
  alert_id TEXT    NOT NULL,
  position INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (case_id, alert_id)
) WITHOUT ROWID;

CREATE TABLE capture_audit_events (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  capture_id    INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  actor         TEXT    NOT NULL DEFAULT 'analyst',
  action        TEXT    NOT NULL,
  target        TEXT    NOT NULL DEFAULT '',
  detail        TEXT    NOT NULL DEFAULT '',
  created_at_ns INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_capture_audit_capture ON capture_audit_events(capture_id, id);
```

`internal/store/ingest.go`（完整文件）：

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
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

// NextQueued returns the smallest id among queued captures. ok is false when none is queued.
func (s *Store) NextQueued(ctx context.Context) (id int64, ok bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT id FROM captures WHERE status = ? ORDER BY id LIMIT 1`, model.StatusQueued).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("query next queued capture: %w", err)
	}
	return id, true, nil
}

// StartCapture prepares a capture for parsing: in one transaction it removes the packets stored for it, clears the counters and the error, records the file's format and link type, sets started_at and moves it to processing.
func (s *Store) StartCapture(ctx context.Context, id int64, format string, linkType uint32, linkTypeName string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin start capture %d: %w", id, err)
	}
	defer tx.Rollback()
	for _, table := range []string{"packets", "capture_layers", "capture_hosts", "capture_host_macs", "capture_host_ports", "capture_arp", "capture_dhcp", "capture_dns_messages", "capture_http_messages", "capture_tls_messages", "capture_certs", "capture_credentials", "capture_files", "capture_alert_triage", "capture_suppressions", "capture_cases", "capture_audit_events"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE capture_id = ?`, id); err != nil {
			return fmt.Errorf("clear %s of capture %d: %w", table, id, err)
		}
	}
	startedAt := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	res, err := tx.ExecContext(ctx, `UPDATE captures SET status = ?, error = '', format = ?, link_type = ?, link_type_name = ?,
		packet_count = 0, total_bytes = 0, bytes_read = 0, first_ts_ns = NULL, last_ts_ns = NULL, protocol_stats = '[]', started_at = ?, finished_at = NULL
		WHERE id = ?`, model.StatusProcessing, format, linkType, linkTypeName, startedAt, id)
	if err != nil {
		return fmt.Errorf("start capture %d: %w", id, err)
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("start capture %d: %w", id, err)
	}
	if changed == 0 {
		return fmt.Errorf("capture %d: %w", id, ErrNotFound)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit start capture %d: %w", id, err)
	}
	return nil
}

// RequeueActive moves every queued or processing capture back to the queue, the startup recovery step.
func (s *Store) RequeueActive(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE captures SET status = ? WHERE status IN (?, ?)`,
		model.StatusQueued, model.StatusQueued, model.StatusProcessing); err != nil {
		return fmt.Errorf("requeue active captures: %w", err)
	}
	return nil
}

// RequeueCapture moves a processing capture back to queued, for a worker that stops in the middle of a parse.
func (s *Store) RequeueCapture(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE captures SET status = ? WHERE id = ? AND status = ?`,
		model.StatusQueued, id, model.StatusProcessing)
	if err != nil {
		return fmt.Errorf("requeue capture %d: %w", id, err)
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("requeue capture %d: %w", id, err)
	}
	if changed == 0 {
		return fmt.Errorf("capture %d is not processing: %w", id, ErrNotFound)
	}
	return nil
}
```

`internal/store/security.go`（完整文件）：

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
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/security"
)

// ErrAlertNotFound reports that an alert id does not correspond to any current finding of the capture.
var ErrAlertNotFound = errors.New("alert not found")

// SecurityReport evaluates the built-in diagnosis rules over a capture's stored facts in a read-only transaction.
func (s *Store) SecurityReport(ctx context.Context, captureID int64, severity, category string, limit, offset int) (*model.SecurityReport, error) {
	out := &model.SecurityReport{Items: []model.Alert{}}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, fmt.Errorf("begin read for security report of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return out, err
	}
	facts, err := loadSecurityFacts(ctx, tx, captureID)
	if err != nil {
		return out, err
	}
	triage, err := loadSecurityTriage(ctx, tx, captureID)
	if err != nil {
		return out, err
	}
	suppressions, err := loadSecuritySuppressions(ctx, tx, captureID)
	if err != nil {
		return out, err
	}
	report := security.Report(facts, security.Options{
		Severity: severity, Category: category, Limit: limit, Offset: offset,
		Triage: triage, Suppressions: suppressions,
	})
	return &report, nil
}

func loadSecurityFacts(ctx context.Context, tx *sql.Tx, captureID int64) (security.Facts, error) {
	var facts security.Facts

	packetRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, dst_port, transport, network
		FROM packets WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query packets for security report of capture %d: %w", captureID, err)
	}
	for packetRows.Next() {
		var (
			p       security.PacketFact
			dstPort sql.NullInt64
		)
		if err := packetRows.Scan(&p.Seq, &p.TSNs, &p.SrcIP, &p.DstIP, &dstPort, &p.Transport, &p.Network); err != nil {
			packetRows.Close()
			return facts, fmt.Errorf("scan packet for security report of capture %d: %w", captureID, err)
		}
		if dstPort.Valid && dstPort.Int64 >= 0 && dstPort.Int64 <= 65535 {
			port := int(dstPort.Int64)
			p.DstPort = &port
		}
		facts.Packets = append(facts.Packets, p)
	}
	if err := packetRows.Err(); err != nil {
		packetRows.Close()
		return facts, fmt.Errorf("query packets for security report of capture %d: %w", captureID, err)
	}
	packetRows.Close()

	arpRows, err := tx.QueryContext(ctx, `SELECT ip, mac, packets, first_ts_ns, last_ts_ns
		FROM capture_arp WHERE capture_id = ? ORDER BY ip, mac`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query ARP for security report of capture %d: %w", captureID, err)
	}
	for arpRows.Next() {
		var a security.ARPFact
		if err := arpRows.Scan(&a.IP, &a.MAC, &a.Packets, &a.FirstTSNs, &a.LastTSNs); err != nil {
			arpRows.Close()
			return facts, fmt.Errorf("scan ARP for security report of capture %d: %w", captureID, err)
		}
		facts.ARP = append(facts.ARP, a)
	}
	if err := arpRows.Err(); err != nil {
		arpRows.Close()
		return facts, fmt.Errorf("query ARP for security report of capture %d: %w", captureID, err)
	}
	arpRows.Close()

	dnsRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, is_response, qname, qtype
		FROM capture_dns_messages WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query DNS for security report of capture %d: %w", captureID, err)
	}
	for dnsRows.Next() {
		var (
			d          security.DNSFact
			isResponse int64
		)
		if err := dnsRows.Scan(&d.Seq, &d.TSNs, &d.SrcIP, &isResponse, &d.QName, &d.QType); err != nil {
			dnsRows.Close()
			return facts, fmt.Errorf("scan DNS for security report of capture %d: %w", captureID, err)
		}
		d.IsResponse = isResponse != 0
		facts.DNS = append(facts.DNS, d)
	}
	if err := dnsRows.Err(); err != nil {
		dnsRows.Close()
		return facts, fmt.Errorf("query DNS for security report of capture %d: %w", captureID, err)
	}
	dnsRows.Close()

	tlsRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, sni, version
		FROM capture_tls_messages WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query TLS for security report of capture %d: %w", captureID, err)
	}
	for tlsRows.Next() {
		var t security.TLSFact
		if err := tlsRows.Scan(&t.Seq, &t.TSNs, &t.SrcIP, &t.DstIP, &t.SNI, &t.Version); err != nil {
			tlsRows.Close()
			return facts, fmt.Errorf("scan TLS for security report of capture %d: %w", captureID, err)
		}
		facts.TLS = append(facts.TLS, t)
	}
	if err := tlsRows.Err(); err != nil {
		tlsRows.Close()
		return facts, fmt.Errorf("query TLS for security report of capture %d: %w", captureID, err)
	}
	tlsRows.Close()

	certRows, err := tx.QueryContext(ctx, `SELECT sha256, seq, ts_ns, subject_cn, self_signed, not_before_ns, not_after_ns
		FROM capture_certs WHERE capture_id = ? ORDER BY seq, sha256`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query certificates for security report of capture %d: %w", captureID, err)
	}
	for certRows.Next() {
		var (
			c          security.CertFact
			selfSigned int64
		)
		if err := certRows.Scan(&c.SHA256, &c.Seq, &c.TSNs, &c.SubjectCN, &selfSigned, &c.NotBeforeNS, &c.NotAfterNS); err != nil {
			certRows.Close()
			return facts, fmt.Errorf("scan certificate for security report of capture %d: %w", captureID, err)
		}
		c.SelfSigned = selfSigned != 0
		facts.Certs = append(facts.Certs, c)
	}
	if err := certRows.Err(); err != nil {
		certRows.Close()
		return facts, fmt.Errorf("query certificates for security report of capture %d: %w", captureID, err)
	}
	certRows.Close()

	credRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, source, username, detail
		FROM capture_credentials WHERE capture_id = ? ORDER BY seq, id`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query credentials for security report of capture %d: %w", captureID, err)
	}
	for credRows.Next() {
		var c security.CredFact
		if err := credRows.Scan(&c.Seq, &c.TSNs, &c.SrcIP, &c.DstIP, &c.Source, &c.Username, &c.Detail); err != nil {
			credRows.Close()
			return facts, fmt.Errorf("scan credential for security report of capture %d: %w", captureID, err)
		}
		facts.Credentials = append(facts.Credentials, c)
	}
	if err := credRows.Err(); err != nil {
		credRows.Close()
		return facts, fmt.Errorf("query credentials for security report of capture %d: %w", captureID, err)
	}
	credRows.Close()

	fileRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, filename, content_type, magic, sha256, size
		FROM capture_files WHERE capture_id = ? ORDER BY seq, sha256`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query files for security report of capture %d: %w", captureID, err)
	}
	for fileRows.Next() {
		var f security.FileFact
		if err := fileRows.Scan(&f.Seq, &f.TSNs, &f.Filename, &f.ContentType, &f.Magic, &f.SHA256, &f.Size); err != nil {
			fileRows.Close()
			return facts, fmt.Errorf("scan file for security report of capture %d: %w", captureID, err)
		}
		facts.Files = append(facts.Files, f)
	}
	if err := fileRows.Err(); err != nil {
		fileRows.Close()
		return facts, fmt.Errorf("query files for security report of capture %d: %w", captureID, err)
	}
	fileRows.Close()

	return facts, nil
}

func loadSecurityTriage(ctx context.Context, tx *sql.Tx, captureID int64) (map[string]model.AlertTriage, error) {
	out := map[string]model.AlertTriage{}
	rows, err := tx.QueryContext(ctx, `SELECT alert_id, status, note, updated_at_ns
		FROM capture_alert_triage WHERE capture_id = ? ORDER BY alert_id`, captureID)
	if err != nil {
		return nil, fmt.Errorf("query alert triage of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			t       model.AlertTriage
			updated int64
		)
		if err := rows.Scan(&t.AlertID, &t.Status, &t.Note, &updated); err != nil {
			return nil, fmt.Errorf("scan alert triage of capture %d: %w", captureID, err)
		}
		if updated > 0 {
			t.UpdatedAt = model.NewNanoTime(time.Unix(0, updated).UTC())
		}
		out[t.AlertID] = t
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query alert triage of capture %d: %w", captureID, err)
	}
	return out, nil
}

func loadSecuritySuppressions(ctx context.Context, tx *sql.Tx, captureID int64) ([]model.Suppression, error) {
	out := []model.Suppression{}
	rows, err := tx.QueryContext(ctx, `SELECT id, rule_id, value, note, created_at_ns
		FROM capture_suppressions WHERE capture_id = ? ORDER BY id`, captureID)
	if err != nil {
		return out, fmt.Errorf("query suppressions of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			s       model.Suppression
			created int64
		)
		if err := rows.Scan(&s.ID, &s.RuleID, &s.Value, &s.Note, &created); err != nil {
			return out, fmt.Errorf("scan suppression of capture %d: %w", captureID, err)
		}
		if created > 0 {
			s.CreatedAt = model.NewNanoTime(time.Unix(0, created).UTC())
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query suppressions of capture %d: %w", captureID, err)
	}
	return out, nil
}

// SetAlertTriage persists the analyst status and note of one alert id.
func (s *Store) SetAlertTriage(ctx context.Context, captureID int64, alertID, status, note string) (*model.AlertTriage, error) {
	if !model.ValidTriageStatus(status) {
		return nil, fmt.Errorf("invalid triage status %q", status)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin triage of alert %s in capture %d: %w", alertID, captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return nil, err
	}
	facts, err := loadSecurityFacts(ctx, tx, captureID)
	if err != nil {
		return nil, err
	}
	found := false
	for _, a := range security.Evaluate(facts) {
		if a.ID == alertID {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("alert %s of capture %d: %w", alertID, captureID, ErrAlertNotFound)
	}
	now := time.Now().UTC().UnixNano()
	if _, err := tx.ExecContext(ctx, `INSERT INTO capture_alert_triage (capture_id, alert_id, status, note, updated_at_ns)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(capture_id, alert_id) DO UPDATE SET status = excluded.status, note = excluded.note, updated_at_ns = excluded.updated_at_ns`,
		captureID, alertID, status, note, now); err != nil {
		return nil, fmt.Errorf("save triage of alert %s in capture %d: %w", alertID, captureID, err)
	}
	if err := insertAuditTx(ctx, tx, captureID, "triage", alertID, "status="+status, now); err != nil {
		return nil, fmt.Errorf("audit triage of alert %s in capture %d: %w", alertID, captureID, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit triage of alert %s in capture %d: %w", alertID, captureID, err)
	}
	return &model.AlertTriage{
		AlertID: alertID, Status: status, Note: note,
		UpdatedAt: model.NewNanoTime(time.Unix(0, now).UTC()),
	}, nil
}

// Suppressions lists a capture's alert suppression rules ordered by id.
func (s *Store) Suppressions(ctx context.Context, captureID int64) ([]model.Suppression, error) {
	out := []model.Suppression{}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, fmt.Errorf("begin read for suppressions of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return out, err
	}
	return loadSecuritySuppressions(ctx, tx, captureID)
}

// CreateSuppression inserts or updates (same rule_id and value) one suppression rule of a capture.
func (s *Store) CreateSuppression(ctx context.Context, captureID int64, ruleID, value, note string) (*model.Suppression, error) {
	if !security.ValidRuleID(ruleID) {
		return nil, fmt.Errorf("invalid rule_id %q", ruleID)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin suppression of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return nil, err
	}
	now := time.Now().UTC().UnixNano()
	if _, err := tx.ExecContext(ctx, `INSERT INTO capture_suppressions (capture_id, rule_id, value, note, created_at_ns)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(capture_id, rule_id, value) DO UPDATE SET note = excluded.note`,
		captureID, ruleID, value, note, now); err != nil {
		return nil, fmt.Errorf("save suppression of capture %d: %w", captureID, err)
	}
	var (
		sup     model.Suppression
		created int64
	)
	if err := tx.QueryRowContext(ctx, `SELECT id, rule_id, value, note, created_at_ns
		FROM capture_suppressions WHERE capture_id = ? AND rule_id = ? AND value = ?`,
		captureID, ruleID, value).Scan(&sup.ID, &sup.RuleID, &sup.Value, &sup.Note, &created); err != nil {
		return nil, fmt.Errorf("query saved suppression of capture %d: %w", captureID, err)
	}
	if created > 0 {
		sup.CreatedAt = model.NewNanoTime(time.Unix(0, created).UTC())
	}
	if err := insertAuditTx(ctx, tx, captureID, "suppression.create", ruleID, "value="+value, now); err != nil {
		return nil, fmt.Errorf("audit suppression of capture %d: %w", captureID, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit suppression of capture %d: %w", captureID, err)
	}
	return &sup, nil
}

// DeleteSuppression removes one suppression rule of a capture.
func (s *Store) DeleteSuppression(ctx context.Context, captureID, suppressionID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete suppression %d of capture %d: %w", suppressionID, captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return err
	}
	var ruleID, value string
	err = tx.QueryRowContext(ctx, `SELECT rule_id, value FROM capture_suppressions WHERE capture_id = ? AND id = ?`,
		captureID, suppressionID).Scan(&ruleID, &value)
	if err == sql.ErrNoRows {
		return fmt.Errorf("suppression %d of capture %d: %w", suppressionID, captureID, ErrNotFound)
	}
	if err != nil {
		return fmt.Errorf("query suppression %d of capture %d: %w", suppressionID, captureID, err)
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM capture_suppressions WHERE capture_id = ? AND id = ?`, captureID, suppressionID)
	if err != nil {
		return fmt.Errorf("delete suppression %d of capture %d: %w", suppressionID, captureID, err)
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete suppression %d of capture %d: %w", suppressionID, captureID, err)
	}
	if changed == 0 {
		return fmt.Errorf("suppression %d of capture %d: %w", suppressionID, captureID, ErrNotFound)
	}
	now := time.Now().UTC().UnixNano()
	if err := insertAuditTx(ctx, tx, captureID, "suppression.delete", ruleID, "value="+value, now); err != nil {
		return fmt.Errorf("audit delete suppression %d of capture %d: %w", suppressionID, captureID, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete suppression %d of capture %d: %w", suppressionID, captureID, err)
	}
	return nil
}
```

`internal/store/security_case.go`（完整文件）：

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
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/security"
)

func insertAuditTx(ctx context.Context, tx *sql.Tx, captureID int64, action, target, detail string, now int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO capture_audit_events (capture_id, actor, action, target, detail, created_at_ns)
		VALUES (?, 'analyst', ?, ?, ?, ?)`, captureID, action, target, detail, now)
	if err != nil {
		return fmt.Errorf("insert audit event %s of capture %d: %w", action, captureID, err)
	}
	return nil
}

func loadCaseTx(ctx context.Context, tx *sql.Tx, captureID, caseID int64) (*model.Case, error) {
	var (
		c              model.Case
		created, updat int64
	)
	err := tx.QueryRowContext(ctx, `SELECT id, capture_id, title, note, created_at_ns, updated_at_ns
		FROM capture_cases WHERE id = ? AND capture_id = ?`, caseID, captureID).Scan(
		&c.ID, &c.CaptureID, &c.Title, &c.Note, &created, &updat)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("case %d of capture %d: %w", caseID, captureID, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("query case %d of capture %d: %w", caseID, captureID, err)
	}
	if created > 0 {
		c.CreatedAt = model.NewNanoTime(time.Unix(0, created).UTC())
	}
	if updat > 0 {
		c.UpdatedAt = model.NewNanoTime(time.Unix(0, updat).UTC())
	}
	c.AlertIDs = []string{}
	rows, err := tx.QueryContext(ctx, `SELECT alert_id FROM capture_case_alerts WHERE case_id = ? ORDER BY position, alert_id`, caseID)
	if err != nil {
		return nil, fmt.Errorf("query alerts of case %d of capture %d: %w", caseID, captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var alertID string
		if err := rows.Scan(&alertID); err != nil {
			return nil, fmt.Errorf("scan alert of case %d of capture %d: %w", caseID, captureID, err)
		}
		c.AlertIDs = append(c.AlertIDs, alertID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query alerts of case %d of capture %d: %w", caseID, captureID, err)
	}
	return &c, nil
}

// Cases lists a capture's cases (newest first) with their selected alert IDs.
func (s *Store) Cases(ctx context.Context, captureID int64) ([]model.Case, error) {
	out := []model.Case{}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, fmt.Errorf("begin read for cases of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return out, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, capture_id, title, note, created_at_ns, updated_at_ns
		FROM capture_cases WHERE capture_id = ? ORDER BY id DESC`, captureID)
	if err != nil {
		return out, fmt.Errorf("query cases of capture %d: %w", captureID, err)
	}
	for rows.Next() {
		var (
			c              model.Case
			created, updat int64
		)
		if err := rows.Scan(&c.ID, &c.CaptureID, &c.Title, &c.Note, &created, &updat); err != nil {
			rows.Close()
			return out, fmt.Errorf("scan case of capture %d: %w", captureID, err)
		}
		if created > 0 {
			c.CreatedAt = model.NewNanoTime(time.Unix(0, created).UTC())
		}
		if updat > 0 {
			c.UpdatedAt = model.NewNanoTime(time.Unix(0, updat).UTC())
		}
		c.AlertIDs = []string{}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return out, fmt.Errorf("query cases of capture %d: %w", captureID, err)
	}
	rows.Close()
	linkRows, err := tx.QueryContext(ctx, `SELECT ca.case_id, ca.alert_id FROM capture_case_alerts ca
		JOIN capture_cases c ON c.id = ca.case_id WHERE c.capture_id = ? ORDER BY ca.case_id, ca.position, ca.alert_id`, captureID)
	if err != nil {
		return out, fmt.Errorf("query case alerts of capture %d: %w", captureID, err)
	}
	defer linkRows.Close()
	byCase := map[int64][]string{}
	for linkRows.Next() {
		var caseID int64
		var alertID string
		if err := linkRows.Scan(&caseID, &alertID); err != nil {
			return out, fmt.Errorf("scan case alert of capture %d: %w", captureID, err)
		}
		byCase[caseID] = append(byCase[caseID], alertID)
	}
	if err := linkRows.Err(); err != nil {
		return out, fmt.Errorf("query case alerts of capture %d: %w", captureID, err)
	}
	for i := range out {
		if ids := byCase[out[i].ID]; ids != nil {
			out[i].AlertIDs = ids
		}
	}
	return out, nil
}

// Case returns one case of a capture with its alert IDs.
func (s *Store) Case(ctx context.Context, captureID, caseID int64) (*model.Case, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin read for case %d of capture %d: %w", caseID, captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return nil, err
	}
	return loadCaseTx(ctx, tx, captureID, caseID)
}

// CreateCase creates a case with deduplicated alert IDs and records a case.create audit event.
func (s *Store) CreateCase(ctx context.Context, captureID int64, title, note string, alertIDs []string) (*model.Case, error) {
	title = strings.TrimSpace(title)
	if title == "" {
		return nil, fmt.Errorf("case title is required")
	}
	if len(alertIDs) == 0 {
		return nil, fmt.Errorf("case requires at least one alert")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin create case of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return nil, err
	}
	facts, err := loadSecurityFacts(ctx, tx, captureID)
	if err != nil {
		return nil, err
	}
	valid := map[string]bool{}
	for _, a := range security.Evaluate(facts) {
		valid[a.ID] = true
	}
	dedup := make([]string, 0, len(alertIDs))
	seen := map[string]bool{}
	for _, raw := range alertIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			return nil, fmt.Errorf("case alert_id is required")
		}
		if !valid[id] {
			return nil, fmt.Errorf("alert %s of capture %d: %w", id, captureID, ErrAlertNotFound)
		}
		if !seen[id] {
			seen[id] = true
			dedup = append(dedup, id)
		}
	}
	now := time.Now().UTC().UnixNano()
	res, err := tx.ExecContext(ctx, `INSERT INTO capture_cases (capture_id, title, note, created_at_ns, updated_at_ns)
		VALUES (?, ?, ?, ?, ?)`, captureID, title, note, now, now)
	if err != nil {
		return nil, fmt.Errorf("insert case of capture %d: %w", captureID, err)
	}
	caseID, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("case id of capture %d: %w", captureID, err)
	}
	for pos, id := range dedup {
		if _, err := tx.ExecContext(ctx, `INSERT INTO capture_case_alerts (case_id, alert_id, position) VALUES (?, ?, ?)`,
			caseID, id, pos); err != nil {
			return nil, fmt.Errorf("insert alert %s of case %d: %w", id, caseID, err)
		}
	}
	if err := insertAuditTx(ctx, tx, captureID, "case.create", strconv.FormatInt(caseID, 10), title, now); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit case %d of capture %d: %w", caseID, captureID, err)
	}
	created := model.NewNanoTime(time.Unix(0, now).UTC())
	return &model.Case{
		ID: caseID, CaptureID: captureID, Title: title, Note: note, AlertIDs: dedup,
		CreatedAt: created, UpdatedAt: created,
	}, nil
}

// DeleteCase removes one case (its alert links cascade) and records a case.delete audit event.
func (s *Store) DeleteCase(ctx context.Context, captureID, caseID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete case %d of capture %d: %w", caseID, captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return err
	}
	var title string
	err = tx.QueryRowContext(ctx, `SELECT title FROM capture_cases WHERE id = ? AND capture_id = ?`, caseID, captureID).Scan(&title)
	if err == sql.ErrNoRows {
		return fmt.Errorf("case %d of capture %d: %w", caseID, captureID, ErrNotFound)
	}
	if err != nil {
		return fmt.Errorf("query case %d of capture %d: %w", caseID, captureID, err)
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM capture_cases WHERE id = ? AND capture_id = ?`, caseID, captureID)
	if err != nil {
		return fmt.Errorf("delete case %d of capture %d: %w", caseID, captureID, err)
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete case %d of capture %d: %w", caseID, captureID, err)
	}
	if changed == 0 {
		return fmt.Errorf("case %d of capture %d: %w", caseID, captureID, ErrNotFound)
	}
	now := time.Now().UTC().UnixNano()
	if err := insertAuditTx(ctx, tx, captureID, "case.delete", strconv.FormatInt(caseID, 10), title, now); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete case %d of capture %d: %w", caseID, captureID, err)
	}
	return nil
}

// CaseExport builds the live evidence export of a case with current alerts and triage state.
func (s *Store) CaseExport(ctx context.Context, captureID, caseID int64) (*model.CaseExport, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin read for case export %d of capture %d: %w", caseID, captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return nil, err
	}
	c, err := loadCaseTx(ctx, tx, captureID, caseID)
	if err != nil {
		return nil, err
	}
	facts, err := loadSecurityFacts(ctx, tx, captureID)
	if err != nil {
		return nil, err
	}
	triage, err := loadSecurityTriage(ctx, tx, captureID)
	if err != nil {
		return nil, err
	}
	export := security.BuildCaseExport(*c, security.Evaluate(facts), triage)
	return &export, nil
}

// AuditEvents lists a capture's audit events newest first with total and pagination.
func (s *Store) AuditEvents(ctx context.Context, captureID int64, limit, offset int) (*model.AuditReport, error) {
	out := &model.AuditReport{Items: []model.AuditEvent{}}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, fmt.Errorf("begin read for audit of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return out, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM capture_audit_events WHERE capture_id = ?`, captureID).Scan(&out.Total); err != nil {
		return out, fmt.Errorf("count audit of capture %d: %w", captureID, err)
	}
	if limit <= 0 {
		return out, nil
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, actor, action, target, detail, created_at_ns
		FROM capture_audit_events WHERE capture_id = ? ORDER BY id DESC LIMIT ? OFFSET ?`, captureID, limit, offset)
	if err != nil {
		return out, fmt.Errorf("query audit of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			e       model.AuditEvent
			created int64
		)
		if err := rows.Scan(&e.ID, &e.Actor, &e.Action, &e.Target, &e.Detail, &created); err != nil {
			return out, fmt.Errorf("scan audit of capture %d: %w", captureID, err)
		}
		if created > 0 {
			e.CreatedAt = model.NewNanoTime(time.Unix(0, created).UTC())
		}
		out.Items = append(out.Items, e)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query audit of capture %d: %w", captureID, err)
	}
	return out, nil
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test -count=1 ./...`

Expected: PASS（顶层 `--- PASS` 行数 316，起点 314，新增 `TestSecurityCaseAndAuditStore`、`TestSecurityCaseCascade`）

- [ ] **Step 5: 提交**

```bash
git add internal/store/migrations/008_cases.sql internal/store/ingest.go internal/store/security.go internal/store/store_test.go internal/store/security_case.go internal/store/security_case_test.go
git commit -m "feat: persist security cases and audit events"
```

---

### Task 3: 案件、导出与审计 API

**Files:**
- Modify: `internal/api/api.go`
- Create: `internal/api/security_case.go`
- Test: `internal/api/security_case_test.go`

**Interfaces:**
- Consumes: 任务 2 的 `Store.Cases`/`Case`/`CreateCase`/`DeleteCase`/`CaseExport`/`AuditEvents`、`ErrAlertNotFound`、`ErrNotFound`；任务 1 的 `security.FormatCaseMarkdown`；既有 `decodeJSONBody`、`pathID`、`queryInt`、`queryText`、`writeJSON`、`storeError` 及 API 测试辅助 `seedWorkflowCapture`、`callBody`。
- Produces: `GET/POST /api/v1/captures/{id}/security/cases`、`GET/DELETE .../cases/{case_id}`、`GET .../cases/{case_id}/export?format=`、`GET .../security/audit?limit=&offset=` 与 405 方法表。

实现案件 CRUD、证据导出下载与审计分页 API，先写失败测试。

- [ ] **Step 1: 写失败测试**

`internal/api/security_case_test.go` 覆盖案件列表空态/创建（去重、trim、201）/校验 400/未知告警 404/缺失捕获 404/405、案件读取与删除 204/404、Markdown 与 JSON 导出的头部/文件名/正文/研判状态/非法 format/405、审计列表动作顺序/分页/参数校验/404/405。RED 时新路由尚未注册，请求返回 404 导致断言失败。

`internal/api/security_case_test.go`（完整文件）：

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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
)

func rawCall(t *testing.T, h http.Handler, method, target string) (int, http.Header, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec.Code, rec.Header(), rec.Body.String()
}

func TestSecurityCaseAndAuditEndpoints(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedWorkflowCapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/security"

	var report model.SecurityReport
	res := call(t, h, http.MethodGet, base)
	decode(t, res, &report)
	ids := map[string]string{}
	for _, a := range report.Items {
		ids[a.RuleID] = a.ID
	}
	arpID, scanID := ids["arp_spoof"], ids["port_scan"]
	if arpID == "" || scanID == "" {
		t.Fatalf("seed alert ids = %+v", ids)
	}

	res = callBody(t, h, http.MethodPatch, base+"/alerts/"+scanID, `{"status":"confirmed","note":"verified"}`)
	if res.status != http.StatusOK {
		t.Fatalf("triage setup status = %d %s", res.status, res.body)
	}
	var sup model.Suppression
	res = callBody(t, h, http.MethodPost, base+"/suppressions", `{"rule_id":"port_scan","note":"noise"}`)
	decode(t, res, &sup)
	if res.status != http.StatusCreated {
		t.Fatalf("suppression setup status = %d", res.status)
	}
	if res := call(t, h, http.MethodDelete, base+"/suppressions/"+strconv.FormatInt(sup.ID, 10)); res.status != http.StatusNoContent {
		t.Fatalf("suppression delete setup status = %d", res.status)
	}

	var cases struct {
		Items []model.Case `json:"items"`
	}
	res = call(t, h, http.MethodGet, base+"/cases")
	decode(t, res, &cases)
	if res.status != http.StatusOK || cases.Items == nil || len(cases.Items) != 0 {
		t.Errorf("empty cases = status %d %+v", res.status, cases)
	}
	var created model.Case
	res = callBody(t, h, http.MethodPost, base+"/cases",
		`{"title":"  Incident 1  ","note":" investigate ","alert_ids":["`+arpID+`","`+scanID+`","`+arpID+`"]}`)
	decode(t, res, &created)
	if res.status != http.StatusCreated || created.ID <= 0 || created.CaptureID != c.ID || created.Title != "Incident 1" ||
		created.Note != "investigate" || len(created.AlertIDs) != 2 || created.AlertIDs[0] != arpID || created.AlertIDs[1] != scanID ||
		created.CreatedAt.IsZero() || created.UpdatedAt.IsZero() {
		t.Errorf("created case = status %d %+v", res.status, created)
	}
	caseBase := base + "/cases/" + strconv.FormatInt(created.ID, 10)
	res = call(t, h, http.MethodGet, base+"/cases")
	decode(t, res, &cases)
	if res.status != http.StatusOK || len(cases.Items) != 1 || cases.Items[0].ID != created.ID || len(cases.Items[0].AlertIDs) != 2 {
		t.Errorf("cases = status %d %+v", res.status, cases)
	}
	var gotCase model.Case
	res = call(t, h, http.MethodGet, caseBase)
	decode(t, res, &gotCase)
	if res.status != http.StatusOK || gotCase.Title != "Incident 1" || len(gotCase.AlertIDs) != 2 {
		t.Errorf("case = status %d %+v", res.status, gotCase)
	}
	wantError(t, call(t, h, http.MethodGet, base+"/cases/999"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/security/cases/"+strconv.FormatInt(created.ID, 10)), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, base+"/cases/abc"), http.StatusBadRequest, "bad_request")
	res = call(t, h, http.MethodPut, caseBase)
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET, DELETE" {
		t.Errorf("case Allow = %q, want GET, DELETE", allow)
	}
	res = call(t, h, http.MethodDelete, base+"/cases")
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET, POST" {
		t.Errorf("cases Allow = %q, want GET, POST", allow)
	}

	for _, body := range []string{
		`{`,
		`{"title":"x","alert_ids":["` + arpID + `"]}{"x":1}`,
		`{"title":"","alert_ids":["` + arpID + `"]}`,
		`{"title":"   ","alert_ids":["` + arpID + `"]}`,
		`{"title":"` + strings.Repeat("x", 201) + `","alert_ids":["` + arpID + `"]}`,
		`{"title":"x","note":"` + strings.Repeat("x", 2001) + `","alert_ids":["` + arpID + `"]}`,
		`{"title":"x","alert_ids":[]}`,
		`{"title":"x","alert_ids":[" "]}`,
	} {
		wantError(t, callBody(t, h, http.MethodPost, base+"/cases", body), http.StatusBadRequest, "bad_request")
	}
	wantError(t, callBody(t, h, http.MethodPost, base+"/cases", `{"title":"x","alert_ids":["missing-alert"]}`), http.StatusNotFound, "not_found")
	wantError(t, callBody(t, h, http.MethodPost, "/api/v1/captures/999/security/cases", `{"title":"x","alert_ids":["`+arpID+`"]}`), http.StatusNotFound, "not_found")

	status, header, body := rawCall(t, h, http.MethodGet, caseBase+"/export")
	if status != http.StatusOK || header.Get("Content-Type") != "text/markdown; charset=utf-8" ||
		header.Get("Content-Disposition") != `attachment; filename="capture-`+strconv.FormatInt(c.ID, 10)+`-case-`+strconv.FormatInt(created.ID, 10)+`.md"` ||
		header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("markdown export headers = %d %v", status, header)
	}
	for _, fragment := range []string{
		"# Case: Incident 1", "- Capture: #" + strconv.FormatInt(c.ID, 10), "- Alerts: 2", "- Note: investigate",
		"ARP 欺骗嫌疑", "端口扫描嫌疑", "- Status: confirmed", "- Triage note: verified",
		"T1557 Adversary-in-the-Middle", "Evidence packet: #11", "Filter: `arp && ip.addr==10.0.0.1`",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("markdown export missing %q:\n%s", fragment, body)
		}
	}
	status, header, body = rawCall(t, h, http.MethodGet, caseBase+"/export?format=json")
	if status != http.StatusOK || header.Get("Content-Type") != "application/json; charset=utf-8" ||
		header.Get("Content-Disposition") != `attachment; filename="capture-`+strconv.FormatInt(c.ID, 10)+`-case-`+strconv.FormatInt(created.ID, 10)+`.json"` {
		t.Errorf("json export headers = %d %v", status, header)
	}
	var export model.CaseExport
	if err := json.Unmarshal([]byte(body), &export); err != nil {
		t.Fatalf("json export body: %v\n%s", err, body)
	}
	if export.Case.ID != created.ID || export.Case.Title != "Incident 1" || len(export.Alerts) != 2 ||
		export.Alerts[0].RuleID != "arp_spoof" || export.Alerts[1].RuleID != "port_scan" ||
		export.Alerts[1].Status != model.TriageConfirmed || export.Alerts[1].Note != "verified" {
		t.Errorf("json export = %+v", export)
	}
	wantError(t, call(t, h, http.MethodGet, caseBase+"/export?format=xml"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"/cases/999/export"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/security/cases/"+strconv.FormatInt(created.ID, 10)+"/export"), http.StatusNotFound, "not_found")
	res = call(t, h, http.MethodPost, caseBase+"/export")
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET" {
		t.Errorf("export Allow = %q, want GET", allow)
	}

	var audit model.AuditReport
	res = call(t, h, http.MethodGet, base+"/audit")
	decode(t, res, &audit)
	wantActions := []string{"case.create", "suppression.delete", "suppression.create", "triage"}
	if res.status != http.StatusOK || audit.Total != 4 || len(audit.Items) != 4 {
		t.Fatalf("audit = status %d %+v", res.status, audit)
	}
	for i, action := range wantActions {
		if audit.Items[i].Action != action || audit.Items[i].Actor != "analyst" || audit.Items[i].CreatedAt.IsZero() {
			t.Errorf("audit[%d] = %+v, want %s", i, audit.Items[i], action)
		}
	}
	if audit.Items[0].Target != strconv.FormatInt(created.ID, 10) || audit.Items[0].Detail != "Incident 1" {
		t.Errorf("case.create audit = %+v", audit.Items[0])
	}
	var auditPage model.AuditReport
	res = call(t, h, http.MethodGet, base+"/audit?limit=2&offset=1")
	decode(t, res, &auditPage)
	if res.status != http.StatusOK || auditPage.Total != 4 || len(auditPage.Items) != 2 ||
		auditPage.Items[0].Action != "suppression.delete" || auditPage.Items[1].Action != "suppression.create" {
		t.Errorf("audit page = status %d %+v", res.status, auditPage)
	}
	for _, query := range []string{"limit=0", "limit=1001", "offset=-1", "offset=1073741825"} {
		wantError(t, call(t, h, http.MethodGet, base+"/audit?"+query), http.StatusBadRequest, "bad_request")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/security/audit"), http.StatusNotFound, "not_found")
	res = call(t, h, http.MethodPost, base+"/audit")
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET" {
		t.Errorf("audit Allow = %q, want GET", allow)
	}

	res = call(t, h, http.MethodDelete, caseBase)
	if res.status != http.StatusNoContent || len(res.body) != 0 {
		t.Errorf("delete case = status %d body %+v", res.status, res.body)
	}
	wantError(t, call(t, h, http.MethodDelete, caseBase), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodDelete, "/api/v1/captures/999/security/cases/"+strconv.FormatInt(created.ID, 10)), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodDelete, base+"/cases/abc"), http.StatusBadRequest, "bad_request")
	res = call(t, h, http.MethodGet, base+"/audit")
	decode(t, res, &audit)
	if res.status != http.StatusOK || audit.Total != 5 || len(audit.Items) != 5 || audit.Items[0].Action != "case.delete" {
		t.Errorf("audit after delete = status %d %+v", res.status, audit)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/api -run TestSecurityCaseAndAuditEndpoints`

Expected: FAIL，首个 `GET /security/cases` 返回 404 而非 200。

- [ ] **Step 3: 实现案件/导出/审计 API**

实现对应生产文件（完整文件如下）：`internal/api/api.go` 注册 6 条路由及 405 方法表；`internal/api/security_case.go` 实现案件 CRUD、导出下载（Markdown/JSON 头与文件名）与审计分页处理器。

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

`internal/api/security_case.go`（完整文件）：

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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/security"
	"github.com/sre-zone/acapa/internal/store"
)

type caseRequest struct {
	Title    string   `json:"title"`
	Note     string   `json:"note"`
	AlertIDs []string `json:"alert_ids"`
}

func (a *API) securityCases(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	items, err := a.store.Cases(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Items []model.Case `json:"items"`
	}{Items: items})
}

func (a *API) createSecurityCase(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	var req caseRequest
	if apiErr := decodeJSONBody(w, r, &req); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		writeError(w, r, badRequest("title is required"))
		return
	}
	if len(title) > 200 {
		writeError(w, r, badRequest("title is too long (max 200 bytes)"))
		return
	}
	note := strings.TrimSpace(req.Note)
	if len(note) > 2000 {
		writeError(w, r, badRequest("note is too long (max 2000 bytes)"))
		return
	}
	if len(req.AlertIDs) == 0 {
		writeError(w, r, badRequest("alert_ids is required"))
		return
	}
	for _, raw := range req.AlertIDs {
		id := strings.TrimSpace(raw)
		if id == "" || len(id) > 128 {
			writeError(w, r, badRequest("invalid alert_id %q", raw))
			return
		}
	}
	created, err := a.store.CreateCase(r.Context(), captureID, title, note, req.AlertIDs)
	if err != nil {
		if errors.Is(err, store.ErrAlertNotFound) {
			writeError(w, r, &Error{Status: http.StatusNotFound, Code: "not_found",
				Message: fmt.Sprintf("one or more alerts not found in capture %d", captureID)})
			return
		}
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (a *API) securityCase(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	caseID, apiErr := pathID(r, "case_id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	c, err := a.store.Case(r.Context(), captureID, caseID)
	if err != nil {
		writeError(w, r, storeError(err, "case", caseID))
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (a *API) deleteSecurityCase(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	caseID, apiErr := pathID(r, "case_id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if err := a.store.DeleteCase(r.Context(), captureID, caseID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, &Error{Status: http.StatusNotFound, Code: "not_found",
				Message: fmt.Sprintf("case %d not found in capture %d", caseID, captureID)})
			return
		}
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) exportSecurityCase(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	caseID, apiErr := pathID(r, "case_id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	format := strings.ToLower(queryText(r, "format"))
	if format == "" {
		format = "markdown"
	}
	if format != "markdown" && format != "json" {
		writeError(w, r, badRequest("invalid format %q: want markdown or json", queryText(r, "format")))
		return
	}
	export, err := a.store.CaseExport(r.Context(), captureID, caseID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, &Error{Status: http.StatusNotFound, Code: "not_found",
				Message: fmt.Sprintf("case %d not found in capture %d", caseID, captureID)})
			return
		}
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	baseName := "capture-" + strconv.FormatInt(captureID, 10) + "-case-" + strconv.FormatInt(caseID, 10)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if format == "json" {
		data, err := json.MarshalIndent(export, "", "  ")
		if err != nil {
			writeError(w, r, internal(err))
			return
		}
		data = append(data, '\n')
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+baseName+`.json"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
		return
	}
	body := security.FormatCaseMarkdown(*export)
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+baseName+`.md"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

func (a *API) securityAudit(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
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
	report, err := a.store.AuditEvents(r.Context(), captureID, limit, offset)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, report)
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test -count=1 ./...`

Expected: PASS（顶层 `--- PASS` 行数 317，起点 316，新增 `TestSecurityCaseAndAuditEndpoints`）

- [ ] **Step 5: 提交**

```bash
git add internal/api/api.go internal/api/security_case.go internal/api/security_case_test.go
git commit -m "feat: expose security cases, export and audit API"
```

---

### Task 4: 前端案件/审计类型、API 与辅助函数

**Files:**
- Modify: `web/src/api/types.ts`
- Modify: `web/src/api/security.ts`
- Modify: `web/src/lib/security.ts`
- Create: `web/src/lib/securityCase.test.ts`

**Interfaces:**
- Consumes: 任务 3 的 API 路由与 JSON 契约；既有 `apiGet`/`apiPost`/`apiDelete`、`Alert`/`SecurityReport` 类型与 `ownLookup`。
- Produces: `Case`/`CaseExport`/`AuditEvent`/`AuditReport` 类型；`getCases`/`createCase`/`getCase`/`deleteCase`/`caseExportURL`/`getAuditEvents`；`auditActionLabel`/`auditActionColor`。

先实现前端类型/API/标签辅助与 Vitest，任务 5 页面消费这些导出。

- [ ] **Step 1: 写失败测试**

`web/src/lib/securityCase.test.ts` 覆盖 5 个审计动作中文标签、空值 `—`、未知/原型键回退与颜色映射。RED 时 `security.ts` 缺少新导出，Vitest 加载失败。

`web/src/lib/securityCase.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import { auditActionColor, auditActionLabel } from './security';

describe('security case helpers', () => {
  it('labels audit actions with prototype-safe fallbacks', () => {
    expect(auditActionLabel('triage')).toBe('研判更新');
    expect(auditActionLabel('suppression.create')).toBe('添加抑制');
    expect(auditActionLabel('suppression.delete')).toBe('删除抑制');
    expect(auditActionLabel('case.create')).toBe('创建案件');
    expect(auditActionLabel('case.delete')).toBe('删除案件');
    expect(auditActionLabel('')).toBe('—');
    expect(auditActionLabel('custom')).toBe('custom');
    expect(auditActionLabel('constructor')).toBe('constructor');
    expect(auditActionColor('triage')).toBe('blue');
    expect(auditActionColor('case.create')).toBe('green');
    expect(auditActionColor('constructor')).toBe('default');
  });
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm exec vitest run src/lib/securityCase.test.ts`

Expected: FAIL，无法从 `./security` 导入 `auditActionLabel`/`auditActionColor`。

- [ ] **Step 3: 实现前端案件/审计类型、API 与辅助**

实现对应生产文件（完整文件如下）：`types.ts` 新增案件/导出/审计类型；`security.ts` 新增案件与审计 API 包装（含 `encodeURIComponent` 一致的路径拼接与导出 URL）；`lib/security.ts` 新增审计动作标签/颜色映射（`Object.hasOwn` 回退）。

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
  signals: string[];
  techniques: string[];
}

export interface IoC {
  value: string;
  kind: string;
  score: number;
  level: string;
  alerts: number;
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
```

`web/src/api/security.ts`（完整文件）：

```ts
import { apiDelete, apiGet, apiPatch, apiPost } from './client';
import type { AlertTriage, AuditReport, Case, SecurityReport, Suppression } from './types';

export type SecuritySeverity = 'all' | 'critical' | 'high' | 'medium' | 'low' | 'info';
export type SecurityCategory = 'all' | 'recon' | 'credential' | 'c2' | 'tls' | 'file';

export function getSecurityReport(
  captureId: number,
  options: {
    severity?: SecuritySeverity;
    category?: SecurityCategory;
    limit?: number;
    offset?: number;
  } = {},
): Promise<SecurityReport> {
  const qs = new URLSearchParams({
    severity: options.severity ?? 'all',
    category: options.category ?? 'all',
    limit: String(options.limit ?? 200),
    offset: String(options.offset ?? 0),
  });
  return apiGet<SecurityReport>(`/api/v1/captures/${captureId}/security?${qs.toString()}`);
}


export type TriageStatus = 'pending' | 'investigating' | 'confirmed' | 'dismissed' | 'escalated';

export function updateAlertTriage(
  captureId: number,
  alertId: string,
  options: { status: TriageStatus; note: string },
): Promise<AlertTriage> {
  return apiPatch<AlertTriage>(
    `/api/v1/captures/${captureId}/security/alerts/${encodeURIComponent(alertId)}`,
    options,
  );
}

export function getSuppressions(captureId: number): Promise<{ items: Suppression[] }> {
  return apiGet<{ items: Suppression[] }>(`/api/v1/captures/${captureId}/security/suppressions`);
}

export function createSuppression(
  captureId: number,
  options: { rule_id: string; value?: string; note?: string },
): Promise<Suppression> {
  return apiPost<Suppression>(`/api/v1/captures/${captureId}/security/suppressions`, options);
}

export function deleteSuppression(captureId: number, suppressionId: number): Promise<void> {
  return apiDelete(`/api/v1/captures/${captureId}/security/suppressions/${suppressionId}`);
}


export function getCases(captureId: number): Promise<{ items: Case[] }> {
  return apiGet<{ items: Case[] }>(`/api/v1/captures/${captureId}/security/cases`);
}

export function createCase(
  captureId: number,
  options: { title: string; note?: string; alert_ids: string[] },
): Promise<Case> {
  return apiPost<Case>(`/api/v1/captures/${captureId}/security/cases`, options);
}

export function getCase(captureId: number, caseId: number): Promise<Case> {
  return apiGet<Case>(`/api/v1/captures/${captureId}/security/cases/${caseId}`);
}

export function deleteCase(captureId: number, caseId: number): Promise<void> {
  return apiDelete(`/api/v1/captures/${captureId}/security/cases/${caseId}`);
}

export function caseExportURL(captureId: number, caseId: number, format: 'markdown' | 'json'): string {
  return `/api/v1/captures/${captureId}/security/cases/${caseId}/export?format=${format}`;
}


export function getAuditEvents(
  captureId: number,
  options: { limit?: number; offset?: number } = {},
): Promise<AuditReport> {
  const qs = new URLSearchParams({
    limit: String(options.limit ?? 200),
    offset: String(options.offset ?? 0),
  });
  return apiGet<AuditReport>(`/api/v1/captures/${captureId}/security/audit?${qs.toString()}`);
}
```

`web/src/lib/security.ts`（完整文件）：

```ts
import type { SecurityAlert, SecuritySummary } from '../api/types';

export const SECURITY_SEVERITIES: Array<{ value: string; label: string }> = [
  { value: 'critical', label: '严重' },
  { value: 'high', label: '高危' },
  { value: 'medium', label: '中危' },
  { value: 'low', label: '低危' },
  { value: 'info', label: '信息' },
];

export const SECURITY_CATEGORIES: Array<{ value: string; label: string }> = [
  { value: 'recon', label: '侦察' },
  { value: 'credential', label: '凭据访问' },
  { value: 'c2', label: '命令与控制' },
  { value: 'tls', label: '传输安全' },
  { value: 'file', label: '文件传输' },
];

const SEVERITY_LABELS: Record<string, string> = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
  info: '信息',
};

const SEVERITY_COLORS: Record<string, string> = {
  critical: 'magenta',
  high: 'red',
  medium: 'orange',
  low: 'blue',
  info: 'default',
};

const CATEGORY_LABELS: Record<string, string> = {
  recon: '侦察',
  credential: '凭据访问',
  c2: '命令与控制',
  tls: '传输安全',
  file: '文件传输',
};

const CATEGORY_COLORS: Record<string, string> = {
  recon: 'blue',
  credential: 'orange',
  c2: 'red',
  tls: 'purple',
  file: 'gold',
};

const KILL_CHAIN_LABELS: Record<string, string> = {
  reconnaissance: '侦察',
  delivery: '投递',
  'credential-access': '凭据访问',
  'command-and-control': '命令与控制',
  exfiltration: '数据渗出',
  'defense-evasion': '防御规避',
};

export const TRIAGE_STATUS_OPTIONS: Array<{ value: string; label: string }> = [
  { value: 'pending', label: '待研判' },
  { value: 'investigating', label: '调查中' },
  { value: 'confirmed', label: '已确认' },
  { value: 'dismissed', label: '已排除' },
  { value: 'escalated', label: '已升级' },
];

export const SECURITY_RULES: Array<{ value: string; label: string }> = [
  { value: 'port_scan', label: '端口扫描嫌疑' },
  { value: 'suspicious_port', label: '可疑端口通信' },
  { value: 'arp_spoof', label: 'ARP 欺骗嫌疑' },
  { value: 'cleartext_credentials', label: '明文凭据传输' },
  { value: 'dns_tunnel', label: 'DNS 隧道嫌疑' },
  { value: 'dga_domain', label: '疑似 DGA 域名' },
  { value: 'weak_tls', label: '弱 TLS 版本' },
  { value: 'suspicious_cert', label: '可疑 TLS 证书' },
  { value: 'suspicious_file', label: '可疑文件传输' },
];

export const KILL_CHAIN_ORDER = [
  'reconnaissance',
  'delivery',
  'credential-access',
  'command-and-control',
  'exfiltration',
  'defense-evasion',
];

const TRIAGE_LABELS: Record<string, string> = {
  pending: '待研判',
  investigating: '调查中',
  confirmed: '已确认',
  dismissed: '已排除',
  escalated: '已升级',
};

const TRIAGE_COLORS: Record<string, string> = {
  pending: 'default',
  investigating: 'processing',
  confirmed: 'success',
  dismissed: 'default',
  escalated: 'warning',
};

const RULE_LABELS: Record<string, string> = {
  port_scan: '端口扫描嫌疑',
  suspicious_port: '可疑端口通信',
  arp_spoof: 'ARP 欺骗嫌疑',
  cleartext_credentials: '明文凭据传输',
  dns_tunnel: 'DNS 隧道嫌疑',
  dga_domain: '疑似 DGA 域名',
  weak_tls: '弱 TLS 版本',
  suspicious_cert: '可疑 TLS 证书',
  suspicious_file: '可疑文件传输',
};

const ENTITY_KIND_LABELS: Record<string, string> = {
  ip: 'IP',
  domain: '域名',
  mac: 'MAC',
  hash: '哈希',
  file: '文件',
  other: '其他',
};

function ownLookup(map: Record<string, string>, key: string, fallback: string): string {
  return Object.hasOwn(map, key) ? map[key] : fallback;
}

export function severityLabel(severity: string): string {
  if (!severity) return '—';
  return ownLookup(SEVERITY_LABELS, severity, severity);
}

export function severityColor(severity: string): string {
  return ownLookup(SEVERITY_COLORS, severity, 'default');
}

export function categoryLabel(category: string): string {
  if (!category) return '—';
  return ownLookup(CATEGORY_LABELS, category, category);
}

export function categoryColor(category: string): string {
  return ownLookup(CATEGORY_COLORS, category, 'default');
}

export function killChainLabel(stage: string): string {
  if (!stage) return '—';
  return ownLookup(KILL_CHAIN_LABELS, stage, stage);
}

export function killChainCounts(
  summary: SecuritySummary | undefined,
): Array<{ stage: string; label: string; count: number }> {
  return KILL_CHAIN_ORDER.map((stage) => ({
    stage,
    label: killChainLabel(stage),
    count: summary?.kill_chain?.[stage] ?? 0,
  }));
}

export function entityKindLabel(kind: string): string {
  if (!kind) return '—';
  return ownLookup(ENTITY_KIND_LABELS, kind, kind);
}

export function attackTechnique(alert: SecurityAlert): string {
  if (alert.technique && alert.technique_name) return `${alert.technique} ${alert.technique_name}`;
  return alert.technique || alert.technique_name || '—';
}


export function triageStatusLabel(status: string): string {
  if (!status) return '待研判';
  return ownLookup(TRIAGE_LABELS, status, status);
}

export function triageStatusColor(status: string): string {
  return ownLookup(TRIAGE_COLORS, status, 'default');
}

const AUDIT_ACTION_LABELS: Record<string, string> = {
  triage: '研判更新',
  'suppression.create': '添加抑制',
  'suppression.delete': '删除抑制',
  'case.create': '创建案件',
  'case.delete': '删除案件',
};

const AUDIT_ACTION_COLORS: Record<string, string> = {
  triage: 'blue',
  'suppression.create': 'orange',
  'suppression.delete': 'default',
  'case.create': 'green',
  'case.delete': 'red',
};

export function auditActionLabel(action: string): string {
  if (!action) return '—';
  return ownLookup(AUDIT_ACTION_LABELS, action, action);
}

export function auditActionColor(action: string): string {
  return ownLookup(AUDIT_ACTION_COLORS, action, 'default');
}

export function ruleLabel(ruleID: string): string {
  if (!ruleID) return '—';
  return ownLookup(RULE_LABELS, ruleID, ruleID);
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test`

Expected: PASS（TypeScript 无错误；Vitest 18 个文件 73 个测试通过）

- [ ] **Step 5: 提交**

```bash
git add web/src/api/types.ts web/src/api/security.ts web/src/lib/security.ts web/src/lib/securityCase.test.ts
git commit -m "feat: add security case and audit frontend helpers"
```

---

### Task 5: 安全态势页案件/审计页签与 Playwright 验收

**Files:**
- Modify: `web/src/pages/workspace/Security/index.tsx`
- Test: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: 任务 4 的 `getCases`/`createCase`/`deleteCase`/`caseExportURL`/`getAuditEvents` 与类型/标签辅助；既有安全态势页报告/研判/抑制查询与失效、`App.useApp`、TanStack Query、Playwright 夹具 `buildSecurityPcap` 与验收流程（需先 `pnpm build`）。
- Produces: 案件 Tab（表单、多选告警、表格、Markdown/JSON 下载链接、Popconfirm 删除）、审计日志 Tab（时间/动作/对象/详情/操作者）、第八个 Playwright 验收用例。

实现案件与审计页签并补充端到端验收；既有 7 个 Playwright 用例保持通过。

- [ ] **Step 1: 写失败测试**

Playwright 新增第八个独立用例：上传 20 帧 `buildSecurityPcap()`（`issue.pcap`），断言 9 条告警；将 `ARP 欺骗嫌疑` 研判为“已确认”并填写备注 `case evidence`；切到“案件”页签创建 `Incident-1`（备注 `investigate arp`，关联 ARP 与端口扫描告警）；断言案件表 1 行；下载 Markdown/JSON 并校验文件名、正文/结构及研判状态/备注；Popconfirm 删除案件后恢复“暂无案件”；切到“审计日志”页签断言含“创建案件”“删除案件”“研判更新”。RED 时页面尚无“案件”页签/创建表单，用例定位失败。

`web/e2e/acceptance.spec.ts`（完整文件）：

```ts
import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { buildCredsPcap, buildDemoPcap, buildFlowsPcap, buildHostsPcap, buildSecurityPcap, buildTLSPcap } from './fixtures';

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
  expect(arpAlert.status).toBe('confirmed');
  expect(arpAlert.note).toBe('case evidence');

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
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm build && pnpm exec playwright test -g "export case evidence"`

Expected: FAIL，新用例等待“案件”页签/创建表单超时（页面尚未提供该功能）。

- [ ] **Step 3: 实现安全态势页案件与审计页签**

实现对应生产文件（完整文件如下）：`web/src/pages/workspace/Security/index.tsx` 增加案件查询/表单/表格/下载/删除与审计查询/表格；新增页签使用 `['security', ...]` 查询键并在创建/删除后失效 `['security']`。

`web/src/pages/workspace/Security/index.tsx`（完整文件）：

```tsx
import { useEffect, useState } from 'react';
import { Alert, App, Button, Card, Drawer, Empty, Input, Popconfirm, Select, Spin, Table, Tabs, Tag } from 'antd';
import type { TableProps } from 'antd';
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import {
  caseExportURL,
  createCase,
  createSuppression,
  deleteCase,
  deleteSuppression,
  getAuditEvents,
  getCases,
  getSecurityReport,
  getSuppressions,
  updateAlertTriage,
  type SecurityCategory,
  type SecuritySeverity,
  type TriageStatus,
} from '../../../api/security';
import type { AssetRisk, AuditEvent, Capture, Case, IoC, SecurityAlert, Suppression } from '../../../api/types';
import { formatCount } from '../../../lib/format';
import {
  attackTechnique,
  auditActionColor,
  auditActionLabel,
  categoryColor,
  categoryLabel,
  entityKindLabel,
  killChainCounts,
  killChainLabel,
  ruleLabel,
  SECURITY_CATEGORIES,
  SECURITY_RULES,
  SECURITY_SEVERITIES,
  TRIAGE_STATUS_OPTIONS,
  triageStatusColor,
  triageStatusLabel,
  severityColor,
  severityLabel,
} from '../../../lib/security';
import { formatLocalDateTime } from '../../../lib/time';
import { formatTableTotal } from '../../../lib/traffic';

const SEVERITY_OPTIONS = [{ value: 'all', label: '全部级别' }, ...SECURITY_SEVERITIES];
const CATEGORY_OPTIONS = [{ value: 'all', label: '全部分类' }, ...SECURITY_CATEGORIES];

export default function Security() {
  const capture = useOutletContext<Capture>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { message } = App.useApp();
  const [severity, setSeverity] = useState<SecuritySeverity>('all');
  const [category, setCategory] = useState<SecurityCategory>('all');
  const [tab, setTab] = useState('alerts');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const [selectedAlert, setSelectedAlert] = useState<SecurityAlert | null>(null);
  const [triageStatus, setTriageStatus] = useState<TriageStatus>('pending');
  const [triageNote, setTriageNote] = useState('');
  const [savingTriage, setSavingTriage] = useState(false);
  const [suppressionRule, setSuppressionRule] = useState('port_scan');
  const [suppressionValue, setSuppressionValue] = useState('');
  const [suppressionNote, setSuppressionNote] = useState('');
  const [savingSuppression, setSavingSuppression] = useState(false);
  const [caseTitle, setCaseTitle] = useState('');
  const [caseNote, setCaseNote] = useState('');
  const [selectedCaseAlertIDs, setSelectedCaseAlertIDs] = useState<string[]>([]);
  const [creatingCase, setCreatingCase] = useState(false);
  const polling = isActiveStatus(capture.status) ? 1000 : false;

  const query = useQuery({
    queryKey: ['security', capture.id, severity, category, page, pageSize],
    queryFn: () =>
      getSecurityReport(capture.id, {
        severity,
        category,
        limit: pageSize,
        offset: (page - 1) * pageSize,
      }),
    refetchInterval: polling,
    placeholderData: keepPreviousData,
  });

  useEffect(() => {
    if (!query.data || query.isFetching) return;
    const maxPage = Math.max(1, Math.ceil(query.data.total / pageSize));
    if (page > maxPage) setPage(maxPage);
  }, [query.data, query.isFetching, page, pageSize]);

  const suppressionsQuery = useQuery({
    queryKey: ['security', 'suppressions', capture.id],
    queryFn: () => getSuppressions(capture.id),
    refetchInterval: polling,
  });

  const casesQuery = useQuery({
    queryKey: ['security', 'cases', capture.id],
    queryFn: () => getCases(capture.id),
    refetchInterval: polling,
  });

  const auditQuery = useQuery({
    queryKey: ['security', 'audit', capture.id],
    queryFn: () => getAuditEvents(capture.id, { limit: 200 }),
    refetchInterval: polling,
  });

  const openTriage = (alert: SecurityAlert) => {
    setSelectedAlert(alert);
    setTriageStatus((alert.status || 'pending') as TriageStatus);
    setTriageNote(alert.note ?? '');
  };

  const saveTriage = async () => {
    if (!selectedAlert) return;
    const alertID = selectedAlert.id;
    setSavingTriage(true);
    try {
      await updateAlertTriage(capture.id, alertID, { status: triageStatus, note: triageNote });
      message.success('研判状态已保存');
      setSelectedAlert((current) => (current?.id === alertID ? null : current));
      await queryClient.invalidateQueries({ queryKey: ['security'] });
    } catch (err) {
      message.error(`保存研判失败：${errorMessage(err)}`);
    } finally {
      setSavingTriage(false);
    }
  };

  const addSuppression = async () => {
    const value = suppressionValue.trim();
    const note = suppressionNote.trim();
    const existing = suppressionsQuery.data?.items.find(
      (item) => item.rule_id === suppressionRule && item.value === value,
    );
    setSavingSuppression(true);
    try {
      await createSuppression(capture.id, {
        rule_id: suppressionRule,
        value: suppressionValue,
        note: note === '' && existing ? existing.note : suppressionNote,
      });
      message.success(existing ? '抑制规则已更新' : '抑制规则已添加');
      setSuppressionValue('');
      setSuppressionNote('');
      await queryClient.invalidateQueries({ queryKey: ['security'] });
    } catch (err) {
      message.error(`添加抑制规则失败：${errorMessage(err)}`);
    } finally {
      setSavingSuppression(false);
    }
  };

  const removeSuppression = async (id: number) => {
    try {
      await deleteSuppression(capture.id, id);
      message.success('抑制规则已删除');
      await queryClient.invalidateQueries({ queryKey: ['security'] });
    } catch (err) {
      message.error(`删除抑制规则失败：${errorMessage(err)}`);
    }
  };

  const createCaseHandler = async () => {
    if (!caseTitle.trim()) {
      message.error('请输入案件标题');
      return;
    }
    if (selectedCaseAlertIDs.length === 0) {
      message.error('请选择至少一条告警');
      return;
    }
    setCreatingCase(true);
    try {
      await createCase(capture.id, {
        title: caseTitle,
        note: caseNote,
        alert_ids: selectedCaseAlertIDs,
      });
      message.success('案件已创建');
      setCaseTitle('');
      setCaseNote('');
      setSelectedCaseAlertIDs([]);
      await queryClient.invalidateQueries({ queryKey: ['security'] });
    } catch (err) {
      message.error(`创建案件失败：${errorMessage(err)}`);
    } finally {
      setCreatingCase(false);
    }
  };

  const removeCase = async (caseId: number) => {
    try {
      await deleteCase(capture.id, caseId);
      message.success('案件已删除');
      await queryClient.invalidateQueries({ queryKey: ['security'] });
    } catch (err) {
      message.error(`删除案件失败：${errorMessage(err)}`);
    }
  };

  const alertColumns: TableProps<SecurityAlert>['columns'] = [
    {
      title: '严重级别',
      key: 'severity',
      width: 96,
      render: (_, alert) => (
        <Tag color={severityColor(alert.severity)} style={{ marginInlineEnd: 0 }}>
          {severityLabel(alert.severity)}
        </Tag>
      ),
    },
    {
      title: '研判状态',
      key: 'status',
      width: 100,
      render: (_, alert) => (
        <Tag color={triageStatusColor(alert.status)} style={{ marginInlineEnd: 0 }} title={alert.note || alert.status}>
          {triageStatusLabel(alert.status)}
        </Tag>
      ),
    },
    {
      title: '规则 / 标题',
      key: 'title',
      width: 180,
      render: (_, alert) => (
        <div>
          <div>{alert.title}</div>
          <div className="page-subtitle mono">{alert.rule_id}</div>
        </div>
      ),
    },
    {
      title: '攻击链阶段',
      key: 'kill_chain',
      width: 110,
      render: (_, alert) => (
        <Tag style={{ marginInlineEnd: 0 }} title={alert.kill_chain}>
          {killChainLabel(alert.kill_chain)}
        </Tag>
      ),
    },
    {
      title: '分类',
      key: 'category',
      width: 110,
      render: (_, alert) => (
        <Tag color={categoryColor(alert.category)} style={{ marginInlineEnd: 0 }}>
          {categoryLabel(alert.category)}
        </Tag>
      ),
    },
    {
      title: 'ATT&CK',
      key: 'technique',
      width: 250,
      ellipsis: true,
      render: (_, alert) => (
        <span className="mono" title={`${attackTechnique(alert)} (${alert.tactic})`}>
          {attackTechnique(alert)}
        </span>
      ),
    },
    { title: '描述', key: 'description', width: 280, ellipsis: true, render: (_, alert) => <span title={alert.description}>{alert.description}</span> },
    {
      title: '实体',
      key: 'entities',
      width: 190,
      ellipsis: true,
      render: (_, alert) => {
        const text = alert.entities.map((item) => item.value).join('、');
        return <span className="mono" title={text}>{text || '—'}</span>;
      },
    },
    { title: '证据包', key: 'seq', width: 80, align: 'right', render: (_, alert) => <span className="mono">{alert.evidence_seq > 0 ? alert.evidence_seq : '—'}</span> },
    { title: '首次时间', key: 'first', width: 165, render: (_, alert) => <span className="mono">{alert.first_ts ? formatLocalDateTime(alert.first_ts) : '—'}</span> },
    {
      title: '操作',
      key: 'triage',
      width: 90,
      fixed: 'right',
      render: (_, alert) => (
        <Button
          size="small"
          onClick={(event) => {
            event.stopPropagation();
            openTriage(alert);
          }}
        >
          研判
        </Button>
      ),
    },
  ];

  const assetColumns: TableProps<AssetRisk>['columns'] = [
    { title: '资产', key: 'asset', width: 190, ellipsis: true, render: (_, item) => <span className="mono" title={item.asset}>{item.asset}</span> },
    { title: '类型', key: 'kind', width: 80, render: (_, item) => <Tag style={{ marginInlineEnd: 0 }}>{entityKindLabel(item.kind)}</Tag> },
    { title: '风险分', key: 'score', width: 90, align: 'right', render: (_, item) => <span className="mono">{item.score}</span> },
    {
      title: '等级',
      key: 'level',
      width: 90,
      render: (_, item) => (
        <Tag color={severityColor(item.level)} style={{ marginInlineEnd: 0 }}>
          {severityLabel(item.level)}
        </Tag>
      ),
    },
    { title: '告警数', key: 'alerts', width: 80, align: 'right', render: (_, item) => <span className="mono">{formatCount(item.alerts)}</span> },
    {
      title: '命中信号',
      key: 'signals',
      ellipsis: true,
      render: (_, item) => <span title={item.signals.join('、')}>{item.signals.join('、') || '—'}</span>,
    },
    {
      title: 'ATT&CK',
      key: 'techniques',
      width: 180,
      ellipsis: true,
      render: (_, item) => <span className="mono" title={item.techniques.join(', ')}>{item.techniques.join(', ') || '—'}</span>,
    },
  ];

  const iocColumns: TableProps<IoC>['columns'] = [
    { title: '指标', key: 'value', width: 240, ellipsis: true, render: (_, item) => <span className="mono" title={item.value}>{item.value}</span> },
    { title: '类型', key: 'kind', width: 80, render: (_, item) => <Tag style={{ marginInlineEnd: 0 }}>{entityKindLabel(item.kind)}</Tag> },
    { title: '评分', key: 'score', width: 90, align: 'right', render: (_, item) => <span className="mono">{item.score}</span> },
    {
      title: '等级',
      key: 'level',
      width: 90,
      render: (_, item) => (
        <Tag color={severityColor(item.level)} style={{ marginInlineEnd: 0 }}>
          {severityLabel(item.level)}
        </Tag>
      ),
    },
    { title: '告警数', key: 'alerts', width: 80, align: 'right', render: (_, item) => <span className="mono">{formatCount(item.alerts)}</span> },
    {
      title: '命中信号',
      key: 'signals',
      ellipsis: true,
      render: (_, item) => <span title={item.signals.join('、')}>{item.signals.join('、') || '—'}</span>,
    },
    {
      title: 'ATT&CK',
      key: 'techniques',
      width: 180,
      ellipsis: true,
      render: (_, item) => <span className="mono" title={item.techniques.join(', ')}>{item.techniques.join(', ') || '—'}</span>,
    },
  ];

  const suppressionColumns: TableProps<Suppression>['columns'] = [
    {
      title: '规则',
      key: 'rule',
      width: 210,
      render: (_, item) => (
        <div>
          <div>{ruleLabel(item.rule_id)}</div>
          <div className="page-subtitle mono">{item.rule_id}</div>
        </div>
      ),
    },
    {
      title: '匹配值',
      key: 'value',
      width: 220,
      ellipsis: true,
      render: (_, item) => <span className="mono" title={item.value}>{item.value || '全部实体'}</span>,
    },
    {
      title: '备注',
      key: 'note',
      ellipsis: true,
      render: (_, item) => <span title={item.note}>{item.note || '—'}</span>,
    },
    {
      title: '创建时间',
      key: 'created',
      width: 165,
      render: (_, item) => <span className="mono">{item.created_at ? formatLocalDateTime(item.created_at) : '—'}</span>,
    },
    {
      title: '操作',
      key: 'delete',
      width: 90,
      render: (_, item) => (
        <Popconfirm title="删除这条抑制规则？" okText="删除" cancelText="取消" onConfirm={() => removeSuppression(item.id)}>
          <Button size="small" danger>
            删除
          </Button>
        </Popconfirm>
      ),
    },
  ];

  const caseColumns: TableProps<Case>['columns'] = [
    {
      title: '案件',
      key: 'title',
      width: 260,
      render: (_, item) => (
        <div>
          <div>{item.title}</div>
          {item.note && <div className="page-subtitle">{item.note}</div>}
        </div>
      ),
    },
    {
      title: '关联告警',
      key: 'alerts',
      width: 90,
      align: 'right',
      render: (_, item) => <span className="mono">{formatCount(item.alert_ids.length)}</span>,
    },
    {
      title: '创建时间',
      key: 'created',
      width: 165,
      render: (_, item) => <span className="mono">{item.created_at ? formatLocalDateTime(item.created_at) : '—'}</span>,
    },
    {
      title: '更新时间',
      key: 'updated',
      width: 165,
      render: (_, item) => <span className="mono">{item.updated_at ? formatLocalDateTime(item.updated_at) : '—'}</span>,
    },
    {
      title: '操作',
      key: 'actions',
      width: 220,
      render: (_, item) => (
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <a href={caseExportURL(capture.id, item.id, 'markdown')} download>
            Markdown
          </a>
          <a href={caseExportURL(capture.id, item.id, 'json')} download>
            JSON
          </a>
          <Popconfirm title="删除这个案件？" okText="删除" cancelText="取消" onConfirm={() => removeCase(item.id)}>
            <Button size="small" danger>
              删除
            </Button>
          </Popconfirm>
        </div>
      ),
    },
  ];

  const auditColumns: TableProps<AuditEvent>['columns'] = [
    {
      title: '时间',
      key: 'time',
      width: 165,
      render: (_, item) => <span className="mono">{item.created_at ? formatLocalDateTime(item.created_at) : '—'}</span>,
    },
    {
      title: '动作',
      key: 'action',
      width: 110,
      render: (_, item) => (
        <Tag color={auditActionColor(item.action)} style={{ marginInlineEnd: 0 }} title={item.action}>
          {auditActionLabel(item.action)}
        </Tag>
      ),
    },
    {
      title: '对象',
      key: 'target',
      width: 220,
      ellipsis: true,
      render: (_, item) => <span className="mono" title={item.target}>{item.target || '—'}</span>,
    },
    {
      title: '详情',
      key: 'detail',
      ellipsis: true,
      render: (_, item) => <span title={item.detail}>{item.detail || '—'}</span>,
    },
    {
      title: '操作者',
      key: 'actor',
      width: 100,
      render: (_, item) => <span className="mono">{item.actor}</span>,
    },
  ];

  let body;
  if (query.isPending && !query.data) {
    body = <div style={{ textAlign: 'center', padding: 64 }}><Spin /></div>;
  } else if (query.isError && !query.data) {
    body = <Alert type="error" showIcon message="加载安全报告失败" description={errorMessage(query.error)} />;
  } else if (query.data) {
    const data = query.data;
    const summary = data.summary;
    const staleErrorAlert = query.isError && (
      <Alert type="error" showIcon message="加载安全报告失败" description={errorMessage(query.error)} style={{ marginBottom: 12 }} />
    );
    const alertsBody = (
      <>
        <div className="security-filters" style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
          <Select
            value={severity}
            options={SEVERITY_OPTIONS}
            style={{ width: 140 }}
            onChange={(value) => {
              setSeverity(value as SecuritySeverity);
              setPage(1);
            }}
          />
          <Select
            value={category}
            options={CATEGORY_OPTIONS}
            style={{ width: 160 }}
            onChange={(value) => {
              setCategory(value as SecurityCategory);
              setPage(1);
            }}
          />
        </div>
        {data.total === 0 ? (
          <Empty description="暂无告警数据" />
        ) : (
          <Table<SecurityAlert>
            rowKey={(alert) => alert.id}
            size="small"
            className="packet-table"
            columns={alertColumns}
            dataSource={data.items}
            loading={query.isFetching}
            onRow={(alert) => ({
              onClick: () => {
                if (!alert.filter) return;
                navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: alert.filter }).toString()}`);
              },
              style: { cursor: alert.filter ? 'pointer' : 'default' },
            })}
            pagination={{
              current: page,
              pageSize,
              total: data.total,
              showSizeChanger: true,
              pageSizeOptions: ['50', '100', '200'],
              showTotal: (total) => `共 ${formatCount(total)} 条`,
              onChange: (nextPage, nextSize) => {
                if (nextSize !== pageSize) {
                  setPage(1);
                  setPageSize(nextSize);
                } else {
                  setPage(nextPage);
                }
              },
            }}
            scroll={{ x: 1650 }}
          />
        )}
      </>
    );
    const assetsBody = data.assets.length === 0 ? (
      <Empty description="暂无资产风险数据" />
    ) : (
      <Table<AssetRisk>
        rowKey={(item) => `${item.kind}-${item.asset}`}
        size="small"
        className="packet-table"
        columns={assetColumns}
        dataSource={data.assets}
        pagination={{
          defaultPageSize: 50,
          showSizeChanger: true,
          pageSizeOptions: ['50', '100', '200'],
          showTotal: (total) => formatTableTotal(total, total),
        }}
        scroll={{ x: 1000 }}
      />
    );
    const iocsBody = data.iocs.length === 0 ? (
      <Empty description="暂无威胁指标" />
    ) : (
      <Table<IoC>
        rowKey={(item) => `${item.kind}-${item.value}`}
        size="small"
        className="packet-table"
        columns={iocColumns}
        dataSource={data.iocs}
        pagination={{
          defaultPageSize: 50,
          showSizeChanger: true,
          pageSizeOptions: ['50', '100', '200'],
          showTotal: (total) => formatTableTotal(total, total),
        }}
        scroll={{ x: 1050 }}
      />
    );
    const suppressionsBody = (() => {
      if (suppressionsQuery.isPending && !suppressionsQuery.data) {
        return <div style={{ textAlign: 'center', padding: 48 }}><Spin /></div>;
      }
      if (suppressionsQuery.isError && !suppressionsQuery.data) {
        return <Alert type="error" showIcon message="加载抑制规则失败" description={errorMessage(suppressionsQuery.error)} />;
      }
      const items = suppressionsQuery.data?.items ?? [];
      return (
        <>
          {suppressionsQuery.isError && (
            <Alert type="error" showIcon message="加载抑制规则失败" description={errorMessage(suppressionsQuery.error)} style={{ marginBottom: 12 }} />
          )}
          <div className="suppression-form" style={{ display: 'flex', gap: 8, marginBottom: 12, flexWrap: 'wrap' }}>
            <Select
              value={suppressionRule}
              options={SECURITY_RULES}
              style={{ width: 190 }}
              onChange={(value) => setSuppressionRule(value)}
            />
            <Input
              value={suppressionValue}
              onChange={(event) => setSuppressionValue(event.target.value)}
              placeholder="匹配实体值（留空抑制整条规则）"
              style={{ width: 260 }}
            />
            <Input
              value={suppressionNote}
              onChange={(event) => setSuppressionNote(event.target.value)}
              placeholder="抑制备注（可选）"
              style={{ width: 220 }}
            />
            <Button type="primary" loading={savingSuppression} onClick={addSuppression}>
              添加抑制
            </Button>
          </div>
          {items.length === 0 ? (
            <Empty description="暂无抑制规则" />
          ) : (
            <Table<Suppression>
              rowKey={(item) => item.id}
              size="small"
              className="packet-table"
              columns={suppressionColumns}
              dataSource={items}
              loading={suppressionsQuery.isFetching}
              pagination={{
                defaultPageSize: 50,
                showSizeChanger: true,
                pageSizeOptions: ['50', '100', '200'],
                showTotal: (total) => formatTableTotal(total, total),
              }}
              scroll={{ x: 900 }}
            />
          )}
        </>
      );
    })();
    const casesBody = (() => {
      if (casesQuery.isPending && !casesQuery.data) {
        return <div style={{ textAlign: 'center', padding: 48 }}><Spin /></div>;
      }
      if (casesQuery.isError && !casesQuery.data) {
        return <Alert type="error" showIcon message="加载案件失败" description={errorMessage(casesQuery.error)} />;
      }
      const items = casesQuery.data?.items ?? [];
      const alertOptions = (data.items ?? []).map((alert) => ({
        value: alert.id,
        label: `${severityLabel(alert.severity)} ${alert.title}（${alert.rule_id}）`,
      }));
      return (
        <>
          {casesQuery.isError && (
            <Alert type="error" showIcon message="加载案件失败" description={errorMessage(casesQuery.error)} style={{ marginBottom: 12 }} />
          )}
          <div className="case-form" style={{ display: 'flex', gap: 8, marginBottom: 12, flexWrap: 'wrap' }}>
            <Input
              value={caseTitle}
              onChange={(event) => setCaseTitle(event.target.value)}
              placeholder="案件标题"
              style={{ width: 200 }}
            />
            <Input
              value={caseNote}
              onChange={(event) => setCaseNote(event.target.value)}
              placeholder="案件备注（可选）"
              style={{ width: 240 }}
            />
            <Select
              mode="multiple"
              value={selectedCaseAlertIDs}
              options={alertOptions}
              placeholder="选择关联告警"
              style={{ minWidth: 320, flex: '1 1 320px' }}
              onChange={(values) => setSelectedCaseAlertIDs(values as string[])}
            />
            <Button type="primary" loading={creatingCase} onClick={createCaseHandler}>
              创建案件
            </Button>
          </div>
          {items.length === 0 ? (
            <Empty description="暂无案件" />
          ) : (
            <Table<Case>
              rowKey={(item) => item.id}
              size="small"
              className="packet-table"
              columns={caseColumns}
              dataSource={items}
              loading={casesQuery.isFetching}
              pagination={{
                defaultPageSize: 50,
                showSizeChanger: true,
                pageSizeOptions: ['50', '100', '200'],
                showTotal: (total) => formatTableTotal(total, total),
              }}
              scroll={{ x: 1000 }}
            />
          )}
        </>
      );
    })();
    const auditBody = (() => {
      if (auditQuery.isPending && !auditQuery.data) {
        return <div style={{ textAlign: 'center', padding: 48 }}><Spin /></div>;
      }
      if (auditQuery.isError && !auditQuery.data) {
        return <Alert type="error" showIcon message="加载审计日志失败" description={errorMessage(auditQuery.error)} />;
      }
      const items = auditQuery.data?.items ?? [];
      return (
        <>
          {auditQuery.isError && (
            <Alert type="error" showIcon message="加载审计日志失败" description={errorMessage(auditQuery.error)} style={{ marginBottom: 12 }} />
          )}
          {items.length === 0 ? (
            <Empty description="暂无审计日志" />
          ) : (
            <Table<AuditEvent>
              rowKey={(item) => item.id}
              size="small"
              className="packet-table"
              columns={auditColumns}
              dataSource={items}
              loading={auditQuery.isFetching}
              pagination={{
                defaultPageSize: 50,
                showSizeChanger: true,
                pageSizeOptions: ['50', '100', '200'],
                showTotal: (total) =>
                  auditQuery.data && auditQuery.data.total > items.length
                    ? formatTableTotal(items.length, auditQuery.data.total)
                    : formatTableTotal(total, total),
              }}
              scroll={{ x: 900 }}
            />
          )}
        </>
      );
    })();
    body = (
      <>
        {staleErrorAlert}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">告警总数</div><div className="kpi-value mono">{formatCount(summary.total)}</div></div>
          <div className="kpi-card"><div className="kpi-label">严重</div><div className="kpi-value mono">{formatCount(summary.critical)}</div></div>
          <div className="kpi-card"><div className="kpi-label">高危</div><div className="kpi-value mono">{formatCount(summary.high)}</div></div>
          <div className="kpi-card"><div className="kpi-label">中危</div><div className="kpi-value mono">{formatCount(summary.medium)}</div></div>
          <div className="kpi-card"><div className="kpi-label">资产风险</div><div className="kpi-value mono">{formatCount(summary.assets)}</div></div>
          <div className="kpi-card"><div className="kpi-label">威胁指标</div><div className="kpi-value mono">{formatCount(summary.iocs)}</div></div>
          <div className="kpi-card"><div className="kpi-label">已抑制</div><div className="kpi-value mono">{formatCount(summary.suppressed)}</div></div>
        </div>
        <div className="kill-chain-strip" style={{ display: 'flex', gap: 8, marginBottom: 16, flexWrap: 'wrap' }}>
          {killChainCounts(summary).map((item) => (
            <div
              key={item.stage}
              className="kill-chain-stage"
              style={{ flex: '1 1 120px', background: '#0f1216', border: '1px solid #2a313a', borderRadius: 6, padding: '8px 12px' }}
            >
              <div className="page-subtitle">{item.label}</div>
              <div className="mono" style={{ fontSize: 18 }}>{formatCount(item.count)}</div>
            </div>
          ))}
        </div>
        <Tabs
          activeKey={tab}
          onChange={setTab}
          items={[
            { key: 'alerts', label: '告警队列', children: alertsBody },
            { key: 'assets', label: '资产风险榜', children: assetsBody },
            { key: 'iocs', label: 'IoC 指标', children: iocsBody },
            { key: 'cases', label: '案件', children: casesBody },
            { key: 'suppressions', label: '抑制规则', children: suppressionsBody },
            { key: 'audit', label: '审计日志', children: auditBody },
          ]}
        />
      </>
    );
  }

  return (
    <Card
      title="安全分析与态势研判"
      extra={<span className="page-subtitle">基于内置诊断规则评估主机/应用层事实；点击告警行查看对应数据包</span>}
    >
      {body}
      <Drawer
        open={selectedAlert !== null}
        onClose={() => {
          if (!savingTriage) setSelectedAlert(null);
        }}
        width={520}
        title={selectedAlert ? `研判告警：${selectedAlert.title}` : '研判告警'}
        destroyOnHidden
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div>
            <div className="page-subtitle" style={{ marginBottom: 4 }}>研判状态</div>
            <Select
              value={triageStatus}
              options={TRIAGE_STATUS_OPTIONS}
              style={{ width: '100%' }}
              onChange={(value) => setTriageStatus(value as TriageStatus)}
            />
          </div>
          <div>
            <div className="page-subtitle" style={{ marginBottom: 4 }}>备注</div>
            <Input.TextArea
              value={triageNote}
              onChange={(event) => setTriageNote(event.target.value)}
              rows={4}
              maxLength={2000}
              showCount
              placeholder="研判备注（可选）"
            />
          </div>
          {selectedAlert && (
            <div className="page-subtitle">
              规则 {ruleLabel(selectedAlert.rule_id)}（{selectedAlert.rule_id}）· 证据包 #{selectedAlert.evidence_seq}
            </div>
          )}
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <Button disabled={savingTriage} onClick={() => setSelectedAlert(null)}>取消</Button>
            <Button type="primary" loading={savingTriage} onClick={saveTriage}>
              保存研判
            </Button>
          </div>
        </div>
      </Drawer>
    </Card>
  );
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build && pnpm e2e`

Expected: PASS（TypeScript 无错误；Vitest 18 个文件 73 个测试通过；构建成功；Playwright 8 个验收通过，约 34 秒）

- [ ] **Step 5: 提交**

```bash
git add web/src/pages/workspace/Security/index.tsx web/e2e/acceptance.spec.ts
git commit -m "feat: add security cases and audit UI"
```

---

## 执行后修订（2026-12-17）

按 Subagent-driven 方式在 worktree `app-cases` 执行 5 个任务并 fast-forward 合并到本地 `main`。实现提交为 `46dcfe1`（Task 1 模型/导出）、`27c3417`（Task 2 迁移与存储）、`90a7502`（Task 3 API）、`cdaca6a`（Task 4 前端类型/API/辅助）、`f146727`（Task 5 案件/审计页签与验收）、收尾修复 `9d1adb4`。整分支终审结论 **READY TO MERGE**（无 Critical/Important，7 个 Minor），随后进行一轮收尾修复并经定向复审 APPROVED。合并后 `main` 代码提交为 `9d1adb4`。

### 最终验证（合并后 main，`9d1adb4`）

- Go：`gofmt -l internal cmd` 无输出，`go vet ./...` 无输出，`go test -count=1 ./...` 全通过，顶层 `--- PASS` 317 行（起点 312）；`go.mod`、`go.sum`、`web/pnpm-lock.yaml`、`web/package.json` 未变化；新增迁移 `008_cases.sql`。
- 前端：`npx tsc --noEmit` 通过；`pnpm test` 18 个文件 73 个测试通过；`pnpm build` 成功；`pnpm e2e` 8 个 Playwright 验收通过（约 33.9 秒）。
- 任务评审：Task 1–5 均 Spec/Quality Approved，无任务内修复轮次；终审 READY TO MERGE；收尾修复后定向复审 APPROVED。

### 裁决与修复记录

1. **终审结论 READY TO MERGE 后的收尾修复（`9d1adb4`）**：针对终审非阻塞 Minor 中选择 6 项进行修复：
   - GET 案件缺失捕获/案件 404 消息统一为 `case <case_id> not found in capture <capture_id>`（与 DELETE/export 一致）。
   - `FormatCaseMarkdown` 对用户可控/自由文本字段（案件标题/备注、告警标题/备注/描述/修复建议、实体、过滤器）做换行折叠单行化，过滤器内反引号替换为单引号并始终输出 `- Filter:` 行；补充换行注入/空过滤器测试。
   - 案件表单缓存已见过的告警标签（`alertLabels` effect 合并当前页标签，无变化时返回原对象避免重渲染循环），过滤/翻页后已选告警标签仍保留；输入框加 `maxLength={200}/{2000}` 并在提交前 trim。
   - 第八个 Playwright 用例对 `arpAlert` 先断言 `toBeDefined()` 再校验状态/备注。
   - 定向复审 APPROVED，未发现新增 Critical/Important。
2. **接受的非阻塞 Minor**：
   - `inlineMarkdown` 将连续换行折叠为单个空格间的多个空格（按建议实现，不影响结构）。
   - 过滤器反引号替换无独立测试断言；`alertLabels` 在单次页面会话内累积已浏览告警标签（上限为该捕获告警数量，属预期保留行为），首帧数据到达后 options 下一渲染生效。
   - API 测试未覆盖缺捕获 GET 案件、非正 `case_id`、空白告警 ID 去除与组合 `limit<=0/offset<0` 路径，以及 `DeleteSuppression` 的 `sql.ErrNoRows`/冗余分支风格 nit，均由 store 层测试或实现简单性覆盖，记录为后续打磨。
   - Task 1–5 评审 Minor（Markdown 原始文本、nil AlertIDs 测试缺口、校验顺序/冗余 select-delete/负 limit 测试、format 大小写宽容/GET 缺捕获消息/边界测试缺、已选告警标签丢失/e2e 断言）已在收尾修复处理主要项，其余接受。
3. **产物与清理**：worktree 的 `web/node_modules` 符号链接与 `web/tsconfig.tsbuildinfo` 未入库，合并前已清理；构建、增量与 e2e 产物未提交。合并后清理 worktree、分支、SDD 工作区与 `/tmp/acapa-plan17`。

### 明确阶段限制

见 spec §17.11.4：案件仅关联当前捕获告警 ID、不存证据快照，导出为实时评估结果（重解析清空案件与审计）；无操作者身份（固定 `analyst`，无鉴权前提）、无案件编辑/合并/状态流转、无 HTML/CSV 导出；审计按 offset 分页并保留历史；导出不含原始包字节（仅证据包序号与显示过滤器）；扩展检测规则与外部情报评分留待 5b-3。

### 下一阶段交接

阶段 5b-2 已交付案件/审计模型与 Markdown 导出、迁移 008 与案件/审计存储（含 triage/抑制/案件审计钩子与重解析/删除清理）、案件 CRUD/导出下载/审计 API、前端类型/API/审计标签辅助、安全态势页“案件”“审计日志”页签及第八个 Playwright 验收。阶段 5 主体研判工作流完成；后续第 5b-3 计划扩展检测规则/情报评分增强（或按用户优先级进入第 6 阶段报告与平台能力）。
