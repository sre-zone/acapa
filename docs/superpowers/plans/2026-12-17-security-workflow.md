# 研判裁决与抑制规则 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 PacketLens 阶段 5b-1：为安全态势告警增加服务端持久化的研判状态/备注（待研判/调查中/已确认/已排除/已升级）与按捕获生效的抑制规则（整条规则或按实体值匹配），集成进 `/security` 报告（抑制命中从队列/摘要/资产榜/IoC 排除并计数），新增工作流 API 与前端研判抽屉、抑制规则页签及第七个 Playwright 验收。

**Architecture:** 新增迁移 `007_workflow.sql`（`capture_alert_triage`、`capture_suppressions`），重解析时清空；`model`/`internal/security` 扩展告警状态、摘要 `suppressed`、`AlertTriage`/`Suppression` 类型与 `Options.Triage/Suppressions`、`Evaluate`、`ValidRuleID`；`Store` 重构事实装载并在只读事务内加载工作流，新增 `SetAlertTriage`、`Suppressions`、`CreateSuppression`、`DeleteSuppression`；`internal/api/security.go` 增加 PATCH 告警研判与抑制规则 CRUD 路由；前端扩展 API 类型/客户端、标签辅助、安全态势页研判抽屉与抑制规则页签，并补充第七个 Playwright 用例。

**Tech Stack:** Go 1.27.5、`modernc.org/sqlite` v1.64.0；React 19 + TypeScript + antd 6 + TanStack Query 5 + Vitest + Playwright。不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md` 第 17.10 节（阶段 5b-1），以及第 17.9 节既有安全引擎/API/前端约束与第 5、9、10、11、12 节。

**验证记录:** 计划写完后把本文档中的代码块原样抽出，在仓库外的临时副本按任务重放：每个任务的 RED 检查点按预期失败，GREEN 检查点通过；各任务结束时 Go 顶层 `--- PASS` 行数依次为 309、311、312、312、312（起点 306）；Vitest 在任务 4/5 均为 17 个文件 72 个通过；任务 5 的 Playwright 验收 7 个通过（约 29 秒）。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 17.10.1 `Alert.status/note`、`SecuritySummary.suppressed`、`AlertTriage`/`Suppression` 类型、`ValidTriageStatus`、`ValidRuleID`、`Evaluate`、`Options.Triage/Suppressions` 与报告抑制计算 | 任务 1 |
| 17.10.2 迁移 `007_workflow.sql`、`StartCapture` 清理、`loadSecurityFacts` 重构、报告加载工作流、`SetAlertTriage`/`Suppressions`/`CreateSuppression`/`DeleteSuppression`、`ErrAlertNotFound` 与 schema 测试 | 任务 2 |
| 17.10.3 PATCH 告警研判、GET/POST 抑制规则、DELETE 抑制规则、参数校验/错误码/405 方法表 | 任务 3 |
| 17.10.4 前端 client/types/API 封装、研判状态/规则标签与原型键安全、既有测试夹具更新与新增 Vitest | 任务 4 |
| 17.10.4 安全态势页 KPI“已抑制”、告警状态列与“研判”抽屉、抑制规则表单/表格/删除、第七个 Playwright 验收与既有验收保留 | 任务 5 |

## Global Constraints

- 模块路径 `github.com/sre-zone/acapa`，Go 1.27.5；不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改；本阶段新增迁移 `007_workflow.sql`。
- 新建 Go 文件以 `cmd/root.go` 顶部的 MIT 许可头开头（第 1–21 行，后跟空行）；本计划的新 Go 文件代码块已包含许可头。`web/` 下的文件不加许可头。
- Go 代码通过 `gofmt -l internal cmd`（无输出）与 `go vet ./...`；前端通过 `npx tsc --noEmit`、`pnpm test`、`pnpm build`，验收前构建前端再 `pnpm e2e`。
- 不改既有诊断规则语义与入库解析行为（仅在 `StartCapture` 重解析清理列表加入工作流表）；既有 `/security` 报告在无工作流数据时行为保持不变（告警 `status=pending`、`note=""`、`suppressed=0`）；错误结构保持 `{"error":{"code","message"}}`，数组为空返回 `[]`，缺失资源 404 `not_found`，参数非法 400 `bad_request`，错误方法 405 且带 `Allow`。
- SQL 仅使用固定表名/列名与参数绑定；事务内 `rows` 必须关闭并检查 `Err()`；工作流表捕获删除/重解析级联清理。
- 默认不写代码注释；只在原因不明显时写一行。提交信息用英文：`feat:`、`test:`、`fix:`；每次只 `git add` 任务里列出的文件。
- 每个任务结束时保持全仓测试通过；构建产物 `internal/webui/dist/` 与 `web/.e2e-data`、`web/test-results`、`web/tsconfig.tsbuildinfo` 不入库。

## Review Focus

以下是主流程测试不会自然覆盖、但很容易出错的输入或情形。每一条都在对应任务里补了测试。

1. **工作流计算与抑制匹配边界**：无 triage/suppressions 时报告与 17.9 一致（`status=pending`、`suppressed=0`）；triage 按告警 ID 覆盖 status/note 且未匹配告警保持默认；抑制规则空 value 抑制整条规则、非空 value 大小写不敏感匹配任一实体、错误 value 不抑制；命中抑制的告警从 items/summary/assets/iocs 全部排除且 `summary.suppressed` 正确；severity/category 过滤与分页在活动告警上生效；`Evaluate` 返回全部排序告警且 `ValidRuleID` 仅接受 9 个内置 ID。测试在任务 1 的 `TestSecurityWorkflowJSON`、`TestWorkflowTriageAndSuppression`、`TestEvaluateAndValidators`。
2. **迁移/存储持久化与清理**：schema 测试断言 7 个迁移与新表清单；`SetAlertTriage` 校验状态、捕获缺失 `ErrNotFound`、未知告警 `ErrAlertNotFound`、同告警 upsert 更新状态/备注；抑制规则创建/重复 `(rule_id,value)` 更新备注保留 id、未知规则报错、列表按 id 排序、删除未命中/缺失捕获 `ErrNotFound`；`StartCapture` 与 `DeleteCapture` 清空/级联工作流表。测试在任务 2 的 `TestOpen*` 更新与 `TestSecurityWorkflowPersistence`、`TestSecurityWorkflowCascade`。
3. **工作流 API 契约**：PATCH JSON 体最大 64 KiB、单对象、`status` 白名单（大小写不敏感）、`note` trim 后 ≤2000；未知/缺失告警与缺失捕获 404；抑制规则 `rule_id` 白名单、`value`≤512、`note`≤1000；POST 201、重复 upsert 同 id、DELETE 204/404、非法 sid 400；405 `Allow` 分别 PATCH / GET, POST / DELETE；报告在抑制后 `total` 与 `summary.suppressed` 正确且删除抑制后恢复并保留研判状态。测试在任务 3 的 `TestSecurityWorkflowEndpoints`。
4. **前端标签/客户端/页面交互**：`apiPost`/`apiPatch` 发送 JSON 并解析错误；研判状态标签/颜色与 9 条规则标签对空值/未知值/原型键安全；研判按钮 `stopPropagation` 打开 Drawer，保存后失效 `['security']` 并刷新状态列/备注 title；抑制规则 Tab 独立查询 `['security','suppressions',id]`（活动捕获轮询）、表单留空 value 抑制整条规则、Popconfirm 删除、加载/错误/空/陈旧状态；KPI“已抑制”与无抑制时既有页面行为不回归。测试在任务 4 的 `securityWorkflow.test.ts` 与任务 5 的第七个 Playwright 用例。
5. **真实入库与回归**：同一 20 帧 `buildSecurityPcap()` 夹具经真实上传/解析后，研判 DGA 告警并在刷新后保持“已确认”；新增 `dga_domain` 抑制规则后告警队列从 9 行变 8 行且无 `dga_domain`、KPI 已抑制；删除抑制后恢复 9 行且研判状态仍保留；既有 6 个 Playwright 用例（上传/数据包/流量/应用层/流/主机/安全态势）全部保持通过。测试在任务 5 的 `web/e2e/acceptance.spec.ts`。

---

### Task 1: 工作流模型与引擎集成

**Files:**
- Modify: `internal/model/security.go`
- Modify: `internal/security/security.go`
- Test: `internal/model/security_workflow_test.go`
- Test: `internal/security/workflow_test.go`

**Interfaces:**
- Consumes: 既有 `model.NanoTime`、`security` 9 条规则与告警/汇总/资产/IoC 聚合；测试复用 `internal/security` 既有 `testFacts()` 与 `internal/filter`。
- Produces: `Alert.Status/Note`、`SecuritySummary.Suppressed`；`model.TriagePending`/`TriageInvestigating`/`TriageConfirmed`/`TriageDismissed`/`TriageEscalated`、`ValidTriageStatus`、`AlertTriage`、`Suppression`；`security.Options.Triage`/`Suppressions`、`security.Evaluate(facts)`、`security.ValidRuleID(id)`；`Report` 应用 triage、抑制并从活动告警计算 summary/assets/iocs 与 `suppressed`。

先写并确认失败测试，再扩展模型与引擎，保持无工作流数据时与既有行为兼容。

- [ ] **Step 1: 写失败测试**

`internal/model/security_workflow_test.go` 校验 `Alert.status/note`、`Summary.suppressed`、`AlertTriage`/`Suppression` JSON 与 `ValidTriageStatus`；`internal/security/workflow_test.go` 覆盖默认 pending、triage 覆盖、空 value/实体值/错误值/多条抑制、摘要/资产/IoC 排除、过滤与 suppressed 计数、`Evaluate` 与 `ValidRuleID`、空输入。RED 时新类型与导出符号缺失导致编译失败。

`internal/model/security_workflow_test.go`（完整文件）：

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

func TestSecurityWorkflowJSON(t *testing.T) {
	now := NewNanoTime(time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC))
	if !ValidTriageStatus(TriagePending) || !ValidTriageStatus(TriageInvestigating) ||
		!ValidTriageStatus(TriageConfirmed) || !ValidTriageStatus(TriageDismissed) ||
		!ValidTriageStatus(TriageEscalated) || ValidTriageStatus("bogus") || ValidTriageStatus("") {
		t.Error("ValidTriageStatus mismatch")
	}
	alert := Alert{ID: "port_scan-1", RuleID: "port_scan", Title: "端口扫描嫌疑", Status: TriageConfirmed, Note: "checked"}
	summary := SecuritySummary{Total: 1, Suppressed: 2, KillChain: map[string]int64{}}
	triage := AlertTriage{AlertID: alert.ID, Status: TriageConfirmed, Note: "checked", UpdatedAt: now}
	suppression := Suppression{ID: 3, RuleID: "port_scan", Value: "10.0.0.9", Note: "noise", CreatedAt: now}
	got, err := json.Marshal(struct {
		Alert       Alert           `json:"alert"`
		Summary     SecuritySummary `json:"summary"`
		Triage      AlertTriage     `json:"triage"`
		Suppression Suppression     `json:"suppression"`
	}{alert, summary, triage, suppression})
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	for _, fragment := range []string{
		`"status":"confirmed"`, `"note":"checked"`, `"suppressed":2`, `"alert_id":"port_scan-1"`,
		`"updated_at":"2026-07-29T12:00:00.000000000Z"`, `"rule_id":"port_scan"`, `"value":"10.0.0.9"`,
		`"created_at":"2026-07-29T12:00:00.000000000Z"`,
	} {
		if !strings.Contains(text, fragment) {
			t.Errorf("security workflow JSON %s is missing %s", text, fragment)
		}
	}
}
```

`internal/security/workflow_test.go`（完整文件）：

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
	"testing"

	"github.com/sre-zone/acapa/internal/model"
)

func alertByRule(t *testing.T, report model.SecurityReport, ruleID string) model.Alert {
	t.Helper()
	for _, a := range report.Items {
		if a.RuleID == ruleID {
			return a
		}
	}
	t.Fatalf("rule %s not found in %+v", ruleID, report.Items)
	return model.Alert{}
}

func hasEntity(report model.SecurityReport, kind, value string) bool {
	for _, item := range report.IoCs {
		if item.Kind == kind && item.Value == value {
			return true
		}
	}
	return false
}

func TestWorkflowTriageAndSuppression(t *testing.T) {
	facts := testFacts()
	base := Report(facts, Options{Limit: 100})
	if base.Total != 9 || base.Summary.Suppressed != 0 {
		t.Fatalf("base report = total %d suppressed %d", base.Total, base.Summary.Suppressed)
	}
	for _, a := range base.Items {
		if a.Status != model.TriagePending || a.Note != "" {
			t.Errorf("default triage of %s = status %q note %q", a.RuleID, a.Status, a.Note)
		}
	}
	portScan := alertByRule(t, base, "port_scan")
	arp := alertByRule(t, base, "arp_spoof")
	triage := map[string]model.AlertTriage{
		portScan.ID: {AlertID: portScan.ID, Status: model.TriageConfirmed, Note: "verified scan"},
	}
	triaged := Report(facts, Options{Limit: 100, Triage: triage})
	if len(triaged.Items) != 9 || alertByRule(t, triaged, "port_scan").Status != model.TriageConfirmed ||
		alertByRule(t, triaged, "port_scan").Note != "verified scan" ||
		alertByRule(t, triaged, "arp_spoof").Status != model.TriagePending ||
		alertByRule(t, triaged, "arp_spoof").Note != "" {
		t.Errorf("triage report = %+v", triaged.Items)
	}
	if alertByRule(t, triaged, "arp_spoof").ID != arp.ID {
		t.Error("unexpected arp alert id")
	}

	byRule := Report(facts, Options{Limit: 100, Suppressions: []model.Suppression{{RuleID: "dga_domain"}}})
	if byRule.Total != 8 || len(byRule.Items) != 8 || byRule.Summary.Suppressed != 1 ||
		byRule.Summary.Total != 8 || byRule.Summary.Medium != 2 {
		t.Fatalf("rule suppression report = total %d items %d summary %+v", byRule.Total, len(byRule.Items), byRule.Summary)
	}
	for _, a := range byRule.Items {
		if a.RuleID == "dga_domain" {
			t.Errorf("suppressed alert still present: %+v", a)
		}
	}
	if hasEntity(byRule, model.EntityDomain, "xq7v9k2m4z8b1n6p3.bad") || hasEntity(byRule, model.EntityIP, "10.0.0.3") {
		t.Error("suppressed alert entities leaked into IoCs")
	}
	if !hasEntity(byRule, model.EntityIP, "10.0.0.1") {
		t.Error("non-suppressed entity missing from IoCs")
	}

	byValue := Report(facts, Options{Limit: 100, Suppressions: []model.Suppression{{RuleID: "cleartext_credentials", Value: "10.0.0.1"}}})
	if byValue.Total != 8 || byValue.Summary.Suppressed != 1 {
		t.Errorf("value suppression = total %d suppressed %d", byValue.Total, byValue.Summary.Suppressed)
	}
	for _, a := range byValue.Items {
		if a.RuleID == "cleartext_credentials" {
			t.Errorf("value-suppressed alert present: %+v", a)
		}
	}
	wrongValue := Report(facts, Options{Limit: 100, Suppressions: []model.Suppression{{RuleID: "cleartext_credentials", Value: "9.9.9.9"}}})
	if wrongValue.Total != 9 || wrongValue.Summary.Suppressed != 0 {
		t.Errorf("wrong value suppression = total %d suppressed %d", wrongValue.Total, wrongValue.Summary.Suppressed)
	}
	multi := Report(facts, Options{Limit: 100, Suppressions: []model.Suppression{
		{RuleID: "port_scan"},
		{RuleID: "suspicious_port"},
	}})
	if multi.Total != 7 || multi.Summary.Suppressed != 2 || multi.Summary.High != 3 {
		t.Errorf("multi suppression = total %d summary %+v", multi.Total, multi.Summary)
	}
	filtered := Report(facts, Options{Severity: "low", Limit: 100, Suppressions: []model.Suppression{{RuleID: "port_scan"}}})
	if filtered.Total != 0 || filtered.Summary.Total != 8 || filtered.Summary.Suppressed != 1 {
		t.Errorf("filtered suppressed report = total %d summary %+v", filtered.Total, filtered.Summary)
	}
}

func TestEvaluateAndValidators(t *testing.T) {
	all := Evaluate(testFacts())
	if len(all) != 9 || all[0].RuleID != "arp_spoof" || all[0].Status != model.TriagePending {
		t.Errorf("Evaluate = %+v", all)
	}
	for _, id := range []string{"port_scan", "suspicious_port", "arp_spoof", "cleartext_credentials", "dns_tunnel", "dga_domain", "weak_tls", "suspicious_cert", "suspicious_file"} {
		if !ValidRuleID(id) {
			t.Errorf("ValidRuleID(%q) = false", id)
		}
	}
	for _, id := range []string{"", "bogus", "PORT_SCAN"} {
		if ValidRuleID(id) {
			t.Errorf("ValidRuleID(%q) = true", id)
		}
	}
	empty := Report(Facts{}, Options{Limit: 10, Suppressions: []model.Suppression{{RuleID: "port_scan"}}})
	if empty.Total != 0 || empty.Summary.Suppressed != 0 || len(empty.Summary.KillChain) != len(KillChainStages) {
		t.Errorf("empty workflow report = %+v", empty)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/model ./internal/security`

Expected: FAIL，编译错误提示 `AlertTriage`/`Suppression`/`Evaluate`/`ValidRuleID` 等新符号未定义。

- [ ] **Step 3: 实现工作流模型与引擎集成**

实现对应生产文件（完整文件如下）：`internal/model/security.go` 增加状态/备注/抑制字段与类型；`internal/security/security.go` 增加规则 ID 白名单、`Evaluate`、triage 应用、抑制匹配与 `Report` 活动集合计算。

`internal/model/security.go`（完整文件）：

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

// Security entity kinds reported by diagnosis rules.
const (
	EntityIP     = "ip"
	EntityDomain = "domain"
	EntityMAC    = "mac"
	EntityHash   = "hash"
	EntityFile   = "file"
	EntityOther  = "other"
)

// SecurityEntity is one observable (IP, domain, MAC, hash, filename...) referenced by an alert.
type SecurityEntity struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// Alert is one normalized security diagnosis finding.
type Alert struct {
	ID            string           `json:"id"`
	RuleID        string           `json:"rule_id"`
	Title         string           `json:"title"`
	Severity      string           `json:"severity"`
	Category      string           `json:"category"`
	Description   string           `json:"description"`
	Remediation   string           `json:"remediation"`
	Technique     string           `json:"technique"`
	TechniqueName string           `json:"technique_name"`
	Tactic        string           `json:"tactic"`
	KillChain     string           `json:"kill_chain"`
	Entities      []SecurityEntity `json:"entities"`
	EvidenceSeq   int64            `json:"evidence_seq"`
	Filter        string           `json:"filter"`
	Count         int64            `json:"count"`
	Status        string           `json:"status"`
	Note          string           `json:"note"`
	FirstTS       *NanoTime        `json:"first_ts"`
	LastTS        *NanoTime        `json:"last_ts"`
}

// AssetRisk is one ranked asset (IP, domain or MAC) aggregated from alert entities.
type AssetRisk struct {
	Asset      string   `json:"asset"`
	Kind       string   `json:"kind"`
	Score      int      `json:"score"`
	Level      string   `json:"level"`
	Alerts     int64    `json:"alerts"`
	Signals    []string `json:"signals"`
	Techniques []string `json:"techniques"`
}

// IoC is one indicator of compromise aggregated from alert entities.
type IoC struct {
	Value      string   `json:"value"`
	Kind       string   `json:"kind"`
	Score      int      `json:"score"`
	Level      string   `json:"level"`
	Alerts     int64    `json:"alerts"`
	Signals    []string `json:"signals"`
	Techniques []string `json:"techniques"`
}

// SecuritySummary is the capture-wide alert posture before severity/category filtering.
type SecuritySummary struct {
	Total      int64            `json:"total"`
	Critical   int64            `json:"critical"`
	High       int64            `json:"high"`
	Medium     int64            `json:"medium"`
	Low        int64            `json:"low"`
	Info       int64            `json:"info"`
	Assets     int64            `json:"assets"`
	IoCs       int64            `json:"iocs"`
	Suppressed int64            `json:"suppressed"`
	KillChain  map[string]int64 `json:"kill_chain"`
}

// SecurityReport is one filtered page of alerts plus capture-wide summary, asset ranking and IoC list.
type SecurityReport struct {
	Total   int64           `json:"total"`
	Items   []Alert         `json:"items"`
	Summary SecuritySummary `json:"summary"`
	Assets  []AssetRisk     `json:"assets"`
	IoCs    []IoC           `json:"iocs"`
}

// Analyst triage statuses persisted per alert.
const (
	TriagePending       = "pending"
	TriageInvestigating = "investigating"
	TriageConfirmed     = "confirmed"
	TriageDismissed     = "dismissed"
	TriageEscalated     = "escalated"
)

// ValidTriageStatus reports whether s is one of the persisted triage statuses.
func ValidTriageStatus(s string) bool {
	switch s {
	case TriagePending, TriageInvestigating, TriageConfirmed, TriageDismissed, TriageEscalated:
		return true
	default:
		return false
	}
}

// AlertTriage is the persisted analyst decision for one alert.
type AlertTriage struct {
	AlertID   string   `json:"alert_id"`
	Status    string   `json:"status"`
	Note      string   `json:"note"`
	UpdatedAt NanoTime `json:"updated_at"`
}

// Suppression is one per-capture suppression rule; an empty Value suppresses the whole rule.
type Suppression struct {
	ID        int64    `json:"id"`
	RuleID    string   `json:"rule_id"`
	Value     string   `json:"value"`
	Note      string   `json:"note"`
	CreatedAt NanoTime `json:"created_at"`
}
```

`internal/security/security.go`（完整文件）：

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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"

	CategoryRecon      = "recon"
	CategoryCredential = "credential"
	CategoryC2         = "c2"
	CategoryTLS        = "tls"
	CategoryFile       = "file"

	KillChainReconnaissance = "reconnaissance"
	KillChainDelivery       = "delivery"
	KillChainCredential     = "credential-access"
	KillChainC2             = "command-and-control"
	KillChainExfiltration   = "exfiltration"
	KillChainDefenseEvasion = "defense-evasion"
)

var KillChainStages = []string{
	KillChainReconnaissance, KillChainDelivery, KillChainCredential,
	KillChainC2, KillChainExfiltration, KillChainDefenseEvasion,
}

var severities = map[string]bool{
	SeverityCritical: true, SeverityHigh: true, SeverityMedium: true, SeverityLow: true, SeverityInfo: true,
}

var categories = map[string]bool{
	CategoryRecon: true, CategoryCredential: true, CategoryC2: true, CategoryTLS: true, CategoryFile: true,
}

// ValidSeverityFilter accepts "", "all" or one of critical/high/medium/low/info.
func ValidSeverityFilter(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return s == "" || s == "all" || severities[s]
}

// ValidCategoryFilter accepts "", "all" or one of recon/credential/c2/tls/file.
func ValidCategoryFilter(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return s == "" || s == "all" || categories[s]
}

// PacketFact is the packet metadata needed by the diagnosis rules.
type PacketFact struct {
	Seq       int64
	TSNs      int64
	SrcIP     string
	DstIP     string
	DstPort   *int
	Transport string
	Network   string
}

type ARPFact struct {
	IP        string
	MAC       string
	Packets   int64
	FirstTSNs int64
	LastTSNs  int64
}

type DNSFact struct {
	Seq        int64
	TSNs       int64
	SrcIP      string
	IsResponse bool
	QName      string
	QType      string
}

type TLSFact struct {
	Seq     int64
	TSNs    int64
	SrcIP   string
	DstIP   string
	SNI     string
	Version string
}

type CertFact struct {
	SHA256      string
	Seq         int64
	TSNs        int64
	SubjectCN   string
	SelfSigned  bool
	NotBeforeNS int64
	NotAfterNS  int64
}

type CredFact struct {
	Seq      int64
	TSNs     int64
	SrcIP    string
	DstIP    string
	Source   string
	Username string
	Detail   string
}

type FileFact struct {
	Seq         int64
	TSNs        int64
	Filename    string
	ContentType string
	Magic       string
	SHA256      string
	Size        int64
}

// Facts is the per-capture snapshot evaluated by the diagnosis engine.
type Facts struct {
	Packets     []PacketFact
	ARP         []ARPFact
	DNS         []DNSFact
	TLS         []TLSFact
	Certs       []CertFact
	Credentials []CredFact
	Files       []FileFact
}

// Options controls alert filtering, pagination and workflow state of a report.
type Options struct {
	Severity     string
	Category     string
	Limit        int
	Offset       int
	Triage       map[string]model.AlertTriage
	Suppressions []model.Suppression
}

const (
	portScanMinPorts  = 10
	dnsTunnelMinLen   = 48
	dnsTunnelMinLabel = 32
	dgaMinLabelLen    = 12
)

var suspiciousPorts = map[int]bool{
	1337: true, 4444: true, 5555: true, 6666: true, 6667: true, 31337: true,
}

var ruleIDs = map[string]bool{
	"port_scan": true, "suspicious_port": true, "arp_spoof": true, "cleartext_credentials": true,
	"dns_tunnel": true, "dga_domain": true, "weak_tls": true, "suspicious_cert": true, "suspicious_file": true,
}

// ValidRuleID reports whether id is one of the built-in diagnostic rule IDs.
func ValidRuleID(id string) bool { return ruleIDs[id] }

var dangerousExtensions = map[string]bool{
	".exe": true, ".dll": true, ".bat": true, ".cmd": true, ".com": true, ".msi": true,
	".ps1": true, ".vbs": true, ".js": true, ".jar": true, ".scr": true,
}

func severityRank(s string) int {
	switch s {
	case SeverityCritical:
		return 0
	case SeverityHigh:
		return 1
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 3
	default:
		return 4
	}
}

func severityWeight(s string) int {
	switch s {
	case SeverityCritical:
		return 100
	case SeverityHigh:
		return 80
	case SeverityMedium:
		return 50
	case SeverityLow:
		return 20
	default:
		return 10
	}
}

func levelForScore(score int) string {
	switch {
	case score >= 90:
		return SeverityCritical
	case score >= 70:
		return SeverityHigh
	case score >= 40:
		return SeverityMedium
	case score >= 15:
		return SeverityLow
	default:
		return SeverityInfo
	}
}

func nanoPtr(ns int64) *model.NanoTime {
	if ns <= 0 {
		return nil
	}
	t := model.NewNanoTime(time.Unix(0, ns).UTC())
	return &t
}

func shortID(ruleID, key string) string {
	sum := sha256.Sum256([]byte(ruleID + "\x00" + key))
	return ruleID + "-" + hex.EncodeToString(sum[:8])
}

type entityKey struct{ kind, value string }

func appendEntity(list *[]model.SecurityEntity, seen map[entityKey]bool, kind, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	k := entityKey{kind: kind, value: value}
	if seen[k] {
		return
	}
	seen[k] = true
	*list = append(*list, model.SecurityEntity{Kind: kind, Value: value})
}

type alertBuilder struct {
	used map[string]int
}

func (b *alertBuilder) add(out *[]model.Alert, alert model.Alert, key string) {
	id := shortID(alert.RuleID, key)
	if n := b.used[id]; n > 0 {
		b.used[id] = n + 1
		id = fmt.Sprintf("%s-%d", id, n+1)
	} else {
		b.used[id] = 1
	}
	alert.ID = id
	if alert.Entities == nil {
		alert.Entities = []model.SecurityEntity{}
	}
	*out = append(*out, alert)
}

func updateRange(seq, ts int64, firstSeq, firstTS, lastTS *int64) {
	if seq > 0 && (*firstSeq == 0 || seq < *firstSeq) {
		*firstSeq = seq
	}
	if ts > 0 {
		if *firstTS == 0 || ts < *firstTS {
			*firstTS = ts
		}
		if ts > *lastTS {
			*lastTS = ts
		}
	}
}

func evaluate(facts Facts) []model.Alert {
	var alerts []model.Alert
	b := &alertBuilder{used: map[string]int{}}
	portScan(facts, b, &alerts)
	suspiciousPort(facts, b, &alerts)
	arpSpoof(facts, b, &alerts)
	cleartextCredentials(facts, b, &alerts)
	dnsTunnel(facts, b, &alerts)
	dgaDomains(facts, b, &alerts)
	weakTLS(facts, b, &alerts)
	suspiciousCerts(facts, b, &alerts)
	suspiciousFiles(facts, b, &alerts)
	sort.SliceStable(alerts, func(i, j int) bool {
		a, c := alerts[i], alerts[j]
		if severityRank(a.Severity) != severityRank(c.Severity) {
			return severityRank(a.Severity) < severityRank(c.Severity)
		}
		if a.EvidenceSeq != c.EvidenceSeq {
			return a.EvidenceSeq < c.EvidenceSeq
		}
		if a.RuleID != c.RuleID {
			return a.RuleID < c.RuleID
		}
		return a.ID < c.ID
	})
	if alerts == nil {
		alerts = []model.Alert{}
	}
	for i := range alerts {
		alerts[i].Status = model.TriagePending
	}
	return alerts
}

// Evaluate returns every sorted diagnosis alert of a capture, before workflow suppression or pagination.
func Evaluate(facts Facts) []model.Alert {
	return evaluate(facts)
}

func applyTriage(alerts []model.Alert, triage map[string]model.AlertTriage) []model.Alert {
	out := make([]model.Alert, len(alerts))
	copy(out, alerts)
	for i := range out {
		if t, ok := triage[out[i].ID]; ok {
			if t.Status != "" {
				out[i].Status = t.Status
			}
			out[i].Note = t.Note
		}
	}
	return out
}

func matchesSuppression(alert model.Alert, s model.Suppression) bool {
	if alert.RuleID != s.RuleID {
		return false
	}
	if s.Value == "" {
		return true
	}
	for _, e := range alert.Entities {
		if strings.EqualFold(e.Value, s.Value) {
			return true
		}
	}
	return false
}

func suppressedBy(alert model.Alert, suppressions []model.Suppression) bool {
	for _, s := range suppressions {
		if matchesSuppression(alert, s) {
			return true
		}
	}
	return false
}

func portScan(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		ports             map[int]struct{}
		firstSeq, firstTS int64
		lastTS            int64
	}
	bySrc := map[string]*state{}
	for _, p := range facts.Packets {
		if p.SrcIP == "" || p.DstPort == nil || *p.DstPort < 0 {
			continue
		}
		tr := strings.ToUpper(strings.TrimSpace(p.Transport))
		if tr != "TCP" && tr != "UDP" {
			continue
		}
		st := bySrc[p.SrcIP]
		if st == nil {
			st = &state{ports: map[int]struct{}{}}
			bySrc[p.SrcIP] = st
		}
		st.ports[*p.DstPort] = struct{}{}
		updateRange(p.Seq, p.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	srcs := make([]string, 0, len(bySrc))
	for src := range bySrc {
		srcs = append(srcs, src)
	}
	sort.Strings(srcs)
	for _, src := range srcs {
		st := bySrc[src]
		if len(st.ports) < portScanMinPorts {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, src)
		alert := model.Alert{
			RuleID: "port_scan", Title: "端口扫描嫌疑", Severity: SeverityHigh, Category: CategoryRecon,
			Description: fmt.Sprintf("源 IP %s 访问了 %d 个不同目的端口（阈值 %d），疑似端口扫描", src, len(st.ports), portScanMinPorts),
			Remediation: "确认扫描来源主机并限制其出站访问；检查目标主机是否已被进一步探测或利用",
			Technique:   "T1046", TechniqueName: "Network Service Discovery", Tactic: "Discovery", KillChain: KillChainReconnaissance,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "ip.addr==" + src,
			Count: int64(len(st.ports)), FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, src)
	}
}

func suspiciousPort(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		src, dst, transport string
		port                int
		count               int64
		firstSeq, firstTS   int64
		lastTS              int64
	}
	states := map[string]*state{}
	for _, p := range facts.Packets {
		if p.SrcIP == "" || p.DstPort == nil || !suspiciousPorts[*p.DstPort] {
			continue
		}
		tr := strings.ToUpper(strings.TrimSpace(p.Transport))
		if tr != "TCP" && tr != "UDP" {
			continue
		}
		key := fmt.Sprintf("%s|%s|%s|%d", p.SrcIP, p.DstIP, tr, *p.DstPort)
		st := states[key]
		if st == nil {
			st = &state{src: p.SrcIP, dst: p.DstIP, transport: tr, port: *p.DstPort}
			states[key] = st
		}
		st.count++
		updateRange(p.Seq, p.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	keys := make([]string, 0, len(states))
	for k := range states {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		st := states[k]
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, st.src)
		appendEntity(&entities, seen, model.EntityIP, st.dst)
		lower := strings.ToLower(st.transport)
		parts := []string{lower}
		if st.src != "" {
			parts = append(parts, "ip.addr=="+st.src)
		}
		if st.dst != "" && st.dst != st.src {
			parts = append(parts, "ip.addr=="+st.dst)
		}
		parts = append(parts, fmt.Sprintf("%s.port==%d", lower, st.port))
		alert := model.Alert{
			RuleID: "suspicious_port", Title: "可疑端口通信", Severity: SeverityHigh, Category: CategoryC2,
			Description: fmt.Sprintf("源 IP %s 与 %s 在 %s 端口 %d 上通信 %d 次，疑似后门或 C2 使用非常规端口", st.src, st.dst, st.transport, st.port, st.count),
			Remediation: "核实目标端口对应服务与进程，阻断可疑外联并排查主机失陷",
			Technique:   "T1571", TechniqueName: "Non-Standard Port", Tactic: "Command and Control", KillChain: KillChainC2,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: strings.Join(parts, " && "),
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, k)
	}
}

func arpSpoof(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		macs            map[string]struct{}
		firstTS, lastTS int64
	}
	byIP := map[string]*state{}
	for _, a := range facts.ARP {
		if a.IP == "" || a.MAC == "" {
			continue
		}
		st := byIP[a.IP]
		if st == nil {
			st = &state{macs: map[string]struct{}{}}
			byIP[a.IP] = st
		}
		st.macs[a.MAC] = struct{}{}
		if a.FirstTSNs > 0 && (st.firstTS == 0 || a.FirstTSNs < st.firstTS) {
			st.firstTS = a.FirstTSNs
		}
		if a.LastTSNs > st.lastTS {
			st.lastTS = a.LastTSNs
		}
	}
	ips := make([]string, 0, len(byIP))
	for ip := range byIP {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	for _, ip := range ips {
		st := byIP[ip]
		if len(st.macs) < 2 {
			continue
		}
		macs := make([]string, 0, len(st.macs))
		for mac := range st.macs {
			macs = append(macs, mac)
		}
		sort.Strings(macs)
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, ip)
		for _, mac := range macs {
			appendEntity(&entities, seen, model.EntityMAC, mac)
		}
		var evidenceSeq int64
		for _, p := range facts.Packets {
			if strings.EqualFold(p.Network, "ARP") && (p.SrcIP == ip || p.DstIP == ip) {
				evidenceSeq = p.Seq
				break
			}
		}
		alert := model.Alert{
			RuleID: "arp_spoof", Title: "ARP 欺骗嫌疑", Severity: SeverityCritical, Category: CategoryCredential,
			Description: fmt.Sprintf("IP %s 同时绑定到 %d 个 MAC（%s），存在 ARP 欺骗或中间人风险", ip, len(macs), strings.Join(macs, ", ")),
			Remediation: "在交换机上启用动态 ARP 检测/端口安全，定位并隔离伪造 ARP 的主机",
			Technique:   "T1557", TechniqueName: "Adversary-in-the-Middle", Tactic: "Credential Access", KillChain: KillChainCredential,
			Entities: entities, EvidenceSeq: evidenceSeq, Filter: "arp && ip.addr==" + ip,
			Count: int64(len(macs)), FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, ip)
	}
}

func credentialFilter(c CredFact) string {
	source := strings.ToLower(strings.TrimSpace(c.Source))
	parts := []string{}
	switch {
	case strings.HasPrefix(source, "http"):
		parts = append(parts, "http")
	case strings.HasPrefix(source, "ftp"):
		parts = append(parts, "ftp")
	}
	if c.SrcIP != "" {
		parts = append(parts, "ip.addr=="+c.SrcIP)
	}
	if c.DstIP != "" && c.DstIP != c.SrcIP {
		parts = append(parts, "ip.addr=="+c.DstIP)
	}
	return strings.Join(parts, " && ")
}

func cleartextCredentials(facts Facts, b *alertBuilder, out *[]model.Alert) {
	for _, c := range facts.Credentials {
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, c.SrcIP)
		appendEntity(&entities, seen, model.EntityIP, c.DstIP)
		desc := fmt.Sprintf("检测到来自 %s 的明文凭据传输（%s）", c.SrcIP, c.Source)
		if c.Username != "" {
			desc += "，用户名 " + c.Username
		}
		alert := model.Alert{
			RuleID: "cleartext_credentials", Title: "明文凭据传输", Severity: SeverityHigh, Category: CategoryCredential,
			Description: desc,
			Remediation: "立即轮换泄露的账号与令牌，改用 TLS 加密协议并禁用明文认证",
			Technique:   "T1040", TechniqueName: "Network Sniffing", Tactic: "Credential Access", KillChain: KillChainCredential,
			Entities: entities, EvidenceSeq: c.Seq, Filter: credentialFilter(c),
			Count: 1, FirstTS: nanoPtr(c.TSNs), LastTS: nanoPtr(c.TSNs),
		}
		key := fmt.Sprintf("%d|%s|%s|%s", c.Seq, c.Source, c.Username, c.Detail)
		b.add(out, alert, key)
	}
}

type dnsAgg struct {
	qname    string
	clientIP string
	count    int64
	firstSeq int64
	firstTS  int64
	lastTS   int64
}

func aggregateDNSQueries(facts Facts) map[string]*dnsAgg {
	out := map[string]*dnsAgg{}
	for _, d := range facts.DNS {
		if d.IsResponse {
			continue
		}
		qname := strings.ToLower(strings.TrimRight(strings.TrimSpace(d.QName), "."))
		if qname == "" {
			continue
		}
		st := out[qname]
		if st == nil {
			st = &dnsAgg{qname: qname, clientIP: d.SrcIP}
			out[qname] = st
		}
		if st.clientIP == "" {
			st.clientIP = d.SrcIP
		}
		st.count++
		updateRange(d.Seq, d.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	return out
}

func sortedDNSKeys(m map[string]*dnsAgg) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func quoteFilterValue(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func dnsFilter(qname string) string {
	return "dns && dns.qry.name==" + quoteFilterValue(qname)
}

func dnsTunnel(facts Facts, b *alertBuilder, out *[]model.Alert) {
	queries := aggregateDNSQueries(facts)
	for _, qname := range sortedDNSKeys(queries) {
		st := queries[qname]
		labels := strings.Split(qname, ".")
		maxLabel := 0
		for _, label := range labels {
			if len(label) > maxLabel {
				maxLabel = len(label)
			}
		}
		if len(qname) < dnsTunnelMinLen && maxLabel < dnsTunnelMinLabel {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityDomain, qname)
		appendEntity(&entities, seen, model.EntityIP, st.clientIP)
		alert := model.Alert{
			RuleID: "dns_tunnel", Title: "DNS 隧道嫌疑", Severity: SeverityHigh, Category: CategoryC2,
			Description: fmt.Sprintf("检测到超长 DNS 查询域名 %s（总长度 %d，最长标签 %d），疑似通过 DNS 隧道传输数据", qname, len(qname), maxLabel),
			Remediation: "排查该域名归属与客户端进程，限制外部 DNS 解析并检查是否存在数据外传",
			Technique:   "T1071.004", TechniqueName: "Application Layer Protocol: DNS", Tactic: "Command and Control", KillChain: KillChainC2,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: dnsFilter(qname),
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, qname)
	}
}

func isDGAqname(qname string) (string, bool) {
	labels := strings.Split(qname, ".")
	if len(labels) < 2 {
		return "", false
	}
	label := labels[len(labels)-2]
	if len(label) < dgaMinLabelLen {
		return "", false
	}
	letters, digits, vowels := 0, 0, 0
	for _, r := range label {
		switch {
		case r >= 'a' && r <= 'z':
			letters++
			if strings.ContainsRune("aeiou", r) {
				vowels++
			}
		case r >= '0' && r <= '9':
			digits++
		default:
			return "", false
		}
	}
	digitRatio := float64(digits) / float64(len(label))
	vowelRatio := 0.0
	if letters > 0 {
		vowelRatio = float64(vowels) / float64(letters)
	}
	if digitRatio < 0.2 && vowelRatio > 0.2 {
		return "", false
	}
	return label, true
}

func dgaDomains(facts Facts, b *alertBuilder, out *[]model.Alert) {
	queries := aggregateDNSQueries(facts)
	for _, qname := range sortedDNSKeys(queries) {
		label, ok := isDGAqname(qname)
		if !ok {
			continue
		}
		st := queries[qname]
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityDomain, qname)
		appendEntity(&entities, seen, model.EntityIP, st.clientIP)
		alert := model.Alert{
			RuleID: "dga_domain", Title: "疑似 DGA 域名", Severity: SeverityMedium, Category: CategoryC2,
			Description: fmt.Sprintf("域名 %s 的二级标签 %q 具有高随机性（长度 %d），疑似 DGA 生成域名", qname, label, len(label)),
			Remediation: "结合威胁情报确认域名信誉，阻断可疑域名并检查客户端恶意软件",
			Technique:   "T1568.002", TechniqueName: "Domain Generation Algorithms", Tactic: "Command and Control", KillChain: KillChainC2,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: dnsFilter(qname),
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, qname)
	}
}

func isOldTLSVersion(v string) bool {
	switch strings.TrimSpace(v) {
	case "SSL 3.0", "TLS 1.0", "TLS 1.1":
		return true
	default:
		return false
	}
}

func canonicalIPPair(a, b string) (string, string) {
	if a == "" {
		return b, ""
	}
	if b == "" {
		return a, ""
	}
	if a <= b {
		return a, b
	}
	return b, a
}

func ipPairFilter(predicate string, ips ...string) string {
	parts := []string{}
	if predicate != "" {
		parts = append(parts, predicate)
	}
	seen := map[string]bool{}
	for _, ip := range ips {
		if ip == "" || seen[ip] {
			continue
		}
		seen[ip] = true
		parts = append(parts, "ip.addr=="+ip)
	}
	return strings.Join(parts, " && ")
}

func weakTLS(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		a, b, sni, version string
		count              int64
		firstSeq, firstTS  int64
		lastTS             int64
	}
	states := map[string]*state{}
	for _, t := range facts.TLS {
		if !isOldTLSVersion(t.Version) {
			continue
		}
		a, c := canonicalIPPair(t.SrcIP, t.DstIP)
		version := strings.TrimSpace(t.Version)
		key := a + "|" + c + "|" + version
		st := states[key]
		if st == nil {
			st = &state{a: a, b: c, version: version}
			states[key] = st
		}
		if st.sni == "" && t.SNI != "" {
			st.sni = t.SNI
		}
		st.count++
		updateRange(t.Seq, t.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	keys := make([]string, 0, len(states))
	for k := range states {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		st := states[k]
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, st.a)
		appendEntity(&entities, seen, model.EntityIP, st.b)
		appendEntity(&entities, seen, model.EntityDomain, st.sni)
		desc := fmt.Sprintf("检测到过时 TLS 协议版本 %s（%s ↔ %s）", st.version, st.a, st.b)
		if st.sni != "" {
			desc += "，SNI " + st.sni
		}
		alert := model.Alert{
			RuleID: "weak_tls", Title: "弱 TLS 版本", Severity: SeverityMedium, Category: CategoryTLS,
			Description: desc,
			Remediation: "禁用 SSL 3.0/TLS 1.0/1.1，升级客户端与服务端至 TLS 1.2 或 1.3",
			Technique:   "T1573", TechniqueName: "Encrypted Channel", Tactic: "Command and Control", KillChain: KillChainC2,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: ipPairFilter("tls", st.a, st.b),
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, k)
	}
}

func captureLastTS(facts Facts) int64 {
	var last int64
	for _, p := range facts.Packets {
		if p.TSNs > last {
			last = p.TSNs
		}
	}
	for _, c := range facts.Certs {
		if c.TSNs > last {
			last = c.TSNs
		}
	}
	return last
}

func suspiciousCerts(facts Facts, b *alertBuilder, out *[]model.Alert) {
	lastTS := captureLastTS(facts)
	for _, c := range facts.Certs {
		var flags []string
		if c.SelfSigned {
			flags = append(flags, "自签名")
		}
		if c.NotAfterNS > 0 && lastTS > 0 && c.NotAfterNS < lastTS {
			flags = append(flags, "已过期")
		}
		if c.NotBeforeNS > 0 && lastTS > 0 && c.NotBeforeNS > lastTS {
			flags = append(flags, "尚未生效")
		}
		if len(flags) == 0 {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityHash, c.SHA256)
		appendEntity(&entities, seen, model.EntityOther, c.SubjectCN)
		subject := c.SubjectCN
		if subject == "" {
			subject = c.SHA256
		}
		key := c.SHA256
		if key == "" {
			key = fmt.Sprintf("%d|%s", c.Seq, c.SubjectCN)
		}
		alert := model.Alert{
			RuleID: "suspicious_cert", Title: "可疑 TLS 证书", Severity: SeverityMedium, Category: CategoryTLS,
			Description: fmt.Sprintf("证书 %s 存在异常（%s），可能用于中间人或伪造服务", subject, strings.Join(flags, "、")),
			Remediation: "核验证书签发链与主机身份，禁用不受信任的自签名/过期证书",
			Technique:   "T1553.004", TechniqueName: "Subvert Trust Controls: Install Root Certificate", Tactic: "Defense Evasion", KillChain: KillChainDefenseEvasion,
			Entities: entities, EvidenceSeq: c.Seq, Filter: "tls",
			Count: 1, FirstTS: nanoPtr(c.TSNs), LastTS: nanoPtr(c.TSNs),
		}
		b.add(out, alert, key)
	}
}

func isSuspiciousFile(f FileFact) bool {
	if dangerousExtensions[strings.ToLower(path.Ext(f.Filename))] {
		return true
	}
	meta := strings.ToLower(f.ContentType + " " + f.Magic)
	for _, marker := range []string{"msdownload", "x-dosexec", "x-executable", "x-sharedlib", "x-shellscript"} {
		if strings.Contains(meta, marker) {
			return true
		}
	}
	return false
}

func suspiciousFiles(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		file              FileFact
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
	}
	states := map[string]*state{}
	for _, f := range facts.Files {
		if !isSuspiciousFile(f) {
			continue
		}
		key := f.SHA256
		if key == "" {
			key = fmt.Sprintf("%d|%s", f.Seq, f.Filename)
		}
		st := states[key]
		if st == nil {
			st = &state{file: f}
			states[key] = st
		}
		if st.file.Filename == "" {
			st.file.Filename = f.Filename
		}
		st.count++
		updateRange(f.Seq, f.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	keys := make([]string, 0, len(states))
	for k := range states {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		st := states[k]
		f := st.file
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityHash, f.SHA256)
		appendEntity(&entities, seen, model.EntityFile, f.Filename)
		name := f.Filename
		if name == "" {
			name = f.SHA256
		}
		alert := model.Alert{
			RuleID: "suspicious_file", Title: "可疑文件传输", Severity: SeverityHigh, Category: CategoryFile,
			Description: fmt.Sprintf("传输文件 %s（%s，%d B，SHA-256 %s），扩展名或类型疑似可执行文件", name, f.ContentType, f.Size, f.SHA256),
			Remediation: "隔离并分析该文件样本，确认来源与落地主机，阻断可疑下载",
			Technique:   "T1105", TechniqueName: "Ingress Tool Transfer", Tactic: "Command and Control", KillChain: KillChainC2,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "http",
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, k)
	}
}

func filterAlerts(alerts []model.Alert, severity, category string) []model.Alert {
	severity = strings.ToLower(strings.TrimSpace(severity))
	category = strings.ToLower(strings.TrimSpace(category))
	if severity == "all" {
		severity = ""
	}
	if category == "all" {
		category = ""
	}
	out := make([]model.Alert, 0, len(alerts))
	for _, a := range alerts {
		if severity != "" && a.Severity != severity {
			continue
		}
		if category != "" && a.Category != category {
			continue
		}
		out = append(out, a)
	}
	return out
}

type aggEntry struct {
	kind      string
	value     string
	alerts    int64
	maxWeight int
	titles    map[string]struct{}
	techs     map[string]struct{}
}

func aggregateAlerts(alerts []model.Alert) []*aggEntry {
	byKey := map[entityKey]*aggEntry{}
	for _, a := range alerts {
		weight := severityWeight(a.Severity)
		for _, e := range a.Entities {
			key := entityKey{kind: e.Kind, value: e.Value}
			entry := byKey[key]
			if entry == nil {
				entry = &aggEntry{kind: e.Kind, value: e.Value, titles: map[string]struct{}{}, techs: map[string]struct{}{}}
				byKey[key] = entry
			}
			entry.alerts++
			if weight > entry.maxWeight {
				entry.maxWeight = weight
			}
			entry.titles[a.Title] = struct{}{}
			if a.Technique != "" {
				entry.techs[a.Technique] = struct{}{}
			}
		}
	}
	entries := make([]*aggEntry, 0, len(byKey))
	for _, e := range byKey {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool {
		si, sj := entryScore(entries[i]), entryScore(entries[j])
		if si != sj {
			return si > sj
		}
		if entries[i].value != entries[j].value {
			return entries[i].value < entries[j].value
		}
		return entries[i].kind < entries[j].kind
	})
	return entries
}

func entryScore(e *aggEntry) int {
	score := e.maxWeight + int(e.alerts-1)*5
	if score > 100 {
		score = 100
	}
	return score
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func rankAssets(alerts []model.Alert) []model.AssetRisk {
	out := []model.AssetRisk{}
	for _, e := range aggregateAlerts(alerts) {
		switch e.kind {
		case model.EntityIP, model.EntityDomain, model.EntityMAC:
		default:
			continue
		}
		score := entryScore(e)
		out = append(out, model.AssetRisk{
			Asset: e.value, Kind: e.kind, Score: score, Level: levelForScore(score),
			Alerts: e.alerts, Signals: sortedKeys(e.titles), Techniques: sortedKeys(e.techs),
		})
	}
	return out
}

func collectIoCs(alerts []model.Alert) []model.IoC {
	out := []model.IoC{}
	for _, e := range aggregateAlerts(alerts) {
		score := entryScore(e)
		out = append(out, model.IoC{
			Value: e.value, Kind: e.kind, Score: score, Level: levelForScore(score),
			Alerts: e.alerts, Signals: sortedKeys(e.titles), Techniques: sortedKeys(e.techs),
		})
	}
	return out
}

func summarize(alerts []model.Alert, assets []model.AssetRisk, iocs []model.IoC) model.SecuritySummary {
	summary := model.SecuritySummary{
		Total: int64(len(alerts)), Assets: int64(len(assets)), IoCs: int64(len(iocs)),
		KillChain: map[string]int64{},
	}
	for _, stage := range KillChainStages {
		summary.KillChain[stage] = 0
	}
	for _, a := range alerts {
		switch a.Severity {
		case SeverityCritical:
			summary.Critical++
		case SeverityHigh:
			summary.High++
		case SeverityMedium:
			summary.Medium++
		case SeverityLow:
			summary.Low++
		case SeverityInfo:
			summary.Info++
		}
		if _, ok := summary.KillChain[a.KillChain]; !ok {
			summary.KillChain[a.KillChain] = 0
		}
		summary.KillChain[a.KillChain]++
	}
	return summary
}

// Report evaluates the rules, applies triage/suppressions, builds the capture-wide summary/asset/IoC lists,
// and returns the filtered alert page. Suppressed alerts are excluded from summary, assets, IoCs and items.
func Report(facts Facts, opts Options) model.SecurityReport {
	all := applyTriage(evaluate(facts), opts.Triage)
	active := make([]model.Alert, 0, len(all))
	var suppressed int64
	for _, a := range all {
		if suppressedBy(a, opts.Suppressions) {
			suppressed++
			continue
		}
		active = append(active, a)
	}
	assets := rankAssets(active)
	iocs := collectIoCs(active)
	report := model.SecurityReport{
		Items:   []model.Alert{},
		Summary: summarize(active, assets, iocs),
		Assets:  assets,
		IoCs:    iocs,
	}
	report.Summary.Suppressed = suppressed
	filtered := filterAlerts(active, opts.Severity, opts.Category)
	report.Total = int64(len(filtered))
	if opts.Limit <= 0 {
		return report
	}
	offset := opts.Offset
	if offset < 0 {
		offset = 0
	}
	if offset >= len(filtered) {
		return report
	}
	end := offset + opts.Limit
	if end > len(filtered) {
		end = len(filtered)
	}
	report.Items = append(report.Items, filtered[offset:end]...)
	return report
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test -count=1 ./...`

Expected: PASS（gofmt/vet 无输出；所有 Go 测试通过；顶层 `--- PASS` 行数 309，起点 306，新增 `TestSecurityWorkflowJSON`、`TestWorkflowTriageAndSuppression`、`TestEvaluateAndValidators`）

- [ ] **Step 5: 提交**

```bash
git add internal/model/security.go internal/security/security.go internal/model/security_workflow_test.go internal/security/workflow_test.go
git commit -m "feat: add security workflow triage and suppression engine"
```

---

### Task 2: 工作流迁移与存储方法

**Files:**
- Create: `internal/store/migrations/007_workflow.sql`
- Modify: `internal/store/ingest.go`
- Modify: `internal/store/security.go`
- Modify: `internal/store/store_test.go`
- Test: `internal/store/security_workflow_test.go`

**Interfaces:**
- Consumes: 任务 1 的 `model.AlertTriage`/`Suppression`/`Triage*`/`ValidTriageStatus`、`security.Options.Triage/Suppressions`、`security.Evaluate`、`security.ValidRuleID`；既有 `captureExistsTx`、`createCapture`、`InsertBatch`。
- Produces: 表 `capture_alert_triage`/`capture_suppressions`；`Store.ErrAlertNotFound`；`Store.SecurityReport` 加载工作流；`Store.SetAlertTriage`、`Store.Suppressions`、`Store.CreateSuppression`、`Store.DeleteSuppression`；`StartCapture` 清空工作流表。

实现迁移、重解析清理、只读报告工作流装载与工作流 CRUD 存储方法，先写失败测试。

- [ ] **Step 1: 写失败测试**

更新 `internal/store/store_test.go` 的表清单与迁移计数到 7；新增 `internal/store/security_workflow_test.go` 覆盖 triage upsert/状态校验/缺失捕获与未知告警、抑制规则创建/重复更新/列表/按值匹配/未知规则/删除与 404、报告 suppressed/资产排除、`StartCapture` 清空与 `DeleteCapture` 级联。RED 时 `SetAlertTriage` 等方法缺失编译失败，且 schema 预期与旧迁移不符。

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
	if got, want := strings.Join(tables, ","), "capture_alert_triage,capture_arp,capture_certs,capture_credentials,capture_dhcp,capture_dns_messages,capture_files,capture_host_macs,capture_host_ports,capture_hosts,capture_http_messages,capture_layers,capture_suppressions,capture_tls_messages,captures,packet_details,packets,schema_migrations"; got != want {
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
	for table, want := range map[string]int{"captures": 1, "schema_migrations": 7} {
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
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&applied); err != nil || applied != 7 {
		t.Fatalf("schema_migrations count = %d, %v; want 7", applied, err)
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

`internal/store/security_workflow_test.go`（完整文件）：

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
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func seedSecurityWorkflowCapture(t *testing.T, s *Store) (*model.Capture, string) {
	t.Helper()
	ctx := context.Background()
	c := createCapture(t, s, "workflow")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	row := func(seq int64, offset time.Duration, p model.Packet) PacketRow {
		p.Seq = seq
		when := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(when)
		p.TSNs = model.Int64(when.UnixNano())
		p.Layers = []string{"eth"}
		return PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: []byte{byte(seq)}}
	}
	var rows []PacketRow
	for p := 1; p <= 10; p++ {
		rows = append(rows, row(int64(p), time.Duration(p)*time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.0.9", Dst: "10.0.0.2", SrcIP: "10.0.0.9", DstIP: "10.0.0.2",
			SrcPort: port(50000), DstPort: port(uint16(p)), Network: "IPv4", Transport: "TCP", Protocol: "TCP", Info: "SYN",
		}))
	}
	rows = append(rows, row(11, 11*time.Second, model.Packet{
		WireLen: 60, CapLen: 60, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
		Network: "ARP", Protocol: "ARP", Info: "Who has 10.0.0.2? Tell 10.0.0.1",
	}))
	facts := model.BatchFacts{
		ARP: []model.ARPDelta{
			{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:01", Packets: 1, FirstTSNs: ts.Add(11 * time.Second).UnixNano(), LastTSNs: ts.Add(11 * time.Second).UnixNano()},
			{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:02", Packets: 1, FirstTSNs: ts.Add(11 * time.Second).UnixNano(), LastTSNs: ts.Add(11 * time.Second).UnixNano()},
		},
		Credentials: []model.Credential{{
			Seq: 12, TSNs: ts.Add(12 * time.Second).UnixNano(), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40000), DstPort: port(80),
			Source: "http_basic", Username: "alice", Password: "secret", Detail: "Authorization: Basic",
		}},
		Files: []model.ExtractedFile{{
			Seq: 13, TSNs: ts.Add(13 * time.Second).UnixNano(), Source: "http", Filename: "payload.exe",
			ContentType: "application/octet-stream", Size: 123, SHA256: "file-sha-1", Magic: "application/octet-stream", Data: []byte{1},
		}},
	}
	if err := s.InsertBatch(ctx, c.ID, rows, nil, &facts); err != nil {
		t.Fatal(err)
	}
	report, err := s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 4 {
		t.Fatalf("seed workflow report total = %d, want 4", report.Total)
	}
	for _, a := range report.Items {
		if a.Status != model.TriagePending {
			t.Fatalf("seed alert status = %q", a.Status)
		}
	}
	scanID := ""
	for _, a := range report.Items {
		if a.RuleID == "port_scan" {
			scanID = a.ID
		}
	}
	if scanID == "" {
		t.Fatal("seed report missing port_scan alert")
	}
	return c, scanID
}

func TestSecurityWorkflowPersistence(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, scanID := seedSecurityWorkflowCapture(t, s)

	triage, err := s.SetAlertTriage(ctx, c.ID, scanID, model.TriageConfirmed, "verified scan")
	if err != nil {
		t.Fatal(err)
	}
	if triage.AlertID != scanID || triage.Status != model.TriageConfirmed || triage.Note != "verified scan" || triage.UpdatedAt.IsZero() {
		t.Errorf("triage = %+v", triage)
	}
	report, err := s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range report.Items {
		if a.ID == scanID {
			found = true
			if a.Status != model.TriageConfirmed || a.Note != "verified scan" {
				t.Errorf("report alert status/note = %+v", a)
			}
		} else if a.Status != model.TriagePending || a.Note != "" {
			t.Errorf("unrelated alert triage default = %+v", a)
		}
	}
	if !found {
		t.Fatal("triaged alert missing from report")
	}
	if _, err := s.SetAlertTriage(ctx, c.ID, scanID, model.TriageInvestigating, "second pass"); err != nil {
		t.Fatal(err)
	}
	report, _ = s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	for _, a := range report.Items {
		if a.ID == scanID && (a.Status != model.TriageInvestigating || a.Note != "second pass") {
			t.Errorf("updated triage = %+v", a)
		}
	}
	if _, err := s.SetAlertTriage(ctx, c.ID, scanID, "bogus", "x"); err == nil {
		t.Error("invalid triage status succeeded")
	}
	if _, err := s.SetAlertTriage(ctx, c.ID, "missing-alert", model.TriageConfirmed, "x"); !errors.Is(err, ErrAlertNotFound) {
		t.Errorf("missing alert triage err = %v, want ErrAlertNotFound", err)
	}
	if _, err := s.SetAlertTriage(ctx, 999, scanID, model.TriageConfirmed, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture triage err = %v, want ErrNotFound", err)
	}

	sup, err := s.CreateSuppression(ctx, c.ID, "port_scan", "", "noise")
	if err != nil {
		t.Fatal(err)
	}
	if sup.ID <= 0 || sup.RuleID != "port_scan" || sup.Value != "" || sup.Note != "noise" || sup.CreatedAt.IsZero() {
		t.Errorf("created suppression = %+v", sup)
	}
	suppressedReport, err := s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if suppressedReport.Total != 3 || len(suppressedReport.Items) != 3 || suppressedReport.Summary.Total != 3 ||
		suppressedReport.Summary.Suppressed != 1 {
		t.Fatalf("suppressed report = total %d items %d summary %+v", suppressedReport.Total, len(suppressedReport.Items), suppressedReport.Summary)
	}
	for _, a := range suppressedReport.Items {
		if a.RuleID == "port_scan" {
			t.Errorf("suppressed alert still present: %+v", a)
		}
	}
	for _, asset := range suppressedReport.Assets {
		if asset.Asset == "10.0.0.9" {
			t.Errorf("suppressed asset still ranked: %+v", asset)
		}
	}

	dup, err := s.CreateSuppression(ctx, c.ID, "port_scan", "", "updated noise")
	if err != nil {
		t.Fatal(err)
	}
	if dup.ID != sup.ID || dup.Note != "updated noise" {
		t.Errorf("duplicate suppression = %+v, want id %d with updated note", dup, sup.ID)
	}
	if _, err := s.CreateSuppression(ctx, c.ID, "cleartext_credentials", "10.0.0.1", "value match"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateSuppression(ctx, c.ID, "bogus_rule", "", "x"); err == nil {
		t.Error("unknown rule suppression succeeded")
	}
	if _, err := s.CreateSuppression(ctx, 999, "port_scan", "", "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture suppression err = %v, want ErrNotFound", err)
	}
	list, err := s.Suppressions(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].RuleID != "port_scan" || list[0].Note != "updated noise" ||
		list[1].RuleID != "cleartext_credentials" || list[1].Value != "10.0.0.1" {
		t.Errorf("suppressions = %+v", list)
	}
	if _, err := s.Suppressions(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture suppressions err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteSuppression(ctx, c.ID, sup.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSuppression(ctx, c.ID, sup.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete missing suppression err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteSuppression(ctx, 999, 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete suppression missing capture err = %v, want ErrNotFound", err)
	}
	restored, err := s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil || restored.Total != 3 || restored.Summary.Suppressed != 1 {
		t.Errorf("after deleting one suppression = %+v, %v", restored, err)
	}

	// Reparse clears workflow state along with facts.
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"capture_alert_triage", "capture_suppressions"} {
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE capture_id = ?", c.ID).Scan(&count); err != nil || count != 0 {
			t.Errorf("%s rows after StartCapture = %d, %v; want 0", table, count, err)
		}
	}
}

func TestSecurityWorkflowCascade(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, scanID := seedSecurityWorkflowCapture(t, s)
	if _, err := s.SetAlertTriage(ctx, c.ID, scanID, model.TriageConfirmed, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateSuppression(ctx, c.ID, "port_scan", "", "x"); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCapture(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"capture_alert_triage", "capture_suppressions"} {
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE capture_id = ?", c.ID).Scan(&count); err != nil || count != 0 {
			t.Errorf("%s rows after DeleteCapture = %d, %v; want 0", table, count, err)
		}
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/store -run TestSecurityWorkflowPersistence`

Expected: FAIL，编译错误提示 `s.SetAlertTriage`/`s.CreateSuppression` 等方法未定义（schema 测试也因迁移数与表清单不符失败）。

- [ ] **Step 3: 实现迁移与存储工作流方法**

实现对应生产文件（完整文件如下）：新增迁移 `007_workflow.sql`；`internal/store/ingest.go` 在清理列表加入两张工作流表；`internal/store/security.go` 抽取 `loadSecurityFacts`、加载 triage/suppressions 并新增 `ErrAlertNotFound` 与 4 个工作流方法。

`internal/store/migrations/007_workflow.sql`（完整文件）：

```sql
CREATE TABLE capture_alert_triage (
  capture_id    INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  alert_id      TEXT    NOT NULL,
  status        TEXT    NOT NULL DEFAULT 'pending',
  note          TEXT    NOT NULL DEFAULT '',
  updated_at_ns INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (capture_id, alert_id)
) WITHOUT ROWID;

CREATE TABLE capture_suppressions (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  capture_id    INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  rule_id       TEXT    NOT NULL,
  value         TEXT    NOT NULL DEFAULT '',
  note          TEXT    NOT NULL DEFAULT '',
  created_at_ns INTEGER NOT NULL DEFAULT 0
);

CREATE UNIQUE INDEX idx_capture_suppressions_unique ON capture_suppressions(capture_id, rule_id, value);
CREATE INDEX idx_capture_suppressions_capture ON capture_suppressions(capture_id, id);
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
	for _, table := range []string{"packets", "capture_layers", "capture_hosts", "capture_host_macs", "capture_host_ports", "capture_arp", "capture_dhcp", "capture_dns_messages", "capture_http_messages", "capture_tls_messages", "capture_certs", "capture_credentials", "capture_files", "capture_alert_triage", "capture_suppressions"} {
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
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete suppression %d of capture %d: %w", suppressionID, captureID, err)
	}
	return nil
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test -count=1 ./...`

Expected: PASS（顶层 `--- PASS` 行数 311，起点 309，新增 `TestSecurityWorkflowPersistence`、`TestSecurityWorkflowCascade`）

- [ ] **Step 5: 提交**

```bash
git add internal/store/migrations/007_workflow.sql internal/store/ingest.go internal/store/security.go internal/store/store_test.go internal/store/security_workflow_test.go
git commit -m "feat: persist alert triage and suppression rules"
```

---

### Task 3: 工作流 API

**Files:**
- Modify: `internal/api/api.go`
- Modify: `internal/api/security.go`
- Test: `internal/api/security_workflow_test.go`

**Interfaces:**
- Consumes: 任务 2 的 `Store.SetAlertTriage`/`Suppressions`/`CreateSuppression`/`DeleteSuppression`/`ErrAlertNotFound` 与 `Store.SecurityReport`；既有 `pathID`、`queryInt`、`writeError`、`storeError`、`writeJSON` 及 API 测试辅助 `newTestAPI`、`call`、`decode`、`wantError`。
- Produces: `PATCH /api/v1/captures/{id}/security/alerts/{alert_id}`、`GET/POST /api/v1/captures/{id}/security/suppressions`、`DELETE /api/v1/captures/{id}/security/suppressions/{sid}` 与 405 方法表。

实现工作流 API 路由/处理器/JSON 校验与接口测试；先写失败测试。

- [ ] **Step 1: 写失败测试**

`internal/api/security_workflow_test.go` 写入 4 条告警事实，覆盖 PATCH 研判成功/更新/校验失败/未知告警/缺失捕获/405、抑制规则列表空态/创建/重复 upsert/按值创建/报告 suppressed 与恢复/删除 204 与 404/非法参数/405 `Allow` 及研判状态在抑制解除后保留。RED 时新路由尚未注册，请求返回 404 导致断言失败。

`internal/api/security_workflow_test.go`（完整文件）：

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
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

func callBody(t *testing.T, h http.Handler, method, target, body string) response {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)
	res := response{status: rec.Code, header: rec.Header()}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &res.body); err != nil {
			t.Fatalf("%s %s: body is not a JSON object: %q", method, target, rec.Body.String())
		}
	}
	return res
}

func seedWorkflowCapture(t *testing.T, st *store.Store) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "workflow.pcap", Filename: "workflow.pcap", Size: 1000, SHA256: "abc", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	row := func(seq int64, offset time.Duration, p model.Packet) store.PacketRow {
		p.Seq = seq
		when := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(when)
		p.TSNs = model.Int64(when.UnixNano())
		p.Layers = []string{"eth"}
		return store.PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: []byte{byte(seq)}}
	}
	var rows []store.PacketRow
	for p := 1; p <= 10; p++ {
		rows = append(rows, row(int64(p), time.Duration(p)*time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.0.9", Dst: "10.0.0.2", SrcIP: "10.0.0.9", DstIP: "10.0.0.2",
			SrcPort: port(50000), DstPort: port(uint16(p)), Network: "IPv4", Transport: "TCP", Protocol: "TCP", Info: "SYN",
		}))
	}
	rows = append(rows, row(11, 11*time.Second, model.Packet{
		WireLen: 60, CapLen: 60, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
		Network: "ARP", Protocol: "ARP", Info: "Who has 10.0.0.2? Tell 10.0.0.1",
	}))
	facts := model.BatchFacts{
		ARP: []model.ARPDelta{
			{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:01", Packets: 1, FirstTSNs: ts.Add(11 * time.Second).UnixNano(), LastTSNs: ts.Add(11 * time.Second).UnixNano()},
			{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:02", Packets: 1, FirstTSNs: ts.Add(11 * time.Second).UnixNano(), LastTSNs: ts.Add(11 * time.Second).UnixNano()},
		},
		Credentials: []model.Credential{{
			Seq: 12, TSNs: ts.Add(12 * time.Second).UnixNano(), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40000), DstPort: port(80),
			Source: "http_basic", Username: "alice", Password: "secret", Detail: "Authorization: Basic",
		}},
		Files: []model.ExtractedFile{{
			Seq: 13, TSNs: ts.Add(13 * time.Second).UnixNano(), Source: "http", Filename: "payload.exe",
			ContentType: "application/octet-stream", Size: 123, SHA256: "file-sha-1", Magic: "application/octet-stream", Data: []byte{1},
		}},
	}
	if err := st.InsertBatch(ctx, c.ID, rows, nil, &facts); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSecurityWorkflowEndpoints(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedWorkflowCapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/security"

	var report model.SecurityReport
	res := call(t, h, http.MethodGet, base)
	decode(t, res, &report)
	if res.status != http.StatusOK || report.Total != 4 || report.Summary.Suppressed != 0 {
		t.Fatalf("initial report = status %d %+v", res.status, report)
	}
	var scanID string
	for _, a := range report.Items {
		if a.RuleID == "port_scan" {
			scanID = a.ID
		}
		if a.Status != model.TriagePending || a.Note != "" {
			t.Errorf("initial alert status/note = %+v", a)
		}
	}
	if scanID == "" {
		t.Fatal("missing port_scan alert")
	}

	var triage model.AlertTriage
	res = callBody(t, h, http.MethodPatch, base+"/alerts/"+scanID, `{"status":"confirmed","note":"  checked  "}`)
	decode(t, res, &triage)
	if res.status != http.StatusOK || triage.AlertID != scanID || triage.Status != model.TriageConfirmed ||
		triage.Note != "checked" || triage.UpdatedAt.IsZero() {
		t.Errorf("patch triage = status %d %+v", res.status, triage)
	}
	res = call(t, h, http.MethodGet, base)
	decode(t, res, &report)
	for _, a := range report.Items {
		if a.ID == scanID && (a.Status != model.TriageConfirmed || a.Note != "checked") {
			t.Errorf("persisted triage = %+v", a)
		}
	}
	res = callBody(t, h, http.MethodPatch, base+"/alerts/"+scanID, `{"status":"investigating","note":""}`)
	decode(t, res, &triage)
	if res.status != http.StatusOK || triage.Status != model.TriageInvestigating || triage.Note != "" {
		t.Errorf("second patch triage = status %d %+v", res.status, triage)
	}
	for _, body := range []string{
		`{"status":"bogus","note":""}`,
		`{"status":"","note":""}`,
		`{"status":"confirmed","note":"` + strings.Repeat("x", 2001) + `"}`,
		`{`,
	} {
		wantError(t, callBody(t, h, http.MethodPatch, base+"/alerts/"+scanID, body), http.StatusBadRequest, "bad_request")
	}
	wantError(t, callBody(t, h, http.MethodPatch, base+"/alerts/missing-alert", `{"status":"confirmed","note":""}`), http.StatusNotFound, "not_found")
	wantError(t, callBody(t, h, http.MethodPatch, "/api/v1/captures/999/security/alerts/"+scanID, `{"status":"confirmed","note":""}`), http.StatusNotFound, "not_found")
	wantError(t, callBody(t, h, http.MethodPatch, "/api/v1/captures/abc/security/alerts/"+scanID, `{"status":"confirmed","note":""}`), http.StatusBadRequest, "bad_request")
	res = call(t, h, http.MethodGet, base+"/alerts/"+scanID)
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "PATCH" {
		t.Errorf("alert Allow = %q, want PATCH", allow)
	}

	var list struct {
		Items []model.Suppression `json:"items"`
	}
	res = call(t, h, http.MethodGet, base+"/suppressions")
	decode(t, res, &list)
	if res.status != http.StatusOK || list.Items == nil || len(list.Items) != 0 {
		t.Errorf("initial suppressions = status %d %+v", res.status, list)
	}
	var sup model.Suppression
	res = callBody(t, h, http.MethodPost, base+"/suppressions", `{"rule_id":"port_scan","note":"noise"}`)
	decode(t, res, &sup)
	if res.status != http.StatusCreated || sup.ID <= 0 || sup.RuleID != "port_scan" || sup.Value != "" || sup.Note != "noise" || sup.CreatedAt.IsZero() {
		t.Errorf("create suppression = status %d %+v", res.status, sup)
	}
	firstID := sup.ID
	res = callBody(t, h, http.MethodPost, base+"/suppressions", `{"rule_id":"port_scan","value":"","note":"updated"}`)
	decode(t, res, &sup)
	if res.status != http.StatusCreated || sup.ID != firstID || sup.Note != "updated" {
		t.Errorf("upsert suppression = status %d %+v", res.status, sup)
	}
	var second model.Suppression
	res = callBody(t, h, http.MethodPost, base+"/suppressions", `{"rule_id":"cleartext_credentials","value":"10.0.0.1","note":"ip"}`)
	decode(t, res, &second)
	if res.status != http.StatusCreated || second.ID <= 0 || second.ID == firstID || second.Value != "10.0.0.1" {
		t.Errorf("value suppression = status %d %+v", res.status, second)
	}
	res = call(t, h, http.MethodGet, base+"/suppressions")
	decode(t, res, &list)
	if res.status != http.StatusOK || len(list.Items) != 2 || list.Items[0].ID != firstID || list.Items[1].ID != second.ID {
		t.Errorf("suppressions list = status %d %+v", res.status, list.Items)
	}
	res = call(t, h, http.MethodGet, base)
	decode(t, res, &report)
	if res.status != http.StatusOK || report.Total != 2 || len(report.Items) != 2 || report.Summary.Total != 2 || report.Summary.Suppressed != 2 {
		t.Errorf("suppressed report = status %d total %d summary %+v", res.status, report.Total, report.Summary)
	}
	for _, a := range report.Items {
		if a.RuleID == "port_scan" || a.RuleID == "cleartext_credentials" {
			t.Errorf("suppressed alert present: %+v", a)
		}
	}

	for _, body := range []string{
		`{"rule_id":"bogus","note":"x"}`,
		`{"rule_id":"","note":"x"}`,
		`{"rule_id":"port_scan","value":"` + strings.Repeat("x", 513) + `"}`,
		`{"rule_id":"port_scan","note":"` + strings.Repeat("x", 1001) + `"}`,
		`{`,
	} {
		wantError(t, callBody(t, h, http.MethodPost, base+"/suppressions", body), http.StatusBadRequest, "bad_request")
	}
	wantError(t, callBody(t, h, http.MethodPost, "/api/v1/captures/999/security/suppressions", `{"rule_id":"port_scan"}`), http.StatusNotFound, "not_found")
	res = call(t, h, http.MethodDelete, base+"/suppressions")
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET, POST" {
		t.Errorf("suppressions Allow = %q, want GET, POST", allow)
	}
	res = call(t, h, http.MethodPut, base+"/suppressions/"+itoa(firstID))
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "DELETE" {
		t.Errorf("suppression Allow = %q, want DELETE", allow)
	}

	res = call(t, h, http.MethodDelete, base+"/suppressions/"+itoa(firstID))
	if res.status != http.StatusNoContent || len(res.body) != 0 {
		t.Errorf("delete suppression = status %d body %+v, want 204 empty", res.status, res.body)
	}
	wantError(t, call(t, h, http.MethodDelete, base+"/suppressions/"+itoa(firstID)), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodDelete, "/api/v1/captures/999/security/suppressions/"+itoa(second.ID)), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodDelete, base+"/suppressions/abc"), http.StatusBadRequest, "bad_request")
	res = call(t, h, http.MethodGet, base)
	decode(t, res, &report)
	if res.status != http.StatusOK || report.Total != 3 || report.Summary.Suppressed != 1 {
		t.Errorf("report after delete = status %d total %d summary %+v", res.status, report.Total, report.Summary)
	}
	// Triaged alert re-appears with persisted status once its suppression is removed.
	res = call(t, h, http.MethodDelete, base+"/suppressions/"+itoa(second.ID))
	if res.status != http.StatusNoContent {
		t.Fatalf("delete second suppression = %d", res.status)
	}
	res = call(t, h, http.MethodGet, base)
	decode(t, res, &report)
	if res.status != http.StatusOK || report.Total != 4 || report.Summary.Suppressed != 0 {
		t.Errorf("report after all deletions = status %d total %d summary %+v", res.status, report.Total, report.Summary)
	}
	found := false
	for _, a := range report.Items {
		if a.ID == scanID {
			found = true
			if a.Status != model.TriageInvestigating || a.Note != "" {
				t.Errorf("triaged alert after restore = %+v", a)
			}
		}
	}
	if !found {
		t.Error("triaged alert missing after restore")
	}
}

func itoa(n int64) string {
	return strconv.FormatInt(n, 10)
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/api -run TestSecurityWorkflowEndpoints`

Expected: FAIL，首个 `PATCH /security/alerts/<id>` 返回 404 而非 200。

- [ ] **Step 3: 实现工作流 API**

实现对应生产文件（完整文件如下）：`internal/api/api.go` 注册 4 条路由及 405 方法表；`internal/api/security.go` 增加 JSON 体解码/长度与白名单校验、研判与抑制规则处理器，复用 `storeError` 并映射 `ErrAlertNotFound` 为 404。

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

	// Without a method-less twin, a wrong-method request would fall through to the catch-all 404.
	for path, allow := range map[string]string{
		"/api/v1/health":                                    "GET",
		"/api/v1/captures":                                  "GET, POST",
		"/api/v1/captures/{id}":                             "GET, DELETE",
		"/api/v1/captures/{id}/packets":                     "GET",
		"/api/v1/captures/{id}/packets/export":              "GET",
		"/api/v1/packets/{id}":                              "GET",
		"/api/v1/captures/{id}/stats/protocols":             "GET",
		"/api/v1/captures/{id}/stats/endpoints":             "GET",
		"/api/v1/captures/{id}/stats/conversations":         "GET",
		"/api/v1/captures/{id}/stats/timeline":              "GET",
		"/api/v1/captures/{id}/stats/protocol-timeline":     "GET",
		"/api/v1/captures/{id}/stats/lengths":               "GET",
		"/api/v1/captures/{id}/stats/tcp-events":            "GET",
		"/api/v1/captures/{id}/stats/tcp-flags":             "GET",
		"/api/v1/captures/{id}/stats/layers":                "GET",
		"/api/v1/captures/{id}/traffic/conversations":       "GET",
		"/api/v1/captures/{id}/traffic/endpoints":           "GET",
		"/api/v1/captures/{id}/traffic/services":            "GET",
		"/api/v1/captures/{id}/traffic/topology":            "GET",
		"/api/v1/captures/{id}/app/dns":                     "GET",
		"/api/v1/captures/{id}/app/http":                    "GET",
		"/api/v1/captures/{id}/app/tls":                     "GET",
		"/api/v1/captures/{id}/app/certs":                   "GET",
		"/api/v1/captures/{id}/app/certs/{sha}/download":    "GET",
		"/api/v1/captures/{id}/app/credentials":             "GET",
		"/api/v1/captures/{id}/app/files":                   "GET",
		"/api/v1/captures/{id}/app/files/{sha}/download":    "GET",
		"/api/v1/captures/{id}/flows":                       "GET",
		"/api/v1/captures/{id}/flows/stream":                "GET",
		"/api/v1/captures/{id}/hosts":                       "GET",
		"/api/v1/captures/{id}/hosts/arp":                   "GET",
		"/api/v1/captures/{id}/hosts/dhcp":                  "GET",
		"/api/v1/captures/{id}/security":                    "GET",
		"/api/v1/captures/{id}/security/alerts/{alert_id}":  "PATCH",
		"/api/v1/captures/{id}/security/suppressions":       "GET, POST",
		"/api/v1/captures/{id}/security/suppressions/{sid}": "DELETE",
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

`internal/api/security.go`（完整文件）：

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
	"io"
	"net/http"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/security"
	"github.com/sre-zone/acapa/internal/store"
)

func (a *API) securityReport(w http.ResponseWriter, r *http.Request) {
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
	severity := strings.ToLower(queryText(r, "severity"))
	if !security.ValidSeverityFilter(severity) {
		writeError(w, r, badRequest("invalid severity %q: want critical, high, medium, low, info or all", queryText(r, "severity")))
		return
	}
	category := strings.ToLower(queryText(r, "category"))
	if !security.ValidCategoryFilter(category) {
		writeError(w, r, badRequest("invalid category %q: want recon, credential, c2, tls, file or all", queryText(r, "category")))
		return
	}
	report, err := a.store.SecurityReport(r.Context(), captureID, severity, category, limit, offset)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, report)
}

type alertTriageRequest struct {
	Status string `json:"status"`
	Note   string `json:"note"`
}

type suppressionRequest struct {
	RuleID string `json:"rule_id"`
	Value  string `json:"value"`
	Note   string `json:"note"`
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) *Error {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return badRequest("invalid JSON body")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return badRequest("invalid JSON body")
	}
	return nil
}

func (a *API) securityAlertTriage(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	alertID := strings.TrimSpace(r.PathValue("alert_id"))
	if alertID == "" || len(alertID) > 128 {
		writeError(w, r, badRequest("invalid alert_id %q", alertID))
		return
	}
	var req alertTriageRequest
	if apiErr := decodeJSONBody(w, r, &req); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	status := strings.ToLower(strings.TrimSpace(req.Status))
	if !model.ValidTriageStatus(status) {
		writeError(w, r, badRequest("invalid status %q: want pending, investigating, confirmed, dismissed or escalated", req.Status))
		return
	}
	note := strings.TrimSpace(req.Note)
	if len(note) > 2000 {
		writeError(w, r, badRequest("note is too long (max 2000 bytes)"))
		return
	}
	triage, err := a.store.SetAlertTriage(r.Context(), captureID, alertID, status, note)
	if err != nil {
		if errors.Is(err, store.ErrAlertNotFound) {
			writeError(w, r, &Error{Status: http.StatusNotFound, Code: "not_found",
				Message: fmt.Sprintf("alert %s not found in capture %d", alertID, captureID)})
			return
		}
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, triage)
}

func validateSuppression(ruleID, value, note string) (string, string, string, *Error) {
	ruleID = strings.TrimSpace(ruleID)
	if ruleID == "" || !security.ValidRuleID(ruleID) {
		return "", "", "", badRequest("invalid rule_id %q", ruleID)
	}
	value = strings.TrimSpace(value)
	if len(value) > 512 {
		return "", "", "", badRequest("value is too long (max 512 bytes)")
	}
	note = strings.TrimSpace(note)
	if len(note) > 1000 {
		return "", "", "", badRequest("note is too long (max 1000 bytes)")
	}
	return ruleID, value, note, nil
}

func (a *API) securitySuppressions(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	items, err := a.store.Suppressions(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Items []model.Suppression `json:"items"`
	}{Items: items})
}

func (a *API) createSecuritySuppression(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	var req suppressionRequest
	if apiErr := decodeJSONBody(w, r, &req); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	ruleID, value, note, apiErr := validateSuppression(req.RuleID, req.Value, req.Note)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	sup, err := a.store.CreateSuppression(r.Context(), captureID, ruleID, value, note)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusCreated, sup)
}

func (a *API) deleteSecuritySuppression(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	suppressionID, apiErr := pathID(r, "sid")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if err := a.store.DeleteSuppression(r.Context(), captureID, suppressionID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, &Error{Status: http.StatusNotFound, Code: "not_found",
				Message: fmt.Sprintf("suppression %d not found in capture %d", suppressionID, captureID)})
			return
		}
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test -count=1 ./...`

Expected: PASS（顶层 `--- PASS` 行数 312，起点 311，新增 `TestSecurityWorkflowEndpoints`）

- [ ] **Step 5: 提交**

```bash
git add internal/api/api.go internal/api/security.go internal/api/security_workflow_test.go
git commit -m "feat: expose security workflow API"
```

---

### Task 4: 前端工作流类型、客户端与辅助函数

**Files:**
- Modify: `web/src/api/client.ts`
- Modify: `web/src/api/types.ts`
- Modify: `web/src/api/security.ts`
- Modify: `web/src/lib/security.ts`
- Test: `web/src/lib/security.test.ts`
- Create: `web/src/lib/securityWorkflow.test.ts`

**Interfaces:**
- Consumes: 任务 3 的 API 路由与 JSON 契约；既有 `apiGet`/`apiDelete`/`parseError`、`SecurityReport` 类型与 `lib/security` 辅助函数。
- Produces: `apiPost<T>`/`apiPatch<T>`；`SecurityAlert.status/note`、`SecuritySummary.suppressed`、`AlertTriage`、`Suppression`；`TriageStatus`、`updateAlertTriage`、`getSuppressions`、`createSuppression`、`deleteSuppression`；`TRIAGE_STATUS_OPTIONS`、`SECURITY_RULES`、`triageStatusLabel`、`triageStatusColor`、`ruleLabel`。

先实现前端工作流类型/客户端/API/辅助与单元测试，任务 5 页面只消费这些导出。

- [ ] **Step 1: 写失败测试**

更新 `web/src/lib/security.test.ts` 夹具的 `status/note/suppressed` 字段；新增 `web/src/lib/securityWorkflow.test.ts` 覆盖研判状态选项与标签/颜色（空/未知/原型键回退）、9 条内置规则顺序与 `ruleLabel`。RED 时 `security.ts` 缺少新导出，Vitest 加载失败。

`web/src/lib/security.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import type { SecurityAlert, SecuritySummary } from '../api/types';
import {
  attackTechnique,
  categoryColor,
  categoryLabel,
  entityKindLabel,
  KILL_CHAIN_ORDER,
  killChainCounts,
  killChainLabel,
  SECURITY_CATEGORIES,
  SECURITY_SEVERITIES,
  severityColor,
  severityLabel,
} from './security';

const alert: SecurityAlert = {
  id: 'port_scan-1',
  rule_id: 'port_scan',
  title: '端口扫描嫌疑',
  severity: 'high',
  category: 'recon',
  description: 'desc',
  remediation: 'fix',
  technique: 'T1046',
  technique_name: 'Network Service Discovery',
  tactic: 'Discovery',
  kill_chain: 'reconnaissance',
  entities: [{ kind: 'ip', value: '10.0.0.9' }],
  evidence_seq: 1,
  filter: 'ip.addr==10.0.0.9',
  count: 10,
  status: 'pending',
  note: '',
  first_ts: null,
  last_ts: null,
};

const summary: SecuritySummary = {
  total: 2,
  critical: 1,
  high: 1,
  medium: 0,
  low: 0,
  info: 0,
  assets: 1,
  iocs: 2,
  suppressed: 0,
  kill_chain: { 'credential-access': 1, 'command-and-control': 1 },
};

describe('security helpers', () => {
  it('maps severities, categories and colors with fallbacks', () => {
    expect(SECURITY_SEVERITIES.map((item) => item.value)).toEqual(['critical', 'high', 'medium', 'low', 'info']);
    expect(SECURITY_CATEGORIES.map((item) => item.value)).toEqual(['recon', 'credential', 'c2', 'tls', 'file']);
    expect(severityLabel('critical')).toBe('严重');
    expect(severityLabel('high')).toBe('高危');
    expect(severityLabel('unknown')).toBe('unknown');
    expect(severityLabel('constructor')).toBe('constructor');
    expect(severityLabel('toString')).toBe('toString');
    expect(severityLabel('')).toBe('—');
    expect(severityColor('critical')).toBe('magenta');
    expect(severityColor('high')).toBe('red');
    expect(severityColor('constructor')).toBe('default');
    expect(categoryLabel('c2')).toBe('命令与控制');
    expect(categoryLabel('')).toBe('—');
    expect(categoryColor('tls')).toBe('purple');
    expect(categoryColor('toString')).toBe('default');
  });

  it('maps kill chain stages and builds ordered counts', () => {
    expect(KILL_CHAIN_ORDER).toHaveLength(6);
    expect(killChainLabel('credential-access')).toBe('凭据访问');
    expect(killChainLabel('command-and-control')).toBe('命令与控制');
    expect(killChainLabel('custom')).toBe('custom');
    expect(killChainLabel('')).toBe('—');
    const counts = killChainCounts(summary);
    expect(counts.map((item) => item.stage)).toEqual(KILL_CHAIN_ORDER);
    expect(counts.find((item) => item.stage === 'reconnaissance')?.count).toBe(0);
    expect(counts.find((item) => item.stage === 'credential-access')?.count).toBe(1);
    expect(counts.find((item) => item.stage === 'command-and-control')).toEqual({
      stage: 'command-and-control',
      label: '命令与控制',
      count: 1,
    });
    expect(killChainCounts(undefined).every((item) => item.count === 0)).toBe(true);
  });

  it('labels entity kinds and formats ATT&CK techniques', () => {
    expect(entityKindLabel('ip')).toBe('IP');
    expect(entityKindLabel('domain')).toBe('域名');
    expect(entityKindLabel('hash')).toBe('哈希');
    expect(entityKindLabel('file')).toBe('文件');
    expect(entityKindLabel('')).toBe('—');
    expect(entityKindLabel('custom')).toBe('custom');
    expect(attackTechnique(alert)).toBe('T1046 Network Service Discovery');
    expect(attackTechnique({ ...alert, technique_name: '' })).toBe('T1046');
    expect(attackTechnique({ ...alert, technique: '', technique_name: 'Name' })).toBe('Name');
    expect(attackTechnique({ ...alert, technique: '', technique_name: '' })).toBe('—');
  });
});
```

`web/src/lib/securityWorkflow.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import { ruleLabel, SECURITY_RULES, TRIAGE_STATUS_OPTIONS, triageStatusColor, triageStatusLabel } from './security';

describe('security workflow helpers', () => {
  it('maps triage statuses with fallbacks', () => {
    expect(TRIAGE_STATUS_OPTIONS.map((item) => item.value)).toEqual([
      'pending',
      'investigating',
      'confirmed',
      'dismissed',
      'escalated',
    ]);
    expect(triageStatusLabel('pending')).toBe('待研判');
    expect(triageStatusLabel('investigating')).toBe('调查中');
    expect(triageStatusLabel('confirmed')).toBe('已确认');
    expect(triageStatusLabel('dismissed')).toBe('已排除');
    expect(triageStatusLabel('escalated')).toBe('已升级');
    expect(triageStatusLabel('')).toBe('待研判');
    expect(triageStatusLabel('unknown')).toBe('unknown');
    expect(triageStatusLabel('constructor')).toBe('constructor');
    expect(triageStatusColor('confirmed')).toBe('success');
    expect(triageStatusColor('escalated')).toBe('warning');
    expect(triageStatusColor('constructor')).toBe('default');
  });

  it('lists built-in rules and labels them', () => {
    expect(SECURITY_RULES).toHaveLength(9);
    expect(SECURITY_RULES.map((item) => item.value)).toEqual([
      'port_scan',
      'suspicious_port',
      'arp_spoof',
      'cleartext_credentials',
      'dns_tunnel',
      'dga_domain',
      'weak_tls',
      'suspicious_cert',
      'suspicious_file',
    ]);
    expect(ruleLabel('port_scan')).toBe('端口扫描嫌疑');
    expect(ruleLabel('dga_domain')).toBe('疑似 DGA 域名');
    expect(ruleLabel('bogus')).toBe('bogus');
    expect(ruleLabel('')).toBe('—');
    expect(ruleLabel('toString')).toBe('toString');
  });
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm exec vitest run src/lib/securityWorkflow.test.ts`

Expected: FAIL，无法从 `./security` 导入 `TRIAGE_STATUS_OPTIONS`/`SECURITY_RULES` 等新导出。

- [ ] **Step 3: 实现前端工作流类型与辅助**

实现对应生产文件（完整文件如下）：`client.ts` 新增 `apiPost`/`apiPatch`；`types.ts` 扩展告警/摘要并新增 `AlertTriage`/`Suppression`；`security.ts` 新增 API 函数；`lib/security.ts` 新增规则/研判标签与 `Object.hasOwn` 回退。

`web/src/api/client.ts`（完整文件）：

```ts
import type { ErrorBody } from './types';

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

export function apiErrorFromBody(status: number, bodyText: string): ApiError {
  let code = 'http_error';
  let message = `HTTP ${status}`;
  try {
    const body = JSON.parse(bodyText) as ErrorBody;
    if (body?.error?.code) code = body.error.code;
    if (body?.error?.message) message = body.error.message;
  } catch {
    // Keep the HTTP status fallback when the body is not JSON.
  }
  return new ApiError(status, code, message);
}

async function parseError(res: Response): Promise<ApiError> {
  return apiErrorFromBody(res.status, await res.text());
}

export async function apiGet<T>(path: string): Promise<T> {
  const res = await fetch(path, { headers: { Accept: 'application/json' } });
  if (!res.ok) throw await parseError(res);
  return (await res.json()) as T;
}

export async function apiDelete(path: string): Promise<void> {
  const res = await fetch(path, { method: 'DELETE' });
  if (!res.ok) throw await parseError(res);
}

async function apiJSON<T>(method: string, path: string, body: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw await parseError(res);
  return (await res.json()) as T;
}

export function apiPost<T>(path: string, body: unknown): Promise<T> {
  return apiJSON<T>('POST', path, body);
}

export function apiPatch<T>(path: string, body: unknown): Promise<T> {
  return apiJSON<T>('PATCH', path, body);
}

export function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}
```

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
```

`web/src/api/security.ts`（完整文件）：

```ts
import { apiDelete, apiGet, apiPatch, apiPost } from './client';
import type { AlertTriage, SecurityReport, Suppression } from './types';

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

export function ruleLabel(ruleID: string): string {
  if (!ruleID) return '—';
  return ownLookup(RULE_LABELS, ruleID, ruleID);
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test`

Expected: PASS（TypeScript 无错误；Vitest 17 个文件 72 个测试通过）

- [ ] **Step 5: 提交**

```bash
git add web/src/api/client.ts web/src/api/types.ts web/src/api/security.ts web/src/lib/security.ts web/src/lib/security.test.ts web/src/lib/securityWorkflow.test.ts
git commit -m "feat: add security workflow frontend types and helpers"
```

---

### Task 5: 安全态势页研判抽屉、抑制规则页签与 Playwright 验收

**Files:**
- Modify: `web/src/pages/workspace/Security/index.tsx`
- Test: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: 任务 4 的 `updateAlertTriage`/`getSuppressions`/`createSuppression`/`deleteSuppression`、`TriageStatus`、`AlertTriage`/`Suppression` 类型与标签/规则辅助；既有安全态势页查询、`App.useApp`、TanStack Query `useQueryClient`、Playwright 夹具 `buildSecurityPcap` 与验收流程（需先 `pnpm build`）。
- Produces: 告警表研判状态列与“研判”按钮/Drawer、KPI“已抑制”、第四个 Tab“抑制规则”（表单+表格+Popconfirm 删除）、第七个 Playwright 验收用例。

实现安全态势页工作流 UI 并补充端到端验收；既有 6 个 Playwright 用例保持通过。

- [ ] **Step 1: 写失败测试**

Playwright 新增第七个独立用例：上传 20 帧 `buildSecurityPcap()`（`workflow.pcap`），断言 9 条告警；对 `dga_domain` 行点击“研判”打开抽屉，选择“已确认”、填写备注保存后行显示“已确认”，刷新后仍保持；抑制规则页签新增“疑似 DGA 域名”规则后告警队列降到 8 行且无 `dga_domain`、KPI 含“已抑制”；删除抑制规则后恢复 9 行且研判状态保留。RED 时页面尚无“研判”按钮/抑制规则页签，用例定位失败。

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
  await expect(rows.filter({ hasText: 'dga_domain' })).toContainText('已确认');
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm build && pnpm exec playwright test -g "triage alerts"`

Expected: FAIL，新用例等待 `dga_domain` 行的“研判”按钮超时（页面尚未提供该功能）。

- [ ] **Step 3: 实现安全态势页研判与抑制规则 UI**

实现对应生产文件（完整文件如下）：`web/src/pages/workspace/Security/index.tsx` 增加研判状态列/研判按钮/Drawer、KPI“已抑制”、抑制规则查询与页签表单/表格/删除；保存/新增/删除后 `message` 反馈并失效 `['security']`。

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
  createSuppression,
  deleteSuppression,
  getSecurityReport,
  getSuppressions,
  updateAlertTriage,
  type SecurityCategory,
  type SecuritySeverity,
  type TriageStatus,
} from '../../../api/security';
import type { AssetRisk, Capture, IoC, SecurityAlert, Suppression } from '../../../api/types';
import { formatCount } from '../../../lib/format';
import {
  attackTechnique,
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

  const openTriage = (alert: SecurityAlert) => {
    setSelectedAlert(alert);
    setTriageStatus((alert.status || 'pending') as TriageStatus);
    setTriageNote(alert.note ?? '');
  };

  const saveTriage = async () => {
    if (!selectedAlert) return;
    setSavingTriage(true);
    try {
      await updateAlertTriage(capture.id, selectedAlert.id, { status: triageStatus, note: triageNote });
      message.success('研判状态已保存');
      setSelectedAlert(null);
      await queryClient.invalidateQueries({ queryKey: ['security'] });
    } catch (err) {
      message.error(`保存研判失败：${errorMessage(err)}`);
    } finally {
      setSavingTriage(false);
    }
  };

  const addSuppression = async () => {
    setSavingSuppression(true);
    try {
      await createSuppression(capture.id, { rule_id: suppressionRule, value: suppressionValue, note: suppressionNote });
      message.success('抑制规则已添加');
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
            { key: 'suppressions', label: '抑制规则', children: suppressionsBody },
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
        onClose={() => setSelectedAlert(null)}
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
            <Button onClick={() => setSelectedAlert(null)}>取消</Button>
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

Expected: PASS（TypeScript 无错误；Vitest 17 个文件 72 个测试通过；构建成功；Playwright 7 个验收通过，约 29 秒）

- [ ] **Step 5: 提交**

```bash
git add web/src/pages/workspace/Security/index.tsx web/e2e/acceptance.spec.ts
git commit -m "feat: add alert triage and suppression UI"
```

---

## 执行后修订（2026-12-17）

按 Subagent-driven 方式在 worktree `app-workflow` 执行 5 个任务并 fast-forward 合并到本地 `main`。实现提交为 `4c8f694`（Task 1 模型与引擎）、`a5a6fb8`（Task 2 迁移与存储）、`d1595f8`（Task 3 API）、`f056da9`（Task 4 前端类型/客户端/辅助）、`2ae838f`（Task 5 页面/验收）、收尾修复 `e25b54f`。整分支终审结论 **READY TO MERGE**（无 Critical/Important，7 个 Minor），随后进行一轮收尾修复并经定向复审 APPROVED。合并后 `main` 代码提交为 `e25b54f`。

### 最终验证（合并后 main，`e25b54f`）

- Go：`gofmt -l internal cmd` 无输出，`go vet ./...` 无输出，`go test -count=1 ./...` 全通过，顶层 `--- PASS` 312 行（起点 306）；`go.mod`、`go.sum`、`web/pnpm-lock.yaml` 未变化；新增迁移 `007_workflow.sql`。
- 前端：`npx tsc --noEmit` 通过；`pnpm test` 17 个文件 72 个测试通过；`pnpm build` 成功；`pnpm e2e` 7 个 Playwright 验收通过（约 29.3 秒）。
- 任务评审：Task 1–5 均 Spec/Quality Approved，无任务内修复轮次；终审 READY TO MERGE；收尾修复后定向复审 APPROVED。

### 裁决与修复记录

1. **终审结论 READY TO MERGE 后的收尾修复（`e25b54f`）**：终审仅列非阻塞 Minor，但以下 4 组涉及真实交互竞态/行为与测试强度，裁定执行一轮修复：
   - 研判保存竞态：`saveTriage` 在 await 前捕获 `alertID`，成功后在 `setSelectedAlert` 中仅当当前抽屉仍是同一告警时才关闭；保存期间禁止关闭抽屉与点击取消，避免慢请求关闭新告警的抽屉。
   - 重复抑制规则反馈与空备注保留：新增前在当前抑制列表中查找同 `(rule_id, value)`；命中且新备注为空时沿用原备注，成功提示区分“已添加/已更新”，避免清空已有备注与误导文案。
   - 第七个 Playwright 用例将 KPI“已抑制”断言收紧为具体卡片含 `1`（抑制后）与 `0`（删除后）。
   - 存储测试修复忽略 `SecurityReport` 错误并断言重复抑制 `created_at` 保留；API 测试补充多 JSON 对象体 400 与缺失捕获 GET 抑制列表 404。
   - 定向复审 APPROVED，未发现新增 Critical/Important。
2. **接受的非阻塞 Minor**：
   - 备注长度：前端 `TextArea maxLength=2000` 按字符计数，后端按 UTF-8 字节 ≤2000 校验；中文等宽字符可能在提交时收到 400（错误提示且抽屉保留），spec 同时沿用“UI 2000 字/API 2000 字节”，记录为已知 UX 差异。
   - `lib/security.ts` 中 `TRIAGE_STATUS_OPTIONS`/`TRIAGE_LABELS` 与 `SECURITY_RULES`/`RULE_LABELS` 标签数据重复，后续可派生为单一来源。
   - API 未单测 64 KiB 请求体上限；`apiPost`/`apiPatch` 无独立单测（实现简单且由 e2e 覆盖）；存储测试仍有部分可选加强项（细粒度断言等），均非阻塞。
   - 收尾修复复审残留建议（抑制列表加载缓存窗口、更新失败提示文案、取消回调防御、KPI 精确文本断言）记录为后续打磨项。
3. **任务评审 Minor**：Task 1 JSON 测试子串/资产与大小写抑制测试缺口/引擎防御性 nit；Task 2 恢复 suppress 成员与 created_at 断言缺口（收尾已补 created_at 与错误检查）、Task 3 64KiB/多对象/缺失捕获测试缺口（收尾已补多对象与缺失捕获）、Task 4 标签重复与 apiPost 测试缺口、Task 5 保存竞态/重复抑制/KPI 断言（收尾已修主要项）。
4. **产物与清理**：worktree 的 `web/node_modules` 符号链接与 `web/tsconfig.tsbuildinfo` 未入库，合并前已清理；构建、增量与 e2e 产物未提交。合并后清理 worktree、分支、SDD 工作区与 `/tmp/acapa-plan16`。

### 明确阶段限制

见 spec §17.10.4：研判状态/备注按告警 ID 持久化，告警 ID 由规则与关键实体哈希生成，重解析会清空（`StartCapture` 清理两张工作流表）；无操作者身份/审计日志（无鉴权前提）、无并发冲突提示；抑制规则仅支持 `rule_id` + 精确实体值（大小写不敏感）匹配，不支持正则/时间窗/全局跨捕获；`summary.total`/资产/IoC 不含已抑制告警；案件、证据导出、审计追踪与扩展规则留待 5b-2。

### 下一阶段交接

阶段 5b-1 已交付迁移 007 与工作流模型/引擎、存储方法、PATCH 告警研判与抑制规则 CRUD API、前端类型/客户端/辅助、安全态势页研判抽屉与抑制规则页签及第七个 Playwright 验收。阶段 5b-2（第 17 份计划）继续：案件管理（创建/列表/删除/关联告警）、案件证据导出（Markdown/JSON 含研判状态备注）、审计追踪、抑制/规则扩展；之后进入第 6 阶段报告与平台能力。
