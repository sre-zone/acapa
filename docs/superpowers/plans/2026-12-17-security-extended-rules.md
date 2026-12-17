# 扩展检测规则与威胁评分增强 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 PacketLens 阶段 5b-3：在既有 9 条安全规则上新增 `icmp_sweep`（ICMP/ICMPv6 主机发现）、`weak_cipher`（弱 TLS 密码套件）、`large_transfer`（大流量外传）与 `exfiltration` 分类；为资产风险榜/IoC 增加 0–100 置信度评分并在前端展示；补充第 9 个 Playwright 夹具与验收。

**Architecture:** 不新增数据库迁移；`model/security.go` 为 `AssetRisk`/`IoC` 增加 `Confidence` 字段；`internal/security` 扩展 `PacketFact.Protocol/WireLen`、`TLSFact.SelectedCipher`、新分类与三条规则、置信度计算；`Store.SecurityReport` 查询补充 `protocol, wire_len` 与 `selected_cipher` 列；API 沿用 `ValidCategoryFilter` 接受 `exfiltration`；前端更新类型、分类/规则标签与资产/IoC 表“置信度”列，扩展夹具并新增第 9 个 Playwright 用例。

**Tech Stack:** Go 1.27.5、`modernc.org/sqlite` v1.64.0；React 19 + TypeScript + antd 6 + TanStack Query 5 + Vitest + Playwright。不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md` 第 17.12 节（阶段 5b-3），以及第 17.9 节既有规则/评分/API/前端约束。

**验证记录:** 计划写完后把本文档中的代码块原样抽出，在仓库外的临时副本按任务重放：每个任务的 RED 检查点按预期失败，GREEN 检查点通过；各任务结束时 Go 顶层 `--- PASS` 行数依次为 320、322、322、322（起点 317）；Vitest 在任务 3/4 均为 18 个文件 73 个通过；任务 4 的 Playwright 验收 9 个通过（约 36 秒）。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 17.12.1 `AssetRisk`/`IoC` `confidence`、`PacketFact`/`TLSFact` 新字段、`CategoryExfiltration`、三条新规则与置信度计算 | 任务 1 |
| 17.12.2 `Store.SecurityReport` 事实投影 `protocol/wire_len/selected_cipher`、store 扩展测试与 API 扩展测试 | 任务 2 |
| 17.12.3 前端类型/分类/规则标签与测试更新 | 任务 3 |
| 17.12.3 安全态势页置信度列、`buildExtendedPcap()` 夹具与第 9 个 Playwright 验收、既有验收保留 | 任务 4 |

## Global Constraints

- 模块路径 `github.com/sre-zone/acapa`，Go 1.27.5；不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改；本阶段无数据库迁移。
- 已存在的 Go 文件保留 MIT 许可头；本计划仅新建 Go 测试文件，代码块已包含许可头；`web/` 文件不加许可头。
- Go 代码通过 `gofmt -l internal cmd`（无输出）与 `go vet ./...`；前端通过 `npx tsc --noEmit`、`pnpm test`、`pnpm build`，验收前构建前端再 `pnpm e2e`。
- 不改既有 9 条规则语义、告警 ID/排序、评分/等级/过滤/抑制/triage/案件逻辑与 API 路径；仅增量返回 `confidence` 字段、接受 `category=exfiltration`、新增三条规则；数组为空返回 `[]`，错误结构不变。
- 新规则输入事实未赋值时（既有测试夹具零值）不得触发，保证旧测试与旧捕获行为兼容；同事务/只读事务语义不变。
- 默认不写代码注释；只在原因不明显时写一行。提交信息用英文：`feat:`、`test:`、`fix:`；每次只 `git add` 任务里列出的文件。
- 每个任务结束时保持全仓测试通过；构建产物 `internal/webui/dist/` 与 `web/.e2e-data`、`web/test-results`、`web/tsconfig.tsbuildinfo` 不入库。

## Review Focus

以下是主流程测试不会自然覆盖、但很容易出错的输入或情形。每一条都在对应任务里补了测试。

1. **新规则阈值/聚合边界**：`icmp_sweep` 4 个目的 IP 不触发/5 个触发、ICMP 与 ICMPv6 混合计入、非 ICMP 忽略、空 IP 忽略；`large_transfer` 1,048,575 字节不触发/恰好 1,048,576 触发、同 IP 不聚合、`WireLen<=0` 忽略、`count` 为包数；`weak_cipher` 弱集合大小写/空白归一化命中、强套件与空套件不触发；全部新告警过滤器通过 `filter.Compile`。测试在任务 1 的 `TestExtendedRulesAndConfidence` 与 `TestExtendedRuleBoundaries`。
2. **兼容性与置信度评分**：未设置 `Protocol/WireLen/SelectedCipher` 的既有 `testFacts` 仍产出原 9 条告警；`category=exfiltration` 可过滤且 `ValidCategoryFilter` 接受；单告警 medium 实体置信度 70、high 85，多告警按 `min(100, base + 5*(alerts-1))` 递增（medium+high 两告警 high=90）；`AssetRisk`/`IoC` JSON 均含 `confidence`。测试在任务 1 的 `TestSecurityConfidenceJSON`、`TestExtendedRulesAndConfidence`、`TestExtendedRuleBoundaries` 与既有测试回归。
3. **存储投影与 API 集成**：`Store.SecurityReport` 从 packets 读取 `protocol, wire_len`、从 capture_tls_messages 读取 `selected_cipher`，缺少投影时新规则不会触发；store 测试断言三条新规则字段/证据序号/过滤器/KillChain/置信度/分类过滤；API 测试经真实 InsertBatch 与 `GET /security` 断言三条告警、`confidence` 非零与 `?category=exfiltration`/`recon` 的 200/数量/汇总不变。测试在任务 2 的 `TestSecurityExtendedRules`、`TestSecurityExtendedRulesEndpoint`。
4. **前端标签与置信度展示**：分类列表含 `exfiltration`（标签数据渗出/颜色 volcano），规则列表 12 条且三条新规则标签正确，既有 9 条不变；页面资产榜与 IoC 表出现“置信度”列显示 `N%`；抑制规则下拉自动包含新规则；既有研判/抑制/案件/审计与 8 个验收不回归。测试在任务 3 的 `security.test.ts`/`securityWorkflow.test.ts` 与任务 4 的第 9 个 Playwright 用例。
5. **真实入库与夹具回归**：`buildExtendedPcap()` 5 帧 ICMP echo（10.0.9.9→10.0.9.1..5）经真实上传解析后产生 1 条 `ICMP 扫描嫌疑`/`T1018`/`中危` 告警；资产榜与 IoC 页签展示 10.0.9.9 与 70% 置信度；既有 8 个 Playwright 用例（含安全态势 9 条告警、研判/抑制、案件/审计）全部保持通过。测试在任务 4 的 `web/e2e/acceptance.spec.ts`。

---

### Task 1: 扩展规则与置信度评分引擎

**Files:**
- Modify: `internal/model/security.go`
- Modify: `internal/security/security.go`
- Create: `internal/model/security_extended_test.go`
- Create: `internal/security/extended_test.go`

**Interfaces:**
- Consumes: 既有 `model.Alert`/`SecurityEntity`/`AssetRisk`/`IoC`、`security` 9 条规则与聚合/评分函数；测试使用 `internal/filter.Compile`。
- Produces: `AssetRisk.Confidence`/`IoC.Confidence`；`security.CategoryExfiltration`；`PacketFact.Protocol/WireLen`、`TLSFact.SelectedCipher`；`icmp_sweep`、`weak_cipher`、`large_transfer` 三条规则与置信度计算；`ValidCategoryFilter` 接受 `exfiltration`，`ValidRuleID` 接受三条新规则。

先写失败测试并确认 RED，再扩展模型与规则引擎，确保既有 9 条规则与零值事实兼容。

- [ ] **Step 1: 写失败测试**

`internal/model/security_extended_test.go` 校验 `AssetRisk`/`IoC` JSON 含 `confidence`；`internal/security/extended_test.go` 覆盖三条新规则字段/过滤/边界、混合 ICMP/ICMPv6、1 MiB 精确阈值、弱套件归一化、`exfiltration` 分类过滤、`ValidRuleID`/`ValidCategoryFilter` 与实体置信度。RED 时 `Confidence` 字段缺失导致编译失败。

`internal/model/security_extended_test.go`（完整文件）：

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
)

func TestSecurityConfidenceJSON(t *testing.T) {
	asset := AssetRisk{Asset: "10.0.0.1", Kind: EntityIP, Score: 85, Level: "high", Alerts: 2, Confidence: 90}
	ioc := IoC{Value: "10.0.0.1", Kind: EntityIP, Score: 85, Level: "high", Alerts: 2, Confidence: 90}
	got, err := json.Marshal(struct {
		Asset AssetRisk `json:"asset"`
		IoC   IoC       `json:"ioc"`
	}{asset, ioc})
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	if strings.Count(text, `"confidence":90`) != 2 {
		t.Errorf("confidence JSON = %s, want two confidence fields", text)
	}
}
```

`internal/security/extended_test.go`（完整文件）：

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
	"time"

	"github.com/sre-zone/acapa/internal/filter"
	"github.com/sre-zone/acapa/internal/model"
)

func TestExtendedRulesAndConfidence(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	ns := func(sec int64) int64 { return base.Add(time.Duration(sec) * time.Second).UnixNano() }
	var packets []PacketFact
	for i, dst := range []string{"10.0.9.1", "10.0.9.2", "10.0.9.3", "10.0.9.4", "10.0.9.5"} {
		packets = append(packets, PacketFact{
			Seq: int64(i + 1), TSNs: ns(int64(i + 1)), SrcIP: "10.0.9.9", DstIP: dst,
			Transport: "ICMP", Network: "IPv4", Protocol: "ICMP", WireLen: 60,
		})
	}
	packets = append(packets,
		PacketFact{Seq: 20, TSNs: ns(20), SrcIP: "10.0.9.9", DstIP: "8.8.8.8", Transport: "TCP", Network: "IPv4", Protocol: "TCP", WireLen: 600000},
		PacketFact{Seq: 21, TSNs: ns(21), SrcIP: "10.0.9.9", DstIP: "8.8.8.8", Transport: "TCP", Network: "IPv4", Protocol: "TCP", WireLen: 600000},
	)
	for i, dst := range []string{"10.0.9.21", "10.0.9.22", "10.0.9.23", "10.0.9.24", "10.0.9.25"} {
		proto := "ICMP"
		if i >= 3 {
			proto = "ICMPv6"
		}
		packets = append(packets, PacketFact{
			Seq: int64(30 + i), TSNs: ns(int64(30 + i)), SrcIP: "10.0.9.11", DstIP: dst,
			Transport: proto, Network: "IPv4", Protocol: proto, WireLen: 60,
		})
	}
	packets = append(packets, PacketFact{
		Seq: 40, TSNs: ns(40), SrcIP: "10.0.9.12", DstIP: "10.0.9.26",
		Transport: "ICMP", Network: "IPv4", Protocol: "ICMP", WireLen: 60,
	})
	facts := Facts{
		Packets: packets,
		TLS: []TLSFact{
			{Seq: 50, TSNs: ns(50), SrcIP: "10.0.9.1", DstIP: "10.0.9.2", SNI: "example.com", Version: "TLS 1.2", SelectedCipher: "0x0004"},
			{Seq: 51, TSNs: ns(51), SrcIP: "10.0.9.3", DstIP: "10.0.9.4", SNI: "ok.example", Version: "TLS 1.3", SelectedCipher: "0x1302"},
		},
	}
	report := Report(facts, Options{Limit: 100})
	if report.Total != 4 || len(report.Items) != 4 {
		t.Fatalf("extended report = total %d items %+v", report.Total, report.Items)
	}
	byRule := map[string][]model.Alert{}
	for _, a := range report.Items {
		byRule[a.RuleID] = append(byRule[a.RuleID], a)
		if _, _, err := filter.Compile(a.Filter); err != nil {
			t.Errorf("alert %s filter %q does not compile: %v", a.RuleID, a.Filter, err)
		}
	}
	if len(byRule["icmp_sweep"]) != 2 || len(byRule["weak_cipher"]) != 1 || len(byRule["large_transfer"]) != 1 {
		t.Fatalf("rules = %+v", byRule)
	}
	sweep := byRule["icmp_sweep"][0]
	if sweep.Severity != SeverityMedium || sweep.Category != CategoryRecon || sweep.Technique != "T1018" ||
		sweep.TechniqueName != "Remote System Discovery" || sweep.KillChain != KillChainReconnaissance ||
		sweep.Count != 5 || sweep.EvidenceSeq != 1 || sweep.Filter != "(icmp || icmpv6) && ip.addr==10.0.9.9" {
		t.Errorf("icmp sweep alert = %+v", sweep)
	}
	for _, a := range byRule["icmp_sweep"] {
		if a.Count != 5 {
			t.Errorf("icmp sweep count = %d, want 5 (4-dst source must not alert)", a.Count)
		}
	}
	cipher := byRule["weak_cipher"][0]
	if cipher.Severity != SeverityHigh || cipher.Category != CategoryTLS || cipher.Technique != "T1573" ||
		cipher.EvidenceSeq != 50 || cipher.Count != 1 || cipher.Filter != "tls && ip.addr==10.0.9.1 && ip.addr==10.0.9.2" ||
		!containsEntity(cipher.Entities, model.EntityDomain, "example.com") {
		t.Errorf("weak cipher alert = %+v", cipher)
	}
	transfer := byRule["large_transfer"][0]
	if transfer.Severity != SeverityHigh || transfer.Category != CategoryExfiltration || transfer.Technique != "T1041" ||
		transfer.TechniqueName != "Exfiltration Over C2 Channel" || transfer.KillChain != KillChainExfiltration ||
		transfer.EvidenceSeq != 20 || transfer.Count != 2 || transfer.Filter != "ip.addr==10.0.9.9 && ip.addr==8.8.8.8" {
		t.Errorf("large transfer alert = %+v", transfer)
	}
	if !containsEntity(transfer.Entities, model.EntityIP, "10.0.9.9") || !containsEntity(transfer.Entities, model.EntityIP, "8.8.8.8") {
		t.Errorf("large transfer entities = %+v", transfer.Entities)
	}
	if report.Summary.KillChain[KillChainExfiltration] != 1 || report.Summary.KillChain[KillChainReconnaissance] != 2 ||
		report.Summary.High != 2 || report.Summary.Medium != 2 {
		t.Errorf("summary = %+v", report.Summary)
	}
	assets := map[string]model.AssetRisk{}
	for _, a := range report.Assets {
		assets[a.Asset] = a
	}
	if a := assets["10.0.9.9"]; a.Score != 85 || a.Level != SeverityHigh || a.Alerts != 2 || a.Confidence != 90 {
		t.Errorf("asset 10.0.9.9 = %+v, want score 85 high 2 alerts confidence 90", a)
	}
	if a := assets["10.0.9.11"]; a.Score != 50 || a.Level != SeverityMedium || a.Confidence != 70 {
		t.Errorf("asset 10.0.9.11 = %+v, want score 50 medium confidence 70", a)
	}
	iocs := map[string]model.IoC{}
	for _, i := range report.IoCs {
		iocs[i.Kind+":"+i.Value] = i
	}
	if i := iocs[model.EntityIP+":10.0.9.9"]; i.Confidence != 90 || i.Score != 85 {
		t.Errorf("ioc 10.0.9.9 = %+v", i)
	}
	if i := iocs[model.EntityDomain+":example.com"]; i.Confidence != 85 || i.Level != SeverityHigh {
		t.Errorf("ioc example.com = %+v", i)
	}
	exfil := Report(facts, Options{Category: CategoryExfiltration, Limit: 10})
	if exfil.Total != 1 || exfil.Items[0].RuleID != "large_transfer" || !ValidCategoryFilter("exfiltration") {
		t.Errorf("exfiltration filter = %+v", exfil)
	}
	for _, id := range []string{"icmp_sweep", "weak_cipher", "large_transfer"} {
		if !ValidRuleID(id) {
			t.Errorf("ValidRuleID(%q) = false", id)
		}
	}
}

func containsEntity(entities []model.SecurityEntity, kind, value string) bool {
	for _, e := range entities {
		if e.Kind == kind && e.Value == value {
			return true
		}
	}
	return false
}

func TestExtendedRuleBoundaries(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	ns := func(sec int64) int64 { return base.Add(time.Duration(sec) * time.Second).UnixNano() }
	var fourDst []PacketFact
	for i, dst := range []string{"10.0.9.1", "10.0.9.2", "10.0.9.3", "10.0.9.4"} {
		fourDst = append(fourDst, PacketFact{Seq: int64(i + 1), TSNs: ns(int64(i + 1)), SrcIP: "10.0.9.9", DstIP: dst, Protocol: "ICMP"})
	}
	if r := Report(Facts{Packets: fourDst}, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("4-dst ICMP sweep triggered: %+v", r.Items)
	}
	fiveDst := append(append([]PacketFact{}, fourDst...), PacketFact{Seq: 5, TSNs: ns(5), SrcIP: "10.0.9.9", DstIP: "10.0.9.5", Protocol: "ICMP"})
	if r := Report(Facts{Packets: fiveDst}, Options{Limit: 10}); r.Total != 1 || r.Items[0].RuleID != "icmp_sweep" {
		t.Errorf("5-dst ICMP sweep = %+v", r.Items)
	}
	below := Facts{Packets: []PacketFact{
		{Seq: 1, TSNs: ns(1), SrcIP: "10.0.9.9", DstIP: "8.8.8.8", WireLen: 1048575},
	}}
	if r := Report(below, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("below threshold transfer triggered: %+v", r.Items)
	}
	exact := Facts{Packets: []PacketFact{
		{Seq: 1, TSNs: ns(1), SrcIP: "10.0.9.9", DstIP: "8.8.8.8", WireLen: 524288},
		{Seq: 2, TSNs: ns(2), SrcIP: "10.0.9.9", DstIP: "8.8.8.8", WireLen: 524288},
	}}
	if r := Report(exact, Options{Limit: 10}); r.Total != 1 || r.Items[0].RuleID != "large_transfer" || r.Items[0].Count != 2 {
		t.Errorf("exact threshold transfer = %+v", r.Items)
	}
	if r := Report(Facts{Packets: []PacketFact{{Seq: 1, SrcIP: "10.0.9.9", DstIP: "8.8.8.8", WireLen: 2000000}}}, Options{Limit: 10}); r.Total != 1 {
		t.Errorf("self-pair skipped? got %+v", r.Items)
	}
	same := Facts{Packets: []PacketFact{{Seq: 1, SrcIP: "10.0.9.9", DstIP: "10.0.9.9", WireLen: 2000000}}}
	if r := Report(same, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("same-IP transfer triggered: %+v", r.Items)
	}
	strong := Facts{TLS: []TLSFact{{Seq: 1, SrcIP: "10.0.9.1", DstIP: "10.0.9.2", SelectedCipher: "0x1302"}}}
	if r := Report(strong, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("strong cipher triggered: %+v", r.Items)
	}
	weak := Facts{TLS: []TLSFact{{Seq: 1, SrcIP: "10.0.9.1", DstIP: "10.0.9.2", SelectedCipher: " 0x000A "}}}
	if r := Report(weak, Options{Limit: 10}); r.Total != 1 || r.Items[0].RuleID != "weak_cipher" {
		t.Errorf("weak cipher = %+v", r.Items)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/model ./internal/security`

Expected: FAIL，编译错误提示 `Confidence` 字段未定义（`AssetRisk`/`IoC` 无 `Confidence`）。

- [ ] **Step 3: 实现扩展规则与置信度评分**

实现对应生产文件（完整文件如下）：`internal/model/security.go` 为资产/IoC 增加 `Confidence`；`internal/security/security.go` 增加 `CategoryExfiltration`、新事实字段、三条规则、置信度函数与分类/规则白名单。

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
	Confidence int      `json:"confidence"`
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
	Confidence int      `json:"confidence"`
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

	CategoryRecon        = "recon"
	CategoryCredential   = "credential"
	CategoryC2           = "c2"
	CategoryTLS          = "tls"
	CategoryFile         = "file"
	CategoryExfiltration = "exfiltration"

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
	CategoryExfiltration: true,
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
	Protocol  string
	WireLen   int64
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
	Seq            int64
	TSNs           int64
	SrcIP          string
	DstIP          string
	SNI            string
	Version        string
	SelectedCipher string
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
	icmpSweepMinDst   = 5
	largeTransferMin  = 1024 * 1024
)

var suspiciousPorts = map[int]bool{
	1337: true, 4444: true, 5555: true, 6666: true, 6667: true, 31337: true,
}

var weakCiphers = map[string]bool{
	"0x0000": true, "0x0001": true, "0x0002": true, "0x0003": true, "0x0004": true,
	"0x0005": true, "0x0006": true, "0x0007": true, "0x0008": true, "0x0009": true,
	"0x000a": true, "0x0016": true,
}

var ruleIDs = map[string]bool{
	"port_scan": true, "suspicious_port": true, "arp_spoof": true, "cleartext_credentials": true,
	"dns_tunnel": true, "dga_domain": true, "weak_tls": true, "suspicious_cert": true, "suspicious_file": true,
	"icmp_sweep": true, "weak_cipher": true, "large_transfer": true,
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
	icmpSweep(facts, b, &alerts)
	weakCipher(facts, b, &alerts)
	largeTransfer(facts, b, &alerts)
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

func icmpSweep(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		dsts              map[string]struct{}
		firstSeq, firstTS int64
		lastTS            int64
	}
	bySrc := map[string]*state{}
	for _, p := range facts.Packets {
		if p.SrcIP == "" || p.DstIP == "" {
			continue
		}
		proto := strings.ToUpper(strings.TrimSpace(p.Protocol))
		if proto != "ICMP" && proto != "ICMPV6" {
			continue
		}
		st := bySrc[p.SrcIP]
		if st == nil {
			st = &state{dsts: map[string]struct{}{}}
			bySrc[p.SrcIP] = st
		}
		st.dsts[p.DstIP] = struct{}{}
		updateRange(p.Seq, p.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	srcs := make([]string, 0, len(bySrc))
	for src := range bySrc {
		srcs = append(srcs, src)
	}
	sort.Strings(srcs)
	for _, src := range srcs {
		st := bySrc[src]
		if len(st.dsts) < icmpSweepMinDst {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, src)
		alert := model.Alert{
			RuleID: "icmp_sweep", Title: "ICMP 扫描嫌疑", Severity: SeverityMedium, Category: CategoryRecon,
			Description: fmt.Sprintf("源 IP %s 向 %d 个不同目的 IP 发送 ICMP/ICMPv6 探测（阈值 %d），疑似主机发现扫描", src, len(st.dsts), icmpSweepMinDst),
			Remediation: "确认探测来源并限制 ICMP/ICMPv6 探测，排查是否存在内网横向发现行为",
			Technique:   "T1018", TechniqueName: "Remote System Discovery", Tactic: "Discovery", KillChain: KillChainReconnaissance,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "(icmp || icmpv6) && ip.addr==" + src,
			Count: int64(len(st.dsts)), FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, src)
	}
}

func weakCipher(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		a, b, sni, cipher string
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
	}
	states := map[string]*state{}
	for _, t := range facts.TLS {
		cipher := strings.ToLower(strings.TrimSpace(t.SelectedCipher))
		if !weakCiphers[cipher] {
			continue
		}
		a, c := canonicalIPPair(t.SrcIP, t.DstIP)
		key := a + "|" + c + "|" + cipher
		st := states[key]
		if st == nil {
			st = &state{a: a, b: c, cipher: cipher}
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
		desc := fmt.Sprintf("TLS 会话协商了弱密码套件 %s（%s ↔ %s）", st.cipher, st.a, st.b)
		if st.sni != "" {
			desc += "，SNI " + st.sni
		}
		alert := model.Alert{
			RuleID: "weak_cipher", Title: "弱 TLS 密码套件", Severity: SeverityHigh, Category: CategoryTLS,
			Description: desc,
			Remediation: "禁用 RC4/3DES/NULL/EXPORT 等弱密码套件，仅保留 AEAD 强套件并升级服务端配置",
			Technique:   "T1573", TechniqueName: "Encrypted Channel", Tactic: "Command and Control", KillChain: KillChainC2,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: ipPairFilter("tls", st.a, st.b),
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, k)
	}
}

func largeTransfer(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		src, dst          string
		bytes, packets    int64
		firstSeq, firstTS int64
		lastTS            int64
	}
	states := map[string]*state{}
	for _, p := range facts.Packets {
		if p.SrcIP == "" || p.DstIP == "" || p.WireLen <= 0 || p.SrcIP == p.DstIP {
			continue
		}
		key := p.SrcIP + "|" + p.DstIP
		st := states[key]
		if st == nil {
			st = &state{src: p.SrcIP, dst: p.DstIP}
			states[key] = st
		}
		st.bytes += p.WireLen
		st.packets++
		updateRange(p.Seq, p.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	keys := make([]string, 0, len(states))
	for k := range states {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		st := states[k]
		if st.bytes < largeTransferMin {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, st.src)
		appendEntity(&entities, seen, model.EntityIP, st.dst)
		alert := model.Alert{
			RuleID: "large_transfer", Title: "大流量外传嫌疑", Severity: SeverityHigh, Category: CategoryExfiltration,
			Description: fmt.Sprintf("源 IP %s 向 %s 传输 %d 字节（%d 个包），超过大流量外传阈值 %d 字节", st.src, st.dst, st.bytes, st.packets, largeTransferMin),
			Remediation: "核对该目的地址与进程，确认数据外传风险并考虑阻断或限速",
			Technique:   "T1041", TechniqueName: "Exfiltration Over C2 Channel", Tactic: "Exfiltration", KillChain: KillChainExfiltration,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "ip.addr==" + st.src + " && ip.addr==" + st.dst,
			Count: st.packets, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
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

func severityConfidence(s string) int {
	switch s {
	case SeverityCritical:
		return 95
	case SeverityHigh:
		return 85
	case SeverityMedium:
		return 70
	case SeverityLow:
		return 50
	default:
		return 30
	}
}

func entryConfidence(e *aggEntry) int {
	conf := severityConfidence(levelForScore(entryScore(e))) + int(e.alerts-1)*5
	if conf > 100 {
		conf = 100
	}
	return conf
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
			Alerts: e.alerts, Confidence: entryConfidence(e), Signals: sortedKeys(e.titles), Techniques: sortedKeys(e.techs),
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
			Alerts: e.alerts, Confidence: entryConfidence(e), Signals: sortedKeys(e.titles), Techniques: sortedKeys(e.techs),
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

Expected: PASS（gofmt/vet 无输出；所有 Go 测试通过；顶层 `--- PASS` 行数 320，起点 317，新增 `TestSecurityConfidenceJSON`、`TestExtendedRulesAndConfidence`、`TestExtendedRuleBoundaries`）

- [ ] **Step 5: 提交**

```bash
git add internal/model/security.go internal/security/security.go internal/model/security_extended_test.go internal/security/extended_test.go
git commit -m "feat: add extended security rules and confidence scoring"
```

---

### Task 2: 存储事实投影与扩展 API 测试

**Files:**
- Modify: `internal/store/security.go`
- Create: `internal/store/extended_test.go`
- Create: `internal/api/security_extended_test.go`

**Interfaces:**
- Consumes: 任务 1 的 `PacketFact.Protocol/WireLen`、`TLSFact.SelectedCipher`、三条新规则与 `confidence`；既有 `loadSecurityFacts`、`SecurityReport`、API `/security` 处理器（无需改动）与测试辅助。
- Produces: `Store.SecurityReport` 事实装载补充 `packets.protocol/wire_len` 与 `capture_tls_messages.selected_cipher`；store/API 扩展测试。

实现存储层投影并在真实 InsertBatch→存储→API 路径上验证三条新规则与分类过滤，先写失败测试。

- [ ] **Step 1: 写失败测试**

`internal/store/extended_test.go` 写入 5 个 ICMP 包、2 个 600,000 字节大包与 1 条弱套件 TLS 消息，断言三条新告警字段与置信度/分类过滤；`internal/api/security_extended_test.go` 经 `GET /security` 断言三条告警、`confidence` 非零、`?category=exfiltration`/`recon` 返回 200 及正确数量。RED 时存储尚未查询新列，`Protocol/WireLen/SelectedCipher` 为零值，三条告警缺失导致断言失败。

`internal/store/extended_test.go`（完整文件）：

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
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func seedExtendedRulesCapture(t *testing.T, s *Store) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c := createCapture(t, s, "extended")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	row := func(seq int64, offset time.Duration, p model.Packet) PacketRow {
		p.Seq = seq
		when := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(when)
		p.TSNs = model.Int64(when.UnixNano())
		p.Layers = []string{"eth"}
		if p.CapLen == 0 {
			p.CapLen = p.WireLen
		}
		return PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: []byte{byte(seq)}}
	}
	var rows []PacketRow
	for i, dst := range []string{"10.0.9.1", "10.0.9.2", "10.0.9.3", "10.0.9.4", "10.0.9.5"} {
		rows = append(rows, row(int64(i+1), time.Duration(i+1)*time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.9.9", Dst: dst, SrcIP: "10.0.9.9", DstIP: dst,
			Network: "IPv4", Transport: "ICMP", Protocol: "ICMP", Info: "Echo (ping) request",
		}))
	}
	for i := 0; i < 2; i++ {
		rows = append(rows, row(int64(6+i), time.Duration(6+i)*time.Second, model.Packet{
			WireLen: 600000, CapLen: 600000, Src: "10.0.9.9", Dst: "8.8.8.8", SrcIP: "10.0.9.9", DstIP: "8.8.8.8",
			SrcPort: port(40000), DstPort: port(9999), Network: "IPv4", Transport: "TCP", Protocol: "TCP", Info: "data",
		}))
	}
	facts := model.BatchFacts{TLSMessages: []model.TLSMessage{{
		Seq: 8, TSNs: ts.Add(8 * time.Second).UnixNano(), SrcIP: "10.0.9.2", DstIP: "10.0.9.1", SrcPort: port(443), DstPort: port(40001),
		IsClient: false, SNI: "example.com", Version: "TLS 1.2", CipherSuites: []uint16{0x0004}, SelectedCipher: "0x0004",
	}}}
	if err := s.InsertBatch(ctx, c.ID, rows, nil, &facts); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSecurityExtendedRules(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := seedExtendedRulesCapture(t, s)

	report, err := s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 3 || len(report.Items) != 3 {
		t.Fatalf("extended report = total %d items %+v", report.Total, report.Items)
	}
	byRule := map[string]model.Alert{}
	for _, a := range report.Items {
		byRule[a.RuleID] = a
	}
	if a := byRule["icmp_sweep"]; a.Title != "ICMP 扫描嫌疑" || a.Count != 5 || a.EvidenceSeq != 1 ||
		a.Filter != "(icmp || icmpv6) && ip.addr==10.0.9.9" || a.Technique != "T1018" {
		t.Errorf("icmp_sweep alert = %+v", a)
	}
	if a := byRule["large_transfer"]; a.Count != 2 || a.EvidenceSeq != 6 || a.Category != "exfiltration" ||
		a.Filter != "ip.addr==10.0.9.9 && ip.addr==8.8.8.8" || a.Technique != "T1041" {
		t.Errorf("large_transfer alert = %+v", a)
	}
	if a := byRule["weak_cipher"]; a.EvidenceSeq != 8 || a.Count != 1 || a.Severity != "high" || a.Technique != "T1573" ||
		a.Filter != "tls && ip.addr==10.0.9.1 && ip.addr==10.0.9.2" {
		t.Errorf("weak_cipher alert = %+v", a)
	}
	if report.Summary.KillChain["exfiltration"] != 1 || report.Summary.KillChain["reconnaissance"] != 1 {
		t.Errorf("kill chain = %+v", report.Summary.KillChain)
	}
	asset := map[string]model.AssetRisk{}
	for _, a := range report.Assets {
		asset[a.Asset] = a
	}
	if a := asset["10.0.9.9"]; a.Score != 85 || a.Level != "high" || a.Confidence != 90 || a.Alerts != 2 {
		t.Errorf("asset 10.0.9.9 = %+v", a)
	}
	if a := asset["10.0.9.2"]; a.Confidence != 85 {
		t.Errorf("asset 10.0.9.2 = %+v", a)
	}
	exfil, err := s.SecurityReport(ctx, c.ID, "all", "exfiltration", 100, 0)
	if err != nil || exfil.Total != 1 || len(exfil.Items) != 1 || exfil.Items[0].RuleID != "large_transfer" ||
		exfil.Summary.Total != 3 {
		t.Errorf("exfiltration category = %+v, %v", exfil, err)
	}
	recon, err := s.SecurityReport(ctx, c.ID, "all", "recon", 100, 0)
	if err != nil || recon.Total != 1 || len(recon.Items) != 1 || recon.Items[0].RuleID != "icmp_sweep" {
		t.Errorf("recon category = %+v, %v", recon, err)
	}
}
```

`internal/api/security_extended_test.go`（完整文件）：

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
	"net/http"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

func TestSecurityExtendedRulesEndpoint(t *testing.T) {
	api, st := newTestAPI(t)
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "extended.pcap", Filename: "extended.pcap", Size: 1000, SHA256: "ext", Format: "pcap"})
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
		if p.CapLen == 0 {
			p.CapLen = p.WireLen
		}
		return store.PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: []byte{byte(seq)}}
	}
	var rows []store.PacketRow
	for i, dst := range []string{"10.0.9.1", "10.0.9.2", "10.0.9.3", "10.0.9.4", "10.0.9.5"} {
		rows = append(rows, row(int64(i+1), time.Duration(i+1)*time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.9.9", Dst: dst, SrcIP: "10.0.9.9", DstIP: dst,
			Network: "IPv4", Transport: "ICMP", Protocol: "ICMP", Info: "Echo (ping) request",
		}))
	}
	for i := 0; i < 2; i++ {
		rows = append(rows, row(int64(6+i), time.Duration(6+i)*time.Second, model.Packet{
			WireLen: 600000, CapLen: 600000, Src: "10.0.9.9", Dst: "8.8.8.8", SrcIP: "10.0.9.9", DstIP: "8.8.8.8",
			SrcPort: port(40000), DstPort: port(9999), Network: "IPv4", Transport: "TCP", Protocol: "TCP", Info: "data",
		}))
	}
	facts := model.BatchFacts{TLSMessages: []model.TLSMessage{{
		Seq: 8, TSNs: ts.Add(8 * time.Second).UnixNano(), SrcIP: "10.0.9.2", DstIP: "10.0.9.1", SrcPort: port(443), DstPort: port(40001),
		IsClient: false, SNI: "example.com", Version: "TLS 1.2", CipherSuites: []uint16{0x0004}, SelectedCipher: "0x0004",
	}}}
	if err := st.InsertBatch(ctx, c.ID, rows, nil, &facts); err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/captures/" + id(c.ID) + "/security"
	var report model.SecurityReport
	res := call(t, api.Routes(), http.MethodGet, base)
	decode(t, res, &report)
	if res.status != http.StatusOK || report.Total != 3 || len(report.Items) != 3 || report.Summary.Total != 3 {
		t.Fatalf("extended report = status %d total %d summary %+v", res.status, report.Total, report.Summary)
	}
	rules := map[string]model.Alert{}
	for _, a := range report.Items {
		rules[a.RuleID] = a
	}
	if _, ok := rules["icmp_sweep"]; !ok {
		t.Errorf("missing icmp_sweep in %+v", report.Items)
	}
	if _, ok := rules["weak_cipher"]; !ok {
		t.Errorf("missing weak_cipher in %+v", report.Items)
	}
	if _, ok := rules["large_transfer"]; !ok {
		t.Errorf("missing large_transfer in %+v", report.Items)
	}
	if len(report.Assets) == 0 || report.Assets[0].Confidence == 0 {
		t.Errorf("assets missing confidence: %+v", report.Assets)
	}
	for _, i := range report.IoCs {
		if i.Confidence == 0 {
			t.Errorf("ioc missing confidence: %+v", i)
		}
	}
	var exfil model.SecurityReport
	res = call(t, api.Routes(), http.MethodGet, base+"?category=exfiltration")
	decode(t, res, &exfil)
	if res.status != http.StatusOK || exfil.Total != 1 || len(exfil.Items) != 1 || exfil.Items[0].RuleID != "large_transfer" ||
		exfil.Summary.Total != 3 {
		t.Errorf("exfiltration filter = status %d %+v", res.status, exfil)
	}
	var recon model.SecurityReport
	res = call(t, api.Routes(), http.MethodGet, base+"?category=recon")
	decode(t, res, &recon)
	if res.status != http.StatusOK || recon.Total != 1 || len(recon.Items) != 1 || recon.Items[0].RuleID != "icmp_sweep" {
		t.Errorf("recon filter = status %d %+v", res.status, recon)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/store -run TestSecurityExtendedRules`

Expected: FAIL，断言报告 total 应为 3（store 尚未加载 protocol/wire_len/selected_cipher 列导致新规则不触发）。

- [ ] **Step 3: 实现存储事实投影**

修改对应生产文件（完整文件如下）：`internal/store/security.go` 的 packets 查询与扫描加入 `protocol, wire_len`，TLS 查询与扫描加入 `selected_cipher`（其余查询/事务/错误路径不变）。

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

	packetRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, dst_port, transport, network, protocol, wire_len
		FROM packets WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query packets for security report of capture %d: %w", captureID, err)
	}
	for packetRows.Next() {
		var (
			p       security.PacketFact
			dstPort sql.NullInt64
		)
		if err := packetRows.Scan(&p.Seq, &p.TSNs, &p.SrcIP, &p.DstIP, &dstPort, &p.Transport, &p.Network, &p.Protocol, &p.WireLen); err != nil {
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

	tlsRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, sni, version, selected_cipher
		FROM capture_tls_messages WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query TLS for security report of capture %d: %w", captureID, err)
	}
	for tlsRows.Next() {
		var t security.TLSFact
		if err := tlsRows.Scan(&t.Seq, &t.TSNs, &t.SrcIP, &t.DstIP, &t.SNI, &t.Version, &t.SelectedCipher); err != nil {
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

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test -count=1 ./...`

Expected: PASS（顶层 `--- PASS` 行数 322，起点 320，新增 `TestSecurityExtendedRules`、`TestSecurityExtendedRulesEndpoint`）

- [ ] **Step 5: 提交**

```bash
git add internal/store/security.go internal/store/extended_test.go internal/api/security_extended_test.go
git commit -m "feat: project extended security fact fields in report store"
```

---

### Task 3: 前端类型、分类/规则标签与测试更新

**Files:**
- Modify: `web/src/api/types.ts`
- Modify: `web/src/lib/security.ts`
- Modify: `web/src/lib/security.test.ts`
- Modify: `web/src/lib/securityWorkflow.test.ts`

**Interfaces:**
- Consumes: 任务 1 的 `confidence` JSON 字段与 `exfiltration` 分类/三条新规则 ID；既有 `ownLookup`、`SECURITY_CATEGORIES`、`SECURITY_RULES` 与 `CATEGORY_LABELS/COLORS`、`RULE_LABELS`。
- Produces: `AssetRisk.confidence`/`IoC.confidence` 类型；分类列表/标签/颜色新增 `exfiltration`；规则列表与标签新增三条规则（共 12 条）；更新后的单元测试。

先更新测试并确认 RED，再实现类型与标签。

- [ ] **Step 1: 写失败测试**

更新 `security.test.ts` 期望分类列表含 `exfiltration` 及标签/颜色；更新 `securityWorkflow.test.ts` 期望 12 条规则与三条新规则标签。RED 时实现仍为 5 分类/9 规则导致断言失败。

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
    expect(SECURITY_CATEGORIES.map((item) => item.value)).toEqual(['recon', 'credential', 'c2', 'tls', 'file', 'exfiltration']);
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
    expect(categoryLabel('exfiltration')).toBe('数据渗出');
    expect(categoryColor('exfiltration')).toBe('volcano');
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
    expect(SECURITY_RULES).toHaveLength(12);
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
      'icmp_sweep',
      'weak_cipher',
      'large_transfer',
    ]);
    expect(ruleLabel('port_scan')).toBe('端口扫描嫌疑');
    expect(ruleLabel('dga_domain')).toBe('疑似 DGA 域名');
    expect(ruleLabel('icmp_sweep')).toBe('ICMP 扫描嫌疑');
    expect(ruleLabel('weak_cipher')).toBe('弱 TLS 密码套件');
    expect(ruleLabel('large_transfer')).toBe('大流量外传嫌疑');
    expect(ruleLabel('bogus')).toBe('bogus');
    expect(ruleLabel('')).toBe('—');
    expect(ruleLabel('toString')).toBe('toString');
  });
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm exec vitest run src/lib/security.test.ts src/lib/securityWorkflow.test.ts`

Expected: FAIL，分类/规则列表长度与标签断言不匹配。

- [ ] **Step 3: 实现类型与标签更新**

修改对应生产文件（完整文件如下）：`types.ts` 为 `AssetRisk`/`IoC` 增加 `confidence`；`lib/security.ts` 扩展分类与规则列表/标签/颜色（保持 `Object.hasOwn` 回退）。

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
  { value: 'exfiltration', label: '数据渗出' },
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
  exfiltration: '数据渗出',
};

const CATEGORY_COLORS: Record<string, string> = {
  recon: 'blue',
  credential: 'orange',
  c2: 'red',
  tls: 'purple',
  file: 'gold',
  exfiltration: 'volcano',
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
  { value: 'icmp_sweep', label: 'ICMP 扫描嫌疑' },
  { value: 'weak_cipher', label: '弱 TLS 密码套件' },
  { value: 'large_transfer', label: '大流量外传嫌疑' },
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
  icmp_sweep: 'ICMP 扫描嫌疑',
  weak_cipher: '弱 TLS 密码套件',
  large_transfer: '大流量外传嫌疑',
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
git add web/src/api/types.ts web/src/lib/security.ts web/src/lib/security.test.ts web/src/lib/securityWorkflow.test.ts
git commit -m "feat: add extended security category and confidence types"
```

---

### Task 4: 置信度列、扩展夹具与 Playwright 验收

**Files:**
- Modify: `web/src/pages/workspace/Security/index.tsx`
- Test: `web/e2e/fixtures.ts`
- Test: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: 任务 3 的 `confidence` 类型与分类/规则标签；任务 1/2 的 `icmp_sweep` 规则与 API `confidence` 字段；既有安全态势页表格/标签页与 Playwright 夹具构造/验收流程（需先 `pnpm build`）。
- Produces: 资产风险榜与 IoC 指标表“置信度”列（`<confidence>%`）；`buildExtendedPcap()` 5 帧 ICMP echo 夹具；第九个 Playwright 验收用例。

实现置信度列并补充扩展夹具/验收，既有 8 个验收保持通过。

- [ ] **Step 1: 写失败测试**

新增 5 帧 ICMP echo 夹具（10.0.9.9→10.0.9.1..5）与第九个 Playwright 用例：上传 `extended.pcap` 进入态势研判页，断言 1 条 `ICMP 扫描嫌疑`/`T1018`/`中危` 告警；资产榜与 IoC 页签展示 `10.0.9.9`、“置信度”列与 `70%`。RED 时资产/IoC 表尚无置信度列，用例等待“置信度”文本超时。

`web/e2e/fixtures.ts`（完整文件）：

```ts
function mac(...octets: number[]): Buffer {
  return Buffer.from(octets);
}

function ipv4(...octets: number[]): Buffer {
  return Buffer.from(octets);
}

function ipv4Header(proto: number, src: Buffer, dst: Buffer, totalLength: number, id: number): Buffer {
  const header = Buffer.alloc(20);
  header[0] = 0x45;
  header[1] = 0;
  header.writeUInt16BE(totalLength, 2);
  header.writeUInt16BE(id & 0xffff, 4);
  header.writeUInt16BE(0, 6);
  header[8] = 64;
  header[9] = proto;
  header.writeUInt16BE(0, 10);
  src.copy(header, 12);
  dst.copy(header, 16);
  return header;
}

function tcpHeader(srcPort: number, dstPort: number, seq: number, flags: number): Buffer {
  const header = Buffer.alloc(20);
  header.writeUInt16BE(srcPort, 0);
  header.writeUInt16BE(dstPort, 2);
  header.writeUInt32BE(seq >>> 0, 4);
  header.writeUInt32BE(1, 8);
  header[12] = 5 << 4;
  header[13] = flags;
  header.writeUInt16BE(65535, 14);
  header.writeUInt16BE(0, 16);
  header.writeUInt16BE(0, 18);
  return header;
}

function udpHeader(srcPort: number, dstPort: number, length: number): Buffer {
  const header = Buffer.alloc(8);
  header.writeUInt16BE(srcPort, 0);
  header.writeUInt16BE(dstPort, 2);
  header.writeUInt16BE(length, 4);
  header.writeUInt16BE(0, 6);
  return header;
}

function ethernet(payload: Buffer): Buffer {
  const header = Buffer.alloc(14);
  mac(0x00, 0x11, 0x22, 0x33, 0x44, 0x55).copy(header, 0);
  mac(0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb).copy(header, 6);
  header.writeUInt16BE(0x0800, 12);
  const frame = Buffer.concat([header, payload]);
  if (frame.length < 60) {
    return Buffer.concat([frame, Buffer.alloc(60 - frame.length)]);
  }
  return frame;
}

function dnsQuery(id: number, name: string): Buffer {
  const labels = name.split('.').flatMap((label) => [Buffer.from([label.length]), Buffer.from(label, 'ascii')]);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id & 0xffff, 0);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  const question = Buffer.concat([...labels, Buffer.from([0, 0, 1, 0, 1])]);
  return Buffer.concat([header, question]);
}

function dnsFrame(index: number): Buffer {
  const query = dnsQuery(index, 'example.com');
  const src = ipv4(10, 0, 0, 1);
  const dst = ipv4(8, 8, 8, 8);
  const udp = udpHeader(53000 + (index % 1000), 53, 8 + query.length);
  const ip = ipv4Header(17, src, dst, 20 + udp.length + query.length, index);
  return ethernet(Buffer.concat([ip, udp, query]));
}

function httpFrame(index: number): Buffer {
  const request = Buffer.from(`GET /item/${index} HTTP/1.1\r\nHost: example.com\r\n\r\n`, 'ascii');
  const src = ipv4(10, 0, 0, 1);
  const dst = ipv4(93, 184, 216, 34);
  const tcp = tcpHeader(40000 + (index % 1000), 80, 1000 + index, 0x18);
  const ip = ipv4Header(6, src, dst, 20 + tcp.length + request.length, index);
  return ethernet(Buffer.concat([ip, tcp, request]));
}

function tcpFrame(index: number): Buffer {
  const payload = Buffer.from('hello!', 'ascii');
  const src = ipv4(10, 0, 0, 1);
  const dst = ipv4(10, 0, 0, 2);
  const tcp = tcpHeader(50000 + (index % 1000), 8080, 2000 + index, index === 3 ? 0x19 : 0x18);
  const ip = ipv4Header(6, src, dst, 20 + tcp.length + payload.length, index);
  return ethernet(Buffer.concat([ip, tcp, payload]));
}

export function buildDemoPcap(count = 105): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeInt32LE(0, 8);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);

  const records: Buffer[] = [globalHeader];
  for (let i = 1; i <= count; i += 1) {
    const frame = i % 3 === 1 ? dnsFrame(i) : i % 3 === 2 ? httpFrame(i) : tcpFrame(i);
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + i, 0);
    header.writeUInt32LE(0, 4);
    header.writeUInt32LE(frame.length, 8);
    header.writeUInt32LE(frame.length, 12);
    records.push(header, frame);
  }
  return Buffer.concat(records);
}

const TLS_CERT_DER_BASE64 =
  'MIIBZTCCAQugAwIBAgIBKjAKBggqhkjOPQQDAjAmMQ4wDAYDVQQKEwVBY2FwYTEUMBIGA1UEAxMLZXhhbXBsZS5jb20wHhcNMjYwMTAxMDAwMDAwWhcNMjcwMTAxMDAwMDAwWjAmMQ4wDAYDVQQKEwVBY2FwYTEUMBIGA1UEAxMLZXhhbXBsZS5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASUFM7Nicw9Ja07tDdhHPtfCtq0pzpNtnRtVMeW3BU8TLdXJk9d2APEaW3gH2w+Zn2kbUPJFvgUzTz2DBCj5HVHoyowKDAOBgNVHQ8BAf8EBAMCB4AwFgYDVR0RBA8wDYILZXhhbXBsZS5jb20wCgYIKoZIzj0EAwIDSAAwRQIgShJcIT3zUt5NHFXRtCuv5ADBWPJosKA8wDzz00BoaPwCIQCCmqCAY8RAb1j1GmzJbz/kDlG8RqXGvAikFPKZaDRMgw==';

function tlsExtension(type: number, data: Buffer): Buffer {
  const header = Buffer.alloc(4);
  header.writeUInt16BE(type, 0);
  header.writeUInt16BE(data.length, 2);
  return Buffer.concat([header, data]);
}

function tlsHandshake(type: number, body: Buffer): Buffer {
  const header = Buffer.alloc(4);
  header[0] = type;
  header.writeUIntBE(body.length, 1, 3);
  return Buffer.concat([header, body]);
}

function tlsRecord(payload: Buffer): Buffer {
  const header = Buffer.alloc(5);
  header[0] = 0x16;
  header.writeUInt16BE(0x0303, 1);
  header.writeUInt16BE(payload.length, 3);
  return Buffer.concat([header, payload]);
}

function tlsClientHello(): Buffer {
  const sniName = Buffer.from('example.com', 'ascii');
  const sniList = Buffer.alloc(5);
  sniList.writeUInt16BE(sniName.length + 3, 0);
  sniList[2] = 0;
  sniList.writeUInt16BE(sniName.length, 3);
  const sni = tlsExtension(0, Buffer.concat([sniList, sniName]));
  const alpn = tlsExtension(16, Buffer.from([0, 3, 2, 0x68, 0x32]));
  const versions = tlsExtension(43, Buffer.from([4, 0x03, 0x04, 0x03, 0x03]));
  const extensions = Buffer.concat([sni, alpn, versions]);
  const body = Buffer.alloc(2 + 32 + 1 + 2 + 4 + 1 + 1 + 2);
  body.writeUInt16BE(0x0303, 0);
  body[34] = 0;
  body.writeUInt16BE(4, 35);
  body.writeUInt16BE(0x1301, 37);
  body.writeUInt16BE(0x1302, 39);
  body[41] = 1;
  body[42] = 0;
  body.writeUInt16BE(extensions.length, 43);
  return tlsRecord(tlsHandshake(1, Buffer.concat([body, extensions])));
}

function tlsServerHelloAndCertificate(): Buffer {
  const helloBody = Buffer.alloc(2 + 32 + 1 + 2 + 1 + 2);
  helloBody.writeUInt16BE(0x0303, 0);
  helloBody[34] = 0;
  helloBody.writeUInt16BE(0x1302, 35);
  helloBody[37] = 0;
  const extensions = Buffer.concat([
    tlsExtension(43, Buffer.from([0x03, 0x04])),
    tlsExtension(16, Buffer.from([0, 3, 2, 0x68, 0x32])),
  ]);
  helloBody.writeUInt16BE(extensions.length, 38);
  const serverHello = tlsHandshake(2, Buffer.concat([helloBody, extensions]));

  const der = Buffer.from(TLS_CERT_DER_BASE64, 'base64');
  const certEntry = Buffer.alloc(3);
  certEntry.writeUIntBE(der.length, 0, 3);
  const certList = Buffer.concat([certEntry, der]);
  const certBodyHeader = Buffer.alloc(3);
  certBodyHeader.writeUIntBE(certList.length, 0, 3);
  const certificate = tlsHandshake(11, Buffer.concat([certBodyHeader, certList]));
  return tlsRecord(Buffer.concat([serverHello, certificate]));
}

export function buildTLSPcap(): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);

  const clientHello = tlsClientHello();
  const serverHello = tlsServerHelloAndCertificate();
  const clientTCP = tcpHeader(40000, 443, 1000, 0x18);
  const serverTCP = tcpHeader(443, 40000, 2000, 0x18);
  const clientIP = ipv4Header(6, ipv4(10, 0, 0, 1), ipv4(10, 0, 0, 2), 20 + clientTCP.length + clientHello.length, 1);
  const serverIP = ipv4Header(6, ipv4(10, 0, 0, 2), ipv4(10, 0, 0, 1), 20 + serverTCP.length + serverHello.length, 2);
  const frames = [
    ethernet(Buffer.concat([clientIP, clientTCP, clientHello])),
    ethernet(Buffer.concat([serverIP, serverTCP, serverHello])),
  ];
  const records: Buffer[] = [globalHeader];
  frames.forEach((frame, index) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + index + 1, 0);
    header.writeUInt32LE(0, 4);
    header.writeUInt32LE(frame.length, 8);
    header.writeUInt32LE(frame.length, 12);
    records.push(header, frame);
  });
  return Buffer.concat(records);
}

export function buildCredsPcap(): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);

  const client = ipv4(10, 0, 0, 1);
  const server = ipv4(10, 0, 0, 2);
  const frame = (src: Buffer, dst: Buffer, sport: number, dport: number, seq: number, payload: Buffer, id: number) => {
    const tcp = tcpHeader(sport, dport, seq, 0x18);
    const ip = ipv4Header(6, src, dst, 20 + tcp.length + payload.length, id);
    return ethernet(Buffer.concat([ip, tcp, payload]));
  };
  const request1 = Buffer.from(
    'POST /login HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer tok-123\r\n' +
      'Cookie: session=cookie-123\r\nContent-Type: application/x-www-form-urlencoded\r\n' +
      'Content-Length: 26\r\n\r\nuser=alice&password=secret',
    'ascii',
  );
  const response1 = Buffer.from(
    'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n' +
      'Content-Disposition: attachment; filename="secret.txt"\r\nSet-Cookie: sid=set-123; HttpOnly\r\n' +
      'Content-Length: 11\r\n\r\nhello world',
    'ascii',
  );
  const request2 = Buffer.from(
    'GET /auth HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n',
    'ascii',
  );
  const ftp = Buffer.from('USER bob\r\nPASS hunter2\r\n', 'ascii');
  const frames = [
    frame(client, server, 40000, 80, 1000, request1, 1),
    frame(server, client, 80, 40000, 2000, response1, 2),
    frame(client, server, 40001, 80, 3000, request2, 3),
    frame(client, server, 40002, 21, 4000, ftp, 4),
  ];
  const records: Buffer[] = [globalHeader];
  frames.forEach((frameBytes, index) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + index + 1, 0);
    header.writeUInt32LE(0, 4);
    header.writeUInt32LE(frameBytes.length, 8);
    header.writeUInt32LE(frameBytes.length, 12);
    records.push(header, frameBytes);
  });
  return Buffer.concat(records);
}

export function buildFlowsPcap(): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);

  const client = ipv4(10, 0, 0, 1);
  const server = ipv4(10, 0, 0, 2);
  const external = ipv4(8, 8, 8, 8);
  const tcpFrame = (
    src: Buffer,
    dst: Buffer,
    sport: number,
    dport: number,
    seq: number,
    flags: number,
    payload: Buffer,
    id: number,
  ) => {
    const tcp = tcpHeader(sport, dport, seq, flags);
    const ip = ipv4Header(6, src, dst, 20 + tcp.length + payload.length, id);
    return ethernet(Buffer.concat([ip, tcp, payload]));
  };
  const hello = Buffer.from('hello ', 'ascii');
  const world = Buffer.from('world', 'ascii');
  const datagram = Buffer.from('datagram', 'ascii');
  const udp = udpHeader(53000, 9999, 8 + datagram.length);
  const udpIP = ipv4Header(17, client, external, 20 + udp.length + datagram.length, 7);
  const frames: Array<{ usec: number; data: Buffer }> = [
    { usec: 0, data: tcpFrame(client, server, 40000, 80, 1000, 0x02, Buffer.alloc(0), 1) },
    { usec: 5000, data: tcpFrame(server, client, 80, 40000, 5000, 0x12, Buffer.alloc(0), 2) },
    { usec: 6000, data: tcpFrame(client, server, 40000, 80, 1001, 0x10, Buffer.alloc(0), 3) },
    { usec: 10000, data: tcpFrame(client, server, 40000, 80, 1001, 0x18, hello, 4) },
    { usec: 11000, data: tcpFrame(server, client, 80, 40000, 5001, 0x18, world, 5) },
    { usec: 12000, data: tcpFrame(client, server, 40000, 80, 1001, 0x18, hello, 6) },
    { usec: 13000, data: ethernet(Buffer.concat([udpIP, udp, datagram])) },
  ];
  const records: Buffer[] = [globalHeader];
  frames.forEach(({ usec, data }) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds, 0);
    header.writeUInt32LE(usec, 4);
    header.writeUInt32LE(data.length, 8);
    header.writeUInt32LE(data.length, 12);
    records.push(header, data);
  });
  return Buffer.concat(records);
}

function macBytes(hex: string): Buffer {
  return Buffer.from(
    hex.split(':').map((part) => parseInt(part, 16)),
  );
}

function ethernetFrame(srcMac: string, dstMac: string, etherType: number, payload: Buffer): Buffer {
  const header = Buffer.alloc(14);
  macBytes(dstMac).copy(header, 0);
  macBytes(srcMac).copy(header, 6);
  header.writeUInt16BE(etherType, 12);
  const frame = Buffer.concat([header, payload]);
  if (frame.length < 60) {
    return Buffer.concat([frame, Buffer.alloc(60 - frame.length)]);
  }
  return frame;
}

function arpPayload(operation: number, senderMac: string, senderIP: Buffer, targetMac: string, targetIP: Buffer): Buffer {
  const arp = Buffer.alloc(28);
  arp.writeUInt16BE(1, 0);
  arp.writeUInt16BE(0x0800, 2);
  arp[4] = 6;
  arp[5] = 4;
  arp.writeUInt16BE(operation, 6);
  macBytes(senderMac).copy(arp, 8);
  senderIP.copy(arp, 14);
  macBytes(targetMac).copy(arp, 18);
  targetIP.copy(arp, 24);
  return arp;
}

function dhcpPayload(
  operation: number,
  xid: number,
  chaddr: string,
  yiaddr: Buffer,
  messageType: number,
  hostname: string,
  vendor: string,
): Buffer {
  const bootp = Buffer.alloc(236);
  bootp[0] = operation;
  bootp[1] = 1;
  bootp[2] = 6;
  bootp.writeUInt32BE(xid, 4);
  yiaddr.copy(bootp, 16);
  macBytes(chaddr).copy(bootp, 28);
  const options: Buffer[] = [
    Buffer.from([99, 130, 83, 99]),
    Buffer.from([53, 1, messageType]),
    Buffer.from([12, hostname.length]),
    Buffer.from(hostname, 'ascii'),
    Buffer.from([60, vendor.length]),
    Buffer.from(vendor, 'ascii'),
    Buffer.from([255]),
  ];
  return Buffer.concat([bootp, ...options]);
}

export function buildHostsPcap(): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);

  const clientMac = 'b8:27:eb:11:22:33';
  const serverMac = 'b8:27:eb:44:55:66';
  const broadcast = 'ff:ff:ff:ff:ff:ff';
  const zeroMac = '00:00:00:00:00:00';
  const clientIP = ipv4(10, 0, 0, 1);
  const serverIP = ipv4(10, 0, 0, 2);
  const zeroIP = ipv4(0, 0, 0, 0);
  const limitedBroadcast = ipv4(255, 255, 255, 255);

  const arpRequest = ethernetFrame(
    clientMac,
    broadcast,
    0x0806,
    arpPayload(1, clientMac, clientIP, zeroMac, serverIP),
  );
  const arpReply = ethernetFrame(
    serverMac,
    clientMac,
    0x0806,
    arpPayload(2, serverMac, serverIP, clientMac, clientIP),
  );
  const datagram = Buffer.from('hi', 'ascii');
  const udp = udpHeader(40000, 9000, 8 + datagram.length);
  const udpIP = ipv4Header(17, clientIP, serverIP, 20 + udp.length + datagram.length, 3);
  const udpFrame = ethernetFrame(clientMac, serverMac, 0x0800, Buffer.concat([udpIP, udp, datagram]));

  const discover = dhcpPayload(1, 0x12345678, clientMac, zeroIP, 1, 'alice-laptop', 'MSFT 5.0');
  const discoverUDP = udpHeader(68, 67, 8 + discover.length);
  const discoverIP = ipv4Header(17, zeroIP, limitedBroadcast, 20 + discoverUDP.length + discover.length, 4);
  const discoverFrame = ethernetFrame(clientMac, broadcast, 0x0800, Buffer.concat([discoverIP, discoverUDP, discover]));

  const offer = dhcpPayload(2, 0x12345678, clientMac, ipv4(10, 0, 0, 50), 2, 'alice-laptop', 'MSFT 5.0');
  const offerUDP = udpHeader(67, 68, 8 + offer.length);
  const offerIP = ipv4Header(17, serverIP, limitedBroadcast, 20 + offerUDP.length + offer.length, 5);
  const offerFrame = ethernetFrame(serverMac, clientMac, 0x0800, Buffer.concat([offerIP, offerUDP, offer]));

  const frames = [arpRequest, arpReply, udpFrame, discoverFrame, offerFrame];
  const records: Buffer[] = [globalHeader];
  frames.forEach((frame, index) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + index + 1, 0);
    header.writeUInt32LE(0, 4);
    header.writeUInt32LE(frame.length, 8);
    header.writeUInt32LE(frame.length, 12);
    records.push(header, frame);
  });
  return Buffer.concat(records);
}

function securityOldClientHello(): Buffer {
  const sniName = Buffer.from('example.com', 'ascii');
  const sniList = Buffer.alloc(5);
  sniList.writeUInt16BE(sniName.length + 3, 0);
  sniList[2] = 0;
  sniList.writeUInt16BE(sniName.length, 3);
  const sni = tlsExtension(0, Buffer.concat([sniList, sniName]));
  const body = Buffer.alloc(2 + 32 + 1 + 2 + 4 + 1 + 1 + 2);
  body.writeUInt16BE(0x0301, 0);
  body[34] = 0;
  body.writeUInt16BE(4, 35);
  body.writeUInt16BE(0x1301, 37);
  body.writeUInt16BE(0x1302, 39);
  body[41] = 1;
  body[42] = 0;
  body.writeUInt16BE(sni.length, 43);
  return tlsRecord(tlsHandshake(1, Buffer.concat([body, sni])));
}

export function buildSecurityPcap(): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);

  const client = ipv4(10, 0, 0, 1);
  const server = ipv4(10, 0, 0, 2);
  const dns = ipv4(8, 8, 8, 8);
  const scanner = ipv4(10, 0, 0, 9);
  const suspiciousSrc = ipv4(10, 0, 0, 8);
  const suspiciousDst = ipv4(10, 0, 0, 7);
  const dgaClient = ipv4(10, 0, 0, 3);
  const zeroMac = '00:00:00:00:00:00';
  const broadcast = 'ff:ff:ff:ff:ff:ff';
  const frames: Buffer[] = [];

  frames.push(ethernetFrame('aa:aa:aa:aa:aa:01', broadcast, 0x0806, arpPayload(1, 'aa:aa:aa:aa:aa:01', client, zeroMac, server)));
  frames.push(ethernetFrame('aa:aa:aa:aa:aa:02', broadcast, 0x0806, arpPayload(2, 'aa:aa:aa:aa:aa:02', client, zeroMac, server)));

  for (let portNumber = 1; portNumber <= 10; portNumber += 1) {
    const tcp = tcpHeader(50000, portNumber, 1000 + portNumber, 0x02);
    const ip = ipv4Header(6, scanner, server, 20 + tcp.length, 10 + portNumber);
    frames.push(ethernet(Buffer.concat([ip, tcp])));
  }

  const suspiciousTCP = tcpHeader(50001, 4444, 3000, 0x02);
  const suspiciousIP = ipv4Header(6, suspiciousSrc, suspiciousDst, 20 + suspiciousTCP.length, 30);
  frames.push(ethernet(Buffer.concat([suspiciousIP, suspiciousTCP])));

  const authRequest = Buffer.from(
    'GET /login HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n',
    'ascii',
  );
  const authTCP = tcpHeader(40000, 80, 2000, 0x18);
  const authIP = ipv4Header(6, client, server, 20 + authTCP.length + authRequest.length, 40);
  frames.push(ethernet(Buffer.concat([authIP, authTCP, authRequest])));

  const downloadRequest = Buffer.from('GET /download HTTP/1.1\r\nHost: example.com\r\n\r\n', 'ascii');
  const downloadReqTCP = tcpHeader(40001, 80, 2100, 0x18);
  const downloadReqIP = ipv4Header(6, client, server, 20 + downloadReqTCP.length + downloadRequest.length, 41);
  frames.push(ethernet(Buffer.concat([downloadReqIP, downloadReqTCP, downloadRequest])));

  const downloadResponse = Buffer.from(
    'HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n' +
      'Content-Disposition: attachment; filename="payload.exe"\r\nContent-Length: 6\r\n\r\nMZfake',
    'ascii',
  );
  const downloadRespTCP = tcpHeader(80, 40001, 5000, 0x18);
  const downloadRespIP = ipv4Header(6, server, client, 20 + downloadRespTCP.length + downloadResponse.length, 42);
  frames.push(ethernet(Buffer.concat([downloadRespIP, downloadRespTCP, downloadResponse])));

  const tunnelName = `${'a'.repeat(36)}.tunnel.example.com`;
  const tunnelQuery = dnsQuery(7, tunnelName);
  const tunnelUDP = udpHeader(53000, 53, 8 + tunnelQuery.length);
  const tunnelIP = ipv4Header(17, client, dns, 20 + tunnelUDP.length + tunnelQuery.length, 50);
  frames.push(ethernet(Buffer.concat([tunnelIP, tunnelUDP, tunnelQuery])));

  const dgaQuery = dnsQuery(8, 'xq7v9k2m4z8b1n6p3.bad');
  const dgaUDP = udpHeader(53001, 53, 8 + dgaQuery.length);
  const dgaIP = ipv4Header(17, dgaClient, dns, 20 + dgaUDP.length + dgaQuery.length, 51);
  frames.push(ethernet(Buffer.concat([dgaIP, dgaUDP, dgaQuery])));

  const clientHello = securityOldClientHello();
  const serverHello = tlsServerHelloAndCertificate();
  const clientTCP = tcpHeader(40002, 443, 3000, 0x18);
  const clientIP = ipv4Header(6, client, server, 20 + clientTCP.length + clientHello.length, 60);
  frames.push(ethernet(Buffer.concat([clientIP, clientTCP, clientHello])));
  const serverTCP = tcpHeader(443, 40002, 7000, 0x18);
  const serverIP = ipv4Header(6, server, client, 20 + serverTCP.length + serverHello.length, 61);
  frames.push(ethernet(Buffer.concat([serverIP, serverTCP, serverHello])));

  const records: Buffer[] = [globalHeader];
  frames.forEach((frame, index) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + index + 1, 0);
    header.writeUInt32LE(0, 4);
    header.writeUInt32LE(frame.length, 8);
    header.writeUInt32LE(frame.length, 12);
    records.push(header, frame);
  });
  return Buffer.concat(records);
}

function icmpEchoFrame(id: number, dstOctet: number): Buffer {
  const icmp = Buffer.alloc(12);
  icmp[0] = 8;
  icmp[1] = 0;
  icmp.writeUInt16BE(id & 0xffff, 4);
  icmp.writeUInt16BE(1, 6);
  icmp.write('ping', 8, 'ascii');
  const src = ipv4(10, 0, 9, 9);
  const dst = ipv4(10, 0, 9, dstOctet);
  const ip = ipv4Header(1, src, dst, 20 + icmp.length, id);
  return ethernet(Buffer.concat([ip, icmp]));
}

export function buildExtendedPcap(): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);

  const frames = [1, 2, 3, 4, 5].map((dstOctet, index) => icmpEchoFrame(index + 1, dstOctet));
  const records: Buffer[] = [globalHeader];
  frames.forEach((frame, index) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + index + 1, 0);
    header.writeUInt32LE(0, 4);
    header.writeUInt32LE(frame.length, 8);
    header.writeUInt32LE(frame.length, 12);
    records.push(header, frame);
  });
  return Buffer.concat(records);
}
```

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
  await expect(panel.locator('.packet-table')).toContainText('10.0.9.9');
  await expect(panel.locator('.packet-table')).toContainText('70%');
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm build && pnpm exec playwright test -g "flag ICMP sweep"`

Expected: FAIL，新用例在资产风险榜页签等待“置信度”文本超时（页面尚未展示置信度列）。

- [ ] **Step 3: 实现置信度列**

修改对应生产文件（完整文件如下）：在资产风险榜与 IoC 指标表分值列后增加“置信度”列渲染 `{confidence}%`，并相应增加表格横向滚动宽度。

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
  const [alertLabels, setAlertLabels] = useState<Record<string, string>>({});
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

  useEffect(() => {
    const items = query.data?.items;
    if (!items || items.length === 0) return;
    setAlertLabels((previous) => {
      let changed = false;
      const next = { ...previous };
      for (const alert of items) {
        const label = `${severityLabel(alert.severity)} ${alert.title}（${alert.rule_id}）`;
        if (next[alert.id] !== label) {
          next[alert.id] = label;
          changed = true;
        }
      }
      return changed ? next : previous;
    });
  }, [query.data]);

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
    const title = caseTitle.trim();
    const note = caseNote.trim();
    if (!title) {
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
        title,
        note,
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
    { title: '置信度', key: 'confidence', width: 90, align: 'right', render: (_, item) => <span className="mono">{item.confidence}%</span> },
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
    { title: '置信度', key: 'confidence', width: 90, align: 'right', render: (_, item) => <span className="mono">{item.confidence}%</span> },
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
        scroll={{ x: 1090 }}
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
        scroll={{ x: 1140 }}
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
      const alertOptions = Object.entries(alertLabels).map(([value, label]) => ({ value, label }));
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
              maxLength={200}
              style={{ width: 200 }}
            />
            <Input
              value={caseNote}
              onChange={(event) => setCaseNote(event.target.value)}
              placeholder="案件备注（可选）"
              maxLength={2000}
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

Expected: PASS（TypeScript 无错误；Vitest 18 个文件 73 个测试通过；构建成功；Playwright 9 个验收通过，约 36 秒）

- [ ] **Step 5: 提交**

```bash
git add web/src/pages/workspace/Security/index.tsx web/e2e/fixtures.ts web/e2e/acceptance.spec.ts
git commit -m "feat: show asset confidence and add extended rules e2e"
```

---

## 执行后修订（2026-12-17）

按 Subagent-driven 方式在 worktree `app-extended` 执行 4 个任务并 fast-forward 合并到本地 `main`。实现提交为 `cb9ab32`（Task 1 扩展规则与置信度评分引擎）、`b1d5764`（Task 2 存储事实投影与 API 测试）、`7afd5be`（Task 3 前端类型/标签与测试更新）、`4f268e0`（Task 4 置信度列/夹具/Playwright 验收），收尾修复 `945c9dc`。整分支终审结论 **CHANGES REQUIRED**（1 个 Important：`web/src/api/security.ts` 的 `SecurityCategory` 联合类型漏加 `'exfiltration'`，另有若干 Minor），随后进行一轮修复并经定向复审 APPROVED。合并后 `main` 代码提交为 `945c9dc`。

### 最终验证（合并后 main，`945c9dc`）

- Go：`gofmt -l internal cmd` 无输出，`go vet ./...` 无输出，`go test -count=1 ./...` 全通过，顶层 `--- PASS` 323 行（起点 317）；`go.mod`、`go.sum`、`web/pnpm-lock.yaml`、`web/package.json` 未变化；无新增数据库迁移。
- 前端：`npx tsc --noEmit` 通过；`pnpm test` 18 个文件 73 个测试通过；`pnpm build` 成功；`pnpm e2e` 9 个 Playwright 验收通过（约 35.1 秒）。
- 任务评审：Task 1–4 均 Spec/Quality Approved；终审 CHANGES REQUIRED 后一轮修复（`945c9dc`）并定向复审 APPROVED。

### 裁决与修复记录

1. **终审 CHANGES REQUIRED 后的修复（`945c9dc`）**：
   - `web/src/api/security.ts` 的 `SecurityCategory` 联合类型补上 `'exfiltration'`，使类型化调用方可以直接传新分类（此前页面靠类型断言绕过）。
   - `internal/api/security.go` 无效分类 400 错误消息补上 `exfiltration`，与 `ValidCategoryFilter` 保持一致；同步更新 `validCategoryFilter` 文档注释。
   - `internal/security/security.go` 重写弱套件测试失败消息，补充 `TestWeakCipherAggregatesReversedEndpoints`（反向两端 IP 聚合为同一告警、Count=2、规范过滤器与 first/last 断言）以及忽略空 IP/非弱套件用例。
   - `internal/store/extended_test.go` 改为精确断言资产与 IoC 置信度（90/85 等），避免只是非零检查。
   - `web/e2e/fixtures.ts` 的 ICMP echo 夹具使用正确校验和与递增序号；`web/e2e/acceptance.spec.ts` 的 IoC 页签断言改为字面量 `置信度` 表头。
   - 定向复审 APPROVED，未发现新增 Critical/Important。
2. **裁决与接受的 Minor**：
   - 任务简报中可选的 `10.0.9.1` 置信度 90 断言前提有误：`icmp_sweep` 实体只包含源 IP `10.0.9.9`（单告警 medium 置信度 70%），`10.0.9.1` 作为普通主机置信度 85%；实现方正确跳过该可选断言。
   - 新增的空 IP 忽略用例与既有数据路径重叠、区分度有限，接受为测试覆盖冗余而非缺陷。
   - Task 1–4 评审其余 Minor（`WeakCipher` 多消息聚合、IoC/资产置信度断言偏弱、IoC 页签表头字面量等）已在收尾修复处理；夹具校验和/序号问题已修复。
3. **产物与清理**：worktree 的 `web/node_modules` 符号链接与构建/e2e 产物未入库，合并前已清理；合并后清理 worktree、分支、SDD 工作区与 `/tmp/acapa-plan18`。

### 明确阶段限制

见 spec §17.12.3：仍为确定性启发式规则（无外部情报库/ML 评分）；`large_transfer` 以整次抓包有向累计 `wire_len` 1 MiB 为阈值，未区分业务大文件；`weak_cipher` 仅识别 ServerHello 选中套件是否在固定弱集合；`icmp_sweep` 忽略请求/应答语义，仅按源 IP 与目的 IP 计数；置信度是规则级别与告警数量的启发式派生值，非概率校准结果；无数据库迁移，旧捕获无需重解析即可评估新规则。

### 下一阶段交接

阶段 5b-3 已交付三条扩展规则与 `exfiltration` 分类、资产/IoC 置信度评分、存储事实投影、前端分类/规则标签与置信度列、第九个 Playwright 验收。阶段 5（5a、5b-1、5b-2、5b-3）全部完成；下一步进入第 6 阶段报告与平台能力（推荐第 19 份计划）。
