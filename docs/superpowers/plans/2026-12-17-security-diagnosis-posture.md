# 安全诊断规则与态势研判 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 PacketLens 阶段 5a：基于既有包/主机/应用层事实的离线安全诊断规则引擎（9 条内置规则），生成带严重级别、ATT&CK 技术/战术、杀伤链阶段、实体与证据过滤器的规范化告警流；查询时聚合产态势摘要、资产风险榜与 IoC 指标；提供 `/security` API 与前端“安全分析与态势研判”页面（KPI、攻击链、告警队列/资产风险榜/IoC 指标、过滤与数据包下钻）及独立夹具 Playwright 验收。

**Architecture:** 不新增数据库迁移，不改变入库管线；新增纯计算包 `internal/security` 与 `model/security.go`，规则直接消费 `security.Facts`（包、ARP、DNS、TLS、证书、凭据、文件元数据）。`Store.SecurityReport` 在只读事务中读取既有事实表并调用 `security.Report`；`internal/api/security.go` 暴露 `GET /api/v1/captures/{id}/security` 及参数校验/405 规则。前端在 `api/types.ts`/`api/security.ts`/`lib/security.ts` 增加类型/API/标签辅助，新增 `pages/workspace/Security` 页面、侧栏“安全/态势研判”入口与 `['security']` 失效，并新增 20 帧安全夹具与第六个 Playwright 验收用例。

**Tech Stack:** Go 1.27.5、`modernc.org/sqlite` v1.64.0、标准库 `crypto/sha256`/`encoding/hex`/`path`/`sort`/`strconv`/`time`；React 19 + TypeScript + antd 6 + TanStack Query 5 + Vitest + Playwright。不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md` 第 17.9 节（阶段 5a），以及第 17.1/17.4/17.5/17.6/17.8 节既有事实与 API 约束、第 5、9、10、11、12 节。

**验证记录:** 计划写完后把本文档中的代码块原样抽出，在仓库外的临时副本按任务重放：每个任务的 RED 检查点按预期失败，GREEN 检查点通过；各任务结束时 Go 顶层 `--- PASS` 行数依次为 303、304、305、305、305（起点 298）；Vitest 在任务 4/5 均为 16 个文件 70 个通过；任务 5 的 Playwright 验收 6 个通过（约 25 秒）。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 17.9.1 安全模型类型与 9 条确定性诊断规则、ATT&CK/杀伤链映射、实体/过滤表达式 | 任务 1 |
| 17.9.1 告警排序、严重级别/分类过滤、分页、摘要、资产风险榜与 IoC 评分聚合 | 任务 1 |
| 17.9.2 `Store.SecurityReport` 只读事务事实读取与报告生成 | 任务 2 |
| 17.9.3 `GET /api/v1/captures/{id}/security` 参数校验、405 与错误契约 | 任务 3 |
| 17.9.4 前端安全类型、API 封装、严重级别/分类/杀伤链/实体标签与 ATT&CK 辅助及单元测试 | 任务 4 |
| 17.9.4 侧栏“安全/态势研判”、路由、终态 `['security']` 失效、页面（KPI/攻击链/Tabs/过滤/分页/下钻/状态） | 任务 5 |
| 17.9.4 `buildSecurityPcap()` 20 帧夹具与第六个 Playwright 验收用例、既有验收保留 | 任务 5 |

## Global Constraints

- 模块路径 `github.com/sre-zone/acapa`，Go 1.27.5；不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改；本阶段无数据库迁移，不改入库逻辑与既有 API 语义。
- 新建 Go 文件以 `cmd/root.go` 顶部的 MIT 许可头开头（第 1–21 行，后跟空行）；本计划的 Go 新文件代码块已包含许可头。`web/` 下的文件不加许可头。
- Go 代码通过 `gofmt -l internal cmd`（无输出）与 `go vet ./...`；前端通过 `npx tsc --noEmit`、`pnpm test`、`pnpm build`，验收前构建前端再 `pnpm e2e`。
- 告警规则只读既有事实表，不写数据库、不改 packets/packet_details 与各事实表语义；只新增 GET 路由 `/api/v1/captures/{id}/security` 并加入 405 方法表（`Allow: GET`）；错误结构保持 `{"error":{"code","message"}}`，捕获不存在 404 `not_found`，参数非法 400 `bad_request`，数组为空返回 `[]` 而非 `null`。
- 每条告警的 `filter` 必须可被既有 Go 显示过滤器 `filter.Compile` 编译；实体、告警、资产与 IoC 输出顺序/ID 必须稳定确定；摘要/资产/IoC 基于全部告警，仅 `items` 按 severity/category 过滤并分页。
- 默认不写代码注释；只在原因不明显时写一行。提交信息用英文：`feat:`、`test:`、`fix:`；每次只 `git add` 任务里列出的文件。
- 每个任务结束时保持全仓测试通过；构建产物 `internal/webui/dist/` 与 `web/.e2e-data`、`web/test-results`、`web/tsconfig.tsbuildinfo` 不入库。

## Review Focus

以下是主流程测试不会自然覆盖、但很容易出错的输入或情形。每一条都在对应任务里补了测试。

1. **9 条规则阈值与边界**：端口扫描 9 个端口不触发/10 个触发；ARP 同 IP 两个 MAC 触发（同 MAC 去重不触发）；可疑端口集合内触发/外不触发；明文凭据按来源生成 `http`/`ftp` 过滤表达式；DNS 隧道总长度 ≥48 或最长标签 ≥32（31/47 边界不触发）；DGA 对 `example.com` 不误报且正常/随机标签可区分；弱 TLS 仅 SSL 3.0/TLS 1.0/1.1；自签名/已过期/尚未生效证书触发而正常证书不触发；可执行扩展名/MIME 触发而文本文件不触发；每条告警的 `filter` 均通过 `filter.Compile`。测试在任务 1 的 `TestReportAllRules` 与 `TestRuleBoundaries`。
2. **聚合、评分、过滤与确定性**：告警按严重级别→证据包序号→规则 ID→ID 排序；实体去重与类型精确（ip/domain/mac/hash/file/other）；资产榜仅含 ip/domain/mac，IoC 含全部类型；分值上限 100 与等级阈值（critical≥90/high≥70/medium≥40/low≥15）；信号/技术排序稳定；0 值命中、重复告警 ID 唯一后缀、同一输入重复评估顺序与 ID 一致；severity/category 过滤不影响 summary/assets/iocs，`limit<=0` 返回非 nil 空 items，负 offset 钳制、越界返回空数组，空捕获返回全零 summary 与 6 个杀伤链阶段键。测试在任务 1 的 `TestAssetsAndIoCs`、`TestFilterPaginateAndEmpty` 与任务 2/3 的存储/API 断言。
3. **存储只读事务与 API 契约**：`SecurityReport` 在只读事务中校验捕获（缺失 `ErrNotFound`）、读取 packets/ARP/DNS/TLS/证书/凭据/文件元数据，非法 dst_port 忽略、limit/offset 语义与其它报表一致；API 校验 severity（critical/high/medium/low/info/all）、category（recon/credential/c2/tls/file/all）、limit 1–1000、offset 0–1<<30，默认 200/0，非法 400，缺失捕获 404，POST 405 且 `Allow: GET`。测试在任务 2 的 `TestSecurityReport` 与任务 3 的 `TestSecurityEndpoint`。
4. **前端标签/列表状态与页面交互**：`Object.hasOwn` 防止原型键污染；`killChainCounts` 始终按固定顺序返回 6 个阶段且缺失时为 0；ATT&CK 与技术名拼接/空值回退；KPI、攻击链条与 Tabs 在空结果时仍可用；severity/category 切换重置页码；告警表服务端分页（API total）；行下钻用 `alert.filter` 编码到 `/packets?filter=`；资产榜/IoC 表客户端分页；加载/错误/陈旧数据保留旧表提示；活动捕获 1 秒轮询与 `['security']` 终态失效。测试在任务 4 的 `web/src/lib/security.test.ts` 与任务 5 的 Playwright 用例（严重级别过滤、低危空结果仍可切回、ARP 行下钻 2 包、切换资产/IoC 标签页）。
5. **20 帧夹具真实解码与回归**：原始安全夹具必须被 gopacket 正确解码为全部 9 个发现：两帧同 IP 不同 MAC 的 ARP、10 个 SYN 端口扫描帧、4444 端口 TCP、HTTP Basic 请求、`payload.exe` 响应体、超长 DNS 查询、DGA 域名查询、TLS 1.0 ClientHello 与自签名证书 ServerHello；页面告警队列 9 行、严重级别过滤 1 行、低危空态、ARP 行下钻命中 2 个 ARP 帧、资产榜含 10.0.0.1/100/MAC、IoC 含 payload.exe/文件/T1105；既有 5 个 Playwright 用例保持通过。测试在任务 5 的 `web/e2e/acceptance.spec.ts`。

---

### Task 1: 安全模型与诊断规则引擎

**Files:**
- Create: `internal/model/security.go`
- Create: `internal/model/security_test.go`
- Create: `internal/security/security.go`
- Create: `internal/security/security_test.go`

**Interfaces:**
- Consumes: 既有 `model.NanoTime`；测试使用 `internal/filter.Compile` 验证告警过滤表达式；不新增依赖。
- Produces: `model.SecurityEntity`、`Alert`、`AssetRisk`、`IoC`、`SecuritySummary`、`SecurityReport` 与 `Entity*` 常量；`security.Facts`/`PacketFact`/`ARPFact`/`DNSFact`/`TLSFact`/`CertFact`/`CredFact`/`FileFact`、`security.Options`、`security.ValidSeverityFilter`、`security.ValidCategoryFilter`、`security.Report(facts, opts) model.SecurityReport`、`security.KillChainStages` 与常量（严重级别/分类/杀伤链阶段）。

先实现无数据库依赖的安全模型与 9 条规则的纯计算引擎、告警排序、实体聚合评分和过滤分页；后续存储/API/前端只消费这些类型与函数。测试先写并确认 RED，再实现。

- [ ] **Step 1: 写失败测试**

模型测试校验 `SecurityReport` JSON 字段；引擎测试覆盖全部 9 条规则、实体/资产/IoC 聚合、严重级别/分类过滤与分页、空输入、确定性 ID、各规则阈值边界与所有告警过滤表达式可编译。RED 时生产文件缺失，包编译失败。

`internal/model/security_test.go`（完整文件）：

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

func TestSecurityReportJSON(t *testing.T) {
	ts := NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	report := SecurityReport{
		Total: 1,
		Items: []Alert{{
			ID: "port_scan-abcd", RuleID: "port_scan", Title: "端口扫描", Severity: "high", Category: "recon",
			Description: "desc", Remediation: "fix", Technique: "T1046", TechniqueName: "Network Service Discovery",
			Tactic: "Discovery", KillChain: "reconnaissance",
			Entities:    []SecurityEntity{{Kind: EntityIP, Value: "10.0.0.9"}},
			EvidenceSeq: 2, Filter: "ip.addr==10.0.0.9", Count: 10, FirstTS: &ts, LastTS: &ts,
		}},
		Summary: SecuritySummary{Total: 1, High: 1, Assets: 1, IoCs: 1, KillChain: map[string]int64{"reconnaissance": 1}},
		Assets:  []AssetRisk{{Asset: "10.0.0.9", Kind: EntityIP, Score: 80, Level: "high", Alerts: 1, Signals: []string{"端口扫描"}, Techniques: []string{"T1046"}}},
		IoCs:    []IoC{{Value: "10.0.0.9", Kind: EntityIP, Score: 80, Level: "high", Alerts: 1, Signals: []string{"端口扫描"}, Techniques: []string{"T1046"}}},
	}
	got, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	for _, fragment := range []string{
		`"rule_id":"port_scan"`, `"technique":"T1046"`, `"technique_name":"Network Service Discovery"`,
		`"tactic":"Discovery"`, `"kill_chain":"reconnaissance"`, `"kind":"ip"`, `"evidence_seq":2`,
		`"filter":"ip.addr==10.0.0.9"`, `"assets":`, `"iocs":`, `"kill_chain":{"reconnaissance":1}`,
	} {
		if !strings.Contains(text, fragment) {
			t.Errorf("security report JSON %s is missing %s", text, fragment)
		}
	}
}
```

`internal/security/security_test.go`（完整文件）：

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
	"time"

	"github.com/sre-zone/acapa/internal/filter"
	"github.com/sre-zone/acapa/internal/model"
)

func intPtr(v int) *int { return &v }

func testFacts() Facts {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	ns := func(sec int64) int64 { return base.Add(time.Duration(sec) * time.Second).UnixNano() }
	var packets []PacketFact
	for port := 1; port <= 10; port++ {
		packets = append(packets, PacketFact{
			Seq: int64(port), TSNs: ns(int64(port)), SrcIP: "10.0.0.9", DstIP: "10.0.0.2",
			DstPort: intPtr(port), Transport: "TCP", Network: "IPv4",
		})
	}
	packets = append(packets,
		PacketFact{Seq: 11, TSNs: ns(11), SrcIP: "10.0.0.8", DstIP: "10.0.0.7", DstPort: intPtr(4444), Transport: "TCP", Network: "IPv4"},
		PacketFact{Seq: 12, TSNs: ns(12), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Transport: "", Network: "ARP"},
		PacketFact{Seq: 16, TSNs: ns(15), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Transport: "TCP", Network: "IPv4"},
	)
	return Facts{
		Packets: packets,
		ARP: []ARPFact{
			{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:01", Packets: 1, FirstTSNs: ns(12), LastTSNs: ns(12)},
			{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:02", Packets: 2, FirstTSNs: ns(12), LastTSNs: ns(12)},
		},
		DNS: []DNSFact{
			{Seq: 14, TSNs: ns(14), SrcIP: "10.0.0.1", QName: strings.Repeat("a", 36) + ".tunnel.example.com", QType: "TXT"},
			{Seq: 15, TSNs: ns(14), SrcIP: "10.0.0.3", QName: "xq7v9k2m4z8b1n6p3.bad", QType: "A"},
		},
		TLS: []TLSFact{
			{Seq: 16, TSNs: ns(15), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SNI: "example.com", Version: "TLS 1.0"},
			{Seq: 17, TSNs: ns(16), SrcIP: "10.0.0.2", DstIP: "10.0.0.1", Version: "TLS 1.0"},
		},
		Certs: []CertFact{{
			SHA256: "cert-sha-1", Seq: 16, TSNs: ns(15), SubjectCN: "example.com", SelfSigned: true,
			NotBeforeNS: ns(-10), NotAfterNS: ns(10),
		}},
		Credentials: []CredFact{{
			Seq: 13, TSNs: ns(13), SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			Source: "http_basic", Username: "alice", Detail: "Authorization: Basic",
		}},
		Files: []FileFact{{
			Seq: 18, TSNs: ns(18), Filename: "payload.exe", ContentType: "application/octet-stream",
			Magic: "application/octet-stream", SHA256: "file-sha-1", Size: 123,
		}},
	}
}

func TestReportAllRules(t *testing.T) {
	facts := testFacts()
	report := Report(facts, Options{Limit: 100})
	if report.Total != 9 || len(report.Items) != 9 {
		t.Fatalf("report total = %d items = %d, want 9", report.Total, len(report.Items))
	}
	if report.Summary.Total != 9 || report.Summary.Critical != 1 || report.Summary.High != 5 || report.Summary.Medium != 3 ||
		report.Summary.Low != 0 || report.Summary.Info != 0 {
		t.Errorf("summary = %+v", report.Summary)
	}
	if report.Summary.KillChain[KillChainReconnaissance] != 1 || report.Summary.KillChain[KillChainCredential] != 2 ||
		report.Summary.KillChain[KillChainC2] != 5 || report.Summary.KillChain[KillChainDefenseEvasion] != 1 ||
		report.Summary.KillChain[KillChainDelivery] != 0 || report.Summary.KillChain[KillChainExfiltration] != 0 {
		t.Errorf("kill chain = %+v", report.Summary.KillChain)
	}
	byRule := map[string]model.Alert{}
	for _, a := range report.Items {
		byRule[a.RuleID] = a
		if a.ID == "" || a.Title == "" || a.Description == "" || a.Remediation == "" || a.Filter == "" {
			t.Errorf("alert %s missing required text", a.RuleID)
		}
		if a.Technique == "" || a.TechniqueName == "" || a.Tactic == "" || a.KillChain == "" {
			t.Errorf("alert %s missing ATT&CK mapping", a.RuleID)
		}
		if a.Entities == nil || len(a.Entities) == 0 {
			t.Errorf("alert %s has no entities", a.RuleID)
		}
		if _, _, err := filter.Compile(a.Filter); err != nil {
			t.Errorf("alert %s filter %q does not compile: %v", a.RuleID, a.Filter, err)
		}
	}
	if len(byRule) != 9 {
		t.Fatalf("rules = %v, want 9 unique", byRule)
	}
	checks := map[string]struct {
		severity, category, technique, killChain string
		seq                                      int64
		count                                    int64
	}{
		"port_scan":             {SeverityHigh, CategoryRecon, "T1046", KillChainReconnaissance, 1, 10},
		"suspicious_port":       {SeverityHigh, CategoryC2, "T1571", KillChainC2, 11, 1},
		"arp_spoof":             {SeverityCritical, CategoryCredential, "T1557", KillChainCredential, 12, 2},
		"cleartext_credentials": {SeverityHigh, CategoryCredential, "T1040", KillChainCredential, 13, 1},
		"dns_tunnel":            {SeverityHigh, CategoryC2, "T1071.004", KillChainC2, 14, 1},
		"dga_domain":            {SeverityMedium, CategoryC2, "T1568.002", KillChainC2, 15, 1},
		"weak_tls":              {SeverityMedium, CategoryTLS, "T1573", KillChainC2, 16, 2},
		"suspicious_cert":       {SeverityMedium, CategoryTLS, "T1553.004", KillChainDefenseEvasion, 16, 1},
		"suspicious_file":       {SeverityHigh, CategoryFile, "T1105", KillChainC2, 18, 1},
	}
	for rule, want := range checks {
		a := byRule[rule]
		if a.Severity != want.severity || a.Category != want.category || a.Technique != want.technique ||
			a.KillChain != want.killChain || a.EvidenceSeq != want.seq || a.Count != want.count {
			t.Errorf("alert %s = %+v, want %+v", rule, a, want)
		}
	}
	if got := byRule["port_scan"].Filter; got != "ip.addr==10.0.0.9" {
		t.Errorf("port_scan filter = %q", got)
	}
	if got := byRule["suspicious_port"].Filter; got != "tcp && ip.addr==10.0.0.8 && ip.addr==10.0.0.7 && tcp.port==4444" {
		t.Errorf("suspicious_port filter = %q", got)
	}
	if got := byRule["arp_spoof"].Filter; got != "arp && ip.addr==10.0.0.1" {
		t.Errorf("arp_spoof filter = %q", got)
	}
	if got := byRule["cleartext_credentials"].Filter; got != "http && ip.addr==10.0.0.1 && ip.addr==10.0.0.2" {
		t.Errorf("cleartext_credentials filter = %q", got)
	}
	if got := byRule["weak_tls"].Filter; got != "tls && ip.addr==10.0.0.1 && ip.addr==10.0.0.2" {
		t.Errorf("weak_tls filter = %q", got)
	}
	if got := byRule["suspicious_cert"].Filter; got != "tls" {
		t.Errorf("suspicious_cert filter = %q", got)
	}
	if got := byRule["suspicious_file"].Filter; got != "http" {
		t.Errorf("suspicious_file filter = %q", got)
	}
	if !strings.Contains(byRule["dns_tunnel"].Filter, "dns && dns.qry.name==") ||
		byRule["dns_tunnel"].Entities[0].Kind != model.EntityDomain {
		t.Errorf("dns_tunnel alert = %+v", byRule["dns_tunnel"])
	}
	if a := byRule["arp_spoof"]; len(a.Entities) != 3 ||
		a.Entities[0] != (model.SecurityEntity{Kind: model.EntityIP, Value: "10.0.0.1"}) ||
		a.Entities[1] != (model.SecurityEntity{Kind: model.EntityMAC, Value: "aa:aa:aa:aa:aa:01"}) {
		t.Errorf("arp_spoof entities = %+v", a.Entities)
	}
	if a := byRule["suspicious_cert"]; !strings.Contains(a.Description, "自签名") || !strings.Contains(a.Description, "已过期") {
		t.Errorf("suspicious_cert description = %q", a.Description)
	}
	if report.Items[0].RuleID != "arp_spoof" {
		t.Errorf("first alert = %s, want critical arp_spoof first", report.Items[0].RuleID)
	}
}

func TestAssetsAndIoCs(t *testing.T) {
	report := Report(testFacts(), Options{Limit: 100})
	if report.Summary.Assets != int64(len(report.Assets)) || report.Summary.IoCs != int64(len(report.IoCs)) {
		t.Errorf("summary counts assets=%d/%d iocs=%d/%d", report.Summary.Assets, len(report.Assets), report.Summary.IoCs, len(report.IoCs))
	}
	assets := map[string]model.AssetRisk{}
	for _, a := range report.Assets {
		assets[a.Asset] = a
	}
	top := assets["10.0.0.1"]
	if top.Score != 100 || top.Level != SeverityCritical || top.Alerts != 4 || top.Kind != model.EntityIP {
		t.Errorf("top asset = %+v", top)
	}
	if len(top.Signals) != 4 || len(top.Techniques) != 4 {
		t.Errorf("top asset signals = %+v techniques = %+v", top.Signals, top.Techniques)
	}
	if second := assets["10.0.0.2"]; second.Score != 85 || second.Level != SeverityHigh || second.Alerts != 2 {
		t.Errorf("second asset = %+v", second)
	}
	for _, a := range report.Assets {
		if a.Kind == model.EntityHash || a.Kind == model.EntityFile || a.Kind == model.EntityOther {
			t.Errorf("asset list contains non-asset kind: %+v", a)
		}
	}
	iocs := map[string]model.IoC{}
	for _, i := range report.IoCs {
		iocs[i.Kind+":"+i.Value] = i
	}
	if file := iocs[model.EntityFile+":payload.exe"]; file.Score != 80 || file.Level != SeverityHigh {
		t.Errorf("file ioc = %+v", file)
	}
	if hash := iocs[model.EntityHash+":file-sha-1"]; hash.Score != 80 || hash.Alerts != 1 {
		t.Errorf("hash ioc = %+v", hash)
	}
	if _, ok := iocs[model.EntityDomain+":example.com"]; !ok {
		t.Errorf("missing domain ioc, got %+v", report.IoCs)
	}
}

func TestFilterPaginateAndEmpty(t *testing.T) {
	facts := testFacts()
	all := Report(facts, Options{Limit: 0})
	if all.Total != 9 || all.Items == nil || len(all.Items) != 0 || all.Summary.Total != 9 {
		t.Errorf("limit 0 report = %+v", all)
	}
	high := Report(facts, Options{Severity: "high", Limit: 50})
	if high.Total != 5 || len(high.Items) != 5 || high.Summary.Total != 9 {
		t.Errorf("high filter report = total %d items %d summary %+v", high.Total, len(high.Items), high.Summary)
	}
	page := Report(facts, Options{Severity: "high", Limit: 2, Offset: 1})
	want := []string{"suspicious_port", "cleartext_credentials"}
	if page.Total != 5 || len(page.Items) != 2 || page.Items[0].RuleID != want[0] || page.Items[1].RuleID != want[1] {
		t.Errorf("paged high = %+v", page.Items)
	}
	neg := Report(facts, Options{Limit: 2, Offset: -5})
	if len(neg.Items) != 2 || neg.Items[0].RuleID != "arp_spoof" {
		t.Errorf("negative offset = %+v", neg.Items)
	}
	beyond := Report(facts, Options{Limit: 2, Offset: 99})
	if beyond.Items == nil || len(beyond.Items) != 0 || beyond.Total != 9 {
		t.Errorf("offset beyond = %+v", beyond)
	}
	tlsOnly := Report(facts, Options{Category: "tls", Limit: 10})
	if tlsOnly.Total != 2 || len(tlsOnly.Items) != 2 || tlsOnly.Summary.Total != 9 {
		t.Errorf("tls category = %+v", tlsOnly)
	}
	both := Report(facts, Options{Severity: "all", Category: "all", Limit: 10})
	if both.Total != 9 || len(both.Items) != 9 {
		t.Errorf("all/all = total %d items %d", both.Total, len(both.Items))
	}
	empty := Report(Facts{}, Options{Limit: 10})
	if empty.Total != 0 || empty.Items == nil || len(empty.Items) != 0 || empty.Assets == nil || empty.IoCs == nil ||
		len(empty.Assets) != 0 || len(empty.IoCs) != 0 || len(empty.Summary.KillChain) != len(KillChainStages) {
		t.Errorf("empty report = %+v", empty)
	}
	first := Report(facts, Options{Limit: 100})
	second := Report(facts, Options{Limit: 100})
	for i := range first.Items {
		if first.Items[i].ID != second.Items[i].ID || first.Items[i].RuleID != second.Items[i].RuleID {
			t.Errorf("non-deterministic alert order/ID at %d", i)
			break
		}
	}
	seen := map[string]bool{}
	for _, a := range first.Items {
		if seen[a.ID] {
			t.Errorf("duplicate alert id %s", a.ID)
		}
		seen[a.ID] = true
	}
}

func TestRuleBoundaries(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	ns := func(sec int64) int64 { return base.Add(time.Duration(sec) * time.Second).UnixNano() }
	// 9 ports do not trigger port_scan.
	var packets []PacketFact
	for port := 1; port <= 9; port++ {
		packets = append(packets, PacketFact{Seq: int64(port), TSNs: ns(int64(port)), SrcIP: "10.0.0.9", DstPort: intPtr(port), Transport: "TCP"})
	}
	if r := Report(Facts{Packets: packets}, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("9 ports triggered alerts: %+v", r.Items)
	}
	// ARP duplicate same MAC is not spoofing.
	arpSame := Facts{ARP: []ARPFact{{IP: "10.0.0.1", MAC: "aa", Packets: 1}, {IP: "10.0.0.1", MAC: "aa", Packets: 1}}}
	if r := Report(arpSame, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("same MAC ARP spoof alert: %+v", r.Items)
	}
	// DNS tunnel thresholds: label 32 triggers, label 31 with short total does not.
	if label, ok := isDGAqname("example.com"); ok || label != "" {
		t.Errorf("example.com classified as DGA")
	}
	short := Facts{DNS: []DNSFact{{Seq: 1, TSNs: ns(1), SrcIP: "10.0.0.1", QName: strings.Repeat("a", 31) + ".x"}}}
	if r := Report(short, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("31-char label triggered DNS rule: %+v", r.Items)
	}
	long := Facts{DNS: []DNSFact{{Seq: 1, TSNs: ns(1), SrcIP: "10.0.0.1", QName: strings.Repeat("a", 32) + ".x"}}}
	if r := Report(long, Options{Limit: 10}); r.Total != 1 || r.Items[0].RuleID != "dns_tunnel" {
		t.Errorf("32-char label = %+v", r.Items)
	}
	// TLS 1.2 is not weak; clean cert does not alert; not-yet-valid cert alerts.
	clean := Facts{
		Packets: []PacketFact{{Seq: 1, TSNs: ns(5), SrcIP: "10.0.0.1", DstIP: "10.0.0.2"}},
		TLS:     []TLSFact{{Seq: 1, TSNs: ns(1), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Version: "TLS 1.2"}},
		Certs:   []CertFact{{SHA256: "ok", Seq: 1, TSNs: ns(1), SubjectCN: "ok.example", NotBeforeNS: ns(-1), NotAfterNS: ns(100)}},
	}
	if r := Report(clean, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("clean TLS/cert alerts = %+v", r.Items)
	}
	future := Facts{
		Packets: []PacketFact{{Seq: 1, TSNs: ns(5), SrcIP: "10.0.0.1", DstIP: "10.0.0.2"}},
		Certs:   []CertFact{{SHA256: "future", Seq: 1, TSNs: ns(1), SubjectCN: "future.example", NotBeforeNS: ns(50), NotAfterNS: ns(100)}},
	}
	if r := Report(future, Options{Limit: 10}); r.Total != 1 || !strings.Contains(r.Items[0].Description, "尚未生效") {
		t.Errorf("future cert = %+v", r.Items)
	}
	// File rule: text file ignored, executable extension/type triggers.
	text := Facts{Files: []FileFact{{Seq: 1, TSNs: ns(1), Filename: "notes.txt", ContentType: "text/plain", SHA256: "t"}}}
	if r := Report(text, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("text file alerts = %+v", r.Items)
	}
	exe := Facts{Files: []FileFact{{Seq: 1, TSNs: ns(1), Filename: "payload.exe", ContentType: "application/octet-stream", SHA256: "e"}}}
	if r := Report(exe, Options{Limit: 10}); r.Total != 1 || r.Items[0].RuleID != "suspicious_file" {
		t.Errorf("exe file = %+v", r.Items)
	}
	msi := Facts{Files: []FileFact{{Seq: 1, TSNs: ns(1), Filename: "drop.bin", ContentType: "application/x-msdownload", SHA256: "m"}}}
	if r := Report(msi, Options{Limit: 10}); r.Total != 1 || r.Items[0].RuleID != "suspicious_file" {
		t.Errorf("msdownload content type = %+v", r.Items)
	}
	// Duplicate credential keys still get unique alert ids.
	credFacts := Facts{Credentials: []CredFact{
		{Seq: 1, TSNs: ns(1), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Source: "ftp", Username: "bob", Detail: "USER,PASS"},
		{Seq: 1, TSNs: ns(1), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Source: "ftp", Username: "bob", Detail: "USER,PASS"},
	}}
	dup := Report(credFacts, Options{Limit: 10})
	if dup.Total != 2 || dup.Items[0].ID == dup.Items[1].ID {
		t.Errorf("duplicate credential alerts = %+v", dup.Items)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/model ./internal/security`

Expected: FAIL，编译错误提示 `SecurityReport` 等类型与新包符号未定义（模型/安全测试无法编译）。

- [ ] **Step 3: 实现安全模型与规则引擎**

实现对应生产文件（完整文件如下）：`internal/model/security.go` 定义安全实体、告警、资产风险、IoC、摘要与报告类型；`internal/security/security.go` 实现 9 条规则（`port_scan`、`suspicious_port`、`arp_spoof`、`cleartext_credentials`、`dns_tunnel`、`dga_domain`、`weak_tls`、`suspicious_cert`、`suspicious_file`）、ATT&CK/杀伤链映射、稳定 ID、排序、过滤分页、摘要、资产风险榜与 IoC 聚合。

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
	Total     int64            `json:"total"`
	Critical  int64            `json:"critical"`
	High      int64            `json:"high"`
	Medium    int64            `json:"medium"`
	Low       int64            `json:"low"`
	Info      int64            `json:"info"`
	Assets    int64            `json:"assets"`
	IoCs      int64            `json:"iocs"`
	KillChain map[string]int64 `json:"kill_chain"`
}

// SecurityReport is one filtered page of alerts plus capture-wide summary, asset ranking and IoC list.
type SecurityReport struct {
	Total   int64           `json:"total"`
	Items   []Alert         `json:"items"`
	Summary SecuritySummary `json:"summary"`
	Assets  []AssetRisk     `json:"assets"`
	IoCs    []IoC           `json:"iocs"`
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
	"strconv"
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

// Options controls alert filtering and pagination of a report.
type Options struct {
	Severity string
	Category string
	Limit    int
	Offset   int
}

const (
	portScanMinPorts  = 10
	dnsTunnelMinLen   = 48
	dnsTunnelMinLabel = 32
	dgaMinLabelLen    = 12
	suspiciousPortMax = 31337
)

var suspiciousPorts = map[int]bool{
	1337: true, 4444: true, 5555: true, 6666: true, 6667: true, 31337: true,
}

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
	return alerts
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
		packets         int64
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
		st.packets += a.Packets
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
		qname := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d.QName), "."))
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

func dnsFilter(qname string) string {
	return "dns && dns.qry.name==" + strconv.Quote(qname)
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
	if letters == 0 {
		return "", false
	}
	digitRatio := float64(digits) / float64(len(label))
	vowelRatio := float64(vowels) / float64(letters)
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

// Report evaluates the rules, builds the capture-wide summary/asset/IoC lists, and returns the filtered alert page.
func Report(facts Facts, opts Options) model.SecurityReport {
	alerts := evaluate(facts)
	assets := rankAssets(alerts)
	iocs := collectIoCs(alerts)
	report := model.SecurityReport{
		Items:   []model.Alert{},
		Summary: summarize(alerts, assets, iocs),
		Assets:  assets,
		IoCs:    iocs,
	}
	filtered := filterAlerts(alerts, opts.Severity, opts.Category)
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

Expected: PASS（gofmt/vet 无输出；所有 Go 测试通过；顶层 `--- PASS` 行数 303，起点 298，新增 5 个测试：`TestSecurityReportJSON`、`TestReportAllRules`、`TestAssetsAndIoCs`、`TestFilterPaginateAndEmpty`、`TestRuleBoundaries`）

- [ ] **Step 5: 提交**

```bash
git add internal/model/security.go internal/model/security_test.go internal/security/security.go internal/security/security_test.go
git commit -m "feat: add security diagnosis rule engine"
```

---

### Task 2: 安全报告存储查询

**Files:**
- Create: `internal/store/security.go`
- Create: `internal/store/security_test.go`

**Interfaces:**
- Consumes: 任务 1 的 `security.Facts`、`security.Options`、`security.Report`；既有 `captureExistsTx` 与事实表 `captures`/`capture_arp`/`capture_dns_messages`/`capture_tls_messages`/`capture_certs`/`capture_credentials`/`capture_files`。
- Produces: `Store.SecurityReport(ctx context.Context, captureID int64, severity, category string, limit, offset int) (*model.SecurityReport, error)`，在只读事务中读取捕获事实并返回过滤分页后的报告。

实现存储层只读事实装载与报告调用；测试先写并确认 RED。

- [ ] **Step 1: 写失败测试**

存储测试通过 `InsertBatch` 写入 13 条包行与 ARP/DNS/TLS/证书/凭据/文件事实，断言 9 条告警、严重级别/分类过滤分页、limit 0、负 offset、越界 offset、空捕获与缺失捕获 `ErrNotFound`。RED 时 `Store.SecurityReport` 尚未实现，测试编译失败。

`internal/store/security_test.go`（完整文件）：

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
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestSecurityReport(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "security")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(offset time.Duration) int64 { return ts.Add(offset).UnixNano() }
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
	rows = append(rows,
		row(11, 11*time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.0.8", Dst: "10.0.0.7", SrcIP: "10.0.0.8", DstIP: "10.0.0.7",
			SrcPort: port(50001), DstPort: port(4444), Network: "IPv4", Transport: "TCP", Protocol: "TCP", Info: "SYN",
		}),
		row(12, 12*time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			Network: "ARP", Protocol: "ARP", Info: "Who has 10.0.0.2? Tell 10.0.0.1",
		}),
		row(13, 40*time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			SrcPort: port(40000), DstPort: port(443), Network: "IPv4", Transport: "TCP", Protocol: "TLS", Info: "Client Hello",
		}),
	)
	notAfter := ts.Add(20 * time.Second)
	facts := model.BatchFacts{
		ARP: []model.ARPDelta{
			{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:01", Packets: 1, FirstTSNs: at(12 * time.Second), LastTSNs: at(12 * time.Second)},
			{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:02", Packets: 2, FirstTSNs: at(12 * time.Second), LastTSNs: at(12 * time.Second)},
		},
		DNSMessages: []model.DNSMessage{
			{Seq: 15, TSNs: at(15 * time.Second), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 1, QName: strings.Repeat("a", 36) + ".tunnel.example.com", QType: "TXT", Answers: []string{}},
			{Seq: 16, TSNs: at(16 * time.Second), SrcIP: "10.0.0.3", DstIP: "8.8.8.8", ID: 2, QName: "xq7v9k2m4z8b1n6p3.bad", QType: "A", Answers: []string{}},
		},
		TLSMessages: []model.TLSMessage{{
			Seq: 13, TSNs: at(13 * time.Second), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40000), DstPort: port(443),
			IsClient: true, SNI: "example.com", Version: "TLS 1.0", CipherSuites: []uint16{},
		}},
		Certificates: []model.Certificate{{
			SHA256: "cert-sha-1", Seq: 13, Timestamp: model.NewNanoTime(ts.Add(13 * time.Second)),
			Subject: "CN=example.com", SubjectCN: "example.com", Issuer: "CN=example.com", IssuerCN: "example.com",
			NotBefore: model.NewNanoTime(ts.Add(-10 * time.Second)), NotAfter: model.NewNanoTime(notAfter),
			SelfSigned: true, SANs: []string{}, DER: []byte{1},
		}},
		Credentials: []model.Credential{{
			Seq: 14, TSNs: at(14 * time.Second), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40000), DstPort: port(80),
			Source: "http_basic", Username: "alice", Password: "secret", Detail: "Authorization: Basic",
		}},
		Files: []model.ExtractedFile{{
			Seq: 17, TSNs: at(17 * time.Second), Source: "http", Filename: "payload.exe", ContentType: "application/octet-stream",
			Size: 123, SHA256: "file-sha-1", Magic: "application/octet-stream", Data: []byte{1, 2, 3},
		}},
	}
	if err := s.InsertBatch(ctx, c.ID, rows, nil, &facts); err != nil {
		t.Fatal(err)
	}

	report, err := s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 9 || len(report.Items) != 9 || report.Summary.Total != 9 || report.Summary.Critical != 1 ||
		report.Summary.High != 5 || report.Summary.Medium != 3 {
		t.Fatalf("security report = total %d items %d summary %+v", report.Total, len(report.Items), report.Summary)
	}
	byRule := map[string]model.Alert{}
	for _, a := range report.Items {
		byRule[a.RuleID] = a
	}
	if arp := byRule["arp_spoof"]; arp.EvidenceSeq != 12 || arp.Filter != "arp && ip.addr==10.0.0.1" || len(arp.Entities) != 3 {
		t.Errorf("arp alert = %+v", arp)
	}
	if scan := byRule["port_scan"]; scan.EvidenceSeq != 1 || scan.Count != 10 || scan.Filter != "ip.addr==10.0.0.9" {
		t.Errorf("port scan alert = %+v", scan)
	}
	if tlsAlert := byRule["weak_tls"]; tlsAlert.EvidenceSeq != 13 || tlsAlert.Count != 1 || tlsAlert.Filter != "tls && ip.addr==10.0.0.1 && ip.addr==10.0.0.2" {
		t.Errorf("weak tls alert = %+v", tlsAlert)
	}
	if cert := byRule["suspicious_cert"]; !strings.Contains(cert.Description, "自签名") || !strings.Contains(cert.Description, "已过期") {
		t.Errorf("cert alert = %+v", cert)
	}
	if len(report.Assets) == 0 || report.Assets[0].Asset != "10.0.0.1" || report.Assets[0].Score != 100 {
		t.Errorf("top asset = %+v", report.Assets)
	}
	if len(report.IoCs) == 0 || report.Summary.IoCs != int64(len(report.IoCs)) {
		t.Errorf("iocs = %+v summary = %+v", report.IoCs, report.Summary)
	}

	highPage, err := s.SecurityReport(ctx, c.ID, "high", "", 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	if highPage.Total != 5 || len(highPage.Items) != 2 || highPage.Items[0].RuleID != "suspicious_port" ||
		highPage.Items[1].RuleID != "cleartext_credentials" || highPage.Summary.Total != 9 {
		t.Errorf("high page = %+v", highPage.Items)
	}
	tlsOnly, err := s.SecurityReport(ctx, c.ID, "all", "tls", 10, 0)
	if err != nil || tlsOnly.Total != 2 || len(tlsOnly.Items) != 2 {
		t.Errorf("tls category = %+v, %v", tlsOnly, err)
	}
	negOffset, err := s.SecurityReport(ctx, c.ID, "", "", 2, -3)
	if err != nil || len(negOffset.Items) != 2 || negOffset.Items[0].RuleID != "arp_spoof" {
		t.Errorf("negative offset = %+v, %v", negOffset.Items, err)
	}
	zero, err := s.SecurityReport(ctx, c.ID, "", "", 0, 0)
	if err != nil || zero.Total != 9 || zero.Items == nil || len(zero.Items) != 0 {
		t.Errorf("limit 0 = %+v, %v", zero, err)
	}
	beyond, err := s.SecurityReport(ctx, c.ID, "", "", 10, 50)
	if err != nil || beyond.Total != 9 || beyond.Items == nil || len(beyond.Items) != 0 {
		t.Errorf("offset beyond = %+v, %v", beyond, err)
	}

	empty, err := s.SecurityReport(ctx, createCapture(t, s, "empty").ID, "", "", 10, 0)
	if err != nil || empty.Total != 0 || empty.Items == nil || len(empty.Items) != 0 || empty.Assets == nil || empty.IoCs == nil ||
		len(empty.Assets) != 0 || len(empty.IoCs) != 0 || len(empty.Summary.KillChain) != 6 {
		t.Errorf("empty report = %+v, %v", empty, err)
	}
	if _, err := s.SecurityReport(ctx, 999, "", "", 10, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture err = %v, want ErrNotFound", err)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/store -run TestSecurityReport`

Expected: FAIL，编译错误提示 `s.SecurityReport` 未定义（或方法不存在）。

- [ ] **Step 3: 实现安全报告存储查询**

实现对应生产文件（完整文件如下）：`internal/store/security.go` 开启只读事务，`captureExistsTx` 校验捕获，顺序读取 packets（校验 dst_port 范围）、`capture_arp`、`capture_dns_messages`、`capture_tls_messages`、`capture_certs`、`capture_credentials`、`capture_files` 元数据组装 `security.Facts`，调用 `security.Report` 返回报告；不修改任何表或写入数据。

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
	"fmt"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/security"
)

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
	var facts security.Facts

	packetRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, dst_port, transport, network
		FROM packets WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return out, fmt.Errorf("query packets for security report of capture %d: %w", captureID, err)
	}
	for packetRows.Next() {
		var (
			p       security.PacketFact
			dstPort sql.NullInt64
		)
		if err := packetRows.Scan(&p.Seq, &p.TSNs, &p.SrcIP, &p.DstIP, &dstPort, &p.Transport, &p.Network); err != nil {
			packetRows.Close()
			return out, fmt.Errorf("scan packet for security report of capture %d: %w", captureID, err)
		}
		if dstPort.Valid && dstPort.Int64 >= 0 && dstPort.Int64 <= 65535 {
			port := int(dstPort.Int64)
			p.DstPort = &port
		}
		facts.Packets = append(facts.Packets, p)
	}
	if err := packetRows.Err(); err != nil {
		packetRows.Close()
		return out, fmt.Errorf("query packets for security report of capture %d: %w", captureID, err)
	}
	packetRows.Close()

	arpRows, err := tx.QueryContext(ctx, `SELECT ip, mac, packets, first_ts_ns, last_ts_ns
		FROM capture_arp WHERE capture_id = ? ORDER BY ip, mac`, captureID)
	if err != nil {
		return out, fmt.Errorf("query ARP for security report of capture %d: %w", captureID, err)
	}
	for arpRows.Next() {
		var a security.ARPFact
		if err := arpRows.Scan(&a.IP, &a.MAC, &a.Packets, &a.FirstTSNs, &a.LastTSNs); err != nil {
			arpRows.Close()
			return out, fmt.Errorf("scan ARP for security report of capture %d: %w", captureID, err)
		}
		facts.ARP = append(facts.ARP, a)
	}
	if err := arpRows.Err(); err != nil {
		arpRows.Close()
		return out, fmt.Errorf("query ARP for security report of capture %d: %w", captureID, err)
	}
	arpRows.Close()

	dnsRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, is_response, qname, qtype
		FROM capture_dns_messages WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return out, fmt.Errorf("query DNS for security report of capture %d: %w", captureID, err)
	}
	for dnsRows.Next() {
		var (
			d          security.DNSFact
			isResponse int64
		)
		if err := dnsRows.Scan(&d.Seq, &d.TSNs, &d.SrcIP, &isResponse, &d.QName, &d.QType); err != nil {
			dnsRows.Close()
			return out, fmt.Errorf("scan DNS for security report of capture %d: %w", captureID, err)
		}
		d.IsResponse = isResponse != 0
		facts.DNS = append(facts.DNS, d)
	}
	if err := dnsRows.Err(); err != nil {
		dnsRows.Close()
		return out, fmt.Errorf("query DNS for security report of capture %d: %w", captureID, err)
	}
	dnsRows.Close()

	tlsRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, sni, version
		FROM capture_tls_messages WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return out, fmt.Errorf("query TLS for security report of capture %d: %w", captureID, err)
	}
	for tlsRows.Next() {
		var t security.TLSFact
		if err := tlsRows.Scan(&t.Seq, &t.TSNs, &t.SrcIP, &t.DstIP, &t.SNI, &t.Version); err != nil {
			tlsRows.Close()
			return out, fmt.Errorf("scan TLS for security report of capture %d: %w", captureID, err)
		}
		facts.TLS = append(facts.TLS, t)
	}
	if err := tlsRows.Err(); err != nil {
		tlsRows.Close()
		return out, fmt.Errorf("query TLS for security report of capture %d: %w", captureID, err)
	}
	tlsRows.Close()

	certRows, err := tx.QueryContext(ctx, `SELECT sha256, seq, ts_ns, subject_cn, self_signed, not_before_ns, not_after_ns
		FROM capture_certs WHERE capture_id = ? ORDER BY seq, sha256`, captureID)
	if err != nil {
		return out, fmt.Errorf("query certificates for security report of capture %d: %w", captureID, err)
	}
	for certRows.Next() {
		var (
			c          security.CertFact
			selfSigned int64
		)
		if err := certRows.Scan(&c.SHA256, &c.Seq, &c.TSNs, &c.SubjectCN, &selfSigned, &c.NotBeforeNS, &c.NotAfterNS); err != nil {
			certRows.Close()
			return out, fmt.Errorf("scan certificate for security report of capture %d: %w", captureID, err)
		}
		c.SelfSigned = selfSigned != 0
		facts.Certs = append(facts.Certs, c)
	}
	if err := certRows.Err(); err != nil {
		certRows.Close()
		return out, fmt.Errorf("query certificates for security report of capture %d: %w", captureID, err)
	}
	certRows.Close()

	credRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, source, username, detail
		FROM capture_credentials WHERE capture_id = ? ORDER BY seq, id`, captureID)
	if err != nil {
		return out, fmt.Errorf("query credentials for security report of capture %d: %w", captureID, err)
	}
	for credRows.Next() {
		var c security.CredFact
		if err := credRows.Scan(&c.Seq, &c.TSNs, &c.SrcIP, &c.DstIP, &c.Source, &c.Username, &c.Detail); err != nil {
			credRows.Close()
			return out, fmt.Errorf("scan credential for security report of capture %d: %w", captureID, err)
		}
		facts.Credentials = append(facts.Credentials, c)
	}
	if err := credRows.Err(); err != nil {
		credRows.Close()
		return out, fmt.Errorf("query credentials for security report of capture %d: %w", captureID, err)
	}
	credRows.Close()

	fileRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, filename, content_type, magic, sha256, size
		FROM capture_files WHERE capture_id = ? ORDER BY seq, sha256`, captureID)
	if err != nil {
		return out, fmt.Errorf("query files for security report of capture %d: %w", captureID, err)
	}
	for fileRows.Next() {
		var f security.FileFact
		if err := fileRows.Scan(&f.Seq, &f.TSNs, &f.Filename, &f.ContentType, &f.Magic, &f.SHA256, &f.Size); err != nil {
			fileRows.Close()
			return out, fmt.Errorf("scan file for security report of capture %d: %w", captureID, err)
		}
		facts.Files = append(facts.Files, f)
	}
	if err := fileRows.Err(); err != nil {
		fileRows.Close()
		return out, fmt.Errorf("query files for security report of capture %d: %w", captureID, err)
	}
	fileRows.Close()

	report := security.Report(facts, security.Options{Severity: severity, Category: category, Limit: limit, Offset: offset})
	return &report, nil
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test -count=1 ./...`

Expected: PASS（顶层 `--- PASS` 行数 304，起点 303，新增 `TestSecurityReport`）

- [ ] **Step 5: 提交**

```bash
git add internal/store/security.go internal/store/security_test.go
git commit -m "feat: add security report store query"
```

---

### Task 3: 安全报告 API

**Files:**
- Modify: `internal/api/api.go`
- Create: `internal/api/security.go`
- Create: `internal/api/security_test.go`

**Interfaces:**
- Consumes: 任务 2 的 `Store.SecurityReport`、`security.ValidSeverityFilter`/`ValidCategoryFilter`；既有 `pathID`、`queryInt`、`queryText`、`writeError`、`storeError`、`writeJSON`。
- Produces: `GET /api/v1/captures/{id}/security?severity=&category=&limit=&offset=`，405 方法表加入该路径（`Allow: GET`）。

实现 API 处理器、路由与参数校验，并补充接口契约测试。

- [ ] **Step 1: 写失败测试**

API 测试写入 10 个端口扫描包、ARP 双 MAC、HTTP Basic 凭据与 `payload.exe` 文件事实，断言默认报告 4 条告警（1 严重 3 高危）、`severity=critical`/`category=recon`/分页过滤、`severity=all&category=all`、参数非法 400、缺失捕获 404、POST 405 `Allow: GET`。RED 时 `/security` 路由尚未注册，首个请求返回 404 导致断言失败。

`internal/api/security_test.go`（完整文件）：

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

func TestSecurityEndpoint(t *testing.T) {
	api, st := newTestAPI(t)
	c, err := st.CreateCapture(context.Background(), store.NewCapture{Name: "security.pcap", Filename: "security.pcap", Size: 1000, SHA256: "abc", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID)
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
	if err := st.InsertBatch(context.Background(), c.ID, rows, nil, &facts); err != nil {
		t.Fatal(err)
	}

	var report model.SecurityReport
	res := call(t, h, http.MethodGet, base+"/security")
	decode(t, res, &report)
	if res.status != http.StatusOK || report.Total != 4 || len(report.Items) != 4 ||
		report.Summary.Total != 4 || report.Summary.Critical != 1 || report.Summary.High != 3 ||
		report.Items[0].RuleID != "arp_spoof" || report.Items[0].Filter != "arp && ip.addr==10.0.0.1" ||
		len(report.Assets) == 0 || len(report.IoCs) == 0 || len(report.Summary.KillChain) != 6 {
		t.Errorf("security report = status %d %+v", res.status, report)
	}

	var critical model.SecurityReport
	res = call(t, h, http.MethodGet, base+"/security?severity=critical")
	decode(t, res, &critical)
	if res.status != http.StatusOK || critical.Total != 1 || len(critical.Items) != 1 || critical.Items[0].RuleID != "arp_spoof" ||
		critical.Summary.Total != 4 {
		t.Errorf("critical filter = status %d %+v", res.status, critical)
	}

	var recon model.SecurityReport
	res = call(t, h, http.MethodGet, base+"/security?category=recon&limit=1")
	decode(t, res, &recon)
	if res.status != http.StatusOK || recon.Total != 1 || len(recon.Items) != 1 || recon.Items[0].RuleID != "port_scan" {
		t.Errorf("category filter = status %d %+v", res.status, recon)
	}

	var page model.SecurityReport
	res = call(t, h, http.MethodGet, base+"/security?severity=high&limit=2&offset=1")
	decode(t, res, &page)
	if res.status != http.StatusOK || page.Total != 3 || len(page.Items) != 2 ||
		page.Items[0].RuleID != "cleartext_credentials" || page.Items[1].RuleID != "suspicious_file" {
		t.Errorf("high page = status %d %+v", res.status, page)
	}

	var all model.SecurityReport
	res = call(t, h, http.MethodGet, base+"/security?severity=all&category=all&limit=100")
	decode(t, res, &all)
	if res.status != http.StatusOK || all.Total != 4 || len(all.Items) != 4 {
		t.Errorf("all filter = status %d %+v", res.status, all)
	}

	for _, path := range []string{
		base + "/security?severity=bogus",
		base + "/security?category=bogus",
		base + "/security?limit=0",
		base + "/security?limit=1001",
		base + "/security?offset=-1",
		base + "/security?offset=1073741825",
	} {
		wantError(t, call(t, h, http.MethodGet, path), http.StatusBadRequest, "bad_request")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/security"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/abc/security"), http.StatusBadRequest, "bad_request")
	res = call(t, h, http.MethodPost, base+"/security")
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET" {
		t.Errorf("Allow = %q, want GET", allow)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/api -run TestSecurityEndpoint`

Expected: FAIL，首个 `GET /security` 返回 404，测试期望 200 与 4 条告警。

- [ ] **Step 3: 实现安全报告 API 与路由**

实现对应生产文件（完整文件如下）：`internal/api/api.go` 注册 GET 路由和 405 方法表；`internal/api/security.go` 校验 path id、limit 1–1000（默认 200）、offset 0–1<<30（默认 0）、severity/category 白名单（空/`all` 视为全部），非法返回 400 `bad_request`，调用 `Store.SecurityReport` 并复用 `storeError` 映射 404。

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

	// Without a method-less twin, a wrong-method request would fall through to the catch-all 404.
	for path, allow := range map[string]string{
		"/api/v1/health":                                 "GET",
		"/api/v1/captures":                               "GET, POST",
		"/api/v1/captures/{id}":                          "GET, DELETE",
		"/api/v1/captures/{id}/packets":                  "GET",
		"/api/v1/captures/{id}/packets/export":           "GET",
		"/api/v1/packets/{id}":                           "GET",
		"/api/v1/captures/{id}/stats/protocols":          "GET",
		"/api/v1/captures/{id}/stats/endpoints":          "GET",
		"/api/v1/captures/{id}/stats/conversations":      "GET",
		"/api/v1/captures/{id}/stats/timeline":           "GET",
		"/api/v1/captures/{id}/stats/protocol-timeline":  "GET",
		"/api/v1/captures/{id}/stats/lengths":            "GET",
		"/api/v1/captures/{id}/stats/tcp-events":         "GET",
		"/api/v1/captures/{id}/stats/tcp-flags":          "GET",
		"/api/v1/captures/{id}/stats/layers":             "GET",
		"/api/v1/captures/{id}/traffic/conversations":    "GET",
		"/api/v1/captures/{id}/traffic/endpoints":        "GET",
		"/api/v1/captures/{id}/traffic/services":         "GET",
		"/api/v1/captures/{id}/traffic/topology":         "GET",
		"/api/v1/captures/{id}/app/dns":                  "GET",
		"/api/v1/captures/{id}/app/http":                 "GET",
		"/api/v1/captures/{id}/app/tls":                  "GET",
		"/api/v1/captures/{id}/app/certs":                "GET",
		"/api/v1/captures/{id}/app/certs/{sha}/download": "GET",
		"/api/v1/captures/{id}/app/credentials":          "GET",
		"/api/v1/captures/{id}/app/files":                "GET",
		"/api/v1/captures/{id}/app/files/{sha}/download": "GET",
		"/api/v1/captures/{id}/flows":                    "GET",
		"/api/v1/captures/{id}/flows/stream":             "GET",
		"/api/v1/captures/{id}/hosts":                    "GET",
		"/api/v1/captures/{id}/hosts/arp":                "GET",
		"/api/v1/captures/{id}/hosts/dhcp":               "GET",
		"/api/v1/captures/{id}/security":                 "GET",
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
	"net/http"
	"strings"

	"github.com/sre-zone/acapa/internal/security"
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
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test -count=1 ./...`

Expected: PASS（顶层 `--- PASS` 行数 305，起点 304，新增 `TestSecurityEndpoint`）

- [ ] **Step 5: 提交**

```bash
git add internal/api/api.go internal/api/security.go internal/api/security_test.go
git commit -m "feat: expose security report API"
```

---

### Task 4: 前端安全类型、API 与标签辅助函数

**Files:**
- Modify: `web/src/api/types.ts`
- Create: `web/src/api/security.ts`
- Create: `web/src/lib/security.ts`
- Create: `web/src/lib/security.test.ts`

**Interfaces:**
- Consumes: 既有 `apiGet<T>(path)`；任务 3 的 `/security` JSON 契约。
- Produces: 类型 `SecurityEntity`、`SecurityAlert`、`AssetRisk`、`IoC`、`SecuritySummary`、`SecurityReport`；`getSecurityReport(captureId, {severity='all', category='all', limit=200, offset=0})` 与 `SecuritySeverity`/`SecurityCategory`；`SECURITY_SEVERITIES`/`SECURITY_CATEGORIES`/`KILL_CHAIN_ORDER`、`severityLabel`/`severityColor`/`categoryLabel`/`categoryColor`/`killChainLabel`/`killChainCounts`/`entityKindLabel`/`attackTechnique`。

先定义前端类型、API 封装与纯标签/计数辅助函数，用 Vitest 覆盖映射、回退与杀伤链顺序；任务 5 页面只消费这些导出。

- [ ] **Step 1: 写失败测试**

`web/src/lib/security.test.ts` 覆盖严重级别/分类/实体标签与颜色（含空值、未知值、原型键回退）、杀伤链 6 阶段顺序与计数（缺失为 0）、ATT&CK 拼接与空值回退。RED 时 `web/src/lib/security.ts` 尚不存在，Vitest 加载失败。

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
  kill_chain: { 'credential-access': 1, 'command-and-control': 1 },
};

describe('security helpers', () => {
  it('maps severities, categories and colors with fallbacks', () => {
    expect(SECURITY_SEVERITIES.map((item) => item.value)).toEqual(['critical', 'high', 'medium', 'low', 'info']);
    expect(SECURITY_CATEGORIES.map((item) => item.value)).toEqual(['recon', 'credential', 'c2', 'tls', 'file']);
    expect(severityLabel('critical')).toBe('严重');
    expect(severityLabel('high')).toBe('高危');
    expect(severityLabel('unknown')).toBe('unknown');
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

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm exec vitest run src/lib/security.test.ts`

Expected: FAIL，无法解析 `./security`（模块不存在）。

- [ ] **Step 3: 实现前端类型、API 与辅助函数**

实现对应生产文件（完整文件如下）：`web/src/api/types.ts` 追加安全/资产/IoC 报告类型；`web/src/api/security.ts` 封装 `getSecurityReport`；`web/src/lib/security.ts` 实现标签/颜色/杀伤链/实体/ATT&CK 辅助并使用 `Object.hasOwn` 防止原型键查询。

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
  kill_chain: Record<string, number>;
}

export interface SecurityReport {
  total: number;
  items: SecurityAlert[];
  summary: SecuritySummary;
  assets: AssetRisk[];
  iocs: IoC[];
}
```

`web/src/api/security.ts`（完整文件）：

```ts
import { apiGet } from './client';
import type { SecurityReport } from './types';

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

export const KILL_CHAIN_ORDER = [
  'reconnaissance',
  'delivery',
  'credential-access',
  'command-and-control',
  'exfiltration',
  'defense-evasion',
];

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
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test`

Expected: PASS（TypeScript 无错误；Vitest 16 个文件 70 个测试通过）

- [ ] **Step 5: 提交**

```bash
git add web/src/api/types.ts web/src/api/security.ts web/src/lib/security.ts web/src/lib/security.test.ts
git commit -m "feat: add security report frontend types and helpers"
```

---

### Task 5: 安全态势页面、导航与 Playwright 验收

**Files:**
- Create: `web/src/pages/workspace/Security/index.tsx`
- Modify: `web/src/pages/workspace/index.tsx`
- Modify: `web/src/App.tsx`
- Test: `web/e2e/fixtures.ts`
- Test: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: 任务 4 的 `getSecurityReport`/类型/标签辅助函数；既有工作区侧栏/路由、`isActiveStatus`、`errorMessage`、`formatCount`、`formatLocalDateTime`、`formatTableTotal`、Playwright 夹具构造与验收流程（需先 `pnpm build`）。
- Produces: “安全分析与态势研判”页面（KPI、攻击链阶段条、告警队列/资产风险榜/IoC 指标三个 Tabs、severity/category 过滤与服务端分页、告警行下钻、加载/错误/空/陈旧状态）；侧栏“安全/态势研判”与 `/security` 子路由；终态 `['security']` 失效；20 帧 `buildSecurityPcap()` 夹具与第六个 Playwright 验收用例。

实现安全态势页面并接入侧栏/路由与工作区终态失效，补充安全夹具与浏览器验收；既有 5 个验收用例保持通过。

- [ ] **Step 1: 写失败测试**

Playwright 新增独立用例上传 20 帧 `buildSecurityPcap()` 夹具（ARP 双 MAC、10 端口扫描、4444 端口、HTTP Basic、payload.exe 响应、DNS 隧道、DGA、TLS 1.0 ClientHello、自签名证书 ServerHello），断言侧栏“态势研判”入口、KPI/攻击链条、告警队列 9 行、严重级别过滤 1 行、低危空态仍保留过滤条、恢复后 ARP 行下钻显示 2 包、资产风险榜（10.0.0.1/100/MAC）与 IoC 指标（payload.exe/文件/T1105）；既有 5 个用例保持。RED 时侧栏入口缺失，新用例定位超时失败。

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
```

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
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm build && pnpm exec playwright test -g "diagnose security"`

Expected: FAIL，新用例等待侧栏文本 `态势研判` 超时（页面尚无该导航入口/路由）。

- [ ] **Step 3: 实现安全态势页面及导航**

实现对应生产文件（完整文件如下）：新增 `web/src/pages/workspace/Security/index.tsx`；`web/src/pages/workspace/index.tsx` 增加“安全/态势研判”导航与 `['security']` 失效；`web/src/App.tsx` 注册 `/security` 子路由。

`web/src/pages/workspace/Security/index.tsx`（完整文件）：

```tsx
import { useState } from 'react';
import { Alert, Card, Empty, Select, Spin, Table, Tabs, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import { getSecurityReport, type SecurityCategory, type SecuritySeverity } from '../../../api/security';
import type { AssetRisk, Capture, IoC, SecurityAlert } from '../../../api/types';
import { formatCount } from '../../../lib/format';
import {
  attackTechnique,
  categoryColor,
  categoryLabel,
  entityKindLabel,
  killChainCounts,
  killChainLabel,
  SECURITY_CATEGORIES,
  SECURITY_SEVERITIES,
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
  const [severity, setSeverity] = useState<SecuritySeverity>('all');
  const [category, setCategory] = useState<SecurityCategory>('all');
  const [tab, setTab] = useState('alerts');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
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
  });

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
            scroll={{ x: 1450 }}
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
    </Card>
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

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build && pnpm e2e`

Expected: PASS（TypeScript 无错误；Vitest 16 个文件 70 个测试通过；构建成功；Playwright 6 个验收通过，约 25 秒）

- [ ] **Step 5: 提交**

```bash
git add web/src/pages/workspace/Security/index.tsx web/src/pages/workspace/index.tsx web/src/App.tsx web/e2e/fixtures.ts web/e2e/acceptance.spec.ts
git commit -m "feat: add security posture page and e2e"
```

---

## 执行后修订（2026-12-17）

按 Subagent-driven 方式在 worktree `app-security` 执行 5 个任务并 fast-forward 合并到本地 `main`。实现提交为 `6fedbe1`（Task 1 模型与规则引擎）、`d51aaab`（Task 2 存储查询）、`e94258d`（Task 3 API）、`2dbb13f`（Task 4 前端类型/API/辅助）、`4ab1006`（Task 5 页面/导航/验收）、收尾修复 `15b06d1`。整分支终审结论 **READY TO MERGE**（无 Critical/Important，5 个 Minor），随后进行一轮收尾修复并经定向复审 APPROVED。合并后 `main` 代码提交为 `15b06d1`。

### 最终验证（合并后 main，`15b06d1`）

- Go：`gofmt -l internal cmd` 无输出，`go vet ./...` 无输出，`go test -count=1 ./...` 全通过，顶层 `--- PASS` 306 行（起点 298）；`go.mod`、`go.sum`、`web/pnpm-lock.yaml` 未变化；无数据库迁移。
- 前端：`npx tsc --noEmit` 通过；`pnpm test` 16 个文件 70 个测试通过；`pnpm build` 成功；`pnpm e2e` 6 个 Playwright 验收通过（约 25.1 秒）。
- 任务评审：Task 1–5 均 Spec/Quality Approved，无任务内修复轮次；终审 READY TO MERGE；收尾修复后定向复审 APPROVED。

### 裁决与修复记录

1. **终审结论 READY TO MERGE 后的收尾修复（`15b06d1`）**：终审仅列 5 个非阻塞 Minor，但其中 4 项涉及规则边界/过滤正确性或页面状态，裁定执行一轮修复并补测试：
   - 删除死代码：移除未使用常量 `suspiciousPortMax` 与 `arpSpoof` 状态中未读取的 `packets` 字段/累加。
   - 全数字 DGA 修正：移除 `letters == 0` 提前拒绝，按 spec 条件让 ≥12 位纯数字二级标签触发 DGA；新增 12 位数字/11 位数字/12 辅音/`example.com` 边界测试。
   - DNS 过滤转义修正：用仅转义 `\` 与 `"` 的 `quoteFilterValue` 取代 `strconv.Quote`，与 `internal/filter` 字符串词法解码一致，避免含 `\`/引号/控制字符的域名过滤漂移；新增引号+反斜杠域名过滤编译/参数断言与尾部多点 `..` 归一化测试。
   - `aggregateDNSQueries` 使用 `TrimRight(..., ".")` 去除全部尾部点；新增 `ValidSeverityFilter`/`ValidCategoryFilter` 白名单测试。
   - API 测试补充大小写不敏感过滤（`severity=CRITICAL&category=CREDENTIAL`）、边界接受（`limit=1000`、`offset=1073741824`）与非数字参数 400。
   - 前端 `Security` 页面加入 `placeholderData: keepPreviousData`，过滤/翻页时保留旧表与过滤条；新增 `useEffect` 在数据落定后将越界 `page` 收敛到最大页；`security.test.ts` 补充 `constructor`/`toString` 原型键回退断言。
2. **接受的非阻塞 Minor**：
   - `quoteFilterValue` 与 `internal/filter` 词法转义规则的耦合可加一行注释说明（本次未加注释，遵循默认不写注释约束）。
   - `aggregateDNSQueries` 对 `"a. ."` 这类带内部空格尾点的畸形输入仍保留尾点（真实 DNS 线格式不会出现，按计划源接受）。
   - 其余建议性测试扩展（`getSecurityReport` 默认查询串、SSL 3.0/TLS 1.1 单独断言等）未全部补齐，现有测试已覆盖主路径与修复点。
3. **任务评审 Minor**：Task 1 指出 DGA/TrimSuffix/死代码/过滤白名单测试缺口（已在收尾修复覆盖主要项）；Task 2 指出越界 dst_port 分支未显式测试与手动 Close 冗长（按计划源接受）；Task 3 指出大小写/边界/非数字参数测试缺口（已在收尾修复覆盖）；Task 4 指出 `getSecurityReport` 默认查询串测试缺口（非阻塞接受）；Task 5 指出加载闪烁与页码越界（已在收尾修复处理）。
4. **产物与清理**：worktree 的 `web/node_modules` 符号链接未入库，合并前已删除；构建、TS 增量与 e2e 产物均未提交。合并后清理 worktree、分支、SDD 工作区与 `/tmp/acapa-plan15`。

### 明确阶段限制

见 spec §17.9.4：安全报告在查询时扫描既有事实表并实时评估（活动捕获 1 Hz 轮询会重复计算，后续可缓存/预聚合）；仅 9 条确定性启发式规则，不做外部情报库导入、离线加权信号评分库、GeoIP/ASN、信标统计检测或文件内容扫描；告警描述不回显密码/令牌；证书过期/尚未生效以抓包最后时间戳为基准；研判状态持久化、案件/证据导出与抑制/白名单规则留待 5b；旧捕获无需迁移即可评估。

### 下一阶段交接

阶段 5a 已交付安全模型与 9 条诊断规则引擎、只读存储查询、`/security` API、前端安全类型/辅助、安全态势页面（KPI、攻击链、告警队列/资产风险榜/IoC 指标、过滤与服务端分页、数据包下钻）及第六个 Playwright 验收。阶段 5b（第 16 份计划）继续研判工作流：告警裁决状态/备注持久化（含迁移）、抑制规则/白名单、案件与证据导出、扩展规则或离线指标评分；随后进入第 6 阶段报告与平台能力。
