# 行为分析：信标回连与长连接 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 补齐 PacketLens 的行为分析能力：从捕获数据包重建客户端发起的 TCP/UDP 连接，按 `源 IP > 目的 IP:端口` 聚合连接起始时间与字节数，识别周期性信标回连、抖动信标回连与长时间低流量连接，并作为安全告警/资产/IoC 参与现有态势与情报流程。

**Architecture:** `internal/store/behavior.go` 从既有 `security.PacketFact` 序列重建 `security.ConnectionFact`（无序端点键、保留首包方向、累计字节/包数/首末时间）；`internal/security/behavior.go` 纯函数聚合连接并计算中位间隔、归一化 MAD 离散度、字节离散度，按 PacketLens 噪声控制排除 DNS/NTP/DHCP/mDNS 端口与内网互访，产出 3 条新规则告警；前端仅追加 3 个规则标签与第 25 个 e2e 验收。

**Tech Stack:** Go 1.27.5、modernc.org/sqlite、React 19 + TypeScript 7 + Vitest + Playwright。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md`

## Global Constraints

- 不新增 Go/前端依赖，不改 `go.mod`/`go.sum`/`web/package.json`/`web/pnpm-lock.yaml`；不新增数据库迁移。
- 新规则 ID：`beacon_regular`、`beacon_jitter`、`long_connection`；`ValidRuleID` 总数 45；既有 42 条规则与既有告警测试/验收不变。
- 排除端口 53/123/67/68/5353；排除源和目的均为非公网（私网/回环/链路本地/组播/未指定/非法）的连接；信标要求 ≥8 个连接、间隔中位数 ≥1 秒、字节离散度 ≤0.15，规则/抖动阈值见代码常量；长连接要求单连接时长 ≥300 秒、字节 <8 KiB 且目的为公网。
- 所有新告警字段完整、Filter 可被 `filter.Compile` 解析；正则/模型/i18n 中英成对；无鉴权。

## Review Focus

- **行为数据重建正确性**：TCP 双向包聚合到同一连接、源端口不同生成不同连接、UDP 按 5 元组聚合、缺失端口/非法 IP 安全跳过；`TestBuildConnectionFacts` 与 `TestSecurityReportBeaconAndLongConnection` 覆盖。
- **噪声控制与阈值边界**：DNS/NTP/DHCP/mDNS 端口、私网互访、<8 连接、高字节离散度、299s/8KiB 长连接、空/非法连接不得误报；`TestBehaviorBoundariesAndExclusions` 覆盖。
- **统计数学正确性**：中位数/MAD 计算对奇数/偶数样本一致，抖动信标不被误判为规则信标；`TestBehaviorBeaconsAndLongConnection` 覆盖规则/抖动/长连接及各告警字段与过滤编译。
- **既有捕获回归**：既有精确告警数（9 条 e2e/测试夹具）与 42 条规则、帮助页/前端 45 条规则顺序；既有全部 Go/Vitest/Playwright 测试必须通过。
- **端到端行为**：上传 8 个每秒一次 SYN 回连的 pcap，在态势研判页看到唯一 `周期性信标回连` 告警（高危、T1071）；`acceptance.spec.ts` 第 25 个用例覆盖。

---

### Task 1: 行为事实重建与 3 条行为规则（Go）

**Files:**
- Modify: `internal/security/security.go`
- Create: `internal/security/behavior.go`
- Modify: `internal/store/security.go`
- Create: `internal/store/behavior.go`
- Create: `internal/security/behavior_test.go`
- Create: `internal/store/behavior_test.go`

**Interfaces:**
- Consumes: `security.PacketFact`（SrcIP/DstIP/SrcPort/DstPort/Transport/TCPFlags/WireLen/TSNs/Seq）、`alertBuilder`/`appendEntity`/`nanoPtr`/`sortedStringKeys`、`loadSecurityFacts`。
- Produces: `security.ConnectionFact{Transport,SrcIP,DstIP,DstPort,StartNS,EndNS,Bytes,Packets,FirstSeq}`、`Facts.Connections`、`buildConnectionFacts`、`evaluateBehavior`、规则 ID `beacon_regular`/`beacon_jitter`/`long_connection`。

- [ ] **Step 1: 编写失败测试**

`internal/security/behavior_test.go`（完整文件）：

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
)

func behaviorConns(base time.Time, offsets []time.Duration, src, dst string, dport int, bytes []int64) []ConnectionFact {
	out := make([]ConnectionFact, 0, len(offsets))
	for i, off := range offsets {
		b := int64(100)
		if len(bytes) > 0 {
			b = bytes[i]
		}
		out = append(out, ConnectionFact{
			Transport: "TCP", SrcIP: src, DstIP: dst, DstPort: dport,
			StartNS: int64(base.Add(off).UnixNano()), EndNS: int64(base.Add(off + time.Second).UnixNano()),
			Bytes: b, Packets: 2, FirstSeq: int64(i + 1), SynSeen: true,
		})
	}
	return out
}

func TestBehaviorBeaconsAndLongConnection(t *testing.T) {
	for _, id := range []string{"beacon_regular", "beacon_jitter", "long_connection"} {
		if !ValidRuleID(id) {
			t.Errorf("ValidRuleID(%q) = false", id)
		}
	}
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	regularOffsets := make([]time.Duration, 8)
	for i := range regularOffsets {
		regularOffsets[i] = time.Duration(i) * 60 * time.Second
	}
	regular := Facts{Connections: behaviorConns(base, regularOffsets, "10.0.0.5", "203.0.113.10", 8443, nil)}
	report := Report(regular, Options{Limit: 100})
	foundRegular := false
	for i := range report.Items {
		if report.Items[i].RuleID == "beacon_regular" {
			foundRegular = true
			a := report.Items[i]
			if a.Severity != SeverityHigh || a.Category != CategoryC2 || a.Count != 8 || a.Technique != "T1071" {
				t.Errorf("regular beacon alert = %+v", a)
			}
			if _, _, err := filter.Compile(a.Filter); err != nil {
				t.Errorf("regular beacon filter %q invalid: %v", a.Filter, err)
			}
		}
	}
	if !foundRegular {
		t.Fatalf("beacon_regular did not trigger: %+v", report.Items)
	}

	jitterOffsets := []time.Duration{0, 30 * time.Second, 120 * time.Second, 160 * time.Second, 240 * time.Second, 290 * time.Second, 390 * time.Second, 410 * time.Second}
	jitter := Facts{Connections: behaviorConns(base, jitterOffsets, "10.0.0.5", "203.0.113.11", 443, nil)}
	hasJitter, hasRegular := false, false
	for _, a := range Report(jitter, Options{Limit: 100}).Items {
		if a.RuleID == "beacon_jitter" {
			hasJitter = true
		}
		if a.RuleID == "beacon_regular" {
			hasRegular = true
		}
	}
	if !hasJitter || hasRegular {
		t.Errorf("jitter beacon: jitter=%v regular=%v items=%+v", hasJitter, hasRegular, Report(jitter, Options{Limit: 100}).Items)
	}

	long := Facts{Connections: []ConnectionFact{{
		Transport: "TCP", SrcIP: "10.0.0.6", DstIP: "198.51.100.20", DstPort: 443,
		StartNS: int64(base.UnixNano()), EndNS: int64(base.Add(301 * time.Second).UnixNano()),
		Bytes: 1024, Packets: 5, FirstSeq: 3, SynSeen: true,
	}}}
	foundLong := false
	for _, a := range Report(long, Options{Limit: 100}).Items {
		if a.RuleID == "long_connection" {
			foundLong = true
			if a.Severity != SeverityMedium || a.Category != CategoryC2 || a.Count != 1 {
				t.Errorf("long connection alert = %+v", a)
			}
			if _, _, err := filter.Compile(a.Filter); err != nil {
				t.Errorf("long connection filter %q invalid: %v", a.Filter, err)
			}
		}
	}
	if !foundLong {
		t.Fatal("long_connection did not trigger")
	}
}

func TestBehaviorBoundariesAndExclusions(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	offsets := func(n int, step time.Duration) []time.Duration {
		out := make([]time.Duration, n)
		for i := range out {
			out[i] = time.Duration(i) * step
		}
		return out
	}
	hasRule := func(facts Facts, rule string) bool {
		for _, a := range Report(facts, Options{Limit: 200}).Items {
			if a.RuleID == rule {
				return true
			}
		}
		return false
	}
	if hasRule(Facts{Connections: behaviorConns(base, offsets(7, 60*time.Second), "10.0.0.1", "203.0.113.1", 443, nil)}, "beacon_regular") {
		t.Error("7-connection beacon triggered")
	}
	if hasRule(Facts{Connections: behaviorConns(base, offsets(8, 60*time.Second), "10.0.0.1", "203.0.113.1", 53, nil)}, "beacon_regular") {
		t.Error("DNS beacon port 53 triggered")
	}
	if hasRule(Facts{Connections: behaviorConns(base, offsets(8, 60*time.Second), "10.0.0.1", "10.0.0.2", 443, nil)}, "beacon_regular") {
		t.Error("private-to-private beacon triggered")
	}
	bigSizes := []int64{100, 1000, 100, 1000, 100, 1000, 100, 1000}
	if hasRule(Facts{Connections: behaviorConns(base, offsets(8, 60*time.Second), "10.0.0.1", "203.0.113.1", 443, bigSizes)}, "beacon_regular") {
		t.Error("high size-dispersion beacon triggered")
	}
	if hasRule(Facts{Connections: []ConnectionFact{{Transport: "TCP", SrcIP: "10.0.0.1", DstIP: "198.51.100.1", DstPort: 443, StartNS: int64(base.UnixNano()), EndNS: int64(base.Add(299 * time.Second).UnixNano()), Bytes: 100, FirstSeq: 1, SynSeen: true}}}, "long_connection") {
		t.Error("299s connection triggered long_connection")
	}
	if hasRule(Facts{Connections: []ConnectionFact{{Transport: "TCP", SrcIP: "10.0.0.1", DstIP: "198.51.100.1", DstPort: 443, StartNS: int64(base.UnixNano()), EndNS: int64(base.Add(301 * time.Second).UnixNano()), Bytes: 8192, FirstSeq: 1, SynSeen: true}}}, "long_connection") {
		t.Error("8 KiB connection triggered long_connection")
	}
	if hasRule(Facts{Connections: []ConnectionFact{{Transport: "TCP", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", DstPort: 443, StartNS: int64(base.UnixNano()), EndNS: int64(base.Add(301 * time.Second).UnixNano()), Bytes: 100, FirstSeq: 1, SynSeen: true}}}, "long_connection") {
		t.Error("private long connection triggered long_connection")
	}
	if hasRule(Facts{Connections: behaviorConns(base, offsets(8, 60*time.Second), "10.0.0.1", "203.0.113.1", 443, nil)}, "beacon_regular") == false {
		t.Fatal("SYN-bearing beacon regression")
	}
	noSYN := behaviorConns(base, offsets(8, 60*time.Second), "10.0.0.1", "203.0.113.1", 443, nil)
	for i := range noSYN {
		noSYN[i].SynSeen = false
	}
	if hasRule(Facts{Connections: noSYN}, "beacon_regular") {
		t.Error("TCP flows without SYN triggered beacon_regular")
	}
	if hasRule(Facts{Connections: []ConnectionFact{{Transport: "TCP", SrcIP: "bad", DstIP: "203.0.113.1", DstPort: 443, StartNS: int64(base.UnixNano()), EndNS: int64(base.Add(301 * time.Second).UnixNano()), Bytes: 100, FirstSeq: 1, SynSeen: true}}}, "long_connection") {
		t.Error("invalid SrcIP long connection triggered")
	}
	badBeacon := behaviorConns(base, offsets(8, 60*time.Second), "bad", "203.0.113.1", 443, nil)
	if hasRule(Facts{Connections: badBeacon}, "beacon_regular") {
		t.Error("invalid SrcIP beacon triggered")
	}
	if items := Report(Facts{}, Options{Limit: 20}).Items; len(items) != 0 {
		t.Errorf("empty facts produced alerts: %+v", items)
	}
	if items := Report(Facts{Connections: []ConnectionFact{{SrcIP: "bad", DstIP: "bad", DstPort: 443}}}, Options{Limit: 20}).Items; len(items) != 0 {
		t.Errorf("invalid connections produced alerts: %+v", items)
	}
}
```

`internal/store/behavior_test.go`（完整文件）：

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
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/security"
)

func TestBuildConnectionFacts(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p int) *int { return &p }
	packets := []security.PacketFact{
		{Seq: 1, TSNs: base.UnixNano(), SrcIP: "10.0.0.1", DstIP: "203.0.113.10", SrcPort: port(40000), DstPort: port(8443), Transport: "TCP", TCPFlags: model.TCPFlagSYN, WireLen: 60},
		{Seq: 2, TSNs: base.Add(time.Second).UnixNano(), SrcIP: "203.0.113.10", DstIP: "10.0.0.1", SrcPort: port(8443), DstPort: port(40000), Transport: "TCP", TCPFlags: model.TCPFlagSYN | model.TCPFlagACK, WireLen: 60},
		{Seq: 3, TSNs: base.Add(2 * time.Second).UnixNano(), SrcIP: "10.0.0.1", DstIP: "203.0.113.10", SrcPort: port(40001), DstPort: port(8443), Transport: "TCP", TCPFlags: model.TCPFlagSYN, WireLen: 60},
		{Seq: 4, TSNs: base.Add(3 * time.Second).UnixNano(), SrcIP: "10.0.0.2", DstIP: "8.8.8.8", SrcPort: port(53000), DstPort: port(53), Transport: "UDP", WireLen: 80},
		{Seq: 5, TSNs: base.Add(4 * time.Second).UnixNano(), SrcIP: "10.0.0.2", DstIP: "8.8.8.8", SrcPort: port(53000), DstPort: port(53), Transport: "UDP", WireLen: 70},
		{Seq: 6, TSNs: base.Add(5 * time.Second).UnixNano(), SrcIP: "10.0.0.3", DstIP: "10.0.0.4", SrcPort: nil, DstPort: port(80), Transport: "TCP", WireLen: 60},
	}
	conns := buildConnectionFacts(packets)
	if len(conns) != 3 {
		t.Fatalf("connections = %+v, want 3", conns)
	}
	if conns[0].SrcIP != "10.0.0.1" || conns[0].DstIP != "203.0.113.10" || conns[0].DstPort != 8443 ||
		conns[0].Bytes != 120 || conns[0].Packets != 2 || conns[0].EndNS != base.Add(time.Second).UnixNano() {
		t.Errorf("first TCP connection = %+v", conns[0])
	}
	if conns[1].SrcIP != "10.0.0.1" || conns[1].Bytes != 60 || conns[1].DstPort != 8443 || !conns[1].SynSeen {
		t.Errorf("second TCP connection = %+v", conns[1])
	}
	noSyn := buildConnectionFacts([]security.PacketFact{{Seq: 1, TSNs: base.UnixNano(), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(50000), DstPort: port(80), Transport: "TCP", TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, WireLen: 60}})
	if len(noSyn) != 1 || noSyn[0].SynSeen {
		t.Errorf("non-SYN TCP connection = %+v", noSyn)
	}
	if conns[2].Transport != "UDP" || conns[2].Bytes != 150 || conns[2].Packets != 2 || conns[2].DstPort != 53 {
		t.Errorf("UDP connection = %+v", conns[2])
	}
}

func TestSecurityReportBeaconAndLongConnection(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "behavior")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	row := func(seq int64, offset time.Duration, p model.Packet) PacketRow {
		p.Seq = seq
		at := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(at)
		p.TSNs = model.Int64(at.UnixNano())
		p.Layers = []string{"eth", "ipv4", "tcp"}
		p.Network, p.Transport, p.Protocol, p.Info = "IPv4", "TCP", "TCP", "SYN"
		p.CapLen, p.WireLen = 60, 60
		return PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: []byte{byte(seq)}}
	}
	var rows []PacketRow
	for i := 0; i < 8; i++ {
		rows = append(rows, row(int64(i+1), time.Duration(i)*60*time.Second, model.Packet{
			SrcIP: "10.0.0.1", DstIP: "203.0.113.10", SrcPort: port(uint16(40000 + i)), DstPort: port(8443),
			TCPFlags: model.TCPFlagSYN,
		}))
	}
	rows = append(rows,
		row(20, 10*time.Second, model.Packet{SrcIP: "10.0.0.2", DstIP: "198.51.100.20", SrcPort: port(40010), DstPort: port(443), TCPFlags: model.TCPFlagSYN}),
		row(21, 312*time.Second, model.Packet{SrcIP: "10.0.0.2", DstIP: "198.51.100.20", SrcPort: port(40010), DstPort: port(443), TCPFlags: model.TCPFlagACK}),
	)
	if err := s.InsertPackets(ctx, c.ID, rows, nil); err != nil {
		t.Fatal(err)
	}
	report, err := s.SecurityReport(ctx, c.ID, "", "", 200, 0)
	if err != nil {
		t.Fatal(err)
	}
	byRule := map[string]model.Alert{}
	for _, a := range report.Items {
		byRule[a.RuleID] = a
	}
	beacon, ok := byRule["beacon_regular"]
	if !ok {
		t.Fatalf("beacon_regular missing in %+v", report.Items)
	}
	if beacon.Count != 8 || beacon.EvidenceSeq != 1 || !strings.Contains(beacon.Filter, "port==8443") {
		t.Errorf("beacon alert = %+v", beacon)
	}
	if _, ok := byRule["beacon_jitter"]; ok {
		t.Errorf("regular beacon also emitted jitter: %+v", byRule["beacon_jitter"])
	}
	long, ok := byRule["long_connection"]
	if !ok {
		t.Fatalf("long_connection missing in %+v", report.Items)
	}
	if long.Count != 1 || long.EvidenceSeq != 20 || !strings.Contains(long.Filter, "port==443") {
		t.Errorf("long connection alert = %+v", long)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/security/ -run TestBehavior && go test ./internal/store/ -run 'TestBuildConnectionFacts|TestSecurityReportBeaconAndLongConnection'`

Expected: FAIL（`ConnectionFact`/`evaluateBehavior`/`buildConnectionFacts` 未定义）。

- [ ] **Step 3: 编写实现**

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

// ValidCategoryFilter accepts "", "all" or one of recon/credential/c2/tls/file/exfiltration.
func ValidCategoryFilter(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return s == "" || s == "all" || categories[s]
}

// PacketFact is the packet metadata needed by the diagnosis rules.
type PacketFact struct {
	Seq          int64
	TSNs         int64
	SrcIP        string
	DstIP        string
	SrcPort      *int
	DstPort      *int
	SrcMAC       string
	DstMAC       string
	Service      string
	Transport    string
	Network      string
	Protocol     string
	TCPFlags     uint16
	TCPAnomalies uint8
	PayloadLen   int64
	WireLen      int64
	Malformed    bool
	ChecksumBad  bool
	AppFlags     uint32
	HTTPMethod   string
	HTTPHost     string
	HTTPURI      string
	HTTPStatus   int
	TLSVersion   string
	TLSSNI       string
	DNSQName     string
	DNSQType     string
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
	DstIP      string
	IsResponse bool
	QName      string
	QType      string
	RCode      string
}

type TLSFact struct {
	Seq            int64
	TSNs           int64
	SrcIP          string
	DstIP          string
	IsClient       bool
	SNI            string
	Version        string
	SelectedCipher string
	JA3            string
	JA4            string
}

type CertFact struct {
	SHA256             string
	Seq                int64
	TSNs               int64
	SubjectCN          string
	IssuerCN           string
	SignatureAlgorithm string
	PublicKeyAlgorithm string
	KeyBits            int
	SelfSigned         bool
	NotBeforeNS        int64
	NotAfterNS         int64
}

type CredFact struct {
	Seq       int64
	TSNs      int64
	SrcIP     string
	DstIP     string
	Source    string
	Username  string
	Password  string
	Token     string
	Detail    string
	Encrypted bool
}

type FileFact struct {
	Seq         int64
	TSNs        int64
	Source      string
	Filename    string
	ContentType string
	Magic       string
	SHA256      string
	Size        int64
	Encrypted   bool
}

// Facts is the per-capture snapshot evaluated by the diagnosis engine.
// ConnectionFact is one client-initiated connection observed in the capture, used by behavioural rules.
type ConnectionFact struct {
	Transport string
	SrcIP     string
	DstIP     string
	DstPort   int
	StartNS   int64
	EndNS     int64
	Bytes     int64
	Packets   int64
	FirstSeq  int64
	SynSeen   bool
}

type Facts struct {
	Packets     []PacketFact
	ARP         []ARPFact
	DNS         []DNSFact
	TLS         []TLSFact
	Certs       []CertFact
	Credentials []CredFact
	Files       []FileFact
	Connections []ConnectionFact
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
	evaluateMore(facts, b, &alerts)
	evaluateBehavior(facts, b, &alerts)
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

var protocolCredentialPredicates = map[string]string{
	"telnet": "telnet", "smtp": "smtp", "pop3": "pop3", "imap": "imap", "irc": "irc",
	"redis": "redis", "mqtt": "mqtt", "ldap": "ldap", "snmp": "snmp", "radius": "radius", "smb": "smb",
}

func credentialFilter(c CredFact) string {
	source := strings.ToLower(strings.TrimSpace(c.Source))
	parts := []string{}
	if c.Encrypted {
		parts = append(parts, "tls")
	} else {
		switch {
		case strings.HasPrefix(source, "http"):
			parts = append(parts, "http")
		case strings.HasPrefix(source, "ftp"):
			parts = append(parts, "ftp")
		default:
			if predicate, ok := protocolCredentialPredicates[source]; ok {
				parts = append(parts, predicate)
			}
		}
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
		title := "明文凭据传输"
		desc := fmt.Sprintf("检测到来自 %s 的明文凭据传输（%s）", c.SrcIP, c.Source)
		if c.Encrypted {
			title = "TLS 解密凭据"
			desc = fmt.Sprintf("检测到来自 %s 的 TLS 解密还原凭据（%s）", c.SrcIP, c.Source)
		}
		if c.Username != "" {
			desc += "，用户名 " + c.Username
		}
		alert := model.Alert{
			RuleID: "cleartext_credentials", Title: title, Severity: SeverityHigh, Category: CategoryCredential,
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
		filter := fileAlertFilter(f.Source, f.Encrypted)
		alert := model.Alert{
			RuleID: "suspicious_file", Title: "可疑文件传输", Severity: SeverityHigh, Category: CategoryFile,
			Description: fmt.Sprintf("传输文件 %s（%s，%d B，SHA-256 %s），扩展名或类型疑似可执行文件", name, f.ContentType, f.Size, f.SHA256),
			Remediation: "隔离并分析该文件样本，确认来源与落地主机，阻断可疑下载",
			Technique:   "T1105", TechniqueName: "Ingress Tool Transfer", Tactic: "Command and Control", KillChain: KillChainC2,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: filter,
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

`internal/security/behavior.go`（完整文件）：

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
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

const (
	beaconMinConnections       = 8
	beaconRegularMaxDispersion = 0.25
	beaconJitterMaxDispersion  = 0.75
	beaconMaxSizeDispersion    = 0.15
	beaconMinIntervalNS        = int64(time.Second)
	longConnMinDurationNS      = int64(300 * time.Second)
	longConnMaxBytes           = 8 * 1024
)

var behaviorRuleIDs = []string{"beacon_regular", "beacon_jitter", "long_connection"}

func init() {
	for _, id := range behaviorRuleIDs {
		ruleIDs[id] = true
	}
}

func parseIP(value string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func validIP(value string) bool {
	_, ok := parseIP(value)
	return ok
}

func publicIP(value string) bool {
	addr, ok := parseIP(value)
	if !ok {
		return false
	}
	return addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLoopback() &&
		!addr.IsLinkLocalUnicast() && !addr.IsMulticast() && !addr.IsUnspecified()
}

func excludedBehaviorPort(port int) bool {
	switch port {
	case 53, 123, 67, 68, 5353:
		return true
	default:
		return false
	}
}

func medianValue(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	copied := append([]float64(nil), values...)
	sort.Float64s(copied)
	mid := len(copied) / 2
	if len(copied)%2 == 1 {
		return copied[mid]
	}
	return (copied[mid-1] + copied[mid]) / 2
}

func normalizedMAD(values []float64) (float64, float64) {
	if len(values) == 0 {
		return 0, 0
	}
	med := medianValue(values)
	if med <= 0 {
		return med, 0
	}
	deviations := make([]float64, len(values))
	for i, v := range values {
		deviations[i] = absFloat(v - med)
	}
	return med, medianValue(deviations) / med
}

func absFloat(v float64) float64 {
	if v < 0 {
		return -v
	}
	return v
}

func behaviorFilter(c ConnectionFact) string {
	parts := []string{"ip.addr==" + c.SrcIP}
	if c.DstIP != "" && c.DstIP != c.SrcIP {
		parts = append(parts, "ip.addr=="+c.DstIP)
	}
	if c.DstPort > 0 {
		parts = append(parts, "port=="+strconv.Itoa(c.DstPort))
	}
	return strings.Join(parts, " && ")
}

func evaluateBehavior(facts Facts, b *alertBuilder, out *[]model.Alert) {
	groups := map[string][]ConnectionFact{}
	for _, c := range facts.Connections {
		if !validIP(c.SrcIP) || !validIP(c.DstIP) || c.DstPort <= 0 || c.DstPort > 65535 {
			continue
		}
		if strings.EqualFold(c.Transport, "TCP") && !c.SynSeen {
			continue
		}
		if excludedBehaviorPort(c.DstPort) {
			continue
		}
		if !publicIP(c.SrcIP) && !publicIP(c.DstIP) {
			continue
		}
		key := c.SrcIP + "|" + c.DstIP + "|" + strconv.Itoa(c.DstPort)
		groups[key] = append(groups[key], c)
	}
	for _, key := range sortedStringKeys(groups) {
		conns := groups[key]
		sort.SliceStable(conns, func(i, j int) bool {
			if conns[i].StartNS != conns[j].StartNS {
				return conns[i].StartNS < conns[j].StartNS
			}
			return conns[i].FirstSeq < conns[j].FirstSeq
		})
		if len(conns) >= beaconMinConnections {
			beaconRule(conns, key, b, out)
		}
		for _, c := range conns {
			longConnectionRule(c, b, out)
		}
	}
}

func beaconRule(conns []ConnectionFact, key string, b *alertBuilder, out *[]model.Alert) {
	intervals := make([]float64, 0, len(conns)-1)
	for i := 1; i < len(conns); i++ {
		delta := conns[i].StartNS - conns[i-1].StartNS
		if delta <= 0 {
			return
		}
		intervals = append(intervals, float64(delta))
	}
	medianInterval, dispersion := normalizedMAD(intervals)
	if medianInterval < float64(beaconMinIntervalNS) {
		return
	}
	sizes := make([]float64, len(conns))
	for i, c := range conns {
		sizes[i] = float64(c.Bytes)
	}
	_, sizeDispersion := normalizedMAD(sizes)
	ruleID, title, severity := "", "", ""
	switch {
	case dispersion <= beaconRegularMaxDispersion && sizeDispersion <= beaconMaxSizeDispersion:
		ruleID, title, severity = "beacon_regular", "周期性信标回连", SeverityHigh
	case dispersion <= beaconJitterMaxDispersion && sizeDispersion <= beaconMaxSizeDispersion:
		ruleID, title, severity = "beacon_jitter", "抖动信标回连", SeverityMedium
	default:
		return
	}
	first := conns[0]
	lastConn := conns[len(conns)-1]
	seen := map[entityKey]bool{}
	var entities []model.SecurityEntity
	appendEntity(&entities, seen, model.EntityIP, first.SrcIP)
	appendEntity(&entities, seen, model.EntityIP, first.DstIP)
	alert := model.Alert{
		RuleID: ruleID, Title: title, Severity: severity, Category: CategoryC2,
		Description: fmt.Sprintf("源 IP %s 向 %s:%d 发起 %d 个连接，间隔中位数约 %.1f 秒、间隔离散度 %.2f、字节离散度 %.2f，疑似周期性 C2 信标",
			first.SrcIP, first.DstIP, first.DstPort, len(conns), medianInterval/float64(time.Second), dispersion, sizeDispersion),
		Remediation: "核实目的主机与域名是否为业务监控/更新服务，否则阻断可疑回连并排查失陷主机",
		Technique:   "T1071", TechniqueName: "Application Layer Protocol", Tactic: "Command and Control", KillChain: KillChainC2,
		Entities: entities, EvidenceSeq: first.FirstSeq, Filter: behaviorFilter(first),
		Count: int64(len(conns)), FirstTS: nanoPtr(first.StartNS), LastTS: nanoPtr(lastConn.EndNS),
	}
	b.add(out, alert, key)
}

func longConnectionRule(c ConnectionFact, b *alertBuilder, out *[]model.Alert) {
	if !validIP(c.SrcIP) || !validIP(c.DstIP) || c.EndNS <= c.StartNS || !publicIP(c.DstIP) {
		return
	}
	if strings.EqualFold(c.Transport, "TCP") && !c.SynSeen {
		return
	}
	duration := c.EndNS - c.StartNS
	if duration < longConnMinDurationNS || c.Bytes >= longConnMaxBytes {
		return
	}
	seen := map[entityKey]bool{}
	var entities []model.SecurityEntity
	appendEntity(&entities, seen, model.EntityIP, c.SrcIP)
	appendEntity(&entities, seen, model.EntityIP, c.DstIP)
	alert := model.Alert{
		RuleID: "long_connection", Title: "长时间低流量连接", Severity: SeverityMedium, Category: CategoryC2,
		Description: fmt.Sprintf("源 IP %s 与 %s:%d 保持连接约 %.1f 秒但仅传输 %d 字节，疑似长连接保活或隐蔽 C2 通道",
			c.SrcIP, c.DstIP, c.DstPort, float64(duration)/float64(time.Second), c.Bytes),
		Remediation: "确认该长连接对应的进程与业务用途，必要时阻断异常外联并检查主机",
		Technique:   "T1071", TechniqueName: "Application Layer Protocol", Tactic: "Command and Control", KillChain: KillChainC2,
		Entities: entities, EvidenceSeq: c.FirstSeq, Filter: behaviorFilter(c),
		Count: 1, FirstTS: nanoPtr(c.StartNS), LastTS: nanoPtr(c.EndNS),
	}
	b.add(out, alert, fmt.Sprintf("%s|%s:%d|%d", c.SrcIP, c.DstIP, c.DstPort, c.StartNS))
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
	dec, err := s.captureAnalysis(ctx, captureID)
	if err != nil {
		return &model.SecurityReport{Items: []model.Alert{}}, err
	}
	return s.securityReportWithAnalysis(ctx, captureID, severity, category, limit, offset, dec)
}

func (s *Store) securityReportWithAnalysis(ctx context.Context, captureID int64, severity, category string, limit, offset int, dec *analysisResult) (*model.SecurityReport, error) {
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
	mergeAnalysisSecurityFacts(&facts, dec)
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

	packetRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, src_port, dst_port, src_mac, dst_mac, service,
			transport, network, protocol, tcp_flags, tcp_anomalies, payload_len, wire_len, malformed, checksum_bad, app_flags,
			http_method, http_host, http_uri, http_status, tls_version, tls_sni, dns_qname, dns_qtype
		FROM packets WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query packets for security report of capture %d: %w", captureID, err)
	}
	for packetRows.Next() {
		var (
			p                             security.PacketFact
			srcPort, dstPort              sql.NullInt64
			tcpFlags, anomalies, appFlags sql.NullInt64
			payloadLen, wireLen           sql.NullInt64
			malformed, checksumBad        sql.NullInt64
			httpStatus                    sql.NullInt64
		)
		if err := packetRows.Scan(&p.Seq, &p.TSNs, &p.SrcIP, &p.DstIP, &srcPort, &dstPort, &p.SrcMAC, &p.DstMAC, &p.Service,
			&p.Transport, &p.Network, &p.Protocol, &tcpFlags, &anomalies, &payloadLen, &wireLen, &malformed, &checksumBad, &appFlags,
			&p.HTTPMethod, &p.HTTPHost, &p.HTTPURI, &httpStatus, &p.TLSVersion, &p.TLSSNI, &p.DNSQName, &p.DNSQType); err != nil {
			packetRows.Close()
			return facts, fmt.Errorf("scan packet for security report of capture %d: %w", captureID, err)
		}
		if srcPort.Valid && srcPort.Int64 >= 0 && srcPort.Int64 <= 65535 {
			port := int(srcPort.Int64)
			p.SrcPort = &port
		}
		if dstPort.Valid && dstPort.Int64 >= 0 && dstPort.Int64 <= 65535 {
			port := int(dstPort.Int64)
			p.DstPort = &port
		}
		p.TCPFlags = uint16(tcpFlags.Int64)
		p.TCPAnomalies = uint8(anomalies.Int64)
		p.PayloadLen = payloadLen.Int64
		p.WireLen = wireLen.Int64
		p.Malformed = malformed.Int64 != 0
		p.ChecksumBad = checksumBad.Int64 != 0
		p.AppFlags = uint32(appFlags.Int64)
		p.HTTPStatus = int(httpStatus.Int64)
		facts.Packets = append(facts.Packets, p)
	}
	if err := packetRows.Err(); err != nil {
		packetRows.Close()
		return facts, fmt.Errorf("query packets for security report of capture %d: %w", captureID, err)
	}
	packetRows.Close()
	facts.Connections = buildConnectionFacts(facts.Packets)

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

	dnsRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, is_response, qname, qtype, rcode
		FROM capture_dns_messages WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query DNS for security report of capture %d: %w", captureID, err)
	}
	for dnsRows.Next() {
		var (
			d          security.DNSFact
			isResponse int64
		)
		if err := dnsRows.Scan(&d.Seq, &d.TSNs, &d.SrcIP, &d.DstIP, &isResponse, &d.QName, &d.QType, &d.RCode); err != nil {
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

	tlsRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, is_client, sni, version, selected_cipher, ja3, ja4
		FROM capture_tls_messages WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query TLS for security report of capture %d: %w", captureID, err)
	}
	for tlsRows.Next() {
		var (
			t        security.TLSFact
			isClient int64
		)
		if err := tlsRows.Scan(&t.Seq, &t.TSNs, &t.SrcIP, &t.DstIP, &isClient, &t.SNI, &t.Version, &t.SelectedCipher, &t.JA3, &t.JA4); err != nil {
			tlsRows.Close()
			return facts, fmt.Errorf("scan TLS for security report of capture %d: %w", captureID, err)
		}
		t.IsClient = isClient != 0
		facts.TLS = append(facts.TLS, t)
	}
	if err := tlsRows.Err(); err != nil {
		tlsRows.Close()
		return facts, fmt.Errorf("query TLS for security report of capture %d: %w", captureID, err)
	}
	tlsRows.Close()

	certRows, err := tx.QueryContext(ctx, `SELECT sha256, seq, ts_ns, subject_cn, issuer_cn, signature_algorithm, public_key_algorithm,
			key_bits, self_signed, not_before_ns, not_after_ns
		FROM capture_certs WHERE capture_id = ? ORDER BY seq, sha256`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query certificates for security report of capture %d: %w", captureID, err)
	}
	for certRows.Next() {
		var (
			c          security.CertFact
			selfSigned int64
			keyBits    int64
		)
		if err := certRows.Scan(&c.SHA256, &c.Seq, &c.TSNs, &c.SubjectCN, &c.IssuerCN, &c.SignatureAlgorithm, &c.PublicKeyAlgorithm,
			&keyBits, &selfSigned, &c.NotBeforeNS, &c.NotAfterNS); err != nil {
			certRows.Close()
			return facts, fmt.Errorf("scan certificate for security report of capture %d: %w", captureID, err)
		}
		c.KeyBits = int(keyBits)
		c.SelfSigned = selfSigned != 0
		facts.Certs = append(facts.Certs, c)
	}
	if err := certRows.Err(); err != nil {
		certRows.Close()
		return facts, fmt.Errorf("query certificates for security report of capture %d: %w", captureID, err)
	}
	certRows.Close()

	credRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, source, username, password, token, detail
		FROM capture_credentials WHERE capture_id = ? ORDER BY seq, id`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query credentials for security report of capture %d: %w", captureID, err)
	}
	for credRows.Next() {
		var c security.CredFact
		if err := credRows.Scan(&c.Seq, &c.TSNs, &c.SrcIP, &c.DstIP, &c.Source, &c.Username, &c.Password, &c.Token, &c.Detail); err != nil {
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

	fileRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, source, filename, content_type, magic, sha256, size
		FROM capture_files WHERE capture_id = ? ORDER BY seq, sha256`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query files for security report of capture %d: %w", captureID, err)
	}
	for fileRows.Next() {
		var f security.FileFact
		if err := fileRows.Scan(&f.Seq, &f.TSNs, &f.Source, &f.Filename, &f.ContentType, &f.Magic, &f.SHA256, &f.Size); err != nil {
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
	dec, err := s.captureAnalysis(ctx, captureID)
	if err != nil {
		return nil, err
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
	mergeAnalysisSecurityFacts(&facts, dec)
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

`internal/store/behavior.go`（完整文件）：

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
	"fmt"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/security"
)

func canonicalConnKey(transport, srcIP string, srcPort int, dstIP string, dstPort int) string {
	a := fmt.Sprintf("%s:%d", srcIP, srcPort)
	b := fmt.Sprintf("%s:%d", dstIP, dstPort)
	if a > b {
		a, b = b, a
	}
	return transport + "|" + a + "|" + b
}

// buildConnectionFacts derives client-initiated TCP/UDP connections from the seq-ordered packet facts.
func buildConnectionFacts(packets []security.PacketFact) []security.ConnectionFact {
	out := []security.ConnectionFact{}
	active := map[string]int{}
	for _, p := range packets {
		transport := strings.ToUpper(strings.TrimSpace(p.Transport))
		if transport != "TCP" && transport != "UDP" {
			continue
		}
		if p.SrcIP == "" || p.DstIP == "" || p.SrcPort == nil || p.DstPort == nil {
			continue
		}
		srcPort, dstPort := *p.SrcPort, *p.DstPort
		if srcPort < 0 || srcPort > 65535 || dstPort < 0 || dstPort > 65535 {
			continue
		}
		key := canonicalConnKey(transport, p.SrcIP, srcPort, p.DstIP, dstPort)
		syn := transport == "TCP" && p.TCPFlags&model.TCPFlagSYN != 0 && p.TCPFlags&model.TCPFlagACK == 0
		if idx, ok := active[key]; ok {
			c := &out[idx]
			if p.TSNs > c.EndNS {
				c.EndNS = p.TSNs
			}
			if c.StartNS == 0 && p.TSNs > 0 {
				c.StartNS = p.TSNs
			}
			c.Bytes += p.WireLen
			c.Packets++
			if syn {
				c.SynSeen = true
			}
			continue
		}
		active[key] = len(out)
		out = append(out, security.ConnectionFact{
			Transport: transport, SrcIP: p.SrcIP, DstIP: p.DstIP, DstPort: dstPort,
			StartNS: p.TSNs, EndNS: p.TSNs, Bytes: p.WireLen, Packets: 1, FirstSeq: p.Seq,
			SynSeen: transport != "TCP" || syn,
		})
	}
	return out
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test ./internal/security/ ./internal/store/ ./internal/api/ && go test ./...`

Expected: PASS（新增 security 2 个测试函数、store 2 个测试函数；既有 Go 测试全通过）。

- [ ] **Step 5: 提交**

```bash
git add internal/security/security.go internal/security/behavior.go internal/security/behavior_test.go internal/store/security.go internal/store/behavior.go internal/store/behavior_test.go
git commit -m "feat: add beacon and long-connection behavior rules"
```

---

### Task 2: 前端规则标签与第 25 个 Playwright 验收

**Files:**
- Modify: `web/src/lib/security.ts`
- Modify: `web/src/lib/securityWorkflow.test.ts`
- Modify: `web/src/i18n/messages.ts`
- Modify: `web/src/i18n/messages.test.ts`
- Modify: `web/e2e/fixtures.ts`
- Modify: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: `RULE_KEYS`/`RULE_ORDER`/`ruleLabel`/`securityRuleOptions`、`translate`、`plainPcap`/`tcpHeader`/`ipv4Header`/`ethernet`。
- Produces: 45 条规则标签顺序（新增 `beacon_regular`/`beacon_jitter`/`long_connection` 位于末尾）、3 对中英 `security.rule.*` 词条、`buildBeaconPcap()` 8 帧夹具与第 25 个 e2e。

- [ ] **Step 1: 编写失败测试与夹具**

`web/src/lib/securityWorkflow.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import {
  ruleLabel,
  SECURITY_RULES,
  securityRuleOptions,
  TRIAGE_STATUS_OPTIONS,
  triageStatusColor,
  triageStatusLabel,
  triageStatusOptions,
} from './security';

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
    expect(triageStatusLabel('pending', 'en')).toBe('Pending');
    expect(triageStatusOptions('en').map((item) => item.label)).toEqual([
      'Pending',
      'Investigating',
      'Confirmed',
      'Dismissed',
      'Escalated',
    ]);
  });

  it('lists built-in rules and labels them', () => {
    expect(SECURITY_RULES).toHaveLength(45);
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
      'tcp_syn_flood',
      'tcp_rst_flood',
      'tcp_retransmission_burst',
      'tcp_dup_ack_burst',
      'tcp_zero_window',
      'tcp_gap_burst',
      'malformed_packet',
      'icmp_flood',
      'dns_nxdomain_burst',
      'dns_txt_burst',
      'dns_suspicious_tld',
      'dns_excessive_query_length',
      'http_directory_traversal',
      'http_sql_injection',
      'http_xss_attempt',
      'http_path_probe',
      'http_error_burst',
      'http_sensitive_path_scan',
      'http_suspicious_method',
      'http_large_upload',
      'cert_weak_key',
      'cert_sha1_signature',
      'tls_ja3_known_bad',
      'tls_sni_suspicious',
      'snmp_default_community',
      'telnet_plaintext',
      'credential_high_volume',
      'many_destinations',
      'dns_query_burst',
      'file_script_transfer',
      'beacon_regular',
      'beacon_jitter',
      'long_connection',
    ]);
    expect(ruleLabel('port_scan')).toBe('端口扫描嫌疑');
    expect(ruleLabel('dga_domain')).toBe('疑似 DGA 域名');
    expect(ruleLabel('icmp_sweep')).toBe('ICMP 扫描嫌疑');
    expect(ruleLabel('weak_cipher')).toBe('弱 TLS 密码套件');
    expect(ruleLabel('large_transfer')).toBe('大流量外传嫌疑');
    expect(ruleLabel('http_sql_injection')).toBe('HTTP SQL 注入尝试');
    expect(ruleLabel('tls_ja3_known_bad')).toBe('已知恶意 TLS 指纹');
    expect(ruleLabel('file_script_transfer', 'en')).toBe('Script File Transfer');
    expect(ruleLabel('beacon_regular')).toBe('周期性信标回连');
    expect(ruleLabel('long_connection', 'en')).toBe('Long-Lived Low-Volume Connection');
    expect(ruleLabel('bogus')).toBe('bogus');
    expect(ruleLabel('')).toBe('—');
    expect(ruleLabel('toString')).toBe('toString');
    expect(ruleLabel('port_scan', 'en')).toBe('Port Scan Suspicion');
    expect(ruleLabel('large_transfer', 'en')).toBe('Large Data Transfer Suspicion');
    expect(securityRuleOptions('en')[9].label).toBe('ICMP Sweep Suspicion');
    expect(securityRuleOptions('en')[41].label).toBe('Script File Transfer');
    expect(securityRuleOptions('en')[44].label).toBe('Long-Lived Low-Volume Connection');
  });
});
```

`web/src/i18n/messages.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import { LANG_STORAGE_KEY, loadLang, messages, normalizeLang, persistLang, translate } from './messages';

describe('i18n messages', () => {
  it('keeps Chinese and English dictionaries in parity', () => {
    const zhKeys = Object.keys(messages.zh).sort();
    const enKeys = Object.keys(messages.en).sort();
    expect(zhKeys).toEqual(enKeys);
    for (const lang of ['zh', 'en'] as const) {
      for (const key of zhKeys as Array<keyof typeof messages.zh>) {
        expect(messages[lang][key].trim().length).toBeGreaterThan(0);
      }
    }
  });

  it('translates keys and interpolates variables', () => {
    expect(translate('zh', 'app.subtitle')).toBe('pcap 分析平台');
    expect(translate('en', 'app.subtitle')).toBe('pcap analysis platform');
    expect(translate('en', 'workspace.processing', { percent: 50, count: 12 })).toBe(
      'Parsing · 50% · 12 packets stored',
    );
    expect(translate('zh', 'upload.failed', { name: 'a.pcap', error: 'boom' })).toBe('上传 a.pcap 失败：boom');
    expect(translate('en', 'workspace.processing', { percent: 10 })).toBe('Parsing · 10% · {count} packets stored');
    expect(translate('en', 'missing.key' as never)).toBe('missing.key');
  });

  it('translates workspace traffic pages and helper labels', () => {
    expect(translate('en', 'packets.total', { total: '105' })).toBe('105 packets');
    expect(translate('en', 'overview.endpoints.total', { count: '4' })).toBe(' (4 addresses)');
    expect(translate('en', 'flows.followTitle', { a: '1:1', b: '2:2' })).toBe('Follow stream 1:1 ↔ 2:2');
    expect(translate('en', 'charts.footnote', { packets: '105', maxBytes: '1 KB' })).toBe(
      'Charts cover the whole capture; packet lengths are in bytes and services aggregate by transport/port (105 packets total, largest bucket 1 KB).',
    );
    expect(translate('zh', 'charts.footnote', { packets: '105', maxBytes: '1 KB' })).toBe(
      '图表按整份抓包统计；包长单位为字节，服务端口按传输层/端口聚合（共 105 包， 最大桶 1 KB）。',
    );
    expect(translate('en', 'topology.kind.internal')).toBe('Internal');
    expect(translate('zh', 'packets.chip.httpRequest')).toBe('HTTP 请求');
    expect(translate('en', 'security.rule.icmp_sweep')).toBe('ICMP Sweep Suspicion');
    expect(translate('zh', 'security.rule.beacon_regular')).toBe('周期性信标回连');
    expect(translate('zh', 'help.filter.regex')).toBe('HTTP 请求 URI 匹配正则 ^/api/');
    expect(translate('en', 'report.format.ioccsv.label')).toBe('Export IoC CSV');
    expect(translate('zh', 'security.rule.http_sql_injection')).toBe('HTTP SQL 注入尝试');
    expect(translate('en', 'security.rule.http_sql_injection')).toBe('HTTP SQL Injection Attempt');
    expect(translate('en', 'report.format.markdown.label')).toBe('Export Markdown');
    expect(translate('en', 'hosts.dhcp.discover')).toBe('Discover');
    expect(translate('en', 'help.filter.tcp')).toBe('All TCP packets');
    expect(translate('zh', 'help.title')).toBe('使用帮助');
    expect(translate('en', 'app.dns.title')).toBe('DNS Analysis');
    expect(translate('en', 'app.credentials.source.http_form')).toBe('HTTP Form');
    expect(translate('zh', 'app.tls.certTotal', { total: '3' })).toBe('共 3 张');
    expect(translate('en', 'app.tls.certTotal', { total: '3' })).toBe('3 certificates');
    expect(translate('en', 'security.title')).toBe('Security Analysis & Posture');
    expect(translate('zh', 'security.tab.alerts')).toBe('告警队列');
    expect(translate('en', 'security.triage.titleAlert', { title: 'DGA' })).toBe('Triage Alert: DGA');
    expect(translate('en', 'security.caseAlertLabel', { severity: 'High', title: 'X', rule: 'port_scan' })).toBe(
      'High X (port_scan)',
    );
    expect(translate('en', 'app.tls.decrypt.title')).toBe('TLS Decryption');
    expect(translate('zh', 'app.tls.decrypt.keys.summary', { count: '2' })).toBe('已导入 2 条密钥');
    expect(translate('en', 'app.tls.decrypt.keys.imported', { accepted: 1, skipped: 0 })).toBe(
      'Imported 1 valid keys, skipped 0 lines',
    );
    expect(translate('zh', 'app.tls.decrypt.status.decrypted')).toBe('已解密');
    expect(translate('en', 'app.tls.decrypt.keys.tooLarge')).toBe('Keylog file is too large (max 1 MiB)');
    expect(translate('zh', 'app.http2.title')).toBe('HTTP/2 事务');
    expect(translate('en', 'app.http2.title')).toBe('HTTP/2 Transactions');
    expect(translate('en', 'app.http2.col.responseBody')).toBe('Response Body');
    expect(translate('zh', 'app.http.col.preview')).toBe('响应预览');
    expect(translate('en', 'app.http.col.transport')).toBe('Transport');
    expect(translate('zh', 'app.credentials.source.http_json')).toBe('HTTP JSON');
    expect(translate('en', 'app.credentials.source.sensitive_phone')).toBe('Phone Number');
    expect(translate('zh', 'app.credentials.source.redis')).toBe('Redis');
    expect(translate('en', 'app.credentials.source.snmp')).toBe('SNMP');
    expect(translate('zh', 'nav.intel')).toBe('威胁情报');
    expect(translate('en', 'intel.kind.domain')).toBe('Domain');
    expect(translate('zh', 'app.tls.decrypt.subtitle')).toContain('ChaCha20-Poly1305');
    expect(translate('en', 'app.tls.decrypt.subtitle')).toContain('pcapng DSB');
  });

  it('normalizes and loads a stored language with safe fallbacks', () => {
    expect(normalizeLang('en')).toBe('en');
    expect(normalizeLang('EN')).toBe('en');
    expect(normalizeLang('zh')).toBe('zh');
    expect(normalizeLang(null)).toBe('zh');
    expect(normalizeLang('fr')).toBe('zh');
    expect(loadLang({ getItem: () => 'en' })).toBe('en');
    expect(loadLang({ getItem: () => 'zh' })).toBe('zh');
    expect(loadLang({ getItem: () => null })).toBe('zh');
    expect(loadLang(null)).toBe('zh');
    expect(
      loadLang({
        getItem: () => {
          throw new Error('disabled');
        },
      }),
    ).toBe('zh');
  });

  it('persists the language and ignores unavailable storage', () => {
    const stored = new Map<string, string>();
    persistLang('en', { setItem: (key, value) => stored.set(key, value) });
    expect(stored.get(LANG_STORAGE_KEY)).toBe('en');
    expect(() =>
      persistLang('zh', {
        setItem: () => {
          throw new Error('quota');
        },
      }),
    ).not.toThrow();
    expect(() => persistLang('zh', null)).not.toThrow();
  });
});
```

`web/e2e/fixtures.ts`（完整文件）：

```ts
import { createCipheriv, createHmac } from 'node:crypto';
import { gzipSync } from 'node:zlib';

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

function icmpChecksum(buffer: Buffer): number {
  let sum = 0;
  for (let i = 0; i < buffer.length; i += 2) {
    sum += buffer[i] << 8;
    if (i + 1 < buffer.length) {
      sum += buffer[i + 1];
    }
  }
  while (sum > 0xffff) {
    sum = (sum & 0xffff) + (sum >>> 16);
  }
  return ~sum & 0xffff;
}

function icmpEchoFrame(id: number, seq: number, dstOctet: number): Buffer {
  const icmp = Buffer.alloc(12);
  icmp[0] = 8;
  icmp[1] = 0;
  icmp.writeUInt16BE(id & 0xffff, 4);
  icmp.writeUInt16BE(seq & 0xffff, 6);
  icmp.write('ping', 8, 'ascii');
  icmp.writeUInt16BE(icmpChecksum(icmp), 2);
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

  const frames = [1, 2, 3, 4, 5].map((dstOctet, index) => icmpEchoFrame(index + 1, index + 1, dstOctet));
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

function deterministicBytes(start: number, count: number): Buffer {
  return Buffer.from(Array.from({ length: count }, (_, index) => (start + index) & 0xff));
}

function wrapTlsRecord(type: number, version: number, payload: Buffer): Buffer {
  const record = Buffer.alloc(5 + payload.length);
  record[0] = type;
  record.writeUInt16BE(version, 1);
  record.writeUInt16BE(payload.length, 3);
  payload.copy(record, 5);
  return record;
}

function appendTlsExtension(extensions: Buffer, type: number, data: Buffer): Buffer {
  const header = Buffer.alloc(4);
  header.writeUInt16BE(type, 0);
  header.writeUInt16BE(data.length, 2);
  return Buffer.concat([extensions, header, data]);
}

function tlsSniExtension(host: string): Buffer {
  const name = Buffer.from(host, 'ascii');
  const listLength = name.length + 3;
  const header = Buffer.alloc(5);
  header.writeUInt16BE(listLength, 0);
  header[2] = 0;
  header.writeUInt16BE(name.length, 3);
  return Buffer.concat([header, name]);
}

function tlsAlpnExtension(protocol: string): Buffer {
  const proto = Buffer.from(protocol, 'ascii');
  const listLength = proto.length + 1;
  const header = Buffer.alloc(3);
  header.writeUInt16BE(listLength, 0);
  header[2] = proto.length;
  return Buffer.concat([header, proto]);
}

function tlsClientHelloRecord(random: Buffer, cipher: number, alpn: string): Buffer {
  let extensions = appendTlsExtension(Buffer.alloc(0), 0, tlsSniExtension('example.com'));
  extensions = appendTlsExtension(extensions, 16, tlsAlpnExtension(alpn));
  const body = Buffer.alloc(2 + 32 + 1 + 2 + 2 + 1 + 1 + 2);
  let off = 0;
  body.writeUInt16BE(0x0303, off);
  off += 2;
  random.copy(body, off);
  off += 32;
  body[off++] = 0;
  body.writeUInt16BE(2, off);
  off += 2;
  body.writeUInt16BE(cipher, off);
  off += 2;
  body[off++] = 1;
  body[off++] = 0;
  body.writeUInt16BE(extensions.length, off);
  const handshake = Buffer.alloc(4 + body.length + extensions.length);
  handshake[0] = 0x01;
  handshake.writeUIntBE(body.length + extensions.length, 1, 3);
  body.copy(handshake, 4);
  extensions.copy(handshake, 4 + body.length);
  return wrapTlsRecord(0x16, 0x0301, handshake);
}

function tlsServerHelloRecord(random: Buffer, cipher: number, alpn: string): Buffer {
  const extensions = appendTlsExtension(Buffer.alloc(0), 16, tlsAlpnExtension(alpn));
  const body = Buffer.alloc(2 + 32 + 1 + 2 + 1 + 2);
  let off = 0;
  body.writeUInt16BE(0x0303, off);
  off += 2;
  random.copy(body, off);
  off += 32;
  body[off++] = 0;
  body.writeUInt16BE(cipher, off);
  off += 2;
  body[off++] = 0;
  body.writeUInt16BE(extensions.length, off);
  const handshake = Buffer.alloc(4 + body.length + extensions.length);
  handshake[0] = 0x02;
  handshake.writeUIntBE(body.length + extensions.length, 1, 3);
  body.copy(handshake, 4);
  extensions.copy(handshake, 4 + body.length);
  return wrapTlsRecord(0x16, 0x0303, handshake);
}

function tls12Prf(secret: Buffer, label: string, seed: Buffer, length: number): Buffer {
  const chunks: Buffer[] = [];
  let a = createHmac('sha256', secret).update(Buffer.concat([Buffer.from(label, 'ascii'), seed])).digest();
  let total = 0;
  while (total < length) {
    const block = createHmac('sha256', secret)
      .update(Buffer.concat([a, Buffer.from(label, 'ascii'), seed]))
      .digest();
    chunks.push(block);
    total += block.length;
    a = createHmac('sha256', secret).update(a).digest();
  }
  return Buffer.concat(chunks).subarray(0, length);
}

function tls12ExplicitNonce(seq: number): Buffer {
  const nonce = Buffer.alloc(8);
  nonce.writeBigUInt64BE(BigInt(seq), 0);
  return nonce;
}

function tls12EncryptedRecord(
  type: number,
  seq: number,
  key: Buffer,
  iv: Buffer,
  explicit: Buffer,
  plaintext: Buffer,
): Buffer {
  const nonce = Buffer.concat([iv, explicit]);
  const aad = Buffer.alloc(13);
  aad.writeBigUInt64BE(BigInt(seq), 0);
  aad[8] = type;
  aad.writeUInt16BE(0x0303, 9);
  aad.writeUInt16BE(plaintext.length, 11);
  const cipher = createCipheriv('aes-128-gcm', key, nonce);
  cipher.setAAD(aad);
  const sealed = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return wrapTlsRecord(type, 0x0303, Buffer.concat([explicit, sealed]));
}

function tlsDecryptFrame(
  src: [number, number, number, number],
  dst: [number, number, number, number],
  srcPort: number,
  dstPort: number,
  seq: number,
  payload: Buffer,
): Buffer {
  const tcp = tcpHeader(srcPort, dstPort, seq, 0x18);
  const ip = ipv4Header(6, ipv4(...src), ipv4(...dst), 20 + tcp.length + payload.length, seq);
  return ethernet(Buffer.concat([ip, tcp, payload]));
}

const TLS_DECRYPT_CLIENT_RANDOM = deterministicBytes(0x01, 32);
const TLS_DECRYPT_SERVER_RANDOM = deterministicBytes(0x21, 32);
const TLS_DECRYPT_MASTER_SECRET = deterministicBytes(0x41, 48);
const TLS_DECRYPT_CLIENT_APP = Buffer.from('GET /secret HTTP/1.1\r\nHost: example.com\r\n\r\n', 'ascii');
const TLS_DECRYPT_SERVER_APP = Buffer.from(
  'HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nhello from tls',
  'ascii',
);

export const TLS_DECRYPT_KEYLOG = `CLIENT_RANDOM ${TLS_DECRYPT_CLIENT_RANDOM.toString('hex')} ${TLS_DECRYPT_MASTER_SECRET.toString('hex')}\n`;

export function buildTLSDecryptPcap(): Buffer {
  const cipherId = 0x009c;
  const clientHello = tlsClientHelloRecord(TLS_DECRYPT_CLIENT_RANDOM, cipherId, 'http/1.1');
  const serverHello = tlsServerHelloRecord(TLS_DECRYPT_SERVER_RANDOM, cipherId, 'http/1.1');
  const keyBlock = tls12Prf(
    TLS_DECRYPT_MASTER_SECRET,
    'key expansion',
    Buffer.concat([TLS_DECRYPT_SERVER_RANDOM, TLS_DECRYPT_CLIENT_RANDOM]),
    40,
  );
  const clientKey = keyBlock.subarray(0, 16);
  const serverKey = keyBlock.subarray(16, 32);
  const clientIv = keyBlock.subarray(32, 36);
  const serverIv = keyBlock.subarray(36, 40);
  const ccs = wrapTlsRecord(0x14, 0x0303, Buffer.from([1]));
  const clientFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
  const serverFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]);
  const clientStream = Buffer.concat([
    clientHello,
    ccs,
    tls12EncryptedRecord(0x16, 0, clientKey, clientIv, tls12ExplicitNonce(0), clientFinished),
    tls12EncryptedRecord(0x17, 1, clientKey, clientIv, tls12ExplicitNonce(1), TLS_DECRYPT_CLIENT_APP),
  ]);
  const serverStream = Buffer.concat([
    serverHello,
    ccs,
    tls12EncryptedRecord(0x16, 0, serverKey, serverIv, tls12ExplicitNonce(0), serverFinished),
    tls12EncryptedRecord(0x17, 1, serverKey, serverIv, tls12ExplicitNonce(1), TLS_DECRYPT_SERVER_APP),
  ]);
  const frames = [
    tlsDecryptFrame([10, 0, 0, 1], [10, 0, 0, 2], 40000, 443, 1000, clientStream),
    tlsDecryptFrame([10, 0, 0, 2], [10, 0, 0, 1], 443, 40000, 2000, serverStream),
  ];
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);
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

const H2_PREFACE = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n', 'ascii');

function h2Frame(type: number, flags: number, streamId: number, payload: Buffer): Buffer {
  const header = Buffer.alloc(9);
  header.writeUIntBE(payload.length, 0, 3);
  header[3] = type;
  header[4] = flags;
  header.writeUInt32BE(streamId & 0x7fffffff, 5);
  return Buffer.concat([header, payload]);
}

function h2SettingsFrame(): Buffer {
  return h2Frame(4, 0, 0, Buffer.alloc(0));
}

function hpackLiteral(headers: Array<[string, string]>): Buffer {
  const parts: Buffer[] = [];
  for (const [name, value] of headers) {
    const nameBytes = Buffer.from(name, 'ascii');
    const valueBytes = Buffer.from(value, 'ascii');
    parts.push(Buffer.from([0x00, nameBytes.length]), nameBytes, Buffer.from([valueBytes.length]), valueBytes);
  }
  return Buffer.concat(parts);
}

function h2HeadersFrame(streamId: number, headers: Array<[string, string]>, endStream: boolean): Buffer {
  return h2Frame(1, 0x4 | (endStream ? 0x1 : 0), streamId, hpackLiteral(headers));
}

function h2DataFrame(streamId: number, data: Buffer, endStream: boolean): Buffer {
  return h2Frame(0, endStream ? 0x1 : 0, streamId, data);
}

function plainPcap(frames: Buffer[]): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);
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

const HTTP2_CLIENT_RANDOM = deterministicBytes(0x02, 32);
const HTTP2_SERVER_RANDOM = deterministicBytes(0x22, 32);
const HTTP2_MASTER_SECRET = deterministicBytes(0x42, 48);

export const HTTP2_KEYLOG = `CLIENT_RANDOM ${HTTP2_CLIENT_RANDOM.toString('hex')} ${HTTP2_MASTER_SECRET.toString('hex')}\n`;

export function buildHTTP2Pcap(): Buffer {
  const plainClient = Buffer.concat([
    H2_PREFACE,
    h2SettingsFrame(),
    h2HeadersFrame(
      1,
      [
        [':method', 'POST'],
        [':scheme', 'http'],
        [':authority', 'h2c.example'],
        [':path', '/submit'],
        ['content-type', 'text/plain'],
        ['user-agent', 'h2c-e2e/1.0'],
      ],
      false,
    ),
    h2DataFrame(1, Buffer.from('abc', 'ascii'), true),
  ]);
  const plainServer = Buffer.concat([
    h2SettingsFrame(),
    h2HeadersFrame(
      1,
      [
        [':status', '200'],
        ['content-type', 'text/plain'],
      ],
      false,
    ),
    h2DataFrame(1, Buffer.from('plain-ok', 'ascii'), true),
  ]);
  const tlsClientH2 = Buffer.concat([
    H2_PREFACE,
    h2SettingsFrame(),
    h2HeadersFrame(
      1,
      [
        [':method', 'GET'],
        [':scheme', 'https'],
        [':authority', 'example.com'],
        [':path', '/secure'],
        ['user-agent', 'h2-e2e/1.0'],
      ],
      true,
    ),
  ]);
  const tlsServerH2 = Buffer.concat([
    h2SettingsFrame(),
    h2HeadersFrame(
      1,
      [
        [':status', '200'],
        ['content-type', 'text/plain'],
      ],
      false,
    ),
    h2DataFrame(1, Buffer.from('secure-ok', 'ascii'), true),
  ]);

  const cipherId = 0x009c;
  const clientHello = tlsClientHelloRecord(HTTP2_CLIENT_RANDOM, cipherId, 'h2');
  const serverHello = tlsServerHelloRecord(HTTP2_SERVER_RANDOM, cipherId, 'h2');
  const keyBlock = tls12Prf(
    HTTP2_MASTER_SECRET,
    'key expansion',
    Buffer.concat([HTTP2_SERVER_RANDOM, HTTP2_CLIENT_RANDOM]),
    40,
  );
  const clientKey = keyBlock.subarray(0, 16);
  const serverKey = keyBlock.subarray(16, 32);
  const clientIv = keyBlock.subarray(32, 36);
  const serverIv = keyBlock.subarray(36, 40);
  const ccs = wrapTlsRecord(0x14, 0x0303, Buffer.from([1]));
  const clientFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
  const serverFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]);
  const tlsClientStream = Buffer.concat([
    clientHello,
    ccs,
    tls12EncryptedRecord(0x16, 0, clientKey, clientIv, tls12ExplicitNonce(0), clientFinished),
    tls12EncryptedRecord(0x17, 1, clientKey, clientIv, tls12ExplicitNonce(1), tlsClientH2),
  ]);
  const tlsServerStream = Buffer.concat([
    serverHello,
    ccs,
    tls12EncryptedRecord(0x16, 0, serverKey, serverIv, tls12ExplicitNonce(0), serverFinished),
    tls12EncryptedRecord(0x17, 1, serverKey, serverIv, tls12ExplicitNonce(1), tlsServerH2),
  ]);

  return plainPcap([
    tlsDecryptFrame([10, 0, 0, 5], [10, 0, 0, 6], 40000, 80, 1000, plainClient),
    tlsDecryptFrame([10, 0, 0, 6], [10, 0, 0, 5], 80, 40000, 2000, plainServer),
    tlsDecryptFrame([10, 0, 0, 1], [10, 0, 0, 2], 40001, 443, 3000, tlsClientStream),
    tlsDecryptFrame([10, 0, 0, 2], [10, 0, 0, 1], 443, 40001, 4000, tlsServerStream),
  ]);
}

const DSB_CHACHA_CLIENT_RANDOM = deterministicBytes(0x06, 32);
const DSB_CHACHA_SERVER_RANDOM = deterministicBytes(0x26, 32);
const DSB_CHACHA_MASTER_SECRET = deterministicBytes(0x46, 48);

export const DSB_CHACHA_KEYLOG = `CLIENT_RANDOM ${DSB_CHACHA_CLIENT_RANDOM.toString('hex')} ${DSB_CHACHA_MASTER_SECRET.toString('hex')}\n`;

function tls12ChaChaRecord(type: number, seq: number, key: Buffer, iv: Buffer, plaintext: Buffer): Buffer {
  const nonce = Buffer.from(iv);
  const seqBytes = Buffer.alloc(8);
  seqBytes.writeBigUInt64BE(BigInt(seq), 0);
  for (let i = 0; i < 8; i++) {
    nonce[4 + i] ^= seqBytes[i];
  }
  const aad = Buffer.alloc(13);
  aad.writeBigUInt64BE(BigInt(seq), 0);
  aad[8] = type;
  aad.writeUInt16BE(0x0303, 9);
  aad.writeUInt16BE(plaintext.length, 11);
  const cipher = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  const sealed = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return wrapTlsRecord(type, 0x0303, sealed);
}

function pcapngBlock(type: number, body: Buffer): Buffer {
  const padded = body.length % 4 === 0 ? body : Buffer.concat([body, Buffer.alloc(4 - (body.length % 4))]);
  const total = 12 + padded.length;
  const header = Buffer.alloc(8);
  header.writeUInt32LE(type, 0);
  header.writeUInt32LE(total, 4);
  const trailer = Buffer.alloc(4);
  trailer.writeUInt32LE(total, 0);
  return Buffer.concat([header, padded, trailer]);
}

function pcapngPacketBlock(packet: Buffer, tsMicros: number): Buffer {
  const body = Buffer.alloc(20 + packet.length);
  body.writeUInt32LE(0, 0);
  body.writeUInt32LE(Math.floor(tsMicros / 0x100000000), 4);
  body.writeUInt32LE(tsMicros >>> 0, 8);
  body.writeUInt32LE(packet.length, 12);
  body.writeUInt32LE(packet.length, 16);
  packet.copy(body, 20);
  return pcapngBlock(6, body);
}

export function buildDSBChaChaPcapng(): Buffer {
  const cipherId = 0xcca9;
  const clientHello = tlsClientHelloRecord(DSB_CHACHA_CLIENT_RANDOM, cipherId, 'http/1.1');
  const serverHello = tlsServerHelloRecord(DSB_CHACHA_SERVER_RANDOM, cipherId, 'http/1.1');
  const keyBlock = tls12Prf(
    DSB_CHACHA_MASTER_SECRET,
    'key expansion',
    Buffer.concat([DSB_CHACHA_SERVER_RANDOM, DSB_CHACHA_CLIENT_RANDOM]),
    32 * 2 + 12 * 2,
  );
  const clientKey = keyBlock.subarray(0, 32);
  const serverKey = keyBlock.subarray(32, 64);
  const clientIV = keyBlock.subarray(64, 76);
  const serverIV = keyBlock.subarray(76, 88);
  const ccs = wrapTlsRecord(0x14, 0x0303, Buffer.from([1]));
  const clientFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
  const serverFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]);
  const clientApp = Buffer.from('GET /dsb HTTP/1.1\r\nHost: example.com\r\n\r\n', 'ascii');
  const serverApp = Buffer.from('HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nhello from dsb', 'ascii');
  const clientStream = Buffer.concat([
    clientHello,
    ccs,
    tls12ChaChaRecord(0x16, 0, clientKey, clientIV, clientFinished),
    tls12ChaChaRecord(0x17, 1, clientKey, clientIV, clientApp),
  ]);
  const serverStream = Buffer.concat([
    serverHello,
    ccs,
    tls12ChaChaRecord(0x16, 0, serverKey, serverIV, serverFinished),
    tls12ChaChaRecord(0x17, 1, serverKey, serverIV, serverApp),
  ]);
  const frames = [
    tlsDecryptFrame([10, 0, 0, 1], [10, 0, 0, 2], 40000, 443, 1000, clientStream),
    tlsDecryptFrame([10, 0, 0, 2], [10, 0, 0, 1], 443, 40000, 2000, serverStream),
  ];

  const shb = Buffer.alloc(16);
  shb.writeUInt32LE(0x1a2b3c4d, 0);
  shb.writeUInt16LE(1, 4);
  shb.writeUInt16LE(0, 6);
  shb.writeBigUInt64LE(BigInt('0xffffffffffffffff'), 8);
  const idb = Buffer.alloc(8);
  idb.writeUInt16LE(1, 0);
  idb.writeUInt16LE(0, 2);
  idb.writeUInt32LE(65535, 4);
  const keylog = Buffer.from(DSB_CHACHA_KEYLOG, 'utf8');
  const dsb = Buffer.alloc(8 + keylog.length);
  dsb.writeUInt32LE(0x544c534b, 0);
  dsb.writeUInt32LE(keylog.length, 4);
  keylog.copy(dsb, 8);

  const baseMicros = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000) * 1_000_000;
  const records = [
    pcapngBlock(0x0a0d0d0a, shb),
    pcapngBlock(1, idb),
    pcapngBlock(0x0a, dsb),
    ...frames.map((frame, index) => pcapngPacketBlock(frame, baseMicros + (index + 1) * 1000)),
  ];
  return Buffer.concat(records);
}


const TLS_HTTP1_GZIP_CLIENT_RANDOM = deterministicBytes(0x07, 32);
const TLS_HTTP1_GZIP_SERVER_RANDOM = deterministicBytes(0x27, 32);
const TLS_HTTP1_GZIP_MASTER_SECRET = deterministicBytes(0x47, 48);

export const TLS_HTTP1_GZIP_KEYLOG = `CLIENT_RANDOM ${TLS_HTTP1_GZIP_CLIENT_RANDOM.toString('hex')} ${TLS_HTTP1_GZIP_MASTER_SECRET.toString('hex')}\n`;

export function buildTLSHTTP1GzipPcap(): Buffer {
  const cipherId = 0x009c;
  const clientHello = tlsClientHelloRecord(TLS_HTTP1_GZIP_CLIENT_RANDOM, cipherId, 'http/1.1');
  const serverHello = tlsServerHelloRecord(TLS_HTTP1_GZIP_SERVER_RANDOM, cipherId, 'http/1.1');
  const keyBlock = tls12Prf(
    TLS_HTTP1_GZIP_MASTER_SECRET,
    'key expansion',
    Buffer.concat([TLS_HTTP1_GZIP_SERVER_RANDOM, TLS_HTTP1_GZIP_CLIENT_RANDOM]),
    40,
  );
  const clientKey = keyBlock.subarray(0, 16);
  const serverKey = keyBlock.subarray(16, 32);
  const clientIv = keyBlock.subarray(32, 36);
  const serverIv = keyBlock.subarray(36, 40);
  const ccs = wrapTlsRecord(0x14, 0x0303, Buffer.from([1]));
  const clientFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
  const serverFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]);
  const clientApp = Buffer.from('GET /gzip HTTP/1.1\r\nHost: example.com\r\nUser-Agent: gzip-test/1.0\r\n\r\n', 'ascii');
  const gz = gzipSync(Buffer.from('gzip response preview body', 'ascii'));
  const serverApp = Buffer.concat([
    Buffer.from(
      `HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: ${gz.length}\r\n\r\n`,
      'ascii',
    ),
    gz,
  ]);
  const clientStream = Buffer.concat([
    clientHello,
    ccs,
    tls12EncryptedRecord(0x16, 0, clientKey, clientIv, tls12ExplicitNonce(0), clientFinished),
    tls12EncryptedRecord(0x17, 1, clientKey, clientIv, tls12ExplicitNonce(1), clientApp),
  ]);
  const serverStream = Buffer.concat([
    serverHello,
    ccs,
    tls12EncryptedRecord(0x16, 0, serverKey, serverIv, tls12ExplicitNonce(0), serverFinished),
    tls12EncryptedRecord(0x17, 1, serverKey, serverIv, tls12ExplicitNonce(1), serverApp),
  ]);
  const frames = [
    tlsDecryptFrame([10, 0, 0, 1], [10, 0, 0, 2], 40000, 443, 1000, clientStream),
    tlsDecryptFrame([10, 0, 0, 2], [10, 0, 0, 1], 443, 40000, 2000, serverStream),
  ];
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);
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


const TLS_HTTP1_FORENSICS_CLIENT_RANDOM = deterministicBytes(0x08, 32);
const TLS_HTTP1_FORENSICS_SERVER_RANDOM = deterministicBytes(0x28, 32);
const TLS_HTTP1_FORENSICS_MASTER_SECRET = deterministicBytes(0x48, 48);

export const TLS_HTTP1_FORENSICS_KEYLOG = `CLIENT_RANDOM ${TLS_HTTP1_FORENSICS_CLIENT_RANDOM.toString('hex')} ${TLS_HTTP1_FORENSICS_MASTER_SECRET.toString('hex')}\n`;

export function buildTLSHTTP1ForensicsPcap(): Buffer {
  const cipherId = 0x009c;
  const clientHello = tlsClientHelloRecord(TLS_HTTP1_FORENSICS_CLIENT_RANDOM, cipherId, 'http/1.1');
  const serverHello = tlsServerHelloRecord(TLS_HTTP1_FORENSICS_SERVER_RANDOM, cipherId, 'http/1.1');
  const keyBlock = tls12Prf(
    TLS_HTTP1_FORENSICS_MASTER_SECRET,
    'key expansion',
    Buffer.concat([TLS_HTTP1_FORENSICS_SERVER_RANDOM, TLS_HTTP1_FORENSICS_CLIENT_RANDOM]),
    40,
  );
  const clientKey = keyBlock.subarray(0, 16);
  const serverKey = keyBlock.subarray(16, 32);
  const clientIv = keyBlock.subarray(32, 36);
  const serverIv = keyBlock.subarray(36, 40);
  const ccs = wrapTlsRecord(0x14, 0x0303, Buffer.from([1]));
  const clientFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
  const serverFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]);
  const reqBody = JSON.stringify({
    auth: { username: 'bob', password: 'pw123' },
    refresh_token: 'refresh-123456',
    note: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sigabcdef',
  });
  const clientApp = Buffer.from(
    `POST /login?token=qtok123456 HTTP/1.1\r\nHost: example.com\r\nX-API-Key: ak-123456\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(reqBody)}\r\n\r\n${reqBody}`,
    'ascii',
  );
  const fileBytes = Buffer.concat([Buffer.from('MZ', 'ascii'), Buffer.from([0x90, 0x00]), Buffer.from('decrypted payload', 'ascii')]);
  const serverApp = Buffer.concat([
    Buffer.from(
      `HTTP/1.1 200 OK\r\nSet-Cookie: sid=xyz\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename="payload.exe"\r\nContent-Length: ${fileBytes.length}\r\n\r\n`,
      'ascii',
    ),
    fileBytes,
  ]);
  const clientStream = Buffer.concat([
    clientHello,
    ccs,
    tls12EncryptedRecord(0x16, 0, clientKey, clientIv, tls12ExplicitNonce(0), clientFinished),
    tls12EncryptedRecord(0x17, 1, clientKey, clientIv, tls12ExplicitNonce(1), clientApp),
  ]);
  const serverStream = Buffer.concat([
    serverHello,
    ccs,
    tls12EncryptedRecord(0x16, 0, serverKey, serverIv, tls12ExplicitNonce(0), serverFinished),
    tls12EncryptedRecord(0x17, 1, serverKey, serverIv, tls12ExplicitNonce(1), serverApp),
  ]);
  const frames = [
    tlsDecryptFrame([10, 0, 0, 1], [10, 0, 0, 2], 40000, 443, 1000, clientStream),
    tlsDecryptFrame([10, 0, 0, 2], [10, 0, 0, 1], 443, 40000, 2000, serverStream),
  ];
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);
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


function plainSnoop(frames: Buffer[]): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const header = Buffer.alloc(16);
  Buffer.from([0x73, 0x6e, 0x6f, 0x6f, 0x70, 0, 0, 0]).copy(header, 0);
  header.writeUInt32BE(2, 8);
  header.writeUInt32BE(4, 12);
  const records: Buffer[] = [header];
  frames.forEach((frame, index) => {
    const rec = Buffer.alloc(24);
    rec.writeUInt32BE(frame.length, 0);
    rec.writeUInt32BE(frame.length, 4);
    rec.writeUInt32BE(24 + frame.length, 8);
    rec.writeUInt32BE(baseSeconds + index + 1, 12);
    rec.writeUInt32BE(0, 16);
    rec.writeUInt32BE(0, 20);
    records.push(rec, frame);
  });
  return Buffer.concat(records);
}

export function buildSnoopPcap(): Buffer {
  const client = ipv4(10, 0, 0, 1);
  const server = ipv4(10, 0, 0, 2);
  const dns = ipv4(8, 8, 8, 8);
  const broadcast = 'ff:ff:ff:ff:ff:ff';
  const zeroMac = '00:00:00:00:00:00';
  const arp1 = ethernetFrame('aa:aa:aa:aa:aa:01', broadcast, 0x0806, arpPayload(1, 'aa:aa:aa:aa:aa:01', client, zeroMac, server));
  const arp2 = ethernetFrame('aa:aa:aa:aa:aa:02', broadcast, 0x0806, arpPayload(2, 'aa:aa:aa:aa:aa:02', client, zeroMac, server));
  const req = Buffer.from('GET /api/v1/secret HTTP/1.1\r\nHost: snoop.example\r\n\r\n', 'ascii');
  const tcp = tcpHeader(40000, 80, 1000, 0x18);
  const reqIp = ipv4Header(6, client, server, 20 + tcp.length + req.length, 10);
  const http = ethernet(Buffer.concat([reqIp, tcp, req]));
  const health = Buffer.from('GET /health HTTP/1.1\r\nHost: snoop.example\r\n\r\n', 'ascii');
  const tcp2 = tcpHeader(40001, 80, 1100, 0x18);
  const healthIp = ipv4Header(6, client, server, 20 + tcp2.length + health.length, 11);
  const healthFrame = ethernet(Buffer.concat([healthIp, tcp2, health]));
  const query = dnsQuery(9, 'snoop.example');
  const udp = udpHeader(53000, 53, 8 + query.length);
  const dnsIp = ipv4Header(17, client, dns, 20 + udp.length + query.length, 12);
  const dnsFrame = ethernet(Buffer.concat([dnsIp, udp, query]));
  return plainSnoop([arp1, arp2, http, healthFrame, dnsFrame]);
}

export function buildProtocolsPcap(): Buffer {
  const snmpPayload = Buffer.from([0x30, 0x0b, 0x02, 0x01, 0x01, 0x04, 0x06, ...Buffer.from('public', 'ascii')]);
  const snmpUdp = udpHeader(53000, 161, 8 + snmpPayload.length);
  const snmpIp = ipv4Header(17, ipv4(10, 0, 0, 1), ipv4(10, 0, 0, 2), 20 + snmpUdp.length + snmpPayload.length, 1);
  const snmpFrame = ethernet(Buffer.concat([snmpIp, snmpUdp, snmpPayload]));

  const redisPayload = Buffer.from('*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n', 'ascii');
  const redisTcp = tcpHeader(40001, 6379, 1000, 0x18);
  const redisIp = ipv4Header(6, ipv4(10, 0, 0, 1), ipv4(10, 0, 0, 2), 20 + redisTcp.length + redisPayload.length, 2);
  const redisFrame = ethernet(Buffer.concat([redisIp, redisTcp, redisPayload]));

  const tftpReqPayload = Buffer.concat([Buffer.from([0, 1]), Buffer.from('payload.exe\x00octet\x00', 'ascii')]);
  const tftpReqUdp = udpHeader(53001, 69, 8 + tftpReqPayload.length);
  const tftpReqIp = ipv4Header(17, ipv4(10, 0, 0, 3), ipv4(10, 0, 0, 4), 20 + tftpReqUdp.length + tftpReqPayload.length, 3);
  const tftpReqFrame = ethernet(Buffer.concat([tftpReqIp, tftpReqUdp, tftpReqPayload]));

  const tftpFile = Buffer.concat([Buffer.from([0x4d, 0x5a, 0x90, 0x00]), Buffer.from('protocol payload', 'ascii')]);
  const tftpDataPayload = Buffer.concat([Buffer.from([0, 3, 0, 1]), tftpFile]);
  const tftpDataUdp = udpHeader(50000, 53001, 8 + tftpDataPayload.length);
  const tftpDataIp = ipv4Header(17, ipv4(10, 0, 0, 4), ipv4(10, 0, 0, 3), 20 + tftpDataUdp.length + tftpDataPayload.length, 4);
  const tftpDataFrame = ethernet(Buffer.concat([tftpDataIp, tftpDataUdp, tftpDataPayload]));

  return plainPcap([snmpFrame, redisFrame, tftpReqFrame, tftpDataFrame]);
}

export function buildBeaconPcap(): Buffer {
  const src = ipv4(10, 0, 0, 1);
  const dst = ipv4(203, 0, 113, 10);
  const frames: Buffer[] = [];
  for (let i = 0; i < 8; i += 1) {
    const tcp = tcpHeader(40000 + i, 8443, 1000 + i, 0x02);
    const ip = ipv4Header(6, src, dst, 20 + tcp.length, 100 + i);
    frames.push(ethernet(Buffer.concat([ip, tcp])));
  }
  return plainPcap(frames);
}
```

`web/e2e/acceptance.spec.ts`（完整文件）：

```ts
import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { buildBeaconPcap, buildCredsPcap, buildDemoPcap, buildSnoopPcap, buildDSBChaChaPcapng, buildExtendedPcap, buildFlowsPcap, buildHostsPcap, buildHTTP2Pcap, buildProtocolsPcap, buildSecurityPcap, buildTLSDecryptPcap, buildTLSHTTP1ForensicsPcap, buildTLSHTTP1GzipPcap, buildTLSPcap, HTTP2_KEYLOG, TLS_DECRYPT_KEYLOG, TLS_HTTP1_FORENSICS_KEYLOG, TLS_HTTP1_GZIP_KEYLOG } from './fixtures';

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
      page.getByRole('link', { name: label, exact: true }).click(),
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

  const iocCsv = await download('导出 IoC CSV');
  expect(iocCsv.suggestedFilename()).toMatch(/^capture-\d+-iocs\.csv$/);
  const iocCsvText = await readFile((await iocCsv.path()) as string, 'utf8');
  expect(iocCsvText).toContain('value,kind,level,score,confidence,alerts,techniques');
  expect(iocCsvText).toContain('10.0.0.1,ip');

  const assetsCsv = await download('导出资产 CSV');
  expect(assetsCsv.suggestedFilename()).toMatch(/^capture-\d+-assets\.csv$/);
  const assetsCsvText = await readFile((await assetsCsv.path()) as string, 'utf8');
  expect(assetsCsvText).toContain('ip,hostname,os_guess,country,country_code,asn,org,internal,packets,bytes,risk_score,risk_level,risk_confidence,risk_alerts,risk_techniques,macs');
  expect(assetsCsvText).toContain('10.0.0.1');

  const pcap = await download('导出 PCAP');
  expect(pcap.suggestedFilename()).toMatch(/^capture-\d+-report\.pcap$/);
  const pcapBytes = await readFile((await pcap.path()) as string);
  expect(pcapBytes.length).toBeGreaterThan(24);
});

test('switch workspace files, show throughput sparkline and open help', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'demo.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildDemoPcap(),
  });
  const demoRow = page.locator('tr', { hasText: 'demo.pcap' }).first();
  await expect(demoRow).toBeVisible();
  await expect(demoRow).toContainText('105', { timeout: 15_000 });

  await page.locator('input[type="file"]').setInputFiles({
    name: 'report.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildSecurityPcap(),
  });
  const reportRow = page.locator('tr', { hasText: 'report.pcap' }).first();
  await expect(reportRow).toBeVisible();
  await expect(reportRow).toContainText('20', { timeout: 15_000 });

  await demoRow.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);
  const demoPacketsUrl = page.url().replace('/overview', '/packets');
  await expect(page.locator('.workspace-sparkline svg polyline')).toBeVisible();
  await expect(page.locator('.workspace-sparkline-meta')).toContainText('峰值吞吐');

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('数据包', { exact: true }).click();
  await expect(page.getByText('共 105 个包')).toBeVisible();
  await expect(page).toHaveURL(/\/captures\/\d+\/packets$/);
  await page.getByRole('combobox', { name: '切换文件' }).click();
  await page.locator('.ant-select-item-option', { hasText: 'report.pcap' }).first().click();
  await expect(page.locator('.workspace-title-row h4')).toHaveText('report.pcap');
  await expect(page.getByText('共 20 个包')).toBeVisible();
  await expect(page).toHaveURL(/\/captures\/\d+\/packets$/);
  const reportPacketsUrl = page.url();
  expect(reportPacketsUrl).not.toBe(demoPacketsUrl);

  await page.locator('input[type="file"]').setInputFiles({
    name: 'switched.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildExtendedPcap(),
  });
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);
  await expect(page.locator('.workspace-title-row h4')).toHaveText('switched.pcap');
  expect(page.url()).not.toBe(reportPacketsUrl);

  await page.locator('.workspace-sidebar').getByRole('link', { name: '帮助' }).click();
  await expect(page).toHaveURL(/\/help$/);
  await expect(page.getByRole('heading', { name: '使用帮助' })).toBeVisible();
  await expect(page.locator('.ant-card-head-title', { hasText: '显示过滤器' })).toBeVisible();
  await expect(page.locator('.ant-card', { hasText: '安全检测规则' })).toContainText('ARP 欺骗嫌疑');
  await expect(page.locator('.ant-card', { hasText: '安全检测规则' })).toContainText('HTTP SQL 注入尝试');
  await expect(page.locator('.ant-card', { hasText: '安全检测规则' })).toContainText('已知恶意 TLS 指纹');
  await expect(page.locator('.ant-card', { hasText: 'API 概览' })).toContainText('/api/v1/captures/{id}/report');
  await page.getByRole('link', { name: /返回列表/ }).click();
  await expect(page).toHaveURL('/');
  await expect(page.getByRole('link', { name: '使用帮助' })).toBeVisible();
});

test('switch interface language between Chinese and English', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByText('pcap 分析平台')).toBeVisible();
  await expect(page.locator('.language-switch')).toBeVisible();

  await page.locator('.language-switch').getByText('EN', { exact: true }).click();
  await expect(page.getByText('pcap analysis platform')).toBeVisible();
  await expect(page.getByText('Click or drag pcap / pcapng / snoop files here to upload')).toBeVisible();
  await expect(page.getByRole('link', { name: 'Help' })).toBeVisible();

  await page.locator('input[type="file"]').setInputFiles({
    name: 'lang.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildExtendedPcap(),
  });
  const row = page.locator('tr', { hasText: 'lang.pcap' }).first();
  await expect(row).toBeVisible();
  await expect(row).toContainText('5', { timeout: 15_000 });
  await expect(page.getByRole('columnheader', { name: 'Name' })).toBeVisible();
  await row.getByRole('button', { name: 'Open' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  await expect(page.locator('.workspace-sidebar')).toContainText('← Back to list');
  await expect(page.locator('.workspace-sidebar')).toContainText('Help');
  await expect(page.locator('.workspace-view-switch')).toContainText('Packets');
  await expect(page.locator('.workspace-view-switch')).toContainText('Security Posture');
  await expect(page.locator('.workspace-view-switch')).toContainText('Analysis Report');
  await expect(page.locator('.workspace-meta')).toContainText('Packets:');
  await expect(page.locator('.workspace-sparkline-meta')).toContainText('Peak throughput');
  await expect(page.getByRole('combobox', { name: 'Switch file' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Upload new file' })).toBeVisible();

  await page.reload();
  await expect(page.locator('.workspace-sidebar')).toContainText('← Back to list');
  await expect(page.getByRole('combobox', { name: 'Switch file' })).toBeVisible();

  await page.locator('.language-switch').getByText('中文', { exact: true }).click();
  await expect(page.locator('.workspace-sidebar')).toContainText('← 返回列表');
  await expect(page.locator('.workspace-view-switch')).toContainText('数据包');
  await expect(page.getByRole('combobox', { name: '切换文件' })).toBeVisible();
  await expect(page.locator('.workspace-sparkline-meta')).toContainText('峰值吞吐');

  await page.locator('.workspace-sidebar').getByRole('link', { name: /返回列表/ }).click();
  await expect(page).toHaveURL('/');
  await expect(page.getByText('pcap 分析平台')).toBeVisible();
  await expect(page.getByRole('link', { name: '使用帮助' })).toBeVisible();
});

test('show analysis pages in English', async ({ page }) => {
  await page.goto('/');
  await page.locator('.language-switch').getByText('EN', { exact: true }).click();
  await expect(page.getByText('pcap analysis platform')).toBeVisible();
  await page.locator('input[type="file"]').setInputFiles({
    name: 'lang-demo.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildDemoPcap(),
  });
  const row = page.locator('tr', { hasText: 'lang-demo.pcap' }).first();
  await expect(row).toBeVisible();
  await expect(row).toContainText('105', { timeout: 15_000 });
  await row.getByRole('button', { name: 'Open' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  await expect(page.locator('.ant-card-head-title', { hasText: 'Protocol Composition' })).toBeVisible();
  await expect(page.locator('.ant-card-head-title', { hasText: 'Traffic Timeline' })).toBeVisible();
  await expect(page.locator('.ant-card-head-title', { hasText: 'Top Conversations' })).toBeVisible();
  await expect(page.locator('.ant-card-head-title', { hasText: 'Top Endpoints' })).toBeVisible();
  await expect(page.locator('.kpi-card', { hasText: 'IP endpoints' })).toBeVisible();

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('Packets', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/packets$/);
  await expect(page.getByPlaceholder('Display filter, e.g. tcp.port==443 && ip.addr==192.168.1.0/24')).toBeVisible();
  await expect(page.getByRole('button', { name: 'HTTP Request', exact: true })).toBeVisible();
  await expect(page.getByRole('columnheader', { name: /Source/ })).toBeVisible();
  await expect(page.getByText('105 packets')).toBeVisible();

  await nav.getByText('Protocol Layers', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/layers$/);
  await expect(page.locator('.ant-card-head-title', { hasText: 'Protocol Layers' })).toBeVisible();
  await expect(page.getByRole('columnheader', { name: 'Protocol Layer' })).toBeVisible();

  await nav.getByText('Conversations / Endpoints', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/conversations$/);
  await expect(page.getByRole('tab', { name: 'IPv4 Conversations' })).toBeVisible();
  await expect(page.getByRole('tab', { name: 'Service Ports' })).toBeVisible();

  await nav.getByText('Flow Analysis', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/flows$/);
  await expect(page.locator('.ant-card-head-title', { hasText: 'TCP/UDP Flows' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Follow stream' }).first()).toBeVisible();
  await expect(page.locator('.kpi-card', { hasText: 'Established' })).toBeVisible();

  await nav.getByText('Charts', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/charts$/);
  await expect(page.locator('.ant-card-head-title', { hasText: 'Protocol Throughput' })).toBeVisible();
  await expect(page.locator('.ant-card-head-title', { hasText: 'Packet Length Distribution' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Log scale' })).toBeVisible();

  await page.locator('.language-switch').getByText('中文', { exact: true }).click();
  await expect(page.locator('.ant-card-head-title', { hasText: '协议吞吐' })).toBeVisible();
  await page.locator('.language-switch').getByText('EN', { exact: true }).click();
  await expect(page.locator('.ant-card-head-title', { hasText: 'Protocol Throughput' })).toBeVisible();

  await nav.getByText('Topology', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/topology$/);
  await expect(page.locator('.ant-card-head-title', { hasText: 'Topology Graph' })).toBeVisible();
  await expect(page.getByText('Internal', { exact: true })).toBeVisible();
  await expect(page.getByText('20 nodes', { exact: true })).toBeVisible();
});

test('show hosts, report and help pages in English', async ({ page }) => {
  await page.goto('/');
  await page.locator('.language-switch').getByText('EN', { exact: true }).click();
  await page.locator('input[type="file"]').setInputFiles({
    name: 'l10n-pages.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildSecurityPcap(),
  });
  const row = page.locator('tr', { hasText: 'l10n-pages.pcap' }).first();
  await expect(row).toBeVisible();
  await expect(row.locator('td').nth(2)).toHaveText('20', { timeout: 15_000 });
  await row.getByRole('button', { name: 'Open' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('Host Inventory', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/hosts$/);
  await expect(page.locator('.ant-card-head-title', { hasText: 'Host Inventory & Forensics' })).toBeVisible();
  await expect(page.locator('.kpi-card', { hasText: 'Total hosts' })).toBeVisible();
  await expect(page.getByRole('tab', { name: 'ARP Bindings' })).toBeVisible();
  await expect(page.getByRole('columnheader', { name: 'Hostname' })).toBeVisible();
  await page.getByRole('tab', { name: 'DHCP Events' }).click();
  await expect(page.getByText('No DHCP event data')).toBeVisible();

  await nav.getByText('Analysis Report', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/report$/);
  await expect(page.locator('.ant-card-head-title', { hasText: 'Analysis Report' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Export Markdown' })).toBeVisible();
  await expect(page.getByText('Confidence').first()).toBeVisible();

  await page.locator('.workspace-sidebar').getByRole('link', { name: 'Help' }).click();
  await expect(page).toHaveURL(/\/help$/);
  await expect(page.getByRole('heading', { name: 'Help' })).toBeVisible();
  await expect(page.locator('.ant-card-head-title', { hasText: 'Quick Start' })).toBeVisible();
  await expect(page.locator('.ant-card-head-title', { hasText: 'Display Filters' })).toBeVisible();
  await expect(page.locator('.ant-card', { hasText: 'Security Detection Rules' })).toContainText('Port Scan Suspicion');
  await expect(page.locator('.ant-card', { hasText: 'Report Export Formats' })).toContainText('Export Markdown');
  await expect(page.locator('.ant-card', { hasText: 'API Overview' })).toContainText('/api/v1/captures/{id}/report');
  await page.locator('.language-switch').getByText('中文', { exact: true }).click();
  await expect(page.getByRole('heading', { name: '使用帮助' })).toBeVisible();
  await page.getByRole('link', { name: /返回列表/ }).click();
  await expect(page).toHaveURL('/');
});

test('show application layer pages in English', async ({ page }) => {
  await page.goto('/');
  await page.locator('.language-switch').getByText('EN', { exact: true }).click();
  const upload = async (name: string, buffer: Buffer, packets: string) => {
    await expect(page.locator('.upload-box')).toBeVisible();
    await page.locator('.upload-box input[type="file"]').setInputFiles({
      name,
      mimeType: 'application/vnd.tcpdump.pcap',
      buffer,
    });
    const row = page.locator('tr', { hasText: name }).first();
    await expect(row).toBeVisible();
    await expect(row.locator('td').nth(2)).toHaveText(packets, { timeout: 15_000 });
    await row.getByRole('button', { name: 'Open' }).click();
    await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);
  };

  await upload('l10n-app-demo.pcap', buildDemoPcap(105), '105');
  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('DNS Analysis', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/dns$/);
  const dnsCard = page.locator('.ant-card', { hasText: 'DNS Analysis' });
  await expect(dnsCard.locator('.ant-card-head-title', { hasText: 'DNS Analysis' })).toBeVisible();
  await expect(dnsCard).toContainText('Queries and responses are paired by ID and endpoints');
  await expect(dnsCard.locator('.kpi-grid')).toContainText('Queries');
  await expect(dnsCard.locator('.kpi-grid')).toContainText('Average latency');
  await expect(dnsCard.getByRole('columnheader', { name: 'Domain' })).toBeVisible();
  await expect(dnsCard.getByRole('columnheader', { name: 'Answers' })).toBeVisible();
  await expect(dnsCard.getByRole('columnheader', { name: 'Result' })).toBeVisible();
  await expect(dnsCard.getByText('35 total')).toBeVisible();
  await expect(dnsCard.locator('.packet-table')).toContainText('example.com');
  await expect(dnsCard.locator('.packet-table')).toContainText('Unanswered');
  await dnsCard.locator('.packet-table tbody tr.ant-table-row').first().click();
  await expect(page).toHaveURL(/\/packets\?filter=/);

  await nav.getByText('HTTP Transactions', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/http$/);
  const httpCard = page.locator('.ant-card', { hasText: 'HTTP Transactions' });
  await expect(httpCard.locator('.ant-card-head-title', { hasText: 'HTTP Transactions' })).toBeVisible();
  await expect(httpCard.locator('.kpi-grid')).toContainText('Requests');
  await expect(httpCard.locator('.kpi-grid')).toContainText('Average duration');
  await expect(httpCard.getByRole('columnheader', { name: 'Method' })).toBeVisible();
  await expect(httpCard.getByRole('columnheader', { name: 'Response Body' })).toBeVisible();
  await expect(httpCard.getByText('35 total')).toBeVisible();
  await expect(httpCard.locator('.packet-table')).toContainText('GET');
  await expect(httpCard.locator('.packet-table')).toContainText('Incomplete');
  await expect(page.locator('.ant-card-head-title', { hasText: 'HTTP/2 Transactions' })).toBeVisible();
  await expect(page.getByText('No HTTP/2 transaction data')).toBeVisible();

  await page.locator('.workspace-sidebar').getByRole('link', { name: /Back to list/ }).click();
  await expect(page).toHaveURL('/');
  await upload('l10n-app-tls.pcap', buildTLSPcap(), '2');
  const appNav = page.locator('.workspace-view-switch');
  await appNav.getByText('TLS / Certificates', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/tls$/);
  const tlsCard = page.locator('.ant-card', { hasText: 'TLS Analysis' });
  await expect(tlsCard.locator('.ant-card-head-title', { hasText: 'TLS Analysis' })).toBeVisible();
  await expect(tlsCard.locator('.kpi-grid')).toContainText('Matched handshakes');
  await expect(tlsCard.locator('.kpi-grid')).toContainText('Total certificates');
  await expect(tlsCard.locator('.kpi-grid')).toContainText('Self-signed certificates');
  await expect(tlsCard.getByRole('columnheader', { name: 'Cipher Suite' })).toBeVisible();
  await expect(tlsCard.locator('.packet-table')).toContainText('example.com');
  await expect(tlsCard.locator('.packet-table')).toContainText('Matched');
  await expect(tlsCard.getByText('1 total')).toBeVisible();
  const certCard = page.locator('.ant-card', { hasText: 'Certificates' }).filter({ has: page.locator('.ant-card-head-title', { hasText: 'Certificates' }) });
  await expect(certCard.locator('.ant-card-head-title', { hasText: 'Certificates' })).toBeVisible();
  await expect(certCard.getByRole('columnheader', { name: 'Serial Number' })).toBeVisible();
  await expect(certCard.locator('.packet-table')).toContainText('example.com');
  await expect(certCard.locator('.packet-table')).toContainText('Self-signed');
  await expect(certCard.getByRole('link', { name: 'Download' })).toBeVisible();
  await expect(certCard.getByText('1 certificates')).toBeVisible();

  await page.locator('.workspace-sidebar').getByRole('link', { name: /Back to list/ }).click();
  await expect(page).toHaveURL('/');
  await upload('l10n-app-creds.pcap', buildCredsPcap(), '4');
  await appNav.getByText('Credentials', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/credentials$/);
  const credCard = page.locator('.ant-card', { hasText: 'Plaintext Credentials' });
  await expect(credCard.locator('.ant-card-head-title', { hasText: 'Plaintext Credentials' })).toBeVisible();
  await expect(credCard.locator('.kpi-grid')).toContainText('Total credentials');
  await expect(credCard.locator('.kpi-grid')).toContainText('With password');
  await expect(credCard.locator('.kpi-grid')).toContainText('With token');
  await expect(credCard.getByRole('columnheader', { name: 'Source' })).toBeVisible();
  await expect(credCard.getByRole('columnheader', { name: 'Username' })).toBeVisible();
  await expect(credCard.locator('.packet-table')).toContainText('HTTP Form');
  await expect(credCard.locator('.packet-table')).toContainText('HTTP Bearer');
  await expect(credCard.locator('.packet-table')).toContainText('FTP');
  await expect(credCard.getByText('6 total')).toBeVisible();

  await appNav.getByText('Extracted Files', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/files$/);
  const fileCard = page.locator('.ant-card', { hasText: 'Extracted Files' });
  await expect(fileCard.locator('.ant-card-head-title', { hasText: 'Extracted Files' })).toBeVisible();
  await expect(fileCard.locator('.kpi-grid')).toContainText('Total files');
  await expect(fileCard.locator('.kpi-grid')).toContainText('Total size');
  await expect(fileCard.getByRole('columnheader', { name: 'Filename' })).toBeVisible();
  await expect(fileCard.getByRole('columnheader', { name: 'Content Type' })).toBeVisible();
  await expect(fileCard.getByRole('columnheader', { name: 'Magic Bytes' })).toBeVisible();
  await expect(fileCard.locator('.packet-table')).toContainText('secret.txt');
  await expect(fileCard.locator('.packet-table')).toContainText('text/plain');
  await expect(fileCard.getByRole('link', { name: 'Download' })).toBeVisible();
  await expect(fileCard.getByText('1 total')).toBeVisible();
});

test('show security page in English and verify full-site language coverage', async ({ page }) => {
  await page.goto('/');
  await page.locator('.language-switch').getByText('EN', { exact: true }).click();
  await expect(page.getByText('pcap analysis platform')).toBeVisible();
  await page.locator('input[type="file"]').setInputFiles({
    name: 'l10n-site.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildSecurityPcap(),
  });
  const row = page.locator('tr', { hasText: 'l10n-site.pcap' }).first();
  await expect(row).toBeVisible();
  await expect(row.locator('td').nth(2)).toHaveText('20', { timeout: 15_000 });
  await row.getByRole('button', { name: 'Open' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('Security Posture', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/security$/);
  const card = page.locator('.ant-card', { hasText: 'Security Analysis & Posture' });
  await expect(card.locator('.ant-card-head-title', { hasText: 'Security Analysis & Posture' })).toBeVisible();
  await expect(card).toContainText('Evaluates host and application-layer facts with built-in detection rules');
  await expect(card.locator('.kpi-grid')).toContainText('Total alerts');
  await expect(card.locator('.kpi-grid')).toContainText('Asset risk');
  await expect(card.locator('.kpi-grid')).toContainText('Threat indicators');
  await expect(card.locator('.kpi-grid')).toContainText('Suppressed');
  await expect(card.locator('.kill-chain-strip')).toContainText('Reconnaissance');
  await expect(card.locator('.kill-chain-strip')).toContainText('Credential Access');
  await expect(card.getByRole('tab', { name: 'Alert Queue' })).toBeVisible();
  await expect(card.getByRole('tab', { name: 'Asset Risk Ranking' })).toBeVisible();
  await expect(card.getByRole('tab', { name: 'IoC Indicators' })).toBeVisible();
  await expect(card.getByRole('tab', { name: 'Cases' })).toBeVisible();
  await expect(card.getByRole('tab', { name: 'Suppression Rules' })).toBeVisible();
  await expect(card.getByRole('tab', { name: 'Audit Log' })).toBeVisible();

  let panel = card.getByRole('tabpanel');
  let rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(9);
  await expect(rows.filter({ hasText: 'arp_spoof' })).toContainText('Critical');
  await expect(rows.filter({ hasText: 'arp_spoof' })).toContainText('Pending');
  await expect(rows.filter({ hasText: 'arp_spoof' })).toContainText('Credential Access');
  await expect(rows.filter({ hasText: 'port_scan' })).toContainText('High');
  await expect(rows.filter({ hasText: 'port_scan' })).toContainText('Reconnaissance');
  await expect(panel.getByRole('columnheader', { name: 'Severity' })).toBeVisible();
  await expect(panel.getByRole('columnheader', { name: 'Triage Status' })).toBeVisible();
  await expect(panel.getByRole('columnheader', { name: 'Kill Chain Stage' })).toBeVisible();
  await expect(panel.getByRole('columnheader', { name: 'Evidence Packet' })).toBeVisible();
  await expect(panel.getByRole('columnheader', { name: 'First Seen' })).toBeVisible();

  const filters = card.locator('.security-filters');
  await filters.locator('.ant-select').nth(0).click();
  await expect(page.locator('.ant-select-item-option', { hasText: 'All severities' })).toBeVisible();
  await expect(page.locator('.ant-select-item-option', { hasText: 'Critical' })).toBeVisible();
  await page.locator('.ant-select-item-option', { hasText: 'All severities' }).click();
  await filters.locator('.ant-select').nth(1).click();
  await expect(page.locator('.ant-select-item-option', { hasText: 'All categories' })).toBeVisible();
  await expect(page.locator('.ant-select-item-option', { hasText: 'Reconnaissance' })).toBeVisible();
  await page.locator('.ant-select-item-option', { hasText: 'All categories' }).click();

  await rows.filter({ hasText: 'arp_spoof' }).getByRole('button', { name: 'Triage' }).click();
  const drawer = page.getByRole('dialog');
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText('Triage Alert:');
  await expect(drawer).toContainText('Triage Status');
  await expect(drawer.getByPlaceholder('Triage note (optional)')).toBeVisible();
  await expect(drawer).toContainText('Rule ARP Spoofing Suspicion');
  await expect(drawer).toContainText('Evidence packet #');
  await drawer.locator('.ant-select').click();
  await expect(page.locator('.ant-select-item-option', { hasText: 'Pending' })).toBeVisible();
  await expect(page.locator('.ant-select-item-option', { hasText: 'Confirmed' })).toBeVisible();
  await page.locator('.ant-select-item-option', { hasText: 'Pending' }).click();
  await drawer.getByRole('button', { name: 'Cancel' }).click();
  await expect(drawer).toHaveCount(0);

  await page.locator('.language-switch').getByText('中文', { exact: true }).click();
  await expect(page.locator('.ant-card-head-title', { hasText: '安全分析与态势研判' })).toBeVisible();
  await expect(page.getByRole('tab', { name: '告警队列' })).toBeVisible();
  await expect(page.locator('.kpi-grid')).toContainText('告警总数');
  panel = page.getByRole('tabpanel');
  rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(9);
  await page.locator('.security-filters .ant-select').nth(0).click();
  await page.locator('.ant-select-item-option', { hasText: '严重' }).click();
  await expect(rows).toHaveCount(1);
  await page.locator('.language-switch').getByText('EN', { exact: true }).click();
  await expect(page.locator('.ant-card-head-title', { hasText: 'Security Analysis & Posture' })).toBeVisible();
  await expect(page.getByRole('tab', { name: 'Alert Queue' })).toBeVisible();
  await expect(rows).toHaveCount(1);
  await card.getByRole('tab', { name: 'Cases' }).click();
  panel = card.getByRole('tabpanel');
  await panel.locator('.case-form .ant-select').click();
  await expect(page.locator('.ant-select-item-option', { hasText: 'High 端口扫描嫌疑 (port_scan)' })).toBeVisible();
  await page.keyboard.press('Escape');
  await card.getByRole('tab', { name: 'Alert Queue' }).click();
  panel = card.getByRole('tabpanel');
  rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await filters.locator('.ant-select').nth(0).click();
  await page.locator('.ant-select-item-option', { hasText: 'All severities' }).click();
  await expect(rows).toHaveCount(9);

  await card.getByRole('tab', { name: 'Asset Risk Ranking' }).click();
  panel = card.getByRole('tabpanel');
  await expect(panel.getByRole('columnheader', { name: 'Asset' })).toBeVisible();
  await expect(panel.getByRole('columnheader', { name: 'Risk Score' })).toBeVisible();
  await expect(panel.getByRole('columnheader', { name: 'Matched Signals' })).toBeVisible();
  await expect(panel.locator('.packet-table')).toContainText('10.0.0.1');
  await expect(panel.locator('.packet-table')).toContainText('MAC');

  await card.getByRole('tab', { name: 'IoC Indicators' }).click();
  panel = card.getByRole('tabpanel');
  await expect(panel.getByRole('columnheader', { name: 'Indicator' })).toBeVisible();
  await expect(panel.getByRole('columnheader', { name: 'Score' })).toBeVisible();
  await expect(panel.locator('.packet-table')).toContainText('payload.exe');
  await expect(panel.locator('.packet-table')).toContainText('File');

  await card.getByRole('tab', { name: 'Cases' }).click();
  panel = card.getByRole('tabpanel');
  await expect(panel.getByText('No cases')).toBeVisible();
  const caseForm = panel.locator('.case-form');
  await expect(caseForm.getByPlaceholder('Case title')).toBeVisible();
  await expect(caseForm.getByPlaceholder('Case note (optional)')).toBeVisible();
  await expect(caseForm.getByText('Select linked alerts')).toBeVisible();
  await expect(caseForm.getByRole('button', { name: 'Create Case' })).toBeVisible();

  await card.getByRole('tab', { name: 'Suppression Rules' }).click();
  panel = card.getByRole('tabpanel');
  await expect(panel.getByText('No suppression rules')).toBeVisible();
  const form = panel.locator('.suppression-form');
  await expect(form.getByPlaceholder('Entity value to match (leave empty to suppress the whole rule)')).toBeVisible();
  await expect(form.getByPlaceholder('Suppression note (optional)')).toBeVisible();
  await expect(form.getByRole('button', { name: 'Add Suppression' })).toBeVisible();
  await form.locator('.ant-select').click();
  await expect(page.locator('.ant-select-item-option', { hasText: 'Port Scan Suspicion' })).toBeVisible();
  await page.locator('.ant-select-item-option', { hasText: 'Port Scan Suspicion' }).click();

  await card.getByRole('tab', { name: 'Audit Log' }).click();
  panel = card.getByRole('tabpanel');
  await expect(panel.getByText('No audit events')).toBeVisible();

  await expect(page.locator('.workspace-sidebar')).toContainText('← Back to list');
  await nav.getByRole('link', { name: 'Overview', exact: true }).click();
  await expect(page).toHaveURL(/\/overview$/);
  await expect(page.locator('.ant-card-head-title', { hasText: 'Protocol Composition' })).toBeVisible();

  await nav.getByRole('link', { name: 'Packets', exact: true }).click();
  await expect(page).toHaveURL(/\/packets$/);
  await expect(page.getByPlaceholder('Display filter, e.g. tcp.port==443 && ip.addr==192.168.1.0/24')).toBeVisible();
  await expect(page.getByRole('columnheader', { name: 'Protocol' })).toBeVisible();

  for (const [label, path, title] of [
    ['Protocol Layers', /\/layers$/, 'Protocol Layers'],
    ['Conversations / Endpoints', /\/conversations$/, 'Conversations / Endpoints'],
    ['Flow Analysis', /\/flows$/, 'TCP/UDP Flows'],
    ['Charts', /\/charts$/, 'Protocol Throughput'],
    ['Topology', /\/topology$/, 'Topology Graph'],
    ['DNS Analysis', /\/app\/dns$/, 'DNS Analysis'],
    ['HTTP Transactions', /\/app\/http$/, 'HTTP Transactions'],
    ['TLS / Certificates', /\/app\/tls$/, 'TLS Analysis'],
    ['Credentials', /\/app\/credentials$/, 'Plaintext Credentials'],
    ['Extracted Files', /\/app\/files$/, 'Extracted Files'],
    ['Host Inventory', /\/hosts$/, 'Host Inventory & Forensics'],
    ['Threat Intel', /\/intel$/, 'Threat Intelligence'],
    ['Analysis Report', /\/report$/, 'Analysis Report'],
  ] as const) {
    await nav.getByRole('link', { name: label, exact: true }).click();
    await expect(page).toHaveURL(path);
    await expect(page.locator('.ant-card-head-title', { hasText: title }).first()).toBeVisible();
  }

  await page.locator('.workspace-sidebar').getByRole('link', { name: 'Help' }).click();
  await expect(page).toHaveURL(/\/help$/);
  await expect(page.getByRole('heading', { name: 'Help' })).toBeVisible();
});

test('decrypt TLS traffic with an imported keylog', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'tlsdec.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildTLSDecryptPcap(),
  });
  const row = page.locator('tr', { hasText: 'tlsdec.pcap' }).first();
  await expect(row).toBeVisible();
  await expect(row.locator('td').nth(2)).toHaveText('2', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('TLS / 证书', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/tls$/);
  const decryptCard = page.locator('.ant-card', { hasText: 'TLS 解密' });
  await expect(decryptCard.locator('.ant-card-head-title', { hasText: 'TLS 解密' })).toBeVisible();
  await expect(decryptCard).toContainText('尚未导入 TLS 密钥');
  await expect(decryptCard.locator('.packet-table')).toContainText('无密钥');

  await decryptCard.getByRole('button', { name: '导入密钥' }).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toContainText('导入 TLS 密钥');
  await dialog.getByLabel('选择密钥日志文件').setInputFiles({
    name: 'sslkeylog.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from(TLS_DECRYPT_KEYLOG, 'utf8'),
  });
  await dialog.getByRole('button', { name: '导入', exact: true }).click();
  await expect(page.locator('.ant-message')).toContainText('已导入 1 条有效密钥');
  await expect(dialog).toHaveCount(0);
  await expect(decryptCard).toContainText('已导入 1 条密钥');
  await expect(decryptCard.locator('.kpi-grid')).toContainText('已解密会话');
  await expect(decryptCard.locator('.kpi-grid')).toContainText('明文字节');
  await expect(decryptCard.locator('.packet-table')).toContainText('已解密');
  await expect(decryptCard.locator('.packet-table')).toContainText('HTTP/1.1');
  await expect(decryptCard.locator('.packet-table')).toContainText('GET /secret');
  await expect(decryptCard.locator('.packet-table')).toContainText('hello from tls');

  await decryptCard.getByRole('button', { name: '清除密钥' }).click();
  await page.locator('.ant-popconfirm').getByRole('button', { name: '清除' }).click();
  await expect(decryptCard).toContainText('尚未导入 TLS 密钥');
  await expect(decryptCard.locator('.packet-table')).toContainText('无密钥');
  await expect(decryptCard.locator('.packet-table')).not.toContainText('已解密');
});

test('reconstruct HTTP/2 plaintext and TLS-decrypted transactions', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'h2.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildHTTP2Pcap(),
  });
  const row = page.locator('tr', { hasText: 'h2.pcap' }).first();
  await expect(row).toBeVisible();
  await expect(row.locator('td').nth(2)).toHaveText('4', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('HTTP 事务', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/http$/);
  const h2Card = page.locator('.ant-card').filter({ has: page.locator('.ant-card-head-title', { hasText: 'HTTP/2 事务' }) });
  await expect(h2Card.locator('.ant-card-head-title')).toBeVisible();
  await expect(h2Card.locator('.kpi-grid')).toContainText('未完成');
  await expect(h2Card.locator('.kpi-grid')).toContainText('已解密');
  await expect(h2Card.locator('.kpi-grid')).toContainText('明文');
  const h2Rows = h2Card.locator('.packet-table tbody tr.ant-table-row');
  await expect(h2Rows).toHaveCount(1);
  await expect(h2Card.locator('.packet-table')).toContainText('h2c');
  await expect(h2Card.locator('.packet-table')).toContainText('POST');
  await expect(h2Card.locator('.packet-table')).toContainText('/submit');
  await expect(h2Card.locator('.packet-table')).toContainText('plain-ok');
  await expect(h2Card.locator('.packet-table')).toContainText('abc');
  await expect(h2Card.locator('.packet-table')).not.toContainText('/secure');

  await nav.getByText('TLS / 证书', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/tls$/);
  const decryptCard = page.locator('.ant-card', { hasText: 'TLS 解密' });
  await decryptCard.getByRole('button', { name: '导入密钥' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('选择密钥日志文件').setInputFiles({
    name: 'h2keys.log',
    mimeType: 'text/plain',
    buffer: Buffer.from(HTTP2_KEYLOG, 'utf8'),
  });
  await dialog.getByRole('button', { name: '导入', exact: true }).click();
  await expect(page.locator('.ant-message')).toContainText('已导入 1 条有效密钥');
  await expect(dialog).toHaveCount(0);

  await nav.getByText('HTTP 事务', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/http$/);
  await expect(h2Rows).toHaveCount(2);
  await expect(h2Card.locator('.packet-table')).toContainText('TLS');
  await expect(h2Card.locator('.packet-table')).toContainText('GET');
  await expect(h2Card.locator('.packet-table')).toContainText('/secure');
  await expect(h2Card.locator('.packet-table')).toContainText('example.com');
  await expect(h2Card.locator('.packet-table')).toContainText('secure-ok');
  await expect(h2Card.locator('.packet-table')).toContainText('h2c');
  await expect(h2Card.locator('.packet-table')).toContainText('匹配');
});

test('decrypt ChaCha20-Poly1305 traffic with pcapng DSB keys', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'dsb.pcapng',
    mimeType: 'application/octet-stream',
    buffer: buildDSBChaChaPcapng(),
  });
  const row = page.locator('tr', { hasText: 'dsb.pcapng' }).first();
  await expect(row).toBeVisible();
  await expect(row.locator('td').nth(2)).toHaveText('2', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('TLS / 证书', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/tls$/);
  const decryptCard = page.locator('.ant-card', { hasText: 'TLS 解密' });
  await expect(decryptCard).toContainText('已导入 1 条密钥');
  await expect(decryptCard.locator('.kpi-grid')).toContainText('已解密会话');
  await expect(decryptCard.locator('.packet-table')).toContainText('已解密');
  await expect(decryptCard.locator('.packet-table')).toContainText('0xcca9');
  await expect(decryptCard.locator('.packet-table')).toContainText('TLS 1.2');
  await expect(decryptCard.locator('.packet-table')).toContainText('GET /dsb');
  await expect(decryptCard.locator('.packet-table')).toContainText('hello from dsb');

  await decryptCard.getByRole('button', { name: '清除密钥' }).click();
  await page.locator('.ant-popconfirm').getByRole('button', { name: '清除' }).click();
  await expect(decryptCard).toContainText('尚未导入 TLS 密钥');
  await expect(decryptCard.locator('.packet-table')).toContainText('无密钥');
});

test('reconstruct decrypted HTTP/1.1 transactions with gzip preview', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'tlsgzip.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildTLSHTTP1GzipPcap(),
  });
  const row = page.locator('tr', { hasText: 'tlsgzip.pcap' }).first();
  await expect(row).toBeVisible();
  await expect(row.locator('td').nth(2)).toHaveText('2', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('TLS / 证书', { exact: true }).click();
  const decryptCard = page.locator('.ant-card', { hasText: 'TLS 解密' });
  await decryptCard.getByRole('button', { name: '导入密钥' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('选择密钥日志文件').setInputFiles({
    name: 'gzipkeys.log',
    mimeType: 'text/plain',
    buffer: Buffer.from(TLS_HTTP1_GZIP_KEYLOG, 'utf8'),
  });
  await dialog.getByRole('button', { name: '导入', exact: true }).click();
  await expect(page.locator('.ant-message')).toContainText('已导入 1 条有效密钥');
  await expect(dialog).toHaveCount(0);

  await nav.getByText('HTTP 事务', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/http$/);
  const httpCard = page.locator('.ant-card').filter({ has: page.locator('.ant-card-head-title', { hasText: 'HTTP 事务' }).filter({ hasNotText: 'HTTP/2' }) });
  const rows = httpCard.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(1);
  await expect(httpCard.locator('.packet-table')).toContainText('TLS');
  await expect(httpCard.locator('.packet-table')).toContainText('GET');
  await expect(httpCard.locator('.packet-table')).toContainText('/gzip');
  await expect(httpCard.locator('.packet-table')).toContainText('gzip response preview body');
  await expect(httpCard.locator('.kpi-grid')).toContainText('匹配');
});

test('reanalyze decrypted TLS credentials, files and alerts', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'decforensics.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildTLSHTTP1ForensicsPcap(),
  });
  const row = page.locator('tr', { hasText: 'decforensics.pcap' }).first();
  await expect(row).toBeVisible();
  await expect(row.locator('td').nth(2)).toHaveText('2', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('TLS / 证书', { exact: true }).click();
  const decryptCard = page.locator('.ant-card', { hasText: 'TLS 解密' });
  await decryptCard.getByRole('button', { name: '导入密钥' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('选择密钥日志文件').setInputFiles({
    name: 'forensics.log',
    mimeType: 'text/plain',
    buffer: Buffer.from(TLS_HTTP1_FORENSICS_KEYLOG, 'utf8'),
  });
  await dialog.getByRole('button', { name: '导入', exact: true }).click();
  await expect(page.locator('.ant-message')).toContainText('已导入 1 条有效密钥');
  await expect(dialog).toHaveCount(0);

  await nav.getByText('明文凭据', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/credentials$/);
  const credCard = page.locator('.ant-card', { hasText: '明文凭据' });
  const credRows = credCard.locator('.packet-table tbody tr.ant-table-row');
  await expect(credRows).toHaveCount(6);
  await expect(credCard.locator('.packet-table')).toContainText('HTTP API Key');
  await expect(credCard.locator('.packet-table')).toContainText('ak-123456');
  await expect(credCard.locator('.packet-table')).toContainText('HTTP JSON');
  await expect(credCard.locator('.packet-table')).toContainText('bob');
  await expect(credCard.locator('.packet-table')).toContainText('pw123');
  await expect(credCard.locator('.packet-table')).toContainText('HTTP 敏感参数');
  await expect(credCard.locator('.packet-table')).toContainText('refresh-123456');
  await expect(credCard.locator('.packet-table')).toContainText('JWT Token');
  await expect(credCard.locator('.packet-table')).toContainText('HTTP Set-Cookie');
  await expect(credCard.locator('.packet-table')).toContainText('已解密');

  await nav.getByText('提取的文件', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/files$/);
  const fileCard = page.locator('.ant-card', { hasText: '提取的文件' });
  const fileRows = fileCard.locator('.packet-table tbody tr.ant-table-row');
  await expect(fileRows).toHaveCount(1);
  await expect(fileCard.locator('.packet-table')).toContainText('payload.exe');
  await expect(fileCard.locator('.packet-table')).toContainText('已解密');
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    fileCard.getByRole('link', { name: '下载' }).click(),
  ]);
  const bytes = await readFile((await download.path()) as string);
  expect(bytes.includes(Buffer.from('decrypted payload'))).toBe(true);

  await nav.getByText('态势研判', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/security$/);
  const secCard = page.locator('.ant-card', { hasText: '安全分析与态势研判' });
  await expect(secCard).toContainText('TLS 解密凭据');
  await expect(secCard).toContainText('可疑文件传输');
});

test('extract protocol credentials and TFTP files', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'protocols.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildProtocolsPcap(),
  });
  const row = page.locator('tr', { hasText: 'protocols.pcap' }).first();
  await expect(row).toBeVisible();
  await expect(row.locator('td').nth(2)).toHaveText('4', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('明文凭据', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/credentials$/);
  const credCard = page.locator('.ant-card', { hasText: '明文凭据' });
  const credRows = credCard.locator('.packet-table tbody tr.ant-table-row');
  await expect(credRows).toHaveCount(2);
  await expect(credCard.locator('.packet-table')).toContainText('Redis');
  await expect(credCard.locator('.packet-table')).toContainText('(default)');
  await expect(credCard.locator('.packet-table')).toContainText('secret');
  await expect(credCard.locator('.packet-table')).toContainText('SNMP');
  await expect(credCard.locator('.packet-table')).toContainText('(community)');
  await expect(credCard.locator('.packet-table')).toContainText('public');

  await nav.getByText('提取的文件', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/files$/);
  const fileCard = page.locator('.ant-card', { hasText: '提取的文件' });
  const fileRows = fileCard.locator('.packet-table tbody tr.ant-table-row');
  await expect(fileRows).toHaveCount(1);
  await expect(fileCard.locator('.packet-table')).toContainText('payload.exe');
  await expect(fileCard.locator('.packet-table')).toContainText('tftp');
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    fileCard.getByRole('link', { name: '下载' }).click(),
  ]);
  const bytes = await readFile((await download.path()) as string);
  expect(bytes.includes(Buffer.from('protocol payload'))).toBe(true);

  await nav.getByText('态势研判', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/security$/);
  const secCard = page.locator('.ant-card', { hasText: '安全分析与态势研判' });
  await expect(secCard).toContainText('可疑文件传输');
});

test('score indicators with local IoC, allowlist and GeoIP', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'intel.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildDemoPcap(3),
  });
  const captureRow = page.locator('tr', { hasText: 'intel.pcap' }).first();
  await expect(captureRow).toBeVisible();
  await expect(captureRow.locator('td').nth(2)).toHaveText('3', { timeout: 15_000 });
  await captureRow.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('威胁情报', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/intel$/);
  const card = page.locator('.ant-card', { hasText: '威胁情报' });
  await expect(card.locator('.ant-card-head-title', { hasText: '威胁情报' })).toBeVisible();

  const importLibrary = async (button: string, text: string) => {
    await card.getByRole('button', { name: button }).click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await dialog.locator('.ant-select').click();
    await page.locator('.ant-select-item-option', { hasText: '替换' }).click();
    await dialog.locator('textarea').fill(text);
    await dialog.getByRole('button', { name: '导入', exact: true }).click();
    await expect(dialog).toHaveCount(0);
  };

  await importLibrary('导入 GeoIP', '8.8.8.0/24,United States,US,AS15169,Google LLC');
  await importLibrary('导入 IoC 库', 'example.com');
  await importLibrary('导入白名单', '10.0.0.1');

  const rows = card.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(6);
  const geoRow = rows.filter({ hasText: '8.8.8.8' });
  await expect(geoRow).toContainText('United States');
  await expect(geoRow).toContainText('AS15169');
  await expect(geoRow).toContainText('Google LLC');
  await expect(rows.filter({ hasText: 'example.com' }).first()).toContainText('严重');
  await expect(rows.filter({ hasText: '10.0.0.1' })).toContainText('白名单');
  await expect(card.locator('.kpi-grid')).toContainText('指标总数');

  await nav.getByText('主机清单', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/hosts$/);
  const hostCard = page.locator('.ant-card', { hasText: '主机清单与取证' });
  await expect(hostCard.locator('.packet-table')).toContainText('United States');
  await expect(hostCard.locator('.packet-table')).toContainText('AS15169');
});

test('read snoop captures, filter with regex and export CSV reports', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'snoop-demo.snoop',
    mimeType: 'application/x-snoop',
    buffer: buildSnoopPcap(),
  });
  const row = page.locator('tr', { hasText: 'snoop-demo.snoop' }).first();
  await expect(row).toBeVisible();
  await expect(row.locator('td').nth(2)).toHaveText('5', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('数据包', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/packets$/);
  await expect(page.getByText('共 5 个包')).toBeVisible();
  const filterInput = page.getByPlaceholder('显示过滤器，例如 tcp.port==443 && ip.addr==192.168.1.0/24');
  await filterInput.fill('http.request.uri matches "^/api/v1/"');
  await filterInput.press('Enter');
  await expect.poll(() => new URL(page.url()).searchParams.get('filter')).toBe('http.request.uri matches "^/api/v1/"');
  await expect(page.getByText('共 1 个包')).toBeVisible();
  await expect(page.locator('.packet-table')).toContainText('/api/v1/secret');

  await nav.getByText('分析报告', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/report$/);
  const download = async (label: string) => {
    const [item] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('link', { name: label, exact: true }).click(),
    ]);
    return item;
  };

  const iocCsv = await download('导出 IoC CSV');
  expect(iocCsv.suggestedFilename()).toMatch(/^capture-\d+-iocs\.csv$/);
  const iocCsvText = await readFile((await iocCsv.path()) as string, 'utf8');
  expect(iocCsvText).toContain('value,kind,level,score,confidence,alerts,techniques');
  expect(iocCsvText).toContain('10.0.0.1,ip');

  const assetsCsv = await download('导出资产 CSV');
  expect(assetsCsv.suggestedFilename()).toMatch(/^capture-\d+-assets\.csv$/);
  const assetsCsvText = await readFile((await assetsCsv.path()) as string, 'utf8');
  expect(assetsCsvText).toContain('ip,hostname,os_guess,country,country_code,asn,org,internal,packets,bytes,risk_score,risk_level,risk_confidence,risk_alerts,risk_techniques,macs');
  expect(assetsCsvText).toContain('10.0.0.1');
});

test('detect periodic beacon behavior', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'beacon.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildBeaconPcap(),
  });
  const row = page.locator('tr', { hasText: 'beacon.pcap' }).first();
  await expect(row).toBeVisible();
  await expect(row.locator('td').nth(2)).toHaveText('8', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('态势研判', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/security$/);
  const card = page.locator('.ant-card', { hasText: '安全分析与态势研判' });
  const rows = card.getByRole('tabpanel').locator('.packet-table tbody tr.ant-table-row');
  const beacon = rows.filter({ hasText: '周期性信标回连' });
  await expect(beacon).toHaveCount(1);
  await expect(beacon).toContainText('高危');
  await expect(beacon).toContainText('T1071');
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && npx vitest run src/lib/securityWorkflow.test.ts src/i18n/messages.test.ts`

Expected: FAIL（规则仍 42 条、缺少新标签）。

- [ ] **Step 3: 编写实现**

`web/src/lib/security.ts`（完整文件）：

```ts
import type { SecurityAlert, SecuritySummary } from '../api/types';
import { translate } from '../i18n/messages';
import type { Lang, MessageKey } from '../i18n/messages';

export interface SecurityOption {
  value: string;
  label: string;
}

const SEVERITY_KEYS: Record<string, MessageKey> = {
  critical: 'security.severity.critical',
  high: 'security.severity.high',
  medium: 'security.severity.medium',
  low: 'security.severity.low',
  info: 'security.severity.info',
};

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const SEVERITY_COLORS: Record<string, string> = {
  critical: 'magenta',
  high: 'red',
  medium: 'orange',
  low: 'blue',
  info: 'default',
};

const CATEGORY_KEYS: Record<string, MessageKey> = {
  recon: 'security.category.recon',
  credential: 'security.category.credential',
  c2: 'security.category.c2',
  tls: 'security.category.tls',
  file: 'security.category.file',
  exfiltration: 'security.category.exfiltration',
};

const CATEGORY_ORDER = ['recon', 'credential', 'c2', 'tls', 'file', 'exfiltration'];
const CATEGORY_COLORS: Record<string, string> = {
  recon: 'blue',
  credential: 'orange',
  c2: 'red',
  tls: 'purple',
  file: 'gold',
  exfiltration: 'volcano',
};

const KILL_CHAIN_KEYS: Record<string, MessageKey> = {
  reconnaissance: 'security.killchain.reconnaissance',
  delivery: 'security.killchain.delivery',
  'credential-access': 'security.killchain.credential-access',
  'command-and-control': 'security.killchain.command-and-control',
  exfiltration: 'security.killchain.exfiltration',
  'defense-evasion': 'security.killchain.defense-evasion',
};

const TRIAGE_KEYS: Record<string, MessageKey> = {
  pending: 'security.triage.pending',
  investigating: 'security.triage.investigating',
  confirmed: 'security.triage.confirmed',
  dismissed: 'security.triage.dismissed',
  escalated: 'security.triage.escalated',
};

const TRIAGE_ORDER = ['pending', 'investigating', 'confirmed', 'dismissed', 'escalated'];
const TRIAGE_COLORS: Record<string, string> = {
  pending: 'default',
  investigating: 'processing',
  confirmed: 'success',
  dismissed: 'default',
  escalated: 'warning',
};

const RULE_KEYS: Record<string, MessageKey> = {
  port_scan: 'security.rule.port_scan',
  suspicious_port: 'security.rule.suspicious_port',
  arp_spoof: 'security.rule.arp_spoof',
  cleartext_credentials: 'security.rule.cleartext_credentials',
  dns_tunnel: 'security.rule.dns_tunnel',
  dga_domain: 'security.rule.dga_domain',
  weak_tls: 'security.rule.weak_tls',
  suspicious_cert: 'security.rule.suspicious_cert',
  suspicious_file: 'security.rule.suspicious_file',
  icmp_sweep: 'security.rule.icmp_sweep',
  weak_cipher: 'security.rule.weak_cipher',
  large_transfer: 'security.rule.large_transfer',
  tcp_syn_flood: 'security.rule.tcp_syn_flood',
  tcp_rst_flood: 'security.rule.tcp_rst_flood',
  tcp_retransmission_burst: 'security.rule.tcp_retransmission_burst',
  tcp_dup_ack_burst: 'security.rule.tcp_dup_ack_burst',
  tcp_zero_window: 'security.rule.tcp_zero_window',
  tcp_gap_burst: 'security.rule.tcp_gap_burst',
  malformed_packet: 'security.rule.malformed_packet',
  icmp_flood: 'security.rule.icmp_flood',
  dns_nxdomain_burst: 'security.rule.dns_nxdomain_burst',
  dns_txt_burst: 'security.rule.dns_txt_burst',
  dns_suspicious_tld: 'security.rule.dns_suspicious_tld',
  dns_excessive_query_length: 'security.rule.dns_excessive_query_length',
  http_directory_traversal: 'security.rule.http_directory_traversal',
  http_sql_injection: 'security.rule.http_sql_injection',
  http_xss_attempt: 'security.rule.http_xss_attempt',
  http_path_probe: 'security.rule.http_path_probe',
  http_error_burst: 'security.rule.http_error_burst',
  http_sensitive_path_scan: 'security.rule.http_sensitive_path_scan',
  http_suspicious_method: 'security.rule.http_suspicious_method',
  http_large_upload: 'security.rule.http_large_upload',
  cert_weak_key: 'security.rule.cert_weak_key',
  cert_sha1_signature: 'security.rule.cert_sha1_signature',
  tls_ja3_known_bad: 'security.rule.tls_ja3_known_bad',
  tls_sni_suspicious: 'security.rule.tls_sni_suspicious',
  snmp_default_community: 'security.rule.snmp_default_community',
  telnet_plaintext: 'security.rule.telnet_plaintext',
  credential_high_volume: 'security.rule.credential_high_volume',
  many_destinations: 'security.rule.many_destinations',
  dns_query_burst: 'security.rule.dns_query_burst',
  file_script_transfer: 'security.rule.file_script_transfer',
  beacon_regular: 'security.rule.beacon_regular',
  beacon_jitter: 'security.rule.beacon_jitter',
  long_connection: 'security.rule.long_connection',
};

const RULE_ORDER = [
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
  'tcp_syn_flood',
  'tcp_rst_flood',
  'tcp_retransmission_burst',
  'tcp_dup_ack_burst',
  'tcp_zero_window',
  'tcp_gap_burst',
  'malformed_packet',
  'icmp_flood',
  'dns_nxdomain_burst',
  'dns_txt_burst',
  'dns_suspicious_tld',
  'dns_excessive_query_length',
  'http_directory_traversal',
  'http_sql_injection',
  'http_xss_attempt',
  'http_path_probe',
  'http_error_burst',
  'http_sensitive_path_scan',
  'http_suspicious_method',
  'http_large_upload',
  'cert_weak_key',
  'cert_sha1_signature',
  'tls_ja3_known_bad',
  'tls_sni_suspicious',
  'snmp_default_community',
  'telnet_plaintext',
  'credential_high_volume',
  'many_destinations',
  'dns_query_burst',
  'file_script_transfer',
  'beacon_regular',
  'beacon_jitter',
  'long_connection',
];

const ENTITY_KIND_KEYS: Record<string, MessageKey> = {
  ip: 'security.entity.ip',
  domain: 'security.entity.domain',
  mac: 'security.entity.mac',
  hash: 'security.entity.hash',
  file: 'security.entity.file',
  other: 'security.entity.other',
};

const AUDIT_ACTION_KEYS: Record<string, MessageKey> = {
  triage: 'security.audit.triage',
  'suppression.create': 'security.audit.suppression.create',
  'suppression.delete': 'security.audit.suppression.delete',
  'case.create': 'security.audit.case.create',
  'case.delete': 'security.audit.case.delete',
};

const AUDIT_ACTION_COLORS: Record<string, string> = {
  triage: 'blue',
  'suppression.create': 'orange',
  'suppression.delete': 'default',
  'case.create': 'green',
  'case.delete': 'red',
};

export const KILL_CHAIN_ORDER = [
  'reconnaissance',
  'delivery',
  'credential-access',
  'command-and-control',
  'exfiltration',
  'defense-evasion',
];

function localizeOptions(order: string[], keys: Record<string, MessageKey>, lang: Lang): SecurityOption[] {
  return order.map((value) => ({
    value,
    label: Object.hasOwn(keys, value) ? translate(lang, keys[value]) : value,
  }));
}

export const SECURITY_SEVERITIES: SecurityOption[] = localizeOptions(SEVERITY_ORDER, SEVERITY_KEYS, 'zh');
export const SECURITY_CATEGORIES: SecurityOption[] = localizeOptions(CATEGORY_ORDER, CATEGORY_KEYS, 'zh');
export const TRIAGE_STATUS_OPTIONS: SecurityOption[] = localizeOptions(TRIAGE_ORDER, TRIAGE_KEYS, 'zh');
export const SECURITY_RULES: SecurityOption[] = localizeOptions(RULE_ORDER, RULE_KEYS, 'zh');

export function securitySeverityOptions(lang: Lang = 'zh'): SecurityOption[] {
  return localizeOptions(SEVERITY_ORDER, SEVERITY_KEYS, lang);
}

export function securityCategoryOptions(lang: Lang = 'zh'): SecurityOption[] {
  return localizeOptions(CATEGORY_ORDER, CATEGORY_KEYS, lang);
}

export function triageStatusOptions(lang: Lang = 'zh'): SecurityOption[] {
  return localizeOptions(TRIAGE_ORDER, TRIAGE_KEYS, lang);
}

export function securityRuleOptions(lang: Lang = 'zh'): SecurityOption[] {
  return localizeOptions(RULE_ORDER, RULE_KEYS, lang);
}

function ownLookup(map: Record<string, string>, key: string, fallback: string): string {
  return Object.hasOwn(map, key) ? map[key] : fallback;
}

function localizedLabel(map: Record<string, MessageKey>, key: string, lang: Lang): string | null {
  return Object.hasOwn(map, key) ? translate(lang, map[key]) : null;
}

export function severityLabel(severity: string, lang: Lang = 'zh'): string {
  if (!severity) return '—';
  return localizedLabel(SEVERITY_KEYS, severity, lang) ?? severity;
}

export function severityColor(severity: string): string {
  return ownLookup(SEVERITY_COLORS, severity, 'default');
}

export function categoryLabel(category: string, lang: Lang = 'zh'): string {
  if (!category) return '—';
  return localizedLabel(CATEGORY_KEYS, category, lang) ?? category;
}

export function categoryColor(category: string): string {
  return ownLookup(CATEGORY_COLORS, category, 'default');
}

export function killChainLabel(stage: string, lang: Lang = 'zh'): string {
  if (!stage) return '—';
  return localizedLabel(KILL_CHAIN_KEYS, stage, lang) ?? stage;
}

export function killChainCounts(
  summary: SecuritySummary | undefined,
  lang: Lang = 'zh',
): Array<{ stage: string; label: string; count: number }> {
  return KILL_CHAIN_ORDER.map((stage) => ({
    stage,
    label: killChainLabel(stage, lang),
    count: summary?.kill_chain?.[stage] ?? 0,
  }));
}

export function entityKindLabel(kind: string, lang: Lang = 'zh'): string {
  if (!kind) return '—';
  return localizedLabel(ENTITY_KIND_KEYS, kind, lang) ?? kind;
}

export function attackTechnique(alert: SecurityAlert): string {
  if (alert.technique && alert.technique_name) return `${alert.technique} ${alert.technique_name}`;
  return alert.technique || alert.technique_name || '—';
}

export function triageStatusLabel(status: string, lang: Lang = 'zh'): string {
  if (!status) return translate(lang, TRIAGE_KEYS.pending);
  return localizedLabel(TRIAGE_KEYS, status, lang) ?? status;
}

export function triageStatusColor(status: string): string {
  return ownLookup(TRIAGE_COLORS, status, 'default');
}

export function auditActionLabel(action: string, lang: Lang = 'zh'): string {
  if (!action) return '—';
  return localizedLabel(AUDIT_ACTION_KEYS, action, lang) ?? action;
}

export function auditActionColor(action: string): string {
  return ownLookup(AUDIT_ACTION_COLORS, action, 'default');
}

export function ruleLabel(ruleID: string, lang: Lang = 'zh'): string {
  if (!ruleID) return '—';
  return localizedLabel(RULE_KEYS, ruleID, lang) ?? ruleID;
}
```

`web/src/i18n/messages.ts`（完整文件）：

```ts
export type Lang = 'zh' | 'en';

export const LANG_STORAGE_KEY = 'acapa.lang';

const zh = {
  'app.subtitle': 'pcap 分析平台',
  'captures.loadError': '加载文件列表失败',
  'captures.empty': '还没有上传任何抓包文件',
  'captures.help': '使用帮助',
  'upload.title': '点击或拖拽 pcap / pcapng / snoop 文件到此处上传',
  'upload.hint': '支持一次选择多个文件，每个文件单独并发上传',
  'upload.footnote': '上传后由后台排队解析，列表每秒自动刷新进度。',
  'upload.failed': '上传 {name} 失败：{error}',
  'table.name': '名称',
  'table.status': '状态',
  'table.packets': '包数',
  'table.size': '大小',
  'table.duration': '时长',
  'table.protocols': '协议',
  'table.uploadedAt': '上传时间',
  'table.actions': '操作',
  'status.queued': '排队中',
  'status.processing': '解析中',
  'status.failed': '失败',
  'status.failedTooltip': '解析失败',
  'capture.deleteDisabled': '排队中或解析中的文件不能删除',
  'capture.deleted': '已删除 {name}',
  'capture.deleteFailed': '删除失败：{error}',
  'capture.delete': '删除',
  'capture.open': '打开',
  'capture.deleteTitle': '删除文件',
  'capture.deleteConfirm': '确定删除 {name}？此操作不可恢复。',
  'common.cancel': '取消',
  'lang.label': '语言',
  'nav.section.overview': '概况',
  'nav.overview': '总览',
  'nav.section.traffic': '流量',
  'nav.packets': '数据包',
  'nav.layers': '协议分层',
  'nav.conversations': '会话 / 端点',
  'nav.flows': '流分析',
  'nav.charts': '图表',
  'nav.topology': '拓扑',
  'nav.section.application': '应用层',
  'nav.dns': 'DNS 分析',
  'nav.http': 'HTTP 事务',
  'nav.tls': 'TLS / 证书',
  'nav.credentials': '明文凭据',
  'nav.files': '提取的文件',
  'nav.section.security': '安全',
  'nav.security': '态势研判',
  'nav.section.forensics': '取证',
  'nav.hosts': '主机清单',
  'nav.section.reports': '报告',
  'nav.report': '分析报告',
  'workspace.back': '← 返回列表',
  'workspace.help': '帮助',
  'workspace.loadError': '无法加载文件',
  'workspace.notFound': '文件不存在',
  'workspace.backToList': '返回列表',
  'workspace.peakThroughput': '峰值吞吐',
  'workspace.sparklineTitle': '吞吐缩略时间轴（时间桶字节峰值）',
  'workspace.sparklineAria': '吞吐缩略时间轴',
  'workspace.switchFile': '切换文件',
  'workspace.uploadNew': '上传新文件',
  'workspace.uploaded': '已上传 {name}，正在打开',
  'workspace.uploadFailed': '上传 {name} 失败：{error}',
  'workspace.listLoadFailed': '列表加载失败',
  'workspace.listLoadFailedTitle': '文件列表加载失败，暂时无法切换文件',
  'workspace.meta.format': '格式/链路层：',
  'workspace.meta.packets': '数据包：',
  'workspace.meta.bytes': '字节数：',
  'workspace.meta.duration': '时长：',
  'workspace.queued': '排队中',
  'workspace.queuedHint': '等待后台解析',
  'workspace.processing': '解析中 · {percent}% · 已入库 {count} 个包',
  'workspace.failed': '解析失败',
  'workspace.unknownError': '未知错误',
  'workspace.activeNotice': '文件正在解析，视图中的数据会随进度自动刷新。',
  'common.packets': '包数',
  'common.bytes': '字节数',
  'common.share': '比例',
  'common.retrans': '重传',
  'common.service': '服务',
  'common.state': '状态',
  'common.transport': '传输层',
  'common.endpointA': '端点 A',
  'common.endpointB': '端点 B',
  'common.operation': '操作',
  'common.startTime': '开始时间',
  'common.duration': '持续',
  'common.rate': '速率',
  'common.apply': '应用',
  'common.reset': '重置',
  'common.total': '共 {total} 条',
  'overview.loadError': '加载统计失败',
  'overview.waiting': '等待解析…',
  'overview.kpi.packets': '数据包',
  'overview.kpi.bytes': '字节',
  'overview.kpi.duration': '时长',
  'overview.kpi.avgThroughput': '平均吞吐',
  'overview.kpi.ipEndpoints': 'IP 端点数',
  'overview.kpi.protocols': '协议数',
  'overview.protocols.title': '协议构成',
  'overview.protocols.empty': '暂无协议数据',
  'overview.mode.byBytes': '按字节',
  'overview.mode.byPackets': '按包数',
  'overview.timeline.title': '流量时间轴',
  'overview.timeline.empty': '暂无时间轴数据',
  'overview.timeline.seriesPackets': '包数',
  'overview.timeline.seriesBytes': '字节数',
  'overview.conversations.title': 'TOP 会话',
  'overview.conversations.empty': '暂无会话数据',
  'overview.endpoints.title': 'TOP 端点',
  'overview.endpoints.total': '（共 {count} 个地址）',
  'overview.endpoints.empty': '暂无端点数据',
  'overview.endpoints.colAddress': '地址',
  'overview.endpoints.colSplit': '收发拆分（↑ 发送 / ↓ 接收）',
  'overview.endpoints.titleSplit': '发送 / 接收',
  'packets.loadError': '加载数据包失败',
  'packets.detailError': '加载数据包详情失败',
  'packets.placeholder': '选择数据包查看协议树与十六进制内容',
  'packets.filterPlaceholder': '显示过滤器，例如 tcp.port==443 && ip.addr==192.168.1.0/24',
  'packets.portError': '端口必须是 0 到 65535 的整数',
  'packets.filter.protocols': '协议（可多选）',
  'packets.filter.address': '地址（精确匹配）',
  'packets.filter.port': '端口（0-65535）',
  'packets.filter.keyword': '关键字',
  'packets.col.seq': '序号',
  'packets.col.time': '时间',
  'packets.col.src': '源',
  'packets.col.srcPort': '源端口',
  'packets.col.dst': '目的',
  'packets.col.dstPort': '目的端口',
  'packets.col.protocol': '协议',
  'packets.col.length': '长度',
  'packets.timeDisplay': '时间显示：',
  'packets.relative': '相对时间',
  'packets.absolute': '绝对时间',
  'packets.kbdHint': '↑ ↓ 键在当前页移动选中行',
  'packets.export': '导出结果',
  'packets.exportCsv': '导出 CSV',
  'packets.exportPcap': '导出 PCAP',
  'packets.total': '共 {total} 个包',
  'packets.chip.all': '全部',
  'packets.chip.tcp': 'TCP',
  'packets.chip.udp': 'UDP',
  'packets.chip.httpRequest': 'HTTP 请求',
  'packets.chip.dns': 'DNS',
  'packets.chip.tlsHandshake': 'TLS 握手',
  'packets.chip.synNoAck': 'SYN 无 ACK',
  'packets.chip.retrans': '重传',
  'packets.chip.rst': 'RST',
  'packets.chip.zeroWindow': '零窗口',
  'packets.chip.arp': 'ARP',
  'packets.chip.icmp': 'ICMP',
  'packets.chip.broadcast': '广播',
  'packets.chip.malformed': '畸形',
  'packets.chip.checksumBad': '校验错',
  'packets.chip.payloadPositive': '载荷 > 0',
  'packets.chip.ipv6': 'IPv6',
  'packets.chip.dhcp': 'DHCP',
  'packets.chip.plaintext': '明文端口',
  'packets.timeRange.title': '时间范围',
  'packets.timeRange.hint': '图表上拖动选择时间范围 · 双击清除',
  'packets.timeRange.earliest': '最早',
  'packets.timeRange.latest': '最晚',
  'packets.timeRange.clear': '清除范围',
  'packets.timeRange.empty': '暂无时间轴数据',
  'packets.timeRange.tooltip': '拖动选择时间范围，双击清除',
  'packets.timeRange.bucket': '{packets} 包 / {bytes} 字节',
  'packets.tree.title': '协议树',
  'packets.tree.expandAll': '全部展开',
  'packets.tree.collapseAll': '全部折叠',
  'packets.hex.title': '十六进制',
  'packets.hex.bytes': '{count} 字节',
  'packets.hex.empty': '没有原始字节',
  'layers.title': '协议分层',
  'layers.loadError': '加载协议分层失败',
  'layers.empty': '暂无协议分层数据（旧抓包请重新解析）',
  'layers.nodeCount': '共 {count} 个协议节点',
  'layers.col.layer': '协议层',
  'layers.col.packets': '包数',
  'layers.col.packetShare': '包占比',
  'layers.col.bytes': '字节数',
  'layers.col.byteShare': '字节占比',
  'layers.col.avgLength': '平均长度',
  'conversations.title': '会话 / 端点',
  'conversations.loadError': '加载失败',
  'conversations.empty': '暂无会话数据',
  'conversations.endpointsEmpty': '暂无端点数据',
  'conversations.servicesEmpty': '暂无服务端口数据',
  'conversations.tab.ipv4': 'IPv4 会话',
  'conversations.tab.ipv6': 'IPv6 会话',
  'conversations.tab.tcp': 'TCP 会话',
  'conversations.tab.udp': 'UDP 会话',
  'conversations.tab.eth': '以太网会话',
  'conversations.tab.endpoints4': 'IPv4 端点',
  'conversations.tab.endpoints6': 'IPv6 端点',
  'conversations.tab.ports': '服务端口',
  'conversations.col.ip': 'IP 地址',
  'conversations.col.sentPackets': '发送包',
  'conversations.col.sentBytes': '发送字节',
  'conversations.col.receivedPackets': '接收包',
  'conversations.col.receivedBytes': '接收字节',
  'conversations.col.firstSeen': '首次时间',
  'conversations.col.lastSeen': '末次时间',
  'conversations.col.port': '端口',
  'flows.title': 'TCP/UDP 流',
  'flows.subtitle': '流状态/RTT 基于单次解析的包元数据；点击行查看数据包，点击“追踪流”查看重组载荷',
  'flows.loadError': '加载流分析失败',
  'flows.empty': '暂无流数据',
  'flows.kpi.total': '流总数',
  'flows.kpi.tcp': 'TCP 流',
  'flows.kpi.udp': 'UDP 流',
  'flows.kpi.established': '已建立',
  'flows.kpi.retrans': '重传包',
  'flows.kpi.avgRtt': '平均 RTT',
  'flows.tab.all': '全部',
  'flows.follow': '追踪流',
  'flows.followTitle': '追踪流 {a} ↔ {b}',
  'flows.streamLoadError': '加载追踪流失败',
  'flows.streamEmpty': '暂无流载荷数据',
  'flows.truncated': '流内容超过 2 MiB，已截断显示',
  'flows.tab.both': '双方',
  'flows.tab.aToB': 'A → B',
  'flows.tab.bToA': 'B → A',
  'flows.noPayload': '（无载荷）',
  'flows.noTextPayload': '无文本载荷',
  'charts.loadError': '加载图表失败',
  'charts.series.packets': '包数',
  'charts.series.bytes': '字节数',
  'charts.event.retrans': '重传',
  'charts.event.dupAck': '重复 ACK',
  'charts.event.zeroWindow': '零窗口',
  'charts.event.gap': '缺口',
  'charts.protocol.title': '协议吞吐',
  'charts.protocol.empty': '暂无协议吞吐数据',
  'charts.protocol.bytes': '字节',
  'charts.protocol.packets': '包数',
  'charts.protocol.logScale': '对数坐标',
  'charts.length.title': '包长分布',
  'charts.length.empty': '暂无包长数据',
  'charts.events.title': 'TCP 事件',
  'charts.events.empty': '暂无 TCP 事件',
  'charts.flags.title': 'TCP 标志分布',
  'charts.flags.empty': '暂无 TCP 标志数据',
  'charts.services.title': 'TOP 服务端口',
  'charts.services.empty': '暂无服务端口数据',
  'charts.footnote': '图表按整份抓包统计；包长单位为字节，服务端口按传输层/端口聚合（共 {packets} 包， 最大桶 {maxBytes}）。',
  'topology.kind.internal': '内网',
  'topology.kind.external': '外网',
  'topology.kind.multicast': '组播',
  'topology.kind.loopback': '环回',
  'topology.loadError': '加载拓扑失败',
  'topology.empty': '暂无拓扑数据',
  'topology.title': '拓扑图',
  'topology.nodes': '{count} 节点',
  'topology.hint': '节点大小表示流量，连线表示主机对流量；拖拽可调整布局，双击节点查看其数据包。',
  'topology.showing': '显示主机 {shown} / {total}，连线 {edges} 条',
  'topology.topOnly': '（按流量取前 N 台主机）',
  'security.severity.critical': '严重',
  'security.severity.high': '高危',
  'security.severity.medium': '中危',
  'security.severity.low': '低危',
  'security.severity.info': '信息',
  'security.category.recon': '侦察',
  'security.category.credential': '凭据访问',
  'security.category.c2': '命令与控制',
  'security.category.tls': '传输安全',
  'security.category.file': '文件传输',
  'security.category.exfiltration': '数据渗出',
  'security.killchain.reconnaissance': '侦察',
  'security.killchain.delivery': '投递',
  'security.killchain.credential-access': '凭据访问',
  'security.killchain.command-and-control': '命令与控制',
  'security.killchain.exfiltration': '数据渗出',
  'security.killchain.defense-evasion': '防御规避',
  'security.triage.pending': '待研判',
  'security.triage.investigating': '调查中',
  'security.triage.confirmed': '已确认',
  'security.triage.dismissed': '已排除',
  'security.triage.escalated': '已升级',
  'security.rule.port_scan': '端口扫描嫌疑',
  'security.rule.suspicious_port': '可疑端口通信',
  'security.rule.arp_spoof': 'ARP 欺骗嫌疑',
  'security.rule.cleartext_credentials': '明文凭据传输',
  'security.rule.dns_tunnel': 'DNS 隧道嫌疑',
  'security.rule.dga_domain': '疑似 DGA 域名',
  'security.rule.weak_tls': '弱 TLS 版本',
  'security.rule.suspicious_cert': '可疑 TLS 证书',
  'security.rule.suspicious_file': '可疑文件传输',
  'security.rule.icmp_sweep': 'ICMP 扫描嫌疑',
  'security.rule.weak_cipher': '弱 TLS 密码套件',
  'security.rule.large_transfer': '大流量外传嫌疑',
  'security.rule.tcp_syn_flood': 'TCP SYN 洪泛嫌疑',
  'security.rule.tcp_rst_flood': 'TCP RST 洪泛嫌疑',
  'security.rule.tcp_retransmission_burst': 'TCP 重传突发',
  'security.rule.tcp_dup_ack_burst': 'TCP 重复 ACK 突发',
  'security.rule.tcp_zero_window': 'TCP 零窗口异常',
  'security.rule.tcp_gap_burst': 'TCP 序列缺口突发',
  'security.rule.malformed_packet': '畸形报文',
  'security.rule.icmp_flood': 'ICMP 洪泛嫌疑',
  'security.rule.dns_nxdomain_burst': 'DNS NXDOMAIN 突发',
  'security.rule.dns_txt_burst': 'DNS TXT 查询突发',
  'security.rule.dns_suspicious_tld': '可疑顶级域查询',
  'security.rule.dns_excessive_query_length': 'DNS 查询名过长',
  'security.rule.http_directory_traversal': 'HTTP 目录遍历尝试',
  'security.rule.http_sql_injection': 'HTTP SQL 注入尝试',
  'security.rule.http_xss_attempt': 'HTTP XSS 尝试',
  'security.rule.http_path_probe': 'HTTP 路径探测嫌疑',
  'security.rule.http_error_burst': 'HTTP 错误响应突发',
  'security.rule.http_sensitive_path_scan': 'HTTP 敏感路径探测',
  'security.rule.http_suspicious_method': '可疑 HTTP 方法',
  'security.rule.http_large_upload': 'HTTP 大流量上传',
  'security.rule.cert_weak_key': '弱证书密钥长度',
  'security.rule.cert_sha1_signature': '证书弱签名算法',
  'security.rule.tls_ja3_known_bad': '已知恶意 TLS 指纹',
  'security.rule.tls_sni_suspicious': '可疑 TLS SNI 域名',
  'security.rule.snmp_default_community': 'SNMP 默认 community',
  'security.rule.telnet_plaintext': 'Telnet 明文认证',
  'security.rule.credential_high_volume': '高频凭据传输',
  'security.rule.many_destinations': '主机访问大量目的地址',
  'security.rule.dns_query_burst': 'DNS 查询突发',
  'security.rule.file_script_transfer': '脚本文件传输',
  'security.rule.beacon_regular': '周期性信标回连',
  'security.rule.beacon_jitter': '抖动信标回连',
  'security.rule.long_connection': '长时间低流量连接',
  'security.entity.ip': 'IP',
  'security.entity.domain': '域名',
  'security.entity.mac': 'MAC',
  'security.entity.hash': '哈希',
  'security.entity.file': '文件',
  'security.entity.other': '其他',
  'security.audit.triage': '研判更新',
  'security.audit.suppression.create': '添加抑制',
  'security.audit.suppression.delete': '删除抑制',
  'security.audit.case.create': '创建案件',
  'security.audit.case.delete': '删除案件',
  'security.allSeverities': '全部级别',
  'security.allCategories': '全部分类',
  'report.format.markdown.label': '导出 Markdown',
  'report.format.markdown.description': '可读文本报告，适合粘贴到工单或笔记',
  'report.format.html.label': '导出 HTML',
  'report.format.html.description': '自包含离线 HTML 报告，可直接打印或另存为 PDF',
  'report.format.json.label': '导出 JSON',
  'report.format.json.description': '完整结构化分析数据，供外部系统消费',
  'report.format.csv.label': '导出 CSV',
  'report.format.csv.description': '安全告警明细 CSV，每行一条告警',
  'report.format.pcap.label': '导出 PCAP',
  'report.format.pcap.description': '整次捕获的原始数据包（经典 pcap）',
  'report.format.ioc.label': '导出 IoC',
  'report.format.ioc.description': 'IoC 指标清单（制表符分隔文本）',
  'report.format.ioccsv.label': '导出 IoC CSV',
  'report.format.ioccsv.description': '安全 IoC 指标表（CSV，含等级/评分/置信度/技术）',
  'report.format.assets.label': '导出资产 CSV',
  'report.format.assets.description': '主机清单结合 Geo/ASN 与资产风险评分（CSV）',
  'hosts.dhcp.discover': '发现',
  'hosts.dhcp.offer': '提供',
  'hosts.dhcp.request': '请求',
  'hosts.dhcp.ack': '确认',
  'hosts.dhcp.nak': '拒绝',
  'hosts.dhcp.release': '释放',
  'hosts.dhcp.decline': '拒绝分配',
  'hosts.dhcp.inform': '信息',
  'hosts.title': '主机清单与取证',
  'hosts.subtitle': '基于解析得到的主机、ARP 与 DHCP 事实；点击行查看对应数据包，主机清单最多加载前 500 台',
  'hosts.kpi.total': '主机总数',
  'hosts.kpi.named': '已识别主机名',
  'hosts.kpi.vendor': '含厂商 MAC',
  'hosts.kpi.arp': 'ARP 绑定',
  'hosts.kpi.dhcp': 'DHCP 事件',
  'hosts.tab.hosts': '主机清单',
  'hosts.tab.arp': 'ARP 绑定',
  'hosts.tab.dhcp': 'DHCP 事件',
  'hosts.col.hostname': '主机名',
  'hosts.col.os': '操作系统',
  'hosts.col.macs': 'MAC / 厂商',
  'hosts.col.packets': '包数',
  'hosts.col.bytes': '字节数',
  'hosts.col.ports': '端口',
  'hosts.col.first': '首次出现',
  'hosts.col.last': '最近出现',
  'hosts.col.vendor': '厂商',
  'hosts.col.seq': '序号',
  'hosts.col.time': '时间',
  'hosts.col.kind': '类型',
  'hosts.col.allocatedIp': '分配 IP',
  'hosts.error.load': '加载主机数据失败',
  'hosts.error.hosts': '加载主机清单失败',
  'hosts.error.arp': '加载 ARP 绑定失败',
  'hosts.error.dhcp': '加载 DHCP 事件失败',
  'hosts.empty.hosts': '暂无主机数据',
  'hosts.empty.filtered': '没有匹配的主机',
  'hosts.empty.arp': '暂无 ARP 绑定数据',
  'hosts.empty.dhcp': '暂无 DHCP 事件',
  'hosts.search.placeholder': '搜索 IP、主机名、操作系统、厂商、MAC 或端口',
  'hosts.filter.total': '筛选 {count} 台',
  'report.title': '分析报告',
  'report.subtitle': '汇总当前捕获的流量、应用层与安全研判结果；报告按需生成',
  'report.refreshError': '刷新报告失败',
  'report.loadError': '加载分析报告失败',
  'report.retry': '重试',
  'report.empty': '暂无报告数据',
  'report.parsingNote': '文件正在解析，报告数据可能不完整；解析完成后会自动刷新。',
  'report.refresh': '刷新',
  'report.kpi.packets': '数据包',
  'report.kpi.bytes': '字节数',
  'report.kpi.duration': '时长',
  'report.kpi.alerts': '告警',
  'report.kpi.assets': '资产',
  'report.kpi.iocs': 'IoC',
  'report.kpi.credentials': '明文凭据',
  'report.kpi.files': '提取文件',
  'report.card.security': '安全态势',
  'report.card.assetsIocs': '资产风险与 IoC',
  'report.assetRanking': '资产风险榜',
  'report.iocList': 'IoC 指标',
  'report.card.traffic': '流量概览',
  'report.protocols': '协议分布',
  'report.hosts': '主机清单',
  'report.flows': '流（按字节数降序）',
  'report.card.application': '应用层摘要',
  'report.card.workflow': '案件与抑制规则',
  'report.cases': '案件',
  'report.suppressions': '抑制规则',
  'report.col.severity': '级别',
  'report.col.rule': '规则',
  'report.col.title': '标题',
  'report.col.status': '状态',
  'report.col.evidence': '证据包',
  'report.col.filter': '过滤器',
  'report.col.asset': '资产',
  'report.col.kind': '类型',
  'report.col.score': '分值',
  'report.col.level': '等级',
  'report.col.confidence': '置信度',
  'report.col.alerts': '告警数',
  'report.col.techniques': '技术',
  'report.col.indicator': '指标',
  'report.col.protocol': '协议',
  'report.col.hostname': '主机名',
  'report.col.os': 'OS 猜测',
  'report.col.transport': '传输',
  'report.col.service': '服务',
  'report.col.state': '状态',
  'report.col.caseAlerts': '关联告警数',
  'report.col.note': '备注',
  'report.col.entityValue': '实体值',
  'report.allEntities': '全部实体',
  'report.col.item': '项目',
  'report.col.count': '数量',
  'report.summary.dns': 'DNS 事务',
  'report.summary.http': 'HTTP 事务',
  'report.summary.tls': 'TLS 会话',
  'report.summary.certs': '证书',
  'report.summary.credentials': '明文凭据',
  'report.summary.files': '提取文件',
  'help.title': '使用帮助',
  'help.back': '← 返回列表',
  'help.quickStart': '快速开始',
  'help.step.upload': '在首页点击或拖拽上传 pcap / pcapng / snoop 文件，后台按批次解析并逐条写入数据库。',
  'help.step.open': '解析完成后点击“打开”进入工作区，可随时在顶部切换或上传其它抓包文件。',
  'help.step.navigate': '使用左侧导航浏览流量、应用层、安全研判、主机取证与分析报告等视图。',
  'help.step.report': '在“分析报告”页可预览汇总结果并导出 Markdown / HTML / JSON / CSV / PCAP / IoC / IoC CSV / 资产 CSV。',
  'help.filtersTitle': '显示过滤器',
  'help.filtersHint': '支持字段比较（==、!=、>、<、>=、<=）、子串匹配（contains）、正则匹配（matches "pattern"）、协议谓词以及 && / || / ! 组合；可点击数据包页的快捷 chips 快速填入。',
  'help.col.expression': '表达式',
  'help.col.description': '说明',
  'help.col.keys': '按键',
  'help.col.action': '作用',
  'help.col.ruleId': '规则 ID',
  'help.col.format': '格式',
  'help.col.entry': '导出入口',
  'help.col.method': '方法',
  'help.col.path': '路径',
  'help.col.view': '视图',
  'help.col.usage': '用途',
  'help.shortcutsTitle': '键盘快捷键',
  'help.viewsTitle': '工作区视图',
  'help.viewName.overview': '总览',
  'help.viewDesc.overview': 'KPI、协议占比、流量时间轴、TOP 会话与端点',
  'help.viewName.packets': '数据包',
  'help.viewDesc.packets': '显示过滤器、快捷 chips、时间范围、协议树与十六进制联动',
  'help.viewName.layers': '协议分层',
  'help.viewDesc.layers': '按父层/子层聚合的包数与字节数',
  'help.viewName.conversations': '会话 / 端点',
  'help.viewDesc.conversations': 'IP/TCP/UDP/以太网会话、端点与服务端口排行',
  'help.viewName.flows': '流分析',
  'help.viewDesc.flows': 'TCP/UDP 流状态、RTT、重传与 Follow Stream',
  'help.viewName.charts': '图表',
  'help.viewDesc.charts': '协议吞吐、包长分布、TCP 事件、TCP 标志与 TOP 服务',
  'help.viewName.topology': '拓扑',
  'help.viewDesc.topology': '主机与通信边的力导向图',
  'help.viewName.app': '应用层',
  'help.viewDesc.app': 'DNS 分析、HTTP 事务、TLS / 证书、明文凭据、提取的文件',
  'help.viewName.security': '态势研判',
  'help.viewDesc.security': '安全告警、资产风险榜、IoC、案件、抑制规则与审计日志',
  'help.viewName.hosts': '主机清单',
  'help.viewDesc.hosts': '主机、ARP 绑定与 DHCP 事件',
  'help.viewName.report': '分析报告',
  'help.viewDesc.report': '报告预览与 Markdown/HTML/JSON/CSV/PCAP/IoC/IoC CSV/资产 CSV 导出',
  'help.rulesTitle': '安全检测规则',
  'help.formatsTitle': '报告导出格式',
  'help.apiTitle': 'API 概览',
  'help.apiHint': '所有接口位于 /api/v1 下，返回 JSON 或对应文件格式（错误统一为 {"error":{"code":"...","message":"..."}}）。',
  'help.filter.tcp': '所有 TCP 数据包',
  'help.filter.ip': '源或目的 IP 为 10.0.0.1',
  'help.filter.port': '源或目的 TCP 端口为 443',
  'help.filter.http': 'HTTP 请求数据包',
  'help.filter.dns': 'DNS 查询名包含 example',
  'help.filter.tls': 'TLS SNI 等于 example.com',
  'help.filter.icmp': 'ICMP/ICMPv6 且涉及指定 IP',
  'help.filter.regex': 'HTTP 请求 URI 匹配正则 ^/api/',
  'help.shortcut.nav': '在数据包工作台中切换上一条 / 下一条数据包',
  'help.shortcut.apply': '在显示过滤器输入框中应用过滤表达式',
  'help.shortcut.esc': '关闭当前抽屉或弹层',
  'help.api.health': '服务健康检查',
  'help.api.captures': '列出捕获文件（分页/筛选）',
  'help.api.upload': '上传 pcap / pcapng / snoop 并排队解析',
  'help.api.packets': '查询数据包（结构化过滤 + 显示过滤器）',
  'help.api.security': '获取安全态势报告（告警/资产/IoC）',
  'help.api.report': '获取完整分析报告 JSON',
  'help.api.reportExport': '导出报告（markdown/html/json/csv/ioc/pcap）',
  'app.status.matched': '匹配',
  'app.status.unanswered': '未响应',
  'app.status.incomplete': '未完成',
  'app.status.orphan': '孤立响应',
  'app.download': '下载',
  'app.col.seq': '序号',
  'app.col.client': '客户端',
  'app.col.server': '服务器',
  'app.col.result': '结果',
  'app.dns.title': 'DNS 分析',
  'app.dns.subtitle': '查询/响应按 ID 与端点配对；点击行查看相关数据包',
  'app.dns.loadError': '加载 DNS 分析失败',
  'app.dns.empty': '暂无 DNS 事务数据',
  'app.dns.kpi.queries': '查询',
  'app.dns.kpi.responses': '响应',
  'app.dns.kpi.matched': '匹配',
  'app.dns.kpi.unanswered': '未响应',
  'app.dns.kpi.orphans': '孤立响应',
  'app.dns.kpi.avgLatency': '平均延迟',
  'app.dns.col.domain': '域名',
  'app.dns.col.type': '类型',
  'app.dns.col.response': '响应',
  'app.dns.col.latency': '延迟',
  'app.dns.col.answers': '回答',
  'app.http.title': 'HTTP 事务',
  'app.http.subtitle': '请求/响应按 TCP 连接顺序配对；点击行查看相关数据包',
  'app.http.loadError': '加载 HTTP 事务失败',
  'app.http.empty': '暂无 HTTP 事务数据',
  'app.http.kpi.requests': '请求',
  'app.http.kpi.responses': '响应',
  'app.http.kpi.matched': '匹配',
  'app.http.kpi.incomplete': '未完成',
  'app.http.kpi.orphans': '孤立响应',
  'app.http.kpi.avgDuration': '平均耗时',
  'app.http.col.method': '方法',
  'app.http.col.status': '状态',
  'app.http.col.duration': '耗时',
  'app.http.col.body': '响应体',
  'app.http.col.transport': '传输',
  'app.http.col.preview': '响应预览',
  'app.tls.title': 'TLS 分析',
  'app.tls.subtitle': 'ClientHello/ServerHello 按 TCP 连接配对；点击行查看相关数据包',
  'app.tls.loadError': '加载 TLS 分析失败',
  'app.tls.empty': '暂无 TLS 会话数据',
  'app.tls.certTitle': '证书',
  'app.tls.certSubtitle': '解析 TLS Certificate 消息中的 X.509 证书；点击下载获取 DER 文件',
  'app.tls.certLoadError': '加载证书失败',
  'app.tls.certEmpty': '暂无证书数据',
  'app.tls.certTotal': '共 {total} 张',
  'app.tls.kpi.matched': '匹配握手',
  'app.tls.kpi.incomplete': '未完成',
  'app.tls.kpi.orphans': '孤立响应',
  'app.tls.kpi.uniqueSni': '唯一 SNI',
  'app.tls.kpi.oldVersions': '旧版本握手',
  'app.tls.kpi.certTotal': '证书总数',
  'app.tls.kpi.selfSigned': '自签证书',
  'app.tls.col.version': '版本',
  'app.tls.col.cipher': '密码套件',
  'app.tls.col.serial': '序列号',
  'app.tls.col.validity': '有效期',
  'app.tls.col.signatureAlgorithm': '签名算法',
  'app.tls.col.publicKey': '公钥',
  'app.tls.selfSigned': '自签',
  'app.credentials.title': '明文凭据',
  'app.credentials.subtitle': '从 HTTP 与 FTP 单包载荷提取；点击行查看相关数据包',
  'app.credentials.loadError': '加载明文凭据失败',
  'app.credentials.empty': '暂无明文凭据数据',
  'app.credentials.kpi.total': '凭据总数',
  'app.credentials.kpi.withPassword': '含密码',
  'app.credentials.kpi.withToken': '含令牌',
  'app.credentials.col.source': '来源',
  'app.credentials.col.username': '用户名',
  'app.credentials.col.password': '密码',
  'app.credentials.col.token': '令牌',
  'app.credentials.col.detail': '详情',
  'app.credentials.source.http_basic': 'HTTP Basic',
  'app.credentials.source.http_bearer': 'HTTP Bearer',
  'app.credentials.source.http_cookie': 'HTTP Cookie',
  'app.credentials.source.http_set_cookie': 'HTTP Set-Cookie',
  'app.credentials.source.http_form': 'HTTP 表单',
  'app.credentials.source.http_json': 'HTTP JSON',
  'app.credentials.source.http_digest': 'HTTP Digest',
  'app.credentials.source.http_auth': 'HTTP Authorization',
  'app.credentials.source.http_api_key': 'HTTP API Key',
  'app.credentials.source.http_param': 'HTTP 敏感参数',
  'app.credentials.source.token_jwt': 'JWT Token',
  'app.credentials.source.token_accesskey': '云 AccessKey',
  'app.credentials.source.sensitive_phone': '手机号',
  'app.credentials.source.sensitive_idcard': '身份证',
  'app.credentials.source.telnet': 'Telnet',
  'app.credentials.source.smtp': 'SMTP',
  'app.credentials.source.pop3': 'POP3',
  'app.credentials.source.imap': 'IMAP',
  'app.credentials.source.irc': 'IRC',
  'app.credentials.source.redis': 'Redis',
  'app.credentials.source.snmp': 'SNMP',
  'app.credentials.source.radius': 'RADIUS',
  'app.credentials.source.mqtt': 'MQTT',
  'app.credentials.source.ldap': 'LDAP',
  'app.credentials.source.ftp': 'FTP',
  'app.files.title': '提取的文件',
  'app.files.subtitle': '从 HTTP、TFTP、SMB 及 TLS 解密流量中提取（单文件上限 1 MiB）；点击下载获取原始字节',
  'app.files.loadError': '加载文件列表失败',
  'app.files.empty': '暂无提取的文件数据',
  'app.files.kpi.total': '文件总数',
  'app.files.kpi.totalBytes': '总大小',
  'app.files.col.filename': '文件名',
  'app.files.col.source': '来源',
  'app.files.col.contentType': '类型',
  'app.files.col.size': '大小',
  'app.files.col.magic': '魔数',
  'security.title': '安全分析与态势研判',
  'security.subtitle': '基于内置诊断规则评估主机/应用层事实；点击告警行查看对应数据包',
  'security.loadError': '加载安全报告失败',
  'security.error.suppressions': '加载抑制规则失败',
  'security.error.cases': '加载案件失败',
  'security.error.audit': '加载审计日志失败',
  'security.kpi.total': '告警总数',
  'security.kpi.critical': '严重',
  'security.kpi.high': '高危',
  'security.kpi.medium': '中危',
  'security.kpi.assets': '资产风险',
  'security.kpi.iocs': '威胁指标',
  'security.kpi.suppressed': '已抑制',
  'security.tab.alerts': '告警队列',
  'security.tab.assets': '资产风险榜',
  'security.tab.iocs': 'IoC 指标',
  'security.tab.cases': '案件',
  'security.tab.suppressions': '抑制规则',
  'security.tab.audit': '审计日志',
  'security.empty.alerts': '暂无告警数据',
  'security.empty.assets': '暂无资产风险数据',
  'security.empty.iocs': '暂无威胁指标',
  'security.empty.cases': '暂无案件',
  'security.empty.suppressions': '暂无抑制规则',
  'security.empty.audit': '暂无审计日志',
  'security.col.severity': '严重级别',
  'security.col.triageStatus': '研判状态',
  'security.col.ruleTitle': '规则 / 标题',
  'security.col.killChain': '攻击链阶段',
  'security.col.category': '分类',
  'security.col.description': '描述',
  'security.col.entities': '实体',
  'security.col.evidence': '证据包',
  'security.col.firstSeen': '首次时间',
  'security.col.asset': '资产',
  'security.col.kind': '类型',
  'security.col.riskScore': '风险分',
  'security.col.score': '评分',
  'security.col.confidence': '置信度',
  'security.col.level': '等级',
  'security.col.alerts': '告警数',
  'security.col.signals': '命中信号',
  'security.col.indicator': '指标',
  'security.col.rule': '规则',
  'security.col.matchValue': '匹配值',
  'security.col.note': '备注',
  'security.col.createdAt': '创建时间',
  'security.col.case': '案件',
  'security.col.linkedAlerts': '关联告警',
  'security.col.updatedAt': '更新时间',
  'security.col.time': '时间',
  'security.col.action': '动作',
  'security.col.target': '对象',
  'security.col.detail': '详情',
  'security.col.actor': '操作者',
  'security.allEntities': '全部实体',
  'security.action.delete': '删除',
  'security.action.triage': '研判',
  'security.suppression.valuePlaceholder': '匹配实体值（留空抑制整条规则）',
  'security.suppression.notePlaceholder': '抑制备注（可选）',
  'security.suppression.add': '添加抑制',
  'security.suppression.deleteTitle': '删除这条抑制规则？',
  'security.suppression.updated': '抑制规则已更新',
  'security.suppression.added': '抑制规则已添加',
  'security.suppression.addFailed': '添加抑制规则失败：{error}',
  'security.suppression.deleted': '抑制规则已删除',
  'security.suppression.deleteFailed': '删除抑制规则失败：{error}',
  'security.case.titlePlaceholder': '案件标题',
  'security.case.notePlaceholder': '案件备注（可选）',
  'security.case.alertsPlaceholder': '选择关联告警',
  'security.case.create': '创建案件',
  'security.case.deleteTitle': '删除这个案件？',
  'security.case.titleRequired': '请输入案件标题',
  'security.case.alertsRequired': '请选择至少一条告警',
  'security.case.created': '案件已创建',
  'security.case.createFailed': '创建案件失败：{error}',
  'security.case.deleted': '案件已删除',
  'security.case.deleteFailed': '删除案件失败：{error}',
  'security.caseAlertLabel': '{severity} {title}（{rule}）',
  'security.triage.title': '研判告警',
  'security.triage.titleAlert': '研判告警：{title}',
  'security.triage.status': '研判状态',
  'security.triage.note': '备注',
  'security.triage.notePlaceholder': '研判备注（可选）',
  'security.triage.ruleInfo': '规则 {rule}（{ruleId}）· 证据包 #{seq}',
  'security.triage.save': '保存研判',
  'security.triage.saved': '研判状态已保存',
  'security.triage.saveFailed': '保存研判失败：{error}',
  'app.tls.decrypt.title': 'TLS 解密',
  'app.tls.decrypt.subtitle': '导入 SSLKEYLOGFILE 或从 pcapng DSB 自动读取密钥，可解密 TLS 1.2 / 1.3 AES-GCM 与 ChaCha20-Poly1305 应用数据；支持 HTTP/1.1 与 HTTP/2 明文预览',
  'app.tls.decrypt.keys.none': '尚未导入 TLS 密钥',
  'app.tls.decrypt.keys.summary': '已导入 {count} 条密钥',
  'app.tls.decrypt.keys.import': '导入密钥',
  'app.tls.decrypt.keys.clear': '清除密钥',
  'app.tls.decrypt.keys.clearTitle': '清除该捕获的全部 TLS 密钥？',
  'app.tls.decrypt.keys.clearOk': '清除',
  'app.tls.decrypt.keys.cleared': 'TLS 密钥已清除',
  'app.tls.decrypt.keys.clearFailed': '清除 TLS 密钥失败：{error}',
  'app.tls.decrypt.keys.modalTitle': '导入 TLS 密钥',
  'app.tls.decrypt.keys.fileLabel': '选择密钥日志文件',
  'app.tls.decrypt.keys.pastePlaceholder': '粘贴 SSLKEYLOGFILE 内容（每行：LABEL CLIENT_RANDOM SECRET）',
  'app.tls.decrypt.keys.hint': '仅保存在当前捕获中，支持 TLS 1.2 CLIENT_RANDOM 与 TLS 1.3 流量密钥；密钥文件最大 1 MiB。',
  'app.tls.decrypt.keys.tooLarge': '密钥文件过大（最大 1 MiB）',
  'app.tls.decrypt.keys.importConfirm': '导入',
  'app.tls.decrypt.keys.empty': '请粘贴或选择密钥日志内容',
  'app.tls.decrypt.keys.imported': '已导入 {accepted} 条有效密钥，跳过 {skipped} 行',
  'app.tls.decrypt.keys.importFailed': '导入 TLS 密钥失败：{error}',
  'app.tls.decrypt.loadKeysError': '加载 TLS 密钥失败',
  'app.tls.decrypt.loadError': '加载 TLS 解密结果失败',
  'app.tls.decrypt.empty': '暂无 TLS 连接',
  'app.tls.decrypt.kpi.decrypted': '已解密会话',
  'app.tls.decrypt.kpi.noKey': '无密钥',
  'app.tls.decrypt.kpi.unsupported': '不支持套件',
  'app.tls.decrypt.kpi.failed': '解密失败',
  'app.tls.decrypt.kpi.bytes': '明文字节',
  'app.tls.decrypt.kpi.http2': 'HTTP/2 会话',
  'app.tls.decrypt.col.protocol': '协议',
  'app.tls.decrypt.col.status': '状态',
  'app.tls.decrypt.col.bytes': '明文字节',
  'app.tls.decrypt.col.preview': '明文预览',
  'app.tls.decrypt.status.decrypted': '已解密',
  'app.tls.decrypt.status.noKey': '无密钥',
  'app.tls.decrypt.status.unsupportedCipher': '不支持的套件',
  'app.tls.decrypt.status.decryptFailed': '解密失败',
  'app.tls.decrypt.status.noAppData': '无应用数据',
  'app.tls.decrypt.status.incomplete': '握手不完整',
  'app.tls.decrypt.protocol.unknown': '未知',
  'app.http2.title': 'HTTP/2 事务',
  'app.http2.subtitle': '从明文 h2c 与已解密 TLS h2 流量还原帧及 HPACK 头；导入 TLS 密钥后自动包含加密连接',
  'app.http2.loadError': '加载 HTTP/2 事务失败',
  'app.http2.empty': '暂无 HTTP/2 事务数据',
  'app.http2.kpi.total': '事务',
  'app.http2.kpi.matched': '已匹配',
  'app.http2.kpi.incomplete': '未完成',
  'app.http2.kpi.encrypted': '已解密',
  'app.http2.kpi.plaintext': '明文',
  'app.http2.col.stream': '流 ID',
  'app.http2.col.transport': '传输',
  'app.http2.col.authority': '主机',
  'app.http2.col.path': '路径',
  'app.http2.col.contentType': '内容类型',
  'app.http2.col.requestBody': '请求体',
  'app.http2.col.responseBody': '响应体',
  'app.http2.col.preview': '明文预览',
  'nav.intel': '威胁情报',
  'hosts.col.geo': '地理位置 / ASN',
  'hosts.col.internal': '内网',
  'intel.title': '威胁情报',
  'intel.subtitle': '对抓包中出现的 IP、域名、URL、TLS 指纹、证书、文件与哈希结合本地 IoC 库、白名单和 GeoIP/ASN 离线研判',
  'intel.loadError': '加载威胁情报失败',
  'intel.empty': '暂无威胁指标',
  'intel.kpi.total': '指标总数',
  'intel.kpi.local': '本地 IoC 命中',
  'intel.kpi.allowlisted': '白名单',
  'intel.kpi.internal': '内网 IP',
  'intel.kpi.public': '公网 IP',
  'intel.filter.kind': '类型',
  'intel.filter.level': '评级',
  'intel.filter.search': '过滤指标 / 信号 / 国家 / ASN',
  'intel.col.indicator': '指标',
  'intel.col.kind': '类型',
  'intel.col.level': '评级',
  'intel.col.score': '评分',
  'intel.col.confidence': '置信度',
  'intel.col.geo': '地理位置 / ASN',
  'intel.col.sources': '来源',
  'intel.col.signals': '信号 / 备注',
  'intel.col.external': '外部情报',
  'intel.libraries.iocs': '本地 IoC 库',
  'intel.libraries.allowlist': '白名单',
  'intel.libraries.geoip': 'GeoIP/ASN',
  'intel.libraries.count': '{count} 条',
  'intel.import.iocs': '导入 IoC 库',
  'intel.import.allowlist': '导入白名单',
  'intel.import.geoip': '导入 GeoIP',
  'intel.import.title.iocs': '导入本地 IoC 库',
  'intel.import.title.allowlist': '导入本地白名单',
  'intel.import.title.geoip': '导入本地 GeoIP/ASN',
  'intel.import.placeholder.iocs': '每行一条，支持 IP / CIDR / 域名 / URL / 40 或 64 位十六进制哈希 / 32 位 JA3 / 文件名；# 或 // 开头为注释，可用逗号、分号或 Tab 分隔',
  'intel.import.placeholder.allowlist': '每行一条，支持 IP / CIDR / 域名 / URL / 哈希或文件名（自动识别）；# 或 // 开头为注释',
  'intel.import.placeholder.geoip': '每行：cidr,国家,国家代码,ASN,组织（支持引号与空列），例如 8.8.8.0/24,United States,US,AS15169,Google LLC',
  'intel.import.mode': '导入模式',
  'intel.import.mode.append': '追加',
  'intel.import.mode.replace': '替换',
  'intel.import.submit': '导入',
  'intel.import.cancel': '取消',
  'intel.import.success': '已导入 {imported} 条，跳过 {skipped} 条，当前共 {total} 条',
  'intel.import.error': '导入失败',
  'intel.clear.iocs': '清空 IoC 库',
  'intel.clear.allowlist': '清空白名单',
  'intel.clear.geoip': '清空 GeoIP',
  'intel.clear.success': '已清空',
  'intel.clear.error': '清空失败',
  'intel.refresh': '刷新',
  'intel.kind.all': '全部类型',
  'intel.kind.ip': 'IP',
  'intel.kind.domain': '域名',
  'intel.kind.url': 'URL',
  'intel.kind.hash': '哈希',
  'intel.kind.ja3': 'JA3',
  'intel.kind.ja4': 'JA4',
  'intel.kind.file': '文件',
  'intel.kind.cert': '证书',
  'intel.level.all': '全部评级',
  'intel.level.critical': '严重',
  'intel.level.high': '高危',
  'intel.level.medium': '中危',
  'intel.level.low': '低危',
  'intel.level.info': '信息',
  'intel.level.internal': '内网',
  'intel.level.clean': '正常',
  'intel.level.allow': '白名单',
} as const;

export type MessageKey = keyof typeof zh;

const en: Record<MessageKey, string> = {
  'app.subtitle': 'pcap analysis platform',
  'captures.loadError': 'Failed to load captures',
  'captures.empty': 'No capture files uploaded yet',
  'captures.help': 'Help',
  'upload.title': 'Click or drag pcap / pcapng / snoop files here to upload',
  'upload.hint': 'Select multiple files; each uploads concurrently',
  'upload.footnote': 'Uploads are queued for background parsing; the list refreshes progress every second.',
  'upload.failed': 'Failed to upload {name}: {error}',
  'table.name': 'Name',
  'table.status': 'Status',
  'table.packets': 'Packets',
  'table.size': 'Size',
  'table.duration': 'Duration',
  'table.protocols': 'Protocols',
  'table.uploadedAt': 'Uploaded',
  'table.actions': 'Actions',
  'status.queued': 'Queued',
  'status.processing': 'Parsing',
  'status.failed': 'Failed',
  'status.failedTooltip': 'Parsing failed',
  'capture.deleteDisabled': 'Queued or parsing captures cannot be deleted',
  'capture.deleted': 'Deleted {name}',
  'capture.deleteFailed': 'Delete failed: {error}',
  'capture.delete': 'Delete',
  'capture.open': 'Open',
  'capture.deleteTitle': 'Delete capture',
  'capture.deleteConfirm': 'Delete {name}? This cannot be undone.',
  'common.cancel': 'Cancel',
  'lang.label': 'Language',
  'nav.section.overview': 'Overview',
  'nav.overview': 'Overview',
  'nav.section.traffic': 'Traffic',
  'nav.packets': 'Packets',
  'nav.layers': 'Protocol Layers',
  'nav.conversations': 'Conversations / Endpoints',
  'nav.flows': 'Flow Analysis',
  'nav.charts': 'Charts',
  'nav.topology': 'Topology',
  'nav.section.application': 'Application',
  'nav.dns': 'DNS Analysis',
  'nav.http': 'HTTP Transactions',
  'nav.tls': 'TLS / Certificates',
  'nav.credentials': 'Credentials',
  'nav.files': 'Extracted Files',
  'nav.section.security': 'Security',
  'nav.security': 'Security Posture',
  'nav.section.forensics': 'Forensics',
  'nav.hosts': 'Host Inventory',
  'nav.section.reports': 'Reports',
  'nav.report': 'Analysis Report',
  'workspace.back': '← Back to list',
  'workspace.help': 'Help',
  'workspace.loadError': 'Failed to load capture',
  'workspace.notFound': 'Capture not found',
  'workspace.backToList': 'Back to list',
  'workspace.peakThroughput': 'Peak throughput',
  'workspace.sparklineTitle': 'Throughput sparkline (peak bytes per time bucket)',
  'workspace.sparklineAria': 'Throughput sparkline',
  'workspace.switchFile': 'Switch file',
  'workspace.uploadNew': 'Upload new file',
  'workspace.uploaded': 'Uploaded {name}, opening',
  'workspace.uploadFailed': 'Failed to upload {name}: {error}',
  'workspace.listLoadFailed': 'Failed to load list',
  'workspace.listLoadFailedTitle': 'Failed to load capture list; switching is unavailable',
  'workspace.meta.format': 'Format / Link type: ',
  'workspace.meta.packets': 'Packets: ',
  'workspace.meta.bytes': 'Bytes: ',
  'workspace.meta.duration': 'Duration: ',
  'workspace.queued': 'Queued',
  'workspace.queuedHint': 'Waiting for background parsing',
  'workspace.processing': 'Parsing · {percent}% · {count} packets stored',
  'workspace.failed': 'Parsing failed',
  'workspace.unknownError': 'Unknown error',
  'workspace.activeNotice': 'The capture is being parsed; views refresh automatically as progress advances.',
  'common.packets': 'Packets',
  'common.bytes': 'Bytes',
  'common.share': 'Share',
  'common.retrans': 'Retransmission',
  'common.service': 'Service',
  'common.state': 'State',
  'common.transport': 'Transport',
  'common.endpointA': 'Endpoint A',
  'common.endpointB': 'Endpoint B',
  'common.operation': 'Actions',
  'common.startTime': 'Start time',
  'common.duration': 'Duration',
  'common.rate': 'Rate',
  'common.apply': 'Apply',
  'common.reset': 'Reset',
  'common.total': '{total} total',
  'overview.loadError': 'Failed to load statistics',
  'overview.waiting': 'Waiting for parsing…',
  'overview.kpi.packets': 'Packets',
  'overview.kpi.bytes': 'Bytes',
  'overview.kpi.duration': 'Duration',
  'overview.kpi.avgThroughput': 'Avg throughput',
  'overview.kpi.ipEndpoints': 'IP endpoints',
  'overview.kpi.protocols': 'Protocols',
  'overview.protocols.title': 'Protocol Composition',
  'overview.protocols.empty': 'No protocol data',
  'overview.mode.byBytes': 'By bytes',
  'overview.mode.byPackets': 'By packets',
  'overview.timeline.title': 'Traffic Timeline',
  'overview.timeline.empty': 'No timeline data',
  'overview.timeline.seriesPackets': 'Packets',
  'overview.timeline.seriesBytes': 'Bytes',
  'overview.conversations.title': 'Top Conversations',
  'overview.conversations.empty': 'No conversation data',
  'overview.endpoints.title': 'Top Endpoints',
  'overview.endpoints.total': ' ({count} addresses)',
  'overview.endpoints.empty': 'No endpoint data',
  'overview.endpoints.colAddress': 'Address',
  'overview.endpoints.colSplit': 'Sent / Received split (↑ sent / ↓ received)',
  'overview.endpoints.titleSplit': 'Sent / Received',
  'packets.loadError': 'Failed to load packets',
  'packets.detailError': 'Failed to load packet details',
  'packets.placeholder': 'Select a packet to view the protocol tree and hex bytes',
  'packets.filterPlaceholder': 'Display filter, e.g. tcp.port==443 && ip.addr==192.168.1.0/24',
  'packets.portError': 'Port must be an integer between 0 and 65535',
  'packets.filter.protocols': 'Protocols (multi-select)',
  'packets.filter.address': 'Address (exact match)',
  'packets.filter.port': 'Port (0-65535)',
  'packets.filter.keyword': 'Keyword',
  'packets.col.seq': 'No.',
  'packets.col.time': 'Time',
  'packets.col.src': 'Source',
  'packets.col.srcPort': 'Src Port',
  'packets.col.dst': 'Destination',
  'packets.col.dstPort': 'Dst Port',
  'packets.col.protocol': 'Protocol',
  'packets.col.length': 'Length',
  'packets.timeDisplay': 'Time display: ',
  'packets.relative': 'Relative time',
  'packets.absolute': 'Absolute time',
  'packets.kbdHint': '↑ ↓ keys move selection on the current page',
  'packets.export': 'Export results',
  'packets.exportCsv': 'Export CSV',
  'packets.exportPcap': 'Export PCAP',
  'packets.total': '{total} packets',
  'packets.chip.all': 'All',
  'packets.chip.tcp': 'TCP',
  'packets.chip.udp': 'UDP',
  'packets.chip.httpRequest': 'HTTP Request',
  'packets.chip.dns': 'DNS',
  'packets.chip.tlsHandshake': 'TLS Handshake',
  'packets.chip.synNoAck': 'SYN no ACK',
  'packets.chip.retrans': 'Retransmission',
  'packets.chip.rst': 'RST',
  'packets.chip.zeroWindow': 'Zero Window',
  'packets.chip.arp': 'ARP',
  'packets.chip.icmp': 'ICMP',
  'packets.chip.broadcast': 'Broadcast',
  'packets.chip.malformed': 'Malformed',
  'packets.chip.checksumBad': 'Bad checksum',
  'packets.chip.payloadPositive': 'Payload > 0',
  'packets.chip.ipv6': 'IPv6',
  'packets.chip.dhcp': 'DHCP',
  'packets.chip.plaintext': 'Plaintext ports',
  'packets.timeRange.title': 'Time range',
  'packets.timeRange.hint': 'Drag on the chart to select a time range · Double-click to clear',
  'packets.timeRange.earliest': 'Earliest',
  'packets.timeRange.latest': 'Latest',
  'packets.timeRange.clear': 'Clear range',
  'packets.timeRange.empty': 'No timeline data',
  'packets.timeRange.tooltip': 'Drag to select a time range, double-click to clear',
  'packets.timeRange.bucket': '{packets} packets / {bytes} bytes',
  'packets.tree.title': 'Protocol Tree',
  'packets.tree.expandAll': 'Expand all',
  'packets.tree.collapseAll': 'Collapse all',
  'packets.hex.title': 'Hex',
  'packets.hex.bytes': '{count} bytes',
  'packets.hex.empty': 'No raw bytes',
  'layers.title': 'Protocol Layers',
  'layers.loadError': 'Failed to load protocol layers',
  'layers.empty': 'No protocol hierarchy data (reparse old captures)',
  'layers.nodeCount': '{count} protocol nodes',
  'layers.col.layer': 'Protocol Layer',
  'layers.col.packets': 'Packets',
  'layers.col.packetShare': 'Packet Share',
  'layers.col.bytes': 'Bytes',
  'layers.col.byteShare': 'Byte Share',
  'layers.col.avgLength': 'Avg Length',
  'conversations.title': 'Conversations / Endpoints',
  'conversations.loadError': 'Failed to load',
  'conversations.empty': 'No conversation data',
  'conversations.endpointsEmpty': 'No endpoint data',
  'conversations.servicesEmpty': 'No service port data',
  'conversations.tab.ipv4': 'IPv4 Conversations',
  'conversations.tab.ipv6': 'IPv6 Conversations',
  'conversations.tab.tcp': 'TCP Conversations',
  'conversations.tab.udp': 'UDP Conversations',
  'conversations.tab.eth': 'Ethernet Conversations',
  'conversations.tab.endpoints4': 'IPv4 Endpoints',
  'conversations.tab.endpoints6': 'IPv6 Endpoints',
  'conversations.tab.ports': 'Service Ports',
  'conversations.col.ip': 'IP Address',
  'conversations.col.sentPackets': 'Sent Packets',
  'conversations.col.sentBytes': 'Sent Bytes',
  'conversations.col.receivedPackets': 'Received Packets',
  'conversations.col.receivedBytes': 'Received Bytes',
  'conversations.col.firstSeen': 'First Seen',
  'conversations.col.lastSeen': 'Last Seen',
  'conversations.col.port': 'Port',
  'flows.title': 'TCP/UDP Flows',
  'flows.subtitle': 'Flow state/RTT uses metadata from a single parse; click a row for packets, or "Follow stream" for reassembled payload',
  'flows.loadError': 'Failed to load flow analysis',
  'flows.empty': 'No flow data',
  'flows.kpi.total': 'Flows',
  'flows.kpi.tcp': 'TCP flows',
  'flows.kpi.udp': 'UDP flows',
  'flows.kpi.established': 'Established',
  'flows.kpi.retrans': 'Retransmissions',
  'flows.kpi.avgRtt': 'Avg RTT',
  'flows.tab.all': 'All',
  'flows.follow': 'Follow stream',
  'flows.followTitle': 'Follow stream {a} ↔ {b}',
  'flows.streamLoadError': 'Failed to load stream',
  'flows.streamEmpty': 'No stream payload data',
  'flows.truncated': 'Stream exceeds 2 MiB and was truncated',
  'flows.tab.both': 'Both',
  'flows.tab.aToB': 'A → B',
  'flows.tab.bToA': 'B → A',
  'flows.noPayload': '(no payload)',
  'flows.noTextPayload': 'No text payload',
  'charts.loadError': 'Failed to load charts',
  'charts.series.packets': 'Packets',
  'charts.series.bytes': 'Bytes',
  'charts.event.retrans': 'Retransmission',
  'charts.event.dupAck': 'Duplicate ACK',
  'charts.event.zeroWindow': 'Zero Window',
  'charts.event.gap': 'Gap',
  'charts.protocol.title': 'Protocol Throughput',
  'charts.protocol.empty': 'No protocol throughput data',
  'charts.protocol.bytes': 'Bytes',
  'charts.protocol.packets': 'Packets',
  'charts.protocol.logScale': 'Log scale',
  'charts.length.title': 'Packet Length Distribution',
  'charts.length.empty': 'No packet length data',
  'charts.events.title': 'TCP Events',
  'charts.events.empty': 'No TCP events',
  'charts.flags.title': 'TCP Flag Distribution',
  'charts.flags.empty': 'No TCP flag data',
  'charts.services.title': 'Top Service Ports',
  'charts.services.empty': 'No service port data',
  'charts.footnote': 'Charts cover the whole capture; packet lengths are in bytes and services aggregate by transport/port ({packets} packets total, largest bucket {maxBytes}).',
  'topology.kind.internal': 'Internal',
  'topology.kind.external': 'External',
  'topology.kind.multicast': 'Multicast',
  'topology.kind.loopback': 'Loopback',
  'topology.loadError': 'Failed to load topology',
  'topology.empty': 'No topology data',
  'topology.title': 'Topology Graph',
  'topology.nodes': '{count} nodes',
  'topology.hint': 'Node size shows traffic, edges show host-pair traffic; drag to adjust layout, double-click a node to view its packets.',
  'topology.showing': 'Showing {shown} / {total} hosts, {edges} edges',
  'topology.topOnly': ' (top hosts by traffic)',
  'security.severity.critical': 'Critical',
  'security.severity.high': 'High',
  'security.severity.medium': 'Medium',
  'security.severity.low': 'Low',
  'security.severity.info': 'Info',
  'security.category.recon': 'Reconnaissance',
  'security.category.credential': 'Credential Access',
  'security.category.c2': 'Command and Control',
  'security.category.tls': 'Transport Security',
  'security.category.file': 'File Transfer',
  'security.category.exfiltration': 'Data Exfiltration',
  'security.killchain.reconnaissance': 'Reconnaissance',
  'security.killchain.delivery': 'Delivery',
  'security.killchain.credential-access': 'Credential Access',
  'security.killchain.command-and-control': 'Command and Control',
  'security.killchain.exfiltration': 'Exfiltration',
  'security.killchain.defense-evasion': 'Defense Evasion',
  'security.triage.pending': 'Pending',
  'security.triage.investigating': 'Investigating',
  'security.triage.confirmed': 'Confirmed',
  'security.triage.dismissed': 'Dismissed',
  'security.triage.escalated': 'Escalated',
  'security.rule.port_scan': 'Port Scan Suspicion',
  'security.rule.suspicious_port': 'Suspicious Port Traffic',
  'security.rule.arp_spoof': 'ARP Spoofing Suspicion',
  'security.rule.cleartext_credentials': 'Cleartext Credentials',
  'security.rule.dns_tunnel': 'DNS Tunneling Suspicion',
  'security.rule.dga_domain': 'Suspected DGA Domain',
  'security.rule.weak_tls': 'Weak TLS Version',
  'security.rule.suspicious_cert': 'Suspicious TLS Certificate',
  'security.rule.suspicious_file': 'Suspicious File Transfer',
  'security.rule.icmp_sweep': 'ICMP Sweep Suspicion',
  'security.rule.weak_cipher': 'Weak TLS Cipher Suite',
  'security.rule.large_transfer': 'Large Data Transfer Suspicion',
  'security.rule.tcp_syn_flood': 'TCP SYN Flood Suspicion',
  'security.rule.tcp_rst_flood': 'TCP RST Flood Suspicion',
  'security.rule.tcp_retransmission_burst': 'TCP Retransmission Burst',
  'security.rule.tcp_dup_ack_burst': 'TCP Duplicate ACK Burst',
  'security.rule.tcp_zero_window': 'TCP Zero Window Anomaly',
  'security.rule.tcp_gap_burst': 'TCP Sequence Gap Burst',
  'security.rule.malformed_packet': 'Malformed Packet',
  'security.rule.icmp_flood': 'ICMP Flood Suspicion',
  'security.rule.dns_nxdomain_burst': 'DNS NXDOMAIN Burst',
  'security.rule.dns_txt_burst': 'DNS TXT Query Burst',
  'security.rule.dns_suspicious_tld': 'Suspicious TLD Query',
  'security.rule.dns_excessive_query_length': 'Excessive DNS Query Length',
  'security.rule.http_directory_traversal': 'HTTP Directory Traversal Attempt',
  'security.rule.http_sql_injection': 'HTTP SQL Injection Attempt',
  'security.rule.http_xss_attempt': 'HTTP XSS Attempt',
  'security.rule.http_path_probe': 'HTTP Path Probe Suspicion',
  'security.rule.http_error_burst': 'HTTP Error Response Burst',
  'security.rule.http_sensitive_path_scan': 'HTTP Sensitive Path Scan',
  'security.rule.http_suspicious_method': 'Suspicious HTTP Method',
  'security.rule.http_large_upload': 'Large HTTP Upload',
  'security.rule.cert_weak_key': 'Weak Certificate Key Length',
  'security.rule.cert_sha1_signature': 'Weak Certificate Signature Algorithm',
  'security.rule.tls_ja3_known_bad': 'Known Malicious TLS Fingerprint',
  'security.rule.tls_sni_suspicious': 'Suspicious TLS SNI Domain',
  'security.rule.snmp_default_community': 'SNMP Default Community',
  'security.rule.telnet_plaintext': 'Telnet Plaintext Authentication',
  'security.rule.credential_high_volume': 'High-Volume Credential Activity',
  'security.rule.many_destinations': 'Host Contacting Many Destinations',
  'security.rule.dns_query_burst': 'DNS Query Burst',
  'security.rule.file_script_transfer': 'Script File Transfer',
  'security.rule.beacon_regular': 'Regular Beacon Callback',
  'security.rule.beacon_jitter': 'Jittered Beacon Callback',
  'security.rule.long_connection': 'Long-Lived Low-Volume Connection',
  'security.entity.ip': 'IP',
  'security.entity.domain': 'Domain',
  'security.entity.mac': 'MAC',
  'security.entity.hash': 'Hash',
  'security.entity.file': 'File',
  'security.entity.other': 'Other',
  'security.audit.triage': 'Triage Updated',
  'security.audit.suppression.create': 'Suppression Added',
  'security.audit.suppression.delete': 'Suppression Deleted',
  'security.audit.case.create': 'Case Created',
  'security.audit.case.delete': 'Case Deleted',
  'security.allSeverities': 'All severities',
  'security.allCategories': 'All categories',
  'report.format.markdown.label': 'Export Markdown',
  'report.format.markdown.description': 'Readable text report for tickets or notes',
  'report.format.html.label': 'Export HTML',
  'report.format.html.description': 'Self-contained offline HTML report, ready to print or save as PDF',
  'report.format.json.label': 'Export JSON',
  'report.format.json.description': 'Complete structured analysis data for external systems',
  'report.format.csv.label': 'Export CSV',
  'report.format.csv.description': 'Security findings CSV, one alert per row',
  'report.format.pcap.label': 'Export PCAP',
  'report.format.pcap.description': 'All raw packets of the capture (classic pcap)',
  'report.format.ioc.label': 'Export IoC',
  'report.format.ioc.description': 'IoC indicator list (tab-separated text)',
  'report.format.ioccsv.label': 'Export IoC CSV',
  'report.format.ioccsv.description': 'Security IoC indicators CSV with level/score/confidence/techniques',
  'report.format.assets.label': 'Export Assets CSV',
  'report.format.assets.description': 'Host inventory with Geo/ASN and asset risk scores as CSV',
  'hosts.dhcp.discover': 'Discover',
  'hosts.dhcp.offer': 'Offer',
  'hosts.dhcp.request': 'Request',
  'hosts.dhcp.ack': 'Ack',
  'hosts.dhcp.nak': 'Nak',
  'hosts.dhcp.release': 'Release',
  'hosts.dhcp.decline': 'Decline',
  'hosts.dhcp.inform': 'Inform',
  'hosts.title': 'Host Inventory & Forensics',
  'hosts.subtitle': 'Based on parsed host, ARP and DHCP facts; click a row to view packets; host list loads up to the first 500 hosts',
  'hosts.kpi.total': 'Total hosts',
  'hosts.kpi.named': 'Named hosts',
  'hosts.kpi.vendor': 'Hosts with vendor MAC',
  'hosts.kpi.arp': 'ARP bindings',
  'hosts.kpi.dhcp': 'DHCP events',
  'hosts.tab.hosts': 'Hosts',
  'hosts.tab.arp': 'ARP Bindings',
  'hosts.tab.dhcp': 'DHCP Events',
  'hosts.col.hostname': 'Hostname',
  'hosts.col.os': 'OS',
  'hosts.col.macs': 'MAC / Vendor',
  'hosts.col.packets': 'Packets',
  'hosts.col.bytes': 'Bytes',
  'hosts.col.ports': 'Ports',
  'hosts.col.first': 'First Seen',
  'hosts.col.last': 'Last Seen',
  'hosts.col.vendor': 'Vendor',
  'hosts.col.seq': 'No.',
  'hosts.col.time': 'Time',
  'hosts.col.kind': 'Type',
  'hosts.col.allocatedIp': 'Assigned IP',
  'hosts.error.load': 'Failed to load host data',
  'hosts.error.hosts': 'Failed to load host inventory',
  'hosts.error.arp': 'Failed to load ARP bindings',
  'hosts.error.dhcp': 'Failed to load DHCP events',
  'hosts.empty.hosts': 'No host data',
  'hosts.empty.filtered': 'No matching hosts',
  'hosts.empty.arp': 'No ARP binding data',
  'hosts.empty.dhcp': 'No DHCP event data',
  'hosts.search.placeholder': 'Search by IP, hostname, OS, vendor, MAC or port',
  'hosts.filter.total': '{count} filtered',
  'report.title': 'Analysis Report',
  'report.subtitle': 'Summarize traffic, application-layer and security posture results for this capture; generated on demand',
  'report.refreshError': 'Failed to refresh report',
  'report.loadError': 'Failed to load analysis report',
  'report.retry': 'Retry',
  'report.empty': 'No report data',
  'report.parsingNote': 'The capture is being parsed; report data may be incomplete and refreshes automatically when parsing finishes.',
  'report.refresh': 'Refresh',
  'report.kpi.packets': 'Packets',
  'report.kpi.bytes': 'Bytes',
  'report.kpi.duration': 'Duration',
  'report.kpi.alerts': 'Alerts',
  'report.kpi.assets': 'Assets',
  'report.kpi.iocs': 'IoCs',
  'report.kpi.credentials': 'Credentials',
  'report.kpi.files': 'Extracted Files',
  'report.card.security': 'Security Posture',
  'report.card.assetsIocs': 'Assets & IoCs',
  'report.assetRanking': 'Asset Risk Ranking',
  'report.iocList': 'IoC Indicators',
  'report.card.traffic': 'Traffic Overview',
  'report.protocols': 'Protocol Distribution',
  'report.hosts': 'Host Inventory',
  'report.flows': 'Flows (by bytes desc)',
  'report.card.application': 'Application Summary',
  'report.card.workflow': 'Cases & Suppressions',
  'report.cases': 'Cases',
  'report.suppressions': 'Suppression Rules',
  'report.col.severity': 'Severity',
  'report.col.rule': 'Rule',
  'report.col.title': 'Title',
  'report.col.status': 'Status',
  'report.col.evidence': 'Evidence Packet',
  'report.col.filter': 'Filter',
  'report.col.asset': 'Asset',
  'report.col.kind': 'Type',
  'report.col.score': 'Score',
  'report.col.level': 'Level',
  'report.col.confidence': 'Confidence',
  'report.col.alerts': 'Alerts',
  'report.col.techniques': 'Techniques',
  'report.col.indicator': 'Indicator',
  'report.col.protocol': 'Protocol',
  'report.col.hostname': 'Hostname',
  'report.col.os': 'OS Guess',
  'report.col.transport': 'Transport',
  'report.col.service': 'Service',
  'report.col.state': 'State',
  'report.col.caseAlerts': 'Linked Alerts',
  'report.col.note': 'Note',
  'report.col.entityValue': 'Entity Value',
  'report.allEntities': 'All entities',
  'report.col.item': 'Item',
  'report.col.count': 'Count',
  'report.summary.dns': 'DNS Transactions',
  'report.summary.http': 'HTTP Transactions',
  'report.summary.tls': 'TLS Sessions',
  'report.summary.certs': 'Certificates',
  'report.summary.credentials': 'Credentials',
  'report.summary.files': 'Extracted Files',
  'help.title': 'Help',
  'help.back': '← Back to list',
  'help.quickStart': 'Quick Start',
  'help.step.upload': 'Click or drag pcap / pcapng / snoop files on the home page; the backend parses them in batches and stores each packet in the database.',
  'help.step.open': 'Once parsing finishes click "Open" to enter the workspace; you can switch or upload other captures from the top bar at any time.',
  'help.step.navigate': 'Use the left navigation to browse traffic, application, security, host forensics and analysis report views.',
  'help.step.report': 'Preview the summary and export Markdown / HTML / JSON / CSV / PCAP / IoC / IoC CSV / Assets CSV on the Analysis Report page.',
  'help.filtersTitle': 'Display Filters',
  'help.filtersHint': 'Supports field comparisons (==, !=, >, <, >=, <=), substring matching (contains), regex matching (matches "pattern"), protocol predicates and && / || / ! combinations; quick chips on the Packets page fill common filters.',
  'help.col.expression': 'Expression',
  'help.col.description': 'Description',
  'help.col.keys': 'Keys',
  'help.col.action': 'Action',
  'help.col.ruleId': 'Rule ID',
  'help.col.format': 'Format',
  'help.col.entry': 'Export entry',
  'help.col.method': 'Method',
  'help.col.path': 'Path',
  'help.col.view': 'View',
  'help.col.usage': 'Purpose',
  'help.shortcutsTitle': 'Keyboard Shortcuts',
  'help.viewsTitle': 'Workspace Views',
  'help.viewName.overview': 'Overview',
  'help.viewDesc.overview': 'KPIs, protocol share, traffic timeline, top conversations and endpoints',
  'help.viewName.packets': 'Packets',
  'help.viewDesc.packets': 'Display filters, quick chips, time range, protocol tree and hex linkage',
  'help.viewName.layers': 'Protocol Layers',
  'help.viewDesc.layers': 'Packet and byte counts aggregated by parent/child layer',
  'help.viewName.conversations': 'Conversations / Endpoints',
  'help.viewDesc.conversations': 'IP/TCP/UDP/Ethernet conversations, endpoints and service port ranking',
  'help.viewName.flows': 'Flow Analysis',
  'help.viewDesc.flows': 'TCP/UDP flow state, RTT, retransmissions and Follow Stream',
  'help.viewName.charts': 'Charts',
  'help.viewDesc.charts': 'Protocol throughput, packet lengths, TCP events, TCP flags and top services',
  'help.viewName.topology': 'Topology',
  'help.viewDesc.topology': 'Force-directed graph of hosts and communication edges',
  'help.viewName.app': 'Application',
  'help.viewDesc.app': 'DNS analysis, HTTP transactions, TLS / certificates, credentials, extracted files',
  'help.viewName.security': 'Security Posture',
  'help.viewDesc.security': 'Security alerts, asset ranking, IoCs, cases, suppressions and audit log',
  'help.viewName.hosts': 'Host Inventory',
  'help.viewDesc.hosts': 'Hosts, ARP bindings and DHCP events',
  'help.viewName.report': 'Analysis Report',
  'help.viewDesc.report': 'Report preview and Markdown/HTML/JSON/CSV/PCAP/IoC/IoC CSV/Assets CSV exports',
  'help.rulesTitle': 'Security Detection Rules',
  'help.formatsTitle': 'Report Export Formats',
  'help.apiTitle': 'API Overview',
  'help.apiHint': 'All endpoints live under /api/v1 and return JSON or a file download (errors use {"error":{"code":"...","message":"..."}}).',
  'help.filter.tcp': 'All TCP packets',
  'help.filter.ip': 'Source or destination IP is 10.0.0.1',
  'help.filter.port': 'Source or destination TCP port is 443',
  'help.filter.http': 'HTTP request packets',
  'help.filter.dns': 'DNS query name contains example',
  'help.filter.tls': 'TLS SNI equals example.com',
  'help.filter.icmp': 'ICMP/ICMPv6 involving the given IP',
  'help.filter.regex': 'HTTP request URI matches regex ^/api/',
  'help.shortcut.nav': 'Move to the previous / next packet in the packet workbench',
  'help.shortcut.apply': 'Apply the display filter from the filter input',
  'help.shortcut.esc': 'Close the current drawer or popup',
  'help.api.health': 'Service health check',
  'help.api.captures': 'List captures (paged / filtered)',
  'help.api.upload': 'Upload pcap / pcapng / snoop and queue for parsing',
  'help.api.packets': 'Query packets (structured filters + display filter)',
  'help.api.security': 'Get the security posture report (alerts/assets/IoCs)',
  'help.api.report': 'Get the full analysis report JSON',
  'help.api.reportExport': 'Export the report (markdown/html/json/csv/ioc/pcap)',
  'app.status.matched': 'Matched',
  'app.status.unanswered': 'Unanswered',
  'app.status.incomplete': 'Incomplete',
  'app.status.orphan': 'Orphan Response',
  'app.download': 'Download',
  'app.col.seq': 'No.',
  'app.col.client': 'Client',
  'app.col.server': 'Server',
  'app.col.result': 'Result',
  'app.dns.title': 'DNS Analysis',
  'app.dns.subtitle': 'Queries and responses are paired by ID and endpoints; click a row to view related packets',
  'app.dns.loadError': 'Failed to load DNS analysis',
  'app.dns.empty': 'No DNS transaction data',
  'app.dns.kpi.queries': 'Queries',
  'app.dns.kpi.responses': 'Responses',
  'app.dns.kpi.matched': 'Matched',
  'app.dns.kpi.unanswered': 'Unanswered',
  'app.dns.kpi.orphans': 'Orphan responses',
  'app.dns.kpi.avgLatency': 'Average latency',
  'app.dns.col.domain': 'Domain',
  'app.dns.col.type': 'Type',
  'app.dns.col.response': 'Response',
  'app.dns.col.latency': 'Latency',
  'app.dns.col.answers': 'Answers',
  'app.http.title': 'HTTP Transactions',
  'app.http.subtitle': 'Requests and responses are paired in TCP connection order; click a row to view related packets',
  'app.http.loadError': 'Failed to load HTTP transactions',
  'app.http.empty': 'No HTTP transaction data',
  'app.http.kpi.requests': 'Requests',
  'app.http.kpi.responses': 'Responses',
  'app.http.kpi.matched': 'Matched',
  'app.http.kpi.incomplete': 'Incomplete',
  'app.http.kpi.orphans': 'Orphan responses',
  'app.http.kpi.avgDuration': 'Average duration',
  'app.http.col.method': 'Method',
  'app.http.col.status': 'Status',
  'app.http.col.duration': 'Duration',
  'app.http.col.body': 'Response Body',
  'app.http.col.transport': 'Transport',
  'app.http.col.preview': 'Response Preview',
  'app.tls.title': 'TLS Analysis',
  'app.tls.subtitle': 'ClientHello/ServerHello are paired by TCP connection; click a row to view related packets',
  'app.tls.loadError': 'Failed to load TLS analysis',
  'app.tls.empty': 'No TLS session data',
  'app.tls.certTitle': 'Certificates',
  'app.tls.certSubtitle': 'Parses X.509 certificates from TLS Certificate messages; click download to get the DER file',
  'app.tls.certLoadError': 'Failed to load certificates',
  'app.tls.certEmpty': 'No certificate data',
  'app.tls.certTotal': '{total} certificates',
  'app.tls.kpi.matched': 'Matched handshakes',
  'app.tls.kpi.incomplete': 'Incomplete',
  'app.tls.kpi.orphans': 'Orphan responses',
  'app.tls.kpi.uniqueSni': 'Unique SNIs',
  'app.tls.kpi.oldVersions': 'Old version handshakes',
  'app.tls.kpi.certTotal': 'Total certificates',
  'app.tls.kpi.selfSigned': 'Self-signed certificates',
  'app.tls.col.version': 'Version',
  'app.tls.col.cipher': 'Cipher Suite',
  'app.tls.col.serial': 'Serial Number',
  'app.tls.col.validity': 'Validity',
  'app.tls.col.signatureAlgorithm': 'Signature Algorithm',
  'app.tls.col.publicKey': 'Public Key',
  'app.tls.selfSigned': 'Self-signed',
  'app.credentials.title': 'Plaintext Credentials',
  'app.credentials.subtitle': 'Extracted from single-packet HTTP and FTP payloads; click a row to view related packets',
  'app.credentials.loadError': 'Failed to load plaintext credentials',
  'app.credentials.empty': 'No plaintext credential data',
  'app.credentials.kpi.total': 'Total credentials',
  'app.credentials.kpi.withPassword': 'With password',
  'app.credentials.kpi.withToken': 'With token',
  'app.credentials.col.source': 'Source',
  'app.credentials.col.username': 'Username',
  'app.credentials.col.password': 'Password',
  'app.credentials.col.token': 'Token',
  'app.credentials.col.detail': 'Detail',
  'app.credentials.source.http_basic': 'HTTP Basic',
  'app.credentials.source.http_bearer': 'HTTP Bearer',
  'app.credentials.source.http_cookie': 'HTTP Cookie',
  'app.credentials.source.http_set_cookie': 'HTTP Set-Cookie',
  'app.credentials.source.http_form': 'HTTP Form',
  'app.credentials.source.http_json': 'HTTP JSON',
  'app.credentials.source.http_digest': 'HTTP Digest',
  'app.credentials.source.http_auth': 'HTTP Authorization',
  'app.credentials.source.http_api_key': 'HTTP API Key',
  'app.credentials.source.http_param': 'HTTP Sensitive Param',
  'app.credentials.source.token_jwt': 'JWT Token',
  'app.credentials.source.token_accesskey': 'Cloud AccessKey',
  'app.credentials.source.sensitive_phone': 'Phone Number',
  'app.credentials.source.sensitive_idcard': 'ID Card',
  'app.credentials.source.telnet': 'Telnet',
  'app.credentials.source.smtp': 'SMTP',
  'app.credentials.source.pop3': 'POP3',
  'app.credentials.source.imap': 'IMAP',
  'app.credentials.source.irc': 'IRC',
  'app.credentials.source.redis': 'Redis',
  'app.credentials.source.snmp': 'SNMP',
  'app.credentials.source.radius': 'RADIUS',
  'app.credentials.source.mqtt': 'MQTT',
  'app.credentials.source.ldap': 'LDAP',
  'app.credentials.source.ftp': 'FTP',
  'app.files.title': 'Extracted Files',
  'app.files.subtitle': 'Extracted from HTTP, TFTP, SMB, and TLS-decrypted traffic (1 MiB per file max); click download to get the raw bytes',
  'app.files.loadError': 'Failed to load file list',
  'app.files.empty': 'No extracted file data',
  'app.files.kpi.total': 'Total files',
  'app.files.kpi.totalBytes': 'Total size',
  'app.files.col.filename': 'Filename',
  'app.files.col.source': 'Source',
  'app.files.col.contentType': 'Content Type',
  'app.files.col.size': 'Size',
  'app.files.col.magic': 'Magic Bytes',
  'security.title': 'Security Analysis & Posture',
  'security.subtitle': 'Evaluates host and application-layer facts with built-in detection rules; click an alert row to view related packets',
  'security.loadError': 'Failed to load security report',
  'security.error.suppressions': 'Failed to load suppression rules',
  'security.error.cases': 'Failed to load cases',
  'security.error.audit': 'Failed to load audit log',
  'security.kpi.total': 'Total alerts',
  'security.kpi.critical': 'Critical',
  'security.kpi.high': 'High',
  'security.kpi.medium': 'Medium',
  'security.kpi.assets': 'Asset risk',
  'security.kpi.iocs': 'Threat indicators',
  'security.kpi.suppressed': 'Suppressed',
  'security.tab.alerts': 'Alert Queue',
  'security.tab.assets': 'Asset Risk Ranking',
  'security.tab.iocs': 'IoC Indicators',
  'security.tab.cases': 'Cases',
  'security.tab.suppressions': 'Suppression Rules',
  'security.tab.audit': 'Audit Log',
  'security.empty.alerts': 'No alert data',
  'security.empty.assets': 'No asset risk data',
  'security.empty.iocs': 'No threat indicator data',
  'security.empty.cases': 'No cases',
  'security.empty.suppressions': 'No suppression rules',
  'security.empty.audit': 'No audit events',
  'security.col.severity': 'Severity',
  'security.col.triageStatus': 'Triage Status',
  'security.col.ruleTitle': 'Rule / Title',
  'security.col.killChain': 'Kill Chain Stage',
  'security.col.category': 'Category',
  'security.col.description': 'Description',
  'security.col.entities': 'Entities',
  'security.col.evidence': 'Evidence Packet',
  'security.col.firstSeen': 'First Seen',
  'security.col.asset': 'Asset',
  'security.col.kind': 'Type',
  'security.col.riskScore': 'Risk Score',
  'security.col.score': 'Score',
  'security.col.confidence': 'Confidence',
  'security.col.level': 'Level',
  'security.col.alerts': 'Alerts',
  'security.col.signals': 'Matched Signals',
  'security.col.indicator': 'Indicator',
  'security.col.rule': 'Rule',
  'security.col.matchValue': 'Match Value',
  'security.col.note': 'Note',
  'security.col.createdAt': 'Created At',
  'security.col.case': 'Case',
  'security.col.linkedAlerts': 'Linked Alerts',
  'security.col.updatedAt': 'Updated At',
  'security.col.time': 'Time',
  'security.col.action': 'Action',
  'security.col.target': 'Target',
  'security.col.detail': 'Detail',
  'security.col.actor': 'Actor',
  'security.allEntities': 'All entities',
  'security.action.delete': 'Delete',
  'security.action.triage': 'Triage',
  'security.suppression.valuePlaceholder': 'Entity value to match (leave empty to suppress the whole rule)',
  'security.suppression.notePlaceholder': 'Suppression note (optional)',
  'security.suppression.add': 'Add Suppression',
  'security.suppression.deleteTitle': 'Delete this suppression rule?',
  'security.suppression.updated': 'Suppression rule updated',
  'security.suppression.added': 'Suppression rule added',
  'security.suppression.addFailed': 'Failed to add suppression rule: {error}',
  'security.suppression.deleted': 'Suppression rule deleted',
  'security.suppression.deleteFailed': 'Failed to delete suppression rule: {error}',
  'security.case.titlePlaceholder': 'Case title',
  'security.case.notePlaceholder': 'Case note (optional)',
  'security.case.alertsPlaceholder': 'Select linked alerts',
  'security.case.create': 'Create Case',
  'security.case.deleteTitle': 'Delete this case?',
  'security.case.titleRequired': 'Enter a case title',
  'security.case.alertsRequired': 'Select at least one alert',
  'security.case.created': 'Case created',
  'security.case.createFailed': 'Failed to create case: {error}',
  'security.case.deleted': 'Case deleted',
  'security.case.deleteFailed': 'Failed to delete case: {error}',
  'security.caseAlertLabel': '{severity} {title} ({rule})',
  'security.triage.title': 'Triage Alert',
  'security.triage.titleAlert': 'Triage Alert: {title}',
  'security.triage.status': 'Triage Status',
  'security.triage.note': 'Note',
  'security.triage.notePlaceholder': 'Triage note (optional)',
  'security.triage.ruleInfo': 'Rule {rule} ({ruleId}) · Evidence packet #{seq}',
  'security.triage.save': 'Save Triage',
  'security.triage.saved': 'Triage status saved',
  'security.triage.saveFailed': 'Failed to save triage: {error}',
  'app.tls.decrypt.title': 'TLS Decryption',
  'app.tls.decrypt.subtitle': 'Import an SSLKEYLOGFILE or read pcapng DSB keys automatically to decrypt TLS 1.2 / 1.3 AES-GCM and ChaCha20-Poly1305 application data; HTTP/1.1 and HTTP/2 plaintext previews are available',
  'app.tls.decrypt.keys.none': 'No TLS keys imported',
  'app.tls.decrypt.keys.summary': '{count} keys imported',
  'app.tls.decrypt.keys.import': 'Import Keys',
  'app.tls.decrypt.keys.clear': 'Clear Keys',
  'app.tls.decrypt.keys.clearTitle': 'Clear all TLS keys for this capture?',
  'app.tls.decrypt.keys.clearOk': 'Clear',
  'app.tls.decrypt.keys.cleared': 'TLS keys cleared',
  'app.tls.decrypt.keys.clearFailed': 'Failed to clear TLS keys: {error}',
  'app.tls.decrypt.keys.modalTitle': 'Import TLS Keys',
  'app.tls.decrypt.keys.fileLabel': 'Choose keylog file',
  'app.tls.decrypt.keys.pastePlaceholder': 'Paste SSLKEYLOGFILE content (one LABEL CLIENT_RANDOM SECRET per line)',
  'app.tls.decrypt.keys.hint': 'Stored only for this capture; supports TLS 1.2 CLIENT_RANDOM and TLS 1.3 traffic secrets; keylog files up to 1 MiB.',
  'app.tls.decrypt.keys.tooLarge': 'Keylog file is too large (max 1 MiB)',
  'app.tls.decrypt.keys.importConfirm': 'Import',
  'app.tls.decrypt.keys.empty': 'Paste or choose keylog content',
  'app.tls.decrypt.keys.imported': 'Imported {accepted} valid keys, skipped {skipped} lines',
  'app.tls.decrypt.keys.importFailed': 'Failed to import TLS keys: {error}',
  'app.tls.decrypt.loadKeysError': 'Failed to load TLS keys',
  'app.tls.decrypt.loadError': 'Failed to load TLS decrypt results',
  'app.tls.decrypt.empty': 'No TLS connections',
  'app.tls.decrypt.kpi.decrypted': 'Decrypted sessions',
  'app.tls.decrypt.kpi.noKey': 'No key',
  'app.tls.decrypt.kpi.unsupported': 'Unsupported cipher',
  'app.tls.decrypt.kpi.failed': 'Decrypt failed',
  'app.tls.decrypt.kpi.bytes': 'Plaintext bytes',
  'app.tls.decrypt.kpi.http2': 'HTTP/2 sessions',
  'app.tls.decrypt.col.protocol': 'Protocol',
  'app.tls.decrypt.col.status': 'Status',
  'app.tls.decrypt.col.bytes': 'Plaintext Bytes',
  'app.tls.decrypt.col.preview': 'Preview',
  'app.tls.decrypt.status.decrypted': 'Decrypted',
  'app.tls.decrypt.status.noKey': 'No key',
  'app.tls.decrypt.status.unsupportedCipher': 'Unsupported cipher',
  'app.tls.decrypt.status.decryptFailed': 'Decrypt failed',
  'app.tls.decrypt.status.noAppData': 'No app data',
  'app.tls.decrypt.status.incomplete': 'Incomplete handshake',
  'app.tls.decrypt.protocol.unknown': 'Unknown',
  'app.http2.title': 'HTTP/2 Transactions',
  'app.http2.subtitle': 'Frames and HPACK headers reconstructed from plaintext h2c and decrypted TLS h2 traffic; encrypted connections appear after importing TLS keys',
  'app.http2.loadError': 'Failed to load HTTP/2 transactions',
  'app.http2.empty': 'No HTTP/2 transaction data',
  'app.http2.kpi.total': 'Transactions',
  'app.http2.kpi.matched': 'Matched',
  'app.http2.kpi.incomplete': 'Incomplete',
  'app.http2.kpi.encrypted': 'Decrypted',
  'app.http2.kpi.plaintext': 'Plaintext',
  'app.http2.col.stream': 'Stream ID',
  'app.http2.col.transport': 'Transport',
  'app.http2.col.authority': 'Authority',
  'app.http2.col.path': 'Path',
  'app.http2.col.contentType': 'Content Type',
  'app.http2.col.requestBody': 'Request Body',
  'app.http2.col.responseBody': 'Response Body',
  'app.http2.col.preview': 'Preview',
  'nav.intel': 'Threat Intel',
  'hosts.col.geo': 'Geo / ASN',
  'hosts.col.internal': 'Internal',
  'intel.title': 'Threat Intelligence',
  'intel.subtitle': 'Offline scoring of IPs, domains, URLs, TLS fingerprints, certificates, files and hashes using local IoC library, allowlist and GeoIP/ASN data',
  'intel.loadError': 'Failed to load threat intelligence',
  'intel.empty': 'No threat indicators',
  'intel.kpi.total': 'Total indicators',
  'intel.kpi.local': 'Local IoC matches',
  'intel.kpi.allowlisted': 'Allowlisted',
  'intel.kpi.internal': 'Internal IPs',
  'intel.kpi.public': 'Public IPs',
  'intel.filter.kind': 'Kind',
  'intel.filter.level': 'Level',
  'intel.filter.search': 'Filter indicator / signal / country / ASN',
  'intel.col.indicator': 'Indicator',
  'intel.col.kind': 'Kind',
  'intel.col.level': 'Level',
  'intel.col.score': 'Score',
  'intel.col.confidence': 'Confidence',
  'intel.col.geo': 'Geo / ASN',
  'intel.col.sources': 'Sources',
  'intel.col.signals': 'Signals / Notes',
  'intel.col.external': 'External Intel',
  'intel.libraries.iocs': 'Local IoC Library',
  'intel.libraries.allowlist': 'Allowlist',
  'intel.libraries.geoip': 'GeoIP / ASN',
  'intel.libraries.count': '{count} entries',
  'intel.import.iocs': 'Import IoC Library',
  'intel.import.allowlist': 'Import Allowlist',
  'intel.import.geoip': 'Import GeoIP',
  'intel.import.title.iocs': 'Import Local IoC Library',
  'intel.import.title.allowlist': 'Import Local Allowlist',
  'intel.import.title.geoip': 'Import Local GeoIP / ASN',
  'intel.import.placeholder.iocs': 'One per line: IP / CIDR / domain / URL / 40- or 64-hex hash / 32-hex JA3 / filename; lines starting with # or // are comments; comma, semicolon or tab separators allowed',
  'intel.import.placeholder.allowlist': 'One per line: IP / CIDR / domain / URL / hash or filename (auto-detected); lines starting with # or // are comments',
  'intel.import.placeholder.geoip': 'One per line: cidr,country,country_code,asn,org (quoted fields and empty columns allowed) e.g. 8.8.8.0/24,United States,US,AS15169,Google LLC',
  'intel.import.mode': 'Import Mode',
  'intel.import.mode.append': 'Append',
  'intel.import.mode.replace': 'Replace',
  'intel.import.submit': 'Import',
  'intel.import.cancel': 'Cancel',
  'intel.import.success': 'Imported {imported}, skipped {skipped}, {total} total',
  'intel.import.error': 'Import failed',
  'intel.clear.iocs': 'Clear IoC Library',
  'intel.clear.allowlist': 'Clear Allowlist',
  'intel.clear.geoip': 'Clear GeoIP',
  'intel.clear.success': 'Cleared',
  'intel.clear.error': 'Clear failed',
  'intel.refresh': 'Refresh',
  'intel.kind.all': 'All kinds',
  'intel.kind.ip': 'IP',
  'intel.kind.domain': 'Domain',
  'intel.kind.url': 'URL',
  'intel.kind.hash': 'Hash',
  'intel.kind.ja3': 'JA3',
  'intel.kind.ja4': 'JA4',
  'intel.kind.file': 'File',
  'intel.kind.cert': 'Certificate',
  'intel.level.all': 'All levels',
  'intel.level.critical': 'Critical',
  'intel.level.high': 'High',
  'intel.level.medium': 'Medium',
  'intel.level.low': 'Low',
  'intel.level.info': 'Info',
  'intel.level.internal': 'Internal',
  'intel.level.clean': 'Clean',
  'intel.level.allow': 'Allowlisted',
};

export const messages: Record<Lang, Record<MessageKey, string>> = { zh, en };

export function normalizeLang(value: string | null | undefined): Lang {
  return value?.toLowerCase() === 'en' ? 'en' : 'zh';
}

export function loadLang(storage?: Pick<Storage, 'getItem'> | null): Lang {
  if (!storage) return 'zh';
  try {
    return normalizeLang(storage.getItem(LANG_STORAGE_KEY));
  } catch {
    return 'zh';
  }
}

export function persistLang(lang: Lang, storage?: Pick<Storage, 'setItem'> | null): void {
  if (!storage) return;
  try {
    storage.setItem(LANG_STORAGE_KEY, lang);
  } catch {
    return;
  }
}

export function translate(lang: Lang, key: MessageKey, vars?: Record<string, string | number>): string {
  const template = messages[lang]?.[key] ?? messages.zh[key] ?? key;
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) => {
    const value = vars[name];
    return value === undefined ? match : String(value);
  });
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && npm test -- --run && npm run build && npm run e2e`

Expected: PASS（Vitest 25/98；Playwright 25 个验收全部通过，含第 25 个 `detect periodic beacon behavior`）。

- [ ] **Step 5: 提交**

```bash
git add web/src/lib/security.ts web/src/lib/securityWorkflow.test.ts web/src/i18n/messages.ts web/src/i18n/messages.test.ts web/e2e/fixtures.ts web/e2e/acceptance.spec.ts
git commit -m "feat: label behavior rules and add beacon e2e"
```

---

## 执行后修订（2026-12-18）

按 Subagent-driven 方式在 worktree `behavior-beaconing` 执行 2 个任务并 fast-forward 合并到本地 `main`。实现提交：`bbe33f4`（Task 1 连接事实与 3 条行为规则）、`bb011cd`（Task 2 前端 45 条规则标签与第 25 个 e2e）、`4e8ad3c`（终审修复：TCP 行为规则要求观测到客户端 SYN、双端 IP 合法性校验、移除重复规则 ID 注册与补测试）。任务评审 Task 1/2 Approved；整分支终审 With fixes（2 Important：`buildDemoPcap` 35 条无 SYN 单包 HTTP 流被误报为信标；单侧非法 IP 生成不可编译 `ip.addr==bad` 过滤）→ `4e8ad3c` 修复经定向复审全部 ADDRESSED、READY。合并后 `main` 代码提交 `4e8ad3c`；本计划文件代码块已同步，spec §17.29 与路线图同步更新。

### 最终验证（合并后 main，`4e8ad3c`）

- Go：`gofmt`/`go vet` 干净，`go test -count=1 -v ./...` 全通过，顶层 PASS 426、FAIL 0（起点 422；新增 security 2、store 2 个测试函数）；无依赖/迁移变化。
- 前端：tsc 通过，Vitest 25/98，构建成功，Playwright 25/25（约 1.3 分钟，含第 25 个 `detect periodic beacon behavior`）。
- 限制与裁决：TCP 行为分析要求 SYN 握手（中段抓包无 SYN 不检）；UDP 按 5 元组单连接；阈值/排除端口固定不可配置；告警过滤含 `ip.addr` 双端与 `port==`（未限定 tcp/udp）；无鉴权。
