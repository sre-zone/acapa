# TCP/UDP 流分析与 Follow Stream Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 PacketLens 阶段 4a：从既有 packets 元数据查询时聚合 TCP/UDP 流（规范化端点、双向计数、TCP 状态、握手 RTT、重传/异常计数、服务、速率、排序/分页/汇总）；从 packet_details.raw 重组 Follow Stream 载荷；提供 `/flows` 与 `/flows/stream` API；前端新增“流分析”页面与追踪流抽屉及独立夹具验收。

**Architecture:** 不新增迁移；新增纯计算包 `internal/flow`（流聚合 `BuildFlows` + 状态机/RTT/异常计数、排序/汇总、TCP 序列重组 `ReassembleTCP`、UDP 拼接 `AssembleUDP`、原始帧 `SegmentOf` 提取）与 `model/flow.go` 类型；`store.FlowReport` 在只读事务中读取 packets 元数据调用 flow 包并分页，`store.FlowStream` 取规范端点、JOIN packet_details.raw、调用 flow 重组并 Base64 输出；`internal/api/flows.go` 暴露两个 GET 路由及参数校验；前端在 `api/types.ts`/`api/traffic.ts`/`lib/flows.ts` 增加类型/API/下钻过滤与 Base64 文本解码，新增 `pages/workspace/Flows`（KPI、Tabs、服务端排序分页、追踪流 Drawer），并新增独立 7 帧流夹具的 Playwright 验收。

**Tech Stack:** Go 1.27.5、`modernc.org/sqlite` v1.64.0、`github.com/gopacket/gopacket` v1.8.1、标准库 `encoding/base64`/`math`/`net/netip`/`sort`；React 19 + TypeScript + antd 6 + TanStack Query 5 + Vitest + Playwright。不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md` 第 17.7 节（阶段 4a），以及第 17.2/17.3 节（流量视图/过滤器既有约束）与第 5、8、9、11、12 节。

**验证记录:** 计划写完后把本文档中的代码块原样抽出，在仓库外的临时副本按任务重放：每个任务的 RED 检查点按预期失败，GREEN 检查点通过；各任务结束时 Go 顶层 `--- PASS` 行数依次为 293、295、297、297、297（起点 284）；Vitest 在任务 4/5 均为 14 个文件 64 个通过；任务 5 的 Playwright 验收 4 个通过。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 17.7.1 `model/flow.go` 类型与 `internal/flow` 聚合/状态/RTT/排序/汇总/重组/SegmentOf | 任务 1 |
| 17.7.2 `Store.FlowReport` 只读事务聚合分页与 `Store.FlowStream` 原始帧 JOIN/规范化/重组/截断 | 任务 2 |
| 17.7.3 `/api/v1/captures/{id}/flows` 与 `/flows/stream` API、参数/错误/405 规则 | 任务 3 |
| 17.7.4 前端 Flow 类型、`getFlows`/`getFlowStream`、`flowFilter`/`decodeFlowStreamText` 与单元测试 | 任务 4 |
| 17.7.4 侧栏/路由、流分析页面与追踪流抽屉、Playwright 夹具与验收 | 任务 5 |

## Global Constraints

- 模块路径 `github.com/sre-zone/acapa`，Go 1.27.5；不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改；本阶段无数据库迁移。
- 新增 Go 源文件以 `cmd/root.go` 顶部的 MIT 许可头开头（第 1–21 行，后跟空行）；本计划的新 Go 文件代码块已包含许可头。`web/` 下的文件不加许可头。
- Go 代码通过 `gofmt -l .`（无输出）与 `go vet ./...`；前端通过 `npx tsc --noEmit`、`pnpm test`、`pnpm build`，验收前构建前端再 `pnpm e2e`（或 `pnpm exec playwright test`）。
- 不改既有 API 路径、错误结构（`{"error":{"code","message"}}`）与表语义；只做增量路由/字段。捕获不存在 404 `not_found`，参数非法 400 `bad_request`，错误方法 405 `method_not_allowed` 且带 `Allow: GET`；数组为空返回 `[]` 而非 `null`。
- SQL 中表名/列名/排序表达式只能来自固定白名单；用户输入只能作为 `?` 绑定参数，不允许拼接。
- 解析不可信原始帧的 `SegmentOf` 必须 recover panic 并对空/畸形/未知链路返回 false；TCP 重组按 32 位序列差值排序、去重合并、缺口补零、单方向上限 2 MiB；流聚合/重组均不得修改既有 packets/packet_details 数据。
- 默认不写代码注释；只在原因不明显时写一行。提交信息用英文：`feat:`、`test:`、`fix:`；每次只 `git add` 任务里列出的文件。
- 每个任务结束时保持全仓测试通过；构建产物 `internal/webui/dist/` 与 `web/.e2e-data`、`web/test-results` 不入库。

## Review Focus

以下是主流程测试不会自然覆盖、但很容易出错的输入或情形。每一条都在对应任务里补了测试。

1. **流聚合/状态/RTT/异常/排序汇总**：规范端点按零填充端口字典序；输入乱序仍按 Seq 处理；只聚合 TCP/UDP 且两个端口非空；方向计数与字节/包数一致；TCP 状态优先级（RESET > 双向 FIN > 单向 FIN > SYN_SENT > SYN_RECV > ESTABLISHED > UNKNOWN）；握手 RTT 仅在 SYN→SYN-ACK 时间戳非负可用时给出否则 null；异常计数仅统计 TCP；UDP state 为空、RTT null、异常清零；排序默认 bytes desc 且并列按身份升序，RTT null 视为 -1；汇总 average RTT 仅对非空 RTT 求平均；空/`all`/大小写 transport 过滤。测试在任务 1 的 `TestCanonicalEndpoints`、`TestBuildFlowsTCP`、`TestBuildFlowsTCPStates`、`TestBuildFlowsUDPAndFilter`、`TestSortAndSummarizeFlows`。
2. **TCP/UDP 重组与原始帧边界**：乱序/重复/部分重叠/缺口补零/序列回绕/恰好等于上限不截断/超上限截断/空载荷；UDP 顺序拼接与截断；`SegmentOf` 提取最外层 TCP（seq/SYN/payload）与 UDP payload，畸形、空、未知链路不 panic 返回 false。测试在任务 1 的 `TestReassembleTCP`、`TestAssembleUDP`、`TestSegmentOf`。
3. **存储层 FlowReport/FlowStream 契约**：read-only 事务缺失捕获 `ErrNotFound`；端口越界/无端口/ICMP 行忽略；过滤器与排序/分页/summary 在 total 之外；`limit <= 0` 空 items 非 nil；负 offset 钳制；Follow Stream 请求端点可交换但响应规范 A/B；方向裁剪空字符串/0 字节；重传同 seq 载荷去重；缺失流与非法 transport/direction 错误；TCP SYN 载荷起始 seq+1（实现）。测试在任务 2 的 `TestFlowReport`、`TestFlowStream` 与任务 3 的 `TestE2EFlowsAndFollowStream`。
4. **API 参数/错误契约**：`/flows` 默认与非法枚举值、limit/offset 边界、缺失捕获 404、POST/DELETE 405 `Allow: GET`；`/flows/stream` 必填 transport/IP/端口用 `netip.ParseAddr`/queryPort 校验、direction 默认 both、缺流/缺捕获 404、Base64 解码与方向字段；入库 e2e 验证 Analyzer 重传异常驱动流 Retrans、1s 包间隔对应 RTT 1000ms 与 UDP 流。测试在任务 3 的 `TestFlowsAPI`、`TestE2EFlowsAndFollowStream`。
5. **前端过滤、抽屉与回归**：`flowFilter` 生成可编译过滤表达式并实际过滤出 6 个 TCP 包；`decodeFlowStreamText` 控制字符替换/tab/空/非法 Base64；页面 KPI/传输层 Tabs/排序/分页/行下钻、追踪流按钮 stopPropagation、Drawer 双方与单方向文案/字节/截断、加载/错误/空/陈旧状态、活动轮询与 `['traffic']` 失效；第四个 Playwright 用例覆盖 TCP 与 UDP 追踪流，既有上传/过滤/chips/导出/树与十六进制/流量总览/DNS/HTTP/TLS/凭据文件/删除不断裂。测试在任务 4 的 `flows.test.ts` 与任务 5 的 `acceptance.spec.ts`。

---

### Task 1: 流模型、TCP/UDP 聚合与重组引擎

**Files:**
- Create: `internal/model/flow.go`
- Create: `internal/model/flow_test.go`
- Create: `internal/flow/flow.go`
- Create: `internal/flow/reassemble.go`
- Create: `internal/flow/segment.go`
- Create: `internal/flow/flow_test.go`
- Create: `internal/flow/reassemble_test.go`
- Create: `internal/flow/segment_test.go`

**Interfaces:**
- Consumes: 既有 `model.NanoTime`、`model.TCPFlag*`/`TCPAnomaly*` 常量与 `internal/testpackets` 测试夹具；`github.com/gopacket/gopacket` 已存在，不新增依赖。
- Produces: `model.FlowSort/Flow/FlowSummary/FlowReport/FlowStream`；`internal/flow` 的 `CanonicalEndpoints`、`BuildFlows`（状态机/RTT/异常/服务/方向计数）、`FilterFlows`、`SortFlows`、`SummarizeFlows`、`ReassembleTCP`、`AssembleUDP`、`SegmentOf` 及常量 `MaxStreamBytes=2 MiB`。

先实现无数据库依赖的流模型与纯计算引擎：聚合流统计与 TCP 状态/RTT、排序汇总、TCP/UDP 载荷重组与原始帧传输层提取；后续存储/API/前端均基于这些类型与函数。

- [ ] **Step 1: 写失败测试**

模型测试校验 Flow/FlowStream JSON 与 FlowSort 枚举；flow 测试覆盖规范化端点排序、TCP 流计数/状态机/RTT/异常计数、UDP 流与传输过滤、排序 tie-break/汇总平均 RTT、TCP 乱序/重叠/重复/缺口补零/序列回绕/截断边界、UDP 顺序/截断、SegmentOf TCP/UDP 与畸形/未知链路安全。RED 时新包/类型缺失导致编译失败。

`internal/model/flow_test.go`（完整文件）：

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

func TestFlowReportJSON(t *testing.T) {
	ts := NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	rtt := 5.0
	report := FlowReport{
		Total: 1,
		Items: []Flow{{
			Transport: "TCP", AIP: "10.0.0.1", APort: 40000, BIP: "10.0.0.2", BPort: 80,
			Service: "http", State: "ESTABLISHED", Packets: 6, Bytes: 354,
			PacketsAB: 4, BytesAB: 234, PacketsBA: 2, BytesBA: 120,
			FirstTS: &ts, LastTS: &ts, DurationS: 0.012, RateBps: 236000,
			RTTMS: &rtt, Retrans: 1, DupAck: 1, ZeroWindow: 1, Gap: 1,
		}},
		Summary: FlowSummary{Flows: 1, TCP: 1, Established: 1, Retrans: 1, AvgRTTMS: 5},
	}
	got, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		`"total":1`, `"transport":"TCP"`, `"a_ip":"10.0.0.1"`, `"a_port":40000`, `"b_ip":"10.0.0.2"`, `"b_port":80`,
		`"service":"http"`, `"state":"ESTABLISHED"`, `"packets":6`, `"bytes":354`, `"packets_ab":4`, `"bytes_ab":234`,
		`"packets_ba":2`, `"bytes_ba":120`, `"duration_s":0.012`, `"rate_bps":236000`, `"rtt_ms":5`, `"retrans":1`,
		`"dup_ack":1`, `"zero_window":1`, `"gap":1`, `"flows":1`, `"established":1`, `"avg_rtt_ms":5`,
	} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("flow report JSON %s is missing %s", got, fragment)
		}
	}
	var stream FlowStream
	if err := json.Unmarshal([]byte(`{"transport":"TCP","a_ip":"10.0.0.1","a_port":40000,"b_ip":"10.0.0.2","b_port":80,"direction":"both","a_to_b":"aGVsbG8=","b_to_a":"d29ybGQ=","a_to_b_bytes":5,"b_to_a_bytes":5,"truncated":true}`), &stream); err != nil {
		t.Fatal(err)
	}
	if stream.Direction != "both" || stream.AToB != "aGVsbG8=" || stream.BToA != "d29ybGQ=" || stream.AToBBytes != 5 || stream.BToABytes != 5 || !stream.Truncated {
		t.Errorf("flow stream JSON = %+v", stream)
	}
	noRTT, err := json.Marshal(Flow{Transport: "UDP"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(noRTT), `"rtt_ms":null`) || !strings.Contains(string(noRTT), `"state":""`) {
		t.Errorf("UDP flow JSON = %s", noRTT)
	}
	if !FlowSort("").Effective().Valid() ||
		!FlowSortBytes.Valid() || !FlowSortPackets.Valid() || !FlowSortStart.Valid() || !FlowSortDuration.Valid() ||
		!FlowSortRetrans.Valid() || !FlowSortRTT.Valid() || FlowSort("nope").Valid() {
		t.Error("FlowSort Valid/Effective mismatch")
	}
}
```

`internal/flow/flow_test.go`（完整文件）：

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

package flow

import (
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestCanonicalEndpoints(t *testing.T) {
	aIP, aPort, bIP, bPort := CanonicalEndpoints("10.0.0.2", 80, "10.0.0.1", 40000)
	if aIP != "10.0.0.1" || aPort != 40000 || bIP != "10.0.0.2" || bPort != 80 {
		t.Errorf("canonical endpoints = %s:%d %s:%d", aIP, aPort, bIP, bPort)
	}
	aIP, aPort, bIP, bPort = CanonicalEndpoints("10.0.0.1", 40000, "10.0.0.2", 80)
	if aIP != "10.0.0.1" || aPort != 40000 || bIP != "10.0.0.2" || bPort != 80 {
		t.Errorf("canonical endpoints (already ordered) = %s:%d %s:%d", aIP, aPort, bIP, bPort)
	}
	aIP, aPort, bIP, bPort = CanonicalEndpoints("10.0.0.1", 10, "10.0.0.1", 9)
	if aIP != "10.0.0.1" || aPort != 9 || bIP != "10.0.0.1" || bPort != 10 {
		t.Errorf("zero-padded same-IP endpoints = %s:%d %s:%d", aIP, aPort, bIP, bPort)
	}
	aIP, aPort, bIP, bPort = CanonicalEndpoints("2001:db8::2", 53, "2001:db8::1", 5353)
	if aIP != "2001:db8::1" || aPort != 5353 || bIP != "2001:db8::2" || bPort != 53 {
		t.Errorf("IPv6 canonical endpoints = %s:%d %s:%d", aIP, aPort, bIP, bPort)
	}
}

func TestBuildFlowsTCP(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC).UnixNano()
	at := func(ms int64) int64 { return base + ms*int64(time.Millisecond) }
	const (
		clientIP, serverIP     = "10.0.0.1", "10.0.0.2"
		clientPort, serverPort = uint16(40000), uint16(80)
	)
	packets := []PacketInfo{
		{Seq: 1, TSNs: at(0), SrcIP: clientIP, DstIP: serverIP, SrcPort: clientPort, DstPort: serverPort, Transport: "TCP", TCPFlags: model.TCPFlagSYN, WireLen: 60, Service: "http"},
		{Seq: 2, TSNs: at(5), SrcIP: serverIP, DstIP: clientIP, SrcPort: serverPort, DstPort: clientPort, Transport: "TCP", TCPFlags: model.TCPFlagSYN | model.TCPFlagACK, WireLen: 60},
		{Seq: 3, TSNs: at(6), SrcIP: clientIP, DstIP: serverIP, SrcPort: clientPort, DstPort: serverPort, Transport: "TCP", TCPFlags: model.TCPFlagACK, WireLen: 54},
		{Seq: 4, TSNs: at(10), SrcIP: clientIP, DstIP: serverIP, SrcPort: clientPort, DstPort: serverPort, Transport: "TCP", TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, WireLen: 60, PayloadLen: 6},
		{Seq: 5, TSNs: at(11), SrcIP: serverIP, DstIP: clientIP, SrcPort: serverPort, DstPort: clientPort, Transport: "TCP", TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, WireLen: 60, PayloadLen: 5},
		{Seq: 6, TSNs: at(12), SrcIP: clientIP, DstIP: serverIP, SrcPort: clientPort, DstPort: serverPort, Transport: "TCP", TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, TCPAnomalies: model.TCPAnomalyRetransmission | model.TCPAnomalyDupACK | model.TCPAnomalyZeroWindow | model.TCPAnomalyGap, WireLen: 60, PayloadLen: 6},
	}
	fields := BuildFlows(packets)
	if len(fields) != 1 {
		t.Fatalf("BuildFlows = %+v, want 1 flow", fields)
	}
	f := fields[0]
	if f.Transport != "TCP" || f.AIP != clientIP || f.APort != clientPort || f.BIP != serverIP || f.BPort != serverPort ||
		f.Service != "http" || f.State != StateEstablished || f.Packets != 6 || f.Bytes != 354 ||
		f.PacketsAB != 4 || f.BytesAB != 234 || f.PacketsBA != 2 || f.BytesBA != 120 ||
		f.DurationS != 0.012 || f.RateBps != 236000 || f.RTTMS == nil || *f.RTTMS != 5 ||
		f.Retrans != 1 || f.DupAck != 1 || f.ZeroWindow != 1 || f.Gap != 1 {
		t.Errorf("TCP flow = %+v (rtt=%v)", f, f.RTTMS)
	}
	if f.FirstTS == nil || !f.FirstTS.Time.Equal(time.Unix(0, at(0)).UTC()) || f.LastTS == nil || !f.LastTS.Time.Equal(time.Unix(0, at(12)).UTC()) {
		t.Errorf("flow timestamps = %v .. %v", f.FirstTS, f.LastTS)
	}
}

func TestBuildFlowsTCPStates(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC).UnixNano()
	client := "10.0.0.1"
	mk := func(seq int64, srcIP string, srcPort, dstPort uint16, flags uint16, payload int) PacketInfo {
		dstIP := "10.0.0.2"
		if srcIP == "10.0.0.2" {
			dstIP = client
		}
		return PacketInfo{Seq: seq, TSNs: base + seq*1000, SrcIP: srcIP, DstIP: dstIP, SrcPort: srcPort, DstPort: dstPort, Transport: "TCP", TCPFlags: flags, PayloadLen: payload, WireLen: 60}
	}
	const cp, sp = uint16(40000), uint16(80)
	cases := []struct {
		name    string
		packets []PacketInfo
		state   string
		rttNil  bool
	}{
		{"syn sent", []PacketInfo{mk(1, client, cp, sp, model.TCPFlagSYN, 0)}, StateSynSent, true},
		{"syn recv", []PacketInfo{
			mk(1, client, cp, sp, model.TCPFlagSYN, 0),
			mk(2, "10.0.0.2", sp, cp, model.TCPFlagSYN|model.TCPFlagACK, 0),
		}, StateSynRecv, false},
		{"established", []PacketInfo{
			mk(1, client, cp, sp, model.TCPFlagSYN, 0),
			mk(2, "10.0.0.2", sp, cp, model.TCPFlagSYN|model.TCPFlagACK, 0),
			mk(3, client, cp, sp, model.TCPFlagACK, 0),
		}, StateEstablished, false},
		{"midstream", []PacketInfo{mk(1, client, cp, sp, model.TCPFlagACK, 4)}, StateEstablished, true},
		{"closing", []PacketInfo{
			mk(1, client, cp, sp, model.TCPFlagSYN, 0),
			mk(2, "10.0.0.2", sp, cp, model.TCPFlagSYN|model.TCPFlagACK, 0),
			mk(3, client, cp, sp, model.TCPFlagACK, 0),
			mk(4, client, cp, sp, model.TCPFlagFIN|model.TCPFlagACK, 0),
		}, StateClosing, false},
		{"closed", []PacketInfo{
			mk(1, client, cp, sp, model.TCPFlagSYN, 0),
			mk(2, "10.0.0.2", sp, cp, model.TCPFlagSYN|model.TCPFlagACK, 0),
			mk(3, client, cp, sp, model.TCPFlagACK, 0),
			mk(4, client, cp, sp, model.TCPFlagFIN|model.TCPFlagACK, 0),
			mk(5, "10.0.0.2", sp, cp, model.TCPFlagFIN|model.TCPFlagACK, 0),
		}, StateClosed, false},
		{"reset", []PacketInfo{
			mk(1, client, cp, sp, model.TCPFlagSYN, 0),
			mk(2, "10.0.0.2", sp, cp, model.TCPFlagRST|model.TCPFlagACK, 0),
		}, StateReset, true},
		{"unknown", []PacketInfo{mk(1, client, cp, sp, 0, 0)}, StateUnknown, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flows := BuildFlows(tc.packets)
			if len(flows) != 1 {
				t.Fatalf("flows = %+v, want 1", flows)
			}
			if flows[0].State != tc.state {
				t.Errorf("state = %q, want %q", flows[0].State, tc.state)
			}
			if (flows[0].RTTMS == nil) != tc.rttNil {
				t.Errorf("rtt = %v, want nil=%v", flows[0].RTTMS, tc.rttNil)
			}
		})
	}
	neg := []PacketInfo{
		{Seq: 1, TSNs: base + 5_000_000, SrcIP: client, DstIP: "10.0.0.2", SrcPort: cp, DstPort: sp, Transport: "TCP", TCPFlags: model.TCPFlagSYN, WireLen: 60},
		{Seq: 2, TSNs: base, SrcIP: "10.0.0.2", DstIP: client, SrcPort: sp, DstPort: cp, Transport: "TCP", TCPFlags: model.TCPFlagSYN | model.TCPFlagACK, WireLen: 60},
	}
	if flows := BuildFlows(neg); len(flows) != 1 || flows[0].RTTMS != nil {
		t.Errorf("negative RTT flows = %+v, want nil RTT", flows)
	}
}

func TestBuildFlowsUDPAndFilter(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC).UnixNano()
	packets := []PacketInfo{
		{Seq: 1, TSNs: base, SrcIP: "10.0.0.1", DstIP: "8.8.8.8", SrcPort: 53000, DstPort: 53, Transport: "udp", TCPAnomalies: 0xff, WireLen: 60, Service: "dns"},
		{Seq: 2, TSNs: base + 1_000_000, SrcIP: "8.8.8.8", DstIP: "10.0.0.1", SrcPort: 53, DstPort: 53000, Transport: "UDP", TCPAnomalies: 0xff, WireLen: 100},
		{Seq: 3, TSNs: base, SrcIP: "10.0.0.1", DstIP: "8.8.8.8", SrcPort: 1, DstPort: 2, Transport: "ICMP", WireLen: 40},
	}
	flows := BuildFlows(packets)
	if len(flows) != 1 {
		t.Fatalf("UDP flows = %+v, want 1", flows)
	}
	f := flows[0]
	if f.Transport != "UDP" || f.State != "" || f.RTTMS != nil || f.Retrans != 0 || f.DupAck != 0 || f.ZeroWindow != 0 || f.Gap != 0 {
		t.Errorf("UDP flow = %+v", f)
	}
	if f.AIP != "10.0.0.1" || f.APort != 53000 || f.BIP != "8.8.8.8" || f.BPort != 53 || f.Service != "dns" ||
		f.Packets != 2 || f.Bytes != 160 || f.PacketsAB != 1 || f.BytesAB != 60 || f.PacketsBA != 1 || f.BytesBA != 100 || f.DurationS != 0.001 {
		t.Errorf("UDP flow fields = %+v", f)
	}
	if got := FilterFlows(flows, ""); len(got) != 1 {
		t.Errorf("FilterFlows empty = %+v", got)
	}
	if got := FilterFlows(flows, "all"); len(got) != 1 {
		t.Errorf("FilterFlows all = %+v", got)
	}
	if got := FilterFlows(flows, "udp"); len(got) != 1 {
		t.Errorf("FilterFlows udp = %+v", got)
	}
	if got := FilterFlows(flows, "TCP"); len(got) != 0 || got == nil {
		t.Errorf("FilterFlows tcp = %#v, want non-nil empty", got)
	}
	if got := FilterFlows(nil, "all"); len(got) != 0 {
		t.Errorf("FilterFlows nil = %#v", got)
	}
}

func TestSortAndSummarizeFlows(t *testing.T) {
	ts := model.NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	ts1 := model.NewNanoTime(time.Date(2026, 7, 29, 11, 58, 43, 0, time.UTC))
	ts2 := model.NewNanoTime(time.Date(2026, 7, 29, 11, 58, 44, 0, time.UTC))
	rtt2, rtt5 := 2.5, 5.0
	flows := []model.Flow{
		{Transport: "UDP", AIP: "10.0.0.1", APort: 53, BIP: "8.8.8.8", BPort: 9999, Packets: 2, Bytes: 100, FirstTS: &ts2},
		{Transport: "TCP", AIP: "10.0.0.1", APort: 40000, BIP: "10.0.0.2", BPort: 80, State: StateEstablished, Packets: 6, Bytes: 600, Retrans: 2, RTTMS: &rtt5, FirstTS: &ts1},
		{Transport: "TCP", AIP: "10.0.0.1", APort: 40001, BIP: "10.0.0.2", BPort: 443, State: StateSynSent, Packets: 1, Bytes: 600, Retrans: 0, RTTMS: &rtt2, FirstTS: &ts},
	}
	SortFlows(flows, model.FlowSortBytes, true)
	if flows[0].APort != 40000 || flows[1].APort != 40001 || flows[2].APort != 53 {
		t.Errorf("bytes desc order = %d,%d,%d", flows[0].APort, flows[1].APort, flows[2].APort)
	}
	SortFlows(flows, model.FlowSortRTT, true)
	if flows[0].APort != 40000 || flows[1].APort != 40001 || flows[2].APort != 53 {
		t.Errorf("rtt desc order = %d,%d,%d", flows[0].APort, flows[1].APort, flows[2].APort)
	}
	SortFlows(flows, model.FlowSortRTT, false)
	if flows[0].APort != 53 || flows[1].APort != 40001 || flows[2].APort != 40000 {
		t.Errorf("rtt asc order = %d,%d,%d", flows[0].APort, flows[1].APort, flows[2].APort)
	}
	SortFlows(flows, model.FlowSortRetrans, true)
	if flows[0].APort != 40000 {
		t.Errorf("retrans desc order = %+v", flows)
	}
	SortFlows(flows, model.FlowSortStart, false)
	if flows[0].APort != 40001 || flows[1].APort != 40000 || flows[2].APort != 53 {
		t.Errorf("start asc order = %d,%d,%d", flows[0].APort, flows[1].APort, flows[2].APort)
	}
	summary := SummarizeFlows(flows)
	if summary.Flows != 3 || summary.TCP != 2 || summary.UDP != 1 || summary.Established != 1 || summary.Retrans != 2 || summary.AvgRTTMS != 3.75 {
		t.Errorf("summary = %+v", summary)
	}
	if zero := SummarizeFlows(nil); zero != (model.FlowSummary{}) {
		t.Errorf("empty summary = %+v", zero)
	}
	filtered := FilterFlows(flows, "tcp")
	summary = SummarizeFlows(filtered)
	if summary.Flows != 2 || summary.UDP != 0 || summary.TCP != 2 {
		t.Errorf("filtered summary = %+v", summary)
	}
}
```

`internal/flow/reassemble_test.go`（完整文件）：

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

package flow

import "testing"

func TestReassembleTCP(t *testing.T) {
	data, truncated := ReassembleTCP([]TCPSegment{
		{Seq: 105, Payload: []byte("world")},
		{Seq: 100, Payload: []byte("hello")},
		{Seq: 100, Payload: []byte("hello")},
		{Seq: 110, Payload: []byte("!")},
	}, 1024)
	if string(data) != "helloworld!" || truncated {
		t.Errorf("out-of-order/duplicate reassembly = %q, truncated=%v", data, truncated)
	}

	data, truncated = ReassembleTCP([]TCPSegment{
		{Seq: 100, Payload: []byte("hello")},
		{Seq: 103, Payload: []byte("lo world")},
	}, 1024)
	if string(data) != "hello world" || truncated {
		t.Errorf("overlap reassembly = %q, truncated=%v", data, truncated)
	}

	data, truncated = ReassembleTCP([]TCPSegment{
		{Seq: 100, Payload: []byte("abc")},
		{Seq: 106, Payload: []byte("xyz")},
	}, 1024)
	if string(data) != "abc\x00\x00\x00xyz" || truncated {
		t.Errorf("gap reassembly = %q, truncated=%v", data, truncated)
	}

	data, truncated = ReassembleTCP([]TCPSegment{
		{Seq: 0xfffffffe, Payload: []byte("ab")},
		{Seq: 0x00000000, Payload: []byte("cd")},
	}, 1024)
	if string(data) != "abcd" || truncated {
		t.Errorf("wrapped sequence reassembly = %q, truncated=%v", data, truncated)
	}

	data, truncated = ReassembleTCP([]TCPSegment{
		{Seq: 100, Payload: []byte("hello")},
		{Seq: 105, Payload: []byte("world")},
	}, 7)
	if string(data) != "hellowo" || !truncated {
		t.Errorf("truncated reassembly = %q, truncated=%v", data, truncated)
	}
	data, truncated = ReassembleTCP([]TCPSegment{
		{Seq: 100, Payload: []byte("hello")},
		{Seq: 105, Payload: []byte("world")},
	}, 10)
	if string(data) != "helloworld" || truncated {
		t.Errorf("exact cap reassembly = %q, truncated=%v", data, truncated)
	}
	data, truncated = ReassembleTCP([]TCPSegment{
		{Seq: 100, Payload: []byte("abc")},
		{Seq: 110, Payload: []byte("xyz")},
	}, 5)
	if string(data) != "abc\x00\x00" || !truncated {
		t.Errorf("gap cap reassembly = %q, truncated=%v", data, truncated)
	}
	if data, truncated = ReassembleTCP([]TCPSegment{{Seq: 1}, {Seq: 2, Payload: nil}}, 10); len(data) != 0 || truncated {
		t.Errorf("empty TCP reassembly = %q, %v", data, truncated)
	}
	if data, truncated = ReassembleTCP(nil, 10); len(data) != 0 || truncated {
		t.Errorf("nil TCP reassembly = %q, %v", data, truncated)
	}
}

func TestAssembleUDP(t *testing.T) {
	data, truncated := AssembleUDP([][]byte{[]byte("one"), []byte(""), []byte("two")}, 1024)
	if string(data) != "onetwo" || truncated {
		t.Errorf("UDP assembly = %q, truncated=%v", data, truncated)
	}
	data, truncated = AssembleUDP([][]byte{[]byte("one"), []byte("two")}, 4)
	if string(data) != "onet" || !truncated {
		t.Errorf("UDP truncated assembly = %q, truncated=%v", data, truncated)
	}
	data, truncated = AssembleUDP([][]byte{[]byte("abcd")}, 4)
	if string(data) != "abcd" || truncated {
		t.Errorf("UDP exact cap = %q, truncated=%v", data, truncated)
	}
	if data, truncated = AssembleUDP(nil, 4); len(data) != 0 || truncated {
		t.Errorf("empty UDP assembly = %q, %v", data, truncated)
	}
}
```

`internal/flow/segment_test.go`（完整文件）：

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

package flow

import (
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestSegmentOf(t *testing.T) {
	tcp := testpackets.TCP(40000, 80)
	tcp.Seq = 12345
	tcp.SYN, tcp.PSH, tcp.ACK = true, true, true
	tcpFrame := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		tcp,
		gopacket.Payload([]byte("hello")),
	)
	seg, ok := SegmentOf(tcpFrame, uint32(layers.LinkTypeEthernet))
	if !ok || seg.Transport != "TCP" || seg.TCPSeq != 12345 || !seg.SYN || string(seg.Payload) != "hello" {
		t.Errorf("TCP segment = %+v, ok=%v", seg, ok)
	}

	udpFrame := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolUDP),
		testpackets.UDP(53000, 53),
		gopacket.Payload([]byte("datagram")),
	)
	seg, ok = SegmentOf(udpFrame, uint32(layers.LinkTypeEthernet))
	if !ok || seg.Transport != "UDP" || seg.TCPSeq != 0 || seg.SYN || string(seg.Payload) != "datagram" {
		t.Errorf("UDP segment = %+v, ok=%v", seg, ok)
	}

	if _, ok := SegmentOf(nil, uint32(layers.LinkTypeEthernet)); ok {
		t.Error("SegmentOf(nil) ok")
	}
	if _, ok := SegmentOf([]byte{1, 2, 3}, uint32(layers.LinkTypeEthernet)); ok {
		t.Error("SegmentOf(garbage) ok")
	}
	if _, ok := SegmentOf(tcpFrame, 9999); ok {
		t.Error("SegmentOf(unknown link type) ok")
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/model ./internal/flow`

Expected: FAIL（`model.Flow` 等类型与 `internal/flow` 包尚不存在）

- [ ] **Step 3: 写实现**

实现对应生产文件（完整文件如下），保持既有代码风格与许可头。

`internal/model/flow.go`（完整文件）：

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

// FlowSort names a sortable TCP/UDP flow column.
type FlowSort string

const (
	FlowSortBytes    FlowSort = "bytes"
	FlowSortPackets  FlowSort = "packets"
	FlowSortStart    FlowSort = "start"
	FlowSortDuration FlowSort = "duration"
	FlowSortRetrans  FlowSort = "retrans"
	FlowSortRTT      FlowSort = "rtt"
)

func (s FlowSort) Valid() bool {
	switch s {
	case FlowSortBytes, FlowSortPackets, FlowSortStart, FlowSortDuration, FlowSortRetrans, FlowSortRTT:
		return true
	}
	return false
}

func (s FlowSort) Effective() FlowSort {
	if s == "" {
		return FlowSortBytes
	}
	return s
}

// Flow is one aggregated TCP or UDP flow. A and B are canonically ordered endpoints.
type Flow struct {
	Transport  string    `json:"transport"`
	AIP        string    `json:"a_ip"`
	APort      uint16    `json:"a_port"`
	BIP        string    `json:"b_ip"`
	BPort      uint16    `json:"b_port"`
	Service    string    `json:"service"`
	State      string    `json:"state"`
	Packets    int64     `json:"packets"`
	Bytes      int64     `json:"bytes"`
	PacketsAB  int64     `json:"packets_ab"`
	BytesAB    int64     `json:"bytes_ab"`
	PacketsBA  int64     `json:"packets_ba"`
	BytesBA    int64     `json:"bytes_ba"`
	FirstTS    *NanoTime `json:"first_ts"`
	LastTS     *NanoTime `json:"last_ts"`
	DurationS  float64   `json:"duration_s"`
	RateBps    float64   `json:"rate_bps"`
	RTTMS      *float64  `json:"rtt_ms"`
	Retrans    int64     `json:"retrans"`
	DupAck     int64     `json:"dup_ack"`
	ZeroWindow int64     `json:"zero_window"`
	Gap        int64     `json:"gap"`
}

type FlowSummary struct {
	Flows       int64   `json:"flows"`
	TCP         int64   `json:"tcp"`
	UDP         int64   `json:"udp"`
	Established int64   `json:"established"`
	Retrans     int64   `json:"retrans"`
	AvgRTTMS    float64 `json:"avg_rtt_ms"`
}

type FlowReport struct {
	Total   int64       `json:"total"`
	Items   []Flow      `json:"items"`
	Summary FlowSummary `json:"summary"`
}

// FlowStream is the reassembled Follow Stream of one flow. Payloads are base64-encoded.
type FlowStream struct {
	Transport string `json:"transport"`
	AIP       string `json:"a_ip"`
	APort     uint16 `json:"a_port"`
	BIP       string `json:"b_ip"`
	BPort     uint16 `json:"b_port"`
	Direction string `json:"direction"`
	AToB      string `json:"a_to_b"`
	BToA      string `json:"b_to_a"`
	AToBBytes int64  `json:"a_to_b_bytes"`
	BToABytes int64  `json:"b_to_a_bytes"`
	Truncated bool   `json:"truncated"`
}
```

`internal/flow/flow.go`（完整文件）：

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

package flow

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

const (
	MaxStreamBytes = 2 << 20

	StateSynSent     = "SYN_SENT"
	StateSynRecv     = "SYN_RECV"
	StateEstablished = "ESTABLISHED"
	StateClosing     = "CLOSING"
	StateClosed      = "CLOSED"
	StateReset       = "RESET"
	StateUnknown     = "UNKNOWN"
)

type PacketInfo struct {
	Seq          int64
	TSNs         int64
	SrcIP        string
	DstIP        string
	SrcPort      uint16
	DstPort      uint16
	Transport    string
	TCPFlags     uint16
	TCPAnomalies uint8
	PayloadLen   int
	WireLen      int64
	Service      string
}

func endpointKey(ip string, port uint16) string {
	return fmt.Sprintf("%s:%05d", ip, port)
}

// CanonicalEndpoints returns the two endpoints in canonical order so both directions share one flow key.
func CanonicalEndpoints(ip1 string, p1 uint16, ip2 string, p2 uint16) (aIP string, aPort uint16, bIP string, bPort uint16) {
	if endpointKey(ip1, p1) <= endpointKey(ip2, p2) {
		return ip1, p1, ip2, p2
	}
	return ip2, p2, ip1, p1
}

type flowKey struct {
	transport string
	aIP       string
	aPort     uint16
	bIP       string
	bPort     uint16
}

type flowAccum struct {
	flow       model.Flow
	firstTS    int64
	lastTS     int64
	synTS      int64
	synAckTS   int64
	syn        bool
	synAck     bool
	ackAfter   bool
	anyAckData bool
	finAB      bool
	finBA      bool
	rst        bool
	rtt        *float64
}

func roundSeconds(ns int64) float64 {
	return math.Round(float64(ns)/1e6) / 1000
}

func roundMilliseconds(ns int64) float64 {
	return math.Round(float64(ns)/1e3) / 1000
}

func (a *flowAccum) tcpState() string {
	switch {
	case a.rst:
		return StateReset
	case a.finAB && a.finBA:
		return StateClosed
	case a.finAB || a.finBA:
		return StateClosing
	case a.syn && !a.synAck:
		return StateSynSent
	case a.syn && a.synAck && !a.ackAfter:
		return StateSynRecv
	case (a.syn && a.synAck) || a.anyAckData:
		return StateEstablished
	default:
		return StateUnknown
	}
}

// BuildFlows aggregates packet metadata into TCP/UDP flows. Packets are processed in Seq order.
func BuildFlows(packets []PacketInfo) []model.Flow {
	ordered := append([]PacketInfo(nil), packets...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Seq < ordered[j].Seq })
	accs := map[flowKey]*flowAccum{}
	for _, pkt := range ordered {
		transport := strings.ToUpper(pkt.Transport)
		if transport != "TCP" && transport != "UDP" {
			continue
		}
		aIP, aPort, bIP, bPort := CanonicalEndpoints(pkt.SrcIP, pkt.SrcPort, pkt.DstIP, pkt.DstPort)
		key := flowKey{transport: transport, aIP: aIP, aPort: aPort, bIP: bIP, bPort: bPort}
		acc := accs[key]
		if acc == nil {
			acc = &flowAccum{flow: model.Flow{Transport: transport, AIP: aIP, APort: aPort, BIP: bIP, BPort: bPort}}
			accs[key] = acc
		}
		aToB := pkt.SrcIP == aIP && pkt.SrcPort == aPort && pkt.DstIP == bIP && pkt.DstPort == bPort
		acc.flow.Packets++
		acc.flow.Bytes += pkt.WireLen
		if aToB {
			acc.flow.PacketsAB++
			acc.flow.BytesAB += pkt.WireLen
		} else {
			acc.flow.PacketsBA++
			acc.flow.BytesBA += pkt.WireLen
		}
		if acc.flow.Service == "" && pkt.Service != "" {
			acc.flow.Service = pkt.Service
		}
		if pkt.TSNs > 0 {
			if acc.firstTS == 0 || pkt.TSNs < acc.firstTS {
				acc.firstTS = pkt.TSNs
			}
			if pkt.TSNs > acc.lastTS {
				acc.lastTS = pkt.TSNs
			}
		}
		if transport != "TCP" {
			continue
		}
		flags := pkt.TCPFlags
		if flags&model.TCPFlagRST != 0 {
			acc.rst = true
		}
		if flags&model.TCPFlagFIN != 0 {
			if aToB {
				acc.finAB = true
			} else {
				acc.finBA = true
			}
		}
		if flags&model.TCPFlagSYN != 0 {
			if flags&model.TCPFlagACK != 0 {
				acc.synAck = true
				if acc.synAckTS == 0 {
					acc.synAckTS = pkt.TSNs
				}
			} else {
				acc.syn = true
				if acc.synTS == 0 {
					acc.synTS = pkt.TSNs
				}
			}
		} else {
			if acc.synAck && flags&model.TCPFlagACK != 0 {
				acc.ackAfter = true
			}
			if flags&model.TCPFlagACK != 0 || pkt.PayloadLen > 0 {
				acc.anyAckData = true
			}
		}
		if pkt.TCPAnomalies&model.TCPAnomalyRetransmission != 0 {
			acc.flow.Retrans++
		}
		if pkt.TCPAnomalies&model.TCPAnomalyDupACK != 0 {
			acc.flow.DupAck++
		}
		if pkt.TCPAnomalies&model.TCPAnomalyZeroWindow != 0 {
			acc.flow.ZeroWindow++
		}
		if pkt.TCPAnomalies&model.TCPAnomalyGap != 0 {
			acc.flow.Gap++
		}
		if acc.syn && acc.synAck && acc.synTS > 0 && acc.synAckTS >= acc.synTS && acc.rtt == nil {
			rtt := roundMilliseconds(acc.synAckTS - acc.synTS)
			acc.rtt = &rtt
		}
	}
	keys := make([]flowKey, 0, len(accs))
	for key := range accs {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		ki, kj := keys[i], keys[j]
		if ki.transport != kj.transport {
			return ki.transport < kj.transport
		}
		if ki.aIP != kj.aIP {
			return ki.aIP < kj.aIP
		}
		if ki.aPort != kj.aPort {
			return ki.aPort < kj.aPort
		}
		if ki.bIP != kj.bIP {
			return ki.bIP < kj.bIP
		}
		return ki.bPort < kj.bPort
	})
	out := make([]model.Flow, 0, len(keys))
	for _, key := range keys {
		acc := accs[key]
		f := acc.flow
		if acc.firstTS > 0 {
			first := model.NewNanoTime(time.Unix(0, acc.firstTS).UTC())
			last := model.NewNanoTime(time.Unix(0, acc.lastTS).UTC())
			f.FirstTS, f.LastTS = &first, &last
			f.DurationS = roundSeconds(acc.lastTS - acc.firstTS)
		}
		if f.DurationS > 0 {
			f.RateBps = math.Round(float64(f.Bytes) * 8 / f.DurationS)
		}
		if f.Transport == "TCP" {
			f.State = acc.tcpState()
			f.RTTMS = acc.rtt
		}
		out = append(out, f)
	}
	return out
}

// FilterFlows keeps flows of one transport ("tcp"/"udp"); empty or "all" keeps every flow.
func FilterFlows(flows []model.Flow, transport string) []model.Flow {
	transport = strings.ToLower(strings.TrimSpace(transport))
	if transport == "" || transport == "all" {
		return append([]model.Flow(nil), flows...)
	}
	want := strings.ToUpper(transport)
	out := make([]model.Flow, 0, len(flows))
	for _, f := range flows {
		if f.Transport == want {
			out = append(out, f)
		}
	}
	return out
}

func flowIdentityLess(a, b model.Flow) bool {
	if a.Transport != b.Transport {
		return a.Transport < b.Transport
	}
	if a.AIP != b.AIP {
		return a.AIP < b.AIP
	}
	if a.APort != b.APort {
		return a.APort < b.APort
	}
	if a.BIP != b.BIP {
		return a.BIP < b.BIP
	}
	return a.BPort < b.BPort
}

func flowSortCompare(a, b model.Flow, key model.FlowSort) int {
	switch key {
	case model.FlowSortPackets:
		return cmpInt64(a.Packets, b.Packets)
	case model.FlowSortStart:
		return cmpInt64(flowStartNS(a), flowStartNS(b))
	case model.FlowSortDuration:
		return cmpFloat(a.DurationS, b.DurationS)
	case model.FlowSortRetrans:
		return cmpInt64(a.Retrans, b.Retrans)
	case model.FlowSortRTT:
		return cmpFloat(rttSortValue(a.RTTMS), rttSortValue(b.RTTMS))
	default:
		return cmpInt64(a.Bytes, b.Bytes)
	}
}

func cmpInt64(a, b int64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func cmpFloat(a, b float64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func flowStartNS(f model.Flow) int64 {
	if f.FirstTS == nil {
		return 0
	}
	return f.FirstTS.Time.UnixNano()
}

func rttSortValue(rtt *float64) float64 {
	if rtt == nil {
		return -1
	}
	return *rtt
}

// SortFlows orders flows by key; descending order reverses the primary key while identity tie-breaks stay ascending.
func SortFlows(flows []model.Flow, key model.FlowSort, desc bool) {
	key = key.Effective()
	sort.SliceStable(flows, func(i, j int) bool {
		cmp := flowSortCompare(flows[i], flows[j], key)
		if cmp != 0 {
			if desc {
				return cmp > 0
			}
			return cmp < 0
		}
		return flowIdentityLess(flows[i], flows[j])
	})
}

// SummarizeFlows computes counts and average RTT across the filtered flow set.
func SummarizeFlows(flows []model.Flow) model.FlowSummary {
	var summary model.FlowSummary
	var rttSum float64
	var rttCount int64
	for _, f := range flows {
		summary.Flows++
		switch f.Transport {
		case "TCP":
			summary.TCP++
			if f.State == StateEstablished {
				summary.Established++
			}
		case "UDP":
			summary.UDP++
		}
		summary.Retrans += f.Retrans
		if f.RTTMS != nil {
			rttSum += *f.RTTMS
			rttCount++
		}
	}
	if rttCount > 0 {
		summary.AvgRTTMS = math.Round(rttSum/float64(rttCount)*1000) / 1000
	}
	return summary
}
```

`internal/flow/reassemble.go`（完整文件）：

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

package flow

import "sort"

type TCPSegment struct {
	Seq     uint32
	Payload []byte
}

type tcpEntry struct {
	offset  int64
	order   int
	payload []byte
}

// ReassembleTCP merges TCP payload segments by sequence number, dropping duplicates/overlaps and zero-filling gaps.
func ReassembleTCP(segments []TCPSegment, maxBytes int) (data []byte, truncated bool) {
	if maxBytes <= 0 {
		maxBytes = MaxStreamBytes
	}
	var entries []tcpEntry
	base := uint32(0)
	seen := false
	minOffset := int64(0)
	for i, seg := range segments {
		if len(seg.Payload) == 0 {
			continue
		}
		if !seen {
			base = seg.Seq
			seen = true
		}
		offset := int64(int32(seg.Seq - base))
		if len(entries) == 0 || offset < minOffset {
			minOffset = offset
		}
		entries = append(entries, tcpEntry{offset: offset, order: i, payload: seg.Payload})
	}
	if len(entries) == 0 {
		return nil, false
	}
	for i := range entries {
		entries[i].offset -= minOffset
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].offset != entries[j].offset {
			return entries[i].offset < entries[j].offset
		}
		return entries[i].order < entries[j].order
	})
	maxLen := int64(maxBytes)
	result := make([]byte, 0)
	for _, entry := range entries {
		start := entry.offset
		end := start + int64(len(entry.payload))
		current := int64(len(result))
		if end <= current {
			continue
		}
		if start > current {
			if current >= maxLen {
				truncated = true
				break
			}
			gap := start - current
			if current+gap > maxLen {
				gap = maxLen - current
				truncated = true
			}
			result = append(result, make([]byte, gap)...)
			if truncated {
				break
			}
		}
		current = int64(len(result))
		skip := current - start
		if skip < 0 {
			skip = 0
		}
		remaining := entry.payload[skip:]
		if current+int64(len(remaining)) > maxLen {
			remaining = remaining[:maxLen-current]
			truncated = true
		}
		result = append(result, remaining...)
		if truncated {
			break
		}
	}
	return result, truncated
}

// AssembleUDP concatenates UDP payloads in capture order up to maxBytes.
func AssembleUDP(datagrams [][]byte, maxBytes int) (data []byte, truncated bool) {
	if maxBytes <= 0 {
		maxBytes = MaxStreamBytes
	}
	result := make([]byte, 0)
	for _, payload := range datagrams {
		if len(payload) == 0 {
			continue
		}
		if len(result)+len(payload) > maxBytes {
			remaining := maxBytes - len(result)
			if remaining > 0 {
				result = append(result, payload[:remaining]...)
			}
			return result, true
		}
		result = append(result, payload...)
	}
	return result, false
}
```

`internal/flow/segment.go`（完整文件）：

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

package flow

import (
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

type Segment struct {
	Transport string
	TCPSeq    uint32
	SYN       bool
	Payload   []byte
}

// SegmentOf extracts the outermost TCP or UDP payload from a raw frame. It returns false on malformed or unsupported input.
func SegmentOf(raw []byte, linkType uint32) (seg Segment, ok bool) {
	defer func() {
		if recover() != nil {
			seg = Segment{}
			ok = false
		}
	}()
	if len(raw) == 0 {
		return Segment{}, false
	}
	pkt := gopacket.NewPacket(raw, layers.LinkType(linkType), gopacket.Default)
	for _, layer := range pkt.Layers() {
		switch v := layer.(type) {
		case *layers.TCP:
			payload := v.LayerPayload()
			return Segment{Transport: "TCP", TCPSeq: v.Seq, SYN: v.SYN, Payload: append([]byte(nil), payload...)}, true
		case *layers.UDP:
			payload := v.LayerPayload()
			return Segment{Transport: "UDP", Payload: append([]byte(nil), payload...)}, true
		}
	}
	return Segment{}, false
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `go test ./...`

Expected: PASS（Go 顶层 `--- PASS` 293 行，起点 284）

- [ ] **Step 5: 提交**

```bash
git add internal/model/flow.go internal/model/flow_test.go internal/flow/flow.go internal/flow/reassemble.go internal/flow/segment.go internal/flow/flow_test.go internal/flow/reassemble_test.go internal/flow/segment_test.go
git commit -m "feat: add flow aggregation and stream reassembly engine"
```

---

### Task 2: 流报表与 Follow Stream 存储查询

**Files:**
- Create: `internal/store/flows.go`
- Create: `internal/store/flows_test.go`

**Interfaces:**
- Consumes: Task 1 的 `model.FlowReport/FlowStream` 与 `internal/flow` 全部函数；既有 `Store`、`captureExistsTx`（只读事务内的捕获检查）、`paginate`、`GetCapture`（链路类型）、`PacketRow`/`InsertPackets` 与 `packet_details.raw` 存储。
- Produces: `Store.FlowReport(ctx, captureID, transport, sortKey, desc, limit, offset)`（只读事务、聚合、过滤、汇总、排序、分页）与 `Store.FlowStream(ctx, captureID, transport, ip1, port1, ip2, port2, direction)`（规范化端点、JOIN raw、TCP SYN 序号 +1、按方向重组 Base64/字节数/截断）。

在存储层把流聚合与 Follow Stream 接入数据库：只读事务读取包元数据生成流报表；读取 packet_details.raw 提取载荷按方向重组并返回 Base64 流。

- [ ] **Step 1: 写失败测试**

store 测试通过真实插入帧（testpackets 构造 TCP 握手/数据/重传与 UDP 帧）覆盖流报表通道过滤/排序/分页/limit<=0/负 offset/空捕获/缺失捕获/服务/状态/RTT/重传计数，忽略 ICMP 与缺失端口行；Follow Stream 覆盖交换端点规范化、TCP 重传去重、方向 both/a_to_b/b_to_a、空方向字段与字节数、UDP 拼接、缺失流/捕获/非法 transport/direction 错误。RED 时 `Store.FlowReport`/`FlowStream` 未定义导致编译失败。

`internal/store/flows_test.go`（完整文件）：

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
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/flow"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func flowTCPFrame(t *testing.T, sport, dport uint16, seq uint32, syn bool, psh bool, ack bool, payload []byte) []byte {
	t.Helper()
	tcp := testpackets.TCP(sport, dport)
	tcp.Seq = seq
	tcp.SYN, tcp.PSH, tcp.ACK = syn, psh, ack
	return testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		tcp,
		gopacket.Payload(payload),
	)
}

func flowUDPFrame(t *testing.T, sport, dport uint16, payload []byte) []byte {
	t.Helper()
	return testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolUDP),
		testpackets.UDP(sport, dport),
		gopacket.Payload(payload),
	)
}

func flowRow(seq int64, ts time.Time, srcIP, dstIP string, sport, dport *uint16, transport string, flags uint16, anomalies uint8, payloadLen int, wireLen int64, service string, raw []byte) PacketRow {
	return PacketRow{
		Packet: model.Packet{
			Seq: seq, Timestamp: model.NewNanoTime(ts), TSNs: model.Int64(ts.UnixNano()),
			CapLen: wireLen, WireLen: wireLen, SrcIP: srcIP, DstIP: dstIP, SrcPort: sport, DstPort: dport,
			Network: "IPv4", Transport: transport, TCPFlags: flags, TCPAnomalies: anomalies,
			PayloadLen: int64(payloadLen), Service: service,
		},
		Tree: []byte(`{}`),
		Raw:  raw,
	}
}

func seedFlowCapture(t *testing.T, s *Store) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c := createCapture(t, s, "flows")
	if err := s.StartCapture(ctx, c.ID, "pcap", uint32(layers.LinkTypeEthernet), "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(ms int64) time.Time { return ts.Add(time.Duration(ms) * time.Millisecond) }
	port := func(p uint16) *uint16 { return &p }
	rows := []PacketRow{
		flowRow(1, at(0), "10.0.0.1", "10.0.0.2", port(40000), port(80), "TCP", model.TCPFlagSYN, 0, 0, 60, "http", flowTCPFrame(t, 40000, 80, 1000, true, false, false, nil)),
		flowRow(2, at(5), "10.0.0.2", "10.0.0.1", port(80), port(40000), "TCP", model.TCPFlagSYN|model.TCPFlagACK, 0, 0, 60, "", flowTCPFrame(t, 80, 40000, 5000, true, false, true, nil)),
		flowRow(3, at(6), "10.0.0.1", "10.0.0.2", port(40000), port(80), "TCP", model.TCPFlagACK, 0, 0, 54, "", flowTCPFrame(t, 40000, 80, 1001, false, false, true, nil)),
		flowRow(4, at(10), "10.0.0.1", "10.0.0.2", port(40000), port(80), "TCP", model.TCPFlagPSH|model.TCPFlagACK, 0, 6, 60, "", flowTCPFrame(t, 40000, 80, 1001, false, true, true, []byte("hello "))),
		flowRow(5, at(11), "10.0.0.2", "10.0.0.1", port(80), port(40000), "TCP", model.TCPFlagPSH|model.TCPFlagACK, 0, 5, 60, "", flowTCPFrame(t, 80, 40000, 5001, false, true, true, []byte("world"))),
		flowRow(6, at(12), "10.0.0.1", "10.0.0.2", port(40000), port(80), "TCP", model.TCPFlagPSH|model.TCPFlagACK, model.TCPAnomalyRetransmission, 6, 60, "", flowTCPFrame(t, 40000, 80, 1001, false, true, true, []byte("hello "))),
		flowRow(7, at(13), "10.0.0.1", "8.8.8.8", port(53000), port(9999), "UDP", 0, 0, 8, 60, "", flowUDPFrame(t, 53000, 9999, []byte("datagram"))),
		flowRow(8, at(14), "10.0.0.1", "10.0.0.9", nil, port(80), "TCP", model.TCPFlagSYN, 0, 0, 60, "", flowTCPFrame(t, 40001, 80, 1, true, false, false, nil)),
	}
	if err := s.InsertPackets(ctx, c.ID, rows, nil); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestFlowReport(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := seedFlowCapture(t, s)

	report, err := s.FlowReport(ctx, c.ID, "all", model.FlowSortBytes, true, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 2 || len(report.Items) != 2 {
		t.Fatalf("flow report = %+v, want 2 flows", report)
	}
	wantSummary := model.FlowSummary{Flows: 2, TCP: 1, UDP: 1, Established: 1, Retrans: 1, AvgRTTMS: 5}
	if report.Summary != wantSummary {
		t.Errorf("flow summary = %+v, want %+v", report.Summary, wantSummary)
	}
	tcpFlow := report.Items[0]
	if tcpFlow.Transport != "TCP" || tcpFlow.AIP != "10.0.0.1" || tcpFlow.APort != 40000 || tcpFlow.BIP != "10.0.0.2" || tcpFlow.BPort != 80 ||
		tcpFlow.Service != "http" || tcpFlow.State != flow.StateEstablished || tcpFlow.Packets != 6 || tcpFlow.Bytes != 354 ||
		tcpFlow.PacketsAB != 4 || tcpFlow.BytesAB != 234 || tcpFlow.PacketsBA != 2 || tcpFlow.BytesBA != 120 ||
		tcpFlow.RTTMS == nil || *tcpFlow.RTTMS != 5 || tcpFlow.Retrans != 1 || tcpFlow.DurationS != 0.012 ||
		tcpFlow.FirstTS == nil || !tcpFlow.FirstTS.Time.Equal(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)) {
		t.Errorf("TCP flow = %+v (rtt=%v)", tcpFlow, tcpFlow.RTTMS)
	}
	udpFlow := report.Items[1]
	if udpFlow.Transport != "UDP" || udpFlow.AIP != "10.0.0.1" || udpFlow.APort != 53000 || udpFlow.BIP != "8.8.8.8" || udpFlow.BPort != 9999 ||
		udpFlow.State != "" || udpFlow.RTTMS != nil || udpFlow.Packets != 1 || udpFlow.Bytes != 60 {
		t.Errorf("UDP flow = %+v", udpFlow)
	}

	tcpOnly, err := s.FlowReport(ctx, c.ID, "tcp", model.FlowSortPackets, true, 10, 0)
	if err != nil || tcpOnly.Total != 1 || len(tcpOnly.Items) != 1 || tcpOnly.Items[0].Transport != "TCP" ||
		tcpOnly.Summary.Flows != 1 || tcpOnly.Summary.TCP != 1 || tcpOnly.Summary.UDP != 0 {
		t.Errorf("TCP-only flow report = %+v, %v", tcpOnly, err)
	}
	udpOnly, err := s.FlowReport(ctx, c.ID, "udp", model.FlowSortBytes, true, 10, 0)
	if err != nil || udpOnly.Total != 1 || len(udpOnly.Items) != 1 || udpOnly.Items[0].Transport != "UDP" {
		t.Errorf("UDP-only flow report = %+v, %v", udpOnly, err)
	}
	rttSorted, err := s.FlowReport(ctx, c.ID, "all", model.FlowSortRTT, true, 10, 0)
	if err != nil || len(rttSorted.Items) != 2 || rttSorted.Items[0].Transport != "TCP" || rttSorted.Items[1].Transport != "UDP" {
		t.Errorf("RTT-desc flow report = %+v, %v", rttSorted, err)
	}
	page, err := s.FlowReport(ctx, c.ID, "all", model.FlowSortBytes, true, 1, 1)
	if err != nil || page.Total != 2 || len(page.Items) != 1 || page.Items[0].Transport != "UDP" ||
		page.Summary != wantSummary {
		t.Errorf("paged flow report = %+v, %v", page, err)
	}
	zero, err := s.FlowReport(ctx, c.ID, "all", model.FlowSortBytes, true, 0, 0)
	if err != nil || zero.Total != 2 || zero.Items == nil || len(zero.Items) != 0 || zero.Summary != wantSummary {
		t.Errorf("zero-limit flow report = %+v, %v", zero, err)
	}
	negOffset, err := s.FlowReport(ctx, c.ID, "all", model.FlowSortBytes, true, 1, -3)
	if err != nil || negOffset.Total != 2 || len(negOffset.Items) != 1 || negOffset.Items[0].Transport != "TCP" {
		t.Errorf("negative-offset flow report = %+v, %v", negOffset, err)
	}
	empty, err := s.FlowReport(ctx, createCapture(t, s, "empty").ID, "all", model.FlowSortBytes, true, 10, 0)
	if err != nil || empty.Total != 0 || empty.Items == nil || len(empty.Items) != 0 || empty.Summary != (model.FlowSummary{}) {
		t.Errorf("empty flow report = %+v, %v", empty, err)
	}
	if _, err := s.FlowReport(ctx, 999, "all", model.FlowSortBytes, true, 10, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture flow report error = %v, want ErrNotFound", err)
	}
}

func decodeBase64(t *testing.T, text string) string {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		t.Fatalf("decode base64 %q: %v", text, err)
	}
	return string(data)
}

func TestFlowStream(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := seedFlowCapture(t, s)

	stream, err := s.FlowStream(ctx, c.ID, "tcp", "10.0.0.2", 80, "10.0.0.1", 40000, "both")
	if err != nil {
		t.Fatal(err)
	}
	if stream.Transport != "TCP" || stream.AIP != "10.0.0.1" || stream.APort != 40000 || stream.BIP != "10.0.0.2" || stream.BPort != 80 ||
		stream.Direction != "both" || stream.Truncated || stream.AToBBytes != 6 || stream.BToABytes != 5 {
		t.Errorf("TCP stream metadata = %+v", stream)
	}
	if got := decodeBase64(t, stream.AToB); got != "hello " {
		t.Errorf("a_to_b = %q, want hello (retransmission deduped)", got)
	}
	if got := decodeBase64(t, stream.BToA); got != "world" {
		t.Errorf("b_to_a = %q, want world", got)
	}
	for _, tc := range []struct {
		direction      string
		aToB, bToA     string
		aBytes, bBytes int64
	}{
		{"a_to_b", "hello ", "", 6, 0},
		{"b_to_a", "", "world", 0, 5},
		{"", "hello ", "world", 6, 5},
	} {
		got, err := s.FlowStream(ctx, c.ID, "tcp", "10.0.0.1", 40000, "10.0.0.2", 80, tc.direction)
		if err != nil {
			t.Fatalf("FlowStream direction %q: %v", tc.direction, err)
		}
		if (tc.aToB == "" && got.AToB != "") || (tc.aToB != "" && decodeBase64(t, got.AToB) != tc.aToB) ||
			(tc.bToA == "" && got.BToA != "") || (tc.bToA != "" && decodeBase64(t, got.BToA) != tc.bToA) ||
			got.AToBBytes != tc.aBytes || got.BToABytes != tc.bBytes {
			t.Errorf("direction %q stream = %+v", tc.direction, got)
		}
	}

	udp, err := s.FlowStream(ctx, c.ID, "udp", "10.0.0.1", 53000, "8.8.8.8", 9999, "both")
	if err != nil {
		t.Fatal(err)
	}
	if udp.Transport != "UDP" || udp.AIP != "10.0.0.1" || udp.APort != 53000 || udp.BIP != "8.8.8.8" || udp.BPort != 9999 ||
		decodeBase64(t, udp.AToB) != "datagram" || udp.AToBBytes != 8 || udp.BToA != "" || udp.BToABytes != 0 || udp.Truncated {
		t.Errorf("UDP stream = %+v", udp)
	}

	if _, err := s.FlowStream(ctx, c.ID, "tcp", "10.9.9.9", 1, "10.9.9.8", 2, "both"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing flow error = %v, want ErrNotFound", err)
	}
	if _, err := s.FlowStream(ctx, 999, "tcp", "10.0.0.1", 40000, "10.0.0.2", 80, "both"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture stream error = %v, want ErrNotFound", err)
	}
	if _, err := s.FlowStream(ctx, c.ID, "icmp", "10.0.0.1", 40000, "10.0.0.2", 80, "both"); err == nil {
		t.Error("unsupported transport stream succeeded")
	}
	if _, err := s.FlowStream(ctx, c.ID, "tcp", "10.0.0.1", 40000, "10.0.0.2", 80, "nope"); err == nil {
		t.Error("invalid direction stream succeeded")
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/store`

Expected: FAIL（`Store.FlowReport`/`FlowStream` 未定义）

- [ ] **Step 3: 写实现**

实现对应生产文件（完整文件如下），保持既有代码风格与许可头。

`internal/store/flows.go`（完整文件）：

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
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/sre-zone/acapa/internal/flow"
	"github.com/sre-zone/acapa/internal/model"
)

// FlowReport aggregates TCP/UDP flows of a capture from stored packet metadata and returns a sorted page with summary.
func (s *Store) FlowReport(ctx context.Context, captureID int64, transport string, sortKey model.FlowSort, desc bool, limit, offset int) (*model.FlowReport, error) {
	out := &model.FlowReport{Items: []model.Flow{}}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, fmt.Errorf("begin read for flows of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return out, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, src_port, dst_port, transport,
			tcp_flags, tcp_anomalies, payload_len, wire_len, service
		FROM packets WHERE capture_id = ? AND transport IN ('TCP', 'UDP') AND network IN ('IPv4', 'IPv6')
			AND src_ip <> '' AND dst_ip <> '' AND src_port IS NOT NULL AND dst_port IS NOT NULL
		ORDER BY seq`, captureID)
	if err != nil {
		return out, fmt.Errorf("query packets for flows of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	var packets []flow.PacketInfo
	for rows.Next() {
		var (
			pkt                         flow.PacketInfo
			srcPort, dstPort            int64
			flags, anomalies            int64
			payloadLen, wireLen         int64
			srcIP, dstIP, transportText string
			seq, ts                     int64
			service                     string
		)
		if err := rows.Scan(&seq, &ts, &srcIP, &dstIP, &srcPort, &dstPort, &transportText,
			&flags, &anomalies, &payloadLen, &wireLen, &service); err != nil {
			return out, fmt.Errorf("scan packet for flows of capture %d: %w", captureID, err)
		}
		if srcPort < 0 || srcPort > 65535 || dstPort < 0 || dstPort > 65535 {
			continue
		}
		pkt = flow.PacketInfo{
			Seq: seq, TSNs: ts, SrcIP: srcIP, DstIP: dstIP,
			SrcPort: uint16(srcPort), DstPort: uint16(dstPort), Transport: transportText,
			TCPFlags: uint16(flags), TCPAnomalies: uint8(anomalies),
			PayloadLen: int(payloadLen), WireLen: wireLen, Service: service,
		}
		packets = append(packets, pkt)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query packets for flows of capture %d: %w", captureID, err)
	}
	flows := flow.FilterFlows(flow.BuildFlows(packets), transport)
	out.Total = int64(len(flows))
	out.Summary = flow.SummarizeFlows(flows)
	flow.SortFlows(flows, sortKey, desc)
	if limit <= 0 {
		return out, nil
	}
	if offset < 0 {
		offset = 0
	}
	start, end := paginate(len(flows), limit, offset)
	out.Items = append(out.Items, flows[start:end]...)
	return out, nil
}

// FlowStream reassembles the Follow Stream payloads of one TCP/UDP flow from stored raw frames.
func (s *Store) FlowStream(ctx context.Context, captureID int64, transport, ip1 string, port1 uint16, ip2 string, port2 uint16, direction string) (*model.FlowStream, error) {
	transport = strings.ToLower(strings.TrimSpace(transport))
	if transport != "tcp" && transport != "udp" {
		return nil, fmt.Errorf("unsupported flow transport %q", transport)
	}
	switch direction {
	case "", "both":
		direction = "both"
	case "a_to_b", "b_to_a":
	default:
		return nil, fmt.Errorf("invalid flow direction %q", direction)
	}
	capture, err := s.GetCapture(ctx, captureID)
	if err != nil {
		return nil, err
	}
	aIP, aPort, bIP, bPort := flow.CanonicalEndpoints(ip1, port1, ip2, port2)
	upperTransport := strings.ToUpper(transport)
	rows, err := s.db.QueryContext(ctx, `SELECT p.seq, p.src_ip, p.dst_ip, p.src_port, p.dst_port, p.tcp_flags, d.raw
		FROM packets p JOIN packet_details d ON d.packet_id = p.id
		WHERE p.capture_id = ? AND p.transport = ? AND p.network IN ('IPv4', 'IPv6')
			AND ((p.src_ip = ? AND p.src_port = ? AND p.dst_ip = ? AND p.dst_port = ?)
				OR (p.src_ip = ? AND p.src_port = ? AND p.dst_ip = ? AND p.dst_port = ?))
		ORDER BY p.seq`, captureID, upperTransport,
		aIP, aPort, bIP, bPort, bIP, bPort, aIP, aPort)
	if err != nil {
		return nil, fmt.Errorf("query flow stream of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	var (
		tcpAB, tcpBA   []flow.TCPSegment
		udpAB, udpBA   [][]byte
		matchedPackets int
	)
	for rows.Next() {
		var (
			seq              int64
			srcIP, dstIP     string
			srcPort, dstPort sql.NullInt64
			flags            int64
			raw              []byte
		)
		if err := rows.Scan(&seq, &srcIP, &dstIP, &srcPort, &dstPort, &flags, &raw); err != nil {
			return nil, fmt.Errorf("scan flow stream row of capture %d: %w", captureID, err)
		}
		matchedPackets++
		if !srcPort.Valid || !dstPort.Valid {
			continue
		}
		aToB := srcIP == aIP && uint16(srcPort.Int64) == aPort && dstIP == bIP && uint16(dstPort.Int64) == bPort
		if !aToB && !(srcIP == bIP && uint16(srcPort.Int64) == bPort && dstIP == aIP && uint16(dstPort.Int64) == aPort) {
			continue
		}
		segment, ok := flow.SegmentOf(raw, capture.LinkType)
		if !ok || len(segment.Payload) == 0 {
			continue
		}
		if transport == "tcp" {
			if segment.Transport != "TCP" {
				continue
			}
			seqStart := segment.TCPSeq
			if segment.SYN {
				seqStart++
			}
			tcpSeg := flow.TCPSegment{Seq: seqStart, Payload: segment.Payload}
			if aToB {
				tcpAB = append(tcpAB, tcpSeg)
			} else {
				tcpBA = append(tcpBA, tcpSeg)
			}
		} else {
			if segment.Transport != "UDP" {
				continue
			}
			if aToB {
				udpAB = append(udpAB, segment.Payload)
			} else {
				udpBA = append(udpBA, segment.Payload)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query flow stream of capture %d: %w", captureID, err)
	}
	if matchedPackets == 0 {
		return nil, fmt.Errorf("flow of capture %d: %w", captureID, ErrNotFound)
	}
	result := &model.FlowStream{
		Transport: upperTransport, AIP: aIP, APort: aPort, BIP: bIP, BPort: bPort, Direction: direction,
	}
	assemble := func(tcpSegs []flow.TCPSegment, datagrams [][]byte) (string, int64, bool) {
		var (
			data      []byte
			truncated bool
		)
		if transport == "tcp" {
			data, truncated = flow.ReassembleTCP(tcpSegs, flow.MaxStreamBytes)
		} else {
			data, truncated = flow.AssembleUDP(datagrams, flow.MaxStreamBytes)
		}
		return base64.StdEncoding.EncodeToString(data), int64(len(data)), truncated
	}
	if direction != "b_to_a" {
		encoded, size, truncated := assemble(tcpAB, udpAB)
		result.AToB, result.AToBBytes = encoded, size
		result.Truncated = result.Truncated || truncated
	}
	if direction != "a_to_b" {
		encoded, size, truncated := assemble(tcpBA, udpBA)
		result.BToA, result.BToABytes = encoded, size
		result.Truncated = result.Truncated || truncated
	}
	return result, nil
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `go test ./...`

Expected: PASS（Go 顶层 `--- PASS` 295 行）

- [ ] **Step 5: 提交**

```bash
git add internal/store/flows.go internal/store/flows_test.go
git commit -m "feat: store flow reports and follow streams"
```

---

### Task 3: 流与追踪流 API 及入库端到端

**Files:**
- Modify: `internal/api/api.go`
- Create: `internal/api/flows.go`
- Create: `internal/api/flows_test.go`
- Create: `internal/ingest/flows_e2e_test.go`

**Interfaces:**
- Consumes: Task 2 的 `Store.FlowReport`/`FlowStream`；既有 `pathID`/`queryText`/`queryInt`/`queryPort`/`storeError`/405 方法表约定；`internal/ingest` 的 `newEnv`/`upload`/`waitStatus`/`getJSON`/`buildPcap` 辅助与 `testpackets`。
- Produces: `GET /api/v1/captures/{id}/flows` 与 `GET /api/v1/captures/{id}/flows/stream`（参数校验、IP/端口校验、方向默认、404/405、JSON `FlowReport`/`FlowStream`）；真实上传 7 帧 pcap 的入库 e2e 验证 Analyzer 重传异常与 Follow Stream。

暴露流列表与 Follow Stream API：沿用既有查询参数与错误契约新增两个 GET 路由并加入 405 方法表；补真实上传→worker→流报表/追踪流端到端测试。

- [ ] **Step 1: 写失败测试**

API 测试覆盖流报表 JSON/默认与筛选排序分页/summary/offset 越界、流参数 400 枚举列表、stream 参数缺失/非法 IP/端口/方向 400、缺失捕获与流 404、Base64 解码值、交换端点规范化与方向裁剪、405 Allow GET；ingest e2e 上传 7 帧 TCP+UDP 抓包验证 ESTABLISHED/RTT 1000ms/重传 1/去重重传载荷与 UDP 流。RED 时新路由返回 404 导致断言失败。

`internal/api/flows_test.go`（完整文件）：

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
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func flowTestTCPFrame(t *testing.T, sport, dport uint16, seq uint32, syn, psh, ack bool, payload []byte) []byte {
	t.Helper()
	tcp := testpackets.TCP(sport, dport)
	tcp.Seq = seq
	tcp.SYN, tcp.PSH, tcp.ACK = syn, psh, ack
	return testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		tcp,
		gopacket.Payload(payload),
	)
}

func flowTestUDPFrame(t *testing.T, sport, dport uint16, payload []byte) []byte {
	t.Helper()
	return testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolUDP),
		testpackets.UDP(sport, dport),
		gopacket.Payload(payload),
	)
}

func seedFlowAPICapture(t *testing.T, st *store.Store) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "flows.pcap", Filename: "flows.pcap", Size: 1000, SHA256: "flowsha", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StartCapture(ctx, c.ID, "pcap", uint32(layers.LinkTypeEthernet), "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(ms int64) time.Time { return ts.Add(time.Duration(ms) * time.Millisecond) }
	port := func(p uint16) *uint16 { return &p }
	makeRow := func(seq int64, when time.Time, srcIP, dstIP string, sport, dport uint16, transport string, flags uint16, anomalies uint8, payloadLen int, service string, raw []byte) store.PacketRow {
		return store.PacketRow{
			Packet: model.Packet{
				Seq: seq, Timestamp: model.NewNanoTime(when), TSNs: model.Int64(when.UnixNano()),
				CapLen: int64(len(raw)), WireLen: 60, SrcIP: srcIP, DstIP: dstIP, SrcPort: port(sport), DstPort: port(dport),
				Network: "IPv4", Transport: transport, TCPFlags: flags, TCPAnomalies: anomalies, PayloadLen: int64(payloadLen), Service: service,
			},
			Tree: []byte(`{}`),
			Raw:  raw,
		}
	}
	rows := []store.PacketRow{
		makeRow(1, at(0), "10.0.0.1", "10.0.0.2", 40000, 80, "TCP", model.TCPFlagSYN, 0, 0, "http", flowTestTCPFrame(t, 40000, 80, 1000, true, false, false, nil)),
		makeRow(2, at(5), "10.0.0.2", "10.0.0.1", 80, 40000, "TCP", model.TCPFlagSYN|model.TCPFlagACK, 0, 0, "", flowTestTCPFrame(t, 80, 40000, 5000, true, false, true, nil)),
		makeRow(3, at(6), "10.0.0.1", "10.0.0.2", 40000, 80, "TCP", model.TCPFlagACK, 0, 0, "", flowTestTCPFrame(t, 40000, 80, 1001, false, false, true, nil)),
		makeRow(4, at(10), "10.0.0.1", "10.0.0.2", 40000, 80, "TCP", model.TCPFlagPSH|model.TCPFlagACK, 0, 6, "", flowTestTCPFrame(t, 40000, 80, 1001, false, true, true, []byte("hello "))),
		makeRow(5, at(11), "10.0.0.2", "10.0.0.1", 80, 40000, "TCP", model.TCPFlagPSH|model.TCPFlagACK, 0, 5, "", flowTestTCPFrame(t, 80, 40000, 5001, false, true, true, []byte("world"))),
		makeRow(6, at(12), "10.0.0.1", "10.0.0.2", 40000, 80, "TCP", model.TCPFlagPSH|model.TCPFlagACK, model.TCPAnomalyRetransmission, 6, "", flowTestTCPFrame(t, 40000, 80, 1001, false, true, true, []byte("hello "))),
		makeRow(7, at(13), "10.0.0.1", "8.8.8.8", 53000, 9999, "UDP", 0, 0, 8, "", flowTestUDPFrame(t, 53000, 9999, []byte("datagram"))),
	}
	if err := st.InsertPackets(ctx, c.ID, rows, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	return c
}

func decodeStreamBase64(t *testing.T, text string) string {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		t.Fatalf("decode stream base64 %q: %v", text, err)
	}
	return string(data)
}

func TestFlowsAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedFlowAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID)

	var report model.FlowReport
	res := call(t, h, http.MethodGet, base+"/flows")
	if res.status != http.StatusOK {
		t.Fatalf("flows = %d %s", res.status, res.body)
	}
	decode(t, res, &report)
	if report.Total != 2 || len(report.Items) != 2 || report.Summary.Flows != 2 || report.Summary.TCP != 1 ||
		report.Summary.UDP != 1 || report.Summary.Established != 1 || report.Summary.Retrans != 1 || report.Summary.AvgRTTMS != 5 {
		t.Errorf("flow report = %+v", report)
	}
	if report.Items[0].Transport != "TCP" || report.Items[0].State != "ESTABLISHED" || report.Items[0].RTTMS == nil ||
		*report.Items[0].RTTMS != 5 || report.Items[0].Retrans != 1 || report.Items[1].Transport != "UDP" {
		t.Errorf("flow items = %+v", report.Items)
	}
	var tcpOnly model.FlowReport
	res = call(t, h, http.MethodGet, base+"/flows?transport=tcp&sort=packets&order=asc&limit=1&offset=0")
	if res.status != http.StatusOK {
		t.Fatalf("TCP flows = %d %s", res.status, res.body)
	}
	decode(t, res, &tcpOnly)
	if tcpOnly.Total != 1 || len(tcpOnly.Items) != 1 || tcpOnly.Items[0].Transport != "TCP" || tcpOnly.Summary.UDP != 0 {
		t.Errorf("TCP flows = %+v", tcpOnly)
	}
	var empty model.FlowReport
	res = call(t, h, http.MethodGet, base+"/flows?limit=1&offset=5")
	if res.status != http.StatusOK {
		t.Fatalf("offset flows = %d %s", res.status, res.body)
	}
	decode(t, res, &empty)
	if empty.Total != 2 || empty.Items == nil || len(empty.Items) != 0 || empty.Summary.Flows != 2 {
		t.Errorf("offset flows = %+v", empty)
	}

	streamURL := base + "/flows/stream?transport=tcp&a_ip=10.0.0.1&a_port=40000&b_ip=10.0.0.2&b_port=80"
	var stream model.FlowStream
	res = call(t, h, http.MethodGet, streamURL+"&direction=both")
	if res.status != http.StatusOK {
		t.Fatalf("flow stream = %d %s", res.status, res.body)
	}
	decode(t, res, &stream)
	if stream.Transport != "TCP" || stream.AIP != "10.0.0.1" || stream.APort != 40000 || stream.Direction != "both" ||
		decodeStreamBase64(t, stream.AToB) != "hello " || decodeStreamBase64(t, stream.BToA) != "world" ||
		stream.AToBBytes != 6 || stream.BToABytes != 5 || stream.Truncated {
		t.Errorf("flow stream = %+v", stream)
	}
	var reverse model.FlowStream
	res = call(t, h, http.MethodGet, base+"/flows/stream?transport=tcp&a_ip=10.0.0.2&a_port=80&b_ip=10.0.0.1&b_port=40000&direction=b_to_a")
	if res.status != http.StatusOK {
		t.Fatalf("reverse flow stream = %d %s", res.status, res.body)
	}
	decode(t, res, &reverse)
	if reverse.AIP != "10.0.0.1" || reverse.APort != 40000 || reverse.Direction != "b_to_a" ||
		reverse.AToB != "" || reverse.AToBBytes != 0 || decodeStreamBase64(t, reverse.BToA) != "world" {
		t.Errorf("reverse/direction flow stream = %+v", reverse)
	}
	var udp model.FlowStream
	res = call(t, h, http.MethodGet, base+"/flows/stream?transport=udp&a_ip=10.0.0.1&a_port=53000&b_ip=8.8.8.8&b_port=9999")
	if res.status != http.StatusOK {
		t.Fatalf("UDP flow stream = %d %s", res.status, res.body)
	}
	decode(t, res, &udp)
	if udp.Transport != "UDP" || udp.Direction != "both" || decodeStreamBase64(t, udp.AToB) != "datagram" || udp.AToBBytes != 8 {
		t.Errorf("UDP flow stream = %+v", udp)
	}

	for _, target := range []string{
		base + "/flows?transport=icmp", base + "/flows?sort=nope", base + "/flows?order=up",
		base + "/flows?limit=0", base + "/flows?limit=1001", base + "/flows?offset=-1",
		base + "/flows/stream?transport=icmp&a_ip=10.0.0.1&a_port=1&b_ip=10.0.0.2&b_port=2",
		base + "/flows/stream?transport=tcp&a_ip=bad&a_port=1&b_ip=10.0.0.2&b_port=2",
		base + "/flows/stream?transport=tcp&a_ip=10.0.0.1&a_port=1&b_ip=bad&b_port=2",
		base + "/flows/stream?transport=tcp&a_ip=10.0.0.1&b_ip=10.0.0.2&b_port=2",
		base + "/flows/stream?transport=tcp&a_ip=10.0.0.1&a_port=1&b_ip=10.0.0.2",
		base + "/flows/stream?transport=tcp&a_ip=10.0.0.1&a_port=70000&b_ip=10.0.0.2&b_port=2",
		base + "/flows/stream?transport=tcp&a_ip=10.0.0.1&a_port=x&b_ip=10.0.0.2&b_port=2",
		base + "/flows/stream?transport=tcp&a_ip=10.0.0.1&a_port=1&b_ip=10.0.0.2&b_port=2&direction=nope",
	} {
		wantError(t, call(t, h, http.MethodGet, target), http.StatusBadRequest, "bad_request")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/flows"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/flows/stream?transport=tcp&a_ip=10.0.0.1&a_port=1&b_ip=10.0.0.2&b_port=2"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, base+"/flows/stream?transport=tcp&a_ip=10.9.9.9&a_port=1&b_ip=10.9.9.8&b_port=2"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/abc/flows"), http.StatusBadRequest, "bad_request")
	for _, path := range []string{"/flows", "/flows/stream"} {
		wantError(t, call(t, h, http.MethodPost, base+path), http.StatusMethodNotAllowed, "method_not_allowed")
		res := call(t, h, http.MethodDelete, base+path)
		if allow := res.header.Get("Allow"); allow != "GET" {
			t.Errorf("DELETE %s Allow = %q, want GET", path, allow)
		}
	}
}
```

`internal/ingest/flows_e2e_test.go`（完整文件）：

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

package ingest_test

import (
	"encoding/base64"
	"net/http"
	"strconv"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func flowE2ETCP(sport, dport uint16, seq uint32, syn, psh, ack bool) *layers.TCP {
	tcp := testpackets.TCP(sport, dport)
	tcp.Seq = seq
	tcp.SYN, tcp.PSH, tcp.ACK = syn, psh, ack
	return tcp
}

func TestE2EFlowsAndFollowStream(t *testing.T) {
	e := newEnv(t)
	svc := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	srv := e.serve(t, svc)
	e.run(t, svc)

	build := func(ip *layers.IPv4, tcp *layers.TCP, payload []byte) []byte {
		return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), ip, tcp, gopacket.Payload(payload))
	}
	udpIP := testpackets.IPv4(layers.IPProtocolUDP)
	udpIP.DstIP = []byte{8, 8, 8, 8}
	frames := [][]byte{
		build(testpackets.IPv4(layers.IPProtocolTCP), flowE2ETCP(40000, 80, 1000, true, false, false), nil),
		build(reversedIPv4(layers.IPProtocolTCP), flowE2ETCP(80, 40000, 5000, true, false, true), nil),
		build(testpackets.IPv4(layers.IPProtocolTCP), flowE2ETCP(40000, 80, 1001, false, false, true), nil),
		build(testpackets.IPv4(layers.IPProtocolTCP), flowE2ETCP(40000, 80, 1001, false, true, true), []byte("hello ")),
		build(reversedIPv4(layers.IPProtocolTCP), flowE2ETCP(80, 40000, 5001, false, true, true), []byte("world")),
		build(testpackets.IPv4(layers.IPProtocolTCP), flowE2ETCP(40000, 80, 1001, false, true, true), []byte("hello ")),
		testpackets.Build(
			testpackets.Ethernet(layers.EthernetTypeIPv4),
			udpIP,
			testpackets.UDP(53000, 9999),
			gopacket.Payload([]byte("datagram")),
		),
	}
	c := e.upload(t, srv, "flows.pcap", buildPcap(t, frames), "")
	e.waitStatus(t, srv, c.ID, model.StatusCompleted)

	base := "/api/v1/captures/" + strconv.FormatInt(c.ID, 10)
	var report model.FlowReport
	if code := getJSON(t, srv, http.MethodGet, base+"/flows", &report); code != http.StatusOK {
		t.Fatalf("GET flows = %d, want 200", code)
	}
	if report.Total != 2 || len(report.Items) != 2 || report.Summary.Flows != 2 || report.Summary.TCP != 1 ||
		report.Summary.UDP != 1 || report.Summary.Established != 1 || report.Summary.Retrans != 1 || report.Summary.AvgRTTMS != 1000 {
		t.Fatalf("flow report = %+v", report)
	}
	tcpFlow := report.Items[0]
	if tcpFlow.Transport != "TCP" || tcpFlow.State != "ESTABLISHED" || tcpFlow.RTTMS == nil || *tcpFlow.RTTMS != 1000 ||
		tcpFlow.Retrans != 1 || tcpFlow.AIP != "10.0.0.1" || tcpFlow.APort != 40000 || tcpFlow.BIP != "10.0.0.2" || tcpFlow.BPort != 80 {
		t.Errorf("TCP flow = %+v", tcpFlow)
	}
	if report.Items[1].Transport != "UDP" || report.Items[1].State != "" || report.Items[1].RTTMS != nil {
		t.Errorf("UDP flow = %+v", report.Items[1])
	}

	var stream model.FlowStream
	streamURL := base + "/flows/stream?transport=tcp&a_ip=10.0.0.1&a_port=40000&b_ip=10.0.0.2&b_port=80&direction=both"
	if code := getJSON(t, srv, http.MethodGet, streamURL, &stream); code != http.StatusOK {
		t.Fatalf("GET flow stream = %d, want 200", code)
	}
	aToB, err := base64.StdEncoding.DecodeString(stream.AToB)
	if err != nil || string(aToB) != "hello " {
		t.Errorf("stream a_to_b = %q, err=%v; want hello (deduped retransmission)", aToB, err)
	}
	bToA, err := base64.StdEncoding.DecodeString(stream.BToA)
	if err != nil || string(bToA) != "world" {
		t.Errorf("stream b_to_a = %q, err=%v; want world", bToA, err)
	}
	var udp model.FlowStream
	if code := getJSON(t, srv, http.MethodGet, base+"/flows/stream?transport=udp&a_ip=10.0.0.1&a_port=53000&b_ip=8.8.8.8&b_port=9999", &udp); code != http.StatusOK {
		t.Fatalf("GET UDP flow stream = %d, want 200", code)
	}
	udpData, _ := base64.StdEncoding.DecodeString(udp.AToB)
	if string(udpData) != "datagram" || udp.AToBBytes != 8 {
		t.Errorf("UDP stream = %+v, decoded %q", udp, udpData)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/api ./internal/ingest`

Expected: FAIL（新 API 路由返回 404）

- [ ] **Step 3: 写实现**

实现对应生产文件（完整文件如下），保持既有代码风格与许可头。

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

`internal/api/flows.go`（完整文件）：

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
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

func (a *API) flows(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	transport := strings.ToLower(queryText(r, "transport"))
	if transport == "" {
		transport = "all"
	}
	if transport != "all" && transport != "tcp" && transport != "udp" {
		writeError(w, r, badRequest("invalid transport %q: want all, tcp or udp", transport))
		return
	}
	sortRaw := strings.ToLower(queryText(r, "sort"))
	if sortRaw == "" {
		sortRaw = string(model.FlowSortBytes)
	}
	sortKey := model.FlowSort(sortRaw)
	if !sortKey.Valid() {
		writeError(w, r, badRequest("invalid sort %q: want bytes, packets, start, duration, retrans or rtt", sortRaw))
		return
	}
	desc := true
	switch order := strings.ToLower(queryText(r, "order")); order {
	case "", "desc":
	case "asc":
		desc = false
	default:
		writeError(w, r, badRequest("invalid order %q: want asc or desc", order))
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
	report, err := a.store.FlowReport(r.Context(), captureID, transport, sortKey, desc, limit, offset)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (a *API) flowStream(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	transport := strings.ToLower(queryText(r, "transport"))
	if transport != "tcp" && transport != "udp" {
		writeError(w, r, badRequest("invalid transport %q: want tcp or udp", transport))
		return
	}
	aIP := queryText(r, "a_ip")
	if _, err := netip.ParseAddr(aIP); err != nil {
		writeError(w, r, badRequest("invalid a_ip %q", aIP))
		return
	}
	bIP := queryText(r, "b_ip")
	if _, err := netip.ParseAddr(bIP); err != nil {
		writeError(w, r, badRequest("invalid b_ip %q", bIP))
		return
	}
	aPortPtr, apiErr := queryPort(r, "a_port")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if aPortPtr == nil {
		writeError(w, r, badRequest("missing a_port"))
		return
	}
	bPortPtr, apiErr := queryPort(r, "b_port")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if bPortPtr == nil {
		writeError(w, r, badRequest("missing b_port"))
		return
	}
	direction := strings.ToLower(queryText(r, "direction"))
	if direction == "" {
		direction = "both"
	}
	if direction != "both" && direction != "a_to_b" && direction != "b_to_a" {
		writeError(w, r, badRequest("invalid direction %q: want both, a_to_b or b_to_a", direction))
		return
	}
	stream, err := a.store.FlowStream(r.Context(), captureID, transport, aIP, *aPortPtr, bIP, *bPortPtr, direction)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, &Error{Status: http.StatusNotFound, Code: "not_found",
				Message: fmt.Sprintf("flow not found in capture %d", captureID)})
			return
		}
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, stream)
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `go test ./...`

Expected: PASS（Go 顶层 `--- PASS` 297 行）

- [ ] **Step 5: 提交**

```bash
git add internal/api/api.go internal/api/flows.go internal/api/flows_test.go internal/ingest/flows_e2e_test.go
git commit -m "feat: expose flows and follow stream API"
```

---

### Task 4: 前端流类型、API 与 Follow Stream 辅助

**Files:**
- Modify: `web/src/api/types.ts`
- Modify: `web/src/api/traffic.ts`
- Create: `web/src/lib/flows.ts`
- Create: `web/src/lib/flows.test.ts`

**Interfaces:**
- Consumes: Task 3 的 API JSON 契约（FlowReport/FlowStream 与查询参数）；既有 `apiGet`、`queryString`、类型与 Vitest 风格。
- Produces: `Flow/FlowSummary/FlowReport/FlowStream` 类型；`FlowTransport/FlowSort/FlowDirection`、`getFlows`/`getFlowStream`；`flowFilter(flow)` 与 `decodeFlowStreamText(base64)` 及单元测试。

先落前端流数据契约与纯辅助函数：增加流类型、API 客户端、数据包下钻过滤器与 Base64 流文本解码器，并用 Vitest 固定行为。

- [ ] **Step 1: 写失败测试**

Vitest 测试覆盖 flowFilter 的 TCP/UDP/IP 对/去重端口/IPv6 表达式与 decodeFlowStreamText 的普通文本/控制字符替换/tab/空串/非法 Base64。RED 时 `lib/flows` 模块不存在导致测试失败。

`web/src/lib/flows.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import type { Flow } from '../api/types';
import { decodeFlowStreamText, flowFilter } from './flows';

const tcpFlow: Flow = {
  transport: 'TCP',
  a_ip: '10.0.0.1',
  a_port: 40000,
  b_ip: '10.0.0.2',
  b_port: 80,
  service: 'http',
  state: 'ESTABLISHED',
  packets: 6,
  bytes: 354,
  packets_ab: 4,
  bytes_ab: 234,
  packets_ba: 2,
  bytes_ba: 120,
  first_ts: '2026-07-29T11:58:42Z',
  last_ts: '2026-07-29T11:58:42.012Z',
  duration_s: 0.012,
  rate_bps: 236000,
  rtt_ms: 5,
  retrans: 1,
  dup_ack: 0,
  zero_window: 0,
  gap: 0,
};

describe('flow helpers', () => {
  it('builds packet filters for TCP and UDP flows with unique ports', () => {
    expect(flowFilter(tcpFlow)).toBe(
      'tcp && ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && tcp.port==40000 && tcp.port==80',
    );
    expect(flowFilter({ ...tcpFlow, transport: 'UDP', a_port: 53, b_port: 53 })).toBe(
      'udp && ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && udp.port==53',
    );
    expect(flowFilter({ ...tcpFlow, a_ip: '2001:db8::1', b_ip: '2001:db8::2', transport: 'UDP', a_port: 53, b_port: 5353 })).toBe(
      'udp && ip.addr==2001:db8::1 && ip.addr==2001:db8::2 && udp.port==53 && udp.port==5353',
    );
  });

  it('decodes base64 stream payloads into printable text', () => {
    expect(decodeFlowStreamText('')).toBe('');
    expect(decodeFlowStreamText('aGVsbG8gd29ybGQ=')).toBe('hello world');
    expect(decodeFlowStreamText('AAEC')).toBe('...');
    expect(decodeFlowStreamText('CQ==')).toBe('\t');
    expect(decodeFlowStreamText('!!!')).toBe('');
  });
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm test`

Expected: FAIL（`./flows` 模块尚未创建）

- [ ] **Step 3: 写实现**

实现对应生产文件（完整文件如下），保持既有代码风格与许可头。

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
```

`web/src/api/traffic.ts`（完整文件）：

```ts
import { apiGet } from './client';
import type {
  FlowReport,
  FlowStream,
  LengthHistogram,
  ProtocolTimeline,
  ServiceStat,
  TCPEvents,
  TCPFlagStat,
  Topology,
  TrafficConversations,
  TrafficEndpoints,
} from './types';

export type ConversationKind = 'ipv4' | 'ipv6' | 'tcp' | 'udp' | 'eth';
export type TrafficSort = 'bytes' | 'packets' | 'start' | 'duration';
export type EndpointFamily = 'all' | 'ipv4' | 'ipv6';
export type TrafficOrder = 'asc' | 'desc';

function queryString(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== '') search.set(key, String(value));
  }
  return search.toString();
}

export function getTrafficConversations(
  captureId: number,
  options: { kind: ConversationKind; sort: TrafficSort; order: TrafficOrder; limit?: number },
): Promise<TrafficConversations> {
  const qs = queryString({
    kind: options.kind,
    sort: options.sort,
    order: options.order,
    limit: options.limit ?? 200,
  });
  return apiGet<TrafficConversations>(`/api/v1/captures/${captureId}/traffic/conversations?${qs}`);
}

export function getTrafficEndpoints(
  captureId: number,
  options: { family: EndpointFamily; sort: 'bytes' | 'packets'; order: TrafficOrder; limit?: number },
): Promise<TrafficEndpoints> {
  const qs = queryString({
    family: options.family,
    sort: options.sort,
    order: options.order,
    limit: options.limit ?? 500,
  });
  return apiGet<TrafficEndpoints>(`/api/v1/captures/${captureId}/traffic/endpoints?${qs}`);
}

export function getTrafficServices(captureId: number, limit = 20): Promise<{ items: ServiceStat[] }> {
  return apiGet<{ items: ServiceStat[] }>(`/api/v1/captures/${captureId}/traffic/services?limit=${limit}`);
}

export function getTrafficTopology(captureId: number, nodes = 50, edges = 100): Promise<Topology> {
  return apiGet<Topology>(`/api/v1/captures/${captureId}/traffic/topology?nodes=${nodes}&edges=${edges}`);
}

export function getProtocolTimeline(captureId: number, buckets = 120, top = 8): Promise<ProtocolTimeline> {
  return apiGet<ProtocolTimeline>(
    `/api/v1/captures/${captureId}/stats/protocol-timeline?buckets=${buckets}&top=${top}`,
  );
}

export function getLengthHistogram(captureId: number): Promise<LengthHistogram> {
  return apiGet<LengthHistogram>(`/api/v1/captures/${captureId}/stats/lengths`);
}

export function getTCPEvents(captureId: number, buckets = 120): Promise<TCPEvents> {
  return apiGet<TCPEvents>(`/api/v1/captures/${captureId}/stats/tcp-events?buckets=${buckets}`);
}

export function getTCPFlagStats(captureId: number): Promise<{ items: TCPFlagStat[] }> {
  return apiGet<{ items: TCPFlagStat[] }>(`/api/v1/captures/${captureId}/stats/tcp-flags`);
}

export type FlowTransport = 'all' | 'tcp' | 'udp';
export type FlowSort = 'bytes' | 'packets' | 'start' | 'duration' | 'retrans' | 'rtt';
export type FlowDirection = 'both' | 'a_to_b' | 'b_to_a';

export function getFlows(
  captureId: number,
  options: {
    transport?: FlowTransport;
    sort?: FlowSort;
    order?: TrafficOrder;
    limit?: number;
    offset?: number;
  } = {},
): Promise<FlowReport> {
  const qs = queryString({
    transport: options.transport ?? 'all',
    sort: options.sort ?? 'bytes',
    order: options.order ?? 'desc',
    limit: options.limit ?? 50,
    offset: options.offset ?? 0,
  });
  return apiGet<FlowReport>(`/api/v1/captures/${captureId}/flows?${qs}`);
}

export function getFlowStream(
  captureId: number,
  options: {
    transport: 'tcp' | 'udp';
    a_ip: string;
    a_port: number;
    b_ip: string;
    b_port: number;
    direction?: FlowDirection;
  },
): Promise<FlowStream> {
  const qs = queryString({
    transport: options.transport,
    a_ip: options.a_ip,
    a_port: options.a_port,
    b_ip: options.b_ip,
    b_port: options.b_port,
    direction: options.direction ?? 'both',
  });
  return apiGet<FlowStream>(`/api/v1/captures/${captureId}/flows/stream?${qs}`);
}
```

`web/src/lib/flows.ts`（完整文件）：

```ts
import type { Flow } from '../api/types';

export function flowFilter(flow: Flow): string {
  const proto = flow.transport.toLowerCase();
  const parts = [proto, `ip.addr==${flow.a_ip}`, `ip.addr==${flow.b_ip}`];
  const ports = new Set<number>([flow.a_port, flow.b_port]);
  for (const port of ports) parts.push(`${proto}.port==${port}`);
  return parts.join(' && ');
}

export function decodeFlowStreamText(encoded: string): string {
  if (!encoded) return '';
  let binary: string;
  try {
    binary = atob(encoded);
  } catch {
    return '';
  }
  let out = '';
  for (let i = 0; i < binary.length; i += 1) {
    const code = binary.charCodeAt(i);
    if (code === 0x09 || code === 0x0a || code === 0x0d) {
      out += String.fromCharCode(code);
    } else if (code >= 0x20 && code <= 0x7e) {
      out += String.fromCharCode(code);
    } else {
      out += '.';
    }
  }
  return out;
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build`

Expected: PASS（TypeScript 无错误；Vitest 14 个文件 64 个测试；构建成功）

- [ ] **Step 5: 提交**

```bash
git add web/src/api/types.ts web/src/api/traffic.ts web/src/lib/flows.ts web/src/lib/flows.test.ts
git commit -m "feat: add flow web types and stream helpers"
```

---

### Task 5: 流分析页面、追踪流抽屉与 Playwright 验收

**Files:**
- Create: `web/src/pages/workspace/Flows/index.tsx`
- Modify: `web/src/pages/workspace/index.tsx`
- Modify: `web/src/App.tsx`
- Modify: `web/e2e/fixtures.ts`
- Modify: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: Task 4 的流类型/`getFlows`/`getFlowStream`/`flowFilter`/`decodeFlowStreamText`；既有工作区侧栏/路由、`protocolColor`/`formatBytes`/`formatCount`/`formatDuration`/`formatLocalDateTime`、Playwright 夹具构造与验收流程（需先 `pnpm build`）。
- Produces: “流分析”页面（KPI、传输层 Tabs、服务端排序/分页、状态/RTT/重传列、行点击下钻、追踪流抽屉）；侧栏/路由入口；7 帧流夹具与第四个 Playwright 验收用例。

实现流分析页面与 Follow Stream 抽屉并接入工作区导航：展示流汇总、状态与 RTT/重传，支持点击行过滤数据包与抽屉内按方向查看重组载荷；补充独立夹具浏览器验收。

- [ ] **Step 1: 写失败测试**

Playwright 新增独立用例上传 7 帧流 pcap（TCP 握手 5ms RTT、双向数据、重复数据触发重传、UDP 数据报），断言流分析页 2 行/ESTABLISHED/5.0 ms/UDP/KPI、点击 TCP 行过滤出 6 包、追踪流抽屉双方 hello/world/6 B/5 B、切到 B → A 仅 world、关闭后 UDP 抽屉 datagram；既有 3 个验收用例保留。RED 时侧栏入口缺失，新用例定位超时失败。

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
```

`web/e2e/acceptance.spec.ts`（完整文件）：

```ts
import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { buildCredsPcap, buildDemoPcap, buildFlowsPcap, buildTLSPcap } from './fixtures';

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
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && npx tsc --noEmit && pnpm exec playwright test --grep "analyze flows" --timeout 5000`

Expected: FAIL（`流分析` 侧栏入口不存在，定位超时失败）

- [ ] **Step 3: 写实现**

实现对应生产文件（完整文件如下），保持既有代码风格与许可头。

`web/src/pages/workspace/Flows/index.tsx`（完整文件）：

```tsx
import { useState } from 'react';
import { Alert, Button, Card, Drawer, Empty, Spin, Table, Tabs, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { getFlowStream, getFlows, type FlowSort, type FlowTransport, type TrafficOrder } from '../../../api/traffic';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, Flow } from '../../../api/types';
import { decodeFlowStreamText, flowFilter } from '../../../lib/flows';
import { formatBytes, formatCount, formatDuration } from '../../../lib/format';
import { protocolColor } from '../../../lib/protocol';
import { formatLocalDateTime } from '../../../lib/time';

const STATE_COLORS: Record<string, string> = {
  ESTABLISHED: 'success',
  SYN_SENT: 'processing',
  SYN_RECV: 'processing',
  CLOSING: 'warning',
  CLOSED: 'default',
  RESET: 'error',
  UNKNOWN: 'default',
};

function endpoint(ip: string, port: number): string {
  return `${ip}:${port}`;
}

function stateTag(state: string) {
  if (!state) return '—';
  return <Tag color={STATE_COLORS[state] ?? 'default'} style={{ marginInlineEnd: 0 }}>{state}</Tag>;
}

function StreamPane({ label, encoded, bytes }: { label?: string; encoded: string; bytes: number }) {
  const text = decodeFlowStreamText(encoded);
  return (
    <div style={{ marginBottom: 12 }}>
      {label && <div className="page-subtitle mono" style={{ marginBottom: 4 }}>{label}</div>}
      <div
        className="mono"
        style={{
          whiteSpace: 'pre-wrap',
          wordBreak: 'break-all',
          background: '#0f1216',
          border: '1px solid #2a313a',
          borderRadius: 6,
          padding: 12,
          minHeight: 48,
        }}
      >
        {text || '（无载荷）'}
      </div>
      <div className="page-subtitle" style={{ marginTop: 4 }}>{formatBytes(bytes)}</div>
    </div>
  );
}

export default function Flows() {
  const capture = useOutletContext<Capture>();
  const navigate = useNavigate();
  const [transport, setTransport] = useState<FlowTransport>('all');
  const [sort, setSort] = useState<FlowSort>('bytes');
  const [order, setOrder] = useState<TrafficOrder>('desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const [streamFlow, setStreamFlow] = useState<Flow | null>(null);
  const [streamTab, setStreamTab] = useState('both');
  const polling = isActiveStatus(capture.status) ? 1000 : false;

  const query = useQuery({
    queryKey: ['traffic', 'flows', capture.id, transport, sort, order, page, pageSize],
    queryFn: () => getFlows(capture.id, { transport, sort, order, limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: polling,
  });

  const streamQuery = useQuery({
    queryKey: [
      'traffic',
      'flows',
      'stream',
      capture.id,
      streamFlow?.transport,
      streamFlow?.a_ip,
      streamFlow?.a_port,
      streamFlow?.b_ip,
      streamFlow?.b_port,
    ],
    queryFn: () =>
      getFlowStream(capture.id, {
        transport: (streamFlow?.transport.toLowerCase() ?? 'tcp') as 'tcp' | 'udp',
        a_ip: streamFlow?.a_ip ?? '',
        a_port: streamFlow?.a_port ?? 0,
        b_ip: streamFlow?.b_ip ?? '',
        b_port: streamFlow?.b_port ?? 0,
        direction: 'both',
      }),
    enabled: streamFlow !== null,
    refetchInterval: polling,
  });

  const sortOrderFor = (key: FlowSort) => (sort === key ? (order === 'asc' ? 'ascend' : 'descend') : null);

  const columns: TableProps<Flow>['columns'] = [
    {
      title: '传输层',
      key: 'transport',
      width: 90,
      render: (_, item) => (
        <Tag color={protocolColor(item.transport)} style={{ marginInlineEnd: 0 }}>
          {item.transport}
        </Tag>
      ),
    },
    { title: '端点 A', key: 'a', width: 170, ellipsis: true, render: (_, item) => <span className="mono">{endpoint(item.a_ip, item.a_port)}</span> },
    { title: '端点 B', key: 'b', width: 170, ellipsis: true, render: (_, item) => <span className="mono">{endpoint(item.b_ip, item.b_port)}</span> },
    { title: '服务', key: 'service', width: 90, render: (_, item) => <span className="mono">{item.service || '—'}</span> },
    { title: '状态', key: 'state', width: 130, render: (_, item) => stateTag(item.state) },
    {
      title: '包数',
      key: 'packets',
      width: 90,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('packets'),
      render: (_, item) => <span className="mono">{formatCount(item.packets)}</span>,
    },
    {
      title: '字节数',
      key: 'bytes',
      width: 100,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('bytes'),
      render: (_, item) => <span className="mono">{formatBytes(item.bytes)}</span>,
    },
    {
      title: '重传',
      key: 'retrans',
      width: 80,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('retrans'),
      render: (_, item) => <span className="mono">{formatCount(item.retrans)}</span>,
    },
    {
      title: 'RTT',
      key: 'rtt',
      width: 100,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('rtt'),
      render: (_, item) => <span className="mono">{item.rtt_ms !== null ? `${item.rtt_ms.toFixed(1)} ms` : '—'}</span>,
    },
    {
      title: '持续',
      key: 'duration',
      width: 100,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('duration'),
      render: (_, item) => <span className="mono">{item.duration_s > 0 ? formatDuration(item.duration_s) : '—'}</span>,
    },
    {
      title: '开始时间',
      key: 'start',
      width: 165,
      sorter: true,
      sortOrder: sortOrderFor('start'),
      render: (_, item) => <span className="mono">{item.first_ts ? formatLocalDateTime(item.first_ts) : '—'}</span>,
    },
    {
      title: '操作',
      key: 'stream',
      width: 100,
      fixed: 'right',
      render: (_, item) => (
        <Button
          size="small"
          onClick={(event) => {
            event.stopPropagation();
            setStreamTab('both');
            setStreamFlow(item);
          }}
        >
          追踪流
        </Button>
      ),
    },
  ];

  const handleTableChange: TableProps<Flow>['onChange'] = (_pagination, _filters, sorter, extra) => {
    if (extra.action !== 'sort') return;
    const result = Array.isArray(sorter) ? sorter[0] : sorter;
    if (!result?.order) {
      setSort('bytes');
      setOrder('desc');
      setPage(1);
      return;
    }
    setSort(result.columnKey as FlowSort);
    setOrder(result.order === 'ascend' ? 'asc' : 'desc');
    setPage(1);
  };

  const staleErrorAlert = query.isError && query.data && (
    <Alert type="error" showIcon message="加载流分析失败" description={errorMessage(query.error)} style={{ marginBottom: 12 }} />
  );

  let body;
  if (query.isPending && !query.data) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (query.isError && !query.data) {
    body = <Alert type="error" showIcon message="加载流分析失败" description={errorMessage(query.error)} />;
  } else if (!query.data || query.data.total === 0) {
    body = (
      <>
        {staleErrorAlert}
        <Empty description="暂无流数据" />
      </>
    );
  } else {
    const summary = query.data.summary;
    body = (
      <>
        {staleErrorAlert}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">流总数</div><div className="kpi-value mono">{formatCount(summary.flows)}</div></div>
          <div className="kpi-card"><div className="kpi-label">TCP 流</div><div className="kpi-value mono">{formatCount(summary.tcp)}</div></div>
          <div className="kpi-card"><div className="kpi-label">UDP 流</div><div className="kpi-value mono">{formatCount(summary.udp)}</div></div>
          <div className="kpi-card"><div className="kpi-label">已建立</div><div className="kpi-value mono">{formatCount(summary.established)}</div></div>
          <div className="kpi-card"><div className="kpi-label">重传包</div><div className="kpi-value mono">{formatCount(summary.retrans)}</div></div>
          <div className="kpi-card"><div className="kpi-label">平均 RTT</div><div className="kpi-value mono">{summary.avg_rtt_ms > 0 ? `${summary.avg_rtt_ms.toFixed(1)} ms` : '—'}</div></div>
        </div>
        <Tabs
          activeKey={transport}
          onChange={(key) => {
            setTransport(key as FlowTransport);
            setPage(1);
          }}
          items={[
            { key: 'all', label: '全部' },
            { key: 'tcp', label: 'TCP' },
            { key: 'udp', label: 'UDP' },
          ]}
        />
        <Table<Flow>
          rowKey={(item) => `${item.transport}-${item.a_ip}-${item.a_port}-${item.b_ip}-${item.b_port}`}
          size="small"
          className="packet-table"
          columns={columns}
          dataSource={query.data.items}
          loading={query.isFetching}
          onChange={handleTableChange}
          onRow={(item) => ({
            onClick: () =>
              navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: flowFilter(item) }).toString()}`),
            style: { cursor: 'pointer' },
          })}
          pagination={{
            current: page,
            pageSize,
            total: query.data.total,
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
      </>
    );
  }

  let streamBody;
  if (streamQuery.isPending && !streamQuery.data) {
    streamBody = (
      <div style={{ textAlign: 'center', padding: 32 }}>
        <Spin />
      </div>
    );
  } else if (streamQuery.isError && !streamQuery.data) {
    streamBody = <Alert type="error" showIcon message="加载追踪流失败" description={errorMessage(streamQuery.error)} />;
  } else if (!streamQuery.data) {
    streamBody = <Empty description="暂无流载荷数据" />;
  } else {
    const stream = streamQuery.data;
    const aToB = decodeFlowStreamText(stream.a_to_b);
    const bToA = decodeFlowStreamText(stream.b_to_a);
    streamBody = (
      <>
        {streamQuery.isError && (
          <Alert type="error" showIcon message="加载追踪流失败" description={errorMessage(streamQuery.error)} style={{ marginBottom: 12 }} />
        )}
        {stream.truncated && (
          <Alert type="warning" showIcon message="流内容超过 2 MiB，已截断显示" style={{ marginBottom: 12 }} />
        )}
        <Tabs
          activeKey={streamTab}
          onChange={setStreamTab}
          items={[
            {
              key: 'both',
              label: '双方',
              children: (
                <>
                  <StreamPane
                    label={`${endpoint(stream.a_ip, stream.a_port)} → ${endpoint(stream.b_ip, stream.b_port)}`}
                    encoded={stream.a_to_b}
                    bytes={stream.a_to_b_bytes}
                  />
                  <StreamPane
                    label={`${endpoint(stream.b_ip, stream.b_port)} → ${endpoint(stream.a_ip, stream.a_port)}`}
                    encoded={stream.b_to_a}
                    bytes={stream.b_to_a_bytes}
                  />
                </>
              ),
            },
            {
              key: 'a_to_b',
              label: 'A → B',
              children: <StreamPane encoded={stream.a_to_b} bytes={stream.a_to_b_bytes} />,
            },
            {
              key: 'b_to_a',
              label: 'B → A',
              children: <StreamPane encoded={stream.b_to_a} bytes={stream.b_to_a_bytes} />,
            },
          ]}
        />
        <div className="page-subtitle" style={{ marginTop: 8 }}>
          A→B {formatBytes(stream.a_to_b_bytes)} · B→A {formatBytes(stream.b_to_a_bytes)}
          {aToB || bToA ? '' : ' · 无文本载荷'}
        </div>
      </>
    );
  }

  return (
    <Card title="TCP/UDP 流" extra={<span className="page-subtitle">流状态/RTT 基于单次解析的包元数据；点击行查看数据包，点击“追踪流”查看重组载荷</span>}>
      {body}
      <Drawer
        open={streamFlow !== null}
        onClose={() => setStreamFlow(null)}
        width={720}
        title={streamFlow ? `追踪流 ${endpoint(streamFlow.a_ip, streamFlow.a_port)} ↔ ${endpoint(streamFlow.b_ip, streamFlow.b_port)}` : '追踪流'}
        destroyOnHidden
      >
        {streamBody}
      </Drawer>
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
import Layers from './pages/workspace/Layers';
import Overview from './pages/workspace/Overview';
import Packets from './pages/workspace/Packets';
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

Expected: PASS（TypeScript 无错误；Vitest 14 文件 64 测试；构建成功；Playwright 4 个验收通过，约 19 秒）

- [ ] **Step 5: 提交**

```bash
git add web/src/pages/workspace/Flows/index.tsx web/src/pages/workspace/index.tsx web/src/App.tsx web/e2e/fixtures.ts web/e2e/acceptance.spec.ts
git commit -m "feat: add flow analysis page and follow stream drawer"
```

---


## 执行后修订（2026-12-17）

按 Subagent-driven 方式在 worktree `app-flows` 执行 5 个任务并 fast-forward 合并到本地 `main`。实现提交为 `ca2facb`（Task 1）、`ed5f217`（Task 2）、`0a86a65`（Task 3）、`fcf69e4`（Task 4）、`2b404ab`（Task 5）、收尾修复 `da59872` + `ed1c370` + `bfbaacb`。整分支终审结论 **Ready to merge with fixes**（无 Critical，2 个 Important + 若干 Minor），首轮收尾修复后又经定向复审补修 `SegmentOf` 的过宽拒绝，最终复审 Approved / Ready to merge。合并后 `main` 代码提交为 `bfbaacb`。

### 最终验证（合并后 main，`bfbaacb`）

- Go：`gofmt -l internal cmd` 无输出，`go vet ./...` 无输出，`go test -count=1 ./...` 全通过，顶层 `--- PASS` 297 行（起点 284）；`go.mod`、`go.sum`、`web/pnpm-lock.yaml` 未变化；无数据库迁移。
- 前端：`npx tsc --noEmit` 通过；`pnpm test` 14 个文件 64 个测试通过；`pnpm build` 成功；`pnpm e2e` 4 个 Playwright 验收通过（约 20.0 秒）。
- 任务评审：Task 1–5 均 Spec/Quality Approved（无任务内修复轮次）；最终整分支终审、收尾补丁与二次定向复审均通过。

### 裁决与修复记录

1. **终审 Important — 空筛选时传输层 Tabs 消失（已修复 `da59872`）**：`Flows` 页面原先仅在 `total > 0` 分支渲染 Tabs/表格，TCP-only 捕获切到 `UDP` 后显示 `Empty` 且无法切回。裁定把传输层 Tabs 无条件渲染在空状态上方；Playwright 第三用例（TCP-only 凭据夹具）追加“进入流分析 → 切 UDP 显示暂无流数据 → 全部 Tabs 仍可见 → 切回全部恢复行”的断言。
2. **终审 Important — FlowStream 重组前无界累积内存（已修复 `da59872`）**：原先扫描全部匹配包并保存每段载荷，仅在重组时按 2 MiB 截断，超大流会占用约 2 倍流量内存。裁定增加每方向输入预算 `maxStreamInputBytes = MaxStreamBytes + 64 KiB`，查询带 `p.payload_len` 与 `p.malformed = 0`，未选中方向在 `SegmentOf` 前跳过，预算耗尽后不再解码并把截断传播到选中方向的 `truncated`；测试覆盖 37×60KB 流返回 `2 MiB + truncated=true`、garbage/empty raw 的容错、SYN 载荷序列。
3. **Minor — `SegmentOf` 误拒应用层解码失败（先 `da59872` 引入，后 `bfbaacb` 修复）**：初版修复用 `pkt.ErrorLayer() != nil` 整体拒绝，会误丢 UDP/53 非 DNS、443 非 TLS 等合法传输层载荷。定向复审发现后改为按 `pkt.Layers()` 顺序：遇到 TCP/UDP 即返回其载荷（忽略之后的 DecodeFailure），仅当传输层之前出现 `DecodeFailure` 或传输层头零值/截断时返回 false；同时保留截断 TCP 头的 false 测试并新增 UDP/53 非 DNS 载荷仍返回原载荷的测试。
4. **SYN 载荷序列号修正（已修复 `ed1c370`）**：收尾修复的初始测试说明存在 off-by-one，实现者曾移除 SYN 载荷 `Seq+1` 以迎合测试；发现后按 spec §17.7.2 恢复 `seqStart++`，测试改为 SYN seq 100 载荷 `X`（实际起点 101）+ 数据 seq 102 `Y` → 重组 `XY`。裁定以 spec 为准，计划补充说明测试数据；后续补丁仅影响测试数据，不影响 API。
5. **其他 Minor 处理与接受**：
   - 测试缺口已补：`/flows?offset=1073741824` 成功与 `1073741825` 400、POST 405 `Allow: GET` 断言、`FlowStream` 截断/垃圾 raw/SYN 载荷测试、UDP/53 回归测试。
   - 缺失捕获的 `/flows/stream` 404 消息统一为 `flow not found in capture N`（状态码/错误码正确，与其他路由消息略不同）：接受，不额外增加查询。
   - 输入预算在 SQL 行读取并解码后才检查单段载荷（预算内仍会解码单个超大记录，IPv4 单帧上限 ~64 KiB）：接受为当前阶段资源边界，后续可进一步在扫描前限制。
   - worktree 的 `web/node_modules` 符号链接未入库，合并前已删除；`.superpowers`、构建与 e2e 产物均未提交。
6. **明确阶段限制（spec §17.7.4）**：流列表仅包含 IPv4/IPv6 且源/目的端口已知的 TCP/UDP 包；TCP 状态为简化启发式、RTT 仅计算 SYN→SYN-ACK；TCP 重组按 32 位序列差值窗口排序、缺口补零、单方向输出 2 MiB（输入预算约 2.06 MiB），不做应用层解密/跨抓包重组；UDP 按抓包顺序拼接；`malformed=1` 的包不进入 Follow Stream；流列表为查询时全量扫描聚合，活动捕获 1 Hz 轮询会重复聚合；无数据库迁移，旧捕获可直接计算流。

### 下一阶段交接

阶段 4a 已交付流模型/聚合/重组引擎、`FlowReport`/`FlowStream` 存储查询、`/flows` 与 `/flows/stream` API、前端“流分析”页面与追踪流抽屉或第四个 Playwright 验收。阶段 4b（第 14 份计划）继续主机清单/取证页面：复用既有 `/api/v1/captures/{id}/hosts`、`/hosts/arp`、`/hosts/dhcp` 与 `HostStat`（MAC 厂商、OS TTL 猜测、端口、DHCP 主机名、ARP 绑定），补齐主机/ARP/DHCP 前端页面与导航，并视需要把流与主机联动；随后进入第 5 阶段安全分析与研判、第 6 阶段报告与平台能力。清理：worktree、分支、SDD 工作区与 `/tmp/acapa-plan13` 已删除；本计划与 spec 同步提交到仓库。
