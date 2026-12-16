# 流量总览页面、扩展图表与时间范围 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 PacketLens 阶段 2b：新增会话/端点/服务端口、协议时间线、包长直方图、TCP 事件/标志与拓扑查询 API；前端改为左侧工作区导航，新增协议分层页、会话/端点页、图表页、拓扑页，并为数据包页增加可拖动/双击清除的时间范围框选，扩展 Playwright 验收覆盖整套流量视图。

**Architecture:** `internal/model` 增加流量/图表/拓扑模型与 IP 分类；`internal/store` 新增只读查询（会话/端点/服务端口按无序端点分组并稳定排序；时间图表共用 `timeBuckets` 分桶；拓扑取 `HostStats` 前 N 台主机并用有序 IP 对边过滤自环与节点集合）；`internal/api` 暴露 8 个 GET 接口并保持统一参数校验/错误结构。前端把流量类型与请求封装到 `api/traffic.ts`，纯函数放入 `lib/layers.ts`/`lib/tcp.ts`/`lib/traffic.ts`/`lib/topology.ts`，工作区改为侧栏导航（保留 `.workspace-view-switch`），新增四页与时间范围框选组件 `TimeRangeBrush`；双击拓扑节点或点击表格行均跳转到数据包页的过滤表达式。

**Tech Stack:** Go 1.27.5、`modernc.org/sqlite` v1.64.0、标准库 `net/netip`；React 19 + TypeScript + antd 6 + ECharts 6 + TanStack Query 5 + Vitest + Playwright。不新增依赖。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md` 第 17.3 节（阶段 2b），以及第 17.2 节（显示过滤器/导出/时间参数）与第 5、8、9、11、12、14 节的既有约束。

**验证记录:** 计划写完后，把这份文档里的代码块原样抽出来，在仓库之外的临时副本上按任务重放：每个任务的 RED 检查点均按预期失败，GREEN 检查点通过；各任务结束时 Go 测试 `--- PASS` 行数依次为 240、245、251、251、251、251、251（起点 235）；Vitest 在任务 4–7 依次为 47、48、52、53 个通过；任务 5/6/7 的 Playwright 验收各 1 个通过。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 17.3.1 会话/端点/服务端口查询（类型、分组、排序、total、校验） | 任务 1、任务 3 |
| 17.3.2 时间分桶复用、协议时间线、包长直方图、TCP 事件/标志、拓扑 | 任务 2、任务 3 |
| 17.3.3 工作区侧栏与查询失效 | 任务 5、任务 6 |
| 17.3.3 协议分层页、会话/端点页与行点击下钻 | 任务 4、任务 5 |
| 17.3.3 图表页（5 张卡）、拓扑页（力导向图/双击下钻） | 任务 4、任务 6 |
| 17.3.3 时间范围框选（`from`/`to` URL/API/导出、拖动/双击） | 任务 4、任务 7 |
| 17.3.3 扩展 Playwright 验收与既有回归 | 任务 5、任务 6、任务 7 |

## Global Constraints

- 模块路径 `github.com/sre-zone/acapa`，Go 1.27.5；不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改。
- 新增 Go 源文件以 `cmd/root.go` 顶部的 MIT 许可头开头（第 1–21 行，后跟空行）；本计划的新 Go 文件代码块已包含许可头。`web/` 下的文件不加许可头。
- Go 代码通过 `gofmt -l .`（无输出）与 `go vet ./...`；前端通过 `npx tsc --noEmit`、`pnpm test`、`pnpm build`，验收前构建前端再 `pnpm e2e`。
- 不改 v1 与阶段 2a 已有 API 路径、错误结构（`{"error":{"code","message"}}`）与包列语义；只做增量路由和字段。捕获不存在 404 `not_found`，参数非法 400 `bad_request`，错误方法 405 `method_not_allowed` 且带 `Allow: GET`；数组为空返回 `[]` 而非 `null`。
- SQL 中表名/列名/排序表达式只能来自固定白名单 switch；用户输入只能作为 `?` 绑定参数，不允许拼接。
- 默认不写代码注释；只在原因不明显时写一行。提交信息用英文：`feat:`、`test:`、`fix:`；每次只 `git add` 任务里列出的文件。
- 每个任务结束时保持全仓测试通过；构建产物 `internal/webui/dist/` 与 `web/.e2e-data`、`web/test-results` 不入库。

## Review Focus

以下是主流程测试不会自然覆盖、但很容易出错的输入或情形。每一条都在对应任务里补了测试。

1. **分组方向与 SQL 聚合正确性**：IPv4/IPv6 按无序 IP 对（不带端口）聚合，TCP/UDP 按零填充端口比较键的无序 `ip:port` 对聚合且保留原始端口，以太网按无序 MAC 对聚合；`packets_ab/bytes_ab` 与 `ba` 方向随字典序端点交换而正确；`total` 是全部组数不受 `limit` 影响；`duration_s`/`rate_bps` 的 0 与舍入；服务端口按较小非空端口聚合与并列排序。测试在任务 1 的 `TestTrafficConversations`、`TestTrafficEndpoints`、`TestServiceStats`。
2. **共享时间分桶与图表边界**：`span < buckets` 用 1ns 桶，`span >= buckets` 用 `ceil(span/buckets)`，桶数可达到 `buckets+1`；无包捕获返回空数组/零桶数而不是报错；协议时间线按总字节选前 top 并将剩余合并为 `Other` 排在最后；TCP 事件按 flag/anomaly 位分别计数且包含全零桶；包长固定 7 桶左闭右开；拓扑仅保留节点集合内边、跳过自环、节点排序与 `total_hosts`。测试在任务 2 的 `TestProtocolTimeline`、`TestLengthHistogram`、`TestTCPEvents`、`TestTCPFlagStats`、`TestTopology`。
3. **API 参数与错误契约**：8 个新路由的默认值、合法枚举、上下界（limit 1–5000/1–500、nodes 1–200、edges 1–500、buckets 1–1000、top 1–16）、400/404/405 与 `Allow: GET`、空数组 `[]`。测试在任务 3 的 `TestTrafficConversationsAPI`、`TestTrafficEndpointsAPI`、`TestTrafficServicesAPI`、`TestTrafficTopologyAPI`、`TestChartStatsAPI`、`TestTrafficAPIMethodNotAllowedAllowHeader`。
4. **前端纯函数与下钻过滤表达式**：会话行点击对 IP 对/带端口传输层/MAC 对生成正确且不重复端口的过滤表达式；端点与端口行表达式可直接被后端过滤器解析；树构建与扁平化深度/排序；TCP 标志位顺序；时间标签与区间包含末桶 `bucket_ns-1`。测试在任务 4 的 `layers.test.ts`/`tcp.test.ts`/`traffic.test.ts`，任务 5/6/7 的更新测试，任务 7 的 Playwright 点击首行跳转。
5. **工作区与时间范围回归**：侧栏保留 `.workspace-view-switch` 选择器与返回列表链接，既有上传/数据包/过滤/chips/排序/导出/树与十六进制/箭头键/删除流程全部保留；`from`/`to` 非法值从 URL 解析时丢弃，拖动选择写入 RFC3339Nano 且回第 1 页清选中包，双击清除恢复全量，重置清空 from/to，导出携带时间范围。测试在任务 4 的 `filters.test.ts`/`time.test.ts`，任务 7 的 `traffic.test.ts` 与 `web/e2e/acceptance.spec.ts`。

---


### Task 1: 流量模型与会话/端点/服务端口查询

**Files:**
- Create: `internal/model/traffic.go`
- Create: `internal/model/traffic_test.go`
- Create: `internal/store/traffic.go`
- Create: `internal/store/traffic_test.go`

**Interfaces:**
- Consumes: 既有 `model.NanoTime`、`model.SortBy`、`store.createCapture`/`InsertBatch`/`captureExists` 与事实表 `capture_hosts`（拓扑在下一任务消费）。
- Produces: `model.TrafficSort`/`ConversationKind`/`EndpointFamily`/`TopologyNodeKind`/`IPKind` 与 `TrafficConversation(s)`、`TrafficEndpoint(s)`、`ServiceStat`、`LengthBucket`、`ProtocolSeries`、`ProtocolTimeline`、`TCPEventBucket(s)`、`TCPFlagStat`、`TopologyNode/Edge/Topology` 类型；`store.TrafficConversations`、`TrafficEndpoints`、`ServiceStats` 及共享 `timeBuckets` 辅助函数。

为流量总览与图表补齐模型与存储层。先实现会话、端点与服务端口三个完整表格查询，覆盖 IPv4/IPv6/TCP/UDP/以太网分组、双向字节、生命周期、速率与稳定排序。

- [ ] **Step 1: 写失败测试**

新增模型枚举/IP 分类测试与真实 SQLite 的会话/端点/服务测试：种子包含 IPv4 TCP/HTTP、UDP/DNS、IPv6 TCP/TLS 五个包，并写入 captures 进度时间与 `capture_hosts` 事实（供后续图表与拓扑使用）。

`internal/model/traffic_test.go`（完整文件）：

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

import "testing"

func TestTrafficSortAndKinds(t *testing.T) {
	for _, s := range []TrafficSort{TrafficSortBytes, TrafficSortPackets, TrafficSortStart, TrafficSortDuration} {
		if !s.Valid() {
			t.Errorf("TrafficSort(%q).Valid() = false", s)
		}
	}
	if TrafficSort("other").Valid() {
		t.Error("TrafficSort(other).Valid() = true")
	}
	if got := TrafficSort("").Effective(); got != TrafficSortBytes {
		t.Errorf("empty TrafficSort effective = %q, want bytes", got)
	}
	if got := TrafficSortPackets.Effective(); got != TrafficSortPackets {
		t.Errorf("packets effective = %q", got)
	}
	for _, k := range []ConversationKind{ConversationKindIPv4, ConversationKindIPv6, ConversationKindTCP, ConversationKindUDP, ConversationKindEth} {
		if !k.Valid() {
			t.Errorf("ConversationKind(%q).Valid() = false", k)
		}
	}
	if ConversationKind("ip").Valid() {
		t.Error("ConversationKind(ip).Valid() = true")
	}
	for _, f := range []EndpointFamily{EndpointFamilyAll, EndpointFamilyIPv4, EndpointFamilyIPv6} {
		if !f.Valid() {
			t.Errorf("EndpointFamily(%q).Valid() = false", f)
		}
	}
	if EndpointFamily("ipv5").Valid() {
		t.Error("EndpointFamily(ipv5).Valid() = true")
	}
}

func TestIPKind(t *testing.T) {
	cases := map[string]TopologyNodeKind{
		"127.0.0.1":            TopologyKindLoopback,
		"::1":                  TopologyKindLoopback,
		"10.1.2.3":             TopologyKindInternal,
		"192.168.1.1":          TopologyKindInternal,
		"172.16.0.1":           TopologyKindInternal,
		"169.254.1.2":          TopologyKindInternal,
		"fe80::1":              TopologyKindInternal,
		"2001:db8::1":          TopologyKindExternal,
		"224.0.0.251":          TopologyKindMulticast,
		"ff02::1":              TopologyKindMulticast,
		"8.8.8.8":              TopologyKindExternal,
		"2001:4860:4860::8888": TopologyKindExternal,
		"":                     TopologyKindExternal,
		"not-an-ip":            TopologyKindExternal,
	}
	for ip, want := range cases {
		if got := IPKind(ip); got != want {
			t.Errorf("IPKind(%q) = %q, want %q", ip, got, want)
		}
	}
}
```

`internal/store/traffic_test.go`（完整文件）：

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
	"math"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func seedTrafficPackets(t *testing.T, s *Store) (*model.Capture, time.Time) {
	t.Helper()
	ctx := context.Background()
	c := createCapture(t, s, "traffic")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	row := func(seq int64, offset time.Duration, p model.Packet) PacketRow {
		p.Seq = seq
		at := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(at)
		p.TSNs = model.Int64(at.UnixNano())
		p.Layers = []string{"eth"}
		return PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: []byte{byte(seq)}}
	}
	rows := []PacketRow{
		row(1, 0, model.Packet{
			WireLen: 100, CapLen: 100, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			SrcPort: port(1234), DstPort: port(80), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			SrcMAC: "aa:aa:aa:aa:aa:aa", DstMAC: "bb:bb:bb:bb:bb:bb", TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, Service: "http",
		}),
		row(2, time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.0.2", Dst: "10.0.0.1", SrcIP: "10.0.0.2", DstIP: "10.0.0.1",
			SrcPort: port(80), DstPort: port(1234), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			SrcMAC: "bb:bb:bb:bb:bb:bb", DstMAC: "aa:aa:aa:aa:aa:aa", TCPFlags: model.TCPFlagACK,
			TCPAnomalies: model.TCPAnomalyRetransmission, Service: "http",
		}),
		row(3, 2*time.Second, model.Packet{
			WireLen: 80, CapLen: 80, Src: "10.0.0.1", Dst: "8.8.8.8", SrcIP: "10.0.0.1", DstIP: "8.8.8.8",
			SrcPort: port(53000), DstPort: port(53), Network: "IPv4", Transport: "UDP", Protocol: "DNS",
			SrcMAC: "aa:aa:aa:aa:aa:aa", DstMAC: "cc:cc:cc:cc:cc:cc", Service: "dns",
		}),
		row(4, 3*time.Second, model.Packet{
			WireLen: 120, CapLen: 120, Src: "8.8.8.8", Dst: "10.0.0.1", SrcIP: "8.8.8.8", DstIP: "10.0.0.1",
			SrcPort: port(53), DstPort: port(53000), Network: "IPv4", Transport: "UDP", Protocol: "DNS",
			SrcMAC: "cc:cc:cc:cc:cc:cc", DstMAC: "aa:aa:aa:aa:aa:aa", Service: "dns",
		}),
		row(5, 4*time.Second, model.Packet{
			WireLen: 200, CapLen: 200, Src: "2001:db8::1", Dst: "2001:db8::2", SrcIP: "2001:db8::1", DstIP: "2001:db8::2",
			SrcPort: port(443), DstPort: port(50000), Network: "IPv6", Transport: "TCP", Protocol: "TLS",
			SrcMAC: "dd:dd:dd:dd:dd:dd", DstMAC: "ee:ee:ee:ee:ee:ee", TCPFlags: model.TCPFlagSYN, Service: "tls",
		}),
	}
	first, last := ts.UnixNano(), ts.Add(4*time.Second).UnixNano()
	progress := CaptureProgress{
		BytesRead: 1000, PacketCount: 5, TotalBytes: 560, FirstTSNs: &first, LastTSNs: &last,
		Protocols: []model.ProtocolStat{{Name: "HTTP", Packets: 2, Bytes: 160}, {Name: "DNS", Packets: 2, Bytes: 200}, {Name: "TLS", Packets: 1, Bytes: 200}},
	}
	facts := model.BatchFacts{Hosts: []model.HostDelta{
		{IP: "10.0.0.1", Packets: 4, Bytes: 360, PacketsTx: 2, BytesTx: 180, PacketsRx: 2, BytesRx: 180, TTL: 64, FirstTSNs: ts.UnixNano(), LastTSNs: ts.Add(3 * time.Second).UnixNano()},
		{IP: "10.0.0.2", Packets: 2, Bytes: 160, PacketsTx: 1, BytesTx: 60, PacketsRx: 1, BytesRx: 100, TTL: 64, FirstTSNs: ts.UnixNano(), LastTSNs: ts.Add(time.Second).UnixNano()},
		{IP: "8.8.8.8", Packets: 2, Bytes: 200, PacketsTx: 1, BytesTx: 120, PacketsRx: 1, BytesRx: 80, TTL: 64, FirstTSNs: ts.Add(2 * time.Second).UnixNano(), LastTSNs: ts.Add(3 * time.Second).UnixNano()},
		{IP: "2001:db8::1", Packets: 1, Bytes: 200, PacketsTx: 1, BytesTx: 200, TTL: 64, FirstTSNs: ts.Add(4 * time.Second).UnixNano(), LastTSNs: ts.Add(4 * time.Second).UnixNano()},
		{IP: "2001:db8::2", Packets: 1, Bytes: 200, PacketsRx: 1, BytesRx: 200, FirstTSNs: ts.Add(4 * time.Second).UnixNano(), LastTSNs: ts.Add(4 * time.Second).UnixNano()},
	}}
	if err := s.InsertBatch(ctx, c.ID, rows, &progress, &facts); err != nil {
		t.Fatal(err)
	}
	return c, ts
}

func near(a, b float64) bool { return math.Abs(a-b) < 0.001 }

func TestTrafficConversations(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, ts := seedTrafficPackets(t, s)

	ipv4, err := s.TrafficConversations(ctx, c.ID, model.ConversationKindIPv4, model.TrafficSortBytes, true, 10)
	if err != nil {
		t.Fatal(err)
	}
	if ipv4.Total != 2 || len(ipv4.Items) != 2 {
		t.Fatalf("ipv4 conversations = %+v, want total 2", ipv4)
	}
	first := ipv4.Items[0]
	if first.A != "10.0.0.1" || first.B != "8.8.8.8" || first.APort != nil || first.BPort != nil || first.Transport != "" ||
		first.Packets != 2 || first.Bytes != 200 || first.PacketsAB != 1 || first.BytesAB != 80 || first.PacketsBA != 1 || first.BytesBA != 120 ||
		first.FirstTS == nil || first.LastTS == nil || !first.FirstTS.Time.Equal(ts.Add(2*time.Second)) || !first.LastTS.Time.Equal(ts.Add(3*time.Second)) ||
		!near(first.DurationS, 1) || !near(first.RateBps, 1600) {
		t.Errorf("first ipv4 conversation = %+v", first)
	}
	second := ipv4.Items[1]
	if second.A != "10.0.0.1" || second.B != "10.0.0.2" || second.Bytes != 160 || second.BytesAB != 100 || second.BytesBA != 60 || !near(second.RateBps, 1280) {
		t.Errorf("second ipv4 conversation = %+v", second)
	}

	limitOne, err := s.TrafficConversations(ctx, c.ID, model.ConversationKindIPv4, model.TrafficSortBytes, true, 1)
	if err != nil || limitOne.Total != 2 || len(limitOne.Items) != 1 {
		t.Errorf("limited ipv4 conversations = %+v, %v; want total 2 with 1 item", limitOne, err)
	}
	startAsc, err := s.TrafficConversations(ctx, c.ID, model.ConversationKindIPv4, model.TrafficSortStart, false, 10)
	if err != nil || len(startAsc.Items) != 2 || startAsc.Items[0].B != "10.0.0.2" || startAsc.Items[1].B != "8.8.8.8" {
		t.Errorf("ipv4 conversations by start asc = %+v, %v", startAsc, err)
	}

	ipv6, err := s.TrafficConversations(ctx, c.ID, model.ConversationKindIPv6, model.TrafficSortBytes, true, 10)
	if err != nil || ipv6.Total != 1 || ipv6.Items[0].A != "2001:db8::1" || ipv6.Items[0].B != "2001:db8::2" || ipv6.Items[0].Bytes != 200 {
		t.Errorf("ipv6 conversations = %+v, %v", ipv6, err)
	}

	tcp, err := s.TrafficConversations(ctx, c.ID, model.ConversationKindTCP, model.TrafficSortBytes, true, 10)
	if err != nil || tcp.Total != 2 {
		t.Fatalf("tcp conversations = %+v, %v", tcp, err)
	}
	if tcp.Items[0].A != "2001:db8::1" || tcp.Items[0].B != "2001:db8::2" || tcp.Items[0].Transport != "TCP" ||
		tcp.Items[0].APort == nil || *tcp.Items[0].APort != 443 || tcp.Items[0].BPort == nil || *tcp.Items[0].BPort != 50000 || tcp.Items[0].Bytes != 200 {
		t.Errorf("first tcp conversation = %+v", tcp.Items[0])
	}
	if tcp.Items[1].A != "10.0.0.1" || tcp.Items[1].APort == nil || *tcp.Items[1].APort != 1234 || tcp.Items[1].BPort == nil || *tcp.Items[1].BPort != 80 || tcp.Items[1].Bytes != 160 {
		t.Errorf("second tcp conversation = %+v", tcp.Items[1])
	}
	udp, err := s.TrafficConversations(ctx, c.ID, model.ConversationKindUDP, model.TrafficSortBytes, true, 10)
	if err != nil || udp.Total != 1 || udp.Items[0].Transport != "UDP" || udp.Items[0].Bytes != 200 ||
		udp.Items[0].APort == nil || *udp.Items[0].APort != 53000 || udp.Items[0].BPort == nil || *udp.Items[0].BPort != 53 {
		t.Errorf("udp conversations = %+v, %v", udp, err)
	}
	eth, err := s.TrafficConversations(ctx, c.ID, model.ConversationKindEth, model.TrafficSortBytes, true, 10)
	if err != nil || eth.Total != 3 {
		t.Fatalf("eth conversations = %+v, %v", eth, err)
	}
	var pairs []string
	for _, item := range eth.Items {
		pairs = append(pairs, item.A+"|"+item.B+"|"+strconv.FormatInt(item.Bytes, 10))
	}
	wantPairs := []string{"aa:aa:aa:aa:aa:aa|cc:cc:cc:cc:cc:cc|200", "dd:dd:dd:dd:dd:dd|ee:ee:ee:ee:ee:ee|200", "aa:aa:aa:aa:aa:aa|bb:bb:bb:bb:bb:bb|160"}
	if !reflect.DeepEqual(pairs, wantPairs) {
		t.Errorf("eth conversation order = %v, want %v", pairs, wantPairs)
	}
	if _, err := s.TrafficConversations(ctx, c.ID, model.ConversationKind("bogus"), model.TrafficSortBytes, true, 10); err == nil {
		t.Error("invalid conversation kind succeeded")
	}
	if _, err := s.TrafficConversations(ctx, 999, model.ConversationKindIPv4, model.TrafficSortBytes, true, 10); err == nil {
		t.Error("missing capture succeeded")
	}
}

func TestTrafficEndpoints(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, ts := seedTrafficPackets(t, s)
	all, err := s.TrafficEndpoints(ctx, c.ID, model.EndpointFamilyAll, model.TrafficSortBytes, true, 10)
	if err != nil {
		t.Fatal(err)
	}
	if all.Total != 5 || len(all.Items) != 5 {
		t.Fatalf("endpoints = %+v, want total 5", all)
	}
	first := all.Items[0]
	if first.IP != "10.0.0.1" || first.Packets != 4 || first.Bytes != 360 || first.PacketsTx != 2 || first.BytesTx != 180 ||
		first.PacketsRx != 2 || first.BytesRx != 180 || first.FirstTS == nil || !first.FirstTS.Time.Equal(ts) ||
		first.LastTS == nil || !first.LastTS.Time.Equal(ts.Add(3*time.Second)) || !near(first.DurationS, 3) {
		t.Errorf("top endpoint = %+v", first)
	}
	var order []string
	for _, item := range all.Items {
		order = append(order, item.IP)
	}
	want := []string{"10.0.0.1", "2001:db8::1", "2001:db8::2", "8.8.8.8", "10.0.0.2"}
	if !reflect.DeepEqual(order, want) {
		t.Errorf("endpoint order = %v, want %v", order, want)
	}
	ipv4, err := s.TrafficEndpoints(ctx, c.ID, model.EndpointFamilyIPv4, model.TrafficSortBytes, true, 10)
	if err != nil || ipv4.Total != 3 || len(ipv4.Items) != 3 {
		t.Errorf("ipv4 endpoints = %+v, %v", ipv4, err)
	}
	ipv6, err := s.TrafficEndpoints(ctx, c.ID, model.EndpointFamilyIPv6, model.TrafficSortPackets, false, 10)
	if err != nil || ipv6.Total != 2 || len(ipv6.Items) != 2 {
		t.Errorf("ipv6 endpoints = %+v, %v", ipv6, err)
	}
	if _, err := s.TrafficEndpoints(ctx, c.ID, model.EndpointFamily("bogus"), model.TrafficSortBytes, true, 10); err == nil {
		t.Error("invalid family succeeded")
	}
	if _, err := s.TrafficEndpoints(ctx, 999, model.EndpointFamilyAll, model.TrafficSortBytes, true, 10); err == nil {
		t.Error("missing capture succeeded")
	}
}

func TestServiceStats(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, _ := seedTrafficPackets(t, s)
	items, err := s.ServiceStats(ctx, c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 {
		t.Fatalf("services = %+v, want 3 rows", items)
	}
	want := []model.ServiceStat{
		{Transport: "UDP", Port: 53, Service: "dns", Packets: 2, Bytes: 200},
		{Transport: "TCP", Port: 443, Service: "tls", Packets: 1, Bytes: 200},
		{Transport: "TCP", Port: 80, Service: "http", Packets: 2, Bytes: 160},
	}
	if !reflect.DeepEqual(items, want) {
		t.Errorf("services = %+v, want %+v", items, want)
	}
	limited, err := s.ServiceStats(ctx, c.ID, 2)
	if err != nil || len(limited) != 2 || limited[0].Port != 53 || limited[1].Port != 443 {
		t.Errorf("limited services = %+v, %v", limited, err)
	}
	if _, err := s.ServiceStats(ctx, 999, 10); err == nil {
		t.Error("missing capture succeeded")
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/model ./internal/store`

Expected: FAIL（编译失败：`TrafficConversations` 等方法与类型未定义）。

- [ ] **Step 3: 写实现**

新增 `internal/model/traffic.go` 与 `internal/store/traffic.go`。会话按无序端点方向分组并在外部按 `bytes/packets/start/duration` 排序、稳定并列键 `a,b,端口,transport`；端点复用发/收方向聚合；服务端口用两侧较小非空端口作为规范端口并按 (transport, port) 聚合；`timeBuckets` 与既有 Timeline 共用同一分桶算法（下一任务让 Timeline 调用它）。

`internal/model/traffic.go`（完整文件）：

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

import "net/netip"

// TrafficSort names a sortable conversation/endpoint column.
type TrafficSort string

const (
	TrafficSortBytes    TrafficSort = "bytes"
	TrafficSortPackets  TrafficSort = "packets"
	TrafficSortStart    TrafficSort = "start"
	TrafficSortDuration TrafficSort = "duration"
)

// Valid reports whether s is a supported traffic sort key.
func (s TrafficSort) Valid() bool {
	switch s {
	case TrafficSortBytes, TrafficSortPackets, TrafficSortStart, TrafficSortDuration:
		return true
	}
	return false
}

// Effective returns the sort key to use; empty means bytes.
func (s TrafficSort) Effective() TrafficSort {
	if s == "" {
		return TrafficSortBytes
	}
	return s
}

// ConversationKind names a conversation table grouping.
type ConversationKind string

const (
	ConversationKindIPv4 ConversationKind = "ipv4"
	ConversationKindIPv6 ConversationKind = "ipv6"
	ConversationKindTCP  ConversationKind = "tcp"
	ConversationKindUDP  ConversationKind = "udp"
	ConversationKindEth  ConversationKind = "eth"
)

// Valid reports whether k is a supported conversation kind.
func (k ConversationKind) Valid() bool {
	switch k {
	case ConversationKindIPv4, ConversationKindIPv6, ConversationKindTCP, ConversationKindUDP, ConversationKindEth:
		return true
	}
	return false
}

// EndpointFamily selects the address family of endpoint or conversation statistics.
type EndpointFamily string

const (
	EndpointFamilyAll  EndpointFamily = "all"
	EndpointFamilyIPv4 EndpointFamily = "ipv4"
	EndpointFamilyIPv6 EndpointFamily = "ipv6"
)

// Valid reports whether f is a supported endpoint family.
func (f EndpointFamily) Valid() bool {
	return f == EndpointFamilyAll || f == EndpointFamilyIPv4 || f == EndpointFamilyIPv6
}

// TopologyNodeKind classifies a topology node by its IP address.
type TopologyNodeKind string

const (
	TopologyKindLoopback  TopologyNodeKind = "loopback"
	TopologyKindMulticast TopologyNodeKind = "multicast"
	TopologyKindInternal  TopologyNodeKind = "internal"
	TopologyKindExternal  TopologyNodeKind = "external"
)

// IPKind classifies an address for topology colouring.
func IPKind(text string) TopologyNodeKind {
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return TopologyKindExternal
	}
	switch {
	case addr.IsLoopback():
		return TopologyKindLoopback
	case addr.IsMulticast():
		return TopologyKindMulticast
	case addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsUnspecified():
		return TopologyKindInternal
	default:
		return TopologyKindExternal
	}
}

// TrafficConversation is one row of a traffic conversation table. A and B are IPs for IP/TCP/UDP kinds and MACs for eth.
type TrafficConversation struct {
	A         string    `json:"a"`
	B         string    `json:"b"`
	APort     *uint16   `json:"a_port"`
	BPort     *uint16   `json:"b_port"`
	Transport string    `json:"transport"`
	Packets   int64     `json:"packets"`
	Bytes     int64     `json:"bytes"`
	PacketsAB int64     `json:"packets_ab"`
	BytesAB   int64     `json:"bytes_ab"`
	PacketsBA int64     `json:"packets_ba"`
	BytesBA   int64     `json:"bytes_ba"`
	FirstTS   *NanoTime `json:"first_ts"`
	LastTS    *NanoTime `json:"last_ts"`
	DurationS float64   `json:"duration_s"`
	RateBps   float64   `json:"rate_bps"`
}

type TrafficConversations struct {
	Total int64                 `json:"total"`
	Items []TrafficConversation `json:"items"`
}

// TrafficEndpoint is one IP endpoint row with lifetime and directional counters.
type TrafficEndpoint struct {
	IP        string    `json:"ip"`
	Packets   int64     `json:"packets"`
	Bytes     int64     `json:"bytes"`
	PacketsTx int64     `json:"packets_tx"`
	BytesTx   int64     `json:"bytes_tx"`
	PacketsRx int64     `json:"packets_rx"`
	BytesRx   int64     `json:"bytes_rx"`
	FirstTS   *NanoTime `json:"first_ts"`
	LastTS    *NanoTime `json:"last_ts"`
	DurationS float64   `json:"duration_s"`
}

type TrafficEndpoints struct {
	Total int64             `json:"total"`
	Items []TrafficEndpoint `json:"items"`
}

// ServiceStat is one transport/port row of the service port table and chart.
type ServiceStat struct {
	Transport string `json:"transport"`
	Port      int    `json:"port"`
	Service   string `json:"service"`
	Packets   int64  `json:"packets"`
	Bytes     int64  `json:"bytes"`
}

// LengthBucket is one fixed packet-length histogram bucket.
type LengthBucket struct {
	Range   string `json:"range"`
	Packets int64  `json:"packets"`
	Bytes   int64  `json:"bytes"`
}

type LengthHistogram struct {
	Items []LengthBucket `json:"items"`
}

// ProtocolSeries is one protocol's per-bucket packet and byte counts.
type ProtocolSeries struct {
	Protocol string  `json:"protocol"`
	Packets  []int64 `json:"packets"`
	Bytes    []int64 `json:"bytes"`
}

type ProtocolTimeline struct {
	StartTS     NanoTime         `json:"start_ts"`
	BucketNS    int64            `json:"bucket_ns"`
	BucketCount int64            `json:"bucket_count"`
	Series      []ProtocolSeries `json:"series"`
}

// TCPEventBucket is one time bucket of TCP flag/anomaly event counts.
type TCPEventBucket struct {
	TS         NanoTime `json:"ts"`
	SYN        int64    `json:"syn"`
	FIN        int64    `json:"fin"`
	RST        int64    `json:"rst"`
	Retrans    int64    `json:"retrans"`
	DupACK     int64    `json:"dup_ack"`
	ZeroWindow int64    `json:"zero_window"`
	Gap        int64    `json:"gap"`
}

type TCPEvents struct {
	StartTS  NanoTime         `json:"start_ts"`
	BucketNS int64            `json:"bucket_ns"`
	Items    []TCPEventBucket `json:"items"`
}

// TCPFlagStat counts one TCP flag mask combination.
type TCPFlagStat struct {
	Flags   uint16 `json:"flags"`
	Packets int64  `json:"packets"`
	Bytes   int64  `json:"bytes"`
}

// TopologyNode is one host in the traffic topology graph.
type TopologyNode struct {
	IP       string           `json:"ip"`
	Packets  int64            `json:"packets"`
	Bytes    int64            `json:"bytes"`
	Kind     TopologyNodeKind `json:"kind"`
	Hostname string           `json:"hostname"`
	OSGuess  string           `json:"os_guess"`
	TTL      int              `json:"ttl"`
}

type TopologyEdge struct {
	A       string `json:"a"`
	B       string `json:"b"`
	Packets int64  `json:"packets"`
	Bytes   int64  `json:"bytes"`
}

type Topology struct {
	Nodes      []TopologyNode `json:"nodes"`
	Edges      []TopologyEdge `json:"edges"`
	TotalHosts int64          `json:"total_hosts"`
}
```

`internal/store/traffic.go`（完整文件）：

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
	"math"

	"github.com/sre-zone/acapa/internal/model"
)

func roundMillis(ns int64) float64 {
	return math.Round(float64(ns)/1e6) / 1000
}

func portNull(v sql.NullInt64) *uint16 {
	if !v.Valid || v.Int64 < 0 || v.Int64 > 65535 {
		return nil
	}
	p := uint16(v.Int64)
	return &p
}

func trafficOrderColumn(sort model.TrafficSort) string {
	switch sort {
	case model.TrafficSortPackets:
		return "packets"
	case model.TrafficSortStart:
		return "first_ts_ns"
	case model.TrafficSortDuration:
		return "duration_ns"
	default:
		return "bytes"
	}
}

func (s *Store) TrafficConversations(ctx context.Context, captureID int64, kind model.ConversationKind, sort model.TrafficSort, desc bool, limit int) (model.TrafficConversations, error) {
	out := model.TrafficConversations{Items: []model.TrafficConversation{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	var inner string
	var args []any
	switch kind {
	case model.ConversationKindIPv4, model.ConversationKindIPv6:
		network := "IPv4"
		if kind == model.ConversationKindIPv6 {
			network = "IPv6"
		}
		inner = `SELECT CASE WHEN src_ip < dst_ip THEN src_ip ELSE dst_ip END AS a,
				CASE WHEN src_ip < dst_ip THEN dst_ip ELSE src_ip END AS b,
				NULL AS a_port, NULL AS b_port, '' AS transport,
				CASE WHEN src_ip < dst_ip THEN 1 ELSE 0 END AS packets_ab,
				CASE WHEN src_ip < dst_ip THEN wire_len ELSE 0 END AS bytes_ab,
				CASE WHEN src_ip < dst_ip THEN 0 ELSE 1 END AS packets_ba,
				CASE WHEN src_ip < dst_ip THEN 0 ELSE wire_len END AS bytes_ba,
				ts_ns
			FROM packets WHERE capture_id = ? AND network = ? AND src_ip <> '' AND dst_ip <> ''`
		args = []any{captureID, network}
	case model.ConversationKindTCP, model.ConversationKindUDP:
		transport := "TCP"
		if kind == model.ConversationKindUDP {
			transport = "UDP"
		}
		inner = `SELECT CASE WHEN sk < dk THEN sa ELSE da END AS a,
				CASE WHEN sk < dk THEN da ELSE sa END AS b,
				CASE WHEN sk < dk THEN sp ELSE dp END AS a_port,
				CASE WHEN sk < dk THEN dp ELSE sp END AS b_port,
				? AS transport,
				CASE WHEN sk < dk THEN 1 ELSE 0 END AS packets_ab,
				CASE WHEN sk < dk THEN wire_len ELSE 0 END AS bytes_ab,
				CASE WHEN sk < dk THEN 0 ELSE 1 END AS packets_ba,
				CASE WHEN sk < dk THEN 0 ELSE wire_len END AS bytes_ba,
				ts_ns
			FROM (
				SELECT src_ip AS sa, src_port AS sp, dst_ip AS da, dst_port AS dp,
					src_ip || ':' || printf('%05d', COALESCE(src_port, 0)) AS sk,
					dst_ip || ':' || printf('%05d', COALESCE(dst_port, 0)) AS dk,
					wire_len, ts_ns
				FROM packets WHERE capture_id = ? AND network IN ('IPv4', 'IPv6') AND transport = ?
					AND src_ip <> '' AND dst_ip <> ''
			)`
		args = []any{transport, captureID, transport}
	case model.ConversationKindEth:
		inner = `SELECT CASE WHEN src_mac < dst_mac THEN src_mac ELSE dst_mac END AS a,
				CASE WHEN src_mac < dst_mac THEN dst_mac ELSE src_mac END AS b,
				NULL AS a_port, NULL AS b_port, '' AS transport,
				CASE WHEN src_mac < dst_mac THEN 1 ELSE 0 END AS packets_ab,
				CASE WHEN src_mac < dst_mac THEN wire_len ELSE 0 END AS bytes_ab,
				CASE WHEN src_mac < dst_mac THEN 0 ELSE 1 END AS packets_ba,
				CASE WHEN src_mac < dst_mac THEN 0 ELSE wire_len END AS bytes_ba,
				ts_ns
			FROM packets WHERE capture_id = ? AND src_mac <> '' AND dst_mac <> ''`
		args = []any{captureID}
	default:
		return out, fmt.Errorf("unsupported conversation kind %q", kind)
	}
	direction := "DESC"
	if !desc {
		direction = "ASC"
	}
	query := `SELECT a, b, a_port, b_port, transport,
			SUM(packets_ab) + SUM(packets_ba) AS packets,
			SUM(bytes_ab) + SUM(bytes_ba) AS bytes,
			SUM(packets_ab) AS packets_ab, SUM(bytes_ab) AS bytes_ab,
			SUM(packets_ba) AS packets_ba, SUM(bytes_ba) AS bytes_ba,
			MIN(ts_ns) AS first_ts_ns, MAX(ts_ns) AS last_ts_ns,
			MAX(ts_ns) - MIN(ts_ns) AS duration_ns,
			COUNT(*) OVER () AS total
		FROM (` + inner + `)
		GROUP BY a, b, a_port, b_port, transport
		ORDER BY ` + trafficOrderColumn(sort) + ` ` + direction + `, a ASC, b ASC, COALESCE(a_port, 0) ASC, COALESCE(b_port, 0) ASC, transport ASC
		LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return out, fmt.Errorf("query %s conversations of capture %d: %w", kind, captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			item        model.TrafficConversation
			ap, bp      sql.NullInt64
			first, last sql.NullInt64
			duration    int64
		)
		if err := rows.Scan(&item.A, &item.B, &ap, &bp, &item.Transport,
			&item.Packets, &item.Bytes, &item.PacketsAB, &item.BytesAB, &item.PacketsBA, &item.BytesBA,
			&first, &last, &duration, &out.Total); err != nil {
			return out, fmt.Errorf("scan %s conversation of capture %d: %w", kind, captureID, err)
		}
		item.APort, item.BPort = portNull(ap), portNull(bp)
		if first.Valid && last.Valid {
			item.FirstTS, item.LastTS = nanoPtr(first.Int64), nanoPtr(last.Int64)
			item.DurationS = roundMillis(duration)
			if item.DurationS > 0 {
				item.RateBps = math.Round(float64(item.Bytes) * 8 / item.DurationS)
			}
		}
		out.Items = append(out.Items, item)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query %s conversations of capture %d: %w", kind, captureID, err)
	}
	return out, nil
}

func (s *Store) TrafficEndpoints(ctx context.Context, captureID int64, family model.EndpointFamily, sort model.TrafficSort, desc bool, limit int) (model.TrafficEndpoints, error) {
	out := model.TrafficEndpoints{Items: []model.TrafficEndpoint{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	networkCondition := "network IN ('IPv4', 'IPv6')"
	switch family {
	case model.EndpointFamilyIPv4:
		networkCondition = "network = 'IPv4'"
	case model.EndpointFamilyIPv6:
		networkCondition = "network = 'IPv6'"
	case model.EndpointFamilyAll, "":
	default:
		return out, fmt.Errorf("unsupported endpoint family %q", family)
	}
	column := "bytes"
	if sort == model.TrafficSortPackets {
		column = "packets"
	}
	direction := "DESC"
	if !desc {
		direction = "ASC"
	}
	query := `SELECT ip, packets, bytes, packets_tx, bytes_tx, packets_rx, bytes_rx, first_ts_ns, last_ts_ns, total FROM (
		SELECT ip,
			SUM(packets_tx) + SUM(packets_rx) AS packets,
			SUM(bytes_tx) + SUM(bytes_rx) AS bytes,
			SUM(packets_tx) AS packets_tx,
			SUM(bytes_tx) AS bytes_tx,
			SUM(packets_rx) AS packets_rx,
			SUM(bytes_rx) AS bytes_rx,
			MIN(ts_ns) AS first_ts_ns,
			MAX(ts_ns) AS last_ts_ns,
			COUNT(*) OVER () AS total
		FROM (
			SELECT src_ip AS ip, 1 AS packets_tx, wire_len AS bytes_tx, 0 AS packets_rx, 0 AS bytes_rx, ts_ns
				FROM packets WHERE capture_id = ? AND ` + networkCondition + ` AND src_ip <> ''
			UNION ALL
			SELECT dst_ip, 0, 0, 1, wire_len, ts_ns
				FROM packets WHERE capture_id = ? AND ` + networkCondition + ` AND dst_ip <> ''
		) GROUP BY ip
	) ORDER BY ` + column + ` ` + direction + `, ip ASC LIMIT ?`
	rows, err := s.db.QueryContext(ctx, query, captureID, captureID, limit)
	if err != nil {
		return out, fmt.Errorf("query endpoints of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			item        model.TrafficEndpoint
			first, last sql.NullInt64
		)
		if err := rows.Scan(&item.IP, &item.Packets, &item.Bytes, &item.PacketsTx, &item.BytesTx, &item.PacketsRx, &item.BytesRx, &first, &last, &out.Total); err != nil {
			return out, fmt.Errorf("scan endpoint of capture %d: %w", captureID, err)
		}
		if first.Valid && last.Valid {
			item.FirstTS, item.LastTS = nanoPtr(first.Int64), nanoPtr(last.Int64)
			item.DurationS = roundMillis(last.Int64 - first.Int64)
		}
		out.Items = append(out.Items, item)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query endpoints of capture %d: %w", captureID, err)
	}
	return out, nil
}

func (s *Store) ServiceStats(ctx context.Context, captureID int64, limit int) ([]model.ServiceStat, error) {
	out := []model.ServiceStat{}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT transport, port, COALESCE(MAX(NULLIF(service, '')), '') AS service, COUNT(*) AS packets, COALESCE(SUM(wire_len), 0) AS bytes
		FROM (
			SELECT transport,
				CASE WHEN src_port IS NULL THEN dst_port
					WHEN dst_port IS NULL THEN src_port
					WHEN src_port <= dst_port THEN src_port
					ELSE dst_port END AS port,
				service, wire_len
			FROM packets
			WHERE capture_id = ? AND transport IN ('TCP', 'UDP') AND (src_port IS NOT NULL OR dst_port IS NOT NULL)
		)
		WHERE port IS NOT NULL
		GROUP BY transport, port
		ORDER BY bytes DESC, packets DESC, transport ASC, port ASC
		LIMIT ?`, captureID, limit)
	if err != nil {
		return out, fmt.Errorf("query services of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var item model.ServiceStat
		var port int64
		if err := rows.Scan(&item.Transport, &port, &item.Service, &item.Packets, &item.Bytes); err != nil {
			return out, fmt.Errorf("scan service of capture %d: %w", captureID, err)
		}
		item.Port = int(port)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query services of capture %d: %w", captureID, err)
	}
	return out, nil
}

// serviceTimeBuckets computes the shared timeline buckets for travel statistics. A capture without packets yields count 0.
type serviceTimeBuckets struct {
	firstNS  int64
	bucketNS int64
	count    int
}

func (s *Store) timeBuckets(ctx context.Context, captureID int64, buckets int) (serviceTimeBuckets, error) {
	var firstNS, lastNS sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT first_ts_ns, last_ts_ns FROM captures WHERE id = ?`, captureID).Scan(&firstNS, &lastNS)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return serviceTimeBuckets{}, fmt.Errorf("capture %d: %w", captureID, ErrNotFound)
	case err != nil:
		return serviceTimeBuckets{}, fmt.Errorf("query time range of capture %d: %w", captureID, err)
	}
	if !firstNS.Valid || !lastNS.Valid {
		return serviceTimeBuckets{}, nil
	}
	if lastNS.Int64 < firstNS.Int64 {
		return serviceTimeBuckets{}, fmt.Errorf("capture %d: last timestamp %d precedes first %d", captureID, lastNS.Int64, firstNS.Int64)
	}
	span := lastNS.Int64 - firstNS.Int64
	bucketNS := int64(1)
	if span >= int64(buckets) {
		bucketNS = (span + int64(buckets) - 1) / int64(buckets)
	}
	count := int(span/bucketNS + 1)
	return serviceTimeBuckets{firstNS: firstNS.Int64, bucketNS: bucketNS, count: count}, nil
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `go test -count=1 ./...`

Expected: PASS（全仓 Go 测试；`--- PASS` 由 235 增至 240）。

- [ ] **Step 5: 提交**

```bash
git add internal/model/traffic.go internal/model/traffic_test.go internal/store/traffic.go internal/store/traffic_test.go
git commit -m "feat: add traffic conversation, endpoint and service queries"
```

---

### Task 2: 协议吞吐、包长、TCP 事件/标志与拓扑查询

**Files:**
- Modify: `internal/store/stats.go`
- Modify: `internal/store/traffic.go`
- Test: `internal/store/traffic_charts_test.go`

**Interfaces:**
- Consumes: Task 1 的 `timeBuckets`、`seedTrafficPackets` 种子与实体表；既有 `HostStats`（拓扑节点来源）。
- Produces: `store.ProtocolTimeline(ctx,id,buckets,top)`（按协议分桶、按总字节降序取前 top 个并将剩余合并为 `"Other"`）、`store.LengthHistogram`（7 个固定桶，始终返回 7 项）、`store.TCPEvents`（按桶统计 SYN/FIN/RST 与四类异常）、`store.TCPFlagStats`、`store.Topology(ctx,id,nodes,edges)`（节点来自 HostStats 前 N 台，按 `model.IPKind` 分类，边为选定节点之间的无序 IP 对，跳过自环）；`Timeline` 改为复用 `timeBuckets`，行为不变。

实现图表与拓扑的只读查询。所有按时间分桶的图表共用 `timeBuckets`：跨度以纳秒计算，`bucket_ns = 1` 或 `ceil(span/buckets)`，桶数 `span/bucket_ns + 1`。

- [ ] **Step 1: 写失败测试**

新增存储测试验证协议时间线分桶/前 N 与 `Other`、固定包长直方图、TCP 事件位统计、TCP 标志掩码排序、拓扑节点/边/节点上限与自环过滤/空捕获与缺失捕获；既有 Timeline 测试回归。

`internal/store/traffic_charts_test.go`（完整文件）：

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
	"reflect"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestProtocolTimeline(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, ts := seedTrafficPackets(t, s)
	got, err := s.ProtocolTimeline(ctx, c.ID, 8, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got.BucketCount != 9 || got.BucketNS != 500_000_000 || !got.StartTS.Time.Equal(ts) {
		t.Errorf("protocol timeline frame = %+v, want count 9 bucket 500ms start %s", got, ts)
	}
	want := []model.ProtocolSeries{
		{Protocol: "DNS", Packets: []int64{0, 0, 0, 0, 1, 0, 1, 0, 0}, Bytes: []int64{0, 0, 0, 0, 80, 0, 120, 0, 0}},
		{Protocol: "TLS", Packets: []int64{0, 0, 0, 0, 0, 0, 0, 0, 1}, Bytes: []int64{0, 0, 0, 0, 0, 0, 0, 0, 200}},
		{Protocol: "Other", Packets: []int64{1, 0, 1, 0, 0, 0, 0, 0, 0}, Bytes: []int64{100, 0, 60, 0, 0, 0, 0, 0, 0}},
	}
	if !reflect.DeepEqual(got.Series, want) {
		t.Errorf("top-2 protocol timeline = %+v\nwant %+v", got.Series, want)
	}

	all, err := s.ProtocolTimeline(ctx, c.ID, 8, 10)
	if err != nil || len(all.Series) != 3 || all.Series[0].Protocol != "DNS" || all.Series[1].Protocol != "TLS" || all.Series[2].Protocol != "HTTP" {
		t.Errorf("all protocol timeline = %+v, %v", all, err)
	}
	wide, err := s.ProtocolTimeline(ctx, c.ID, 2, 10)
	if err != nil {
		t.Fatal(err)
	}
	if wide.BucketCount != 3 || wide.BucketNS != 2_000_000_000 {
		t.Errorf("buckets=2 frame = count %d bucket %d, want 3 and 2s", wide.BucketCount, wide.BucketNS)
	}
	byName := map[string]model.ProtocolSeries{}
	for _, series := range wide.Series {
		byName[series.Protocol] = series
	}
	if !reflect.DeepEqual(byName["HTTP"].Bytes, []int64{160, 0, 0}) || !reflect.DeepEqual(byName["DNS"].Bytes, []int64{0, 200, 0}) {
		t.Errorf("buckets=2 series = %+v", wide.Series)
	}

	empty := createCapture(t, s, "empty")
	emptyTimeline, err := s.ProtocolTimeline(ctx, empty.ID, 8, 2)
	if err != nil || emptyTimeline.BucketCount != 0 || len(emptyTimeline.Series) != 0 || emptyTimeline.Series == nil {
		t.Errorf("empty protocol timeline = %+v, %v", emptyTimeline, err)
	}
	if _, err := s.ProtocolTimeline(ctx, 999, 8, 2); err == nil {
		t.Error("missing capture succeeded")
	}
}

func TestLengthHistogram(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, _ := seedTrafficPackets(t, s)
	got, err := s.LengthHistogram(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := []model.LengthBucket{
		{Range: "0-63", Packets: 1, Bytes: 60},
		{Range: "64-127", Packets: 3, Bytes: 300},
		{Range: "128-255", Packets: 1, Bytes: 200},
		{Range: "256-511"},
		{Range: "512-1023"},
		{Range: "1024-1513"},
		{Range: "1514+"},
	}
	if !reflect.DeepEqual(got.Items, want) {
		t.Errorf("length histogram = %+v\nwant %+v", got.Items, want)
	}
	empty := createCapture(t, s, "empty")
	got, err = s.LengthHistogram(ctx, empty.ID)
	if err != nil || len(got.Items) != 7 || got.Items[0].Packets != 0 {
		t.Errorf("empty length histogram = %+v, %v", got, err)
	}
	if _, err := s.LengthHistogram(ctx, 999); err == nil {
		t.Error("missing capture succeeded")
	}
}

func TestTCPEvents(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, ts := seedTrafficPackets(t, s)
	got, err := s.TCPEvents(ctx, c.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if got.BucketNS != 800_000_000 || len(got.Items) != 6 || !got.StartTS.Time.Equal(ts) {
		t.Fatalf("tcp events frame = %+v, want 6 buckets of 800ms", got)
	}
	if got.Items[0].SYN != 0 || got.Items[0].Retrans != 0 || got.Items[1].Retrans != 1 || got.Items[1].SYN != 0 || got.Items[5].SYN != 1 {
		t.Errorf("tcp event buckets = %+v, want retrans at 1 and SYN at 5", got.Items)
	}
	for i, item := range got.Items {
		if want := ts.Add(time.Duration(i) * 800 * time.Millisecond); !item.TS.Time.Equal(want) {
			t.Errorf("bucket %d ts = %s, want %s", i, item.TS.Time, want)
		}
	}
	wide, err := s.TCPEvents(ctx, c.ID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(wide.Items) != 3 || wide.Items[0].Retrans != 1 || wide.Items[2].SYN != 1 {
		t.Errorf("tcp events with 2 buckets = %+v", wide.Items)
	}
	empty := createCapture(t, s, "empty")
	emptyEvents, err := s.TCPEvents(ctx, empty.ID, 5)
	if err != nil || len(emptyEvents.Items) != 0 || emptyEvents.Items == nil {
		t.Errorf("empty tcp events = %+v, %v", emptyEvents, err)
	}
	if _, err := s.TCPEvents(ctx, 999, 5); err == nil {
		t.Error("missing capture succeeded")
	}
}

func TestTCPFlagStats(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, _ := seedTrafficPackets(t, s)
	got, err := s.TCPFlagStats(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := []model.TCPFlagStat{
		{Flags: model.TCPFlagSYN, Packets: 1, Bytes: 200},
		{Flags: model.TCPFlagACK, Packets: 1, Bytes: 60},
		{Flags: model.TCPFlagPSH | model.TCPFlagACK, Packets: 1, Bytes: 100},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("tcp flags = %+v, want %+v", got, want)
	}
	empty := createCapture(t, s, "empty")
	if got, err := s.TCPFlagStats(ctx, empty.ID); err != nil || len(got) != 0 || got == nil {
		t.Errorf("empty tcp flags = %+v, %v", got, err)
	}
	if _, err := s.TCPFlagStats(ctx, 999); err == nil {
		t.Error("missing capture succeeded")
	}
}

func TestTopology(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, _ := seedTrafficPackets(t, s)
	got, err := s.Topology(ctx, c.ID, 10, 10)
	if err != nil {
		t.Fatal(err)
	}
	if got.TotalHosts != 5 || len(got.Nodes) != 5 || len(got.Edges) != 3 {
		t.Fatalf("topology = %+v, want 5 nodes/3 edges", got)
	}
	if got.Nodes[0].IP != "10.0.0.1" || got.Nodes[0].Kind != model.TopologyKindInternal || got.Nodes[0].Bytes != 360 {
		t.Errorf("top node = %+v", got.Nodes[0])
	}
	kinds := map[string]model.TopologyNodeKind{}
	for _, n := range got.Nodes {
		kinds[n.IP] = n.Kind
	}
	if kinds["2001:db8::1"] != model.TopologyKindExternal || kinds["8.8.8.8"] != model.TopologyKindExternal || kinds["10.0.0.2"] != model.TopologyKindInternal {
		t.Errorf("node kinds = %+v", kinds)
	}
	wantEdges := []model.TopologyEdge{
		{A: "10.0.0.1", B: "8.8.8.8", Packets: 2, Bytes: 200},
		{A: "2001:db8::1", B: "2001:db8::2", Packets: 1, Bytes: 200},
		{A: "10.0.0.1", B: "10.0.0.2", Packets: 2, Bytes: 160},
	}
	if !reflect.DeepEqual(got.Edges, wantEdges) {
		t.Errorf("edges = %+v, want %+v", got.Edges, wantEdges)
	}

	limited, err := s.Topology(ctx, c.ID, 3, 10)
	if err != nil {
		t.Fatal(err)
	}
	if limited.TotalHosts != 5 || len(limited.Nodes) != 3 || len(limited.Edges) != 1 || limited.Edges[0].A != "2001:db8::1" {
		t.Errorf("limited topology = %+v, want 3 nodes and only the IPv6 edge", limited)
	}
	oneEdge, err := s.Topology(ctx, c.ID, 10, 1)
	if err != nil || len(oneEdge.Edges) != 1 || oneEdge.Edges[0].A != "10.0.0.1" || oneEdge.Edges[0].B != "8.8.8.8" {
		t.Errorf("edge-limited topology = %+v, %v", oneEdge, err)
	}
	empty := createCapture(t, s, "empty")
	emptyTopo, err := s.Topology(ctx, empty.ID, 10, 10)
	if err != nil || len(emptyTopo.Nodes) != 0 || len(emptyTopo.Edges) != 0 || emptyTopo.Nodes == nil || emptyTopo.Edges == nil || emptyTopo.TotalHosts != 0 {
		t.Errorf("empty topology = %+v, %v", emptyTopo, err)
	}
	if _, err := s.Topology(ctx, 999, 10, 10); err == nil {
		t.Error("missing capture succeeded")
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/store -run 'TestProtocolTimeline|TestLengthHistogram|TestTCPEvents|TestTCPFlagStats|TestTopology'`

Expected: FAIL（编译失败：`ProtocolTimeline` 等方法未定义）。

- [ ] **Step 3: 写实现**

把 `Timeline` 的分桶范围计算抽到 `timeBuckets` 并复用于 ProtocolTimeline/TCPEvents；ProtocolTimeline 在 Go 中按协议汇总数组并按总字节排序选前 top；拓扑先取 HostStats 作为节点集合，再流式扫描有序 IP 对边并只保留两端都在节点集合内的边（最多 edges 条，跳过 `a == b`）。

`internal/store/stats.go`（整文件替换）：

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
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

const ipPackets = `network IN ('IPv4', 'IPv6')`

var orderBy = map[model.SortBy]string{
	model.SortByPackets: "packets",
	model.SortByBytes:   "bytes",
}

// ProtocolStats returns the per-protocol counters stored on the capture row.
func (s *Store) ProtocolStats(ctx context.Context, captureID int64) ([]model.ProtocolStat, error) {
	var stats string
	err := s.db.QueryRowContext(ctx, `SELECT protocol_stats FROM captures WHERE id = ?`, captureID).Scan(&stats)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, fmt.Errorf("capture %d: %w", captureID, ErrNotFound)
	case err != nil:
		return nil, fmt.Errorf("query protocol stats of capture %d: %w", captureID, err)
	}
	out := []model.ProtocolStat{}
	if err := json.Unmarshal([]byte(stats), &out); err != nil {
		return nil, fmt.Errorf("decode protocol stats of capture %d: %w", captureID, err)
	}
	if out == nil {
		out = []model.ProtocolStat{}
	}
	return out, nil
}

// EndpointStats ranks IP addresses by traffic; tx is traffic sent by the address, rx is traffic sent to it.
func (s *Store) EndpointStats(ctx context.Context, captureID int64, by model.SortBy, limit int) (model.EndpointStats, error) {
	out := model.EndpointStats{Items: []model.EndpointStat{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT ip, packets, bytes, packets_tx, bytes_tx, packets_rx, bytes_rx, total FROM (
			SELECT ip,
				SUM(packets_tx) + SUM(packets_rx) AS packets,
				SUM(bytes_tx) + SUM(bytes_rx) AS bytes,
				SUM(packets_tx) AS packets_tx,
				SUM(bytes_tx) AS bytes_tx,
				SUM(packets_rx) AS packets_rx,
				SUM(bytes_rx) AS bytes_rx,
				COUNT(*) OVER () AS total
			FROM (
				SELECT src_ip AS ip, 1 AS packets_tx, wire_len AS bytes_tx, 0 AS packets_rx, 0 AS bytes_rx
					FROM packets WHERE capture_id = ? AND `+ipPackets+`
				UNION ALL
				SELECT dst_ip, 0, 0, 1, wire_len
					FROM packets WHERE capture_id = ? AND `+ipPackets+`
			) GROUP BY ip
		) ORDER BY `+orderBy[by.Effective()]+` DESC, ip LIMIT ?`, captureID, captureID, limit)
	if err != nil {
		return out, fmt.Errorf("query endpoints of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var e model.EndpointStat
		if err := rows.Scan(&e.IP, &e.Packets, &e.Bytes, &e.PacketsTx, &e.BytesTx, &e.PacketsRx, &e.BytesRx, &out.Total); err != nil {
			return out, fmt.Errorf("scan endpoint of capture %d: %w", captureID, err)
		}
		out.Items = append(out.Items, e)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query endpoints of capture %d: %w", captureID, err)
	}
	return out, nil
}

// ConversationStats ranks two-way conversations. A is the lexicographically smaller endpoint, written as "address:port".
func (s *Store) ConversationStats(ctx context.Context, captureID int64, by model.SortBy, limit int) ([]model.ConversationStat, error) {
	out := []model.ConversationStat{}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT a, b, transport, packets, bytes, packets_ab, bytes_ab, packets_ba, bytes_ba FROM (
			SELECT a, b, transport,
				SUM(packets_ab) + SUM(packets_ba) AS packets,
				SUM(bytes_ab) + SUM(bytes_ba) AS bytes,
				SUM(packets_ab) AS packets_ab,
				SUM(bytes_ab) AS bytes_ab,
				SUM(packets_ba) AS packets_ba,
				SUM(bytes_ba) AS bytes_ba
			FROM (
				SELECT
					CASE WHEN sa < sb THEN sa ELSE sb END AS a,
					CASE WHEN sa < sb THEN sb ELSE sa END AS b,
					transport,
					CASE WHEN sa < sb THEN 1 ELSE 0 END AS packets_ab,
					CASE WHEN sa < sb THEN wire_len ELSE 0 END AS bytes_ab,
					CASE WHEN sa < sb THEN 0 ELSE 1 END AS packets_ba,
					CASE WHEN sa < sb THEN 0 ELSE wire_len END AS bytes_ba
				FROM (
					SELECT src_ip || ':' || COALESCE(src_port, 0) AS sa, dst_ip || ':' || COALESCE(dst_port, 0) AS sb, transport, wire_len
					FROM packets WHERE capture_id = ? AND `+ipPackets+`
				)
			) GROUP BY a, b, transport
		) ORDER BY `+orderBy[by.Effective()]+` DESC, a, b LIMIT ?`, captureID, limit)
	if err != nil {
		return out, fmt.Errorf("query conversations of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var c model.ConversationStat
		if err := rows.Scan(&c.A, &c.B, &c.Transport, &c.Packets, &c.Bytes, &c.PacketsAB, &c.BytesAB, &c.PacketsBA, &c.BytesBA); err != nil {
			return out, fmt.Errorf("scan conversation of capture %d: %w", captureID, err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query conversations of capture %d: %w", captureID, err)
	}
	return out, nil
}

// Timeline buckets the capture's packets evenly from the first to the last timestamp. Empty buckets are included.
func (s *Store) Timeline(ctx context.Context, captureID int64, buckets int) (*model.Timeline, error) {
	out := &model.Timeline{Items: []model.TimelineBucket{}}
	range_, err := s.timeBuckets(ctx, captureID, buckets)
	if err != nil {
		return out, err
	}
	if range_.count == 0 {
		return out, nil
	}
	packets := make([]int64, range_.count)
	sizes := make([]int64, range_.count)

	rows, err := s.db.QueryContext(ctx, `SELECT (ts_ns - ?) / ?, COUNT(*), COALESCE(SUM(wire_len), 0)
		FROM packets WHERE capture_id = ? GROUP BY 1 ORDER BY 1`, range_.firstNS, range_.bucketNS, captureID)
	if err != nil {
		return out, fmt.Errorf("query timeline of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var index, n, size int64
		if err := rows.Scan(&index, &n, &size); err != nil {
			return out, fmt.Errorf("scan timeline of capture %d: %w", captureID, err)
		}
		if index >= 0 && index < int64(range_.count) {
			packets[index] = n
			sizes[index] = size
		}
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query timeline of capture %d: %w", captureID, err)
	}

	out.StartTS = model.NewNanoTime(time.Unix(0, range_.firstNS).UTC())
	out.BucketNS = range_.bucketNS
	for i := 0; i < range_.count; i++ {
		out.Items = append(out.Items, model.TimelineBucket{
			TS:      model.NewNanoTime(time.Unix(0, range_.firstNS+int64(i)*range_.bucketNS).UTC()),
			Packets: packets[i],
			Bytes:   sizes[i],
		})
	}
	return out, nil
}
```

`internal/store/traffic.go`（整文件替换）：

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
	"math"
	"sort"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func roundMillis(ns int64) float64 {
	return math.Round(float64(ns)/1e6) / 1000
}

func portNull(v sql.NullInt64) *uint16 {
	if !v.Valid || v.Int64 < 0 || v.Int64 > 65535 {
		return nil
	}
	p := uint16(v.Int64)
	return &p
}

func trafficOrderColumn(sort model.TrafficSort) string {
	switch sort {
	case model.TrafficSortPackets:
		return "packets"
	case model.TrafficSortStart:
		return "first_ts_ns"
	case model.TrafficSortDuration:
		return "duration_ns"
	default:
		return "bytes"
	}
}

func (s *Store) TrafficConversations(ctx context.Context, captureID int64, kind model.ConversationKind, sort model.TrafficSort, desc bool, limit int) (model.TrafficConversations, error) {
	out := model.TrafficConversations{Items: []model.TrafficConversation{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	var inner string
	var args []any
	switch kind {
	case model.ConversationKindIPv4, model.ConversationKindIPv6:
		network := "IPv4"
		if kind == model.ConversationKindIPv6 {
			network = "IPv6"
		}
		inner = `SELECT CASE WHEN src_ip < dst_ip THEN src_ip ELSE dst_ip END AS a,
				CASE WHEN src_ip < dst_ip THEN dst_ip ELSE src_ip END AS b,
				NULL AS a_port, NULL AS b_port, '' AS transport,
				CASE WHEN src_ip < dst_ip THEN 1 ELSE 0 END AS packets_ab,
				CASE WHEN src_ip < dst_ip THEN wire_len ELSE 0 END AS bytes_ab,
				CASE WHEN src_ip < dst_ip THEN 0 ELSE 1 END AS packets_ba,
				CASE WHEN src_ip < dst_ip THEN 0 ELSE wire_len END AS bytes_ba,
				ts_ns
			FROM packets WHERE capture_id = ? AND network = ? AND src_ip <> '' AND dst_ip <> ''`
		args = []any{captureID, network}
	case model.ConversationKindTCP, model.ConversationKindUDP:
		transport := "TCP"
		if kind == model.ConversationKindUDP {
			transport = "UDP"
		}
		inner = `SELECT CASE WHEN sk < dk THEN sa ELSE da END AS a,
				CASE WHEN sk < dk THEN da ELSE sa END AS b,
				CASE WHEN sk < dk THEN sp ELSE dp END AS a_port,
				CASE WHEN sk < dk THEN dp ELSE sp END AS b_port,
				? AS transport,
				CASE WHEN sk < dk THEN 1 ELSE 0 END AS packets_ab,
				CASE WHEN sk < dk THEN wire_len ELSE 0 END AS bytes_ab,
				CASE WHEN sk < dk THEN 0 ELSE 1 END AS packets_ba,
				CASE WHEN sk < dk THEN 0 ELSE wire_len END AS bytes_ba,
				ts_ns
			FROM (
				SELECT src_ip AS sa, src_port AS sp, dst_ip AS da, dst_port AS dp,
					src_ip || ':' || printf('%05d', COALESCE(src_port, 0)) AS sk,
					dst_ip || ':' || printf('%05d', COALESCE(dst_port, 0)) AS dk,
					wire_len, ts_ns
				FROM packets WHERE capture_id = ? AND network IN ('IPv4', 'IPv6') AND transport = ?
					AND src_ip <> '' AND dst_ip <> ''
			)`
		args = []any{transport, captureID, transport}
	case model.ConversationKindEth:
		inner = `SELECT CASE WHEN src_mac < dst_mac THEN src_mac ELSE dst_mac END AS a,
				CASE WHEN src_mac < dst_mac THEN dst_mac ELSE src_mac END AS b,
				NULL AS a_port, NULL AS b_port, '' AS transport,
				CASE WHEN src_mac < dst_mac THEN 1 ELSE 0 END AS packets_ab,
				CASE WHEN src_mac < dst_mac THEN wire_len ELSE 0 END AS bytes_ab,
				CASE WHEN src_mac < dst_mac THEN 0 ELSE 1 END AS packets_ba,
				CASE WHEN src_mac < dst_mac THEN 0 ELSE wire_len END AS bytes_ba,
				ts_ns
			FROM packets WHERE capture_id = ? AND src_mac <> '' AND dst_mac <> ''`
		args = []any{captureID}
	default:
		return out, fmt.Errorf("unsupported conversation kind %q", kind)
	}
	direction := "DESC"
	if !desc {
		direction = "ASC"
	}
	query := `SELECT a, b, a_port, b_port, transport,
			SUM(packets_ab) + SUM(packets_ba) AS packets,
			SUM(bytes_ab) + SUM(bytes_ba) AS bytes,
			SUM(packets_ab) AS packets_ab, SUM(bytes_ab) AS bytes_ab,
			SUM(packets_ba) AS packets_ba, SUM(bytes_ba) AS bytes_ba,
			MIN(ts_ns) AS first_ts_ns, MAX(ts_ns) AS last_ts_ns,
			MAX(ts_ns) - MIN(ts_ns) AS duration_ns,
			COUNT(*) OVER () AS total
		FROM (` + inner + `)
		GROUP BY a, b, a_port, b_port, transport
		ORDER BY ` + trafficOrderColumn(sort) + ` ` + direction + `, a ASC, b ASC, COALESCE(a_port, 0) ASC, COALESCE(b_port, 0) ASC, transport ASC
		LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return out, fmt.Errorf("query %s conversations of capture %d: %w", kind, captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			item        model.TrafficConversation
			ap, bp      sql.NullInt64
			first, last sql.NullInt64
			duration    int64
		)
		if err := rows.Scan(&item.A, &item.B, &ap, &bp, &item.Transport,
			&item.Packets, &item.Bytes, &item.PacketsAB, &item.BytesAB, &item.PacketsBA, &item.BytesBA,
			&first, &last, &duration, &out.Total); err != nil {
			return out, fmt.Errorf("scan %s conversation of capture %d: %w", kind, captureID, err)
		}
		item.APort, item.BPort = portNull(ap), portNull(bp)
		if first.Valid && last.Valid {
			item.FirstTS, item.LastTS = nanoPtr(first.Int64), nanoPtr(last.Int64)
			item.DurationS = roundMillis(duration)
			if item.DurationS > 0 {
				item.RateBps = math.Round(float64(item.Bytes) * 8 / item.DurationS)
			}
		}
		out.Items = append(out.Items, item)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query %s conversations of capture %d: %w", kind, captureID, err)
	}
	return out, nil
}

func (s *Store) TrafficEndpoints(ctx context.Context, captureID int64, family model.EndpointFamily, sort model.TrafficSort, desc bool, limit int) (model.TrafficEndpoints, error) {
	out := model.TrafficEndpoints{Items: []model.TrafficEndpoint{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	networkCondition := "network IN ('IPv4', 'IPv6')"
	switch family {
	case model.EndpointFamilyIPv4:
		networkCondition = "network = 'IPv4'"
	case model.EndpointFamilyIPv6:
		networkCondition = "network = 'IPv6'"
	case model.EndpointFamilyAll, "":
	default:
		return out, fmt.Errorf("unsupported endpoint family %q", family)
	}
	column := "bytes"
	if sort == model.TrafficSortPackets {
		column = "packets"
	}
	direction := "DESC"
	if !desc {
		direction = "ASC"
	}
	query := `SELECT ip, packets, bytes, packets_tx, bytes_tx, packets_rx, bytes_rx, first_ts_ns, last_ts_ns, total FROM (
		SELECT ip,
			SUM(packets_tx) + SUM(packets_rx) AS packets,
			SUM(bytes_tx) + SUM(bytes_rx) AS bytes,
			SUM(packets_tx) AS packets_tx,
			SUM(bytes_tx) AS bytes_tx,
			SUM(packets_rx) AS packets_rx,
			SUM(bytes_rx) AS bytes_rx,
			MIN(ts_ns) AS first_ts_ns,
			MAX(ts_ns) AS last_ts_ns,
			COUNT(*) OVER () AS total
		FROM (
			SELECT src_ip AS ip, 1 AS packets_tx, wire_len AS bytes_tx, 0 AS packets_rx, 0 AS bytes_rx, ts_ns
				FROM packets WHERE capture_id = ? AND ` + networkCondition + ` AND src_ip <> ''
			UNION ALL
			SELECT dst_ip, 0, 0, 1, wire_len, ts_ns
				FROM packets WHERE capture_id = ? AND ` + networkCondition + ` AND dst_ip <> ''
		) GROUP BY ip
	) ORDER BY ` + column + ` ` + direction + `, ip ASC LIMIT ?`
	rows, err := s.db.QueryContext(ctx, query, captureID, captureID, limit)
	if err != nil {
		return out, fmt.Errorf("query endpoints of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			item        model.TrafficEndpoint
			first, last sql.NullInt64
		)
		if err := rows.Scan(&item.IP, &item.Packets, &item.Bytes, &item.PacketsTx, &item.BytesTx, &item.PacketsRx, &item.BytesRx, &first, &last, &out.Total); err != nil {
			return out, fmt.Errorf("scan endpoint of capture %d: %w", captureID, err)
		}
		if first.Valid && last.Valid {
			item.FirstTS, item.LastTS = nanoPtr(first.Int64), nanoPtr(last.Int64)
			item.DurationS = roundMillis(last.Int64 - first.Int64)
		}
		out.Items = append(out.Items, item)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query endpoints of capture %d: %w", captureID, err)
	}
	return out, nil
}

func (s *Store) ServiceStats(ctx context.Context, captureID int64, limit int) ([]model.ServiceStat, error) {
	out := []model.ServiceStat{}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT transport, port, COALESCE(MAX(NULLIF(service, '')), '') AS service, COUNT(*) AS packets, COALESCE(SUM(wire_len), 0) AS bytes
		FROM (
			SELECT transport,
				CASE WHEN src_port IS NULL THEN dst_port
					WHEN dst_port IS NULL THEN src_port
					WHEN src_port <= dst_port THEN src_port
					ELSE dst_port END AS port,
				service, wire_len
			FROM packets
			WHERE capture_id = ? AND transport IN ('TCP', 'UDP') AND (src_port IS NOT NULL OR dst_port IS NOT NULL)
		)
		WHERE port IS NOT NULL
		GROUP BY transport, port
		ORDER BY bytes DESC, packets DESC, transport ASC, port ASC
		LIMIT ?`, captureID, limit)
	if err != nil {
		return out, fmt.Errorf("query services of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var item model.ServiceStat
		var port int64
		if err := rows.Scan(&item.Transport, &port, &item.Service, &item.Packets, &item.Bytes); err != nil {
			return out, fmt.Errorf("scan service of capture %d: %w", captureID, err)
		}
		item.Port = int(port)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query services of capture %d: %w", captureID, err)
	}
	return out, nil
}

// serviceTimeBuckets computes the shared timeline buckets for travel statistics. A capture without packets yields count 0.
type serviceTimeBuckets struct {
	firstNS  int64
	bucketNS int64
	count    int
}

func (s *Store) timeBuckets(ctx context.Context, captureID int64, buckets int) (serviceTimeBuckets, error) {
	var firstNS, lastNS sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT first_ts_ns, last_ts_ns FROM captures WHERE id = ?`, captureID).Scan(&firstNS, &lastNS)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return serviceTimeBuckets{}, fmt.Errorf("capture %d: %w", captureID, ErrNotFound)
	case err != nil:
		return serviceTimeBuckets{}, fmt.Errorf("query time range of capture %d: %w", captureID, err)
	}
	if !firstNS.Valid || !lastNS.Valid {
		return serviceTimeBuckets{}, nil
	}
	if lastNS.Int64 < firstNS.Int64 {
		return serviceTimeBuckets{}, fmt.Errorf("capture %d: last timestamp %d precedes first %d", captureID, lastNS.Int64, firstNS.Int64)
	}
	span := lastNS.Int64 - firstNS.Int64
	bucketNS := int64(1)
	if span >= int64(buckets) {
		bucketNS = (span + int64(buckets) - 1) / int64(buckets)
	}
	count := int(span/bucketNS + 1)
	return serviceTimeBuckets{firstNS: firstNS.Int64, bucketNS: bucketNS, count: count}, nil
}

// ProtocolTimeline returns per-bucket packet and byte counts for the top protocols by total bytes; the remainder is grouped as "Other".
func (s *Store) ProtocolTimeline(ctx context.Context, captureID int64, buckets, top int) (*model.ProtocolTimeline, error) {
	out := &model.ProtocolTimeline{Series: []model.ProtocolSeries{}}
	b, err := s.timeBuckets(ctx, captureID, buckets)
	if err != nil {
		return out, err
	}
	if b.count == 0 {
		return out, nil
	}
	type acc struct {
		packets    []int64
		bytes      []int64
		totalBytes int64
	}
	accs := map[string]*acc{}
	rows, err := s.db.QueryContext(ctx, `SELECT (ts_ns - ?) / ?, protocol, COUNT(*), COALESCE(SUM(wire_len), 0)
		FROM packets WHERE capture_id = ? GROUP BY 1, 2`, b.firstNS, b.bucketNS, captureID)
	if err != nil {
		return out, fmt.Errorf("query protocol timeline of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var index, n, size int64
		var protocol string
		if err := rows.Scan(&index, &protocol, &n, &size); err != nil {
			return out, fmt.Errorf("scan protocol timeline of capture %d: %w", captureID, err)
		}
		if index < 0 || index >= int64(b.count) {
			continue
		}
		a := accs[protocol]
		if a == nil {
			a = &acc{packets: make([]int64, b.count), bytes: make([]int64, b.count)}
			accs[protocol] = a
		}
		a.packets[index] += n
		a.bytes[index] += size
		a.totalBytes += size
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query protocol timeline of capture %d: %w", captureID, err)
	}
	names := make([]string, 0, len(accs))
	for name := range accs {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if accs[names[i]].totalBytes != accs[names[j]].totalBytes {
			return accs[names[i]].totalBytes > accs[names[j]].totalBytes
		}
		return names[i] < names[j]
	})
	var other *acc
	if top > 0 && len(names) > top {
		other = &acc{packets: make([]int64, b.count), bytes: make([]int64, b.count)}
		for _, name := range names[top:] {
			a := accs[name]
			for i := 0; i < b.count; i++ {
				other.packets[i] += a.packets[i]
				other.bytes[i] += a.bytes[i]
			}
		}
		names = names[:top]
	}
	out.StartTS = model.NewNanoTime(time.Unix(0, b.firstNS).UTC())
	out.BucketNS = b.bucketNS
	out.BucketCount = int64(b.count)
	for _, name := range names {
		a := accs[name]
		out.Series = append(out.Series, model.ProtocolSeries{Protocol: name, Packets: a.packets, Bytes: a.bytes})
	}
	if other != nil {
		out.Series = append(out.Series, model.ProtocolSeries{Protocol: "Other", Packets: other.packets, Bytes: other.bytes})
	}
	return out, nil
}

var lengthRanges = []string{"0-63", "64-127", "128-255", "256-511", "512-1023", "1024-1513", "1514+"}

// LengthHistogram counts packets in fixed wire-length buckets.
func (s *Store) LengthHistogram(ctx context.Context, captureID int64) (*model.LengthHistogram, error) {
	out := &model.LengthHistogram{Items: make([]model.LengthBucket, len(lengthRanges))}
	for i, label := range lengthRanges {
		out.Items[i].Range = label
	}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT
			CASE WHEN wire_len < 64 THEN 0
				WHEN wire_len < 128 THEN 1
				WHEN wire_len < 256 THEN 2
				WHEN wire_len < 512 THEN 3
				WHEN wire_len < 1024 THEN 4
				WHEN wire_len < 1514 THEN 5
				ELSE 6 END AS bucket,
			COUNT(*), COALESCE(SUM(wire_len), 0)
		FROM packets WHERE capture_id = ? GROUP BY 1 ORDER BY 1`, captureID)
	if err != nil {
		return out, fmt.Errorf("query length histogram of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var index, packets, bytes int64
		if err := rows.Scan(&index, &packets, &bytes); err != nil {
			return out, fmt.Errorf("scan length histogram of capture %d: %w", captureID, err)
		}
		if index >= 0 && index < int64(len(out.Items)) {
			out.Items[index].Packets = packets
			out.Items[index].Bytes = bytes
		}
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query length histogram of capture %d: %w", captureID, err)
	}
	return out, nil
}

// TCPEvents returns per-bucket counts of TCP flags and analysis anomalies.
func (s *Store) TCPEvents(ctx context.Context, captureID int64, buckets int) (*model.TCPEvents, error) {
	out := &model.TCPEvents{Items: []model.TCPEventBucket{}}
	b, err := s.timeBuckets(ctx, captureID, buckets)
	if err != nil {
		return out, err
	}
	if b.count == 0 {
		return out, nil
	}
	items := make([]model.TCPEventBucket, b.count)
	for i := range items {
		items[i].TS = model.NewNanoTime(time.Unix(0, b.firstNS+int64(i)*b.bucketNS).UTC())
	}
	rows, err := s.db.QueryContext(ctx, `SELECT (ts_ns - ?) / ? AS idx,
			SUM(CASE WHEN (tcp_flags & 2) != 0 THEN 1 ELSE 0 END),
			SUM(CASE WHEN (tcp_flags & 1) != 0 THEN 1 ELSE 0 END),
			SUM(CASE WHEN (tcp_flags & 4) != 0 THEN 1 ELSE 0 END),
			SUM(CASE WHEN (tcp_anomalies & 1) != 0 THEN 1 ELSE 0 END),
			SUM(CASE WHEN (tcp_anomalies & 2) != 0 THEN 1 ELSE 0 END),
			SUM(CASE WHEN (tcp_anomalies & 4) != 0 THEN 1 ELSE 0 END),
			SUM(CASE WHEN (tcp_anomalies & 8) != 0 THEN 1 ELSE 0 END)
		FROM packets WHERE capture_id = ? AND transport = 'TCP' GROUP BY 1 ORDER BY 1`, b.firstNS, b.bucketNS, captureID)
	if err != nil {
		return out, fmt.Errorf("query tcp events of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			index int64
			item  model.TCPEventBucket
		)
		if err := rows.Scan(&index, &item.SYN, &item.FIN, &item.RST, &item.Retrans, &item.DupACK, &item.ZeroWindow, &item.Gap); err != nil {
			return out, fmt.Errorf("scan tcp events of capture %d: %w", captureID, err)
		}
		if index >= 0 && index < int64(b.count) {
			items[index].SYN = item.SYN
			items[index].FIN = item.FIN
			items[index].RST = item.RST
			items[index].Retrans = item.Retrans
			items[index].DupACK = item.DupACK
			items[index].ZeroWindow = item.ZeroWindow
			items[index].Gap = item.Gap
		}
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query tcp events of capture %d: %w", captureID, err)
	}
	out.StartTS = model.NewNanoTime(time.Unix(0, b.firstNS).UTC())
	out.BucketNS = b.bucketNS
	out.Items = items
	return out, nil
}

// TCPFlagStats counts TCP packets by flag mask, most frequent first.
func (s *Store) TCPFlagStats(ctx context.Context, captureID int64) ([]model.TCPFlagStat, error) {
	out := []model.TCPFlagStat{}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT tcp_flags, COUNT(*), COALESCE(SUM(wire_len), 0)
		FROM packets WHERE capture_id = ? AND transport = 'TCP' AND tcp_flags <> 0
		GROUP BY tcp_flags ORDER BY COUNT(*) DESC, tcp_flags ASC`, captureID)
	if err != nil {
		return out, fmt.Errorf("query tcp flags of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var flags int64
		var item model.TCPFlagStat
		if err := rows.Scan(&flags, &item.Packets, &item.Bytes); err != nil {
			return out, fmt.Errorf("scan tcp flags of capture %d: %w", captureID, err)
		}
		if flags < 0 || flags > 65535 {
			continue
		}
		item.Flags = uint16(flags)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query tcp flags of capture %d: %w", captureID, err)
	}
	return out, nil
}

// Topology builds a host graph: the busiest hosts as nodes and the largest IP-pair edges among them.
func (s *Store) Topology(ctx context.Context, captureID int64, nodesLimit, edgeLimit int) (*model.Topology, error) {
	out := &model.Topology{Nodes: []model.TopologyNode{}, Edges: []model.TopologyEdge{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	hosts, err := s.HostStats(ctx, captureID, nodesLimit)
	if err != nil {
		return out, err
	}
	out.TotalHosts = hosts.Total
	nodes := map[string]bool{}
	for _, h := range hosts.Items {
		out.Nodes = append(out.Nodes, model.TopologyNode{
			IP: h.IP, Packets: h.Packets, Bytes: h.Bytes, Kind: model.IPKind(h.IP),
			Hostname: h.Hostname, OSGuess: h.OSGuess, TTL: h.TTL,
		})
		nodes[h.IP] = true
	}
	if len(out.Nodes) == 0 || edgeLimit <= 0 {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT a, b, COUNT(*) AS packets, COALESCE(SUM(wire_len), 0) AS bytes FROM (
			SELECT CASE WHEN src_ip < dst_ip THEN src_ip ELSE dst_ip END AS a,
				CASE WHEN src_ip < dst_ip THEN dst_ip ELSE src_ip END AS b, wire_len
			FROM packets WHERE capture_id = ? AND network IN ('IPv4', 'IPv6') AND src_ip <> '' AND dst_ip <> ''
		) GROUP BY a, b ORDER BY bytes DESC, packets DESC, a ASC, b ASC`, captureID)
	if err != nil {
		return out, fmt.Errorf("query topology edges of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for len(out.Edges) < edgeLimit && rows.Next() {
		var edge model.TopologyEdge
		if err := rows.Scan(&edge.A, &edge.B, &edge.Packets, &edge.Bytes); err != nil {
			return out, fmt.Errorf("scan topology edge of capture %d: %w", captureID, err)
		}
		if edge.A == edge.B || !nodes[edge.A] || !nodes[edge.B] {
			continue
		}
		out.Edges = append(out.Edges, edge)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query topology edges of capture %d: %w", captureID, err)
	}
	return out, nil
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `go test -count=1 ./...`

Expected: PASS（全仓 Go 测试；`--- PASS` 增至 245）。

- [ ] **Step 5: 提交**

```bash
git add internal/store/stats.go internal/store/traffic.go internal/store/traffic_charts_test.go
git commit -m "feat: add traffic chart and topology queries"
```

---

### Task 3: 流量与图表 HTTP API 路由

**Files:**
- Modify: `internal/api/api.go`
- Create: `internal/api/traffic.go`
- Create: `internal/api/traffic_test.go`

**Interfaces:**
- Consumes: Task 1/2 的 store 查询与模型；既有 `pathID`、`queryInt`、`queryText`、`writeError`、`storeError`、`newTestAPI`/`call`/`decode` 测试辅助。
- Produces: 8 个 GET 路由：`/traffic/conversations`、`/traffic/endpoints`、`/traffic/services`、`/traffic/topology`、`/stats/protocol-timeline`、`/stats/lengths`、`/stats/tcp-events`、`/stats/tcp-flags`；参数默认值/范围与 400/404/405（`Allow: GET`）校验，方法表同步。

把新查询接到 HTTP 层，严格校验 kind/sort/order/family/buckets/top/limit 等参数并保持统一错误 JSON 结构。

- [ ] **Step 1: 写失败测试**

新增 API 测试使用带进度/主机事实的 5 包捕获，验证默认参数与结果形状、所有合法枚举、排序/过滤路径、参数越界 400、缺失捕获 404、非 GET 405 与 `Allow: GET`。

`internal/api/traffic_test.go`（完整文件）：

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

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

func seedTrafficAPICapture(t *testing.T, st *store.Store) (*model.Capture, time.Time) {
	t.Helper()
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "traffic.pcap", Filename: "traffic.pcap", Size: 1000, SHA256: "abc", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StartCapture(ctx, c.ID, "pcap", uint32(layers.LinkTypeEthernet), "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	row := func(seq int64, offset time.Duration, p model.Packet) store.PacketRow {
		p.Seq = seq
		at := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(at)
		p.TSNs = model.Int64(at.UnixNano())
		p.Layers = []string{"eth"}
		return store.PacketRow{Packet: p, Tree: []byte(`{"name":"frame","offset":0,"length":0}`), Raw: []byte{byte(seq)}}
	}
	rows := []store.PacketRow{
		row(1, 0, model.Packet{
			WireLen: 100, CapLen: 100, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			SrcPort: port(1234), DstPort: port(80), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			SrcMAC: "aa:aa:aa:aa:aa:aa", DstMAC: "bb:bb:bb:bb:bb:bb", TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, Service: "http",
		}),
		row(2, time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.0.2", Dst: "10.0.0.1", SrcIP: "10.0.0.2", DstIP: "10.0.0.1",
			SrcPort: port(80), DstPort: port(1234), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			SrcMAC: "bb:bb:bb:bb:bb:bb", DstMAC: "aa:aa:aa:aa:aa:aa", TCPFlags: model.TCPFlagACK,
			TCPAnomalies: model.TCPAnomalyRetransmission, Service: "http",
		}),
		row(3, 2*time.Second, model.Packet{
			WireLen: 80, CapLen: 80, Src: "10.0.0.1", Dst: "8.8.8.8", SrcIP: "10.0.0.1", DstIP: "8.8.8.8",
			SrcPort: port(53000), DstPort: port(53), Network: "IPv4", Transport: "UDP", Protocol: "DNS",
			SrcMAC: "aa:aa:aa:aa:aa:aa", DstMAC: "cc:cc:cc:cc:cc:cc", Service: "dns",
		}),
		row(4, 3*time.Second, model.Packet{
			WireLen: 120, CapLen: 120, Src: "8.8.8.8", Dst: "10.0.0.1", SrcIP: "8.8.8.8", DstIP: "10.0.0.1",
			SrcPort: port(53), DstPort: port(53000), Network: "IPv4", Transport: "UDP", Protocol: "DNS",
			SrcMAC: "cc:cc:cc:cc:cc:cc", DstMAC: "aa:aa:aa:aa:aa:aa", Service: "dns",
		}),
		row(5, 4*time.Second, model.Packet{
			WireLen: 200, CapLen: 200, Src: "2001:db8::1", Dst: "2001:db8::2", SrcIP: "2001:db8::1", DstIP: "2001:db8::2",
			SrcPort: port(443), DstPort: port(50000), Network: "IPv6", Transport: "TCP", Protocol: "TLS",
			SrcMAC: "dd:dd:dd:dd:dd:dd", DstMAC: "ee:ee:ee:ee:ee:ee", TCPFlags: model.TCPFlagSYN, Service: "tls",
		}),
	}
	first, last := ts.UnixNano(), ts.Add(4*time.Second).UnixNano()
	progress := store.CaptureProgress{
		BytesRead: 1000, PacketCount: 5, TotalBytes: 560, FirstTSNs: &first, LastTSNs: &last,
		Protocols: []model.ProtocolStat{{Name: "HTTP", Packets: 2, Bytes: 160}, {Name: "DNS", Packets: 2, Bytes: 200}, {Name: "TLS", Packets: 1, Bytes: 200}},
	}
	facts := model.BatchFacts{Hosts: []model.HostDelta{
		{IP: "10.0.0.1", Packets: 4, Bytes: 360, PacketsTx: 2, BytesTx: 180, PacketsRx: 2, BytesRx: 180, TTL: 64, FirstTSNs: ts.UnixNano(), LastTSNs: ts.Add(3 * time.Second).UnixNano()},
		{IP: "10.0.0.2", Packets: 2, Bytes: 160, PacketsTx: 1, BytesTx: 60, PacketsRx: 1, BytesRx: 100, TTL: 64, FirstTSNs: ts.UnixNano(), LastTSNs: ts.Add(time.Second).UnixNano()},
		{IP: "8.8.8.8", Packets: 2, Bytes: 200, PacketsTx: 1, BytesTx: 120, PacketsRx: 1, BytesRx: 80, TTL: 64, FirstTSNs: ts.Add(2 * time.Second).UnixNano(), LastTSNs: ts.Add(3 * time.Second).UnixNano()},
		{IP: "2001:db8::1", Packets: 1, Bytes: 200, PacketsTx: 1, BytesTx: 200, TTL: 64, FirstTSNs: ts.Add(4 * time.Second).UnixNano(), LastTSNs: ts.Add(4 * time.Second).UnixNano()},
		{IP: "2001:db8::2", Packets: 1, Bytes: 200, PacketsRx: 1, BytesRx: 200, FirstTSNs: ts.Add(4 * time.Second).UnixNano(), LastTSNs: ts.Add(4 * time.Second).UnixNano()},
	}}
	if err := st.InsertBatch(ctx, c.ID, rows, &progress, &facts); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	return c, ts
}

func TestTrafficConversationsAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c, ts := seedTrafficAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/traffic/conversations"
	get := func(query string, v any) response {
		t.Helper()
		res := call(t, h, http.MethodGet, base+query)
		if res.status != http.StatusOK {
			t.Fatalf("GET %s%s = %d %s", base, query, res.status, res.body)
		}
		decode(t, res, v)
		return res
	}

	var ipv4 model.TrafficConversations
	get("", &ipv4)
	if ipv4.Total != 2 || len(ipv4.Items) != 2 {
		t.Fatalf("default conversations = %+v", ipv4)
	}
	first := ipv4.Items[0]
	if first.A != "10.0.0.1" || first.B != "8.8.8.8" || first.APort != nil || first.BPort != nil || first.Transport != "" ||
		first.Packets != 2 || first.Bytes != 200 || first.BytesAB != 80 || first.BytesBA != 120 || first.DurationS != 1 || first.RateBps != 1600 ||
		first.FirstTS == nil || !first.FirstTS.Time.Equal(ts.Add(2*time.Second)) {
		t.Errorf("first conversation = %+v", first)
	}

	var tcp model.TrafficConversations
	get("?kind=tcp&sort=bytes&order=desc&limit=1", &tcp)
	if tcp.Total != 2 || len(tcp.Items) != 1 || tcp.Items[0].Transport != "TCP" || tcp.Items[0].APort == nil || *tcp.Items[0].APort != 443 {
		t.Errorf("tcp conversations = %+v", tcp)
	}
	for kind, wantTotal := range map[string]int64{"ipv4": 2, "ipv6": 1, "tcp": 2, "udp": 1, "eth": 3} {
		var got model.TrafficConversations
		get("?kind="+kind, &got)
		if got.Total != wantTotal {
			t.Errorf("kind=%s total = %d, want %d", kind, got.Total, wantTotal)
		}
	}
	var startAsc model.TrafficConversations
	get("?kind=ipv4&sort=start&order=asc", &startAsc)
	if len(startAsc.Items) != 2 || startAsc.Items[0].B != "10.0.0.2" {
		t.Errorf("start asc conversations = %+v", startAsc.Items)
	}
	for _, query := range []string{"?kind=bad", "?sort=bad", "?order=sideways", "?limit=0", "?limit=5001"} {
		wantError(t, call(t, h, http.MethodGet, base+query), http.StatusBadRequest, "bad_request")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/traffic/conversations"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodPost, base), http.StatusMethodNotAllowed, "method_not_allowed")
}

func TestTrafficEndpointsAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c, _ := seedTrafficAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/traffic/endpoints"
	var all model.TrafficEndpoints
	res := call(t, h, http.MethodGet, base)
	if res.status != http.StatusOK {
		t.Fatalf("endpoints = %d %s", res.status, res.body)
	}
	decode(t, res, &all)
	if all.Total != 5 || len(all.Items) != 5 || all.Items[0].IP != "10.0.0.1" || all.Items[0].Bytes != 360 || all.Items[0].PacketsTx != 2 || all.Items[0].DurationS != 3 {
		t.Errorf("endpoints = %+v", all)
	}
	var ipv6 model.TrafficEndpoints
	res = call(t, h, http.MethodGet, base+"?family=ipv6&sort=packets&order=asc")
	if res.status != http.StatusOK {
		t.Fatalf("ipv6 endpoints = %d %s", res.status, res.body)
	}
	decode(t, res, &ipv6)
	if ipv6.Total != 2 || len(ipv6.Items) != 2 {
		t.Errorf("ipv6 endpoints = %+v", ipv6)
	}
	for _, query := range []string{"?family=bad", "?sort=start", "?sort=duration", "?order=up", "?limit=0", "?limit=5001"} {
		wantError(t, call(t, h, http.MethodGet, base+query), http.StatusBadRequest, "bad_request")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/traffic/endpoints"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodPost, base), http.StatusMethodNotAllowed, "method_not_allowed")
}

func TestTrafficServicesAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c, _ := seedTrafficAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/traffic/services"
	var got struct {
		Items []model.ServiceStat `json:"items"`
	}
	res := call(t, h, http.MethodGet, base)
	if res.status != http.StatusOK {
		t.Fatalf("services = %d %s", res.status, res.body)
	}
	decode(t, res, &got)
	if len(got.Items) != 3 || got.Items[0].Transport != "UDP" || got.Items[0].Port != 53 || got.Items[0].Service != "dns" || got.Items[0].Bytes != 200 {
		t.Errorf("services = %+v", got.Items)
	}
	res = call(t, h, http.MethodGet, base+"?limit=2")
	decode(t, res, &got)
	if len(got.Items) != 2 {
		t.Errorf("limited services = %+v", got.Items)
	}
	for _, query := range []string{"?limit=0", "?limit=501"} {
		wantError(t, call(t, h, http.MethodGet, base+query), http.StatusBadRequest, "bad_request")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/traffic/services"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodPost, base), http.StatusMethodNotAllowed, "method_not_allowed")
}

func TestTrafficTopologyAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c, _ := seedTrafficAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/traffic/topology"
	var got model.Topology
	res := call(t, h, http.MethodGet, base)
	if res.status != http.StatusOK {
		t.Fatalf("topology = %d %s", res.status, res.body)
	}
	decode(t, res, &got)
	if got.TotalHosts != 5 || len(got.Nodes) != 5 || len(got.Edges) != 3 || got.Nodes[0].Kind != model.TopologyKindInternal {
		t.Errorf("topology = %+v", got)
	}
	res = call(t, h, http.MethodGet, base+"?nodes=3&edges=10")
	decode(t, res, &got)
	if got.TotalHosts != 5 || len(got.Nodes) != 3 || len(got.Edges) != 1 {
		t.Errorf("limited topology = %+v", got)
	}
	for _, query := range []string{"?nodes=0", "?nodes=201", "?edges=0", "?edges=501"} {
		wantError(t, call(t, h, http.MethodGet, base+query), http.StatusBadRequest, "bad_request")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/traffic/topology"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodPost, base), http.StatusMethodNotAllowed, "method_not_allowed")
}

func TestChartStatsAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c, ts := seedTrafficAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/stats/"

	var timeline model.ProtocolTimeline
	res := call(t, h, http.MethodGet, base+"protocol-timeline?buckets=8&top=2")
	if res.status != http.StatusOK {
		t.Fatalf("protocol timeline = %d %s", res.status, res.body)
	}
	decode(t, res, &timeline)
	if timeline.BucketCount != 9 || timeline.BucketNS != 500_000_000 || !timeline.StartTS.Time.Equal(ts) || len(timeline.Series) != 3 ||
		timeline.Series[0].Protocol != "DNS" || timeline.Series[2].Protocol != "Other" || len(timeline.Series[0].Bytes) != 9 {
		t.Errorf("protocol timeline = %+v", timeline)
	}
	for _, query := range []string{"?buckets=0", "?buckets=1001", "?top=0", "?top=17"} {
		wantError(t, call(t, h, http.MethodGet, base+"protocol-timeline"+query), http.StatusBadRequest, "bad_request")
	}

	var lengths model.LengthHistogram
	res = call(t, h, http.MethodGet, base+"lengths")
	if res.status != http.StatusOK {
		t.Fatalf("lengths = %d %s", res.status, res.body)
	}
	decode(t, res, &lengths)
	if len(lengths.Items) != 7 || lengths.Items[0].Packets != 1 || lengths.Items[1].Packets != 3 || lengths.Items[2].Packets != 1 {
		t.Errorf("lengths = %+v", lengths.Items)
	}

	var events model.TCPEvents
	res = call(t, h, http.MethodGet, base+"tcp-events?buckets=5")
	if res.status != http.StatusOK {
		t.Fatalf("tcp events = %d %s", res.status, res.body)
	}
	decode(t, res, &events)
	if events.BucketNS != 800_000_000 || len(events.Items) != 6 || events.Items[1].Retrans != 1 || events.Items[5].SYN != 1 {
		t.Errorf("tcp events = %+v", events)
	}
	for _, query := range []string{"?buckets=0", "?buckets=1001"} {
		wantError(t, call(t, h, http.MethodGet, base+"tcp-events"+query), http.StatusBadRequest, "bad_request")
	}

	var flags struct {
		Items []model.TCPFlagStat `json:"items"`
	}
	res = call(t, h, http.MethodGet, base+"tcp-flags")
	if res.status != http.StatusOK {
		t.Fatalf("tcp flags = %d %s", res.status, res.body)
	}
	decode(t, res, &flags)
	if len(flags.Items) != 3 || flags.Items[0].Flags != model.TCPFlagSYN || flags.Items[1].Flags != model.TCPFlagACK || flags.Items[2].Flags != model.TCPFlagPSH|model.TCPFlagACK {
		t.Errorf("tcp flags = %+v", flags.Items)
	}

	for _, path := range []string{"protocol-timeline", "lengths", "tcp-events", "tcp-flags"} {
		wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/stats/"+path), http.StatusNotFound, "not_found")
		wantError(t, call(t, h, http.MethodPost, base+path), http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func TestTrafficAPIMethodNotAllowedAllowHeader(t *testing.T) {
	api, st := newTestAPI(t)
	c, _ := seedTrafficAPICapture(t, st)
	h := api.Routes()
	cid := id(c.ID)
	for _, path := range []string{
		"/api/v1/captures/" + cid + "/traffic/conversations",
		"/api/v1/captures/" + cid + "/traffic/endpoints",
		"/api/v1/captures/" + cid + "/traffic/services",
		"/api/v1/captures/" + cid + "/traffic/topology",
		"/api/v1/captures/" + cid + "/stats/protocol-timeline",
		"/api/v1/captures/" + cid + "/stats/lengths",
		"/api/v1/captures/" + cid + "/stats/tcp-events",
		"/api/v1/captures/" + cid + "/stats/tcp-flags",
	} {
		res := call(t, h, http.MethodDelete, path)
		wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
		if allow := res.header.Get("Allow"); allow != "GET" {
			t.Errorf("%s Allow = %q, want GET", path, allow)
		}
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/api -run 'TestTraffic|TestChartStats'`

Expected: FAIL（路由未注册，测试收到 404 而非 200/400/405）。

- [ ] **Step 3: 写实现**

新增 `internal/api/traffic.go` 的 8 个处理函数，全部在调用 store 前完成参数校验；`api.go` 注册路由并写入 405 方法表。

`internal/api/traffic.go`（完整文件）：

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

	"github.com/sre-zone/acapa/internal/model"
)

func (a *API) trafficConversations(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	rawKind := strings.ToLower(queryText(r, "kind"))
	if rawKind == "" {
		rawKind = string(model.ConversationKindIPv4)
	}
	kind := model.ConversationKind(rawKind)
	if !kind.Valid() {
		writeError(w, r, badRequest("invalid kind %q: want ipv4, ipv6, tcp, udp or eth", rawKind))
		return
	}
	sortRaw := strings.ToLower(queryText(r, "sort"))
	if sortRaw == "" {
		sortRaw = string(model.TrafficSortBytes)
	}
	sort := model.TrafficSort(sortRaw)
	if !sort.Valid() {
		writeError(w, r, badRequest("invalid sort %q: want bytes, packets, start or duration", sortRaw))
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
	limit, apiErr := queryInt(r, "limit", 200, 1, 5000)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.TrafficConversations(r.Context(), captureID, kind, sort, desc, limit)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) trafficEndpoints(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	rawFamily := strings.ToLower(queryText(r, "family"))
	if rawFamily == "" {
		rawFamily = string(model.EndpointFamilyAll)
	}
	family := model.EndpointFamily(rawFamily)
	if !family.Valid() {
		writeError(w, r, badRequest("invalid family %q: want all, ipv4 or ipv6", rawFamily))
		return
	}
	sortRaw := strings.ToLower(queryText(r, "sort"))
	if sortRaw == "" {
		sortRaw = string(model.TrafficSortBytes)
	}
	sort := model.TrafficSort(sortRaw)
	if sort != model.TrafficSortBytes && sort != model.TrafficSortPackets {
		writeError(w, r, badRequest("invalid sort %q: want bytes or packets", sortRaw))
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
	limit, apiErr := queryInt(r, "limit", 500, 1, 5000)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.TrafficEndpoints(r.Context(), captureID, family, sort, desc, limit)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) trafficServices(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	limit, apiErr := queryInt(r, "limit", 20, 1, 500)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	items, err := a.store.ServiceStats(r.Context(), captureID, limit)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) trafficTopology(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	nodes, apiErr := queryInt(r, "nodes", 50, 1, 200)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	edges, apiErr := queryInt(r, "edges", 100, 1, 500)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.Topology(r.Context(), captureID, nodes, edges)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) protocolTimelineStats(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	buckets, apiErr := queryInt(r, "buckets", 120, 1, 1000)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	top, apiErr := queryInt(r, "top", 8, 1, 16)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.ProtocolTimeline(r.Context(), captureID, buckets, top)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) lengthStats(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.LengthHistogram(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) tcpEventsStats(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	buckets, apiErr := queryInt(r, "buckets", 120, 1, 1000)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.TCPEvents(r.Context(), captureID, buckets)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) tcpFlagsStats(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	items, err := a.store.TCPFlagStats(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}
```

`internal/api/api.go`（整文件替换）：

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
	mux.HandleFunc("GET /api/v1/captures/{id}/hosts", a.hostStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/hosts/arp", a.hostARP)
	mux.HandleFunc("GET /api/v1/captures/{id}/hosts/dhcp", a.hostDHCP)

	// Without a method-less twin, a wrong-method request would fall through to the catch-all 404.
	for path, allow := range map[string]string{
		"/api/v1/health":                                "GET",
		"/api/v1/captures":                              "GET, POST",
		"/api/v1/captures/{id}":                         "GET, DELETE",
		"/api/v1/captures/{id}/packets":                 "GET",
		"/api/v1/captures/{id}/packets/export":          "GET",
		"/api/v1/packets/{id}":                          "GET",
		"/api/v1/captures/{id}/stats/protocols":         "GET",
		"/api/v1/captures/{id}/stats/endpoints":         "GET",
		"/api/v1/captures/{id}/stats/conversations":     "GET",
		"/api/v1/captures/{id}/stats/timeline":          "GET",
		"/api/v1/captures/{id}/stats/protocol-timeline": "GET",
		"/api/v1/captures/{id}/stats/lengths":           "GET",
		"/api/v1/captures/{id}/stats/tcp-events":        "GET",
		"/api/v1/captures/{id}/stats/tcp-flags":         "GET",
		"/api/v1/captures/{id}/stats/layers":            "GET",
		"/api/v1/captures/{id}/traffic/conversations":   "GET",
		"/api/v1/captures/{id}/traffic/endpoints":       "GET",
		"/api/v1/captures/{id}/traffic/services":        "GET",
		"/api/v1/captures/{id}/traffic/topology":        "GET",
		"/api/v1/captures/{id}/hosts":                   "GET",
		"/api/v1/captures/{id}/hosts/arp":               "GET",
		"/api/v1/captures/{id}/hosts/dhcp":              "GET",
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

Run: `go test -count=1 ./...`

Expected: PASS（全仓 Go 测试；`--- PASS` 增至 251）。

- [ ] **Step 5: 提交**

```bash
git add internal/api/api.go internal/api/traffic.go internal/api/traffic_test.go
git commit -m "feat: expose traffic and chart HTTP endpoints"
```

---

### Task 4: 前端流量类型、API 客户端与纯函数辅助

**Files:**
- Modify: `web/src/api/types.ts`
- Create: `web/src/api/traffic.ts`
- Modify: `web/src/lib/filters.ts`
- Modify: `web/src/lib/filters.test.ts`
- Modify: `web/src/lib/time.ts`
- Modify: `web/src/lib/time.test.ts`
- Create: `web/src/lib/layers.ts`
- Create: `web/src/lib/layers.test.ts`
- Create: `web/src/lib/tcp.ts`
- Create: `web/src/lib/tcp.test.ts`
- Create: `web/src/lib/traffic.ts`
- Create: `web/src/lib/traffic.test.ts`

**Interfaces:**
- Consumes: 既有 `apiGet`、`PacketQuery` 序列化/API/导出参数与 `rfc3339ToNs`。
- Produces: 流量/图表/拓扑 TS 类型；`api/traffic.ts` 的 8 个请求函数与 `ConversationKind/TrafficSort/EndpointFamily/TrafficOrder`；`PacketQuery` 新增 `from`/`to`（合法 RFC3339 保留、非法丢弃、序列化与 API/导出参数携带）；`nsToRfc3339`；`layers.ts`（`buildLayerTree`）、`tcp.ts`（`formatTCPFlags`/`tcpFlagNames`）、`traffic.ts`（`conversationFilter`/`endpointFilter`/`portFilter`）。

先补前端数据层与可单测的纯函数，为后续页面和验收提供稳定接口。

- [ ] **Step 1: 写失败测试**

更新 filters/time 测试覆盖 `from`/`to` 解析、丢弃非法值、API/导出携带与 `nsToRfc3339`；新增 layers/tcp/traffic 辅助测试（树构建、标志格式化、点击行过滤表达式）。RED 时新模块与导出尚不存在。

`web/src/lib/filters.test.ts`（整文件替换）：

```ts
import { describe, expect, it } from 'vitest';
import { DEFAULT_PAGE_SIZE, defaultPacketQuery, parsePacketQuery, serializePacketQuery, toApiParams, toExportParams } from './filters';

describe('parsePacketQuery', () => {
  it('returns defaults for an empty query string', () => {
    expect(parsePacketQuery('')).toEqual(defaultPacketQuery());
  });

  it('parses filters, paging and selected packet', () => {
    const parsed = parsePacketQuery(
      'protocols=TCP,DNS,TCP&ip=10.0.0.1&port=80&q=GET&filter=tcp.port%3D%3D80&from=2026-07-29T11%3A58%3A42Z&to=2026-07-29T11%3A59%3A22.5Z&sort=length&order=desc&page=3&page_size=500&packet=42',
    );
    expect(parsed).toEqual({
      protocols: ['TCP', 'DNS'],
      ip: '10.0.0.1',
      port: '80',
      q: 'GET',
      filter: 'tcp.port==80',
      from: '2026-07-29T11:58:42Z',
      to: '2026-07-29T11:59:22.5Z',
      sort: 'length',
      order: 'desc',
      page: 3,
      pageSize: 500,
      packetId: 42,
    });
  });

  it('falls back on invalid paging and ignores empty protocols', () => {
    const parsed = parsePacketQuery('protocols=,%20,&page=0&page_size=77&packet=-1');
    expect(parsed.protocols).toEqual([]);
    expect(parsed.page).toBe(1);
    expect(parsed.pageSize).toBe(DEFAULT_PAGE_SIZE);
    expect(parsed.packetId).toBeNull();
    expect(parsePacketQuery('page=abc&page_size=abc&packet=abc').page).toBe(1);
    expect(parsePacketQuery('page_size=1000').pageSize).toBe(1000);
  });

  it('falls back on malformed or out-of-range port and page bounds', () => {
    expect(parsePacketQuery('port=abc').port).toBe('');
    expect(parsePacketQuery('port=70000').port).toBe('');
    expect(parsePacketQuery('port=65535').port).toBe('65535');
    expect(parsePacketQuery('port=0').port).toBe('0');

    expect(parsePacketQuery('page=1073741825').page).toBe(1);
    expect(parsePacketQuery('page=99999999999').page).toBe(1);
    expect(parsePacketQuery('page=1e3').page).toBe(1);
    expect(parsePacketQuery('page=0x10').page).toBe(1);
    expect(parsePacketQuery('page=1073741824').page).toBe(1073741824);

    expect(parsePacketQuery('page_size=1e3').pageSize).toBe(DEFAULT_PAGE_SIZE);
  });

  it('falls back on invalid filter sort and order without dropping the filter', () => {
    const parsed = parsePacketQuery('filter=%20tcp%20%26%26%20udp%20&sort=bogus&order=sideways');
    expect(parsed.filter).toBe('tcp && udp');
    expect(parsed.sort).toBe('seq');
    expect(parsed.order).toBe('asc');
    expect(parsePacketQuery('sort=src_port&order=asc').sort).toBe('src_port');
    expect(parsePacketQuery('sort=dst_port&order=desc').order).toBe('desc');
  });

  it('keeps valid from/to timestamps and drops malformed ones', () => {
    const parsed = parsePacketQuery('from=2026-07-29T11%3A58%3A42Z&to=yesterday');
    expect(parsed.from).toBe('2026-07-29T11:58:42Z');
    expect(parsed.to).toBe('');
    const bad = parsePacketQuery('from=not-a-time&to=2026-07-29T11%3A58%3A42');
    expect(bad.from).toBe('');
    expect(bad.to).toBe('');
  });
});

describe('serializePacketQuery', () => {
  it('omits defaults and round-trips non-default state', () => {
    expect(serializePacketQuery(defaultPacketQuery())).toBe('');
    const query = {
      protocols: ['DNS', 'TCP'],
      ip: '10.0.0.1',
      port: '53',
      q: 'query',
      filter: 'dns && tcp.port==53',
      from: '2026-07-29T11:58:42Z',
      to: '2026-07-29T11:59:42Z',
      sort: 'protocol' as const,
      order: 'desc' as const,
      page: 2,
      pageSize: 50,
      packetId: 9,
    };
    const encoded = serializePacketQuery(query);
    expect(encoded).not.toContain('page=1');
    expect(parsePacketQuery(`?${encoded}`)).toEqual(query);
  });
});

describe('toApiParams', () => {
  it('maps filters to the API query names and always includes paging', () => {
    const params = toApiParams({
      protocols: ['DNS', 'HTTP'],
      ip: '10.0.0.1',
      port: '80',
      q: 'GET',
      filter: 'dns || http',
      from: '2026-07-29T11:58:42Z',
      to: '2026-07-29T11:59:42Z',
      sort: 'length',
      order: 'desc',
      page: 2,
      pageSize: 200,
      packetId: 5,
    });
    expect(params.get('protocol')).toBe('DNS,HTTP');
    expect(params.get('ip')).toBe('10.0.0.1');
    expect(params.get('port')).toBe('80');
    expect(params.get('q')).toBe('GET');
    expect(params.get('filter')).toBe('dns || http');
    expect(params.get('from')).toBe('2026-07-29T11:58:42Z');
    expect(params.get('to')).toBe('2026-07-29T11:59:42Z');
    expect(params.get('sort')).toBe('length');
    expect(params.get('order')).toBe('desc');
    expect(params.get('page')).toBe('2');
    expect(params.get('page_size')).toBe('200');
    expect(params.has('packet')).toBe(false);

    const empty = toApiParams(defaultPacketQuery());
    expect(empty.has('protocol')).toBe(false);
    expect(empty.has('filter')).toBe(false);
    expect(empty.has('from')).toBe(false);
    expect(empty.has('to')).toBe(false);
    expect(empty.has('sort')).toBe(false);
    expect(empty.has('order')).toBe(false);
    expect(empty.get('page')).toBe('1');
    expect(empty.get('page_size')).toBe('100');
  });
});

describe('toExportParams', () => {
  it('keeps filters and drops paging, selection and sorting', () => {
    const params = toExportParams({
      protocols: ['TCP'],
      ip: '10.0.0.1',
      port: '443',
      q: 'GET',
      filter: 'tls.handshake',
      from: '2026-07-29T11:58:42Z',
      to: '2026-07-29T11:59:42Z',
      sort: 'length',
      order: 'desc',
      page: 3,
      pageSize: 50,
      packetId: 7,
    });
    expect(params.get('protocol')).toBe('TCP');
    expect(params.get('ip')).toBe('10.0.0.1');
    expect(params.get('port')).toBe('443');
    expect(params.get('q')).toBe('GET');
    expect(params.get('filter')).toBe('tls.handshake');
    expect(params.get('from')).toBe('2026-07-29T11:58:42Z');
    expect(params.get('to')).toBe('2026-07-29T11:59:42Z');
    for (const key of ['sort', 'order', 'page', 'page_size', 'packet']) {
      expect(params.has(key)).toBe(false);
    }
    expect(toExportParams(defaultPacketQuery()).toString()).toBe('');
  });
});
```

`web/src/lib/time.test.ts`（整文件替换）：

```ts
import { describe, expect, it } from 'vitest';
import { formatAbsoluteNs, formatAxisTime, formatLocalDateTime, formatRelativeNs, nsToRfc3339, rfc3339ToNs } from './time';

function pad(value: number, width: number): string {
  return String(value).padStart(width, '0');
}

describe('rfc3339ToNs', () => {
  it('parses UTC timestamps with nanoseconds', () => {
    const ns = rfc3339ToNs('2026-07-29T11:58:42.123456789Z');
    expect(ns).toBe(BigInt(Date.UTC(2026, 6, 29, 11, 58, 42)) * 1_000_000n + 123_456_789n);
  });

  it('handles a timezone offset and missing fraction', () => {
    const utc = rfc3339ToNs('2026-07-29T11:58:42Z');
    const shifted = rfc3339ToNs('2026-07-29T19:58:42+08:00');
    expect(shifted).toBe(utc);
  });

  it('rejects malformed timestamps', () => {
    expect(() => rfc3339ToNs('not a time')).toThrow();
  });
});

describe('formatRelativeNs', () => {
  it('shows seconds with six decimals relative to the base', () => {
    const base = 1_000_000_000_000n;
    expect(formatRelativeNs(base, base)).toBe('0.000000');
    expect(formatRelativeNs(base + 1_500_000_123n, base)).toBe('1.500000');
    expect(formatRelativeNs(base - 1_000n, base)).toBe('-0.000001');
  });
});

describe('formatAbsoluteNs', () => {
  it('renders local time with microseconds', () => {
    const ns = BigInt(Date.UTC(2026, 6, 29, 11, 58, 42, 123)) * 1_000_000n + 456_789n;
    const date = new Date(Number(ns / 1_000_000n));
    const expected = `${date.getFullYear()}-${pad(date.getMonth() + 1, 2)}-${pad(date.getDate(), 2)} ${pad(date.getHours(), 2)}:${pad(date.getMinutes(), 2)}:${pad(date.getSeconds(), 2)}.123456`;
    expect(formatAbsoluteNs(ns)).toBe(expected);
  });
});

describe('formatLocalDateTime and formatAxisTime', () => {
  it('formats an ISO timestamp in local time without fractions', () => {
    const iso = '2026-07-29T11:58:42Z';
    const date = new Date(iso);
    const expected = `${date.getFullYear()}-${pad(date.getMonth() + 1, 2)}-${pad(date.getDate(), 2)} ${pad(date.getHours(), 2)}:${pad(date.getMinutes(), 2)}:${pad(date.getSeconds(), 2)}`;
    expect(formatLocalDateTime(iso)).toBe(expected);
  });

  it('returns the input when the timestamp is invalid', () => {
    expect(formatLocalDateTime('bad')).toBe('bad');
  });

  it('formats axis ticks as local HH:mm:ss', () => {
    const text = formatAxisTime(rfc3339ToNs('2026-07-29T11:58:42Z'));
    expect(text).toMatch(/^\d{2}:\d{2}:\d{2}$/);
  });

  it('handles pre-epoch timestamps with a non-negative fraction', () => {
    const ns = rfc3339ToNs('1969-12-31T23:59:59.5Z');
    const date = new Date(Number(ns / 1_000_000n));
    const expected = `${date.getFullYear()}-${pad(date.getMonth() + 1, 2)}-${pad(date.getDate(), 2)} ${pad(date.getHours(), 2)}:${pad(date.getMinutes(), 2)}:${pad(date.getSeconds(), 2)}.500000`;
    const formatted = formatAbsoluteNs(ns);
    expect(formatted).toBe(expected);
    expect(formatted.endsWith('.500000')).toBe(true);
    expect(formatAxisTime(ns)).toBe(
      `${pad(date.getHours(), 2)}:${pad(date.getMinutes(), 2)}:${pad(date.getSeconds(), 2)}`,
    );
  });
});

describe('nsToRfc3339', () => {
  it('round-trips UTC nanosecond timestamps and trims trailing zeros', () => {
    expect(nsToRfc3339(rfc3339ToNs('2026-07-29T11:58:42.123456789Z'))).toBe('2026-07-29T11:58:42.123456789Z');
    expect(nsToRfc3339(rfc3339ToNs('2026-07-29T11:58:42Z'))).toBe('2026-07-29T11:58:42Z');
    expect(nsToRfc3339(rfc3339ToNs('2026-07-29T11:58:42.5Z'))).toBe('2026-07-29T11:58:42.5Z');
  });
});
```

`web/src/lib/layers.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import { buildLayerTree } from './layers';

describe('buildLayerTree', () => {
  it('builds parent paths and sorts each level by packets then name', () => {
    const roots = buildLayerTree([
      { parent: '', layer: 'eth', packets: 10, bytes: 1000 },
      { parent: 'eth', layer: 'ipv4', packets: 8, bytes: 800 },
      { parent: 'eth/ipv4', layer: 'tcp', packets: 5, bytes: 500 },
      { parent: 'eth', layer: 'arp', packets: 2, bytes: 200 },
      { parent: 'eth/ipv4/tcp', layer: 'http', packets: 3, bytes: 300 },
      { parent: 'missing', layer: 'orphan', packets: 1, bytes: 10 },
    ]);
    expect(roots.map((node) => node.layer)).toEqual(['eth', 'orphan']);
    expect(roots[0].path).toBe('eth');
    expect(roots[0].children.map((node) => node.layer)).toEqual(['ipv4', 'arp']);
    expect(roots[0].children[0].path).toBe('eth/ipv4');
    expect(roots[0].children[0].children[0].children[0]).toMatchObject({
      layer: 'http',
      path: 'eth/ipv4/tcp/http',
      packets: 3,
      bytes: 300,
    });
    expect(roots[1]).toMatchObject({ layer: 'orphan', children: [] });
  });

  it('returns an empty array for no layers', () => {
    expect(buildLayerTree([])).toEqual([]);
  });
});
```

`web/src/lib/tcp.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import { formatTCPFlags, tcpFlagNames } from './tcp';

describe('TCP flag formatting', () => {
  it('lists set flag names in wire order', () => {
    expect(tcpFlagNames(0)).toEqual([]);
    expect(formatTCPFlags(0)).toBe('—');
    expect(formatTCPFlags(2)).toBe('SYN');
    expect(formatTCPFlags(18)).toBe('SYN, ACK');
    expect(formatTCPFlags(24)).toBe('PSH, ACK');
    expect(formatTCPFlags(511)).toBe('FIN, SYN, RST, PSH, ACK, URG, ECE, CWR, NS');
  });
});
```

`web/src/lib/traffic.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import type { TrafficConversation } from '../api/types';
import { conversationFilter, endpointFilter, portFilter } from './traffic';

const base: TrafficConversation = {
  a: '10.0.0.1',
  b: '8.8.8.8',
  a_port: 1234,
  b_port: 80,
  transport: 'TCP',
  packets: 2,
  bytes: 200,
  packets_ab: 1,
  bytes_ab: 80,
  packets_ba: 1,
  bytes_ba: 120,
  first_ts: '2026-07-29T11:58:44Z',
  last_ts: '2026-07-29T11:58:45Z',
  duration_s: 1,
  rate_bps: 1600,
};

describe('traffic filter expressions', () => {
  it('builds IP pair filters', () => {
    expect(conversationFilter('ipv4', base)).toBe('ip.addr==10.0.0.1 && ip.addr==8.8.8.8');
    expect(conversationFilter('ipv6', base)).toBe('ip.addr==10.0.0.1 && ip.addr==8.8.8.8');
  });

  it('adds transport and unique ports for TCP/UDP conversations', () => {
    expect(conversationFilter('tcp', base)).toBe(
      'tcp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8 && tcp.port==1234 && tcp.port==80',
    );
    expect(conversationFilter('udp', base)).toBe(
      'udp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8 && udp.port==1234 && udp.port==80',
    );
    expect(conversationFilter('tcp', { ...base, a_port: 80, b_port: 80 })).toBe(
      'tcp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8 && tcp.port==80',
    );
    expect(conversationFilter('tcp', { ...base, a_port: null, b_port: null })).toBe(
      'tcp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8',
    );
  });

  it('builds Ethernet, endpoint and port filters', () => {
    expect(conversationFilter('eth', { ...base, a: 'aa:aa:aa:aa:aa:aa', b: 'bb:bb:bb:bb:bb:bb' })).toBe(
      'eth.addr==aa:aa:aa:aa:aa:aa && eth.addr==bb:bb:bb:bb:bb:bb',
    );
    expect(endpointFilter('10.0.0.1')).toBe('ip.addr==10.0.0.1');
    expect(portFilter('TCP', 443)).toBe('tcp && tcp.port==443');
    expect(portFilter('UDP', 53)).toBe('udp && udp.port==53');
  });
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm test`

Expected: FAIL（找不到 `api/traffic`、`lib/layers`、`lib/tcp`、`lib/traffic` 等模块与 `nsToRfc3339`）。

- [ ] **Step 3: 写实现**

扩展 `api/types.ts` 与新增 `api/traffic.ts`；`filters.ts` 用 `rfc3339ToNs` 校验时间范围并加入序列化/导出；`time.ts` 增加 `nsToRfc3339`；新增三个纯函数模块。

`web/src/api/types.ts`（整文件替换）：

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
  start_ts: string;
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
  start_ts: string;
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
```

`web/src/api/traffic.ts`（完整文件）：

```ts
import { apiGet } from './client';
import type {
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
```

`web/src/lib/filters.ts`（整文件替换）：

```ts
import { rfc3339ToNs } from './time';

export const PAGE_SIZES = [50, 100, 200, 500, 1000];
export const DEFAULT_PAGE_SIZE = 100;

export type PacketSort = 'seq' | 'time' | 'length' | 'protocol' | 'src' | 'dst' | 'src_port' | 'dst_port';
export type PacketOrder = 'asc' | 'desc';

export const PACKET_SORTS: PacketSort[] = ['seq', 'time', 'length', 'protocol', 'src', 'dst', 'src_port', 'dst_port'];

export interface PacketQuery {
  protocols: string[];
  ip: string;
  port: string;
  q: string;
  filter: string;
  from: string;
  to: string;
  sort: PacketSort;
  order: PacketOrder;
  page: number;
  pageSize: number;
  packetId: number | null;
}

export function defaultPacketQuery(): PacketQuery {
  return {
    protocols: [],
    ip: '',
    port: '',
    q: '',
    filter: '',
    from: '',
    to: '',
    sort: 'seq',
    order: 'asc',
    page: 1,
    pageSize: DEFAULT_PAGE_SIZE,
    packetId: null,
  };
}

const MAX_PAGE = 1 << 30;
const MAX_PORT = 65535;

function timestampOrEmpty(value: string | null): string {
  const raw = (value ?? '').trim();
  if (!raw) return '';
  try {
    rfc3339ToNs(raw);
    return raw;
  } catch {
    return '';
  }
}

function positiveInt(value: string | null, fallback: number, max = Number.MAX_SAFE_INTEGER): number {
  if (!value || !/^\d+$/.test(value)) return fallback;
  const n = Number(value);
  if (!Number.isSafeInteger(n) || n < 1 || n > max) return fallback;
  return n;
}

export function parsePacketQuery(search: string): PacketQuery {
  const params = new URLSearchParams(search);
  const protocols = (params.get('protocols') ?? '')
    .split(',')
    .map((item) => item.trim())
    .filter((item, index, all) => item.length > 0 && all.indexOf(item) === index);
  const pageSizeRaw = positiveInt(params.get('page_size'), DEFAULT_PAGE_SIZE);
  const pageSize = PAGE_SIZES.includes(pageSizeRaw) ? pageSizeRaw : DEFAULT_PAGE_SIZE;
  const packetRaw = positiveInt(params.get('packet'), 0);
  const portRaw = (params.get('port') ?? '').trim();
  const port = /^\d+$/.test(portRaw) && Number(portRaw) <= MAX_PORT ? portRaw : '';
  const sortRaw = (params.get('sort') ?? '').trim();
  const sort = PACKET_SORTS.includes(sortRaw as PacketSort) ? (sortRaw as PacketSort) : 'seq';
  const order = params.get('order') === 'desc' ? 'desc' : 'asc';
  return {
    protocols,
    ip: (params.get('ip') ?? '').trim(),
    port,
    q: (params.get('q') ?? '').trim(),
    filter: (params.get('filter') ?? '').trim(),
    from: timestampOrEmpty(params.get('from')),
    to: timestampOrEmpty(params.get('to')),
    sort,
    order,
    page: positiveInt(params.get('page'), 1, MAX_PAGE),
    pageSize,
    packetId: packetRaw > 0 ? packetRaw : null,
  };
}

export function serializePacketQuery(query: PacketQuery): string {
  const params = new URLSearchParams();
  if (query.protocols.length > 0) params.set('protocols', query.protocols.join(','));
  if (query.ip) params.set('ip', query.ip);
  if (query.port) params.set('port', query.port);
  if (query.q) params.set('q', query.q);
  if (query.filter) params.set('filter', query.filter);
  if (query.from) params.set('from', query.from);
  if (query.to) params.set('to', query.to);
  if (query.sort !== 'seq') params.set('sort', query.sort);
  if (query.order !== 'asc') params.set('order', query.order);
  if (query.page > 1) params.set('page', String(query.page));
  if (query.pageSize !== DEFAULT_PAGE_SIZE) params.set('page_size', String(query.pageSize));
  if (query.packetId !== null) params.set('packet', String(query.packetId));
  return params.toString();
}

function appendFilterParams(params: URLSearchParams, query: PacketQuery): void {
  if (query.protocols.length > 0) params.set('protocol', query.protocols.join(','));
  if (query.ip) params.set('ip', query.ip);
  if (query.port) params.set('port', query.port);
  if (query.q) params.set('q', query.q);
  if (query.filter) params.set('filter', query.filter);
  if (query.from) params.set('from', query.from);
  if (query.to) params.set('to', query.to);
}

export function toApiParams(query: PacketQuery): URLSearchParams {
  const params = new URLSearchParams();
  appendFilterParams(params, query);
  if (query.sort !== 'seq') params.set('sort', query.sort);
  if (query.order !== 'asc') params.set('order', query.order);
  params.set('page', String(query.page));
  params.set('page_size', String(query.pageSize));
  return params;
}

export function toExportParams(query: PacketQuery): URLSearchParams {
  const params = new URLSearchParams();
  appendFilterParams(params, query);
  return params;
}
```

`web/src/lib/time.ts`（整文件替换）：

```ts
function pad(value: number, width: number): string {
  return String(value).padStart(width, '0');
}

const RFC3339_NANO = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?:Z|[+-]\d{2}:\d{2})$/;

export function rfc3339ToNs(text: string): bigint {
  const match = RFC3339_NANO.exec(text);
  if (!match) throw new Error(`invalid timestamp ${text}`);
  const [, y, mo, d, h, mi, s, frac = ''] = match;
  const ms = Date.UTC(Number(y), Number(mo) - 1, Number(d), Number(h), Number(mi), Number(s));
  const offset = /[+-]\d{2}:\d{2}$/.test(text) ? parseOffsetMs(text.slice(-6)) : 0;
  const nanos = BigInt(frac.padEnd(9, '0'));
  return BigInt(ms - offset) * 1_000_000n + nanos;
}

function parseOffsetMs(zone: string): number {
  const sign = zone.startsWith('-') ? -1 : 1;
  const hours = Number(zone.slice(1, 3));
  const minutes = Number(zone.slice(4, 6));
  return sign * (hours * 60 + minutes) * 60 * 1000;
}

export function formatRelativeNs(ns: bigint, baseNs: bigint): string {
  const diff = ns - baseNs;
  const sign = diff < 0n ? '-' : '';
  const abs = diff < 0n ? -diff : diff;
  const seconds = abs / 1_000_000_000n;
  const frac = abs % 1_000_000_000n;
  return `${sign}${seconds}.${pad(Number(frac / 1_000n), 6)}`;
}

function divModNs(ns: bigint): { sec: bigint; frac: bigint } {
  let sec = ns / 1_000_000_000n;
  let frac = ns % 1_000_000_000n;
  if (frac < 0n) {
    frac += 1_000_000_000n;
    sec -= 1n;
  }
  return { sec, frac };
}

export function formatAbsoluteNs(ns: bigint): string {
  const { sec, frac } = divModNs(ns);
  const date = new Date(Number(sec) * 1000 + Number(frac / 1_000_000n));
  const micros = Number(frac / 1_000n);
  return `${date.getFullYear()}-${pad(date.getMonth() + 1, 2)}-${pad(date.getDate(), 2)} ${pad(date.getHours(), 2)}:${pad(date.getMinutes(), 2)}:${pad(date.getSeconds(), 2)}.${pad(micros, 6)}`;
}

export function formatLocalDateTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return `${date.getFullYear()}-${pad(date.getMonth() + 1, 2)}-${pad(date.getDate(), 2)} ${pad(date.getHours(), 2)}:${pad(date.getMinutes(), 2)}:${pad(date.getSeconds(), 2)}`;
}

export function formatAxisTime(ns: bigint): string {
  const { sec, frac } = divModNs(ns);
  const date = new Date(Number(sec) * 1000 + Number(frac / 1_000_000n));
  return `${pad(date.getHours(), 2)}:${pad(date.getMinutes(), 2)}:${pad(date.getSeconds(), 2)}`;
}

export function nsToRfc3339(ns: bigint): string {
  const { sec, frac } = divModNs(ns);
  const date = new Date(Number(sec) * 1000);
  const datePart = `${pad(date.getUTCFullYear(), 4)}-${pad(date.getUTCMonth() + 1, 2)}-${pad(date.getUTCDate(), 2)}`;
  const timePart = `${pad(date.getUTCHours(), 2)}:${pad(date.getUTCMinutes(), 2)}:${pad(date.getUTCSeconds(), 2)}`;
  const fraction = pad(Number(frac), 9).replace(/0+$/, '');
  return `${datePart}T${timePart}${fraction ? `.${fraction}` : ''}Z`;
}
```

`web/src/lib/layers.ts`（完整文件）：

```ts
import type { LayerStat } from '../api/types';

export interface LayerNode {
  key: string;
  layer: string;
  path: string;
  packets: number;
  bytes: number;
  children: LayerNode[];
}

export function buildLayerTree(items: LayerStat[]): LayerNode[] {
  const nodes = new Map<string, LayerNode>();
  for (const item of items) {
    const path = item.parent ? `${item.parent}/${item.layer}` : item.layer;
    nodes.set(path, {
      key: path,
      layer: item.layer,
      path,
      packets: item.packets,
      bytes: item.bytes,
      children: [],
    });
  }
  const roots: LayerNode[] = [];
  for (const node of nodes.values()) {
    const slash = node.path.lastIndexOf('/');
    const parentKey = slash >= 0 ? node.path.slice(0, slash) : '';
    const parent = parentKey ? nodes.get(parentKey) : undefined;
    if (parent) parent.children.push(node);
    else roots.push(node);
  }
  const sortLevel = (list: LayerNode[]) => {
    list.sort((a, b) => b.packets - a.packets || a.layer.localeCompare(b.layer));
    for (const node of list) sortLevel(node.children);
  };
  sortLevel(roots);
  return roots;
}
```

`web/src/lib/tcp.ts`（完整文件）：

```ts
const FLAG_BITS: Array<[number, string]> = [
  [1, 'FIN'],
  [2, 'SYN'],
  [4, 'RST'],
  [8, 'PSH'],
  [16, 'ACK'],
  [32, 'URG'],
  [64, 'ECE'],
  [128, 'CWR'],
  [256, 'NS'],
];

export function tcpFlagNames(mask: number): string[] {
  return FLAG_BITS.filter(([bit]) => (mask & bit) !== 0).map(([, name]) => name);
}

export function formatTCPFlags(mask: number): string {
  const names = tcpFlagNames(mask);
  return names.length > 0 ? names.join(', ') : '—';
}
```

`web/src/lib/traffic.ts`（完整文件）：

```ts
import type { TrafficConversation } from '../api/types';

export type ConversationFilterKind = 'ipv4' | 'ipv6' | 'tcp' | 'udp' | 'eth';

export function conversationFilter(kind: ConversationFilterKind, item: TrafficConversation): string {
  if (kind === 'eth') {
    return `eth.addr==${item.a} && eth.addr==${item.b}`;
  }
  if (kind === 'tcp' || kind === 'udp') {
    const parts = [kind, `ip.addr==${item.a}`, `ip.addr==${item.b}`];
    const ports = new Set<number>();
    if (item.a_port !== null) ports.add(item.a_port);
    if (item.b_port !== null) ports.add(item.b_port);
    for (const port of ports) parts.push(`${kind}.port==${port}`);
    return parts.join(' && ');
  }
  return `ip.addr==${item.a} && ip.addr==${item.b}`;
}

export function endpointFilter(ip: string): string {
  return `ip.addr==${ip}`;
}

export function portFilter(transport: string, port: number): string {
  const proto = transport.toLowerCase();
  return `${proto} && ${proto}.port==${port}`;
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test`

Expected: PASS（TypeScript 无错误；Vitest 10 个文件 47 个测试通过）。

- [ ] **Step 5: 提交**

```bash
git add web/src/api/types.ts web/src/api/traffic.ts web/src/lib/filters.ts web/src/lib/filters.test.ts web/src/lib/time.ts web/src/lib/time.test.ts web/src/lib/layers.ts web/src/lib/layers.test.ts web/src/lib/tcp.ts web/src/lib/tcp.test.ts web/src/lib/traffic.ts web/src/lib/traffic.test.ts
git commit -m "feat: add traffic web API client and helpers"
```

---

### Task 5: 工作区侧栏、协议分层页与会话/端点页

**Files:**
- Modify: `web/src/api/stats.ts`
- Modify: `web/src/App.tsx`
- Modify: `web/src/lib/layers.ts`
- Modify: `web/src/lib/layers.test.ts`
- Create: `web/src/pages/workspace/Layers/index.tsx`
- Create: `web/src/pages/workspace/Conversations/index.tsx`
- Modify: `web/src/pages/workspace/index.tsx`
- Modify: `web/src/styles/global.css`

**Interfaces:**
- Consumes: Task 3 的 API 与 Task 4 的类型/客户端/辅助；既有 Overview/Packets 子路由与 `.workspace-view-switch` 验收选择器。
- Produces: `flattenLayerTree`；`getLayerStats`；工作区左侧导航（概况/流量，含协议分层与会话/端点，保留 `.workspace-view-switch` 类）并失效 `['traffic']`；`/layers` 与 `/conversations` 路由与页面：分层树表、八个 Tab 的会话/端点/服务端口表、服务端排序与行点击跳转数据包页带过滤表达式。

搭起 PacketLens 风格的工作区导航与两个流量页面。导航在捕获进入终态时刷新流量查询（`["stats"]` 已覆盖图表与分层）。

- [ ] **Step 1: 写失败测试**

`layers.test.ts` 增加扁平化深度测试（RED 时 `flattenLayerTree` 未导出）；实现侧栏、路由与两页，并用既有 Playwright 验收确认导航改造不破坏上传/数据包/树与十六进制流程。

`web/src/lib/layers.test.ts`（整文件替换）：

```ts
import { describe, expect, it } from 'vitest';
import { buildLayerTree, flattenLayerTree } from './layers';

describe('buildLayerTree', () => {
  it('builds parent paths and sorts each level by packets then name', () => {
    const roots = buildLayerTree([
      { parent: '', layer: 'eth', packets: 10, bytes: 1000 },
      { parent: 'eth', layer: 'ipv4', packets: 8, bytes: 800 },
      { parent: 'eth/ipv4', layer: 'tcp', packets: 5, bytes: 500 },
      { parent: 'eth', layer: 'arp', packets: 2, bytes: 200 },
      { parent: 'eth/ipv4/tcp', layer: 'http', packets: 3, bytes: 300 },
      { parent: 'missing', layer: 'orphan', packets: 1, bytes: 10 },
    ]);
    expect(roots.map((node) => node.layer)).toEqual(['eth', 'orphan']);
    expect(roots[0].path).toBe('eth');
    expect(roots[0].children.map((node) => node.layer)).toEqual(['ipv4', 'arp']);
    expect(roots[0].children[0].path).toBe('eth/ipv4');
    expect(roots[0].children[0].children[0].children[0]).toMatchObject({
      layer: 'http',
      path: 'eth/ipv4/tcp/http',
      packets: 3,
      bytes: 300,
    });
    expect(roots[1]).toMatchObject({ layer: 'orphan', children: [] });
  });

  it('returns an empty array for no layers', () => {
    expect(buildLayerTree([])).toEqual([]);
    expect(flattenLayerTree([])).toEqual([]);
  });

  it('flattens depth-first with depths', () => {
    const tree = buildLayerTree([
      { parent: '', layer: 'eth', packets: 10, bytes: 1000 },
      { parent: 'eth', layer: 'ipv4', packets: 8, bytes: 800 },
      { parent: 'eth/ipv4', layer: 'tcp', packets: 5, bytes: 500 },
      { parent: 'eth', layer: 'arp', packets: 2, bytes: 200 },
    ]);
    expect(flattenLayerTree(tree).map((node) => [node.layer, node.depth])).toEqual([
      ['eth', 0],
      ['ipv4', 1],
      ['tcp', 2],
      ['arp', 1],
    ]);
  });
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm test`

Expected: FAIL（`flattenLayerTree` 未导出，layers 测试失败）。

- [ ] **Step 3: 写实现**

Workspace 改为 `.workspace-shell` 侧栏 + 主区，保留 `.workspace-view-switch`；Layers 页消费 `/stats/layers`；Conversations 页用 Tabs 切换 IPv4/IPv6/TCP/UDP/以太网会话、IPv4/IPv6 端点与服务端口；所有表格行点击都用 `lib/traffic.ts` 生成过滤表达式并导航到数据包页。

`web/src/api/stats.ts`（整文件替换）：

```ts
import { apiGet } from './client';
import type { ConversationStat, EndpointStats, LayerStat, ProtocolStat, Timeline } from './types';

export function getProtocolStats(captureId: number): Promise<{ items: ProtocolStat[] }> {
  return apiGet<{ items: ProtocolStat[] }>(`/api/v1/captures/${captureId}/stats/protocols`);
}

export function getEndpointStats(captureId: number, limit = 20): Promise<EndpointStats> {
  return apiGet<EndpointStats>(`/api/v1/captures/${captureId}/stats/endpoints?limit=${limit}`);
}

export function getConversationStats(captureId: number, limit = 20): Promise<{ items: ConversationStat[] }> {
  return apiGet<{ items: ConversationStat[] }>(`/api/v1/captures/${captureId}/stats/conversations?limit=${limit}`);
}

export function getTimeline(captureId: number, buckets = 120): Promise<Timeline> {
  return apiGet<Timeline>(`/api/v1/captures/${captureId}/stats/timeline?buckets=${buckets}`);
}

export function getLayerStats(captureId: number): Promise<{ items: LayerStat[] }> {
  return apiGet<{ items: LayerStat[] }>(`/api/v1/captures/${captureId}/stats/layers`);
}
```

`web/src/lib/layers.ts`（整文件替换）：

```ts
import type { LayerStat } from '../api/types';

export interface LayerNode {
  key: string;
  layer: string;
  path: string;
  packets: number;
  bytes: number;
  children: LayerNode[];
}

export function buildLayerTree(items: LayerStat[]): LayerNode[] {
  const nodes = new Map<string, LayerNode>();
  for (const item of items) {
    const path = item.parent ? `${item.parent}/${item.layer}` : item.layer;
    nodes.set(path, {
      key: path,
      layer: item.layer,
      path,
      packets: item.packets,
      bytes: item.bytes,
      children: [],
    });
  }
  const roots: LayerNode[] = [];
  for (const node of nodes.values()) {
    const slash = node.path.lastIndexOf('/');
    const parentKey = slash >= 0 ? node.path.slice(0, slash) : '';
    const parent = parentKey ? nodes.get(parentKey) : undefined;
    if (parent) parent.children.push(node);
    else roots.push(node);
  }
  const sortLevel = (list: LayerNode[]) => {
    list.sort((a, b) => b.packets - a.packets || a.layer.localeCompare(b.layer));
    for (const node of list) sortLevel(node.children);
  };
  sortLevel(roots);
  return roots;
}

export interface FlatLayerNode extends LayerNode {
  depth: number;
}

export function flattenLayerTree(nodes: LayerNode[], depth = 0): FlatLayerNode[] {
  const out: FlatLayerNode[] = [];
  for (const node of nodes) {
    out.push({ ...node, depth });
    out.push(...flattenLayerTree(node.children, depth + 1));
  }
  return out;
}
```

`web/src/pages/workspace/Layers/index.tsx`（完整文件）：

```tsx
import { useMemo } from 'react';
import { Alert, Card, Empty, Spin, Table } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import { getLayerStats } from '../../../api/stats';
import type { Capture } from '../../../api/types';
import { formatBytes, formatCount, formatPercent } from '../../../lib/format';
import { buildLayerTree, flattenLayerTree, type FlatLayerNode } from '../../../lib/layers';

export default function Layers() {
  const capture = useOutletContext<Capture>();
  const layersQuery = useQuery({
    queryKey: ['stats', 'layers', capture.id],
    queryFn: () => getLayerStats(capture.id),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const rows = useMemo(
    () => flattenLayerTree(buildLayerTree(layersQuery.data?.items ?? [])),
    [layersQuery.data?.items],
  );

  const columns: TableProps<FlatLayerNode>['columns'] = [
    {
      title: '协议层',
      key: 'layer',
      render: (_, row) => (
        <span style={{ paddingLeft: row.depth * 18 }}>
          <span style={{ color: '#8b949e', marginRight: 6 }}>{row.depth === 0 ? '■' : '└'}</span>
          <span className="mono">{row.layer}</span>
        </span>
      ),
    },
    {
      title: '包数',
      key: 'packets',
      width: 110,
      align: 'right',
      render: (_, row) => <span className="mono">{formatCount(row.packets)}</span>,
    },
    {
      title: '包占比',
      key: 'packet_pct',
      width: 100,
      align: 'right',
      render: (_, row) => formatPercent(row.packets, capture.packet_count),
    },
    {
      title: '字节数',
      key: 'bytes',
      width: 120,
      align: 'right',
      render: (_, row) => <span className="mono">{formatBytes(row.bytes)}</span>,
    },
    {
      title: '字节占比',
      key: 'byte_pct',
      width: 100,
      align: 'right',
      render: (_, row) => formatPercent(row.bytes, capture.total_bytes),
    },
    {
      title: '平均长度',
      key: 'avg',
      width: 110,
      align: 'right',
      render: (_, row) => <span className="mono">{row.packets > 0 ? (row.bytes / row.packets).toFixed(1) : '0'} B</span>,
    },
  ];

  let body;
  if (layersQuery.isPending && rows.length === 0) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (layersQuery.isError) {
    body = <Alert type="error" showIcon message="加载协议分层失败" description={errorMessage(layersQuery.error)} />;
  } else if (rows.length === 0) {
    body = <Empty description="暂无协议分层数据（旧抓包请重新解析）" />;
  } else {
    body = (
      <Table<FlatLayerNode>
        rowKey="key"
        size="small"
        className="packet-table"
        columns={columns}
        dataSource={rows}
        pagination={false}
      />
    );
  }

  return (
    <Card title="协议分层" extra={<span className="page-subtitle">共 {formatCount(rows.length)} 个协议节点</span>}>
      {body}
    </Card>
  );
}
```

`web/src/pages/workspace/Conversations/index.tsx`（完整文件）：

```tsx
import { useState } from 'react';
import { Alert, Card, Empty, Spin, Table, Tabs, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import {
  getTrafficConversations,
  getTrafficEndpoints,
  getTrafficServices,
  type ConversationKind,
  type EndpointFamily,
  type TrafficOrder,
  type TrafficSort,
} from '../../../api/traffic';
import type { Capture, ServiceStat, TrafficConversation, TrafficEndpoint } from '../../../api/types';
import { formatBytes, formatCount, formatDuration, formatThroughput } from '../../../lib/format';
import { protocolColor } from '../../../lib/protocol';
import { formatLocalDateTime } from '../../../lib/time';
import { conversationFilter, endpointFilter, portFilter } from '../../../lib/traffic';

const CONVERSATION_TABS: Array<{ key: string; label: string; kind: ConversationKind }> = [
  { key: 'ipv4', label: 'IPv4 会话', kind: 'ipv4' },
  { key: 'ipv6', label: 'IPv6 会话', kind: 'ipv6' },
  { key: 'tcp', label: 'TCP 会话', kind: 'tcp' },
  { key: 'udp', label: 'UDP 会话', kind: 'udp' },
  { key: 'eth', label: '以太网会话', kind: 'eth' },
];

const ENDPOINT_TABS: Array<{ key: string; label: string; family: EndpointFamily }> = [
  { key: 'endpoints4', label: 'IPv4 端点', family: 'ipv4' },
  { key: 'endpoints6', label: 'IPv6 端点', family: 'ipv6' },
];

function PanelError({ error }: { error: unknown }) {
  return <Alert type="error" showIcon message="加载失败" description={errorMessage(error)} />;
}

function endpointLabel(item: TrafficConversation, side: 'a' | 'b'): string {
  const ip = item[side];
  const port = item[`${side}_port`];
  return port === null ? ip : `${ip}:${port}`;
}

function ConversationTable({ capture, kind }: { capture: Capture; kind: ConversationKind }) {
  const navigate = useNavigate();
  const [sort, setSort] = useState<TrafficSort>('bytes');
  const [order, setOrder] = useState<TrafficOrder>('desc');
  const query = useQuery({
    queryKey: ['traffic', 'conversations', capture.id, kind, sort, order],
    queryFn: () => getTrafficConversations(capture.id, { kind, sort, order, limit: 500 }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const sortOrderFor = (key: TrafficSort) => (sort === key ? (order === 'asc' ? 'ascend' : 'descend') : null);
  const columns: TableProps<TrafficConversation>['columns'] = [
    {
      title: '端点 A',
      key: 'a',
      ellipsis: true,
      render: (_, item) => (
        <span className="mono" title={endpointLabel(item, 'a')}>
          {endpointLabel(item, 'a')}
        </span>
      ),
    },
    {
      title: '端点 B',
      key: 'b',
      ellipsis: true,
      render: (_, item) => (
        <span className="mono" title={endpointLabel(item, 'b')}>
          {endpointLabel(item, 'b')}
        </span>
      ),
    },
    {
      title: '传输层',
      key: 'transport',
      width: 90,
      render: (_, item) =>
        item.transport ? (
          <Tag color={protocolColor(item.transport)} style={{ marginInlineEnd: 0 }}>
            {item.transport}
          </Tag>
        ) : (
          '—'
        ),
    },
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
      title: 'A→B',
      key: 'bytes_ab',
      width: 100,
      align: 'right',
      render: (_, item) => <span className="mono">{formatBytes(item.bytes_ab)}</span>,
    },
    {
      title: 'B→A',
      key: 'bytes_ba',
      width: 100,
      align: 'right',
      render: (_, item) => <span className="mono">{formatBytes(item.bytes_ba)}</span>,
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
      title: '速率',
      key: 'rate',
      width: 100,
      align: 'right',
      render: (_, item) => (
        <span className="mono">{item.duration_s > 0 ? formatThroughput(item.bytes, item.duration_s) : '—'}</span>
      ),
    },
    {
      title: '开始时间',
      key: 'start',
      width: 170,
      sorter: true,
      sortOrder: sortOrderFor('start'),
      render: (_, item) => (
        <span className="mono">{item.first_ts ? formatLocalDateTime(item.first_ts) : '—'}</span>
      ),
    },
  ];

  const handleChange: TableProps<TrafficConversation>['onChange'] = (_pagination, _filters, sorter, extra) => {
    if (extra.action !== 'sort') return;
    const result = Array.isArray(sorter) ? sorter[0] : sorter;
    if (!result?.order) {
      setSort('bytes');
      setOrder('desc');
      return;
    }
    setSort(result.columnKey as TrafficSort);
    setOrder(result.order === 'ascend' ? 'asc' : 'desc');
  };

  if (query.isError) return <PanelError error={query.error} />;
  if (query.isPending && !query.data) {
    return (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  }
  const items = query.data?.items ?? [];
  if (items.length === 0) return <Empty description="暂无会话数据" />;
  return (
    <Table<TrafficConversation>
      rowKey={(item) => `${item.a}:${item.a_port}-${item.b}:${item.b_port}-${item.transport}`}
      size="small"
      className="packet-table"
      columns={columns}
      dataSource={items}
      loading={query.isFetching}
      onChange={handleChange}
      onRow={(item) => ({
        onClick: () =>
          navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: conversationFilter(kind, item) }).toString()}`),
        style: { cursor: 'pointer' },
      })}
      pagination={{
        pageSize: 50,
        showSizeChanger: true,
        pageSizeOptions: ['50', '100', '200'],
        showTotal: (total) => `共 ${formatCount(total)} 条`,
      }}
      scroll={{ x: 1150 }}
    />
  );
}

function EndpointTable({ capture, family }: { capture: Capture; family: EndpointFamily }) {
  const navigate = useNavigate();
  const [sort, setSort] = useState<'bytes' | 'packets'>('bytes');
  const [order, setOrder] = useState<TrafficOrder>('desc');
  const query = useQuery({
    queryKey: ['traffic', 'endpoints', capture.id, family, sort, order],
    queryFn: () => getTrafficEndpoints(capture.id, { family, sort, order, limit: 500 }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const sortOrderFor = (key: 'bytes' | 'packets') => (sort === key ? (order === 'asc' ? 'ascend' : 'descend') : null);
  const columns: TableProps<TrafficEndpoint>['columns'] = [
    {
      title: 'IP 地址',
      key: 'ip',
      ellipsis: true,
      render: (_, item) => <span className="mono">{item.ip}</span>,
    },
    {
      title: '包数',
      key: 'packets',
      width: 100,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('packets'),
      render: (_, item) => <span className="mono">{formatCount(item.packets)}</span>,
    },
    {
      title: '字节数',
      key: 'bytes',
      width: 110,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('bytes'),
      render: (_, item) => <span className="mono">{formatBytes(item.bytes)}</span>,
    },
    {
      title: '发送包',
      key: 'packets_tx',
      width: 90,
      align: 'right',
      render: (_, item) => <span className="mono">{formatCount(item.packets_tx)}</span>,
    },
    {
      title: '发送字节',
      key: 'bytes_tx',
      width: 110,
      align: 'right',
      render: (_, item) => <span className="mono">{formatBytes(item.bytes_tx)}</span>,
    },
    {
      title: '接收包',
      key: 'packets_rx',
      width: 90,
      align: 'right',
      render: (_, item) => <span className="mono">{formatCount(item.packets_rx)}</span>,
    },
    {
      title: '接收字节',
      key: 'bytes_rx',
      width: 110,
      align: 'right',
      render: (_, item) => <span className="mono">{formatBytes(item.bytes_rx)}</span>,
    },
    {
      title: '首次时间',
      key: 'first',
      width: 170,
      render: (_, item) => (
        <span className="mono">{item.first_ts ? formatLocalDateTime(item.first_ts) : '—'}</span>
      ),
    },
    {
      title: '末次时间',
      key: 'last',
      width: 170,
      render: (_, item) => (
        <span className="mono">{item.last_ts ? formatLocalDateTime(item.last_ts) : '—'}</span>
      ),
    },
  ];

  const handleChange: TableProps<TrafficEndpoint>['onChange'] = (_pagination, _filters, sorter, extra) => {
    if (extra.action !== 'sort') return;
    const result = Array.isArray(sorter) ? sorter[0] : sorter;
    if (!result?.order) {
      setSort('bytes');
      setOrder('desc');
      return;
    }
    setSort(result.columnKey as 'bytes' | 'packets');
    setOrder(result.order === 'ascend' ? 'asc' : 'desc');
  };

  if (query.isError) return <PanelError error={query.error} />;
  if (query.isPending && !query.data) {
    return (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  }
  const items = query.data?.items ?? [];
  if (items.length === 0) return <Empty description="暂无端点数据" />;
  return (
    <Table<TrafficEndpoint>
      rowKey="ip"
      size="small"
      className="packet-table"
      columns={columns}
      dataSource={items}
      loading={query.isFetching}
      onChange={handleChange}
      onRow={(item) => ({
        onClick: () =>
          navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: endpointFilter(item.ip) }).toString()}`),
        style: { cursor: 'pointer' },
      })}
      pagination={{
        pageSize: 50,
        showSizeChanger: true,
        pageSizeOptions: ['50', '100', '200'],
        showTotal: (total) => `共 ${formatCount(total)} 条`,
      }}
      scroll={{ x: 1150 }}
    />
  );
}

function ServiceTable({ capture }: { capture: Capture }) {
  const navigate = useNavigate();
  const query = useQuery({
    queryKey: ['traffic', 'services', capture.id],
    queryFn: () => getTrafficServices(capture.id, 500),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const columns: TableProps<ServiceStat>['columns'] = [
    {
      title: '传输层',
      key: 'transport',
      width: 100,
      render: (_, item) => (
        <Tag color={protocolColor(item.transport)} style={{ marginInlineEnd: 0 }}>
          {item.transport}
        </Tag>
      ),
    },
    {
      title: '端口',
      key: 'port',
      width: 100,
      align: 'right',
      render: (_, item) => <span className="mono">{item.port}</span>,
    },
    {
      title: '服务',
      key: 'service',
      render: (_, item) => <span className="mono">{item.service || '—'}</span>,
    },
    {
      title: '包数',
      key: 'packets',
      width: 110,
      align: 'right',
      render: (_, item) => <span className="mono">{formatCount(item.packets)}</span>,
    },
    {
      title: '字节数',
      key: 'bytes',
      width: 120,
      align: 'right',
      render: (_, item) => <span className="mono">{formatBytes(item.bytes)}</span>,
    },
  ];
  if (query.isError) return <PanelError error={query.error} />;
  if (query.isPending && !query.data) {
    return (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  }
  const items = query.data?.items ?? [];
  if (items.length === 0) return <Empty description="暂无服务端口数据" />;
  return (
    <Table<ServiceStat>
      rowKey={(item) => `${item.transport}-${item.port}`}
      size="small"
      className="packet-table"
      columns={columns}
      dataSource={items}
      loading={query.isFetching}
      onRow={(item) => ({
        onClick: () =>
          navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: portFilter(item.transport, item.port) }).toString()}`),
        style: { cursor: 'pointer' },
      })}
      pagination={{
        pageSize: 50,
        showSizeChanger: true,
        pageSizeOptions: ['50', '100', '200'],
        showTotal: (total) => `共 ${formatCount(total)} 条`,
      }}
    />
  );
}

export default function Conversations() {
  const capture = useOutletContext<Capture>();
  const [tab, setTab] = useState('ipv4');
  const conversationTab = CONVERSATION_TABS.find((item) => item.key === tab);
  const endpointTab = ENDPOINT_TABS.find((item) => item.key === tab);
  let body;
  if (conversationTab) {
    body = <ConversationTable capture={capture} kind={conversationTab.kind} />;
  } else if (endpointTab) {
    body = <EndpointTable capture={capture} family={endpointTab.family} />;
  } else {
    body = <ServiceTable capture={capture} />;
  }
  return (
    <Card title="会话 / 端点">
      <Tabs
        activeKey={tab}
        onChange={setTab}
        items={[
          ...CONVERSATION_TABS.map((item) => ({ key: item.key, label: item.label })),
          ...ENDPOINT_TABS.map((item) => ({ key: item.key, label: item.label })),
          { key: 'ports', label: '服务端口' },
        ]}
      />
      {body}
    </Card>
  );
}
```

`web/src/pages/workspace/index.tsx`（整文件替换）：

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

`web/src/App.tsx`（整文件替换）：

```tsx
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { App as AntdApp, ConfigProvider, theme } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router';
import CapturesPage from './pages/CapturesPage';
import Workspace from './pages/workspace';
import Conversations from './pages/workspace/Conversations';
import Layers from './pages/workspace/Layers';
import Overview from './pages/workspace/Overview';
import Packets from './pages/workspace/Packets';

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

`web/src/styles/global.css`（整文件替换）：

```css
:root {
  color-scheme: dark;
}

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  background: #0f1216;
  color: #c9d1d9;
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, 'Noto Sans SC', sans-serif;
}

a {
  color: #60a5fa;
  text-decoration: none;
}

a:hover {
  text-decoration: underline;
}

.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
}

.packet-table .ant-table-cell {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
}

.page {
  max-width: 1440px;
  margin: 0 auto;
  padding: 24px;
}

.page-header {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  margin-bottom: 16px;
}

.page-header h1 {
  margin: 0;
  font-size: 24px;
  font-weight: 600;
}

.page-subtitle {
  color: #8b949e;
  font-size: 13px;
}

.upload-box {
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 16px;
  margin-bottom: 16px;
}

.upload-hint {
  color: #8b949e;
  font-size: 13px;
  margin-top: 8px;
}

.workspace-top {
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 16px 20px;
  margin-bottom: 12px;
}

.workspace-title-row {
  display: flex;
  align-items: baseline;
  flex-wrap: wrap;
  gap: 12px;
}

.workspace-title-row h4 {
  margin: 0;
  font-size: 20px;
}

.workspace-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  color: #8b949e;
  font-size: 13px;
  margin-top: 8px;
}

.workspace-meta strong {
  color: #c9d1d9;
  font-weight: 500;
}

.progress-row {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-top: 12px;
}

.progress-row .ant-progress {
  flex: 1;
  margin: 0;
}

.progress-label {
  font-size: 13px;
  color: #8b949e;
  white-space: nowrap;
}

.workspace-shell {
  display: grid;
  grid-template-columns: 180px minmax(0, 1fr);
  gap: 20px;
  align-items: start;
}

.workspace-sidebar {
  position: sticky;
  top: 16px;
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.workspace-back-link {
  font-size: 13px;
}

.workspace-sidebar-title {
  font-size: 13px;
  font-weight: 600;
  color: #c9d1d9;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  padding-bottom: 6px;
  border-bottom: 1px solid #21262d;
}

.workspace-view-switch {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.nav-section {
  margin-top: 10px;
  margin-bottom: 4px;
  padding: 0 8px;
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.06em;
  color: #8b949e;
}

.workspace-nav-link {
  display: block;
  padding: 7px 10px;
  border-radius: 6px;
  color: #c9d1d9;
  font-size: 13px;
}

.workspace-nav-link:hover {
  background: #1f2937;
  text-decoration: none;
}

.workspace-nav-link.active {
  background: #1d4ed84d;
  color: #ffffff;
  font-weight: 500;
}

.workspace-main {
  min-width: 0;
}

@media (max-width: 900px) {
  .workspace-shell {
    grid-template-columns: minmax(0, 1fr);
  }

  .workspace-sidebar {
    position: static;
  }

  .workspace-view-switch {
    flex-direction: row;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px;
  }

  .nav-section {
    margin-top: 0;
    width: 100%;
  }
}

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin-bottom: 16px;
}

.kpi-card {
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 14px 16px;
}

.kpi-label {
  font-size: 12px;
  color: #8b949e;
  margin-bottom: 6px;
}

.kpi-value {
  font-size: 20px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}

.chart-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
  gap: 16px;
  margin-bottom: 16px;
}

.donut-layout {
  display: flex;
  align-items: center;
  gap: 12px;
}

.donut-chart {
  flex: 0 0 54%;
  min-width: 0;
}

.donut-legend {
  flex: 1;
  min-width: 0;
  max-height: 260px;
  overflow: auto;
}

.legend-row {
  display: grid;
  grid-template-columns: 12px 1fr auto auto;
  gap: 8px;
  align-items: center;
  font-size: 13px;
  padding: 3px 0;
}

.legend-dot {
  width: 10px;
  height: 10px;
  border-radius: 2px;
}

.legend-name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.legend-value,
.legend-percent {
  color: #8b949e;
  font-variant-numeric: tabular-nums;
  text-align: right;
}

.top-list-row {
  display: grid;
  grid-template-columns: minmax(120px, 2fr) minmax(120px, 2fr) 64px 80px 90px 90px;
  gap: 10px;
  align-items: center;
  font-size: 13px;
  padding: 5px 0;
  border-bottom: 1px solid #21262d;
}

.top-list-row.endpoint {
  grid-template-columns: minmax(120px, 1.4fr) 70px 90px minmax(160px, 1.5fr) 90px;
}

.top-list-row.header {
  color: #8b949e;
  font-size: 12px;
  font-weight: 500;
}

.top-list-row .ellipsis {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.top-list-row .num {
  text-align: right;
  font-variant-numeric: tabular-nums;
}

.ratio-bar {
  width: 100%;
  height: 6px;
  background: #21262d;
  border-radius: 3px;
  overflow: hidden;
}

.ratio-fill {
  display: block;
  height: 100%;
  background: #3b82f6;
  border-radius: 3px;
}

.filter-panel {
  display: flex;
  flex-direction: column;
  gap: 10px;
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 12px;
  margin-bottom: 12px;
}

.filter-expression-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.filter-expression-row .ant-input {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
}

.filter-label {
  color: #8b949e;
  font-size: 12px;
  font-weight: 600;
  letter-spacing: 0.04em;
  flex: none;
}

.filter-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
}

.filter-bar .ant-select {
  min-width: 240px;
}

.filter-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.table-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 8px;
  flex-wrap: wrap;
}

.table-toolbar-left,
.table-toolbar-right {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.packet-layout {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 16px;
}

.packet-detail-grid {
  display: grid;
  grid-template-columns: minmax(320px, 5fr) minmax(360px, 6fr);
  gap: 16px;
}

@media (max-width: 1000px) {
  .packet-detail-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}

.tree-panel,
.hex-panel {
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  min-width: 0;
}

.panel-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 12px;
  border-bottom: 1px solid #2a313a;
  font-size: 13px;
  font-weight: 500;
}

.tree-body {
  max-height: 520px;
  overflow: auto;
  padding: 6px 0;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
  font-size: 12.5px;
  line-height: 22px;
}

.tree-row {
  display: flex;
  align-items: center;
  white-space: nowrap;
  cursor: pointer;
  padding-right: 10px;
  user-select: none;
}

.tree-row:hover {
  background: #1f2937;
}

.tree-row.selected {
  background: #1d4ed84d;
  outline: 1px solid #3b82f6;
  outline-offset: -1px;
}

.tree-caret {
  display: inline-block;
  width: 16px;
  text-align: center;
  color: #8b949e;
  flex: none;
}

.tree-caret.empty {
  visibility: hidden;
}

.tree-label {
  overflow: hidden;
  text-overflow: ellipsis;
}

.hex-body {
  max-height: 520px;
  overflow: auto;
  padding: 8px 10px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
  font-size: 12.5px;
  line-height: 20px;
  white-space: pre;
}

.hex-row {
  display: flex;
  align-items: center;
}

.hex-offset {
  color: #8b949e;
  width: 60px;
  flex: none;
  text-align: right;
  padding-right: 12px;
  user-select: none;
}

.hex-bytes {
  display: flex;
  flex: none;
}

.hex-byte {
  display: inline-block;
  width: 22px;
  text-align: center;
  border-radius: 2px;
  cursor: pointer;
}

.hex-byte.empty,
.hex-ascii.empty {
  cursor: default;
}

.hex-byte.highlighted,
.hex-ascii.highlighted {
  background: #3b82f680;
  color: #ffffff;
}

.hex-ascii {
  margin-left: 12px;
  color: #8b949e;
  display: inline-flex;
}

.hex-ascii-char {
  cursor: pointer;
  width: 8px;
  text-align: center;
}

.hex-ascii-char.highlighted {
  background: #3b82f680;
  color: #ffffff;
}

.packet-row-selected > td {
  background: #1d4ed84d !important;
}

.detail-placeholder {
  background: #161b22;
  border: 1px dashed #2a313a;
  border-radius: 8px;
  padding: 32px;
  color: #8b949e;
  text-align: center;
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build && pnpm e2e`

Expected: PASS（Vitest 10 个文件 48 个测试、构建成功、既有 Playwright 验收 1 个通过）。

- [ ] **Step 5: 提交**

```bash
git add web/src/api/stats.ts web/src/App.tsx web/src/lib/layers.ts web/src/lib/layers.test.ts web/src/pages/workspace/Layers/index.tsx web/src/pages/workspace/Conversations/index.tsx web/src/pages/workspace/index.tsx web/src/styles/global.css
git commit -m "feat: add workspace traffic navigation, protocol layers and conversations pages"
```

---

### Task 6: 图表页、拓扑页与 EChart 事件支持

**Files:**
- Modify: `web/src/components/EChart.tsx`
- Modify: `web/src/lib/traffic.ts`
- Modify: `web/src/lib/traffic.test.ts`
- Create: `web/src/lib/topology.ts`
- Create: `web/src/lib/topology.test.ts`
- Create: `web/src/pages/workspace/Charts/index.tsx`
- Create: `web/src/pages/workspace/Topology/index.tsx`
- Modify: `web/src/pages/workspace/index.tsx`
- Modify: `web/src/App.tsx`
- Modify: `web/src/styles/global.css`

**Interfaces:**
- Consumes: Task 4 的 API 客户端与 `timelineLabels`、Task 5 的侧栏/路由与样式。
- Produces: `EChart` 可选 `onEvents`（click/dblclick 最新回调）；`lib/traffic.ts` 的 `timelineLabels`；`lib/topology.ts` 的 `TOPOLOGY_KINDS`/标签/颜色/`topologyNodeSize`/`buildTopologyOption`；`/charts` 与 `/topology` 页面与侧栏入口；五张图表卡与力导向拓扑图（双击节点跳数据包）。

实现扩展图表页与拓扑图。把拓扑 option 构建抽为纯函数以便单测，EChart 增加事件绑定以支持双击节点下钻。

- [ ] **Step 1: 写失败测试**

新增拓扑 option 构建测试（节点/边映射、颜色/类别、大小单调、空拓扑）与 `timelineLabels` 测试；RED 时 `lib/topology` 与 `timelineLabels` 尚不存在。

`web/src/lib/traffic.test.ts`（整文件替换）：

```ts
import { describe, expect, it } from 'vitest';
import type { TrafficConversation } from '../api/types';
import { conversationFilter, endpointFilter, portFilter, timelineLabels } from './traffic';

const base: TrafficConversation = {
  a: '10.0.0.1',
  b: '8.8.8.8',
  a_port: 1234,
  b_port: 80,
  transport: 'TCP',
  packets: 2,
  bytes: 200,
  packets_ab: 1,
  bytes_ab: 80,
  packets_ba: 1,
  bytes_ba: 120,
  first_ts: '2026-07-29T11:58:44Z',
  last_ts: '2026-07-29T11:58:45Z',
  duration_s: 1,
  rate_bps: 1600,
};

describe('traffic filter expressions', () => {
  it('builds IP pair filters', () => {
    expect(conversationFilter('ipv4', base)).toBe('ip.addr==10.0.0.1 && ip.addr==8.8.8.8');
    expect(conversationFilter('ipv6', base)).toBe('ip.addr==10.0.0.1 && ip.addr==8.8.8.8');
  });

  it('adds transport and unique ports for TCP/UDP conversations', () => {
    expect(conversationFilter('tcp', base)).toBe(
      'tcp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8 && tcp.port==1234 && tcp.port==80',
    );
    expect(conversationFilter('udp', base)).toBe(
      'udp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8 && udp.port==1234 && udp.port==80',
    );
    expect(conversationFilter('tcp', { ...base, a_port: 80, b_port: 80 })).toBe(
      'tcp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8 && tcp.port==80',
    );
    expect(conversationFilter('tcp', { ...base, a_port: null, b_port: null })).toBe(
      'tcp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8',
    );
  });

  it('builds Ethernet, endpoint and port filters', () => {
    expect(conversationFilter('eth', { ...base, a: 'aa:aa:aa:aa:aa:aa', b: 'bb:bb:bb:bb:bb:bb' })).toBe(
      'eth.addr==aa:aa:aa:aa:aa:aa && eth.addr==bb:bb:bb:bb:bb:bb',
    );
    expect(endpointFilter('10.0.0.1')).toBe('ip.addr==10.0.0.1');
    expect(portFilter('TCP', 443)).toBe('tcp && tcp.port==443');
    expect(portFilter('UDP', 53)).toBe('udp && udp.port==53');
  });

  it('derives bucket labels from a nanosecond start and bucket width', () => {
    expect(timelineLabels('', 1_000_000_000, 3)).toEqual([]);
    expect(timelineLabels('2026-07-29T11:58:42Z', 1_000_000_000, 0)).toEqual([]);
    const labels = timelineLabels('2026-07-29T11:58:42Z', 1_500_000_000, 3);
    expect(labels).toHaveLength(3);
    for (const label of labels) expect(label).toMatch(/^\d{2}:\d{2}:\d{2}$/);
  });
});
```

`web/src/lib/topology.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import type { Topology } from '../api/types';
import {
  buildTopologyOption,
  TOPOLOGY_KIND_COLORS,
  TOPOLOGY_KIND_LABELS,
  TOPOLOGY_KINDS,
  topologyNodeSize,
} from './topology';

const sample: Topology = {
  nodes: [
    { ip: '10.0.0.1', packets: 4, bytes: 360, kind: 'internal', hostname: '', os_guess: 'Linux', ttl: 64 },
    { ip: '8.8.8.8', packets: 2, bytes: 200, kind: 'external', hostname: '', os_guess: '', ttl: 64 },
    { ip: '224.0.0.251', packets: 1, bytes: 90, kind: 'multicast', hostname: '', os_guess: '', ttl: 1 },
  ],
  edges: [
    { a: '10.0.0.1', b: '8.8.8.8', packets: 2, bytes: 200 },
    { a: '10.0.0.1', b: '224.0.0.251', packets: 1, bytes: 90 },
  ],
  total_hosts: 7,
};

describe('topology option builder', () => {
  it('exposes kind labels and colours for every kind', () => {
    expect(TOPOLOGY_KINDS).toEqual(['internal', 'external', 'multicast', 'loopback']);
    for (const kind of TOPOLOGY_KINDS) {
      expect(TOPOLOGY_KIND_LABELS[kind]).toBeTruthy();
      expect(TOPOLOGY_KIND_COLORS[kind]).toMatch(/^#[0-9a-f]{6}$/);
    }
    expect(topologyNodeSize(0, 100)).toBeLessThan(topologyNodeSize(100, 100));
    expect(topologyNodeSize(100, 0)).toBe(18);
  });

  it('maps nodes and edges into a force graph series', () => {
    const option = buildTopologyOption(sample);
    const series = (option.series as Array<Record<string, unknown>>)[0];
    expect(series.type).toBe('graph');
    expect(series.layout).toBe('force');
    const data = series.data as Array<{ id: string; value: number; category: number; itemStyle: { color: string } }>;
    expect(data.map((node) => node.id)).toEqual(['10.0.0.1', '8.8.8.8', '224.0.0.251']);
    expect(data[0].category).toBe(0);
    expect(data[1].category).toBe(1);
    expect(data[2].category).toBe(2);
    expect(data[0].itemStyle.color).toBe(TOPOLOGY_KIND_COLORS.internal);
    expect(data[0].value).toBeGreaterThan(data[1].value);
    const links = series.links as Array<{ source: string; target: string; value: number }>;
    expect(links).toEqual([
      { source: '10.0.0.1', target: '8.8.8.8', value: 200, lineStyle: expect.objectContaining({ width: expect.any(Number) }) },
      { source: '10.0.0.1', target: '224.0.0.251', value: 90, lineStyle: expect.objectContaining({ width: expect.any(Number) }) },
    ]);
  });

  it('handles an empty topology', () => {
    const option = buildTopologyOption({ nodes: [], edges: [], total_hosts: 0 });
    const series = (option.series as Array<Record<string, unknown>>)[0];
    expect(series.data).toEqual([]);
    expect(series.links).toEqual([]);
  });
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm test`

Expected: FAIL（`lib/topology` 模块与 `timelineLabels` 导出不存在）。

- [ ] **Step 3: 写实现**

EChart 注册 click/dblclick 并通过 ref 调用最新回调；Charts 页并发请求协议时间线、包长、TCP 事件、TCP 标志、TOP 服务端口并渲染卡片；Topology 页用 `buildTopologyOption` 与节点上限分段控件，双击节点导航 `packets?filter=ip.addr==<ip>`；侧栏与路由加入图表/拓扑。

`web/src/components/EChart.tsx`（整文件替换）：

```tsx
import { useEffect, useRef } from 'react';
import * as echarts from 'echarts';
import type { EChartsOption } from 'echarts';

export type ChartEventHandlers = Partial<Record<'click' | 'dblclick', (params: unknown) => void>>;

export function EChart({
  option,
  height = 260,
  onEvents,
}: {
  option: EChartsOption;
  height?: number;
  onEvents?: ChartEventHandlers;
}) {
  const containerRef = useRef<HTMLDivElement>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);
  const eventsRef = useRef(onEvents);

  useEffect(() => {
    eventsRef.current = onEvents;
  }, [onEvents]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const chart = echarts.init(el, undefined, { renderer: 'canvas' });
    chartRef.current = chart;
    for (const name of ['click', 'dblclick'] as const) {
      chart.on(name, (params: unknown) => eventsRef.current?.[name]?.(params));
    }
    const observer = new ResizeObserver(() => chart.resize());
    observer.observe(el);
    return () => {
      observer.disconnect();
      chart.dispose();
      chartRef.current = null;
    };
  }, []);

  useEffect(() => {
    chartRef.current?.setOption(option, true);
  }, [option]);

  return <div ref={containerRef} style={{ width: '100%', height }} />;
}
```

`web/src/lib/traffic.ts`（整文件替换）：

```ts
import type { TrafficConversation } from '../api/types';
import { formatAxisTime, rfc3339ToNs } from './time';

export type ConversationFilterKind = 'ipv4' | 'ipv6' | 'tcp' | 'udp' | 'eth';

export function conversationFilter(kind: ConversationFilterKind, item: TrafficConversation): string {
  if (kind === 'eth') {
    return `eth.addr==${item.a} && eth.addr==${item.b}`;
  }
  if (kind === 'tcp' || kind === 'udp') {
    const parts = [kind, `ip.addr==${item.a}`, `ip.addr==${item.b}`];
    const ports = new Set<number>();
    if (item.a_port !== null) ports.add(item.a_port);
    if (item.b_port !== null) ports.add(item.b_port);
    for (const port of ports) parts.push(`${kind}.port==${port}`);
    return parts.join(' && ');
  }
  return `ip.addr==${item.a} && ip.addr==${item.b}`;
}

export function endpointFilter(ip: string): string {
  return `ip.addr==${ip}`;
}

export function portFilter(transport: string, port: number): string {
  const proto = transport.toLowerCase();
  return `${proto} && ${proto}.port==${port}`;
}

export function timelineLabels(startTs: string, bucketNs: number, count: number): string[] {
  if (!startTs || count <= 0) return [];
  const start = rfc3339ToNs(startTs);
  const step = BigInt(bucketNs);
  return Array.from({ length: count }, (_, index) => formatAxisTime(start + step * BigInt(index)));
}
```

`web/src/lib/topology.ts`（完整文件）：

```ts
import type { EChartsOption } from 'echarts';
import type { Topology, TopologyNode } from '../api/types';

export const TOPOLOGY_KINDS: TopologyNode['kind'][] = ['internal', 'external', 'multicast', 'loopback'];

export const TOPOLOGY_KIND_LABELS: Record<TopologyNode['kind'], string> = {
  internal: '内网',
  external: '外网',
  multicast: '组播',
  loopback: '环回',
};

export const TOPOLOGY_KIND_COLORS: Record<TopologyNode['kind'], string> = {
  internal: '#60a5fa',
  external: '#f87171',
  multicast: '#fbbf24',
  loopback: '#34d399',
};

export function topologyNodeSize(bytes: number, maxBytes: number): number {
  const ratio = maxBytes > 0 ? Math.max(0, bytes) / maxBytes : 0;
  return 18 + Math.round(26 * Math.sqrt(ratio));
}

export function buildTopologyOption(topology: Topology): EChartsOption {
  const maxBytes = Math.max(1, ...topology.nodes.map((node) => node.bytes));
  const maxEdgeBytes = Math.max(1, ...topology.edges.map((edge) => edge.bytes));
  const data = topology.nodes.map((node) => ({
    id: node.ip,
    name: node.ip,
    value: node.bytes,
    symbolSize: topologyNodeSize(node.bytes, maxBytes),
    category: TOPOLOGY_KINDS.indexOf(node.kind),
    itemStyle: { color: TOPOLOGY_KIND_COLORS[node.kind] },
  }));
  const links = topology.edges.map((edge) => ({
    source: edge.a,
    target: edge.b,
    value: edge.bytes,
    lineStyle: { width: 1 + Math.round(4 * Math.sqrt(edge.bytes / maxEdgeBytes)) },
  }));
  return {
    tooltip: { trigger: 'item' },
    series: [
      {
        type: 'graph',
        layout: 'force',
        roam: true,
        draggable: true,
        categories: TOPOLOGY_KINDS.map((kind) => ({ name: TOPOLOGY_KIND_LABELS[kind] })),
        data,
        links,
        force: { repulsion: 220, edgeLength: [60, 180], gravity: 0.08 },
        label: { show: true, position: 'right', color: '#c9d1d9', fontSize: 11 },
        lineStyle: { color: '#3b4a5c', opacity: 0.7, curveness: 0.1 },
        emphasis: { focus: 'adjacency' },
      },
    ],
  };
}
```

`web/src/pages/workspace/Charts/index.tsx`（完整文件）：

```tsx
import { useMemo, useState } from 'react';
import { Alert, Button, Card, Empty, Segmented, Spin } from 'antd';
import type { EChartsOption } from 'echarts';
import { useQuery } from '@tanstack/react-query';
import { useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import {
  getLengthHistogram,
  getProtocolTimeline,
  getTCPEvents,
  getTCPFlagStats,
  getTrafficServices,
} from '../../../api/traffic';
import type { Capture } from '../../../api/types';
import { EChart } from '../../../components/EChart';
import { formatBytes, formatCount } from '../../../lib/format';
import { protocolColor } from '../../../lib/protocol';
import { formatTCPFlags } from '../../../lib/tcp';
import { timelineLabels } from '../../../lib/traffic';

type Metric = 'bytes' | 'packets';

function ChartFrame({
  title,
  extra,
  loading,
  error,
  empty,
  emptyText,
  children,
}: {
  title: string;
  extra?: React.ReactNode;
  loading: boolean;
  error: unknown;
  empty: boolean;
  emptyText: string;
  children: React.ReactNode;
}) {
  let body;
  if (loading) {
    body = (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  } else if (error) {
    body = <Alert type="error" showIcon message="加载图表失败" description={errorMessage(error)} />;
  } else if (empty) {
    body = <Empty description={emptyText} />;
  } else {
    body = children;
  }
  return (
    <Card title={title} extra={extra}>
      {body}
    </Card>
  );
}

export default function Charts() {
  const capture = useOutletContext<Capture>();
  const interval = isActiveStatus(capture.status) ? 1000 : false;
  const [metric, setMetric] = useState<Metric>('bytes');
  const [logScale, setLogScale] = useState(false);

  const protocolQuery = useQuery({
    queryKey: ['stats', 'protocol-timeline', capture.id],
    queryFn: () => getProtocolTimeline(capture.id, 120, 8),
    refetchInterval: interval,
  });
  const lengthsQuery = useQuery({
    queryKey: ['stats', 'lengths', capture.id],
    queryFn: () => getLengthHistogram(capture.id),
    refetchInterval: interval,
  });
  const eventsQuery = useQuery({
    queryKey: ['stats', 'tcp-events', capture.id],
    queryFn: () => getTCPEvents(capture.id, 120),
    refetchInterval: interval,
  });
  const flagsQuery = useQuery({
    queryKey: ['stats', 'tcp-flags', capture.id],
    queryFn: () => getTCPFlagStats(capture.id),
    refetchInterval: interval,
  });
  const servicesQuery = useQuery({
    queryKey: ['traffic', 'services', capture.id, 12],
    queryFn: () => getTrafficServices(capture.id, 12),
    refetchInterval: interval,
  });

  const protocolOption = useMemo<EChartsOption>(() => {
    const data = protocolQuery.data;
    if (!data || data.bucket_count === 0) return {};
    const labels = timelineLabels(data.start_ts, data.bucket_ns, data.bucket_count);
    return {
      grid: { left: 64, right: 16, top: 34, bottom: 36 },
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      legend: { top: 0, textStyle: { color: '#8b949e' }, type: 'scroll' },
      xAxis: {
        type: 'category',
        data: labels,
        axisLabel: { color: '#8b949e', hideOverlap: true },
        axisLine: { lineStyle: { color: '#2a313a' } },
      },
      yAxis: {
        type: logScale ? 'log' : 'value',
        axisLabel: { color: '#8b949e' },
        splitLine: { lineStyle: { color: '#21262d' } },
      },
      series: data.series.map((series) => ({
        name: series.protocol,
        type: 'bar' as const,
        stack: 'total',
        data: series[metric],
        itemStyle: { color: series.protocol === 'Other' ? '#64748b' : protocolColor(series.protocol) },
        barMaxWidth: 22,
      })),
    };
  }, [protocolQuery.data, metric, logScale]);

  const lengthsOption = useMemo<EChartsOption>(() => {
    const items = lengthsQuery.data?.items ?? [];
    return {
      grid: { left: 52, right: 16, top: 20, bottom: 36 },
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      xAxis: {
        type: 'category',
        data: items.map((item) => item.range),
        axisLabel: { color: '#8b949e' },
        axisLine: { lineStyle: { color: '#2a313a' } },
      },
      yAxis: { type: 'value', axisLabel: { color: '#8b949e' }, splitLine: { lineStyle: { color: '#21262d' } } },
      series: [
        {
          name: '包数',
          type: 'bar',
          data: items.map((item) => item.packets),
          itemStyle: { color: '#3b82f6' },
          barMaxWidth: 36,
        },
      ],
    };
  }, [lengthsQuery.data]);

  const eventsOption = useMemo<EChartsOption>(() => {
    const data = eventsQuery.data;
    if (!data || data.items.length === 0) return {};
    const labels = timelineLabels(data.start_ts, data.bucket_ns, data.items.length);
    const series: Array<{ key: keyof (typeof data.items)[number]; name: string; color: string }> = [
      { key: 'syn', name: 'SYN', color: '#60a5fa' },
      { key: 'fin', name: 'FIN', color: '#34d399' },
      { key: 'rst', name: 'RST', color: '#f87171' },
      { key: 'retrans', name: '重传', color: '#fbbf24' },
      { key: 'dup_ack', name: '重复 ACK', color: '#a78bfa' },
      { key: 'zero_window', name: '零窗口', color: '#fb923c' },
      { key: 'gap', name: '缺口', color: '#f472b6' },
    ];
    return {
      grid: { left: 48, right: 16, top: 34, bottom: 36 },
      tooltip: { trigger: 'axis' },
      legend: { top: 0, textStyle: { color: '#8b949e' }, type: 'scroll' },
      xAxis: {
        type: 'category',
        data: labels,
        axisLabel: { color: '#8b949e', hideOverlap: true },
        axisLine: { lineStyle: { color: '#2a313a' } },
      },
      yAxis: { type: 'value', axisLabel: { color: '#8b949e' }, splitLine: { lineStyle: { color: '#21262d' } } },
      series: series.map((item) => ({
        name: item.name,
        type: 'line' as const,
        showSymbol: false,
        data: data.items.map((bucket) => bucket[item.key]),
        lineStyle: { color: item.color },
        itemStyle: { color: item.color },
      })),
    };
  }, [eventsQuery.data]);

  const flagsOption = useMemo<EChartsOption>(() => {
    const items = (flagsQuery.data?.items ?? []).slice(0, 12);
    return {
      grid: { left: 130, right: 24, top: 12, bottom: 28 },
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      xAxis: { type: 'value', axisLabel: { color: '#8b949e' }, splitLine: { lineStyle: { color: '#21262d' } } },
      yAxis: {
        type: 'category',
        inverse: true,
        data: items.map((item) => formatTCPFlags(item.flags)),
        axisLabel: { color: '#c9d1d9' },
        axisLine: { lineStyle: { color: '#2a313a' } },
      },
      series: [
        {
          name: '包数',
          type: 'bar',
          data: items.map((item) => item.packets),
          itemStyle: { color: '#a78bfa' },
          barMaxWidth: 20,
        },
      ],
    };
  }, [flagsQuery.data]);

  const servicesOption = useMemo<EChartsOption>(() => {
    const items = servicesQuery.data?.items ?? [];
    return {
      grid: { left: 138, right: 24, top: 12, bottom: 28 },
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      xAxis: { type: 'value', axisLabel: { color: '#8b949e' }, splitLine: { lineStyle: { color: '#21262d' } } },
      yAxis: {
        type: 'category',
        inverse: true,
        data: items.map((item) => `${item.transport}/${item.port}${item.service ? ` ${item.service}` : ''}`),
        axisLabel: { color: '#c9d1d9' },
        axisLine: { lineStyle: { color: '#2a313a' } },
      },
      series: [
        {
          name: '字节数',
          type: 'bar',
          data: items.map((item) => item.bytes),
          itemStyle: { color: protocolColor(items[0]?.transport ?? 'TCP') },
          barMaxWidth: 20,
        },
      ],
    };
  }, [servicesQuery.data]);

  const protocolData = protocolQuery.data;
  const protocolEmpty = !protocolData || protocolData.series.length === 0;
  const eventsEmpty = !eventsQuery.data || eventsQuery.data.items.length === 0;
  const flagsItems = flagsQuery.data?.items ?? [];
  const serviceItems = servicesQuery.data?.items ?? [];
  const lengthsItems = lengthsQuery.data?.items ?? [];

  return (
    <div>
      <div className="chart-grid">
        <div className="chart-card-wide">
          <ChartFrame
            title="协议吞吐"
            extra={
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Segmented
                  size="small"
                  value={metric}
                  options={[
                    { label: '字节', value: 'bytes' },
                    { label: '包数', value: 'packets' },
                  ]}
                  onChange={(value) => setMetric(value as Metric)}
                />
                <Button size="small" type={logScale ? 'primary' : 'default'} onClick={() => setLogScale((value) => !value)}>
                  对数坐标
                </Button>
              </div>
            }
            loading={protocolQuery.isPending}
            error={protocolQuery.error}
            empty={protocolEmpty}
            emptyText="暂无协议吞吐数据"
          >
            <EChart option={protocolOption} height={300} />
          </ChartFrame>
        </div>
        <ChartFrame
          title="包长分布"
          loading={lengthsQuery.isPending}
          error={lengthsQuery.error}
          empty={lengthsItems.every((item) => item.packets === 0)}
          emptyText="暂无包长数据"
        >
          <EChart option={lengthsOption} height={260} />
        </ChartFrame>
        <ChartFrame
          title="TCP 事件"
          loading={eventsQuery.isPending}
          error={eventsQuery.error}
          empty={eventsEmpty}
          emptyText="暂无 TCP 事件"
        >
          <EChart option={eventsOption} height={280} />
        </ChartFrame>
        <ChartFrame
          title="TCP 标志分布"
          loading={flagsQuery.isPending}
          error={flagsQuery.error}
          empty={flagsItems.length === 0}
          emptyText="暂无 TCP 标志数据"
        >
          <EChart option={flagsOption} height={280} />
        </ChartFrame>
        <ChartFrame
          title="TOP 服务端口"
          loading={servicesQuery.isPending}
          error={servicesQuery.error}
          empty={serviceItems.length === 0}
          emptyText="暂无服务端口数据"
        >
          <EChart option={servicesOption} height={280} />
        </ChartFrame>
      </div>
      <div className="page-subtitle">
        图表按整份抓包统计；包长单位为字节，服务端口按传输层/端口聚合（共 {formatCount(lengthsItems.reduce((sum, item) => sum + item.packets, 0))} 包，
        最大桶 {formatBytes(Math.max(0, ...lengthsItems.map((item) => item.bytes)))}）。
      </div>
    </div>
  );
}
```

`web/src/pages/workspace/Topology/index.tsx`（完整文件）：

```tsx
import { useMemo, useState } from 'react';
import { Alert, Card, Empty, Segmented, Spin } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import { getTrafficTopology } from '../../../api/traffic';
import type { Capture } from '../../../api/types';
import { EChart, type ChartEventHandlers } from '../../../components/EChart';
import { formatCount } from '../../../lib/format';
import { endpointFilter } from '../../../lib/traffic';
import {
  buildTopologyOption,
  TOPOLOGY_KIND_COLORS,
  TOPOLOGY_KIND_LABELS,
  TOPOLOGY_KINDS,
} from '../../../lib/topology';

export default function Topology() {
  const capture = useOutletContext<Capture>();
  const navigate = useNavigate();
  const [nodeLimit, setNodeLimit] = useState(50);
  const query = useQuery({
    queryKey: ['traffic', 'topology', capture.id, nodeLimit],
    queryFn: () => getTrafficTopology(capture.id, nodeLimit, 100),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const option = useMemo(() => buildTopologyOption(query.data ?? { nodes: [], edges: [], total_hosts: 0 }), [query.data]);
  const onEvents = useMemo<ChartEventHandlers>(
    () => ({
      dblclick: (params: unknown) => {
        const event = params as { dataType?: string; data?: { id?: string; name?: string } };
        const ip = event.data?.id ?? event.data?.name;
        if (event.dataType === 'node' && ip) {
          navigate(
            `/captures/${capture.id}/packets?${new URLSearchParams({ filter: endpointFilter(ip) }).toString()}`,
          );
        }
      },
    }),
    [capture.id, navigate],
  );

  const data = query.data;
  let body;
  if (query.isPending) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (query.isError) {
    body = <Alert type="error" showIcon message="加载拓扑失败" description={errorMessage(query.error)} />;
  } else if (!data || data.nodes.length === 0) {
    body = <Empty description="暂无拓扑数据" />;
  } else {
    body = <EChart option={option} height={540} onEvents={onEvents} />;
  }

  return (
    <Card
      title="拓扑图"
      extra={
        <Segmented
          size="small"
          value={nodeLimit}
          options={[
            { label: '20 节点', value: 20 },
            { label: '50 节点', value: 50 },
            { label: '100 节点', value: 100 },
          ]}
          onChange={(value) => setNodeLimit(value as number)}
        />
      }
    >
      <div className="topology-toolbar">
        <div className="topology-legend">
          {TOPOLOGY_KINDS.map((kind) => (
            <span key={kind} className="topology-legend-item">
              <span className="legend-dot" style={{ background: TOPOLOGY_KIND_COLORS[kind] }} />
              {TOPOLOGY_KIND_LABELS[kind]}
            </span>
          ))}
        </div>
        <span className="page-subtitle">
          节点大小表示流量，连线表示主机对流量；拖拽可调整布局，双击节点查看其数据包。
        </span>
      </div>
      {data && (
        <div className="page-subtitle" style={{ marginBottom: 8 }}>
          显示主机 {formatCount(data.nodes.length)} / {formatCount(data.total_hosts)}，连线 {formatCount(data.edges.length)} 条
          {data.total_hosts > data.nodes.length ? '（按流量取前 N 台主机）' : ''}
        </div>
      )}
      {body}
    </Card>
  );
}
```

`web/src/pages/workspace/index.tsx`（整文件替换）：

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
      { path: 'charts', label: '图表' },
      { path: 'topology', label: '拓扑' },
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

`web/src/App.tsx`（整文件替换）：

```tsx
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { App as AntdApp, ConfigProvider, theme } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router';
import CapturesPage from './pages/CapturesPage';
import Workspace from './pages/workspace';
import Charts from './pages/workspace/Charts';
import Conversations from './pages/workspace/Conversations';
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
                <Route path="charts" element={<Charts />} />
                <Route path="topology" element={<Topology />} />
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

`web/src/styles/global.css`（整文件替换）：

```css
:root {
  color-scheme: dark;
}

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  background: #0f1216;
  color: #c9d1d9;
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, 'Noto Sans SC', sans-serif;
}

a {
  color: #60a5fa;
  text-decoration: none;
}

a:hover {
  text-decoration: underline;
}

.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
}

.packet-table .ant-table-cell {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
}

.page {
  max-width: 1440px;
  margin: 0 auto;
  padding: 24px;
}

.page-header {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  margin-bottom: 16px;
}

.page-header h1 {
  margin: 0;
  font-size: 24px;
  font-weight: 600;
}

.page-subtitle {
  color: #8b949e;
  font-size: 13px;
}

.upload-box {
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 16px;
  margin-bottom: 16px;
}

.upload-hint {
  color: #8b949e;
  font-size: 13px;
  margin-top: 8px;
}

.workspace-top {
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 16px 20px;
  margin-bottom: 12px;
}

.workspace-title-row {
  display: flex;
  align-items: baseline;
  flex-wrap: wrap;
  gap: 12px;
}

.workspace-title-row h4 {
  margin: 0;
  font-size: 20px;
}

.workspace-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  color: #8b949e;
  font-size: 13px;
  margin-top: 8px;
}

.workspace-meta strong {
  color: #c9d1d9;
  font-weight: 500;
}

.progress-row {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-top: 12px;
}

.progress-row .ant-progress {
  flex: 1;
  margin: 0;
}

.progress-label {
  font-size: 13px;
  color: #8b949e;
  white-space: nowrap;
}

.workspace-shell {
  display: grid;
  grid-template-columns: 180px minmax(0, 1fr);
  gap: 20px;
  align-items: start;
}

.workspace-sidebar {
  position: sticky;
  top: 16px;
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.workspace-back-link {
  font-size: 13px;
}

.workspace-sidebar-title {
  font-size: 13px;
  font-weight: 600;
  color: #c9d1d9;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  padding-bottom: 6px;
  border-bottom: 1px solid #21262d;
}

.workspace-view-switch {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.nav-section {
  margin-top: 10px;
  margin-bottom: 4px;
  padding: 0 8px;
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.06em;
  color: #8b949e;
}

.workspace-nav-link {
  display: block;
  padding: 7px 10px;
  border-radius: 6px;
  color: #c9d1d9;
  font-size: 13px;
}

.workspace-nav-link:hover {
  background: #1f2937;
  text-decoration: none;
}

.workspace-nav-link.active {
  background: #1d4ed84d;
  color: #ffffff;
  font-weight: 500;
}

.workspace-main {
  min-width: 0;
}

@media (max-width: 900px) {
  .workspace-shell {
    grid-template-columns: minmax(0, 1fr);
  }

  .workspace-sidebar {
    position: static;
  }

  .workspace-view-switch {
    flex-direction: row;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px;
  }

  .nav-section {
    margin-top: 0;
    width: 100%;
  }
}

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin-bottom: 16px;
}

.kpi-card {
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 14px 16px;
}

.kpi-label {
  font-size: 12px;
  color: #8b949e;
  margin-bottom: 6px;
}

.kpi-value {
  font-size: 20px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}

.chart-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
  gap: 16px;
  margin-bottom: 16px;
}

.donut-layout {
  display: flex;
  align-items: center;
  gap: 12px;
}

.donut-chart {
  flex: 0 0 54%;
  min-width: 0;
}

.donut-legend {
  flex: 1;
  min-width: 0;
  max-height: 260px;
  overflow: auto;
}

.legend-row {
  display: grid;
  grid-template-columns: 12px 1fr auto auto;
  gap: 8px;
  align-items: center;
  font-size: 13px;
  padding: 3px 0;
}

.legend-dot {
  width: 10px;
  height: 10px;
  border-radius: 2px;
}

.legend-name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.legend-value,
.legend-percent {
  color: #8b949e;
  font-variant-numeric: tabular-nums;
  text-align: right;
}

.top-list-row {
  display: grid;
  grid-template-columns: minmax(120px, 2fr) minmax(120px, 2fr) 64px 80px 90px 90px;
  gap: 10px;
  align-items: center;
  font-size: 13px;
  padding: 5px 0;
  border-bottom: 1px solid #21262d;
}

.top-list-row.endpoint {
  grid-template-columns: minmax(120px, 1.4fr) 70px 90px minmax(160px, 1.5fr) 90px;
}

.top-list-row.header {
  color: #8b949e;
  font-size: 12px;
  font-weight: 500;
}

.top-list-row .ellipsis {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.top-list-row .num {
  text-align: right;
  font-variant-numeric: tabular-nums;
}

.ratio-bar {
  width: 100%;
  height: 6px;
  background: #21262d;
  border-radius: 3px;
  overflow: hidden;
}

.ratio-fill {
  display: block;
  height: 100%;
  background: #3b82f6;
  border-radius: 3px;
}

.filter-panel {
  display: flex;
  flex-direction: column;
  gap: 10px;
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 12px;
  margin-bottom: 12px;
}

.filter-expression-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.filter-expression-row .ant-input {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
}

.filter-label {
  color: #8b949e;
  font-size: 12px;
  font-weight: 600;
  letter-spacing: 0.04em;
  flex: none;
}

.filter-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
}

.filter-bar .ant-select {
  min-width: 240px;
}

.filter-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.table-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 8px;
  flex-wrap: wrap;
}

.table-toolbar-left,
.table-toolbar-right {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.packet-layout {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 16px;
}

.packet-detail-grid {
  display: grid;
  grid-template-columns: minmax(320px, 5fr) minmax(360px, 6fr);
  gap: 16px;
}

@media (max-width: 1000px) {
  .packet-detail-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}

.tree-panel,
.hex-panel {
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  min-width: 0;
}

.panel-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 12px;
  border-bottom: 1px solid #2a313a;
  font-size: 13px;
  font-weight: 500;
}

.tree-body {
  max-height: 520px;
  overflow: auto;
  padding: 6px 0;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
  font-size: 12.5px;
  line-height: 22px;
}

.tree-row {
  display: flex;
  align-items: center;
  white-space: nowrap;
  cursor: pointer;
  padding-right: 10px;
  user-select: none;
}

.tree-row:hover {
  background: #1f2937;
}

.tree-row.selected {
  background: #1d4ed84d;
  outline: 1px solid #3b82f6;
  outline-offset: -1px;
}

.tree-caret {
  display: inline-block;
  width: 16px;
  text-align: center;
  color: #8b949e;
  flex: none;
}

.tree-caret.empty {
  visibility: hidden;
}

.tree-label {
  overflow: hidden;
  text-overflow: ellipsis;
}

.hex-body {
  max-height: 520px;
  overflow: auto;
  padding: 8px 10px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
  font-size: 12.5px;
  line-height: 20px;
  white-space: pre;
}

.hex-row {
  display: flex;
  align-items: center;
}

.hex-offset {
  color: #8b949e;
  width: 60px;
  flex: none;
  text-align: right;
  padding-right: 12px;
  user-select: none;
}

.hex-bytes {
  display: flex;
  flex: none;
}

.hex-byte {
  display: inline-block;
  width: 22px;
  text-align: center;
  border-radius: 2px;
  cursor: pointer;
}

.hex-byte.empty,
.hex-ascii.empty {
  cursor: default;
}

.hex-byte.highlighted,
.hex-ascii.highlighted {
  background: #3b82f680;
  color: #ffffff;
}

.hex-ascii {
  margin-left: 12px;
  color: #8b949e;
  display: inline-flex;
}

.hex-ascii-char {
  cursor: pointer;
  width: 8px;
  text-align: center;
}

.hex-ascii-char.highlighted {
  background: #3b82f680;
  color: #ffffff;
}

.packet-row-selected > td {
  background: #1d4ed84d !important;
}

.detail-placeholder {
  background: #161b22;
  border: 1px dashed #2a313a;
  border-radius: 8px;
  padding: 32px;
  color: #8b949e;
  text-align: center;
}

.chart-card-wide {
  grid-column: 1 / -1;
}

.topology-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 8px;
}

.topology-legend {
  display: flex;
  align-items: center;
  gap: 14px;
  flex-wrap: wrap;
  font-size: 13px;
}

.topology-legend-item {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build && pnpm e2e`

Expected: PASS（Vitest 11 个文件 52 个测试、构建成功、既有 Playwright 验收 1 个通过）。

- [ ] **Step 5: 提交**

```bash
git add web/src/components/EChart.tsx web/src/lib/traffic.ts web/src/lib/traffic.test.ts web/src/lib/topology.ts web/src/lib/topology.test.ts web/src/pages/workspace/Charts/index.tsx web/src/pages/workspace/Topology/index.tsx web/src/pages/workspace/index.tsx web/src/App.tsx web/src/styles/global.css
git commit -m "feat: add charts and topology pages"
```

---

### Task 7: 数据包页时间范围框选与扩展 Playwright 验收

**Files:**
- Modify: `web/src/lib/traffic.ts`
- Modify: `web/src/lib/traffic.test.ts`
- Create: `web/src/pages/workspace/Packets/TimeRangeBrush.tsx`
- Modify: `web/src/pages/workspace/Packets/index.tsx`
- Modify: `web/src/styles/global.css`
- Test: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: Task 4 的 `from`/`to` 查询参数与 `nsToRfc3339`、Task 5/6 的页面与侧栏、Task 3 的图表/拓扑 API。
- Produces: `lib/traffic.ts` 的 `bandRange`（首桶开始到末桶 `+ bucket_ns - 1ns` 的 RFC3339Nano 区间）与 `isWithinRange`；`TimeRangeBrush` 组件（拖动选择、预览、双击/按钮清除）；数据包页接入 `/stats/timeline` 并把 `from`/`to` 写入 URL（回第 1 页、清除选中包），导出沿用时间范围；扩展后的 Playwright 验收覆盖全部流量页面与时间框选。

最后实现数据包页的时间范围框选，并用端到端验收串起阶段 2b 的全部页面与交互。

- [ ] **Step 1: 写失败测试**

`traffic.test.ts` 增加 `bandRange`/`isWithinRange` 测试；`acceptance.spec.ts` 扩展为：协议分层表、IPv4 会话 3 行并点击首行跳转 35 包、TCP 会话/IPv4 端点/服务端口 Tab、图表 5 个 canvas、拓扑 1 个 canvas 与图例、时间范围拖动后包数下降且 URL 含 from/to、双击清除恢复 105 包，并保留全部原有断言。RED 时 `bandRange`/`isWithinRange` 未导出导致 Vitest 失败。

`web/src/lib/traffic.test.ts`（整文件替换）：

```ts
import { describe, expect, it } from 'vitest';
import type { TrafficConversation } from '../api/types';
import { bandRange, conversationFilter, endpointFilter, isWithinRange, portFilter, timelineLabels } from './traffic';

const base: TrafficConversation = {
  a: '10.0.0.1',
  b: '8.8.8.8',
  a_port: 1234,
  b_port: 80,
  transport: 'TCP',
  packets: 2,
  bytes: 200,
  packets_ab: 1,
  bytes_ab: 80,
  packets_ba: 1,
  bytes_ba: 120,
  first_ts: '2026-07-29T11:58:44Z',
  last_ts: '2026-07-29T11:58:45Z',
  duration_s: 1,
  rate_bps: 1600,
};

describe('traffic filter expressions', () => {
  it('builds IP pair filters', () => {
    expect(conversationFilter('ipv4', base)).toBe('ip.addr==10.0.0.1 && ip.addr==8.8.8.8');
    expect(conversationFilter('ipv6', base)).toBe('ip.addr==10.0.0.1 && ip.addr==8.8.8.8');
  });

  it('adds transport and unique ports for TCP/UDP conversations', () => {
    expect(conversationFilter('tcp', base)).toBe(
      'tcp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8 && tcp.port==1234 && tcp.port==80',
    );
    expect(conversationFilter('udp', base)).toBe(
      'udp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8 && udp.port==1234 && udp.port==80',
    );
    expect(conversationFilter('tcp', { ...base, a_port: 80, b_port: 80 })).toBe(
      'tcp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8 && tcp.port==80',
    );
    expect(conversationFilter('tcp', { ...base, a_port: null, b_port: null })).toBe(
      'tcp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8',
    );
  });

  it('builds Ethernet, endpoint and port filters', () => {
    expect(conversationFilter('eth', { ...base, a: 'aa:aa:aa:aa:aa:aa', b: 'bb:bb:bb:bb:bb:bb' })).toBe(
      'eth.addr==aa:aa:aa:aa:aa:aa && eth.addr==bb:bb:bb:bb:bb:bb',
    );
    expect(endpointFilter('10.0.0.1')).toBe('ip.addr==10.0.0.1');
    expect(portFilter('TCP', 443)).toBe('tcp && tcp.port==443');
    expect(portFilter('UDP', 53)).toBe('udp && udp.port==53');
  });

  it('derives bucket labels from a nanosecond start and bucket width', () => {
    expect(timelineLabels('', 1_000_000_000, 3)).toEqual([]);
    expect(timelineLabels('2026-07-29T11:58:42Z', 1_000_000_000, 0)).toEqual([]);
    const labels = timelineLabels('2026-07-29T11:58:42Z', 1_500_000_000, 3);
    expect(labels).toHaveLength(3);
    for (const label of labels) expect(label).toMatch(/^\d{2}:\d{2}:\d{2}$/);
  });

  it('computes inclusive bucket ranges and membership checks', () => {
    const timestamps = [
      '2026-07-29T11:58:42Z',
      '2026-07-29T11:58:43Z',
      '2026-07-29T11:58:44Z',
      null,
    ];
    expect(bandRange(timestamps, 1_000_000_000, 2, 1)).toEqual({
      from: '2026-07-29T11:58:43Z',
      to: '2026-07-29T11:58:44.999999999Z',
    });
    expect(bandRange(timestamps, 0, 0, 1)).toBeNull();
    expect(bandRange([], 1, 0, 0)).toBeNull();
    expect(bandRange([null], 1, 0, 0)).toBeNull();
    expect(bandRange(timestamps, 1_000_000_000, 0, 3)).toBeNull();
    expect(isWithinRange('2026-07-29T11:58:43Z', '', '')).toBe(true);
    expect(isWithinRange('2026-07-29T11:58:43Z', '2026-07-29T11:58:43Z', '2026-07-29T11:58:44Z')).toBe(true);
    expect(isWithinRange('2026-07-29T11:58:42Z', '2026-07-29T11:58:43Z', '2026-07-29T11:58:44Z')).toBe(false);
    expect(isWithinRange('2026-07-29T11:58:45Z', '', '2026-07-29T11:58:44Z')).toBe(false);
    expect(isWithinRange(null, '', '')).toBe(false);
    expect(isWithinRange('bad', '2026-07-29T11:58:43Z', '')).toBe(false);
  });
});
```

`web/e2e/acceptance.spec.ts`（整文件替换）：

```ts
import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { buildDemoPcap } from './fixtures';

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

  await nav.getByText('拓扑', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/topology$/);
  await expect(page.locator('.topology-legend')).toContainText('内网');
  await expect(page.getByText(/显示主机/)).toBeVisible();
  await expect(page.locator('canvas')).toHaveCount(1, { timeout: 10_000 });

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
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm test`

Expected: FAIL（`bandRange`/`isWithinRange` 未导出）。

- [ ] **Step 3: 写实现**

`TimeRangeBrush` 用指针捕获把鼠标横坐标映射到桶索引，松开时调用 `bandRange` 更新 URL；柱条按选中范围高亮并显示预览；`Packets` 页新增 timeline 查询与组件，重置/清除同步清空 from/to。

`web/src/lib/traffic.ts`（整文件替换）：

```ts
import type { TrafficConversation } from '../api/types';
import { formatAxisTime, nsToRfc3339, rfc3339ToNs } from './time';

export type ConversationFilterKind = 'ipv4' | 'ipv6' | 'tcp' | 'udp' | 'eth';

export function conversationFilter(kind: ConversationFilterKind, item: TrafficConversation): string {
  if (kind === 'eth') {
    return `eth.addr==${item.a} && eth.addr==${item.b}`;
  }
  if (kind === 'tcp' || kind === 'udp') {
    const parts = [kind, `ip.addr==${item.a}`, `ip.addr==${item.b}`];
    const ports = new Set<number>();
    if (item.a_port !== null) ports.add(item.a_port);
    if (item.b_port !== null) ports.add(item.b_port);
    for (const port of ports) parts.push(`${kind}.port==${port}`);
    return parts.join(' && ');
  }
  return `ip.addr==${item.a} && ip.addr==${item.b}`;
}

export function endpointFilter(ip: string): string {
  return `ip.addr==${ip}`;
}

export function portFilter(transport: string, port: number): string {
  const proto = transport.toLowerCase();
  return `${proto} && ${proto}.port==${port}`;
}

export function timelineLabels(startTs: string, bucketNs: number, count: number): string[] {
  if (!startTs || count <= 0) return [];
  const start = rfc3339ToNs(startTs);
  const step = BigInt(bucketNs);
  return Array.from({ length: count }, (_, index) => formatAxisTime(start + step * BigInt(index)));
}

export function bandRange(
  timestamps: Array<string | null>,
  bucketNs: number,
  startIndex: number,
  endIndex: number,
): { from: string; to: string } | null {
  if (timestamps.length === 0 || bucketNs <= 0) return null;
  const first = Math.max(0, Math.min(timestamps.length - 1, Math.min(startIndex, endIndex)));
  const last = Math.max(0, Math.min(timestamps.length - 1, Math.max(startIndex, endIndex)));
  const firstTs = timestamps[first];
  const lastTs = timestamps[last];
  if (!firstTs || !lastTs) return null;
  try {
    const fromNs = rfc3339ToNs(firstTs);
    const toNs = rfc3339ToNs(lastTs) + BigInt(bucketNs) - 1n;
    return { from: nsToRfc3339(fromNs), to: nsToRfc3339(toNs) };
  } catch {
    return null;
  }
}

export function isWithinRange(ts: string | null, from: string, to: string): boolean {
  if (!ts) return false;
  if (!from && !to) return true;
  try {
    const ns = rfc3339ToNs(ts);
    if (from && ns < rfc3339ToNs(from)) return false;
    if (to && ns > rfc3339ToNs(to)) return false;
    return true;
  } catch {
    return false;
  }
}
```

`web/src/pages/workspace/Packets/TimeRangeBrush.tsx`（完整文件）：

```tsx
import { useRef, useState } from 'react';
import { Button, Spin } from 'antd';
import type { TimelineBucket } from '../../../api/types';
import { formatLocalDateTime } from '../../../lib/time';
import { bandRange, isWithinRange } from '../../../lib/traffic';

function indexAt(clientX: number, element: HTMLDivElement, count: number): number {
  const rect = element.getBoundingClientRect();
  if (rect.width <= 0 || count === 0) return 0;
  const ratio = (clientX - rect.left) / rect.width;
  return Math.max(0, Math.min(count - 1, Math.floor(ratio * count)));
}

export function TimeRangeBrush({
  items,
  bucketNs,
  loading,
  from,
  to,
  onChange,
  onClear,
}: {
  items: TimelineBucket[];
  bucketNs: number;
  loading: boolean;
  from: string;
  to: string;
  onChange: (from: string, to: string) => void;
  onClear: () => void;
}) {
  const brushRef = useRef<HTMLDivElement>(null);
  const [dragStart, setDragStart] = useState<number | null>(null);
  const [dragEnd, setDragEnd] = useState<number | null>(null);
  const maxPackets = items.reduce((max, item) => Math.max(max, item.packets), 0);
  const timestamps = items.map((item) => item.ts);
  const active = Boolean(from || to);

  const handlePointerDown = (event: React.PointerEvent<HTMLDivElement>) => {
    if (items.length === 0) return;
    const index = indexAt(event.clientX, event.currentTarget, items.length);
    event.currentTarget.setPointerCapture(event.pointerId);
    setDragStart(index);
    setDragEnd(index);
  };

  const handlePointerMove = (event: React.PointerEvent<HTMLDivElement>) => {
    if (dragStart === null) return;
    setDragEnd(indexAt(event.clientX, event.currentTarget, items.length));
  };

  const handlePointerUp = (event: React.PointerEvent<HTMLDivElement>) => {
    if (dragStart === null) return;
    const end = indexAt(event.clientX, event.currentTarget, items.length);
    const start = dragStart;
    setDragStart(null);
    setDragEnd(null);
    const range = bandRange(timestamps, bucketNs, start, end);
    if (range) onChange(range.from, range.to);
  };

  const handleDoubleClick = () => {
    if (active) onClear();
  };

  const previewStart = dragStart !== null && dragEnd !== null ? Math.min(dragStart, dragEnd) : null;
  const previewEnd = dragStart !== null && dragEnd !== null ? Math.max(dragStart, dragEnd) : null;

  return (
    <div className="time-range-panel">
      <div className="time-range-head">
        <span className="filter-label">时间范围</span>
        <span className="page-subtitle">
          {active
            ? `${from ? formatLocalDateTime(from) : '最早'} — ${to ? formatLocalDateTime(to) : '最晚'}`
            : '图表上拖动选择时间范围 · 双击清除'}
        </span>
        {active && (
          <Button size="small" onClick={onClear}>
            清除范围
          </Button>
        )}
      </div>
      {loading && items.length === 0 ? (
        <Spin size="small" />
      ) : items.length === 0 ? (
        <span className="page-subtitle">暂无时间轴数据</span>
      ) : (
        <div
          className="time-range-brush"
          data-testid="time-range-brush"
          ref={brushRef}
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onDoubleClick={handleDoubleClick}
          title="拖动选择时间范围，双击清除"
        >
          {items.map((item, index) => {
            const selected = active && isWithinRange(item.ts, from, to);
            const preview = previewStart !== null && previewEnd !== null && index >= previewStart && index <= previewEnd;
            const height = maxPackets > 0 ? Math.max(4, Math.round((item.packets / maxPackets) * 100)) : 4;
            return (
              <div
                key={item.ts ?? index}
                data-bucket-index={index}
                className={`time-range-bar${selected ? ' selected' : ''}${preview ? ' preview' : ''}`}
                style={{ height: `${height}%` }}
                title={`${item.packets} 包 / ${item.bytes} 字节`}
              />
            );
          })}
        </div>
      )}
    </div>
  );
}
```

`web/src/pages/workspace/Packets/index.tsx`（整文件替换）：

```tsx
import { useCallback, useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Alert, Button, Dropdown, Segmented, Spin, Table } from 'antd';
import type { TableProps } from 'antd';
import { useOutletContext, useSearchParams } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import { getPacket, listPackets, packetExportUrl } from '../../../api/packets';
import { getTimeline } from '../../../api/stats';
import type { Capture, Packet } from '../../../api/types';
import { formatCount } from '../../../lib/format';
import {
  defaultPacketQuery,
  PAGE_SIZES,
  parsePacketQuery,
  serializePacketQuery,
  toApiParams,
  type PacketQuery,
  type PacketSort,
} from '../../../lib/filters';
import { protocolColor } from '../../../lib/protocol';
import { formatAbsoluteNs, formatRelativeNs, rfc3339ToNs } from '../../../lib/time';
import { FilterBar } from './FilterBar';
import { PacketDetail } from './PacketDetail';
import { TimeRangeBrush } from './TimeRangeBrush';

type TimeMode = 'relative' | 'absolute';

function triggerDownload(url: string) {
  const link = document.createElement('a');
  link.href = url;
  link.download = '';
  document.body.appendChild(link);
  link.click();
  link.remove();
}

export default function Packets() {
  const capture = useOutletContext<Capture>();
  const [searchParams, setSearchParams] = useSearchParams();
  const query = useMemo(() => parsePacketQuery(searchParams.toString()), [searchParams]);
  const apiParams = useMemo(() => toApiParams(query).toString(), [query]);
  const [timeMode, setTimeMode] = useState<TimeMode>('relative');

  const packetsQuery = useQuery({
    queryKey: ['packets', capture.id, apiParams],
    queryFn: () => listPackets(capture.id, query),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const timelineQuery = useQuery({
    queryKey: ['stats', 'timeline', capture.id],
    queryFn: () => getTimeline(capture.id),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const selectedId = query.packetId;
  const detailQuery = useQuery({
    queryKey: ['packet', selectedId],
    queryFn: () => getPacket(selectedId as number),
    enabled: selectedId !== null,
    staleTime: 5 * 60 * 1000,
  });

  const updateQuery = useCallback(
    (next: PacketQuery, replace = false) => {
      setSearchParams(new URLSearchParams(serializePacketQuery(next)), { replace });
    },
    [setSearchParams],
  );

  const items = packetsQuery.data?.items ?? [];

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'ArrowUp' && event.key !== 'ArrowDown') return;
      const target = event.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.isContentEditable ||
          target.closest('.ant-select'))
      ) {
        return;
      }
      if (items.length === 0) return;
      event.preventDefault();
      const currentIndex = items.findIndex((packet) => packet.id === query.packetId);
      let nextIndex: number;
      if (currentIndex === -1) {
        nextIndex = event.key === 'ArrowDown' ? 0 : items.length - 1;
      } else {
        nextIndex = Math.min(
          items.length - 1,
          Math.max(0, currentIndex + (event.key === 'ArrowDown' ? 1 : -1)),
        );
      }
      const next = items[nextIndex];
      if (next.id !== query.packetId) {
        updateQuery({ ...query, packetId: next.id }, true);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [items, query, updateQuery]);

  let baseNs: bigint | null = null;
  if (capture.first_ts) {
    try {
      baseNs = rfc3339ToNs(capture.first_ts);
    } catch {
      baseNs = null;
    }
  }

  const formatPacketTime = (packet: Packet): string => {
    try {
      const ns = BigInt(packet.ts_ns);
      if (timeMode === 'absolute') return formatAbsoluteNs(ns);
      const base = baseNs ?? ns;
      return formatRelativeNs(ns, base);
    } catch {
      return packet.timestamp;
    }
  };

  const sortOrderFor = (key: PacketSort): 'ascend' | 'descend' | null => {
    if (query.sort !== key) return null;
    return query.order === 'asc' ? 'ascend' : 'descend';
  };

  const columns: TableProps<Packet>['columns'] = [
    { title: '序号', key: 'seq', dataIndex: 'seq', width: 80, align: 'right', sorter: true, sortOrder: sortOrderFor('seq') },
    {
      title: '时间',
      key: 'time',
      width: 190,
      sorter: true,
      sortOrder: sortOrderFor('time'),
      render: (_, packet) => <span className="mono">{formatPacketTime(packet)}</span>,
    },
    { title: '源', key: 'src', dataIndex: 'src', ellipsis: true, sorter: true, sortOrder: sortOrderFor('src') },
    {
      title: '源端口',
      key: 'src_port',
      dataIndex: 'src_port',
      width: 90,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('src_port'),
      render: (value: number | null) => <span className="mono">{value ?? '—'}</span>,
    },
    { title: '目的', key: 'dst', dataIndex: 'dst', ellipsis: true, sorter: true, sortOrder: sortOrderFor('dst') },
    {
      title: '目的端口',
      key: 'dst_port',
      dataIndex: 'dst_port',
      width: 90,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('dst_port'),
      render: (value: number | null) => <span className="mono">{value ?? '—'}</span>,
    },
    {
      title: '协议',
      key: 'protocol',
      dataIndex: 'protocol',
      width: 100,
      sorter: true,
      sortOrder: sortOrderFor('protocol'),
      render: (value: string) => (
        <span style={{ color: protocolColor(value), fontWeight: 500 }}>{value || '—'}</span>
      ),
    },
    {
      title: '长度',
      key: 'length',
      dataIndex: 'wire_len',
      width: 90,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('length'),
      render: (value: number) => <span className="mono">{value}</span>,
    },
    {
      title: 'Info',
      key: 'info',
      dataIndex: 'info',
      ellipsis: true,
      render: (value: string) => <span className="mono">{value}</span>,
    },
  ];

  const handleTableChange: TableProps<Packet>['onChange'] = (_pagination, _filters, sorter, extra) => {
    if (extra.action !== 'sort') return;
    const result = Array.isArray(sorter) ? sorter[0] : sorter;
    if (!result?.order) {
      updateQuery({ ...query, sort: 'seq', order: 'asc', page: 1, packetId: null });
      return;
    }
    const sort = (result.columnKey ?? 'seq') as PacketSort;
    updateQuery({
      ...query,
      sort,
      order: result.order === 'ascend' ? 'asc' : 'desc',
      page: 1,
      packetId: null,
    });
  };

  return (
    <div className="packet-layout">
      <TimeRangeBrush
        items={timelineQuery.data?.items ?? []}
        bucketNs={timelineQuery.data?.bucket_ns ?? 0}
        loading={timelineQuery.isPending}
        from={query.from}
        to={query.to}
        onChange={(from, to) => updateQuery({ ...query, from, to, page: 1, packetId: null })}
        onClear={() => updateQuery({ ...query, from: '', to: '', page: 1, packetId: null })}
      />
      <FilterBar
        query={query}
        protocolOptions={(capture.protocols ?? []).map((item) => item.name)}
        onApply={(filters) => updateQuery({ ...query, ...filters, page: 1, packetId: null })}
        onReset={() => updateQuery({ ...defaultPacketQuery(), pageSize: query.pageSize })}
      />
      {packetsQuery.isError && (
        <Alert type="error" showIcon message="加载数据包失败" description={errorMessage(packetsQuery.error)} />
      )}
      <div className="table-toolbar">
        <div className="table-toolbar-left">
          <span style={{ color: '#8b949e', fontSize: 13 }}>时间显示：</span>
          <Segmented
            size="small"
            value={timeMode}
            options={[
              { label: '相对时间', value: 'relative' },
              { label: '绝对时间', value: 'absolute' },
            ]}
            onChange={(value) => setTimeMode(value as TimeMode)}
          />
        </div>
        <div className="table-toolbar-right">
          <span className="page-subtitle">↑ ↓ 键在当前页移动选中行</span>
          <Dropdown
            disabled={packetsQuery.isError}
            menu={{
              items: [
                { key: 'csv', label: '导出 CSV' },
                { key: 'pcap', label: '导出 PCAP' },
              ],
              onClick: ({ key }) => triggerDownload(packetExportUrl(capture.id, query, key as 'csv' | 'pcap')),
            }}
          >
            <Button size="small">导出结果</Button>
          </Dropdown>
        </div>
      </div>
      <Table<Packet>
        rowKey="id"
        size="small"
        className="packet-table"
        columns={columns}
        dataSource={items}
        loading={packetsQuery.isPending}
        onChange={handleTableChange}
        onRow={(packet) => ({
          onClick: () => updateQuery({ ...query, packetId: packet.id }, true),
          style: { cursor: 'pointer' },
        })}
        rowClassName={(packet) => (packet.id === query.packetId ? 'packet-row-selected' : '')}
        pagination={{
          current: query.page,
          pageSize: query.pageSize,
          total: packetsQuery.data?.total ?? 0,
          showSizeChanger: true,
          pageSizeOptions: PAGE_SIZES.map(String),
          showTotal: (total) => `共 ${formatCount(total)} 个包`,
          onChange: (page, pageSize) => {
            if (pageSize !== query.pageSize) {
              updateQuery({ ...query, page: 1, pageSize, packetId: null });
            } else {
              updateQuery({ ...query, page, packetId: null });
            }
          },
        }}
        scroll={{ x: 1250 }}
      />
      {selectedId === null ? (
        <div className="detail-placeholder">选择数据包查看协议树与十六进制内容</div>
      ) : detailQuery.isPending ? (
        <div style={{ textAlign: 'center', padding: 32 }}>
          <Spin />
        </div>
      ) : detailQuery.isError ? (
        <Alert type="error" showIcon message="加载数据包详情失败" description={errorMessage(detailQuery.error)} />
      ) : detailQuery.data ? (
        <PacketDetail detail={detailQuery.data} />
      ) : null}
    </div>
  );
}
```

`web/src/styles/global.css`（整文件替换）：

```css
:root {
  color-scheme: dark;
}

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  background: #0f1216;
  color: #c9d1d9;
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, 'Noto Sans SC', sans-serif;
}

a {
  color: #60a5fa;
  text-decoration: none;
}

a:hover {
  text-decoration: underline;
}

.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
}

.packet-table .ant-table-cell {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
}

.page {
  max-width: 1440px;
  margin: 0 auto;
  padding: 24px;
}

.page-header {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  margin-bottom: 16px;
}

.page-header h1 {
  margin: 0;
  font-size: 24px;
  font-weight: 600;
}

.page-subtitle {
  color: #8b949e;
  font-size: 13px;
}

.upload-box {
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 16px;
  margin-bottom: 16px;
}

.upload-hint {
  color: #8b949e;
  font-size: 13px;
  margin-top: 8px;
}

.workspace-top {
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 16px 20px;
  margin-bottom: 12px;
}

.workspace-title-row {
  display: flex;
  align-items: baseline;
  flex-wrap: wrap;
  gap: 12px;
}

.workspace-title-row h4 {
  margin: 0;
  font-size: 20px;
}

.workspace-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  color: #8b949e;
  font-size: 13px;
  margin-top: 8px;
}

.workspace-meta strong {
  color: #c9d1d9;
  font-weight: 500;
}

.progress-row {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-top: 12px;
}

.progress-row .ant-progress {
  flex: 1;
  margin: 0;
}

.progress-label {
  font-size: 13px;
  color: #8b949e;
  white-space: nowrap;
}

.workspace-shell {
  display: grid;
  grid-template-columns: 180px minmax(0, 1fr);
  gap: 20px;
  align-items: start;
}

.workspace-sidebar {
  position: sticky;
  top: 16px;
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.workspace-back-link {
  font-size: 13px;
}

.workspace-sidebar-title {
  font-size: 13px;
  font-weight: 600;
  color: #c9d1d9;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  padding-bottom: 6px;
  border-bottom: 1px solid #21262d;
}

.workspace-view-switch {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.nav-section {
  margin-top: 10px;
  margin-bottom: 4px;
  padding: 0 8px;
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.06em;
  color: #8b949e;
}

.workspace-nav-link {
  display: block;
  padding: 7px 10px;
  border-radius: 6px;
  color: #c9d1d9;
  font-size: 13px;
}

.workspace-nav-link:hover {
  background: #1f2937;
  text-decoration: none;
}

.workspace-nav-link.active {
  background: #1d4ed84d;
  color: #ffffff;
  font-weight: 500;
}

.workspace-main {
  min-width: 0;
}

@media (max-width: 900px) {
  .workspace-shell {
    grid-template-columns: minmax(0, 1fr);
  }

  .workspace-sidebar {
    position: static;
  }

  .workspace-view-switch {
    flex-direction: row;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px;
  }

  .nav-section {
    margin-top: 0;
    width: 100%;
  }
}

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin-bottom: 16px;
}

.kpi-card {
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 14px 16px;
}

.kpi-label {
  font-size: 12px;
  color: #8b949e;
  margin-bottom: 6px;
}

.kpi-value {
  font-size: 20px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}

.chart-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
  gap: 16px;
  margin-bottom: 16px;
}

.donut-layout {
  display: flex;
  align-items: center;
  gap: 12px;
}

.donut-chart {
  flex: 0 0 54%;
  min-width: 0;
}

.donut-legend {
  flex: 1;
  min-width: 0;
  max-height: 260px;
  overflow: auto;
}

.legend-row {
  display: grid;
  grid-template-columns: 12px 1fr auto auto;
  gap: 8px;
  align-items: center;
  font-size: 13px;
  padding: 3px 0;
}

.legend-dot {
  width: 10px;
  height: 10px;
  border-radius: 2px;
}

.legend-name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.legend-value,
.legend-percent {
  color: #8b949e;
  font-variant-numeric: tabular-nums;
  text-align: right;
}

.top-list-row {
  display: grid;
  grid-template-columns: minmax(120px, 2fr) minmax(120px, 2fr) 64px 80px 90px 90px;
  gap: 10px;
  align-items: center;
  font-size: 13px;
  padding: 5px 0;
  border-bottom: 1px solid #21262d;
}

.top-list-row.endpoint {
  grid-template-columns: minmax(120px, 1.4fr) 70px 90px minmax(160px, 1.5fr) 90px;
}

.top-list-row.header {
  color: #8b949e;
  font-size: 12px;
  font-weight: 500;
}

.top-list-row .ellipsis {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.top-list-row .num {
  text-align: right;
  font-variant-numeric: tabular-nums;
}

.ratio-bar {
  width: 100%;
  height: 6px;
  background: #21262d;
  border-radius: 3px;
  overflow: hidden;
}

.ratio-fill {
  display: block;
  height: 100%;
  background: #3b82f6;
  border-radius: 3px;
}

.filter-panel {
  display: flex;
  flex-direction: column;
  gap: 10px;
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 12px;
  margin-bottom: 12px;
}

.filter-expression-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.filter-expression-row .ant-input {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
}

.filter-label {
  color: #8b949e;
  font-size: 12px;
  font-weight: 600;
  letter-spacing: 0.04em;
  flex: none;
}

.filter-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
}

.filter-bar .ant-select {
  min-width: 240px;
}

.filter-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.table-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 8px;
  flex-wrap: wrap;
}

.table-toolbar-left,
.table-toolbar-right {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.packet-layout {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 16px;
}

.packet-detail-grid {
  display: grid;
  grid-template-columns: minmax(320px, 5fr) minmax(360px, 6fr);
  gap: 16px;
}

@media (max-width: 1000px) {
  .packet-detail-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}

.tree-panel,
.hex-panel {
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  min-width: 0;
}

.panel-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 12px;
  border-bottom: 1px solid #2a313a;
  font-size: 13px;
  font-weight: 500;
}

.tree-body {
  max-height: 520px;
  overflow: auto;
  padding: 6px 0;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
  font-size: 12.5px;
  line-height: 22px;
}

.tree-row {
  display: flex;
  align-items: center;
  white-space: nowrap;
  cursor: pointer;
  padding-right: 10px;
  user-select: none;
}

.tree-row:hover {
  background: #1f2937;
}

.tree-row.selected {
  background: #1d4ed84d;
  outline: 1px solid #3b82f6;
  outline-offset: -1px;
}

.tree-caret {
  display: inline-block;
  width: 16px;
  text-align: center;
  color: #8b949e;
  flex: none;
}

.tree-caret.empty {
  visibility: hidden;
}

.tree-label {
  overflow: hidden;
  text-overflow: ellipsis;
}

.hex-body {
  max-height: 520px;
  overflow: auto;
  padding: 8px 10px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
  font-size: 12.5px;
  line-height: 20px;
  white-space: pre;
}

.hex-row {
  display: flex;
  align-items: center;
}

.hex-offset {
  color: #8b949e;
  width: 60px;
  flex: none;
  text-align: right;
  padding-right: 12px;
  user-select: none;
}

.hex-bytes {
  display: flex;
  flex: none;
}

.hex-byte {
  display: inline-block;
  width: 22px;
  text-align: center;
  border-radius: 2px;
  cursor: pointer;
}

.hex-byte.empty,
.hex-ascii.empty {
  cursor: default;
}

.hex-byte.highlighted,
.hex-ascii.highlighted {
  background: #3b82f680;
  color: #ffffff;
}

.hex-ascii {
  margin-left: 12px;
  color: #8b949e;
  display: inline-flex;
}

.hex-ascii-char {
  cursor: pointer;
  width: 8px;
  text-align: center;
}

.hex-ascii-char.highlighted {
  background: #3b82f680;
  color: #ffffff;
}

.packet-row-selected > td {
  background: #1d4ed84d !important;
}

.detail-placeholder {
  background: #161b22;
  border: 1px dashed #2a313a;
  border-radius: 8px;
  padding: 32px;
  color: #8b949e;
  text-align: center;
}

.chart-card-wide {
  grid-column: 1 / -1;
}

.topology-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 8px;
}

.topology-legend {
  display: flex;
  align-items: center;
  gap: 14px;
  flex-wrap: wrap;
  font-size: 13px;
}

.topology-legend-item {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.time-range-panel {
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 10px 12px;
}

.time-range-head {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-bottom: 8px;
  flex-wrap: wrap;
}

.time-range-head .page-subtitle {
  flex: 1;
  min-width: 160px;
}

.time-range-brush {
  display: flex;
  align-items: flex-end;
  gap: 1px;
  height: 48px;
  cursor: crosshair;
  user-select: none;
  touch-action: none;
}

.time-range-bar {
  flex: 1;
  min-width: 1px;
  max-width: 12px;
  background: #3b82f6;
  opacity: 0.55;
  border-radius: 1px 1px 0 0;
}

.time-range-bar.selected {
  opacity: 1;
  background: #60a5fa;
}

.time-range-bar.preview {
  opacity: 0.9;
  background: #93c5fd;
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build && pnpm e2e`

Expected: PASS（Vitest 11 个文件 53 个测试、构建成功、扩展后的 Playwright 验收 1 个通过）。

- [ ] **Step 5: 提交**

```bash
git add web/src/lib/traffic.ts web/src/lib/traffic.test.ts web/src/pages/workspace/Packets/TimeRangeBrush.tsx web/src/pages/workspace/Packets/index.tsx web/src/styles/global.css web/e2e/acceptance.spec.ts
git commit -m "feat: add packet time range brush and traffic browser acceptance"
```

---

## 执行后修订（2026-12-16）

按 Subagent-driven 方式在 worktree `traffic-overview` 执行 7 个任务并合并本地 `main`。实现提交为 `87e0c77`（Task 1）、`f5059ac`（Task 2）、`f8af68c`（Task 3）、`83ef17c`（Task 4）、`637fa4c`（Task 5）、`a0e3943`（Task 6）、`72892b0`（Task 7）；整分支终审结论 **Ready to merge: With fixes**（后端无 Critical/Important；发现 2 个前端 Important 与若干 Minor），随后一轮收尾修复 `3303b9b` 与测试加强 `802e09b`，定向复审 Approved。

### 最终验证（合并后 main，`802e09b`）

- Go：`gofmt -l internal cmd` 无输出，`go vet ./...` 无输出，`go test -count=1 -v ./...` 全通过，顶层 `--- PASS` 251 行（起点 235）；`go.mod`、`go.sum`、`web/pnpm-lock.yaml` 未变化。
- 前端：`npx tsc --noEmit` 通过；`pnpm test` 12 个文件 58 个测试通过；`pnpm build` 成功；`pnpm e2e` 1 个 Playwright 验收通过（约 10.7 秒）。
- 任务评审：Task 1–7 均 Approved；各任务结束时 Go 顶层 `--- PASS` 行数为 240、245、251、251、251、251、251；Vitest 在任务 4–7 为 47、48、52、53 个通过；任务 5/6/7 的既有/扩展 Playwright 验收各 1 个通过；终审修复新增 `charts.test.ts` 与若干辅助断言后为 58。

### 整分支终审发现与裁定

1. **对数坐标下协议吞吐堆叠柱被丢弃（Important）**：ECharts 在 `yAxis.type='log'` 且 `stack:'total'` 时把首个堆叠段的起点 0 映射为 -Infinity，导致多数桶柱段不渲染。已修复：抽出纯函数 `lib/charts.ts` 的 `buildProtocolOption(data, metric, logScale)`，线性模式保持堆叠，对数模式改为非堆叠分组柱状图；Charts 页复用；新增 `charts.test.ts` 的 stack 断言与 ECharts SSR 渲染测试，Playwright 增加点击“对数坐标”后图表仍正常的断言。首次 SSR 测试仅断言图例颜色被判空泛（定向复审 Important），已在 `802e09b` 改为解析 chart 类型 SVG 路径几何并断言 DNS/TLS 两个系列在对应桶有非零宽度/高度（>20px），并验证强制恢复堆叠时测试失败。
2. **会话/端点表截断在 500 行且总条数显示错误（Important）**：原实现 `limit: 500` 且 `showTotal` 用 `items.length`。已修复：两表请求上限提高到 API 最大值 5000；新增纯函数 `formatTableTotal(shown, total)`，页脚使用 API `total`，超过已加载条数时显示“显示前 N 条，共 M 条”并补测试。注：超过 5000 条会话/端点仍无法全部展示（有明确提示），后续可加服务端 `offset` 分页；裁定作为后续增强项记录。
3. **终审 Minor 收尾**：`ProtocolTimeline`/`TCPEvents` 的 `start_ts` TS 类型改为 `string | null`（`model.NanoTime` 零值序列化为 `null`），`timelineLabels` 接受 `null`；`rfc3339ToNs` 校验日历字段（月/日/时/分/秒越界抛出，过滤 URL 丢弃非法时间；未校验时区偏移范围，后续可补）；`TimeRangeBrush` 只接受主按键、支持 `onPointerCancel`、显式释放指针捕获、移除未用 ref；移除 `.time-range-bar` 的 `max-width` 让柱条填满宽度以对齐点击位置；TCP 事件卡片把全零桶视为空；TOP 服务端口按条目的 transport 着色；补 IPv6/MAC 过滤表达式测试。
4. **验收夹具调整**：为在“TCP 事件全零时显示空态”的新逻辑下保持 5 张图表 canvas 的验收断言，`web/e2e/fixtures.ts` 把第 3 个包（首个 TCP 帧）标志由 `0x18` 改为 `0x19`（增加 FIN，保留 PSH+ACK）；包数、长度、排序、导出、协议树/十六进制与删除断言语义不变。代价是 e2e 不再覆盖 TCP 事件全零空态（仅单测/逻辑覆盖）。

### 终审“Declined to judge”各项裁定

- **Follow Stream / 流重组入口**：按 spec §17.3 推迟到阶段 4，本阶段不实现。
- **应用层字段过滤（`dns.qry.name` 等）**：按 spec §17.2.2/17.3 留给阶段 3，阶段 3 扩展 `internal/filter` 时一并加入应用字段。
- **新接口鉴权**：v1 明确不做，维持现状。
- **等端口 TCP/UDP 会话过滤表达式去重**：接受 spec 明确规定的去重端口谓词写法；过滤仍带两端 `ip.addr` 约束。
- **服务端口行点击使用规范端口谓词**：接受 spec 定义的“较小非空端口”分组 + `tcp.port==p` 过滤；同一主机对跨端口时可能多匹配，作为已知语义记录，后续若需要精确集合可在过滤器中支持 `port in` 或记录 flow id。
- **空捕获 `start_ts` 序列化为 `null`**：实际 `model.NanoTime` 零值即 `null`，spec 已改为 `null`，前端类型同步为 `string | null`，图表页用 `bucket_count`/`items.length` 防空。
- **`isWithinRange` 无边界时不解析 ts**：无观测影响（仅用于服务端时间轴桶），接受。
- **`formatThroughput` 用字节/持续重算速率而非直接使用 `rate_bps`**：数值等价（同一舍入规则），接受。
- **IPv4/IPv6 会话 A/B 字符串字典序与零填充端口键**：按 spec 明确规则接受（含 IPv6 字典序）。
- **活动捕获每秒轮询图表/拓扑**：沿用既有 Overview 模式接受。

### 延后的既有任务评审 Minor

- Task 1：`TrafficEndpoints` 未知 sort 静默回退 bytes（API 已校验，仅 store 直接调用时）；`timeBuckets` 假设 buckets>0（API 已校验 1–1000）；`serviceTimeBuckets` 注释 typo “travel”；空 family 视为 all。
- Task 2：拓扑自环/剩余 TCP 事件位/包长边界缺直接断言（自环过滤逻辑已检查、修复项未触及）；`lengthRanges` 为可变包级 var；`serviceTimeBuckets` 命名。
- Task 3：部分 API 次级断言未显式校验 200。
- Task 4：`ConversationFilterKind` 与 `ConversationKind` 重复别名。
- Task 5：会话/端点 >5000 截断（已有提示）；轮询错误时整表被错误框替换；ServiceTable 未设置横向滚动；切换 Tab 重置排序状态。
- Task 6：拓扑加载失败同时显示旧计数；拓扑节点双击下钻未做浏览器 e2e（仅 option/单测与过滤器单测）。
- Task 7/终审：拓扑边查询在 Go 侧过滤选定节点集合且 `HostStats` 存在 N+1 查询，大捕获性能可后续下推 SQL；活动捕获轮询时 ECharts `setOption(..., true)` 会重启力导向布局；双击时间轴瞬态提交单桶 URL；`rfc3339ToNs` 未校验时区偏移范围；额外后端测试项（`sort=duration`、源目相同 IP、单侧空端口、拓扑自环、导出携带 `from`/`to` 的 e2e）。

以上不影响功能与合并；后续触碰对应文件时可顺手处理。

### 阶段 3 交接

阶段 2 已完成：数据地基（迁移 002/003）、数据包工作台（显示过滤器、chips、排序、导出、时间范围）与流量总览（协议分层、会话/端点、图表、拓扑）。阶段 3（第 10 份计划）开始应用层分析：DNS/HTTP/TLS 事务与会话、X.509 证书解析、JA3/JA4、文件提取、明文凭据与令牌；需要在 `internal/filter` 扩展应用字段并把 `appFlagsOf` 在多应用层同时置位时改为按位 OR；可复用本阶段的流量端点/图表接口与 `HostStats`；跟踪流入口与 Follow Stream 仍在阶段 4（需要流重组）。超过 5000 条会话/端点的服务端分页（`offset`/`page`）与拓扑查询 SQL 下推可作阶段 3/4 的性能增强。

清理：worktree、分支、SDD 工作区与 `/tmp` 计划草稿已删除；本计划与 spec 同步提交到仓库。
