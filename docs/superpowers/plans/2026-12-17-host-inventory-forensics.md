# 主机清单与取证页面 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 PacketLens 阶段 4b：复用既有 `/hosts`、`/hosts/arp`、`/hosts/dhcp` 与阶段 1 事实表，为 ARP 绑定补齐 MAC 厂商字段，并新增前端“主机清单与取证”页面（主机清单/ARP 绑定/DHCP 事件三个标签页、客户端搜索/分页与行级数据包下钻）及独立夹具的 Playwright 验收。

**Architecture:** 不新增数据库迁移；后端仅在 `model.ARPPair` 增加 `vendor` 字段并在 `Store.ARPPairs` 用既有 `model.VendorForMAC` 填充，API 响应原样透出。前端在 `api/types.ts` 增加主机/ARP/DHCP 类型，新增 `api/hosts.ts` 封装三个 GET 查询与 `lib/hosts.ts` 过滤/标签辅助函数，新增 `pages/workspace/Hosts` 页面与侧栏“取证”入口，接入 `['hosts']` 活动轮询与终态失效，并追加第五个 Playwright 验收用例。

**Tech Stack:** Go 1.27.5、`modernc.org/sqlite` v1.64.0；React 19 + TypeScript + antd 6 + TanStack Query 5 + Vitest + Playwright。不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md` 第 17.8 节（阶段 4b），以及第 17.1 节的主机/ARP/DHCP 事实与 API 既有约束（17.1 接口、表语义）与第 5、9、10、11、12 节。

**验证记录:** 计划写完后把本文档中的代码块原样抽出，在仓库外的临时副本按任务重放：每个任务的 RED 检查点按预期失败，GREEN 检查点通过；各任务结束时 Go 顶层 `--- PASS` 行数依次为 298、298、298（起点 297）；Vitest 在任务 2/3 均为 15 个文件 67 个通过；任务 3 的 Playwright 验收 5 个通过。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 17.8.1 `ARPPair.Vendor`、`Store.ARPPairs` 厂商填充与模型/store/API 测试 | 任务 1 |
| 17.8.2 `Host*`/`ARPPair`/`DHCPEvent` 类型、`getHosts`/`getHostARP`/`getHostDHCP`、`hostFilter`/`arpFilter`/`dhcpFilter`/`filterHosts`/`dhcpKindLabel` 与单元测试 | 任务 2 |
| 17.8.3 侧栏“取证/主机清单”、子路由、终态 `['hosts']` 失效、主机清单与取证页面（KPI/Tabs/搜索/表格/下钻/状态） | 任务 3 |
| 17.8.3 `buildHostsPcap()` 5 帧夹具与第五个 Playwright 验收用例、既有验收保留 | 任务 3 |

## Global Constraints

- 模块路径 `github.com/sre-zone/acapa`，Go 1.27.5；不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改；本阶段无数据库迁移。
- 已存在的 Go 文件保留 `cmd/root.go` 顶部的 MIT 许可头（第 1–21 行）及空行；本计划不新建 Go 文件。`web/` 下的文件不加许可头。
- Go 代码通过 `gofmt -l internal cmd`（无输出）与 `go vet ./...`；前端通过 `npx tsc --noEmit`、`pnpm test`、`pnpm build`，验收前构建前端再 `pnpm e2e`（或 `pnpm exec playwright test`）。
- 不改既有 API 路径、参数语义、错误结构（`{"error":{"code","message"}}`）与表语义；只向 `ARPPair` JSON 增量增加 `vendor` 字段；数组为空返回 `[]` 而非 `null`。
- 前端页面复用既有显示过滤器语义：主机下钻 `ip.addr==<ip>`、ARP 绑定 `ip.addr==<ip> && eth.addr==<mac>`、DHCP 事件 `dhcp && eth.addr==<mac>`；不改过滤表达式语法。
- 默认不写代码注释；只在原因不明显时写一行。提交信息用英文：`feat:`、`test:`、`fix:`；每次只 `git add` 任务里列出的文件。
- 每个任务结束时保持全仓测试通过；构建产物 `internal/webui/dist/` 与 `web/.e2e-data`、`web/test-results`、`web/tsconfig.tsbuildinfo` 不入库。

## Review Focus

以下是主流程测试不会自然覆盖、但很容易出错的输入或情形。每一条都在对应任务里补了测试。

1. **ARP 厂商推导与 JSON 兼容性**：`ARPPair.Vendor` 必须由 `VendorForMAC` 从 MAC 推导（Raspberry Pi Foundation 等已收录前缀），未知前缀与空 MAC 返回空串且仍输出 `vendor` 字段；`/hosts/arp` 原样返回该字段；`ARPPairs` 的 IP/MAC/包数/首末时间语义不变。测试在任务 1 的 `TestARPPairJSON`、`internal/store/facts_query_test.go` 的 ARP 断言与 `internal/api/facts_test.go` 的 `/hosts/arp` 断言。
2. **前端过滤表达式与搜索/标签边界**：`hostFilter`/`arpFilter`/`dhcpFilter` 生成的表达式可被既有过滤器解析；`filterHosts` 大小写不敏感、按空白拆词且所有词都要命中 IP/主机名/OS/MAC/厂商/端口，空/纯空白查询返回原数组、无匹配返回空数组、多词冲突返回空；`dhcpKindLabel` 覆盖八种消息与空/未知原样透传。测试在任务 2 的 `web/src/lib/hosts.test.ts`。
3. **页面数据加载、标签页与下钻契约**：三个查询键均以 `['hosts']` 开头并在活动捕获时 1 秒轮询；Tabs 始终可见，空搜索/无匹配/空数据不吞掉标签页；每个标签页独立加载/错误/陈旧数据提示；主机行下钻 `ip.addr==10.0.0.1` 在夹具上命中 ARP 请求/应答与 UDP 共 3 包，ARP 行下钻命中 3 包，DHCP 发现行下钻命中 2 包；搜索无匹配显示“没有匹配的主机”，清空恢复。测试在任务 3 的第五个 Playwright 用例。
4. **DHCP 夹具解码与主机事实联动**：原始 BOOTP/DHCPv4 帧（选项 53/12/60、magic cookie）能被 gopacket 解码，客户端/服务端 MAC 与主机/MAC 厂商关联、DHCP hostname 回填主机名、Offer 的 `YourClientIP` 记录为分配 IP；ARP 请求/应答与 UDP 计入对应主机与端口。测试在任务 3 的新夹具与 Playwright 断言（主机清单 4 行、ARP 2 行、DHCP 2 行）。
5. **导航、路由与既有验收回归**：侧栏新增“取证/主机清单”并注册 `/hosts` 子路由；从页面点击行跳转到数据包页保留 `filter` 查询参数；既有上传/浏览/过滤/chips/排序/导出/树与十六进制/流量总览/DNS/HTTP/TLS/凭据/文件/流分析与追踪流/删除验收不断裂。测试在任务 3 的 `web/e2e/acceptance.spec.ts`（既有 4 个用例 + 新用例）。

---

### Task 1: ARP 绑定补齐 MAC 厂商字段

**Files:**
- Modify: `internal/model/facts.go:73-80`
- Modify: `internal/store/facts.go:439`
- Test: `internal/model/facts_test.go`
- Test: `internal/store/facts_query_test.go`
- Test: `internal/api/facts_test.go`

**Interfaces:**
- Consumes: 既有 `model.VendorForMAC(mac string) string`（`internal/model/oui.go`）、`model.ARPPair`、`Store.ARPPairs(ctx, captureID) ([]model.ARPPair, error)` 与 facts API 测试环境。
- Produces: `model.ARPPair.Vendor string`（JSON `vendor`）；`Store.ARPPairs` 为每条绑定填充 `VendorForMAC(MAC)`；`GET /api/v1/captures/{id}/hosts/arp` 返回项含 `vendor`。

为 ARP 绑定补齐与主机 MAC 一致的厂商推导字段：仅改模型字段与存储扫描后的赋值，并更新模型、存储、API 测试。先写失败测试，再实现。

- [ ] **Step 1: 写失败测试**

模型测试新增 `TestARPPairJSON` 断言 `ARPPair` JSON 含 `ip`/`mac`/`vendor`/`packets`；存储测试断言 ARP 绑定 IP/MAC/Vendor= Raspberry Pi Foundation/包数/首末时间；API 测试断言 `/hosts/arp` 项的 Vendor。RED 时 `ARPPair` 尚无 `Vendor` 字段，测试编译失败。

`internal/model/facts_test.go`（完整文件）：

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

func TestVendorForMAC(t *testing.T) {
	cases := []struct{ mac, want string }{
		{"b8:27:eb:11:22:33", "Raspberry Pi Foundation"},
		{"B8:27:EB:AA:BB:CC", "Raspberry Pi Foundation"},
		{"00:0c:29:aa:bb:cc", "VMware"},
		{"00:50:56:01:02:03", "VMware"},
		{"ff:ff:ff:ff:ff:ff", ""},
		{"b8:27", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := VendorForMAC(tc.mac); got != tc.want {
			t.Errorf("VendorForMAC(%q) = %q, want %q", tc.mac, got, tc.want)
		}
	}
}

func TestTTLOSGuess(t *testing.T) {
	cases := []struct {
		ttl  int
		want string
	}{
		{0, ""},
		{64, "Linux/Unix/Android/iOS"},
		{63, "Linux/Unix/Android/iOS"},
		{65, "Windows"},
		{128, "Windows"},
		{129, "Network device"},
		{255, "Network device"},
	}
	for _, tc := range cases {
		if got := TTLOSGuess(tc.ttl); got != tc.want {
			t.Errorf("TTLOSGuess(%d) = %q, want %q", tc.ttl, got, tc.want)
		}
	}
}

func TestTCPFlagAndAnomalyBits(t *testing.T) {
	flags := map[string]uint16{
		"FIN": TCPFlagFIN, "SYN": TCPFlagSYN, "RST": TCPFlagRST, "PSH": TCPFlagPSH, "ACK": TCPFlagACK,
		"URG": TCPFlagURG, "ECE": TCPFlagECE, "CWR": TCPFlagCWR, "NS": TCPFlagNS,
	}
	wantFlags := map[string]uint16{"FIN": 1, "SYN": 2, "RST": 4, "PSH": 8, "ACK": 16, "URG": 32, "ECE": 64, "CWR": 128, "NS": 256}
	for name, got := range flags {
		if got != wantFlags[name] {
			t.Errorf("%s flag = %d, want %d", name, got, wantFlags[name])
		}
	}
	anomalies := map[string]uint8{
		"retransmission": TCPAnomalyRetransmission, "dup ack": TCPAnomalyDupACK,
		"zero window": TCPAnomalyZeroWindow, "gap": TCPAnomalyGap,
	}
	wantAnomalies := map[string]uint8{"retransmission": 1, "dup ack": 2, "zero window": 4, "gap": 8}
	for name, got := range anomalies {
		if got != wantAnomalies[name] {
			t.Errorf("%s anomaly = %d, want %d", name, got, wantAnomalies[name])
		}
	}
}

func TestAppFlagBits(t *testing.T) {
	if AppFlagHTTPRequest != 1 || AppFlagHTTPResponse != 2 || AppFlagTLSHandshake != 4 {
		t.Errorf("app flags = %d, %d, %d; want 1, 2, 4", AppFlagHTTPRequest, AppFlagHTTPResponse, AppFlagTLSHandshake)
	}
}

func TestARPPairJSON(t *testing.T) {
	ts := NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	got, err := json.Marshal(ARPPair{IP: "10.0.0.1", MAC: "b8:27:eb:11:22:33", Vendor: "Raspberry Pi Foundation", Packets: 2, FirstTS: &ts, LastTS: &ts})
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{`"ip":"10.0.0.1"`, `"mac":"b8:27:eb:11:22:33"`, `"vendor":"Raspberry Pi Foundation"`, `"packets":2`} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("ARP pair JSON %s is missing %s", got, fragment)
		}
	}
}
```

`internal/store/facts_query_test.go`（完整文件）：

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

func TestFactQueries(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "facts")
	ts1 := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	ts2 := ts1.Add(2 * time.Second)

	batch1 := model.BatchFacts{
		Layers: []model.LayerDelta{
			{Parent: "", Layer: "eth", Packets: 1, Bytes: 100},
			{Parent: "eth", Layer: "ipv4", Packets: 1, Bytes: 86},
		},
		Hosts: []model.HostDelta{
			{IP: "10.0.0.1", Packets: 1, Bytes: 100, PacketsTx: 1, BytesTx: 100, TTL: 64, FirstTSNs: ts1.UnixNano(), LastTSNs: ts1.UnixNano()},
		},
		HostMACs:  []model.HostMACDelta{{IP: "10.0.0.1", MAC: "b8:27:eb:11:22:33", Packets: 1}},
		HostPorts: []model.HostPortDelta{{IP: "10.0.0.1", Transport: "TCP", Port: 40000, Packets: 1, Bytes: 100}},
		ARP:       []model.ARPDelta{{IP: "10.0.0.1", MAC: "b8:27:eb:11:22:33", Packets: 1, FirstTSNs: ts1.UnixNano(), LastTSNs: ts1.UnixNano()}},
		DHCP: []model.DHCPEvent{{
			Seq: 1, Timestamp: model.NewNanoTime(ts1), Kind: "Discover", MAC: "b8:27:eb:11:22:33", Hostname: "alice-laptop", Vendor: "MSFT 5.0",
		}},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &batch1); err != nil {
		t.Fatal(err)
	}
	batch2 := model.BatchFacts{
		Layers: []model.LayerDelta{{Parent: "", Layer: "eth", Packets: 2, Bytes: 250}},
		Hosts: []model.HostDelta{
			{IP: "10.0.0.1", Packets: 2, Bytes: 250, PacketsRx: 2, BytesRx: 250, TTL: 128, FirstTSNs: ts2.UnixNano(), LastTSNs: ts2.UnixNano()},
			{IP: "10.0.0.2", Packets: 1, Bytes: 50, PacketsRx: 1, BytesRx: 50, FirstTSNs: ts2.UnixNano(), LastTSNs: ts2.UnixNano()},
		},
		HostMACs:  []model.HostMACDelta{{IP: "10.0.0.1", MAC: "b8:27:eb:11:22:33", Packets: 2}, {IP: "10.0.0.1", MAC: "00:11:22:33:44:55", Packets: 1}},
		HostPorts: []model.HostPortDelta{{IP: "10.0.0.1", Transport: "TCP", Port: 40000, Packets: 2, Bytes: 250}, {IP: "10.0.0.1", Transport: "UDP", Port: 53, Packets: 1, Bytes: 10}},
		ARP:       []model.ARPDelta{{IP: "10.0.0.1", MAC: "b8:27:eb:11:22:33", Packets: 2, FirstTSNs: ts1.Add(-time.Second).UnixNano(), LastTSNs: ts2.UnixNano()}},
		DHCP: []model.DHCPEvent{{
			Seq: 4, Timestamp: model.NewNanoTime(ts2), Kind: "Ack", MAC: "b8:27:eb:11:22:33", Hostname: "", IP: "10.0.0.1",
		}},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &batch2); err != nil {
		t.Fatal(err)
	}

	layers, err := s.LayerStats(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	wantLayers := []model.LayerStat{
		{Parent: "", Layer: "eth", Packets: 3, Bytes: 350},
		{Parent: "eth", Layer: "ipv4", Packets: 1, Bytes: 86},
	}
	if len(layers) != len(wantLayers) || layers[0] != wantLayers[0] || layers[1] != wantLayers[1] {
		t.Errorf("LayerStats = %+v, want %+v", layers, wantLayers)
	}

	hosts, err := s.HostStats(ctx, c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if hosts.Total != 2 || len(hosts.Items) != 2 {
		t.Fatalf("HostStats = %+v, want 2 hosts", hosts)
	}
	top := hosts.Items[0]
	if top.IP != "10.0.0.1" || top.Packets != 3 || top.Bytes != 350 || top.PacketsTx != 1 || top.BytesTx != 100 ||
		top.PacketsRx != 2 || top.BytesRx != 250 || top.TTL != 128 || top.OSGuess != "Windows" || top.Hostname != "alice-laptop" {
		t.Errorf("top host = %+v", top)
	}
	if top.FirstTS == nil || top.FirstTS.Time != ts1 || top.LastTS == nil || top.LastTS.Time != ts2 {
		t.Errorf("top host timestamps = %v .. %v", top.FirstTS, top.LastTS)
	}
	if len(top.MACs) != 2 || top.MACs[0] != (model.HostMAC{MAC: "b8:27:eb:11:22:33", Vendor: "Raspberry Pi Foundation", Packets: 3}) ||
		top.MACs[1] != (model.HostMAC{MAC: "00:11:22:33:44:55", Vendor: "Cimsys", Packets: 1}) {
		t.Errorf("top host MACs = %+v", top.MACs)
	}
	if len(top.Ports) != 2 || top.Ports[0] != (model.HostPort{Transport: "TCP", Port: 40000, Packets: 3, Bytes: 350}) ||
		top.Ports[1] != (model.HostPort{Transport: "UDP", Port: 53, Packets: 1, Bytes: 10}) {
		t.Errorf("top host ports = %+v", top.Ports)
	}
	limited, err := s.HostStats(ctx, c.ID, 1)
	if err != nil || limited.Total != 2 || len(limited.Items) != 1 {
		t.Errorf("HostStats limit=1 = %+v, %v", limited, err)
	}

	arp, err := s.ARPPairs(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(arp) != 1 || arp[0].IP != "10.0.0.1" || arp[0].MAC != "b8:27:eb:11:22:33" || arp[0].Vendor != "Raspberry Pi Foundation" ||
		arp[0].Packets != 3 || arp[0].FirstTS == nil || arp[0].FirstTS.Time != ts1.Add(-time.Second) || arp[0].LastTS == nil || arp[0].LastTS.Time != ts2 {
		t.Errorf("ARPPairs = %+v", arp)
	}

	dhcp, err := s.DHCPEvents(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(dhcp) != 2 || dhcp[0].Kind != "Discover" || dhcp[0].Hostname != "alice-laptop" || dhcp[1].Kind != "Ack" || dhcp[1].IP != "10.0.0.1" || dhcp[1].Timestamp.Time != ts2 {
		t.Errorf("DHCPEvents = %+v", dhcp)
	}
}

func TestFactQueriesOnMissingCapture(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if _, err := s.LayerStats(ctx, 999); err == nil {
		t.Error("LayerStats on missing capture succeeded")
	}
	if _, err := s.HostStats(ctx, 999, 10); err == nil {
		t.Error("HostStats on missing capture succeeded")
	}
	if _, err := s.ARPPairs(ctx, 999); err == nil {
		t.Error("ARPPairs on missing capture succeeded")
	}
	if _, err := s.DHCPEvents(ctx, 999); err == nil {
		t.Error("DHCPEvents on missing capture succeeded")
	}
}
```

`internal/api/facts_test.go`（完整文件）：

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
)

func TestFactEndpoints(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedAPICapture(t, st, model.StatusCompleted)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID)

	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	facts := model.BatchFacts{
		Layers: []model.LayerDelta{
			{Parent: "", Layer: "eth", Packets: 2, Bytes: 400},
			{Parent: "eth", Layer: "ipv4", Packets: 2, Bytes: 372},
		},
		Hosts: []model.HostDelta{
			{IP: "10.0.0.1", Packets: 2, Bytes: 400, PacketsTx: 2, BytesTx: 400, TTL: 64, FirstTSNs: ts.UnixNano(), LastTSNs: ts.Add(time.Second).UnixNano()},
			{IP: "224.0.0.251", Packets: 1, Bytes: 300, PacketsRx: 1, BytesRx: 300, FirstTSNs: ts.Add(time.Second).UnixNano(), LastTSNs: ts.Add(time.Second).UnixNano()},
		},
		HostMACs:  []model.HostMACDelta{{IP: "10.0.0.1", MAC: "b8:27:eb:11:22:33", Packets: 2}},
		HostPorts: []model.HostPortDelta{{IP: "10.0.0.1", Transport: "TCP", Port: 80, Packets: 2, Bytes: 400}},
		ARP:       []model.ARPDelta{{IP: "10.0.0.1", MAC: "b8:27:eb:11:22:33", Packets: 1, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano()}},
		DHCP: []model.DHCPEvent{{
			Seq: 1, Timestamp: model.NewNanoTime(ts), Kind: "Discover", MAC: "b8:27:eb:11:22:33", Hostname: "alice-laptop", Vendor: "MSFT 5.0",
		}},
	}
	if err := st.InsertBatch(context.Background(), c.ID, nil, nil, &facts); err != nil {
		t.Fatal(err)
	}

	var layers struct {
		Items []model.LayerStat `json:"items"`
	}
	res := call(t, h, http.MethodGet, base+"/stats/layers")
	decode(t, res, &layers)
	if res.status != http.StatusOK || len(layers.Items) != 2 || layers.Items[0] != (model.LayerStat{Parent: "", Layer: "eth", Packets: 2, Bytes: 400}) {
		t.Errorf("layers = %d %+v", res.status, layers)
	}

	var hosts model.HostStats
	res = call(t, h, http.MethodGet, base+"/hosts")
	decode(t, res, &hosts)
	if res.status != http.StatusOK || hosts.Total != 2 || len(hosts.Items) != 2 || hosts.Items[0].IP != "10.0.0.1" ||
		hosts.Items[0].OSGuess != "Linux/Unix/Android/iOS" || hosts.Items[0].Hostname != "alice-laptop" ||
		len(hosts.Items[0].MACs) != 1 || hosts.Items[0].MACs[0].Vendor != "Raspberry Pi Foundation" ||
		len(hosts.Items[0].Ports) != 1 || hosts.Items[0].Ports[0].Port != 80 || hosts.Items[0].FirstTS == nil {
		t.Errorf("hosts = %d %+v", res.status, hosts)
	}
	var limited model.HostStats
	res = call(t, h, http.MethodGet, base+"/hosts?limit=1")
	decode(t, res, &limited)
	if res.status != http.StatusOK || limited.Total != 2 || len(limited.Items) != 1 {
		t.Errorf("hosts limit=1 = %d %+v", res.status, limited)
	}
	wantError(t, call(t, h, http.MethodGet, base+"/hosts?limit=0"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"/hosts?limit=501"), http.StatusBadRequest, "bad_request")

	var arp struct {
		Items []model.ARPPair `json:"items"`
	}
	res = call(t, h, http.MethodGet, base+"/hosts/arp")
	decode(t, res, &arp)
	if res.status != http.StatusOK || len(arp.Items) != 1 || arp.Items[0].IP != "10.0.0.1" || arp.Items[0].Packets != 1 ||
		arp.Items[0].Vendor != "Raspberry Pi Foundation" {
		t.Errorf("arp = %d %+v", res.status, arp)
	}

	var dhcp struct {
		Items []model.DHCPEvent `json:"items"`
	}
	res = call(t, h, http.MethodGet, base+"/hosts/dhcp")
	decode(t, res, &dhcp)
	if res.status != http.StatusOK || len(dhcp.Items) != 1 || dhcp.Items[0].Kind != "Discover" || dhcp.Items[0].Hostname != "alice-laptop" {
		t.Errorf("dhcp = %d %+v", res.status, dhcp)
	}
}

func TestFactEndpointsOnMissingCapture(t *testing.T) {
	api, _ := newTestAPI(t)
	h := api.Routes()
	for _, path := range []string{"/stats/layers", "/hosts", "/hosts/arp", "/hosts/dhcp"} {
		wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999"+path), http.StatusNotFound, "not_found")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/abc/hosts"), http.StatusBadRequest, "bad_request")
	res := call(t, h, http.MethodPut, "/api/v1/captures/1/hosts")
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET" {
		t.Errorf("Allow = %q, want GET", allow)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/model ./internal/store ./internal/api`

Expected: FAIL，编译错误提示 `ARPPair` 没有 `Vendor` 字段（例如 `unknown field Vendor in struct literal of type ARPPair` 与 `undefined (type model.ARPPair has no field or method Vendor)`）。

- [ ] **Step 3: 实现 ARP 厂商字段**

实现对应生产文件（完整文件如下）：`internal/model/facts.go` 在 `ARPPair` 中增加 `Vendor string `json:"vendor"``；`internal/store/facts.go` 在 `ARPPairs` 扫描每行后设置 `p.Vendor = model.VendorForMAC(p.MAC)`。不改 SQL 查询与表结构。

`internal/model/facts.go`（完整文件）：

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

// LayerStat is one node of the protocol hierarchy: counts of packets whose layer path contains layer directly under parent.
type LayerStat struct {
	Parent  string `json:"parent"`
	Layer   string `json:"layer"`
	Packets int64  `json:"packets"`
	Bytes   int64  `json:"bytes"`
}

// HostMAC is an address-to-MAC association observed on the wire, with the vendor looked up from the OUI prefix.
type HostMAC struct {
	MAC     string `json:"mac"`
	Vendor  string `json:"vendor"`
	Packets int64  `json:"packets"`
}

// HostPort counts the packets and bytes of one host using a transport port in either direction.
type HostPort struct {
	Transport string `json:"transport"`
	Port      int    `json:"port"`
	Packets   int64  `json:"packets"`
	Bytes     int64  `json:"bytes"`
}

// HostStat is one IP address seen in IPv4/IPv6 traffic, with its traffic totals, MACs, ports and TTL hint.
type HostStat struct {
	IP        string     `json:"ip"`
	Packets   int64      `json:"packets"`
	Bytes     int64      `json:"bytes"`
	PacketsTx int64      `json:"packets_tx"`
	BytesTx   int64      `json:"bytes_tx"`
	PacketsRx int64      `json:"packets_rx"`
	BytesRx   int64      `json:"bytes_rx"`
	TTL       int        `json:"ttl"`
	MACs      []HostMAC  `json:"macs"`
	Hostname  string     `json:"hostname"`
	OSGuess   string     `json:"os_guess"`
	Ports     []HostPort `json:"ports"`
	FirstTS   *NanoTime  `json:"first_ts"`
	LastTS    *NanoTime  `json:"last_ts"`
}

// HostStats is one page of the host inventory; Total counts all hosts of the capture.
type HostStats struct {
	Total int64      `json:"total"`
	Items []HostStat `json:"items"`
}

// ARPPair is an IP-to-MAC binding observed in ARP packets of a capture.
type ARPPair struct {
	IP      string    `json:"ip"`
	MAC     string    `json:"mac"`
	Vendor  string    `json:"vendor"`
	Packets int64     `json:"packets"`
	FirstTS *NanoTime `json:"first_ts"`
	LastTS  *NanoTime `json:"last_ts"`
}

// DHCPEvent is one DHCPv4 message seen in a capture.
type DHCPEvent struct {
	Seq       int64    `json:"seq"`
	Timestamp NanoTime `json:"timestamp"`
	Kind      string   `json:"kind"`
	MAC       string   `json:"mac"`
	Hostname  string   `json:"hostname"`
	IP        string   `json:"ip"`
	Vendor    string   `json:"vendor"`
}

// BatchFacts holds the per-capture fact deltas of one packet batch; the store adds them to the capture's fact tables in the same transaction as the packets.
type BatchFacts struct {
	Layers       []LayerDelta
	Hosts        []HostDelta
	HostMACs     []HostMACDelta
	HostPorts    []HostPortDelta
	ARP          []ARPDelta
	DHCP         []DHCPEvent
	DNSMessages  []DNSMessage
	HTTPMessages []HTTPMessage
	TLSMessages  []TLSMessage
	Certificates []Certificate
	Credentials  []Credential
	Files        []ExtractedFile
}

type LayerDelta struct {
	Parent  string
	Layer   string
	Packets int64
	Bytes   int64
}

type HostDelta struct {
	IP        string
	Packets   int64
	Bytes     int64
	PacketsTx int64
	BytesTx   int64
	PacketsRx int64
	BytesRx   int64
	TTL       int
	FirstTSNs int64
	LastTSNs  int64
}

type HostMACDelta struct {
	IP      string
	MAC     string
	Packets int64
}

type HostPortDelta struct {
	IP        string
	Transport string
	Port      int
	Packets   int64
	Bytes     int64
}

type ARPDelta struct {
	IP        string
	MAC       string
	Packets   int64
	FirstTSNs int64
	LastTSNs  int64
}

// TCP flag bits stored in Packet.TCPFlags.
const (
	TCPFlagFIN uint16 = 1 << iota
	TCPFlagSYN
	TCPFlagRST
	TCPFlagPSH
	TCPFlagACK
	TCPFlagURG
	TCPFlagECE
	TCPFlagCWR
	TCPFlagNS
)

// TCP anomaly bits stored in Packet.TCPAnomalies.
const (
	TCPAnomalyRetransmission uint8 = 1 << iota
	TCPAnomalyDupACK
	TCPAnomalyZeroWindow
	TCPAnomalyGap
)

// Application-layer facts stored in Packet.AppFlags.
const (
	AppFlagHTTPRequest uint32 = 1 << iota
	AppFlagHTTPResponse
	AppFlagTLSHandshake
)
```

`internal/store/facts.go`（完整文件）：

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

func insertFacts(ctx context.Context, tx *sql.Tx, captureID int64, facts *model.BatchFacts) error {
	if len(facts.Layers) > 0 {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO capture_layers (capture_id, parent, layer, packets, bytes)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(capture_id, parent, layer) DO UPDATE SET
				packets = packets + excluded.packets, bytes = bytes + excluded.bytes`)
		if err != nil {
			return fmt.Errorf("prepare capture_layers insert: %w", err)
		}
		defer stmt.Close()
		for _, l := range facts.Layers {
			if _, err := stmt.ExecContext(ctx, captureID, l.Parent, l.Layer, l.Packets, l.Bytes); err != nil {
				return fmt.Errorf("insert layer %q under %q of capture %d: %w", l.Layer, l.Parent, captureID, err)
			}
		}
	}
	if len(facts.Hosts) > 0 {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO capture_hosts
			(capture_id, ip, packets, bytes, packets_tx, bytes_tx, packets_rx, bytes_rx, ttl, first_ts_ns, last_ts_ns)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(capture_id, ip) DO UPDATE SET
				packets = packets + excluded.packets,
				bytes = bytes + excluded.bytes,
				packets_tx = packets_tx + excluded.packets_tx,
				bytes_tx = bytes_tx + excluded.bytes_tx,
				packets_rx = packets_rx + excluded.packets_rx,
				bytes_rx = bytes_rx + excluded.bytes_rx,
				ttl = MAX(ttl, excluded.ttl),
				first_ts_ns = CASE WHEN first_ts_ns = 0 OR (excluded.first_ts_ns <> 0 AND excluded.first_ts_ns < first_ts_ns)
					THEN excluded.first_ts_ns ELSE first_ts_ns END,
				last_ts_ns = MAX(last_ts_ns, excluded.last_ts_ns)`)
		if err != nil {
			return fmt.Errorf("prepare capture_hosts insert: %w", err)
		}
		defer stmt.Close()
		for _, h := range facts.Hosts {
			if _, err := stmt.ExecContext(ctx, captureID, h.IP, h.Packets, h.Bytes, h.PacketsTx, h.BytesTx, h.PacketsRx, h.BytesRx,
				h.TTL, h.FirstTSNs, h.LastTSNs); err != nil {
				return fmt.Errorf("insert host %q of capture %d: %w", h.IP, captureID, err)
			}
		}
	}
	if len(facts.HostMACs) > 0 {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO capture_host_macs (capture_id, ip, mac, packets)
			VALUES (?, ?, ?, ?)
			ON CONFLICT(capture_id, ip, mac) DO UPDATE SET packets = packets + excluded.packets`)
		if err != nil {
			return fmt.Errorf("prepare capture_host_macs insert: %w", err)
		}
		defer stmt.Close()
		for _, m := range facts.HostMACs {
			if _, err := stmt.ExecContext(ctx, captureID, m.IP, m.MAC, m.Packets); err != nil {
				return fmt.Errorf("insert host MAC %q of %q in capture %d: %w", m.MAC, m.IP, captureID, err)
			}
		}
	}
	if len(facts.HostPorts) > 0 {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO capture_host_ports (capture_id, ip, transport, port, packets, bytes)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(capture_id, ip, transport, port) DO UPDATE SET
				packets = packets + excluded.packets, bytes = bytes + excluded.bytes`)
		if err != nil {
			return fmt.Errorf("prepare capture_host_ports insert: %w", err)
		}
		defer stmt.Close()
		for _, p := range facts.HostPorts {
			if _, err := stmt.ExecContext(ctx, captureID, p.IP, p.Transport, p.Port, p.Packets, p.Bytes); err != nil {
				return fmt.Errorf("insert host port %d of %q in capture %d: %w", p.Port, p.IP, captureID, err)
			}
		}
	}
	if len(facts.ARP) > 0 {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO capture_arp (capture_id, ip, mac, packets, first_ts_ns, last_ts_ns)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(capture_id, ip, mac) DO UPDATE SET
				packets = packets + excluded.packets,
				first_ts_ns = CASE WHEN first_ts_ns = 0 OR (excluded.first_ts_ns <> 0 AND excluded.first_ts_ns < first_ts_ns)
					THEN excluded.first_ts_ns ELSE first_ts_ns END,
				last_ts_ns = MAX(last_ts_ns, excluded.last_ts_ns)`)
		if err != nil {
			return fmt.Errorf("prepare capture_arp insert: %w", err)
		}
		defer stmt.Close()
		for _, a := range facts.ARP {
			if _, err := stmt.ExecContext(ctx, captureID, a.IP, a.MAC, a.Packets, a.FirstTSNs, a.LastTSNs); err != nil {
				return fmt.Errorf("insert ARP pair %q at %q of capture %d: %w", a.IP, a.MAC, captureID, err)
			}
		}
	}
	if len(facts.DHCP) > 0 {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO capture_dhcp (capture_id, seq, ts_ns, kind, mac, hostname, ip, vendor)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(capture_id, seq) DO UPDATE SET
				ts_ns = excluded.ts_ns, kind = excluded.kind, mac = excluded.mac,
				hostname = excluded.hostname, ip = excluded.ip, vendor = excluded.vendor`)
		if err != nil {
			return fmt.Errorf("prepare capture_dhcp insert: %w", err)
		}
		defer stmt.Close()
		for _, d := range facts.DHCP {
			if _, err := stmt.ExecContext(ctx, captureID, d.Seq, d.Timestamp.UnixNano(), d.Kind, d.MAC, d.Hostname, d.IP, d.Vendor); err != nil {
				return fmt.Errorf("insert DHCP event %d of capture %d: %w", d.Seq, captureID, err)
			}
		}
	}
	if len(facts.DNSMessages) > 0 {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO capture_dns_messages
			(capture_id, seq, ts_ns, src_ip, dst_ip, id, is_response, qname, qtype, rcode, answers)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(capture_id, seq) DO UPDATE SET
				ts_ns = excluded.ts_ns, src_ip = excluded.src_ip, dst_ip = excluded.dst_ip, id = excluded.id,
				is_response = excluded.is_response, qname = excluded.qname, qtype = excluded.qtype,
				rcode = excluded.rcode, answers = excluded.answers`)
		if err != nil {
			return fmt.Errorf("prepare capture_dns_messages insert: %w", err)
		}
		defer stmt.Close()
		for _, m := range facts.DNSMessages {
			answers := m.Answers
			if answers == nil {
				answers = []string{}
			}
			encoded, err := json.Marshal(answers)
			if err != nil {
				return fmt.Errorf("encode DNS answers of packet %d in capture %d: %w", m.Seq, captureID, err)
			}
			if _, err := stmt.ExecContext(ctx, captureID, m.Seq, m.TSNs, m.SrcIP, m.DstIP, m.ID, boolInt(m.IsResponse),
				m.QName, m.QType, m.RCode, string(encoded)); err != nil {
				return fmt.Errorf("insert DNS message %d of capture %d: %w", m.Seq, captureID, err)
			}
		}
	}
	if len(facts.TLSMessages) > 0 {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO capture_tls_messages
			(capture_id, seq, ts_ns, src_ip, dst_ip, src_port, dst_port, is_client, sni, version,
				cipher_suites, selected_cipher, alpn, ja3, ja4)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(capture_id, seq) DO UPDATE SET
				ts_ns = excluded.ts_ns, src_ip = excluded.src_ip, dst_ip = excluded.dst_ip,
				src_port = excluded.src_port, dst_port = excluded.dst_port, is_client = excluded.is_client,
				sni = excluded.sni, version = excluded.version, cipher_suites = excluded.cipher_suites,
				selected_cipher = excluded.selected_cipher, alpn = excluded.alpn, ja3 = excluded.ja3, ja4 = excluded.ja4`)
		if err != nil {
			return fmt.Errorf("prepare capture_tls_messages insert: %w", err)
		}
		defer stmt.Close()
		for _, m := range facts.TLSMessages {
			ciphers := m.CipherSuites
			if ciphers == nil {
				ciphers = []uint16{}
			}
			encoded, err := json.Marshal(ciphers)
			if err != nil {
				return fmt.Errorf("encode cipher suites of packet %d in capture %d: %w", m.Seq, captureID, err)
			}
			if _, err := stmt.ExecContext(ctx, captureID, m.Seq, m.TSNs, m.SrcIP, m.DstIP, nullablePort(m.SrcPort), nullablePort(m.DstPort),
				boolInt(m.IsClient), m.SNI, m.Version, string(encoded), m.SelectedCipher, m.ALPN, m.JA3, m.JA4); err != nil {
				return fmt.Errorf("insert TLS message %d of capture %d: %w", m.Seq, captureID, err)
			}
		}
	}
	if len(facts.Certificates) > 0 {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO capture_certs
			(capture_id, sha256, seq, ts_ns, subject, subject_cn, issuer, issuer_cn, serial,
				not_before_ns, not_after_ns, signature_algorithm, public_key_algorithm, key_bits,
				self_signed, sans, der)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(capture_id, sha256) DO NOTHING`)
		if err != nil {
			return fmt.Errorf("prepare capture_certs insert: %w", err)
		}
		defer stmt.Close()
		for _, c := range facts.Certificates {
			sans := c.SANs
			if sans == nil {
				sans = []string{}
			}
			encoded, err := json.Marshal(sans)
			if err != nil {
				return fmt.Errorf("encode SANs of certificate %q in capture %d: %w", c.SHA256, captureID, err)
			}
			var tsNS, notBeforeNS, notAfterNS int64
			if !c.Timestamp.IsZero() {
				tsNS = c.Timestamp.UnixNano()
			}
			if !c.NotBefore.IsZero() {
				notBeforeNS = c.NotBefore.UnixNano()
			}
			if !c.NotAfter.IsZero() {
				notAfterNS = c.NotAfter.UnixNano()
			}
			if _, err := stmt.ExecContext(ctx, captureID, c.SHA256, c.Seq, tsNS, c.Subject, c.SubjectCN,
				c.Issuer, c.IssuerCN, c.Serial, notBeforeNS, notAfterNS, c.SignatureAlgorithm,
				c.PublicKeyAlgorithm, c.KeyBits, boolInt(c.SelfSigned), string(encoded), c.DER); err != nil {
				return fmt.Errorf("insert certificate %q of capture %d: %w", c.SHA256, captureID, err)
			}
		}
	}
	if len(facts.Credentials) > 0 {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO capture_credentials
			(capture_id, seq, ts_ns, src_ip, dst_ip, src_port, dst_port, source, username, password, token, detail)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return fmt.Errorf("prepare capture_credentials insert: %w", err)
		}
		defer stmt.Close()
		for _, c := range facts.Credentials {
			if _, err := stmt.ExecContext(ctx, captureID, c.Seq, c.TSNs, c.SrcIP, c.DstIP, nullablePort(c.SrcPort), nullablePort(c.DstPort),
				c.Source, c.Username, c.Password, c.Token, c.Detail); err != nil {
				return fmt.Errorf("insert credential at packet %d of capture %d: %w", c.Seq, captureID, err)
			}
		}
	}
	if len(facts.Files) > 0 {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO capture_files
			(capture_id, sha256, seq, ts_ns, source, filename, content_type, size, magic, data)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(capture_id, sha256) DO NOTHING`)
		if err != nil {
			return fmt.Errorf("prepare capture_files insert: %w", err)
		}
		defer stmt.Close()
		for _, f := range facts.Files {
			data := f.Data
			if data == nil {
				data = []byte{}
			}
			if _, err := stmt.ExecContext(ctx, captureID, f.SHA256, f.Seq, f.TSNs, f.Source, f.Filename, f.ContentType,
				f.Size, f.Magic, data); err != nil {
				return fmt.Errorf("insert file %q at packet %d of capture %d: %w", f.SHA256, f.Seq, captureID, err)
			}
		}
	}
	if len(facts.HTTPMessages) > 0 {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO capture_http_messages
			(capture_id, seq, ts_ns, src_ip, dst_ip, src_port, dst_port, is_request, method, uri, version, host,
				status_code, reason, content_type, content_length, user_agent, body_len)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(capture_id, seq) DO UPDATE SET
				ts_ns = excluded.ts_ns, src_ip = excluded.src_ip, dst_ip = excluded.dst_ip,
				src_port = excluded.src_port, dst_port = excluded.dst_port, is_request = excluded.is_request,
				method = excluded.method, uri = excluded.uri, version = excluded.version, host = excluded.host,
				status_code = excluded.status_code, reason = excluded.reason, content_type = excluded.content_type,
				content_length = excluded.content_length, user_agent = excluded.user_agent, body_len = excluded.body_len`)
		if err != nil {
			return fmt.Errorf("prepare capture_http_messages insert: %w", err)
		}
		defer stmt.Close()
		for _, m := range facts.HTTPMessages {
			if _, err := stmt.ExecContext(ctx, captureID, m.Seq, m.TSNs, m.SrcIP, m.DstIP, nullablePort(m.SrcPort), nullablePort(m.DstPort),
				boolInt(m.IsRequest), m.Method, m.URI, m.Version, m.Host, m.StatusCode, m.Reason, m.ContentType,
				m.ContentLength, m.UserAgent, m.BodyLen); err != nil {
				return fmt.Errorf("insert HTTP message %d of capture %d: %w", m.Seq, captureID, err)
			}
		}
	}
	return nil
}

func nullablePort(port *uint16) any {
	if port == nil {
		return nil
	}
	return int64(*port)
}

const hostPortsLimit = 16

// LayerStats returns the capture's protocol hierarchy rows ordered by parent then layer.
func (s *Store) LayerStats(ctx context.Context, captureID int64) ([]model.LayerStat, error) {
	out := []model.LayerStat{}
	if err := s.captureExists(ctx, captureID); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT parent, layer, packets, bytes FROM capture_layers WHERE capture_id = ? ORDER BY parent, layer`, captureID)
	if err != nil {
		return nil, fmt.Errorf("query layer stats of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var l model.LayerStat
		if err := rows.Scan(&l.Parent, &l.Layer, &l.Packets, &l.Bytes); err != nil {
			return nil, fmt.Errorf("scan layer stat of capture %d: %w", captureID, err)
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query layer stats of capture %d: %w", captureID, err)
	}
	return out, nil
}

// HostStats returns one page of the capture's host inventory, heaviest hosts first.
func (s *Store) HostStats(ctx context.Context, captureID int64, limit int) (model.HostStats, error) {
	out := model.HostStats{Items: []model.HostStat{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM capture_hosts WHERE capture_id = ?`, captureID).Scan(&out.Total); err != nil {
		return out, fmt.Errorf("count hosts of capture %d: %w", captureID, err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT ip, packets, bytes, packets_tx, bytes_tx, packets_rx, bytes_rx, ttl, first_ts_ns, last_ts_ns
		FROM capture_hosts WHERE capture_id = ? ORDER BY bytes DESC, ip ASC LIMIT ?`, captureID, limit)
	if err != nil {
		return out, fmt.Errorf("query hosts of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var h model.HostStat
		var firstTS, lastTS int64
		if err := rows.Scan(&h.IP, &h.Packets, &h.Bytes, &h.PacketsTx, &h.BytesTx, &h.PacketsRx, &h.BytesRx, &h.TTL, &firstTS, &lastTS); err != nil {
			return out, fmt.Errorf("scan host of capture %d: %w", captureID, err)
		}
		h.OSGuess = model.TTLOSGuess(h.TTL)
		if firstTS > 0 {
			ts := model.NewNanoTime(time.Unix(0, firstTS).UTC())
			h.FirstTS = &ts
		}
		if lastTS > 0 {
			ts := model.NewNanoTime(time.Unix(0, lastTS).UTC())
			h.LastTS = &ts
		}
		macs, err := s.hostMACs(ctx, captureID, h.IP)
		if err != nil {
			return out, err
		}
		h.MACs = macs
		ports, err := s.hostPorts(ctx, captureID, h.IP)
		if err != nil {
			return out, err
		}
		h.Ports = ports
		hostname, err := s.hostName(ctx, captureID, h.IP)
		if err != nil {
			return out, err
		}
		h.Hostname = hostname
		out.Items = append(out.Items, h)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query hosts of capture %d: %w", captureID, err)
	}
	return out, nil
}

func (s *Store) hostMACs(ctx context.Context, captureID int64, ip string) ([]model.HostMAC, error) {
	out := []model.HostMAC{}
	rows, err := s.db.QueryContext(ctx, `SELECT mac, packets FROM capture_host_macs WHERE capture_id = ? AND ip = ? ORDER BY packets DESC, mac ASC`, captureID, ip)
	if err != nil {
		return nil, fmt.Errorf("query MACs of host %q in capture %d: %w", ip, captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var m model.HostMAC
		if err := rows.Scan(&m.MAC, &m.Packets); err != nil {
			return nil, fmt.Errorf("scan MAC of host %q in capture %d: %w", ip, captureID, err)
		}
		m.Vendor = model.VendorForMAC(m.MAC)
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query MACs of host %q in capture %d: %w", ip, captureID, err)
	}
	return out, nil
}

func (s *Store) hostPorts(ctx context.Context, captureID int64, ip string) ([]model.HostPort, error) {
	out := []model.HostPort{}
	rows, err := s.db.QueryContext(ctx, `SELECT transport, port, packets, bytes FROM capture_host_ports
		WHERE capture_id = ? AND ip = ? ORDER BY bytes DESC, packets DESC, transport ASC, port ASC LIMIT ?`, captureID, ip, hostPortsLimit)
	if err != nil {
		return nil, fmt.Errorf("query ports of host %q in capture %d: %w", ip, captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var p model.HostPort
		if err := rows.Scan(&p.Transport, &p.Port, &p.Packets, &p.Bytes); err != nil {
			return nil, fmt.Errorf("scan port of host %q in capture %d: %w", ip, captureID, err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query ports of host %q in capture %d: %w", ip, captureID, err)
	}
	return out, nil
}

func (s *Store) hostName(ctx context.Context, captureID int64, ip string) (string, error) {
	var name string
	err := s.db.QueryRowContext(ctx, `SELECT hostname FROM capture_dhcp
		WHERE capture_id = ? AND hostname <> ''
			AND (ip = ? OR mac IN (SELECT mac FROM capture_host_macs WHERE capture_id = ? AND ip = ?))
		ORDER BY seq DESC LIMIT 1`, captureID, ip, captureID, ip).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("query hostname of host %q in capture %d: %w", ip, captureID, err)
	}
	return name, nil
}

// ARPPairs returns the IP-to-MAC bindings observed in ARP packets of the capture.
func (s *Store) ARPPairs(ctx context.Context, captureID int64) ([]model.ARPPair, error) {
	out := []model.ARPPair{}
	if err := s.captureExists(ctx, captureID); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT ip, mac, packets, first_ts_ns, last_ts_ns FROM capture_arp
		WHERE capture_id = ? ORDER BY packets DESC, ip ASC, mac ASC`, captureID)
	if err != nil {
		return nil, fmt.Errorf("query ARP pairs of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var p model.ARPPair
		var firstTS, lastTS int64
		if err := rows.Scan(&p.IP, &p.MAC, &p.Packets, &firstTS, &lastTS); err != nil {
			return nil, fmt.Errorf("scan ARP pair of capture %d: %w", captureID, err)
		}
		p.Vendor = model.VendorForMAC(p.MAC)
		if firstTS > 0 {
			ts := model.NewNanoTime(time.Unix(0, firstTS).UTC())
			p.FirstTS = &ts
		}
		if lastTS > 0 {
			ts := model.NewNanoTime(time.Unix(0, lastTS).UTC())
			p.LastTS = &ts
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query ARP pairs of capture %d: %w", captureID, err)
	}
	return out, nil
}

// DHCPEvents returns the DHCPv4 messages of the capture in packet order.
func (s *Store) DHCPEvents(ctx context.Context, captureID int64) ([]model.DHCPEvent, error) {
	out := []model.DHCPEvent{}
	if err := s.captureExists(ctx, captureID); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT seq, ts_ns, kind, mac, hostname, ip, vendor FROM capture_dhcp
		WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return nil, fmt.Errorf("query DHCP events of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var e model.DHCPEvent
		var ts int64
		if err := rows.Scan(&e.Seq, &ts, &e.Kind, &e.MAC, &e.Hostname, &e.IP, &e.Vendor); err != nil {
			return nil, fmt.Errorf("scan DHCP event of capture %d: %w", captureID, err)
		}
		e.Timestamp = model.NewNanoTime(time.Unix(0, ts).UTC())
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query DHCP events of capture %d: %w", captureID, err)
	}
	return out, nil
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test -count=1 ./...`

Expected: PASS（gofmt 无输出，vet 无输出，所有 Go 测试通过；顶层 `--- PASS` 行数 298，起点 297，新增 `TestARPPairJSON`）

- [ ] **Step 5: 提交**

```bash
git add internal/model/facts.go internal/model/facts_test.go internal/store/facts.go internal/store/facts_query_test.go internal/api/facts_test.go
git commit -m "feat: expose MAC vendor on ARP bindings"
```

---

### Task 2: 前端主机类型、API 与过滤辅助函数

**Files:**
- Modify: `web/src/api/types.ts`
- Create: `web/src/api/hosts.ts`
- Create: `web/src/lib/hosts.ts`
- Test: `web/src/lib/hosts.test.ts`

**Interfaces:**
- Consumes: 既有 `apiGet<T>(path)`（`web/src/api/client.ts`）与后端 `/hosts`、`/hosts/arp`、`/hosts/dhcp` JSON 契约（含任务 1 的 `ARPPair.vendor`）。
- Produces: 类型 `HostMAC`、`HostPort`、`HostStat`、`HostStats`、`ARPPair`、`DHCPEvent`；`getHosts(captureId: number, limit = 500): Promise<HostStats>`、`getHostARP(captureId: number): Promise<{items: ARPPair[]}>`、`getHostDHCP(captureId: number): Promise<{items: DHCPEvent[]}>`；`hostFilter(host: HostStat): string`、`arpFilter(pair: ARPPair): string`、`dhcpFilter(event: DHCPEvent): string`、`filterHosts(hosts: HostStat[], query: string): HostStat[]`、`dhcpKindLabel(kind: string): string`。

先定义前端类型、API 封装与纯辅助函数，并用 Vitest 覆盖过滤表达式、主机搜索和 DHCP 中文标签；任务 3 的页面只消费这些导出。

- [ ] **Step 1: 写失败测试**

`web/src/lib/hosts.test.ts` 覆盖三类过滤表达式、`filterHosts` 空查询/大小写/多词/无匹配/多字段命中、`dhcpKindLabel` 八种消息与空/未知值。RED 时 `web/src/lib/hosts.ts` 尚不存在，Vitest 加载失败。

`web/src/lib/hosts.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import type { ARPPair, DHCPEvent, HostStat } from '../api/types';
import { arpFilter, dhcpFilter, dhcpKindLabel, filterHosts, hostFilter } from './hosts';

const linuxHost: HostStat = {
  ip: '10.0.0.1',
  packets: 4,
  bytes: 300,
  packets_tx: 3,
  bytes_tx: 200,
  packets_rx: 1,
  bytes_rx: 100,
  ttl: 64,
  macs: [{ mac: 'b8:27:eb:11:22:33', vendor: 'Raspberry Pi Foundation', packets: 4 }],
  hostname: 'alice-laptop',
  os_guess: 'Linux/Unix/Android/iOS',
  ports: [
    { transport: 'UDP', port: 9000, packets: 2, bytes: 100 },
    { transport: 'TCP', port: 80, packets: 2, bytes: 200 },
  ],
  first_ts: '2026-07-29T11:58:42Z',
  last_ts: '2026-07-29T11:58:45Z',
};

const windowsHost: HostStat = {
  ...linuxHost,
  ip: '10.0.0.2',
  macs: [{ mac: '00:50:56:aa:bb:cc', vendor: 'VMware', packets: 2 }],
  hostname: '',
  os_guess: 'Windows',
  ports: [],
};

const arp: ARPPair = {
  ip: '10.0.0.1',
  mac: 'b8:27:eb:11:22:33',
  vendor: 'Raspberry Pi Foundation',
  packets: 2,
  first_ts: '2026-07-29T11:58:42Z',
  last_ts: '2026-07-29T11:58:43Z',
};

const dhcp: DHCPEvent = {
  seq: 1,
  timestamp: '2026-07-29T11:58:42Z',
  kind: 'Discover',
  mac: 'b8:27:eb:11:22:33',
  hostname: 'alice-laptop',
  ip: '0.0.0.0',
  vendor: 'MSFT 5.0',
};

describe('host helpers', () => {
  it('builds packet filters for hosts, ARP pairs and DHCP events', () => {
    expect(hostFilter(linuxHost)).toBe('ip.addr==10.0.0.1');
    expect(arpFilter(arp)).toBe('ip.addr==10.0.0.1 && eth.addr==b8:27:eb:11:22:33');
    expect(dhcpFilter(dhcp)).toBe('dhcp && eth.addr==b8:27:eb:11:22:33');
  });

  it('filters hosts by IP, hostname, OS, vendor, MAC and port terms', () => {
    const hosts = [linuxHost, windowsHost];
    expect(filterHosts(hosts, '')).toEqual(hosts);
    expect(filterHosts(hosts, '   ')).toEqual(hosts);
    expect(filterHosts(hosts, 'alice')).toEqual([linuxHost]);
    expect(filterHosts(hosts, '10.0.0.2')).toEqual([windowsHost]);
    expect(filterHosts(hosts, 'windows')).toEqual([windowsHost]);
    expect(filterHosts(hosts, 'RASPBERRY')).toEqual([linuxHost]);
    expect(filterHosts(hosts, 'b8:27:eb')).toEqual([linuxHost]);
    expect(filterHosts(hosts, 'udp/9000')).toEqual([linuxHost]);
    expect(filterHosts(hosts, 'raspberry 80')).toEqual([linuxHost]);
    expect(filterHosts(hosts, 'alice windows')).toEqual([]);
    expect(filterHosts(hosts, 'nomatch')).toEqual([]);
  });

  it('labels DHCP message kinds', () => {
    expect(dhcpKindLabel('Discover')).toBe('发现');
    expect(dhcpKindLabel('Offer')).toBe('提供');
    expect(dhcpKindLabel('Request')).toBe('请求');
    expect(dhcpKindLabel('Ack')).toBe('确认');
    expect(dhcpKindLabel('Nak')).toBe('拒绝');
    expect(dhcpKindLabel('Release')).toBe('释放');
    expect(dhcpKindLabel('Decline')).toBe('拒绝分配');
    expect(dhcpKindLabel('Inform')).toBe('信息');
    expect(dhcpKindLabel('Custom')).toBe('Custom');
    expect(dhcpKindLabel('')).toBe('—');
  });
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm exec vitest run src/lib/hosts.test.ts`

Expected: FAIL，无法解析 `./hosts`（`Failed to load url ./hosts` / 模块不存在）。

- [ ] **Step 3: 实现前端类型、API 与辅助函数**

实现对应生产文件（完整文件如下）：`web/src/api/types.ts` 追加主机/ARP/DHCP 类型；`web/src/api/hosts.ts` 封装三个 GET；`web/src/lib/hosts.ts` 实现过滤表达式、多词搜索与 DHCP 标签映射。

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
```

`web/src/api/hosts.ts`（完整文件）：

```ts
import { apiGet } from './client';
import type { ARPPair, DHCPEvent, HostStats } from './types';

export function getHosts(captureId: number, limit = 500): Promise<HostStats> {
  return apiGet<HostStats>(`/api/v1/captures/${captureId}/hosts?limit=${limit}`);
}

export function getHostARP(captureId: number): Promise<{ items: ARPPair[] }> {
  return apiGet<{ items: ARPPair[] }>(`/api/v1/captures/${captureId}/hosts/arp`);
}

export function getHostDHCP(captureId: number): Promise<{ items: DHCPEvent[] }> {
  return apiGet<{ items: DHCPEvent[] }>(`/api/v1/captures/${captureId}/hosts/dhcp`);
}
```

`web/src/lib/hosts.ts`（完整文件）：

```ts
import type { ARPPair, DHCPEvent, HostStat } from '../api/types';

export function hostFilter(host: HostStat): string {
  return `ip.addr==${host.ip}`;
}

export function arpFilter(pair: ARPPair): string {
  return `ip.addr==${pair.ip} && eth.addr==${pair.mac}`;
}

export function dhcpFilter(event: DHCPEvent): string {
  return `dhcp && eth.addr==${event.mac}`;
}

export function filterHosts(hosts: HostStat[], query: string): HostStat[] {
  const terms = query
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  if (terms.length === 0) return hosts;
  return hosts.filter((host) => {
    const parts = [host.ip, host.hostname, host.os_guess];
    for (const item of host.macs) parts.push(item.mac, item.vendor);
    for (const port of host.ports) parts.push(`${port.transport}/${port.port}`);
    const haystack = parts.join(' ').toLowerCase();
    return terms.every((term) => haystack.includes(term));
  });
}

const DHCP_KIND_LABELS: Record<string, string> = {
  Discover: '发现',
  Offer: '提供',
  Request: '请求',
  Ack: '确认',
  Nak: '拒绝',
  Release: '释放',
  Decline: '拒绝分配',
  Inform: '信息',
};

export function dhcpKindLabel(kind: string): string {
  if (!kind) return '—';
  return DHCP_KIND_LABELS[kind] ?? kind;
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test`

Expected: PASS（TypeScript 无错误；Vitest 15 个文件 67 个测试通过）

- [ ] **Step 5: 提交**

```bash
git add web/src/api/types.ts web/src/api/hosts.ts web/src/lib/hosts.ts web/src/lib/hosts.test.ts
git commit -m "feat: add host inventory frontend types and helpers"
```

---

### Task 3: 主机清单与取证页面、导航与 Playwright 验收

**Files:**
- Create: `web/src/pages/workspace/Hosts/index.tsx`
- Modify: `web/src/pages/workspace/index.tsx`
- Modify: `web/src/App.tsx`
- Test: `web/e2e/fixtures.ts`
- Test: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: 任务 2 的 `getHosts`/`getHostARP`/`getHostDHCP`、`hostFilter`/`arpFilter`/`dhcpFilter`/`filterHosts`/`dhcpKindLabel` 与类型；既有工作区侧栏/路由、`isActiveStatus`、`errorMessage`、`formatBytes`/`formatCount`、`formatLocalDateTime`、`formatTableTotal`；Playwright 既有夹具构造与验收流程（需先 `pnpm build`）。
- Produces: “主机清单与取证”页面（KPI、无条件三标签页、主机搜索与客户端分页、表格与行级下钻、加载/错误/空/陈旧状态）；侧栏“取证/主机清单”与 `/hosts` 子路由；工作区终态 `['hosts']` 失效；5 帧 `buildHostsPcap()` 夹具与第五个 Playwright 验收用例。

实现主机清单与取证页面、接入侧栏/路由与工作区终态失效，并补充 Playwright 夹具与验收用例；主机/ARP/DHCP 行分别跳转数据包页的对应过滤表达式。

- [ ] **Step 1: 写失败测试**

Playwright 新增独立用例上传 5 帧 `buildHostsPcap()` 夹具（ARP 请求/应答、UDP 9000 `hi`、DHCP Discover/Offer），断言侧栏“主机清单”入口、主机清单 4 行/搜索/空状态/下钻 3 包、ARP 绑定 2 行/下钻 3 包、DHCP 事件 2 行/发现与提供标签/下钻 2 包；既有 4 个用例保持。RED 时侧栏入口缺失，新用例定位超时失败。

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
```

`web/e2e/acceptance.spec.ts`（完整文件）：

```ts
import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { buildCredsPcap, buildDemoPcap, buildFlowsPcap, buildHostsPcap, buildTLSPcap } from './fixtures';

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
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm build && pnpm exec playwright test -g "inventory hosts"`

Expected: FAIL，新用例等待侧栏文本 `主机清单` 超时（页面尚无该导航入口/路由）。

- [ ] **Step 3: 实现主机清单与取证页面及导航**

实现对应生产文件（完整文件如下）：新增 `web/src/pages/workspace/Hosts/index.tsx` 页面；`web/src/pages/workspace/index.tsx` 增加“取证/主机清单”导航与 `['hosts']` 失效；`web/src/App.tsx` 注册 `/hosts` 子路由。

`web/src/pages/workspace/Hosts/index.tsx`（完整文件）：

```tsx
import { useState } from 'react';
import { Alert, Card, Empty, Input, Spin, Table, Tabs, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { getHostARP, getHostDHCP, getHosts } from '../../../api/hosts';
import { isActiveStatus } from '../../../api/hooks';
import type { ARPPair, Capture, DHCPEvent, HostStat } from '../../../api/types';
import { formatBytes, formatCount } from '../../../lib/format';
import { arpFilter, dhcpFilter, dhcpKindLabel, filterHosts, hostFilter } from '../../../lib/hosts';
import { formatLocalDateTime } from '../../../lib/time';
import { formatTableTotal } from '../../../lib/traffic';

const DHCP_KIND_COLORS: Record<string, string> = {
  Discover: 'processing',
  Offer: 'default',
  Request: 'processing',
  Ack: 'success',
  Nak: 'error',
  Release: 'default',
  Decline: 'warning',
  Inform: 'default',
};

function EmptyState({ error, message }: { error?: unknown; message: string }) {
  if (error) {
    return <Alert type="error" showIcon message="加载主机数据失败" description={errorMessage(error)} />;
  }
  return <Empty description={message} />;
}

export default function Hosts() {
  const capture = useOutletContext<Capture>();
  const navigate = useNavigate();
  const [tab, setTab] = useState('hosts');
  const [search, setSearch] = useState('');
  const polling = isActiveStatus(capture.status) ? 1000 : false;

  const hostsQuery = useQuery({
    queryKey: ['hosts', capture.id],
    queryFn: () => getHosts(capture.id, 500),
    refetchInterval: polling,
  });
  const arpQuery = useQuery({
    queryKey: ['hosts', 'arp', capture.id],
    queryFn: () => getHostARP(capture.id),
    refetchInterval: polling,
  });
  const dhcpQuery = useQuery({
    queryKey: ['hosts', 'dhcp', capture.id],
    queryFn: () => getHostDHCP(capture.id),
    refetchInterval: polling,
  });

  const openPackets = (filter: string) => {
    navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter }).toString()}`);
  };

  const hostItems = hostsQuery.data?.items ?? [];
  const arpItems = arpQuery.data?.items ?? [];
  const dhcpItems = dhcpQuery.data?.items ?? [];
  const filteredHosts = filterHosts(hostItems, search);
  const namedHosts = hostItems.filter((host) => host.hostname !== '').length;
  const vendorHosts = hostItems.filter((host) => host.macs.some((item) => item.vendor !== '')).length;

  const hostColumns: TableProps<HostStat>['columns'] = [
    { title: 'IP', key: 'ip', width: 150, render: (_, host) => <span className="mono">{host.ip}</span> },
    { title: '主机名', key: 'hostname', width: 160, ellipsis: true, render: (_, host) => <span className="mono" title={host.hostname}>{host.hostname || '—'}</span> },
    { title: '操作系统', key: 'os', width: 190, ellipsis: true, render: (_, host) => <span title={host.os_guess}>{host.os_guess || '—'}</span> },
    {
      title: 'MAC / 厂商',
      key: 'macs',
      width: 280,
      ellipsis: true,
      render: (_, host) => {
        const text = host.macs
          .map((item) => (item.vendor ? `${item.mac} (${item.vendor})` : item.mac))
          .join(', ');
        return <span className="mono" title={text}>{text || '—'}</span>;
      },
    },
    { title: 'TTL', key: 'ttl', width: 70, align: 'right', render: (_, host) => <span className="mono">{host.ttl || '—'}</span> },
    { title: '包数', key: 'packets', width: 90, align: 'right', render: (_, host) => <span className="mono">{formatCount(host.packets)}</span> },
    { title: '字节数', key: 'bytes', width: 100, align: 'right', render: (_, host) => <span className="mono">{formatBytes(host.bytes)}</span> },
    {
      title: '端口',
      key: 'ports',
      width: 200,
      ellipsis: true,
      render: (_, host) => {
        const text = host.ports.map((port) => `${port.transport}/${port.port}`).join(', ');
        return <span className="mono" title={text}>{text || '—'}</span>;
      },
    },
    { title: '首次出现', key: 'first', width: 165, render: (_, host) => <span className="mono">{host.first_ts ? formatLocalDateTime(host.first_ts) : '—'}</span> },
    { title: '最近出现', key: 'last', width: 165, render: (_, host) => <span className="mono">{host.last_ts ? formatLocalDateTime(host.last_ts) : '—'}</span> },
  ];

  const arpColumns: TableProps<ARPPair>['columns'] = [
    { title: 'IP', key: 'ip', width: 150, render: (_, pair) => <span className="mono">{pair.ip}</span> },
    { title: 'MAC', key: 'mac', width: 170, render: (_, pair) => <span className="mono">{pair.mac}</span> },
    { title: '厂商', key: 'vendor', ellipsis: true, render: (_, pair) => <span title={pair.vendor}>{pair.vendor || '—'}</span> },
    { title: '包数', key: 'packets', width: 90, align: 'right', render: (_, pair) => <span className="mono">{formatCount(pair.packets)}</span> },
    { title: '首次出现', key: 'first', width: 165, render: (_, pair) => <span className="mono">{pair.first_ts ? formatLocalDateTime(pair.first_ts) : '—'}</span> },
    { title: '最近出现', key: 'last', width: 165, render: (_, pair) => <span className="mono">{pair.last_ts ? formatLocalDateTime(pair.last_ts) : '—'}</span> },
  ];

  const dhcpColumns: TableProps<DHCPEvent>['columns'] = [
    { title: '序号', key: 'seq', width: 80, align: 'right', render: (_, event) => <span className="mono">{event.seq}</span> },
    { title: '时间', key: 'time', width: 165, render: (_, event) => <span className="mono">{event.timestamp ? formatLocalDateTime(event.timestamp) : '—'}</span> },
    {
      title: '类型',
      key: 'kind',
      width: 100,
      render: (_, event) => (
        <Tag color={DHCP_KIND_COLORS[event.kind] ?? 'default'} style={{ marginInlineEnd: 0 }} title={event.kind}>
          {dhcpKindLabel(event.kind)}
        </Tag>
      ),
    },
    { title: 'MAC', key: 'mac', width: 170, render: (_, event) => <span className="mono">{event.mac || '—'}</span> },
    { title: '主机名', key: 'hostname', width: 160, ellipsis: true, render: (_, event) => <span className="mono" title={event.hostname}>{event.hostname || '—'}</span> },
    { title: '分配 IP', key: 'ip', width: 140, render: (_, event) => <span className="mono">{event.ip || '—'}</span> },
    { title: '厂商', key: 'vendor', ellipsis: true, render: (_, event) => <span title={event.vendor}>{event.vendor || '—'}</span> },
  ];

  const hostsBody = (() => {
    if (hostsQuery.isPending && !hostsQuery.data) {
      return <div style={{ textAlign: 'center', padding: 48 }}><Spin /></div>;
    }
    if (hostsQuery.isError && !hostsQuery.data) {
      return <EmptyState error={hostsQuery.error} message="暂无主机数据" />;
    }
    if (!hostsQuery.data) return <Empty description="暂无主机数据" />;
    const total = hostsQuery.data.total;
    return (
      <>
        {hostsQuery.isError && (
          <Alert type="error" showIcon message="加载主机清单失败" description={errorMessage(hostsQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Input
          allowClear
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          placeholder="搜索 IP、主机名、操作系统、厂商、MAC 或端口"
          style={{ maxWidth: 420, marginBottom: 12 }}
        />
        {filteredHosts.length === 0 ? (
          <Empty description={search.trim() ? '没有匹配的主机' : '暂无主机数据'} />
        ) : (
          <Table<HostStat>
            rowKey={(host) => host.ip}
            size="small"
            className="packet-table"
            columns={hostColumns}
            dataSource={filteredHosts}
            loading={hostsQuery.isFetching}
            onRow={(host) => ({ onClick: () => openPackets(hostFilter(host)), style: { cursor: 'pointer' } })}
            pagination={{
              defaultPageSize: 50,
              showSizeChanger: true,
              pageSizeOptions: ['50', '100', '200'],
              showTotal: (shown) => (search.trim() ? `筛选 ${formatCount(shown)} 台` : formatTableTotal(total, total)),
            }}
            scroll={{ x: 1400 }}
          />
        )}
      </>
    );
  })();

  const arpBody = (() => {
    if (arpQuery.isPending && !arpQuery.data) {
      return <div style={{ textAlign: 'center', padding: 48 }}><Spin /></div>;
    }
    if (arpQuery.isError && !arpQuery.data) {
      return <Alert type="error" showIcon message="加载 ARP 绑定失败" description={errorMessage(arpQuery.error)} />;
    }
    if (arpItems.length === 0) return <Empty description="暂无 ARP 绑定数据" />;
    return (
      <>
        {arpQuery.isError && (
          <Alert type="error" showIcon message="加载 ARP 绑定失败" description={errorMessage(arpQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Table<ARPPair>
          rowKey={(pair) => `${pair.ip}-${pair.mac}`}
          size="small"
          className="packet-table"
          columns={arpColumns}
          dataSource={arpItems}
          loading={arpQuery.isFetching}
          onRow={(pair) => ({ onClick: () => openPackets(arpFilter(pair)), style: { cursor: 'pointer' } })}
          pagination={{
            defaultPageSize: 50,
            showSizeChanger: true,
            pageSizeOptions: ['50', '100', '200'],
            showTotal: (total) => formatTableTotal(total, total),
          }}
          scroll={{ x: 900 }}
        />
      </>
    );
  })();

  const dhcpBody = (() => {
    if (dhcpQuery.isPending && !dhcpQuery.data) {
      return <div style={{ textAlign: 'center', padding: 48 }}><Spin /></div>;
    }
    if (dhcpQuery.isError && !dhcpQuery.data) {
      return <Alert type="error" showIcon message="加载 DHCP 事件失败" description={errorMessage(dhcpQuery.error)} />;
    }
    if (dhcpItems.length === 0) return <Empty description="暂无 DHCP 事件" />;
    return (
      <>
        {dhcpQuery.isError && (
          <Alert type="error" showIcon message="加载 DHCP 事件失败" description={errorMessage(dhcpQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Table<DHCPEvent>
          rowKey={(event) => event.seq}
          size="small"
          className="packet-table"
          columns={dhcpColumns}
          dataSource={dhcpItems}
          loading={dhcpQuery.isFetching}
          onRow={(event) => ({ onClick: () => openPackets(dhcpFilter(event)), style: { cursor: 'pointer' } })}
          pagination={{
            defaultPageSize: 50,
            showSizeChanger: true,
            pageSizeOptions: ['50', '100', '200'],
            showTotal: (total) => formatTableTotal(total, total),
          }}
          scroll={{ x: 1000 }}
        />
      </>
    );
  })();

  return (
    <Card
      title="主机清单与取证"
      extra={<span className="page-subtitle">基于解析得到的主机、ARP 与 DHCP 事实；点击行查看对应数据包，主机清单最多加载前 500 台</span>}
    >
      <div className="kpi-grid">
        <div className="kpi-card"><div className="kpi-label">主机总数</div><div className="kpi-value mono">{formatCount(hostsQuery.data?.total ?? 0)}</div></div>
        <div className="kpi-card"><div className="kpi-label">已识别主机名</div><div className="kpi-value mono">{formatCount(namedHosts)}</div></div>
        <div className="kpi-card"><div className="kpi-label">含厂商 MAC</div><div className="kpi-value mono">{formatCount(vendorHosts)}</div></div>
        <div className="kpi-card"><div className="kpi-label">ARP 绑定</div><div className="kpi-value mono">{formatCount(arpItems.length)}</div></div>
        <div className="kpi-card"><div className="kpi-label">DHCP 事件</div><div className="kpi-value mono">{formatCount(dhcpItems.length)}</div></div>
      </div>
      <Tabs
        activeKey={tab}
        onChange={setTab}
        items={[
          { key: 'hosts', label: '主机清单', children: hostsBody },
          { key: 'arp', label: 'ARP 绑定', children: arpBody },
          { key: 'dhcp', label: 'DHCP 事件', children: dhcpBody },
        ]}
      />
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

Expected: PASS（TypeScript 无错误；Vitest 15 个文件 67 个测试通过；构建成功；Playwright 5 个验收通过，约 22 秒）

- [ ] **Step 5: 提交**

```bash
git add web/src/pages/workspace/Hosts/index.tsx web/src/pages/workspace/index.tsx web/src/App.tsx web/e2e/fixtures.ts web/e2e/acceptance.spec.ts
git commit -m "feat: add host inventory and forensics page"
```

---

## 执行后修订（2026-12-17）

按 Subagent-driven 方式在 worktree `app-hosts` 执行 3 个任务并 fast-forward 合并到本地 `main`。实现提交为 `597ebc4`（Task 1）、`b59596c`（Task 2）、`4ecf8ba`（Task 3）。整分支终审结论 **READY TO MERGE**（无 Critical、无 Important，6 个 Minor）。合并后 `main` 代码提交为 `4ecf8ba`。

### 最终验证（合并后 main，`4ecf8ba`）

- Go：`gofmt -l internal cmd` 无输出，`go vet ./...` 无输出，`go test -count=1 ./...` 全通过，顶层 `--- PASS` 298 行（起点 297）；`go.mod`、`go.sum`、`web/pnpm-lock.yaml` 未变化；无数据库迁移。
- 前端：`npx tsc --noEmit` 通过；`pnpm test` 15 个文件 67 个测试通过；`pnpm build` 成功；`pnpm e2e` 5 个 Playwright 验收通过（约 21.7 秒）。
- 任务评审：Task 1–3 均 Spec/Quality Approved，无任务内修复轮次；终审 READY TO MERGE。

### 裁决与修复记录

1. **无 Critical/Important，无需修复轮**。以下 Minor 均接受并记录（多为计划内代码的非阻塞改进）：
   - 主机表底部分页总数使用 `formatTableTotal(total, total)`；当捕获主机数 > 500 时不会显示“显示前 500 条”截断文案（副标题已说明最多加载前 500 台）。后续可改为 `formatTableTotal(hostItems.length, total)`。
   - ARP/DHCP 查询首次成功但数据为空、后续轮询失败时，`Empty` 早返回发生在陈旧错误 Alert 之前，用户看不到刷新失败提示（`hostsBody` 顺序正确）；不影响正常数据展示与既有验收。后续可把 Alert 提前到空状态分支之前。
   - `dhcpKindLabel` 与 DHCP 颜色映射使用对象下标，未防 `Object.prototype` 键（后端只产生固定 DHCP 消息类型与 BOOTP 操作名，当前不可达）；后续可改用 `Object.hasOwn`。
   - 主机搜索不重置未受控分页到第 1 页（AntD 仅在越界时钳制）；`DHCPEvent.timestamp` 类型为 `string` 而 Go 零值可序列化为 `null`（页面已做空值判断）。
   - `TestARPPairJSON` 仅断言已知厂商字段；`json:"vendor"` 无 `omitempty` 已保证空厂商仍输出；`web/e2e/acceptance.spec.ts` 新用例前有两个空行的格式小问题。
2. **Task 2 Minor — `dhcpKindLabel` 原型键查找与 `DHCPEvent.timestamp` 可空性**：任务评审提出，终审重复；均非阻塞，按计划代码接受。
3. **Task 3 Minor — 陈旧错误 Alert 顺序、分页未重置与主机总数文案**：任务评审与终审一致；按计划代码接受，后续迭代改进。
4. **产物与清理**：worktree 的 `web/node_modules` 符号链接未入库，合并前已删除；构建、TS 增量与 e2e 产物均未提交。合并后清理 worktree、分支、SDD 工作区与 `/tmp/acapa-plan14`。

### 明确阶段限制

见 spec §17.8.3：主机清单 API 仅支持 `limit`（最大 500），页面加载前 500 台后在客户端搜索/分页；KPI 中已识别主机名/含厂商 MAC 按已加载主机统计；ARP/DHCP 不提供搜索；DHCP 仅 DHCPv4 事件；旧捕获无需迁移（ARP 厂商查询时推导）。

### 下一阶段交接

阶段 4b 已交付 ARP 厂商字段、前端主机类型/API/辅助函数、主机清单与取证页面（主机清单/ARP 绑定/DHCP 事件、搜索、分页、行级数据包下钻）、侧栏“取证/主机清单”入口与第五个 Playwright 验收；路线图第 4 阶段（TCP/UDP 流与取证基础）全部完成。后续进入第 5 阶段安全分析与研判（第 15 份计划），随后是第 6 阶段报告与平台能力。
