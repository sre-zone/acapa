# 解析事实与数据模型扩展 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 为 PacketLens 全功能复刻打数据地基：用迁移 002 扩展包级事实列与 6 张捕获事实表，在解码/分析阶段产出 TCP 标志与异常、载荷长度、畸形/校验错、服务识别、协议分层路径、主机/MAC/端口/ARP/DHCP 清单，按批与包同事务入库，并提供只读查询 API；同时保持 100 万包解析吞吐不低于 10000 包/秒。

**Architecture:** `internal/decode` 在解码一层时顺带产出静态事实（`Result.Layers/TTL/TCP/DHCP`，以及 `Packet` 的 `tcp_flags/tcp_anomalies/payload_len/malformed/checksum_bad/service`）；新增的 `internal/analyze` 维护按方向流的有状态 TCP 状态机（重传、重复 ACK、零窗口、缺口），并把每包的分层/主机/端口/MAC/ARP/DHCP 事实累计为批增量 `model.BatchFacts`；`internal/store` 新增 `InsertBatch`，在同一事务里写包、明细、事实增量与进度，`StartCapture` 清空事实表、删除捕获级联清理；`internal/api` 暴露协议分层与主机/ARP/DHCP 查询接口。旧数据库自动迁移到 002，旧捕获的新事实为空，重新解析或重新上传后填充。

**Tech Stack:** Go 1.27.5、`github.com/gopacket/gopacket` v1.8.1、`modernc.org/sqlite` v1.64.0、标准库。不新增依赖；本计划不改前端。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md`，主要是第 17 节（17.1 阶段 1 的数据模型、解码事实、TCP 异常、聚合规则、API 契约与性能要求），以及第 5、8、9、11、12、14 节的既有约束。

**验证记录:** 计划写完后，把这份文档里的代码块原样抽出来，在仓库之外的临时副本上按任务重放了一遍：每个任务结束时都能编译，`gofmt` 和 `go vet` 无输出，Go 测试全部通过；100 万包性能测试（任务 6）在 `ACAPA_PERF=1` 下通过并断言了新事实。各任务结束时 Go 测试的 `--- PASS` 行数依次为 197、202、205、207、212、212（起点 192）。任务 6 的 100 万包性能记录在重放时实测：解析入库 **1,000,000 包 / 72.1 秒 = 13,868 包/秒**（门槛 10,000，改造前为 14,364 包/秒）；事实日志 `facts: 4 layer rows, 2 hosts; top host 10.0.0.1 tx 1000000`；`acapa.db` 6,477,684,736 字节 + WAL 6,769,192 字节 = 6,484,453,928 字节，pcap 76,000,024 字节，比值 85.322；接口耗时（3 次平均）：列表翻页 86.9 ms、单包详情 0.6 ms、协议统计 0.4 ms、端点统计 1578.6 ms、会话统计 2494.7 ms、时间轴 481.0 ms。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 17.1.1 迁移 002（6 个包列 + 6 张事实表；旧库升级；StartCapture 清空；删除级联） | 任务 1、任务 4、任务 5 |
| 17.1.2 解码静态事实（service、分层路径与字节、TTL、TCP 明细、畸形、校验和、DHCP 详情） | 任务 2 |
| 17.1.3 TCP 异常与批事实聚合（`internal/analyze`） | 任务 3 |
| 17.1.4 批次入库与 worker 接入（`InsertBatch`、每批 `Take()`） | 任务 4 |
| 17.1.4 查询 API（layers / hosts / hosts/arp / hosts/dhcp）与模型 | 任务 5 |
| 17.1.4 性能门槛与 `TestPerformanceRecord` 扩展 | 任务 6 |

## Global Constraints

- 模块路径 `github.com/sre-zone/acapa`，Go 1.27.5。不新增依赖，`go.mod` 和 `go.sum` 不变。
- 每个新的 `.go` 文件以 `cmd/root.go` 顶部的 MIT 许可头开头：原样复制它的第 1–21 行，后面跟一个空行。本计划的新文件代码块从 `package` 行开始，省略了许可头；修改的已有文件保留原有的 21 行许可头（没有这个空行）。
- 代码通过 `gofmt -l .`（无输出）和 `go vet ./...`。
- 测试用真实的临时文件 SQLite，不 mock 仓储。数据库迁移保持既有 `schema_migrations` 机制（文件序号即版本）；`002_facts.sql` 是纯 SQL，可重复升级旧库。
- 不改 v1 已有 API 路径、错误响应结构（`{"error":{"code","message"}}`）与包列语义；`model.Packet` 的 JSON 只增加新字段。
- 本计划不改 `web/` 前端与 `web/pnpm-lock.yaml`。
- 提交信息用英文：`feat:`、`test:`、`fix:`。每次只 `git add` 任务里列出的文件。
- 默认不写代码注释；只在原因不明显时写一行。

## Review Focus

以下是本阶段隐含、但主流程测试不会自然覆盖、最容易出错的输入或情形。每一条都在对应任务里补了测试。

1. **旧库升级与事实生命周期**：只应用过 001 的数据库打开后自动升级到 002，原有捕获/包/明细保留且新列取默认值；重新解析（`StartCapture`）清空 6 张事实表；删除捕获级联删除事实表；旧捕获未重解析时新查询返回空列表而不是报错。测试在任务 1 的 `TestOpenUpgradesVersion1Database`，任务 4 的 `TestStartCaptureClearsFactsAndDeleteCascades`，任务 5 的 `TestFactQueriesOnMissingCapture`。
2. **分层路径/字节与静态事实边界**：Data 层被 `service` 替换；HTTP/TLS/DNS/mDNS/DHCP/端口推断服务的优先级；截断抓包（`wire_len > cap_len`）不误报校验错；IP 分片跳过传输层校验；畸形/`[Malformed]` 识别；无端口/未知端口/未知链路层安全退化为空 service 或无 span。测试在任务 2 的 `TestStaticPacketFacts`、`TestTCPDetail`、`TestDHCPDetail`、`TestMalformedFlag`、`TestChecksumBad`。
3. **TCP 异常状态机**：重传含 SYN 重传与重叠区间合并；缺口只在正向跳跃时标记；重复 ACK 只认连续纯 ACK（相同 Ack 与 Window）；零窗口；不同方向流互不干扰；跨 `Take()` 批次边界流状态保持；`Take()` 后批累计清空。测试在任务 3 的 `TestTCPAnomalies`、`TestTakeAggregatesFacts`、`TestDHCPFactAndTCPStateAcrossBatches`、任务 4 的 `TestWorkerStoresMoreThanOneBatch`（2505 包跨 3 批）。
4. **主机清单聚合与 upsert**：只有 IPv4/IPv6 包计入主机（ARP 不入主机，但 ARP 的 `src_ip/src_mac` 计入 MAC 映射与 ARP 表）；同包源目相同也分别计；跨批 upsert 求和、`ttl` 取最大、`first_ts_ns` 取最小、`last_ts_ns` 取最大；MAC 厂商大小写不敏感；hostname 取该 IP 或其 MAC 最近一条非空 DHCP 主机名；端口表每主机最多 16 条且排序确定。测试在任务 4 的 `TestInsertBatchStoresAndAccumulatesFacts`、任务 5 的 `TestFactQueries`、`TestFactEndpoints`。
5. **API 契约与健壮性**：四个新端点在捕获不存在时 404、路径 id 非法 400、方法不支持 405 + `Allow: GET`；`/hosts` 的 `limit` 默认 100、范围 1–500；空结果返回 `[]` 而非 `null`；输出排序确定；100 万包解析加事实后吞吐仍 ≥10000 包/秒且事实完整。测试在任务 5 的 `TestFactEndpoints`、`TestFactEndpointsOnMissingCapture`、`TestE2EFactsFromParsedCapture`，任务 6 的 `TestPerformanceRecord`。

---

### Task 1: 迁移 002、模型与包级字段

**Files:**
- Create: `internal/store/migrations/002_facts.sql`
- Create: `internal/model/facts.go`
- Create: `internal/model/oui.go`
- Create: `internal/model/facts_test.go`
- Create: `internal/store/packet_facts_test.go`
- Modify: `internal/model/packet.go`
- Modify: `internal/model/model_test.go`
- Modify: `internal/store/packets.go`
- Modify: `internal/store/ingest.go`
- Modify: `internal/store/store_test.go`

**Interfaces:**
- Consumes: 既有 `migrations` 嵌入机制（`001_init.sql` 版本 1）、`store.Store`、`PacketRow`、`InsertPackets`、`StartCapture`。
- Produces:
  - 迁移 002：`packets` 新列 `tcp_flags`/`tcp_anomalies`/`payload_len`/`malformed`/`checksum_bad`/`service`；表 `capture_layers`、`capture_hosts`、`capture_host_macs`、`capture_host_ports`、`capture_arp`、`capture_dhcp`（结构见 spec 17.1.1）。
  - `model.Packet` 新字段 `TCPFlags uint16`、`TCPAnomalies uint8`、`PayloadLen int64`、`Malformed bool`、`ChecksumBad bool`、`Service string`（JSON 名 `tcp_flags`、`tcp_anomalies`、`payload_len`、`malformed`、`checksum_bad`、`service`）。
  - `model` 包常量：`TCPFlagFIN/SYN/RST/PSH/ACK/URG/ECE/CWR/NS`（位值 1、2、4、8、16、32、64、128、256）与 `TCPAnomalyRetransmission/DupACK/ZeroWindow/Gap`（1、2、4、8）；事实模型 `LayerStat`、`HostMAC`、`HostPort`、`HostStat`、`HostStats`、`ARPPair`、`DHCPEvent`、`BatchFacts` 及其 `*Delta` 类型；`VendorForMAC(mac string) string`、`TTLOSGuess(ttl int) string`。
  - `Store` 的包读写携带新列；`StartCapture` 同时清空 `packets` 与 6 张事实表；删除捕获靠外键级联清理。

- [ ] **Step 1: 写失败的测试**

`internal/model/facts_test.go`（完整文件）：

```go
package model

import "testing"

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
```

`internal/model/model_test.go`（完整文件）：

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
	"fmt"
	"strings"
	"testing"
	"time"
)

func ptr[T any](v T) *T { return &v }

func TestCaptureJSON(t *testing.T) {
	first := NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	last := NewNanoTime(time.Date(2026, 7, 29, 11, 59, 22, 898000000, time.UTC))
	c := &Capture{
		ID: 1, Name: "demo.pcap", Filename: "demo.pcap", Status: StatusCompleted,
		Size: 39664, SHA256: "abc", Format: "pcap", LinkType: 1, LinkTypeName: "Ethernet",
		PacketCount: 303, TotalBytes: 38800, BytesRead: 19832,
		FirstTS: &first, LastTS: &last,
		Protocols: []ProtocolStat{{Name: "TCP", Packets: 180, Bytes: 22000}},
		CreatedAt: time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC),
	}
	c.Progress = Progress(c)
	c.DurationS = DurationS(c)

	got, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"id":1,"name":"demo.pcap","filename":"demo.pcap","status":"completed","error":"","size":39664,"sha256":"abc","format":"pcap","link_type":1,"link_type_name":"Ethernet","packet_count":303,"total_bytes":38800,"progress":0.5,"duration_s":40.898,"first_ts":"2026-07-29T11:58:42.000000000Z","last_ts":"2026-07-29T11:59:22.898000000Z","protocols":[{"name":"TCP","packets":180,"bytes":22000}],"created_at":"2026-12-14T08:00:00Z","started_at":null,"finished_at":null}`
	if string(got) != want {
		t.Errorf("Capture JSON\n got %s\nwant %s", got, want)
	}
}

func TestCaptureJSONWithoutPackets(t *testing.T) {
	c := &Capture{ID: 2, Name: "empty.pcap", Filename: "empty.pcap", Status: StatusQueued, Size: 10, Protocols: []ProtocolStat{}}
	got, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{`"progress":0`, `"duration_s":0`, `"first_ts":null`, `"last_ts":null`, `"protocols":[]`} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("Capture JSON %s is missing %s", got, fragment)
		}
	}
}

func TestPacketJSON(t *testing.T) {
	ts := time.Date(2026, 7, 29, 11, 58, 42, 123456000, time.UTC)
	p := Packet{
		ID: 42, CaptureID: 1, Seq: 1, Timestamp: NewNanoTime(ts), TSNs: Int64(ts.UnixNano()),
		CapLen: 74, WireLen: 74, Src: "192.168.1.66", Dst: "192.168.1.10",
		SrcMAC: "b8:27:eb:11:22:33", DstMAC: "ff:ff:ff:ff:ff:ff",
		SrcIP: "192.168.1.66", DstIP: "192.168.1.10", SrcPort: ptr(uint16(52100)), DstPort: ptr(uint16(80)),
		Network: "IPv4", Transport: "TCP", Protocol: "HTTP", Info: "GET / HTTP/1.1",
		Layers:   []string{"eth", "ipv4", "tcp", "http"},
		TCPFlags: TCPFlagSYN | TCPFlagACK, TCPAnomalies: TCPAnomalyRetransmission, PayloadLen: 12,
		Malformed: true, ChecksumBad: true, Service: "http",
	}
	got, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(`{"id":42,"capture_id":1,"seq":1,"timestamp":"2026-07-29T11:58:42.123456000Z","ts_ns":"%d","cap_len":74,"wire_len":74,"src":"192.168.1.66","dst":"192.168.1.10","src_mac":"b8:27:eb:11:22:33","dst_mac":"ff:ff:ff:ff:ff:ff","src_ip":"192.168.1.66","dst_ip":"192.168.1.10","src_port":52100,"dst_port":80,"network":"IPv4","transport":"TCP","protocol":"HTTP","info":"GET / HTTP/1.1","layers":["eth","ipv4","tcp","http"],"tcp_flags":18,"tcp_anomalies":1,"payload_len":12,"malformed":true,"checksum_bad":true,"service":"http"}`, ts.UnixNano())
	if string(got) != want {
		t.Errorf("Packet JSON\n got %s\nwant %s", got, want)
	}
}

func TestPacketJSONWithoutPorts(t *testing.T) {
	got, err := json.Marshal(Packet{Layers: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{`"timestamp":null`, `"ts_ns":"0"`, `"src_port":null`, `"dst_port":null`, `"layers":[]`} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("Packet JSON %s is missing %s", got, fragment)
		}
	}
}

func TestNodeJSONOmitsOptionalFields(t *testing.T) {
	got, err := json.Marshal(&Node{Name: "Frame"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"name":"Frame","offset":0,"length":0}`; string(got) != want {
		t.Errorf("bare Node JSON = %s, want %s", got, want)
	}

	got, err = json.Marshal(&Node{
		Name: "Transmission Control Protocol", Abbr: "tcp", Show: "Seq=1", Offset: 34, Length: 20,
		Children: []*Node{{Name: "Source Port", Show: "Source Port: 443", Field: "tcp.srcport", Value: "443", Offset: 34, Length: 2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"name":"Transmission Control Protocol","abbr":"tcp","show":"Seq=1","offset":34,"length":20,"children":[{"name":"Source Port","show":"Source Port: 443","field":"tcp.srcport","value":"443","offset":34,"length":2}]}`
	if string(got) != want {
		t.Errorf("Node JSON\n got %s\nwant %s", got, want)
	}
}

func TestProgress(t *testing.T) {
	cases := []struct {
		size, read int64
		want       float64
	}{
		{0, 0, 0},
		{100, 0, 0},
		{200, 50, 0.25},
		{100, 100, 1},
		{100, 150, 1},
	}
	for _, c := range cases {
		if got := Progress(&Capture{Size: c.size, BytesRead: c.read}); got != c.want {
			t.Errorf("Progress(size=%d, read=%d) = %v, want %v", c.size, c.read, got, c.want)
		}
	}
}

func TestDurationS(t *testing.T) {
	if got := DurationS(&Capture{}); got != 0 {
		t.Errorf("DurationS without packets = %v, want 0", got)
	}
	first := NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	last := NewNanoTime(time.Date(2026, 7, 29, 11, 59, 22, 897600000, time.UTC))
	if got := DurationS(&Capture{FirstTS: &first, LastTS: &last}); got != 40.898 {
		t.Errorf("DurationS = %v, want 40.898", got)
	}
}
```

`internal/store/packet_facts_test.go`（完整文件）：

```go
package store

import (
	"context"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestInsertPacketsStoresPacketFactColumns(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "facts")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := uint16(80)
	row := PacketRow{
		Packet: model.Packet{
			Seq: 1, Timestamp: model.NewNanoTime(ts), TSNs: model.Int64(ts.UnixNano()), CapLen: 60, WireLen: 64,
			Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", DstPort: &port,
			Network: "IPv4", Transport: "TCP", Protocol: "HTTP", Info: "GET / HTTP/1.1", Layers: []string{"eth", "ipv4", "tcp", "http"},
			TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, TCPAnomalies: model.TCPAnomalyRetransmission | model.TCPAnomalyZeroWindow,
			PayloadLen: 42, Malformed: true, ChecksumBad: true, Service: "http",
		},
		Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: []byte{1, 2, 3},
	}
	if err := s.InsertPackets(ctx, c.ID, []PacketRow{row}, nil); err != nil {
		t.Fatal(err)
	}
	page, err := s.ListPackets(ctx, c.ID, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("ListPackets = %+v, %v", page, err)
	}
	p := page.Items[0]
	if p.TCPFlags != row.Packet.TCPFlags || p.TCPAnomalies != row.Packet.TCPAnomalies || p.PayloadLen != 42 ||
		!p.Malformed || !p.ChecksumBad || p.Service != "http" {
		t.Errorf("stored packet facts = %+v", p)
	}
	detail, err := s.GetPacket(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Service != "http" || detail.TCPFlags != row.Packet.TCPFlags || !detail.Malformed || !detail.ChecksumBad {
		t.Errorf("packet detail facts = %+v", detail.Packet)
	}
}
```

`internal/store/store_test.go`（整文件替换）：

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
	if got, want := strings.Join(tables, ","), "capture_arp,capture_dhcp,capture_host_macs,capture_host_ports,capture_hosts,capture_layers,captures,packet_details,packets,schema_migrations"; got != want {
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
	for table, want := range map[string]int{"captures": 1, "schema_migrations": 2} {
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
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&applied); err != nil || applied != 2 {
		t.Fatalf("schema_migrations count = %d, %v; want 2", applied, err)
	}
	page, err := s.ListPackets(ctx, 1, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("ListPackets after upgrade = %+v, %v; want the old packet", page, err)
	}
	p := page.Items[0]
	if p.Info != "old" || p.TCPFlags != 0 || p.TCPAnomalies != 0 || p.PayloadLen != 0 || p.Malformed || p.ChecksumBad || p.Service != "" {
		t.Errorf("packet after upgrade = %+v", p)
	}
	if _, err := s.db.ExecContext(ctx, `SELECT COUNT(*) FROM capture_layers`); err != nil {
		t.Errorf("capture_layers missing after upgrade: %v", err)
	}
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/model/ ./internal/store/`

Expected: 编译失败，`model` 缺少 `TCPFlagSYN`/`TCPAnomalyRetransmission`/`VendorForMAC`/`TTLOSGuess` 等；`Packet` 缺少新字段。

- [ ] **Step 3: 实现迁移、模型与存储列**

`internal/store/migrations/002_facts.sql`（完整文件）：

```sql
ALTER TABLE packets ADD COLUMN tcp_flags    INTEGER NOT NULL DEFAULT 0;
ALTER TABLE packets ADD COLUMN tcp_anomalies INTEGER NOT NULL DEFAULT 0;
ALTER TABLE packets ADD COLUMN payload_len  INTEGER NOT NULL DEFAULT 0;
ALTER TABLE packets ADD COLUMN malformed    INTEGER NOT NULL DEFAULT 0;
ALTER TABLE packets ADD COLUMN checksum_bad INTEGER NOT NULL DEFAULT 0;
ALTER TABLE packets ADD COLUMN service      TEXT    NOT NULL DEFAULT '';

CREATE TABLE capture_layers (
  capture_id INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  parent     TEXT    NOT NULL DEFAULT '',
  layer      TEXT    NOT NULL,
  packets    INTEGER NOT NULL DEFAULT 0,
  bytes      INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (capture_id, parent, layer)
) WITHOUT ROWID;

CREATE TABLE capture_hosts (
  capture_id  INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  ip          TEXT    NOT NULL,
  packets     INTEGER NOT NULL DEFAULT 0,
  bytes       INTEGER NOT NULL DEFAULT 0,
  packets_tx  INTEGER NOT NULL DEFAULT 0,
  bytes_tx    INTEGER NOT NULL DEFAULT 0,
  packets_rx  INTEGER NOT NULL DEFAULT 0,
  bytes_rx    INTEGER NOT NULL DEFAULT 0,
  ttl         INTEGER NOT NULL DEFAULT 0,
  first_ts_ns INTEGER NOT NULL DEFAULT 0,
  last_ts_ns  INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (capture_id, ip)
) WITHOUT ROWID;

CREATE TABLE capture_host_macs (
  capture_id INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  ip         TEXT    NOT NULL,
  mac        TEXT    NOT NULL,
  packets    INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (capture_id, ip, mac)
) WITHOUT ROWID;

CREATE TABLE capture_host_ports (
  capture_id INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  ip         TEXT    NOT NULL,
  transport  TEXT    NOT NULL,
  port       INTEGER NOT NULL,
  packets    INTEGER NOT NULL DEFAULT 0,
  bytes      INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (capture_id, ip, transport, port)
) WITHOUT ROWID;

CREATE TABLE capture_arp (
  capture_id  INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  ip          TEXT    NOT NULL,
  mac         TEXT    NOT NULL,
  packets     INTEGER NOT NULL DEFAULT 0,
  first_ts_ns INTEGER NOT NULL DEFAULT 0,
  last_ts_ns  INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (capture_id, ip, mac)
) WITHOUT ROWID;

CREATE TABLE capture_dhcp (
  capture_id INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  seq        INTEGER NOT NULL,
  ts_ns      INTEGER NOT NULL,
  kind       TEXT    NOT NULL DEFAULT '',
  mac        TEXT    NOT NULL DEFAULT '',
  hostname   TEXT    NOT NULL DEFAULT '',
  ip         TEXT    NOT NULL DEFAULT '',
  vendor     TEXT    NOT NULL DEFAULT '',
  PRIMARY KEY (capture_id, seq)
) WITHOUT ROWID;
```

`internal/model/facts.go`（完整文件）：

```go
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
	Layers    []LayerDelta
	Hosts     []HostDelta
	HostMACs  []HostMACDelta
	HostPorts []HostPortDelta
	ARP       []ARPDelta
	DHCP      []DHCPEvent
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
```

`internal/model/oui.go`（完整文件）：

```go
package model

import "strings"

var ouiVendors = map[string]string{
	"00:03:ff": "Microsoft",
	"00:05:69": "VMware",
	"00:0c:29": "VMware",
	"00:0d:3a": "Microsoft",
	"00:11:22": "Cimsys",
	"00:15:5d": "Microsoft (Hyper-V)",
	"00:16:3e": "Xen",
	"00:17:fa": "Microsoft",
	"00:1a:2b": "Ayecom Technology",
	"00:1b:21": "Intel",
	"00:1c:42": "Parallels",
	"00:1d:d8": "Microsoft",
	"00:1e:67": "Intel",
	"00:1e:c9": "Dell",
	"00:25:90": "Supermicro",
	"00:50:56": "VMware",
	"08:00:27": "Oracle VirtualBox",
	"3c:5a:b4": "Google",
	"52:54:00": "QEMU",
	"b8:27:eb": "Raspberry Pi Foundation",
	"dc:a6:32": "Raspberry Pi Trading",
	"e4:5f:01": "Raspberry Pi Trading",
	"f4:f5:d8": "Google",
	"f8:ff:c2": "Apple",
}

// VendorForMAC returns the vendor name of the OUI prefix of a colon-separated MAC, or "" when it is unknown.
func VendorForMAC(mac string) string {
	prefix := strings.ToLower(mac)
	if len(prefix) < 8 {
		return ""
	}
	return ouiVendors[prefix[:8]]
}

// TTLOSGuess returns a heuristic operating-system family from an observed initial TTL, or "" when ttl is unknown.
func TTLOSGuess(ttl int) string {
	switch {
	case ttl <= 0:
		return ""
	case ttl > 128:
		return "Network device"
	case ttl > 64:
		return "Windows"
	default:
		return "Linux/Unix/Android/iOS"
	}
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
```

`internal/model/packet.go`（整文件替换）：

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

import "encoding/json"

type Packet struct {
	ID           int64    `json:"id"`
	CaptureID    int64    `json:"capture_id"`
	Seq          int64    `json:"seq"`
	Timestamp    NanoTime `json:"timestamp"`
	TSNs         Int64    `json:"ts_ns"`
	CapLen       int64    `json:"cap_len"`
	WireLen      int64    `json:"wire_len"`
	Src          string   `json:"src"`
	Dst          string   `json:"dst"`
	SrcMAC       string   `json:"src_mac"`
	DstMAC       string   `json:"dst_mac"`
	SrcIP        string   `json:"src_ip"`
	DstIP        string   `json:"dst_ip"`
	SrcPort      *uint16  `json:"src_port"`
	DstPort      *uint16  `json:"dst_port"`
	Network      string   `json:"network"`
	Transport    string   `json:"transport"`
	Protocol     string   `json:"protocol"`
	Info         string   `json:"info"`
	Layers       []string `json:"layers"`
	TCPFlags     uint16   `json:"tcp_flags"`
	TCPAnomalies uint8    `json:"tcp_anomalies"`
	PayloadLen   int64    `json:"payload_len"`
	Malformed    bool     `json:"malformed"`
	ChecksumBad  bool     `json:"checksum_bad"`
	Service      string   `json:"service"`
}

// Node is one line of the protocol tree. Offset and Length locate its bytes within the packet; Length is 0 when it maps to no bytes.
type Node struct {
	Name     string  `json:"name"`
	Abbr     string  `json:"abbr,omitempty"`
	Show     string  `json:"show,omitempty"`
	Field    string  `json:"field,omitempty"`
	Value    string  `json:"value,omitempty"`
	Offset   int     `json:"offset"`
	Length   int     `json:"length"`
	Children []*Node `json:"children,omitempty"`
}

// PacketWithDetail is a Packet with the columns stored in packet_details.
type PacketWithDetail struct {
	Packet
	Tree      json.RawMessage `json:"tree"`
	RawHex    string          `json:"raw_hex"`
	RawBase64 string          `json:"raw_base64"`
}
```

`internal/store/packets.go`（整文件替换）：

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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

const packetColumns = `id, capture_id, seq, ts_ns, cap_len, wire_len, src, dst, src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port,
	network, transport, protocol, info, layers, tcp_flags, tcp_anomalies, payload_len, malformed, checksum_bad, service`

// PacketRow is one packet together with its detail columns, ready to be inserted.
type PacketRow struct {
	Packet model.Packet
	Tree   []byte
	Raw    []byte
}

// CaptureProgress holds the ingest counters written to the capture row after a batch.
type CaptureProgress struct {
	BytesRead   int64
	PacketCount int64
	TotalBytes  int64
	FirstTSNs   *int64
	LastTSNs    *int64
	Protocols   []model.ProtocolStat
}

// InsertPackets stores rows in one transaction. When progress is non-nil, the counters are written in the same transaction.
func (s *Store) InsertPackets(ctx context.Context, captureID int64, rows []PacketRow, progress *CaptureProgress) error {
	if len(rows) == 0 && progress == nil {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin insert packets for capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := s.insertPacketRows(ctx, tx, captureID, rows); err != nil {
		return err
	}
	if progress != nil {
		if err := writeProgress(ctx, tx, captureID, *progress); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit packets for capture %d: %w", captureID, err)
	}
	return nil
}

func (s *Store) insertPacketRows(ctx context.Context, tx *sql.Tx, captureID int64, rows []PacketRow) error {
	if len(rows) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO packets (capture_id, seq, ts_ns, cap_len, wire_len, src, dst, src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port,
		network, transport, protocol, info, layers, tcp_flags, tcp_anomalies, payload_len, malformed, checksum_bad, service)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare packet insert: %w", err)
	}
	defer stmt.Close()
	details, err := tx.PrepareContext(ctx, `INSERT INTO packet_details (packet_id, tree, raw) VALUES (?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare packet_details insert: %w", err)
	}
	defer details.Close()
	for _, row := range rows {
		p := row.Packet
		layers := []byte("[]")
		if p.Layers != nil {
			if layers, err = json.Marshal(p.Layers); err != nil {
				return fmt.Errorf("encode layers of packet %d: %w", p.Seq, err)
			}
		}
		res, err := stmt.ExecContext(ctx, captureID, p.Seq, int64(p.TSNs), p.CapLen, p.WireLen, p.Src, p.Dst, p.SrcMAC, p.DstMAC,
			p.SrcIP, p.DstIP, p.SrcPort, p.DstPort, p.Network, p.Transport, p.Protocol, p.Info, string(layers),
			p.TCPFlags, p.TCPAnomalies, p.PayloadLen, boolInt(p.Malformed), boolInt(p.ChecksumBad), p.Service)
		if err != nil {
			return fmt.Errorf("insert packet %d of capture %d: %w", p.Seq, captureID, err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			return fmt.Errorf("insert packet %d of capture %d: %w", p.Seq, captureID, err)
		}
		if _, err := details.ExecContext(ctx, id, row.Tree, row.Raw); err != nil {
			return fmt.Errorf("insert detail of packet %d in capture %d: %w", p.Seq, captureID, err)
		}
	}
	return nil
}

func writeProgress(ctx context.Context, tx *sql.Tx, captureID int64, p CaptureProgress) error {
	protocols := p.Protocols
	if protocols == nil {
		protocols = []model.ProtocolStat{}
	}
	stats, err := json.Marshal(protocols)
	if err != nil {
		return fmt.Errorf("encode protocol stats of capture %d: %w", captureID, err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE captures SET bytes_read = ?, packet_count = ?, total_bytes = ?, first_ts_ns = ?, last_ts_ns = ?, protocol_stats = ?
		WHERE id = ?`, p.BytesRead, p.PacketCount, p.TotalBytes, p.FirstTSNs, p.LastTSNs, string(stats), captureID); err != nil {
		return fmt.Errorf("update progress of capture %d: %w", captureID, err)
	}
	return nil
}

// ListPackets returns one page of a capture's packets in seq order. The count and the page come from one read snapshot.
func (s *Store) ListPackets(ctx context.Context, captureID int64, f model.PacketFilter) (model.Page[model.Packet], error) {
	page := model.Page[model.Packet]{Page: f.Page, PageSize: f.PageSize, Items: make([]model.Packet, 0, f.PageSize)}
	if err := s.captureExists(ctx, captureID); err != nil {
		return page, err
	}
	where, args := packetWhere(f)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return page, fmt.Errorf("begin read for packets of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM packets WHERE capture_id = ?`+where, prepend(captureID, args)...).Scan(&page.Total); err != nil {
		return page, fmt.Errorf("count packets of capture %d: %w", captureID, err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+packetColumns+` FROM packets WHERE capture_id = ?`+where+` ORDER BY seq LIMIT ? OFFSET ?`,
		append(prepend(captureID, args), f.PageSize, (f.Page-1)*f.PageSize)...)
	if err != nil {
		return page, fmt.Errorf("query packets of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		d, err := scanPacket(rows, false)
		if err != nil {
			return page, err
		}
		page.Items = append(page.Items, d.Packet)
	}
	if err := rows.Err(); err != nil {
		return page, fmt.Errorf("query packets of capture %d: %w", captureID, err)
	}
	return page, nil
}

// GetPacket returns a packet with its protocol tree and raw bytes.
func (s *Store) GetPacket(ctx context.Context, id int64) (*model.PacketWithDetail, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+packetColumns+`, packet_details.tree, packet_details.raw
		FROM packets JOIN packet_details ON packet_details.packet_id = packets.id WHERE packets.id = ?`, id)
	d, err := scanPacket(row, true)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("packet %d: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("query packet %d: %w", id, err)
	}
	return d, nil
}

func (s *Store) captureExists(ctx context.Context, id int64) error {
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM captures WHERE id = ?`, id).Scan(&one)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("capture %d: %w", id, ErrNotFound)
	case err != nil:
		return fmt.Errorf("query capture %d: %w", id, err)
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func prepend(v any, args []any) []any {
	return append([]any{v}, args...)
}

func packetWhere(f model.PacketFilter) (string, []any) {
	var conds []string
	var args []any
	if len(f.Protocols) > 0 {
		marks := strings.TrimSuffix(strings.Repeat("?, ", len(f.Protocols)), ", ")
		conds = append(conds, `protocol COLLATE NOCASE IN (`+marks+`)`)
		for _, p := range f.Protocols {
			args = append(args, p)
		}
	}
	if f.IP != "" {
		conds = append(conds, `(src_ip = ? OR dst_ip = ?)`)
		args = append(args, f.IP, f.IP)
	}
	if f.SrcIP != "" {
		conds = append(conds, `src_ip = ?`)
		args = append(args, f.SrcIP)
	}
	if f.DstIP != "" {
		conds = append(conds, `dst_ip = ?`)
		args = append(args, f.DstIP)
	}
	if f.Port != nil {
		conds = append(conds, `(src_port = ? OR dst_port = ?)`)
		args = append(args, *f.Port, *f.Port)
	}
	if f.SrcPort != nil {
		conds = append(conds, `src_port = ?`)
		args = append(args, *f.SrcPort)
	}
	if f.DstPort != nil {
		conds = append(conds, `dst_port = ?`)
		args = append(args, *f.DstPort)
	}
	if f.Q != "" {
		conds = append(conds, `(info LIKE ? ESCAPE '\' OR src LIKE ? ESCAPE '\' OR dst LIKE ? ESCAPE '\')`)
		pattern := "%" + escapeLike(f.Q) + "%"
		args = append(args, pattern, pattern, pattern)
	}
	if f.FromTSNs != nil {
		conds = append(conds, `ts_ns >= ?`)
		args = append(args, *f.FromTSNs)
	}
	if f.ToTSNs != nil {
		conds = append(conds, `ts_ns <= ?`)
		args = append(args, *f.ToTSNs)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " AND " + strings.Join(conds, " AND "), args
}

func scanPacket(row rowScanner, withDetail bool) (*model.PacketWithDetail, error) {
	var (
		d            model.PacketWithDetail
		ns           int64
		tcpFlags     uint16
		tcpAnomalies uint8
		payloadLen   int64
		malformed    int
		checksumBad  int
		layers       string
		tree         []byte
		raw          []byte
	)
	dests := []any{&d.ID, &d.CaptureID, &d.Seq, &ns, &d.CapLen, &d.WireLen, &d.Src, &d.Dst, &d.SrcMAC, &d.DstMAC, &d.SrcIP, &d.DstIP,
		&d.SrcPort, &d.DstPort, &d.Network, &d.Transport, &d.Protocol, &d.Info, &layers,
		&tcpFlags, &tcpAnomalies, &payloadLen, &malformed, &checksumBad, &d.Service}
	if withDetail {
		dests = append(dests, &tree, &raw)
	}
	if err := row.Scan(dests...); err != nil {
		return nil, fmt.Errorf("scan packet: %w", err)
	}
	d.TSNs = model.Int64(ns)
	d.Timestamp = model.NewNanoTime(time.Unix(0, ns).UTC())
	d.TCPFlags = tcpFlags
	d.TCPAnomalies = tcpAnomalies
	d.PayloadLen = payloadLen
	d.Malformed = malformed != 0
	d.ChecksumBad = checksumBad != 0
	if err := json.Unmarshal([]byte(layers), &d.Layers); err != nil {
		return nil, fmt.Errorf("decode layers of packet %d: %w", d.ID, err)
	}
	if d.Layers == nil {
		d.Layers = []string{}
	}
	if withDetail {
		d.Tree = json.RawMessage(tree)
		d.RawHex = hex.EncodeToString(raw)
		d.RawBase64 = base64.StdEncoding.EncodeToString(raw)
	}
	return &d, nil
}
```

`internal/store/ingest.go`（整文件替换）：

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
	for _, table := range []string{"packets", "capture_layers", "capture_hosts", "capture_host_macs", "capture_host_ports", "capture_arp", "capture_dhcp"} {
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

- [ ] **Step 4: 运行测试与静态检查**

Run: `gofmt -l . && go vet ./... && go test ./internal/model/ ./internal/store/`

Expected: `gofmt` 与 `vet` 无输出；两个包测试全部 PASS（含新迁移升级测试）。

Run: `go test ./...`

Expected: 全仓库 PASS。

- [ ] **Step 5: 提交**

```bash
git add internal/store/migrations/002_facts.sql internal/model/facts.go internal/model/oui.go internal/model/facts_test.go internal/store/packet_facts_test.go internal/model/packet.go internal/model/model_test.go internal/store/packets.go internal/store/ingest.go internal/store/store_test.go
git commit -m "feat: add the analysis facts schema and packet fact columns"
```

---

### Task 2: 解码静态事实

**Files:**
- Create: `internal/decode/facts.go`
- Create: `internal/decode/facts_test.go`
- Replace: `internal/decode/decode.go`

**Interfaces:**
- Consumes: `model.Packet` 的新字段与常量（任务 1）；既有 `prototree.ApplicationLayers`、`prototree.Abbr`、`prototree.IsData`、`prototree.Build`。
- Produces: `decode.Result` 新增 `Layers []LayerSpan`、`TTL int`、`TCP *TCPDetail`、`DHCP *DHCPDetail`；类型 `LayerSpan{Name string; Bytes int}`、`TCPDetail{Seq, Ack, Window uint32; Flags uint16; PayloadLen int}`、`DHCPDetail{Kind, MAC, Hostname, IP, Vendor string}`；`decode.Packet` 填充 `Packet` 的 `TCPFlags`、`PayloadLen`、`Malformed`、`ChecksumBad`、`Service` 及上述 `Result` 临时事实；解码 panic 走 `Undecoded` 时 `Malformed=true`。规则见 spec 17.1.2。

- [ ] **Step 1: 写失败的测试**

`internal/decode/facts_test.go`（完整文件）：

```go
package decode

import (
	"net"
	"reflect"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func buildSigned(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	var netLayer gopacket.NetworkLayer
	for _, l := range ls {
		if n, ok := l.(gopacket.NetworkLayer); ok {
			netLayer = n
		}
		if c, ok := l.(interface {
			SetNetworkLayerForChecksum(gopacket.NetworkLayer) error
		}); ok {
			if netLayer == nil {
				t.Fatalf("layer %T before its network layer", l)
			}
			if err := c.SetNetworkLayerForChecksum(netLayer); err != nil {
				t.Fatalf("SetNetworkLayerForChecksum: %v", err)
			}
		}
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		t.Fatalf("SerializeLayers: %v", err)
	}
	return buf.Bytes()
}

func TestStaticPacketFacts(t *testing.T) {
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	hello := testpackets.TLSClientHello()
	dns := testpackets.DNSQuery(0x1234, "example.com")

	tcp := func(sport, dport uint16) *layers.TCP {
		v := testpackets.TCP(sport, dport)
		v.PSH, v.ACK = true, true
		v.Seq, v.Ack = 1000, 2000
		return v
	}
	cases := []struct {
		name       string
		data       []byte
		service    string
		payloadLen int64
		flags      uint16
		spans      []string
		lastBytes  int
	}{
		{
			"HTTP request on port 80",
			buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp(40000, 80), gopacket.Payload(request)),
			"http", int64(len(request)), model.TCPFlagPSH | model.TCPFlagACK, []string{"eth", "ipv4", "tcp", "http"}, len(request),
		},
		{
			"TLS on port 443",
			buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp(40000, 443), gopacket.Payload(hello)),
			"tls", int64(len(hello)), model.TCPFlagPSH | model.TCPFlagACK, []string{"eth", "ipv4", "tcp", "tls"}, len(hello),
		},
		{
			"DNS over UDP",
			buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 53), gopacket.Payload(dns)),
			"dns", int64(len(dns)), 0, []string{"eth", "ipv4", "udp", "dns"}, len(dns),
		},
		{
			"mDNS over UDP",
			buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 5353), gopacket.Payload(dns)),
			"mdns", int64(len(dns)), 0, []string{"eth", "ipv4", "udp", "mdns"}, len(dns),
		},
		{
			"telnet on port 23",
			buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp(40000, 23), gopacket.Payload([]byte("login:"))),
			"telnet", 6, model.TCPFlagPSH | model.TCPFlagACK, []string{"eth", "ipv4", "tcp", "telnet"}, 6,
		},
		{
			"http on port 8080 is a proxy service",
			buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp(40000, 8080), gopacket.Payload(request)),
			"http-proxy", int64(len(request)), model.TCPFlagPSH | model.TCPFlagACK, []string{"eth", "ipv4", "tcp", "http-proxy"}, len(request),
		},
		{
			"unknown UDP port",
			buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi!"))),
			"", 3, 0, []string{"eth", "ipv4", "udp", "data"}, 3,
		},
	}
	for _, tc := range cases {
		res := decodeFrame(t, tc.data, layers.LinkTypeEthernet)
		p := res.Packet
		if p.Service != tc.service || p.PayloadLen != tc.payloadLen || p.TCPFlags != tc.flags {
			t.Errorf("%s: service=%q payload_len=%d tcp_flags=%d; want %q %d %d",
				tc.name, p.Service, p.PayloadLen, p.TCPFlags, tc.service, tc.payloadLen, tc.flags)
		}
		var names []string
		for _, span := range res.Layers {
			names = append(names, span.Name)
		}
		if !reflect.DeepEqual(names, tc.spans) {
			t.Errorf("%s: layer spans = %v, want %v", tc.name, names, tc.spans)
		}
		if len(res.Layers) == 0 || res.Layers[0].Bytes != len(tc.data) || res.Layers[len(res.Layers)-1].Bytes != tc.lastBytes {
			t.Errorf("%s: layer bytes = %+v, want first=%d last=%d", tc.name, res.Layers, len(tc.data), tc.lastBytes)
		}
		if p.Malformed || p.ChecksumBad {
			t.Errorf("%s: malformed=%v checksum_bad=%v; want false false", tc.name, p.Malformed, p.ChecksumBad)
		}
	}
}

func TestTCPDetail(t *testing.T) {
	tcp := testpackets.TCP(40000, 80)
	tcp.SYN, tcp.ACK, tcp.Window, tcp.Seq, tcp.Ack = true, true, 4096, 1000, 2000
	data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp, gopacket.Payload([]byte("hello")))
	res := decodeFrame(t, data, layers.LinkTypeEthernet)
	if res.TCP == nil {
		t.Fatal("TCP detail is nil")
	}
	want := TCPDetail{Seq: 1000, Ack: 2000, Window: 4096, Flags: model.TCPFlagSYN | model.TCPFlagACK, PayloadLen: 5}
	if *res.TCP != want {
		t.Errorf("TCP detail = %+v, want %+v", *res.TCP, want)
	}
	if res.TTL != 64 {
		t.Errorf("TTL = %d, want 64", res.TTL)
	}

	udp := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi!")))
	if got := decodeFrame(t, udp, layers.LinkTypeEthernet).TCP; got != nil {
		t.Errorf("UDP packet has TCP detail %+v", got)
	}
}

func TestDHCPDetail(t *testing.T) {
	clientMAC, err := net.ParseMAC(testpackets.SrcMAC)
	if err != nil {
		t.Fatal(err)
	}
	discover := &layers.DHCPv4{
		Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 0x3903f326,
		ClientHWAddr: clientMAC,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeDiscover)}),
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte("alice-laptop")),
			layers.NewDHCPOption(layers.DHCPOptClassID, []byte("MSFT 5.0")),
		},
	}
	data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(68, 67), discover)
	res := decodeFrame(t, data, layers.LinkTypeEthernet)
	if res.Packet.Service != "dhcp" {
		t.Errorf("service = %q, want dhcp", res.Packet.Service)
	}
	if res.DHCP == nil {
		t.Fatal("DHCP detail is nil")
	}
	want := DHCPDetail{Kind: "Discover", MAC: testpackets.SrcMAC, Hostname: "alice-laptop", Vendor: "MSFT 5.0"}
	if *res.DHCP != want {
		t.Errorf("DHCP detail = %+v, want %+v", *res.DHCP, want)
	}

	ack := &layers.DHCPv4{
		Operation: layers.DHCPOpReply, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 0x3903f326,
		YourClientIP: net.IPv4(192, 168, 1, 42).To4(),
		ClientHWAddr: clientMAC,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeAck)}),
		},
	}
	data = testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(67, 68), ack)
	res = decodeFrame(t, data, layers.LinkTypeEthernet)
	if res.DHCP == nil || res.DHCP.Kind != "Ack" || res.DHCP.IP != "192.168.1.42" || res.DHCP.Hostname != "" || res.DHCP.Vendor != "" {
		t.Errorf("DHCP ACK detail = %+v", res.DHCP)
	}
}

func TestMalformedFlag(t *testing.T) {
	data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), gopacket.Payload(make([]byte, 6)))
	res := decodeFrame(t, data, layers.LinkTypeEthernet)
	if !res.Packet.Malformed {
		t.Errorf("truncated TCP header: malformed = false, want true")
	}
}

func TestChecksumBad(t *testing.T) {
	validTCP := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 80), gopacket.Payload([]byte("hello")))
	validUDP := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 53), gopacket.Payload([]byte("query")))
	validICMP := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolICMPv4), &layers.ICMPv4{TypeCode: 8 << 8, Id: 1, Seq: 1}, gopacket.Payload([]byte("ping")))
	validICMP6 := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6), &layers.ICMPv6{TypeCode: 128 << 8}, gopacket.Payload([]byte{0, 1, 0, 2, 0xaa}))

	cases := []struct {
		name string
		data []byte
		bad  bool
	}{
		{"valid TCP", validTCP, false},
		{"valid UDP", validUDP, false},
		{"valid ICMPv4", validICMP, false},
		{"valid ICMPv6", validICMP6, false},
	}
	for _, tc := range cases {
		res := decodeFrame(t, tc.data, layers.LinkTypeEthernet)
		if res.Packet.ChecksumBad != tc.bad {
			t.Errorf("%s: checksum_bad = %v, want %v", tc.name, res.Packet.ChecksumBad, tc.bad)
		}
	}
	if validTCP[14+20+16] == 0 {
		t.Fatal("TCP checksum byte is unexpectedly 0")
	}
	corrupt := func(data []byte, at int) []byte {
		out := append([]byte(nil), data...)
		out[at] ^= 0x01
		return out
	}
	badCases := []struct {
		name string
		data []byte
	}{
		{"corrupt IPv4 header checksum", corrupt(validTCP, 14+10)},
		{"corrupt TCP checksum", corrupt(validTCP, 14+20+16)},
		{"corrupt UDP checksum", corrupt(validUDP, 14+20+6)},
		{"corrupt ICMPv4 checksum", corrupt(validICMP, 14+20+2)},
		{"corrupt ICMPv6 checksum", corrupt(validICMP6, 14+40+2)},
	}
	for _, tc := range badCases {
		res := decodeFrame(t, tc.data, layers.LinkTypeEthernet)
		if !res.Packet.ChecksumBad {
			t.Errorf("%s: checksum_bad = false, want true", tc.name)
		}
	}

	truncated := Packet(validTCP, layers.LinkTypeEthernet, model.Frame{Seq: 1, Timestamp: captured, CapLen: len(validTCP) - 1, WireLen: len(validTCP)})
	if truncated.Packet.ChecksumBad {
		t.Errorf("truncated capture should not be marked checksum_bad")
	}
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/decode/`

Expected: 编译失败，`Result` 没有 `Layers`/`TCP`/`DHCP`/`TTL` 字段，`TCPDetail`/`LayerSpan`/`DHCPDetail` 未定义。

- [ ] **Step 3: 实现解码静态事实**

`internal/decode/facts.go`（完整文件）：

```go
package decode

import (
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/prototree"
)

// LayerSpan is one protocol layer of a packet with the number of bytes from its start to the end of the frame.
type LayerSpan struct {
	Name  string
	Bytes int
}

// TCPDetail is the stateful-analysis input of the outermost TCP segment of a packet.
type TCPDetail struct {
	Seq        uint32
	Ack        uint32
	Window     uint32
	Flags      uint16
	PayloadLen int
}

// DHCPDetail is one decoded DHCPv4 message.
type DHCPDetail struct {
	Kind     string
	MAC      string
	Hostname string
	IP       string
	Vendor   string
}

var serviceLayers = map[gopacket.LayerType]string{
	layers.LayerTypeDNS:             "dns",
	prototree.LayerTypeMDNS:         "mdns",
	prototree.LayerTypeHTTPRequest:  "http",
	prototree.LayerTypeHTTPResponse: "http",
	layers.LayerTypeTLS:             "tls",
	layers.LayerTypeDHCPv4:          "dhcp",
	layers.LayerTypeDHCPv6:          "dhcpv6",
	layers.LayerTypeNTP:             "ntp",
	layers.LayerTypeSIP:             "sip",
}

var servicePorts = map[uint16]string{
	20:   "ftp-data",
	21:   "ftp",
	22:   "ssh",
	23:   "telnet",
	25:   "smtp",
	53:   "dns",
	67:   "dhcp",
	68:   "dhcp",
	69:   "tftp",
	80:   "http",
	110:  "pop3",
	123:  "ntp",
	137:  "smb",
	138:  "smb",
	139:  "smb",
	143:  "imap",
	161:  "snmp",
	162:  "snmp",
	443:  "tls",
	445:  "smb",
	514:  "syslog",
	853:  "dot",
	1900: "ssdp",
	2049: "nfs",
	3306: "mysql",
	5353: "mdns",
	5432: "postgresql",
	6379: "redis",
	8080: "http-proxy",
	8443: "tls",
}

func serviceOf(ls []gopacket.Layer, transport string, srcPort, dstPort *uint16) string {
	for _, l := range ls {
		if service, ok := serviceLayers[l.LayerType()]; ok {
			return service
		}
	}
	if transport != "TCP" && transport != "UDP" {
		return ""
	}
	if dstPort != nil {
		if service, ok := servicePorts[*dstPort]; ok {
			return service
		}
	}
	if srcPort != nil {
		if service, ok := servicePorts[*srcPort]; ok {
			return service
		}
	}
	return ""
}

func ttlOf(ls []gopacket.Layer) int {
	for _, l := range ls {
		switch v := l.(type) {
		case *layers.IPv4:
			return int(v.TTL)
		case *layers.IPv6:
			return int(v.HopLimit)
		}
	}
	return 0
}

func tcpDetailOf(ls []gopacket.Layer) *TCPDetail {
	for _, l := range ls {
		v, ok := l.(*layers.TCP)
		if !ok {
			continue
		}
		if len(v.LayerContents()) < 20 {
			return nil
		}
		var flags uint16
		for _, f := range []struct {
			set bool
			bit uint16
		}{
			{v.FIN, model.TCPFlagFIN}, {v.SYN, model.TCPFlagSYN}, {v.RST, model.TCPFlagRST},
			{v.PSH, model.TCPFlagPSH}, {v.ACK, model.TCPFlagACK}, {v.URG, model.TCPFlagURG},
			{v.ECE, model.TCPFlagECE}, {v.CWR, model.TCPFlagCWR}, {v.NS, model.TCPFlagNS},
		} {
			if f.set {
				flags |= f.bit
			}
		}
		return &TCPDetail{Seq: v.Seq, Ack: v.Ack, Window: uint32(v.Window), Flags: flags, PayloadLen: len(v.LayerPayload())}
	}
	return nil
}

func payloadLenOf(ls []gopacket.Layer) int64 {
	for _, l := range ls {
		switch v := l.(type) {
		case *layers.TCP:
			if len(v.LayerContents()) < 20 {
				return 0
			}
			return int64(len(v.LayerPayload()))
		case *layers.UDP:
			if len(v.LayerContents()) < 8 {
				return 0
			}
			return int64(len(v.LayerPayload()))
		}
	}
	return 0
}

func treeMalformed(n *model.Node) bool {
	if n == nil {
		return false
	}
	if n.Name == "Malformed Packet" || strings.HasPrefix(n.Name, "[Malformed") {
		return true
	}
	for _, child := range n.Children {
		if treeMalformed(child) {
			return true
		}
	}
	return false
}

func layerSpans(ls []gopacket.Layer, service string) []LayerSpan {
	spans := make([]LayerSpan, 0, len(ls))
	for _, l := range ls {
		name := prototree.Abbr(l.LayerType())
		if prototree.IsData(l.LayerType()) && service != "" {
			name = service
		}
		spans = append(spans, LayerSpan{Name: name, Bytes: len(l.LayerContents()) + len(l.LayerPayload())})
	}
	return spans
}

func dhcpDetailOf(ls []gopacket.Layer) *DHCPDetail {
	for _, l := range ls {
		v, ok := l.(*layers.DHCPv4)
		if !ok {
			continue
		}
		detail := &DHCPDetail{MAC: v.ClientHWAddr.String()}
		if mt := dhcpOption(v.Options, layers.DHCPOptMessageType); len(mt) == 1 {
			detail.Kind = layers.DHCPMsgType(mt[0]).String()
		} else {
			detail.Kind = v.Operation.String()
		}
		if h := dhcpOption(v.Options, layers.DHCPOptHostname); len(h) > 0 {
			detail.Hostname = strings.TrimSpace(strings.TrimRight(string(h), "\x00"))
		}
		if v.YourClientIP != nil && !v.YourClientIP.IsUnspecified() {
			detail.IP = v.YourClientIP.String()
		}
		if c := dhcpOption(v.Options, layers.DHCPOptClassID); len(c) > 0 {
			detail.Vendor = strings.TrimSpace(strings.TrimRight(string(c), "\x00"))
		}
		return detail
	}
	return nil
}

func dhcpOption(opts layers.DHCPOptions, typ layers.DHCPOpt) []byte {
	for _, o := range opts {
		if o.Type == typ {
			return o.Data
		}
	}
	return nil
}

func checksumBad(ls []gopacket.Layer, frame model.Frame) bool {
	if frame.WireLen > frame.CapLen {
		return false
	}
	var netLayer gopacket.NetworkLayer
	fragmented := false
	for _, l := range ls {
		switch v := l.(type) {
		case *layers.IPv4:
			netLayer = v
			fragmented = v.Flags&layers.IPv4MoreFragments != 0 || v.FragOffset != 0
			if len(v.Contents) < int(v.IHL)*4 {
				continue
			}
			if err, res := v.VerifyChecksum(); err == nil && !res.Valid {
				return true
			}
		case *layers.IPv6:
			netLayer = v
			fragmented = false
		case *layers.IPv6Fragment:
			fragmented = true
		case *layers.TCP:
			if fragmented || netLayer == nil {
				continue
			}
			if err := v.SetNetworkLayerForChecksum(netLayer); err != nil {
				continue
			}
			if err, res := v.VerifyChecksum(); err == nil && !res.Valid {
				return true
			}
		case *layers.UDP:
			if fragmented || netLayer == nil {
				continue
			}
			if err := v.SetNetworkLayerForChecksum(netLayer); err != nil {
				continue
			}
			if err, res := v.VerifyChecksum(); err == nil && !res.Valid {
				return true
			}
		case *layers.ICMPv4:
			if err, res := v.VerifyChecksum(); err == nil && !res.Valid {
				return true
			}
		case *layers.ICMPv6:
			if netLayer == nil {
				continue
			}
			if err := v.SetNetworkLayerForChecksum(netLayer); err != nil {
				continue
			}
			if err, res := v.VerifyChecksum(); err == nil && !res.Valid {
				return true
			}
		}
	}
	return false
}
```

`internal/decode/decode.go`（整文件替换）：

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

package decode

import (
	"fmt"
	"net"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/prototree"
)

// unknownLinkType is how gopacket names link types it has no decoder for.
const unknownLinkType = "UnknownLinkType"

// Result is everything the ingest pipeline stores for one packet, plus the facts the stateful analyzer reads.
type Result struct {
	Packet model.Packet
	Tree   *model.Node
	Layers []LayerSpan
	TTL    int
	TCP    *TCPDetail
	DHCP   *DHCPDetail
}

// options decodes in place and follows TCP payloads into the application layer, as gopacket already does for UDP.
var options = gopacket.DecodeOptions{NoCopy: true, DecodeStreamsAsDatagrams: true}

// newPacket decodes a frame. Tests replace it to simulate a failing decoder.
var newPacket = gopacket.NewPacket

// Packet decodes one captured frame. It never fails: an undecodable frame still yields a result with a "Malformed Packet" node.
func Packet(data []byte, linkType layers.LinkType, frame model.Frame) (res Result) {
	defer func() {
		if v := recover(); v != nil {
			res = malformed(data, frame, fmt.Sprint(v))
		}
	}()
	if linkType.String() == unknownLinkType {
		name := LinkTypeName(linkType)
		res = newResult(frame)
		res.Packet.Protocol, res.Packet.Info = name, name
		res.Tree = prototree.Unknown(data, frame, name)
		return res
	}

	ls := prototree.ApplicationLayers(newPacket(data, linkType, options).Layers())
	s := newSummary(ls)
	res = newResult(frame)
	pkt := &res.Packet
	pkt.SrcMAC, pkt.DstMAC = s.srcMAC, s.dstMAC
	pkt.SrcIP, pkt.DstIP = s.srcIP, s.dstIP
	pkt.SrcPort, pkt.DstPort = s.srcPort, s.dstPort
	pkt.Network, pkt.Transport = s.network, s.transport
	pkt.Src, pkt.Dst = firstOf(s.srcIP, s.srcMAC), firstOf(s.dstIP, s.dstMAC)
	pkt.Layers = layerAbbrs(ls)
	pkt.Protocol = protocolOf(ls, LinkTypeName(linkType))
	pkt.Service = serviceOf(ls, s.transport, s.srcPort, s.dstPort)
	res.Tree = prototree.Build(data, frame, ls, layerSummary)
	pkt.Info = infoOf(ls, pkt.Protocol, res.Tree)
	pkt.Malformed = treeMalformed(res.Tree)
	pkt.ChecksumBad = checksumBad(ls, frame)
	res.Layers = layerSpans(ls, pkt.Service)
	res.TTL = ttlOf(ls)
	res.TCP = tcpDetailOf(ls)
	res.DHCP = dhcpDetailOf(ls)
	if res.TCP != nil {
		pkt.TCPFlags = res.TCP.Flags
	}
	pkt.PayloadLen = payloadLenOf(ls)
	return res
}

// LinkTypeName returns a readable name for a link type, including those gopacket cannot decode.
func LinkTypeName(linkType layers.LinkType) string {
	if name := linkType.String(); name != unknownLinkType {
		return name
	}
	return fmt.Sprintf("LinkType %d", linkType)
}

func newResult(frame model.Frame) Result {
	return Result{Packet: model.Packet{
		Seq:       frame.Seq,
		Timestamp: model.NewNanoTime(frame.Timestamp),
		TSNs:      model.Int64(frame.Timestamp.UnixNano()),
		CapLen:    int64(frame.CapLen),
		WireLen:   int64(frame.WireLen),
		Layers:    []string{},
	}}
}

// malformed is the result for a frame that made the decoder panic.
func malformed(data []byte, frame model.Frame, reason string) Result {
	res := newResult(frame)
	res.Packet.Protocol, res.Packet.Info = "Undecoded", "Undecoded: "+reason
	res.Packet.Malformed = true
	res.Tree = prototree.Malformed(data, frame, reason)
	return res
}

// summary holds the outermost addresses and ports of a packet.
type summary struct {
	srcMAC, dstMAC     string
	srcIP, dstIP       string
	srcPort, dstPort   *uint16
	network, transport string
}

// newSummary reads the columns from the decoded layers. The first layer that carries addresses of a kind decides them, so a tunneled inner packet never overrides the outer one.
func newSummary(ls []gopacket.Layer) summary {
	var s summary
	for _, l := range ls {
		switch v := l.(type) {
		case *layers.Ethernet:
			if s.srcMAC == "" && s.dstMAC == "" {
				s.srcMAC, s.dstMAC = v.SrcMAC.String(), v.DstMAC.String()
			}
		case *layers.LinuxSLL:
			if s.srcMAC == "" && s.dstMAC == "" {
				s.srcMAC = v.Addr.String()
			}
		case *layers.LinuxSLL2:
			if s.srcMAC == "" && s.dstMAC == "" {
				s.srcMAC = v.Addr.String()
			}
		case *layers.IPv4:
			if s.network == "" {
				s.network = "IPv4"
				s.srcIP, s.dstIP = ipText(v.SrcIP), ipText(v.DstIP)
			}
		case *layers.IPv6:
			if s.network == "" {
				s.network = "IPv6"
				s.srcIP, s.dstIP = ipText(v.SrcIP), ipText(v.DstIP)
			}
		case *layers.ARP:
			if s.network == "" {
				s.network = "ARP"
				s.srcIP, s.dstIP = arpAddr(v.Protocol, v.SourceProtAddress), arpAddr(v.Protocol, v.DstProtAddress)
			}
		case *layers.TCP:
			if s.transport == "" {
				s.transport = "TCP"
				s.srcPort, s.dstPort = ports(l, uint16(v.SrcPort), uint16(v.DstPort))
			}
		case *layers.UDP:
			if s.transport == "" {
				s.transport = "UDP"
				s.srcPort, s.dstPort = ports(l, uint16(v.SrcPort), uint16(v.DstPort))
			}
		case *layers.ICMPv4:
			s.once("ICMP")
		case *layers.ICMPv6:
			s.once("ICMPv6")
		case *layers.SCTP:
			s.once("SCTP")
		}
	}
	return s
}

func (s *summary) once(transport string) {
	if s.transport == "" {
		s.transport = transport
	}
}

// ipText renders an IP address, or nothing for the empty addresses of a header that was cut short.
func ipText(ip net.IP) string {
	if len(ip) == 0 {
		return ""
	}
	return ip.String()
}

// arpAddr renders an ARP protocol address as an IP when the protocol is IP, and as hex otherwise.
func arpAddr(protocol layers.EthernetType, addr []byte) string {
	switch {
	case len(addr) == 4 && protocol == layers.EthernetTypeIPv4, len(addr) == 16 && protocol == layers.EthernetTypeIPv6:
		return net.IP(addr).String()
	case len(addr) == 0:
		return ""
	}
	return fmt.Sprintf("%x", addr)
}

// ports returns the ports of a transport header, or none for a layer gopacket listed but failed to decode.
func ports(l gopacket.Layer, src, dst uint16) (*uint16, *uint16) {
	if len(l.LayerContents()) == 0 {
		return nil, nil
	}
	return &src, &dst
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// layerAbbrs lists the packet's protocols in order, without layers that only hold undecoded bytes and without the second layer of an ICMPv6 message.
func layerAbbrs(ls []gopacket.Layer) []string {
	abbrs := []string{}
	for i, l := range ls {
		abbr := prototree.Abbr(l.LayerType())
		if prototree.IsData(l.LayerType()) {
			continue
		}
		if i > 0 && ls[i-1].LayerType() == layers.LayerTypeICMPv6 && strings.HasPrefix(l.LayerType().String(), "ICMPv6") {
			continue
		}
		abbrs = append(abbrs, abbr)
	}
	return abbrs
}

// protocolOf names the last decoded layer that is a protocol of its own; layers that only hold undecoded bytes are skipped.
func protocolOf(ls []gopacket.Layer, fallback string) string {
	for i := len(ls) - 1; i >= 0; i-- {
		if !prototree.IsData(ls[i].LayerType()) {
			return prototree.ShortName(ls[i].LayerType())
		}
	}
	return fallback
}
```

- [ ] **Step 4: 运行测试与静态检查**

Run: `gofmt -l . && go vet ./... && go test ./internal/decode/`

Expected: `gofmt` 与 `vet` 无输出；`decode` 包测试全部 PASS。

Run: `go test ./...`

Expected: 全仓库 PASS。

- [ ] **Step 5: 提交**

```bash
git add internal/decode/facts.go internal/decode/facts_test.go internal/decode/decode.go
git commit -m "feat: record static packet facts while decoding"
```

---

### Task 3: TCP 异常与批次事实聚合

**Files:**
- Create: `internal/analyze/analyze.go`
- Create: `internal/analyze/analyze_test.go`

**Interfaces:**
- Consumes: `decode.Result`（任务 2）与 `model.Packet`、`model.BatchFacts` 及其 `*Delta`、`TCPAnomaly*` 常量（任务 1）。
- Produces: `analyze.New() *Analyzer`；`(*Analyzer).Observe(res *decode.Result)`（更新 `res.Packet.TCPAnomalies` 并累计批事实）；`(*Analyzer).Take() model.BatchFacts`（返回并清空批累计；TCP 流状态保留）。TCP 方向流键为 `(src_ip, src_port, dst_ip, dst_port)`；异常定义、分层/主机/端口/MAC/ARP/DHCP 聚合规则见 spec 17.1.3。

- [ ] **Step 1: 写失败的测试**

`internal/analyze/analyze_test.go`（完整文件）：

```go
package analyze

import (
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/decode"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func tcpPacket(src, dst string, sport, dport uint16, seq, ack, window uint32, flags uint16, payload int) decode.Result {
	sp, dp := sport, dport
	return decode.Result{
		Packet: model.Packet{
			SrcIP: src, DstIP: dst, SrcPort: &sp, DstPort: &dp, Network: "IPv4", Transport: "TCP", WireLen: 60,
		},
		TCP: &decode.TCPDetail{Seq: seq, Ack: ack, Window: window, Flags: flags, PayloadLen: payload},
	}
}

func TestTCPAnomalies(t *testing.T) {
	a := New()
	flow := func(seq, ack uint32, window uint32, flags uint16, payload int) uint8 {
		res := tcpPacket("10.0.0.1", "10.0.0.2", 40000, 80, seq, ack, window, flags, payload)
		a.Observe(&res)
		return res.Packet.TCPAnomalies
	}

	if got := flow(1000, 0, 65535, model.TCPFlagSYN, 0); got != 0 {
		t.Errorf("SYN = %d, want 0", got)
	}
	if got := flow(1001, 0, 65535, model.TCPFlagACK, 5); got != 0 {
		t.Errorf("first data = %d, want 0", got)
	}
	if got := flow(1006, 0, 65535, model.TCPFlagACK, 5); got != 0 {
		t.Errorf("second data = %d, want 0", got)
	}
	if got := flow(1001, 0, 65535, model.TCPFlagACK, 5); got&model.TCPAnomalyRetransmission == 0 {
		t.Errorf("retransmission = %d, want retransmission bit", got)
	}
	if got := flow(1004, 0, 65535, model.TCPFlagACK, 5); got&model.TCPAnomalyRetransmission == 0 {
		t.Errorf("overlapping retransmission = %d, want retransmission bit", got)
	}
	if got := flow(1100, 0, 65535, model.TCPFlagACK, 5); got&model.TCPAnomalyGap == 0 {
		t.Errorf("gap = %d, want gap bit", got)
	}
	if got := flow(1001, 0, 65535, model.TCPFlagACK, 5); got&model.TCPAnomalyRetransmission == 0 || got&model.TCPAnomalyGap != 0 {
		t.Errorf("old retransmission = %d, want retransmission and no gap", got)
	}

	syn := func() uint8 {
		res := tcpPacket("10.0.0.1", "10.0.0.2", 40001, 80, 50, 0, 65535, model.TCPFlagSYN, 0)
		a.Observe(&res)
		return res.Packet.TCPAnomalies
	}
	if got := syn(); got != 0 {
		t.Errorf("first SYN of new flow = %d, want 0", got)
	}
	if got := syn(); got&model.TCPAnomalyRetransmission == 0 {
		t.Errorf("retransmitted SYN = %d, want retransmission bit", got)
	}

	ack := func(srcPort uint16, ackNo uint32, flags uint16, payload int) uint8 {
		res := tcpPacket("10.0.0.1", "10.0.0.2", srcPort, 80, 1000, ackNo, 500, flags, payload)
		a.Observe(&res)
		return res.Packet.TCPAnomalies
	}
	if got := ack(40002, 700, model.TCPFlagACK, 0); got&model.TCPAnomalyDupACK != 0 {
		t.Errorf("first pure ACK = %d, want no dup ack", got)
	}
	if got := ack(40002, 701, model.TCPFlagACK, 0); got&model.TCPAnomalyDupACK != 0 {
		t.Errorf("differing pure ACK = %d, want no dup ack", got)
	}
	if got := ack(40002, 701, model.TCPFlagACK, 0); got&model.TCPAnomalyDupACK == 0 {
		t.Errorf("repeated pure ACK = %d, want dup ack", got)
	}
	if got := ack(40003, 700, model.TCPFlagACK, 0); got&model.TCPAnomalyDupACK != 0 {
		t.Errorf("first pure ACK of another flow = %d, want no dup ack", got)
	}

	res := tcpPacket("10.0.0.1", "10.0.0.2", 40004, 80, 1, 0, 0, model.TCPFlagACK, 0)
	a.Observe(&res)
	if res.Packet.TCPAnomalies&model.TCPAnomalyZeroWindow == 0 {
		t.Errorf("zero window anomaly = %d, want zero window bit", res.Packet.TCPAnomalies)
	}
}

func frame(ts time.Time, seq int64, data []byte, link layers.LinkType) decode.Result {
	return decode.Packet(data, link, model.Frame{Seq: seq, Timestamp: ts, CapLen: len(data), WireLen: len(data)})
}

func TestTakeAggregatesFacts(t *testing.T) {
	a := New()
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	tcp := testpackets.TCP(40000, 80)
	tcp.PSH, tcp.ACK = true, true
	httpFrame := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp, gopacket.Payload(request))
	for i := int64(0); i < 2; i++ {
		res := frame(ts.Add(time.Duration(i)*time.Second), i+1, httpFrame, layers.LinkTypeEthernet)
		a.Observe(&res)
	}
	arpFrame := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest())
	res := frame(ts.Add(2*time.Second), 3, arpFrame, layers.LinkTypeEthernet)
	a.Observe(&res)

	facts := a.Take()
	wantLayers := map[layerKey]layerCount{
		{"", "eth"}:              {3, int64(2*len(httpFrame) + len(arpFrame))},
		{"eth", "ipv4"}:          {2, int64(2 * (len(httpFrame) - 14))},
		{"eth/ipv4", "tcp"}:      {2, int64(2 * (20 + len(request)))},
		{"eth/ipv4/tcp", "http"}: {2, int64(2 * len(request))},
	}
	gotLayers := map[layerKey]layerCount{}
	for _, l := range facts.Layers {
		gotLayers[layerKey{l.Parent, l.Layer}] = layerCount{l.Packets, l.Bytes}
	}
	for key, want := range wantLayers {
		if got := gotLayers[key]; got != want {
			t.Errorf("layer %+v = %+v, want %+v", key, got, want)
		}
	}
	if _, ok := gotLayers[layerKey{"eth", "arp"}]; !ok {
		t.Errorf("missing ARP layer under eth: %+v", gotLayers)
	}

	if len(facts.Hosts) != 2 {
		t.Fatalf("hosts = %+v, want 2", facts.Hosts)
	}
	client, server := facts.Hosts[0], facts.Hosts[1]
	if client.IP != "10.0.0.1" || client.Packets != 2 || client.PacketsTx != 2 || client.PacketsRx != 0 || client.Bytes != int64(2*len(httpFrame)) || client.TTL != 64 || client.FirstTSNs != ts.UnixNano() || client.LastTSNs != ts.Add(time.Second).UnixNano() {
		t.Errorf("client host = %+v", client)
	}
	if server.IP != "10.0.0.2" || server.Packets != 2 || server.PacketsRx != 2 || server.PacketsTx != 0 || server.TTL != 0 {
		t.Errorf("server host = %+v", server)
	}
	wantMACs := []model.HostMACDelta{{IP: "10.0.0.1", MAC: testpackets.SrcMAC, Packets: 3}}
	if !reflect.DeepEqual(facts.HostMACs, wantMACs) {
		t.Errorf("host MACs = %+v, want %+v", facts.HostMACs, wantMACs)
	}
	wantPorts := []model.HostPortDelta{
		{IP: "10.0.0.1", Transport: "TCP", Port: 40000, Packets: 2, Bytes: int64(2 * len(httpFrame))},
		{IP: "10.0.0.2", Transport: "TCP", Port: 80, Packets: 2, Bytes: int64(2 * len(httpFrame))},
	}
	if !reflect.DeepEqual(facts.HostPorts, wantPorts) {
		t.Errorf("host ports = %+v, want %+v", facts.HostPorts, wantPorts)
	}
	wantARP := []model.ARPDelta{{IP: "10.0.0.1", MAC: testpackets.SrcMAC, Packets: 1, FirstTSNs: ts.Add(2 * time.Second).UnixNano(), LastTSNs: ts.Add(2 * time.Second).UnixNano()}}
	if !reflect.DeepEqual(facts.ARP, wantARP) {
		t.Errorf("ARP = %+v, want %+v", facts.ARP, wantARP)
	}

	empty := a.Take()
	if len(empty.Layers) != 0 || len(empty.Hosts) != 0 || len(empty.HostMACs) != 0 || len(empty.HostPorts) != 0 || len(empty.ARP) != 0 || len(empty.DHCP) != 0 {
		t.Errorf("second Take = %+v, want empty batch", empty)
	}
}

func TestDHCPFactAndTCPStateAcrossBatches(t *testing.T) {
	a := New()
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	clientMAC, err := net.ParseMAC(testpackets.SrcMAC)
	if err != nil {
		t.Fatal(err)
	}
	dhcp := &layers.DHCPv4{
		Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 1,
		ClientHWAddr: clientMAC,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeDiscover)}),
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte("alice-laptop")),
			layers.NewDHCPOption(layers.DHCPOptClassID, []byte("MSFT 5.0")),
		},
	}
	dhcpFrame := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(68, 67), dhcp)
	res := frame(ts, 7, dhcpFrame, layers.LinkTypeEthernet)
	a.Observe(&res)
	facts := a.Take()
	want := []model.DHCPEvent{{Seq: 7, Timestamp: model.NewNanoTime(ts), Kind: "Discover", MAC: testpackets.SrcMAC, Hostname: "alice-laptop", Vendor: "MSFT 5.0"}}
	if !reflect.DeepEqual(facts.DHCP, want) {
		t.Errorf("DHCP events = %+v, want %+v", facts.DHCP, want)
	}

	tcp1 := tcpPacket("10.0.0.1", "10.0.0.2", 40000, 80, 1000, 0, 65535, model.TCPFlagACK, 10)
	a.Observe(&tcp1)
	a.Take()
	tcp2 := tcpPacket("10.0.0.1", "10.0.0.2", 40000, 80, 1005, 0, 65535, model.TCPFlagACK, 10)
	a.Observe(&tcp2)
	if tcp2.Packet.TCPAnomalies&model.TCPAnomalyRetransmission == 0 {
		t.Errorf("retransmission across Take = %d, want retransmission bit", tcp2.Packet.TCPAnomalies)
	}
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/analyze/`

Expected: 编译失败/无法找到 `analyze` 包（`New`、`Analyzer` 未定义）。

- [ ] **Step 3: 实现分析器**

`internal/analyze/analyze.go`（完整文件）：

```go
package analyze

import (
	"sort"

	"github.com/sre-zone/acapa/internal/decode"
	"github.com/sre-zone/acapa/internal/model"
)

// Analyzer turns decoded packets into per-packet TCP anomalies and per-capture fact deltas. One Analyzer serves one
// capture parse; the stateful TCP map lives for the whole parse while batch accumulators are drained by Take.
type Analyzer struct {
	tcp       map[flowKey]*tcpFlow
	layers    map[layerKey]*layerCount
	hosts     map[string]*hostCount
	hostMACs  map[macKey]int64
	hostPorts map[portKey]*portCount
	arp       map[arpKey]*arpCount
	dhcp      []model.DHCPEvent
	paths     map[pathKey]string
}

// New returns an Analyzer with empty state.
func New() *Analyzer {
	return &Analyzer{
		tcp:       map[flowKey]*tcpFlow{},
		layers:    map[layerKey]*layerCount{},
		hosts:     map[string]*hostCount{},
		hostMACs:  map[macKey]int64{},
		hostPorts: map[portKey]*portCount{},
		arp:       map[arpKey]*arpCount{},
		paths:     map[pathKey]string{},
	}
}

type pathKey struct{ parent, layer string }

// joinPath returns parent + "/" + layer, interning the strings so repeated layer sequences allocate once per parse.
func (a *Analyzer) joinPath(parent, layer string) string {
	key := pathKey{parent: parent, layer: layer}
	if path, ok := a.paths[key]; ok {
		return path
	}
	path := layer
	if parent != "" {
		path = parent + "/" + layer
	}
	a.paths[key] = path
	return path
}

type flowKey struct {
	srcIP, dstIP     string
	srcPort, dstPort uint16
}

type seqInterval struct {
	start, end int64
}

type tcpFlow struct {
	base        uint32
	hasBase     bool
	synSeen     bool
	synSeq      uint32
	intervals   []seqInterval
	expected    int64
	hasExpected bool
	lastAck     uint32
	lastWindow  uint32
	hasLastAck  bool
}

func (f *tcpFlow) offset(seq uint32) int64 {
	if !f.hasBase {
		f.base = seq
		f.hasBase = true
		return 0
	}
	return int64(int32(seq - f.base))
}

// Observe updates a decoded packet's TCP anomaly bits and accumulates the packet's facts in the current batch.
func (a *Analyzer) Observe(res *decode.Result) {
	pkt := &res.Packet
	if res.TCP != nil {
		var key flowKey
		if pkt.SrcIP != "" {
			key.srcIP, key.dstIP = pkt.SrcIP, pkt.DstIP
		}
		if pkt.SrcPort != nil {
			key.srcPort = *pkt.SrcPort
		}
		if pkt.DstPort != nil {
			key.dstPort = *pkt.DstPort
		}
		flow := a.tcp[key]
		if flow == nil {
			flow = &tcpFlow{}
			a.tcp[key] = flow
		}
		pkt.TCPAnomalies |= flow.observe(res.TCP)
	}
	a.observeLayers(res.Layers)
	a.observeHosts(pkt, res.TTL)
	if res.DHCP != nil {
		a.dhcp = append(a.dhcp, model.DHCPEvent{
			Seq: pkt.Seq, Timestamp: pkt.Timestamp, Kind: res.DHCP.Kind,
			MAC: res.DHCP.MAC, Hostname: res.DHCP.Hostname, IP: res.DHCP.IP, Vendor: res.DHCP.Vendor,
		})
	}
}

func (f *tcpFlow) observe(tcp *decode.TCPDetail) uint8 {
	var anomalies uint8
	if tcp.Flags&model.TCPFlagSYN != 0 {
		if f.synSeen && tcp.Seq == f.synSeq {
			anomalies |= model.TCPAnomalyRetransmission
		}
		if !f.synSeen {
			f.synSeen = true
			f.synSeq = tcp.Seq
		}
		off := f.offset(tcp.Seq)
		if !f.hasExpected {
			f.expected = off + 1
			f.hasExpected = true
		}
	}
	if tcp.PayloadLen > 0 {
		off := f.offset(tcp.Seq)
		end := off + int64(tcp.PayloadLen)
		if f.overlaps(off, end) {
			anomalies |= model.TCPAnomalyRetransmission
		}
		f.addInterval(off, end)
		if f.hasExpected {
			if off > f.expected {
				anomalies |= model.TCPAnomalyGap
			}
			if end > f.expected {
				f.expected = end
			}
		} else {
			f.expected = end
			f.hasExpected = true
		}
	}
	if tcp.Window == 0 {
		anomalies |= model.TCPAnomalyZeroWindow
	}
	pureAck := tcp.Flags&model.TCPFlagACK != 0 && tcp.Flags&(model.TCPFlagSYN|model.TCPFlagFIN|model.TCPFlagRST) == 0 && tcp.PayloadLen == 0
	if pureAck {
		if f.hasLastAck && tcp.Ack == f.lastAck && tcp.Window == f.lastWindow {
			anomalies |= model.TCPAnomalyDupACK
		}
		f.lastAck, f.lastWindow, f.hasLastAck = tcp.Ack, tcp.Window, true
	}
	return anomalies
}

func (f *tcpFlow) overlaps(start, end int64) bool {
	for _, iv := range f.intervals {
		if start < iv.end && iv.start < end {
			return true
		}
	}
	return false
}

func (f *tcpFlow) addInterval(start, end int64) {
	f.intervals = append(f.intervals, seqInterval{start: start, end: end})
	sort.Slice(f.intervals, func(i, j int) bool { return f.intervals[i].start < f.intervals[j].start })
	merged := f.intervals[:0]
	for _, iv := range f.intervals {
		if len(merged) > 0 && iv.start <= merged[len(merged)-1].end {
			if iv.end > merged[len(merged)-1].end {
				merged[len(merged)-1].end = iv.end
			}
			continue
		}
		merged = append(merged, iv)
	}
	f.intervals = merged
}

type layerKey struct{ parent, layer string }
type layerCount struct{ packets, bytes int64 }

func (a *Analyzer) observeLayers(spans []decode.LayerSpan) {
	parent := ""
	for _, span := range spans {
		key := layerKey{parent: parent, layer: span.Name}
		count := a.layers[key]
		if count == nil {
			count = &layerCount{}
			a.layers[key] = count
		}
		count.packets++
		count.bytes += int64(span.Bytes)
		parent = a.joinPath(parent, span.Name)
	}
}

type hostCount struct {
	packets, bytes                         int64
	packetsTx, packetsRx, bytesTx, bytesRx int64
	ttl                                    int
	firstTS, lastTS                        int64
}

type macKey struct{ ip, mac string }
type portKey struct {
	ip, transport string
	port          int
}
type portCount struct{ packets, bytes int64 }
type arpKey struct{ ip, mac string }
type arpCount struct {
	packets         int64
	firstTS, lastTS int64
}

func (a *Analyzer) observeHosts(pkt *model.Packet, ttl int) {
	ts := int64(pkt.TSNs)
	if pkt.Network == "IPv4" || pkt.Network == "IPv6" {
		if pkt.SrcIP != "" {
			host := a.host(pkt.SrcIP)
			host.packets++
			host.bytes += pkt.WireLen
			host.packetsTx++
			host.bytesTx += pkt.WireLen
			if ttl > host.ttl {
				host.ttl = ttl
			}
			touchHost(host, ts)
		}
		if pkt.DstIP != "" {
			host := a.host(pkt.DstIP)
			host.packets++
			host.bytes += pkt.WireLen
			host.packetsRx++
			host.bytesRx += pkt.WireLen
			touchHost(host, ts)
		}
		if pkt.Transport == "TCP" || pkt.Transport == "UDP" {
			if pkt.SrcIP != "" && pkt.SrcPort != nil {
				a.addPort(pkt.SrcIP, pkt.Transport, int(*pkt.SrcPort), pkt.WireLen)
			}
			if pkt.DstIP != "" && pkt.DstPort != nil {
				a.addPort(pkt.DstIP, pkt.Transport, int(*pkt.DstPort), pkt.WireLen)
			}
		}
	}
	if pkt.SrcIP != "" && pkt.SrcMAC != "" {
		a.hostMACs[macKey{ip: pkt.SrcIP, mac: pkt.SrcMAC}]++
	}
	if pkt.Network == "ARP" && pkt.SrcIP != "" && pkt.SrcMAC != "" {
		key := arpKey{ip: pkt.SrcIP, mac: pkt.SrcMAC}
		entry := a.arp[key]
		if entry == nil {
			entry = &arpCount{}
			a.arp[key] = entry
		}
		entry.packets++
		if entry.firstTS == 0 || ts < entry.firstTS {
			entry.firstTS = ts
		}
		if ts > entry.lastTS {
			entry.lastTS = ts
		}
	}
}

func (a *Analyzer) host(ip string) *hostCount {
	host := a.hosts[ip]
	if host == nil {
		host = &hostCount{}
		a.hosts[ip] = host
	}
	return host
}

func touchHost(host *hostCount, ts int64) {
	if host.firstTS == 0 || ts < host.firstTS {
		host.firstTS = ts
	}
	if ts > host.lastTS {
		host.lastTS = ts
	}
}

func (a *Analyzer) addPort(ip, transport string, port int, bytes int64) {
	key := portKey{ip: ip, transport: transport, port: port}
	count := a.hostPorts[key]
	if count == nil {
		count = &portCount{}
		a.hostPorts[key] = count
	}
	count.packets++
	count.bytes += bytes
}

// Take returns the facts accumulated since the last Take and starts a new batch. The stateful TCP map is kept.
func (a *Analyzer) Take() model.BatchFacts {
	facts := model.BatchFacts{}
	for key, count := range a.layers {
		facts.Layers = append(facts.Layers, model.LayerDelta{Parent: key.parent, Layer: key.layer, Packets: count.packets, Bytes: count.bytes})
	}
	sort.Slice(facts.Layers, func(i, j int) bool {
		if facts.Layers[i].Parent != facts.Layers[j].Parent {
			return facts.Layers[i].Parent < facts.Layers[j].Parent
		}
		return facts.Layers[i].Layer < facts.Layers[j].Layer
	})
	for ip, host := range a.hosts {
		facts.Hosts = append(facts.Hosts, model.HostDelta{
			IP: ip, Packets: host.packets, Bytes: host.bytes,
			PacketsTx: host.packetsTx, BytesTx: host.bytesTx, PacketsRx: host.packetsRx, BytesRx: host.bytesRx,
			TTL: host.ttl, FirstTSNs: host.firstTS, LastTSNs: host.lastTS,
		})
	}
	sort.Slice(facts.Hosts, func(i, j int) bool { return facts.Hosts[i].IP < facts.Hosts[j].IP })
	for key, packets := range a.hostMACs {
		facts.HostMACs = append(facts.HostMACs, model.HostMACDelta{IP: key.ip, MAC: key.mac, Packets: packets})
	}
	sort.Slice(facts.HostMACs, func(i, j int) bool {
		if facts.HostMACs[i].IP != facts.HostMACs[j].IP {
			return facts.HostMACs[i].IP < facts.HostMACs[j].IP
		}
		return facts.HostMACs[i].MAC < facts.HostMACs[j].MAC
	})
	for key, count := range a.hostPorts {
		facts.HostPorts = append(facts.HostPorts, model.HostPortDelta{IP: key.ip, Transport: key.transport, Port: key.port, Packets: count.packets, Bytes: count.bytes})
	}
	sort.Slice(facts.HostPorts, func(i, j int) bool {
		if facts.HostPorts[i].IP != facts.HostPorts[j].IP {
			return facts.HostPorts[i].IP < facts.HostPorts[j].IP
		}
		if facts.HostPorts[i].Transport != facts.HostPorts[j].Transport {
			return facts.HostPorts[i].Transport < facts.HostPorts[j].Transport
		}
		return facts.HostPorts[i].Port < facts.HostPorts[j].Port
	})
	for key, entry := range a.arp {
		facts.ARP = append(facts.ARP, model.ARPDelta{IP: key.ip, MAC: key.mac, Packets: entry.packets, FirstTSNs: entry.firstTS, LastTSNs: entry.lastTS})
	}
	sort.Slice(facts.ARP, func(i, j int) bool {
		if facts.ARP[i].IP != facts.ARP[j].IP {
			return facts.ARP[i].IP < facts.ARP[j].IP
		}
		return facts.ARP[i].MAC < facts.ARP[j].MAC
	})
	facts.DHCP = a.dhcp
	a.layers = map[layerKey]*layerCount{}
	a.hosts = map[string]*hostCount{}
	a.hostMACs = map[macKey]int64{}
	a.hostPorts = map[portKey]*portCount{}
	a.arp = map[arpKey]*arpCount{}
	a.dhcp = nil
	return facts
}
```

- [ ] **Step 4: 运行测试与静态检查**

Run: `gofmt -l . && go vet ./... && go test ./internal/analyze/`

Expected: `gofmt` 与 `vet` 无输出；`analyze` 包测试全部 PASS。

Run: `go test ./...`

Expected: 全仓库 PASS。

- [ ] **Step 5: 提交**

```bash
git add internal/analyze/analyze.go internal/analyze/analyze_test.go
git commit -m "feat: track TCP anomalies and aggregate capture facts"
```

---

### Task 4: 批次事实入库与 worker 接入

**Files:**
- Create: `internal/store/facts.go`
- Create: `internal/store/batch_facts_test.go`
- Replace: `internal/store/packets.go`
- Replace: `internal/ingest/worker.go`

**Interfaces:**
- Consumes: `model.BatchFacts`、`analyze.Analyzer`（任务 3）、任务 1 的 6 张事实表与 `StartCapture` 清空逻辑。
- Produces:
  - `store.InsertBatch(ctx, captureID, rows []PacketRow, progress *CaptureProgress, facts *model.BatchFacts) error`：同一事务写包行、明细、事实增量（upsert 累加；主机/ARP 时间与 TTL 合并）和进度；`InsertPackets` 委托为 `facts=nil`。增量规则：`capture_layers` 求和；`capture_hosts` 求和且 `ttl=MAX`、首末时间取最小/最大；`capture_host_macs`、`capture_host_ports` 求和；`capture_arp` 求和并合并首末时间；`capture_dhcp` 按 `(capture_id, seq)` 覆盖写。
  - worker 每个捕获创建一个 `analyze.Analyzer`；`decodeRow(p, an)` 在解码后调用 `an.Observe(&res)` 再构造行；`readBatches(..., state, an)` 每次 flush 调用 `an.Take()` 并把事实交给 `InsertBatch`（进度、批、事实同一事务）。取消/失败时已提交批次的事实与包一起保留。

- [ ] **Step 1: 写失败的测试**

`internal/store/batch_facts_test.go`（完整文件）：

```go
package store

import (
	"context"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestInsertBatchStoresAndAccumulatesFacts(t *testing.T) {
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
			{IP: "10.0.0.2", Packets: 1, Bytes: 50, PacketsRx: 1, BytesRx: 50, TTL: 0, FirstTSNs: ts2.UnixNano(), LastTSNs: ts2.UnixNano()},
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

	var ethPackets, ethBytes int
	if err := s.db.QueryRowContext(ctx, `SELECT packets, bytes FROM capture_layers WHERE capture_id = ? AND parent = '' AND layer = 'eth'`, c.ID).Scan(&ethPackets, &ethBytes); err != nil {
		t.Fatal(err)
	}
	if ethPackets != 3 || ethBytes != 350 {
		t.Errorf("capture_layers eth = %d packets, %d bytes; want 3, 350", ethPackets, ethBytes)
	}

	var packets, bytes, packetsTx, bytesTx, packetsRx, bytesRx, ttl int64
	var firstTS, lastTS int64
	if err := s.db.QueryRowContext(ctx, `SELECT packets, bytes, packets_tx, bytes_tx, packets_rx, bytes_rx, ttl, first_ts_ns, last_ts_ns
		FROM capture_hosts WHERE capture_id = ? AND ip = '10.0.0.1'`, c.ID).Scan(&packets, &bytes, &packetsTx, &bytesTx, &packetsRx, &bytesRx, &ttl, &firstTS, &lastTS); err != nil {
		t.Fatal(err)
	}
	if packets != 3 || bytes != 350 || packetsTx != 1 || bytesTx != 100 || packetsRx != 2 || bytesRx != 250 || ttl != 128 || firstTS != ts1.UnixNano() || lastTS != ts2.UnixNano() {
		t.Errorf("capture_hosts 10.0.0.1 = packets %d bytes %d tx %d/%d rx %d/%d ttl %d ts %d..%d",
			packets, bytes, packetsTx, bytesTx, packetsRx, bytesRx, ttl, firstTS, lastTS)
	}

	var macPackets int
	if err := s.db.QueryRowContext(ctx, `SELECT packets FROM capture_host_macs WHERE capture_id = ? AND ip = '10.0.0.1' AND mac = 'b8:27:eb:11:22:33'`, c.ID).Scan(&macPackets); err != nil || macPackets != 3 {
		t.Errorf("capture_host_macs packets = %d, %v; want 3", macPackets, err)
	}
	var portPackets, portBytes int64
	if err := s.db.QueryRowContext(ctx, `SELECT packets, bytes FROM capture_host_ports WHERE capture_id = ? AND ip = '10.0.0.1' AND transport = 'TCP' AND port = 40000`, c.ID).Scan(&portPackets, &portBytes); err != nil || portPackets != 3 || portBytes != 350 {
		t.Errorf("capture_host_ports = %d/%d, %v; want 3/350", portPackets, portBytes, err)
	}
	var arpPackets int
	if err := s.db.QueryRowContext(ctx, `SELECT packets, first_ts_ns, last_ts_ns FROM capture_arp WHERE capture_id = ? AND ip = '10.0.0.1' AND mac = 'b8:27:eb:11:22:33'`, c.ID).Scan(&arpPackets, &firstTS, &lastTS); err != nil || arpPackets != 3 || firstTS != ts1.Add(-time.Second).UnixNano() || lastTS != ts2.UnixNano() {
		t.Errorf("capture_arp = packets %d ts %d..%d, %v", arpPackets, firstTS, lastTS, err)
	}
	var dhcpCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM capture_dhcp WHERE capture_id = ?`, c.ID).Scan(&dhcpCount); err != nil || dhcpCount != 2 {
		t.Errorf("capture_dhcp count = %d, %v; want 2", dhcpCount, err)
	}
}

func TestStartCaptureClearsFactsAndDeleteCascades(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "facts")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	facts := model.BatchFacts{
		Layers:    []model.LayerDelta{{Parent: "", Layer: "eth", Packets: 1, Bytes: 60}},
		Hosts:     []model.HostDelta{{IP: "10.0.0.1", Packets: 1, Bytes: 60, PacketsTx: 1, BytesTx: 60, TTL: 64, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano()}},
		HostMACs:  []model.HostMACDelta{{IP: "10.0.0.1", MAC: "b8:27:eb:11:22:33", Packets: 1}},
		HostPorts: []model.HostPortDelta{{IP: "10.0.0.1", Transport: "TCP", Port: 80, Packets: 1, Bytes: 60}},
		ARP:       []model.ARPDelta{{IP: "10.0.0.1", MAC: "b8:27:eb:11:22:33", Packets: 1, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano()}},
		DHCP:      []model.DHCPEvent{{Seq: 1, Timestamp: model.NewNanoTime(ts), Kind: "Discover"}},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &facts); err != nil {
		t.Fatal(err)
	}
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"capture_layers", "capture_hosts", "capture_host_macs", "capture_host_ports", "capture_arp", "capture_dhcp"} {
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE capture_id = ?", c.ID).Scan(&count); err != nil || count != 0 {
			t.Errorf("%s rows after StartCapture = %d, %v; want 0", table, count, err)
		}
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &facts); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCapture(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"capture_layers", "capture_hosts", "capture_host_macs", "capture_host_ports", "capture_arp", "capture_dhcp"} {
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE capture_id = ?", c.ID).Scan(&count); err != nil || count != 0 {
			t.Errorf("%s rows after DeleteCapture = %d, %v; want 0", table, count, err)
		}
	}
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/store/`

Expected: 编译失败，`Store` 没有 `InsertBatch` 方法。

- [ ] **Step 3: 实现事实入库并接入 worker**

`internal/store/facts.go`（完整文件）：

```go
package store

import (
	"context"
	"database/sql"
	"fmt"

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
	return nil
}
```

`internal/store/packets.go`（整文件替换）：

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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

const packetColumns = `id, capture_id, seq, ts_ns, cap_len, wire_len, src, dst, src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port,
	network, transport, protocol, info, layers, tcp_flags, tcp_anomalies, payload_len, malformed, checksum_bad, service`

// PacketRow is one packet together with its detail columns, ready to be inserted.
type PacketRow struct {
	Packet model.Packet
	Tree   []byte
	Raw    []byte
}

// CaptureProgress holds the ingest counters written to the capture row after a batch.
type CaptureProgress struct {
	BytesRead   int64
	PacketCount int64
	TotalBytes  int64
	FirstTSNs   *int64
	LastTSNs    *int64
	Protocols   []model.ProtocolStat
}

// InsertPackets stores rows in one transaction. When progress is non-nil, the counters are written in the same transaction.
func (s *Store) InsertPackets(ctx context.Context, captureID int64, rows []PacketRow, progress *CaptureProgress) error {
	return s.InsertBatch(ctx, captureID, rows, progress, nil)
}

// InsertBatch stores rows, their fact deltas and, when non-nil, the progress counters in one transaction.
func (s *Store) InsertBatch(ctx context.Context, captureID int64, rows []PacketRow, progress *CaptureProgress, facts *model.BatchFacts) error {
	if len(rows) == 0 && progress == nil && facts == nil {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin insert packets for capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := s.insertPacketRows(ctx, tx, captureID, rows); err != nil {
		return err
	}
	if facts != nil {
		if err := insertFacts(ctx, tx, captureID, facts); err != nil {
			return err
		}
	}
	if progress != nil {
		if err := writeProgress(ctx, tx, captureID, *progress); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit packets for capture %d: %w", captureID, err)
	}
	return nil
}

func (s *Store) insertPacketRows(ctx context.Context, tx *sql.Tx, captureID int64, rows []PacketRow) error {
	if len(rows) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO packets (capture_id, seq, ts_ns, cap_len, wire_len, src, dst, src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port,
		network, transport, protocol, info, layers, tcp_flags, tcp_anomalies, payload_len, malformed, checksum_bad, service)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare packet insert: %w", err)
	}
	defer stmt.Close()
	details, err := tx.PrepareContext(ctx, `INSERT INTO packet_details (packet_id, tree, raw) VALUES (?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare packet_details insert: %w", err)
	}
	defer details.Close()
	for _, row := range rows {
		p := row.Packet
		layers := []byte("[]")
		if p.Layers != nil {
			if layers, err = json.Marshal(p.Layers); err != nil {
				return fmt.Errorf("encode layers of packet %d: %w", p.Seq, err)
			}
		}
		res, err := stmt.ExecContext(ctx, captureID, p.Seq, int64(p.TSNs), p.CapLen, p.WireLen, p.Src, p.Dst, p.SrcMAC, p.DstMAC,
			p.SrcIP, p.DstIP, p.SrcPort, p.DstPort, p.Network, p.Transport, p.Protocol, p.Info, string(layers),
			p.TCPFlags, p.TCPAnomalies, p.PayloadLen, boolInt(p.Malformed), boolInt(p.ChecksumBad), p.Service)
		if err != nil {
			return fmt.Errorf("insert packet %d of capture %d: %w", p.Seq, captureID, err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			return fmt.Errorf("insert packet %d of capture %d: %w", p.Seq, captureID, err)
		}
		if _, err := details.ExecContext(ctx, id, row.Tree, row.Raw); err != nil {
			return fmt.Errorf("insert detail of packet %d in capture %d: %w", p.Seq, captureID, err)
		}
	}
	return nil
}

func writeProgress(ctx context.Context, tx *sql.Tx, captureID int64, p CaptureProgress) error {
	protocols := p.Protocols
	if protocols == nil {
		protocols = []model.ProtocolStat{}
	}
	stats, err := json.Marshal(protocols)
	if err != nil {
		return fmt.Errorf("encode protocol stats of capture %d: %w", captureID, err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE captures SET bytes_read = ?, packet_count = ?, total_bytes = ?, first_ts_ns = ?, last_ts_ns = ?, protocol_stats = ?
		WHERE id = ?`, p.BytesRead, p.PacketCount, p.TotalBytes, p.FirstTSNs, p.LastTSNs, string(stats), captureID); err != nil {
		return fmt.Errorf("update progress of capture %d: %w", captureID, err)
	}
	return nil
}

// ListPackets returns one page of a capture's packets in seq order. The count and the page come from one read snapshot.
func (s *Store) ListPackets(ctx context.Context, captureID int64, f model.PacketFilter) (model.Page[model.Packet], error) {
	page := model.Page[model.Packet]{Page: f.Page, PageSize: f.PageSize, Items: make([]model.Packet, 0, f.PageSize)}
	if err := s.captureExists(ctx, captureID); err != nil {
		return page, err
	}
	where, args := packetWhere(f)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return page, fmt.Errorf("begin read for packets of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM packets WHERE capture_id = ?`+where, prepend(captureID, args)...).Scan(&page.Total); err != nil {
		return page, fmt.Errorf("count packets of capture %d: %w", captureID, err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+packetColumns+` FROM packets WHERE capture_id = ?`+where+` ORDER BY seq LIMIT ? OFFSET ?`,
		append(prepend(captureID, args), f.PageSize, (f.Page-1)*f.PageSize)...)
	if err != nil {
		return page, fmt.Errorf("query packets of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		d, err := scanPacket(rows, false)
		if err != nil {
			return page, err
		}
		page.Items = append(page.Items, d.Packet)
	}
	if err := rows.Err(); err != nil {
		return page, fmt.Errorf("query packets of capture %d: %w", captureID, err)
	}
	return page, nil
}

// GetPacket returns a packet with its protocol tree and raw bytes.
func (s *Store) GetPacket(ctx context.Context, id int64) (*model.PacketWithDetail, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+packetColumns+`, packet_details.tree, packet_details.raw
		FROM packets JOIN packet_details ON packet_details.packet_id = packets.id WHERE packets.id = ?`, id)
	d, err := scanPacket(row, true)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("packet %d: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("query packet %d: %w", id, err)
	}
	return d, nil
}

func (s *Store) captureExists(ctx context.Context, id int64) error {
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM captures WHERE id = ?`, id).Scan(&one)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("capture %d: %w", id, ErrNotFound)
	case err != nil:
		return fmt.Errorf("query capture %d: %w", id, err)
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func prepend(v any, args []any) []any {
	return append([]any{v}, args...)
}

func packetWhere(f model.PacketFilter) (string, []any) {
	var conds []string
	var args []any
	if len(f.Protocols) > 0 {
		marks := strings.TrimSuffix(strings.Repeat("?, ", len(f.Protocols)), ", ")
		conds = append(conds, `protocol COLLATE NOCASE IN (`+marks+`)`)
		for _, p := range f.Protocols {
			args = append(args, p)
		}
	}
	if f.IP != "" {
		conds = append(conds, `(src_ip = ? OR dst_ip = ?)`)
		args = append(args, f.IP, f.IP)
	}
	if f.SrcIP != "" {
		conds = append(conds, `src_ip = ?`)
		args = append(args, f.SrcIP)
	}
	if f.DstIP != "" {
		conds = append(conds, `dst_ip = ?`)
		args = append(args, f.DstIP)
	}
	if f.Port != nil {
		conds = append(conds, `(src_port = ? OR dst_port = ?)`)
		args = append(args, *f.Port, *f.Port)
	}
	if f.SrcPort != nil {
		conds = append(conds, `src_port = ?`)
		args = append(args, *f.SrcPort)
	}
	if f.DstPort != nil {
		conds = append(conds, `dst_port = ?`)
		args = append(args, *f.DstPort)
	}
	if f.Q != "" {
		conds = append(conds, `(info LIKE ? ESCAPE '\' OR src LIKE ? ESCAPE '\' OR dst LIKE ? ESCAPE '\')`)
		pattern := "%" + escapeLike(f.Q) + "%"
		args = append(args, pattern, pattern, pattern)
	}
	if f.FromTSNs != nil {
		conds = append(conds, `ts_ns >= ?`)
		args = append(args, *f.FromTSNs)
	}
	if f.ToTSNs != nil {
		conds = append(conds, `ts_ns <= ?`)
		args = append(args, *f.ToTSNs)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " AND " + strings.Join(conds, " AND "), args
}

func scanPacket(row rowScanner, withDetail bool) (*model.PacketWithDetail, error) {
	var (
		d            model.PacketWithDetail
		ns           int64
		tcpFlags     uint16
		tcpAnomalies uint8
		payloadLen   int64
		malformed    int
		checksumBad  int
		layers       string
		tree         []byte
		raw          []byte
	)
	dests := []any{&d.ID, &d.CaptureID, &d.Seq, &ns, &d.CapLen, &d.WireLen, &d.Src, &d.Dst, &d.SrcMAC, &d.DstMAC, &d.SrcIP, &d.DstIP,
		&d.SrcPort, &d.DstPort, &d.Network, &d.Transport, &d.Protocol, &d.Info, &layers,
		&tcpFlags, &tcpAnomalies, &payloadLen, &malformed, &checksumBad, &d.Service}
	if withDetail {
		dests = append(dests, &tree, &raw)
	}
	if err := row.Scan(dests...); err != nil {
		return nil, fmt.Errorf("scan packet: %w", err)
	}
	d.TSNs = model.Int64(ns)
	d.Timestamp = model.NewNanoTime(time.Unix(0, ns).UTC())
	d.TCPFlags = tcpFlags
	d.TCPAnomalies = tcpAnomalies
	d.PayloadLen = payloadLen
	d.Malformed = malformed != 0
	d.ChecksumBad = checksumBad != 0
	if err := json.Unmarshal([]byte(layers), &d.Layers); err != nil {
		return nil, fmt.Errorf("decode layers of packet %d: %w", d.ID, err)
	}
	if d.Layers == nil {
		d.Layers = []string{}
	}
	if withDetail {
		d.Tree = json.RawMessage(tree)
		d.RawHex = hex.EncodeToString(raw)
		d.RawBase64 = base64.StdEncoding.EncodeToString(raw)
	}
	return &d, nil
}
```

`internal/ingest/worker.go`（整文件替换）：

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

package ingest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"sort"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/sre-zone/acapa/internal/analyze"
	"github.com/sre-zone/acapa/internal/decode"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/pcapfile"
	"github.com/sre-zone/acapa/internal/store"
)

const (
	batchMaxPackets = 1000
	batchMaxBytes   = 8 << 20
	busyRetries     = 5
	busyBaseDelay   = 100 * time.Millisecond
	missingUpload   = "上传文件不存在，请重新上传"
)

// decodePacket decodes one captured packet; tests replace it to observe or stop the worker.
var decodePacket = decode.Packet

// Run is the worker loop: it parses queued captures one at a time, smallest id first, and waits for Notify when the queue is empty. It returns when ctx is cancelled, after putting the capture it was parsing back to queued.
func (s *Service) Run(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		id, ok, err := s.nextQueued(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.ErrorContext(ctx, "ingest: query queued captures", "err", err)
			if !s.wait(ctx, time.Second) {
				return
			}
			continue
		}
		if !ok {
			if !s.wait(ctx, 0) {
				return
			}
			continue
		}
		s.process(ctx, id)
	}
}

// nextQueued returns the smallest queued capture id, under the lock that Receive holds while it inserts the record and moves the upload file into place.
func (s *Service) nextQueued(ctx context.Context) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.store.NextQueued(ctx)
}

// wait sleeps until Notify, until the timeout (0 waits without a timeout) or until ctx is done; it reports whether it woke before cancellation.
func (s *Service) wait(ctx context.Context, timeout time.Duration) bool {
	var tick <-chan time.Time
	if timeout > 0 {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		tick = timer.C
	}
	select {
	case <-ctx.Done():
		return false
	case <-s.wake:
		return true
	case <-tick:
		return true
	}
}

// process parses one queued capture through to completed or failed. A cancelled context returns the capture to the queue after storing the batch in hand.
func (s *Service) process(ctx context.Context, id int64) {
	if ctx.Err() != nil {
		return
	}
	path := s.uploadPath(id)
	if _, err := os.Stat(path); err != nil {
		message := fmt.Sprintf("open upload file: %v", err)
		if errors.Is(err, fs.ErrNotExist) {
			message = missingUpload
		}
		s.finish(ctx, id, model.StatusFailed, message)
		return
	}
	r, err := pcapfile.Open(path)
	if err != nil {
		s.finish(ctx, id, model.StatusFailed, err.Error())
		return
	}
	defer r.Close()
	err = s.withBusy(ctx, func(c context.Context) error {
		return s.store.StartCapture(c, id, string(r.Format()), uint32(r.LinkType()), decode.LinkTypeName(r.LinkType()))
	})
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		s.finish(ctx, id, model.StatusFailed, err.Error())
		return
	}
	state := &progress{}
	an := analyze.New()
	result := s.readBatches(ctx, id, r, state, an)
	if result.cancelled {
		return
	}
	if result.err != "" {
		s.finish(ctx, id, model.StatusFailed, result.err)
		return
	}
	final := state.snapshot(r.Size())
	if err := s.withBusy(ctx, func(c context.Context) error {
		return s.store.InsertPackets(c, id, nil, &final)
	}); err != nil {
		if ctx.Err() != nil {
			shutdownCtx := context.WithoutCancel(ctx)
			if rerr := s.withBusy(shutdownCtx, func(c context.Context) error { return s.store.RequeueCapture(c, id) }); rerr != nil {
				slog.Error("ingest: requeue stopped capture", "capture", id, "err", rerr)
			}
			return
		}
		s.finish(ctx, id, model.StatusFailed, err.Error())
		return
	}
	s.finish(ctx, id, model.StatusCompleted, "")
}

// batchOutcome is how readBatches ended: at the end of the file, on an error that fails the capture, or because the service is stopping.
type batchOutcome struct {
	completed bool
	cancelled bool
	err       string
}

// readBatches reads the file packet by packet, decoding each into a row and storing rows in batches of at most batchMaxPackets packets or batchMaxBytes raw bytes, whichever comes first, with the progress counters in the same transaction. When the context is cancelled it stores the rows in hand and moves the capture back to queued.
func (s *Service) readBatches(ctx context.Context, id int64, r *pcapfile.Reader, state *progress, an *analyze.Analyzer) batchOutcome {
	rows := make([]store.PacketRow, 0, batchMaxPackets)
	size := 0
	flush := func(c context.Context) error {
		if len(rows) == 0 {
			return nil
		}
		snapshot := state.snapshot(r.BytesRead())
		facts := an.Take()
		if err := s.withBusy(c, func(c context.Context) error { return s.store.InsertBatch(c, id, rows, &snapshot, &facts) }); err != nil {
			return err
		}
		rows = rows[:0]
		size = 0
		return nil
	}
	shutdown := func() batchOutcome {
		c := context.WithoutCancel(ctx)
		if err := flush(c); err != nil {
			slog.Error("ingest: store the batch of a stopped capture", "capture", id, "err", err)
		}
		if err := s.withBusy(c, func(c context.Context) error { return s.store.RequeueCapture(c, id) }); err != nil {
			slog.Error("ingest: requeue stopped capture", "capture", id, "err", err)
		}
		return batchOutcome{cancelled: true}
	}
	fail := func(message string) batchOutcome {
		if err := flush(ctx); err != nil {
			if ctx.Err() != nil {
				return shutdown()
			}
			message += "; storing the batch: " + err.Error()
		}
		return batchOutcome{err: message}
	}
	for {
		if ctx.Err() != nil {
			return shutdown()
		}
		p, err := r.Read()
		if errors.Is(err, io.EOF) {
			if err := flush(ctx); err != nil {
				if ctx.Err() != nil {
					return shutdown()
				}
				return batchOutcome{err: err.Error()}
			}
			return batchOutcome{completed: true}
		}
		if err != nil {
			return fail(err.Error())
		}
		row, err := decodeRow(p, an)
		if err != nil {
			return fail(err.Error())
		}
		if len(rows) >= batchMaxPackets || (len(rows) > 0 && size+len(row.Raw) > batchMaxBytes) {
			if err := flush(ctx); err != nil {
				if ctx.Err() != nil {
					return shutdown()
				}
				return batchOutcome{err: err.Error()}
			}
		}
		rows = append(rows, row)
		size += len(row.Raw)
		state.add(row.Packet)
	}
}

// decodeRow decodes one captured packet into a row: the tree as JSON and a copy of the raw bytes, which the reader makes valid only until the next packet is read. The analyzer sees the decoded result before the row is stored. A panic in the pipeline becomes an error that fails the capture instead of the process.
func decodeRow(p *pcapfile.Packet, an *analyze.Analyzer) (row store.PacketRow, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("decode packet %d: panic: %v", p.Seq, v)
		}
	}()
	frame := model.Frame{Seq: p.Seq, Timestamp: p.Timestamp, CapLen: p.CapLen, WireLen: p.WireLen}
	res := decodePacket(p.Data, p.LinkType, frame)
	if an != nil {
		an.Observe(&res)
	}
	tree := model.MarshalNode(res.Tree)
	raw := append([]byte(nil), p.Data...)
	return store.PacketRow{Packet: res.Packet, Tree: tree, Raw: raw}, nil
}

// finish writes a terminal status and removes the upload file. It works with a fresh context so that a stopping service still records the state.
func (s *Service) finish(ctx context.Context, id int64, status model.CaptureStatus, message string) {
	c := context.WithoutCancel(ctx)
	if err := s.withBusy(c, func(c context.Context) error { return s.store.FinishCapture(c, id, status, message) }); err != nil {
		slog.Error("ingest: finish capture", "capture", id, "status", status, "err", err)
		return
	}
	if err := os.Remove(s.uploadPath(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("ingest: remove upload file", "capture", id, "err", err)
	}
}

// progress accumulates what the capture row reports about the packets stored so far.
type progress struct {
	packets   int64
	total     int64
	firstNS   int64
	lastNS    int64
	hasTS     bool
	protocols map[string]*model.ProtocolStat
}

// add counts one stored packet: its wire length, its timestamp into the time range and its protocol into the per-protocol totals.
func (p *progress) add(pkt model.Packet) {
	p.packets++
	p.total += pkt.WireLen
	ts := int64(pkt.TSNs)
	if !p.hasTS || ts < p.firstNS {
		p.firstNS = ts
	}
	if !p.hasTS || ts > p.lastNS {
		p.lastNS = ts
	}
	p.hasTS = true
	if p.protocols == nil {
		p.protocols = map[string]*model.ProtocolStat{}
	}
	stat := p.protocols[pkt.Protocol]
	if stat == nil {
		stat = &model.ProtocolStat{Name: pkt.Protocol}
		p.protocols[pkt.Protocol] = stat
	}
	stat.Packets++
	stat.Bytes += pkt.WireLen
}

// snapshot returns the counters for a progress update; protocols are sorted by packets descending, then by name.
func (p *progress) snapshot(bytesRead int64) store.CaptureProgress {
	list := make([]model.ProtocolStat, 0, len(p.protocols))
	for _, stat := range p.protocols {
		list = append(list, *stat)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Packets != list[j].Packets {
			return list[i].Packets > list[j].Packets
		}
		return list[i].Name < list[j].Name
	})
	out := store.CaptureProgress{BytesRead: bytesRead, PacketCount: p.packets, TotalBytes: p.total, Protocols: list}
	if p.hasTS {
		first, last := p.firstNS, p.lastNS
		out.FirstTSNs, out.LastTSNs = &first, &last
	}
	return out
}

type sleeper func(context.Context, time.Duration) error

// withBusy runs op and retries when SQLite reports the database busy or locked: after retry number n it waits 100ms × n, up to five retries.
func (s *Service) withBusy(ctx context.Context, op func(context.Context) error) error {
	return withBusyRetry(ctx, sleepContext, op)
}

func withBusyRetry(ctx context.Context, sleep sleeper, op func(context.Context) error) error {
	var err error
	for retry := 0; retry <= busyRetries; retry++ {
		err = op(ctx)
		if err == nil || !isBusy(err) || retry == busyRetries {
			return err
		}
		if sleepErr := sleep(ctx, time.Duration(retry+1)*busyBaseDelay); sleepErr != nil {
			return err
		}
	}
	return err
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// isBusy reports whether err is SQLite saying the database or a table is locked.
func isBusy(err error) bool {
	var e *sqlite.Error
	if errors.As(err, &e) {
		code := e.Code() & 0xff
		return code == sqlite3.SQLITE_BUSY || code == sqlite3.SQLITE_LOCKED
	}
	return false
}
```

- [ ] **Step 4: 运行测试与静态检查**

Run: `gofmt -l . && go vet ./... && go test ./internal/store/ ./internal/ingest/ ./internal/analyze/`

Expected: `gofmt` 与 `vet` 无输出；三个包测试全部 PASS（worker 的既有解析测试也全部通过）。

Run: `go test ./...`

Expected: 全仓库 PASS。

- [ ] **Step 5: 提交**

```bash
git add internal/store/facts.go internal/store/batch_facts_test.go internal/store/packets.go internal/ingest/worker.go
git commit -m "feat: store capture facts with each packet batch"
```

---

### Task 5: 事实查询与 API

**Files:**
- Replace: `internal/store/facts.go`
- Create: `internal/store/facts_query_test.go`
- Create: `internal/api/facts.go`
- Create: `internal/api/facts_test.go`
- Create: `internal/ingest/facts_e2e_test.go`
- Replace: `internal/api/api.go`
- Modify: `internal/ingest/worker_test.go`

**Interfaces:**
- Consumes: 事实表与 `model` 查询类型（任务 1/4）、`model.VendorForMAC`/`TTLOSGuess`、`analyze` 聚合结果（任务 3）。
- Produces:
  - Store 查询：`LayerStats(ctx, captureID) ([]model.LayerStat, error)`、`HostStats(ctx, captureID, limit int) (model.HostStats, error)`、`ARPPairs(ctx, captureID) ([]model.ARPPair, error)`、`DHCPEvents(ctx, captureID) ([]model.DHCPEvent, error)`；排序、限制、hostname/OS/厂商补全规则见 spec 17.1.4。捕获不存在返回包裹 `ErrNotFound` 的错误。
  - API：`GET /api/v1/captures/{id}/stats/layers`、`GET /api/v1/captures/{id}/hosts?limit=`（默认 100，范围 1–500）、`GET /api/v1/captures/{id}/hosts/arp`、`GET /api/v1/captures/{id}/hosts/dhcp`；405 的 `Allow` 为 `GET`。响应结构见 spec 17.1.4。
  - worker 多批测试追加事实断言；新增端到端测试 `TestE2EFactsFromParsedCapture`（上传 → 解析 → 事实表/包事实 → 四个新 API）。

- [ ] **Step 1: 写失败的测试**

`internal/store/facts_query_test.go`（完整文件）：

```go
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
	if len(arp) != 1 || arp[0].IP != "10.0.0.1" || arp[0].Packets != 3 || arp[0].FirstTS == nil || arp[0].FirstTS.Time != ts1.Add(-time.Second) || arp[0].LastTS == nil || arp[0].LastTS.Time != ts2 {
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
	if res.status != http.StatusOK || len(arp.Items) != 1 || arp.Items[0].IP != "10.0.0.1" || arp.Items[0].Packets != 1 {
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

`internal/ingest/facts_e2e_test.go`（完整文件）：

```go
package ingest_test

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"testing"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestE2EFactsFromParsedCapture(t *testing.T) {
	e := newEnv(t)
	svc := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	srv := e.serve(t, svc)
	e.run(t, svc)

	httpFrame := sampleFrames()[0]
	clientMAC, err := net.ParseMAC(testpackets.SrcMAC)
	if err != nil {
		t.Fatal(err)
	}
	dhcp := &layers.DHCPv4{
		Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 0x3903f326,
		ClientHWAddr: clientMAC,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeDiscover)}),
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte("alice-laptop")),
			layers.NewDHCPOption(layers.DHCPOptClassID, []byte("MSFT 5.0")),
		},
	}
	frames := [][]byte{
		httpFrame,
		httpFrame,
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(68, 67), dhcp),
	}
	c := e.upload(t, srv, "facts.pcap", buildPcap(t, frames), "")
	e.waitStatus(t, srv, c.ID, model.StatusCompleted)

	page, err := e.st.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 4 {
		t.Fatalf("ListPackets = %+v, %v", page, err)
	}
	first, second := page.Items[0], page.Items[1]
	if first.Service != "http" || first.PayloadLen == 0 || second.TCPAnomalies&model.TCPAnomalyRetransmission == 0 {
		t.Errorf("packet facts: first=%+v second=%+v", first, second)
	}
	if page.Items[3].Service != "dhcp" {
		t.Errorf("DHCP packet service = %q, want dhcp", page.Items[3].Service)
	}

	var layers struct {
		Items []model.LayerStat `json:"items"`
	}
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/layers", &layers); code != http.StatusOK {
		t.Fatalf("layers status = %d", code)
	}
	foundHTTP := false
	for _, l := range layers.Items {
		if l.Parent == "eth/ipv4/tcp" && l.Layer == "http" && l.Packets == 2 {
			foundHTTP = true
		}
	}
	if !foundHTTP {
		t.Errorf("layers = %+v, want http under eth/ipv4/tcp with 2 packets", layers.Items)
	}

	var hosts model.HostStats
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/hosts", &hosts); code != http.StatusOK {
		t.Fatalf("hosts status = %d", code)
	}
	var client *model.HostStat
	for i := range hosts.Items {
		if hosts.Items[i].IP == testpackets.SrcIP {
			client = &hosts.Items[i]
		}
	}
	if client == nil {
		t.Fatalf("hosts = %+v, want %s", hosts.Items, testpackets.SrcIP)
	}
	if client.PacketsTx != 3 || client.TTL != 64 || client.OSGuess != "Linux/Unix/Android/iOS" || client.Hostname != "alice-laptop" {
		t.Errorf("client host = %+v", *client)
	}
	if len(client.MACs) != 1 || client.MACs[0].MAC != testpackets.SrcMAC || client.MACs[0].Vendor != "Raspberry Pi Foundation" || client.MACs[0].Packets != 4 {
		t.Errorf("client MACs = %+v", client.MACs)
	}
	if len(client.Ports) == 0 {
		t.Errorf("client ports = %+v, want at least one", client.Ports)
	}

	var arp struct {
		Items []model.ARPPair `json:"items"`
	}
	getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/hosts/arp", &arp)
	if len(arp.Items) != 1 || arp.Items[0].IP != testpackets.SrcIP || arp.Items[0].MAC != testpackets.SrcMAC {
		t.Errorf("ARP = %+v", arp.Items)
	}

	var dhcpEvents struct {
		Items []model.DHCPEvent `json:"items"`
	}
	getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/hosts/dhcp", &dhcpEvents)
	if len(dhcpEvents.Items) != 1 || dhcpEvents.Items[0].Kind != "Discover" || dhcpEvents.Items[0].Hostname != "alice-laptop" {
		t.Errorf("DHCP events = %+v", dhcpEvents.Items)
	}
}
```

在 `internal/ingest/worker_test.go` 里，把：

```go
	page, err := env.st.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 3, PageSize: 1000})
	if err != nil || page.Total != packetCount || len(page.Items) != packetCount-2000 || page.Items[len(page.Items)-1].Seq != packetCount {
		t.Errorf("third page = total %d items %d, %v", page.Total, len(page.Items), err)
	}
}
```

替换为：

```go
	page, err := env.st.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 3, PageSize: 1000})
	if err != nil || page.Total != packetCount || len(page.Items) != packetCount-2000 || page.Items[len(page.Items)-1].Seq != packetCount {
		t.Errorf("third page = total %d items %d, %v", page.Total, len(page.Items), err)
	}
	last := page.Items[len(page.Items)-1]
	if last.Service != "http" || last.PayloadLen == 0 || last.TCPAnomalies&model.TCPAnomalyRetransmission == 0 {
		t.Errorf("last packet facts = service %q payload_len %d anomalies %d", last.Service, last.PayloadLen, last.TCPAnomalies)
	}
	layers, err := env.st.LayerStats(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	foundEth, foundHTTP := false, false
	for _, l := range layers {
		if l.Parent == "" && l.Layer == "eth" && l.Packets == packetCount {
			foundEth = true
		}
		if l.Parent == "eth/ipv4/tcp" && l.Layer == "http" && l.Packets == packetCount {
			foundHTTP = true
		}
	}
	if !foundEth || !foundHTTP {
		t.Errorf("layer stats across batches = %+v, want eth and http counts of %d", layers, packetCount)
	}
	hosts, err := env.st.HostStats(context.Background(), c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if hosts.Total != 2 || hosts.Items[0].IP != "10.0.0.1" || hosts.Items[0].PacketsTx != packetCount {
		t.Errorf("host stats across batches = %+v, want 10.0.0.1 with %d sent packets", hosts, packetCount)
	}
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/store/ ./internal/api/ ./internal/ingest/`

Expected: 编译失败，`Store` 没有 `LayerStats`/`HostStats`/`ARPPairs`/`DHCPEvents`，API 没有新路由与 handler。

- [ ] **Step 3: 实现查询与 API**

`internal/store/facts.go`（整文件替换）：

```go
package store

import (
	"context"
	"database/sql"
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
	return nil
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

`internal/api/facts.go`（完整文件）：

```go
package api

import (
	"net/http"
)

func (a *API) layerStats(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	items, err := a.store.LayerStats(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) hostStats(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	limit, apiErr := queryInt(r, "limit", 100, 1, 500)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.HostStats(r.Context(), captureID, limit)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) hostARP(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	items, err := a.store.ARPPairs(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) hostDHCP(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	items, err := a.store.DHCPEvents(r.Context(), captureID)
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
	mux.HandleFunc("GET /api/v1/packets/{id}", a.getPacket)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/protocols", a.protocolStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/endpoints", a.endpointStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/conversations", a.conversationStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/timeline", a.timelineStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/layers", a.layerStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/hosts", a.hostStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/hosts/arp", a.hostARP)
	mux.HandleFunc("GET /api/v1/captures/{id}/hosts/dhcp", a.hostDHCP)

	// Without a method-less twin, a wrong-method request would fall through to the catch-all 404.
	for path, allow := range map[string]string{
		"/api/v1/health":                            "GET",
		"/api/v1/captures":                          "GET, POST",
		"/api/v1/captures/{id}":                     "GET, DELETE",
		"/api/v1/captures/{id}/packets":             "GET",
		"/api/v1/packets/{id}":                      "GET",
		"/api/v1/captures/{id}/stats/protocols":     "GET",
		"/api/v1/captures/{id}/stats/endpoints":     "GET",
		"/api/v1/captures/{id}/stats/conversations": "GET",
		"/api/v1/captures/{id}/stats/timeline":      "GET",
		"/api/v1/captures/{id}/stats/layers":        "GET",
		"/api/v1/captures/{id}/hosts":               "GET",
		"/api/v1/captures/{id}/hosts/arp":           "GET",
		"/api/v1/captures/{id}/hosts/dhcp":          "GET",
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

- [ ] **Step 4: 运行测试与静态检查**

Run: `gofmt -l . && go vet ./... && go test ./internal/store/ ./internal/api/ ./internal/ingest/`

Expected: `gofmt` 与 `vet` 无输出；三个包测试全部 PASS。

Run: `go test ./...`

Expected: 全仓库 PASS。

- [ ] **Step 5: 提交**

```bash
git add internal/store/facts.go internal/store/facts_query_test.go internal/api/facts.go internal/api/facts_test.go internal/ingest/facts_e2e_test.go internal/api/api.go internal/ingest/worker_test.go
git commit -m "feat: query protocol layers and host inventory facts"
```

---

### Task 6: 性能记录与全量验证

**Files:**
- Replace: `internal/ingest/perf_test.go`

**Interfaces:**
- Consumes: 任务 5 的 `LayerStats`/`HostStats`；既有 `TestPerformanceRecord`（`ACAPA_PERF=1` 时才运行）与 100 万包合成 pcap（60 字节以太网/IPv4/TCP 帧）。
- Produces: 性能测试在吞吐检查后额外断言 100 万包解析写入了协议分层事实（`eth/ipv4/tcp/http` 100 万包、5 字节载荷合计）与主机事实（2 个主机，`10.0.0.1` 发送 100 万包），并把事实摘要写入日志；记录本机实测吞吐与数据库体积。

- [ ] **Step 1: 扩展性能测试**

`internal/ingest/perf_test.go`（整文件替换）：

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
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/api"
	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
	"github.com/sre-zone/acapa/internal/testpackets"
)

// TestPerformanceRecord writes the record of spec section 14 on a synthetic pcap of one million packets: the ingest throughput, the database to pcap size ratio and the latency of the list, detail and stats endpoints. It is skipped unless ACAPA_PERF=1 because it takes minutes and writes millions of rows.
func TestPerformanceRecord(t *testing.T) {
	if os.Getenv("ACAPA_PERF") == "" {
		t.Skip("set ACAPA_PERF=1 to run the one-million-packet performance record")
	}
	const packetCount = 1_000_000
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	frame := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 80),
		gopacket.Payload([]byte("hello")))
	pcapPath := filepath.Join(e.dir, "perf.pcap")
	f, err := os.Create(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	for i := 0; i < packetCount; i++ {
		info := gopacket.CaptureInfo{Timestamp: base.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(frame), Length: len(frame)}
		if err := w.WritePacket(info, frame); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	c, err := e.st.CreateCapture(context.Background(), store.NewCapture{Name: "perf.pcap", Filename: "perf.pcap", Size: stat.Size(), SHA256: "perf", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(pcapPath, filepath.Join(e.uploads, strconv.FormatInt(c.ID, 10))); err != nil {
		t.Fatal(err)
	}

	svc := ingest.New(e.st, e.uploads, e.tmp, 1<<40)
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.Run(ctx)
	}()
	start := time.Now()
	svc.Notify()
	for {
		got, err := e.st.GetCapture(context.Background(), c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status == model.StatusFailed {
			t.Fatalf("perf capture failed: %s", got.Error)
		}
		if got.Status == model.StatusCompleted {
			break
		}
		if time.Since(start) > 20*time.Minute {
			t.Fatal("perf capture did not finish in 20 minutes")
		}
		time.Sleep(2 * time.Millisecond)
	}
	elapsed := time.Since(start)
	cancel()
	<-done
	throughput := float64(packetCount) / elapsed.Seconds()
	t.Logf("ingest: %d packets in %v = %.0f packets/s", packetCount, elapsed.Round(time.Millisecond), throughput)
	if throughput < 10000 {
		t.Errorf("ingest throughput %.0f packets/s is below the 10000 packets/s threshold of spec section 14", throughput)
	}
	layers, err := e.st.LayerStats(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	foundHTTP := false
	for _, l := range layers {
		if l.Parent == "eth/ipv4/tcp" && l.Layer == "http" && l.Packets == packetCount && l.Bytes == int64(packetCount*5) {
			foundHTTP = true
		}
	}
	if !foundHTTP {
		t.Errorf("layer facts after the perf parse do not contain http under eth/ipv4/tcp with %d packets: %+v", packetCount, layers)
	}
	hosts, err := e.st.HostStats(context.Background(), c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if hosts.Total != 2 || len(hosts.Items) != 2 || hosts.Items[0].IP != "10.0.0.1" || hosts.Items[0].PacketsTx != packetCount {
		t.Errorf("host facts after the perf parse = %+v, want 10.0.0.1 with %d sent packets", hosts, packetCount)
	}
	t.Logf("facts: %d layer rows, %d hosts; top host %s tx %d", len(layers), hosts.Total, hosts.Items[0].IP, hosts.Items[0].PacketsTx)

	var dbBytes, walBytes int64
	if info, err := os.Stat(filepath.Join(e.dir, "acapa.db")); err == nil {
		dbBytes = info.Size()
	}
	if info, err := os.Stat(filepath.Join(e.dir, "acapa.db-wal")); err == nil {
		walBytes = info.Size()
	}
	dbTotal := dbBytes + walBytes
	t.Logf("database: acapa.db %d + wal %d = %d bytes; pcap %d bytes; ratio %.3f", dbBytes, walBytes, dbTotal, stat.Size(), float64(dbTotal)/float64(stat.Size()))

	srv := httptest.NewServer(api.New(e.st, svc).Routes())
	defer srv.Close()
	baseURL := srv.URL
	packetsPath := "/api/v1/captures/" + strconv.FormatInt(c.ID, 10) + "/packets"
	var listPage struct {
		Items []struct {
			ID int64 `json:"id"`
		} `json:"items"`
	}
	measure := func(name, path string) {
		t.Helper()
		const runs = 3
		var total time.Duration
		var out []byte
		for i := 0; i < runs; i++ {
			begin := time.Now()
			resp, err := http.Get(baseURL + path)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			out, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			total += time.Since(begin)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s %s = %d: %s", name, path, resp.StatusCode, out)
			}
		}
		t.Logf("%s: %.1f ms (average of %d)", name, float64(total)/float64(runs)/float64(time.Millisecond), runs)
		if name == "list page" {
			if err := json.Unmarshal(out, &listPage); err != nil || len(listPage.Items) != 100 {
				t.Fatalf("list page body: %v, %d items", err, len(listPage.Items))
			}
		}
	}
	measure("list page", packetsPath+"?page=5000&page_size=100")
	if len(listPage.Items) == 0 {
		t.Fatal("list page returned no packets")
	}
	measure("packet detail", "/api/v1/packets/"+strconv.FormatInt(listPage.Items[0].ID, 10))
	measure("stats protocols", "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/protocols")
	measure("stats endpoints", "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/endpoints")
	measure("stats conversations", "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/conversations")
	measure("stats timeline", "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/timeline")
}
```

- [ ] **Step 2: 运行全量测试**

Run: `gofmt -l . && go vet ./... && go test ./...`

Expected: `gofmt` 与 `vet` 无输出；全仓库 PASS（`TestPerformanceRecord` 未设 `ACAPA_PERF` 时跳过）。

- [ ] **Step 3: 运行 100 万包性能记录**

Run: `ACAPA_PERF=1 go test ./internal/ingest/ -run TestPerformanceRecord -v -timeout 30m`

Expected: PASS；吞吐 ≥10000 包/秒；日志包含 `facts:` 行且 `http under eth/ipv4/tcp` 与两个主机断言通过。把吞吐、库/pcap 比值与接口耗时记入报告。

- [ ] **Step 4: 提交**

```bash
git add internal/ingest/perf_test.go
git commit -m "test: assert facts in the million-packet performance record"
```

---

## 执行后修订（2026-12-16）

计划于 2026-12-16 按 Subagent-driven 执行完毕：6 个任务各过一次独立评审；任务 2、任务 3 各有一轮评审修复并定向复审通过；整分支终审结论是可合并但需修复（2 个 Important + 3 个要求立即修的 Minor），随后完成唯一一轮终审修复（提交 `47bc630`）并复审通过。快进合并回 `main`（`47bc630`）；合并后验证：`gofmt -l .` 与 `go vet ./...` 无输出、`go test -count=1 ./...` 全绿（`--- PASS` 行数 221，起点 192）、100 万包性能测试通过（13,105 包/秒）、前端 35 个 Vitest 与 1 个 Playwright 验收仍然通过。下面是执行结果与计划文字不一致的地方，以这里为准；各任务里的代码保持计划写作时的原样，当前代码以仓库为准。

### 代码与计划不同的地方（评审驱动的修复）

1. **任务 2（提交 `2fd159b`）**
   - `internal/decode/facts.go`：`layerSpans` 跳过 gopacket 在 `ICMPv6` 头后附加的消息类型子层（与解码的 `layers` 列一致），避免每个 ICMPv6 包出现两个 `icmpv6` span；新增 `TestLayerSpansICMPv6`。
   - `checksumBad`：UDP 校验和为 0 时仅 IPv4 视为有效，IPv6 按 RFC 8200 置 `checksum_bad`；只校验最外层 IPv4 头（内层隧道 IPv4 只更新伪首部/分片状态）；ICMPv4/ICMPv6 在分片时也跳过校验。新增 `TestZeroUDPChecksum`、`TestOuterIPv4ChecksumOnly`、`TestFragmentedICMPv6SkipsChecksum`。
2. **任务 3（提交 `489a1d2`）**
   - `internal/analyze/analyze.go`：SYN 带载荷时载荷区间从 `seq+1` 起算，修正 `expected`/区间偏移 1 的误差；方向流键无条件带上 `srcIP`/`dstIP`（只对端口做 nil 保护）。新增 `TestSYNWithPayloadSequence`、`TestTCPSequenceWrapAround`。
3. **终审修复（提交 `47bc630`）**
   - `internal/analyze/analyze.go`：新增 `Snapshot()`（返回批事实但不清理）与 `ResetBatch()`（清空批累计、保留 TCP 状态与路径缓存），`Take()` 等价于两者；`addInterval` 改为保持有序合并不变的增量实现（顺序流 O(1) 尾快路径，乱序二分查找局部合并），`overlaps` 在 `iv.start >= end` 时提前退出。新增 `TestSnapshotAndResetBatch`、`TestTCPManyGappedIntervals`。
   - `internal/ingest/worker.go`：flush 改为 `Snapshot()` → `InsertBatch` 成功后再 `ResetBatch()`（取消/入库失败时行与事实都保留，重试/关闭时一起写入）；批满判断（按 `len(p.Data)`）移到 `decodeRow` 之前，避免下一包的 `Observe` 落进上一批；`decodeRow` 先做 `MarshalNode` 与 raw 拷贝再 `Observe`，避免编码 panic 记录未入库包的事实。`TestWorkerStopsAndRequeuesWhenCancelled` 追加取消后 3 包事实保留与重解析后 5 包事实不重复的断言。
   - `internal/decode/facts.go`：TCP 头 <20 字节、UDP 头 <8 字节时跳过该校验和（不再误报截断头为 `checksum_bad`）；新增截断 TCP/UDP 测试（配合有效 IPv4 头校验和）。
   - `internal/model/oui.go` → `internal/model/facts.go`：`TCPFlag*` 与 `TCPAnomaly*` 常量移到 spec 指定的 `facts.go`。
   - `internal/ingest/perf_test.go`：`facts:` 日志对 `hosts.Items[0]` 做非空保护。

### 计划文字不准确的地方

- 验证记录里的重放测试数 197、202、205、207、212、212 不含评审修复新增的测试；执行后最终 `--- PASS` 行数为 221（任务 2 修复 +4、任务 3 修复 +2、终审修复 +3）。
- 任务 3 只给了 `Take()`；实际最终 API 还包含 `Snapshot()`/`ResetBatch()`，worker 用的是它们（不是 `Take()`）。
- 任务 4 的 worker 片段在 `decodeRow` 里 `Observe` 且先解码后判断批满，并先 `Take()` 再入库；最终代码按终审修复调整了顺序与清理时机（见上）。
- 任务 6 重放时测得 13,868 包/秒；执行任务 6 实测 13,075 包/秒（1 分 16.5 秒）；合并后 `main` 上复测 13,105 包/秒（1 分 16.3 秒）。事实日志 `facts: 4 layer rows, 2 hosts; top host 10.0.0.1 tx 1000000`；`acapa.db` 6,477,684,736 + WAL 13,443,592 = 6,491,128,328 字节，pcap 76,000,024 字节，比值 85.410；接口耗时：列表翻页 84.9 ms、单包详情 0.6 ms、协议统计 0.2 ms、端点统计 1461.7 ms、会话统计 2365.7 ms、时间轴 461.9 ms。

### 与 spec 相关、需要知道的

- spec §17 已同步：阶段 1 标为已完成；§17.1.2 补充 ICMPv6 子层去重与校验和细则（最外层 IPv4、IPv6 UDP 零校验和非法、短头跳过、分片跳过）；§17.1.3 补充 SYN 消耗一个序号、增量区间合并、`Snapshot`/`ResetBatch` 与批次提交语义。
- 新增 API 已可用（供阶段 2 前端消费）：`GET /api/v1/captures/{id}/stats/layers`、`/hosts?limit=`（默认 100 最大 500）、`/hosts/arp`、`/hosts/dhcp`；`model.Packet` JSON 新增 `tcp_flags`、`tcp_anomalies`、`payload_len`、`malformed`、`checksum_bad`、`service`。
- 旧数据库自动迁移 002；已有捕获的新事实表为空、新列为默认值，重新上传或重新解析后填充（本阶段不自动回填旧捕获）。
- OUI 厂商表是内置的常见条目（24 条），不是完整 IEEE 数据库；`os_guess` 只按 TTL 启发式；服务识别端口表按 spec 17.1.2 的固定列表；非 HTTP/DNS/TLS/mDNS/DHCP/NTP/SIP 之外的协议没有新增协议树解码器。

### 搁置的次要问题（评审裁定可以等）

- 任务 1：`StartCapture` 注释仍只说删除包（未提 6 张事实表）。
- 任务 2：ICMPv6 分片校验跳过分支是防御性的（gopacket 在 IPv6 Fragment 头处停止解码）；截断 TCP/UDP 测试断言端到端结果而非直接命中新增的短头 guard。
- 任务 3：`addInterval` 的额外覆盖缺口（同 IP 源目主机双计、非纯 ACK 不参与重复 ACK 状态、IPv6 主机聚合）；`Analyzer` 注释仍写"drained by Take"；端口复用到同一 4 元组但新 SYN 序号不同时不会重置流状态（按 spec 的方向流定义）；大量不同流时分析器 map 无淘汰上限。
- 任务 4：DHCP 冲突覆盖分支未测（同一捕获内 seq 不重复）；无 `InsertBatch` 回滚原子性测试；`insertFacts` 的 `defer stmt.Close()` 最多同时持有 6 条 prepared statement 到函数结束；取消测试未注入 `InsertBatch` 失败，靠代码结构保证。
- 任务 5：缺失捕获的 store 测试只判 `err != nil` 而非 `errors.Is(ErrNotFound)`；`HostStats` 每主机 3 次附加查询（N+1）且 `capture_dhcp` 无 `(capture_id, mac)/(capture_id, ip)` 索引；测试缺口（空数组 `[]`、`null` 时间戳、ARP/DHCP 多行排序、仅 IP 的 hostname 匹配、`/hosts` 默认/边界/非数字 limit）；e2e 的 ARP/DHCP 调用未检查 HTTP 状态。
- 任务 6：perf 测试 `foundHTTP` 循环没有 break 也未断言全部 4 层行。

### 留给阶段 2（数据包工作台与流量总览）的事项

- 前端尚未消费六个新字段与四个新端点；协议分层页、主机清单页、数据包筛选 chips（SYN/RST/零窗口/重传/畸形/校验错/载荷>0/明文端口）可直接基于 `packets` 新列与 `/stats/layers`、`/hosts*` 实现。
- 需要新增的过滤能力（如按 `tcp_flags`/`tcp_anomalies`/`malformed`/`checksum_bad`/`service` 过滤，以及显示过滤器表达式）尚未加入 `PacketFilter`/API，留给阶段 2 计划。
- 主机端口表按字节/包数排序最多返回 16 个；主机 TTL 只取源方向最大值；只出现在 ARP 的 IP 不进主机表（进 `/hosts/arp` 与 MAC 映射）。

