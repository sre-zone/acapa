# 数据包工作台增强与显示过滤器 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 PacketLens 阶段 2a：为数据包工作台增加迁移 003 的 `app_flags`、Wireshark 风格显示过滤器表达式与 19 个快捷 chips、源/目的端口列、8 列服务端稳定排序、过滤结果流式导出 CSV/pcap，并用扩展后的 Playwright 验收覆盖这些交互。

**Architecture:** 后端新增 `internal/filter` 把显示过滤器编译成只含固定列名与 `?` 占位符的 SQLite 条件；`model.PacketFilter` 增加表达式片段与排序字段，`internal/store` 在 `init` 注册确定性 CIDR 函数 `acapa_ip_in_cidr`，`ListPackets` 按白名单列排序、`StreamPackets` 按 `seq` 流式回调原始包；`internal/api` 解析 `filter`/`sort`/`order` 并新增 CSV/pcap 导出；`internal/decode` 记录 `app_flags`（HTTP 请求/响应、TLS 握手）。前端把 `filter`/`sort`/`order` 放进 URL 状态，过滤面板提供表达式输入与快捷 chips，数据包表增加端口列、服务端排序与导出下拉。

**Tech Stack:** Go 1.27.5、`modernc.org/sqlite` v1.64.0（自定义确定性标量函数）、`github.com/gopacket/gopacket` v1.8.1（`pcapgo.NewWriterNanos`）、React 19 + TypeScript + antd 6 + Vitest + Playwright。不新增依赖。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md` 第 17.2 节（阶段 2a），以及第 5、8、9、11、12、14 节的既有约束。

**验证记录:** 计划写完后，把这份文档里的代码块原样抽出来，在仓库之外的临时副本上按任务重放：每个任务的 RED 检查点均按预期失败，GREEN 检查点通过；各任务结束时 Go 测试 `--- PASS` 行数依次为 223、225、230、233、233、233，前端 Vitest 在任务 5/6 为 39 个通过，任务 6 的 Playwright 验收 1 个通过。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 17.2.1 迁移 003 与 `app_flags`（HTTP 请求/响应、TLS 握手、旧库升级、store 贯通） | 任务 1 |
| 17.2.2 显示过滤器语法、谓词/字段表、CIDR、端口 NULL 安全、错误与限制 | 任务 2、任务 3 |
| 17.2.3 列表 `filter`/`sort`/`order` 参数与 SQL 排序、`StreamPackets` | 任务 3 |
| 17.2.4 CSV/pcap 导出接口、响应头、流式写出与校验顺序 | 任务 4 |
| 17.2.5 前端 URL 状态、chips 定义、过滤面板、端口列/排序/导出与 Playwright 验收 | 任务 5、任务 6 |

## Global Constraints

- 模块路径 `github.com/sre-zone/acapa`，Go 1.27.5；不新增依赖，`go.mod` 和 `go.sum` 不变；`web/pnpm-lock.yaml` 不手改。
- 新增 Go 源文件以 `cmd/root.go` 顶部的 MIT 许可头开头（第 1–21 行，后跟空行）；本计划的新 Go 文件代码块已包含许可头。`web/` 下的文件不加许可头。SQL 迁移文件不加许可头。
- Go 代码通过 `gofmt -l .`（无输出）与 `go vet ./...`；前端通过 `npx tsc --noEmit`、`pnpm test`、`pnpm build`；验收前先构建前端，再运行 `pnpm e2e`。
- 不改 v1 已有 API 路径、错误响应结构（`{"error":{"code","message"}}`）与包列语义；只做增量字段与路由。捕获不存在返回 404 `not_found`，非法参数返回 400 `bad_request`，错误方法返回 405 `method_not_allowed` 且带 `Allow`。
- 过滤器编译结果中用户输入只能出现在 `?` 绑定参数里；不允许把输入拼进 SQL 文本。排序/字段/表名映射必须是固定白名单。
- 默认不写代码注释；只在原因不明显时写一行。
- 提交信息用英文：`feat:`、`test:`、`fix:`。每次只 `git add` 任务里列出的文件。
- 每个任务结束时都必须保持全仓测试通过；前端构建产物 `internal/webui/dist/` 不入库。

## Review Focus

以下是主流程测试不会自然覆盖、但很容易出错的输入或情形。每一条都在对应任务里补了测试。

1. **过滤器语义与安全边界**：`NOT` 必须保留子条件的绑定参数（`!(tcp.port==80 && ip.addr==10.0.0.0/8)`），未知字段/操作符、超长表达式、嵌套过深、未闭合引号/括号、非法 IP/CIDR/端口/数字/布尔都返回带原因的 400；CIDR 同时支持 IPv4/IPv6，`ip.addr` 展开源与目的；端口 `!=` 与否定对无端口包的行为由 `COALESCE` 固定；`contains` 转义 `%`/`_`/`\`。测试在任务 2 的 `TestCompile`、`TestCompileRejectsInvalidExpressions`，任务 3 的 `TestListPacketsFilterExpressions`、`TestListPacketsRejectsInvalidFilterAndSort`、`TestListPacketsRejectsInvalidParameters`。
2. **`app_flags` 生命周期**：旧库从 002 升级到 003 时已有包保留且 `app_flags=0`；HTTP 请求/响应分别置 1/2，TLS 握手记录置 4，TLS 应用数据不置位；重新解析的抓包由真实解码路径写入，并通过快捷 chip“HTTP 请求”在浏览器端到端验证。测试在任务 1 的 `TestAppFlagBits`、`TestPacketJSON`、`TestAppFlags`、`TestInsertPacketsStoresPacketFactColumns`、`TestOpenCreatesSchemaAndAppliesPragmas`、`TestOpenUpgradesVersion1Database`，任务 6 的 Playwright 验收。
3. **排序与分页稳定性**：`sort`/`order` 只接受白名单值；非 `seq` 排序并列时追加 `seq ASC`，默认仍为 `seq ASC`；切换排序回到第 1 页并清除选中包；导出忽略分页参数且始终 `seq ASC`。测试在任务 3 的 `TestListPacketsSorting`、`TestListPacketsFilterSortAPI`，任务 4 的 `TestExportPacketsCSV`（`page=2&page_size=1` 仍导出 2 行），任务 6 的 Playwright 排序断言。
4. **导出流式与协议细节**：非法 `format`/过滤/排序与不存在的捕获必须在校验阶段返回 JSON 错误（4xx），不能先写 CSV/pcap 响应头；CSV 引号转义、空端口、UTC RFC3339Nano 时间正确；pcap 链路类型为捕获的 `link_type`、纳秒时间戳一致、`CaptureLength=len(raw)` 且 `Length=max(wire_len,len(raw))`；流式回调错误中止。测试在任务 4 的 `TestExportPacketsCSV`、`TestExportPacketsPCAP`、`TestExportPacketsValidation`，任务 3 的 `TestStreamPackets`。
5. **前端状态与回归**：URL 参数非法时回退默认但不丢弃合法 filter；chips 只在表达式精确匹配时高亮，点击 chip 立即应用当前结构化条件并回到第 1 页；重置清空过滤、排序并恢复默认分页大小；导出菜单使用当前过滤条件；既有的协议多选、关键字、刷新保留、相对/绝对时间、↑↓ 移动、协议树与十六进制联动、删除流程都不能回归。测试在任务 5 的 `filters.test.ts`、`packetChips.test.ts`，任务 6 的 `web/e2e/acceptance.spec.ts`。

---


### Task 1: 迁移 003、app_flags 与包级事实字段贯通

**Files:**
- Create: `internal/store/migrations/003_app_flags.sql`
- Modify: `internal/model/packet.go`
- Modify: `internal/model/facts.go`
- Modify: `internal/decode/decode.go`
- Modify: `internal/decode/facts.go`
- Modify: `internal/store/packets.go`
- Test: `internal/model/model_test.go`
- Test: `internal/model/facts_test.go`
- Test: `internal/decode/facts_test.go`
- Test: `internal/store/packet_facts_test.go`
- Test: `internal/store/store_test.go`

**Interfaces:**
- Consumes: 既有 `schema_migrations` 迁移机制（当前最高版本 002）、`decode.Packet` 的层列表、`model.Packet`、`store.packetColumns` 与 `scanPacket`。
- Produces: 迁移 003 的 `packets.app_flags INTEGER NOT NULL DEFAULT 0`；`model.AppFlagHTTPRequest=1`、`AppFlagHTTPResponse=2`、`AppFlagTLSHandshake=4`；`model.Packet.AppFlags uint32`（JSON `app_flags`）；`decode` 在解码时为 HTTP 请求/响应与 TLS 握手置位；store 的插入、列表、详情与后续流式查询都读写该列。

先给包表补一个应用层事件位掩码 `app_flags`，让后续过滤器可以表达 `http.request`、`http.response`、`tls.handshake`，同时为阶段 3 的应用层提取留好增量迁移模式。

- [ ] **Step 1: 写失败测试**

五个测试文件补充 `app_flags` 的位常量、JSON 序列化、解码规则、store 读写与旧库升级断言：模型测试先引用尚不存在的 `AppFlag*` 常量，因此这一阶段会编译失败。

`internal/model/model_test.go`（整文件替换）：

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
		Malformed: true, ChecksumBad: true, Service: "http", AppFlags: AppFlagHTTPRequest | AppFlagTLSHandshake,
	}
	got, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(`{"id":42,"capture_id":1,"seq":1,"timestamp":"2026-07-29T11:58:42.123456000Z","ts_ns":"%d","cap_len":74,"wire_len":74,"src":"192.168.1.66","dst":"192.168.1.10","src_mac":"b8:27:eb:11:22:33","dst_mac":"ff:ff:ff:ff:ff:ff","src_ip":"192.168.1.66","dst_ip":"192.168.1.10","src_port":52100,"dst_port":80,"network":"IPv4","transport":"TCP","protocol":"HTTP","info":"GET / HTTP/1.1","layers":["eth","ipv4","tcp","http"],"tcp_flags":18,"tcp_anomalies":1,"payload_len":12,"malformed":true,"checksum_bad":true,"service":"http","app_flags":5}`, ts.UnixNano())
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

`internal/model/facts_test.go`（整文件替换）：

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
```

`internal/decode/facts_test.go`（整文件替换）：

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
	data := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), gopacket.Payload(make([]byte, 6)))
	res := decodeFrame(t, data, layers.LinkTypeEthernet)
	if !res.Packet.Malformed {
		t.Errorf("truncated TCP header: malformed = false, want true")
	}
	if res.Packet.ChecksumBad {
		t.Errorf("truncated TCP header: checksum_bad = true, want false")
	}
}

func TestTruncatedUDPHeaderNotChecksumBad(t *testing.T) {
	data := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), gopacket.Payload(make([]byte, 4)))
	res := decodeFrame(t, data, layers.LinkTypeEthernet)
	if res.Packet.ChecksumBad {
		t.Errorf("truncated UDP header: checksum_bad = true, want false")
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

func TestLayerSpansICMPv6(t *testing.T) {
	data := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6), &layers.ICMPv6{TypeCode: 128 << 8}, gopacket.Payload([]byte{0, 1, 0, 2}))
	res := decodeFrame(t, data, layers.LinkTypeEthernet)
	var names []string
	for _, span := range res.Layers {
		names = append(names, span.Name)
	}
	if want := []string{"eth", "ipv6", "icmpv6"}; !reflect.DeepEqual(names, want) {
		t.Errorf("layer spans = %v, want %v", names, want)
	}
	if want := len(data) - 14 - 40; len(res.Layers) != 3 || res.Layers[2].Bytes != want {
		t.Errorf("layer spans = %+v, want last bytes %d", res.Layers, want)
	}
	if res.Packet.ChecksumBad {
		t.Error("valid ICMPv6 echo has checksum_bad = true")
	}
}

func TestZeroUDPChecksum(t *testing.T) {
	zeroBytes := func(data []byte, at int) []byte {
		out := append([]byte(nil), data...)
		out[at], out[at+1] = 0, 0
		return out
	}
	ipv4 := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi!")))
	if decodeFrame(t, zeroBytes(ipv4, 14+20+6), layers.LinkTypeEthernet).Packet.ChecksumBad {
		t.Error("IPv4 UDP zero checksum reported as bad")
	}
	ipv6 := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi!")))
	if !decodeFrame(t, zeroBytes(ipv6, 14+40+6), layers.LinkTypeEthernet).Packet.ChecksumBad {
		t.Error("IPv6 UDP zero checksum not reported as bad")
	}
}

func TestOuterIPv4ChecksumOnly(t *testing.T) {
	data := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolIPv4), testpackets.IPv4(layers.IPProtocolICMPv4), &layers.ICMPv4{TypeCode: 8 << 8, Id: 1, Seq: 1}, gopacket.Payload([]byte("ping")))
	corrupt := func(at int) []byte {
		out := append([]byte(nil), data...)
		out[at] ^= 0x01
		return out
	}
	if decodeFrame(t, corrupt(14+20+10), layers.LinkTypeEthernet).Packet.ChecksumBad {
		t.Error("corrupt inner IPv4 header checksum reported as bad")
	}
	if !decodeFrame(t, corrupt(14+10), layers.LinkTypeEthernet).Packet.ChecksumBad {
		t.Error("corrupt outer IPv4 header checksum not reported as bad")
	}
	res := decodeFrame(t, corrupt(14+20+10), layers.LinkTypeEthernet)
	ipv4s := 0
	for _, span := range res.Layers {
		if span.Name == "ipv4" {
			ipv4s++
		}
	}
	if ipv4s != 2 {
		t.Fatalf("nested packet has %d ipv4 spans, want 2", ipv4s)
	}
}

func TestFragmentedICMPv6SkipsChecksum(t *testing.T) {
	data := buildSigned(t,
		testpackets.Ethernet(layers.EthernetTypeIPv6),
		testpackets.IPv6(layers.IPProtocolIPv6Fragment),
		&layers.IPv6Fragment{NextHeader: layers.IPProtocolICMPv6, Identification: 0x12345678},
		&layers.ICMPv6{TypeCode: 128 << 8},
		gopacket.Payload([]byte{0, 1, 0, 2}))
	corrupt := append([]byte(nil), data...)
	corrupt[14+40+8+2] ^= 0x01
	res := decodeFrame(t, corrupt, layers.LinkTypeEthernet)
	if res.Packet.ChecksumBad {
		t.Error("fragmented ICMPv6 checksum reported as bad")
	}
	fragSpans := 0
	for _, span := range res.Layers {
		if span.Name == "ipv6_frag" {
			fragSpans++
		}
	}
	if fragSpans != 1 {
		t.Fatalf("fragmented packet has %d ipv6_frag spans, want 1", fragSpans)
	}
}

func TestAppFlags(t *testing.T) {
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	response := []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	hello := testpackets.TLSClientHello()
	applicationData := []byte{0x17, 0x03, 0x03, 0x00, 0x01, 0x00}
	tcp := func(sport, dport uint16) *layers.TCP {
		v := testpackets.TCP(sport, dport)
		v.PSH, v.ACK = true, true
		return v
	}
	cases := []struct {
		name string
		data []byte
		want uint32
	}{
		{"HTTP request", buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp(40000, 80), gopacket.Payload(request)), model.AppFlagHTTPRequest},
		{"HTTP response", buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp(80, 40000), gopacket.Payload(response)), model.AppFlagHTTPResponse},
		{"TLS handshake", buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp(40000, 443), gopacket.Payload(hello)), model.AppFlagTLSHandshake},
		{"TLS application data", buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp(40000, 443), gopacket.Payload(applicationData)), 0},
		{"DNS", buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 53), gopacket.Payload(testpackets.DNSQuery(1, "example.com"))), 0},
	}
	for _, tc := range cases {
		if got := decodeFrame(t, tc.data, layers.LinkTypeEthernet).Packet.AppFlags; got != tc.want {
			t.Errorf("%s: app_flags = %d, want %d", tc.name, got, tc.want)
		}
	}
}
```

`internal/store/packet_facts_test.go`（整文件替换）：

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
			PayloadLen: 42, Malformed: true, ChecksumBad: true, Service: "http", AppFlags: model.AppFlagHTTPRequest | model.AppFlagTLSHandshake,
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
		!p.Malformed || !p.ChecksumBad || p.Service != "http" || p.AppFlags != model.AppFlagHTTPRequest|model.AppFlagTLSHandshake {
		t.Errorf("stored packet facts = %+v", p)
	}
	detail, err := s.GetPacket(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Service != "http" || detail.TCPFlags != row.Packet.TCPFlags || !detail.Malformed || !detail.ChecksumBad || detail.AppFlags != row.Packet.AppFlags {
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
	for table, want := range map[string]int{"captures": 1, "schema_migrations": 3} {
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
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&applied); err != nil || applied != 3 {
		t.Fatalf("schema_migrations count = %d, %v; want 3", applied, err)
	}
	page, err := s.ListPackets(ctx, 1, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("ListPackets after upgrade = %+v, %v; want the old packet", page, err)
	}
	p := page.Items[0]
	if p.Info != "old" || p.TCPFlags != 0 || p.TCPAnomalies != 0 || p.PayloadLen != 0 || p.Malformed || p.ChecksumBad || p.Service != "" || p.AppFlags != 0 {
		t.Errorf("packet after upgrade = %+v", p)
	}
	if _, err := s.db.ExecContext(ctx, `SELECT COUNT(*) FROM capture_layers`); err != nil {
		t.Errorf("capture_layers missing after upgrade: %v", err)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/model/ ./internal/decode/ ./internal/store/`

Expected: FAIL（编译失败：`undefined: AppFlagHTTPRequest` 等）。

- [ ] **Step 3: 写实现**

新增迁移 003，并在模型、解码事实与 store 列清单/扫描/插入路径上贯通 `AppFlags`。`tls.handshake` 的判定只看 TLS 层内容首字节是否为 `0x16`（handshake 记录），避免把应用数据误标为握手。

`internal/store/migrations/003_app_flags.sql`（完整文件）：

```sql
ALTER TABLE packets ADD COLUMN app_flags INTEGER NOT NULL DEFAULT 0;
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
	AppFlags     uint32   `json:"app_flags"`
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

`internal/model/facts.go`（整文件替换）：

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
	pkt.AppFlags = appFlagsOf(ls)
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

`internal/decode/facts.go`（整文件替换）：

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
	for i, l := range ls {
		if i > 0 && ls[i-1].LayerType() == layers.LayerTypeICMPv6 && strings.HasPrefix(l.LayerType().String(), "ICMPv6") {
			continue
		}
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
	ipv4Seen := false
	for _, l := range ls {
		switch v := l.(type) {
		case *layers.IPv4:
			netLayer = v
			fragmented = v.Flags&layers.IPv4MoreFragments != 0 || v.FragOffset != 0
			if ipv4Seen {
				continue
			}
			ipv4Seen = true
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
			if fragmented || netLayer == nil || len(v.LayerContents()) < 20 {
				continue
			}
			if err := v.SetNetworkLayerForChecksum(netLayer); err != nil {
				continue
			}
			if err, res := v.VerifyChecksum(); err == nil && !res.Valid {
				return true
			}
		case *layers.UDP:
			if fragmented || netLayer == nil || len(v.LayerContents()) < 8 {
				continue
			}
			if v.Checksum == 0 {
				if _, ok := netLayer.(*layers.IPv4); !ok {
					return true
				}
				continue
			}
			if err := v.SetNetworkLayerForChecksum(netLayer); err != nil {
				continue
			}
			if err, res := v.VerifyChecksum(); err == nil && !res.Valid {
				return true
			}
		case *layers.ICMPv4:
			if fragmented {
				continue
			}
			if err, res := v.VerifyChecksum(); err == nil && !res.Valid {
				return true
			}
		case *layers.ICMPv6:
			if fragmented || netLayer == nil {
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

func appFlagsOf(ls []gopacket.Layer) uint32 {
	for _, l := range ls {
		switch l.LayerType() {
		case prototree.LayerTypeHTTPRequest:
			return model.AppFlagHTTPRequest
		case prototree.LayerTypeHTTPResponse:
			return model.AppFlagHTTPResponse
		case layers.LayerTypeTLS:
			if c := l.LayerContents(); len(c) > 0 && c[0] == 0x16 {
				return model.AppFlagTLSHandshake
			}
		}
	}
	return 0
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
	network, transport, protocol, info, layers, tcp_flags, tcp_anomalies, payload_len, malformed, checksum_bad, service, app_flags`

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
		network, transport, protocol, info, layers, tcp_flags, tcp_anomalies, payload_len, malformed, checksum_bad, service, app_flags)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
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
			p.TCPFlags, p.TCPAnomalies, p.PayloadLen, boolInt(p.Malformed), boolInt(p.ChecksumBad), p.Service, p.AppFlags)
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
		appFlags     uint32
		layers       string
		tree         []byte
		raw          []byte
	)
	dests := []any{&d.ID, &d.CaptureID, &d.Seq, &ns, &d.CapLen, &d.WireLen, &d.Src, &d.Dst, &d.SrcMAC, &d.DstMAC, &d.SrcIP, &d.DstIP,
		&d.SrcPort, &d.DstPort, &d.Network, &d.Transport, &d.Protocol, &d.Info, &layers,
		&tcpFlags, &tcpAnomalies, &payloadLen, &malformed, &checksumBad, &d.Service, &appFlags}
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
	d.AppFlags = appFlags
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

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `go test -count=1 ./...`

Expected: PASS（全仓 Go 测试；`--- PASS` 行数从 221 增至 223）。

- [ ] **Step 5: 提交**

```bash
git add internal/store/migrations/003_app_flags.sql internal/model/packet.go internal/model/facts.go internal/decode/decode.go internal/decode/facts.go internal/store/packets.go internal/model/model_test.go internal/model/facts_test.go internal/decode/facts_test.go internal/store/packet_facts_test.go internal/store/store_test.go
git commit -m "feat: store application-layer flags on packets"
```

---

### Task 2: 显示过滤器表达式编译器

**Files:**
- Create: `internal/filter/filter.go`
- Test: `internal/filter/filter_test.go`

**Interfaces:**
- Consumes: 标准库 `net/netip`、`strconv`、`strings`；不改数据库。
- Produces: `filter.Compile(expr string) (where string, args []any, err error)` 与常量 `filter.CIDRFunc = "acapa_ip_in_cidr"`；支持布尔运算、比较、字符串 `contains`、协议/IP/CIDR/MAC/端口/整数/布尔/位字段谓词，编译为参数化 SQLite 条件；长度 512 字节、128 token、嵌套 16 层上限。

这一任务实现显示过滤器的词法、语法与 SQL 编译。编译结果只含固定列名、固定 SQL 片段与 `?` 占位符，用户输入全部通过参数绑定传递。

- [ ] **Step 1: 写失败测试**

新增表驱动测试覆盖优先级、括号、否定参数保留、CIDR/端口/位字段编译、LIKE 转义、空表达式与全部错误分支。

`internal/filter/filter_test.go`（完整文件）：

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

package filter

import (
	"reflect"
	"strings"
	"testing"
)

func TestCompile(t *testing.T) {
	cases := []struct {
		expr string
		sql  string
		args []any
	}{
		{"", "", nil},
		{"   ", "", nil},
		{"tcp", "(transport = 'TCP')", nil},
		{"tcp.port == 443", "(COALESCE(src_port = ?, 0) OR COALESCE(dst_port = ?, 0))", []any{int64(443), int64(443)}},
		{"tcp.srcport>=1024 && udp.dstport<53", "(COALESCE(src_port >= ?, 0) AND COALESCE(dst_port < ?, 0))", []any{int64(1024), int64(53)}},
		{"tcp.port==443 && ip.addr==192.168.1.0/24",
			"((COALESCE(src_port = ?, 0) OR COALESCE(dst_port = ?, 0)) AND (acapa_ip_in_cidr(src_ip, ?) OR acapa_ip_in_cidr(dst_ip, ?)))",
			[]any{int64(443), int64(443), "192.168.1.0/24", "192.168.1.0/24"}},
		{"ip.src==10.0.0.1", "(src_ip = ?)", []any{"10.0.0.1"}},
		{"ip.src!=10.0.0.0/8", "NOT (acapa_ip_in_cidr(src_ip, ?))", []any{"10.0.0.0/8"}},
		{"ip.addr==2001:db8::1", "(src_ip = ? OR dst_ip = ?)", []any{"2001:db8::1", "2001:db8::1"}},
		{"eth.addr == AA:BB:CC:DD:EE:FF", "(src_mac COLLATE NOCASE = ? OR dst_mac COLLATE NOCASE = ?)", []any{"aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff"}},
		{"http.request", "(app_flags & 1) != 0", nil},
		{"http.request == false", "(app_flags & 1) = 0", nil},
		{"tcp.flags.syn && !tcp.flags.ack", "((tcp_flags & 2) != 0 AND NOT ((tcp_flags & 16) != 0))", nil},
		{"tcp.analysis.retransmission", "(tcp_anomalies & 1) != 0", nil},
		{"tcp.flags == 24", "tcp_flags == ?", []any{int64(24)}},
		{"frame.number>=10 && frame.len<=100", "(seq >= ? AND wire_len <= ?)", []any{int64(10), int64(100)}},
		{"payload_len > 0", "payload_len > ?", []any{int64(0)}},
		{"malformed", "(malformed = 1)", nil},
		{"malformed != true", "malformed = ?", []any{0}},
		{"protocol == HTTP", "protocol COLLATE NOCASE = ?", []any{"HTTP"}},
		{"service == dns", "service COLLATE NOCASE = ?", []any{"dns"}},
		{"info contains \"GET /\"", `info LIKE ? ESCAPE '\'`, []any{"%GET /%"}},
		{"info contains 100%_x", `info LIKE ? ESCAPE '\'`, []any{`%100\%\_x%`}},
		{"dns || tls.handshake || (arp && !malformed)",
			"((((service IN ('dns', 'mdns') OR protocol = 'DNS')) OR (app_flags & 4) != 0) OR ((protocol = 'ARP') AND NOT ((malformed = 1))))",
			nil},
		{"syn_no_ack", "((tcp_flags & 2) != 0 AND (tcp_flags & 16) = 0)", nil},
		{"not (tcp or udp)", "NOT (((transport = 'TCP') OR (transport = 'UDP')))", nil},
		{"!(tcp.port==80 && ip.addr==10.0.0.0/8)", "NOT (((COALESCE(src_port = ?, 0) OR COALESCE(dst_port = ?, 0)) AND (acapa_ip_in_cidr(src_ip, ?) OR acapa_ip_in_cidr(dst_ip, ?))))", []any{int64(80), int64(80), "10.0.0.0/8", "10.0.0.0/8"}},
		{"true", "1 = 1", nil},
		{"false", "1 = 0", nil},
	}
	for _, tc := range cases {
		sql, args, err := Compile(tc.expr)
		if err != nil {
			t.Errorf("Compile(%q) error = %v", tc.expr, err)
			continue
		}
		if sql != tc.sql || !reflect.DeepEqual(args, tc.args) {
			t.Errorf("Compile(%q)\n got sql=%q args=%#v\nwant sql=%q args=%#v", tc.expr, sql, args, tc.sql, tc.args)
		}
	}
}

func TestCompileRejectsInvalidExpressions(t *testing.T) {
	cases := []struct {
		expr string
		want string
	}{
		{"bogus", "unknown field or predicate"},
		{"bogus == 1", "unknown field"},
		{"tcp ==", "expected a value"},
		{"tcp.port == \"80\"", "port must be a number"},
		{"tcp.port == 70000", "invalid port"},
		{"tcp.port contains 80", "not supported for ports"},
		{"ip.addr == not-an-ip", "invalid IP address"},
		{"ip.addr == 10.0.0.0/99", "invalid CIDR"},
		{"ip.addr contains 10.0.0", "not supported for IP"},
		{"seq > abc", "invalid number"},
		{"seq contains 1", "not supported for seq"},
		{"malformed == maybe", "invalid boolean"},
		{"tcp.flags.syn > true", "not supported for bit fields"},
		{"(tcp", "expected ')'"},
		{"tcp &&", "unexpected end"},
		{"tcp & udp", "unexpected '&'"},
		{"info contains \"GET", "unterminated string"},
		{"\"bare\"", "must follow a field"},
		{"tcp udp", "unexpected \"udp\""},
		{strings.Repeat("a", maxFilterLength+1), "longer than"},
		{strings.Repeat("tcp && ", maxFilterTokens/2+2) + "tcp", "more than"},
		{strings.Repeat("(", maxFilterDepth+1) + "tcp" + strings.Repeat(")", maxFilterDepth+1), "nesting is deeper"},
	}
	for _, tc := range cases {
		_, _, err := Compile(tc.expr)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Compile(%q) error = %v, want one containing %q", tc.expr, err, tc.want)
		}
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/filter`

Expected: FAIL（编译失败：`undefined: Compile`）。

- [ ] **Step 3: 写实现**

实现 `internal/filter/filter.go`。需要特别注意 `parseUnary` 的 `NOT` 必须保留子条件的绑定参数；端口比较使用 `COALESCE(...) = ?` 让否定与无端口包的行为确定；IP 的 CIDR 比较引用稍后在 store 注册的 `acapa_ip_in_cidr`。

`internal/filter/filter.go`（完整文件）：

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

package filter

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// CIDRFunc is the SQLite function that tests an IP address column against a CIDR literal.
const CIDRFunc = "acapa_ip_in_cidr"

const (
	maxFilterLength = 512
	maxFilterTokens = 128
	maxFilterDepth  = 16
)

// Compile translates a display filter expression into a SQLite WHERE condition and its bind arguments.
func Compile(expr string) (string, []any, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return "", nil, nil
	}
	if len(expr) > maxFilterLength {
		return "", nil, fmt.Errorf("invalid filter: expression is longer than %d bytes", maxFilterLength)
	}
	toks, err := lex(expr)
	if err != nil {
		return "", nil, err
	}
	p := &parser{toks: toks}
	cond, err := p.parseOr()
	if err != nil {
		return "", nil, err
	}
	if p.peek().kind != tokEOF {
		return "", nil, fmt.Errorf("invalid filter: unexpected %q", p.peek().text)
	}
	return cond.sql, cond.args, nil
}

type tokKind int

const (
	tokEOF tokKind = iota
	tokWord
	tokString
	tokOp
	tokLParen
	tokRParen
)

type token struct {
	kind tokKind
	text string
}

func lex(s string) ([]token, error) {
	var toks []token
	for i := 0; i < len(s); {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}
		switch c {
		case '(':
			toks = append(toks, token{kind: tokLParen, text: "("})
			i++
		case ')':
			toks = append(toks, token{kind: tokRParen, text: ")"})
			i++
		case '&':
			if i+1 < len(s) && s[i+1] == '&' {
				toks = append(toks, token{kind: tokOp, text: "&&"})
				i += 2
			} else {
				return nil, fmt.Errorf("invalid filter: unexpected '&'")
			}
		case '|':
			if i+1 < len(s) && s[i+1] == '|' {
				toks = append(toks, token{kind: tokOp, text: "||"})
				i += 2
			} else {
				return nil, fmt.Errorf("invalid filter: unexpected '|'")
			}
		case '=':
			if i+1 < len(s) && s[i+1] == '=' {
				i += 2
			} else {
				i++
			}
			toks = append(toks, token{kind: tokOp, text: "=="})
		case '!':
			if i+1 < len(s) && s[i+1] == '=' {
				toks = append(toks, token{kind: tokOp, text: "!="})
				i += 2
			} else {
				toks = append(toks, token{kind: tokOp, text: "!"})
				i++
			}
		case '<', '>':
			op := string(c)
			i++
			if i < len(s) && s[i] == '=' {
				op += "="
				i++
			}
			toks = append(toks, token{kind: tokOp, text: op})
		case '"', '\'':
			quote := c
			i++
			var b strings.Builder
			closed := false
			for i < len(s) {
				ch := s[i]
				if ch == '\\' && i+1 < len(s) {
					i++
					switch s[i] {
					case 'n':
						b.WriteByte('\n')
					case 't':
						b.WriteByte('\t')
					default:
						b.WriteByte(s[i])
					}
					i++
					continue
				}
				if ch == quote {
					closed = true
					i++
					break
				}
				b.WriteByte(ch)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("invalid filter: unterminated string")
			}
			toks = append(toks, token{kind: tokString, text: b.String()})
		default:
			start := i
			for i < len(s) {
				ch := s[i]
				if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || strings.ContainsRune("()!<>=&|\"'", rune(ch)) {
					break
				}
				i++
			}
			toks = append(toks, token{kind: tokWord, text: s[start:i]})
		}
		if len(toks) > maxFilterTokens {
			return nil, fmt.Errorf("invalid filter: more than %d tokens", maxFilterTokens)
		}
	}
	toks = append(toks, token{kind: tokEOF})
	return toks, nil
}

type condition struct {
	sql  string
	args []any
}

type parser struct {
	toks  []token
	pos   int
	depth int
}

func (p *parser) peek() token { return p.toks[p.pos] }

func (p *parser) next() token {
	t := p.toks[p.pos]
	if p.pos < len(p.toks)-1 {
		p.pos++
	}
	return t
}

func isWord(t token, word string) bool {
	return t.kind == tokWord && strings.EqualFold(t.text, word)
}

func (p *parser) parseOr() (condition, error) {
	left, err := p.parseAnd()
	if err != nil {
		return condition{}, err
	}
	for {
		t := p.peek()
		if !(t.kind == tokOp && t.text == "||") && !isWord(t, "or") {
			return left, nil
		}
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return condition{}, err
		}
		left = condition{sql: "(" + left.sql + " OR " + right.sql + ")", args: append(left.args, right.args...)}
	}
}

func (p *parser) parseAnd() (condition, error) {
	left, err := p.parseUnary()
	if err != nil {
		return condition{}, err
	}
	for {
		t := p.peek()
		if !(t.kind == tokOp && t.text == "&&") && !isWord(t, "and") {
			return left, nil
		}
		p.next()
		right, err := p.parseUnary()
		if err != nil {
			return condition{}, err
		}
		left = condition{sql: "(" + left.sql + " AND " + right.sql + ")", args: append(left.args, right.args...)}
	}
}

func (p *parser) parseUnary() (condition, error) {
	t := p.peek()
	if (t.kind == tokOp && t.text == "!") || isWord(t, "not") {
		p.next()
		p.depth++
		if p.depth > maxFilterDepth {
			return condition{}, fmt.Errorf("invalid filter: nesting is deeper than %d", maxFilterDepth)
		}
		sub, err := p.parseUnary()
		p.depth--
		if err != nil {
			return condition{}, err
		}
		return condition{sql: "NOT (" + sub.sql + ")", args: sub.args}, nil
	}
	return p.parsePrimary()
}

func (p *parser) parsePrimary() (condition, error) {
	t := p.next()
	switch t.kind {
	case tokEOF:
		return condition{}, fmt.Errorf("invalid filter: unexpected end of expression")
	case tokLParen:
		p.depth++
		if p.depth > maxFilterDepth {
			return condition{}, fmt.Errorf("invalid filter: nesting is deeper than %d", maxFilterDepth)
		}
		inner, err := p.parseOr()
		p.depth--
		if err != nil {
			return condition{}, err
		}
		if p.peek().kind != tokRParen {
			return condition{}, fmt.Errorf("invalid filter: expected ')'")
		}
		p.next()
		return inner, nil
	case tokOp:
		return condition{}, fmt.Errorf("invalid filter: unexpected %q", t.text)
	case tokString:
		return condition{}, fmt.Errorf("invalid filter: string %q must follow a field", t.text)
	case tokWord:
		next := p.peek()
		if next.kind == tokOp && next.text != "!" && next.text != "&&" && next.text != "||" {
			p.next()
			val, quoted, err := p.readValue(next.text)
			if err != nil {
				return condition{}, err
			}
			return compileComparison(t.text, next.text, val, quoted)
		}
		if isWord(next, "contains") {
			p.next()
			val, quoted, err := p.readValue("contains")
			if err != nil {
				return condition{}, err
			}
			return compileComparison(t.text, "contains", val, quoted)
		}
		return compilePredicate(t.text)
	}
	return condition{}, fmt.Errorf("invalid filter: unexpected %q", t.text)
}

func (p *parser) readValue(op string) (string, bool, error) {
	t := p.next()
	switch t.kind {
	case tokWord:
		return t.text, false, nil
	case tokString:
		return t.text, true, nil
	default:
		return "", false, fmt.Errorf("invalid filter: expected a value after %q", op)
	}
}

func compilePredicate(word string) (condition, error) {
	lower := strings.ToLower(word)
	if lower == "true" {
		return condition{sql: "1 = 1"}, nil
	}
	if lower == "false" {
		return condition{sql: "1 = 0"}, nil
	}
	if field, ok := bitPredicates[lower]; ok {
		return condition{sql: fmt.Sprintf("(%s & %d) != 0", field.column, field.mask)}, nil
	}
	if sqlText, ok := predicateSQL[lower]; ok {
		return condition{sql: "(" + sqlText + ")"}, nil
	}
	return condition{}, fmt.Errorf("invalid filter: unknown field or predicate %q", word)
}

func compileComparison(field, op string, value string, quoted bool) (condition, error) {
	name := strings.ToLower(field)
	switch name {
	case "ip.addr", "ipv6.addr":
		return compileIPComparison([]string{"src_ip", "dst_ip"}, op, value)
	case "ip.src", "ipv4.src", "ipv6.src":
		return compileIPComparison([]string{"src_ip"}, op, value)
	case "ip.dst", "ipv4.dst", "ipv6.dst":
		return compileIPComparison([]string{"dst_ip"}, op, value)
	case "eth.src":
		return compileStringComparison("src_mac", op, strings.ToLower(value), false, true)
	case "eth.dst":
		return compileStringComparison("dst_mac", op, strings.ToLower(value), false, true)
	case "eth.addr":
		return compileMultiString([]string{"src_mac", "dst_mac"}, op, strings.ToLower(value), true)
	case "tcp.port", "udp.port", "port":
		return compilePortComparison([]string{"src_port", "dst_port"}, op, value, quoted)
	case "tcp.srcport", "udp.srcport", "src_port":
		return compilePortComparison([]string{"src_port"}, op, value, quoted)
	case "tcp.dstport", "udp.dstport", "dst_port":
		return compilePortComparison([]string{"dst_port"}, op, value, quoted)
	}
	if field, ok := bitPredicates[name]; ok {
		return compileBitComparison(field, op, value)
	}
	if field, ok := boolFields[name]; ok {
		return compileBoolComparison(field, op, value)
	}
	if field, ok := intFields[name]; ok {
		return compileIntComparison(field.column, op, value, quoted)
	}
	if field, ok := stringFields[name]; ok {
		return compileStringComparison(field.column, op, value, field.nocase, field.contains)
	}
	return condition{}, fmt.Errorf("invalid filter: unknown field %q", field)
}

func compileIPComparison(cols []string, op, value string) (condition, error) {
	if op != "==" && op != "!=" {
		return condition{}, fmt.Errorf("invalid filter: operator %q is not supported for IP addresses", op)
	}
	var parts []string
	var args []any
	if strings.Contains(value, "/") {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return condition{}, fmt.Errorf("invalid filter: invalid CIDR %q", value)
		}
		for _, col := range cols {
			parts = append(parts, CIDRFunc+"("+col+", ?)")
			args = append(args, prefix.String())
		}
	} else {
		addr, err := netip.ParseAddr(value)
		if err != nil {
			return condition{}, fmt.Errorf("invalid filter: invalid IP address %q", value)
		}
		for _, col := range cols {
			parts = append(parts, col+" = ?")
			args = append(args, addr.String())
		}
	}
	sqlText := "(" + strings.Join(parts, " OR ") + ")"
	if op == "!=" {
		sqlText = "NOT " + sqlText
	}
	return condition{sql: sqlText, args: args}, nil
}

func compilePortComparison(cols []string, op, value string, quoted bool) (condition, error) {
	if quoted {
		return condition{}, fmt.Errorf("invalid filter: port must be a number")
	}
	n, err := strconv.ParseUint(value, 10, 16)
	if err != nil {
		return condition{}, fmt.Errorf("invalid filter: invalid port %q", value)
	}
	equal := make([]string, len(cols))
	args := make([]any, len(cols))
	for i, col := range cols {
		equal[i] = "COALESCE(" + col + " = ?, 0)"
		args[i] = int64(n)
	}
	anyEqual := "(" + strings.Join(equal, " OR ") + ")"
	switch op {
	case "==":
		return condition{sql: anyEqual, args: args}, nil
	case "!=":
		return condition{sql: "NOT " + anyEqual, args: args}, nil
	case "<", "<=", ">", ">=":
		if len(cols) == 1 {
			return condition{sql: "COALESCE(" + cols[0] + " " + op + " ?, 0)", args: []any{int64(n)}}, nil
		}
		return condition{}, fmt.Errorf("invalid filter: operator %q needs a single port side", op)
	default:
		return condition{}, fmt.Errorf("invalid filter: operator %q is not supported for ports", op)
	}
}

type stringField struct {
	column   string
	nocase   bool
	contains bool
}

func compileStringComparison(column, op, value string, nocase, allowContains bool) (condition, error) {
	col := column
	if nocase {
		col += " COLLATE NOCASE"
	}
	switch op {
	case "==":
		return condition{sql: col + " = ?", args: []any{value}}, nil
	case "!=":
		return condition{sql: col + " != ?", args: []any{value}}, nil
	case "contains":
		if !allowContains {
			return condition{}, fmt.Errorf("invalid filter: operator %q is not supported for %s", op, column)
		}
		return condition{sql: column + ` LIKE ? ESCAPE '\'`, args: []any{"%" + escapeLike(value) + "%"}}, nil
	default:
		return condition{}, fmt.Errorf("invalid filter: operator %q is not supported for %s", op, column)
	}
}

func compileMultiString(cols []string, op, value string, nocase bool) (condition, error) {
	parts := make([]string, 0, len(cols))
	args := make([]any, 0, len(cols))
	for _, col := range cols {
		c := col
		if nocase {
			c += " COLLATE NOCASE"
		}
		parts = append(parts, c+" = ?")
		args = append(args, value)
	}
	sqlText := "(" + strings.Join(parts, " OR ") + ")"
	switch op {
	case "==":
		return condition{sql: sqlText, args: args}, nil
	case "!=":
		return condition{sql: "NOT " + sqlText, args: args}, nil
	default:
		return condition{}, fmt.Errorf("invalid filter: operator %q is not supported for %s", op, stringFieldName(cols))
	}
}

func stringFieldName(cols []string) string {
	return strings.Join(cols, "/")
}

func compileIntComparison(column, op, value string, quoted bool) (condition, error) {
	if quoted {
		return condition{}, fmt.Errorf("invalid filter: %s must be a number", column)
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return condition{}, fmt.Errorf("invalid filter: invalid number %q for %s", value, column)
	}
	switch op {
	case "==", "!=", "<", "<=", ">", ">=":
		return condition{sql: column + " " + op + " ?", args: []any{n}}, nil
	default:
		return condition{}, fmt.Errorf("invalid filter: operator %q is not supported for %s", op, column)
	}
}

func compileBoolComparison(column, op, value string) (condition, error) {
	v, err := boolValue(value)
	if err != nil {
		return condition{}, err
	}
	switch op {
	case "==":
		return condition{sql: column + " = ?", args: []any{boolInt(v)}}, nil
	case "!=":
		return condition{sql: column + " = ?", args: []any{boolInt(!v)}}, nil
	default:
		return condition{}, fmt.Errorf("invalid filter: operator %q is not supported for %s", op, column)
	}
}

func compileBitComparison(field bitField, op, value string) (condition, error) {
	v, err := boolValue(value)
	if err != nil {
		return condition{}, err
	}
	want := v
	if op == "!=" {
		want = !want
	} else if op != "==" {
		return condition{}, fmt.Errorf("invalid filter: operator %q is not supported for bit fields", op)
	}
	if want {
		return condition{sql: fmt.Sprintf("(%s & %d) != 0", field.column, field.mask)}, nil
	}
	return condition{sql: fmt.Sprintf("(%s & %d) = 0", field.column, field.mask)}, nil
}

func boolValue(value string) (bool, error) {
	switch strings.ToLower(value) {
	case "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	default:
		return false, fmt.Errorf("invalid filter: invalid boolean %q", value)
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func escapeLike(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\\' || r == '%' || r == '_' {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

type intField struct{ column string }

var intFields = map[string]intField{
	"seq":            {"seq"},
	"frame.number":   {"seq"},
	"frame.seq":      {"seq"},
	"frame.len":      {"wire_len"},
	"frame.wire_len": {"wire_len"},
	"frame.cap_len":  {"cap_len"},
	"cap_len":        {"cap_len"},
	"wire_len":       {"wire_len"},
	"payload_len":    {"payload_len"},
	"tcp.len":        {"payload_len"},
	"tcp.flags":      {"tcp_flags"},
	"tcp_anomalies":  {"tcp_anomalies"},
	"app_flags":      {"app_flags"},
	"ts_ns":          {"ts_ns"},
	"frame.time_ns":  {"ts_ns"},
}

var boolFields = map[string]string{
	"malformed":    "malformed",
	"checksum_bad": "checksum_bad",
}

var stringFields = map[string]stringField{
	"protocol":  {column: "protocol", nocase: true},
	"transport": {column: "transport", nocase: true},
	"network":   {column: "network", nocase: true},
	"service":   {column: "service", nocase: true, contains: true},
	"info":      {column: "info", contains: true},
	"src":       {column: "src", contains: true},
	"dst":       {column: "dst", contains: true},
}

type bitField struct {
	column string
	mask   uint32
}

var bitPredicates = map[string]bitField{
	"tcp.flags.fin":               {"tcp_flags", 1},
	"tcp.flags.syn":               {"tcp_flags", 2},
	"tcp.flags.rst":               {"tcp_flags", 4},
	"tcp.flags.psh":               {"tcp_flags", 8},
	"tcp.flags.ack":               {"tcp_flags", 16},
	"tcp.flags.urg":               {"tcp_flags", 32},
	"tcp.flags.ece":               {"tcp_flags", 64},
	"tcp.flags.cwr":               {"tcp_flags", 128},
	"tcp.flags.ns":                {"tcp_flags", 256},
	"tcp.analysis.retransmission": {"tcp_anomalies", 1},
	"tcp.analysis.duplicate_ack":  {"tcp_anomalies", 2},
	"tcp.analysis.zero_window":    {"tcp_anomalies", 4},
	"tcp.analysis.lost_segment":   {"tcp_anomalies", 8},
	"http.request":                {"app_flags", 1},
	"http.response":               {"app_flags", 2},
	"tls.handshake":               {"app_flags", 4},
	"retransmission":              {"tcp_anomalies", 1},
	"dup_ack":                     {"tcp_anomalies", 2},
	"zero_window":                 {"tcp_anomalies", 4},
	"gap":                         {"tcp_anomalies", 8},
}

var predicateSQL = map[string]string{
	"tcp":          "transport = 'TCP'",
	"udp":          "transport = 'UDP'",
	"ip":           "(network = 'IPv4' OR network = 'IPv6')",
	"ipv4":         "network = 'IPv4'",
	"ipv6":         "network = 'IPv6'",
	"http":         "service = 'http'",
	"dns":          "(service IN ('dns', 'mdns') OR protocol = 'DNS')",
	"tls":          "(service = 'tls' OR protocol = 'TLS')",
	"ssl":          "(service = 'tls' OR protocol = 'TLS')",
	"arp":          "protocol = 'ARP'",
	"icmp":         "protocol = 'ICMP'",
	"icmpv6":       "protocol = 'ICMPv6'",
	"dhcp":         "service IN ('dhcp', 'dhcpv6')",
	"broadcast":    "dst_mac = 'ff:ff:ff:ff:ff:ff'",
	"malformed":    "malformed = 1",
	"checksum_bad": "checksum_bad = 1",
	"payload":      "payload_len > 0",
	"plaintext":    "service IN ('ftp', 'ftp-data', 'telnet', 'smtp', 'pop3', 'imap', 'snmp', 'syslog', 'tftp', 'http', 'http-proxy')",
	"syn_no_ack":   "(tcp_flags & 2) != 0 AND (tcp_flags & 16) = 0",
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `go test ./internal/filter`

Expected: PASS（`TestCompile` 与 `TestCompileRejectsInvalidExpressions`；全仓 `--- PASS` 行数 225）。

- [ ] **Step 5: 提交**

```bash
git add internal/filter/filter.go internal/filter/filter_test.go
git commit -m "feat: compile display filter expressions to SQLite"
```

---

### Task 3: 列表过滤与排序、SQLite CIDR 函数和 API 参数

**Files:**
- Modify: `internal/model/query.go`
- Modify: `internal/store/store.go`
- Modify: `internal/store/packets.go`
- Modify: `internal/api/packets.go`
- Test: `internal/store/packet_query_test.go`
- Test: `internal/api/packets_query_test.go`

**Interfaces:**
- Consumes: Task 2 的 `filter.Compile` 与 `filter.CIDRFunc`；既有 `ListPackets` 读快照、`Store.Open` 的 modernc SQLite 驱动与 `packetWhere`。
- Produces: `model.PacketSort` 常量与 `PacketSort.Valid()`；`model.PacketFilter` 新字段 `FilterWhere string`、`FilterArgs []any`、`Sort PacketSort`、`Desc bool`；store 注册确定性函数 `acapa_ip_in_cidr(ip, cidr)`；`store.StreamPackets(ctx, captureID, f, fn)` 按 `seq` 流式回调过滤结果与原始字节；API 解析 `filter`/`sort`/`order` 并以 400 拒绝非法值。

把过滤器接到数据包列表：解析并校验 `filter`、`sort`、`order`，在 SQL 中组合结构化条件与表达式条件、稳定排序，并提供按过滤条件流式读取原始包的能力，供下一任务的导出复用。

- [ ] **Step 1: 写失败测试**

store 测试用真实 SQLite 验证表达式语义（CIDR、否定、位字段、`contains`、端口 `!=`）、全部排序键与并列 `seq` 稳定键、`StreamPackets` 回调与中止；API 测试覆盖 URL 参数组合、非法过滤/排序 400、`app_flags` 透出。

`internal/store/packet_query_test.go`（完整文件）：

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
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/filter"
	"github.com/sre-zone/acapa/internal/model"
)

func seedQueryPackets(t *testing.T, s *Store) (*model.Capture, time.Time) {
	t.Helper()
	ctx := context.Background()
	c := createCapture(t, s, "query")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	makeRow := func(seq int64, offset time.Duration, p model.Packet, raw ...byte) PacketRow {
		p.Seq = seq
		at := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(at)
		p.TSNs = model.Int64(at.UnixNano())
		p.Layers = []string{"eth", "ipv4"}
		return PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: raw}
	}
	rows := []PacketRow{
		makeRow(1, 0, model.Packet{
			CapLen: 100, WireLen: 100, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			SrcPort: port(1234), DstPort: port(80), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			Info: "GET / HTTP/1.1", TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, PayloadLen: 42,
			Service: "http", AppFlags: model.AppFlagHTTPRequest,
		}, 1, 2, 3),
		makeRow(2, time.Second, model.Packet{
			CapLen: 60, WireLen: 60, Src: "10.0.0.2", Dst: "10.0.0.1", SrcIP: "10.0.0.2", DstIP: "10.0.0.1",
			SrcPort: port(80), DstPort: port(1234), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			Info: "HTTP/1.1 200 OK", TCPFlags: model.TCPFlagACK, PayloadLen: 15, Service: "http",
			AppFlags: model.AppFlagHTTPResponse, SrcMAC: "00:11:22:33:44:55", DstMAC: "aa:bb:cc:dd:ee:ff",
		}, 4),
		makeRow(3, 2*time.Second, model.Packet{
			CapLen: 80, WireLen: 80, Src: "10.1.0.5", Dst: "8.8.8.8", SrcIP: "10.1.0.5", DstIP: "8.8.8.8",
			SrcPort: port(53000), DstPort: port(53), Network: "IPv4", Transport: "UDP", Protocol: "DNS",
			Info: "Standard query A example.com", PayloadLen: 21, Service: "dns", TCPAnomalies: model.TCPAnomalyRetransmission,
		}, 5, 6),
		makeRow(4, 3*time.Second, model.Packet{
			CapLen: 200, WireLen: 200, Src: "10.0.0.1", Dst: "93.184.216.34", SrcIP: "10.0.0.1", DstIP: "93.184.216.34",
			SrcPort: port(443), DstPort: port(443), Network: "IPv4", Transport: "TCP", Protocol: "TLS",
			Info: "Client Hello", TCPFlags: model.TCPFlagSYN, Service: "tls", AppFlags: model.AppFlagTLSHandshake,
			Malformed: true, ChecksumBad: true,
		}, 7),
	}
	if err := s.InsertPackets(ctx, c.ID, rows, nil); err != nil {
		t.Fatal(err)
	}
	return c, ts
}

func queryPackets(t *testing.T, s *Store, c *model.Capture, expr string, f model.PacketFilter) []model.Packet {
	t.Helper()
	if expr != "" {
		where, args, err := filter.Compile(expr)
		if err != nil {
			t.Fatalf("Compile(%q): %v", expr, err)
		}
		f.FilterWhere, f.FilterArgs = where, args
	}
	if f.Page == 0 {
		f.Page, f.PageSize = 1, 100
	}
	page, err := s.ListPackets(context.Background(), c.ID, f)
	if err != nil {
		t.Fatalf("ListPackets(%q): %v", expr, err)
	}
	return page.Items
}

func packetSeqs(items []model.Packet) []int64 {
	out := make([]int64, len(items))
	for i, p := range items {
		out[i] = p.Seq
	}
	return out
}

func samePacketSeqs(got []model.Packet, want ...int64) bool {
	if len(got) != len(want) {
		return false
	}
	for i, p := range got {
		if p.Seq != want[i] {
			return false
		}
	}
	return true
}

func TestListPacketsFilterExpressions(t *testing.T) {
	s := newTestStore(t)
	c, _ := seedQueryPackets(t, s)
	cases := []struct {
		expr string
		want []int64
	}{
		{"", []int64{1, 2, 3, 4}},
		{"tcp", []int64{1, 2, 4}},
		{"udp", []int64{3}},
		{"http.request", []int64{1}},
		{"http.response", []int64{2}},
		{"tls.handshake", []int64{4}},
		{"dns", []int64{3}},
		{"tcp.port==80", []int64{1, 2}},
		{"tcp.srcport==80", []int64{2}},
		{"tcp.port!=80", []int64{3, 4}},
		{"ip.addr==10.0.0.0/24", []int64{1, 2, 4}},
		{"ip.addr!=10.0.0.0/24", []int64{3}},
		{"ip.src==10.1.0.0/16", []int64{3}},
		{"ip.dst==8.8.8.8", []int64{3}},
		{"tcp.flags.syn && !tcp.flags.ack", []int64{4}},
		{"tcp.analysis.retransmission", []int64{3}},
		{"malformed && checksum_bad", []int64{4}},
		{"payload_len > 0", []int64{1, 2, 3}},
		{"protocol == http", []int64{1, 2}},
		{"service == dns", []int64{3}},
		{"info contains \"GET\"", []int64{1}},
		{"eth.addr == AA:BB:CC:DD:EE:FF", []int64{2}},
		{"(tcp && tcp.port==80) || dns", []int64{1, 2, 3}},
		{"ip.addr==10.0.0.0/24 && !tcp.port==80", []int64{4}},
	}
	for _, tc := range cases {
		if got := queryPackets(t, s, c, tc.expr, model.PacketFilter{}); !samePacketSeqs(got, tc.want...) {
			t.Errorf("filter %q = %v, want %v", tc.expr, packetSeqs(got), tc.want)
		}
	}
	combined := queryPackets(t, s, c, "tcp", model.PacketFilter{Protocols: []string{"HTTP"}})
	if !samePacketSeqs(combined, 1, 2) {
		t.Errorf("structured protocol=HTTP AND filter tcp = %v, want [1 2]", packetSeqs(combined))
	}
}

func TestListPacketsSorting(t *testing.T) {
	s := newTestStore(t)
	c, _ := seedQueryPackets(t, s)
	cases := []struct {
		name string
		sort model.PacketSort
		desc bool
		want []int64
	}{
		{"default seq", "", false, []int64{1, 2, 3, 4}},
		{"seq desc", model.PacketSortSeq, true, []int64{4, 3, 2, 1}},
		{"time desc", model.PacketSortTime, true, []int64{4, 3, 2, 1}},
		{"length asc", model.PacketSortLength, false, []int64{2, 3, 1, 4}},
		{"length desc ties by seq", model.PacketSortLength, true, []int64{4, 1, 3, 2}},
		{"protocol asc", model.PacketSortProtocol, false, []int64{3, 1, 2, 4}},
		{"protocol desc", model.PacketSortProtocol, true, []int64{4, 1, 2, 3}},
		{"src asc", model.PacketSortSrc, false, []int64{1, 4, 2, 3}},
		{"dst desc", model.PacketSortDst, true, []int64{4, 3, 1, 2}},
		{"src_port asc", model.PacketSortSrcPort, false, []int64{2, 4, 1, 3}},
		{"dst_port desc", model.PacketSortDstPort, true, []int64{2, 4, 1, 3}},
	}
	for _, tc := range cases {
		got := queryPackets(t, s, c, "", model.PacketFilter{Sort: tc.sort, Desc: tc.desc})
		if !samePacketSeqs(got, tc.want...) {
			t.Errorf("%s: order = %v, want %v", tc.name, packetSeqs(got), tc.want)
		}
	}
}

func TestStreamPackets(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, _ := seedQueryPackets(t, s)
	where, args, err := filter.Compile("tcp && ip.addr==10.0.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	var gotSeqs []int64
	var gotRaw [][]byte
	err = s.StreamPackets(ctx, c.ID, model.PacketFilter{FilterWhere: where, FilterArgs: args}, func(p model.Packet, raw []byte) error {
		gotSeqs = append(gotSeqs, p.Seq)
		gotRaw = append(gotRaw, append([]byte(nil), raw...))
		return nil
	})
	if err != nil {
		t.Fatalf("StreamPackets: %v", err)
	}
	if len(gotSeqs) != 3 || gotSeqs[0] != 1 || gotSeqs[1] != 2 || gotSeqs[2] != 4 {
		t.Errorf("streamed seqs = %v, want [1 2 4]", gotSeqs)
	}
	if !bytes.Equal(gotRaw[0], []byte{1, 2, 3}) || !bytes.Equal(gotRaw[1], []byte{4}) || !bytes.Equal(gotRaw[2], []byte{7}) {
		t.Errorf("streamed raw = %v", gotRaw)
	}
	stop := errors.New("stop")
	calls := 0
	if err := s.StreamPackets(ctx, c.ID, model.PacketFilter{}, func(model.Packet, []byte) error {
		calls++
		return stop
	}); !errors.Is(err, stop) || calls != 1 {
		t.Errorf("stream with failing callback = %v after %d calls, want stop after 1", err, calls)
	}
	if err := s.StreamPackets(ctx, 999, model.PacketFilter{}, func(model.Packet, []byte) error { return nil }); !errors.Is(err, ErrNotFound) {
		t.Errorf("stream missing capture error = %v, want ErrNotFound", err)
	}
}
```

`internal/api/packets_query_test.go`（完整文件）：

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
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

func seedQueryAPICapture(t *testing.T, st *store.Store) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "query.pcap", Filename: "query.pcap", Size: 1000, SHA256: "abc", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	port := func(p uint16) *uint16 { return &p }
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	row := func(seq int64, offset time.Duration, p model.Packet, raw byte) store.PacketRow {
		p.Seq = seq
		at := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(at)
		p.TSNs = model.Int64(at.UnixNano())
		p.Layers = []string{"eth", "ipv4"}
		return store.PacketRow{Packet: p, Tree: []byte(`{"name":"frame","offset":0,"length":0}`), Raw: []byte{raw}}
	}
	rows := []store.PacketRow{
		row(1, 0, model.Packet{
			CapLen: 100, WireLen: 100, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			SrcPort: port(1234), DstPort: port(80), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			Info: "GET / HTTP/1.1", TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, PayloadLen: 42,
			Service: "http", AppFlags: model.AppFlagHTTPRequest,
		}, 0x01),
		row(2, time.Second, model.Packet{
			CapLen: 60, WireLen: 60, Src: "10.0.0.2", Dst: "10.0.0.1", SrcIP: "10.0.0.2", DstIP: "10.0.0.1",
			SrcPort: port(80), DstPort: port(1234), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			Info: "HTTP/1.1 200 OK", TCPFlags: model.TCPFlagACK, PayloadLen: 15,
			Service: "http", AppFlags: model.AppFlagHTTPResponse,
		}, 0x02),
		row(3, 2*time.Second, model.Packet{
			CapLen: 80, WireLen: 80, Src: "10.1.0.5", Dst: "8.8.8.8", SrcIP: "10.1.0.5", DstIP: "8.8.8.8",
			SrcPort: port(53000), DstPort: port(53), Network: "IPv4", Transport: "UDP", Protocol: "DNS",
			Info: "Standard query A example.com", PayloadLen: 21, Service: "dns",
		}, 0x03),
		row(4, 3*time.Second, model.Packet{
			CapLen: 200, WireLen: 200, Src: "10.0.0.1", Dst: "93.184.216.34", SrcIP: "10.0.0.1", DstIP: "93.184.216.34",
			SrcPort: port(443), DstPort: port(443), Network: "IPv4", Transport: "TCP", Protocol: "TLS",
			Info: "Client Hello", TCPFlags: model.TCPFlagSYN, Service: "tls", AppFlags: model.AppFlagTLSHandshake,
			Malformed: true, ChecksumBad: true,
		}, 0x04),
	}
	if err := st.InsertPackets(ctx, c.ID, rows, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	return c
}

type queryPacketJSON struct {
	Seq       int64  `json:"seq"`
	WireLen   int64  `json:"wire_len"`
	Protocol  string `json:"protocol"`
	AppFlags  uint32 `json:"app_flags"`
	Malformed bool   `json:"malformed"`
}

func TestListPacketsFilterSortAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedQueryAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/packets"
	type page struct {
		Total int64             `json:"total"`
		Items []queryPacketJSON `json:"items"`
	}
	list := func(rawQuery string) page {
		t.Helper()
		res := call(t, h, http.MethodGet, base+rawQuery)
		if res.status != http.StatusOK {
			t.Fatalf("GET %s%s = %d %s", base, rawQuery, res.status, res.body)
		}
		var p page
		decode(t, res, &p)
		return p
	}
	queryWithFilter := func(expr string) page {
		return list("?" + url.Values{"filter": {expr}}.Encode())
	}
	checkSeqs := func(name string, p page, want ...int64) {
		t.Helper()
		if int64(len(want)) != p.Total || len(p.Items) != len(want) {
			t.Fatalf("%s: total=%d items=%d, want seqs %v", name, p.Total, len(p.Items), want)
		}
		for i, w := range want {
			if p.Items[i].Seq != w {
				t.Errorf("%s: item %d seq=%d, want %d", name, i, p.Items[i].Seq, w)
			}
		}
	}

	checkSeqs("tcp", queryWithFilter("tcp"), 1, 2, 4)
	checkSeqs("http.request", queryWithFilter("http.request"), 1)
	checkSeqs("tls.handshake", queryWithFilter("tls.handshake"), 4)
	checkSeqs("malformed && checksum_bad", queryWithFilter("malformed && checksum_bad"), 4)
	checkSeqs("CIDR and port", queryWithFilter("ip.addr==10.0.0.0/24 && tcp.port==80"), 1, 2)
	checkSeqs("negated port", queryWithFilter("!(tcp.port==80)"), 3, 4)
	if p := queryWithFilter("http.request"); p.Items[0].AppFlags != model.AppFlagHTTPRequest {
		t.Errorf("http.request packet app_flags = %d, want %d", p.Items[0].AppFlags, model.AppFlagHTTPRequest)
	}
	// Structured and expression filters combine with AND.
	checkSeqs("structured AND filter", list("?protocol=HTTP&"+url.Values{"filter": {"tcp.port==80"}}.Encode()), 1, 2)
	checkSeqs("contradicting filters", list("?protocol=UDP&"+url.Values{"filter": {"tcp"}}.Encode()))

	checkSeqs("sort length desc", list("?sort=length&order=desc"), 4, 1, 3, 2)
	checkSeqs("sort length asc", list("?sort=length&order=asc"), 2, 3, 1, 4)
	checkSeqs("sort protocol", list("?sort=protocol"), 3, 1, 2, 4)
	checkSeqs("sort src_port desc", list("?sort=src_port&order=desc"), 3, 1, 4, 2)
	checkSeqs("filter with sort", list("?"+url.Values{"filter": {"tcp"}, "sort": {"length"}, "order": {"desc"}}.Encode()), 4, 1, 2)
}

func TestListPacketsRejectsInvalidFilterAndSort(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedQueryAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/packets?"
	cases := []string{
		url.Values{"filter": {"bogus == 1"}}.Encode(),
		url.Values{"filter": {"tcp AND"}}.Encode(),
		url.Values{"filter": {"tcp.port == 70000"}}.Encode(),
		"sort=wat",
		"order=sideways",
		"sort=length&order=up",
	}
	for _, q := range cases {
		wantError(t, call(t, h, http.MethodGet, base+q), http.StatusBadRequest, "bad_request")
	}
	res := call(t, h, http.MethodGet, base+url.Values{"filter": {"nope"}}.Encode())
	if !strings.Contains(string(res.body["error"]), "unknown field") {
		t.Errorf("unknown filter error = %s, want message naming the field", res.body["error"])
	}
	if res.header.Get("Content-Type") == "" {
		t.Errorf("invalid filter response has no content type")
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/store ./internal/api`

Expected: FAIL（编译失败：`model.PacketSort`、`FilterWhere` 等未定义）。

- [ ] **Step 3: 写实现**

模型增加排序类型与过滤字段；store 的 `init` 注册 CIDR 函数（`netip` 解析，非法输入返回 0），`packetWhere` 追加括号包裹的表达式条件，`packetOrder` 用白名单列名并追加 `seq ASC` 兜底，`scanPacket` 拆出 `scanPacketValues` 以便流式导出避免编码 hex/base64；API 抽出 `parsePacketFilter` 供列表与导出共用。

`internal/model/query.go`（整文件替换）：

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

type CaptureFilter struct {
	Q        string
	Status   CaptureStatus
	Page     int
	PageSize int
}

// PacketSort names a sortable packet column.
type PacketSort string

const (
	PacketSortSeq      PacketSort = "seq"
	PacketSortTime     PacketSort = "time"
	PacketSortLength   PacketSort = "length"
	PacketSortProtocol PacketSort = "protocol"
	PacketSortSrc      PacketSort = "src"
	PacketSortDst      PacketSort = "dst"
	PacketSortSrcPort  PacketSort = "src_port"
	PacketSortDstPort  PacketSort = "dst_port"
)

// Valid reports whether s is a supported packet sort column.
func (s PacketSort) Valid() bool {
	switch s {
	case PacketSortSeq, PacketSortTime, PacketSortLength, PacketSortProtocol,
		PacketSortSrc, PacketSortDst, PacketSortSrcPort, PacketSortDstPort:
		return true
	}
	return false
}

// PacketFilter lists packets. Empty strings and nil pointers mean "any".
type PacketFilter struct {
	Protocols   []string
	IP          string
	SrcIP       string
	DstIP       string
	Port        *uint16
	SrcPort     *uint16
	DstPort     *uint16
	Q           string
	FromTSNs    *int64
	ToTSNs      *int64
	FilterWhere string
	FilterArgs  []any
	Sort        PacketSort
	Desc        bool
	Page        int
	PageSize    int
}

type Page[T any] struct {
	Total    int64 `json:"total"`
	Page     int   `json:"page"`
	PageSize int   `json:"page_size"`
	Items    []T   `json:"items"`
}
```

`internal/store/store.go`（整文件替换）：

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
	"database/sql/driver"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"modernc.org/sqlite"
)

func init() {
	sqlite.MustRegisterDeterministicScalarFunction("acapa_ip_in_cidr", 2, ipInCIDR)
}

func ipInCIDR(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
	ipText, ok := args[0].(string)
	if !ok {
		return int64(0), nil
	}
	cidrText, ok := args[1].(string)
	if !ok {
		return int64(0), nil
	}
	addr, err := netip.ParseAddr(ipText)
	if err != nil {
		return int64(0), nil
	}
	prefix, err := netip.ParsePrefix(cidrText)
	if err != nil {
		return int64(0), nil
	}
	if prefix.Contains(addr) {
		return int64(1), nil
	}
	return int64(0), nil
}

// ErrNotFound is returned when a capture or packet does not exist.
var ErrNotFound = errors.New("not found")

type Store struct {
	db *sql.DB
}

// Open opens the SQLite database at path, creating the file and its parent directory when missing, then applies migrations.
func Open(ctx context.Context, path string) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	db, err := sql.Open("sqlite", dsn(abs))
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	s := &Store{db: db}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate database: %w", err)
	}
	return s, nil
}

// Close releases the database connections.
func (s *Store) Close() error {
	return s.db.Close()
}

// Ping verifies that the database is reachable.
func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func dsn(path string) string {
	slashes := filepath.ToSlash(path)
	if !strings.HasPrefix(slashes, "/") {
		slashes = "/" + slashes
	}
	params := url.Values{}
	for _, pragma := range []string{
		"busy_timeout(5000)",
		"journal_mode(WAL)",
		"synchronous(NORMAL)",
		"foreign_keys(1)",
		"journal_size_limit(67108864)",
	} {
		params.Add("_pragma", pragma)
	}
	return (&url.URL{Scheme: "file", Path: slashes}).String() + "?" + params.Encode()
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
	network, transport, protocol, info, layers, tcp_flags, tcp_anomalies, payload_len, malformed, checksum_bad, service, app_flags`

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
		network, transport, protocol, info, layers, tcp_flags, tcp_anomalies, payload_len, malformed, checksum_bad, service, app_flags)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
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
			p.TCPFlags, p.TCPAnomalies, p.PayloadLen, boolInt(p.Malformed), boolInt(p.ChecksumBad), p.Service, p.AppFlags)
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
	rows, err := tx.QueryContext(ctx, `SELECT `+packetColumns+` FROM packets WHERE capture_id = ?`+where+` ORDER BY `+packetOrder(f)+` LIMIT ? OFFSET ?`,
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

// StreamPackets calls fn for every packet matching f in seq order, in the same read snapshot, with its raw bytes.
func (s *Store) StreamPackets(ctx context.Context, captureID int64, f model.PacketFilter, fn func(model.Packet, []byte) error) error {
	if err := s.captureExists(ctx, captureID); err != nil {
		return err
	}
	where, args := packetWhere(f)
	rows, err := s.db.QueryContext(ctx, `SELECT `+packetColumns+`, packet_details.raw
		FROM packets JOIN packet_details ON packet_details.packet_id = packets.id
		WHERE packets.capture_id = ?`+where+` ORDER BY seq`, prepend(captureID, args)...)
	if err != nil {
		return fmt.Errorf("query packets of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		p, _, raw, err := scanPacketValues(rows, false, true)
		if err != nil {
			return err
		}
		if err := fn(p, raw); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("query packets of capture %d: %w", captureID, err)
	}
	return nil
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
	if f.FilterWhere != "" {
		conds = append(conds, `(`+f.FilterWhere+`)`)
		args = append(args, f.FilterArgs...)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " AND " + strings.Join(conds, " AND "), args
}

func scanPacket(row rowScanner, withDetail bool) (*model.PacketWithDetail, error) {
	p, tree, raw, err := scanPacketValues(row, withDetail, withDetail)
	if err != nil {
		return nil, err
	}
	d := &model.PacketWithDetail{Packet: p}
	if withDetail {
		d.Tree = json.RawMessage(tree)
		d.RawHex = hex.EncodeToString(raw)
		d.RawBase64 = base64.StdEncoding.EncodeToString(raw)
	}
	return d, nil
}

func scanPacketValues(row rowScanner, withTree, withRaw bool) (model.Packet, []byte, []byte, error) {
	var (
		d            model.Packet
		ns           int64
		tcpFlags     uint16
		tcpAnomalies uint8
		payloadLen   int64
		malformed    int
		checksumBad  int
		appFlags     uint32
		layers       string
		tree         []byte
		raw          []byte
	)
	dests := []any{&d.ID, &d.CaptureID, &d.Seq, &ns, &d.CapLen, &d.WireLen, &d.Src, &d.Dst, &d.SrcMAC, &d.DstMAC, &d.SrcIP, &d.DstIP,
		&d.SrcPort, &d.DstPort, &d.Network, &d.Transport, &d.Protocol, &d.Info, &layers,
		&tcpFlags, &tcpAnomalies, &payloadLen, &malformed, &checksumBad, &d.Service, &appFlags}
	if withTree {
		dests = append(dests, &tree)
	}
	if withRaw {
		dests = append(dests, &raw)
	}
	if err := row.Scan(dests...); err != nil {
		return model.Packet{}, nil, nil, fmt.Errorf("scan packet: %w", err)
	}
	d.TSNs = model.Int64(ns)
	d.Timestamp = model.NewNanoTime(time.Unix(0, ns).UTC())
	d.TCPFlags = tcpFlags
	d.TCPAnomalies = tcpAnomalies
	d.PayloadLen = payloadLen
	d.Malformed = malformed != 0
	d.ChecksumBad = checksumBad != 0
	d.AppFlags = appFlags
	if err := json.Unmarshal([]byte(layers), &d.Layers); err != nil {
		return model.Packet{}, nil, nil, fmt.Errorf("decode layers of packet %d: %w", d.ID, err)
	}
	if d.Layers == nil {
		d.Layers = []string{}
	}
	return d, tree, raw, nil
}

func packetOrder(f model.PacketFilter) string {
	column := "seq"
	switch f.Sort {
	case model.PacketSortTime:
		column = "ts_ns"
	case model.PacketSortLength:
		column = "wire_len"
	case model.PacketSortProtocol:
		column = "protocol COLLATE NOCASE"
	case model.PacketSortSrc:
		column = "src"
	case model.PacketSortDst:
		column = "dst"
	case model.PacketSortSrcPort:
		column = "src_port"
	case model.PacketSortDstPort:
		column = "dst_port"
	}
	direction := "ASC"
	if f.Desc {
		direction = "DESC"
	}
	if column == "seq" {
		return "seq " + direction
	}
	return column + " " + direction + ", seq ASC"
}
```

`internal/api/packets.go`（整文件替换）：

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

	"github.com/sre-zone/acapa/internal/filter"
	"github.com/sre-zone/acapa/internal/model"
)

func (a *API) listPackets(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	f, apiErr := parsePacketFilter(r)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if f.Page, f.PageSize, apiErr = pagination(r, 100, 1000); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.ListPackets(r.Context(), captureID, f)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func parsePacketFilter(r *http.Request) (model.PacketFilter, *Error) {
	f := model.PacketFilter{
		Protocols: queryList(r, "protocol"),
		IP:        queryText(r, "ip"),
		SrcIP:     queryText(r, "src_ip"),
		DstIP:     queryText(r, "dst_ip"),
		Q:         queryText(r, "q"),
	}
	var apiErr *Error
	if f.Port, apiErr = queryPort(r, "port"); apiErr != nil {
		return f, apiErr
	}
	if f.SrcPort, apiErr = queryPort(r, "src_port"); apiErr != nil {
		return f, apiErr
	}
	if f.DstPort, apiErr = queryPort(r, "dst_port"); apiErr != nil {
		return f, apiErr
	}
	if f.FromTSNs, apiErr = queryTime(r, "from"); apiErr != nil {
		return f, apiErr
	}
	if f.ToTSNs, apiErr = queryTime(r, "to"); apiErr != nil {
		return f, apiErr
	}
	if expr := queryText(r, "filter"); expr != "" {
		where, args, err := filter.Compile(expr)
		if err != nil {
			return f, badRequest("%v", err)
		}
		f.FilterWhere, f.FilterArgs = where, args
	}
	sortRaw := strings.ToLower(queryText(r, "sort"))
	if sortRaw == "" {
		sortRaw = string(model.PacketSortSeq)
	}
	f.Sort = model.PacketSort(sortRaw)
	if !f.Sort.Valid() {
		return f, badRequest("invalid sort %q: want seq, time, length, protocol, src, dst, src_port or dst_port", sortRaw)
	}
	switch order := strings.ToLower(queryText(r, "order")); order {
	case "", "asc":
		f.Desc = false
	case "desc":
		f.Desc = true
	default:
		return f, badRequest("invalid order %q: want asc or desc", order)
	}
	return f, nil
}

func (a *API) getPacket(w http.ResponseWriter, r *http.Request) {
	packetID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	d, err := a.store.GetPacket(r.Context(), packetID)
	if err != nil {
		writeError(w, r, storeError(err, "packet", packetID))
		return
	}
	writeJSON(w, http.StatusOK, d)
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `go test -count=1 ./...`

Expected: PASS（全仓 Go 测试；`--- PASS` 行数 230）。

- [ ] **Step 5: 提交**

```bash
git add internal/model/query.go internal/store/store.go internal/store/packets.go internal/api/packets.go internal/store/packet_query_test.go internal/api/packets_query_test.go
git commit -m "feat: filter and sort packets with a display filter expression"
```

---

### Task 4: 导出过滤结果为 CSV 与 pcap

**Files:**
- Create: `internal/api/export.go`
- Modify: `internal/api/api.go`
- Test: `internal/api/export_test.go`
- Test: `internal/api/packets_query_test.go`

**Interfaces:**
- Consumes: Task 3 的 `parsePacketFilter` 与 `store.StreamPackets`；既有 `store.GetCapture`、gopacket `pcapgo.NewWriterNanos`。
- Produces: `GET /api/v1/captures/{id}/packets/export?format=csv|pcap`；CSV 列 `seq,time,src,src_port,dst,dst_port,protocol,length,info`；纳秒经典 pcap（链路类型取捕获，snaplen 262144，`CaptureLength=len(raw)`、`Length=max(wire_len,len(raw))`）；校验失败在写响应头前返回 JSON 错误。

导出接口复用列表的同一套过滤解析；导出始终按捕获顺序（`seq ASC`）流式写出，不受分页、选中包或排序参数影响。

- [ ] **Step 1: 写失败测试**

先用 `StartCapture` 给测试捕获设置 Ethernet 链路层，再验证 CSV 表头/行内容/过滤/分页忽略、pcap 读出 3 个包的数据/长度/纳秒时间戳与链路类型，以及非法参数、404、405 都在响应体为 JSON 时返回。

`internal/api/packets_query_test.go`（整文件替换）：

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
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

func seedQueryAPICapture(t *testing.T, st *store.Store) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "query.pcap", Filename: "query.pcap", Size: 1000, SHA256: "abc", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	port := func(p uint16) *uint16 { return &p }
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	row := func(seq int64, offset time.Duration, p model.Packet, raw byte) store.PacketRow {
		p.Seq = seq
		at := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(at)
		p.TSNs = model.Int64(at.UnixNano())
		p.Layers = []string{"eth", "ipv4"}
		return store.PacketRow{Packet: p, Tree: []byte(`{"name":"frame","offset":0,"length":0}`), Raw: []byte{raw}}
	}
	rows := []store.PacketRow{
		row(1, 0, model.Packet{
			CapLen: 100, WireLen: 100, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			SrcPort: port(1234), DstPort: port(80), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			Info: "GET / HTTP/1.1", TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, PayloadLen: 42,
			Service: "http", AppFlags: model.AppFlagHTTPRequest,
		}, 0x01),
		row(2, time.Second, model.Packet{
			CapLen: 60, WireLen: 60, Src: "10.0.0.2", Dst: "10.0.0.1", SrcIP: "10.0.0.2", DstIP: "10.0.0.1",
			SrcPort: port(80), DstPort: port(1234), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			Info: "HTTP/1.1 200 OK", TCPFlags: model.TCPFlagACK, PayloadLen: 15,
			Service: "http", AppFlags: model.AppFlagHTTPResponse,
		}, 0x02),
		row(3, 2*time.Second, model.Packet{
			CapLen: 80, WireLen: 80, Src: "10.1.0.5", Dst: "8.8.8.8", SrcIP: "10.1.0.5", DstIP: "8.8.8.8",
			SrcPort: port(53000), DstPort: port(53), Network: "IPv4", Transport: "UDP", Protocol: "DNS",
			Info: "Standard query A example.com", PayloadLen: 21, Service: "dns",
		}, 0x03),
		row(4, 3*time.Second, model.Packet{
			CapLen: 200, WireLen: 200, Src: "10.0.0.1", Dst: "93.184.216.34", SrcIP: "10.0.0.1", DstIP: "93.184.216.34",
			SrcPort: port(443), DstPort: port(443), Network: "IPv4", Transport: "TCP", Protocol: "TLS",
			Info: "Client Hello", TCPFlags: model.TCPFlagSYN, Service: "tls", AppFlags: model.AppFlagTLSHandshake,
			Malformed: true, ChecksumBad: true,
		}, 0x04),
	}
	if err := st.StartCapture(ctx, c.ID, "pcap", uint32(layers.LinkTypeEthernet), "Ethernet"); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertPackets(ctx, c.ID, rows, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	return c
}

type queryPacketJSON struct {
	Seq       int64  `json:"seq"`
	WireLen   int64  `json:"wire_len"`
	Protocol  string `json:"protocol"`
	AppFlags  uint32 `json:"app_flags"`
	Malformed bool   `json:"malformed"`
}

func TestListPacketsFilterSortAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedQueryAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/packets"
	type page struct {
		Total int64             `json:"total"`
		Items []queryPacketJSON `json:"items"`
	}
	list := func(rawQuery string) page {
		t.Helper()
		res := call(t, h, http.MethodGet, base+rawQuery)
		if res.status != http.StatusOK {
			t.Fatalf("GET %s%s = %d %s", base, rawQuery, res.status, res.body)
		}
		var p page
		decode(t, res, &p)
		return p
	}
	queryWithFilter := func(expr string) page {
		return list("?" + url.Values{"filter": {expr}}.Encode())
	}
	checkSeqs := func(name string, p page, want ...int64) {
		t.Helper()
		if int64(len(want)) != p.Total || len(p.Items) != len(want) {
			t.Fatalf("%s: total=%d items=%d, want seqs %v", name, p.Total, len(p.Items), want)
		}
		for i, w := range want {
			if p.Items[i].Seq != w {
				t.Errorf("%s: item %d seq=%d, want %d", name, i, p.Items[i].Seq, w)
			}
		}
	}

	checkSeqs("tcp", queryWithFilter("tcp"), 1, 2, 4)
	checkSeqs("http.request", queryWithFilter("http.request"), 1)
	checkSeqs("tls.handshake", queryWithFilter("tls.handshake"), 4)
	checkSeqs("malformed && checksum_bad", queryWithFilter("malformed && checksum_bad"), 4)
	checkSeqs("CIDR and port", queryWithFilter("ip.addr==10.0.0.0/24 && tcp.port==80"), 1, 2)
	checkSeqs("negated port", queryWithFilter("!(tcp.port==80)"), 3, 4)
	if p := queryWithFilter("http.request"); p.Items[0].AppFlags != model.AppFlagHTTPRequest {
		t.Errorf("http.request packet app_flags = %d, want %d", p.Items[0].AppFlags, model.AppFlagHTTPRequest)
	}
	// Structured and expression filters combine with AND.
	checkSeqs("structured AND filter", list("?protocol=HTTP&"+url.Values{"filter": {"tcp.port==80"}}.Encode()), 1, 2)
	checkSeqs("contradicting filters", list("?protocol=UDP&"+url.Values{"filter": {"tcp"}}.Encode()))

	checkSeqs("sort length desc", list("?sort=length&order=desc"), 4, 1, 3, 2)
	checkSeqs("sort length asc", list("?sort=length&order=asc"), 2, 3, 1, 4)
	checkSeqs("sort protocol", list("?sort=protocol"), 3, 1, 2, 4)
	checkSeqs("sort src_port desc", list("?sort=src_port&order=desc"), 3, 1, 4, 2)
	checkSeqs("filter with sort", list("?"+url.Values{"filter": {"tcp"}, "sort": {"length"}, "order": {"desc"}}.Encode()), 4, 1, 2)
}

func TestListPacketsRejectsInvalidFilterAndSort(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedQueryAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/packets?"
	cases := []string{
		url.Values{"filter": {"bogus == 1"}}.Encode(),
		url.Values{"filter": {"tcp AND"}}.Encode(),
		url.Values{"filter": {"tcp.port == 70000"}}.Encode(),
		"sort=wat",
		"order=sideways",
		"sort=length&order=up",
	}
	for _, q := range cases {
		wantError(t, call(t, h, http.MethodGet, base+q), http.StatusBadRequest, "bad_request")
	}
	res := call(t, h, http.MethodGet, base+url.Values{"filter": {"nope"}}.Encode())
	if !strings.Contains(string(res.body["error"]), "unknown field") {
		t.Errorf("unknown filter error = %s, want message naming the field", res.body["error"])
	}
	if res.header.Get("Content-Type") == "" {
		t.Errorf("invalid filter response has no content type")
	}
}
```

`internal/api/export_test.go`（完整文件）：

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
	"encoding/csv"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

func rawGet(t *testing.T, h http.Handler, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func TestExportPacketsCSV(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedQueryAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/packets/export"

	query := "?" + url.Values{"format": {"csv"}, "filter": {"tcp.port==80"}}.Encode()
	rec := rawGet(t, h, base+query)
	if rec.Code != http.StatusOK {
		t.Fatalf("export CSV status = %d body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/csv; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="capture-`+id(c.ID)+`-packets.csv"` {
		t.Errorf("Content-Disposition = %q", cd)
	}
	rows, err := csv.NewReader(bytes.NewReader(rec.Body.Bytes())).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("CSV rows = %d (%v), want header + 2 packets", len(rows), rows)
	}
	if want := []string{"seq", "time", "src", "src_port", "dst", "dst_port", "protocol", "length", "info"}; !reflect.DeepEqual(rows[0], want) {
		t.Errorf("CSV header = %v, want %v", rows[0], want)
	}
	first := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	wantFirst := []string{"1", first.Format(time.RFC3339Nano), "10.0.0.1", "1234", "10.0.0.2", "80", "HTTP", "100", "GET / HTTP/1.1"}
	if !reflect.DeepEqual(rows[1], wantFirst) {
		t.Errorf("first CSV row = %v, want %v", rows[1], wantFirst)
	}
	wantSecond := []string{"2", first.Add(time.Second).Format(time.RFC3339Nano), "10.0.0.2", "80", "10.0.0.1", "1234", "HTTP", "60", "HTTP/1.1 200 OK"}
	if !reflect.DeepEqual(rows[2], wantSecond) {
		t.Errorf("second CSV row = %v, want %v", rows[2], wantSecond)
	}

	// Paging parameters do not limit an export; it is always the full filtered result in sequence order.
	rec = rawGet(t, h, base+"?"+url.Values{"format": {"csv"}, "protocol": {"HTTP"}, "page": {"2"}, "page_size": {"1"}}.Encode())
	rows, err = csv.NewReader(bytes.NewReader(rec.Body.Bytes())).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Errorf("paged export rows = %d, %v; want header + 2 HTTP packets", len(rows), err)
	}
}

func TestExportPacketsPCAP(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedQueryAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/packets/export"
	target := base + "?" + url.Values{"format": {"pcap"}, "filter": {"ip.addr==10.0.0.0/24"}}.Encode()
	rec := rawGet(t, h, target)
	if rec.Code != http.StatusOK {
		t.Fatalf("export PCAP status = %d body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/vnd.tcpdump.pcap" {
		t.Errorf("Content-Type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="capture-`+id(c.ID)+`-packets.pcap"` {
		t.Errorf("Content-Disposition = %q", cd)
	}
	reader, err := pcapgo.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("parse exported PCAP: %v", err)
	}
	if reader.LinkType() != layers.LinkTypeEthernet {
		t.Errorf("link type = %v, want Ethernet", reader.LinkType())
	}
	baseTime := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	want := []struct {
		raw    []byte
		length int
		offset time.Duration
	}{
		{[]byte{0x01}, 100, 0},
		{[]byte{0x02}, 60, time.Second},
		{[]byte{0x04}, 200, 3 * time.Second},
	}
	for i, w := range want {
		data, ci, err := reader.ReadPacketData()
		if err != nil {
			t.Fatalf("read exported packet %d: %v", i+1, err)
		}
		if !bytes.Equal(data, w.raw) || ci.CaptureLength != len(w.raw) || ci.Length != w.length {
			t.Errorf("packet %d = raw %v capture %d length %d, want %v %d %d", i+1, data, ci.CaptureLength, ci.Length, w.raw, len(w.raw), w.length)
		}
		if got := ci.Timestamp.UTC().UnixNano(); got != baseTime.Add(w.offset).UnixNano() {
			t.Errorf("packet %d timestamp = %s, want %s", i+1, ci.Timestamp.UTC(), baseTime.Add(w.offset))
		}
	}
	if _, _, err := reader.ReadPacketData(); err != io.EOF {
		t.Errorf("extra packet after expected 3: %v", err)
	}
}

func TestExportPacketsValidation(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedQueryAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/packets/export"
	wantError(t, call(t, h, http.MethodGet, base), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"?format=json"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"?"+url.Values{"format": {"csv"}, "filter": {"bogus"}}.Encode()), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"?format=pcap&sort=nope"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/packets/export?format=csv"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodPost, base+"?format=csv"), http.StatusMethodNotAllowed, "method_not_allowed")
	res := call(t, h, http.MethodGet, base+"?format=weird")
	if res.header.Get("Content-Type") == "" {
		t.Errorf("validation error has no content type")
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/api`

Expected: FAIL（`TestExportPacketsCSV`、`TestExportPacketsPCAP` 等因路由未注册返回 404）。

- [ ] **Step 3: 写实现**

`exportPackets` 先校验 `format`、过滤参数并 `GetCapture`，然后设置附件响应头流式写出；CSV 用 `encoding/csv`，pcap 用 `pcapgo.NewWriterNanos`；响应头发出后的读写错误只记录日志。`api.go` 注册路由并在 405 表里加入导出路径。

`internal/api/export.go`（完整文件）：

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
	"encoding/csv"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/model"
)

const (
	exportCSVHeader = "seq,time,src,src_port,dst,dst_port,protocol,length,info"
	exportSnaplen   = 262144
)

func (a *API) exportPackets(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	format := strings.ToLower(queryText(r, "format"))
	if format != "csv" && format != "pcap" {
		writeError(w, r, badRequest("invalid format %q: want csv or pcap", format))
		return
	}
	f, apiErr := parsePacketFilter(r)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	capture, err := a.store.GetCapture(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	switch format {
	case "csv":
		a.exportCSV(w, r, captureID, f)
	case "pcap":
		a.exportPCAP(w, r, capture, f)
	}
}

func (a *API) exportCSV(w http.ResponseWriter, r *http.Request, captureID int64, f model.PacketFilter) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="capture-`+strconv.FormatInt(captureID, 10)+`-packets.csv"`)
	w.WriteHeader(http.StatusOK)
	out := csv.NewWriter(w)
	if err := out.Write(strings.Split(exportCSVHeader, ",")); err != nil {
		slog.ErrorContext(r.Context(), "api export csv", "capture", captureID, "err", err)
		return
	}
	err := a.store.StreamPackets(r.Context(), captureID, f, func(p model.Packet, _ []byte) error {
		port := func(v *uint16) string {
			if v == nil {
				return ""
			}
			return strconv.FormatUint(uint64(*v), 10)
		}
		return out.Write([]string{
			strconv.FormatInt(p.Seq, 10),
			time.Unix(0, int64(p.TSNs)).UTC().Format(time.RFC3339Nano),
			p.Src, port(p.SrcPort), p.Dst, port(p.DstPort),
			p.Protocol, strconv.FormatInt(p.WireLen, 10), p.Info,
		})
	})
	if err != nil {
		slog.ErrorContext(r.Context(), "api export csv", "capture", captureID, "err", err)
	}
	out.Flush()
	if err := out.Error(); err != nil {
		slog.ErrorContext(r.Context(), "api export csv flush", "capture", captureID, "err", err)
	}
}

func (a *API) exportPCAP(w http.ResponseWriter, r *http.Request, capture *model.Capture, f model.PacketFilter) {
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", `attachment; filename="capture-`+strconv.FormatInt(capture.ID, 10)+`-packets.pcap"`)
	w.WriteHeader(http.StatusOK)
	writer := pcapgo.NewWriterNanos(w)
	if err := writer.WriteFileHeader(exportSnaplen, layers.LinkType(capture.LinkType)); err != nil {
		slog.ErrorContext(r.Context(), "api export pcap header", "capture", capture.ID, "err", err)
		return
	}
	err := a.store.StreamPackets(r.Context(), capture.ID, f, func(p model.Packet, raw []byte) error {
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
		slog.ErrorContext(r.Context(), "api export pcap", "capture", capture.ID, "err", err)
	}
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
		"/api/v1/captures/{id}/packets/export":      "GET",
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

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `go test -count=1 ./...`

Expected: PASS（全仓 Go 测试；`--- PASS` 行数 233）。

- [ ] **Step 5: 提交**

```bash
git add internal/api/export.go internal/api/api.go internal/api/export_test.go internal/api/packets_query_test.go
git commit -m "feat: export filtered packets as CSV and pcap"
```

---

### Task 5: 前端过滤状态、导出 URL 与快捷 chips 定义

**Files:**
- Modify: `web/src/api/types.ts`
- Modify: `web/src/lib/filters.ts`
- Modify: `web/src/api/packets.ts`
- Create: `web/src/lib/packetChips.ts`
- Modify: `web/src/pages/workspace/Packets/index.tsx`
- Test: `web/src/lib/filters.test.ts`
- Test: `web/src/lib/packetChips.test.ts`

**Interfaces:**
- Consumes: 既有 `PacketQuery` URL 编解码、`apiGet` 与数据包页重置逻辑。
- Produces: `PacketQuery` 增加 `filter: string`、`sort: PacketSort`、`order: PacketOrder`；`PACKET_SORTS`；`toExportParams`；`packetExportUrl(captureId, query, format)`；`PACKET_CHIPS`（19 个 chips）与 `activeChipKey`；`Packet` 类型补齐 7 个事实字段。

先落后端约定到前端数据层与 URL 状态：过滤器、排序与导出参数，以及快捷 chips 的定义。界面交互在下一任务实现，这里只把现有数据包页的重置对象补上新字段以保证类型检查通过。

- [ ] **Step 1: 写失败测试**

更新 `filters.test.ts` 覆盖新 URL 参数/非法回退/导出参数去掉分页排序选中包；新增 `packetChips.test.ts` 检查 19 个 chips 及精确高亮。此时 `packetChips.ts`/`toExportParams` 尚不存在，测试失败。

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
      'protocols=TCP,DNS,TCP&ip=10.0.0.1&port=80&q=GET&filter=tcp.port%3D%3D80&sort=length&order=desc&page=3&page_size=500&packet=42',
    );
    expect(parsed).toEqual({
      protocols: ['TCP', 'DNS'],
      ip: '10.0.0.1',
      port: '80',
      q: 'GET',
      filter: 'tcp.port==80',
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
    expect(params.get('sort')).toBe('length');
    expect(params.get('order')).toBe('desc');
    expect(params.get('page')).toBe('2');
    expect(params.get('page_size')).toBe('200');
    expect(params.has('packet')).toBe(false);

    const empty = toApiParams(defaultPacketQuery());
    expect(empty.has('protocol')).toBe(false);
    expect(empty.has('filter')).toBe(false);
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
    for (const key of ['sort', 'order', 'page', 'page_size', 'packet']) {
      expect(params.has(key)).toBe(false);
    }
    expect(toExportParams(defaultPacketQuery()).toString()).toBe('');
  });
});
```

`web/src/lib/packetChips.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import { activeChipKey, PACKET_CHIPS } from './packetChips';

describe('PACKET_CHIPS', () => {
  it('starts with 全部 and covers the PacketLens quick chips', () => {
    expect(PACKET_CHIPS[0]).toEqual({ key: 'all', label: '全部', expression: '' });
    const labels = PACKET_CHIPS.map((chip) => chip.label);
    for (const label of [
      'TCP',
      'UDP',
      'HTTP 请求',
      'DNS',
      'TLS 握手',
      'SYN 无 ACK',
      '重传',
      'RST',
      '零窗口',
      'ARP',
      'ICMP',
      '广播',
      '畸形',
      '校验错',
      '载荷 > 0',
      'IPv6',
      'DHCP',
      '明文端口',
    ]) {
      expect(labels).toContain(label);
    }
    const expressions = PACKET_CHIPS.filter((chip) => chip.key !== 'all').map((chip) => chip.expression);
    expect(new Set(expressions).size).toBe(expressions.length);
    expect(expressions.every((expression) => expression.trim().length > 0)).toBe(true);
  });

  it('matches only exact preset expressions', () => {
    expect(activeChipKey('')).toBe('all');
    expect(activeChipKey('  ')).toBe('all');
    expect(activeChipKey('tcp')).toBe('tcp');
    expect(activeChipKey(' tls.handshake ')).toBe('tls_handshake');
    expect(activeChipKey('tcp.port==443')).toBeNull();
  });
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm test`

Expected: FAIL（找不到 `packetChips` 模块 / `toExportParams` 导出缺失）。

- [ ] **Step 3: 写实现**

更新类型、URL 编解码、API 导出 URL 与 chips 模块；`Packets/index.tsx` 仅把 `onReset` 改为 `defaultPacketQuery()` 传入（保留 pageSize），完整界面改动在任务 6。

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
```

`web/src/lib/filters.ts`（整文件替换）：

```ts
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
    sort: 'seq',
    order: 'asc',
    page: 1,
    pageSize: DEFAULT_PAGE_SIZE,
    packetId: null,
  };
}

const MAX_PAGE = 1 << 30;
const MAX_PORT = 65535;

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

`web/src/api/packets.ts`（整文件替换）：

```ts
import { apiGet } from './client';
import type { Packet, PacketDetail, Page } from './types';
import { toApiParams, toExportParams, type PacketQuery } from '../lib/filters';

export function listPackets(captureId: number, query: PacketQuery): Promise<Page<Packet>> {
  const params = toApiParams(query);
  return apiGet<Page<Packet>>(`/api/v1/captures/${captureId}/packets?${params.toString()}`);
}

export function getPacket(packetId: number): Promise<PacketDetail> {
  return apiGet<PacketDetail>(`/api/v1/packets/${packetId}`);
}

export function packetExportUrl(captureId: number, query: PacketQuery, format: 'csv' | 'pcap'): string {
  const params = toExportParams(query);
  params.set('format', format);
  return `/api/v1/captures/${captureId}/packets/export?${params.toString()}`;
}
```

`web/src/lib/packetChips.ts`（完整文件）：

```ts
export interface PacketChip {
  key: string;
  label: string;
  expression: string;
}

export const PACKET_CHIPS: PacketChip[] = [
  { key: 'all', label: '全部', expression: '' },
  { key: 'tcp', label: 'TCP', expression: 'tcp' },
  { key: 'udp', label: 'UDP', expression: 'udp' },
  { key: 'http_request', label: 'HTTP 请求', expression: 'http.request' },
  { key: 'dns', label: 'DNS', expression: 'dns' },
  { key: 'tls_handshake', label: 'TLS 握手', expression: 'tls.handshake' },
  { key: 'syn_no_ack', label: 'SYN 无 ACK', expression: 'tcp.flags.syn && !tcp.flags.ack' },
  { key: 'retrans', label: '重传', expression: 'tcp.analysis.retransmission' },
  { key: 'rst', label: 'RST', expression: 'tcp.flags.rst' },
  { key: 'zero_window', label: '零窗口', expression: 'tcp.analysis.zero_window' },
  { key: 'arp', label: 'ARP', expression: 'arp' },
  { key: 'icmp', label: 'ICMP', expression: 'icmp || icmpv6' },
  { key: 'broadcast', label: '广播', expression: 'broadcast' },
  { key: 'malformed', label: '畸形', expression: 'malformed' },
  { key: 'checksum_bad', label: '校验错', expression: 'checksum_bad' },
  { key: 'payload', label: '载荷 > 0', expression: 'payload_len > 0' },
  { key: 'ipv6', label: 'IPv6', expression: 'ipv6' },
  { key: 'dhcp', label: 'DHCP', expression: 'dhcp' },
  { key: 'plaintext', label: '明文端口', expression: 'plaintext' },
];

export function activeChipKey(filter: string): string | null {
  const normalized = filter.trim();
  if (normalized === '') return 'all';
  return PACKET_CHIPS.find((chip) => chip.expression === normalized)?.key ?? null;
}
```

`web/src/pages/workspace/Packets/index.tsx`（整文件替换）：

```tsx
import { useCallback, useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Alert, Segmented, Spin, Table } from 'antd';
import type { TableProps } from 'antd';
import { useOutletContext, useSearchParams } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import { getPacket, listPackets } from '../../../api/packets';
import type { Capture, Packet } from '../../../api/types';
import { formatCount } from '../../../lib/format';
import { PAGE_SIZES, parsePacketQuery, serializePacketQuery, toApiParams, type PacketQuery } from '../../../lib/filters';
import { protocolColor } from '../../../lib/protocol';
import { formatAbsoluteNs, formatRelativeNs, rfc3339ToNs } from '../../../lib/time';
import { FilterBar } from './FilterBar';
import { PacketDetail } from './PacketDetail';

type TimeMode = 'relative' | 'absolute';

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

  const columns: TableProps<Packet>['columns'] = [
    { title: '序号', dataIndex: 'seq', width: 80, align: 'right' },
    {
      title: '时间',
      key: 'time',
      width: 190,
      render: (_, packet) => <span className="mono">{formatPacketTime(packet)}</span>,
    },
    { title: '源', dataIndex: 'src', ellipsis: true },
    { title: '目的', dataIndex: 'dst', ellipsis: true },
    {
      title: '协议',
      dataIndex: 'protocol',
      width: 100,
      render: (value: string) => (
        <span style={{ color: protocolColor(value), fontWeight: 500 }}>{value || '—'}</span>
      ),
    },
    {
      title: '长度',
      dataIndex: 'wire_len',
      width: 80,
      align: 'right',
      render: (value: number) => <span className="mono">{value}</span>,
    },
    {
      title: 'Info',
      dataIndex: 'info',
      ellipsis: true,
      render: (value: string) => <span className="mono">{value}</span>,
    },
  ];

  return (
    <div className="packet-layout">
      <FilterBar
        query={query}
        protocolOptions={(capture.protocols ?? []).map((item) => item.name)}
        onApply={(filters) => updateQuery({ ...query, ...filters, page: 1, packetId: null })}
        onReset={() =>
          updateQuery({
            protocols: [],
            ip: '',
            port: '',
            q: '',
            filter: '',
            sort: 'seq',
            order: 'asc',
            page: 1,
            pageSize: query.pageSize,
            packetId: null,
          })
        }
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
        </div>
      </div>
      <Table<Packet>
        rowKey="id"
        size="small"
        className="packet-table"
        columns={columns}
        dataSource={items}
        loading={packetsQuery.isPending}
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
        scroll={{ x: 1100 }}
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

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test`

Expected: PASS（TypeScript 无错误；Vitest 7 个文件 39 个测试通过）。

- [ ] **Step 5: 提交**

```bash
git add web/src/api/types.ts web/src/lib/filters.ts web/src/api/packets.ts web/src/lib/packetChips.ts web/src/pages/workspace/Packets/index.tsx web/src/lib/filters.test.ts web/src/lib/packetChips.test.ts
git commit -m "feat: carry packet filter and sort state in the web client"
```

---

### Task 6: 数据包工作台界面与 Playwright 验收

**Files:**
- Modify: `web/src/pages/workspace/Packets/FilterBar.tsx`
- Modify: `web/src/pages/workspace/Packets/index.tsx`
- Modify: `web/src/styles/global.css`
- Test: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: Task 5 的 `PACKET_CHIPS`/`activeChipKey`、新 `PacketQuery` 字段、`packetExportUrl`，以及 Task 1–4 的过滤/排序/导出 API。
- Produces: 带 `FILTER` 表达式行、快捷 chips 的过滤面板；数据包表新增“源端口/目的端口”列与 8 个可排序表头；工具栏“导出结果”下拉（CSV/PCAP）；新 `.filter-panel`/`.filter-expression-row`/`.filter-chips` 样式；扩展后的端到端验收。

最后把交互接上：表单、快捷 chips、服务端排序、导出下载，并用真实浏览器验收覆盖新增行为与既有的树/十六进制联动回归。

- [ ] **Step 1: 写失败测试**

先扩展 `web/e2e/acceptance.spec.ts`：在原流程重置后依次断言 chips（TCP=70、HTTP 请求=35、全部=105）、表达式 `tcp.port==8080`（35）、长度排序升降序、按 TCP 过滤导出 CSV（71 行含表头）与 PCAP，并最终重置。此时界面还没有这些控件，验收会失败。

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

Run: `cd web && pnpm build && pnpm e2e`

Expected: FAIL（页面上找不到 TCP 快捷 chip 等新控件）。

- [ ] **Step 3: 写实现**

重写 `FilterBar.tsx` 增加表达式输入、chips 行与当前 chip 高亮；重写 `Packets/index.tsx` 增加端口列、服务端 `sorter`/`sortOrder`、`handleTableChange`、导出下拉与下载触发；更新全局样式把原 `.filter-bar` 外壳移入 `.filter-panel`。

`web/src/pages/workspace/Packets/FilterBar.tsx`（整文件替换）：

```tsx
import { useEffect, useState } from 'react';
import { App, Button, Input, Select } from 'antd';
import { activeChipKey, PACKET_CHIPS } from '../../../lib/packetChips';
import type { PacketQuery } from '../../../lib/filters';

interface Filters {
  protocols: string[];
  ip: string;
  port: string;
  q: string;
  filter: string;
}

const FILTER_PLACEHOLDER = '显示过滤器，例如 tcp.port==443 && ip.addr==192.168.1.0/24';

export function FilterBar({
  query,
  protocolOptions,
  onApply,
  onReset,
}: {
  query: PacketQuery;
  protocolOptions: string[];
  onApply: (filters: Filters) => void;
  onReset: () => void;
}) {
  const { message } = App.useApp();
  const [protocols, setProtocols] = useState<string[]>(query.protocols);
  const [ip, setIp] = useState(query.ip);
  const [port, setPort] = useState(query.port);
  const [q, setQ] = useState(query.q);
  const [filter, setFilter] = useState(query.filter);
  const appliedProtocols = query.protocols.join(',');

  useEffect(() => {
    setProtocols(query.protocols);
    setIp(query.ip);
    setPort(query.port);
    setQ(query.q);
    setFilter(query.filter);
  }, [appliedProtocols, query.ip, query.port, query.q, query.filter]);

  const collect = (): Filters | null => {
    const portText = port.trim();
    if (portText !== '') {
      if (!/^\d+$/.test(portText) || Number(portText) > 65535) {
        message.error('端口必须是 0 到 65535 的整数');
        return null;
      }
    }
    return { protocols, ip: ip.trim(), port: portText, q: q.trim(), filter: filter.trim() };
  };

  const apply = () => {
    const filters = collect();
    if (filters) onApply(filters);
  };

  const applyChip = (expression: string) => {
    const filters = collect();
    if (!filters) return;
    setFilter(expression);
    onApply({ ...filters, filter: expression });
  };

  const chipKey = activeChipKey(query.filter);

  return (
    <div className="filter-panel">
      <div className="filter-expression-row">
        <span className="filter-label">FILTER</span>
        <Input
          placeholder={FILTER_PLACEHOLDER}
          value={filter}
          allowClear
          onChange={(e) => setFilter(e.target.value)}
          onPressEnter={apply}
        />
      </div>
      <div className="filter-bar">
        <Select
          mode="multiple"
          allowClear
          placeholder="协议（可多选）"
          value={protocols}
          options={protocolOptions.map((name) => ({ label: name, value: name }))}
          onChange={(value: string[]) => setProtocols(value)}
          style={{ minWidth: 240 }}
          maxTagCount="responsive"
        />
        <Input
          placeholder="地址（精确匹配）"
          value={ip}
          allowClear
          onChange={(e) => setIp(e.target.value)}
          onPressEnter={apply}
          style={{ width: 180 }}
        />
        <Input
          placeholder="端口（0-65535）"
          value={port}
          allowClear
          onChange={(e) => setPort(e.target.value)}
          onPressEnter={apply}
          style={{ width: 150 }}
        />
        <Input
          placeholder="关键字"
          value={q}
          allowClear
          onChange={(e) => setQ(e.target.value)}
          onPressEnter={apply}
          style={{ width: 180 }}
        />
        <Button type="primary" onClick={apply}>
          应用
        </Button>
        <Button
          onClick={() => {
            setProtocols([]);
            setIp('');
            setPort('');
            setQ('');
            setFilter('');
            onReset();
          }}
        >
          重置
        </Button>
      </div>
      <div className="filter-chips">
        {PACKET_CHIPS.map((chip) => (
          <Button
            key={chip.key}
            size="small"
            type={chipKey === chip.key ? 'primary' : 'default'}
            onClick={() => applyChip(chip.expression)}
          >
            {chip.label}
          </Button>
        ))}
      </div>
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

.workspace-view-switch {
  margin-bottom: 16px;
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

Expected: PASS（TypeScript 无错误；Vitest 39 个测试通过；构建成功；Playwright 1 个验收测试通过）。

- [ ] **Step 5: 提交**

```bash
git add web/src/pages/workspace/Packets/FilterBar.tsx web/src/pages/workspace/Packets/index.tsx web/src/styles/global.css web/e2e/acceptance.spec.ts
git commit -m "feat: add packet filter bar, sortable columns and exports"
```

---

## 执行后修订（2026-12-16）

按 Subagent-driven 方式在 worktree `packet-workbench` 执行 6 个任务并合并本地 `main`。实现提交为 `61497c4`（Task 1）、`d8a27a9`（Task 2）、`f455f90`（Task 3）、`f847ae1`（Task 4）、`9395dcd`（Task 5）、`49a4400`（Task 6）；整分支终审结论 **Ready to merge: Yes**（无 Critical/Important），随后一轮收尾修复提交 `9a70da1`，定向复审 Approved。

### 最终验证（合并后 main，`9a70da1`）

- Go：`gofmt -l internal cmd` 无输出，`go vet ./...` 无输出，`go test -count=1 -v ./...` 全通过，顶层 `--- PASS` 235 行（起点 221）；`go.mod`、`go.sum`、`web/pnpm-lock.yaml` 未变化。
- 前端：`npx tsc --noEmit` 通过；`pnpm test` 7 个文件 39 个测试通过；`pnpm build` 成功；`pnpm e2e` 1 个 Playwright 测试通过（约 8.7 秒）。
- 任务评审：Task 1–6 均 Approved；各任务结束时的顶层 `--- PASS` 行数为 223、225、230、233、233、233；终审修复补充 2 个测试后为 235。

### 整分支终审发现与裁定

1. **重置是否恢复默认分页大小（spec 与 plan 不一致）**：裁定保留既有行为（清空全部过滤、重置排序与第 1 页、保留当前 `pageSize`），spec §17.2.5 已同步改为该表述；计划 Task 5/6 的实现文案原本就写明保留 `pageSize`。
2. **列表请求出错时仍可点击导出**：终审 Minor，已在 `9a70da1` 修复——`Packets/index.tsx` 的导出 `Dropdown` 在 `packetsQuery.isError` 时禁用；无需 e2e 新断言（现有验收保留）。
3. **过滤器错误信息使用内部 SQL 列名**（如 `src_mac/dst_mac`）：终审 Minor，延后；仅影响提示文案，不影响行为。
4. **NULL 端口与 CSV 引号/空端口缺测试**：终审 Minor，已在 `9a70da1` 补 `TestListPacketsNullPorts`（覆盖 `tcp.port==80`、`tcp.port!=80`、`!(tcp.port==80)`、范围排除与 `src_port` 排序）与 `TestExportPacketsCSVNullPortsAndQuoting`（空端口、逗号/引号/换行 `info` 往返）。`tcp.port < 100` 被编译器有意拒绝（两侧端口范围比较只允许单侧，符合 spec §17.2.2），测试改用 `tcp.srcport < 100` 验证 `COALESCE` 范围排除。

### 终审“Declined to judge”各项裁定

- `tcp.port`/`udp.port`/`tcp.srcport`/`udp.srcport` 等端口字段仅是共享列的字段别名，不附加 `transport` 条件：接受，spec §17.2.2 已补充说明；要限定传输层写 `tcp && tcp.port==443`。代价：`tcp.port==443` 也会命中 UDP 443，若后续体验上造成混淆可在过滤器中拆列。
- `ipv4.*`/`ipv6.*` 只映射共享 `src_ip`/`dst_ip` 列、不附加 `network` 条件：接受，存储地址本身区分地址族，spec §17.2.2 已说明。
- CSV 公式注入（`info`/地址以 `= + - @` 开头）：本阶段不做转义，按 `encoding/csv` 原样输出；记录为报告/导出阶段的安全加固项。
- NULL 端口排序顺序（SQLite ASC 时 NULL 在前、DESC 时在后）：接受，`seq ASC` 并列键保证确定性；若阶段 2b 需要固定空端口位置再调整。
- 显式带引号的空右值（如 `service == ""`）被接受：接受，spec 的“空右侧值报错”指操作符后缺值；字符串空值比较有实际用途。
- `appFlagsOf` 命中第一个识别到的应用层标志即返回：接受本计划写法；阶段 3 若一个包可能同时置多个 `app_flags` 位（例如 TLS 解密后的 HTTP 或多层应用解码），需改为按位 OR 累计。
- 导出接口不校验被忽略的 `page`/`page_size`：接受，导出本就忽略分页/选中包；`format`/过滤/排序仍按共享解析器校验并返回 400。

### 延后的既有任务评审 Minor

- Task 2：`eth.src`/`eth.dst` 与 `eth.addr` 的大小写/`contains` 一致性；`eth.addr` 错误信息中的字段名；`service contains` 的显式排序规则；长度上限在 `TrimSpace` 前还是后计算。
- Task 3：`StreamPackets` 注释中“同一读快照”的措辞；`sort`/`order` 错误信息回显小写化后的值。
- Task 4：`export.go` 每包分配 `port` 闭包与每次请求拆分 CSV 表头常量的微小开销。
- Task 5：`activeChipKey` 对 chip 表达式 `trim` 的防御；测试未显式断言 chips 数量恰为 19。
- Task 6：`sortOrderFor` 对未知 `order` 值的防御；e2e 未覆盖“已有结构化草稿时点击 chip 保留结构化条件并重置页码/选中包”。

以上均不影响功能与合并；后续触碰对应文件时可顺手处理。

### 阶段 2b 交接

本阶段（2a）已交付迁移 003/`app_flags`、显示过滤器表达式与 19 个快捷 chips、端口列与 8 列服务端稳定排序、CSV/pcap 流式导出及扩展 Playwright 验收；旧捕获的 `app_flags` 为 0，重新解析或重新上传后填充。阶段 2b（第 9 份计划）继续 PacketLens 阶段 2 剩余部分：协议分层页、完整会话/端点页、扩展图表、拓扑图、顶部吞吐缩略时间轴的时间范围框选；跟踪流入口依赖阶段 4 的流重组能力，可在 2b 预留入口或在阶段 4 一并接入。阶段 3 的应用层分析需要在 `internal/filter` 中扩展应用字段（如 `dns.qry.name contains`）与 `http.host` 等；2b 可直接消费已有的 `/stats/layers`、`/hosts`、`/hosts/arp`、`/hosts/dhcp` 以及本阶段新增的 `filter`/`sort`/`order` 与导出接口。

清理：worktree、分支、SDD 工作区与 `/tmp` 计划草稿已删除；本计划与 spec 同步提交到仓库。
