# 应用层分析（一）：DNS/HTTP 事务与过滤器字段 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 PacketLens 阶段 3a：迁移 004 与 DNS/HTTP 应用消息存储；单包解析 DNS 消息与 HTTP 请求/响应元数据并填充包列；把 DNS/HTTP 字段接入显示过滤器；按批写入消息表，查询时配对生成 DNS/HTTP 事务报表 API；前端新增 DNS 分析与 HTTP 事务页面并支持点击行下钻数据包。

**Architecture:** 迁移 004 给 `packets` 增加 `dns_qname/dns_qtype/http_method/http_host/http_uri/http_status` 六列并新增 `capture_dns_messages`、`capture_http_messages` 两张按捕获归属的 `WITHOUT ROWID` 表；`internal/app` 负责纯解析（`ParseDNS`/`ParseHTTP`），`decode.Result` 携带 `DNS`/`HTTP` 并写入包列，`appFlagsOf` 改为按位 OR；`analyze.Analyzer` 随批累计消息并通过 `BatchFacts` 与 `InsertBatch` 写入数据库；查询时 `store.DNSReport`/`HTTPReport` 按 FIFO 配对消息（DNS 按 ID+端点，HTTP 按 TCP 连接）生成交易、汇总与分页；`internal/filter` 增加应用字段映射；`internal/api` 暴露 `/app/dns` 与 `/app/http`；前端新增类型/API/过滤辅助与两个服务端分页页面，行点击生成显示过滤器表达式跳转到数据包页。

**Tech Stack:** Go 1.27.5、`modernc.org/sqlite` v1.64.0、`github.com/gopacket/gopacket` v1.8.1（DNS 层）、标准库 `bytes`/`strconv`；React 19 + TypeScript + antd 6 + TanStack Query 5 + Vitest + Playwright。不新增依赖。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md` 第 17.4 节（阶段 3a），以及第 17.2 节（过滤器/导出）、第 17.3 节（流量视图）与第 5、8、9、11、12 节的既有约束。

**验证记录:** 计划写完后，把这份文档里的代码块原样抽出来，在仓库之外的临时副本上按任务重放：每个任务的 RED 检查点均按预期失败，GREEN 检查点通过；各任务结束时 Go 测试顶层 `--- PASS` 行数依次为 252、255、258、259、259、259（起点 251）；Vitest 在任务 5/6 为 13 个文件 60 个通过；任务 6 的 Playwright 验收 1 个通过。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 17.4.1 迁移 004、包列、两张消息表与模型类型 | 任务 1 |
| 17.4.2 DNS/HTTP 单包解析器、解码接入、appFlags OR、应用过滤字段 | 任务 2 |
| 17.4.3 批事实存储、Analyzer 消息累计、DNS/HTTP 配对报表与分页 | 任务 3 |
| 17.4.4 `/app/dns` 与 `/app/http` API 及参数/错误规则 | 任务 4 |
| 17.4.5 前端类型/API/过滤辅助与单元测试 | 任务 5 |
| 17.4.5 侧栏应用层分组、DNS/HTTP 页面、服务端分页、行点击下钻、Playwright 验收 | 任务 6 |

## Global Constraints

- 模块路径 `github.com/sre-zone/acapa`，Go 1.27.5；不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改。
- 新增 Go 源文件以 `cmd/root.go` 顶部的 MIT 许可头开头（第 1–21 行，后跟空行）；本计划的新 Go 文件代码块已包含许可头。`web/` 下的文件不加许可头。
- Go 代码通过 `gofmt -l .`（无输出）与 `go vet ./...`；前端通过 `npx tsc --noEmit`、`pnpm test`、`pnpm build`，验收前构建前端再 `pnpm e2e`。
- 不改 v1/阶段 2 已有 API 路径、错误结构（`{"error":{"code","message"}}`）与表语义；只做增量表/列/路由/字段。捕获不存在 404 `not_found`，参数非法 400 `bad_request`，错误方法 405 `method_not_allowed` 且带 `Allow: GET`；数组为空返回 `[]` 而非 `null`。
- SQL 中表名/列名/排序表达式只能来自固定白名单；用户输入只能作为 `?` 绑定参数，不允许拼接。
- 解析器处理不可信字节：HTTP 头部搜索限制 64 KiB、状态码 100–599、Content-Length 非负；解析失败返回 nil 而非 panic。
- 默认不写代码注释；只在原因不明显时写一行。提交信息用英文：`feat:`、`test:`、`fix:`；每次只 `git add` 任务里列出的文件。
- 每个任务结束时保持全仓测试通过；构建产物 `internal/webui/dist/` 与 `web/.e2e-data`、`web/test-results` 不入库。

## Review Focus

以下是主流程测试不会自然覆盖、但很容易出错的输入或情形。每一条都在对应任务里补了测试。

1. **迁移 004 与旧库升级**：旧数据库从 003 升级到 004 后原包/事实保留、新包列默认空/0、两张新表可查；`StartCapture` 清空消息表；删除捕获级联清理；Packets JSON/插入/扫描/流式导出列数一致。测试在任务 1 的 `TestAppReportJSON`、`TestPacketJSON`、`TestInsertPacketsStoresPacketFactColumns`、`TestOpenCreatesSchemaAndAppliesPragmas`、`TestOpenUpgradesVersion1Database`。
2. **不可信应用层输入的解析边界**：DNS 回答类型格式化（A/CNAME/TXT/MX/SRV 等）、未知类型/响应码数字回退、查询无 rcode；HTTP 请求行/状态行畸形、缺 `

`、状态码越界、头大小写不敏感、坏 Content-Length 视为 0、body_len 为头部后实际字节；解码后 packet 列只写对应方向字段（响应不写 method/host/uri）。测试在任务 2 的 `TestParseDNS`、`TestParseHTTP`、`TestDecodeAppFacts`。
3. **FIFO 配对、孤立/未完成与分页**：DNS 同 ID 多查询（重传）按最早已等待队列配对、响应先到为孤立、未响应交易保留、NXDOMAIN/SERVFAIL 统计与平均延迟舍入、排序与 total 不受 limit 影响；HTTP 连接键无序、同连接多请求 FIFO、响应无请求为孤立、请求无响应为未完成、4xx/5xx 与耗时统计。测试在任务 3 的 `TestDNSReport`、`TestHTTPReport`、`TestAnalyzerCollectsAppMessagesInBatch`。
4. **API 参数与错误契约**：`limit` 1–1000 默认 200、`offset` 0–1073741824 默认 0、越界 400、缺失捕获 404、POST/DELETE 405 与 `Allow: GET`、空数组、分页 offset 越界返回空 items 且 total 正确。测试在任务 4 的 `TestAppReportsAPI`。
5. **前端下钻表达式与回归**：DNS 表达式带引号/转义与无字段降级；HTTP 表达式端口去重、空端口/空方法降级；服务端分页 total 使用 API total；行点击跳转后过滤器能匹配（夹具 DNS 35 包、HTTP 首行 1 包）；既有上传/过滤/chips/排序/导出/树与十六进制/流量视图/时间轴/删除不断裂。测试在任务 5 的 `web/src/lib/app.test.ts`，任务 6 的 `web/e2e/acceptance.spec.ts`。

---


### Task 1: 迁移 004、应用层模型与包列

**Files:**
- Create: `internal/store/migrations/004_app.sql`
- Create: `internal/model/app.go`
- Create: `internal/model/app_test.go`
- Modify: `internal/model/packet.go`
- Modify: `internal/model/model_test.go`
- Modify: `internal/store/packets.go`
- Modify: `internal/store/ingest.go`
- Modify: `internal/store/packet_facts_test.go`
- Modify: `internal/store/store_test.go`

**Interfaces:**
- Consumes: 既有 `schema_migrations`（当前最高 003）、`model.Packet` JSON 约定、`store.packetColumns`/`insertPacketRows`/`scanPacketValues` 与 `StartCapture` 清表列表。
- Produces: 迁移 004：`packets` 增加 `dns_qname/dns_qtype/http_method/http_host/http_uri/http_status`；新表 `capture_dns_messages`、`capture_http_messages`；`model` 新增 `DNSMessage/DNSTransaction/DNSSummary/DNSReport/HTTPMessage/HTTPTransaction/HTTPSummary/HTTPReport`；`model.Packet` 新字段；store 包列读写贯通并在 `StartCapture` 清空新表。

先落应用层数据库结构与模型：迁移 004 为包增加 DNS/HTTP 关键列，新增按捕获归属的消息表，并让现有包读写路径携带新列。

- [ ] **Step 1: 写失败测试**

模型测试校验新 Packet 列 JSON 与 DNS/HTTP 报表 JSON 字段；store 测试校验迁移版本 4/表清单/旧库升级默认值、packet facts 往返新列与删除/升级行为。RED 时模型新字段与迁移尚未存在导致编译失败。

`internal/model/app_test.go`（完整文件）：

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

func TestAppReportJSON(t *testing.T) {
	ts := NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	dns := DNSReport{
		Total: 1,
		Items: []DNSTransaction{{
			ID: 7, ClientIP: "10.0.0.1", ServerIP: "8.8.8.8", QName: "example.com", QType: "A",
			RCode: "NOERROR", Answers: []string{"example.com A 93.184.216.34"},
			QuerySeq: 1, ResponseSeq: 2, QueryTS: &ts, ResponseTS: &ts, LatencyMS: 1.5, Responded: true,
		}},
		Summary: DNSSummary{Queries: 1, Responses: 1, Matched: 1, AvgLatencyMS: 1.5},
	}
	got, err := json.Marshal(dns)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		`"total":1`, `"qname":"example.com"`, `"query_seq":1`, `"response_seq":2`, `"latency_ms":1.5`,
		`"responded":true`, `"nxdomain":0`, `"avg_latency_ms":1.5`,
	} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("DNS report JSON %s is missing %s", got, fragment)
		}
	}
	httpReport := HTTPReport{
		Total: 1,
		Items: []HTTPTransaction{{
			ClientIP: "10.0.0.1", ClientPort: ptr(uint16(1234)), ServerIP: "93.184.216.34", ServerPort: ptr(uint16(80)),
			RequestSeq: 1, ResponseSeq: 2, Method: "GET", URI: "/", Host: "example.com", StatusCode: 200, DurationMS: 12.25, Responded: true,
		}},
		Summary: HTTPSummary{Requests: 1, Responses: 1, Matched: 1},
	}
	got, err = json.Marshal(httpReport)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		`"client_port":1234`, `"server_port":80`, `"method":"GET"`, `"status_code":200`, `"duration_ms":12.25`,
		`"request_body_len":0`, `"status_4xx":0`, `"matched":1`,
	} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("HTTP report JSON %s is missing %s", got, fragment)
		}
	}
}
```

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
		DNSQName: "example.com", DNSQType: "A", HTTPMethod: "GET", HTTPHost: "example.com", HTTPURI: "/", HTTPStatus: 200,
	}
	got, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(`{"id":42,"capture_id":1,"seq":1,"timestamp":"2026-07-29T11:58:42.123456000Z","ts_ns":"%d","cap_len":74,"wire_len":74,"src":"192.168.1.66","dst":"192.168.1.10","src_mac":"b8:27:eb:11:22:33","dst_mac":"ff:ff:ff:ff:ff:ff","src_ip":"192.168.1.66","dst_ip":"192.168.1.10","src_port":52100,"dst_port":80,"network":"IPv4","transport":"TCP","protocol":"HTTP","info":"GET / HTTP/1.1","layers":["eth","ipv4","tcp","http"],"tcp_flags":18,"tcp_anomalies":1,"payload_len":12,"malformed":true,"checksum_bad":true,"service":"http","app_flags":5,"dns_qname":"example.com","dns_qtype":"A","http_method":"GET","http_host":"example.com","http_uri":"/","http_status":200}`, ts.UnixNano())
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
			DNSQName: "example.com", DNSQType: "A", HTTPMethod: "GET", HTTPHost: "example.com", HTTPURI: "/", HTTPStatus: 200,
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
		!p.Malformed || !p.ChecksumBad || p.Service != "http" || p.AppFlags != model.AppFlagHTTPRequest|model.AppFlagTLSHandshake ||
		p.DNSQName != "example.com" || p.DNSQType != "A" || p.HTTPMethod != "GET" || p.HTTPHost != "example.com" || p.HTTPURI != "/" || p.HTTPStatus != 200 {
		t.Errorf("stored packet facts = %+v", p)
	}
	detail, err := s.GetPacket(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Service != "http" || detail.TCPFlags != row.Packet.TCPFlags || !detail.Malformed || !detail.ChecksumBad || detail.AppFlags != row.Packet.AppFlags || detail.HTTPStatus != 200 {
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
	if got, want := strings.Join(tables, ","), "capture_arp,capture_dhcp,capture_dns_messages,capture_host_macs,capture_host_ports,capture_hosts,capture_http_messages,capture_layers,captures,packet_details,packets,schema_migrations"; got != want {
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
	for table, want := range map[string]int{"captures": 1, "schema_migrations": 4} {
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
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&applied); err != nil || applied != 4 {
		t.Fatalf("schema_migrations count = %d, %v; want 4", applied, err)
	}
	page, err := s.ListPackets(ctx, 1, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("ListPackets after upgrade = %+v, %v; want the old packet", page, err)
	}
	p := page.Items[0]
	if p.Info != "old" || p.TCPFlags != 0 || p.TCPAnomalies != 0 || p.PayloadLen != 0 || p.Malformed || p.ChecksumBad || p.Service != "" || p.AppFlags != 0 || p.DNSQName != "" || p.DNSQType != "" || p.HTTPMethod != "" || p.HTTPHost != "" || p.HTTPURI != "" || p.HTTPStatus != 0 {
		t.Errorf("packet after upgrade = %+v", p)
	}
	for _, table := range []string{"capture_layers", "capture_dns_messages", "capture_http_messages"} {
		if _, err := s.db.ExecContext(ctx, `SELECT COUNT(*) FROM `+table); err != nil {
			t.Errorf("%s missing after upgrade: %v", table, err)
		}
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/model ./internal/store`

Expected: FAIL（编译失败：Packet 新字段与迁移 004 缺失）。

- [ ] **Step 3: 写实现**

新增迁移 004 与 `internal/model/app.go`；更新 `model.Packet`、`store/packetColumns`/插入/扫描、`StartCapture` 清表列表；测试文件补新列与新版本断言。

`internal/store/migrations/004_app.sql`（完整文件）：

```sql
ALTER TABLE packets ADD COLUMN dns_qname TEXT NOT NULL DEFAULT '';
ALTER TABLE packets ADD COLUMN dns_qtype TEXT NOT NULL DEFAULT '';
ALTER TABLE packets ADD COLUMN http_method TEXT NOT NULL DEFAULT '';
ALTER TABLE packets ADD COLUMN http_host TEXT NOT NULL DEFAULT '';
ALTER TABLE packets ADD COLUMN http_uri TEXT NOT NULL DEFAULT '';
ALTER TABLE packets ADD COLUMN http_status INTEGER NOT NULL DEFAULT 0;

CREATE TABLE capture_dns_messages (
  capture_id  INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  seq         INTEGER NOT NULL,
  ts_ns       INTEGER NOT NULL,
  src_ip      TEXT    NOT NULL,
  dst_ip      TEXT    NOT NULL,
  id          INTEGER NOT NULL,
  is_response INTEGER NOT NULL DEFAULT 0,
  qname       TEXT    NOT NULL DEFAULT '',
  qtype       TEXT    NOT NULL DEFAULT '',
  rcode       TEXT    NOT NULL DEFAULT '',
  answers     TEXT    NOT NULL DEFAULT '[]',
  PRIMARY KEY (capture_id, seq)
) WITHOUT ROWID;

CREATE TABLE capture_http_messages (
  capture_id     INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  seq            INTEGER NOT NULL,
  ts_ns          INTEGER NOT NULL,
  src_ip         TEXT    NOT NULL,
  dst_ip         TEXT    NOT NULL,
  src_port       INTEGER,
  dst_port       INTEGER,
  is_request     INTEGER NOT NULL DEFAULT 0,
  method         TEXT    NOT NULL DEFAULT '',
  uri            TEXT    NOT NULL DEFAULT '',
  version        TEXT    NOT NULL DEFAULT '',
  host           TEXT    NOT NULL DEFAULT '',
  status_code    INTEGER NOT NULL DEFAULT 0,
  reason         TEXT    NOT NULL DEFAULT '',
  content_type   TEXT    NOT NULL DEFAULT '',
  content_length INTEGER NOT NULL DEFAULT 0,
  user_agent     TEXT    NOT NULL DEFAULT '',
  body_len       INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (capture_id, seq)
) WITHOUT ROWID;
```

`internal/model/app.go`（完整文件）：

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

// DNSMessage is one DNS query or response message extracted from a packet.
type DNSMessage struct {
	Seq        int64    `json:"seq"`
	TSNs       int64    `json:"ts_ns"`
	SrcIP      string   `json:"src_ip"`
	DstIP      string   `json:"dst_ip"`
	ID         uint16   `json:"id"`
	IsResponse bool     `json:"is_response"`
	QName      string   `json:"qname"`
	QType      string   `json:"qtype"`
	RCode      string   `json:"rcode"`
	Answers    []string `json:"answers"`
}

// DNSTransaction pairs a DNS query with its response (or leaves one side missing).
type DNSTransaction struct {
	ID          uint16    `json:"id"`
	ClientIP    string    `json:"client_ip"`
	ServerIP    string    `json:"server_ip"`
	QName       string    `json:"qname"`
	QType       string    `json:"qtype"`
	RCode       string    `json:"rcode"`
	Answers     []string  `json:"answers"`
	QuerySeq    int64     `json:"query_seq"`
	ResponseSeq int64     `json:"response_seq"`
	QueryTS     *NanoTime `json:"query_ts"`
	ResponseTS  *NanoTime `json:"response_ts"`
	LatencyMS   float64   `json:"latency_ms"`
	Responded   bool      `json:"responded"`
}

type DNSSummary struct {
	Queries      int64   `json:"queries"`
	Responses    int64   `json:"responses"`
	Matched      int64   `json:"matched"`
	NXDomain     int64   `json:"nxdomain"`
	ServFail     int64   `json:"servfail"`
	Unanswered   int64   `json:"unanswered"`
	Orphans      int64   `json:"orphans"`
	AvgLatencyMS float64 `json:"avg_latency_ms"`
}

type DNSReport struct {
	Total   int64            `json:"total"`
	Items   []DNSTransaction `json:"items"`
	Summary DNSSummary       `json:"summary"`
}

// HTTPMessage is one HTTP request or response message extracted from a single TCP payload.
type HTTPMessage struct {
	Seq           int64   `json:"seq"`
	TSNs          int64   `json:"ts_ns"`
	SrcIP         string  `json:"src_ip"`
	DstIP         string  `json:"dst_ip"`
	SrcPort       *uint16 `json:"src_port"`
	DstPort       *uint16 `json:"dst_port"`
	IsRequest     bool    `json:"is_request"`
	Method        string  `json:"method"`
	URI           string  `json:"uri"`
	Version       string  `json:"version"`
	Host          string  `json:"host"`
	StatusCode    int     `json:"status_code"`
	Reason        string  `json:"reason"`
	ContentType   string  `json:"content_type"`
	ContentLength int     `json:"content_length"`
	UserAgent     string  `json:"user_agent"`
	BodyLen       int     `json:"body_len"`
}

// HTTPTransaction pairs a request with its response on the same TCP connection.
type HTTPTransaction struct {
	ClientIP        string    `json:"client_ip"`
	ClientPort      *uint16   `json:"client_port"`
	ServerIP        string    `json:"server_ip"`
	ServerPort      *uint16   `json:"server_port"`
	RequestSeq      int64     `json:"request_seq"`
	ResponseSeq     int64     `json:"response_seq"`
	RequestTS       *NanoTime `json:"request_ts"`
	ResponseTS      *NanoTime `json:"response_ts"`
	Method          string    `json:"method"`
	URI             string    `json:"uri"`
	Version         string    `json:"version"`
	Host            string    `json:"host"`
	StatusCode      int       `json:"status_code"`
	Reason          string    `json:"reason"`
	ContentType     string    `json:"content_type"`
	ContentLength   int       `json:"content_length"`
	UserAgent       string    `json:"user_agent"`
	RequestBodyLen  int       `json:"request_body_len"`
	ResponseBodyLen int       `json:"response_body_len"`
	DurationMS      float64   `json:"duration_ms"`
	Responded       bool      `json:"responded"`
}

type HTTPSummary struct {
	Requests      int64   `json:"requests"`
	Responses     int64   `json:"responses"`
	Matched       int64   `json:"matched"`
	Incomplete    int64   `json:"incomplete"`
	Orphans       int64   `json:"orphans"`
	Status4xx     int64   `json:"status_4xx"`
	Status5xx     int64   `json:"status_5xx"`
	AvgDurationMS float64 `json:"avg_duration_ms"`
}

type HTTPReport struct {
	Total   int64             `json:"total"`
	Items   []HTTPTransaction `json:"items"`
	Summary HTTPSummary       `json:"summary"`
}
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
	DNSQName     string   `json:"dns_qname"`
	DNSQType     string   `json:"dns_qtype"`
	HTTPMethod   string   `json:"http_method"`
	HTTPHost     string   `json:"http_host"`
	HTTPURI      string   `json:"http_uri"`
	HTTPStatus   int      `json:"http_status"`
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
	network, transport, protocol, info, layers, tcp_flags, tcp_anomalies, payload_len, malformed, checksum_bad, service, app_flags,
	dns_qname, dns_qtype, http_method, http_host, http_uri, http_status`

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
		network, transport, protocol, info, layers, tcp_flags, tcp_anomalies, payload_len, malformed, checksum_bad, service, app_flags,
		dns_qname, dns_qtype, http_method, http_host, http_uri, http_status)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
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
			p.TCPFlags, p.TCPAnomalies, p.PayloadLen, boolInt(p.Malformed), boolInt(p.ChecksumBad), p.Service, p.AppFlags,
			p.DNSQName, p.DNSQType, p.HTTPMethod, p.HTTPHost, p.HTTPURI, p.HTTPStatus)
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
		httpStatus   int
		layers       string
		tree         []byte
		raw          []byte
	)
	dests := []any{&d.ID, &d.CaptureID, &d.Seq, &ns, &d.CapLen, &d.WireLen, &d.Src, &d.Dst, &d.SrcMAC, &d.DstMAC, &d.SrcIP, &d.DstIP,
		&d.SrcPort, &d.DstPort, &d.Network, &d.Transport, &d.Protocol, &d.Info, &layers,
		&tcpFlags, &tcpAnomalies, &payloadLen, &malformed, &checksumBad, &d.Service, &appFlags,
		&d.DNSQName, &d.DNSQType, &d.HTTPMethod, &d.HTTPHost, &d.HTTPURI, &httpStatus}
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
	d.HTTPStatus = httpStatus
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
	for _, table := range []string{"packets", "capture_layers", "capture_hosts", "capture_host_macs", "capture_host_ports", "capture_arp", "capture_dhcp", "capture_dns_messages", "capture_http_messages"} {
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

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `go test -count=1 ./...`

Expected: PASS（全仓 Go 测试；顶层 `--- PASS` 由 251 增至 252）。

- [ ] **Step 5: 提交**

```bash
git add internal/store/migrations/004_app.sql internal/model/app.go internal/model/app_test.go internal/model/packet.go internal/model/model_test.go internal/store/packets.go internal/store/ingest.go internal/store/packet_facts_test.go internal/store/store_test.go
git commit -m "feat: add app-layer message tables and packet columns"
```

---

### Task 2: DNS/HTTP 解析器、解码接入与应用过滤字段

**Files:**
- Create: `internal/app/app.go`
- Create: `internal/app/app_test.go`
- Modify: `internal/decode/decode.go`
- Modify: `internal/decode/facts.go`
- Create: `internal/decode/app_facts_test.go`
- Modify: `internal/filter/filter.go`
- Modify: `internal/filter/filter_test.go`

**Interfaces:**
- Consumes: Task 1 的 `model.DNSMessage`/`HTTPMessage`/Packet 新列；既有 gopacket 解码层与过滤器字段表。
- Produces: `app.ParseDNS`/`app.ParseHTTP`（单 TCP 载荷段解析，规范化 RCode/类型/回答）；`decode.Result` 增加 `DNS`/`HTTP`，`decode.Packet` 写入 Packet 应用列并把 `appFlagsOf` 改为按位 OR；过滤器支持 `dns.qry.name`、`dns.qry.type`、`http.host`、`http.request.method`、`http.request.uri`、`http.response.code`。

实现应用层解析与接入：DNS 从 gopacket DNS 层提取规范化事务字段；HTTP 从单个 TCP 载荷段解析请求行/状态行与常用头；解码结果填充包列与过滤字段，应用层标志改为按位累加。

- [ ] **Step 1: 写失败测试**

新增 `app` 解析测试（DNS 回答格式、响应码、HTTP 请求/响应、畸形输入）；decode 测试覆盖 DNS 查询/响应与 HTTP 请求/响应帧的 Result 与包列；filter 测试覆盖新字段的 SQL 与非法数字。RED 时解析包/Result 字段/字段映射缺失。

`internal/app/app_test.go`（完整文件）：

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

package app

import (
	"net"
	"reflect"
	"testing"

	"github.com/gopacket/gopacket/layers"
)

func TestParseDNS(t *testing.T) {
	resp := &layers.DNS{
		ID: 0x1234, QR: true, ResponseCode: layers.DNSResponseCodeNXDomain,
		Questions: []layers.DNSQuestion{{Name: []byte("example.com"), Type: layers.DNSTypeAAAA}},
		Answers: []layers.DNSResourceRecord{
			{Name: []byte("example.com"), Type: layers.DNSTypeA, IP: net.ParseIP("93.184.216.34")},
			{Name: []byte("www.example.com"), Type: layers.DNSTypeCNAME, CNAME: []byte("example.com")},
			{Name: []byte("example.com"), Type: layers.DNSTypeTXT, TXTs: [][]byte{[]byte("v=spf1"), []byte("-all")}},
			{Name: []byte("example.com"), Type: layers.DNSTypeMX, MX: layers.DNSMX{Preference: 10, Name: []byte("mail.example.com")}},
			{Name: []byte("_svc._tcp.example.com"), Type: layers.DNSTypeSRV, SRV: layers.DNSSRV{Priority: 1, Weight: 2, Port: 443, Name: []byte("host.example.com")}},
		},
	}
	msg := ParseDNS(resp)
	if msg.ID != 0x1234 || !msg.IsResponse || msg.QName != "example.com" || msg.QType != "AAAA" || msg.RCode != "NXDOMAIN" {
		t.Fatalf("ParseDNS header = %+v", msg)
	}
	wantAnswers := []string{
		"example.com A 93.184.216.34",
		"www.example.com CNAME example.com",
		"example.com TXT v=spf1 -all",
		"example.com MX 10 mail.example.com",
		"_svc._tcp.example.com SRV 1 2 443 host.example.com",
	}
	if !reflect.DeepEqual(msg.Answers, wantAnswers) {
		t.Errorf("ParseDNS answers = %v, want %v", msg.Answers, wantAnswers)
	}
	query := ParseDNS(&layers.DNS{ID: 9, Questions: []layers.DNSQuestion{{Name: []byte("a.test"), Type: layers.DNSTypeA}}})
	if query == nil || query.IsResponse || query.RCode != "" || query.QName != "a.test" || query.QType != "A" {
		t.Errorf("query message = %+v", query)
	}
	if ParseDNS(nil) != nil {
		t.Error("ParseDNS(nil) != nil")
	}
	other := ParseDNS(&layers.DNS{ID: 1, QR: true, ResponseCode: layers.DNSResponseCode(99), Questions: []layers.DNSQuestion{{Name: []byte("x"), Type: layers.DNSType(999)}}})
	if other.QType != "999" || other.RCode != "99" {
		t.Errorf("unknown types = %+v", other)
	}
	for code, want := range map[layers.DNSResponseCode]string{
		layers.DNSResponseCodeNoErr: "NOERROR", layers.DNSResponseCodeFormErr: "FORMERR",
		layers.DNSResponseCodeServFail: "SERVFAIL", layers.DNSResponseCodeRefused: "REFUSED",
		layers.DNSResponseCodeNotImp: "NOTIMP",
	} {
		if got := ParseDNS(&layers.DNS{QR: true, ResponseCode: code}).RCode; got != want {
			t.Errorf("rcode %d = %q, want %q", code, got, want)
		}
	}
}

func TestParseHTTP(t *testing.T) {
	request := []byte("POST /submit?x=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test/1.0\r\nContent-Type: application/json\r\nContent-Length: 7\r\nX-Other: ignored\r\n\r\n{\"a\":1}")
	req := ParseHTTP(request, true)
	if req == nil || !req.IsRequest || req.Method != "POST" || req.URI != "/submit?x=1" || req.Version != "HTTP/1.1" ||
		req.Host != "example.com" || req.UserAgent != "test/1.0" || req.ContentType != "application/json" ||
		req.ContentLength != 7 || req.BodyLen != 7 || req.StatusCode != 0 {
		t.Errorf("Parsed request = %+v", req)
	}
	response := []byte("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nnope!")
	res := ParseHTTP(response, false)
	if res == nil || res.IsRequest || res.Version != "HTTP/1.1" || res.StatusCode != 404 || res.Reason != "Not Found" ||
		res.ContentType != "text/plain" || res.ContentLength != 5 || res.BodyLen != 5 {
		t.Errorf("Parsed response = %+v", res)
	}
	noContentLength := ParseHTTP([]byte("HTTP/1.0 200 OK\r\nContent-Length: bad\r\n\r\n"), false)
	if noContentLength == nil || noContentLength.StatusCode != 200 || noContentLength.ContentLength != 0 || noContentLength.Reason != "OK" {
		t.Errorf("response with bad content length = %+v", noContentLength)
	}
	for _, tc := range []struct {
		data      string
		isRequest bool
	}{
		{"", true},
		{"GET / HTTP/1.1\r\nHost: example.com\r\n", true},
		{"GET /only-two HTTP/1.1", true},
		{"GET / NOPE\r\n\r\n", true},
		{"HTTP/1.1 999 Bad\r\n\r\n", false},
		{"HTTP/1.1 99 Bad\r\n\r\n", false},
		{"NOPE 200 OK\r\n\r\n", false},
		{"HTTP/1.1\r\n\r\n", false},
	} {
		if got := ParseHTTP([]byte(tc.data), tc.isRequest); got != nil {
			t.Errorf("ParseHTTP(%q, %v) = %+v, want nil", tc.data, tc.isRequest, got)
		}
	}
}
```

`internal/decode/app_facts_test.go`（完整文件）：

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
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func dnsResponse(id uint16, name string, rcode byte, ip [4]byte) []byte {
	msg := []byte{byte(id >> 8), byte(id), 0x81, rcode, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}
	// question: example.com A IN
	msg = append(msg, 0x07)
	msg = append(msg, []byte("example")...)
	msg = append(msg, 0x03)
	msg = append(msg, []byte("com")...)
	msg = append(msg, 0x00, 0x00, 0x01, 0x00, 0x01)
	// answer: pointer to question name, A, IN, TTL 60, 4-byte IP
	msg = append(msg, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04)
	msg = append(msg, ip[:]...)
	return msg
}

func TestDecodeAppFacts(t *testing.T) {
	query := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolUDP),
		testpackets.UDP(40000, 53),
		gopacket.Payload(testpackets.DNSQuery(0x1234, "example.com")),
	)
	res := decodeFrame(t, query, layers.LinkTypeEthernet)
	if res.DNS == nil {
		t.Fatal("DNS query message is nil")
	}
	if res.DNS.Seq != 1 || res.DNS.ID != 0x1234 || res.DNS.IsResponse || res.DNS.QName != "example.com" || res.DNS.QType != "A" ||
		res.DNS.SrcIP != "10.0.0.1" || res.DNS.DstIP != "10.0.0.2" {
		t.Errorf("DNS query message = %+v", res.DNS)
	}
	if res.Packet.DNSQName != "example.com" || res.Packet.DNSQType != "A" || res.HTTP != nil {
		t.Errorf("packet DNS columns = %+v", res.Packet)
	}

	response := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolUDP),
		testpackets.UDP(53, 40000),
		gopacket.Payload(dnsResponse(0x1234, "example.com", 0x83, [4]byte{93, 184, 216, 34})),
	)
	res = decodeFrame(t, response, layers.LinkTypeEthernet)
	if res.DNS == nil || !res.DNS.IsResponse || res.DNS.RCode != "NXDOMAIN" || res.DNS.QName != "example.com" ||
		len(res.DNS.Answers) != 1 || res.DNS.Answers[0] != "example.com A 93.184.216.34" {
		t.Errorf("DNS response message = %+v", res.DNS)
	}
	if res.Packet.DNSQName != "example.com" || res.Packet.DNSQType != "A" {
		t.Errorf("packet DNS response columns = %+v", res.Packet)
	}

	tcp := func(sport, dport uint16) *layers.TCP {
		v := testpackets.TCP(sport, dport)
		v.PSH, v.ACK = true, true
		return v
	}
	request := []byte("GET /x HTTP/1.1\r\nHost: example.com\r\nUser-Agent: ua\r\n\r\n")
	httpFrame := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		tcp(40000, 80),
		gopacket.Payload(request),
	)
	res = decodeFrame(t, httpFrame, layers.LinkTypeEthernet)
	if res.HTTP == nil || !res.HTTP.IsRequest || res.HTTP.Method != "GET" || res.HTTP.URI != "/x" || res.HTTP.Host != "example.com" ||
		res.HTTP.UserAgent != "ua" || res.HTTP.SrcPort == nil || *res.HTTP.SrcPort != 40000 || *res.HTTP.DstPort != 80 || res.HTTP.BodyLen != 0 {
		t.Errorf("HTTP request message = %+v", res.HTTP)
	}
	if res.Packet.HTTPMethod != "GET" || res.Packet.HTTPHost != "example.com" || res.Packet.HTTPURI != "/x" || res.Packet.HTTPStatus != 0 {
		t.Errorf("packet HTTP request columns = %+v", res.Packet)
	}
	if res.Packet.AppFlags&model.AppFlagHTTPRequest == 0 {
		t.Errorf("HTTP request app flags = %d", res.Packet.AppFlags)
	}
	if res.DNS != nil {
		t.Errorf("HTTP packet has DNS message: %+v", res.DNS)
	}

	responseFrame := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		tcp(80, 40000),
		gopacket.Payload([]byte("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nnope!")),
	)
	res = decodeFrame(t, responseFrame, layers.LinkTypeEthernet)
	if res.HTTP == nil || res.HTTP.IsRequest || res.HTTP.StatusCode != 404 || res.HTTP.Reason != "Not Found" ||
		res.HTTP.ContentType != "text/plain" || res.HTTP.ContentLength != 5 || res.HTTP.BodyLen != 5 {
		t.Errorf("HTTP response message = %+v", res.HTTP)
	}
	if res.Packet.HTTPStatus != 404 || res.Packet.HTTPMethod != "" || res.Packet.HTTPHost != "" {
		t.Errorf("packet HTTP response columns = %+v", res.Packet)
	}
	if res.Packet.AppFlags&model.AppFlagHTTPResponse == 0 {
		t.Errorf("HTTP response app flags = %d", res.Packet.AppFlags)
	}
}
```

`internal/filter/filter_test.go`（整文件替换）：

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
		{"dns.qry.name contains \"example\"", `dns_qname LIKE ? ESCAPE '\'`, []any{"%example%"}},
		{"dns.qry.type == AAAA", "dns_qtype COLLATE NOCASE = ?", []any{"AAAA"}},
		{"http.host == example.com", "http_host COLLATE NOCASE = ?", []any{"example.com"}},
		{"http.host contains \"EXAMPLE\"", `http_host LIKE ? ESCAPE '\'`, []any{"%EXAMPLE%"}},
		{"http.request.method == GET", "http_method COLLATE NOCASE = ?", []any{"GET"}},
		{"http.request.uri contains \"/api\"", `http_uri LIKE ? ESCAPE '\'`, []any{"%/api%"}},
		{"http.response.code >= 400", "http_status >= ?", []any{int64(400)}},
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
		{"http.response.code == abc", "invalid number"},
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

Run: `go test ./internal/app ./internal/decode ./internal/filter`

Expected: FAIL（解析包与 decode Result 新字段不存在；新过滤器字段不识别）。

- [ ] **Step 3: 写实现**

新增 `internal/app/app.go`；`decode.Packet` 填充 `res.DNS`/`res.HTTP` 与 Packet 列；`decode/facts.go` 的 `appFlagsOf` 改为 OR 并增加 `dnsMessageOf`/`httpMessageOf`；`filter.go` 的字符串/整数字段表加入六个应用字段。

`internal/app/app.go`（完整文件）：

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

package app

import (
	"bytes"
	"net"
	"strconv"
	"strings"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

// ParseDNS extracts the transaction fields from a decoded DNS message.
func ParseDNS(d *layers.DNS) *model.DNSMessage {
	if d == nil {
		return nil
	}
	msg := &model.DNSMessage{
		ID:         d.ID,
		IsResponse: d.QR,
		Answers:    []string{},
	}
	if len(d.Questions) > 0 {
		msg.QName = string(d.Questions[0].Name)
		msg.QType = dnsTypeName(d.Questions[0].Type)
	}
	if d.QR {
		msg.RCode = dnsRCodeName(d.ResponseCode)
	}
	for _, rr := range d.Answers {
		msg.Answers = append(msg.Answers, dnsAnswerText(rr))
	}
	return msg
}

func dnsTypeName(t layers.DNSType) string {
	switch t {
	case layers.DNSTypeA:
		return "A"
	case layers.DNSTypeNS:
		return "NS"
	case layers.DNSTypeCNAME:
		return "CNAME"
	case layers.DNSTypeSOA:
		return "SOA"
	case layers.DNSTypePTR:
		return "PTR"
	case layers.DNSTypeMX:
		return "MX"
	case layers.DNSTypeTXT:
		return "TXT"
	case layers.DNSTypeAAAA:
		return "AAAA"
	case layers.DNSTypeSRV:
		return "SRV"
	case layers.DNSTypeOPT:
		return "OPT"
	case layers.DNSTypeHTTPS:
		return "HTTPS"
	case layers.DNSTypeSVCB:
		return "SVCB"
	case layers.DNSTypeURI:
		return "URI"
	default:
		return strconv.Itoa(int(t))
	}
}

func dnsRCodeName(code layers.DNSResponseCode) string {
	switch code {
	case layers.DNSResponseCodeNoErr:
		return "NOERROR"
	case layers.DNSResponseCodeFormErr:
		return "FORMERR"
	case layers.DNSResponseCodeServFail:
		return "SERVFAIL"
	case layers.DNSResponseCodeNXDomain:
		return "NXDOMAIN"
	case layers.DNSResponseCodeNotImp:
		return "NOTIMP"
	case layers.DNSResponseCodeRefused:
		return "REFUSED"
	default:
		return strconv.Itoa(int(code))
	}
}

func dnsAnswerText(rr layers.DNSResourceRecord) string {
	head := string(rr.Name) + " " + dnsTypeName(rr.Type) + " "
	var value string
	switch rr.Type {
	case layers.DNSTypeA, layers.DNSTypeAAAA:
		value = rr.IP.String()
	case layers.DNSTypeNS:
		value = string(rr.NS)
	case layers.DNSTypeCNAME:
		value = string(rr.CNAME)
	case layers.DNSTypePTR:
		value = string(rr.PTR)
	case layers.DNSTypeTXT:
		parts := make([]string, 0, len(rr.TXTs))
		for _, txt := range rr.TXTs {
			parts = append(parts, string(txt))
		}
		value = strings.Join(parts, " ")
	case layers.DNSTypeMX:
		value = strconv.Itoa(int(rr.MX.Preference)) + " " + string(rr.MX.Name)
	case layers.DNSTypeSRV:
		value = strconv.Itoa(int(rr.SRV.Priority)) + " " + strconv.Itoa(int(rr.SRV.Weight)) + " " +
			strconv.Itoa(int(rr.SRV.Port)) + " " + string(rr.SRV.Name)
	case layers.DNSTypeSOA:
		value = string(rr.SOA.MName) + " " + string(rr.SOA.RName)
	default:
		if len(rr.IP) > 0 {
			value = net.IP(rr.IP).String()
		} else if len(rr.Data) > 0 {
			value = "0x" + hexString(rr.Data)
		}
	}
	return strings.TrimSpace(head + value)
}

func hexString(data []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(data)*2)
	for _, b := range data {
		out = append(out, digits[b>>4], digits[b&0x0f])
	}
	return string(out)
}

const maxHTTPHeaderBytes = 64 * 1024

// ParseHTTP extracts request or response metadata from a single TCP payload segment.
func ParseHTTP(data []byte, isRequest bool) *model.HTTPMessage {
	if len(data) == 0 {
		return nil
	}
	head := data
	if len(head) > maxHTTPHeaderBytes {
		head = head[:maxHTTPHeaderBytes]
	}
	end := bytes.Index(head, []byte("\r\n\r\n"))
	if end < 0 {
		return nil
	}
	lines := strings.Split(string(head[:end]), "\r\n")
	if len(lines) == 0 {
		return nil
	}
	msg := &model.HTTPMessage{IsRequest: isRequest}
	start := lines[0]
	if isRequest {
		parts := strings.SplitN(start, " ", 3)
		if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/") {
			return nil
		}
		msg.Method, msg.URI, msg.Version = parts[0], parts[1], parts[2]
	} else {
		parts := strings.SplitN(start, " ", 3)
		if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
			return nil
		}
		code, err := strconv.Atoi(parts[1])
		if err != nil || code < 100 || code > 599 {
			return nil
		}
		msg.Version, msg.StatusCode = parts[0], code
		if len(parts) == 3 {
			msg.Reason = parts[2]
		}
	}
	headers := map[string]string{}
	for _, line := range lines[1:] {
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:colon]))
		headers[key] = strings.TrimSpace(line[colon+1:])
	}
	msg.Host = headers["host"]
	msg.ContentType = headers["content-type"]
	msg.UserAgent = headers["user-agent"]
	if contentLength := headers["content-length"]; contentLength != "" {
		if n, err := strconv.Atoi(contentLength); err == nil && n >= 0 {
			msg.ContentLength = n
		}
	}
	msg.BodyLen = len(data) - (end + 4)
	if msg.BodyLen < 0 {
		msg.BodyLen = 0
	}
	return msg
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
	DNS    *model.DNSMessage
	HTTP   *model.HTTPMessage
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
	res.DNS = dnsMessageOf(ls)
	if res.DNS != nil {
		res.DNS.Seq = pkt.Seq
		res.DNS.TSNs = int64(pkt.TSNs)
		res.DNS.SrcIP, res.DNS.DstIP = pkt.SrcIP, pkt.DstIP
		pkt.DNSQName, pkt.DNSQType = res.DNS.QName, res.DNS.QType
	}
	res.HTTP = httpMessageOf(ls)
	if res.HTTP != nil {
		res.HTTP.Seq = pkt.Seq
		res.HTTP.TSNs = int64(pkt.TSNs)
		res.HTTP.SrcIP, res.HTTP.DstIP = pkt.SrcIP, pkt.DstIP
		res.HTTP.SrcPort, res.HTTP.DstPort = pkt.SrcPort, pkt.DstPort
		if res.HTTP.IsRequest {
			pkt.HTTPMethod, pkt.HTTPHost, pkt.HTTPURI = res.HTTP.Method, res.HTTP.Host, res.HTTP.URI
		} else {
			pkt.HTTPStatus = res.HTTP.StatusCode
		}
	}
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

	"github.com/sre-zone/acapa/internal/app"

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
	var flags uint32
	for _, l := range ls {
		switch l.LayerType() {
		case prototree.LayerTypeHTTPRequest:
			flags |= model.AppFlagHTTPRequest
		case prototree.LayerTypeHTTPResponse:
			flags |= model.AppFlagHTTPResponse
		case layers.LayerTypeTLS:
			if c := l.LayerContents(); len(c) > 0 && c[0] == 0x16 {
				flags |= model.AppFlagTLSHandshake
			}
		}
	}
	return flags
}

func dnsMessageOf(ls []gopacket.Layer) *model.DNSMessage {
	for _, l := range ls {
		if dns, ok := l.(*layers.DNS); ok {
			return app.ParseDNS(dns)
		}
	}
	return nil
}

func httpMessageOf(ls []gopacket.Layer) *model.HTTPMessage {
	for _, l := range ls {
		switch l.LayerType() {
		case prototree.LayerTypeHTTPRequest:
			return app.ParseHTTP(l.LayerContents(), true)
		case prototree.LayerTypeHTTPResponse:
			return app.ParseHTTP(l.LayerContents(), false)
		}
	}
	return nil
}
```

`internal/filter/filter.go`（整文件替换）：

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
	"seq":                {"seq"},
	"frame.number":       {"seq"},
	"frame.seq":          {"seq"},
	"frame.len":          {"wire_len"},
	"frame.wire_len":     {"wire_len"},
	"frame.cap_len":      {"cap_len"},
	"cap_len":            {"cap_len"},
	"wire_len":           {"wire_len"},
	"payload_len":        {"payload_len"},
	"tcp.len":            {"payload_len"},
	"tcp.flags":          {"tcp_flags"},
	"tcp_anomalies":      {"tcp_anomalies"},
	"app_flags":          {"app_flags"},
	"ts_ns":              {"ts_ns"},
	"frame.time_ns":      {"ts_ns"},
	"http.response.code": {"http_status"},
}

var boolFields = map[string]string{
	"malformed":    "malformed",
	"checksum_bad": "checksum_bad",
}

var stringFields = map[string]stringField{
	"protocol":            {column: "protocol", nocase: true},
	"transport":           {column: "transport", nocase: true},
	"network":             {column: "network", nocase: true},
	"service":             {column: "service", nocase: true, contains: true},
	"info":                {column: "info", contains: true},
	"src":                 {column: "src", contains: true},
	"dst":                 {column: "dst", contains: true},
	"dns.qry.name":        {column: "dns_qname", nocase: true, contains: true},
	"dns.qry.type":        {column: "dns_qtype", nocase: true},
	"http.host":           {column: "http_host", nocase: true, contains: true},
	"http.request.method": {column: "http_method", nocase: true},
	"http.request.uri":    {column: "http_uri", contains: true},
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

Run: `go test -count=1 ./...`

Expected: PASS（全仓 Go 测试；`--- PASS` 增至 255）。

- [ ] **Step 5: 提交**

```bash
git add internal/app/app.go internal/app/app_test.go internal/decode/decode.go internal/decode/facts.go internal/decode/app_facts_test.go internal/filter/filter.go internal/filter/filter_test.go
git commit -m "feat: parse DNS and HTTP messages and expose app filter fields"
```

---

### Task 3: 批事实存储与 DNS/HTTP 事务报表查询

**Files:**
- Modify: `internal/model/facts.go`
- Modify: `internal/analyze/analyze.go`
- Create: `internal/analyze/app_test.go`
- Modify: `internal/store/facts.go`
- Create: `internal/store/app.go`
- Create: `internal/store/app_test.go`

**Interfaces:**
- Consumes: Task 1 的消息表、Task 2 的 `decode.Result.DNS/HTTP` 与既有 `BatchFacts`/Analyzer/`InsertBatch` 事务路径。
- Produces: `BatchFacts.DNSMessages/HTTPMessages`；Analyzer 收集并在 Snapshot/ResetBatch/Take 中维护应用消息批；store insertFacts upsert 两张消息表；`Store.DNSReport`/`Store.HTTPReport` 完成查询 FIFO 配对、孤立/未完成处理、汇总与排序分页。

把应用消息按批写入数据库，并在查询时配对成事务：DNS 按 ID+端点 FIFO 配对并计算延迟/响应码统计；HTTP 按连接 FIFO 配对请求与响应、计算耗时/状态码统计，处理孤立响应与未完成请求。

- [ ] **Step 1: 写失败测试**

Analyzer 测试验证 Snapshot 不清空、ResetBatch 清空、Take 返回；store 测试用真实 SQLite 插入消息并验证 DNS（匹配/未响应/孤立/NXDOMAIN/SERVFAIL/延迟/分页）与 HTTP（匹配/孤立/未完成/4xx/5xx/耗时/分页）报表及空捕获/缺失捕获。RED 时 BatchFacts 字段与报表查询缺失。

`internal/analyze/app_test.go`（完整文件）：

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

package analyze

import (
	"testing"

	"github.com/sre-zone/acapa/internal/decode"
	"github.com/sre-zone/acapa/internal/model"
)

func TestAnalyzerCollectsAppMessagesInBatch(t *testing.T) {
	an := New()
	an.Observe(&decode.Result{
		Packet: model.Packet{Seq: 1, TSNs: model.Int64(1000)},
		DNS:    &model.DNSMessage{Seq: 1, TSNs: 1000, SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 7, QName: "example.com", QType: "A", Answers: []string{}},
	})
	an.Observe(&decode.Result{
		Packet: model.Packet{Seq: 2, TSNs: model.Int64(2000)},
		HTTP:   &model.HTTPMessage{Seq: 2, TSNs: 2000, SrcIP: "10.0.0.1", DstIP: "93.184.216.34", IsRequest: true, Method: "GET", URI: "/", Host: "example.com"},
	})
	first := an.Snapshot()
	if len(first.DNSMessages) != 1 || first.DNSMessages[0].QName != "example.com" || len(first.HTTPMessages) != 1 || first.HTTPMessages[0].Method != "GET" {
		t.Fatalf("snapshot app messages = %+v / %+v", first.DNSMessages, first.HTTPMessages)
	}
	// Snapshot does not clear the batch.
	if again := an.Snapshot(); len(again.DNSMessages) != 1 || len(again.HTTPMessages) != 1 {
		t.Errorf("second snapshot after Snapshot = %d/%d messages", len(again.DNSMessages), len(again.HTTPMessages))
	}
	an.ResetBatch()
	if cleared := an.Snapshot(); len(cleared.DNSMessages) != 0 || len(cleared.HTTPMessages) != 0 {
		t.Errorf("messages after ResetBatch = %d/%d", len(cleared.DNSMessages), len(cleared.HTTPMessages))
	}
	an.Observe(&decode.Result{Packet: model.Packet{Seq: 3, TSNs: model.Int64(3000)}, DNS: &model.DNSMessage{Seq: 3, QName: "next.test"}})
	taken := an.Take()
	if len(taken.DNSMessages) != 1 || taken.DNSMessages[0].QName != "next.test" || len(taken.HTTPMessages) != 0 {
		t.Errorf("Take app messages = %+v / %+v", taken.DNSMessages, taken.HTTPMessages)
	}
	if after := an.Snapshot(); len(after.DNSMessages) != 0 {
		t.Errorf("messages after Take = %+v", after.DNSMessages)
	}
}
```

`internal/store/app_test.go`（完整文件）：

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

func TestDNSReport(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "dns")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(offset time.Duration) int64 { return ts.Add(offset).UnixNano() }
	msgs := []model.DNSMessage{
		{Seq: 1, TSNs: at(0), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 0x1111, QName: "example.com", QType: "A", Answers: []string{}},
		{Seq: 2, TSNs: at(time.Second), SrcIP: "8.8.8.8", DstIP: "10.0.0.1", ID: 0x1111, IsResponse: true, QName: "example.com", QType: "A", RCode: "NOERROR", Answers: []string{"example.com A 93.184.216.34"}},
		{Seq: 3, TSNs: at(2 * time.Second), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 0x2222, QName: "missing.test", QType: "A", Answers: []string{}},
		{Seq: 4, TSNs: at(3 * time.Second), SrcIP: "8.8.8.8", DstIP: "10.0.0.1", ID: 0x3333, IsResponse: true, QName: "nx.test", QType: "AAAA", RCode: "NXDOMAIN", Answers: []string{}},
		{Seq: 5, TSNs: at(4 * time.Second), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 0x4444, QName: "fail.test", QType: "A", Answers: []string{}},
		{Seq: 6, TSNs: at(5 * time.Second), SrcIP: "8.8.8.8", DstIP: "10.0.0.1", ID: 0x4444, IsResponse: true, QName: "fail.test", QType: "A", RCode: "SERVFAIL", Answers: []string{}},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{DNSMessages: msgs}); err != nil {
		t.Fatal(err)
	}
	report, err := s.DNSReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 4 || len(report.Items) != 4 {
		t.Fatalf("DNS report = %+v, want 4 transactions", report)
	}
	wantSummary := model.DNSSummary{Queries: 3, Responses: 3, Matched: 2, NXDomain: 1, ServFail: 1, Unanswered: 1, Orphans: 1, AvgLatencyMS: 1000}
	if report.Summary != wantSummary {
		t.Errorf("DNS summary = %+v, want %+v", report.Summary, wantSummary)
	}
	first := report.Items[0]
	if first.ID != 0x1111 || first.ClientIP != "10.0.0.1" || first.ServerIP != "8.8.8.8" || first.QName != "example.com" || first.QType != "A" ||
		first.RCode != "NOERROR" || !reflect.DeepEqual(first.Answers, []string{"example.com A 93.184.216.34"}) ||
		first.QuerySeq != 1 || first.ResponseSeq != 2 || !first.Responded || first.LatencyMS != 1000 ||
		first.QueryTS == nil || first.ResponseTS == nil || !first.QueryTS.Time.Equal(ts) || !first.ResponseTS.Time.Equal(ts.Add(time.Second)) {
		t.Errorf("matched DNS transaction = %+v", first)
	}
	second := report.Items[1]
	if second.ID != 0x2222 || second.QuerySeq != 3 || second.ResponseSeq != 0 || second.Responded || second.LatencyMS != 0 || second.Answers == nil || len(second.Answers) != 0 {
		t.Errorf("unanswered DNS transaction = %+v", second)
	}
	orphan := report.Items[2]
	if orphan.ID != 0x3333 || orphan.ClientIP != "10.0.0.1" || orphan.ServerIP != "8.8.8.8" || orphan.QuerySeq != 0 || orphan.ResponseSeq != 4 || orphan.RCode != "NXDOMAIN" || orphan.Responded {
		t.Errorf("orphan DNS transaction = %+v", orphan)
	}
	if last := report.Items[3]; last.ID != 0x4444 || last.RCode != "SERVFAIL" || !last.Responded || last.QuerySeq != 5 || last.ResponseSeq != 6 {
		t.Errorf("matched SERVFAIL transaction = %+v", last)
	}

	page, err := s.DNSReport(ctx, c.ID, 2, 1)
	if err != nil || page.Total != 4 || len(page.Items) != 2 || page.Items[0].QuerySeq != 3 || page.Items[1].ResponseSeq != 4 {
		t.Errorf("paged DNS report = %+v, %v", page, err)
	}
	emptyCapture := createCapture(t, s, "empty")
	empty, err := s.DNSReport(ctx, emptyCapture.ID, 10, 0)
	if err != nil || empty.Total != 0 || empty.Items == nil || len(empty.Items) != 0 || empty.Summary != (model.DNSSummary{}) {
		t.Errorf("empty DNS report = %+v, %v", empty, err)
	}
	if _, err := s.DNSReport(ctx, 999, 10, 0); err == nil {
		t.Error("missing capture DNS report succeeded")
	}
}

func TestHTTPReport(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "http")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(offset time.Duration) int64 { return ts.Add(offset).UnixNano() }
	port := func(p uint16) *uint16 { return &p }
	msgs := []model.HTTPMessage{
		{Seq: 1, TSNs: at(0), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(40000), DstPort: port(80), IsRequest: true,
			Method: "GET", URI: "/a", Version: "HTTP/1.1", Host: "example.com", UserAgent: "test/1.0"},
		{Seq: 2, TSNs: at(time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.1", SrcPort: port(80), DstPort: port(40000),
			Version: "HTTP/1.1", StatusCode: 200, Reason: "OK", ContentType: "text/html", ContentLength: 5, BodyLen: 5},
		{Seq: 3, TSNs: at(2 * time.Second), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(40000), DstPort: port(80), IsRequest: true,
			Method: "GET", URI: "/b", Version: "HTTP/1.1", Host: "example.com", UserAgent: "test/1.0"},
		{Seq: 4, TSNs: at(3 * time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.1", SrcPort: port(80), DstPort: port(40000),
			Version: "HTTP/1.1", StatusCode: 404, Reason: "Not Found", ContentType: "text/plain", ContentLength: 4, BodyLen: 4},
		{Seq: 5, TSNs: at(4 * time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.2", SrcPort: port(80), DstPort: port(40001),
			Version: "HTTP/1.1", StatusCode: 500, Reason: "Error", ContentType: "text/plain", ContentLength: 5, BodyLen: 5},
		{Seq: 6, TSNs: at(5 * time.Second), SrcIP: "10.0.0.2", DstIP: "93.184.216.34", SrcPort: port(40001), DstPort: port(80), IsRequest: true,
			Method: "GET", URI: "/c", Version: "HTTP/1.1", Host: "other.example", UserAgent: "ua/2"},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{HTTPMessages: msgs}); err != nil {
		t.Fatal(err)
	}
	report, err := s.HTTPReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 4 || len(report.Items) != 4 {
		t.Fatalf("HTTP report = %+v, want 4 transactions", report)
	}
	wantSummary := model.HTTPSummary{Requests: 3, Responses: 3, Matched: 2, Incomplete: 1, Orphans: 1, Status4xx: 1, Status5xx: 1, AvgDurationMS: 1000}
	if report.Summary != wantSummary {
		t.Errorf("HTTP summary = %+v, want %+v", report.Summary, wantSummary)
	}
	first := report.Items[0]
	if first.ClientIP != "10.0.0.1" || first.ClientPort == nil || *first.ClientPort != 40000 || first.ServerIP != "93.184.216.34" ||
		first.ServerPort == nil || *first.ServerPort != 80 || first.RequestSeq != 1 || first.ResponseSeq != 2 ||
		first.Method != "GET" || first.URI != "/a" || first.Version != "HTTP/1.1" || first.Host != "example.com" ||
		first.StatusCode != 200 || first.Reason != "OK" || first.ContentType != "text/html" || first.ContentLength != 5 ||
		first.UserAgent != "test/1.0" || first.RequestBodyLen != 0 || first.ResponseBodyLen != 5 || !first.Responded ||
		first.DurationMS != 1000 || first.RequestTS == nil || first.ResponseTS == nil || !first.RequestTS.Time.Equal(ts) {
		t.Errorf("first HTTP transaction = %+v", first)
	}
	if report.Items[1].URI != "/b" || report.Items[1].StatusCode != 404 || report.Items[1].Reason != "Not Found" || !report.Items[1].Responded {
		t.Errorf("second HTTP transaction = %+v", report.Items[1])
	}
	orphan := report.Items[2]
	if orphan.ClientIP != "10.0.0.2" || orphan.ClientPort == nil || *orphan.ClientPort != 40001 || orphan.ServerPort == nil || *orphan.ServerPort != 80 ||
		orphan.RequestSeq != 0 || orphan.ResponseSeq != 5 || orphan.StatusCode != 500 || orphan.Responded || orphan.Method != "" {
		t.Errorf("orphan HTTP transaction = %+v", orphan)
	}
	incomplete := report.Items[3]
	if incomplete.ClientIP != "10.0.0.2" || incomplete.RequestSeq != 6 || incomplete.ResponseSeq != 0 || incomplete.Method != "GET" ||
		incomplete.URI != "/c" || incomplete.Host != "other.example" || incomplete.UserAgent != "ua/2" || incomplete.Responded || incomplete.StatusCode != 0 {
		t.Errorf("incomplete HTTP transaction = %+v", incomplete)
	}
	page, err := s.HTTPReport(ctx, c.ID, 2, 1)
	if err != nil || page.Total != 4 || len(page.Items) != 2 || page.Items[0].RequestSeq != 3 || page.Items[1].ResponseSeq != 5 {
		t.Errorf("paged HTTP report = %+v, %v", page, err)
	}
	emptyCapture := createCapture(t, s, "empty")
	empty, err := s.HTTPReport(ctx, emptyCapture.ID, 10, 0)
	if err != nil || empty.Total != 0 || empty.Items == nil || len(empty.Items) != 0 || empty.Summary != (model.HTTPSummary{}) {
		t.Errorf("empty HTTP report = %+v, %v", empty, err)
	}
	if _, err := s.HTTPReport(ctx, 999, 10, 0); err == nil {
		t.Error("missing capture HTTP report succeeded")
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/analyze ./internal/store`

Expected: FAIL（编译失败：BatchFacts 新字段与 DNSReport/HTTPReport 未定义）。

- [ ] **Step 3: 写实现**

`model/facts.go` 增加两切片；Analyzer 追加/拷贝/清空；`insertFacts` 增加两张表的 upsert（answers JSON 编码、nil 端口写 NULL）；新增 `internal/store/app.go` 实现配对与汇总。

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
	Layers       []LayerDelta
	Hosts        []HostDelta
	HostMACs     []HostMACDelta
	HostPorts    []HostPortDelta
	ARP          []ARPDelta
	DHCP         []DHCPEvent
	DNSMessages  []DNSMessage
	HTTPMessages []HTTPMessage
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

`internal/analyze/analyze.go`（整文件替换）：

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

package analyze

import (
	"sort"

	"github.com/sre-zone/acapa/internal/decode"
	"github.com/sre-zone/acapa/internal/model"
)

// Analyzer turns decoded packets into per-packet TCP anomalies and per-capture fact deltas. One Analyzer serves one
// capture parse; the stateful TCP map lives for the whole parse while batch accumulators are drained by Take.
type Analyzer struct {
	tcp          map[flowKey]*tcpFlow
	layers       map[layerKey]*layerCount
	hosts        map[string]*hostCount
	hostMACs     map[macKey]int64
	hostPorts    map[portKey]*portCount
	arp          map[arpKey]*arpCount
	dhcp         []model.DHCPEvent
	dnsMessages  []model.DNSMessage
	httpMessages []model.HTTPMessage
	paths        map[pathKey]string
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
		key := flowKey{srcIP: pkt.SrcIP, dstIP: pkt.DstIP}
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
	if res.DNS != nil {
		a.dnsMessages = append(a.dnsMessages, *res.DNS)
	}
	if res.HTTP != nil {
		a.httpMessages = append(a.httpMessages, *res.HTTP)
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
		start := f.offset(tcp.Seq)
		if tcp.Flags&model.TCPFlagSYN != 0 {
			start++
		}
		end := start + int64(tcp.PayloadLen)
		if f.overlaps(start, end) {
			anomalies |= model.TCPAnomalyRetransmission
		}
		f.addInterval(start, end)
		if f.hasExpected {
			if start > f.expected {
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
		if iv.start >= end {
			break
		}
		if start < iv.end && iv.start < end {
			return true
		}
	}
	return false
}

func (f *tcpFlow) addInterval(start, end int64) {
	if len(f.intervals) == 0 {
		f.intervals = append(f.intervals, seqInterval{start: start, end: end})
		return
	}
	last := &f.intervals[len(f.intervals)-1]
	if start >= last.end {
		if start == last.end {
			if end > last.end {
				last.end = end
			}
			return
		}
		f.intervals = append(f.intervals, seqInterval{start: start, end: end})
		return
	}
	idx := sort.Search(len(f.intervals), func(i int) bool { return f.intervals[i].end >= start })
	newStart, newEnd := start, end
	j := idx
	for j < len(f.intervals) && f.intervals[j].start <= newEnd {
		if f.intervals[j].start < newStart {
			newStart = f.intervals[j].start
		}
		if f.intervals[j].end > newEnd {
			newEnd = f.intervals[j].end
		}
		j++
	}
	if j == idx {
		f.intervals = append(f.intervals, seqInterval{})
		copy(f.intervals[idx+1:], f.intervals[idx:])
		f.intervals[idx] = seqInterval{start: newStart, end: newEnd}
		return
	}
	f.intervals[idx] = seqInterval{start: newStart, end: newEnd}
	copy(f.intervals[idx+1:], f.intervals[j:])
	f.intervals = f.intervals[:len(f.intervals)-(j-idx-1)]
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
	facts := a.Snapshot()
	a.ResetBatch()
	return facts
}

// Snapshot returns the facts accumulated since the last ResetBatch without clearing them; the stateful TCP map is untouched.
func (a *Analyzer) Snapshot() model.BatchFacts {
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
	facts.DHCP = append([]model.DHCPEvent(nil), a.dhcp...)
	facts.DNSMessages = append([]model.DNSMessage(nil), a.dnsMessages...)
	facts.HTTPMessages = append([]model.HTTPMessage(nil), a.httpMessages...)
	return facts
}

// ResetBatch clears the batch accumulators while keeping the stateful TCP map and the path intern cache.
func (a *Analyzer) ResetBatch() {
	a.layers = map[layerKey]*layerCount{}
	a.hosts = map[string]*hostCount{}
	a.hostMACs = map[macKey]int64{}
	a.hostPorts = map[portKey]*portCount{}
	a.arp = map[arpKey]*arpCount{}
	a.dhcp = nil
	a.dnsMessages = nil
	a.httpMessages = nil
}
```

`internal/store/facts.go`（整文件替换）：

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

`internal/store/app.go`（完整文件）：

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
	"fmt"
	"math"
	"sort"

	"github.com/sre-zone/acapa/internal/model"
)

func roundMilliseconds(ns int64) float64 {
	return math.Round(float64(ns)/1e3) / 1000
}

func paginate(items int, limit, offset int) (int, int) {
	if offset < 0 {
		offset = 0
	}
	if offset >= items {
		return items, items
	}
	end := offset + limit
	if end > items {
		end = items
	}
	return offset, end
}

type dnsPairKey struct {
	client, server string
	id             uint16
}

// DNSReport pairs DNS queries and responses of a capture and summarizes the result.
func (s *Store) DNSReport(ctx context.Context, captureID int64, limit, offset int) (*model.DNSReport, error) {
	out := &model.DNSReport{Items: []model.DNSTransaction{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, id, is_response, qname, qtype, rcode, answers
		FROM capture_dns_messages WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return out, fmt.Errorf("query DNS messages of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	pending := map[dnsPairKey][]model.DNSMessage{}
	var transactions []model.DNSTransaction
	var latencySum float64
	for rows.Next() {
		var (
			msg         model.DNSMessage
			id          int64
			isResponse  int
			answersText string
		)
		if err := rows.Scan(&msg.Seq, &msg.TSNs, &msg.SrcIP, &msg.DstIP, &id, &isResponse, &msg.QName, &msg.QType, &msg.RCode, &answersText); err != nil {
			return out, fmt.Errorf("scan DNS message of capture %d: %w", captureID, err)
		}
		msg.ID = uint16(id)
		msg.IsResponse = isResponse != 0
		if err := json.Unmarshal([]byte(answersText), &msg.Answers); err != nil {
			return out, fmt.Errorf("decode DNS answers of packet %d in capture %d: %w", msg.Seq, captureID, err)
		}
		if msg.Answers == nil {
			msg.Answers = []string{}
		}
		if !msg.IsResponse {
			out.Summary.Queries++
			key := dnsPairKey{client: msg.SrcIP, server: msg.DstIP, id: msg.ID}
			pending[key] = append(pending[key], msg)
			continue
		}
		out.Summary.Responses++
		if msg.RCode == "NXDOMAIN" {
			out.Summary.NXDomain++
		} else if msg.RCode == "SERVFAIL" {
			out.Summary.ServFail++
		}
		key := dnsPairKey{client: msg.DstIP, server: msg.SrcIP, id: msg.ID}
		queue := pending[key]
		if len(queue) == 0 {
			out.Summary.Orphans++
			tx := model.DNSTransaction{
				ID: msg.ID, ClientIP: msg.DstIP, ServerIP: msg.SrcIP,
				QName: msg.QName, QType: msg.QType, RCode: msg.RCode, Answers: msg.Answers,
				ResponseSeq: msg.Seq, ResponseTS: nanoPtr(msg.TSNs),
			}
			transactions = append(transactions, tx)
			continue
		}
		query := queue[0]
		pending[key] = queue[1:]
		delta := msg.TSNs - query.TSNs
		if delta < 0 {
			delta = 0
		}
		latency := roundMilliseconds(delta)
		tx := model.DNSTransaction{
			ID: msg.ID, ClientIP: query.SrcIP, ServerIP: query.DstIP,
			QName: query.QName, QType: query.QType, RCode: msg.RCode, Answers: msg.Answers,
			QuerySeq: query.Seq, ResponseSeq: msg.Seq,
			QueryTS: nanoPtr(query.TSNs), ResponseTS: nanoPtr(msg.TSNs),
			LatencyMS: latency, Responded: true,
		}
		if tx.QName == "" {
			tx.QName = msg.QName
			tx.QType = msg.QType
		}
		out.Summary.Matched++
		latencySum += latency
		transactions = append(transactions, tx)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query DNS messages of capture %d: %w", captureID, err)
	}
	for _, queue := range pending {
		for _, query := range queue {
			out.Summary.Unanswered++
			transactions = append(transactions, model.DNSTransaction{
				ID: query.ID, ClientIP: query.SrcIP, ServerIP: query.DstIP,
				QName: query.QName, QType: query.QType, Answers: []string{},
				QuerySeq: query.Seq, QueryTS: nanoPtr(query.TSNs),
			})
		}
	}
	sort.Slice(transactions, func(i, j int) bool {
		si, sj := transactions[i].QuerySeq, transactions[j].QuerySeq
		if si == 0 {
			si = transactions[i].ResponseSeq
		}
		if sj == 0 {
			sj = transactions[j].ResponseSeq
		}
		if si != sj {
			return si < sj
		}
		return transactions[i].ID < transactions[j].ID
	})
	if out.Summary.Matched > 0 {
		out.Summary.AvgLatencyMS = math.Round(latencySum/float64(out.Summary.Matched)*1000) / 1000
	}
	out.Total = int64(len(transactions))
	start, end := paginate(len(transactions), limit, offset)
	out.Items = append(out.Items, transactions[start:end]...)
	return out, nil
}

func httpEndpoint(ip string, port *uint16) string {
	p := 0
	if port != nil {
		p = int(*port)
	}
	return fmt.Sprintf("%s:%05d", ip, p)
}

func httpConnectionKey(srcIP string, srcPort *uint16, dstIP string, dstPort *uint16) string {
	a := httpEndpoint(srcIP, srcPort)
	b := httpEndpoint(dstIP, dstPort)
	if a <= b {
		return a + "|" + b
	}
	return b + "|" + a
}

// HTTPReport pairs HTTP requests and responses per TCP connection and summarizes the result.
func (s *Store) HTTPReport(ctx context.Context, captureID int64, limit, offset int) (*model.HTTPReport, error) {
	out := &model.HTTPReport{Items: []model.HTTPTransaction{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, src_port, dst_port, is_request, method, uri,
			version, host, status_code, reason, content_type, content_length, user_agent, body_len
		FROM capture_http_messages WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return out, fmt.Errorf("query HTTP messages of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	pending := map[string][]model.HTTPMessage{}
	var transactions []model.HTTPTransaction
	var durationSum float64
	for rows.Next() {
		var (
			msg              model.HTTPMessage
			srcPort, dstPort sql.NullInt64
			isRequest        int
		)
		if err := rows.Scan(&msg.Seq, &msg.TSNs, &msg.SrcIP, &msg.DstIP, &srcPort, &dstPort, &isRequest, &msg.Method,
			&msg.URI, &msg.Version, &msg.Host, &msg.StatusCode, &msg.Reason, &msg.ContentType, &msg.ContentLength,
			&msg.UserAgent, &msg.BodyLen); err != nil {
			return out, fmt.Errorf("scan HTTP message of capture %d: %w", captureID, err)
		}
		msg.SrcPort, msg.DstPort = portNull(srcPort), portNull(dstPort)
		msg.IsRequest = isRequest != 0
		key := httpConnectionKey(msg.SrcIP, msg.SrcPort, msg.DstIP, msg.DstPort)
		if msg.IsRequest {
			out.Summary.Requests++
			pending[key] = append(pending[key], msg)
			continue
		}
		out.Summary.Responses++
		if msg.StatusCode >= 400 && msg.StatusCode < 500 {
			out.Summary.Status4xx++
		} else if msg.StatusCode >= 500 && msg.StatusCode < 600 {
			out.Summary.Status5xx++
		}
		queue := pending[key]
		if len(queue) == 0 {
			out.Summary.Orphans++
			transactions = append(transactions, model.HTTPTransaction{
				ClientIP: msg.DstIP, ClientPort: msg.DstPort, ServerIP: msg.SrcIP, ServerPort: msg.SrcPort,
				ResponseSeq: msg.Seq, ResponseTS: nanoPtr(msg.TSNs),
				StatusCode: msg.StatusCode, Reason: msg.Reason, ContentType: msg.ContentType,
				ContentLength: msg.ContentLength, ResponseBodyLen: msg.BodyLen,
			})
			continue
		}
		req := queue[0]
		pending[key] = queue[1:]
		delta := msg.TSNs - req.TSNs
		if delta < 0 {
			delta = 0
		}
		duration := roundMilliseconds(delta)
		transactions = append(transactions, model.HTTPTransaction{
			ClientIP: req.SrcIP, ClientPort: req.SrcPort, ServerIP: req.DstIP, ServerPort: req.DstPort,
			RequestSeq: req.Seq, ResponseSeq: msg.Seq, RequestTS: nanoPtr(req.TSNs), ResponseTS: nanoPtr(msg.TSNs),
			Method: req.Method, URI: req.URI, Version: req.Version, Host: req.Host,
			StatusCode: msg.StatusCode, Reason: msg.Reason, ContentType: msg.ContentType, ContentLength: msg.ContentLength,
			UserAgent: req.UserAgent, RequestBodyLen: req.BodyLen, ResponseBodyLen: msg.BodyLen,
			DurationMS: duration, Responded: true,
		})
		out.Summary.Matched++
		durationSum += duration
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query HTTP messages of capture %d: %w", captureID, err)
	}
	for _, queue := range pending {
		for _, req := range queue {
			out.Summary.Incomplete++
			transactions = append(transactions, model.HTTPTransaction{
				ClientIP: req.SrcIP, ClientPort: req.SrcPort, ServerIP: req.DstIP, ServerPort: req.DstPort,
				RequestSeq: req.Seq, RequestTS: nanoPtr(req.TSNs),
				Method: req.Method, URI: req.URI, Version: req.Version, Host: req.Host,
				UserAgent: req.UserAgent, RequestBodyLen: req.BodyLen,
			})
		}
	}
	sort.Slice(transactions, func(i, j int) bool {
		si, sj := transactions[i].RequestSeq, transactions[j].RequestSeq
		if si == 0 {
			si = transactions[i].ResponseSeq
		}
		if sj == 0 {
			sj = transactions[j].ResponseSeq
		}
		if si != sj {
			return si < sj
		}
		return transactions[j].ResponseSeq < transactions[i].ResponseSeq
	})
	if out.Summary.Matched > 0 {
		out.Summary.AvgDurationMS = math.Round(durationSum/float64(out.Summary.Matched)*1000) / 1000
	}
	out.Total = int64(len(transactions))
	start, end := paginate(len(transactions), limit, offset)
	out.Items = append(out.Items, transactions[start:end]...)
	return out, nil
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `go test -count=1 ./...`

Expected: PASS（全仓 Go 测试；`--- PASS` 增至 258）。

- [ ] **Step 5: 提交**

```bash
git add internal/model/facts.go internal/analyze/analyze.go internal/analyze/app_test.go internal/store/facts.go internal/store/app.go internal/store/app_test.go
git commit -m "feat: store app messages and pair DNS and HTTP transactions"
```

---

### Task 4: 应用层报表 HTTP API

**Files:**
- Create: `internal/api/app.go`
- Modify: `internal/api/api.go`
- Create: `internal/api/app_test.go`

**Interfaces:**
- Consumes: Task 3 的 `DNSReport`/`HTTPReport` store 查询与既有 API 参数/错误辅助。
- Produces: `GET /api/v1/captures/{id}/app/dns?limit=&offset=` 与 `/app/http?limit=&offset=`（limit 默认 200、1–1000；offset 默认 0、0–1073741824；400/404/405 与 `Allow: GET`）。

暴露两个只读报表 GET 路由，校验分页参数并返回统一 JSON 报表结构。

- [ ] **Step 1: 写失败测试**

API 测试用真实 SQLite 种子消息验证两路由默认/分页结果、汇总字段、越界参数 400、缺失捕获 404、POST 405 与 Allow 头、非法捕获 ID 400。RED 时路由未注册返回 404。

`internal/api/app_test.go`（完整文件）：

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

func seedAppAPICapture(t *testing.T, st *store.Store) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "app.pcap", Filename: "app.pcap", Size: 1000, SHA256: "abc", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(offset time.Duration) int64 { return ts.Add(offset).UnixNano() }
	port := func(p uint16) *uint16 { return &p }
	facts := model.BatchFacts{
		DNSMessages: []model.DNSMessage{
			{Seq: 1, TSNs: at(0), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 0x1111, QName: "example.com", QType: "A", Answers: []string{}},
			{Seq: 2, TSNs: at(time.Second), SrcIP: "8.8.8.8", DstIP: "10.0.0.1", ID: 0x1111, IsResponse: true, QName: "example.com", QType: "A", RCode: "NOERROR", Answers: []string{"example.com A 93.184.216.34"}},
			{Seq: 3, TSNs: at(2 * time.Second), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 0x2222, QName: "missing.test", QType: "A", Answers: []string{}},
		},
		HTTPMessages: []model.HTTPMessage{
			{Seq: 1, TSNs: at(0), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(40000), DstPort: port(80), IsRequest: true,
				Method: "GET", URI: "/a", Version: "HTTP/1.1", Host: "example.com", UserAgent: "test/1.0"},
			{Seq: 2, TSNs: at(time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.1", SrcPort: port(80), DstPort: port(40000),
				Version: "HTTP/1.1", StatusCode: 200, Reason: "OK", ContentType: "text/html", ContentLength: 5, BodyLen: 5},
		},
	}
	if err := st.InsertBatch(ctx, c.ID, nil, nil, &facts); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAppReportsAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedAppAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/app/"

	var dns model.DNSReport
	res := call(t, h, http.MethodGet, base+"dns")
	if res.status != http.StatusOK {
		t.Fatalf("DNS report = %d %s", res.status, res.body)
	}
	decode(t, res, &dns)
	if dns.Total != 2 || len(dns.Items) != 2 || dns.Summary.Queries != 2 || dns.Summary.Matched != 1 || dns.Summary.Unanswered != 1 ||
		dns.Items[0].QName != "example.com" || !dns.Items[0].Responded || dns.Items[0].LatencyMS != 1000 || dns.Items[1].Responded {
		t.Errorf("DNS report = %+v", dns)
	}
	var dnsPage model.DNSReport
	res = call(t, h, http.MethodGet, base+"dns?limit=1&offset=1")
	if res.status != http.StatusOK {
		t.Fatalf("paged DNS report = %d %s", res.status, res.body)
	}
	decode(t, res, &dnsPage)
	if dnsPage.Total != 2 || len(dnsPage.Items) != 1 || dnsPage.Items[0].QName != "missing.test" {
		t.Errorf("paged DNS report = %+v", dnsPage)
	}

	var httpReport model.HTTPReport
	res = call(t, h, http.MethodGet, base+"http")
	if res.status != http.StatusOK {
		t.Fatalf("HTTP report = %d %s", res.status, res.body)
	}
	decode(t, res, &httpReport)
	if httpReport.Total != 1 || len(httpReport.Items) != 1 || httpReport.Summary.Matched != 1 || httpReport.Summary.Requests != 1 ||
		httpReport.Items[0].Method != "GET" || httpReport.Items[0].StatusCode != 200 || !httpReport.Items[0].Responded || httpReport.Items[0].DurationMS != 1000 {
		t.Errorf("HTTP report = %+v", httpReport)
	}
	var emptyHTTP model.HTTPReport
	res = call(t, h, http.MethodGet, base+"http?limit=1&offset=5")
	if res.status != http.StatusOK {
		t.Fatalf("offset HTTP report = %d %s", res.status, res.body)
	}
	decode(t, res, &emptyHTTP)
	if emptyHTTP.Total != 1 || len(emptyHTTP.Items) != 0 || emptyHTTP.Items == nil {
		t.Errorf("offset HTTP report = %+v", emptyHTTP)
	}

	for _, target := range []string{
		base + "dns?limit=0", base + "dns?limit=1001", base + "dns?offset=-1",
		base + "http?limit=0", base + "http?limit=1001", base + "http?offset=-1",
	} {
		wantError(t, call(t, h, http.MethodGet, target), http.StatusBadRequest, "bad_request")
	}
	for _, path := range []string{"dns", "http"} {
		wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/app/"+path), http.StatusNotFound, "not_found")
		wantError(t, call(t, h, http.MethodPost, base+path), http.StatusMethodNotAllowed, "method_not_allowed")
		res := call(t, h, http.MethodDelete, base+path)
		if allow := res.header.Get("Allow"); allow != "GET" {
			t.Errorf("DELETE %s Allow = %q, want GET", path, allow)
		}
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/abc/app/dns"), http.StatusBadRequest, "bad_request")
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/api -run TestAppReportsAPI`

Expected: FAIL（路由未注册，返回 404 而非 200/400/405）。

- [ ] **Step 3: 写实现**

新增 `internal/api/app.go` 处理函数；在 `api.go` 注册路由与 405 方法表。

`internal/api/app.go`（完整文件）：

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
)

func (a *API) appDNS(w http.ResponseWriter, r *http.Request) {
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
	report, err := a.store.DNSReport(r.Context(), captureID, limit, offset)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (a *API) appHTTP(w http.ResponseWriter, r *http.Request) {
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
	report, err := a.store.HTTPReport(r.Context(), captureID, limit, offset)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, report)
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
	mux.HandleFunc("GET /api/v1/captures/{id}/app/dns", a.appDNS)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/http", a.appHTTP)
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
		"/api/v1/captures/{id}/app/dns":                 "GET",
		"/api/v1/captures/{id}/app/http":                "GET",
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

Expected: PASS（全仓 Go 测试；`--- PASS` 增至 259）。

- [ ] **Step 5: 提交**

```bash
git add internal/api/app.go internal/api/api.go internal/api/app_test.go
git commit -m "feat: expose app-layer DNS and HTTP reports API"
```

---

### Task 5: 前端应用层类型、API 客户端与过滤表达式辅助

**Files:**
- Modify: `web/src/api/types.ts`
- Create: `web/src/api/app.ts`
- Create: `web/src/lib/app.ts`
- Create: `web/src/lib/app.test.ts`

**Interfaces:**
- Consumes: Task 4 的 API 响应结构与既有 `apiGet` 客户端。
- Produces: Packet 新应用列字段；`DNSTransaction/DNSReport/HTTPTransaction/HTTPReport` 等 TS 类型；`getDNSReport`/`getHTTPReport`；`quoteFilterValue`、`dnsTransactionFilter`、`httpTransactionFilter` 及其单元测试。

补齐前端应用层数据契约与可测试的过滤表达式生成：行点击可用现有显示过滤器精确下钻到 DNS/HTTP 相关数据包。

- [ ] **Step 1: 写失败测试**

`app.test.ts` 覆盖 DNS 过滤表达式（含引号转义与降级）、HTTP 表达式（端口去重、空端口/空方法降级）；RED 时新模块不存在。

`web/src/lib/app.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import type { DNSTransaction, HTTPTransaction } from '../api/types';
import { dnsTransactionFilter, httpTransactionFilter, quoteFilterValue } from './app';

const dns: DNSTransaction = {
  id: 0x1234,
  client_ip: '10.0.0.1',
  server_ip: '8.8.8.8',
  qname: 'example.com',
  qtype: 'A',
  rcode: 'NOERROR',
  answers: ['example.com A 93.184.216.34'],
  query_seq: 1,
  response_seq: 2,
  query_ts: '2026-07-29T11:58:42Z',
  response_ts: '2026-07-29T11:58:43Z',
  latency_ms: 1000,
  responded: true,
};

const http: HTTPTransaction = {
  client_ip: '10.0.0.1',
  client_port: 40000,
  server_ip: '93.184.216.34',
  server_port: 80,
  request_seq: 1,
  response_seq: 2,
  request_ts: '2026-07-29T11:58:42Z',
  response_ts: '2026-07-29T11:58:43Z',
  method: 'GET',
  uri: '/a',
  version: 'HTTP/1.1',
  host: 'example.com',
  status_code: 200,
  reason: 'OK',
  content_type: 'text/html',
  content_length: 5,
  user_agent: 'test/1.0',
  request_body_len: 0,
  response_body_len: 5,
  duration_ms: 1000,
  responded: true,
};

describe('app transaction filter expressions', () => {
  it('builds DNS packet filters with quoted names', () => {
    expect(dnsTransactionFilter(dns)).toBe(
      'ip.addr==10.0.0.1 && ip.addr==8.8.8.8 && dns.qry.name=="example.com"',
    );
    expect(dnsTransactionFilter({ ...dns, qname: '' })).toBe('ip.addr==10.0.0.1 && ip.addr==8.8.8.8');
    expect(dnsTransactionFilter({ ...dns, client_ip: '', server_ip: '', qname: '' })).toBe('dns');
    expect(quoteFilterValue('a"b\\c')).toBe('"a\\"b\\\\c"');
  });

  it('builds HTTP packet filters with unique TCP ports', () => {
    expect(httpTransactionFilter(http)).toBe(
      'ip.addr==10.0.0.1 && ip.addr==93.184.216.34 && tcp.port==40000 && tcp.port==80 && http',
    );
    expect(httpTransactionFilter({ ...http, client_port: 80, server_port: 80 })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==93.184.216.34 && tcp.port==80 && http',
    );
    expect(httpTransactionFilter({ ...http, client_port: null, server_port: null, method: '' })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==93.184.216.34',
    );
    expect(httpTransactionFilter({ ...http, client_ip: '', server_ip: '', client_port: null, server_port: null, method: '' })).toBe('http');
  });
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm test`

Expected: FAIL（找不到 `./app` 模块与新增导出）。

- [ ] **Step 3: 写实现**

扩展 `api/types.ts`，新增 `api/app.ts` 与 `lib/app.ts`；过滤值用双引号并转义 `\` 与 `"`，HTTP 过滤追加去重 `tcp.port` 与 `http`。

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
  dns_qname: string;
  dns_qtype: string;
  http_method: string;
  http_host: string;
  http_uri: string;
  http_status: number;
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
```

`web/src/api/app.ts`（完整文件）：

```ts
import { apiGet } from './client';
import type { DNSReport, HTTPReport } from './types';

export interface AppPageOptions {
  limit?: number;
  offset?: number;
}

function pageQuery(options: AppPageOptions): string {
  const params = new URLSearchParams();
  params.set('limit', String(options.limit ?? 50));
  params.set('offset', String(options.offset ?? 0));
  return params.toString();
}

export function getDNSReport(captureId: number, options: AppPageOptions = {}): Promise<DNSReport> {
  return apiGet<DNSReport>(`/api/v1/captures/${captureId}/app/dns?${pageQuery(options)}`);
}

export function getHTTPReport(captureId: number, options: AppPageOptions = {}): Promise<HTTPReport> {
  return apiGet<HTTPReport>(`/api/v1/captures/${captureId}/app/http?${pageQuery(options)}`);
}
```

`web/src/lib/app.ts`（完整文件）：

```ts
import type { DNSTransaction, HTTPTransaction } from '../api/types';

export function quoteFilterValue(value: string): string {
  return `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

export function dnsTransactionFilter(tx: DNSTransaction): string {
  const parts: string[] = [];
  if (tx.client_ip && tx.server_ip) {
    parts.push(`ip.addr==${tx.client_ip}`, `ip.addr==${tx.server_ip}`);
  }
  if (tx.qname) {
    parts.push(`dns.qry.name==${quoteFilterValue(tx.qname)}`);
  }
  return parts.length > 0 ? parts.join(' && ') : 'dns';
}

export function httpTransactionFilter(tx: HTTPTransaction): string {
  const parts: string[] = [];
  if (tx.client_ip && tx.server_ip) {
    parts.push(`ip.addr==${tx.client_ip}`, `ip.addr==${tx.server_ip}`);
  }
  const ports = new Set<number>();
  if (tx.client_port !== null) ports.add(tx.client_port);
  if (tx.server_port !== null) ports.add(tx.server_port);
  for (const port of ports) parts.push(`tcp.port==${port}`);
  if (tx.method) parts.push('http');
  return parts.length > 0 ? parts.join(' && ') : 'http';
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test`

Expected: PASS（TypeScript 无错误；Vitest 13 个文件 60 个测试通过）。

- [ ] **Step 5: 提交**

```bash
git add web/src/api/types.ts web/src/api/app.ts web/src/lib/app.ts web/src/lib/app.test.ts
git commit -m "feat: add app-layer web types and filter helpers"
```

---

### Task 6: DNS/HTTP 页面、侧栏入口与 Playwright 验收

**Files:**
- Create: `web/src/pages/workspace/AppDNS/index.tsx`
- Create: `web/src/pages/workspace/AppHTTP/index.tsx`
- Modify: `web/src/pages/workspace/index.tsx`
- Modify: `web/src/App.tsx`
- Modify: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: Task 4 的 API 与报表结构、Task 5 的类型/客户端/过滤表达式、既有侧栏/路由与验收流程。
- Produces: 侧栏“应用层”分组（DNS 分析 `/app/dns`、HTTP 事务 `/app/http`）；DNS 页摘要 KPI + 服务端分页事务表 + 行点击下钻；HTTP 页摘要 KPI + 服务端分页事务表 + 行点击下钻；扩展 Playwright 验收覆盖两页与下钻并保留既有断言。

实现两个应用层视图并接入侧栏/路由；表格用服务端分页（limit/offset）与 API total，行点击导航到数据包页带过滤表达式。

- [ ] **Step 1: 写失败测试**

扩展 `acceptance.spec.ts`：DNS 页 35 行 `example.com`、共 35 条、点击首行跳转数据包页 35 包；HTTP 页 35 行 GET、共 35 条、点击首行跳转 1 包；既有全部断言保留。RED 时侧栏入口/页面不存在，e2e 失败。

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
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm build && pnpm e2e`

Expected: FAIL（页面尚未实现，侧栏找不到 DNS 分析/HTTP 事务入口）。

- [ ] **Step 3: 写实现**

新增两个页面组件并注册路由/侧栏“应用层”分组；摘要复用 `.kpi-grid`/`.kpi-card`；表格复用 `.packet-table` 等宽风格，分页默认 50 并支持 50/100/200，活动捕获每秒刷新。

`web/src/pages/workspace/AppDNS/index.tsx`（完整文件）：

```tsx
import { useState } from 'react';
import { Alert, Card, Empty, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { getDNSReport } from '../../../api/app';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, DNSTransaction } from '../../../api/types';
import { dnsTransactionFilter } from '../../../lib/app';
import { formatCount } from '../../../lib/format';

function statusTag(tx: DNSTransaction) {
  if (tx.responded) return <Tag color="success">匹配</Tag>;
  if (tx.query_seq > 0) return <Tag color="warning">未响应</Tag>;
  return <Tag color="blue">孤立响应</Tag>;
}

function rcodeTag(rcode: string) {
  if (!rcode) return '—';
  const color = rcode === 'NXDOMAIN' || rcode === 'SERVFAIL' ? 'error' : rcode === 'NOERROR' ? 'success' : 'default';
  return <Tag color={color} style={{ marginInlineEnd: 0 }}>{rcode}</Tag>;
}

export default function AppDNS() {
  const capture = useOutletContext<Capture>();
  const navigate = useNavigate();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const query = useQuery({
    queryKey: ['app', 'dns', capture.id, page, pageSize],
    queryFn: () => getDNSReport(capture.id, { limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });

  const columns: TableProps<DNSTransaction>['columns'] = [
    {
      title: 'ID',
      key: 'id',
      width: 80,
      render: (_, tx) => <span className="mono">0x{tx.id.toString(16).padStart(4, '0')}</span>,
    },
    { title: '客户端', key: 'client', width: 140, ellipsis: true, render: (_, tx) => <span className="mono">{tx.client_ip || '—'}</span> },
    { title: '服务器', key: 'server', width: 140, ellipsis: true, render: (_, tx) => <span className="mono">{tx.server_ip || '—'}</span> },
    { title: '域名', key: 'qname', ellipsis: true, render: (_, tx) => <span className="mono">{tx.qname || '—'}</span> },
    { title: '类型', key: 'qtype', width: 70, render: (_, tx) => <span className="mono">{tx.qtype || '—'}</span> },
    { title: '响应', key: 'rcode', width: 110, render: (_, tx) => rcodeTag(tx.rcode) },
    {
      title: '延迟',
      key: 'latency',
      width: 100,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.responded ? `${tx.latency_ms.toFixed(1)} ms` : '—'}</span>,
    },
    { title: '回答', key: 'answers', ellipsis: true, render: (_, tx) => <span className="mono">{tx.answers.length > 0 ? tx.answers.join('; ') : '—'}</span> },
    { title: '结果', key: 'status', width: 90, render: (_, tx) => statusTag(tx) },
  ];

  let body;
  if (query.isPending && !query.data) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (query.isError) {
    body = <Alert type="error" showIcon message="加载 DNS 分析失败" description={errorMessage(query.error)} />;
  } else if (!query.data || query.data.total === 0) {
    body = <Empty description="暂无 DNS 事务数据" />;
  } else {
    const summary = query.data.summary;
    body = (
      <>
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">查询</div><div className="kpi-value mono">{formatCount(summary.queries)}</div></div>
          <div className="kpi-card"><div className="kpi-label">响应</div><div className="kpi-value mono">{formatCount(summary.responses)}</div></div>
          <div className="kpi-card"><div className="kpi-label">匹配</div><div className="kpi-value mono">{formatCount(summary.matched)}</div></div>
          <div className="kpi-card"><div className="kpi-label">NXDOMAIN</div><div className="kpi-value mono">{formatCount(summary.nxdomain)}</div></div>
          <div className="kpi-card"><div className="kpi-label">SERVFAIL</div><div className="kpi-value mono">{formatCount(summary.servfail)}</div></div>
          <div className="kpi-card"><div className="kpi-label">未响应</div><div className="kpi-value mono">{formatCount(summary.unanswered)}</div></div>
          <div className="kpi-card"><div className="kpi-label">孤立响应</div><div className="kpi-value mono">{formatCount(summary.orphans)}</div></div>
          <div className="kpi-card"><div className="kpi-label">平均延迟</div><div className="kpi-value mono">{summary.avg_latency_ms > 0 ? `${summary.avg_latency_ms.toFixed(1)} ms` : '—'}</div></div>
        </div>
        <Table<DNSTransaction>
          rowKey={(tx) => `${tx.client_ip}-${tx.query_seq}-${tx.response_seq}-${tx.id}`}
          size="small"
          className="packet-table"
          columns={columns}
          dataSource={query.data.items}
          loading={query.isFetching}
          onRow={(tx) => ({
            onClick: () =>
              navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: dnsTransactionFilter(tx) }).toString()}`),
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
          scroll={{ x: 1100 }}
        />
      </>
    );
  }

  return (
    <Card title="DNS 分析" extra={<span className="page-subtitle">查询/响应按 ID 与端点配对；点击行查看相关数据包</span>}>
      {body}
    </Card>
  );
}
```

`web/src/pages/workspace/AppHTTP/index.tsx`（完整文件）：

```tsx
import { useState } from 'react';
import { Alert, Card, Empty, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { getHTTPReport } from '../../../api/app';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, HTTPTransaction } from '../../../api/types';
import { httpTransactionFilter } from '../../../lib/app';
import { formatBytes, formatCount } from '../../../lib/format';

function statusTag(tx: HTTPTransaction) {
  if (tx.responded) return <Tag color="success">匹配</Tag>;
  if (tx.request_seq > 0) return <Tag color="warning">未完成</Tag>;
  return <Tag color="magenta">孤立响应</Tag>;
}

function codeTag(code: number) {
  if (!code) return '—';
  const color = code >= 500 ? 'error' : code >= 400 ? 'warning' : code >= 300 ? 'blue' : 'success';
  return <Tag color={color} style={{ marginInlineEnd: 0 }}>{code}</Tag>;
}

function endpoint(ip: string, port: number | null): string {
  if (!ip) return '—';
  return port === null ? ip : `${ip}:${port}`;
}

export default function AppHTTP() {
  const capture = useOutletContext<Capture>();
  const navigate = useNavigate();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const query = useQuery({
    queryKey: ['app', 'http', capture.id, page, pageSize],
    queryFn: () => getHTTPReport(capture.id, { limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });

  const columns: TableProps<HTTPTransaction>['columns'] = [
    {
      title: '序号',
      key: 'seq',
      width: 80,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.request_seq || tx.response_seq}</span>,
    },
    { title: '客户端', key: 'client', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.client_ip, tx.client_port)}</span> },
    { title: '服务器', key: 'server', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.server_ip, tx.server_port)}</span> },
    { title: '方法', key: 'method', width: 80, render: (_, tx) => <span className="mono">{tx.method || '—'}</span> },
    { title: 'Host', key: 'host', width: 160, ellipsis: true, render: (_, tx) => <span className="mono">{tx.host || '—'}</span> },
    { title: 'URI', key: 'uri', ellipsis: true, render: (_, tx) => <span className="mono">{tx.uri || '—'}</span> },
    { title: '状态', key: 'status', width: 80, render: (_, tx) => codeTag(tx.status_code) },
    {
      title: '耗时',
      key: 'duration',
      width: 100,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.responded ? `${tx.duration_ms.toFixed(1)} ms` : '—'}</span>,
    },
    {
      title: '响应体',
      key: 'body',
      width: 100,
      align: 'right',
      render: (_, tx) => <span className="mono">{formatBytes(tx.response_body_len)}</span>,
    },
    { title: 'User-Agent', key: 'ua', ellipsis: true, render: (_, tx) => <span className="mono">{tx.user_agent || '—'}</span> },
    { title: '结果', key: 'state', width: 90, render: (_, tx) => statusTag(tx) },
  ];

  let body;
  if (query.isPending && !query.data) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (query.isError) {
    body = <Alert type="error" showIcon message="加载 HTTP 事务失败" description={errorMessage(query.error)} />;
  } else if (!query.data || query.data.total === 0) {
    body = <Empty description="暂无 HTTP 事务数据" />;
  } else {
    const summary = query.data.summary;
    body = (
      <>
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">请求</div><div className="kpi-value mono">{formatCount(summary.requests)}</div></div>
          <div className="kpi-card"><div className="kpi-label">响应</div><div className="kpi-value mono">{formatCount(summary.responses)}</div></div>
          <div className="kpi-card"><div className="kpi-label">匹配</div><div className="kpi-value mono">{formatCount(summary.matched)}</div></div>
          <div className="kpi-card"><div className="kpi-label">未完成</div><div className="kpi-value mono">{formatCount(summary.incomplete)}</div></div>
          <div className="kpi-card"><div className="kpi-label">孤立响应</div><div className="kpi-value mono">{formatCount(summary.orphans)}</div></div>
          <div className="kpi-card"><div className="kpi-label">4xx</div><div className="kpi-value mono">{formatCount(summary.status_4xx)}</div></div>
          <div className="kpi-card"><div className="kpi-label">5xx</div><div className="kpi-value mono">{formatCount(summary.status_5xx)}</div></div>
          <div className="kpi-card"><div className="kpi-label">平均耗时</div><div className="kpi-value mono">{summary.avg_duration_ms > 0 ? `${summary.avg_duration_ms.toFixed(1)} ms` : '—'}</div></div>
        </div>
        <Table<HTTPTransaction>
          rowKey={(tx) => `${tx.client_ip}-${tx.client_port}-${tx.request_seq}-${tx.response_seq}`}
          size="small"
          className="packet-table"
          columns={columns}
          dataSource={query.data.items}
          loading={query.isFetching}
          onRow={(tx) => ({
            onClick: () =>
              navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: httpTransactionFilter(tx) }).toString()}`),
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
          scroll={{ x: 1250 }}
        />
      </>
    );
  }

  return (
    <Card title="HTTP 事务" extra={<span className="page-subtitle">请求/响应按 TCP 连接顺序配对；点击行查看相关数据包</span>}>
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
  {
    title: '应用层',
    items: [
      { path: 'app/dns', label: 'DNS 分析' },
      { path: 'app/http', label: 'HTTP 事务' },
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
import AppDNS from './pages/workspace/AppDNS';
import AppHTTP from './pages/workspace/AppHTTP';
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
                <Route path="app/dns" element={<AppDNS />} />
                <Route path="app/http" element={<AppHTTP />} />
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

Expected: PASS（TypeScript 无错误；Vitest 13 个文件 60 个测试；构建成功；Playwright 1 个验收通过）。

- [ ] **Step 5: 提交**

```bash
git add web/src/pages/workspace/AppDNS/index.tsx web/src/pages/workspace/AppHTTP/index.tsx web/src/pages/workspace/index.tsx web/src/App.tsx web/e2e/acceptance.spec.ts
git commit -m "feat: add DNS and HTTP transaction pages"
```

---

## 执行后修订（2026-12-16）

按 Subagent-driven 方式在 worktree `app-dns-http` 执行 6 个任务并合并本地 `main`。实现提交为 `beb9ea5`（Task 1）、`1dbc092`（Task 2）、`161e633`（Task 3）、`d829066`（Task 4）、`d8e392b`（Task 5）、`46bcdb4`（Task 6）；整分支终审结论 **Ready to merge: With fixes**（无 Critical，1 个 Important 与若干 Minor），随后一轮收尾修复 `c5dee65`，定向复审 Approved。

### 最终验证（合并后 main，`c5dee65`）

- Go：`gofmt -l internal cmd` 无输出，`go vet ./...` 无输出，`go test -count=1 -v ./...` 全通过，顶层 `--- PASS` 261 行（起点 251）；`go.mod`、`go.sum`、`web/pnpm-lock.yaml` 未变化。
- 前端：`npx tsc --noEmit` 通过；`pnpm test` 13 个文件 60 个测试通过；`pnpm build` 成功；`pnpm e2e` 1 个 Playwright 验收通过（约 12.2 秒）。
- 任务评审：Task 1–6 均 Approved；各任务结束时 Go 顶层 `--- PASS` 行数为 252、255、258、259、259、259；Vitest 在任务 5/6 为 13 文件 60 个通过；任务 6 的 Playwright 验收 1 个通过；终审修复新增 parser 测试、防御性分页测试与 ingest 端到端测试后为 261。

### 整分支终审发现与裁定

1. **Important — 活动捕获完成后 `['app']` 未失效**：Workspace 的 active→terminal effect 只失效 `['stats']`/`['packets', id]`/`['traffic']`，DNS/HTTP 页面在 `refetchInterval` 变 false 后不会自动重取，可能停留最后 1 秒轮询的旧数据。已修复：加入 `queryClient.invalidateQueries({ queryKey: ['app'] })`（`c5dee65`），定向复审确认前缀键匹配两页查询。
2. **Minor — ParseHTTP 版本/头部边界**：已修复严格校验 `HTTP/<digit>.<digit>`（拒绝 `HTTP/1.1 extra`、`HTTP/x`、`HTTP/1.11`、`HTTP/1`）、跳过 obs-fold 折行、重复头首次优先，并补测试。空 A/AAAA 记录的 `net.IP(nil)` 显示 `<nil>` 与 import 分组风格作为极低风险延后项记录。
3. **Minor — store `paginate` 负 limit 防御**：已修复 `limit <= 0` 返回非 nil 空页并补 DNS/HTTP 报告测试（total 保持、offset 负值钳制）。
4. **Minor — 前端细节**：已修复已有数据时刷新错误保留旧表格并在上方提示（整页错误仅在无数据时）、平均延迟/耗时按 `matched > 0` 显示、HTTP 未响应事务响应体显示 `—`。
5. **Minor — 测试覆盖**：已将 `capture_dns_messages`/`capture_http_messages` 加入 `TestStartCaptureClearsFactsAndDeleteCascades` 的清空/级联断言，并新增 `internal/ingest/app_e2e_test.go` 走真实上传→worker→API 验证配对 DNS/HTTP 事务与包列。复审指出该 store 测试在插入后未先断言行数 >0（与既有所有事实表测试相同的写法，若插入路径静默失效会空泛通过），但新 ingest e2e 已覆盖真实插入路径；接受该现状，延后优化该测试模板。

### 终审“Declined to judge”各项裁定

- **非标准端口 HTTP 不解码**（如 8080/8000）：保留既有仅 TCP 80 识别 HTTP 的限制（spec §5/§17.4）；后续若扩展需同步 prototree 检测、服务识别与过滤/测试，避免误识别。
- **mDNS 不进入 DNS 事务/包 DNS 列**：spec §17.4 仅基于 gopacket DNS 层（端口 53）；mDNS 仍是独立 prototree 层/服务，接受。
- **跨 TCP 段 HTTP 头/体重组、HTTP/2、TLS、文件提取、凭据**：明确推迟到阶段 3b/4；本阶段仅单包载荷段。
- **单 TCP 段内多条 HTTP 消息与 LF-only 行尾**：按 spec §17.4.2 仅解析单个 `\r\n\r\n` 消息；接受。
- **HTTP 1xx 临时响应按最终响应 FIFO 配对**：接受 spec 的通用 FIFO；若后续需要正确关联 1xx 再扩展配对状态机。
- **DNS/HTTP 重传包生成独立消息/事务（不去重）**：接受 spec 的按包存储 + FIFO 配对，不维护跨批去重状态。
- **HTTP 行点击过滤使用 `http` 谓词**会同时匹配端口 80 的 TCP 控制/非 HTTP 包（`service` 端口回退）：按 spec §17.4.5/§17.2.2 接受；若需严格 HTTP 消息可在后续计划批准后改为 `http.request || http.response`。
- **旧捕获保留空应用列/消息直到重新解析**：按 spec §17.4.1 接受，不自动重解析。
- **SOA 回答仅 `mname rname`、畸形 A/AAAA 空 IP 可能显示 `<nil>`**：SOA 格式按 spec 接受；gopacket 在进入 ParseDNS 前已拒绝畸形 A/AAAA，空 IP 仅防御性边界，延后。
- **平均延迟/耗时由已舍入的逐事务值求平均**：按 spec §17.4.3 接受，差异为亚微秒舍入噪声。
- **大捕获查询时全量扫描配对**：按 spec §17.4.3 接受，当前无报表延迟目标；活动捕获 1 Hz 轮询会重复全量配对，后续可加配对结果缓存或增量持久化，记录为扩展项。
- **DNS 配对键忽略端口、只提取首个问题**：按 spec §17.4.2/§17.4.3 明确规则接受。

### 延后的既有任务评审 Minor

- Task 1：`scanPacketValues` 将 `http_status` 读入临时 `int` 的写法风格（与其它字段不一致，纯外观）。
- Task 2：空 DNS IP 显示 `<nil>`；`decode/facts.go` import 分组风格；上述已修复项外无其他行为问题。
- Task 3：HTTP 事务排序并列键用 response seq 降序而非 spec 的 `id` 升序（`seq` 唯一，实际不可达）；平均值基于舍入后逐事务值（按 spec）。
- Task 5：`app.test.ts` 一行超宽（外观）；`dnsTransactionFilter` 仅一端 IP 非空时省略两端 IP 约束（按 brief 参考实现）。
- Task 6：HTTP 结果标签把无 request/response seq 的事务视为孤立响应（API 保证不会出现）；浏览器验收仅覆盖未匹配的 DNS 查询/HTTP 请求，匹配响应 UI 与耗时显示由后端/单测覆盖，留待后续夹具扩展。
- 终审修复复审 Minor：`batch_facts_test` 插入后未先断言行数 >0（见上）。

### 阶段 3b 交接

阶段 3a 已交付迁移 004、DNS/HTTP 单包解析与包列、应用过滤字段（`dns.qry.name`、`dns.qry.type`、`http.host`、`http.request.method`、`http.request.uri`、`http.response.code`）、消息批存储与 FIFO 配对报表 API（`/app/dns`、`/app/http`）、前端 DNS 分析与 HTTP 事务页面及下钻。阶段 3b（第 11 份计划）继续：TLS ClientHello/ServerHello（SNI/版本/密码套件/ALPN/JA3/JA4）、X.509 证书解析、文件提取、明文凭据/令牌；可沿用 `internal/app` + 包列/过滤器扩展 + `BatchFacts` 消息表 + 查询时配对模式；`appFlagsOf` 已按位 OR，可在多应用层同时置位时继续复用；HTTP 非标准端口检测、跨段重组与更大规模报表的性能优化可在 3b/阶段 4 规划。清理：worktree、分支、SDD 工作区与 `/tmp/acapa-plan10` 已删除；本计划与 spec 同步提交到仓库。
