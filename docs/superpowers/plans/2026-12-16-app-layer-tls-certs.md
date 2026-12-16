# 应用层分析（二）：TLS 握手、JA3/JA4 与 X.509 证书 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 PacketLens 阶段 3b-1：迁移 005 与 TLS 握手消息/证书存储；单包解析 ClientHello/ServerHello（SNI、版本、密码套件、ALPN、JA3、JA4）与 X.509 证书；把 `tls.sni`/`tls.version` 接入显示过滤器与包列；按批写入消息/证书表，查询时 FIFO 配对生成 TLS 会话报表；提供证书分页与 DER 下载 API；前端新增 TLS / 证书页面与独立 TLS 夹具验收。

**Architecture:** 迁移 005 给 `packets` 增加 `tls_sni/tls_version` 两列并新增 `capture_tls_messages`、`capture_certs` 两张按捕获归属的 `WITHOUT ROWID` 表；`internal/app` 新增纯解析器 `ParseTLS`（只依赖标准库 `crypto/x509`/`md5`/`sha256` 与 model），`decode.Result` 携带 `TLS`/`Certificates` 并写入包列；`model.BatchFacts` 与 `analyze.Analyzer` 随批累计并通过 `InsertBatch` 与包在同一事务写入；查询时 `store.TLSReport` 按连接键 FIFO 配对握手、`CertificateReport` 分页返回证书元数据、`CertificateDER` 返回原始 DER；`internal/filter` 增加 TLS 字段映射；`internal/api` 暴露 `/app/tls`、`/app/certs` 与证书下载路由；前端新增类型/API/过滤辅助、TLS 分析与证书双卡片页面，以及独立 2 帧 TLS 夹具的 Playwright 验收。

**Tech Stack:** Go 1.27.5、`modernc.org/sqlite` v1.64.0、`github.com/gopacket/gopacket` v1.8.1、标准库 `crypto/x509`/`crypto/md5`/`crypto/sha256`/`encoding/hex`；React 19 + TypeScript + antd 6 + TanStack Query 5 + Vitest + Playwright。不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md` 第 17.5 节（阶段 3b-1），以及第 17.2 节（过滤器）、第 17.4 节（应用层消息/配对/分页/页面既有约束）与第 5、8、9、11、12 节。

**验证记录:** 计划写完后把本文档中的代码块原样抽出，在仓库外的临时副本按任务重放：每个任务的 RED 检查点按预期失败，GREEN 检查点通过；各任务结束时 Go 顶层 `--- PASS` 行数依次为 262、265、266、269、271、271、271（起点 261）；Vitest 在任务 6/7 均为 13 个文件 61 个通过；任务 7 的 Playwright 验收 2 个通过。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 17.5.1 迁移 005、包列、TLS 消息表与证书表、模型类型 | 任务 1 |
| 17.5.2 `ParseTLS`（ClientHello/ServerHello/SNI/版本/密码套件/ALPN/JA3/JA4/X.509）、解码接入与 TLS 过滤字段 | 任务 2（解析器）与任务 3（解码/过滤器） |
| 17.5.3 批事实存储、Analyzer 累计、TLS 会话 FIFO 配对报表、证书报表与 DER 查询 | 任务 4 |
| 17.5.4 `/app/tls`、`/app/certs`、`/app/certs/{sha}/download` API 与参数/错误规则 | 任务 5 |
| 17.5.5 前端类型/API/过滤辅助与单元测试 | 任务 6 |
| 17.5.5 侧栏入口、TLS/证书页面、服务端分页、下钻与 DER 下载、Playwright 验收 | 任务 7 |

## Global Constraints

- 模块路径 `github.com/sre-zone/acapa`，Go 1.27.5；不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改。
- 新增 Go 源文件以 `cmd/root.go` 顶部的 MIT 许可头开头（第 1–21 行，后跟空行）；本计划的新 Go 文件代码块已包含许可头。`web/` 下的文件不加许可头。
- Go 代码通过 `gofmt -l .`（无输出）与 `go vet ./...`；前端通过 `npx tsc --noEmit`、`pnpm test`、`pnpm build`，验收前构建前端再 `pnpm e2e`（或 `pnpm exec playwright test`）。
- 不改既有 API 路径、错误结构（`{"error":{"code","message"}}`）与表语义；只做增量表/列/路由/字段。捕获不存在 404 `not_found`，参数非法 400 `bad_request`，错误方法 405 `method_not_allowed` 且带 `Allow: GET`；数组为空返回 `[]` 而非 `null`。
- SQL 中表名/列名/排序表达式只能来自固定白名单；用户输入只能作为 `?` 绑定参数，不允许拼接。
- TLS 解析器处理不可信字节：所有长度字段先做上界检查、越界/截断安全停止、解析失败返回 nil 或跳过而不 panic；证书解析上限 32 张；JA3/JA4 严格按 spec §17.5.2 排除 GREASE（JA4 另排除 padding 扩展）。
- 默认不写代码注释；只在原因不明显时写一行。提交信息用英文：`feat:`、`test:`、`fix:`；每次只 `git add` 任务里列出的文件。
- 每个任务结束时保持全仓测试通过；构建产物 `internal/webui/dist/` 与 `web/.e2e-data`、`web/test-results` 不入库。

## Review Focus

以下是主流程测试不会自然覆盖、但很容易出错的输入或情形。每一条都在对应任务里补了测试。

1. **迁移 005 与旧库升级**：旧数据库升级到 005 后原包/事实保留、TLS 包列默认空串、两张新表可查；`StartCapture` 清空消息/证书表；删除捕获级联清理；Packets JSON/插入/扫描/流式导出列数一致；证书批插入冲突保留首次出现、零值时间戳不写入负值。测试在任务 1 的 `TestTLSCertificateReportJSON`、`TestPacketJSON`、`TestInsertPacketsStoresPacketFactColumns`、`TestOpenCreatesSchemaAndAppliesPragmas`、`TestOpenUpgradesVersion1Database`，以及任务 4 的 `TestCertificateReportAndDER`。
2. **不可信 TLS 输入的解析边界**：截断记录/握手、垃圾字节、坏证书记录不 panic 且返回 nil；GREASE 从 JA3/JA4 的密码套件/扩展/组排除、padding 从 JA4 排除；`supported_versions` 客户端取最大值、服务端取 2 字节选中值（无则 legacy）；SNI/ALPN 仅取首个合法项；同记录多握手消息（ServerHello+Certificate）均被处理；无 CA 约束的自签叶证书仍判为自签；部分非法证书跳过。测试在任务 2 的 `TestParseTLSClientHello`、`TestParseTLSServerHelloAndCertificate`、`TestParseTLSMalformed` 与任务 3 的 `TestDecodeTLSFacts`。
3. **TLS FIFO 配对、孤立/未完成、旧版本与分页**：连接键无序且包含端口；同连接多个 ClientHello 按 FIFO 配对；响应无请求为孤立（客户端/端口取反向）、请求无响应为未完成；版本/ALPN 优先取 ServerHello、为空回退 ClientHello；`unique_sni` 只计 ClientHello 的非空去重 SNI；`old_versions` 统计全部会话（含未完成/孤立）中 SSL 3.0/TLS 1.0/TLS 1.1；排序/`total` 不受分页影响、`limit <= 0` 返回非 nil 空页、空捕获零值、缺失捕获错误。测试在任务 4 的 `TestTLSReport`、`TestAnalyzerCollectsTLSCertificatesInBatch`。
4. **证书 API 与下载契约**：报表分页与 `self_signed` 计数、DER 不进入 JSON；下载路径摘要必须 64 位十六进制（大小写均可）否则 400，捕获或证书缺失 404，POST 405 `Allow: GET`；响应带 `application/pkix-cert`、`attachment; filename="capture-<id>-cert-<sha>.der"`、`nosniff`；真实上传 2 帧 TLS pcap 后报表配对与下载逐字节一致。测试在任务 5 的 `TestAppTLSAPI` 与 `TestE2ETLSReportAndCertificateDownload`。
5. **前端下钻与回归**：`tlsSessionFilter` 带两端 IP、去重端口、追加 `tls` 与空字段降级；TLS/证书页加载/错误/空状态、已有数据刷新失败保留旧表格、分页 `total` 取 API、行点击跳转后过滤出 2 包；证书下载附件可落盘；既有上传/过滤/chips/排序/导出/树与十六进制/流量视图/时间轴/DNS/HTTP 页面/删除不断裂。测试在任务 6 的 `web/src/lib/app.test.ts` 与任务 7 的 `web/e2e/acceptance.spec.ts`。

---

### Task 1: 迁移 005、TLS 与证书模型及包列

**Files:**
- Create: `internal/store/migrations/005_tls.sql`
- Create: `internal/model/app_tls.go`
- Modify: `internal/model/packet.go`
- Modify: `internal/model/facts.go`
- Modify: `internal/model/app_test.go`
- Modify: `internal/model/model_test.go`
- Modify: `internal/store/packets.go`
- Modify: `internal/store/ingest.go`
- Modify: `internal/store/store_test.go`
- Modify: `internal/store/packet_facts_test.go`
- Modify: `internal/store/batch_facts_test.go`

**Interfaces:**
- Consumes: 既有 `schema_migrations`（当前最高 004）、`model.Packet` JSON 约定、`store.packetColumns`/`insertPacketRows`/`scanPacketValues` 与 `StartCapture` 清表列表，以及 `model.BatchFacts` 批事实汇合结构。
- Produces: 迁移 005：`packets` 增加 `tls_sni/tls_version`，新表 `capture_tls_messages` 与 `capture_certs`；`model` 新增 `TLSMessage/TLSSession/TLSSummary/TLSReport/Certificate/CertificateReport`；`model.Packet` 新字段；`BatchFacts` 增加 `TLSMessages/Certificates`；store 包列读写贯通并在 `StartCapture` 清空新表。

先落 TLS/证书数据库结构与模型：迁移 005 为包增加 TLS 关键列，新增按捕获归属的握手消息表与证书表，并让现有包读写路径携带新列。本任务不实现解析与报表存储，后续任务在同一模型上接入。

- [ ] **Step 1: 写失败测试**

模型测试校验新 Packet 列 JSON、TLS/证书报表 JSON 与 DER 不出现在 JSON；store 测试校验迁移版本 5/表清单/旧库升级默认值、packet facts 往返新列与 StartCapture/级联清理新表。RED 时模型新字段与迁移尚未存在导致编译失败。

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

func TestTLSCertificateReportJSON(t *testing.T) {
	ts := NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	report := TLSReport{
		Total: 1,
		Items: []TLSSession{{
			ClientIP: "10.0.0.1", ClientPort: ptr(uint16(40000)), ServerIP: "93.184.216.34", ServerPort: ptr(uint16(443)),
			SNI: "example.com", Version: "TLS 1.3", Cipher: "0x1302", ALPN: "h2", JA3: "ja3", JA4: "ja4",
			ClientSeq: 1, ServerSeq: 2, ClientTS: &ts, ServerTS: &ts, Responded: true,
		}},
		Summary: TLSSummary{ClientHellos: 1, ServerHellos: 1, Matched: 1, UniqueSNI: 1},
	}
	got, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		`"total":1`, `"sni":"example.com"`, `"version":"TLS 1.3"`, `"cipher":"0x1302"`, `"alpn":"h2"`,
		`"ja3":"ja3"`, `"ja4":"ja4"`, `"client_seq":1`, `"server_seq":2`, `"responded":true`,
		`"client_hellos":1`, `"unique_sni":1`, `"old_versions":0`,
	} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("TLS report JSON %s is missing %s", got, fragment)
		}
	}
	certReport := CertificateReport{
		Total: 1, SelfSigned: 1,
		Items: []Certificate{{
			SHA256: "abc", Seq: 2, Timestamp: ts, Subject: "CN=example.com", SubjectCN: "example.com",
			Issuer: "CN=example.com", IssuerCN: "example.com", Serial: "2A", NotBefore: ts, NotAfter: ts,
			SignatureAlgorithm: "ECDSA-SHA256", PublicKeyAlgorithm: "ECDSA", KeyBits: 256, SelfSigned: true,
			SANs: []string{"example.com"}, DER: []byte{1, 2, 3},
		}},
	}
	got, err = json.Marshal(certReport)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		`"total":1`, `"self_signed":1`, `"subject_cn":"example.com"`, `"issuer_cn":"example.com"`,
		`"serial":"2A"`, `"not_before":"2026-07-29T11:58:42.000000000Z"`, `"public_key_algorithm":"ECDSA"`,
		`"key_bits":256`, `"sans":["example.com"]`,
	} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("certificate report JSON %s is missing %s", got, fragment)
		}
	}
	if strings.Contains(string(got), `"der"`) || strings.Contains(string(got), `"DER"`) {
		t.Errorf("certificate report JSON %s must omit DER bytes", got)
	}
	msgJSON, err := json.Marshal(TLSMessage{Seq: 1, IsClient: true, SNI: "example.com", CipherSuites: []uint16{0x1301}})
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{`"is_client":true`, `"sni":"example.com"`, `"cipher_suites":[4865]`, `"selected_cipher":""`} {
		if !strings.Contains(string(msgJSON), fragment) {
			t.Errorf("TLS message JSON %s is missing %s", msgJSON, fragment)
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
		Malformed: true, ChecksumBad: true, Service: "http", AppFlags: AppFlagHTTPRequest | AppFlagTLSHandshake,
		DNSQName: "example.com", DNSQType: "A", HTTPMethod: "GET", HTTPHost: "example.com", HTTPURI: "/", HTTPStatus: 200,
		TLSSNI: "example.com", TLSVersion: "TLS 1.3",
	}
	got, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(`{"id":42,"capture_id":1,"seq":1,"timestamp":"2026-07-29T11:58:42.123456000Z","ts_ns":"%d","cap_len":74,"wire_len":74,"src":"192.168.1.66","dst":"192.168.1.10","src_mac":"b8:27:eb:11:22:33","dst_mac":"ff:ff:ff:ff:ff:ff","src_ip":"192.168.1.66","dst_ip":"192.168.1.10","src_port":52100,"dst_port":80,"network":"IPv4","transport":"TCP","protocol":"HTTP","info":"GET / HTTP/1.1","layers":["eth","ipv4","tcp","http"],"tcp_flags":18,"tcp_anomalies":1,"payload_len":12,"malformed":true,"checksum_bad":true,"service":"http","app_flags":5,"dns_qname":"example.com","dns_qtype":"A","http_method":"GET","http_host":"example.com","http_uri":"/","http_status":200,"tls_sni":"example.com","tls_version":"TLS 1.3"}`, ts.UnixNano())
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
	if got, want := strings.Join(tables, ","), "capture_arp,capture_certs,capture_dhcp,capture_dns_messages,capture_host_macs,capture_host_ports,capture_hosts,capture_http_messages,capture_layers,capture_tls_messages,captures,packet_details,packets,schema_migrations"; got != want {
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
	for table, want := range map[string]int{"captures": 1, "schema_migrations": 5} {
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
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&applied); err != nil || applied != 5 {
		t.Fatalf("schema_migrations count = %d, %v; want 5", applied, err)
	}
	page, err := s.ListPackets(ctx, 1, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("ListPackets after upgrade = %+v, %v; want the old packet", page, err)
	}
	p := page.Items[0]
	if p.Info != "old" || p.TCPFlags != 0 || p.TCPAnomalies != 0 || p.PayloadLen != 0 || p.Malformed || p.ChecksumBad || p.Service != "" || p.AppFlags != 0 || p.DNSQName != "" || p.DNSQType != "" || p.HTTPMethod != "" || p.HTTPHost != "" || p.HTTPURI != "" || p.HTTPStatus != 0 || p.TLSSNI != "" || p.TLSVersion != "" {
		t.Errorf("packet after upgrade = %+v", p)
	}
	for _, table := range []string{"capture_layers", "capture_dns_messages", "capture_http_messages", "capture_tls_messages", "capture_certs"} {
		if _, err := s.db.ExecContext(ctx, `SELECT COUNT(*) FROM `+table); err != nil {
			t.Errorf("%s missing after upgrade: %v", table, err)
		}
	}
}
```

`internal/store/packet_facts_test.go`（完整文件）：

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
			TLSSNI: "example.com", TLSVersion: "TLS 1.3",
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
		p.DNSQName != "example.com" || p.DNSQType != "A" || p.HTTPMethod != "GET" || p.HTTPHost != "example.com" || p.HTTPURI != "/" || p.HTTPStatus != 200 || p.TLSSNI != "example.com" || p.TLSVersion != "TLS 1.3" {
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

`internal/store/batch_facts_test.go`（完整文件）：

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
		DNSMessages: []model.DNSMessage{{
			Seq: 1, TSNs: ts.UnixNano(), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 0x1234,
			QName: "example.com", QType: "A", Answers: []string{},
		}},
		HTTPMessages: []model.HTTPMessage{{
			Seq: 1, TSNs: ts.UnixNano(), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", IsRequest: true,
			Method: "GET", URI: "/", Version: "HTTP/1.1", Host: "example.com",
		}},
		TLSMessages: []model.TLSMessage{{
			Seq: 1, TSNs: ts.UnixNano(), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", IsClient: true, SNI: "example.com", Version: "TLS 1.3",
		}},
		Certificates: []model.Certificate{{
			SHA256: "abc", Seq: 1, Timestamp: model.NewNanoTime(ts), SubjectCN: "example.com", DER: []byte{1, 2, 3},
		}},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &facts); err != nil {
		t.Fatal(err)
	}
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"capture_layers", "capture_hosts", "capture_host_macs", "capture_host_ports", "capture_arp", "capture_dhcp", "capture_dns_messages", "capture_http_messages", "capture_tls_messages", "capture_certs"} {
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
	for _, table := range []string{"capture_layers", "capture_hosts", "capture_host_macs", "capture_host_ports", "capture_arp", "capture_dhcp", "capture_dns_messages", "capture_http_messages", "capture_tls_messages", "capture_certs"} {
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE capture_id = ?", c.ID).Scan(&count); err != nil || count != 0 {
			t.Errorf("%s rows after DeleteCapture = %d, %v; want 0", table, count, err)
		}
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/model ./internal/store`

Expected: FAIL（`model.Packet` 尚无 `TLSSNI`/`TLSVersion`，新模型类型与迁移表缺失导致编译/查询失败）

- [ ] **Step 3: 写实现**

实现对应生产文件（完整文件如下），保持既有代码风格与许可头。

`internal/store/migrations/005_tls.sql`（完整文件）：

```sql
ALTER TABLE packets ADD COLUMN tls_sni TEXT NOT NULL DEFAULT '';
ALTER TABLE packets ADD COLUMN tls_version TEXT NOT NULL DEFAULT '';

CREATE TABLE capture_tls_messages (
  capture_id      INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  seq             INTEGER NOT NULL,
  ts_ns           INTEGER NOT NULL,
  src_ip          TEXT    NOT NULL,
  dst_ip          TEXT    NOT NULL,
  src_port        INTEGER,
  dst_port        INTEGER,
  is_client       INTEGER NOT NULL DEFAULT 0,
  sni             TEXT    NOT NULL DEFAULT '',
  version         TEXT    NOT NULL DEFAULT '',
  cipher_suites   TEXT    NOT NULL DEFAULT '[]',
  selected_cipher TEXT    NOT NULL DEFAULT '',
  alpn            TEXT    NOT NULL DEFAULT '',
  ja3             TEXT    NOT NULL DEFAULT '',
  ja4             TEXT    NOT NULL DEFAULT '',
  PRIMARY KEY (capture_id, seq)
) WITHOUT ROWID;

CREATE TABLE capture_certs (
  capture_id             INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  sha256                 TEXT    NOT NULL,
  seq                    INTEGER NOT NULL,
  ts_ns                  INTEGER NOT NULL,
  subject                TEXT    NOT NULL DEFAULT '',
  subject_cn             TEXT    NOT NULL DEFAULT '',
  issuer                 TEXT    NOT NULL DEFAULT '',
  issuer_cn              TEXT    NOT NULL DEFAULT '',
  serial                 TEXT    NOT NULL DEFAULT '',
  not_before_ns          INTEGER NOT NULL DEFAULT 0,
  not_after_ns           INTEGER NOT NULL DEFAULT 0,
  signature_algorithm    TEXT    NOT NULL DEFAULT '',
  public_key_algorithm   TEXT    NOT NULL DEFAULT '',
  key_bits               INTEGER NOT NULL DEFAULT 0,
  self_signed            INTEGER NOT NULL DEFAULT 0,
  sans                   TEXT    NOT NULL DEFAULT '[]',
  der                    BLOB    NOT NULL,
  PRIMARY KEY (capture_id, sha256)
) WITHOUT ROWID;
```

`internal/model/app_tls.go`（完整文件）：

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

// TLSMessage is one ClientHello or ServerHello extracted from a single TLS record segment.
type TLSMessage struct {
	Seq            int64    `json:"seq"`
	TSNs           int64    `json:"ts_ns"`
	SrcIP          string   `json:"src_ip"`
	DstIP          string   `json:"dst_ip"`
	SrcPort        *uint16  `json:"src_port"`
	DstPort        *uint16  `json:"dst_port"`
	IsClient       bool     `json:"is_client"`
	SNI            string   `json:"sni"`
	Version        string   `json:"version"`
	CipherSuites   []uint16 `json:"cipher_suites"`
	SelectedCipher string   `json:"selected_cipher"`
	ALPN           string   `json:"alpn"`
	JA3            string   `json:"ja3"`
	JA4            string   `json:"ja4"`
}

// TLSSession pairs a ClientHello with the matching ServerHello on one TCP connection.
type TLSSession struct {
	ClientIP   string    `json:"client_ip"`
	ClientPort *uint16   `json:"client_port"`
	ServerIP   string    `json:"server_ip"`
	ServerPort *uint16   `json:"server_port"`
	SNI        string    `json:"sni"`
	Version    string    `json:"version"`
	Cipher     string    `json:"cipher"`
	ALPN       string    `json:"alpn"`
	JA3        string    `json:"ja3"`
	JA4        string    `json:"ja4"`
	ClientSeq  int64     `json:"client_seq"`
	ServerSeq  int64     `json:"server_seq"`
	ClientTS   *NanoTime `json:"client_ts"`
	ServerTS   *NanoTime `json:"server_ts"`
	Responded  bool      `json:"responded"`
}

type TLSSummary struct {
	ClientHellos int64 `json:"client_hellos"`
	ServerHellos int64 `json:"server_hellos"`
	Matched      int64 `json:"matched"`
	Incomplete   int64 `json:"incomplete"`
	Orphans      int64 `json:"orphans"`
	UniqueSNI    int64 `json:"unique_sni"`
	OldVersions  int64 `json:"old_versions"`
}

type TLSReport struct {
	Total   int64        `json:"total"`
	Items   []TLSSession `json:"items"`
	Summary TLSSummary   `json:"summary"`
}

// Certificate is an X.509 certificate seen in a TLS Certificate handshake message.
type Certificate struct {
	SHA256             string   `json:"sha256"`
	Seq                int64    `json:"seq"`
	Timestamp          NanoTime `json:"timestamp"`
	Subject            string   `json:"subject"`
	SubjectCN          string   `json:"subject_cn"`
	Issuer             string   `json:"issuer"`
	IssuerCN           string   `json:"issuer_cn"`
	Serial             string   `json:"serial"`
	NotBefore          NanoTime `json:"not_before"`
	NotAfter           NanoTime `json:"not_after"`
	SignatureAlgorithm string   `json:"signature_algorithm"`
	PublicKeyAlgorithm string   `json:"public_key_algorithm"`
	KeyBits            int      `json:"key_bits"`
	SelfSigned         bool     `json:"self_signed"`
	SANs               []string `json:"sans"`
	DER                []byte   `json:"-"`
}

type CertificateReport struct {
	Total      int64         `json:"total"`
	SelfSigned int64         `json:"self_signed"`
	Items      []Certificate `json:"items"`
}
```

`internal/model/packet.go`（完整文件）：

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
	TLSSNI       string   `json:"tls_sni"`
	TLSVersion   string   `json:"tls_version"`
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

`internal/store/packets.go`（完整文件）：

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
	dns_qname, dns_qtype, http_method, http_host, http_uri, http_status, tls_sni, tls_version`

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
		dns_qname, dns_qtype, http_method, http_host, http_uri, http_status, tls_sni, tls_version)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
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
			p.DNSQName, p.DNSQType, p.HTTPMethod, p.HTTPHost, p.HTTPURI, p.HTTPStatus, p.TLSSNI, p.TLSVersion)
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
		&d.DNSQName, &d.DNSQType, &d.HTTPMethod, &d.HTTPHost, &d.HTTPURI, &httpStatus, &d.TLSSNI, &d.TLSVersion}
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
	for _, table := range []string{"packets", "capture_layers", "capture_hosts", "capture_host_macs", "capture_host_ports", "capture_arp", "capture_dhcp", "capture_dns_messages", "capture_http_messages", "capture_tls_messages", "capture_certs"} {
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

Run: `go test ./...`

Expected: PASS（Go 顶层 `--- PASS` 262 行，起点 261）

- [ ] **Step 5: 提交**

```bash
git add internal/store/migrations/005_tls.sql internal/model/app_tls.go internal/model/packet.go internal/model/facts.go internal/model/app_test.go internal/model/model_test.go internal/store/packets.go internal/store/ingest.go internal/store/store_test.go internal/store/packet_facts_test.go internal/store/batch_facts_test.go
git commit -m "feat: add TLS migration and certificate model"
```

---

### Task 2: TLS 握手、JA3/JA4 与 X.509 证书解析器

**Files:**
- Create: `internal/app/tls.go`
- Create: `internal/app/tls_test.go`

**Interfaces:**
- Consumes: Task 1 的 `model.TLSMessage`/`model.Certificate`；既有 `internal/app` 纯解析包结构（与 DNS/HTTP 解析器同包，不依赖 gopacket）。
- Produces: `app.ParseTLS(data []byte) (*model.TLSMessage, []model.Certificate)`：解析单 TCP 段 TLS 记录中的 ClientHello/ServerHello（SNI、版本、密码套件、ALPN、JA3、JA4）与 X.509 Certificate 链（元数据、自签判定、SAN、DER）；畸形/截断输入安全返回。

实现纯 TLS 解析器：按 TLS 记录与握手消息边界扫描单个 TCP 载荷段，提取 ClientHello/ServerHello 关键字段与 JA3/JA4 指纹，并用标准库 `crypto/x509` 解析证书消息中的完整 DER。

- [ ] **Step 1: 写失败测试**

新增解析测试：带 SNI/ALPN/扩展与 GREASE 的 ClientHello 校验 JA3/JA4 固定值；最小 ClientHello 校验回退版本与空扩展指纹；同记录 ServerHello+Certificate 校验协商字段与自签证书元数据；截断/垃圾/坏证书记录不 panic。RED 时 `ParseTLS` 未定义导致编译失败。

`internal/app/tls_test.go`（完整文件）：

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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func appendU16(b []byte, v uint16) []byte { return append(b, byte(v>>8), byte(v)) }

func appendU24(b []byte, v int) []byte {
	return append(b, byte(v>>16), byte(v>>8), byte(v))
}

func tlsExt(typ uint16, data []byte) []byte {
	out := appendU16(nil, typ)
	out = appendU16(out, uint16(len(data)))
	return append(out, data...)
}

func tlsRecord(contentType byte, payload []byte) []byte {
	out := []byte{contentType, 0x03, 0x03, byte(len(payload) >> 8), byte(len(payload))}
	return append(out, payload...)
}

func tlsHandshake(typ byte, body []byte) []byte {
	out := []byte{typ}
	out = appendU24(out, len(body))
	return append(out, body...)
}

func testClientHelloBody() []byte {
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	ciphers := []uint16{0x1301, 0x1302, 0x0a0a}
	body = appendU16(body, uint16(len(ciphers)*2))
	for _, c := range ciphers {
		body = appendU16(body, c)
	}
	body = append(body, 0x01, 0x00)
	sniName := []byte("example.com")
	sni := appendU16(nil, uint16(len(sniName)+3))
	sni = append(sni, 0x00)
	sni = appendU16(sni, uint16(len(sniName)))
	sni = append(sni, sniName...)
	alpn := []byte{0, 3, 2, 'h', '2'}
	groups := appendU16(nil, 6)
	groups = appendU16(groups, 0x001d)
	groups = appendU16(groups, 0x0017)
	groups = appendU16(groups, 0x2a2a)
	formats := []byte{1, 0}
	sigalgs := appendU16(nil, 4)
	sigalgs = appendU16(sigalgs, 0x0403)
	sigalgs = appendU16(sigalgs, 0x0804)
	versions := []byte{4, 0x03, 0x04, 0x03, 0x03}
	exts := tlsExt(0, sni)
	exts = append(exts, tlsExt(16, alpn)...)
	exts = append(exts, tlsExt(10, groups)...)
	exts = append(exts, tlsExt(11, formats)...)
	exts = append(exts, tlsExt(13, sigalgs)...)
	exts = append(exts, tlsExt(43, versions)...)
	exts = append(exts, tlsExt(0x1a1a, nil)...)
	exts = append(exts, tlsExt(21, []byte{0, 0})...)
	body = appendU16(body, uint16(len(exts)))
	return append(body, exts...)
}

func testServerHelloBody() []byte {
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = appendU16(body, 0x1302)
	body = append(body, 0x00)
	exts := tlsExt(43, []byte{0x03, 0x04})
	exts = append(exts, tlsExt(16, []byte{0, 3, 2, 'h', '2'})...)
	body = appendU16(body, uint16(len(exts)))
	return append(body, exts...)
}

func testCertificate(t *testing.T) ([]byte, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "example.com", Organization: []string{"Acapa"}},
		NotBefore:    time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"example.com", "www.example.com"},
		IPAddresses:  []net.IP{net.ParseIP("10.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, parsed
}

func certificateHandshakeBody(ders ...[]byte) []byte {
	list := []byte{}
	for _, der := range ders {
		list = appendU24(list, len(der))
		list = append(list, der...)
	}
	body := appendU24(nil, len(list))
	return append(body, list...)
}

func TestParseTLSClientHello(t *testing.T) {
	data := tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeHello, testClientHelloBody()))
	msg, certs := ParseTLS(data)
	if msg == nil {
		t.Fatal("ClientHello not parsed")
	}
	if len(certs) != 0 {
		t.Errorf("ClientHello certs = %d, want 0", len(certs))
	}
	if !msg.IsClient || msg.SNI != "example.com" || msg.Version != "TLS 1.3" || msg.ALPN != "h2" || msg.SelectedCipher != "" {
		t.Errorf("ClientHello fields = %+v", msg)
	}
	if want := []uint16{0x1301, 0x1302, 0x0a0a}; !reflect.DeepEqual(msg.CipherSuites, want) {
		t.Errorf("cipher suites = %v, want %v", msg.CipherSuites, want)
	}
	if msg.JA3 != "c1614772a14f6a5b0a199a65c7475f00" {
		t.Errorf("JA3 = %q", msg.JA3)
	}
	if want := "t13d0206h2_62ed6f6ca7ad_7051468abb01"; msg.JA4 != want {
		t.Errorf("JA4 = %q, want %q", msg.JA4, want)
	}

	minimal, _ := ParseTLS(tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeHello, []byte{
		0x03, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00, 0x00, 0x00,
	})))
	if minimal == nil || minimal.Version != "TLS 1.2" || minimal.SNI != "" || minimal.JA3 != "ea1e247991e541e39bf918cb7cfa5139" ||
		minimal.JA4 != "t12i010000_0f2cb44170f4_e3b0c44298fc" {
		t.Errorf("minimal ClientHello = %+v, JA3 %q JA4 %q", minimal, minimal.JA3, minimal.JA4)
	}
}

func TestParseTLSServerHelloAndCertificate(t *testing.T) {
	der, parsed := testCertificate(t)
	record := tlsRecord(tlsRecordHandshake, append(
		tlsHandshake(tlsHandshakeServer, testServerHelloBody()),
		tlsHandshake(tlsHandshakeCert, certificateHandshakeBody(der))...))
	msg, certs := ParseTLS(record)
	if msg == nil {
		t.Fatal("ServerHello not parsed")
	}
	if msg.IsClient || msg.Version != "TLS 1.3" || msg.SelectedCipher != "0x1302" || msg.ALPN != "h2" || msg.SNI != "" || msg.JA3 != "" || msg.JA4 != "" {
		t.Errorf("ServerHello fields = %+v", msg)
	}
	if len(certs) != 1 {
		t.Fatalf("certificates = %d, want 1", len(certs))
	}
	cert := certs[0]
	sum := sha256.Sum256(der)
	if cert.SHA256 != hex.EncodeToString(sum[:]) || !bytes.Equal(cert.DER, der) {
		t.Errorf("certificate digest/DER mismatch: %+v", cert)
	}
	if cert.SubjectCN != "example.com" || cert.IssuerCN != "example.com" || cert.Serial != "2A" ||
		cert.SignatureAlgorithm != parsed.SignatureAlgorithm.String() || cert.PublicKeyAlgorithm != "ECDSA" || cert.KeyBits != 256 || !cert.SelfSigned {
		t.Errorf("certificate metadata = %+v", cert)
	}
	if !cert.NotBefore.Time.Equal(parsed.NotBefore.UTC()) || !cert.NotAfter.Time.Equal(parsed.NotAfter.UTC()) {
		t.Errorf("certificate validity = %v .. %v", cert.NotBefore, cert.NotAfter)
	}
	if want := []string{"example.com", "www.example.com", "10.0.0.1"}; !reflect.DeepEqual(cert.SANs, want) {
		t.Errorf("certificate SANs = %v, want %v", cert.SANs, want)
	}
	if cert.Seq != 0 || cert.Timestamp.Time != (time.Time{}) {
		t.Errorf("parser should leave packet identity empty: %+v", cert)
	}
	var _ model.Certificate = cert
}

func TestParseTLSMalformed(t *testing.T) {
	if msg, certs := ParseTLS(nil); msg != nil || len(certs) != 0 {
		t.Errorf("empty ParseTLS = %+v, %v", msg, certs)
	}
	valid := tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeHello, testClientHelloBody()))
	for _, cut := range []int{1, 3, 5, 10, len(valid) - 1} {
		if msg, certs := ParseTLS(valid[:cut]); msg != nil || len(certs) != 0 {
			t.Errorf("cut at %d = %+v, %v; want nil", cut, msg, certs)
		}
	}
	garbage := append([]byte{}, valid...)
	for i := range garbage {
		garbage[i] = 0xff
	}
	if msg, _ := ParseTLS(garbage); msg != nil {
		t.Errorf("garbage = %+v, want nil", msg)
	}
	badCert := tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeCert, appendU24(nil, 5)))
	if msg, certs := ParseTLS(badCert); msg != nil || len(certs) != 0 {
		t.Errorf("bad certificate record = %+v, %v", msg, certs)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/app`

Expected: FAIL（`ParseTLS` 未定义）

- [ ] **Step 3: 写实现**

实现对应生产文件（完整文件如下），保持既有代码风格与许可头。

`internal/app/tls.go`（完整文件）：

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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
)

const (
	tlsRecordHandshake = 0x16
	tlsHandshakeHello  = 1
	tlsHandshakeServer = 2
	tlsHandshakeCert   = 11
)

// ParseTLS extracts a ClientHello or ServerHello and any complete X.509 certificates from TLS records in one TCP segment.
func ParseTLS(data []byte) (*model.TLSMessage, []model.Certificate) {
	var (
		msg   *model.TLSMessage
		certs []model.Certificate
	)
	for off := 0; off+5 <= len(data); {
		contentType := data[off]
		recordLen := int(data[off+3])<<8 | int(data[off+4])
		off += 5
		if recordLen > len(data)-off {
			break
		}
		record := data[off : off+recordLen]
		off += recordLen
		if contentType != tlsRecordHandshake {
			continue
		}
		for hoff := 0; hoff+4 <= len(record); {
			typ := record[hoff]
			bodyLen := int(record[hoff+1])<<16 | int(record[hoff+2])<<8 | int(record[hoff+3])
			hoff += 4
			if bodyLen > len(record)-hoff {
				break
			}
			body := record[hoff : hoff+bodyLen]
			hoff += bodyLen
			switch typ {
			case tlsHandshakeHello:
				if msg == nil {
					msg = parseClientHello(body)
				}
			case tlsHandshakeServer:
				if msg == nil {
					msg = parseServerHello(body)
				}
			case tlsHandshakeCert:
				certs = append(certs, parseCertificates(body)...)
			}
		}
	}
	return msg, certs
}

type bytesReader struct {
	b   []byte
	off int
}

func (r *bytesReader) take(n int) ([]byte, bool) {
	if n < 0 || n > len(r.b)-r.off {
		return nil, false
	}
	v := r.b[r.off : r.off+n]
	r.off += n
	return v, true
}

func (r *bytesReader) u8() (uint8, bool) {
	v, ok := r.take(1)
	if !ok {
		return 0, false
	}
	return v[0], true
}

func (r *bytesReader) u16() (uint16, bool) {
	v, ok := r.take(2)
	if !ok {
		return 0, false
	}
	return uint16(v[0])<<8 | uint16(v[1]), true
}

func (r *bytesReader) u24() (int, bool) {
	v, ok := r.take(3)
	if !ok {
		return 0, false
	}
	return int(v[0])<<16 | int(v[1])<<8 | int(v[2]), true
}

func (r *bytesReader) remaining() int { return len(r.b) - r.off }

type tlsExtension struct {
	typ  uint16
	data []byte
}

type parsedHello struct {
	legacyVersion uint16
	version       uint16
	hasVersion    bool
	SNI           string
	ALPN          string
	ciphers       []uint16
	extensions    []tlsExtension
	groups        []uint16
	pointFormats  []uint8
	sigAlgs       []uint16
}

func parseHelloBody(r *bytesReader, client bool) (*parsedHello, bool) {
	legacy, ok := r.u16()
	if !ok {
		return nil, false
	}
	if _, ok := r.take(32); !ok {
		return nil, false
	}
	sidLen, ok := r.u8()
	if !ok {
		return nil, false
	}
	if _, ok := r.take(int(sidLen)); !ok {
		return nil, false
	}
	h := &parsedHello{legacyVersion: legacy, version: legacy}
	if client {
		cipherLen, ok := r.u16()
		if !ok || cipherLen%2 != 0 {
			return nil, false
		}
		ciphers, ok := r.take(int(cipherLen))
		if !ok {
			return nil, false
		}
		for i := 0; i < len(ciphers); i += 2 {
			h.ciphers = append(h.ciphers, uint16(ciphers[i])<<8|uint16(ciphers[i+1]))
		}
		compLen, ok := r.u8()
		if !ok {
			return nil, false
		}
		if _, ok := r.take(int(compLen)); !ok {
			return nil, false
		}
	} else {
		cipher, ok := r.u16()
		if !ok {
			return nil, false
		}
		h.ciphers = []uint16{cipher}
		comp, ok := r.u8()
		if !ok {
			return nil, false
		}
		_ = comp
	}
	if r.remaining() == 0 {
		return h, true
	}
	extLen, ok := r.u16()
	if !ok || int(extLen) > r.remaining() {
		return nil, false
	}
	extData, _ := r.take(int(extLen))
	er := &bytesReader{b: extData}
	for er.remaining() > 0 {
		typ, ok := er.u16()
		if !ok {
			return nil, false
		}
		length, ok := er.u16()
		if !ok {
			return nil, false
		}
		body, ok := er.take(int(length))
		if !ok {
			return nil, false
		}
		ext := tlsExtension{typ: typ, data: body}
		h.extensions = append(h.extensions, ext)
		switch typ {
		case 0:
			if h.SNI == "" {
				h.SNI = parseSNI(body)
			}
		case 10:
			h.groups = parseUint16List16(body)
		case 11:
			h.pointFormats = parsePointFormats(body)
		case 13:
			h.sigAlgs = parseUint16List16(body)
		case 16:
			if h.ALPN == "" {
				h.ALPN = parseALPN(body)
			}
		case 43:
			if client {
				versions := parseUint16List8(body)
				if len(versions) > 0 {
					selected := versions[0]
					for _, v := range versions[1:] {
						if v > selected {
							selected = v
						}
					}
					h.version = selected
					h.hasVersion = true
				}
			} else if len(body) >= 2 {
				h.version = uint16(body[0])<<8 | uint16(body[1])
				h.hasVersion = true
			}
		}
	}
	return h, true
}

func parseSNI(data []byte) string {
	r := &bytesReader{b: data}
	listLen, ok := r.u16()
	if !ok || int(listLen) > r.remaining() {
		return ""
	}
	list, _ := r.take(int(listLen))
	lr := &bytesReader{b: list}
	for lr.remaining() > 0 {
		nameType, ok := lr.u8()
		if !ok {
			return ""
		}
		nameLen, ok := lr.u16()
		if !ok {
			return ""
		}
		name, ok := lr.take(int(nameLen))
		if !ok {
			return ""
		}
		if nameType == 0 {
			return string(name)
		}
	}
	return ""
}

func parseALPN(data []byte) string {
	r := &bytesReader{b: data}
	listLen, ok := r.u16()
	if !ok || int(listLen) > r.remaining() {
		return ""
	}
	list, _ := r.take(int(listLen))
	lr := &bytesReader{b: list}
	for lr.remaining() > 0 {
		n, ok := lr.u8()
		if !ok {
			return ""
		}
		proto, ok := lr.take(int(n))
		if !ok {
			return ""
		}
		return string(proto)
	}
	return ""
}

func parseUint16List16(data []byte) []uint16 {
	r := &bytesReader{b: data}
	n, ok := r.u16()
	if !ok || int(n) > r.remaining() || n%2 != 0 {
		return nil
	}
	raw, _ := r.take(int(n))
	return bytesToUint16s(raw)
}

func parseUint16List8(data []byte) []uint16 {
	r := &bytesReader{b: data}
	n, ok := r.u8()
	if !ok || int(n) > r.remaining() || n%2 != 0 {
		return nil
	}
	raw, _ := r.take(int(n))
	return bytesToUint16s(raw)
}

func bytesToUint16s(raw []byte) []uint16 {
	out := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		out = append(out, uint16(raw[i])<<8|uint16(raw[i+1]))
	}
	return out
}

func parsePointFormats(data []byte) []uint8 {
	r := &bytesReader{b: data}
	n, ok := r.u8()
	if !ok || int(n) > r.remaining() {
		return nil
	}
	raw, _ := r.take(int(n))
	return append([]uint8(nil), raw...)
}

func parseClientHello(body []byte) *model.TLSMessage {
	r := &bytesReader{b: body}
	h, ok := parseHelloBody(r, true)
	if !ok {
		return nil
	}
	msg := &model.TLSMessage{
		IsClient:     true,
		SNI:          h.SNI,
		Version:      tlsVersionName(h.version),
		CipherSuites: append([]uint16(nil), h.ciphers...),
		ALPN:         h.ALPN,
	}
	if msg.CipherSuites == nil {
		msg.CipherSuites = []uint16{}
	}
	msg.JA3 = ja3(h)
	msg.JA4 = ja4(h)
	return msg
}

func parseServerHello(body []byte) *model.TLSMessage {
	r := &bytesReader{b: body}
	h, ok := parseHelloBody(r, false)
	if !ok {
		return nil
	}
	selected := ""
	if len(h.ciphers) > 0 {
		selected = fmt.Sprintf("0x%04x", h.ciphers[0])
	}
	return &model.TLSMessage{
		IsClient:       false,
		Version:        tlsVersionName(h.version),
		SelectedCipher: selected,
		ALPN:           h.ALPN,
		CipherSuites:   []uint16{},
	}
}

func tlsVersionName(v uint16) string {
	switch v {
	case 0x0304:
		return "TLS 1.3"
	case 0x0303:
		return "TLS 1.2"
	case 0x0302:
		return "TLS 1.1"
	case 0x0301:
		return "TLS 1.0"
	case 0x0300:
		return "SSL 3.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func isGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a
}

func ja3(h *parsedHello) string {
	ciphers := make([]string, 0, len(h.ciphers))
	for _, c := range h.ciphers {
		if !isGREASE(c) {
			ciphers = append(ciphers, fmt.Sprintf("%d", c))
		}
	}
	exts := make([]string, 0, len(h.extensions))
	for _, e := range h.extensions {
		if !isGREASE(e.typ) {
			exts = append(exts, fmt.Sprintf("%d", e.typ))
		}
	}
	groups := make([]string, 0, len(h.groups))
	for _, g := range h.groups {
		if !isGREASE(g) {
			groups = append(groups, fmt.Sprintf("%d", g))
		}
	}
	formats := make([]string, 0, len(h.pointFormats))
	for _, f := range h.pointFormats {
		formats = append(formats, fmt.Sprintf("%d", f))
	}
	text := fmt.Sprintf("%d,%s,%s,%s,%s", h.legacyVersion, strings.Join(ciphers, "-"), strings.Join(exts, "-"),
		strings.Join(groups, "-"), strings.Join(formats, "-"))
	sum := md5.Sum([]byte(text))
	return hex.EncodeToString(sum[:])
}

func ja4VersionCode(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s"
	default:
		return "00"
	}
}

func ja4(h *parsedHello) string {
	ciphers := make([]uint16, 0, len(h.ciphers))
	for _, c := range h.ciphers {
		if !isGREASE(c) {
			ciphers = append(ciphers, c)
		}
	}
	sort.Slice(ciphers, func(i, j int) bool { return ciphers[i] < ciphers[j] })
	cipherHex := make([]string, 0, len(ciphers))
	for _, c := range ciphers {
		cipherHex = append(cipherHex, fmt.Sprintf("%04x", c))
	}
	cipherPart := joinHash12(strings.Join(cipherHex, ","))

	extensions := make([]uint16, 0, len(h.extensions))
	hasSigAlgs := false
	for _, e := range h.extensions {
		if isGREASE(e.typ) || e.typ == 0x0015 {
			continue
		}
		extensions = append(extensions, e.typ)
		if e.typ == 13 {
			hasSigAlgs = true
		}
	}
	sort.Slice(extensions, func(i, j int) bool { return extensions[i] < extensions[j] })
	extHex := make([]string, 0, len(extensions))
	for _, e := range extensions {
		extHex = append(extHex, fmt.Sprintf("%04x", e))
	}
	extPart := strings.Join(extHex, ",")
	if hasSigAlgs && len(h.sigAlgs) > 0 {
		algs := make([]uint16, 0, len(h.sigAlgs))
		for _, a := range h.sigAlgs {
			if !isGREASE(a) {
				algs = append(algs, a)
			}
		}
		sort.Slice(algs, func(i, j int) bool { return algs[i] < algs[j] })
		algHex := make([]string, 0, len(algs))
		for _, a := range algs {
			algHex = append(algHex, fmt.Sprintf("%04x", a))
		}
		extPart += "_" + strings.Join(algHex, ",")
	}
	extHash := joinHash12(extPart)

	sniFlag := "i"
	if h.SNI != "" {
		sniFlag = "d"
	}
	alpn := "00"
	if h.ALPN != "" {
		alpn = string([]byte{h.ALPN[0], h.ALPN[len(h.ALPN)-1]})
	}
	a := fmt.Sprintf("t%s%s%02d%02d%s", ja4VersionCode(h.version), sniFlag, minInt(len(ciphers), 99), minInt(len(extensions), 99), alpn)
	return a + "_" + cipherPart + "_" + extHash
}

func joinHash12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func parseCertificates(body []byte) []model.Certificate {
	r := &bytesReader{b: body}
	totalLen, ok := r.u24()
	if !ok || totalLen > r.remaining() {
		return nil
	}
	list, _ := r.take(totalLen)
	lr := &bytesReader{b: list}
	var out []model.Certificate
	for lr.remaining() > 0 && len(out) < 32 {
		n, ok := lr.u24()
		if !ok || n == 0 || n > lr.remaining() {
			break
		}
		der, _ := lr.take(n)
		if cert, ok := parseCertificate(der); ok {
			out = append(out, cert)
		}
	}
	return out
}

func parseCertificate(der []byte) (model.Certificate, bool) {
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return model.Certificate{}, false
	}
	sum := sha256.Sum256(der)
	sans := append([]string(nil), parsed.DNSNames...)
	for _, ip := range parsed.IPAddresses {
		sans = append(sans, ip.String())
	}
	if sans == nil {
		sans = []string{}
	}
	selfSigned := bytes.Equal(parsed.RawSubject, parsed.RawIssuer) &&
		parsed.CheckSignature(parsed.SignatureAlgorithm, parsed.RawTBSCertificate, parsed.Signature) == nil
	return model.Certificate{
		SHA256:             hex.EncodeToString(sum[:]),
		Subject:            parsed.Subject.String(),
		SubjectCN:          parsed.Subject.CommonName,
		Issuer:             parsed.Issuer.String(),
		IssuerCN:           parsed.Issuer.CommonName,
		Serial:             strings.ToUpper(parsed.SerialNumber.Text(16)),
		NotBefore:          model.NewNanoTime(parsed.NotBefore.UTC()),
		NotAfter:           model.NewNanoTime(parsed.NotAfter.UTC()),
		SignatureAlgorithm: parsed.SignatureAlgorithm.String(),
		PublicKeyAlgorithm: parsed.PublicKeyAlgorithm.String(),
		KeyBits:            publicKeyBits(parsed.PublicKey),
		SelfSigned:         selfSigned,
		SANs:               sans,
		DER:                append([]byte(nil), der...),
	}, true
}

func publicKeyBits(key any) int {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen()
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return len(k) * 8
	default:
		return 0
	}
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `go test ./internal/app`

Expected: PASS（`internal/app` 全部通过；全仓顶层 `--- PASS` 265 行）

- [ ] **Step 5: 提交**

```bash
git add internal/app/tls.go internal/app/tls_test.go
git commit -m "feat: parse TLS handshakes and certificates"
```

---

### Task 3: 解码接入 TLS 事实与 TLS 过滤器字段

**Files:**
- Modify: `internal/decode/decode.go`
- Modify: `internal/decode/facts.go`
- Create: `internal/decode/tls_facts_test.go`
- Modify: `internal/filter/filter.go`
- Modify: `internal/filter/filter_test.go`

**Interfaces:**
- Consumes: Task 2 的 `app.ParseTLS`；Task 1 的 `model.TLSMessage`/`model.Certificate` 与 Packet 列；既有 `decode.Result`/`decode.Packet` 流程与 `internal/filter` 字段映射表。
- Produces: `decode.Result` 增加 `TLS *model.TLSMessage`、`Certificates []model.Certificate`，解码时填充身份字段与证书时间戳并写入 Packet 的 `tls_sni`/`tls_version`；过滤器支持 `tls.sni`/`tls.version` 及 Wireshark 风格别名。

把 TLS 解析器接入包解码：从 TLS 层提取握手消息与证书，填充结果与包列；同时把 TLS SNI/版本字段映射到显示过滤器以支持下钻。

- [ ] **Step 1: 写失败测试**

解码测试覆盖带 SNI 的 ClientHello 帧（Result、包列 tls_sni/tls_version、端口）与仅含 Certificate 的响应帧（证书填充 seq/timestamp、无握手消息）；filter 测试覆盖 `tls.sni`、别名 `tls.handshake.extensions_server_name`、`tls.version` 的 SQL 与绑定参数。RED 时 `Result.TLS` 字段与过滤器映射缺失导致编译/断言失败。

`internal/decode/tls_facts_test.go`（完整文件）：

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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func tlsRecordBytes(payload []byte) []byte {
	return append([]byte{0x16, 0x03, 0x03, byte(len(payload) >> 8), byte(len(payload))}, payload...)
}

func tlsHandshakeBytes(typ byte, body []byte) []byte {
	out := []byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(out, body...)
}

func clientHelloWithSNI(sni string) []byte {
	name := []byte(sni)
	sniData := []byte{byte((len(name) + 3) >> 8), byte(len(name) + 3), 0, byte(len(name) >> 8), byte(len(name))}
	sniData = append(sniData, name...)
	ext := []byte{0, 0, byte(len(sniData) >> 8), byte(len(sniData))}
	ext = append(ext, sniData...)
	hello := []byte{0x03, 0x03}
	hello = append(hello, make([]byte, 32)...)
	hello = append(hello, 0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00)
	hello = append(hello, byte(len(ext)>>8), byte(len(ext)))
	hello = append(hello, ext...)
	return tlsRecordBytes(tlsHandshakeBytes(1, hello))
}

func TestDecodeTLSFacts(t *testing.T) {
	client := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		testpackets.TCP(40000, 443),
		gopacket.Payload(clientHelloWithSNI("example.com")),
	)
	res := decodeFrame(t, client, layers.LinkTypeEthernet)
	if res.TLS == nil {
		t.Fatal("TLS client hello message is nil")
	}
	if !res.TLS.IsClient || res.TLS.Seq != 1 || res.TLS.SrcIP != "10.0.0.1" || res.TLS.DstIP != "10.0.0.2" ||
		res.TLS.SrcPort == nil || *res.TLS.SrcPort != 40000 || res.TLS.DstPort == nil || *res.TLS.DstPort != 443 ||
		res.TLS.SNI != "example.com" || res.TLS.Version != "TLS 1.2" || res.TLS.JA3 == "" || res.TLS.JA4 == "" {
		t.Errorf("TLS client hello = %+v", res.TLS)
	}
	if res.Packet.TLSSNI != "example.com" || res.Packet.TLSVersion != "TLS 1.2" || res.Packet.AppFlags&4 == 0 {
		t.Errorf("packet TLS columns = %+v", res.Packet)
	}
	if len(res.Certificates) != 0 {
		t.Errorf("client hello certificates = %d, want 0", len(res.Certificates))
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "server.example"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}, &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "server.example"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	list := append([]byte{byte(len(der) >> 16), byte(len(der) >> 8), byte(len(der))}, der...)
	body := append([]byte{byte(len(list) >> 16), byte(len(list) >> 8), byte(len(list))}, list...)
	certRecord := tlsRecordBytes(tlsHandshakeBytes(11, body))
	server := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		testpackets.TCP(443, 40000),
		gopacket.Payload(certRecord),
	)
	res = decodeFrame(t, server, layers.LinkTypeEthernet)
	if res.TLS != nil {
		t.Errorf("certificate-only segment TLS message = %+v, want nil", res.TLS)
	}
	if len(res.Certificates) != 1 {
		t.Fatalf("certificates = %d, want 1", len(res.Certificates))
	}
	cert := res.Certificates[0]
	if cert.Seq != 1 || cert.Timestamp.Time.IsZero() || cert.SubjectCN != "server.example" || cert.KeyBits != 256 {
		t.Errorf("decoded certificate = %+v", cert)
	}
}
```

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
		{"dns.qry.name contains \"example\"", `dns_qname LIKE ? ESCAPE '\'`, []any{"%example%"}},
		{"dns.qry.type == AAAA", "dns_qtype COLLATE NOCASE = ?", []any{"AAAA"}},
		{"http.host == example.com", "http_host COLLATE NOCASE = ?", []any{"example.com"}},
		{"http.host contains \"EXAMPLE\"", `http_host LIKE ? ESCAPE '\'`, []any{"%EXAMPLE%"}},
		{"tls.sni == example.com", "tls_sni COLLATE NOCASE = ?", []any{"example.com"}},
		{"tls.handshake.extensions_server_name contains \"EXAMPLE\"", `tls_sni LIKE ? ESCAPE '\'`, []any{"%EXAMPLE%"}},
		{"tls.version == \"TLS 1.3\"", "tls_version COLLATE NOCASE = ?", []any{"TLS 1.3"}},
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

Run: `go test ./internal/decode ./internal/filter`

Expected: FAIL（`Result` 无 `TLS`/`Certificates` 字段；过滤器未知字段）

- [ ] **Step 3: 写实现**

实现对应生产文件（完整文件如下），保持既有代码风格与许可头。

`internal/decode/decode.go`（完整文件）：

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
	Packet       model.Packet
	Tree         *model.Node
	Layers       []LayerSpan
	TTL          int
	TCP          *TCPDetail
	DHCP         *DHCPDetail
	DNS          *model.DNSMessage
	HTTP         *model.HTTPMessage
	TLS          *model.TLSMessage
	Certificates []model.Certificate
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
	res.TLS, res.Certificates = tlsFactsOf(ls)
	if res.TLS != nil {
		res.TLS.Seq = pkt.Seq
		res.TLS.TSNs = int64(pkt.TSNs)
		res.TLS.SrcIP, res.TLS.DstIP = pkt.SrcIP, pkt.DstIP
		res.TLS.SrcPort, res.TLS.DstPort = pkt.SrcPort, pkt.DstPort
		pkt.TLSSNI, pkt.TLSVersion = res.TLS.SNI, res.TLS.Version
	}
	for i := range res.Certificates {
		res.Certificates[i].Seq = pkt.Seq
		res.Certificates[i].Timestamp = pkt.Timestamp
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

`internal/decode/facts.go`（完整文件）：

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

func tlsFactsOf(ls []gopacket.Layer) (*model.TLSMessage, []model.Certificate) {
	for _, l := range ls {
		if l.LayerType() == layers.LayerTypeTLS {
			return app.ParseTLS(l.LayerContents())
		}
	}
	return nil, nil
}
```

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
	"protocol":                             {column: "protocol", nocase: true},
	"transport":                            {column: "transport", nocase: true},
	"network":                              {column: "network", nocase: true},
	"service":                              {column: "service", nocase: true, contains: true},
	"info":                                 {column: "info", contains: true},
	"src":                                  {column: "src", contains: true},
	"dst":                                  {column: "dst", contains: true},
	"dns.qry.name":                         {column: "dns_qname", nocase: true, contains: true},
	"dns.qry.type":                         {column: "dns_qtype", nocase: true},
	"http.host":                            {column: "http_host", nocase: true, contains: true},
	"http.request.method":                  {column: "http_method", nocase: true},
	"http.request.uri":                     {column: "http_uri", contains: true},
	"tls.sni":                              {column: "tls_sni", nocase: true, contains: true},
	"tls.handshake.extensions_server_name": {column: "tls_sni", nocase: true, contains: true},
	"tls.version":                          {column: "tls_version", nocase: true},
	"tls.handshake.version":                {column: "tls_version", nocase: true},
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

Run: `go test ./...`

Expected: PASS（Go 顶层 `--- PASS` 266 行）

- [ ] **Step 5: 提交**

```bash
git add internal/decode/decode.go internal/decode/facts.go internal/decode/tls_facts_test.go internal/filter/filter.go internal/filter/filter_test.go
git commit -m "feat: decode TLS facts and add TLS filter fields"
```

---

### Task 4: 批事实存储、TLS 会话报表与证书查询

**Files:**
- Modify: `internal/analyze/analyze.go`
- Modify: `internal/analyze/app_test.go`
- Modify: `internal/store/facts.go`
- Create: `internal/store/tls.go`
- Create: `internal/store/tls_test.go`

**Interfaces:**
- Consumes: Task 1 的 `BatchFacts` 字段与两张 TLS 表；Task 3 的 `decode.Result.TLS`/`Certificates`；既有 `Analyzer.Observe/Snapshot/ResetBatch`、`insertFacts` 与 `paginate`/`httpConnectionKey` 辅助。
- Produces: Analyzer 随批累计并清空 TLS 消息/证书；`InsertBatch` 在同一事务写入 TLS 消息（upsert）与证书（冲突保留首次）；`Store.TLSReport`、`Store.CertificateReport`、`Store.CertificateDER`。

把 TLS 事实接入批写入与报表查询：Analyzer 累计消息/证书，store 在插入批事务内落库，并实现查询时的 TLS 握手 FIFO 配对、证书分页报表与 DER 读取。

- [ ] **Step 1: 写失败测试**

Analyzer 测试校验 TLS/证书快照、重复快照与 ResetBatch/Take；store 测试覆盖 TLS 配对（匹配/未完成/孤立、唯一 SNI、旧版本统计、分页/空捕获/limit<=0/负 offset/缺失捕获）与证书报表（冲突保留首次、自签计数、分页、排序、DER 读取大小写摘要与缺失 404 语义）。RED 时 `TLSReport`/`CertificateReport` 等未定义、Analyzer 未收集 TLS 字段导致编译失败。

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
	"time"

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

func TestAnalyzerCollectsTLSCertificatesInBatch(t *testing.T) {
	an := New()
	ts := model.NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	an.Observe(&decode.Result{
		Packet: model.Packet{Seq: 1, TSNs: model.Int64(1000)},
		TLS:    &model.TLSMessage{Seq: 1, TSNs: 1000, SrcIP: "10.0.0.1", DstIP: "93.184.216.34", IsClient: true, SNI: "example.com", Version: "TLS 1.3"},
		Certificates: []model.Certificate{
			{SHA256: "aa", Seq: 1, Timestamp: ts, SubjectCN: "example.com", SelfSigned: true, DER: []byte{1, 2, 3}},
		},
	})
	first := an.Snapshot()
	if len(first.TLSMessages) != 1 || first.TLSMessages[0].SNI != "example.com" || len(first.Certificates) != 1 || first.Certificates[0].SHA256 != "aa" {
		t.Fatalf("snapshot TLS facts = %+v / %+v", first.TLSMessages, first.Certificates)
	}
	if again := an.Snapshot(); len(again.TLSMessages) != 1 || len(again.Certificates) != 1 {
		t.Errorf("second snapshot TLS facts = %d/%d", len(again.TLSMessages), len(again.Certificates))
	}
	an.ResetBatch()
	if cleared := an.Snapshot(); len(cleared.TLSMessages) != 0 || len(cleared.Certificates) != 0 {
		t.Errorf("TLS facts after ResetBatch = %+v / %+v", cleared.TLSMessages, cleared.Certificates)
	}
	an.Observe(&decode.Result{
		Packet: model.Packet{Seq: 2, TSNs: model.Int64(2000)},
		TLS:    &model.TLSMessage{Seq: 2, TSNs: 2000, IsClient: false, Version: "TLS 1.2"},
	})
	taken := an.Take()
	if len(taken.TLSMessages) != 1 || taken.TLSMessages[0].Version != "TLS 1.2" || len(taken.Certificates) != 0 {
		t.Errorf("Take TLS facts = %+v / %+v", taken.TLSMessages, taken.Certificates)
	}
}
```

`internal/store/tls_test.go`（完整文件）：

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
	"reflect"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestTLSReport(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "tls")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(offset time.Duration) int64 { return ts.Add(offset).UnixNano() }
	port := func(p uint16) *uint16 { return &p }
	msgs := []model.TLSMessage{
		{Seq: 1, TSNs: at(0), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(40000), DstPort: port(443), IsClient: true,
			SNI: "example.com", Version: "TLS 1.3", CipherSuites: []uint16{0x1301, 0x1302}, ALPN: "h2", JA3: "ja3-one", JA4: "ja4-one"},
		{Seq: 2, TSNs: at(time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.1", SrcPort: port(443), DstPort: port(40000),
			Version: "TLS 1.3", SelectedCipher: "0x1302", ALPN: "h2"},
		{Seq: 3, TSNs: at(2 * time.Second), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(40000), DstPort: port(443), IsClient: true,
			SNI: "second.example", Version: "TLS 1.2", CipherSuites: []uint16{0xc02f}, ALPN: "http/1.1", JA3: "ja3-two", JA4: "ja4-two"},
		{Seq: 4, TSNs: at(3 * time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.1", SrcPort: port(443), DstPort: port(40000),
			Version: "TLS 1.2", SelectedCipher: "0xc02f"},
		{Seq: 5, TSNs: at(4 * time.Second), SrcIP: "10.0.0.2", DstIP: "example.org", SrcPort: port(40001), DstPort: port(443), IsClient: true,
			SNI: "old.example", Version: "TLS 1.1", CipherSuites: []uint16{0xc013}, JA3: "ja3-old", JA4: "ja4-old"},
		{Seq: 6, TSNs: at(5 * time.Second), SrcIP: "10.0.0.3", DstIP: "10.0.0.1", SrcPort: port(443), DstPort: port(40002),
			Version: "TLS 1.0", SelectedCipher: "0xc013"},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{TLSMessages: msgs}); err != nil {
		t.Fatal(err)
	}
	report, err := s.TLSReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 4 || len(report.Items) != 4 {
		t.Fatalf("TLS report = %+v, want 4 sessions", report)
	}
	wantSummary := model.TLSSummary{ClientHellos: 3, ServerHellos: 3, Matched: 2, Incomplete: 1, Orphans: 1, UniqueSNI: 3, OldVersions: 2}
	if report.Summary != wantSummary {
		t.Errorf("TLS summary = %+v, want %+v", report.Summary, wantSummary)
	}
	first := report.Items[0]
	if first.ClientIP != "10.0.0.1" || first.ClientPort == nil || *first.ClientPort != 40000 || first.ServerIP != "93.184.216.34" ||
		first.ServerPort == nil || *first.ServerPort != 443 || first.SNI != "example.com" || first.Version != "TLS 1.3" ||
		first.Cipher != "0x1302" || first.ALPN != "h2" || first.JA3 != "ja3-one" || first.JA4 != "ja4-one" ||
		first.ClientSeq != 1 || first.ServerSeq != 2 || !first.Responded ||
		first.ClientTS == nil || first.ServerTS == nil || !first.ClientTS.Time.Equal(ts) || !first.ServerTS.Time.Equal(ts.Add(time.Second)) {
		t.Errorf("first TLS session = %+v", first)
	}
	second := report.Items[1]
	if second.SNI != "second.example" || second.Version != "TLS 1.2" || second.Cipher != "0xc02f" || second.ALPN != "http/1.1" || !second.Responded {
		t.Errorf("second TLS session = %+v", second)
	}
	incomplete := report.Items[2]
	if incomplete.SNI != "old.example" || incomplete.Version != "TLS 1.1" || incomplete.ClientSeq != 5 || incomplete.ServerSeq != 0 ||
		incomplete.Responded || incomplete.JA3 != "ja3-old" || incomplete.JA4 != "ja4-old" || incomplete.Cipher != "" {
		t.Errorf("incomplete TLS session = %+v", incomplete)
	}
	orphan := report.Items[3]
	if orphan.ClientIP != "10.0.0.1" || orphan.ClientPort == nil || *orphan.ClientPort != 40002 || orphan.ServerIP != "10.0.0.3" ||
		orphan.ServerPort == nil || *orphan.ServerPort != 443 || orphan.ServerSeq != 6 || orphan.ClientSeq != 0 || orphan.Responded ||
		orphan.Version != "TLS 1.0" || orphan.Cipher != "0xc013" {
		t.Errorf("orphan TLS session = %+v", orphan)
	}
	page, err := s.TLSReport(ctx, c.ID, 2, 1)
	if err != nil || page.Total != 4 || len(page.Items) != 2 || page.Items[0].ClientSeq != 3 || page.Items[1].ClientSeq != 5 {
		t.Errorf("paged TLS report = %+v, %v", page, err)
	}
	emptyCapture := createCapture(t, s, "empty")
	empty, err := s.TLSReport(ctx, emptyCapture.ID, 10, 0)
	if err != nil || empty.Total != 0 || empty.Items == nil || len(empty.Items) != 0 || empty.Summary != (model.TLSSummary{}) {
		t.Errorf("empty TLS report = %+v, %v", empty, err)
	}
	for _, limit := range []int{0, -1} {
		zero, err := s.TLSReport(ctx, c.ID, limit, 0)
		if err != nil || zero.Total != 4 || zero.Items == nil || len(zero.Items) != 0 {
			t.Errorf("TLS report with limit %d = %+v, %v; want total 4 and no items", limit, zero, err)
		}
	}
	negOffset, err := s.TLSReport(ctx, c.ID, 2, -3)
	if err != nil || negOffset.Total != 4 || len(negOffset.Items) != 2 || negOffset.Items[0].ClientSeq != 1 || negOffset.Items[1].ClientSeq != 3 {
		t.Errorf("TLS report with negative offset = %+v, %v", negOffset, err)
	}
	if _, err := s.TLSReport(ctx, 999, 10, 0); err == nil {
		t.Error("missing capture TLS report succeeded")
	}
}

func TestCertificateReportAndDER(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "certs")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	notBefore := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	notAfter := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	certs := []model.Certificate{
		{SHA256: "aa", Seq: 2, Timestamp: model.NewNanoTime(ts), Subject: "CN=example.com", SubjectCN: "example.com",
			Issuer: "CN=example.com", IssuerCN: "example.com", Serial: "2A", NotBefore: model.NewNanoTime(notBefore),
			NotAfter: model.NewNanoTime(notAfter), SignatureAlgorithm: "ECDSA-SHA256", PublicKeyAlgorithm: "ECDSA",
			KeyBits: 256, SelfSigned: true, SANs: []string{"example.com", "10.0.0.1"}, DER: []byte{1, 2, 3}},
		{SHA256: "bb", Seq: 5, Timestamp: model.NewNanoTime(ts.Add(time.Second)), Subject: "CN=intermediate", SubjectCN: "intermediate",
			Issuer: "CN=root", IssuerCN: "root", Serial: "BB", NotBefore: model.NewNanoTime(notBefore),
			NotAfter: model.NewNanoTime(notAfter), SignatureAlgorithm: "SHA256-RSA", PublicKeyAlgorithm: "RSA",
			KeyBits: 2048, SelfSigned: false, SANs: []string{}, DER: []byte{4, 5}},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{Certificates: certs}); err != nil {
		t.Fatal(err)
	}
	// Re-inserting the same certificate keeps the first occurrence.
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{Certificates: []model.Certificate{{
		SHA256: "aa", Seq: 9, Timestamp: model.NewNanoTime(ts.Add(5 * time.Second)), SubjectCN: "changed", DER: []byte{9},
	}}}); err != nil {
		t.Fatal(err)
	}
	report, err := s.CertificateReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 2 || report.SelfSigned != 1 || len(report.Items) != 2 {
		t.Fatalf("certificate report = %+v", report)
	}
	first := report.Items[0]
	if first.SHA256 != "aa" || first.Seq != 2 || first.SubjectCN != "example.com" || first.IssuerCN != "example.com" ||
		first.Serial != "2A" || first.KeyBits != 256 || !first.SelfSigned || first.DER != nil ||
		!reflect.DeepEqual(first.SANs, []string{"example.com", "10.0.0.1"}) ||
		!first.Timestamp.Time.Equal(ts) || !first.NotBefore.Time.Equal(notBefore) || !first.NotAfter.Time.Equal(notAfter) {
		t.Errorf("first certificate = %+v", first)
	}
	if second := report.Items[1]; second.SHA256 != "bb" || second.SelfSigned || second.SANs == nil || len(second.SANs) != 0 {
		t.Errorf("second certificate = %+v", second)
	}
	page, err := s.CertificateReport(ctx, c.ID, 1, 1)
	if err != nil || page.Total != 2 || page.SelfSigned != 1 || len(page.Items) != 1 || page.Items[0].SHA256 != "bb" {
		t.Errorf("paged certificate report = %+v, %v", page, err)
	}
	empty, err := s.CertificateReport(ctx, createCapture(t, s, "empty").ID, 10, 0)
	if err != nil || empty.Total != 0 || empty.SelfSigned != 0 || empty.Items == nil || len(empty.Items) != 0 {
		t.Errorf("empty certificate report = %+v, %v", empty, err)
	}
	zero, err := s.CertificateReport(ctx, c.ID, 0, 0)
	if err != nil || zero.Total != 2 || zero.Items == nil || len(zero.Items) != 0 {
		t.Errorf("zero-limit certificate report = %+v, %v", zero, err)
	}
	if _, err := s.CertificateReport(ctx, 999, 10, 0); err == nil {
		t.Error("missing capture certificate report succeeded")
	}

	der, err := s.CertificateDER(ctx, c.ID, "AA")
	if err != nil || !bytes.Equal(der, []byte{1, 2, 3}) {
		t.Errorf("CertificateDER = %v, %v; want [1 2 3]", der, err)
	}
	if _, err := s.CertificateDER(ctx, c.ID, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("CertificateDER missing digest error = %v, want ErrNotFound", err)
	}
	if _, err := s.CertificateDER(ctx, 999, "aa"); !errors.Is(err, ErrNotFound) {
		t.Errorf("CertificateDER missing capture error = %v, want ErrNotFound", err)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/analyze ./internal/store`

Expected: FAIL（`Analyzer.Snapshot` 无 TLS 字段，`Store.TLSReport`/`CertificateReport`/`CertificateDER` 未定义）

- [ ] **Step 3: 写实现**

实现对应生产文件（完整文件如下），保持既有代码风格与许可头。

`internal/analyze/analyze.go`（完整文件）：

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
	tlsMessages  []model.TLSMessage
	certificates []model.Certificate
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
	if res.TLS != nil {
		a.tlsMessages = append(a.tlsMessages, *res.TLS)
	}
	a.certificates = append(a.certificates, res.Certificates...)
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
	facts.TLSMessages = append([]model.TLSMessage(nil), a.tlsMessages...)
	facts.Certificates = append([]model.Certificate(nil), a.certificates...)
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
	a.tlsMessages = nil
	a.certificates = nil
}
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

`internal/store/tls.go`（完整文件）：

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
	"sort"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func isOldTLSVersion(version string) bool {
	switch version {
	case "SSL 3.0", "TLS 1.0", "TLS 1.1":
		return true
	default:
		return false
	}
}

// TLSReport pairs TLS ClientHello and ServerHello messages per TCP connection and summarizes the handshakes.
func (s *Store) TLSReport(ctx context.Context, captureID int64, limit, offset int) (*model.TLSReport, error) {
	out := &model.TLSReport{Items: []model.TLSSession{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, src_port, dst_port, is_client, sni, version,
			cipher_suites, selected_cipher, alpn, ja3, ja4
		FROM capture_tls_messages WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return out, fmt.Errorf("query TLS messages of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	pending := map[string][]model.TLSMessage{}
	var sessions []model.TLSSession
	uniqueSNI := map[string]struct{}{}
	for rows.Next() {
		var (
			msg              model.TLSMessage
			srcPort, dstPort sql.NullInt64
			isClient         int
			cipherJSON       string
		)
		if err := rows.Scan(&msg.Seq, &msg.TSNs, &msg.SrcIP, &msg.DstIP, &srcPort, &dstPort, &isClient, &msg.SNI,
			&msg.Version, &cipherJSON, &msg.SelectedCipher, &msg.ALPN, &msg.JA3, &msg.JA4); err != nil {
			return out, fmt.Errorf("scan TLS message of capture %d: %w", captureID, err)
		}
		msg.SrcPort, msg.DstPort = portNull(srcPort), portNull(dstPort)
		msg.IsClient = isClient != 0
		if err := json.Unmarshal([]byte(cipherJSON), &msg.CipherSuites); err != nil {
			return out, fmt.Errorf("decode cipher suites of packet %d in capture %d: %w", msg.Seq, captureID, err)
		}
		if msg.CipherSuites == nil {
			msg.CipherSuites = []uint16{}
		}
		key := httpConnectionKey(msg.SrcIP, msg.SrcPort, msg.DstIP, msg.DstPort)
		if msg.IsClient {
			out.Summary.ClientHellos++
			if msg.SNI != "" {
				uniqueSNI[msg.SNI] = struct{}{}
			}
			pending[key] = append(pending[key], msg)
			continue
		}
		out.Summary.ServerHellos++
		queue := pending[key]
		if len(queue) == 0 {
			out.Summary.Orphans++
			sessions = append(sessions, model.TLSSession{
				ClientIP: msg.DstIP, ClientPort: msg.DstPort, ServerIP: msg.SrcIP, ServerPort: msg.SrcPort,
				Version: msg.Version, Cipher: msg.SelectedCipher, ALPN: msg.ALPN,
				ServerSeq: msg.Seq, ServerTS: nanoPtr(msg.TSNs),
			})
			continue
		}
		hello := queue[0]
		pending[key] = queue[1:]
		version := msg.Version
		if version == "" {
			version = hello.Version
		}
		alpn := msg.ALPN
		if alpn == "" {
			alpn = hello.ALPN
		}
		sessions = append(sessions, model.TLSSession{
			ClientIP: hello.SrcIP, ClientPort: hello.SrcPort, ServerIP: hello.DstIP, ServerPort: hello.DstPort,
			SNI: hello.SNI, Version: version, Cipher: msg.SelectedCipher, ALPN: alpn,
			JA3: hello.JA3, JA4: hello.JA4,
			ClientSeq: hello.Seq, ServerSeq: msg.Seq,
			ClientTS: nanoPtr(hello.TSNs), ServerTS: nanoPtr(msg.TSNs), Responded: true,
		})
		out.Summary.Matched++
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query TLS messages of capture %d: %w", captureID, err)
	}
	for _, queue := range pending {
		for _, hello := range queue {
			out.Summary.Incomplete++
			sessions = append(sessions, model.TLSSession{
				ClientIP: hello.SrcIP, ClientPort: hello.SrcPort, ServerIP: hello.DstIP, ServerPort: hello.DstPort,
				SNI: hello.SNI, Version: hello.Version, ALPN: hello.ALPN, JA3: hello.JA3, JA4: hello.JA4,
				ClientSeq: hello.Seq, ClientTS: nanoPtr(hello.TSNs),
			})
		}
	}
	out.Summary.UniqueSNI = int64(len(uniqueSNI))
	for _, session := range sessions {
		if isOldTLSVersion(session.Version) {
			out.Summary.OldVersions++
		}
	}
	sort.Slice(sessions, func(i, j int) bool {
		si, sj := sessions[i].ClientSeq, sessions[j].ClientSeq
		if si == 0 {
			si = sessions[i].ServerSeq
		}
		if sj == 0 {
			sj = sessions[j].ServerSeq
		}
		if si != sj {
			return si < sj
		}
		ci, cj := sessions[i].ClientSeq, sessions[j].ClientSeq
		if ci != cj {
			return ci < cj
		}
		return sessions[i].ServerSeq < sessions[j].ServerSeq
	})
	out.Total = int64(len(sessions))
	start, end := paginate(len(sessions), limit, offset)
	out.Items = append(out.Items, sessions[start:end]...)
	return out, nil
}

// CertificateReport lists the X.509 certificates seen in a capture, ordered by first packet sequence.
func (s *Store) CertificateReport(ctx context.Context, captureID int64, limit, offset int) (*model.CertificateReport, error) {
	out := &model.CertificateReport{Items: []model.Certificate{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT sha256, seq, ts_ns, subject, subject_cn, issuer, issuer_cn, serial,
			not_before_ns, not_after_ns, signature_algorithm, public_key_algorithm, key_bits, self_signed, sans
		FROM capture_certs WHERE capture_id = ? ORDER BY seq, sha256`, captureID)
	if err != nil {
		return out, fmt.Errorf("query certificates of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	var certs []model.Certificate
	for rows.Next() {
		var (
			cert       model.Certificate
			tsNS       int64
			notBefore  int64
			notAfter   int64
			selfSigned int
			sansJSON   string
		)
		if err := rows.Scan(&cert.SHA256, &cert.Seq, &tsNS, &cert.Subject, &cert.SubjectCN, &cert.Issuer, &cert.IssuerCN,
			&cert.Serial, &notBefore, &notAfter, &cert.SignatureAlgorithm, &cert.PublicKeyAlgorithm, &cert.KeyBits,
			&selfSigned, &sansJSON); err != nil {
			return out, fmt.Errorf("scan certificate of capture %d: %w", captureID, err)
		}
		if tsNS > 0 {
			cert.Timestamp = model.NewNanoTime(time.Unix(0, tsNS).UTC())
		}
		if notBefore > 0 {
			cert.NotBefore = model.NewNanoTime(time.Unix(0, notBefore).UTC())
		}
		if notAfter > 0 {
			cert.NotAfter = model.NewNanoTime(time.Unix(0, notAfter).UTC())
		}
		cert.SelfSigned = selfSigned != 0
		if err := json.Unmarshal([]byte(sansJSON), &cert.SANs); err != nil {
			return out, fmt.Errorf("decode SANs of certificate %q in capture %d: %w", cert.SHA256, captureID, err)
		}
		if cert.SANs == nil {
			cert.SANs = []string{}
		}
		if cert.SelfSigned {
			out.SelfSigned++
		}
		certs = append(certs, cert)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query certificates of capture %d: %w", captureID, err)
	}
	out.Total = int64(len(certs))
	start, end := paginate(len(certs), limit, offset)
	out.Items = append(out.Items, certs[start:end]...)
	return out, nil
}

// CertificateDER returns the raw DER bytes of one certificate stored for a capture.
func (s *Store) CertificateDER(ctx context.Context, captureID int64, sha256 string) ([]byte, error) {
	if err := s.captureExists(ctx, captureID); err != nil {
		return nil, err
	}
	var der []byte
	err := s.db.QueryRowContext(ctx, `SELECT der FROM capture_certs WHERE capture_id = ? AND sha256 = ?`,
		captureID, strings.ToLower(strings.TrimSpace(sha256))).Scan(&der)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query certificate %q of capture %d: %w", sha256, captureID, err)
	}
	return der, nil
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `go test ./...`

Expected: PASS（Go 顶层 `--- PASS` 269 行）

- [ ] **Step 5: 提交**

```bash
git add internal/analyze/analyze.go internal/analyze/app_test.go internal/store/facts.go internal/store/tls.go internal/store/tls_test.go
git commit -m "feat: store TLS reports and certificate digests"
```

---

### Task 5: TLS 与证书 HTTP API

**Files:**
- Modify: `internal/api/api.go`
- Modify: `internal/api/app.go`
- Modify: `internal/api/app_test.go`
- Create: `internal/ingest/tls_e2e_test.go`

**Interfaces:**
- Consumes: Task 4 的 `Store.TLSReport`/`CertificateReport`/`CertificateDER` 与 `model` 报表类型；既有 API 路由、`pathID`/`queryInt`/`storeError`/405 方法表约定。
- Produces: `GET /api/v1/captures/{id}/app/tls`、`GET .../app/certs`、`GET .../app/certs/{sha}/download`（64 位十六进制校验、DER 附件响应头）；相应 405 方法表；真实上传→worker→报表/下载端到端测试。

暴露 TLS/证书查询与下载 API：沿用分页与错误契约新增三个 GET 路由，证书下载返回原始 DER 并强制附件与安全响应头；补真实上传解析链路的端到端验证。

- [ ] **Step 1: 写失败测试**

API 测试覆盖 TLS 报表/证书报表 JSON、分页/offset 越界、错误参数 400、缺失捕获 404、现状/方法 405 `Allow: GET`、证书下载（内容、Content-Type、文件名、nosniff、大小写摘要、坏/缺失摘要 404/400）；ingest e2e 测试走上传 2 帧 TLS pcap 验证配对会话、证书报告、DER 下载与包列。RED 时路由未注册/响应字段缺失导致断言失败。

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
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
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
		TLSMessages: []model.TLSMessage{
			{Seq: 1, TSNs: at(0), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(40000), DstPort: port(443), IsClient: true,
				SNI: "example.com", Version: "TLS 1.3", CipherSuites: []uint16{0x1301, 0x1302}, ALPN: "h2", JA3: "ja3-test", JA4: "ja4-test"},
			{Seq: 2, TSNs: at(time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.1", SrcPort: port(443), DstPort: port(40000),
				Version: "TLS 1.3", SelectedCipher: "0x1302", ALPN: "h2"},
		},
		Certificates: []model.Certificate{{
			SHA256: strings.Repeat("a", 64), Seq: 2, Timestamp: model.NewNanoTime(ts), Subject: "CN=example.com", SubjectCN: "example.com",
			Issuer: "CN=example.com", IssuerCN: "example.com", Serial: "2A", NotBefore: model.NewNanoTime(ts), NotAfter: model.NewNanoTime(ts.Add(24 * time.Hour)),
			SignatureAlgorithm: "ECDSA-SHA256", PublicKeyAlgorithm: "ECDSA", KeyBits: 256, SelfSigned: true,
			SANs: []string{"example.com"}, DER: []byte{0x30, 0x03, 1, 2, 3},
		}},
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

func TestAppTLSAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedAppAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/app/"
	sha := strings.Repeat("a", 64)

	var tlsReport model.TLSReport
	res := call(t, h, http.MethodGet, base+"tls")
	if res.status != http.StatusOK {
		t.Fatalf("TLS report = %d %s", res.status, res.body)
	}
	decode(t, res, &tlsReport)
	if tlsReport.Total != 1 || len(tlsReport.Items) != 1 || tlsReport.Summary.ClientHellos != 1 || tlsReport.Summary.ServerHellos != 1 ||
		tlsReport.Summary.Matched != 1 || tlsReport.Summary.UniqueSNI != 1 || tlsReport.Items[0].SNI != "example.com" ||
		tlsReport.Items[0].Version != "TLS 1.3" || tlsReport.Items[0].Cipher != "0x1302" || tlsReport.Items[0].ALPN != "h2" ||
		tlsReport.Items[0].JA3 != "ja3-test" || tlsReport.Items[0].JA4 != "ja4-test" || !tlsReport.Items[0].Responded {
		t.Errorf("TLS report = %+v", tlsReport)
	}
	var emptyTLS model.TLSReport
	res = call(t, h, http.MethodGet, base+"tls?limit=1&offset=5")
	if res.status != http.StatusOK {
		t.Fatalf("offset TLS report = %d %s", res.status, res.body)
	}
	decode(t, res, &emptyTLS)
	if emptyTLS.Total != 1 || len(emptyTLS.Items) != 0 || emptyTLS.Items == nil {
		t.Errorf("offset TLS report = %+v", emptyTLS)
	}

	var certReport model.CertificateReport
	res = call(t, h, http.MethodGet, base+"certs")
	if res.status != http.StatusOK {
		t.Fatalf("certificate report = %d %s", res.status, res.body)
	}
	decode(t, res, &certReport)
	if certReport.Total != 1 || certReport.SelfSigned != 1 || len(certReport.Items) != 1 || certReport.Items[0].SHA256 != sha ||
		certReport.Items[0].SubjectCN != "example.com" || !certReport.Items[0].SelfSigned {
		t.Errorf("certificate report = %+v", certReport)
	}
	if _, ok := res.body["items"]; !ok {
		t.Errorf("certificate report body = %v", res.body)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, base+"certs/"+sha+"/download", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("certificate download = %d %s", rec.Code, rec.Body.String())
	}
	if !bytes.Equal(rec.Body.Bytes(), []byte{0x30, 0x03, 1, 2, 3}) {
		t.Errorf("certificate download body = %v", rec.Body.Bytes())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/pkix-cert" {
		t.Errorf("certificate download Content-Type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="capture-`+id(c.ID)+`-cert-`+sha+`.der"` {
		t.Errorf("certificate download Content-Disposition = %q", cd)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("certificate download lacks nosniff")
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, base+"certs/"+strings.ToUpper(sha)+"/download", nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), []byte{0x30, 0x03, 1, 2, 3}) {
		t.Errorf("uppercase digest download = %d %v", rec.Code, rec.Body.Bytes())
	}

	for _, target := range []string{
		base + "tls?limit=0", base + "tls?limit=1001", base + "tls?offset=-1",
		base + "certs?limit=0", base + "certs?limit=1001", base + "certs?offset=-1",
	} {
		wantError(t, call(t, h, http.MethodGet, target), http.StatusBadRequest, "bad_request")
	}
	for _, path := range []string{"tls", "certs"} {
		wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/app/"+path), http.StatusNotFound, "not_found")
		wantError(t, call(t, h, http.MethodPost, base+path), http.StatusMethodNotAllowed, "method_not_allowed")
		res := call(t, h, http.MethodDelete, base+path)
		if allow := res.header.Get("Allow"); allow != "GET" {
			t.Errorf("DELETE %s Allow = %q, want GET", path, allow)
		}
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/abc/app/tls"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"certs/short/download"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"certs/"+strings.Repeat("b", 64)+"/download"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/app/certs/"+sha+"/download"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodPost, base+"certs/"+sha+"/download"), http.StatusMethodNotAllowed, "method_not_allowed")
}
```

`internal/ingest/tls_e2e_test.go`（完整文件）：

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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func tlsE2ERecord(handshakes ...[]byte) []byte {
	var payload []byte
	for _, h := range handshakes {
		payload = append(payload, h...)
	}
	return append([]byte{0x16, 0x03, 0x03, byte(len(payload) >> 8), byte(len(payload))}, payload...)
}

func tlsE2EHandshake(typ byte, body []byte) []byte {
	out := []byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(out, body...)
}

func tlsE2EClientHello() []byte {
	name := []byte("example.com")
	sniData := []byte{byte((len(name) + 3) >> 8), byte(len(name) + 3), 0, 0, byte(len(name))}
	sniData = append(sniData, name...)
	ext := []byte{0, 0, byte(len(sniData) >> 8), byte(len(sniData))}
	ext = append(ext, sniData...)
	ext = append(ext, 0, 43, 0, 5, 4, 0x03, 0x04, 0x03, 0x03)
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	return tlsE2ERecord(tlsE2EHandshake(1, body))
}

func tlsE2EServerHello() []byte {
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00, 0x13, 0x02, 0x00)
	ext := []byte{0, 43, 0, 2, 0x03, 0x04}
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	return tlsE2EHandshake(2, body)
}

func tlsE2ECertificate(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		DNSNames:     []string{"example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	list := append([]byte{byte(len(der) >> 16), byte(len(der) >> 8), byte(len(der))}, der...)
	body := append([]byte{byte(len(list) >> 16), byte(len(list) >> 8), byte(len(list))}, list...)
	return tlsE2EHandshake(11, body), der
}

func TestE2ETLSReportAndCertificateDownload(t *testing.T) {
	e := newEnv(t)
	svc := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	srv := e.serve(t, svc)
	e.run(t, svc)

	tcp := func(sport, dport uint16) *layers.TCP {
		v := testpackets.TCP(sport, dport)
		v.PSH, v.ACK = true, true
		return v
	}
	certHandshake, der := tlsE2ECertificate(t)
	serverPayload := tlsE2ERecord(tlsE2EServerHello(), certHandshake)
	frames := [][]byte{
		testpackets.Build(
			testpackets.Ethernet(layers.EthernetTypeIPv4),
			testpackets.IPv4(layers.IPProtocolTCP),
			tcp(40000, 443),
			gopacket.Payload(tlsE2EClientHello()),
		),
		testpackets.Build(
			testpackets.Ethernet(layers.EthernetTypeIPv4),
			reversedIPv4(layers.IPProtocolTCP),
			tcp(443, 40000),
			gopacket.Payload(serverPayload),
		),
	}
	c := e.upload(t, srv, "tls.pcap", buildPcap(t, frames), "")
	e.waitStatus(t, srv, c.ID, model.StatusCompleted)

	base := "/api/v1/captures/" + strconv.FormatInt(c.ID, 10)
	var tlsReport model.TLSReport
	if code := getJSON(t, srv, http.MethodGet, base+"/app/tls", &tlsReport); code != http.StatusOK {
		t.Fatalf("GET app/tls = %d, want 200", code)
	}
	if tlsReport.Total != 1 || len(tlsReport.Items) != 1 || tlsReport.Summary.Matched != 1 ||
		tlsReport.Summary.ClientHellos != 1 || tlsReport.Summary.ServerHellos != 1 || tlsReport.Summary.UniqueSNI != 1 {
		t.Fatalf("TLS report = %+v, want 1 matched session", tlsReport)
	}
	session := tlsReport.Items[0]
	if !session.Responded || session.ClientIP != testpackets.SrcIP || session.ServerIP != testpackets.DstIP ||
		session.ClientPort == nil || *session.ClientPort != 40000 || session.ServerPort == nil || *session.ServerPort != 443 ||
		session.SNI != "example.com" || session.Version != "TLS 1.3" || session.Cipher != "0x1302" ||
		session.JA3 == "" || session.JA4 == "" || session.ClientSeq != 1 || session.ServerSeq != 2 {
		t.Errorf("TLS session = %+v", session)
	}

	var certReport model.CertificateReport
	if code := getJSON(t, srv, http.MethodGet, base+"/app/certs", &certReport); code != http.StatusOK {
		t.Fatalf("GET app/certs = %d, want 200", code)
	}
	sum := sha256.Sum256(der)
	digest := hex.EncodeToString(sum[:])
	if certReport.Total != 1 || certReport.SelfSigned != 1 || len(certReport.Items) != 1 ||
		certReport.Items[0].SHA256 != digest || certReport.Items[0].SubjectCN != "example.com" || certReport.Items[0].Seq != 2 {
		t.Fatalf("certificate report = %+v, want example.com certificate %s", certReport, digest)
	}
	resp, err := http.Get(srv.URL + base + "/app/certs/" + strings.ToUpper(digest) + "/download")
	if err != nil {
		t.Fatal(err)
	}
	gotDER, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || !bytes.Equal(gotDER, der) {
		t.Fatalf("certificate download = %d, %d bytes; want 200 and %d bytes", resp.StatusCode, len(gotDER), len(der))
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/pkix-cert" {
		t.Errorf("certificate download Content-Type = %q", ct)
	}

	page, err := e.st.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 2 {
		t.Fatalf("ListPackets = %+v, %v", page, err)
	}
	if page.Items[0].TLSSNI != "example.com" || page.Items[0].TLSVersion != "TLS 1.3" ||
		page.Items[1].TLSSNI != "" || page.Items[1].TLSVersion != "TLS 1.3" {
		t.Errorf("TLS packet columns = %+v / %+v", page.Items[0], page.Items[1])
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/api ./internal/ingest`

Expected: FAIL（新 API 路由返回 404，证书下载不可用）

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
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/sre-zone/acapa/internal/store"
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

func (a *API) appTLS(w http.ResponseWriter, r *http.Request) {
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
	report, err := a.store.TLSReport(r.Context(), captureID, limit, offset)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (a *API) appCerts(w http.ResponseWriter, r *http.Request) {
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
	report, err := a.store.CertificateReport(r.Context(), captureID, limit, offset)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func (a *API) appCertDownload(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	sha := r.PathValue("sha")
	if !isSHA256Hex(sha) {
		writeError(w, r, badRequest("invalid sha %q: want 64 hex characters", sha))
		return
	}
	der, err := a.store.CertificateDER(r.Context(), captureID, sha)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, &Error{Status: http.StatusNotFound, Code: "not_found",
				Message: fmt.Sprintf("certificate %s not found in capture %d", strings.ToLower(sha), captureID)})
			return
		}
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	filename := "capture-" + strconv.FormatInt(captureID, 10) + "-cert-" + strings.ToLower(sha) + ".der"
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/pkix-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(der)
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `go test ./...`

Expected: PASS（Go 顶层 `--- PASS` 271 行）

- [ ] **Step 5: 提交**

```bash
git add internal/api/api.go internal/api/app.go internal/api/app_test.go internal/ingest/tls_e2e_test.go
git commit -m "feat: expose TLS and certificate API"
```

---

### Task 6: 前端 TLS 类型、API 客户端与过滤表达式

**Files:**
- Modify: `web/src/api/types.ts`
- Modify: `web/src/api/app.ts`
- Modify: `web/src/lib/app.ts`
- Modify: `web/src/lib/app.test.ts`

**Interfaces:**
- Consumes: Task 5 的 API JSON 契约（TLSReport/CertificateReport/证书下载路径）；既有 `apiGet`/`pageQuery`/`quoteFilterValue` 与前端类型风格。
- Produces: `TLSSession/TLSSummary/TLSReport/Certificate/CertificateReport` 类型；`getTLSReport`/`getCertificateReport`/`certificateDownloadURL`；`tlsSessionFilter(tx)` 及单元测试。

先落前端数据契约与辅助函数：增加 TLS/证书类型、API 客户端函数、证书下载地址构造与 TLS 会话下钻过滤器，并用 Vitest 固定表达式行为。

- [ ] **Step 1: 写失败测试**

Vitest 测试覆盖 TLS 端点过滤表达式（两端 IP、去重 TCP 端口、追加 `tls`、空端口/空端点降级）。RED 时 `tlsSessionFilter` 未导出导致测试文件失败。

`web/src/lib/app.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import type { DNSTransaction, HTTPTransaction, TLSSession } from '../api/types';
import { dnsTransactionFilter, httpTransactionFilter, quoteFilterValue, tlsSessionFilter } from './app';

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

describe('TLS session filter expressions', () => {
  const session: TLSSession = {
    client_ip: '10.0.0.1',
    client_port: 40000,
    server_ip: '93.184.216.34',
    server_port: 443,
    sni: 'example.com',
    version: 'TLS 1.3',
    cipher: '0x1302',
    alpn: 'h2',
    ja3: 'ja3-test',
    ja4: 'ja4-test',
    client_seq: 1,
    server_seq: 2,
    client_ts: '2026-07-29T11:58:42Z',
    server_ts: '2026-07-29T11:58:43Z',
    responded: true,
  };

  it('builds TLS packet filters with unique TCP ports', () => {
    expect(tlsSessionFilter(session)).toBe(
      'ip.addr==10.0.0.1 && ip.addr==93.184.216.34 && tcp.port==40000 && tcp.port==443 && tls',
    );
    expect(tlsSessionFilter({ ...session, client_port: 443, server_port: 443 })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==93.184.216.34 && tcp.port==443 && tls',
    );
    expect(tlsSessionFilter({ ...session, client_port: null, server_port: null })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==93.184.216.34 && tls',
    );
    expect(tlsSessionFilter({ ...session, client_ip: '', server_ip: '', client_port: null, server_port: null })).toBe('tls');
  });
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm test`

Expected: FAIL（`tlsSessionFilter` 未从 `../../lib/app` 导出，测试套件失败）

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
```

`web/src/api/app.ts`（完整文件）：

```ts
import { apiGet } from './client';
import type { CertificateReport, DNSReport, HTTPReport, TLSReport } from './types';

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

export function getTLSReport(captureId: number, options: AppPageOptions = {}): Promise<TLSReport> {
  return apiGet<TLSReport>(`/api/v1/captures/${captureId}/app/tls?${pageQuery(options)}`);
}

export function getCertificateReport(captureId: number, options: AppPageOptions = {}): Promise<CertificateReport> {
  return apiGet<CertificateReport>(`/api/v1/captures/${captureId}/app/certs?${pageQuery(options)}`);
}

export function certificateDownloadURL(captureId: number, sha256: string): string {
  return `/api/v1/captures/${captureId}/app/certs/${encodeURIComponent(sha256)}/download`;
}
```

`web/src/lib/app.ts`（完整文件）：

```ts
import type { DNSTransaction, HTTPTransaction, TLSSession } from '../api/types';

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

export function tlsSessionFilter(tx: TLSSession): string {
  const parts: string[] = [];
  if (tx.client_ip && tx.server_ip) {
    parts.push(`ip.addr==${tx.client_ip}`, `ip.addr==${tx.server_ip}`);
  }
  const ports = new Set<number>();
  if (tx.client_port !== null) ports.add(tx.client_port);
  if (tx.server_port !== null) ports.add(tx.server_port);
  for (const port of ports) parts.push(`tcp.port==${port}`);
  if (parts.length > 0) parts.push('tls');
  return parts.length > 0 ? parts.join(' && ') : 'tls';
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build`

Expected: PASS（TypeScript 无错误；Vitest 13 个文件 61 个测试；构建成功）

- [ ] **Step 5: 提交**

```bash
git add web/src/api/types.ts web/src/api/app.ts web/src/lib/app.ts web/src/lib/app.test.ts
git commit -m "feat: add TLS web types and filter helper"
```

---

### Task 7: TLS/证书页面、侧栏入口与 Playwright 验收

**Files:**
- Create: `web/src/pages/workspace/AppTLS/index.tsx`
- Modify: `web/src/pages/workspace/index.tsx`
- Modify: `web/src/App.tsx`
- Modify: `web/e2e/fixtures.ts`
- Modify: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: Task 6 的类型/API/`tlsSessionFilter`/`certificateDownloadURL`；既有工作区侧栏与路由；既有 Playwright 夹具构造与验收流程（需先 `pnpm build` 让嵌入前端生效）。
- Produces: “TLS / 证书”页面（TLS 会话卡片 + 证书卡片、KPI、服务端分页、下钻过滤器、DER 下载）；侧栏/路由入口；2 帧 TLS 夹具与第二个 Playwright 验收用例。

实现 TLS/证书前端页面并接入工作区导航：展示握手会话与证书元数据，支持点击会话行下钻数据包和下载证书 DER；补充独立 TLS 夹具的浏览器验收。

- [ ] **Step 1: 写失败测试**

Playwright 新增独立用例上传 2 帧 TLS pcap（ClientHello SNI `example.com`、ServerHello `0x1302` + 自签 ECDSA 证书），断言侧栏入口、KPI、会话/证书表格字段、DER 下载文件名与大小、会话行点击后过滤出 2 包；既有验收用例保留。RED 时页面/侧栏尚未实现，新用例找不到 `TLS / 证书` 入口而失败。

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
```

`web/e2e/acceptance.spec.ts`（完整文件）：

```ts
import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { buildDemoPcap, buildTLSPcap } from './fixtures';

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
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && npx tsc --noEmit && pnpm exec playwright test --grep "TLS analysis" --timeout 5000`

Expected: FAIL（`TLS / 证书` 侧栏入口不存在，定位超时失败）

- [ ] **Step 3: 写实现**

实现对应生产文件（完整文件如下），保持既有代码风格与许可头。

`web/src/pages/workspace/AppTLS/index.tsx`（完整文件）：

```tsx
import { useState } from 'react';
import { Alert, Card, Empty, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { certificateDownloadURL, getCertificateReport, getTLSReport } from '../../../api/app';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, Certificate, TLSSession } from '../../../api/types';
import { tlsSessionFilter } from '../../../lib/app';
import { formatCount } from '../../../lib/format';
import { formatLocalDateTime } from '../../../lib/time';

function endpoint(ip: string, port: number | null): string {
  if (!ip) return '—';
  return port === null ? ip : `${ip}:${port}`;
}

function sessionState(tx: TLSSession) {
  if (tx.responded) return <Tag color="success">匹配</Tag>;
  if (tx.client_seq > 0) return <Tag color="warning">未完成</Tag>;
  return <Tag color="magenta">孤立响应</Tag>;
}

function shortDigest(sha: string): string {
  return sha.length > 16 ? `${sha.slice(0, 16)}…` : sha;
}

export default function AppTLS() {
  const capture = useOutletContext<Capture>();
  const navigate = useNavigate();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const [certPage, setCertPage] = useState(1);
  const [certPageSize, setCertPageSize] = useState(50);
  const polling = isActiveStatus(capture.status) ? 1000 : false;
  const tlsQuery = useQuery({
    queryKey: ['app', 'tls', capture.id, page, pageSize],
    queryFn: () => getTLSReport(capture.id, { limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: polling,
  });
  const certQuery = useQuery({
    queryKey: ['app', 'certs', capture.id, certPage, certPageSize],
    queryFn: () => getCertificateReport(capture.id, { limit: certPageSize, offset: (certPage - 1) * certPageSize }),
    refetchInterval: polling,
  });

  const sessionColumns: TableProps<TLSSession>['columns'] = [
    {
      title: '序号',
      key: 'seq',
      width: 80,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.client_seq || tx.server_seq}</span>,
    },
    { title: '客户端', key: 'client', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.client_ip, tx.client_port)}</span> },
    { title: '服务器', key: 'server', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.server_ip, tx.server_port)}</span> },
    { title: 'SNI', key: 'sni', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{tx.sni || '—'}</span> },
    { title: '版本', key: 'version', width: 90, render: (_, tx) => <span className="mono">{tx.version || '—'}</span> },
    { title: '密码套件', key: 'cipher', width: 100, render: (_, tx) => <span className="mono">{tx.cipher || '—'}</span> },
    { title: 'ALPN', key: 'alpn', width: 90, render: (_, tx) => <span className="mono">{tx.alpn || '—'}</span> },
    { title: 'JA3', key: 'ja3', width: 130, ellipsis: true, render: (_, tx) => <span className="mono" title={tx.ja3}>{tx.ja3 || '—'}</span> },
    { title: 'JA4', key: 'ja4', ellipsis: true, render: (_, tx) => <span className="mono" title={tx.ja4}>{tx.ja4 || '—'}</span> },
    { title: '结果', key: 'state', width: 90, render: (_, tx) => sessionState(tx) },
  ];

  const certColumns: TableProps<Certificate>['columns'] = [
    { title: '序号', key: 'seq', width: 70, align: 'right', render: (_, cert) => <span className="mono">{cert.seq}</span> },
    {
      title: 'Subject',
      key: 'subject',
      width: 180,
      ellipsis: true,
      render: (_, cert) => <span className="mono" title={cert.subject}>{cert.subject_cn || cert.subject || '—'}</span>,
    },
    {
      title: 'Issuer',
      key: 'issuer',
      width: 150,
      ellipsis: true,
      render: (_, cert) => <span className="mono" title={cert.issuer}>{cert.issuer_cn || cert.issuer || '—'}</span>,
    },
    { title: '序列号', key: 'serial', width: 100, ellipsis: true, render: (_, cert) => <span className="mono">{cert.serial || '—'}</span> },
    {
      title: '有效期',
      key: 'validity',
      width: 155,
      render: (_, cert) => (
        <span className="mono" title={`${cert.not_before ?? ''} ~ ${cert.not_after ?? ''}`}>
          {cert.not_before ? formatLocalDateTime(cert.not_before).slice(0, 10) : '—'} ~ {cert.not_after ? formatLocalDateTime(cert.not_after).slice(0, 10) : '—'}
        </span>
      ),
    },
    { title: '签名算法', key: 'sig', width: 120, render: (_, cert) => <span className="mono">{cert.signature_algorithm || '—'}</span> },
    {
      title: '公钥',
      key: 'key',
      width: 120,
      render: (_, cert) => (
        <span className="mono">
          {cert.public_key_algorithm ? `${cert.public_key_algorithm}${cert.key_bits ? ` ${cert.key_bits}` : ''}` : '—'}
        </span>
      ),
    },
    { title: 'SAN', key: 'san', ellipsis: true, render: (_, cert) => <span className="mono">{cert.sans.length > 0 ? cert.sans.join(', ') : '—'}</span> },
    { title: '自签', key: 'self', width: 70, render: (_, cert) => (cert.self_signed ? <Tag color="warning">自签</Tag> : '—') },
    {
      title: 'SHA-256',
      key: 'sha',
      width: 170,
      render: (_, cert) => <span className="mono" title={cert.sha256}>{shortDigest(cert.sha256)}</span>,
    },
    {
      title: '操作',
      key: 'download',
      width: 80,
      render: (_, cert) => (
        <a href={certificateDownloadURL(capture.id, cert.sha256)} download>
          下载
        </a>
      ),
    },
  ];

  let tlsBody;
  if (tlsQuery.isPending && !tlsQuery.data) {
    tlsBody = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (tlsQuery.isError && !tlsQuery.data) {
    tlsBody = <Alert type="error" showIcon message="加载 TLS 分析失败" description={errorMessage(tlsQuery.error)} />;
  } else if (!tlsQuery.data || tlsQuery.data.total === 0) {
    tlsBody = (
      <>
        {tlsQuery.isError && tlsQuery.data && (
          <Alert type="error" showIcon message="加载 TLS 分析失败" description={errorMessage(tlsQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Empty description="暂无 TLS 会话数据" />
      </>
    );
  } else {
    const summary = tlsQuery.data.summary;
    tlsBody = (
      <>
        {tlsQuery.isError && (
          <Alert type="error" showIcon message="加载 TLS 分析失败" description={errorMessage(tlsQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">ClientHello</div><div className="kpi-value mono">{formatCount(summary.client_hellos)}</div></div>
          <div className="kpi-card"><div className="kpi-label">ServerHello</div><div className="kpi-value mono">{formatCount(summary.server_hellos)}</div></div>
          <div className="kpi-card"><div className="kpi-label">匹配握手</div><div className="kpi-value mono">{formatCount(summary.matched)}</div></div>
          <div className="kpi-card"><div className="kpi-label">未完成</div><div className="kpi-value mono">{formatCount(summary.incomplete)}</div></div>
          <div className="kpi-card"><div className="kpi-label">孤立响应</div><div className="kpi-value mono">{formatCount(summary.orphans)}</div></div>
          <div className="kpi-card"><div className="kpi-label">唯一 SNI</div><div className="kpi-value mono">{formatCount(summary.unique_sni)}</div></div>
          <div className="kpi-card"><div className="kpi-label">旧版本握手</div><div className="kpi-value mono">{formatCount(summary.old_versions)}</div></div>
          <div className="kpi-card"><div className="kpi-label">证书总数</div><div className="kpi-value mono">{formatCount(certQuery.data?.total ?? 0)}</div></div>
          <div className="kpi-card"><div className="kpi-label">自签证书</div><div className="kpi-value mono">{formatCount(certQuery.data?.self_signed ?? 0)}</div></div>
        </div>
        <Table<TLSSession>
          rowKey={(tx) => `${tx.client_ip}-${tx.client_port}-${tx.client_seq}-${tx.server_seq}`}
          size="small"
          className="packet-table"
          columns={sessionColumns}
          dataSource={tlsQuery.data.items}
          loading={tlsQuery.isFetching}
          onRow={(tx) => ({
            onClick: () =>
              navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: tlsSessionFilter(tx) }).toString()}`),
            style: { cursor: 'pointer' },
          })}
          pagination={{
            current: page,
            pageSize,
            total: tlsQuery.data.total,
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
          scroll={{ x: 1300 }}
        />
      </>
    );
  }

  let certBody;
  if (certQuery.isPending && !certQuery.data) {
    certBody = (
      <div style={{ textAlign: 'center', padding: 32 }}>
        <Spin />
      </div>
    );
  } else if (certQuery.isError && !certQuery.data) {
    certBody = <Alert type="error" showIcon message="加载证书失败" description={errorMessage(certQuery.error)} />;
  } else if (!certQuery.data || certQuery.data.total === 0) {
    certBody = (
      <>
        {certQuery.isError && certQuery.data && (
          <Alert type="error" showIcon message="加载证书失败" description={errorMessage(certQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Empty description="暂无证书数据" />
      </>
    );
  } else {
    certBody = (
      <>
        {certQuery.isError && (
          <Alert type="error" showIcon message="加载证书失败" description={errorMessage(certQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Table<Certificate>
          rowKey={(cert) => cert.sha256}
          size="small"
          className="packet-table"
          columns={certColumns}
          dataSource={certQuery.data.items}
          loading={certQuery.isFetching}
          pagination={{
            current: certPage,
            pageSize: certPageSize,
            total: certQuery.data.total,
            showSizeChanger: true,
            pageSizeOptions: ['50', '100', '200'],
            showTotal: (total) => `共 ${formatCount(total)} 张`,
            onChange: (nextPage, nextSize) => {
              if (nextSize !== certPageSize) {
                setCertPage(1);
                setCertPageSize(nextSize);
              } else {
                setCertPage(nextPage);
              }
            },
          }}
          scroll={{ x: 1500 }}
        />
      </>
    );
  }

  return (
    <div>
      <Card title="TLS 分析" extra={<span className="page-subtitle">ClientHello/ServerHello 按 TCP 连接配对；点击行查看相关数据包</span>}>
        {tlsBody}
      </Card>
      <Card title="证书" style={{ marginTop: 16 }} extra={<span className="page-subtitle">解析 TLS Certificate 消息中的 X.509 证书；点击下载获取 DER 文件</span>}>
        {certBody}
      </Card>
    </div>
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
import AppDNS from './pages/workspace/AppDNS';
import AppHTTP from './pages/workspace/AppHTTP';
import AppTLS from './pages/workspace/AppTLS';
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
                <Route path="app/tls" element={<AppTLS />} />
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

Expected: PASS（TypeScript 无错误；Vitest 13 文件 61 测试；构建成功；Playwright 2 个验收通过，约 15 秒）

- [ ] **Step 5: 提交**

```bash
git add web/src/pages/workspace/AppTLS/index.tsx web/src/pages/workspace/index.tsx web/src/App.tsx web/e2e/fixtures.ts web/e2e/acceptance.spec.ts
git commit -m "feat: add TLS and certificate page"
```

---


## 执行后修订（2026-12-16）

按 Subagent-driven 方式在 worktree `app-tls-certs` 执行 7 个任务并 fast-forward 合并到本地 `main`。实现提交为 `350a99a`（Task 1）、`2f55b75` + `5854ce2`（Task 2 与解析边界修复）、`3c667e5`（Task 3）、`085276e`（Task 4）、`b986013`（Task 5）、`3650ae4` + `6fe3f23`（Task 6 与类型修复）、`9a99d5d`（Task 7）、`9b4be2f`（终审收尾修复）。整分支终审结论 **Ready to merge**（无 Critical/Important，4 项 Minor），收尾修复后定向复审 Approved / Ready to merge。合并后 `main` 代码提交为 `9b4be2f`。

### 最终验证（合并后 main，`9b4be2f`）

- Go：`gofmt -l internal cmd` 无输出，`go vet ./...` 无输出，`go test -count=1 ./...` 全通过，顶层 `--- PASS` 273 行（起点 261；比计划验证记录的 271 多 2 行，来自 Task 2 修复新增的 `TestJA4IgnoresGREASEOnlySignatureAlgorithms` 与 `TestParseCertificatesRobustness`）；`go.mod`、`go.sum`、`web/pnpm-lock.yaml` 未变化。
- 前端：`npx tsc --noEmit` 通过；`pnpm test` 13 个文件 61 个测试通过；`pnpm build` 成功；`pnpm e2e` 2 个 Playwright 验收通过（约 14.4 秒）。
- 任务评审：Task 1–7 均 Spec/Quality Approved（Task 2 与 Task 6 经一轮修复后定向复审 Approved）；最终整分支终审与收尾补丁复审均通过。

### 裁决与修复记录

1. **Task 2 解析边界 Minor（已修复 `5854ce2`）**：初审指出三处与 spec §17.5.2 的细微偏差——仅含 GREASE 的 `signature_algorithms` 仍追加 `_`；证书条数上限只统计成功解析而非检查条目；零长度证书条目中断后续证书解析。裁定立即修复：先过滤 GREASE 算法，仅剩余非 GREASE 算法非空时追加 `_` 与算法串；证书列表跳过零长度条目继续解析；并补 JA4 与证书健壮性测试。后续终审指出“按检查条目计数”会让 32 个零长度坏条目挡掉后续有效证书，最终收尾 `9b4be2f` 改为按成功解析证书数上限 32（每次迭代仍消费 3 字节长度，输入长度保证终止）并补 32 个零长度条目后有效证书用例。
2. **Task 6 类型缺口 Important（已修复 `6fe3f23`）**：计划 Task 6 的文件块意外遗漏了 `web/src/api/types.ts` 中 `Packet` 的 `tls_sni`/`tls_version` 两字段，评审对照 spec §17.5.1/§17.5.5 与后端 JSON 发现。裁定以后端/spec 为准补齐两字段，tsc/vitest/build 复验通过并定向复审 Approved。
3. **收尾修复 `9b4be2f`**：除上述证书上限语义外，补充 API 对 64 位非十六进制下载摘要返回 400 `bad_request` 的断言。
4. **终审 Minor 未改项裁定**：
   - Worktree 的 `web/node_modules` 符号链接未被 `.gitignore` 的 `/web/node_modules/`（仅匹配目录）忽略：在合并前删除链接并确认未提交；不修改 `.gitignore`，正常主仓库目录仍被忽略。
   - `TLSReport.total == 0` 时 TLS 分析卡片显示空状态、隐藏证书总数/自签证书 KPI，而证书卡片仍列出证书（证书-only 段场景）：接受为与 DNS/HTTP 页面一致的空状态行为，证书数据仍可见；后续如需可在证书卡片单独加 KPI，记录为扩展项。
   - `tls.handshake.version` 别名与 `tls.sni`/`tls.version` 运行时查询过滤仅有编译级单测：接受，共享映射与参数化 SQL 路径已由既有过滤器测试覆盖。
5. **既有 Minor 备注接受**：`CertificateDER` 直接比较 `sql.ErrNoRows`（`database/sql` 返回该哨兵值，行为正确）；合成证书若 `DER` 为 nil 会因 `der BLOB NOT NULL` 插入失败（真实解析器始终设置 DER）；Task 1 时 `batch_facts_test` 的 TLS 消息/证书清空与级联断言因尚未写入而空泛，Task 4 接入 `insertFacts` 后已实际覆盖。
6. **明确阶段限制（spec §17.5.5）**：仅解析单个 TCP 载荷段内的 TLS 记录与握手消息，不做跨段重组、加密应用数据解密或 TLS 1.3 加密握手消息/证书解析；同一捕获证书冲突保留首次、最多保留 32 张成功解析证书；旧捕获不自动重解析；JA3/JA4 排除 GREASE 且 JA4 另排除 padding，签名算法后缀只含非 GREASE 算法；TLS 报表查询时按连接键 FIFO 全量扫描配对，活动捕获 1 Hz 轮询重复配对，性能优化留待后续。

### 阶段 3b-2 交接

阶段 3b-1 已交付迁移 005、TLS 握手/证书单包解析、包列 `tls_sni`/`tls_version` 与过滤器字段（含 Wireshark 别名）、TLS 会话 FIFO 报表/证书报表/DER 下载 API、前端“TLS / 证书”页面与独立 TLS 夹具验收。阶段 3b-2（第 12 份计划）继续：HTTP 明文凭据/令牌（Basic/Bearer/Cookie/Set-Cookie/表单）与 FTP USER/PASS 提取、HTTP 响应体文件提取（SHA-256、魔数/Content-Type、下载）及对应页面；之后进入阶段 4 流重组/Follow Stream 与主机取证页。清理：worktree、分支、SDD 工作区与 `/tmp/acapa-plan11` 将删除；本计划与 spec 同步提交到仓库。
