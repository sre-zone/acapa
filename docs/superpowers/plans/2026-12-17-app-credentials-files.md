# 应用层分析（三）：明文凭据、令牌与文件提取 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 PacketLens 阶段 3b-2：迁移 006 与凭据/文件存储；从单 TCP 包 HTTP/FTP 载荷提取明文凭据/令牌（Basic、Bearer、Cookie、Set-Cookie、表单、FTP USER/PASS）与 HTTP 响应文件体（SHA-256、魔数、元数据、下载）；按批写入凭据/文件表；提供凭据/文件分页报表与文件下载 API；前端新增“明文凭据”和“提取的文件”页面与独立夹具验收。

**Architecture:** 迁移 006 新增 `capture_credentials`（自增 id + `(capture_id, seq)` 索引）与 `capture_files`（PK `(capture_id, sha256)`，data BLOB，冲突保留首次）两张按捕获归属的表；`internal/app/app.go` 将 HTTP 头部/正文解析抽为内部 `parseHTTP` 供元数据与提取复用，新增 `ExtractHTTP`/`ParseFTP` 纯解析器；`decode.Result` 携带 `Credentials`/`File` 并填充包身份与文件名回退；`analyze.Analyzer` 与 `model.BatchFacts` 随批累计并通过 `InsertBatch` 与包同事务写入；`store.CredentialReport`/`FileReport` 用 SQL 分页和全量计数、`FileDownload` 返回字节；`internal/api` 暴露 `/app/credentials`、`/app/files`、`/app/files/{sha}/download`；前端新增类型/API/过滤辅助与两个服务端分页页面，以及独立 4 帧夹具的 Playwright 验收。

**Tech Stack:** Go 1.27.5、`modernc.org/sqlite` v1.64.0、`github.com/gopacket/gopacket` v1.8.1、标准库 `crypto/sha256`/`encoding/base64`/`net/http`/`net/url`/`mime`；React 19 + TypeScript + antd 6 + TanStack Query 5 + Vitest + Playwright。不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md` 第 17.6 节（阶段 3b-2），以及第 17.4/17.5 节（应用层消息/报表/页面既有约束）与第 5、8、9、11、12 节。

**验证记录:** 计划写完后把本文档中的代码块原样抽出，在仓库外的临时副本按任务重放：每个任务的 RED 检查点按预期失败，GREEN 检查点通过；各任务结束时 Go 顶层 `--- PASS` 行数依次为 274、277、279、282、284、284、284（起点 273）；Vitest 在任务 6/7 均为 13 个文件 62 个通过；任务 7 的 Playwright 验收 3 个通过。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 17.6.1 迁移 006、凭据/文件表、模型类型与 BatchFacts 字段 | 任务 1 |
| 17.6.2 `parseHTTP` 复用、`ExtractHTTP`（HTTP 凭据/令牌/文件）与 `ParseFTP` | 任务 2 |
| 17.6.2 解码接入（`Result.Credentials/File`、包身份、文件名回退、FTP 端口 21、端口 80 HTTP 限制） | 任务 3 |
| 17.6.3 批事实存储、Analyzer 累计、凭据/文件报表与 FileDownload | 任务 4 |
| 17.6.4 `/app/credentials`、`/app/files`、`/app/files/{sha}/download` API 与参数/错误/响应头规则 | 任务 5 |
| 17.6.5 前端类型/API/过滤辅助与单元测试 | 任务 6 |
| 17.6.5 侧栏入口、明文凭据/提取的文件页面、服务端分页、下钻与下载、Playwright 验收 | 任务 7 |

## Global Constraints

- 模块路径 `github.com/sre-zone/acapa`，Go 1.27.5；不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改。
- 新增 Go 源文件以 `cmd/root.go` 顶部的 MIT 许可头开头（第 1–21 行，后跟空行）；本计划的新 Go 文件代码块已包含许可头。`web/` 下的文件不加许可头。
- Go 代码通过 `gofmt -l .`（无输出）与 `go vet ./...`；前端通过 `npx tsc --noEmit`、`pnpm test`、`pnpm build`，验收前构建前端再 `pnpm e2e`（或 `pnpm exec playwright test`）。
- 不改既有 API 路径、错误结构（`{"error":{"code","message"}}`）与表语义；只做增量表/列/路由/字段。捕获不存在 404 `not_found`，参数非法 400 `bad_request`，错误方法 405 `method_not_allowed` 且带 `Allow: GET`；数组为空返回 `[]` 而非 `null`。
- SQL 中表名/列名/排序表达式只能来自固定白名单；用户输入只能作为 `?` 绑定参数，不允许拼接。
- 解析器处理不可信字节：`ExtractHTTP`/`ParseFTP` 复用既有 HTTP 头边界与 64 KiB 上限；凭据字段去控制字符并截断 512 字节；文件名白名单清洗且最多 80 字节；响应文件上限 1 MiB；API 下载对摘要做 64 位十六进制校验，对 Content-Type `mime.ParseMediaType` 校验失败回退 `application/octet-stream`，文件名白名单清洗，响应强制 `nosniff`。
- 默认不写代码注释；只在原因不明显时写一行。提交信息用英文：`feat:`、`test:`、`fix:`；每次只 `git add` 任务里列出的文件。
- 每个任务结束时保持全仓测试通过；构建产物 `internal/webui/dist/` 与 `web/.e2e-data`、`web/test-results` 不入库。

## Review Focus

以下是主流程测试不会自然覆盖、但很容易出错的输入或情形。每一条都在对应任务里补了测试。

1. **迁移 006 与清表/级联**：旧库从 005 升级到 006 后既有数据保留、新表可查；`StartCapture` 清空 `capture_credentials`/`capture_files`；删除捕获级联清理；凭据同包多行保留顺序（自增 id），文件同摘要冲突保留首次、nil data 不违反 NOT NULL；报表 JSON 不包含文件字节。测试在任务 1 的 `TestCredentialFileReportJSON`、`TestOpenCreatesSchemaAndAppliesPragmas`、`TestOpenUpgradesVersion1Database`、`TestStartCaptureClearsFactsAndDeleteCascades` 与任务 4 的 `TestCredentialReport`、`TestFileReportAndDownload`。
2. **不可信 HTTP/FTP 提取边界**：重复 `Authorization` 首次优先；Basic 坏 Base64/无冒号/双空值不产生凭据；Bearer/Cookie/Set-Cookie 仅非空提取；表单大小写 Content-Type、键优先级、URL 解码、仅用户名不产生、仅密码可产生、坏查询不产生；超 512 字节截断；文件名 `../../` 与非法字符清洗、无 `Content-Disposition` 保留空由解码回退 `response-<seq>`；空 body 不产生文件、响应体 >1 MiB 跳过文件但仍提取 Set-Cookie；FTP 大小写/CRLF/LF/多行首值/仅 USER/仅 PASS/服务器响应不产生；nil/畸形不 panic。测试在任务 2 的 `TestExtractHTTPRequestCredentials`、`TestExtractHTTPResponseFileAndCookie`、`TestParseFTP` 与任务 3 的 `TestDecodeHTTPExtractionFacts`、`TestDecodeFTPCredentials`。
3. **解码与批累计**：HTTP 层原始载荷提取填充包身份/端口、请求不产生文件、响应文件 `seq/ts_ns` 与包列/AppFlags 不受影响；FTP 仅服务 `ftp` 时从 TCP 载荷提取；Analyzer 快照/ResetBatch/Take 对凭据/文件切片正确。测试在任务 3 与任务 4 的 `TestAnalyzerCollectsExtractionFactsInBatch`。
4. **报表/API 与下载安全**：`with_password`/`with_token` 与 `total`/`total_bytes` 统计全量、不受分页影响；`limit <= 0` 返回非 null 空 items、负 offset 钳制；缺失捕获 404；下载摘要 64 位十六进制大小写均可、短/非十六进制 400；缺失文件/捕获 404；POST 405 `Allow: GET`；不安全 Content-Type（含 CRLF/非法）回退 `application/octet-stream`；文件名路径穿越与非法字符清洗进 Content-Disposition；真实上传 4 帧 pcap 得到 6 条凭据/1 个文件且下载逐字节一致。测试在任务 5 的 `TestAppExtractionAPI` 与 `TestE2ECredentialsAndFiles`。
5. **前端下钻与回归**：`credentialFilter` 两端 IP、去重端口、HTTP/FTP 谓词与空字段降级；凭据页 6 行、来源标签/KPI/密码令牌展示、点击首行跳转过滤出 2 包；文件页 1 行、文件名/类型/大小/魔数、下载附件名与字节；加载/错误/空/陈旧数据/活动刷新一致；既有上传/过滤/chips/排序/导出/树与十六进制/流量视图/时间轴/DNS/HTTP/TLS 页面/下载/删除不断裂。测试在任务 6 的 `web/src/lib/app.test.ts` 与任务 7 的 `web/e2e/acceptance.spec.ts`。

---

### Task 1: 迁移 006、凭据与文件模型及清表

**Files:**
- Create: `internal/store/migrations/006_extract.sql`
- Create: `internal/model/app_extract.go`
- Modify: `internal/model/facts.go`
- Modify: `internal/model/app_test.go`
- Modify: `internal/store/ingest.go`
- Modify: `internal/store/store_test.go`
- Modify: `internal/store/batch_facts_test.go`

**Interfaces:**
- Consumes: 既有 `schema_migrations`（当前最高 005）、`model.BatchFacts` 批事实结构与 `StartCapture` 清表列表；既有 `model.NanoTime`/PORTS 指针/NULL 约定。
- Produces: 迁移 006：新表 `capture_credentials`（自增 id、索引 `(capture_id, seq)`）与 `capture_files`（PK `(capture_id, sha256)`、data BLOB）；`model` 新增 `Credential/CredentialInfo/CredentialReport/ExtractedFile/FileInfo/FileReport/FileDownload`；`BatchFacts` 增加 `Credentials/Files`；`StartCapture` 清空新表。

先落凭据/文件数据库结构与模型：迁移 006 新增两张按捕获归属的表，定义解析/报表/下载所需模型并扩展批事实结构。本任务不实现提取解析与报表存储，后续任务在同一模型上接入。

- [ ] **Step 1: 写失败测试**

模型测试校验凭据/文件报表 JSON 字段与文件字节不出现在报表 JSON；store 测试校验迁移版本 6/表清单/旧库升级、StartCapture 清空与删除级联覆盖新表。RED 时新模型类型与迁移尚未存在导致编译失败。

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

func TestCredentialFileReportJSON(t *testing.T) {
	ts := NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	credReport := CredentialReport{
		Total: 1, WithPassword: 1, WithToken: 0,
		Items: []CredentialInfo{{
			Seq: 3, Timestamp: ts, SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			SrcPort: ptr(uint16(40000)), DstPort: ptr(uint16(80)),
			Source: "http_basic", Username: "alice", Password: "secret", Detail: "Authorization: Basic",
		}},
	}
	got, err := json.Marshal(credReport)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		`"total":1`, `"with_password":1`, `"with_token":0`, `"source":"http_basic"`,
		`"src_port":40000`, `"dst_port":80`, `"username":"alice"`, `"password":"secret"`,
		`"token":""`, `"detail":"Authorization: Basic"`, `"timestamp":"2026-07-29T11:58:42.000000000Z"`,
	} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("credential report JSON %s is missing %s", got, fragment)
		}
	}
	fileReport := FileReport{
		Total: 1, TotalBytes: 11,
		Items: []FileInfo{{
			Seq: 4, Timestamp: ts, Source: "http", Filename: "secret.txt", ContentType: "text/plain",
			Size: 11, SHA256: "abc", Magic: "text/plain; charset=utf-8",
		}},
	}
	got, err = json.Marshal(fileReport)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		`"total":1`, `"total_bytes":11`, `"seq":4`, `"filename":"secret.txt"`,
		`"content_type":"text/plain"`, `"size":11`, `"sha256":"abc"`, `"magic":"text/plain; charset=utf-8"`,
	} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("file report JSON %s is missing %s", got, fragment)
		}
	}
	if strings.Contains(string(got), `"data"`) {
		t.Errorf("file report JSON %s must not include file bytes", got)
	}
	msgJSON, err := json.Marshal(Credential{Seq: 1, Source: "ftp", Username: "bob", Password: "hunter2"})
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{`"source":"ftp"`, `"username":"bob"`, `"password":"hunter2"`, `"src_port":null`} {
		if !strings.Contains(string(msgJSON), fragment) {
			t.Errorf("credential JSON %s is missing %s", msgJSON, fragment)
		}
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
	if got, want := strings.Join(tables, ","), "capture_arp,capture_certs,capture_credentials,capture_dhcp,capture_dns_messages,capture_files,capture_host_macs,capture_host_ports,capture_hosts,capture_http_messages,capture_layers,capture_tls_messages,captures,packet_details,packets,schema_migrations"; got != want {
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
	for table, want := range map[string]int{"captures": 1, "schema_migrations": 6} {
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
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&applied); err != nil || applied != 6 {
		t.Fatalf("schema_migrations count = %d, %v; want 6", applied, err)
	}
	page, err := s.ListPackets(ctx, 1, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("ListPackets after upgrade = %+v, %v; want the old packet", page, err)
	}
	p := page.Items[0]
	if p.Info != "old" || p.TCPFlags != 0 || p.TCPAnomalies != 0 || p.PayloadLen != 0 || p.Malformed || p.ChecksumBad || p.Service != "" || p.AppFlags != 0 || p.DNSQName != "" || p.DNSQType != "" || p.HTTPMethod != "" || p.HTTPHost != "" || p.HTTPURI != "" || p.HTTPStatus != 0 || p.TLSSNI != "" || p.TLSVersion != "" {
		t.Errorf("packet after upgrade = %+v", p)
	}
	for _, table := range []string{"capture_layers", "capture_dns_messages", "capture_http_messages", "capture_tls_messages", "capture_certs", "capture_credentials", "capture_files"} {
		if _, err := s.db.ExecContext(ctx, `SELECT COUNT(*) FROM `+table); err != nil {
			t.Errorf("%s missing after upgrade: %v", table, err)
		}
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
		Credentials: []model.Credential{{
			Seq: 1, TSNs: ts.UnixNano(), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Source: "http_bearer", Token: "token",
		}},
		Files: []model.ExtractedFile{{
			Seq: 1, TSNs: ts.UnixNano(), Source: "http", Filename: "a.txt", SHA256: "def", Size: 3, Data: []byte{1, 2, 3},
		}},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &facts); err != nil {
		t.Fatal(err)
	}
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"capture_layers", "capture_hosts", "capture_host_macs", "capture_host_ports", "capture_arp", "capture_dhcp", "capture_dns_messages", "capture_http_messages", "capture_tls_messages", "capture_certs", "capture_credentials", "capture_files"} {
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
	for _, table := range []string{"capture_layers", "capture_hosts", "capture_host_macs", "capture_host_ports", "capture_arp", "capture_dhcp", "capture_dns_messages", "capture_http_messages", "capture_tls_messages", "capture_certs", "capture_credentials", "capture_files"} {
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE capture_id = ?", c.ID).Scan(&count); err != nil || count != 0 {
			t.Errorf("%s rows after DeleteCapture = %d, %v; want 0", table, count, err)
		}
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/model ./internal/store`

Expected: FAIL（`model.Credential`/`ExtractedFile` 等新类型与迁移表缺失导致编译/查询失败）

- [ ] **Step 3: 写实现**

实现对应生产文件（完整文件如下），保持既有代码风格与许可头。

`internal/store/migrations/006_extract.sql`（完整文件）：

```sql
CREATE TABLE capture_credentials (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  capture_id  INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  seq         INTEGER NOT NULL,
  ts_ns       INTEGER NOT NULL,
  src_ip      TEXT    NOT NULL,
  dst_ip      TEXT    NOT NULL,
  src_port    INTEGER,
  dst_port    INTEGER,
  source      TEXT    NOT NULL DEFAULT '',
  username    TEXT    NOT NULL DEFAULT '',
  password    TEXT    NOT NULL DEFAULT '',
  token       TEXT    NOT NULL DEFAULT '',
  detail      TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX idx_capture_credentials_capture_seq ON capture_credentials(capture_id, seq);

CREATE TABLE capture_files (
  capture_id   INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  sha256       TEXT    NOT NULL,
  seq          INTEGER NOT NULL,
  ts_ns        INTEGER NOT NULL,
  source       TEXT    NOT NULL DEFAULT '',
  filename     TEXT    NOT NULL DEFAULT '',
  content_type TEXT    NOT NULL DEFAULT '',
  size         INTEGER NOT NULL DEFAULT 0,
  magic        TEXT    NOT NULL DEFAULT '',
  data         BLOB    NOT NULL,
  PRIMARY KEY (capture_id, sha256)
) WITHOUT ROWID;
```

`internal/model/app_extract.go`（完整文件）：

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

// Credential is one plaintext credential or token extracted from a packet.
type Credential struct {
	Seq      int64   `json:"seq"`
	TSNs     int64   `json:"ts_ns"`
	SrcIP    string  `json:"src_ip"`
	DstIP    string  `json:"dst_ip"`
	SrcPort  *uint16 `json:"src_port"`
	DstPort  *uint16 `json:"dst_port"`
	Source   string  `json:"source"`
	Username string  `json:"username"`
	Password string  `json:"password"`
	Token    string  `json:"token"`
	Detail   string  `json:"detail"`
}

// CredentialInfo is one report row of a capture's extracted credentials.
type CredentialInfo struct {
	Seq       int64    `json:"seq"`
	Timestamp NanoTime `json:"timestamp"`
	SrcIP     string   `json:"src_ip"`
	DstIP     string   `json:"dst_ip"`
	SrcPort   *uint16  `json:"src_port"`
	DstPort   *uint16  `json:"dst_port"`
	Source    string   `json:"source"`
	Username  string   `json:"username"`
	Password  string   `json:"password"`
	Token     string   `json:"token"`
	Detail    string   `json:"detail"`
}

type CredentialReport struct {
	Total        int64            `json:"total"`
	WithPassword int64            `json:"with_password"`
	WithToken    int64            `json:"with_token"`
	Items        []CredentialInfo `json:"items"`
}

// ExtractedFile is one file body extracted from a packet, with its bytes.
type ExtractedFile struct {
	Seq         int64  `json:"seq"`
	TSNs        int64  `json:"ts_ns"`
	Source      string `json:"source"`
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Size        int    `json:"size"`
	SHA256      string `json:"sha256"`
	Magic       string `json:"magic"`
	Data        []byte `json:"-"`
}

// FileInfo is one report row of a capture's extracted files (metadata only).
type FileInfo struct {
	Seq         int64    `json:"seq"`
	Timestamp   NanoTime `json:"timestamp"`
	Source      string   `json:"source"`
	Filename    string   `json:"filename"`
	ContentType string   `json:"content_type"`
	Size        int64    `json:"size"`
	SHA256      string   `json:"sha256"`
	Magic       string   `json:"magic"`
}

type FileReport struct {
	Total      int64      `json:"total"`
	TotalBytes int64      `json:"total_bytes"`
	Items      []FileInfo `json:"items"`
}

// FileDownload is the stored metadata and bytes returned when downloading an extracted file.
type FileDownload struct {
	Filename    string
	ContentType string
	Data        []byte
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
	for _, table := range []string{"packets", "capture_layers", "capture_hosts", "capture_host_macs", "capture_host_ports", "capture_arp", "capture_dhcp", "capture_dns_messages", "capture_http_messages", "capture_tls_messages", "capture_certs", "capture_credentials", "capture_files"} {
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

Expected: PASS（Go 顶层 `--- PASS` 274 行，起点 273）

- [ ] **Step 5: 提交**

```bash
git add internal/store/migrations/006_extract.sql internal/model/app_extract.go internal/model/facts.go internal/model/app_test.go internal/store/ingest.go internal/store/store_test.go internal/store/batch_facts_test.go
git commit -m "feat: add extract migration and credential/file model"
```

---

### Task 2: HTTP/FTP 明文凭据与文件提取解析器

**Files:**
- Modify: `internal/app/app.go`
- Create: `internal/app/extract.go`
- Create: `internal/app/extract_test.go`

**Interfaces:**
- Consumes: Task 1 的 `model.Credential`/`ExtractedFile`；既有 `internal/app.ParseHTTP` 的单段 HTTP 头部/正文解析约定（64 KiB 头、严格版本/状态码、重复头首次优先、obs-fold 忽略）。
- Produces: `app.ExtractHTTP(data, msg) ([]model.Credential, *model.ExtractedFile)` 与 `app.ParseFTP(data) *model.Credential`；`parseHTTP` 内部拆分供 HTTP 元数据与提取复用；常数字段上限/文件名清洗/魔数/SHA-256。

实现纯提取解析器：复用 HTTP 单段解析得到的头部与 body，提取 Basic/Bearer/Cookie/表单/Set-Cookie 凭据与响应文件体；解析 FTP 控制通道的 USER/PASS 行；清洗控制字符与不安全文件名并限制大小。

- [ ] **Step 1: 写失败测试**

测试覆盖请求 Basic/Bearer/Cookie/表单（大小写 scheme、重复头首次优先、坏 Base64/无冒号/仅用户名/坏查询/长 token）、响应 Set-Cookie 与文件（文件名清洗、Content-Type/Magic/SHA/Data、无名文件、空 body、超 1 MiB 跳过）、FTP 合并/单命令/大小写/多行首值/服务器响应/空输入，以及 nil/畸形输入。RED 时 `ExtractHTTP`/`ParseFTP` 未定义导致编译失败。

`internal/app/extract_test.go`（完整文件）：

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
	"reflect"
	"strings"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
)

func TestExtractHTTPRequestCredentials(t *testing.T) {
	request := []byte("POST /login HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic YWxpY2U6c2VjcmV0\r\n" +
		"Cookie: session=abc; theme=dark\r\nContent-Type: application/x-www-form-urlencoded; charset=utf-8\r\n" +
		"Content-Length: 26\r\n\r\nuser=alice&password=secret")
	msg := ParseHTTP(request, true)
	if msg == nil {
		t.Fatal("ParseHTTP(request) = nil")
	}
	creds, file := ExtractHTTP(request, msg)
	if file != nil {
		t.Errorf("request file = %+v, want nil", file)
	}
	if len(creds) != 3 {
		t.Fatalf("request creds = %+v, want 3", creds)
	}
	if creds[0].Source != "http_basic" || creds[0].Username != "alice" || creds[0].Password != "secret" ||
		creds[0].Token != "" || creds[0].Detail != "Authorization: Basic" {
		t.Errorf("basic credential = %+v", creds[0])
	}
	if creds[1].Source != "http_cookie" || creds[1].Token != "session=abc; theme=dark" || creds[1].Detail != "Cookie" {
		t.Errorf("cookie credential = %+v", creds[1])
	}
	if creds[2].Source != "http_form" || creds[2].Username != "alice" || creds[2].Password != "secret" ||
		creds[2].Detail != "user,password" {
		t.Errorf("form credential = %+v", creds[2])
	}

	bearer := []byte("GET /api HTTP/1.1\r\nHost: example.com\r\nauthorization: bearer tok-123\r\n\r\n")
	creds, _ = ExtractHTTP(bearer, ParseHTTP(bearer, true))
	if len(creds) != 1 || creds[0].Source != "http_bearer" || creds[0].Token != "tok-123" || creds[0].Detail != "Authorization: Bearer" {
		t.Errorf("bearer credential = %+v", creds)
	}

	duplicate := []byte("GET / HTTP/1.1\r\nAuthorization: Bearer first\r\nAuthorization: Bearer second\r\n\r\n")
	creds, _ = ExtractHTTP(duplicate, ParseHTTP(duplicate, true))
	if len(creds) != 1 || creds[0].Token != "first" {
		t.Errorf("duplicate Authorization credentials = %+v, want first bearer", creds)
	}

	for _, auth := range []string{"Basic !!!", "Basic bm9jb2xvbg==", "Bearer ", "Digest abc"} {
		data := []byte("GET / HTTP/1.1\r\nAuthorization: " + auth + "\r\n\r\n")
		creds, _ = ExtractHTTP(data, ParseHTTP(data, true))
		if len(creds) != 0 {
			t.Errorf("Authorization %q extracted %+v, want none", auth, creds)
		}
	}

	form := []byte("POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n" +
		"email=Bob%40Example.com&pwd=p%40ss")
	creds, _ = ExtractHTTP(form, ParseHTTP(form, true))
	if len(creds) != 1 || creds[0].Source != "http_form" || creds[0].Username != "Bob@Example.com" ||
		creds[0].Password != "p@ss" || creds[0].Detail != "email,pwd" {
		t.Errorf("email/pwd form credential = %+v", creds)
	}
	noPassword := []byte("POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nemail=a%40b.test")
	if creds, _ = ExtractHTTP(noPassword, ParseHTTP(noPassword, true)); len(creds) != 0 {
		t.Errorf("username-only form credentials = %+v, want none", creds)
	}
	onlyPass := []byte("POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\npass=x")
	creds, _ = ExtractHTTP(onlyPass, ParseHTTP(onlyPass, true))
	if len(creds) != 1 || creds[0].Username != "" || creds[0].Password != "x" || creds[0].Detail != "pass" {
		t.Errorf("password-only form credential = %+v", creds)
	}
	badQuery := []byte("POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n%zz=1&password=x")
	if creds, _ = ExtractHTTP(badQuery, ParseHTTP(badQuery, true)); len(creds) != 0 {
		t.Errorf("bad form query credentials = %+v, want none", creds)
	}

	long := []byte("GET / HTTP/1.1\r\nAuthorization: Bearer " + strings.Repeat("a", 600) + "\r\n\r\n")
	creds, _ = ExtractHTTP(long, ParseHTTP(long, true))
	if len(creds) != 1 || len(creds[0].Token) != maxCredentialValueBytes {
		t.Errorf("long bearer token length = %d, want %d", len(creds[0].Token), maxCredentialValueBytes)
	}
}

func TestExtractHTTPResponseFileAndCookie(t *testing.T) {
	response := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" +
		"Content-Disposition: attachment; filename=\"../../evil report.txt\"\r\n" +
		"Set-Cookie: sid=abc; HttpOnly\r\nContent-Length: 11\r\n\r\nhello world")
	msg := ParseHTTP(response, false)
	if msg == nil {
		t.Fatal("ParseHTTP(response) = nil")
	}
	creds, file := ExtractHTTP(response, msg)
	if len(creds) != 1 || creds[0].Source != "http_set_cookie" || creds[0].Token != "sid=abc; HttpOnly" || creds[0].Detail != "Set-Cookie" {
		t.Errorf("response credentials = %+v", creds)
	}
	if file == nil {
		t.Fatal("response file = nil")
	}
	if file.Source != "http" || file.Filename != "evil_report.txt" || file.ContentType != "text/plain" ||
		file.Size != 11 || file.SHA256 != "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9" ||
		file.Magic != "text/plain; charset=utf-8" || string(file.Data) != "hello world" {
		t.Errorf("extracted file = %+v", file)
	}

	noName := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\nabc")
	_, file = ExtractHTTP(noName, ParseHTTP(noName, false))
	if file == nil || file.Filename != "" || file.Size != 3 || file.Magic != "text/plain; charset=utf-8" {
		t.Errorf("unnamed file = %+v", file)
	}

	emptyBody := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n")
	if _, file = ExtractHTTP(emptyBody, ParseHTTP(emptyBody, false)); file != nil {
		t.Errorf("empty body file = %+v, want nil", file)
	}

	oversizedBody := strings.Repeat("a", maxExtractedFileBytes+1)
	big := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nSet-Cookie: a=b\r\n\r\n" + oversizedBody)
	creds, file = ExtractHTTP(big, ParseHTTP(big, false))
	if file != nil {
		t.Errorf("oversized file = %+v, want nil", file)
	}
	if len(creds) != 1 || creds[0].Token != "a=b" {
		t.Errorf("oversized response credentials = %+v", creds)
	}

	if creds, file = ExtractHTTP(nil, nil); creds != nil || file != nil {
		t.Errorf("ExtractHTTP(nil, nil) = %+v, %+v", creds, file)
	}
	if creds, file = ExtractHTTP([]byte("garbage"), &model.HTTPMessage{IsRequest: true}); creds != nil || file != nil {
		t.Errorf("ExtractHTTP(garbage) = %+v, %+v", creds, file)
	}
}

func TestParseFTP(t *testing.T) {
	cred := ParseFTP([]byte("USER bob\r\nPASS hunter2\r\n"))
	if cred == nil || cred.Source != "ftp" || cred.Username != "bob" || cred.Password != "hunter2" || cred.Detail != "USER,PASS" {
		t.Errorf("combined FTP credential = %+v", cred)
	}
	cred = ParseFTP([]byte("user alice\r\n"))
	if cred == nil || cred.Username != "alice" || cred.Password != "" || cred.Detail != "USER" {
		t.Errorf("USER-only FTP credential = %+v", cred)
	}
	cred = ParseFTP([]byte("PASS secret\nUSER bob\n"))
	if cred == nil || cred.Username != "bob" || cred.Password != "secret" || cred.Detail != "PASS,USER" {
		t.Errorf("multi-line FTP credential = %+v", cred)
	}
	cred = ParseFTP([]byte("PASS onlypass\r\n"))
	if cred == nil || cred.Username != "" || cred.Password != "onlypass" || cred.Detail != "PASS" {
		t.Errorf("PASS-only FTP credential = %+v", cred)
	}
	for _, data := range [][]byte{nil, []byte(""), []byte("331 Password required\r\n"), []byte("220 ready\r\n")} {
		if got := ParseFTP(data); got != nil {
			t.Errorf("ParseFTP(%q) = %+v, want nil", data, got)
		}
	}
	first := ParseFTP([]byte("USER one\r\nUSER two\r\nPASS p1\r\nPASS p2\r\n"))
	if first == nil || first.Username != "one" || first.Password != "p1" || !reflect.DeepEqual(first.Source, "ftp") {
		t.Errorf("first-wins FTP credential = %+v", first)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/app`

Expected: FAIL（`ExtractHTTP`/`ParseFTP` 未定义）

- [ ] **Step 3: 写实现**

实现对应生产文件（完整文件如下），保持既有代码风格与许可头。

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

func validHTTPVersion(v string) bool {
	return len(v) == 8 && strings.HasPrefix(v, "HTTP/") && v[6] == '.' &&
		v[5] >= '0' && v[5] <= '9' && v[7] >= '0' && v[7] <= '9'
}

type parsedHTTP struct {
	msg     *model.HTTPMessage
	headers map[string]string
	body    []byte
}

// ParseHTTP extracts request or response metadata from a single TCP payload segment.
func ParseHTTP(data []byte, isRequest bool) *model.HTTPMessage {
	p := parseHTTP(data, isRequest)
	if p == nil {
		return nil
	}
	return p.msg
}

func parseHTTP(data []byte, isRequest bool) *parsedHTTP {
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
		if len(parts) != 3 || !validHTTPVersion(parts[2]) {
			return nil
		}
		msg.Method, msg.URI, msg.Version = parts[0], parts[1], parts[2]
	} else {
		parts := strings.SplitN(start, " ", 3)
		if len(parts) < 2 || !validHTTPVersion(parts[0]) {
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
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue // obsolete line folding: ignore continuation lines
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:colon]))
		if _, seen := headers[key]; seen {
			continue // duplicate headers: keep the first value
		}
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
	return &parsedHTTP{msg: msg, headers: headers, body: data[end+4:]}
}
```

`internal/app/extract.go`（完整文件）：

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
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
)

const (
	maxCredentialValueBytes = 512
	maxHTTPFormBytes        = 64 * 1024
	maxExtractedFileBytes   = 1 << 20
	maxExtractedNameBytes   = 80
	maxContentTypeBytes     = 255
)

func sanitizeText(s string, limit int) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if b.Len() >= limit {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func sanitizeFilename(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if b.Len() >= maxExtractedNameBytes {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "._")
}

func parseContentDispositionFilename(header string) string {
	for _, part := range strings.Split(header, ";") {
		part = strings.TrimSpace(part)
		if len(part) < len("filename=") || !strings.EqualFold(part[:len("filename=")], "filename=") {
			continue
		}
		val := strings.TrimSpace(part[len("filename="):])
		if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
			val = val[1 : len(val)-1]
		}
		return val
	}
	return ""
}

func firstFormValue(values url.Values, candidates []string) (string, string) {
	for _, candidate := range candidates {
		for key := range values {
			if !strings.EqualFold(key, candidate) {
				continue
			}
			if value := sanitizeText(values.Get(key), maxCredentialValueBytes); value != "" {
				return value, strings.ToLower(key)
			}
		}
	}
	return "", ""
}

// ExtractHTTP extracts plaintext credentials/tokens and, for responses, an extracted file body from one HTTP segment.
func ExtractHTTP(data []byte, msg *model.HTTPMessage) ([]model.Credential, *model.ExtractedFile) {
	if msg == nil {
		return nil, nil
	}
	p := parseHTTP(data, msg.IsRequest)
	if p == nil {
		return nil, nil
	}
	var creds []model.Credential
	if msg.IsRequest {
		if auth := p.headers["authorization"]; auth != "" {
			lower := strings.ToLower(auth)
			switch {
			case strings.HasPrefix(lower, "basic "):
				if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[len("basic "):])); err == nil {
					if user, pass, ok := strings.Cut(string(decoded), ":"); ok {
						user = sanitizeText(user, maxCredentialValueBytes)
						pass = sanitizeText(pass, maxCredentialValueBytes)
						if user != "" || pass != "" {
							creds = append(creds, model.Credential{
								Source: "http_basic", Username: user, Password: pass, Detail: "Authorization: Basic",
							})
						}
					}
				}
			case strings.HasPrefix(lower, "bearer "):
				if token := sanitizeText(auth[len("bearer "):], maxCredentialValueBytes); token != "" {
					creds = append(creds, model.Credential{
						Source: "http_bearer", Token: token, Detail: "Authorization: Bearer",
					})
				}
			}
		}
		if cookie := sanitizeText(p.headers["cookie"], maxCredentialValueBytes); cookie != "" {
			creds = append(creds, model.Credential{
				Source: "http_cookie", Token: cookie, Detail: "Cookie",
			})
		}
		if strings.HasPrefix(strings.ToLower(p.headers["content-type"]), "application/x-www-form-urlencoded") {
			form := p.body
			if len(form) > maxHTTPFormBytes {
				form = form[:maxHTTPFormBytes]
			}
			if values, err := url.ParseQuery(string(form)); err == nil {
				username, userField := firstFormValue(values, []string{"username", "user", "email", "login", "account", "uname"})
				password, passField := firstFormValue(values, []string{"password", "pass", "pwd", "passwd", "passphrase"})
				if password != "" {
					detail := passField
					if userField != "" {
						detail = userField + "," + passField
					}
					creds = append(creds, model.Credential{
						Source: "http_form", Username: username, Password: password, Detail: detail,
					})
				}
			}
		}
		return creds, nil
	}
	if cookie := sanitizeText(p.headers["set-cookie"], maxCredentialValueBytes); cookie != "" {
		creds = append(creds, model.Credential{
			Source: "http_set_cookie", Token: cookie, Detail: "Set-Cookie",
		})
	}
	var file *model.ExtractedFile
	if len(p.body) > 0 && len(p.body) <= maxExtractedFileBytes {
		sum := sha256.Sum256(p.body)
		file = &model.ExtractedFile{
			Source:      "http",
			Filename:    sanitizeFilename(parseContentDispositionFilename(p.headers["content-disposition"])),
			ContentType: sanitizeText(p.headers["content-type"], maxContentTypeBytes),
			Size:        len(p.body),
			SHA256:      hex.EncodeToString(sum[:]),
			Magic:       http.DetectContentType(p.body),
			Data:        append([]byte(nil), p.body...),
		}
	}
	return creds, file
}

// ParseFTP extracts USER/PASS plaintext credentials from one FTP control-channel TCP payload.
func ParseFTP(data []byte) *model.Credential {
	if len(data) == 0 {
		return nil
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	cred := &model.Credential{Source: "ftp"}
	var commands []string
	addCommand := func(cmd string) {
		for _, existing := range commands {
			if existing == cmd {
				return
			}
		}
		commands = append(commands, cmd)
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if len(line) >= 5 && strings.EqualFold(line[:5], "USER ") {
			if cred.Username == "" {
				cred.Username = sanitizeText(line[5:], maxCredentialValueBytes)
			}
			addCommand("USER")
		} else if len(line) >= 5 && strings.EqualFold(line[:5], "PASS ") {
			if cred.Password == "" {
				cred.Password = sanitizeText(line[5:], maxCredentialValueBytes)
			}
			addCommand("PASS")
		}
	}
	if cred.Username == "" && cred.Password == "" {
		return nil
	}
	cred.Detail = strings.Join(commands, ",")
	return cred
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `go test ./internal/app`

Expected: PASS（`internal/app` 全部通过；全仓顶层 `--- PASS` 277 行）

- [ ] **Step 5: 提交**

```bash
git add internal/app/app.go internal/app/extract.go internal/app/extract_test.go
git commit -m "feat: parse HTTP and FTP plaintext credentials and files"
```

---

### Task 3: 解码接入凭据与文件提取事实

**Files:**
- Modify: `internal/decode/decode.go`
- Modify: `internal/decode/facts.go`
- Create: `internal/decode/extract_facts_test.go`

**Interfaces:**
- Consumes: Task 2 的 `app.ExtractHTTP`/`app.ParseFTP`；Task 1 的 `model.Credential`/`ExtractedFile`；既有 `decode.Result`/`decode.Packet` 的 HTTP 层与包身份填充流程。
- Produces: `decode.Result` 增加 `Credentials []model.Credential`、`File *model.ExtractedFile`；HTTP 层原始载荷与 TCP 载荷辅助；填充包身份、文件 `response-<seq>` 回退与 FTP 端口 21 提取。

把提取解析器接入包解码：对已解码 HTTP 层提取凭据/响应文件并填充包身份字段；对 FTP 服务（TCP 端口 21）载荷提取 USER/PASS；保持现有包列与过滤器不变。

- [ ] **Step 1: 写失败测试**

解码测试覆盖 HTTP 请求（Bearer/Cookie/表单与包身份/端口）、HTTP 响应（Set-Cookie/文件元数据与字节/AppFlags）、无文件名响应回退 `response-<seq>`、FTP USER/PASS 帧与服务器响应帧。RED 时 `Result.Credentials`/`File` 缺失导致编译失败。

`internal/decode/extract_facts_test.go`（完整文件）：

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

func TestDecodeHTTPExtractionFacts(t *testing.T) {
	tcp := func(sport, dport uint16) *layers.TCP {
		v := testpackets.TCP(sport, dport)
		v.PSH, v.ACK = true, true
		return v
	}
	request := []byte("POST /login HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer tok-123\r\n" +
		"Cookie: session=cookie-123\r\nContent-Type: application/x-www-form-urlencoded\r\n" +
		"Content-Length: 26\r\n\r\nuser=alice&password=secret")
	reqFrame := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		tcp(40000, 80),
		gopacket.Payload(request),
	)
	res := decodeFrame(t, reqFrame, layers.LinkTypeEthernet)
	if len(res.Credentials) != 3 {
		t.Fatalf("request credentials = %+v, want 3", res.Credentials)
	}
	if res.Credentials[0].Source != "http_bearer" || res.Credentials[0].Token != "tok-123" ||
		res.Credentials[0].Seq != 1 || res.Credentials[0].TSNs == 0 || res.Credentials[0].SrcIP != "10.0.0.1" ||
		res.Credentials[0].DstIP != "10.0.0.2" || res.Credentials[0].SrcPort == nil || *res.Credentials[0].SrcPort != 40000 ||
		res.Credentials[0].DstPort == nil || *res.Credentials[0].DstPort != 80 {
		t.Errorf("decoded bearer credential = %+v", res.Credentials[0])
	}
	if res.Credentials[1].Source != "http_cookie" || res.Credentials[2].Source != "http_form" ||
		res.Credentials[2].Username != "alice" || res.Credentials[2].Password != "secret" {
		t.Errorf("decoded request credentials = %+v", res.Credentials)
	}
	if res.File != nil {
		t.Errorf("request file = %+v, want nil", res.File)
	}
	if res.Packet.AppFlags&model.AppFlagHTTPRequest == 0 {
		t.Errorf("request app flags = %d", res.Packet.AppFlags)
	}

	response := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" +
		"Content-Disposition: attachment; filename=\"secret.txt\"\r\nSet-Cookie: sid=abc; HttpOnly\r\n" +
		"Content-Length: 11\r\n\r\nhello world")
	respFrame := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		tcp(80, 40000),
		gopacket.Payload(response),
	)
	res = decodeFrame(t, respFrame, layers.LinkTypeEthernet)
	if res.File == nil {
		t.Fatal("response file is nil")
	}
	if res.File.Seq != 1 || res.File.TSNs == 0 || res.File.Source != "http" || res.File.Filename != "secret.txt" ||
		res.File.ContentType != "text/plain" || res.File.Size != 11 ||
		res.File.SHA256 != "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9" ||
		res.File.Magic != "text/plain; charset=utf-8" || string(res.File.Data) != "hello world" {
		t.Errorf("decoded file = %+v", res.File)
	}
	if len(res.Credentials) != 1 || res.Credentials[0].Source != "http_set_cookie" || res.Credentials[0].Token != "sid=abc; HttpOnly" ||
		res.Credentials[0].SrcPort == nil || *res.Credentials[0].SrcPort != 80 || res.Credentials[0].DstPort == nil || *res.Credentials[0].DstPort != 40000 {
		t.Errorf("decoded response credentials = %+v", res.Credentials)
	}

	unnamed := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nabc")
	unnamedFrame := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		tcp(80, 40001),
		gopacket.Payload(unnamed),
	)
	res = decodeFrame(t, unnamedFrame, layers.LinkTypeEthernet)
	if res.File == nil || res.File.Filename != "response-1" || res.File.Size != 3 {
		t.Errorf("unnamed decoded file = %+v", res.File)
	}
}

func TestDecodeFTPCredentials(t *testing.T) {
	ftp := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		testpackets.TCP(40000, 21),
		gopacket.Payload([]byte("USER bob\r\nPASS hunter2\r\n")),
	)
	res := decodeFrame(t, ftp, layers.LinkTypeEthernet)
	if res.Packet.Service != "ftp" {
		t.Fatalf("FTP service = %q, want ftp", res.Packet.Service)
	}
	if len(res.Credentials) != 1 {
		t.Fatalf("FTP credentials = %+v, want 1", res.Credentials)
	}
	cred := res.Credentials[0]
	if cred.Source != "ftp" || cred.Username != "bob" || cred.Password != "hunter2" || cred.Detail != "USER,PASS" ||
		cred.Seq != 1 || cred.TSNs == 0 || cred.SrcIP != "10.0.0.1" || cred.DstIP != "10.0.0.2" ||
		cred.SrcPort == nil || *cred.SrcPort != 40000 || cred.DstPort == nil || *cred.DstPort != 21 {
		t.Errorf("decoded FTP credential = %+v", cred)
	}

	reply := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		testpackets.TCP(21, 40000),
		gopacket.Payload([]byte("331 Password required\r\n")),
	)
	res = decodeFrame(t, reply, layers.LinkTypeEthernet)
	if len(res.Credentials) != 0 {
		t.Errorf("FTP server reply credentials = %+v, want none", res.Credentials)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/decode`

Expected: FAIL（`Result` 无 `Credentials`/`File` 字段）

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

	"github.com/sre-zone/acapa/internal/app"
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
	Credentials  []model.Credential
	File         *model.ExtractedFile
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
		if raw := httpContentsOf(ls); len(raw) > 0 {
			creds, file := app.ExtractHTTP(raw, res.HTTP)
			for i := range creds {
				creds[i].Seq = pkt.Seq
				creds[i].TSNs = int64(pkt.TSNs)
				creds[i].SrcIP, creds[i].DstIP = pkt.SrcIP, pkt.DstIP
				creds[i].SrcPort, creds[i].DstPort = pkt.SrcPort, pkt.DstPort
			}
			res.Credentials = append(res.Credentials, creds...)
			if file != nil {
				file.Seq = pkt.Seq
				file.TSNs = int64(pkt.TSNs)
				if file.Filename == "" {
					file.Filename = fmt.Sprintf("response-%d", pkt.Seq)
				}
				res.File = file
			}
		}
	}
	if pkt.Service == "ftp" {
		if cred := app.ParseFTP(tcpPayloadOf(ls)); cred != nil {
			cred.Seq = pkt.Seq
			cred.TSNs = int64(pkt.TSNs)
			cred.SrcIP, cred.DstIP = pkt.SrcIP, pkt.DstIP
			cred.SrcPort, cred.DstPort = pkt.SrcPort, pkt.DstPort
			res.Credentials = append(res.Credentials, *cred)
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

func httpContentsOf(ls []gopacket.Layer) []byte {
	for _, l := range ls {
		switch l.LayerType() {
		case prototree.LayerTypeHTTPRequest, prototree.LayerTypeHTTPResponse:
			return l.LayerContents()
		}
	}
	return nil
}

func tcpPayloadOf(ls []gopacket.Layer) []byte {
	for _, l := range ls {
		if tcp, ok := l.(*layers.TCP); ok {
			return tcp.LayerPayload()
		}
	}
	return nil
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `go test ./...`

Expected: PASS（Go 顶层 `--- PASS` 279 行）

- [ ] **Step 5: 提交**

```bash
git add internal/decode/decode.go internal/decode/facts.go internal/decode/extract_facts_test.go
git commit -m "feat: decode credential and file extraction facts"
```

---

### Task 4: 批事实存储、凭据/文件报表与下载查询

**Files:**
- Modify: `internal/analyze/analyze.go`
- Modify: `internal/analyze/app_test.go`
- Modify: `internal/store/facts.go`
- Create: `internal/store/extract.go`
- Create: `internal/store/extract_test.go`

**Interfaces:**
- Consumes: Task 1 的 `BatchFacts.Credentials/Files` 与两张提取表；Task 3 的 `decode.Result.Credentials/File`；既有 `Analyzer.Observe/Snapshot/ResetBatch` 与 `insertFacts`/`captureExists`/`portNull`/`nanoPtr` 辅助。
- Produces: Analyzer 随批累计/清空凭据与文件；`InsertBatch` 写入 `capture_credentials`（逐行）与 `capture_files`（冲突保留首次）；`Store.CredentialReport`、`Store.FileReport`、`Store.FileDownload`。

把提取事实接入批写入与报表查询：Analyzer 累计凭据/文件，store 在插入批事务内落库；实现凭据分页报表（含含密码/含令牌计数）、文件元数据分页报表与文件字节下载查询。

- [ ] **Step 1: 写失败测试**

Analyzer 测试校验快照/重复快照/ResetBatch/Take；store 测试覆盖凭据同 seq 多行按 seq,id 排序、密码/令牌全量计数、分页/limit<=0/负 offset/空捕获/缺失捕获，文件冲突保留首次、总大小、分页、FileDownload 大小写摘要/缺失错误。RED 时报表方法/Analyzer 字段缺失导致编译失败。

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

func TestAnalyzerCollectsExtractionFactsInBatch(t *testing.T) {
	an := New()
	an.Observe(&decode.Result{
		Packet: model.Packet{Seq: 1, TSNs: model.Int64(1000)},
		Credentials: []model.Credential{
			{Seq: 1, TSNs: 1000, Source: "http_bearer", Token: "tok"},
		},
		File: &model.ExtractedFile{Seq: 1, TSNs: 1000, Source: "http", Filename: "a.txt", SHA256: "aa", Size: 3, Data: []byte{1, 2, 3}},
	})
	first := an.Snapshot()
	if len(first.Credentials) != 1 || first.Credentials[0].Token != "tok" || len(first.Files) != 1 || first.Files[0].SHA256 != "aa" {
		t.Fatalf("snapshot extraction facts = %+v / %+v", first.Credentials, first.Files)
	}
	if again := an.Snapshot(); len(again.Credentials) != 1 || len(again.Files) != 1 {
		t.Errorf("second snapshot extraction facts = %d/%d", len(again.Credentials), len(again.Files))
	}
	an.ResetBatch()
	if cleared := an.Snapshot(); len(cleared.Credentials) != 0 || len(cleared.Files) != 0 {
		t.Errorf("extraction facts after ResetBatch = %+v / %+v", cleared.Credentials, cleared.Files)
	}
	an.Observe(&decode.Result{
		Packet:      model.Packet{Seq: 2, TSNs: model.Int64(2000)},
		Credentials: []model.Credential{{Seq: 2, TSNs: 2000, Source: "ftp", Username: "bob"}},
	})
	taken := an.Take()
	if len(taken.Credentials) != 1 || taken.Credentials[0].Source != "ftp" || len(taken.Files) != 0 {
		t.Errorf("Take extraction facts = %+v / %+v", taken.Credentials, taken.Files)
	}
}
```

`internal/store/extract_test.go`（完整文件）：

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

	"github.com/sre-zone/acapa/internal/model"
)

func TestCredentialReport(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "creds")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(offset time.Duration) int64 { return ts.Add(offset).UnixNano() }
	port := func(p uint16) *uint16 { return &p }
	creds := []model.Credential{
		{Seq: 1, TSNs: at(0), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40000), DstPort: port(80),
			Source: "http_bearer", Token: "tok-1", Detail: "Authorization: Bearer"},
		{Seq: 1, TSNs: at(0), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40000), DstPort: port(80),
			Source: "http_form", Username: "alice", Password: "secret", Detail: "user,password"},
		{Seq: 2, TSNs: at(time.Second), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40001), DstPort: port(80),
			Source: "http_cookie", Token: "session=abc", Detail: "Cookie"},
		{Seq: 3, TSNs: at(2 * time.Second), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40002), DstPort: port(21),
			Source: "ftp", Username: "bob", Password: "hunter2", Detail: "USER,PASS"},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{Credentials: creds}); err != nil {
		t.Fatal(err)
	}
	report, err := s.CredentialReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 4 || report.WithPassword != 2 || report.WithToken != 2 || len(report.Items) != 4 {
		t.Fatalf("credential report = %+v", report)
	}
	first := report.Items[0]
	if first.Seq != 1 || first.Source != "http_bearer" || first.Token != "tok-1" || first.Password != "" ||
		first.SrcIP != "10.0.0.1" || first.DstIP != "10.0.0.2" || first.SrcPort == nil || *first.SrcPort != 40000 ||
		first.DstPort == nil || *first.DstPort != 80 || !first.Timestamp.Time.Equal(ts) {
		t.Errorf("first credential = %+v", first)
	}
	if second := report.Items[1]; second.Source != "http_form" || second.Username != "alice" || second.Password != "secret" || second.Seq != 1 {
		t.Errorf("second credential (same seq order) = %+v", second)
	}
	if fourth := report.Items[3]; fourth.Source != "ftp" || fourth.Username != "bob" || fourth.Password != "hunter2" || fourth.Detail != "USER,PASS" {
		t.Errorf("fourth credential = %+v", fourth)
	}
	page, err := s.CredentialReport(ctx, c.ID, 2, 1)
	if err != nil || page.Total != 4 || page.WithPassword != 2 || page.WithToken != 2 || len(page.Items) != 2 ||
		page.Items[0].Source != "http_form" || page.Items[1].Source != "http_cookie" {
		t.Errorf("paged credential report = %+v, %v", page, err)
	}
	emptyCapture := createCapture(t, s, "empty")
	empty, err := s.CredentialReport(ctx, emptyCapture.ID, 10, 0)
	if err != nil || empty.Total != 0 || empty.WithPassword != 0 || empty.WithToken != 0 || empty.Items == nil || len(empty.Items) != 0 {
		t.Errorf("empty credential report = %+v, %v", empty, err)
	}
	zero, err := s.CredentialReport(ctx, c.ID, 0, 0)
	if err != nil || zero.Total != 4 || zero.WithPassword != 2 || zero.WithToken != 2 || zero.Items == nil || len(zero.Items) != 0 {
		t.Errorf("zero-limit credential report = %+v, %v", zero, err)
	}
	negOffset, err := s.CredentialReport(ctx, c.ID, 2, -3)
	if err != nil || negOffset.Total != 4 || len(negOffset.Items) != 2 || negOffset.Items[0].Source != "http_bearer" || negOffset.Items[1].Source != "http_form" {
		t.Errorf("negative-offset credential report = %+v, %v", negOffset, err)
	}
	if _, err := s.CredentialReport(ctx, 999, 10, 0); err == nil {
		t.Error("missing capture credential report succeeded")
	}
}

func TestFileReportAndDownload(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "files")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	files := []model.ExtractedFile{
		{Seq: 1, TSNs: ts.UnixNano(), Source: "http", Filename: "a.txt", ContentType: "text/plain",
			Size: 3, SHA256: "aa", Magic: "text/plain; charset=utf-8", Data: []byte("abc")},
		{Seq: 2, TSNs: ts.Add(time.Second).UnixNano(), Source: "http", Filename: "b.bin", ContentType: "application/octet-stream",
			Size: 4, SHA256: "bb", Magic: "application/octet-stream", Data: []byte{1, 2, 3, 4}},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{Files: files}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{Files: []model.ExtractedFile{{
		Seq: 5, TSNs: ts.Add(5 * time.Second).UnixNano(), Source: "http", Filename: "changed.txt", Size: 1, SHA256: "aa", Data: []byte("z"),
	}}}); err != nil {
		t.Fatal(err)
	}
	report, err := s.FileReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 2 || report.TotalBytes != 7 || len(report.Items) != 2 {
		t.Fatalf("file report = %+v", report)
	}
	first := report.Items[0]
	if first.Seq != 1 || first.Filename != "a.txt" || first.ContentType != "text/plain" || first.Size != 3 ||
		first.SHA256 != "aa" || first.Magic != "text/plain; charset=utf-8" || first.Source != "http" || !first.Timestamp.Time.Equal(ts) {
		t.Errorf("first file = %+v", first)
	}
	if second := report.Items[1]; second.Seq != 2 || second.Filename != "b.bin" || second.Size != 4 || second.SHA256 != "bb" {
		t.Errorf("second file = %+v", second)
	}
	page, err := s.FileReport(ctx, c.ID, 1, 1)
	if err != nil || page.Total != 2 || page.TotalBytes != 7 || len(page.Items) != 1 || page.Items[0].SHA256 != "bb" {
		t.Errorf("paged file report = %+v, %v", page, err)
	}
	empty, err := s.FileReport(ctx, createCapture(t, s, "empty").ID, 10, 0)
	if err != nil || empty.Total != 0 || empty.TotalBytes != 0 || empty.Items == nil || len(empty.Items) != 0 {
		t.Errorf("empty file report = %+v, %v", empty, err)
	}
	zero, err := s.FileReport(ctx, c.ID, 0, 0)
	if err != nil || zero.Total != 2 || zero.TotalBytes != 7 || zero.Items == nil || len(zero.Items) != 0 {
		t.Errorf("zero-limit file report = %+v, %v", zero, err)
	}
	if _, err := s.FileReport(ctx, 999, 10, 0); err == nil {
		t.Error("missing capture file report succeeded")
	}

	download, err := s.FileDownload(ctx, c.ID, "AA")
	if err != nil || download.Filename != "a.txt" || download.ContentType != "text/plain" || !bytes.Equal(download.Data, []byte("abc")) {
		t.Errorf("FileDownload aa = %+v, %v", download, err)
	}
	download, err = s.FileDownload(ctx, c.ID, "bb")
	if err != nil || download.Filename != "b.bin" || !bytes.Equal(download.Data, []byte{1, 2, 3, 4}) {
		t.Errorf("FileDownload bb = %+v, %v", download, err)
	}
	if _, err := s.FileDownload(ctx, c.ID, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("FileDownload missing digest error = %v, want ErrNotFound", err)
	}
	if _, err := s.FileDownload(ctx, 999, "aa"); !errors.Is(err, ErrNotFound) {
		t.Errorf("FileDownload missing capture error = %v, want ErrNotFound", err)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/analyze ./internal/store`

Expected: FAIL（`Analyzer` 未累计提取字段，`Store.CredentialReport`/`FileReport`/`FileDownload` 未定义）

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
	credentials  []model.Credential
	files        []model.ExtractedFile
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
	a.credentials = append(a.credentials, res.Credentials...)
	if res.File != nil {
		a.files = append(a.files, *res.File)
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
	facts.TLSMessages = append([]model.TLSMessage(nil), a.tlsMessages...)
	facts.Certificates = append([]model.Certificate(nil), a.certificates...)
	facts.Credentials = append([]model.Credential(nil), a.credentials...)
	facts.Files = append([]model.ExtractedFile(nil), a.files...)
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
	a.credentials = nil
	a.files = nil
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

`internal/store/extract.go`（完整文件）：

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
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

// CredentialReport lists a capture's extracted plaintext credentials and their password/token counts.
func (s *Store) CredentialReport(ctx context.Context, captureID int64, limit, offset int) (*model.CredentialReport, error) {
	out := &model.CredentialReport{Items: []model.CredentialInfo{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*),
			COALESCE(SUM(CASE WHEN password <> '' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN token <> '' THEN 1 ELSE 0 END), 0)
		FROM capture_credentials WHERE capture_id = ?`, captureID).Scan(&out.Total, &out.WithPassword, &out.WithToken); err != nil {
		return out, fmt.Errorf("count credentials of capture %d: %w", captureID, err)
	}
	if limit <= 0 {
		return out, nil
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.db.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, src_port, dst_port, source, username, password, token, detail
		FROM capture_credentials WHERE capture_id = ? ORDER BY seq, id LIMIT ? OFFSET ?`, captureID, limit, offset)
	if err != nil {
		return out, fmt.Errorf("query credentials of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			c                model.CredentialInfo
			tsNS             int64
			srcPort, dstPort sql.NullInt64
		)
		if err := rows.Scan(&c.Seq, &tsNS, &c.SrcIP, &c.DstIP, &srcPort, &dstPort, &c.Source, &c.Username,
			&c.Password, &c.Token, &c.Detail); err != nil {
			return out, fmt.Errorf("scan credential of capture %d: %w", captureID, err)
		}
		if tsNS > 0 {
			c.Timestamp = model.NewNanoTime(time.Unix(0, tsNS).UTC())
		}
		c.SrcPort, c.DstPort = portNull(srcPort), portNull(dstPort)
		out.Items = append(out.Items, c)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query credentials of capture %d: %w", captureID, err)
	}
	return out, nil
}

// FileReport lists metadata of a capture's extracted files and their total size.
func (s *Store) FileReport(ctx context.Context, captureID int64, limit, offset int) (*model.FileReport, error) {
	out := &model.FileReport{Items: []model.FileInfo{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(size), 0) FROM capture_files WHERE capture_id = ?`,
		captureID).Scan(&out.Total, &out.TotalBytes); err != nil {
		return out, fmt.Errorf("count files of capture %d: %w", captureID, err)
	}
	if limit <= 0 {
		return out, nil
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.db.QueryContext(ctx, `SELECT seq, ts_ns, source, filename, content_type, size, sha256, magic
		FROM capture_files WHERE capture_id = ? ORDER BY seq, sha256 LIMIT ? OFFSET ?`, captureID, limit, offset)
	if err != nil {
		return out, fmt.Errorf("query files of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			f    model.FileInfo
			tsNS int64
		)
		if err := rows.Scan(&f.Seq, &tsNS, &f.Source, &f.Filename, &f.ContentType, &f.Size, &f.SHA256, &f.Magic); err != nil {
			return out, fmt.Errorf("scan file of capture %d: %w", captureID, err)
		}
		if tsNS > 0 {
			f.Timestamp = model.NewNanoTime(time.Unix(0, tsNS).UTC())
		}
		out.Items = append(out.Items, f)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query files of capture %d: %w", captureID, err)
	}
	return out, nil
}

// FileDownload returns the stored filename, content type and bytes of one extracted file.
func (s *Store) FileDownload(ctx context.Context, captureID int64, sha256 string) (*model.FileDownload, error) {
	if err := s.captureExists(ctx, captureID); err != nil {
		return nil, err
	}
	var f model.FileDownload
	err := s.db.QueryRowContext(ctx, `SELECT filename, content_type, data FROM capture_files WHERE capture_id = ? AND sha256 = ?`,
		captureID, strings.ToLower(strings.TrimSpace(sha256))).Scan(&f.Filename, &f.ContentType, &f.Data)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query file %q of capture %d: %w", sha256, captureID, err)
	}
	return &f, nil
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `go test ./...`

Expected: PASS（Go 顶层 `--- PASS` 282 行）

- [ ] **Step 5: 提交**

```bash
git add internal/analyze/analyze.go internal/analyze/app_test.go internal/store/facts.go internal/store/extract.go internal/store/extract_test.go
git commit -m "feat: store credential and file reports"
```

---

### Task 5: 凭据与文件 HTTP API

**Files:**
- Modify: `internal/api/api.go`
- Modify: `internal/api/app.go`
- Modify: `internal/api/app_test.go`
- Create: `internal/ingest/extract_e2e_test.go`

**Interfaces:**
- Consumes: Task 4 的 `Store.CredentialReport`/`FileReport`/`FileDownload` 与 `model` 报表类型；既有 `pathID`/`queryInt`/`storeError`/`isSHA256Hex` 与 405 方法表约定。
- Produces: `GET /api/v1/captures/{id}/app/credentials`、`GET .../app/files`、`GET .../app/files/{sha}/download`（64 位十六进制校验、安全 Content-Type/文件名、nosniff、原始字节）；相应 405 方法表；真实上传→worker→报表/下载端到端测试。

暴露凭据/文件查询与下载 API：沿用分页与错误契约新增三个 GET 路由，文件下载校验摘要与响应头并回退不安全 Content-Type；补真实上传解析链路的端到端验证。

- [ ] **Step 1: 写失败测试**

API 测试覆盖凭据报表/文件报表 JSON、分页/offset 越界、错误参数 400、缺失捕获 404、方法错误 405 `Allow: GET`、文件下载字节/Content-Type/Content-Disposition 文件名清洗与不安全类型回退/nosniff/大小写摘要/坏或缺失摘要；ingest e2e 测试走上传 4 帧凭据 pcap 验证 6 条凭据、1 个文件与下载逐字节一致。RED 时路由未注册导致断言失败。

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
		Credentials: []model.Credential{
			{Seq: 1, TSNs: at(0), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40000), DstPort: port(80),
				Source: "http_bearer", Token: "tok-test", Detail: "Authorization: Bearer"},
			{Seq: 2, TSNs: at(time.Second), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40000), DstPort: port(80),
				Source: "http_form", Username: "alice", Password: "secret", Detail: "username,password"},
		},
		Files: []model.ExtractedFile{
			{Seq: 1, TSNs: at(0), Source: "http", Filename: "secret.txt", ContentType: "text/plain", Size: 11,
				SHA256: strings.Repeat("c", 64), Magic: "text/plain; charset=utf-8", Data: []byte("hello world")},
			{Seq: 2, TSNs: at(time.Second), Source: "http", Filename: "../../evil \"x\".bin", ContentType: "text/plain\r\nX-Evil: 1", Size: 2,
				SHA256: strings.Repeat("d", 64), Magic: "application/octet-stream", Data: []byte{1, 2}},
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
	wantError(t, call(t, h, http.MethodGet, base+"certs/"+strings.Repeat("z", 64)+"/download"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"certs/"+strings.Repeat("b", 64)+"/download"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/app/certs/"+sha+"/download"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodPost, base+"certs/"+sha+"/download"), http.StatusMethodNotAllowed, "method_not_allowed")
}

func TestAppExtractionAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedAppAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/app/"
	fileSHA := strings.Repeat("c", 64)
	secondSHA := strings.Repeat("d", 64)

	var credReport model.CredentialReport
	res := call(t, h, http.MethodGet, base+"credentials")
	if res.status != http.StatusOK {
		t.Fatalf("credential report = %d %s", res.status, res.body)
	}
	decode(t, res, &credReport)
	if credReport.Total != 2 || credReport.WithPassword != 1 || credReport.WithToken != 1 || len(credReport.Items) != 2 ||
		credReport.Items[0].Source != "http_bearer" || credReport.Items[0].Token != "tok-test" ||
		credReport.Items[1].Source != "http_form" || credReport.Items[1].Username != "alice" || credReport.Items[1].Password != "secret" {
		t.Errorf("credential report = %+v", credReport)
	}
	var emptyCreds model.CredentialReport
	res = call(t, h, http.MethodGet, base+"credentials?limit=1&offset=5")
	if res.status != http.StatusOK {
		t.Fatalf("offset credential report = %d %s", res.status, res.body)
	}
	decode(t, res, &emptyCreds)
	if emptyCreds.Total != 2 || len(emptyCreds.Items) != 0 || emptyCreds.Items == nil {
		t.Errorf("offset credential report = %+v", emptyCreds)
	}

	var fileReport model.FileReport
	res = call(t, h, http.MethodGet, base+"files")
	if res.status != http.StatusOK {
		t.Fatalf("file report = %d %s", res.status, res.body)
	}
	decode(t, res, &fileReport)
	if fileReport.Total != 2 || fileReport.TotalBytes != 13 || len(fileReport.Items) != 2 ||
		fileReport.Items[0].Filename != "secret.txt" || fileReport.Items[0].Size != 11 || fileReport.Items[0].SHA256 != fileSHA {
		t.Errorf("file report = %+v", fileReport)
	}
	var emptyFiles model.FileReport
	res = call(t, h, http.MethodGet, base+"files?limit=1&offset=5")
	if res.status != http.StatusOK {
		t.Fatalf("offset file report = %d %s", res.status, res.body)
	}
	decode(t, res, &emptyFiles)
	if emptyFiles.Total != 2 || emptyFiles.TotalBytes != 13 || len(emptyFiles.Items) != 0 || emptyFiles.Items == nil {
		t.Errorf("offset file report = %+v", emptyFiles)
	}

	rawGet := func(target string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		return rec
	}
	rec := rawGet(base + "files/" + fileSHA + "/download")
	if rec.Code != http.StatusOK || rec.Body.String() != "hello world" {
		t.Fatalf("file download = %d %q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/plain" {
		t.Errorf("file download Content-Type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="capture-`+id(c.ID)+`-file-`+fileSHA+`-secret.txt"` {
		t.Errorf("file download Content-Disposition = %q", cd)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("file download lacks nosniff")
	}
	rec = rawGet(base + "files/" + strings.ToUpper(secondSHA) + "/download")
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), []byte{1, 2}) {
		t.Errorf("uppercase second file download = %d %v", rec.Code, rec.Body.Bytes())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Errorf("unsafe second Content-Type = %q, want application/octet-stream", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="capture-`+id(c.ID)+`-file-`+secondSHA+`-evil__x_.bin"` {
		t.Errorf("sanitized second Content-Disposition = %q", cd)
	}

	for _, target := range []string{
		base + "credentials?limit=0", base + "credentials?limit=1001", base + "credentials?offset=-1",
		base + "files?limit=0", base + "files?limit=1001", base + "files?offset=-1",
	} {
		wantError(t, call(t, h, http.MethodGet, target), http.StatusBadRequest, "bad_request")
	}
	for _, path := range []string{"credentials", "files"} {
		wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/app/"+path), http.StatusNotFound, "not_found")
		wantError(t, call(t, h, http.MethodPost, base+path), http.StatusMethodNotAllowed, "method_not_allowed")
		res := call(t, h, http.MethodDelete, base+path)
		if allow := res.header.Get("Allow"); allow != "GET" {
			t.Errorf("DELETE %s Allow = %q, want GET", path, allow)
		}
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/abc/app/files"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"files/short/download"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"files/"+strings.Repeat("z", 64)+"/download"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"files/"+strings.Repeat("e", 64)+"/download"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/app/files/"+fileSHA+"/download"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodPost, base+"files/"+fileSHA+"/download"), http.StatusMethodNotAllowed, "method_not_allowed")
}
```

`internal/ingest/extract_e2e_test.go`（完整文件）：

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
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestE2ECredentialsAndFiles(t *testing.T) {
	e := newEnv(t)
	svc := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	srv := e.serve(t, svc)
	e.run(t, svc)

	tcp := func(sport, dport uint16) *layers.TCP {
		v := testpackets.TCP(sport, dport)
		v.PSH, v.ACK = true, true
		return v
	}
	request1 := []byte("POST /login HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer tok-123\r\n" +
		"Cookie: session=cookie-123\r\nContent-Type: application/x-www-form-urlencoded\r\n" +
		"Content-Length: 26\r\n\r\nuser=alice&password=secret")
	response1 := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" +
		"Content-Disposition: attachment; filename=\"secret.txt\"\r\nSet-Cookie: sid=set-123; HttpOnly\r\n" +
		"Content-Length: 11\r\n\r\nhello world")
	request2 := []byte("GET /auth HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n")
	frames := [][]byte{
		testpackets.Build(
			testpackets.Ethernet(layers.EthernetTypeIPv4),
			testpackets.IPv4(layers.IPProtocolTCP),
			tcp(40000, 80),
			gopacket.Payload(request1),
		),
		testpackets.Build(
			testpackets.Ethernet(layers.EthernetTypeIPv4),
			reversedIPv4(layers.IPProtocolTCP),
			tcp(80, 40000),
			gopacket.Payload(response1),
		),
		testpackets.Build(
			testpackets.Ethernet(layers.EthernetTypeIPv4),
			testpackets.IPv4(layers.IPProtocolTCP),
			tcp(40001, 80),
			gopacket.Payload(request2),
		),
		testpackets.Build(
			testpackets.Ethernet(layers.EthernetTypeIPv4),
			testpackets.IPv4(layers.IPProtocolTCP),
			tcp(40002, 21),
			gopacket.Payload([]byte("USER bob\r\nPASS hunter2\r\n")),
		),
	}
	c := e.upload(t, srv, "extract.pcap", buildPcap(t, frames), "")
	e.waitStatus(t, srv, c.ID, model.StatusCompleted)

	base := "/api/v1/captures/" + strconv.FormatInt(c.ID, 10)
	var credReport model.CredentialReport
	if code := getJSON(t, srv, http.MethodGet, base+"/app/credentials", &credReport); code != http.StatusOK {
		t.Fatalf("GET app/credentials = %d, want 200", code)
	}
	if credReport.Total != 6 || credReport.WithPassword != 3 || credReport.WithToken != 3 || len(credReport.Items) != 6 {
		t.Fatalf("credential report = %+v, want 6 rows (3 passwords, 3 tokens)", credReport)
	}
	wantSources := []string{"http_bearer", "http_cookie", "http_form", "http_set_cookie", "http_basic", "ftp"}
	for i, want := range wantSources {
		if credReport.Items[i].Source != want {
			t.Errorf("credential[%d] source = %q, want %q (row %+v)", i, credReport.Items[i].Source, want, credReport.Items[i])
		}
	}
	if credReport.Items[0].Token != "tok-123" || credReport.Items[2].Username != "alice" || credReport.Items[2].Password != "secret" ||
		credReport.Items[3].Token != "sid=set-123; HttpOnly" || credReport.Items[4].Username != "alice" || credReport.Items[4].Password != "secret" ||
		credReport.Items[5].Username != "bob" || credReport.Items[5].Password != "hunter2" || credReport.Items[5].Detail != "USER,PASS" {
		t.Errorf("credential values = %+v", credReport.Items)
	}

	var fileReport model.FileReport
	if code := getJSON(t, srv, http.MethodGet, base+"/app/files", &fileReport); code != http.StatusOK {
		t.Fatalf("GET app/files = %d, want 200", code)
	}
	if fileReport.Total != 1 || fileReport.TotalBytes != 11 || len(fileReport.Items) != 1 {
		t.Fatalf("file report = %+v, want 1 file of 11 bytes", fileReport)
	}
	file := fileReport.Items[0]
	if file.Filename != "secret.txt" || file.ContentType != "text/plain" || file.Size != 11 ||
		file.Magic != "text/plain; charset=utf-8" || file.Source != "http" || len(file.SHA256) != 64 {
		t.Errorf("file report item = %+v", file)
	}

	resp, err := http.Get(srv.URL + base + "/app/files/" + strings.ToUpper(file.SHA256) + "/download")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "hello world" {
		t.Fatalf("file download = %d %q, want 200 hello world", resp.StatusCode, body)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.HasSuffix(cd, "-secret.txt\"") {
		t.Errorf("file download Content-Disposition = %q", cd)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/api ./internal/ingest`

Expected: FAIL（新 API 路由返回 404，下载不可用）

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
	"mime"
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

func (a *API) appCredentials(w http.ResponseWriter, r *http.Request) {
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
	report, err := a.store.CredentialReport(r.Context(), captureID, limit, offset)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (a *API) appFiles(w http.ResponseWriter, r *http.Request) {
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
	report, err := a.store.FileReport(r.Context(), captureID, limit, offset)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func safeDownloadStem(name string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		if b.Len() >= 80 {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	stem := strings.Trim(b.String(), "._")
	if stem == "" {
		return "download"
	}
	return stem
}

func safeContentType(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 255 || strings.ContainsAny(value, "\r\n") {
		return "application/octet-stream"
	}
	if _, _, err := mime.ParseMediaType(value); err != nil {
		return "application/octet-stream"
	}
	return value
}

func (a *API) appFileDownload(w http.ResponseWriter, r *http.Request) {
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
	file, err := a.store.FileDownload(r.Context(), captureID, sha)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, &Error{Status: http.StatusNotFound, Code: "not_found",
				Message: fmt.Sprintf("file %s not found in capture %d", strings.ToLower(sha), captureID)})
			return
		}
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	var filename string
	if file.Filename == "" {
		filename = "capture-" + strconv.FormatInt(captureID, 10) + "-file-" + strings.ToLower(sha) + "-download"
	} else {
		filename = "capture-" + strconv.FormatInt(captureID, 10) + "-file-" + strings.ToLower(sha) + "-" + safeDownloadStem(file.Filename)
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", safeContentType(file.ContentType))
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(file.Data)
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `go test ./...`

Expected: PASS（Go 顶层 `--- PASS` 284 行）

- [ ] **Step 5: 提交**

```bash
git add internal/api/api.go internal/api/app.go internal/api/app_test.go internal/ingest/extract_e2e_test.go
git commit -m "feat: expose credential and file API"
```

---

### Task 6: 前端提取类型、API 客户端与下钻辅助

**Files:**
- Modify: `web/src/api/types.ts`
- Modify: `web/src/api/app.ts`
- Modify: `web/src/lib/app.ts`
- Modify: `web/src/lib/app.test.ts`

**Interfaces:**
- Consumes: Task 5 的 API JSON 契约（CredentialReport/FileReport/文件下载路径）；既有 `apiGet`/`pageQuery`/`quoteFilterValue` 与前端类型风格。
- Produces: `CredentialInfo/CredentialReport/FileInfo/FileReport` 类型；`getCredentialReport`/`getFileReport`/`fileDownloadURL`；`credentialFilter(tx)` 及单元测试。

先落前端数据契约与辅助函数：增加凭据/文件类型、API 客户端函数、文件下载地址构造与凭据下钻过滤器，并用 Vitest 固定表达式行为。

- [ ] **Step 1: 写失败测试**

Vitest 测试覆盖凭据过滤表达式（两端 IP、去重 TCP 端口、HTTP/FTP 协议谓词、空端口/空端点降级）。RED 时 `credentialFilter` 未导出导致测试套件失败。

`web/src/lib/app.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import type { CredentialInfo, DNSTransaction, HTTPTransaction, TLSSession } from '../api/types';
import { credentialFilter, dnsTransactionFilter, httpTransactionFilter, quoteFilterValue, tlsSessionFilter } from './app';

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

describe('credential packet filter expressions', () => {
  const cred: CredentialInfo = {
    seq: 1,
    timestamp: '2026-07-29T11:58:42Z',
    src_ip: '10.0.0.1',
    dst_ip: '10.0.0.2',
    src_port: 40000,
    dst_port: 80,
    source: 'http_bearer',
    username: '',
    password: '',
    token: 'tok-123',
    detail: 'Authorization: Bearer',
  };

  it('builds HTTP and FTP credential packet filters with unique ports', () => {
    expect(credentialFilter(cred)).toBe(
      'ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && tcp.port==40000 && tcp.port==80 && http',
    );
    expect(credentialFilter({ ...cred, source: 'ftp', dst_port: 21 })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && tcp.port==40000 && tcp.port==21 && ftp',
    );
    expect(credentialFilter({ ...cred, src_port: 80, dst_port: 80 })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && tcp.port==80 && http',
    );
    expect(credentialFilter({ ...cred, src_port: null, dst_port: null })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && http',
    );
    expect(credentialFilter({ ...cred, src_ip: '', dst_ip: '', src_port: null, dst_port: null, source: 'ftp' })).toBe('ftp');
    expect(credentialFilter({ ...cred, src_ip: '', dst_ip: '', src_port: null, dst_port: null })).toBe('http');
  });
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm test`

Expected: FAIL（`credentialFilter` 未从 `../../lib/app` 导出）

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
```

`web/src/api/app.ts`（完整文件）：

```ts
import { apiGet } from './client';
import type { CertificateReport, CredentialReport, DNSReport, FileReport, HTTPReport, TLSReport } from './types';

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

export function getCredentialReport(captureId: number, options: AppPageOptions = {}): Promise<CredentialReport> {
  return apiGet<CredentialReport>(`/api/v1/captures/${captureId}/app/credentials?${pageQuery(options)}`);
}

export function getFileReport(captureId: number, options: AppPageOptions = {}): Promise<FileReport> {
  return apiGet<FileReport>(`/api/v1/captures/${captureId}/app/files?${pageQuery(options)}`);
}

export function fileDownloadURL(captureId: number, sha256: string): string {
  return `/api/v1/captures/${captureId}/app/files/${encodeURIComponent(sha256)}/download`;
}
```

`web/src/lib/app.ts`（完整文件）：

```ts
import type { CredentialInfo, DNSTransaction, HTTPTransaction, TLSSession } from '../api/types';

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

export function credentialFilter(tx: CredentialInfo): string {
  const parts: string[] = [];
  if (tx.src_ip && tx.dst_ip) {
    parts.push(`ip.addr==${tx.src_ip}`, `ip.addr==${tx.dst_ip}`);
  }
  const ports = new Set<number>();
  if (tx.src_port !== null) ports.add(tx.src_port);
  if (tx.dst_port !== null) ports.add(tx.dst_port);
  for (const port of ports) parts.push(`tcp.port==${port}`);
  const proto = tx.source === 'ftp' ? 'ftp' : 'http';
  if (parts.length > 0) parts.push(proto);
  return parts.length > 0 ? parts.join(' && ') : proto;
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build`

Expected: PASS（TypeScript 无错误；Vitest 13 个文件 62 个测试；构建成功）

- [ ] **Step 5: 提交**

```bash
git add web/src/api/types.ts web/src/api/app.ts web/src/lib/app.ts web/src/lib/app.test.ts
git commit -m "feat: add extraction web types and filter helper"
```

---

### Task 7: 明文凭据与文件页面、侧栏入口与 Playwright 验收

**Files:**
- Create: `web/src/pages/workspace/AppCredentials/index.tsx`
- Create: `web/src/pages/workspace/AppFiles/index.tsx`
- Modify: `web/src/pages/workspace/index.tsx`
- Modify: `web/src/App.tsx`
- Modify: `web/e2e/fixtures.ts`
- Modify: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: Task 6 的类型/API/`credentialFilter`/`fileDownloadURL`；既有工作区侧栏/路由与 Playwright 夹具/验收流程（需先 `pnpm build` 让嵌入前端生效）。
- Produces: “明文凭据”页面（KPI/来源标签/表格/服务端分页/行下钻）与“提取的文件”页面（KPI/元数据/下载）；侧栏/路由入口；4 帧凭据文件夹具与第三个 Playwright 验收用例。

实现明文凭据与提取文件页面并接入工作区导航：展示凭据/令牌与文件元数据，支持点击凭据行下钻数据包和下载文件字节；补充独立夹具的浏览器验收。

- [ ] **Step 1: 写失败测试**

Playwright 新增独立用例上传 4 帧凭据 pcap（HTTP Bearer+Cookie+表单请求、Set-Cookie+`secret.txt` 响应、HTTP Basic 请求、FTP USER/PASS），断言凭据页 6 行及关键值/来源/KPI、首行点击过滤出 2 包、文件页 1 行（`secret.txt`/`text/plain`/11 B/魔数）与下载文件名和字节 `hello world`；既有 2 个验收用例保留。RED 时侧栏入口尚未实现，新用例定位超时失败。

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
```

`web/e2e/acceptance.spec.ts`（完整文件）：

```ts
import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { buildCredsPcap, buildDemoPcap, buildTLSPcap } from './fixtures';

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

  await credRows.first().click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 2 个包')).toBeVisible();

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
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && npx tsc --noEmit && pnpm exec playwright test --grep "extract plaintext credentials" --timeout 5000`

Expected: FAIL（`明文凭据` 侧栏入口不存在，定位超时失败）

- [ ] **Step 3: 写实现**

实现对应生产文件（完整文件如下），保持既有代码风格与许可头。

`web/src/pages/workspace/AppCredentials/index.tsx`（完整文件）：

```tsx
import { useState } from 'react';
import { Alert, Card, Empty, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { getCredentialReport } from '../../../api/app';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, CredentialInfo } from '../../../api/types';
import { credentialFilter } from '../../../lib/app';
import { formatCount } from '../../../lib/format';

const SOURCE_LABELS: Record<string, { label: string; color: string }> = {
  http_basic: { label: 'HTTP Basic', color: 'blue' },
  http_bearer: { label: 'HTTP Bearer', color: 'purple' },
  http_cookie: { label: 'HTTP Cookie', color: 'cyan' },
  http_set_cookie: { label: 'HTTP Set-Cookie', color: 'geekblue' },
  http_form: { label: 'HTTP 表单', color: 'gold' },
  ftp: { label: 'FTP', color: 'orange' },
};

function sourceTag(source: string) {
  const item = SOURCE_LABELS[source];
  return <Tag color={item?.color}>{item?.label ?? (source || '—')}</Tag>;
}

function endpoint(ip: string, port: number | null): string {
  if (!ip) return '—';
  return port === null ? ip : `${ip}:${port}`;
}

export default function AppCredentials() {
  const capture = useOutletContext<Capture>();
  const navigate = useNavigate();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const query = useQuery({
    queryKey: ['app', 'credentials', capture.id, page, pageSize],
    queryFn: () => getCredentialReport(capture.id, { limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });

  const columns: TableProps<CredentialInfo>['columns'] = [
    { title: '序号', key: 'seq', width: 70, align: 'right', render: (_, tx) => <span className="mono">{tx.seq}</span> },
    { title: '来源', key: 'source', width: 140, render: (_, tx) => sourceTag(tx.source) },
    { title: '客户端', key: 'client', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.src_ip, tx.src_port)}</span> },
    { title: '服务器', key: 'server', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.dst_ip, tx.dst_port)}</span> },
    { title: '用户名', key: 'username', width: 140, ellipsis: true, render: (_, tx) => <span className="mono">{tx.username || '—'}</span> },
    { title: '密码', key: 'password', width: 160, ellipsis: true, render: (_, tx) => <span className="mono">{tx.password || '—'}</span> },
    { title: '令牌', key: 'token', ellipsis: true, render: (_, tx) => <span className="mono" title={tx.token}>{tx.token || '—'}</span> },
    { title: '详情', key: 'detail', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{tx.detail || '—'}</span> },
  ];

  const staleErrorAlert = query.isError && query.data && (
    <Alert
      type="error"
      showIcon
      message="加载明文凭据失败"
      description={errorMessage(query.error)}
      style={{ marginBottom: 12 }}
    />
  );

  let body;
  if (query.isPending && !query.data) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (query.isError && !query.data) {
    body = <Alert type="error" showIcon message="加载明文凭据失败" description={errorMessage(query.error)} />;
  } else if (!query.data || query.data.total === 0) {
    body = (
      <>
        {staleErrorAlert}
        <Empty description="暂无明文凭据数据" />
      </>
    );
  } else {
    body = (
      <>
        {staleErrorAlert}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">凭据总数</div><div className="kpi-value mono">{formatCount(query.data.total)}</div></div>
          <div className="kpi-card"><div className="kpi-label">含密码</div><div className="kpi-value mono">{formatCount(query.data.with_password)}</div></div>
          <div className="kpi-card"><div className="kpi-label">含令牌</div><div className="kpi-value mono">{formatCount(query.data.with_token)}</div></div>
        </div>
        <Table<CredentialInfo>
          rowKey={(tx) => `${tx.seq}-${tx.source}-${tx.username}-${tx.token}`}
          size="small"
          className="packet-table"
          columns={columns}
          dataSource={query.data.items}
          loading={query.isFetching}
          onRow={(tx) => ({
            onClick: () =>
              navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: credentialFilter(tx) }).toString()}`),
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
    <Card title="明文凭据" extra={<span className="page-subtitle">从 HTTP 与 FTP 单包载荷提取；点击行查看相关数据包</span>}>
      {body}
    </Card>
  );
}
```

`web/src/pages/workspace/AppFiles/index.tsx`（完整文件）：

```tsx
import { useState } from 'react';
import { Alert, Card, Empty, Spin, Table } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { fileDownloadURL, getFileReport } from '../../../api/app';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, FileInfo } from '../../../api/types';
import { formatBytes, formatCount } from '../../../lib/format';

function shortDigest(sha: string): string {
  return sha.length > 16 ? `${sha.slice(0, 16)}…` : sha;
}

export default function AppFiles() {
  const capture = useOutletContext<Capture>();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const query = useQuery({
    queryKey: ['app', 'files', capture.id, page, pageSize],
    queryFn: () => getFileReport(capture.id, { limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });

  const columns: TableProps<FileInfo>['columns'] = [
    { title: '序号', key: 'seq', width: 70, align: 'right', render: (_, file) => <span className="mono">{file.seq}</span> },
    { title: '文件名', key: 'filename', width: 200, ellipsis: true, render: (_, file) => <span className="mono" title={file.filename}>{file.filename || '—'}</span> },
    { title: '来源', key: 'source', width: 80, render: (_, file) => <span className="mono">{file.source || '—'}</span> },
    { title: '类型', key: 'content_type', width: 180, ellipsis: true, render: (_, file) => <span className="mono" title={file.content_type}>{file.content_type || '—'}</span> },
    { title: '大小', key: 'size', width: 100, align: 'right', render: (_, file) => <span className="mono">{formatBytes(file.size)}</span> },
    { title: '魔数', key: 'magic', width: 190, ellipsis: true, render: (_, file) => <span className="mono" title={file.magic}>{file.magic || '—'}</span> },
    {
      title: 'SHA-256',
      key: 'sha',
      width: 170,
      render: (_, file) => <span className="mono" title={file.sha256}>{shortDigest(file.sha256)}</span>,
    },
    {
      title: '操作',
      key: 'download',
      width: 80,
      render: (_, file) => (
        <a href={fileDownloadURL(capture.id, file.sha256)} download>
          下载
        </a>
      ),
    },
  ];

  const staleErrorAlert = query.isError && query.data && (
    <Alert
      type="error"
      showIcon
      message="加载文件列表失败"
      description={errorMessage(query.error)}
      style={{ marginBottom: 12 }}
    />
  );

  let body;
  if (query.isPending && !query.data) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (query.isError && !query.data) {
    body = <Alert type="error" showIcon message="加载文件列表失败" description={errorMessage(query.error)} />;
  } else if (!query.data || query.data.total === 0) {
    body = (
      <>
        {staleErrorAlert}
        <Empty description="暂无提取的文件数据" />
      </>
    );
  } else {
    body = (
      <>
        {staleErrorAlert}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">文件总数</div><div className="kpi-value mono">{formatCount(query.data.total)}</div></div>
          <div className="kpi-card"><div className="kpi-label">总大小</div><div className="kpi-value mono">{formatBytes(query.data.total_bytes)}</div></div>
        </div>
        <Table<FileInfo>
          rowKey={(file) => file.sha256}
          size="small"
          className="packet-table"
          columns={columns}
          dataSource={query.data.items}
          loading={query.isFetching}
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
    <Card title="提取的文件" extra={<span className="page-subtitle">从 HTTP 响应体提取（单文件上限 1 MiB）；点击下载获取原始字节</span>}>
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

Expected: PASS（TypeScript 无错误；Vitest 13 文件 62 测试；构建成功；Playwright 3 个验收通过，约 17 秒）

- [ ] **Step 5: 提交**

```bash
git add web/src/pages/workspace/AppCredentials/index.tsx web/src/pages/workspace/AppFiles/index.tsx web/src/pages/workspace/index.tsx web/src/App.tsx web/e2e/fixtures.ts web/e2e/acceptance.spec.ts
git commit -m "feat: add credential and file pages"
```

---


## 执行后修订（2026-12-17）

按 Subagent-driven 方式在 worktree `app-credentials-files` 执行 7 个任务并 fast-forward 合并到本地 `main`。实现提交为 `4298530`（Task 1）、`c6723b5` + `217c189`（Task 2 与提取边界修复）、`3d5ebf7`（Task 3）、`95b7aae`（Task 4）、`38c1de6` + `2dfba39`（Task 5 与 Content-Type 控制字符修复）、`35d59c4`（Task 6）、`7537895`（Task 7）、`e6cd6ea`（终审收尾修复）。整分支终审结论 **Ready to merge with fixes**（无 Critical，1 个 Important + 若干 Minor），收尾修复后定向复审 Approved / Ready to merge。合并后 `main` 代码提交为 `e6cd6ea`。

### 最终验证（合并后 main，`e6cd6ea`）

- Go：`gofmt -l internal cmd` 无输出，`go vet ./...` 无输出，`go test -count=1 ./...` 全通过，顶层 `--- PASS` 284 行（起点 273）；`go.mod`、`go.sum`、`web/pnpm-lock.yaml` 未变化。
- 前端：`npx tsc --noEmit` 通过；`pnpm test` 13 个文件 62 个测试通过；`pnpm build` 成功；`pnpm e2e` 3 个 Playwright 验收通过（约 16.0 秒）。
- 任务评审：Task 1–7 均 Spec/Quality Approved（Task 2 与 Task 5 经一轮修复后定向复审 Approved）；最终整分支终审与收尾补丁复审均通过。

### 裁决与修复记录

1. **Task 2 提取边界 Minor（已修复 `217c189`）**：初审指出 `sanitizeText` 先按旧字节数判断上限导致多字节 UTF-8 字符可能超出 512/255 字节，以及表单同名候选键大小写变体遍历 map 不确定。裁定立即修复：改用 `utf8.RuneLen` 精确限制字节上限；表单键先取精确小写候选键，否则按字典序遍历大小写不敏感匹配键，并在既有测试函数中补边界断言/大小写变体断言（顶层测试数不变）。
2. **Task 5 Content-Type Minor（已修复 `2dfba39`）**：初审指出 `safeContentType` 仅拒绝 `\r`/`\n`，而 `mime.ParseMediaType` 允许引号参数内的其他控制字符。裁定修复为在 `TrimSpace` 之前拒绝原始长度 >255 及任意 `<0x20`/`0x7f` 字节并回退 `application/octet-stream`，在既有 `TestAppExtractionAPI` 中补 `\x01`/`\x7f` 直接断言。
3. **终审 Important — FTP 凭据下钻过滤器非法（已修复 `e6cd6ea`）**：`credentialFilter` 对 FTP 来源生成 `ftp`，但 `internal/filter/predicateSQL` 缺少 `ftp` 谓词，点击 FTP 凭据行跳转数据包页会 400。裁定新增 `"ftp": "service = 'ftp'"` 与 `TestCompile` 用例，并在 Playwright 验收中实际点击 FTP 行断言过滤出 1 个包。
4. **终审 Minor（均已在 `e6cd6ea` 修复）**：
   - 响应凭据端点显示：`AppCredentials` 对 `source === 'http_set_cookie'` 按响应方向交换显示（客户端取 `dst`、服务器取 `src`），其余来源保持 `src` 客户端/`dst` 服务器；e2e 断言 Set-Cookie 行的客户端/服务器单元格。
   - `safeContentType`：在 `TrimSpace` 前检查原始长度与控制字节，避免首尾控制字符被裁剪绕过回退；补直接断言（首尾 CRLF/tab、256 字节、合法 charset）。
   - 报表快照一致性：`CredentialReport`/`FileReport` 的捕获存在检查、计数与分页查询放入同一只读事务（新增 `captureExistsTx` 保持 `ErrNotFound` 包装），避免活动捕获轮询时 count 与 items 跨提交不一致。
   - 测试缺口：补 nil `ExtractedFile.Data` 插入/报表/下载（空 BLOB）与响应 Content-Type 控制字符去除/255 字节截断断言。
5. **残余非阻塞项接受**：`captureExistsTx` 与既有 `captureExists` 辅助存在少量重复；测试变量名 `eviltContentType` 拼写瑕疵。两项不影响行为，留待后续顺手整理。
6. **既有任务评审 Minor 接受**：Task 1 `batch_facts_test` 的清空/级联断言在 Task 4 接入 `insertFacts` 前空泛（Task 4 后已实际覆盖），`ExtractedFile.Data` 的 `json:"-"` 未直接被报表测试序列化（报表使用无 Data 的 `FileInfo`，类型标签已约束）；Task 3 未显式断言响应 `AppFlags` 与非 80 端口 HTTP 负向用例（`prototree.ApplicationLayers` 仅在端口 80 生成 HTTP 层，且 `appFlagsOf` 未改动）；Task 4 未覆盖空端口报表扫描与 `err == sql.ErrNoRows` 风格（与既有 `store/tls.go` 一致，行为正确）。
7. **明确阶段限制（spec §17.6.5）**：HTTP 凭据/文件仅从端口 80 的单 TCP 包 HTTP 层提取；表单仅 `application/x-www-form-urlencoded` 前 64 KiB；文件仅 HTTP 响应体、上限 1 MiB（超过则跳过但 Set-Cookie 仍提取）、文件名白名单清洗且空名回退 `response-<seq>`；FTP 仅端口 21 服务识别单包 `USER`/`PASS` 行、每段首值优先；TLS 加密内容不解密；Telnet/SNMP/SMTP 等其他协议明文凭据、HTTP 非标准端口与跨段重组留待后续；旧捕获不自动重解析。

### 下一阶段交接

阶段 3（应用层分析）至此完成：3a DNS/HTTP（迁移 004、`/app/dns`/`/app/http`、DNS/HTTP 页面）、3b-1 TLS/证书（迁移 005、`/app/tls`/`/app/certs`、TLS/证书页面）、3b-2 凭据/文件（迁移 006、`/app/credentials`/`/app/files`、明文凭据/提取的文件页面）。下一阶段为 spec §17 路线图第 4 阶段“TCP/UDP 流与取证基础”：流重组与 Follow Stream、RTT/重传/状态/排序，以及主机清单等取证页面；随后第 5 阶段安全分析与研判、第 6 阶段报告与平台能力（报告导出、工作区换文件、i18n、TLS 密钥导入/解密、HTTP/2 等）。可复用的既有模式：`internal/app` 纯解析 + `decode` 接入 + `BatchFacts` 事务写入 + 查询时报表 + 服务端分页/前端 `['app']`/对应 query key 失效；过滤器新增谓词/字段需同步 `internal/filter` 测试与下钻 e2e 验证。清理：worktree、分支、SDD 工作区与 `/tmp/acapa-plan12` 已删除；本计划与 spec 同步提交到仓库。
