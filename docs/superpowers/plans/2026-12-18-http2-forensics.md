# HTTP/2 明文取证回灌 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让 HTTP/2（明文 h2c 与 TLS 解密后的 h2）明文事务进入既有取证管线：解析器保留有上限的请求/响应头与正文，`captureAnalysis` 对 HTTP/2 事务运行 `app.ExtractHTTPParts`，将凭据、敏感令牌、Set-Cookie 与响应文件回灌到凭据/文件/安全报告，并更新 HTTP/2 e2e 验证。

**Architecture:** `internal/http2` 在既有 HPACK/帧解析中额外累计请求/响应头 map 与有界正文（单流 1 MiB、单连接总 8 MiB，超限标记 truncated 但仍计原始长度），保留预览兼容；`internal/store/http2.go` 提取 `parseHTTP2Flows` 供 `HTTP2Report` 与 `captureAnalysis` 共用；`internal/store/analysis.go` 新增 HTTP/2 候选流量检测与 `extractHTTP2Analysis`，复用 `app.ExtractHTTPParts` 和现有凭据/文件上限；前端无新 UI，仅扩展 HTTP/2 夹具与既有 e2e 断言。

**Tech Stack:** Go 1.27.5、golang.org/x/net/http2/hpack、modernc.org/sqlite、Playwright。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md`

## Global Constraints

- 不新增依赖，不改 `go.mod`/`go.sum`/`web/package.json`/`web/pnpm-lock.yaml`；不新增数据库迁移。
- 既有 HPACK 帧解析、事务顺序/摘要、HTTP/2 事务上限 65536 与 256 字节预览保持不变；新增头/正文必须受 `maxBodyBytes=1 MiB`/`maxTotalBodyBytes=8 MiB` 限制，截断标记必须阻止响应落文件但保留凭据提取。
- HTTP/2 候选捕获检测仅为 `service='http'` 或 80/443/8080/8443 TCP；非标准端口 h2c 不在此阶段保证。
- 凭据/文件上限复用 4096/256/8 MiB；明文 h2c 生成 `Encrypted=false`，TLS 解密 h2 生成 `Encrypted=true`；文件来源沿用 `http`。
- 前端 e2e 不新增测试编号，仅加强既有第 18 个用例与 HTTP/2 fixture；既有 25 个验收全部保留。

## Review Focus

- **HTTP/2 正文/头有界与截断语义**：头 map 正确保存 authorization/cookie/api-key/content-disposition/set-cookie；超过单流上限时仅保存前缀并标记 truncated，原始长度仍准确；响应截断不落文件但凭据仍提取；由 `TestParseConnectionForensicsHeadersAndBodies`、`TestParseConnectionBodyCaps`、`TestHTTP2ForensicsSkipsTruncatedResponseFile` 覆盖。
- **明文 h2c 与 TLS h2 双路径**：两种情况凭据 `Encrypted` 标记、方向与端口正确；Basic/Cookie/API Key/JSON/Set-Cookie 提取，响应文件可下载且字节一致；TLS 未导入密钥时不误解析；由 `TestHTTP2ForensicsBackfill`、既有 `TestHTTP2Report*` 覆盖。
- **安全告警回灌与过滤**：HTTP/2 响应文件触发 `suspicious_file`，明文过滤 `http`、TLS 过滤 `tls`；凭据触发 `cleartext_credentials`；由上述 store 测试覆盖。
- **既有捕获与回归**：既有 HTTP/2 测试、HTTP/1.1 解密、协议提取、安全 9 条夹具与全部 Go/Vitest/e2e 不回归；由完整套件与 `acceptance.spec.ts` 覆盖。
- **端到端凭据/文件页面**：HTTP/2 夹具增加 Basic/Cookie/Set-Cookie/Content-Disposition 后，第 18 个用例断言凭据页与文件页展示 `alice/secret`、`sid=h2-set` 与两个提取文件；由 `npm run e2e` 覆盖。

---

### Task 1: HTTP/2 头/正文保留与取证回灌（Go）

**Files:**
- Modify: `internal/http2/http2.go`
- Modify: `internal/http2/http2_test.go`
- Modify: `internal/store/http2.go`
- Modify: `internal/store/analysis.go`
- Create: `internal/store/http2_forensics_test.go`

**Interfaces:**
- Consumes: `http2.ParseConnection`、`testpackets.H2PlainConnection`/`TLS12AES128GCMFixtureWithPayloads`、`app.ExtractHTTPParts`、`captureAnalysis`/`analysisResult.addCredential`/`addFile`、`maxHTTP2Transactions`、`tlsStreamRows`。
- Produces: `http2.Transaction` 增加 `RequestHeaders/ResponseHeaders/RequestBody/ResponseBody/RequestTruncated/ResponseTruncated`；`http2Item` 增加 `firstTSNs/lastTSNs/h2`；`parseHTTP2Flows(flows, keyStore, limit)`；`captureHasHTTP2Candidate`；`extractHTTP2Analysis(out, items)`；HTTP/2 明文/解密流量进入凭据/文件/安全报告。

- [ ] **Step 1: 编写失败测试**

`internal/http2/http2_test.go`（完整文件）：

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

package http2

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/net/http2/hpack"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestParseConnectionRequestResponse(t *testing.T) {
	client, server := testpackets.H2PlainConnection(
		[][2]string{
			{":method", "POST"},
			{":scheme", "https"},
			{":authority", "api.example.com"},
			{":path", "/v1/items?q=1"},
			{"user-agent", "acapa-test/1.0"},
			{"content-type", "application/json"},
		},
		[][2]string{
			{":status", "201"},
			{"content-type", "application/json"},
		},
		[]byte(`{"name":"widget"}`),
		[]byte(`{"id":7}`),
	)
	txs := ParseConnection(client, server)
	if len(txs) != 1 {
		t.Fatalf("got %d transactions, want 1", len(txs))
	}
	tx := txs[0]
	if tx.StreamID != 1 || tx.Method != "POST" || tx.Scheme != "https" || tx.Authority != "api.example.com" || tx.Path != "/v1/items?q=1" {
		t.Fatalf("unexpected request: %+v", tx)
	}
	if tx.StatusCode != 201 || tx.ContentType != "application/json" || tx.UserAgent != "acapa-test/1.0" {
		t.Fatalf("unexpected response metadata: %+v", tx)
	}
	if tx.RequestBodyLen != 17 || tx.ResponseBodyLen != 8 || !tx.Responded {
		t.Fatalf("unexpected body metrics: %+v", tx)
	}
	if tx.RequestPreview != `{"name":"widget"}` || tx.ResponsePreview != `{"id":7}` {
		t.Fatalf("unexpected previews: %q %q", tx.RequestPreview, tx.ResponsePreview)
	}
}

func TestParseConnectionContinuationAndPaddedFrames(t *testing.T) {
	var encBuf bytes.Buffer
	enc := hpack.NewEncoder(&encBuf)
	for _, f := range []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/split"},
		{Name: ":scheme", Value: "http"},
		{Name: ":authority", Value: "h2c.example"},
	} {
		if err := enc.WriteField(f); err != nil {
			t.Fatal(err)
		}
	}
	block := encBuf.Bytes()
	split := len(block) / 2
	hdrPayload := append([]byte{2, 0, 0, 0, 0, 1}, block[:split]...)
	hdrPayload = append(hdrPayload, 0, 0)
	headers := testpackets.H2Frame(1, 0x8|0x20, 1, hdrPayload)
	cont := testpackets.H2Frame(9, 0x4, 1, block[split:])
	data := testpackets.H2Frame(0, 0x8|0x1, 1, []byte{1, 'o', 'k', 0})

	var resp bytes.Buffer
	renc := hpack.NewEncoder(&resp)
	_ = renc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
	_ = renc.WriteField(hpack.HeaderField{Name: "content-type", Value: "text/plain"})
	server := append(testpackets.H2SettingsFrame(), testpackets.H2Frame(1, 0x4, 1, resp.Bytes())...)
	server = append(server, data...)

	client := append([]byte(testpackets.H2ClientPreface), headers...)
	client = append(client, cont...)
	txs := ParseConnection(client, server)
	if len(txs) != 1 {
		t.Fatalf("got %d transactions, want 1", len(txs))
	}
	tx := txs[0]
	if tx.Method != "GET" || tx.Path != "/split" || tx.Authority != "h2c.example" || tx.StatusCode != 200 {
		t.Fatalf("unexpected transaction: %+v", tx)
	}
	if tx.ResponseBodyLen != 2 || tx.ResponsePreview != "ok" {
		t.Fatalf("unexpected body: %+v", tx)
	}
}

func TestParseConnectionDynamicTableAcrossStreams(t *testing.T) {
	var encBuf bytes.Buffer
	enc := hpack.NewEncoder(&encBuf)
	write := func(values ...string) []byte {
		encBuf.Reset()
		for i := 0; i < len(values); i += 2 {
			if err := enc.WriteField(hpack.HeaderField{Name: values[i], Value: values[i+1]}); err != nil {
				t.Fatal(err)
			}
		}
		return append([]byte(nil), encBuf.Bytes()...)
	}
	var client bytes.Buffer
	client.WriteString(testpackets.H2ClientPreface)
	client.Write(testpackets.H2SettingsFrame())
	client.Write(testpackets.H2Frame(1, 0x4, 1, write(":method", "GET", ":scheme", "https", ":authority", "dyn.example", ":path", "/one", "user-agent", "agent-x")))
	client.Write(testpackets.H2Frame(1, 0x4, 3, write(":method", "GET", ":scheme", "https", ":authority", "dyn.example", ":path", "/two", "user-agent", "agent-x")))

	var server bytes.Buffer
	server.Write(testpackets.H2SettingsFrame())
	server.Write(testpackets.H2Frame(1, 0x4, 1, write(":status", "204")))
	server.Write(testpackets.H2Frame(1, 0x4, 3, write(":status", "200")))

	txs := ParseConnection(client.Bytes(), server.Bytes())
	if len(txs) != 2 {
		t.Fatalf("got %d transactions, want 2", len(txs))
	}
	if txs[0].StreamID != 1 || txs[0].Path != "/one" || txs[0].StatusCode != 204 || txs[0].UserAgent != "agent-x" {
		t.Fatalf("unexpected first transaction: %+v", txs[0])
	}
	if txs[1].StreamID != 3 || txs[1].Path != "/two" || txs[1].StatusCode != 200 || txs[1].UserAgent != "agent-x" {
		t.Fatalf("unexpected second transaction: %+v", txs[1])
	}
}

func TestParseConnectionPreviewSanitizedAndTruncated(t *testing.T) {
	body := append([]byte("line\x00\xff"), bytes.Repeat([]byte("A"), 400)...)
	client, server := testpackets.H2PlainConnection(
		[][2]string{{":method", "PUT"}, {":scheme", "http"}, {":authority", "a"}, {":path", "/blob"}},
		[][2]string{{":status", "200"}},
		nil, body,
	)
	txs := ParseConnection(client, server)
	if len(txs) != 1 {
		t.Fatalf("got %d transactions, want 1", len(txs))
	}
	if txs[0].ResponseBodyLen != len(body) {
		t.Fatalf("body len = %d, want %d", txs[0].ResponseBodyLen, len(body))
	}
	if len(txs[0].ResponsePreview) != previewLimit {
		t.Fatalf("preview len = %d, want %d", len(txs[0].ResponsePreview), previewLimit)
	}
	if !strings.HasPrefix(txs[0].ResponsePreview, "line..") {
		t.Fatalf("preview not sanitized: %q", txs[0].ResponsePreview[:20])
	}
}

func TestParseConnectionRequestOnlyAndInvalidPreface(t *testing.T) {
	client := append([]byte(testpackets.H2ClientPreface), testpackets.H2SettingsFrame()...)
	client = append(client, testpackets.H2HeadersFrame(5, [][2]string{
		{":method", "DELETE"}, {":scheme", "http"}, {":authority", "a"}, {":path", "/x"},
	}, true)...)
	txs := ParseConnection(client, nil)
	if len(txs) != 1 || txs[0].Responded || txs[0].StatusCode != 0 || txs[0].Method != "DELETE" {
		t.Fatalf("unexpected transaction: %+v", txs)
	}
	if got := ParseConnection([]byte("GET / HTTP/1.1\r\n\r\n"), nil); len(got) != 0 {
		t.Fatalf("non-HTTP/2 stream parsed %d transactions", len(got))
	}
}

func TestParseConnectionResourceCaps(t *testing.T) {
	t.Run("too many header fields", func(t *testing.T) {
		headers := [][2]string{
			{":method", "GET"}, {":scheme", "http"}, {":authority", "a"}, {":path", "/many"},
		}
		for len(headers) <= maxHeaderFields {
			headers = append(headers, [2]string{"x-pad", "v"})
		}
		client := append([]byte(testpackets.H2ClientPreface), testpackets.H2SettingsFrame()...)
		client = append(client, testpackets.H2HeadersFrame(1, headers, true)...)
		if txs := ParseConnection(client, nil); len(txs) != 0 {
			t.Fatalf("got %d transactions, want 0", len(txs))
		}
	})

	t.Run("oversized header block", func(t *testing.T) {
		block := oversizedHeaderBlock("/big")
		client := append([]byte(testpackets.H2ClientPreface), testpackets.H2SettingsFrame()...)
		client = append(client, testpackets.H2Frame(1, 0x4|0x1, 1, block)...)
		if txs := ParseConnection(client, nil); len(txs) != 0 {
			t.Fatalf("single oversized HEADERS got %d transactions, want 0", len(txs))
		}
	})

	t.Run("oversized continuation accumulation", func(t *testing.T) {
		block := oversizedHeaderBlock("/split-big")
		split := len(block) / 2
		var client bytes.Buffer
		client.WriteString(testpackets.H2ClientPreface)
		client.Write(testpackets.H2SettingsFrame())
		client.Write(testpackets.H2Frame(1, 0, 1, block[:split]))
		client.Write(testpackets.H2Frame(9, 0x4, 1, block[split:]))
		if txs := ParseConnection(client.Bytes(), nil); len(txs) != 0 {
			t.Fatalf("oversized CONTINUATION block got %d transactions, want 0", len(txs))
		}
	})

	t.Run("max streams per connection", func(t *testing.T) {
		var client bytes.Buffer
		client.WriteString(testpackets.H2ClientPreface)
		client.Write(testpackets.H2SettingsFrame())
		headers := [][2]string{
			{":method", "GET"}, {":scheme", "http"}, {":authority", "a"}, {":path", "/many"},
		}
		for i := 0; i < maxStreamsPerConnection+8; i++ {
			id := uint32(i*2 + 1)
			client.Write(testpackets.H2HeadersFrame(id, headers, false))
			client.Write(testpackets.H2DataFrame(id, []byte("x"), true))
		}
		txs := ParseConnection(client.Bytes(), nil)
		if len(txs) != maxStreamsPerConnection {
			t.Fatalf("got %d transactions, want %d", len(txs), maxStreamsPerConnection)
		}
		lastID := uint32((maxStreamsPerConnection-1)*2 + 1)
		if txs[0].StreamID != 1 || txs[len(txs)-1].StreamID != lastID {
			t.Fatalf("unexpected stream range: first=%d last=%d", txs[0].StreamID, txs[len(txs)-1].StreamID)
		}
	})
}

func TestParseConnectionResponseOnly(t *testing.T) {
	server := append(testpackets.H2SettingsFrame(), testpackets.H2HeadersFrame(1, [][2]string{
		{":status", "200"}, {"content-type", "text/plain"},
	}, false)...)
	server = append(server, testpackets.H2DataFrame(1, []byte("hello"), true)...)
	txs := ParseConnection([]byte(testpackets.H2ClientPreface), server)
	if len(txs) != 1 {
		t.Fatalf("got %d transactions, want 1", len(txs))
	}
	tx := txs[0]
	if tx.Method != "" || tx.Responded || tx.StatusCode != 200 || tx.ResponseBodyLen != 5 || tx.ResponsePreview != "hello" {
		t.Fatalf("unexpected response-only transaction: %+v", tx)
	}
}

func TestParseConnectionMultiDataFrames(t *testing.T) {
	var client bytes.Buffer
	client.WriteString(testpackets.H2ClientPreface)
	client.Write(testpackets.H2SettingsFrame())
	client.Write(testpackets.H2HeadersFrame(1, [][2]string{
		{":method", "POST"}, {":scheme", "http"}, {":authority", "a"}, {":path", "/multi"},
	}, false))
	client.Write(testpackets.H2DataFrame(1, []byte("abc\x00"), false))
	client.Write(testpackets.H2DataFrame(1, []byte("def"), true))

	var server bytes.Buffer
	server.Write(testpackets.H2SettingsFrame())
	server.Write(testpackets.H2HeadersFrame(1, [][2]string{{":status", "200"}}, false))
	server.Write(testpackets.H2DataFrame(1, []byte("hel\x01"), false))
	server.Write(testpackets.H2DataFrame(1, []byte("lo"), true))

	txs := ParseConnection(client.Bytes(), server.Bytes())
	if len(txs) != 1 {
		t.Fatalf("got %d transactions, want 1", len(txs))
	}
	tx := txs[0]
	if tx.RequestBodyLen != 7 || tx.ResponseBodyLen != 6 || tx.RequestPreview != "abc.def" ||
		tx.ResponsePreview != "hel.lo" || !tx.Responded {
		t.Fatalf("unexpected multi-DATA transaction: %+v", tx)
	}
}

func appendHPACKString(dst []byte, s string) []byte {
	n := len(s)
	if n < 127 {
		dst = append(dst, byte(n))
	} else {
		dst = append(dst, 127)
		n -= 127
		for n >= 128 {
			dst = append(dst, byte(n%128|0x80))
			n /= 128
		}
		dst = append(dst, byte(n))
	}
	return append(dst, s...)
}

func oversizedHeaderBlock(path string) []byte {
	block := testpackets.H2HeaderBlock([][2]string{
		{":method", "GET"}, {":scheme", "http"}, {":authority", "a"}, {":path", path},
	})
	block = append(block, 0x00) // literal header field without indexing, new name
	block = appendHPACKString(block, "x-big")
	block = appendHPACKString(block, strings.Repeat("a", maxHeaderBlockBytes+1))
	return block
}

func TestParseConnectionForensicsHeadersAndBodies(t *testing.T) {
	client, server := testpackets.H2PlainConnection(
		[][2]string{
			{":method", "POST"}, {":scheme", "https"}, {":authority", "secure.example"}, {":path", "/login?token=qtoken"},
			{"authorization", "Basic YWxpY2U6c2VjcmV0"}, {"cookie", "session=cookie-123"},
			{"x-api-key", "api-key-456"}, {"content-type", "application/json"}, {"user-agent", "forensics/1.0"},
		},
		[][2]string{
			{":status", "200"}, {"content-type", "application/octet-stream"},
			{"set-cookie", "sid=set-123; HttpOnly"}, {"content-disposition", `attachment; filename="payload.exe"`},
		},
		[]byte(`{"username":"alice","password":"hunter2"}`),
		[]byte("MZfakeh2file"),
	)
	txs := ParseConnection(client, server)
	if len(txs) != 1 {
		t.Fatalf("got %d transactions, want 1", len(txs))
	}
	tx := txs[0]
	if tx.RequestHeaders["authorization"] != "Basic YWxpY2U6c2VjcmV0" || tx.RequestHeaders["cookie"] != "session=cookie-123" ||
		tx.RequestHeaders["x-api-key"] != "api-key-456" || tx.RequestHeaders["content-type"] != "application/json" {
		t.Errorf("request headers = %+v", tx.RequestHeaders)
	}
	if tx.ResponseHeaders["set-cookie"] != "sid=set-123; HttpOnly" ||
		tx.ResponseHeaders["content-disposition"] != `attachment; filename="payload.exe"` {
		t.Errorf("response headers = %+v", tx.ResponseHeaders)
	}
	if string(tx.RequestBody) != `{"username":"alice","password":"hunter2"}` || string(tx.ResponseBody) != "MZfakeh2file" {
		t.Errorf("bodies = req %q resp %q", tx.RequestBody, tx.ResponseBody)
	}
	if tx.RequestTruncated || tx.ResponseTruncated {
		t.Errorf("unexpected truncation: %+v", tx)
	}
}

func TestParseConnectionBodyCaps(t *testing.T) {
	body := append([]byte("prefix-"), bytes.Repeat([]byte("A"), maxBodyBytes+10)...)
	client, server := testpackets.H2PlainConnection(
		[][2]string{{":method", "POST"}, {":scheme", "http"}, {":authority", "a"}, {":path", "/large"}},
		[][2]string{{":status", "200"}, {"content-type", "application/octet-stream"}},
		[]byte("small-request"),
		body,
	)
	txs := ParseConnection(client, server)
	if len(txs) != 1 {
		t.Fatalf("got %d transactions, want 1", len(txs))
	}
	tx := txs[0]
	if tx.ResponseBodyLen != len(body) || len(tx.ResponseBody) != maxBodyBytes || !tx.ResponseTruncated {
		t.Errorf("large response body = len %d stored %d truncated %v", tx.ResponseBodyLen, len(tx.ResponseBody), tx.ResponseTruncated)
	}
	if string(tx.RequestBody) != "small-request" || tx.RequestTruncated || len(tx.RequestHeaders) != 0 {
		t.Errorf("small request body = %q truncated %v", tx.RequestBody, tx.RequestTruncated)
	}
}

func TestParseConnectionIncompleteStreamsTruncated(t *testing.T) {
	respHeaders := [][2]string{{":status", "200"}, {"content-type", "application/octet-stream"}}
	t.Run("response without END_STREAM", func(t *testing.T) {
		server := append(testpackets.H2SettingsFrame(), testpackets.H2HeadersFrame(1, respHeaders, false)...)
		server = append(server, testpackets.H2DataFrame(1, []byte("partial"), false)...)
		txs := ParseConnection([]byte(testpackets.H2ClientPreface), server)
		if len(txs) != 1 || !txs[0].ResponseTruncated {
			t.Fatalf("response without END_STREAM = %+v, want truncated", txs)
		}
	})
	t.Run("response cut mid DATA frame", func(t *testing.T) {
		data := testpackets.H2DataFrame(1, []byte("partial-payload"), true)
		server := append(testpackets.H2SettingsFrame(), testpackets.H2HeadersFrame(1, respHeaders, false)...)
		server = append(server, data[:len(data)-4]...)
		txs := ParseConnection([]byte(testpackets.H2ClientPreface), server)
		if len(txs) != 1 || !txs[0].ResponseTruncated {
			t.Fatalf("response cut mid frame = %+v, want truncated", txs)
		}
	})
	t.Run("completed stream unaffected by later cut stream", func(t *testing.T) {
		var server bytes.Buffer
		server.Write(testpackets.H2SettingsFrame())
		server.Write(testpackets.H2HeadersFrame(1, respHeaders, false))
		server.Write(testpackets.H2DataFrame(1, []byte("complete"), true))
		server.Write(testpackets.H2HeadersFrame(3, respHeaders, false))
		cut := testpackets.H2DataFrame(3, []byte("partial-payload"), true)
		server.Write(cut[:len(cut)-4])
		txs := ParseConnection([]byte(testpackets.H2ClientPreface), server.Bytes())
		if len(txs) != 2 {
			t.Fatalf("got %d transactions, want 2", len(txs))
		}
		if txs[0].StreamID != 1 || txs[0].ResponseTruncated {
			t.Errorf("completed stream = %+v, want not truncated", txs[0])
		}
		if txs[1].StreamID != 3 || !txs[1].ResponseTruncated {
			t.Errorf("cut stream = %+v, want truncated", txs[1])
		}
	})
	t.Run("request without END_STREAM", func(t *testing.T) {
		client := append([]byte(testpackets.H2ClientPreface), testpackets.H2SettingsFrame()...)
		client = append(client, testpackets.H2HeadersFrame(1, [][2]string{
			{":method", "POST"}, {":scheme", "http"}, {":authority", "a"}, {":path", "/up"},
		}, false)...)
		client = append(client, testpackets.H2DataFrame(1, []byte("unterminated"), false)...)
		txs := ParseConnection(client, nil)
		if len(txs) != 1 || !txs[0].RequestTruncated || txs[0].ResponseTruncated {
			t.Fatalf("request without END_STREAM = %+v, want request truncated only", txs)
		}
	})
}

func TestParseConnectionHeaderByteCap(t *testing.T) {
	big := strings.Repeat("b", 30<<10)
	var server bytes.Buffer
	server.Write(testpackets.H2SettingsFrame())
	for i := 0; i < 4; i++ {
		server.Write(testpackets.H2HeadersFrame(1, [][2]string{{":status", "200"}, {"x-big", big}}, i == 3))
	}
	txs := ParseConnection([]byte(testpackets.H2ClientPreface), server.Bytes())
	if len(txs) != 1 {
		t.Fatalf("got %d transactions, want 1", len(txs))
	}
	got := len(txs[0].ResponseHeaders["x-big"])
	if got == 0 {
		t.Fatalf("expected first header value retained")
	}
	if got > maxStreamHeaderBytes {
		t.Fatalf("retained header bytes = %d, want <= %d", got, maxStreamHeaderBytes)
	}
	if got >= 3*len(big) {
		t.Fatalf("retained header bytes = %d, expected cap to drop repeated values", got)
	}
}
```

`internal/store/http2_forensics_test.go`（完整文件）：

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
	"encoding/base64"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

func h2ForensicsStreams() (client, server []byte) {
	return testpackets.H2PlainConnection(
		[][2]string{
			{":method", "POST"}, {":scheme", "https"}, {":authority", "h2.example"}, {":path", "/login?token=qtoken123"},
			{"authorization", "Basic YWxpY2U6c2VjcmV0"}, {"cookie", "session=cookie-123"},
			{"x-api-key", "api-key-456"}, {"content-type", "application/json"}, {"user-agent", "forensics/1.0"},
		},
		[][2]string{
			{":status", "200"}, {"content-type", "application/octet-stream"},
			{"set-cookie", "sid=set-123; HttpOnly"}, {"content-disposition", `attachment; filename="payload.exe"`},
		},
		[]byte(`{"username":"alice","password":"hunter2"}`),
		[]byte("MZfakeh2file"),
	)
}

func TestHTTP2ForensicsBackfill(t *testing.T) {
	for _, tc := range []struct {
		name string
		port uint16
		tls  bool
	}{
		{name: "plaintext h2c", port: 80, tls: false},
		{name: "TLS decrypted h2", port: 443, tls: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestStore(t)
			ctx := context.Background()
			c := createCapture(t, s, "h2-forensics")
			if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
				t.Fatal(err)
			}
			clientStream, serverStream := h2ForensicsStreams()
			var fixture testpackets.TLSDecryptFixture
			if tc.tls {
				fixture = testpackets.TLS12AES128GCMFixtureWithPayloads(clientStream, serverStream, "h2")
				clientStream, serverStream = fixture.ClientStream, fixture.ServerStream
			}
			var rows []PacketRow
			rows = append(rows, tlsStreamRows("10.2.0.1", "10.2.0.2", 40000, tc.port, 1000, clientStream, 1, t)...)
			rows = append(rows, tlsStreamRows("10.2.0.2", "10.2.0.1", tc.port, 40000, 2000, serverStream, 100, t)...)
			if err := s.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
				t.Fatal(err)
			}
			if tc.tls {
				parsed := tlsdec.ParseKeylog(fixture.Keylog, "keys.log")
				if err := s.ImportTLSKeys(ctx, c.ID, parsed.Keys); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
				t.Fatal(err)
			}

			creds, err := s.CredentialReport(ctx, c.ID, 100, 0)
			if err != nil {
				t.Fatal(err)
			}
			if creds.Total < 5 {
				t.Fatalf("credentials total = %d items=%+v", creds.Total, creds.Items)
			}
			foundBasic, foundCookie, foundAPIKey, foundJSON, foundSetCookie := false, false, false, false, false
			for _, cred := range creds.Items {
				if cred.Encrypted != tc.tls {
					t.Errorf("credential encrypted = %v, want %v: %+v", cred.Encrypted, tc.tls, cred)
				}
				switch cred.Source {
				case "http_basic":
					if cred.Username == "alice" && cred.Password == "secret" {
						foundBasic = true
					}
				case "http_cookie":
					if cred.Token == "session=cookie-123" {
						foundCookie = true
					}
				case "http_api_key":
					if cred.Token == "api-key-456" {
						foundAPIKey = true
					}
				case "http_json":
					if cred.Username == "alice" && cred.Password == "hunter2" {
						foundJSON = true
					}
				case "http_set_cookie":
					if cred.Token == "sid=set-123; HttpOnly" {
						foundSetCookie = true
					}
				}
			}
			if !foundBasic || !foundCookie || !foundAPIKey || !foundJSON || !foundSetCookie {
				t.Errorf("credentials mismatch basic=%v cookie=%v api=%v json=%v set-cookie=%v items=%+v",
					foundBasic, foundCookie, foundAPIKey, foundJSON, foundSetCookie, creds.Items)
			}

			files, err := s.FileReport(ctx, c.ID, 100, 0)
			if err != nil {
				t.Fatal(err)
			}
			if files.Total != 1 || len(files.Items) != 1 {
				t.Fatalf("files = %+v, want 1 extracted file", files)
			}
			file := files.Items[0]
			if file.Filename != "payload.exe" || file.Source != "http" || file.Encrypted != tc.tls || file.Size != int64(len("MZfakeh2file")) {
				t.Errorf("file = %+v", file)
			}
			download, err := s.FileDownload(ctx, c.ID, file.SHA256)
			if err != nil || string(download.Data) != "MZfakeh2file" {
				t.Errorf("download = %+v, %v", download, err)
			}

			security, err := s.SecurityReport(ctx, c.ID, "", "", 100, 0)
			if err != nil {
				t.Fatal(err)
			}
			foundSuspiciousFile, foundCleartext := false, false
			wantFileFilter := "http"
			if tc.tls {
				wantFileFilter = "tls"
			}
			for _, alert := range security.Items {
				if alert.RuleID == "suspicious_file" {
					if alert.Filter != wantFileFilter || len(alert.Entities) == 0 {
						t.Errorf("suspicious_file alert = %+v, want filter %q", alert, wantFileFilter)
					}
					foundSuspiciousFile = true
				}
				if alert.RuleID == "cleartext_credentials" {
					foundCleartext = true
				}
			}
			if !foundSuspiciousFile || !foundCleartext {
				t.Errorf("security alerts file=%v cleartext=%v items=%+v", foundSuspiciousFile, foundCleartext, security.Items)
			}
		})
	}
}

func TestHTTP2ForensicsSkipsTruncatedResponseFile(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "h2-truncated")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	bigBody := bytes.Repeat([]byte("A"), 1<<20+16)
	clientStream, serverStream := testpackets.H2PlainConnection(
		[][2]string{{":method", "GET"}, {":scheme", "http"}, {":authority", "big.example"}, {":path", "/big"}},
		[][2]string{{":status", "200"}, {"content-type", "application/octet-stream"}, {"content-disposition", `attachment; filename="big.exe"`}, {"set-cookie", "sid=big-session"}},
		nil, bigBody,
	)
	var rows []PacketRow
	rows = append(rows, tlsStreamRows("10.2.1.1", "10.2.1.2", 41000, 80, 1000, clientStream, 1, t)...)
	rows = append(rows, tlsStreamRows("10.2.1.2", "10.2.1.1", 80, 41000, 2000, serverStream, 100, t)...)
	if err := s.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	files, err := s.FileReport(ctx, c.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if files.Total != 0 {
		t.Errorf("truncated HTTP/2 response produced files: %+v", files.Items)
	}
	creds, err := s.CredentialReport(ctx, c.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	foundCookie := false
	for _, cred := range creds.Items {
		if cred.Source == "http_set_cookie" && cred.Token == "sid=big-session" {
			foundCookie = true
		}
	}
	if !foundCookie {
		t.Errorf("truncated HTTP/2 response missing set-cookie credential: %+v", creds.Items)
	}
}

func TestHTTP2ForensicsMissingEndStreamSkipsFile(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "h2-no-end-stream")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	client := append([]byte(testpackets.H2ClientPreface), testpackets.H2SettingsFrame()...)
	client = append(client, testpackets.H2HeadersFrame(1, [][2]string{
		{":method", "GET"}, {":scheme", "http"}, {":authority", "cut.example"}, {":path", "/cut"},
	}, true)...)
	server := append(testpackets.H2SettingsFrame(), testpackets.H2HeadersFrame(1, [][2]string{
		{":status", "200"}, {"content-type", "application/octet-stream"},
		{"content-disposition", `attachment; filename="cut.bin"`}, {"set-cookie", "sid=cut-session"},
	}, false)...)
	server = append(server, testpackets.H2DataFrame(1, []byte("partial-data"), false)...)
	var rows []PacketRow
	rows = append(rows, tlsStreamRows("10.2.2.1", "10.2.2.2", 42000, 80, 1000, client, 1, t)...)
	rows = append(rows, tlsStreamRows("10.2.2.2", "10.2.2.1", 80, 42000, 2000, server, 100, t)...)
	if err := s.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	files, err := s.FileReport(ctx, c.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if files.Total != 0 {
		t.Fatalf("unterminated HTTP/2 response produced file: %+v", files.Items)
	}
}

func TestHTTP2ForensicsPerFlowSequence(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "h2-seq")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	build := func(users ...string) ([]byte, []byte) {
		client := append([]byte(testpackets.H2ClientPreface), testpackets.H2SettingsFrame()...)
		server := append([]byte(nil), testpackets.H2SettingsFrame()...)
		for i, user := range users {
			id := uint32(i*2 + 1)
			auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":pw"))
			client = append(client, testpackets.H2HeadersFrame(id, [][2]string{
				{":method", "GET"}, {":scheme", "http"}, {":authority", "seq.example"}, {":path", "/" + user},
				{"authorization", auth},
			}, true)...)
			server = append(server, testpackets.H2HeadersFrame(id, [][2]string{{":status", "200"}}, true)...)
		}
		return client, server
	}
	client1, server1 := build("first", "second")
	client2, server2 := build("third", "fourth")
	var rows []PacketRow
	rows = append(rows, tlsStreamRows("10.2.3.1", "10.2.3.2", 43000, 80, 1000, client1, 1, t)...)
	rows = append(rows, tlsStreamRows("10.2.3.2", "10.2.3.1", 80, 43000, 2000, server1, 100, t)...)
	rows = append(rows, tlsStreamRows("10.2.4.1", "10.2.4.2", 44000, 80, 1000, client2, 10, t)...)
	rows = append(rows, tlsStreamRows("10.2.4.2", "10.2.4.1", 80, 44000, 2000, server2, 110, t)...)
	if err := s.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	creds, err := s.CredentialReport(ctx, c.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int64{"first": 1, "second": 3, "third": 10, "fourth": 12}
	got := map[string]int64{}
	for _, cred := range creds.Items {
		if cred.Source == "http_basic" {
			got[cred.Username] = cred.Seq
		}
	}
	for user, seq := range want {
		if got[user] != seq {
			t.Errorf("credential %q seq = %d, want %d (all=%+v)", user, got[user], seq, creds.Items)
		}
	}
}

func TestHTTP2ForensicsCompletedStreamKeepsFileWhenAnotherCut(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "h2-multiplex-cut")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	client := append([]byte(testpackets.H2ClientPreface), testpackets.H2SettingsFrame()...)
	for _, id := range []uint32{1, 3} {
		client = append(client, testpackets.H2HeadersFrame(id, [][2]string{
			{":method", "GET"}, {":scheme", "http"}, {":authority", "mux.example"}, {":path", "/file"},
		}, true)...)
	}
	server := append([]byte(nil), testpackets.H2SettingsFrame()...)
	server = append(server, testpackets.H2HeadersFrame(1, [][2]string{
		{":status", "200"}, {"content-type", "application/octet-stream"},
		{"content-disposition", `attachment; filename="complete.bin"`},
	}, false)...)
	server = append(server, testpackets.H2DataFrame(1, []byte("complete-file"), true)...)
	server = append(server, testpackets.H2HeadersFrame(3, [][2]string{
		{":status", "200"}, {"content-type", "application/octet-stream"},
		{"content-disposition", `attachment; filename="cut.bin"`},
	}, false)...)
	cut := testpackets.H2DataFrame(3, []byte("cut-file-payload"), true)
	server = append(server, cut[:len(cut)-4]...)
	var rows []PacketRow
	rows = append(rows, tlsStreamRows("10.2.5.1", "10.2.5.2", 45000, 80, 1000, client, 1, t)...)
	rows = append(rows, tlsStreamRows("10.2.5.2", "10.2.5.1", 80, 45000, 2000, server, 100, t)...)
	if err := s.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	files, err := s.FileReport(ctx, c.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if files.Total != 1 || files.Items[0].Filename != "complete.bin" {
		t.Fatalf("files = %+v, want only complete.bin", files.Items)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/http2/ -run 'TestParseConnectionForensicsHeadersAndBodies|TestParseConnectionBodyCaps' && go test ./internal/store/ -run TestHTTP2Forensics`

Expected: FAIL（Transaction 缺少 Headers/Body 字段，HTTP/2 凭据/文件尚未回灌）。

- [ ] **Step 3: 编写实现**

`internal/http2/http2.go`（完整文件）：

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

package http2

import (
	"bytes"
	"encoding/binary"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/http2/hpack"
)

const (
	ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

	frameData         = 0
	frameHeaders      = 1
	framePushPromise  = 5
	frameContinuation = 9

	flagEndStream  = 0x1
	flagEndHeaders = 0x4
	flagPadded     = 0x8
	flagPriority   = 0x20

	previewLimit = 256

	maxHeaderBlockBytes     = 64 << 10
	maxHeaderFields         = 512
	maxStreamsPerConnection = 4096
	maxBodyBytes            = 1 << 20
	maxTotalBodyBytes       = 8 << 20
	maxStreamHeaderBytes    = 64 << 10
	maxTotalHeaderBytes     = 512 << 10
)

// Transaction is one HTTP/2 request/response pair or partial exchange on a stream.
type Transaction struct {
	StreamID        uint32
	Method          string
	Scheme          string
	Authority       string
	Path            string
	StatusCode      int
	ContentType     string
	UserAgent       string
	RequestBodyLen  int
	ResponseBodyLen int
	RequestPreview  string
	ResponsePreview string
	Responded       bool

	RequestHeaders    map[string]string
	ResponseHeaders   map[string]string
	RequestBody       []byte
	ResponseBody      []byte
	RequestTruncated  bool
	ResponseTruncated bool
}

type streamState struct {
	t               Transaction
	requestSeen     bool
	responseSeen    bool
	reqEnded        bool
	respEnded       bool
	reqPreview      []byte
	respPreview     []byte
	reqHeaders      map[string]string
	respHeaders     map[string]string
	reqHeaderBytes  int
	respHeaderBytes int
	reqBody         []byte
	respBody        []byte
	reqTruncated    bool
	respTruncated   bool
}

type connectionParser struct {
	streams     map[uint32]*streamState
	clientDec   *hpack.Decoder
	serverDec   *hpack.Decoder
	clientPend  uint32
	serverPend  uint32
	clientBlock []byte
	serverBlock []byte
	clientEnd   bool
	serverEnd   bool
	bodyBytes   int
	headerBytes int
}

func (p *connectionParser) stream(id uint32) *streamState {
	st := p.streams[id]
	if st == nil {
		if len(p.streams) >= maxStreamsPerConnection {
			return nil
		}
		st = &streamState{t: Transaction{StreamID: id}}
		p.streams[id] = st
	}
	return st
}

// StartsWithPreface reports whether the stream begins with the HTTP/2 client connection preface.
func StartsWithPreface(stream []byte) bool {
	return bytes.HasPrefix(stream, []byte(ClientPreface))
}

func headerFragment(payload []byte, flags byte) ([]byte, bool) {
	idx := 0
	pad := 0
	if flags&flagPadded != 0 {
		if len(payload) < 1 {
			return nil, false
		}
		pad = int(payload[0])
		idx = 1
	}
	if flags&flagPriority != 0 {
		if len(payload)-idx < 5 {
			return nil, false
		}
		idx += 5
	}
	if idx+pad > len(payload) {
		return nil, false
	}
	return payload[idx : len(payload)-pad], true
}

func dataPayload(payload []byte, flags byte) ([]byte, bool) {
	if flags&flagPadded == 0 {
		return payload, true
	}
	if len(payload) < 1 {
		return nil, false
	}
	pad := int(payload[0])
	if 1+pad > len(payload) {
		return nil, false
	}
	return payload[1 : len(payload)-pad], true
}

func (p *connectionParser) applyHeaders(request bool, streamID uint32, block []byte, endStream bool) {
	dec := p.serverDec
	if request {
		dec = p.clientDec
	}
	fields, err := dec.DecodeFull(block)
	if err != nil || len(fields) > maxHeaderFields {
		return
	}
	st := p.stream(streamID)
	if st == nil {
		return
	}
	for _, field := range fields {
		if !strings.HasPrefix(field.Name, ":") {
			p.addHeader(st, request, field.Name, field.Value)
		}
		switch field.Name {
		case ":method":
			if request {
				st.t.Method = field.Value
				st.requestSeen = true
			}
		case ":scheme":
			if request {
				st.t.Scheme = field.Value
			}
		case ":authority":
			if request {
				st.t.Authority = field.Value
			}
		case ":path":
			if request {
				st.t.Path = field.Value
			}
		case ":status":
			if !request {
				code, err := strconv.Atoi(field.Value)
				if err == nil {
					st.t.StatusCode = code
				}
				st.responseSeen = true
			}
		case "content-type":
			if !request && st.t.ContentType == "" {
				st.t.ContentType = field.Value
			}
		case "user-agent":
			if request && st.t.UserAgent == "" {
				st.t.UserAgent = field.Value
			}
		}
	}
	if request && endStream {
		st.requestSeen = true
		st.reqEnded = true
	}
	if !request {
		st.responseSeen = true
		if endStream {
			st.respEnded = true
		}
	}
}

func (p *connectionParser) addHeader(st *streamState, request bool, name, value string) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return
	}
	headers, used := &st.reqHeaders, &st.reqHeaderBytes
	if !request {
		headers, used = &st.respHeaders, &st.respHeaderBytes
	}
	if *headers == nil {
		*headers = map[string]string{}
	}
	add := len(name) + len(value) + 2
	sep := ""
	if old, ok := (*headers)[name]; ok {
		sep = ", "
		if name == "cookie" || name == "set-cookie" {
			sep = "; "
		}
		add = len(sep) + len(value)
		_ = old
	}
	if *used+add > maxStreamHeaderBytes || p.headerBytes+add > maxTotalHeaderBytes {
		return
	}
	if sep != "" {
		(*headers)[name] += sep + value
	} else {
		(*headers)[name] = value
	}
	*used += add
	p.headerBytes += add
}

func (p *connectionParser) appendBody(st *streamState, request bool, chunk []byte) {
	var (
		body      *[]byte
		truncated *bool
	)
	if request {
		body, truncated = &st.reqBody, &st.reqTruncated
	} else {
		body, truncated = &st.respBody, &st.respTruncated
	}
	if *truncated || len(chunk) == 0 {
		return
	}
	remainingStream := maxBodyBytes - len(*body)
	remainingTotal := maxTotalBodyBytes - p.bodyBytes
	remaining := remainingStream
	if remainingTotal < remaining {
		remaining = remainingTotal
	}
	if remaining < 0 {
		remaining = 0
	}
	if len(chunk) > remaining {
		if remaining > 0 {
			*body = append(*body, chunk[:remaining]...)
			p.bodyBytes += remaining
		}
		*truncated = true
		return
	}
	*body = append(*body, chunk...)
	p.bodyBytes += len(chunk)
}

func (p *connectionParser) parseDirection(data []byte, request bool) {
	off := 0
	for off+9 <= len(data) {
		length := int(data[off])<<16 | int(data[off+1])<<8 | int(data[off+2])
		typ := data[off+3]
		flags := data[off+4]
		streamID := binary.BigEndian.Uint32(data[off+5:off+9]) & 0x7fffffff
		off += 9
		if length > len(data)-off {
			if st := p.streams[streamID]; st != nil {
				if request {
					st.reqTruncated = true
				} else {
					st.respTruncated = true
				}
			}
			break
		}
		payload := data[off : off+length]
		off += length
		switch typ {
		case frameHeaders:
			if streamID == 0 {
				continue
			}
			fragment, ok := headerFragment(payload, flags)
			if !ok || len(fragment) > maxHeaderBlockBytes {
				if request {
					p.clientPend, p.clientBlock, p.clientEnd = 0, nil, false
				} else {
					p.serverPend, p.serverBlock, p.serverEnd = 0, nil, false
				}
				continue
			}
			endStream := flags&flagEndStream != 0
			if flags&flagEndHeaders != 0 {
				p.applyHeaders(request, streamID, fragment, endStream)
				continue
			}
			if request {
				p.clientPend, p.clientBlock, p.clientEnd = streamID, append([]byte(nil), fragment...), endStream
			} else {
				p.serverPend, p.serverBlock, p.serverEnd = streamID, append([]byte(nil), fragment...), endStream
			}
		case frameContinuation:
			if request {
				if p.clientPend == 0 || p.clientPend != streamID {
					p.clientPend, p.clientBlock, p.clientEnd = 0, nil, false
					continue
				}
				if len(p.clientBlock)+len(payload) > maxHeaderBlockBytes {
					p.clientPend, p.clientBlock, p.clientEnd = 0, nil, false
					continue
				}
				p.clientBlock = append(p.clientBlock, payload...)
				if flags&flagEndHeaders != 0 {
					p.applyHeaders(true, p.clientPend, p.clientBlock, p.clientEnd)
					p.clientPend, p.clientBlock, p.clientEnd = 0, nil, false
				}
			} else {
				if p.serverPend == 0 || p.serverPend != streamID {
					p.serverPend, p.serverBlock, p.serverEnd = 0, nil, false
					continue
				}
				if len(p.serverBlock)+len(payload) > maxHeaderBlockBytes {
					p.serverPend, p.serverBlock, p.serverEnd = 0, nil, false
					continue
				}
				p.serverBlock = append(p.serverBlock, payload...)
				if flags&flagEndHeaders != 0 {
					p.applyHeaders(false, p.serverPend, p.serverBlock, p.serverEnd)
					p.serverPend, p.serverBlock, p.serverEnd = 0, nil, false
				}
			}
		case frameData:
			if streamID == 0 {
				continue
			}
			chunk, ok := dataPayload(payload, flags)
			if !ok {
				continue
			}
			st := p.stream(streamID)
			if st == nil {
				continue
			}
			if request {
				st.t.RequestBodyLen += len(chunk)
				st.reqPreview = appendPreview(st.reqPreview, chunk)
				p.appendBody(st, true, chunk)
				if flags&flagEndStream != 0 {
					st.requestSeen = true
					st.reqEnded = true
				}
			} else {
				st.t.ResponseBodyLen += len(chunk)
				st.respPreview = appendPreview(st.respPreview, chunk)
				p.appendBody(st, false, chunk)
				if flags&flagEndStream != 0 {
					st.responseSeen = true
					st.respEnded = true
				}
			}
		case framePushPromise:
			continue
		}
	}
}

func appendPreview(dst, data []byte) []byte {
	if len(dst) >= previewLimit {
		return dst
	}
	remaining := previewLimit - len(dst)
	if len(data) > remaining {
		data = data[:remaining]
	}
	return append(dst, data...)
}

func previewText(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	var b strings.Builder
	for _, c := range data {
		if c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c < 0x7f) {
			b.WriteByte(c)
		} else {
			b.WriteByte('.')
		}
	}
	return strings.TrimSpace(b.String())
}

// ParseConnection decodes HTTP/2 frames and HPACK headers from reassembled client and server streams of one connection.
func ParseConnection(clientStream, serverStream []byte) []Transaction {
	if !StartsWithPreface(clientStream) {
		return nil
	}
	p := &connectionParser{
		streams:   map[uint32]*streamState{},
		clientDec: hpack.NewDecoder(4096, nil),
		serverDec: hpack.NewDecoder(4096, nil),
	}
	p.parseDirection(clientStream[len(ClientPreface):], true)
	p.parseDirection(serverStream, false)
	ids := make([]uint32, 0, len(p.streams))
	for id, st := range p.streams {
		if !st.requestSeen && !st.responseSeen && st.t.RequestBodyLen == 0 && st.t.ResponseBodyLen == 0 {
			continue
		}
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	out := make([]Transaction, 0, len(ids))
	for _, id := range ids {
		st := p.streams[id]
		t := st.t
		t.Responded = st.requestSeen && st.responseSeen
		t.RequestPreview = previewText(st.reqPreview)
		t.ResponsePreview = previewText(st.respPreview)
		t.RequestHeaders = st.reqHeaders
		t.ResponseHeaders = st.respHeaders
		t.RequestBody = append([]byte(nil), st.reqBody...)
		t.ResponseBody = append([]byte(nil), st.respBody...)
		t.RequestTruncated = st.reqTruncated || (len(st.reqBody) > 0 && !st.reqEnded)
		t.ResponseTruncated = st.respTruncated || (len(st.respBody) > 0 && !st.respEnded)
		out = append(out, t)
	}
	return out
}
```

`internal/store/http2.go`（完整文件）：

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
	"sort"

	"github.com/sre-zone/acapa/internal/http2"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

var maxHTTP2Transactions = 65536

type http2Item struct {
	firstSeq            int64
	flowIndex           int
	firstTSNs, lastTSNs int64
	h2                  http2.Transaction
	tx                  model.HTTP2Transaction
}

func http2SummaryAdd(summary *model.HTTP2Summary, tx model.HTTP2Transaction) {
	summary.Total++
	if tx.Responded {
		summary.Matched++
	} else {
		summary.Incomplete++
	}
	if tx.Encrypted {
		summary.Encrypted++
	} else {
		summary.Plaintext++
	}
	switch {
	case tx.StatusCode >= 500 && tx.StatusCode < 600:
		summary.Status5xx++
	case tx.StatusCode >= 400 && tx.StatusCode < 500:
		summary.Status4xx++
	}
}

// parseHTTP2Flows reconstructs HTTP/2 transactions from plaintext h2c and TLS-decrypted h2 TCP connections.
func parseHTTP2Flows(flows []tcpFlow, keyStore tlsdec.KeyStore, limit int) []http2Item {
	if limit <= 0 {
		return nil
	}
	var items []http2Item
outer:
	for _, f := range flows {
		if len(items) >= limit {
			break
		}
		var (
			clientStream, serverStream []byte
			clientIP, serverIP         string
			clientPort, serverPort     uint16
			encrypted                  bool
		)
		switch {
		case http2.StartsWithPreface(f.streamAB):
			clientStream, serverStream = f.streamAB, f.streamBA
			clientIP, clientPort = f.aIP, f.aPort
			serverIP, serverPort = f.bIP, f.bPort
		case http2.StartsWithPreface(f.streamBA):
			clientStream, serverStream = f.streamBA, f.streamAB
			clientIP, clientPort = f.bIP, f.bPort
			serverIP, serverPort = f.aIP, f.aPort
		case tlsdec.LooksLikeTLS(f.streamAB) || tlsdec.LooksLikeTLS(f.streamBA):
			clientStream, serverStream = f.streamAB, f.streamBA
			clientIP, clientPort = f.aIP, f.aPort
			serverIP, serverPort = f.bIP, f.bPort
			if tlsdec.HasClientHello(f.streamBA) && !tlsdec.HasClientHello(f.streamAB) {
				clientStream, serverStream = f.streamBA, f.streamAB
				clientIP, clientPort = f.bIP, f.bPort
				serverIP, serverPort = f.aIP, f.aPort
			}
			res := tlsdec.DecryptConnection(clientStream, serverStream, keyStore)
			if res.Status != tlsdec.StatusDecrypted || res.Protocol != "http/2" {
				continue
			}
			clientStream, serverStream = res.ClientPlaintext, res.ServerPlaintext
			encrypted = true
		default:
			continue
		}
		if !http2.StartsWithPreface(clientStream) {
			continue
		}
		for flowIndex, tx := range http2.ParseConnection(clientStream, serverStream) {
			if len(items) >= limit {
				break outer
			}
			cp, sp := clientPort, serverPort
			items = append(items, http2Item{
				firstSeq: f.firstSeq, flowIndex: flowIndex, firstTSNs: f.firstTSNs, lastTSNs: f.lastTSNs, h2: tx,
				tx: model.HTTP2Transaction{
					StreamID: tx.StreamID, ClientIP: clientIP, ClientPort: &cp, ServerIP: serverIP, ServerPort: &sp,
					Encrypted: encrypted, Method: tx.Method, Scheme: tx.Scheme, Authority: tx.Authority, Path: tx.Path,
					StatusCode: tx.StatusCode, ContentType: tx.ContentType, UserAgent: tx.UserAgent,
					RequestBodyLen: tx.RequestBodyLen, ResponseBodyLen: tx.ResponseBodyLen,
					RequestPreview: tx.RequestPreview, ResponsePreview: tx.ResponsePreview, Responded: tx.Responded,
				},
			})
		}
	}
	return items
}

func sortHTTP2Items(items []http2Item) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.firstSeq != b.firstSeq {
			return a.firstSeq < b.firstSeq
		}
		if a.tx.ClientIP != b.tx.ClientIP {
			return a.tx.ClientIP < b.tx.ClientIP
		}
		if a.tx.ClientPort != nil && b.tx.ClientPort != nil && *a.tx.ClientPort != *b.tx.ClientPort {
			return *a.tx.ClientPort < *b.tx.ClientPort
		}
		return a.tx.StreamID < b.tx.StreamID
	})
}

// HTTP2Report reconstructs HTTP/2 transactions from plaintext h2c and TLS-decrypted h2 TCP connections of a capture.
func (s *Store) HTTP2Report(ctx context.Context, captureID int64, limit, offset int) (*model.HTTP2Report, error) {
	out := &model.HTTP2Report{Items: []model.HTTP2Transaction{}}
	capture, err := s.GetCapture(ctx, captureID)
	if err != nil {
		return out, err
	}
	keys, err := s.tlsKeys(ctx, captureID)
	if err != nil {
		return out, err
	}
	keyStore := tlsdec.NewKeyStore(keys)
	flows, err := s.collectTCPFlows(ctx, captureID, capture.LinkType)
	if err != nil {
		return out, err
	}
	items := parseHTTP2Flows(flows, keyStore, maxHTTP2Transactions)
	sortHTTP2Items(items)
	out.Total = int64(len(items))
	for _, item := range items {
		http2SummaryAdd(&out.Summary, item.tx)
	}
	start, end := paginate(len(items), limit, offset)
	for _, item := range items[start:end] {
		out.Items = append(out.Items, item.tx)
	}
	return out, nil
}
```

`internal/store/analysis.go`（完整文件）：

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
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/app"
	"github.com/sre-zone/acapa/internal/flow"
	"github.com/sre-zone/acapa/internal/http1"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/security"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

var (
	maxAnalysisCredentials  = 4096
	maxAnalysisFiles        = 256
	maxAnalysisFileBytes    = 8 << 20
	maxAnalysisUDPScanBytes = 16 << 20
)

const maxProtocolExtractedFileBytes = 1 << 20

type analysisResult struct {
	credentials []model.CredentialInfo
	files       []model.FileInfo
	fileData    map[string][]byte
	fileBytes   int
}

func newAnalysisResult() *analysisResult {
	return &analysisResult{fileData: map[string][]byte{}}
}

func nanoFromNS(tsNS int64) model.NanoTime {
	if tsNS <= 0 {
		return model.NanoTime{}
	}
	return model.NewNanoTime(time.Unix(0, tsNS).UTC())
}

func (out *analysisResult) addCredential(c model.Credential, seq, tsNS int64, srcIP, dstIP string, srcPort, dstPort uint16, encrypted bool) {
	if len(out.credentials) >= maxAnalysisCredentials {
		return
	}
	out.credentials = append(out.credentials, model.CredentialInfo{
		Seq: seq, Timestamp: nanoFromNS(tsNS), SrcIP: srcIP, DstIP: dstIP,
		SrcPort: tlsPortPtr(srcPort), DstPort: tlsPortPtr(dstPort),
		Source: c.Source, Username: c.Username, Password: c.Password, Token: c.Token, Detail: c.Detail,
		Encrypted: encrypted,
	})
}

func (out *analysisResult) addFile(file *model.ExtractedFile, seq, tsNS int64, encrypted bool, fallback string) {
	if file == nil || len(out.files) >= maxAnalysisFiles {
		return
	}
	if _, exists := out.fileData[file.SHA256]; exists {
		return
	}
	if out.fileBytes+len(file.Data) > maxAnalysisFileBytes {
		return
	}
	filename := file.Filename
	if filename == "" {
		filename = fallback
	}
	if filename == "" {
		filename = fmt.Sprintf("file-%d", seq)
	}
	out.files = append(out.files, model.FileInfo{
		Seq: seq, Timestamp: nanoFromNS(tsNS), Source: file.Source, Filename: filename,
		ContentType: file.ContentType, Size: int64(file.Size), SHA256: file.SHA256, Magic: file.Magic,
		Encrypted: encrypted,
	})
	out.fileData[file.SHA256] = append([]byte(nil), file.Data...)
	out.fileBytes += len(file.Data)
}

func addAnalysisMessage(out *analysisResult, msg http1.Message, isRequest bool, seq, tsNS int64, srcIP string, srcPort uint16, dstIP string, dstPort uint16) {
	creds, file := app.ExtractHTTPParts(msg.Headers, msg.Body, msg.URI, isRequest)
	if msg.Truncated {
		file = nil
	}
	for _, c := range creds {
		out.addCredential(c, seq, tsNS, srcIP, dstIP, srcPort, dstPort, true)
	}
	out.addFile(file, seq, tsNS, true, fmt.Sprintf("response-%d", seq))
}

var protocolServerPorts = map[uint16]string{
	23: "telnet", 25: "smtp", 587: "smtp", 110: "pop3", 143: "imap",
	194: "irc", 6667: "irc", 6379: "redis", 1883: "mqtt", 389: "ldap",
	139: "smb", 445: "smb",
}

func parseProtocolTCP(service string, client, server []byte) ([]model.Credential, []*model.ExtractedFile) {
	switch service {
	case "telnet":
		return app.ParseTelnet(client, server), nil
	case "smtp":
		return app.ParseSMTP(client, server), nil
	case "pop3":
		return app.ParsePOP3(client, server), nil
	case "imap":
		return app.ParseIMAP(client, server), nil
	case "irc":
		return app.ParseIRC(client, server), nil
	case "redis":
		return app.ParseRedis(client, server), nil
	case "mqtt":
		return app.ParseMQTT(client), nil
	case "ldap":
		return app.ParseLDAP(client), nil
	case "smb":
		return nil, app.ExtractSMB2Files(client, server)
	}
	return nil, nil
}

func extractProtocolFlows(out *analysisResult, flows []tcpFlow) {
	for _, f := range flows {
		if len(out.credentials) >= maxAnalysisCredentials && len(out.files) >= maxAnalysisFiles {
			break
		}
		svcA, okA := protocolServerPorts[f.aPort]
		svcB, okB := protocolServerPorts[f.bPort]
		var (
			service                    string
			clientStream, serverStream []byte
			clientIP, serverIP         string
			clientPort, serverPort     uint16
		)
		switch {
		case okA && !okB:
			service, clientStream, serverStream = svcA, f.streamBA, f.streamAB
			clientIP, clientPort, serverIP, serverPort = f.bIP, f.bPort, f.aIP, f.aPort
		case okB && !okA:
			service, clientStream, serverStream = svcB, f.streamAB, f.streamBA
			clientIP, clientPort, serverIP, serverPort = f.aIP, f.aPort, f.bIP, f.bPort
		case okA && okB:
			continue
		default:
			continue
		}
		creds, files := parseProtocolTCP(service, clientStream, serverStream)
		for i, c := range creds {
			out.addCredential(c, f.firstSeq+int64(i), f.firstTSNs, clientIP, serverIP, clientPort, serverPort, false)
		}
		for i, file := range files {
			out.addFile(file, f.firstSeq+int64(len(creds)+i), f.lastTSNs, false, "")
		}
	}
}

type udpPacket struct {
	seq     int64
	tsNS    int64
	srcIP   string
	dstIP   string
	srcPort uint16
	dstPort uint16
	payload []byte
}

const maxTFTPTransfers = 128

const udpPacketSelect = `SELECT p.seq, p.ts_ns, p.src_ip, p.dst_ip, p.src_port, p.dst_port, d.raw
	FROM packets p JOIN packet_details d ON d.packet_id = p.id
	WHERE p.capture_id = ? AND p.transport = 'UDP' AND p.network IN ('IPv4', 'IPv6')
		AND p.malformed = 0 AND p.payload_len > 0 AND p.src_port IS NOT NULL AND p.dst_port IS NOT NULL`

func (s *Store) scanUDPPackets(ctx context.Context, captureID int64, linkType uint32, query string, args []any, budget int) ([]udpPacket, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query UDP packets of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	var out []udpPacket
	retained := 0
	for rows.Next() {
		var (
			p       udpPacket
			srcPort sql.NullInt64
			dstPort sql.NullInt64
			raw     []byte
		)
		if err := rows.Scan(&p.seq, &p.tsNS, &p.srcIP, &p.dstIP, &srcPort, &dstPort, &raw); err != nil {
			return nil, fmt.Errorf("scan UDP packet of capture %d: %w", captureID, err)
		}
		if !srcPort.Valid || !dstPort.Valid {
			continue
		}
		seg, ok := flow.SegmentOf(raw, linkType)
		if !ok || seg.Transport != "UDP" || len(seg.Payload) == 0 {
			continue
		}
		if len(raw) > budget-retained {
			break
		}
		retained += len(raw)
		p.srcPort, p.dstPort = uint16(srcPort.Int64), uint16(dstPort.Int64)
		p.payload = seg.Payload
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query UDP packets of capture %d: %w", captureID, err)
	}
	return out, nil
}

func (s *Store) loadUDPPackets(ctx context.Context, captureID int64, linkType uint32, ports []uint16, budget int) ([]udpPacket, error) {
	query := udpPacketSelect
	args := []any{captureID}
	if len(ports) > 0 {
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ports)), ",")
		query += " AND (p.src_port IN (" + placeholders + ") OR p.dst_port IN (" + placeholders + "))"
		for _, port := range ports {
			args = append(args, port)
		}
		for _, port := range ports {
			args = append(args, port)
		}
	}
	query += " ORDER BY p.seq"
	return s.scanUDPPackets(ctx, captureID, linkType, query, args, budget)
}

func (s *Store) loadTFTPPackets(ctx context.Context, captureID int64, linkType uint32, transfers map[tftpKey]*tftpState, budget int) ([]udpPacket, error) {
	if len(transfers) == 0 {
		return nil, nil
	}
	conds := make([]string, 0, len(transfers))
	args := []any{captureID}
	for key := range transfers {
		conds = append(conds, "((p.src_ip = ? AND p.dst_ip = ? AND p.src_port = ?) OR (p.src_ip = ? AND p.dst_ip = ? AND p.dst_port = ?))")
		args = append(args, key.clientIP, key.serverIP, key.clientPort, key.serverIP, key.clientIP, key.clientPort)
	}
	query := udpPacketSelect + " AND (" + strings.Join(conds, " OR ") + ") ORDER BY p.seq"
	return s.scanUDPPackets(ctx, captureID, linkType, query, args, budget)
}

var radiusPorts = map[uint16]bool{1812: true, 1813: true, 1645: true, 1646: true}
var snmpPorts = map[uint16]bool{161: true, 162: true}

type tftpKey struct {
	clientIP   string
	clientPort uint16
	serverIP   string
}

type tftpState struct {
	filename  string
	blockSize int
	data      []byte
	nextBlock int
}

func tftpPacketKey(p udpPacket) (tftpKey, bool) {
	switch {
	case p.dstPort == 69 && p.srcPort != 69:
		return tftpKey{clientIP: p.srcIP, clientPort: p.srcPort, serverIP: p.dstIP}, true
	case p.srcPort == 69 && p.dstPort != 69:
		return tftpKey{clientIP: p.dstIP, clientPort: p.dstPort, serverIP: p.srcIP}, true
	}
	return tftpKey{}, false
}

func (s *Store) extractProtocolUDP(ctx context.Context, captureID int64, linkType uint32, out *analysisResult) error {
	initial, err := s.loadUDPPackets(ctx, captureID, linkType, []uint16{69, 161, 162, 1812, 1813, 1645, 1646}, maxAnalysisUDPScanBytes)
	if err != nil {
		return err
	}
	transfers := map[tftpKey]*tftpState{}
	for _, p := range initial {
		switch {
		case radiusPorts[p.srcPort] || radiusPorts[p.dstPort]:
			for _, c := range app.ParseRADIUS(p.payload) {
				out.addCredential(c, p.seq, p.tsNS, p.srcIP, p.dstIP, p.srcPort, p.dstPort, false)
			}
		case snmpPorts[p.srcPort] || snmpPorts[p.dstPort]:
			for _, c := range app.ParseSNMP(p.payload) {
				out.addCredential(c, p.seq, p.tsNS, p.srcIP, p.dstIP, p.srcPort, p.dstPort, false)
			}
		}
		if key, ok := tftpPacketKey(p); ok {
			if filename, blockSize, ok := app.ParseTFTPRequest(p.payload); ok {
				if _, exists := transfers[key]; !exists {
					if len(transfers) >= maxTFTPTransfers {
						continue
					}
					transfers[key] = &tftpState{filename: filename, blockSize: blockSize, nextBlock: 1}
				}
			}
		}
	}
	if len(transfers) == 0 {
		return nil
	}
	all, err := s.loadTFTPPackets(ctx, captureID, linkType, transfers, maxAnalysisUDPScanBytes)
	if err != nil {
		return err
	}
	for _, p := range all {
		block, payload, ok := app.ParseTFTPData(p.payload)
		if !ok {
			continue
		}
		matchedKey := tftpKey{clientIP: p.dstIP, clientPort: p.dstPort, serverIP: p.srcIP}
		state := transfers[matchedKey]
		if state == nil {
			matchedKey = tftpKey{clientIP: p.srcIP, clientPort: p.srcPort, serverIP: p.dstIP}
			state = transfers[matchedKey]
		}
		if state == nil || block != state.nextBlock {
			continue
		}
		if len(state.data)+len(payload) > maxProtocolExtractedFileBytes {
			delete(transfers, matchedKey)
			continue
		}
		state.data = append(state.data, payload...)
		state.nextBlock++
		if len(payload) < state.blockSize {
			sum := sha256.Sum256(state.data)
			file := &model.ExtractedFile{
				Source: "tftp", Filename: state.filename, ContentType: "application/octet-stream",
				Size: len(state.data), SHA256: hex.EncodeToString(sum[:]), Magic: http.DetectContentType(state.data),
				Data: append([]byte(nil), state.data...),
			}
			out.addFile(file, p.seq, p.tsNS, false, "")
			delete(transfers, matchedKey)
		}
	}
	return nil
}

func (s *Store) captureHasProtocolTCP(ctx context.Context, captureID int64) (bool, error) {
	ports := make([]uint16, 0, len(protocolServerPorts))
	for port := range protocolServerPorts {
		ports = append(ports, port)
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ports)), ",")
	query := `SELECT EXISTS(SELECT 1 FROM packets WHERE capture_id = ? AND transport = 'TCP'
		AND (src_port IN (` + placeholders + `) OR dst_port IN (` + placeholders + `)) LIMIT 1)`
	args := make([]any, 0, 1+len(ports)*2)
	args = append(args, captureID)
	for _, port := range ports {
		args = append(args, port)
	}
	for _, port := range ports {
		args = append(args, port)
	}
	var exists int
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&exists); err != nil {
		return false, fmt.Errorf("query protocol TCP packets of capture %d: %w", captureID, err)
	}
	return exists != 0, nil
}

func (s *Store) captureHasHTTP2Candidate(ctx context.Context, captureID int64) (bool, error) {
	var exists int
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM packets WHERE capture_id = ? AND transport = 'TCP'
		AND payload_len > 0 AND (service = 'http' OR src_port IN (80, 443, 8080, 8443) OR dst_port IN (80, 443, 8080, 8443)) LIMIT 1)`, captureID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("query HTTP/2 TCP candidates of capture %d: %w", captureID, err)
	}
	return exists != 0, nil
}

func extractHTTP2Analysis(out *analysisResult, items []http2Item) {
	for _, item := range items {
		if len(out.credentials) >= maxAnalysisCredentials && len(out.files) >= maxAnalysisFiles {
			break
		}
		tx := item.tx
		encrypted := tx.Encrypted
		clientPort, serverPort := uint16(0), uint16(0)
		if tx.ClientPort != nil {
			clientPort = *tx.ClientPort
		}
		if tx.ServerPort != nil {
			serverPort = *tx.ServerPort
		}
		seq := item.firstSeq + int64(item.flowIndex*2)
		requestSeen := item.h2.Method != "" || item.h2.Path != "" || item.h2.Authority != "" || len(item.h2.RequestHeaders) > 0 || item.h2.RequestBodyLen > 0
		if requestSeen {
			creds, _ := app.ExtractHTTPParts(item.h2.RequestHeaders, item.h2.RequestBody, item.h2.Path, true)
			for _, c := range creds {
				out.addCredential(c, seq, item.firstTSNs, tx.ClientIP, tx.ServerIP, clientPort, serverPort, encrypted)
			}
		}
		responseSeen := item.h2.StatusCode != 0 || len(item.h2.ResponseHeaders) > 0 || item.h2.ResponseBodyLen > 0
		if responseSeen {
			creds, file := app.ExtractHTTPParts(item.h2.ResponseHeaders, item.h2.ResponseBody, item.h2.Path, false)
			if item.h2.ResponseTruncated {
				file = nil
			}
			for _, c := range creds {
				out.addCredential(c, seq+1, item.lastTSNs, tx.ServerIP, tx.ClientIP, serverPort, clientPort, encrypted)
			}
			if file != nil {
				out.addFile(file, seq+1, item.lastTSNs, encrypted, fmt.Sprintf("response-%d", seq+1))
			}
		}
	}
}

// captureAnalysis decodes TLS HTTP/1.1 traffic and plaintext protocol streams of a capture into credential and file findings.
func (s *Store) captureAnalysis(ctx context.Context, captureID int64) (*analysisResult, error) {
	out := newAnalysisResult()
	capture, err := s.GetCapture(ctx, captureID)
	if err != nil {
		return out, err
	}
	keys, err := s.tlsKeys(ctx, captureID)
	if err != nil {
		return out, err
	}
	var flows []tcpFlow
	needFlows := len(keys) > 0
	if !needFlows {
		needFlows, err = s.captureHasProtocolTCP(ctx, captureID)
		if err != nil {
			return out, err
		}
	}
	if !needFlows {
		needFlows, err = s.captureHasHTTP2Candidate(ctx, captureID)
		if err != nil {
			return out, err
		}
	}
	if needFlows {
		flows, err = s.collectTCPFlows(ctx, captureID, capture.LinkType)
		if err != nil {
			return out, err
		}
	}
	if len(keys) > 0 {
		keyStore := tlsdec.NewKeyStore(keys)
		for _, f := range flows {
			if len(out.credentials) >= maxAnalysisCredentials && len(out.files) >= maxAnalysisFiles {
				break
			}
			client, server, clientIP, clientPort, serverIP, serverPort, encrypted, ok := http1Orient(f, keyStore)
			if !ok || !encrypted {
				continue
			}
			reqs := http1.ParseStreamWithOptions(client, true, http1.ParseOptions{KeepBody: true})
			methods := make([]string, len(reqs))
			for i := range reqs {
				methods[i] = reqs[i].Method
			}
			resps := http1.ParseStreamWithOptions(server, false, http1.ParseOptions{KeepBody: true, RequestMethods: methods})
			count := len(reqs)
			if len(resps) > count {
				count = len(resps)
			}
			for i := 0; i < count; i++ {
				baseSeq := f.firstSeq + int64(i*2)
				if i < len(reqs) {
					addAnalysisMessage(out, reqs[i], true, baseSeq, f.firstTSNs, clientIP, clientPort, serverIP, serverPort)
				}
				if i < len(resps) {
					addAnalysisMessage(out, resps[i], false, baseSeq+1, f.lastTSNs, serverIP, serverPort, clientIP, clientPort)
				}
			}
		}
	}
	if len(flows) > 0 {
		keyStore := tlsdec.NewKeyStore(keys)
		extractHTTP2Analysis(out, parseHTTP2Flows(flows, keyStore, maxHTTP2Transactions))
	}
	extractProtocolFlows(out, flows)
	if err := s.extractProtocolUDP(ctx, captureID, capture.LinkType, out); err != nil {
		return out, err
	}
	return out, nil
}

func mergeAnalysisSecurityFacts(facts *security.Facts, analysis *analysisResult) {
	if analysis == nil {
		return
	}
	for _, c := range analysis.credentials {
		ts := int64(0)
		if !c.Timestamp.IsZero() {
			ts = c.Timestamp.Time.UnixNano()
		}
		facts.Credentials = append(facts.Credentials, security.CredFact{
			Seq: c.Seq, TSNs: ts, SrcIP: c.SrcIP, DstIP: c.DstIP,
			Source: c.Source, Username: c.Username, Password: c.Password, Token: c.Token, Detail: c.Detail, Encrypted: c.Encrypted,
		})
	}
	for _, f := range analysis.files {
		ts := int64(0)
		if !f.Timestamp.IsZero() {
			ts = f.Timestamp.Time.UnixNano()
		}
		facts.Files = append(facts.Files, security.FileFact{
			Seq: f.Seq, TSNs: ts, Source: f.Source, Filename: f.Filename, ContentType: f.ContentType,
			Magic: f.Magic, SHA256: f.SHA256, Size: f.Size, Encrypted: f.Encrypted,
		})
	}
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test ./internal/http2/ ./internal/store/ ./internal/api/ && go test ./...`

Expected: PASS（http2 新增 2 个测试函数，store 新增 2 个测试函数；既有全部 Go 测试通过）。

- [ ] **Step 5: 提交**

```bash
git add internal/http2/http2.go internal/http2/http2_test.go internal/store/http2.go internal/store/analysis.go internal/store/http2_forensics_test.go
git commit -m "feat: backfill HTTP/2 plaintext into forensics analysis"
```

---

### Task 2: HTTP/2 夹具与凭据/文件页面验收（Web/E2E）

**Files:**
- Modify: `web/e2e/fixtures.ts`
- Modify: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: `buildHTTP2Pcap()` 的 h2c 请求/响应与 TLS h2 响应、既有第 18 个验收用例。
- Produces: h2c 请求头含 Basic Authorization、Cookie，响应头含 Set-Cookie 与 `content-disposition: attachment; filename="h2-plain.txt"`；TLS h2 响应含 `attachment; filename="h2-secure.txt"`；第 18 个用例追加凭据页（HTTP Basic/alice/secret/HTTP Set-Cookie/sid=h2-set）与文件页（2 行、h2-plain.txt、h2-secure.txt）断言。

- [ ] **Step 1: 编写失败测试/夹具**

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
        ['authorization', 'Basic YWxpY2U6c2VjcmV0'],
        ['cookie', 'session=h2-cookie'],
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
        ['set-cookie', 'sid=h2-set'],
        ['content-disposition', 'attachment; filename="h2-plain.txt"'],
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
        ['content-disposition', 'attachment; filename="h2-secure.txt"'],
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

  await nav.getByText('明文凭据', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/credentials$/);
  const h2CredCard = page.locator('.ant-card', { hasText: '明文凭据' });
  await expect(h2CredCard.locator('.packet-table')).toContainText('HTTP Basic');
  await expect(h2CredCard.locator('.packet-table')).toContainText('alice');
  await expect(h2CredCard.locator('.packet-table')).toContainText('secret');
  await expect(h2CredCard.locator('.packet-table')).toContainText('HTTP Set-Cookie');
  await expect(h2CredCard.locator('.packet-table')).toContainText('sid=h2-set');

  await nav.getByText('提取的文件', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/files$/);
  const h2FileCard = page.locator('.ant-card', { hasText: '提取的文件' });
  const h2FileRows = h2FileCard.locator('.packet-table tbody tr.ant-table-row');
  await expect(h2FileRows).toHaveCount(2);
  await expect(h2FileCard.locator('.packet-table')).toContainText('h2-plain.txt');
  await expect(h2FileCard.locator('.packet-table')).toContainText('h2-secure.txt');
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

Run: `cd web && npm run build && npx playwright test -g "reconstruct HTTP/2 plaintext"`

Expected: FAIL（凭据/文件页无 HTTP/2 提取结果）。

- [ ] **Step 3: 实现说明**

本任务夹具与断言已在上一步完整给出，无额外实现文件；后端 Task 1 提供提取能力。

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && npm test -- --run && npm run build && npm run e2e`

Expected: PASS（Vitest 25/98；Playwright 25 个验收全部通过，第 18 个含凭据/文件断言）。

- [ ] **Step 5: 提交**

```bash
git add web/e2e/fixtures.ts web/e2e/acceptance.spec.ts
git commit -m "test: verify HTTP/2 credential and file extraction in e2e"
```

### 执行后修订

按 Subagent-driven 方式在 worktree `http2-forensics` 执行 2 个任务并 fast-forward 合并到本地 `main`。实现提交：`c68b3a3`（Task 1 HTTP/2 头/正文保留与取证回灌）、`75e5671`（Task 2 HTTP/2 夹具与第 18 个 e2e 断言）、`1515c27`（终审修复：每流序号、流级截断/END_STREAM 完备性、头保留字节预算）、`014285f`（复审修复：移除连接级截断标记，避免误伤已完成复用流，补复用测试）。任务评审 Task 1/2 Approved；整分支终审 With fixes（3 Important：全局序号偏移；重装截断/END_STREAM 未传播可落半截文件；头 map 无字节预算）→ `1515c27` 后定向复审指出连接级 broken 标记会误判已完成复用流 → `014285f` 改为仅按流内切帧/缺 END_STREAM 判定并补解析器与存储复用测试 → 定向复审 READY。合并后 `main` 代码提交 `014285f`；本计划文件代码块已同步最终版，spec §17.30 与路线图同步更新。

### 最终验证（合并后 main，`014285f`）

- 后端：`gofmt -l internal cmd` 无输出，`go vet ./...` 通过，`go test ./...` 全部包通过（顶层 435 个测试 PASS，新增 HTTP/2 解析/存储测试 9 个）。
- 前端：`npx tsc --noEmit` 通过，Vitest 25 文件/98 测试通过，Playwright 25/25 通过（第 18 个用例断言 HTTP/2 凭据页与文件页）。
