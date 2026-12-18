# HTTP/2 明文还原（阶段 6c-2）Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 PacketLens 阶段 6c 的第二个切片（6c-2）：新增 HTTP/2 帧解析与 HPACK 解码引擎，基于共享的 TCP 流重组同时还原明文 h2c 与已解密 TLS h2 流中的 HTTP/2 事务，提供 `/api/v1/captures/{id}/app/http2` 报告 API，并在 HTTP 事务页面下方新增“HTTP/2 事务”卡片（KPI 与事务表）及第 18 个 Playwright 验收。

**Architecture:** 新增纯 Go 包 `internal/http2`（帧头/填充/优先级剥离、HEADERS+CONTINUATION 拼装、按方向独立的 HPACK 解码器、DATA 长度与 256 字节净化预览）；从 `TLSDecryptReport` 抽出共享的 `collectTCPFlows`（沿用单方向 2 MiB+64 KiB 与全局 64 MiB 保留预算）避免重复重组；`Store.HTTP2Report` 对明文 h2c（客户端流以 HTTP/2 连接前言开头）与 TLS 解密成功且协议识别为 `http/2` 的流调用解析器并按流序聚合；新增 GET API（简洁分页）；前端新增 `app.http2.*` 中英键、类型/客户端函数、`HTTP2Card` 组件并挂在既有 HTTP 事务卡片下方；e2e 用确定性 h2c + TLS 1.2 AES-128-GCM h2 夹具（4 包）验证导入密钥前后的事务变化。

**Tech Stack:** Go 1.27 + `golang.org/x/net/http2/hpack`（将既有间接依赖 `golang.org/x/net v0.55.0` 提升为直接 require；不新增模块或版本，`go.sum` 不修改）+ SQLite（既有表，无新迁移）+ React 19/TypeScript/Vite/antd 6/TanStack Query 5 + Playwright 1.66。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md` 第 17.21 节（阶段 6c-2），以及第 17.20 节 TLS 解密引擎与第 17.5 节既有 HTTP 事务约定。

**验证记录:** 计划写完后把本文档中的代码块原样抽出，在仓库外的临时副本按任务重放：任务 1–5 的 RED/GREEN 检查点按预期（任务 1/2/3 为 Go 编译或断言 RED→GREEN，任务 4 为 `messages.test.ts` 失败→通过，任务 5 为第 18 个 e2e 找不到“HTTP/2 事务”卡片 RED→通过）；Go 顶层 `--- PASS` 最终为 354（起点 347，新增 7 个测试：http2 5、store 1、api 1）；Vitest 24 个文件 96 个通过（起点 24/96，仅既有测试内新增断言）；Playwright 18 个验收通过（约 1.2 分钟）。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 17.21.1 `internal/http2` 帧/HPACK 解析引擎、`testpackets` HTTP/2 夹具与 `x/net` 直接依赖 | 任务 1 |
| 17.21.2 共享 TCP 流重组、模型与 `Store.HTTP2Report`（h2c 与 TLS 解密 h2） | 任务 2 |
| 17.21.3 `/api/v1/captures/{id}/app/http2` 报告 API 与测试 | 任务 3 |
| 17.21.4 前端词典键、类型与客户端 API | 任务 4 |
| 17.21.5 HTTP 事务页“HTTP/2 事务”卡片、e2e 夹具与第 18 个 Playwright 验收 | 任务 5 |

## Global Constraints

- 新增 Go 源文件（含 `_test.go`）必须带现有脚手架的 MIT 许可头；修改的 Go 文件保持既有格式与许可头；`web/` 文件不加许可头；默认不写代码注释（除非解释非显然约束）。
- 仅将 `golang.org/x/net v0.55.0` 从间接依赖提升为直接 require（`go.mod` 唯一变化），不新增 Go 模块或版本，`go.sum`/`web/pnpm-lock.yaml`/`web/package.json` 不修改；只改本计划列出的文件；`go mod tidy` 不得再改动 `go.mod`/`go.sum`。
- 提交信息用英文 `feat:`/`test:`/`fix:`；每次只 `git add` 任务列出的文件；构建/e2e 产物（`internal/webui/dist/` 除 `.gitkeep`、`web/.e2e-data`、`web/test-results`、`web/playwright-report`、`web/tsconfig.tsbuildinfo`、`web/node_modules`）不入库。
- 后端：Go 1.27，`gofmt -l internal cmd` 无输出、`go vet ./...` 无输出、`go test -count=1 ./...` 全通过；API 错误文案保持英文，错误响应沿用 `{"error":{"code":"...","message":"..."}}`；本阶段无数据库迁移、无 schema 变更。
- 前端：`npx tsc --noEmit`、`pnpm test`、`pnpm build`、`pnpm e2e` 通过；默认中文文案与既有 17 个 Playwright 用例不回归；新 i18n 键中英成对且默认中文值正确；既有 HTTP 事务卡片与 TLS / 证书页面行为不变。
- HTTP/2 解析范围：支持明文 h2c（客户端流以 `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` 前言开头）与 TLS 解密成功且 `Protocol == "http/2"` 的连接；解析 DATA/HEADERS/CONTINUATION，剥离 PADDED/PRIORITY，忽略 SETTINGS/PING/WINDOW_UPDATE/RST/GOAWAY/PRIORITY/PUSH_PROMISE 等帧；按方向维护 HPACK 动态表；请求/响应体长度按完整 DATA 载荷累计，预览截断 256 字节并净化非可打印字符；未导入密钥的 TLS 连接不在 HTTP/2 事务中显示（在 TLS 解密页显示 `无密钥`）；不新增缓存；无鉴权。

## Review Focus

以下是主流程测试不会自然覆盖、但很容易出错的输入或情形。每一条都在对应任务里补了测试。

1. **HTTP/2 帧与 HPACK 状态**：带 PADDED 与 PRIORITY 的 HEADERS、被拆成 HEADERS + CONTINUATION 的头块、同一连接多条流复用 HPACK 动态表（第二请求仅用索引引用前一条目的字段）、无响应体的 END_STREAM 响应、仅请求未响应、无效前言返回空；DATA 载荷超过 256 字节时只截断预览但字节计数保持完整，非可打印字节净化为 `.`。测试在任务 1 的 `TestParseConnection*`。
2. **共享 TCP 重组与 TLS 回归**：抽出的 `collectTCPFlows` 与原单向 2 MiB+64 KiB、全局 64 MiB 保留预算语义一致，`TLSDecryptReport` 行为与既有 4 个 Store 测试不变；`HTTP2Report` 仅纳入 h2c 与解密成功的 TLS h2（即使 TLS http/1.1 流已解密也排除），正确区分客户端/服务端方向、按流序排序、汇总 matched/incomplete/encrypted/plaintext/4xx/5xx，支持分页与缺失捕获 404。测试在任务 2 的 `TestHTTP2Report` 与既有 `TestTLS*`。
3. **API 契约**：`GET /api/v1/captures/{id}/app/http2?limit=&offset=` 返回报告 JSON；limit 越界 400、缺失捕获 404、非 GET 返回 405 且 `Allow: GET`；分页 offset 正确。测试在任务 3 的 `TestAppHTTP2API`。
4. **前端并存与本地化**：HTTP 页同时保留原有“HTTP 事务”卡片与新增“HTTP/2 事务”卡片，新卡片标题不能包含连续子串 `HTTP 事务`/`HTTP Transactions`（既有 e2e 以 `.ant-card-head-title` 子串定位原卡片）；无 HTTP/2 数据时显示空态且不渲染表格（既有 demo.pcap 的 e2e 行数不变）；KPI/列头/结果标签中英成对。测试在任务 4 的 `messages.test.ts` 与任务 5 的第 16/18 个 e2e。
5. **端到端流程**：第 18 个 e2e 上传 4 包夹具后，未导入密钥时仅显示 1 条 h2c 明文事务（h2c/POST /submit/plain-ok）；到 TLS 页导入 `HTTP2_KEYLOG` 后回到 HTTP 页显示 2 条（含 TLS/GET /secure/example.com/secure-ok），且原 h2c 行仍在。测试在任务 5。

---

### Task 1: HTTP/2 帧与 HPACK 解析引擎、测试夹具与 x/net 直接依赖

**Files:**
- Modify: `go.mod`
- Modify: `internal/testpackets/tls_decrypt.go`
- Create: `internal/testpackets/http2.go`
- Create: `internal/http2/http2.go`
- Create: `internal/http2/http2_test.go`

**Interfaces:**
- Consumes: 标准库；既有 `internal/testpackets` 辅助函数与 `TLSDecryptFixture`；`golang.org/x/net/http2/hpack`（先作为间接依赖已可用，任务完成后转为直接 require）。
- Produces: `testpackets.TLS12AES128GCMFixtureWithPayloads(clientApp, serverApp []byte, alpn string) TLSDecryptFixture`（既有 `TLS12AES128GCMFixture()` 委托到它）；`testpackets.H2ClientPreface`/`H2Frame`/`H2SettingsFrame`/`H2HeaderBlock`/`H2HeadersFrame`/`H2ContinuationHeadersFrame`/`H2DataFrame`/`H2PlainConnection`；`http2.ClientPreface`、`http2.StartsWithPreface(stream []byte) bool`、`http2.ParseConnection(clientStream, serverStream []byte) []Transaction`（`Transaction{StreamID, Method, Scheme, Authority, Path, StatusCode, ContentType, UserAgent, RequestBodyLen, ResponseBodyLen, RequestPreview, ResponsePreview, Responded}`）。

先写夹具与失败测试确认 RED，再实现解析器并把 `x/net` 提升为直接依赖确认 GREEN。

- [ ] **Step 1: 写测试夹具与失败测试**

`internal/testpackets/tls_decrypt.go`（完整文件）：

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

package testpackets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"hash"
)

// TLSDecryptFixture is a deterministic TLS connection whose keylog decrypts its application data.
type TLSDecryptFixture struct {
	Keylog       string
	ClientStream []byte
	ServerStream []byte
	ClientApp    []byte
	ServerApp    []byte
}

func deterministicBytes(start byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

func appendExtension(exts []byte, typ uint16, data []byte) []byte {
	var header [4]byte
	binary.BigEndian.PutUint16(header[:2], typ)
	binary.BigEndian.PutUint16(header[2:], uint16(len(data)))
	exts = append(exts, header[:]...)
	return append(exts, data...)
}

func sniExtension(host string) []byte {
	name := []byte(host)
	data := []byte{byte((len(name) + 3) >> 8), byte(len(name) + 3), 0, byte(len(name) >> 8), byte(len(name))}
	return append(data, name...)
}

func alpnExtension(proto string) []byte {
	p := []byte(proto)
	data := []byte{0, byte(len(p) + 1), byte(len(p))}
	return append(data, p...)
}

func clientHelloRecord(random []byte, cipher uint16, alpn string, supportedVersions bool) []byte {
	exts := appendExtension(nil, 0, sniExtension("example.com"))
	if alpn != "" {
		exts = appendExtension(exts, 16, alpnExtension(alpn))
	}
	if supportedVersions {
		exts = appendExtension(exts, 43, []byte{4, 0x03, 0x04, 0x03, 0x03})
	}
	body := []byte{0x03, 0x03}
	body = append(body, random...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, byte(cipher>>8), byte(cipher))
	body = append(body, 0x01, 0x00)
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	hs := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return wrapTLSRecord(0x16, 0x0301, append(hs, body...))
}

func serverHelloRecord(random []byte, cipher uint16, alpn string, tls13 bool) []byte {
	var exts []byte
	if alpn != "" {
		exts = appendExtension(exts, 16, alpnExtension(alpn))
	}
	if tls13 {
		exts = appendExtension(exts, 43, []byte{0x03, 0x04})
	}
	body := []byte{0x03, 0x03}
	body = append(body, random...)
	body = append(body, 0x00)
	body = append(body, byte(cipher>>8), byte(cipher), 0x00)
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	hs := []byte{0x02, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return wrapTLSRecord(0x16, 0x0303, append(hs, body...))
}

func wrapTLSRecord(typ byte, version uint16, payload []byte) []byte {
	rec := make([]byte, 5+len(payload))
	rec[0] = typ
	binary.BigEndian.PutUint16(rec[1:3], version)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload)))
	copy(rec[5:], payload)
	return rec
}

func fixturePRF(hashFunc func() hash.Hash, secret []byte, label string, seed []byte, length int) []byte {
	out := make([]byte, 0, length)
	a := append([]byte(label), seed...)
	for len(out) < length {
		mac := hmac.New(hashFunc, secret)
		mac.Write(a)
		a = mac.Sum(nil)
		mac = hmac.New(hashFunc, secret)
		mac.Write(a)
		mac.Write([]byte(label))
		mac.Write(seed)
		out = append(out, mac.Sum(nil)...)
	}
	return out[:length]
}

func tls12ExplicitNonce(seq uint64) []byte {
	explicit := make([]byte, 8)
	binary.BigEndian.PutUint64(explicit, seq)
	return explicit
}

func tls12EncryptedRecord(typ byte, version uint16, seq uint64, key, iv, plaintext []byte) []byte {
	explicit := tls12ExplicitNonce(seq)
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	nonce := make([]byte, 12)
	copy(nonce[:4], iv)
	copy(nonce[4:], explicit)
	aad := make([]byte, 13)
	binary.BigEndian.PutUint64(aad[:8], seq)
	aad[8] = typ
	binary.BigEndian.PutUint16(aad[9:11], version)
	binary.BigEndian.PutUint16(aad[11:13], uint16(len(plaintext)))
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	return wrapTLSRecord(typ, version, append(append([]byte{}, explicit...), sealed...))
}

// TLS12AES128GCMFixture returns a TLS 1.2 AES-128-GCM connection with encrypted HTTP/1.1 client and server application data.
func TLS12AES128GCMFixture() TLSDecryptFixture {
	return TLS12AES128GCMFixtureWithPayloads(
		[]byte("GET /secret HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		[]byte("HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nhello from tls"),
		"http/1.1",
	)
}

// TLS12AES128GCMFixtureWithPayloads returns a TLS 1.2 AES-128-GCM connection with the given encrypted application payloads and ALPN.
func TLS12AES128GCMFixtureWithPayloads(clientApp, serverApp []byte, alpn string) TLSDecryptFixture {
	clientRandom := deterministicBytes(0x01, 32)
	serverRandom := deterministicBytes(0x21, 32)
	master := deterministicBytes(0x41, 48)
	cipherID := uint16(0x009c)
	clientStream := clientHelloRecord(clientRandom, cipherID, alpn, false)
	serverStream := serverHelloRecord(serverRandom, cipherID, alpn, false)

	seed := append(append([]byte{}, serverRandom...), clientRandom...)
	keyBlock := fixturePRF(sha256.New, master, "key expansion", seed, 16*2+4*2)
	clientKey, serverKey := keyBlock[:16], keyBlock[16:32]
	clientIV, serverIV := keyBlock[32:36], keyBlock[36:40]
	ccs := wrapTLSRecord(0x14, 0x0303, []byte{1})
	clientFinished := []byte{0x14, 0x00, 0x00, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	serverFinished := []byte{0x14, 0x00, 0x00, 0x0c, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}
	clientStream = append(clientStream, ccs...)
	clientStream = append(clientStream, tls12EncryptedRecord(0x16, 0x0303, 0, clientKey, clientIV, clientFinished)...)
	clientStream = append(clientStream, tls12EncryptedRecord(0x17, 0x0303, 1, clientKey, clientIV, clientApp)...)
	serverStream = append(serverStream, ccs...)
	serverStream = append(serverStream, tls12EncryptedRecord(0x16, 0x0303, 0, serverKey, serverIV, serverFinished)...)
	serverStream = append(serverStream, tls12EncryptedRecord(0x17, 0x0303, 1, serverKey, serverIV, serverApp)...)
	keylog := "CLIENT_RANDOM " + hex.EncodeToString(clientRandom) + " " + hex.EncodeToString(master) + "\n"
	return TLSDecryptFixture{
		Keylog:       keylog,
		ClientStream: clientStream,
		ServerStream: serverStream,
		ClientApp:    append([]byte(nil), clientApp...),
		ServerApp:    append([]byte(nil), serverApp...),
	}
}

// TLS12AES256GCMFixture returns a TLS 1.2 AES-256-GCM connection with encrypted HTTP/1.1 client and server application data.
func TLS12AES256GCMFixture() TLSDecryptFixture {
	clientRandom := deterministicBytes(0x03, 32)
	serverRandom := deterministicBytes(0x23, 32)
	master := deterministicBytes(0x43, 48)
	cipherID := uint16(0xc030)
	clientStream := clientHelloRecord(clientRandom, cipherID, "http/1.1", false)
	serverStream := serverHelloRecord(serverRandom, cipherID, "http/1.1", false)

	seed := append(append([]byte{}, serverRandom...), clientRandom...)
	keyBlock := fixturePRF(sha512.New384, master, "key expansion", seed, 32*2+4*2)
	clientKey, serverKey := keyBlock[:32], keyBlock[32:64]
	clientIV, serverIV := keyBlock[64:68], keyBlock[68:72]
	ccs := wrapTLSRecord(0x14, 0x0303, []byte{1})
	clientFinished := []byte{0x14, 0x00, 0x00, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	serverFinished := []byte{0x14, 0x00, 0x00, 0x0c, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}
	clientApp := []byte("GET /secret HTTP/1.1\r\nHost: example.com\r\n\r\n")
	serverApp := []byte("HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nhello from tls")
	clientStream = append(clientStream, ccs...)
	clientStream = append(clientStream, tls12EncryptedRecord(0x16, 0x0303, 0, clientKey, clientIV, clientFinished)...)
	clientStream = append(clientStream, tls12EncryptedRecord(0x17, 0x0303, 1, clientKey, clientIV, clientApp)...)
	serverStream = append(serverStream, ccs...)
	serverStream = append(serverStream, tls12EncryptedRecord(0x16, 0x0303, 0, serverKey, serverIV, serverFinished)...)
	serverStream = append(serverStream, tls12EncryptedRecord(0x17, 0x0303, 1, serverKey, serverIV, serverApp)...)
	keylog := "CLIENT_RANDOM " + hex.EncodeToString(clientRandom) + " " + hex.EncodeToString(master) + "\n"
	return TLSDecryptFixture{
		Keylog:       keylog,
		ClientStream: clientStream,
		ServerStream: serverStream,
		ClientApp:    append([]byte(nil), clientApp...),
		ServerApp:    append([]byte(nil), serverApp...),
	}
}

func fixtureHKDFExpand(hashFunc func() hash.Hash, secret []byte, label string, length int) []byte {
	full := "tls13 " + label
	info := []byte{byte(length >> 8), byte(length), byte(len(full))}
	info = append(info, full...)
	info = append(info, 0)
	key, err := hkdf.Expand(hashFunc, secret, string(info), length)
	if err != nil {
		panic(err)
	}
	return key
}

func tls13EncryptedRecord(seq uint64, key, iv, plaintext []byte, innerType byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	var header [5]byte
	header[0] = 0x17
	binary.BigEndian.PutUint16(header[1:3], 0x0303)
	plain := append(append([]byte{}, plaintext...), innerType)
	binary.BigEndian.PutUint16(header[3:5], uint16(len(plain)+gcm.Overhead()))
	nonce := make([]byte, 12)
	copy(nonce, iv)
	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], seq)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= seqBytes[i]
	}
	sealed := gcm.Seal(nil, nonce, plain, header[:])
	return append(header[:], sealed...)
}

// TLS13AES128GCMFixture returns a TLS 1.3 AES-128-GCM connection whose decrypted client payload carries an HTTP/2 preface.
func TLS13AES128GCMFixture() TLSDecryptFixture {
	clientRandom := deterministicBytes(0x11, 32)
	serverRandom := deterministicBytes(0x31, 32)
	cipherID := uint16(0x1301)
	clientHello := clientHelloRecord(clientRandom, cipherID, "h2", true)
	serverHello := serverHelloRecord(serverRandom, cipherID, "h2", true)
	clientHS := deterministicBytes(0x51, 32)
	serverHS := deterministicBytes(0x71, 32)
	clientApp := deterministicBytes(0x91, 32)
	serverApp := deterministicBytes(0xb1, 32)
	derive := func(secret []byte) (key, iv []byte) {
		return fixtureHKDFExpand(sha256.New, secret, "key", 16), fixtureHKDFExpand(sha256.New, secret, "iv", 12)
	}
	cHSKey, cHSIV := derive(clientHS)
	sHSKey, sHSIV := derive(serverHS)
	cAppKey, cAppIV := derive(clientApp)
	sAppKey, sAppIV := derive(serverApp)
	clientFinished := []byte{0x14, 0x00, 0x00, 0x04, 0xaa, 0xbb, 0xcc, 0xdd}
	serverFinished := []byte{0x14, 0x00, 0x00, 0x04, 0xdd, 0xcc, 0xbb, 0xaa}
	clientPayload := append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), []byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}...)
	serverPayload := []byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}
	clientStream := append([]byte{}, clientHello...)
	clientStream = append(clientStream, tls13EncryptedRecord(0, cHSKey, cHSIV, clientFinished, 0x16)...)
	clientStream = append(clientStream, tls13EncryptedRecord(0, cAppKey, cAppIV, clientPayload, 0x17)...)
	serverStream := append([]byte{}, serverHello...)
	serverStream = append(serverStream, tls13EncryptedRecord(0, sHSKey, sHSIV, serverFinished, 0x16)...)
	serverStream = append(serverStream, tls13EncryptedRecord(0, sAppKey, sAppIV, serverPayload, 0x17)...)
	randomHex := hex.EncodeToString(clientRandom)
	keylog := "CLIENT_HANDSHAKE_TRAFFIC_SECRET " + randomHex + " " + hex.EncodeToString(clientHS) + "\n" +
		"SERVER_HANDSHAKE_TRAFFIC_SECRET " + randomHex + " " + hex.EncodeToString(serverHS) + "\n" +
		"CLIENT_TRAFFIC_SECRET_0 " + randomHex + " " + hex.EncodeToString(clientApp) + "\n" +
		"SERVER_TRAFFIC_SECRET_0 " + randomHex + " " + hex.EncodeToString(serverApp) + "\n"
	return TLSDecryptFixture{
		Keylog:       keylog,
		ClientStream: clientStream,
		ServerStream: serverStream,
		ClientApp:    clientPayload,
		ServerApp:    serverPayload,
	}
}

// TLS13AES256GCMFixture returns a TLS 1.3 AES-256-GCM connection whose decrypted client payload carries an HTTP/2 preface.
func TLS13AES256GCMFixture() TLSDecryptFixture {
	clientRandom := deterministicBytes(0x13, 32)
	serverRandom := deterministicBytes(0x33, 32)
	cipherID := uint16(0x1302)
	clientHello := clientHelloRecord(clientRandom, cipherID, "h2", true)
	serverHello := serverHelloRecord(serverRandom, cipherID, "h2", true)
	clientHS := deterministicBytes(0x53, 32)
	serverHS := deterministicBytes(0x73, 32)
	clientApp := deterministicBytes(0x93, 32)
	serverApp := deterministicBytes(0xb3, 32)
	derive := func(secret []byte) (key, iv []byte) {
		return fixtureHKDFExpand(sha512.New384, secret, "key", 32), fixtureHKDFExpand(sha512.New384, secret, "iv", 12)
	}
	cHSKey, cHSIV := derive(clientHS)
	sHSKey, sHSIV := derive(serverHS)
	cAppKey, cAppIV := derive(clientApp)
	sAppKey, sAppIV := derive(serverApp)
	clientFinished := []byte{0x14, 0x00, 0x00, 0x04, 0xaa, 0xbb, 0xcc, 0xdd}
	serverFinished := []byte{0x14, 0x00, 0x00, 0x04, 0xdd, 0xcc, 0xbb, 0xaa}
	clientPayload := append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), []byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}...)
	serverPayload := []byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}
	clientStream := append([]byte{}, clientHello...)
	clientStream = append(clientStream, tls13EncryptedRecord(0, cHSKey, cHSIV, clientFinished, 0x16)...)
	clientStream = append(clientStream, tls13EncryptedRecord(0, cAppKey, cAppIV, clientPayload, 0x17)...)
	serverStream := append([]byte{}, serverHello...)
	serverStream = append(serverStream, tls13EncryptedRecord(0, sHSKey, sHSIV, serverFinished, 0x16)...)
	serverStream = append(serverStream, tls13EncryptedRecord(0, sAppKey, sAppIV, serverPayload, 0x17)...)
	randomHex := hex.EncodeToString(clientRandom)
	keylog := "CLIENT_HANDSHAKE_TRAFFIC_SECRET " + randomHex + " " + hex.EncodeToString(clientHS) + "\n" +
		"SERVER_HANDSHAKE_TRAFFIC_SECRET " + randomHex + " " + hex.EncodeToString(serverHS) + "\n" +
		"CLIENT_TRAFFIC_SECRET_0 " + randomHex + " " + hex.EncodeToString(clientApp) + "\n" +
		"SERVER_TRAFFIC_SECRET_0 " + randomHex + " " + hex.EncodeToString(serverApp) + "\n"
	return TLSDecryptFixture{
		Keylog:       keylog,
		ClientStream: clientStream,
		ServerStream: serverStream,
		ClientApp:    clientPayload,
		ServerApp:    serverPayload,
	}
}
```


`internal/testpackets/http2.go`（完整文件）：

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

package testpackets

import (
	"bytes"
	"encoding/binary"

	"golang.org/x/net/http2/hpack"
)

// H2ClientPreface is the fixed HTTP/2 connection preface sent by clients.
const H2ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// H2Frame builds one HTTP/2 frame with a 9-byte header.
func H2Frame(typ, flags byte, streamID uint32, payload []byte) []byte {
	frame := make([]byte, 9+len(payload))
	frame[0] = byte(len(payload) >> 16)
	frame[1] = byte(len(payload) >> 8)
	frame[2] = byte(len(payload))
	frame[3] = typ
	frame[4] = flags
	binary.BigEndian.PutUint32(frame[5:9], streamID&0x7fffffff)
	copy(frame[9:], payload)
	return frame
}

// H2SettingsFrame returns an empty SETTINGS frame.
func H2SettingsFrame() []byte { return H2Frame(4, 0, 0, nil) }

// H2HeaderBlock encodes headers with HPACK using a fresh encoder.
func H2HeaderBlock(headers [][2]string) []byte {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	for _, h := range headers {
		if err := enc.WriteField(hpack.HeaderField{Name: h[0], Value: h[1]}); err != nil {
			panic(err)
		}
	}
	return buf.Bytes()
}

// H2HeadersFrame returns a HEADERS frame carrying the headers with END_HEADERS (and optional END_STREAM).
func H2HeadersFrame(streamID uint32, headers [][2]string, endStream bool) []byte {
	flags := byte(0x4)
	if endStream {
		flags |= 0x1
	}
	return H2Frame(1, flags, streamID, H2HeaderBlock(headers))
}

// H2ContinuationHeadersFrame returns a CONTINUATION frame with END_HEADERS carrying the remaining header block.
func H2ContinuationHeadersFrame(streamID uint32, headers [][2]string) []byte {
	return H2Frame(9, 0x4, streamID, H2HeaderBlock(headers))
}

// H2DataFrame returns a DATA frame with optional END_STREAM.
func H2DataFrame(streamID uint32, data []byte, endStream bool) []byte {
	flags := byte(0)
	if endStream {
		flags |= 0x1
	}
	return H2Frame(0, flags, streamID, data)
}

// H2PlainConnection builds a complete prior-knowledge h2c client/server stream pair for stream 1.
func H2PlainConnection(reqHeaders, respHeaders [][2]string, reqBody, respBody []byte) ([]byte, []byte) {
	client := append([]byte(H2ClientPreface), H2SettingsFrame()...)
	client = append(client, H2HeadersFrame(1, reqHeaders, len(reqBody) == 0)...)
	if len(reqBody) > 0 {
		client = append(client, H2DataFrame(1, reqBody, true)...)
	}
	server := append(H2SettingsFrame(), H2HeadersFrame(1, respHeaders, len(respBody) == 0)...)
	if len(respBody) > 0 {
		server = append(server, H2DataFrame(1, respBody, true)...)
	}
	return client, server
}
```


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
```


Run: `go test ./internal/http2/...`

Expected: FAIL（`internal/http2` 尚无实现，编译失败或 `ParseConnection`/`StartsWithPreface` 未定义）。

- [ ] **Step 2: 写 go.mod 与解析器实现**

`go.mod`（完整文件）：

```go
module github.com/sre-zone/acapa

go 1.27.5

require (
	github.com/gopacket/gopacket v1.8.1
	github.com/spf13/cobra v1.10.2
	github.com/spf13/pflag v1.0.10
	github.com/spf13/viper v1.21.0
	golang.org/x/net v0.55.0
	modernc.org/sqlite v1.64.0
)

require (
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/fsnotify/fsnotify v1.9.0 // indirect
	github.com/go-viper/mapstructure/v2 v2.4.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/pelletier/go-toml/v2 v2.2.4 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/sagikazarmark/locafero v0.11.0 // indirect
	github.com/sourcegraph/conc v0.3.1-0.20240121214520-5f936abd7ae8 // indirect
	github.com/spf13/afero v1.15.0 // indirect
	github.com/spf13/cast v1.10.0 // indirect
	github.com/subosito/gotenv v1.6.0 // indirect
	go.yaml.in/yaml/v3 v3.0.4 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.37.0 // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)
```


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
}

type streamState struct {
	t            Transaction
	requestSeen  bool
	responseSeen bool
	reqPreview   []byte
	respPreview  []byte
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
	}
	if !request && !st.responseSeen {
		st.responseSeen = true
	}
}

func (p *connectionParser) parseDirection(data []byte, request bool) {
	for off := 0; off+9 <= len(data); {
		length := int(data[off])<<16 | int(data[off+1])<<8 | int(data[off+2])
		typ := data[off+3]
		flags := data[off+4]
		streamID := binary.BigEndian.Uint32(data[off+5:off+9]) & 0x7fffffff
		off += 9
		if length > len(data)-off {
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
				if flags&flagEndStream != 0 {
					st.requestSeen = true
				}
			} else {
				st.t.ResponseBodyLen += len(chunk)
				st.respPreview = appendPreview(st.respPreview, chunk)
				if flags&flagEndStream != 0 {
					st.responseSeen = true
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
		out = append(out, t)
	}
	return out
}
```


Run: `gofmt -l internal cmd && go mod tidy && test -z "$(git status --porcelain go.sum)" && go vet ./... && go test ./internal/http2/... ./internal/testpackets/...`

Expected: PASS（`go.mod` 与文档一致、`go.sum` 无变化；http2 包 5 个测试与 testpackets 通过；`gofmt`/`vet` 无输出）。

Note: `go mod tidy` 不应改动已写好的 `go.mod`；若 `go.sum` 变化说明引入了新依赖，需停下检查。

- [ ] **Step 3: 提交**

```bash
git add go.mod internal/testpackets/tls_decrypt.go internal/testpackets/http2.go internal/http2/http2.go internal/http2/http2_test.go
git commit -m "feat: add HTTP/2 frame and HPACK parser with test fixtures"
```

---

### Task 2: 共享 TCP 流重组、模型与 Store HTTP/2 报告

**Files:**
- Create: `internal/store/tcpflows.go`
- Modify: `internal/store/tlskeys.go`
- Modify: `internal/store/tlskeys_test.go`
- Create: `internal/model/http2.go`
- Create: `internal/store/http2.go`
- Create: `internal/store/http2_test.go`

**Interfaces:**
- Consumes: 任务 1 `http2.StartsWithPreface`/`ParseConnection`、`testpackets.H2PlainConnection`/`TLS12AES128GCMFixtureWithPayloads`；既有 `tlsdec.NewKeyStore`/`DecryptConnection`/`LooksLikeTLS`/`HasClientHello`、`flow.CanonicalEndpoints`/`SegmentOf`/`ReassembleTCP`、`Store.tlsKeys`/`paginate`/`GetCapture`。
- Produces: 内部共享的 `maxReportRetainedBytes`（原 `maxTLSDecryptTotalBytes` 更名）与 `Store.collectTCPFlows(ctx, captureID, linkType) ([]tcpFlow, error)`；模型 `HTTP2Transaction`/`HTTP2Summary`/`HTTP2Report`；Store 方法 `HTTP2Report(ctx, captureID, limit, offset) (*model.HTTP2Report, error)`；`TLSDecryptReport` 改为复用 `collectTCPFlows` 且行为不变。

先写测试确认 RED，再实现共享重组/模型/Store 确认 GREEN。

- [ ] **Step 1: 写失败测试**

`internal/store/tlskeys_test.go`（完整文件）：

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
	"errors"
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

func tlsRawFrame(t *testing.T, srcIP, dstIP string, sport, dport uint16, seq uint32, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		DstMAC:       net.HardwareAddr{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP,
		SrcIP: net.ParseIP(srcIP).To4(), DstIP: net.ParseIP(dstIP).To4()}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), Seq: seq, Window: 65535, PSH: true, ACK: true}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum: %v", err)
	}
	return testpackets.Build(eth, ip, tcp, gopacket.Payload(payload))
}

func chunkBytes(data []byte, size int) [][]byte {
	var out [][]byte
	for len(data) > 0 {
		n := size
		if n > len(data) {
			n = len(data)
		}
		out = append(out, data[:n])
		data = data[n:]
	}
	return out
}

func tlsStreamRows(srcIP, dstIP string, sport, dport uint16, baseSeq uint32, stream []byte, seq int64, t *testing.T) []PacketRow {
	t.Helper()
	var rows []PacketRow
	seqNum := baseSeq
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	for i, chunk := range chunkBytes(stream, 80) {
		raw := tlsRawFrame(t, srcIP, dstIP, sport, dport, seqNum, chunk)
		seqNum += uint32(len(chunk))
		rows = append(rows, PacketRow{
			Packet: model.Packet{
				Seq: seq + int64(i), Timestamp: model.NewNanoTime(ts.Add(time.Duration(seq+int64(i)) * time.Millisecond)),
				TSNs:   model.Int64(ts.Add(time.Duration(seq+int64(i)) * time.Millisecond).UnixNano()),
				CapLen: int64(len(raw)), WireLen: int64(len(raw)), SrcIP: srcIP, DstIP: dstIP,
				SrcPort: &sport, DstPort: &dport, Network: "IPv4", Transport: "TCP",
				PayloadLen: int64(len(chunk)),
			},
			Tree: []byte(`{}`),
			Raw:  raw,
		})
	}
	return rows
}

func TestTLSKeyImportAndSummary(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "keys")
	fixture := testpackets.TLS12AES128GCMFixture()
	parsed := tlsdec.ParseKeylog(fixture.Keylog, "sslkeylog.txt")
	if len(parsed.Keys) != 1 {
		t.Fatalf("parsed keys = %+v", parsed)
	}
	if err := s.ImportTLSKeys(ctx, c.ID, parsed.Keys); err != nil {
		t.Fatalf("ImportTLSKeys: %v", err)
	}
	summary, err := s.TLSKeySummary(ctx, c.ID)
	if err != nil {
		t.Fatalf("TLSKeySummary: %v", err)
	}
	if summary.Total != 1 || summary.Labels[tlsdec.LabelClientRandom] != 1 || len(summary.Sources) != 1 || summary.Sources[0] != "sslkeylog.txt" {
		t.Errorf("summary = %+v", summary)
	}
	// Upserting the same key updates its source and keeps a single row.
	updated := parsed.Keys
	updated[0].Source = "second.log"
	if err := s.ImportTLSKeys(ctx, c.ID, updated); err != nil {
		t.Fatalf("ImportTLSKeys upsert: %v", err)
	}
	summary, err = s.TLSKeySummary(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 1 || len(summary.Sources) != 1 || summary.Sources[0] != "second.log" {
		t.Errorf("summary after upsert = %+v", summary)
	}
	if err := s.ClearTLSKeys(ctx, c.ID); err != nil {
		t.Fatalf("ClearTLSKeys: %v", err)
	}
	summary, err = s.TLSKeySummary(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 0 || len(summary.Labels) != 0 || len(summary.Sources) != 0 {
		t.Errorf("summary after clear = %+v", summary)
	}
	if err := s.ImportTLSKeys(ctx, 999, parsed.Keys); !errors.Is(err, ErrNotFound) {
		t.Errorf("import missing capture error = %v, want ErrNotFound", err)
	}
	if _, err := s.TLSKeySummary(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("summary missing capture error = %v, want ErrNotFound", err)
	}
	if err := s.ClearTLSKeys(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("clear missing capture error = %v, want ErrNotFound", err)
	}
}

func TestTLSKeysSurviveReparseAndCascade(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "reparse")
	fixture := testpackets.TLS12AES128GCMFixture()
	parsed := tlsdec.ParseKeylog(fixture.Keylog, "keys.log")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportTLSKeys(ctx, c.ID, parsed.Keys); err != nil {
		t.Fatal(err)
	}
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	summary, err := s.TLSKeySummary(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 1 {
		t.Errorf("keys after reparse = %+v, want 1 surviving key", summary)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCapture(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM capture_tls_keys WHERE capture_id = ?`, c.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Errorf("capture_tls_keys after delete = %d, want 0", count)
	}
}

func seedTLSDecryptCapture(t *testing.T, s *Store) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c := createCapture(t, s, "tlsdec")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	tls12 := testpackets.TLS12AES128GCMFixture()
	tls13 := testpackets.TLS13AES128GCMFixture()
	rows := []PacketRow{}
	rows = append(rows, tlsStreamRows("10.0.0.1", "10.0.0.2", 40000, 443, 1000, tls12.ClientStream, 1, t)...)
	rows = append(rows, tlsStreamRows("10.0.0.2", "10.0.0.1", 443, 40000, 2000, tls12.ServerStream, 100, t)...)
	rows = append(rows, tlsStreamRows("10.0.0.3", "10.0.0.4", 40001, 443, 3000, tls13.ClientStream, 200, t)...)
	rows = append(rows, tlsStreamRows("10.0.0.4", "10.0.0.3", 443, 40001, 4000, tls13.ServerStream, 300, t)...)
	// A plaintext TCP flow that must not appear in the TLS decrypt report.
	plain := []byte("GET / HTTP/1.1\r\nHost: plain\r\n\r\n")
	raw := tlsRawFrame(t, "10.0.0.5", "10.0.0.6", 40002, 80, 5000, plain)
	rows = append(rows, PacketRow{Packet: model.Packet{
		Seq: 400, SrcIP: "10.0.0.5", DstIP: "10.0.0.6", SrcPort: ptrPort(40002), DstPort: ptrPort(80),
		Network: "IPv4", Transport: "TCP", PayloadLen: int64(len(plain)), CapLen: int64(len(raw)), WireLen: int64(len(raw)),
	}, Tree: []byte(`{}`), Raw: raw})
	if err := s.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	return c
}

func ptrPort(p uint16) *uint16 { return &p }

func TestTLSDecryptReport(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := seedTLSDecryptCapture(t, s)
	report, err := s.TLSDecryptReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatalf("TLSDecryptReport without keys: %v", err)
	}
	if report.Total != 2 || len(report.Items) != 2 || report.Summary.NoKey != 2 || report.Summary.Decrypted != 0 {
		t.Fatalf("report without keys = %+v", report)
	}
	if report.Items[0].Status != tlsdec.StatusNoKey || report.Items[0].ClientIP != "10.0.0.1" || report.Items[0].Cipher != "0x009c" {
		t.Errorf("first no-key session = %+v", report.Items[0])
	}
	tls12 := testpackets.TLS12AES128GCMFixture()
	tls13 := testpackets.TLS13AES128GCMFixture()
	keys := append(tlsdec.ParseKeylog(tls12.Keylog, "tls12.log").Keys, tlsdec.ParseKeylog(tls13.Keylog, "tls13.log").Keys...)
	if err := s.ImportTLSKeys(ctx, c.ID, keys); err != nil {
		t.Fatal(err)
	}
	report, err = s.TLSDecryptReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatalf("TLSDecryptReport: %v", err)
	}
	if report.Total != 2 || len(report.Items) != 2 {
		t.Fatalf("report = %+v", report)
	}
	wantSummary := model.TLSDecryptSummary{
		Total: 2, Decrypted: 2, PlaintextBytes: int64(len(tls12.ClientApp) + len(tls12.ServerApp) + len(tls13.ClientApp) + len(tls13.ServerApp)), HTTP2: 1,
	}
	if report.Summary != wantSummary {
		t.Errorf("summary = %+v, want %+v", report.Summary, wantSummary)
	}
	first, second := report.Items[0], report.Items[1]
	if first.Status != tlsdec.StatusDecrypted || first.Protocol != "http/1.1" || first.SNI != "example.com" ||
		first.ClientIP != "10.0.0.1" || first.ClientPort == nil || *first.ClientPort != 40000 || first.ServerIP != "10.0.0.2" ||
		first.ClientBytes != len(tls12.ClientApp) || first.ServerBytes != len(tls12.ServerApp) ||
		first.ClientPreview == "" || first.ServerPreview != string(tls12.ServerApp) {
		t.Errorf("first decrypted session = %+v", first)
	}
	if second.Status != tlsdec.StatusDecrypted || second.Protocol != "http/2" || second.Version != "TLS 1.3" || second.Cipher != "0x1301" ||
		second.SNI != "example.com" || second.ALPN != "h2" || second.ClientBytes != len(tls13.ClientApp) || second.ServerBytes != len(tls13.ServerApp) {
		t.Errorf("second decrypted session = %+v", second)
	}
	page, err := s.TLSDecryptReport(ctx, c.ID, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 2 || len(page.Items) != 1 || page.Items[0].ClientIP != "10.0.0.3" || page.Summary != wantSummary {
		t.Errorf("paged report = %+v", page)
	}
	empty, err := s.TLSDecryptReport(ctx, c.ID, 1, 5)
	if err != nil || empty.Total != 2 || empty.Items == nil || len(empty.Items) != 0 {
		t.Errorf("offset report = %+v, %v", empty, err)
	}
	if _, err := s.TLSDecryptReport(ctx, 999, 10, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture error = %v, want ErrNotFound", err)
	}
}

func TestTLSDecryptReportGlobalBudget(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := seedTLSDecryptCapture(t, s)
	prev := maxReportRetainedBytes
	t.Cleanup(func() { maxReportRetainedBytes = prev })
	maxReportRetainedBytes = 1
	report, err := s.TLSDecryptReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatalf("TLSDecryptReport with global budget: %v", err)
	}
	if report.Total != 0 || len(report.Items) != 0 || report.Items == nil {
		t.Errorf("report with global budget = %+v", report)
	}
}
```


`internal/store/http2_test.go`（完整文件）：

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
	"errors"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

func seedHTTP2Capture(t *testing.T, s *Store, importKeys bool) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c := createCapture(t, s, "h2")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	plainReq := [][2]string{
		{":method", "POST"}, {":scheme", "http"}, {":authority", "h2c.example"}, {":path", "/submit"},
		{"content-type", "application/json"}, {"user-agent", "h2c-client/1.0"},
	}
	plainResp := [][2]string{{":status", "200"}, {"content-type", "text/plain"}}
	plainClient, plainServer := testpackets.H2PlainConnection(plainReq, plainResp, []byte("abc"), []byte("plain-ok"))

	tlsReq := [][2]string{
		{":method", "GET"}, {":scheme", "https"}, {":authority", "example.com"}, {":path", "/secure"},
		{"user-agent", "h2-client/2.0"},
	}
	tlsResp := [][2]string{{":status", "404"}, {"content-type", "text/plain"}}
	tlsClientH2, tlsServerH2 := testpackets.H2PlainConnection(tlsReq, tlsResp, nil, []byte("secure-ok"))
	tlsH2 := testpackets.TLS12AES128GCMFixtureWithPayloads(tlsClientH2, tlsServerH2, "h2")
	tlsHTTP1 := testpackets.TLS12AES128GCMFixture()

	incompleteClient := append([]byte(testpackets.H2ClientPreface), testpackets.H2SettingsFrame()...)
	incompleteClient = append(incompleteClient, testpackets.H2HeadersFrame(1, [][2]string{
		{":method", "GET"}, {":scheme", "http"}, {":authority", "pending.example"}, {":path", "/slow"},
	}, true)...)

	reverseReq := [][2]string{
		{":method", "GET"}, {":scheme", "http"}, {":authority", "reverse.example"}, {":path", "/reverse"},
	}
	reverseResp := [][2]string{{":status", "503"}, {"content-type", "text/plain"}}
	reverseClient, reverseServer := testpackets.H2PlainConnection(reverseReq, reverseResp, nil, []byte("down"))

	var rows []PacketRow
	rows = append(rows, tlsStreamRows("10.0.1.1", "10.0.1.2", 40000, 80, 1000, plainClient, 1, t)...)
	rows = append(rows, tlsStreamRows("10.0.1.2", "10.0.1.1", 80, 40000, 2000, plainServer, 40, t)...)
	rows = append(rows, tlsStreamRows("10.0.2.1", "10.0.2.2", 40001, 443, 3000, tlsH2.ClientStream, 100, t)...)
	rows = append(rows, tlsStreamRows("10.0.2.2", "10.0.2.1", 443, 40001, 4000, tlsH2.ServerStream, 140, t)...)
	rows = append(rows, tlsStreamRows("10.0.2.3", "10.0.2.4", 40002, 443, 5000, tlsHTTP1.ClientStream, 160, t)...)
	rows = append(rows, tlsStreamRows("10.0.2.4", "10.0.2.3", 443, 40002, 6000, tlsHTTP1.ServerStream, 200, t)...)
	rows = append(rows, tlsStreamRows("10.0.1.3", "10.0.1.4", 40003, 80, 7000, incompleteClient, 220, t)...)
	rows = append(rows, tlsStreamRows("10.0.3.9", "10.0.3.1", 45000, 8080, 8000, reverseClient, 300, t)...)
	rows = append(rows, tlsStreamRows("10.0.3.1", "10.0.3.9", 8080, 45000, 9000, reverseServer, 400, t)...)
	if err := s.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
		t.Fatal(err)
	}
	if importKeys {
		for _, fixture := range []testpackets.TLSDecryptFixture{tlsH2, tlsHTTP1} {
			parsed := tlsdec.ParseKeylog(fixture.Keylog, "keys.log")
			if err := s.ImportTLSKeys(ctx, c.ID, parsed.Keys); err != nil {
				t.Fatalf("ImportTLSKeys: %v", err)
			}
		}
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestHTTP2Report(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := seedHTTP2Capture(t, s, true)
	report, err := s.HTTP2Report(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatalf("HTTP2Report: %v", err)
	}
	if report.Total != 4 || len(report.Items) != 4 {
		t.Fatalf("report total/items = %d/%d, want 4/4", report.Total, len(report.Items))
	}
	plain := report.Items[0]
	if plain.Encrypted || plain.ClientIP != "10.0.1.1" || plain.ClientPort == nil || *plain.ClientPort != 40000 ||
		plain.ServerIP != "10.0.1.2" || plain.ServerPort == nil || *plain.ServerPort != 80 ||
		plain.StreamID != 1 || plain.Method != "POST" || plain.Scheme != "http" || plain.Authority != "h2c.example" ||
		plain.Path != "/submit" || plain.StatusCode != 200 || plain.ContentType != "text/plain" ||
		plain.UserAgent != "h2c-client/1.0" || plain.RequestBodyLen != 3 || plain.ResponseBodyLen != 8 ||
		plain.RequestPreview != "abc" || plain.ResponsePreview != "plain-ok" || !plain.Responded {
		t.Errorf("plaintext transaction = %+v", plain)
	}
	secure := report.Items[1]
	if !secure.Encrypted || secure.ClientIP != "10.0.2.1" || *secure.ClientPort != 40001 ||
		secure.ServerIP != "10.0.2.2" || *secure.ServerPort != 443 ||
		secure.Method != "GET" || secure.Scheme != "https" || secure.Authority != "example.com" || secure.Path != "/secure" ||
		secure.StatusCode != 404 || secure.ContentType != "text/plain" || secure.UserAgent != "h2-client/2.0" ||
		secure.ResponseBodyLen != 9 || secure.ResponsePreview != "secure-ok" || !secure.Responded {
		t.Errorf("TLS HTTP/2 transaction = %+v", secure)
	}
	pending := report.Items[2]
	if pending.Method != "GET" || pending.Path != "/slow" || pending.Responded || pending.StatusCode != 0 {
		t.Errorf("incomplete transaction = %+v", pending)
	}
	reverse := report.Items[3]
	if reverse.Encrypted || reverse.ClientIP != "10.0.3.9" || reverse.ClientPort == nil || *reverse.ClientPort != 45000 ||
		reverse.ServerIP != "10.0.3.1" || reverse.ServerPort == nil || *reverse.ServerPort != 8080 ||
		reverse.Method != "GET" || reverse.Path != "/reverse" || reverse.StatusCode != 503 ||
		reverse.ResponseBodyLen != 4 || reverse.ResponsePreview != "down" || !reverse.Responded {
		t.Errorf("reversed plaintext transaction = %+v", reverse)
	}
	wantSummary := model.HTTP2Summary{Total: 4, Matched: 3, Incomplete: 1, Encrypted: 1, Plaintext: 3, Status4xx: 1, Status5xx: 1}
	if report.Summary != wantSummary {
		t.Errorf("summary = %+v, want %+v", report.Summary, wantSummary)
	}
	page, err := s.HTTP2Report(ctx, c.ID, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 4 || len(page.Items) != 1 || page.Items[0].Path != "/secure" || page.Summary != wantSummary {
		t.Errorf("paged report = %+v", page)
	}
	empty, err := s.HTTP2Report(ctx, c.ID, 1, 10)
	if err != nil || empty.Total != 4 || empty.Items == nil || len(empty.Items) != 0 {
		t.Errorf("offset report = %+v, %v", empty, err)
	}
	if _, err := s.HTTP2Report(ctx, 999, 10, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture error = %v, want ErrNotFound", err)
	}
}

func TestHTTP2ReportWithoutKeys(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := seedHTTP2Capture(t, s, false)
	report, err := s.HTTP2Report(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatalf("HTTP2Report: %v", err)
	}
	if report.Total != 3 || len(report.Items) != 3 {
		t.Fatalf("report total/items = %d/%d, want 3/3", report.Total, len(report.Items))
	}
	wantPaths := []string{"/submit", "/slow", "/reverse"}
	for i, item := range report.Items {
		if item.Encrypted {
			t.Errorf("item %d unexpectedly encrypted: %+v", i, item)
		}
		if item.Path == "/secure" {
			t.Errorf("encrypted /secure item should be excluded: %+v", item)
		}
		if item.Path != wantPaths[i] {
			t.Errorf("item %d path = %q, want %q", i, item.Path, wantPaths[i])
		}
	}
	wantSummary := model.HTTP2Summary{Total: 3, Matched: 2, Incomplete: 1, Plaintext: 3, Status5xx: 1}
	if report.Summary != wantSummary {
		t.Errorf("summary = %+v, want %+v", report.Summary, wantSummary)
	}
}

func TestHTTP2ReportTransactionCap(t *testing.T) {
	prev := maxHTTP2Transactions
	t.Cleanup(func() { maxHTTP2Transactions = prev })
	maxHTTP2Transactions = 1
	s := newTestStore(t)
	ctx := context.Background()
	c := seedHTTP2Capture(t, s, true)
	report, err := s.HTTP2Report(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatalf("HTTP2Report: %v", err)
	}
	if report.Total != 1 || len(report.Items) != 1 {
		t.Fatalf("report total/items = %d/%d, want 1/1", report.Total, len(report.Items))
	}
	if report.Items[0].Path != "/submit" {
		t.Errorf("retained item = %+v, want /submit", report.Items[0])
	}
	wantSummary := model.HTTP2Summary{Total: 1, Matched: 1, Plaintext: 1}
	if report.Summary != wantSummary {
		t.Errorf("summary = %+v, want %+v", report.Summary, wantSummary)
	}
}
```


Run: `go test ./internal/store/... -run 'TestHTTP2Report|TestTLSDecryptReport'`

Expected: FAIL（`maxReportRetainedBytes` 与 `HTTP2Report`/`HTTP2Transaction` 等尚未实现，编译失败）。

- [ ] **Step 2: 写共享重组、模型与 Store 实现**

`internal/store/tcpflows.go`（完整文件）：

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
	"sort"

	"github.com/sre-zone/acapa/internal/flow"
)

const maxTCPStreamInputBytes = flow.MaxStreamBytes + 64*1024

var maxReportRetainedBytes = 64 << 20

type tcpFlowKey struct {
	aIP   string
	aPort uint16
	bIP   string
	bPort uint16
}

type tcpFlowAccum struct {
	aIP        string
	aPort      uint16
	bIP        string
	bPort      uint16
	firstSeq   int64
	segsAB     []flow.TCPSegment
	segsBA     []flow.TCPSegment
	inputBytes [2]int
}

// tcpFlow is one reassembled bidirectional TCP connection with canonical endpoints.
type tcpFlow struct {
	aIP      string
	aPort    uint16
	bIP      string
	bPort    uint16
	firstSeq int64
	streamAB []byte
	streamBA []byte
}

// collectTCPFlows reassembles every TCP connection of a capture within per-direction and global input budgets.
func (s *Store) collectTCPFlows(ctx context.Context, captureID int64, linkType uint32) ([]tcpFlow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT p.seq, p.src_ip, p.dst_ip, p.src_port, p.dst_port, d.raw
		FROM packets p JOIN packet_details d ON d.packet_id = p.id
		WHERE p.capture_id = ? AND p.transport = 'TCP' AND p.network IN ('IPv4', 'IPv6')
			AND p.malformed = 0 AND p.payload_len > 0
		ORDER BY p.seq`, captureID)
	if err != nil {
		return nil, fmt.Errorf("query TCP flows of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	accs := map[tcpFlowKey]*tcpFlowAccum{}
	totalRetained := 0
	for rows.Next() {
		var (
			seq              int64
			srcIP, dstIP     string
			srcPort, dstPort sql.NullInt64
			raw              []byte
		)
		if err := rows.Scan(&seq, &srcIP, &dstIP, &srcPort, &dstPort, &raw); err != nil {
			return nil, fmt.Errorf("scan TCP flow packet of capture %d: %w", captureID, err)
		}
		if !srcPort.Valid || !dstPort.Valid {
			continue
		}
		sPort, dPort := uint16(srcPort.Int64), uint16(dstPort.Int64)
		aIP, aPort, bIP, bPort := flow.CanonicalEndpoints(srcIP, sPort, dstIP, dPort)
		key := tcpFlowKey{aIP: aIP, aPort: aPort, bIP: bIP, bPort: bPort}
		acc := accs[key]
		if acc == nil {
			acc = &tcpFlowAccum{aIP: aIP, aPort: aPort, bIP: bIP, bPort: bPort, firstSeq: seq}
			accs[key] = acc
		}
		aToB := srcIP == aIP && sPort == aPort && dstIP == bIP && dPort == bPort
		dir := 1
		if aToB {
			dir = 0
		}
		if acc.inputBytes[dir] >= maxTCPStreamInputBytes {
			continue
		}
		segment, ok := flow.SegmentOf(raw, linkType)
		if !ok || segment.Transport != "TCP" || len(segment.Payload) == 0 {
			continue
		}
		if acc.inputBytes[dir]+len(segment.Payload) > maxTCPStreamInputBytes {
			continue
		}
		if totalRetained+len(segment.Payload) > maxReportRetainedBytes {
			continue
		}
		totalRetained += len(segment.Payload)
		acc.inputBytes[dir] += len(segment.Payload)
		seqStart := segment.TCPSeq
		if segment.SYN {
			seqStart++
		}
		seg := flow.TCPSegment{Seq: seqStart, Payload: segment.Payload}
		if aToB {
			acc.segsAB = append(acc.segsAB, seg)
		} else {
			acc.segsBA = append(acc.segsBA, seg)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query TCP flows of capture %d: %w", captureID, err)
	}
	flows := make([]tcpFlow, 0, len(accs))
	for _, acc := range accs {
		streamAB, _ := flow.ReassembleTCP(acc.segsAB, flow.MaxStreamBytes)
		streamBA, _ := flow.ReassembleTCP(acc.segsBA, flow.MaxStreamBytes)
		flows = append(flows, tcpFlow{
			aIP: acc.aIP, aPort: acc.aPort, bIP: acc.bIP, bPort: acc.bPort,
			firstSeq: acc.firstSeq, streamAB: streamAB, streamBA: streamBA,
		})
	}
	sort.Slice(flows, func(i, j int) bool {
		a, b := flows[i], flows[j]
		if a.firstSeq != b.firstSeq {
			return a.firstSeq < b.firstSeq
		}
		if a.aIP != b.aIP {
			return a.aIP < b.aIP
		}
		if a.aPort != b.aPort {
			return a.aPort < b.aPort
		}
		if a.bIP != b.bIP {
			return a.bIP < b.bIP
		}
		return a.bPort < b.bPort
	})
	return flows, nil
}
```


`internal/store/tlskeys.go`（完整文件）：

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
	"fmt"
	"sort"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

// ImportTLSKeys upserts keylog entries for a capture without removing keys imported earlier.
func (s *Store) ImportTLSKeys(ctx context.Context, captureID int64, keys []tlsdec.Key) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin import TLS keys of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return err
	}
	for _, key := range keys {
		if _, err := tx.ExecContext(ctx, `INSERT INTO capture_tls_keys (capture_id, label, client_random, secret, source)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(capture_id, label, client_random) DO UPDATE SET secret = excluded.secret, source = excluded.source`,
			captureID, key.Label, key.ClientRandom, key.Secret, key.Source); err != nil {
			return fmt.Errorf("store TLS key %s of capture %d: %w", key.Label, captureID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit import TLS keys of capture %d: %w", captureID, err)
	}
	return nil
}

// ClearTLSKeys removes every imported keylog entry of a capture.
func (s *Store) ClearTLSKeys(ctx context.Context, captureID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin clear TLS keys of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM capture_tls_keys WHERE capture_id = ?`, captureID); err != nil {
		return fmt.Errorf("clear TLS keys of capture %d: %w", captureID, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit clear TLS keys of capture %d: %w", captureID, err)
	}
	return nil
}

// TLSKeySummary counts stored keylog entries per label and lists their sources.
func (s *Store) TLSKeySummary(ctx context.Context, captureID int64) (model.TLSKeySummary, error) {
	out := model.TLSKeySummary{Labels: map[string]int{}, Sources: []string{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT label, source, COUNT(*)
		FROM capture_tls_keys WHERE capture_id = ? GROUP BY label, source ORDER BY label, source`, captureID)
	if err != nil {
		return out, fmt.Errorf("query TLS key summary of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	seenSources := map[string]bool{}
	for rows.Next() {
		var (
			label, source string
			count         int
		)
		if err := rows.Scan(&label, &source, &count); err != nil {
			return out, fmt.Errorf("scan TLS key summary of capture %d: %w", captureID, err)
		}
		out.Labels[label] += count
		out.Total += count
		if source != "" && !seenSources[source] {
			seenSources[source] = true
			out.Sources = append(out.Sources, source)
		}
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query TLS key summary of capture %d: %w", captureID, err)
	}
	sort.Strings(out.Sources)
	return out, nil
}

func (s *Store) tlsKeys(ctx context.Context, captureID int64) ([]tlsdec.Key, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT label, client_random, secret, source
		FROM capture_tls_keys WHERE capture_id = ? ORDER BY label, client_random`, captureID)
	if err != nil {
		return nil, fmt.Errorf("query TLS keys of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	keys := []tlsdec.Key{}
	for rows.Next() {
		var key tlsdec.Key
		if err := rows.Scan(&key.Label, &key.ClientRandom, &key.Secret, &key.Source); err != nil {
			return nil, fmt.Errorf("scan TLS key of capture %d: %w", captureID, err)
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query TLS keys of capture %d: %w", captureID, err)
	}
	return keys, nil
}

type tlsDecryptedSession struct {
	firstSeq int64
	session  model.TLSSessionDecrypt
}

func tlsStatusSummary(summary *model.TLSDecryptSummary, session model.TLSSessionDecrypt) {
	summary.Total++
	summary.PlaintextBytes += int64(session.ClientBytes + session.ServerBytes)
	if session.Protocol == "http/2" {
		summary.HTTP2++
	}
	switch session.Status {
	case tlsdec.StatusDecrypted:
		summary.Decrypted++
	case tlsdec.StatusNoKey:
		summary.NoKey++
	case tlsdec.StatusUnsupportedCipher:
		summary.Unsupported++
	case tlsdec.StatusDecryptFailed:
		summary.Failed++
	case tlsdec.StatusNoAppData:
		summary.NoAppData++
	case tlsdec.StatusIncomplete:
		summary.Incomplete++
	}
}

func tlsPortPtr(v uint16) *uint16 {
	return &v
}

// TLSDecryptReport reassembles TCP connections of a capture with stored raw frames and decrypts TLS 1.2/1.3 AES-GCM application data using imported keys.
func (s *Store) TLSDecryptReport(ctx context.Context, captureID int64, limit, offset int) (*model.TLSDecryptReport, error) {
	out := &model.TLSDecryptReport{Items: []model.TLSSessionDecrypt{}}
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
	var sessions []tlsDecryptedSession
	for _, f := range flows {
		if !tlsdec.LooksLikeTLS(f.streamAB) && !tlsdec.LooksLikeTLS(f.streamBA) {
			continue
		}
		clientStream, serverStream := f.streamAB, f.streamBA
		clientIP, clientPort := f.aIP, f.aPort
		serverIP, serverPort := f.bIP, f.bPort
		if tlsdec.HasClientHello(f.streamBA) && !tlsdec.HasClientHello(f.streamAB) {
			clientStream, serverStream = f.streamBA, f.streamAB
			clientIP, clientPort = f.bIP, f.bPort
			serverIP, serverPort = f.aIP, f.aPort
		}
		res := tlsdec.DecryptConnection(clientStream, serverStream, keyStore)
		session := model.TLSSessionDecrypt{
			ClientIP: clientIP, ClientPort: tlsPortPtr(clientPort), ServerIP: serverIP, ServerPort: tlsPortPtr(serverPort),
			SNI: res.SNI, ALPN: res.ALPN, Version: res.Version, Cipher: res.Cipher,
			Status: res.Status, Reason: res.Reason,
			AppRecords: res.AppRecords, DecryptedRecords: res.DecryptedRecords,
			ClientBytes: res.ClientAppBytes, ServerBytes: res.ServerAppBytes,
			ClientPreview: res.ClientPreview, ServerPreview: res.ServerPreview, Protocol: res.Protocol,
		}
		if res.Protocol == "" {
			session.Protocol = "unknown"
		}
		sessions = append(sessions, tlsDecryptedSession{firstSeq: f.firstSeq, session: session})
	}
	sort.Slice(sessions, func(i, j int) bool {
		if sessions[i].firstSeq != sessions[j].firstSeq {
			return sessions[i].firstSeq < sessions[j].firstSeq
		}
		si, sj := sessions[i].session, sessions[j].session
		if si.ClientIP != sj.ClientIP {
			return si.ClientIP < sj.ClientIP
		}
		if si.ClientPort != nil && sj.ClientPort != nil && *si.ClientPort != *sj.ClientPort {
			return *si.ClientPort < *sj.ClientPort
		}
		return si.ServerIP < sj.ServerIP
	})
	out.Total = int64(len(sessions))
	for _, item := range sessions {
		tlsStatusSummary(&out.Summary, item.session)
	}
	start, end := paginate(len(sessions), limit, offset)
	for _, item := range sessions[start:end] {
		out.Items = append(out.Items, item.session)
	}
	return out, nil
}
```


`internal/model/http2.go`（完整文件）：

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

// HTTP2Transaction is one reconstructed HTTP/2 stream from plaintext h2c or TLS-decrypted h2 traffic.
type HTTP2Transaction struct {
	StreamID        uint32  `json:"stream_id"`
	ClientIP        string  `json:"client_ip"`
	ClientPort      *uint16 `json:"client_port"`
	ServerIP        string  `json:"server_ip"`
	ServerPort      *uint16 `json:"server_port"`
	Encrypted       bool    `json:"encrypted"`
	Method          string  `json:"method"`
	Scheme          string  `json:"scheme"`
	Authority       string  `json:"authority"`
	Path            string  `json:"path"`
	StatusCode      int     `json:"status_code"`
	ContentType     string  `json:"content_type"`
	UserAgent       string  `json:"user_agent"`
	RequestBodyLen  int     `json:"request_body_len"`
	ResponseBodyLen int     `json:"response_body_len"`
	RequestPreview  string  `json:"request_preview"`
	ResponsePreview string  `json:"response_preview"`
	Responded       bool    `json:"responded"`
}

// HTTP2Summary aggregates HTTP/2 transaction counts across a capture.
type HTTP2Summary struct {
	Total      int64 `json:"total"`
	Matched    int64 `json:"matched"`
	Incomplete int64 `json:"incomplete"`
	Encrypted  int64 `json:"encrypted"`
	Plaintext  int64 `json:"plaintext"`
	Status4xx  int64 `json:"status_4xx"`
	Status5xx  int64 `json:"status_5xx"`
}

// HTTP2Report lists reconstructed HTTP/2 transactions of a capture.
type HTTP2Report struct {
	Total   int64              `json:"total"`
	Items   []HTTP2Transaction `json:"items"`
	Summary HTTP2Summary       `json:"summary"`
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
	firstSeq int64
	tx       model.HTTP2Transaction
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
	var items []http2Item
outer:
	for _, f := range flows {
		if len(items) >= maxHTTP2Transactions {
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
		for _, tx := range http2.ParseConnection(clientStream, serverStream) {
			if len(items) >= maxHTTP2Transactions {
				break outer
			}
			cp, sp := clientPort, serverPort
			items = append(items, http2Item{
				firstSeq: f.firstSeq,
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


Run: `gofmt -l internal cmd && go vet ./... && go test ./internal/store/... ./internal/model/...`

Expected: PASS（新增 `TestHTTP2Report` 通过；既有 `TestTLSKeyImportAndSummary`/`TestTLSKeysSurviveReparseAndCascade`/`TestTLSDecryptReport`/`TestTLSDecryptReportGlobalBudget` 全部通过；`gofmt`/`vet` 无输出）。

- [ ] **Step 3: 提交**

```bash
git add internal/store/tcpflows.go internal/store/tlskeys.go internal/store/tlskeys_test.go internal/model/http2.go internal/store/http2.go internal/store/http2_test.go
git commit -m "feat: reconstruct HTTP/2 transactions in store from h2c and TLS"
```

---

### Task 3: HTTP/2 事务报告 API

**Files:**
- Create: `internal/api/http2.go`
- Create: `internal/api/http2_test.go`
- Modify: `internal/api/api.go`

**Interfaces:**
- Consumes: 任务 2 `Store.HTTP2Report`；既有 `pathID`/`queryInt`/`writeJSON`/`storeError`。
- Produces: `GET /api/v1/captures/{id}/app/http2?limit=&offset=` -> `model.HTTP2Report`（200）；非法 limit/offset 400；缺失捕获 404；非 GET 405 且 `Allow: GET`。

先写 API 测试确认 RED，再实现处理器与路由确认 GREEN。

- [ ] **Step 1: 写失败测试**

`internal/api/http2_test.go`（完整文件）：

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
	"github.com/sre-zone/acapa/internal/testpackets"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

func seedHTTP2APICapture(t *testing.T, st *store.Store) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "h2.pcap", Filename: "h2.pcap", Size: 2000, SHA256: "h2", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	plainClient, plainServer := testpackets.H2PlainConnection(
		[][2]string{{":method", "POST"}, {":scheme", "http"}, {":authority", "h2c.example"}, {":path", "/submit"}},
		[][2]string{{":status", "200"}, {"content-type", "text/plain"}},
		[]byte("abc"), []byte("plain-ok"),
	)
	tlsClientH2, tlsServerH2 := testpackets.H2PlainConnection(
		[][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", "example.com"}, {":path", "/secure"}},
		[][2]string{{":status", "200"}, {"content-type", "text/plain"}},
		nil, []byte("secure-ok"),
	)
	tlsH2 := testpackets.TLS12AES128GCMFixtureWithPayloads(tlsClientH2, tlsServerH2, "h2")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	mkRow := func(seq int64, srcIP, dstIP string, sport, dport uint16, seqNum uint32, payload []byte, off time.Duration) store.PacketRow {
		raw := tlsAPIFrame(t, srcIP, dstIP, sport, dport, seqNum, payload)
		return store.PacketRow{Packet: model.Packet{
			Seq: seq, Timestamp: model.NewNanoTime(ts.Add(off)), TSNs: model.Int64(ts.Add(off).UnixNano()),
			CapLen: int64(len(raw)), WireLen: int64(len(raw)), SrcIP: srcIP, DstIP: dstIP,
			SrcPort: ptr(sport), DstPort: ptr(dport), Network: "IPv4", Transport: "TCP",
			PayloadLen: int64(len(payload)),
		}, Tree: []byte(`{}`), Raw: raw}
	}
	rows := []store.PacketRow{
		mkRow(1, "10.0.0.1", "10.0.0.2", 40000, 80, 1000, plainClient, 0),
		mkRow(2, "10.0.0.2", "10.0.0.1", 80, 40000, 2000, plainServer, 10*time.Millisecond),
		mkRow(3, "10.0.0.3", "10.0.0.4", 40001, 443, 3000, tlsH2.ClientStream, 20*time.Millisecond),
		mkRow(4, "10.0.0.4", "10.0.0.3", 443, 40001, 4000, tlsH2.ServerStream, 30*time.Millisecond),
	}
	if err := st.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
		t.Fatal(err)
	}
	parsed := tlsdec.ParseKeylog(tlsH2.Keylog, "keys.log")
	if err := st.ImportTLSKeys(ctx, c.ID, parsed.Keys); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAppHTTP2API(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedHTTP2APICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/app/http2"

	var report model.HTTP2Report
	res := call(t, h, http.MethodGet, base)
	if res.status != http.StatusOK {
		t.Fatalf("GET http2 = %d %s", res.status, res.body)
	}
	decode(t, res, &report)
	if report.Total != 2 || len(report.Items) != 2 {
		t.Fatalf("http2 report = %+v", report)
	}
	if report.Items[0].Encrypted || report.Items[0].Method != "POST" || report.Items[0].Path != "/submit" ||
		report.Items[0].ResponsePreview != "plain-ok" || report.Items[0].StatusCode != 200 {
		t.Errorf("plaintext item = %+v", report.Items[0])
	}
	if !report.Items[1].Encrypted || report.Items[1].Method != "GET" || report.Items[1].Authority != "example.com" ||
		report.Items[1].Path != "/secure" || report.Items[1].ResponsePreview != "secure-ok" ||
		report.Items[1].ResponseBodyLen != 9 {
		t.Errorf("TLS item = %+v", report.Items[1])
	}
	want := model.HTTP2Summary{Total: 2, Matched: 2, Encrypted: 1, Plaintext: 1}
	if report.Summary != want {
		t.Errorf("summary = %+v, want %+v", report.Summary, want)
	}

	var paged model.HTTP2Report
	res = call(t, h, http.MethodGet, base+"?limit=1&offset=1")
	if res.status != http.StatusOK {
		t.Fatalf("GET paged http2 = %d %s", res.status, res.body)
	}
	decode(t, res, &paged)
	if paged.Total != 2 || len(paged.Items) != 1 || paged.Items[0].Path != "/secure" {
		t.Errorf("paged http2 = %+v", paged)
	}

	wantError(t, call(t, h, http.MethodGet, base+"?limit=0"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"?offset=-1"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/app/http2"), http.StatusNotFound, "not_found")
	res = call(t, h, http.MethodPost, base)
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET" {
		t.Errorf("POST http2 Allow = %q, want GET", allow)
	}
}
```


Run: `go test ./internal/api/... -run TestAppHTTP2API`

Expected: FAIL（路由尚未注册，`GET /app/http2` 返回 404 而非 200）。

- [ ] **Step 2: 写处理器与路由**

`internal/api/http2.go`（完整文件）：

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

import "net/http"

func (a *API) appHTTP2(w http.ResponseWriter, r *http.Request) {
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
	report, err := a.store.HTTP2Report(r.Context(), captureID, limit, offset)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, report)
}
```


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
	mux.HandleFunc("GET /api/v1/captures/{id}/app/tls/keys", a.appTLSKeys)
	mux.HandleFunc("POST /api/v1/captures/{id}/app/tls/keys", a.importAppTLSKeys)
	mux.HandleFunc("DELETE /api/v1/captures/{id}/app/tls/keys", a.clearAppTLSKeys)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/tls/decrypt", a.appTLSDecrypt)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/http2", a.appHTTP2)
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
	mux.HandleFunc("GET /api/v1/captures/{id}/security", a.securityReport)
	mux.HandleFunc("PATCH /api/v1/captures/{id}/security/alerts/{alert_id}", a.securityAlertTriage)
	mux.HandleFunc("GET /api/v1/captures/{id}/security/suppressions", a.securitySuppressions)
	mux.HandleFunc("POST /api/v1/captures/{id}/security/suppressions", a.createSecuritySuppression)
	mux.HandleFunc("DELETE /api/v1/captures/{id}/security/suppressions/{sid}", a.deleteSecuritySuppression)
	mux.HandleFunc("GET /api/v1/captures/{id}/security/cases", a.securityCases)
	mux.HandleFunc("POST /api/v1/captures/{id}/security/cases", a.createSecurityCase)
	mux.HandleFunc("GET /api/v1/captures/{id}/security/cases/{case_id}", a.securityCase)
	mux.HandleFunc("DELETE /api/v1/captures/{id}/security/cases/{case_id}", a.deleteSecurityCase)
	mux.HandleFunc("GET /api/v1/captures/{id}/security/cases/{case_id}/export", a.exportSecurityCase)
	mux.HandleFunc("GET /api/v1/captures/{id}/security/audit", a.securityAudit)
	mux.HandleFunc("GET /api/v1/captures/{id}/report", a.captureReport)
	mux.HandleFunc("GET /api/v1/captures/{id}/report/export", a.exportReport)

	// Without a method-less twin, a wrong-method request would fall through to the catch-all 404.
	for path, allow := range map[string]string{
		"/api/v1/health":                                        "GET",
		"/api/v1/captures":                                      "GET, POST",
		"/api/v1/captures/{id}":                                 "GET, DELETE",
		"/api/v1/captures/{id}/packets":                         "GET",
		"/api/v1/captures/{id}/packets/export":                  "GET",
		"/api/v1/packets/{id}":                                  "GET",
		"/api/v1/captures/{id}/stats/protocols":                 "GET",
		"/api/v1/captures/{id}/stats/endpoints":                 "GET",
		"/api/v1/captures/{id}/stats/conversations":             "GET",
		"/api/v1/captures/{id}/stats/timeline":                  "GET",
		"/api/v1/captures/{id}/stats/protocol-timeline":         "GET",
		"/api/v1/captures/{id}/stats/lengths":                   "GET",
		"/api/v1/captures/{id}/stats/tcp-events":                "GET",
		"/api/v1/captures/{id}/stats/tcp-flags":                 "GET",
		"/api/v1/captures/{id}/stats/layers":                    "GET",
		"/api/v1/captures/{id}/traffic/conversations":           "GET",
		"/api/v1/captures/{id}/traffic/endpoints":               "GET",
		"/api/v1/captures/{id}/traffic/services":                "GET",
		"/api/v1/captures/{id}/traffic/topology":                "GET",
		"/api/v1/captures/{id}/app/dns":                         "GET",
		"/api/v1/captures/{id}/app/http":                        "GET",
		"/api/v1/captures/{id}/app/tls":                         "GET",
		"/api/v1/captures/{id}/app/tls/keys":                    "GET, POST, DELETE",
		"/api/v1/captures/{id}/app/tls/decrypt":                 "GET",
		"/api/v1/captures/{id}/app/http2":                       "GET",
		"/api/v1/captures/{id}/app/certs":                       "GET",
		"/api/v1/captures/{id}/app/certs/{sha}/download":        "GET",
		"/api/v1/captures/{id}/app/credentials":                 "GET",
		"/api/v1/captures/{id}/app/files":                       "GET",
		"/api/v1/captures/{id}/app/files/{sha}/download":        "GET",
		"/api/v1/captures/{id}/flows":                           "GET",
		"/api/v1/captures/{id}/flows/stream":                    "GET",
		"/api/v1/captures/{id}/hosts":                           "GET",
		"/api/v1/captures/{id}/hosts/arp":                       "GET",
		"/api/v1/captures/{id}/hosts/dhcp":                      "GET",
		"/api/v1/captures/{id}/security":                        "GET",
		"/api/v1/captures/{id}/security/alerts/{alert_id}":      "PATCH",
		"/api/v1/captures/{id}/security/suppressions":           "GET, POST",
		"/api/v1/captures/{id}/security/suppressions/{sid}":     "DELETE",
		"/api/v1/captures/{id}/security/cases":                  "GET, POST",
		"/api/v1/captures/{id}/security/cases/{case_id}":        "GET, DELETE",
		"/api/v1/captures/{id}/security/cases/{case_id}/export": "GET",
		"/api/v1/captures/{id}/security/audit":                  "GET",
		"/api/v1/captures/{id}/report":                          "GET",
		"/api/v1/captures/{id}/report/export":                   "GET",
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


Run: `gofmt -l internal cmd && go vet ./... && go test ./internal/api/...`

Expected: PASS（`TestAppHTTP2API` 与既有 `TestAppTLSKeysAndDecryptAPI` 等 API 测试全部通过；`gofmt`/`vet` 无输出）。

- [ ] **Step 3: 提交**

```bash
git add internal/api/http2.go internal/api/http2_test.go internal/api/api.go
git commit -m "feat: expose HTTP/2 transaction report API"
```

---

### Task 4: 前端词典键、类型与客户端 API

**Files:**
- Modify: `web/src/i18n/messages.test.ts`
- Modify: `web/src/i18n/messages.ts`
- Modify: `web/src/api/types.ts`
- Modify: `web/src/api/app.ts`

**Interfaces:**
- Consumes: 既有 `Lang`/`MessageKey`/`translate`、`apiGet`、`AppPageOptions`/`pageQuery`。
- Produces: `app.http2.*` 中英键（标题/副标题/加载错误/空态/KPI/列头）；类型 `HTTP2Transaction`/`HTTP2Summary`/`HTTP2Report`；函数 `getHTTP2Report(captureId, options?)`。

先更新词典测试确认 RED，再实现词典/类型/客户端 API 确认 GREEN。

- [ ] **Step 1: 写失败测试**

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


Run: `cd web && pnpm test -- src/i18n/messages.test.ts`

Expected: FAIL（`app.http2.*` 键尚未加入词典，translate 返回键名而非文案）。

- [ ] **Step 2: 写词典、类型与客户端 API**

`web/src/i18n/messages.ts`（完整文件）：

```ts
export type Lang = 'zh' | 'en';

export const LANG_STORAGE_KEY = 'acapa.lang';

const zh = {
  'app.subtitle': 'pcap 分析平台',
  'captures.loadError': '加载文件列表失败',
  'captures.empty': '还没有上传任何抓包文件',
  'captures.help': '使用帮助',
  'upload.title': '点击或拖拽 pcap / pcapng 文件到此处上传',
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
  'help.step.upload': '在首页点击或拖拽上传 pcap / pcapng 文件，后台按批次解析并逐条写入数据库。',
  'help.step.open': '解析完成后点击“打开”进入工作区，可随时在顶部切换或上传其它抓包文件。',
  'help.step.navigate': '使用左侧导航浏览流量、应用层、安全研判、主机取证与分析报告等视图。',
  'help.step.report': '在“分析报告”页可预览汇总结果并导出 Markdown / HTML / JSON / CSV / PCAP / IoC。',
  'help.filtersTitle': '显示过滤器',
  'help.filtersHint': '支持字段比较（==、!=、>、<、>=、<=）、子串匹配（contains）、协议谓词以及 && / || / ! 组合；可点击数据包页的快捷 chips 快速填入。',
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
  'help.viewDesc.report': '报告预览与 Markdown/HTML/JSON/CSV/PCAP/IoC 导出',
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
  'help.shortcut.nav': '在数据包工作台中切换上一条 / 下一条数据包',
  'help.shortcut.apply': '在显示过滤器输入框中应用过滤表达式',
  'help.shortcut.esc': '关闭当前抽屉或弹层',
  'help.api.health': '服务健康检查',
  'help.api.captures': '列出捕获文件（分页/筛选）',
  'help.api.upload': '上传 pcap / pcapng 并排队解析',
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
  'app.credentials.source.ftp': 'FTP',
  'app.files.title': '提取的文件',
  'app.files.subtitle': '从 HTTP 响应体提取（单文件上限 1 MiB）；点击下载获取原始字节',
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
  'app.tls.decrypt.subtitle': '导入 SSLKEYLOGFILE 后可解密 TLS 1.2 / 1.3 AES-GCM 应用数据；当前支持 HTTP/1.1 与 HTTP/2 明文字节预览',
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
} as const;

export type MessageKey = keyof typeof zh;

const en: Record<MessageKey, string> = {
  'app.subtitle': 'pcap analysis platform',
  'captures.loadError': 'Failed to load captures',
  'captures.empty': 'No capture files uploaded yet',
  'captures.help': 'Help',
  'upload.title': 'Click or drag pcap / pcapng files here to upload',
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
  'help.step.upload': 'Click or drag pcap / pcapng files on the home page; the backend parses them in batches and stores each packet in the database.',
  'help.step.open': 'Once parsing finishes click "Open" to enter the workspace; you can switch or upload other captures from the top bar at any time.',
  'help.step.navigate': 'Use the left navigation to browse traffic, application, security, host forensics and analysis report views.',
  'help.step.report': 'Preview the summary and export Markdown / HTML / JSON / CSV / PCAP / IoC on the Analysis Report page.',
  'help.filtersTitle': 'Display Filters',
  'help.filtersHint': 'Supports field comparisons (==, !=, >, <, >=, <=), substring matching (contains), protocol predicates and && / || / ! combinations; quick chips on the Packets page fill common filters.',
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
  'help.viewDesc.report': 'Report preview and Markdown/HTML/JSON/CSV/PCAP/IoC exports',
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
  'help.shortcut.nav': 'Move to the previous / next packet in the packet workbench',
  'help.shortcut.apply': 'Apply the display filter from the filter input',
  'help.shortcut.esc': 'Close the current drawer or popup',
  'help.api.health': 'Service health check',
  'help.api.captures': 'List captures (paged / filtered)',
  'help.api.upload': 'Upload pcap / pcapng and queue for parsing',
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
  'app.credentials.source.ftp': 'FTP',
  'app.files.title': 'Extracted Files',
  'app.files.subtitle': 'Extracted from HTTP response bodies (1 MiB per file max); click download to get the raw bytes',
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
  'app.tls.decrypt.subtitle': 'Import an SSLKEYLOGFILE to decrypt TLS 1.2 / 1.3 AES-GCM application data; HTTP/1.1 and HTTP/2 plaintext previews are available',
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

export interface TLSKeySummary {
  total: number;
  labels: Record<string, number>;
  sources: string[];
}

export interface TLSKeyImportResult {
  name: string;
  lines: number;
  accepted: number;
  skipped: number;
  summary: TLSKeySummary;
}

export interface TLSSessionDecrypt {
  client_ip: string;
  client_port: number | null;
  server_ip: string;
  server_port: number | null;
  sni: string;
  alpn: string;
  version: string;
  cipher: string;
  status: string;
  reason: string;
  app_records: number;
  decrypted_records: number;
  client_bytes: number;
  server_bytes: number;
  client_preview: string;
  server_preview: string;
  protocol: string;
}

export interface TLSDecryptSummary {
  total: number;
  decrypted: number;
  no_key: number;
  unsupported_cipher: number;
  failed: number;
  no_app_data: number;
  incomplete: number;
  plaintext_bytes: number;
  http2: number;
}

export interface TLSDecryptReport {
  total: number;
  items: TLSSessionDecrypt[];
  summary: TLSDecryptSummary;
}

export interface HTTP2Transaction {
  stream_id: number;
  client_ip: string;
  client_port: number | null;
  server_ip: string;
  server_port: number | null;
  encrypted: boolean;
  method: string;
  scheme: string;
  authority: string;
  path: string;
  status_code: number;
  content_type: string;
  user_agent: string;
  request_body_len: number;
  response_body_len: number;
  request_preview: string;
  response_preview: string;
  responded: boolean;
}

export interface HTTP2Summary {
  total: number;
  matched: number;
  incomplete: number;
  encrypted: number;
  plaintext: number;
  status_4xx: number;
  status_5xx: number;
}

export interface HTTP2Report {
  total: number;
  items: HTTP2Transaction[];
  summary: HTTP2Summary;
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

export interface SecurityEntity {
  kind: string;
  value: string;
}

export interface SecurityAlert {
  id: string;
  rule_id: string;
  title: string;
  severity: string;
  category: string;
  description: string;
  remediation: string;
  technique: string;
  technique_name: string;
  tactic: string;
  kill_chain: string;
  entities: SecurityEntity[];
  evidence_seq: number;
  filter: string;
  count: number;
  status: string;
  note: string;
  first_ts: string | null;
  last_ts: string | null;
}

export interface AssetRisk {
  asset: string;
  kind: string;
  score: number;
  level: string;
  alerts: number;
  confidence: number;
  signals: string[];
  techniques: string[];
}

export interface IoC {
  value: string;
  kind: string;
  score: number;
  level: string;
  alerts: number;
  confidence: number;
  signals: string[];
  techniques: string[];
}

export interface SecuritySummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  assets: number;
  iocs: number;
  suppressed: number;
  kill_chain: Record<string, number>;
}

export interface SecurityReport {
  total: number;
  items: SecurityAlert[];
  summary: SecuritySummary;
  assets: AssetRisk[];
  iocs: IoC[];
}


export interface AlertTriage {
  alert_id: string;
  status: string;
  note: string;
  updated_at: string | null;
}

export interface Suppression {
  id: number;
  rule_id: string;
  value: string;
  note: string;
  created_at: string | null;
}

export interface Case {
  id: number;
  capture_id: number;
  title: string;
  note: string;
  alert_ids: string[];
  created_at: string | null;
  updated_at: string | null;
}

export interface CaseExport {
  case: Case;
  alerts: SecurityAlert[];
}

export interface AuditEvent {
  id: number;
  actor: string;
  action: string;
  target: string;
  detail: string;
  created_at: string | null;
}

export interface AuditReport {
  total: number;
  items: AuditEvent[];
}

export interface CaptureReport {
  generated_at: string;
  capture: Capture;
  protocols: ProtocolStat[];
  layers: LayerStat[];
  conversations: ConversationStat[];
  endpoints: EndpointStats;
  hosts: HostStats;
  flows: FlowReport;
  dns: DNSReport;
  http: HTTPReport;
  tls: TLSReport;
  certificates: CertificateReport;
  credentials: CredentialReport;
  files: FileReport;
  security: SecurityReport;
  cases: Case[];
  suppressions: Suppression[];
}
```


`web/src/api/app.ts`（完整文件）：

```ts
import { apiDelete, apiGet, apiPost } from './client';
import type {
  CertificateReport,
  CredentialReport,
  DNSReport,
  FileReport,
  HTTP2Report,
  HTTPReport,
  TLSDecryptReport,
  TLSKeyImportResult,
  TLSKeySummary,
  TLSReport,
} from './types';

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

export function getHTTP2Report(captureId: number, options: AppPageOptions = {}): Promise<HTTP2Report> {
  return apiGet<HTTP2Report>(`/api/v1/captures/${captureId}/app/http2?${pageQuery(options)}`);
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

export function getTLSKeys(captureId: number): Promise<TLSKeySummary> {
  return apiGet<TLSKeySummary>(`/api/v1/captures/${captureId}/app/tls/keys`);
}

export function importTLSKeys(
  captureId: number,
  options: { name?: string; content: string },
): Promise<TLSKeyImportResult> {
  return apiPost<TLSKeyImportResult>(`/api/v1/captures/${captureId}/app/tls/keys`, options);
}

export function clearTLSKeys(captureId: number): Promise<void> {
  return apiDelete(`/api/v1/captures/${captureId}/app/tls/keys`);
}

export function getTLSDecryptReport(captureId: number, options: AppPageOptions = {}): Promise<TLSDecryptReport> {
  return apiGet<TLSDecryptReport>(`/api/v1/captures/${captureId}/app/tls/decrypt?${pageQuery(options)}`);
}
```


Run: `cd web && npx tsc --noEmit && pnpm test`

Expected: PASS（Vitest 24 个文件 96 个通过；TypeScript 无错误）。

- [ ] **Step 3: 提交**

```bash
git add web/src/i18n/messages.ts web/src/i18n/messages.test.ts web/src/api/types.ts web/src/api/app.ts
git commit -m "feat: add HTTP/2 i18n keys and client API"
```

---

### Task 5: HTTP/2 事务卡片、e2e 夹具与第 18 个 Playwright 验收

**Files:**
- Create: `web/src/pages/workspace/AppHTTP/HTTP2Card.tsx`
- Modify: `web/src/pages/workspace/AppHTTP/index.tsx`
- Modify: `web/e2e/fixtures.ts`
- Modify: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: 任务 3 API、任务 4 `app.http2.*` 键/类型/`getHTTP2Report`；既有 `AppPageOptions`、`isActiveStatus`、`errorMessage`、antd `Card`/`Table`/`Tag`/`Empty`/`Alert`/`Spin`；既有 e2e 夹具辅助函数（`tlsClientHelloRecord`/`tls12Prf`/`tls12EncryptedRecord` 等）。
- Produces: `HTTP2Card` 组件挂载在既有 HTTP 事务卡片下方；`buildHTTP2Pcap()` 与 `HTTP2_KEYLOG`（h2c + TLS 1.2 AES-128-GCM h2，4 包）夹具；第 16 个 e2e 增加英文 HTTP/2 卡片断言；第 18 个 Playwright 用例（导入密钥前后 h2c/TLS 事务变化）。

先写夹具与失败验收测试确认 RED（页面尚无“HTTP/2 事务”卡片），再实现 UI 确认 GREEN。

- [ ] **Step 1: 写 e2e 夹具与失败验收测试**

`web/e2e/fixtures.ts`（完整文件）：

```ts
import { createCipheriv, createHmac } from 'node:crypto';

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
```


`web/e2e/acceptance.spec.ts`（完整文件）：

```ts
import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { buildCredsPcap, buildDemoPcap, buildExtendedPcap, buildFlowsPcap, buildHostsPcap, buildHTTP2Pcap, buildSecurityPcap, buildTLSDecryptPcap, buildTLSPcap, HTTP2_KEYLOG, TLS_DECRYPT_KEYLOG } from './fixtures';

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
      page.getByRole('link', { name: label }).click(),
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
  await expect(page.getByText('Click or drag pcap / pcapng files here to upload')).toBeVisible();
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
```


Run: `cd web && pnpm build && pnpm exec playwright test -g "reconstruct HTTP/2"`

Expected: FAIL（HTTP 页尚无“HTTP/2 事务”卡片，等待卡片超时）。

- [ ] **Step 2: 写 HTTP2Card 并挂载**

`web/src/pages/workspace/AppHTTP/HTTP2Card.tsx`（完整文件）：

```tsx
import { useState } from 'react';
import { Alert, Card, Empty, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { errorMessage } from '../../../api/client';
import { getHTTP2Report } from '../../../api/app';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, HTTP2Transaction } from '../../../api/types';
import { formatBytes, formatCount } from '../../../lib/format';
import { useI18n } from '../../../i18n';

function codeTag(code: number) {
  if (!code) return '—';
  const color = code >= 500 ? 'error' : code >= 400 ? 'warning' : code >= 300 ? 'blue' : 'success';
  return <Tag color={color} style={{ marginInlineEnd: 0 }}>{code}</Tag>;
}

function endpoint(ip: string, port: number | null): string {
  if (!ip) return '—';
  return port === null ? ip : `${ip}:${port}`;
}

function transactionPreview(tx: HTTP2Transaction): string {
  return [tx.request_preview, tx.response_preview].filter(Boolean).join(' → ');
}

export default function HTTP2Card({ capture }: { capture: Capture }) {
  const { t } = useI18n();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const query = useQuery({
    queryKey: ['app', 'http2', capture.id, page, pageSize],
    queryFn: () => getHTTP2Report(capture.id, { limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
    placeholderData: keepPreviousData,
  });

  const statusTag = (tx: HTTP2Transaction) => {
    if (tx.responded) return <Tag color="success">{t('app.status.matched')}</Tag>;
    return <Tag color="warning">{t('app.status.incomplete')}</Tag>;
  };

  const columns: TableProps<HTTP2Transaction>['columns'] = [
    {
      title: t('app.http2.col.stream'),
      key: 'stream',
      width: 80,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.stream_id}</span>,
    },
    { title: t('app.col.client'), key: 'client', width: 160, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.client_ip, tx.client_port)}</span> },
    { title: t('app.col.server'), key: 'server', width: 160, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.server_ip, tx.server_port)}</span> },
    {
      title: t('app.http2.col.transport'),
      key: 'transport',
      width: 100,
      render: (_, tx) =>
        tx.encrypted ? <Tag color="blue">TLS</Tag> : <Tag color="default">h2c</Tag>,
    },
    { title: t('app.http.col.method'), key: 'method', width: 80, render: (_, tx) => <span className="mono">{tx.method || '—'}</span> },
    { title: t('app.http2.col.authority'), key: 'authority', width: 160, ellipsis: true, render: (_, tx) => <span className="mono">{tx.authority || '—'}</span> },
    { title: t('app.http2.col.path'), key: 'path', ellipsis: true, render: (_, tx) => <span className="mono">{tx.path || '—'}</span> },
    { title: t('app.http.col.status'), key: 'status', width: 80, render: (_, tx) => codeTag(tx.status_code) },
    {
      title: t('app.http2.col.requestBody'),
      key: 'requestBody',
      width: 110,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.request_body_len > 0 ? formatBytes(tx.request_body_len) : '—'}</span>,
    },
    {
      title: t('app.http2.col.responseBody'),
      key: 'responseBody',
      width: 110,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.responded && tx.response_body_len > 0 ? formatBytes(tx.response_body_len) : '—'}</span>,
    },
    { title: t('app.http2.col.contentType'), key: 'contentType', width: 140, ellipsis: true, render: (_, tx) => <span className="mono">{tx.content_type || '—'}</span> },
    { title: 'User-Agent', key: 'ua', ellipsis: true, render: (_, tx) => <span className="mono">{tx.user_agent || '—'}</span> },
    { title: t('app.http2.col.preview'), key: 'preview', ellipsis: true, render: (_, tx) => <span className="mono">{transactionPreview(tx) || '—'}</span> },
    { title: t('app.col.result'), key: 'state', width: 90, render: (_, tx) => statusTag(tx) },
  ];

  const staleErrorAlert = query.isError && query.data && (
    <Alert
      type="error"
      showIcon
      message={t('app.http2.loadError')}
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
    body = <Alert type="error" showIcon message={t('app.http2.loadError')} description={errorMessage(query.error)} />;
  } else if (!query.data || query.data.total === 0) {
    body = (
      <>
        {staleErrorAlert}
        <Empty description={t('app.http2.empty')} />
      </>
    );
  } else {
    const summary = query.data.summary;
    body = (
      <>
        {staleErrorAlert}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">{t('app.http2.kpi.total')}</div><div className="kpi-value mono">{formatCount(summary.total)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.http2.kpi.matched')}</div><div className="kpi-value mono">{formatCount(summary.matched)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.http2.kpi.incomplete')}</div><div className="kpi-value mono">{formatCount(summary.incomplete)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.http2.kpi.encrypted')}</div><div className="kpi-value mono">{formatCount(summary.encrypted)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.http2.kpi.plaintext')}</div><div className="kpi-value mono">{formatCount(summary.plaintext)}</div></div>
          <div className="kpi-card"><div className="kpi-label">4xx</div><div className="kpi-value mono">{formatCount(summary.status_4xx)}</div></div>
          <div className="kpi-card"><div className="kpi-label">5xx</div><div className="kpi-value mono">{formatCount(summary.status_5xx)}</div></div>
        </div>
        <Table<HTTP2Transaction>
          rowKey={(tx) => `${tx.client_ip}-${tx.client_port}-${tx.server_ip}-${tx.server_port}-${tx.stream_id}`}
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
            showTotal: (total) => t('common.total', { total: formatCount(total) }),
            onChange: (nextPage, nextSize) => {
              if (nextSize !== pageSize) {
                setPage(1);
                setPageSize(nextSize);
              } else {
                setPage(nextPage);
              }
            },
          }}
          scroll={{ x: 1700 }}
        />
      </>
    );
  }

  return (
    <Card
      title={t('app.http2.title')}
      style={{ marginTop: 16 }}
      extra={<span className="page-subtitle">{t('app.http2.subtitle')}</span>}
    >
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
import { useI18n } from '../../../i18n';
import HTTP2Card from './HTTP2Card';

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
  const { t } = useI18n();
  const navigate = useNavigate();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const query = useQuery({
    queryKey: ['app', 'http', capture.id, page, pageSize],
    queryFn: () => getHTTPReport(capture.id, { limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });

  const statusTag = (tx: HTTPTransaction) => {
    if (tx.responded) return <Tag color="success">{t('app.status.matched')}</Tag>;
    if (tx.request_seq > 0) return <Tag color="warning">{t('app.status.incomplete')}</Tag>;
    return <Tag color="magenta">{t('app.status.orphan')}</Tag>;
  };

  const columns: TableProps<HTTPTransaction>['columns'] = [
    {
      title: t('app.col.seq'),
      key: 'seq',
      width: 80,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.request_seq || tx.response_seq}</span>,
    },
    { title: t('app.col.client'), key: 'client', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.client_ip, tx.client_port)}</span> },
    { title: t('app.col.server'), key: 'server', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.server_ip, tx.server_port)}</span> },
    { title: t('app.http.col.method'), key: 'method', width: 80, render: (_, tx) => <span className="mono">{tx.method || '—'}</span> },
    { title: 'Host', key: 'host', width: 160, ellipsis: true, render: (_, tx) => <span className="mono">{tx.host || '—'}</span> },
    { title: 'URI', key: 'uri', ellipsis: true, render: (_, tx) => <span className="mono">{tx.uri || '—'}</span> },
    { title: t('app.http.col.status'), key: 'status', width: 80, render: (_, tx) => codeTag(tx.status_code) },
    {
      title: t('app.http.col.duration'),
      key: 'duration',
      width: 100,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.responded ? `${tx.duration_ms.toFixed(1)} ms` : '—'}</span>,
    },
    {
      title: t('app.http.col.body'),
      key: 'body',
      width: 100,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.responded ? formatBytes(tx.response_body_len) : '—'}</span>,
    },
    { title: 'User-Agent', key: 'ua', ellipsis: true, render: (_, tx) => <span className="mono">{tx.user_agent || '—'}</span> },
    { title: t('app.col.result'), key: 'state', width: 90, render: (_, tx) => statusTag(tx) },
  ];

  const staleErrorAlert = query.isError && query.data && (
    <Alert
      type="error"
      showIcon
      message={t('app.http.loadError')}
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
    body = <Alert type="error" showIcon message={t('app.http.loadError')} description={errorMessage(query.error)} />;
  } else if (!query.data || query.data.total === 0) {
    body = (
      <>
        {staleErrorAlert}
        <Empty description={t('app.http.empty')} />
      </>
    );
  } else {
    const summary = query.data.summary;
    body = (
      <>
        {staleErrorAlert}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">{t('app.http.kpi.requests')}</div><div className="kpi-value mono">{formatCount(summary.requests)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.http.kpi.responses')}</div><div className="kpi-value mono">{formatCount(summary.responses)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.http.kpi.matched')}</div><div className="kpi-value mono">{formatCount(summary.matched)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.http.kpi.incomplete')}</div><div className="kpi-value mono">{formatCount(summary.incomplete)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.http.kpi.orphans')}</div><div className="kpi-value mono">{formatCount(summary.orphans)}</div></div>
          <div className="kpi-card"><div className="kpi-label">4xx</div><div className="kpi-value mono">{formatCount(summary.status_4xx)}</div></div>
          <div className="kpi-card"><div className="kpi-label">5xx</div><div className="kpi-value mono">{formatCount(summary.status_5xx)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.http.kpi.avgDuration')}</div><div className="kpi-value mono">{summary.matched > 0 ? `${summary.avg_duration_ms.toFixed(1)} ms` : '—'}</div></div>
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
            showTotal: (total) => t('common.total', { total: formatCount(total) }),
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
    <>
      <Card title={t('app.http.title')} extra={<span className="page-subtitle">{t('app.http.subtitle')}</span>}>
        {body}
      </Card>
      <HTTP2Card capture={capture} />
    </>
  );
}
```


Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build && pnpm e2e`

Expected: PASS（TypeScript 无错误；Vitest 24 个文件 96 个通过；构建成功；Playwright 18 个验收全部通过，含既有 17 个与第 18 个 `reconstruct HTTP/2 plaintext and TLS-decrypted transactions`）。

- [ ] **Step 3: 提交**

```bash
git add web/src/pages/workspace/AppHTTP/HTTP2Card.tsx web/src/pages/workspace/AppHTTP/index.tsx web/e2e/fixtures.ts web/e2e/acceptance.spec.ts
git commit -m "feat: show HTTP/2 transactions card and e2e coverage"
```

---

## 执行后修订（2026-12-18）

按 Subagent-driven 方式在 worktree `app-http2` 执行 5 个任务并 fast-forward 合并到本地 `main`。实现提交为 `3f8e826`（Task 1 HTTP/2 解析器与夹具）、`4fd6703`（Task 2 共享 TCP 重组/模型/Store HTTP/2 报告）、`12c144d`（Task 3 HTTP/2 API）、`fa65562`（Task 4 词典键/类型/客户端 API）、`7fe38e6`（Task 5 HTTP2Card 与第 18 个 Playwright 验收），收尾修复 `3d7f89e`（解析器/报告状态上限、matched 语义与测试加固）。任务评审 Task 1–5 均 Spec Compliance PASS / Quality APPROVED；整分支终审结论 **Ready to merge? With fixes**（无 Critical；1 个 Important：HTTP/2 解析流/事务状态未纳入内存预算；5 个 Minor：仅响应流误计 matched、ASCII-only 预览、rowKey 5 元组碰撞风险、部分测试断言偏薄、HTTP2Card 辅助重复），随后进行一轮修复并经定向复审：全部发现 ADDRESSED，无新增 Critical/Important；残余观察（显式上限下最坏头字符串放大）接受并记录。合并后 `main` 代码提交为 `3d7f89e`；本计划 5 个修改文件的完整代码块已与合并后实现同步。

### 最终验证（合并后 main，`3d7f89e`）

- Go：`gofmt -l internal cmd` 无输出，`go vet ./...` 无输出，`go test -count=1 -v ./...` 全通过，顶层 `--- PASS` 359 行、`--- FAIL` 0 行（起点 347；本计划最终新增 12 个测试：http2 8、store 3、api 1）；`go.mod` 仅将 `golang.org/x/net v0.55.0` 由间接依赖提升为直接 require，`go.sum`、`web/pnpm-lock.yaml`、`web/package.json` 未变化；无数据库迁移。
- 前端：`npx tsc --noEmit` 通过；`pnpm test` 24 个文件 96 个测试通过（起点 24/96，仅既有测试内新增断言）；`pnpm build` 成功；`pnpm e2e` 18 个 Playwright 验收通过（约 1.1 分钟，含既有 17 个与第 18 个 `reconstruct HTTP/2 plaintext and TLS-decrypted transactions`）。
- 任务评审：Task 1–5 均 Approved；终审 With fixes；修复轮定向复审通过。

### 裁决与修复记录

1. **终审 Important 修复（`3d7f89e`）**：
   - `internal/http2/http2.go` 新增资源上限：单头块（HEADERS+CONTINUATION 累计）`maxHeaderBlockBytes = 64 KiB`、`maxHeaderFields = 512`、每连接 `maxStreamsPerConnection = 4096`；超限头块/字段丢弃，超限新流忽略（已有流照常更新）。
   - `internal/store/http2.go` 新增单次报告 `maxHTTP2Transactions = 65536` 上限并在循环中提前停止保留；排序、摘要与分页仅基于保留项。
   - 新增 `TestParseConnectionResourceCaps`（513 字段、超 64 KiB 头块、HEADERS+CONTINUATION 累计超限、4096 流上限）与 `TestHTTP2ReportTransactionCap`（上限设为 1 验证 Total/Items/Summary）。
2. **终审 Minor 修复（`3d7f89e`）**：
   - `Responded` 改为仅当 `requestSeen && responseSeen` 时为 true（不再在响应 HEADERS/DATA 时提前置位）；仅响应/推送流保留但 `Method` 为空且计为未完成，不计入 `matched`；新增 `TestParseConnectionResponseOnly`。
   - 测试加固：`TestParseConnectionMultiDataFrames`（跨多 DATA 累计完整请求/响应长度与净化预览）、`TestHTTP2ReportWithoutKeys`（未导入密钥时仅明文 h2c 可见、加密项排除）、Store 种子新增反向规范化方向（客户端 `10.0.3.9:45000` → 服务端 `10.0.3.1:8080`，503）覆盖 `streamBA` 前言识别与 5xx 摘要；API 测试校验 405 `Allow: GET`、统一错误 JSON 信封与非法 `offset=400`。
   - 定向复审：全部 ADDRESSED，无新增 Critical/Important。
3. **接受的非阻塞 Minor / 残余观察**：
   - 预览保持 ASCII-only 净化（与 `tlsdec.previewText` 一致；非 ASCII 正文显示为 `.`），HTTP/2 正文不做解压/解码。
   - `HTTP2Card` 的 `rowKey` 基于客户端/服务端 IP+端口+流 ID（模型无连接锚点；同一捕获 5 元组复用时可能重复）；`codeTag`/`endpoint` 与 `AppHTTP` 重复（按计划原文保留）。
   - 显式上限下最坏头字符串保留量仍可能高于 64 MiB 输入预算（如每连接 4096 流 × 较大头值）；后续可加每连接头字节预算或更低头块/事务上限。
4. **产物与清理**：worktree 的 `web/node_modules` 符号链接与构建/e2e 产物未入库，合并前已清理（恢复受跟踪的 `internal/webui/dist/.gitkeep`）；合并后清理 worktree、分支、SDD 工作区与 `/tmp/acapa-plan27`。

### 明确阶段限制

见 spec §17.21.3：仅解析明文 h2c（prior knowledge 前言）与 `tlsdec` 成功解密的 TLS h2；TLS 需先导入密钥；忽略 PUSH_PROMISE/SETTINGS/PING/GOAWAY/RST/WINDOW_UPDATE/PRIORITY；不解析 HTTP/1.1 应用数据（仅 6c-1 预览）、不解压正文/不解析 PUSH_PROMISE 流语义、不做流优先级；预览 256 字节 ASCII 净化，完整长度按 DATA 累计；查询时全量重组（共享 64 MiB 预算 + 解析器/事务上限，无缓存）；后端字段/错误为英文；无鉴权。

### 下一阶段交接

阶段 6c-2 已交付 HTTP/2 帧/HPACK 解析、h2c 与 TLS 解密 h2 事务报告 API、HTTP 事务页“HTTP/2 事务”卡片与第 18 个 Playwright 验收。后续候选：ChaCha20-Poly1305/CBC TLS 套件、pcapng DSB 密钥块、HTTP/2 PUSH_PROMISE/流优先级语义、预览非 ASCII 可读化、鉴权等。
