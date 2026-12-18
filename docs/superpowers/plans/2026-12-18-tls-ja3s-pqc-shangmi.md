# TLS JA3S and PQC/ShangMi Metadata Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 为 TLS 分析补齐服务端指纹 JA3S、服务端选定密钥交换组与 PQC/国密算法识别元数据：解析 ClientHello 的支持组/签名算法、ServerHello 的 JA3S 与 key_share 组，持久化到候选方案列并在会话与报告中给出 `PQC`/`国密` 标记，前端 TLS 页展示 JA3S/密钥交换/算法特性与 KPI，新增端到端验收。

**Architecture:** `internal/app/tls_algo.go` 维护 IANA 组/签名/国密套件编码表与 `TLSCryptoFlags`；`internal/app/tls.go` 解析扩展 51（key_share）、保留 supported_groups/signature_algorithms 并计算 MD5 JA3S；`internal/model` 扩展 TLS 消息/会话/摘要字段；迁移 013 为 `capture_tls_messages` 增加列，`internal/store` 读写 JSON 数组与元数据并在 `TLSReport` 汇总 PQC/国密会话；`internal/report` 报告表格追加列；前端 AppTLS 页展示标签与 KPI，新增 `tls-crypto.pcap` 夹具与第 26 个 Playwright 用例。

**Tech Stack:** Go 1.27.5、modernc.org/sqlite、React 19/TypeScript、antd 6、Vitest、Playwright。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md`

## Global Constraints

- 不新增依赖，不改 `go.mod`/`go.sum`/`web/package.json`/`web/pnpm-lock.yaml`；新增迁移仅追加 `013_tls_ja3s_pqc.sql`（4 条 `ALTER TABLE capture_tls_messages ADD COLUMN`），不改既有迁移；`schema_migrations` 为 13。
- JA3S 计算固定为 MD5(`legacyVersion,cipher,extensionTypes`)：`legacy_version` 十进制、服务端选定套件十进制、扩展类型按 ClientHello/ServerHello 出现顺序十进制以 `-` 连接并跳过 GREASE（`v&0x0f0f==0x0a0a`）；无套件时为空。
- 算法识别仅使用 IANA 官方/草案编码：PQC 组 `0x0200–0x0202` MLKEM512/768/1024、`0x11E9–0x11EF` 混合组（含 `0x11EC X25519MLKEM768`、`0x11EE curveSM2MLKEM768`）、`0x6399/0x639A` Kyber 草案；国密组 `0x0029 curveSM2`、`0x11EE`，国密套件 `0x00C6 TLS_SM4_GCM_SM3`/`0x00C7 TLS_SM4_CCM_SM3`（RFC 8998），国密签名 `0x0708 sm2sig_sm3`；PQC 签名 `0x0904–0x0906` ML-DSA-44/65/87、`0x0911–0x091C` SLH-DSA 系列；不识别未列出的私有编码。
- 会话 `pqc_support`/`sm_support` 为 ClientHello 与 ServerHello 两侧标志的或：客户端按 `supported_groups/cipher_suites/signature_algorithms` 判断，服务端按 `selected_cipher/key_exchange` 判断；`key_exchange` 取 ServerHello key_share 组名（未知编码格式 `0x%04x`）。
- 本阶段仅新增元数据展示，不改变既有 TLS 规则判定、TLS 解密、JA3/JA4 值或 25 个既有验收；新增第 26 个 Playwright 用例 `detect PQC and ShangMi TLS handshakes`；Vitest 25/98 保留；无鉴权。

## Review Focus

- **JA3S 与扩展解析**：ServerHello 无 key_share 时 JA3S 为 `771,4866,43-16` 的 MD5；带 key_share（扩展 51）时扩展列表包含 51 且 `key_exchange` 正确；ClientHello supported_groups/signature_algorithms 解析并保持非 nil 数组；由 `TestParseTLSJA3SAndCryptoMetadata` 与既有解析测试覆盖。
- **PQC/国密识别边界**：经典算法不误报；PQC 组/签名/服务端 key_share 识别；国密套件/组/签名/选定套件识别；SM2+ML-KEM 混合组同时标记两者；未知组名回退 `0x%04x`；由 `TestParseTLSJA3SAndCryptoMetadata` 覆盖。
- **持久化与报告汇总**：JSON 数组列正确写入/读取；会话 JA3S/KeyExchange/PQC/SM 由两侧合并；`pqc_sessions/sm_sessions` 摘要计数正确；报告 Markdown 表格新增列与 `PQC`/`国密` 标记；由 `TestTLSReportJA3SAndCryptoFlags` 与 `TestReportMarkdown` 覆盖。
- **前端展示与端到端**：AppTLS 表新增 JA3S、密钥交换、算法特性标签列与 PQC/国密 KPI；`tls-crypto.pcap` 夹具同时包含 PQC 与国密两次握手；新增第 26 个验收校验两行、标签、JA3S 哈希、KPI 文案；由 `messages.test.ts`、Vitest 与 Playwright 覆盖。
- **既有行为回归**：迁移 013 升级旧库可用；无新字段的旧消息默认 `[]`/空串；既有 JA3/JA4/TLS 解密/HTTP2/安全测试与 25 个旧验收不回归。

---

### Task 1: TLS JA3S、密钥交换与 PQC/国密后端（Go）

**Files:**
- Create: `internal/app/tls_algo.go`
- Modify: `internal/app/tls.go`
- Modify: `internal/app/tls_test.go`
- Modify: `internal/model/app_tls.go`
- Create: `internal/store/migrations/013_tls_ja3s_pqc.sql`
- Modify: `internal/store/facts.go`
- Modify: `internal/store/tls.go`
- Modify: `internal/store/tls_test.go`
- Modify: `internal/store/store_test.go`
- Modify: `internal/report/report.go`
- Modify: `internal/report/report_test.go`

**Interfaces:**
- Consumes: 既有 `parsedHello` 扩展解析、`TLSCryptoFlags` 输入 `model.TLSMessage`、`InsertBatch` TLS 消息落库、`TLSReport` 会话组装与 `report.applicationBlock`。
- Produces: `app.TLSGroupName(code uint16) string`、`app.TLSCryptoFlags(msg model.TLSMessage) (pqc, sm bool)`；`model.TLSMessage` 增加 `JA3S/SupportedGroups/SignatureAlgorithms/KeyExchange`；`model.TLSSession` 增加 `JA3S/KeyExchange/PQCSupport/SMSupport`；`model.TLSSummary` 增加 `PQCSessions/SMSessions`；迁移 013 四列；报告 TLS 表 10 列。

- [ ] **Step 1: 编写失败测试**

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

func TestJA4IgnoresGREASEOnlySignatureAlgorithms(t *testing.T) {
	h := &parsedHello{
		legacyVersion: 0x0303,
		version:       0x0303,
		extensions:    []tlsExtension{{typ: 13, data: []byte{2, 0x0a, 0x0a}}},
		sigAlgs:       []uint16{0x0a0a},
	}
	const want = "t12i000100_e3b0c44298fc_06540eb5c95f"
	if got := ja4(h); got != want {
		t.Errorf("JA4 with GREASE-only sigalgs = %q, want %q", got, want)
	}
}

func TestParseCertificatesRobustness(t *testing.T) {
	der, _ := testCertificate(t)
	sum := sha256.Sum256(der)
	wantSHA := hex.EncodeToString(sum[:])

	body := certificateHandshakeBody(nil, []byte{0xde, 0xad, 0xbe, 0xef}, der)
	_, certs := ParseTLS(tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeCert, body)))
	if len(certs) != 1 || certs[0].SHA256 != wantSHA {
		t.Fatalf("certificates after zero/invalid entries = %+v, want single %s", certs, wantSHA)
	}

	repeated := make([][]byte, 33)
	for i := range repeated {
		repeated[i] = der
	}
	_, certs = ParseTLS(tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeCert, certificateHandshakeBody(repeated...))))
	if len(certs) != 32 {
		t.Errorf("repeated certificates = %d, want 32", len(certs))
	}

	zeroPrefixed := make([][]byte, 0, 33)
	for i := 0; i < 32; i++ {
		zeroPrefixed = append(zeroPrefixed, nil)
	}
	zeroPrefixed = append(zeroPrefixed, der)
	_, certs = ParseTLS(tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeCert, certificateHandshakeBody(zeroPrefixed...))))
	if len(certs) != 1 || certs[0].SHA256 != wantSHA {
		t.Errorf("certificate after 32 zero-length entries = %+v, want single %s", certs, wantSHA)
	}
}

func TestParseTLSJA3SAndCryptoMetadata(t *testing.T) {
	clientMsg, _ := ParseTLS(tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeHello, testClientHelloBody())))
	if clientMsg == nil {
		t.Fatal("ClientHello not parsed")
	}
	if want := []uint16{0x001d, 0x0017, 0x2a2a}; !reflect.DeepEqual(clientMsg.SupportedGroups, want) {
		t.Errorf("SupportedGroups = %v, want %v", clientMsg.SupportedGroups, want)
	}
	if want := []uint16{0x0403, 0x0804}; !reflect.DeepEqual(clientMsg.SignatureAlgorithms, want) {
		t.Errorf("SignatureAlgorithms = %v, want %v", clientMsg.SignatureAlgorithms, want)
	}
	plainServer, _ := ParseTLS(tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeServer, testServerHelloBody())))
	if plainServer == nil || plainServer.JA3S != "5bd19e3cf824f32070b4f1e664826f7f" || plainServer.KeyExchange != "" {
		t.Errorf("plain ServerHello JA3S = %+v", plainServer)
	}

	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = appendU16(body, 0x1302)
	body = append(body, 0x00)
	keyShare := appendU16(nil, 0x11ec)
	keyShare = appendU16(keyShare, 2)
	keyShare = append(keyShare, 1, 2)
	exts := tlsExt(43, []byte{0x03, 0x04})
	exts = append(exts, tlsExt(16, []byte{0, 3, 2, 'h', '2'})...)
	exts = append(exts, tlsExt(51, keyShare)...)
	body = appendU16(body, uint16(len(exts)))
	body = append(body, exts...)
	pqcServer, _ := ParseTLS(tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeServer, body)))
	if pqcServer == nil || pqcServer.JA3S != "79ef0059b73c5a00859414ff4a314461" || pqcServer.KeyExchange != "X25519MLKEM768" {
		t.Errorf("PQC ServerHello = %+v (JA3S %q keyExchange %q)", pqcServer, pqcServer.JA3S, pqcServer.KeyExchange)
	}

	for _, tc := range []struct {
		name    string
		msg     model.TLSMessage
		wantPQC bool
		wantSM  bool
	}{
		{name: "classic", msg: model.TLSMessage{CipherSuites: []uint16{0x1301}, SupportedGroups: []uint16{0x001d}, SignatureAlgorithms: []uint16{0x0403}}},
		{name: "pqc group", msg: model.TLSMessage{SupportedGroups: []uint16{0x11ec}}, wantPQC: true},
		{name: "pqc signature", msg: model.TLSMessage{SignatureAlgorithms: []uint16{0x0904}}, wantPQC: true},
		{name: "slh dsa", msg: model.TLSMessage{SignatureAlgorithms: []uint16{0x091c}}, wantPQC: true},
		{name: "sm cipher", msg: model.TLSMessage{CipherSuites: []uint16{0x00c6}}, wantSM: true},
		{name: "sm group", msg: model.TLSMessage{SupportedGroups: []uint16{0x0029}}, wantSM: true},
		{name: "sm signature", msg: model.TLSMessage{SignatureAlgorithms: []uint16{0x0708}}, wantSM: true},
		{name: "selected sm cipher", msg: model.TLSMessage{SelectedCipher: "0x00c7"}, wantSM: true},
		{name: "key exchange pqc", msg: model.TLSMessage{KeyExchange: "SecP384r1MLKEM1024"}, wantPQC: true},
		{name: "key exchange sm", msg: model.TLSMessage{KeyExchange: "curveSM2"}, wantSM: true},
		{name: "hybrid sm pqc", msg: model.TLSMessage{KeyExchange: "curveSM2MLKEM768"}, wantPQC: true, wantSM: true},
	} {
		pqc, sm := TLSCryptoFlags(tc.msg)
		if pqc != tc.wantPQC || sm != tc.wantSM {
			t.Errorf("%s flags = pqc %v sm %v, want %v/%v", tc.name, pqc, sm, tc.wantPQC, tc.wantSM)
		}
	}
	if TLSGroupName(0x11ec) != "X25519MLKEM768" || TLSGroupName(0x0029) != "curveSM2" || TLSGroupName(0xffff) != "0xffff" {
		t.Errorf("TLSGroupName = %q %q %q", TLSGroupName(0x11ec), TLSGroupName(0x0029), TLSGroupName(0xffff))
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

func TestTLSReportJA3SAndCryptoFlags(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "tls-crypto")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(offset time.Duration) int64 { return ts.Add(offset).UnixNano() }
	port := func(p uint16) *uint16 { return &p }
	msgs := []model.TLSMessage{
		{Seq: 1, TSNs: at(0), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(40000), DstPort: port(443), IsClient: true,
			SNI: "pqc.example", Version: "TLS 1.3", CipherSuites: []uint16{0x1301},
			SupportedGroups: []uint16{0x11ec, 0x001d}, SignatureAlgorithms: []uint16{0x0904, 0x0403}, JA3: "ja3-pqc"},
		{Seq: 2, TSNs: at(time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.1", SrcPort: port(443), DstPort: port(40000),
			Version: "TLS 1.3", SelectedCipher: "0x1302", JA3S: "ja3s-pqc", KeyExchange: "X25519MLKEM768"},
		{Seq: 3, TSNs: at(2 * time.Second), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(40001), DstPort: port(443), IsClient: true,
			SNI: "sm.example", Version: "TLS 1.3", CipherSuites: []uint16{0x00c6},
			SupportedGroups: []uint16{0x0029}, SignatureAlgorithms: []uint16{0x0708}, JA3: "ja3-sm"},
		{Seq: 4, TSNs: at(3 * time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.1", SrcPort: port(443), DstPort: port(40001),
			Version: "TLS 1.3", SelectedCipher: "0x00c6", JA3S: "ja3s-sm", KeyExchange: "curveSM2"},
		{Seq: 5, TSNs: at(4 * time.Second), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(40002), DstPort: port(443), IsClient: true,
			SNI: "classic.example", Version: "TLS 1.2", CipherSuites: []uint16{0xc02f},
			SupportedGroups: []uint16{0x001d}, SignatureAlgorithms: []uint16{0x0403}, JA3: "ja3-classic"},
		{Seq: 6, TSNs: at(5 * time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.1", SrcPort: port(443), DstPort: port(40002),
			Version: "TLS 1.2", SelectedCipher: "0xc02f", JA3S: "ja3s-classic"},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{TLSMessages: msgs}); err != nil {
		t.Fatal(err)
	}
	report, err := s.TLSReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 3 || report.Summary.PQCSessions != 1 || report.Summary.SMSessions != 1 {
		t.Fatalf("TLS report = total %d summary %+v", report.Total, report.Summary)
	}
	pqc := report.Items[0]
	if pqc.SNI != "pqc.example" || pqc.JA3S != "ja3s-pqc" || pqc.KeyExchange != "X25519MLKEM768" || !pqc.PQCSupport || pqc.SMSupport {
		t.Errorf("pqc session = %+v", pqc)
	}
	sm := report.Items[1]
	if sm.SNI != "sm.example" || sm.JA3S != "ja3s-sm" || sm.KeyExchange != "curveSM2" || sm.PQCSupport || !sm.SMSupport {
		t.Errorf("sm session = %+v", sm)
	}
	classic := report.Items[2]
	if classic.SNI != "classic.example" || classic.JA3S != "ja3s-classic" || classic.KeyExchange != "" || classic.PQCSupport || classic.SMSupport {
		t.Errorf("classic session = %+v", classic)
	}
}
```

`internal/report/report_test.go`（完整文件）：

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

package report

import (
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func sampleReport() model.CaptureReport {
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	rtt := 5.25
	return model.CaptureReport{
		GeneratedAt: model.NewNanoTime(ts),
		Capture: model.Capture{
			ID: 7, Name: "evil|name\n#", Filename: "evil.pcap", Format: "pcap", LinkTypeName: "Ethernet",
			Status: model.StatusCompleted, PacketCount: 20, TotalBytes: 4096, DurationS: 12.5,
			FirstTS: ptrNT(ts), LastTS: ptrNT(ts.Add(12500 * time.Millisecond)), SHA256: "abc123",
		},
		Protocols: []model.ProtocolStat{{Name: "TCP", Packets: 10, Bytes: 3000}},
		Layers:    []model.LayerStat{{Parent: "eth", Layer: "ipv4", Packets: 20, Bytes: 4096}},
		Conversations: []model.ConversationStat{
			{A: "10.0.0.1:80", B: "10.0.0.2:40000", Transport: "TCP", Packets: 10, Bytes: 2000},
		},
		Endpoints: model.EndpointStats{Total: 1, Items: []model.EndpointStat{
			{IP: "10.0.0.1", Packets: 10, Bytes: 2000, PacketsTx: 4, PacketsRx: 6},
		}},
		Hosts: model.HostStats{Total: 1, Items: []model.HostStat{
			{IP: "10.0.0.1", Hostname: "alice", OSGuess: "Linux", Packets: 10, Bytes: 2000, MACs: []model.HostMAC{{MAC: "aa:bb:cc:dd:ee:ff"}}},
		}},
		Flows: model.FlowReport{Total: 1, Items: []model.Flow{
			{Transport: "TCP", AIP: "10.0.0.1", APort: 80, BIP: "10.0.0.2", BPort: 40000, Service: "http",
				State: "ESTABLISHED", Packets: 10, Bytes: 2000, Retrans: 1, RTTMS: &rtt},
		}},
		DNS: model.DNSReport{Total: 1, Summary: model.DNSSummary{Queries: 1, Responses: 1, Matched: 1},
			Items: []model.DNSTransaction{{QuerySeq: 1, ClientIP: "10.0.0.1", ServerIP: "8.8.8.8", QName: "example.com",
				QType: "A", RCode: "NOERROR", Answers: []string{"93.184.216.34"}, LatencyMS: 1.5}}},
		HTTP: model.HTTPReport{Total: 1, Summary: model.HTTPSummary{Requests: 1, Responses: 1, Matched: 1},
			Items: []model.HTTPTransaction{{RequestSeq: 2, Method: "GET", URI: "/", Host: "example.com",
				StatusCode: 200, ClientIP: "10.0.0.1", ServerIP: "10.0.0.2", DurationMS: 3.25}}},
		TLS: model.TLSReport{Total: 1, Summary: model.TLSSummary{ClientHellos: 1, ServerHellos: 1, Matched: 1},
			Items: []model.TLSSession{{SNI: "example.com", Version: "TLS 1.2", Cipher: "0x1301", ALPN: "h2",
				ClientIP: "10.0.0.1", ServerIP: "10.0.0.2", JA3: "ja3-hash", JA3S: "ja3s-hash", KeyExchange: "X25519MLKEM768", PQCSupport: true}}},
		Certificates: model.CertificateReport{Total: 1, SelfSigned: 1, Items: []model.Certificate{
			{SubjectCN: "example.com", IssuerCN: "example.com", Serial: "01", NotBefore: model.NewNanoTime(ts),
				NotAfter: model.NewNanoTime(ts.Add(24 * time.Hour)), SelfSigned: true, SHA256: "cert-sha"},
		}},
		Credentials: model.CredentialReport{Total: 1, WithPassword: 1, Items: []model.CredentialInfo{
			{Seq: 3, Source: "http_basic", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40000),
				DstPort: port(80), Username: "alice", Password: "secret", Detail: "Authorization: Basic"},
		}},
		Files: model.FileReport{Total: 1, TotalBytes: 123, Items: []model.FileInfo{
			{Seq: 4, Source: "http", Filename: "payload.exe", ContentType: "application/octet-stream", Size: 123, SHA256: "file-sha"},
		}},
		Security: model.SecurityReport{
			Total: 1,
			Summary: model.SecuritySummary{Total: 1, Critical: 1, Assets: 1, IoCs: 1, Suppressed: 1,
				KillChain: map[string]int64{"reconnaissance": 1}},
			Items: []model.Alert{{
				ID: "arp_spoof-x", RuleID: "arp_spoof", Title: "ARP 欺骗|标题\n<script>alert(1)</script>",
				Severity: "critical", Category: "credential", Technique: "T1557", TechniqueName: "Adversary-in-the-Middle",
				Tactic: "Credential Access", KillChain: "credential-access", Status: model.TriageConfirmed,
				EvidenceSeq: 11, Count: 2, Filter: "arp", Note: "ok",
				Entities: []model.SecurityEntity{{Kind: "ip", Value: "10.0.0.1"}, {Kind: "mac", Value: "aa:aa:aa:aa:aa:01"}},
			}},
			Assets: []model.AssetRisk{{Asset: "10.0.0.1", Kind: "ip", Score: 100, Level: "critical", Alerts: 1, Confidence: 95}},
			IoCs:   []model.IoC{{Value: "10.0.0.1", Kind: "ip", Score: 100, Level: "critical", Alerts: 1, Confidence: 95, Techniques: []string{"T1557"}}},
		},
		Cases:        []model.Case{{ID: 1, Title: "Incident", Note: "check", AlertIDs: []string{"arp_spoof-x"}}},
		Suppressions: []model.Suppression{{ID: 1, RuleID: "port_scan", Value: "", Note: "noise"}},
	}
}

func ptrNT(t time.Time) *model.NanoTime {
	n := model.NewNanoTime(t)
	return &n
}

func TestReportJSONRoundTrip(t *testing.T) {
	r := sampleReport()
	data, err := JSON(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(data), "\n") || !strings.Contains(string(data), "\"confidence\": 95") {
		t.Errorf("JSON output = %s", data)
	}
	var got model.CaptureReport
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Capture.ID != 7 || got.Capture.Name != r.Capture.Name || got.Security.Total != 1 ||
		len(got.Security.Items) != 1 || got.Security.Items[0].RuleID != "arp_spoof" ||
		len(got.Security.Assets) != 1 || got.Security.Assets[0].Confidence != 95 ||
		got.DNS.Items[0].QName != "example.com" || got.Credentials.Items[0].Username != "alice" ||
		len(got.Cases) != 1 || got.Cases[0].Title != "Incident" {
		t.Errorf("round trip = %+v", got)
	}
	empty, err := JSON(model.CaptureReport{})
	if err != nil || !strings.Contains(string(empty), "\"capture\"") {
		t.Errorf("empty JSON = %s, %v", empty, err)
	}
}

func TestReportMarkdown(t *testing.T) {
	out := Markdown(sampleReport())
	for _, want := range []string{
		"# 流量分析报告：evil\\|name #", "## 基本信息", "## 安全态势", "### 告警", "### 资产风险", "### IoC 指标",
		"## 流量概览", "### 协议分布", "### 主机", "### 流", "## 应用层", "### DNS 事务", "### 明文凭据",
		"| example.com | TLS 1.2 | 0x1301 | h2 | 10.0.0.1 | 10.0.0.2 | ja3-hash | ja3s-hash | X25519MLKEM768 | PQC |",
		"## 案件与抑制规则", "告警总数 1（严重 1 / 高危 0 / 中危 0 / 低危 0 / 信息 0）；已抑制 1；资产 1；IoC 1",
		"| 严重 | arp_spoof | ARP 欺骗\\|标题 <script>alert(1)</script> | 已确认 | credential | T1557 Adversary-in-the-Middle | 11 | ip:10.0.0.1; mac:aa:aa:aa:aa:aa:01 | arp |",
		"| 10.0.0.1 | IP | 100 | critical | 95% | 1 |  |",
		"HTTP 事务 1（请求 1 / 响应 1 / 匹配 1 / 4xx 0 / 5xx 0）",
		"| 4 | payload.exe | http | application/octet-stream | 123 | file-sha |",
		"| 1 | Incident | 1 | check |",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Markdown missing %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "ARP 欺骗|标题\n") {
		t.Errorf("Markdown table leaked raw newline/pipe:\n%s", out)
	}
	empty := Markdown(model.CaptureReport{Capture: model.Capture{Name: "empty"}})
	if !strings.Contains(empty, "_无记录_") || !strings.Contains(empty, "告警总数 0") {
		t.Errorf("empty Markdown = %s", empty)
	}
}

func TestReportMarkdownEscapesBackslashBeforePipe(t *testing.T) {
	r := model.CaptureReport{
		Capture: model.Capture{ID: 1, Name: `cap\|name`},
		Security: model.SecurityReport{
			Items: []model.Alert{{RuleID: "r1", Title: `alert\|title`, Severity: "low"}},
		},
	}
	out := Markdown(r)
	if !strings.Contains(out, `| 名称 | cap\\\|name |`) {
		t.Errorf("Markdown metadata row did not escape backslash before pipe:\n%s", out)
	}
	if !strings.Contains(out, `| 低危 | r1 | alert\\\|title |`) {
		t.Errorf("Markdown alert row did not escape backslash before pipe:\n%s", out)
	}
}

func TestReportHTML(t *testing.T) {
	out := HTML(sampleReport())
	for _, want := range []string{
		"<!DOCTYPE html>", "<html lang=\"zh-CN\">", "<h1>流量分析报告：evil|name",
		"<h2>安全态势</h2>", "<h3>告警</h3>", "<td>严重</td>", "<td>arp_spoof</td>",
		"95%", "<td>10.0.0.1</td>", "<p>HTTP 事务 1（请求 1 / 响应 1 / 匹配 1 / 4xx 0 / 5xx 0）</p>",
		"<td>payload.exe</td>", "<td>Incident</td>",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
	if strings.Contains(out, "<script>alert(1)</script>") || !strings.Contains(out, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Errorf("HTML did not escape alert title:\n%s", out)
	}
	if !strings.Contains(out, "<title>流量分析报告 - evil|name #</title>") {
		t.Errorf("HTML title not normalized properly:\n%s", out)
	}
	empty := HTML(model.CaptureReport{})
	if !strings.Contains(empty, "<h3>告警</h3>") || !strings.Contains(empty, "<p class=\"empty\">无记录</p>") {
		t.Errorf("empty HTML table not rendered as empty: %s", empty)
	}
}

func TestReportFindingsCSV(t *testing.T) {
	out := FindingsCSV(sampleReport())
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("CSV rows = %d (%v), want header + alert", len(rows), rows)
	}
	if got := strings.Join(rows[0], ","); got != strings.Join(findingsCSVHeader, ",") {
		t.Errorf("CSV header = %v", rows[0])
	}
	row := rows[1]
	if len(row) != len(findingsCSVHeader) {
		t.Fatalf("CSV row columns = %d, want %d", len(row), len(findingsCSVHeader))
	}
	if row[0] != "critical" || row[1] != "arp_spoof" || row[3] != "confirmed" ||
		row[9] != "11" || row[10] != "2" || row[11] != "arp" ||
		row[12] != "ip:10.0.0.1; mac:aa:aa:aa:aa:aa:01" || row[15] != "ok" {
		t.Errorf("CSV alert row = %v", row)
	}
	empty := FindingsCSV(model.CaptureReport{})
	emptyRows, err := csv.NewReader(strings.NewReader(empty)).ReadAll()
	if err != nil || len(emptyRows) != 1 {
		t.Errorf("empty CSV rows = %v, %v; want header only", emptyRows, err)
	}
}

func TestReportFindingsCSVFormulaGuard(t *testing.T) {
	r := sampleReport()
	alert := &r.Security.Items[0]
	alert.Title = "=SUM(A1:A2)"
	alert.Note = "+cmd|' /C calc'!A0"
	alert.Description = "-1+1"
	alert.Remediation = "@SUM(1,2)"
	out := FindingsCSV(r)
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("CSV rows = %d, want header + alert", len(rows))
	}
	if strings.Join(rows[0], ",") != strings.Join(findingsCSVHeader, ",") {
		t.Errorf("CSV header changed = %v", rows[0])
	}
	row := rows[1]
	if !strings.HasPrefix(row[2], "'=") || row[2] != "'=SUM(A1:A2)" {
		t.Errorf("CSV title not formula-guarded = %q", row[2])
	}
	if !strings.HasPrefix(row[15], "'+") {
		t.Errorf("CSV note not formula-guarded = %q", row[15])
	}
	if !strings.HasPrefix(row[13], "'-") {
		t.Errorf("CSV description not formula-guarded = %q", row[13])
	}
	if !strings.HasPrefix(row[14], "'@") {
		t.Errorf("CSV remediation not formula-guarded = %q", row[14])
	}
	if row[0] != "critical" || row[1] != "arp_spoof" || row[11] != "arp" {
		t.Errorf("CSV non-formula cells changed = %v", row)
	}
}

func TestReportIoCs(t *testing.T) {
	out := IoCs(sampleReport())
	for _, want := range []string{
		"# IoC list for capture 7: evil|name #",
		"# kind\tvalue\tlevel\tscore\tconfidence\ttechniques",
		"ip\t10.0.0.1\tcritical\t100\t95\tT1557",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("IoC text missing %q\n%s", want, out)
		}
	}
	if strings.Count(out, "\n") != 3 {
		t.Errorf("IoC text line count = %d, want 3:\n%s", strings.Count(out, "\n"), out)
	}
	empty := IoCs(model.CaptureReport{Capture: model.Capture{ID: 1, Name: "x"}})
	if strings.Count(empty, "\n") != 2 {
		t.Errorf("empty IoC text = %q", empty)
	}
}

func TestReportIoCsOneLineFolding(t *testing.T) {
	r := model.CaptureReport{
		Capture: model.Capture{ID: 9, Name: "cap\tname\nline"},
		Security: model.SecurityReport{IoCs: []model.IoC{{
			Kind: "domain\tx", Value: "evil.com\nnext", Level: "high\r\nx",
			Score: 10, Confidence: 20, Techniques: []string{"T1\tT2", "T3"},
		}}},
	}
	out := IoCs(r)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("IoC lines = %d, want 3:\n%q", len(lines), out)
	}
	if lines[0] != "# IoC list for capture 9: cap name line" {
		t.Errorf("IoC header = %q", lines[0])
	}
	if lines[1] != "# kind\tvalue\tlevel\tscore\tconfidence\ttechniques" {
		t.Errorf("IoC column header = %q", lines[1])
	}
	fields := strings.Split(lines[2], "\t")
	if len(fields) != 6 {
		t.Fatalf("IoC row fields = %d (%q), want 6", len(fields), lines[2])
	}
	want := []string{"domain x", "evil.com next", "high x", "10", "20", "T1 T2,T3"}
	for i, f := range fields {
		if strings.ContainsAny(f, "\t\n\r") {
			t.Errorf("IoC field %d contains raw whitespace: %q", i, f)
		}
		if f != want[i] {
			t.Errorf("IoC field %d = %q, want %q", i, f, want[i])
		}
	}
}

func TestIoCAndAssetsCSV(t *testing.T) {
	r := sampleReport()
	iocRows, err := csv.NewReader(strings.NewReader(IoCCSV(r))).ReadAll()
	if err != nil {
		t.Fatalf("parse IoC csv: %v", err)
	}
	if len(iocRows) != 2 || strings.Join(iocRows[0], ",") != "value,kind,level,score,confidence,alerts,techniques" {
		t.Fatalf("IoC csv rows = %v", iocRows)
	}
	if strings.Join(iocRows[1], ",") != "10.0.0.1,ip,critical,100,95,1,T1557" {
		t.Errorf("IoC row = %v", iocRows[1])
	}
	assetRows, err := csv.NewReader(strings.NewReader(AssetsCSV(r))).ReadAll()
	if err != nil {
		t.Fatalf("parse assets csv: %v", err)
	}
	if len(assetRows) != 2 || strings.Join(assetRows[0], ",") !=
		"ip,hostname,os_guess,country,country_code,asn,org,internal,packets,bytes,risk_score,risk_level,risk_confidence,risk_alerts,risk_techniques,macs" {
		t.Fatalf("assets csv rows = %v", assetRows)
	}
	if strings.Join(assetRows[1], ",") != "10.0.0.1,alice,Linux,,,,,false,10,2000,100,critical,95,1,,aa:bb:cc:dd:ee:ff" {
		t.Errorf("asset row = %v", assetRows[1])
	}
	guarded := model.CaptureReport{Security: model.SecurityReport{IoCs: []model.IoC{{Value: "=cmd", Kind: "+kind", Level: "-level"}}}}
	if got := IoCCSV(guarded); !strings.Contains(got, "'=cmd,'+kind,'-level") {
		t.Errorf("IoC csv formula guard = %q", got)
	}
	empty := model.CaptureReport{}
	if lines := strings.Split(strings.TrimRight(IoCCSV(empty), "\n"), "\n"); len(lines) != 1 {
		t.Errorf("empty IoC csv lines = %v", lines)
	}
	if lines := strings.Split(strings.TrimRight(AssetsCSV(empty), "\n"), "\n"); len(lines) != 1 {
		t.Errorf("empty assets csv lines = %v", lines)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/app/ -run TestParseTLSJA3SAndCryptoMetadata && go test ./internal/store/ -run TestTLSReportJA3SAndCryptoFlags && go test ./internal/report/ -run TestReportMarkdown`

Expected: FAIL（缺少 `TLSCryptoFlags`/`TLSGroupName`、新模型字段、迁移列与报告列）。

- [ ] **Step 3: 编写实现**

`internal/app/tls_algo.go`（完整文件）：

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
	"fmt"
	"strconv"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
)

var tlsGroupNames = map[uint16]string{
	0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001d: "X25519", 0x001e: "X448",
	0x0029: "curveSM2",
	0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
	0x11e9: "SecP256r1MLKEM512", 0x11ea: "MLKEM512X25519", 0x11eb: "SecP256r1MLKEM768",
	0x11ec: "X25519MLKEM768", 0x11ed: "SecP384r1MLKEM1024", 0x11ee: "curveSM2MLKEM768",
	0x11ef: "MLKEM1024X448", 0x6399: "X25519Kyber768Draft00", 0x639a: "SecP256r1Kyber768Draft00",
}

var tlsSMCipherNames = map[uint16]string{
	0x00c6: "TLS_SM4_GCM_SM3",
	0x00c7: "TLS_SM4_CCM_SM3",
}

var tlsPQCSignatureNames = map[uint16]string{
	0x0904: "ML-DSA-44",
	0x0905: "ML-DSA-65",
	0x0906: "ML-DSA-87",
	0x0911: "SLH-DSA-SHA2-128s",
	0x0912: "SLH-DSA-SHA2-128f",
	0x0913: "SLH-DSA-SHA2-192s",
	0x0914: "SLH-DSA-SHA2-192f",
	0x0915: "SLH-DSA-SHA2-256s",
	0x0916: "SLH-DSA-SHA2-256f",
	0x0917: "SLH-DSA-SHAKE-128s",
	0x0918: "SLH-DSA-SHAKE-128f",
	0x0919: "SLH-DSA-SHAKE-192s",
	0x091a: "SLH-DSA-SHAKE-192f",
	0x091b: "SLH-DSA-SHAKE-256s",
	0x091c: "SLH-DSA-SHAKE-256f",
}

var tlsSMSignatureNames = map[uint16]string{
	0x0708: "sm2sig_sm3",
}

// TLSGroupName returns the IANA name of a TLS supported group or its hexadecimal code.
func TLSGroupName(code uint16) string {
	if name, ok := tlsGroupNames[code]; ok {
		return name
	}
	return fmt.Sprintf("0x%04x", code)
}

func isPQCGroupCode(code uint16) bool {
	switch code {
	case 0x0200, 0x0201, 0x0202, 0x11e9, 0x11ea, 0x11eb, 0x11ec, 0x11ed, 0x11ee, 0x11ef, 0x6399, 0x639a:
		return true
	}
	return false
}

func isSMGroupCode(code uint16) bool {
	return code == 0x0029 || code == 0x11ee
}

func isSMCipherCode(code uint16) bool {
	_, ok := tlsSMCipherNames[code]
	return ok
}

func isSMSignatureCode(code uint16) bool {
	_, ok := tlsSMSignatureNames[code]
	return ok
}

func isPQCSignatureCode(code uint16) bool {
	_, ok := tlsPQCSignatureNames[code]
	return ok
}

func isPQCGroupName(name string) bool {
	switch name {
	case "MLKEM512", "MLKEM768", "MLKEM1024", "SecP256r1MLKEM512", "MLKEM512X25519", "SecP256r1MLKEM768",
		"X25519MLKEM768", "SecP384r1MLKEM1024", "curveSM2MLKEM768", "MLKEM1024X448",
		"X25519Kyber768Draft00", "SecP256r1Kyber768Draft00":
		return true
	}
	return false
}

func isSMGroupName(name string) bool {
	return name == "curveSM2" || name == "curveSM2MLKEM768"
}

func parseTLSHexCode(raw string) (uint16, bool) {
	s := strings.TrimSpace(raw)
	if len(s) < 3 || !strings.HasPrefix(strings.ToLower(s), "0x") || len(s) > 6 {
		return 0, false
	}
	v, err := strconv.ParseUint(s[2:], 16, 16)
	if err != nil {
		return 0, false
	}
	return uint16(v), true
}

// TLSCryptoFlags reports whether a TLS message advertises or selects PQC (ML-KEM/ML-DSA/SLH-DSA)
// or Chinese cryptographic (SM2/SM3/SM4) algorithms.
func TLSCryptoFlags(msg model.TLSMessage) (pqc, sm bool) {
	for _, g := range msg.SupportedGroups {
		if isPQCGroupCode(g) {
			pqc = true
		}
		if isSMGroupCode(g) {
			sm = true
		}
	}
	for _, c := range msg.CipherSuites {
		if isSMCipherCode(c) {
			sm = true
		}
	}
	for _, s := range msg.SignatureAlgorithms {
		if isPQCSignatureCode(s) {
			pqc = true
		}
		if isSMSignatureCode(s) {
			sm = true
		}
	}
	if code, ok := parseTLSHexCode(msg.SelectedCipher); ok && isSMCipherCode(code) {
		sm = true
	}
	if isPQCGroupName(msg.KeyExchange) {
		pqc = true
	}
	if isSMGroupName(msg.KeyExchange) {
		sm = true
	}
	return pqc, sm
}
```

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
	legacyVersion  uint16
	version        uint16
	hasVersion     bool
	SNI            string
	ALPN           string
	ciphers        []uint16
	extensions     []tlsExtension
	groups         []uint16
	pointFormats   []uint8
	sigAlgs        []uint16
	keyExchange    uint16
	hasKeyExchange bool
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
		case 51:
			if !client && len(body) >= 2 {
				h.keyExchange = uint16(body[0])<<8 | uint16(body[1])
				h.hasKeyExchange = true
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
		IsClient:            true,
		SNI:                 h.SNI,
		Version:             tlsVersionName(h.version),
		CipherSuites:        append([]uint16(nil), h.ciphers...),
		ALPN:                h.ALPN,
		SupportedGroups:     append([]uint16(nil), h.groups...),
		SignatureAlgorithms: append([]uint16(nil), h.sigAlgs...),
	}
	if msg.CipherSuites == nil {
		msg.CipherSuites = []uint16{}
	}
	if msg.SupportedGroups == nil {
		msg.SupportedGroups = []uint16{}
	}
	if msg.SignatureAlgorithms == nil {
		msg.SignatureAlgorithms = []uint16{}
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
	keyExchange := ""
	if h.hasKeyExchange {
		keyExchange = TLSGroupName(h.keyExchange)
	}
	return &model.TLSMessage{
		IsClient:            false,
		Version:             tlsVersionName(h.version),
		SelectedCipher:      selected,
		ALPN:                h.ALPN,
		CipherSuites:        []uint16{},
		SupportedGroups:     []uint16{},
		SignatureAlgorithms: []uint16{},
		JA3S:                ja3s(h),
		KeyExchange:         keyExchange,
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

func ja3s(h *parsedHello) string {
	if len(h.ciphers) == 0 {
		return ""
	}
	exts := make([]string, 0, len(h.extensions))
	for _, e := range h.extensions {
		if !isGREASE(e.typ) {
			exts = append(exts, fmt.Sprintf("%d", e.typ))
		}
	}
	text := fmt.Sprintf("%d,%d,%s", h.legacyVersion, h.ciphers[0], strings.Join(exts, "-"))
	sum := md5.Sum([]byte(text))
	return hex.EncodeToString(sum[:])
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
	if hasSigAlgs {
		algs := make([]uint16, 0, len(h.sigAlgs))
		for _, a := range h.sigAlgs {
			if !isGREASE(a) {
				algs = append(algs, a)
			}
		}
		if len(algs) > 0 {
			sort.Slice(algs, func(i, j int) bool { return algs[i] < algs[j] })
			algHex := make([]string, 0, len(algs))
			for _, a := range algs {
				algHex = append(algHex, fmt.Sprintf("%04x", a))
			}
			extPart += "_" + strings.Join(algHex, ",")
		}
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
		if !ok {
			break
		}
		if n == 0 {
			continue
		}
		if n > lr.remaining() {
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
	Seq                 int64    `json:"seq"`
	TSNs                int64    `json:"ts_ns"`
	SrcIP               string   `json:"src_ip"`
	DstIP               string   `json:"dst_ip"`
	SrcPort             *uint16  `json:"src_port"`
	DstPort             *uint16  `json:"dst_port"`
	IsClient            bool     `json:"is_client"`
	SNI                 string   `json:"sni"`
	Version             string   `json:"version"`
	CipherSuites        []uint16 `json:"cipher_suites"`
	SelectedCipher      string   `json:"selected_cipher"`
	ALPN                string   `json:"alpn"`
	JA3                 string   `json:"ja3"`
	JA4                 string   `json:"ja4"`
	JA3S                string   `json:"ja3s"`
	SupportedGroups     []uint16 `json:"supported_groups"`
	SignatureAlgorithms []uint16 `json:"signature_algorithms"`
	KeyExchange         string   `json:"key_exchange"`
}

// TLSSession pairs a ClientHello with the matching ServerHello on one TCP connection.
type TLSSession struct {
	ClientIP    string    `json:"client_ip"`
	ClientPort  *uint16   `json:"client_port"`
	ServerIP    string    `json:"server_ip"`
	ServerPort  *uint16   `json:"server_port"`
	SNI         string    `json:"sni"`
	Version     string    `json:"version"`
	Cipher      string    `json:"cipher"`
	ALPN        string    `json:"alpn"`
	JA3         string    `json:"ja3"`
	JA4         string    `json:"ja4"`
	JA3S        string    `json:"ja3s"`
	KeyExchange string    `json:"key_exchange"`
	PQCSupport  bool      `json:"pqc_support"`
	SMSupport   bool      `json:"sm_support"`
	ClientSeq   int64     `json:"client_seq"`
	ServerSeq   int64     `json:"server_seq"`
	ClientTS    *NanoTime `json:"client_ts"`
	ServerTS    *NanoTime `json:"server_ts"`
	Responded   bool      `json:"responded"`
}

type TLSSummary struct {
	ClientHellos int64 `json:"client_hellos"`
	ServerHellos int64 `json:"server_hellos"`
	Matched      int64 `json:"matched"`
	Incomplete   int64 `json:"incomplete"`
	Orphans      int64 `json:"orphans"`
	UniqueSNI    int64 `json:"unique_sni"`
	OldVersions  int64 `json:"old_versions"`
	PQCSessions  int64 `json:"pqc_sessions"`
	SMSessions   int64 `json:"sm_sessions"`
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

`internal/store/migrations/013_tls_ja3s_pqc.sql`（完整文件）：

```sql
ALTER TABLE capture_tls_messages ADD COLUMN ja3s TEXT NOT NULL DEFAULT '';
ALTER TABLE capture_tls_messages ADD COLUMN supported_groups TEXT NOT NULL DEFAULT '[]';
ALTER TABLE capture_tls_messages ADD COLUMN signature_algorithms TEXT NOT NULL DEFAULT '[]';
ALTER TABLE capture_tls_messages ADD COLUMN key_exchange TEXT NOT NULL DEFAULT '';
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

	"github.com/sre-zone/acapa/internal/intel"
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
				cipher_suites, selected_cipher, alpn, ja3, ja4, ja3s, supported_groups, signature_algorithms, key_exchange)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(capture_id, seq) DO UPDATE SET
				ts_ns = excluded.ts_ns, src_ip = excluded.src_ip, dst_ip = excluded.dst_ip,
				src_port = excluded.src_port, dst_port = excluded.dst_port, is_client = excluded.is_client,
				sni = excluded.sni, version = excluded.version, cipher_suites = excluded.cipher_suites,
				selected_cipher = excluded.selected_cipher, alpn = excluded.alpn, ja3 = excluded.ja3, ja4 = excluded.ja4,
				ja3s = excluded.ja3s, supported_groups = excluded.supported_groups,
				signature_algorithms = excluded.signature_algorithms, key_exchange = excluded.key_exchange`)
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
			groups := m.SupportedGroups
			if groups == nil {
				groups = []uint16{}
			}
			encodedGroups, err := json.Marshal(groups)
			if err != nil {
				return fmt.Errorf("encode supported groups of packet %d in capture %d: %w", m.Seq, captureID, err)
			}
			sigAlgs := m.SignatureAlgorithms
			if sigAlgs == nil {
				sigAlgs = []uint16{}
			}
			encodedSigAlgs, err := json.Marshal(sigAlgs)
			if err != nil {
				return fmt.Errorf("encode signature algorithms of packet %d in capture %d: %w", m.Seq, captureID, err)
			}
			if _, err := stmt.ExecContext(ctx, captureID, m.Seq, m.TSNs, m.SrcIP, m.DstIP, nullablePort(m.SrcPort), nullablePort(m.DstPort),
				boolInt(m.IsClient), m.SNI, m.Version, string(encoded), m.SelectedCipher, m.ALPN, m.JA3, m.JA4,
				m.JA3S, string(encodedGroups), string(encodedSigAlgs), m.KeyExchange); err != nil {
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
	geo, err := s.geoDB(ctx)
	if err != nil {
		return out, err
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
		if internal, label := intel.ClassifyIP(h.IP); internal {
			h.Internal = true
			h.Country = label
		}
		if info, ok := geo.Lookup(h.IP); ok {
			h.Country = info.Country
			h.CountryCode = info.CountryCode
			h.ASN = info.ASN
			h.Org = info.Org
		}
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

	"github.com/sre-zone/acapa/internal/app"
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
			cipher_suites, selected_cipher, alpn, ja3, ja4, ja3s, supported_groups, signature_algorithms, key_exchange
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
			msg                             model.TLSMessage
			srcPort, dstPort                sql.NullInt64
			isClient                        int
			cipherJSON, groupsJSON, sigJSON string
		)
		if err := rows.Scan(&msg.Seq, &msg.TSNs, &msg.SrcIP, &msg.DstIP, &srcPort, &dstPort, &isClient, &msg.SNI,
			&msg.Version, &cipherJSON, &msg.SelectedCipher, &msg.ALPN, &msg.JA3, &msg.JA4,
			&msg.JA3S, &groupsJSON, &sigJSON, &msg.KeyExchange); err != nil {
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
		if err := decodeTLSAlgorithmJSON(groupsJSON, &msg.SupportedGroups); err != nil {
			return out, fmt.Errorf("decode supported groups of packet %d in capture %d: %w", msg.Seq, captureID, err)
		}
		if err := decodeTLSAlgorithmJSON(sigJSON, &msg.SignatureAlgorithms); err != nil {
			return out, fmt.Errorf("decode signature algorithms of packet %d in capture %d: %w", msg.Seq, captureID, err)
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
		serverPQC, serverSM := app.TLSCryptoFlags(msg)
		if len(queue) == 0 {
			out.Summary.Orphans++
			sessions = append(sessions, model.TLSSession{
				ClientIP: msg.DstIP, ClientPort: msg.DstPort, ServerIP: msg.SrcIP, ServerPort: msg.SrcPort,
				Version: msg.Version, Cipher: msg.SelectedCipher, ALPN: msg.ALPN,
				JA3S: msg.JA3S, KeyExchange: msg.KeyExchange, PQCSupport: serverPQC, SMSupport: serverSM,
				ServerSeq: msg.Seq, ServerTS: nanoPtr(msg.TSNs),
			})
			continue
		}
		hello := queue[0]
		pending[key] = queue[1:]
		clientPQC, clientSM := app.TLSCryptoFlags(hello)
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
			JA3: hello.JA3, JA4: hello.JA4, JA3S: msg.JA3S, KeyExchange: msg.KeyExchange,
			PQCSupport: clientPQC || serverPQC, SMSupport: clientSM || serverSM,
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
			pqc, sm := app.TLSCryptoFlags(hello)
			sessions = append(sessions, model.TLSSession{
				ClientIP: hello.SrcIP, ClientPort: hello.SrcPort, ServerIP: hello.DstIP, ServerPort: hello.DstPort,
				SNI: hello.SNI, Version: hello.Version, ALPN: hello.ALPN, JA3: hello.JA3, JA4: hello.JA4,
				PQCSupport: pqc, SMSupport: sm,
				ClientSeq: hello.Seq, ClientTS: nanoPtr(hello.TSNs),
			})
		}
	}
	out.Summary.UniqueSNI = int64(len(uniqueSNI))
	for _, session := range sessions {
		if isOldTLSVersion(session.Version) {
			out.Summary.OldVersions++
		}
		if session.PQCSupport {
			out.Summary.PQCSessions++
		}
		if session.SMSupport {
			out.Summary.SMSessions++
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

func decodeTLSAlgorithmJSON(raw string, dst *[]uint16) error {
	*dst = []uint16{}
	if raw == "" || raw == "null" {
		return nil
	}
	if err := json.Unmarshal([]byte(raw), dst); err != nil {
		return err
	}
	if *dst == nil {
		*dst = []uint16{}
	}
	return nil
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
	if got, want := strings.Join(tables, ","), "capture_alert_triage,capture_arp,capture_audit_events,capture_case_alerts,capture_cases,capture_certs,capture_credentials,capture_dhcp,capture_dns_messages,capture_files,capture_host_macs,capture_host_ports,capture_hosts,capture_http_messages,capture_intel_verdicts,capture_layers,capture_suppressions,capture_tls_keys,capture_tls_messages,captures,intel_allowlist,intel_geo,intel_iocs,intel_mmdb,packet_details,packets,schema_migrations"; got != want {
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
	for table, want := range map[string]int{"captures": 1, "schema_migrations": 13} {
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
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&applied); err != nil || applied != 13 {
		t.Fatalf("schema_migrations count = %d, %v; want 13", applied, err)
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

`internal/report/report.go`（完整文件）：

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

package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"strconv"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

type table struct {
	title   string
	headers []string
	rows    [][]string
}

type block struct {
	title      string
	paragraphs []string
	tables     []table
}

var findingsCSVHeader = []string{
	"severity", "rule_id", "title", "status", "category", "technique", "technique_name",
	"tactic", "kill_chain", "evidence_seq", "count", "filter", "entities",
	"description", "remediation", "note",
}

// JSON renders the structured report as indented JSON terminated by a newline.
func JSON(r model.CaptureReport) ([]byte, error) {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// Markdown renders the human-readable Markdown report.
func Markdown(r model.CaptureReport) string {
	var b strings.Builder
	b.WriteString("# 流量分析报告：")
	b.WriteString(mdInline(r.Capture.Name))
	b.WriteString("\n\n")
	for _, blk := range buildBlocks(r) {
		b.WriteString("## ")
		b.WriteString(blk.title)
		b.WriteString("\n\n")
		for _, p := range blk.paragraphs {
			b.WriteString(mdInline(p))
			b.WriteString("\n\n")
		}
		for _, t := range blk.tables {
			b.WriteString("### ")
			b.WriteString(t.title)
			b.WriteString("\n\n")
			b.WriteString(mdTable(t.headers, t.rows))
			b.WriteString("\n")
		}
	}
	return b.String()
}

// HTML renders the self-contained printable HTML report.
func HTML(r model.CaptureReport) string {
	name := htmlesc(oneLine(r.Capture.Name))
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"utf-8\">\n")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	b.WriteString("<title>流量分析报告 - ")
	b.WriteString(name)
	b.WriteString("</title>\n<style>\n")
	b.WriteString(htmlStyle)
	b.WriteString("</style>\n</head>\n<body>\n<header>\n<h1>流量分析报告：")
	b.WriteString(name)
	b.WriteString("</h1>\n</header>\n")
	for _, blk := range buildBlocks(r) {
		b.WriteString("<section>\n<h2>")
		b.WriteString(htmlesc(blk.title))
		b.WriteString("</h2>\n")
		for _, p := range blk.paragraphs {
			b.WriteString("<p>")
			b.WriteString(htmlesc(p))
			b.WriteString("</p>\n")
		}
		for _, t := range blk.tables {
			b.WriteString("<h3>")
			b.WriteString(htmlesc(t.title))
			b.WriteString("</h3>\n")
			b.WriteString(htmlTable(t.headers, t.rows))
		}
		b.WriteString("</section>\n")
	}
	b.WriteString("</body>\n</html>\n")
	return b.String()
}

// FindingsCSV renders the security alerts as one CSV row per alert.
func FindingsCSV(r model.CaptureReport) string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write(findingsCSVHeader)
	for _, a := range r.Security.Items {
		_ = w.Write([]string{
			csvGuard(a.Severity), csvGuard(a.RuleID), csvGuard(a.Title), csvGuard(a.Status), csvGuard(a.Category),
			csvGuard(a.Technique), csvGuard(a.TechniqueName), csvGuard(a.Tactic), csvGuard(a.KillChain),
			strconv.FormatInt(a.EvidenceSeq, 10), strconv.FormatInt(a.Count, 10),
			csvGuard(a.Filter), csvGuard(formatEntities(a.Entities)), csvGuard(a.Description),
			csvGuard(a.Remediation), csvGuard(a.Note),
		})
	}
	w.Flush()
	return b.String()
}

// csvGuard prefixes ' to formula-like cells so spreadsheets do not evaluate them.
func csvGuard(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@':
		return "'" + s
	default:
		return s
	}
}

var iocsCSVHeader = []string{"value", "kind", "level", "score", "confidence", "alerts", "techniques"}

var assetsCSVHeader = []string{
	"ip", "hostname", "os_guess", "country", "country_code", "asn", "org", "internal",
	"packets", "bytes", "risk_score", "risk_level", "risk_confidence", "risk_alerts", "risk_techniques", "macs",
}

// IoCCSV renders the security IoC list as one CSV row per indicator.
func IoCCSV(r model.CaptureReport) string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write(iocsCSVHeader)
	for _, ioc := range r.Security.IoCs {
		_ = w.Write([]string{
			csvGuard(ioc.Value), csvGuard(ioc.Kind), csvGuard(ioc.Level),
			strconv.Itoa(ioc.Score), strconv.Itoa(ioc.Confidence), strconv.FormatInt(ioc.Alerts, 10),
			csvGuard(strings.Join(ioc.Techniques, "; ")),
		})
	}
	w.Flush()
	return b.String()
}

// AssetsCSV renders the host inventory enriched with security asset-risk columns as CSV.
func AssetsCSV(r model.CaptureReport) string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write(assetsCSVHeader)
	riskByAsset := make(map[string]model.AssetRisk, len(r.Security.Assets))
	for _, a := range r.Security.Assets {
		riskByAsset[a.Asset] = a
	}
	seen := make(map[string]bool, len(r.Hosts.Items))
	writeRow := func(host model.HostStat) {
		macs := make([]string, 0, len(host.MACs))
		for _, m := range host.MACs {
			macs = append(macs, m.MAC)
		}
		risk := riskByAsset[host.IP]
		_ = w.Write([]string{
			csvGuard(host.IP), csvGuard(host.Hostname), csvGuard(host.OSGuess), csvGuard(host.Country),
			csvGuard(host.CountryCode), csvGuard(host.ASN), csvGuard(host.Org), strconv.FormatBool(host.Internal),
			strconv.FormatInt(host.Packets, 10), strconv.FormatInt(host.Bytes, 10),
			strconv.Itoa(risk.Score), csvGuard(risk.Level), strconv.Itoa(risk.Confidence),
			strconv.FormatInt(risk.Alerts, 10), csvGuard(strings.Join(risk.Techniques, "; ")),
			csvGuard(strings.Join(macs, " ")),
		})
	}
	for _, h := range r.Hosts.Items {
		seen[h.IP] = true
		writeRow(h)
	}
	for _, a := range r.Security.Assets {
		if seen[a.Asset] {
			continue
		}
		seen[a.Asset] = true
		writeRow(model.HostStat{IP: a.Asset})
	}
	w.Flush()
	return b.String()
}

// IoCs renders the indicator list as tab-separated text with leading comment lines.
func IoCs(r model.CaptureReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# IoC list for capture %d: %s\n", r.Capture.ID, oneLine(r.Capture.Name))
	b.WriteString("# kind\tvalue\tlevel\tscore\tconfidence\ttechniques\n")
	for _, ioc := range r.Security.IoCs {
		fmt.Fprintf(&b, "%s\t%s\t%s\t%d\t%d\t%s\n",
			oneLine(ioc.Kind), oneLine(ioc.Value), oneLine(ioc.Level),
			ioc.Score, ioc.Confidence, oneLine(strings.Join(ioc.Techniques, ",")))
	}
	return b.String()
}

const htmlStyle = `body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Noto Sans SC",sans-serif;color:#1f2328;background:#fff;margin:0;padding:32px;line-height:1.5}
header{border-bottom:1px solid #d0d7de;margin-bottom:24px}
h1{font-size:26px;margin:0 0 16px}
h2{font-size:20px;margin:28px 0 12px;border-bottom:1px solid #eaeef2;padding-bottom:6px}
h3{font-size:15px;margin:18px 0 8px}
p{margin:6px 0;color:#424a53}
.table-wrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:12px;margin-bottom:8px}
th,td{border:1px solid #d0d7de;padding:4px 8px;text-align:left;vertical-align:top;word-break:break-word}
th{background:#f6f8fa}
.empty{color:#6e7781;font-style:italic}
@media print{body{padding:12px}}`

func buildBlocks(r model.CaptureReport) []block {
	return []block{metadataBlock(r), securityBlock(r), trafficBlock(r), applicationBlock(r), workflowBlock(r)}
}

func metadataBlock(r model.CaptureReport) block {
	return block{
		title: "基本信息",
		tables: []table{{
			title:   "捕获元数据",
			headers: []string{"项目", "值"},
			rows: [][]string{
				{"捕获 ID", strconv.FormatInt(r.Capture.ID, 10)},
				{"名称", r.Capture.Name},
				{"文件名", r.Capture.Filename},
				{"格式", strings.ToUpper(r.Capture.Format)},
				{"链路层", r.Capture.LinkTypeName},
				{"状态", string(r.Capture.Status)},
				{"起始时间", formatTimePtr(r.Capture.FirstTS)},
				{"结束时间", formatTimePtr(r.Capture.LastTS)},
				{"数据包数", strconv.FormatInt(r.Capture.PacketCount, 10)},
				{"字节数", strconv.FormatInt(r.Capture.TotalBytes, 10)},
				{"时长（秒）", strconv.FormatFloat(r.Capture.DurationS, 'f', 3, 64)},
				{"SHA-256", r.Capture.SHA256},
				{"生成时间", formatNano(r.GeneratedAt)},
			},
		}},
	}
}

func securityBlock(r model.CaptureReport) block {
	s := r.Security.Summary
	summary := fmt.Sprintf("告警总数 %d（严重 %d / 高危 %d / 中危 %d / 低危 %d / 信息 %d）；已抑制 %d；资产 %d；IoC %d",
		s.Total, s.Critical, s.High, s.Medium, s.Low, s.Info, s.Suppressed, s.Assets, s.IoCs)
	alertRows := make([][]string, 0, len(r.Security.Items))
	for _, a := range r.Security.Items {
		alertRows = append(alertRows, []string{
			severityName(a.Severity), a.RuleID, a.Title, triageName(a.Status), a.Category,
			techniqueText(a.Technique, a.TechniqueName), strconv.FormatInt(a.EvidenceSeq, 10),
			formatEntities(a.Entities), a.Filter,
		})
	}
	assetRows := make([][]string, 0, len(r.Security.Assets))
	for _, a := range r.Security.Assets {
		assetRows = append(assetRows, []string{
			a.Asset, entityKindName(a.Kind), strconv.Itoa(a.Score), a.Level,
			strconv.Itoa(a.Confidence) + "%", strconv.FormatInt(a.Alerts, 10),
			strings.Join(a.Techniques, ", "),
		})
	}
	iocRows := make([][]string, 0, len(r.Security.IoCs))
	for _, i := range r.Security.IoCs {
		iocRows = append(iocRows, []string{
			i.Value, entityKindName(i.Kind), strconv.Itoa(i.Score), i.Level,
			strconv.Itoa(i.Confidence) + "%", strconv.FormatInt(i.Alerts, 10),
			strings.Join(i.Techniques, ", "),
		})
	}
	return block{
		title:      "安全态势",
		paragraphs: []string{summary},
		tables: []table{
			{title: "告警", headers: []string{"级别", "规则", "标题", "状态", "分类", "ATT&CK", "证据包", "实体", "过滤器"}, rows: alertRows},
			{title: "资产风险", headers: []string{"资产", "类型", "分值", "等级", "置信度", "告警数", "技术"}, rows: assetRows},
			{title: "IoC 指标", headers: []string{"指标", "类型", "分值", "等级", "置信度", "告警数", "技术"}, rows: iocRows},
		},
	}
}

func trafficBlock(r model.CaptureReport) block {
	protocolRows := make([][]string, 0, len(r.Protocols))
	for _, p := range r.Protocols {
		protocolRows = append(protocolRows, []string{p.Name, strconv.FormatInt(p.Packets, 10), strconv.FormatInt(p.Bytes, 10)})
	}
	layerRows := make([][]string, 0, len(r.Layers))
	for _, l := range r.Layers {
		layerRows = append(layerRows, []string{l.Parent, l.Layer, strconv.FormatInt(l.Packets, 10), strconv.FormatInt(l.Bytes, 10)})
	}
	conversationRows := make([][]string, 0, len(r.Conversations))
	for _, c := range r.Conversations {
		conversationRows = append(conversationRows, []string{
			c.A, c.B, c.Transport, strconv.FormatInt(c.Packets, 10), strconv.FormatInt(c.Bytes, 10),
		})
	}
	endpointRows := make([][]string, 0, len(r.Endpoints.Items))
	for _, e := range r.Endpoints.Items {
		endpointRows = append(endpointRows, []string{
			e.IP, strconv.FormatInt(e.Packets, 10), strconv.FormatInt(e.Bytes, 10),
			strconv.FormatInt(e.PacketsTx, 10), strconv.FormatInt(e.PacketsRx, 10),
		})
	}
	hostRows := make([][]string, 0, len(r.Hosts.Items))
	for _, h := range r.Hosts.Items {
		macs := make([]string, 0, len(h.MACs))
		for _, m := range h.MACs {
			macs = append(macs, m.MAC)
		}
		hostRows = append(hostRows, []string{
			h.IP, h.Hostname, h.OSGuess, strconv.FormatInt(h.Packets, 10),
			strconv.FormatInt(h.Bytes, 10), strings.Join(macs, ", "),
		})
	}
	flowRows := make([][]string, 0, len(r.Flows.Items))
	for _, f := range r.Flows.Items {
		flowRows = append(flowRows, []string{
			f.Transport, fmt.Sprintf("%s:%d", f.AIP, f.APort), fmt.Sprintf("%s:%d", f.BIP, f.BPort),
			f.Service, f.State, strconv.FormatInt(f.Packets, 10), strconv.FormatInt(f.Bytes, 10),
			strconv.FormatInt(f.Retrans, 10), formatFloatPtr(f.RTTMS),
		})
	}
	return block{
		title: "流量概览",
		tables: []table{
			{title: "协议分布", headers: []string{"协议", "包数", "字节数"}, rows: protocolRows},
			{title: "协议分层", headers: []string{"父层", "层", "包数", "字节数"}, rows: layerRows},
			{title: "会话", headers: []string{"A", "B", "传输", "包数", "字节数"}, rows: conversationRows},
			{title: "端点", headers: []string{"IP", "包数", "字节数", "发送包数", "接收包数"}, rows: endpointRows},
			{title: "主机", headers: []string{"IP", "主机名", "OS 猜测", "包数", "字节数", "MAC"}, rows: hostRows},
			{title: "流", headers: []string{"传输", "A", "B", "服务", "状态", "包数", "字节数", "重传", "RTT(ms)"}, rows: flowRows},
		},
	}
}

func applicationBlock(r model.CaptureReport) block {
	paragraphs := []string{
		fmt.Sprintf("DNS 事务 %d（查询 %d / 响应 %d / 匹配 %d / NXDOMAIN %d / 未应答 %d / 孤立 %d）",
			r.DNS.Total, r.DNS.Summary.Queries, r.DNS.Summary.Responses, r.DNS.Summary.Matched,
			r.DNS.Summary.NXDomain, r.DNS.Summary.Unanswered, r.DNS.Summary.Orphans),
		fmt.Sprintf("HTTP 事务 %d（请求 %d / 响应 %d / 匹配 %d / 4xx %d / 5xx %d）",
			r.HTTP.Total, r.HTTP.Summary.Requests, r.HTTP.Summary.Responses, r.HTTP.Summary.Matched,
			r.HTTP.Summary.Status4xx, r.HTTP.Summary.Status5xx),
		fmt.Sprintf("TLS 会话 %d（ClientHello %d / ServerHello %d / 匹配 %d / 旧版本 %d）",
			r.TLS.Total, r.TLS.Summary.ClientHellos, r.TLS.Summary.ServerHellos, r.TLS.Summary.Matched,
			r.TLS.Summary.OldVersions),
		fmt.Sprintf("证书 %d（自签名 %d）", r.Certificates.Total, r.Certificates.SelfSigned),
		fmt.Sprintf("明文凭据 %d（含密码 %d / 含令牌 %d）", r.Credentials.Total, r.Credentials.WithPassword, r.Credentials.WithToken),
		fmt.Sprintf("提取文件 %d（共 %d 字节）", r.Files.Total, r.Files.TotalBytes),
	}
	dnsRows := make([][]string, 0, len(r.DNS.Items))
	for _, d := range r.DNS.Items {
		dnsRows = append(dnsRows, []string{
			strconv.FormatInt(d.QuerySeq, 10), d.ClientIP, d.ServerIP, d.QName, d.QType,
			d.RCode, strconv.FormatFloat(d.LatencyMS, 'f', 3, 64), strings.Join(d.Answers, "; "),
		})
	}
	httpRows := make([][]string, 0, len(r.HTTP.Items))
	for _, h := range r.HTTP.Items {
		httpRows = append(httpRows, []string{
			strconv.FormatInt(h.RequestSeq, 10), h.Method, h.URI, h.Host, strconv.Itoa(h.StatusCode),
			h.ClientIP, h.ServerIP, strconv.FormatFloat(h.DurationMS, 'f', 3, 64),
		})
	}
	tlsRows := make([][]string, 0, len(r.TLS.Items))
	for _, s := range r.TLS.Items {
		flags := make([]string, 0, 2)
		if s.PQCSupport {
			flags = append(flags, "PQC")
		}
		if s.SMSupport {
			flags = append(flags, "国密")
		}
		tlsRows = append(tlsRows, []string{
			s.SNI, s.Version, s.Cipher, s.ALPN, s.ClientIP, s.ServerIP, s.JA3, s.JA3S, s.KeyExchange, strings.Join(flags, ", "),
		})
	}
	certRows := make([][]string, 0, len(r.Certificates.Items))
	for _, c := range r.Certificates.Items {
		certRows = append(certRows, []string{
			c.SubjectCN, c.IssuerCN, c.Serial, formatNano(c.NotBefore), formatNano(c.NotAfter),
			strconv.FormatBool(c.SelfSigned), c.SHA256,
		})
	}
	credentialRows := make([][]string, 0, len(r.Credentials.Items))
	for _, c := range r.Credentials.Items {
		credentialRows = append(credentialRows, []string{
			strconv.FormatInt(c.Seq, 10), c.Source, c.SrcIP, c.DstIP, c.Username, c.Password, c.Token, c.Detail,
		})
	}
	fileRows := make([][]string, 0, len(r.Files.Items))
	for _, f := range r.Files.Items {
		fileRows = append(fileRows, []string{
			strconv.FormatInt(f.Seq, 10), f.Filename, f.Source, f.ContentType,
			strconv.FormatInt(f.Size, 10), f.SHA256,
		})
	}
	return block{
		title:      "应用层",
		paragraphs: paragraphs,
		tables: []table{
			{title: "DNS 事务", headers: []string{"序号", "客户端", "服务端", "查询", "类型", "响应码", "延迟(ms)", "应答"}, rows: dnsRows},
			{title: "HTTP 事务", headers: []string{"请求序号", "方法", "URI", "主机", "状态码", "客户端", "服务端", "耗时(ms)"}, rows: httpRows},
			{title: "TLS 会话", headers: []string{"SNI", "版本", "套件", "ALPN", "客户端", "服务端", "JA3", "JA3S", "密钥交换", "算法特性"}, rows: tlsRows},
			{title: "证书", headers: []string{"CN", "颁发者 CN", "序列号", "生效时间", "过期时间", "自签名", "SHA-256"}, rows: certRows},
			{title: "明文凭据", headers: []string{"序号", "来源", "源", "目的", "用户名", "密码", "令牌", "详情"}, rows: credentialRows},
			{title: "提取文件", headers: []string{"序号", "文件名", "来源", "类型", "大小", "SHA-256"}, rows: fileRows},
		},
	}
}

func workflowBlock(r model.CaptureReport) block {
	caseRows := make([][]string, 0, len(r.Cases))
	for _, c := range r.Cases {
		caseRows = append(caseRows, []string{
			strconv.FormatInt(c.ID, 10), c.Title, strconv.Itoa(len(c.AlertIDs)), c.Note,
		})
	}
	suppressionRows := make([][]string, 0, len(r.Suppressions))
	for _, s := range r.Suppressions {
		suppressionRows = append(suppressionRows, []string{
			strconv.FormatInt(s.ID, 10), s.RuleID, s.Value, s.Note,
		})
	}
	return block{
		title: "案件与抑制规则",
		tables: []table{
			{title: "案件", headers: []string{"ID", "标题", "关联告警数", "备注"}, rows: caseRows},
			{title: "抑制规则", headers: []string{"ID", "规则", "实体值", "备注"}, rows: suppressionRows},
		},
	}
}

func mdTable(headers []string, rows [][]string) string {
	if len(rows) == 0 {
		return "_无记录_"
	}
	var b strings.Builder
	writeRow := func(cells []string) {
		b.WriteString("|")
		for _, cell := range cells {
			b.WriteString(" ")
			b.WriteString(mdInline(cell))
			b.WriteString(" |")
		}
		b.WriteString("\n")
	}
	writeRow(headers)
	b.WriteString("|")
	for range headers {
		b.WriteString(" --- |")
	}
	b.WriteString("\n")
	for _, row := range rows {
		writeRow(row)
	}
	return b.String()
}

func htmlTable(headers []string, rows [][]string) string {
	if len(rows) == 0 {
		return "<p class=\"empty\">无记录</p>\n"
	}
	var b strings.Builder
	b.WriteString("<div class=\"table-wrap\"><table>\n<thead><tr>")
	for _, h := range headers {
		b.WriteString("<th>")
		b.WriteString(htmlesc(h))
		b.WriteString("</th>")
	}
	b.WriteString("</tr></thead>\n<tbody>\n")
	for _, row := range rows {
		b.WriteString("<tr>")
		for _, cell := range row {
			b.WriteString("<td>")
			b.WriteString(htmlesc(cell))
			b.WriteString("</td>")
		}
		b.WriteString("</tr>\n")
	}
	b.WriteString("</tbody>\n</table></div>\n")
	return b.String()
}

func mdInline(s string) string {
	s = oneLine(s)
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "|", "\\|")
	return s
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	return s
}

func htmlesc(s string) string { return html.EscapeString(s) }

func formatEntities(entities []model.SecurityEntity) string {
	if len(entities) == 0 {
		return ""
	}
	parts := make([]string, 0, len(entities))
	for _, e := range entities {
		parts = append(parts, e.Kind+":"+e.Value)
	}
	return strings.Join(parts, "; ")
}

func techniqueText(technique, name string) string {
	switch {
	case technique != "" && name != "":
		return technique + " " + name
	case technique != "":
		return technique
	default:
		return name
	}
}

func severityName(s string) string {
	switch s {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	case "info":
		return "信息"
	default:
		return s
	}
}

func triageName(s string) string {
	switch s {
	case "", model.TriagePending:
		return "待研判"
	case model.TriageInvestigating:
		return "调查中"
	case model.TriageConfirmed:
		return "已确认"
	case model.TriageDismissed:
		return "已排除"
	case model.TriageEscalated:
		return "已升级"
	default:
		return s
	}
}

func entityKindName(kind string) string {
	switch kind {
	case model.EntityIP:
		return "IP"
	case model.EntityDomain:
		return "域名"
	case model.EntityMAC:
		return "MAC"
	case model.EntityHash:
		return "哈希"
	case model.EntityFile:
		return "文件"
	case model.EntityOther:
		return "其他"
	default:
		return kind
	}
}

func formatTimePtr(ts *model.NanoTime) string {
	if ts == nil || ts.IsZero() {
		return "—"
	}
	return ts.UTC().Format(time.RFC3339)
}

func formatNano(ts model.NanoTime) string {
	if ts.IsZero() {
		return "—"
	}
	return ts.UTC().Format(time.RFC3339)
}

func formatFloatPtr(v *float64) string {
	if v == nil {
		return "—"
	}
	return strconv.FormatFloat(*v, 'f', 3, 64)
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test ./internal/app/ ./internal/store/ ./internal/report/ && go test ./...`

Expected: PASS（app 新增 `TestParseTLSJA3SAndCryptoMetadata`，store 新增 `TestTLSReportJA3SAndCryptoFlags`，report 扩展 `TestReportMarkdown`；`schema_migrations` 为 13；既有 Go 测试全部通过）。

- [ ] **Step 5: 提交**

```bash
git add internal/app/tls_algo.go internal/app/tls.go internal/app/tls_test.go internal/model/app_tls.go internal/store/migrations/013_tls_ja3s_pqc.sql internal/store/facts.go internal/store/tls.go internal/store/tls_test.go internal/store/store_test.go internal/report/report.go internal/report/report_test.go
git commit -m "feat: add TLS JA3S and PQC/ShangMi algorithm metadata"
```

---

### Task 2: TLS 页面 JA3S/PQC/国密展示与第 26 个验收（Web/E2E）

**Files:**
- Modify: `web/src/api/types.ts`
- Modify: `web/src/pages/workspace/AppTLS/index.tsx`
- Modify: `web/src/lib/app.test.ts`
- Modify: `web/src/i18n/messages.ts`
- Modify: `web/src/i18n/messages.test.ts`
- Modify: `web/e2e/fixtures.ts`
- Modify: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: Task 1 的 `TLSSession`/`TLSSummary` 新字段与报告；既有 `tlsSessionFilter`、antd Table、`tlsExtension/tlsHandshake/tlsRecord`、`tcpHeader/ipv4Header/ethernet`。
- Produces: `TLSSession` 增加 `ja3s/key_exchange/pqc_support/sm_support`，`TLSSummary` 增加 `pqc_sessions/sm_sessions`；AppTLS 表新增 `JA3S`、`密钥交换`、`算法特性` 列（紫色 `PQC` / 金色 `国密` Tag）与 KPI 卡片；中英键 `app.tls.kpi.pqc/sm`、`app.tls.col.keyExchange/crypto`、`app.tls.tag.pqc/sm`；夹具 `buildTLSCryptoPcap()`（PQC 会话 `pqc.example` 组 `0x11ec`/套件 `0x1302`/JA3S `15af977ce25de452b96affa2addb1036`；国密会话 `sm.example` 套件 `0x00c6`/组 `0x0029`/JA3S `5d6883ba3e9763ab4fd750f5ca55e50c`）；第 26 个验收 `detect PQC and ShangMi TLS handshakes`。

- [ ] **Step 1: 编写失败测试/夹具**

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
  encrypted: boolean;
  response_preview: string;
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
  ja3s: string;
  key_exchange: string;
  pqc_support: boolean;
  sm_support: boolean;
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
  pqc_sessions: number;
  sm_sessions: number;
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
  encrypted: boolean;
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
  encrypted: boolean;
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
  country: string;
  country_code: string;
  asn: string;
  org: string;
  internal: boolean;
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


export interface IntelLink {
  name: string;
  url: string;
}

export interface IntelIndicator {
  value: string;
  kind: string;
  sources: string[];
  level: string;
  score: number;
  confidence: number;
  signals: string[];
  techniques: string[];
  country: string;
  country_code: string;
  asn: string;
  org: string;
  internal: boolean;
  allowlisted: boolean;
  local_match: boolean;
  local_note: string;
  verdict: string;
  verdict_note: string;
  external_urls: IntelLink[];
}

export interface IntelSummary {
  total: number;
  local_matches: number;
  allowlisted: number;
  internal: number;
  public: number;
  by_kind: Record<string, number>;
  by_level: Record<string, number>;
}

export interface IntelLibraries {
  iocs: number;
  allowlist: number;
  geoip: number;
  mmdb: number;
}

export interface IntelReport {
  total: number;
  summary: IntelSummary;
  libraries: IntelLibraries;
  items: IntelIndicator[];
}

export interface IntelImportResult {
  imported: number;
  skipped: number;
  total: number;
}

export interface IntelVerdict {
  kind: string;
  value: string;
  verdict: string;
  note: string;
  updated_at: string;
}
```

`web/src/pages/workspace/AppTLS/index.tsx`（完整文件）：

```tsx
import { useState } from 'react';
import type { ChangeEvent } from 'react';
import { Alert, App, Button, Card, Empty, Input, Modal, Popconfirm, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import {
  certificateDownloadURL,
  clearTLSKeys,
  getCertificateReport,
  getTLSDecryptReport,
  getTLSKeys,
  getTLSReport,
  importTLSKeys,
} from '../../../api/app';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, Certificate, TLSSession, TLSSessionDecrypt } from '../../../api/types';
import { tlsSessionFilter } from '../../../lib/app';
import { formatBytes, formatCount } from '../../../lib/format';
import { formatLocalDateTime } from '../../../lib/time';
import { useI18n } from '../../../i18n';

function endpoint(ip: string, port: number | null): string {
  if (!ip) return '—';
  return port === null ? ip : `${ip}:${port}`;
}

function shortDigest(sha: string): string {
  return sha.length > 16 ? `${sha.slice(0, 16)}…` : sha;
}

function decryptPreview(item: TLSSessionDecrypt): string {
  return [item.client_preview, item.server_preview].filter(Boolean).join(' | ');
}

export default function AppTLS() {
  const capture = useOutletContext<Capture>();
  const { t } = useI18n();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { message } = App.useApp();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const [certPage, setCertPage] = useState(1);
  const [certPageSize, setCertPageSize] = useState(50);
  const [decryptPage, setDecryptPage] = useState(1);
  const [decryptPageSize, setDecryptPageSize] = useState(50);
  const [keyModalOpen, setKeyModalOpen] = useState(false);
  const [keylogText, setKeylogText] = useState('');
  const [keylogName, setKeylogName] = useState('');
  const [savingKeys, setSavingKeys] = useState(false);
  const [clearingKeys, setClearingKeys] = useState(false);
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
  const keysQuery = useQuery({
    queryKey: ['app', 'tls-keys', capture.id],
    queryFn: () => getTLSKeys(capture.id),
    refetchInterval: polling,
  });
  const decryptQuery = useQuery({
    queryKey: ['app', 'tls-decrypt', capture.id, decryptPage, decryptPageSize],
    queryFn: () =>
      getTLSDecryptReport(capture.id, { limit: decryptPageSize, offset: (decryptPage - 1) * decryptPageSize }),
    refetchInterval: polling,
    placeholderData: keepPreviousData,
  });

  const openKeyModal = () => {
    setKeylogText('');
    setKeylogName('');
    setKeyModalOpen(true);
  };

  const onKeyFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    if (file.size > 1024 * 1024) {
      message.error(t('app.tls.decrypt.keys.tooLarge'));
      event.target.value = '';
      return;
    }
    setKeylogName(file.name);
    try {
      setKeylogText(await file.text());
    } catch (err) {
      message.error(t('app.tls.decrypt.keys.importFailed', { error: errorMessage(err) }));
    } finally {
      event.target.value = '';
    }
  };

  const importKeys = async () => {
    if (!keylogText.trim()) {
      message.error(t('app.tls.decrypt.keys.empty'));
      return;
    }
    setSavingKeys(true);
    try {
      const result = await importTLSKeys(capture.id, { content: keylogText, name: keylogName || undefined });
      message.success(t('app.tls.decrypt.keys.imported', { accepted: result.accepted, skipped: result.skipped }));
      setKeyModalOpen(false);
      setKeylogText('');
      setKeylogName('');
      setDecryptPage(1);
      await queryClient.invalidateQueries({ queryKey: ['app'] });
    } catch (err) {
      message.error(t('app.tls.decrypt.keys.importFailed', { error: errorMessage(err) }));
    } finally {
      setSavingKeys(false);
    }
  };

  const clearKeys = async () => {
    setClearingKeys(true);
    try {
      await clearTLSKeys(capture.id);
      message.success(t('app.tls.decrypt.keys.cleared'));
      setDecryptPage(1);
      await queryClient.invalidateQueries({ queryKey: ['app'] });
    } catch (err) {
      message.error(t('app.tls.decrypt.keys.clearFailed', { error: errorMessage(err) }));
    } finally {
      setClearingKeys(false);
    }
  };

  const sessionState = (tx: TLSSession) => {
    if (tx.responded) return <Tag color="success">{t('app.status.matched')}</Tag>;
    if (tx.client_seq > 0) return <Tag color="warning">{t('app.status.incomplete')}</Tag>;
    return <Tag color="magenta">{t('app.status.orphan')}</Tag>;
  };

  const decryptStatus = (status: string) => {
    switch (status) {
      case 'decrypted':
        return { color: 'success', label: t('app.tls.decrypt.status.decrypted') };
      case 'no_key':
        return { color: 'default', label: t('app.tls.decrypt.status.noKey') };
      case 'unsupported_cipher':
        return { color: 'warning', label: t('app.tls.decrypt.status.unsupportedCipher') };
      case 'decrypt_failed':
        return { color: 'error', label: t('app.tls.decrypt.status.decryptFailed') };
      case 'no_app_data':
        return { color: 'default', label: t('app.tls.decrypt.status.noAppData') };
      case 'incomplete':
        return { color: 'default', label: t('app.tls.decrypt.status.incomplete') };
      default:
        return { color: 'default', label: status || '—' };
    }
  };

  const decryptProtocol = (protocol: string): string => {
    if (protocol === 'http/2') return 'HTTP/2';
    if (protocol === 'http/1.1') return 'HTTP/1.1';
    return t('app.tls.decrypt.protocol.unknown');
  };

  const sessionColumns: TableProps<TLSSession>['columns'] = [
    {
      title: t('app.col.seq'),
      key: 'seq',
      width: 80,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.client_seq || tx.server_seq}</span>,
    },
    { title: t('app.col.client'), key: 'client', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.client_ip, tx.client_port)}</span> },
    { title: t('app.col.server'), key: 'server', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.server_ip, tx.server_port)}</span> },
    { title: 'SNI', key: 'sni', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{tx.sni || '—'}</span> },
    { title: t('app.tls.col.version'), key: 'version', width: 90, render: (_, tx) => <span className="mono">{tx.version || '—'}</span> },
    { title: t('app.tls.col.cipher'), key: 'cipher', width: 100, render: (_, tx) => <span className="mono">{tx.cipher || '—'}</span> },
    { title: 'ALPN', key: 'alpn', width: 90, render: (_, tx) => <span className="mono">{tx.alpn || '—'}</span> },
    { title: 'JA3', key: 'ja3', width: 130, ellipsis: true, render: (_, tx) => <span className="mono" title={tx.ja3}>{tx.ja3 || '—'}</span> },
    { title: 'JA4', key: 'ja4', ellipsis: true, render: (_, tx) => <span className="mono" title={tx.ja4}>{tx.ja4 || '—'}</span> },
    { title: 'JA3S', key: 'ja3s', width: 130, ellipsis: true, render: (_, tx) => <span className="mono" title={tx.ja3s}>{tx.ja3s || '—'}</span> },
    { title: t('app.tls.col.keyExchange'), key: 'keyExchange', width: 150, ellipsis: true, render: (_, tx) => <span className="mono" title={tx.key_exchange}>{tx.key_exchange || '—'}</span> },
    {
      title: t('app.tls.col.crypto'),
      key: 'crypto',
      width: 130,
      render: (_, tx) => (
        <span>
          {tx.pqc_support && <Tag color="purple" style={{ marginInlineEnd: 4 }}>{t('app.tls.tag.pqc')}</Tag>}
          {tx.sm_support && <Tag color="gold" style={{ marginInlineEnd: 0 }}>{t('app.tls.tag.sm')}</Tag>}
          {!tx.pqc_support && !tx.sm_support ? '—' : null}
        </span>
      ),
    },
    { title: t('app.col.result'), key: 'state', width: 90, render: (_, tx) => sessionState(tx) },
  ];

  const certColumns: TableProps<Certificate>['columns'] = [
    { title: t('app.col.seq'), key: 'seq', width: 70, align: 'right', render: (_, cert) => <span className="mono">{cert.seq}</span> },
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
    { title: t('app.tls.col.serial'), key: 'serial', width: 100, ellipsis: true, render: (_, cert) => <span className="mono">{cert.serial || '—'}</span> },
    {
      title: t('app.tls.col.validity'),
      key: 'validity',
      width: 155,
      render: (_, cert) => (
        <span className="mono" title={`${cert.not_before ?? ''} ~ ${cert.not_after ?? ''}`}>
          {cert.not_before ? formatLocalDateTime(cert.not_before).slice(0, 10) : '—'} ~ {cert.not_after ? formatLocalDateTime(cert.not_after).slice(0, 10) : '—'}
        </span>
      ),
    },
    { title: t('app.tls.col.signatureAlgorithm'), key: 'sig', width: 120, render: (_, cert) => <span className="mono">{cert.signature_algorithm || '—'}</span> },
    {
      title: t('app.tls.col.publicKey'),
      key: 'key',
      width: 120,
      render: (_, cert) => (
        <span className="mono">
          {cert.public_key_algorithm ? `${cert.public_key_algorithm}${cert.key_bits ? ` ${cert.key_bits}` : ''}` : '—'}
        </span>
      ),
    },
    { title: 'SAN', key: 'san', ellipsis: true, render: (_, cert) => <span className="mono">{cert.sans.length > 0 ? cert.sans.join(', ') : '—'}</span> },
    { title: t('app.tls.selfSigned'), key: 'self', width: 70, render: (_, cert) => (cert.self_signed ? <Tag color="warning">{t('app.tls.selfSigned')}</Tag> : '—') },
    {
      title: 'SHA-256',
      key: 'sha',
      width: 170,
      render: (_, cert) => <span className="mono" title={cert.sha256}>{shortDigest(cert.sha256)}</span>,
    },
    {
      title: t('common.operation'),
      key: 'download',
      width: 80,
      render: (_, cert) => (
        <a href={certificateDownloadURL(capture.id, cert.sha256)} download>
          {t('app.download')}
        </a>
      ),
    },
  ];

  const decryptColumns: TableProps<TLSSessionDecrypt>['columns'] = [
    { title: t('app.col.client'), key: 'client', width: 170, ellipsis: true, render: (_, item) => <span className="mono">{endpoint(item.client_ip, item.client_port)}</span> },
    { title: t('app.col.server'), key: 'server', width: 170, ellipsis: true, render: (_, item) => <span className="mono">{endpoint(item.server_ip, item.server_port)}</span> },
    { title: 'SNI', key: 'sni', width: 150, ellipsis: true, render: (_, item) => <span className="mono">{item.sni || '—'}</span> },
    { title: t('app.tls.col.version'), key: 'version', width: 90, render: (_, item) => <span className="mono">{item.version || '—'}</span> },
    { title: t('app.tls.col.cipher'), key: 'cipher', width: 100, render: (_, item) => <span className="mono">{item.cipher || '—'}</span> },
    { title: 'ALPN', key: 'alpn', width: 80, render: (_, item) => <span className="mono">{item.alpn || '—'}</span> },
    { title: t('app.tls.decrypt.col.protocol'), key: 'protocol', width: 90, render: (_, item) => <span className="mono">{decryptProtocol(item.protocol)}</span> },
    {
      title: t('app.tls.decrypt.col.status'),
      key: 'status',
      width: 130,
      render: (_, item) => {
        const status = decryptStatus(item.status);
        return <Tag color={status.color} style={{ marginInlineEnd: 0 }} title={item.reason}>{status.label}</Tag>;
      },
    },
    {
      title: t('app.tls.decrypt.col.bytes'),
      key: 'bytes',
      width: 100,
      align: 'right',
      render: (_, item) => <span className="mono">{formatBytes(item.client_bytes + item.server_bytes)}</span>,
    },
    {
      title: t('app.tls.decrypt.col.preview'),
      key: 'preview',
      ellipsis: true,
      render: (_, item) => {
        const preview = decryptPreview(item);
        return <span className="mono" title={preview}>{preview || '—'}</span>;
      },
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
    tlsBody = <Alert type="error" showIcon message={t('app.tls.loadError')} description={errorMessage(tlsQuery.error)} />;
  } else if (!tlsQuery.data || tlsQuery.data.total === 0) {
    tlsBody = (
      <>
        {tlsQuery.isError && tlsQuery.data && (
          <Alert type="error" showIcon message={t('app.tls.loadError')} description={errorMessage(tlsQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Empty description={t('app.tls.empty')} />
      </>
    );
  } else {
    const summary = tlsQuery.data.summary;
    tlsBody = (
      <>
        {tlsQuery.isError && (
          <Alert type="error" showIcon message={t('app.tls.loadError')} description={errorMessage(tlsQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">ClientHello</div><div className="kpi-value mono">{formatCount(summary.client_hellos)}</div></div>
          <div className="kpi-card"><div className="kpi-label">ServerHello</div><div className="kpi-value mono">{formatCount(summary.server_hellos)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.kpi.matched')}</div><div className="kpi-value mono">{formatCount(summary.matched)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.kpi.incomplete')}</div><div className="kpi-value mono">{formatCount(summary.incomplete)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.kpi.orphans')}</div><div className="kpi-value mono">{formatCount(summary.orphans)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.kpi.uniqueSni')}</div><div className="kpi-value mono">{formatCount(summary.unique_sni)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.kpi.oldVersions')}</div><div className="kpi-value mono">{formatCount(summary.old_versions)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.kpi.pqc')}</div><div className="kpi-value mono">{formatCount(summary.pqc_sessions)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.kpi.sm')}</div><div className="kpi-value mono">{formatCount(summary.sm_sessions)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.kpi.certTotal')}</div><div className="kpi-value mono">{formatCount(certQuery.data?.total ?? 0)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.kpi.selfSigned')}</div><div className="kpi-value mono">{formatCount(certQuery.data?.self_signed ?? 0)}</div></div>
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
    certBody = <Alert type="error" showIcon message={t('app.tls.certLoadError')} description={errorMessage(certQuery.error)} />;
  } else if (!certQuery.data || certQuery.data.total === 0) {
    certBody = (
      <>
        {certQuery.isError && certQuery.data && (
          <Alert type="error" showIcon message={t('app.tls.certLoadError')} description={errorMessage(certQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Empty description={t('app.tls.certEmpty')} />
      </>
    );
  } else {
    certBody = (
      <>
        {certQuery.isError && (
          <Alert type="error" showIcon message={t('app.tls.certLoadError')} description={errorMessage(certQuery.error)} style={{ marginBottom: 12 }} />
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
            showTotal: (total) => t('app.tls.certTotal', { total: formatCount(total) }),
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

  let decryptBody;
  if (decryptQuery.isPending && !decryptQuery.data) {
    decryptBody = (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  } else if (decryptQuery.isError && !decryptQuery.data) {
    decryptBody = <Alert type="error" showIcon message={t('app.tls.decrypt.loadError')} description={errorMessage(decryptQuery.error)} />;
  } else if (!decryptQuery.data || decryptQuery.data.total === 0) {
    decryptBody = (
      <>
        {decryptQuery.isError && decryptQuery.data && (
          <Alert type="error" showIcon message={t('app.tls.decrypt.loadError')} description={errorMessage(decryptQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Empty description={t('app.tls.decrypt.empty')} />
      </>
    );
  } else {
    const summary = decryptQuery.data.summary;
    decryptBody = (
      <>
        {decryptQuery.isError && (
          <Alert type="error" showIcon message={t('app.tls.decrypt.loadError')} description={errorMessage(decryptQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.decrypt.kpi.decrypted')}</div><div className="kpi-value mono">{formatCount(summary.decrypted)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.decrypt.kpi.noKey')}</div><div className="kpi-value mono">{formatCount(summary.no_key)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.decrypt.kpi.unsupported')}</div><div className="kpi-value mono">{formatCount(summary.unsupported_cipher)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.decrypt.kpi.failed')}</div><div className="kpi-value mono">{formatCount(summary.failed)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.decrypt.kpi.bytes')}</div><div className="kpi-value mono">{formatBytes(summary.plaintext_bytes)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.decrypt.kpi.http2')}</div><div className="kpi-value mono">{formatCount(summary.http2)}</div></div>
        </div>
        <Table<TLSSessionDecrypt>
          rowKey={(item) => `${item.client_ip}-${item.client_port}-${item.server_ip}-${item.server_port}`}
          size="small"
          className="packet-table"
          columns={decryptColumns}
          dataSource={decryptQuery.data.items}
          loading={decryptQuery.isFetching}
          pagination={{
            current: decryptPage,
            pageSize: decryptPageSize,
            total: decryptQuery.data.total,
            showSizeChanger: true,
            pageSizeOptions: ['50', '100', '200'],
            showTotal: (total) => t('common.total', { total: formatCount(total) }),
            onChange: (nextPage, nextSize) => {
              if (nextSize !== decryptPageSize) {
                setDecryptPage(1);
                setDecryptPageSize(nextSize);
              } else {
                setDecryptPage(nextPage);
              }
            },
          }}
          scroll={{ x: 1550 }}
        />
      </>
    );
  }

  const keySummary = keysQuery.data;
  const keySummaryLabel =
    keysQuery.isPending || keysQuery.isError
      ? ''
      : keySummary && keySummary.total > 0
        ? t('app.tls.decrypt.keys.summary', { count: formatCount(keySummary.total) })
        : t('app.tls.decrypt.keys.none');
  const decryptExtra = (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
      <span className="page-subtitle">{keySummaryLabel}</span>
      <Button size="small" type="primary" onClick={openKeyModal}>
        {t('app.tls.decrypt.keys.import')}
      </Button>
      {keySummary && keySummary.total > 0 && (
        <Popconfirm
          title={t('app.tls.decrypt.keys.clearTitle')}
          okText={t('app.tls.decrypt.keys.clearOk')}
          cancelText={t('common.cancel')}
          onConfirm={clearKeys}
        >
          <Button size="small" danger loading={clearingKeys}>
            {t('app.tls.decrypt.keys.clear')}
          </Button>
        </Popconfirm>
      )}
    </span>
  );

  return (
    <div>
      <Card title={t('app.tls.title')} extra={<span className="page-subtitle">{t('app.tls.subtitle')}</span>}>
        {tlsBody}
      </Card>
      <Card title={t('app.tls.certTitle')} style={{ marginTop: 16 }} extra={<span className="page-subtitle">{t('app.tls.certSubtitle')}</span>}>
        {certBody}
      </Card>
      <Card title={t('app.tls.decrypt.title')} style={{ marginTop: 16 }} extra={decryptExtra}>
        <div className="page-subtitle" style={{ marginBottom: 12 }}>{t('app.tls.decrypt.subtitle')}</div>
        {keysQuery.isError && (
          <Alert
            type="error"
            showIcon
            message={t('app.tls.decrypt.loadKeysError')}
            description={errorMessage(keysQuery.error)}
            style={{ marginBottom: 12 }}
          />
        )}
        {decryptBody}
      </Card>
      <Modal
        open={keyModalOpen}
        title={t('app.tls.decrypt.keys.modalTitle')}
        onCancel={() => {
          if (!savingKeys) setKeyModalOpen(false);
        }}
        onOk={importKeys}
        okText={t('app.tls.decrypt.keys.importConfirm')}
        cancelText={t('common.cancel')}
        confirmLoading={savingKeys}
        destroyOnHidden
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <span className="page-subtitle">{t('app.tls.decrypt.keys.hint')}</span>
          <input
            aria-label={t('app.tls.decrypt.keys.fileLabel')}
            type="file"
            accept=".log,.txt,.keys,.keylog,text/plain"
            onChange={onKeyFile}
          />
          <Input.TextArea
            value={keylogText}
            onChange={(event) => setKeylogText(event.target.value)}
            rows={6}
            placeholder={t('app.tls.decrypt.keys.pastePlaceholder')}
          />
        </div>
      </Modal>
    </div>
  );
}
```

`web/src/lib/app.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import type { CredentialInfo, DNSTransaction, HTTPTransaction, TLSSession } from '../api/types';
import { credentialFilter, credentialSourceLabel, dnsTransactionFilter, httpTransactionFilter, quoteFilterValue, tlsSessionFilter } from './app';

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
  encrypted: false,
  response_preview: '',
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
    expect(httpTransactionFilter({ ...http, encrypted: true })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==93.184.216.34 && tcp.port==40000 && tcp.port==80',
    );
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
    ja3s: 'ja3s-test',
    key_exchange: 'X25519MLKEM768',
    pqc_support: true,
    sm_support: false,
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
    encrypted: false,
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
    expect(credentialFilter({ ...cred, encrypted: true })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && tcp.port==40000 && tcp.port==80 && tls',
    );

    expect(credentialFilter({ ...cred, source: 'redis' })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && tcp.port==40000 && tcp.port==80 && redis',
    );
    expect(credentialFilter({ ...cred, source: 'snmp', src_port: 53000, dst_port: 161 })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && udp.port==53000 && udp.port==161 && snmp',
    );
    expect(credentialFilter({ ...cred, source: 'radius', src_port: 53000, dst_port: 1812 })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && udp.port==53000 && udp.port==1812 && radius',
    );
    expect(credentialFilter({ ...cred, src_port: null, dst_port: null })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && http',
    );
    expect(credentialFilter({ ...cred, src_ip: '', dst_ip: '', src_port: null, dst_port: null, source: 'ftp' })).toBe('ftp');
    expect(credentialFilter({ ...cred, src_ip: '', dst_ip: '', src_port: null, dst_port: null })).toBe('http');
  });
});

describe('credential source labels', () => {
  it('localizes known sources and falls back safely', () => {
    expect(credentialSourceLabel('http_form')).toBe('HTTP 表单');
    expect(credentialSourceLabel('http_form', 'en')).toBe('HTTP Form');
    expect(credentialSourceLabel('http_bearer', 'en')).toBe('HTTP Bearer');
    expect(credentialSourceLabel('ftp', 'zh')).toBe('FTP');
    expect(credentialSourceLabel('http_json', 'zh')).toBe('HTTP JSON');
    expect(credentialSourceLabel('token_jwt', 'en')).toBe('JWT Token');
    expect(credentialSourceLabel('snmp', 'zh')).toBe('SNMP');
    expect(credentialSourceLabel('mqtt', 'en')).toBe('MQTT');
    expect(credentialSourceLabel('')).toBe('—');
    expect(credentialSourceLabel('custom', 'en')).toBe('custom');
    expect(credentialSourceLabel('toString', 'en')).toBe('toString');
  });
});
```

`web/src/i18n/messages.ts`（完整文件）：

```ts
export type Lang = 'zh' | 'en';

export const LANG_STORAGE_KEY = 'acapa.lang';

const zh = {
  'app.subtitle': 'pcap 分析平台',
  'captures.loadError': '加载文件列表失败',
  'captures.empty': '还没有上传任何抓包文件',
  'captures.help': '使用帮助',
  'upload.title': '点击或拖拽 pcap / pcapng / snoop 文件到此处上传',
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
  'security.rule.tcp_syn_flood': 'TCP SYN 洪泛嫌疑',
  'security.rule.tcp_rst_flood': 'TCP RST 洪泛嫌疑',
  'security.rule.tcp_retransmission_burst': 'TCP 重传突发',
  'security.rule.tcp_dup_ack_burst': 'TCP 重复 ACK 突发',
  'security.rule.tcp_zero_window': 'TCP 零窗口异常',
  'security.rule.tcp_gap_burst': 'TCP 序列缺口突发',
  'security.rule.malformed_packet': '畸形报文',
  'security.rule.icmp_flood': 'ICMP 洪泛嫌疑',
  'security.rule.dns_nxdomain_burst': 'DNS NXDOMAIN 突发',
  'security.rule.dns_txt_burst': 'DNS TXT 查询突发',
  'security.rule.dns_suspicious_tld': '可疑顶级域查询',
  'security.rule.dns_excessive_query_length': 'DNS 查询名过长',
  'security.rule.http_directory_traversal': 'HTTP 目录遍历尝试',
  'security.rule.http_sql_injection': 'HTTP SQL 注入尝试',
  'security.rule.http_xss_attempt': 'HTTP XSS 尝试',
  'security.rule.http_path_probe': 'HTTP 路径探测嫌疑',
  'security.rule.http_error_burst': 'HTTP 错误响应突发',
  'security.rule.http_sensitive_path_scan': 'HTTP 敏感路径探测',
  'security.rule.http_suspicious_method': '可疑 HTTP 方法',
  'security.rule.http_large_upload': 'HTTP 大流量上传',
  'security.rule.cert_weak_key': '弱证书密钥长度',
  'security.rule.cert_sha1_signature': '证书弱签名算法',
  'security.rule.tls_ja3_known_bad': '已知恶意 TLS 指纹',
  'security.rule.tls_sni_suspicious': '可疑 TLS SNI 域名',
  'security.rule.snmp_default_community': 'SNMP 默认 community',
  'security.rule.telnet_plaintext': 'Telnet 明文认证',
  'security.rule.credential_high_volume': '高频凭据传输',
  'security.rule.many_destinations': '主机访问大量目的地址',
  'security.rule.dns_query_burst': 'DNS 查询突发',
  'security.rule.file_script_transfer': '脚本文件传输',
  'security.rule.beacon_regular': '周期性信标回连',
  'security.rule.beacon_jitter': '抖动信标回连',
  'security.rule.long_connection': '长时间低流量连接',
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
  'report.format.ioccsv.label': '导出 IoC CSV',
  'report.format.ioccsv.description': '安全 IoC 指标表（CSV，含等级/评分/置信度/技术）',
  'report.format.assets.label': '导出资产 CSV',
  'report.format.assets.description': '主机清单结合 Geo/ASN 与资产风险评分（CSV）',
  'report.format.manifest.label': '导出证据清单',
  'report.format.manifest.description': '版本化 JSON 证据清单：捕获/文件/证书 SHA-256、告警、资产、IoC、裁决与限制说明',
  'report.format.manifestmd.label': '导出清单 Markdown',
  'report.format.manifestmd.description': '可读 Markdown 证据清单，包含证据指纹、裁决与披露限制',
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
  'help.step.upload': '在首页点击或拖拽上传 pcap / pcapng / snoop 文件，后台按批次解析并逐条写入数据库。',
  'help.step.open': '解析完成后点击“打开”进入工作区，可随时在顶部切换或上传其它抓包文件。',
  'help.step.navigate': '使用左侧导航浏览流量、应用层、安全研判、主机取证与分析报告等视图。',
  'help.step.report': '在“分析报告”页可预览汇总结果并导出 Markdown / HTML / JSON / CSV / PCAP / IoC / IoC CSV / 资产 CSV。',
  'help.filtersTitle': '显示过滤器',
  'help.filtersHint': '支持字段比较（==、!=、>、<、>=、<=）、子串匹配（contains）、正则匹配（matches "pattern"）、协议谓词以及 && / || / ! 组合；可点击数据包页的快捷 chips 快速填入。',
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
  'help.viewDesc.report': '报告预览与 Markdown/HTML/JSON/CSV/PCAP/IoC/IoC CSV/资产 CSV 导出',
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
  'help.filter.regex': 'HTTP 请求 URI 匹配正则 ^/api/',
  'help.shortcut.nav': '在数据包工作台中切换上一条 / 下一条数据包',
  'help.shortcut.apply': '在显示过滤器输入框中应用过滤表达式',
  'help.shortcut.esc': '关闭当前抽屉或弹层',
  'help.api.health': '服务健康检查',
  'help.api.captures': '列出捕获文件（分页/筛选）',
  'help.api.upload': '上传 pcap / pcapng / snoop 并排队解析',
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
  'app.http.col.transport': '传输',
  'app.http.col.preview': '响应预览',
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
  'app.tls.kpi.pqc': 'PQC 握手',
  'app.tls.kpi.sm': '国密握手',
  'app.tls.kpi.certTotal': '证书总数',
  'app.tls.kpi.selfSigned': '自签证书',
  'app.tls.col.version': '版本',
  'app.tls.col.cipher': '密码套件',
  'app.tls.col.keyExchange': '密钥交换',
  'app.tls.col.crypto': '算法特性',
  'app.tls.tag.pqc': 'PQC',
  'app.tls.tag.sm': '国密',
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
  'app.credentials.source.http_json': 'HTTP JSON',
  'app.credentials.source.http_digest': 'HTTP Digest',
  'app.credentials.source.http_auth': 'HTTP Authorization',
  'app.credentials.source.http_api_key': 'HTTP API Key',
  'app.credentials.source.http_param': 'HTTP 敏感参数',
  'app.credentials.source.token_jwt': 'JWT Token',
  'app.credentials.source.token_accesskey': '云 AccessKey',
  'app.credentials.source.sensitive_phone': '手机号',
  'app.credentials.source.sensitive_idcard': '身份证',
  'app.credentials.source.telnet': 'Telnet',
  'app.credentials.source.smtp': 'SMTP',
  'app.credentials.source.pop3': 'POP3',
  'app.credentials.source.imap': 'IMAP',
  'app.credentials.source.irc': 'IRC',
  'app.credentials.source.redis': 'Redis',
  'app.credentials.source.snmp': 'SNMP',
  'app.credentials.source.radius': 'RADIUS',
  'app.credentials.source.mqtt': 'MQTT',
  'app.credentials.source.ldap': 'LDAP',
  'app.credentials.source.ftp': 'FTP',
  'app.files.title': '提取的文件',
  'app.files.subtitle': '从 HTTP、TFTP、SMB 及 TLS 解密流量中提取（单文件上限 1 MiB）；点击下载获取原始字节',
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
  'app.tls.decrypt.subtitle': '导入 SSLKEYLOGFILE 或从 pcapng DSB 自动读取密钥，可解密 TLS 1.2 / 1.3 AES-GCM 与 ChaCha20-Poly1305 应用数据；支持 HTTP/1.1 与 HTTP/2 明文预览',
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
  'nav.intel': '威胁情报',
  'hosts.col.geo': '地理位置 / ASN',
  'hosts.col.internal': '内网',
  'intel.title': '威胁情报',
  'intel.subtitle': '对抓包中出现的 IP、域名、URL、TLS 指纹、证书、文件与哈希结合本地 IoC 库、白名单和 GeoIP/ASN 离线研判',
  'intel.loadError': '加载威胁情报失败',
  'intel.empty': '暂无威胁指标',
  'intel.kpi.total': '指标总数',
  'intel.kpi.local': '本地 IoC 命中',
  'intel.kpi.allowlisted': '白名单',
  'intel.kpi.internal': '内网 IP',
  'intel.kpi.public': '公网 IP',
  'intel.filter.kind': '类型',
  'intel.filter.level': '评级',
  'intel.filter.search': '过滤指标 / 信号 / 国家 / ASN',
  'intel.col.indicator': '指标',
  'intel.col.kind': '类型',
  'intel.col.level': '评级',
  'intel.col.score': '评分',
  'intel.col.confidence': '置信度',
  'intel.col.geo': '地理位置 / ASN',
  'intel.col.sources': '来源',
  'intel.col.signals': '信号 / 备注',
  'intel.col.external': '外部情报',
  'intel.libraries.iocs': '本地 IoC 库',
  'intel.libraries.allowlist': '白名单',
  'intel.libraries.geoip': 'GeoIP/ASN',
  'intel.libraries.mmdb': 'MMDB 库',
  'intel.libraries.count': '{count} 条',
  'intel.libraries.mmdbCount': '{count} 个数据库',
  'intel.import.iocs': '导入 IoC 库',
  'intel.import.allowlist': '导入白名单',
  'intel.import.geoip': '导入 GeoIP',
  'intel.import.mmdb': '导入 MMDB',
  'intel.import.title.iocs': '导入本地 IoC 库',
  'intel.import.title.allowlist': '导入本地白名单',
  'intel.import.title.geoip': '导入本地 GeoIP/ASN',
  'intel.import.placeholder.iocs': '每行一条，支持 IP / CIDR / 域名 / URL / 40 或 64 位十六进制哈希 / 32 位 JA3 / 文件名；# 或 // 开头为注释，可用逗号、分号或 Tab 分隔',
  'intel.import.placeholder.allowlist': '每行一条，支持 IP / CIDR / 域名 / URL / 哈希或文件名（自动识别）；# 或 // 开头为注释',
  'intel.import.placeholder.geoip': '每行：cidr,国家,国家代码,ASN,组织（支持引号与空列），例如 8.8.8.0/24,United States,US,AS15169,Google LLC',
  'intel.import.mode': '导入模式',
  'intel.import.mode.append': '追加',
  'intel.import.mode.replace': '替换',
  'intel.import.submit': '导入',
  'intel.import.cancel': '取消',
  'intel.import.success': '已导入 {imported} 条，跳过 {skipped} 条，当前共 {total} 条',
  'intel.import.error': '导入失败',
  'intel.clear.iocs': '清空 IoC 库',
  'intel.clear.allowlist': '清空白名单',
  'intel.clear.geoip': '清空 GeoIP',
  'intel.clear.success': '已清空',
  'intel.clear.error': '清空失败',
  'intel.refresh': '刷新',
  'intel.kind.all': '全部类型',
  'intel.kind.ip': 'IP',
  'intel.kind.domain': '域名',
  'intel.kind.url': 'URL',
  'intel.kind.hash': '哈希',
  'intel.kind.ja3': 'JA3',
  'intel.kind.ja4': 'JA4',
  'intel.kind.file': '文件',
  'intel.kind.cert': '证书',
  'intel.level.all': '全部评级',
  'intel.level.critical': '严重',
  'intel.level.high': '高危',
  'intel.level.medium': '中危',
  'intel.level.low': '低危',
  'intel.level.info': '信息',
  'intel.level.internal': '内网',
  'intel.level.clean': '正常',
  'intel.level.allow': '白名单',
  'intel.level.benign': '良性',
  'intel.col.verdict': '人工裁决',
  'intel.verdict.none': '无裁决',
  'intel.verdict.benign': '良性',
  'intel.verdict.suspicious': '可疑',
  'intel.verdict.malicious': '恶意',
  'intel.verdict.action': '设置裁决',
  'intel.verdict.title': '设置人工裁决',
  'intel.verdict.note': '备注（可选）',
  'intel.verdict.save': '保存裁决',
  'intel.verdict.cancel': '取消',
  'intel.verdict.success': '已保存人工裁决',
  'intel.verdict.error': '保存人工裁决失败',
} as const;

export type MessageKey = keyof typeof zh;

const en: Record<MessageKey, string> = {
  'app.subtitle': 'pcap analysis platform',
  'captures.loadError': 'Failed to load captures',
  'captures.empty': 'No capture files uploaded yet',
  'captures.help': 'Help',
  'upload.title': 'Click or drag pcap / pcapng / snoop files here to upload',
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
  'security.rule.tcp_syn_flood': 'TCP SYN Flood Suspicion',
  'security.rule.tcp_rst_flood': 'TCP RST Flood Suspicion',
  'security.rule.tcp_retransmission_burst': 'TCP Retransmission Burst',
  'security.rule.tcp_dup_ack_burst': 'TCP Duplicate ACK Burst',
  'security.rule.tcp_zero_window': 'TCP Zero Window Anomaly',
  'security.rule.tcp_gap_burst': 'TCP Sequence Gap Burst',
  'security.rule.malformed_packet': 'Malformed Packet',
  'security.rule.icmp_flood': 'ICMP Flood Suspicion',
  'security.rule.dns_nxdomain_burst': 'DNS NXDOMAIN Burst',
  'security.rule.dns_txt_burst': 'DNS TXT Query Burst',
  'security.rule.dns_suspicious_tld': 'Suspicious TLD Query',
  'security.rule.dns_excessive_query_length': 'Excessive DNS Query Length',
  'security.rule.http_directory_traversal': 'HTTP Directory Traversal Attempt',
  'security.rule.http_sql_injection': 'HTTP SQL Injection Attempt',
  'security.rule.http_xss_attempt': 'HTTP XSS Attempt',
  'security.rule.http_path_probe': 'HTTP Path Probe Suspicion',
  'security.rule.http_error_burst': 'HTTP Error Response Burst',
  'security.rule.http_sensitive_path_scan': 'HTTP Sensitive Path Scan',
  'security.rule.http_suspicious_method': 'Suspicious HTTP Method',
  'security.rule.http_large_upload': 'Large HTTP Upload',
  'security.rule.cert_weak_key': 'Weak Certificate Key Length',
  'security.rule.cert_sha1_signature': 'Weak Certificate Signature Algorithm',
  'security.rule.tls_ja3_known_bad': 'Known Malicious TLS Fingerprint',
  'security.rule.tls_sni_suspicious': 'Suspicious TLS SNI Domain',
  'security.rule.snmp_default_community': 'SNMP Default Community',
  'security.rule.telnet_plaintext': 'Telnet Plaintext Authentication',
  'security.rule.credential_high_volume': 'High-Volume Credential Activity',
  'security.rule.many_destinations': 'Host Contacting Many Destinations',
  'security.rule.dns_query_burst': 'DNS Query Burst',
  'security.rule.file_script_transfer': 'Script File Transfer',
  'security.rule.beacon_regular': 'Regular Beacon Callback',
  'security.rule.beacon_jitter': 'Jittered Beacon Callback',
  'security.rule.long_connection': 'Long-Lived Low-Volume Connection',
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
  'report.format.ioccsv.label': 'Export IoC CSV',
  'report.format.ioccsv.description': 'Security IoC indicators CSV with level/score/confidence/techniques',
  'report.format.assets.label': 'Export Assets CSV',
  'report.format.assets.description': 'Host inventory with Geo/ASN and asset risk scores as CSV',
  'report.format.manifest.label': 'Export Evidence Manifest',
  'report.format.manifest.description': 'Versioned JSON evidence manifest with capture/file/certificate SHA-256, alerts, assets, IoCs, verdicts and limits',
  'report.format.manifestmd.label': 'Export Manifest Markdown',
  'report.format.manifestmd.description': 'Readable Markdown evidence manifest with fingerprints, verdicts and disclosure limits',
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
  'help.step.upload': 'Click or drag pcap / pcapng / snoop files on the home page; the backend parses them in batches and stores each packet in the database.',
  'help.step.open': 'Once parsing finishes click "Open" to enter the workspace; you can switch or upload other captures from the top bar at any time.',
  'help.step.navigate': 'Use the left navigation to browse traffic, application, security, host forensics and analysis report views.',
  'help.step.report': 'Preview the summary and export Markdown / HTML / JSON / CSV / PCAP / IoC / IoC CSV / Assets CSV on the Analysis Report page.',
  'help.filtersTitle': 'Display Filters',
  'help.filtersHint': 'Supports field comparisons (==, !=, >, <, >=, <=), substring matching (contains), regex matching (matches "pattern"), protocol predicates and && / || / ! combinations; quick chips on the Packets page fill common filters.',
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
  'help.viewDesc.report': 'Report preview and Markdown/HTML/JSON/CSV/PCAP/IoC/IoC CSV/Assets CSV exports',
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
  'help.filter.regex': 'HTTP request URI matches regex ^/api/',
  'help.shortcut.nav': 'Move to the previous / next packet in the packet workbench',
  'help.shortcut.apply': 'Apply the display filter from the filter input',
  'help.shortcut.esc': 'Close the current drawer or popup',
  'help.api.health': 'Service health check',
  'help.api.captures': 'List captures (paged / filtered)',
  'help.api.upload': 'Upload pcap / pcapng / snoop and queue for parsing',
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
  'app.http.col.transport': 'Transport',
  'app.http.col.preview': 'Response Preview',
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
  'app.tls.kpi.pqc': 'PQC handshakes',
  'app.tls.kpi.sm': 'ShangMi handshakes',
  'app.tls.kpi.certTotal': 'Total certificates',
  'app.tls.kpi.selfSigned': 'Self-signed certificates',
  'app.tls.col.version': 'Version',
  'app.tls.col.cipher': 'Cipher Suite',
  'app.tls.col.keyExchange': 'Key Exchange',
  'app.tls.col.crypto': 'Algorithms',
  'app.tls.tag.pqc': 'PQC',
  'app.tls.tag.sm': 'ShangMi',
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
  'app.credentials.source.http_json': 'HTTP JSON',
  'app.credentials.source.http_digest': 'HTTP Digest',
  'app.credentials.source.http_auth': 'HTTP Authorization',
  'app.credentials.source.http_api_key': 'HTTP API Key',
  'app.credentials.source.http_param': 'HTTP Sensitive Param',
  'app.credentials.source.token_jwt': 'JWT Token',
  'app.credentials.source.token_accesskey': 'Cloud AccessKey',
  'app.credentials.source.sensitive_phone': 'Phone Number',
  'app.credentials.source.sensitive_idcard': 'ID Card',
  'app.credentials.source.telnet': 'Telnet',
  'app.credentials.source.smtp': 'SMTP',
  'app.credentials.source.pop3': 'POP3',
  'app.credentials.source.imap': 'IMAP',
  'app.credentials.source.irc': 'IRC',
  'app.credentials.source.redis': 'Redis',
  'app.credentials.source.snmp': 'SNMP',
  'app.credentials.source.radius': 'RADIUS',
  'app.credentials.source.mqtt': 'MQTT',
  'app.credentials.source.ldap': 'LDAP',
  'app.credentials.source.ftp': 'FTP',
  'app.files.title': 'Extracted Files',
  'app.files.subtitle': 'Extracted from HTTP, TFTP, SMB, and TLS-decrypted traffic (1 MiB per file max); click download to get the raw bytes',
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
  'app.tls.decrypt.subtitle': 'Import an SSLKEYLOGFILE or read pcapng DSB keys automatically to decrypt TLS 1.2 / 1.3 AES-GCM and ChaCha20-Poly1305 application data; HTTP/1.1 and HTTP/2 plaintext previews are available',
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
  'nav.intel': 'Threat Intel',
  'hosts.col.geo': 'Geo / ASN',
  'hosts.col.internal': 'Internal',
  'intel.title': 'Threat Intelligence',
  'intel.subtitle': 'Offline scoring of IPs, domains, URLs, TLS fingerprints, certificates, files and hashes using local IoC library, allowlist and GeoIP/ASN data',
  'intel.loadError': 'Failed to load threat intelligence',
  'intel.empty': 'No threat indicators',
  'intel.kpi.total': 'Total indicators',
  'intel.kpi.local': 'Local IoC matches',
  'intel.kpi.allowlisted': 'Allowlisted',
  'intel.kpi.internal': 'Internal IPs',
  'intel.kpi.public': 'Public IPs',
  'intel.filter.kind': 'Kind',
  'intel.filter.level': 'Level',
  'intel.filter.search': 'Filter indicator / signal / country / ASN',
  'intel.col.indicator': 'Indicator',
  'intel.col.kind': 'Kind',
  'intel.col.level': 'Level',
  'intel.col.score': 'Score',
  'intel.col.confidence': 'Confidence',
  'intel.col.geo': 'Geo / ASN',
  'intel.col.sources': 'Sources',
  'intel.col.signals': 'Signals / Notes',
  'intel.col.external': 'External Intel',
  'intel.libraries.iocs': 'Local IoC Library',
  'intel.libraries.allowlist': 'Allowlist',
  'intel.libraries.geoip': 'GeoIP / ASN',
  'intel.libraries.mmdb': 'MMDB Library',
  'intel.libraries.count': '{count} entries',
  'intel.libraries.mmdbCount': '{count} databases',
  'intel.import.iocs': 'Import IoC Library',
  'intel.import.allowlist': 'Import Allowlist',
  'intel.import.geoip': 'Import GeoIP',
  'intel.import.mmdb': 'Import MMDB',
  'intel.import.title.iocs': 'Import Local IoC Library',
  'intel.import.title.allowlist': 'Import Local Allowlist',
  'intel.import.title.geoip': 'Import Local GeoIP / ASN',
  'intel.import.placeholder.iocs': 'One per line: IP / CIDR / domain / URL / 40- or 64-hex hash / 32-hex JA3 / filename; lines starting with # or // are comments; comma, semicolon or tab separators allowed',
  'intel.import.placeholder.allowlist': 'One per line: IP / CIDR / domain / URL / hash or filename (auto-detected); lines starting with # or // are comments',
  'intel.import.placeholder.geoip': 'One per line: cidr,country,country_code,asn,org (quoted fields and empty columns allowed) e.g. 8.8.8.0/24,United States,US,AS15169,Google LLC',
  'intel.import.mode': 'Import Mode',
  'intel.import.mode.append': 'Append',
  'intel.import.mode.replace': 'Replace',
  'intel.import.submit': 'Import',
  'intel.import.cancel': 'Cancel',
  'intel.import.success': 'Imported {imported}, skipped {skipped}, {total} total',
  'intel.import.error': 'Import failed',
  'intel.clear.iocs': 'Clear IoC Library',
  'intel.clear.allowlist': 'Clear Allowlist',
  'intel.clear.geoip': 'Clear GeoIP',
  'intel.clear.success': 'Cleared',
  'intel.clear.error': 'Clear failed',
  'intel.refresh': 'Refresh',
  'intel.kind.all': 'All kinds',
  'intel.kind.ip': 'IP',
  'intel.kind.domain': 'Domain',
  'intel.kind.url': 'URL',
  'intel.kind.hash': 'Hash',
  'intel.kind.ja3': 'JA3',
  'intel.kind.ja4': 'JA4',
  'intel.kind.file': 'File',
  'intel.kind.cert': 'Certificate',
  'intel.level.all': 'All levels',
  'intel.level.critical': 'Critical',
  'intel.level.high': 'High',
  'intel.level.medium': 'Medium',
  'intel.level.low': 'Low',
  'intel.level.info': 'Info',
  'intel.level.internal': 'Internal',
  'intel.level.clean': 'Clean',
  'intel.level.allow': 'Allowlisted',
  'intel.level.benign': 'Benign',
  'intel.col.verdict': 'Verdict',
  'intel.verdict.none': 'No Verdict',
  'intel.verdict.benign': 'Benign',
  'intel.verdict.suspicious': 'Suspicious',
  'intel.verdict.malicious': 'Malicious',
  'intel.verdict.action': 'Set Verdict',
  'intel.verdict.title': 'Set Analyst Verdict',
  'intel.verdict.note': 'Note (optional)',
  'intel.verdict.save': 'Save Verdict',
  'intel.verdict.cancel': 'Cancel',
  'intel.verdict.success': 'Analyst verdict saved',
  'intel.verdict.error': 'Failed to save analyst verdict',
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
    expect(translate('zh', 'intel.verdict.malicious')).toBe('恶意');
    expect(translate('zh', 'intel.import.mmdb')).toBe('导入 MMDB');
    expect(translate('en', 'intel.libraries.mmdbCount', { count: '2' })).toBe('2 databases');
    expect(translate('en', 'intel.level.benign')).toBe('Benign');
    expect(translate('zh', 'security.rule.beacon_regular')).toBe('周期性信标回连');
    expect(translate('zh', 'help.filter.regex')).toBe('HTTP 请求 URI 匹配正则 ^/api/');
    expect(translate('en', 'report.format.ioccsv.label')).toBe('Export IoC CSV');
    expect(translate('zh', 'report.format.manifest.label')).toBe('导出证据清单');
    expect(translate('en', 'report.format.manifestmd.label')).toBe('Export Manifest Markdown');
    expect(translate('zh', 'security.rule.http_sql_injection')).toBe('HTTP SQL 注入尝试');
    expect(translate('en', 'security.rule.http_sql_injection')).toBe('HTTP SQL Injection Attempt');
    expect(translate('en', 'report.format.markdown.label')).toBe('Export Markdown');
    expect(translate('en', 'app.tls.tag.sm')).toBe('ShangMi');
    expect(translate('zh', 'app.tls.col.keyExchange')).toBe('密钥交换');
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
    expect(translate('zh', 'app.http.col.preview')).toBe('响应预览');
    expect(translate('en', 'app.http.col.transport')).toBe('Transport');
    expect(translate('zh', 'app.credentials.source.http_json')).toBe('HTTP JSON');
    expect(translate('en', 'app.credentials.source.sensitive_phone')).toBe('Phone Number');
    expect(translate('zh', 'app.credentials.source.redis')).toBe('Redis');
    expect(translate('en', 'app.credentials.source.snmp')).toBe('SNMP');
    expect(translate('zh', 'nav.intel')).toBe('威胁情报');
    expect(translate('en', 'intel.kind.domain')).toBe('Domain');
    expect(translate('zh', 'app.tls.decrypt.subtitle')).toContain('ChaCha20-Poly1305');
    expect(translate('en', 'app.tls.decrypt.subtitle')).toContain('pcapng DSB');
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

const MMDB_COUNTRY_FIXTURE_BASE64 =
  'AAABAAAYAAAYAAACAAADAAAYAAAYAAAEAAAYAAAFAAAYAAAGAAAHAAAYAAAYAAAIAAAYAAAJAAAKAAAYAAAYAAALAAAYAAAMAAAYAAANAAAOAAAYAAAPAAAYAAAQAAAYAAAYAAARAAAYAAASAAATAAAYAAAYAAAUAAAYAAAVAAAWAAAYAAAXAAAYAAAoAAAYAAAAAAAAAAAAAAAAAAAAAOFHY291bnRyeeJIaXNvX2NvZGVCVExFbmFtZXPhQmVuSFRlc3RsYW5kq83vTWF4TWluZC5jb23mS2J1aWxkX2Vwb2NoCAIAAAAAZVPxAE1kYXRhYmFzZV90eXBlUEdlb0xpdGUyLUNvdW50cnlLZGVzY3JpcHRpb27hQmVuT2FjYXBhIHRlc3QgbW1kYkppcF92ZXJzaW9uogAESm5vZGVfY291bnTEAAAAGEtyZWNvcmRfc2l6ZaIAGA==';
const MMDB_ASN_FIXTURE_BASE64 =
  'AAABAAAYAAAYAAACAAADAAAYAAAYAAAEAAAYAAAFAAAYAAAGAAAHAAAYAAAYAAAIAAAYAAAJAAAKAAAYAAAYAAALAAAYAAAMAAAYAAANAAAOAAAYAAAPAAAYAAAQAAAYAAAYAAARAAAYAAASAAATAAAYAAAYAAAUAAAYAAAVAAAWAAAYAAAXAAAYAAAoAAAYAAAAAAAAAAAAAAAAAAAAAOJYYXV0b25vbW91c19zeXN0ZW1fbnVtYmVyCAIAAAAAAAD8AF0BYXV0b25vbW91c19zeXN0ZW1fb3JnYW5pemF0aW9uSE1NREIgT3Jnq83vTWF4TWluZC5jb23mS2J1aWxkX2Vwb2NoCAIAAAAAZVPxAE1kYXRhYmFzZV90eXBlTEdlb0xpdGUyLUFTTktkZXNjcmlwdGlvbuFCZW5PYWNhcGEgdGVzdCBtbWRiSmlwX3ZlcnNpb26iAARKbm9kZV9jb3VudMQAAAAYS3JlY29yZF9zaXplogAY';

export function buildMMDBCountry(): Buffer {
  return Buffer.from(MMDB_COUNTRY_FIXTURE_BASE64, 'base64');
}

export function buildMMDBASN(): Buffer {
  return Buffer.from(MMDB_ASN_FIXTURE_BASE64, 'base64');
}

function tlsCryptoClientHello(sniName: string, ciphers: number[], groups: number[], sigAlgs: number[]): Buffer {
  const sniRaw = Buffer.from(sniName, 'ascii');
  const sniList = Buffer.alloc(5);
  sniList.writeUInt16BE(sniRaw.length + 3, 0);
  sniList[2] = 0;
  sniList.writeUInt16BE(sniRaw.length, 3);
  const sni = tlsExtension(0, Buffer.concat([sniList, sniRaw]));
  const groupsBody = Buffer.alloc(2 + groups.length * 2);
  groupsBody.writeUInt16BE(groups.length * 2, 0);
  groups.forEach((g, i) => groupsBody.writeUInt16BE(g, 2 + i * 2));
  const sigBody = Buffer.alloc(2 + sigAlgs.length * 2);
  sigBody.writeUInt16BE(sigAlgs.length * 2, 0);
  sigAlgs.forEach((v, i) => sigBody.writeUInt16BE(v, 2 + i * 2));
  const versions = tlsExtension(43, Buffer.from([4, 0x03, 0x04, 0x03, 0x03]));
  const extensions = Buffer.concat([sni, tlsExtension(10, groupsBody), tlsExtension(13, sigBody), versions]);
  const body = Buffer.alloc(2 + 32 + 1 + 2 + ciphers.length * 2 + 1 + 1 + 2);
  body.writeUInt16BE(0x0303, 0);
  body[34] = 0;
  body.writeUInt16BE(ciphers.length * 2, 35);
  ciphers.forEach((c, i) => body.writeUInt16BE(c, 37 + i * 2));
  body[37 + ciphers.length * 2] = 1;
  body[38 + ciphers.length * 2] = 0;
  body.writeUInt16BE(extensions.length, 39 + ciphers.length * 2);
  return tlsRecord(tlsHandshake(1, Buffer.concat([body, extensions])));
}

function tlsCryptoServerHello(cipher: number, group: number): Buffer {
  const helloBody = Buffer.alloc(2 + 32 + 1 + 2 + 1 + 2);
  helloBody.writeUInt16BE(0x0303, 0);
  helloBody[34] = 0;
  helloBody.writeUInt16BE(cipher, 35);
  helloBody[37] = 0;
  const keyShare = Buffer.alloc(6);
  keyShare.writeUInt16BE(group, 0);
  keyShare.writeUInt16BE(2, 2);
  keyShare[4] = 1;
  keyShare[5] = 2;
  const extensions = Buffer.concat([
    tlsExtension(43, Buffer.from([0x03, 0x04])),
    tlsExtension(51, keyShare),
  ]);
  helloBody.writeUInt16BE(extensions.length, 38);
  return tlsRecord(tlsHandshake(2, Buffer.concat([helloBody, extensions])));
}

export function buildTLSCryptoPcap(): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);
  const clientIP = ipv4(10, 0, 0, 1);
  const serverIP = ipv4(10, 0, 0, 2);
  const frame = (src: Buffer, dst: Buffer, sport: number, dport: number, seq: number, payload: Buffer, id: number) => {
    const tcp = tcpHeader(sport, dport, seq, 0x18);
    const ip = ipv4Header(6, src, dst, 20 + tcp.length + payload.length, id);
    return ethernet(Buffer.concat([ip, tcp, payload]));
  };
  const pqcClient = tlsCryptoClientHello('pqc.example', [0x1301, 0x1302], [0x11ec, 0x001d], [0x0904, 0x0403]);
  const pqcServer = tlsCryptoServerHello(0x1302, 0x11ec);
  const smClient = tlsCryptoClientHello('sm.example', [0x00c6], [0x0029], [0x0708]);
  const smServer = tlsCryptoServerHello(0x00c6, 0x0029);
  const frames = [
    frame(clientIP, serverIP, 41000, 443, 1000, pqcClient, 1),
    frame(serverIP, clientIP, 443, 41000, 2000, pqcServer, 2),
    frame(clientIP, serverIP, 41001, 443, 3000, smClient, 3),
    frame(serverIP, clientIP, 443, 41001, 4000, smServer, 4),
  ];
  const records: Buffer[] = [globalHeader];
  frames.forEach((data, index) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + index + 1, 0);
    header.writeUInt32LE(0, 4);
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
import { buildBeaconPcap, buildCredsPcap, buildDemoPcap, buildSnoopPcap, buildDSBChaChaPcapng, buildExtendedPcap, buildFlowsPcap, buildHostsPcap, buildHTTP2Pcap, buildMMDBASN, buildMMDBCountry, buildProtocolsPcap, buildSecurityPcap, buildTLSDecryptPcap, buildTLSHTTP1ForensicsPcap, buildTLSHTTP1GzipPcap, buildTLSCryptoPcap, buildTLSPcap, HTTP2_KEYLOG, TLS_DECRYPT_KEYLOG, TLS_HTTP1_FORENSICS_KEYLOG, TLS_HTTP1_GZIP_KEYLOG } from './fixtures';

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

  const manifest = await download('导出证据清单');
  expect(manifest.suggestedFilename()).toMatch(/^capture-\d+-manifest\.json$/);
  const manifestJson = JSON.parse(await readFile((await manifest.path()) as string, 'utf8'));
  expect(manifestJson.schema).toBe('acapa-evidence-manifest/1');
  expect(manifestJson.capture.sha256).toBe(report.capture.sha256);
  expect(manifestJson.counts.alerts).toBe(9);
  expect(manifestJson.alerts).toHaveLength(9);
  expect(manifestJson.files).toHaveLength(1);
  expect(manifestJson.files[0].sha256).toBe(report.files.items[0].sha256);
  expect(manifestJson.counts.credentials).toBe(1);
  expect(manifestJson.verdicts).toEqual([]);
  expect(manifestJson.limits.notes.length).toBeGreaterThan(0);
  expect(manifestJson.limits.truncated).toBe(false);
  expect(manifestJson).not.toHaveProperty('credentials');

  const manifestMd = await download('导出清单 Markdown');
  expect(manifestMd.suggestedFilename()).toMatch(/^capture-\d+-manifest\.md$/);
  const manifestMdText = await readFile((await manifestMd.path()) as string, 'utf8');
  expect(manifestMdText).toContain('# 证据清单：report.pcap');
  expect(manifestMdText).toContain('acapa-evidence-manifest/1');
  expect(manifestMdText).toContain(report.capture.sha256);
  expect(manifestMdText).toContain('payload.exe');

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
  const mmdbInput = card.locator('input[type="file"]');
  await mmdbInput.setInputFiles({
    name: 'GeoLite2-Country.mmdb',
    mimeType: 'application/octet-stream',
    buffer: buildMMDBCountry(),
  });
  const mmdbRow = rows.filter({ hasText: '93.184.216.34' });
  await expect(mmdbRow).toContainText('Testland');
  await mmdbInput.setInputFiles({
    name: 'GeoLite2-ASN.mmdb',
    mimeType: 'application/octet-stream',
    buffer: buildMMDBASN(),
  });
  await expect(mmdbRow).toContainText('AS64512');
  await expect(mmdbRow).toContainText('MMDB Org');
  await expect(card).toContainText('MMDB 库: 2 个数据库');
  await expect(rows).toHaveCount(6);
  const geoRow = rows.filter({ hasText: '8.8.8.8' });
  await expect(geoRow).toContainText('United States');
  await expect(geoRow).toContainText('AS15169');
  await expect(geoRow).toContainText('Google LLC');
  await expect(rows.filter({ hasText: 'example.com' }).first()).toContainText('严重');
  await expect(rows.filter({ hasText: '10.0.0.1' })).toContainText('白名单');
  await expect(card.locator('.kpi-grid')).toContainText('指标总数');

  const allowRow = rows.filter({ hasText: '10.0.0.1' });
  await allowRow.getByRole('button', { name: '设置裁决' }).click();
  const verdictDialog = page.getByRole('dialog');
  await expect(verdictDialog).toContainText('设置人工裁决');
  await verdictDialog.locator('.ant-select').click();
  await page.locator('.ant-select-item-option', { hasText: '恶意' }).click();
  await verdictDialog.locator('textarea').fill('manual analyst review');
  await verdictDialog.getByRole('button', { name: '保存裁决' }).click();
  await expect(verdictDialog).toHaveCount(0);
  await expect(rows.filter({ hasText: '10.0.0.1' })).toContainText('恶意');
  await expect(rows.filter({ hasText: '10.0.0.1' })).toContainText('严重');
  await expect(rows.filter({ hasText: '10.0.0.1' })).toContainText('manual analyst review');
  await rows.filter({ hasText: '10.0.0.1' }).getByRole('button', { name: '设置裁决' }).click();
  const clearDialog = page.getByRole('dialog');
  await clearDialog.locator('.ant-select').click();
  await page.locator('.ant-select-item-option', { hasText: '无裁决' }).click();
  await clearDialog.getByRole('button', { name: '保存裁决' }).click();
  await expect(clearDialog).toHaveCount(0);
  await expect(rows.filter({ hasText: '10.0.0.1' })).toContainText('白名单');

  await nav.getByText('主机清单', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/hosts$/);
  const hostCard = page.locator('.ant-card', { hasText: '主机清单与取证' });
  await expect(hostCard.locator('.packet-table')).toContainText('United States');
  await expect(hostCard.locator('.packet-table')).toContainText('AS15169');
  await expect(hostCard.locator('.packet-table')).toContainText('Testland');
  await expect(hostCard.locator('.packet-table')).toContainText('MMDB Org');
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

test('detect PQC and ShangMi TLS handshakes', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'tls-crypto.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildTLSCryptoPcap(),
  });
  const row = page.locator('tr', { hasText: 'tls-crypto.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('4', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('TLS / 证书', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/tls$/);
  const tlsCard = page.locator('.ant-card', { hasText: 'TLS 分析' });
  await expect(tlsCard.locator('.kpi-grid')).toContainText('PQC 握手');
  await expect(tlsCard.locator('.kpi-grid')).toContainText('国密握手');
  const rows = tlsCard.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(2);
  const pqcRow = rows.filter({ hasText: 'pqc.example' });
  await expect(pqcRow).toContainText('X25519MLKEM768');
  await expect(pqcRow).toContainText('PQC');
  await expect(pqcRow).toContainText('15af977ce25de452b96affa2addb1036');
  const smRow = rows.filter({ hasText: 'sm.example' });
  await expect(smRow).toContainText('curveSM2');
  await expect(smRow).toContainText('国密');
  await expect(smRow).toContainText('0x00c6');
  await expect(smRow).toContainText('5d6883ba3e9763ab4fd750f5ca55e50c');
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && npx tsc --noEmit`

Expected: FAIL（缺少 `ja3s/key_exchange/pqc_support/sm_support` 等字段与 TLS 文案键）。

- [ ] **Step 3: 实现说明**

本任务前端实现已在上一步完整给出，无额外实现文件；后端 Task 1 提供新字段。

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && npm test -- --run && npm run build && npm run e2e`

Expected: PASS（Vitest 25/98；Playwright 26/26 通过，含新增 `detect PQC and ShangMi TLS handshakes`）。

- [ ] **Step 5: 提交**

```bash
git add web/src/api/types.ts web/src/pages/workspace/AppTLS/index.tsx web/src/lib/app.test.ts web/src/i18n/messages.ts web/src/i18n/messages.test.ts web/e2e/fixtures.ts web/e2e/acceptance.spec.ts
git commit -m "feat: show TLS JA3S and PQC/ShangMi metadata in UI and e2e"
```

### 执行后修订

按 Subagent-driven 方式在 worktree `tls-ja3s-pqc` 执行 2 个任务并 fast-forward 合并到本地 `main`。实现提交：`844f8fc`（Task 1 TLS JA3S/key_share/PQC 与国密编码识别、迁移 013、持久化/报告与测试）、`462f134`（Task 2 TLS 页 JA3S/密钥交换/算法特性与 KPI、`tls-crypto.pcap` 夹具与第 26 个验收）。任务评审 Task 1 Spec PASS / Quality PASS、Task 2 Spec PASS / Quality PASS；整分支终审 No Critical / No Important，Ready to merge Yes（记录 Minor 可选后续：store 测试未独立覆盖仅客户端 PQC/SM 提示、升级测试未插入 pre-013 行验证默认值、JA3S 未单独测 GREASE、第 26 个 e2e 包数断言与 KPI 数值可加强）。合并后 `main` 代码提交 `462f134`；本计划文件代码块与实现一致无需改写，spec §17.34 与路线图同步更新。

### 最终验证（合并后 main，`462f134`）

- 后端：`gofmt -l internal cmd` 无输出，`go vet ./...` 通过，`go test ./...` 全部包通过（顶层 452 个测试 PASS；新增 `TestParseTLSJA3SAndCryptoMetadata`、`TestTLSReportJA3SAndCryptoFlags`，扩展 `TestReportMarkdown`）。
- 前端：`npx tsc --noEmit` 通过，Vitest 25 文件/98 测试通过，Playwright 26/26 通过（新增 `detect PQC and ShangMi TLS handshakes`）。
