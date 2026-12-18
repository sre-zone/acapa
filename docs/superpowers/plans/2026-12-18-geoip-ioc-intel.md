# GeoIP/ASN、本地 IoC 库与威胁情报页面（阶段 6d-3）Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 对标 PacketLens 威胁研判：新增本地 GeoIP/ASN、本地 IoC 库、白名单的可导入离线数据与评分引擎，提供每捕获威胁指标报告（IP/域名/URL/JA3/JA4/证书/哈希/文件，结合安全告警、本地 IoC 命中、白名单、内网/公网与 GeoIP 富化，以及外部情报查询链接），并在主机清单展示 GeoIP/ASN 列、前端新增“威胁情报”页面与第 23 个 Playwright 验收。

**Architecture:** 新增纯 Go 包 `internal/intel`（自动识别 IPv4/IPv6/CIDR/域名/URL/哈希/JA3/文件，解析 CSV/TSV/注释清单与 `cidr,country,country_code,asn,org` GeoIP 清单，CIDR 最长前缀匹配与内网分类，本地 IoC/白名单匹配）；迁移 `010_intel.sql` 增加全局 `intel_iocs`/`intel_allowlist`/`intel_geo` 表；`internal/store/intel.go` 提供追加/替换导入与清空、从 capture_hosts/DNS/HTTP/TLS/证书/提取文件构建指标集，结合 `SecurityReport` IoC 结果与本地库计算 level/score/confidence/signals/techniques/external URLs，分页筛选返回 `IntelReport`；`HostStats` 读取 GeoIP 表补全主机国家/ASN/组织/内网字段；API 新增 `GET /api/v1/captures/{id}/intel` 与全局 `POST/DELETE /api/v1/intel/{iocs,allowlist,geoip}`；前端新增 `api/intel.ts`、`lib/intel.ts`、威胁情报页与路由/导航/中英词典、主机清单 Geo/ASN 列，e2e 新增第 23 个用例。**不新增任何 Go/前端依赖，新增数据库迁移 010（仅新表）**。

**Tech Stack:** Go 1.27 标准库（`net/netip`、`regexp`、`net/url`、`database/sql`）+ 既有 SQLite/security/store/api + React 19/TypeScript/antd 6 + Playwright。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md` 第 17.26 节（阶段 6d-3），以及第 17.8 节主机清单与第 17.9 节安全研判模型。

**验证记录:** 计划中的代码块在仓库外临时副本按任务重放：任务 1–4 的 RED/GREEN 检查点按预期（Go 编译/断言、Vitest 模块缺失/断言 RED→GREEN，并跑通第 23 个 e2e）；Go 顶层 `--- PASS` 最终为 408（起点 402，新增 6 个测试：intel 4、store 1、api 1）；Vitest 25 个文件 98 个通过；Playwright 23 个验收通过（约 1.4 分钟）。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 17.26.1 `internal/intel` 清单解析、自动识别、匹配、GeoIP 与内网分类 | 任务 1 |
| 17.26.2 迁移 010、本地库导入/清空、IntelReport 构建与 HostStats GeoIP 富化 | 任务 2 |
| 17.26.3 Intel 报告与库导入/清空 API | 任务 3 |
| 17.26.4 威胁情报页、主机 Geo/ASN 列、导航/词典与第 23 个 Playwright 验收 | 任务 4 |

## Global Constraints

- 新增 Go 源文件（含 `_test.go`）必须带现有脚手架的 MIT 许可头；修改的 Go 文件保持既有格式与许可头；`web/` 文件不加许可头；默认不写代码注释（除非解释非显然约束）。
- 不新增任何 Go/前端依赖；`go.mod`/`go.sum`/`web/pnpm-lock.yaml`/`web/package.json` 不修改；新增迁移 `010_intel.sql` 仅创建 `intel_iocs`/`intel_allowlist`/`intel_geo` 三张新表与索引，不修改既有表；既有 9 个迁移的数据保持兼容。
- 提交信息用英文 `feat:`；每次只 `git add` 任务列出的文件；构建/e2e 产物（`internal/webui/dist/` 除 `.gitkeep`、`web/.e2e-data`、`web/test-results`、`web/playwright-report`、`web/tsconfig.tsbuildinfo`、`web/node_modules`）不入库。
- 后端：`gofmt -l internal cmd` 无输出、`go vet ./...` 无输出、`go test -count=1 ./...` 全通过；API 错误文案保持英文；既有 API 路径/字段语义不变，仅新增 `/api/v1/captures/{id}/intel`、`/api/v1/intel/{iocs,allowlist,geoip}` 与 `HostStat` 字段 `country`/`country_code`/`asn`/`org`/`internal`。
- 前端：`npx tsc --noEmit`、`pnpm test`、`pnpm build`、`pnpm e2e` 通过；既有 22 个 Playwright 用例不回归；新 i18n 键中英成对；新 e2e 为第 23 个中文用例。
- 本地库范围：本地 IoC/白名单/GeoIP 为全局表（跨捕获共享）；`ParseList` 支持每行一条，按 `, ; Tab |` 分词并逐字段自动识别 IPv4/IPv6/CIDR/URL/32 位 JA3/40/64 位哈希/常见后缀文件/域名，忽略 `#`/`//` 注释，非法行计入 skipped；`ParseGeoIP` 解析 `cidr,国家,国家代码,ASN,组织`（表头/非法行跳过，单 IP 转为 /32 或 /128，按 `intel_geo` 导入顺序保留并在查询时按前缀长度排序最长匹配）；IoC 匹配 IP 支持精确与 CIDR、域名支持精确与父域后缀、其他类型按值大小写不敏感相等；白名单匹配同规则并优先于本地 IoC 将指标置为 `allow`、score 0、confidence 100；内网分类覆盖 Private/Loopback/Link-Local/Multicast/Unspecified。
- Intel 报告范围：指标来源于 `capture_hosts` IP、DNS qname、HTTP host（去端口）与 `http://host+uri` URL、TLS SNI/JA3/JA4、证书 SHA-256 与 SubjectCN（去通配符）、`FileReport` 文件名与 SHA-256；合并同 kind+value 来源；结合 `SecurityReport` IoC 的 level/score/confidence/signals/techniques；本地 IoC 命中强制 level `critical`/score 100/confidence 95 并追加 `local_ioc`；白名单追加 `allowlisted` 并覆盖为 `allow`；内网指标未命中时 level `internal`/confidence 50 并追加 `internal`；其余 level `clean`/confidence 30；外部情报仅生成查询链接（AbuseIPDB/VirusTotal/Shodan/URLhaus），不发起网络请求；排序按 level 严重度序（critical/high/medium/low/info/internal/clean/allow）→ score 降序 → value → kind；过滤支持 kind/level/q（大小写不敏感包含 value/kind/level/country/code/asn/org/local_note/sources/signals）；`limit<=0` 返回汇总与空 `items` 非 nil 数组；缺失捕获 `ErrNotFound`。
- 导入 API：POST JSON `{text, mode}`（`mode` 为空/append 追加，replace 替换，其他 400）；空文本、无有效条目或无效模式返回 400 `bad_request`；body 上限 1MiB；DELETE 清空对应库；返回 `{imported, skipped, total}`。无鉴权、无缓存（每次报告即时构建）。
- 限制：GeoIP 采用本地 CSV/TSV 规则而非 MMDB 二进制；外部情报只提供查询链接，不调用第三方 API；Intel 报告指标最多采集 hosts 20000、DNS/HTTP 各 5000、files 1000；不做评分持久化/手动裁决；不修改安全规则/告警抑制（白名单只影响情报评分）；无缓存。

## Review Focus

以下是主流程测试不会自然覆盖、但很容易出错的输入或情形。每一条都在对应任务里补了测试。

1. **清单解析与匹配边界**：`DetectKind` 对 IPv4/IPv6/CIDR/域名/URL/32 位 JA3/64 位哈希/文件后缀/非法文本的识别（`.com` 域名不能被误判为文件）；CSV/TSV/分号/管道分词与注释/非法行 skipped；IoC 精确/CIDR/父域匹配与大小写不敏感；GeoIP 表头/非法行跳过、最长前缀优先（/32 覆盖 /24）、单 IP 转前缀、内网分类。测试在任务 1 的 `TestDetectKind`/`TestParseList`/`TestMatchList`/`TestParseGeoIPAndLookup`。
2. **库导入与报告聚合**：append/replace/clear 对总数与结果计数正确；IntelReport 合并多来源（DNS+HTTP/cert CN 合并）、本地 IoC 覆盖为 critical/100、白名单覆盖为 allow、内网 Private 与公网 GeoIP 国家/ASN/组织、安全告警（payload.exe suspicious_file）为文件/哈希提供 high 级 signals/techniques、外部查询链接存在；kind/level/q 过滤与分页/limit 0/缺失捕获；HostStats 返回 geo/internal 字段；迁移 010 新表与既有迁移次数。测试在任务 2 的 `TestImportAndIntelReport` 与 `store_test.go` 更新。
3. **API 契约**：GET intel 状态 200、limit/offset 校验 400、缺失捕获 404；POST 三库正常、空文本/无效模式/无有效条目 400、GET 方法 405；DELETE 清空；响应 JSON 结构与字段。测试在任务 3 的 `TestIntelEndpoints`。
4. **前端标签/过滤/展示**：intel kind/level 中英标签、颜色、未知回退、Geo 文本格式化；主机清单搜索覆盖 country/asn/org 与 Geo 列；威胁情报页 KPI、表格、筛选、导入弹窗替换/追加与成功提示；既有组件测试与主机夹具更新。测试在任务 4 的 `lib/intel.test.ts`、`lib/hosts.test.ts`、`messages.test.ts`。
5. **端到端互操作**：`buildDemoPcap(3)` 上传 `intel.pcap` → 威胁情报页导入 GeoIP（替换）`8.8.8.0/24,United States,US,AS15169,Google LLC`、导入 IoC（替换）`example.com`、导入白名单（替换）`10.0.0.1` → 6 行指标中 example.com 为严重、8.8.8.8 显示 United States/AS15169/Google LLC、10.0.0.1 显示白名单、KPI 指标总数；切换到主机清单页表格显示 United States/AS15169；既有 22 个 e2e 不回归，全站语言用例补 Intel 页面。测试在任务 4。

---

### Task 1: 本地情报解析与匹配包

**Files:**
- Create: `internal/intel/intel.go`
- Create: `internal/intel/intel_test.go`

**Interfaces:**
- Consumes: Go 标准库 `net/netip`、`regexp`、`path/filepath`、`sort`、`strings`。
- Produces: `DetectKind(value string) string`、`ParseList(text string) ([]IoCInput, int)`、`MatchList(entries []IoCInput, kind, value string) (bool, string)`、`ParseGeoIP(text string) ([]GeoEntry, int)`、`NewGeoDB(entries []GeoEntry) GeoDB`、`GeoDB.Lookup(ip string) (GeoInfo, bool)`、`ClassifyIP(ip string) (bool, string)`；常量 `KindIP/KindDomain/KindURL/KindHash/KindJA3/KindJA4/KindFile/KindCert`。

先写失败测试确认 RED，再实现确认 GREEN。

- [ ] **Step 1: 写失败测试**

`internal/intel/intel_test.go`（完整文件）：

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

package intel

import (
	"testing"

	"net/netip"
)

func TestDetectKind(t *testing.T) {
	cases := map[string]string{
		"8.8.8.8":                          KindIP,
		"2001:db8::1":                      KindIP,
		"10.0.0.0/8":                       KindIP,
		"evil.example":                     KindDomain,
		"http://bad.example/path":          KindURL,
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": KindJA3,
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": KindHash,
		"payload.exe":      KindFile,
		"not an indicator": "",
	}
	for input, want := range cases {
		if got := DetectKind(input); got != want {
			t.Errorf("DetectKind(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestParseList(t *testing.T) {
	text := `# comment
8.8.8.8
10.20.0.0/16, evil.example
http://bad.example/a; aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa | e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
not-valid !!
`
	got, skipped := ParseList(text)
	if len(got) != 6 || skipped != 1 {
		t.Fatalf("ParseList = %+v skipped=%d", got, skipped)
	}
	wantKinds := []string{KindIP, KindIP, KindDomain, KindURL, KindJA3, KindHash}
	for i, kind := range wantKinds {
		if got[i].Kind != kind {
			t.Errorf("entry %d kind = %q, want %q", i, got[i].Kind, kind)
		}
	}
}

func TestMatchList(t *testing.T) {
	entries := []IoCInput{
		{Kind: KindIP, Value: "10.20.0.0/16"},
		{Kind: KindIP, Value: "8.8.8.8"},
		{Kind: KindDomain, Value: "evil.example"},
		{Kind: KindHash, Value: "abc"},
	}
	if ok, why := MatchList(entries, KindIP, "10.20.1.5"); !ok || why != "cidr:10.20.0.0/16" {
		t.Errorf("cidr match = %v %q", ok, why)
	}
	if ok, _ := MatchList(entries, KindIP, "8.8.8.8"); !ok {
		t.Error("exact ip did not match")
	}
	if ok, _ := MatchList(entries, KindIP, "8.8.4.4"); ok {
		t.Error("wrong ip matched")
	}
	if ok, why := MatchList(entries, KindDomain, "a.b.evil.example"); !ok || why != "domain:evil.example" {
		t.Errorf("subdomain match = %v %q", ok, why)
	}
	if ok, _ := MatchList(entries, KindHash, "ABC"); !ok {
		t.Error("hash did not match case-insensitively")
	}
}

func TestParseGeoIPAndLookup(t *testing.T) {
	text := `cidr,country,country_code,asn,org
8.8.8.0/24,United States,US,AS15169,Google LLC
8.8.8.8,United States,US,AS15169,Google Specific
bad-line
10.0.0.0/8,Private,PRIVATE,AS0,LAN
`
	entries, skipped := ParseGeoIP(text)
	if len(entries) != 3 || skipped != 2 {
		t.Fatalf("ParseGeoIP entries=%+v skipped=%d", entries, skipped)
	}
	db := NewGeoDB(entries)
	if info, ok := db.Lookup("8.8.8.8"); !ok || info.Org != "Google Specific" || info.ASN != "AS15169" {
		t.Errorf("longest prefix lookup = %+v %v", info, ok)
	}
	if info, ok := db.Lookup("8.8.8.9"); !ok || info.Org != "Google LLC" || info.CountryCode != "US" {
		t.Errorf("cidr lookup = %+v %v", info, ok)
	}
	if _, ok := db.Lookup("1.1.1.1"); ok {
		t.Error("unexpected geo match for 1.1.1.1")
	}
	if internal, label := ClassifyIP("192.168.1.1"); !internal || label != "Private" {
		t.Errorf("private classify = %v %q", internal, label)
	}
	if internal, _ := ClassifyIP("8.8.8.8"); internal {
		t.Error("public IP classified internal")
	}
}

func TestParseGeoIPQuotedAndEmptyFields(t *testing.T) {
	text := `cidr,country,country_code,asn,org
8.8.8.0/24,United States,,AS15169,Google LLC
1.1.1.0/24,,AU,AS13335,"Cloudflare, Inc."
9.9.9.0/24;Germany;DE;AS19281;Quad9;9
2001:db8::/32	Testland	TL	AS64500	Test Org
`
	entries, skipped := ParseGeoIP(text)
	if len(entries) != 4 || skipped != 1 {
		t.Fatalf("ParseGeoIP entries=%+v skipped=%d", entries, skipped)
	}
	if e := entries[0]; e.Country != "United States" || e.CountryCode != "" || e.ASN != "AS15169" || e.Org != "Google LLC" {
		t.Errorf("empty middle field shifted = %+v", e)
	}
	if e := entries[1]; e.Country != "" || e.CountryCode != "AU" || e.ASN != "AS13335" || e.Org != "Cloudflare, Inc." {
		t.Errorf("quoted org = %+v", e)
	}
	if e := entries[2]; e.Country != "Germany" || e.CountryCode != "DE" || e.Org != "Quad9;9" {
		t.Errorf("semicolon record = %+v", e)
	}
	if e := entries[3]; e.Country != "Testland" || e.CountryCode != "TL" || e.Org != "Test Org" {
		t.Errorf("tab record = %+v", e)
	}
}

func TestMatcherAndGeoDBIndexes(t *testing.T) {
	m := NewMatcher([]IoCInput{
		{Kind: KindIP, Value: "10.0.0.0/8"},
		{Kind: KindIP, Value: "10.20.0.0/16"},
		{Kind: KindIP, Value: "8.8.8.8"},
		{Kind: KindDomain, Value: "evil.example"},
		{Kind: KindHash, Value: "abc"},
	})
	if ok, why := m.Match(KindIP, "10.20.1.5"); !ok || why != "cidr:10.20.0.0/16" {
		t.Errorf("longest cidr match = %v %q", ok, why)
	}
	if ok, why := m.Match(KindIP, "8.8.8.8"); !ok || why != "ip:8.8.8.8" {
		t.Errorf("exact ip match = %v %q", ok, why)
	}
	if ok, why := m.Match(KindDomain, "a.b.evil.example"); !ok || why != "domain:evil.example" {
		t.Errorf("domain suffix match = %v %q", ok, why)
	}
	if ok, _ := m.Match(KindHash, "ABC"); !ok {
		t.Error("hash match should be case-insensitive")
	}
	if ok, _ := m.Match(KindDomain, "notexample.com"); ok {
		t.Error("domain suffix matched unrelated domain")
	}
	db := NewGeoDB([]GeoEntry{
		{Prefix: mustPrefix(t, "2001:db8::/32"), Country: "Testland", CountryCode: "TL"},
		{Prefix: mustPrefix(t, "2001:db8:1::/48"), Country: "Innerland", CountryCode: "IN"},
	})
	if info, ok := db.Lookup("2001:db8:1::5"); !ok || info.CountryCode != "IN" {
		t.Errorf("ipv6 longest prefix = %+v %v", info, ok)
	}
	if info, ok := db.Lookup("2001:db8:2::5"); !ok || info.CountryCode != "TL" {
		t.Errorf("ipv6 outer prefix = %+v %v", info, ok)
	}
}

func mustPrefix(t *testing.T, raw string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
```
- [ ] **Step 2: 运行测试确认 RED**

Run: `go test -count=1 ./internal/intel`

Expected: FAIL（包内符号尚未定义导致编译失败）。

- [ ] **Step 3: 实现**

`internal/intel/intel.go`（完整文件）：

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

package intel

import (
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	KindIP     = "ip"
	KindDomain = "domain"
	KindURL    = "url"
	KindHash   = "hash"
	KindJA3    = "ja3"
	KindJA4    = "ja4"
	KindFile   = "file"
	KindCert   = "cert"
)

var (
	domainRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?)+$`)
	splitRe  = regexp.MustCompile(`[,;\t|]+`)
	hexRe    = regexp.MustCompile(`^[0-9a-f]+$`)
	fileExts = map[string]bool{
		".exe": true, ".dll": true, ".bin": true, ".ps1": true, ".bat": true, ".cmd": true, ".js": true,
		".jar": true, ".msi": true, ".doc": true, ".docx": true, ".pdf": true, ".zip": true, ".txt": true,
		".sh": true, ".py": true, ".php": true, ".asp": true, ".aspx": true, ".jsp": true, ".vbs": true,
		".scr": true, ".so": true, ".elf": true, ".apk": true, ".iso": true, ".img": true,
	}
)

// IoCInput is one normalized indicator value imported from a local list.
type IoCInput struct {
	Kind  string
	Value string
}

// GeoEntry is one CIDR-to-country/ASN mapping imported from a local GeoIP list.
type GeoEntry struct {
	Prefix      netip.Prefix
	Country     string
	CountryCode string
	ASN         string
	Org         string
}

// GeoInfo is the resolved geo/ASN metadata of one IP address.
type GeoInfo struct {
	Country     string
	CountryCode string
	ASN         string
	Org         string
}

// DetectKind classifies a raw indicator string into a supported indicator kind.
func DetectKind(value string) string {
	v := strings.TrimSpace(value)
	if v == "" {
		return ""
	}
	if _, err := netip.ParseAddr(v); err == nil {
		return KindIP
	}
	if _, err := netip.ParsePrefix(v); err == nil {
		return KindIP
	}
	low := strings.ToLower(v)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return KindURL
	}
	if hexRe.MatchString(low) {
		switch len(low) {
		case 32:
			return KindJA3
		case 40, 64:
			return KindHash
		}
	}
	if !strings.ContainsAny(low, " /\\") && fileExts[filepath.Ext(low)] {
		return KindFile
	}
	if domainRe.MatchString(low) {
		return KindDomain
	}
	return ""
}

// ParseList parses a line-based local IoC or allowlist text, accepting CSV/TSV fields and comment lines.
func ParseList(text string) ([]IoCInput, int) {
	var out []IoCInput
	skipped := 0
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		found := false
		for _, field := range splitRe.Split(line, -1) {
			value := strings.Trim(strings.TrimSpace(field), `"'`)
			if value == "" {
				continue
			}
			if kind := DetectKind(value); kind != "" {
				out = append(out, IoCInput{Kind: kind, Value: value})
				found = true
			}
		}
		if !found {
			skipped++
		}
	}
	return out, skipped
}

// ParseGeoIP parses CSV/TSV lines of "cidr,country,country_code,asn,org".
func ParseGeoIP(text string) ([]GeoEntry, int) {
	var out []GeoEntry
	skipped := 0
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		fields, delim := splitGeoRecord(line)
		if len(fields) < 2 || strings.EqualFold(fields[0], "cidr") || strings.EqualFold(fields[0], "network") {
			skipped++
			continue
		}
		var prefix netip.Prefix
		var err error
		if strings.Contains(fields[0], "/") {
			prefix, err = netip.ParsePrefix(fields[0])
		} else {
			addr, aerr := netip.ParseAddr(fields[0])
			if aerr != nil {
				err = aerr
			} else {
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
		}
		if err != nil {
			skipped++
			continue
		}
		entry := GeoEntry{Prefix: prefix.Masked(), Country: fields[1]}
		if len(fields) > 2 {
			entry.CountryCode = fields[2]
		}
		if len(fields) > 3 {
			entry.ASN = fields[3]
		}
		if len(fields) > 4 {
			sep := ","
			if delim != 0 {
				sep = string(delim)
			}
			entry.Org = strings.TrimSpace(strings.Join(fields[4:], sep))
		}
		if entry.Country == "" && entry.CountryCode == "" && entry.ASN == "" && entry.Org == "" {
			skipped++
			continue
		}
		out = append(out, entry)
	}
	return out, skipped
}

// splitGeoRecord splits one GeoIP line on its first top-level delimiter among comma, semicolon, tab or pipe.
// It keeps empty fields and honours double-quoted fields (including commas and "" escapes).
func splitGeoRecord(line string) ([]string, rune) {
	delim := rune(0)
	inQuote := false
	for i := 0; i < len(line); i++ {
		r := rune(line[i])
		if r == '"' {
			if inQuote && i+1 < len(line) && line[i+1] == '"' {
				i++
				continue
			}
			inQuote = !inQuote
			continue
		}
		if inQuote {
			continue
		}
		if r == ',' || r == ';' || r == '\t' || r == '|' {
			delim = r
			break
		}
	}
	if delim == 0 {
		return []string{strings.Trim(strings.TrimSpace(line), `"'`)}, 0
	}
	var fields []string
	var b strings.Builder
	inQuote = false
	atFieldStart := true
	quoted := false
	flush := func() {
		value := b.String()
		if quoted {
			value = strings.TrimSpace(value)
		} else {
			value = strings.Trim(strings.TrimSpace(value), `"'`)
		}
		fields = append(fields, value)
		b.Reset()
		quoted = false
		atFieldStart = true
	}
	for i := 0; i < len(line); i++ {
		r := rune(line[i])
		if inQuote {
			if r == '"' {
				if i+1 < len(line) && line[i+1] == '"' {
					b.WriteByte('"')
					i++
					continue
				}
				inQuote = false
				continue
			}
			b.WriteByte(line[i])
			continue
		}
		switch {
		case r == '"' && atFieldStart:
			inQuote = true
			quoted = true
			atFieldStart = false
		case r == delim:
			flush()
		default:
			if atFieldStart && r != ' ' && r != '\t' {
				atFieldStart = false
			}
			if !atFieldStart || r == ' ' || r == '\t' {
				b.WriteByte(line[i])
			}
		}
	}
	flush()
	return fields, delim
}

func normalizeAddress(value string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// Matcher is an indexed view of a local IoC or allowlist for repeated lookups.
type Matcher struct {
	ipExact  map[netip.Addr]string
	ipPrefix map[netip.Prefix]string
	domains  map[string]string
	exact    map[string]string
}

// NewMatcher builds lookup indexes for a local list.
func NewMatcher(entries []IoCInput) Matcher {
	m := Matcher{
		ipExact:  map[netip.Addr]string{},
		ipPrefix: map[netip.Prefix]string{},
		domains:  map[string]string{},
		exact:    map[string]string{},
	}
	for _, e := range entries {
		value := strings.TrimSpace(e.Value)
		if value == "" {
			continue
		}
		switch e.Kind {
		case KindIP:
			if strings.Contains(value, "/") {
				if prefix, err := netip.ParsePrefix(value); err == nil {
					prefix = prefix.Masked()
					if _, exists := m.ipPrefix[prefix]; !exists {
						m.ipPrefix[prefix] = "cidr:" + prefix.String()
					}
				}
				continue
			}
			if addr, ok := normalizeAddress(value); ok {
				if _, exists := m.ipExact[addr]; !exists {
					m.ipExact[addr] = "ip:" + addr.String()
				}
			}
		case KindDomain:
			ev := strings.ToLower(strings.TrimSuffix(value, "."))
			if ev != "" {
				if _, exists := m.domains[ev]; !exists {
					m.domains[ev] = "domain:" + ev
				}
			}
		default:
			key := e.Kind + "\x00" + strings.ToLower(value)
			if _, exists := m.exact[key]; !exists {
				m.exact[key] = e.Kind + ":" + value
			}
		}
	}
	return m
}

// Match reports whether value matches the indexed list for kind.
func (m Matcher) Match(kind, value string) (bool, string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return false, ""
	}
	switch kind {
	case KindIP:
		addr, ok := normalizeAddress(value)
		if !ok {
			return false, ""
		}
		if why, found := m.ipExact[addr]; found {
			return true, why
		}
		for bits := addr.BitLen(); bits >= 0; bits-- {
			if why, found := m.ipPrefix[netip.PrefixFrom(addr, bits).Masked()]; found {
				return true, why
			}
		}
	case KindDomain:
		low := strings.ToLower(strings.TrimSuffix(value, "."))
		for {
			if why, found := m.domains[low]; found {
				return true, why
			}
			idx := strings.IndexByte(low, '.')
			if idx < 0 {
				break
			}
			low = low[idx+1:]
		}
	default:
		if why, found := m.exact[kind+"\x00"+strings.ToLower(value)]; found {
			return true, why
		}
	}
	return false, ""
}

// MatchList returns whether value matches any entry of a local IoC or allowlist list.
func MatchList(entries []IoCInput, kind, value string) (bool, string) {
	return NewMatcher(entries).Match(kind, value)
}

// GeoDB is a longest-prefix-first collection of GeoIP entries.
type GeoDB struct {
	byPrefix map[netip.Prefix]GeoInfo
}

// NewGeoDB indexes entries by masked prefix for longest-prefix lookups.
func NewGeoDB(entries []GeoEntry) GeoDB {
	byPrefix := make(map[netip.Prefix]GeoInfo, len(entries))
	for _, e := range entries {
		prefix := e.Prefix.Masked()
		if _, exists := byPrefix[prefix]; exists {
			continue
		}
		byPrefix[prefix] = GeoInfo{Country: e.Country, CountryCode: e.CountryCode, ASN: e.ASN, Org: e.Org}
	}
	return GeoDB{byPrefix: byPrefix}
}

// Lookup resolves the most specific country/ASN entry containing ip.
func (g GeoDB) Lookup(ip string) (GeoInfo, bool) {
	addr, ok := normalizeAddress(ip)
	if !ok || len(g.byPrefix) == 0 {
		return GeoInfo{}, false
	}
	for bits := addr.BitLen(); bits >= 0; bits-- {
		if info, found := g.byPrefix[netip.PrefixFrom(addr, bits).Masked()]; found {
			return info, true
		}
	}
	return GeoInfo{}, false
}

// ClassifyIP marks private, loopback, link-local, multicast and unspecified addresses.
func ClassifyIP(ip string) (bool, string) {
	addr, ok := normalizeAddress(ip)
	if !ok {
		return false, ""
	}
	switch {
	case addr.IsPrivate():
		return true, "Private"
	case addr.IsLoopback():
		return true, "Loopback"
	case addr.IsLinkLocalUnicast():
		return true, "Link-Local"
	case addr.IsMulticast():
		return true, "Multicast"
	case addr.IsUnspecified():
		return true, "Unspecified"
	}
	return false, ""
}
```
- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./internal/intel && go test -count=1 ./internal/intel`

Expected: 无输出（gofmt/vet）且 intel 包测试全部 PASS。

- [ ] **Step 5: 提交**

```bash
git add internal/intel/intel.go internal/intel/intel_test.go
git commit -m "feat: add local intel parsing and matching package"
```

---

### Task 2: 本地库表、Intel 报告与主机 GeoIP 富化

**Files:**
- Modify: `internal/model/facts.go`
- Create: `internal/model/intel.go`
- Create: `internal/store/migrations/010_intel.sql`
- Create: `internal/store/intel.go`
- Create: `internal/store/intel_test.go`
- Modify: `internal/store/facts.go`
- Modify: `internal/store/store_test.go`

**Interfaces:**
- Consumes: 任务 1 的 `intel.ParseList`/`ParseGeoIP`/`MatchList`/`NewGeoDB`/`ClassifyIP`；既有 `Store.GetCapture`/`Store.SecurityReport`/`Store.FileReport`/`paginate`。
- Produces: `Store.ImportIocs(ctx, text, mode)`、`Store.ImportAllowlist`、`Store.ImportGeoIP`、`Store.ClearIocs`/`ClearAllowlist`/`ClearGeoIP`、`Store.IntelReport(ctx, captureID, kind, level, query, limit, offset)`、`Store.geoDB`；模型 `HostStat` 新字段与 `IntelIndicator/IntelSummary/IntelLibraries/IntelReport/IntelImportResult/IntelLink`。

先写失败测试确认 RED，再实现确认 GREEN。

- [ ] **Step 1: 写失败测试**

`internal/store/intel_test.go`（完整文件）：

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
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestImportAndIntelReport(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "intel")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	certHash := strings.Repeat("b", 64)
	fileHash := strings.Repeat("c", 64)
	ja3 := strings.Repeat("a", 32)
	facts := &model.BatchFacts{
		Hosts: []model.HostDelta{
			{IP: "10.0.0.1", Packets: 5, Bytes: 1000, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano()},
			{IP: "8.8.8.8", Packets: 3, Bytes: 500, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano()},
		},
		DNSMessages:  []model.DNSMessage{{Seq: 1, TSNs: ts.UnixNano(), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 1, QName: "evil.example", QType: "A"}},
		HTTPMessages: []model.HTTPMessage{{Seq: 2, TSNs: ts.UnixNano(), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", IsRequest: true, Method: "GET", URI: "/path", Version: "HTTP/1.1", Host: "example.com"}},
		TLSMessages:  []model.TLSMessage{{Seq: 3, TSNs: ts.UnixNano(), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", IsClient: true, SNI: "tls.example", Version: "TLS 1.3", JA3: ja3, JA4: "t13d1516h2_8daaf6152771_b0da82dd1658"}},
		Certificates: []model.Certificate{{
			SHA256: certHash, Seq: 4, Timestamp: model.NewNanoTime(ts), SubjectCN: "example.com",
			NotBefore: model.NewNanoTime(ts.Add(-24 * time.Hour)), NotAfter: model.NewNanoTime(ts.Add(365 * 24 * time.Hour)),
			SignatureAlgorithm: "SHA256-RSA", PublicKeyAlgorithm: "RSA", KeyBits: 2048, DER: []byte("der"),
		}},
		Files: []model.ExtractedFile{{Seq: 5, TSNs: ts.UnixNano(), Source: "http", Filename: "payload.exe", ContentType: "application/octet-stream", Size: 3, SHA256: fileHash, Magic: "application/x-dosexec", Data: []byte("MZ!")}},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, facts); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportGeoIP(ctx, "cidr,country,country_code,asn,org\n8.8.8.0/24,United States,US,AS15169,Google LLC\n", "replace"); err != nil {
		t.Fatal(err)
	}
	if res, err := s.ImportIocs(ctx, "evil.example\n8.8.8.8\n", "replace"); err != nil || res.Imported != 2 || res.Total != 2 || res.Skipped != 0 {
		t.Fatalf("ImportIocs = %+v, %v", res, err)
	}
	if res, err := s.ImportAllowlist(ctx, "10.0.0.1\n", "replace"); err != nil || res.Imported != 1 || res.Total != 1 {
		t.Fatalf("ImportAllowlist = %+v, %v", res, err)
	}
	if _, err := s.ImportIocs(ctx, "1.1.1.1\n", "append"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportIocs(ctx, "nope !!\n", "replace"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportIocs(ctx, "evil.example\n8.8.8.8\n", "replace"); err != nil {
		t.Fatal(err)
	}

	report, err := s.IntelReport(ctx, c.ID, "", "", "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 11 || len(report.Items) != 11 {
		t.Fatalf("intel report = %+v", report)
	}
	if report.Libraries != (model.IntelLibraries{IoCs: 2, Allowlist: 1, GeoIP: 1}) {
		t.Errorf("libraries = %+v", report.Libraries)
	}
	if report.Summary.Total != 11 || report.Summary.LocalMatches != 2 || report.Summary.Allowlisted != 1 || report.Summary.Internal != 1 || report.Summary.Public != 1 {
		t.Errorf("summary = %+v", report.Summary)
	}
	byValue := map[string]model.IntelIndicator{}
	for _, ind := range report.Items {
		byValue[ind.Value] = ind
		if len(ind.ExternalURLs) == 0 {
			t.Errorf("indicator %s has no external links", ind.Value)
		}
	}
	if ind := byValue["10.0.0.1"]; !ind.Allowlisted || ind.Level != "allow" || !ind.Internal || ind.Country != "Private" {
		t.Errorf("allowlisted internal indicator = %+v", ind)
	}
	if ind := byValue["8.8.8.8"]; !ind.LocalMatch || ind.Level != "critical" || ind.Score != 100 || ind.Country != "United States" || ind.CountryCode != "US" || ind.ASN != "AS15169" || ind.Org != "Google LLC" {
		t.Errorf("public IoC indicator = %+v", ind)
	}
	if ind := byValue["evil.example"]; !ind.LocalMatch || ind.Level != "critical" || ind.Kind != "domain" {
		t.Errorf("domain IoC indicator = %+v", ind)
	}
	if ind := byValue["example.com"]; len(ind.Sources) != 2 || ind.Level != "clean" {
		t.Errorf("merged domain indicator = %+v", ind)
	}
	if ind := byValue["payload.exe"]; ind.Kind != "file" || ind.Level != "high" || len(ind.Techniques) == 0 {
		t.Errorf("file indicator = %+v", ind)
	}
	if ind := byValue[fileHash]; ind.Kind != "hash" || ind.Level != "high" {
		t.Errorf("hash indicator = %+v", ind)
	}
	if ind := byValue["http://example.com/path"]; ind.Kind != "url" {
		t.Errorf("url indicator = %+v", ind)
	}

	filtered, err := s.IntelReport(ctx, c.ID, "ip", "", "", 50, 0)
	if err != nil || filtered.Total != 2 {
		t.Errorf("kind filter = %+v, %v", filtered, err)
	}
	critical, err := s.IntelReport(ctx, c.ID, "", "critical", "", 50, 0)
	if err != nil || critical.Total != 2 {
		t.Errorf("level filter = %+v, %v", critical, err)
	}
	query, err := s.IntelReport(ctx, c.ID, "", "", "Google", 50, 0)
	if err != nil || query.Total != 1 || len(query.Items) != 1 || query.Items[0].Value != "8.8.8.8" {
		t.Errorf("query filter = %+v, %v", query, err)
	}
	page, err := s.IntelReport(ctx, c.ID, "", "", "", 2, 1)
	if err != nil || page.Total != 11 || len(page.Items) != 2 {
		t.Errorf("pagination = %+v, %v", page, err)
	}
	empty, err := s.IntelReport(ctx, c.ID, "", "", "", 0, 0)
	if err != nil || empty.Total != 11 || len(empty.Items) != 0 || empty.Items == nil {
		t.Errorf("limit 0 = %+v, %v", empty, err)
	}

	hosts, err := s.HostStats(ctx, c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range hosts.Items {
		if host.IP == "8.8.8.8" && (host.Country != "United States" || host.ASN != "AS15169" || host.Org != "Google LLC" || host.Internal) {
			t.Errorf("enriched public host = %+v", host)
		}
		if host.IP == "10.0.0.1" && (!host.Internal || host.Country != "Private") {
			t.Errorf("private host = %+v", host)
		}
	}

	if err := s.ClearIocs(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearAllowlist(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearGeoIP(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IntelReport(ctx, 999, "", "", "", 10, 0); err == nil {
		t.Error("IntelReport on missing capture succeeded")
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
	if got, want := strings.Join(tables, ","), "capture_alert_triage,capture_arp,capture_audit_events,capture_case_alerts,capture_cases,capture_certs,capture_credentials,capture_dhcp,capture_dns_messages,capture_files,capture_host_macs,capture_host_ports,capture_hosts,capture_http_messages,capture_layers,capture_suppressions,capture_tls_keys,capture_tls_messages,captures,intel_allowlist,intel_geo,intel_iocs,packet_details,packets,schema_migrations"; got != want {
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
	for table, want := range map[string]int{"captures": 1, "schema_migrations": 10} {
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
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&applied); err != nil || applied != 10 {
		t.Fatalf("schema_migrations count = %d, %v; want 10", applied, err)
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
- [ ] **Step 2: 运行测试确认 RED**

Run: `go test -count=1 ./internal/store`

Expected: FAIL（`Store.IntelReport` 等尚未定义、迁移表数量仍为 9 导致 store_test 失败）。

- [ ] **Step 3: 实现**

`internal/model/intel.go`（完整文件）：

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

// IntelLink is one external intelligence lookup entry for an indicator.
type IntelLink struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// IntelIndicator is one scored IP, domain, fingerprint, certificate, hash, file or URL indicator.
type IntelIndicator struct {
	Value        string      `json:"value"`
	Kind         string      `json:"kind"`
	Sources      []string    `json:"sources"`
	Level        string      `json:"level"`
	Score        int         `json:"score"`
	Confidence   int         `json:"confidence"`
	Signals      []string    `json:"signals"`
	Techniques   []string    `json:"techniques"`
	Country      string      `json:"country"`
	CountryCode  string      `json:"country_code"`
	ASN          string      `json:"asn"`
	Org          string      `json:"org"`
	Internal     bool        `json:"internal"`
	Allowlisted  bool        `json:"allowlisted"`
	LocalMatch   bool        `json:"local_match"`
	LocalNote    string      `json:"local_note"`
	ExternalURLs []IntelLink `json:"external_urls"`
}

// IntelSummary is the capture-wide indicator summary before kind/level/query filtering.
type IntelSummary struct {
	Total        int64            `json:"total"`
	LocalMatches int64            `json:"local_matches"`
	Allowlisted  int64            `json:"allowlisted"`
	Internal     int64            `json:"internal"`
	Public       int64            `json:"public"`
	ByKind       map[string]int64 `json:"by_kind"`
	ByLevel      map[string]int64 `json:"by_level"`
}

// IntelLibraries reports the sizes of the local IoC, allowlist and GeoIP libraries.
type IntelLibraries struct {
	IoCs      int64 `json:"iocs"`
	Allowlist int64 `json:"allowlist"`
	GeoIP     int64 `json:"geoip"`
}

// IntelReport is one filtered page of indicators plus library counts and capture-wide summary.
type IntelReport struct {
	Total     int64            `json:"total"`
	Summary   IntelSummary     `json:"summary"`
	Libraries IntelLibraries   `json:"libraries"`
	Items     []IntelIndicator `json:"items"`
}

// IntelImportResult reports how many entries an import parsed and now exist in the library.
type IntelImportResult struct {
	Imported int64 `json:"imported"`
	Skipped  int64 `json:"skipped"`
	Total    int64 `json:"total"`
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
	IP          string     `json:"ip"`
	Packets     int64      `json:"packets"`
	Bytes       int64      `json:"bytes"`
	PacketsTx   int64      `json:"packets_tx"`
	BytesTx     int64      `json:"bytes_tx"`
	PacketsRx   int64      `json:"packets_rx"`
	BytesRx     int64      `json:"bytes_rx"`
	TTL         int        `json:"ttl"`
	MACs        []HostMAC  `json:"macs"`
	Hostname    string     `json:"hostname"`
	OSGuess     string     `json:"os_guess"`
	Country     string     `json:"country"`
	CountryCode string     `json:"country_code"`
	ASN         string     `json:"asn"`
	Org         string     `json:"org"`
	Internal    bool       `json:"internal"`
	Ports       []HostPort `json:"ports"`
	FirstTS     *NanoTime  `json:"first_ts"`
	LastTS      *NanoTime  `json:"last_ts"`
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
`internal/store/migrations/010_intel.sql`（完整文件）：

```sql
CREATE TABLE intel_iocs (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  kind       TEXT    NOT NULL DEFAULT '',
  value      TEXT    NOT NULL,
  note       TEXT    NOT NULL DEFAULT '',
  created_at TEXT    NOT NULL
);

CREATE INDEX idx_intel_iocs_value ON intel_iocs(value);

CREATE TABLE intel_allowlist (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  kind       TEXT    NOT NULL DEFAULT '',
  value      TEXT    NOT NULL,
  note       TEXT    NOT NULL DEFAULT '',
  created_at TEXT    NOT NULL
);

CREATE INDEX idx_intel_allowlist_value ON intel_allowlist(value);

CREATE TABLE intel_geo (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  cidr         TEXT    NOT NULL,
  country      TEXT    NOT NULL DEFAULT '',
  country_code TEXT    NOT NULL DEFAULT '',
  asn          TEXT    NOT NULL DEFAULT '',
  org          TEXT    NOT NULL DEFAULT '',
  created_at   TEXT    NOT NULL
);

CREATE INDEX idx_intel_geo_cidr ON intel_geo(cidr);
```
`internal/store/intel.go`（完整文件）：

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
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/intel"
	"github.com/sre-zone/acapa/internal/model"
)

func normalizeImportMode(mode string) (string, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "append"
	}
	if mode != "append" && mode != "replace" {
		return "", fmt.Errorf("invalid import mode %q: want append or replace", mode)
	}
	return mode, nil
}

func (s *Store) importList(ctx context.Context, table string, entries []intel.IoCInput, skipped int, mode string) (model.IntelImportResult, error) {
	mode, err := normalizeImportMode(mode)
	if err != nil {
		return model.IntelImportResult{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return model.IntelImportResult{}, fmt.Errorf("begin import into %s: %w", table, err)
	}
	defer tx.Rollback()
	if mode == "replace" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table); err != nil {
			return model.IntelImportResult{}, fmt.Errorf("clear %s: %w", table, err)
		}
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO `+table+` (kind, value, note, created_at) VALUES (?, ?, '', ?)`)
	if err != nil {
		return model.IntelImportResult{}, fmt.Errorf("prepare %s insert: %w", table, err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, entry := range entries {
		if _, err := stmt.ExecContext(ctx, entry.Kind, entry.Value, now); err != nil {
			stmt.Close()
			return model.IntelImportResult{}, fmt.Errorf("insert into %s: %w", table, err)
		}
	}
	stmt.Close()
	var total int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&total); err != nil {
		return model.IntelImportResult{}, fmt.Errorf("count %s: %w", table, err)
	}
	if err := tx.Commit(); err != nil {
		return model.IntelImportResult{}, fmt.Errorf("commit import into %s: %w", table, err)
	}
	return model.IntelImportResult{Imported: int64(len(entries)), Skipped: int64(skipped), Total: total}, nil
}

// ImportIocs imports a local indicator list (append or replace) into the global IoC library.
func (s *Store) ImportIocs(ctx context.Context, text, mode string) (model.IntelImportResult, error) {
	entries, skipped := intel.ParseList(text)
	return s.importList(ctx, "intel_iocs", entries, skipped, mode)
}

// ImportAllowlist imports a local allowlist (append or replace) into the global allowlist.
func (s *Store) ImportAllowlist(ctx context.Context, text, mode string) (model.IntelImportResult, error) {
	entries, skipped := intel.ParseList(text)
	return s.importList(ctx, "intel_allowlist", entries, skipped, mode)
}

// ImportGeoIP imports CIDR/ASN geo entries (append or replace) into the global GeoIP table.
func (s *Store) ImportGeoIP(ctx context.Context, text, mode string) (model.IntelImportResult, error) {
	entries, skipped := intel.ParseGeoIP(text)
	mode, err := normalizeImportMode(mode)
	if err != nil {
		return model.IntelImportResult{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return model.IntelImportResult{}, fmt.Errorf("begin geo import: %w", err)
	}
	defer tx.Rollback()
	if mode == "replace" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM intel_geo`); err != nil {
			return model.IntelImportResult{}, fmt.Errorf("clear intel_geo: %w", err)
		}
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO intel_geo (cidr, country, country_code, asn, org, created_at) VALUES (?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return model.IntelImportResult{}, fmt.Errorf("prepare intel_geo insert: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, entry := range entries {
		if _, err := stmt.ExecContext(ctx, entry.Prefix.String(), entry.Country, entry.CountryCode, entry.ASN, entry.Org, now); err != nil {
			stmt.Close()
			return model.IntelImportResult{}, fmt.Errorf("insert intel_geo: %w", err)
		}
	}
	stmt.Close()
	var total int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM intel_geo`).Scan(&total); err != nil {
		return model.IntelImportResult{}, fmt.Errorf("count intel_geo: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return model.IntelImportResult{}, fmt.Errorf("commit geo import: %w", err)
	}
	return model.IntelImportResult{Imported: int64(len(entries)), Skipped: int64(skipped), Total: total}, nil
}

// ClearIocs removes all entries from the global IoC library.
func (s *Store) ClearIocs(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM intel_iocs`); err != nil {
		return fmt.Errorf("clear intel_iocs: %w", err)
	}
	return nil
}

// ClearAllowlist removes all entries from the global allowlist.
func (s *Store) ClearAllowlist(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM intel_allowlist`); err != nil {
		return fmt.Errorf("clear intel_allowlist: %w", err)
	}
	return nil
}

// ClearGeoIP removes all entries from the global GeoIP table.
func (s *Store) ClearGeoIP(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM intel_geo`); err != nil {
		return fmt.Errorf("clear intel_geo: %w", err)
	}
	return nil
}

func (s *Store) loadIoCList(ctx context.Context, table string) ([]intel.IoCInput, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kind, value FROM `+table+` ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("query %s: %w", table, err)
	}
	defer rows.Close()
	var out []intel.IoCInput
	for rows.Next() {
		var e intel.IoCInput
		if err := rows.Scan(&e.Kind, &e.Value); err != nil {
			return nil, fmt.Errorf("scan %s: %w", table, err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query %s: %w", table, err)
	}
	return out, nil
}

func (s *Store) loadGeoEntries(ctx context.Context) ([]intel.GeoEntry, error) {
	geoRows, err := s.db.QueryContext(ctx, `SELECT cidr, country, country_code, asn, org FROM intel_geo ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("query intel_geo: %w", err)
	}
	defer geoRows.Close()
	var geoEntries []intel.GeoEntry
	for geoRows.Next() {
		var cidr, country, code, asn, org string
		if err := geoRows.Scan(&cidr, &country, &code, &asn, &org); err != nil {
			return nil, fmt.Errorf("scan intel_geo: %w", err)
		}
		prefix, err := parsePrefixText(cidr)
		if err != nil {
			continue
		}
		geoEntries = append(geoEntries, intel.GeoEntry{Prefix: prefix, Country: country, CountryCode: code, ASN: asn, Org: org})
	}
	if err := geoRows.Err(); err != nil {
		return nil, fmt.Errorf("query intel_geo: %w", err)
	}
	return geoEntries, nil
}

func (s *Store) loadIntelLists(ctx context.Context) ([]intel.IoCInput, []intel.IoCInput, intel.GeoDB, model.IntelLibraries, error) {
	var libs model.IntelLibraries
	iocs, err := s.loadIoCList(ctx, "intel_iocs")
	if err != nil {
		return nil, nil, intel.GeoDB{}, libs, err
	}
	allow, err := s.loadIoCList(ctx, "intel_allowlist")
	if err != nil {
		return nil, nil, intel.GeoDB{}, libs, err
	}
	geoEntries, err := s.loadGeoEntries(ctx)
	if err != nil {
		return nil, nil, intel.GeoDB{}, libs, err
	}
	libs = model.IntelLibraries{IoCs: int64(len(iocs)), Allowlist: int64(len(allow)), GeoIP: int64(len(geoEntries))}
	return iocs, allow, intel.NewGeoDB(geoEntries), libs, nil
}

func (s *Store) geoDB(ctx context.Context) (intel.GeoDB, error) {
	geoEntries, err := s.loadGeoEntries(ctx)
	if err != nil {
		return intel.GeoDB{}, err
	}
	return intel.NewGeoDB(geoEntries), nil
}

func parsePrefixText(raw string) (netip.Prefix, error) {
	return netip.ParsePrefix(strings.TrimSpace(raw))
}

type intelEntry struct {
	kind    string
	value   string
	sources map[string]struct{}
}

func addIntelEntry(entries map[string]*intelEntry, kind, value, source string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" {
		value = strings.TrimSuffix(value, ".")
		kind = intel.DetectKind(value)
	}
	if kind == "" {
		return
	}
	key := kind + "\x00" + strings.ToLower(value)
	e := entries[key]
	if e == nil {
		e = &intelEntry{kind: kind, value: value, sources: map[string]struct{}{}}
		entries[key] = e
	}
	if source != "" {
		e.sources[source] = struct{}{}
	}
}

func sortedSet(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func appendUnique(list []string, values ...string) []string {
	seen := map[string]bool{}
	for _, v := range list {
		seen[v] = true
	}
	for _, v := range values {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		list = append(list, v)
	}
	return list
}

func externalIntelLinks(kind, value string) []model.IntelLink {
	esc := url.PathEscape(value)
	search := url.QueryEscape(value)
	switch kind {
	case intel.KindIP:
		return []model.IntelLink{
			{Name: "AbuseIPDB", URL: "https://www.abuseipdb.com/check/" + esc},
			{Name: "VirusTotal", URL: "https://www.virustotal.com/gui/ip-address/" + esc},
			{Name: "Shodan", URL: "https://www.shodan.io/host/" + esc},
		}
	case intel.KindDomain:
		return []model.IntelLink{
			{Name: "VirusTotal", URL: "https://www.virustotal.com/gui/domain/" + esc},
			{Name: "URLhaus", URL: "https://urlhaus.abuse.ch/host/" + esc + "/"},
		}
	case intel.KindHash, intel.KindCert, intel.KindJA3, intel.KindJA4, intel.KindFile, intel.KindURL:
		return []model.IntelLink{
			{Name: "VirusTotal", URL: "https://www.virustotal.com/gui/search/" + search},
		}
	}
	return []model.IntelLink{}
}

func indicatorMatchesQuery(ind model.IntelIndicator, q string) bool {
	fields := []string{ind.Value, ind.Kind, ind.Level, ind.Country, ind.CountryCode, ind.ASN, ind.Org, ind.LocalNote}
	fields = append(fields, ind.Sources...)
	fields = append(fields, ind.Signals...)
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}

var intelLevelRank = map[string]int{
	"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4,
	"internal": 5, "clean": 6, "allow": 7,
}

// IntelReport builds the capture's indicator list with local IoC/allowlist matching, GeoIP/ASN enrichment and external lookup links.
func (s *Store) IntelReport(ctx context.Context, captureID int64, kind, level, query string, limit, offset int) (*model.IntelReport, error) {
	out := &model.IntelReport{Items: []model.IntelIndicator{}}
	if _, err := s.GetCapture(ctx, captureID); err != nil {
		return out, err
	}
	iocs, allow, geo, libs, err := s.loadIntelLists(ctx)
	if err != nil {
		return out, err
	}
	out.Libraries = libs
	iocMatcher := intel.NewMatcher(iocs)
	allowMatcher := intel.NewMatcher(allow)
	dec, err := s.captureAnalysis(ctx, captureID)
	if err != nil {
		return out, err
	}
	security, err := s.securityReportWithAnalysis(ctx, captureID, "", "", 1, 0, dec)
	if err != nil {
		return out, err
	}
	secByValue := map[string]model.IoC{}
	for _, ioc := range security.IoCs {
		secByValue[strings.ToLower(ioc.Value)] = ioc
	}
	entries := map[string]*intelEntry{}

	hostRows, err := s.db.QueryContext(ctx, `SELECT ip FROM capture_hosts WHERE capture_id = ? ORDER BY bytes DESC, ip LIMIT 20000`, captureID)
	if err != nil {
		return out, fmt.Errorf("query hosts for intel of capture %d: %w", captureID, err)
	}
	for hostRows.Next() {
		var ip string
		if err := hostRows.Scan(&ip); err != nil {
			hostRows.Close()
			return out, fmt.Errorf("scan host for intel of capture %d: %w", captureID, err)
		}
		addIntelEntry(entries, intel.KindIP, ip, "host")
	}
	if err := hostRows.Err(); err != nil {
		hostRows.Close()
		return out, fmt.Errorf("query hosts for intel of capture %d: %w", captureID, err)
	}
	hostRows.Close()

	dnsRows, err := s.db.QueryContext(ctx, `SELECT DISTINCT qname FROM capture_dns_messages WHERE capture_id = ? AND qname <> '' ORDER BY qname LIMIT 5000`, captureID)
	if err != nil {
		return out, fmt.Errorf("query DNS for intel of capture %d: %w", captureID, err)
	}
	for dnsRows.Next() {
		var qname string
		if err := dnsRows.Scan(&qname); err != nil {
			dnsRows.Close()
			return out, fmt.Errorf("scan DNS for intel of capture %d: %w", captureID, err)
		}
		addIntelEntry(entries, intel.KindDomain, qname, "dns")
	}
	if err := dnsRows.Err(); err != nil {
		dnsRows.Close()
		return out, fmt.Errorf("query DNS for intel of capture %d: %w", captureID, err)
	}
	dnsRows.Close()

	if err := s.addIntelHTTPIndicators(ctx, captureID, entries); err != nil {
		return out, err
	}

	tlsRows, err := s.db.QueryContext(ctx, `SELECT DISTINCT sni, ja3, ja4 FROM capture_tls_messages WHERE capture_id = ? ORDER BY seq, sni, ja3, ja4 LIMIT 5000`, captureID)
	if err != nil {
		return out, fmt.Errorf("query TLS for intel of capture %d: %w", captureID, err)
	}
	for tlsRows.Next() {
		var sni, ja3, ja4 string
		if err := tlsRows.Scan(&sni, &ja3, &ja4); err != nil {
			tlsRows.Close()
			return out, fmt.Errorf("scan TLS for intel of capture %d: %w", captureID, err)
		}
		addIntelEntry(entries, "", sni, "tls")
		addIntelEntry(entries, intel.KindJA3, ja3, "tls")
		addIntelEntry(entries, intel.KindJA4, ja4, "tls")
	}
	if err := tlsRows.Err(); err != nil {
		tlsRows.Close()
		return out, fmt.Errorf("query TLS for intel of capture %d: %w", captureID, err)
	}
	tlsRows.Close()

	certRows, err := s.db.QueryContext(ctx, `SELECT sha256, subject_cn FROM capture_certs WHERE capture_id = ? ORDER BY seq, sha256 LIMIT 5000`, captureID)
	if err != nil {
		return out, fmt.Errorf("query certs for intel of capture %d: %w", captureID, err)
	}
	for certRows.Next() {
		var sha, cn string
		if err := certRows.Scan(&sha, &cn); err != nil {
			certRows.Close()
			return out, fmt.Errorf("scan certs for intel of capture %d: %w", captureID, err)
		}
		addIntelEntry(entries, intel.KindCert, sha, "tls_cert")
		cn = strings.TrimPrefix(strings.TrimSpace(cn), "*.")
		addIntelEntry(entries, "", cn, "tls_cert")
	}
	if err := certRows.Err(); err != nil {
		certRows.Close()
		return out, fmt.Errorf("query certs for intel of capture %d: %w", captureID, err)
	}
	certRows.Close()

	files, err := s.fileReportWithAnalysis(ctx, captureID, 1000, 0, dec)
	if err != nil {
		return out, err
	}
	for _, f := range files.Items {
		addIntelEntry(entries, intel.KindFile, f.Filename, "file")
		addIntelEntry(entries, intel.KindHash, f.SHA256, "file")
	}

	all := make([]model.IntelIndicator, 0, len(entries))
	for _, e := range entries {
		ind := model.IntelIndicator{
			Value: e.value, Kind: e.kind, Sources: sortedSet(e.sources),
			Level: "clean", Score: 0, Confidence: 30,
			Signals: []string{}, Techniques: []string{},
			ExternalURLs: externalIntelLinks(e.kind, e.value),
		}
		if sec, ok := secByValue[strings.ToLower(e.value)]; ok {
			ind.Level = sec.Level
			ind.Score = sec.Score
			ind.Confidence = sec.Confidence
			ind.Signals = appendUnique(ind.Signals, sec.Signals...)
			ind.Techniques = appendUnique(ind.Techniques, sec.Techniques...)
		}
		if e.kind == intel.KindIP {
			if internal, label := intel.ClassifyIP(e.value); internal {
				ind.Internal = true
				ind.Country = label
			}
			if info, ok := geo.Lookup(e.value); ok {
				ind.Country = info.Country
				ind.CountryCode = info.CountryCode
				ind.ASN = info.ASN
				ind.Org = info.Org
			}
		}
		if matched, why := iocMatcher.Match(e.kind, e.value); matched {
			ind.LocalMatch = true
			ind.LocalNote = why
			ind.Level = "critical"
			ind.Score = 100
			ind.Confidence = 95
			ind.Signals = appendUnique(ind.Signals, "local_ioc")
		}
		if matched, _ := allowMatcher.Match(e.kind, e.value); matched {
			ind.Allowlisted = true
			ind.Level = "allow"
			ind.Score = 0
			ind.Confidence = 100
			ind.Signals = appendUnique(ind.Signals, "allowlisted")
		}
		if ind.Level == "clean" && ind.Internal {
			ind.Level = "internal"
			ind.Confidence = 50
			ind.Signals = appendUnique(ind.Signals, "internal")
		}
		sort.Strings(ind.Signals)
		sort.Strings(ind.Techniques)
		all = append(all, ind)
	}

	summary := model.IntelSummary{
		Total: int64(len(all)), ByKind: map[string]int64{}, ByLevel: map[string]int64{},
	}
	for _, ind := range all {
		summary.ByKind[ind.Kind]++
		summary.ByLevel[ind.Level]++
		if ind.LocalMatch {
			summary.LocalMatches++
		}
		if ind.Allowlisted {
			summary.Allowlisted++
		}
		if ind.Internal {
			summary.Internal++
		}
		if ind.Kind == intel.KindIP && !ind.Internal {
			summary.Public++
		}
	}
	out.Summary = summary

	kindFilter := strings.ToLower(strings.TrimSpace(kind))
	levelFilter := strings.ToLower(strings.TrimSpace(level))
	q := strings.ToLower(strings.TrimSpace(query))
	filtered := make([]model.IntelIndicator, 0, len(all))
	for _, ind := range all {
		if kindFilter != "" && kindFilter != "all" && ind.Kind != kindFilter {
			continue
		}
		if levelFilter != "" && levelFilter != "all" && ind.Level != levelFilter {
			continue
		}
		if q != "" && !indicatorMatchesQuery(ind, q) {
			continue
		}
		filtered = append(filtered, ind)
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		a, b := filtered[i], filtered[j]
		ra, rb := intelLevelRank[a.Level], intelLevelRank[b.Level]
		if ra != rb {
			return ra < rb
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.Value != b.Value {
			return a.Value < b.Value
		}
		return a.Kind < b.Kind
	})
	out.Total = int64(len(filtered))
	if limit <= 0 {
		return out, nil
	}
	start, end := paginate(len(filtered), limit, offset)
	out.Items = append(out.Items, filtered[start:end]...)
	return out, nil
}

const intelHTTPIndicatorLimit = 5000

func cleanIntelHTTPHost(raw string) string {
	host := strings.TrimSpace(raw)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.Trim(host, "[]")
}

func addHTTPIntelIndicator(entries map[string]*intelEntry, host, uri, scheme, source string) {
	host = cleanIntelHTTPHost(host)
	if host == "" {
		return
	}
	addIntelEntry(entries, "", host, source)
	uri = strings.TrimSpace(uri)
	if uri == "" {
		return
	}
	lower := strings.ToLower(uri)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		addIntelEntry(entries, intel.KindURL, uri, source)
		return
	}
	if strings.HasPrefix(uri, "/") {
		addIntelEntry(entries, intel.KindURL, scheme+"://"+host+uri, source)
	}
}

func intelHTTPScheme(encrypted bool, port *uint16) string {
	if encrypted || (port != nil && *port == 443) {
		return "https"
	}
	return "http"
}

func (s *Store) addIntelHTTPIndicators(ctx context.Context, captureID int64, entries map[string]*intelEntry) error {
	hostRows, err := s.db.QueryContext(ctx, `SELECT DISTINCT host FROM capture_http_messages WHERE capture_id = ? AND host <> '' ORDER BY host LIMIT ?`, captureID, intelHTTPIndicatorLimit)
	if err != nil {
		return fmt.Errorf("query HTTP hosts for intel of capture %d: %w", captureID, err)
	}
	hostCount := 0
	for hostRows.Next() {
		var host string
		if err := hostRows.Scan(&host); err != nil {
			hostRows.Close()
			return fmt.Errorf("scan HTTP host for intel of capture %d: %w", captureID, err)
		}
		addIntelEntry(entries, "", cleanIntelHTTPHost(host), "http")
		hostCount++
		if hostCount >= intelHTTPIndicatorLimit {
			break
		}
	}
	if err := hostRows.Err(); err != nil {
		hostRows.Close()
		return fmt.Errorf("query HTTP hosts for intel of capture %d: %w", captureID, err)
	}
	hostRows.Close()

	uriRows, err := s.db.QueryContext(ctx, `SELECT host, uri, dst_port FROM capture_http_messages WHERE capture_id = ? AND host <> '' AND uri <> '' ORDER BY host, uri LIMIT ?`, captureID, intelHTTPIndicatorLimit)
	if err != nil {
		return fmt.Errorf("query HTTP URIs for intel of capture %d: %w", captureID, err)
	}
	uriCount := 0
	for uriRows.Next() {
		var host, uri string
		var dstPort sql.NullInt64
		if err := uriRows.Scan(&host, &uri, &dstPort); err != nil {
			uriRows.Close()
			return fmt.Errorf("scan HTTP URI for intel of capture %d: %w", captureID, err)
		}
		var port *uint16
		if dstPort.Valid && dstPort.Int64 >= 0 && dstPort.Int64 <= 65535 {
			p := uint16(dstPort.Int64)
			port = &p
		}
		addHTTPIntelIndicator(entries, host, uri, intelHTTPScheme(false, port), "http")
		uriCount++
		if uriCount >= intelHTTPIndicatorLimit {
			break
		}
	}
	if err := uriRows.Err(); err != nil {
		uriRows.Close()
		return fmt.Errorf("query HTTP URIs for intel of capture %d: %w", captureID, err)
	}
	uriRows.Close()

	txItems, _, _, err := s.httpReportFromFlows(ctx, captureID)
	if err != nil {
		return err
	}
	for i, tx := range txItems {
		if i >= intelHTTPIndicatorLimit {
			break
		}
		addHTTPIntelIndicator(entries, tx.Host, tx.URI, intelHTTPScheme(tx.Encrypted, tx.ServerPort), "http")
	}
	h2, err := s.HTTP2Report(ctx, captureID, intelHTTPIndicatorLimit, 0)
	if err != nil {
		return err
	}
	for _, tx := range h2.Items {
		scheme := strings.ToLower(strings.TrimSpace(tx.Scheme))
		if scheme != "http" && scheme != "https" {
			scheme = intelHTTPScheme(tx.Encrypted, tx.ServerPort)
		}
		addHTTPIntelIndicator(entries, tx.Authority, tx.Path, scheme, "http2")
	}
	return nil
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
- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test -count=1 ./internal/intel ./internal/model ./internal/store`

Expected: 无输出（gofmt/vet）且所列包测试全部 PASS。

- [ ] **Step 5: 提交**

```bash
git add internal/model/facts.go internal/model/intel.go internal/store/migrations/010_intel.sql internal/store/intel.go internal/store/intel_test.go internal/store/facts.go internal/store/store_test.go
git commit -m "feat: add local intel libraries, geoip enrichment and intel report"
```

---

### Task 3: Intel 报告与库导入/清空 API

**Files:**
- Modify: `internal/api/api.go`
- Create: `internal/api/intel.go`
- Create: `internal/api/intel_test.go`

**Interfaces:**
- Consumes: 任务 2 的 `Store.IntelReport`/`ImportIocs`/`ImportAllowlist`/`ImportGeoIP`/`Clear*`、模型 `IntelReport`/`IntelImportResult`；既有 `pathID`、`queryInt`、`queryText`、`writeJSON`、`writeError`、`badRequest`、`internal`、`storeError` 与测试辅助 `newTestAPI`/`call`/`callJSON`/`decode`/`wantError`/`id`。
- Produces: 路由 `GET /api/v1/captures/{id}/intel`、`POST/DELETE /api/v1/intel/iocs`、`POST/DELETE /api/v1/intel/allowlist`、`POST/DELETE /api/v1/intel/geoip` 及 405 方法映射；请求体 `{text, mode}` 上限 1MiB。

先写失败测试确认 RED，再实现确认 GREEN。

- [ ] **Step 1: 写失败测试**

`internal/api/intel_test.go`（完整文件）：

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

func TestIntelEndpoints(t *testing.T) {
	api, st := newTestAPI(t)
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "intel.pcap", Filename: "intel.pcap", Size: 1000, SHA256: "intel", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	facts := &model.BatchFacts{
		Hosts: []model.HostDelta{
			{IP: "8.8.8.8", Packets: 2, Bytes: 120, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano()},
			{IP: "10.0.0.1", Packets: 2, Bytes: 60, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano()},
		},
		DNSMessages: []model.DNSMessage{{Seq: 1, TSNs: ts.UnixNano(), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 1, QName: "evil.example", QType: "A"}},
	}
	if err := st.InsertBatch(ctx, c.ID, nil, nil, facts); err != nil {
		t.Fatal(err)
	}
	h := api.Routes()
	res := callJSON(t, h, http.MethodPost, "/api/v1/intel/iocs", `{"text":"evil.example\n8.8.8.8\n","mode":"replace"}`)
	if res.status != http.StatusOK {
		t.Fatalf("import iocs status = %d body=%v", res.status, res.body)
	}
	var imported model.IntelImportResult
	decode(t, res, &imported)
	if imported.Imported != 2 || imported.Total != 2 || imported.Skipped != 0 {
		t.Errorf("import iocs = %+v", imported)
	}
	res = callJSON(t, h, http.MethodPost, "/api/v1/intel/allowlist", `{"text":"10.0.0.1\n","mode":"replace"}`)
	if res.status != http.StatusOK {
		t.Fatalf("import allowlist status = %d body=%v", res.status, res.body)
	}
	res = callJSON(t, h, http.MethodPost, "/api/v1/intel/geoip", `{"text":"8.8.8.0/24,United States,US,AS15169,Google LLC\n","mode":"replace"}`)
	if res.status != http.StatusOK {
		t.Fatalf("import geoip status = %d body=%v", res.status, res.body)
	}

	base := "/api/v1/captures/" + id(c.ID) + "/intel"
	res = call(t, h, http.MethodGet, base+"?limit=50")
	if res.status != http.StatusOK {
		t.Fatalf("intel report status = %d body=%v", res.status, res.body)
	}
	var report model.IntelReport
	decode(t, res, &report)
	if report.Total != 3 || report.Libraries != (model.IntelLibraries{IoCs: 2, Allowlist: 1, GeoIP: 1}) {
		t.Fatalf("intel report = %+v", report)
	}
	if report.Summary.LocalMatches != 2 || report.Summary.Allowlisted != 1 {
		t.Errorf("summary = %+v", report.Summary)
	}
	byValue := map[string]model.IntelIndicator{}
	for _, item := range report.Items {
		byValue[item.Value] = item
	}
	if ind := byValue["8.8.8.8"]; ind.Level != "critical" || ind.Country != "United States" || ind.ASN != "AS15169" {
		t.Errorf("8.8.8.8 = %+v", ind)
	}
	if ind := byValue["10.0.0.1"]; !ind.Allowlisted || ind.Level != "allow" || !ind.Internal {
		t.Errorf("10.0.0.1 = %+v", ind)
	}

	res = call(t, h, http.MethodGet, base+"?kind=domain&q=evil")
	decode(t, res, &report)
	if report.Total != 1 || len(report.Items) != 1 || report.Items[0].Value != "evil.example" {
		t.Errorf("filtered report = %+v", report)
	}

	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/intel"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/intel/iocs"), http.StatusMethodNotAllowed, "method_not_allowed")
	wantError(t, callJSON(t, h, http.MethodPost, "/api/v1/intel/iocs", `{"text":""}`), http.StatusBadRequest, "bad_request")
	wantError(t, callJSON(t, h, http.MethodPost, "/api/v1/intel/iocs", `{"text":"evil.example","mode":"nope"}`), http.StatusBadRequest, "bad_request")
	wantError(t, callJSON(t, h, http.MethodPost, "/api/v1/intel/iocs", `{"text":"not valid !!"}`), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"?limit=0"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"?kind=ip&limit=10&offset=bad"), http.StatusBadRequest, "bad_request")

	if res := callJSON(t, h, http.MethodDelete, "/api/v1/intel/iocs", ""); res.status != http.StatusOK {
		t.Fatalf("clear iocs status = %d body=%v", res.status, res.body)
	}
	if res := callJSON(t, h, http.MethodDelete, "/api/v1/intel/allowlist", ""); res.status != http.StatusOK {
		t.Fatalf("clear allowlist status = %d body=%v", res.status, res.body)
	}
	if res := callJSON(t, h, http.MethodDelete, "/api/v1/intel/geoip", ""); res.status != http.StatusOK {
		t.Fatalf("clear geoip status = %d body=%v", res.status, res.body)
	}
	res = call(t, h, http.MethodGet, base)
	decode(t, res, &report)
	if report.Libraries != (model.IntelLibraries{}) {
		t.Errorf("libraries after clear = %+v", report.Libraries)
	}
}
```
- [ ] **Step 2: 运行测试确认 RED**

Run: `go test -count=1 ./internal/api -run TestIntelEndpoints`

Expected: FAIL（新路由尚未注册，返回 404）。

- [ ] **Step 3: 实现**

`internal/api/intel.go`（完整文件）：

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
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/sre-zone/acapa/internal/intel"
	"github.com/sre-zone/acapa/internal/model"
)

type intelImportRequest struct {
	Text string `json:"text"`
	Mode string `json:"mode"`
}

func decodeIntelBody(w http.ResponseWriter, r *http.Request, dst any) *Error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return badRequest("invalid JSON body")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return badRequest("invalid JSON body")
	}
	return nil
}

func (a *API) intelReport(w http.ResponseWriter, r *http.Request) {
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
	report, err := a.store.IntelReport(r.Context(), captureID, queryText(r, "kind"), queryText(r, "level"), queryText(r, "q"), limit, offset)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (a *API) importIntel(w http.ResponseWriter, r *http.Request, which string) {
	var req intelImportRequest
	if apiErr := decodeIntelBody(w, r, &req); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	text := strings.TrimSpace(req.Text)
	if text == "" {
		writeError(w, r, badRequest("text is required"))
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "append"
	}
	if mode != "append" && mode != "replace" {
		writeError(w, r, badRequest("invalid mode %q: want append or replace", req.Mode))
		return
	}
	var (
		res model.IntelImportResult
		err error
	)
	switch which {
	case "iocs":
		entries, skipped := intel.ParseList(text)
		if len(entries) == 0 {
			writeError(w, r, badRequest("no valid indicators found (skipped %d lines)", skipped))
			return
		}
		res, err = a.store.ImportIocs(r.Context(), text, mode)
	case "allowlist":
		entries, skipped := intel.ParseList(text)
		if len(entries) == 0 {
			writeError(w, r, badRequest("no valid allowlist entries found (skipped %d lines)", skipped))
			return
		}
		res, err = a.store.ImportAllowlist(r.Context(), text, mode)
	case "geoip":
		entries, skipped := intel.ParseGeoIP(text)
		if len(entries) == 0 {
			writeError(w, r, badRequest("no valid geoip entries found (skipped %d lines)", skipped))
			return
		}
		res, err = a.store.ImportGeoIP(r.Context(), text, mode)
	}
	if err != nil {
		writeError(w, r, internal(err))
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *API) importIntelIocs(w http.ResponseWriter, r *http.Request) {
	a.importIntel(w, r, "iocs")
}

func (a *API) importIntelAllowlist(w http.ResponseWriter, r *http.Request) {
	a.importIntel(w, r, "allowlist")
}

func (a *API) importIntelGeoIP(w http.ResponseWriter, r *http.Request) {
	a.importIntel(w, r, "geoip")
}

func (a *API) clearIntel(w http.ResponseWriter, r *http.Request, which string) {
	var err error
	switch which {
	case "iocs":
		err = a.store.ClearIocs(r.Context())
	case "allowlist":
		err = a.store.ClearAllowlist(r.Context())
	case "geoip":
		err = a.store.ClearGeoIP(r.Context())
	}
	if err != nil {
		writeError(w, r, internal(err))
		return
	}
	writeJSON(w, http.StatusOK, model.IntelImportResult{})
}

func (a *API) clearIntelIocs(w http.ResponseWriter, r *http.Request) {
	a.clearIntel(w, r, "iocs")
}

func (a *API) clearIntelAllowlist(w http.ResponseWriter, r *http.Request) {
	a.clearIntel(w, r, "allowlist")
}

func (a *API) clearIntelGeoIP(w http.ResponseWriter, r *http.Request) {
	a.clearIntel(w, r, "geoip")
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
	mux.HandleFunc("GET /api/v1/captures/{id}/intel", a.intelReport)
	mux.HandleFunc("POST /api/v1/intel/iocs", a.importIntelIocs)
	mux.HandleFunc("DELETE /api/v1/intel/iocs", a.clearIntelIocs)
	mux.HandleFunc("POST /api/v1/intel/allowlist", a.importIntelAllowlist)
	mux.HandleFunc("DELETE /api/v1/intel/allowlist", a.clearIntelAllowlist)
	mux.HandleFunc("POST /api/v1/intel/geoip", a.importIntelGeoIP)
	mux.HandleFunc("DELETE /api/v1/intel/geoip", a.clearIntelGeoIP)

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
		"/api/v1/captures/{id}/intel":                           "GET",
		"/api/v1/intel/iocs":                                    "POST, DELETE",
		"/api/v1/intel/allowlist":                               "POST, DELETE",
		"/api/v1/intel/geoip":                                   "POST, DELETE",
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

Run: `gofmt -l internal cmd && go vet ./internal/api && go test -count=1 ./internal/api`

Expected: 无输出（gofmt/vet）且 API 测试全部 PASS。

- [ ] **Step 5: 提交**

```bash
git add internal/api/api.go internal/api/intel.go internal/api/intel_test.go
git commit -m "feat: expose intel report and library import APIs"
```

---

### Task 4: 威胁情报页面、主机 Geo/ASN 列与第 23 个 Playwright 验收

**Files:**
- Modify: `web/src/api/types.ts`
- Create: `web/src/api/intel.ts`
- Modify: `web/src/lib/hosts.ts`
- Modify: `web/src/lib/hosts.test.ts`
- Create: `web/src/lib/intel.ts`
- Create: `web/src/lib/intel.test.ts`
- Modify: `web/src/i18n/messages.ts`
- Modify: `web/src/i18n/messages.test.ts`
- Create: `web/src/pages/workspace/Intel/index.tsx`
- Modify: `web/src/pages/workspace/Hosts/index.tsx`
- Modify: `web/src/pages/workspace/index.tsx`
- Modify: `web/src/App.tsx`
- Modify: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: 任务 3 的 API 路径/响应结构、既有 `apiGet`/`apiPost`/`apiDelete`、`useQuery`/`useOutletContext`、`useI18n`、`formatCount`、既有 e2e 夹具 `buildDemoPcap`、workspace 路由与 `NAV_SECTIONS`。
- Produces: 类型 `IntelLink/IntelIndicator/IntelSummary/IntelLibraries/IntelReport/IntelImportResult` 与 `HostStat` 新字段；`getIntelReport`/`importIntelLibrary`/`clearIntelLibrary`；`lib/intel.ts` 标签/颜色/选项/Geo 文本辅助；`/captures/:id/intel` 路由与“威胁情报”导航、页面；主机清单 Geo/ASN 列与搜索；中英词典约 70 个 intel 键；第 23 个 e2e。

先写失败测试确认 RED，再实现确认 GREEN。

- [ ] **Step 1: 写失败测试**

`web/src/lib/intel.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import type { IntelIndicator } from '../api/types';
import {
  indicatorGeoText,
  intelKindColor,
  intelKindLabel,
  intelKindOptions,
  intelLevelColor,
  intelLevelLabel,
  intelLevelOptions,
} from './intel';

const indicator: IntelIndicator = {
  value: '8.8.8.8',
  kind: 'ip',
  sources: ['host'],
  level: 'critical',
  score: 100,
  confidence: 95,
  signals: [],
  techniques: [],
  country: 'United States',
  country_code: 'US',
  asn: 'AS15169',
  org: 'Google LLC',
  internal: false,
  allowlisted: false,
  local_match: true,
  local_note: 'ip:8.8.8.8',
  external_urls: [],
};

describe('intel helpers', () => {
  it('localizes kinds and levels', () => {
    expect(intelKindLabel('domain', 'zh')).toBe('域名');
    expect(intelKindLabel('domain', 'en')).toBe('Domain');
    expect(intelKindLabel('unknown', 'zh')).toBe('unknown');
    expect(intelKindLabel('', 'zh')).toBe('—');
    expect(intelLevelLabel('critical', 'zh')).toBe('严重');
    expect(intelLevelLabel('allow', 'en')).toBe('Allowlisted');
    expect(intelKindOptions('en').map((item) => item.value)).toContain('ja4');
    expect(intelLevelOptions('zh').map((item) => item.value)).toContain('internal');
  });

  it('maps colors and formats geo text', () => {
    expect(intelKindColor('ip')).toBe('blue');
    expect(intelKindColor('nope')).toBe('default');
    expect(intelLevelColor('critical')).toBe('magenta');
    expect(intelLevelColor('nope')).toBe('default');
    expect(indicatorGeoText(indicator)).toBe('United States · AS15169 · Google LLC');
    expect(indicatorGeoText({ ...indicator, country: '', asn: '', org: '' })).toBe('—');
  });
});
```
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
  country: 'Private',
  country_code: '',
  asn: '',
  org: '',
  internal: true,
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

  it('filters hosts by IP, hostname, OS, vendor, MAC, geo/ASN and port terms', () => {
    const publicHost: HostStat = {
      ...windowsHost,
      ip: '8.8.8.8',
      hostname: 'dns.google',
      os_guess: 'Network Device',
      country: 'United States',
      country_code: 'US',
      asn: 'AS15169',
      org: 'Google LLC',
      internal: false,
    };
    const hosts = [linuxHost, windowsHost, publicHost];
    expect(filterHosts(hosts, '')).toEqual(hosts);
    expect(filterHosts(hosts, '   ')).toEqual(hosts);
    expect(filterHosts(hosts, 'alice')).toEqual([linuxHost]);
    expect(filterHosts(hosts, '10.0.0.2')).toEqual([windowsHost]);
    expect(filterHosts(hosts, 'windows')).toEqual([windowsHost]);
    expect(filterHosts(hosts, 'RASPBERRY')).toEqual([linuxHost]);
    expect(filterHosts(hosts, 'united states')).toEqual([publicHost]);
    expect(filterHosts(hosts, 'as15169')).toEqual([publicHost]);
    expect(filterHosts(hosts, 'google llc')).toEqual([publicHost]);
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
    expect(dhcpKindLabel('Discover', 'en')).toBe('Discover');
    expect(dhcpKindLabel('Decline', 'en')).toBe('Decline');
    expect(dhcpKindLabel('Custom', 'en')).toBe('Custom');
  });
});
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
`web/e2e/acceptance.spec.ts`（完整文件）：

```ts
import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { buildCredsPcap, buildDemoPcap, buildDSBChaChaPcapng, buildExtendedPcap, buildFlowsPcap, buildHostsPcap, buildHTTP2Pcap, buildProtocolsPcap, buildSecurityPcap, buildTLSDecryptPcap, buildTLSHTTP1ForensicsPcap, buildTLSHTTP1GzipPcap, buildTLSPcap, HTTP2_KEYLOG, TLS_DECRYPT_KEYLOG, TLS_HTTP1_FORENSICS_KEYLOG, TLS_HTTP1_GZIP_KEYLOG } from './fixtures';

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
```
- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm test`

Expected: FAIL（`lib/intel.ts` 尚不存在 / 新词典键与 hosts 新字段断言失败）。

- [ ] **Step 3: 实现**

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
```
`web/src/api/intel.ts`（完整文件）：

```ts
import { apiDelete, apiGet, apiPost } from './client';
import type { IntelImportResult, IntelReport } from './types';

export type IntelKindFilter = 'all' | 'ip' | 'domain' | 'url' | 'hash' | 'ja3' | 'ja4' | 'file' | 'cert';
export type IntelLevelFilter = 'all' | 'critical' | 'high' | 'medium' | 'low' | 'info' | 'internal' | 'clean' | 'allow';
export type IntelLibraryKind = 'iocs' | 'allowlist' | 'geoip';
export type IntelImportMode = 'append' | 'replace';

export function getIntelReport(
  captureId: number,
  options: {
    kind?: IntelKindFilter;
    level?: IntelLevelFilter;
    q?: string;
    limit?: number;
    offset?: number;
  } = {},
): Promise<IntelReport> {
  const qs = new URLSearchParams({
    kind: options.kind ?? 'all',
    level: options.level ?? 'all',
    limit: String(options.limit ?? 100),
    offset: String(options.offset ?? 0),
  });
  if (options.q) qs.set('q', options.q);
  return apiGet<IntelReport>(`/api/v1/captures/${captureId}/intel?${qs.toString()}`);
}

export function importIntelLibrary(
  which: IntelLibraryKind,
  options: { text: string; mode: IntelImportMode },
): Promise<IntelImportResult> {
  return apiPost<IntelImportResult>(`/api/v1/intel/${which}`, options);
}

export function clearIntelLibrary(which: IntelLibraryKind): Promise<IntelImportResult> {
  return apiDelete(`/api/v1/intel/${which}`).then(() => ({ imported: 0, skipped: 0, total: 0 }));
}
```
`web/src/lib/hosts.ts`（完整文件）：

```ts
import type { ARPPair, DHCPEvent, HostStat } from '../api/types';
import { translate } from '../i18n/messages';
import type { Lang, MessageKey } from '../i18n/messages';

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
    const parts = [host.ip, host.hostname, host.os_guess, host.country, host.country_code, host.asn, host.org];
    for (const item of host.macs) parts.push(item.mac, item.vendor);
    for (const port of host.ports) parts.push(`${port.transport}/${port.port}`);
    const haystack = parts.join(' ').toLowerCase();
    return terms.every((term) => haystack.includes(term));
  });
}

const DHCP_KIND_KEYS: Record<string, MessageKey> = {
  Discover: 'hosts.dhcp.discover',
  Offer: 'hosts.dhcp.offer',
  Request: 'hosts.dhcp.request',
  Ack: 'hosts.dhcp.ack',
  Nak: 'hosts.dhcp.nak',
  Release: 'hosts.dhcp.release',
  Decline: 'hosts.dhcp.decline',
  Inform: 'hosts.dhcp.inform',
};

export function dhcpKindLabel(kind: string, lang: Lang = 'zh'): string {
  if (!kind) return '—';
  return Object.hasOwn(DHCP_KIND_KEYS, kind) ? translate(lang, DHCP_KIND_KEYS[kind]) : kind;
}
```
`web/src/lib/intel.ts`（完整文件）：

```ts
import type { IntelIndicator } from '../api/types';
import { translate } from '../i18n/messages';
import type { Lang, MessageKey } from '../i18n/messages';

export interface IntelOption {
  value: string;
  label: string;
}

const KIND_KEYS: Record<string, MessageKey> = {
  all: 'intel.kind.all',
  ip: 'intel.kind.ip',
  domain: 'intel.kind.domain',
  url: 'intel.kind.url',
  hash: 'intel.kind.hash',
  ja3: 'intel.kind.ja3',
  ja4: 'intel.kind.ja4',
  file: 'intel.kind.file',
  cert: 'intel.kind.cert',
};

const KIND_ORDER = ['all', 'ip', 'domain', 'url', 'hash', 'ja3', 'ja4', 'file', 'cert'];

const KIND_COLORS: Record<string, string> = {
  ip: 'blue',
  domain: 'geekblue',
  url: 'cyan',
  hash: 'purple',
  ja3: 'magenta',
  ja4: 'volcano',
  file: 'gold',
  cert: 'green',
};

const LEVEL_KEYS: Record<string, MessageKey> = {
  all: 'intel.level.all',
  critical: 'intel.level.critical',
  high: 'intel.level.high',
  medium: 'intel.level.medium',
  low: 'intel.level.low',
  info: 'intel.level.info',
  internal: 'intel.level.internal',
  clean: 'intel.level.clean',
  allow: 'intel.level.allow',
};

const LEVEL_ORDER = ['all', 'critical', 'high', 'medium', 'low', 'info', 'internal', 'clean', 'allow'];

const LEVEL_COLORS: Record<string, string> = {
  critical: 'magenta',
  high: 'red',
  medium: 'orange',
  low: 'blue',
  info: 'default',
  internal: 'cyan',
  clean: 'default',
  allow: 'green',
};

function label(map: Record<string, MessageKey>, value: string, lang: Lang): string {
  if (!value) return '—';
  return Object.hasOwn(map, value) ? translate(lang, map[value]) : value;
}

export function intelKindLabel(kind: string, lang: Lang = 'zh'): string {
  return label(KIND_KEYS, kind, lang);
}

export function intelKindColor(kind: string): string {
  return Object.hasOwn(KIND_COLORS, kind) ? KIND_COLORS[kind] : 'default';
}

export function intelLevelLabel(level: string, lang: Lang = 'zh'): string {
  return label(LEVEL_KEYS, level, lang);
}

export function intelLevelColor(level: string): string {
  return Object.hasOwn(LEVEL_COLORS, level) ? LEVEL_COLORS[level] : 'default';
}

function options(order: string[], keys: Record<string, MessageKey>, lang: Lang): IntelOption[] {
  return order.map((value) => ({
    value,
    label: Object.hasOwn(keys, value) ? translate(lang, keys[value]) : value,
  }));
}

export function intelKindOptions(lang: Lang = 'zh'): IntelOption[] {
  return options(KIND_ORDER, KIND_KEYS, lang);
}

export function intelLevelOptions(lang: Lang = 'zh'): IntelOption[] {
  return options(LEVEL_ORDER, LEVEL_KEYS, lang);
}

export function indicatorGeoText(indicator: IntelIndicator): string {
  const parts = [indicator.country];
  if (indicator.asn) parts.push(indicator.asn);
  if (indicator.org) parts.push(indicator.org);
  return parts.filter(Boolean).join(' · ') || '—';
}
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
  'intel.libraries.count': '{count} 条',
  'intel.import.iocs': '导入 IoC 库',
  'intel.import.allowlist': '导入白名单',
  'intel.import.geoip': '导入 GeoIP',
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
  'intel.libraries.count': '{count} entries',
  'intel.import.iocs': 'Import IoC Library',
  'intel.import.allowlist': 'Import Allowlist',
  'intel.import.geoip': 'Import GeoIP',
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
`web/src/pages/workspace/Intel/index.tsx`（完整文件）：

```tsx
import { useEffect, useState } from 'react';
import { Alert, App, Button, Card, Empty, Input, Modal, Popconfirm, Select, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import {
  clearIntelLibrary,
  getIntelReport,
  importIntelLibrary,
  type IntelKindFilter,
  type IntelLevelFilter,
  type IntelLibraryKind,
  type IntelImportMode,
} from '../../../api/intel';
import type { Capture, IntelIndicator } from '../../../api/types';
import { formatCount } from '../../../lib/format';
import {
  indicatorGeoText,
  intelKindColor,
  intelKindLabel,
  intelKindOptions,
  intelLevelColor,
  intelLevelLabel,
  intelLevelOptions,
} from '../../../lib/intel';
import { useI18n } from '../../../i18n';
import type { MessageKey } from '../../../i18n';

const IMPORT_TITLE_KEYS: Record<IntelLibraryKind, MessageKey> = {
  iocs: 'intel.import.title.iocs',
  allowlist: 'intel.import.title.allowlist',
  geoip: 'intel.import.title.geoip',
};

const IMPORT_PLACEHOLDER_KEYS: Record<IntelLibraryKind, MessageKey> = {
  iocs: 'intel.import.placeholder.iocs',
  allowlist: 'intel.import.placeholder.allowlist',
  geoip: 'intel.import.placeholder.geoip',
};

const CLEAR_LABEL_KEYS: Record<IntelLibraryKind, MessageKey> = {
  iocs: 'intel.clear.iocs',
  allowlist: 'intel.clear.allowlist',
  geoip: 'intel.clear.geoip',
};

export default function Intel() {
  const capture = useOutletContext<Capture>();
  const { t, lang } = useI18n();
  const { message } = App.useApp();
  const queryClient = useQueryClient();
  const [kind, setKind] = useState<IntelKindFilter>('all');
  const [level, setLevel] = useState<IntelLevelFilter>('all');
  const [q, setQ] = useState('');
  const [debouncedQ, setDebouncedQ] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(100);
  const [importKind, setImportKind] = useState<IntelLibraryKind | null>(null);
  const [importText, setImportText] = useState('');
  const [importMode, setImportMode] = useState<IntelImportMode>('append');
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedQ(q.trim()), 250);
    return () => window.clearTimeout(timer);
  }, [q]);

  const query = useQuery({
    queryKey: ['intel', capture.id, kind, level, debouncedQ, page, pageSize],
    queryFn: () => getIntelReport(capture.id, { kind, level, q: debouncedQ, limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const data = query.data;

  const openImport = (which: IntelLibraryKind) => {
    setImportKind(which);
    setImportText('');
    setImportMode('append');
  };

  const submitImport = async () => {
    if (!importKind) return;
    setSubmitting(true);
    try {
      const res = await importIntelLibrary(importKind, { text: importText, mode: importMode });
      message.success(t('intel.import.success', { imported: res.imported, skipped: res.skipped, total: res.total }));
      setImportKind(null);
      await queryClient.invalidateQueries({ queryKey: ['intel', capture.id] });
      await queryClient.invalidateQueries({ queryKey: ['hosts', capture.id] });
    } catch (err) {
      message.error(`${t('intel.import.error')}: ${errorMessage(err)}`);
    } finally {
      setSubmitting(false);
    }
  };

  const clearLibrary = async (which: IntelLibraryKind) => {
    try {
      await clearIntelLibrary(which);
      message.success(t('intel.clear.success'));
      await queryClient.invalidateQueries({ queryKey: ['intel', capture.id] });
      await queryClient.invalidateQueries({ queryKey: ['hosts', capture.id] });
    } catch (err) {
      message.error(`${t('intel.clear.error')}: ${errorMessage(err)}`);
    }
  };

  const columns: TableProps<IntelIndicator>['columns'] = [
    {
      title: t('intel.col.indicator'),
      key: 'value',
      width: 230,
      ellipsis: true,
      render: (_, item) => <span className="mono" title={item.value}>{item.value}</span>,
    },
    {
      title: t('intel.col.kind'),
      key: 'kind',
      width: 100,
      render: (_, item) => <Tag color={intelKindColor(item.kind)}>{intelKindLabel(item.kind, lang)}</Tag>,
    },
    {
      title: t('intel.col.level'),
      key: 'level',
      width: 100,
      render: (_, item) => <Tag color={intelLevelColor(item.level)}>{intelLevelLabel(item.level, lang)}</Tag>,
    },
    { title: t('intel.col.score'), key: 'score', width: 70, align: 'right', render: (_, item) => <span className="mono">{item.score}</span> },
    {
      title: t('intel.col.confidence'),
      key: 'confidence',
      width: 90,
      align: 'right',
      render: (_, item) => <span className="mono">{item.confidence}%</span>,
    },
    {
      title: t('intel.col.geo'),
      key: 'geo',
      width: 230,
      ellipsis: true,
      render: (_, item) => {
        const text = indicatorGeoText(item);
        return <span title={text}>{text}</span>;
      },
    },
    {
      title: t('intel.col.sources'),
      key: 'sources',
      width: 140,
      ellipsis: true,
      render: (_, item) => <span className="mono">{item.sources.join(', ') || '—'}</span>,
    },
    {
      title: t('intel.col.signals'),
      key: 'signals',
      ellipsis: true,
      render: (_, item) => {
        const signals = [item.local_note, ...item.signals].filter(Boolean);
        return <span title={signals.join(', ')}>{signals.join(', ') || '—'}</span>;
      },
    },
    {
      title: t('intel.col.external'),
      key: 'external',
      width: 170,
      render: (_, item) => (
        <span>
          {item.external_urls.map((link, index) => (
            <span key={link.name}>
              {index > 0 && ' · '}
              <a href={link.url} target="_blank" rel="noreferrer">{link.name}</a>
            </span>
          ))}
        </span>
      ),
    },
  ];

  const staleErrorAlert = query.isError && data && (
    <Alert
      type="error"
      showIcon
      message={t('intel.loadError')}
      description={errorMessage(query.error)}
      style={{ marginBottom: 12 }}
    />
  );

  let body;
  if (query.isPending && !data) {
    body = <div style={{ textAlign: 'center', padding: 64 }}><Spin /></div>;
  } else if (query.isError && !data) {
    body = (
      <Alert
        type="error"
        showIcon
        message={t('intel.loadError')}
        description={errorMessage(query.error)}
        action={<Button size="small" onClick={() => query.refetch()}>{t('intel.refresh')}</Button>}
      />
    );
  } else if (!data) {
    body = <Empty description={t('intel.empty')} />;
  } else {
    body = (
      <>
        {staleErrorAlert}
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 12, alignItems: 'center' }}>
          <Select
            value={kind}
            options={intelKindOptions(lang)}
            onChange={(value) => { setKind(value as IntelKindFilter); setPage(1); }}
            style={{ width: 140 }}
            aria-label={t('intel.filter.kind')}
          />
          <Select
            value={level}
            options={intelLevelOptions(lang)}
            onChange={(value) => { setLevel(value as IntelLevelFilter); setPage(1); }}
            style={{ width: 140 }}
            aria-label={t('intel.filter.level')}
          />
          <Input
            allowClear
            value={q}
            onChange={(event) => { setQ(event.target.value); setPage(1); }}
            placeholder={t('intel.filter.search')}
            style={{ width: 280 }}
          />
          <Button onClick={() => query.refetch()} loading={query.isFetching}>{t('intel.refresh')}</Button>
          <span style={{ flex: 1 }} />
          <Button type="primary" onClick={() => openImport('iocs')}>{t('intel.import.iocs')}</Button>
          <Button onClick={() => openImport('allowlist')}>{t('intel.import.allowlist')}</Button>
          <Button onClick={() => openImport('geoip')}>{t('intel.import.geoip')}</Button>
          {(['iocs', 'allowlist', 'geoip'] as IntelLibraryKind[]).map((which) => (
            <Popconfirm
              key={which}
              title={t(CLEAR_LABEL_KEYS[which])}
              onConfirm={() => clearLibrary(which)}
            >
              <Button danger size="small">{t(CLEAR_LABEL_KEYS[which])}</Button>
            </Popconfirm>
          ))}
        </div>
        <div className="page-subtitle" style={{ marginBottom: 12 }}>
          {t('intel.libraries.iocs')}: {t('intel.libraries.count', { count: formatCount(data.libraries.iocs) })} · {t('intel.libraries.allowlist')}: {t('intel.libraries.count', { count: formatCount(data.libraries.allowlist) })} · {t('intel.libraries.geoip')}: {t('intel.libraries.count', { count: formatCount(data.libraries.geoip) })}
        </div>
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">{t('intel.kpi.total')}</div><div className="kpi-value mono">{formatCount(data.summary.total)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('intel.kpi.local')}</div><div className="kpi-value mono">{formatCount(data.summary.local_matches)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('intel.kpi.allowlisted')}</div><div className="kpi-value mono">{formatCount(data.summary.allowlisted)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('intel.kpi.internal')}</div><div className="kpi-value mono">{formatCount(data.summary.internal)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('intel.kpi.public')}</div><div className="kpi-value mono">{formatCount(data.summary.public)}</div></div>
        </div>
        {data.total === 0 ? (
          <Empty description={t('intel.empty')} />
        ) : (
          <Table<IntelIndicator>
            rowKey={(item) => `${item.kind}-${item.value}`}
            size="small"
            className="packet-table"
            columns={columns}
            dataSource={data.items}
            loading={query.isFetching}
            pagination={{
              current: page,
              pageSize,
              total: query.data.total,
              showSizeChanger: true,
              pageSizeOptions: ['100', '200', '500'],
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
            scroll={{ x: 1400 }}
          />
        )}
      </>
    );
  }

  return (
    <>
      <Card title={t('intel.title')} extra={<span className="page-subtitle">{t('intel.subtitle')}</span>}>
        {body}
      </Card>
      <Modal
        open={importKind !== null}
        title={importKind ? t(IMPORT_TITLE_KEYS[importKind]) : ''}
        onCancel={() => setImportKind(null)}
        onOk={submitImport}
        confirmLoading={submitting}
        okText={t('intel.import.submit')}
        cancelText={t('intel.import.cancel')}
        width={640}
      >
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 8 }}>
          <span>{t('intel.import.mode')}</span>
          <Select
            value={importMode}
            onChange={(value) => setImportMode(value as IntelImportMode)}
            options={[
              { value: 'append', label: t('intel.import.mode.append') },
              { value: 'replace', label: t('intel.import.mode.replace') },
            ]}
            style={{ width: 140 }}
            aria-label={t('intel.import.mode')}
          />
        </div>
        <Input.TextArea
          value={importText}
          onChange={(event) => setImportText(event.target.value)}
          rows={10}
          placeholder={importKind ? t(IMPORT_PLACEHOLDER_KEYS[importKind]) : ''}
          aria-label={importKind ? t(IMPORT_TITLE_KEYS[importKind]) : ''}
        />
      </Modal>
    </>
  );
}
```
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
import { useI18n } from '../../../i18n';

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
  const { t } = useI18n();
  if (error) {
    return <Alert type="error" showIcon message={t('hosts.error.load')} description={errorMessage(error)} />;
  }
  return <Empty description={message} />;
}

export default function Hosts() {
  const capture = useOutletContext<Capture>();
  const { t, lang } = useI18n();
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
    { title: t('hosts.col.hostname'), key: 'hostname', width: 160, ellipsis: true, render: (_, host) => <span className="mono" title={host.hostname}>{host.hostname || '—'}</span> },
    { title: t('hosts.col.os'), key: 'os', width: 190, ellipsis: true, render: (_, host) => <span title={host.os_guess}>{host.os_guess || '—'}</span> },
    {
      title: t('hosts.col.geo'),
      key: 'geo',
      width: 220,
      ellipsis: true,
      render: (_, host) => {
        const text = [host.country, host.asn, host.org].filter(Boolean).join(' · ');
        return <span title={text}>{text || '—'}</span>;
      },
    },
    {
      title: t('hosts.col.macs'),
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
    { title: t('hosts.col.packets'), key: 'packets', width: 90, align: 'right', render: (_, host) => <span className="mono">{formatCount(host.packets)}</span> },
    { title: t('hosts.col.bytes'), key: 'bytes', width: 100, align: 'right', render: (_, host) => <span className="mono">{formatBytes(host.bytes)}</span> },
    {
      title: t('hosts.col.ports'),
      key: 'ports',
      width: 200,
      ellipsis: true,
      render: (_, host) => {
        const text = host.ports.map((port) => `${port.transport}/${port.port}`).join(', ');
        return <span className="mono" title={text}>{text || '—'}</span>;
      },
    },
    { title: t('hosts.col.first'), key: 'first', width: 165, render: (_, host) => <span className="mono">{host.first_ts ? formatLocalDateTime(host.first_ts) : '—'}</span> },
    { title: t('hosts.col.last'), key: 'last', width: 165, render: (_, host) => <span className="mono">{host.last_ts ? formatLocalDateTime(host.last_ts) : '—'}</span> },
  ];

  const arpColumns: TableProps<ARPPair>['columns'] = [
    { title: 'IP', key: 'ip', width: 150, render: (_, pair) => <span className="mono">{pair.ip}</span> },
    { title: 'MAC', key: 'mac', width: 170, render: (_, pair) => <span className="mono">{pair.mac}</span> },
    { title: t('hosts.col.vendor'), key: 'vendor', ellipsis: true, render: (_, pair) => <span title={pair.vendor}>{pair.vendor || '—'}</span> },
    { title: t('hosts.col.packets'), key: 'packets', width: 90, align: 'right', render: (_, pair) => <span className="mono">{formatCount(pair.packets)}</span> },
    { title: t('hosts.col.first'), key: 'first', width: 165, render: (_, pair) => <span className="mono">{pair.first_ts ? formatLocalDateTime(pair.first_ts) : '—'}</span> },
    { title: t('hosts.col.last'), key: 'last', width: 165, render: (_, pair) => <span className="mono">{pair.last_ts ? formatLocalDateTime(pair.last_ts) : '—'}</span> },
  ];

  const dhcpColumns: TableProps<DHCPEvent>['columns'] = [
    { title: t('hosts.col.seq'), key: 'seq', width: 80, align: 'right', render: (_, event) => <span className="mono">{event.seq}</span> },
    { title: t('hosts.col.time'), key: 'time', width: 165, render: (_, event) => <span className="mono">{event.timestamp ? formatLocalDateTime(event.timestamp) : '—'}</span> },
    {
      title: t('hosts.col.kind'),
      key: 'kind',
      width: 100,
      render: (_, event) => (
        <Tag color={DHCP_KIND_COLORS[event.kind] ?? 'default'} style={{ marginInlineEnd: 0 }} title={event.kind}>
          {dhcpKindLabel(event.kind, lang)}
        </Tag>
      ),
    },
    { title: 'MAC', key: 'mac', width: 170, render: (_, event) => <span className="mono">{event.mac || '—'}</span> },
    { title: t('hosts.col.hostname'), key: 'hostname', width: 160, ellipsis: true, render: (_, event) => <span className="mono" title={event.hostname}>{event.hostname || '—'}</span> },
    { title: t('hosts.col.allocatedIp'), key: 'ip', width: 140, render: (_, event) => <span className="mono">{event.ip || '—'}</span> },
    { title: t('hosts.col.vendor'), key: 'vendor', ellipsis: true, render: (_, event) => <span title={event.vendor}>{event.vendor || '—'}</span> },
  ];

  const hostsBody = (() => {
    if (hostsQuery.isPending && !hostsQuery.data) {
      return <div style={{ textAlign: 'center', padding: 48 }}><Spin /></div>;
    }
    if (hostsQuery.isError && !hostsQuery.data) {
      return <EmptyState error={hostsQuery.error} message={t('hosts.empty.hosts')} />;
    }
    if (!hostsQuery.data) return <Empty description={t('hosts.empty.hosts')} />;
    const total = hostsQuery.data.total;
    return (
      <>
        {hostsQuery.isError && (
          <Alert type="error" showIcon message={t('hosts.error.hosts')} description={errorMessage(hostsQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Input
          allowClear
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          placeholder={t('hosts.search.placeholder')}
          style={{ maxWidth: 420, marginBottom: 12 }}
        />
        {filteredHosts.length === 0 ? (
          <Empty description={search.trim() ? t('hosts.empty.filtered') : t('hosts.empty.hosts')} />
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
              showTotal: (shown) => (search.trim() ? t('hosts.filter.total', { count: formatCount(shown) }) : formatTableTotal(total, total, lang)),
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
      return <Alert type="error" showIcon message={t('hosts.error.arp')} description={errorMessage(arpQuery.error)} />;
    }
    if (arpItems.length === 0) return <Empty description={t('hosts.empty.arp')} />;
    return (
      <>
        {arpQuery.isError && (
          <Alert type="error" showIcon message={t('hosts.error.arp')} description={errorMessage(arpQuery.error)} style={{ marginBottom: 12 }} />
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
            showTotal: (total) => formatTableTotal(total, total, lang),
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
      return <Alert type="error" showIcon message={t('hosts.error.dhcp')} description={errorMessage(dhcpQuery.error)} />;
    }
    if (dhcpItems.length === 0) return <Empty description={t('hosts.empty.dhcp')} />;
    return (
      <>
        {dhcpQuery.isError && (
          <Alert type="error" showIcon message={t('hosts.error.dhcp')} description={errorMessage(dhcpQuery.error)} style={{ marginBottom: 12 }} />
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
            showTotal: (total) => formatTableTotal(total, total, lang),
          }}
          scroll={{ x: 1000 }}
        />
      </>
    );
  })();

  return (
    <Card
      title={t('hosts.title')}
      extra={<span className="page-subtitle">{t('hosts.subtitle')}</span>}
    >
      <div className="kpi-grid">
        <div className="kpi-card"><div className="kpi-label">{t('hosts.kpi.total')}</div><div className="kpi-value mono">{formatCount(hostsQuery.data?.total ?? 0)}</div></div>
        <div className="kpi-card"><div className="kpi-label">{t('hosts.kpi.named')}</div><div className="kpi-value mono">{formatCount(namedHosts)}</div></div>
        <div className="kpi-card"><div className="kpi-label">{t('hosts.kpi.vendor')}</div><div className="kpi-value mono">{formatCount(vendorHosts)}</div></div>
        <div className="kpi-card"><div className="kpi-label">{t('hosts.kpi.arp')}</div><div className="kpi-value mono">{formatCount(arpItems.length)}</div></div>
        <div className="kpi-card"><div className="kpi-label">{t('hosts.kpi.dhcp')}</div><div className="kpi-value mono">{formatCount(dhcpItems.length)}</div></div>
      </div>
      <Tabs
        activeKey={tab}
        onChange={setTab}
        items={[
          { key: 'hosts', label: t('hosts.tab.hosts'), children: hostsBody },
          { key: 'arp', label: t('hosts.tab.arp'), children: arpBody },
          { key: 'dhcp', label: t('hosts.tab.dhcp'), children: dhcpBody },
        ]}
      />
    </Card>
  );
}
```
`web/src/pages/workspace/index.tsx`（完整文件）：

```tsx
import { useEffect, useMemo, useRef, useState } from 'react';
import type { ChangeEvent } from 'react';
import { Alert, App, Button, Progress, Select, Spin, Tag } from 'antd';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, NavLink, Outlet, useLocation, useNavigate, useParams } from 'react-router';
import { listCaptures, uploadCapture } from '../../api/captures';
import { errorMessage } from '../../api/client';
import { isActiveCapture, isActiveStatus, useCapture } from '../../api/hooks';
import { getTimeline } from '../../api/stats';
import type { TimelineBucket } from '../../api/types';
import { LanguageSwitch } from '../../components/LanguageSwitch';
import { ThroughputSparkline } from '../../components/ThroughputSparkline';
import { useI18n } from '../../i18n';
import type { MessageKey } from '../../i18n';
import { formatBytes, formatCount, formatDuration, formatThroughput } from '../../lib/format';
import { sparklinePeak } from '../../lib/sparkline';
import { captureSwitchOptions, switchCapturePath } from '../../lib/workspace';

const NAV_SECTIONS: Array<{
  titleKey: MessageKey;
  items: Array<{ path: string; labelKey: MessageKey }>;
}> = [
  { titleKey: 'nav.section.overview', items: [{ path: 'overview', labelKey: 'nav.overview' }] },
  {
    titleKey: 'nav.section.traffic',
    items: [
      { path: 'packets', labelKey: 'nav.packets' },
      { path: 'layers', labelKey: 'nav.layers' },
      { path: 'conversations', labelKey: 'nav.conversations' },
      { path: 'flows', labelKey: 'nav.flows' },
      { path: 'charts', labelKey: 'nav.charts' },
      { path: 'topology', labelKey: 'nav.topology' },
    ],
  },
  {
    titleKey: 'nav.section.application',
    items: [
      { path: 'app/dns', labelKey: 'nav.dns' },
      { path: 'app/http', labelKey: 'nav.http' },
      { path: 'app/tls', labelKey: 'nav.tls' },
      { path: 'app/credentials', labelKey: 'nav.credentials' },
      { path: 'app/files', labelKey: 'nav.files' },
    ],
  },
  { titleKey: 'nav.section.security', items: [{ path: 'security', labelKey: 'nav.security' }, { path: 'intel', labelKey: 'nav.intel' }] },
  { titleKey: 'nav.section.forensics', items: [{ path: 'hosts', labelKey: 'nav.hosts' }] },
  { titleKey: 'nav.section.reports', items: [{ path: 'report', labelKey: 'nav.report' }] },
];

const EMPTY_TIMELINE_ITEMS: TimelineBucket[] = [];

export default function Workspace() {
  const params = useParams();
  const captureId = Number(params.id);
  const query = useCapture(captureId);
  const navigate = useNavigate();
  const location = useLocation();
  const queryClient = useQueryClient();
  const { message } = App.useApp();
  const { t } = useI18n();
  const wasActive = useRef(false);
  const mountedRef = useRef(true);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [switching, setSwitching] = useState(false);
  const active = isActiveCapture(query.data);
  const capturesQuery = useQuery({ queryKey: ['captures'], queryFn: listCaptures });
  const timelineQuery = useQuery({
    queryKey: ['stats', 'timeline', captureId],
    queryFn: () => getTimeline(captureId),
    enabled: query.isSuccess && Number.isFinite(captureId) && captureId > 0,
    refetchInterval: isActiveStatus(query.data?.status ?? 'completed') ? 1000 : false,
  });

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (wasActive.current && !active && query.data) {
      queryClient.invalidateQueries({ queryKey: ['stats'] });
      queryClient.invalidateQueries({ queryKey: ['packets', captureId] });
      queryClient.invalidateQueries({ queryKey: ['traffic'] });
      queryClient.invalidateQueries({ queryKey: ['app'] });
      queryClient.invalidateQueries({ queryKey: ['hosts'] });
      queryClient.invalidateQueries({ queryKey: ['security'] });
      queryClient.invalidateQueries({ queryKey: ['intel'] });
      queryClient.invalidateQueries({ queryKey: ['report'] });
    }
    wasActive.current = active;
  }, [active, query.data, captureId, queryClient]);

  const sparklineItems = timelineQuery.data?.items ?? EMPTY_TIMELINE_ITEMS;
  const peakBytes = useMemo(() => sparklinePeak(sparklineItems), [sparklineItems]);
  const peakLabel = useMemo(() => {
    const timeline = timelineQuery.data;
    if (!timeline || peakBytes <= 0 || timeline.bucket_ns <= 0) return '—';
    return formatThroughput(peakBytes, timeline.bucket_ns / 1_000_000_000);
  }, [peakBytes, timelineQuery.data]);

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
          message={t('workspace.loadError')}
          description={query.isError ? errorMessage(query.error) : t('workspace.notFound')}
          action={
            <Button size="small" onClick={() => navigate('/')}>
              {t('workspace.backToList')}
            </Button>
          }
        />
      </div>
    );
  }
  const capture = query.data;
  const percent = Math.round(capture.progress * 100);

  const handleSwitch = (nextId: number) => {
    if (nextId === captureId) return;
    navigate(switchCapturePath(location.pathname, captureId, nextId));
  };

  const handleUpload = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    setSwitching(true);
    try {
      const created = await uploadCapture(file, () => {});
      if (!mountedRef.current) return;
      message.success(t('workspace.uploaded', { name: created.name }));
      await queryClient.invalidateQueries({ queryKey: ['captures'] });
      if (!mountedRef.current) return;
      navigate(`/captures/${created.id}/overview`);
    } catch (err) {
      if (mountedRef.current) {
        message.error(t('workspace.uploadFailed', { name: file.name, error: errorMessage(err) }));
      }
    } finally {
      if (mountedRef.current) setSwitching(false);
    }
  };

  return (
    <div className="page">
      <div className="workspace-shell">
        <aside className="workspace-sidebar">
          <div className="workspace-sidebar-links">
            <Link to="/" className="workspace-back-link">
              {t('workspace.back')}
            </Link>
            <Link to="/help" className="workspace-back-link">
              {t('workspace.help')}
            </Link>
          </div>
          <div className="workspace-sidebar-title" title={capture.name}>
            {capture.name}
          </div>
          <nav className="workspace-view-switch">
            {NAV_SECTIONS.map((section) => (
              <div key={section.titleKey}>
                <div className="nav-section">{t(section.titleKey)}</div>
                {section.items.map((item) => (
                  <NavLink
                    key={item.path}
                    to={`/captures/${captureId}/${item.path}`}
                    className={({ isActive }) =>
                      isActive ? 'workspace-nav-link active' : 'workspace-nav-link'
                    }
                  >
                    {t(item.labelKey)}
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
              {capture.status === 'failed' && <Tag color="error">{t('status.failed')}</Tag>}
              <div className="workspace-title-actions">
                <span className="workspace-sparkline" title={t('workspace.sparklineTitle')}>
                  <ThroughputSparkline items={sparklineItems} />
                </span>
                <span className="workspace-sparkline-meta">
                  <span className="page-subtitle">{t('workspace.peakThroughput')}</span>
                  <strong className="mono">{peakLabel}</strong>
                </span>
                <Select
                  className="workspace-switch-select"
                  value={capture.id}
                  options={captureSwitchOptions(capture, capturesQuery.data?.items ?? [])}
                  onChange={(nextId) => handleSwitch(nextId)}
                  showSearch
                  optionFilterProp="label"
                  loading={capturesQuery.isPending}
                  status={capturesQuery.isError ? 'warning' : undefined}
                  disabled={switching}
                  popupMatchSelectWidth={false}
                  style={{ width: 230 }}
                  aria-label={t('workspace.switchFile')}
                />
                {capturesQuery.isError && (
                  <span className="page-subtitle" title={t('workspace.listLoadFailedTitle')}>
                    {t('workspace.listLoadFailed')}
                  </span>
                )}
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".pcap,.pcapng"
                  aria-label={t('workspace.uploadNew')}
                  style={{ display: 'none' }}
                  onChange={handleUpload}
                />
                <Button size="small" loading={switching} onClick={() => fileInputRef.current?.click()}>
                  {t('workspace.uploadNew')}
                </Button>
                <LanguageSwitch />
              </div>
            </div>
            <div className="workspace-meta">
              <span>
                {t('workspace.meta.format')}
                <strong>{capture.format ? capture.format.toUpperCase() : '—'}</strong>
                {capture.link_type_name ? ` · ${capture.link_type_name}` : ''}
              </span>
              <span>
                {t('workspace.meta.packets')}
                <strong className="mono">{formatCount(capture.packet_count)}</strong>
              </span>
              <span>
                {t('workspace.meta.bytes')}
                <strong className="mono">{formatBytes(capture.total_bytes)}</strong>
              </span>
              <span>
                {t('workspace.meta.duration')}
                <strong className="mono">{formatDuration(capture.duration_s)}</strong>
              </span>
            </div>
            {capture.status === 'queued' && (
              <div className="progress-row">
                <Tag color="processing" style={{ marginInlineEnd: 0 }}>
                  {t('workspace.queued')}
                </Tag>
                <span className="progress-label">{t('workspace.queuedHint')}</span>
              </div>
            )}
            {capture.status === 'processing' && (
              <div className="progress-row">
                <Progress percent={percent} status="active" showInfo={false} />
                <span className="progress-label">
                  {t('workspace.processing', { percent, count: formatCount(capture.packet_count) })}
                </span>
              </div>
            )}
            {capture.status === 'failed' && (
              <Alert
                type="error"
                showIcon
                message={t('workspace.failed')}
                description={capture.error || t('workspace.unknownError')}
                style={{ marginTop: 12 }}
              />
            )}
          </div>
          {active && (
            <div style={{ marginBottom: 12, color: '#8b949e', fontSize: 13 }}>
              {t('workspace.activeNotice')}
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
import enUS from 'antd/locale/en_US';
import zhCN from 'antd/locale/zh_CN';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router';
import { I18nProvider, useI18n } from './i18n';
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
import HelpPage from './pages/HelpPage';
import Hosts from './pages/workspace/Hosts';
import Intel from './pages/workspace/Intel';
import Layers from './pages/workspace/Layers';
import Overview from './pages/workspace/Overview';
import Packets from './pages/workspace/Packets';
import Report from './pages/workspace/Report';
import Security from './pages/workspace/Security';
import Topology from './pages/workspace/Topology';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

function AppShell() {
  const { lang } = useI18n();
  return (
    <ConfigProvider
      locale={lang === 'en' ? enUS : zhCN}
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
              <Route path="/help" element={<HelpPage />} />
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
                <Route path="security" element={<Security />} />
                <Route path="intel" element={<Intel />} />
                <Route path="report" element={<Report />} />
              </Route>
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </BrowserRouter>
        </QueryClientProvider>
      </AntdApp>
    </ConfigProvider>
  );
}

export function App() {
  return (
    <I18nProvider>
      <AppShell />
    </I18nProvider>
  );
}
```
- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build && pnpm e2e`

Expected: PASS（TypeScript 无错误；Vitest 25 个文件 98 个通过；构建成功；Playwright 23 个验收全部通过，含既有 22 个与第 23 个 `score indicators with local IoC, allowlist and GeoIP`）。

- [ ] **Step 5: 提交**

```bash
git add web/src/api/types.ts web/src/api/intel.ts web/src/lib/hosts.ts web/src/lib/hosts.test.ts web/src/lib/intel.ts web/src/lib/intel.test.ts web/src/i18n/messages.ts web/src/i18n/messages.test.ts web/src/pages/workspace/Intel/index.tsx web/src/pages/workspace/Hosts/index.tsx web/src/pages/workspace/index.tsx web/src/App.tsx web/e2e/acceptance.spec.ts
git commit -m "feat: add threat intel page, host geo columns and e2e"
```

---

## 执行后修订（2026-12-18）

按 Subagent-driven 方式在 worktree `intel-geoip` 执行 4 个任务并 fast-forward 合并到本地 `main`。实现提交：`50377a4`（Task 1 `internal/intel` 解析/匹配与 GeoDB）、`8bad325`（Task 2 迁移 010、模型、本地库/store Intel 报告与主机 GeoIP 富化）、`e23dd82`（Task 3 Intel 报告与库导入/清空 API）、`898589b`（Task 4 前端威胁情报页、主机 Geo/ASN 列与第 23 个 Playwright 验收）、`aad76af`（终审修复：GeoIP 引号/空列解析、HTTP 解密/HTTP2 指标来源、TLS/证书采集上限、索引化匹配与 GeoDB、复用 captureAnalysis、搜索防抖与清空库 UI、占位提示与测试）。任务评审 Task 1/2/3/4 均 Approved；整分支终审 With fixes（1 Critical：`ParseGeoIP` 以正则折叠连续分隔符导致空列错位且不识别带逗号引号字段；4 Important：HTTP 指标仅取单包表遗漏重组/解密 HTTP/1.1 与 HTTP/2、TLS/证书查询无上限、每次请求全表加载/线性匹配/重复 captureAnalysis 且搜索无防抖、页面缺少清空本地库入口；另有 9 项 Minor）→ 修复 `aad76af` 经定向复审全部 ADDRESSED、无新增 Critical/Important。合并后 `main` 代码提交为 `aad76af`；本计划修改文件的代码块已与合并后实现同步，spec §17.26 与路线图状态同步更新。

### 最终验证（合并后 main，`aad76af`）

- Go：`gofmt -l internal cmd` 无输出，`go vet ./...` 无输出，`go test -count=1 -v ./...` 全通过，顶层 `--- PASS` 411 行、`--- FAIL` 0 行（起点 408；本计划修复轮新增 3 个测试函数：intel 2、store 1，另扩展既有 filter/i18n/API 断言）；`go.mod`、`go.sum`、`web/package.json`、`web/pnpm-lock.yaml` 未变化；新增迁移 010（仅三张全局表）。
- 前端：`npx tsc --noEmit` 通过；`pnpm test` 25 个文件 98 个测试通过；`pnpm build` 成功；`pnpm e2e` 23 个 Playwright 验收通过（约 1.3 分钟，含既有 22 个与第 23 个 `score indicators with local IoC, allowlist and GeoIP`）。
- 任务评审：Task 1/2/3/4 Approved；终审 With fixes；修复轮定向复审 All findings addressed, no new Critical/Important breakage。

### 裁决与修复记录

1. **终审 Critical/Important 修复（`aad76af`）**：
   - `ParseGeoIP` 改为 `splitGeoRecord`：按首个引号外语义分隔符（逗号/分号/Tab/竖线）切分，保留空列并支持双引号字段（含逗号与 `""` 转义）；末尾多余列按实际分隔符拼回 `org`；新增空列、引号组织名、分号/Tab 记录测试。
   - `IntelReport` HTTP 指标同时采集 `capture_http_messages`（host 与 URI 分别限量 5000）、`httpReportFromFlows`（含 TLS 解密 HTTP/1.1）与 `HTTP2Report`（含解密 h2），按加密标志或 443 端口推导 `https`，支持 `http://`/`https://` 绝对形式 URI并去重来源；新增 `TestIntelReportDecryptedFlowHTTP` 覆盖解密 `/secret` 与绝对 URI。
   - TLS/证书指标查询增加 `ORDER BY ... LIMIT 5000` 上限；`HostStats` 的 `geoDB` 仅查询 `intel_geo`；`intel.NewMatcher` 以 IP 精确/前缀、域名后缀与按 kind 精确映射索引本地库，`GeoDB` 用前缀映射实现最长前缀查找；`IntelReport` 仅执行一次 `captureAnalysis` 并通过 `securityReportWithAnalysis`/`fileReportWithAnalysis` 共享结果。
   - Intel 页面搜索框 250ms 防抖；新增三个本地库清空按钮（Popconfirm 确认）调用 `clearIntelLibrary`，成功/失败提示并刷新 `intel`/`hosts` 查询；导入占位提示与 `DetectKind`/解析规则对齐；`filterHosts` 增加国家/ASN/组织断言，库计数使用 `intel.libraries.count`。
2. **接受的非阻塞限制**：GeoIP 为本地 CSV/TSV/分隔符规则而非 MMDB；外部情报仅生成查询链接不联网；HTTP/TLS/证书/文件指标采集上限 5000/5000/5000/1000，hosts 20000，DNS 5000；流式 HTTP/HTTP2 指标每轮报告重新收集（实时计算无缓存）；本地库为全局共享表（跨捕获）；白名单只影响情报评分不改安全告警；不做手动裁决/评分持久化；`ParseList` 以 `, ; Tab |` 分隔每行字段，行内注释不支持（仅整行 `#`/`//` 注释）；无鉴权。
3. **产物与清理**：worktree 的 `web/node_modules` 符号链接与构建/e2e 产物未入库，合并前已清理（恢复受跟踪的 `internal/webui/dist/.gitkeep`）；合并后清理 worktree、分支、SDD 工作区与 `/tmp/acapa-plan32`。

### 下一阶段交接

阶段 6d-3 已交付：本地 IoC/白名单/GeoIP 库导入/替换/清空、离线威胁指标评分报告、主机 Geo/ASN 富化、前端威胁情报页与第 23 个 e2e。路线图第 7 阶段后续计划：6d-4 40+ 安全规则扩充；6d-5 容器格式、正则过滤、报告导出补齐。
