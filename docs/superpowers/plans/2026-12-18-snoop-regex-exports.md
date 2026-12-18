# 容器格式、正则过滤与报告导出补齐 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 完成路线图第 7 阶段最后一片 6d-5：支持 Snoop v2 抓包容器读取，新增显示过滤器正则操作符 `matches`（SQLite 确定性函数 `acapa_regexp`），补齐报告导出的 IoC CSV 与资产 CSV 两种格式，并在前端上传接受 `.snoop`、帮助页展示正则过滤器示例、报告页展示 8 种导出格式，附带第 24 个 Playwright 验收。

**Architecture:** `internal/pcapfile` 在既有 pcap/pcapng 读取器旁增加 Snoop v2 头部与 24 字节记录解析（保留 countingReader 进度统计与既有 Reader 接口）；`internal/filter` 的字符串比较新增 `matches` 操作符并做 RE2 编译/长度/引号校验，`internal/store/store.go` 注册 `acapa_regexp` 标量函数（编译缓存、大小写不敏感）供查询层执行；`internal/report` 新增 `IoCCSV`/`AssetsCSV` 渲染并在 `internal/api/report.go` 暴露 `ioccsv`/`assets` 格式；前端只做格式类型/词典/帮助示例/上传接受与 e2e 扩展。

**Tech Stack:** Go 1.27.5、modernc.org/sqlite、React 19 + TypeScript 7 + antd 6 + Vitest + Playwright。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md`

## Global Constraints

- 复用现有 `github.com/sre-zone/acapa` 模块与目录结构；**不新增 Go/前端依赖，不改 `go.mod`/`go.sum`/`web/package.json`/`web/pnpm-lock.yaml`**。
- 新增/修改的 Go 文件保持 MIT 版权头；web 文件不加版权头。
- 不新增数据库迁移、不修改既有表/API 语义；pcap/pcapng 读取与既有 6 种报告导出行为不变，仅增量增加 Snoop 与 `ioccsv`/`assets`。
- 正则使用 Go RE2（`regexp`），不接受无法编译的正则；模式长度上限 256 字节，匹配大小写不敏感；`matches` 只接受带引号模式且不能为空；只允许字符串字段使用 `matches`，SQL 使用参数绑定不拼接用户模式。
- Snoop 解析必须防御损坏文件：版本必须为 2，datalink 必须在支持映射表内，记录头至少 24 字节，单记录负载上限 64 MiB，且不得读出文件范围；错误后 Reader 按既有语义耗尽返回 EOF。
- 报告 CSV 导出必须带 `X-Content-Type-Options: nosniff`、正确 `Content-Type`/`Content-Disposition`、文件名 `capture-<id>-iocs.csv`/`capture-<id>-assets.csv`；公式注入前缀 `'` 规则沿用 `csvGuard`。
- 前端 i18n 中英成对新增 `report.format.ioccsv.*`、`report.format.assets.*`、`help.filter.regex` 等键；上传接受 `.pcap,.pcapng,.cap,.snoop`；既有 23 个 Playwright 验收保留并新增第 24 个（共 24 个）。
- 无鉴权（“先不做鉴权，后期再加鉴权。”）；不提交构建产物/临时 data 目录。

## Review Focus

- **损坏/恶意 Snoop 文件边界**：截断头部/记录、错误 magic/版本/datalink、记录长度小于 24、超大或超出剩余文件长度的负载、截断数据/填充必须返回错误而不是 panic、越界读取或大内存分配；由 `TestSnoopMalformed`、`TestOpenReadsSnoop` 覆盖。
- **Snoop 长度与时间语义**：`origLen` 映射 `WireLen`，`inclLen` 与记录负载取较小值映射 `CapLen`/数据，时间戳由秒/微秒换算，datalink 映射与无包文件 EOF/BytesRead 正确；由 `TestOpenReadsSnoop`、`TestSnoopDatalinksAndCaps` 覆盖。
- **正则编译安全与边界**：未加引号、空模式、超长模式、非法正则与非字符串字段的 `matches` 必须被 `Compile` 拒绝；RE2 无回溯灾难；大小写不敏感匹配；SQLite 函数对 nil/非法模式返回 0 且不崩溃；由 `TestCompile`、`TestCompileRejectsInvalidExpressions`、`TestListPacketsFilterExpressions` 覆盖。
- **CSV 导出注入与格式兼容**：IoC/资产 CSV 的表头、行内容、引号/换行安全、公式注入 guard、空报告仅表头、Content-Type/Disposition/nosniff 与非法格式 400 消息同步更新；由 `TestIoCAndAssetsCSV`、`TestReportEndpointAndExports` 覆盖。
- **端到端黄金路径与回归**：上传 `.snoop` 后能解析 5 包、在数据包页用 `matches` 过滤到 1 包、报告页下载 `-iocs.csv`/`-assets.csv` 并校验内容，同时既有 23 个验收（含上传标题文案与精确链接选择器）保持通过；由 `acceptance.spec.ts` 第 24 个用例与既有用例覆盖。

---

### Task 1: Snoop v2 抓包容器读取（`internal/pcapfile`）

**Files:**
- Modify: `internal/pcapfile/pcapfile.go`
- Modify: `internal/pcapfile/pcapfile_test.go`

**Interfaces:**
- Consumes: 既有 `Format`/`Sniff(head)`/`Reader`/`countingReader` 与 `Open`；上游 ingest 通过 `pcapfile.Sniff` 与 `pcapfile.Open` 识别/读取格式。
- Produces: `Format` 常量 `SNOOP = "snoop"`；`Sniff` 识别 8 字节 `snoop\0\0\0` magic；`Open` 读取 16 字节 Snoop 头部（be32 version=2、be32 datalink），按 `snoopDatalinks{0:Ethernet,2:TokenRing,4:Ethernet,5:C_HDLC,8:FDDI}` 映射 LinkType；`Reader.Read` 解析 24 字节记录头（origLen/inclLen/recLen/sec/usec/drops）并返回 `Packet{Data,Seq,Timestamp,CapLen,WireLen,LinkType}`；`Reader.Format/LinkType/BytesRead/Size` 对 Snoop 生效。

- [ ] **Step 1: 编写失败测试（Snoop Sniff/读取/datalink/损坏文件）**

`internal/pcapfile/pcapfile_test.go`（完整文件）：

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

package pcapfile

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/testpackets"
)

// base is on a microsecond boundary so that microsecond files round-trip it exactly.
var base = time.Date(2026, 7, 29, 11, 58, 42, 123456000, time.UTC)

// samples returns three Ethernet frames: TCP over IPv4, ARP, and UDP over IPv6.
func samples() [][]byte {
	return [][]byte{
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(1234, 80), gopacket.Payload([]byte("hello"))),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi"))),
	}
}

func captureInfo(i int, data []byte) gopacket.CaptureInfo {
	return gopacket.CaptureInfo{Timestamp: base.Add(time.Duration(i) * time.Second), CaptureLength: len(data), Length: len(data)}
}

func writePcap(t *testing.T, newWriter func(io.Writer) *pcapgo.Writer, packets [][]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "capture.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := newWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for i, data := range packets {
		if err := w.WritePacket(captureInfo(i, data), data); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func writePcapng(t *testing.T, packets []gopacket.CaptureInfo, data [][]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "capture.pcapng")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w, err := pcapgo.NewNgWriter(f, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	for i := range data {
		if err := w.WritePacket(packets[i], data[i]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// readAll reads every packet of a file and returns copies of them together with the reader.
func readAll(t *testing.T, path string) ([]*Packet, *Reader) {
	t.Helper()
	r, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { r.Close() })
	var out []*Packet
	for {
		p, err := r.Read()
		if errors.Is(err, io.EOF) {
			return out, r
		}
		if err != nil {
			t.Fatalf("Read packet %d: %v", len(out)+1, err)
		}
		p.Data = append([]byte(nil), p.Data...)
		out = append(out, p)
	}
}

func TestSniff(t *testing.T) {
	cases := []struct {
		name string
		head []byte
		want Format
		bad  bool
	}{
		{"pcapng", []byte{0x0a, 0x0d, 0x0d, 0x0a}, PCAPNG, false},
		{"pcap, microseconds, little-endian file", []byte{0xd4, 0xc3, 0xb2, 0xa1}, PCAP, false},
		{"pcap, microseconds, big-endian file", []byte{0xa1, 0xb2, 0xc3, 0xd4}, PCAP, false},
		{"pcap, nanoseconds, little-endian file", []byte{0x4d, 0x3c, 0xb2, 0xa1}, PCAP, false},
		{"pcap, nanoseconds, big-endian file", []byte{0xa1, 0xb2, 0x3c, 0x4d}, PCAP, false},
		{"snoop", []byte{'s', 'n', 'o', 'o', 'p', 0, 0, 0}, SNOOP, false},
		{"truncated snoop magic", []byte("snoop"), "", true},
		{"gzip", []byte{0x1f, 0x8b, 0x08, 0x00}, "", true},
		{"text", []byte("HTTP"), "", true},
	}
	for _, c := range cases {
		got, err := Sniff(c.head)
		if c.bad {
			if !errors.Is(err, ErrUnsupportedFormat) {
				t.Errorf("%s: Sniff error = %v, want ErrUnsupportedFormat", c.name, err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%s: Sniff = %q, %v; want %q", c.name, got, err, c.want)
		}
	}
	if _, err := Sniff([]byte{0x0a}); !errors.Is(err, ErrUnsupportedFormat) {
		t.Errorf("Sniff of a 1-byte header error = %v, want ErrUnsupportedFormat", err)
	}
}

func TestOpenReadsPcap(t *testing.T) {
	packets := samples()
	writers := map[string]func(io.Writer) *pcapgo.Writer{"microseconds": pcapgo.NewWriter, "nanoseconds": pcapgo.NewWriterNanos}
	for name, newWriter := range writers {
		path := writePcap(t, newWriter, packets)
		got, r := readAll(t, path)
		if r.Format() != PCAP || r.LinkType() != layers.LinkTypeEthernet {
			t.Errorf("%s: format = %q, link type = %d; want pcap and Ethernet", name, r.Format(), r.LinkType())
		}
		if info, err := os.Stat(path); err != nil || r.Size() != info.Size() {
			t.Errorf("%s: Size = %d, %v; want the file size", name, r.Size(), err)
		}
		if len(got) != len(packets) {
			t.Fatalf("%s: read %d packets, want %d", name, len(got), len(packets))
		}
		for i, p := range got {
			if p.Seq != int64(i+1) || !bytes.Equal(p.Data, packets[i]) || p.LinkType != layers.LinkTypeEthernet {
				t.Errorf("%s: packet %d = seq %d, %d bytes, link type %d", name, i+1, p.Seq, len(p.Data), p.LinkType)
			}
			if p.CapLen != len(packets[i]) || p.WireLen != len(packets[i]) {
				t.Errorf("%s: packet %d lengths = %d captured of %d; want %d of %d", name, i+1, p.CapLen, p.WireLen, len(packets[i]), len(packets[i]))
			}
			if want := base.Add(time.Duration(i) * time.Second); !p.Timestamp.Equal(want) {
				t.Errorf("%s: packet %d timestamp = %v, want %v", name, i+1, p.Timestamp, want)
			}
		}
		if r.BytesRead() != r.Size() {
			t.Errorf("%s: BytesRead = %d after the last packet, want %d", name, r.BytesRead(), r.Size())
		}
		if _, err := r.Read(); !errors.Is(err, io.EOF) {
			t.Errorf("%s: Read after the last packet = %v, want io.EOF", name, err)
		}
	}
}

func TestOpenReadsPcapng(t *testing.T) {
	packets := samples()
	infos := make([]gopacket.CaptureInfo, len(packets))
	for i, data := range packets {
		infos[i] = captureInfo(i, data)
	}
	got, r := readAll(t, writePcapng(t, infos, packets))
	if r.Format() != PCAPNG || r.LinkType() != layers.LinkTypeEthernet {
		t.Errorf("format = %q, link type = %d; want pcapng and Ethernet", r.Format(), r.LinkType())
	}
	if len(got) != len(packets) {
		t.Fatalf("read %d packets, want %d", len(got), len(packets))
	}
	for i, p := range got {
		if p.Seq != int64(i+1) || !bytes.Equal(p.Data, packets[i]) || p.CapLen != len(packets[i]) || p.WireLen != len(packets[i]) {
			t.Errorf("packet %d = seq %d, %d bytes, %d of %d", i+1, p.Seq, len(p.Data), p.CapLen, p.WireLen)
		}
		if want := base.Add(time.Duration(i) * time.Second); !p.Timestamp.Equal(want) {
			t.Errorf("packet %d timestamp = %v, want %v", i+1, p.Timestamp, want)
		}
	}
	if r.BytesRead() != r.Size() {
		t.Errorf("BytesRead = %d after the last packet, want %d", r.BytesRead(), r.Size())
	}
	if _, err := r.Read(); !errors.Is(err, io.EOF) {
		t.Errorf("Read after the last packet = %v, want io.EOF", err)
	}
}

func TestOpenReadsFileWithoutPackets(t *testing.T) {
	for name, path := range map[string]string{
		"pcap":   writePcap(t, pcapgo.NewWriter, nil),
		"pcapng": writePcapng(t, nil, nil),
	} {
		got, r := readAll(t, path)
		if len(got) != 0 || r.LinkType() != layers.LinkTypeEthernet {
			t.Errorf("%s without packets: read %d packets, link type %d", name, len(got), r.LinkType())
		}
	}
}

func encodeSnoop(t *testing.T, version, datalink uint32, records [][]byte, times []time.Time, origLens []int, inclLens []int, pad int) []byte {
	t.Helper()
	var b bytes.Buffer
	b.Write([]byte{'s', 'n', 'o', 'o', 'p', 0, 0, 0})
	for _, v := range []uint32{version, datalink} {
		var tmp [4]byte
		binary.BigEndian.PutUint32(tmp[:], v)
		b.Write(tmp[:])
	}
	for i, data := range records {
		orig := len(data)
		if origLens != nil {
			orig = origLens[i]
		}
		incl := len(data)
		if inclLens != nil {
			incl = inclLens[i]
		}
		payload := len(data) + pad
		var hdr [24]byte
		binary.BigEndian.PutUint32(hdr[0:4], uint32(orig))
		binary.BigEndian.PutUint32(hdr[4:8], uint32(incl))
		binary.BigEndian.PutUint32(hdr[8:12], uint32(24+payload))
		when := base.Add(time.Duration(i) * time.Second)
		if times != nil {
			when = times[i]
		}
		binary.BigEndian.PutUint32(hdr[12:16], uint32(when.Unix()))
		binary.BigEndian.PutUint32(hdr[16:20], uint32(when.Nanosecond()/1000))
		binary.BigEndian.PutUint32(hdr[20:24], 0)
		b.Write(hdr[:])
		b.Write(data)
		if pad > 0 {
			b.Write(make([]byte, pad))
		}
	}
	return b.Bytes()
}

func writeSnoopFile(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "capture.snoop")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestOpenReadsSnoop(t *testing.T) {
	packets := samples()
	origLens := make([]int, len(packets))
	for i, data := range packets {
		origLens[i] = len(data) + 10
	}
	path := writeSnoopFile(t, encodeSnoop(t, 2, 4, packets, nil, origLens, nil, 2))
	got, r := readAll(t, path)
	if r.Format() != SNOOP || r.LinkType() != layers.LinkTypeEthernet {
		t.Errorf("format = %q, link type = %d; want snoop and Ethernet", r.Format(), r.LinkType())
	}
	if len(got) != len(packets) {
		t.Fatalf("read %d packets, want %d", len(got), len(packets))
	}
	for i, p := range got {
		if p.Seq != int64(i+1) || !bytes.Equal(p.Data, packets[i]) || p.LinkType != layers.LinkTypeEthernet {
			t.Errorf("packet %d = seq %d, %d bytes, link type %d", i+1, p.Seq, len(p.Data), p.LinkType)
		}
		if p.CapLen != len(packets[i]) || p.WireLen != origLens[i] {
			t.Errorf("packet %d lengths = %d captured of %d; want %d of %d", i+1, p.CapLen, p.WireLen, len(packets[i]), origLens[i])
		}
		if want := base.Add(time.Duration(i) * time.Second); !p.Timestamp.Equal(want) {
			t.Errorf("packet %d timestamp = %v, want %v", i+1, p.Timestamp, want)
		}
	}
	if r.BytesRead() != r.Size() || r.Size() != int64(len(encodeSnoop(t, 2, 4, packets, nil, origLens, nil, 2))) {
		t.Errorf("BytesRead = %d, Size = %d", r.BytesRead(), r.Size())
	}
	if _, err := r.Read(); !errors.Is(err, io.EOF) {
		t.Errorf("Read after last snoop packet = %v, want io.EOF", err)
	}
}

func TestSnoopDatalinksAndCaps(t *testing.T) {
	packets := samples()
	for datalink, want := range map[uint32]layers.LinkType{
		0: layers.LinkTypeEthernet,
		2: layers.LinkTypeTokenRing,
		4: layers.LinkTypeEthernet,
		5: layers.LinkTypeC_HDLC,
		8: layers.LinkTypeFDDI,
	} {
		path := writeSnoopFile(t, encodeSnoop(t, 2, datalink, nil, nil, nil, nil, 0))
		r, err := Open(path)
		if err != nil {
			t.Fatalf("Open snoop datalink %d: %v", datalink, err)
		}
		if r.LinkType() != want {
			t.Errorf("snoop datalink %d link type = %d, want %d", datalink, r.LinkType(), want)
		}
		r.Close()
	}
	clipped := encodeSnoop(t, 2, 4, packets[:1], nil, nil, []int{10}, 0)
	got, _ := readAll(t, writeSnoopFile(t, clipped))
	if len(got) != 1 || len(got[0].Data) != 10 || got[0].CapLen != 10 || got[0].WireLen != len(packets[0]) {
		t.Errorf("incl_len clipping = %+v", got)
	}
	if !bytes.Equal(got[0].Data, packets[0][:10]) {
		t.Errorf("clipped data = %x", got[0].Data)
	}
	empty, r := readAll(t, writeSnoopFile(t, encodeSnoop(t, 2, 4, nil, nil, nil, nil, 0)))
	if len(empty) != 0 || r.Format() != SNOOP || r.BytesRead() != 16 || r.Size() != 16 {
		t.Errorf("empty snoop = %d packets, bytes %d/%d", len(empty), r.BytesRead(), r.Size())
	}
}

func TestSnoopRecordDataEOFIsError(t *testing.T) {
	rec := make([]byte, 24)
	binary.BigEndian.PutUint32(rec[0:4], 100)
	binary.BigEndian.PutUint32(rec[4:8], 100)
	binary.BigEndian.PutUint32(rec[8:12], 124)
	sr := &snoopReader{r: &countingReader{r: bytes.NewReader(rec)}, size: 1 << 20, linkType: layers.LinkTypeEthernet}
	if _, _, _, err := sr.read(); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("snoop truncated data error = %v, want non-EOF error", err)
	}
}

func TestSnoopMalformed(t *testing.T) {
	frame := samples()[0]
	valid := encodeSnoop(t, 2, 4, [][]byte{frame}, nil, nil, nil, 0)
	truncHeader := append([]byte(nil), valid[:12]...)
	badMagic := append([]byte(nil), valid...)
	badMagic[0] = 'x'
	badVersion := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(badVersion[8:12], 1)
	badDatalink := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(badDatalink[12:16], 99)
	shortRecord := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(shortRecord[16+8:16+12], 10)
	bigRecord := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(bigRecord[16+8:16+12], uint32(24+len(frame)+1000))
	hugeRecord := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(hugeRecord[16+8:16+12], uint32(maxSnoopPayload+100))
	truncData := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(truncData[16+8:16+12], uint32(24+len(frame)+5))
	truncRecord := append([]byte(nil), valid[:16+10]...)
	inclTooBig := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(inclTooBig[16+4:16+8], uint32(len(frame)+5))
	badUsec := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(badUsec[16+16:16+20], 1_000_000)
	for name, content := range map[string][]byte{
		"truncated header":     truncHeader,
		"bad magic":            badMagic,
		"bad version":          badVersion,
		"bad datalink":         badDatalink,
		"short record":         shortRecord,
		"oversized record":     bigRecord,
		"huge record":          hugeRecord,
		"truncated data":       truncData,
		"truncated record":     truncRecord,
		"included too large":   inclTooBig,
		"microseconds too big": badUsec,
	} {
		path := writeSnoopFile(t, content)
		r, err := Open(path)
		if err == nil {
			_, err = r.Read()
			if err == nil {
				r.Close()
				t.Errorf("%s: expected an error", name)
				continue
			}
			if errors.Is(err, io.EOF) {
				t.Errorf("%s: error = %v, want non-EOF corruption error", name, err)
			}
			if _, next := r.Read(); !errors.Is(next, io.EOF) {
				t.Errorf("%s: Read after failure = %v, want io.EOF", name, next)
			}
			r.Close()
		}
		if err == nil {
			t.Errorf("%s: expected either Open or Read error", name)
		}
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/pcapfile/ -run 'TestSniff|TestOpenReadsSnoop|TestSnoop'`

Expected: FAIL（`SNOOP` 未定义、`snoop` 文件无法识别/读取）。

- [ ] **Step 3: 编写实现**

`internal/pcapfile/pcapfile.go`（完整文件）：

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

package pcapfile

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/model"
)

// Format names a capture file format.
type Format string

const (
	PCAP   Format = "pcap"
	PCAPNG Format = "pcapng"
	SNOOP  Format = "snoop"
)

// ErrUnsupportedFormat is returned for files that are not pcap, pcapng or snoop.
var ErrUnsupportedFormat = errors.New("unsupported capture file format")

var pcapMagics = map[uint32]bool{0xa1b2c3d4: true, 0xd4c3b2a1: true, 0xa1b23c4d: true, 0x4d3cb2a1: true}

const pcapngMagic = 0x0a0d0d0a

var snoopMagic = []byte{'s', 'n', 'o', 'o', 'p', 0, 0, 0}

// snoopDatalinks maps snoop datalink types to gopacket link types.
var snoopDatalinks = map[uint32]layers.LinkType{
	0: layers.LinkTypeEthernet,
	2: layers.LinkTypeTokenRing,
	4: layers.LinkTypeEthernet,
	5: layers.LinkTypeC_HDLC,
	8: layers.LinkTypeFDDI,
}

const maxSnoopPayload = 64 << 20

// Sniff identifies the capture format from the first bytes of a file.
func Sniff(head []byte) (Format, error) {
	if len(head) < 4 {
		return "", fmt.Errorf("%w: %d byte(s) at the start of the file, need 4", ErrUnsupportedFormat, len(head))
	}
	magic := binary.BigEndian.Uint32(head[:4])
	switch {
	case magic == pcapngMagic:
		return PCAPNG, nil
	case pcapMagics[magic]:
		return PCAP, nil
	case len(head) >= len(snoopMagic) && bytes.Equal(head[:len(snoopMagic)], snoopMagic):
		return SNOOP, nil
	}
	return "", fmt.Errorf("%w: magic % x", ErrUnsupportedFormat, head[:4])
}

// Packet is one record of a capture file. Data is valid only until the next call to Reader.Read.
type Packet struct {
	model.Frame
	Data     []byte
	LinkType layers.LinkType
}

// Reader reads the packets of a capture file in order.
type Reader struct {
	file     *os.File
	counter  *countingReader
	format   Format
	size     int64
	linkType layers.LinkType
	pcap     *pcapgo.Reader
	pcapng   *pcapgo.NgReader
	snoop    *snoopReader
	seq      int64
	failed   error
}

// Open opens a capture file, identifies its format and positions it at the first packet.
func Open(path string) (*Reader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open capture file: %w", err)
	}
	r, err := open(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return r, nil
}

func open(f *os.File) (*Reader, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat capture file: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s is a directory, not a capture file", f.Name())
	}
	head := make([]byte, 8)
	n, err := io.ReadFull(f, head)
	if err != nil && n < 4 {
		return nil, fmt.Errorf("%w: cannot read the file header: %v", ErrUnsupportedFormat, err)
	}
	head = head[:n]
	format, err := Sniff(head)
	if err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("rewind capture file: %w", err)
	}
	r := &Reader{file: f, counter: &countingReader{r: f}, format: format, size: info.Size()}
	switch format {
	case PCAP:
		r.pcap, err = pcapgo.NewReader(r.counter)
	case PCAPNG:
		// gopacket learns the interfaces only as it reads, so the first one is read here, before the file is rewound.
		r.linkType, err = firstInterface(f)
		if err == nil {
			_, err = f.Seek(0, io.SeekStart)
		}
		if err == nil {
			r.pcapng, err = pcapgo.NewNgReader(r.counter, pcapgo.NgReaderOptions{WantMixedLinkType: true})
		}
	case SNOOP:
		r.snoop, err = newSnoopReader(r.counter, r.size)
		if err == nil {
			r.linkType = r.snoop.linkType
		}
	}
	if err != nil {
		return nil, fmt.Errorf("read %s header: %w", format, err)
	}
	return r, nil
}

// Format returns the capture format of the file.
func (r *Reader) Format() Format {
	return r.format
}

// LinkType returns the link type of the file's first interface.
func (r *Reader) LinkType() layers.LinkType {
	if r.pcap != nil {
		return r.pcap.LinkType()
	}
	if r.snoop != nil {
		return r.snoop.linkType
	}
	if r.linkType != 0 {
		return r.linkType
	}
	// With mixed link types allowed, the pcapng reader leaves its own link type unset; ask the interface instead.
	iface, err := r.pcapng.Interface(0)
	if err != nil {
		return 0
	}
	return iface.LinkType
}

// Size returns the size of the file in bytes.
func (r *Reader) Size() int64 {
	return r.size
}

// BytesRead returns how many bytes of the file have been consumed so far.
func (r *Reader) BytesRead() int64 {
	return r.counter.n
}

// firstInterface reads the link type of the first interface a pcapng file describes, which gopacket knows only after reading; no interface yields 0.
func firstInterface(f *os.File) (layers.LinkType, error) {
	head := make([]byte, 12)
	if _, err := io.ReadFull(f, head); err != nil {
		return 0, fmt.Errorf("section header: %w", err)
	}
	var order binary.ByteOrder = binary.BigEndian
	if binary.BigEndian.Uint32(head[8:12]) != 0x1a2b3c4d {
		order = binary.LittleEndian
	}
	block := make([]byte, 12)
	if _, err := f.Seek(int64(order.Uint32(head[4:8])), io.SeekStart); err != nil {
		return 0, fmt.Errorf("section header: %w", err)
	}
	if _, err := io.ReadFull(f, block); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil
		}
		return 0, fmt.Errorf("interface description: %w", err)
	}
	if order.Uint32(block[:4]) != 1 {
		return 0, nil
	}
	return layers.LinkType(order.Uint16(block[8:10])), nil
}

// Read returns the next packet. It returns io.EOF after the last one, and another error when the file is damaged; after that the reader is exhausted and returns io.EOF.
func (r *Reader) Read() (*Packet, error) {
	if r.failed != nil {
		return nil, io.EOF
	}
	p := new(Packet)
	var ci gopacket.CaptureInfo
	var err error
	switch {
	case r.pcap != nil:
		p.Data, ci, err = r.pcap.ZeroCopyReadPacketData()
		p.LinkType = r.pcap.LinkType()
	case r.pcapng != nil:
		p.Data, ci, err = r.pcapng.ZeroCopyReadPacketData()
		p.LinkType = r.LinkType()
		// With mixed link types allowed, each packet carries its own link type in the capture info.
		if len(ci.AncillaryData) > 0 {
			if lt, ok := ci.AncillaryData[0].(layers.LinkType); ok {
				p.LinkType = lt
			}
		}
	case r.snoop != nil:
		var lt layers.LinkType
		p.Data, ci, lt, err = r.snoop.read()
		p.LinkType = lt
	default:
		err = io.EOF
	}
	if errors.Is(err, io.EOF) {
		return nil, io.EOF
	}
	if err != nil {
		r.failed = fmt.Errorf("read packet %d: %w", r.seq+1, err)
		return nil, r.failed
	}
	r.seq++
	p.Seq = r.seq
	p.Timestamp = ci.Timestamp
	p.CapLen = ci.CaptureLength
	p.WireLen = ci.Length
	return p, nil
}

// Close releases the file.
func (r *Reader) Close() error {
	return r.file.Close()
}

// countingReader counts the bytes read through it. gopacket's readers buffer ahead, so the count can lead the real position by a few kilobytes.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

type snoopReader struct {
	r        *countingReader
	size     int64
	linkType layers.LinkType
}

func newSnoopReader(r *countingReader, size int64) (*snoopReader, error) {
	head := make([]byte, 16)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, fmt.Errorf("snoop header: %w", err)
	}
	if !bytes.Equal(head[:8], snoopMagic) {
		return nil, fmt.Errorf("%w: invalid snoop magic", ErrUnsupportedFormat)
	}
	version := binary.BigEndian.Uint32(head[8:12])
	if version != 2 {
		return nil, fmt.Errorf("unsupported snoop version %d: want 2", version)
	}
	datalink := binary.BigEndian.Uint32(head[12:16])
	linkType, ok := snoopDatalinks[datalink]
	if !ok {
		return nil, fmt.Errorf("unsupported snoop datalink type %d", datalink)
	}
	return &snoopReader{r: r, size: size, linkType: linkType}, nil
}

func (s *snoopReader) read() ([]byte, gopacket.CaptureInfo, layers.LinkType, error) {
	rec := make([]byte, 24)
	n, err := io.ReadFull(s.r, rec)
	if errors.Is(err, io.EOF) && n == 0 {
		return nil, gopacket.CaptureInfo{}, 0, io.EOF
	}
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, gopacket.CaptureInfo{}, 0, fmt.Errorf("snoop record header: %w", err)
	}
	origLen := binary.BigEndian.Uint32(rec[0:4])
	inclLen := binary.BigEndian.Uint32(rec[4:8])
	recLen := binary.BigEndian.Uint32(rec[8:12])
	sec := binary.BigEndian.Uint32(rec[12:16])
	usec := binary.BigEndian.Uint32(rec[16:20])
	if recLen < 24 {
		return nil, gopacket.CaptureInfo{}, 0, fmt.Errorf("snoop record length %d is shorter than its 24-byte header", recLen)
	}
	payloadLen := int64(recLen - 24)
	if payloadLen > maxSnoopPayload {
		return nil, gopacket.CaptureInfo{}, 0, fmt.Errorf("snoop record payload %d exceeds %d bytes", payloadLen, maxSnoopPayload)
	}
	if payloadLen > s.size-s.r.n {
		return nil, gopacket.CaptureInfo{}, 0, fmt.Errorf("snoop record payload %d exceeds remaining file size", payloadLen)
	}
	if int64(inclLen) > payloadLen {
		return nil, gopacket.CaptureInfo{}, 0, fmt.Errorf("snoop included length %d exceeds record payload %d", inclLen, payloadLen)
	}
	if usec >= 1_000_000 {
		return nil, gopacket.CaptureInfo{}, 0, fmt.Errorf("snoop timestamp microseconds %d out of range", usec)
	}
	dataLen := int64(inclLen)
	data := make([]byte, dataLen)
	if _, err := io.ReadFull(s.r, data); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, gopacket.CaptureInfo{}, 0, fmt.Errorf("snoop record data: %w", err)
	}
	if skip := payloadLen - dataLen; skip > 0 {
		if _, err := io.CopyN(io.Discard, s.r, skip); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, gopacket.CaptureInfo{}, 0, fmt.Errorf("snoop record padding: %w", err)
		}
	}
	ci := gopacket.CaptureInfo{
		Timestamp:     time.Unix(int64(sec), int64(usec)*1000).UTC(),
		CaptureLength: len(data),
		Length:        int(origLen),
	}
	return data, ci, s.linkType, nil
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test ./internal/pcapfile/ ./internal/ingest/`

Expected: PASS（新增 `TestOpenReadsSnoop`、`TestSnoopDatalinksAndCaps`、`TestSnoopMalformed`，既有 pcap/pcapng 测试与 ingest 上传嗅探测试通过）。

- [ ] **Step 5: 提交**

```bash
git add internal/pcapfile/pcapfile.go internal/pcapfile/pcapfile_test.go
git commit -m "feat: read snoop capture files"
```

---

### Task 2: 显示过滤器正则操作符 `matches` 与 SQLite 函数（`internal/filter`、`internal/store`）

**Files:**
- Modify: `internal/filter/filter.go`
- Modify: `internal/filter/filter_test.go`
- Modify: `internal/store/store.go`
- Modify: `internal/store/packet_query_test.go`

**Interfaces:**
- Consumes: 既有 `filter.Compile(expr) (string, []any, error)`、词法/语法解析器与字符串比较路径；`store.Open` 中 `sqlite.MustRegisterDeterministicScalarFunction` 模式；`ListPackets` 将 `FilterWhere`/`FilterArgs` 拼入查询。
- Produces: `filter.RegexFunc = "acapa_regexp"`；语法 `field matches "pattern"`（仅字符串字段，`pattern` 必须带引号、非空、<=256 字节且 `regexp.Compile("(?i)"+pattern)` 成功），生成 SQL `acapa_regexp(<column>, ?)` 与绑定参数；`store.go` 注册确定性标量函数 `acapa_regexp(text, pattern)`（编译缓存上限 256、nil/非法模式返回 0、大小写不敏感、匹配返回 1）。

- [ ] **Step 1: 编写失败测试（编译 SQL/参数、非法表达式与查询执行）**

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
		{"http.request.uri matches \"^/api/v[0-9]+/\"", "acapa_regexp(http_uri, ?)", []any{"^/api/v[0-9]+/"}},
		{"info matches \"GET|POST\" && tcp", "(acapa_regexp(info, ?) AND (transport = 'TCP'))", []any{"GET|POST"}},
		{`dns.qry.name matches ".*\\.example\\.com$"`, "acapa_regexp(dns_qname, ?)", []any{`.*\.example\.com$`}},
		{"eth.src matches \"^aa:bb\"", "acapa_regexp(src_mac, ?)", []any{"^aa:bb"}},
		{`eth.dst matches "\\D+"`, "acapa_regexp(dst_mac, ?)", []any{`\D+`}},
		{"http.response.code >= 400", "http_status >= ?", []any{int64(400)}},
		{"ftp", "(service = 'ftp')", nil},
		{"telnet", "((service = 'telnet' OR src_port = 23 OR dst_port = 23))", nil},
		{"smtp", "((service = 'smtp' OR src_port IN (25, 587) OR dst_port IN (25, 587)))", nil},
		{"pop3", "((service = 'pop3' OR src_port = 110 OR dst_port = 110))", nil},
		{"imap", "((service = 'imap' OR src_port = 143 OR dst_port = 143))", nil},
		{"irc", "((src_port IN (194, 6667) OR dst_port IN (194, 6667)))", nil},
		{"redis", "((service = 'redis' OR src_port = 6379 OR dst_port = 6379))", nil},
		{"mqtt", "((src_port = 1883 OR dst_port = 1883))", nil},
		{"ldap", "((src_port = 389 OR dst_port = 389))", nil},
		{"snmp", "((service = 'snmp' OR src_port IN (161, 162) OR dst_port IN (161, 162)))", nil},
		{"radius", "((src_port IN (1812, 1813, 1645, 1646) OR dst_port IN (1812, 1813, 1645, 1646)))", nil},
		{"smb", "((service = 'smb' OR src_port IN (139, 445) OR dst_port IN (139, 445)))", nil},
		{"tftp", "((service = 'tftp' OR src_port = 69 OR dst_port = 69))", nil},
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
		{"info matches ^GET", "must be quoted"},
		{"info matches \"\"", "must not be empty"},
		{"info matches \"(\"", "invalid regular expression"},
		{"info matches \"" + strings.Repeat("a", maxRegexPatternLength+1) + "\"", "longer than"},
		{`tcp.port matches "^80$"`, "port must be a number"},
		{"malformed matches \"true\"", "not supported for"},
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
		{"info matches \"^get /\"", []int64{1}},
		{"info matches \"http/1\\.1 200\"", []int64{2}},
		{"dns.qry.name matches \"^example\\.com$\" || info matches \"client hello\"", []int64{4}},
		{"not (info matches \"^GET\")", []int64{2, 3, 4}},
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

func TestListPacketsNullPorts(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "null-ports")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	makeRow := func(seq int64, offset time.Duration, p model.Packet, raw ...byte) PacketRow {
		p.Seq = seq
		at := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(at)
		p.TSNs = model.Int64(at.UnixNano())
		return PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: raw}
	}
	rows := []PacketRow{
		makeRow(1, 0, model.Packet{
			CapLen: 42, WireLen: 42, Src: "00:11:22:33:44:55", Dst: "ff:ff:ff:ff:ff:ff",
			SrcMAC: "00:11:22:33:44:55", DstMAC: "ff:ff:ff:ff:ff:ff",
			Network: "ARP", Protocol: "ARP", Info: "Who has 10.0.0.1? Tell 10.0.0.2",
			Layers: []string{"eth", "arp"},
		}, 1),
		makeRow(2, time.Second, model.Packet{
			CapLen: 60, WireLen: 60, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			SrcPort: port(80), DstPort: port(1234), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			Info: "HTTP/1.1 200 OK", Layers: []string{"eth", "ipv4", "tcp"},
		}, 2),
	}
	if err := s.InsertPackets(ctx, c.ID, rows, nil); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		expr string
		want []int64
	}{
		{"tcp.port==80", []int64{2}},
		{"tcp.port!=80", []int64{1}},
		{"!(tcp.port==80)", []int64{1}},
		// Multi-column tcp.port range comparisons are rejected by the compiler; single-side range uses COALESCE.
		{"tcp.srcport < 100", []int64{2}},
	}
	for _, tc := range cases {
		if got := queryPackets(t, s, c, tc.expr, model.PacketFilter{}); !samePacketSeqs(got, tc.want...) {
			t.Errorf("filter %q = %v, want %v", tc.expr, packetSeqs(got), tc.want)
		}
	}

	sorted := queryPackets(t, s, c, "", model.PacketFilter{Sort: model.PacketSortSrcPort})
	if !samePacketSeqs(sorted, 1, 2) {
		t.Errorf("src_port asc = %v, want [1 2]", packetSeqs(sorted))
	}
	for _, p := range sorted {
		if p.Seq == 1 && (p.SrcPort != nil || p.DstPort != nil) {
			t.Errorf("no-port packet ports = %v/%v, want nil", p.SrcPort, p.DstPort)
		}
	}
	again := queryPackets(t, s, c, "", model.PacketFilter{Sort: model.PacketSortSrcPort})
	if !samePacketSeqs(again, 1, 2) {
		t.Errorf("repeated src_port asc = %v, want [1 2]", packetSeqs(again))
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

func TestRegexSQLFunction(t *testing.T) {
	s := newTestStore(t)
	var invalid, nullText, matched, missed int64
	err := s.db.QueryRow(`SELECT acapa_regexp('abc', '['), acapa_regexp(NULL, 'a'), acapa_regexp('ABC', '^abc$'), acapa_regexp('xyz', '^abc$')`).
		Scan(&invalid, &nullText, &matched, &missed)
	if err != nil {
		t.Fatal(err)
	}
	if invalid != 0 || nullText != 0 || matched != 1 || missed != 0 {
		t.Errorf("acapa_regexp results = invalid %d null %d matched %d missed %d; want 0 0 1 0", invalid, nullText, matched, missed)
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/filter/ ./internal/store/ -run 'TestCompile|TestListPacketsFilterExpressions'`

Expected: FAIL（`matches` 未识别/`acapa_regexp` 未注册导致查询失败）。

- [ ] **Step 3: 编写实现**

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
	"regexp"
	"strconv"
	"strings"
)

// CIDRFunc is the SQLite function that tests an IP address column against a CIDR literal.
const CIDRFunc = "acapa_ip_in_cidr"

// RegexFunc is the SQLite function that tests a text column against a regular expression.
const RegexFunc = "acapa_regexp"

const (
	maxFilterLength       = 512
	maxFilterTokens       = 128
	maxFilterDepth        = 16
	maxRegexPatternLength = 256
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
		if isWord(next, "matches") {
			p.next()
			val, quoted, err := p.readValue("matches")
			if err != nil {
				return condition{}, err
			}
			return compileComparison(t.text, "matches", val, quoted)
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
		return compileStringComparison("src_mac", op, macComparisonValue(op, value), false, true, quoted)
	case "eth.dst":
		return compileStringComparison("dst_mac", op, macComparisonValue(op, value), false, true, quoted)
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
		return compileStringComparison(field.column, op, value, field.nocase, field.contains, quoted)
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

func macComparisonValue(op, value string) string {
	if op == "matches" {
		return value
	}
	return strings.ToLower(value)
}

func compileStringComparison(column, op, value string, nocase, allowContains, quoted bool) (condition, error) {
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
	case "matches":
		if !quoted {
			return condition{}, fmt.Errorf("invalid filter: matches pattern must be quoted")
		}
		if value == "" {
			return condition{}, fmt.Errorf("invalid filter: matches pattern must not be empty")
		}
		if len(value) > maxRegexPatternLength {
			return condition{}, fmt.Errorf("invalid filter: regex pattern is longer than %d bytes", maxRegexPatternLength)
		}
		if _, err := regexp.Compile("(?i)" + value); err != nil {
			return condition{}, fmt.Errorf("invalid filter: invalid regular expression %q: %v", value, err)
		}
		return condition{sql: RegexFunc + "(" + column + ", ?)", args: []any{value}}, nil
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
	"ftp":          "service = 'ftp'",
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
	"telnet":       "(service = 'telnet' OR src_port = 23 OR dst_port = 23)",
	"smtp":         "(service = 'smtp' OR src_port IN (25, 587) OR dst_port IN (25, 587))",
	"pop3":         "(service = 'pop3' OR src_port = 110 OR dst_port = 110)",
	"imap":         "(service = 'imap' OR src_port = 143 OR dst_port = 143)",
	"irc":          "(src_port IN (194, 6667) OR dst_port IN (194, 6667))",
	"redis":        "(service = 'redis' OR src_port = 6379 OR dst_port = 6379)",
	"mqtt":         "(src_port = 1883 OR dst_port = 1883)",
	"ldap":         "(src_port = 389 OR dst_port = 389)",
	"snmp":         "(service = 'snmp' OR src_port IN (161, 162) OR dst_port IN (161, 162))",
	"radius":       "(src_port IN (1812, 1813, 1645, 1646) OR dst_port IN (1812, 1813, 1645, 1646))",
	"smb":          "(service = 'smb' OR src_port IN (139, 445) OR dst_port IN (139, 445))",
	"tftp":         "(service = 'tftp' OR src_port = 69 OR dst_port = 69)",
}
```

`internal/store/store.go`（完整文件）：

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
	"regexp"
	"strings"
	"sync"

	"modernc.org/sqlite"
)

func init() {
	sqlite.MustRegisterDeterministicScalarFunction("acapa_ip_in_cidr", 2, ipInCIDR)
	sqlite.MustRegisterDeterministicScalarFunction("acapa_regexp", 2, regexMatches)
}

var (
	regexCacheMu sync.RWMutex
	regexCache   = map[string]*regexp.Regexp{}
)

const maxRegexCacheEntries = 256

func compiledRegex(pattern string) *regexp.Regexp {
	regexCacheMu.RLock()
	re := regexCache[pattern]
	regexCacheMu.RUnlock()
	if re != nil {
		return re
	}
	re, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		return nil
	}
	regexCacheMu.Lock()
	if len(regexCache) >= maxRegexCacheEntries {
		regexCache = map[string]*regexp.Regexp{}
	}
	regexCache[pattern] = re
	regexCacheMu.Unlock()
	return re
}

func regexMatches(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
	text, ok := args[0].(string)
	if !ok {
		return int64(0), nil
	}
	pattern, ok := args[1].(string)
	if !ok {
		return int64(0), nil
	}
	re := compiledRegex(pattern)
	if re == nil {
		return int64(0), nil
	}
	if re.MatchString(text) {
		return int64(1), nil
	}
	return int64(0), nil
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

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test ./internal/filter/ ./internal/store/ ./internal/api/`

Expected: PASS（`matches` 编译与查询结果符合预期，既有全部显示过滤器测试/查询测试/API 测试通过）。

- [ ] **Step 5: 提交**

```bash
git add internal/filter/filter.go internal/filter/filter_test.go internal/store/store.go internal/store/packet_query_test.go
git commit -m "feat: add regex matches display filter"
```

---

### Task 3: IoC CSV 与资产 CSV 报告导出（`internal/report`、`internal/api`）

**Files:**
- Modify: `internal/report/report.go`
- Modify: `internal/report/report_test.go`
- Modify: `internal/api/report.go`
- Modify: `internal/api/report_test.go`

**Interfaces:**
- Consumes: `model.CaptureReport`（含 `Security.IoCs`/`Security.Assets`/`Hosts.Items`）、既有 `csvGuard`/`csv.Writer` 与 `reportFormats` 导出分发。
- Produces: `report.IoCCSV(r)`（表头 `value,kind,level,score,confidence,alerts,techniques`）与 `report.AssetsCSV(r)`（表头 `ip,hostname,os_guess,country,country_code,asn,org,internal,packets,bytes,risk_score,risk_level,risk_confidence,risk_alerts,risk_techniques,macs`，主机清单合并资产风险并追加未出现在主机页的资产）；API `format=ioccsv` → `capture-<id>-iocs.csv`、`format=assets` → `capture-<id>-assets.csv`，均 `text/csv; charset=utf-8`、nosniff；非法格式提示更新为 `markdown, html, json, csv, ioc, ioccsv, assets or pcap`。

- [ ] **Step 1: 编写失败测试（CSV 行/表头/注入/API 导出）**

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
				ClientIP: "10.0.0.1", ServerIP: "10.0.0.2", JA3: "ja3-hash"}}},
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

`internal/api/report_test.go`（完整文件）：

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
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/model"
)

func TestReportEndpointAndExports(t *testing.T) {
	api, st := newTestAPI(t)
	ctx := context.Background()
	c := seedWorkflowCapture(t, st)
	base := "/api/v1/captures/" + id(c.ID)
	sec, err := st.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	scanID := ""
	var allIDs []string
	for _, a := range sec.Items {
		allIDs = append(allIDs, a.ID)
		if a.RuleID == "port_scan" {
			scanID = a.ID
		}
	}
	if scanID == "" {
		t.Fatal("seed workflow capture missing port_scan alert")
	}
	if _, err := st.SetAlertTriage(ctx, c.ID, scanID, model.TriageConfirmed, "verified"); err != nil {
		t.Fatal(err)
	}
	created, err := st.CreateCase(ctx, c.ID, "Incident 1", "note", allIDs)
	if err != nil {
		t.Fatal(err)
	}
	sup, err := st.CreateSuppression(ctx, c.ID, "port_scan", "no-match", "noise")
	if err != nil {
		t.Fatal(err)
	}

	h := api.Routes()
	var rep model.CaptureReport
	res := call(t, h, http.MethodGet, base+"/report")
	decode(t, res, &rep)
	if res.status != http.StatusOK || rep.Capture.ID != c.ID || rep.Capture.Name != "workflow.pcap" {
		t.Fatalf("report = status %d header %+v", res.status, rep.Capture)
	}
	if rep.Security.Total != 4 || len(rep.Security.Items) != 4 || rep.Credentials.Total != 1 ||
		rep.Files.Total != 1 || rep.Flows.Total == 0 {
		t.Errorf("report content = security %d/%d creds %d files %d flows %d",
			rep.Security.Total, len(rep.Security.Items), rep.Credentials.Total, rep.Files.Total, rep.Flows.Total)
	}
	if len(rep.Cases) != 1 || rep.Cases[0].ID != created.ID || len(rep.Suppressions) != 1 ||
		rep.Suppressions[0].ID != sup.ID || rep.GeneratedAt.IsZero() {
		t.Errorf("report workflow = cases %+v suppressions %+v generated %v", rep.Cases, rep.Suppressions, rep.GeneratedAt)
	}
	foundTriage := false
	for _, a := range rep.Security.Items {
		if a.ID == scanID && a.Status == model.TriageConfirmed && a.Note == "verified" {
			foundTriage = true
		}
	}
	if !foundTriage {
		t.Errorf("report missing triage on %s", scanID)
	}

	exportBase := base + "/report/export"
	for _, tc := range []struct {
		query       string
		filename    string
		contentType string
		check       func(t *testing.T, recBody []byte)
	}{
		{
			query:       "",
			filename:    "capture-" + id(c.ID) + "-report.md",
			contentType: "text/markdown; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				text := string(body)
				for _, want := range []string{"# 流量分析报告：workflow.pcap", "## 安全态势", "端口扫描嫌疑", "Incident 1"} {
					if !strings.Contains(text, want) {
						t.Errorf("markdown missing %q", want)
					}
				}
			},
		},
		{
			query:       "?format=markdown",
			filename:    "capture-" + id(c.ID) + "-report.md",
			contentType: "text/markdown; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				if !strings.Contains(string(body), "# 流量分析报告：workflow.pcap") {
					t.Errorf("explicit markdown body = %q", body)
				}
			},
		},
		{
			query:       "?format=MARKDOWN",
			filename:    "capture-" + id(c.ID) + "-report.md",
			contentType: "text/markdown; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				if !strings.Contains(string(body), "# 流量分析报告：workflow.pcap") {
					t.Errorf("uppercase markdown body = %q", body)
				}
			},
		},
		{
			query:       "?format=html",
			filename:    "capture-" + id(c.ID) + "-report.html",
			contentType: "text/html; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				text := string(body)
				if !strings.Contains(text, "<!DOCTYPE html>") || !strings.Contains(text, "workflow.pcap") ||
					!strings.Contains(text, "端口扫描嫌疑") {
					t.Errorf("html body missing report content")
				}
			},
		},
		{
			query:       "?format=json",
			filename:    "capture-" + id(c.ID) + "-report.json",
			contentType: "application/json; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				var decoded model.CaptureReport
				if err := json.Unmarshal(body, &decoded); err != nil {
					t.Fatalf("report json: %v", err)
				}
				if decoded.Capture.ID != c.ID || decoded.Security.Total != 4 || decoded.Credentials.Total != 1 {
					t.Errorf("report json content = %+v", decoded.Capture)
				}
			},
		},
		{
			query:       "?format=csv",
			filename:    "capture-" + id(c.ID) + "-findings.csv",
			contentType: "text/csv; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				rows, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
				if err != nil {
					t.Fatalf("report csv: %v", err)
				}
				if len(rows) != 5 {
					t.Fatalf("report csv rows = %d, want header + 4 alerts", len(rows))
				}
				if strings.Join(rows[0], ",") != "severity,rule_id,title,status,category,technique,technique_name,tactic,kill_chain,evidence_seq,count,filter,entities,description,remediation,note" {
					t.Errorf("report csv header = %v", rows[0])
				}
				foundPortScan := false
				for _, row := range rows[1:] {
					if row[1] == "port_scan" && row[3] == "confirmed" && row[12] == "ip:10.0.0.9" {
						foundPortScan = true
					}
				}
				if !foundPortScan {
					t.Errorf("report csv missing triaged port_scan row: %v", rows)
				}
			},
		},
		{
			query:       "?format=ioc",
			filename:    "capture-" + id(c.ID) + "-iocs.txt",
			contentType: "text/plain; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				text := string(body)
				if !strings.Contains(text, "# IoC list for capture "+id(c.ID)+": workflow.pcap") ||
					!strings.Contains(text, "ip\t10.0.0.1\tcritical\t100\t100") {
					t.Errorf("ioc body = %q", text)
				}
			},
		},
		{
			query:       "?format=ioccsv",
			filename:    "capture-" + id(c.ID) + "-iocs.csv",
			contentType: "text/csv; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				rows, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
				if err != nil {
					t.Fatalf("ioccsv: %v", err)
				}
				if len(rows) < 2 || strings.Join(rows[0], ",") != "value,kind,level,score,confidence,alerts,techniques" ||
					rows[1][0] != "10.0.0.1" || rows[1][1] != "ip" {
					t.Errorf("ioccsv rows = %v", rows)
				}
			},
		},
		{
			query:       "?format=assets",
			filename:    "capture-" + id(c.ID) + "-assets.csv",
			contentType: "text/csv; charset=utf-8",
			check: func(t *testing.T, body []byte) {
				rows, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
				if err != nil {
					t.Fatalf("assets csv: %v", err)
				}
				if len(rows) < 2 || strings.Join(rows[0], ",") !=
					"ip,hostname,os_guess,country,country_code,asn,org,internal,packets,bytes,risk_score,risk_level,risk_confidence,risk_alerts,risk_techniques,macs" ||
					rows[1][0] != "10.0.0.1" {
					t.Errorf("assets csv rows = %v", rows)
				}
			},
		},
	} {
		rec := rawGet(t, h, exportBase+tc.query)
		if rec.Code != http.StatusOK {
			t.Fatalf("export %q status = %d body=%s", tc.query, rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); ct != tc.contentType {
			t.Errorf("export %q Content-Type = %q, want %q", tc.query, ct, tc.contentType)
		}
		if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="`+tc.filename+`"` {
			t.Errorf("export %q Content-Disposition = %q", tc.query, cd)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("export %q missing nosniff", tc.query)
		}
		tc.check(t, rec.Body.Bytes())
	}

	rec := rawGet(t, h, exportBase+"?format=pcap")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/vnd.tcpdump.pcap" ||
		rec.Header().Get("Content-Disposition") != `attachment; filename="capture-`+id(c.ID)+`-report.pcap"` {
		t.Fatalf("pcap export = status %d headers %v", rec.Code, rec.Header())
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("pcap export missing nosniff")
	}
	reader, err := pcapgo.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("parse report pcap: %v", err)
	}
	count := 0
	for {
		if _, _, err := reader.ReadPacketData(); err != nil {
			break
		}
		count++
	}
	if count != 11 {
		t.Errorf("report pcap packets = %d, want 11", count)
	}

	invalid := call(t, h, http.MethodGet, exportBase+"?format=pdf")
	if invalid.status != http.StatusBadRequest {
		t.Errorf("invalid format status = %d", invalid.status)
	}
	if msg := string(invalid.body["error"]); !strings.Contains(msg, "want markdown, html, json, csv, ioc, ioccsv, assets or pcap") {
		t.Errorf("invalid format error = %s", msg)
	}
	for _, target := range []string{"/api/v1/captures/999/report", "/api/v1/captures/999/report/export"} {
		res := call(t, h, http.MethodGet, target)
		if res.status != http.StatusNotFound {
			t.Errorf("%s status = %d, want 404", target, res.status)
		}
	}
	for _, target := range []string{base + "/report", exportBase} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, target, nil))
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET" {
			t.Errorf("POST %s = %d Allow %q, want 405 GET", target, rec.Code, rec.Header().Get("Allow"))
		}
	}
}
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `go test ./internal/report/ ./internal/api/ -run 'TestIoCAndAssetsCSV|TestReportEndpointAndExports'`

Expected: FAIL（`IoCCSV`/`AssetsCSV` 未定义，API 格式表无 `ioccsv`/`assets`）。

- [ ] **Step 3: 编写实现**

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
		tlsRows = append(tlsRows, []string{
			s.SNI, s.Version, s.Cipher, s.ALPN, s.ClientIP, s.ServerIP, s.JA3,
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
			{title: "TLS 会话", headers: []string{"SNI", "版本", "套件", "ALPN", "客户端", "服务端", "JA3"}, rows: tlsRows},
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

`internal/api/report.go`（完整文件）：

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
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/report"
)

type reportFormat struct {
	suffix      string
	contentType string
}

var reportFormats = map[string]reportFormat{
	"markdown": {suffix: "-report.md", contentType: "text/markdown; charset=utf-8"},
	"html":     {suffix: "-report.html", contentType: "text/html; charset=utf-8"},
	"json":     {suffix: "-report.json", contentType: "application/json; charset=utf-8"},
	"csv":      {suffix: "-findings.csv", contentType: "text/csv; charset=utf-8"},
	"ioc":      {suffix: "-iocs.txt", contentType: "text/plain; charset=utf-8"},
	"ioccsv":   {suffix: "-iocs.csv", contentType: "text/csv; charset=utf-8"},
	"assets":   {suffix: "-assets.csv", contentType: "text/csv; charset=utf-8"},
	"pcap":     {suffix: "-report.pcap", contentType: "application/vnd.tcpdump.pcap"},
}

func (a *API) captureReport(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	rep, err := a.store.CaptureReport(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (a *API) exportReport(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	raw := queryText(r, "format")
	format := strings.ToLower(raw)
	if format == "" {
		format = "markdown"
	}
	spec, ok := reportFormats[format]
	if !ok {
		writeError(w, r, badRequest("invalid format %q: want markdown, html, json, csv, ioc, ioccsv, assets or pcap", raw))
		return
	}
	if format == "pcap" {
		capture, err := a.store.GetCapture(r.Context(), captureID)
		if err != nil {
			writeError(w, r, storeError(err, "capture", captureID))
			return
		}
		a.exportReportPCAP(w, r, capture, spec)
		return
	}
	rep, err := a.store.CaptureReport(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	var body []byte
	switch format {
	case "markdown":
		body = []byte(report.Markdown(*rep))
	case "html":
		body = []byte(report.HTML(*rep))
	case "json":
		body, err = report.JSON(*rep)
		if err != nil {
			writeError(w, r, internal(err))
			return
		}
	case "csv":
		body = []byte(report.FindingsCSV(*rep))
	case "ioc":
		body = []byte(report.IoCs(*rep))
	case "ioccsv":
		body = []byte(report.IoCCSV(*rep))
	case "assets":
		body = []byte(report.AssetsCSV(*rep))
	}
	filename := "capture-" + strconv.FormatInt(captureID, 10) + spec.suffix
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", spec.contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (a *API) exportReportPCAP(w http.ResponseWriter, r *http.Request, capture *model.Capture, spec reportFormat) {
	filename := "capture-" + strconv.FormatInt(capture.ID, 10) + spec.suffix
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", spec.contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.WriteHeader(http.StatusOK)
	writer := pcapgo.NewWriterNanos(w)
	if err := writer.WriteFileHeader(exportSnaplen, layers.LinkType(capture.LinkType)); err != nil {
		slog.ErrorContext(r.Context(), "api report pcap header", "capture", capture.ID, "err", err)
		return
	}
	err := a.store.StreamPackets(r.Context(), capture.ID, model.PacketFilter{}, func(p model.Packet, raw []byte) error {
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
		slog.ErrorContext(r.Context(), "api report pcap", "capture", capture.ID, "err", err)
	}
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `gofmt -l internal cmd && go vet ./... && go test ./internal/report/ ./internal/api/ && go test ./...`

Expected: PASS（既有报告测试与全部 Go 测试通过）。

- [ ] **Step 5: 提交**

```bash
git add internal/report/report.go internal/report/report_test.go internal/api/report.go internal/api/report_test.go
git commit -m "feat: export IoC and asset CSV reports"
```

---

### Task 4: 前端 Snoop 上传、正则帮助、8 种导出格式与第 24 个 e2e（`web/src`、`web/e2e`）

**Files:**
- Modify: `web/src/api/report.ts`
- Modify: `web/src/lib/report.ts`
- Modify: `web/src/lib/report.test.ts`
- Modify: `web/src/lib/help.ts`
- Modify: `web/src/lib/help.test.ts`
- Modify: `web/src/i18n/messages.ts`
- Modify: `web/src/i18n/messages.test.ts`
- Modify: `web/src/pages/CapturesPage/UploadArea.tsx`
- Modify: `web/src/pages/workspace/index.tsx`
- Modify: `web/e2e/fixtures.ts`
- Modify: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: `ReportFormat`/`reportFormats(lang)`/`reportExportURL`；`helpFilterExamples(lang)`；`t(zh/en)` 词典与 `MessageKey` 成对约束；上传 `<input type="file" accept=...>` 与 `Upload.Dragger`。
- Produces: `ReportFormat` 增加 `ioccsv`/`assets`（报告页与帮助页自动渲染 8 种格式按钮/说明，顺序 `markdown,html,json,csv,pcap,ioc,ioccsv,assets`）；`helpFilterExamples` 增加第 8 条 `http.request.uri matches "^/api/"`；中英词条 `report.format.{ioccsv,assets}.{label,description}`、`help.filter.regex` 与更新后的上传/帮助文案；上传接受 `.pcap,.pcapng,.cap,.snoop`；e2e fixture 新增 `buildSnoopPcap()`（5 帧：2 ARP 冲突 + `/api/v1/secret` + `/health` + DNS 查询），既有报告导出用例改用精确链接名并增加两种 CSV 下载校验，新增第 24 个用例 `read snoop captures, filter with regex and export CSV reports`。

- [ ] **Step 1: 编写失败测试（格式列表/帮助示例/词条/帮助与第 24 个 e2e 断言）**

`web/src/lib/report.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import { reportExportURL } from '../api/report';
import { REPORT_FORMATS, reportFormatLabel, reportFormats } from './report';

describe('report helpers', () => {
  it('lists every export format in the expected order', () => {
    expect(REPORT_FORMATS.map((item) => item.format)).toEqual([
      'markdown',
      'html',
      'json',
      'csv',
      'pcap',
      'ioc',
      'ioccsv',
      'assets',
    ]);
    expect(REPORT_FORMATS.map((item) => item.label)).toEqual([
      '导出 Markdown',
      '导出 HTML',
      '导出 JSON',
      '导出 CSV',
      '导出 PCAP',
      '导出 IoC',
      '导出 IoC CSV',
      '导出资产 CSV',
    ]);
    for (const item of REPORT_FORMATS) {
      expect(item.description.length).toBeGreaterThan(0);
    }
  });

  it('returns labels and falls back for unknown formats', () => {
    expect(reportFormatLabel('markdown')).toBe('导出 Markdown');
    expect(reportFormatLabel('ioc')).toBe('导出 IoC');
    expect(reportFormatLabel('ioccsv')).toBe('导出 IoC CSV');
    expect(reportFormatLabel('assets')).toBe('导出资产 CSV');
    expect(reportFormatLabel('pdf' as never)).toBe('pdf');
  });

  it('localizes report format labels and descriptions', () => {
    const en = reportFormats('en');
    expect(en.map((item) => item.label)).toEqual([
      'Export Markdown',
      'Export HTML',
      'Export JSON',
      'Export CSV',
      'Export PCAP',
      'Export IoC',
      'Export IoC CSV',
      'Export Assets CSV',
    ]);
    for (const item of en) {
      expect(item.description.length).toBeGreaterThan(0);
      expect(item.description).not.toBe(REPORT_FORMATS.find((zhItem) => zhItem.format === item.format)?.description);
    }
    expect(reportFormatLabel('markdown', 'en')).toBe('Export Markdown');
    expect(reportFormatLabel('ioc', 'en')).toBe('Export IoC');
    expect(reportFormatLabel('ioccsv', 'en')).toBe('Export IoC CSV');
    expect(reportFormatLabel('assets', 'en')).toBe('Export Assets CSV');
  });

  it('builds export URLs with the format query parameter', () => {
    expect(reportExportURL(12, 'markdown')).toBe('/api/v1/captures/12/report/export?format=markdown');
    expect(reportExportURL(3, 'pcap')).toBe('/api/v1/captures/3/report/export?format=pcap');
    expect(reportExportURL(5, 'ioccsv')).toBe('/api/v1/captures/5/report/export?format=ioccsv');
    expect(reportExportURL(5, 'assets')).toBe('/api/v1/captures/5/report/export?format=assets');
  });
});
```

`web/src/lib/help.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import {
  HELP_API_ENDPOINTS,
  HELP_FILTER_EXAMPLES,
  HELP_SHORTCUTS,
  helpApiEndpoints,
  helpFilterExamples,
  helpShortcuts,
} from './help';

describe('help content', () => {
  it('provides unique filter examples, shortcuts and API endpoints', () => {
    expect(HELP_FILTER_EXAMPLES).toHaveLength(8);
    expect(new Set(HELP_FILTER_EXAMPLES.map((item) => item.expression)).size).toBe(8);
    expect(HELP_FILTER_EXAMPLES.some((item) => item.expression === 'tcp.port==443')).toBe(true);
    expect(HELP_FILTER_EXAMPLES[7].expression).toBe('http.request.uri matches "^/api/"');
    expect(HELP_SHORTCUTS).toHaveLength(3);
    expect(HELP_SHORTCUTS.map((item) => item.keys)).toEqual(['↑ / ↓', 'Enter', 'Esc']);
    expect(HELP_API_ENDPOINTS).toHaveLength(7);
    expect(new Set(HELP_API_ENDPOINTS.map((item) => `${item.method} ${item.path}`)).size).toBe(7);
    for (const item of [...HELP_FILTER_EXAMPLES, ...HELP_SHORTCUTS, ...HELP_API_ENDPOINTS]) {
      expect(item.description.length).toBeGreaterThan(0);
    }
  });

  it('localizes help descriptions in English', () => {
    const filters = helpFilterExamples('en');
    expect(filters).toHaveLength(8);
    expect(filters[0].description).toBe('All TCP packets');
    expect(filters[6].expression).toBe('(icmp || icmpv6) && ip.addr==10.0.0.1');
    expect(filters[7].expression).toBe('http.request.uri matches "^/api/"');
    const shortcuts = helpShortcuts('en');
    expect(shortcuts).toHaveLength(3);
    expect(shortcuts.map((item) => item.keys)).toEqual(['↑ / ↓', 'Enter', 'Esc']);
    for (const item of shortcuts) expect(item.description.length).toBeGreaterThan(0);
    const endpoints = helpApiEndpoints('en');
    expect(endpoints).toHaveLength(7);
    expect(endpoints[6].path).toBe('/api/v1/captures/{id}/report/export?format=markdown');
    for (const item of endpoints) expect(item.description.length).toBeGreaterThan(0);
    expect(helpFilterExamples()).toEqual(HELP_FILTER_EXAMPLES);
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
    expect(translate('zh', 'help.filter.regex')).toBe('HTTP 请求 URI 匹配正则 ^/api/');
    expect(translate('en', 'report.format.ioccsv.label')).toBe('Export IoC CSV');
    expect(translate('zh', 'security.rule.http_sql_injection')).toBe('HTTP SQL 注入尝试');
    expect(translate('en', 'security.rule.http_sql_injection')).toBe('HTTP SQL Injection Attempt');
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
import { buildCredsPcap, buildDemoPcap, buildSnoopPcap, buildDSBChaChaPcapng, buildExtendedPcap, buildFlowsPcap, buildHostsPcap, buildHTTP2Pcap, buildProtocolsPcap, buildSecurityPcap, buildTLSDecryptPcap, buildTLSHTTP1ForensicsPcap, buildTLSHTTP1GzipPcap, buildTLSPcap, HTTP2_KEYLOG, TLS_DECRYPT_KEYLOG, TLS_HTTP1_FORENSICS_KEYLOG, TLS_HTTP1_GZIP_KEYLOG } from './fixtures';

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
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && npx vitest run src/lib/report.test.ts src/lib/help.test.ts src/i18n/messages.test.ts`

Expected: FAIL（格式仍为 6 种、帮助示例仍为 7 条、缺少新词条）。

- [ ] **Step 3: 编写实现**

`web/src/api/report.ts`（完整文件）：

```ts
import { apiGet } from './client';
import type { CaptureReport } from './types';

export type ReportFormat = 'markdown' | 'html' | 'json' | 'csv' | 'ioc' | 'ioccsv' | 'assets' | 'pcap';

export function getCaptureReport(captureId: number): Promise<CaptureReport> {
  return apiGet<CaptureReport>(`/api/v1/captures/${captureId}/report`);
}

export function reportExportURL(captureId: number, format: ReportFormat): string {
  const qs = new URLSearchParams({ format });
  return `/api/v1/captures/${captureId}/report/export?${qs.toString()}`;
}
```

`web/src/lib/report.ts`（完整文件）：

```ts
import type { ReportFormat } from '../api/report';
import { translate } from '../i18n/messages';
import type { Lang, MessageKey } from '../i18n/messages';

export interface ReportFormatOption {
  format: ReportFormat;
  label: string;
  description: string;
}

const REPORT_FORMAT_DEFS: Array<{ format: ReportFormat; labelKey: MessageKey; descriptionKey: MessageKey }> = [
  {
    format: 'markdown',
    labelKey: 'report.format.markdown.label',
    descriptionKey: 'report.format.markdown.description',
  },
  { format: 'html', labelKey: 'report.format.html.label', descriptionKey: 'report.format.html.description' },
  { format: 'json', labelKey: 'report.format.json.label', descriptionKey: 'report.format.json.description' },
  { format: 'csv', labelKey: 'report.format.csv.label', descriptionKey: 'report.format.csv.description' },
  { format: 'pcap', labelKey: 'report.format.pcap.label', descriptionKey: 'report.format.pcap.description' },
  { format: 'ioc', labelKey: 'report.format.ioc.label', descriptionKey: 'report.format.ioc.description' },
  { format: 'ioccsv', labelKey: 'report.format.ioccsv.label', descriptionKey: 'report.format.ioccsv.description' },
  { format: 'assets', labelKey: 'report.format.assets.label', descriptionKey: 'report.format.assets.description' },
];

export function reportFormats(lang: Lang = 'zh'): ReportFormatOption[] {
  return REPORT_FORMAT_DEFS.map((item) => ({
    format: item.format,
    label: translate(lang, item.labelKey),
    description: translate(lang, item.descriptionKey),
  }));
}

export const REPORT_FORMATS: ReportFormatOption[] = reportFormats('zh');

export function reportFormatLabel(format: ReportFormat, lang: Lang = 'zh'): string {
  const item = REPORT_FORMAT_DEFS.find((entry) => entry.format === format);
  return item ? translate(lang, item.labelKey) : format;
}
```

`web/src/lib/help.ts`（完整文件）：

```ts
import { translate } from '../i18n/messages';
import type { Lang, MessageKey } from '../i18n/messages';

export interface HelpFilterExample {
  expression: string;
  description: string;
}

export interface HelpShortcut {
  keys: string;
  description: string;
}

export interface HelpAPIEndpoint {
  method: string;
  path: string;
  description: string;
}

const HELP_FILTER_DEFS: Array<{ expression: string; descriptionKey: MessageKey }> = [
  { expression: 'tcp', descriptionKey: 'help.filter.tcp' },
  { expression: 'ip.addr==10.0.0.1', descriptionKey: 'help.filter.ip' },
  { expression: 'tcp.port==443', descriptionKey: 'help.filter.port' },
  { expression: 'http.request', descriptionKey: 'help.filter.http' },
  { expression: 'dns.qry.name contains example', descriptionKey: 'help.filter.dns' },
  { expression: 'tls.sni == example.com', descriptionKey: 'help.filter.tls' },
  { expression: '(icmp || icmpv6) && ip.addr==10.0.0.1', descriptionKey: 'help.filter.icmp' },
  { expression: 'http.request.uri matches "^/api/"', descriptionKey: 'help.filter.regex' },
];

const HELP_SHORTCUT_DEFS: Array<{ keys: string; descriptionKey: MessageKey }> = [
  { keys: '↑ / ↓', descriptionKey: 'help.shortcut.nav' },
  { keys: 'Enter', descriptionKey: 'help.shortcut.apply' },
  { keys: 'Esc', descriptionKey: 'help.shortcut.esc' },
];

const HELP_API_DEFS: Array<{ method: string; path: string; descriptionKey: MessageKey }> = [
  { method: 'GET', path: '/api/v1/health', descriptionKey: 'help.api.health' },
  { method: 'GET', path: '/api/v1/captures', descriptionKey: 'help.api.captures' },
  { method: 'POST', path: '/api/v1/captures', descriptionKey: 'help.api.upload' },
  { method: 'GET', path: '/api/v1/captures/{id}/packets', descriptionKey: 'help.api.packets' },
  { method: 'GET', path: '/api/v1/captures/{id}/security', descriptionKey: 'help.api.security' },
  { method: 'GET', path: '/api/v1/captures/{id}/report', descriptionKey: 'help.api.report' },
  {
    method: 'GET',
    path: '/api/v1/captures/{id}/report/export?format=markdown',
    descriptionKey: 'help.api.reportExport',
  },
];

export function helpFilterExamples(lang: Lang = 'zh'): HelpFilterExample[] {
  return HELP_FILTER_DEFS.map((item) => ({
    expression: item.expression,
    description: translate(lang, item.descriptionKey),
  }));
}

export function helpShortcuts(lang: Lang = 'zh'): HelpShortcut[] {
  return HELP_SHORTCUT_DEFS.map((item) => ({
    keys: item.keys,
    description: translate(lang, item.descriptionKey),
  }));
}

export function helpApiEndpoints(lang: Lang = 'zh'): HelpAPIEndpoint[] {
  return HELP_API_DEFS.map((item) => ({
    method: item.method,
    path: item.path,
    description: translate(lang, item.descriptionKey),
  }));
}

export const HELP_FILTER_EXAMPLES = helpFilterExamples('zh');
export const HELP_SHORTCUTS = helpShortcuts('zh');
export const HELP_API_ENDPOINTS = helpApiEndpoints('zh');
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

`web/src/pages/CapturesPage/UploadArea.tsx`（完整文件）：

```tsx
import { useQueryClient } from '@tanstack/react-query';
import { App, Upload } from 'antd';
import type { UploadProps } from 'antd';
import { uploadCapture } from '../../api/captures';
import { errorMessage } from '../../api/client';
import { useI18n } from '../../i18n';

export function UploadArea() {
  const { message } = App.useApp();
  const { t } = useI18n();
  const queryClient = useQueryClient();

  const props: UploadProps = {
    name: 'file',
    multiple: true,
    accept: '.pcap,.pcapng,.cap,.snoop',
    showUploadList: { showRemoveIcon: true },
    customRequest: async (options) => {
      const file = options.file as File;
      try {
        await uploadCapture(file, (percent) => {
          options.onProgress?.({ percent });
        });
        options.onSuccess?.(undefined);
        await queryClient.invalidateQueries({ queryKey: ['captures'] });
      } catch (err) {
        options.onError?.(err as Error);
        message.error(t('upload.failed', { name: file.name, error: errorMessage(err) }));
      }
    },
  };

  return (
    <div className="upload-box">
      <Upload.Dragger {...props}>
        <p className="ant-upload-text">{t('upload.title')}</p>
        <p className="ant-upload-hint">{t('upload.hint')}</p>
      </Upload.Dragger>
      <div className="upload-hint">{t('upload.footnote')}</div>
    </div>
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
                  accept=".pcap,.pcapng,.cap,.snoop"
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
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && npm test -- --run && npm run build && npm run e2e`

Expected: PASS（TypeScript 无错误；Vitest 25 个文件 98 个测试通过；构建成功；Playwright 24 个验收全部通过，含既有 23 个与第 24 个 `read snoop captures, filter with regex and export CSV reports`）。

- [ ] **Step 5: 提交**

```bash
git add web/src/api/report.ts web/src/lib/report.ts web/src/lib/report.test.ts web/src/lib/help.ts web/src/lib/help.test.ts web/src/i18n/messages.ts web/src/i18n/messages.test.ts web/src/pages/CapturesPage/UploadArea.tsx web/src/pages/workspace/index.tsx web/e2e/fixtures.ts web/e2e/acceptance.spec.ts
git commit -m "feat: add snoop upload, regex help and CSV exports to UI"
```

---

## 执行后修订（2026-12-18）

按 Subagent-driven 方式在 worktree `snoop-regex-exports` 执行 4 个任务并 fast-forward 合并到本地 `main`。实现提交：`63a38e4`（Task 1 Snoop v2 读取）、`dba561f`（Task 1 评审修复：截断数据/填充 EOF 归类为非 EOF 损坏、inclLen/usec 边界校验、损坏后再读 EOF 与空 Snoop 测试）、`25e84b2`（Task 2 `matches` 正则过滤与 `acapa_regexp` SQLite 函数）、`e0c7fd3`（Task 3 IoC CSV/资产 CSV 渲染与 API 导出）、`f6f8b67`（Task 4 前端 8 种导出、正则帮助示例/文案、`.snoop` 上传接受、fixture 与第 24 个 Playwright 验收）。任务评审 Task 1 With fixes → `dba561f` 定向复审 READY；Task 2/3/4 均 Spec ✅、Quality Approved；整分支终审（opus）**Ready to merge? Yes**，无 Critical/Important，仅记录非阻塞 Minor。合并后 `main` 代码提交为 `f6f8b67`；本计划修改文件的代码块已与合并后实现同步，spec §17.28 与路线图状态同步更新。

### 最终验证（合并后 main，`f6f8b67`）

- Go：`gofmt -l internal cmd` 无输出，`go vet ./...` 无输出，`go test -count=1 -v ./...` 全通过，顶层 `--- PASS` 422 行、`--- FAIL` 0 行（起点 416；本计划新增 6 个测试函数：pcapfile 4、store 1、report 1，并扩展 filter/report/api 断言）；`go.mod`、`go.sum`、`web/package.json`、`web/pnpm-lock.yaml` 未变化；无数据库迁移。
- 前端：`npx tsc --noEmit` 通过；`pnpm test` 25 个文件 98 个测试通过；`pnpm build` 成功；`pnpm e2e` 24 个 Playwright 验收通过（约 1.3 分钟，含既有 23 个与第 24 个 `read snoop captures, filter with regex and export CSV reports`）。
- 任务评审：Task 1 With fixes（`dba561f` 复审 READY）；Task 2/3/4 Approved；终审 Ready to merge Yes，无 Critical/Important。

### 裁决与修复记录

1. **Task 1 评审修复（`dba561f`）**：`snoopReader.read` 对数据/填充读取的 `io.EOF` 转 `io.ErrUnexpectedEOF`，避免被 `Reader.Read` 当正常 EOF；拒绝 `inclLen > recLen-24` 与 `usec>=1e6`；`ErrUnsupportedFormat` 注释涵盖 snoop；新增 `TestSnoopRecordDataEOFIsError`、截断记录头、included 过大、微秒越界、空 Snoop 与损坏错误非 EOF/后续 EOF 断言。
2. **计划编写期修正**：计划首次提交时 Markdown 文本中的 `snoop\0\0\0` 被写入真实 NUL 字节（git 视为二进制），提交 `2020772` 替换为字面 `\0`；`filter.go` 对 `eth.src/eth.dst` 的 `matches` 保留模式原文而非小写化，避免 `\D` 等转义被改写，并加测试；store 增加 `TestRegexSQLFunction` 覆盖非法模式/NULL/大小写匹配。
3. **接受的非阻塞限制**：Snoop 未校验 `origLen >= inclLen`；正则沿用既有过滤器字符串转义，未知反斜杠会被词法消费（正则转义需按规则双写），`(?-i)` 内联标志可覆盖默认大小写不敏感，多列 `eth.addr` 不支持 `matches`，否定 `matches` 把 NULL 视为不匹配；`csvGuard` 仅处理首字符公式符号，重复主机 IP 会输出重复行，非 IP 资产追加到 `ip` 列；帮助页 API 概览与根命令注释未列出新导出格式/snoop；`buildSnoopPcap` 命名为既有 e2e 约定；无鉴权。
4. **产物与清理**：worktree 的 `web/node_modules` 符号链接与构建/e2e 产物未入库，合并前已清理（恢复受跟踪的 `internal/webui/dist/.gitkeep`）；合并后清理 worktree、分支、SDD 工作区与 `/tmp/acapa-plan34`。

### 最终交付

路线图第 7 阶段（PacketLens 对标补全）6d-1、6d-2a、6d-2b、6d-3、6d-4、6d-5 全部完成并合入本地 `main`：HTTP/1.1 流式还原与解密回灌、HTTP 取证扩展、多协议凭据/文件提取、GeoIP/ASN 与本地 IoC/白名单威胁情报、42 条安全诊断规则、Snoop 容器/正则过滤/IoC 与资产 CSV 导出；前端 15 个工作区视图 + 首页/帮助全量中英 i18n，Playwright 24 个验收全部通过。
