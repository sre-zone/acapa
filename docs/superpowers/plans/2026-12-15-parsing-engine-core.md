# 解析引擎（一） Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把 pcap/pcapng 文件里的每个包读出来，用 gopacket 解出入库需要的列（源、目的、端口、协议、Info、层级），并生成带字节偏移的协议树骨架。

**Architecture:** `internal/pcapfile` 识别文件格式并顺序读包；`internal/decode` 调 gopacket 解码，整理出入库的列；`internal/prototree` 把解码出的层变成协议树节点，用反射生成通用字段；`internal/testpackets` 是测试里构造数据包的工具。核心协议的专用树解码器、HTTP/mDNS 的识别、DNS/HTTP/TLS 的 Info 不在本计划，由“解析引擎（二）”承担。

**Tech Stack:** Go 1.27.5、`github.com/gopacket/gopacket` v1.8.1（本计划新增，用到它的 `layers` 和 `pcapgo` 子包）、标准库。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md`，主要是第 6 节“文件读取与解码”、第 7 节“协议树”、第 12 节的“抓包内容是不可信输入”和第 13 节的测试要求。

**验证记录:** 计划写完后，把这份文档里的代码块原样抽出来，在仓库之外的临时副本上按任务重放了一遍：每个任务结束时都能编译，`gofmt` 和 `go vet` 无输出，测试全部通过；每个“确认失败”的步骤里，失败的方式和写的一致。测试数（`go test -v` 输出里 `--- PASS` 的行数）依次为 83、87、93、100、105、110、118、125，也就是原有的 78 个测试加上本计划的 46 个，再加上任务 8 引入的模糊测试的种子运行。模糊测试跑了 30 秒（约 100 万次执行）没有发现问题。照着计划执行时如果遇到编译错误或测试失败，说明执行偏离了计划。

## Spec 覆盖

| Spec 条目 | 本计划 | 下一份计划（解析引擎（二）） |
|---|---|---|
| 6.1 文件格式识别（五个魔数） | 任务 2 | |
| 6.2 顺序读取、已读字节数、pcapng 混合链路类型、零拷贝 | 任务 2、3 | |
| 6.3 解码选项、首层解码器、解码失败兜底 | 任务 6、8 | |
| 6.4 协议列 | 任务 6 | HTTP、TLS 子层的归一化 |
| 6.5 Info：TCP、UDP、ARP、ICMP、ICMPv6 | 任务 7、8 | DNS、HTTP、TLS 的 Info |
| 7.1 根节点与元数据字段、节点结构 | 任务 5 | 协议节点的 `show`、分组节点 |
| 7.2 专用树解码器 | | 全部 |
| 7.3 通用回退树 | 任务 4、5 | |
| 7.4 解码失败的 `Malformed Packet` 节点 | 任务 5、6 | |
| 12 不可信输入：`recover`、fuzz | 任务 6、8 | |
| 13 文件识别与读取、通用回退树的测试 | 任务 2–5 | |
| 13 摘要列、Info、专用树解码器的测试 | 任务 6–8 | HTTP 与 DNS 的列、各专用解码器 |

## 与 spec 的出入

下面几处实现与 spec 的字面不同，2026-12-15 评审时已逐条确认。每处都写明了原因；评审的执行者和评审者不需要再就它们提问，但发现实现与这里的描述不符时要指出来。

1. **链路类型的解码方式**。spec 6.3 要求显式映射 Ethernet、Linux SLL/SLL2、Raw IP、BSD 回环，再查“gopacket 的链路类型解码表”。gopacket v1.8.1 没有这张表：`layers.LinkType` 自己就是解码器，这五种和 PPP、802.11 等都由它直接解码。没有解码器的链路类型按 spec“整包按未知数据处理”的规则处理：协议列和 Info 是链路类型名，不认识的写 `LinkType 999`。结果与 spec 相同，代码更少。
2. **ARP 应答的 Info**。spec 6.5 原来写的是“{目标协议地址} is at {目标硬件地址}”。按 RFC 826 和 Wireshark 的做法，应答里被解析的是发送方，所以这里实现为“{发送方协议地址} is at {发送方硬件地址}”，例如 `10.0.0.9 is at aa:bb:cc:dd:ee:ff`。spec 已据此修正。
3. **ARP 的其他操作码**。spec 写“`ARP {操作码名称}`”。3、4、8、9 用 IANA 的名称，如 `ARP reverse request`；其余操作码没有名称，沿用 Wireshark 的写法 `Unknown ARP opcode 0x1234`。
4. **ICMP 回显的 seq**。spec 6.5 沿用了 Wireshark 在小端机器上的写法 `seq=1/256`，斜杠后是按网络字节序读出的真实值。这里只显示真实值：`seq=256`。
5. **ICMPv6 的回显多显示几项**。spec 只要求类型名称。回显和 ICMPv4 一样带 id、seq 和跳数限制，如 `Echo (ping) request id=0x0001 seq=2 (hop limit=64)`，Wireshark 也显示这几项。其余类型的名称与 spec 的例子一致。
6. **HTTP 与 mDNS 在本计划里不识别**。gopacket v1.8.1 没有 HTTP 层，端口 80 上的 HTTP 显示为 TCP；mDNS（端口 5353）也不解码，显示为 UDP。识别它们属于“解析引擎（二）”，已确认这样分期。spec 6.5 规定 DNS、HTTP、TLS 的 Info 来自专用树解码器，所以本计划里这三类先显示传输层的 Info，下一份计划替换。
7. **`layers` 列表不含数据层**。spec 第 5 节的例子是 `["eth","ipv4","tcp","tls"]`。填充字节、载荷和解码失败在树里有节点（spec 7.1），但不进这个列表，这样统计和筛选看到的都是协议。
8. **IPv6 分片**。spec 6.5 没有 IPv6 分片的 Info。这里比照 IPv4 加了一条：`Fragmented IPv6 protocol (proto=UDP 17, off=1480, ID=0xdeadbeef)`。
9. **ICMP 的名称表自己维护**。gopacket 的 ICMP 名称没有空格（`DestinationUnreachable(Port)`），不能直接用，所以在 `internal/decode/icmp.go` 里按 Wireshark 的写法列了类型和代码的名称。

## 交给“解析引擎（二）”的事项

- 核心协议的专用树解码器（spec 7.2）：Ethernet/VLAN、Linux SLL/SLL2、回环、ARP、IPv4、IPv6 及扩展头、TCP、UDP、ICMP/ICMPv6、DNS、HTTP、TLS。它们替换 `prototree.Build` 为这些层生成的通用字段节点，字段带真实的字节偏移。
- HTTP 的识别、解析和 Info；mDNS；跨 TCP 段的 TLS 记录（现在是 DecodeFailure）。
- DNS、HTTP、TLS 的 Info（spec 6.5），替换 `infoOf` 里的传输层回退。TCP、UDP 的载荷长度来自 `dataLen`（按 IP 头声明的长度算），改写时保留这个做法。
- ICMP 错误消息里内嵌的原 IP 头，gopacket 不解码，树里是 `Data` 节点。
- 协议节点的 `show`（spec 7.1 的方括号摘要）。本计划的协议节点 `show` 为空。
- 解码耗时参考值见任务 8：TCP 约 16 微秒/包，TLS 约 30 微秒/包。通用字段的反射和 `fmt` 是主要开销，专用解码器可以顺带降低它。

## Global Constraints

- 模块路径 `github.com/sre-zone/acapa`，Go 1.27.5。
- 每个新的 `.go` 文件以 `cmd/root.go` 顶部的 MIT 许可头开头：原样复制它的第 1–21 行，后面跟一个空行。本计划的代码块从 `package` 行开始，省略了许可头。
- 代码通过 `gofmt -l .`（无输出）和 `go vet ./...`。
- 依赖只新增一个：`github.com/gopacket/gopacket`，固定 `v1.8.1`。它带来的间接依赖（`golang.org/x/net`、`golang.org/x/sys` 等）由 `go mod tidy` 写进 go.mod 和 go.sum。不得 import `github.com/gopacket/gopacket/pcap`，它需要 CGO 和 libpcap。
- 解码选项固定为 `gopacket.DecodeOptions{NoCopy: true, DecodeStreamsAsDatagrams: true}`。
- 文件格式只认五个魔数：pcapng 的 `0a 0d 0d 0a`，pcap 的 `a1 b2 c3 d4`、`d4 c3 b2 a1`、`a1 b2 3c 4d`、`4d 3c b2 a1`。gopacket 能读 gzip 压缩的 pcap，但这里不支持，按不支持的格式处理。
- `pcapfile.Reader.Read` 返回的 `Data` 只在下一次 `Read` 之前有效；只有干净地读到文件尾才返回 `io.EOF`，文件损坏返回其他错误。
- `decode.Packet` 对任何输入都不 panic、不返回错误，畸形输入返回列可能为空的结果。
- 是否截断只看 `WireLen > CapLen`，不看 gopacket 的 `Metadata().Truncated`。
- 源、目的、端口、MAC 取最外层：第一个带这类地址的层决定，隧道里的内层不覆盖。
- 源、目的的展示值：对应的 IP 非空时取 IP，否则取 MAC，都没有时为空字符串。
- gopacket 列出但没能解码的层（没有头字节，字段全是 0）只贡献协议名：`network`、`transport`、`protocol`、`layers` 照常写它，地址和端口不取它的；树里它的节点长度为 0、没有字段节点；Info 跳过它。
- Info 列的格式以任务 7、8 的测试为准，逐字一致。TCP 标志的顺序是 NS、CWR、ECE、URG、SYN、FIN、PSH、ACK、RST，没有标志时写 `.`。
- TCP、UDP 的 Info 里 `Len=` 是包声明的载荷字节数，按 IP 头的长度字段计算，不是抓包保留下来的字节数。
- 协议树的约定（spec 7.1）：根节点是 `frame`，四个元数据字段的标识符是 `frame.number`、`frame.time`、`frame.len`、`frame.cap_len`，时间固定 9 位小数的 RFC 3339 UTC；截断的包追加 `Packet is truncated`。通用字段的 `offset` 和 `length` 为 0。数据层叫 `Data`（`data`），解码失败叫 `Malformed Packet`（`malformed`），覆盖从它开始到包尾的字节。
- 链路类型没有解码器时，协议列和 Info 是链路类型名，树里只有一个覆盖整包的节点（`abbr` 为 `raw`，`show` 为 `Unsupported link type`）。解码器 panic 时协议列是 `Undecoded`，Info 是 `Undecoded: {原因}`，树里是 `Malformed Packet` 节点。
- 数据包里的字符串进树之前必须经过 `printable`：控制字符和无效 UTF-8 换成 `.`，超过 200 个字符截断。
- 测试用真实的 gopacket 和真实文件，不 mock。测试里的 TCP/UDP 端口用 40000、40001 这类中性端口：547、67 等端口会让 gopacket 去尝试解码 DHCPv6 等协议。`decode` 包里只有 `newPacket` 这一个变量可以在测试里替换。
- 提交信息用英文：`feat:`、`fix:`、`test:`、`chore:`。每次只 `git add` 任务里列出的文件。
- 默认不写代码注释；只在原因不明显时写一行。

## Review Focus

以下是 spec 隐含、但主流程测试不会自然覆盖、最容易伤到使用者的输入或情形。每一条都在对应任务里补了测试。

1. **抓包时设了 snaplen，载荷只保留了一部分**（路由器、防火墙上的抓包大多如此）。预期：TCP、UDP 的 Info 里 `Len=` 是包声明的载荷长度，比如 `Len=100`，而不是保留下来的 `Len=6` 或 `Len=0`。测试在任务 7 的 `TestInfoCountsThePayloadACaptureCutOff`。
2. **文件在包记录中间被截断**（抓包时崩溃留下的文件）。预期：前面的包照常读出，断掉的那个包返回 `io.EOF` 以外的错误，不能悄悄当成读完。测试在任务 3 的 `TestOpenReportsDamagedFiles`。
3. **包的头本身不完整**（帧在 IP 头或 TCP、UDP 头中间就结束了）。gopacket 仍会列出这一层，字段全是 0。预期：这一层只贡献协议名，端口为空而不是 0，地址读不出来时是空字符串、不出现 `<nil>`，没有 IP 时源、目的回退到 MAC；Info 不拿这些 0 编造一行；树里这一层长度为 0、没有字段，后面的 `Malformed Packet` 覆盖余下的字节。测试在任务 5 的 `TestBuildLayersGopacketCannotDecode`，任务 6 的 `TestPacketColumns` 和 `TestPacketIgnoresThePortsOfAHeaderItCouldNotRead`，任务 8 的 `TestInfoSkipsALayerWhoseDecodeFailed`。
4. **pcapng 里第二个接口的链路类型和第一个不同**。预期：每个包按自己的链路类型解码，文件的链路类型取第一个接口。测试在任务 3 的 `TestOpenReadsPcapngWithMixedLinkTypes`。
5. **解码器 panic，或畸形输入走到没人走过的分支**。预期：`decode.Packet` 照常返回一个结果，树里是 `Malformed Packet`。测试在任务 8 的 `TestPacketSurvivesAPanickingDecoder` 和 `FuzzPacket`。

## gopacket v1.8.1 的已知行为

代码依赖下面这些事实，都是对着这个版本读源码和跑探针确认的。实施时不要凭印象改：

- **`layers.LinkType` 自己就是解码器**：`gopacket.NewPacket(data, linkType, options)`。没有解码器的链路类型，`linkType.String()` 返回 `UnknownLinkType`。
- **pcapng 的链路类型**：`WantMixedLinkType: true` 时 `NgReader.LinkType()` 恒为 0。每个包的链路类型在 `ci.AncillaryData[0]`，第一个接口的用 `Interface(0)` 取。
- **端口决定应用层**：TCP 443 → TLS；TCP/UDP 53 → DNS；UDP 67、68 → DHCPv4，123 → NTP。80、8080、8443、5353 等都是普通载荷。没有 HTTP 层。
- **TLS 记录跨 TCP 段时是 DecodeFailure**（长度对不上）。能装进一个段的记录正常解码，TLS 层的 Contents 覆盖段内全部记录。
- **ICMPv4、ICMPv6 不是 `TransportLayer`，ARP 不是 `NetworkLayer`**。地址要从层列表里按类型取，不能用 `packet.TransportLayer()`。
- **解码失败的层仍在层列表里**，Contents 为空，字段全是 0，后面紧跟 `DecodeFailure`。`DecodeFailure` 永远是最后一层。
- **载荷只到捕获到的字节为止**：IP 解码器把 `LayerPayload()` 限制在实际捕获的范围内，IP 头里的长度字段保持原值。
- **ICMP 错误消息里内嵌的原 IP 头不解码**，是 `ICMPv4` 层的普通载荷。
- **VLAN 是独立的 `Dot1Q` 层**。ICMPv6 的每种消息在 4 字节的 `ICMPv6` 层之后还有自己的子层，例如 `ICMPv6Echo`、`ICMPv6NeighborSolicitation`，两者是同一个协议。
- **TCP 的字段名**是 `Window`、`Urgent`、`DataOffset`；`Options` 里包含 NOP 和 EndList；端口的类型是 `layers.TCPPort`，它的 `String()` 带服务名，如 `443(https)`。
- **`Metadata().Truncated` 不等于抓包被截断**，解码器发现长度不符时也会置位。
- **序列化**：`SerializeLayers` 的层从外到内排列，不足 60 字节的以太网帧会补齐；`LinuxSLL`、`LinuxSLL2` 不能序列化，只能手写字节。

## 文件结构

| 文件 | 职责 |
|---|---|
| `internal/testpackets/testpackets.go` | 测试工具：构造数据包和各种链路层头 |
| `internal/model/frame.go` | `Frame`：抓包文件记录的包序号、时间、长度 |
| `internal/pcapfile/pcapfile.go` | 识别格式，顺序读 pcap/pcapng，报告进度 |
| `internal/prototree/names.go` | 层的显示名、协议列名称、缩写，数据层的判断 |
| `internal/prototree/fields.go` | 反射生成通用字段节点，标识符分词，字符串净化 |
| `internal/prototree/tree.go` | 组装协议树：frame 根、各层节点、Data 与 Malformed 节点 |
| `internal/decode/decode.go` | `Packet`：调 gopacket 解码，填出入库的列 |
| `internal/decode/info.go` | TCP、UDP、ARP、分片的 Info；`infoOf` 的选择规则 |
| `internal/decode/icmp.go` | ICMPv4、ICMPv6 的名称表和 Info |
| `internal/decode/e2e_test.go`、`fuzz_test.go` | 读文件到解码的端到端测试，模糊测试，基准 |

本计划不修改已有的文件，只新增；go.mod 和 go.sum 由 `go get`、`go mod tidy` 修改。任务 3、7、8 会修改本计划前面任务刚建的文件。

---

### Task 1: 测试用的数据包构造工具

**Files:**
- Create: `internal/testpackets/testpackets.go`
- Create: `internal/testpackets/testpackets_test.go`
- Modify: `go.mod`、`go.sum`（由 `go get` 和 `go mod tidy` 修改）

**Interfaces:**
- Consumes: 无。
- Produces（后面的任务都用这个包构造测试数据）:
  - 常量 `SrcMAC`、`DstMAC`、`SrcIP`、`DstIP`、`SrcIP6`、`DstIP6`（字符串）
  - `Build(ls ...gopacket.SerializableLayer) []byte`：从外到内序列化，并修正各层的长度字段
  - `Ethernet(et layers.EthernetType) *layers.Ethernet`、`IPv4(proto layers.IPProtocol) *layers.IPv4`、`IPv6(next layers.IPProtocol) *layers.IPv6`、`TCP(sport, dport uint16) *layers.TCP`、`UDP(sport, dport uint16) *layers.UDP`
  - `ARPRequest() *layers.ARP`（10.0.0.1 问 10.0.0.9）、`ARPReply() *layers.ARP`（10.0.0.9 在 `DstMAC` 应答 `SrcIP`）
  - `Loopback(family uint32, ip []byte) []byte`、`SLL(et layers.EthernetType, ip []byte) []byte`、`SLL2(et layers.EthernetType, ip []byte) []byte`、`HopByHop(next layers.IPProtocol, payload []byte) []byte`：给 IP 包加上 gopacket 无法序列化的头
  - `TLSClientHello() []byte`（一条不含扩展的握手记录）、`DNSQuery(id uint16, name string) []byte`（标准查询）

- [ ] **Step 1: 添加依赖**

Run:

```bash
go get github.com/gopacket/gopacket@v1.8.1
```

Expected: go.mod 里出现 `github.com/gopacket/gopacket v1.8.1`。此时不要运行 `go mod tidy`：还没有代码 import 它，tidy 会把它删掉。下载遇到网络错误时，给这条命令加上 `HTTPS_PROXY=http://127.0.0.1:10811 HTTP_PROXY=http://127.0.0.1:10811` 重试一次。

- [ ] **Step 2: 写失败的测试**

`internal/testpackets/testpackets_test.go`（完整文件）：

```go
package testpackets

import (
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func layerTypes(data []byte, linkType layers.LinkType) []string {
	p := gopacket.NewPacket(data, linkType, gopacket.DecodeOptions{NoCopy: true, DecodeStreamsAsDatagrams: true})
	var names []string
	for _, l := range p.Layers() {
		names = append(names, l.LayerType().String())
	}
	return names
}

func TestBuildEthernetIPv4TCP(t *testing.T) {
	data := Build(Ethernet(layers.EthernetTypeIPv4), IPv4(layers.IPProtocolTCP), TCP(1234, 80), gopacket.Payload([]byte("hello")))
	if got := layerTypes(data, layers.LinkTypeEthernet); len(got) != 4 || got[3] != "Payload" {
		t.Errorf("layers = %v, want Ethernet, IPv4, TCP, Payload", got)
	}
	p := gopacket.NewPacket(data, layers.LinkTypeEthernet, gopacket.DecodeOptions{NoCopy: true})
	ip := p.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	tcp := p.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if ip.SrcIP.String() != SrcIP || ip.DstIP.String() != DstIP || uint16(tcp.SrcPort) != 1234 || uint16(tcp.DstPort) != 80 {
		t.Errorf("addresses = %s → %s, ports = %d → %d", ip.SrcIP, ip.DstIP, tcp.SrcPort, tcp.DstPort)
	}
}

func TestBuildIPv6UDP(t *testing.T) {
	data := Build(Ethernet(layers.EthernetTypeIPv6), IPv6(layers.IPProtocolUDP), UDP(40000, 40001), gopacket.Payload([]byte("hi")))
	p := gopacket.NewPacket(data, layers.LinkTypeEthernet, gopacket.DecodeOptions{NoCopy: true})
	ip := p.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
	if ip.SrcIP.String() != SrcIP6 || ip.DstIP.String() != DstIP6 {
		t.Errorf("addresses = %s → %s, want %s → %s", ip.SrcIP, ip.DstIP, SrcIP6, DstIP6)
	}
	if got := layerTypes(data, layers.LinkTypeEthernet); len(got) != 4 || got[3] != "Payload" {
		t.Errorf("layers = %v, want Ethernet, IPv6, UDP, Payload", got)
	}
}

func TestLinkHeaders(t *testing.T) {
	ip := Build(IPv4(layers.IPProtocolTCP), TCP(1, 2))
	cases := []struct {
		name     string
		linkType layers.LinkType
		data     []byte
		first    string
	}{
		{"BSD loopback", 0, Loopback(2, ip), "Loopback"},
		{"Linux SLL", 113, SLL(layers.EthernetTypeIPv4, ip), "Linux SLL"},
		{"Linux SLL2", 276, SLL2(layers.EthernetTypeIPv4, ip), "Linux SLL2"},
	}
	for _, c := range cases {
		got := layerTypes(c.data, c.linkType)
		if len(got) != 3 || got[0] != c.first || got[1] != "IPv4" || got[2] != "TCP" {
			t.Errorf("%s: layers = %v, want %s, IPv4, TCP", c.name, got, c.first)
		}
	}
}

func TestHopByHop(t *testing.T) {
	udp := Build(UDP(40000, 40001), gopacket.Payload([]byte("dhcp")))
	data := Build(Ethernet(layers.EthernetTypeIPv6), IPv6(layers.IPProtocolIPv6HopByHop), gopacket.Payload(HopByHop(layers.IPProtocolUDP, udp)))
	got := layerTypes(data, layers.LinkTypeEthernet)
	if len(got) != 5 || got[2] != "IPv6HopByHop" || got[3] != "UDP" {
		t.Errorf("layers = %v, want Ethernet, IPv6, IPv6HopByHop, UDP, Payload", got)
	}
}

func TestApplicationPayloads(t *testing.T) {
	hello := Build(Ethernet(layers.EthernetTypeIPv4), IPv4(layers.IPProtocolTCP), TCP(40000, 443), gopacket.Payload(TLSClientHello()))
	if got := layerTypes(hello, layers.LinkTypeEthernet); len(got) != 4 || got[3] != "TLS" {
		t.Errorf("layers of the Client Hello = %v, want Ethernet, IPv4, TCP, TLS", got)
	}
	query := Build(Ethernet(layers.EthernetTypeIPv4), IPv4(layers.IPProtocolUDP), UDP(40000, 53), gopacket.Payload(DNSQuery(0x1234, "example.com")))
	p := gopacket.NewPacket(query, layers.LinkTypeEthernet, gopacket.DecodeOptions{NoCopy: true})
	dns, ok := p.Layer(layers.LayerTypeDNS).(*layers.DNS)
	if !ok || len(dns.Questions) != 1 || string(dns.Questions[0].Name) != "example.com" || dns.ID != 0x1234 {
		t.Errorf("DNS query decodes to %+v, want one question for example.com with ID 0x1234", dns)
	}
}
```

- [ ] **Step 3: 运行测试，确认失败**

Run: `go test ./internal/testpackets/ -run .`

Expected: FAIL，编译错误 `undefined: Build`。

- [ ] **Step 4: 实现**

`internal/testpackets/testpackets.go`（完整文件）：

```go
package testpackets

import (
	"encoding/binary"
	"net"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// Addresses shared by every packet these helpers build.
const (
	SrcMAC = "b8:27:eb:11:22:33"
	DstMAC = "aa:bb:cc:dd:ee:ff"
	SrcIP  = "10.0.0.1"
	DstIP  = "10.0.0.2"
	SrcIP6 = "2001:db8::1"
	DstIP6 = "2001:db8::2"
)

// Build serializes layers, outermost first, with each layer's length fields set to fit the layers inside it.
func Build(ls ...gopacket.SerializableLayer) []byte {
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, ls...); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// Ethernet returns an Ethernet II header from SrcMAC to DstMAC.
func Ethernet(et layers.EthernetType) *layers.Ethernet {
	return &layers.Ethernet{SrcMAC: parseMAC(SrcMAC), DstMAC: parseMAC(DstMAC), EthernetType: et}
}

// IPv4 returns an IPv4 header from SrcIP to DstIP with TTL 64 and no options.
func IPv4(proto layers.IPProtocol) *layers.IPv4 {
	return &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: proto, SrcIP: net.ParseIP(SrcIP).To4(), DstIP: net.ParseIP(DstIP).To4()}
}

// IPv6 returns an IPv6 header from SrcIP6 to DstIP6 with hop limit 64.
func IPv6(next layers.IPProtocol) *layers.IPv6 {
	return &layers.IPv6{Version: 6, NextHeader: next, HopLimit: 64, SrcIP: net.ParseIP(SrcIP6), DstIP: net.ParseIP(DstIP6)}
}

// TCP returns a TCP header without flags and with a 65535 window.
func TCP(sport, dport uint16) *layers.TCP {
	return &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), Window: 65535}
}

// UDP returns a UDP header.
func UDP(sport, dport uint16) *layers.UDP {
	return &layers.UDP{SrcPort: layers.UDPPort(sport), DstPort: layers.UDPPort(dport)}
}

// Loopback prefixes an IP packet with the 4-byte header of the BSD loopback encapsulation. Family 2 is IPv4.
func Loopback(family uint32, ip []byte) []byte {
	head := make([]byte, 4)
	binary.LittleEndian.PutUint32(head, family)
	return append(head, ip...)
}

// SLL prefixes an IP packet with the 16-byte Linux cooked capture header.
func SLL(et layers.EthernetType, ip []byte) []byte {
	head := []byte{0, 0, 0, 1, 0, 6, 0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33, 0, 0, byte(et >> 8), byte(et)}
	return append(head, ip...)
}

// SLL2 prefixes an IP packet with the 20-byte Linux cooked capture v2 header.
func SLL2(et layers.EthernetType, ip []byte) []byte {
	head := []byte{byte(et >> 8), byte(et), 0, 0, 0, 0, 0, 1, 0, 1, 0, 6, 0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33, 0, 0}
	return append(head, ip...)
}

// HopByHop wraps an IPv6 payload in an 8-byte hop-by-hop header whose only options are padding.
func HopByHop(next layers.IPProtocol, payload []byte) []byte {
	return append([]byte{byte(next), 0, 1, 1, 1, 1, 1, 1}, payload...)
}

func parseMAC(s string) net.HardwareAddr {
	mac, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return mac
}

// ARPRequest returns an ARP request asking for 10.0.0.9, sent by SrcIP from SrcMAC.
func ARPRequest() *layers.ARP {
	return &layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4, Operation: 1,
		SourceHwAddress: []byte{0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33}, SourceProtAddress: []byte{10, 0, 0, 1},
		DstHwAddress: []byte{0, 0, 0, 0, 0, 0}, DstProtAddress: []byte{10, 0, 0, 9}}
}

// ARPReply returns the ARP reply from 10.0.0.9 at DstMAC to SrcIP at SrcMAC.
func ARPReply() *layers.ARP {
	return &layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4, Operation: 2,
		SourceHwAddress: parseMAC(DstMAC), SourceProtAddress: []byte{10, 0, 0, 9},
		DstHwAddress: parseMAC(SrcMAC), DstProtAddress: []byte{10, 0, 0, 1}}
}

// TLSClientHello returns one TLS handshake record carrying a minimal Client Hello without extensions.
func TLSClientHello() []byte {
	hello := []byte{0x03, 0x03}
	hello = append(hello, make([]byte, 32)...)
	hello = append(hello, 0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00, 0x00, 0x00)
	handshake := append([]byte{0x01, 0x00, 0x00, byte(len(hello))}, hello...)
	return append([]byte{0x16, 0x03, 0x01, 0x00, byte(len(handshake))}, handshake...)
}

// DNSQuery returns a standard DNS query for the A record of a dotted name such as "example.com".
func DNSQuery(id uint16, name string) []byte {
	msg := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	for _, label := range strings.Split(name, ".") {
		msg = append(append(msg, byte(len(label))), label...)
	}
	return append(msg, 0x00, 0x00, 0x01, 0x00, 0x01)
}
```

- [ ] **Step 5: 整理依赖并运行测试，确认通过**

Run:

```bash
go mod tidy && go test ./internal/testpackets/ -run . -v
```

Expected: PASS（5 个测试）。`go mod tidy` 把 gopacket 改成直接依赖，并写入它的间接依赖；网络错误时同样可以加代理重试。

- [ ] **Step 6: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 7: 提交**

```bash
git add go.mod go.sum internal/testpackets
git commit -m "feat: add test packet builders"
```

---

### Task 2: 读取 pcap 与 pcapng

**Files:**
- Create: `internal/model/frame.go`
- Create: `internal/pcapfile/pcapfile.go`
- Create: `internal/pcapfile/pcapfile_test.go`
- Modify: `go.mod`、`go.sum`（由 `go mod tidy` 修改）

**Interfaces:**
- Consumes: `internal/model`（已有）、`testpackets`（任务 1）。
- Produces:
  - `model.Frame{Seq int64; Timestamp time.Time; CapLen, WireLen int}`
  - `pcapfile.Format`，常量 `pcapfile.PCAP`（`"pcap"`）、`pcapfile.PCAPNG`（`"pcapng"`）
  - `pcapfile.ErrUnsupportedFormat`（哨兵错误，用 `errors.Is` 判断）
  - `pcapfile.Sniff(head []byte) (Format, error)`
  - `pcapfile.Packet{model.Frame; Data []byte; LinkType layers.LinkType}`
  - `pcapfile.Open(path string) (*Reader, error)`
  - `(*Reader)` 的方法：`Read() (*Packet, error)`、`Format() Format`、`LinkType() layers.LinkType`、`Size() int64`、`BytesRead() int64`、`Close() error`
  - 测试文件里的辅助函数 `samples`、`captureInfo`、`writePcap`、`writePcapng`、`readAll`（任务 3 的测试也用）

`Read` 返回的 `Data` 在下一次 `Read` 之前有效。入库管线（后面的计划）读完一个包就解码、攒批，不会跨包持有它。

- [ ] **Step 1: 写失败的测试**

`internal/pcapfile/pcapfile_test.go`（完整文件）：

```go
package pcapfile

import (
	"bytes"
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
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/pcapfile/ -run .`

Expected: FAIL，`[setup failed]`，原因写着 `no non-test Go files`：这个包里只有测试文件。

- [ ] **Step 3: 添加 Frame 类型**

`internal/model/frame.go`（完整文件）：

```go
package model

import "time"

// Frame is what a capture file records about one packet, before it is decoded.
type Frame struct {
	Seq       int64
	Timestamp time.Time
	CapLen    int
	WireLen   int
}
```

- [ ] **Step 4: 实现读取器**

`internal/pcapfile/pcapfile.go`（完整文件）：

```go
package pcapfile

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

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
)

// ErrUnsupportedFormat is returned for files that are neither pcap nor pcapng.
var ErrUnsupportedFormat = errors.New("unsupported capture file format")

var pcapMagics = map[uint32]bool{0xa1b2c3d4: true, 0xd4c3b2a1: true, 0xa1b23c4d: true, 0x4d3cb2a1: true}

const pcapngMagic = 0x0a0d0d0a

// Sniff identifies the capture format from the first four bytes of a file.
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
	file    *os.File
	counter *countingReader
	format  Format
	size    int64
	pcap    *pcapgo.Reader
	pcapng  *pcapgo.NgReader
	seq     int64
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
	head := make([]byte, 4)
	if _, err := io.ReadFull(f, head); err != nil {
		return nil, fmt.Errorf("%w: cannot read the file header: %v", ErrUnsupportedFormat, err)
	}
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
		r.pcapng, err = pcapgo.NewNgReader(r.counter, pcapgo.NgReaderOptions{WantMixedLinkType: true})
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

// Read returns the next packet. It returns io.EOF after the last one, and another error when the file is damaged.
func (r *Reader) Read() (*Packet, error) {
	p := new(Packet)
	var ci gopacket.CaptureInfo
	var err error
	if r.pcap != nil {
		p.Data, ci, err = r.pcap.ZeroCopyReadPacketData()
		p.LinkType = r.pcap.LinkType()
	} else {
		p.Data, ci, err = r.pcapng.ZeroCopyReadPacketData()
		p.LinkType = r.LinkType()
	}
	if errors.Is(err, io.EOF) {
		return nil, io.EOF
	}
	if err != nil {
		return nil, fmt.Errorf("read packet %d: %w", r.seq+1, err)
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
```

- [ ] **Step 5: 整理依赖并运行测试，确认通过**

Run:

```bash
go mod tidy && go test ./internal/pcapfile/ -run . -v
```

Expected: PASS（4 个测试）。`pcapgo` 依赖 `golang.org/x/net`，所以这次 tidy 会更新 go.sum。

- [ ] **Step 6: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 7: 提交**

```bash
git add go.mod go.sum internal/model/frame.go internal/pcapfile
git commit -m "feat: read pcap and pcapng capture files"
```

---

### Task 3: 损坏的文件与混合链路类型

**Files:**
- Create: `internal/pcapfile/robust_test.go`
- Modify: `internal/pcapfile/pcapfile.go`（`Read` 函数）

**Interfaces:**
- Consumes: 任务 2 的全部产物，包括测试文件里的辅助函数。
- Produces: 行为变化只有一处：pcapng 文件里有多个接口时，`Packet.LinkType` 是这个包所在接口的链路类型。

先写的测试里，除了混合链路类型那条，其余几条（大端 pcap、截断的文件、坏掉的 pcap 头、非抓包文件、抓包时被截短的包）对任务 2 的代码已经成立。它们把这个行为固定下来，后面的改动不能破坏。

- [ ] **Step 1: 写失败的测试**

`internal/pcapfile/robust_test.go`（完整文件）：

```go
package pcapfile

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestOpenReadsPcapngWithMixedLinkTypes(t *testing.T) {
	ethernet := samples()[0]
	raw := testpackets.Build(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(1, 2))
	path := filepath.Join(t.TempDir(), "mixed.pcapng")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w, err := pcapgo.NewNgWriter(f, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	rawID, err := w.AddInterface(pcapgo.NgInterface{Name: "raw", LinkType: layers.LinkType(101), TimestampResolution: 9})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WritePacket(captureInfo(0, ethernet), ethernet); err != nil {
		t.Fatal(err)
	}
	rawInfo := captureInfo(1, raw)
	rawInfo.InterfaceIndex = rawID
	if err := w.WritePacket(rawInfo, raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	got, r := readAll(t, path)
	if r.LinkType() != layers.LinkTypeEthernet {
		t.Errorf("LinkType = %d, want the first interface's Ethernet", r.LinkType())
	}
	if len(got) != 2 || got[0].LinkType != layers.LinkTypeEthernet || got[1].LinkType != layers.LinkType(101) {
		t.Errorf("link types = %v, want Ethernet then 101 (raw IP), one per packet", linkTypes(got))
	}
	if len(got) == 2 && !bytes.Equal(got[1].Data, raw) {
		t.Error("the raw IP packet was read back with different bytes")
	}
}

func linkTypes(ps []*Packet) []layers.LinkType {
	var out []layers.LinkType
	for _, p := range ps {
		out = append(out, p.LinkType)
	}
	return out
}

func TestOpenKeepsCapturedAndOriginalLengths(t *testing.T) {
	full := samples()[0]
	short := full[:40]
	path := filepath.Join(t.TempDir(), "snaplen.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriterNanos(f)
	if err := w.WriteFileHeader(40, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	ci := captureInfo(0, full)
	ci.CaptureLength = len(short)
	if err := w.WritePacket(ci, short); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	got, _ := readAll(t, path)
	if len(got) != 1 {
		t.Fatalf("read %d packets, want 1", len(got))
	}
	if got[0].CapLen != 40 || got[0].WireLen != len(full) || len(got[0].Data) != 40 {
		t.Errorf("lengths = %d captured of %d with %d bytes of data; want 40 of %d with 40 bytes", got[0].CapLen, got[0].WireLen, len(got[0].Data), len(full))
	}
}

func TestOpenReadsBigEndianPcap(t *testing.T) {
	ip := testpackets.Build(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(1, 2))
	head := []byte{0xa1, 0xb2, 0xc3, 0xd4, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 101}
	record := binary.BigEndian.AppendUint32(nil, uint32(base.Unix()))
	record = binary.BigEndian.AppendUint32(record, 123456)
	record = binary.BigEndian.AppendUint32(record, uint32(len(ip)))
	record = binary.BigEndian.AppendUint32(record, uint32(len(ip)))
	path := filepath.Join(t.TempDir(), "big-endian.pcap")
	if err := os.WriteFile(path, append(append([]byte{}, head...), append(record, ip...)...), 0o644); err != nil {
		t.Fatal(err)
	}

	got, r := readAll(t, path)
	if r.Format() != PCAP || r.LinkType() != layers.LinkType(101) {
		t.Errorf("format = %q, link type = %d; want pcap and 101", r.Format(), r.LinkType())
	}
	if len(got) != 1 || !bytes.Equal(got[0].Data, ip) || !got[0].Timestamp.Equal(base) {
		t.Errorf("packet = %d read, data equal %v, timestamp %v; want one equal packet at %v", len(got), len(got) == 1 && bytes.Equal(got[0].Data, ip), got[0].Timestamp, base)
	}
}

func TestOpenReportsDamagedFiles(t *testing.T) {
	packets := samples()
	infos := make([]gopacket.CaptureInfo, len(packets))
	for i, data := range packets {
		infos[i] = captureInfo(i, data)
	}
	files := map[string]string{
		"pcap":   writePcap(t, pcapgo.NewWriterNanos, packets),
		"pcapng": writePcapng(t, infos, packets),
	}
	for name, path := range files {
		full, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		cut := filepath.Join(filepath.Dir(path), "damaged."+name)
		if err := os.WriteFile(cut, full[:len(full)-12], 0o644); err != nil {
			t.Fatal(err)
		}
		r, err := Open(cut)
		if err != nil {
			t.Fatalf("%s: Open of the damaged file: %v", name, err)
		}
		defer r.Close()
		for i := 1; i <= 2; i++ {
			if _, err := r.Read(); err != nil {
				t.Fatalf("%s: Read packet %d of the damaged file: %v", name, i, err)
			}
		}
		_, err = r.Read()
		if err == nil || errors.Is(err, io.EOF) {
			t.Errorf("%s: reading the cut-off third packet = %v, want an error other than io.EOF", name, err)
		}
	}
}

func TestOpenReportsBadPcapHeader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "version0.pcap")
	if err := os.WriteFile(path, append([]byte{0xa1, 0xb2, 0xc3, 0xd4}, make([]byte, 20)...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil || errors.Is(err, ErrUnsupportedFormat) {
		t.Errorf("Open of a pcap file with version 0.0 error = %v, want a header error", err)
	}
}

func TestOpenRejectsNonCaptureFiles(t *testing.T) {
	dir := t.TempDir()
	text := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(text, []byte("just text, not a capture\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty.pcap")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"text file": text, "empty file": empty} {
		if _, err := Open(path); !errors.Is(err, ErrUnsupportedFormat) {
			t.Errorf("%s: Open error = %v, want ErrUnsupportedFormat", name, err)
		}
	}
	if _, err := Open(filepath.Join(dir, "missing.pcap")); err == nil {
		t.Error("Open of a missing file succeeded, want error")
	}
	if _, err := Open(dir); err == nil || errors.Is(err, ErrUnsupportedFormat) {
		t.Errorf("Open of a directory error = %v, want an error other than ErrUnsupportedFormat", err)
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/pcapfile/ -run . -v`

Expected: `TestOpenReadsPcapngWithMixedLinkTypes` FAIL，报 `link types = [Ethernet Ethernet], want Ethernet then 101 (raw IP), one per packet`；其余 9 个 PASS。

- [ ] **Step 3: 让每个包带上自己的链路类型**

在 `internal/pcapfile/pcapfile.go` 里，把 `Read` 函数（连同它上面的注释）：

```go
// Read returns the next packet. It returns io.EOF after the last one, and another error when the file is damaged.
func (r *Reader) Read() (*Packet, error) {
	p := new(Packet)
	var ci gopacket.CaptureInfo
	var err error
	if r.pcap != nil {
		p.Data, ci, err = r.pcap.ZeroCopyReadPacketData()
		p.LinkType = r.pcap.LinkType()
	} else {
		p.Data, ci, err = r.pcapng.ZeroCopyReadPacketData()
		p.LinkType = r.LinkType()
	}
	if errors.Is(err, io.EOF) {
		return nil, io.EOF
	}
	if err != nil {
		return nil, fmt.Errorf("read packet %d: %w", r.seq+1, err)
	}
	r.seq++
	p.Seq = r.seq
	p.Timestamp = ci.Timestamp
	p.CapLen = ci.CaptureLength
	p.WireLen = ci.Length
	return p, nil
}
```

换成：

```go
// Read returns the next packet. It returns io.EOF after the last one, and another error when the file is damaged.
func (r *Reader) Read() (*Packet, error) {
	p := new(Packet)
	var ci gopacket.CaptureInfo
	var err error
	if r.pcap != nil {
		p.Data, ci, err = r.pcap.ZeroCopyReadPacketData()
		p.LinkType = r.pcap.LinkType()
	} else {
		p.Data, ci, err = r.pcapng.ZeroCopyReadPacketData()
		p.LinkType = r.LinkType()
		// With mixed link types allowed, each packet carries its own link type in the capture info.
		if len(ci.AncillaryData) > 0 {
			if lt, ok := ci.AncillaryData[0].(layers.LinkType); ok {
				p.LinkType = lt
			}
		}
	}
	if errors.Is(err, io.EOF) {
		return nil, io.EOF
	}
	if err != nil {
		return nil, fmt.Errorf("read packet %d: %w", r.seq+1, err)
	}
	r.seq++
	p.Seq = r.seq
	p.Timestamp = ci.Timestamp
	p.CapLen = ci.CaptureLength
	p.WireLen = ci.Length
	return p, nil
}
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/pcapfile/ -run . -v`

Expected: PASS（10 个测试）。

- [ ] **Step 5: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 6: 提交**

```bash
git add internal/pcapfile
git commit -m "feat: handle damaged capture files and mixed link types"
```

---

### Task 4: 协议树的名称与通用字段

**Files:**
- Create: `internal/prototree/names.go`
- Create: `internal/prototree/fields.go`
- Create: `internal/prototree/names_test.go`
- Create: `internal/prototree/fields_test.go`

**Interfaces:**
- Consumes: `model.Node`（第一份计划）。
- Produces:
  - `DisplayName(t gopacket.LayerType) string`：树里的显示名，如 `Internet Protocol Version 4`
  - `ShortName(t gopacket.LayerType) string`：协议列用的名称，如 `IPv4`；`ICMPv4` 归一为 `ICMP`，所有 `ICMPv6…` 归一为 `ICMPv6`，`Dot1Q` 为 `VLAN`
  - `Abbr(t gopacket.LayerType) string`：缩写，如 `ipv4`、`ipv6_hopopts`；所有 `ICMPv6…` 子层都是 `icmpv6`
  - `IsData(t gopacket.LayerType) bool`：`Payload`、`Fragment`、`DecodeFailure` 为 true
  - 包内共享，任务 5 会用：`leaf(name, field, value string) *model.Node`、`structFields(v reflect.Value, abbr string) []*model.Node`
  - 包内其余：`words`、`snake`、`fieldNode`、`value`、`printable`、`hexBytes`

通用字段的规则（spec 7.3）：跳过 `BaseLayer` 和未导出的字段；false 的布尔、nil 指针、空的切片和字符串不显示，数字的 0 保留；`fmt.Stringer` 用 `String()`，端口只显示数字；`[]byte` 显示十六进制，超过 32 字节截断并标出总长度；时间用 RFC 3339；嵌套的结构和切片生成中间节点，切片最多 64 个元素。

- [ ] **Step 1: 写失败的测试**

`internal/prototree/names_test.go`（完整文件）：

```go
package prototree

import (
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func TestLayerNames(t *testing.T) {
	cases := []struct {
		layer  gopacket.LayerType
		name   string
		short  string
		abbr   string
		isData bool
	}{
		{layers.LayerTypeEthernet, "Ethernet II", "Ethernet", "eth", false},
		{layers.LayerTypeDot1Q, "802.1Q Virtual LAN", "VLAN", "vlan", false},
		{layers.LayerTypeARP, "Address Resolution Protocol", "ARP", "arp", false},
		{layers.LayerTypeIPv4, "Internet Protocol Version 4", "IPv4", "ipv4", false},
		{layers.LayerTypeIPv6HopByHop, "IPv6 Hop-by-Hop Option", "IPv6HopByHop", "ipv6_hopopts", false},
		{layers.LayerTypeTCP, "Transmission Control Protocol", "TCP", "tcp", false},
		{layers.LayerTypeUDP, "User Datagram Protocol", "UDP", "udp", false},
		{layers.LayerTypeICMPv4, "Internet Control Message Protocol", "ICMP", "icmp", false},
		{layers.LayerTypeICMPv6, "Internet Control Message Protocol v6", "ICMPv6", "icmpv6", false},
		{layers.LayerTypeICMPv6NeighborSolicitation, "ICMPv6 Neighbor Solicitation", "ICMPv6", "icmpv6", false},
		{layers.LayerTypeDNS, "Domain Name System", "DNS", "dns", false},
		{layers.LayerTypeTLS, "Transport Layer Security", "TLS", "tls", false},
		{layers.LayerTypeNTP, "Network Time Protocol", "NTP", "ntp", false},
		{layers.LayerTypeVRRP, "VRRP", "VRRP", "vrrp", false},
		{gopacket.LayerTypePayload, "Data", "Payload", "data", true},
		{gopacket.LayerTypeFragment, "Data", "Fragment", "data", true},
		{gopacket.LayerTypeDecodeFailure, "Malformed Packet", "DecodeFailure", "malformed", true},
		{gopacket.LayerType(9999), "9999", "9999", "9999", false},
	}
	for _, c := range cases {
		if got := DisplayName(c.layer); got != c.name {
			t.Errorf("DisplayName(%v) = %q, want %q", c.layer, got, c.name)
		}
		if got := ShortName(c.layer); got != c.short {
			t.Errorf("ShortName(%v) = %q, want %q", c.layer, got, c.short)
		}
		if got := Abbr(c.layer); got != c.abbr {
			t.Errorf("Abbr(%v) = %q, want %q", c.layer, got, c.abbr)
		}
		if got := IsData(c.layer); got != c.isData {
			t.Errorf("IsData(%v) = %v, want %v", c.layer, got, c.isData)
		}
	}
}

func TestNamesOfUnregisteredLayerType(t *testing.T) {
	// gopacket names a layer type it does not know by its number.
	unknown := gopacket.LayerType(9999)
	if got, want := DisplayName(unknown), "9999"; got != want {
		t.Errorf("DisplayName of an unregistered type = %q, want %q", got, want)
	}
	if got, want := Abbr(unknown), "9999"; got != want {
		t.Errorf("Abbr of an unregistered type = %q, want %q", got, want)
	}
	if IsData(unknown) {
		t.Error("IsData of an unregistered type = true, want false")
	}
}
```

`internal/prototree/fields_test.go`（完整文件）：

```go
package prototree

import (
	"encoding/json"
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

type inner struct {
	Count int
	Name  string
}

type sample struct {
	layers.BaseLayer
	Port   uint16
	Off    bool
	IP     net.IP
	MAC    net.HardwareAddr
	Raw    []byte
	Long   []byte
	Opts   []inner
	Ptr    *inner
	Nil    *inner
	When   time.Time
	Empty  string
	hidden int
}

// nodeJSON mirrors model.Node with every field present, so decoded trees compare cleanly.
type nodeJSON struct {
	Name     string     `json:"name"`
	Abbr     string     `json:"abbr"`
	Show     string     `json:"show"`
	Field    string     `json:"field"`
	Value    string     `json:"value"`
	Offset   int        `json:"offset"`
	Length   int        `json:"length"`
	Children []nodeJSON `json:"children"`
}

// L is a leaf node that carries a value.
func L(name, field, value string) nodeJSON {
	return nodeJSON{Name: name, Show: name + ": " + value, Field: field, Value: value}
}

// G is a group node that only holds children.
func G(name, field string, children ...nodeJSON) nodeJSON {
	return nodeJSON{Name: name, Field: field, Children: children}
}

func toJSON(t *testing.T, nodes []*model.Node) []nodeJSON {
	t.Helper()
	raw, err := json.Marshal(nodes)
	if err != nil {
		t.Fatal(err)
	}
	var out []nodeJSON
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestWordsAndSnake(t *testing.T) {
	cases := []struct{ in, words, snake string }{
		{"SrcPort", "Src Port", "src_port"},
		{"DstMAC", "Dst MAC", "dst_mac"},
		{"ARPHardwareType", "ARP Hardware Type", "arp_hardware_type"},
		{"TypeCode", "Type Code", "type_code"},
		{"TTL", "TTL", "ttl"},
		{"IHL", "IHL", "ihl"},
		{"Id", "Id", "id"},
		{"SrcIP", "Src IP", "src_ip"},
		{"DataOffset", "Data Offset", "data_offset"},
		{"HTTPServer", "HTTP Server", "http_server"},
		{"NS", "NS", "ns"},
		{"HopByHop", "Hop By Hop", "hop_by_hop"},
	}
	for _, c := range cases {
		if got := words(c.in); got != c.words {
			t.Errorf("words(%q) = %q, want %q", c.in, got, c.words)
		}
		if got := snake(c.in); got != c.snake {
			t.Errorf("snake(%q) = %q, want %q", c.in, got, c.snake)
		}
	}
}

func TestStructFields(t *testing.T) {
	long := make([]byte, 40)
	for i := range long {
		long[i] = byte(i)
	}
	s := &sample{
		Port: 443,
		Off:  false,
		IP:   net.IP{10, 0, 0, 1},
		MAC:  net.HardwareAddr{0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33},
		Raw:  []byte{0xde, 0xad},
		Long: long,
		Opts: []inner{{1, "a"}, {2, ""}},
		Ptr:  &inner{3, "p"},
		When: time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC),
	}
	want := []nodeJSON{
		L("Port", "x.port", "443"),
		L("IP", "x.ip", "10.0.0.1"),
		L("MAC", "x.mac", "b8:27:eb:11:22:33"),
		L("Raw", "x.raw", "dead"),
		L("Long", "x.long", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f… (40 bytes)"),
		G("Opts", "x.opts",
			G("Opts [0]", "x.opts.0", L("Count", "x.opts.0.count", "1"), L("Name", "x.opts.0.name", "a")),
			G("Opts [1]", "x.opts.1", L("Count", "x.opts.1.count", "2"))),
		G("Ptr", "x.ptr", L("Count", "x.ptr.count", "3"), L("Name", "x.ptr.name", "p")),
		L("When", "x.when", "2026-07-29T11:58:42Z"),
	}
	if got := toJSON(t, structFields(reflect.ValueOf(s), "x")); !reflect.DeepEqual(got, want) {
		t.Errorf("structFields\n got %s\nwant %s", marshal(t, got), marshal(t, want))
	}
}

func marshal(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestStructFieldsKeepZeroNumbersAndOmitTheRest(t *testing.T) {
	// A zero number can be a real value, so it stays; empty and false fields carry nothing and go.
	want := []nodeJSON{L("Port", "x.port", "0")}
	if got := toJSON(t, structFields(reflect.ValueOf(&sample{}), "x")); !reflect.DeepEqual(got, want) {
		t.Errorf("zero sample\n got %s\nwant %s", marshal(t, got), marshal(t, want))
	}
}

func TestStructFieldsCapLongSlices(t *testing.T) {
	type many struct {
		Items []int
	}
	items := make([]int, maxElements+5)
	for i := range items {
		items[i] = i + 1
	}
	got := toJSON(t, structFields(reflect.ValueOf(&many{Items: items}), "m"))
	if len(got) != 1 || len(got[0].Children) != maxElements+1 {
		t.Fatalf("a slice of %d produced %d top-level nodes and %d children; want 1 node with %d children", len(items), len(got), len(got[0].Children), maxElements+1)
	}
	last := got[0].Children[len(got[0].Children)-1]
	if !reflect.DeepEqual(last, L("Remaining", "m.items.more", "5 more")) {
		t.Errorf("last child = %+v, want the remaining count", last)
	}
}

func TestValueMakesPacketTextSafe(t *testing.T) {
	control := "ab\x00\x1b[31m\xffcd"
	if got, want := value(reflect.ValueOf(control)), "ab..[31m.cd"; got != want {
		t.Errorf("value of a string with control characters = %q, want %q", got, want)
	}
	long := strings.Repeat("x", maxText+10)
	if got := value(reflect.ValueOf(long)); !strings.HasSuffix(got, fmt.Sprintf("… (%d characters)", len(long))) || len([]rune(got)) > maxText+20 {
		t.Errorf("value of a %d-character string = %q, want it capped", len(long), got)
	}
	type namedBytes []byte
	if got, want := value(reflect.ValueOf(namedBytes{0x01, 0x02})), "0102"; got != want {
		t.Errorf("value of a named byte slice = %q, want %q", got, want)
	}
	if got := value(reflect.ValueOf(net.IP(nil))); got != "" {
		t.Errorf("value of a nil IP = %q, want an empty string instead of <nil>", got)
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/prototree/ -run .`

Expected: FAIL，编译错误 `undefined: words` 等一连串 `undefined`。

- [ ] **Step 3: 实现名称**

`internal/prototree/names.go`（完整文件）：

```go
package prototree

import (
	"regexp"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

type layerName struct {
	name string
	abbr string
}

var layerNames = map[gopacket.LayerType]layerName{
	layers.LayerTypeEthernet:           {"Ethernet II", "eth"},
	layers.LayerTypeDot1Q:              {"802.1Q Virtual LAN", "vlan"},
	layers.LayerTypeARP:                {"Address Resolution Protocol", "arp"},
	layers.LayerTypeIPv4:               {"Internet Protocol Version 4", "ipv4"},
	layers.LayerTypeIPv6:               {"Internet Protocol Version 6", "ipv6"},
	layers.LayerTypeIPv6HopByHop:       {"IPv6 Hop-by-Hop Option", "ipv6_hopopts"},
	layers.LayerTypeIPv6Routing:        {"IPv6 Routing Header", "ipv6_routing"},
	layers.LayerTypeIPv6Fragment:       {"IPv6 Fragment Header", "ipv6_frag"},
	layers.LayerTypeIPv6Destination:    {"IPv6 Destination Options", "ipv6_dstopts"},
	layers.LayerTypeTCP:                {"Transmission Control Protocol", "tcp"},
	layers.LayerTypeUDP:                {"User Datagram Protocol", "udp"},
	layers.LayerTypeUDPLite:            {"User Datagram Protocol Lite", "udplite"},
	layers.LayerTypeSCTP:               {"Stream Control Transmission Protocol", "sctp"},
	layers.LayerTypeICMPv4:             {"Internet Control Message Protocol", "icmp"},
	layers.LayerTypeICMPv6:             {"Internet Control Message Protocol v6", "icmpv6"},
	layers.LayerTypeDNS:                {"Domain Name System", "dns"},
	layers.LayerTypeDHCPv4:             {"Dynamic Host Configuration Protocol", "dhcp"},
	layers.LayerTypeDHCPv6:             {"Dynamic Host Configuration Protocol v6", "dhcpv6"},
	layers.LayerTypeTLS:                {"Transport Layer Security", "tls"},
	layers.LayerTypeNTP:                {"Network Time Protocol", "ntp"},
	layers.LayerTypeLinuxSLL:           {"Linux cooked capture", "sll"},
	layers.LayerTypeLinuxSLL2:          {"Linux cooked capture v2", "sll2"},
	layers.LayerTypeLoopback:           {"Null/Loopback", "null"},
	layers.LayerTypePPP:                {"Point-to-Point Protocol", "ppp"},
	layers.LayerTypePPPoE:              {"PPP-over-Ethernet", "pppoe"},
	layers.LayerTypeMPLS:               {"MultiProtocol Label Switching Header", "mpls"},
	layers.LayerTypeVXLAN:              {"Virtual eXtensible Local Area Network", "vxlan"},
	layers.LayerTypeGeneve:             {"Geneve", "geneve"},
	layers.LayerTypeGRE:                {"Generic Routing Encapsulation", "gre"},
	layers.LayerTypeIGMP:               {"Internet Group Management Protocol", "igmp"},
	layers.LayerTypeLinkLayerDiscovery: {"Link Layer Discovery Protocol", "lldp"},
	layers.LayerTypeLLC:                {"Logical Link Control", "llc"},
	layers.LayerTypeIPSecAH:            {"Authentication Header", "ah"},
	layers.LayerTypeIPSecESP:           {"Encapsulating Security Payload", "esp"},
	layers.LayerTypeCiscoDiscovery:     {"Cisco Discovery Protocol", "cdp"},
	layers.LayerTypeSIP:                {"Session Initiation Protocol", "sip"},
	layers.LayerTypeDot11:              {"IEEE 802.11", "wlan"},
	layers.LayerTypeRadioTap:           {"Radiotap", "radiotap"},
	gopacket.LayerTypePayload:          {"Data", "data"},
	gopacket.LayerTypeFragment:         {"Data", "data"},
	gopacket.LayerTypeDecodeFailure:    {"Malformed Packet", "malformed"},
}

var nonAlnum = regexp.MustCompile(`[^a-z0-9]+`)

// DisplayName returns the name a layer is shown as in the protocol tree.
func DisplayName(t gopacket.LayerType) string {
	if n, ok := layerNames[t]; ok {
		return n.name
	}
	if name := t.String(); strings.HasPrefix(name, "ICMPv6") {
		// gopacket gives every ICMPv6 message its own layer type, such as ICMPv6NeighborSolicitation.
		return "ICMPv6 " + words(strings.TrimPrefix(name, "ICMPv6"))
	}
	return t.String()
}

// ShortName returns the name used in the protocol column of the packet list.
func ShortName(t gopacket.LayerType) string {
	switch name := t.String(); {
	case t == layers.LayerTypeICMPv4:
		return "ICMP"
	case strings.HasPrefix(name, "ICMPv6"):
		return "ICMPv6"
	case t == layers.LayerTypeDot1Q:
		return "VLAN"
	default:
		return name
	}
}

// Abbr returns the short identifier of a layer, used in field names and in the list of a packet's layers.
func Abbr(t gopacket.LayerType) string {
	if n, ok := layerNames[t]; ok {
		return n.abbr
	}
	name := t.String()
	if strings.HasPrefix(name, "ICMPv6") {
		return "icmpv6"
	}
	return strings.Trim(nonAlnum.ReplaceAllString(strings.ToLower(name), "_"), "_")
}

// IsData reports whether a layer holds undecoded bytes instead of being a protocol of its own.
func IsData(t gopacket.LayerType) bool {
	return t == gopacket.LayerTypePayload || t == gopacket.LayerTypeFragment || t == gopacket.LayerTypeDecodeFailure
}
```

- [ ] **Step 4: 实现通用字段**

`internal/prototree/fields.go`（完整文件）：

```go
package prototree

import (
	"encoding/hex"
	"fmt"
	"net"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

// maxBytes and maxElements keep the generic description of a layer within a readable size.
const (
	maxBytes    = 32
	maxElements = 64
	maxText     = 200
)

var (
	baseLayerType = reflect.TypeOf(layers.BaseLayer{})
	timeType      = reflect.TypeOf(time.Time{})
)

// words splits an identifier at word boundaries: SrcPort becomes "Src Port", ARPHardwareType "ARP Hardware Type".
func words(name string) string {
	runes := []rune(name)
	var b strings.Builder
	for i, r := range runes {
		afterUpper := i > 0 && unicode.IsUpper(runes[i-1])
		beforeLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
		if i > 0 && unicode.IsUpper(r) && (!afterUpper || beforeLower) {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// snake is words in lower case joined by underscores: SrcPort becomes "src_port".
func snake(name string) string {
	return strings.ToLower(strings.ReplaceAll(words(name), " ", "_"))
}

// leaf is a field node that carries a value but no byte range of its own.
func leaf(name, field, value string) *model.Node {
	return &model.Node{Name: name, Field: field, Value: value, Show: name + ": " + value}
}

// structFields describes the exported fields of a decoded layer as child nodes.
func structFields(v reflect.Value, abbr string) []*model.Node {
	for v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return nil
	}
	var nodes []*model.Node
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		// BaseLayer repeats the layer's own bytes; unexported fields are decoder bookkeeping.
		if !f.IsExported() || f.Type == baseLayerType {
			continue
		}
		if node := fieldNode(words(f.Name), abbr+"."+snake(f.Name), v.Field(i)); node != nil {
			nodes = append(nodes, node)
		}
	}
	return nodes
}

// fieldNode describes one field. It returns nil for fields that carry nothing to show: false booleans, nil pointers, empty slices and empty strings.
func fieldNode(name, field string, v reflect.Value) *model.Node {
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	switch {
	case v.Kind() == reflect.Struct && v.Type() != timeType:
		node := &model.Node{Name: name, Field: field}
		node.Children = structFields(v, field)
		return node
	case (v.Kind() == reflect.Slice || v.Kind() == reflect.Array) && v.Type().Elem().Kind() != reflect.Uint8:
		if v.Len() == 0 {
			return nil
		}
		node := &model.Node{Name: name, Field: field}
		for i := 0; i < v.Len() && i < maxElements; i++ {
			if child := fieldNode(fmt.Sprintf("%s [%d]", name, i), fmt.Sprintf("%s.%d", field, i), v.Index(i)); child != nil {
				node.Children = append(node.Children, child)
			}
		}
		if v.Len() > maxElements {
			node.Children = append(node.Children, leaf("Remaining", field+".more", fmt.Sprintf("%d more", v.Len()-maxElements)))
		}
		return node
	}
	if text := value(v); text != "" {
		return leaf(name, field, text)
	}
	return nil
}

// value formats one field for display. An empty result means the field carries nothing to show.
func value(v reflect.Value) string {
	switch x := v.Interface().(type) {
	case time.Time:
		if x.IsZero() {
			return ""
		}
		return x.UTC().Format(time.RFC3339Nano)
	case net.IP:
		if len(x) == 0 {
			return ""
		}
		return x.String()
	case net.HardwareAddr:
		return x.String()
	case layers.TCPPort:
		return strconv.Itoa(int(x))
	case layers.UDPPort:
		return strconv.Itoa(int(x))
	case layers.SCTPPort:
		return strconv.Itoa(int(x))
	case bool:
		if !x {
			return ""
		}
		return "true"
	case string:
		return printable(x)
	case fmt.Stringer:
		return printable(x.String())
	}
	if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
		return hexBytes(v.Bytes())
	}
	switch v.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(v.Int(), 10)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.FormatUint(v.Uint(), 10)
	case reflect.Float32, reflect.Float64:
		return strconv.FormatFloat(v.Float(), 'f', -1, 64)
	}
	return fmt.Sprint(v.Interface())
}

// printable replaces control characters with dots and caps the length, so packet bytes cannot garble the tree.
func printable(s string) string {
	runes := []rune(strings.ToValidUTF8(s, "."))
	end := min(len(runes), maxText)
	var b strings.Builder
	for _, r := range runes[:end] {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('.')
		}
	}
	if len(runes) > maxText {
		fmt.Fprintf(&b, "… (%d characters)", len(runes))
	}
	return b.String()
}

func hexBytes(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > maxBytes {
		return fmt.Sprintf("%s… (%d bytes)", hex.EncodeToString(b[:maxBytes]), len(b))
	}
	return hex.EncodeToString(b)
}
```

- [ ] **Step 5: 运行测试，确认通过**

Run: `go test ./internal/prototree/ -run . -v`

Expected: PASS（7 个测试）。

- [ ] **Step 6: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 7: 提交**

```bash
git add internal/prototree
git commit -m "feat: add protocol tree names and generic fields"
```

---

### Task 5: 组装协议树

**Files:**
- Create: `internal/prototree/tree.go`
- Create: `internal/prototree/tree_test.go`

**Interfaces:**
- Consumes: `model.Frame`（任务 2）、`model.Node`、任务 4 的全部产物、`testpackets`。
- Produces:
  - `Build(data []byte, frame model.Frame, ls []gopacket.Layer) *model.Node`
  - `Unknown(data []byte, frame model.Frame, name string) *model.Node`：链路类型没有解码器时的树
  - `Malformed(data []byte, frame model.Frame, reason string) *model.Node`：解码器没能处理这个包时的树

各层按顺序排在 frame 的四个字段（截断时还有 `Packet is truncated`）之后。每层的 `offset` 是前面各层头长度之和，`length` 是本层头的长度。gopacket 列出但没能解码的层没有头字节，它的节点长度为 0，也不生成字段节点（那些字段全是 0）。`DecodeFailure` 之后 `offset` 直接跳到包尾，后面不再有节点。

- [ ] **Step 1: 写失败的测试**

`internal/prototree/tree_test.go`（完整文件）：

```go
package prototree

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

var captured = time.Date(2026, 7, 29, 11, 58, 42, 123456789, time.UTC)

func frameOf(data []byte) model.Frame {
	return model.Frame{Seq: 7, Timestamp: captured, CapLen: len(data), WireLen: len(data)}
}

func decode(data []byte, linkType layers.LinkType) []gopacket.Layer {
	return gopacket.NewPacket(data, linkType, gopacket.DecodeOptions{NoCopy: true, DecodeStreamsAsDatagrams: true}).Layers()
}

// outline lists the layer nodes of a tree, skipping the frame's own fields, as abbr@offset+length.
func outline(root *model.Node) []string {
	var out []string
	for _, n := range root.Children {
		if !strings.HasPrefix(n.Field, "frame.") {
			out = append(out, fmt.Sprintf("%s@%d+%d", n.Abbr, n.Offset, n.Length))
		}
	}
	return out
}

// field returns the first node with the given field identifier.
func field(root *model.Node, name string) *model.Node {
	if root.Field == name {
		return root
	}
	for _, c := range root.Children {
		if n := field(c, name); n != nil {
			return n
		}
	}
	return nil
}

func TestBuildTCPPacket(t *testing.T) {
	data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!")))
	root := Build(data, frameOf(data), decode(data, layers.LinkTypeEthernet))

	if root.Name != "Frame" || root.Abbr != "frame" || root.Offset != 0 || root.Length != 0 || len(root.Children) != 8 {
		t.Fatalf("root = %s %s@%d+%d with %d children; want Frame frame@0+0 with 8 children", root.Name, root.Abbr, root.Offset, root.Length, len(root.Children))
	}
	wantHead := `[{"name":"Frame Number","show":"Frame Number: 7","field":"frame.number","value":"7","offset":0,"length":0},` +
		`{"name":"Arrival Time","show":"Arrival Time: 2026-07-29T11:58:42.123456789Z","field":"frame.time","value":"2026-07-29T11:58:42.123456789Z","offset":0,"length":0},` +
		`{"name":"Frame Length","show":"Frame Length: 60 bytes","field":"frame.len","value":"60 bytes","offset":0,"length":0},` +
		`{"name":"Capture Length","show":"Capture Length: 60 bytes","field":"frame.cap_len","value":"60 bytes","offset":0,"length":0}]`
	if got := marshal(t, root.Children[:4]); got != wantHead {
		t.Errorf("frame fields\n got %s\nwant %s", got, wantHead)
	}
	if got, want := strings.Join(outline(root), " "), "eth@0+14 ipv4@14+20 tcp@34+20 data@54+6"; got != want {
		t.Errorf("layer nodes = %s, want %s", got, want)
	}
	cases := []struct{ field, value string }{
		{"eth.src_mac", "b8:27:eb:11:22:33"},
		{"eth.dst_mac", "aa:bb:cc:dd:ee:ff"},
		{"ipv4.src_ip", "10.0.0.1"},
		{"ipv4.dst_ip", "10.0.0.2"},
		{"ipv4.ttl", "64"},
		{"ipv4.protocol", "TCP"},
		{"tcp.src_port", "40000"},
		{"tcp.dst_port", "40001"},
		{"tcp.window", "65535"},
	}
	for _, c := range cases {
		n := field(root, c.field)
		if n == nil || n.Value != c.value || n.Show != n.Name+": "+c.value {
			t.Errorf("field %s = %+v, want value %q", c.field, n, c.value)
			continue
		}
		if n.Offset != 0 || n.Length != 0 {
			t.Errorf("field %s has byte range %d+%d; generic fields map to no bytes", c.field, n.Offset, n.Length)
		}
	}
	for i, c := range []struct{ abbr, name string }{
		{"eth", "Ethernet II"},
		{"ipv4", "Internet Protocol Version 4"},
		{"tcp", "Transmission Control Protocol"},
		{"data", "Data"},
	} {
		found := root.Children[4+i]
		if found.Abbr != c.abbr {
			t.Errorf("layer node %d = %q, want %q", i, found.Abbr, c.abbr)
			continue
		}
		if found == nil || found.Name != c.name {
			t.Errorf("no node %q named %q", c.abbr, c.name)
		}
	}
}

func TestBuildLayersGopacketCannotDecode(t *testing.T) {
	garbage := testpackets.Build(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(443, 40000), gopacket.Payload([]byte("hello")))
	truncatedIP := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(1, 2))[:18]
	shortTCP := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), gopacket.Payload(make([]byte, 6)))
	arpWithPadding := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest())
	unknownEtherType := testpackets.Build(testpackets.Ethernet(layers.EthernetType(0x88b5)), gopacket.Payload([]byte{1, 2, 3, 4}))
	cases := []struct {
		name  string
		data  []byte
		link  layers.LinkType
		want  string
		error string
	}{
		{"TCP payload that is not TLS", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(443, 40000), gopacket.Payload([]byte("hello"))), layers.LinkTypeEthernet, "eth@0+14 ipv4@14+20 tcp@34+20 malformed@54+6", "Unknown TLS record type"},
		{"IPv4 header cut short", truncatedIP, layers.LinkTypeEthernet, "eth@0+14 ipv4@14+0 malformed@14+4", "Invalid ip4 header"},
		{"TCP header shorter than 20 bytes", shortTCP, layers.LinkTypeEthernet, "eth@0+14 ipv4@14+20 tcp@34+0 malformed@34+26", "Invalid TCP header"},
		{"ARP frame padded to 60 bytes", arpWithPadding, layers.LinkTypeEthernet, "eth@0+14 arp@14+28 data@42+18", ""},
		{"Ethernet type without a decoder", unknownEtherType, layers.LinkTypeEthernet, "eth@0+14 malformed@14+46", "Unable to decode EthernetType"},
		{"frame shorter than an Ethernet header", []byte{1, 2, 3}, layers.LinkTypeEthernet, "malformed@0+3", "Ethernet packet too small"},
		{"link type without a decoder", garbage, layers.LinkType(999), "malformed@0+45", "Unable to decode LinkType 999"},
	}
	for _, c := range cases {
		root := Build(c.data, frameOf(c.data), decode(c.data, c.link))
		if got, want := strings.Join(outline(root), " "), c.want; got != want {
			t.Errorf("%s: layer nodes = %s, want %s", c.name, got, want)
			continue
		}
		last := root.Children[len(root.Children)-1]
		if last.Abbr != "malformed" && c.error != "" {
			t.Errorf("%s: last node = %q, want a malformed node", c.name, last.Abbr)
		}
		if c.error != "" && !strings.Contains(last.Show, c.error) {
			t.Errorf("%s: malformed node says %q, want it to mention %q", c.name, last.Show, c.error)
		}
		for _, n := range root.Children {
			if n.Length == 0 && len(n.Children) > 0 {
				t.Errorf("%s: node %s covers no bytes yet lists %d fields, which would all be zero", c.name, n.Abbr, len(n.Children))
			}
		}
	}
}

func TestBuildTruncatedFrame(t *testing.T) {
	data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!")))
	frame := model.Frame{Seq: 7, Timestamp: captured, CapLen: 40, WireLen: 60}
	root := Build(data[:40], frame, decode(data[:40], layers.LinkTypeEthernet))

	if n := field(root, "frame.len"); n == nil || n.Value != "60 bytes" {
		t.Errorf("frame.len = %+v, want 60 bytes", n)
	}
	if n := field(root, "frame.cap_len"); n == nil || n.Value != "40 bytes" {
		t.Errorf("frame.cap_len = %+v, want 40 bytes", n)
	}
	if n := field(root, "frame.truncated"); n == nil || n.Name != "Packet is truncated" || n.Show != "Packet is truncated" {
		t.Errorf("truncation notice = %+v, want the node Packet is truncated", n)
	}
	if got, want := strings.Join(outline(root), " "), "eth@0+14 ipv4@14+20 tcp@34+0 malformed@34+6"; got != want {
		t.Errorf("layer nodes = %s, want %s", got, want)
	}
}

func TestBuildWithoutLayers(t *testing.T) {
	root := Build(nil, model.Frame{Seq: 1}, nil)
	if root.Name != "Frame" || len(root.Children) != 4 {
		t.Errorf("tree of an undecoded frame = %s with %d children, want Frame with only its 4 fields", root.Name, len(root.Children))
	}
}

func TestUnknownAndMalformed(t *testing.T) {
	data := []byte{1, 2, 3, 4, 5}
	unknown := Unknown(data, frameOf(data), "LinkType 999")
	want := &model.Node{Name: "LinkType 999", Abbr: "raw", Show: "Unsupported link type", Offset: 0, Length: 5}
	if got := unknown.Children[4]; marshal(t, got) != marshal(t, want) {
		t.Errorf("unknown link type node = %s, want %s", marshal(t, got), marshal(t, want))
	}
	malformed := Malformed(data, frameOf(data), "decoder panicked")
	want = &model.Node{Name: "Malformed Packet", Abbr: "malformed", Show: "Malformed Packet: decoder panicked", Offset: 0, Length: 5}
	if got := malformed.Children[4]; marshal(t, got) != marshal(t, want) {
		t.Errorf("malformed node = %s, want %s", marshal(t, got), marshal(t, want))
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/prototree/ -run .`

Expected: FAIL，编译错误 `undefined: Build`。

- [ ] **Step 3: 实现**

`internal/prototree/tree.go`（完整文件）：

```go
package prototree

import (
	"fmt"
	"reflect"
	"strconv"

	"github.com/gopacket/gopacket"

	"github.com/sre-zone/acapa/internal/model"
)

const nanoLayout = "2006-01-02T15:04:05.000000000Z07:00"

// Build assembles the protocol tree of one packet: a frame root, then one node per decoded layer in order.
func Build(data []byte, frame model.Frame, ls []gopacket.Layer) *model.Node {
	root := frameNode(frame)
	offset := 0
	for _, l := range ls {
		root.Children = append(root.Children, layerNode(l, data, offset))
		if _, failed := l.(*gopacket.DecodeFailure); failed {
			offset = len(data)
			continue
		}
		offset += len(l.LayerContents())
	}
	if offset < len(data) {
		root.Children = append(root.Children, dataNode(data[offset:], offset))
	}
	return root
}

// Unknown builds the tree of a packet whose link type has no decoder: the frame and one node covering every byte.
func Unknown(data []byte, frame model.Frame, name string) *model.Node {
	root := frameNode(frame)
	root.Children = append(root.Children, &model.Node{Name: name, Abbr: "raw", Show: "Unsupported link type", Offset: 0, Length: len(data)})
	return root
}

// Malformed builds the tree of a packet the decoder could not process at all: the frame and one node naming the reason.
func Malformed(data []byte, frame model.Frame, reason string) *model.Node {
	root := frameNode(frame)
	root.Children = append(root.Children, &model.Node{Name: "Malformed Packet", Abbr: "malformed", Show: "Malformed Packet: " + reason, Offset: 0, Length: len(data)})
	return root
}

func frameNode(frame model.Frame) *model.Node {
	root := &model.Node{Name: "Frame", Abbr: "frame", Children: []*model.Node{
		leaf("Frame Number", "frame.number", strconv.FormatInt(frame.Seq, 10)),
		leaf("Arrival Time", "frame.time", frame.Timestamp.UTC().Format(nanoLayout)),
		leaf("Frame Length", "frame.len", fmt.Sprintf("%d bytes", frame.WireLen)),
		leaf("Capture Length", "frame.cap_len", fmt.Sprintf("%d bytes", frame.CapLen)),
	}}
	if frame.WireLen > frame.CapLen {
		root.Children = append(root.Children, &model.Node{Name: "Packet is truncated", Field: "frame.truncated", Show: "Packet is truncated"})
	}
	return root
}

func layerNode(l gopacket.Layer, data []byte, offset int) *model.Node {
	switch v := l.(type) {
	case *gopacket.Payload, *gopacket.Fragment:
		return dataNode(l.LayerContents(), offset)
	case *gopacket.DecodeFailure:
		// Decoding stops here, so the failure stands for every byte that is left.
		return &model.Node{Name: "Malformed Packet", Abbr: "malformed", Show: "Malformed Packet: " + v.Error().Error(),
			Offset: offset, Length: max(len(data)-offset, 0)}
	}
	node := &model.Node{Name: DisplayName(l.LayerType()), Abbr: Abbr(l.LayerType()), Offset: offset, Length: len(l.LayerContents())}
	if node.Length > 0 {
		// A layer gopacket listed but failed to decode has no header bytes, so its fields are all zero.
		node.Children = structFields(reflect.ValueOf(l), node.Abbr)
	}
	return node
}

func dataNode(b []byte, offset int) *model.Node {
	return &model.Node{Name: "Data", Abbr: "data", Show: fmt.Sprintf("%d byte(s)", len(b)), Offset: offset, Length: len(b)}
}
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/prototree/ -run . -v`

Expected: PASS（12 个测试，含任务 4 的 7 个）。

- [ ] **Step 5: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 6: 提交**

```bash
git add internal/prototree
git commit -m "feat: assemble the protocol tree of a packet"
```

---

### Task 6: 解码数据包的列

**Files:**
- Create: `internal/decode/decode.go`
- Create: `internal/decode/decode_test.go`

**Interfaces:**
- Consumes: `model.Frame`、`model.Packet`（已有）、`prototree`（任务 4、5）。
- Produces:
  - `decode.Result{Packet model.Packet; Tree *model.Node}`
  - `decode.Packet(data []byte, linkType layers.LinkType, frame model.Frame) Result`
  - `decode.LinkTypeName(linkType layers.LinkType) string`：gopacket 认识的用它的名称（`Ethernet`、`Raw`、`Linux SLL`……），不认识的是 `LinkType 999`
  - 包内共享，任务 7、8 会用：`arpAddr(protocol layers.EthernetType, addr []byte) string`（ARP 地址按协议格式化成 IP，其他格式显示十六进制）
  - 变量 `newPacket`：默认是 `gopacket.NewPacket`，只有测试可以替换它
  - 测试文件里的辅助函数，任务 7、8 的测试也用：`captured`（固定的时间）、`ethernet(payload ...gopacket.SerializableLayer) []byte`（加 Ethernet 头）、`decodeFrame(t, data, linkType) Result`

`Result.Packet` 里除 `ID` 和 `CaptureID`（由入库管线填）以外的列都已填好。本任务里 `Info` 先等于协议名，任务 7 换成真正的 Info。`Layers` 不含数据层。TCP、UDP 头不完整时端口为空（NULL），`transport` 和 `protocol` 仍写协议名。

- [ ] **Step 1: 写失败的测试**

`internal/decode/decode_test.go`（完整文件）：

```go
package decode

import (
	"reflect"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

var captured = time.Date(2026, 7, 29, 11, 58, 42, 123456789, time.UTC)

// want is the set of packet columns a test expects.
type want struct {
	src, dst           string
	srcMAC, dstMAC     string
	srcIP, dstIP       string
	srcPort, dstPort   int
	network, transport string
	protocol           string
	layers             []string
}

// portNumber is 0 for a packet without a port; no test uses port 0.
func portNumber(p *uint16) int {
	if p == nil {
		return 0
	}
	return int(*p)
}

// ethernet wraps layers in an Ethernet II header from SrcMAC to DstMAC.
func ethernet(payload ...gopacket.SerializableLayer) []byte {
	return testpackets.Build(append([]gopacket.SerializableLayer{testpackets.Ethernet(layers.EthernetTypeIPv4)}, payload...)...)
}

func decodeFrame(t *testing.T, data []byte, linkType layers.LinkType) Result {
	t.Helper()
	return Packet(data, linkType, model.Frame{Seq: 1, Timestamp: captured, CapLen: len(data), WireLen: len(data)})
}

func TestPacketColumns(t *testing.T) {
	rawIP := testpackets.Build(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(1, 2))
	ethHeader := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4))[:14]
	ipHeader := testpackets.Build(testpackets.IPv4(layers.IPProtocolTCP))
	cutIP := append(append([]byte{}, ethHeader...), ipHeader[:10]...)
	cutTCP := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), gopacket.Payload(make([]byte, 6)))
	cases := []struct {
		name string
		data []byte
		link layers.LinkType
		want want
	}{
		{"TCP over IPv4", ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!"))), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 40000, 40001, "IPv4", "TCP", "TCP", []string{"eth", "ipv4", "tcp"}}},
		{"UDP over IPv6", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi!"))), layers.LinkTypeEthernet,
			want{"2001:db8::1", "2001:db8::2", testpackets.SrcMAC, testpackets.DstMAC, "2001:db8::1", "2001:db8::2", 40000, 40001, "IPv6", "UDP", "UDP", []string{"eth", "ipv6", "udp"}}},
		{"ARP request", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.9", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.9", 0, 0, "ARP", "", "ARP", []string{"eth", "arp"}}},
		{"ICMPv4 echo request", ethernet(testpackets.IPv4(layers.IPProtocolICMPv4), &layers.ICMPv4{TypeCode: 8 << 8, Id: 1, Seq: 256}, gopacket.Payload([]byte("ping!"))), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 0, 0, "IPv4", "ICMP", "ICMP", []string{"eth", "ipv4", "icmp"}}},
		{"ICMPv6 neighbor solicitation", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6), &layers.ICMPv6{TypeCode: 135 << 8}, gopacket.Payload(make([]byte, 20))), layers.LinkTypeEthernet,
			want{"2001:db8::1", "2001:db8::2", testpackets.SrcMAC, testpackets.DstMAC, "2001:db8::1", "2001:db8::2", 0, 0, "IPv6", "ICMPv6", "ICMPv6", []string{"eth", "ipv6", "icmpv6"}}},
		{"VLAN tagged TCP", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeDot1Q), &layers.Dot1Q{VLANIdentifier: 20, Type: layers.EthernetTypeIPv4}, testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001)), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 40000, 40001, "IPv4", "TCP", "TCP", []string{"eth", "vlan", "ipv4", "tcp"}}},
		{"raw IP link type", rawIP, layers.LinkType(101),
			want{"10.0.0.1", "10.0.0.2", "", "", "10.0.0.1", "10.0.0.2", 1, 2, "IPv4", "TCP", "TCP", []string{"ipv4", "tcp"}}},
		{"BSD loopback link type", testpackets.Loopback(2, rawIP), layers.LinkType(0),
			want{"10.0.0.1", "10.0.0.2", "", "", "10.0.0.1", "10.0.0.2", 1, 2, "IPv4", "TCP", "TCP", []string{"null", "ipv4", "tcp"}}},
		{"Linux cooked capture", testpackets.SLL(layers.EthernetTypeIPv4, rawIP), layers.LinkType(113),
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, "", "10.0.0.1", "10.0.0.2", 1, 2, "IPv4", "TCP", "TCP", []string{"sll", "ipv4", "tcp"}}},
		{"Linux cooked capture v2", testpackets.SLL2(layers.EthernetTypeIPv4, rawIP), layers.LinkType(276),
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, "", "10.0.0.1", "10.0.0.2", 1, 2, "IPv4", "TCP", "TCP", []string{"sll2", "ipv4", "tcp"}}},
		{"TLS handshake on port 443", ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 443), gopacket.Payload(testpackets.TLSClientHello())), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 40000, 443, "IPv4", "TCP", "TLS", []string{"eth", "ipv4", "tcp", "tls"}}},
		{"DNS query on port 53", ethernet(testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 53), gopacket.Payload(testpackets.DNSQuery(0x1234, "example.com"))), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 40000, 53, "IPv4", "UDP", "DNS", []string{"eth", "ipv4", "udp", "dns"}}},
		{"IPv4 header cut short", cutIP, layers.LinkTypeEthernet,
			// Without a readable IP address the endpoints shown are the MAC addresses.
			want{testpackets.SrcMAC, testpackets.DstMAC, testpackets.SrcMAC, testpackets.DstMAC, "", "", 0, 0, "IPv4", "", "IPv4", []string{"eth", "ipv4"}}},
		{"TCP header cut short", cutTCP, layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 0, 0, "IPv4", "TCP", "TCP", []string{"eth", "ipv4", "tcp"}}},
		{"TCP payload gopacket cannot decode", ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 443), gopacket.Payload([]byte("hello"))), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 40000, 443, "IPv4", "TCP", "TCP", []string{"eth", "ipv4", "tcp"}}},
		{"IPv4 protocol without a decoder", ethernet(testpackets.IPv4(200), gopacket.Payload(make([]byte, 8))), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 0, 0, "IPv4", "", "IPv4", []string{"eth", "ipv4"}}},
		{"Ethernet type without a decoder", testpackets.Build(testpackets.Ethernet(layers.EthernetType(0x88b5)), gopacket.Payload([]byte{1, 2, 3, 4})), layers.LinkTypeEthernet,
			// Without an IP layer the endpoints shown are the MAC addresses.
			want{testpackets.SrcMAC, testpackets.DstMAC, testpackets.SrcMAC, testpackets.DstMAC, "", "", 0, 0, "", "", "Ethernet", []string{"eth"}}},
		{"frame shorter than an Ethernet header", []byte{1, 2, 3}, layers.LinkTypeEthernet,
			want{"", "", "", "", "", "", 0, 0, "", "", "Ethernet", []string{}}},
		{"link type without a decoder", rawIP, layers.LinkType(999),
			want{"", "", "", "", "", "", 0, 0, "", "", "LinkType 999", []string{}}},
		{"empty frame", nil, layers.LinkTypeEthernet,
			want{"", "", "", "", "", "", 0, 0, "", "", "Ethernet", []string{}}},
	}
	for _, c := range cases {
		p := decodeFrame(t, c.data, c.link).Packet
		got := want{p.Src, p.Dst, p.SrcMAC, p.DstMAC, p.SrcIP, p.DstIP, portNumber(p.SrcPort), portNumber(p.DstPort), p.Network, p.Transport, p.Protocol, p.Layers}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
}

func TestPacketCopiesTheFrame(t *testing.T) {
	data := ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!")))
	frame := model.Frame{Seq: 9, Timestamp: captured, CapLen: 40, WireLen: 60}
	p := Packet(data[:40], layers.LinkTypeEthernet, frame).Packet
	if p.Seq != 9 || p.CapLen != 40 || p.WireLen != 60 || p.ID != 0 || p.CaptureID != 0 {
		t.Errorf("frame fields = seq %d, %d of %d bytes, id %d, capture %d", p.Seq, p.CapLen, p.WireLen, p.ID, p.CaptureID)
	}
	if p.Timestamp != model.NewNanoTime(captured) || int64(p.TSNs) != captured.UnixNano() {
		t.Errorf("timestamp = %v, %d; want %v, %d", p.Timestamp, p.TSNs, model.NewNanoTime(captured), captured.UnixNano())
	}
}

func TestPacketIgnoresThePortsOfAHeaderItCouldNotRead(t *testing.T) {
	// gopacket still lists a layer whose header is cut off. It names the protocol, but its fields are all zero.
	cases := []struct {
		name string
		data []byte
	}{
		{"TCP", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), gopacket.Payload(make([]byte, 6)))},
		{"UDP", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), gopacket.Payload(make([]byte, 3)))},
	}
	for _, c := range cases {
		p := decodeFrame(t, c.data, layers.LinkTypeEthernet).Packet
		if p.Transport != c.name || p.Protocol != c.name {
			t.Errorf("%s: transport and protocol = %q, %q; the IP header still names them %s", c.name, p.Transport, p.Protocol, c.name)
		}
		if p.SrcPort != nil || p.DstPort != nil {
			t.Errorf("%s: ports = %d, %d; want none, there was no header to read them from", c.name, portNumber(p.SrcPort), portNumber(p.DstPort))
		}
	}
}

func TestPacketBuildsATree(t *testing.T) {
	data := ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!")))
	frame := model.Frame{Seq: 9, Timestamp: captured, CapLen: 40, WireLen: 60}
	tree := Packet(data[:40], layers.LinkTypeEthernet, frame).Tree
	if tree == nil || tree.Name != "Frame" || len(tree.Children) < 6 {
		t.Fatalf("tree = %+v; want a Frame root with its fields and layer nodes", tree)
	}
	last := tree.Children[len(tree.Children)-1]
	if last.Abbr != "malformed" || last.Offset != 34 {
		t.Errorf("last node = %s@%d; want the malformed node where the capture ends", last.Abbr, last.Offset)
	}
}

func TestLinkTypeName(t *testing.T) {
	for linkType, want := range map[layers.LinkType]string{1: "Ethernet", 101: "Raw", 113: "Linux SLL", 999: "LinkType 999"} {
		if got := LinkTypeName(linkType); got != want {
			t.Errorf("LinkTypeName(%d) = %q, want %q", linkType, got, want)
		}
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/decode/ -run .`

Expected: FAIL，编译错误 `undefined: Result`、`undefined: Packet`。

- [ ] **Step 3: 实现**

`internal/decode/decode.go`（完整文件）：

```go
package decode

import (
	"fmt"
	"net"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/prototree"
)

// unknownLinkType is how gopacket names link types it has no decoder for.
const unknownLinkType = "UnknownLinkType"

// Result is everything the ingest pipeline stores for one packet.
type Result struct {
	Packet model.Packet
	Tree   *model.Node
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

	ls := newPacket(data, linkType, options).Layers()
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
	pkt.Info = pkt.Protocol
	res.Tree = prototree.Build(data, frame, ls)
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
	for _, l := range ls {
		abbr := prototree.Abbr(l.LayerType())
		if prototree.IsData(l.LayerType()) || (len(abbrs) > 0 && abbrs[len(abbrs)-1] == abbr) {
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

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/decode/ -run . -v`

Expected: PASS（5 个测试）。

- [ ] **Step 5: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 6: 提交**

```bash
git add internal/decode
git commit -m "feat: decode packet columns with gopacket"
```

---

### Task 7: TCP、UDP、ARP 与分片的 Info 列

**Files:**
- Create: `internal/decode/info.go`
- Create: `internal/decode/info_test.go`
- Modify: `internal/decode/decode.go`（`Packet` 函数里的一行）

**Interfaces:**
- Consumes: `arpAddr`（任务 6）；测试辅助 `captured`、`ethernet`、`decodeFrame`（任务 6 的测试文件）。
- Produces:
  - `infoOf(ls []gopacket.Layer, fallback string) string`
  - `tcpInfo(t *layers.TCP, payloadLen int) string`、`udpInfo(u *layers.UDP, payloadLen int) string`、`arpInfo(a *layers.ARP) string`、`tcpOptionsSummary(opts []layers.TCPOption) string`
  - `dataLen(ls []gopacket.Layer, i, headerLen int) int`：下标为 `i` 的传输层的载荷字节数，按 IP 头声明的长度算；找不到可用的 IP 头时退回实际捕获的长度
  - 包内其余：`be8`、`be16`、`be32`（按大端读 TCP 选项里的数，数据太短时返回 0）、`arpOperations`（请求和应答之外的操作码名称）
  - 测试文件里的辅助函数，任务 8 的测试也用：`info(t, data, linkType) string`（解码一个包，返回它的 Info）、`tcpSegment(tcp *layers.TCP, payload []byte) []byte`

`dataLen` 找传输层上方最近的 IP 头，用它的长度字段减去 IP 头、IPv6 扩展头和传输层头的长度。抓包设了 snaplen 时载荷只保留了一部分，这样算出来的才是包真正的载荷长度。

- [ ] **Step 1: 写失败的测试**

`internal/decode/info_test.go`（完整文件）：

```go
package decode

import (
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func info(t *testing.T, data []byte, linkType layers.LinkType) string {
	t.Helper()
	return decodeFrame(t, data, linkType).Packet.Info
}

func tcpSegment(tcp *layers.TCP, payload []byte) []byte {
	return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp, gopacket.Payload(payload))
}

func TestTCPInfo(t *testing.T) {
	cases := []struct {
		name    string
		tcp     layers.TCP
		payload int
		want    string
	}{
		{"acknowledgement", layers.TCP{SrcPort: 40001, DstPort: 40000, Seq: 100, Ack: 200, ACK: true, Window: 501}, 0,
			"40001 → 40000 [ACK] Seq=100 Ack=200 Win=501 Len=0"},
		{"data", layers.TCP{SrcPort: 40000, DstPort: 40001, Seq: 1, Ack: 1, PSH: true, ACK: true, Window: 227}, 20,
			"40000 → 40001 [PSH, ACK] Seq=1 Ack=1 Win=227 Len=20"},
		{"no flags", layers.TCP{SrcPort: 1, DstPort: 2, Window: 0}, 0, "1 → 2 [.] Seq=0 Ack=0 Win=0 Len=0"},
		{"reset", layers.TCP{SrcPort: 1, DstPort: 2, RST: true, Window: 0}, 0, "1 → 2 [RST] Seq=0 Ack=0 Win=0 Len=0"},
		{"fin", layers.TCP{SrcPort: 1, DstPort: 2, FIN: true, ACK: true, Window: 9}, 0, "1 → 2 [FIN, ACK] Seq=0 Ack=0 Win=9 Len=0"},
		{"every flag", layers.TCP{SrcPort: 1, DstPort: 2, NS: true, CWR: true, ECE: true, URG: true, ACK: true, PSH: true, RST: true, SYN: true, FIN: true}, 0,
			"1 → 2 [NS, CWR, ECE, URG, SYN, FIN, PSH, ACK, RST] Seq=0 Ack=0 Win=0 Len=0"},
	}
	for _, c := range cases {
		tcp := c.tcp
		if got := info(t, tcpSegment(&tcp, make([]byte, c.payload)), layers.LinkTypeEthernet); got != c.want {
			t.Errorf("%s: info = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestTCPInfoListsTheOptionsOfASYN(t *testing.T) {
	syn := &layers.TCP{SrcPort: 40000, DstPort: 80, SYN: true, Window: 65535, Options: []layers.TCPOption{
		{OptionType: layers.TCPOptionKindMSS, OptionData: []byte{0x05, 0xb4}},
		{OptionType: layers.TCPOptionKindNop},
		{OptionType: layers.TCPOptionKindSACKPermitted},
		{OptionType: layers.TCPOptionKindTimestamps, OptionData: []byte{0, 0, 0, 5, 0, 0, 0, 0}},
		{OptionType: layers.TCPOptionKindNop},
		{OptionType: layers.TCPOptionKindWindowScale, OptionData: []byte{7}},
	}}
	want := "40000 → 80 [SYN] Seq=0 Ack=0 Win=65535 Len=0 MSS=1460 SACK_PERM TSval=5 TSecr=0 WS=7"
	if got := info(t, tcpSegment(syn, nil), layers.LinkTypeEthernet); got != want {
		t.Errorf("info of the SYN = %q, want %q", got, want)
	}

	// Options on a segment that is not a SYN stay out of the Info column.
	ack := *syn
	ack.SYN, ack.ACK = false, true
	if got := info(t, tcpSegment(&ack, nil), layers.LinkTypeEthernet); got != "40000 → 80 [ACK] Seq=0 Ack=0 Win=65535 Len=0" {
		t.Errorf("info of an ACK with options = %q, want it without the options", got)
	}
}

func TestUDPInfo(t *testing.T) {
	payload := make([]byte, 29)
	data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload(payload))
	if got, want := info(t, data, layers.LinkTypeEthernet), "40000 → 40001 Len=29"; got != want {
		t.Errorf("info = %q, want %q", got, want)
	}
}

func TestARPInfo(t *testing.T) {
	reverse, odd := testpackets.ARPRequest(), testpackets.ARPReply()
	reverse.Operation, odd.Operation = 3, 0x1234
	cases := []struct {
		name string
		arp  *layers.ARP
		want string
	}{
		{"request", testpackets.ARPRequest(), "Who has 10.0.0.9? Tell 10.0.0.1"},
		{"reply", testpackets.ARPReply(), "10.0.0.9 is at aa:bb:cc:dd:ee:ff"},
		{"reverse request", reverse, "ARP reverse request"},
		{"unknown operation", odd, "Unknown ARP opcode 0x1234"},
	}
	for _, c := range cases {
		data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), c.arp)
		if got := info(t, data, layers.LinkTypeEthernet); got != c.want {
			t.Errorf("%s: info = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestFragmentInfo(t *testing.T) {
	ip := testpackets.IPv4(layers.IPProtocolUDP)
	ip.Flags, ip.FragOffset, ip.Id = layers.IPv4MoreFragments, 1480, 0x1a2b
	ipv4Fragment := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), ip, gopacket.Payload(make([]byte, 100)))
	if got, want := info(t, ipv4Fragment, layers.LinkTypeEthernet), "Fragmented IP protocol (proto=UDP 17, off=1480, ID=0x1a2b)"; got != want {
		t.Errorf("IPv4 fragment info = %q, want %q", got, want)
	}

	frag := &layers.IPv6Fragment{NextHeader: layers.IPProtocolUDP, FragmentOffset: 185, MoreFragments: true, Identification: 0xdeadbeef}
	ipv6Fragment := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolIPv6Fragment), frag, testpackets.UDP(40000, 40001), gopacket.Payload(make([]byte, 100)))
	if got, want := info(t, ipv6Fragment, layers.LinkTypeEthernet), "Fragmented IPv6 protocol (proto=UDP 17, off=1480, ID=0xdeadbeef)"; got != want {
		t.Errorf("IPv6 fragment info = %q, want %q", got, want)
	}
}

func TestInfoFallsBackToTheProtocol(t *testing.T) {
	data := ethernet(testpackets.IPv4(200), gopacket.Payload(make([]byte, 8)))
	if got := info(t, data, layers.LinkTypeEthernet); got != "IPv4" {
		t.Errorf("info of an IPv4 packet with an unknown protocol = %q, want IPv4", got)
	}
}

func TestInfoIgnoresAFailedDecode(t *testing.T) {
	data := ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 443), gopacket.Payload([]byte("hello")))
	want := "40000 → 443 [.] Seq=0 Ack=0 Win=65535 Len=5"
	if got := info(t, data, layers.LinkTypeEthernet); got != want {
		t.Errorf("info of TCP with an undecodable payload = %q, want the TCP line %q", got, want)
	}
}

func TestInfoCountsThePayloadACaptureCutOff(t *testing.T) {
	// Each capture keeps the start of a packet whose IP header announces the whole 100-byte payload.
	tcp := ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload(make([]byte, 100)))
	udp := ethernet(testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload(make([]byte, 100)))
	udp6 := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload(make([]byte, 100)))
	hopByHop := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolIPv6HopByHop),
		gopacket.Payload(testpackets.HopByHop(layers.IPProtocolTCP, testpackets.Build(testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!"))))))
	cases := []struct {
		name string
		data []byte
		want string
	}{
		{"TCP over IPv4", tcp[:60], "40000 → 40001 [.] Seq=0 Ack=0 Win=65535 Len=100"},
		{"UDP over IPv4", udp[:60], "40000 → 40001 Len=100"},
		{"UDP over IPv6", udp6[:70], "40000 → 40001 Len=100"},
		{"TCP over IPv6 with a hop-by-hop header", hopByHop[:85], "40000 → 40001 [.] Seq=0 Ack=0 Win=65535 Len=6"},
	}
	for _, c := range cases {
		if got := info(t, c.data, layers.LinkTypeEthernet); got != c.want {
			t.Errorf("%s: info = %q, want %q", c.name, got, c.want)
		}
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/decode/ -run . -v`

Expected: 7 个测试 FAIL（Info 还是协议名），`TestInfoFallsBackToTheProtocol` 和任务 6 的 5 个测试 PASS。

- [ ] **Step 3: 实现 Info**

`internal/decode/info.go`（完整文件）：

```go
package decode

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// infoOf builds the Info column: from the last layer back, the first one with a format of its own decides, skipping undecoded bytes.
func infoOf(ls []gopacket.Layer, fallback string) string {
	for i := len(ls) - 1; i >= 0; i-- {
		switch v := ls[i].(type) {
		case *layers.TCP:
			return tcpInfo(v, dataLen(ls, i, int(v.DataOffset)*4))
		case *layers.UDP:
			return udpInfo(v, dataLen(ls, i, 8))
		case *layers.ARP:
			return arpInfo(v)
		case *layers.IPv4:
			if v.Flags&layers.IPv4MoreFragments != 0 || v.FragOffset != 0 {
				return fmt.Sprintf("Fragmented IP protocol (proto=%s %d, off=%d, ID=0x%04x)", v.Protocol, v.Protocol, v.FragOffset, v.Id)
			}
			return fallback
		case *layers.IPv6Fragment:
			// The offset counts 8-octet units; show it in bytes like the IPv4 one.
			return fmt.Sprintf("Fragmented IPv6 protocol (proto=%s %d, off=%d, ID=0x%08x)", v.NextHeader, v.NextHeader, int(v.FragmentOffset)*8, v.Identification)
		}
	}
	return fallback
}

// dataLen is the payload length the transport layer at index i announces through its IP header: a snaplen capture keeps only the start of the payload.
func dataLen(ls []gopacket.Layer, i, headerLen int) int {
	for j := i - 1; j >= 0; j-- {
		var total, head int
		switch v := ls[j].(type) {
		case *layers.IPv4:
			total, head = int(v.Length), int(v.IHL)*4
		case *layers.IPv6:
			// Unlike IPv4, IPv6 counts its payload without the fixed header.
			total, head = int(v.Length)+40, 40
		default:
			continue
		}
		// Extension headers between the IP header and the transport one are not payload.
		for _, between := range ls[j+1 : i] {
			head += len(between.LayerContents())
		}
		if n := total - head - headerLen; total > 0 && n >= 0 {
			return n
		}
		break
	}
	return len(ls[i].LayerPayload())
}

// tcpInfo describes a TCP segment: ports, flags, sequence numbers, window and payload length. A SYN also lists its options.
func tcpInfo(t *layers.TCP, payloadLen int) string {
	var flags []string
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"NS", t.NS}, {"CWR", t.CWR}, {"ECE", t.ECE}, {"URG", t.URG}, {"SYN", t.SYN},
		{"FIN", t.FIN}, {"PSH", t.PSH}, {"ACK", t.ACK}, {"RST", t.RST},
	} {
		if f.set {
			flags = append(flags, f.name)
		}
	}
	mark := strings.Join(flags, ", ")
	if mark == "" {
		mark = "."
	}
	s := fmt.Sprintf("%d → %d [%s] Seq=%d Ack=%d Win=%d Len=%d", uint16(t.SrcPort), uint16(t.DstPort), mark, t.Seq, t.Ack, t.Window, payloadLen)
	if t.SYN {
		s += tcpOptionsSummary(t.Options)
	}
	return s
}

// tcpOptionsSummary lists the options that matter, in order, each introduced by a space.
func tcpOptionsSummary(opts []layers.TCPOption) string {
	var b strings.Builder
	for _, o := range opts {
		switch o.OptionType {
		case layers.TCPOptionKindMSS:
			fmt.Fprintf(&b, " MSS=%d", be16(o.OptionData))
		case layers.TCPOptionKindSACKPermitted:
			b.WriteString(" SACK_PERM")
		case layers.TCPOptionKindWindowScale:
			fmt.Fprintf(&b, " WS=%d", be8(o.OptionData))
		case layers.TCPOptionKindTimestamps:
			if len(o.OptionData) >= 8 {
				fmt.Fprintf(&b, " TSval=%d TSecr=%d", be32(o.OptionData), be32(o.OptionData[4:]))
			}
		}
	}
	return b.String()
}

// udpInfo describes a UDP datagram: ports and payload length.
func udpInfo(u *layers.UDP, payloadLen int) string {
	return fmt.Sprintf("%d → %d Len=%d", uint16(u.SrcPort), uint16(u.DstPort), payloadLen)
}

// arpOperations names the ARP operations other than request and reply, as IANA lists them.
var arpOperations = map[uint16]string{
	3: "reverse request", 4: "reverse reply", 8: "inverse request", 9: "inverse reply",
}

// arpInfo describes an ARP message: who a request asks for, and who answers in a reply.
func arpInfo(a *layers.ARP) string {
	sender, target := arpAddr(a.Protocol, a.SourceProtAddress), arpAddr(a.Protocol, a.DstProtAddress)
	switch a.Operation {
	case 1:
		return fmt.Sprintf("Who has %s? Tell %s", target, sender)
	case 2:
		return fmt.Sprintf("%s is at %s", sender, net.HardwareAddr(a.SourceHwAddress))
	}
	if name, ok := arpOperations[a.Operation]; ok {
		return "ARP " + name
	}
	return fmt.Sprintf("Unknown ARP opcode 0x%04x", a.Operation)
}

// be8, be16 and be32 read big-endian numbers, returning 0 from data that is too short.
func be8(b []byte) uint16 {
	if len(b) == 0 {
		return 0
	}
	return uint16(b[0])
}

func be16(b []byte) uint16 {
	if len(b) < 2 {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func be32(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}
```

- [ ] **Step 4: 接进 `Packet`**

在 `internal/decode/decode.go` 里，把 `Packet` 函数里的这一行：

```go
	pkt.Info = pkt.Protocol
```

换成：

```go
	pkt.Info = infoOf(ls, pkt.Protocol)
```

- [ ] **Step 5: 运行测试，确认通过**

Run: `go test ./internal/decode/ -run . -v`

Expected: PASS（13 个测试，含任务 6 的 5 个）。

- [ ] **Step 6: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 7: 提交**

```bash
git add internal/decode
git commit -m "feat: describe TCP, UDP, ARP and fragments in the Info column"
```

---

### Task 8: ICMP 的 Info、端到端与模糊测试

**Files:**
- Create: `internal/decode/icmp.go`
- Create: `internal/decode/icmp_test.go`
- Create: `internal/decode/e2e_test.go`
- Create: `internal/decode/fuzz_test.go`
- Modify: `internal/decode/info.go`（`infoOf` 函数，新加 `layerAfter`）
- Modify: `internal/decode/info_test.go`（追加一个测试）

**Interfaces:**
- Consumes: `infoOf` 的调用方式（任务 7）；测试辅助 `info`、`ethernet`、`captured`；`pcapfile`（任务 2、3）；`newPacket`（任务 6）。
- Produces:
  - `icmpv4Info(i *layers.ICMPv4, ttl int) string`、`icmpv6Info(i *layers.ICMPv6, body gopacket.Layer, hopLimit int) string`
  - `hopLimit(ip4 *layers.IPv4, ip6 *layers.IPv6) int`：最外层 IPv4 的 TTL，或最外层 IPv6 的跳数限制
  - `layerAfter(ls []gopacket.Layer, i int) gopacket.Layer`：下标 `i` 之后的那一层，没有时为 nil
  - `infoOf` 多认 ICMPv4、ICMPv6 两层，并多一条规则：跳过没有头字节的层
  - `FuzzPacket(data []byte, linkType uint32)`、`BenchmarkPacket`（子基准 `tcp`、`tls`、`arp`）

- [ ] **Step 1: 写失败的测试**

`internal/decode/icmp_test.go`（完整文件）：

```go
package decode

import (
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestICMPv4Info(t *testing.T) {
	cases := []struct {
		name string
		msg  layers.ICMPv4
		want string
	}{
		{"echo request", layers.ICMPv4{TypeCode: 8 << 8, Id: 1, Seq: 256}, "Echo (ping) request id=0x0001 seq=256 (ttl=64)"},
		{"echo reply", layers.ICMPv4{TypeCode: 0, Id: 0xabcd, Seq: 1}, "Echo (ping) reply id=0xabcd seq=1 (ttl=64)"},
		{"port unreachable", layers.ICMPv4{TypeCode: 3<<8 | 3}, "Destination unreachable (Port unreachable)"},
		{"host unreachable", layers.ICMPv4{TypeCode: 3<<8 | 1}, "Destination unreachable (Host unreachable)"},
		{"TTL exceeded", layers.ICMPv4{TypeCode: 11 << 8}, "Time-to-live exceeded (Time to live exceeded in transit)"},
		{"redirect for a host", layers.ICMPv4{TypeCode: 5<<8 | 1}, "Redirect (Redirect for host)"},
		{"timestamp request", layers.ICMPv4{TypeCode: 13 << 8}, "Timestamp request"},
		{"unknown code of a known type", layers.ICMPv4{TypeCode: 3<<8 | 99}, "Destination unreachable (Code: 99)"},
		{"unknown type", layers.ICMPv4{TypeCode: 99<<8 | 7}, "Type 99 (Code: 7)"},
	}
	for _, c := range cases {
		msg := c.msg
		data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolICMPv4), &msg, gopacket.Payload([]byte("payload")))
		if got := info(t, data, layers.LinkTypeEthernet); got != c.want {
			t.Errorf("%s: info = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestICMPv4EchoCarriesTheTTLOfThePacket(t *testing.T) {
	ip := testpackets.IPv4(layers.IPProtocolICMPv4)
	ip.TTL = 1
	data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), ip, &layers.ICMPv4{TypeCode: 8 << 8, Id: 7, Seq: 9}, gopacket.Payload([]byte("x")))
	if got := info(t, data, layers.LinkTypeEthernet); got != "Echo (ping) request id=0x0007 seq=9 (ttl=1)" {
		t.Errorf("info = %q, want the echo line with ttl=1", got)
	}
}

func TestICMPv6Info(t *testing.T) {
	body := make([]byte, 20)
	cases := []struct {
		name    string
		msg     layers.ICMPv6
		payload []byte
		want    string
	}{
		{"echo request", layers.ICMPv6{TypeCode: 128 << 8}, []byte{0, 1, 0, 2, 0xaa}, "Echo (ping) request id=0x0001 seq=2 (hop limit=64)"},
		{"echo reply", layers.ICMPv6{TypeCode: 129 << 8}, []byte{0, 1, 0, 2, 0xaa}, "Echo (ping) reply id=0x0001 seq=2 (hop limit=64)"},
		{"neighbor solicitation", layers.ICMPv6{TypeCode: 135 << 8}, body, "Neighbor Solicitation"},
		{"neighbor advertisement", layers.ICMPv6{TypeCode: 136 << 8}, body, "Neighbor Advertisement"},
		{"router solicitation", layers.ICMPv6{TypeCode: 133 << 8}, make([]byte, 4), "Router Solicitation"},
		{"router advertisement", layers.ICMPv6{TypeCode: 134 << 8}, make([]byte, 16), "Router Advertisement"},
		{"port unreachable", layers.ICMPv6{TypeCode: 1<<8 | 4}, make([]byte, 4), "Destination Unreachable (Port unreachable)"},
		{"hop limit exceeded", layers.ICMPv6{TypeCode: 3 << 8}, nil, "Time Exceeded (Hop limit exceeded in transit)"},
		{"unknown type", layers.ICMPv6{TypeCode: 200<<8 | 5}, nil, "Type 200 (Code: 5)"},
	}
	for _, c := range cases {
		msg := c.msg
		data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6), &msg, gopacket.Payload(c.payload))
		if got := info(t, data, layers.LinkTypeEthernet); got != c.want {
			t.Errorf("%s: info = %q, want %q", c.name, got, c.want)
		}
	}
}
```

`internal/decode/e2e_test.go`（完整文件）：

```go
package decode

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/pcapfile"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestReadAndDecodeACaptureFile(t *testing.T) {
	packets := [][]byte{
		ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!"))),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi!"))),
	}
	path := filepath.Join(t.TempDir(), "capture.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriterNanos(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for i, data := range packets {
		at := time.Date(2026, 7, 29, 11, 58, 42, 123456000, time.UTC).Add(time.Duration(i) * time.Second)
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(data), Length: len(data)}, data); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	r, err := pcapfile.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer r.Close()
	if r.Format() != pcapfile.PCAP || r.LinkType() != layers.LinkTypeEthernet {
		t.Fatalf("format = %q, link type = %d; want pcap and Ethernet", r.Format(), r.LinkType())
	}
	want := []string{
		"1 2026-07-29T11:58:42.123456Z TCP 10.0.0.1 → 10.0.0.2 40000 → 40001 [.] Seq=0 Ack=0 Win=65535 Len=6",
		"2 2026-07-29T11:58:43.123456Z ARP 10.0.0.1 → 10.0.0.9 Who has 10.0.0.9? Tell 10.0.0.1",
		"3 2026-07-29T11:58:44.123456Z UDP 2001:db8::1 → 2001:db8::2 40000 → 40001 Len=3",
	}
	var got []string
	var trees []*model.Node
	for {
		p, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
		res := Packet(p.Data, p.LinkType, p.Frame)
		got = append(got, fmt.Sprintf("%d %s %s %s → %s %s", p.Seq, p.Timestamp.Format(time.RFC3339Nano), res.Packet.Protocol, res.Packet.Src, res.Packet.Dst, res.Packet.Info))
		trees = append(trees, res.Tree)
	}
	if len(got) != len(want) {
		t.Fatalf("read %d packets, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("packet %d:\n got %s\nwant %s", i+1, got[i], want[i])
		}
	}
	if trees[0].Children[4].Abbr != "eth" || trees[0].Children[6].Abbr != "tcp" {
		t.Errorf("tree of the first packet starts with %q then %q; want eth then (ipv4 then) tcp", trees[0].Children[4].Abbr, trees[0].Children[6].Abbr)
	}
	if r.BytesRead() != r.Size() {
		t.Errorf("BytesRead = %d after the last packet, want %d", r.BytesRead(), r.Size())
	}
}

func TestPacketSurvivesAPanickingDecoder(t *testing.T) {
	previous := newPacket
	newPacket = func([]byte, gopacket.Decoder, gopacket.DecodeOptions) gopacket.Packet { panic("decoder bug") }
	t.Cleanup(func() { newPacket = previous })

	data := ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!")))
	res := Packet(data, layers.LinkTypeEthernet, model.Frame{Seq: 3, Timestamp: captured, CapLen: len(data), WireLen: len(data)})
	if res.Packet.Protocol != "Undecoded" || res.Packet.Info != "Undecoded: decoder bug" {
		t.Errorf("columns = %q / %q; want Undecoded / Undecoded: decoder bug", res.Packet.Protocol, res.Packet.Info)
	}
	if res.Packet.Src != "" || res.Packet.SrcPort != nil || len(res.Packet.Layers) != 0 || res.Packet.Seq != 3 {
		t.Errorf("a frame the decoder could not run on still yielded columns: %+v", res.Packet)
	}
	last := res.Tree.Children[len(res.Tree.Children)-1]
	if last.Abbr != "malformed" || last.Show != "Malformed Packet: decoder bug" || last.Length != len(data) {
		t.Errorf("tree ends with %q %q covering %d bytes; want the malformed node covering the frame", last.Abbr, last.Show, last.Length)
	}
}
```

- [ ] **Step 2: 加上“没有头字节的层”的测试**

在 `internal/decode/info_test.go` 末尾追加：

```go
func TestInfoSkipsALayerWhoseDecodeFailed(t *testing.T) {
	data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), gopacket.Payload(make([]byte, 6)))
	if got := info(t, data, layers.LinkTypeEthernet); got != "TCP" {
		t.Errorf("info of a packet with a cut-off TCP header = %q, want just TCP; the half-read header has no trustworthy values", got)
	}
}
```

- [ ] **Step 3: 运行测试，确认失败**

Run: `go test ./internal/decode/ -run . -v`

Expected: `TestICMPv4Info`、`TestICMPv4EchoCarriesTheTTLOfThePacket`、`TestICMPv6Info`、`TestInfoSkipsALayerWhoseDecodeFailed` FAIL，其余 15 个 PASS（端到端的那两个测试走的是任务 7 已经实现的 TCP、UDP、ARP 的 Info）。

- [ ] **Step 4: 实现 ICMP 的 Info**

`internal/decode/icmp.go`（完整文件）：

```go
package decode

import (
	"fmt"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// icmpv4Types names the ICMPv4 types the way Wireshark does. Echoes are described separately.
var icmpv4Types = map[uint8]string{
	3: "Destination unreachable", 4: "Source quench (flow control)", 5: "Redirect", 6: "Alternate host address",
	9: "Router advertisement", 10: "Router solicitation", 11: "Time-to-live exceeded", 12: "Parameter problem",
	13: "Timestamp request", 14: "Timestamp reply", 15: "Information request", 16: "Information reply",
	17: "Address mask request", 18: "Address mask reply",
}

// icmpv4Codes names the codes of the ICMPv4 types that carry one.
var icmpv4Codes = map[uint8]map[uint8]string{
	3: {0: "Network unreachable", 1: "Host unreachable", 2: "Protocol unreachable", 3: "Port unreachable",
		4: "Fragmentation needed", 5: "Source route failed", 6: "Destination network unknown",
		7: "Destination host unknown", 8: "Source host isolated", 9: "Network administratively prohibited",
		10: "Host administratively prohibited", 11: "Network unreachable for TOS", 12: "Host unreachable for TOS",
		13: "Communication administratively filtered", 14: "Host precedence violation", 15: "Precedence cutoff in effect"},
	5:  {0: "Redirect for network", 1: "Redirect for host", 2: "Redirect for TOS and network", 3: "Redirect for TOS and host"},
	11: {0: "Time to live exceeded in transit", 1: "Fragment reassembly time exceeded"},
	12: {0: "Pointer indicates the error", 1: "Required option missing", 2: "Bad length"},
}

// icmpv6Types names the ICMPv6 types the way Wireshark does.
var icmpv6Types = map[uint8]string{
	1: "Destination Unreachable", 2: "Packet Too Big", 3: "Time Exceeded", 4: "Parameter Problem",
	128: "Echo (ping) request", 129: "Echo (ping) reply", 130: "Multicast Listener Query", 131: "Multicast Listener Report",
	132: "Multicast Listener Done", 133: "Router Solicitation", 134: "Router Advertisement", 135: "Neighbor Solicitation",
	136: "Neighbor Advertisement", 137: "Redirect", 138: "Router Renumbering", 139: "Node Information Query",
	140: "Node Information Reply", 141: "Inverse Neighbor Discovery Solicitation",
	142: "Inverse Neighbor Discovery Advertisement", 143: "Multicast Listener Report Message v2",
}

// icmpv6Codes names the codes of the ICMPv6 types that carry one.
var icmpv6Codes = map[uint8]map[uint8]string{
	1: {0: "No route to destination", 1: "Administratively prohibited", 2: "Beyond scope of source address",
		3: "Address unreachable", 4: "Port unreachable", 5: "Source address failed ingress/egress policy",
		6: "Reject route to destination", 7: "Error in Source Routing Header"},
	3: {0: "Hop limit exceeded in transit", 1: "Fragment reassembly time exceeded"},
	4: {0: "Erroneous header field encountered", 1: "Unrecognized Next Header type encountered",
		2: "Unrecognized IPv6 option encountered"},
}

// icmpv4Info describes an ICMPv4 message. An echo also names its id, its sequence and the TTL it arrived with.
func icmpv4Info(i *layers.ICMPv4, ttl int) string {
	typ, code := i.TypeCode.Type(), i.TypeCode.Code()
	if typ == 8 || typ == 0 {
		kind := "request"
		if typ == 0 {
			kind = "reply"
		}
		return fmt.Sprintf("Echo (ping) %s id=0x%04x seq=%d (ttl=%d)", kind, i.Id, i.Seq, ttl)
	}
	return icmpInfo(icmpv4Types, icmpv4Codes, typ, code)
}

// icmpv6Info describes an ICMPv6 message. gopacket decodes the body of an echo into the layer that follows the ICMPv6 header.
func icmpv6Info(i *layers.ICMPv6, body gopacket.Layer, hopLimit int) string {
	typ, code := i.TypeCode.Type(), i.TypeCode.Code()
	if echo, ok := body.(*layers.ICMPv6Echo); ok {
		kind := "reply"
		if typ == 128 {
			kind = "request"
		}
		return fmt.Sprintf("Echo (ping) %s id=0x%04x seq=%d (hop limit=%d)", kind, echo.Identifier, echo.SeqNumber, hopLimit)
	}
	return icmpInfo(icmpv6Types, icmpv6Codes, typ, code)
}

// icmpInfo names a message by type and, when the type has codes and this one is known, by code.
func icmpInfo(types map[uint8]string, codes map[uint8]map[uint8]string, typ, code uint8) string {
	name, known := types[typ]
	if !known {
		return fmt.Sprintf("Type %d (Code: %d)", typ, code)
	}
	if meaning, ok := codes[typ][code]; ok {
		return name + " (" + meaning + ")"
	}
	if code != 0 {
		return fmt.Sprintf("%s (Code: %d)", name, code)
	}
	return name
}

// hopLimit is the TTL of the outermost IPv4 header, or the hop limit of the outermost IPv6 one.
func hopLimit(ip4 *layers.IPv4, ip6 *layers.IPv6) int {
	switch {
	case ip4 != nil:
		return int(ip4.TTL)
	case ip6 != nil:
		return int(ip6.HopLimit)
	}
	return 0
}
```

- [ ] **Step 5: 把 ICMP 和“没有头字节的层”接进 `infoOf`**

在 `internal/decode/info.go` 里，把 `infoOf` 函数（连同它上面的注释）：

```go
// infoOf builds the Info column: from the last layer back, the first one with a format of its own decides, skipping undecoded bytes.
func infoOf(ls []gopacket.Layer, fallback string) string {
	for i := len(ls) - 1; i >= 0; i-- {
		switch v := ls[i].(type) {
		case *layers.TCP:
			return tcpInfo(v, dataLen(ls, i, int(v.DataOffset)*4))
		case *layers.UDP:
			return udpInfo(v, dataLen(ls, i, 8))
		case *layers.ARP:
			return arpInfo(v)
		case *layers.IPv4:
			if v.Flags&layers.IPv4MoreFragments != 0 || v.FragOffset != 0 {
				return fmt.Sprintf("Fragmented IP protocol (proto=%s %d, off=%d, ID=0x%04x)", v.Protocol, v.Protocol, v.FragOffset, v.Id)
			}
			return fallback
		case *layers.IPv6Fragment:
			// The offset counts 8-octet units; show it in bytes like the IPv4 one.
			return fmt.Sprintf("Fragmented IPv6 protocol (proto=%s %d, off=%d, ID=0x%08x)", v.NextHeader, v.NextHeader, int(v.FragmentOffset)*8, v.Identification)
		}
	}
	return fallback
}
```

换成下面两个函数（`layerAfter` 是新加的）：

```go
// infoOf builds the Info column: from the last layer back, the first one with a format of its own decides, skipping undecoded bytes and layers gopacket failed to decode.
func infoOf(ls []gopacket.Layer, fallback string) string {
	var ip4 *layers.IPv4
	var ip6 *layers.IPv6
	for _, l := range ls {
		switch v := l.(type) {
		case *layers.IPv4:
			if ip4 == nil {
				ip4 = v
			}
		case *layers.IPv6:
			if ip6 == nil {
				ip6 = v
			}
		}
	}
	for i := len(ls) - 1; i >= 0; i-- {
		if len(ls[i].LayerContents()) == 0 {
			continue
		}
		switch v := ls[i].(type) {
		case *layers.TCP:
			return tcpInfo(v, dataLen(ls, i, int(v.DataOffset)*4))
		case *layers.UDP:
			return udpInfo(v, dataLen(ls, i, 8))
		case *layers.ARP:
			return arpInfo(v)
		case *layers.ICMPv4:
			return icmpv4Info(v, hopLimit(ip4, ip6))
		case *layers.ICMPv6:
			return icmpv6Info(v, layerAfter(ls, i), hopLimit(ip4, ip6))
		case *layers.IPv4:
			if v.Flags&layers.IPv4MoreFragments != 0 || v.FragOffset != 0 {
				return fmt.Sprintf("Fragmented IP protocol (proto=%s %d, off=%d, ID=0x%04x)", v.Protocol, v.Protocol, v.FragOffset, v.Id)
			}
			return fallback
		case *layers.IPv6Fragment:
			// The offset counts 8-octet units; show it in bytes like the IPv4 one.
			return fmt.Sprintf("Fragmented IPv6 protocol (proto=%s %d, off=%d, ID=0x%08x)", v.NextHeader, v.NextHeader, int(v.FragmentOffset)*8, v.Identification)
		}
	}
	return fallback
}

// layerAfter returns the layer following index i, or nil when i is the last one.
func layerAfter(ls []gopacket.Layer, i int) gopacket.Layer {
	if i+1 >= len(ls) {
		return nil
	}
	return ls[i+1]
}
```

- [ ] **Step 6: 运行测试，确认通过**

Run: `go test ./internal/decode/ -run . -v`

Expected: PASS（19 个测试）。

- [ ] **Step 7: 加上模糊测试和基准**

`internal/decode/fuzz_test.go`（完整文件）：

```go
package decode

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func FuzzPacket(f *testing.F) {
	raw := testpackets.Build(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(1, 2))
	seeds := [][]byte{
		nil,
		raw,
		ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 443), gopacket.Payload(testpackets.TLSClientHello())),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6), &layers.ICMPv6{TypeCode: 128 << 8}, gopacket.Payload([]byte{0, 1, 0, 2})),
	}
	for _, linkType := range []uint32{0, 1, 101, 113, 276, 999} {
		for _, seed := range seeds {
			f.Add(seed, linkType)
		}
	}
	f.Fuzz(func(t *testing.T, data []byte, linkType uint32) {
		// A wire length that differs from the captured one now and then exercises truncated frames.
		frame := model.Frame{Seq: 1, Timestamp: time.Unix(0, int64(len(data))), CapLen: len(data), WireLen: len(data) + len(data)%97}
		res := Packet(data, layers.LinkType(linkType%300), frame)
		if res.Tree == nil {
			t.Fatal("no tree")
		}
		if _, err := json.Marshal(res.Tree); err != nil {
			t.Fatalf("the tree does not serialize: %v", err)
		}
		if _, err := json.Marshal(res.Packet); err != nil {
			t.Fatalf("the columns do not serialize: %v", err)
		}
	})
}

func BenchmarkPacket(b *testing.B) {
	cases := []struct {
		name string
		data []byte
	}{
		{"tcp", ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!")))},
		{"tls", ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 443), gopacket.Payload(testpackets.TLSClientHello()))},
		{"arp", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest())},
	}
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			frame := model.Frame{Seq: 1, Timestamp: captured, CapLen: len(c.data), WireLen: len(c.data)}
			b.ReportAllocs()
			b.SetBytes(int64(len(c.data)))
			for i := 0; i < b.N; i++ {
				Packet(c.data, layers.LinkTypeEthernet, frame)
			}
		})
	}
}
```

Run: `go test ./internal/decode/ -run . -v`

Expected: PASS，19 个测试加上 `FuzzPacket`（种子输入的运行）。

- [ ] **Step 8: 跑 30 秒模糊测试**

Run: `go test ./internal/decode/ -run '^$' -fuzz FuzzPacket -fuzztime 30s`

Expected: 最后一行是 `PASS`。如果出现 `FAIL` 或 `fuzzing process hung`，说明解码对某种输入会 panic 或挂起：停下来，把失败的输入和堆栈（Go 会写进 `testdata/fuzz/`）附在报告里，不要自行修改解码代码。

- [ ] **Step 9: 跑基准并记下结果**

Run: `go test ./internal/decode/ -run '^$' -bench . -benchtime 2000x`

Expected: 三行结果都正常结束。把 ns/op 记在任务报告里，参考值：tcp 约 16000、tls 约 30000、arp 约 10000。没有硬性门槛，和参考值差一个数量级时先查运行环境。

- [ ] **Step 10: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 11: 提交**

```bash
git add internal/decode
git commit -m "feat: describe ICMP in the Info column and fuzz the decoder"
```

---

## 收尾验证

全部任务完成后执行：

```bash
go mod tidy && gofmt -l . && go vet ./... && go test ./...
```

Expected: `gofmt` 和 `go vet` 无输出，`go test ./...` 每个包都是 `ok`。

---

## 执行后修订（2026-12-15）

计划于 2026-12-15 按 Subagent-driven 执行完毕：8 个任务、整分支终审和随后的修复，最终 128 个测试，外加 `FuzzPacket` 的种子运行。下面是执行结果与计划文字不一致的地方，以这里为准；各任务里的代码块保持计划原文。

### 代码与计划不同的地方

1. **截断提示节点没有字段标识符**（任务 5）。spec 7.1 写的是“一个不对应字段的子节点”，计划里的代码设了 `field: "frame.truncated"`。已按 spec 去掉，消费者按名称 `Packet is truncated` 识别它。测试辅助函数 `outline` 改为跳过所有没有协议缩写的节点，`TestBuildTruncatedFrame` 按名称查找提示节点。
2. **pcapng 的链路类型在读完第一个包之前就能取到**（终审）。gopacket 只在读包时登记接口，计划里的 `Reader.LinkType()` 在那之前返回 0。现在 `open()` 直接读文件里的第一个接口描述块（字节序取自节头块里的字节序魔数）并存入 `Reader`；没有接口描述块的文件仍退回 `Interface(0)`。接口描述块不紧跟节头块的少见布局，要到读完第一个包才准。
3. **协议节点的字节范围**（终审）。802.11 管理帧的信息元素是位于管理层自己内容里的兄弟层，按累计偏移会把它们放到帧外。`Build` 现在在载荷放不进层头后面、又装得进层头里面时，把后面的层放到载荷在层内的位置；每个节点都限制在帧内；遇到 `DecodeFailure` 就结束。`FuzzPacket` 断言每个节点的范围都在帧内，种子链路类型加了 radiotap（127）和 802.11（105）；`testpackets.Beacon()` 构造信标帧。
4. **`layers` 列保留 QinQ 的两层标签**（终审）。`layerAbbrs` 只合并一条 ICMPv6 消息的两层。
5. **`frame.len`、`frame.cap_len` 的 `value` 是原始数字**（终审，spec 7.1），如 `"60"`；`show` 是 `Frame Length: 60`。
6. **`Read` 出错之后读取器耗尽**（终审）。`Reader` 记住第一个 `io.EOF` 以外的错误，之后的 `Read` 一律返回 `io.EOF`。文件中途损坏时 gopacket 会跳到下一个块，pcap 格式还会错位，继续读会拿到不属于文件的包。新增 `TestOpenStopsAfterADamagedPacket`。
7. 其他：`value()` 最后的兜底也经过 `printable`；新增 `TestOpenReadsBigEndianPcapng`（手写的大端文件，`pcapgo` 的 writer 只会写小端）。

### 计划文字不准确的地方

- 任务 1 步骤 5：这里的 `go mod tidy` 只加入 gopacket 自己的条目；`golang.org/x/net` 等间接依赖到任务 2 用到 `pcapgo` 时才写入（go.mod 里多了 `golang.org/x/net v0.55.0` 这个间接依赖，`golang.org/x/text` 升到 v0.37.0）。
- 任务 2 步骤 2：失败的原因是 go.sum 里缺少 `pcapgo` 依赖的条目（`[setup failed]`），不是 `no non-test Go files`。
- 测试数：最终是 128 个测试，再加 `FuzzPacket` 的种子运行。

### 与 spec 相关、需要知道的

- `src_mac` 也取自 Linux SLL/SLL2 抓包的源地址（spec 第 5 节只写了 Ethernet）。
- spec 6.5 里 ICMP 的 `seq={seq}/256` 和“ICMPv6 只显示类型名”的写法没有改，实现以本计划“与 spec 的出入”一节为准（ARP 应答的写法已在 spec 里修正）。
- VXLAN/Geneve 封装的包，端口列是外层 UDP，Info 是内层传输层，同一行会出现两对端口；是否统一留给“解析引擎（二）”。

### 留给入库管线

- `pcapfile.Reader.Read` 返回的 `Data` 只在下一次 `Read` 之前有效；`decode.Result` 不保留它，入库时只需要为 `packet_details.raw` 拷贝这一份。
- 读到 `io.EOF` 以外的错误就停止；之后的 `Read` 只会返回 `io.EOF`，管线不要重试。
- `BytesRead()` 领先真实位置最多 4 KiB（gopacket 的读取器带缓冲），小于约 4 KiB 的文件在第一批写入前进度就是 100%。
- `LinkTypeName(0)` 是 `"Null"`，与“没有设置”无法区分；`Reader.LinkType()` 现在打开文件后立即可用。
- `decode.Packet` 不返回错误、不 panic；spec 6.3 要求的循环级 `recover` 是给管线自己的代码用的。
- gopacket 的 radiotap 解码器在驱动设置 datapad 标志时，会在 `NoCopy` 模式下原地挪动传入缓冲里的字节。这类抓包少见，但没有验证过：写管线时对 radiotap 抓包（链路类型 127）核对存下的原始字节与文件是否一致。
- 解码耗时参考值（单线程）：TCP 约 16 微秒/包，TLS 约 30 微秒/包，ARP 约 10 微秒/包。

### 留给解析引擎（二）

- 802.11 不在专用解码器的清单里，一直走通用树，`Build` 里的范围计算要保留。
- 一条 ICMPv6 消息在树里是两个 `abbr` 都是 `icmpv6` 的节点，前端按 `abbr` 索引时要允许重复。
- TCP、UDP 的 Info 载荷长度来自 `dataLen`（IP 头声明的长度），改写时保留。
- 通用树里的噪音（`eth.length` 恒为 0、`cipher_suits` 的拼写等）会随专用解码器消失。

### 搁置的次要问题（评审裁定可以等）

- `firstInterface` 只认紧跟节头块的接口描述块；带 FCS 且信息元素不超过 4 字节的管理帧，元素节点的偏移不对但在帧内；链路类型 0 与“未读取”共用一个值。
- `structFields`/`fieldNode` 没有环检测。gopacket v1.8.1 没有自引用的层结构体，但栈溢出是 `recover` 接不住的，升级 gopacket 时要复查。
- `words()` 把 `TCPv4` 拆成 "TC Pv4"；浮点字段一律按 float64 格式化；字段全空的嵌套结构体留下一个空分组节点。
- 测试里的小问题：`TestOpenStopsAfterADamagedPacket` 损坏的是每个文件的第一个记录而不是中间的记录（锁存与位置无关）；`TestOpenReadsBigEndianPcap` 失败时的提示会取 `got[0]`，测试失败时 panic 而不是报告；`TestOpenReportsDamagedFiles` 在循环里 `defer r.Close()`；`TestBuildTCPPacket` 里 `found == nil` 的判断永远不会触发；`icmpv6Info` 的默认 `kind` 不可达；没有测试覆盖回显体不足 4 字节的 ICMPv6。
