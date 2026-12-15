# 解析引擎（二）Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 为链路层到 ICMP 的核心协议写专用树解码器：字段名和取值展示以 Wireshark 为准，每个字段带真实的字节范围；并给每个协议节点填上摘要。

**Architecture:** `internal/prototree` 新增一个构造器（builder）：解码器在协议头的字节上按相对位置读字段，构造器把位置换算成整个包的偏移并生成节点。每个协议一个解码器文件，在自己的 `init()` 里按 gopacket 的层类型登记到一张表；`Build` 对登记过的层调用解码器，其余层照旧用通用字段。头读不全或内容不合法时，已解析的部分照常输出，节点下加一个 `[Malformed]` 子节点说明原因，不返回错误。`Build` 多了一个摘要回调，`internal/decode` 用它把 Info 文本填到协议节点的 `show` 上。每个解码器配一个 golden 文件（每个节点一行 JSON），固定整棵子树。

**Tech Stack:** Go 1.27.5、已有的 `github.com/gopacket/gopacket` v1.8.1、标准库。不新增依赖。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md`，主要是第 7 节的 7.1（节点结构）和 7.2（专用树解码器），以及 6.5（协议节点摘要复用 Info）、12（不可信输入）、13（测试）、14（性能）。

**验证记录:** 计划写完后，把这份文档里的代码块和 golden 文件原样抽出来，在仓库之外的临时副本上按任务重放了一遍：每个任务结束时都能编译，`gofmt` 和 `go vet` 无输出，测试全部通过；每个“确认失败”的步骤里，失败的方式和写的一致。测试数（`go test -v` 输出里 `--- PASS` 的行数）依次为 130、132、134、137、141、142、144、145、146、147，也就是原有的 128 个加上本计划的 19 个。解码器的字段和显示文本逐项对照过 Wireshark 的源码（2026-12 从 GitHub 取的 master 分支）。模糊测试对最终的代码跑了 240 秒（解码器 180 秒约 317 万次、整包解码 60 秒约 130 万次），没有发现问题。照着计划执行时如果遇到编译错误或测试失败，说明执行偏离了计划。

## Spec 覆盖

| Spec 条目 | 本计划 | 下一份计划（应用层协议） |
|---|---|---|
| 7.1 协议节点的 `show`、分组节点 | 任务 2、9 | DNS、HTTP、TLS 的分组节点 |
| 7.2 Ethernet（含 802.1Q / 802.1ad） | 任务 2 | |
| 7.2 Linux SLL、Linux SLL2、BSD 回环、ARP | 任务 4 | |
| 7.2 IPv4（含选项）、IPv6 固定头与四个扩展头 | 任务 3、5 | |
| 7.2 TCP（含选项）、UDP | 任务 6、7 | |
| 7.2 ICMP、ICMPv6 | 任务 7、8 | |
| 7.2 解码器出错时的 `[Malformed]` 子节点 | 任务 1、2、5、6、7、8 | |
| 7.2 DNS、HTTP、TLS | | 全部 |
| 7.3 通用回退树（没有解码器的层） | 任务 2（保留并加测试） | 被专用解码器替换的层 |
| 12 不可信输入：不 panic、字节范围不越界 | 任务 1、10 | |
| 13 专用树解码器的测试 | 任务 1–10 | DNS、HTTP、TLS |

## 取舍与出入

下面是本计划相对 spec 字面和 Wireshark 的取舍。spec 只说“字段名、取值展示以 Wireshark 为准”，这些是 Wireshark 没有明说、或我们的做法与之不同的地方。请评审时一并确认；执行者和评审者不需要再就它们提问，但发现实现与这里的描述不符时要指出来。

1. **只输出 Wireshark 默认可见的字段**。Wireshark 生成的字段不输出：校验和状态、相对序号、按窗口扩大因子算出的窗口、TCP 段长度、下一个序号、流编号、重传和重复 ACK 的分析子项。它们有的需要整条流的状态，有的只是标注。
2. **不校验校验和**。IPv4 头、UDP、TCP、ICMP 的校验和只显示抓到的值，不带 Wireshark 的 `[correct]` / `[incorrect]` / `[validation disabled]`。入库是批量路径（spec 14），校验和对首期的分析结果不是必需。
3. **TCP 的序号和确认号是绝对值**。Wireshark 默认显示相对值，需要流的状态。这里 `tcp.seq`、`tcp.ack` 就是绝对值，另外给出 Wireshark 里隐藏的原始字段 `tcp.seq_raw`、`tcp.ack_raw`，两两相同。保留四个标识符是为了和 Wireshark 的过滤名对齐。
4. **位域的子字段不带掩码后缀**。Wireshark 在这类字段后面加掩码，如 `Differentiated Services Codepoint: Default (0x00:63)`；这里只给名称和数值，`Default (0)`。
5. **分片偏移**。`value` 是头里的 8 字节块数（Wireshark 的字段值和 gopacket 的字段都是这个数），`show` 是字节数：`Fragment Offset: 1480`；IPv6 两者都给：`Offset: 185 (1480 bytes)`。
6. **头长度的 `value` 是字节数**，如 `ip.hdr_len` 的 `20`，和 Wireshark 的字段值一致；`show` 是 `20 bytes (5)`。
7. **名称表只收录常见条目，未知的值显示 `Unknown (数值)`**。Wireshark 的 EtherType、IP 协议号等表各有几千项，这里每种只收常见的几十项；表里没有的值照样显示数值，例如 `Type: Unknown (0x88b5)`、`Protocol: Unknown (200)`。
8. **802.1ad 的两层标签是两个 `802.1Q Virtual LAN` 节点**，缩写都是 `vlan`。gopacket 把外层和内层都解成 `Dot1Q` 层，树里不区分。
9. **IPv4 的协议节点缩写是 `ipv4`，字段标识符按 Wireshark 用 `ip.` 前缀**，如 `ip.src`。
10. **IPv4 的标志位只列出置位的**，`Flags: 0x02, Don't fragment`，和 Wireshark 一致。其他布尔字段都列出，文字按 Wireshark 各字段的写法：`Set` / `Not set`、`Yes` / `No`、`Eligible` / `Ineligible`。
11. **ICMP 节点覆盖头、消息体和数据**。Echo 等消息的数据是字段 `icmp.data` / `icmpv6.data`（显示字节数），不单独生成 `Data` 节点。错误消息里内嵌的原 IP 包是一个分组节点（`Embedded IPv4 packet` / `Embedded IPv6 packet`），只解出 IP 头本身，内嵌的传输层头不解。
12. **ICMPv6 的 `Code` 字段带代码名**，如 `Code: 4 (Port unreachable)`。Wireshark 这个字段只显示数字，名称放在协议行上；这里和 ICMPv4 保持一致。我们的协议节点摘要（第 15 条）本来也带名称。
13. **有些内容只给出字节，不解析**：TCP 里已登记但没有专用解析的选项（Echo、MD5、MPTCP 等）给 Kind、Length 和 Payload；IPv4 选项除 Router Alert 外给类型、长度和数据；ICMP 的 RFC 4884 扩展结构和 Mobile-IP 扩展；ICMPv6 里 MLD、RPL 等类型的载荷和没有解析的 ND 选项；SRH 的 TLV；Redirected Header 选项里内嵌的包（只解 IPv6 头）；Echo 数据里的时间戳不拆出来。这些在抓包里少见，需要时后续补。
14. **gopacket 自己拒绝的输入到不了解码器**。例如 Hop-by-Hop 头里放不下或读不通的选项、ND 报文里长度不对的选项、IPv4 总长度小于头长度。这时树里是 `Malformed Packet`（spec 7.4），或者只剩 4 字节的 ICMPv6 头加一个 `[Malformed]`。spec 7.2 说的“解码器遇到数据不足”指 gopacket 把层交给了我们的情况，两者在树里都有说明。
15. **协议节点的摘要**：Ethernet、IPv4、IPv6 是 `Src: …, Dst: …`；VLAN 是 `PRI: 3, DEI: 1, ID: 100`；ARP、TCP、UDP、ICMP、ICMPv6 和两种分片用 spec 6.5 的 Info 文本；其余层（扩展头、TLS、DNS、NTP 等）暂时为空，留给各自的专用解码器。gopacket 没能读出头的层摘要为空。
16. **修正上一份计划的一个缺陷**：IPv4 分片的 Info 里 `off=` 原来是头里的块数（`off=185`），现在和 IPv6 分片、协议树一致，是字节数（`off=1480`）。spec 6.5 本来就写的是字节数。

## 交给下一份计划的事项

- DNS、HTTP、TLS 的专用树解码器和 Info；HTTP 与 mDNS 的识别；协议列的归一化（spec 6.4）；跨 TCP 段的 TLS 记录。这三个解码器登记进同一张表，节点摘要通过 `Build` 的 `describe` 回调提供，接法见任务 9。
- 内嵌在 ICMP 错误消息里的原 IP 包，目前只解出 IP 头；要解出内嵌的传输层头时改 `icmpEmbeddedIP`、`icmpv6EmbeddedPacket`。
- 校验和校验、TCP 相对序号、重传分析，都需要流的状态或额外的计算，首期不做（上面第 1、2、3 条）。
- 性能参考值见任务 10：专用解码器比通用字段快，TCP 包约 10 微秒/包（上一份计划约 14 微秒），TLS 包约 23 微秒/包（约 27 微秒），ARP 包约 5 微秒/包（约 9 微秒）。TCP 包的内存分配从 301 次降到 180 次。

## Global Constraints

- 模块路径 `github.com/sre-zone/acapa`，Go 1.27.5。不新增依赖，go.mod 和 go.sum 不变。
- 每个新的 `.go` 文件以 `cmd/root.go` 顶部的 MIT 许可头开头：原样复制它的第 1–21 行，后面跟一个空行。本计划的代码块从 `package` 行开始，省略了许可头。
- 整文件替换的文件（任务 2 的 `tree.go`、`tree_test.go`）保留文件顶部的许可头，从 `package` 行起换成计划里的内容。
- 代码通过 `gofmt -l .`（无输出）和 `go vet ./...`。
- 字段节点：`field` 是 Wireshark 的过滤名，`name` 是 Wireshark 的标题，`show` 是 `标题: 显示值`，`value` 是 Wireshark 该字段的取值，写成字符串（十进制，或 Wireshark 用十六进制显示的 `0x` 形式）。布尔字段的 `value` 是 `1` 或 `0`。
- 名称表字段：已知的值显示 `名称 (数值)`，未知的显示 `Unknown (数值)`。字节串字段用冒号分隔的十六进制，如 `00:1a:2b:3c`。
- 每个节点的 `[offset, offset+length)` 落在该协议头之内（任务 10 的模糊测试断言这一点）。解码器不 panic、不返回错误；头读不全时输出已解析的字段，并在协议节点下加一个 `[Malformed]` 子节点，`show` 是 `[Malformed: 原因]`，范围从读不到的位置到头的末尾。
- 没有解码器的层继续用上一份计划的通用字段（spec 7.3），通用字段的 `offset` 和 `length` 仍为 0。
- ICMP 的消息体和数据并入 ICMP 节点，它的字节范围覆盖三者之和（见“取舍与出入”第 11 条）。
- 协议节点的摘要复用 `internal/decode` 里已有的 Info 函数，不另写一套格式；Info 列本身的格式（spec 6.5）不变。
- 测试用真实的 gopacket 和 `internal/testpackets`，不 mock。测试里的 TCP/UDP 端口用 40000、40001 这类中性端口。
- golden 文件是预期的输出，以计划里的为准：实现与 golden 不一致时改实现，不用 `-update` 重写 golden。只有测试数据本身写错了才改用例和 golden，并在报告里说明。
- 提交信息用英文：`feat:`、`fix:`、`test:`。每次只 `git add` 任务里列出的文件。
- 默认不写代码注释；只在原因不明显时写一行。

## Review Focus

以下是 spec 隐含、但主流程测试不会自然覆盖、最容易伤到使用者的输入或情形。每一条都在对应任务里补了测试。

1. **抓包设了 snaplen，帧在一个协议头中间就断了**（路由器、防火墙上的抓包大多如此）。预期：断点之前的字段照常输出，每个节点的范围都在捕获到的字节之内，节点下有 `[Malformed]` 说明从哪里读不到；不 panic。测试在任务 1 的 `TestMalformedPartOfAHeader`，任务 6 golden 的 `Frame cut inside the options (truncated)`，任务 7、8 golden 的 `Cut embedded IP header` 和 `Destination unreachable with a truncated embedded packet`，任务 10 的 `FuzzDecoders`。
2. **头里的长度字段互相矛盾**：TCP 选项的长度超过数据偏移，UDP 长度小于 8，IPv6 选项放不进它的头，以太网类型字段的值既不是长度也不是类型。预期：不 panic，出错位置之后的字段不再输出，`[Malformed]` 或 Wireshark 的 bogus 标注照常给出。测试在任务 2 golden 的 `neither a length nor a type`，任务 5 的 `TestIPv6OptionsRejectAnOptionThatDoesNotFit` 和 golden 的 `destination option that runs past the header`，任务 6 golden 的 `Option length past the data offset`，任务 7 golden 的 `Bogus length`。
3. **少见但真实的输入**：802.1ad 双层标签、带选项的 IPv4 头、IPv6 扩展头链、TCP 的 EOL 填充、ICMP 的 RFC 4884 长度、ICMPv6 的邻居发现选项。预期：字段齐全，标题和取值与 Wireshark 一致。测试是各任务的 golden 文件。
4. **ICMP 错误消息里内嵌的原 IP 头**。预期：单独的分组节点，字段的偏移指向它在包里的真实位置；原 IP 头被截断时 `[Malformed]` 落在 ICMP 节点下。测试在任务 7、8 的 golden 文件。
5. **gopacket 自己拒绝的输入**（坏的 Hop-by-Hop 选项、长度不对的 ND 选项）。预期：树里是 `Malformed Packet` 或 4 字节 ICMPv6 头加 `[Malformed]`，摘要为空。测试在任务 2 的 `TestBuildLayersGopacketCannotDecode`，任务 8 golden 的 `Neighbor solicitation with an option whose length runs past the message`，任务 9 的 `TCP header that could not be read`，任务 10 的 `FuzzPacket`。

## gopacket v1.8.1 的已知行为

代码依赖下面这些事实，都是对着这个版本读源码和跑探针确认的。实施时不要凭印象改：

- **各层头的长度**：Ethernet 14 字节，`Dot1Q` 4，`LinuxSLL` 16，`LinuxSLL2` 20，`Loopback` 4，`ARP` 28，UDP 8，IPv6 40。IPv4 头是 IHL×4，TCP 头是数据偏移×4，Hop-by-Hop、Routing、Destination Options 头是（长度 + 1）×8，Fragment 头 8。
- **ICMPv4 的层只有 8 字节**（类型、代码、校验和、标识和序号或未用字段），数据是紧跟其后的 `Payload` 层。**ICMPv6 是 4 字节的头层加一个消息体层**（`ICMPv6Echo` 等），没有消息体层的类型后面是 `Payload` 层。任务 2 的 `withHeader` 把这些层并进同一个节点。
- **gopacket 列出但没能解码的层**内容为空，后面紧跟 `DecodeFailure`。这样的层不到解码器（`layerNode` 在长度为 0 时直接返回）。
- **gopacket 整体拒绝的输入**：Hop-by-Hop 头里有放不下或读不通的选项、截断的扩展头、ND 报文里长度不对的选项、IPv4 头长度小于 20 字节或总长度小于头长度。它们的层不会交给解码器。Destination Options 头的选项坏了是个例外：层还在，后面跟 `DecodeFailure`，所以解码器要自己处理这种情况（任务 5）。
- **Routing 头**不管类型是什么都能解码；gopacket 不解 SRH 的 TLV。
- **IPv4 的选项**：解码器不读 `IPv4.Options`，直接从头字节里解析，这样 NOP、EOL 和填充的显示与 Wireshark 一致。gopacket 在某个选项放不下时让整个层解码失败。
- **IPv4 头不完整时**（IHL×4 超过保留下来的字节）gopacket 拒绝这一层；所以解码器里“头长度小于 5 字”的分支只在任务 10 的模糊测试里走到。
- **TCP 没有保留位的字段**：`NS` 对应 AE 位，三个保留位只能从字节里读。
- **`LinuxSLL`、`LinuxSLL2` 不能序列化**，测试用 `testpackets.SLL`、`SLL2` 手写字节；它们的协议字段在头里的位置不同（SLL 在 14，SLL2 在 0）。
- **回环头的家族号**是主机字节序。gopacket 在头两个字节为 0 时按大端读，否则按小端读；家族号大于 255 的被拒绝。
- **序列化 ICMPv6 选项**时 gopacket 把每个选项往前插，所以选项在网上的顺序和 `Options` 切片相反。
- **没有 HTTP 层，不认 mDNS**（端口 5353 是普通载荷）；端口决定应用层（443 是 TLS，53 是 DNS）。

## 文件结构

| 文件 | 职责 |
|---|---|
| `internal/prototree/builder.go` | 构造器：在协议头的字节上读数、生成带偏移的节点、记录读不全的原因；文本辅助函数 |
| `internal/prototree/decoders.go` | 解码器表：层类型到解码器 |
| `internal/prototree/tree.go` | 组装协议树：对登记过的层调用解码器，其余层用通用字段；ICMP 的层合并；摘要回调 |
| `internal/prototree/golden_test.go` | golden 测试的辅助函数：渲染节点、比较或更新 golden 文件 |
| `internal/prototree/ethernet.go` | Ethernet II / IEEE 802.3 和 802.1Q、802.1ad 标签 |
| `internal/prototree/ip4.go`、`ip6.go` | IPv4（含选项）和 IPv6 固定头；`ipv4Fields`、`ipv6Fields` 也用于内嵌的 IP 头 |
| `internal/prototree/sll.go`、`arp.go` | Linux SLL、SLL2、BSD 回环和 ARP |
| `internal/prototree/ip6ext.go` | Hop-by-Hop、Destination Options、Routing、Fragment 扩展头 |
| `internal/prototree/tcp.go`、`udp.go` | TCP（含选项）和 UDP |
| `internal/prototree/icmp.go`、`icmp6.go` | ICMPv4 和 ICMPv6 的固定头、各类消息的字段、邻居发现选项 |
| `internal/prototree/*_test.go`、`testdata/*.json` | 每个解码器的 golden 测试和 golden 文件 |
| `internal/prototree/fuzz_test.go` | 对解码器表的模糊测试 |
| `internal/decode/summary.go` | 各层协议节点摘要的选择规则 |
| `internal/decode/info.go` | Info 函数；本计划把分片和“最外层 IP 头”的判断抽成函数给摘要用 |

本计划修改的已有文件：`internal/prototree/tree.go`、`tree_test.go`（任务 2）、`internal/decode/decode.go`（任务 2、9）、`info.go`、`info_test.go`（任务 9）。其余都是新增。

---

### Task 1: 协议头的字段构造器

**Files:**
- Create: `internal/prototree/builder.go`
- Create: `internal/prototree/builder_test.go`

**Interfaces:**
- Consumes: `model.Node`（第一份计划）；测试辅助函数 `marshal`（`fields_test.go`）。
- Produces（后面每个解码器都用它生成节点）:
  - `type builder`：绑定一个协议节点和它的头字节。位置都相对这个头；`field`、`group`、`add` 把位置换算成整个包的偏移。
  - `newBuilder(node *model.Node, data []byte, offset int, contents []byte) *builder`：为 `data` 里从 `offset` 开始、字节是 `contents` 的头创建构造器，并填好节点的 `Offset` 和 `Length`（都不超出 `data`）。
  - 读取：`u8`、`u16`、`u32(at int)`、`bytes(at, n int) []byte`、`has(at, n int) bool`。读出头之外时记下原因（第一次的原因保留），返回 0 或 nil，不 panic。
  - 生成：`field(parent *model.Node, at, size int, name, id, value, show string) *model.Node`、`group(parent *model.Node, at, size int, name, show string) *model.Node`、`add(parent, n *model.Node, at, size int) *model.Node`。`field` 的 `show` 是标题后面的文本，节点里存 `name + ": " + show`；声明范围比头多出来的字段被截到头的末尾。
  - `inside(parent *model.Node, at, size int, title string) *builder`：给嵌在这个头里的头（ICMP 错误消息里的原 IP 头）开一个子构造器，它里面的问题算作外层头的问题。
  - `fail(at int, format string, args ...any)`、`ok() bool`、`finish() *model.Node`：`finish` 在头读不全时给协议节点加一个 `[Malformed]` 子节点，`show` 是 `[Malformed: 原因]`，范围从读不到的位置到头的末尾。
  - 文本辅助：`dec(v)`（十进制）、`hexOf(v, digits)`（`0x` 加零填充的十六进制）、`colonHex([]byte)`、`bit(bool)`（`1` 或 `0`）、`setOrNot(bool)`、`yesNo(bool)`、`named(names, v, value)`（名称表：`名称 (值)`，未知的值 `Unknown (值)`）。

- [ ] **Step 1: 写失败的测试**

`internal/prototree/builder_test.go`（完整文件）：

```go
package prototree

import (
	"testing"

	"github.com/sre-zone/acapa/internal/model"
)

func TestMalformedPartOfAHeader(t *testing.T) {
	frame := make([]byte, 23)
	copy(frame[20:], []byte{1, 2, 3})
	node := &model.Node{Name: "Example", Abbr: "example"}
	b := newBuilder(node, frame, 20, frame[20:])
	b.field(node, 0, 1, "Kind", "example.kind", "1", "1")
	// Reading past the header, a second time with another length: the first problem is the one kept.
	b.bytes(1, 4)
	b.u16(2)
	// A field that claims more bytes than the header holds is cut back to what is there.
	b.field(node, 2, 5, "Value", "example.value", "3", "3")
	want := `{"name":"Example","abbr":"example","offset":20,"length":3,"children":[` +
		`{"name":"Kind","show":"Kind: 1","field":"example.kind","value":"1","offset":20,"length":1},` +
		`{"name":"Value","show":"Value: 3","field":"example.value","value":"3","offset":22,"length":1},` +
		`{"name":"[Malformed]","show":"[Malformed: 4 byte(s) at 1 lie beyond the 3-byte header]","offset":21,"length":2}]}`
	if got := marshal(t, b.finish()); got != want {
		t.Errorf("tree of the malformed header\n got %s\nwant %s", got, want)
	}
}

func TestAHeaderCarriedInsideAnother(t *testing.T) {
	frame := make([]byte, 15)
	copy(frame[10:], []byte{0, 0, 1, 2, 3})
	outer := &model.Node{Name: "Outer", Abbr: "outer"}
	b := newBuilder(outer, frame, 10, frame[10:])
	inner := b.inside(outer, 2, 8, "Inner")
	inner.has(0, 8)
	want := `{"name":"Outer","abbr":"outer","offset":10,"length":5,"children":[` +
		`{"name":"Inner","offset":12,"length":3},` +
		`{"name":"[Malformed]","show":"[Malformed: 8 byte(s) at 0 lie beyond the 3-byte header]","offset":12,"length":3}]}`
	if got := marshal(t, b.finish()); got != want {
		t.Errorf("tree of the outer header\n got %s\nwant %s", got, want)
	}
	if b.ok() || inner.ok() {
		t.Error("a problem inside the inner header has to count for the outer one too")
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/prototree/ -run .`

Expected: FAIL，编译错误 `undefined: newBuilder`。

- [ ] **Step 3: 实现构造器**

`internal/prototree/builder.go`（完整文件）：

```go
package prototree

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
)

type unsigned interface {
	~uint8 | ~uint16 | ~uint32 | ~uint64
}

type integer interface {
	~int | ~uint | unsigned
}

// builder fills the node of one protocol header that has a decoder of its own. Positions are relative to that header
// and become offsets in the whole packet, so the hex view can highlight every field.
type builder struct {
	node *model.Node
	buf  []byte
	base int
	root *builder
	at   int
	why  string
}

// newBuilder starts a builder for the header of node: contents are its bytes and they start at offset of the packet.
func newBuilder(node *model.Node, data []byte, offset int, contents []byte) *builder {
	node.Offset = min(offset, len(data))
	node.Length = min(len(contents), len(data)-node.Offset)
	b := &builder{node: node, buf: contents, base: node.Offset}
	b.root = b
	return b
}

// u8, u16 and u32 read a big-endian integer at at. Past the end of the header they mark it malformed and return 0.
func (b *builder) u8(at int) uint8 {
	if !b.has(at, 1) {
		return 0
	}
	return b.buf[at]
}

func (b *builder) u16(at int) uint16 {
	if !b.has(at, 2) {
		return 0
	}
	return uint16(b.buf[at])<<8 | uint16(b.buf[at+1])
}

func (b *builder) u32(at int) uint32 {
	if !b.has(at, 4) {
		return 0
	}
	return uint32(b.u16(at))<<16 | uint32(b.u16(at+2))
}

// bytes returns the n bytes at at, or nil when the header is shorter.
func (b *builder) bytes(at, n int) []byte {
	if !b.has(at, n) {
		return nil
	}
	return b.buf[at : at+n]
}

// has reports whether the header holds n bytes from at; when it does not, that becomes the header's problem.
func (b *builder) has(at, n int) bool {
	if at < 0 || n < 0 || at+n > len(b.buf) {
		b.fail(at, "%d byte(s) at %d lie beyond the %d-byte header", n, at, len(b.buf))
		return false
	}
	return true
}

// inside adds to parent a node titled title for [at, at+size) of the header and returns a builder over those bytes,
// for a header that is carried inside this one; a problem in it counts as a problem of this header.
func (b *builder) inside(parent *model.Node, at, size int, title string) *builder {
	end := min(max(at, 0), len(b.buf))
	n := b.group(parent, at, size, title, "")
	return &builder{node: n, buf: b.buf[end:min(end+size, len(b.buf))], base: b.base + end, root: b.root}
}

// fail records why the header is malformed, in the outermost builder; the first reason is the one kept.
func (b *builder) fail(at int, format string, args ...any) {
	r := b.root
	if r.why == "" {
		r.why, r.at = fmt.Sprintf(format, args...), max(b.base+at-r.base, 0)
	}
}

// ok reports whether the header has read as well-formed so far.
func (b *builder) ok() bool {
	return b.root.why == ""
}

// field adds to parent a field covering [at, at+size) of the header: value is the raw value, show what Wireshark
// displays after the title.
func (b *builder) field(parent *model.Node, at, size int, name, id, value, show string) *model.Node {
	return b.add(parent, &model.Node{Name: name, Field: id, Value: value, Show: name + ": " + show}, at, size)
}

// group adds to parent an intermediate node covering [at, at+size) of the header and returns it for its members;
// with a show it reads "name: show", as a list of options does in Wireshark.
func (b *builder) group(parent *model.Node, at, size int, name, show string) *model.Node {
	n := &model.Node{Name: name}
	if show != "" {
		n.Show = name + ": " + show
	}
	return b.add(parent, n, at, size)
}

func (b *builder) add(parent, n *model.Node, at, size int) *model.Node {
	n.Offset = b.base + min(max(at, 0), len(b.buf))
	n.Length = min(size, max(len(b.buf)-max(at, 0), 0))
	parent.Children = append(parent.Children, n)
	return n
}

// finish closes the header: when part of it could not be read, a [Malformed] node under the protocol node says what
// and covers the rest of the header.
func (b *builder) finish() *model.Node {
	if b.why != "" {
		b.add(b.node, &model.Node{Name: "[Malformed]", Show: "[Malformed: " + b.why + "]"}, b.at, len(b.buf)-b.at)
	}
	return b.node
}

// dec is the decimal text of a number, the way a field's value stores it.
func dec[V integer](v V) string {
	return strconv.FormatInt(int64(v), 10)
}

// hexOf is the hex text of a number, zero-padded to digits, the way Wireshark shows types, identifiers and checksums.
func hexOf[V unsigned](v V, digits int) string {
	return fmt.Sprintf("0x%0*x", digits, v)
}

// colonHex shows a run of bytes the way Wireshark shows a field that has no format of its own.
func colonHex(b []byte) string {
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = fmt.Sprintf("%02x", v)
	}
	return strings.Join(parts, ":")
}

// bit is the value of a one-bit flag: 1 or 0.
func bit(set bool) string {
	if set {
		return "1"
	}
	return "0"
}

// named shows a value that has a name table the way Wireshark does: "Name (value)", where value is the text of the
// value inside the parentheses; a value the table does not know shows as "Unknown (value)".
func named[V unsigned](names map[V]string, v V, value string) string {
	if name, ok := names[v]; ok {
		return name + " (" + value + ")"
	}
	return "Unknown (" + value + ")"
}

// setOrNot is the display of a boolean field that is a flag: Set or Not set.
func setOrNot(set bool) string {
	if set {
		return "Set"
	}
	return "Not set"
}

// yesNo is the display of a boolean field whose answers in Wireshark are Yes and No.
func yesNo(yes bool) string {
	if yes {
		return "Yes"
	}
	return "No"
}
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/prototree/ -run . -v`

Expected: PASS（`prototree` 包 14 个测试，新增 `TestMalformedPartOfAHeader` 和 `TestAHeaderCarriedInsideAnother`）。

- [ ] **Step 5: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 6: 提交**

```bash
git add internal/prototree/builder.go internal/prototree/builder_test.go
git commit -m "feat: add the builder protocol decoders write their fields with"
```

---

### Task 2: 解码器表、golden 测试与 Ethernet

**Files:**
- Rewrite: `internal/prototree/tree.go`
- Rewrite: `internal/prototree/tree_test.go`
- Modify: `internal/decode/decode.go`（一行）
- Create: `internal/prototree/decoders.go`
- Create: `internal/prototree/golden_test.go`
- Create: `internal/prototree/ethernet.go`
- Create: `internal/prototree/ethernet_test.go`
- Create: `internal/prototree/testdata/ethernet.json`

**Interfaces:**
- Consumes: 任务 1 的构造器；上一份计划的 `structFields`、`DisplayName`、`Abbr`。
- Produces:
  - `decoders map[gopacket.LayerType]func(*builder)`（`decoders.go`）：解码器表。每个解码器文件在自己的 `init()` 里登记，如 `decoders[layers.LayerTypeEthernet] = decodeEthernet`。
  - `Build(data []byte, frame model.Frame, ls []gopacket.Layer, describe func(ls []gopacket.Layer, i int) string) *model.Node`：多了一个回调 `describe`，返回层列表里第 `i` 层的摘要；为 nil 时协议节点的 `show` 为空。`Data` 和 `Malformed Packet` 节点不要摘要。任务 9 传入 `internal/decode` 的 `layerSummary`，之前都传 nil。
  - `layerNode(l, contents, data, offset)`：层有解码器时由解码器填字段，否则用通用字段。ICMPv4、ICMPv6 以及它们后面的消息体层、`Payload` 层并成一个节点（`withHeader`），任务 7、8 的解码器以此为准。
  - golden 测试（`golden_test.go`）：`goldenCase{name, data, link, abbr, nth}` 指定一个包和树里第 `nth + 1` 个缩写为 `abbr` 的协议节点；`checkGolden(t, file, cases)` 把这些节点渲染成 JSON（每个节点一行），和 `testdata/<file>` 逐字节比较。`go test ./internal/prototree/ -run TestX -update` 用当前输出重写 golden 文件，只在新建 golden 时用。
  - `decodeEthernet`、`decodeVLAN`；`etherType(t uint16) string`（SLL、ARP 解码器也用）。

`tree_test.go` 里原来断言以太网通用字段的用例改成断言专用字段的字节范围，并新增 `TestGenericFieldsOfLayersWithoutADecoder`（UDP 123 端口上的 NTP 没有解码器，字段仍是通用字段）。

- [ ] **Step 1: 写失败的测试**

`internal/prototree/tree_test.go`（整文件替换）：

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

// outline lists the layer nodes of a tree, skipping the frame's own fields and notices, as abbr@offset+length.
func outline(root *model.Node) []string {
	var out []string
	for _, n := range root.Children {
		if n.Abbr != "" {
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
	root := Build(data, frameOf(data), decode(data, layers.LinkTypeEthernet), nil)

	if root.Name != "Frame" || root.Abbr != "frame" || root.Offset != 0 || root.Length != 0 || len(root.Children) != 8 {
		t.Fatalf("root = %s %s@%d+%d with %d children; want Frame frame@0+0 with 8 children", root.Name, root.Abbr, root.Offset, root.Length, len(root.Children))
	}
	wantHead := `[{"name":"Frame Number","show":"Frame Number: 7","field":"frame.number","value":"7","offset":0,"length":0},` +
		`{"name":"Arrival Time","show":"Arrival Time: 2026-07-29T11:58:42.123456789Z","field":"frame.time","value":"2026-07-29T11:58:42.123456789Z","offset":0,"length":0},` +
		`{"name":"Frame Length","show":"Frame Length: 60","field":"frame.len","value":"60","offset":0,"length":0},` +
		`{"name":"Capture Length","show":"Capture Length: 60","field":"frame.cap_len","value":"60","offset":0,"length":0}]`
	if got := marshal(t, root.Children[:4]); got != wantHead {
		t.Errorf("frame fields\n got %s\nwant %s", got, wantHead)
	}
	if got, want := strings.Join(outline(root), " "), "eth@0+14 ipv4@14+20 tcp@34+20 data@54+6"; got != want {
		t.Errorf("layer nodes = %s, want %s", got, want)
	}
	// A layer with a decoder of its own gives every field its bytes.
	for _, c := range []struct {
		field        string
		offset, size int
	}{{"eth.dst", 0, 6}, {"eth.src", 6, 6}, {"eth.type", 12, 2}} {
		if n := field(root, c.field); n == nil || n.Offset != c.offset || n.Length != c.size {
			t.Errorf("field %s = %+v, want the byte range %d+%d", c.field, n, c.offset, c.size)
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

func TestGenericFieldsOfLayersWithoutADecoder(t *testing.T) {
	data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 123), gopacket.Payload(make([]byte, 48)))
	ntp := nodeWithAbbr(Build(data, frameOf(data), decode(data, layers.LinkTypeEthernet), nil), "ntp", 0)
	if ntp == nil || len(ntp.Children) == 0 {
		t.Fatalf("no NTP node with generic fields: %+v", ntp)
	}
	for _, c := range ntp.Children {
		if !strings.HasPrefix(c.Field, "ntp.") || c.Offset != 0 || c.Length != 0 || c.Show != c.Name+": "+c.Value {
			t.Errorf("generic field = %+v", c)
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
		{"802.11 beacon with information elements", testpackets.Beacon(), layers.LinkType(127),
			"radiotap@0+8 wlan@8+24 dot11mgmtbeacon@32+26 dot11informationelement@44+5 dot11informationelement@49+6 dot11informationelement@55+3", ""},
		{"802.11 beacon captured without radiotap", testpackets.Beacon()[8:], layers.LinkType(105),
			"wlan@0+24 dot11mgmtbeacon@24+22 dot11informationelement@36+5 malformed@41+9", ""},
	}
	for _, c := range cases {
		root := Build(c.data, frameOf(c.data), decode(c.data, c.link), nil)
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
			if n.Abbr != "" && (n.Offset < 0 || n.Offset+n.Length > len(c.data)) {
				t.Errorf("%s: node %s covers %d+%d of a %d-byte frame", c.name, n.Abbr, n.Offset, n.Length, len(c.data))
			}
			if n.Length == 0 && len(n.Children) > 0 {
				t.Errorf("%s: node %s covers no bytes yet lists %d fields, which would all be zero", c.name, n.Abbr, len(n.Children))
			}
		}
	}
}

func TestBuildTruncatedFrame(t *testing.T) {
	data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!")))
	frame := model.Frame{Seq: 7, Timestamp: captured, CapLen: 40, WireLen: 60}
	root := Build(data[:40], frame, decode(data[:40], layers.LinkTypeEthernet), nil)

	if n := field(root, "frame.len"); n == nil || n.Value != "60" {
		t.Errorf("frame.len = %+v, want 60", n)
	}
	if n := field(root, "frame.cap_len"); n == nil || n.Value != "40" {
		t.Errorf("frame.cap_len = %+v, want 40", n)
	}
	var notice *model.Node
	for _, n := range root.Children {
		if n.Name == "Packet is truncated" {
			notice = n
		}
	}
	if notice == nil || notice.Show != "Packet is truncated" || notice.Field != "" {
		t.Errorf("truncation notice = %+v, want the node Packet is truncated without a field identifier", notice)
	}
	if got, want := strings.Join(outline(root), " "), "eth@0+14 ipv4@14+20 tcp@34+0 malformed@34+6"; got != want {
		t.Errorf("layer nodes = %s, want %s", got, want)
	}
}

func TestBuildWithoutLayers(t *testing.T) {
	root := Build(nil, model.Frame{Seq: 1}, nil, nil)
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

`internal/prototree/golden_test.go`（完整文件）：

```go
package prototree

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

var update = flag.Bool("update", false, "rewrite the golden files with the trees the code builds now")

// goldenCase is one packet whose protocol node is compared with a golden file: the node is the (nth + 1) one with
// the abbreviation.
type goldenCase struct {
	name string
	data []byte
	link layers.LinkType
	abbr string
	nth  int
}

// checkGolden builds the tree of every case and compares the nodes with the ones stored in testdata/<file>, one node
// per JSON line; with -update it stores the nodes instead.
func checkGolden(t *testing.T, file string, cases []goldenCase) {
	t.Helper()
	var out strings.Builder
	out.WriteString("{\n")
	for i, c := range cases {
		root := Build(c.data, frameOf(c.data), decode(c.data, c.link), nil)
		n := nodeWithAbbr(root, c.abbr, c.nth)
		if n == nil {
			t.Fatalf("%s: no %s node in the tree", c.name, c.abbr)
		}
		fmt.Fprintf(&out, "  %s: %s", quote(c.name), nodeLines(n, "  "))
		if i < len(cases)-1 {
			out.WriteString(",")
		}
		out.WriteString("\n")
	}
	out.WriteString("}\n")

	path := filepath.Join("testdata", file)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v (run the test with -update to create it)", path, err)
	}
	if string(stored) != out.String() {
		t.Errorf("the trees differ from %s (run with -update, then read the change)\n%s", path, firstDifference(string(stored), out.String()))
	}
}

// firstDifference shows the first line where two texts differ.
func firstDifference(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(w) || i < len(g); i++ {
		var a, b string
		if i < len(w) {
			a = w[i]
		}
		if i < len(g) {
			b = g[i]
		}
		if a != b {
			return fmt.Sprintf("line %d:\nwant %s\n got %s", i+1, a, b)
		}
	}
	return ""
}

// nodeLines renders a node as one line of JSON, its children one line each below it.
func nodeLines(n *model.Node, indent string) string {
	var b strings.Builder
	b.WriteString(`{"name":` + quote(n.Name))
	for _, member := range [][2]string{{"abbr", n.Abbr}, {"show", n.Show}, {"field", n.Field}, {"value", n.Value}} {
		if member[1] != "" {
			b.WriteString(`,"` + member[0] + `":` + quote(member[1]))
		}
	}
	fmt.Fprintf(&b, `,"offset":%d,"length":%d`, n.Offset, n.Length)
	if len(n.Children) == 0 {
		return b.String() + "}"
	}
	b.WriteString(`,"children":[` + "\n")
	for i, c := range n.Children {
		b.WriteString(indent + "  " + nodeLines(c, indent+"  "))
		if i < len(n.Children)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	return b.String() + indent + "]}"
}

func quote(s string) string {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		panic(err)
	}
	return strings.TrimSuffix(out.String(), "\n")
}

// nodeWithAbbr returns the node with the abbreviation, skipping the first nth nodes that have it, or nil.
func nodeWithAbbr(n *model.Node, abbr string, nth int) *model.Node {
	var find func(*model.Node) *model.Node
	find = func(n *model.Node) *model.Node {
		if n.Abbr == abbr {
			if nth == 0 {
				return n
			}
			nth--
		}
		for _, c := range n.Children {
			if found := find(c); found != nil {
				return found
			}
		}
		return nil
	}
	return find(n)
}
```

`internal/prototree/ethernet_test.go`（完整文件）：

```go
package prototree

import (
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestEthernet(t *testing.T) {
	inside := []gopacket.SerializableLayer{testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001)}
	// An 802.3 frame: the field that holds the type in Ethernet II holds the length of what follows.
	ethernetII := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), inside[0], inside[1])
	ieee8023 := append(append(append([]byte{}, ethernetII[:12]...), 0x00, 46), ethernetII[14:]...)
	checkGolden(t, "ethernet.json", []goldenCase{
		{"Ethernet II", ethernetII, layers.LinkTypeEthernet, "eth", 0},
		{"IEEE 802.3, length instead of type", ieee8023, layers.LinkTypeEthernet, "eth", 0},
		{"unknown type", testpackets.Build(testpackets.Ethernet(layers.EthernetType(0x88b5)), gopacket.Payload([]byte{1, 2, 3, 4})), layers.LinkTypeEthernet, "eth", 0},
		{"neither a length nor a type", testpackets.Build(testpackets.Ethernet(layers.EthernetType(0x05dd)), gopacket.Payload([]byte{1, 2, 3, 4})), layers.LinkTypeEthernet, "eth", 0},
		{"802.1Q tag", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeDot1Q), &layers.Dot1Q{Priority: 3, DropEligible: true, VLANIdentifier: 100, Type: layers.EthernetTypeIPv4}, inside[0], inside[1]), layers.LinkTypeEthernet, "vlan", 0},
		{"802.1ad outer tag", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeQinQ), &layers.Dot1Q{Priority: 5, VLANIdentifier: 200, Type: layers.EthernetTypeQinQ}, &layers.Dot1Q{VLANIdentifier: 100, Type: layers.EthernetTypeIPv4}, inside[0], inside[1]), layers.LinkTypeEthernet, "vlan", 0},
		{"802.1ad inner tag", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeQinQ), &layers.Dot1Q{Priority: 5, VLANIdentifier: 200, Type: layers.EthernetTypeQinQ}, &layers.Dot1Q{VLANIdentifier: 100, Type: layers.EthernetTypeIPv4}, inside[0], inside[1]), layers.LinkTypeEthernet, "vlan", 1},
	})
}
```

`internal/prototree/testdata/ethernet.json`（完整文件）：

```json
{
  "Ethernet II": {"name":"Ethernet II","abbr":"eth","offset":0,"length":14,"children":[
    {"name":"Destination","show":"Destination: aa:bb:cc:dd:ee:ff","field":"eth.dst","value":"aa:bb:cc:dd:ee:ff","offset":0,"length":6},
    {"name":"Source","show":"Source: b8:27:eb:11:22:33","field":"eth.src","value":"b8:27:eb:11:22:33","offset":6,"length":6},
    {"name":"Type","show":"Type: IPv4 (0x0800)","field":"eth.type","value":"0x0800","offset":12,"length":2}
  ]},
  "IEEE 802.3, length instead of type": {"name":"Ethernet II","abbr":"eth","offset":0,"length":14,"children":[
    {"name":"Destination","show":"Destination: aa:bb:cc:dd:ee:ff","field":"eth.dst","value":"aa:bb:cc:dd:ee:ff","offset":0,"length":6},
    {"name":"Source","show":"Source: b8:27:eb:11:22:33","field":"eth.src","value":"b8:27:eb:11:22:33","offset":6,"length":6},
    {"name":"Length","show":"Length: 46","field":"eth.len","value":"46","offset":12,"length":2}
  ]},
  "unknown type": {"name":"Ethernet II","abbr":"eth","offset":0,"length":14,"children":[
    {"name":"Destination","show":"Destination: aa:bb:cc:dd:ee:ff","field":"eth.dst","value":"aa:bb:cc:dd:ee:ff","offset":0,"length":6},
    {"name":"Source","show":"Source: b8:27:eb:11:22:33","field":"eth.src","value":"b8:27:eb:11:22:33","offset":6,"length":6},
    {"name":"Type","show":"Type: Unknown (0x88b5)","field":"eth.type","value":"0x88b5","offset":12,"length":2}
  ]},
  "neither a length nor a type": {"name":"Ethernet II","abbr":"eth","offset":0,"length":14,"children":[
    {"name":"Destination","show":"Destination: aa:bb:cc:dd:ee:ff","field":"eth.dst","value":"aa:bb:cc:dd:ee:ff","offset":0,"length":6},
    {"name":"Source","show":"Source: b8:27:eb:11:22:33","field":"eth.src","value":"b8:27:eb:11:22:33","offset":6,"length":6},
    {"name":"Invalid length/type","show":"Invalid length/type: 0x05dd (1501)","field":"eth.invalid_lentype","value":"0x05dd","offset":12,"length":2}
  ]},
  "802.1Q tag": {"name":"802.1Q Virtual LAN","abbr":"vlan","offset":14,"length":4,"children":[
    {"name":"Priority","show":"Priority: Critical Applications (3)","field":"vlan.priority","value":"3","offset":14,"length":2},
    {"name":"DEI","show":"DEI: Eligible","field":"vlan.dei","value":"1","offset":14,"length":2},
    {"name":"ID","show":"ID: 100","field":"vlan.id","value":"100","offset":14,"length":2},
    {"name":"Type","show":"Type: IPv4 (0x0800)","field":"vlan.etype","value":"0x0800","offset":16,"length":2}
  ]},
  "802.1ad outer tag": {"name":"802.1Q Virtual LAN","abbr":"vlan","offset":14,"length":4,"children":[
    {"name":"Priority","show":"Priority: Voice, < 10ms latency and jitter (5)","field":"vlan.priority","value":"5","offset":14,"length":2},
    {"name":"DEI","show":"DEI: Ineligible","field":"vlan.dei","value":"0","offset":14,"length":2},
    {"name":"ID","show":"ID: 200","field":"vlan.id","value":"200","offset":14,"length":2},
    {"name":"Type","show":"Type: 802.1ad Provider Bridge (Q-in-Q) (0x88a8)","field":"vlan.etype","value":"0x88a8","offset":16,"length":2}
  ]},
  "802.1ad inner tag": {"name":"802.1Q Virtual LAN","abbr":"vlan","offset":18,"length":4,"children":[
    {"name":"Priority","show":"Priority: Best Effort (default) (0)","field":"vlan.priority","value":"0","offset":18,"length":2},
    {"name":"DEI","show":"DEI: Ineligible","field":"vlan.dei","value":"0","offset":18,"length":2},
    {"name":"ID","show":"ID: 100","field":"vlan.id","value":"100","offset":18,"length":2},
    {"name":"Type","show":"Type: IPv4 (0x0800)","field":"vlan.etype","value":"0x0800","offset":20,"length":2}
  ]}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/prototree/ -run .`

Expected: FAIL，编译错误 `too many arguments in call to Build`。

- [ ] **Step 3: 让 `Build` 调用解码器并带上摘要回调**

`internal/prototree/tree.go`（整文件替换）：

```go
package prototree

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

const nanoLayout = "2006-01-02T15:04:05.000000000Z07:00"

// Build assembles the protocol tree of one packet: a frame root, then one node per decoded layer in order. describe,
// when given, returns the summary line of the layer at an index; a layer without one keeps an empty show.
func Build(data []byte, frame model.Frame, ls []gopacket.Layer, describe func(ls []gopacket.Layer, i int) string) *model.Node {
	root := frameNode(frame)
	offset := 0
	for i := 0; i < len(ls); i++ {
		l, header := ls[i], i
		contents := l.LayerContents()
		// The message body and data that gopacket lists as layers after an ICMP header belong to the same node.
		if extra := withHeader(ls, i); extra > 0 {
			i += extra
			contents = data[offset:min(offset+len(contents)+len(l.LayerPayload()), len(data))]
		}
		node := layerNode(l, contents, data, offset)
		if describe != nil && node.Abbr != "data" && node.Abbr != "malformed" {
			node.Show = describe(ls, header)
		}
		root.Children = append(root.Children, node)
		if _, failed := l.(*gopacket.DecodeFailure); failed {
			// Nothing follows a decode failure.
			return root
		}
		headerLen, payloadLen := len(l.LayerContents()), len(l.LayerPayload())
		next := offset + len(contents)
		// A payload too long to lie behind the layer's header inside the frame lies within the header itself (802.11
		// information elements), so the next layers start there.
		if inside := offset + headerLen - payloadLen; headerLen+payloadLen > len(data)-offset && inside > offset {
			next = inside
		}
		offset = min(next, len(data))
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
		leaf("Frame Length", "frame.len", strconv.Itoa(frame.WireLen)),
		leaf("Capture Length", "frame.cap_len", strconv.Itoa(frame.CapLen)),
	}}
	if frame.WireLen > frame.CapLen {
		root.Children = append(root.Children, &model.Node{Name: "Packet is truncated", Show: "Packet is truncated"})
	}
	return root
}

// withHeader returns how many layers after the one at index i are part of the same protocol node: gopacket splits an
// ICMPv6 message into a header and a body layer, and leaves the data of both ICMP versions in a Payload layer.
func withHeader(ls []gopacket.Layer, i int) int {
	switch ls[i].(type) {
	case *layers.ICMPv4, *layers.ICMPv6:
	default:
		return 0
	}
	v6 := ls[i].LayerType() == layers.LayerTypeICMPv6
	n := 0
	for i+n+1 < len(ls) {
		next := ls[i+n+1]
		if _, payload := next.(*gopacket.Payload); !payload && !(v6 && strings.HasPrefix(next.LayerType().String(), "ICMPv6")) {
			break
		}
		n++
	}
	return n
}

func layerNode(l gopacket.Layer, contents, data []byte, offset int) *model.Node {
	switch v := l.(type) {
	case *gopacket.Payload, *gopacket.Fragment:
		return dataNode(contents, offset)
	case *gopacket.DecodeFailure:
		// Decoding stops here, so the failure stands for every byte that is left.
		return &model.Node{Name: "Malformed Packet", Abbr: "malformed", Show: "Malformed Packet: " + v.Error().Error(),
			Offset: offset, Length: max(len(data)-offset, 0)}
	}
	b := newBuilder(&model.Node{Name: DisplayName(l.LayerType()), Abbr: Abbr(l.LayerType())}, data, offset, contents)
	if b.node.Length == 0 {
		// A layer gopacket listed but failed to decode has no header bytes, so its fields are all zero.
		return b.node
	}
	if decode := decoders[l.LayerType()]; decode != nil {
		decode(b)
		return b.finish()
	}
	b.node.Children = structFields(reflect.ValueOf(l), b.node.Abbr)
	return b.node
}

func dataNode(b []byte, offset int) *model.Node {
	return &model.Node{Name: "Data", Abbr: "data", Show: fmt.Sprintf("%d byte(s)", len(b)), Offset: offset, Length: len(b)}
}
```

在 `internal/decode/decode.go` 里，把调用 `Build` 的那一行加上第四个参数：

```go
	res.Tree = prototree.Build(data, frame, ls)
```

换成：

```go
	res.Tree = prototree.Build(data, frame, ls, nil)
```

`internal/prototree/decoders.go`（完整文件）：

```go
package prototree

import "github.com/gopacket/gopacket"

// decoders maps a layer type to the function that fills its protocol node; every other layer keeps its generic fields.
var decoders = map[gopacket.LayerType]func(*builder){}
```

- [ ] **Step 4: 实现 Ethernet 与 VLAN**

字段和显示按 Wireshark 的 `packet-eth.c`、`packet-vlan.c`。类型字段不大于 1500 时是 IEEE 802.3 的长度（`eth.len`），1501 到 1535 之间既不是长度也不是类型（`eth.invalid_lentype`），其余是 EtherType（`eth.type`）。VLAN 标签是独立的 `Dot1Q` 层：优先级、DEI、ID，然后是类型（`vlan.etype`）；不大于 1500 时是长度（`vlan.len`）。

`internal/prototree/ethernet.go`（完整文件）：

```go
package prototree

import (
	"net"

	"github.com/gopacket/gopacket/layers"
)

func init() {
	decoders[layers.LayerTypeEthernet] = decodeEthernet
	decoders[layers.LayerTypeDot1Q] = decodeVLAN
}

// etherTypes names the EtherTypes that come up in the captures this tree decodes; Wireshark's table is longer.
var etherTypes = map[uint16]string{
	0x0800: "IPv4", 0x0806: "ARP", 0x8035: "RARP", 0x8100: "802.1Q Virtual LAN", 0x8137: "Netware IPX/SPX",
	0x86dd: "IPv6", 0x8863: "PPPoE Discovery", 0x8864: "PPPoE Session", 0x88a8: "802.1ad Provider Bridge (Q-in-Q)",
	0x88cc: "802.1 Link Layer Discovery Protocol (LLDP)", 0x9000: "Loopback", 0x9100: "QinQ: old non-standard 802.1ad",
}

var vlanPriorities = [8]string{
	"Best Effort (default)", "Background", "Excellent Effort", "Critical Applications",
	"Video, < 100ms latency and jitter", "Voice, < 10ms latency and jitter", "Internetwork Control", "Network Control",
}

// etherType shows an EtherType the way Wireshark does, with the name of its entry in the EtherType table.
func etherType(t uint16) string {
	return named(etherTypes, t, hexOf(t, 4))
}

func decodeEthernet(b *builder) {
	if !b.has(0, 14) {
		return
	}
	n := b.node
	dst, src := net.HardwareAddr(b.buf[0:6]).String(), net.HardwareAddr(b.buf[6:12]).String()
	b.field(n, 0, 6, "Destination", "eth.dst", dst, dst)
	b.field(n, 6, 6, "Source", "eth.src", src, src)
	if t := b.u16(12); t > 1535 {
		b.field(n, 12, 2, "Type", "eth.type", hexOf(t, 4), etherType(t))
	} else if t > 1500 {
		// Too big for the length of an 802.3 frame and too small for an EtherType.
		b.field(n, 12, 2, "Invalid length/type", "eth.invalid_lentype", hexOf(t, 4), hexOf(t, 4)+" ("+dec(t)+")")
	} else {
		// An 802.3 frame carries its length where an Ethernet II frame carries the type.
		b.field(n, 12, 2, "Length", "eth.len", dec(t), dec(t))
	}
}

func decodeVLAN(b *builder) {
	if !b.has(0, 4) {
		return
	}
	n, tci := b.node, b.u16(0)
	priority := tci >> 13
	b.field(n, 0, 2, "Priority", "vlan.priority", dec(priority), vlanPriorities[priority]+" ("+dec(priority)+")")
	eligible := tci&0x1000 != 0
	b.field(n, 0, 2, "DEI", "vlan.dei", bit(eligible), map[bool]string{false: "Ineligible", true: "Eligible"}[eligible])
	b.field(n, 0, 2, "ID", "vlan.id", dec(tci&0x0fff), dec(tci&0x0fff))
	if t := b.u16(2); t > 1500 {
		b.field(n, 2, 2, "Type", "vlan.etype", hexOf(t, 4), etherType(t))
	} else {
		b.field(n, 2, 2, "Length", "vlan.len", dec(t), dec(t))
	}
}
```

- [ ] **Step 5: 运行测试，确认通过**

Run: `go test ./internal/decode/ ./internal/prototree/ -run . -v`

Expected: PASS（两个包合计 36 个测试；`prototree` 包 16 个，新增 `TestEthernet` 和 `TestGenericFieldsOfLayersWithoutADecoder`）。

- [ ] **Step 6: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 7: 提交**

```bash
git add internal/prototree/tree.go internal/prototree/tree_test.go internal/prototree/decoders.go internal/prototree/golden_test.go internal/prototree/ethernet.go internal/prototree/ethernet_test.go internal/prototree/testdata/ethernet.json internal/decode/decode.go
git commit -m "feat: decode Ethernet and VLAN headers into fields with byte ranges"
```

---

### Task 3: IPv4 与 IPv6 的固定头

**Files:**
- Create: `internal/prototree/ip4.go`
- Create: `internal/prototree/ip4_test.go`
- Create: `internal/prototree/testdata/ipv4.json`
- Create: `internal/prototree/ip6.go`
- Create: `internal/prototree/ip6_test.go`
- Create: `internal/prototree/testdata/ipv6.json`

**Interfaces:**
- Consumes: 任务 1 的构造器，任务 2 的 `checkGolden`。
- Produces:
  - `decodeIPv4`、`ipv4Fields(b *builder, n *model.Node)`：`ipv4Fields` 从构造器的起点解析一个 IPv4 头，任务 7 的 ICMP 解码器用它解析内嵌的原 IP 头。`decodeIPv6`、`ipv6Fields` 同理，任务 8 用。
  - 后面的任务共用的表和函数：`ipProtocols`（IP 协议号）、`dsShow`（` (DSCP: …, ECN: …)`）、`dscpNames`、`dscpShortNames`、`ecnNames`、`ecnShortNames`。
  - `setOrNot`、`yesNo` 已在任务 1。

字段和显示按 Wireshark 的 `packet-ip.c`、`packet-ipv6.c`。IPv4：Version、Header Length（`20 bytes (5)`）、Differentiated Services Field（带 DSCP 和 ECN 两个子字段）、Total Length、Identification（`0x3c16 (15382)`）、Flags（`0x02, Don't fragment`，只列置位的）、Fragment Offset（`show` 是字节数）、Time to Live、Protocol、Header Checksum、源和目的地址、选项。选项每个一个节点，按 Wireshark 的结构给 Type（带 Copy on fragmentation、Class、Number 三个子字段）、Length，Router Alert 选项给出取值，其余给数据字节。IPv6：Version、Traffic Class（带 DSCP、ECN）、Flow Label、Payload Length、Next Header、Hop Limit、源和目的地址。

- [ ] **Step 1: 写失败的测试**

`internal/prototree/ip4_test.go`（完整文件）：

```go
package prototree

import (
	"testing"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestIPv4(t *testing.T) {
	with := func(ip *layers.IPv4) []byte {
		return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), ip, testpackets.TCP(40000, 40001))
	}
	alert := testpackets.IPv4(layers.IPProtocolTCP)
	alert.Options = []layers.IPv4Option{{OptionType: 1, OptionLength: 1}, {OptionType: 20, OptionLength: 4, OptionData: []byte{0, 0}}}
	// gopacket reads the options of the header it serializes; the other option lists go in by hand.
	unknown := testpackets.IPv4(layers.IPProtocolUDP)
	unknown.Options = []layers.IPv4Option{{OptionType: 0x9a, OptionLength: 4, OptionData: []byte{0xaa, 0xbb}}, {OptionType: 1}}
	fragment := testpackets.IPv4(layers.IPProtocolUDP)
	fragment.Id, fragment.Flags, fragment.FragOffset = 0x1a2b, layers.IPv4MoreFragments, 185
	expedited := testpackets.IPv4(layers.IPProtocolTCP)
	expedited.TOS, expedited.Id, expedited.TTL = 0xb8, 0x3c16, 1
	checkGolden(t, "ipv4.json", []goldenCase{
		{"Expedited Forwarding, TTL 1", with(expedited), layers.LinkTypeEthernet, "ipv4", 0},
		{"Don't fragment", with(&layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, Flags: layers.IPv4DontFragment, SrcIP: expedited.SrcIP, DstIP: expedited.DstIP}), layers.LinkTypeEthernet, "ipv4", 0},
		{"Fragment other than the first", with(fragment), layers.LinkTypeEthernet, "ipv4", 0},
		{"Options: a NOP and a Router Alert", with(alert), layers.LinkTypeEthernet, "ipv4", 0},
		{"Options: an unknown one and a NOP", with(unknown), layers.LinkTypeEthernet, "ipv4", 0},
	})
}
```

`internal/prototree/testdata/ipv4.json`（完整文件）：

```json
{
  "Expedited Forwarding, TTL 1": {"name":"Internet Protocol Version 4","abbr":"ipv4","offset":14,"length":20,"children":[
    {"name":"Version","show":"Version: 4","field":"ip.version","value":"4","offset":14,"length":1},
    {"name":"Header Length","show":"Header Length: 20 bytes (5)","field":"ip.hdr_len","value":"20","offset":14,"length":1},
    {"name":"Differentiated Services Field","show":"Differentiated Services Field: 0xb8 (DSCP: EF, ECN: Not-ECT)","field":"ip.dsfield","value":"0xb8","offset":15,"length":1,"children":[
      {"name":"Differentiated Services Codepoint","show":"Differentiated Services Codepoint: Expedited Forwarding (46)","field":"ip.dsfield.dscp","value":"46","offset":15,"length":1},
      {"name":"Explicit Congestion Notification","show":"Explicit Congestion Notification: Not ECN-Capable Transport (0)","field":"ip.dsfield.ecn","value":"0","offset":15,"length":1}
    ]},
    {"name":"Total Length","show":"Total Length: 40","field":"ip.len","value":"40","offset":16,"length":2},
    {"name":"Identification","show":"Identification: 0x3c16 (15382)","field":"ip.id","value":"0x3c16","offset":18,"length":2},
    {"name":"Flags","show":"Flags: 0x00","field":"ip.flags","value":"0x00","offset":20,"length":1},
    {"name":"Fragment Offset","show":"Fragment Offset: 0","field":"ip.frag_offset","value":"0","offset":20,"length":2},
    {"name":"Time to Live","show":"Time to Live: 1","field":"ip.ttl","value":"1","offset":22,"length":1},
    {"name":"Protocol","show":"Protocol: TCP (6)","field":"ip.proto","value":"6","offset":23,"length":1},
    {"name":"Header Checksum","show":"Header Checksum: 0x0000","field":"ip.checksum","value":"0x0000","offset":24,"length":2},
    {"name":"Source Address","show":"Source Address: 10.0.0.1","field":"ip.src","value":"10.0.0.1","offset":26,"length":4},
    {"name":"Destination Address","show":"Destination Address: 10.0.0.2","field":"ip.dst","value":"10.0.0.2","offset":30,"length":4}
  ]},
  "Don't fragment": {"name":"Internet Protocol Version 4","abbr":"ipv4","offset":14,"length":20,"children":[
    {"name":"Version","show":"Version: 4","field":"ip.version","value":"4","offset":14,"length":1},
    {"name":"Header Length","show":"Header Length: 20 bytes (5)","field":"ip.hdr_len","value":"20","offset":14,"length":1},
    {"name":"Differentiated Services Field","show":"Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)","field":"ip.dsfield","value":"0x00","offset":15,"length":1,"children":[
      {"name":"Differentiated Services Codepoint","show":"Differentiated Services Codepoint: Default (0)","field":"ip.dsfield.dscp","value":"0","offset":15,"length":1},
      {"name":"Explicit Congestion Notification","show":"Explicit Congestion Notification: Not ECN-Capable Transport (0)","field":"ip.dsfield.ecn","value":"0","offset":15,"length":1}
    ]},
    {"name":"Total Length","show":"Total Length: 40","field":"ip.len","value":"40","offset":16,"length":2},
    {"name":"Identification","show":"Identification: 0x0000 (0)","field":"ip.id","value":"0x0000","offset":18,"length":2},
    {"name":"Flags","show":"Flags: 0x02, Don't fragment","field":"ip.flags","value":"0x02","offset":20,"length":1,"children":[
      {"name":"Don't fragment","show":"Don't fragment: Set","field":"ip.flags.df","value":"1","offset":20,"length":1}
    ]},
    {"name":"Fragment Offset","show":"Fragment Offset: 0","field":"ip.frag_offset","value":"0","offset":20,"length":2},
    {"name":"Time to Live","show":"Time to Live: 64","field":"ip.ttl","value":"64","offset":22,"length":1},
    {"name":"Protocol","show":"Protocol: TCP (6)","field":"ip.proto","value":"6","offset":23,"length":1},
    {"name":"Header Checksum","show":"Header Checksum: 0x0000","field":"ip.checksum","value":"0x0000","offset":24,"length":2},
    {"name":"Source Address","show":"Source Address: 10.0.0.1","field":"ip.src","value":"10.0.0.1","offset":26,"length":4},
    {"name":"Destination Address","show":"Destination Address: 10.0.0.2","field":"ip.dst","value":"10.0.0.2","offset":30,"length":4}
  ]},
  "Fragment other than the first": {"name":"Internet Protocol Version 4","abbr":"ipv4","offset":14,"length":20,"children":[
    {"name":"Version","show":"Version: 4","field":"ip.version","value":"4","offset":14,"length":1},
    {"name":"Header Length","show":"Header Length: 20 bytes (5)","field":"ip.hdr_len","value":"20","offset":14,"length":1},
    {"name":"Differentiated Services Field","show":"Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)","field":"ip.dsfield","value":"0x00","offset":15,"length":1,"children":[
      {"name":"Differentiated Services Codepoint","show":"Differentiated Services Codepoint: Default (0)","field":"ip.dsfield.dscp","value":"0","offset":15,"length":1},
      {"name":"Explicit Congestion Notification","show":"Explicit Congestion Notification: Not ECN-Capable Transport (0)","field":"ip.dsfield.ecn","value":"0","offset":15,"length":1}
    ]},
    {"name":"Total Length","show":"Total Length: 40","field":"ip.len","value":"40","offset":16,"length":2},
    {"name":"Identification","show":"Identification: 0x1a2b (6699)","field":"ip.id","value":"0x1a2b","offset":18,"length":2},
    {"name":"Flags","show":"Flags: 0x01, More fragments","field":"ip.flags","value":"0x01","offset":20,"length":1,"children":[
      {"name":"More fragments","show":"More fragments: Set","field":"ip.flags.mf","value":"1","offset":20,"length":1}
    ]},
    {"name":"Fragment Offset","show":"Fragment Offset: 1480","field":"ip.frag_offset","value":"185","offset":20,"length":2},
    {"name":"Time to Live","show":"Time to Live: 64","field":"ip.ttl","value":"64","offset":22,"length":1},
    {"name":"Protocol","show":"Protocol: UDP (17)","field":"ip.proto","value":"17","offset":23,"length":1},
    {"name":"Header Checksum","show":"Header Checksum: 0x0000","field":"ip.checksum","value":"0x0000","offset":24,"length":2},
    {"name":"Source Address","show":"Source Address: 10.0.0.1","field":"ip.src","value":"10.0.0.1","offset":26,"length":4},
    {"name":"Destination Address","show":"Destination Address: 10.0.0.2","field":"ip.dst","value":"10.0.0.2","offset":30,"length":4}
  ]},
  "Options: a NOP and a Router Alert": {"name":"Internet Protocol Version 4","abbr":"ipv4","offset":14,"length":28,"children":[
    {"name":"Version","show":"Version: 4","field":"ip.version","value":"4","offset":14,"length":1},
    {"name":"Header Length","show":"Header Length: 28 bytes (7)","field":"ip.hdr_len","value":"28","offset":14,"length":1},
    {"name":"Differentiated Services Field","show":"Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)","field":"ip.dsfield","value":"0x00","offset":15,"length":1,"children":[
      {"name":"Differentiated Services Codepoint","show":"Differentiated Services Codepoint: Default (0)","field":"ip.dsfield.dscp","value":"0","offset":15,"length":1},
      {"name":"Explicit Congestion Notification","show":"Explicit Congestion Notification: Not ECN-Capable Transport (0)","field":"ip.dsfield.ecn","value":"0","offset":15,"length":1}
    ]},
    {"name":"Total Length","show":"Total Length: 48","field":"ip.len","value":"48","offset":16,"length":2},
    {"name":"Identification","show":"Identification: 0x0000 (0)","field":"ip.id","value":"0x0000","offset":18,"length":2},
    {"name":"Flags","show":"Flags: 0x00","field":"ip.flags","value":"0x00","offset":20,"length":1},
    {"name":"Fragment Offset","show":"Fragment Offset: 0","field":"ip.frag_offset","value":"0","offset":20,"length":2},
    {"name":"Time to Live","show":"Time to Live: 64","field":"ip.ttl","value":"64","offset":22,"length":1},
    {"name":"Protocol","show":"Protocol: TCP (6)","field":"ip.proto","value":"6","offset":23,"length":1},
    {"name":"Header Checksum","show":"Header Checksum: 0x0000","field":"ip.checksum","value":"0x0000","offset":24,"length":2},
    {"name":"Source Address","show":"Source Address: 10.0.0.1","field":"ip.src","value":"10.0.0.1","offset":26,"length":4},
    {"name":"Destination Address","show":"Destination Address: 10.0.0.2","field":"ip.dst","value":"10.0.0.2","offset":30,"length":4},
    {"name":"Options","show":"Options: (8 bytes), Router Alert","offset":34,"length":8,"children":[
      {"name":"No Operation (NOP)","offset":34,"length":1,"children":[
        {"name":"Type","show":"Type: 1","field":"ip.opt.type","value":"1","offset":34,"length":1,"children":[
          {"name":"Copy on fragmentation","show":"Copy on fragmentation: No","field":"ip.opt.type.copy","value":"0","offset":34,"length":1},
          {"name":"Class","show":"Class: Control (0)","field":"ip.opt.type.class","value":"0","offset":34,"length":1},
          {"name":"Number","show":"Number: No-Operation (NOP) (1)","field":"ip.opt.type.number","value":"1","offset":34,"length":1}
        ]}
      ]},
      {"name":"Router Alert","show":"Router Alert: (4 bytes)","offset":35,"length":4,"children":[
        {"name":"Type","show":"Type: 20","field":"ip.opt.type","value":"20","offset":35,"length":1,"children":[
          {"name":"Copy on fragmentation","show":"Copy on fragmentation: No","field":"ip.opt.type.copy","value":"0","offset":35,"length":1},
          {"name":"Class","show":"Class: Control (0)","field":"ip.opt.type.class","value":"0","offset":35,"length":1},
          {"name":"Number","show":"Number: Router Alert (20)","field":"ip.opt.type.number","value":"20","offset":35,"length":1}
        ]},
        {"name":"Length","show":"Length: 4","field":"ip.opt.len","value":"4","offset":36,"length":1},
        {"name":"Router Alert","show":"Router Alert: Router shall examine packet (0)","field":"ip.opt.ra","value":"0","offset":37,"length":2}
      ]},
      {"name":"End of Options List (EOL)","offset":39,"length":1,"children":[
        {"name":"Type","show":"Type: 0","field":"ip.opt.type","value":"0","offset":39,"length":1,"children":[
          {"name":"Copy on fragmentation","show":"Copy on fragmentation: No","field":"ip.opt.type.copy","value":"0","offset":39,"length":1},
          {"name":"Class","show":"Class: Control (0)","field":"ip.opt.type.class","value":"0","offset":39,"length":1},
          {"name":"Number","show":"Number: End of Option List (EOL) (0)","field":"ip.opt.type.number","value":"0","offset":39,"length":1}
        ]}
      ]}
    ]}
  ]},
  "Options: an unknown one and a NOP": {"name":"Internet Protocol Version 4","abbr":"ipv4","offset":14,"length":28,"children":[
    {"name":"Version","show":"Version: 4","field":"ip.version","value":"4","offset":14,"length":1},
    {"name":"Header Length","show":"Header Length: 28 bytes (7)","field":"ip.hdr_len","value":"28","offset":14,"length":1},
    {"name":"Differentiated Services Field","show":"Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)","field":"ip.dsfield","value":"0x00","offset":15,"length":1,"children":[
      {"name":"Differentiated Services Codepoint","show":"Differentiated Services Codepoint: Default (0)","field":"ip.dsfield.dscp","value":"0","offset":15,"length":1},
      {"name":"Explicit Congestion Notification","show":"Explicit Congestion Notification: Not ECN-Capable Transport (0)","field":"ip.dsfield.ecn","value":"0","offset":15,"length":1}
    ]},
    {"name":"Total Length","show":"Total Length: 48","field":"ip.len","value":"48","offset":16,"length":2},
    {"name":"Identification","show":"Identification: 0x0000 (0)","field":"ip.id","value":"0x0000","offset":18,"length":2},
    {"name":"Flags","show":"Flags: 0x00","field":"ip.flags","value":"0x00","offset":20,"length":1},
    {"name":"Fragment Offset","show":"Fragment Offset: 0","field":"ip.frag_offset","value":"0","offset":20,"length":2},
    {"name":"Time to Live","show":"Time to Live: 64","field":"ip.ttl","value":"64","offset":22,"length":1},
    {"name":"Protocol","show":"Protocol: UDP (17)","field":"ip.proto","value":"17","offset":23,"length":1},
    {"name":"Header Checksum","show":"Header Checksum: 0x0000","field":"ip.checksum","value":"0x0000","offset":24,"length":2},
    {"name":"Source Address","show":"Source Address: 10.0.0.1","field":"ip.src","value":"10.0.0.1","offset":26,"length":4},
    {"name":"Destination Address","show":"Destination Address: 10.0.0.2","field":"ip.dst","value":"10.0.0.2","offset":30,"length":4},
    {"name":"Options","show":"Options: (8 bytes)","offset":34,"length":8,"children":[
      {"name":"Unknown (0x9a)","show":"Unknown (0x9a): (4 bytes)","offset":34,"length":4,"children":[
        {"name":"Type","show":"Type: 154","field":"ip.opt.type","value":"154","offset":34,"length":1,"children":[
          {"name":"Copy on fragmentation","show":"Copy on fragmentation: Yes","field":"ip.opt.type.copy","value":"1","offset":34,"length":1},
          {"name":"Class","show":"Class: Control (0)","field":"ip.opt.type.class","value":"0","offset":34,"length":1},
          {"name":"Number","show":"Number: Cilium DSR (26)","field":"ip.opt.type.number","value":"26","offset":34,"length":1}
        ]},
        {"name":"Length","show":"Length: 4","field":"ip.opt.len","value":"4","offset":35,"length":1},
        {"name":"Data","show":"Data: aa:bb","field":"ip.opt.data","value":"aa:bb","offset":36,"length":2}
      ]},
      {"name":"No Operation (NOP)","offset":38,"length":1,"children":[
        {"name":"Type","show":"Type: 1","field":"ip.opt.type","value":"1","offset":38,"length":1,"children":[
          {"name":"Copy on fragmentation","show":"Copy on fragmentation: No","field":"ip.opt.type.copy","value":"0","offset":38,"length":1},
          {"name":"Class","show":"Class: Control (0)","field":"ip.opt.type.class","value":"0","offset":38,"length":1},
          {"name":"Number","show":"Number: No-Operation (NOP) (1)","field":"ip.opt.type.number","value":"1","offset":38,"length":1}
        ]}
      ]},
      {"name":"End of Options List (EOL)","offset":39,"length":1,"children":[
        {"name":"Type","show":"Type: 0","field":"ip.opt.type","value":"0","offset":39,"length":1,"children":[
          {"name":"Copy on fragmentation","show":"Copy on fragmentation: No","field":"ip.opt.type.copy","value":"0","offset":39,"length":1},
          {"name":"Class","show":"Class: Control (0)","field":"ip.opt.type.class","value":"0","offset":39,"length":1},
          {"name":"Number","show":"Number: End of Option List (EOL) (0)","field":"ip.opt.type.number","value":"0","offset":39,"length":1}
        ]}
      ]}
    ]}
  ]}
}
```

`internal/prototree/ip6_test.go`（完整文件）：

```go
package prototree

import (
	"testing"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestIPv6(t *testing.T) {
	plain := testpackets.IPv6(layers.IPProtocolUDP)
	video := testpackets.IPv6(layers.IPProtocolUDP)
	video.TrafficClass, video.FlowLabel, video.HopLimit = 0xa2, 0x12345, 1
	checkGolden(t, "ipv6.json", []goldenCase{
		{"IPv6 header", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), plain, testpackets.UDP(40000, 40001)), layers.LinkTypeEthernet, "ipv6", 0},
		{"Traffic class and flow label", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), video, testpackets.UDP(40000, 40001)), layers.LinkTypeEthernet, "ipv6", 0},
	})
}
```

`internal/prototree/testdata/ipv6.json`（完整文件）：

```json
{
  "IPv6 header": {"name":"Internet Protocol Version 6","abbr":"ipv6","offset":14,"length":40,"children":[
    {"name":"Version","show":"Version: 6","field":"ipv6.version","value":"6","offset":14,"length":1},
    {"name":"Traffic Class","show":"Traffic Class: 0x00000000 (DSCP: CS0, ECN: Not-ECT)","field":"ipv6.tclass","value":"0x00000000","offset":14,"length":4,"children":[
      {"name":"Differentiated Services Codepoint","show":"Differentiated Services Codepoint: Default (0)","field":"ipv6.tclass.dscp","value":"0","offset":14,"length":4},
      {"name":"Explicit Congestion Notification","show":"Explicit Congestion Notification: Not ECN-Capable Transport (0)","field":"ipv6.tclass.ecn","value":"0","offset":14,"length":4}
    ]},
    {"name":"Flow Label","show":"Flow Label: 0x00000","field":"ipv6.flow","value":"0x00000","offset":14,"length":4},
    {"name":"Payload Length","show":"Payload Length: 8","field":"ipv6.plen","value":"8","offset":18,"length":2},
    {"name":"Next Header","show":"Next Header: UDP (17)","field":"ipv6.nxt","value":"17","offset":20,"length":1},
    {"name":"Hop Limit","show":"Hop Limit: 64","field":"ipv6.hlim","value":"64","offset":21,"length":1},
    {"name":"Source Address","show":"Source Address: 2001:db8::1","field":"ipv6.src","value":"2001:db8::1","offset":22,"length":16},
    {"name":"Destination Address","show":"Destination Address: 2001:db8::2","field":"ipv6.dst","value":"2001:db8::2","offset":38,"length":16}
  ]},
  "Traffic class and flow label": {"name":"Internet Protocol Version 6","abbr":"ipv6","offset":14,"length":40,"children":[
    {"name":"Version","show":"Version: 6","field":"ipv6.version","value":"6","offset":14,"length":1},
    {"name":"Traffic Class","show":"Traffic Class: 0x000000a2 (DSCP: CS5, ECN: ECT(0))","field":"ipv6.tclass","value":"0x000000a2","offset":14,"length":4,"children":[
      {"name":"Differentiated Services Codepoint","show":"Differentiated Services Codepoint: Class Selector 5 (40)","field":"ipv6.tclass.dscp","value":"40","offset":14,"length":4},
      {"name":"Explicit Congestion Notification","show":"Explicit Congestion Notification: ECN-Capable Transport codepoint '10' (2)","field":"ipv6.tclass.ecn","value":"2","offset":14,"length":4}
    ]},
    {"name":"Flow Label","show":"Flow Label: 0x12345","field":"ipv6.flow","value":"0x12345","offset":14,"length":4},
    {"name":"Payload Length","show":"Payload Length: 8","field":"ipv6.plen","value":"8","offset":18,"length":2},
    {"name":"Next Header","show":"Next Header: UDP (17)","field":"ipv6.nxt","value":"17","offset":20,"length":1},
    {"name":"Hop Limit","show":"Hop Limit: 1","field":"ipv6.hlim","value":"1","offset":21,"length":1},
    {"name":"Source Address","show":"Source Address: 2001:db8::1","field":"ipv6.src","value":"2001:db8::1","offset":22,"length":16},
    {"name":"Destination Address","show":"Destination Address: 2001:db8::2","field":"ipv6.dst","value":"2001:db8::2","offset":38,"length":16}
  ]}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/prototree/ -run 'TestIPv4|TestIPv6'`

Expected: FAIL，`TestIPv4` 和 `TestIPv6` 报 `the trees differ from testdata/ipv4.json`、`testdata/ipv6.json`（这两个层还没有专用解码器，节点下是通用字段）。

- [ ] **Step 3: 实现 IPv4**

`internal/prototree/ip4.go`（完整文件）：

```go
package prototree

import (
	"fmt"
	"net"
	"strings"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

func init() {
	decoders[layers.LayerTypeIPv4] = decodeIPv4
}

// ipProtocols names the IP protocol numbers that come up in the captures this tree decodes.
var ipProtocols = map[uint8]string{
	0: "HOPOPT", 1: "ICMP", 2: "IGMP", 4: "IPv4", 6: "TCP", 17: "UDP", 41: "IPv6", 43: "IPv6-Route", 44: "IPv6-Frag",
	46: "RSVP", 47: "GRE", 50: "ESP", 51: "AH", 58: "IPv6-ICMP", 59: "IPv6-NoNxt", 60: "IPv6-Opts", 89: "OSPFIGP",
	94: "IPIP", 97: "ETHERIP", 103: "PIM", 112: "VRRP", 115: "L2TP", 132: "SCTP", 135: "Mobility Header", 136: "UDPLite",
	137: "MPLS-in-IP", 139: "HIP", 140: "Shim6",
}

// ipOptionNames is Wireshark's value table for the number of an IPv4 option.
var ipOptionNames = map[uint8]string{
	0: "End of Option List (EOL)", 1: "No-Operation (NOP)",
	2: "Security", 3: "Loose source route", 4: "Time stamp", 5: "Extended security",
	6: "Commercial IP security option", 7: "Record route", 8: "Stream identifier", 9: "Strict source route",
	11: "MTU probe", 12: "MTU Reply", 18: "Traceroute", 20: "Router Alert", 25: "Quick-Start", 26: "Cilium DSR",
}

var ipOptionClasses = [4]string{"Control", "Reserved for future use", "Debugging and measurement", "Reserved for future use"}

// ipv4Flags are the flag bits of an IPv4 header, the one at bit 15 of the flags-and-offset word first.
var ipv4Flags = []struct {
	bit  uint8
	name string
	id   string
}{{4, "Reserved bit", "ip.flags.rb"}, {2, "Don't fragment", "ip.flags.df"}, {1, "More fragments", "ip.flags.mf"}}

var dscpNames = map[uint8]string{
	0: "Default", 1: "Lower Effort", 8: "Class Selector 1", 10: "Assured Forwarding 11", 12: "Assured Forwarding 12",
	14: "Assured Forwarding 13", 16: "Class Selector 2", 18: "Assured Forwarding 21", 20: "Assured Forwarding 22",
	22: "Assured Forwarding 23", 24: "Class Selector 3", 26: "Assured Forwarding 31", 28: "Assured Forwarding 32",
	30: "Assured Forwarding 33", 32: "Class Selector 4", 34: "Assured Forwarding 41", 36: "Assured Forwarding 42",
	38: "Assured Forwarding 43", 40: "Class Selector 5", 44: "Voice Admit", 46: "Expedited Forwarding", 48: "Class Selector 6",
	56: "Class Selector 7",
}

var dscpShortNames = map[uint8]string{
	0: "CS0", 1: "LE", 8: "CS1", 10: "AF11", 12: "AF12", 14: "AF13", 16: "CS2", 18: "AF21", 20: "AF22", 22: "AF23",
	24: "CS3", 26: "AF31", 28: "AF32", 30: "AF33", 32: "CS4", 34: "AF41", 36: "AF42", 38: "AF43", 40: "CS5",
	44: "VOICE-ADMIT", 46: "EF", 48: "CS6", 56: "CS7",
}

var ecnNames = map[uint8]string{
	0: "Not ECN-Capable Transport", 1: "ECN-Capable Transport codepoint '01'",
	2: "ECN-Capable Transport codepoint '10'", 3: "Congestion Experienced",
}

var ecnShortNames = [4]string{"Not-ECT", "ECT(1)", "ECT(0)", "CE"}

// dsShow is the "(DSCP: …, ECN: …)" Wireshark appends to a differentiated services field.
func dsShow(dscp, ecn uint8) string {
	short, ok := dscpShortNames[dscp]
	if !ok {
		short = "Unknown"
	}
	return " (DSCP: " + short + ", ECN: " + ecnShortNames[ecn] + ")"
}

func decodeIPv4(b *builder) {
	ipv4Fields(b, b.node)
}

// ipv4Fields adds the fields of an IPv4 header that starts where b starts. The ICMP decoders use it for the header
// an error message carries inside it.
func ipv4Fields(b *builder, n *model.Node) {
	if !b.has(0, 20) {
		return
	}
	ihl := int(b.u8(0) & 0x0f)
	if ihl < 5 {
		b.fail(0, "header length %d words is below the minimum of 5", ihl)
		return
	}
	if !b.has(0, ihl*4) {
		return
	}
	version := b.u8(0) >> 4
	b.field(n, 0, 1, "Version", "ip.version", dec(version), dec(version))
	b.field(n, 0, 1, "Header Length", "ip.hdr_len", dec(ihl*4), fmt.Sprintf("%d bytes (%d)", ihl*4, ihl))
	ds := b.u8(1)
	f := b.field(n, 1, 1, "Differentiated Services Field", "ip.dsfield", hexOf(ds, 2), hexOf(ds, 2)+dsShow(ds>>2, ds&0x03))
	dscp, ecn := ds>>2, ds&0x03
	b.field(f, 1, 1, "Differentiated Services Codepoint", "ip.dsfield.dscp", dec(dscp), named(dscpNames, dscp, dec(dscp)))
	b.field(f, 1, 1, "Explicit Congestion Notification", "ip.dsfield.ecn", dec(ecn), named(ecnNames, ecn, dec(ecn)))
	b.field(n, 2, 2, "Total Length", "ip.len", dec(b.u16(2)), dec(b.u16(2)))
	id := b.u16(4)
	b.field(n, 4, 2, "Identification", "ip.id", hexOf(id, 4), hexOf(id, 4)+" ("+dec(id)+")")
	// Wireshark lists the flags that are set only.
	flags := b.u8(6) >> 5
	var set []string
	for _, flag := range ipv4Flags {
		if flags&flag.bit != 0 {
			set = append(set, flag.name)
		}
	}
	show := hexOf(flags, 2)
	if len(set) > 0 {
		show += ", " + strings.Join(set, ", ")
	}
	f = b.field(n, 6, 1, "Flags", "ip.flags", hexOf(flags, 2), show)
	for _, flag := range ipv4Flags {
		if flags&flag.bit != 0 {
			b.field(f, 6, 1, flag.name, flag.id, "1", "Set")
		}
	}
	offset := b.u16(6) & 0x1fff
	// The field counts 8-byte blocks; Wireshark's line is in bytes.
	b.field(n, 6, 2, "Fragment Offset", "ip.frag_offset", dec(offset), dec(offset*8))
	b.field(n, 8, 1, "Time to Live", "ip.ttl", dec(b.u8(8)), dec(b.u8(8)))
	protocol := b.u8(9)
	b.field(n, 9, 1, "Protocol", "ip.proto", dec(protocol), named(ipProtocols, protocol, dec(protocol)))
	b.field(n, 10, 2, "Header Checksum", "ip.checksum", hexOf(b.u16(10), 4), hexOf(b.u16(10), 4))
	b.field(n, 12, 4, "Source Address", "ip.src", net.IP(b.buf[12:16]).String(), net.IP(b.buf[12:16]).String())
	b.field(n, 16, 4, "Destination Address", "ip.dst", net.IP(b.buf[16:20]).String(), net.IP(b.buf[16:20]).String())
	if ihl > 5 {
		ipv4Options(b, n, ihl*4)
	}
}

// ipv4Options adds the options between the end of the fixed header and at, the end of the header.
func ipv4Options(b *builder, n *model.Node, end int) {
	options := b.group(n, 20, end-20, "Options", fmt.Sprintf("(%d bytes)", end-20))
	var listed []string
	for at := 20; at < end; {
		kind := b.u8(at)
		if kind == 0 || kind == 1 {
			o := b.group(options, at, 1, ipv4OptionName(kind), "")
			ipv4OptionType(b, o, at, kind)
			if kind == 0 {
				break
			}
			at++
			continue
		}
		length := int(b.u8(at + 1))
		if length < 2 || at+length > end {
			b.fail(at, "option %d is %d bytes long, which does not fit into the %d bytes left", kind, length, end-at)
			break
		}
		o := b.group(options, at, length, ipv4OptionName(kind), fmt.Sprintf("(%d bytes)", length))
		ipv4OptionType(b, o, at, kind)
		b.field(o, at+1, 1, "Length", "ip.opt.len", dec(length), dec(length))
		if kind == 20 && length >= 4 {
			alert := b.u16(at + 2)
			b.field(o, at+2, 2, "Router Alert", "ip.opt.ra", dec(alert), ipv4RouterAlert(alert))
		} else if length > 2 {
			data := b.buf[at+2 : at+length]
			b.field(o, at+2, length-2, "Data", "ip.opt.data", colonHex(data), colonHex(data))
		}
		if _, known := ipOptionNames[kind]; known {
			listed = append(listed, o.Name)
		}
		at += length
	}
	if len(listed) > 0 {
		options.Show += ", " + strings.Join(listed, ", ")
	}
}

// ipv4OptionName is the line Wireshark gives an option: its name, or a notice that it is unknown.
func ipv4OptionName(kind uint8) string {
	switch kind {
	case 0:
		return "End of Options List (EOL)"
	case 1:
		return "No Operation (NOP)"
	}
	if name, ok := ipOptionNames[kind]; ok {
		return name
	}
	return fmt.Sprintf("Unknown (0x%02x)", kind)
}

// ipv4OptionType adds the Type byte of the option at at with the three parts Wireshark splits it into.
func ipv4OptionType(b *builder, o *model.Node, at int, kind uint8) {
	t := b.field(o, at, 1, "Type", "ip.opt.type", dec(kind), dec(kind))
	b.field(t, at, 1, "Copy on fragmentation", "ip.opt.type.copy", bit(kind&0x80 != 0), yesNo(kind&0x80 != 0))
	class := kind >> 5 & 3
	b.field(t, at, 1, "Class", "ip.opt.type.class", dec(class), ipOptionClasses[class]+" ("+dec(class)+")")
	number := kind & 0x1f
	b.field(t, at, 1, "Number", "ip.opt.type.number", dec(number), named(ipOptionNames, number, dec(number)))
}

// ipv4RouterAlert shows the value of a Router Alert option the way Wireshark's range table does.
func ipv4RouterAlert(v uint16) string {
	if v == 0 {
		return "Router shall examine packet (0)"
	}
	return "Reserved (" + dec(v) + ")"
}
```

- [ ] **Step 4: 实现 IPv6**

`internal/prototree/ip6.go`（完整文件）：

```go
package prototree

import (
	"net"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

func init() {
	decoders[layers.LayerTypeIPv6] = decodeIPv6
}

func decodeIPv6(b *builder) {
	ipv6Fields(b, b.node)
}

// ipv6Fields adds the fields of an IPv6 header that starts where b starts. The ICMPv6 decoder uses it for the
// header an error message carries inside it.
func ipv6Fields(b *builder, n *model.Node) {
	if !b.has(0, 40) {
		return
	}
	version := b.u8(0) >> 4
	b.field(n, 0, 1, "Version", "ipv6.version", dec(version), dec(version))
	word := b.u32(0)
	class, flow := uint8(word>>20)&0xff, word&0xfffff
	f := b.field(n, 0, 4, "Traffic Class", "ipv6.tclass", hexOf(class, 8), hexOf(class, 8)+dsShow(class>>2, class&0x03))
	dscp, ecn := class>>2, class&0x03
	b.field(f, 0, 4, "Differentiated Services Codepoint", "ipv6.tclass.dscp", dec(dscp), named(dscpNames, dscp, dec(dscp)))
	b.field(f, 0, 4, "Explicit Congestion Notification", "ipv6.tclass.ecn", dec(ecn), named(ecnNames, ecn, dec(ecn)))
	b.field(n, 0, 4, "Flow Label", "ipv6.flow", hexOf(flow, 5), hexOf(flow, 5))
	b.field(n, 4, 2, "Payload Length", "ipv6.plen", dec(b.u16(4)), dec(b.u16(4)))
	next := b.u8(6)
	b.field(n, 6, 1, "Next Header", "ipv6.nxt", dec(next), named(ipProtocols, next, dec(next)))
	b.field(n, 7, 1, "Hop Limit", "ipv6.hlim", dec(b.u8(7)), dec(b.u8(7)))
	src, dst := net.IP(b.buf[8:24]).String(), net.IP(b.buf[24:40]).String()
	b.field(n, 8, 16, "Source Address", "ipv6.src", src, src)
	b.field(n, 24, 16, "Destination Address", "ipv6.dst", dst, dst)
}
```

- [ ] **Step 5: 运行测试，确认通过**

Run: `go test ./internal/prototree/ -run . -v`

Expected: PASS（`prototree` 包 18 个测试，新增 `TestIPv4`、`TestIPv6`）。

- [ ] **Step 6: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 7: 提交**

```bash
git add internal/prototree/ip4.go internal/prototree/ip4_test.go internal/prototree/testdata/ipv4.json internal/prototree/ip6.go internal/prototree/ip6_test.go internal/prototree/testdata/ipv6.json
git commit -m "feat: decode IPv4 and IPv6 headers into fields"
```

---

### Task 4: Linux SLL、SLL2、回环与 ARP

**Files:**
- Create: `internal/prototree/sll.go`
- Create: `internal/prototree/sll_test.go`
- Create: `internal/prototree/testdata/sll.json`
- Create: `internal/prototree/testdata/loopback.json`
- Create: `internal/prototree/arp.go`
- Create: `internal/prototree/arp_test.go`
- Create: `internal/prototree/testdata/arp.json`

**Interfaces:**
- Consumes: 任务 1 的构造器，任务 2 的 `checkGolden`、`etherType`。
- Produces: `decodeLinuxSLL`、`decodeLinuxSLL2`、`decodeLoopback`（`sll.go`）；`decodeARP`（`arp.go`）；`arpHwTypes`（ARP 硬件类型表，SLL 的地址类型字段也用）、`arpOpcodes`。

字段和显示按 Wireshark 的 `packet-sll.c`、`packet-null.c`、`packet-arp.c`。SLL 的协议字段分三种：不大于 1536 是 Linux 内部协议类型（`sll.ltype`），GRE 的两种硬件类型下是 GRE 协议类型（`sll.gretype`），其余是 EtherType（`sll.etype`）。源地址按长度显示成 MAC（`sll.src.eth`）、IPv4 地址（`sll.src.ipv4`）或字节（`sll.src.other`，长度超过 8 时显示前 8 字节），没用满的 8 字节是 `sll.unused`。ARP 的发送方和目标地址按硬件类型和协议类型选择标识符：以太网和 IEEE 802 的 6 字节地址是 `arp.src.hw_mac`（`Sender MAC address`），IPv4 协议地址是 `arp.src.proto_ipv4`（`Sender IP address`），其余是字节。

- [ ] **Step 1: 写失败的测试**

`internal/prototree/sll_test.go`（完整文件）：

```go
package prototree

import (
	"encoding/binary"
	"testing"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestLinuxSLL(t *testing.T) {
	payload := testpackets.Build(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(1, 2))
	mac := []byte{0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33}
	// sllHeader builds the 16-byte Linux cooked capture v1 header around the payload.
	sllHeader := func(pkt, hatype uint16, addr []byte, et layers.EthernetType) []byte {
		head := make([]byte, 16)
		binary.BigEndian.PutUint16(head[0:2], pkt)
		binary.BigEndian.PutUint16(head[2:4], hatype)
		binary.BigEndian.PutUint16(head[4:6], uint16(len(addr)))
		copy(head[6:], addr)
		binary.BigEndian.PutUint16(head[14:16], uint16(et))
		return append(head, payload...)
	}
	// sll2Header builds the 20-byte Linux cooked capture v2 header around the payload.
	sll2Header := func(pkt uint8, addr []byte, et layers.EthernetType) []byte {
		head := make([]byte, 20)
		binary.BigEndian.PutUint16(head[0:2], uint16(et))
		binary.BigEndian.PutUint32(head[4:8], 2)
		binary.BigEndian.PutUint16(head[8:10], 1)
		head[10] = pkt
		head[11] = uint8(len(addr))
		copy(head[12:], addr)
		return append(head, payload...)
	}
	checkGolden(t, "sll.json", []goldenCase{
		{"unicast to us", testpackets.SLL(layers.EthernetTypeIPv4, payload), layers.LinkType(113), "sll", 0},
		{"broadcast", sllHeader(1, 1, mac, layers.EthernetTypeIPv4), layers.LinkType(113), "sll", 0},
		{"sent by us", sllHeader(4, 1, mac, layers.EthernetTypeIPv4), layers.LinkType(113), "sll", 0},
		{"IPv4 source address", sllHeader(0, 1, []byte{10, 0, 0, 1}, layers.EthernetTypeIPv4), layers.LinkType(113), "sll", 0},
		{"8-byte source address", sllHeader(0, 1, []byte{0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33, 0x44, 0x55}, layers.EthernetTypeIPv4), layers.LinkType(113), "sll", 0},
		{"802.3 protocol type", sllHeader(0, 1, mac, layers.EthernetType(0x0001)), layers.LinkType(113), "sll", 0},
		{"Linux cooked capture v2", testpackets.SLL2(layers.EthernetTypeIPv4, payload), layers.LinkType(276), "sll2", 0},
		{"v2 multicast", sll2Header(2, mac, layers.EthernetTypeIPv4), layers.LinkType(276), "sll2", 0},
	})
}

func TestLoopback(t *testing.T) {
	ipv4 := testpackets.Build(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(1, 2))
	ipv6 := testpackets.Build(testpackets.IPv6(layers.IPProtocolTCP), testpackets.TCP(1, 2))
	checkGolden(t, "loopback.json", []goldenCase{
		{"IPv4", testpackets.Loopback(2, ipv4), layers.LinkType(0), "null", 0},
		{"IPv6 (Linux)", testpackets.Loopback(24, ipv6), layers.LinkType(0), "null", 0},
		{"IPv6 (FreeBSD)", testpackets.Loopback(28, ipv6), layers.LinkType(0), "null", 0},
		{"IPv6 (Darwin)", testpackets.Loopback(30, ipv6), layers.LinkType(0), "null", 0},
	})
}
```

`internal/prototree/testdata/sll.json`（完整文件）：

```json
{
  "unicast to us": {"name":"Linux cooked capture","abbr":"sll","offset":0,"length":16,"children":[
    {"name":"Packet type","show":"Packet type: Unicast to us (0)","field":"sll.pkttype","value":"0","offset":0,"length":2},
    {"name":"Link-layer address type","show":"Link-layer address type: Ethernet (1)","field":"sll.hatype","value":"1","offset":2,"length":2},
    {"name":"Link-layer address length","show":"Link-layer address length: 6","field":"sll.halen","value":"6","offset":4,"length":2},
    {"name":"Source","show":"Source: b8:27:eb:11:22:33","field":"sll.src.eth","value":"b8:27:eb:11:22:33","offset":6,"length":6},
    {"name":"Unused","show":"Unused: 00:00","field":"sll.unused","value":"00:00","offset":12,"length":2},
    {"name":"Protocol","show":"Protocol: IPv4 (0x0800)","field":"sll.etype","value":"0x0800","offset":14,"length":2}
  ]},
  "broadcast": {"name":"Linux cooked capture","abbr":"sll","offset":0,"length":16,"children":[
    {"name":"Packet type","show":"Packet type: Broadcast (1)","field":"sll.pkttype","value":"1","offset":0,"length":2},
    {"name":"Link-layer address type","show":"Link-layer address type: Ethernet (1)","field":"sll.hatype","value":"1","offset":2,"length":2},
    {"name":"Link-layer address length","show":"Link-layer address length: 6","field":"sll.halen","value":"6","offset":4,"length":2},
    {"name":"Source","show":"Source: b8:27:eb:11:22:33","field":"sll.src.eth","value":"b8:27:eb:11:22:33","offset":6,"length":6},
    {"name":"Unused","show":"Unused: 00:00","field":"sll.unused","value":"00:00","offset":12,"length":2},
    {"name":"Protocol","show":"Protocol: IPv4 (0x0800)","field":"sll.etype","value":"0x0800","offset":14,"length":2}
  ]},
  "sent by us": {"name":"Linux cooked capture","abbr":"sll","offset":0,"length":16,"children":[
    {"name":"Packet type","show":"Packet type: Sent by us (4)","field":"sll.pkttype","value":"4","offset":0,"length":2},
    {"name":"Link-layer address type","show":"Link-layer address type: Ethernet (1)","field":"sll.hatype","value":"1","offset":2,"length":2},
    {"name":"Link-layer address length","show":"Link-layer address length: 6","field":"sll.halen","value":"6","offset":4,"length":2},
    {"name":"Source","show":"Source: b8:27:eb:11:22:33","field":"sll.src.eth","value":"b8:27:eb:11:22:33","offset":6,"length":6},
    {"name":"Unused","show":"Unused: 00:00","field":"sll.unused","value":"00:00","offset":12,"length":2},
    {"name":"Protocol","show":"Protocol: IPv4 (0x0800)","field":"sll.etype","value":"0x0800","offset":14,"length":2}
  ]},
  "IPv4 source address": {"name":"Linux cooked capture","abbr":"sll","offset":0,"length":16,"children":[
    {"name":"Packet type","show":"Packet type: Unicast to us (0)","field":"sll.pkttype","value":"0","offset":0,"length":2},
    {"name":"Link-layer address type","show":"Link-layer address type: Ethernet (1)","field":"sll.hatype","value":"1","offset":2,"length":2},
    {"name":"Link-layer address length","show":"Link-layer address length: 4","field":"sll.halen","value":"4","offset":4,"length":2},
    {"name":"Source","show":"Source: 10.0.0.1","field":"sll.src.ipv4","value":"10.0.0.1","offset":6,"length":4},
    {"name":"Unused","show":"Unused: 00:00:00:00","field":"sll.unused","value":"00:00:00:00","offset":10,"length":4},
    {"name":"Protocol","show":"Protocol: IPv4 (0x0800)","field":"sll.etype","value":"0x0800","offset":14,"length":2}
  ]},
  "8-byte source address": {"name":"Linux cooked capture","abbr":"sll","offset":0,"length":16,"children":[
    {"name":"Packet type","show":"Packet type: Unicast to us (0)","field":"sll.pkttype","value":"0","offset":0,"length":2},
    {"name":"Link-layer address type","show":"Link-layer address type: Ethernet (1)","field":"sll.hatype","value":"1","offset":2,"length":2},
    {"name":"Link-layer address length","show":"Link-layer address length: 8","field":"sll.halen","value":"8","offset":4,"length":2},
    {"name":"Source","show":"Source: b8:27:eb:11:22:33:44:55","field":"sll.src.other","value":"b8:27:eb:11:22:33:44:55","offset":6,"length":8},
    {"name":"Protocol","show":"Protocol: IPv4 (0x0800)","field":"sll.etype","value":"0x0800","offset":14,"length":2}
  ]},
  "802.3 protocol type": {"name":"Linux cooked capture","abbr":"sll","offset":0,"length":16,"children":[
    {"name":"Packet type","show":"Packet type: Unicast to us (0)","field":"sll.pkttype","value":"0","offset":0,"length":2},
    {"name":"Link-layer address type","show":"Link-layer address type: Ethernet (1)","field":"sll.hatype","value":"1","offset":2,"length":2},
    {"name":"Link-layer address length","show":"Link-layer address length: 6","field":"sll.halen","value":"6","offset":4,"length":2},
    {"name":"Source","show":"Source: b8:27:eb:11:22:33","field":"sll.src.eth","value":"b8:27:eb:11:22:33","offset":6,"length":6},
    {"name":"Unused","show":"Unused: 00:00","field":"sll.unused","value":"00:00","offset":12,"length":2},
    {"name":"Protocol","show":"Protocol: Raw 802.3 (0x0001)","field":"sll.ltype","value":"0x0001","offset":14,"length":2}
  ]},
  "Linux cooked capture v2": {"name":"Linux cooked capture v2","abbr":"sll2","offset":0,"length":20,"children":[
    {"name":"Protocol","show":"Protocol: IPv4 (0x0800)","field":"sll.etype","value":"0x0800","offset":0,"length":2},
    {"name":"Reserved","show":"Reserved: 00:00","field":"sll.reserved","value":"00:00","offset":2,"length":2},
    {"name":"Interface index","show":"Interface index: 1","field":"sll.ifindex","value":"1","offset":4,"length":4},
    {"name":"Link-layer address type","show":"Link-layer address type: Ethernet (1)","field":"sll.hatype","value":"1","offset":8,"length":2},
    {"name":"Packet type","show":"Packet type: Unicast to us (0)","field":"sll.pkttype","value":"0","offset":10,"length":1},
    {"name":"Link-layer address length","show":"Link-layer address length: 6","field":"sll.halen","value":"6","offset":11,"length":1},
    {"name":"Source","show":"Source: b8:27:eb:11:22:33","field":"sll.src.eth","value":"b8:27:eb:11:22:33","offset":12,"length":6},
    {"name":"Unused","show":"Unused: 00:00","field":"sll.unused","value":"00:00","offset":18,"length":2}
  ]},
  "v2 multicast": {"name":"Linux cooked capture v2","abbr":"sll2","offset":0,"length":20,"children":[
    {"name":"Protocol","show":"Protocol: IPv4 (0x0800)","field":"sll.etype","value":"0x0800","offset":0,"length":2},
    {"name":"Reserved","show":"Reserved: 00:00","field":"sll.reserved","value":"00:00","offset":2,"length":2},
    {"name":"Interface index","show":"Interface index: 2","field":"sll.ifindex","value":"2","offset":4,"length":4},
    {"name":"Link-layer address type","show":"Link-layer address type: Ethernet (1)","field":"sll.hatype","value":"1","offset":8,"length":2},
    {"name":"Packet type","show":"Packet type: Multicast (2)","field":"sll.pkttype","value":"2","offset":10,"length":1},
    {"name":"Link-layer address length","show":"Link-layer address length: 6","field":"sll.halen","value":"6","offset":11,"length":1},
    {"name":"Source","show":"Source: b8:27:eb:11:22:33","field":"sll.src.eth","value":"b8:27:eb:11:22:33","offset":12,"length":6},
    {"name":"Unused","show":"Unused: 00:00","field":"sll.unused","value":"00:00","offset":18,"length":2}
  ]}
}
```

`internal/prototree/testdata/loopback.json`（完整文件）：

```json
{
  "IPv4": {"name":"Null/Loopback","abbr":"null","offset":0,"length":4,"children":[
    {"name":"Family","show":"Family: IP (2)","field":"null.family","value":"2","offset":0,"length":4}
  ]},
  "IPv6 (Linux)": {"name":"Null/Loopback","abbr":"null","offset":0,"length":4,"children":[
    {"name":"Family","show":"Family: IPv6 (24)","field":"null.family","value":"24","offset":0,"length":4}
  ]},
  "IPv6 (FreeBSD)": {"name":"Null/Loopback","abbr":"null","offset":0,"length":4,"children":[
    {"name":"Family","show":"Family: IPv6 (28)","field":"null.family","value":"28","offset":0,"length":4}
  ]},
  "IPv6 (Darwin)": {"name":"Null/Loopback","abbr":"null","offset":0,"length":4,"children":[
    {"name":"Family","show":"Family: IPv6 (30)","field":"null.family","value":"30","offset":0,"length":4}
  ]}
}
```

`internal/prototree/arp_test.go`（完整文件）：

```go
package prototree

import (
	"testing"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestARP(t *testing.T) {
	checkGolden(t, "arp.json", []goldenCase{
		{"request", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()), layers.LinkTypeEthernet, "arp", 0},
		{"reply", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPReply()), layers.LinkTypeEthernet, "arp", 0},
		{"reverse request", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP),
			&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4, Operation: 3,
				SourceHwAddress:   []byte{0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33},
				SourceProtAddress: []byte{10, 0, 0, 1},
				DstHwAddress:      []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff},
				DstProtAddress:    []byte{10, 0, 0, 2}}), layers.LinkTypeEthernet, "arp", 0},
		{"8-byte hardware addresses", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP),
			&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, Operation: 1,
				SourceHwAddress:   []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02},
				SourceProtAddress: []byte{10, 0, 0, 1},
				DstHwAddress:      []byte{0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33, 0x03, 0x04},
				DstProtAddress:    []byte{10, 0, 0, 2}}), layers.LinkTypeEthernet, "arp", 0},
	})
}
```

`internal/prototree/testdata/arp.json`（完整文件）：

```json
{
  "request": {"name":"Address Resolution Protocol","abbr":"arp","offset":14,"length":28,"children":[
    {"name":"Hardware type","show":"Hardware type: Ethernet (1)","field":"arp.hw.type","value":"1","offset":14,"length":2},
    {"name":"Protocol type","show":"Protocol type: IPv4 (0x0800)","field":"arp.proto.type","value":"0x0800","offset":16,"length":2},
    {"name":"Hardware size","show":"Hardware size: 6","field":"arp.hw.size","value":"6","offset":18,"length":1},
    {"name":"Protocol size","show":"Protocol size: 4","field":"arp.proto.size","value":"4","offset":19,"length":1},
    {"name":"Opcode","show":"Opcode: request (1)","field":"arp.opcode","value":"1","offset":20,"length":2},
    {"name":"Sender MAC address","show":"Sender MAC address: b8:27:eb:11:22:33","field":"arp.src.hw_mac","value":"b8:27:eb:11:22:33","offset":22,"length":6},
    {"name":"Sender IP address","show":"Sender IP address: 10.0.0.1","field":"arp.src.proto_ipv4","value":"10.0.0.1","offset":28,"length":4},
    {"name":"Target MAC address","show":"Target MAC address: 00:00:00:00:00:00","field":"arp.dst.hw_mac","value":"00:00:00:00:00:00","offset":32,"length":6},
    {"name":"Target IP address","show":"Target IP address: 10.0.0.9","field":"arp.dst.proto_ipv4","value":"10.0.0.9","offset":38,"length":4}
  ]},
  "reply": {"name":"Address Resolution Protocol","abbr":"arp","offset":14,"length":28,"children":[
    {"name":"Hardware type","show":"Hardware type: Ethernet (1)","field":"arp.hw.type","value":"1","offset":14,"length":2},
    {"name":"Protocol type","show":"Protocol type: IPv4 (0x0800)","field":"arp.proto.type","value":"0x0800","offset":16,"length":2},
    {"name":"Hardware size","show":"Hardware size: 6","field":"arp.hw.size","value":"6","offset":18,"length":1},
    {"name":"Protocol size","show":"Protocol size: 4","field":"arp.proto.size","value":"4","offset":19,"length":1},
    {"name":"Opcode","show":"Opcode: reply (2)","field":"arp.opcode","value":"2","offset":20,"length":2},
    {"name":"Sender MAC address","show":"Sender MAC address: aa:bb:cc:dd:ee:ff","field":"arp.src.hw_mac","value":"aa:bb:cc:dd:ee:ff","offset":22,"length":6},
    {"name":"Sender IP address","show":"Sender IP address: 10.0.0.9","field":"arp.src.proto_ipv4","value":"10.0.0.9","offset":28,"length":4},
    {"name":"Target MAC address","show":"Target MAC address: b8:27:eb:11:22:33","field":"arp.dst.hw_mac","value":"b8:27:eb:11:22:33","offset":32,"length":6},
    {"name":"Target IP address","show":"Target IP address: 10.0.0.1","field":"arp.dst.proto_ipv4","value":"10.0.0.1","offset":38,"length":4}
  ]},
  "reverse request": {"name":"Address Resolution Protocol","abbr":"arp","offset":14,"length":28,"children":[
    {"name":"Hardware type","show":"Hardware type: Ethernet (1)","field":"arp.hw.type","value":"1","offset":14,"length":2},
    {"name":"Protocol type","show":"Protocol type: IPv4 (0x0800)","field":"arp.proto.type","value":"0x0800","offset":16,"length":2},
    {"name":"Hardware size","show":"Hardware size: 6","field":"arp.hw.size","value":"6","offset":18,"length":1},
    {"name":"Protocol size","show":"Protocol size: 4","field":"arp.proto.size","value":"4","offset":19,"length":1},
    {"name":"Opcode","show":"Opcode: reverse request (3)","field":"arp.opcode","value":"3","offset":20,"length":2},
    {"name":"Sender MAC address","show":"Sender MAC address: b8:27:eb:11:22:33","field":"arp.src.hw_mac","value":"b8:27:eb:11:22:33","offset":22,"length":6},
    {"name":"Sender IP address","show":"Sender IP address: 10.0.0.1","field":"arp.src.proto_ipv4","value":"10.0.0.1","offset":28,"length":4},
    {"name":"Target MAC address","show":"Target MAC address: aa:bb:cc:dd:ee:ff","field":"arp.dst.hw_mac","value":"aa:bb:cc:dd:ee:ff","offset":32,"length":6},
    {"name":"Target IP address","show":"Target IP address: 10.0.0.2","field":"arp.dst.proto_ipv4","value":"10.0.0.2","offset":38,"length":4}
  ]},
  "8-byte hardware addresses": {"name":"Address Resolution Protocol","abbr":"arp","offset":14,"length":32,"children":[
    {"name":"Hardware type","show":"Hardware type: Ethernet (1)","field":"arp.hw.type","value":"1","offset":14,"length":2},
    {"name":"Protocol type","show":"Protocol type: IPv4 (0x0800)","field":"arp.proto.type","value":"0x0800","offset":16,"length":2},
    {"name":"Hardware size","show":"Hardware size: 8","field":"arp.hw.size","value":"8","offset":18,"length":1},
    {"name":"Protocol size","show":"Protocol size: 4","field":"arp.proto.size","value":"4","offset":19,"length":1},
    {"name":"Opcode","show":"Opcode: request (1)","field":"arp.opcode","value":"1","offset":20,"length":2},
    {"name":"Sender hardware address","show":"Sender hardware address: aa:bb:cc:dd:ee:ff:01:02","field":"arp.src.hw","value":"aa:bb:cc:dd:ee:ff:01:02","offset":22,"length":8},
    {"name":"Sender IP address","show":"Sender IP address: 10.0.0.1","field":"arp.src.proto_ipv4","value":"10.0.0.1","offset":30,"length":4},
    {"name":"Target hardware address","show":"Target hardware address: b8:27:eb:11:22:33:03:04","field":"arp.dst.hw","value":"b8:27:eb:11:22:33:03:04","offset":34,"length":8},
    {"name":"Target IP address","show":"Target IP address: 10.0.0.2","field":"arp.dst.proto_ipv4","value":"10.0.0.2","offset":42,"length":4}
  ]}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/prototree/ -run 'TestLinuxSLL|TestLoopback|TestARP'`

Expected: FAIL，三个测试报 `the trees differ from testdata/sll.json`、`testdata/loopback.json`、`testdata/arp.json`。

- [ ] **Step 3: 实现 SLL、SLL2 与回环**

`internal/prototree/sll.go`（完整文件）：

```go
package prototree

import (
	"net"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

func init() {
	decoders[layers.LayerTypeLinuxSLL] = decodeLinuxSLL
	decoders[layers.LayerTypeLinuxSLL2] = decodeLinuxSLL2
	decoders[layers.LayerTypeLoopback] = decodeLoopback
}

var sllPacketTypes = map[uint16]string{
	0: "Unicast to us", 1: "Broadcast", 2: "Multicast", 3: "Unicast to another host", 4: "Sent by us",
}

var sllLTypes = map[uint16]string{
	0x0001: "Raw 802.3", 0x0003: "Ethernet", 0x0004: "802.2 LLC", 0x0007: "PPP (HDLC)", 0x000c: "CAN",
	0x000d: "CAN FD", 0x0017: "IrDA LAP", 0x00f5: "ISI", 0x00f6: "IEEE 802.15.4", 0x00fa: "MCTP",
}

var loopbackFamilies = map[uint32]string{
	2: "IP", 7: "OSI", 16: "Appletalk", 23: "Netware IPX/SPX", 24: "IPv6", 28: "IPv6", 30: "IPv6",
}

func decodeLinuxSLL(b *builder) {
	if !b.has(0, 16) {
		return
	}
	n := b.node
	pktType := b.u16(0)
	b.field(n, 0, 2, "Packet type", "sll.pkttype", dec(pktType), named(sllPacketTypes, pktType, dec(pktType)))
	hatype := b.u16(2)
	b.field(n, 2, 2, "Link-layer address type", "sll.hatype", dec(hatype), named(arpHwTypes, hatype, dec(hatype)))
	halen := int(b.u16(4))
	b.field(n, 4, 2, "Link-layer address length", "sll.halen", dec(b.u16(4)), dec(b.u16(4)))
	sllAddress(b, n, 6, halen)
	sllProtocol(b, n, 14, hatype)
}

func decodeLinuxSLL2(b *builder) {
	if !b.has(0, 20) {
		return
	}
	n := b.node
	hatype := b.u16(8)
	sllProtocol(b, n, 0, hatype)
	reserved := colonHex(b.bytes(2, 2))
	b.field(n, 2, 2, "Reserved", "sll.reserved", reserved, reserved)
	ifindex := b.u32(4)
	b.field(n, 4, 4, "Interface index", "sll.ifindex", dec(ifindex), dec(ifindex))
	b.field(n, 8, 2, "Link-layer address type", "sll.hatype", dec(hatype), named(arpHwTypes, hatype, dec(hatype)))
	pktType := uint16(b.u8(10))
	b.field(n, 10, 1, "Packet type", "sll.pkttype", dec(pktType), named(sllPacketTypes, pktType, dec(pktType)))
	halen := int(b.u8(11))
	b.field(n, 11, 1, "Link-layer address length", "sll.halen", dec(b.u8(11)), dec(b.u8(11)))
	sllAddress(b, n, 12, halen)
}

// sllAddress adds the Source field for a link-layer address of halen bytes at at, and the Unused bytes that follow
// within the fixed 8-byte address window.
func sllAddress(b *builder, n *model.Node, at, halen int) {
	switch {
	case halen == 0:
	case halen == 4:
		addr := net.IP(b.bytes(at, 4)).String()
		b.field(n, at, 4, "Source", "sll.src.ipv4", addr, addr)
	case halen == 6:
		mac := net.HardwareAddr(b.bytes(at, 6)).String()
		b.field(n, at, 6, "Source", "sll.src.eth", mac, mac)
	default:
		// The address field is 8 bytes wide; Wireshark shows 8 bytes of a longer address too.
		size := min(halen, 8)
		raw := b.bytes(at, size)
		b.field(n, at, size, "Source", "sll.src.other", colonHex(raw), colonHex(raw))
	}
	if halen < 8 {
		raw := b.bytes(at+halen, 8-halen)
		b.field(n, at+halen, 8-halen, "Unused", "sll.unused", colonHex(raw), colonHex(raw))
	}
}

// sllProtocol adds the Protocol field at at: a Linux internal protocol type when the value is small, a GRE protocol
// type for the GRE hardware types, and an EtherType otherwise.
func sllProtocol(b *builder, n *model.Node, at int, hatype uint16) {
	t := b.u16(at)
	switch {
	case t <= 1536:
		b.field(n, at, 2, "Protocol", "sll.ltype", hexOf(t, 4), named(sllLTypes, t, hexOf(t, 4)))
	case hatype == 778 || hatype == 823:
		b.field(n, at, 2, "Protocol", "sll.gretype", hexOf(t, 4), etherType(t))
	default:
		b.field(n, at, 2, "Protocol", "sll.etype", hexOf(t, 4), etherType(t))
	}
}

func decodeLoopback(b *builder) {
	if !b.has(0, 4) {
		return
	}
	n := b.node
	// The family word is host byte order; gopacket reads it big-endian when the first two bytes are zero.
	family := uint32(b.buf[0]) | uint32(b.buf[1])<<8 | uint32(b.buf[2])<<16 | uint32(b.buf[3])<<24
	if b.buf[0] == 0 && b.buf[1] == 0 {
		family = b.u32(0)
	}
	b.field(n, 0, 4, "Family", "null.family", dec(family), named(loopbackFamilies, family, dec(family)))
}
```

- [ ] **Step 4: 实现 ARP**

`internal/prototree/arp.go`（完整文件）：

```go
package prototree

import (
	"net"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

func init() {
	decoders[layers.LayerTypeARP] = decodeARP
}

// arpHwTypes names the ARP hardware types the way Wireshark does; its table is longer.
var arpHwTypes = map[uint16]string{
	0: "NET/ROM pseudo", 1: "Ethernet", 2: "Experimental Ethernet", 3: "AX.25", 6: "IEEE 802", 7: "ARCNET",
	15: "Frame Relay DLCI", 16: "ATM", 17: "HDLC", 18: "Fibre Channel", 19: "ATM (RFC 2225)", 20: "Serial Line",
	23: "Metricom STRIP", 24: "IEEE 1394.1995", 27: "EUI-64", 32: "InfiniBand", 512: "PPP", 518: "Raw HDLC",
	519: "Raw IP", 772: "Loopback", 778: "GRE over IP", 800: "Magic type ident for TR", 801: "IEEE 802.11",
	802: "IEEE 802.11 + Prism2 header", 803: "IEEE 802.11 + radiotap header", 804: "IEEE 802.15.4",
	823: "GRE over IPv6", 824: "Netlink", 0xfffe: "zero header length",
}

var arpOpcodes = map[uint16]string{
	0: "reserved", 1: "request", 2: "reply", 3: "reverse request", 4: "reverse reply", 5: "drarp request",
	6: "drarp reply", 7: "drarp error", 8: "inverse request", 9: "inverse reply", 10: "arp nak",
	11: "mars request", 12: "mars multi", 13: "mars mserv", 14: "mars join", 15: "mars leave", 16: "mars nak",
	17: "mars unserv", 18: "mars sjoin", 19: "mars sleave", 20: "mars grouplist request", 21: "mars grouplist reply",
	22: "mars redirect map", 23: "mapos unarp", 24: "experimental 1", 25: "experimental 2", 65535: "reserved",
}

func decodeARP(b *builder) {
	if !b.has(0, 8) {
		return
	}
	n := b.node
	hwType := b.u16(0)
	b.field(n, 0, 2, "Hardware type", "arp.hw.type", dec(hwType), named(arpHwTypes, hwType, dec(hwType)))
	protoType := b.u16(2)
	b.field(n, 2, 2, "Protocol type", "arp.proto.type", hexOf(protoType, 4), etherType(protoType))
	hln := int(b.u8(4))
	b.field(n, 4, 1, "Hardware size", "arp.hw.size", dec(b.u8(4)), dec(b.u8(4)))
	pln := int(b.u8(5))
	b.field(n, 5, 1, "Protocol size", "arp.proto.size", dec(b.u8(5)), dec(b.u8(5)))
	op := b.u16(6)
	b.field(n, 6, 2, "Opcode", "arp.opcode", dec(op), named(arpOpcodes, op, dec(op)))
	if !b.has(8, 2*hln+2*pln) {
		return
	}
	etherAddr := hwType == 1 || hwType == 6
	ipAddr := (protoType == 0x0800 || protoType == 0xcc) && pln == 4
	arpHardwareAddress(b, n, 8, hln, etherAddr, "Sender", "src")
	arpProtocolAddress(b, n, 8+hln, pln, ipAddr, "Sender", "src")
	arpHardwareAddress(b, n, 8+hln+pln, hln, etherAddr, "Target", "dst")
	arpProtocolAddress(b, n, 8+2*hln+pln, pln, ipAddr, "Target", "dst")
}

func arpHardwareAddress(b *builder, n *model.Node, at, size int, ether bool, side, dir string) {
	if size == 0 {
		return
	}
	if ether && size == 6 {
		mac := net.HardwareAddr(b.bytes(at, size)).String()
		b.field(n, at, size, side+" MAC address", "arp."+dir+".hw_mac", mac, mac)
		return
	}
	raw := b.bytes(at, size)
	b.field(n, at, size, side+" hardware address", "arp."+dir+".hw", colonHex(raw), colonHex(raw))
}

func arpProtocolAddress(b *builder, n *model.Node, at, size int, ip bool, side, dir string) {
	if size == 0 {
		return
	}
	if ip {
		addr := net.IP(b.bytes(at, size)).String()
		b.field(n, at, size, side+" IP address", "arp."+dir+".proto_ipv4", addr, addr)
		return
	}
	raw := b.bytes(at, size)
	b.field(n, at, size, side+" protocol address", "arp."+dir+".proto", colonHex(raw), colonHex(raw))
}
```

- [ ] **Step 5: 运行测试，确认通过**

Run: `go test ./internal/prototree/ -run . -v`

Expected: PASS（`prototree` 包 21 个测试，新增 `TestLinuxSLL`、`TestLoopback`、`TestARP`）。

- [ ] **Step 6: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 7: 提交**

```bash
git add internal/prototree/sll.go internal/prototree/sll_test.go internal/prototree/testdata/sll.json internal/prototree/testdata/loopback.json internal/prototree/arp.go internal/prototree/arp_test.go internal/prototree/testdata/arp.json
git commit -m "feat: decode Linux cooked capture, loopback and ARP headers"
```

---

### Task 5: IPv6 扩展头

**Files:**
- Create: `internal/prototree/ip6ext.go`
- Create: `internal/prototree/ip6ext_test.go`
- Create: `internal/prototree/testdata/ipv6options.json`
- Create: `internal/prototree/testdata/ipv6routing.json`
- Create: `internal/prototree/testdata/ipv6fragment.json`

**Interfaces:**
- Consumes: 任务 1 的构造器，任务 2 的 `checkGolden`，任务 3 的 `ipProtocols`。
- Produces: `decodeHopByHop`、`decodeDestinationOptions`、`decodeRouting`、`decodeFragment`；`routerAlerts`；测试辅助函数 `behindExtension(next layers.IPProtocol, header, rest []byte) []byte`（把一个扩展头放在 Ethernet 和 IPv6 头之后）。

字段和显示按 Wireshark 的 `packet-ipv6.c`。Hop-by-Hop 和 Destination Options：Next Header、Length（`1 (16 bytes)`），然后每个选项一个节点，节点的名字是选项的类型名（`Router Alert`、`Unknown IPv6 Option (106)`），下面是 Type（带 Action、May Change、Low-Order Bits 三个子字段）、Length，以及解析出的取值（Router Alert、Tunnel Encapsulation Limit、Jumbo Payload、Home Address）或数据字节。Routing：Next Header、Length、Type、Segments Left，类型 2 给出 Home Address，类型 4（SRH）给出 Last Entry、Flags、Tag 和地址表，其余类型给 Type-Specific Data。Fragment：Next header、Reserved octet、Offset（`185 (1480 bytes)`）、Reserved bits、More Fragments、Identification。

- [ ] **Step 1: 写失败的测试**

`internal/prototree/ip6ext_test.go`（完整文件）：

```go
package prototree

import (
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

// behindExtension puts an extension header between an Ethernet and an IPv6 header and what follows it.
func behindExtension(next layers.IPProtocol, header, rest []byte) []byte {
	return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(next), gopacket.Payload(append(header, rest...)))
}

// address is a 2001:db8:: address that ends with the bytes given.
func address(last ...byte) []byte {
	a := make([]byte, 16)
	copy(a, []byte{0x20, 0x01, 0x0d, 0xb8})
	copy(a[len(a)-len(last):], last)
	return a
}

func TestIPv6Options(t *testing.T) {
	after := testpackets.Build(testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi")))
	home := address(1)
	checkGolden(t, "ipv6options.json", []goldenCase{
		{"hop-by-hop with Pad1, PadN, Router Alert and an unknown option",
			behindExtension(layers.IPProtocolIPv6HopByHop, []byte{17, 1, 0, 1, 2, 0, 0, 5, 2, 0, 0, 0x6a, 2, 0xaa, 0xbb, 0}, after), layers.LinkTypeEthernet, "ipv6_hopopts", 0},
		{"hop-by-hop with Router Alert, Jumbo Payload and PadN",
			behindExtension(layers.IPProtocolIPv6HopByHop, []byte{59, 2, 5, 2, 0, 0, 0xc2, 4, 0, 1, 0, 0, 1, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, nil), layers.LinkTypeEthernet, "ipv6_hopopts", 0},
		{"destination options with a Home Address",
			behindExtension(layers.IPProtocolIPv6Destination, append(append([]byte{17, 2, 0xc9, 16}, home...), 1, 2, 0, 0), after), layers.LinkTypeEthernet, "ipv6_dstopts", 0},
		// gopacket keeps a Destination Options header whose options it cannot read, so this one reaches the decoder.
		{"destination option that runs past the header",
			behindExtension(layers.IPProtocolIPv6Destination, []byte{17, 0, 5, 20, 0, 0, 0, 0}, after), layers.LinkTypeEthernet, "ipv6_dstopts", 0},
	})
}

func TestIPv6OptionsRejectAnOptionThatDoesNotFit(t *testing.T) {
	frame := make([]byte, 62)
	copy(frame[54:], []byte{17, 0, 5, 9, 0, 0, 0, 0})
	node := &model.Node{Name: "IPv6 Hop-by-Hop Option", Abbr: "ipv6_hopopts"}
	b := newBuilder(node, frame, 54, frame[54:])
	decodeHopByHop(b)
	children := b.finish().Children
	last := children[len(children)-1]
	if last.Name != "[Malformed]" || last.Offset != 56 || last.Length != 6 || last.Show != "[Malformed: option 0x05 is 11 bytes long, which does not fit into the 6 bytes left]" {
		t.Errorf("last child = %+v, want [Malformed] covering the option and what follows it", last)
	}
}

func TestIPv6Routing(t *testing.T) {
	home, away := address(1), address(2)
	checkGolden(t, "ipv6routing.json", []goldenCase{
		{"type 2 with a home address", behindExtension(layers.IPProtocolIPv6Routing, append([]byte{59, 2, 2, 1, 0, 0, 0, 0}, home...), nil), layers.LinkTypeEthernet, "ipv6_routing", 0},
		{"segment routing with two segments", behindExtension(layers.IPProtocolIPv6Routing, append(append([]byte{59, 4, 4, 1, 1, 0, 0, 0}, home...), away...), nil), layers.LinkTypeEthernet, "ipv6_routing", 0},
		{"a type without a decoder", behindExtension(layers.IPProtocolIPv6Routing, []byte{59, 1, 99, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}, nil), layers.LinkTypeEthernet, "ipv6_routing", 0},
	})
}

func TestIPv6Fragment(t *testing.T) {
	// blocks is the offset in 8-byte blocks, the way the header carries it: its 13 bits start at bit 15 of the word.
	fragment := func(next layers.IPProtocol, blocks uint16, more bool, id uint32) []byte {
		word := blocks<<3 | uint16(boolByte(more))
		header := []byte{byte(next), 0, byte(word >> 8), byte(word), byte(id >> 24), byte(id >> 16), byte(id >> 8), byte(id)}
		return behindExtension(layers.IPProtocolIPv6Fragment, header, make([]byte, 8))
	}
	checkGolden(t, "ipv6fragment.json", []goldenCase{
		{"first fragment", fragment(layers.IPProtocolUDP, 0, true, 0x12345678), layers.LinkTypeEthernet, "ipv6_frag", 0},
		{"later fragment", fragment(layers.IPProtocolUDP, 185, false, 0xdeadbeef), layers.LinkTypeEthernet, "ipv6_frag", 0},
	})
}

func boolByte(b bool) byte {
	if b {
		return 1
	}
	return 0
}
```

`internal/prototree/testdata/ipv6options.json`（完整文件）：

```json
{
  "hop-by-hop with Pad1, PadN, Router Alert and an unknown option": {"name":"IPv6 Hop-by-Hop Option","abbr":"ipv6_hopopts","offset":54,"length":16,"children":[
    {"name":"Next Header","show":"Next Header: UDP (17)","field":"ipv6.hopopts.nxt","value":"17","offset":54,"length":1},
    {"name":"Length","show":"Length: 1 (16 bytes)","field":"ipv6.hopopts.len","value":"1","offset":55,"length":1},
    {"name":"Pad1","field":"ipv6.opt.pad1","offset":56,"length":1},
    {"name":"PadN","field":"ipv6.opt","offset":57,"length":4,"children":[
      {"name":"Type","show":"Type: PadN (0x01)","field":"ipv6.opt.type","value":"0x01","offset":57,"length":1,"children":[
        {"name":"Action","show":"Action: Skip and continue (0)","field":"ipv6.opt.type.action","value":"0","offset":57,"length":1},
        {"name":"May Change","show":"May Change: No","field":"ipv6.opt.type.change","value":"0","offset":57,"length":1},
        {"name":"Low-Order Bits","show":"Low-Order Bits: 0x01","field":"ipv6.opt.type.rest","value":"0x01","offset":57,"length":1}
      ]},
      {"name":"Length","show":"Length: 2","field":"ipv6.opt.length","value":"2","offset":58,"length":1},
      {"name":"PadN","show":"PadN: 00:00","field":"ipv6.opt.padn","value":"00:00","offset":59,"length":2}
    ]},
    {"name":"Router Alert","field":"ipv6.opt","offset":61,"length":4,"children":[
      {"name":"Type","show":"Type: Router Alert (0x05)","field":"ipv6.opt.type","value":"0x05","offset":61,"length":1,"children":[
        {"name":"Action","show":"Action: Skip and continue (0)","field":"ipv6.opt.type.action","value":"0","offset":61,"length":1},
        {"name":"May Change","show":"May Change: No","field":"ipv6.opt.type.change","value":"0","offset":61,"length":1},
        {"name":"Low-Order Bits","show":"Low-Order Bits: 0x05","field":"ipv6.opt.type.rest","value":"0x05","offset":61,"length":1}
      ]},
      {"name":"Length","show":"Length: 2","field":"ipv6.opt.length","value":"2","offset":62,"length":1},
      {"name":"Router Alert","show":"Router Alert: MLD (0)","field":"ipv6.opt.router_alert","value":"0","offset":63,"length":2}
    ]},
    {"name":"Unknown IPv6 Option (106)","field":"ipv6.opt","offset":65,"length":4,"children":[
      {"name":"Type","show":"Type: Unknown (0x6a)","field":"ipv6.opt.type","value":"0x6a","offset":65,"length":1,"children":[
        {"name":"Action","show":"Action: Discard (1)","field":"ipv6.opt.type.action","value":"1","offset":65,"length":1},
        {"name":"May Change","show":"May Change: Yes","field":"ipv6.opt.type.change","value":"1","offset":65,"length":1},
        {"name":"Low-Order Bits","show":"Low-Order Bits: 0x0a","field":"ipv6.opt.type.rest","value":"0x0a","offset":65,"length":1}
      ]},
      {"name":"Length","show":"Length: 2","field":"ipv6.opt.length","value":"2","offset":66,"length":1},
      {"name":"Data","show":"Data: aa:bb","field":"ipv6.opt.unknown_data","value":"aa:bb","offset":67,"length":2}
    ]},
    {"name":"Pad1","field":"ipv6.opt.pad1","offset":69,"length":1}
  ]},
  "hop-by-hop with Router Alert, Jumbo Payload and PadN": {"name":"IPv6 Hop-by-Hop Option","abbr":"ipv6_hopopts","offset":54,"length":24,"children":[
    {"name":"Next Header","show":"Next Header: IPv6-NoNxt (59)","field":"ipv6.hopopts.nxt","value":"59","offset":54,"length":1},
    {"name":"Length","show":"Length: 2 (24 bytes)","field":"ipv6.hopopts.len","value":"2","offset":55,"length":1},
    {"name":"Router Alert","field":"ipv6.opt","offset":56,"length":4,"children":[
      {"name":"Type","show":"Type: Router Alert (0x05)","field":"ipv6.opt.type","value":"0x05","offset":56,"length":1,"children":[
        {"name":"Action","show":"Action: Skip and continue (0)","field":"ipv6.opt.type.action","value":"0","offset":56,"length":1},
        {"name":"May Change","show":"May Change: No","field":"ipv6.opt.type.change","value":"0","offset":56,"length":1},
        {"name":"Low-Order Bits","show":"Low-Order Bits: 0x05","field":"ipv6.opt.type.rest","value":"0x05","offset":56,"length":1}
      ]},
      {"name":"Length","show":"Length: 2","field":"ipv6.opt.length","value":"2","offset":57,"length":1},
      {"name":"Router Alert","show":"Router Alert: MLD (0)","field":"ipv6.opt.router_alert","value":"0","offset":58,"length":2}
    ]},
    {"name":"Jumbo Payload","field":"ipv6.opt","offset":60,"length":6,"children":[
      {"name":"Type","show":"Type: Jumbo Payload (0xc2)","field":"ipv6.opt.type","value":"0xc2","offset":60,"length":1,"children":[
        {"name":"Action","show":"Action: Discard and send ICMP if not multicast (3)","field":"ipv6.opt.type.action","value":"3","offset":60,"length":1},
        {"name":"May Change","show":"May Change: No","field":"ipv6.opt.type.change","value":"0","offset":60,"length":1},
        {"name":"Low-Order Bits","show":"Low-Order Bits: 0x02","field":"ipv6.opt.type.rest","value":"0x02","offset":60,"length":1}
      ]},
      {"name":"Length","show":"Length: 4","field":"ipv6.opt.length","value":"4","offset":61,"length":1},
      {"name":"Payload Length","show":"Payload Length: 65536","field":"ipv6.opt.jumbo","value":"65536","offset":62,"length":4}
    ]},
    {"name":"PadN","field":"ipv6.opt","offset":66,"length":12,"children":[
      {"name":"Type","show":"Type: PadN (0x01)","field":"ipv6.opt.type","value":"0x01","offset":66,"length":1,"children":[
        {"name":"Action","show":"Action: Skip and continue (0)","field":"ipv6.opt.type.action","value":"0","offset":66,"length":1},
        {"name":"May Change","show":"May Change: No","field":"ipv6.opt.type.change","value":"0","offset":66,"length":1},
        {"name":"Low-Order Bits","show":"Low-Order Bits: 0x01","field":"ipv6.opt.type.rest","value":"0x01","offset":66,"length":1}
      ]},
      {"name":"Length","show":"Length: 10","field":"ipv6.opt.length","value":"10","offset":67,"length":1},
      {"name":"PadN","show":"PadN: 00:00:00:00:00:00:00:00:00:00","field":"ipv6.opt.padn","value":"00:00:00:00:00:00:00:00:00:00","offset":68,"length":10}
    ]}
  ]},
  "destination options with a Home Address": {"name":"IPv6 Destination Options","abbr":"ipv6_dstopts","offset":54,"length":24,"children":[
    {"name":"Next Header","show":"Next Header: UDP (17)","field":"ipv6.dstopts.nxt","value":"17","offset":54,"length":1},
    {"name":"Length","show":"Length: 2 (24 bytes)","field":"ipv6.dstopts.len","value":"2","offset":55,"length":1},
    {"name":"Home Address","field":"ipv6.opt","offset":56,"length":18,"children":[
      {"name":"Type","show":"Type: Home Address (0xc9)","field":"ipv6.opt.type","value":"0xc9","offset":56,"length":1,"children":[
        {"name":"Action","show":"Action: Discard and send ICMP if not multicast (3)","field":"ipv6.opt.type.action","value":"3","offset":56,"length":1},
        {"name":"May Change","show":"May Change: No","field":"ipv6.opt.type.change","value":"0","offset":56,"length":1},
        {"name":"Low-Order Bits","show":"Low-Order Bits: 0x09","field":"ipv6.opt.type.rest","value":"0x09","offset":56,"length":1}
      ]},
      {"name":"Length","show":"Length: 16","field":"ipv6.opt.length","value":"16","offset":57,"length":1},
      {"name":"MIPv6 Home Address","show":"MIPv6 Home Address: 2001:db8::1","field":"ipv6.opt.mipv6.home_address","value":"2001:db8::1","offset":58,"length":16}
    ]},
    {"name":"PadN","field":"ipv6.opt","offset":74,"length":4,"children":[
      {"name":"Type","show":"Type: PadN (0x01)","field":"ipv6.opt.type","value":"0x01","offset":74,"length":1,"children":[
        {"name":"Action","show":"Action: Skip and continue (0)","field":"ipv6.opt.type.action","value":"0","offset":74,"length":1},
        {"name":"May Change","show":"May Change: No","field":"ipv6.opt.type.change","value":"0","offset":74,"length":1},
        {"name":"Low-Order Bits","show":"Low-Order Bits: 0x01","field":"ipv6.opt.type.rest","value":"0x01","offset":74,"length":1}
      ]},
      {"name":"Length","show":"Length: 2","field":"ipv6.opt.length","value":"2","offset":75,"length":1},
      {"name":"PadN","show":"PadN: 00:00","field":"ipv6.opt.padn","value":"00:00","offset":76,"length":2}
    ]}
  ]},
  "destination option that runs past the header": {"name":"IPv6 Destination Options","abbr":"ipv6_dstopts","offset":54,"length":8,"children":[
    {"name":"Next Header","show":"Next Header: UDP (17)","field":"ipv6.dstopts.nxt","value":"17","offset":54,"length":1},
    {"name":"Length","show":"Length: 0 (8 bytes)","field":"ipv6.dstopts.len","value":"0","offset":55,"length":1},
    {"name":"[Malformed]","show":"[Malformed: option 0x05 is 22 bytes long, which does not fit into the 6 bytes left]","offset":56,"length":6}
  ]}
}
```

`internal/prototree/testdata/ipv6routing.json`（完整文件）：

```json
{
  "type 2 with a home address": {"name":"IPv6 Routing Header","abbr":"ipv6_routing","offset":54,"length":24,"children":[
    {"name":"Next Header","show":"Next Header: IPv6-NoNxt (59)","field":"ipv6.routing.nxt","value":"59","offset":54,"length":1},
    {"name":"Length","show":"Length: 2 (24 bytes)","field":"ipv6.routing.len","value":"2","offset":55,"length":1},
    {"name":"Type","show":"Type: Type 2 Routing (2)","field":"ipv6.routing.type","value":"2","offset":56,"length":1},
    {"name":"Segments Left","show":"Segments Left: 1","field":"ipv6.routing.segleft","value":"1","offset":57,"length":1},
    {"name":"Reserved","show":"Reserved: 00:00:00:00","field":"ipv6.routing.mipv6.reserved","value":"00:00:00:00","offset":58,"length":4},
    {"name":"Home Address","show":"Home Address: 2001:db8::1","field":"ipv6.routing.mipv6.home_address","value":"2001:db8::1","offset":62,"length":16}
  ]},
  "segment routing with two segments": {"name":"IPv6 Routing Header","abbr":"ipv6_routing","offset":54,"length":40,"children":[
    {"name":"Next Header","show":"Next Header: IPv6-NoNxt (59)","field":"ipv6.routing.nxt","value":"59","offset":54,"length":1},
    {"name":"Length","show":"Length: 4 (40 bytes)","field":"ipv6.routing.len","value":"4","offset":55,"length":1},
    {"name":"Type","show":"Type: Segment Routing (4)","field":"ipv6.routing.type","value":"4","offset":56,"length":1},
    {"name":"Segments Left","show":"Segments Left: 1","field":"ipv6.routing.segleft","value":"1","offset":57,"length":1},
    {"name":"Last Entry","show":"Last Entry: 1","field":"ipv6.routing.srh.last_entry","value":"1","offset":58,"length":1},
    {"name":"Flags","show":"Flags: 0x00","field":"ipv6.routing.srh.flags","value":"0x00","offset":59,"length":1},
    {"name":"Tag","show":"Tag: 00:00","field":"ipv6.routing.srh.tag","value":"00:00","offset":60,"length":2},
    {"name":"Address","show":"Address: 2001:db8::1","field":"ipv6.routing.srh.addr","value":"2001:db8::1","offset":62,"length":16},
    {"name":"Address","show":"Address: 2001:db8::2","field":"ipv6.routing.srh.addr","value":"2001:db8::2","offset":78,"length":16}
  ]},
  "a type without a decoder": {"name":"IPv6 Routing Header","abbr":"ipv6_routing","offset":54,"length":16,"children":[
    {"name":"Next Header","show":"Next Header: IPv6-NoNxt (59)","field":"ipv6.routing.nxt","value":"59","offset":54,"length":1},
    {"name":"Length","show":"Length: 1 (16 bytes)","field":"ipv6.routing.len","value":"1","offset":55,"length":1},
    {"name":"Type","show":"Type: Unknown (99)","field":"ipv6.routing.type","value":"99","offset":56,"length":1},
    {"name":"Segments Left","show":"Segments Left: 0","field":"ipv6.routing.segleft","value":"0","offset":57,"length":1},
    {"name":"Type-Specific Data","show":"Type-Specific Data: 01:02:03:04:05:06:07:08:09:0a:0b:0c","field":"ipv6.routing.unknown_data","value":"01:02:03:04:05:06:07:08:09:0a:0b:0c","offset":58,"length":12}
  ]}
}
```

`internal/prototree/testdata/ipv6fragment.json`（完整文件）：

```json
{
  "first fragment": {"name":"IPv6 Fragment Header","abbr":"ipv6_frag","offset":54,"length":8,"children":[
    {"name":"Next header","show":"Next header: UDP (17)","field":"ipv6.fraghdr.nxt","value":"17","offset":54,"length":1},
    {"name":"Reserved octet","show":"Reserved octet: 0x00","field":"ipv6.fraghdr.reserved_octet","value":"0x00","offset":55,"length":1},
    {"name":"Offset","show":"Offset: 0 (0 bytes)","field":"ipv6.fraghdr.offset","value":"0","offset":56,"length":2},
    {"name":"Reserved bits","show":"Reserved bits: 0","field":"ipv6.fraghdr.reserved_bits","value":"0","offset":56,"length":2},
    {"name":"More Fragments","show":"More Fragments: Yes","field":"ipv6.fraghdr.more","value":"1","offset":56,"length":2},
    {"name":"Identification","show":"Identification: 0x12345678","field":"ipv6.fraghdr.ident","value":"0x12345678","offset":58,"length":4}
  ]},
  "later fragment": {"name":"IPv6 Fragment Header","abbr":"ipv6_frag","offset":54,"length":8,"children":[
    {"name":"Next header","show":"Next header: UDP (17)","field":"ipv6.fraghdr.nxt","value":"17","offset":54,"length":1},
    {"name":"Reserved octet","show":"Reserved octet: 0x00","field":"ipv6.fraghdr.reserved_octet","value":"0x00","offset":55,"length":1},
    {"name":"Offset","show":"Offset: 185 (1480 bytes)","field":"ipv6.fraghdr.offset","value":"185","offset":56,"length":2},
    {"name":"Reserved bits","show":"Reserved bits: 0","field":"ipv6.fraghdr.reserved_bits","value":"0","offset":56,"length":2},
    {"name":"More Fragments","show":"More Fragments: No","field":"ipv6.fraghdr.more","value":"0","offset":56,"length":2},
    {"name":"Identification","show":"Identification: 0xdeadbeef","field":"ipv6.fraghdr.ident","value":"0xdeadbeef","offset":58,"length":4}
  ]}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/prototree/ -run 'TestIPv6Options|TestIPv6Routing|TestIPv6Fragment'`

Expected: FAIL，编译错误 `undefined: decodeHopByHop`（`TestIPv6OptionsRejectAnOptionThatDoesNotFit` 直接调用它，整个测试包编译不过）。

- [ ] **Step 3: 实现四个扩展头**

`internal/prototree/ip6ext.go`（完整文件）：

```go
package prototree

import (
	"fmt"
	"net"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

func init() {
	decoders[layers.LayerTypeIPv6HopByHop] = decodeHopByHop
	decoders[layers.LayerTypeIPv6Destination] = decodeDestinationOptions
	decoders[layers.LayerTypeIPv6Routing] = decodeRouting
	decoders[layers.LayerTypeIPv6Fragment] = decodeFragment
}

// ipv6OptionTypes is Wireshark's value table for the type byte of a Hop-by-Hop or Destination Options option.
var ipv6OptionTypes = map[uint8]string{
	0x00: "Pad1", 0x01: "PadN", 0x04: "Tunnel Encapsulation Limit", 0x05: "Router Alert", 0x07: "CALIPSO",
	0x08: "SMF_DPD", 0x0f: "Performance and Diagnostic Metrics", 0x13: "Application-Aware IPv6 Networking (APN6)",
	0x1e: "Experimental (0x1E)", 0x23: "RPL Option", 0x26: "Quick-Start", 0x30: "Path MTU Option", 0x31: "IOAM Option",
	0x3e: "Experimental (0x3E)", 0x41: "Tunnel Payload Forwarding (TPF) Information", 0x5e: "Experimental (0x5E)",
	0x63: "RPL Option (deprecated)", 0x6d: "MPL Option", 0x7e: "Experimental (0x7E)", 0x8a: "Endpoint Identification",
	0x8b: "ILNP Nonce", 0x8c: "Line-Identification Option", 0x9e: "Experimental (0x9E)", 0xbe: "Experimental (0xBE)",
	0xc2: "Jumbo Payload", 0xc9: "Home Address", 0xde: "Experimental (0xDE)", 0xee: "IP_DFF", 0xfe: "Experimental (0xFE)",
}

var ipv6OptionActions = [4]string{
	"Skip and continue", "Discard", "Discard and send ICMP Parameter Problem", "Discard and send ICMP if not multicast",
}

var ipv6RoutingTypes = map[uint8]string{
	0: "Source Route", 1: "Nimrod", 2: "Type 2 Routing", 3: "RPL Source Route", 4: "Segment Routing",
	5: "Compact Routing Header 16", 6: "Compact Routing Header 32", 253: "Experiment 1", 254: "Experiment 2",
}

func decodeHopByHop(b *builder) {
	decodeIPv6Options(b, "ipv6.hopopts")
}

func decodeDestinationOptions(b *builder) {
	decodeIPv6Options(b, "ipv6.dstopts")
}

// decodeIPv6Options reads a Hop-by-Hop or a Destination Options header; prefix is the filter-name prefix of its fields.
func decodeIPv6Options(b *builder, prefix string) {
	if !b.has(0, 2) {
		return
	}
	n := b.node
	next := b.u8(0)
	b.field(n, 0, 1, "Next Header", prefix+".nxt", dec(next), named(ipProtocols, next, dec(next)))
	b.field(n, 1, 1, "Length", prefix+".len", dec(b.u8(1)), fmt.Sprintf("%d (%d bytes)", b.u8(1), (int(b.u8(1))+1)*8))
	ipv6Options(b, n, 2, len(b.buf))
}

// ipv6Options adds the options between from and end, each under a node of its own as in Wireshark.
func ipv6Options(b *builder, n *model.Node, from, end int) {
	for at := from; at < end; {
		kind := b.u8(at)
		if kind == 0 {
			b.add(n, &model.Node{Name: "Pad1", Field: "ipv6.opt.pad1"}, at, 1)
			at++
			continue
		}
		if !b.has(at, 2) {
			return
		}
		length := int(b.u8(at + 1))
		if at+2+length > end {
			b.fail(at, "option 0x%02x is %d bytes long, which does not fit into the %d bytes left", kind, length+2, end-at)
			return
		}
		o := b.add(n, &model.Node{Name: ipv6OptionName(kind), Field: "ipv6.opt"}, at, 2+length)
		t := b.field(o, at, 1, "Type", "ipv6.opt.type", hexOf(kind, 2), ipv6OptionShow(kind))
		action := kind >> 6
		b.field(t, at, 1, "Action", "ipv6.opt.type.action", dec(action), ipv6OptionActions[action]+" ("+dec(action)+")")
		change := kind&0x20 != 0
		b.field(t, at, 1, "May Change", "ipv6.opt.type.change", bit(change), yesNo(change))
		b.field(t, at, 1, "Low-Order Bits", "ipv6.opt.type.rest", hexOf(kind&0x1f, 2), hexOf(kind&0x1f, 2))
		b.field(o, at+1, 1, "Length", "ipv6.opt.length", dec(length), dec(length))
		ipv6OptionValue(b, o, kind, at+2, length)
		at += 2 + length
	}
}

// ipv6OptionValue adds the value of the option kinds Wireshark decodes, then the bytes it does not.
func ipv6OptionValue(b *builder, o *model.Node, kind uint8, at, length int) {
	used := 0
	switch kind {
	case 0x01:
		if padding := b.bytes(at, length); len(padding) > 0 {
			b.field(o, at, length, "PadN", "ipv6.opt.padn", colonHex(padding), colonHex(padding))
		}
		return
	case 0x04:
		if length >= 1 {
			b.field(o, at, 1, "Tunnel Encapsulation Limit", "ipv6.opt.tel", dec(b.u8(at)), dec(b.u8(at)))
			used = 1
		}
	case 0x05:
		if length >= 2 {
			alert := b.u16(at)
			b.field(o, at, 2, "Router Alert", "ipv6.opt.router_alert", dec(alert), named(routerAlerts, alert, dec(alert)))
			used = 2
		}
	case 0xc2:
		if length >= 4 {
			b.field(o, at, 4, "Payload Length", "ipv6.opt.jumbo", dec(b.u32(at)), dec(b.u32(at)))
			used = 4
		}
	case 0xc9:
		if home := b.bytes(at, 16); home != nil {
			b.field(o, at, 16, "MIPv6 Home Address", "ipv6.opt.mipv6.home_address", net.IP(home).String(), net.IP(home).String())
			used = 16
		}
	}
	if rest := b.bytes(at+used, length-used); len(rest) > 0 {
		b.field(o, at+used, len(rest), "Data", "ipv6.opt.unknown_data", colonHex(rest), colonHex(rest))
	}
}

// ipv6OptionName is the line Wireshark gives an option: the name of its type, or a notice that it is unknown.
func ipv6OptionName(kind uint8) string {
	if name, ok := ipv6OptionTypes[kind]; ok {
		return name
	}
	return fmt.Sprintf("Unknown IPv6 Option (%d)", kind)
}

// ipv6OptionShow is how the option's Type field shows its value.
func ipv6OptionShow(kind uint8) string {
	if name, ok := ipv6OptionTypes[kind]; ok {
		return name + " (" + hexOf(kind, 2) + ")"
	}
	return "Unknown (" + hexOf(kind, 2) + ")"
}

func decodeRouting(b *builder) {
	if !b.has(0, 4) {
		return
	}
	n := b.node
	next := b.u8(0)
	b.field(n, 0, 1, "Next Header", "ipv6.routing.nxt", dec(next), named(ipProtocols, next, dec(next)))
	b.field(n, 1, 1, "Length", "ipv6.routing.len", dec(b.u8(1)), fmt.Sprintf("%d (%d bytes)", b.u8(1), (int(b.u8(1))+1)*8))
	kind := b.u8(2)
	b.field(n, 2, 1, "Type", "ipv6.routing.type", dec(kind), named(ipv6RoutingTypes, kind, dec(kind)))
	b.field(n, 3, 1, "Segments Left", "ipv6.routing.segleft", dec(b.u8(3)), dec(b.u8(3)))
	switch kind {
	case 2:
		if reserved := b.bytes(4, 4); reserved != nil {
			b.field(n, 4, 4, "Reserved", "ipv6.routing.mipv6.reserved", colonHex(reserved), colonHex(reserved))
		}
		if home := b.bytes(8, 16); home != nil {
			b.field(n, 8, 16, "Home Address", "ipv6.routing.mipv6.home_address", net.IP(home).String(), net.IP(home).String())
		}
	case 4:
		last := b.u8(4)
		b.field(n, 4, 1, "Last Entry", "ipv6.routing.srh.last_entry", dec(last), dec(last))
		b.field(n, 5, 1, "Flags", "ipv6.routing.srh.flags", hexOf(b.u8(5), 2), hexOf(b.u8(5), 2))
		if tag := b.bytes(6, 2); tag != nil {
			b.field(n, 6, 2, "Tag", "ipv6.routing.srh.tag", colonHex(tag), colonHex(tag))
		}
		// The segment list holds the addresses of last + 1 entries; whatever follows it is not decoded here.
		for i := 0; i <= int(last) && 8+(i+1)*16 <= len(b.buf); i++ {
			address := net.IP(b.buf[8+i*16 : 8+(i+1)*16]).String()
			b.field(n, 8+i*16, 16, "Address", "ipv6.routing.srh.addr", address, address)
		}
	default:
		if data := b.bytes(4, len(b.buf)-4); len(data) > 0 {
			b.field(n, 4, len(data), "Type-Specific Data", "ipv6.routing.unknown_data", colonHex(data), colonHex(data))
		}
	}
}

func decodeFragment(b *builder) {
	if !b.has(0, 8) {
		return
	}
	n := b.node
	next := b.u8(0)
	b.field(n, 0, 1, "Next header", "ipv6.fraghdr.nxt", dec(next), named(ipProtocols, next, dec(next)))
	b.field(n, 1, 1, "Reserved octet", "ipv6.fraghdr.reserved_octet", hexOf(b.u8(1), 2), hexOf(b.u8(1), 2))
	// The offset counts 8-byte blocks on the wire; Wireshark's field keeps them and its line adds the bytes.
	word := b.u16(2)
	offset := int(word>>3) & 0x1fff
	b.field(n, 2, 2, "Offset", "ipv6.fraghdr.offset", dec(offset), fmt.Sprintf("%d (%d bytes)", offset, offset*8))
	b.field(n, 2, 2, "Reserved bits", "ipv6.fraghdr.reserved_bits", dec(word&0x0006>>1), dec(word&0x0006>>1))
	more := word&0x0001 != 0
	b.field(n, 2, 2, "More Fragments", "ipv6.fraghdr.more", bit(more), yesNo(more))
	b.field(n, 4, 4, "Identification", "ipv6.fraghdr.ident", hexOf(b.u32(4), 8), hexOf(b.u32(4), 8))
}

// routerAlerts is Wireshark's value table for the Router Alert option of a Hop-by-Hop or Destination Options header.
var routerAlerts = map[uint16]string{0: "MLD", 1: "RSVP", 2: "Active Network"}
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/prototree/ -run . -v`

Expected: PASS（`prototree` 包 25 个测试，新增 `TestIPv6Options`、`TestIPv6OptionsRejectAnOptionThatDoesNotFit`、`TestIPv6Routing`、`TestIPv6Fragment`）。

- [ ] **Step 5: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 6: 提交**

```bash
git add internal/prototree/ip6ext.go internal/prototree/ip6ext_test.go internal/prototree/testdata/ipv6options.json internal/prototree/testdata/ipv6routing.json internal/prototree/testdata/ipv6fragment.json
git commit -m "feat: decode IPv6 extension headers"
```

---

### Task 6: TCP

**Files:**
- Create: `internal/prototree/tcp.go`
- Create: `internal/prototree/tcp_test.go`
- Create: `internal/prototree/testdata/tcp.json`

**Interfaces:**
- Consumes: 任务 1 的构造器，任务 2 的 `checkGolden`。
- Produces: `decodeTCP`；`tcpOptionKinds`（选项类型表）。

字段和显示按 Wireshark 的 `packet-tcp.c`。固定头：Source Port、Destination Port、Sequence Number 和它的 raw 字段、Acknowledgment Number 和它的 raw 字段（都是绝对值，见“取舍与出入”第 3 条）、Header Length（`20 bytes (5)`）、Flags（`0x002 (SYN)`，下面是 Reserved、Accurate ECN、CWR、ECE、URG、ACK、PSH、RST、Syn、Fin 十个子字段）、Window、Checksum、Urgent Pointer。有选项时是一个 `Options` 分组节点，它的 `show` 是 `Options: (24 bytes), Maximum segment size, No-Operation (NOP), …`（Wireshark 把选项名附在这一行后面）。每个选项一个节点：EOL、NOP 只有 Kind；MSS、窗口扩大、SACK 许可、SACK、时间戳、TFO 给出各自的字段；其余登记过的选项给 Kind、Length；未知的选项名是 `Unknown (0x6a)`，给 Kind、Length、Payload。EOL 之后只允许零填充，每个零字节显示成一个 EOL；选项的长度放不进选项区时停止，`[Malformed]` 说明原因。

- [ ] **Step 1: 写失败的测试**

`internal/prototree/tcp_test.go`（完整文件）：

```go
package prototree

import (
	"encoding/binary"
	"testing"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestTCP(t *testing.T) {
	build := func(tcp *layers.TCP) []byte {
		return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp)
	}
	plain := testpackets.TCP(50123, 443)
	plain.Seq, plain.Ack, plain.Window = 2233847212, 152177654, 501
	plain.ACK = true

	syn := testpackets.TCP(50123, 443)
	syn.Seq, syn.SYN, syn.Window = 2233847212, true, 64240
	syn.Options = []layers.TCPOption{
		{OptionType: 2, OptionData: []byte{0x05, 0xb4}},
		{OptionType: 1},
		{OptionType: 4},
		{OptionType: 8, OptionData: []byte{0x00, 0x00, 0x30, 0x39, 0x00, 0x00, 0x00, 0x00}},
		{OptionType: 3, OptionData: []byte{7}},
		{OptionType: 0},
	}

	var blocks []byte
	for _, edge := range [][2]uint32{{1501, 2421}, {3131, 4051}} {
		blocks = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(blocks, edge[0]), edge[1])
	}
	sack := testpackets.TCP(443, 50123)
	sack.Seq, sack.Ack, sack.Window = 2421, 1501, 501
	sack.ACK = true
	sack.Options = []layers.TCPOption{{OptionType: 5, OptionData: blocks}, {OptionType: 1}, {OptionType: 1}}

	every := testpackets.TCP(50123, 443)
	every.Seq, every.Ack, every.Window, every.Urgent = 300, 300, 5120, 37
	every.FIN, every.SYN, every.RST, every.PSH, every.ACK = true, true, true, true, true
	every.URG, every.ECE, every.CWR, every.NS = true, true, true, true
	allFlags := build(every)
	allFlags[34+12] |= 0x0e // the three reserved bits have no field in gopacket's struct

	withOptions := []layers.TCPOption{
		{OptionType: 2, OptionData: []byte{0x05, 0xb4}},
		{OptionType: 1},
		{OptionType: 3, OptionData: []byte{7}},
		{OptionType: 8, OptionData: []byte{0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02}},
	}
	mangled := testpackets.TCP(50123, 443)
	mangled.Seq, mangled.Ack, mangled.Window = 1, 1, 65535
	mangled.ACK = true
	mangled.Options = withOptions
	badLength := build(mangled)
	badLength[34+29] = 0xff // the timestamp option's length byte now runs past the data offset

	cut := testpackets.TCP(50123, 443)
	cut.Seq, cut.SYN, cut.Window = 1, true, 64240
	cut.Options = withOptions
	truncated := build(cut)[:34+30] // the capture ends two bytes into the timestamp option

	checkGolden(t, "tcp.json", []goldenCase{
		{"Data segment without options", build(plain), layers.LinkTypeEthernet, "tcp", 0},
		{"SYN with options ending in EOL and padding", build(syn), layers.LinkTypeEthernet, "tcp", 0},
		{"SACK with two blocks", build(sack), layers.LinkTypeEthernet, "tcp", 0},
		{"Every flag set (reserved bits patched in)", allFlags, layers.LinkTypeEthernet, "tcp", 0},
		{"Option length past the data offset (length byte patched)", badLength, layers.LinkTypeEthernet, "tcp", 0},
		{"Frame cut inside the options (truncated)", truncated, layers.LinkTypeEthernet, "tcp", 0},
	})
}
```

`internal/prototree/testdata/tcp.json`（完整文件）：

```json
{
  "Data segment without options": {"name":"Transmission Control Protocol","abbr":"tcp","offset":34,"length":20,"children":[
    {"name":"Source Port","show":"Source Port: 50123","field":"tcp.srcport","value":"50123","offset":34,"length":2},
    {"name":"Destination Port","show":"Destination Port: 443","field":"tcp.dstport","value":"443","offset":36,"length":2},
    {"name":"Sequence Number","show":"Sequence Number: 2233847212","field":"tcp.seq","value":"2233847212","offset":38,"length":4},
    {"name":"Sequence Number (raw)","show":"Sequence Number (raw): 2233847212","field":"tcp.seq_raw","value":"2233847212","offset":38,"length":4},
    {"name":"Acknowledgment Number","show":"Acknowledgment Number: 152177654","field":"tcp.ack","value":"152177654","offset":42,"length":4},
    {"name":"Acknowledgment number (raw)","show":"Acknowledgment number (raw): 152177654","field":"tcp.ack_raw","value":"152177654","offset":42,"length":4},
    {"name":"Header Length","show":"Header Length: 20 bytes (5)","field":"tcp.hdr_len","value":"20","offset":46,"length":1},
    {"name":"Flags","show":"Flags: 0x010 (ACK)","field":"tcp.flags","value":"0x010","offset":46,"length":2,"children":[
      {"name":"Reserved","show":"Reserved: Not set","field":"tcp.flags.res","value":"0","offset":46,"length":1},
      {"name":"Accurate ECN","show":"Accurate ECN: Not set","field":"tcp.flags.ae","value":"0","offset":46,"length":1},
      {"name":"Congestion Window Reduced","show":"Congestion Window Reduced: Not set","field":"tcp.flags.cwr","value":"0","offset":47,"length":1},
      {"name":"ECN-Echo","show":"ECN-Echo: Not set","field":"tcp.flags.ece","value":"0","offset":47,"length":1},
      {"name":"Urgent","show":"Urgent: Not set","field":"tcp.flags.urg","value":"0","offset":47,"length":1},
      {"name":"Acknowledgment","show":"Acknowledgment: Set","field":"tcp.flags.ack","value":"1","offset":47,"length":1},
      {"name":"Push","show":"Push: Not set","field":"tcp.flags.push","value":"0","offset":47,"length":1},
      {"name":"Reset","show":"Reset: Not set","field":"tcp.flags.reset","value":"0","offset":47,"length":1},
      {"name":"Syn","show":"Syn: Not set","field":"tcp.flags.syn","value":"0","offset":47,"length":1},
      {"name":"Fin","show":"Fin: Not set","field":"tcp.flags.fin","value":"0","offset":47,"length":1}
    ]},
    {"name":"Window","show":"Window: 501","field":"tcp.window_size_value","value":"501","offset":48,"length":2},
    {"name":"Checksum","show":"Checksum: 0x0000","field":"tcp.checksum","value":"0x0000","offset":50,"length":2},
    {"name":"Urgent Pointer","show":"Urgent Pointer: 0","field":"tcp.urgent_pointer","value":"0","offset":52,"length":2}
  ]},
  "SYN with options ending in EOL and padding": {"name":"Transmission Control Protocol","abbr":"tcp","offset":34,"length":44,"children":[
    {"name":"Source Port","show":"Source Port: 50123","field":"tcp.srcport","value":"50123","offset":34,"length":2},
    {"name":"Destination Port","show":"Destination Port: 443","field":"tcp.dstport","value":"443","offset":36,"length":2},
    {"name":"Sequence Number","show":"Sequence Number: 2233847212","field":"tcp.seq","value":"2233847212","offset":38,"length":4},
    {"name":"Sequence Number (raw)","show":"Sequence Number (raw): 2233847212","field":"tcp.seq_raw","value":"2233847212","offset":38,"length":4},
    {"name":"Acknowledgment Number","show":"Acknowledgment Number: 0","field":"tcp.ack","value":"0","offset":42,"length":4},
    {"name":"Acknowledgment number (raw)","show":"Acknowledgment number (raw): 0","field":"tcp.ack_raw","value":"0","offset":42,"length":4},
    {"name":"Header Length","show":"Header Length: 44 bytes (11)","field":"tcp.hdr_len","value":"44","offset":46,"length":1},
    {"name":"Flags","show":"Flags: 0x002 (SYN)","field":"tcp.flags","value":"0x002","offset":46,"length":2,"children":[
      {"name":"Reserved","show":"Reserved: Not set","field":"tcp.flags.res","value":"0","offset":46,"length":1},
      {"name":"Accurate ECN","show":"Accurate ECN: Not set","field":"tcp.flags.ae","value":"0","offset":46,"length":1},
      {"name":"Congestion Window Reduced","show":"Congestion Window Reduced: Not set","field":"tcp.flags.cwr","value":"0","offset":47,"length":1},
      {"name":"ECN-Echo","show":"ECN-Echo: Not set","field":"tcp.flags.ece","value":"0","offset":47,"length":1},
      {"name":"Urgent","show":"Urgent: Not set","field":"tcp.flags.urg","value":"0","offset":47,"length":1},
      {"name":"Acknowledgment","show":"Acknowledgment: Not set","field":"tcp.flags.ack","value":"0","offset":47,"length":1},
      {"name":"Push","show":"Push: Not set","field":"tcp.flags.push","value":"0","offset":47,"length":1},
      {"name":"Reset","show":"Reset: Not set","field":"tcp.flags.reset","value":"0","offset":47,"length":1},
      {"name":"Syn","show":"Syn: Set","field":"tcp.flags.syn","value":"1","offset":47,"length":1},
      {"name":"Fin","show":"Fin: Not set","field":"tcp.flags.fin","value":"0","offset":47,"length":1}
    ]},
    {"name":"Window","show":"Window: 64240","field":"tcp.window_size_value","value":"64240","offset":48,"length":2},
    {"name":"Checksum","show":"Checksum: 0x0000","field":"tcp.checksum","value":"0x0000","offset":50,"length":2},
    {"name":"Urgent Pointer","show":"Urgent Pointer: 0","field":"tcp.urgent_pointer","value":"0","offset":52,"length":2},
    {"name":"Options","show":"Options: (24 bytes), Maximum segment size, No-Operation (NOP), SACK permitted, Timestamps, Window scale, End of Option List (EOL), End of Option List (EOL), End of Option List (EOL), End of Option List (EOL)","offset":54,"length":24,"children":[
      {"name":"Maximum segment size","show":"Maximum segment size: 1460 bytes","offset":54,"length":4,"children":[
        {"name":"Kind","show":"Kind: Maximum Segment Size (2)","field":"tcp.option_kind","value":"2","offset":54,"length":1},
        {"name":"Length","show":"Length: 4","field":"tcp.option_len","value":"4","offset":55,"length":1},
        {"name":"MSS Value","show":"MSS Value: 1460","field":"tcp.options.mss_val","value":"1460","offset":56,"length":2}
      ]},
      {"name":"No-Operation (NOP)","offset":58,"length":1,"children":[
        {"name":"Kind","show":"Kind: No-Operation (1)","field":"tcp.option_kind","value":"1","offset":58,"length":1}
      ]},
      {"name":"SACK permitted","offset":59,"length":2,"children":[
        {"name":"Kind","show":"Kind: SACK Permitted (4)","field":"tcp.option_kind","value":"4","offset":59,"length":1},
        {"name":"Length","show":"Length: 2","field":"tcp.option_len","value":"2","offset":60,"length":1}
      ]},
      {"name":"Timestamps","show":"Timestamps: TSval 12345, TSecr 0","offset":61,"length":10,"children":[
        {"name":"Kind","show":"Kind: Time Stamp Option (8)","field":"tcp.option_kind","value":"8","offset":61,"length":1},
        {"name":"Length","show":"Length: 10","field":"tcp.option_len","value":"10","offset":62,"length":1},
        {"name":"Timestamp value","show":"Timestamp value: 12345","field":"tcp.options.timestamp.tsval","value":"12345","offset":63,"length":4},
        {"name":"Timestamp echo reply","show":"Timestamp echo reply: 0","field":"tcp.options.timestamp.tsecr","value":"0","offset":67,"length":4}
      ]},
      {"name":"Window scale","show":"Window scale: 7 (multiply by 128)","offset":71,"length":3,"children":[
        {"name":"Kind","show":"Kind: Window Scale (3)","field":"tcp.option_kind","value":"3","offset":71,"length":1},
        {"name":"Length","show":"Length: 3","field":"tcp.option_len","value":"3","offset":72,"length":1},
        {"name":"Shift count","show":"Shift count: 7","field":"tcp.options.wscale.shift","value":"7","offset":73,"length":1}
      ]},
      {"name":"End of Option List (EOL)","offset":74,"length":1,"children":[
        {"name":"Kind","show":"Kind: End of Option List (0)","field":"tcp.option_kind","value":"0","offset":74,"length":1}
      ]},
      {"name":"End of Option List (EOL)","offset":75,"length":1,"children":[
        {"name":"Kind","show":"Kind: End of Option List (0)","field":"tcp.option_kind","value":"0","offset":75,"length":1}
      ]},
      {"name":"End of Option List (EOL)","offset":76,"length":1,"children":[
        {"name":"Kind","show":"Kind: End of Option List (0)","field":"tcp.option_kind","value":"0","offset":76,"length":1}
      ]},
      {"name":"End of Option List (EOL)","offset":77,"length":1,"children":[
        {"name":"Kind","show":"Kind: End of Option List (0)","field":"tcp.option_kind","value":"0","offset":77,"length":1}
      ]}
    ]}
  ]},
  "SACK with two blocks": {"name":"Transmission Control Protocol","abbr":"tcp","offset":34,"length":40,"children":[
    {"name":"Source Port","show":"Source Port: 443","field":"tcp.srcport","value":"443","offset":34,"length":2},
    {"name":"Destination Port","show":"Destination Port: 50123","field":"tcp.dstport","value":"50123","offset":36,"length":2},
    {"name":"Sequence Number","show":"Sequence Number: 2421","field":"tcp.seq","value":"2421","offset":38,"length":4},
    {"name":"Sequence Number (raw)","show":"Sequence Number (raw): 2421","field":"tcp.seq_raw","value":"2421","offset":38,"length":4},
    {"name":"Acknowledgment Number","show":"Acknowledgment Number: 1501","field":"tcp.ack","value":"1501","offset":42,"length":4},
    {"name":"Acknowledgment number (raw)","show":"Acknowledgment number (raw): 1501","field":"tcp.ack_raw","value":"1501","offset":42,"length":4},
    {"name":"Header Length","show":"Header Length: 40 bytes (10)","field":"tcp.hdr_len","value":"40","offset":46,"length":1},
    {"name":"Flags","show":"Flags: 0x010 (ACK)","field":"tcp.flags","value":"0x010","offset":46,"length":2,"children":[
      {"name":"Reserved","show":"Reserved: Not set","field":"tcp.flags.res","value":"0","offset":46,"length":1},
      {"name":"Accurate ECN","show":"Accurate ECN: Not set","field":"tcp.flags.ae","value":"0","offset":46,"length":1},
      {"name":"Congestion Window Reduced","show":"Congestion Window Reduced: Not set","field":"tcp.flags.cwr","value":"0","offset":47,"length":1},
      {"name":"ECN-Echo","show":"ECN-Echo: Not set","field":"tcp.flags.ece","value":"0","offset":47,"length":1},
      {"name":"Urgent","show":"Urgent: Not set","field":"tcp.flags.urg","value":"0","offset":47,"length":1},
      {"name":"Acknowledgment","show":"Acknowledgment: Set","field":"tcp.flags.ack","value":"1","offset":47,"length":1},
      {"name":"Push","show":"Push: Not set","field":"tcp.flags.push","value":"0","offset":47,"length":1},
      {"name":"Reset","show":"Reset: Not set","field":"tcp.flags.reset","value":"0","offset":47,"length":1},
      {"name":"Syn","show":"Syn: Not set","field":"tcp.flags.syn","value":"0","offset":47,"length":1},
      {"name":"Fin","show":"Fin: Not set","field":"tcp.flags.fin","value":"0","offset":47,"length":1}
    ]},
    {"name":"Window","show":"Window: 501","field":"tcp.window_size_value","value":"501","offset":48,"length":2},
    {"name":"Checksum","show":"Checksum: 0x0000","field":"tcp.checksum","value":"0x0000","offset":50,"length":2},
    {"name":"Urgent Pointer","show":"Urgent Pointer: 0","field":"tcp.urgent_pointer","value":"0","offset":52,"length":2},
    {"name":"Options","show":"Options: (20 bytes), SACK, No-Operation (NOP), No-Operation (NOP)","offset":54,"length":20,"children":[
      {"name":"SACK","show":"SACK 1501-2421 3131-4051","offset":54,"length":18,"children":[
        {"name":"Kind","show":"Kind: SACK (5)","field":"tcp.option_kind","value":"5","offset":54,"length":1},
        {"name":"Length","show":"Length: 18","field":"tcp.option_len","value":"18","offset":55,"length":1},
        {"name":"TCP SACK Left Edge","show":"TCP SACK Left Edge: left edge = 1501","field":"tcp.options.sack_le","value":"1501","offset":56,"length":4},
        {"name":"TCP SACK Right Edge","show":"TCP SACK Right Edge: right edge = 2421","field":"tcp.options.sack_re","value":"2421","offset":60,"length":4},
        {"name":"TCP SACK Left Edge","show":"TCP SACK Left Edge: left edge = 3131","field":"tcp.options.sack_le","value":"3131","offset":64,"length":4},
        {"name":"TCP SACK Right Edge","show":"TCP SACK Right Edge: right edge = 4051","field":"tcp.options.sack_re","value":"4051","offset":68,"length":4}
      ]},
      {"name":"No-Operation (NOP)","offset":72,"length":1,"children":[
        {"name":"Kind","show":"Kind: No-Operation (1)","field":"tcp.option_kind","value":"1","offset":72,"length":1}
      ]},
      {"name":"No-Operation (NOP)","offset":73,"length":1,"children":[
        {"name":"Kind","show":"Kind: No-Operation (1)","field":"tcp.option_kind","value":"1","offset":73,"length":1}
      ]}
    ]}
  ]},
  "Every flag set (reserved bits patched in)": {"name":"Transmission Control Protocol","abbr":"tcp","offset":34,"length":20,"children":[
    {"name":"Source Port","show":"Source Port: 50123","field":"tcp.srcport","value":"50123","offset":34,"length":2},
    {"name":"Destination Port","show":"Destination Port: 443","field":"tcp.dstport","value":"443","offset":36,"length":2},
    {"name":"Sequence Number","show":"Sequence Number: 300","field":"tcp.seq","value":"300","offset":38,"length":4},
    {"name":"Sequence Number (raw)","show":"Sequence Number (raw): 300","field":"tcp.seq_raw","value":"300","offset":38,"length":4},
    {"name":"Acknowledgment Number","show":"Acknowledgment Number: 300","field":"tcp.ack","value":"300","offset":42,"length":4},
    {"name":"Acknowledgment number (raw)","show":"Acknowledgment number (raw): 300","field":"tcp.ack_raw","value":"300","offset":42,"length":4},
    {"name":"Header Length","show":"Header Length: 20 bytes (5)","field":"tcp.hdr_len","value":"20","offset":46,"length":1},
    {"name":"Flags","show":"Flags: 0xfff (FIN, SYN, RST, PSH, ACK, URG, ECE, CWR, AE, Reserved)","field":"tcp.flags","value":"0xfff","offset":46,"length":2,"children":[
      {"name":"Reserved","show":"Reserved: Set","field":"tcp.flags.res","value":"1","offset":46,"length":1},
      {"name":"Accurate ECN","show":"Accurate ECN: Set","field":"tcp.flags.ae","value":"1","offset":46,"length":1},
      {"name":"Congestion Window Reduced","show":"Congestion Window Reduced: Set","field":"tcp.flags.cwr","value":"1","offset":47,"length":1},
      {"name":"ECN-Echo","show":"ECN-Echo: Set","field":"tcp.flags.ece","value":"1","offset":47,"length":1},
      {"name":"Urgent","show":"Urgent: Set","field":"tcp.flags.urg","value":"1","offset":47,"length":1},
      {"name":"Acknowledgment","show":"Acknowledgment: Set","field":"tcp.flags.ack","value":"1","offset":47,"length":1},
      {"name":"Push","show":"Push: Set","field":"tcp.flags.push","value":"1","offset":47,"length":1},
      {"name":"Reset","show":"Reset: Set","field":"tcp.flags.reset","value":"1","offset":47,"length":1},
      {"name":"Syn","show":"Syn: Set","field":"tcp.flags.syn","value":"1","offset":47,"length":1},
      {"name":"Fin","show":"Fin: Set","field":"tcp.flags.fin","value":"1","offset":47,"length":1}
    ]},
    {"name":"Window","show":"Window: 5120","field":"tcp.window_size_value","value":"5120","offset":48,"length":2},
    {"name":"Checksum","show":"Checksum: 0x0000","field":"tcp.checksum","value":"0x0000","offset":50,"length":2},
    {"name":"Urgent Pointer","show":"Urgent Pointer: 37","field":"tcp.urgent_pointer","value":"37","offset":52,"length":2}
  ]},
  "Option length past the data offset (length byte patched)": {"name":"Transmission Control Protocol","abbr":"tcp","offset":34,"length":40,"children":[
    {"name":"Source Port","show":"Source Port: 50123","field":"tcp.srcport","value":"50123","offset":34,"length":2},
    {"name":"Destination Port","show":"Destination Port: 443","field":"tcp.dstport","value":"443","offset":36,"length":2},
    {"name":"Sequence Number","show":"Sequence Number: 1","field":"tcp.seq","value":"1","offset":38,"length":4},
    {"name":"Sequence Number (raw)","show":"Sequence Number (raw): 1","field":"tcp.seq_raw","value":"1","offset":38,"length":4},
    {"name":"Acknowledgment Number","show":"Acknowledgment Number: 1","field":"tcp.ack","value":"1","offset":42,"length":4},
    {"name":"Acknowledgment number (raw)","show":"Acknowledgment number (raw): 1","field":"tcp.ack_raw","value":"1","offset":42,"length":4},
    {"name":"Header Length","show":"Header Length: 40 bytes (10)","field":"tcp.hdr_len","value":"40","offset":46,"length":1},
    {"name":"Flags","show":"Flags: 0x010 (ACK)","field":"tcp.flags","value":"0x010","offset":46,"length":2,"children":[
      {"name":"Reserved","show":"Reserved: Not set","field":"tcp.flags.res","value":"0","offset":46,"length":1},
      {"name":"Accurate ECN","show":"Accurate ECN: Not set","field":"tcp.flags.ae","value":"0","offset":46,"length":1},
      {"name":"Congestion Window Reduced","show":"Congestion Window Reduced: Not set","field":"tcp.flags.cwr","value":"0","offset":47,"length":1},
      {"name":"ECN-Echo","show":"ECN-Echo: Not set","field":"tcp.flags.ece","value":"0","offset":47,"length":1},
      {"name":"Urgent","show":"Urgent: Not set","field":"tcp.flags.urg","value":"0","offset":47,"length":1},
      {"name":"Acknowledgment","show":"Acknowledgment: Set","field":"tcp.flags.ack","value":"1","offset":47,"length":1},
      {"name":"Push","show":"Push: Not set","field":"tcp.flags.push","value":"0","offset":47,"length":1},
      {"name":"Reset","show":"Reset: Not set","field":"tcp.flags.reset","value":"0","offset":47,"length":1},
      {"name":"Syn","show":"Syn: Not set","field":"tcp.flags.syn","value":"0","offset":47,"length":1},
      {"name":"Fin","show":"Fin: Not set","field":"tcp.flags.fin","value":"0","offset":47,"length":1}
    ]},
    {"name":"Window","show":"Window: 65535","field":"tcp.window_size_value","value":"65535","offset":48,"length":2},
    {"name":"Checksum","show":"Checksum: 0x0000","field":"tcp.checksum","value":"0x0000","offset":50,"length":2},
    {"name":"Urgent Pointer","show":"Urgent Pointer: 0","field":"tcp.urgent_pointer","value":"0","offset":52,"length":2},
    {"name":"Options","show":"Options: (20 bytes), Maximum segment size, No-Operation (NOP), Window scale","offset":54,"length":20,"children":[
      {"name":"Maximum segment size","show":"Maximum segment size: 1460 bytes","offset":54,"length":4,"children":[
        {"name":"Kind","show":"Kind: Maximum Segment Size (2)","field":"tcp.option_kind","value":"2","offset":54,"length":1},
        {"name":"Length","show":"Length: 4","field":"tcp.option_len","value":"4","offset":55,"length":1},
        {"name":"MSS Value","show":"MSS Value: 1460","field":"tcp.options.mss_val","value":"1460","offset":56,"length":2}
      ]},
      {"name":"No-Operation (NOP)","offset":58,"length":1,"children":[
        {"name":"Kind","show":"Kind: No-Operation (1)","field":"tcp.option_kind","value":"1","offset":58,"length":1}
      ]},
      {"name":"Window scale","show":"Window scale: 7 (multiply by 128)","offset":59,"length":3,"children":[
        {"name":"Kind","show":"Kind: Window Scale (3)","field":"tcp.option_kind","value":"3","offset":59,"length":1},
        {"name":"Length","show":"Length: 3","field":"tcp.option_len","value":"3","offset":60,"length":1},
        {"name":"Shift count","show":"Shift count: 7","field":"tcp.options.wscale.shift","value":"7","offset":61,"length":1}
      ]}
    ]},
    {"name":"[Malformed]","show":"[Malformed: option 8 is 255 bytes long, which does not fit into the 12 bytes left]","offset":62,"length":12}
  ]},
  "Frame cut inside the options (truncated)": {"name":"Transmission Control Protocol","abbr":"tcp","offset":34,"length":30,"children":[
    {"name":"Source Port","show":"Source Port: 50123","field":"tcp.srcport","value":"50123","offset":34,"length":2},
    {"name":"Destination Port","show":"Destination Port: 443","field":"tcp.dstport","value":"443","offset":36,"length":2},
    {"name":"Sequence Number","show":"Sequence Number: 1","field":"tcp.seq","value":"1","offset":38,"length":4},
    {"name":"Sequence Number (raw)","show":"Sequence Number (raw): 1","field":"tcp.seq_raw","value":"1","offset":38,"length":4},
    {"name":"Acknowledgment Number","show":"Acknowledgment Number: 0","field":"tcp.ack","value":"0","offset":42,"length":4},
    {"name":"Acknowledgment number (raw)","show":"Acknowledgment number (raw): 0","field":"tcp.ack_raw","value":"0","offset":42,"length":4},
    {"name":"Header Length","show":"Header Length: 40 bytes (10)","field":"tcp.hdr_len","value":"40","offset":46,"length":1},
    {"name":"Flags","show":"Flags: 0x002 (SYN)","field":"tcp.flags","value":"0x002","offset":46,"length":2,"children":[
      {"name":"Reserved","show":"Reserved: Not set","field":"tcp.flags.res","value":"0","offset":46,"length":1},
      {"name":"Accurate ECN","show":"Accurate ECN: Not set","field":"tcp.flags.ae","value":"0","offset":46,"length":1},
      {"name":"Congestion Window Reduced","show":"Congestion Window Reduced: Not set","field":"tcp.flags.cwr","value":"0","offset":47,"length":1},
      {"name":"ECN-Echo","show":"ECN-Echo: Not set","field":"tcp.flags.ece","value":"0","offset":47,"length":1},
      {"name":"Urgent","show":"Urgent: Not set","field":"tcp.flags.urg","value":"0","offset":47,"length":1},
      {"name":"Acknowledgment","show":"Acknowledgment: Not set","field":"tcp.flags.ack","value":"0","offset":47,"length":1},
      {"name":"Push","show":"Push: Not set","field":"tcp.flags.push","value":"0","offset":47,"length":1},
      {"name":"Reset","show":"Reset: Not set","field":"tcp.flags.reset","value":"0","offset":47,"length":1},
      {"name":"Syn","show":"Syn: Set","field":"tcp.flags.syn","value":"1","offset":47,"length":1},
      {"name":"Fin","show":"Fin: Not set","field":"tcp.flags.fin","value":"0","offset":47,"length":1}
    ]},
    {"name":"Window","show":"Window: 64240","field":"tcp.window_size_value","value":"64240","offset":48,"length":2},
    {"name":"Checksum","show":"Checksum: 0x0000","field":"tcp.checksum","value":"0x0000","offset":50,"length":2},
    {"name":"Urgent Pointer","show":"Urgent Pointer: 0","field":"tcp.urgent_pointer","value":"0","offset":52,"length":2},
    {"name":"Options","show":"Options: (20 bytes), Maximum segment size, No-Operation (NOP), Window scale","offset":54,"length":10,"children":[
      {"name":"Maximum segment size","show":"Maximum segment size: 1460 bytes","offset":54,"length":4,"children":[
        {"name":"Kind","show":"Kind: Maximum Segment Size (2)","field":"tcp.option_kind","value":"2","offset":54,"length":1},
        {"name":"Length","show":"Length: 4","field":"tcp.option_len","value":"4","offset":55,"length":1},
        {"name":"MSS Value","show":"MSS Value: 1460","field":"tcp.options.mss_val","value":"1460","offset":56,"length":2}
      ]},
      {"name":"No-Operation (NOP)","offset":58,"length":1,"children":[
        {"name":"Kind","show":"Kind: No-Operation (1)","field":"tcp.option_kind","value":"1","offset":58,"length":1}
      ]},
      {"name":"Window scale","show":"Window scale: 7 (multiply by 128)","offset":59,"length":3,"children":[
        {"name":"Kind","show":"Kind: Window Scale (3)","field":"tcp.option_kind","value":"3","offset":59,"length":1},
        {"name":"Length","show":"Length: 3","field":"tcp.option_len","value":"3","offset":60,"length":1},
        {"name":"Shift count","show":"Shift count: 7","field":"tcp.options.wscale.shift","value":"7","offset":61,"length":1}
      ]}
    ]},
    {"name":"[Malformed]","show":"[Malformed: option 8 is 10 bytes long, which does not fit into the 2 bytes left]","offset":62,"length":2}
  ]}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/prototree/ -run TestTCP`

Expected: FAIL，`TestTCP` 报 `the trees differ from testdata/tcp.json`。

- [ ] **Step 3: 实现 TCP**

`internal/prototree/tcp.go`（完整文件）：

```go
package prototree

import (
	"fmt"
	"strings"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

func init() {
	decoders[layers.LayerTypeTCP] = decodeTCP
}

// tcpOptionKinds is Wireshark's value table for the kind byte of a TCP option.
var tcpOptionKinds = map[uint8]string{
	0: "End of Option List", 1: "No-Operation", 2: "Maximum Segment Size", 3: "Window Scale", 4: "SACK Permitted",
	5: "SACK", 6: "Echo", 7: "Echo Reply", 8: "Time Stamp Option", 14: "TCP Alternate Checksum Request",
	15: "TCP Alternate Checksum Data", 18: "Trailer Checksum Option", 19: "MD5 Signature Option", 27: "Quick-Start Response",
	28: "User Timeout Option", 29: "The TCP Authentication Option", 30: "Multipath TCP", 34: "TCP Fast Open Cookie",
	172: "Accurate ECN Order 0", 174: "Accurate ECN Order 1", 253: "RFC3692-style Experiment 1", 254: "RFC3692-style Experiment 2",
}

func decodeTCP(b *builder) {
	if !b.has(0, 20) {
		return
	}
	n := b.node
	src, dst := b.u16(0), b.u16(2)
	b.field(n, 0, 2, "Source Port", "tcp.srcport", dec(src), dec(src))
	b.field(n, 2, 2, "Destination Port", "tcp.dstport", dec(dst), dec(dst))
	// Sequence and acknowledgment numbers are absolute: relative ones need the stream's first segment.
	seq := b.u32(4)
	b.field(n, 4, 4, "Sequence Number", "tcp.seq", dec(seq), dec(seq))
	b.field(n, 4, 4, "Sequence Number (raw)", "tcp.seq_raw", dec(seq), dec(seq))
	ack := b.u32(8)
	b.field(n, 8, 4, "Acknowledgment Number", "tcp.ack", dec(ack), dec(ack))
	b.field(n, 8, 4, "Acknowledgment number (raw)", "tcp.ack_raw", dec(ack), dec(ack))
	hlen := int(b.u8(12) >> 4)
	if hlen < 5 {
		b.fail(12, "data offset %d words is below the minimum of 5", hlen)
		return
	}
	b.field(n, 12, 1, "Header Length", "tcp.hdr_len", dec(hlen*4), fmt.Sprintf("%d bytes (%d)", hlen*4, hlen))
	flags := b.u16(12) & 0x0fff
	f := b.field(n, 12, 2, "Flags", "tcp.flags", hexOf(flags, 3), fmt.Sprintf("0x%03x (%s)", flags, tcpFlagNames(flags)))
	b.field(f, 12, 1, "Reserved", "tcp.flags.res", bit(flags&0x0e00 != 0), setOrNot(flags&0x0e00 != 0))
	b.field(f, 12, 1, "Accurate ECN", "tcp.flags.ae", bit(flags&0x0100 != 0), setOrNot(flags&0x0100 != 0))
	b.field(f, 13, 1, "Congestion Window Reduced", "tcp.flags.cwr", bit(flags&0x0080 != 0), setOrNot(flags&0x0080 != 0))
	b.field(f, 13, 1, "ECN-Echo", "tcp.flags.ece", bit(flags&0x0040 != 0), setOrNot(flags&0x0040 != 0))
	b.field(f, 13, 1, "Urgent", "tcp.flags.urg", bit(flags&0x0020 != 0), setOrNot(flags&0x0020 != 0))
	b.field(f, 13, 1, "Acknowledgment", "tcp.flags.ack", bit(flags&0x0010 != 0), setOrNot(flags&0x0010 != 0))
	b.field(f, 13, 1, "Push", "tcp.flags.push", bit(flags&0x0008 != 0), setOrNot(flags&0x0008 != 0))
	b.field(f, 13, 1, "Reset", "tcp.flags.reset", bit(flags&0x0004 != 0), setOrNot(flags&0x0004 != 0))
	b.field(f, 13, 1, "Syn", "tcp.flags.syn", bit(flags&0x0002 != 0), setOrNot(flags&0x0002 != 0))
	b.field(f, 13, 1, "Fin", "tcp.flags.fin", bit(flags&0x0001 != 0), setOrNot(flags&0x0001 != 0))
	window := b.u16(14)
	b.field(n, 14, 2, "Window", "tcp.window_size_value", dec(window), dec(window))
	checksum := b.u16(16)
	b.field(n, 16, 2, "Checksum", "tcp.checksum", hexOf(checksum, 4), hexOf(checksum, 4))
	urgent := b.u16(18)
	b.field(n, 18, 2, "Urgent Pointer", "tcp.urgent_pointer", dec(urgent), dec(urgent))
	if hlen > 5 {
		tcpOptions(b, n, hlen)
	}
}

// tcpFlagNames joins the names of the set flag bits the way Wireshark's Flags item does.
func tcpFlagNames(flags uint16) string {
	var set []string
	for _, f := range []struct {
		mask uint16
		name string
	}{{0x0001, "FIN"}, {0x0002, "SYN"}, {0x0004, "RST"}, {0x0008, "PSH"}, {0x0010, "ACK"}, {0x0020, "URG"},
		{0x0040, "ECE"}, {0x0080, "CWR"}, {0x0100, "AE"}} {
		if flags&f.mask != 0 {
			set = append(set, f.name)
		}
	}
	if flags&0x0e00 != 0 {
		set = append(set, "Reserved")
	}
	if len(set) == 0 {
		return "<None>"
	}
	return strings.Join(set, ", ")
}

// tcpOptions adds the options of a header that claims hlen words; a capture cut inside them ends the list early.
func tcpOptions(b *builder, n *model.Node, hlen int) {
	end := min(hlen*4, len(b.buf))
	options := b.group(n, 20, hlen*4-20, "Options", fmt.Sprintf("(%d bytes)", hlen*4-20))
	var names []string
	eol := false
	for at := 20; at < end; {
		kind := b.u8(at)
		// Only zero padding may follow the end of the option list; every zero byte shows as an EOL option.
		if eol && kind != 0 {
			b.fail(at, "byte 0x%02x after the end of the option list is not padding", kind)
			break
		}
		if kind == 0 {
			eol = true
			o := b.group(options, at, 1, "End of Option List (EOL)", "")
			b.field(o, at, 1, "Kind", "tcp.option_kind", dec(kind), named(tcpOptionKinds, kind, dec(kind)))
			names = append(names, o.Name)
			at++
			continue
		}
		if kind == 1 {
			o := b.group(options, at, 1, "No-Operation (NOP)", "")
			b.field(o, at, 1, "Kind", "tcp.option_kind", dec(kind), named(tcpOptionKinds, kind, dec(kind)))
			names = append(names, o.Name)
			at++
			continue
		}
		length := int(b.u8(at + 1))
		if length < 2 || at+length > end {
			b.fail(at, "option %d is %d bytes long, which does not fit into the %d bytes left", kind, length, end-at)
			break
		}
		names = append(names, tcpOption(b, options, at, length, kind))
		at += length
	}
	if len(names) > 0 {
		options.Show = fmt.Sprintf("Options: (%d bytes), %s", hlen*4-20, strings.Join(names, ", "))
	}
}

// tcpOption adds one option: the kinds Wireshark dissects with their own fields, a named one for the kinds it only
// registers, or Unknown for the rest. It returns the option's name, which the list of options shows too.
func tcpOption(b *builder, options *model.Node, at, length int, kind uint8) string {
	switch kind {
	case 2:
		mss := ""
		if length == 4 {
			mss = fmt.Sprintf("%d bytes", b.u16(at+2))
		}
		o := b.group(options, at, length, "Maximum segment size", mss)
		tcpOptionHead(b, o, at, length, kind)
		if length == 4 {
			v := b.u16(at + 2)
			b.field(o, at+2, 2, "MSS Value", "tcp.options.mss_val", dec(v), dec(v))
		}
		return o.Name
	case 3:
		show, shift := "", 0
		if length == 3 {
			shift = int(b.u8(at + 2))
			// RFC 1323: a shift count above 14 is used as 14.
			show = fmt.Sprintf("%d (multiply by %d)", shift, 1<<min(shift, 14))
		}
		o := b.group(options, at, length, "Window scale", show)
		tcpOptionHead(b, o, at, length, kind)
		if length == 3 {
			b.field(o, at+2, 1, "Shift count", "tcp.options.wscale.shift", dec(shift), dec(shift))
		}
		return o.Name
	case 4:
		o := b.group(options, at, length, "SACK permitted", "")
		tcpOptionHead(b, o, at, length, kind)
		return o.Name
	case 5:
		return tcpSACK(b, options, at, length, kind)
	case 8:
		show, tsval, tsecr := "", uint32(0), uint32(0)
		if length == 10 {
			tsval, tsecr = b.u32(at+2), b.u32(at+6)
			show = fmt.Sprintf("TSval %d, TSecr %d", tsval, tsecr)
		}
		o := b.group(options, at, length, "Timestamps", show)
		tcpOptionHead(b, o, at, length, kind)
		if length == 10 {
			b.field(o, at+2, 4, "Timestamp value", "tcp.options.timestamp.tsval", dec(tsval), dec(tsval))
			b.field(o, at+6, 4, "Timestamp echo reply", "tcp.options.timestamp.tsecr", dec(tsecr), dec(tsecr))
		}
		return o.Name
	case 34:
		o := b.group(options, at, length, "TCP Fast Open", "")
		tcpOptionHead(b, o, at, length, kind)
		if length == 2 {
			b.group(o, at, 2, "Fast Open Cookie Request", "")
		} else if length > 2 {
			cookie := b.bytes(at+2, length-2)
			b.field(o, at+2, length-2, "Fast Open Cookie", "tcp.options.tfo.cookie", dec(len(cookie)), fmt.Sprintf("%d bytes", len(cookie)))
		}
		return o.Name
	}
	name, ok := tcpOptionKinds[kind]
	if !ok {
		name = fmt.Sprintf("Unknown (0x%02x)", kind)
	}
	o := b.group(options, at, length, name, "")
	tcpOptionHead(b, o, at, length, kind)
	if length > 2 {
		payload := b.bytes(at+2, length-2)
		b.field(o, at+2, length-2, "Payload", "tcp.options.unknown.payload", dec(len(payload)), fmt.Sprintf("%d bytes", len(payload)))
	}
	return o.Name
}

// tcpSACK adds a SACK option with one left and right edge pair per acknowledged block.
func tcpSACK(b *builder, options *model.Node, at, length int, kind uint8) string {
	var edges []uint32
	var ranges []string
	for p := at + 2; p+8 <= at+length; p += 8 {
		left, right := b.u32(p), b.u32(p+4)
		edges = append(edges, left, right)
		ranges = append(ranges, fmt.Sprintf("%d-%d", left, right))
	}
	o := b.group(options, at, length, "SACK", "")
	if len(ranges) > 0 {
		o.Show = "SACK " + strings.Join(ranges, " ")
	}
	tcpOptionHead(b, o, at, length, kind)
	for i := 0; i+1 < len(edges); i += 2 {
		b.field(o, at+2+i*4, 4, "TCP SACK Left Edge", "tcp.options.sack_le", dec(edges[i]), "left edge = "+dec(edges[i]))
		b.field(o, at+2+(i+1)*4, 4, "TCP SACK Right Edge", "tcp.options.sack_re", dec(edges[i+1]), "right edge = "+dec(edges[i+1]))
	}
	if (length-2)%8 != 0 {
		b.fail(at, "SACK option of %d bytes does not hold whole blocks", length)
	}
	return o.Name
}

// tcpOptionHead adds the Kind and Length fields that every option with a length byte carries.
func tcpOptionHead(b *builder, o *model.Node, at, length int, kind uint8) {
	b.field(o, at, 1, "Kind", "tcp.option_kind", dec(kind), named(tcpOptionKinds, kind, dec(kind)))
	b.field(o, at+1, 1, "Length", "tcp.option_len", dec(length), dec(length))
}
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/prototree/ -run . -v`

Expected: PASS（`prototree` 包 26 个测试，新增 `TestTCP`）。

- [ ] **Step 5: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 6: 提交**

```bash
git add internal/prototree/tcp.go internal/prototree/tcp_test.go internal/prototree/testdata/tcp.json
git commit -m "feat: decode TCP headers with their options"
```

---

### Task 7: UDP 与 ICMPv4

**Files:**
- Create: `internal/prototree/udp.go`
- Create: `internal/prototree/udp_test.go`
- Create: `internal/prototree/testdata/udp.json`
- Create: `internal/prototree/icmp.go`
- Create: `internal/prototree/icmp_test.go`
- Create: `internal/prototree/testdata/icmp.json`

**Interfaces:**
- Consumes: 任务 1 的构造器，任务 2 的 `checkGolden` 和 ICMP 的层合并，任务 3 的 `ipv4Fields`。
- Produces: `decodeUDP`、`decodeICMPv4`；`humanSeconds(v int64) string`、`humanMilliseconds(v int64) string`（Wireshark 的时长写法，如 `30 minutes`、`10 hours, 500 milliseconds`），任务 8 的 ICMPv6 解码器用 `humanSeconds`。

字段和显示按 Wireshark 的 `packet-udp.c`、`packet-icmp.c`。UDP 是四个字段：Source Port、Destination Port、Length（小于 8 时附 ` (bogus, must be >= 8)`）、Checksum。ICMP 的节点覆盖头、消息体和数据：Type（`Echo (ping) request (8)`，未知的 `Unknown (200)`）、Code（类型有代码表时带名称，如 `3 (Port unreachable)`；表外的代码是 `3 (Unknown code: 3)`）、Checksum，然后按类型：Echo、Information、Address Mask 类型的标识和序号（各有 BE、LE 两个字段），Address Mask 类型还有 Address Mask；Timestamp 类型的标识、序号和三个时间戳；目的不可达、时间超时、参数问题的未用字段（RFC 4884 的长度非零时拆成长度和 MTU）和内嵌的 `Embedded IPv4 packet` 节点；Redirect 的 Gateway Address 和内嵌包；Source quench 的内嵌包；Router Advertisement 的地址数、表项大小、Lifetime 和每个路由器；其余类型的数据是 `ICMP Data` 字段。

- [ ] **Step 1: 写失败的测试**

`internal/prototree/udp_test.go`（完整文件）：

```go
package prototree

import (
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestUDP(t *testing.T) {
	udp := testpackets.UDP(5353, 5353)
	udp.Checksum = 0x1088
	plain := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), udp, gopacket.Payload(make([]byte, 34)))
	// A length field below 8 is bogus on the wire; it sits at offset 38, inside the UDP header at 34.
	bogus := append([]byte{}, plain...)
	bogus[38], bogus[39] = 0, 0
	checkGolden(t, "udp.json", []goldenCase{
		{"Plain header", plain, layers.LinkTypeEthernet, "udp", 0},
		{"Bogus length", bogus, layers.LinkTypeEthernet, "udp", 0},
	})
}
```

`internal/prototree/testdata/udp.json`（完整文件）：

```json
{
  "Plain header": {"name":"User Datagram Protocol","abbr":"udp","offset":34,"length":8,"children":[
    {"name":"Source Port","show":"Source Port: 5353","field":"udp.srcport","value":"5353","offset":34,"length":2},
    {"name":"Destination Port","show":"Destination Port: 5353","field":"udp.dstport","value":"5353","offset":36,"length":2},
    {"name":"Length","show":"Length: 42","field":"udp.length","value":"42","offset":38,"length":2},
    {"name":"Checksum","show":"Checksum: 0x1088","field":"udp.checksum","value":"0x1088","offset":40,"length":2}
  ]},
  "Bogus length": {"name":"User Datagram Protocol","abbr":"udp","offset":34,"length":8,"children":[
    {"name":"Source Port","show":"Source Port: 5353","field":"udp.srcport","value":"5353","offset":34,"length":2},
    {"name":"Destination Port","show":"Destination Port: 5353","field":"udp.dstport","value":"5353","offset":36,"length":2},
    {"name":"Length","show":"Length: 0 (bogus, must be >= 8)","field":"udp.length","value":"0","offset":38,"length":2},
    {"name":"Checksum","show":"Checksum: 0x1088","field":"udp.checksum","value":"0x1088","offset":40,"length":2}
  ]}
}
```

`internal/prototree/icmp_test.go`（完整文件）：

```go
package prototree

import (
	"encoding/binary"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestICMPv4(t *testing.T) {
	embedded := testpackets.Build(testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(1, 2))
	message := func(typ, code uint8, sum uint16, id, seq uint16, body []byte) []byte {
		return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolICMPv4),
			&layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(typ, code), Checksum: sum, Id: id, Seq: seq}, gopacket.Payload(body))
	}
	stamps := make([]byte, 12)
	binary.BigEndian.PutUint32(stamps, 36000000)
	binary.BigEndian.PutUint32(stamps[4:], 36000500)
	binary.BigEndian.PutUint32(stamps[8:], 36001000)
	entries := []byte{10, 0, 0, 1, 0, 0, 0, 5, 10, 0, 0, 2, 0xff, 0xff, 0xff, 0xfb}
	checkGolden(t, "icmp.json", []goldenCase{
		{"Echo request", message(8, 0, 0x47ad, 1, 47, []byte("data!!data!!")), layers.LinkTypeEthernet, "icmp", 0},
		{"Echo reply", message(0, 0, 0xf4ad, 1, 47, []byte("reply!!")), layers.LinkTypeEthernet, "icmp", 0},
		{"Destination unreachable", message(3, 3, 0x8c7e, 0, 0, embedded), layers.LinkTypeEthernet, "icmp", 0},
		{"Fragmentation needed", message(3, 4, 0x8571, 0, 1500, embedded), layers.LinkTypeEthernet, "icmp", 0},
		{"Fragmentation needed, RFC 4884 length", message(3, 4, 0x8270, 5, 1500, embedded), layers.LinkTypeEthernet, "icmp", 0},
		{"Source quench", message(4, 0, 0x0b6d, 0, 0, embedded), layers.LinkTypeEthernet, "icmp", 0},
		{"Time exceeded", message(11, 0, 0xf4ff, 0, 0, embedded[:20]), layers.LinkTypeEthernet, "icmp", 0},
		{"Redirect", message(5, 1, 0xba81, 0x0a00, 9, embedded), layers.LinkTypeEthernet, "icmp", 0},
		{"Parameter problem", message(12, 1, 0xe4c5, 0x1400, 0, embedded), layers.LinkTypeEthernet, "icmp", 0},
		{"Timestamp request", message(13, 0, 0x3512, 1, 5, stamps), layers.LinkTypeEthernet, "icmp", 0},
		{"Router advertisement", message(9, 0, 0x71a2, 0x0202, 1800, entries), layers.LinkTypeEthernet, "icmp", 0},
		{"Address mask reply", message(18, 0, 0x6cf1, 1, 2, []byte{255, 255, 255, 0, 0, 0}), layers.LinkTypeEthernet, "icmp", 0},
		{"Type without a described payload", message(6, 0, 0x62f7, 0, 0, []byte{1, 2, 3, 4, 5, 6}), layers.LinkTypeEthernet, "icmp", 0},
		{"Unknown type", message(200, 0, 0x38c4, 0, 0, []byte{1, 2, 3, 4}), layers.LinkTypeEthernet, "icmp", 0},
		{"Cut embedded IP header", message(3, 3, 0x8c7e, 0, 0, embedded[:8]), layers.LinkTypeEthernet, "icmp", 0},
	})
}
```

`internal/prototree/testdata/icmp.json`（完整文件）：

```json
{
  "Echo request": {"name":"Internet Control Message Protocol","abbr":"icmp","offset":34,"length":20,"children":[
    {"name":"Type","show":"Type: Echo (ping) request (8)","field":"icmp.type","value":"8","offset":34,"length":1},
    {"name":"Code","show":"Code: 0","field":"icmp.code","value":"0","offset":35,"length":1},
    {"name":"Checksum","show":"Checksum: 0x47ad","field":"icmp.checksum","value":"0x47ad","offset":36,"length":2},
    {"name":"Identifier (BE)","show":"Identifier (BE): 1 (0x0001)","field":"icmp.ident","value":"1","offset":38,"length":2},
    {"name":"Identifier (LE)","show":"Identifier (LE): 256 (0x0100)","field":"icmp.ident_le","value":"256","offset":38,"length":2},
    {"name":"Sequence Number (BE)","show":"Sequence Number (BE): 47 (0x002f)","field":"icmp.seq","value":"47","offset":40,"length":2},
    {"name":"Sequence Number (LE)","show":"Sequence Number (LE): 12032 (0x2f00)","field":"icmp.seq_le","value":"12032","offset":40,"length":2},
    {"name":"ICMP Data","show":"ICMP Data: 12 bytes","field":"icmp.data","value":"12","offset":42,"length":12}
  ]},
  "Echo reply": {"name":"Internet Control Message Protocol","abbr":"icmp","offset":34,"length":15,"children":[
    {"name":"Type","show":"Type: Echo (ping) reply (0)","field":"icmp.type","value":"0","offset":34,"length":1},
    {"name":"Code","show":"Code: 0","field":"icmp.code","value":"0","offset":35,"length":1},
    {"name":"Checksum","show":"Checksum: 0xf4ad","field":"icmp.checksum","value":"0xf4ad","offset":36,"length":2},
    {"name":"Identifier (BE)","show":"Identifier (BE): 1 (0x0001)","field":"icmp.ident","value":"1","offset":38,"length":2},
    {"name":"Identifier (LE)","show":"Identifier (LE): 256 (0x0100)","field":"icmp.ident_le","value":"256","offset":38,"length":2},
    {"name":"Sequence Number (BE)","show":"Sequence Number (BE): 47 (0x002f)","field":"icmp.seq","value":"47","offset":40,"length":2},
    {"name":"Sequence Number (LE)","show":"Sequence Number (LE): 12032 (0x2f00)","field":"icmp.seq_le","value":"12032","offset":40,"length":2},
    {"name":"ICMP Data","show":"ICMP Data: 7 bytes","field":"icmp.data","value":"7","offset":42,"length":7}
  ]},
  "Destination unreachable": {"name":"Internet Control Message Protocol","abbr":"icmp","offset":34,"length":36,"children":[
    {"name":"Type","show":"Type: Destination unreachable (3)","field":"icmp.type","value":"3","offset":34,"length":1},
    {"name":"Code","show":"Code: 3 (Port unreachable)","field":"icmp.code","value":"3","offset":35,"length":1},
    {"name":"Checksum","show":"Checksum: 0x8c7e","field":"icmp.checksum","value":"0x8c7e","offset":36,"length":2},
    {"name":"Unused","show":"Unused: 00:00:00:00","field":"icmp.unused","value":"00:00:00:00","offset":38,"length":4},
    {"name":"Embedded IPv4 packet","offset":42,"length":28,"children":[
      {"name":"Version","show":"Version: 4","field":"ip.version","value":"4","offset":42,"length":1},
      {"name":"Header Length","show":"Header Length: 20 bytes (5)","field":"ip.hdr_len","value":"20","offset":42,"length":1},
      {"name":"Differentiated Services Field","show":"Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)","field":"ip.dsfield","value":"0x00","offset":43,"length":1,"children":[
        {"name":"Differentiated Services Codepoint","show":"Differentiated Services Codepoint: Default (0)","field":"ip.dsfield.dscp","value":"0","offset":43,"length":1},
        {"name":"Explicit Congestion Notification","show":"Explicit Congestion Notification: Not ECN-Capable Transport (0)","field":"ip.dsfield.ecn","value":"0","offset":43,"length":1}
      ]},
      {"name":"Total Length","show":"Total Length: 28","field":"ip.len","value":"28","offset":44,"length":2},
      {"name":"Identification","show":"Identification: 0x0000 (0)","field":"ip.id","value":"0x0000","offset":46,"length":2},
      {"name":"Flags","show":"Flags: 0x00","field":"ip.flags","value":"0x00","offset":48,"length":1},
      {"name":"Fragment Offset","show":"Fragment Offset: 0","field":"ip.frag_offset","value":"0","offset":48,"length":2},
      {"name":"Time to Live","show":"Time to Live: 64","field":"ip.ttl","value":"64","offset":50,"length":1},
      {"name":"Protocol","show":"Protocol: UDP (17)","field":"ip.proto","value":"17","offset":51,"length":1},
      {"name":"Header Checksum","show":"Header Checksum: 0x0000","field":"ip.checksum","value":"0x0000","offset":52,"length":2},
      {"name":"Source Address","show":"Source Address: 10.0.0.1","field":"ip.src","value":"10.0.0.1","offset":54,"length":4},
      {"name":"Destination Address","show":"Destination Address: 10.0.0.2","field":"ip.dst","value":"10.0.0.2","offset":58,"length":4}
    ]}
  ]},
  "Fragmentation needed": {"name":"Internet Control Message Protocol","abbr":"icmp","offset":34,"length":36,"children":[
    {"name":"Type","show":"Type: Destination unreachable (3)","field":"icmp.type","value":"3","offset":34,"length":1},
    {"name":"Code","show":"Code: 4 (Fragmentation needed)","field":"icmp.code","value":"4","offset":35,"length":1},
    {"name":"Checksum","show":"Checksum: 0x8571","field":"icmp.checksum","value":"0x8571","offset":36,"length":2},
    {"name":"Unused","show":"Unused: 00:00","field":"icmp.unused","value":"00:00","offset":38,"length":2},
    {"name":"MTU of next hop","show":"MTU of next hop: 1500","field":"icmp.mtu","value":"1500","offset":40,"length":2},
    {"name":"Embedded IPv4 packet","offset":42,"length":28,"children":[
      {"name":"Version","show":"Version: 4","field":"ip.version","value":"4","offset":42,"length":1},
      {"name":"Header Length","show":"Header Length: 20 bytes (5)","field":"ip.hdr_len","value":"20","offset":42,"length":1},
      {"name":"Differentiated Services Field","show":"Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)","field":"ip.dsfield","value":"0x00","offset":43,"length":1,"children":[
        {"name":"Differentiated Services Codepoint","show":"Differentiated Services Codepoint: Default (0)","field":"ip.dsfield.dscp","value":"0","offset":43,"length":1},
        {"name":"Explicit Congestion Notification","show":"Explicit Congestion Notification: Not ECN-Capable Transport (0)","field":"ip.dsfield.ecn","value":"0","offset":43,"length":1}
      ]},
      {"name":"Total Length","show":"Total Length: 28","field":"ip.len","value":"28","offset":44,"length":2},
      {"name":"Identification","show":"Identification: 0x0000 (0)","field":"ip.id","value":"0x0000","offset":46,"length":2},
      {"name":"Flags","show":"Flags: 0x00","field":"ip.flags","value":"0x00","offset":48,"length":1},
      {"name":"Fragment Offset","show":"Fragment Offset: 0","field":"ip.frag_offset","value":"0","offset":48,"length":2},
      {"name":"Time to Live","show":"Time to Live: 64","field":"ip.ttl","value":"64","offset":50,"length":1},
      {"name":"Protocol","show":"Protocol: UDP (17)","field":"ip.proto","value":"17","offset":51,"length":1},
      {"name":"Header Checksum","show":"Header Checksum: 0x0000","field":"ip.checksum","value":"0x0000","offset":52,"length":2},
      {"name":"Source Address","show":"Source Address: 10.0.0.1","field":"ip.src","value":"10.0.0.1","offset":54,"length":4},
      {"name":"Destination Address","show":"Destination Address: 10.0.0.2","field":"ip.dst","value":"10.0.0.2","offset":58,"length":4}
    ]}
  ]},
  "Fragmentation needed, RFC 4884 length": {"name":"Internet Control Message Protocol","abbr":"icmp","offset":34,"length":36,"children":[
    {"name":"Type","show":"Type: Destination unreachable (3)","field":"icmp.type","value":"3","offset":34,"length":1},
    {"name":"Code","show":"Code: 4 (Fragmentation needed)","field":"icmp.code","value":"4","offset":35,"length":1},
    {"name":"Checksum","show":"Checksum: 0x8270","field":"icmp.checksum","value":"0x8270","offset":36,"length":2},
    {"name":"Unused","show":"Unused: 00","field":"icmp.unused","value":"00","offset":38,"length":1},
    {"name":"Length","show":"Length: 5","field":"icmp.length","value":"5","offset":39,"length":1},
    {"name":"MTU of next hop","show":"MTU of next hop: 1500","field":"icmp.mtu","value":"1500","offset":40,"length":2},
    {"name":"Embedded IPv4 packet","offset":42,"length":28,"children":[
      {"name":"Version","show":"Version: 4","field":"ip.version","value":"4","offset":42,"length":1},
      {"name":"Header Length","show":"Header Length: 20 bytes (5)","field":"ip.hdr_len","value":"20","offset":42,"length":1},
      {"name":"Differentiated Services Field","show":"Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)","field":"ip.dsfield","value":"0x00","offset":43,"length":1,"children":[
        {"name":"Differentiated Services Codepoint","show":"Differentiated Services Codepoint: Default (0)","field":"ip.dsfield.dscp","value":"0","offset":43,"length":1},
        {"name":"Explicit Congestion Notification","show":"Explicit Congestion Notification: Not ECN-Capable Transport (0)","field":"ip.dsfield.ecn","value":"0","offset":43,"length":1}
      ]},
      {"name":"Total Length","show":"Total Length: 28","field":"ip.len","value":"28","offset":44,"length":2},
      {"name":"Identification","show":"Identification: 0x0000 (0)","field":"ip.id","value":"0x0000","offset":46,"length":2},
      {"name":"Flags","show":"Flags: 0x00","field":"ip.flags","value":"0x00","offset":48,"length":1},
      {"name":"Fragment Offset","show":"Fragment Offset: 0","field":"ip.frag_offset","value":"0","offset":48,"length":2},
      {"name":"Time to Live","show":"Time to Live: 64","field":"ip.ttl","value":"64","offset":50,"length":1},
      {"name":"Protocol","show":"Protocol: UDP (17)","field":"ip.proto","value":"17","offset":51,"length":1},
      {"name":"Header Checksum","show":"Header Checksum: 0x0000","field":"ip.checksum","value":"0x0000","offset":52,"length":2},
      {"name":"Source Address","show":"Source Address: 10.0.0.1","field":"ip.src","value":"10.0.0.1","offset":54,"length":4},
      {"name":"Destination Address","show":"Destination Address: 10.0.0.2","field":"ip.dst","value":"10.0.0.2","offset":58,"length":4}
    ]}
  ]},
  "Source quench": {"name":"Internet Control Message Protocol","abbr":"icmp","offset":34,"length":36,"children":[
    {"name":"Type","show":"Type: Source quench (flow control) (4)","field":"icmp.type","value":"4","offset":34,"length":1},
    {"name":"Code","show":"Code: 0","field":"icmp.code","value":"0","offset":35,"length":1},
    {"name":"Checksum","show":"Checksum: 0x0b6d","field":"icmp.checksum","value":"0x0b6d","offset":36,"length":2},
    {"name":"Embedded IPv4 packet","offset":42,"length":28,"children":[
      {"name":"Version","show":"Version: 4","field":"ip.version","value":"4","offset":42,"length":1},
      {"name":"Header Length","show":"Header Length: 20 bytes (5)","field":"ip.hdr_len","value":"20","offset":42,"length":1},
      {"name":"Differentiated Services Field","show":"Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)","field":"ip.dsfield","value":"0x00","offset":43,"length":1,"children":[
        {"name":"Differentiated Services Codepoint","show":"Differentiated Services Codepoint: Default (0)","field":"ip.dsfield.dscp","value":"0","offset":43,"length":1},
        {"name":"Explicit Congestion Notification","show":"Explicit Congestion Notification: Not ECN-Capable Transport (0)","field":"ip.dsfield.ecn","value":"0","offset":43,"length":1}
      ]},
      {"name":"Total Length","show":"Total Length: 28","field":"ip.len","value":"28","offset":44,"length":2},
      {"name":"Identification","show":"Identification: 0x0000 (0)","field":"ip.id","value":"0x0000","offset":46,"length":2},
      {"name":"Flags","show":"Flags: 0x00","field":"ip.flags","value":"0x00","offset":48,"length":1},
      {"name":"Fragment Offset","show":"Fragment Offset: 0","field":"ip.frag_offset","value":"0","offset":48,"length":2},
      {"name":"Time to Live","show":"Time to Live: 64","field":"ip.ttl","value":"64","offset":50,"length":1},
      {"name":"Protocol","show":"Protocol: UDP (17)","field":"ip.proto","value":"17","offset":51,"length":1},
      {"name":"Header Checksum","show":"Header Checksum: 0x0000","field":"ip.checksum","value":"0x0000","offset":52,"length":2},
      {"name":"Source Address","show":"Source Address: 10.0.0.1","field":"ip.src","value":"10.0.0.1","offset":54,"length":4},
      {"name":"Destination Address","show":"Destination Address: 10.0.0.2","field":"ip.dst","value":"10.0.0.2","offset":58,"length":4}
    ]}
  ]},
  "Time exceeded": {"name":"Internet Control Message Protocol","abbr":"icmp","offset":34,"length":28,"children":[
    {"name":"Type","show":"Type: Time-to-live exceeded (11)","field":"icmp.type","value":"11","offset":34,"length":1},
    {"name":"Code","show":"Code: 0 (Time to live exceeded in transit)","field":"icmp.code","value":"0","offset":35,"length":1},
    {"name":"Checksum","show":"Checksum: 0xf4ff","field":"icmp.checksum","value":"0xf4ff","offset":36,"length":2},
    {"name":"Unused","show":"Unused: 00:00:00:00","field":"icmp.unused","value":"00:00:00:00","offset":38,"length":4},
    {"name":"Embedded IPv4 packet","offset":42,"length":20,"children":[
      {"name":"Version","show":"Version: 4","field":"ip.version","value":"4","offset":42,"length":1},
      {"name":"Header Length","show":"Header Length: 20 bytes (5)","field":"ip.hdr_len","value":"20","offset":42,"length":1},
      {"name":"Differentiated Services Field","show":"Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)","field":"ip.dsfield","value":"0x00","offset":43,"length":1,"children":[
        {"name":"Differentiated Services Codepoint","show":"Differentiated Services Codepoint: Default (0)","field":"ip.dsfield.dscp","value":"0","offset":43,"length":1},
        {"name":"Explicit Congestion Notification","show":"Explicit Congestion Notification: Not ECN-Capable Transport (0)","field":"ip.dsfield.ecn","value":"0","offset":43,"length":1}
      ]},
      {"name":"Total Length","show":"Total Length: 28","field":"ip.len","value":"28","offset":44,"length":2},
      {"name":"Identification","show":"Identification: 0x0000 (0)","field":"ip.id","value":"0x0000","offset":46,"length":2},
      {"name":"Flags","show":"Flags: 0x00","field":"ip.flags","value":"0x00","offset":48,"length":1},
      {"name":"Fragment Offset","show":"Fragment Offset: 0","field":"ip.frag_offset","value":"0","offset":48,"length":2},
      {"name":"Time to Live","show":"Time to Live: 64","field":"ip.ttl","value":"64","offset":50,"length":1},
      {"name":"Protocol","show":"Protocol: UDP (17)","field":"ip.proto","value":"17","offset":51,"length":1},
      {"name":"Header Checksum","show":"Header Checksum: 0x0000","field":"ip.checksum","value":"0x0000","offset":52,"length":2},
      {"name":"Source Address","show":"Source Address: 10.0.0.1","field":"ip.src","value":"10.0.0.1","offset":54,"length":4},
      {"name":"Destination Address","show":"Destination Address: 10.0.0.2","field":"ip.dst","value":"10.0.0.2","offset":58,"length":4}
    ]}
  ]},
  "Redirect": {"name":"Internet Control Message Protocol","abbr":"icmp","offset":34,"length":36,"children":[
    {"name":"Type","show":"Type: Redirect (5)","field":"icmp.type","value":"5","offset":34,"length":1},
    {"name":"Code","show":"Code: 1 (Redirect for host)","field":"icmp.code","value":"1","offset":35,"length":1},
    {"name":"Checksum","show":"Checksum: 0xba81","field":"icmp.checksum","value":"0xba81","offset":36,"length":2},
    {"name":"Gateway Address","show":"Gateway Address: 10.0.0.9","field":"icmp.redir_gw","value":"10.0.0.9","offset":38,"length":4},
    {"name":"Embedded IPv4 packet","offset":42,"length":28,"children":[
      {"name":"Version","show":"Version: 4","field":"ip.version","value":"4","offset":42,"length":1},
      {"name":"Header Length","show":"Header Length: 20 bytes (5)","field":"ip.hdr_len","value":"20","offset":42,"length":1},
      {"name":"Differentiated Services Field","show":"Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)","field":"ip.dsfield","value":"0x00","offset":43,"length":1,"children":[
        {"name":"Differentiated Services Codepoint","show":"Differentiated Services Codepoint: Default (0)","field":"ip.dsfield.dscp","value":"0","offset":43,"length":1},
        {"name":"Explicit Congestion Notification","show":"Explicit Congestion Notification: Not ECN-Capable Transport (0)","field":"ip.dsfield.ecn","value":"0","offset":43,"length":1}
      ]},
      {"name":"Total Length","show":"Total Length: 28","field":"ip.len","value":"28","offset":44,"length":2},
      {"name":"Identification","show":"Identification: 0x0000 (0)","field":"ip.id","value":"0x0000","offset":46,"length":2},
      {"name":"Flags","show":"Flags: 0x00","field":"ip.flags","value":"0x00","offset":48,"length":1},
      {"name":"Fragment Offset","show":"Fragment Offset: 0","field":"ip.frag_offset","value":"0","offset":48,"length":2},
      {"name":"Time to Live","show":"Time to Live: 64","field":"ip.ttl","value":"64","offset":50,"length":1},
      {"name":"Protocol","show":"Protocol: UDP (17)","field":"ip.proto","value":"17","offset":51,"length":1},
      {"name":"Header Checksum","show":"Header Checksum: 0x0000","field":"ip.checksum","value":"0x0000","offset":52,"length":2},
      {"name":"Source Address","show":"Source Address: 10.0.0.1","field":"ip.src","value":"10.0.0.1","offset":54,"length":4},
      {"name":"Destination Address","show":"Destination Address: 10.0.0.2","field":"ip.dst","value":"10.0.0.2","offset":58,"length":4}
    ]}
  ]},
  "Parameter problem": {"name":"Internet Control Message Protocol","abbr":"icmp","offset":34,"length":36,"children":[
    {"name":"Type","show":"Type: Parameter problem (12)","field":"icmp.type","value":"12","offset":34,"length":1},
    {"name":"Code","show":"Code: 1 (Required option missing)","field":"icmp.code","value":"1","offset":35,"length":1},
    {"name":"Checksum","show":"Checksum: 0xe4c5","field":"icmp.checksum","value":"0xe4c5","offset":36,"length":2},
    {"name":"Pointer","show":"Pointer: 20","field":"icmp.pointer","value":"20","offset":38,"length":1},
    {"name":"Unused","show":"Unused: 00:00:00","field":"icmp.unused","value":"00:00:00","offset":39,"length":3},
    {"name":"Embedded IPv4 packet","offset":42,"length":28,"children":[
      {"name":"Version","show":"Version: 4","field":"ip.version","value":"4","offset":42,"length":1},
      {"name":"Header Length","show":"Header Length: 20 bytes (5)","field":"ip.hdr_len","value":"20","offset":42,"length":1},
      {"name":"Differentiated Services Field","show":"Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)","field":"ip.dsfield","value":"0x00","offset":43,"length":1,"children":[
        {"name":"Differentiated Services Codepoint","show":"Differentiated Services Codepoint: Default (0)","field":"ip.dsfield.dscp","value":"0","offset":43,"length":1},
        {"name":"Explicit Congestion Notification","show":"Explicit Congestion Notification: Not ECN-Capable Transport (0)","field":"ip.dsfield.ecn","value":"0","offset":43,"length":1}
      ]},
      {"name":"Total Length","show":"Total Length: 28","field":"ip.len","value":"28","offset":44,"length":2},
      {"name":"Identification","show":"Identification: 0x0000 (0)","field":"ip.id","value":"0x0000","offset":46,"length":2},
      {"name":"Flags","show":"Flags: 0x00","field":"ip.flags","value":"0x00","offset":48,"length":1},
      {"name":"Fragment Offset","show":"Fragment Offset: 0","field":"ip.frag_offset","value":"0","offset":48,"length":2},
      {"name":"Time to Live","show":"Time to Live: 64","field":"ip.ttl","value":"64","offset":50,"length":1},
      {"name":"Protocol","show":"Protocol: UDP (17)","field":"ip.proto","value":"17","offset":51,"length":1},
      {"name":"Header Checksum","show":"Header Checksum: 0x0000","field":"ip.checksum","value":"0x0000","offset":52,"length":2},
      {"name":"Source Address","show":"Source Address: 10.0.0.1","field":"ip.src","value":"10.0.0.1","offset":54,"length":4},
      {"name":"Destination Address","show":"Destination Address: 10.0.0.2","field":"ip.dst","value":"10.0.0.2","offset":58,"length":4}
    ]}
  ]},
  "Timestamp request": {"name":"Internet Control Message Protocol","abbr":"icmp","offset":34,"length":20,"children":[
    {"name":"Type","show":"Type: Timestamp request (13)","field":"icmp.type","value":"13","offset":34,"length":1},
    {"name":"Code","show":"Code: 0","field":"icmp.code","value":"0","offset":35,"length":1},
    {"name":"Checksum","show":"Checksum: 0x3512","field":"icmp.checksum","value":"0x3512","offset":36,"length":2},
    {"name":"Identifier (BE)","show":"Identifier (BE): 1 (0x0001)","field":"icmp.ident","value":"1","offset":38,"length":2},
    {"name":"Identifier (LE)","show":"Identifier (LE): 256 (0x0100)","field":"icmp.ident_le","value":"256","offset":38,"length":2},
    {"name":"Sequence Number (BE)","show":"Sequence Number (BE): 5 (0x0005)","field":"icmp.seq","value":"5","offset":40,"length":2},
    {"name":"Sequence Number (LE)","show":"Sequence Number (LE): 1280 (0x0500)","field":"icmp.seq_le","value":"1280","offset":40,"length":2},
    {"name":"Originate Timestamp","show":"Originate Timestamp: 36000000 (10 hours after midnight UTC)","field":"icmp.originate_timestamp","value":"36000000","offset":42,"length":4},
    {"name":"Receive Timestamp","show":"Receive Timestamp: 36000500 (10 hours, 500 milliseconds after midnight UTC)","field":"icmp.receive_timestamp","value":"36000500","offset":46,"length":4},
    {"name":"Transmit Timestamp","show":"Transmit Timestamp: 36001000 (10 hours, 1 second after midnight UTC)","field":"icmp.transmit_timestamp","value":"36001000","offset":50,"length":4}
  ]},
  "Router advertisement": {"name":"Internet Control Message Protocol","abbr":"icmp","offset":34,"length":24,"children":[
    {"name":"Type","show":"Type: Router advertisement (9)","field":"icmp.type","value":"9","offset":34,"length":1},
    {"name":"Code","show":"Code: 0 (Normal router advertisement)","field":"icmp.code","value":"0","offset":35,"length":1},
    {"name":"Checksum","show":"Checksum: 0x71a2","field":"icmp.checksum","value":"0x71a2","offset":36,"length":2},
    {"name":"Number of addresses","show":"Number of addresses: 2","field":"icmp.num_addrs","value":"2","offset":38,"length":1},
    {"name":"Address entry size","show":"Address entry size: 2","field":"icmp.addr_entry_size","value":"2","offset":39,"length":1},
    {"name":"Lifetime","show":"Lifetime: 1800 (30 minutes)","field":"icmp.lifetime","value":"1800","offset":40,"length":2},
    {"name":"Router address","show":"Router address: 10.0.0.1","field":"icmp.router_address","value":"10.0.0.1","offset":42,"length":4},
    {"name":"Preference level","show":"Preference level: 5","field":"icmp.pref_level","value":"5","offset":46,"length":4},
    {"name":"Router address","show":"Router address: 10.0.0.2","field":"icmp.router_address","value":"10.0.0.2","offset":50,"length":4},
    {"name":"Preference level","show":"Preference level: -5","field":"icmp.pref_level","value":"-5","offset":54,"length":4}
  ]},
  "Address mask reply": {"name":"Internet Control Message Protocol","abbr":"icmp","offset":34,"length":14,"children":[
    {"name":"Type","show":"Type: Address mask reply (18)","field":"icmp.type","value":"18","offset":34,"length":1},
    {"name":"Code","show":"Code: 0","field":"icmp.code","value":"0","offset":35,"length":1},
    {"name":"Checksum","show":"Checksum: 0x6cf1","field":"icmp.checksum","value":"0x6cf1","offset":36,"length":2},
    {"name":"Identifier (BE)","show":"Identifier (BE): 1 (0x0001)","field":"icmp.ident","value":"1","offset":38,"length":2},
    {"name":"Identifier (LE)","show":"Identifier (LE): 256 (0x0100)","field":"icmp.ident_le","value":"256","offset":38,"length":2},
    {"name":"Sequence Number (BE)","show":"Sequence Number (BE): 2 (0x0002)","field":"icmp.seq","value":"2","offset":40,"length":2},
    {"name":"Sequence Number (LE)","show":"Sequence Number (LE): 512 (0x0200)","field":"icmp.seq_le","value":"512","offset":40,"length":2},
    {"name":"Address Mask","show":"Address Mask: 255.255.255.0","field":"icmp.address_mask","value":"255.255.255.0","offset":42,"length":4},
    {"name":"ICMP Data","show":"ICMP Data: 2 bytes","field":"icmp.data","value":"2","offset":46,"length":2}
  ]},
  "Type without a described payload": {"name":"Internet Control Message Protocol","abbr":"icmp","offset":34,"length":14,"children":[
    {"name":"Type","show":"Type: Alternate host address (6)","field":"icmp.type","value":"6","offset":34,"length":1},
    {"name":"Code","show":"Code: 0","field":"icmp.code","value":"0","offset":35,"length":1},
    {"name":"Checksum","show":"Checksum: 0x62f7","field":"icmp.checksum","value":"0x62f7","offset":36,"length":2},
    {"name":"ICMP Data","show":"ICMP Data: 6 bytes","field":"icmp.data","value":"6","offset":42,"length":6}
  ]},
  "Unknown type": {"name":"Internet Control Message Protocol","abbr":"icmp","offset":34,"length":12,"children":[
    {"name":"Type","show":"Type: Unknown (200)","field":"icmp.type","value":"200","offset":34,"length":1},
    {"name":"Code","show":"Code: 0","field":"icmp.code","value":"0","offset":35,"length":1},
    {"name":"Checksum","show":"Checksum: 0x38c4","field":"icmp.checksum","value":"0x38c4","offset":36,"length":2},
    {"name":"ICMP Data","show":"ICMP Data: 4 bytes","field":"icmp.data","value":"4","offset":42,"length":4}
  ]},
  "Cut embedded IP header": {"name":"Internet Control Message Protocol","abbr":"icmp","offset":34,"length":16,"children":[
    {"name":"Type","show":"Type: Destination unreachable (3)","field":"icmp.type","value":"3","offset":34,"length":1},
    {"name":"Code","show":"Code: 3 (Port unreachable)","field":"icmp.code","value":"3","offset":35,"length":1},
    {"name":"Checksum","show":"Checksum: 0x8c7e","field":"icmp.checksum","value":"0x8c7e","offset":36,"length":2},
    {"name":"Unused","show":"Unused: 00:00:00:00","field":"icmp.unused","value":"00:00:00:00","offset":38,"length":4},
    {"name":"Embedded IPv4 packet","offset":42,"length":8},
    {"name":"[Malformed]","show":"[Malformed: 20 byte(s) at 0 lie beyond the 8-byte header]","offset":42,"length":8}
  ]}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/prototree/ -run 'TestUDP|TestICMPv4'`

Expected: FAIL，`TestUDP` 和 `TestICMPv4` 报 `the trees differ from testdata/udp.json`、`the trees differ from testdata/icmp.json`。

- [ ] **Step 3: 实现 UDP**

`internal/prototree/udp.go`（完整文件）：

```go
package prototree

import (
	"github.com/gopacket/gopacket/layers"
)

func init() {
	decoders[layers.LayerTypeUDP] = decodeUDP
}

func decodeUDP(b *builder) {
	if !b.has(0, 8) {
		return
	}
	n := b.node
	src, dst := b.u16(0), b.u16(2)
	b.field(n, 0, 2, "Source Port", "udp.srcport", dec(src), dec(src))
	b.field(n, 2, 2, "Destination Port", "udp.dstport", dec(dst), dec(dst))
	length := b.u16(4)
	show := dec(length)
	if length < 8 {
		show += " (bogus, must be >= 8)"
	}
	b.field(n, 4, 2, "Length", "udp.length", dec(length), show)
	sum := b.u16(6)
	b.field(n, 6, 2, "Checksum", "udp.checksum", hexOf(sum, 4), hexOf(sum, 4))
}
```

- [ ] **Step 4: 实现 ICMPv4**

`internal/prototree/icmp.go`（完整文件）：

```go
package prototree

import (
	"fmt"
	"net"
	"strings"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

func init() {
	decoders[layers.LayerTypeICMPv4] = decodeICMPv4
}

var icmpTypes = map[uint8]string{
	0: "Echo (ping) reply", 1: "Reserved", 2: "Reserved", 3: "Destination unreachable",
	4: "Source quench (flow control)", 5: "Redirect", 6: "Alternate host address",
	8: "Echo (ping) request", 9: "Router advertisement", 10: "Router solicitation",
	11: "Time-to-live exceeded", 12: "Parameter problem", 13: "Timestamp request",
	14: "Timestamp reply", 15: "Information request", 16: "Information reply",
	17: "Address mask request", 18: "Address mask reply", 19: "Reserved (for security)",
	30: "Traceroute", 31: "Datagram Conversion Error", 32: "Mobile Host Redirect",
	33: "IPv6 Where-Are-You", 34: "IPv6 I-Am-Here", 35: "Mobile Registration Request",
	36: "Mobile Registration Reply", 37: "Domain Name Request", 38: "Domain Name Reply",
	39: "SKIP", 40: "Photuris", 41: "Experimental mobility protocols",
	42: "Extended Echo request", 43: "Extended Echo reply",
}

var icmpUnreachCodes = map[uint8]string{
	0: "Network unreachable", 1: "Host unreachable", 2: "Protocol unreachable", 3: "Port unreachable",
	4: "Fragmentation needed", 5: "Source route failed", 6: "Destination network unknown",
	7: "Destination host unknown", 8: "Source host isolated", 9: "Network administratively prohibited",
	10: "Host administratively prohibited", 11: "Network unreachable for TOS", 12: "Host unreachable for TOS",
	13: "Communication administratively filtered", 14: "Host precedence violation", 15: "Precedence cutoff in effect",
}

var icmpRedirectCodes = map[uint8]string{
	0: "Redirect for network", 1: "Redirect for host", 2: "Redirect for TOS and network", 3: "Redirect for TOS and host",
}

var icmpRouterAdvertCodes = map[uint8]string{
	0: "Normal router advertisement", 16: "Does not route common traffic",
}

var icmpTTLCodes = map[uint8]string{
	0: "Time to live exceeded in transit", 1: "Fragment reassembly time exceeded",
}

var icmpParamCodes = map[uint8]string{
	0: "Pointer indicates the error", 1: "Required option missing", 2: "Bad length",
}

var icmpPhoturisCodes = map[uint8]string{
	0: "Bad SPI", 1: "Authentication Failed", 2: "Decompression Failed", 3: "Decryption Failed",
	4: "Need Authentication", 5: "Need Authorization",
}

func decodeICMPv4(b *builder) {
	if !b.has(0, 8) {
		return
	}
	n := b.node
	typ, code := b.u8(0), b.u8(1)
	b.field(n, 0, 1, "Type", "icmp.type", dec(typ), named(icmpTypes, typ, dec(typ)))
	b.field(n, 1, 1, "Code", "icmp.code", dec(code), icmpCodeShow(typ, code))
	sum := b.u16(2)
	b.field(n, 2, 2, "Checksum", "icmp.checksum", hexOf(sum, 4), hexOf(sum, 4))

	switch typ {
	case 0, 8, 15, 16:
		icmpIdentSeq(b, n)
		icmpData(b, n, 8)
	case 17, 18:
		icmpIdentSeq(b, n)
		mask := net.IP(b.bytes(8, 4)).String()
		b.field(n, 8, 4, "Address Mask", "icmp.address_mask", mask, mask)
		icmpData(b, n, 12)
	case 13, 14:
		icmpIdentSeq(b, n)
		icmpTimestamps(b, n)
		icmpData(b, n, 20)
	case 3:
		icmpUnused(b, n, code, true)
		icmpEmbeddedIP(b, n)
	case 4:
		icmpEmbeddedIP(b, n)
	case 5:
		gw := net.IP(b.bytes(4, 4)).String()
		b.field(n, 4, 4, "Gateway Address", "icmp.redir_gw", gw, gw)
		icmpEmbeddedIP(b, n)
	case 11:
		icmpUnused(b, n, code, false)
		icmpEmbeddedIP(b, n)
	case 12:
		pointer := b.u8(4)
		b.field(n, 4, 1, "Pointer", "icmp.pointer", dec(pointer), dec(pointer))
		if b.u8(5) > 0 {
			length := b.u8(5)
			b.field(n, 5, 1, "Length", "icmp.length", dec(length), dec(length))
			text := colonHex(b.bytes(6, 2))
			b.field(n, 6, 2, "Unused", "icmp.unused", text, text)
		} else {
			text := colonHex(b.bytes(5, 3))
			b.field(n, 5, 3, "Unused", "icmp.unused", text, text)
		}
		icmpEmbeddedIP(b, n)
	case 9:
		icmpRouterAdvertisement(b, n)
	default:
		icmpData(b, n, 8)
	}
}

// icmpCodeShow shows a code with the name its type's table gives it; a type without a table keeps the bare number.
func icmpCodeShow(typ, code uint8) string {
	var codes map[uint8]string
	switch typ {
	case 3:
		codes = icmpUnreachCodes
	case 5:
		codes = icmpRedirectCodes
	case 9:
		codes = icmpRouterAdvertCodes
	case 11:
		codes = icmpTTLCodes
	case 12:
		codes = icmpParamCodes
	case 40:
		codes = icmpPhoturisCodes
	default:
		return dec(code)
	}
	if name, ok := codes[code]; ok {
		return dec(code) + " (" + name + ")"
	}
	return dec(code) + " (Unknown code: " + dec(code) + ")"
}

// icmpDecHex shows a 16-bit value the way Wireshark's DEC_HEX display does: "47 (0x002f)".
func icmpDecHex(v uint16) string {
	return dec(v) + " (" + hexOf(v, 4) + ")"
}

func icmpIdentSeq(b *builder, n *model.Node) {
	ident := b.u16(4)
	b.field(n, 4, 2, "Identifier (BE)", "icmp.ident", dec(ident), icmpDecHex(ident))
	le := ident<<8 | ident>>8
	b.field(n, 4, 2, "Identifier (LE)", "icmp.ident_le", dec(le), icmpDecHex(le))
	seq := b.u16(6)
	b.field(n, 6, 2, "Sequence Number (BE)", "icmp.seq", dec(seq), icmpDecHex(seq))
	le = seq<<8 | seq>>8
	b.field(n, 6, 2, "Sequence Number (LE)", "icmp.seq_le", dec(le), icmpDecHex(le))
}

func icmpTimestamps(b *builder, n *model.Node) {
	for _, f := range []struct {
		at    int
		title string
		id    string
	}{
		{8, "Originate Timestamp", "icmp.originate_timestamp"},
		{12, "Receive Timestamp", "icmp.receive_timestamp"},
		{16, "Transmit Timestamp", "icmp.transmit_timestamp"},
	} {
		if !b.has(f.at, 4) {
			return
		}
		ts := b.u32(f.at)
		b.field(n, f.at, 4, f.title, f.id, dec(ts), dec(ts)+" ("+humanMilliseconds(int64(ts))+" after midnight UTC)")
	}
}

// icmpUnused adds the four bytes after the common header. An RFC 4884 length byte splits them into an unused byte, the
// length and two more bytes; fragmentation-needed reports the MTU of the next hop in the last two.
func icmpUnused(b *builder, n *model.Node, code uint8, mtu bool) {
	switch {
	case b.u8(5) > 0:
		text := colonHex(b.bytes(4, 1))
		b.field(n, 4, 1, "Unused", "icmp.unused", text, text)
		length := b.u8(5)
		b.field(n, 5, 1, "Length", "icmp.length", dec(length), dec(length))
		if mtu && code == 4 {
			m := b.u16(6)
			b.field(n, 6, 2, "MTU of next hop", "icmp.mtu", dec(m), dec(m))
		} else {
			text := colonHex(b.bytes(6, 2))
			b.field(n, 6, 2, "Unused", "icmp.unused", text, text)
		}
	case mtu && code == 4:
		text := colonHex(b.bytes(4, 2))
		b.field(n, 4, 2, "Unused", "icmp.unused", text, text)
		m := b.u16(6)
		b.field(n, 6, 2, "MTU of next hop", "icmp.mtu", dec(m), dec(m))
	default:
		text := colonHex(b.bytes(4, 4))
		b.field(n, 4, 4, "Unused", "icmp.unused", text, text)
	}
}

// icmpEmbeddedIP hands the bytes an error message carries behind its header to the IPv4 decoder, the way Wireshark
// dissects the embedded packet as IP from the ninth byte of the message.
func icmpEmbeddedIP(b *builder, n *model.Node) {
	inner := b.inside(n, 8, len(b.buf)-8, "Embedded IPv4 packet")
	ipv4Fields(inner, inner.node)
}

func icmpRouterAdvertisement(b *builder, n *model.Node) {
	num, size := int(b.u8(4)), int(b.u8(5))
	b.field(n, 4, 1, "Number of addresses", "icmp.num_addrs", dec(num), dec(num))
	b.field(n, 5, 1, "Address entry size", "icmp.addr_entry_size", dec(size), dec(size))
	life := b.u16(6)
	b.field(n, 6, 2, "Lifetime", "icmp.lifetime", dec(life), dec(life)+" ("+humanSeconds(int64(life))+")")
	at := 8
	if size == 2 {
		for i := 0; i < num && b.has(at, 8); i++ {
			addr := net.IP(b.buf[at : at+4]).String()
			b.field(n, at, 4, "Router address", "icmp.router_address", addr, addr)
			pref := int32(b.u32(at + 4))
			b.field(n, at+4, 4, "Preference level", "icmp.pref_level", dec(int(pref)), dec(int(pref)))
			at += 8
		}
	}
	icmpData(b, n, at)
}

// icmpData adds the bytes the reference file leaves undecoded as one data field.
func icmpData(b *builder, n *model.Node, at int) {
	if at >= len(b.buf) {
		return
	}
	data := b.buf[at:]
	b.field(n, at, len(data), "ICMP Data", "icmp.data", dec(len(data)), fmt.Sprintf("%d bytes", len(data)))
}

// humanSeconds spells a duration in seconds the way Wireshark does: "2 hours, 30 minutes".
func humanSeconds(v int64) string {
	if v == 0 {
		return "0 seconds"
	}
	sign := ""
	if v < 0 {
		sign, v = "-", -v
	}
	return sign + humanTimeParts(uint64(v), 0)
}

// humanMilliseconds spells a duration in milliseconds the way Wireshark does: "10 hours, 0.500 seconds".
func humanMilliseconds(v int64) string {
	if v == 0 {
		return "0 seconds"
	}
	sign := ""
	if v < 0 {
		sign, v = "-", -v
	}
	return sign + humanTimeParts(uint64(v/1000), uint32(v%1000))
}

func humanTimeParts(secs uint64, msecs uint32) string {
	plural := func(n uint64) string {
		if n == 1 {
			return ""
		}
		return "s"
	}
	var parts []string
	if days := secs / 86400; days > 0 {
		parts = append(parts, fmt.Sprintf("%d day%s", days, plural(days)))
	}
	if hours := secs / 3600 % 24; hours > 0 {
		parts = append(parts, fmt.Sprintf("%d hour%s", hours, plural(hours)))
	}
	if mins := secs / 60 % 60; mins > 0 {
		parts = append(parts, fmt.Sprintf("%d minute%s", mins, plural(mins)))
	}
	switch s := secs % 60; {
	case s > 0 && msecs > 0:
		parts = append(parts, fmt.Sprintf("%d.%03d seconds", s, msecs))
	case s > 0:
		parts = append(parts, fmt.Sprintf("%d second%s", s, plural(s)))
	case msecs > 0:
		parts = append(parts, fmt.Sprintf("%d millisecond%s", msecs, plural(uint64(msecs))))
	}
	return strings.Join(parts, ", ")
}
```

- [ ] **Step 5: 运行测试，确认通过**

Run: `go test ./internal/prototree/ -run . -v`

Expected: PASS（`prototree` 包 28 个测试，新增 `TestUDP`、`TestICMPv4`）。

- [ ] **Step 6: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 7: 提交**

```bash
git add internal/prototree/udp.go internal/prototree/udp_test.go internal/prototree/testdata/udp.json internal/prototree/icmp.go internal/prototree/icmp_test.go internal/prototree/testdata/icmp.json
git commit -m "feat: decode UDP and ICMP headers"
```

---

### Task 8: ICMPv6

**Files:**
- Create: `internal/prototree/icmp6.go`
- Create: `internal/prototree/icmp6_test.go`
- Create: `internal/prototree/testdata/icmpv6.json`

**Interfaces:**
- Consumes: 任务 1 的构造器，任务 2 的 `checkGolden` 和 ICMP 的层合并，任务 3 的 `ipv6Fields`，任务 7 的 `humanSeconds`。
- Produces: `decodeICMPv6`；`lifetimeShow(v uint32) string`（Wireshark 的生命周期写法：`3600 (1 hour)`，全 1 是 `Infinity`）。

字段和显示按 Wireshark 的 `packet-icmpv6.c`。节点覆盖 4 字节的头、消息体和数据：Type（`Neighbor Solicitation (135)`）、Code（带代码名）、Checksum，然后按类型：Echo 的 Identifier（十六进制）、Sequence 和数据；目的不可达、时间超时的未用字段（RFC 4884 的长度非零时给 Length of original datagram）和内嵌的 `Embedded IPv6 packet`；Packet Too Big 的 MTU 和内嵌包；参数问题的 Pointer 和内嵌包；Router Solicitation 的 Reserved；Router Advertisement 的 Cur hop limit、Flags（七个子字段）、Router lifetime、Reachable time、Retrans timer；Neighbor Solicitation 和 Advertisement 的 Flags、Target Address；Redirect 的 Target Address 和 Destination Address。后面是邻居发现选项，每个选项一个节点，标题是 Wireshark 的写法 `ICMPv6 Option (Source link-layer address : b8:27:eb:11:22:33)`；解出字段的有 Source 和 Target link-layer address（MAC 或补零的 EUI-64）、Prefix information、Redirected header、MTU、Route Information、Recursive DNS Server，其余给 `Data` 字段。

- [ ] **Step 1: 写失败的测试**

`internal/prototree/icmp6_test.go`（完整文件）：

```go
package prototree

import (
	"net"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestICMPv6(t *testing.T) {
	// The original datagram an error message carries back: an IPv6 header and a UDP header.
	inner := testpackets.Build(testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(40000, 40001))
	mac, _ := net.ParseMAC(testpackets.SrcMAC)
	prefix := layers.ICMPv6Option{Type: layers.ICMPv6OptPrefixInfo, Data: append([]byte{64, 0xc0, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x00, 0x00, 0x00}, net.ParseIP("2001:db8:1::").To16()...)}
	mtu := layers.ICMPv6Option{Type: layers.ICMPv6OptMTU, Data: []byte{0, 0, 0x00, 0x00, 0x05, 0xdc}}
	// gopacket prepends every option it serializes, so the options appear on the wire in the reverse of this order.
	raOptions := []layers.ICMPv6Option{mtu, prefix}
	solicit := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
		&layers.ICMPv6{TypeCode: 135 << 8, Checksum: 0x3c3c}, &layers.ICMPv6NeighborSolicitation{TargetAddress: net.ParseIP("fe80::1")})
	solicit = append(solicit, []byte{1, 3}...)
	solicit = append(solicit, mac...)
	solicit[19] = 32 // the option went in by hand, so the IPv6 payload length needs the 8 extra bytes counted
	// gopacket rejects an option of a length it cannot read itself, so only the 4-byte header reaches the decoder.
	eui64 := net.HardwareAddr{0x52, 0x54, 0x00, 0xff, 0xfe, 0x12, 0x34, 0x56}
	routes := []layers.ICMPv6Option{
		{Type: 25, Data: append([]byte{0, 0, 0, 0, 0x0e, 0x10}, net.ParseIP("2001:db8::53").To16()...)},
		{Type: 24, Data: append([]byte{32, 0x18, 0, 0, 0x07, 0x08}, net.ParseIP("2001:db8::").To16()...)},
		{Type: 24, Data: append([]byte{64, 0x08, 0xff, 0xff, 0xff, 0xff}, make([]byte, 8)...)},
	}
	checkGolden(t, "icmpv6.json", []goldenCase{
		{"Echo request", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 128 << 8, Checksum: 0x8c9b}, &layers.ICMPv6Echo{Identifier: 1, SeqNumber: 1}, gopacket.Payload([]byte("hello"))), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Echo reply", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 129 << 8, Checksum: 0x8d9b}, &layers.ICMPv6Echo{Identifier: 1, SeqNumber: 1}, gopacket.Payload([]byte("hello"))), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Destination unreachable", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 0x0104, Checksum: 0x2121}, gopacket.Payload(append([]byte{6, 0, 0, 0}, inner...))), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Packet Too Big", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 2 << 8, Checksum: 0x0e88}, gopacket.Payload(append([]byte{0, 0, 0x05, 0xdc}, inner...))), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Time exceeded", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 3 << 8, Checksum: 0x3131}, gopacket.Payload(append(make([]byte, 4), inner...))), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Parameter problem", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 4 << 8, Checksum: 0x4040}, gopacket.Payload(append([]byte{0, 0, 0, 40}, inner...))), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Router solicitation", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 133 << 8, Checksum: 0x8c9b}, &layers.ICMPv6RouterSolicitation{}), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Router advertisement with options", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 134 << 8, Checksum: 0x2f2f}, &layers.ICMPv6RouterAdvertisement{HopLimit: 64, Flags: 0xc8, RouterLifetime: 1800, ReachableTime: 60000, RetransTimer: 0, Options: raOptions}), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Neighbor solicitation with a source link-layer address option", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 135 << 8, Checksum: 0x3c3c}, &layers.ICMPv6NeighborSolicitation{TargetAddress: net.ParseIP("fe80::1"), Options: []layers.ICMPv6Option{{Type: layers.ICMPv6OptSourceAddress, Data: mac}}}), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Router advertisement with route information and RDNSS options", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6),
			testpackets.IPv6(layers.IPProtocolICMPv6), &layers.ICMPv6{TypeCode: 134 << 8, Checksum: 0x6a6a},
			&layers.ICMPv6RouterAdvertisement{HopLimit: 64, RouterLifetime: 0, ReachableTime: 0, RetransTimer: 0, Options: routes}), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Neighbor solicitation with an EUI-64 source link-layer address option", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6),
			testpackets.IPv6(layers.IPProtocolICMPv6), &layers.ICMPv6{TypeCode: 135 << 8, Checksum: 0x3d3d},
			&layers.ICMPv6NeighborSolicitation{TargetAddress: net.ParseIP("fe80::1"), Options: []layers.ICMPv6Option{
				{Type: layers.ICMPv6OptSourceAddress, Data: append(append([]byte{}, eui64...), make([]byte, 6)...)}}}),
			layers.LinkTypeEthernet, "icmpv6", 0},
		{"Neighbor advertisement", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 136 << 8, Checksum: 0x4b4b}, &layers.ICMPv6NeighborAdvertisement{Flags: 0xe0, TargetAddress: net.ParseIP("fe80::2")}), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Redirect with a target link-layer address option", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 137 << 8, Checksum: 0x5a5a}, &layers.ICMPv6Redirect{TargetAddress: net.ParseIP("fe80::9"), DestinationAddress: net.ParseIP("2001:db8::9"), Options: []layers.ICMPv6Option{{Type: layers.ICMPv6OptTargetAddress, Data: mac}}}), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Unknown type", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 222<<8 | 5, Checksum: 0x6969}, gopacket.Payload([]byte{1, 2, 3, 4})), layers.LinkTypeEthernet, "icmpv6", 0},
		{"Neighbor solicitation with an option whose length runs past the message", solicit, layers.LinkTypeEthernet, "icmpv6", 0},
		{"Destination unreachable with a truncated embedded packet", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6),
			&layers.ICMPv6{TypeCode: 0x0104, Checksum: 0x2121}, gopacket.Payload(append([]byte{6, 0, 0, 0}, inner[:16]...))), layers.LinkTypeEthernet, "icmpv6", 0},
	})
}
```

`internal/prototree/testdata/icmpv6.json`（完整文件）：

```json
{
  "Echo request": {"name":"Internet Control Message Protocol v6","abbr":"icmpv6","offset":54,"length":13,"children":[
    {"name":"Type","show":"Type: Echo (ping) request (128)","field":"icmpv6.type","value":"128","offset":54,"length":1},
    {"name":"Code","show":"Code: 0","field":"icmpv6.code","value":"0","offset":55,"length":1},
    {"name":"Checksum","show":"Checksum: 0x8c9b","field":"icmpv6.checksum","value":"0x8c9b","offset":56,"length":2},
    {"name":"Identifier","show":"Identifier: 0x0001","field":"icmpv6.echo.identifier","value":"0x0001","offset":58,"length":2},
    {"name":"Sequence","show":"Sequence: 1","field":"icmpv6.echo.sequence_number","value":"1","offset":60,"length":2},
    {"name":"Data","show":"Data: 5 bytes","field":"icmpv6.data","value":"5","offset":62,"length":5}
  ]},
  "Echo reply": {"name":"Internet Control Message Protocol v6","abbr":"icmpv6","offset":54,"length":13,"children":[
    {"name":"Type","show":"Type: Echo (ping) reply (129)","field":"icmpv6.type","value":"129","offset":54,"length":1},
    {"name":"Code","show":"Code: 0","field":"icmpv6.code","value":"0","offset":55,"length":1},
    {"name":"Checksum","show":"Checksum: 0x8d9b","field":"icmpv6.checksum","value":"0x8d9b","offset":56,"length":2},
    {"name":"Identifier","show":"Identifier: 0x0001","field":"icmpv6.echo.identifier","value":"0x0001","offset":58,"length":2},
    {"name":"Sequence","show":"Sequence: 1","field":"icmpv6.echo.sequence_number","value":"1","offset":60,"length":2},
    {"name":"Data","show":"Data: 5 bytes","field":"icmpv6.data","value":"5","offset":62,"length":5}
  ]},
  "Destination unreachable": {"name":"Internet Control Message Protocol v6","abbr":"icmpv6","offset":54,"length":56,"children":[
    {"name":"Type","show":"Type: Destination Unreachable (1)","field":"icmpv6.type","value":"1","offset":54,"length":1},
    {"name":"Code","show":"Code: 4 (Port unreachable)","field":"icmpv6.code","value":"4","offset":55,"length":1},
    {"name":"Checksum","show":"Checksum: 0x2121","field":"icmpv6.checksum","value":"0x2121","offset":56,"length":2},
    {"name":"Length of original datagram","show":"Length of original datagram: 6","field":"icmpv6.length","value":"6","offset":58,"length":1},
    {"name":"Reserved","show":"Reserved: 00:00:00","field":"icmpv6.reserved","value":"00:00:00","offset":59,"length":3},
    {"name":"Embedded IPv6 packet","offset":62,"length":40,"children":[
      {"name":"Version","show":"Version: 6","field":"ipv6.version","value":"6","offset":62,"length":1},
      {"name":"Traffic Class","show":"Traffic Class: 0x00000000 (DSCP: CS0, ECN: Not-ECT)","field":"ipv6.tclass","value":"0x00000000","offset":62,"length":4,"children":[
        {"name":"Differentiated Services Codepoint","show":"Differentiated Services Codepoint: Default (0)","field":"ipv6.tclass.dscp","value":"0","offset":62,"length":4},
        {"name":"Explicit Congestion Notification","show":"Explicit Congestion Notification: Not ECN-Capable Transport (0)","field":"ipv6.tclass.ecn","value":"0","offset":62,"length":4}
      ]},
      {"name":"Flow Label","show":"Flow Label: 0x00000","field":"ipv6.flow","value":"0x00000","offset":62,"length":4},
      {"name":"Payload Length","show":"Payload Length: 8","field":"ipv6.plen","value":"8","offset":66,"length":2},
      {"name":"Next Header","show":"Next Header: UDP (17)","field":"ipv6.nxt","value":"17","offset":68,"length":1},
      {"name":"Hop Limit","show":"Hop Limit: 64","field":"ipv6.hlim","value":"64","offset":69,"length":1},
      {"name":"Source Address","show":"Source Address: 2001:db8::1","field":"ipv6.src","value":"2001:db8::1","offset":70,"length":16},
      {"name":"Destination Address","show":"Destination Address: 2001:db8::2","field":"ipv6.dst","value":"2001:db8::2","offset":86,"length":16}
    ]}
  ]},
  "Packet Too Big": {"name":"Internet Control Message Protocol v6","abbr":"icmpv6","offset":54,"length":56,"children":[
    {"name":"Type","show":"Type: Packet Too Big (2)","field":"icmpv6.type","value":"2","offset":54,"length":1},
    {"name":"Code","show":"Code: 0","field":"icmpv6.code","value":"0","offset":55,"length":1},
    {"name":"Checksum","show":"Checksum: 0x0e88","field":"icmpv6.checksum","value":"0x0e88","offset":56,"length":2},
    {"name":"MTU","show":"MTU: 1500","field":"icmpv6.mtu","value":"1500","offset":58,"length":4},
    {"name":"Embedded IPv6 packet","offset":62,"length":40,"children":[
      {"name":"Version","show":"Version: 6","field":"ipv6.version","value":"6","offset":62,"length":1},
      {"name":"Traffic Class","show":"Traffic Class: 0x00000000 (DSCP: CS0, ECN: Not-ECT)","field":"ipv6.tclass","value":"0x00000000","offset":62,"length":4,"children":[
        {"name":"Differentiated Services Codepoint","show":"Differentiated Services Codepoint: Default (0)","field":"ipv6.tclass.dscp","value":"0","offset":62,"length":4},
        {"name":"Explicit Congestion Notification","show":"Explicit Congestion Notification: Not ECN-Capable Transport (0)","field":"ipv6.tclass.ecn","value":"0","offset":62,"length":4}
      ]},
      {"name":"Flow Label","show":"Flow Label: 0x00000","field":"ipv6.flow","value":"0x00000","offset":62,"length":4},
      {"name":"Payload Length","show":"Payload Length: 8","field":"ipv6.plen","value":"8","offset":66,"length":2},
      {"name":"Next Header","show":"Next Header: UDP (17)","field":"ipv6.nxt","value":"17","offset":68,"length":1},
      {"name":"Hop Limit","show":"Hop Limit: 64","field":"ipv6.hlim","value":"64","offset":69,"length":1},
      {"name":"Source Address","show":"Source Address: 2001:db8::1","field":"ipv6.src","value":"2001:db8::1","offset":70,"length":16},
      {"name":"Destination Address","show":"Destination Address: 2001:db8::2","field":"ipv6.dst","value":"2001:db8::2","offset":86,"length":16}
    ]}
  ]},
  "Time exceeded": {"name":"Internet Control Message Protocol v6","abbr":"icmpv6","offset":54,"length":56,"children":[
    {"name":"Type","show":"Type: Time Exceeded (3)","field":"icmpv6.type","value":"3","offset":54,"length":1},
    {"name":"Code","show":"Code: 0 (Hop limit exceeded in transit)","field":"icmpv6.code","value":"0","offset":55,"length":1},
    {"name":"Checksum","show":"Checksum: 0x3131","field":"icmpv6.checksum","value":"0x3131","offset":56,"length":2},
    {"name":"Reserved","show":"Reserved: 00:00:00:00","field":"icmpv6.reserved","value":"00:00:00:00","offset":58,"length":4},
    {"name":"Embedded IPv6 packet","offset":62,"length":40,"children":[
      {"name":"Version","show":"Version: 6","field":"ipv6.version","value":"6","offset":62,"length":1},
      {"name":"Traffic Class","show":"Traffic Class: 0x00000000 (DSCP: CS0, ECN: Not-ECT)","field":"ipv6.tclass","value":"0x00000000","offset":62,"length":4,"children":[
        {"name":"Differentiated Services Codepoint","show":"Differentiated Services Codepoint: Default (0)","field":"ipv6.tclass.dscp","value":"0","offset":62,"length":4},
        {"name":"Explicit Congestion Notification","show":"Explicit Congestion Notification: Not ECN-Capable Transport (0)","field":"ipv6.tclass.ecn","value":"0","offset":62,"length":4}
      ]},
      {"name":"Flow Label","show":"Flow Label: 0x00000","field":"ipv6.flow","value":"0x00000","offset":62,"length":4},
      {"name":"Payload Length","show":"Payload Length: 8","field":"ipv6.plen","value":"8","offset":66,"length":2},
      {"name":"Next Header","show":"Next Header: UDP (17)","field":"ipv6.nxt","value":"17","offset":68,"length":1},
      {"name":"Hop Limit","show":"Hop Limit: 64","field":"ipv6.hlim","value":"64","offset":69,"length":1},
      {"name":"Source Address","show":"Source Address: 2001:db8::1","field":"ipv6.src","value":"2001:db8::1","offset":70,"length":16},
      {"name":"Destination Address","show":"Destination Address: 2001:db8::2","field":"ipv6.dst","value":"2001:db8::2","offset":86,"length":16}
    ]}
  ]},
  "Parameter problem": {"name":"Internet Control Message Protocol v6","abbr":"icmpv6","offset":54,"length":56,"children":[
    {"name":"Type","show":"Type: Parameter Problem (4)","field":"icmpv6.type","value":"4","offset":54,"length":1},
    {"name":"Code","show":"Code: 0 (Erroneous header field encountered)","field":"icmpv6.code","value":"0","offset":55,"length":1},
    {"name":"Checksum","show":"Checksum: 0x4040","field":"icmpv6.checksum","value":"0x4040","offset":56,"length":2},
    {"name":"Pointer","show":"Pointer: 40","field":"icmpv6.pointer","value":"40","offset":58,"length":4},
    {"name":"Embedded IPv6 packet","offset":62,"length":40,"children":[
      {"name":"Version","show":"Version: 6","field":"ipv6.version","value":"6","offset":62,"length":1},
      {"name":"Traffic Class","show":"Traffic Class: 0x00000000 (DSCP: CS0, ECN: Not-ECT)","field":"ipv6.tclass","value":"0x00000000","offset":62,"length":4,"children":[
        {"name":"Differentiated Services Codepoint","show":"Differentiated Services Codepoint: Default (0)","field":"ipv6.tclass.dscp","value":"0","offset":62,"length":4},
        {"name":"Explicit Congestion Notification","show":"Explicit Congestion Notification: Not ECN-Capable Transport (0)","field":"ipv6.tclass.ecn","value":"0","offset":62,"length":4}
      ]},
      {"name":"Flow Label","show":"Flow Label: 0x00000","field":"ipv6.flow","value":"0x00000","offset":62,"length":4},
      {"name":"Payload Length","show":"Payload Length: 8","field":"ipv6.plen","value":"8","offset":66,"length":2},
      {"name":"Next Header","show":"Next Header: UDP (17)","field":"ipv6.nxt","value":"17","offset":68,"length":1},
      {"name":"Hop Limit","show":"Hop Limit: 64","field":"ipv6.hlim","value":"64","offset":69,"length":1},
      {"name":"Source Address","show":"Source Address: 2001:db8::1","field":"ipv6.src","value":"2001:db8::1","offset":70,"length":16},
      {"name":"Destination Address","show":"Destination Address: 2001:db8::2","field":"ipv6.dst","value":"2001:db8::2","offset":86,"length":16}
    ]}
  ]},
  "Router solicitation": {"name":"Internet Control Message Protocol v6","abbr":"icmpv6","offset":54,"length":8,"children":[
    {"name":"Type","show":"Type: Router Solicitation (133)","field":"icmpv6.type","value":"133","offset":54,"length":1},
    {"name":"Code","show":"Code: 0","field":"icmpv6.code","value":"0","offset":55,"length":1},
    {"name":"Checksum","show":"Checksum: 0x8c9b","field":"icmpv6.checksum","value":"0x8c9b","offset":56,"length":2},
    {"name":"Reserved","show":"Reserved: 00:00:00:00","field":"icmpv6.reserved","value":"00:00:00:00","offset":58,"length":4}
  ]},
  "Router advertisement with options": {"name":"Internet Control Message Protocol v6","abbr":"icmpv6","offset":54,"length":56,"children":[
    {"name":"Type","show":"Type: Router Advertisement (134)","field":"icmpv6.type","value":"134","offset":54,"length":1},
    {"name":"Code","show":"Code: 0","field":"icmpv6.code","value":"0","offset":55,"length":1},
    {"name":"Checksum","show":"Checksum: 0x2f2f","field":"icmpv6.checksum","value":"0x2f2f","offset":56,"length":2},
    {"name":"Cur hop limit","show":"Cur hop limit: 64","field":"icmpv6.nd.ra.cur_hop_limit","value":"64","offset":58,"length":1},
    {"name":"Flags","show":"Flags: 0xc8","field":"icmpv6.nd.ra.flag","value":"0xc8","offset":59,"length":1,"children":[
      {"name":"Managed address configuration","show":"Managed address configuration: Set","field":"icmpv6.nd.ra.flag.m","value":"1","offset":59,"length":1},
      {"name":"Other configuration","show":"Other configuration: Set","field":"icmpv6.nd.ra.flag.o","value":"1","offset":59,"length":1},
      {"name":"Home Agent","show":"Home Agent: Not set","field":"icmpv6.nd.ra.flag.h","value":"0","offset":59,"length":1},
      {"name":"Prf (Default Router Preference)","show":"Prf (Default Router Preference): High (1)","field":"icmpv6.nd.ra.flag.prf","value":"1","offset":59,"length":1},
      {"name":"ND Proxy","show":"ND Proxy: Not set","field":"icmpv6.nd.ra.flag.p","value":"0","offset":59,"length":1},
      {"name":"SNAC Router","show":"SNAC Router: Not set","field":"icmpv6.nd.ra.flag.s","value":"0","offset":59,"length":1},
      {"name":"Reserved","show":"Reserved: 0","field":"icmpv6.nd.ra.flag.rsv","value":"0","offset":59,"length":1}
    ]},
    {"name":"Router lifetime (s)","show":"Router lifetime (s): 1800","field":"icmpv6.nd.ra.router_lifetime","value":"1800","offset":60,"length":2},
    {"name":"Reachable time (ms)","show":"Reachable time (ms): 60000","field":"icmpv6.nd.ra.reachable_time","value":"60000","offset":62,"length":4},
    {"name":"Retrans timer (ms)","show":"Retrans timer (ms): 0","field":"icmpv6.nd.ra.retrans_timer","value":"0","offset":66,"length":4},
    {"name":"ICMPv6 Option","show":"ICMPv6 Option (Prefix information : 2001:db8:1::/64)","offset":70,"length":32,"children":[
      {"name":"Type","show":"Type: Prefix information (3)","field":"icmpv6.opt.type","value":"3","offset":70,"length":1},
      {"name":"Length","show":"Length: 4 (32 bytes)","field":"icmpv6.opt.length","value":"4","offset":71,"length":1},
      {"name":"Prefix Length","show":"Prefix Length: 64","field":"icmpv6.opt.prefix.length","value":"64","offset":72,"length":1},
      {"name":"Flag","show":"Flag: 0xc0","field":"icmpv6.opt.prefix.flag","value":"0xc0","offset":73,"length":1,"children":[
        {"name":"On-link Flag (L)","show":"On-link Flag (L): Set","field":"icmpv6.opt.prefix.flag.l","value":"1","offset":73,"length":1},
        {"name":"Autonomous Address Configuration Flag (A)","show":"Autonomous Address Configuration Flag (A): Set","field":"icmpv6.opt.prefix.flag.a","value":"1","offset":73,"length":1},
        {"name":"Router Address Flag (R)","show":"Router Address Flag (R): Not set","field":"icmpv6.opt.prefix.flag.r","value":"0","offset":73,"length":1},
        {"name":"DHCPv6-PD Preferred Flag (P)","show":"DHCPv6-PD Preferred Flag (P): Not set","field":"icmpv6.opt.prefix.flag.p","value":"0","offset":73,"length":1},
        {"name":"Reserved","show":"Reserved: 0","field":"icmpv6.opt.prefix.flag.reserved","value":"0","offset":73,"length":1}
      ]},
      {"name":"Valid Lifetime","show":"Valid Lifetime: Infinity","field":"icmpv6.opt.prefix.valid_lifetime","value":"Infinity","offset":74,"length":4},
      {"name":"Preferred Lifetime","show":"Preferred Lifetime: 3600 (1 hour)","field":"icmpv6.opt.prefix.preferred_lifetime","value":"3600 (1 hour)","offset":78,"length":4},
      {"name":"Reserved","offset":82,"length":4},
      {"name":"Prefix","show":"Prefix: 2001:db8:1::","field":"icmpv6.opt.prefix","value":"2001:db8:1::","offset":86,"length":16}
    ]},
    {"name":"ICMPv6 Option","show":"ICMPv6 Option (MTU : 1500)","offset":102,"length":8,"children":[
      {"name":"Type","show":"Type: MTU (5)","field":"icmpv6.opt.type","value":"5","offset":102,"length":1},
      {"name":"Length","show":"Length: 1 (8 bytes)","field":"icmpv6.opt.length","value":"1","offset":103,"length":1},
      {"name":"Reserved","offset":104,"length":2},
      {"name":"MTU","show":"MTU: 1500","field":"icmpv6.opt.mtu","value":"1500","offset":106,"length":4}
    ]}
  ]},
  "Neighbor solicitation with a source link-layer address option": {"name":"Internet Control Message Protocol v6","abbr":"icmpv6","offset":54,"length":32,"children":[
    {"name":"Type","show":"Type: Neighbor Solicitation (135)","field":"icmpv6.type","value":"135","offset":54,"length":1},
    {"name":"Code","show":"Code: 0","field":"icmpv6.code","value":"0","offset":55,"length":1},
    {"name":"Checksum","show":"Checksum: 0x3c3c","field":"icmpv6.checksum","value":"0x3c3c","offset":56,"length":2},
    {"name":"Reserved","show":"Reserved: 00:00:00:00","field":"icmpv6.reserved","value":"00:00:00:00","offset":58,"length":4},
    {"name":"Target Address","show":"Target Address: fe80::1","field":"icmpv6.nd.ns.target_address","value":"fe80::1","offset":62,"length":16},
    {"name":"ICMPv6 Option","show":"ICMPv6 Option (Source link-layer address : b8:27:eb:11:22:33)","offset":78,"length":8,"children":[
      {"name":"Type","show":"Type: Source link-layer address (1)","field":"icmpv6.opt.type","value":"1","offset":78,"length":1},
      {"name":"Length","show":"Length: 1 (8 bytes)","field":"icmpv6.opt.length","value":"1","offset":79,"length":1},
      {"name":"Link-layer address","show":"Link-layer address: b8:27:eb:11:22:33","field":"icmpv6.opt.linkaddr","value":"b8:27:eb:11:22:33","offset":80,"length":6}
    ]}
  ]},
  "Router advertisement with route information and RDNSS options": {"name":"Internet Control Message Protocol v6","abbr":"icmpv6","offset":54,"length":80,"children":[
    {"name":"Type","show":"Type: Router Advertisement (134)","field":"icmpv6.type","value":"134","offset":54,"length":1},
    {"name":"Code","show":"Code: 0","field":"icmpv6.code","value":"0","offset":55,"length":1},
    {"name":"Checksum","show":"Checksum: 0x6a6a","field":"icmpv6.checksum","value":"0x6a6a","offset":56,"length":2},
    {"name":"Cur hop limit","show":"Cur hop limit: 64","field":"icmpv6.nd.ra.cur_hop_limit","value":"64","offset":58,"length":1},
    {"name":"Flags","show":"Flags: 0x00","field":"icmpv6.nd.ra.flag","value":"0x00","offset":59,"length":1,"children":[
      {"name":"Managed address configuration","show":"Managed address configuration: Not set","field":"icmpv6.nd.ra.flag.m","value":"0","offset":59,"length":1},
      {"name":"Other configuration","show":"Other configuration: Not set","field":"icmpv6.nd.ra.flag.o","value":"0","offset":59,"length":1},
      {"name":"Home Agent","show":"Home Agent: Not set","field":"icmpv6.nd.ra.flag.h","value":"0","offset":59,"length":1},
      {"name":"Prf (Default Router Preference)","show":"Prf (Default Router Preference): Medium (0)","field":"icmpv6.nd.ra.flag.prf","value":"0","offset":59,"length":1},
      {"name":"ND Proxy","show":"ND Proxy: Not set","field":"icmpv6.nd.ra.flag.p","value":"0","offset":59,"length":1},
      {"name":"SNAC Router","show":"SNAC Router: Not set","field":"icmpv6.nd.ra.flag.s","value":"0","offset":59,"length":1},
      {"name":"Reserved","show":"Reserved: 0","field":"icmpv6.nd.ra.flag.rsv","value":"0","offset":59,"length":1}
    ]},
    {"name":"Router lifetime (s)","show":"Router lifetime (s): 0","field":"icmpv6.nd.ra.router_lifetime","value":"0","offset":60,"length":2},
    {"name":"Reachable time (ms)","show":"Reachable time (ms): 0","field":"icmpv6.nd.ra.reachable_time","value":"0","offset":62,"length":4},
    {"name":"Retrans timer (ms)","show":"Retrans timer (ms): 0","field":"icmpv6.nd.ra.retrans_timer","value":"0","offset":66,"length":4},
    {"name":"ICMPv6 Option","show":"ICMPv6 Option (Route Information : High ::/64)","offset":70,"length":16,"children":[
      {"name":"Type","show":"Type: Route Information (24)","field":"icmpv6.opt.type","value":"24","offset":70,"length":1},
      {"name":"Length","show":"Length: 2 (16 bytes)","field":"icmpv6.opt.length","value":"2","offset":71,"length":1},
      {"name":"Prefix Length","show":"Prefix Length: 64","field":"icmpv6.opt.prefix.length","value":"64","offset":72,"length":1},
      {"name":"Flag","show":"Flag: 0x08","field":"icmpv6.opt.route_info.flag","value":"0x08","offset":73,"length":1,"children":[
        {"name":"Route Preference","show":"Route Preference: High (1)","field":"icmpv6.opt.route_info.flag.route_preference","value":"1","offset":73,"length":1},
        {"name":"Reserved","show":"Reserved: 0","field":"icmpv6.opt.route_info.flag.reserved","value":"0","offset":73,"length":1}
      ]},
      {"name":"Route Lifetime","show":"Route Lifetime: Infinity","field":"icmpv6.opt.route_lifetime","value":"Infinity","offset":74,"length":4},
      {"name":"Prefix","show":"Prefix: ::","field":"icmpv6.opt.prefix","value":"::","offset":78,"length":8}
    ]},
    {"name":"ICMPv6 Option","show":"ICMPv6 Option (Route Information : Low 2001:db8::/32)","offset":86,"length":24,"children":[
      {"name":"Type","show":"Type: Route Information (24)","field":"icmpv6.opt.type","value":"24","offset":86,"length":1},
      {"name":"Length","show":"Length: 3 (24 bytes)","field":"icmpv6.opt.length","value":"3","offset":87,"length":1},
      {"name":"Prefix Length","show":"Prefix Length: 32","field":"icmpv6.opt.prefix.length","value":"32","offset":88,"length":1},
      {"name":"Flag","show":"Flag: 0x18","field":"icmpv6.opt.route_info.flag","value":"0x18","offset":89,"length":1,"children":[
        {"name":"Route Preference","show":"Route Preference: Low (3)","field":"icmpv6.opt.route_info.flag.route_preference","value":"3","offset":89,"length":1},
        {"name":"Reserved","show":"Reserved: 0","field":"icmpv6.opt.route_info.flag.reserved","value":"0","offset":89,"length":1}
      ]},
      {"name":"Route Lifetime","show":"Route Lifetime: 1800 (30 minutes)","field":"icmpv6.opt.route_lifetime","value":"1800 (30 minutes)","offset":90,"length":4},
      {"name":"Prefix","show":"Prefix: 2001:db8::","field":"icmpv6.opt.prefix","value":"2001:db8::","offset":94,"length":16}
    ]},
    {"name":"ICMPv6 Option","show":"ICMPv6 Option (Recursive DNS Server 2001:db8::53)","offset":110,"length":24,"children":[
      {"name":"Type","show":"Type: Recursive DNS Server (25)","field":"icmpv6.opt.type","value":"25","offset":110,"length":1},
      {"name":"Length","show":"Length: 3 (24 bytes)","field":"icmpv6.opt.length","value":"3","offset":111,"length":1},
      {"name":"Reserved","offset":112,"length":2},
      {"name":"Lifetime","show":"Lifetime: 3600 (1 hour)","field":"icmpv6.opt.rdnss.lifetime","value":"3600 (1 hour)","offset":114,"length":4},
      {"name":"Recursive DNS Servers","show":"Recursive DNS Servers: 2001:db8::53","field":"icmpv6.opt.rdnss","value":"2001:db8::53","offset":118,"length":16}
    ]}
  ]},
  "Neighbor solicitation with an EUI-64 source link-layer address option": {"name":"Internet Control Message Protocol v6","abbr":"icmpv6","offset":54,"length":40,"children":[
    {"name":"Type","show":"Type: Neighbor Solicitation (135)","field":"icmpv6.type","value":"135","offset":54,"length":1},
    {"name":"Code","show":"Code: 0","field":"icmpv6.code","value":"0","offset":55,"length":1},
    {"name":"Checksum","show":"Checksum: 0x3d3d","field":"icmpv6.checksum","value":"0x3d3d","offset":56,"length":2},
    {"name":"Reserved","show":"Reserved: 00:00:00:00","field":"icmpv6.reserved","value":"00:00:00:00","offset":58,"length":4},
    {"name":"Target Address","show":"Target Address: fe80::1","field":"icmpv6.nd.ns.target_address","value":"fe80::1","offset":62,"length":16},
    {"name":"ICMPv6 Option","show":"ICMPv6 Option (Source link-layer address : 52:54:00:ff:fe:12:34:56)","offset":78,"length":16,"children":[
      {"name":"Type","show":"Type: Source link-layer address (1)","field":"icmpv6.opt.type","value":"1","offset":78,"length":1},
      {"name":"Length","show":"Length: 2 (16 bytes)","field":"icmpv6.opt.length","value":"2","offset":79,"length":1},
      {"name":"Link-layer address","show":"Link-layer address: 52:54:00:ff:fe:12:34:56","field":"icmpv6.opt.linkaddr","value":"52:54:00:ff:fe:12:34:56","offset":80,"length":8},
      {"name":"Padding","offset":88,"length":6}
    ]}
  ]},
  "Neighbor advertisement": {"name":"Internet Control Message Protocol v6","abbr":"icmpv6","offset":54,"length":24,"children":[
    {"name":"Type","show":"Type: Neighbor Advertisement (136)","field":"icmpv6.type","value":"136","offset":54,"length":1},
    {"name":"Code","show":"Code: 0","field":"icmpv6.code","value":"0","offset":55,"length":1},
    {"name":"Checksum","show":"Checksum: 0x4b4b","field":"icmpv6.checksum","value":"0x4b4b","offset":56,"length":2},
    {"name":"Flags","show":"Flags: 0xe0000000","field":"icmpv6.nd.na.flag","value":"0xe0000000","offset":58,"length":4,"children":[
      {"name":"Router","show":"Router: Set","field":"icmpv6.nd.na.flag.r","value":"1","offset":58,"length":4},
      {"name":"Solicited","show":"Solicited: Set","field":"icmpv6.nd.na.flag.s","value":"1","offset":58,"length":4},
      {"name":"Override","show":"Override: Set","field":"icmpv6.nd.na.flag.o","value":"1","offset":58,"length":4},
      {"name":"Reserved","show":"Reserved: 0","field":"icmpv6.nd.na.flag.rsv","value":"0","offset":58,"length":4}
    ]},
    {"name":"Target Address","show":"Target Address: fe80::2","field":"icmpv6.nd.na.target_address","value":"fe80::2","offset":62,"length":16}
  ]},
  "Redirect with a target link-layer address option": {"name":"Internet Control Message Protocol v6","abbr":"icmpv6","offset":54,"length":48,"children":[
    {"name":"Type","show":"Type: Redirect (137)","field":"icmpv6.type","value":"137","offset":54,"length":1},
    {"name":"Code","show":"Code: 0","field":"icmpv6.code","value":"0","offset":55,"length":1},
    {"name":"Checksum","show":"Checksum: 0x5a5a","field":"icmpv6.checksum","value":"0x5a5a","offset":56,"length":2},
    {"name":"Reserved","show":"Reserved: 00:00:00:00","field":"icmpv6.reserved","value":"00:00:00:00","offset":58,"length":4},
    {"name":"Target Address","show":"Target Address: fe80::9","field":"icmpv6.nd.rd.target_address","value":"fe80::9","offset":62,"length":16},
    {"name":"Destination Address","show":"Destination Address: 2001:db8::9","field":"icmpv6.nd.rd.destination_address","value":"2001:db8::9","offset":78,"length":16},
    {"name":"ICMPv6 Option","show":"ICMPv6 Option (Target link-layer address : b8:27:eb:11:22:33)","offset":94,"length":8,"children":[
      {"name":"Type","show":"Type: Target link-layer address (2)","field":"icmpv6.opt.type","value":"2","offset":94,"length":1},
      {"name":"Length","show":"Length: 1 (8 bytes)","field":"icmpv6.opt.length","value":"1","offset":95,"length":1},
      {"name":"Link-layer address","show":"Link-layer address: b8:27:eb:11:22:33","field":"icmpv6.opt.linkaddr","value":"b8:27:eb:11:22:33","offset":96,"length":6}
    ]}
  ]},
  "Unknown type": {"name":"Internet Control Message Protocol v6","abbr":"icmpv6","offset":54,"length":8,"children":[
    {"name":"Type","show":"Type: Unknown (222)","field":"icmpv6.type","value":"222","offset":54,"length":1},
    {"name":"Code","show":"Code: 5","field":"icmpv6.code","value":"5","offset":55,"length":1},
    {"name":"Checksum","show":"Checksum: 0x6969","field":"icmpv6.checksum","value":"0x6969","offset":56,"length":2},
    {"name":"Data","show":"Data: 4 bytes","field":"icmpv6.data","value":"4","offset":58,"length":4}
  ]},
  "Neighbor solicitation with an option whose length runs past the message": {"name":"Internet Control Message Protocol v6","abbr":"icmpv6","offset":54,"length":4,"children":[
    {"name":"Type","show":"Type: Neighbor Solicitation (135)","field":"icmpv6.type","value":"135","offset":54,"length":1},
    {"name":"Code","show":"Code: 0","field":"icmpv6.code","value":"0","offset":55,"length":1},
    {"name":"Checksum","show":"Checksum: 0x3c3c","field":"icmpv6.checksum","value":"0x3c3c","offset":56,"length":2},
    {"name":"[Malformed]","show":"[Malformed: 20 byte(s) at 4 lie beyond the 4-byte header]","offset":58,"length":0}
  ]},
  "Destination unreachable with a truncated embedded packet": {"name":"Internet Control Message Protocol v6","abbr":"icmpv6","offset":54,"length":24,"children":[
    {"name":"Type","show":"Type: Destination Unreachable (1)","field":"icmpv6.type","value":"1","offset":54,"length":1},
    {"name":"Code","show":"Code: 4 (Port unreachable)","field":"icmpv6.code","value":"4","offset":55,"length":1},
    {"name":"Checksum","show":"Checksum: 0x2121","field":"icmpv6.checksum","value":"0x2121","offset":56,"length":2},
    {"name":"Length of original datagram","show":"Length of original datagram: 6","field":"icmpv6.length","value":"6","offset":58,"length":1},
    {"name":"Reserved","show":"Reserved: 00:00:00","field":"icmpv6.reserved","value":"00:00:00","offset":59,"length":3},
    {"name":"Embedded IPv6 packet","offset":62,"length":16},
    {"name":"[Malformed]","show":"[Malformed: 40 byte(s) at 0 lie beyond the 16-byte header]","offset":62,"length":16}
  ]}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/prototree/ -run TestICMPv6`

Expected: FAIL，`TestICMPv6` 报 `the trees differ from testdata/icmpv6.json`。

- [ ] **Step 3: 实现 ICMPv6**

`internal/prototree/icmp6.go`（完整文件）：

```go
package prototree

import (
	"fmt"
	"net"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

func init() {
	decoders[layers.LayerTypeICMPv6] = decodeICMPv6
}

var icmpv6TypeNames = map[uint8]string{
	1:   "Destination Unreachable",
	2:   "Packet Too Big",
	3:   "Time Exceeded",
	4:   "Parameter Problem",
	100: "Private experimentation",
	101: "Private experimentation",
	127: "Reserved for expansion of ICMPv6 error messages",
	128: "Echo (ping) request",
	129: "Echo (ping) reply",
	130: "Multicast Listener Query",
	131: "Multicast Listener Report",
	132: "Multicast Listener Done",
	133: "Router Solicitation",
	134: "Router Advertisement",
	135: "Neighbor Solicitation",
	136: "Neighbor Advertisement",
	137: "Redirect",
	138: "Router Renumbering",
	139: "Node Information Query",
	140: "Node Information Reply",
	141: "Inverse Neighbor Discovery Solicitation",
	142: "Inverse Neighbor Discovery Advertisement",
	143: "Multicast Listener Report Message v2",
	144: "Home Agent Address Discovery Request",
	145: "Home Agent Address Discovery Reply",
	146: "Mobile Prefix Solicitation",
	147: "Mobile Prefix Advertisement",
	148: "Certification Path Solicitation",
	149: "Certification Path Advertisement",
	150: "Experimental Mobility",
	151: "Multicast Router Advertisement",
	152: "Multicast Router Solicitation",
	153: "Multicast Router Termination",
	154: "FMIPv6",
	155: "RPL Control",
	156: "Locator Update",
	157: "Duplicate Address Request",
	158: "Duplicate Address Confirmation",
	159: "MPL Control Message",
	160: "Extended Echo request",
	161: "Extended Echo reply",
	200: "Private experimentation",
	201: "Private experimentation",
	255: "Reserved for expansion of ICMPv6 informational messages",
}

var icmpv6UnreachCodes = map[uint8]string{
	0: "No route to destination",
	1: "Administratively prohibited",
	2: "Beyond scope of source address",
	3: "Address unreachable",
	4: "Port unreachable",
	5: "Source address failed ingress/egress policy",
	6: "Reject route to destination",
	7: "Error in Source Routing Header",
	8: "Headers too long",
}

var icmpv6TimeExceededCodes = map[uint8]string{
	0: "Hop limit exceeded in transit",
	1: "Fragment reassembly time exceeded",
}

var icmpv6ParamProblemCodes = map[uint8]string{
	0:  "Erroneous header field encountered",
	1:  "Unrecognized Next Header type encountered",
	2:  "Unrecognized IPv6 option encountered",
	3:  "IPv6 First Fragment has incomplete IPv6 Header Chain",
	4:  "SR Upper-layer Header Error",
	5:  "Unrecognized Next Header type encountered by intermediate node",
	6:  "Extension header too big",
	7:  "Extension header chain too long",
	8:  "Too many extension headers",
	9:  "Too many options in extension header",
	10: "Option too big",
}

var icmpv6RouterPrefs = map[uint8]string{0: "Medium", 1: "High", 2: "Reserved", 3: "Low"}

// icmpv6OptionNames is Wireshark's value table for the type byte of a neighbor-discovery option.
var icmpv6OptionNames = map[uint8]string{
	1: "Source link-layer address", 2: "Target link-layer address", 3: "Prefix information", 4: "Redirected header",
	5: "MTU", 6: "NBMA Shortcut Limit Option", 7: "Advertisement Interval", 8: "Home Agent Information",
	9: "Source Address List", 10: "Target Address List", 11: "CGA", 12: "RSA Signature", 13: "Timestamp", 14: "Nonce",
	15: "Trust Anchor", 16: "Certificate", 17: "IP Address/Prefix Option", 18: "New Router Prefix Information",
	19: "Link-layer Address", 20: "Neighbor Advertisement Acknowledgment", 21: "PvD ID", 23: "MAP",
	24: "Route Information", 25: "Recursive DNS Server", 26: "RA Flags Extension", 27: "Handover Key Request",
	28: "Handover Key Reply", 29: "Handover Assist Information", 30: "Mobile Node Identifier Option",
	31: "DNS Search List Option", 32: "Proxy Signature (PS)", 33: "Address Registration Option",
	34: "6LoWPAN Context Option", 35: "Authoritative Border Router", 36: "6LoWPAN Capability Indication Option",
	37: "DHCP Captive-Portal", 38: "PREF64 Option", 39: "Crypto-ID Parameters Option (CIPO)",
	40: "NDP Signature Option (NDPSO)", 41: "Resource Directory Address Option", 42: "Consistent Uptime Option",
	138: "CARD Request", 139: "CARD Reply", 144: "Encrypted DNS Option",
	253: "RFC3692-style Experiment 1", 254: "RFC3692-style Experiment 2",
}

func decodeICMPv6(b *builder) {
	if !b.has(0, 4) {
		return
	}
	n := b.node
	typ, code := b.u8(0), b.u8(1)
	b.field(n, 0, 1, "Type", "icmpv6.type", dec(typ), named(icmpv6TypeNames, typ, dec(typ)))
	b.field(n, 1, 1, "Code", "icmpv6.code", dec(code), icmpv6CodeShow(typ, code))
	b.field(n, 2, 2, "Checksum", "icmpv6.checksum", hexOf(b.u16(2), 4), hexOf(b.u16(2), 4))
	switch typ {
	case 1, 3:
		icmpv6ErrorBody(b, n)
	case 2:
		if !b.has(4, 4) {
			return
		}
		mtu := b.u32(4)
		b.field(n, 4, 4, "MTU", "icmpv6.mtu", dec(mtu), dec(mtu))
		icmpv6EmbeddedPacket(b, n, 8)
	case 4:
		if !b.has(4, 4) {
			return
		}
		pointer := b.u32(4)
		b.field(n, 4, 4, "Pointer", "icmpv6.pointer", dec(pointer), dec(pointer))
		icmpv6EmbeddedPacket(b, n, 8)
	case 128, 129:
		icmpv6Echo(b, n)
	case 133:
		icmpv6RouterSolicitation(b, n)
	case 134:
		icmpv6RouterAdvertisement(b, n)
	case 135:
		icmpv6NeighborSolicitation(b, n)
	case 136:
		icmpv6NeighborAdvertisement(b, n)
	case 137:
		icmpv6Redirect(b, n)
	default:
		icmpv6Data(b, n, 4)
	}
}

// icmpv6CodeShow shows a code with the name its type's table gives it; a type without a table keeps the bare number.
func icmpv6CodeShow(typ, code uint8) string {
	var codes map[uint8]string
	switch typ {
	case 1:
		codes = icmpv6UnreachCodes
	case 3:
		codes = icmpv6TimeExceededCodes
	case 4:
		codes = icmpv6ParamProblemCodes
	default:
		return dec(code)
	}
	if name, ok := codes[code]; ok {
		return dec(code) + " (" + name + ")"
	}
	return dec(code)
}

// icmpv6ErrorBody adds the body of destination-unreachable and time-exceeded messages: the original-datagram
// length of RFC 4884 when it is set, the reserved bytes, then the embedded IPv6 packet.
func icmpv6ErrorBody(b *builder, n *model.Node) {
	if !b.has(4, 4) {
		return
	}
	if length := b.u8(4); length != 0 {
		b.field(n, 4, 1, "Length of original datagram", "icmpv6.length", dec(length), dec(length))
		r := colonHex(b.bytes(5, 3))
		b.field(n, 5, 3, "Reserved", "icmpv6.reserved", r, r)
	} else {
		r := colonHex(b.bytes(4, 4))
		b.field(n, 4, 4, "Reserved", "icmpv6.reserved", r, r)
	}
	icmpv6EmbeddedPacket(b, n, 8)
}

// icmpv6EmbeddedPacket adds the IPv6 header an error message carries from at.
func icmpv6EmbeddedPacket(b *builder, n *model.Node, at int) {
	inner := b.inside(n, at, 40, "Embedded IPv6 packet")
	ipv6Fields(inner, inner.node)
}

// icmpv6Data adds one Data field over whatever the message still holds from at.
func icmpv6Data(b *builder, n *model.Node, at int) {
	if rest := len(b.buf) - at; rest > 0 {
		b.field(n, at, rest, "Data", "icmpv6.data", dec(rest), fmt.Sprintf("%d bytes", rest))
	}
}

func icmpv6Echo(b *builder, n *model.Node) {
	if !b.has(4, 4) {
		return
	}
	id := b.u16(4)
	b.field(n, 4, 2, "Identifier", "icmpv6.echo.identifier", hexOf(id, 4), hexOf(id, 4))
	b.field(n, 6, 2, "Sequence", "icmpv6.echo.sequence_number", dec(b.u16(6)), dec(b.u16(6)))
	icmpv6Data(b, n, 8)
}

func icmpv6RouterSolicitation(b *builder, n *model.Node) {
	if !b.has(4, 4) {
		return
	}
	r := colonHex(b.bytes(4, 4))
	b.field(n, 4, 4, "Reserved", "icmpv6.reserved", r, r)
	icmpv6Options(b, n, 8)
}

func icmpv6RouterAdvertisement(b *builder, n *model.Node) {
	if !b.has(4, 12) {
		return
	}
	b.field(n, 4, 1, "Cur hop limit", "icmpv6.nd.ra.cur_hop_limit", dec(b.u8(4)), dec(b.u8(4)))
	flags := b.u8(5)
	f := b.field(n, 5, 1, "Flags", "icmpv6.nd.ra.flag", hexOf(flags, 2), hexOf(flags, 2))
	b.field(f, 5, 1, "Managed address configuration", "icmpv6.nd.ra.flag.m", bit(flags&0x80 != 0), setOrNot(flags&0x80 != 0))
	b.field(f, 5, 1, "Other configuration", "icmpv6.nd.ra.flag.o", bit(flags&0x40 != 0), setOrNot(flags&0x40 != 0))
	b.field(f, 5, 1, "Home Agent", "icmpv6.nd.ra.flag.h", bit(flags&0x20 != 0), setOrNot(flags&0x20 != 0))
	prf := (flags & 0x18) >> 3
	b.field(f, 5, 1, "Prf (Default Router Preference)", "icmpv6.nd.ra.flag.prf", dec(prf), named(icmpv6RouterPrefs, prf, dec(prf)))
	b.field(f, 5, 1, "ND Proxy", "icmpv6.nd.ra.flag.p", bit(flags&0x04 != 0), setOrNot(flags&0x04 != 0))
	b.field(f, 5, 1, "SNAC Router", "icmpv6.nd.ra.flag.s", bit(flags&0x02 != 0), setOrNot(flags&0x02 != 0))
	rsv := flags & 0x01
	b.field(f, 5, 1, "Reserved", "icmpv6.nd.ra.flag.rsv", dec(rsv), dec(rsv))
	b.field(n, 6, 2, "Router lifetime (s)", "icmpv6.nd.ra.router_lifetime", dec(b.u16(6)), dec(b.u16(6)))
	b.field(n, 8, 4, "Reachable time (ms)", "icmpv6.nd.ra.reachable_time", dec(b.u32(8)), dec(b.u32(8)))
	b.field(n, 12, 4, "Retrans timer (ms)", "icmpv6.nd.ra.retrans_timer", dec(b.u32(12)), dec(b.u32(12)))
	icmpv6Options(b, n, 16)
}

func icmpv6NeighborSolicitation(b *builder, n *model.Node) {
	if !b.has(4, 20) {
		return
	}
	r := colonHex(b.bytes(4, 4))
	b.field(n, 4, 4, "Reserved", "icmpv6.reserved", r, r)
	target := net.IP(b.buf[8:24]).String()
	b.field(n, 8, 16, "Target Address", "icmpv6.nd.ns.target_address", target, target)
	icmpv6Options(b, n, 24)
}

func icmpv6NeighborAdvertisement(b *builder, n *model.Node) {
	if !b.has(4, 20) {
		return
	}
	flags := b.u32(4)
	f := b.field(n, 4, 4, "Flags", "icmpv6.nd.na.flag", hexOf(flags, 8), hexOf(flags, 8))
	b.field(f, 4, 4, "Router", "icmpv6.nd.na.flag.r", bit(flags&0x80000000 != 0), setOrNot(flags&0x80000000 != 0))
	b.field(f, 4, 4, "Solicited", "icmpv6.nd.na.flag.s", bit(flags&0x40000000 != 0), setOrNot(flags&0x40000000 != 0))
	b.field(f, 4, 4, "Override", "icmpv6.nd.na.flag.o", bit(flags&0x20000000 != 0), setOrNot(flags&0x20000000 != 0))
	rsv := flags & 0x1fffffff
	b.field(f, 4, 4, "Reserved", "icmpv6.nd.na.flag.rsv", dec(rsv), dec(rsv))
	target := net.IP(b.buf[8:24]).String()
	b.field(n, 8, 16, "Target Address", "icmpv6.nd.na.target_address", target, target)
	icmpv6Options(b, n, 24)
}

func icmpv6Redirect(b *builder, n *model.Node) {
	if !b.has(4, 36) {
		return
	}
	r := colonHex(b.bytes(4, 4))
	b.field(n, 4, 4, "Reserved", "icmpv6.reserved", r, r)
	target := net.IP(b.buf[8:24]).String()
	b.field(n, 8, 16, "Target Address", "icmpv6.nd.rd.target_address", target, target)
	dest := net.IP(b.buf[24:40]).String()
	b.field(n, 24, 16, "Destination Address", "icmpv6.nd.rd.destination_address", dest, dest)
	icmpv6Options(b, n, 40)
}

// icmpv6Options adds the neighbor-discovery options the message holds from at, one node per option, stopping at
// the first that does not fit.
func icmpv6Options(b *builder, n *model.Node, at int) {
	for at < len(b.buf) {
		if !b.has(at, 2) {
			return
		}
		t := b.u8(at)
		length := int(b.u8(at+1)) * 8
		if length == 0 {
			b.fail(at, "option %d has a length of 0", t)
			return
		}
		if at+length > len(b.buf) {
			b.fail(at, "option %d is %d bytes long, which does not fit into the %d bytes left", t, length, len(b.buf)-at)
			return
		}
		o := b.add(n, &model.Node{Name: "ICMPv6 Option", Show: "ICMPv6 Option (" + icmpv6OptionShow(b.buf, at, length) + ")"}, at, length)
		b.field(o, at, 1, "Type", "icmpv6.opt.type", dec(t), named(icmpv6OptionNames, t, dec(t)))
		b.field(o, at+1, 1, "Length", "icmpv6.opt.length", dec(length/8), fmt.Sprintf("%d (%d bytes)", length/8, length))
		icmpv6OptionBody(b, o, at, length)
		at += length
	}
}

// icmpv6OptionShow is what Wireshark puts inside the parentheses of an option's line: the option's name and, for the
// options that carry addresses or a number at their top, those too. The option is [at, at+length) of buf.
func icmpv6OptionShow(buf []byte, at, length int) string {
	t := buf[at]
	name, known := icmpv6OptionNames[t]
	if !known {
		return "Unknown " + dec(t)
	}
	switch t {
	case 1, 2:
		if addr := icmpv6LinkAddr(buf, at, length); addr != nil {
			return name + " : " + addr.String()
		}
	case 3:
		if length >= 32 {
			return fmt.Sprintf("%s : %s/%d", name, net.IP(buf[at+16:at+32]).String(), buf[at+2])
		}
	case 5:
		if length >= 8 {
			return fmt.Sprintf("%s : %d", name, uint32(buf[at+4])<<24|uint32(buf[at+5])<<16|uint32(buf[at+6])<<8|uint32(buf[at+7]))
		}
	case 24:
		if length < 8 {
			return name
		}
		text := fmt.Sprintf("%s : %s", name, icmpv6RouterPrefs[buf[at+3]>>3&3])
		switch length {
		case 8:
			text += fmt.Sprintf(" ::/%d", buf[at+2])
		case 16, 24:
			text += fmt.Sprintf(" %s/%d", icmpv6Prefix(buf, at+8, length-8), buf[at+2])
		}
		return text
	case 25:
		text := name
		for p := at + 8; p+16 <= at+length; p += 16 {
			text += " " + net.IP(buf[p:p+16]).String()
		}
		return text
	}
	return name
}

// icmpv6Prefix is the text of the prefix that starts at at and has size bytes in buf, the way Wireshark prints it
// for a Route Information option: the prefix is an IPv6 address, so the bytes it does not have are zero.
func icmpv6Prefix(buf []byte, at, size int) string {
	prefix := make([]byte, 16)
	copy(prefix, buf[at:at+size])
	return net.IP(prefix).String()
}

func icmpv6OptionBody(b *builder, o *model.Node, at, length int) {
	switch b.u8(at) {
	case 1, 2:
		addr := icmpv6LinkAddr(b.buf, at, length)
		if addr == nil {
			raw := colonHex(b.buf[at+2 : at+length])
			b.field(o, at+2, length-2, "Link-layer address", "icmpv6.opt.linkaddr", raw, raw)
			break
		}
		b.field(o, at+2, len(addr), "Link-layer address", "icmpv6.opt.linkaddr", addr.String(), addr.String())
		if len(addr) == 8 {
			b.group(o, at+10, 6, "Padding", "")
		}
	case 3:
		icmpv6PrefixInfo(b, o, at, length)
	case 4:
		icmpv6RedirectedHeader(b, o, at, length)
	case 5:
		// Wireshark shows the reserved bytes of an option as a title only.
		b.group(o, at+2, 2, "Reserved", "")
		mtu := b.u32(at + 4)
		b.field(o, at+4, 4, "MTU", "icmpv6.opt.mtu", dec(mtu), dec(mtu))
	case 24:
		icmpv6RouteInfo(b, o, at, length)
	case 25:
		b.group(o, at+2, 2, "Reserved", "")
		lifetime := b.u32(at + 4)
		b.field(o, at+4, 4, "Lifetime", "icmpv6.opt.rdnss.lifetime", lifetimeShow(lifetime), lifetimeShow(lifetime))
		for p := at + 8; p+16 <= at+length; p += 16 {
			addr := net.IP(b.buf[p : p+16]).String()
			b.field(o, p, 16, "Recursive DNS Servers", "icmpv6.opt.rdnss", addr, addr)
		}
		if (length-8)%16 != 0 {
			b.fail(at, "recursive DNS server option of %d bytes does not hold whole addresses", length)
		}
	default:
		icmpv6Data(b, o, at+2)
	}
}

// icmpv6LinkAddr returns the link-layer address of an option of one of Wireshark's two sized forms: a MAC in an
// 8-byte option, or an EUI-64 in a 16-byte option padded with zeros. An option of any other shape has none here.
func icmpv6LinkAddr(buf []byte, at, length int) net.HardwareAddr {
	switch {
	case length == 8:
		return net.HardwareAddr(buf[at+2 : at+8])
	case length == 16 && icmpv6IsZero(buf[at+10:at+16]):
		return net.HardwareAddr(buf[at+2 : at+10])
	}
	return nil
}

func icmpv6IsZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func icmpv6PrefixInfo(b *builder, o *model.Node, at, length int) {
	if length < 32 {
		b.fail(at, "prefix information option is %d bytes long, which does not hold the 32 bytes its fields need", length)
		return
	}
	plen := b.u8(at + 2)
	b.field(o, at+2, 1, "Prefix Length", "icmpv6.opt.prefix.length", dec(plen), dec(plen))
	flags := b.u8(at + 3)
	f := b.field(o, at+3, 1, "Flag", "icmpv6.opt.prefix.flag", hexOf(flags, 2), hexOf(flags, 2))
	b.field(f, at+3, 1, "On-link Flag (L)", "icmpv6.opt.prefix.flag.l", bit(flags&0x80 != 0), setOrNot(flags&0x80 != 0))
	b.field(f, at+3, 1, "Autonomous Address Configuration Flag (A)", "icmpv6.opt.prefix.flag.a", bit(flags&0x40 != 0), setOrNot(flags&0x40 != 0))
	b.field(f, at+3, 1, "Router Address Flag (R)", "icmpv6.opt.prefix.flag.r", bit(flags&0x20 != 0), setOrNot(flags&0x20 != 0))
	b.field(f, at+3, 1, "DHCPv6-PD Preferred Flag (P)", "icmpv6.opt.prefix.flag.p", bit(flags&0x10 != 0), setOrNot(flags&0x10 != 0))
	rsv := flags & 0x0f
	b.field(f, at+3, 1, "Reserved", "icmpv6.opt.prefix.flag.reserved", dec(rsv), dec(rsv))
	valid, preferred := b.u32(at+4), b.u32(at+8)
	b.field(o, at+4, 4, "Valid Lifetime", "icmpv6.opt.prefix.valid_lifetime", lifetimeShow(valid), lifetimeShow(valid))
	b.field(o, at+8, 4, "Preferred Lifetime", "icmpv6.opt.prefix.preferred_lifetime", lifetimeShow(preferred), lifetimeShow(preferred))
	b.group(o, at+12, 4, "Reserved", "")
	prefix := net.IP(b.buf[at+16 : at+32]).String()
	b.field(o, at+16, 16, "Prefix", "icmpv6.opt.prefix", prefix, prefix)
}

// icmpv6RouteInfo adds a Route Information option: the prefix length, the preference and the lifetime of a route,
// and the prefix as far as the option holds it.
func icmpv6RouteInfo(b *builder, o *model.Node, at, length int) {
	plen := b.u8(at + 2)
	b.field(o, at+2, 1, "Prefix Length", "icmpv6.opt.prefix.length", dec(plen), dec(plen))
	flags := b.u8(at + 3)
	f := b.field(o, at+3, 1, "Flag", "icmpv6.opt.route_info.flag", hexOf(flags, 2), hexOf(flags, 2))
	prf := flags >> 3 & 3
	b.field(f, at+3, 1, "Route Preference", "icmpv6.opt.route_info.flag.route_preference", dec(prf), icmpv6RouterPrefs[prf]+" ("+dec(prf)+")")
	rsv := flags & 0xe7
	b.field(f, at+3, 1, "Reserved", "icmpv6.opt.route_info.flag.reserved", dec(rsv), dec(rsv))
	lifetime := b.u32(at + 4)
	b.field(o, at+4, 4, "Route Lifetime", "icmpv6.opt.route_lifetime", lifetimeShow(lifetime), lifetimeShow(lifetime))
	switch {
	case length == 8:
	case length == 16 || length == 24:
		prefix := icmpv6Prefix(b.buf, at+8, length-8)
		b.field(o, at+8, length-8, "Prefix", "icmpv6.opt.prefix", prefix, prefix)
	default:
		b.fail(at, "route information option is %d bytes long, not 8, 16 or 24", length)
	}
}

// icmpv6RedirectedHeader adds the packet a redirected-header option carries; Wireshark dissects it as IPv6 when its
// first nibble says 6 and shows it as data otherwise.
func icmpv6RedirectedHeader(b *builder, o *model.Node, at, length int) {
	b.group(o, at+2, 6, "Reserved", "")
	if length <= 8 {
		return
	}
	b.group(o, at+8, length-8, "Redirected Packet", "")
	if b.u8(at+8)&0xf0 == 0x60 {
		inner := b.inside(o, at+8, length-8, "Embedded IPv6 packet")
		ipv6Fields(inner, inner.node)
		return
	}
	data := b.buf[at+8 : at+length]
	b.field(o, at+8, len(data), "Data", "icmpv6.data", dec(len(data)), fmt.Sprintf("%d bytes", len(data)))
}

// lifetimeShow shows a lifetime the way Wireshark does: Infinity when every bit is set, else the seconds and their
// spelling.
func lifetimeShow(v uint32) string {
	if v == 0xffffffff {
		return "Infinity"
	}
	return fmt.Sprintf("%d (%s)", v, humanSeconds(int64(v)))
}
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/prototree/ -run . -v`

Expected: PASS（`prototree` 包 29 个测试，新增 `TestICMPv6`）。

- [ ] **Step 5: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 6: 提交**

```bash
git add internal/prototree/icmp6.go internal/prototree/icmp6_test.go internal/prototree/testdata/icmpv6.json
git commit -m "feat: decode ICMPv6 messages and neighbor-discovery options"
```

---

### Task 9: 协议节点的摘要

**Files:**
- Create: `internal/decode/summary.go`
- Create: `internal/decode/summary_test.go`
- Modify: `internal/decode/info.go`
- Modify: `internal/decode/info_test.go`（一行）
- Modify: `internal/decode/decode.go`（一行）

**Interfaces:**
- Consumes: 任务 2 的 `describe` 回调；上一份计划的 Info 函数 `tcpInfo`、`udpInfo`、`arpInfo`、`icmpv4Info`、`icmpv6Info`、`hopLimit`、`dataLen`、`layerAfter`。
- Produces:
  - `layerSummary(ls []gopacket.Layer, i int) string`：协议节点的摘要，`decode.Packet` 通过 `Build` 的回调使用它。有 Info 格式的层（ARP、TCP、UDP、ICMPv4、ICMPv6、两种分片）用 Info 文本；Ethernet、IPv4、IPv6 是 `Src: …, Dst: …`；VLAN 是 `PRI: 3, DEI: 1, ID: 100`；其余层返回空字符串。gopacket 没能读出头的层也返回空字符串。
  - `info.go` 里新抽出、给两边共用的函数：`outermostIP(ls) (*layers.IPv4, *layers.IPv6)`、`fragmented(v *layers.IPv4) bool`、`ipv4FragmentInfo(v *layers.IPv4) string`、`ipv6FragmentInfo(v *layers.IPv6Fragment) string`。

`infoOf` 的行为只有一处变化：IPv4 分片的 Info 里 `off=` 从头里的块数改成字节数（见“取舍与出入”第 16 条）。

- [ ] **Step 1: 写失败的测试**

`internal/decode/summary_test.go`（完整文件）：

```go
package decode

import (
	"reflect"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestLayerSummaries(t *testing.T) {
	eth, ip6 := "eth=Src: b8:27:eb:11:22:33, Dst: aa:bb:cc:dd:ee:ff", "ipv6=Src: 2001:db8::1, Dst: 2001:db8::2"
	cases := []struct {
		name string
		data []byte
		want []string
	}{
		{"TCP over IPv4", ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!"))),
			[]string{eth, "ipv4=Src: 10.0.0.1, Dst: 10.0.0.2", "tcp=40000 → 40001 [.] Seq=0 Ack=0 Win=65535 Len=6", "data=6 byte(s)"}},
		{"VLAN tag", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeDot1Q), &layers.Dot1Q{Priority: 3, DropEligible: true, VLANIdentifier: 100, Type: layers.EthernetTypeIPv4}, testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001)),
			[]string{eth, "vlan=PRI: 3, DEI: 1, ID: 100", "ipv4=Src: 10.0.0.1, Dst: 10.0.0.2", "tcp=40000 → 40001 [.] Seq=0 Ack=0 Win=65535 Len=0", "data=2 byte(s)"}},
		{"ARP request", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()),
			[]string{eth, "arp=Who has 10.0.0.9? Tell 10.0.0.1", "data=18 byte(s)"}},
		{"UDP over IPv6", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi!"))),
			[]string{eth, ip6, "udp=40000 → 40001 Len=3", "data=3 byte(s)"}},
		{"IPv4 fragment", func() []byte {
			ip := testpackets.IPv4(layers.IPProtocolUDP)
			ip.Flags, ip.FragOffset, ip.Id = layers.IPv4MoreFragments, 185, 0x1a2b
			return ethernet(ip, gopacket.Payload(make([]byte, 100)))
		}(),
			[]string{eth, "ipv4=Fragmented IP protocol (proto=UDP 17, off=1480, ID=0x1a2b)", "data=100 byte(s)"}},
		{"IPv6 fragment", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolIPv6Fragment), &layers.IPv6Fragment{NextHeader: layers.IPProtocolUDP, FragmentOffset: 185, MoreFragments: true, Identification: 0xdeadbeef}, gopacket.Payload(make([]byte, 8))),
			[]string{eth, ip6, "ipv6_frag=Fragmented IPv6 protocol (proto=UDP 17, off=1480, ID=0xdeadbeef)", "data=8 byte(s)"}},
		// The last node is the padding that makes the frame 60 bytes long; the echo data belongs to the ICMP node.
		{"ICMP echo", ethernet(testpackets.IPv4(layers.IPProtocolICMPv4), &layers.ICMPv4{TypeCode: 8 << 8, Id: 1, Seq: 256}, gopacket.Payload([]byte("ping"))),
			[]string{eth, "ipv4=Src: 10.0.0.1, Dst: 10.0.0.2", "icmp=Echo (ping) request id=0x0001 seq=256 (ttl=64)", "data=14 byte(s)"}},
		{"ICMPv6 echo", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6), &layers.ICMPv6{TypeCode: 128 << 8}, gopacket.Payload([]byte{0, 1, 0, 2, 0xaa})),
			[]string{eth, ip6, "icmpv6=Echo (ping) request id=0x0001 seq=2 (hop limit=64)"}},
		{"TCP header that could not be read", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), gopacket.Payload(make([]byte, 6))),
			[]string{eth, "ipv4=Src: 10.0.0.1, Dst: 10.0.0.2", "tcp=", "malformed=Malformed Packet: Invalid TCP header. Length 6 less than 20"}},
	}
	for _, c := range cases {
		var got []string
		for _, n := range decodeFrame(t, c.data, layers.LinkTypeEthernet).Tree.Children {
			if n.Abbr != "" && n.Abbr != "frame" {
				got = append(got, n.Abbr+"="+n.Show)
			}
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}
```

`TestFragmentInfo` 里构造 IPv4 分片时把块数写成 185（线上的真实值），期望的 Info 仍然是 `off=1480`。

在 `internal/decode/info_test.go` 里，把构造 IPv4 分片的那一行改成线上的块数：

```go
	ip.Flags, ip.FragOffset, ip.Id = layers.IPv4MoreFragments, 1480, 0x1a2b
```

换成：

```go
	ip.Flags, ip.FragOffset, ip.Id = layers.IPv4MoreFragments, 185, 0x1a2b
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/decode/ -run .`

Expected: FAIL。`TestFragmentInfo` 报 `IPv4 fragment info = "Fragmented IP protocol (proto=UDP 17, off=185, ID=0x1a2b)"`；`TestLayerSummaries` 报协议节点的摘要为空，如 `"tcp="`。

- [ ] **Step 3: 实现摘要的选择规则**

`internal/decode/summary.go`（完整文件）：

```go
package decode

import (
	"fmt"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// layerSummary is the line a protocol node shows next to its name. A layer with an Info text of its own uses that
// text; the others name their endpoints the way Wireshark's protocol lines do. A header gopacket could not read
// has nothing worth showing.
func layerSummary(ls []gopacket.Layer, i int) string {
	l := ls[i]
	if len(l.LayerContents()) == 0 {
		return ""
	}
	switch v := l.(type) {
	case *layers.Ethernet:
		return fmt.Sprintf("Src: %s, Dst: %s", v.SrcMAC, v.DstMAC)
	case *layers.Dot1Q:
		return fmt.Sprintf("PRI: %d, DEI: %d, ID: %d", v.Priority, boolNumber(v.DropEligible), v.VLANIdentifier)
	case *layers.ARP:
		return arpInfo(v)
	case *layers.IPv4:
		if fragmented(v) {
			return ipv4FragmentInfo(v)
		}
		return fmt.Sprintf("Src: %s, Dst: %s", ipText(v.SrcIP), ipText(v.DstIP))
	case *layers.IPv6:
		return fmt.Sprintf("Src: %s, Dst: %s", ipText(v.SrcIP), ipText(v.DstIP))
	case *layers.IPv6Fragment:
		return ipv6FragmentInfo(v)
	case *layers.TCP:
		return tcpInfo(v, dataLen(ls, i, int(v.DataOffset)*4))
	case *layers.UDP:
		return udpInfo(v, dataLen(ls, i, 8))
	case *layers.ICMPv4:
		ip4, _ := outermostIP(ls)
		return icmpv4Info(v, hopLimit(ip4, nil))
	case *layers.ICMPv6:
		_, ip6 := outermostIP(ls)
		return icmpv6Info(v, layerAfter(ls, i), hopLimit(nil, ip6))
	}
	return ""
}

func boolNumber(b bool) int {
	if b {
		return 1
	}
	return 0
}
```

在 `internal/decode/info.go` 里，把 `infoOf` 换成调用共用函数的版本，并在它后面加上四个共用函数：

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
```

换成：

```go
// infoOf builds the Info column: from the last layer back, the first one with a format of its own decides, skipping undecoded bytes and layers gopacket failed to decode.
func infoOf(ls []gopacket.Layer, fallback string) string {
	ip4, ip6 := outermostIP(ls)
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
			if fragmented(v) {
				return ipv4FragmentInfo(v)
			}
			return fallback
		case *layers.IPv6Fragment:
			return ipv6FragmentInfo(v)
		}
	}
	return fallback
}

// outermostIP returns the first IPv4 and the first IPv6 header of the packet.
func outermostIP(ls []gopacket.Layer) (*layers.IPv4, *layers.IPv6) {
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
	return ip4, ip6
}

// fragmented reports whether an IPv4 header belongs to a fragment: a later one, or a first one with more to come.
func fragmented(v *layers.IPv4) bool {
	return v.Flags&layers.IPv4MoreFragments != 0 || v.FragOffset != 0
}

// ipv4FragmentInfo describes an IPv4 fragment; the offset counts 8-byte blocks and is shown in bytes.
func ipv4FragmentInfo(v *layers.IPv4) string {
	return fmt.Sprintf("Fragmented IP protocol (proto=%s %d, off=%d, ID=0x%04x)", v.Protocol, v.Protocol, int(v.FragOffset)*8, v.Id)
}

// ipv6FragmentInfo describes an IPv6 fragment; the offset counts 8-octet units and is shown in bytes like the IPv4 one.
func ipv6FragmentInfo(v *layers.IPv6Fragment) string {
	return fmt.Sprintf("Fragmented IPv6 protocol (proto=%s %d, off=%d, ID=0x%08x)", v.NextHeader, v.NextHeader, int(v.FragmentOffset)*8, v.Identification)
}
```

在 `internal/decode/decode.go` 里，把传给 `Build` 的回调从 nil 换成 `layerSummary`：

```go
	res.Tree = prototree.Build(data, frame, ls, nil)
```

换成：

```go
	res.Tree = prototree.Build(data, frame, ls, layerSummary)
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/decode/ -run . -v`

Expected: PASS（`decode` 包 21 个测试，新增 `TestLayerSummaries`）。

- [ ] **Step 5: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 6: 提交**

```bash
git add internal/decode/summary.go internal/decode/summary_test.go internal/decode/info.go internal/decode/info_test.go internal/decode/decode.go
git commit -m "feat: fill the summary of each protocol node"
```

---

### Task 10: 解码器的模糊测试与收尾

**Files:**
- Create: `internal/prototree/fuzz_test.go`

**Interfaces:**
- Consumes: 任务 2 的 `decoders`，各任务的解码器。
- Produces: `FuzzDecoders(f *testing.F)`。

`FuzzDecoders` 对解码器表里的每个解码器直接调用：种子是若干样例包里每一层的头加它的载荷（样例包覆盖了全部解码器），用种子的第二个字节选择解码器，然后让模糊引擎随意改写头的字节。每次执行断言两件事：没有任何节点声明头之外的字节（`withinFrame`），整棵子树能序列化成 JSON。这样连 gopacket 会拒绝、到不了解码器的输入形态也覆盖到了。

- [ ] **Step 1: 写模糊测试**

`internal/prototree/fuzz_test.go`（完整文件）：

```go
package prototree

import (
	"encoding/json"
	"fmt"
	"sort"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func FuzzDecoders(f *testing.F) {
	var types []gopacket.LayerType
	for t := range decoders {
		types = append(types, t)
	}
	sort.Slice(types, func(i, j int) bool { return types[i].String() < types[j].String() })
	at := map[gopacket.LayerType]uint8{}
	for i, t := range types {
		at[t] = uint8(i)
	}

	// Every header of the seed frames is a seed for the decoder that reads it.
	rawIP := testpackets.Build(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(1, 2))
	ip6 := testpackets.Build(testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(40000, 40001))
	syn := &layers.TCP{SrcPort: 40000, DstPort: 40001, SYN: true, Options: []layers.TCPOption{
		{OptionType: layers.TCPOptionKindMSS, OptionData: []byte{5, 0xb4}}, {OptionType: layers.TCPOptionKindNop},
		{OptionType: layers.TCPOptionKindSACKPermitted}, {OptionType: layers.TCPOptionKindTimestamps, OptionData: []byte{0, 0, 0, 5, 0, 0, 0, 0}},
	}}
	frames := []struct {
		data []byte
		link layers.LinkType
	}{
		{testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), syn, gopacket.Payload([]byte("hello!"))), layers.LinkTypeEthernet},
		{testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi"))), layers.LinkTypeEthernet},
		{testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()), layers.LinkTypeEthernet},
		{testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolIPv6HopByHop), gopacket.Payload(testpackets.HopByHop(layers.IPProtocolUDP, ip6))), layers.LinkTypeEthernet},
		{testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolICMPv4), &layers.ICMPv4{TypeCode: 8 << 8, Id: 1, Seq: 2}, gopacket.Payload([]byte("ping"))), layers.LinkTypeEthernet},
		{testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6), &layers.ICMPv6{TypeCode: 135 << 8}, gopacket.Payload(make([]byte, 20))), layers.LinkTypeEthernet},
		{testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolIPv6Fragment), &layers.IPv6Fragment{NextHeader: layers.IPProtocolUDP, FragmentOffset: 185, MoreFragments: true}, gopacket.Payload(make([]byte, 8))), layers.LinkTypeEthernet},
		{testpackets.SLL(layers.EthernetTypeIPv4, rawIP), layers.LinkType(113)},
		{testpackets.SLL2(layers.EthernetTypeIPv4, rawIP), layers.LinkType(276)},
		{testpackets.Loopback(2, rawIP), layers.LinkType(0)},
		{testpackets.Beacon(), layers.LinkType(127)},
	}
	for _, frame := range frames {
		for _, l := range decode(frame.data, frame.link) {
			if i, ok := at[l.LayerType()]; ok {
				f.Add(append(append([]byte{}, l.LayerContents()...), l.LayerPayload()...), i)
			}
		}
	}

	f.Fuzz(func(t *testing.T, header []byte, pick uint8) {
		lt := types[int(pick)%len(types)]
		b := newBuilder(&model.Node{Name: DisplayName(lt), Abbr: Abbr(lt)}, header, 0, header)
		decoders[lt](b)
		root := b.finish()
		if err := withinFrame(root, len(header)); err != nil {
			t.Fatal(err)
		}
		if _, err := json.Marshal(root); err != nil {
			t.Fatal(err)
		}
	})
}

// withinFrame fails when a node claims bytes outside the header the decoder was given.
func withinFrame(n *model.Node, size int) error {
	if n.Offset < 0 || n.Offset+n.Length > size {
		return fmt.Errorf("node %q covers %d+%d of a %d-byte header", n.Field, n.Offset, n.Length, size)
	}
	for _, c := range n.Children {
		if err := withinFrame(c, size); err != nil {
			return err
		}
	}
	return nil
}
```

- [ ] **Step 2: 运行全部测试**

Run: `go test ./... -v`

Expected: PASS（全部 147 个测试）。

- [ ] **Step 3: 跑 30 秒模糊测试**

Run: `go test ./internal/prototree/ -run '^$' -fuzz FuzzDecoders -fuzztime 30s && go test ./internal/decode/ -run '^$' -fuzz FuzzPacket -fuzztime 30s`

Expected: 两段都以 `PASS` 结束，没有 `testdata/fuzz` 目录生成。模糊引擎开头报告 `elapsed: 0s, execs: 0`、随后执行次数增长是正常的。

- [ ] **Step 4: 跑基准并记下结果**

Run: `go test ./internal/decode/ -run '^$' -bench . -benchmem`

Expected: 三个基准都能跑完。结果大致是 `tcp` 约 10 微秒/包、`tls` 约 23 微秒/包、`arp` 约 5 微秒/包（机器不同数值会变）。把结果写进任务的报告里，供下一份计划比较。

- [ ] **Step 5: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 6: 提交**

```bash
git add internal/prototree/fuzz_test.go
git commit -m "test: fuzz the protocol decoders"
```

---

## 执行后修订（2026-12-15）

计划于 2026-12-15 按 Subagent-driven 执行完毕：10 个任务各过一次独立评审，整分支终审和随后的一轮修复，最终 148 个测试，外加 `FuzzDecoders` 的种子运行。下面是执行结果与计划文字不一致的地方，以这里为准；各任务里的代码保持计划写作时的原样。

### 代码与计划不同的地方

1. **`[Malformed]` 节点的 `length` 不为负**（任务 1 的评审）。读不到的位置超出头尾时，`builder.finish` 原来会算出负的 `length`；现在大小钳位到不小于 0，节点落在头尾、长度为 0。新增 `TestMalformedNodeWhenTheFailureLiesBeyondTheHeader`。
2. **Home Address 选项检查自己的长度**（任务 5 的评审）。`ipv6OptionValue` 的 0xC9 分支原来只看头里有没有 16 个字节，一个刻意构造的短选项会让字段越过后面的选项；现在要求 `length >= 16`，不够时像同类选项一样显示 `Data`。golden 新增用例 “destination options with a Home Address option that is too short”。
3. **未解码的邻居发现选项的 `Data` 不再越过选项**（任务 8 的评审）。`icmpv6Data` 多一个 `size` 参数（四个调用点），未解码的选项只覆盖自己的字节。golden 新增用例 “Router solicitation with an option that has no decoder of its own, then a source link-layer address option”。
4. **`withinFrame` 更严**（任务 10）。除了节点不越出头，还断言 `length` 不为负、子节点的范围落在父节点之内。任务 5、8 的两处缺陷都属于后一类。
5. **终审后的修复**（一轮，提交 `10bb4ae`）：
   - ICMP 的 Address Mask 只在 4 个字节都在时输出；被截断时原来显示 `<nil>`。
   - IPv4 头被截断在选项里时输出能读到的字段（原来一个字段都不出）：`ipv4Options(b, n, end, claimed)`，`end` 是捕获到的末尾，`claimed` 是头声明的末尾；之后记录读不到的部分。
   - TCP 头声明的选项比捕获到的多、截断又正好落在两个选项之间时，给出 `[Malformed: the header claims N more option byte(s) than the capture holds]`。
   - TCP Fast Open 的 cookie 按字节显示（`01:02:03:04`），不再是字节数。
   - Segment Routing 的 Last Entry 指向头之外时给出 `[Malformed: a segment list of N byte(s) does not fit into the M bytes left]`。
   - IPv6 选项的分组节点不再带 `field`（spec 7.1：只有字段节点有）。
   - ICMPv6 生命周期字段的 `value` 是数字（`1800`，全 1 时是 `4294967295`），`show` 仍是 `1800 (30 minutes)`、`Infinity`。
   - 新增 golden 用例：`icmp.json` 3 个、`ipv4.json` 1 个、`tcp.json` 2 个、`ipv6routing.json` 1 个、`icmpv6.json` 2 个（含 Redirected Header 选项的两个分支）。

### 计划文字不准确的地方

- 测试数：各任务“确认通过”里的数字都少 1（任务 1 的评审新增了一个测试），最终是 148 个。
- 全局约束“测试里的 TCP/UDP 端口用 40000、40001 这类中性端口”，本意是不用会让 gopacket 去解应用层的端口（53、67、68、123、443、546、547 这类）。计划自带的测试里还用了 1、2（不触发任何解码器）和 50123、443（不带载荷），符合本意，没有改。
- 任务 4 的说明“长度超过 8 时显示前 8 字节”：gopacket v1.8.1 会拒绝地址长度超过 8 的 SLL 头（`Linux SLL invalid address length N`），这个分支只有模糊测试能走到。

### 与 spec 相关、需要知道的

- spec 已按本计划的“取舍与出入”同步：7.1（`value`、分组节点、协议节点摘要）、7.2（字段和显示的规则）、7.4（gopacket 自己拒绝的输入）、13（模糊测试的写法）。
- 名称表只收录常见条目。真实抓包里的 GOOSE（0x88B8）、PROFINET（0x8892）等 EtherType 显示为 `Type: Unknown (0x88b8)`。

### 留给应用层协议

- DNS、HTTP、TLS 的解码器在自己的 `init()` 里登记到 `internal/prototree` 的 `decoders` 表；协议节点的摘要加在 `internal/decode/summary.go` 的 `layerSummary` 里（`Build` 的 `describe` 回调），Info 文本继续用 `info.go` 里的函数。`FuzzDecoders` 的种子来自样例包的每一层，新解码器登记后自动纳入。
- 抓包被截断在 ICMPv6 消息体里时，gopacket 丢弃消息体层，树里只有 4 字节的头加 `[Malformed]`。要保留能读到的固定字段，得把头层的 `LayerPayload()` 交给解码器（ICMPv4 已经是这样）。
- 内嵌在 ICMP 错误消息里的原 IP 包只解到 IP 头；要解出内嵌的传输层头时改 `icmpEmbeddedIP`、`icmpv6EmbeddedPacket`。
- 性能参考值（单线程）：TCP 约 10 微秒/包，TLS 约 23 微秒/包，ARP 约 5 微秒/包；专用解码器之前分别是 14、27、9。

### 留给入库管线

- 节点的 `value`、`show` 都是字符串。`field` 只有字段节点有，分组节点和 `[Malformed]` 子节点按名称识别。
- ICMP 的节点覆盖头、消息体和数据，`length` 是三者之和。

### 搁置的次要问题（评审裁定可以等）

- TCP 和 IPv4 的选项循环对长度小于 2 的选项说“放不下”（`option 37 is 0 bytes long, which does not fit into the 11 bytes left`），说“太短”更准确。
- `humanSeconds`、`humanMilliseconds` 的负数分支不可达，调用方都传无符号数。
- `dec` 对超过 `MaxInt64` 的 `uint64` 会显示成负数；目前没有 64 位的读取。
- `fuzz_test.go` 用 `uint8` 给解码器编号（13 个，超过 256 个会回绕）；`withinFrame` 的消息对分组节点显示 `node ""`。
- 这些分支能通过 `Build` 走到，但没有 golden 用例：名称表的 `Unknown` 回退（ARP、SLL）、`sll.gretype`、ARP 的原始协议地址、ICMP 的 `Unknown code`、Tunnel Encapsulation Limit 选项、TCP 的未知选项种类和 EOL 之后的非零字节、SACK 的半块、空消息体的 ICMP 错误。
- “Malformed Packet” 节点也用于 gopacket 没有解码器的 EtherType（上一份计划的行为）：这类包并没有损坏，只是不认识。
