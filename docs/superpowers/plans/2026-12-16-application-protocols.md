# 应用层协议 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 为 DNS、HTTP、TLS 写专用树解码器和 Info，识别 gopacket 留作载荷的 HTTP、mDNS 和被 TCP 分段切断的 TLS 记录，协议列按 spec 6.4 归一化。

**Architecture:** `internal/prototree` 增加三个自己的层类型（mDNS、HTTP 请求、HTTP 响应）和一个持有字节的 `Message` 层；`ApplicationLayers` 在 gopacket 给出的层列表上按端口和内容改写：UDP 5353 的载荷变成 mDNS 层，TCP 80 上以请求行或状态行开头的载荷变成 HTTP 层，TCP 的 TLS 端口上的载荷变成 TLS 层（不论 gopacket 解得动还是解不动）。三个解码器各自在 `init()` 里登记进上一份计划的 `decoders` 表，把 Info 文本写进协议节点的 `show`；`Build` 在摘要回调返回空字符串时保留它，`internal/decode` 的 Info 取树上最靠后的应用层节点的 `show`。DNS 沿用 gopacket 的层；TCP 上的 DNS 消息前面有 2 字节长度，构造器的 `lead` 让字段可以落在它上面。

**Tech Stack:** Go 1.27.5、已有的 `github.com/gopacket/gopacket` v1.8.1、标准库。不新增依赖。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md`，主要是 6.3（分层解码）、6.4（协议列）、6.5（Info 列）、7.1（节点结构）、7.2（DNS、HTTP、TLS 的专用树解码器）、12（不可信输入）、13（测试）、14（性能），以及 1.3（非目标：不做流还原和 TLS 解密）。

**验证记录:** 计划写完后，把这份文档里的代码块和 golden 文件原样抽出来，在仓库之外的临时副本上按任务重放了一遍：每个任务结束时都能编译，`gofmt` 和 `go vet` 无输出，测试全部通过；每个"确认失败"的步骤里，失败的方式和写的一致。各任务结束时全仓库的测试数（`go test -v` 输出里 `--- PASS` 的行数）依次为 152、154、157、161、161、162，起点是上一份计划留下的 148 个。三个解码器用到的 151 个过滤字段名逐个对照过 Wireshark 的源码（2026-12 从 GitHub 取的 master 分支：`packet-dns.c`、`packet-http.c`、`packet-tls.c`、`packet-tls-utils.c` 和展开后的 `packet-tls-utils.h`），都能找到。模糊测试对最终的代码各跑了 45 秒（解码器约 88 万次、整包解码约 46 万次），没有发现问题。另外把 gopacket 模块缓存里的 114 个样本抓包全部解了一遍（没有节点越界、没有空的 Info），并用 OpenSSL 和 Go 客户端在本机录了真实的 TLS 1.2、TLS 1.3、HTTP、DNS 交互来核对；这几步查出并修掉的问题都写进了"取舍与出入"和 Review Focus。照着计划执行时如果遇到编译错误或测试失败，说明执行偏离了计划。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 6.3 分层解码：HTTP、TLS、mDNS 的识别 | 任务 1 |
| 6.4 协议列：`HTTP request`、`HTTP response` 归一为 `HTTP`，TLS 为 `TLS` | 任务 1 |
| 6.5 Info 列：DNS、HTTP、TLS 的 Info 取自树解码器 | 任务 2、3、4、5、6 |
| 6.5 Info 列：其他层的规则不变 | 任务 6（保留） |
| 7.1 协议节点的 `show`、分组节点、字节范围 | 任务 1、3、6 |
| 7.2 DNS：头、问题区、应答区、授权区、附加区，名字压缩 | 任务 3 |
| 7.2 HTTP：请求行或状态行、头部、正文作为 `File Data` | 任务 2 |
| 7.2 TLS：记录头；Client Hello（含 server_name、ALPN、supported_versions、supported_groups、key_share 扩展）、Server Hello、Certificate；Alert；Change Cipher Spec；Application Data | 任务 4、5 |
| 7.2 解码器出错时的 `[Malformed]` 子节点 | 任务 2、3、4、5 |
| 12 不可信输入：不 panic、字节范围不越界 | 任务 1–6，任务 6 的模糊测试 |
| 13 专用树解码器的 golden 测试和模糊测试 | 任务 2–6 |
| 14 性能 | 任务 6 的基准 |
| 1.3 非目标：TCP/UDP 流还原、TLS 解密 | 不做，见"取舍与出入"第 2、3 条 |

## 取舍与出入

下面是本计划相对 spec 字面和 Wireshark 的取舍。spec 只说"字段名、取值展示以 Wireshark 为准"，这些是 Wireshark 没有明说、或我们的做法与之不同的地方。请评审时一并确认；执行者和评审者不需要再就它们提问，但发现实现与这里的描述不符时要指出来。

1. **识别靠端口加内容**。HTTP 只在 TCP 80 上、且载荷以合法的请求行或状态行开头时才是 HTTP；一条消息的中间部分是 TCP 加 Data（spec 1.3 不做流还原）。mDNS 只认 UDP 5353。其他端口上的 HTTP 和 TLS 只识别到 TCP（spec 6.3 的已知限制）。请求行的方法必须在 Wireshark 的方法表里。
2. **TLS 端口上的载荷一律是 TLS 层**。gopacket 解不动的载荷（记录被分段切断、根本不是 TLS 的字节）在 TLS 端口上不再是 `Malformed Packet`，而是 TLS 节点：记录头能读多少读多少，剩余字节是 `TLS segment data`。
3. **没有会话状态**。不重组跨 TCP 段的记录，也不跨记录重组握手消息；因此没有 Wireshark 的 `[Reassembled TLS Handshake]`、解密后的字段、相对序号，也没有"这个字节流是不是某条记录的中间"的知识。
4. **字节串字段最多显示 128 字节**，超出部分只给总长度（`… (N bytes)`）。证书不解析 X.509。
5. **名称表**。TLS 的名字表（内容类型、版本、握手类型、扩展类型、密码套件、群组、告警级别和描述）整表取自 Wireshark 的 `packet-tls-utils.c`；DNS 的类型表带 Wireshark 的描述文字。表里没有的值显示 `Unknown (数值)`。密码套件表里 Wireshark 自己有 30 个重复的值（0x001e），取第一次出现的名字。
6. **DNS 的 Info** 在 spec 6.5 的格式上按 Wireshark 补全：`{操作码}[ response] 0x{id}[ {响应码}]`，然后每个问题 ` {类型} {名字}`（mDNS 再加 `, "QU" question` 或 `, "QM" question`），每条资源记录 ` {类型}` 加它的值（mDNS 的记录在类型后加 `, cache flush`）。A、AAAA 是地址，NS、CNAME、PTR、SOA 是名字，MX 是 `{优先级} {名字}`，SRV 是 `{优先级} {权重} {端口} {目标}`，TXT 和其他类型只有类型名。多个问题按 spec 用 `, ` 连接。
7. **DNS 的树**：头的 12 个字节、四个区段（`Queries`、`Answers`、`Authoritative nameservers`、`Additional records`），动态更新（操作码 5）用 Wireshark 的区段名；A、AAAA、NS、CNAME、PTR、MX、TXT、SOA、SRV 的记录数据有字段，其他类型给 `Data`（长度为 0 时不给）；OPT 记录按 Wireshark 的字段。Wireshark 的生成字段（Name Length、Label Count）不输出。区段里记录的个数比消息里多、名字指针成环或指向消息之外时，在出错的位置停下，后面是 `[Malformed]`。
8. **DNS over TCP**：gopacket 把 2 字节长度前缀从层内容里去掉了。构造器的 `lead` 让 `Message Length` 字段落在它上面，节点的字节范围包含它。
9. **HTTP 的树和 Info**：请求行或状态行的三个字段直接挂在协议节点下；头部每行一个字段节点，已知的头用 Wireshark 的过滤名，未知的用 `http.unknown_header`；正文是 `File Data`，`show` 是 `N bytes`。折行的头并入上一行。响应没有状态文本时不输出 `Response Phrase`。Info 按 spec 6.5，响应有 `Content-Type` 时追加 ` ({Content-Type})`（Wireshark 现行版本不加，这里按 spec）。一行头部没有冒号时报 `[Malformed]`，之后的字节不再解析。
10. **TLS 记录**：
    - 分组节点 `Record Layer` 的标题按 Wireshark：`{版本短名} Record Layer: …`；记录头三个字段 `tls.record.content_type`、`tls.record.version`、`tls.record.length`。
    - 内容类型不在表里：剩下的字节整体是一个 `Unknown Record` 节点，下面是 `TLS segment data`，不把未知的字节当记录头解析（它们常常是上一段开始的记录的后半截）；Info 写 `Unknown Record`。
    - 被分段切断的记录：记录头加 `TLS segment data`；Info 里不写它，Info 退回传输层那一行。
    - Heartbeat 和 Connection ID：记录头加 `TLS segment data`。
11. **TLS 握手消息**：
    - 一条记录里只有一条消息时，记录的标题是它的名字；多条时是 `Multiple Handshake Messages`。Info 逐条列出，用 `, ` 连接。
    - 消息声明的长度放不进记录：`Handshake Protocol: {名字} (fragment)`，Info 是 `[{名字} Fragment]`，只在该记录的第一条消息时写。不重组。
    - 记录的第一条消息类型未知、声明长度不小于 64 KiB、或记录体不少于 16 字节且前 5 字节为 0：整段是 `Encrypted Handshake Message`（Wireshark 的启发式）。第一条之后类型未知的消息不输出。
    - Client Hello 和 Server Hello：Version、Random（`GMT Unix Time` 加 `Random Bytes`，记录的版本是 TLS 1.3 时不拆）、Session ID、密码套件、压缩方法、扩展。`GMT Unix Time` 显示成 UTC 时间。Wireshark 的 JA3、JA4 等生成字段不输出。
    - 扩展只解析 server_name、ALPN、supported_groups、supported_versions、key_share；其他扩展给 Type、Length 和 `Data`。Wireshark 给其中一些扩展（signature_algorithms 等）有专用解析，这里没有。supported_versions 和 key_share 的列表项会追加到扩展节点的标题上，server_name 的主机名追加 ` name={名字}`，Client Hello 的 Info 追加 ` (SNI={名字})`，都和 Wireshark 一样。
    - Certificate：没有会话版本，按"哪种布局正好填满消息"判断是 TLS 1.3（前面有 certificate request context，每张证书后有扩展）还是 TLS 1.2；两种都放不满时报 `[Malformed]`。试错时加进树里的字段要撤掉。证书本体是字节串。
12. **协议列**：HTTP 请求和响应都显示 `HTTP`；mDNS 显示 `mDNS`；TLS 是一个层，显示 `TLS`（spec 6.4）。
13. **上一份计划的三个测试要改**。`TestPacketColumns`、`TestInfoIgnoresAFailedDecode`、`TestBuildLayersGopacketCannotDecode` 里"gopacket 解码失败"的用例原来在 443 端口，现在 443 端口不再算失败，用例改到 53 端口（DNS 解码失败），并为 443 端口加上新的用例。

## 交给下一份计划的事项

- 入库管线：应用层协议节点的 `show` 就是包的 Info；`Layers` 列不包含 Data 层；协议列对 HTTP 请求和响应都是 `HTTP`。
- 前端：TLS 记录、握手消息、扩展是分组节点；证书等字节串字段的 `value` 最多 384 个字符（128 字节的冒号十六进制）。
- 性能参考值见任务 6 的基准步骤。
- 以后可以做：X.509 解析、更多 DNS 记录类型、更多 TLS 扩展、HTTP/2、跨段重组（需要流状态）。

## Global Constraints

- 模块路径 `github.com/sre-zone/acapa`，Go 1.27.5。不新增依赖，go.mod 和 go.sum 不变。
- 每个新的 `.go` 文件以 `cmd/root.go` 顶部的 MIT 许可头开头：原样复制它的第 1–21 行，后面跟一个空行。本计划的代码块从 `package` 行开始，省略了许可头。
- 整文件替换的文件（任务 5 的 `tls_test.go`）保留文件顶部的许可头，从 `package` 行起换成计划里的内容。
- 代码通过 `gofmt -l .`（无输出）和 `go vet ./...`。
- 字段节点：`field` 是 Wireshark 的过滤名，`name` 是 Wireshark 的标题，`show` 是 `标题: 显示值`，`value` 是 Wireshark 该字段的取值，写成字符串（十进制，或 Wireshark 用十六进制显示的 `0x` 形式）。布尔字段的 `value` 是 `1` 或 `0`。
- 名称表字段：已知的值显示 `名称 (数值)`，未知的显示 `Unknown (数值)`。字节串字段用冒号分隔的十六进制，超过 128 字节时加 `… (N bytes)`。
- 每个节点的 `[offset, offset+length)` 落在该协议层的字节之内，`length` 不为负，子节点落在父节点之内。解码器不 panic、不返回错误；读不全时输出已解析的字段，并在协议节点下加一个 `[Malformed]` 子节点，`show` 是 `[Malformed: 原因]`，范围从读不到的位置到该层的末尾。
- 应用层解码器把 Info 写进协议节点的 `show`（`b.node.Show`），不另建节点；`Build` 只在摘要回调返回非空字符串时覆盖它。
- HTTP 只在 TCP 80、TLS 只在 gopacket 的 TLS 端口、mDNS 只在 UDP 5353 识别。测试用真实的 gopacket 和 `internal/testpackets`，不 mock。
- golden 文件是预期的输出，以计划里的为准：实现与 golden 不一致时改实现，不用 `-update` 重写 golden。只有测试数据本身写错了才改用例和 golden，并在报告里说明。
- 提交信息用英文：`feat:`、`fix:`、`test:`。每次只 `git add` 任务里列出的文件。
- 默认不写代码注释；只在原因不明显时写一行。

## Review Focus

以下是 spec 隐含、但主流程测试不会自然覆盖、最容易伤到使用者的输入或情形。每一条都在对应任务里补了测试。

1. **TCP 分段和 snaplen 把应用层消息切开**：TLS 记录在段尾被切断、握手消息跨记录、记录头只剩几字节、DNS 消息在一条记录中间结束、HTTP 头在行中间结束。预期：能读到的字段照常输出，每个节点的范围都在捕获到的字节之内，被切断的部分有 `TLS segment data` 或 `[Malformed]` 说明，不 panic。测试在任务 3 golden 的 `Message over TCP` 和两个直接测试，任务 2 golden 的 `Response cut inside a header line`，任务 4 golden 的 `Record cut by the end of the segment`、`Record whose header the segment cuts`、`Handshake message that goes on in another record`，任务 6 的 `FuzzPacket`。
2. **端口启发式误判**：80 端口上不是 HTTP 消息开头的字节、443 端口上不是 TLS 的字节、其他端口上的 HTTP 请求、5353 以外的端口上的 DNS 查询。预期：只识别到 TCP 或 UDP 加 Data，Info 是传输层那一行。测试在任务 1 的 `TestApplicationLayersTurnsPayloadsIntoProtocols`，任务 2 的 `TestHTTPStaysDataWhenTheSegmentDoesNotStartAMessage`，任务 4 的 `TestTLSStaysDataOnAPortGopacketDoesNotTakeForTLS`，任务 6 的 `TestApplicationProtocols`。
3. **长度字段互相矛盾**：DNS 区段声明的记录数比消息里多、名字指针成环或指向消息之外、记录数据比消息长；TLS 扩展和握手消息的长度超过外层、证书列表放不满消息。预期：不 panic，出错位置之后的字段不再输出，`[Malformed]` 落在应用层节点下。测试在任务 3 的两个直接测试和 golden，任务 4 golden 的 `Record whose header the segment cuts`，任务 5 golden 的 `Client Hello that ends inside its cipher suites`。
4. **TLS 1.2 和 TLS 1.3 的 Certificate 消息布局混淆**。没有会话版本时按"正好填满"判断；TLS 1.2 的证书列表前面不多出 `Certificate Request Context Length`。测试在任务 5 golden 的 `Certificate with two certificates` 和 `Certificate of TLS 1.3 with a request context`。
5. **加密的握手记录被当成明文握手消息**（Change Cipher Spec 之后的 Finished 以 5 个零字节开头）。预期：按 Wireshark 的启发式标为 `Encrypted Handshake Message`。测试在任务 4 golden 的 `Encrypted handshake record that starts with zero bytes`。
6. **真实流量里的 TLS 细节**：GREASE 值、扩展的顺序、多个 ALPN 协议、Session ID、超过 128 字节的应用数据和证书。预期：名字、标题和取值与 Wireshark 一致，字节串截断时带总长度。测试在各任务的 golden 文件，任务 6 的 `TestApplicationProtocols`。

## gopacket v1.8.1 与 Wireshark 的已知行为

代码依赖下面这些事实，都是对着这个版本读源码和跑探针确认的。实施时不要凭印象改：

- **gopacket 没有 HTTP 层，不认 mDNS**：端口 5353 的载荷是普通的 `Payload` 层。HTTP 靠本计划自己的层。
- **TLS 层只在所有记录都解得动时才出现**（`decodeTLS` 先返回错误）；它的内容是整个 TCP 载荷，层列表里没有子层。解不动时后面是 `DecodeFailure`。TLS 端口是 443、636、989、990、992–995、5061、5082、5083，判断用 `layers.TCPPort(p).LayerType() == layers.LayerTypeTLS`。
- **DNS 层只在解得动时才出现，只认端口 53**。TCP 上 2 字节长度前缀在长度对得上时从层内容里去掉（`splitDNSOverTCP`），`Payload` 是其余字节；解不动时后面是 `DecodeFailure`。
- **`layers.BaseLayer`** 提供 `Contents`、`Payload` 和 `LayerContents()`、`LayerPayload()`。`gopacket.LayerType` 是 int64，没向 gopacket 登记的类型 `String()` 返回 `UnknownLayerType(N)`，所以名字要自己给。
- **自定义层不向 gopacket 登记**：`decode.Packet` 和测试的 `decode()` 辅助函数通过 `prototree.ApplicationLayers` 把它们放进层列表。
- **序列化 Ethernet 帧时 gopacket 把帧补到 60 字节**（`layers/ethernet.go`），所以短帧的树末尾会有一个补齐字节的 Data 节点。
- **字段名和过滤名以 Wireshark 的源码为准**：`packet-dns.c`、`packet-http.c`、`packet-tls.c`、`packet-tls-utils.c` 和展开后的 `packet-tls-utils.h`（2026-12 的 master 分支）。计划里的 golden 文件就是对照后的预期输出。

## 文件结构

| 文件 | 职责 |
|---|---|
| `internal/prototree/applayers.go` | 自己的层类型和 `Message`；`ApplicationLayers` 按端口和内容改写层列表；HTTP 消息首行的识别；`OwnSummary`、`Summary` |
| `internal/prototree/http.go` | HTTP 请求和响应的解码器：首行三个字段、头部、`File Data`、Info |
| `internal/prototree/dns.go` | DNS 的解码器：头、标志、四个区段、名字压缩、各类记录数据、Info |
| `internal/prototree/tls_tables.go` | TLS 的名字表（内容类型、版本、握手类型、扩展、密码套件、群组、告警） |
| `internal/prototree/tls.go` | TLS 的解码器：记录、Alert、Change Cipher Spec、Application Data、握手消息、Hello 消息和扩展、Certificate |
| `internal/prototree/*_test.go`、`testdata/*.json` | 每个解码器的 golden 测试和 golden 文件；应用层识别的测试；模糊测试 |
| `internal/decode/app_test.go` | 整包层面的应用层测试：协议列、`layers`、Info、协议节点的 `show` |

本计划修改的已有文件：`internal/prototree/names.go`、`tree.go`、`tree_test.go`、`fuzz_test.go`、`builder.go`（任务 1、2、3、6），`internal/decode/decode.go`、`decode_test.go`、`info.go`、`info_test.go`、`summary.go`、`fuzz_test.go`（任务 1、6）。其余都是新增。

---

### Task 1: 应用层协议的自定义层与识别

**Files:**
- Create: `internal/prototree/applayers.go`
- Create: `internal/prototree/applayers_test.go`
- Modify: `internal/prototree/names.go`
- Modify: `internal/prototree/tree_test.go`
- Modify: `internal/decode/decode.go`（一行）
- Modify: `internal/decode/decode_test.go`
- Modify: `internal/decode/info_test.go`（两行）

**Interfaces:**
- Consumes: 上一份计划的 `decoders` 表、`layerNode`、`DisplayName`、`Abbr`、`ShortName`；`internal/decode` 的 `Packet`。
- Produces:
  - `LayerTypeMDNS`、`LayerTypeHTTPRequest`、`LayerTypeHTTPResponse gopacket.LayerType`：本包自己的层类型，从 3000 起，不向 gopacket 登记。
  - `Message`：持有应用层字节的层（内嵌 `layers.BaseLayer`），构造器 `TLS(data)`、`MDNS(data)`、`HTTPRequest(data)`、`HTTPResponse(data)`；`LayerContents()` 是整个载荷。
  - `HTTPMessage(data []byte) (*Message, bool)`：载荷以 HTTP 请求行或状态行开头时返回对应的层，否则返回 `false`。请求行的方法是 Wireshark 的方法表里的一个，目标非空，版本形如 `HTTP/d.d`；状态行以版本开头，后跟 3 位数字的状态码。
  - `ApplicationLayers(ls []gopacket.Layer) []gopacket.Layer`：把 gopacket 的层列表复制一份并改写。TCP 后面是 `*layers.TLS`、或 TLS 端口上的 `DecodeFailure` / `Payload`：换成 `TLS(载荷)`。TCP 80 上后面是 `Payload` 且 `HTTPMessage` 认得：换成对应的 HTTP 层。UDP 5353 上后面是 `Payload`：换成 `MDNS(载荷)`。其他层不动。
  - `OwnSummary(t gopacket.LayerType) bool`：缩写是 `dns`、`mdns`、`http`、`tls` 的层。
  - `Summary(root *model.Node) string`：树上最靠后的一个属于这些层的协议节点的 `show`，没有则空字符串。
  - `names.go`：`typeName(t)`；`DisplayName`、`ShortName`、`Abbr` 改用它。mDNS 的显示名是 `Multicast Domain Name System`、缩写 `mdns`、协议列 `mDNS`；HTTP 请求和响应的显示名都是 `Hypertext Transfer Protocol`、缩写 `http`、协议列 `HTTP`。

这一步之后，三个应用层的节点还没有解码器，树里是通用字段；协议列和 `layers` 已经把它们算作 `mDNS`、`HTTP`、`TLS`。

`internal/decode` 的三个已有测试原本断言"443 端口上 gopacket 解不动的载荷不算任何协议"。现在 443 端口是 TLS，所以把"gopacket 解码失败"的用例改到 53 端口（DNS 解码失败），并为 443 端口加上新的用例。

- [ ] **Step 1: 写失败的测试**

`internal/prototree/applayers_test.go`（完整文件）：

```go
package prototree

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func applayersTCP(sport, dport uint16, payload []byte) []byte {
	return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(sport, dport), gopacket.Payload(payload))
}

func applayersUDP(sport, dport uint16, payload []byte) []byte {
	return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(sport, dport), gopacket.Payload(payload))
}

func TestApplicationLayersTurnsPayloadsIntoProtocols(t *testing.T) {
	eth, ip4, tcp, udp, payload := layers.LayerTypeEthernet, layers.LayerTypeIPv4, layers.LayerTypeTCP, layers.LayerTypeUDP, gopacket.LayerTypePayload
	hello := testpackets.TLSClientHello()
	cut := []byte{23, 3, 3, 0, 200, 1, 2, 3}
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	response := []byte("HTTP/1.1 200 OK\r\n\r\n")
	notTLS := []byte("hello")
	cases := []struct {
		name string
		data []byte
		want []gopacket.LayerType
		// own is what the last layer is expected to hold when it is one of this package's own layers.
		own []byte
	}{
		{"mDNS to port 5353", applayersUDP(40000, 5353, testpackets.DNSQuery(0, "printer.local")), []gopacket.LayerType{eth, ip4, udp, LayerTypeMDNS}, testpackets.DNSQuery(0, "printer.local")},
		{"mDNS from port 5353", applayersUDP(5353, 40000, testpackets.DNSQuery(0, "printer.local")), []gopacket.LayerType{eth, ip4, udp, LayerTypeMDNS}, testpackets.DNSQuery(0, "printer.local")},
		{"DNS on port 53 stays gopacket's", applayersUDP(40000, 53, testpackets.DNSQuery(0x1234, "example.com")), []gopacket.LayerType{eth, ip4, udp, layers.LayerTypeDNS}, nil},
		{"UDP payload on another port", applayersUDP(40000, 40001, []byte("hi!")), []gopacket.LayerType{eth, ip4, udp, payload}, nil},
		{"HTTP request to port 80", applayersTCP(40000, 80, request), []gopacket.LayerType{eth, ip4, tcp, LayerTypeHTTPRequest}, request},
		{"HTTP response from port 80", applayersTCP(80, 40000, response), []gopacket.LayerType{eth, ip4, tcp, LayerTypeHTTPResponse}, response},
		{"bytes on port 80 that do not start an HTTP message", applayersTCP(40000, 80, []byte("the middle of a message")), []gopacket.LayerType{eth, ip4, tcp, payload}, nil},
		{"an HTTP request on another port", applayersTCP(40000, 8080, request), []gopacket.LayerType{eth, ip4, tcp, payload}, nil},
		{"TLS records gopacket decodes", applayersTCP(40000, 443, hello), []gopacket.LayerType{eth, ip4, tcp, layers.LayerTypeTLS}, hello},
		{"a TLS record gopacket cannot decode", applayersTCP(40000, 443, cut), []gopacket.LayerType{eth, ip4, tcp, layers.LayerTypeTLS}, cut},
		{"bytes that are not TLS on port 443", applayersTCP(40000, 443, notTLS), []gopacket.LayerType{eth, ip4, tcp, layers.LayerTypeTLS}, notTLS},
		{"TCP payload on a port of no application", applayersTCP(40000, 40001, []byte("hello!")), []gopacket.LayerType{eth, ip4, tcp, payload}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ls := decode(c.data, layers.LinkTypeEthernet)
			var got []gopacket.LayerType
			for _, l := range ls {
				got = append(got, l.LayerType())
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("layers = %v, want %v", got, c.want)
			}
			if c.own == nil {
				return
			}
			if m, ok := ls[len(ls)-1].(*Message); !ok || !bytes.Equal(m.LayerContents(), c.own) {
				t.Errorf("last layer = %#v, want a layer of this package over %d bytes", ls[len(ls)-1], len(c.own))
			}
		})
	}
}

func TestNamesOfTheApplicationLayers(t *testing.T) {
	for _, c := range []struct {
		typ               gopacket.LayerType
		name, abbr, short string
	}{
		{LayerTypeMDNS, "Multicast Domain Name System", "mdns", "mDNS"},
		{LayerTypeHTTPRequest, "Hypertext Transfer Protocol", "http", "HTTP"},
		{LayerTypeHTTPResponse, "Hypertext Transfer Protocol", "http", "HTTP"},
		{layers.LayerTypeTLS, "Transport Layer Security", "tls", "TLS"},
		{layers.LayerTypeDNS, "Domain Name System", "dns", "DNS"},
	} {
		if got := DisplayName(c.typ); got != c.name {
			t.Errorf("DisplayName(%v) = %q, want %q", c.typ, got, c.name)
		}
		if got := Abbr(c.typ); got != c.abbr {
			t.Errorf("Abbr(%v) = %q, want %q", c.typ, got, c.abbr)
		}
		if got := ShortName(c.typ); got != c.short {
			t.Errorf("ShortName(%v) = %q, want %q", c.typ, got, c.short)
		}
	}
}

func TestSummaryIsTheShowOfTheTopmostApplicationLayer(t *testing.T) {
	node := func(abbr, show string) *model.Node { return &model.Node{Abbr: abbr, Show: show} }
	for _, c := range []struct {
		name string
		tree *model.Node
		want string
	}{
		{"no application layer", &model.Node{Children: []*model.Node{node("eth", ""), node("tcp", "40000 → 443 [.] Seq=0 Ack=0 Win=65535 Len=0")}}, ""},
		{"an application layer", &model.Node{Children: []*model.Node{node("tcp", "40000 → 443 [.] Seq=0 Ack=0 Win=65535 Len=52"), node("tls", "Client Hello")}}, "Client Hello"},
		{"one above undecoded bytes", &model.Node{Children: []*model.Node{node("tcp", "40000 → 80 [.] Seq=0 Ack=0 Win=65535 Len=20"), node("http", "GET / HTTP/1.1"), node("data", "2 byte(s)")}}, "GET / HTTP/1.1"},
		{"the topmost of two", &model.Node{Children: []*model.Node{node("dns", "Standard query 0x0001 A example.com"), node("tls", "Application Data")}}, "Application Data"},
		{"one that says nothing", &model.Node{Children: []*model.Node{node("tls", "")}}, ""},
	} {
		if got := Summary(c.tree); got != c.want {
			t.Errorf("%s: Summary = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestOwnSummary(t *testing.T) {
	for typ, want := range map[gopacket.LayerType]bool{
		layers.LayerTypeDNS: true, LayerTypeMDNS: true, LayerTypeHTTPRequest: true, LayerTypeHTTPResponse: true, layers.LayerTypeTLS: true,
		layers.LayerTypeTCP: false, layers.LayerTypeUDP: false, gopacket.LayerTypePayload: false,
	} {
		if got := OwnSummary(typ); got != want {
			t.Errorf("OwnSummary(%v) = %v, want %v", typ, got, want)
		}
	}
}
```

在 `internal/prototree/tree_test.go` 里，把 `decode` 辅助函数里取层列表的那一行换成经过 `ApplicationLayers` 的：

```go
	return gopacket.NewPacket(data, linkType, gopacket.DecodeOptions{NoCopy: true, DecodeStreamsAsDatagrams: true}).Layers()
```

换成：

```go
	return ApplicationLayers(gopacket.NewPacket(data, linkType, gopacket.DecodeOptions{NoCopy: true, DecodeStreamsAsDatagrams: true}).Layers())
```

在 `internal/prototree/tree_test.go` 里，把 `TestBuildLayersGopacketCannotDecode` 的 "TCP payload that is not TLS" 用例换成 53 端口和 443 端口两个用例：

```go
		{"TCP payload that is not TLS", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(443, 40000), gopacket.Payload([]byte("hello"))), layers.LinkTypeEthernet, "eth@0+14 ipv4@14+20 tcp@34+20 malformed@54+6", "Unknown TLS record type"},
```

换成：

```go
		{"TCP payload that is not DNS", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 53), gopacket.Payload([]byte("hello"))), layers.LinkTypeEthernet, "eth@0+14 ipv4@14+20 tcp@34+20 malformed@54+6", "DNS packet too short"},
		{"TCP payload that is not TLS", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(443, 40000), gopacket.Payload([]byte("hello"))), layers.LinkTypeEthernet, "eth@0+14 ipv4@14+20 tcp@34+20 tls@54+5 data@59+1", ""},
```

在 `internal/decode/decode_test.go` 里，把 `TestPacketColumns` 的 "TCP payload gopacket cannot decode" 用例换成 53 端口的同名用例和 443 端口的新用例：

```go
		{"TCP payload gopacket cannot decode", ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 443), gopacket.Payload([]byte("hello"))), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 40000, 443, "IPv4", "TCP", "TCP", []string{"eth", "ipv4", "tcp"}}},
```

换成：

```go
		{"TCP payload gopacket cannot decode", ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 53), gopacket.Payload([]byte("hello"))), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 40000, 53, "IPv4", "TCP", "TCP", []string{"eth", "ipv4", "tcp"}}},
		{"TCP payload that is not TLS on port 443", ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 443), gopacket.Payload([]byte("hello"))), layers.LinkTypeEthernet,
			want{"10.0.0.1", "10.0.0.2", testpackets.SrcMAC, testpackets.DstMAC, "10.0.0.1", "10.0.0.2", 40000, 443, "IPv4", "TCP", "TLS", []string{"eth", "ipv4", "tcp", "tls"}}},
```

在 `internal/decode/info_test.go` 里，把 `TestInfoIgnoresAFailedDecode` 的端口从 443 换成 53：

```go
	data := ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 443), gopacket.Payload([]byte("hello")))
	want := "40000 → 443 [.] Seq=0 Ack=0 Win=65535 Len=5"
```

换成：

```go
	data := ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 53), gopacket.Payload([]byte("hello")))
	want := "40000 → 53 [.] Seq=0 Ack=0 Win=65535 Len=5"
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/prototree/ ./internal/decode/`

Expected: FAIL。`internal/prototree` 编译不过：`undefined: ApplicationLayers`、`undefined: LayerTypeMDNS`、`undefined: LayerTypeHTTPRequest`、`undefined: LayerTypeHTTPResponse`、`undefined: Message`、`undefined: OwnSummary`、`undefined: Summary`。`internal/decode` 的 `TestPacketColumns` 报 "TCP payload that is not TLS on port 443" 的协议列是 `TCP`、层列表是 `[eth ipv4 tcp]`。

- [ ] **Step 3: 实现自定义层、识别和名字**

`internal/prototree/applayers.go`（完整文件）：

```go
package prototree

import (
	"bytes"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

// The layer types of application protocols gopacket leaves as payload. They are not registered with gopacket: decode
// puts layers of these types into the list it hands to the tree.
const (
	LayerTypeMDNS gopacket.LayerType = 3000 + iota
	LayerTypeHTTPRequest
	LayerTypeHTTPResponse
)

// Message is a layer that holds the bytes of an application protocol gopacket did not decode itself.
type Message struct {
	layers.BaseLayer
	kind gopacket.LayerType
}

// TLS, MDNS, HTTPRequest and HTTPResponse return the layer for data that belongs to those protocols.
func TLS(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: layers.LayerTypeTLS}
}

func MDNS(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypeMDNS}
}

func HTTPRequest(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypeHTTPRequest}
}

func HTTPResponse(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypeHTTPResponse}
}

func (m *Message) LayerType() gopacket.LayerType     { return m.kind }
func (m *Message) CanDecode() gopacket.LayerClass    { return m.kind }
func (m *Message) NextLayerType() gopacket.LayerType { return gopacket.LayerTypeZero }

func (m *Message) DecodeFromBytes(data []byte, _ gopacket.DecodeFeedback) error {
	m.Contents = data
	return nil
}

const (
	httpPort = 80
	mdnsPort = 5353
)

// ApplicationLayers returns the layers of a decoded packet with the application protocols gopacket does not decode
// itself turned into layers of their own: mDNS and HTTP on their ports, and TLS wherever the port says TLS, so that
// a record the end of the segment cut off is shown as the record it is.
func ApplicationLayers(ls []gopacket.Layer) []gopacket.Layer {
	out := append([]gopacket.Layer{}, ls...)
	for i, l := range ls {
		payload := l.LayerPayload()
		if len(payload) == 0 || i+1 >= len(ls) {
			continue
		}
		var own gopacket.Layer
		switch v := l.(type) {
		case *layers.TCP:
			switch ls[i+1].(type) {
			case *layers.TLS:
				own = TLS(payload)
			case *gopacket.DecodeFailure:
				if isTLSPort(v.SrcPort) || isTLSPort(v.DstPort) {
					own = TLS(payload)
				}
			case *gopacket.Payload:
				if isTLSPort(v.SrcPort) || isTLSPort(v.DstPort) {
					own = TLS(payload)
				} else if v.SrcPort == httpPort || v.DstPort == httpPort {
					if m, ok := HTTPMessage(payload); ok {
						own = m
					}
				}
			}
		case *layers.UDP:
			if _, payloadLayer := ls[i+1].(*gopacket.Payload); payloadLayer && (v.SrcPort == mdnsPort || v.DstPort == mdnsPort) {
				own = MDNS(payload)
			}
		}
		if own != nil {
			out[i+1] = own
		}
	}
	return out
}

// isTLSPort reports whether gopacket decodes the payload of that TCP port as TLS.
func isTLSPort(p layers.TCPPort) bool { return p.LayerType() == layers.LayerTypeTLS }

// ownSummary lists the layers whose decoder writes the protocol node's show itself: the application protocols, whose
// show is the packet's Info.
var ownSummary = map[string]bool{"dns": true, "mdns": true, "http": true, "tls": true}

// OwnSummary reports whether the decoder of the layer writes the protocol node's show itself.
func OwnSummary(t gopacket.LayerType) bool { return ownSummary[Abbr(t)] }

// Summary returns the Info text of the topmost application layer of a tree, or "" when it has none.
func Summary(root *model.Node) string {
	for i := len(root.Children) - 1; i >= 0; i-- {
		if n := root.Children[i]; ownSummary[n.Abbr] && n.Show != "" {
			return n.Show
		}
	}
	return ""
}

// httpMethods are the request methods Wireshark recognises at the start of a request line.
var httpMethods = map[string]bool{
	"GET":              true,
	"PUT":              true,
	"COPY":             true,
	"HEAD":             true,
	"LOCK":             true,
	"MOVE":             true,
	"POLL":             true,
	"POST":             true,
	"BCOPY":            true,
	"BMOVE":            true,
	"MKCOL":            true,
	"TRACE":            true,
	"PATCH":            true,
	"LABEL":            true,
	"MERGE":            true,
	"QUERY":            true,
	"DELETE":           true,
	"SEARCH":           true,
	"UNLOCK":           true,
	"REPORT":           true,
	"UPDATE":           true,
	"NOTIFY":           true,
	"BDELETE":          true,
	"CONNECT":          true,
	"OPTIONS":          true,
	"CHECKIN":          true,
	"PROPFIND":         true,
	"CHECKOUT":         true,
	"CCM_POST":         true,
	"SUBSCRIBE":        true,
	"PROPPATCH":        true,
	"BPROPFIND":        true,
	"BPROPPATCH":       true,
	"UNCHECKOUT":       true,
	"MKACTIVITY":       true,
	"MKWORKSPACE":      true,
	"RPC_CONNECT":      true,
	"RPC_IN_DATA":      true,
	"UNSUBSCRIBE":      true,
	"RPC_OUT_DATA":     true,
	"VERSION-CONTROL":  true,
	"BASELINE-CONTROL": true,
	"SSTP_DUPLEX_POST": true,
}

// httpStart is the first line of an HTTP message: its three parts with the bytes each one covers in the message.
type httpStart struct {
	response bool
	parts    [3]string
	from, to [3]int
	size     int // bytes the line takes up, its terminator included
	complete bool
}

// HTTPMessage returns the layer for data that starts with an HTTP request line or status line.
func HTTPMessage(data []byte) (*Message, bool) {
	start, ok := readHTTPStart(data)
	if !ok {
		return nil, false
	}
	if start.response {
		return HTTPResponse(data), true
	}
	return HTTPRequest(data), true
}

// readHTTPStart reads data as the first line of an HTTP message: a method, a target and a version for a request, a
// version, a status code and the phrase for a response.
func readHTTPStart(data []byte) (httpStart, bool) {
	var s httpStart
	line, size, complete := httpLine(data, 0)
	s.size, s.complete = size, complete
	from, end := httpToken(line, 0)
	if from == 0 && isHTTPVersion(line[from:end]) {
		s.response = true
		s.to[0], s.parts[0] = end, line[:end]
		code, end := httpToken(line, end)
		if end-code != 3 || !isDigits(line[code:end]) {
			return s, false
		}
		s.from[1], s.to[1], s.parts[1] = code, end, line[code:end]
		s.from[2], s.to[2] = httpRest(line, end)
		s.parts[2] = line[s.from[2]:s.to[2]]
		return s, true
	}
	if !httpMethods[line[from:end]] {
		return s, false
	}
	s.to[0], s.parts[0] = end, line[from:end]
	target, end := httpToken(line, end)
	if target == end {
		return s, false
	}
	s.from[1], s.to[1], s.parts[1] = target, end, line[target:end]
	s.from[2], s.to[2] = httpRest(line, end)
	s.parts[2] = line[s.from[2]:s.to[2]]
	return s, isHTTPVersion(s.parts[2])
}

// httpLine returns the line that starts at at: its text without the terminator, the bytes it takes up, and whether
// it ended inside data.
func httpLine(data []byte, at int) (string, int, bool) {
	end := bytes.IndexByte(data[at:], '\n')
	if end < 0 {
		return string(data[at:]), len(data) - at, false
	}
	end += at
	if end > at && data[end-1] == '\r' {
		return string(data[at : end-1]), end + 1 - at, true
	}
	return string(data[at:end]), end + 1 - at, true
}

// httpToken returns the bounds of the token that follows the spaces from at.
func httpToken(line string, at int) (int, int) {
	for at < len(line) && line[at] == ' ' {
		at++
	}
	end := at
	for end < len(line) && line[end] != ' ' {
		end++
	}
	return at, end
}

// httpRest returns the bounds of what follows the spaces from at up to the end of the line.
func httpRest(line string, at int) (int, int) {
	start, _ := httpToken(line, at)
	end := len(strings.TrimRight(line, " \t"))
	return min(start, end), end
}

func isHTTPVersion(s string) bool {
	return len(s) == 8 && strings.HasPrefix(s, "HTTP/") && isDigits(s[5:6]) && s[6] == '.' && isDigits(s[7:8])
}

func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}
```

在 `internal/prototree/names.go` 里，把 TLS 的层名那一行换成它加上三个自定义层：

```go
	layers.LayerTypeTLS:                {"Transport Layer Security", "tls"},
```

换成：

```go
	layers.LayerTypeTLS:                {"Transport Layer Security", "tls"},
	LayerTypeMDNS:                      {"Multicast Domain Name System", "mdns"},
	LayerTypeHTTPRequest:               {"Hypertext Transfer Protocol", "http"},
	LayerTypeHTTPResponse:              {"Hypertext Transfer Protocol", "http"},
```

在 `internal/prototree/names.go` 里，把 `DisplayName` 的结尾换成 `typeName` 和它的定义：

```go
		return "ICMPv6 " + words(strings.TrimPrefix(name, "ICMPv6"))
	}
```

换成：

```go
		return "ICMPv6 " + words(strings.TrimPrefix(name, "ICMPv6"))
	}
	return typeName(t)
}

// typeName is the name of a layer type; the ones this package defines itself are not known to gopacket.
func typeName(t gopacket.LayerType) string {
	switch t {
	case LayerTypeMDNS:
		return "mDNS"
	case LayerTypeHTTPRequest:
		return "HTTP request"
	case LayerTypeHTTPResponse:
		return "HTTP response"
	}
```

在 `internal/prototree/names.go` 里，把 `ShortName` 里的 `t.String()` 换成 `typeName(t)`：

```go
	switch name := t.String(); {
```

换成：

```go
	switch name := typeName(t); {
```

在 `internal/prototree/names.go` 里，把 `ShortName` 的 `VLAN` 分支换成它加上 HTTP 的分支：

```go
		return "VLAN"
```

换成：

```go
		return "VLAN"
	case name == "HTTP request" || name == "HTTP response":
		return "HTTP"
```

在 `internal/prototree/names.go` 里，把 `Abbr` 里的 `t.String()` 换成 `typeName(t)`：

```go
	name := t.String()
```

换成：

```go
	name := typeName(t)
```

在 `internal/decode/decode.go` 里，把取层列表的那一行换成经过 `ApplicationLayers` 的：

```go
	ls := newPacket(data, linkType, options).Layers()
```

换成：

```go
	ls := prototree.ApplicationLayers(newPacket(data, linkType, options).Layers())
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/prototree/ ./internal/decode/ -v`

Expected: PASS（新增 `TestApplicationLayersTurnsPayloadsIntoProtocols`、`TestNamesOfTheApplicationLayers`、`TestSummaryIsTheShowOfTheTopmostApplicationLayer`、`TestOwnSummary`）。

- [ ] **Step 5: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 6: 提交**

```bash
git add internal/prototree/applayers.go internal/prototree/applayers_test.go internal/prototree/names.go internal/prototree/tree_test.go internal/decode/decode.go internal/decode/decode_test.go internal/decode/info_test.go
git commit -m "feat: turn the payloads of the application protocols into layers"
```

---

### Task 2: HTTP 解码器

**Files:**
- Create: `internal/prototree/http.go`
- Create: `internal/prototree/http_test.go`
- Create: `internal/prototree/testdata/http.json`
- Modify: `internal/prototree/builder.go`（末尾追加）

**Interfaces:**
- Consumes: 任务 1 的 `LayerTypeHTTPRequest`、`LayerTypeHTTPResponse`、`readHTTPStart`、`httpStart`；上一份计划的 `decoders` 表、`field`、`add`、`fail`、`printable`。
- Produces:
  - `maxBlob = 128` 和 `blob(b []byte) string`：字节串的显示，超过 128 字节时只给前 128 字节和总长度。后面的 DNS 和 TLS 都用它。
  - `decodeHTTPRequest`、`decodeHTTPResponse`：登记在 `decoders` 表里。
  - 协议节点的 `show` 是 Info：请求是首行，响应是首行加 ` ({Content-Type})`。
  - 字段：请求行 `http.request.method`、`http.request.uri`、`http.request.version`；状态行 `http.response.version`、`http.response.code`、`http.response.phrase`；头部每行一个节点，已知的头用 `httpHeaderFields` 里的过滤名，未知的用 `http.unknown_header`；正文是 `http.file_data`，`show` 是 `N bytes`。

- [ ] **Step 1: 写失败的测试**

`internal/prototree/testdata/http.json`（完整文件）：

```json
{
  "Request without a body": {"name":"Hypertext Transfer Protocol","abbr":"http","show":"GET /index.html HTTP/1.1","offset":54,"length":84,"children":[
    {"name":"Request Method","show":"Request Method: GET","field":"http.request.method","value":"GET","offset":54,"length":3},
    {"name":"Request URI","show":"Request URI: /index.html","field":"http.request.uri","value":"/index.html","offset":58,"length":11},
    {"name":"Request Version","show":"Request Version: HTTP/1.1","field":"http.request.version","value":"HTTP/1.1","offset":70,"length":8},
    {"name":"Host","show":"Host: example.com","field":"http.host","value":"example.com","offset":80,"length":19},
    {"name":"User-Agent","show":"User-Agent: curl/8.5.0","field":"http.user_agent","value":"curl/8.5.0","offset":99,"length":24},
    {"name":"Accept","show":"Accept: */*","field":"http.accept","value":"*/*","offset":123,"length":13}
  ]},
  "Request with a body": {"name":"Hypertext Transfer Protocol","abbr":"http","show":"POST /api/items HTTP/1.1","offset":54,"length":112,"children":[
    {"name":"Request Method","show":"Request Method: POST","field":"http.request.method","value":"POST","offset":54,"length":4},
    {"name":"Request URI","show":"Request URI: /api/items","field":"http.request.uri","value":"/api/items","offset":59,"length":10},
    {"name":"Request Version","show":"Request Version: HTTP/1.1","field":"http.request.version","value":"HTTP/1.1","offset":70,"length":8},
    {"name":"Host","show":"Host: example.com","field":"http.host","value":"example.com","offset":80,"length":19},
    {"name":"Content-Type","show":"Content-Type: application/json","field":"http.content_type","value":"application/json","offset":99,"length":32},
    {"name":"Content-Length","show":"Content-Length: 13","field":"http.content_length_header","value":"13","offset":131,"length":20},
    {"name":"File Data","show":"File Data: 13 bytes","field":"http.file_data","value":"7b:22:61:22:3a:31:2c:22:62:22:3a:32:7d","offset":153,"length":13}
  ]},
  "Response with a body": {"name":"Hypertext Transfer Protocol","abbr":"http","show":"HTTP/1.1 200 OK (text/html; charset=utf-8)","offset":54,"length":116,"children":[
    {"name":"Response Version","show":"Response Version: HTTP/1.1","field":"http.response.version","value":"HTTP/1.1","offset":54,"length":8},
    {"name":"Status Code","show":"Status Code: 200","field":"http.response.code","value":"200","offset":63,"length":3},
    {"name":"Response Phrase","show":"Response Phrase: OK","field":"http.response.phrase","value":"OK","offset":67,"length":2},
    {"name":"Content-Type","show":"Content-Type: text/html; charset=utf-8","field":"http.content_type","value":"text/html; charset=utf-8","offset":71,"length":40},
    {"name":"Content-Length","show":"Content-Length: 13","field":"http.content_length_header","value":"13","offset":111,"length":20},
    {"name":"Connection","show":"Connection: keep-alive","field":"http.connection","value":"keep-alive","offset":131,"length":24},
    {"name":"File Data","show":"File Data: 13 bytes","field":"http.file_data","value":"3c:68:74:6d:6c:3e:3c:2f:68:74:6d:6c:3e","offset":157,"length":13}
  ]},
  "Response without a phrase": {"name":"Hypertext Transfer Protocol","abbr":"http","show":"HTTP/1.1 204","offset":54,"length":16,"children":[
    {"name":"Response Version","show":"Response Version: HTTP/1.1","field":"http.response.version","value":"HTTP/1.1","offset":54,"length":8},
    {"name":"Status Code","show":"Status Code: 204","field":"http.response.code","value":"204","offset":63,"length":3}
  ]},
  "Request with an unknown header and a folded header": {"name":"Hypertext Transfer Protocol","abbr":"http","show":"GET / HTTP/1.1","offset":54,"length":75,"children":[
    {"name":"Request Method","show":"Request Method: GET","field":"http.request.method","value":"GET","offset":54,"length":3},
    {"name":"Request URI","show":"Request URI: /","field":"http.request.uri","value":"/","offset":58,"length":1},
    {"name":"Request Version","show":"Request Version: HTTP/1.1","field":"http.request.version","value":"HTTP/1.1","offset":60,"length":8},
    {"name":"X-Trace-Id","show":"X-Trace-Id: abc","field":"http.unknown_header","value":"abc","offset":70,"length":17},
    {"name":"X-Folded","show":"X-Folded: one two","field":"http.unknown_header","value":"one two","offset":87,"length":21},
    {"name":"Host","show":"Host: example.com","field":"http.host","value":"example.com","offset":108,"length":19}
  ]},
  "Request whose headers end where the segment ends": {"name":"Hypertext Transfer Protocol","abbr":"http","show":"GET / HTTP/1.1","offset":54,"length":33,"children":[
    {"name":"Request Method","show":"Request Method: GET","field":"http.request.method","value":"GET","offset":54,"length":3},
    {"name":"Request URI","show":"Request URI: /","field":"http.request.uri","value":"/","offset":58,"length":1},
    {"name":"Request Version","show":"Request Version: HTTP/1.1","field":"http.request.version","value":"HTTP/1.1","offset":60,"length":8},
    {"name":"Host","show":"Host: example.com","field":"http.host","value":"example.com","offset":70,"length":17}
  ]},
  "Response cut inside a header line": {"name":"Hypertext Transfer Protocol","abbr":"http","show":"HTTP/1.1 200 OK (text/ht)","offset":54,"length":38,"children":[
    {"name":"Response Version","show":"Response Version: HTTP/1.1","field":"http.response.version","value":"HTTP/1.1","offset":54,"length":8},
    {"name":"Status Code","show":"Status Code: 200","field":"http.response.code","value":"200","offset":63,"length":3},
    {"name":"Response Phrase","show":"Response Phrase: OK","field":"http.response.phrase","value":"OK","offset":67,"length":2},
    {"name":"Content-Type","show":"Content-Type: text/ht","field":"http.content_type","value":"text/ht","offset":71,"length":21}
  ]},
  "Request with a line that is not a header": {"name":"Hypertext Transfer Protocol","abbr":"http","show":"GET / HTTP/1.1","offset":54,"length":47,"children":[
    {"name":"Request Method","show":"Request Method: GET","field":"http.request.method","value":"GET","offset":54,"length":3},
    {"name":"Request URI","show":"Request URI: /","field":"http.request.uri","value":"/","offset":58,"length":1},
    {"name":"Request Version","show":"Request Version: HTTP/1.1","field":"http.request.version","value":"HTTP/1.1","offset":60,"length":8},
    {"name":"Host","show":"Host: example.com","field":"http.host","value":"example.com","offset":70,"length":19},
    {"name":"[Malformed]","show":"[Malformed: the line is not a header: no name and colon]","offset":89,"length":12}
  ]},
  "Request over IPv6": {"name":"Hypertext Transfer Protocol","abbr":"http","show":"OPTIONS * HTTP/1.1","offset":74,"length":41,"children":[
    {"name":"Request Method","show":"Request Method: OPTIONS","field":"http.request.method","value":"OPTIONS","offset":74,"length":7},
    {"name":"Request URI","show":"Request URI: *","field":"http.request.uri","value":"*","offset":82,"length":1},
    {"name":"Request Version","show":"Request Version: HTTP/1.1","field":"http.request.version","value":"HTTP/1.1","offset":84,"length":8},
    {"name":"Host","show":"Host: example.com","field":"http.host","value":"example.com","offset":94,"length":19}
  ]}
}
```

`internal/prototree/http_test.go`（完整文件）：

```go
package prototree

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

// httpText turns the lines of s into an HTTP message: every line ends with CR LF.
func httpText(s string) []byte {
	return []byte(strings.ReplaceAll(s, "\n", "\r\n"))
}

func httpOverTCP(sport, dport uint16, message []byte) []byte {
	return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(sport, dport), gopacket.Payload(message))
}

func TestHTTP(t *testing.T) {
	checkGolden(t, "http.json", []goldenCase{
		{"Request without a body", httpOverTCP(40000, 80, httpText(`GET /index.html HTTP/1.1
Host: example.com
User-Agent: curl/8.5.0
Accept: */*

`)), layers.LinkTypeEthernet, "http", 0},
		{"Request with a body", httpOverTCP(40000, 80, httpText(`POST /api/items HTTP/1.1
Host: example.com
Content-Type: application/json
Content-Length: 13

{"a":1,"b":2}`)), layers.LinkTypeEthernet, "http", 0},
		{"Response with a body", httpOverTCP(80, 40000, httpText(`HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Length: 13
Connection: keep-alive

<html></html>`)), layers.LinkTypeEthernet, "http", 0},
		{"Response without a phrase", httpOverTCP(80, 40000, httpText(`HTTP/1.1 204

`)), layers.LinkTypeEthernet, "http", 0},
		{"Request with an unknown header and a folded header", httpOverTCP(40000, 80, httpText(`GET / HTTP/1.1
X-Trace-Id: abc
X-Folded: one
 two
Host: example.com

`)), layers.LinkTypeEthernet, "http", 0},
		{"Request whose headers end where the segment ends", httpOverTCP(40000, 80, httpText(`GET / HTTP/1.1
Host: example.com`)), layers.LinkTypeEthernet, "http", 0},
		{"Response cut inside a header line", httpOverTCP(80, 40000, httpText(`HTTP/1.1 200 OK
Content-Type: text/ht`)), layers.LinkTypeEthernet, "http", 0},
		{"Request with a line that is not a header", httpOverTCP(40000, 80, httpText(`GET / HTTP/1.1
Host: example.com
nonsense

`)), layers.LinkTypeEthernet, "http", 0},
		{"Request over IPv6", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolTCP), testpackets.TCP(40000, 80),
			gopacket.Payload([]byte("OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n"))), layers.LinkTypeEthernet, "http", 0},
	})
}

func TestHTTPStaysDataWhenTheSegmentDoesNotStartAMessage(t *testing.T) {
	for _, c := range []struct {
		name         string
		sport, dport uint16
		payload      string
	}{
		{"a request line the segment cuts", 40000, 80, "GET /index.html HTTP/1."},
		{"a method Wireshark does not know", 40000, 80, "FOO / HTTP/1.1\r\n\r\n"},
		{"a status code of two digits", 80, 40000, "HTTP/1.1 20 OK\r\n\r\n"},
		{"a status code of four digits", 80, 40000, "HTTP/1.1 2000 OK\r\n\r\n"},
		{"a status code that is not a number", 80, 40000, "HTTP/1.1 2O0 OK\r\n\r\n"},
		{"a request without a target", 40000, 80, "GET  HTTP/1.1\r\n\r\n"},
		{"a request without a version", 40000, 80, "GET / \r\n\r\n"},
		{"a request with a version of two digits", 40000, 80, "GET / HTTP/1.10\r\n\r\n"},
		{"the middle of a message", 40000, 80, "the middle of a message\r\n"},
		{"a request on another port", 40000, 8080, "GET / HTTP/1.1\r\n\r\n"},
		{"a response on another port", 8000, 40000, "HTTP/1.1 200 OK\r\n\r\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			data := httpOverTCP(c.sport, c.dport, []byte(c.payload))
			root := Build(data, frameOf(data), decode(data, layers.LinkTypeEthernet), nil)
			want := []string{"eth@0+14", "ipv4@14+20", "tcp@34+20", fmt.Sprintf("data@54+%d", len(c.payload))}
			if got := outline(root); !reflect.DeepEqual(got, want) {
				t.Errorf("outline = %v, want %v", got, want)
			}
		})
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/prototree/ -run 'TestHTTP'`

Expected: FAIL。`TestHTTP` 报 `the trees differ from testdata/http.json`，第一个差异在 "Request without a body"：HTTP 节点没有 `show`，也没有子节点（`Message` 没有导出字段，通用字段里什么也没有）。

- [ ] **Step 3: 实现**

在 `internal/prototree/builder.go` 末尾追加：

```go
// maxBlob is how many bytes of a byte-string field are shown; the rest is only counted.
const maxBlob = 128

// blob shows a byte string the way Wireshark shows a field of bytes, up to maxBlob bytes.
func blob(b []byte) string {
	if len(b) <= maxBlob {
		return colonHex(b)
	}
	return fmt.Sprintf("%s… (%d bytes)", colonHex(b[:maxBlob]), len(b))
}
```

`internal/prototree/http.go`（完整文件）：

```go
package prototree

import (
	"fmt"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
)

func init() {
	decoders[LayerTypeHTTPRequest] = decodeHTTPRequest
	decoders[LayerTypeHTTPResponse] = decodeHTTPResponse
}

// httpHeaderFields maps a header name, in lower case, to the filter name of its field; other headers are unknown ones.
var httpHeaderFields = map[string]string{
	"authorization": "http.authorization", "proxy-authenticate": "http.proxy_authenticate",
	"proxy-authorization": "http.proxy_authorization", "www-authenticate": "http.www_authenticate",
	"content-type": "http.content_type", "content-length": "http.content_length_header",
	"content-encoding": "http.content_encoding", "transfer-encoding": "http.transfer_encoding", "upgrade": "http.upgrade",
	"user-agent": "http.user_agent", "host": "http.host", "range": "http.range", "content-range": "http.content_range",
	"connection": "http.connection", "cookie": "http.cookie", "accept": "http.accept", "accept-query": "http.accept_query",
	"referer": "http.referer", "accept-language": "http.accept_language", "accept-encoding": "http.accept_encoding",
	"date": "http.date", "cache-control": "http.cache_control", "server": "http.server", "location": "http.location",
	"sec-websocket-accept": "http.sec_websocket_accept", "sec-websocket-extensions": "http.sec_websocket_extensions",
	"sec-websocket-key": "http.sec_websocket_key", "sec-websocket-protocol": "http.sec_websocket_protocol",
	"sec-websocket-version": "http.sec_websocket_version", "set-cookie": "http.set_cookie",
	"last-modified": "http.last_modified", "x-forwarded-for": "http.x_forwarded_for", "http2-settings": "http.http2_settings",
}

func decodeHTTPRequest(b *builder) { decodeHTTP(b, false) }

func decodeHTTPResponse(b *builder) { decodeHTTP(b, true) }

func decodeHTTP(b *builder, response bool) {
	n := b.node
	start, ok := readHTTPStart(b.buf)
	if !ok || start.response != response {
		b.fail(0, "the first line is neither a request line nor a status line")
		return
	}
	if response {
		b.field(n, start.from[0], start.to[0]-start.from[0], "Response Version", "http.response.version", start.parts[0], start.parts[0])
		b.field(n, start.from[1], start.to[1]-start.from[1], "Status Code", "http.response.code", start.parts[1], start.parts[1])
		if start.parts[2] != "" {
			b.field(n, start.from[2], start.to[2]-start.from[2], "Response Phrase", "http.response.phrase", start.parts[2], start.parts[2])
		}
	} else {
		b.field(n, start.from[0], start.to[0]-start.from[0], "Request Method", "http.request.method", start.parts[0], start.parts[0])
		b.field(n, start.from[1], start.to[1]-start.from[1], "Request URI", "http.request.uri", start.parts[1], start.parts[1])
		b.field(n, start.from[2], start.to[2]-start.from[2], "Request Version", "http.request.version", start.parts[2], start.parts[2])
	}
	contentType, at := addHTTPHeaders(b, n, start.size)
	if at < len(b.buf) {
		body := b.buf[at:]
		plural := "s"
		if len(body) == 1 {
			plural = ""
		}
		b.field(n, at, len(body), "File Data", "http.file_data", blob(body), fmt.Sprintf("%d byte%s", len(body), plural))
	}
	if response {
		info := start.parts[0] + " " + start.parts[1]
		if start.parts[2] != "" {
			info += " " + start.parts[2]
		}
		if contentType != "" {
			info += " (" + contentType + ")"
		}
		n.Show = printable(info)
		return
	}
	n.Show = printable(strings.Join(start.parts[:], " "))
}

// addHTTPHeaders adds the header lines that start at at. It returns the value of the Content-Type header and where
// the message body starts: behind the empty line that ends the headers, or at the end of the message when the headers
// stop at a line that is not one.
func addHTTPHeaders(b *builder, n *model.Node, at int) (string, int) {
	var contentType string
	var last *model.Node
	var lastAt int
	for at < len(b.buf) {
		line, size, complete := httpLine(b.buf, at)
		if line == "" {
			if !complete {
				break
			}
			return contentType, at + size
		}
		if line[0] == ' ' || line[0] == '\t' {
			// A folded continuation of the header before it; RFC 9112 says not to send these any more.
			if last == nil {
				b.fail(at, "continuation line without a header")
				return contentType, len(b.buf)
			}
			last.Length = at + size - lastAt
			last.Value = printable(last.Value + " " + strings.Trim(line, " \t"))
			last.Show = last.Name + ": " + last.Value
			at += size
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 || strings.ContainsAny(line[:colon], " \t") {
			if !complete {
				// The capture ends inside a header line; show what there is of it.
				b.add(n, &model.Node{Name: line, Field: "http.unknown_header", Show: printable(line)}, at, size)
				break
			}
			b.fail(at, "the line is not a header: no name and colon")
			return contentType, len(b.buf)
		}
		name, value := line[:colon], strings.Trim(line[colon+1:], " \t")
		id, known := httpHeaderFields[strings.ToLower(name)]
		if !known {
			id = "http.unknown_header"
		}
		last, lastAt = b.add(n, &model.Node{Name: name, Field: id, Value: printable(value), Show: printable(line)}, at, size), at
		if strings.EqualFold(name, "content-type") {
			contentType = value
		}
		at += size
	}
	return contentType, at
}
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/prototree/ -run 'TestHTTP' -v`

Expected: PASS（`TestHTTP` 的 9 个 golden 用例和 `TestHTTPStaysDataWhenTheSegmentDoesNotStartAMessage` 的 11 个子用例）。

- [ ] **Step 5: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 6: 提交**

```bash
git add internal/prototree/http.go internal/prototree/http_test.go internal/prototree/testdata/http.json internal/prototree/builder.go
git commit -m "feat: decode HTTP messages"
```

---

### Task 3: DNS 解码器

**Files:**
- Create: `internal/prototree/dns.go`
- Create: `internal/prototree/dns_test.go`
- Create: `internal/prototree/testdata/dns.json`
- Modify: `internal/prototree/builder.go`
- Modify: `internal/prototree/tree.go`

**Interfaces:**
- Consumes: 任务 2 的 `blob`；上一份计划的 `decoders` 表、`field`、`group`、`add`、`fail`、`named`、`dec`、`hexOf`、`bit`、`setOrNot`、`printable`；gopacket 的 `*layers.DNS` 层。
- Produces:
  - `decodeDNS`：登记在 `decoders` 表里，键是 `layers.LayerTypeDNS`。协议节点的 `show` 是 Info。
  - 构造器的 `lead`：`newBuilderBehind(node, data, offset, lead, contents)`；`has` 和 `add` 接受 `-lead` 到 0 的位置。`tree.go` 的 `lead(ls, i, contents)` 对 TCP 后面的 `*layers.DNS`、且 TCP 载荷的前两个字节正好是层内容的长度时返回 2，否则返回 0；`layerNode` 多一个 `lead` 参数，`Build` 把下一层的起点往后挪 `lead` 个字节。

- [ ] **Step 1: 写失败的测试**

`internal/prototree/testdata/dns.json`（完整文件）：

```json
{
  "Query for an A record": {"name":"Domain Name System","abbr":"dns","show":"Standard query 0x1a2b A www.example.com","offset":42,"length":33,"children":[
    {"name":"Transaction ID","show":"Transaction ID: 0x1a2b","field":"dns.id","value":"0x1a2b","offset":42,"length":2},
    {"name":"Flags","show":"Flags: 0x0100 Standard query","field":"dns.flags","value":"0x0100","offset":44,"length":2,"children":[
      {"name":"Response","show":"Response: Message is a query","field":"dns.flags.response","value":"0","offset":44,"length":2},
      {"name":"Opcode","show":"Opcode: Standard query (0)","field":"dns.flags.opcode","value":"0","offset":44,"length":2},
      {"name":"Truncated","show":"Truncated: Message is not truncated","field":"dns.flags.truncated","value":"0","offset":44,"length":2},
      {"name":"Recursion desired","show":"Recursion desired: Do query recursively","field":"dns.flags.recdesired","value":"1","offset":44,"length":2},
      {"name":"Z","show":"Z: reserved (0)","field":"dns.flags.z","value":"0","offset":44,"length":2},
      {"name":"Non-authenticated data","show":"Non-authenticated data: Unacceptable","field":"dns.flags.checkdisable","value":"0","offset":44,"length":2}
    ]},
    {"name":"Questions","show":"Questions: 1","field":"dns.count.queries","value":"1","offset":46,"length":2},
    {"name":"Answer RRs","show":"Answer RRs: 0","field":"dns.count.answers","value":"0","offset":48,"length":2},
    {"name":"Authority RRs","show":"Authority RRs: 0","field":"dns.count.auth_rr","value":"0","offset":50,"length":2},
    {"name":"Additional RRs","show":"Additional RRs: 0","field":"dns.count.add_rr","value":"0","offset":52,"length":2},
    {"name":"Queries","offset":54,"length":21,"children":[
      {"name":"www.example.com: type A, class IN","offset":54,"length":21,"children":[
        {"name":"Name","show":"Name: www.example.com","field":"dns.qry.name","value":"www.example.com","offset":54,"length":17},
        {"name":"Type","show":"Type: A (1) (Host Address)","field":"dns.qry.type","value":"1","offset":71,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.qry.class","value":"0x0001","offset":73,"length":2}
      ]}
    ]}
  ]},
  "Query with two questions": {"name":"Domain Name System","abbr":"dns","show":"Standard query 0x0001 A www.example.com, AAAA example.com","offset":42,"length":50,"children":[
    {"name":"Transaction ID","show":"Transaction ID: 0x0001","field":"dns.id","value":"0x0001","offset":42,"length":2},
    {"name":"Flags","show":"Flags: 0x0120 Standard query","field":"dns.flags","value":"0x0120","offset":44,"length":2,"children":[
      {"name":"Response","show":"Response: Message is a query","field":"dns.flags.response","value":"0","offset":44,"length":2},
      {"name":"Opcode","show":"Opcode: Standard query (0)","field":"dns.flags.opcode","value":"0","offset":44,"length":2},
      {"name":"Truncated","show":"Truncated: Message is not truncated","field":"dns.flags.truncated","value":"0","offset":44,"length":2},
      {"name":"Recursion desired","show":"Recursion desired: Do query recursively","field":"dns.flags.recdesired","value":"1","offset":44,"length":2},
      {"name":"Z","show":"Z: reserved (0)","field":"dns.flags.z","value":"0","offset":44,"length":2},
      {"name":"AD bit","show":"AD bit: Set","field":"dns.flags.ad","value":"1","offset":44,"length":2},
      {"name":"Non-authenticated data","show":"Non-authenticated data: Unacceptable","field":"dns.flags.checkdisable","value":"0","offset":44,"length":2}
    ]},
    {"name":"Questions","show":"Questions: 2","field":"dns.count.queries","value":"2","offset":46,"length":2},
    {"name":"Answer RRs","show":"Answer RRs: 0","field":"dns.count.answers","value":"0","offset":48,"length":2},
    {"name":"Authority RRs","show":"Authority RRs: 0","field":"dns.count.auth_rr","value":"0","offset":50,"length":2},
    {"name":"Additional RRs","show":"Additional RRs: 0","field":"dns.count.add_rr","value":"0","offset":52,"length":2},
    {"name":"Queries","offset":54,"length":38,"children":[
      {"name":"www.example.com: type A, class IN","offset":54,"length":21,"children":[
        {"name":"Name","show":"Name: www.example.com","field":"dns.qry.name","value":"www.example.com","offset":54,"length":17},
        {"name":"Type","show":"Type: A (1) (Host Address)","field":"dns.qry.type","value":"1","offset":71,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.qry.class","value":"0x0001","offset":73,"length":2}
      ]},
      {"name":"example.com: type AAAA, class IN","offset":75,"length":17,"children":[
        {"name":"Name","show":"Name: example.com","field":"dns.qry.name","value":"example.com","offset":75,"length":13},
        {"name":"Type","show":"Type: AAAA (28) (IP6 Address)","field":"dns.qry.type","value":"28","offset":88,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.qry.class","value":"0x0001","offset":90,"length":2}
      ]}
    ]}
  ]},
  "Query with an opcode Wireshark does not know": {"name":"Domain Name System","abbr":"dns","show":"Unknown operation (9) 0x0002 A www.example.com","offset":42,"length":33,"children":[
    {"name":"Transaction ID","show":"Transaction ID: 0x0002","field":"dns.id","value":"0x0002","offset":42,"length":2},
    {"name":"Flags","show":"Flags: 0x4800 Unknown operation","field":"dns.flags","value":"0x4800","offset":44,"length":2,"children":[
      {"name":"Response","show":"Response: Message is a query","field":"dns.flags.response","value":"0","offset":44,"length":2},
      {"name":"Opcode","show":"Opcode: Unknown (9)","field":"dns.flags.opcode","value":"9","offset":44,"length":2},
      {"name":"Truncated","show":"Truncated: Message is not truncated","field":"dns.flags.truncated","value":"0","offset":44,"length":2},
      {"name":"Recursion desired","show":"Recursion desired: Don't do query recursively","field":"dns.flags.recdesired","value":"0","offset":44,"length":2},
      {"name":"Z","show":"Z: reserved (0)","field":"dns.flags.z","value":"0","offset":44,"length":2},
      {"name":"Non-authenticated data","show":"Non-authenticated data: Unacceptable","field":"dns.flags.checkdisable","value":"0","offset":44,"length":2}
    ]},
    {"name":"Questions","show":"Questions: 1","field":"dns.count.queries","value":"1","offset":46,"length":2},
    {"name":"Answer RRs","show":"Answer RRs: 0","field":"dns.count.answers","value":"0","offset":48,"length":2},
    {"name":"Authority RRs","show":"Authority RRs: 0","field":"dns.count.auth_rr","value":"0","offset":50,"length":2},
    {"name":"Additional RRs","show":"Additional RRs: 0","field":"dns.count.add_rr","value":"0","offset":52,"length":2},
    {"name":"Queries","offset":54,"length":21,"children":[
      {"name":"www.example.com: type A, class IN","offset":54,"length":21,"children":[
        {"name":"Name","show":"Name: www.example.com","field":"dns.qry.name","value":"www.example.com","offset":54,"length":17},
        {"name":"Type","show":"Type: A (1) (Host Address)","field":"dns.qry.type","value":"1","offset":71,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.qry.class","value":"0x0001","offset":73,"length":2}
      ]}
    ]}
  ]},
  "Response with answers that use name compression": {"name":"Domain Name System","abbr":"dns","show":"Standard query response 0x1a2b A www.example.com CNAME example.com A 93.184.216.34 NS ns1.example.com A 192.0.2.53","offset":42,"length":119,"children":[
    {"name":"Transaction ID","show":"Transaction ID: 0x1a2b","field":"dns.id","value":"0x1a2b","offset":42,"length":2},
    {"name":"Flags","show":"Flags: 0x8180 Standard query response, No error","field":"dns.flags","value":"0x8180","offset":44,"length":2,"children":[
      {"name":"Response","show":"Response: Message is a response","field":"dns.flags.response","value":"1","offset":44,"length":2},
      {"name":"Opcode","show":"Opcode: Standard query (0)","field":"dns.flags.opcode","value":"0","offset":44,"length":2},
      {"name":"Authoritative","show":"Authoritative: Server is not an authority for domain","field":"dns.flags.authoritative","value":"0","offset":44,"length":2},
      {"name":"Truncated","show":"Truncated: Message is not truncated","field":"dns.flags.truncated","value":"0","offset":44,"length":2},
      {"name":"Recursion desired","show":"Recursion desired: Do query recursively","field":"dns.flags.recdesired","value":"1","offset":44,"length":2},
      {"name":"Recursion available","show":"Recursion available: Server can do recursive queries","field":"dns.flags.recavail","value":"1","offset":44,"length":2},
      {"name":"Z","show":"Z: reserved (0)","field":"dns.flags.z","value":"0","offset":44,"length":2},
      {"name":"Answer authenticated","show":"Answer authenticated: Answer/authority portion was not authenticated by the server","field":"dns.flags.authenticated","value":"0","offset":44,"length":2},
      {"name":"Non-authenticated data","show":"Non-authenticated data: Unacceptable","field":"dns.flags.checkdisable","value":"0","offset":44,"length":2},
      {"name":"Reply code","show":"Reply code: No error (0)","field":"dns.flags.rcode","value":"0","offset":44,"length":2}
    ]},
    {"name":"Questions","show":"Questions: 1","field":"dns.count.queries","value":"1","offset":46,"length":2},
    {"name":"Answer RRs","show":"Answer RRs: 2","field":"dns.count.answers","value":"2","offset":48,"length":2},
    {"name":"Authority RRs","show":"Authority RRs: 1","field":"dns.count.auth_rr","value":"1","offset":50,"length":2},
    {"name":"Additional RRs","show":"Additional RRs: 1","field":"dns.count.add_rr","value":"1","offset":52,"length":2},
    {"name":"Queries","offset":54,"length":21,"children":[
      {"name":"www.example.com: type A, class IN","offset":54,"length":21,"children":[
        {"name":"Name","show":"Name: www.example.com","field":"dns.qry.name","value":"www.example.com","offset":54,"length":17},
        {"name":"Type","show":"Type: A (1) (Host Address)","field":"dns.qry.type","value":"1","offset":71,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.qry.class","value":"0x0001","offset":73,"length":2}
      ]}
    ]},
    {"name":"Answers","offset":75,"length":41,"children":[
      {"name":"www.example.com: type CNAME, class IN","offset":75,"length":25,"children":[
        {"name":"Name","show":"Name: www.example.com","field":"dns.resp.name","value":"www.example.com","offset":75,"length":2},
        {"name":"Type","show":"Type: CNAME (5) (Canonical NAME for an alias)","field":"dns.resp.type","value":"5","offset":77,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.resp.class","value":"0x0001","offset":79,"length":2},
        {"name":"Time to live","show":"Time to live: 300 (5 minutes)","field":"dns.resp.ttl","value":"300","offset":81,"length":4},
        {"name":"Data length","show":"Data length: 13","field":"dns.resp.len","value":"13","offset":85,"length":2},
        {"name":"CNAME","show":"CNAME: example.com","field":"dns.cname","value":"example.com","offset":87,"length":13}
      ]},
      {"name":"www.example.com: type A, class IN","offset":100,"length":16,"children":[
        {"name":"Name","show":"Name: www.example.com","field":"dns.resp.name","value":"www.example.com","offset":100,"length":2},
        {"name":"Type","show":"Type: A (1) (Host Address)","field":"dns.resp.type","value":"1","offset":102,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.resp.class","value":"0x0001","offset":104,"length":2},
        {"name":"Time to live","show":"Time to live: 60 (1 minute)","field":"dns.resp.ttl","value":"60","offset":106,"length":4},
        {"name":"Data length","show":"Data length: 4","field":"dns.resp.len","value":"4","offset":110,"length":2},
        {"name":"Address","show":"Address: 93.184.216.34","field":"dns.a","value":"93.184.216.34","offset":112,"length":4}
      ]}
    ]},
    {"name":"Authoritative nameservers","offset":116,"length":29,"children":[
      {"name":"www.example.com: type NS, class IN","offset":116,"length":29,"children":[
        {"name":"Name","show":"Name: www.example.com","field":"dns.resp.name","value":"www.example.com","offset":116,"length":2},
        {"name":"Type","show":"Type: NS (2) (authoritative Name Server)","field":"dns.resp.type","value":"2","offset":118,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.resp.class","value":"0x0001","offset":120,"length":2},
        {"name":"Time to live","show":"Time to live: 3600 (1 hour)","field":"dns.resp.ttl","value":"3600","offset":122,"length":4},
        {"name":"Data length","show":"Data length: 17","field":"dns.resp.len","value":"17","offset":126,"length":2},
        {"name":"Name Server","show":"Name Server: ns1.example.com","field":"dns.ns","value":"ns1.example.com","offset":128,"length":17}
      ]}
    ]},
    {"name":"Additional records","offset":145,"length":16,"children":[
      {"name":"www.example.com: type A, class IN","offset":145,"length":16,"children":[
        {"name":"Name","show":"Name: www.example.com","field":"dns.resp.name","value":"www.example.com","offset":145,"length":2},
        {"name":"Type","show":"Type: A (1) (Host Address)","field":"dns.resp.type","value":"1","offset":147,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.resp.class","value":"0x0001","offset":149,"length":2},
        {"name":"Time to live","show":"Time to live: 3600 (1 hour)","field":"dns.resp.ttl","value":"3600","offset":151,"length":4},
        {"name":"Data length","show":"Data length: 4","field":"dns.resp.len","value":"4","offset":155,"length":2},
        {"name":"Address","show":"Address: 192.0.2.53","field":"dns.a","value":"192.0.2.53","offset":157,"length":4}
      ]}
    ]}
  ]},
  "Response with no such name": {"name":"Domain Name System","abbr":"dns","show":"Standard query response 0x1a2c No such name A www.example.com","offset":42,"length":33,"children":[
    {"name":"Transaction ID","show":"Transaction ID: 0x1a2c","field":"dns.id","value":"0x1a2c","offset":42,"length":2},
    {"name":"Flags","show":"Flags: 0x8183 Standard query response, No such name","field":"dns.flags","value":"0x8183","offset":44,"length":2,"children":[
      {"name":"Response","show":"Response: Message is a response","field":"dns.flags.response","value":"1","offset":44,"length":2},
      {"name":"Opcode","show":"Opcode: Standard query (0)","field":"dns.flags.opcode","value":"0","offset":44,"length":2},
      {"name":"Authoritative","show":"Authoritative: Server is not an authority for domain","field":"dns.flags.authoritative","value":"0","offset":44,"length":2},
      {"name":"Truncated","show":"Truncated: Message is not truncated","field":"dns.flags.truncated","value":"0","offset":44,"length":2},
      {"name":"Recursion desired","show":"Recursion desired: Do query recursively","field":"dns.flags.recdesired","value":"1","offset":44,"length":2},
      {"name":"Recursion available","show":"Recursion available: Server can do recursive queries","field":"dns.flags.recavail","value":"1","offset":44,"length":2},
      {"name":"Z","show":"Z: reserved (0)","field":"dns.flags.z","value":"0","offset":44,"length":2},
      {"name":"Answer authenticated","show":"Answer authenticated: Answer/authority portion was not authenticated by the server","field":"dns.flags.authenticated","value":"0","offset":44,"length":2},
      {"name":"Non-authenticated data","show":"Non-authenticated data: Unacceptable","field":"dns.flags.checkdisable","value":"0","offset":44,"length":2},
      {"name":"Reply code","show":"Reply code: No such name (3)","field":"dns.flags.rcode","value":"3","offset":44,"length":2}
    ]},
    {"name":"Questions","show":"Questions: 1","field":"dns.count.queries","value":"1","offset":46,"length":2},
    {"name":"Answer RRs","show":"Answer RRs: 0","field":"dns.count.answers","value":"0","offset":48,"length":2},
    {"name":"Authority RRs","show":"Authority RRs: 0","field":"dns.count.auth_rr","value":"0","offset":50,"length":2},
    {"name":"Additional RRs","show":"Additional RRs: 0","field":"dns.count.add_rr","value":"0","offset":52,"length":2},
    {"name":"Queries","offset":54,"length":21,"children":[
      {"name":"www.example.com: type A, class IN","offset":54,"length":21,"children":[
        {"name":"Name","show":"Name: www.example.com","field":"dns.qry.name","value":"www.example.com","offset":54,"length":17},
        {"name":"Type","show":"Type: A (1) (Host Address)","field":"dns.qry.type","value":"1","offset":71,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.qry.class","value":"0x0001","offset":73,"length":2}
      ]}
    ]}
  ]},
  "Response with MX, TXT and SRV records": {"name":"Domain Name System","abbr":"dns","show":"Standard query response 0x0003 A www.example.com MX 10 mail.example.com TXT SRV svc.example.com","offset":42,"length":162,"children":[
    {"name":"Transaction ID","show":"Transaction ID: 0x0003","field":"dns.id","value":"0x0003","offset":42,"length":2},
    {"name":"Flags","show":"Flags: 0x8180 Standard query response, No error","field":"dns.flags","value":"0x8180","offset":44,"length":2,"children":[
      {"name":"Response","show":"Response: Message is a response","field":"dns.flags.response","value":"1","offset":44,"length":2},
      {"name":"Opcode","show":"Opcode: Standard query (0)","field":"dns.flags.opcode","value":"0","offset":44,"length":2},
      {"name":"Authoritative","show":"Authoritative: Server is not an authority for domain","field":"dns.flags.authoritative","value":"0","offset":44,"length":2},
      {"name":"Truncated","show":"Truncated: Message is not truncated","field":"dns.flags.truncated","value":"0","offset":44,"length":2},
      {"name":"Recursion desired","show":"Recursion desired: Do query recursively","field":"dns.flags.recdesired","value":"1","offset":44,"length":2},
      {"name":"Recursion available","show":"Recursion available: Server can do recursive queries","field":"dns.flags.recavail","value":"1","offset":44,"length":2},
      {"name":"Z","show":"Z: reserved (0)","field":"dns.flags.z","value":"0","offset":44,"length":2},
      {"name":"Answer authenticated","show":"Answer authenticated: Answer/authority portion was not authenticated by the server","field":"dns.flags.authenticated","value":"0","offset":44,"length":2},
      {"name":"Non-authenticated data","show":"Non-authenticated data: Unacceptable","field":"dns.flags.checkdisable","value":"0","offset":44,"length":2},
      {"name":"Reply code","show":"Reply code: No error (0)","field":"dns.flags.rcode","value":"0","offset":44,"length":2}
    ]},
    {"name":"Questions","show":"Questions: 1","field":"dns.count.queries","value":"1","offset":46,"length":2},
    {"name":"Answer RRs","show":"Answer RRs: 3","field":"dns.count.answers","value":"3","offset":48,"length":2},
    {"name":"Authority RRs","show":"Authority RRs: 0","field":"dns.count.auth_rr","value":"0","offset":50,"length":2},
    {"name":"Additional RRs","show":"Additional RRs: 0","field":"dns.count.add_rr","value":"0","offset":52,"length":2},
    {"name":"Queries","offset":54,"length":21,"children":[
      {"name":"www.example.com: type A, class IN","offset":54,"length":21,"children":[
        {"name":"Name","show":"Name: www.example.com","field":"dns.qry.name","value":"www.example.com","offset":54,"length":17},
        {"name":"Type","show":"Type: A (1) (Host Address)","field":"dns.qry.type","value":"1","offset":71,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.qry.class","value":"0x0001","offset":73,"length":2}
      ]}
    ]},
    {"name":"Answers","offset":75,"length":129,"children":[
      {"name":"example.com: type MX, class IN","offset":75,"length":43,"children":[
        {"name":"Name","show":"Name: example.com","field":"dns.resp.name","value":"example.com","offset":75,"length":13},
        {"name":"Type","show":"Type: MX (15) (Mail eXchange)","field":"dns.resp.type","value":"15","offset":88,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.resp.class","value":"0x0001","offset":90,"length":2},
        {"name":"Time to live","show":"Time to live: 600 (10 minutes)","field":"dns.resp.ttl","value":"600","offset":92,"length":4},
        {"name":"Data length","show":"Data length: 20","field":"dns.resp.len","value":"20","offset":96,"length":2},
        {"name":"Preference","show":"Preference: 10","field":"dns.mx.preference","value":"10","offset":98,"length":2},
        {"name":"Mail Exchange","show":"Mail Exchange: mail.example.com","field":"dns.mx.mail_exchange","value":"mail.example.com","offset":100,"length":18}
      ]},
      {"name":"example.com: type TXT, class IN","offset":118,"length":29,"children":[
        {"name":"Name","show":"Name: example.com","field":"dns.resp.name","value":"example.com","offset":118,"length":13},
        {"name":"Type","show":"Type: TXT (16) (Text strings)","field":"dns.resp.type","value":"16","offset":131,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.resp.class","value":"0x0001","offset":133,"length":2},
        {"name":"Time to live","show":"Time to live: 60 (1 minute)","field":"dns.resp.ttl","value":"60","offset":135,"length":4},
        {"name":"Data length","show":"Data length: 6","field":"dns.resp.len","value":"6","offset":139,"length":2},
        {"name":"TXT Length","show":"TXT Length: 5","field":"dns.txt.length","value":"5","offset":141,"length":1},
        {"name":"TXT","show":"TXT: hello","field":"dns.txt","value":"hello","offset":142,"length":5}
      ]},
      {"name":"_http._tcp.example.com: type SRV, class IN","offset":147,"length":57,"children":[
        {"name":"Name","show":"Name: _http._tcp.example.com","field":"dns.resp.name","value":"_http._tcp.example.com","offset":147,"length":24},
        {"name":"Type","show":"Type: SRV (33) (Server Selection)","field":"dns.resp.type","value":"33","offset":171,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.resp.class","value":"0x0001","offset":173,"length":2},
        {"name":"Time to live","show":"Time to live: 120 (2 minutes)","field":"dns.resp.ttl","value":"120","offset":175,"length":4},
        {"name":"Data length","show":"Data length: 23","field":"dns.resp.len","value":"23","offset":179,"length":2},
        {"name":"Priority","show":"Priority: 1","field":"dns.srv.priority","value":"1","offset":181,"length":2},
        {"name":"Weight","show":"Weight: 5","field":"dns.srv.weight","value":"5","offset":183,"length":2},
        {"name":"Port","show":"Port: 8080","field":"dns.srv.port","value":"8080","offset":185,"length":2},
        {"name":"Target","show":"Target: svc.example.com","field":"dns.srv.target","value":"svc.example.com","offset":187,"length":17}
      ]}
    ]}
  ]},
  "Response with an SOA record": {"name":"Domain Name System","abbr":"dns","show":"Standard query response 0x0004 A www.example.com SOA","offset":42,"length":117,"children":[
    {"name":"Transaction ID","show":"Transaction ID: 0x0004","field":"dns.id","value":"0x0004","offset":42,"length":2},
    {"name":"Flags","show":"Flags: 0x8580 Standard query response, No error","field":"dns.flags","value":"0x8580","offset":44,"length":2,"children":[
      {"name":"Response","show":"Response: Message is a response","field":"dns.flags.response","value":"1","offset":44,"length":2},
      {"name":"Opcode","show":"Opcode: Standard query (0)","field":"dns.flags.opcode","value":"0","offset":44,"length":2},
      {"name":"Authoritative","show":"Authoritative: Server is an authority for domain","field":"dns.flags.authoritative","value":"1","offset":44,"length":2},
      {"name":"Truncated","show":"Truncated: Message is not truncated","field":"dns.flags.truncated","value":"0","offset":44,"length":2},
      {"name":"Recursion desired","show":"Recursion desired: Do query recursively","field":"dns.flags.recdesired","value":"1","offset":44,"length":2},
      {"name":"Recursion available","show":"Recursion available: Server can do recursive queries","field":"dns.flags.recavail","value":"1","offset":44,"length":2},
      {"name":"Z","show":"Z: reserved (0)","field":"dns.flags.z","value":"0","offset":44,"length":2},
      {"name":"Answer authenticated","show":"Answer authenticated: Answer/authority portion was not authenticated by the server","field":"dns.flags.authenticated","value":"0","offset":44,"length":2},
      {"name":"Non-authenticated data","show":"Non-authenticated data: Unacceptable","field":"dns.flags.checkdisable","value":"0","offset":44,"length":2},
      {"name":"Reply code","show":"Reply code: No error (0)","field":"dns.flags.rcode","value":"0","offset":44,"length":2}
    ]},
    {"name":"Questions","show":"Questions: 1","field":"dns.count.queries","value":"1","offset":46,"length":2},
    {"name":"Answer RRs","show":"Answer RRs: 1","field":"dns.count.answers","value":"1","offset":48,"length":2},
    {"name":"Authority RRs","show":"Authority RRs: 0","field":"dns.count.auth_rr","value":"0","offset":50,"length":2},
    {"name":"Additional RRs","show":"Additional RRs: 0","field":"dns.count.add_rr","value":"0","offset":52,"length":2},
    {"name":"Queries","offset":54,"length":21,"children":[
      {"name":"www.example.com: type A, class IN","offset":54,"length":21,"children":[
        {"name":"Name","show":"Name: www.example.com","field":"dns.qry.name","value":"www.example.com","offset":54,"length":17},
        {"name":"Type","show":"Type: A (1) (Host Address)","field":"dns.qry.type","value":"1","offset":71,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.qry.class","value":"0x0001","offset":73,"length":2}
      ]}
    ]},
    {"name":"Answers","offset":75,"length":84,"children":[
      {"name":"example.com: type SOA, class IN","offset":75,"length":84,"children":[
        {"name":"Name","show":"Name: example.com","field":"dns.resp.name","value":"example.com","offset":75,"length":13},
        {"name":"Type","show":"Type: SOA (6) (Start Of a zone of Authority)","field":"dns.resp.type","value":"6","offset":88,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.resp.class","value":"0x0001","offset":90,"length":2},
        {"name":"Time to live","show":"Time to live: 1800 (30 minutes)","field":"dns.resp.ttl","value":"1800","offset":92,"length":4},
        {"name":"Data length","show":"Data length: 61","field":"dns.resp.len","value":"61","offset":96,"length":2},
        {"name":"Primary name server","show":"Primary name server: ns1.example.com","field":"dns.soa.mname","value":"ns1.example.com","offset":98,"length":17},
        {"name":"Responsible authority's mailbox","show":"Responsible authority's mailbox: hostmaster.example.com","field":"dns.soa.rname","value":"hostmaster.example.com","offset":115,"length":24},
        {"name":"Serial Number","show":"Serial Number: 2024121501","field":"dns.soa.serial_number","value":"2024121501","offset":139,"length":4},
        {"name":"Refresh Interval","show":"Refresh Interval: 7200","field":"dns.soa.refresh_interval","value":"7200","offset":143,"length":4},
        {"name":"Retry Interval","show":"Retry Interval: 3600","field":"dns.soa.retry_interval","value":"3600","offset":147,"length":4},
        {"name":"Expire limit","show":"Expire limit: 1209600","field":"dns.soa.expire_limit","value":"1209600","offset":151,"length":4},
        {"name":"Minimum TTL","show":"Minimum TTL: 300","field":"dns.soa.minimum_ttl","value":"300","offset":155,"length":4}
      ]}
    ]}
  ]},
  "Response with an AAAA record and a record of an unknown type and class": {"name":"Domain Name System","abbr":"dns","show":"Standard query response 0x0005 A www.example.com AAAA 2001:db8::1 Unknown (3000)","offset":42,"length":98,"children":[
    {"name":"Transaction ID","show":"Transaction ID: 0x0005","field":"dns.id","value":"0x0005","offset":42,"length":2},
    {"name":"Flags","show":"Flags: 0x8180 Standard query response, No error","field":"dns.flags","value":"0x8180","offset":44,"length":2,"children":[
      {"name":"Response","show":"Response: Message is a response","field":"dns.flags.response","value":"1","offset":44,"length":2},
      {"name":"Opcode","show":"Opcode: Standard query (0)","field":"dns.flags.opcode","value":"0","offset":44,"length":2},
      {"name":"Authoritative","show":"Authoritative: Server is not an authority for domain","field":"dns.flags.authoritative","value":"0","offset":44,"length":2},
      {"name":"Truncated","show":"Truncated: Message is not truncated","field":"dns.flags.truncated","value":"0","offset":44,"length":2},
      {"name":"Recursion desired","show":"Recursion desired: Do query recursively","field":"dns.flags.recdesired","value":"1","offset":44,"length":2},
      {"name":"Recursion available","show":"Recursion available: Server can do recursive queries","field":"dns.flags.recavail","value":"1","offset":44,"length":2},
      {"name":"Z","show":"Z: reserved (0)","field":"dns.flags.z","value":"0","offset":44,"length":2},
      {"name":"Answer authenticated","show":"Answer authenticated: Answer/authority portion was not authenticated by the server","field":"dns.flags.authenticated","value":"0","offset":44,"length":2},
      {"name":"Non-authenticated data","show":"Non-authenticated data: Unacceptable","field":"dns.flags.checkdisable","value":"0","offset":44,"length":2},
      {"name":"Reply code","show":"Reply code: No error (0)","field":"dns.flags.rcode","value":"0","offset":44,"length":2}
    ]},
    {"name":"Questions","show":"Questions: 1","field":"dns.count.queries","value":"1","offset":46,"length":2},
    {"name":"Answer RRs","show":"Answer RRs: 2","field":"dns.count.answers","value":"2","offset":48,"length":2},
    {"name":"Authority RRs","show":"Authority RRs: 0","field":"dns.count.auth_rr","value":"0","offset":50,"length":2},
    {"name":"Additional RRs","show":"Additional RRs: 0","field":"dns.count.add_rr","value":"0","offset":52,"length":2},
    {"name":"Queries","offset":54,"length":21,"children":[
      {"name":"www.example.com: type A, class IN","offset":54,"length":21,"children":[
        {"name":"Name","show":"Name: www.example.com","field":"dns.qry.name","value":"www.example.com","offset":54,"length":17},
        {"name":"Type","show":"Type: A (1) (Host Address)","field":"dns.qry.type","value":"1","offset":71,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.qry.class","value":"0x0001","offset":73,"length":2}
      ]}
    ]},
    {"name":"Answers","offset":75,"length":65,"children":[
      {"name":"example.com: type AAAA, class IN","offset":75,"length":39,"children":[
        {"name":"Name","show":"Name: example.com","field":"dns.resp.name","value":"example.com","offset":75,"length":13},
        {"name":"Type","show":"Type: AAAA (28) (IP6 Address)","field":"dns.resp.type","value":"28","offset":88,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.resp.class","value":"0x0001","offset":90,"length":2},
        {"name":"Time to live","show":"Time to live: 300 (5 minutes)","field":"dns.resp.ttl","value":"300","offset":92,"length":4},
        {"name":"Data length","show":"Data length: 16","field":"dns.resp.len","value":"16","offset":96,"length":2},
        {"name":"AAAA Address","show":"AAAA Address: 2001:db8::1","field":"dns.aaaa","value":"2001:db8::1","offset":98,"length":16}
      ]},
      {"name":"example.com: type Unknown (3000), class CH","offset":114,"length":26,"children":[
        {"name":"Name","show":"Name: example.com","field":"dns.resp.name","value":"example.com","offset":114,"length":13},
        {"name":"Type","show":"Type: Unknown (3000)","field":"dns.resp.type","value":"3000","offset":127,"length":2},
        {"name":"Class","show":"Class: CH (0x0003)","field":"dns.resp.class","value":"0x0003","offset":129,"length":2},
        {"name":"Time to live","show":"Time to live: 300 (5 minutes)","field":"dns.resp.ttl","value":"300","offset":131,"length":4},
        {"name":"Data length","show":"Data length: 3","field":"dns.resp.len","value":"3","offset":135,"length":2},
        {"name":"Data","show":"Data: 01:02:03","field":"dns.data","value":"01:02:03","offset":137,"length":3}
      ]}
    ]}
  ]},
  "Response with an OPT record": {"name":"Domain Name System","abbr":"dns","show":"Standard query response 0x0006 A www.example.com OPT","offset":42,"length":44,"children":[
    {"name":"Transaction ID","show":"Transaction ID: 0x0006","field":"dns.id","value":"0x0006","offset":42,"length":2},
    {"name":"Flags","show":"Flags: 0x8180 Standard query response, No error","field":"dns.flags","value":"0x8180","offset":44,"length":2,"children":[
      {"name":"Response","show":"Response: Message is a response","field":"dns.flags.response","value":"1","offset":44,"length":2},
      {"name":"Opcode","show":"Opcode: Standard query (0)","field":"dns.flags.opcode","value":"0","offset":44,"length":2},
      {"name":"Authoritative","show":"Authoritative: Server is not an authority for domain","field":"dns.flags.authoritative","value":"0","offset":44,"length":2},
      {"name":"Truncated","show":"Truncated: Message is not truncated","field":"dns.flags.truncated","value":"0","offset":44,"length":2},
      {"name":"Recursion desired","show":"Recursion desired: Do query recursively","field":"dns.flags.recdesired","value":"1","offset":44,"length":2},
      {"name":"Recursion available","show":"Recursion available: Server can do recursive queries","field":"dns.flags.recavail","value":"1","offset":44,"length":2},
      {"name":"Z","show":"Z: reserved (0)","field":"dns.flags.z","value":"0","offset":44,"length":2},
      {"name":"Answer authenticated","show":"Answer authenticated: Answer/authority portion was not authenticated by the server","field":"dns.flags.authenticated","value":"0","offset":44,"length":2},
      {"name":"Non-authenticated data","show":"Non-authenticated data: Unacceptable","field":"dns.flags.checkdisable","value":"0","offset":44,"length":2},
      {"name":"Reply code","show":"Reply code: No error (0)","field":"dns.flags.rcode","value":"0","offset":44,"length":2}
    ]},
    {"name":"Questions","show":"Questions: 1","field":"dns.count.queries","value":"1","offset":46,"length":2},
    {"name":"Answer RRs","show":"Answer RRs: 0","field":"dns.count.answers","value":"0","offset":48,"length":2},
    {"name":"Authority RRs","show":"Authority RRs: 0","field":"dns.count.auth_rr","value":"0","offset":50,"length":2},
    {"name":"Additional RRs","show":"Additional RRs: 1","field":"dns.count.add_rr","value":"1","offset":52,"length":2},
    {"name":"Queries","offset":54,"length":21,"children":[
      {"name":"www.example.com: type A, class IN","offset":54,"length":21,"children":[
        {"name":"Name","show":"Name: www.example.com","field":"dns.qry.name","value":"www.example.com","offset":54,"length":17},
        {"name":"Type","show":"Type: A (1) (Host Address)","field":"dns.qry.type","value":"1","offset":71,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.qry.class","value":"0x0001","offset":73,"length":2}
      ]}
    ]},
    {"name":"Additional records","offset":75,"length":11,"children":[
      {"name":"<Root>: type OPT","offset":75,"length":11,"children":[
        {"name":"Name","show":"Name: <Root>","field":"dns.resp.name","value":"<Root>","offset":75,"length":1},
        {"name":"Type","show":"Type: OPT (41)","field":"dns.resp.type","value":"41","offset":76,"length":2},
        {"name":"UDP payload size","show":"UDP payload size: 0x1000","field":"dns.rr.udp_payload_size","value":"0x1000","offset":78,"length":2},
        {"name":"EDNS0 version","show":"EDNS0 version: 0","field":"dns.resp.edns0_version","value":"0","offset":80,"length":1},
        {"name":"Z","show":"Z: 0x8000","field":"dns.resp.z","value":"0x8000","offset":81,"length":2,"children":[
          {"name":"DO bit","show":"DO bit: Set","field":"dns.resp.z.do","value":"1","offset":81,"length":2}
        ]},
        {"name":"Data length","show":"Data length: 0","field":"dns.resp.len","value":"0","offset":84,"length":2}
      ]}
    ]}
  ]},
  "Response with extraneous data": {"name":"Domain Name System","abbr":"dns","show":"Standard query response 0x0007 A www.example.com","offset":42,"length":39,"children":[
    {"name":"Transaction ID","show":"Transaction ID: 0x0007","field":"dns.id","value":"0x0007","offset":42,"length":2},
    {"name":"Flags","show":"Flags: 0x8180 Standard query response, No error","field":"dns.flags","value":"0x8180","offset":44,"length":2,"children":[
      {"name":"Response","show":"Response: Message is a response","field":"dns.flags.response","value":"1","offset":44,"length":2},
      {"name":"Opcode","show":"Opcode: Standard query (0)","field":"dns.flags.opcode","value":"0","offset":44,"length":2},
      {"name":"Authoritative","show":"Authoritative: Server is not an authority for domain","field":"dns.flags.authoritative","value":"0","offset":44,"length":2},
      {"name":"Truncated","show":"Truncated: Message is not truncated","field":"dns.flags.truncated","value":"0","offset":44,"length":2},
      {"name":"Recursion desired","show":"Recursion desired: Do query recursively","field":"dns.flags.recdesired","value":"1","offset":44,"length":2},
      {"name":"Recursion available","show":"Recursion available: Server can do recursive queries","field":"dns.flags.recavail","value":"1","offset":44,"length":2},
      {"name":"Z","show":"Z: reserved (0)","field":"dns.flags.z","value":"0","offset":44,"length":2},
      {"name":"Answer authenticated","show":"Answer authenticated: Answer/authority portion was not authenticated by the server","field":"dns.flags.authenticated","value":"0","offset":44,"length":2},
      {"name":"Non-authenticated data","show":"Non-authenticated data: Unacceptable","field":"dns.flags.checkdisable","value":"0","offset":44,"length":2},
      {"name":"Reply code","show":"Reply code: No error (0)","field":"dns.flags.rcode","value":"0","offset":44,"length":2}
    ]},
    {"name":"Questions","show":"Questions: 1","field":"dns.count.queries","value":"1","offset":46,"length":2},
    {"name":"Answer RRs","show":"Answer RRs: 0","field":"dns.count.answers","value":"0","offset":48,"length":2},
    {"name":"Authority RRs","show":"Authority RRs: 0","field":"dns.count.auth_rr","value":"0","offset":50,"length":2},
    {"name":"Additional RRs","show":"Additional RRs: 0","field":"dns.count.add_rr","value":"0","offset":52,"length":2},
    {"name":"Queries","offset":54,"length":21,"children":[
      {"name":"www.example.com: type A, class IN","offset":54,"length":21,"children":[
        {"name":"Name","show":"Name: www.example.com","field":"dns.qry.name","value":"www.example.com","offset":54,"length":17},
        {"name":"Type","show":"Type: A (1) (Host Address)","field":"dns.qry.type","value":"1","offset":71,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.qry.class","value":"0x0001","offset":73,"length":2}
      ]}
    ]},
    {"name":"Extraneous Data (6 bytes)","offset":75,"length":6,"children":[
      {"name":"Extraneous Data Bytes","show":"Extraneous Data Bytes: 01:02:03:04:05:06","field":"dns.extraneous.data","value":"01:02:03:04:05:06","offset":75,"length":6}
    ]}
  ]},
  "Dynamic update": {"name":"Domain Name System","abbr":"dns","show":"Dynamic update 0x0008 SOA example.com A 192.0.2.7","offset":42,"length":60,"children":[
    {"name":"Transaction ID","show":"Transaction ID: 0x0008","field":"dns.id","value":"0x0008","offset":42,"length":2},
    {"name":"Flags","show":"Flags: 0x2800 Dynamic update","field":"dns.flags","value":"0x2800","offset":44,"length":2,"children":[
      {"name":"Response","show":"Response: Message is a query","field":"dns.flags.response","value":"0","offset":44,"length":2},
      {"name":"Opcode","show":"Opcode: Dynamic update (5)","field":"dns.flags.opcode","value":"5","offset":44,"length":2},
      {"name":"Truncated","show":"Truncated: Message is not truncated","field":"dns.flags.truncated","value":"0","offset":44,"length":2},
      {"name":"Recursion desired","show":"Recursion desired: Don't do query recursively","field":"dns.flags.recdesired","value":"0","offset":44,"length":2},
      {"name":"Z","show":"Z: reserved (0)","field":"dns.flags.z","value":"0","offset":44,"length":2},
      {"name":"Non-authenticated data","show":"Non-authenticated data: Unacceptable","field":"dns.flags.checkdisable","value":"0","offset":44,"length":2}
    ]},
    {"name":"Zones","show":"Zones: 1","field":"dns.count.zones","value":"1","offset":46,"length":2},
    {"name":"Prerequisites","show":"Prerequisites: 0","field":"dns.count.prerequisites","value":"0","offset":48,"length":2},
    {"name":"Updates","show":"Updates: 1","field":"dns.count.updates","value":"1","offset":50,"length":2},
    {"name":"Additional RRs","show":"Additional RRs: 0","field":"dns.count.add_rr","value":"0","offset":52,"length":2},
    {"name":"Zone","offset":54,"length":17,"children":[
      {"name":"example.com: type SOA, class IN","offset":54,"length":17,"children":[
        {"name":"Name","show":"Name: example.com","field":"dns.qry.name","value":"example.com","offset":54,"length":13},
        {"name":"Type","show":"Type: SOA (6) (Start Of a zone of Authority)","field":"dns.qry.type","value":"6","offset":67,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.qry.class","value":"0x0001","offset":69,"length":2}
      ]}
    ]},
    {"name":"Updates","offset":71,"length":31,"children":[
      {"name":"www.example.com: type A, class IN","offset":71,"length":31,"children":[
        {"name":"Name","show":"Name: www.example.com","field":"dns.resp.name","value":"www.example.com","offset":71,"length":17},
        {"name":"Type","show":"Type: A (1) (Host Address)","field":"dns.resp.type","value":"1","offset":88,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.resp.class","value":"0x0001","offset":90,"length":2},
        {"name":"Time to live","show":"Time to live: 300 (5 minutes)","field":"dns.resp.ttl","value":"300","offset":92,"length":4},
        {"name":"Data length","show":"Data length: 4","field":"dns.resp.len","value":"4","offset":96,"length":2},
        {"name":"Address","show":"Address: 192.0.2.7","field":"dns.a","value":"192.0.2.7","offset":98,"length":4}
      ]}
    ]}
  ]},
  "Message over TCP": {"name":"Domain Name System","abbr":"dns","show":"Standard query 0x1a2b A www.example.com","offset":54,"length":35,"children":[
    {"name":"Message Length","show":"Message Length: 33","field":"dns.length","value":"33","offset":54,"length":2},
    {"name":"Transaction ID","show":"Transaction ID: 0x1a2b","field":"dns.id","value":"0x1a2b","offset":56,"length":2},
    {"name":"Flags","show":"Flags: 0x0100 Standard query","field":"dns.flags","value":"0x0100","offset":58,"length":2,"children":[
      {"name":"Response","show":"Response: Message is a query","field":"dns.flags.response","value":"0","offset":58,"length":2},
      {"name":"Opcode","show":"Opcode: Standard query (0)","field":"dns.flags.opcode","value":"0","offset":58,"length":2},
      {"name":"Truncated","show":"Truncated: Message is not truncated","field":"dns.flags.truncated","value":"0","offset":58,"length":2},
      {"name":"Recursion desired","show":"Recursion desired: Do query recursively","field":"dns.flags.recdesired","value":"1","offset":58,"length":2},
      {"name":"Z","show":"Z: reserved (0)","field":"dns.flags.z","value":"0","offset":58,"length":2},
      {"name":"Non-authenticated data","show":"Non-authenticated data: Unacceptable","field":"dns.flags.checkdisable","value":"0","offset":58,"length":2}
    ]},
    {"name":"Questions","show":"Questions: 1","field":"dns.count.queries","value":"1","offset":60,"length":2},
    {"name":"Answer RRs","show":"Answer RRs: 0","field":"dns.count.answers","value":"0","offset":62,"length":2},
    {"name":"Authority RRs","show":"Authority RRs: 0","field":"dns.count.auth_rr","value":"0","offset":64,"length":2},
    {"name":"Additional RRs","show":"Additional RRs: 0","field":"dns.count.add_rr","value":"0","offset":66,"length":2},
    {"name":"Queries","offset":68,"length":21,"children":[
      {"name":"www.example.com: type A, class IN","offset":68,"length":21,"children":[
        {"name":"Name","show":"Name: www.example.com","field":"dns.qry.name","value":"www.example.com","offset":68,"length":17},
        {"name":"Type","show":"Type: A (1) (Host Address)","field":"dns.qry.type","value":"1","offset":85,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.qry.class","value":"0x0001","offset":87,"length":2}
      ]}
    ]}
  ]},
  "mDNS query with a QU question and a QM question": {"name":"Multicast Domain Name System","abbr":"mdns","show":"Standard query 0x0000 PTR _services._dns-sd._udp.local, \"QU\" question, A printer.local, \"QM\" question","offset":42,"length":65,"children":[
    {"name":"Transaction ID","show":"Transaction ID: 0x0000","field":"dns.id","value":"0x0000","offset":42,"length":2},
    {"name":"Flags","show":"Flags: 0x0000 Standard query","field":"dns.flags","value":"0x0000","offset":44,"length":2,"children":[
      {"name":"Response","show":"Response: Message is a query","field":"dns.flags.response","value":"0","offset":44,"length":2},
      {"name":"Opcode","show":"Opcode: Standard query (0)","field":"dns.flags.opcode","value":"0","offset":44,"length":2},
      {"name":"Truncated","show":"Truncated: Message is not truncated","field":"dns.flags.truncated","value":"0","offset":44,"length":2},
      {"name":"Recursion desired","show":"Recursion desired: Don't do query recursively","field":"dns.flags.recdesired","value":"0","offset":44,"length":2},
      {"name":"Z","show":"Z: reserved (0)","field":"dns.flags.z","value":"0","offset":44,"length":2},
      {"name":"Non-authenticated data","show":"Non-authenticated data: Unacceptable","field":"dns.flags.checkdisable","value":"0","offset":44,"length":2}
    ]},
    {"name":"Questions","show":"Questions: 2","field":"dns.count.queries","value":"2","offset":46,"length":2},
    {"name":"Answer RRs","show":"Answer RRs: 0","field":"dns.count.answers","value":"0","offset":48,"length":2},
    {"name":"Authority RRs","show":"Authority RRs: 0","field":"dns.count.auth_rr","value":"0","offset":50,"length":2},
    {"name":"Additional RRs","show":"Additional RRs: 0","field":"dns.count.add_rr","value":"0","offset":52,"length":2},
    {"name":"Queries","offset":54,"length":53,"children":[
      {"name":"_services._dns-sd._udp.local: type PTR, class IN, \"QU\" question","offset":54,"length":34,"children":[
        {"name":"Name","show":"Name: _services._dns-sd._udp.local","field":"dns.qry.name","value":"_services._dns-sd._udp.local","offset":54,"length":30},
        {"name":"Type","show":"Type: PTR (12) (domain name PoinTeR)","field":"dns.qry.type","value":"12","offset":84,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.qry.class","value":"0x0001","offset":86,"length":2},
        {"name":"\"QU\" question","show":"\"QU\" question: True","field":"dns.qry.qu","value":"1","offset":86,"length":2}
      ]},
      {"name":"printer.local: type A, class IN, \"QM\" question","offset":88,"length":19,"children":[
        {"name":"Name","show":"Name: printer.local","field":"dns.qry.name","value":"printer.local","offset":88,"length":15},
        {"name":"Type","show":"Type: A (1) (Host Address)","field":"dns.qry.type","value":"1","offset":103,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.qry.class","value":"0x0001","offset":105,"length":2},
        {"name":"\"QU\" question","show":"\"QU\" question: False","field":"dns.qry.qu","value":"0","offset":105,"length":2}
      ]}
    ]}
  ]},
  "mDNS response with cache flush": {"name":"Multicast Domain Name System","abbr":"mdns","show":"Standard query response 0x0000 A, cache flush 192.168.1.20","offset":42,"length":41,"children":[
    {"name":"Transaction ID","show":"Transaction ID: 0x0000","field":"dns.id","value":"0x0000","offset":42,"length":2},
    {"name":"Flags","show":"Flags: 0x8400 Standard query response, No error","field":"dns.flags","value":"0x8400","offset":44,"length":2,"children":[
      {"name":"Response","show":"Response: Message is a response","field":"dns.flags.response","value":"1","offset":44,"length":2},
      {"name":"Opcode","show":"Opcode: Standard query (0)","field":"dns.flags.opcode","value":"0","offset":44,"length":2},
      {"name":"Authoritative","show":"Authoritative: Server is an authority for domain","field":"dns.flags.authoritative","value":"1","offset":44,"length":2},
      {"name":"Truncated","show":"Truncated: Message is not truncated","field":"dns.flags.truncated","value":"0","offset":44,"length":2},
      {"name":"Recursion desired","show":"Recursion desired: Don't do query recursively","field":"dns.flags.recdesired","value":"0","offset":44,"length":2},
      {"name":"Recursion available","show":"Recursion available: Server can't do recursive queries","field":"dns.flags.recavail","value":"0","offset":44,"length":2},
      {"name":"Z","show":"Z: reserved (0)","field":"dns.flags.z","value":"0","offset":44,"length":2},
      {"name":"Answer authenticated","show":"Answer authenticated: Answer/authority portion was not authenticated by the server","field":"dns.flags.authenticated","value":"0","offset":44,"length":2},
      {"name":"Non-authenticated data","show":"Non-authenticated data: Unacceptable","field":"dns.flags.checkdisable","value":"0","offset":44,"length":2},
      {"name":"Reply code","show":"Reply code: No error (0)","field":"dns.flags.rcode","value":"0","offset":44,"length":2}
    ]},
    {"name":"Questions","show":"Questions: 0","field":"dns.count.queries","value":"0","offset":46,"length":2},
    {"name":"Answer RRs","show":"Answer RRs: 1","field":"dns.count.answers","value":"1","offset":48,"length":2},
    {"name":"Authority RRs","show":"Authority RRs: 0","field":"dns.count.auth_rr","value":"0","offset":50,"length":2},
    {"name":"Additional RRs","show":"Additional RRs: 0","field":"dns.count.add_rr","value":"0","offset":52,"length":2},
    {"name":"Answers","offset":54,"length":29,"children":[
      {"name":"printer.local: type A, class IN, cache flush","offset":54,"length":29,"children":[
        {"name":"Name","show":"Name: printer.local","field":"dns.resp.name","value":"printer.local","offset":54,"length":15},
        {"name":"Type","show":"Type: A (1) (Host Address)","field":"dns.resp.type","value":"1","offset":69,"length":2},
        {"name":"Class","show":"Class: IN (0x0001)","field":"dns.resp.class","value":"0x0001","offset":71,"length":2},
        {"name":"Cache flush","show":"Cache flush: True","field":"dns.resp.cache_flush","value":"1","offset":71,"length":2},
        {"name":"Time to live","show":"Time to live: 120 (2 minutes)","field":"dns.resp.ttl","value":"120","offset":73,"length":4},
        {"name":"Data length","show":"Data length: 4","field":"dns.resp.len","value":"4","offset":77,"length":2},
        {"name":"Address","show":"Address: 192.168.1.20","field":"dns.a","value":"192.168.1.20","offset":79,"length":4}
      ]}
    ]}
  ]}
}
```

`internal/prototree/dns_test.go`（完整文件）：

```go
package prototree

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

// dnsWireName encodes a name as length-prefixed labels; the empty name is the root.
func dnsWireName(name string) []byte {
	if name == "" {
		return []byte{0}
	}
	var out []byte
	for _, label := range strings.Split(name, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

func dnsWireQuestion(name string, typ, class uint16) []byte {
	out := dnsWireName(name)
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(out, typ), class)
}

func dnsWireRecord(name string, typ, class uint16, ttl uint32, rdata []byte) []byte {
	out := dnsWireName(name)
	out = binary.BigEndian.AppendUint16(out, typ)
	out = binary.BigEndian.AppendUint16(out, class)
	out = binary.BigEndian.AppendUint32(out, ttl)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
	return append(out, rdata...)
}

// dnsWireHeader encodes the twelve bytes every message starts with.
func dnsWireHeader(id, flags uint16, counts [4]int) []byte {
	out := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16([]byte{}, id), flags)
	for _, count := range counts {
		out = binary.BigEndian.AppendUint16(out, uint16(count))
	}
	return out
}

// dnsWireMessage joins a header with its four sections, each a list of the records it holds.
func dnsWireMessage(id, flags uint16, questions, answers, authority, additional [][]byte) []byte {
	out := dnsWireHeader(id, flags, [4]int{len(questions), len(answers), len(authority), len(additional)})
	for _, section := range [][][]byte{questions, answers, authority, additional} {
		for _, record := range section {
			out = append(out, record...)
		}
	}
	return out
}

func dnsJoin(records ...[]byte) []byte {
	var out []byte
	for _, r := range records {
		out = append(out, r...)
	}
	return out
}

func dnsOverUDP(sport, dport uint16, message []byte) []byte {
	return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(sport, dport), gopacket.Payload(message))
}

func TestDNS(t *testing.T) {
	question := dnsWireQuestion("www.example.com", 1, 1)
	questions := [][]byte{question}
	none := [][]byte(nil)
	// The answers point back at the question's name, which starts at byte 12 of the message.
	pointer := []byte{0xc0, 0x0c}
	withName := func(typ, class uint16, ttl uint32, rdata []byte) []byte {
		out := append([]byte{}, pointer...)
		out = binary.BigEndian.AppendUint16(out, typ)
		out = binary.BigEndian.AppendUint16(out, class)
		out = binary.BigEndian.AppendUint32(out, ttl)
		out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
		return append(out, rdata...)
	}
	message := dnsWireMessage(0x1a2b, 0x0100, questions, none, none, none)
	overTCP := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 53),
		gopacket.Payload(binary.BigEndian.AppendUint16([]byte{}, uint16(len(message)))), gopacket.Payload(message))
	checkGolden(t, "dns.json", []goldenCase{
		{"Query for an A record", dnsOverUDP(40000, 53, dnsWireMessage(0x1a2b, 0x0100, questions, none, none, none)), layers.LinkTypeEthernet, "dns", 0},
		{"Query with two questions", dnsOverUDP(40000, 53, dnsWireMessage(0x0001, 0x0120, [][]byte{question, dnsWireQuestion("example.com", 28, 1)}, none, none, none)), layers.LinkTypeEthernet, "dns", 0},
		{"Query with an opcode Wireshark does not know", dnsOverUDP(40000, 53, dnsWireMessage(0x0002, 0x4800, questions, none, none, none)), layers.LinkTypeEthernet, "dns", 0},
		{"Response with answers that use name compression", dnsOverUDP(40000, 53, dnsWireMessage(0x1a2b, 0x8180, questions,
			[][]byte{withName(5, 1, 300, dnsWireName("example.com")), withName(1, 1, 60, []byte{93, 184, 216, 34})},
			[][]byte{withName(2, 1, 3600, dnsWireName("ns1.example.com"))},
			[][]byte{withName(1, 1, 3600, []byte{192, 0, 2, 53})})), layers.LinkTypeEthernet, "dns", 0},
		{"Response with no such name", dnsOverUDP(40000, 53, dnsWireMessage(0x1a2c, 0x8183, questions, none, none, none)), layers.LinkTypeEthernet, "dns", 0},
		{"Response with MX, TXT and SRV records", dnsOverUDP(40000, 53, dnsWireMessage(0x0003, 0x8180, questions,
			[][]byte{dnsWireRecord("example.com", 15, 1, 600, append([]byte{0, 10}, dnsWireName("mail.example.com")...)),
				dnsWireRecord("example.com", 16, 1, 60, append([]byte{5}, "hello"...)),
				dnsWireRecord("_http._tcp.example.com", 33, 1, 120, append([]byte{0, 1, 0, 5, 0x1f, 0x90}, dnsWireName("svc.example.com")...))}, none, none)), layers.LinkTypeEthernet, "dns", 0},
		{"Response with an SOA record", dnsOverUDP(40000, 53, dnsWireMessage(0x0004, 0x8580, questions,
			[][]byte{dnsWireRecord("example.com", 6, 1, 1800, func() []byte {
				out := append(dnsWireName("ns1.example.com"), dnsWireName("hostmaster.example.com")...)
				for _, v := range []uint32{2024121501, 7200, 3600, 1209600, 300} {
					out = binary.BigEndian.AppendUint32(out, v)
				}
				return out
			}())}, none, none)), layers.LinkTypeEthernet, "dns", 0},
		{"Response with an AAAA record and a record of an unknown type and class", dnsOverUDP(40000, 53, dnsWireMessage(0x0005, 0x8180, questions,
			[][]byte{dnsWireRecord("example.com", 28, 1, 300, net.ParseIP("2001:db8::1").To16()),
				dnsWireRecord("example.com", 3000, 3, 300, []byte{1, 2, 3})}, none, none)), layers.LinkTypeEthernet, "dns", 0},
		{"Response with an OPT record", dnsOverUDP(40000, 53, dnsWireMessage(0x0006, 0x8180, questions, none, none,
			[][]byte{dnsWireRecord("", 41, 4096, 0x00008000, nil)})), layers.LinkTypeEthernet, "dns", 0},
		{"Response with extraneous data", dnsOverUDP(40000, 53, append(dnsWireMessage(0x0007, 0x8180, questions, none, none, none), 1, 2, 3, 4, 5, 6)), layers.LinkTypeEthernet, "dns", 0},
		{"Dynamic update", dnsOverUDP(40000, 53, dnsWireMessage(0x0008, 0x2800, [][]byte{dnsWireQuestion("example.com", 6, 1)}, none,
			[][]byte{dnsWireRecord("www.example.com", 1, 1, 300, []byte{192, 0, 2, 7})}, none)), layers.LinkTypeEthernet, "dns", 0},
		{"Message over TCP", overTCP, layers.LinkTypeEthernet, "dns", 0},
		{"mDNS query with a QU question and a QM question", dnsOverUDP(5353, 5353, dnsWireMessage(0x0000, 0x0000,
			[][]byte{dnsWireQuestion("_services._dns-sd._udp.local", 12, 0x8001), dnsWireQuestion("printer.local", 1, 1)}, none, none, none)), layers.LinkTypeEthernet, "mdns", 0},
		{"mDNS response with cache flush", dnsOverUDP(5353, 5353, dnsWireMessage(0x0000, 0x8400, none,
			[][]byte{dnsWireRecord("printer.local", 1, 0x8001, 120, []byte{192, 168, 1, 20})}, none, none)), layers.LinkTypeEthernet, "mdns", 0},
	})
}

// dnsDecodeOf runs the decoder on a message that is not part of a packet.
func dnsDecodeOf(message []byte) *model.Node {
	b := newBuilder(&model.Node{Name: "Domain Name System", Abbr: "dns"}, message, 0, message)
	decodeDNS(b)
	return b.finish()
}

func TestDNSStopsAtARecordWhoseDataIsMissing(t *testing.T) {
	record := dnsWireRecord("example.com", 1, 1, 60, []byte{1, 2, 3, 4})
	record[len(record)-5] = 5 // the data length now claims a byte the message does not hold
	root := dnsDecodeOf(dnsWireMessage(1, 0x8180, nil, [][]byte{record}, nil, nil))
	last := root.Children[len(root.Children)-1]
	if last.Name != "[Malformed]" || last.Show != "[Malformed: the record data is 5 bytes long, the message holds 4]" {
		t.Errorf("last child = %+v, want [Malformed] about the record data", last)
	}
}

func TestDNSStopsAtANameThatPointsAtItself(t *testing.T) {
	root := dnsDecodeOf(dnsWireMessage(1, 0x0100, [][]byte{{0xc0, 0x0c, 0, 1, 0, 1}}, nil, nil, nil))
	last := root.Children[len(root.Children)-1]
	if last.Name != "[Malformed]" || last.Show != "[Malformed: the name points at byte 12, which holds no name it can use]" {
		t.Errorf("last child = %+v, want [Malformed] about the name", last)
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/prototree/ -run 'TestDNS'`

Expected: FAIL（编译不过：`undefined: decodeDNS`）。

- [ ] **Step 3: 让构造器和树支持 lead**

在 `internal/prototree/builder.go` 里，把 `base int` 换成它加上 `lead int`：

```go
	base int
```

换成：

```go
	base int
	lead int
```

在 `internal/prototree/builder.go` 里，把 `newBuilder` 的函数头换成它加上 `newBuilderBehind` 的函数头：

```go
func newBuilder(node *model.Node, data []byte, offset int, contents []byte) *builder {
```

换成：

```go
func newBuilder(node *model.Node, data []byte, offset int, contents []byte) *builder {
	return newBuilderBehind(node, data, offset, 0, contents)
}

// newBuilderBehind is newBuilder for a header that gopacket handed over without the lead bytes in front of it (the
// length prefix of a DNS message over TCP). They belong to the node and can be given positions from -lead to 0.
func newBuilderBehind(node *model.Node, data []byte, offset, lead int, contents []byte) *builder {
```

在 `internal/prototree/builder.go` 里，把 `newBuilderBehind` 里设置节点长度和构造器的两行换成带 `lead` 的：

```go
	node.Length = min(len(contents), len(data)-node.Offset)
	b := &builder{node: node, buf: contents, base: node.Offset}
```

换成：

```go
	node.Length = min(lead+len(contents), len(data)-node.Offset)
	b := &builder{node: node, buf: contents, base: min(node.Offset+lead, len(data)), lead: lead}
```

在 `internal/prototree/builder.go` 里，把 `has` 的边界检查换成允许 `-lead` 的：

```go
	if at < 0 || n < 0 || at+n > len(b.buf) {
```

换成：

```go
	if at < -b.lead || n < 0 || at+n > len(b.buf) {
```

在 `internal/prototree/builder.go` 里，把 `add` 里算偏移和长度的两行换成允许 `-lead` 的：

```go
	n.Offset = b.base + min(max(at, 0), len(b.buf))
	n.Length = min(size, max(len(b.buf)-max(at, 0), 0))
```

换成：

```go
	n.Offset = b.base + min(max(at, -b.lead), len(b.buf))
	n.Length = min(size, max(len(b.buf)-max(at, -b.lead), 0))
```

在 `internal/prototree/tree.go` 里，把 `import (` 换成它加上 `encoding/binary`：

```go
import (
```

换成：

```go
import (
	"encoding/binary"
```

在 `internal/prototree/tree.go` 里，把 `Build` 里创建节点的那一行换成先算 `lead` 的两行：

```go
		node := layerNode(l, contents, data, offset)
```

换成：

```go
		lead := lead(ls, i, contents)
		node := layerNode(l, contents, data, offset, lead)
```

在 `internal/prototree/tree.go` 里，把 `Build` 里算下一层起点的那一行换成带 `lead` 的：

```go
		next := offset + len(contents)
```

换成：

```go
		next := offset + len(contents) + lead
```

在 `internal/prototree/tree.go` 里，把 `layerNode` 的函数头换成 `lead` 函数加上带 `lead` 参数的函数头：

```go
func layerNode(l gopacket.Layer, contents, data []byte, offset int) *model.Node {
```

换成：

```go
// lead returns how many bytes in front of the contents belong to the layer: gopacket hands a DNS message over TCP to
// the tree without the two-byte length in front of it.
func lead(ls []gopacket.Layer, i int, contents []byte) int {
	if i == 0 {
		return 0
	}
	if _, dns := ls[i].(*layers.DNS); !dns {
		return 0
	}
	payload := ls[i-1].LayerPayload()
	if len(payload) >= len(contents)+2 && int(binary.BigEndian.Uint16(payload)) == len(contents) {
		return 2
	}
	return 0
}

func layerNode(l gopacket.Layer, contents, data []byte, offset, lead int) *model.Node {
```

在 `internal/prototree/tree.go` 里，把 `layerNode` 里创建构造器的那一行换成 `newBuilderBehind`：

```go
	b := newBuilder(&model.Node{Name: DisplayName(l.LayerType()), Abbr: Abbr(l.LayerType())}, data, offset, contents)
```

换成：

```go
	b := newBuilderBehind(&model.Node{Name: DisplayName(l.LayerType()), Abbr: Abbr(l.LayerType())}, data, offset, lead, contents)
```

- [ ] **Step 4: 实现 DNS 解码器**

`internal/prototree/dns.go`（完整文件）：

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
	decoders[layers.LayerTypeDNS] = decodeDNS
	decoders[LayerTypeMDNS] = decodeDNS
}

// dnsTypes and dnsTypeText are Wireshark's tables of record types: the name and the text shown after it.
var dnsTypes = map[uint16]string{
	1: "A", 2: "NS", 3: "MD", 4: "MF", 5: "CNAME", 6: "SOA", 7: "MB", 8: "MG", 9: "MR", 10: "NULL", 11: "WKS",
	12: "PTR", 13: "HINFO", 14: "MINFO", 15: "MX", 16: "TXT", 17: "RP", 18: "AFSDB", 19: "X25", 20: "ISDN",
	21: "RT", 22: "NSAP", 24: "SIG", 25: "KEY", 26: "PX", 27: "GPOS", 28: "AAAA", 29: "LOC", 33: "SRV",
	35: "NAPTR", 36: "KX", 37: "CERT", 39: "DNAME", 41: "OPT", 43: "DS", 44: "SSHFP", 45: "IPSECKEY", 46: "RRSIG",
	47: "NSEC", 48: "DNSKEY", 49: "DHCID", 50: "NSEC3", 51: "NSEC3PARAM", 52: "TLSA", 53: "SMIMEA", 55: "HIP",
	59: "CDS", 60: "CDNSKEY", 61: "OPENPGPKEY", 62: "CSYNC", 63: "ZONEMD", 64: "SVCB", 65: "HTTPS", 99: "SPF",
	104: "NID", 105: "L32", 106: "L64", 107: "LP", 108: "EUI48", 109: "EUI64", 249: "TKEY", 250: "TSIG",
	251: "IXFR", 252: "AXFR", 253: "MAILB", 254: "MAILA", 255: "ANY", 256: "URI", 257: "CAA", 258: "AVC",
	32768: "TA", 32769: "DLV",
}

var dnsTypeText = map[uint16]string{
	1: "(Host Address)", 2: "(authoritative Name Server)", 3: "(Mail Destination)", 4: "(Mail Forwarder)",
	5: "(Canonical NAME for an alias)", 6: "(Start Of a zone of Authority)", 7: "(MailBox domain name)",
	8: "(Mail Group member)", 9: "(Mail Rename domain)", 10: "(RR)", 11: "(Well Known Service)",
	12: "(domain name PoinTeR)", 13: "(host information)", 14: "(Mailbox or mail list information)",
	15: "(Mail eXchange)", 16: "(Text strings)", 17: "(Responsible Person)", 18: "(AFS Data Base location)",
	19: "(XX.25 PSDN address)", 20: "(ISDN address)", 21: "(Route Through)", 22: "(NSAP address)",
	24: "(security signature)", 25: "(security key)", 26: "(X.400 mail mapping information)", 27: "(Geographical Position)",
	28: "(IP6 Address)", 29: "(Location Information)", 33: "(Server Selection)", 35: "(Naming Authority Pointer)",
	36: "(Key Exchanger)", 43: "(Delegation Signer)", 44: "(SSH Key Fingerprint)", 46: "(Resource Record Signature)",
	47: "(Next Secure)", 48: "(DNS Public Key)", 53: "(S/MIME cert association)", 55: "(Host Identity Protocol)",
	59: "(Child DS)", 60: "(DNSKEY(s) the Child wants reflected in DS)", 61: "(OpenPGP Key)",
	62: "(Child-to-Parent Synchronization)", 64: "(General Purpose Service Endpoints)",
	65: "(HTTPS Specific Service Endpoints)", 104: "(NodeID)", 105: "(Locator32)", 106: "(Locator64)",
	107: "(Locator FQDN)", 249: "(Transaction Key)", 250: "(Transaction Signature)", 251: "(incremental transfer)",
	252: "(transfer of an entire zone)", 253: "(mailbox-related RRs)", 254: "(mail agent RRs)",
	255: "(A request for all records the server/cache has available)", 257: "(Certification Authority Restriction)",
	258: "(Application Visibility and Control)", 32768: "(DNSSEC Trust Authorities)", 32769: "(DNSSEC Lookaside Validation)",
}

var dnsClasses = map[uint16]string{1: "IN", 2: "CS", 3: "CH", 4: "HS", 254: "NONE", 255: "ANY"}

var dnsOpcodes = map[uint16]string{
	0: "Standard query", 1: "Inverse query", 2: "Server status request", 4: "Zone change notification",
	5: "Dynamic update", 6: "DNS Stateful operations (DSO)",
}

var dnsRcodes = map[uint16]string{
	0: "No error", 1: "Format error", 2: "Server failure", 3: "No such name", 4: "Not implemented", 5: "Refused",
	6: "Name exists", 7: "RRset exists", 8: "RRset does not exist", 9: "Not authoritative", 10: "Name out of zone",
	11: "DSO-Type not implemented", 16: "Bad OPT Version or TSIG Signature Failure", 17: "Key not recognized",
	18: "Signature out of time window", 19: "Bad TKEY Mode", 20: "Duplicate key name", 21: "Algorithm not supported",
	22: "Bad Truncation", 23: "Bad/missing Server Cookie",
}

func decodeDNS(b *builder) {
	if !b.has(0, 12) {
		return
	}
	n := b.node
	r := &dnsReader{b: b, mdns: n.Abbr == "mdns"}
	if b.lead > 0 {
		// Over TCP the two bytes in front of the message are its length.
		b.field(n, -b.lead, b.lead, "Message Length", "dns.length", dec(len(b.buf)), dec(len(b.buf)))
	}
	id, flags := b.u16(0), b.u16(2)
	response, opcode, rcode := flags&0x8000 != 0, flags>>11&0xf, flags&0xf
	b.field(n, 0, 2, "Transaction ID", "dns.id", hexOf(id, 4), hexOf(id, 4))
	opcodeText, known := dnsOpcodes[opcode]
	if !known {
		opcodeText = "Unknown operation"
	}
	flagText := hexOf(flags, 4) + " " + opcodeText
	if response {
		flagText += " response, " + dnsRcodeName(rcode, "Unknown error")
	}
	f := b.field(n, 2, 2, "Flags", "dns.flags", hexOf(flags, 4), flagText)
	r.flag(f, "Response", "dns.flags.response", response, "Message is a response", "Message is a query")
	b.field(f, 2, 2, "Opcode", "dns.flags.opcode", dec(opcode), named(dnsOpcodes, opcode, dec(opcode)))
	if response {
		r.flag(f, "Authoritative", "dns.flags.authoritative", flags&0x0400 != 0, "Server is an authority for domain", "Server is not an authority for domain")
	}
	r.flag(f, "Truncated", "dns.flags.truncated", flags&0x0200 != 0, "Message is truncated", "Message is not truncated")
	r.flag(f, "Recursion desired", "dns.flags.recdesired", flags&0x0100 != 0, "Do query recursively", "Don't do query recursively")
	if response {
		r.flag(f, "Recursion available", "dns.flags.recavail", flags&0x0080 != 0, "Server can do recursive queries", "Server can't do recursive queries")
	}
	r.flag(f, "Z", "dns.flags.z", flags&0x0040 != 0, "reserved - incorrect!", "reserved (0)")
	if response {
		r.flag(f, "Answer authenticated", "dns.flags.authenticated", flags&0x0020 != 0,
			"Answer/authority portion was authenticated by the server", "Answer/authority portion was not authenticated by the server")
	} else if flags&0x0020 != 0 {
		b.field(f, 2, 2, "AD bit", "dns.flags.ad", bit(true), setOrNot(true))
	}
	r.flag(f, "Non-authenticated data", "dns.flags.checkdisable", flags&0x0010 != 0, "Acceptable", "Unacceptable")
	if response {
		b.field(f, 2, 2, "Reply code", "dns.flags.rcode", dec(rcode), named(dnsRcodes, rcode, dec(rcode)))
	}
	questions, answers, authority, additional := int(b.u16(4)), int(b.u16(6)), int(b.u16(8)), int(b.u16(10))
	// A dynamic update names its sections after what they hold: the zone, the prerequisites, the updates.
	titles := []string{"Questions", "Answer RRs", "Authority RRs", "Additional RRs"}
	ids := []string{"dns.count.queries", "dns.count.answers", "dns.count.auth_rr", "dns.count.add_rr"}
	sections := []string{"Queries", "Answers", "Authoritative nameservers", "Additional records"}
	if opcode == 5 {
		titles = []string{"Zones", "Prerequisites", "Updates", "Additional RRs"}
		ids = []string{"dns.count.zones", "dns.count.prerequisites", "dns.count.updates", "dns.count.add_rr"}
		sections = []string{"Zone", "Prerequisites", "Updates", "Additional records"}
	}
	for i, count := range []int{questions, answers, authority, additional} {
		b.field(n, 4+i*2, 2, titles[i], ids[i], dec(count), dec(count))
	}

	infoText := opcodeText
	if !known {
		infoText = fmt.Sprintf("Unknown operation (%d)", opcode)
	}
	if response {
		infoText += " response"
	}
	fmt.Fprintf(&r.info, "%s 0x%04x", infoText, id)
	if response && rcode != 0 {
		r.info.WriteString(" " + dnsRcodeName(rcode, fmt.Sprintf("Unknown error (%d)", rcode)))
	}
	at := 12
	at = r.section(n, at, questions, sections[0], r.question)
	at = r.section(n, at, answers, sections[1], r.record)
	at = r.section(n, at, authority, sections[2], r.record)
	at = r.section(n, at, additional, sections[3], r.record)
	if at < len(b.buf) {
		rest := b.buf[at:]
		ext := b.group(n, at, len(rest), fmt.Sprintf("Extraneous Data (%d bytes)", len(rest)), "")
		b.field(ext, at, len(rest), "Extraneous Data Bytes", "dns.extraneous.data", blob(rest), blob(rest))
	}
	n.Show = r.info.String()
}

// dnsReader reads one message; it collects the Info text as it goes.
type dnsReader struct {
	b         *builder
	mdns      bool
	info      strings.Builder
	questions int
}

func dnsRcodeName(rcode uint16, unknown string) string {
	if name, ok := dnsRcodes[rcode]; ok {
		return name
	}
	return unknown
}

func (r *dnsReader) flag(f *model.Node, name, id string, set bool, yes, no string) {
	text := no
	if set {
		text = yes
	}
	r.b.field(f, 2, 2, name, id, bit(set), text)
}

// section adds the records of one section under a node of its own and returns where the section ends.
func (r *dnsReader) section(n *model.Node, at, count int, title string, add func(*model.Node, int) int) int {
	if count == 0 {
		return at
	}
	start := at
	sec := r.b.group(n, at, 0, title, "")
	for i := 0; i < count; i++ {
		next := add(sec, at)
		if next < 0 {
			// The record could not be read; what is left of the message is unread.
			at = len(r.b.buf)
			break
		}
		at = next
	}
	sec.Length = at - start
	return at
}

// question adds the question at at and returns where the next one starts, or -1 when it could not be read.
func (r *dnsReader) question(sec *model.Node, at int) int {
	b := r.b
	name, used := dnsName(b, at)
	if used < 0 || !b.has(at+used, 4) {
		return -1
	}
	typ, class := b.u16(at+used), b.u16(at+used+2)
	qu := r.mdns && class&0x8000 != 0
	if r.mdns {
		class &^= 0x8000
	}
	title := fmt.Sprintf("%s: type %s, class %s", name, dnsTypeName(typ), dnsClassName(class))
	if r.mdns {
		title += fmt.Sprintf(", %q question", map[bool]string{false: "QM", true: "QU"}[qu])
	}
	q := b.group(sec, at, used+4, title, "")
	b.field(q, at, used, "Name", "dns.qry.name", name, name)
	b.field(q, at+used, 2, "Type", "dns.qry.type", dec(typ), dnsTypeShow(typ))
	b.field(q, at+used+2, 2, "Class", "dns.qry.class", hexOf(class, 4), dnsClassShow(class))
	if r.mdns {
		b.field(q, at+used+2, 2, "\"QU\" question", "dns.qry.qu", bit(qu), map[bool]string{false: "False", true: "True"}[qu])
	}
	if r.questions == 0 {
		r.info.WriteString(" ")
	} else {
		r.info.WriteString(", ")
	}
	r.questions++
	r.info.WriteString(dnsTypeName(typ) + " " + name)
	if r.mdns {
		fmt.Fprintf(&r.info, ", %q question", map[bool]string{false: "QM", true: "QU"}[qu])
	}
	return at + used + 4
}

// record adds the resource record at at and returns where the next one starts, or -1 when it could not be read.
func (r *dnsReader) record(sec *model.Node, at int) int {
	b := r.b
	name, used := dnsName(b, at)
	if used < 0 || !b.has(at+used, 10) {
		return -1
	}
	typ, class := b.u16(at+used), b.u16(at+used+2)
	flush := r.mdns && class&0x8000 != 0
	if r.mdns {
		class &^= 0x8000
	}
	ttl := b.u32(at + used + 4)
	rdlen := int(b.u16(at + used + 8))
	data := at + used + 10
	title := fmt.Sprintf("%s: type %s, class %s", name, dnsTypeName(typ), dnsClassName(class))
	if typ == 41 {
		title = fmt.Sprintf("%s: type %s", name, dnsTypeName(typ))
	}
	if flush {
		title += ", cache flush"
	}
	rr := b.group(sec, at, used+10+rdlen, title, "")
	b.field(rr, at, used, "Name", "dns.resp.name", name, name)
	b.field(rr, at+used, 2, "Type", "dns.resp.type", dec(typ), dnsTypeShow(typ))
	if typ == 41 {
		// An OPT record carries the sender's UDP payload size where the class is and flags where the TTL is.
		b.field(rr, at+used+2, 2, "UDP payload size", "dns.rr.udp_payload_size", hexOf(class, 4), hexOf(class, 4))
		b.field(rr, at+used+4, 1, "EDNS0 version", "dns.resp.edns0_version", dec(ttl>>24), dec(ttl>>24))
		z := b.field(rr, at+used+5, 2, "Z", "dns.resp.z", hexOf(ttl&0xffff, 4), hexOf(ttl&0xffff, 4))
		b.field(z, at+used+5, 2, "DO bit", "dns.resp.z.do", bit(ttl&0x8000 != 0), setOrNot(ttl&0x8000 != 0))
	} else {
		b.field(rr, at+used+2, 2, "Class", "dns.resp.class", hexOf(class, 4), dnsClassShow(class))
		if r.mdns {
			b.field(rr, at+used+2, 2, "Cache flush", "dns.resp.cache_flush", bit(flush), map[bool]string{false: "False", true: "True"}[flush])
		}
		b.field(rr, at+used+4, 4, "Time to live", "dns.resp.ttl", dec(ttl), dec(ttl)+" ("+humanSeconds(int64(ttl))+")")
	}
	b.field(rr, at+used+8, 2, "Data length", "dns.resp.len", dec(rdlen), dec(rdlen))
	r.info.WriteString(" " + dnsTypeName(typ))
	if flush {
		r.info.WriteString(", cache flush")
	}
	if r.rdata(rr, data, rdlen, typ) < 0 {
		return -1
	}
	return data + rdlen
}

// rdata adds the data of a record, which is rdlen bytes at at, and returns 0, or -1 when it could not be read.
func (r *dnsReader) rdata(rr *model.Node, at, rdlen int, typ uint16) int {
	b := r.b
	end := at + rdlen
	if end > len(b.buf) {
		b.fail(at, "the record data is %d bytes long, the message holds %d", rdlen, len(b.buf)-at)
		return -1
	}
	name := func(from int, title, id string) bool {
		text, used := dnsName(b, from)
		if used < 0 {
			return false
		}
		if from+used > end {
			b.fail(from, "the name runs past the record data")
			return false
		}
		b.field(rr, from, used, title, id, text, text)
		r.info.WriteString(" " + text)
		return true
	}
	switch typ {
	case 1:
		if rdlen == 4 {
			addr := net.IP(b.buf[at:end]).String()
			b.field(rr, at, 4, "Address", "dns.a", addr, addr)
			r.info.WriteString(" " + addr)
			return 0
		}
	case 28:
		if rdlen == 16 {
			addr := net.IP(b.buf[at:end]).String()
			b.field(rr, at, 16, "AAAA Address", "dns.aaaa", addr, addr)
			r.info.WriteString(" " + addr)
			return 0
		}
	case 2:
		if !name(at, "Name Server", "dns.ns") {
			return -1
		}
		return 0
	case 5:
		if !name(at, "CNAME", "dns.cname") {
			return -1
		}
		return 0
	case 12:
		if !name(at, "Domain Name", "dns.ptr.domain_name") {
			return -1
		}
		return 0
	case 15:
		if rdlen >= 3 {
			pref := b.u16(at)
			b.field(rr, at, 2, "Preference", "dns.mx.preference", dec(pref), dec(pref))
			r.info.WriteString(" " + dec(pref))
			if !name(at+2, "Mail Exchange", "dns.mx.mail_exchange") {
				return -1
			}
			return 0
		}
	case 16:
		for p := at; p < end; {
			length := int(b.buf[p])
			if p+1+length > end {
				b.fail(p, "a text string of %d bytes runs past the record data", length)
				return -1
			}
			text := printable(string(b.buf[p+1 : p+1+length]))
			b.field(rr, p, 1, "TXT Length", "dns.txt.length", dec(length), dec(length))
			b.field(rr, p+1, length, "TXT", "dns.txt", text, text)
			p += 1 + length
		}
		return 0
	case 6:
		used := 0
		for _, f := range []struct{ title, id string }{{"Primary name server", "dns.soa.mname"}, {"Responsible authority's mailbox", "dns.soa.rname"}} {
			text, n := dnsName(b, at+used)
			if n < 0 || at+used+n > end-20 {
				if n >= 0 {
					b.fail(at+used, "the record is too short for its names and five numbers")
				}
				return -1
			}
			b.field(rr, at+used, n, f.title, f.id, text, text)
			used += n
		}
		for _, f := range []struct{ title, id string }{
			{"Serial Number", "dns.soa.serial_number"}, {"Refresh Interval", "dns.soa.refresh_interval"},
			{"Retry Interval", "dns.soa.retry_interval"}, {"Expire limit", "dns.soa.expire_limit"}, {"Minimum TTL", "dns.soa.minimum_ttl"},
		} {
			v := b.u32(at + used)
			b.field(rr, at+used, 4, f.title, f.id, dec(v), dec(v))
			used += 4
		}
		return 0
	case 33:
		if rdlen >= 7 {
			for i, f := range []struct{ title, id string }{{"Priority", "dns.srv.priority"}, {"Weight", "dns.srv.weight"}, {"Port", "dns.srv.port"}} {
				v := b.u16(at + i*2)
				b.field(rr, at+i*2, 2, f.title, f.id, dec(v), dec(v))
			}
			if !name(at+6, "Target", "dns.srv.target") {
				return -1
			}
			return 0
		}
	}
	if rdlen > 0 {
		// Wireshark shows nothing for a record that holds no data.
		raw := b.buf[at:end]
		b.field(rr, at, rdlen, "Data", "dns.data", blob(raw), blob(raw))
	}
	return 0
}

// dnsName reads the name at at. It returns the name as text and how many bytes it takes up in place, which is
// negative when the name could not be read. Labels after a compression pointer do not add to the bytes in place.
func dnsName(b *builder, at int) (string, int) {
	var labels []string
	pos, end, total := at, at, 0
	jumped := false
	seen := map[int]bool{}
	for {
		if pos >= len(b.buf) {
			b.fail(pos, "the name runs past the end of the message")
			return "", -1
		}
		length := int(b.buf[pos])
		switch {
		case length == 0:
			if !jumped {
				end++
			}
			return dnsNameText(labels), end - at
		case length < 64:
			if pos+1+length > len(b.buf) {
				b.fail(pos, "the name runs past the end of the message")
				return "", -1
			}
			labels = append(labels, string(b.buf[pos+1:pos+1+length]))
			total += length + 1
			if total > 255 {
				b.fail(pos, "the name is longer than the 255 bytes it may have")
				return "", -1
			}
			pos += 1 + length
			if !jumped {
				end = pos
			}
		case length >= 192:
			if pos+1 >= len(b.buf) {
				b.fail(pos, "the name runs past the end of the message")
				return "", -1
			}
			target := length&0x3f<<8 | int(b.buf[pos+1])
			if !jumped {
				end = pos + 2
				jumped = true
			}
			if target >= len(b.buf) || seen[target] {
				b.fail(pos, "the name points at byte %d, which holds no name it can use", target)
				return "", -1
			}
			seen[target] = true
			pos = target
		default:
			b.fail(pos, "label length %d is not a length", length)
			return "", -1
		}
	}
}

func dnsNameText(labels []string) string {
	if len(labels) == 0 {
		return "<Root>"
	}
	return printable(strings.Join(labels, "."))
}

func dnsTypeName(t uint16) string {
	if name, ok := dnsTypes[t]; ok {
		return name
	}
	return "Unknown (" + dec(t) + ")"
}

func dnsTypeShow(t uint16) string {
	if text := dnsTypeText[t]; text != "" {
		return dnsTypes[t] + " (" + dec(t) + ") " + text
	}
	return named(dnsTypes, t, dec(t))
}

func dnsClassName(c uint16) string {
	if name, ok := dnsClasses[c]; ok {
		return name
	}
	return "Unknown"
}

func dnsClassShow(c uint16) string { return named(dnsClasses, c, hexOf(c, 4)) }
```

- [ ] **Step 5: 运行测试，确认通过**

Run: `go test ./internal/prototree/ -run 'TestDNS' -v`

Expected: PASS（`TestDNS` 的 14 个 golden 用例和两个直接测试）。

- [ ] **Step 6: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 7: 提交**

```bash
git add internal/prototree/dns.go internal/prototree/dns_test.go internal/prototree/testdata/dns.json internal/prototree/builder.go internal/prototree/tree.go
git commit -m "feat: decode DNS messages"
```

---

### Task 4: TLS 的名字表、记录层与握手消息的框架

**Files:**
- Create: `internal/prototree/tls_tables.go`
- Create: `internal/prototree/tls.go`
- Create: `internal/prototree/tls_test.go`
- Create: `internal/prototree/testdata/tls.json`

**Interfaces:**
- Consumes: 任务 2 的 `blob`；上一份计划的 `decoders` 表、`field`、`add`、`fail`、`named`、`dec`、`hexOf`、`colonHex`。
- Produces:
  - `tls_tables.go`：名字表 `tlsContentTypes`、`tlsAlertLevels`、`tlsAlertDescriptions`、`tlsHandshakeTypes`（`map[uint8]string`），`tlsVersions`、`tlsVersionShortNames`、`tlsGroups`、`tlsCipherSuites`、`tlsExtensionTypes`（`map[uint16]string`）。
  - `decodeTLS`：登记在 `decoders` 表里，键是 `layers.LayerTypeTLS`。协议节点的 `show` 是 Info，各条记录的条目用 `, ` 连接。
  - `tlsReader`：逐条读记录。记录头三个字段；内容类型 20 是 Change Cipher Spec，21 是 Alert，22 是 Handshake，23 是 Application Data，24 和 25 只有记录头加 `TLS segment data`；表里没有的内容类型把剩下的字节整体放进一个 `Unknown Record` 节点。
  - `clientHello`、`serverHello`、`certificate` 三个方法在这一份计划里是空函数，下一个任务填。

- [ ] **Step 1: 写失败的测试**

`internal/prototree/testdata/tls.json`（完整文件）：

```json
{
  "Several handshake messages in one record": {"name":"Transport Layer Security","abbr":"tls","show":"Server Hello Done, Finished","offset":54,"length":25,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Handshake Protocol: Multiple Handshake Messages","field":"tls.record","offset":54,"length":25,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 20","field":"tls.record.length","value":"20","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Server Hello Done","field":"tls.handshake","offset":59,"length":4,"children":[
        {"name":"Handshake Type","show":"Handshake Type: Server Hello Done (14)","field":"tls.handshake.type","value":"14","offset":59,"length":1},
        {"name":"Length","show":"Length: 0","field":"tls.handshake.length","value":"0","offset":60,"length":3}
      ]},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Finished","field":"tls.handshake","offset":63,"length":16,"children":[
        {"name":"Handshake Type","show":"Handshake Type: Finished (20)","field":"tls.handshake.type","value":"20","offset":63,"length":1},
        {"name":"Length","show":"Length: 12","field":"tls.handshake.length","value":"12","offset":64,"length":3}
      ]}
    ]}
  ]},
  "Handshake message that goes on in another record": {"name":"Transport Layer Security","abbr":"tls","show":"[Certificate Fragment]","offset":54,"length":19,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Handshake Protocol: Certificate (fragment)","field":"tls.record","offset":54,"length":19,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 14","field":"tls.record.length","value":"14","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Certificate (fragment)","field":"tls.handshake","offset":59,"length":14}
    ]}
  ]},
  "Handshake message that goes on behind another one": {"name":"Transport Layer Security","abbr":"tls","show":"Server Hello Done","offset":54,"length":15,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Handshake Protocol: Multiple Handshake Messages","field":"tls.record","offset":54,"length":15,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 10","field":"tls.record.length","value":"10","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Server Hello Done","field":"tls.handshake","offset":59,"length":4,"children":[
        {"name":"Handshake Type","show":"Handshake Type: Server Hello Done (14)","field":"tls.handshake.type","value":"14","offset":59,"length":1},
        {"name":"Length","show":"Length: 0","field":"tls.handshake.length","value":"0","offset":60,"length":3}
      ]},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Client Hello (fragment)","field":"tls.handshake","offset":63,"length":6}
    ]}
  ]},
  "Encrypted handshake record": {"name":"Transport Layer Security","abbr":"tls","show":"Encrypted Handshake Message","offset":54,"length":29,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Handshake Protocol: Encrypted Handshake Message","field":"tls.record","offset":54,"length":29,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 24","field":"tls.record.length","value":"24","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Encrypted Handshake Message","field":"tls.handshake","offset":59,"length":24}
    ]}
  ]},
  "Encrypted handshake record that starts with zero bytes": {"name":"Transport Layer Security","abbr":"tls","show":"Encrypted Handshake Message","offset":54,"length":46,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Handshake Protocol: Encrypted Handshake Message","field":"tls.record","offset":54,"length":46,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 41","field":"tls.record.length","value":"41","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Encrypted Handshake Message","field":"tls.handshake","offset":59,"length":41}
    ]}
  ]},
  "Change Cipher Spec and an alert": {"name":"Transport Layer Security","abbr":"tls","show":"Change Cipher Spec, Alert (Level: Fatal, Description: Handshake Failure)","offset":54,"length":13,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Change Cipher Spec Protocol: Change Cipher Spec","field":"tls.record","offset":54,"length":6,"children":[
      {"name":"Content Type","show":"Content Type: Change Cipher Spec (20)","field":"tls.record.content_type","value":"20","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 1","field":"tls.record.length","value":"1","offset":57,"length":2},
      {"name":"Change Cipher Spec Message","show":"Change Cipher Spec Message: 01","field":"tls.change_cipher_spec","value":"01","offset":59,"length":1}
    ]},
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Alert (Level: Fatal, Description: Handshake Failure)","field":"tls.record","offset":60,"length":7,"children":[
      {"name":"Content Type","show":"Content Type: Alert (21)","field":"tls.record.content_type","value":"21","offset":60,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":61,"length":2},
      {"name":"Length","show":"Length: 2","field":"tls.record.length","value":"2","offset":63,"length":2},
      {"name":"Alert Message","field":"tls.alert_message","offset":65,"length":2,"children":[
        {"name":"Level","show":"Level: Fatal (2)","field":"tls.alert_message.level","value":"2","offset":65,"length":1},
        {"name":"Description","show":"Description: Handshake Failure (40)","field":"tls.alert_message.desc","value":"40","offset":66,"length":1}
      ]}
    ]}
  ]},
  "Alert that closes the connection": {"name":"Transport Layer Security","abbr":"tls","show":"Alert (Level: Warning, Description: Close Notify)","offset":54,"length":7,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Alert (Level: Warning, Description: Close Notify)","field":"tls.record","offset":54,"length":7,"children":[
      {"name":"Content Type","show":"Content Type: Alert (21)","field":"tls.record.content_type","value":"21","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 2","field":"tls.record.length","value":"2","offset":57,"length":2},
      {"name":"Alert Message","field":"tls.alert_message","offset":59,"length":2,"children":[
        {"name":"Level","show":"Level: Warning (1)","field":"tls.alert_message.level","value":"1","offset":59,"length":1},
        {"name":"Description","show":"Description: Close Notify (0)","field":"tls.alert_message.desc","value":"0","offset":60,"length":1}
      ]}
    ]}
  ]},
  "Alert of a level and a description Wireshark does not know": {"name":"Transport Layer Security","abbr":"tls","show":"Alert (Level: Unknown, Description: Unknown)","offset":54,"length":7,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Alert (Level: Unknown, Description: Unknown)","field":"tls.record","offset":54,"length":7,"children":[
      {"name":"Content Type","show":"Content Type: Alert (21)","field":"tls.record.content_type","value":"21","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 2","field":"tls.record.length","value":"2","offset":57,"length":2},
      {"name":"Alert Message","field":"tls.alert_message","offset":59,"length":2,"children":[
        {"name":"Level","show":"Level: Unknown (7)","field":"tls.alert_message.level","value":"7","offset":59,"length":1},
        {"name":"Description","show":"Description: Unknown (200)","field":"tls.alert_message.desc","value":"200","offset":60,"length":1}
      ]}
    ]}
  ]},
  "Encrypted alert": {"name":"Transport Layer Security","abbr":"tls","show":"Encrypted Alert","offset":54,"length":8,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Encrypted Alert","field":"tls.record","offset":54,"length":8,"children":[
      {"name":"Content Type","show":"Content Type: Alert (21)","field":"tls.record.content_type","value":"21","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 3","field":"tls.record.length","value":"3","offset":57,"length":2},
      {"name":"Alert Message","show":"Alert Message: Encrypted Alert","field":"tls.alert_message","offset":59,"length":3}
    ]}
  ]},
  "Application Data": {"name":"Transport Layer Security","abbr":"tls","show":"Application Data","offset":54,"length":13,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Application Data Protocol: Application Data","field":"tls.record","offset":54,"length":13,"children":[
      {"name":"Content Type","show":"Content Type: Application Data (23)","field":"tls.record.content_type","value":"23","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 8","field":"tls.record.length","value":"8","offset":57,"length":2},
      {"name":"Encrypted Application Data","show":"Encrypted Application Data: 01:02:03:04:05:06:07:08","field":"tls.app_data","value":"01:02:03:04:05:06:07:08","offset":59,"length":8}
    ]}
  ]},
  "Application Data of 140 bytes": {"name":"Transport Layer Security","abbr":"tls","show":"Application Data","offset":54,"length":145,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Application Data Protocol: Application Data","field":"tls.record","offset":54,"length":145,"children":[
      {"name":"Content Type","show":"Content Type: Application Data (23)","field":"tls.record.content_type","value":"23","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 140","field":"tls.record.length","value":"140","offset":57,"length":2},
      {"name":"Encrypted Application Data","show":"Encrypted Application Data: 5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a… (140 bytes)","field":"tls.app_data","value":"5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a… (140 bytes)","offset":59,"length":140}
    ]}
  ]},
  "Heartbeat record": {"name":"Transport Layer Security","abbr":"tls","show":"Heartbeat","offset":54,"length":8,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Heartbeat","field":"tls.record","offset":54,"length":8,"children":[
      {"name":"Content Type","show":"Content Type: Heartbeat (24)","field":"tls.record.content_type","value":"24","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 3","field":"tls.record.length","value":"3","offset":57,"length":2},
      {"name":"TLS segment data","show":"TLS segment data: 01:00:02","field":"tls.segment.data","value":"01:00:02","offset":59,"length":3}
    ]}
  ]},
  "Record cut by the end of the segment": {"name":"Transport Layer Security","abbr":"tls","offset":54,"length":15,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Handshake","field":"tls.record","offset":54,"length":15,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 300","field":"tls.record.length","value":"300","offset":57,"length":2},
      {"name":"TLS segment data","show":"TLS segment data: 00:00:00:00:00:00:00:00:00:00","field":"tls.segment.data","value":"00:00:00:00:00:00:00:00:00:00","offset":59,"length":10}
    ]}
  ]},
  "Record of an unknown type": {"name":"Transport Layer Security","abbr":"tls","show":"Unknown Record","offset":54,"length":8,"children":[
    {"name":"Unknown Record","offset":54,"length":8,"children":[
      {"name":"TLS segment data","show":"TLS segment data: 2a:03:03:00:03:01:02:03","field":"tls.segment.data","value":"2a:03:03:00:03:01:02:03","offset":54,"length":8}
    ]}
  ]},
  "Bytes that are not a record behind a record": {"name":"Transport Layer Security","abbr":"tls","show":"Change Cipher Spec, Unknown Record","offset":54,"length":17,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Change Cipher Spec Protocol: Change Cipher Spec","field":"tls.record","offset":54,"length":6,"children":[
      {"name":"Content Type","show":"Content Type: Change Cipher Spec (20)","field":"tls.record.content_type","value":"20","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 1","field":"tls.record.length","value":"1","offset":57,"length":2},
      {"name":"Change Cipher Spec Message","show":"Change Cipher Spec Message: 01","field":"tls.change_cipher_spec","value":"01","offset":59,"length":1}
    ]},
    {"name":"Unknown Record","offset":60,"length":11,"children":[
      {"name":"TLS segment data","show":"TLS segment data: 30:82:01:1e:01:02:03:04:05:06:07","field":"tls.segment.data","value":"30:82:01:1e:01:02:03:04:05:06:07","offset":60,"length":11}
    ]}
  ]},
  "Record whose header the segment cuts": {"name":"Transport Layer Security","abbr":"tls","show":"Change Cipher Spec","offset":54,"length":9,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Change Cipher Spec Protocol: Change Cipher Spec","field":"tls.record","offset":54,"length":6,"children":[
      {"name":"Content Type","show":"Content Type: Change Cipher Spec (20)","field":"tls.record.content_type","value":"20","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 1","field":"tls.record.length","value":"1","offset":57,"length":2},
      {"name":"Change Cipher Spec Message","show":"Change Cipher Spec Message: 01","field":"tls.change_cipher_spec","value":"01","offset":59,"length":1}
    ]},
    {"name":"[Malformed]","show":"[Malformed: 5 byte(s) at 6 lie beyond the 9-byte header]","offset":60,"length":3}
  ]}
}
```

`internal/prototree/tls_test.go`（完整文件）：

```go
package prototree

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func be16(vs ...uint16) []byte {
	var out []byte
	for _, v := range vs {
		out = append(out, byte(v>>8), byte(v))
	}
	return out
}

func be24(v int) []byte {
	return []byte{byte(v >> 16), byte(v >> 8), byte(v)}
}

func be32(v uint32) []byte {
	return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

// tlsRecord wraps a record body in its header.
func tlsRecord(typ byte, version uint16, body []byte) []byte {
	return append(append([]byte{typ}, be16(version, uint16(len(body)))...), body...)
}

// tlsHandshake wraps a handshake body in its header.
func tlsHandshake(typ byte, body []byte) []byte {
	return append(append([]byte{typ}, be24(len(body))...), body...)
}

// tlsExt wraps extension data in its type and length.
func tlsExt(typ uint16, data []byte) []byte {
	return append(be16(typ, uint16(len(data))), data...)
}

// tlsExtensions joins extensions behind the length of the list.
func tlsExtensions(exts ...[]byte) []byte {
	var all []byte
	for _, e := range exts {
		all = append(all, e...)
	}
	return append(be16(uint16(len(all))), all...)
}

func tlsALPN(names ...string) []byte {
	var list []byte
	for _, n := range names {
		list = append(list, byte(len(n)))
		list = append(list, n...)
	}
	return tlsExt(16, append(be16(uint16(len(list))), list...))
}

// tlsRandom returns 32 bytes: the given time in the first four, then the bytes 1 to 28.
func tlsRandom(secs uint32) []byte {
	out := be32(secs)
	for i := 1; i <= 28; i++ {
		out = append(out, byte(i))
	}
	return out
}

// tlsClientHello returns a Client Hello with the given session ID, cipher suites, compression methods and
// extension list (the bytes behind the length of the list).
func tlsClientHello(version uint16, secs uint32, sessionID []byte, suites []uint16, methods, exts []byte) []byte {
	body := be16(version)
	body = append(body, tlsRandom(secs)...)
	body = append(body, byte(len(sessionID)))
	body = append(body, sessionID...)
	body = append(body, be16(uint16(len(suites)*2))...)
	for _, s := range suites {
		body = append(body, be16(s)...)
	}
	body = append(body, byte(len(methods)))
	body = append(body, methods...)
	return append(body, exts...)
}

func tlsServerHello(version uint16, secs uint32, sessionID []byte, suite uint16, exts []byte) []byte {
	body := be16(version)
	body = append(body, tlsRandom(secs)...)
	body = append(body, byte(len(sessionID)))
	body = append(body, sessionID...)
	body = append(body, be16(suite)...)
	body = append(body, 0)
	return append(body, exts...)
}

func tlsOverTCP(sport, dport uint16, records []byte) []byte {
	return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(sport, dport), gopacket.Payload(records))
}

func TestTLS(t *testing.T) {
	const v12 = 0x0303
	checkGolden(t, "tls.json", []goldenCase{
		{"Several handshake messages in one record", tlsOverTCP(443, 40000, tlsRecord(22, v12, append(tlsHandshake(14, nil), tlsHandshake(20, make([]byte, 12))...))),
			layers.LinkTypeEthernet, "tls", 0},
		{"Handshake message that goes on in another record", tlsOverTCP(443, 40000, tlsRecord(22, v12, append([]byte{11, 0, 0, 100}, make([]byte, 10)...))),
			layers.LinkTypeEthernet, "tls", 0},
		{"Handshake message that goes on behind another one", tlsOverTCP(443, 40000, tlsRecord(22, v12, append(tlsHandshake(14, nil), 1, 0, 0, 50, 9, 9))),
			layers.LinkTypeEthernet, "tls", 0},
		{"Encrypted handshake record", tlsOverTCP(443, 40000, tlsRecord(22, v12, append([]byte{99, 0, 0, 20}, make([]byte, 20)...))), layers.LinkTypeEthernet, "tls", 0},
		{"Encrypted handshake record that starts with zero bytes", tlsOverTCP(443, 40000, tlsRecord(22, v12, append(make([]byte, 9), tlsRandom(1700000000)...))), layers.LinkTypeEthernet, "tls", 0},
		{"Change Cipher Spec and an alert", tlsOverTCP(40000, 443, append(tlsRecord(20, v12, []byte{1}), tlsRecord(21, v12, []byte{2, 40})...)), layers.LinkTypeEthernet, "tls", 0},
		{"Alert that closes the connection", tlsOverTCP(40000, 443, tlsRecord(21, v12, []byte{1, 0})), layers.LinkTypeEthernet, "tls", 0},
		{"Alert of a level and a description Wireshark does not know", tlsOverTCP(40000, 443, tlsRecord(21, v12, []byte{7, 200})), layers.LinkTypeEthernet, "tls", 0},
		{"Encrypted alert", tlsOverTCP(40000, 443, tlsRecord(21, v12, []byte{1, 2, 3})), layers.LinkTypeEthernet, "tls", 0},
		{"Application Data", tlsOverTCP(40000, 443, tlsRecord(23, v12, []byte{1, 2, 3, 4, 5, 6, 7, 8})), layers.LinkTypeEthernet, "tls", 0},
		{"Application Data of 140 bytes", tlsOverTCP(40000, 443, tlsRecord(23, v12, bytes.Repeat([]byte{0x5a}, 140))), layers.LinkTypeEthernet, "tls", 0},
		{"Heartbeat record", tlsOverTCP(40000, 443, tlsRecord(24, v12, []byte{1, 0, 2})), layers.LinkTypeEthernet, "tls", 0},
		{"Record cut by the end of the segment", tlsOverTCP(40000, 443, append([]byte{22, 3, 3, 1, 44}, make([]byte, 10)...)), layers.LinkTypeEthernet, "tls", 0},
		{"Record of an unknown type", tlsOverTCP(40000, 443, tlsRecord(42, v12, []byte{1, 2, 3})), layers.LinkTypeEthernet, "tls", 0},
		{"Bytes that are not a record behind a record", tlsOverTCP(40000, 443, append(tlsRecord(20, v12, []byte{1}), 0x30, 0x82, 0x01, 0x1e, 1, 2, 3, 4, 5, 6, 7)), layers.LinkTypeEthernet, "tls", 0},
		{"Record whose header the segment cuts", tlsOverTCP(40000, 443, append(tlsRecord(20, v12, []byte{1}), 22, 3, 3)), layers.LinkTypeEthernet, "tls", 0},
	})
}

func TestTLSIsShownOnEveryPortGopacketTakesForTLS(t *testing.T) {
	cut := append([]byte{23, 3, 3, 0, 200}, 1, 2, 3)
	for _, port := range []uint16{443, 636, 989, 990, 992, 993, 994, 995, 5061, 5082, 5083} {
		for _, c := range []struct {
			name         string
			sport, dport uint16
		}{{"to the port", 40000, port}, {"from the port", port, 40000}} {
			t.Run(fmt.Sprintf("%d %s", port, c.name), func(t *testing.T) {
				data := tlsOverTCP(c.sport, c.dport, cut)
				root := Build(data, frameOf(data), decode(data, layers.LinkTypeEthernet), nil)
				want := []string{"eth@0+14", "ipv4@14+20", "tcp@34+20", "tls@54+8"}
				if got := outline(root); !reflect.DeepEqual(got, want) {
					t.Errorf("outline = %v, want %v", got, want)
				}
			})
		}
	}
}

func TestTLSStaysDataOnAPortGopacketDoesNotTakeForTLS(t *testing.T) {
	payload := append([]byte{23, 3, 3, 0, 200}, 1, 2, 3)
	data := tlsOverTCP(40000, 4443, payload)
	root := Build(data, frameOf(data), decode(data, layers.LinkTypeEthernet), nil)
	want := []string{"eth@0+14", "ipv4@14+20", "tcp@34+20", "data@54+8"}
	if got := outline(root); !reflect.DeepEqual(got, want) {
		t.Errorf("outline = %v, want %v", got, want)
	}
}

// TestTLSIsReadHereWhetherOrNotGopacketDecodesIt shows that the TLS layer is this package's own, over the whole
// payload, for segments gopacket decodes as TLS and for segments it does not.
func TestTLSIsReadHereWhetherOrNotGopacketDecodesIt(t *testing.T) {
	for _, c := range []struct {
		name    string
		payload []byte
	}{
		{"records gopacket decodes", testpackets.TLSClientHello()},
		{"a record gopacket cannot decode", append([]byte{23, 3, 3, 0, 200}, 1, 2, 3)},
		{"bytes that are not TLS", []byte("TCP payload that is not TLS")},
	} {
		t.Run(c.name, func(t *testing.T) {
			data := tlsOverTCP(40000, 443, c.payload)
			ls := decode(data, layers.LinkTypeEthernet)
			if len(ls) != 4 {
				t.Fatalf("layers = %d, want 4", len(ls))
			}
			m, ok := ls[3].(*Message)
			if !ok || m.LayerType() != layers.LayerTypeTLS || !bytes.Equal(m.LayerContents(), c.payload) {
				t.Errorf("layer = %#v, want the TLS layer of this package over %d bytes", ls[3], len(c.payload))
			}
		})
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/prototree/ -run 'TestTLS'`

Expected: FAIL。`TestTLS` 报 `the trees differ from testdata/tls.json`，第一个差异在 "Several handshake messages in one record"：TLS 节点没有 `show`，也没有子节点（解码器还没登记）。

- [ ] **Step 3: 实现名字表和记录层**

`internal/prototree/tls_tables.go`（完整文件）：

```go
package prototree

// The name tables of the TLS dissector of Wireshark (packet-tls-utils.c); a value a table does not hold is shown as
// "Unknown (value)".
var tlsContentTypes = map[uint8]string{
	0x14: "Change Cipher Spec",
	0x15: "Alert",
	0x16: "Handshake",
	0x17: "Application Data",
	0x18: "Heartbeat",
	0x19: "Connection ID",
}

var tlsAlertLevels = map[uint8]string{
	0x01: "Warning",
	0x02: "Fatal",
}

var tlsAlertDescriptions = map[uint8]string{
	0x00: "Close Notify",
	0x01: "End of Early Data",
	0x0a: "Unexpected Message",
	0x14: "Bad Record MAC",
	0x15: "Decryption Failed",
	0x16: "Record Overflow",
	0x1e: "Decompression Failure",
	0x28: "Handshake Failure",
	0x29: "No Certificate",
	0x2a: "Bad Certificate",
	0x2b: "Unsupported Certificate",
	0x2c: "Certificate Revoked",
	0x2d: "Certificate Expired",
	0x2e: "Certificate Unknown",
	0x2f: "Illegal Parameter",
	0x30: "Unknown CA",
	0x31: "Access Denied",
	0x32: "Decode Error",
	0x33: "Decrypt Error",
	0x3c: "Export Restriction",
	0x46: "Protocol Version",
	0x47: "Insufficient Security",
	0x50: "Internal Error",
	0x56: "Inappropriate Fallback",
	0x5a: "User Canceled",
	0x64: "No Renegotiation",
	0x6d: "Missing Extension",
	0x6e: "Unsupported Extension",
	0x6f: "Certificate Unobtainable",
	0x70: "Unrecognized Name",
	0x71: "Bad Certificate Status Response",
	0x72: "Bad Certificate Hash Value",
	0x73: "Unknown PSK Identity",
	0x74: "Certificate Required",
	0x78: "No application Protocol",
	0x79: "ECH Required",
}

var tlsHandshakeTypes = map[uint8]string{
	0x00: "Hello Request",
	0x01: "Client Hello",
	0x02: "Server Hello",
	0x03: "Hello Verify Request",
	0x04: "New Session Ticket",
	0x05: "End of Early Data",
	0x06: "Hello Retry Request",
	0x08: "Encrypted Extensions",
	0x0b: "Certificate",
	0x0c: "Server Key Exchange",
	0x0d: "Certificate Request",
	0x0e: "Server Hello Done",
	0x0f: "Certificate Verify",
	0x10: "Client Key Exchange",
	0x14: "Finished",
	0x15: "Client Certificate URL",
	0x16: "Certificate Status",
	0x17: "Supplemental Data",
	0x18: "Key Update",
	0x19: "Compressed Certificate",
	0x43: "Encrypted Extensions",
}

var tlsVersions = map[uint16]string{
	0x0002: "SSL 2.0",
	0x0300: "SSL 3.0",
	0x0301: "TLS 1.0",
	0x0101: "TLCP",
	0x0302: "TLS 1.1",
	0x0303: "TLS 1.2",
	0x0304: "TLS 1.3",
	0x7f0e: "TLS 1.3 (draft 14)",
	0x7f0f: "TLS 1.3 (draft 15)",
	0x7f10: "TLS 1.3 (draft 16)",
	0x7f11: "TLS 1.3 (draft 17)",
	0x7f12: "TLS 1.3 (draft 18)",
	0x7f13: "TLS 1.3 (draft 19)",
	0x7f14: "TLS 1.3 (draft 20)",
	0x7f15: "TLS 1.3 (draft 21)",
	0x7f16: "TLS 1.3 (draft 22)",
	0x7f17: "TLS 1.3 (draft 23)",
	0x7f18: "TLS 1.3 (draft 24)",
	0x7f19: "TLS 1.3 (draft 25)",
	0x7f1a: "TLS 1.3 (draft 26)",
	0x7f1b: "TLS 1.3 (draft 27)",
	0x7f1c: "TLS 1.3 (draft 28)",
	0xfb17: "TLS 1.3 (Facebook draft 23)",
	0xfb1a: "TLS 1.3 (Facebook draft 26)",
	0x0a0a: "Reserved (GREASE)",
	0x1a1a: "Reserved (GREASE)",
	0x2a2a: "Reserved (GREASE)",
	0x3a3a: "Reserved (GREASE)",
	0x4a4a: "Reserved (GREASE)",
	0x5a5a: "Reserved (GREASE)",
	0x6a6a: "Reserved (GREASE)",
	0x7a7a: "Reserved (GREASE)",
	0x8a8a: "Reserved (GREASE)",
	0x9a9a: "Reserved (GREASE)",
	0xaaaa: "Reserved (GREASE)",
	0xbaba: "Reserved (GREASE)",
	0xcaca: "Reserved (GREASE)",
	0xdada: "Reserved (GREASE)",
	0xeaea: "Reserved (GREASE)",
	0xfafa: "Reserved (GREASE)",
}

var tlsVersionShortNames = map[uint16]string{
	0x0002: "SSLv2",
	0x0300: "SSLv3",
	0x0301: "TLSv1",
	0x0101: "TLCP",
	0x0302: "TLSv1.1",
	0x0303: "TLSv1.2",
	0x0304: "TLSv1.3",
}

var tlsGroups = map[uint16]string{
	0x0001: "sect163k1",
	0x0002: "sect163r1",
	0x0003: "sect163r2",
	0x0004: "sect193r1",
	0x0005: "sect193r2",
	0x0006: "sect233k1",
	0x0007: "sect233r1",
	0x0008: "sect239k1",
	0x0009: "sect283k1",
	0x000a: "sect283r1",
	0x000b: "sect409k1",
	0x000c: "sect409r1",
	0x000d: "sect571k1",
	0x000e: "sect571r1",
	0x000f: "secp160k1",
	0x0010: "secp160r1",
	0x0011: "secp160r2",
	0x0012: "secp192k1",
	0x0013: "secp192r1",
	0x0014: "secp224k1",
	0x0015: "secp224r1",
	0x0016: "secp256k1",
	0x0017: "secp256r1",
	0x0018: "secp384r1",
	0x0019: "secp521r1",
	0x001a: "brainpoolP256r1",
	0x001b: "brainpoolP384r1",
	0x001c: "brainpoolP512r1",
	0x001d: "x25519",
	0x001e: "x448",
	0x001f: "brainpoolP256r1tls13",
	0x0020: "brainpoolP384r1tls13",
	0x0021: "brainpoolP512r1tls13",
	0x0022: "GC256A",
	0x0023: "GC256B",
	0x0024: "GC256C",
	0x0025: "GC256D",
	0x0026: "GC512A",
	0x0027: "GC512B",
	0x0028: "GC512C",
	0x0029: "curveSM2",
	0x0100: "ffdhe2048",
	0x0101: "ffdhe3072",
	0x0102: "ffdhe4096",
	0x0103: "ffdhe6144",
	0x0104: "ffdhe8192",
	0x0200: "MLKEM512",
	0x0201: "MLKEM768",
	0x0202: "MLKEM1024",
	0x0a0a: "Reserved (GREASE)",
	0x11eb: "SecP256r1MLKEM768",
	0x11ec: "X25519MLKEM768",
	0x11ed: "SecP384r1MLKEM1024",
	0x1a1a: "Reserved (GREASE)",
	0x2a2a: "Reserved (GREASE)",
	0x3a3a: "Reserved (GREASE)",
	0x4a4a: "Reserved (GREASE)",
	0x5a5a: "Reserved (GREASE)",
	0x6399: "X25519Kyber768Draft00 (OBSOLETE)",
	0x639a: "SecP256r1Kyber768Draft00 (OBSOLETE)",
	0x6a6a: "Reserved (GREASE)",
	0x7a7a: "Reserved (GREASE)",
	0x8a8a: "Reserved (GREASE)",
	0x9a9a: "Reserved (GREASE)",
	0xaaaa: "Reserved (GREASE)",
	0xbaba: "Reserved (GREASE)",
	0xcaca: "Reserved (GREASE)",
	0xdada: "Reserved (GREASE)",
	0xeaea: "Reserved (GREASE)",
	0xfafa: "Reserved (GREASE)",
	0xff01: "arbitrary_explicit_prime_curves",
	0xff02: "arbitrary_explicit_char2_curves",
	0x2f00: "p256_frodo640aes",
	0x2f01: "p256_frodo640shake",
	0x2f02: "p384_frodo976aes",
	0x0203: "frodo976shake",
	0x2f03: "p384_frodo976shake",
	0x0204: "frodo1344aes",
	0x2f04: "p521_frodo1344aes",
	0x0205: "frodo1344shake",
	0x2f05: "p521_frodo1344shake",
	0x023a: "kyber512",
	0x2f3a: "p256_kyber512",
	0x023c: "kyber768",
	0x2f3c: "p384_kyber768",
	0x023d: "kyber1024",
	0x2f3d: "p521_kyber1024",
	0x0214: "ntru_hps2048509",
	0x2f14: "p256_ntru_hps2048509",
	0x0215: "ntru_hps2048677",
	0x2f15: "p384_ntru_hps2048677",
	0x0216: "ntru_hps4096821",
	0x2f16: "p521_ntru_hps4096821",
	0x0245: "ntru_hps40961229",
	0x2f45: "p521_ntru_hps40961229",
	0x0217: "ntru_hrss701",
	0x2f17: "p384_ntru_hrss701",
	0x0246: "ntru_hrss1373",
	0x2f46: "p521_ntru_hrss1373",
	0x0218: "lightsaber",
	0x2f18: "p256_lightsaber",
	0x0219: "saber",
	0x2f19: "p384_saber",
	0x021a: "firesaber",
	0x2f1a: "p521_firesaber",
	0x021b: "sidhp434",
	0x2f1b: "p256_sidhp434",
	0x021c: "sidhp503",
	0x2f1c: "p256_sidhp503",
	0x021d: "sidhp610",
	0x2f1d: "p384_sidhp610",
	0x021e: "sidhp751",
	0x2f1e: "p521_sidhp751",
	0x021f: "sikep434",
	0x2f1f: "p256_sikep434",
	0x0220: "sikep503",
	0x2f20: "p256_sikep503",
	0x0221: "sikep610",
	0x2f21: "p384_sikep610",
	0x0222: "sikep751",
	0x2f22: "p521_sikep751",
	0x0238: "bikel1",
	0x2f38: "p256_bikel1",
	0x023b: "bikel3",
	0x2f3b: "p384_bikel3",
	0x023e: "kyber90s512",
	0x2f3e: "p256_kyber90s512",
	0x023f: "kyber90s768",
	0x2f3f: "p384_kyber90s768",
	0x0240: "kyber90s1024",
	0x2f40: "p521_kyber90s1024",
	0x022c: "hqc128",
	0x2f2c: "p256_hqc128",
	0x022d: "hqc192",
	0x2f2d: "p384_hqc192",
	0x022e: "hqc256",
	0x2f2e: "p521_hqc256",
	0x022f: "ntrulpr653",
	0x2f2f: "p256_ntrulpr653",
	0x0230: "ntrulpr761",
	0x2f43: "p256_ntrulpr761",
	0x0231: "ntrulpr857",
	0x2f31: "p384_ntrulpr857",
	0x0241: "ntrulpr1277",
	0x2f41: "p521_ntrulpr1277",
	0x0232: "sntrup653",
	0x2f32: "p256_sntrup653",
	0x0233: "sntrup761",
	0x2f44: "p256_sntrup761",
	0x0234: "sntrup857",
	0x2f34: "p384_sntrup857",
	0x0242: "sntrup1277",
	0x2f42: "p521_sntrup1277",
	0xfe30: "X25519Kyber512Draft00 (OBSOLETE)",
	0xfe31: "X25519Kyber768Draft00 (OBSOLETE)",
}

var tlsCipherSuites = map[uint16]string{
	0x0000: "TLS_NULL_WITH_NULL_NULL",
	0x0001: "TLS_RSA_WITH_NULL_MD5",
	0x0002: "TLS_RSA_WITH_NULL_SHA",
	0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
	0x0004: "TLS_RSA_WITH_RC4_128_MD5",
	0x0005: "TLS_RSA_WITH_RC4_128_SHA",
	0x0006: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
	0x0007: "TLS_RSA_WITH_IDEA_CBC_SHA",
	0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
	0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
	0x000a: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
	0x000b: "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA",
	0x000c: "TLS_DH_DSS_WITH_DES_CBC_SHA",
	0x000d: "TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA",
	0x000e: "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA",
	0x000f: "TLS_DH_RSA_WITH_DES_CBC_SHA",
	0x0010: "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA",
	0x0011: "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
	0x0012: "TLS_DHE_DSS_WITH_DES_CBC_SHA",
	0x0013: "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
	0x0014: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
	0x0015: "TLS_DHE_RSA_WITH_DES_CBC_SHA",
	0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
	0x0017: "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5",
	0x0018: "TLS_DH_anon_WITH_RC4_128_MD5",
	0x0019: "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA",
	0x001a: "TLS_DH_anon_WITH_DES_CBC_SHA",
	0x001b: "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
	0x001c: "SSL_FORTEZZA_KEA_WITH_NULL_SHA",
	0x001d: "SSL_FORTEZZA_KEA_WITH_FORTEZZA_CBC_SHA",
	0x001e: "SSL_FORTEZZA_KEA_WITH_RC4_128_SHA",
	0x001f: "TLS_KRB5_WITH_3DES_EDE_CBC_SHA",
	0x0020: "TLS_KRB5_WITH_RC4_128_SHA",
	0x0021: "TLS_KRB5_WITH_IDEA_CBC_SHA",
	0x0022: "TLS_KRB5_WITH_DES_CBC_MD5",
	0x0023: "TLS_KRB5_WITH_3DES_EDE_CBC_MD5",
	0x0024: "TLS_KRB5_WITH_RC4_128_MD5",
	0x0025: "TLS_KRB5_WITH_IDEA_CBC_MD5",
	0x0026: "TLS_KRB5_EXPORT_WITH_DES_CBC_40_SHA",
	0x0027: "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_SHA",
	0x0028: "TLS_KRB5_EXPORT_WITH_RC4_40_SHA",
	0x0029: "TLS_KRB5_EXPORT_WITH_DES_CBC_40_MD5",
	0x002a: "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_MD5",
	0x002b: "TLS_KRB5_EXPORT_WITH_RC4_40_MD5",
	0x002c: "TLS_PSK_WITH_NULL_SHA",
	0x002d: "TLS_DHE_PSK_WITH_NULL_SHA",
	0x002e: "TLS_RSA_PSK_WITH_NULL_SHA",
	0x002f: "TLS_RSA_WITH_AES_128_CBC_SHA",
	0x0030: "TLS_DH_DSS_WITH_AES_128_CBC_SHA",
	0x0031: "TLS_DH_RSA_WITH_AES_128_CBC_SHA",
	0x0032: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA",
	0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
	0x0034: "TLS_DH_anon_WITH_AES_128_CBC_SHA",
	0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
	0x0036: "TLS_DH_DSS_WITH_AES_256_CBC_SHA",
	0x0037: "TLS_DH_RSA_WITH_AES_256_CBC_SHA",
	0x0038: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA",
	0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
	0x003a: "TLS_DH_anon_WITH_AES_256_CBC_SHA",
	0x003b: "TLS_RSA_WITH_NULL_SHA256",
	0x003c: "TLS_RSA_WITH_AES_128_CBC_SHA256",
	0x003d: "TLS_RSA_WITH_AES_256_CBC_SHA256",
	0x003e: "TLS_DH_DSS_WITH_AES_128_CBC_SHA256",
	0x003f: "TLS_DH_RSA_WITH_AES_128_CBC_SHA256",
	0x0040: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256",
	0x0041: "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
	0x0042: "TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA",
	0x0043: "TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA",
	0x0044: "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA",
	0x0045: "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA",
	0x0046: "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA",
	0x0060: "TLS_RSA_EXPORT1024_WITH_RC4_56_MD5",
	0x0061: "TLS_RSA_EXPORT1024_WITH_RC2_CBC_56_MD5",
	0x0062: "TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA",
	0x0063: "TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA",
	0x0064: "TLS_RSA_EXPORT1024_WITH_RC4_56_SHA",
	0x0065: "TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA",
	0x0066: "TLS_DHE_DSS_WITH_RC4_128_SHA",
	0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
	0x0068: "TLS_DH_DSS_WITH_AES_256_CBC_SHA256",
	0x0069: "TLS_DH_RSA_WITH_AES_256_CBC_SHA256",
	0x006a: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256",
	0x006b: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
	0x006c: "TLS_DH_anon_WITH_AES_128_CBC_SHA256",
	0x006d: "TLS_DH_anon_WITH_AES_256_CBC_SHA256",
	0x0080: "TLS_GOSTR341094_WITH_28147_CNT_IMIT",
	0x0081: "TLS_GOSTR341001_WITH_28147_CNT_IMIT",
	0x0082: "TLS_GOSTR341094_WITH_NULL_GOSTR3411",
	0x0083: "TLS_GOSTR341001_WITH_NULL_GOSTR3411",
	0x0084: "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
	0x0085: "TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA",
	0x0086: "TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA",
	0x0087: "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA",
	0x0088: "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA",
	0x0089: "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA",
	0x008a: "TLS_PSK_WITH_RC4_128_SHA",
	0x008b: "TLS_PSK_WITH_3DES_EDE_CBC_SHA",
	0x008c: "TLS_PSK_WITH_AES_128_CBC_SHA",
	0x008d: "TLS_PSK_WITH_AES_256_CBC_SHA",
	0x008e: "TLS_DHE_PSK_WITH_RC4_128_SHA",
	0x008f: "TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA",
	0x0090: "TLS_DHE_PSK_WITH_AES_128_CBC_SHA",
	0x0091: "TLS_DHE_PSK_WITH_AES_256_CBC_SHA",
	0x0092: "TLS_RSA_PSK_WITH_RC4_128_SHA",
	0x0093: "TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA",
	0x0094: "TLS_RSA_PSK_WITH_AES_128_CBC_SHA",
	0x0095: "TLS_RSA_PSK_WITH_AES_256_CBC_SHA",
	0x0096: "TLS_RSA_WITH_SEED_CBC_SHA",
	0x0097: "TLS_DH_DSS_WITH_SEED_CBC_SHA",
	0x0098: "TLS_DH_RSA_WITH_SEED_CBC_SHA",
	0x0099: "TLS_DHE_DSS_WITH_SEED_CBC_SHA",
	0x009a: "TLS_DHE_RSA_WITH_SEED_CBC_SHA",
	0x009b: "TLS_DH_anon_WITH_SEED_CBC_SHA",
	0x009c: "TLS_RSA_WITH_AES_128_GCM_SHA256",
	0x009d: "TLS_RSA_WITH_AES_256_GCM_SHA384",
	0x009e: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
	0x009f: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
	0x00a0: "TLS_DH_RSA_WITH_AES_128_GCM_SHA256",
	0x00a1: "TLS_DH_RSA_WITH_AES_256_GCM_SHA384",
	0x00a2: "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256",
	0x00a3: "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",
	0x00a4: "TLS_DH_DSS_WITH_AES_128_GCM_SHA256",
	0x00a5: "TLS_DH_DSS_WITH_AES_256_GCM_SHA384",
	0x00a6: "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
	0x00a7: "TLS_DH_anon_WITH_AES_256_GCM_SHA384",
	0x00a8: "TLS_PSK_WITH_AES_128_GCM_SHA256",
	0x00a9: "TLS_PSK_WITH_AES_256_GCM_SHA384",
	0x00aa: "TLS_DHE_PSK_WITH_AES_128_GCM_SHA256",
	0x00ab: "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384",
	0x00ac: "TLS_RSA_PSK_WITH_AES_128_GCM_SHA256",
	0x00ad: "TLS_RSA_PSK_WITH_AES_256_GCM_SHA384",
	0x00ae: "TLS_PSK_WITH_AES_128_CBC_SHA256",
	0x00af: "TLS_PSK_WITH_AES_256_CBC_SHA384",
	0x00b0: "TLS_PSK_WITH_NULL_SHA256",
	0x00b1: "TLS_PSK_WITH_NULL_SHA384",
	0x00b2: "TLS_DHE_PSK_WITH_AES_128_CBC_SHA256",
	0x00b3: "TLS_DHE_PSK_WITH_AES_256_CBC_SHA384",
	0x00b4: "TLS_DHE_PSK_WITH_NULL_SHA256",
	0x00b5: "TLS_DHE_PSK_WITH_NULL_SHA384",
	0x00b6: "TLS_RSA_PSK_WITH_AES_128_CBC_SHA256",
	0x00b7: "TLS_RSA_PSK_WITH_AES_256_CBC_SHA384",
	0x00b8: "TLS_RSA_PSK_WITH_NULL_SHA256",
	0x00b9: "TLS_RSA_PSK_WITH_NULL_SHA384",
	0x00ba: "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256",
	0x00bb: "TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256",
	0x00bc: "TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256",
	0x00bd: "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256",
	0x00be: "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
	0x00bf: "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256",
	0x00c0: "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256",
	0x00c1: "TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256",
	0x00c2: "TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256",
	0x00c3: "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256",
	0x00c4: "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256",
	0x00c5: "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256",
	0x00c6: "TLS_SM4_GCM_SM3",
	0x00c7: "TLS_SM4_CCM_SM3",
	0x00ff: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
	0x0a0a: "Reserved (GREASE)",
	0x1301: "TLS_AES_128_GCM_SHA256",
	0x1302: "TLS_AES_256_GCM_SHA384",
	0x1303: "TLS_CHACHA20_POLY1305_SHA256",
	0x1304: "TLS_AES_128_CCM_SHA256",
	0x1305: "TLS_AES_128_CCM_8_SHA256",
	0x1a1a: "Reserved (GREASE)",
	0x2a2a: "Reserved (GREASE)",
	0x3a3a: "Reserved (GREASE)",
	0x4a4a: "Reserved (GREASE)",
	0x5600: "TLS_FALLBACK_SCSV",
	0x5a5a: "Reserved (GREASE)",
	0x6a6a: "Reserved (GREASE)",
	0x7a7a: "Reserved (GREASE)",
	0x8a8a: "Reserved (GREASE)",
	0x9a9a: "Reserved (GREASE)",
	0xaaaa: "Reserved (GREASE)",
	0xbaba: "Reserved (GREASE)",
	0xc001: "TLS_ECDH_ECDSA_WITH_NULL_SHA",
	0xc002: "TLS_ECDH_ECDSA_WITH_RC4_128_SHA",
	0xc003: "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA",
	0xc004: "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA",
	0xc005: "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA",
	0xc006: "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
	0xc007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
	0xc008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
	0xc009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
	0xc00a: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
	0xc00b: "TLS_ECDH_RSA_WITH_NULL_SHA",
	0xc00c: "TLS_ECDH_RSA_WITH_RC4_128_SHA",
	0xc00d: "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA",
	0xc00e: "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA",
	0xc00f: "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA",
	0xc010: "TLS_ECDHE_RSA_WITH_NULL_SHA",
	0xc011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
	0xc012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
	0xc013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
	0xc014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
	0xc015: "TLS_ECDH_anon_WITH_NULL_SHA",
	0xc016: "TLS_ECDH_anon_WITH_RC4_128_SHA",
	0xc017: "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",
	0xc018: "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
	0xc019: "TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
	0xc01a: "TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA",
	0xc01b: "TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA",
	0xc01c: "TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA",
	0xc01d: "TLS_SRP_SHA_WITH_AES_128_CBC_SHA",
	0xc01e: "TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA",
	0xc01f: "TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA",
	0xc020: "TLS_SRP_SHA_WITH_AES_256_CBC_SHA",
	0xc021: "TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA",
	0xc022: "TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA",
	0xc023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
	0xc024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
	0xc025: "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256",
	0xc026: "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384",
	0xc027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
	0xc028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
	0xc029: "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256",
	0xc02a: "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384",
	0xc02b: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	0xc02c: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	0xc02d: "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256",
	0xc02e: "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
	0xc02f: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	0xc030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	0xc031: "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256",
	0xc032: "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
	0xc033: "TLS_ECDHE_PSK_WITH_RC4_128_SHA",
	0xc034: "TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA",
	0xc035: "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA",
	0xc036: "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA",
	0xc037: "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256",
	0xc038: "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384",
	0xc039: "TLS_ECDHE_PSK_WITH_NULL_SHA",
	0xc03a: "TLS_ECDHE_PSK_WITH_NULL_SHA256",
	0xc03b: "TLS_ECDHE_PSK_WITH_NULL_SHA384",
	0xc03c: "TLS_RSA_WITH_ARIA_128_CBC_SHA256",
	0xc03d: "TLS_RSA_WITH_ARIA_256_CBC_SHA384",
	0xc03e: "TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256",
	0xc03f: "TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384",
	0xc040: "TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256",
	0xc041: "TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384",
	0xc042: "TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256",
	0xc043: "TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384",
	0xc044: "TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256",
	0xc045: "TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384",
	0xc046: "TLS_DH_anon_WITH_ARIA_128_CBC_SHA256",
	0xc047: "TLS_DH_anon_WITH_ARIA_256_CBC_SHA384",
	0xc048: "TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256",
	0xc049: "TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384",
	0xc04a: "TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256",
	0xc04b: "TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384",
	0xc04c: "TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256",
	0xc04d: "TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384",
	0xc04e: "TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256",
	0xc04f: "TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384",
	0xc050: "TLS_RSA_WITH_ARIA_128_GCM_SHA256",
	0xc051: "TLS_RSA_WITH_ARIA_256_GCM_SHA384",
	0xc052: "TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256",
	0xc053: "TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384",
	0xc054: "TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256",
	0xc055: "TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384",
	0xc056: "TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256",
	0xc057: "TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384",
	0xc058: "TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256",
	0xc059: "TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384",
	0xc05a: "TLS_DH_anon_WITH_ARIA_128_GCM_SHA256",
	0xc05b: "TLS_DH_anon_WITH_ARIA_256_GCM_SHA384",
	0xc05c: "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256",
	0xc05d: "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384",
	0xc05e: "TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256",
	0xc05f: "TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384",
	0xc060: "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",
	0xc061: "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384",
	0xc062: "TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256",
	0xc063: "TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384",
	0xc064: "TLS_PSK_WITH_ARIA_128_CBC_SHA256",
	0xc065: "TLS_PSK_WITH_ARIA_256_CBC_SHA384",
	0xc066: "TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256",
	0xc067: "TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384",
	0xc068: "TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256",
	0xc069: "TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384",
	0xc06a: "TLS_PSK_WITH_ARIA_128_GCM_SHA256",
	0xc06b: "TLS_PSK_WITH_ARIA_256_GCM_SHA384",
	0xc06c: "TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256",
	0xc06d: "TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384",
	0xc06e: "TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256",
	0xc06f: "TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384",
	0xc070: "TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256",
	0xc071: "TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384",
	0xc072: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
	0xc073: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",
	0xc074: "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
	0xc075: "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",
	0xc076: "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
	0xc077: "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384",
	0xc078: "TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256",
	0xc079: "TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384",
	0xc07a: "TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256",
	0xc07b: "TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384",
	0xc07c: "TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",
	0xc07d: "TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384",
	0xc07e: "TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256",
	0xc07f: "TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384",
	0xc080: "TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256",
	0xc081: "TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384",
	0xc082: "TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256",
	0xc083: "TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384",
	0xc084: "TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256",
	0xc085: "TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384",
	0xc086: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",
	0xc087: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",
	0xc088: "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",
	0xc089: "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",
	0xc08a: "TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",
	0xc08b: "TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384",
	0xc08c: "TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256",
	0xc08d: "TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384",
	0xc08e: "TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256",
	0xc08f: "TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384",
	0xc090: "TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256",
	0xc091: "TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384",
	0xc092: "TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256",
	0xc093: "TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384",
	0xc094: "TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256",
	0xc095: "TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384",
	0xc096: "TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256",
	0xc097: "TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384",
	0xc098: "TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256",
	0xc099: "TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384",
	0xc09a: "TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256",
	0xc09b: "TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384",
	0xc09c: "TLS_RSA_WITH_AES_128_CCM",
	0xc09d: "TLS_RSA_WITH_AES_256_CCM",
	0xc09e: "TLS_DHE_RSA_WITH_AES_128_CCM",
	0xc09f: "TLS_DHE_RSA_WITH_AES_256_CCM",
	0xc0a0: "TLS_RSA_WITH_AES_128_CCM_8",
	0xc0a1: "TLS_RSA_WITH_AES_256_CCM_8",
	0xc0a2: "TLS_DHE_RSA_WITH_AES_128_CCM_8",
	0xc0a3: "TLS_DHE_RSA_WITH_AES_256_CCM_8",
	0xc0a4: "TLS_PSK_WITH_AES_128_CCM",
	0xc0a5: "TLS_PSK_WITH_AES_256_CCM",
	0xc0a6: "TLS_DHE_PSK_WITH_AES_128_CCM",
	0xc0a7: "TLS_DHE_PSK_WITH_AES_256_CCM",
	0xc0a8: "TLS_PSK_WITH_AES_128_CCM_8",
	0xc0a9: "TLS_PSK_WITH_AES_256_CCM_8",
	0xc0aa: "TLS_PSK_DHE_WITH_AES_128_CCM_8",
	0xc0ab: "TLS_PSK_DHE_WITH_AES_256_CCM_8",
	0xc0ac: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
	0xc0ad: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
	0xc0ae: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
	0xc0af: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
	0xc0b0: "TLS_ECCPWD_WITH_AES_128_GCM_SHA256",
	0xc0b1: "TLS_ECCPWD_WITH_AES_256_GCM_SHA384",
	0xc0b2: "TLS_ECCPWD_WITH_AES_128_CCM_SHA256",
	0xc0b3: "TLS_ECCPWD_WITH_AES_256_CCM_SHA384",
	0xc0b4: "TLS_SHA256_SHA256",
	0xc0b5: "TLS_SHA384_SHA384",
	0xc0ff: "TLS_ECJPAKE_WITH_AES_128_CCM_8",
	0xc100: "TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC",
	0xc101: "TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC",
	0xc102: "TLS_GOSTR341112_256_WITH_28147_CNT_IMIT",
	0xc103: "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L",
	0xc104: "TLS_GOSTR341112_256_WITH_MAGMA_MGM_L",
	0xc105: "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S",
	0xc106: "TLS_GOSTR341112_256_WITH_MAGMA_MGM_S",
	0xcaca: "Reserved (GREASE)",
	0xcc13: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
	0xcc14: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
	0xcc15: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
	0xcca8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
	0xcca9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
	0xccaa: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
	0xccab: "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256",
	0xccac: "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
	0xccad: "TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
	0xccae: "TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256",
	0xd001: "TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256",
	0xd002: "TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384",
	0xd003: "TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256",
	0xd005: "TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256",
	0xdada: "Reserved (GREASE)",
	0xe001: "ECDHE_SM1_SM3",
	0xe003: "ECC_SM1_SM3",
	0xe005: "IBSDH_SM1_SM3",
	0xe007: "IBC_SM1_SM3",
	0xe009: "RSA_SM1_SM3",
	0xe00a: "RSA_SM1_SHA1",
	0xe011: "ECDHE_SM4_CBC_SM3",
	0xe013: "ECC_SM4_CBC_SM3",
	0xe015: "IBSDH_SM4_CBC_SM3",
	0xe017: "IBC_SM4_CBC_SM3",
	0xe019: "RSA_SM4_CBC_SM3",
	0xe01a: "RSA_SM4_CBC_SHA1",
	0xe01c: "RSA_SM4_CBC_SHA256",
	0xe051: "ECDHE_SM4_GCM_SM3",
	0xe053: "ECC_SM4_GCM_SM3",
	0xe055: "IBSDH_SM4_GCM_SM3",
	0xe057: "IBC_SM4_GCM_SM3",
	0xe059: "RSA_SM4_GCM_SM3",
	0xe05a: "RSA_SM4_GCM_SHA256",
	0xe410: "TLS_RSA_WITH_ESTREAM_SALSA20_SHA1",
	0xe411: "TLS_RSA_WITH_SALSA20_SHA1",
	0xe412: "TLS_ECDHE_RSA_WITH_ESTREAM_SALSA20_SHA1",
	0xe413: "TLS_ECDHE_RSA_WITH_SALSA20_SHA1",
	0xe414: "TLS_ECDHE_ECDSA_WITH_ESTREAM_SALSA20_SHA1",
	0xe415: "TLS_ECDHE_ECDSA_WITH_SALSA20_SHA1",
	0xe416: "TLS_PSK_WITH_ESTREAM_SALSA20_SHA1",
	0xe417: "TLS_PSK_WITH_SALSA20_SHA1",
	0xe418: "TLS_ECDHE_PSK_WITH_ESTREAM_SALSA20_SHA1",
	0xe419: "TLS_ECDHE_PSK_WITH_SALSA20_SHA1",
	0xe41a: "TLS_RSA_PSK_WITH_ESTREAM_SALSA20_SHA1",
	0xe41b: "TLS_RSA_PSK_WITH_SALSA20_SHA1",
	0xe41c: "TLS_DHE_PSK_WITH_ESTREAM_SALSA20_SHA1",
	0xe41d: "TLS_DHE_PSK_WITH_SALSA20_SHA1",
	0xe41e: "TLS_DHE_RSA_WITH_ESTREAM_SALSA20_SHA1",
	0xe41f: "TLS_DHE_RSA_WITH_SALSA20_SHA1",
	0xeaea: "Reserved (GREASE)",
	0xfafa: "Reserved (GREASE)",
	0xfefe: "SSL_RSA_FIPS_WITH_DES_CBC_SHA",
	0xfeff: "SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA",
	0xff85: "TLS_GOSTR341112_256_WITH_28147_CNT_IMIT",
	0xffe0: "SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA",
	0xffe1: "SSL_RSA_FIPS_WITH_DES_CBC_SHA",
}

var tlsExtensionTypes = map[uint16]string{
	0x0000: "server_name",
	0x0001: "max_fragment_length",
	0x0002: "client_certificate_url",
	0x0003: "trusted_ca_keys",
	0x0004: "truncated_hmac",
	0x0005: "status_request",
	0x0006: "user_mapping",
	0x0007: "client_authz",
	0x0008: "server_authz",
	0x0009: "cert_type",
	0x000a: "supported_groups",
	0x000b: "ec_point_formats",
	0x000c: "srp",
	0x000d: "signature_algorithms",
	0x000e: "use_srtp",
	0x000f: "heartbeat",
	0x0010: "application_layer_protocol_negotiation",
	0x0011: "status_request_v2",
	0x0012: "signed_certificate_timestamp",
	0x0013: "client_certificate_type",
	0x0014: "server_certificate_type",
	0x0015: "padding",
	0x0016: "encrypt_then_mac",
	0x0017: "extended_master_secret",
	0x0018: "token_binding",
	0x0019: "cached_info",
	0x001b: "compress_certificate",
	0x001c: "record_size_limit",
	0x0022: "delegated_credentials",
	0x0023: "session_ticket",
	0x0028: "Reserved (key_share)",
	0x0029: "pre_shared_key",
	0x002a: "early_data",
	0x002b: "supported_versions",
	0x002c: "cookie",
	0x002d: "psk_key_exchange_modes",
	0x002e: "Reserved (ticket_early_data_info)",
	0x002f: "certificate_authorities",
	0x0030: "oid_filters",
	0x0031: "post_handshake_auth",
	0x0032: "signature_algorithms_cert",
	0x0033: "key_share",
	0x0034: "transparency_info",
	0x0035: "connection_id (deprecated)",
	0x0036: "connection_id",
	0x0037: "external_id_hash",
	0x0038: "external_session_id",
	0x0039: "quic_transport_parameters",
	0x003a: "ticket_request",
	0x003b: "dnssec_chain",
	0x0a0a: "Reserved (GREASE)",
	0x1a1a: "Reserved (GREASE)",
	0x2a2a: "Reserved (GREASE)",
	0x3374: "next_protocol_negotiation",
	0x3a3a: "Reserved (GREASE)",
	0x4469: "application_settings_old",
	0x44cd: "application_settings",
	0x4a4a: "Reserved (GREASE)",
	0x5a5a: "Reserved (GREASE)",
	0x6a6a: "Reserved (GREASE)",
	0x754f: "channel_id_old",
	0x7550: "channel_id",
	0xff01: "renegotiation_info",
	0x7a7a: "Reserved (GREASE)",
	0x8a8a: "Reserved (GREASE)",
	0x9a9a: "Reserved (GREASE)",
	0xaaaa: "Reserved (GREASE)",
	0xbaba: "Reserved (GREASE)",
	0xcaca: "Reserved (GREASE)",
	0xdada: "Reserved (GREASE)",
	0xeaea: "Reserved (GREASE)",
	0xfafa: "Reserved (GREASE)",
	0xffa5: "quic_transport_parameters (drafts version)",
	0xffce: "encrypted_server_name",
	0xfe0d: "encrypted_client_hello",
	0xfd00: "ech_outer_extensions",
}
```

`internal/prototree/tls.go`（完整文件）：

```go
package prototree

import (
	"fmt"
	"strings"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

func init() {
	decoders[layers.LayerTypeTLS] = decodeTLS
}

// tlsReader reads the records of a TLS layer and collects the entries of its Info column.
type tlsReader struct {
	b    *builder
	info []string
}

func decodeTLS(b *builder) {
	r := &tlsReader{b: b}
	for at := 0; at < len(b.buf) && b.ok(); {
		if !b.has(at, 5) {
			break
		}
		typ, version, size := b.u8(at), b.u16(at+1), int(b.u16(at+3))
		if _, known := tlsContentTypes[typ]; !known {
			// Bytes that do not start with a content type are not a record this decoder can read; they are often
			// the rest of a record the segment before this one started. Wireshark shows them as a whole, without
			// a record header, and so does this.
			unknown := b.add(b.node, &model.Node{Name: "Unknown Record"}, at, len(b.buf)-at)
			raw := b.buf[at:]
			b.field(unknown, at, len(raw), "TLS segment data", "tls.segment.data", blob(raw), blob(raw))
			r.info = append(r.info, "Unknown Record")
			break
		}
		rec := b.add(b.node, &model.Node{Name: "Record Layer", Field: "tls.record"}, at, min(at+5+size, len(b.buf))-at)
		b.field(rec, at, 1, "Content Type", "tls.record.content_type", dec(typ), named(tlsContentTypes, typ, dec(typ)))
		b.field(rec, at+1, 2, "Version", "tls.record.version", hexOf(version, 4), named(tlsVersions, version, hexOf(version, 4)))
		b.field(rec, at+3, 2, "Length", "tls.record.length", dec(size), dec(size))
		r.record(rec, at+5, at+5+size, typ, version)
		at += 5 + size
	}
	b.node.Show = strings.Join(r.info, ", ")
}

// record fills the node of the record whose body is [at, end) and labels it.
func (r *tlsReader) record(rec *model.Node, at, end int, typ uint8, version uint16) {
	b := r.b
	name := tlsContentTypes[typ]
	detail := name
	switch {
	case end > len(b.buf):
		// The end of the segment cuts the record. Wireshark shows the bytes and waits for the rest; without
		// reassembly there is nothing to say about the record in the Info column.
		r.segmentData(rec, at, end)
	case typ == 20:
		detail = "Change Cipher Spec Protocol: Change Cipher Spec"
		if end > at {
			raw := b.buf[at : at+1]
			b.field(rec, at, 1, "Change Cipher Spec Message", "tls.change_cipher_spec", colonHex(raw), colonHex(raw))
		}
		r.info = append(r.info, "Change Cipher Spec")
	case typ == 21:
		detail = r.alert(rec, at, end-at)
	case typ == 22:
		detail = r.handshake(rec, at, end, version)
	case typ == 23:
		detail = "Application Data Protocol: Application Data"
		raw := b.buf[at:end]
		b.field(rec, at, end-at, "Encrypted Application Data", "tls.app_data", blob(raw), blob(raw))
		r.info = append(r.info, "Application Data")
	default:
		// Heartbeat and Connection ID are not read.
		r.segmentData(rec, at, end)
		r.info = append(r.info, name)
	}
	short, ok := tlsVersionShortNames[version]
	if !ok {
		short = "TLS"
	}
	rec.Show = short + " Record Layer: " + detail
}

// segmentData adds the bytes that are not read to the record.
func (r *tlsReader) segmentData(rec *model.Node, at, end int) {
	end = min(end, len(r.b.buf))
	if end > at {
		raw := r.b.buf[at:end]
		r.b.field(rec, at, end-at, "TLS segment data", "tls.segment.data", blob(raw), blob(raw))
	}
}

func (r *tlsReader) alert(rec *model.Node, at, size int) string {
	b := r.b
	al := b.add(rec, &model.Node{Name: "Alert Message", Field: "tls.alert_message"}, at, size)
	if size != 2 {
		al.Show = "Alert Message: Encrypted Alert"
		r.info = append(r.info, "Encrypted Alert")
		return "Encrypted Alert"
	}
	level, desc := b.u8(at), b.u8(at+1)
	b.field(al, at, 1, "Level", "tls.alert_message.level", dec(level), named(tlsAlertLevels, level, dec(level)))
	b.field(al, at+1, 1, "Description", "tls.alert_message.desc", dec(desc), named(tlsAlertDescriptions, desc, dec(desc)))
	text := fmt.Sprintf("Alert (Level: %s, Description: %s)", alertName(tlsAlertLevels, level), alertName(tlsAlertDescriptions, desc))
	r.info = append(r.info, text)
	return text
}

// handshake reads the handshake messages of the record body [at, end) and returns what the record is labelled with.
func (r *tlsReader) handshake(rec *model.Node, at, end int, version uint16) string {
	b := r.b
	label, count := "", 0
	for at < end {
		typ := b.u8(at)
		name, known := tlsHandshakeTypes[typ]
		size := 0
		if end-at >= 4 {
			size = r.u24(at + 1)
		}
		fits := end-at >= 4 && at+4+size <= end
		switch {
		case count == 0 && (!known || size >= 0x10000 || (end-at >= 16 && r.zero5(at))):
			// Wireshark takes a handshake record whose first message it cannot make sense of for an encrypted one:
			// one of a type it does not know, of 64 KiB and more, or one that starts with two empty hello requests.
			b.add(rec, &model.Node{Name: "Handshake Protocol", Field: "tls.handshake", Show: "Handshake Protocol: Encrypted Handshake Message"}, at, end-at)
			r.info = append(r.info, "Encrypted Handshake Message")
			return "Handshake Protocol: Encrypted Handshake Message"
		case !fits:
			// The message goes on in another record; without reassembly all there is to show is that it starts here.
			if !known {
				name = "Encrypted Handshake Message"
			}
			b.add(rec, &model.Node{Name: "Handshake Protocol", Field: "tls.handshake", Show: "Handshake Protocol: " + name + " (fragment)"}, at, end-at)
			if count == 0 {
				label = name + " (fragment)"
				r.info = append(r.info, "["+name+" Fragment]")
			} else {
				label = "Multiple Handshake Messages"
			}
			return "Handshake Protocol: " + label
		case !known:
			// Wireshark leaves out a message of an unknown type that follows another one.
			at += 4 + size
			continue
		}
		node := b.add(rec, &model.Node{Name: "Handshake Protocol", Field: "tls.handshake", Show: "Handshake Protocol: " + name}, at, 4+size)
		b.field(node, at, 1, "Handshake Type", "tls.handshake.type", dec(typ), named(tlsHandshakeTypes, typ, dec(typ)))
		b.field(node, at+1, 3, "Length", "tls.handshake.length", dec(size), dec(size))
		r.info = append(r.info, name)
		switch typ {
		case 1:
			r.clientHello(node, at+4, at+4+size, version)
		case 2:
			r.serverHello(node, at+4, at+4+size, version)
		case 11:
			r.certificate(node, at+4, at+4+size)
		}
		count++
		label = name
		if count > 1 {
			label = "Multiple Handshake Messages"
		}
		at += 4 + size
		if !b.ok() {
			break
		}
	}
	if label == "" {
		return "Handshake Protocol"
	}
	return "Handshake Protocol: " + label
}

func (r *tlsReader) clientHello(n *model.Node, at, end int, version uint16) {}

func (r *tlsReader) serverHello(n *model.Node, at, end int, version uint16) {}

func (r *tlsReader) certificate(n *model.Node, at, end int) {}

// alertName is the name Wireshark puts into the Info column for an alert level or description.
func alertName(names map[uint8]string, v uint8) string {
	if name, ok := names[v]; ok {
		return name
	}
	return "Unknown"
}

// zero5 reports whether the five bytes at at are zero.
func (r *tlsReader) zero5(at int) bool {
	for _, v := range r.b.buf[at : at+5] {
		if v != 0 {
			return false
		}
	}
	return true
}

// u24 reads the three-byte big-endian integer at at.
func (r *tlsReader) u24(at int) int {
	return int(r.b.buf[at])<<16 | int(r.b.buf[at+1])<<8 | int(r.b.buf[at+2])
}

// fits reports whether the message holds n bytes from at; when it does not, that is what makes the layer malformed.
func (r *tlsReader) fits(at, n, end int, what string) bool {
	if n < 0 || at+n > end {
		r.b.fail(at, "the message is too short for %s", what)
		return false
	}
	return true
}

// nameOr returns the name a table holds for v, or the fallback format with v when it holds none.
func nameOr[V unsigned](names map[V]string, v V, fallback string) string {
	if name, ok := names[v]; ok {
		return name
	}
	return fmt.Sprintf(fallback, v)
}
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/prototree/ -run 'TestTLS' -v`

Expected: PASS（`TestTLS` 的 16 个 golden 用例和三个直接测试）。

- [ ] **Step 5: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 6: 提交**

```bash
git add internal/prototree/tls_tables.go internal/prototree/tls.go internal/prototree/tls_test.go internal/prototree/testdata/tls.json
git commit -m "feat: decode the records of TLS"
```

---

### Task 5: TLS 的 Hello 消息、扩展与证书

**Files:**
- Modify: `internal/prototree/tls.go`
- Modify: `internal/prototree/tls_test.go`（整文件替换）
- Modify: `internal/prototree/testdata/tls.json`（整文件替换）

**Interfaces:**
- Consumes: 任务 4 的 `tlsReader`、名字表；上一份计划的 `printable`。
- Produces: `tls.go` 里 `clientHello`、`serverHello`、`certificate` 的完整实现，以及它们用到的函数（`hello`、`random`、`cipherSuites`、`compressionMethods`、`extensions`、`serverName`、`alpn`、`supportedGroups`、`supportedVersions`、`keyShare`、`keyShareEntry`、`certificate13`、`certificate12`、`certificates`、`group`、`isGREASE`、`plural`）和 `tlsServerNameTypes`。`tls.go` 最终的样子是：任务 4 的文件换掉三个空函数、补回 `time` 的 import、在末尾追加这些函数。

- [ ] **Step 1: 写失败的测试**

`internal/prototree/testdata/tls.json`（整文件替换）：

```json
{
  "Client Hello with extensions": {"name":"Transport Layer Security","abbr":"tls","show":"Client Hello (SNI=example.com)","offset":54,"length":156,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Handshake Protocol: Client Hello","field":"tls.record","offset":54,"length":156,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 151","field":"tls.record.length","value":"151","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Client Hello","field":"tls.handshake","offset":59,"length":151,"children":[
        {"name":"Handshake Type","show":"Handshake Type: Client Hello (1)","field":"tls.handshake.type","value":"1","offset":59,"length":1},
        {"name":"Length","show":"Length: 147","field":"tls.handshake.length","value":"147","offset":60,"length":3},
        {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.handshake.version","value":"0x0303","offset":63,"length":2},
        {"name":"Random","show":"Random: 65:53:f1:00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","field":"tls.handshake.random","value":"65:53:f1:00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","offset":65,"length":32,"children":[
          {"name":"GMT Unix Time","show":"GMT Unix Time: Nov 14, 2023 22:13:20 UTC","field":"tls.handshake.random_time","value":"1700000000","offset":65,"length":4},
          {"name":"Random Bytes","show":"Random Bytes: 01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","field":"tls.handshake.random_bytes","value":"01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","offset":69,"length":28}
        ]},
        {"name":"Session ID Length","show":"Session ID Length: 0","field":"tls.handshake.session_id_length","value":"0","offset":97,"length":1},
        {"name":"Cipher Suites Length","show":"Cipher Suites Length: 6","field":"tls.handshake.cipher_suites_length","value":"6","offset":98,"length":2},
        {"name":"Cipher Suites","show":"Cipher Suites (3 suites)","field":"tls.handshake.ciphersuites","offset":100,"length":6,"children":[
          {"name":"Cipher Suite","show":"Cipher Suite: TLS_AES_128_GCM_SHA256 (0x1301)","field":"tls.handshake.ciphersuite","value":"0x1301","offset":100,"length":2},
          {"name":"Cipher Suite","show":"Cipher Suite: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xc02f)","field":"tls.handshake.ciphersuite","value":"0xc02f","offset":102,"length":2},
          {"name":"Cipher Suite","show":"Cipher Suite: Reserved (GREASE) (0x3a3a)","field":"tls.handshake.ciphersuite","value":"0x3a3a","offset":104,"length":2}
        ]},
        {"name":"Compression Methods Length","show":"Compression Methods Length: 1","field":"tls.handshake.comp_methods_length","value":"1","offset":106,"length":1},
        {"name":"Compression Methods","show":"Compression Methods (1 method)","field":"tls.handshake.comp_methods","offset":107,"length":1,"children":[
          {"name":"Compression Method","show":"Compression Method: 0","field":"tls.handshake.comp_method","value":"0","offset":107,"length":1}
        ]},
        {"name":"Extensions Length","show":"Extensions Length: 100","field":"tls.handshake.extensions_length","value":"100","offset":108,"length":2},
        {"name":"Extension","show":"Extension: server_name (len=16) name=example.com","field":"tls.handshake.extension","offset":110,"length":20,"children":[
          {"name":"Type","show":"Type: server_name (0)","field":"tls.handshake.extension.type","value":"0","offset":110,"length":2},
          {"name":"Length","show":"Length: 16","field":"tls.handshake.extension.len","value":"16","offset":112,"length":2},
          {"name":"Server Name Indication extension","offset":114,"length":16,"children":[
            {"name":"Server Name list length","show":"Server Name list length: 14","field":"tls.handshake.extensions_server_name_list_len","value":"14","offset":114,"length":2},
            {"name":"Server Name Type","show":"Server Name Type: host_name (0)","field":"tls.handshake.extensions_server_name_type","value":"0","offset":116,"length":1},
            {"name":"Server Name length","show":"Server Name length: 11","field":"tls.handshake.extensions_server_name_len","value":"11","offset":117,"length":2},
            {"name":"Server Name","show":"Server Name: example.com","field":"tls.handshake.extensions_server_name","value":"example.com","offset":119,"length":11}
          ]}
        ]},
        {"name":"Extension","show":"Extension: application_layer_protocol_negotiation (len=14)","field":"tls.handshake.extension","offset":130,"length":18,"children":[
          {"name":"Type","show":"Type: application_layer_protocol_negotiation (16)","field":"tls.handshake.extension.type","value":"16","offset":130,"length":2},
          {"name":"Length","show":"Length: 14","field":"tls.handshake.extension.len","value":"14","offset":132,"length":2},
          {"name":"ALPN Extension Length","show":"ALPN Extension Length: 12","field":"tls.handshake.extensions_alpn_len","value":"12","offset":134,"length":2},
          {"name":"ALPN Protocol","field":"tls.handshake.extensions_alpn_list","offset":136,"length":12,"children":[
            {"name":"ALPN string length","show":"ALPN string length: 2","field":"tls.handshake.extensions_alpn_str_len","value":"2","offset":136,"length":1},
            {"name":"ALPN Next Protocol","show":"ALPN Next Protocol: h2","field":"tls.handshake.extensions_alpn_str","value":"h2","offset":137,"length":2},
            {"name":"ALPN string length","show":"ALPN string length: 8","field":"tls.handshake.extensions_alpn_str_len","value":"8","offset":139,"length":1},
            {"name":"ALPN Next Protocol","show":"ALPN Next Protocol: http/1.1","field":"tls.handshake.extensions_alpn_str","value":"http/1.1","offset":140,"length":8}
          ]}
        ]},
        {"name":"Extension","show":"Extension: supported_groups (len=8)","field":"tls.handshake.extension","offset":148,"length":12,"children":[
          {"name":"Type","show":"Type: supported_groups (10)","field":"tls.handshake.extension.type","value":"10","offset":148,"length":2},
          {"name":"Length","show":"Length: 8","field":"tls.handshake.extension.len","value":"8","offset":150,"length":2},
          {"name":"Supported Groups List Length","show":"Supported Groups List Length: 6","field":"tls.handshake.extensions_supported_groups_length","value":"6","offset":152,"length":2},
          {"name":"Supported Groups","show":"Supported Groups (3 groups)","field":"tls.handshake.extensions_supported_groups","offset":154,"length":6,"children":[
            {"name":"Supported Group","show":"Supported Group: x25519 (29)","field":"tls.handshake.extensions_supported_group","value":"29","offset":154,"length":2},
            {"name":"Supported Group","show":"Supported Group: secp256r1 (23)","field":"tls.handshake.extensions_supported_group","value":"23","offset":156,"length":2},
            {"name":"Supported Group","show":"Supported Group: Reserved (GREASE) (14906)","field":"tls.handshake.extensions_supported_group","value":"14906","offset":158,"length":2}
          ]}
        ]},
        {"name":"Extension","show":"Extension: supported_versions (len=7) TLS 1.3, TLS 1.2","field":"tls.handshake.extension","offset":160,"length":11,"children":[
          {"name":"Type","show":"Type: supported_versions (43)","field":"tls.handshake.extension.type","value":"43","offset":160,"length":2},
          {"name":"Length","show":"Length: 7","field":"tls.handshake.extension.len","value":"7","offset":162,"length":2},
          {"name":"Supported Versions length","show":"Supported Versions length: 6","field":"tls.handshake.extensions.supported_versions_len","value":"6","offset":164,"length":1},
          {"name":"Supported Version","show":"Supported Version: TLS 1.3 (0x0304)","field":"tls.handshake.extensions.supported_version","value":"0x0304","offset":165,"length":2},
          {"name":"Supported Version","show":"Supported Version: TLS 1.2 (0x0303)","field":"tls.handshake.extensions.supported_version","value":"0x0303","offset":167,"length":2},
          {"name":"Supported Version","show":"Supported Version: Reserved (GREASE) (0x3a3a)","field":"tls.handshake.extensions.supported_version","value":"0x3a3a","offset":169,"length":2}
        ]},
        {"name":"Extension","show":"Extension: key_share (len=16) x25519, secp256r1","field":"tls.handshake.extension","offset":171,"length":20,"children":[
          {"name":"Type","show":"Type: key_share (51)","field":"tls.handshake.extension.type","value":"51","offset":171,"length":2},
          {"name":"Length","show":"Length: 16","field":"tls.handshake.extension.len","value":"16","offset":173,"length":2},
          {"name":"Key Share extension","offset":175,"length":16,"children":[
            {"name":"Client Key Share Length","show":"Client Key Share Length: 14","field":"tls.handshake.extensions_key_share_client_length","value":"14","offset":175,"length":2},
            {"name":"Key Share Entry","show":"Key Share Entry: Group: x25519, Key Exchange length: 4","offset":177,"length":8,"children":[
              {"name":"Group","show":"Group: x25519 (29)","field":"tls.handshake.extensions_key_share_group","value":"29","offset":177,"length":2},
              {"name":"Key Exchange Length","show":"Key Exchange Length: 4","field":"tls.handshake.extensions_key_share_key_exchange_length","value":"4","offset":179,"length":2},
              {"name":"Key Exchange","show":"Key Exchange: 01:02:03:04","field":"tls.handshake.extensions_key_share_key_exchange","value":"01:02:03:04","offset":181,"length":4}
            ]},
            {"name":"Key Share Entry","show":"Key Share Entry: Group: secp256r1, Key Exchange length: 2","offset":185,"length":6,"children":[
              {"name":"Group","show":"Group: secp256r1 (23)","field":"tls.handshake.extensions_key_share_group","value":"23","offset":185,"length":2},
              {"name":"Key Exchange Length","show":"Key Exchange Length: 2","field":"tls.handshake.extensions_key_share_key_exchange_length","value":"2","offset":187,"length":2},
              {"name":"Key Exchange","show":"Key Exchange: 09:09","field":"tls.handshake.extensions_key_share_key_exchange","value":"09:09","offset":189,"length":2}
            ]}
          ]}
        ]},
        {"name":"Extension","show":"Extension: Unknown (4660) (len=3)","field":"tls.handshake.extension","offset":191,"length":7,"children":[
          {"name":"Type","show":"Type: Unknown (4660)","field":"tls.handshake.extension.type","value":"4660","offset":191,"length":2},
          {"name":"Length","show":"Length: 3","field":"tls.handshake.extension.len","value":"3","offset":193,"length":2},
          {"name":"Data","show":"Data: 01:02:03","field":"tls.handshake.extension.data","value":"01:02:03","offset":195,"length":3}
        ]},
        {"name":"Extension","show":"Extension: Reserved (GREASE) (len=0)","field":"tls.handshake.extension","offset":198,"length":4,"children":[
          {"name":"Type","show":"Type: Reserved (GREASE) (14906)","field":"tls.handshake.extension.type","value":"14906","offset":198,"length":2},
          {"name":"Length","show":"Length: 0","field":"tls.handshake.extension.len","value":"0","offset":200,"length":2},
          {"name":"Data","show":"Data: ","field":"tls.handshake.extension.data","offset":202,"length":0}
        ]},
        {"name":"Extension","show":"Extension: signature_algorithms (len=4)","field":"tls.handshake.extension","offset":202,"length":8,"children":[
          {"name":"Type","show":"Type: signature_algorithms (13)","field":"tls.handshake.extension.type","value":"13","offset":202,"length":2},
          {"name":"Length","show":"Length: 4","field":"tls.handshake.extension.len","value":"4","offset":204,"length":2},
          {"name":"Data","show":"Data: 04:03:08:04","field":"tls.handshake.extension.data","value":"04:03:08:04","offset":206,"length":4}
        ]}
      ]}
    ]}
  ]},
  "Client Hello without extensions": {"name":"Transport Layer Security","abbr":"tls","show":"Client Hello","offset":54,"length":52,"children":[
    {"name":"Record Layer","show":"TLSv1 Record Layer: Handshake Protocol: Client Hello","field":"tls.record","offset":54,"length":52,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.0 (0x0301)","field":"tls.record.version","value":"0x0301","offset":55,"length":2},
      {"name":"Length","show":"Length: 47","field":"tls.record.length","value":"47","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Client Hello","field":"tls.handshake","offset":59,"length":47,"children":[
        {"name":"Handshake Type","show":"Handshake Type: Client Hello (1)","field":"tls.handshake.type","value":"1","offset":59,"length":1},
        {"name":"Length","show":"Length: 43","field":"tls.handshake.length","value":"43","offset":60,"length":3},
        {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.handshake.version","value":"0x0303","offset":63,"length":2},
        {"name":"Random","show":"Random: 00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00","field":"tls.handshake.random","value":"00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00","offset":65,"length":32,"children":[
          {"name":"GMT Unix Time","show":"GMT Unix Time: Jan 1, 1970 00:00:00 UTC","field":"tls.handshake.random_time","value":"0","offset":65,"length":4},
          {"name":"Random Bytes","show":"Random Bytes: 00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00","field":"tls.handshake.random_bytes","value":"00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00","offset":69,"length":28}
        ]},
        {"name":"Session ID Length","show":"Session ID Length: 0","field":"tls.handshake.session_id_length","value":"0","offset":97,"length":1},
        {"name":"Cipher Suites Length","show":"Cipher Suites Length: 2","field":"tls.handshake.cipher_suites_length","value":"2","offset":98,"length":2},
        {"name":"Cipher Suites","show":"Cipher Suites (1 suite)","field":"tls.handshake.ciphersuites","offset":100,"length":2,"children":[
          {"name":"Cipher Suite","show":"Cipher Suite: TLS_AES_128_GCM_SHA256 (0x1301)","field":"tls.handshake.ciphersuite","value":"0x1301","offset":100,"length":2}
        ]},
        {"name":"Compression Methods Length","show":"Compression Methods Length: 1","field":"tls.handshake.comp_methods_length","value":"1","offset":102,"length":1},
        {"name":"Compression Methods","show":"Compression Methods (1 method)","field":"tls.handshake.comp_methods","offset":103,"length":1,"children":[
          {"name":"Compression Method","show":"Compression Method: 0","field":"tls.handshake.comp_method","value":"0","offset":103,"length":1}
        ]},
        {"name":"Extensions Length","show":"Extensions Length: 0","field":"tls.handshake.extensions_length","value":"0","offset":104,"length":2}
      ]}
    ]}
  ]},
  "Client Hello in a record of version TLS 1.3": {"name":"Transport Layer Security","abbr":"tls","show":"Client Hello","offset":54,"length":50,"children":[
    {"name":"Record Layer","show":"TLSv1.3 Record Layer: Handshake Protocol: Client Hello","field":"tls.record","offset":54,"length":50,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.3 (0x0304)","field":"tls.record.version","value":"0x0304","offset":55,"length":2},
      {"name":"Length","show":"Length: 45","field":"tls.record.length","value":"45","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Client Hello","field":"tls.handshake","offset":59,"length":45,"children":[
        {"name":"Handshake Type","show":"Handshake Type: Client Hello (1)","field":"tls.handshake.type","value":"1","offset":59,"length":1},
        {"name":"Length","show":"Length: 41","field":"tls.handshake.length","value":"41","offset":60,"length":3},
        {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.handshake.version","value":"0x0303","offset":63,"length":2},
        {"name":"Random","show":"Random: 65:53:f1:00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","field":"tls.handshake.random","value":"65:53:f1:00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","offset":65,"length":32},
        {"name":"Session ID Length","show":"Session ID Length: 0","field":"tls.handshake.session_id_length","value":"0","offset":97,"length":1},
        {"name":"Cipher Suites Length","show":"Cipher Suites Length: 2","field":"tls.handshake.cipher_suites_length","value":"2","offset":98,"length":2},
        {"name":"Cipher Suites","show":"Cipher Suites (1 suite)","field":"tls.handshake.ciphersuites","offset":100,"length":2,"children":[
          {"name":"Cipher Suite","show":"Cipher Suite: TLS_AES_128_GCM_SHA256 (0x1301)","field":"tls.handshake.ciphersuite","value":"0x1301","offset":100,"length":2}
        ]},
        {"name":"Compression Methods Length","show":"Compression Methods Length: 1","field":"tls.handshake.comp_methods_length","value":"1","offset":102,"length":1},
        {"name":"Compression Methods","show":"Compression Methods (1 method)","field":"tls.handshake.comp_methods","offset":103,"length":1,"children":[
          {"name":"Compression Method","show":"Compression Method: 0","field":"tls.handshake.comp_method","value":"0","offset":103,"length":1}
        ]}
      ]}
    ]}
  ]},
  "Server Hello with extensions": {"name":"Transport Layer Security","abbr":"tls","show":"Server Hello","offset":54,"length":91,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Handshake Protocol: Server Hello","field":"tls.record","offset":54,"length":91,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 86","field":"tls.record.length","value":"86","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Server Hello","field":"tls.handshake","offset":59,"length":86,"children":[
        {"name":"Handshake Type","show":"Handshake Type: Server Hello (2)","field":"tls.handshake.type","value":"2","offset":59,"length":1},
        {"name":"Length","show":"Length: 82","field":"tls.handshake.length","value":"82","offset":60,"length":3},
        {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.handshake.version","value":"0x0303","offset":63,"length":2},
        {"name":"Random","show":"Random: 65:53:f1:01:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","field":"tls.handshake.random","value":"65:53:f1:01:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","offset":65,"length":32,"children":[
          {"name":"GMT Unix Time","show":"GMT Unix Time: Nov 14, 2023 22:13:21 UTC","field":"tls.handshake.random_time","value":"1700000001","offset":65,"length":4},
          {"name":"Random Bytes","show":"Random Bytes: 01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","field":"tls.handshake.random_bytes","value":"01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","offset":69,"length":28}
        ]},
        {"name":"Session ID Length","show":"Session ID Length: 0","field":"tls.handshake.session_id_length","value":"0","offset":97,"length":1},
        {"name":"Cipher Suite","show":"Cipher Suite: TLS_AES_128_GCM_SHA256 (0x1301)","field":"tls.handshake.ciphersuite","value":"0x1301","offset":98,"length":2},
        {"name":"Compression Method","show":"Compression Method: 0","field":"tls.handshake.comp_method","value":"0","offset":100,"length":1},
        {"name":"Extensions Length","show":"Extensions Length: 42","field":"tls.handshake.extensions_length","value":"42","offset":101,"length":2},
        {"name":"Extension","show":"Extension: supported_versions (len=2) TLS 1.3","field":"tls.handshake.extension","offset":103,"length":6,"children":[
          {"name":"Type","show":"Type: supported_versions (43)","field":"tls.handshake.extension.type","value":"43","offset":103,"length":2},
          {"name":"Length","show":"Length: 2","field":"tls.handshake.extension.len","value":"2","offset":105,"length":2},
          {"name":"Supported Version","show":"Supported Version: TLS 1.3 (0x0304)","field":"tls.handshake.extensions.supported_version","value":"0x0304","offset":107,"length":2}
        ]},
        {"name":"Extension","show":"Extension: key_share (len=12) x25519","field":"tls.handshake.extension","offset":109,"length":16,"children":[
          {"name":"Type","show":"Type: key_share (51)","field":"tls.handshake.extension.type","value":"51","offset":109,"length":2},
          {"name":"Length","show":"Length: 12","field":"tls.handshake.extension.len","value":"12","offset":111,"length":2},
          {"name":"Key Share extension","offset":113,"length":12,"children":[
            {"name":"Key Share Entry","show":"Key Share Entry: Group: x25519, Key Exchange length: 4","offset":113,"length":8,"children":[
              {"name":"Group","show":"Group: x25519 (29)","field":"tls.handshake.extensions_key_share_group","value":"29","offset":113,"length":2},
              {"name":"Key Exchange Length","show":"Key Exchange Length: 4","field":"tls.handshake.extensions_key_share_key_exchange_length","value":"4","offset":115,"length":2},
              {"name":"Key Exchange","show":"Key Exchange: 00:01:00:02","field":"tls.handshake.extensions_key_share_key_exchange","value":"00:01:00:02","offset":117,"length":4}
            ]}
          ]}
        ]},
        {"name":"Extension","show":"Extension: application_layer_protocol_negotiation (len=5)","field":"tls.handshake.extension","offset":125,"length":9,"children":[
          {"name":"Type","show":"Type: application_layer_protocol_negotiation (16)","field":"tls.handshake.extension.type","value":"16","offset":125,"length":2},
          {"name":"Length","show":"Length: 5","field":"tls.handshake.extension.len","value":"5","offset":127,"length":2},
          {"name":"ALPN Extension Length","show":"ALPN Extension Length: 3","field":"tls.handshake.extensions_alpn_len","value":"3","offset":129,"length":2},
          {"name":"ALPN Protocol","field":"tls.handshake.extensions_alpn_list","offset":131,"length":3,"children":[
            {"name":"ALPN string length","show":"ALPN string length: 2","field":"tls.handshake.extensions_alpn_str_len","value":"2","offset":131,"length":1},
            {"name":"ALPN Next Protocol","show":"ALPN Next Protocol: h2","field":"tls.handshake.extensions_alpn_str","value":"h2","offset":132,"length":2}
          ]}
        ]},
        {"name":"Extension","show":"Extension: ec_point_formats (len=2)","field":"tls.handshake.extension","offset":134,"length":6,"children":[
          {"name":"Type","show":"Type: ec_point_formats (11)","field":"tls.handshake.extension.type","value":"11","offset":134,"length":2},
          {"name":"Length","show":"Length: 2","field":"tls.handshake.extension.len","value":"2","offset":136,"length":2},
          {"name":"Data","show":"Data: 01:00","field":"tls.handshake.extension.data","value":"01:00","offset":138,"length":2}
        ]},
        {"name":"Extension","show":"Extension: renegotiation_info (len=1)","field":"tls.handshake.extension","offset":140,"length":5,"children":[
          {"name":"Type","show":"Type: renegotiation_info (65281)","field":"tls.handshake.extension.type","value":"65281","offset":140,"length":2},
          {"name":"Length","show":"Length: 1","field":"tls.handshake.extension.len","value":"1","offset":142,"length":2},
          {"name":"Data","show":"Data: 00","field":"tls.handshake.extension.data","value":"00","offset":144,"length":1}
        ]}
      ]}
    ]}
  ]},
  "Server Hello with a session ID": {"name":"Transport Layer Security","abbr":"tls","show":"Server Hello","offset":54,"length":51,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Handshake Protocol: Server Hello","field":"tls.record","offset":54,"length":51,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 46","field":"tls.record.length","value":"46","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Server Hello","field":"tls.handshake","offset":59,"length":46,"children":[
        {"name":"Handshake Type","show":"Handshake Type: Server Hello (2)","field":"tls.handshake.type","value":"2","offset":59,"length":1},
        {"name":"Length","show":"Length: 42","field":"tls.handshake.length","value":"42","offset":60,"length":3},
        {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.handshake.version","value":"0x0303","offset":63,"length":2},
        {"name":"Random","show":"Random: 65:53:f1:01:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","field":"tls.handshake.random","value":"65:53:f1:01:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","offset":65,"length":32,"children":[
          {"name":"GMT Unix Time","show":"GMT Unix Time: Nov 14, 2023 22:13:21 UTC","field":"tls.handshake.random_time","value":"1700000001","offset":65,"length":4},
          {"name":"Random Bytes","show":"Random Bytes: 01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","field":"tls.handshake.random_bytes","value":"01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","offset":69,"length":28}
        ]},
        {"name":"Session ID Length","show":"Session ID Length: 4","field":"tls.handshake.session_id_length","value":"4","offset":97,"length":1},
        {"name":"Session ID","show":"Session ID: aa:bb:cc:dd","field":"tls.handshake.session_id","value":"aa:bb:cc:dd","offset":98,"length":4},
        {"name":"Cipher Suite","show":"Cipher Suite: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xc02f)","field":"tls.handshake.ciphersuite","value":"0xc02f","offset":102,"length":2},
        {"name":"Compression Method","show":"Compression Method: 0","field":"tls.handshake.comp_method","value":"0","offset":104,"length":1}
      ]}
    ]}
  ]},
  "Certificate with two certificates": {"name":"Transport Layer Security","abbr":"tls","show":"Certificate","offset":54,"length":26,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Handshake Protocol: Certificate","field":"tls.record","offset":54,"length":26,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 21","field":"tls.record.length","value":"21","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Certificate","field":"tls.handshake","offset":59,"length":21,"children":[
        {"name":"Handshake Type","show":"Handshake Type: Certificate (11)","field":"tls.handshake.type","value":"11","offset":59,"length":1},
        {"name":"Length","show":"Length: 17","field":"tls.handshake.length","value":"17","offset":60,"length":3},
        {"name":"Certificates Length","show":"Certificates Length: 14","field":"tls.handshake.certificates_length","value":"14","offset":63,"length":3},
        {"name":"Certificates","show":"Certificates (14 bytes)","field":"tls.handshake.certificates","offset":66,"length":14,"children":[
          {"name":"Certificate Length","show":"Certificate Length: 5","field":"tls.handshake.certificate_length","value":"5","offset":66,"length":3},
          {"name":"Certificate","show":"Certificate: 01:02:03:04:05","field":"tls.handshake.certificate","value":"01:02:03:04:05","offset":69,"length":5},
          {"name":"Certificate Length","show":"Certificate Length: 3","field":"tls.handshake.certificate_length","value":"3","offset":74,"length":3},
          {"name":"Certificate","show":"Certificate: 06:07:08","field":"tls.handshake.certificate","value":"06:07:08","offset":77,"length":3}
        ]}
      ]}
    ]}
  ]},
  "Certificate of TLS 1.3 with a request context": {"name":"Transport Layer Security","abbr":"tls","show":"Certificate","offset":54,"length":25,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Handshake Protocol: Certificate","field":"tls.record","offset":54,"length":25,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 20","field":"tls.record.length","value":"20","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Certificate","field":"tls.handshake","offset":59,"length":20,"children":[
        {"name":"Handshake Type","show":"Handshake Type: Certificate (11)","field":"tls.handshake.type","value":"11","offset":59,"length":1},
        {"name":"Length","show":"Length: 16","field":"tls.handshake.length","value":"16","offset":60,"length":3},
        {"name":"Certificate Request Context Length","show":"Certificate Request Context Length: 3","field":"tls.handshake.certificate_request_context_length","value":"3","offset":63,"length":1},
        {"name":"Certificate Request Context","show":"Certificate Request Context: 61:62:63","field":"tls.handshake.certificate_request_context","value":"61:62:63","offset":64,"length":3},
        {"name":"Certificates Length","show":"Certificates Length: 9","field":"tls.handshake.certificates_length","value":"9","offset":67,"length":3},
        {"name":"Certificates","show":"Certificates (9 bytes)","field":"tls.handshake.certificates","offset":70,"length":9,"children":[
          {"name":"Certificate Length","show":"Certificate Length: 4","field":"tls.handshake.certificate_length","value":"4","offset":70,"length":3},
          {"name":"Certificate","show":"Certificate: 01:02:03:04","field":"tls.handshake.certificate","value":"01:02:03:04","offset":73,"length":4},
          {"name":"Extensions Length","show":"Extensions Length: 0","field":"tls.handshake.extensions_length","value":"0","offset":77,"length":2}
        ]}
      ]}
    ]}
  ]},
  "Several handshake messages in one record": {"name":"Transport Layer Security","abbr":"tls","show":"Server Hello Done, Finished","offset":54,"length":25,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Handshake Protocol: Multiple Handshake Messages","field":"tls.record","offset":54,"length":25,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 20","field":"tls.record.length","value":"20","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Server Hello Done","field":"tls.handshake","offset":59,"length":4,"children":[
        {"name":"Handshake Type","show":"Handshake Type: Server Hello Done (14)","field":"tls.handshake.type","value":"14","offset":59,"length":1},
        {"name":"Length","show":"Length: 0","field":"tls.handshake.length","value":"0","offset":60,"length":3}
      ]},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Finished","field":"tls.handshake","offset":63,"length":16,"children":[
        {"name":"Handshake Type","show":"Handshake Type: Finished (20)","field":"tls.handshake.type","value":"20","offset":63,"length":1},
        {"name":"Length","show":"Length: 12","field":"tls.handshake.length","value":"12","offset":64,"length":3}
      ]}
    ]}
  ]},
  "Handshake message that goes on in another record": {"name":"Transport Layer Security","abbr":"tls","show":"[Certificate Fragment]","offset":54,"length":19,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Handshake Protocol: Certificate (fragment)","field":"tls.record","offset":54,"length":19,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 14","field":"tls.record.length","value":"14","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Certificate (fragment)","field":"tls.handshake","offset":59,"length":14}
    ]}
  ]},
  "Handshake message that goes on behind another one": {"name":"Transport Layer Security","abbr":"tls","show":"Server Hello Done","offset":54,"length":15,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Handshake Protocol: Multiple Handshake Messages","field":"tls.record","offset":54,"length":15,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 10","field":"tls.record.length","value":"10","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Server Hello Done","field":"tls.handshake","offset":59,"length":4,"children":[
        {"name":"Handshake Type","show":"Handshake Type: Server Hello Done (14)","field":"tls.handshake.type","value":"14","offset":59,"length":1},
        {"name":"Length","show":"Length: 0","field":"tls.handshake.length","value":"0","offset":60,"length":3}
      ]},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Client Hello (fragment)","field":"tls.handshake","offset":63,"length":6}
    ]}
  ]},
  "Encrypted handshake record": {"name":"Transport Layer Security","abbr":"tls","show":"Encrypted Handshake Message","offset":54,"length":29,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Handshake Protocol: Encrypted Handshake Message","field":"tls.record","offset":54,"length":29,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 24","field":"tls.record.length","value":"24","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Encrypted Handshake Message","field":"tls.handshake","offset":59,"length":24}
    ]}
  ]},
  "Encrypted handshake record that starts with zero bytes": {"name":"Transport Layer Security","abbr":"tls","show":"Encrypted Handshake Message","offset":54,"length":46,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Handshake Protocol: Encrypted Handshake Message","field":"tls.record","offset":54,"length":46,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 41","field":"tls.record.length","value":"41","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Encrypted Handshake Message","field":"tls.handshake","offset":59,"length":41}
    ]}
  ]},
  "Change Cipher Spec and an alert": {"name":"Transport Layer Security","abbr":"tls","show":"Change Cipher Spec, Alert (Level: Fatal, Description: Handshake Failure)","offset":54,"length":13,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Change Cipher Spec Protocol: Change Cipher Spec","field":"tls.record","offset":54,"length":6,"children":[
      {"name":"Content Type","show":"Content Type: Change Cipher Spec (20)","field":"tls.record.content_type","value":"20","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 1","field":"tls.record.length","value":"1","offset":57,"length":2},
      {"name":"Change Cipher Spec Message","show":"Change Cipher Spec Message: 01","field":"tls.change_cipher_spec","value":"01","offset":59,"length":1}
    ]},
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Alert (Level: Fatal, Description: Handshake Failure)","field":"tls.record","offset":60,"length":7,"children":[
      {"name":"Content Type","show":"Content Type: Alert (21)","field":"tls.record.content_type","value":"21","offset":60,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":61,"length":2},
      {"name":"Length","show":"Length: 2","field":"tls.record.length","value":"2","offset":63,"length":2},
      {"name":"Alert Message","field":"tls.alert_message","offset":65,"length":2,"children":[
        {"name":"Level","show":"Level: Fatal (2)","field":"tls.alert_message.level","value":"2","offset":65,"length":1},
        {"name":"Description","show":"Description: Handshake Failure (40)","field":"tls.alert_message.desc","value":"40","offset":66,"length":1}
      ]}
    ]}
  ]},
  "Alert that closes the connection": {"name":"Transport Layer Security","abbr":"tls","show":"Alert (Level: Warning, Description: Close Notify)","offset":54,"length":7,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Alert (Level: Warning, Description: Close Notify)","field":"tls.record","offset":54,"length":7,"children":[
      {"name":"Content Type","show":"Content Type: Alert (21)","field":"tls.record.content_type","value":"21","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 2","field":"tls.record.length","value":"2","offset":57,"length":2},
      {"name":"Alert Message","field":"tls.alert_message","offset":59,"length":2,"children":[
        {"name":"Level","show":"Level: Warning (1)","field":"tls.alert_message.level","value":"1","offset":59,"length":1},
        {"name":"Description","show":"Description: Close Notify (0)","field":"tls.alert_message.desc","value":"0","offset":60,"length":1}
      ]}
    ]}
  ]},
  "Alert of a level and a description Wireshark does not know": {"name":"Transport Layer Security","abbr":"tls","show":"Alert (Level: Unknown, Description: Unknown)","offset":54,"length":7,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Alert (Level: Unknown, Description: Unknown)","field":"tls.record","offset":54,"length":7,"children":[
      {"name":"Content Type","show":"Content Type: Alert (21)","field":"tls.record.content_type","value":"21","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 2","field":"tls.record.length","value":"2","offset":57,"length":2},
      {"name":"Alert Message","field":"tls.alert_message","offset":59,"length":2,"children":[
        {"name":"Level","show":"Level: Unknown (7)","field":"tls.alert_message.level","value":"7","offset":59,"length":1},
        {"name":"Description","show":"Description: Unknown (200)","field":"tls.alert_message.desc","value":"200","offset":60,"length":1}
      ]}
    ]}
  ]},
  "Encrypted alert": {"name":"Transport Layer Security","abbr":"tls","show":"Encrypted Alert","offset":54,"length":8,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Encrypted Alert","field":"tls.record","offset":54,"length":8,"children":[
      {"name":"Content Type","show":"Content Type: Alert (21)","field":"tls.record.content_type","value":"21","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 3","field":"tls.record.length","value":"3","offset":57,"length":2},
      {"name":"Alert Message","show":"Alert Message: Encrypted Alert","field":"tls.alert_message","offset":59,"length":3}
    ]}
  ]},
  "Application Data": {"name":"Transport Layer Security","abbr":"tls","show":"Application Data","offset":54,"length":13,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Application Data Protocol: Application Data","field":"tls.record","offset":54,"length":13,"children":[
      {"name":"Content Type","show":"Content Type: Application Data (23)","field":"tls.record.content_type","value":"23","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 8","field":"tls.record.length","value":"8","offset":57,"length":2},
      {"name":"Encrypted Application Data","show":"Encrypted Application Data: 01:02:03:04:05:06:07:08","field":"tls.app_data","value":"01:02:03:04:05:06:07:08","offset":59,"length":8}
    ]}
  ]},
  "Application Data of 140 bytes": {"name":"Transport Layer Security","abbr":"tls","show":"Application Data","offset":54,"length":145,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Application Data Protocol: Application Data","field":"tls.record","offset":54,"length":145,"children":[
      {"name":"Content Type","show":"Content Type: Application Data (23)","field":"tls.record.content_type","value":"23","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 140","field":"tls.record.length","value":"140","offset":57,"length":2},
      {"name":"Encrypted Application Data","show":"Encrypted Application Data: 5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a… (140 bytes)","field":"tls.app_data","value":"5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a:5a… (140 bytes)","offset":59,"length":140}
    ]}
  ]},
  "Heartbeat record": {"name":"Transport Layer Security","abbr":"tls","show":"Heartbeat","offset":54,"length":8,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Heartbeat","field":"tls.record","offset":54,"length":8,"children":[
      {"name":"Content Type","show":"Content Type: Heartbeat (24)","field":"tls.record.content_type","value":"24","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 3","field":"tls.record.length","value":"3","offset":57,"length":2},
      {"name":"TLS segment data","show":"TLS segment data: 01:00:02","field":"tls.segment.data","value":"01:00:02","offset":59,"length":3}
    ]}
  ]},
  "Record cut by the end of the segment": {"name":"Transport Layer Security","abbr":"tls","offset":54,"length":15,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Handshake","field":"tls.record","offset":54,"length":15,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 300","field":"tls.record.length","value":"300","offset":57,"length":2},
      {"name":"TLS segment data","show":"TLS segment data: 00:00:00:00:00:00:00:00:00:00","field":"tls.segment.data","value":"00:00:00:00:00:00:00:00:00:00","offset":59,"length":10}
    ]}
  ]},
  "Record of an unknown type": {"name":"Transport Layer Security","abbr":"tls","show":"Unknown Record","offset":54,"length":8,"children":[
    {"name":"Unknown Record","offset":54,"length":8,"children":[
      {"name":"TLS segment data","show":"TLS segment data: 2a:03:03:00:03:01:02:03","field":"tls.segment.data","value":"2a:03:03:00:03:01:02:03","offset":54,"length":8}
    ]}
  ]},
  "Bytes that are not a record behind a record": {"name":"Transport Layer Security","abbr":"tls","show":"Change Cipher Spec, Unknown Record","offset":54,"length":17,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Change Cipher Spec Protocol: Change Cipher Spec","field":"tls.record","offset":54,"length":6,"children":[
      {"name":"Content Type","show":"Content Type: Change Cipher Spec (20)","field":"tls.record.content_type","value":"20","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 1","field":"tls.record.length","value":"1","offset":57,"length":2},
      {"name":"Change Cipher Spec Message","show":"Change Cipher Spec Message: 01","field":"tls.change_cipher_spec","value":"01","offset":59,"length":1}
    ]},
    {"name":"Unknown Record","offset":60,"length":11,"children":[
      {"name":"TLS segment data","show":"TLS segment data: 30:82:01:1e:01:02:03:04:05:06:07","field":"tls.segment.data","value":"30:82:01:1e:01:02:03:04:05:06:07","offset":60,"length":11}
    ]}
  ]},
  "Record of a version Wireshark does not know": {"name":"Transport Layer Security","abbr":"tls","show":"Client Hello","offset":54,"length":50,"children":[
    {"name":"Record Layer","show":"TLS Record Layer: Handshake Protocol: Client Hello","field":"tls.record","offset":54,"length":50,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: Unknown (0x0305)","field":"tls.record.version","value":"0x0305","offset":55,"length":2},
      {"name":"Length","show":"Length: 45","field":"tls.record.length","value":"45","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Client Hello","field":"tls.handshake","offset":59,"length":45,"children":[
        {"name":"Handshake Type","show":"Handshake Type: Client Hello (1)","field":"tls.handshake.type","value":"1","offset":59,"length":1},
        {"name":"Length","show":"Length: 41","field":"tls.handshake.length","value":"41","offset":60,"length":3},
        {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.handshake.version","value":"0x0303","offset":63,"length":2},
        {"name":"Random","show":"Random: 65:53:f1:00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","field":"tls.handshake.random","value":"65:53:f1:00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","offset":65,"length":32,"children":[
          {"name":"GMT Unix Time","show":"GMT Unix Time: Nov 14, 2023 22:13:20 UTC","field":"tls.handshake.random_time","value":"1700000000","offset":65,"length":4},
          {"name":"Random Bytes","show":"Random Bytes: 01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","field":"tls.handshake.random_bytes","value":"01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","offset":69,"length":28}
        ]},
        {"name":"Session ID Length","show":"Session ID Length: 0","field":"tls.handshake.session_id_length","value":"0","offset":97,"length":1},
        {"name":"Cipher Suites Length","show":"Cipher Suites Length: 2","field":"tls.handshake.cipher_suites_length","value":"2","offset":98,"length":2},
        {"name":"Cipher Suites","show":"Cipher Suites (1 suite)","field":"tls.handshake.ciphersuites","offset":100,"length":2,"children":[
          {"name":"Cipher Suite","show":"Cipher Suite: TLS_AES_128_GCM_SHA256 (0x1301)","field":"tls.handshake.ciphersuite","value":"0x1301","offset":100,"length":2}
        ]},
        {"name":"Compression Methods Length","show":"Compression Methods Length: 1","field":"tls.handshake.comp_methods_length","value":"1","offset":102,"length":1},
        {"name":"Compression Methods","show":"Compression Methods (1 method)","field":"tls.handshake.comp_methods","offset":103,"length":1,"children":[
          {"name":"Compression Method","show":"Compression Method: 0","field":"tls.handshake.comp_method","value":"0","offset":103,"length":1}
        ]}
      ]}
    ]}
  ]},
  "Record whose header the segment cuts": {"name":"Transport Layer Security","abbr":"tls","show":"Change Cipher Spec","offset":54,"length":9,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Change Cipher Spec Protocol: Change Cipher Spec","field":"tls.record","offset":54,"length":6,"children":[
      {"name":"Content Type","show":"Content Type: Change Cipher Spec (20)","field":"tls.record.content_type","value":"20","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 1","field":"tls.record.length","value":"1","offset":57,"length":2},
      {"name":"Change Cipher Spec Message","show":"Change Cipher Spec Message: 01","field":"tls.change_cipher_spec","value":"01","offset":59,"length":1}
    ]},
    {"name":"[Malformed]","show":"[Malformed: 5 byte(s) at 6 lie beyond the 9-byte header]","offset":60,"length":3}
  ]},
  "Client Hello that ends inside its cipher suites": {"name":"Transport Layer Security","abbr":"tls","show":"Client Hello","offset":54,"length":46,"children":[
    {"name":"Record Layer","show":"TLSv1.2 Record Layer: Handshake Protocol: Client Hello","field":"tls.record","offset":54,"length":46,"children":[
      {"name":"Content Type","show":"Content Type: Handshake (22)","field":"tls.record.content_type","value":"22","offset":54,"length":1},
      {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.record.version","value":"0x0303","offset":55,"length":2},
      {"name":"Length","show":"Length: 41","field":"tls.record.length","value":"41","offset":57,"length":2},
      {"name":"Handshake Protocol","show":"Handshake Protocol: Client Hello","field":"tls.handshake","offset":59,"length":41,"children":[
        {"name":"Handshake Type","show":"Handshake Type: Client Hello (1)","field":"tls.handshake.type","value":"1","offset":59,"length":1},
        {"name":"Length","show":"Length: 37","field":"tls.handshake.length","value":"37","offset":60,"length":3},
        {"name":"Version","show":"Version: TLS 1.2 (0x0303)","field":"tls.handshake.version","value":"0x0303","offset":63,"length":2},
        {"name":"Random","show":"Random: 65:53:f1:00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","field":"tls.handshake.random","value":"65:53:f1:00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","offset":65,"length":32,"children":[
          {"name":"GMT Unix Time","show":"GMT Unix Time: Nov 14, 2023 22:13:20 UTC","field":"tls.handshake.random_time","value":"1700000000","offset":65,"length":4},
          {"name":"Random Bytes","show":"Random Bytes: 01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","field":"tls.handshake.random_bytes","value":"01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c","offset":69,"length":28}
        ]},
        {"name":"Session ID Length","show":"Session ID Length: 0","field":"tls.handshake.session_id_length","value":"0","offset":97,"length":1},
        {"name":"Cipher Suites Length","show":"Cipher Suites Length: 2","field":"tls.handshake.cipher_suites_length","value":"2","offset":98,"length":2}
      ]}
    ]},
    {"name":"[Malformed]","show":"[Malformed: the message is too short for the cipher suites]","offset":100,"length":0}
  ]}
}
```

`internal/prototree/tls_test.go`（整文件替换）：

```go
package prototree

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func be16(vs ...uint16) []byte {
	var out []byte
	for _, v := range vs {
		out = append(out, byte(v>>8), byte(v))
	}
	return out
}

func be24(v int) []byte {
	return []byte{byte(v >> 16), byte(v >> 8), byte(v)}
}

func be32(v uint32) []byte {
	return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

// tlsRecord wraps a record body in its header.
func tlsRecord(typ byte, version uint16, body []byte) []byte {
	return append(append([]byte{typ}, be16(version, uint16(len(body)))...), body...)
}

// tlsHandshake wraps a handshake body in its header.
func tlsHandshake(typ byte, body []byte) []byte {
	return append(append([]byte{typ}, be24(len(body))...), body...)
}

// tlsExt wraps extension data in its type and length.
func tlsExt(typ uint16, data []byte) []byte {
	return append(be16(typ, uint16(len(data))), data...)
}

// tlsExtensions joins extensions behind the length of the list.
func tlsExtensions(exts ...[]byte) []byte {
	var all []byte
	for _, e := range exts {
		all = append(all, e...)
	}
	return append(be16(uint16(len(all))), all...)
}

func tlsALPN(names ...string) []byte {
	var list []byte
	for _, n := range names {
		list = append(list, byte(len(n)))
		list = append(list, n...)
	}
	return tlsExt(16, append(be16(uint16(len(list))), list...))
}

// tlsRandom returns 32 bytes: the given time in the first four, then the bytes 1 to 28.
func tlsRandom(secs uint32) []byte {
	out := be32(secs)
	for i := 1; i <= 28; i++ {
		out = append(out, byte(i))
	}
	return out
}

// tlsClientHello returns a Client Hello with the given session ID, cipher suites, compression methods and
// extension list (the bytes behind the length of the list).
func tlsClientHello(version uint16, secs uint32, sessionID []byte, suites []uint16, methods, exts []byte) []byte {
	body := be16(version)
	body = append(body, tlsRandom(secs)...)
	body = append(body, byte(len(sessionID)))
	body = append(body, sessionID...)
	body = append(body, be16(uint16(len(suites)*2))...)
	for _, s := range suites {
		body = append(body, be16(s)...)
	}
	body = append(body, byte(len(methods)))
	body = append(body, methods...)
	return append(body, exts...)
}

func tlsServerHello(version uint16, secs uint32, sessionID []byte, suite uint16, exts []byte) []byte {
	body := be16(version)
	body = append(body, tlsRandom(secs)...)
	body = append(body, byte(len(sessionID)))
	body = append(body, sessionID...)
	body = append(body, be16(suite)...)
	body = append(body, 0)
	return append(body, exts...)
}

func tlsOverTCP(sport, dport uint16, records []byte) []byte {
	return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(sport, dport), gopacket.Payload(records))
}

func TestTLS(t *testing.T) {
	const v12, v13 = 0x0303, 0x0304
	name := append(append(be16(14), 0), append(be16(11), "example.com"...)...)
	shares := append(append(be16(0x001d, 4), 1, 2, 3, 4), append(be16(0x0017, 2), 9, 9)...)
	certs := append(append(be24(5), 1, 2, 3, 4, 5), append(be24(3), 6, 7, 8)...)
	entry := append(append(be24(4), 1, 2, 3, 4), be16(0)...)
	checkGolden(t, "tls.json", []goldenCase{
		{"Client Hello with extensions", tlsOverTCP(40000, 443, tlsRecord(22, v12, tlsHandshake(1, tlsClientHello(v12, 1700000000, nil,
			[]uint16{0x1301, 0xc02f, 0x3a3a}, []byte{0}, tlsExtensions(
				tlsExt(0, name),
				tlsALPN("h2", "http/1.1"),
				tlsExt(10, be16(6, 0x001d, 0x0017, 0x3a3a)),
				tlsExt(43, append([]byte{6}, be16(v13, v12, 0x3a3a)...)),
				tlsExt(51, append(be16(uint16(len(shares))), shares...)),
				tlsExt(0x1234, []byte{1, 2, 3}),
				tlsExt(0x3a3a, nil),
				tlsExt(13, []byte{4, 3, 8, 4}),
			))))), layers.LinkTypeEthernet, "tls", 0},
		{"Client Hello without extensions", tlsOverTCP(40000, 443, testpackets.TLSClientHello()), layers.LinkTypeEthernet, "tls", 0},
		{"Client Hello in a record of version TLS 1.3", tlsOverTCP(40000, 443, tlsRecord(22, v13, tlsHandshake(1, tlsClientHello(v12, 1700000000, nil,
			[]uint16{0x1301}, []byte{0}, nil)))), layers.LinkTypeEthernet, "tls", 0},
		{"Server Hello with extensions", tlsOverTCP(443, 40000, tlsRecord(22, v12, tlsHandshake(2, tlsServerHello(v12, 1700000001, nil, 0x1301, tlsExtensions(
			tlsExt(43, be16(v13)),
			tlsExt(51, be16(0x001d, 4, 1, 2, 3, 4)),
			tlsALPN("h2"),
			tlsExt(11, []byte{1, 0}),
			tlsExt(65281, []byte{0}),
		))))), layers.LinkTypeEthernet, "tls", 0},
		{"Server Hello with a session ID", tlsOverTCP(443, 40000, tlsRecord(22, v12, tlsHandshake(2, tlsServerHello(v12, 1700000001, []byte{0xaa, 0xbb, 0xcc, 0xdd}, 0xc02f, nil)))),
			layers.LinkTypeEthernet, "tls", 0},
		{"Certificate with two certificates", tlsOverTCP(443, 40000, tlsRecord(22, v12, tlsHandshake(11, append(be24(len(certs)), certs...)))), layers.LinkTypeEthernet, "tls", 0},
		{"Certificate of TLS 1.3 with a request context", tlsOverTCP(443, 40000, tlsRecord(22, v12, tlsHandshake(11,
			append(append([]byte{3}, 'a', 'b', 'c'), append(be24(len(entry)), entry...)...)))), layers.LinkTypeEthernet, "tls", 0},
		{"Several handshake messages in one record", tlsOverTCP(443, 40000, tlsRecord(22, v12, append(tlsHandshake(14, nil), tlsHandshake(20, make([]byte, 12))...))),
			layers.LinkTypeEthernet, "tls", 0},
		{"Handshake message that goes on in another record", tlsOverTCP(443, 40000, tlsRecord(22, v12, append([]byte{11, 0, 0, 100}, make([]byte, 10)...))),
			layers.LinkTypeEthernet, "tls", 0},
		{"Handshake message that goes on behind another one", tlsOverTCP(443, 40000, tlsRecord(22, v12, append(tlsHandshake(14, nil), 1, 0, 0, 50, 9, 9))),
			layers.LinkTypeEthernet, "tls", 0},
		{"Encrypted handshake record", tlsOverTCP(443, 40000, tlsRecord(22, v12, append([]byte{99, 0, 0, 20}, make([]byte, 20)...))), layers.LinkTypeEthernet, "tls", 0},
		{"Encrypted handshake record that starts with zero bytes", tlsOverTCP(443, 40000, tlsRecord(22, v12, append(make([]byte, 9), tlsRandom(1700000000)...))), layers.LinkTypeEthernet, "tls", 0},
		{"Change Cipher Spec and an alert", tlsOverTCP(40000, 443, append(tlsRecord(20, v12, []byte{1}), tlsRecord(21, v12, []byte{2, 40})...)), layers.LinkTypeEthernet, "tls", 0},
		{"Alert that closes the connection", tlsOverTCP(40000, 443, tlsRecord(21, v12, []byte{1, 0})), layers.LinkTypeEthernet, "tls", 0},
		{"Alert of a level and a description Wireshark does not know", tlsOverTCP(40000, 443, tlsRecord(21, v12, []byte{7, 200})), layers.LinkTypeEthernet, "tls", 0},
		{"Encrypted alert", tlsOverTCP(40000, 443, tlsRecord(21, v12, []byte{1, 2, 3})), layers.LinkTypeEthernet, "tls", 0},
		{"Application Data", tlsOverTCP(40000, 443, tlsRecord(23, v12, []byte{1, 2, 3, 4, 5, 6, 7, 8})), layers.LinkTypeEthernet, "tls", 0},
		{"Application Data of 140 bytes", tlsOverTCP(40000, 443, tlsRecord(23, v12, bytes.Repeat([]byte{0x5a}, 140))), layers.LinkTypeEthernet, "tls", 0},
		{"Heartbeat record", tlsOverTCP(40000, 443, tlsRecord(24, v12, []byte{1, 0, 2})), layers.LinkTypeEthernet, "tls", 0},
		{"Record cut by the end of the segment", tlsOverTCP(40000, 443, append([]byte{22, 3, 3, 1, 44}, make([]byte, 10)...)), layers.LinkTypeEthernet, "tls", 0},
		{"Record of an unknown type", tlsOverTCP(40000, 443, tlsRecord(42, v12, []byte{1, 2, 3})), layers.LinkTypeEthernet, "tls", 0},
		{"Bytes that are not a record behind a record", tlsOverTCP(40000, 443, append(tlsRecord(20, v12, []byte{1}), 0x30, 0x82, 0x01, 0x1e, 1, 2, 3, 4, 5, 6, 7)), layers.LinkTypeEthernet, "tls", 0},
		{"Record of a version Wireshark does not know", tlsOverTCP(40000, 443, tlsRecord(22, 0x0305, tlsHandshake(1, tlsClientHello(v12, 1700000000, nil, []uint16{0x1301}, []byte{0}, nil)))),
			layers.LinkTypeEthernet, "tls", 0},
		{"Record whose header the segment cuts", tlsOverTCP(40000, 443, append(tlsRecord(20, v12, []byte{1}), 22, 3, 3)), layers.LinkTypeEthernet, "tls", 0},
		{"Client Hello that ends inside its cipher suites", tlsOverTCP(40000, 443, tlsRecord(22, v12, tlsHandshake(1, tlsClientHello(v12, 1700000000, nil, []uint16{0x1301}, []byte{0}, nil)[:37]))),
			layers.LinkTypeEthernet, "tls", 0},
	})
}

func TestTLSIsShownOnEveryPortGopacketTakesForTLS(t *testing.T) {
	cut := append([]byte{23, 3, 3, 0, 200}, 1, 2, 3)
	for _, port := range []uint16{443, 636, 989, 990, 992, 993, 994, 995, 5061, 5082, 5083} {
		for _, c := range []struct {
			name         string
			sport, dport uint16
		}{{"to the port", 40000, port}, {"from the port", port, 40000}} {
			t.Run(fmt.Sprintf("%d %s", port, c.name), func(t *testing.T) {
				data := tlsOverTCP(c.sport, c.dport, cut)
				root := Build(data, frameOf(data), decode(data, layers.LinkTypeEthernet), nil)
				want := []string{"eth@0+14", "ipv4@14+20", "tcp@34+20", "tls@54+8"}
				if got := outline(root); !reflect.DeepEqual(got, want) {
					t.Errorf("outline = %v, want %v", got, want)
				}
			})
		}
	}
}

func TestTLSStaysDataOnAPortGopacketDoesNotTakeForTLS(t *testing.T) {
	payload := append([]byte{23, 3, 3, 0, 200}, 1, 2, 3)
	data := tlsOverTCP(40000, 4443, payload)
	root := Build(data, frameOf(data), decode(data, layers.LinkTypeEthernet), nil)
	want := []string{"eth@0+14", "ipv4@14+20", "tcp@34+20", "data@54+8"}
	if got := outline(root); !reflect.DeepEqual(got, want) {
		t.Errorf("outline = %v, want %v", got, want)
	}
}

// TestTLSIsReadHereWhetherOrNotGopacketDecodesIt shows that the TLS layer is this package's own, over the whole
// payload, for segments gopacket decodes as TLS and for segments it does not.
func TestTLSIsReadHereWhetherOrNotGopacketDecodesIt(t *testing.T) {
	for _, c := range []struct {
		name    string
		payload []byte
	}{
		{"records gopacket decodes", testpackets.TLSClientHello()},
		{"a record gopacket cannot decode", append([]byte{23, 3, 3, 0, 200}, 1, 2, 3)},
		{"bytes that are not TLS", []byte("TCP payload that is not TLS")},
	} {
		t.Run(c.name, func(t *testing.T) {
			data := tlsOverTCP(40000, 443, c.payload)
			ls := decode(data, layers.LinkTypeEthernet)
			if len(ls) != 4 {
				t.Fatalf("layers = %d, want 4", len(ls))
			}
			m, ok := ls[3].(*Message)
			if !ok || m.LayerType() != layers.LayerTypeTLS || !bytes.Equal(m.LayerContents(), c.payload) {
				t.Errorf("layer = %#v, want the TLS layer of this package over %d bytes", ls[3], len(c.payload))
			}
		})
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/prototree/ -run 'TestTLS'`

Expected: FAIL。`TestTLS` 报 `the trees differ from testdata/tls.json`，第一个差异在 "Client Hello with extensions"：节点的 `show` 是 `Client Hello`，少了 ` (SNI=example.com)`。

- [ ] **Step 3: 实现 Hello 消息、扩展和证书**

在 `internal/prototree/tls.go` 里，把 import 块的前三行换成带 `time` 的四行：

```go
import (
	"fmt"
	"strings"
```

换成：

```go
import (
	"fmt"
	"strings"
	"time"
```

在 `internal/prototree/tls.go` 里，把 `clientHello` 的空函数换成完整的实现：

```go
func (r *tlsReader) clientHello(n *model.Node, at, end int, version uint16) {}
```

换成：

```go
func (r *tlsReader) clientHello(n *model.Node, at, end int, version uint16) {
	b := r.b
	at = r.hello(n, at, end, version)
	if at < 0 || !r.fits(at, 2, end, "the cipher suites length") {
		return
	}
	size := int(b.u16(at))
	b.field(n, at, 2, "Cipher Suites Length", "tls.handshake.cipher_suites_length", dec(size), dec(size))
	at += 2
	if !r.fits(at, size, end, "the cipher suites") {
		return
	}
	r.cipherSuites(n, at, at+size)
	at += size
	if !r.fits(at, 1, end, "the compression methods length") {
		return
	}
	size = int(b.u8(at))
	b.field(n, at, 1, "Compression Methods Length", "tls.handshake.comp_methods_length", dec(size), dec(size))
	at++
	if !r.fits(at, size, end, "the compression methods") {
		return
	}
	r.compressionMethods(n, at, at+size)
	at += size
	if at < end {
		r.extensions(n, at, end, false)
	}
}
```

在 `internal/prototree/tls.go` 里，把 `serverHello` 的空函数换成完整的实现：

```go
func (r *tlsReader) serverHello(n *model.Node, at, end int, version uint16) {}
```

换成：

```go
func (r *tlsReader) serverHello(n *model.Node, at, end int, version uint16) {
	b := r.b
	at = r.hello(n, at, end, version)
	if at < 0 || !r.fits(at, 3, end, "the cipher suite and the compression method") {
		return
	}
	v, c := b.u16(at), b.u8(at+2)
	b.field(n, at, 2, "Cipher Suite", "tls.handshake.ciphersuite", hexOf(v, 4), named(tlsCipherSuites, v, hexOf(v, 4)))
	b.field(n, at+2, 1, "Compression Method", "tls.handshake.comp_method", dec(c), compressionMethod(c))
	at += 3
	if at < end {
		r.extensions(n, at, end, true)
	}
}
```

在 `internal/prototree/tls.go` 里，把 `certificate` 的空函数换成完整的实现：

```go
func (r *tlsReader) certificate(n *model.Node, at, end int) {}
```

换成：

```go
// certificate reads a Certificate message. TLS 1.3 puts a certificate request context in front of the list and
// extensions behind every certificate. The version of the session is not known here, so the layout that fits the
// bytes is the one that is read.
func (r *tlsReader) certificate(n *model.Node, at, end int) {
	mark := len(n.Children)
	if r.certificate13(n, at, end) {
		return
	}
	// What the layout that did not fit added to the tree is not part of the message.
	n.Children = n.Children[:mark]
	if r.certificate12(n, at, end) {
		return
	}
	n.Children = n.Children[:mark]
	r.b.fail(at, "the message is not a certificate list")
}
```

在 `internal/prototree/tls.go` 末尾追加：

```go
var tlsServerNameTypes = map[uint8]string{0: "host_name"}

// hello reads what a Client Hello and a Server Hello have in common up to the session ID and returns where the
// session ID ends, or -1 when the message ends before that.
func (r *tlsReader) hello(n *model.Node, at, end int, version uint16) int {
	b := r.b
	if !r.fits(at, 35, end, "the version, the random and the session ID length") {
		return -1
	}
	v := b.u16(at)
	b.field(n, at, 2, "Version", "tls.handshake.version", hexOf(v, 4), named(tlsVersions, v, hexOf(v, 4)))
	r.random(n, at+2, version)
	at += 34
	size := int(b.u8(at))
	b.field(n, at, 1, "Session ID Length", "tls.handshake.session_id_length", dec(size), dec(size))
	at++
	if !r.fits(at, size, end, "the session ID") {
		return -1
	}
	if size > 0 {
		raw := b.buf[at : at+size]
		b.field(n, at, size, "Session ID", "tls.handshake.session_id", blob(raw), blob(raw))
	}
	return at + size
}

func (r *tlsReader) random(n *model.Node, at int, version uint16) {
	b := r.b
	raw := b.buf[at : at+32]
	f := b.field(n, at, 32, "Random", "tls.handshake.random", blob(raw), blob(raw))
	if version == 0x0304 {
		// TLS 1.3 has no time in the random.
		return
	}
	secs := b.u32(at)
	b.field(f, at, 4, "GMT Unix Time", "tls.handshake.random_time", dec(secs), time.Unix(int64(secs), 0).UTC().Format("Jan 2, 2006 15:04:05 MST"))
	b.field(f, at+4, 28, "Random Bytes", "tls.handshake.random_bytes", blob(raw[4:]), blob(raw[4:]))
}

func (r *tlsReader) cipherSuites(n *model.Node, at, end int) {
	b := r.b
	count := (end - at) / 2
	g := r.group(n, at, end-at, "Cipher Suites", "tls.handshake.ciphersuites", fmt.Sprintf("Cipher Suites (%d suite%s)", count, plural(count)))
	for ; at+2 <= end; at += 2 {
		v := b.u16(at)
		b.field(g, at, 2, "Cipher Suite", "tls.handshake.ciphersuite", hexOf(v, 4), named(tlsCipherSuites, v, hexOf(v, 4)))
	}
}

func (r *tlsReader) compressionMethods(n *model.Node, at, end int) {
	b := r.b
	count := end - at
	g := r.group(n, at, count, "Compression Methods", "tls.handshake.comp_methods", fmt.Sprintf("Compression Methods (%d method%s)", count, plural(count)))
	for ; at < end; at++ {
		v := b.u8(at)
		b.field(g, at, 1, "Compression Method", "tls.handshake.comp_method", dec(v), compressionMethod(v))
	}
}

// compressionMethod is how Wireshark shows a compression method: by number below the reserved range, by range above.
func compressionMethod(v uint8) string {
	switch {
	case v < 64:
		return dec(v)
	case v < 193:
		return fmt.Sprintf("Reserved - to be assigned by IANA (%d)", v)
	default:
		return fmt.Sprintf("Private use range (%d)", v)
	}
}

// extensions reads the extension list that starts at at and ends at end.
func (r *tlsReader) extensions(n *model.Node, at, end int, server bool) {
	b := r.b
	if !r.fits(at, 2, end, "the extensions length") {
		return
	}
	total := int(b.u16(at))
	b.field(n, at, 2, "Extensions Length", "tls.handshake.extensions_length", dec(total), dec(total))
	at += 2
	if !r.fits(at, total, end, "the extensions") {
		return
	}
	end = at + total
	for end-at >= 4 {
		typ, size := b.u16(at), int(b.u16(at+2))
		ext := b.add(n, &model.Node{Name: "Extension", Field: "tls.handshake.extension",
			Show: fmt.Sprintf("Extension: %s (len=%d)", nameOr(tlsExtensionTypes, typ, "Unknown (%d)"), size)}, at, min(4+size, end-at))
		b.field(ext, at, 2, "Type", "tls.handshake.extension.type", dec(typ), named(tlsExtensionTypes, typ, dec(typ)))
		b.field(ext, at+2, 2, "Length", "tls.handshake.extension.len", dec(size), dec(size))
		at += 4
		if !r.fits(at, size, end, "the extension data") {
			return
		}
		// Wireshark appends what some extensions tell to the title of the extension.
		var more string
		switch typ {
		case 0:
			more = r.serverName(ext, at, at+size)
		case 16:
			r.alpn(ext, at, at+size)
		case 10:
			r.supportedGroups(ext, at, at+size)
		case 43:
			more = r.supportedVersions(ext, at, at+size, server)
		case 40, 51:
			more = r.keyShare(ext, at, at+size, server)
		default:
			raw := b.buf[at : at+size]
			b.field(ext, at, size, "Data", "tls.handshake.extension.data", blob(raw), blob(raw))
		}
		ext.Show += more
		at += size
		if !b.ok() {
			return
		}
	}
}

// serverName reads the server names of a server_name extension; the first host name goes into the Info column.
func (r *tlsReader) serverName(ext *model.Node, at, end int) string {
	b := r.b
	sub := b.add(ext, &model.Node{Name: "Server Name Indication extension"}, at, end-at)
	if !r.fits(at, 2, end, "the server name list length") {
		return ""
	}
	total := int(b.u16(at))
	b.field(sub, at, 2, "Server Name list length", "tls.handshake.extensions_server_name_list_len", dec(total), dec(total))
	at += 2
	if !r.fits(at, total, end, "the server name list") {
		return ""
	}
	end = at + total
	more := ""
	for at < end {
		if !r.fits(at, 3, end, "a server name") {
			return more
		}
		typ, size := b.u8(at), int(b.u16(at+1))
		b.field(sub, at, 1, "Server Name Type", "tls.handshake.extensions_server_name_type", dec(typ), named(tlsServerNameTypes, typ, dec(typ)))
		b.field(sub, at+1, 2, "Server Name length", "tls.handshake.extensions_server_name_len", dec(size), dec(size))
		at += 3
		if !r.fits(at, size, end, "a server name") {
			return more
		}
		name := printable(string(b.buf[at : at+size]))
		b.field(sub, at, size, "Server Name", "tls.handshake.extensions_server_name", name, name)
		if typ == 0 {
			more = " name=" + name
			r.info[len(r.info)-1] += " (SNI=" + name + ")"
		}
		at += size
	}
	return more
}

func (r *tlsReader) alpn(ext *model.Node, at, end int) {
	b := r.b
	if !r.fits(at, 2, end, "the ALPN length") {
		return
	}
	total := int(b.u16(at))
	b.field(ext, at, 2, "ALPN Extension Length", "tls.handshake.extensions_alpn_len", dec(total), dec(total))
	at += 2
	if !r.fits(at, total, end, "the ALPN protocols") {
		return
	}
	end = at + total
	g := r.group(ext, at, total, "ALPN Protocol", "tls.handshake.extensions_alpn_list", "")
	for at < end {
		if !r.fits(at, 1, end, "an ALPN protocol") {
			return
		}
		size := int(b.u8(at))
		b.field(g, at, 1, "ALPN string length", "tls.handshake.extensions_alpn_str_len", dec(size), dec(size))
		at++
		if !r.fits(at, size, end, "an ALPN protocol") {
			return
		}
		name := printable(string(b.buf[at : at+size]))
		b.field(g, at, size, "ALPN Next Protocol", "tls.handshake.extensions_alpn_str", name, name)
		at += size
	}
}

func (r *tlsReader) supportedGroups(ext *model.Node, at, end int) {
	b := r.b
	if !r.fits(at, 2, end, "the supported groups length") {
		return
	}
	total := int(b.u16(at))
	b.field(ext, at, 2, "Supported Groups List Length", "tls.handshake.extensions_supported_groups_length", dec(total), dec(total))
	at += 2
	if !r.fits(at, total, end, "the supported groups") {
		return
	}
	end = at + total
	count := (end - at) / 2
	g := r.group(ext, at, total, "Supported Groups", "tls.handshake.extensions_supported_groups", fmt.Sprintf("Supported Groups (%d group%s)", count, plural(count)))
	for ; at+2 <= end; at += 2 {
		v := b.u16(at)
		b.field(g, at, 2, "Supported Group", "tls.handshake.extensions_supported_group", dec(v), named(tlsGroups, v, dec(v)))
	}
}

// supportedVersions reads a supported_versions extension: a list in a Client Hello, one version in a Server Hello.
func (r *tlsReader) supportedVersions(ext *model.Node, at, end int, server bool) string {
	b := r.b
	var names []string
	add := func(at int) {
		v := b.u16(at)
		b.field(ext, at, 2, "Supported Version", "tls.handshake.extensions.supported_version", hexOf(v, 4), named(tlsVersions, v, hexOf(v, 4)))
		if !isGREASE(v) {
			names = append(names, nameOr(tlsVersions, v, "Unknown (0x%04x)"))
		}
	}
	if server {
		if !r.fits(at, 2, end, "the supported version") {
			return ""
		}
		add(at)
	} else {
		if !r.fits(at, 1, end, "the supported versions length") {
			return ""
		}
		total := int(b.u8(at))
		b.field(ext, at, 1, "Supported Versions length", "tls.handshake.extensions.supported_versions_len", dec(total), dec(total))
		at++
		if !r.fits(at, total, end, "the supported versions") {
			return ""
		}
		for end = at + total; at+2 <= end; at += 2 {
			add(at)
		}
	}
	if len(names) == 0 {
		return ""
	}
	return " " + strings.Join(names, ", ")
}

// keyShare reads a key_share extension: a list of entries in a Client Hello, one entry in a Server Hello.
func (r *tlsReader) keyShare(ext *model.Node, at, end int, server bool) string {
	b := r.b
	sub := b.add(ext, &model.Node{Name: "Key Share extension"}, at, end-at)
	var names []string
	if server {
		if next, name := r.keyShareEntry(sub, at, end); next > 0 {
			names = append(names, name)
		}
	} else {
		if !r.fits(at, 2, end, "the client key share length") {
			return ""
		}
		total := int(b.u16(at))
		b.field(sub, at, 2, "Client Key Share Length", "tls.handshake.extensions_key_share_client_length", dec(total), dec(total))
		at += 2
		if !r.fits(at, total, end, "the client key shares") {
			return ""
		}
		for end = at + total; end-at >= 4; {
			next, name := r.keyShareEntry(sub, at, end)
			if next < 0 {
				break
			}
			names = append(names, name)
			at = next
		}
	}
	if len(names) == 0 {
		return ""
	}
	return " " + strings.Join(names, ", ")
}

// keyShareEntry reads the entry [at, end) and returns where it ends and the name of its group.
func (r *tlsReader) keyShareEntry(sub *model.Node, at, end int) (int, string) {
	b := r.b
	if !r.fits(at, 4, end, "a key share entry") {
		return -1, ""
	}
	group, size := b.u16(at), int(b.u16(at+2))
	if !r.fits(at+4, size, end, "a key exchange") {
		return -1, ""
	}
	name := nameOr(tlsGroups, group, "Unknown (%d)")
	e := b.add(sub, &model.Node{Name: "Key Share Entry", Show: fmt.Sprintf("Key Share Entry: Group: %s, Key Exchange length: %d", name, size)}, at, 4+size)
	b.field(e, at, 2, "Group", "tls.handshake.extensions_key_share_group", dec(group), named(tlsGroups, group, dec(group)))
	b.field(e, at+2, 2, "Key Exchange Length", "tls.handshake.extensions_key_share_key_exchange_length", dec(size), dec(size))
	raw := b.buf[at+4 : at+4+size]
	b.field(e, at+4, size, "Key Exchange", "tls.handshake.extensions_key_share_key_exchange", blob(raw), blob(raw))
	return at + 4 + size, name
}

func (r *tlsReader) certificate13(n *model.Node, at, end int) bool {
	b := r.b
	if end-at < 4 {
		return false
	}
	size := int(b.u8(at))
	if at+4+size > end {
		return false
	}
	b.field(n, at, 1, "Certificate Request Context Length", "tls.handshake.certificate_request_context_length", dec(size), dec(size))
	at++
	if size > 0 {
		raw := b.buf[at : at+size]
		b.field(n, at, size, "Certificate Request Context", "tls.handshake.certificate_request_context", blob(raw), blob(raw))
	}
	return r.certificates(n, at+size, end, true)
}

func (r *tlsReader) certificate12(n *model.Node, at, end int) bool {
	if end-at < 3 {
		return false
	}
	return r.certificates(n, at, end, false)
}

// certificates reads the list that starts at at: its length and one entry per certificate. It reports false when
// the bytes are not such a list.
func (r *tlsReader) certificates(n *model.Node, at, end int, extensions bool) bool {
	b := r.b
	total := r.u24(at)
	if at+3+total != end {
		return false
	}
	b.field(n, at, 3, "Certificates Length", "tls.handshake.certificates_length", dec(total), dec(total))
	at += 3
	var list *model.Node
	if total > 0 {
		list = r.group(n, at, total, "Certificates", "tls.handshake.certificates", fmt.Sprintf("Certificates (%d bytes)", total))
	}
	for at < end {
		if end-at < 3 {
			return false
		}
		size := r.u24(at)
		b.field(list, at, 3, "Certificate Length", "tls.handshake.certificate_length", dec(size), dec(size))
		at += 3
		if at+size > end {
			return false
		}
		raw := b.buf[at : at+size]
		b.field(list, at, size, "Certificate", "tls.handshake.certificate", blob(raw), blob(raw))
		at += size
		if extensions {
			if end-at < 2 || at+2+int(b.u16(at)) > end {
				return false
			}
			size = int(b.u16(at))
			r.extensions(list, at, at+2+size, false)
			if !b.ok() {
				return true
			}
			at += 2 + size
		}
	}
	return true
}

func (r *tlsReader) group(parent *model.Node, at, size int, name, id, show string) *model.Node {
	return r.b.add(parent, &model.Node{Name: name, Field: id, Show: show}, at, size)
}

// isGREASE reports whether v is one of the values RFC 8701 reserves for keeping implementations honest.
func isGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && v>>8 == v&0xff
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/prototree/ -run 'TestTLS' -v`

Expected: PASS（`TestTLS` 的 25 个 golden 用例和三个直接测试）。

- [ ] **Step 5: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 6: 提交**

```bash
git add internal/prototree/tls.go internal/prototree/tls_test.go internal/prototree/testdata/tls.json
git commit -m "feat: decode the hello messages and certificates of TLS"
```

---

### Task 6: Info 取自树、整包测试与模糊测试种子

**Files:**
- Create: `internal/decode/app_test.go`
- Modify: `internal/prototree/tree.go`
- Modify: `internal/prototree/fuzz_test.go`
- Modify: `internal/decode/decode.go`
- Modify: `internal/decode/info.go`
- Modify: `internal/decode/summary.go`
- Modify: `internal/decode/fuzz_test.go`

**Interfaces:**
- Consumes: 任务 1 的 `OwnSummary`、`Summary`；任务 2–5 的解码器；上一份计划的 `layerSummary`、`infoOf`、`Build` 的 `describe` 回调。
- Produces:
  - `Build`：摘要回调返回空字符串时保留解码器写进协议节点的 `show`。
  - `layerSummary`：对 `OwnSummary` 的层返回空字符串。
  - `infoOf(ls []gopacket.Layer, fallback string, tree *model.Node) string`：先取 `prototree.Summary(tree)`，非空就用它。

- [ ] **Step 1: 写失败的测试**

`internal/decode/app_test.go`（完整文件）：

```go
package decode

import (
	"reflect"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func appTCP(sport, dport uint16, payload []byte) []byte {
	return ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(sport, dport), gopacket.Payload(payload))
}

func appUDP(sport, dport uint16, payload []byte) []byte {
	return ethernet(testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(sport, dport), gopacket.Payload(payload))
}

// nodeWithAbbr returns the first node of the tree that has the given abbreviation.
func nodeWithAbbr(n *model.Node, abbr string) *model.Node {
	if n.Abbr == abbr {
		return n
	}
	for _, c := range n.Children {
		if found := nodeWithAbbr(c, abbr); found != nil {
			return found
		}
	}
	return nil
}

func TestApplicationProtocols(t *testing.T) {
	query := testpackets.DNSQuery(0x1234, "example.com")
	response := append([]byte{}, query...)
	response[2], response[3] = 0x81, 0x83
	overTCP := append([]byte{0, byte(len(query))}, query...)
	cases := []struct {
		name     string
		data     []byte
		protocol string
		layers   []string
		info     string
		// node is the protocol node of the tree that shows the Info; show is what it shows, when that is not the Info.
		node string
		show *string
	}{
		{"DNS query", appUDP(40000, 53, query), "DNS", []string{"eth", "ipv4", "udp", "dns"}, "Standard query 0x1234 A example.com", "dns", nil},
		{"DNS response", appUDP(53, 40000, response), "DNS", []string{"eth", "ipv4", "udp", "dns"}, "Standard query response 0x1234 No such name A example.com", "dns", nil},
		{"DNS query over TCP", appTCP(40000, 53, overTCP), "DNS", []string{"eth", "ipv4", "tcp", "dns"}, "Standard query 0x1234 A example.com", "dns", nil},
		{"mDNS query", appUDP(5353, 5353, testpackets.DNSQuery(0, "printer.local")), "mDNS", []string{"eth", "ipv4", "udp", "mdns"},
			"Standard query 0x0000 A printer.local, \"QM\" question", "mdns", nil},
		{"HTTP request", appTCP(40000, 80, []byte("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")), "HTTP", []string{"eth", "ipv4", "tcp", "http"},
			"GET /index.html HTTP/1.1", "http", nil},
		{"HTTP response", appTCP(80, 40000, []byte("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\n")), "HTTP", []string{"eth", "ipv4", "tcp", "http"},
			"HTTP/1.1 404 Not Found (text/plain)", "http", nil},
		{"TLS Client Hello", appTCP(40000, 443, testpackets.TLSClientHello()), "TLS", []string{"eth", "ipv4", "tcp", "tls"}, "Client Hello", "tls", nil},
		{"TLS records", appTCP(40000, 443, []byte{20, 3, 3, 0, 1, 1, 21, 3, 3, 0, 2, 1, 0}), "TLS", []string{"eth", "ipv4", "tcp", "tls"},
			"Change Cipher Spec, Alert (Level: Warning, Description: Close Notify)", "tls", nil},
		// A record the end of the segment cuts says nothing in the Info column, which falls back to the TCP line.
		{"TLS record cut by the end of the segment", appTCP(40000, 443, []byte{22, 3, 3, 1, 44, 0, 0}), "TLS", []string{"eth", "ipv4", "tcp", "tls"},
			"40000 → 443 [.] Seq=0 Ack=0 Win=65535 Len=7", "tls", ptr("")},
		{"bytes that are not TLS on port 443", appTCP(40000, 443, []byte("hello")), "TLS", []string{"eth", "ipv4", "tcp", "tls"}, "Unknown Record", "tls", nil},
		{"the middle of an HTTP message on port 80", appTCP(40000, 80, []byte("the middle of a message")), "TCP", []string{"eth", "ipv4", "tcp"},
			"40000 → 80 [.] Seq=0 Ack=0 Win=65535 Len=23", "", nil},
		{"an HTTP request on another port", appTCP(40000, 8080, []byte("GET / HTTP/1.1\r\n\r\n")), "TCP", []string{"eth", "ipv4", "tcp"},
			"40000 → 8080 [.] Seq=0 Ack=0 Win=65535 Len=18", "", nil},
		{"a DNS query on another port", appUDP(40000, 5354, query), "UDP", []string{"eth", "ipv4", "udp"}, "40000 → 5354 Len=29", "", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := decodeFrame(t, c.data, layers.LinkTypeEthernet)
			if res.Packet.Protocol != c.protocol {
				t.Errorf("protocol = %q, want %q", res.Packet.Protocol, c.protocol)
			}
			if !reflect.DeepEqual(res.Packet.Layers, c.layers) {
				t.Errorf("layers = %v, want %v", res.Packet.Layers, c.layers)
			}
			if res.Packet.Info != c.info {
				t.Errorf("info = %q, want %q", res.Packet.Info, c.info)
			}
			if c.node == "" {
				return
			}
			node := nodeWithAbbr(res.Tree, c.node)
			if node == nil {
				t.Fatalf("the tree has no %s node", c.node)
			}
			want := res.Packet.Info
			if c.show != nil {
				want = *c.show
			}
			if node.Show != want {
				t.Errorf("the %s node shows %q, want %q", c.node, node.Show, want)
			}
		})
	}
}

func ptr(s string) *string { return &s }
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/decode/ -run 'TestApplicationProtocols'`

Expected: FAIL。子测试报 Info 不对，例如 "DNS query" 的 `info = "40000 → 53 Len=29", want "Standard query 0x1234 A example.com"`，以及 `the dns node shows "", want "40000 → 53 Len=29"`。

- [ ] **Step 3: 让 Info 取自树**

在 `internal/prototree/tree.go` 里，把 `Build` 的注释第二行换成新的说法：

```go
// when given, returns the summary line of the layer at an index; a layer without one keeps an empty show.
```

换成：

```go
// when given, returns the summary line of the layer at an index; a layer without one keeps the show its decoder wrote.
```

在 `internal/prototree/tree.go` 里，把 `Build` 里覆盖 `show` 的那一行换成只在摘要非空时覆盖：

```go
			node.Show = describe(ls, header)
```

换成：

```go
			if s := describe(ls, header); s != "" {
				node.Show = s
			}
```

在 `internal/decode/summary.go` 里，把 `layers` 的 import 换成它加上 `prototree` 的 import：

```go
	"github.com/gopacket/gopacket/layers"
```

换成：

```go
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/prototree"
```

在 `internal/decode/summary.go` 里，把 `layerSummary` 开头检查层内容的那一行换成它加上 `OwnSummary` 的检查：

```go
	if len(l.LayerContents()) == 0 {
```

换成：

```go
	if len(l.LayerContents()) == 0 {
		return ""
	}
	if prototree.OwnSummary(l.LayerType()) {
		// The application protocols write their own summary, the packet's Info.
```

在 `internal/decode/info.go` 里，把 `layers` 的 import 换成它加上 `model` 和 `prototree` 的 import：

```go
	"github.com/gopacket/gopacket/layers"
```

换成：

```go
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/prototree"
```

在 `internal/decode/info.go` 里，把 `infoOf` 的注释和函数头换成新的注释、函数头和开头的三行：

```go
// infoOf builds the Info column: from the last layer back, the first one with a format of its own decides, skipping undecoded bytes and layers gopacket failed to decode.
func infoOf(ls []gopacket.Layer, fallback string) string {
```

换成：

```go
// infoOf builds the Info column: an application layer the tree decoder summarised decides, and otherwise, from the
// last layer back, the first one with a format of its own, skipping undecoded bytes and layers gopacket failed to
// decode.
func infoOf(ls []gopacket.Layer, fallback string, tree *model.Node) string {
	if s := prototree.Summary(tree); s != "" {
		return s
	}
```

在 `internal/decode/decode.go` 里，把先算 Info 再建树的两行换成先建树、再用树算 Info：

```go
	pkt.Info = infoOf(ls, pkt.Protocol)
	res.Tree = prototree.Build(data, frame, ls, layerSummary)
```

换成：

```go
	res.Tree = prototree.Build(data, frame, ls, layerSummary)
	pkt.Info = infoOf(ls, pkt.Protocol, res.Tree)
```

- [ ] **Step 4: 给模糊测试加种子**

在 `internal/prototree/fuzz_test.go` 里，把最后一个样例帧换成它加上应用层协议的样例帧：

```go
		{testpackets.Beacon(), layers.LinkType(127)},
```

换成：

```go
		{testpackets.Beacon(), layers.LinkType(127)},
		// The application protocols: their layers are seeds for the decoders that read them.
		{dnsOverUDP(40000, 53, testpackets.DNSQuery(0x1234, "example.com")), layers.LinkTypeEthernet},
		{dnsOverUDP(40000, 53, dnsWireMessage(0x1a2b, 0x8180, [][]byte{dnsWireQuestion("www.example.com", 1, 1)},
			[][]byte{dnsWireRecord("example.com", 5, 1, 300, dnsWireName("www.example.com"))}, nil, nil)), layers.LinkTypeEthernet},
		{dnsOverUDP(5353, 5353, testpackets.DNSQuery(0, "printer.local")), layers.LinkTypeEthernet},
		{httpOverTCP(40000, 80, httpText("GET / HTTP/1.1\nHost: example.com\n\n")), layers.LinkTypeEthernet},
		{httpOverTCP(80, 40000, httpText("HTTP/1.1 200 OK\nContent-Type: text/html\n\nhi")), layers.LinkTypeEthernet},
		{tlsOverTCP(40000, 443, tlsRecord(22, 0x0303, tlsHandshake(1, tlsClientHello(0x0303, 1700000000, nil, []uint16{0x1301, 0xc02f}, []byte{0}, tlsExtensions(
			tlsExt(0, append(append(be16(14), 0), append(be16(11), "example.com"...)...)),
			tlsALPN("h2", "http/1.1"),
			tlsExt(10, be16(6, 0x001d, 0x0017, 0x3a3a)),
			tlsExt(43, append([]byte{6}, be16(0x0304, 0x0303, 0x3a3a)...)),
			tlsExt(51, append(be16(8), append(be16(0x001d, 4), 1, 2, 3, 4)...)),
		))))), layers.LinkTypeEthernet},
		{tlsOverTCP(443, 40000, tlsRecord(22, 0x0303, tlsHandshake(2, tlsServerHello(0x0303, 1700000001, nil, 0x1301, tlsExtensions(tlsExt(43, be16(0x0304)), tlsExt(51, be16(0x001d, 4, 1, 2, 3, 4))))))),
			layers.LinkTypeEthernet},
		{tlsOverTCP(443, 40000, tlsRecord(22, 0x0303, tlsHandshake(11, append(be24(8), append(be24(5), 1, 2, 3, 4, 5)...)))), layers.LinkTypeEthernet},
		{tlsOverTCP(40000, 443, append(tlsRecord(20, 0x0303, []byte{1}), tlsRecord(21, 0x0303, []byte{1, 0})...)), layers.LinkTypeEthernet},
		{tlsOverTCP(40000, 443, append([]byte{23, 3, 3, 1, 44}, 1, 2, 3)), layers.LinkTypeEthernet},
```

在 `internal/decode/fuzz_test.go` 里，把 `testpackets.Beacon()` 那一行换成它加上应用层协议的种子：

```go
		testpackets.Beacon(),
```

换成：

```go
		testpackets.Beacon(),
		appUDP(40000, 53, testpackets.DNSQuery(0x1234, "example.com")),
		appTCP(40000, 53, append([]byte{0, 29}, testpackets.DNSQuery(0x1234, "example.com")...)),
		appUDP(5353, 5353, testpackets.DNSQuery(0, "printer.local")),
		appTCP(40000, 80, []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")),
		appTCP(80, 40000, []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nhi")),
		appTCP(40000, 443, []byte{20, 3, 3, 0, 1, 1, 21, 3, 3, 0, 2, 1, 0}),
		appTCP(40000, 443, []byte{22, 3, 3, 1, 44, 0, 0}),
```

- [ ] **Step 5: 运行全部测试，确认通过**

Run: `go test ./... -v`

Expected: PASS（全仓库 162 个测试）。

- [ ] **Step 6: 跑 30 秒模糊测试**

Run: `go test ./internal/prototree/ -run '^$' -fuzz FuzzDecoders -fuzztime 30s`

Expected: PASS，没有崩溃或失败的输入。

Run: `go test ./internal/decode/ -run '^$' -fuzz FuzzPacket -fuzztime 30s`

Expected: PASS，没有崩溃或失败的输入。

- [ ] **Step 7: 跑基准并记下结果**

Run: `go test ./internal/decode/ -run '^$' -bench BenchmarkPacket -benchmem`

Expected: `tcp`、`tls`、`arp` 三个基准都跑完。把 `tls` 一行的耗时和分配数记进报告，和上一份计划记录的约 23 微秒/包对比。

- [ ] **Step 8: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 9: 提交**

```bash
git add internal/decode/app_test.go internal/decode/decode.go internal/decode/info.go internal/decode/summary.go internal/decode/fuzz_test.go internal/prototree/tree.go internal/prototree/fuzz_test.go
git commit -m "feat: take the Info of the application protocols from the tree"
```

---

## 执行后修订（2026-12-16）

计划于 2026-12-16 按 Subagent-driven 执行完毕：6 个任务各过一次独立评审，整分支终审和随后的一轮修复（提交 `f273d18`），最终 163 个测试、`gofmt -l .` 无输出、`go vet ./...` 无输出，两个模糊测试目标的种子都在。下面是执行结果与计划文字不一致的地方，以这里为准；各任务里的代码保持计划写作时的原样。

### 代码与计划不同的地方

1. **DNS 名字解析按偏移缓存**（终审后修复，提交 `f273d18`）。评审查出 `dnsName` 对每个问题、每条记录都从头走一遍压缩指针链：Q 个问题指向长 L 的指针链时开销是 O(Q×L)。实测一条约 24 KB 的构造消息（497 个问题、3000 长的链）约 284 ms，也是任务 6 里 FuzzDecoders 执行速率中途降到 0 的原因。现在 `dnsReader` 按偏移缓存每条消息里已经解出的名字（`resolveName`），每个偏移最多解一次；原有的 `[Malformed]` 文本、位置、字节范围、255 字节上限和全部已有 golden 不变。新增 `TestDNSResolvesASharedPointerChainOnce`（400 个问题指向 3000 长的指针链）。修复后 20 秒 FuzzDecoders 约 113 万次（每秒 2.4–9.6 万次）。
2. **OPT 记录的 TTL 字段按 Wireshark 修正**（终审后修复，提交 `f273d18`；计划与 golden 本身带着同样的错误）。RFC 6891 的 OPT 记录 TTL 4 个字节依次是：`dns.resp.ext_rcode`（`Higher bits in extended RCODE`，1 字节，十六进制两位）、`dns.resp.edns0_version`（1 字节，十进制）、`dns.resp.z` 和 `dns.resp.z.do`（2 字节）。原来把 EDNS0 version 放在第 1 个字节并取了扩展 RCODE 的值，Z/DO 的偏移少 1，而且没有 `ext_rcode` 字段。`testdata/dns.json` 的 "Response with an OPT record" 用例随之更新（Z/DO 的偏移从 81 改为 82），并新增 golden 用例 "Response with an OPT record whose extended RCODE and version are not zero"（TTL `0x01028000`：扩展 RCODE `0x01`、版本 2、Z `0x8000`、DO 置位）。
3. 任务 6 的 `summary.go` 摘要块是"替换一行"（`if len(l.LayerContents()) == 0 {`）：新块后面的原有 `return ""` 和 `}` 保留下来，成为 `OwnSummary` 分支的函数体。按计划的替换规则执行得到的正是最终代码（重放也是这个结果），任务 6 实现者报告过这一处读起来像缺了括号。

### 计划文字不准确的地方

- 测试数：计划记的各任务结束时 152、154、157、161、161、162 与重放一致；终审修复新增 1 个 DNS 测试，最终 163 个。
- 任务 3 的评审分派里有一句约束措辞（"DNS 沿用 gopacket 的层（只认端口 53）"）不准确：按计划，mDNS 是任务 1 自定义的 `LayerTypeMDNS` 层，DNS 解码器同时登记 `LayerTypeDNS` 和 `LayerTypeMDNS`；实现与计划一致。
- 取舍与出入第 7 条写"OPT 记录按 Wireshark 的字段"，但计划里的 golden 用的 TTL 值（`0x00008000`）掩盖了偏移错误，以第 2 条为准。
- 任务 2 的 `httpStart.complete` 字段在任务 2 里就计算了但最终没有读取；任务 4 的评审记的"被分段切开的记录没有 `[Malformed]`"是取舍第 10 条的本意。

### 与 spec 相关、需要知道的

- spec 已按本计划的"取舍与出入"同步：6.3（应用层识别与 TLS 端口上的层）、6.4（mDNS 归一为 `mDNS`）、6.5（DNS、HTTP、TLS 的 Info 细节与退回规则）、7.1（应用层协议节点的 `show` 是 Info）、7.2（DNS、HTTP、TLS 的覆盖内容，长字节串字段的 128 字节上限）。
- TLS 名字表整表取自 Wireshark 的 `packet-tls-utils.c`（0x001e 有重复的密码套件，取第一次出现的名字）；证书不解析 X.509。

### 留给入库管线

- 应用层协议节点的 `show` 就是包的 Info；`Layers` 列不包含 Data 层；HTTP 请求和响应的协议列都是 `HTTP`，mDNS 的协议列是 `mDNS`。
- 节点 JSON 里长字节串字段的 `value` 最多 384 个字符（128 字节的冒号十六进制）。

### 留给前端

- TLS 记录、握手消息、扩展，DNS 区段与记录，HTTP 头部都是分组节点，可直接折叠；`Packet is truncated` 与 `[Malformed]` 是按名称识别的节点。

### 性能参考（单线程，合并后的代码）

- BenchmarkPacket：TCP 约 10.3 微秒/包（181 次分配），TLS 约 21.5 微秒/包（374 次分配），ARP 约 5.2 微秒/包（100 次分配）。上一份计划记录的 TLS 约 23 微秒/包。

### 搁置的次要问题（评审裁定可以等）

- `prototree.Summary` 跳过 `show` 为空的应用层节点继续往前找；现有调用里只有被切开的 TLS 记录会走到（applayers.go）。
- `ShortName` 用 `typeName` 的英文文本判断 HTTP 请求/响应（names.go）；按计划原样。
- 折行的 HTTP 头部重建 `show` 时头名没有过 `printable`；没有冒号且不完整的头行没有 `value`（http.go）。
- `builder` 的 `u8`/`u16`/`u32`/`bytes` 直接索引 `b.buf[at]`，若调用方传入 `has` 允许的负数位置会 panic；现在只有 `field`/`add` 用负数位置。
- `dnsJoin` 测试辅助函数没有被用到；`dnsClassName` 在记录标题里遇到未知类返回裸 `Unknown`。
- DNS 名字超过 255 字节且溢出发生在缓存的指针后缀之后时，`[Malformed]` 的位置报指针处而不是溢出的标签（文本不变）；多偏移的指针环复用第一次解析的失败位置（自指测试的精确文本保留）。
- DNS 消息短于 12 字节时协议节点没有 `show`（Info 退回传输层）；区段失败后后续非空区段仍会生成空的分组节点；未处理 `dns.resp.z` 的 CO/Reserved 子位。
- TLS：Change Cipher Spec 长度大于 1 时只显示第 1 个字节；长度为 0 或 1 的告警记作 `Encrypted Alert` 不给 `[Malformed]`；扩展循环、密码套件的单数字节、key_share 的尾随字节静默略过；TLS 1.3 每证书扩展块里内层扩展长度越界时不再退回 TLS 1.2 布局；`serverName` 往 `r.info` 最后一项追加依赖 `handshake` 先写名字；`!fits` 分支排在 `!known` 之前，第一条之后类型未知且放不下的消息仍显示 `Encrypted Handshake Message (fragment)`；没有内容类型 25（Connection ID）和"已知消息后跟未知类型消息"的 golden 用例。
- `app_test.go` 里 DNS over TCP 的长度前缀用 `byte(len(query))`（测试查询固定 29 字节）。
