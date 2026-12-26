# acapa：pcap 分析平台（首期）设计

| 项 | 内容 |
|---|---|
| 日期 | 2026-12-14 |
| 模块 | `github.com/sre-zone/acapa` |
| 状态 | 已评审；2026-12-16 已按解析引擎、应用层协议、入库管线与前端的实现同步修订；总目标更新为完整复刻 PacketLens（见第 17 节） |
| 参考体验 | [PacketLens](https://zread.ai/ddosi/PacketLens)（纯前端 pcap 分析工作台） |

## 1. 背景与目标

acapa 是一个服务端的抓包文件分析平台。用户上传 pcap/pcapng 文件，服务端逐包解析并把结果写入数据库；外部系统通过 REST API 获取解析结果；同时提供一个效仿 PacketLens 体验的 Web 界面。

与 PacketLens 的区别：PacketLens 完全在浏览器内解析，数据不出本机；acapa 把解析放在服务端并持久化，因此能对外提供 API，多人也可以共享同一份解析结果。

### 1.1 已确认的决策

| 决策 | 结论 |
|---|---|
| 首期范围 | 核心闭环：上传 → 解析 → 逐包入库 → API → 前端浏览 |
| 数据库 | SQLite |
| 前端 | React + TypeScript，构建产物嵌入 Go 二进制 |
| 鉴权 | 首期不做，后期再加 |

### 1.2 成功标准

1. 上传 pcap/pcapng 后，每个数据包在数据库中各有一行摘要记录和一行明细记录。
2. 外部系统不经过前端，就能通过 API 分页、筛选并取回任意数据包的完整解析结果（摘要字段、协议树、原始字节）。
3. 前端可以浏览数据包列表，查看协议树并与十六进制视图双向联动高亮，查看基础统计图表。
4. 截断、畸形或未知的协议数据不会让解析中断，也不会让服务崩溃。
5. 服务在解析中途重启后，未完成的任务自动恢复。

### 1.3 非目标（首期不做）

- TCP/UDP 流还原与 Follow Stream
- TLS 解密、HTTP/2 明文还原
- 威胁规则、凭据提取、拓扑图、报告导出、GeoIP/ASN
- 鉴权与多用户
- Wireshark 式过滤表达式语法（首期为结构化筛选参数加关键字搜索）
- 取消正在进行的解析
- 多节点部署

## 2. 方案选择

| 方案 | 做法 | 结论 |
|---|---|---|
| A. 单二进制模块化单体 | 一个进程内运行 API、内嵌前端和解析 worker | **采用**。部署最简单，没有外部依赖；代价是解析任务在进程内，重启后要靠持久化的状态恢复 |
| B. 独立 worker 进程 | `serve` 与 `worker` 分离，用队列解耦 | 不采用。可以横向扩展，但运维更复杂，且 SQLite 只有一个写入者，扩展收益有限 |
| C. 浏览器端解析 | 照搬 PacketLens，在浏览器解析后回传入库 | 不采用。与“服务端解析、供外部系统取结果”的目标相悖，解析逻辑还要在 JS 里再实现一套 |

## 3. 总体架构

```
浏览器（React 单页应用，go:embed 内嵌）
   │  /api/v1/*（JSON）  +  静态资源
   ▼
acapa serve ─────────────────────────────────────────────
  api        net/http 路由与 handler
  store      SQLite 仓储与迁移（database/sql）
  ingest     任务队列、解析 worker、进度、启动恢复
  pcapfile   pcap/pcapng 顺序读取
  decode     gopacket 分层解码，产出摘要列与 Info
  prototree  协议树（专用树解码器 + 通用回退）
  webui      内嵌前端产物，SPA 回退
   │
   ▼
data/acapa.db    data/uploads/    data/tmp/
外部系统 ──► /api/v1/*
```

目录结构：

```
cmd/                 Cobra 命令：root.go、serve.go
internal/config/     配置结构体与加载（viper）
internal/model/      领域类型：Capture、Packet、Node、统计类型（含 JSON tag）
internal/pcapfile/   文件格式识别与顺序读取，报告已读字节数
internal/decode/     gopacket 分层解码 → model.Packet 摘要列与 Info
internal/prototree/  协议树：核心协议的专用树解码器 + 通用回退树
internal/store/      SQLite 仓储与迁移
internal/ingest/     任务队列、worker、进度、启动恢复
internal/api/        HTTP handler、路由、JSON 错误响应
internal/webui/      go:embed 前端产物与 SPA 回退
web/                 React + Vite + TypeScript 工程
data/                运行期数据，不纳入 git：acapa.db、uploads/、tmp/
```

依赖：

- **Go 侧新增**
  - `github.com/gopacket/gopacket` v1.8.1（社区维护版）：文件读取与分层解码。
  - `modernc.org/sqlite` v1.64.0：纯 Go 驱动，不需要 CGO，便于交叉编译。
  - 路由、JSON、日志（`log/slog`）用标准库，不引入 Web 框架。
- **前端**
  - React 19、TypeScript、Vite 8。
  - Ant Design 6（深色主题）、Apache ECharts 6、TanStack Query 5、React Router 8。
  - 测试用 Vitest。

## 4. 命令行与配置

```
acapa serve [--addr ADDR] [--data-dir DIR] [--max-upload-size SIZE] [--config FILE]
```

直接运行 `acapa` 显示帮助。

| 配置项 | Flag | 环境变量 | 默认值 | 说明 |
|---|---|---|---|---|
| `server.addr` | `--addr` | `ACAPA_SERVER_ADDR` | `127.0.0.1:8080` | HTTP 监听地址 |
| `data.dir` | `--data-dir` | `ACAPA_DATA_DIR` | `data` | 运行数据目录：数据库、上传文件、临时文件都放在这里 |
| `upload.max_size` | `--max-upload-size` | `ACAPA_UPLOAD_MAX_SIZE` | `2GiB` | 单个上传文件上限；支持 `500MiB`、`2GiB` 这类写法，纯数字按字节计 |

- **优先级**：flag > 环境变量 > 配置文件 > 默认值。
- **配置文件**：`--config` 指定；未指定时依次查找 `./acapa.yaml`、`$HOME/.acapa.yaml`，找不到不报错。仓库根目录提供 `config.yaml` 作为默认示例配置（含各配置项的 flag 与环境变量注释；`server.addr` 示例值为 `0.0.0.0:8080`，其余与内置默认值一致），可通过 `acapa serve --config config.yaml` 使用，也可复制为 `acapa.yaml` 后自动加载。`make build` 会创建 `bin/` 目录、构建 `bin/acapa`，并自动将 `config.yaml` 复制为 `bin/config.yaml`。
- **默认只监听回环地址**：首期没有鉴权，需要外部访问时显式设置 `--addr 0.0.0.0:8080`。
- **数据目录布局**：`{data.dir}/acapa.db`、`{data.dir}/uploads/`、`{data.dir}/tmp/`，启动时不存在则创建。

## 5. 数据模型

```sql
CREATE TABLE captures (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  name            TEXT    NOT NULL,
  filename        TEXT    NOT NULL,
  status          TEXT    NOT NULL CHECK (status IN ('queued','processing','completed','failed')),
  error           TEXT    NOT NULL DEFAULT '',
  size            INTEGER NOT NULL DEFAULT 0,
  sha256          TEXT    NOT NULL DEFAULT '',
  format          TEXT    NOT NULL DEFAULT '',
  link_type       INTEGER NOT NULL DEFAULT 0,
  link_type_name  TEXT    NOT NULL DEFAULT '',
  packet_count    INTEGER NOT NULL DEFAULT 0,
  total_bytes     INTEGER NOT NULL DEFAULT 0,
  bytes_read      INTEGER NOT NULL DEFAULT 0,
  first_ts_ns     INTEGER,
  last_ts_ns      INTEGER,
  protocol_stats  TEXT    NOT NULL DEFAULT '[]',
  created_at      TEXT    NOT NULL,
  started_at      TEXT,
  finished_at     TEXT
);

CREATE TABLE packets (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  capture_id  INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
  seq         INTEGER NOT NULL,
  ts_ns       INTEGER NOT NULL,
  cap_len     INTEGER NOT NULL,
  wire_len    INTEGER NOT NULL,
  src         TEXT    NOT NULL,
  dst         TEXT    NOT NULL,
  src_mac     TEXT    NOT NULL DEFAULT '',
  dst_mac     TEXT    NOT NULL DEFAULT '',
  src_ip      TEXT    NOT NULL DEFAULT '',
  dst_ip      TEXT    NOT NULL DEFAULT '',
  src_port    INTEGER,
  dst_port    INTEGER,
  network     TEXT    NOT NULL,
  transport   TEXT    NOT NULL,
  protocol    TEXT    NOT NULL,
  info        TEXT    NOT NULL,
  layers      TEXT    NOT NULL
);
CREATE UNIQUE INDEX packets_capture_seq ON packets(capture_id, seq);
CREATE INDEX packets_capture_src_ip         ON packets(capture_id, src_ip);
CREATE INDEX packets_capture_dst_ip         ON packets(capture_id, dst_ip);
CREATE INDEX packets_capture_src_port       ON packets(capture_id, src_port);
CREATE INDEX packets_capture_dst_port       ON packets(capture_id, dst_port);
CREATE INDEX packets_capture_ts             ON packets(capture_id, ts_ns);
CREATE INDEX packets_capture_protocol        ON packets(capture_id, protocol);

CREATE TABLE packet_details (
  packet_id INTEGER PRIMARY KEY REFERENCES packets(id) ON DELETE CASCADE,
  tree      TEXT NOT NULL,
  raw       BLOB NOT NULL
);
```

设计要点：

- **瘦表与明细表分开**：`packets` 每行只有几百字节，列表和筛选只扫它；协议树 JSON 和原始字节 BLOB 放在 `packet_details`，查看详情时按主键取。
- **外键级联删除**：每个连接开启 `foreign_keys`，删除一条 `captures` 记录会级联删除它的包和明细。
- **连接参数**（写在 DSN 里，对连接池中每个连接生效）：`journal_mode=WAL`、`synchronous=NORMAL`、`busy_timeout=5000`、`foreign_keys=1`、`journal_size_limit=64MiB`。

`captures` 字段含义：

| 列 | 含义 |
|---|---|
| `name` | 展示名，默认取上传文件名，上传时可通过 `name` 字段指定 |
| `filename` | 上传时的原始文件名，只用于展示，不用于拼路径 |
| `status` | `queued` 排队中、`processing` 解析中、`completed` 完成、`failed` 失败 |
| `error` | 失败原因，成功时为空字符串 |
| `warning` | 解析告警：解析完成但文件有部分内容无法按数据包读取时的说明（见 17.54），其余情况为空字符串 |
| `size` | 上传文件的字节数 |
| `format` | `pcap` 或 `pcapng` |
| `link_type` / `link_type_name` | 链路类型编号与名称，取文件里的第一个接口 |
| `packet_count` / `total_bytes` | 已入库的包数、已入库包的 `wire_len` 之和 |
| `bytes_read` | 已读取的文件字节数，用于计算进度 |
| `first_ts_ns` / `last_ts_ns` | 已入库包中最早、最晚的采集时间；没有包时为 NULL |
| `protocol_stats` | JSON 数组，按协议统计已入库的包：`[{"name":"TCP","packets":180,"bytes":22000}]`，按包数降序 |
| `created_at` / `started_at` / `finished_at` | 上传、开始解析、结束解析的时间，RFC 3339 UTC 文本 |

`packets` 字段含义：

| 列 | 含义 |
|---|---|
| `seq` | 包在文件中的序号，从 1 开始 |
| `ts_ns` | 采集时间，Unix 纳秒 |
| `cap_len` / `wire_len` | 实际捕获的字节数 / 线上原始字节数；两者不等说明包被截断 |
| `src_ip` / `dst_ip` | 最外层网络层的源、目的地址。IPv4 为点分十进制；IPv6 为 RFC 5952 压缩小写形式；ARP 取协议地址；没有网络层时为空字符串 |
| `src_mac` / `dst_mac` | 最外层 Ethernet 的源、目的 MAC；Linux SLL/SLL2 抓包只有源地址，写 `src_mac`；没有时为空字符串 |
| `src` / `dst` | 列表展示用的端点：对应的 `*_ip` 非空时取 IP，否则取 MAC，都没有时为空字符串 |
| `src_port` / `dst_port` | 最外层 TCP/UDP 的源、目的端口；没有时为 NULL |
| `network` | 最外层网络层的显示名：`IPv4`、`IPv6`、`ARP`；没有时为空字符串 |
| `transport` | 最外层传输层的显示名：`TCP`、`UDP`、`ICMP`、`ICMPv6`、`SCTP`；没有时为空字符串 |
| `protocol` | 协议列，规则见 6.4 |
| `info` | Info 列摘要，格式见 6.5 |
| `layers` | JSON 数组，按顺序列出各层的缩写，如 `["eth","ipv4","tcp","tls"]`；不含只承载未解码字节的层（填充、载荷、解码失败），一条 ICMPv6 消息只列一次 |

## 6. 文件读取与解码

### 6.1 文件格式识别

读取文件头的前 4 个字节判断格式（gzip 压缩的 pcap 不支持，按不支持的格式处理）：

| 魔数 | 格式 |
|---|---|
| `d4 c3 b2 a1`、`a1 b2 c3 d4` | pcap，微秒时间戳 |
| `4d 3c b2 a1`、`a1 b2 3c 4d` | pcap，纳秒时间戳 |
| `0a 0d 0d 0a` | pcapng |

其他魔数视为不支持的文件。

### 6.2 顺序读取

- pcap 用 `pcapgo.Reader`，pcapng 用 `pcapgo.NgReader`。
- pcapng 开启 `WantMixedLinkType`，每个包取各自的链路类型；其他情况取文件头里的链路类型。
- 读取经过一个计数包装器，每读完一个包得到已读字节数，用于计算进度：`progress = bytes_read / size`。
- 零拷贝读取返回的字节只在下一个包读入前有效，解码得到的原始字节必须在攒批时拷贝。
- 文件的链路类型在打开文件后就能取到：pcap 取文件头里的链路类型，pcapng 取第一个接口描述块。
- 读到 `io.EOF` 以外的错误后读取器即耗尽，之后的读取一律返回 `io.EOF`。
- 已读字节数由带缓冲的读取器统计，会领先真实位置最多 4 KiB。

### 6.3 分层解码

- 用 `gopacket.NewPacket(data, decoder, DecodeOptions{NoCopy: true, DecodeStreamsAsDatagrams: true})`。
- **必须开启 `DecodeStreamsAsDatagrams`**：gopacket 默认不在单个 TCP 包上解码应用层，不开的话 HTTP、TLS 只会显示成 TCP。
- **首层解码器**：gopacket v1.8.1 的 `layers.LinkType` 本身就是解码器，Ethernet、Linux SLL、Linux SLL2、Raw IP、BSD 回环（Loop/Null）、PPP 等都由它直接解码。没有解码器的链路类型整包按未知数据处理，`protocol` 取链路类型名，gopacket 不认识的写 `LinkType N`。
- **头不完整的层**：gopacket 仍会列出解码失败的层，它的内容为空、字段全是 0。这样的层只贡献协议名：`network`、`transport`、`protocol`、`layers` 照常写它，地址和端口不取它的，Info 跳过它，协议树里它的节点没有字段。
- **解码失败**：gopacket 把解码失败和解码器 panic 记录为包内的 `DecodeFailure` 层，不影响后续包。入库循环在最外层再加一次 `recover` 兜底，保证单个包的问题不会终止服务。
- **应用层识别**：在 gopacket 的层列表上用 `prototree.ApplicationLayers` 按端口和内容改写：UDP 5353 的载荷是 mDNS 层；TCP 80 上以合法请求行或状态行开头的载荷是 HTTP 请求/响应层（请求方法在 Wireshark 的方法表里）；gopacket 的 TLS 端口上的 TCP 载荷不论 gopacket 解得动与否都是 TLS 层（记录被分段切开或根本不是 TLS 的字节也显示成 TLS 节点，记录头能读多少读多少，读不了的部分是 `TLS segment data`）。DNS 沿用 gopacket 的 DNS 层（端口 53）；TCP 上的 2 字节长度前缀计入 DNS 节点的字节范围（`Message Length` 字段）。
- **已知限制**：TCP 之上应用协议的识别依赖端口（HTTP 80、TLS 为 gopacket 的 TLS 端口表、mDNS 5353）加 HTTP 首行内容，非标准端口上的 HTTP/TLS 只识别到 TCP。首期接受这个限制。

### 6.4 协议列

沿层级列表从后往前，跳过数据类层（Payload、Padding、DecodeFailure）后遇到的第一个层就是协议层，取它的显示名，并做归一化：

- `ICMPv4` → `ICMP`
- `HTTP request`、`HTTP response` → `HTTP`
- mDNS（显示名 `Multicast Domain Name System`）→ `mDNS`
- 所有 TLS 子层（如 `TLS Client Hello`）→ `TLS`

没有协议层时（整包都是未知数据）取链路类型名。

### 6.5 Info 列

选择规则：

1. 最上层的应用层属于 DNS、mDNS、HTTP、TLS 之一时，用该层协议节点 `show` 里的 Info（由专用解码器写入）。TLS 记录被 TCP 分段切开时节点没有 Info，退回第 2 条。
2. 否则有 TCP/UDP 层时，用传输层的 Info。
3. 否则取从后往前第一个在下表中有格式的层；都没有时用协议显示名。

| 层 | 格式 |
|---|---|
| TCP | `{源端口} → {目的端口} [{标志}] Seq={seq} Ack={ack} Win={win} Len={载荷字节数}`。标志按 NS、CWR、ECE、URG、SYN、FIN、PSH、ACK、RST 的顺序用 `, ` 连接，如 `ACK`、`SYN, ACK`、`PSH, ACK`、`FIN, ACK`、`RST`；没有任何标志时写 `[.]`。序号是绝对值。`Len` 是 IP 头声明的载荷字节数，抓包设了 snaplen 时保留下来的字节更少。SYN 包在末尾追加选项摘要，如 ` MSS=1460 SACK_PERM TSval=123 TSecr=0 WS=256` |
| UDP | `{源端口} → {目的端口} Len={载荷字节数}` |
| DNS | 查询：`{操作码} 0x{id} {问题列表}`，如 `Standard query 0x1a2b A www.example.com`，多个问题用 `, ` 连接，每个问题写 `{类型} {域名}`（mDNS 再追加 `, "QU" question` 或 `, "QM" question`）。有资源记录时按 Wireshark 追加 ` {类型}` 及其值：A/AAAA 是地址，NS/CNAME/PTR/SOA 是名字，MX 是 `{优先级} {名字}`，SRV 是 `{优先级} {权重} {端口} {目标}`，其余只有类型名；mDNS 的记录在类型后写 `, cache flush`。响应在 `0x{id}` 前写 ` response`，响应码非 0 时紧跟 `0x{id}` 写响应码名称（如 `Standard query response 0x1a2c No such name A www.example.com`） |
| HTTP | 请求：`{方法} {URI} {版本}`，如 `GET / HTTP/1.1`。响应：`{版本} {状态码}[ {状态文本}]`，有 `Content-Type` 时追加 ` ({Content-Type})`，如 `HTTP/1.1 200 OK (text/html; charset=utf-8)` |
| TLS | 按记录类型和握手消息：`Client Hello`（有 SNI 时写成 `Client Hello (SNI=example.com)`）、`Server Hello`、`Certificate` 等握手消息名；声明的长度超过记录时写 `[{名字} Fragment]`（只在该记录的第一条消息时写）；记录的第一条消息类型未知、声明长度不小于 64 KiB 或记录体不少于 16 字节且前 5 字节为 0 时写 `Encrypted Handshake Message`；`Change Cipher Spec`、`Alert (Level: Fatal, Description: Bad Certificate)`（告警记录长度不为 2 时写 `Encrypted Alert`）、`Application Data`、`Unknown Record`（内容类型不在表里）、`Heartbeat`。一个包里有多个记录时用 `, ` 连接；被 TCP 分段切开的记录不写（退回传输层那一行） |
| ARP | 请求：`Who has {目标协议地址}? Tell {发送方协议地址}`。应答：`{发送方协议地址} is at {发送方硬件地址}`。其他操作码：3、4、8、9 用 IANA 的名称（`ARP reverse request`、`ARP reverse reply`、`ARP inverse request`、`ARP inverse reply`），其余写 `Unknown ARP opcode 0x1234` |
| ICMP | Echo：`Echo (ping) {request\|reply} id=0x{id} seq={seq} (ttl={ttl})`，如 `Echo (ping) request id=0x0001 seq=256 (ttl=64)`；`ttl` 取最外层 IPv4 头。其他类型：类型与代码的名称，如 `Destination unreachable (Port unreachable)`；类型有代码表而代码不在表里时写 `Destination unreachable (Code: 99)`，类型不在表里时写 `Type 99 (Code: 7)` |
| ICMPv6 | Echo：`Echo (ping) {request\|reply} id=0x{id} seq={seq} (hop limit={n})`，跳数限制取最外层 IPv6 头。其他类型：类型名称，如 `Neighbor Solicitation`、`Router Advertisement`；类型带代码时加括号，如 `Destination Unreachable (Port unreachable)` |
| IPv4 分片 | `Fragmented IP protocol (proto={协议名} {编号}, off={片偏移字节数}, ID=0x{id})`，如 `Fragmented IP protocol (proto=UDP 17, off=1480, ID=0x1a2b)` |
| IPv6 分片 | `Fragmented IPv6 protocol (proto={下一报头名} {编号}, off={片偏移字节数}, ID=0x{id})`，如 `Fragmented IPv6 protocol (proto=UDP 17, off=1480, ID=0xdeadbeef)` |
| 其他 | 协议显示名 |

类型和代码的名称按 Wireshark 的写法在代码里维护。

数据来源：TCP、UDP、ARP、ICMP、ICMPv6 的 Info 取自 gopacket 的类型化层；DNS、HTTP、TLS 的 Info 取自第 7 节的专用树解码器，因为这三个解码器为了生成协议树已经完整解析了报文。

重传和重复 ACK 的标注需要流状态，首期不做。

## 7. 协议树

### 7.1 节点结构

```json
{
  "name": "Transmission Control Protocol",
  "abbr": "tcp",
  "show": "443 → 51842 [ACK] Seq=1 Ack=1 Win=65535 Len=0",
  "field": "tcp.srcport",
  "value": "443",
  "offset": 34,
  "length": 2,
  "children": []
}
```

| 字段 | 含义 |
|---|---|
| `name` | 显示名。协议节点写协议全名，字段节点写字段名 |
| `abbr` | 协议缩写，只有协议节点有 |
| `show` | 展示文本。协议节点写方括号里的摘要；字段节点写 `字段名: 值` |
| `field` | 字段标识符，形如 `tcp.srcport`，只有字段节点有；分组节点没有 |
| `value` | 字段的原始值，以字符串表示：取 Wireshark 该字段的值，数值用十进制，Wireshark 用十六进制显示的写成 `0x` 形式（如 `0x0800`），布尔写 `1` 或 `0`，字节串用冒号分隔的十六进制，地址写成通常的点分或冒号形式 |
| `offset` / `length` | 该节点对应的字节范围 `[offset, offset+length)`，相对整个数据包。`length` 为 0 表示不对应具体字节 |
| `children` | 子节点，没有时省略 |

结构规则：

- **根节点**是 `frame`（显示名 `Frame`），不对应字节。它的直接子节点先放 4 个元数据字段（`frame.number` 包序号、`frame.time` 采集时间、`frame.cap_len`、`frame.len`），然后是各层协议节点。包被截断时追加一个不对应字段的子节点 `Packet is truncated`。
- **协议节点**的字节范围覆盖该协议头的全部字节；它的 `children` 是字段节点。
- **分组节点**是中间节点，用来组织可重复或可变长的内容（TCP 选项、DNS 记录、TLS 扩展、HTTP 头），有自己的字节范围和子节点。
- **协议节点的摘要**：Ethernet、IPv4、IPv6 写 `Src: {源}, Dst: {目的}`；VLAN 写 `PRI: {优先级}, DEI: {0 或 1}, ID: {VLAN ID}`；ARP、TCP、UDP、ICMP、ICMPv6 和两种分片写 6.5 的 Info 文本；DNS、mDNS、HTTP、TLS 的 `show` 是 6.5 的 Info 文本，由各自的专用解码器写入；其余层暂不写。gopacket 没能读出头的层不写。
- **字节范围不越界**：任何节点的 `[offset, offset+length)` 都落在捕获到的字节之内，`length` 不为负，子节点的范围落在父节点之内。
- 专用树解码器生成的字段，其字节范围必须是真实偏移，以便和十六进制视图联动。

### 7.2 专用树解码器

以下协议由手写的树解码器解析，字段名、取值展示以 Wireshark 为准：

| 层 | 覆盖内容 |
|---|---|
| Ethernet | 含 802.1Q / 802.1ad VLAN 标签 |
| Linux SLL、Linux SLL2、BSD 回环 | 链路层头 |
| ARP | 以太网 IPv4 ARP |
| IPv4 | 含选项 |
| IPv6 | 固定头，以及 Hop-by-Hop、Routing、Fragment、Destination Options 扩展头 |
| TCP | 含选项：MSS、窗口扩大、SACK 许可、SACK、时间戳、NOP、EOL |
| UDP | 固定头 |
| ICMP、ICMPv6 | 固定头，加上 Echo 和常见类型的载荷字段 |
| DNS | 头、问题区、应答区、授权区、附加区，支持名字压缩（同一条消息里每个偏移的名字只解析一次）；动态更新的区段名；A、AAAA、NS、CNAME、PTR、MX、TXT、SOA、SRV 的记录数据，其他类型给 `Data`（长度为 0 时不给）；OPT 记录（`dns.resp.ext_rcode`、`dns.resp.edns0_version`、`dns.resp.z` / `dns.resp.z.do`）；mDNS 的 QU 位与 cache flush；多余字节给 `Extraneous Data` |
| HTTP | 请求行或状态行、头部（已知的头用 Wireshark 的过滤名，其余用 `http.unknown_header`；折行的头并入上一行）；正文作为 `File Data` 节点，只标注范围不解析；没有冒号的头部行报 `[Malformed]` |
| TLS | 记录头（内容类型不在表里时剩余字节整体是 `Unknown Record`，被分段切开的记录是记录头加 `TLS segment data`）；握手消息：Client Hello 与 Server Hello（含扩展 server_name、ALPN、supported_groups、supported_versions、key_share，其他扩展给 `Data`；名字表与密码套件表取自 Wireshark，含 GREASE）、Certificate（TLS 1.3 与 TLS 1.2 两种布局按哪种正好填满消息判断）、Alert、Change Cipher Spec、Application Data |

解码器遇到数据不足或内容不合法时，已经解析出的部分照常输出，并在该节点下追加一个 `[Malformed]` 子节点说明原因，不返回错误。抓包设了 snaplen、帧在一个协议头中间就断了的时候同样处理：能读到的字段照常输出。

字段和显示的规则（以 Wireshark 现行版本为准）：

- 只输出 Wireshark 默认可见的字段。生成的字段不输出：校验和状态、相对序号、按窗口扩大因子算出的窗口、TCP 段长度、下一个序号、流编号、重传分析。
- 不校验校验和。IPv4 头、UDP、TCP、ICMP 的校验和只显示抓到的值。
- 名称表的字段：已知的值写 `名称 (数值)`，未知的写 `Unknown (数值)`。名称表只收录常见条目。
- TCP 的序号和确认号是绝对值：`tcp.seq`、`tcp.ack`，另有取值相同的 `tcp.seq_raw`、`tcp.ack_raw`。
- 分片偏移的 `value` 是头里的 8 字节块数，`show` 是字节数。头长度（`ip.hdr_len`、`tcp.hdr_len`）的 `value` 是字节数。
- 位域的子字段只给名称和数值，不带 Wireshark 的掩码后缀。
- IPv4 的标志位只列出置位的；其他布尔字段都列出，文字按 Wireshark 各字段的写法（`Set` / `Not set`、`Yes` / `No`）。
- 802.1ad 的两层标签是两个 `802.1Q Virtual LAN` 节点。IPv4 的协议节点缩写是 `ipv4`，它的字段标识符按 Wireshark 用 `ip.` 前缀。
- ICMP 的节点覆盖头、消息体和数据。Echo 等消息的数据是字段 `icmp.data` / `icmpv6.data`，不单独生成 `Data` 节点。错误消息里内嵌的原 IP 头是一个分组节点（`Embedded IPv4 packet` / `Embedded IPv6 packet`），只解出 IP 头。
- ICMPv6 的 `Code` 字段带代码名（如 `Code: 4 (Port unreachable)`），与 ICMP 一致。
- 长字节串字段（证书、密钥交换、应用数据、DNS 的记录数据等）最多显示前 128 字节的冒号十六进制，超出部分写成 `… (N bytes)`；证书不解析 X.509。
- 有些内容只按字节给出，不解析：TCP 里已登记但没有专用解析的选项（Echo、MD5、MPTCP 等）；IPv4 选项里除 Router Alert 外的选项；ICMP 的扩展结构和 Mobile-IP 扩展；ICMPv6 里 MLD、RPL 等类型的载荷和没有解析的邻居发现选项；SRH 的 TLV；Redirected Header 选项里的内嵌包（只解 IPv6 头）。

### 7.3 通用回退树

不在上表里的层，用 gopacket 的类型化层自动生成：

- **协议节点**：`name` 取层名，`abbr` 取层缩写，字节范围是该层头的范围，`show` 为空。
- **字段节点**：层结构体的每个导出字段生成一个，`field` 写 `{缩写}.{字段名的小蛇形}`，`value` 按以下规则格式化，`offset` 和 `length` 为 0。
  - 实现了 `fmt.Stringer` 的类型用 `String()`。
  - 整数用十进制，浮点数用十进制。
  - `[]byte` 用十六进制，最多显示 32 字节，超出部分截断并标注总长度。
  - 嵌套的结构体和切片生成中间节点，递归处理。
  - 跳过 `BaseLayer`。
  - false 的布尔、nil 指针、空的切片和字符串不生成节点，数字的 0 保留；端口只显示数字；切片最多列出 64 个元素。
  - 字符串里的控制字符和无效 UTF-8 替换成 `.`，超过 200 个字符截断。

层名和缩写的映射：常见层在代码里给出固定映射；没有映射的层，缩写取层名转小写并把非字母数字字符替换成 `_`。

通用树的另外三条规则：

- gopacket 列出但没能解码的层（头不完整，内容为空）只有协议节点，没有字段节点。
- 各层的偏移按前面各层头长度累计；某一层的载荷位于它自己的头里面时（802.11 管理帧的信息元素），后面的层从载荷的位置算起。
- 所有节点都限制在帧的范围内。

### 7.4 解码失败

gopacket 记录了 `DecodeFailure` 的位置，协议树里放一个 `Malformed Packet` 节点，`show` 写失败原因，字节范围是从该位置到包尾。

gopacket 自己拒绝的输入到不了专用解码器，只按这条处理，例如放不下选项的 Hop-by-Hop 头、头长度或总长度不合法的 IPv4 头。ICMPv6 消息体里的选项长度不对时，gopacket 丢弃消息体层，树里是 4 字节的 ICMPv6 头加一个 `[Malformed]` 子节点，后面跟 `Malformed Packet` 节点。

## 8. 解析入库管线

### 8.1 状态机

```
queued ──► processing ──► completed
                 └──────► failed（已入库的包保留，可浏览）
```

### 8.2 上传

`POST /api/v1/captures` 的处理步骤：

1. 流式读取 multipart 的 `file` 分片，写入 `{data.dir}/tmp/{随机名}`，同时计算 SHA-256、统计字节数，并用前 12 个字节判断格式。大小上限只作用于 `file` 分片；`name` 分片去除首尾空白，超过 1024 字节视为格式错误（400）；其他分片忽略。
2. 读完整个请求体后（这样 `name` 分片在 `file` 之前或之后都可以），插入 `captures` 记录，状态为 `queued`。`format` 此时按魔数写入；`link_type`、`link_type_name` 在 worker 打开文件后写入。
3. 把临时文件改名为 `{data.dir}/uploads/{id}`。从插入记录到改名完成期间 worker 不会取到这条记录，避免它把尚未就位的文件误判为丢失。
4. 通知 worker，返回 202 和这条记录。

出错时的清理：以下情况都会删除临时文件再返回错误。

- 文件为空、出现多个 `file` 分片、`Content-Type` 不是 multipart、`name` 超过 1024 字节：400，`bad_request`。
- 魔数不是 pcap/pcapng：400，`unsupported_format`。
- 超过大小上限：413，`payload_too_large`。
- 插入记录后改名失败（磁盘错误等）：记录置为 `failed`（`error` 写 `store the upload file: …`），返回 500。

### 8.3 worker

进程内只有一个 worker，一次解析一个文件，其余排队。队列就是数据库：worker 循环取 `id` 最小的 `queued` 记录，没有时等待新任务的通知。

处理一个文件：

1. 上传文件不存在：置为 `failed`，`error` 写“上传文件不存在，请重新上传”。
2. 在一个事务里删除该文件已有的包（重新解析的情况），置为 `processing`，清空 `error`、`warning`、`bytes_read`、`packet_count`、`total_bytes`、`first_ts_ns`、`last_ts_ns`、`protocol_stats`、`finished_at`，写入 `started_at` 以及 `format`、`link_type`、`link_type_name`。
3. 打开文件，逐包读取、解码、攒批。每批最多 1000 个包或 8 MiB 原始字节，先到为准（单个包超过 8 MiB 时单独成批）。每批用一个事务写入 `packets` 和 `packet_details`，并更新 `bytes_read`、`packet_count`、`total_bytes`、`first_ts_ns`、`last_ts_ns`、`protocol_stats`。`protocol_stats` 按包数降序、同数按协议名升序，`bytes` 是已入库包的 `wire_len` 之和；`first_ts_ns`/`last_ts_ns` 是已入库包采集时间的最小/最大值；`bytes_read` 取文件读取器的已读字节数（带缓冲，可能略领先）。
4. 正常读到文件尾：置为 `completed`，写入 `finished_at`。
5. 读到文件尾之前出错（文件损坏、截断）：置为 `failed`，`error` 写原因和出错位置（文件读取器的错误文本形如 `read packet 3: …`），写入 `finished_at`。已入库的包和统计保留。单个包解码 panic 被捕获，`error` 写 `decode packet N: panic: …`，该捕获置为 `failed`，worker 继续处理下一个捕获。
6. 写库报 busy/locked：初始尝试后最多重试 5 次，第 n 次重试前等待 100ms×n；仍失败则按第 5 步处理。开始、写批、完成、置回队列的事务都走这个重试。
7. 进入终态（`completed` 或 `failed`）后删除上传文件。
8. 服务关闭导致上下文取消：提交当前批后把状态改回 `queued`，保留上传文件，然后退出；在最终进度写入阶段被取消同样置回 `queued`。重启后从头解析。

解析过程中包已经可见，列表和统计接口返回的是已入库的部分。

### 8.4 启动恢复

1. 清空 `{data.dir}/tmp/`（文件和子目录）。
2. 把所有 `queued` 和 `processing` 的记录统一置为 `queued`，由 worker 从头重新解析。被置回的 `processing` 记录可能保留上次的进度字段，直到 `StartCapture` 时清空。上传文件丢失不在启动时预先扫描，轮到该任务时按 8.3 第 1 步处理。

### 8.5 删除

`DELETE /api/v1/captures/{id}`：

- 记录是 `queued` 或 `processing` 时返回 409。
- 否则分批删除：每次事务删除至多 10000 个包及其明细，最后删除 `captures` 记录和可能残留的上传文件。返回 204。上传文件不存在时忽略；其他删除错误只记警告，仍返回 204。

## 9. API

所有接口在 `/api/v1` 下，请求和响应体都是 JSON，首期不做鉴权。

### 9.1 接口一览

| 方法与路径 | 用途 |
|---|---|
| `GET /api/v1/health` | 健康检查 |
| `GET /api/v1/captures` | 文件列表 |
| `POST /api/v1/captures` | 上传 |
| `GET /api/v1/captures/{id}` | 文件详情 |
| `DELETE /api/v1/captures/{id}` | 删除 |
| `GET /api/v1/captures/{id}/packets` | 数据包分页列表 |
| `GET /api/v1/packets/{id}` | 单个数据包详情 |
| `GET /api/v1/captures/{id}/stats/protocols` | 协议分布 |
| `GET /api/v1/captures/{id}/stats/endpoints` | 端点排行 |
| `GET /api/v1/captures/{id}/stats/conversations` | 会话排行 |
| `GET /api/v1/captures/{id}/stats/timeline` | 时间分桶 |

### 9.2 文件

```jsonc
{
  "id": 1,
  "name": "demo.pcap",
  "filename": "demo.pcap",
  "status": "completed",
  "error": "",
  "size": 39664,
  "sha256": "…",
  "format": "pcap",
  "link_type": 1,
  "link_type_name": "Ethernet",
  "packet_count": 303,
  "total_bytes": 38800,
  "progress": 1,
  "duration_s": 40.898,
  "first_ts": "2026-07-29T11:58:42.000000000Z",
  "last_ts": "2026-07-29T11:59:22.898000000Z",
  "protocols": [{ "name": "TCP", "packets": 180, "bytes": 22000 }],
  "created_at": "2026-12-14T08:00:00Z",
  "started_at": "2026-12-14T08:00:00Z",
  "finished_at": "2026-12-14T08:00:03Z"
}
```

- `progress`：0 到 1，等于 `bytes_read / size`。
- `duration_s`：最晚采集时间减最早采集时间，单位秒，保留 3 位小数；没有包时为 0。
- `first_ts`、`last_ts`、`started_at`、`finished_at`：RFC 3339 Nano，UTC；没有值时为 `null`。

**`GET /api/v1/captures`**

| 参数 | 默认 | 说明 |
|---|---|---|
| `q` | 空 | 按展示名做子串匹配 |
| `status` | 不限 | `queued`、`processing`、`completed`、`failed` 之一 |
| `page` | 1 | 从 1 开始 |
| `page_size` | 20 | 最大 100 |

响应：`{"total": 12, "page": 1, "page_size": 20, "items": [Capture…]}`，按 `id` 降序。

**`POST /api/v1/captures`**：`multipart/form-data`。

- `file`：文件内容，必填，只能有一个。
- `name`：可选，展示名；不传时取上传文件名。

成功返回 202 和这条 Capture。

**`GET /api/v1/captures/{id}`**：返回 Capture。

**`DELETE /api/v1/captures/{id}`**：成功返回 204，无响应体。

### 9.3 数据包

```jsonc
{
  "id": 42,
  "capture_id": 1,
  "seq": 1,
  "timestamp": "2026-07-29T11:58:42.000000000Z",
  "ts_ns": "1785002322000000000",
  "cap_len": 74,
  "wire_len": 74,
  "src": "192.168.1.66",
  "dst": "192.168.1.10",
  "src_mac": "b8:27:eb:11:22:33",
  "dst_mac": "ff:ff:ff:ff:ff:ff",
  "src_ip": "192.168.1.66",
  "dst_ip": "192.168.1.10",
  "src_port": 52100,
  "dst_port": 80,
  "network": "IPv4",
  "transport": "TCP",
  "protocol": "HTTP",
  "info": "GET / HTTP/1.1",
  "layers": ["eth", "ipv4", "tcp", "http"]
}
```

- `ts_ns` 以字符串返回，避免 JavaScript 丢失精度。
- `src_port`、`dst_port` 没有值时为 `null`。

**`GET /api/v1/captures/{id}/packets`**

| 参数 | 默认 | 说明 |
|---|---|---|
| `protocol` | 不限 | 协议列的值，不区分大小写；多个值用逗号分隔，匹配其中任一 |
| `ip` | 不限 | 源或目的地址等于该值 |
| `src_ip` / `dst_ip` | 不限 | 源地址 / 目的地址等于该值 |
| `port` | 不限 | 源或目的端口等于该值 |
| `src_port` / `dst_port` | 不限 | 源端口 / 目的端口等于该值 |
| `q` | 空 | 关键字，对 `info`、`src`、`dst` 做不区分大小写的子串匹配 |
| `from` / `to` | 不限 | 采集时间范围，闭区间，RFC 3339 格式；省略时区时按 UTC 解析 |
| `page` | 1 | 从 1 开始 |
| `page_size` | 100 | 最大 1000 |

- 所有筛选条件之间是与的关系；地址和端口都是精确匹配。
- 响应：`{"total": 303, "page": 1, "page_size": 100, "items": [Packet…]}`，按 `seq` 升序。
- 参数非法（页码小于 1、端口越界、时间格式错误等）返回 400。

**`GET /api/v1/packets/{id}`**：返回 Packet 的全部字段，再加上：

- `tree`：协议树的根节点（7.1）。
- `raw_hex`：原始字节的十六进制文本。
- `raw_base64`：原始字节的 base64。

### 9.4 统计

统计都基于已入库的包。`limit` 默认 20，最大 100；`by` 取 `packets` 或 `bytes`，默认 `packets`。端点统计和会话统计只计入 `network` 为 `IPv4` 或 `IPv6` 的包。

**`GET /api/v1/captures/{id}/stats/protocols`**

```json
{ "items": [{ "name": "TCP", "packets": 180, "bytes": 22000 }] }
```

按 `packets` 降序，取自 `captures.protocol_stats`。

**`GET /api/v1/captures/{id}/stats/endpoints`**

```json
{
  "total": 19,
  "items": [
    { "ip": "192.168.1.66", "packets": 300, "bytes": 38800,
      "packets_tx": 150, "bytes_tx": 20000, "packets_rx": 150, "bytes_rx": 18800 }
  ]
}
```

- 每个地址一行；`tx` 是以它为源的包，`rx` 是以它为目的的包。
- `total` 是不同地址的总数。
- `items` 按 `by` 指标的降序取前 `limit` 个。

**`GET /api/v1/captures/{id}/stats/conversations`**

```json
{
  "items": [
    { "a": "192.168.1.66:52100", "b": "93.184.216.34:80", "transport": "TCP",
      "packets": 6, "bytes": 4520, "packets_ab": 3, "bytes_ab": 300, "packets_ba": 3, "bytes_ba": 4220 }
  ]
}
```

- 两个方向合并为一个会话。端点写成 `地址:端口`；没有端口的协议（如 ICMP）端口写 0。
- `a`、`b` 按字符串排序，`a < b`，这样两个方向的包归到同一个会话。
- `ab` 是从 `a` 到 `b` 的包，`ba` 是反向的包。

**`GET /api/v1/captures/{id}/stats/timeline`**

| 参数 | 默认 | 说明 |
|---|---|---|
| `buckets` | 120 | 分桶数，1 到 1000 |

```json
{ "start_ts": "…", "bucket_ns": 341000000, "items": [{ "ts": "…", "packets": 12, "bytes": 1400 }] }
```

- 桶宽为 `ceil(duration / buckets)` 纳秒，`items` 的长度等于实际桶数，空桶的 `packets` 和 `bytes` 为 0。

### 9.5 健康检查

`GET /api/v1/health`：数据库可访问时返回 `{"status":"ok"}` 和 200，否则 500。

### 9.6 错误响应

```json
{ "error": { "code": "not_found", "message": "capture 12 not found" } }
```

| HTTP | `code` | 场景 |
|---|---|---|
| 400 | `bad_request` | 参数非法、multipart 格式错误、空文件、多个 `file` 分片 |
| 400 | `unsupported_format` | 魔数不是 pcap/pcapng |
| 404 | `not_found` | 资源不存在 |
| 409 | `conflict` | 删除排队中或解析中的文件 |
| 413 | `payload_too_large` | 超过上传大小上限 |
| 500 | `internal` | 其他服务端错误 |

`/api/` 下的错误响应一律使用上面的 JSON 结构，包括路由未命中的 404 和方法不支持的 405。`message` 是给开发者看的英文说明。

## 10. 前端

技术栈见第 3 节，包管理器用 pnpm。

### 10.1 路由

| 路径 | 页面 |
|---|---|
| `/` | 文件列表 |
| `/captures/:id` | 重定向到 `/captures/:id/overview` |
| `/captures/:id/overview` | 总览 |
| `/captures/:id/packets` | 数据包 |

### 10.2 文件列表页

- **上传区**：拖拽或点击选择，支持多选。每个文件单独发一个请求并发上传，并显示上传进度。上传失败（400、413、网络错误）用全局消息提示原因。
- **表格**：名称、状态、包数、大小、时长、协议（前 3 个加剩余数量）、上传时间、操作（打开、删除）。
- **状态展示**：`queued` 显示“排队中”；`processing` 显示“解析中”和进度条；`failed` 显示“失败”，悬停可看原因；`completed` 不特别标注。
- **删除**：二次确认；排队中和解析中的文件禁用删除。
- **轮询**：存在未完成的文件时每 1 秒刷新一次列表。

实现细节：

- 上传用 `XMLHttpRequest` 以 multipart 的 `file` 分片发送并报告进度（`fetch` 不能报告上传进度）；展示名用上传文件名，界面不提供自定义名称输入。
- 上传失败提示格式为“上传 <文件名> 失败：<服务端错误信息>”；上传列表项在服务端返回前不留临时文件。
- 删除按钮在 `queued`/`processing` 时禁用并由外层元素显示提示；`completed`/`failed` 用 Popconfirm 二次确认后调用删除接口。
- 列表一次取 `page=1&page_size=100`，不分页；存在未完成任务才每秒轮询，全部到达终态后停止。

### 10.3 工作台

所有视图共用一个顶栏：文件名、格式与链路层、包数、字节数、时长。解析中显示进度条和已入库的包数；失败时显示带原因的错误横幅。顶栏下方是视图切换（总览、数据包）。

**总览**

- **KPI 卡片**：数据包、字节、时长、平均吞吐（`总字节 × 8 / 时长`）、IP 端点数、协议数。
- **协议构成**：环形图，可按字节或按包数切换；图例列出名称、数量、占比。
- **流量时间轴**：按时间分桶的柱状图，可按包数或字节切换。
- **TOP 会话**：前 20 个会话，列出两个端点、传输层、包数、字节数，附比例条。
- **TOP 端点**：前 20 个地址，列出地址、包数、字节数、收发拆分，附比例条。
- 文件解析中时，各部分展示已入库的数据，并随轮询刷新。

**数据包**

- **筛选栏**：协议（多选，选项来自该文件的协议统计）、地址（匹配源或目的）、端口（匹配源或目的）、关键字。提供“应用”和“重置”。
- **分页**：每页条数可选 50、100、200、500、1000。
- **列表**：列为序号、时间、源、目的、协议、长度、Info，等宽字体。选中行高亮。↑ ↓ 键在当前页内移动选中行。
- **协议树**：可折叠。默认展开全部协议节点和字段，只折叠分组节点。提供“全部展开”和“全部折叠”。
- **十六进制视图**：每行 16 字节，依次是十进制偏移、十六进制、ASCII；不可打印的字符显示为 `.`。
- **联动**：
  - 悬停或点击树的节点，十六进制视图高亮 `[offset, offset+length)`；点击时同时滚动到该范围。
  - 点击十六进制视图的字节，树里选中包含该字节的最深节点，并滚动到可见。
  - `length` 为 0 的节点不触发高亮。
- **时间显示**：可在相对时间（距文件中第一个包的秒数，6 位小数）和绝对时间（`YYYY-MM-DD HH:mm:ss.ffffff`，浏览器本地时区）之间切换。
- **协议着色**：协议列的文字按协议着色，使用固定的调色板。
- **URL 同步**：筛选条件、页码、每页条数、选中包的 ID 写入查询串，刷新和分享后状态不丢。

实现细节：

- URL 参数名：`protocols`（逗号分隔的协议名）、`ip`、`port`、`q`、`page`、`page_size`、`packet`（选中包 ID）；非法端口或超出后端范围的页码解析时回退为空/默认（端口 0–65535、页码 ≤ 2^30）。
- 协议树与十六进制视图是自绘组件：协议树节点带 `title` 显示完整文本；分组节点（有子节点、没有 `field` 也没有 `abbr`）默认折叠，其余节点及根节点默认展开；“全部折叠”保留 Frame 根展开、其余收起。
- 相对时间以该文件的 `first_ts` 为基准（取不到时退回当前包自身）；绝对时间用本地时区显示到微秒，时间运算基于 `ts_ns` 的 BigInt 值，避免 JS 精度丢失。
- 协议着色调色板固定在 `lib/protocol.ts`（TCP 蓝、UDP 绿、HTTP 黄、DNS 粉、TLS 紫、ICMP 红、IPv4/IPv6 灰、Ethernet 灰等），未知协议按名称哈希落到固定调色板。
- 筛选栏的端口输入在应用时校验 0–65535，非法时全局提示且不改 URL。
- 总览四个统计查询和数据包列表在文件 `queued`/`processing` 时每秒轮询，每个面板有独立加载/错误状态；捕获进入终态（`completed`/`failed`）时前端会再失效并刷新一次 `stats` 与 `packets` 查询，避免停在最后一批之前的数据。
- 上传区、表格、筛选栏、按钮、图表容器使用 Ant Design 6 深色主题 + 中文 locale；图表用 ECharts 6 canvas 绘制。

### 10.4 目录结构

```
web/
  package.json  pnpm-lock.yaml  vite.config.ts  tsconfig.json  playwright.config.ts  index.html
  public/.gitkeep            构建时复制到 dist/，保留被 git 跟踪的 .gitkeep
  e2e/                       Playwright 验收：fixtures.ts（合成 pcap）、acceptance.spec.ts
  src/
    main.tsx  App.tsx        路由、深色主题、QueryClientProvider
    api/                     fetch/XHR 封装、各接口函数、React Query hooks、类型
    pages/CapturesPage/      文件列表：上传区、表格
    pages/workspace/         工作台：顶栏、视图切换
      Overview/              KPI、协议构成、时间轴、TOP 会话、TOP 端点
      Packets/               筛选栏、列表、协议树、十六进制视图
    components/              EChart 等通用组件
    lib/                     纯函数（+ *.test.ts）：format、time、hex、tree、filters、protocol
    styles/                  全局样式
```

`lib/` 下的纯函数不依赖 React，便于单元测试。

### 10.5 开发与部署形态

- **开发**：`pnpm dev` 启动 Vite dev server（5173 端口），把 `/api` 代理到 Go 服务（8080 端口），不需要跨域配置。
- **部署**：`pnpm build` 的产物输出到 `internal/webui/dist/`，由 Go 通过 `go:embed` 打进二进制。非 API 的 GET 请求找不到文件时回退到 `index.html`，让前端路由在刷新后可用。
- **固定版本**（`web/package.json` + `web/pnpm-lock.yaml`）：React 19.3.1、react-dom 19.3.1、React Router 8.5.4、TanStack Query 5.108.7、Ant Design 6.7.4、ECharts 6.1.0、Vite 8.4.4、@vitejs/plugin-react 6.3.1、TypeScript 7.0.2、Vitest 5.1.2、@playwright/test 1.66.0。构建门禁是 `tsc --noEmit && vite build`；`vite.config.ts` 中 `build.outDir` 为 `../internal/webui/dist`、`emptyOutDir: true` 且限制 chunk 告警阈值，`web/public/.gitkeep` 负责在清空后恢复 `.gitkeep`。
- **脚本**：`pnpm dev`、`pnpm build`、`pnpm test`（`vitest run --passWithNoTests`）、`pnpm e2e`（`playwright test`，需要先构建 `dist`；`playwright.config.ts` 用 `go run . serve --addr 127.0.0.1:18080 --data-dir web/.e2e-data` 启动服务并等待 `/api/v1/health`）。

## 11. 错误处理

| 场景 | 行为 |
|---|---|
| 上传的不是抓包文件 | 上传接口按魔数识别，返回 400，不建记录 |
| 上传超过大小上限 | 返回 413，删除临时文件 |
| pcap 中段的帧头不合理（文件损坏、丢字节或多段抓包拼接） | 跳过无法识别的字节，从下一条完好的记录继续解析；抓包以 `completed` 结束，`warning` 说明跳过了哪些字节（见 17.54） |
| 文件在末尾被截断，或损坏处之后找不到完好的记录 | 状态置为 `failed` 并写明出错的数据包序号、文件偏移与原因；已入库的包保留可浏览 |
| 单个包畸形或协议未知 | 照常入库；协议树里有 `Malformed` 标注；解析不中断 |
| 写库遇到锁竞争 | 退避重试，最多 5 次 |
| 服务在解析中途关闭或崩溃 | 当前批之后的进度丢弃；重启后任务自动重新排队 |
| 删除排队中或解析中的文件 | 返回 409 |
| 记录存在但上传文件丢失 | 启动或轮到该任务时置为 `failed`，提示重新上传 |
| 前端未构建 | 访问页面返回 503，提示执行 `make web` |

## 12. 安全

- **默认只监听回环地址**，因为没有鉴权。
- **抓包内容是不可信输入**：所有手写解码器做边界检查，并通过 fuzz 测试；解码调用外层有 `recover`。
- **上传文件名不参与路径拼接**，落盘用随机名和记录 ID；文件名只存库展示。
- **不提供上传文件的下载**，解析完成后文件即删除。
- **前端不做 HTML 注入**：包内容里的字符串（HTTP 头、DNS 名等）一律按文本渲染。
- **请求限制**：上传大小上限见第 4 节；服务端设置读头超时、读超时、写超时和空闲超时。

## 13. 测试

**Go**

| 范围 | 方式 |
|---|---|
| 文件格式识别 | 各种魔数 + 非 pcap 文件 |
| pcap/pcapng 读取 | 测试里用 `pcapgo` 的 writer 生成文件，覆盖两种格式和多种链路类型 |
| 摘要列与协议列 | 构造包覆盖 Ethernet/ARP/IPv4/IPv6/TCP/UDP/ICMP/DNS/HTTP/TLS 及截断、畸形包 |
| Info 列 | 表驱动测试，逐协议覆盖 6.5 的格式 |
| 专用树解码器 | 每个协议一个 golden 测试（每个节点一行 JSON，比对整棵子树）；一个覆盖整张解码器表的 fuzz 目标 `FuzzDecoders`，断言没有节点越出头、`length` 不为负、子节点不超出父节点；CI 之外在本地跑 |
| 通用回退树 | 用若干非专用协议的层验证字段生成和截断规则 |
| 仓储 | 用临时文件 SQLite 实测，不 mock；覆盖筛选组合、分页、统计、级联删除 |
| API | `httptest` 覆盖每个接口的正常和错误路径，校验 JSON 结构和状态码 |
| 入库管线 | 端到端：生成 pcap → 上传 → 等待完成 → 通过 API 取回；覆盖解析失败保留部分结果、启动恢复、删除时返回 409 |

**前端（Vitest）**

- `lib/` 的纯函数：hex 行模型、时间格式化（含 1970 年以前的时间）、树的偏移索引、数字格式化、URL 查询解析与回退（非法端口/页码/每页条数）、协议调色板（固定颜色与未知协议回退）。
- 联动高亮：协议树选中 → 十六进制高亮范围；点击字节 → 反查树节点。当前 6 个测试文件、35 个测试。

**浏览器验收**

用 Playwright 在真实浏览器里走一遍主流程：上传（含非抓包文件被拒绝的提示）→ 列表轮询到完成 → 总览图表 → 数据包列表筛选与翻页、刷新后状态保留 → 选中包、相对/绝对时间切换、协议树悬停/点击高亮与十六进制联动（反向点击字节选中最深节点）→ ↑↓ 键盘移动 → 删除到空列表。测试数据由 `e2e/fixtures.ts` 在内存生成 105 个包（35 DNS / 35 HTTP / 35 TCP）的小端 pcap。

## 14. 性能

首期不设硬性门槛，但实施时要用一个 100 万包的合成 pcap 记录以下数据，写进测试记录：

- 解析入库的吞吐（包/秒）。
- 数据库体积与 pcap 体积之比。
- 100 万包的文件上，列表翻页、单包详情、四个统计接口各自的耗时。

如果吞吐低于 10000 包/秒，回头优化后再交付。

2026-12-16 测得（100 万包、60 字节以太网/IPv4/TCP 帧）：解析入库 14,364 包/秒（1,000,000 包用 69.6 秒）；`acapa.db` + WAL 与 pcap 体积比约 85.1 倍；列表翻页 84.6 ms、单包详情 0.5 ms、协议统计 0.1 ms、端点统计 1556.4 ms、会话统计 2355.4 ms、时间轴 437.1 ms。手写 `model.MarshalNode` 编码协议树前的吞吐是 9,431 包/秒。按默认 2 GiB 上传上限，单个最大文件约产生 170 GiB 的 SQLite 数据。

## 15. 构建与开发

| 命令 | 作用 |
|---|---|
| `make web` | 安装前端依赖（`pnpm install --frozen-lockfile`）并构建到 `internal/webui/dist/` |
| `make build` | 先执行 `make web`，再编译出 `bin/acapa` |
| `make dev` | 同时启动 Go 服务（8080）和 Vite dev server（5173） |
| `make test` | 先安装前端依赖，再运行 Go 测试和前端 Vitest 单元测试 |

- `internal/webui/dist/.gitkeep` 纳入 git，保证没有构建前端时 `go build` 也能通过；`dist/` 下的其他内容、`web/node_modules/`、`web/.e2e-data/`、`web/test-results/`、`web/playwright-report/`、`data/`、`bin/` 都在 `.gitignore` 里。`web/public/.gitkeep` 在 Vite 清空 `dist/` 后恢复 `.gitkeep`。
- `web/pnpm-lock.yaml` 提交进仓库，由 `pnpm install` 生成，不手改；若默认源不可达可设置镜像源再安装，锁文件不记录源地址。
- 浏览器验收需要本机 Playwright Chromium（`pnpm exec playwright install chromium`；Linux 缺库时 `pnpm exec playwright install-deps chromium`），先 `make web` 或 `cd web && pnpm build` 再 `cd web && pnpm e2e`。
- 新增的 Go 源文件沿用现有脚手架的 MIT 许可头；`web/` 下的文件不加许可头。

## 16. 后续分期

按优先级排列，每期单独设计：

1. TCP/UDP 流还原与 Follow Stream 视图。
2. TLS 解密（导入 SSLKEYLOGFILE）与 HTTP/2 明文还原。
3. 鉴权。
4. Wireshark 式过滤表达式；取消正在进行的解析。
5. 威胁规则、凭据提取、拓扑图、报告导出、GeoIP/ASN。


## 17. PacketLens 全功能复刻（2026-12-16 起）

v1 的 6 份计划（后端基础、解析引擎两期、应用层协议、入库管线、前端）已经落地，完成了核心闭环（上传 → 解析入库 → API → 浏览器浏览/协议树与十六进制联动/基础统计）。2026-12-16 明确总目标为**完整复刻 PacketLens**：以 PacketLens 演示页的侧栏与顶栏功能为清单，补齐各分析视图、取证件与研判能力。按以下阶段增量实现，每阶段单独写计划：

| 阶段 | 内容 | 状态 |
|---|---|---|
| 1. 解析事实与数据模型扩展 | 迁移 002；包级事实（TCP 标志/异常、载荷长度、畸形/校验错、服务识别）；协议分层；主机/MAC/端口/ARP/DHCP 清单；查询 API | **已完成**（第 7 份计划，2026-12-16 合并，提交 `47bc630`） |
| 2. 数据包工作台增强与流量总览 | 2a（第 8 份计划）：显示过滤器表达式与快捷 chips、端口列与服务端排序、导出 CSV/pcap；2b（第 9 份计划）：时间范围框选、协议分层页、完整会话/端点页、扩展图表、拓扑；跟踪流入口推迟到阶段 4 流重组 | **已完成**：2a（第 8 份计划，2026-12-16 合并，提交 `9a70da1`）；2b（第 9 份计划，2026-12-16 合并，提交 `802e09b`） |
| 3. 应用层分析 | 3a（第 10 份计划）：DNS/HTTP 事务配对与报表 API、应用层过滤字段与 DNS/HTTP 页面；3b-1（第 11 份计划）：TLS SNI/版本/密码套件/ALPN、JA3/JA4、X.509 证书、TLS/证书页面；3b-2（待规划）：文件提取、明文凭据与令牌 | 3a **已完成**（第 10 份计划，2026-12-16 合并，提交 `c5dee65`）；3b-1 **已完成**（第 11 份计划，2026-12-16 合并，提交 `9b4be2f`）；3b-2 **已完成**（第 12 份计划，2026-12-17 合并，提交 `e6cd6ea`） |
| 4. TCP/UDP 流与取证基础 | 4a（第 13 份计划）：TCP/UDP 流聚合（状态/RTT/重传/排序）、Follow Stream 重组与 API、前端流分析与追踪流抽屉；4b（第 14 份计划）：主机清单/取证页面（主机/ARP/DHCP 浏览、搜索与数据包下钻，凭据/文件页已在第 12 份计划交付） | 4a **已完成**（第 13 份计划，2026-12-17 合并，提交 `bfbaacb`）；4b **已完成**（第 14 份计划，2026-12-17 合并，提交 `4ecf8ba`） |
| 5. 安全分析与研判 | 5a（第 15 份计划）：内置安全诊断规则引擎（9 条规则）、IoC/ATT&CK 映射、态势摘要、资产风险榜与前端安全态势页面；5b-1（第 16 份计划）：研判裁决/备注持久化、抑制规则 CRUD 与报告集成、前端研判抽屉与抑制规则页签；5b-2（第 17 份计划）：案件管理、证据导出（Markdown/JSON）与审计追踪、前端案件/审计页签；5b-3（第 18 份计划）：扩展检测规则（ICMP 扫描/弱 TLS 密码套件/大流量外传）与资产/IoC 置信度评分、前端置信度列 | 5a **已完成**（第 15 份计划，2026-12-17 合并，提交 `15b06d1`）；5b-1 **已完成**（第 16 份计划，2026-12-17 合并，提交 `e25b54f`）；5b-2 **已完成**（第 17 份计划，2026-12-17 合并，提交 `9d1adb4`）；5b-3 **已完成**（第 18 份计划，2026-12-17 合并，提交 `945c9dc`） |
| 6. 报告与平台能力 | 6a（第 19 份计划）：综合报告导出（Markdown/HTML/JSON/CSV/pcap/IoC）与前端分析报告页；6b-1（第 20 份计划）：工作区换文件、顶部吞吐缩略时间轴、帮助页面；6b-2a（第 21 份计划）：i18n 基础设施、语言切换与首页/工作区壳层翻译；6b-2b（第 22 份计划）：数据包工作台与流量分析页面翻译（总览/数据包/协议分层/会话端点/流/图表/拓扑）；6b-2c-1（第 23 份计划）：共享标签/格式化辅助与主机清单/分析报告/帮助页面翻译；6b-2c-2（第 24 份计划）：应用层页面（DNS/HTTP/TLS/凭据/文件）翻译；6b-2c-3（第 25 份计划）：安全态势页翻译、本地化选项切换与全站语言验收；6c-1（第 26 份计划）：TLS 密钥导入与 TLS 1.2/1.3 AES-GCM 解密（密钥管理 API、解密报告与 TLS 页解密面板）；6c-2（第 27 份计划）：HTTP/2 明文还原（HPACK 解码与 HTTP/2 事务）；6c-3（第 28 份计划）：pcapng DSB 密钥块与 ChaCha20-Poly1305 TLS 解密 | 6a **已完成**（第 19 份计划，2026-12-17 合并，提交 `59ead4a`）；6b-1 **已完成**（第 20 份计划，2026-12-17 合并，提交 `e9fdbf9`）；6b-2a **已完成**（第 21 份计划，2026-12-17 合并，提交 `919c9d0`）；6b-2b **已完成**（第 22 份计划，2026-12-17 合并，提交 `5526255`）；6b-2c-1 **已完成**（第 23 份计划，2026-12-17 合并，提交 `bfbf9fc`）；6b-2c-2 **已完成**（第 24 份计划，2026-12-17 合并，提交 `b7ad62c`）；6b-2c-3 **已完成**（第 25 份计划，2026-12-17 合并，提交 `6678036`）；6c-1 **已完成**（第 26 份计划，2026-12-18 合并，提交 `7595d12`）；6c-2 **已完成**（第 27 份计划，2026-12-18 合并，提交 `3d7f89e`）；6c-3 **已完成**（第 28 份计划，2026-12-18 合并，提交 `3f38b67`） |
| 7. PacketLens 对标补全 | 6d-1（第 29 份计划）：HTTP/1.1 流式还原、响应体解压/预览与解密流量回灌 HTTP 事务；6d-2a（第 30 份计划）：HTTP 敏感信息提取扩展与解密 HTTP/1.1 凭据/文件/安全回灌；6d-2b（第 31 份计划）：Telnet/SMTP/POP3/IMAP/IRC/Redis/SNMP/RADIUS/MQTT/LDAP 凭据与 TFTP/SMB 文件提取；6d-3（第 32 份计划）：GeoIP/ASN、本地 IoC 库/白名单与威胁情报页面；6d-4（第 33 份计划）：40+ 安全诊断规则扩充；6d-5（第 34 份计划）：Snoop 容器、正则显示过滤器与 IoC/资产 CSV 导出 | 6d-1 **已完成**（第 29 份计划，2026-12-18 合并，提交 `70395ad`）；6d-2a **已完成**（第 30 份计划，2026-12-18 合并，提交 `8418c40`）；6d-2b **已完成**（第 31 份计划，2026-12-18 合并，提交 `422b9f7`）；6d-3 **已完成**（第 32 份计划，2026-12-18 合并，提交 `aad76af`）；6d-4 **已完成**（第 33 份计划，2026-12-18 合并，提交 `68eaf35`）；6d-5 **已完成**（第 34 份计划，2026-12-18 合并，提交 `f6f8b67`） |
| 8. PacketLens 深度对标（2026-12-18） | P0-1 行为分析（第 35 份计划）：信标回连/长连接统计检测；P0-2 HTTP/2 明文取证回灌（第 36 份计划）；P0-3 指标级裁决（第 37 份计划）、证据清单与抑制增强；P1-1 MMDB GeoIP/ASN；P1-2 TLS JA3S/PQC/国密；P2 协议树扩展（不做性能优化） | P0-1 **已完成**（第 35 份计划，2026-12-18 合并，提交 `4e8ad3c`）；P0-2 **已完成**（第 36 份计划，2026-12-18 合并，提交 `014285f`）；P0-3a 指标裁决 **已完成**（第 37 份计划，2026-12-18 合并，提交 `34d293c`）；P0-3b 证据清单 **已完成**（第 38 份计划，2026-12-18 合并，提交 `a83dfa1`）；P1-1 原生 MMDB GeoIP/ASN **已完成**（第 39 份计划，2026-12-18 合并，提交 `5aacaa7`）；P1-2 TLS JA3S/PQC/国密 **已完成**（第 40 份计划，2026-12-18 合并，提交 `462f134`）；P1-3 抑制规则增强 **已完成**（第 41 份计划，2026-12-18 合并，提交 `6f4e9f3`）；P2 协议树扩展 **已完成**（第 42 份计划，2026-12-18 合并，提交 `1556bf8`） |

### 17.1 阶段 1：解析事实与数据模型扩展

本阶段只增加解析期事实与查询 API，不改前端页面（后续阶段消费这些数据），也不改 v1 已有 API 的路径与字段语义。

#### 17.1.1 数据库迁移 002

`internal/store/migrations/002_facts.sql` 在 `packets` 增加 6 列（默认值保证旧数据可读）：

- `tcp_flags INTEGER NOT NULL DEFAULT 0`：TCP 标志位掩码；位定义：FIN=1、SYN=2、RST=4、PSH=8、ACK=16、URG=32、ECE=64、CWR=128、NS=256。非 TCP 为 0。
- `tcp_anomalies INTEGER NOT NULL DEFAULT 0`：TCP 异常位掩码：重传=1、重复 ACK=2、零窗口=4、缺口=8。
- `payload_len INTEGER NOT NULL DEFAULT 0`：TCP/UDP 的传输层载荷字节数（超过传输头之后的字节数）；其他协议为 0。
- `malformed INTEGER NOT NULL DEFAULT 0`：协议树中出现 `[Malformed…]` 或 `Malformed Packet` 节点，或解码 panic 时为 1。
- `checksum_bad INTEGER NOT NULL DEFAULT 0`：任一可校验层的校验和错误时为 1（规则见 17.1.2）。
- `service TEXT NOT NULL DEFAULT ''`：应用层服务识别名（见 17.1.2）；未识别为空串。

新增 6 张按 `capture_id` 归属的表（全部 `REFERENCES captures(id) ON DELETE CASCADE`，删除捕获时级联清理；重新解析时由 `StartCapture` 显式清空）：

- `capture_layers(capture_id, parent, layer, packets, bytes)`，主键 `(capture_id, parent, layer)`：协议分层统计。`parent` 是从最外层到父层的斜杠连接路径（最外层为空串），`layer` 是该层名字（见 17.1.2）。`packets` 为包含该节点的包数，`bytes` 为该层占用字节数之和。
- `capture_hosts(capture_id, ip, packets, bytes, packets_tx, bytes_tx, packets_rx, bytes_rx, ttl, first_ts_ns, last_ts_ns)`，主键 `(capture_id, ip)`：主机流量清单，只统计 `network` 为 `IPv4`/`IPv6` 的包。`packets_tx/bytes_tx` 以该 IP 为源，`packets_rx/bytes_rx` 以该 IP 为目的，`bytes` 用 `wire_len`；`ttl` 取该主机作为源时观察到的最大 IP TTL / IPv6 Hop Limit（没发过包为 0）；`first_ts_ns`/`last_ts_ns` 最小/最大采集时间（0 表示无）。
- `capture_host_macs(capture_id, ip, mac, packets)`，主键 `(capture_id, ip, mac)`：从任意包的非空 `src_ip` 与 `src_mac` 关联（含 ARP 包）。
- `capture_host_ports(capture_id, ip, transport, port, packets, bytes)`，主键 `(capture_id, ip, transport, port)`：TCP/UDP 包中源主机的源端口、目的主机的目的端口各记一次（`bytes` 用 `wire_len`）。
- `capture_arp(capture_id, ip, mac, packets, first_ts_ns, last_ts_ns)`，主键 `(capture_id, ip, mac)`：ARP 包（`network = ARP`）的非空 `src_ip`/`src_mac` 绑定。
- `capture_dhcp(capture_id, seq, ts_ns, kind, mac, hostname, ip, vendor)`，主键 `(capture_id, seq)`：每个 DHCPv4 消息一行：`kind` 为消息类型名（Discover/Offer/Request/Ack/…，缺失时取 BOOTP 操作名）、`mac` 为 `ClientHWAddr`、`hostname` 为选项 12、`ip` 为 `YourClientIP`（非 0 时）、`vendor` 为选项 60。

旧数据库启动时自动应用迁移 002；已有的完成/失败捕获不会自动重解析，其新表为空、新列为默认值，重新解析（或重新上传）后填充。`StartCapture` 在一个事务里同时清空 `packets` 和 6 张事实表。

#### 17.1.2 包级事实与协议分层（`internal/decode`）

`decode.Result` 在原有 `Packet`/`Tree` 之外提供状态分析与聚合所需的临时事实：`Layers []LayerSpan`（按最外层到最内层，`Name` 和 `Bytes`）、`TTL int`（最外层 IPv4 TTL 或 IPv6 Hop Limit）、`TCP *TCPDetail`（最外层有效 TCP 段的 `Seq/Ack/Window/Flags/PayloadLen`）、`DHCP *DHCPDetail`。

- **服务识别 `service`**：先看已解码的层（DNS→`dns`、mDNS→`mdns`、HTTP 请求/响应→`http`、TLS→`tls`、DHCPv4→`dhcp`、DHCPv6→`dhcpv6`、NTP→`ntp`、SIP→`sip`）；否则 TCP/UDP 按端口表取目的端口优先、再取源端口：20 `ftp-data`、21 `ftp`、22 `ssh`、23 `telnet`、25 `smtp`、53 `dns`、67/68 `dhcp`、69 `tftp`、80 `http`、110 `pop3`、123 `ntp`、137/138/139 `smb`、143 `imap`、161/162 `snmp`、443 `tls`、445 `smb`、514 `syslog`、853 `dot`、1900 `ssdp`、2049 `nfs`、3306 `mysql`、5353 `mdns`、5432 `postgresql`、6379 `redis`、8080 `http-proxy`、8443 `tls`。未识别为空串。
- **协议分层路径**：遍历解码后的层列表（含 Data 层），每层名字取协议缩写（`eth`、`ipv4`、`tcp`、`udp`、`http`、`dns`、`mdns`、`dhcp`、`data` 等）；TLS 层按版本记为 `tlsv1.3`、`tlsv1.2`、`tlsv1.1`、`tlsv1.0`、`sslv3`、`tlcp`（ClientHello/ServerHello 取协商或支持版本，其余记录取记录头版本；载荷不是从 TLS 记录头开始时归入 `data`），包的 `layers` 列同步记录这些名字；`layer == tls` 仍匹配任意 `tlsv*` 层。非 TLS 的 Data 层在 `service` 非空时用 `service` 替换 `data`；gopacket 在 `ICMPv6` 头之后附加的消息类型子层（如 `ICMPv6Echo`）不再单独计入 span；每层字节数为 `len(LayerContents()) + len(LayerPayload())`（从该层起点到帧尾的字节数，因此上层字节是下层字节的子集，各自占比相对于总帧字节）。
- **畸形 `malformed`**：协议树递归查找节点名等于 `Malformed Packet` 或以 `[Malformed` 开头；解码 panic 走 `Undecoded` 时也为真。
- **校验和 `checksum_bad`**：当 `wire_len > cap_len`（抓包截断）时跳过全部校验；否则校验最外层 IPv4 头（`VerifyChecksum`，内层隧道 IPv4 头只在更新伪首部/分片状态时不校验）、TCP、UDP、ICMPv4、ICMPv6（TCP/UDP/ICMPv6 用最近的外层 IP 设置伪首部；头长度不足最小值 TCP <20 字节、UDP <8 字节时跳过该层）；IPv4 UDP 校验和为 0 表示未启用，视为有效；IPv6 UDP 校验和为 0 按 RFC 8200 视为错误；IP 分片（IPv4 分片标志/偏移非 0 或存在 IPv6 Fragment 头）跳过 TCP/UDP/ICMP 的传输层校验；校验函数返回错误视为不支持并跳过，只有明确 `Valid=false` 时才置 `checksum_bad`。
- **DHCP 详情**：取解码出的 `DHCPv4` 层，按 17.1.1 的字段规则提取。

`model.Packet` 的 JSON 增加 `tcp_flags`、`tcp_anomalies`、`payload_len`、`malformed`、`checksum_bad`、`service` 六个字段（旧客户端可忽略）。`tcp_flags`/`tcp_anomalies` 位常量定义在 `internal/model/facts.go`。

#### 17.1.3 TCP 异常与事实聚合（`internal/analyze`）

每次解析一个捕获创建一个 `analyze.Analyzer`；`Observe(*decode.Result)` 在解码及协议树编码成功后、入库前更新该包的 `tcp_anomalies` 并累计批内事实；`Snapshot()` 返回自上次清空以来的一批 `model.BatchFacts` 但不清理累计，`ResetBatch()` 清空批累计（保留 TCP 流状态与路径缓存），`Take()` 等价于 `Snapshot` 后 `ResetBatch`（TCP 流状态跨批保留，重启/重新解析时从头计算）。worker 在批次入库事务成功后才调用 `ResetBatch()`；入库失败或取消时保留未提交的批与事实，随关闭/重试再次写入。批满判断在解码下一包之前进行，并按 `len(p.Data)` 判断 8 MiB 阈值。

TCP 异常以方向流 `(src_ip, src_port, dst_ip, dst_port)` 为状态单位，序号比较用相对该方向首个序号的 32 位有符号偏移（处理回绕）：

- **重传**：同一方向流再次看到相同序号的 SYN；或携带载荷的段与已见过的载荷区间有重叠。SYN 消耗一个序号，带载荷的 SYN 的载荷区间为 `[seq+1, seq+1+payload_len)`；其他段的载荷区间为 `[seq, seq+payload_len)`。区间按起始有序、不重叠且不相接，增量合并（顺序流走尾部追加/合并的常数快路径，乱序用二分查找局部合并）。
- **缺口**：已有期望下一序号（开始于 SYN 序号 + 1 或首段载荷末尾）时，新载荷段的起始偏移大于期望值。
- **零窗口**：TCP 窗口字段为 0 的段。
- **重复 ACK**：纯 ACK（ACK 置位，SYN/FIN/RST 均未置位，`payload_len = 0`）的 Ack 号与窗口都等于同一方向流上一个纯 ACK。

事实聚合规则：

- 协议分层：按 17.1.2 的层列表累计每节点 `(parent, layer)` 的 `packets`/`bytes`。
- 主机：IPv4/IPv6 包按源/目的计入 `capture_hosts`（同包源目相同则都计，与端点统计一致）；`ttl` 只从该主机作为源的包更新取最大值。
- 主机 MAC：任意包（含 ARP）的 `src_ip` 与 `src_mac` 都非空时累计。
- 端口：TCP/UDP 包的源主机源端口、目的主机目的端口各累计一次（`wire_len` 字节）。
- ARP：ARP 包的非空 `src_ip`/`src_mac` 累计，维护首次/末次时间。
- DHCP：`Result.DHCP` 非空时按包序记录事件（`seq`、包时间戳）。
- OUI 厂商表与 TTL→OS 猜测放在 `internal/model`：`VendorForMAC` 用内置常见 OUI 表（大小写不敏感，未知返回空串），`TTLOSGuess` 按 TTL ≤64→`Linux/Unix/Android/iOS`、65–128→`Windows`、>128→`Network device`、0→空串；只是启发式标签，前端可本地化显示。

#### 17.1.4 批次入库与查询 API

- 新增 `store.InsertBatch(ctx, captureID, rows, progress, facts)`：在同一事务里写包、包明细、事实增量与进度计数；`InsertPackets` 等价于 `facts = nil`。worker 每批用 `InsertBatch` 写入 `Analyzer.Take()` 的事实；取消/失败时已提交批次的事实与包一起保留。
- 新增只读 API（错误响应沿用统一 JSON 错误结构；捕获不存在 404 `not_found`）：
  - `GET /api/v1/captures/{id}/stats/layers` → `{"items":[{parent,layer,packets,bytes}]}`，按 `parent`、`layer` 升序。
  - `GET /api/v1/captures/{id}/hosts?limit=`（默认 100，范围 1–500）→ `{"total":N,"items":[{ip,packets,bytes,packets_tx,bytes_tx,packets_rx,bytes_rx,ttl,macs:[{mac,vendor,packets}],hostname,os_guess,ports:[{transport,port,packets,bytes}],first_ts,last_ts}]}`；按 `bytes` 降序、`ip` 升序；`macs` 按 `packets` 降序、`mac` 升序；`ports` 每主机最多 16 个，按 `bytes` 降序、`packets` 降序、`transport`、`port`；`hostname` 取该 IP 或其 MAC 最近一条非空 DHCP hostname；`os_guess` 由 `ttl` 得出；`first_ts`/`last_ts` 为 `null` 当时间戳为 0。
  - `GET /api/v1/captures/{id}/hosts/arp` → `{"items":[{ip,mac,packets,first_ts,last_ts}]}`，按 `packets` 降序、`ip`、`mac` 升序。
  - `GET /api/v1/captures/{id}/hosts/dhcp` → `{"items":[{seq,timestamp,kind,mac,hostname,ip,vendor}]}`，按 `seq` 升序。
- 性能：阶段 1 的事实计算必须保持 100 万包解析吞吐 ≥10000 包/秒（沿用第 14 节的合成 pcap 门槛）；`TestPerformanceRecord` 在解析完成后额外断言协议分层与主机事实已写入并记录吞吐。

### 17.2 阶段 2a：数据包工作台增强与显示过滤器（第 8 份计划）

本阶段把“数据包”页从基础筛选升级到 PacketLens 的工作台体验：Wireshark 风格显示过滤器表达式、快捷 chips、源/目的端口列、服务端排序、过滤结果导出 CSV/pcap，并为后续筛选与研判补上 `app_flags`。流量总览页面（协议分层、完整会话/端点、扩展图表、拓扑）、顶部时间范围框选与跟踪流入口留到阶段 2b 的下一份计划；本阶段不改 v1 已有 API 路径、错误结构与包列语义，所有输出为增量扩展。

#### 17.2.1 迁移 003 与应用层标志 `app_flags`

`internal/store/migrations/003_app_flags.sql` 在 `packets` 增加 `app_flags INTEGER NOT NULL DEFAULT 0`，位定义（定义在 `internal/model/facts.go`）：

- `model.AppFlagHTTPRequest = 1`：解码出 `prototree.LayerTypeHTTPRequest` 时为 1。
- `model.AppFlagHTTPResponse = 2`：解码出 `prototree.LayerTypeHTTPResponse` 时为 1。
- `model.AppFlagTLSHandshake = 4`：解码出 TLS 层且该层内容首字节为 `0x16`（TLS record content type = handshake）时为 1；应用数据（`0x17`）等不置位。

`decode.Packet` 按上述规则设置 `Packet.AppFlags`；`model.Packet` JSON 增加 `app_flags`；store 的插入/查询/扫描/流式导出都携带该列。旧数据库自动升级到 003，旧捕获与旧包 `app_flags` 为 0，重新解析或重新上传后填充。`filter` 包与前端都消费该字段（`http.request` / `http.response` / `tls.handshake`）。

#### 17.2.2 显示过滤器表达式（`internal/filter`）

新增 `internal/filter`，`Compile(expr string) (where string, args []any, err error)` 把表达式编译为参数化的 SQLite WHERE 条件（不含前导 `AND`，空表达式返回空串与 nil 参数）。语法与语义：

- 空白分隔 token；运算符优先级从高到低：括号 `(...)`、一元 `!`/`not`、`&&`/`and`、`||`/`or`；`=` 等价 `==`。不支持的单个 `&`/`|`、未闭合引号/括号、空右侧值都返回错误。
- 值可为裸词（允许点、斜杠、冒号、连字符，适配 IP/CIDR/MAC/版本等）或单/双引号字符串（支持 `\\`、`\"`、`\'`、`\n`、`\t` 转义）。
- 限制：表达式最长 512 字节、最多 128 个 token、嵌套（括号/一元）最深 16 层，超限报错。
- 原子形式：
  - 裸谓词：`true`/`false`，以及下表简写（大小写不敏感）；裸 `tcp.flags.syn` 这类位字段也视为“该位为 1”。
  - 字段比较：`==`/`!=`/`<`/`<=`/`>`/`>=`；`contains` 仅支持字符串字段的子串匹配（`LIKE` + `%`/`_`/`\` 转义）。
- 支持谓词（裸词）：`tcp`（`transport='TCP'`）、`udp`、`ip`（IPv4/IPv6）、`ipv4`、`ipv6`、`http`（`service='http'`）、`http.request`/`http.response`/`tls.handshake`（`app_flags` 位）、`dns`（`service IN ('dns','mdns') OR protocol='DNS'`）、`tls`/`ssl`（`service='tls' OR protocol='TLS'`）、`arp`、`icmp`、`icmpv6`、`dhcp`（`service IN ('dhcp','dhcpv6')`）、`broadcast`（`dst_mac='ff:ff:ff:ff:ff:ff'`）、`malformed`、`checksum_bad`、`retransmission`/`tcp.analysis.retransmission`、`dup_ack`/`tcp.analysis.duplicate_ack`、`zero_window`/`tcp.analysis.zero_window`、`gap`/`tcp.analysis.lost_segment`（后四组为 `tcp_anomalies` 位）、`payload`（`payload_len > 0`）、`plaintext`（`service IN ('ftp','ftp-data','telnet','smtp','pop3','imap','snmp','syslog','tftp','http','http-proxy')`）、`syn_no_ack`（SYN 置位且 ACK 未置位）。
- 支持字段：
  - 字符串：`protocol`、`transport`、`network`、`service`（以上 `==`/`!=` 大小写不敏感，`service` 支持 `contains`）、`info`、`src`、`dst`（支持 `contains`）。
  - IP：`ip.src`/`ip.dst`/`ip.addr`、`ipv4.src`/`ipv4.dst`、`ipv6.src`/`ipv6.dst`/`ipv6.addr`；值可为单个 IP（`netip.ParseAddr` 规范化）或 CIDR（`netip.ParsePrefix`）。CIDR 编译为 SQLite 函数 `acapa_ip_in_cidr(col, ?)`（在 `internal/store` 的 `init` 里注册为确定性标量函数，解析失败返回 0）；`ip.addr`/`ipv6.addr` 展开为 `(src 匹配 OR dst 匹配)`；`!=` 为对整体取 `NOT`；仅支持 `==`/`!=`。`ipv4.*`/`ipv6.*` 只映射共享的 `src_ip`/`dst_ip` 列，不附加 `network` 条件（存储地址本身区分地址族）。
  - MAC：`eth.src`/`eth.dst`/`eth.addr`（值转小写，`COLLATE NOCASE`；`!=` 为 `NOT (…)`；仅 `==`/`!=`）。
  - 整数：`seq`/`frame.number`/`frame.seq`、`frame.len`/`frame.wire_len`、`frame.cap_len`/`cap_len`、`payload_len`/`tcp.len`、`tcp.flags`、`tcp_anomalies`、`app_flags`、`ts_ns`/`frame.time_ns`；只接受十进制整数，支持 `==`/`!=`/`<`/`<=`/`>`/`>=`。
  - 端口：`tcp.srcport`/`udp.srcport`/`src_port`、`tcp.dstport`/`udp.dstport`/`dst_port`、`tcp.port`/`udp.port`/`port`（组合源与目的）；值必须为 0–65535 的十进制整数。比较用 `COALESCE(col = ?, 0)` 保证三值逻辑不吞掉否定：单侧 `!=` 编译为 `NOT (COALESCE(col = ?, 0))`；两侧 `==` 为 `(COALESCE(src_port = ?, 0) OR COALESCE(dst_port = ?, 0))`，`!=` 对整体取 `NOT`；范围比较只允许单侧端口。`tcp.*`/`udp.*` 端口字段只是共享列的字段别名，不附加 `transport` 条件；需要限定传输层时写 `tcp && tcp.port==443`。
  - 布尔：`malformed`、`checksum_bad`（`==`/`!=`，值 `true`/`false`/`1`/`0`）。
  - 位字段：`tcp.flags.fin/syn/rst/psh/ack/urg/ece/cwr/ns`（对应 `tcp_flags` 位 1/2/4/8/16/32/64/128/256）、`tcp.analysis.retransmission/duplicate_ack/zero_window/lost_segment`、`http.request`/`http.response`/`tls.handshake`（对应 `app_flags` 位 1/2/4）。裸谓词编译为 `(col & mask) != 0`；比较只支持 `==`/`!=` 布尔值。
- 未知字段/谓词、非法操作符、非法 IP/CIDR/端口/数字/布尔值、非法语法都返回带 `invalid filter:` 前缀的错误，API 映射为 400 `bad_request`。应用层字段路径（如 `dns.qry.name contains`、`http.host`）不在本阶段，待阶段 3 提取字段后扩展。

#### 17.2.3 数据包列表过滤与排序

`GET /api/v1/captures/{id}/packets` 在既有参数（`protocol`/`ip`/`src_ip`/`dst_ip`/`port`/`src_port`/`dst_port`/`q`/`from`/`to`/`page`/`page_size`）之外增加：

- `filter=`：17.2.2 的显示过滤表达式；与结构化参数按 AND 组合。非法表达式返回 400 `bad_request`。
- `sort=`：`seq`（默认）、`time`、`length`、`protocol`、`src`、`dst`、`src_port`、`dst_port`；其他值 400。
- `order=`：`asc`（默认）或 `desc`；其他值 400。

排序都在 SQL 层完成；非 `seq` 排序追加 `seq ASC` 作为并列稳定键，默认顺序仍是 `seq ASC`。响应结构与字段不变（包 JSON 多出 `app_flags`）。`model.PacketSort` 与 `PacketFilter` 新增 `FilterWhere`/`FilterArgs`/`Sort`/`Desc` 字段；`store.ListPackets` 沿用单一只读快照统计总数与取页，`store.StreamPackets` 以 `seq` 顺序在同一读连接上把过滤后的包及原始字节回调给调用方（回调返回错误立即中止并透传）。

#### 17.2.4 导出接口（CSV/pcap）

新增 `GET /api/v1/captures/{id}/packets/export?format=csv|pcap`，支持与列表相同的过滤参数（结构化 + `filter`），忽略分页与选中包；始终按捕获 `seq` 升序导出。参数或捕获校验在写响应头之前完成（非法 `format`/过滤/排序 400，捕获不存在 404，其他方法 405 且 `Allow: GET`）。

- `format=csv`：`Content-Type: text/csv; charset=utf-8`，`Content-Disposition: attachment; filename="capture-<id>-packets.csv"`；表头 `seq,time,src,src_port,dst,dst_port,protocol,length,info`；`time` 为 UTC RFC 3339Nano，空端口输出空串，`csv.Writer` 负责转义，流式逐包写出并在结束/失败时 `Flush` 并记录错误。
- `format=pcap`：`Content-Type: application/vnd.tcpdump.pcap`，`Content-Disposition: attachment; filename="capture-<id>-packets.pcap"`；用 `pcapgo.NewWriterNanos` 写纳秒精度经典 pcap，链路类型取捕获的 `link_type`、snaplen 262144；每包 `CaptureLength = len(raw)`、`Length = max(wire_len, len(raw))`，时间戳取 `ts_ns`；流式写出，写头/写包失败记录日志。

#### 17.2.5 前端数据包工作台

- URL 查询参数增加 `filter`、`sort`、`order`（默认 `seq`/`asc`，序列化时省略默认值）；`parsePacketQuery`/`serializePacketQuery`/`toApiParams` 覆盖；新增 `toExportParams`（只保留过滤参数，不携带分页/排序/选中包）与 `packetExportUrl`。
- 新增 `web/src/lib/packetChips.ts`：19 个快捷 chips：全部（空表达式）、TCP、UDP、HTTP 请求、DNS、TLS 握手、SYN 无 ACK、重传、RST、零窗口、ARP、ICMP、广播、畸形、校验错、载荷 > 0、IPv6、DHCP、明文端口；每个 chip 绑定 17.2.2 的表达式；`activeChipKey` 仅在过滤表达式精确等于预设时高亮（空为“全部”）。
- 过滤面板：顶部 `FILTER` 表达式输入框（占位符 `显示过滤器，例如 tcp.port==443 && ip.addr==192.168.1.0/24`，回车/应用提交），下接既有结构化控件与“应用/重置”，底部是一排快捷 chip 按钮（点击立即带当前结构化条件应用该表达式）；重置清空全部过滤并恢复默认排序与第 1 页（保留当前每页大小）。
- 数据包表：在“源/目的”后分别增加“源端口/目的端口”列（空显示 `—`）；序号、时间、源、源端口、目的、目的端口、协议、长度列头可排序（`sorter: true` 服务端排序，`sortOrder` 由 URL 状态驱动，切换排序回到第 1 页并清除选中包）；工具栏右侧新增“导出结果”下拉菜单（导出 CSV / 导出 PCAP），用当前过滤条件触发浏览器下载，列表请求处于错误状态（如过滤表达式非法）时该下拉禁用，避免把错误 JSON 当作文件下载；保留相对/绝对时间、↑↓ 键盘移动与详情联动。
- 无匹配或过滤错误仍由既有错误提示展示；`web/src/api/types.ts` 的 `Packet` 补齐 7 个事实字段。
- Playwright 验收扩展：快捷 chips（TCP=70、HTTP 请求=35、全部=105）、表达式输入 `tcp.port==8080`（35 包）、URL 状态、长度排序升降序、按当前过滤导出 CSV（71 行含表头）与 PCAP（有效文件头）后重置，既有上传/原型树与十六进制联动的断言全部保留。

### 17.3 阶段 2b：流量总览页面、扩展图表与时间范围（第 9 份计划）

本阶段补齐 PacketLens 的流量视图：左侧工作区导航、协议分层页、完整会话/端点页、图表页、拓扑图，以及数据包页的时间范围框选。跟踪流入口依赖阶段 4 的流重组能力，推迟到阶段 4；应用层字段过滤（如 `dns.qry.name`）仍属阶段 3。所有新增接口沿用统一 JSON 错误结构与 400/404/405 规则，数组为空时返回 `[]` 而不是 `null`，不改 v1 与阶段 2a 的已有字段。

#### 17.3.1 会话、端点与服务端口接口

- `GET /api/v1/captures/{id}/traffic/conversations?kind=&sort=&order=&limit=`：
  - `kind` 默认 `ipv4`，可选 `ipv4`/`ipv6`/`tcp`/`udp`/`eth`；`sort` 默认 `bytes`，可选 `bytes`/`packets`/`start`/`duration`；`order` 默认 `desc`，可选 `asc`/`desc`；`limit` 默认 200，范围 1–5000。
  - 响应 `{total, items:[{a, b, a_port, b_port, transport, packets, bytes, packets_ab, bytes_ab, packets_ba, bytes_ba, first_ts, last_ts, duration_s, rate_bps}]}`。
  - 分组：`ipv4`/`ipv6` 按无序 IP 对聚合（`network` 匹配且 `src_ip`/`dst_ip` 非空；`a`/`b` 字典序较小/较大，端口为 `null`，`transport` 为空串）；`tcp`/`udp` 按无序 `ip:port` 端点对聚合（比较键为 `ip:port` 且端口零填充 5 位，输出 `a`/`b` 为 IP、`a_port`/`b_port` 为原始端口、`transport` 为 `TCP`/`UDP`，覆盖 IPv4/IPv6）；`eth` 按无序 MAC 对聚合（`src_mac`/`dst_mac` 非空，端口 `null`、`transport` 空串）。`packets_ab/bytes_ab` 是 A→B 方向，`packets_ba/bytes_ba` 为 B→A，合计为两方向之和；`first_ts`/`last_ts` 为该分组最早/最晚包时间；`duration_s = round((last-first)/1e6)/1000`（秒，毫秒精度），`rate_bps = round(bytes*8/duration_s)`（持续时间为 0 时为 0）。
  - 排序后追加 `a ASC, b ASC, COALESCE(a_port,0) ASC, COALESCE(b_port,0) ASC, transport ASC` 作为稳定并列键；`total` 是过滤/分组后的总组数（窗口计数，不受 `limit` 影响）。
- `GET /api/v1/captures/{id}/traffic/endpoints?family=&sort=&order=&limit=`：
  - `family` 默认 `all`，可选 `all`/`ipv4`/`ipv6`；`sort` 默认 `bytes`，可选 `bytes`/`packets`；`order` 默认 `desc`；`limit` 默认 500，范围 1–5000。
  - 响应 `{total, items:[{ip, packets, bytes, packets_tx, bytes_tx, packets_rx, bytes_rx, first_ts, last_ts, duration_s}]}`。按包源/目的非空 IP 展开（IPv4/IPv6 包，`family` 过滤 `network`），发送计 `src_ip`、接收计 `dst_ip`；`packets/bytes` 为两者之和；`first_ts`/`last_ts` 取该地址全部包的最小/最大时间，`duration_s` 规则同上；排序并列键 `ip ASC`；`total` 为全部分组数（不受 `limit` 影响）。
- `GET /api/v1/captures/{id}/traffic/services?limit=`：`limit` 默认 20，范围 1–500；响应 `{items:[{transport, port, service, packets, bytes}]}`。只统计 TCP/UDP 且至少一侧端口非空的包；规范端口取两侧端口中较小的非空端口（仅一侧非空取该侧，相等取自身），按 `(transport, port)` 聚合；`service` 取该组非空 `service` 的字典序最大值（全空为空串）；按 `bytes DESC, packets DESC, transport ASC, port ASC` 排序。
- 捕获不存在 404；参数非法 400；非 GET 405 且 `Allow: GET`。

#### 17.3.2 图表与拓扑接口

- 共享时间分桶（与 `/stats/timeline` 一致并复用同一实现）：优先使用 `captures.first_ts_ns/last_ts_ns`；无包时桶数为 0；`span = last-first`，`bucket_ns = 1`（`span < buckets`）或 `ceil(span / buckets)`（`span >= buckets`），`count = span / bucket_ns + 1`；索引 `(ts_ns - first) / bucket_ns`。
- `GET /api/v1/captures/{id}/stats/protocol-timeline?buckets=&top=`：`buckets` 默认 120（1–1000），`top` 默认 8（1–16）；响应 `{start_ts, bucket_ns, bucket_count, series:[{protocol, packets:[], bytes:[]}]}`。按桶与 `protocol` 聚合；按协议总字节降序、名称升序选前 `top` 个，其余非零协议合并为 `"Other"` 并排在最后；无包时 `series: []`、`bucket_count: 0`（`start_ts` 为 `null`，与 `model.NanoTime` 零值序列化一致）。
- `GET /api/v1/captures/{id}/stats/lengths`：固定 7 个桶 `0-63`、`64-127`、`128-255`、`256-511`、`512-1023`、`1024-1513`、`1514+`（按 `wire_len` 左闭右开，最后一桶含 1514 及以上）；始终返回 7 项 `{items:[{range, packets, bytes}]}`，空桶计数为 0。
- `GET /api/v1/captures/{id}/stats/tcp-events?buckets=`：`buckets` 默认 120（1–1000）；响应 `{start_ts, bucket_ns, items:[{ts, syn, fin, rst, retrans, dup_ack, zero_window, gap}]}`，只统计 `transport='TCP'`；`syn/fin/rst` 分别按 `tcp_flags` 位 2/1/4 计数，`retrans/dup_ack/zero_window/gap` 分别按 `tcp_anomalies` 位 1/2/4/8 计数；返回全部桶（含零计数），无包时 `items: []`。
- `GET /api/v1/captures/{id}/stats/tcp-flags`：统计 `transport='TCP'` 且 `tcp_flags <> 0` 的包，按掩码分组，返回 `{items:[{flags, packets, bytes}]}`，按 `packets DESC, tcp_flags ASC` 排序；空结果 `items: []`。
- `GET /api/v1/captures/{id}/traffic/topology?nodes=&edges=`：`nodes` 默认 50（1–200），`edges` 默认 100（1–500）。响应 `{nodes:[{ip, packets, bytes, kind, hostname, os_guess, ttl}], edges:[{a, b, packets, bytes}], total_hosts}`。
  - 节点取 `HostStats` 的前 `nodes` 台主机（按 `bytes DESC, ip ASC`），`total_hosts` 为全部主机数；`kind` 由 Go `net/netip` 判定：环回 `loopback`、组播 `multicast`、私网/链路本地/未指定 `internal`、其余 `external`（无法解析按 `external`）。
  - 边按无序 IP 对聚合 IPv4/IPv6 包（`src_ip`/`dst_ip` 非空），按 `bytes DESC, packets DESC, a ASC, b ASC` 排序；只保留两端都在已选节点集合内的边，跳过自环（`a == b`），最多 `edges` 条。

#### 17.3.3 前端流量视图与时间范围

- 工作区改为左侧导航（保留 `.workspace-view-switch` 类供验收定位）：概况分组“总览”，流量分组“数据包 / 协议分层 / 会话 / 端点 / 图表 / 拓扑”；捕获由活动变为终态时额外失效 `['traffic']` 查询（`['stats']` 已覆盖图表与分层）。
- 协议分层页：读取 `/stats/layers`，按 `parent` 路径构建树并扁平化为带深度的行；列：协议层（缩进）、包数、包占比（相对 `capture.packet_count`）、字节数、字节占比（相对 `capture.total_bytes`）、平均长度（`bytes/packets`）；无数据提示旧抓包需重新解析。
- 会话 / 端点页：Tabs 为 IPv4 会话、IPv6 会话、TCP 会话、UDP 会话、以太网会话、IPv4 端点、IPv6 端点、服务端口。会话表列端点 A/B（TCP/UDP 显示 `ip:port`）、传输层、包数、字节数、A→B、B→A、持续、速率、开始时间；包数/字节/持续/开始可服务端排序；端点表列 IP、包数、字节、发送/接收包与字节、首次/末次时间，包数/字节可服务端排序；服务端口表列传输层、端口、服务、包数、字节。点击行跳转到数据包页并带过滤表达式：IP 对 `ip.addr==a && ip.addr==b`；TCP/UDP 追加 `tcp|udp` 谓词与去重后的端口 `tcp.port==p`/`udp.port==p`；MAC 对用 `eth.addr==a && eth.addr==b`；端点用 `ip.addr==ip`；服务端口用 `tcp|udp && tcp|udp.port==port`。会话/端点查询请求最多 5000 条（API 上限），页脚显示 API 返回的 `total`，超过已加载条数时显示“显示前 N 条，共 M 条”；表格分页默认 50。
- 图表页：五张卡——协议吞吐（按桶堆叠柱状图，可切字节/包数；开启对数坐标时改为非堆叠分组柱状图避免 ECharts 在对数轴上丢弃堆叠段；`Other` 用灰色）、包长分布（7 桶柱状图）、TCP 事件（SYN/FIN/RST/重传/重复 ACK/零窗口/缺口折线图）、TCP 标志分布（前 12 个掩码的水平柱状图，标签由位名格式化）、TOP 服务端口（前 N 个端口按字节的水平柱状图）；时间标签由 `start_ts + i * bucket_ns` 生成本地 `HH:mm:ss`。
- 拓扑页：ECharts `graph` 力导向图（可缩放/拖拽节点）；节点大小 `18 + round(26 * sqrt(bytes/maxBytes))`，颜色按 `kind`（内网蓝、外网红、组播黄、环回绿），连线宽度 `1 + round(4 * sqrt(bytes/maxEdgeBytes))`；节点上限可选 20/50/100；图例与“显示主机 N / total_hosts，连线 M 条”提示；双击节点跳转数据包页 `filter=ip.addr==<ip>`。
- 数据包页时间范围框选：新增 `TimeRangeBrush`，读取 `/stats/timeline`（120 桶）渲染紧凑柱状条；在柱状区域按下拖动选择桶区间（指针捕获，预览高亮），松开后取首桶开始时间到末桶结束时间（`末桶开始 + bucket_ns - 1ns`）写入 URL `from`/`to`（RFC3339Nano，含边界）并回到第 1 页、清除选中包；双击或“清除范围”清空 `from`/`to`。`PacketQuery` 增加 `from`/`to`（解析时用 `rfc3339ToNs` 校验，非法值丢弃；序列化与 `toApiParams`/`toExportParams` 都携带合法 `from`/`to`），重置按钮一并清空。`nsToRfc3339` 输出 UTC 时间并裁剪小数尾零；`bandRange`/`isWithinRange` 负责区间与服务端过滤。
- Playwright 验收追加：协议分层表、IPv4 会话 3 行并点击首行跳转 35 包、TCP 会话/IPv4 端点/服务端口 Tab、图表页 5 个 canvas、拓扑页 1 个 canvas 与图例、数据包页拖动时间范围后包数下降且 URL 含 `from`/`to`、双击清除恢复 105 包；原有上传/过滤/chips/排序/导出/树与十六进制/删除断言全部保留。

### 17.4 阶段 3a：应用层分析（一）：DNS/HTTP 事务与过滤器字段（第 10 份计划）

本阶段落地应用层分析第一部分：从单包解码结果提取 DNS 消息与 HTTP 请求/响应元数据，按批入库；提供交易配对查询 API；把 DNS/HTTP 字段接入显示过滤器与数据包列；新增 DNS 分析和 HTTP 事务页面。TLS 握手/证书、JA3/JA4、文件提取、明文凭据/令牌留到阶段 3b（第 11 份计划）；跨 TCP 段的请求/响应体/头部重组、HTTP/2、HTTP 响应体预览与 DNS 隧道/DGA 研判留到后续阶段。应用层提取只处理**单个 TCP 载荷段**，不改变现有 v1/阶段 2 的 API 与表语义。

#### 17.4.1 迁移 004 与应用层模型

`internal/store/migrations/004_app.sql`：

- `packets` 增加 6 列（旧数据取默认值，旧捕获不自动重解析）：`dns_qname TEXT NOT NULL DEFAULT ''`、`dns_qtype TEXT NOT NULL DEFAULT ''`、`http_method TEXT NOT NULL DEFAULT ''`、`http_host TEXT NOT NULL DEFAULT ''`、`http_uri TEXT NOT NULL DEFAULT ''`、`http_status INTEGER NOT NULL DEFAULT 0`。`model.Packet` JSON 增加 `dns_qname`、`dns_qtype`、`http_method`、`http_host`、`http_uri`、`http_status`。
- 新表（均 `REFERENCES captures(id) ON DELETE CASCADE`、`WITHOUT ROWID`、主键 `(capture_id, seq)`；`StartCapture` 清空列表加入两张表）：
  - `capture_dns_messages(capture_id, seq, ts_ns, src_ip, dst_ip, id, is_response, qname, qtype, rcode, answers)`：`id` 为 16 位 DNS 事务 ID，`is_response` 0/1，`answers` 为 JSON 字符串数组。
  - `capture_http_messages(capture_id, seq, ts_ns, src_ip, dst_ip, src_port, dst_port, is_request, method, uri, version, host, status_code, reason, content_type, content_length, user_agent, body_len)`：端口可空。
- `internal/model/app.go` 定义 `DNSMessage`、`DNSTransaction`、`DNSSummary`、`DNSReport`、`HTTPMessage`、`HTTPTransaction`、`HTTPSummary`、`HTTPReport`（JSON 字段名与上述表/报表一致；时间戳为 `*NanoTime`，缺省为 `null`；空数组序列化为 `[]`）。

#### 17.4.2 解析器、解码接入与过滤器字段

新增 `internal/app`（纯解析，只依赖 gopacket 与 model）：

- `ParseDNS(*layers.DNS) *model.DNSMessage`：提取 ID、`QR`、`Opcode` 之外的响应码（规范化字符串 `NOERROR`/`FORMERR`/`SERVFAIL`/`NXDOMAIN`/`NOTIMP`/`REFUSED`，其余为十进制数）、首个问题的 `qname`/`qtype`（类型名 `A`/`NS`/`CNAME`/`SOA`/`PTR`/`MX`/`TXT`/`AAAA`/`SRV`/`OPT`/`HTTPS`/`SVCB`/`URI`，其余十进制）、所有回答格式化为 `"<name> <TYPE> <value>"`（A/AAAA 用 IP；NS/CNAME/PTR 用域名；TXT 多段空格连接；MX 为 `pref name`；SRV 为 `priority weight port name`；SOA 为 `mname rname`；其他优先 IP 或 `0x` 十六进制）。无问题列表时 `qname/qtype` 为空；查询消息 `rcode` 为空；`answers` 始终非 nil。
- `ParseHTTP(data []byte, isRequest bool) *model.HTTPMessage`：仅解析包含 `\r\n\r\n` 的单个 TCP 载荷段（头部搜索最多 64 KiB）；按 `\r\n` 拆行；请求行必须为 `METHOD URI HTTP/x.y`，响应行必须为 `HTTP/x.y CODE [REASON]`（版本严格为 `HTTP/<数字>.<数字>` 共 8 字符，多余 token 拒绝）且状态码 100–599；头部键小写化去空白，跳过以空格/制表符开头的折行（obs-fold），重复头首次出现优先（first-wins），提取 `Host`、`Content-Type`、`Content-Length`（非负整数，否则 0）、`User-Agent`；`body_len = len(data) - (headerEnd+4)`；不符合格式返回 nil。
- `decode.Result` 增加 `DNS *model.DNSMessage`、`HTTP *model.HTTPMessage`；`decode.Packet` 为消息填充 `seq/ts_ns/src_ip/dst_ip`（HTTP 另填端口）并写入包列：DNS 消息写 `dns_qname`/`dns_qtype`；HTTP 请求写 `http_method`/`http_host`/`http_uri`，HTTP 响应写 `http_status`。`appFlagsOf` 改为对多个应用层标志按位 OR 累计（不再首个命中即返回）。
- 显示过滤器新增字段（`internal/filter`）：
  - 字符串：`dns.qry.name`（`dns_qname`，大小写不敏感，支持 `contains`）、`dns.qry.type`（`dns_qtype`，大小写不敏感）、`http.host`（`http_host`，大小写不敏感，支持 `contains`）、`http.request.method`（`http_method`，大小写不敏感）、`http.request.uri`（`http_uri`，支持 `contains`）。
  - 整数：`http.response.code`（`http_status`，支持 `==`/`!=`/`<`/`<=`/`>`/`>=`）。
  - 其余语法、参数化 SQL 与 400 错误规则不变。

#### 17.4.3 批事实存储与事务报表查询（`internal/store`）

- `model.BatchFacts` 增加 `DNSMessages []DNSMessage`、`HTTPMessages []HTTPMessage`。`analyze.Analyzer` 在 `Observe` 中把 `decode.Result.DNS/HTTP` 追加到当前批；`Snapshot` 浅拷贝两切片、`ResetBatch` 清空；`InsertBatch` 在同一事务内 upsert 到 `capture_dns_messages`/`capture_http_messages`（端口指针写入 NULL/integer，DNS answers JSON 编码，答案 nil 写 `[]`）。配对在查询时完成，不在解析期维护跨批状态。
- `Store.DNSReport(ctx, captureID, limit, offset)`：
  - 按 `seq` 读取消息。查询（`is_response=false`）进入 pending 队列，键 `(src_ip, dst_ip, id)`；响应键为 `(dst_ip, src_ip, id)`，按 FIFO 匹配最早未匹配查询。匹配交易取查询的 `qname/qtype`（查询为空时回退响应）、响应的 `rcode/answers`，`latency_ms = round((response.ts_ns - query.ts_ns)/1e3)/1000`（负值按 0），`responded=true`。
  - 无匹配查询生成 `response_seq=0/responded=false` 的未响应交易；无匹配响应生成 `query_seq=0` 的孤立交易（`client=dst_ip`、`server=src_ip`）。`answers` 始终为数组。
  - 汇总：`queries` 查询消息数、`responses` 响应消息数、`matched`、`nxdomain`/`servfail`（对全部响应按规范化 RCode 计数）、`unanswered`、`orphans`、`avg_latency_ms`（匹配交易平均，四舍五入 3 位小数）。
  - 交易按首包序号（`query_seq`，无则 `response_seq`）升序、并列按 `id` 升序排序；`total` 为排序后总交易数（不受分页影响）；`limit/offset` 切片；空捕获返回 `total:0, items:[], summary` 零值；缺失捕获返回 `ErrNotFound`。
- `Store.HTTPReport(ctx, captureID, limit, offset)`：
  - 按 `seq` 读取消息；连接键为无序端点 `ip:port`（端口零填充 5 位，缺失端口按 0）按字典序连接。请求进入该连接 FIFO 队列；响应弹出最早未匹配请求，交易取请求的 `client/server/端口/method/uri/version/host/user_agent/request_body_len` 与响应的 `status_code/reason/content_type/content_length/response_body_len`，`duration_ms` 同延迟舍入规则，`responded=true`。
  - 孤立响应：`client=dst`、`server=src`、`request_seq=0`、`method=""`、`responded=false`；扫描结束后剩余请求为未完成交易（`response_seq=0`、`responded=false`、`status_code=0`）。
  - 汇总：`requests`、`responses`、`matched`、`incomplete`、`orphans`、`status_4xx`（400–499）、`status_5xx`（500–599）、`avg_duration_ms`（匹配交易平均，3 位小数）。
  - 排序/分页/空捕获/缺失捕获同 DNS 报告。
- `Total` 为全部交易数；`limit/offset` 由 API 校验并传入存储层（`offset` 越界返回空 `items: []`；存储层防御性将 `limit <= 0` 视为空页）。

#### 17.4.4 应用层报表 API

新增两个 GET 路由（错误响应与 405 规则沿用既有）：

- `GET /api/v1/captures/{id}/app/dns?limit=&offset=`、`GET /api/v1/captures/{id}/app/http?limit=&offset=`
  - `limit` 默认 200，范围 1–1000；`offset` 默认 0，范围 0–1073741824；非法值 400 `bad_request`；捕获不存在 404。
  - 返回 `DNSReport` / `HTTPReport` JSON：`{total, items:[...], summary:{...}}`；缺失时间戳为 `null`，空数组为 `[]`。
  - 两个路由加入 405 方法表（`Allow: GET`）。

#### 17.4.5 前端应用层页面

- `web/src/api/types.ts`：`Packet` 增加 6 个应用列字段；新增 `DNSTransaction`/`DNSSummary`/`DNSReport`/`HTTPTransaction`/`HTTPSummary`/`HTTPReport` 类型。
- `web/src/api/app.ts`：`getDNSReport(captureId,{limit=50,offset=0})`、`getHTTPReport(...)` 请求对应路由。
- `web/src/lib/app.ts`：`quoteFilterValue`、`dnsTransactionFilter(tx)`（两端 `ip.addr==` + `dns.qry.name=="<转义>"`，无字段时退化为 `dns`）、`httpTransactionFilter(tx)`（两端 `ip.addr==` + 去重 `tcp.port==` + 有方法时追加 `http`，无字段时退化为 `http`）；配单元测试。
- 工作区侧栏新增“应用层”分组：`DNS 分析`（`/app/dns`）与 `HTTP 事务`（`/app/http`）；`App.tsx` 注册对应子路由。
- DNS 分析页：摘要 KPI（查询/响应/匹配/NXDOMAIN/SERVFAIL/未响应/孤立响应/平均延迟）；表格列 ID（十六进制）、客户端、服务器、域名、类型、响应码标签、延迟、回答、结果标签（匹配/未响应/孤立响应）；服务端分页（`limit=pageSize`、`offset=(page-1)*pageSize`，总数用 API `total`，默认 50）；点击行导航到数据包页 `filter=dnsTransactionFilter(tx)`。
- HTTP 事务页：摘要 KPI（请求/响应/匹配/未完成/孤立响应/4xx/5xx/平均耗时）；表格列序号、客户端 `ip:port`、服务器 `ip:port`、方法、Host、URI、状态码标签、耗时、响应体大小、User-Agent、结果标签（匹配/未完成/孤立响应）；服务端分页同 DNS；点击行导航到数据包页 `filter=httpTransactionFilter(tx)`。
- 两页均有加载/错误/空状态（空数据用 `Empty`）；已有数据时后台刷新失败保留旧表格并在上方显示错误提示；平均延迟/耗时在 `matched > 0` 时显示，HTTP 未响应事务响应体显示 `—`；活动捕获时每秒刷新，捕获进入终态时失效 `['app']` 查询以拉取最后一批。
- Playwright 验收追加：侧栏进入 DNS 分析（35 行 `example.com`、页脚“共 35 条”、点击首行跳转数据包页显示 35 包）与 HTTP 事务（35 行、含 `GET`、点击首行跳转显示 1 包）；既有上传/过滤/chips/排序/导出/树与十六进制/流量视图/时间轴/删除断言保留。
### 17.5 阶段 3b-1：应用层分析（二）：TLS 握手、JA3/JA4 与 X.509 证书（第 11 份计划）

本阶段落地 TLS 握手与证书取证的第一个子阶段：从单个 TCP 载荷段内的 TLS 记录中解析 ClientHello/ServerHello（SNI、版本、密码套件、ALPN、JA3、JA4）与 X.509 Certificate 消息，按批写入消息表与证书表；提供 TLS 会话配对报表、证书列表与 DER 下载 API；把 `tls.sni`/`tls.version` 接入显示过滤器与数据包列；新增“TLS / 证书”前端页面。文件提取、明文凭据与令牌留到阶段 3b-2（第 12 份计划）；TLS 记录跨 TCP 段重组、加密应用数据解密、TLS 1.3 加密握手消息（EncryptedExtensions/CertificateVerify 等）与 HTTP/2 留到后续阶段。与 17.4 相同，本阶段仅处理单包载荷，不改变既有 v1/阶段 2/3a 的 API 与表语义。

#### 17.5.1 迁移 005 与 TLS/证书模型

`internal/store/migrations/005_tls.sql`：

- `packets` 增加 2 列（旧数据取默认值，旧捕获不自动重新解析）：`tls_sni TEXT NOT NULL DEFAULT ''`、`tls_version TEXT NOT NULL DEFAULT ''`。`model.Packet` JSON 增加 `tls_sni`、`tls_version`。
- 新表（均 `REFERENCES captures(id) ON DELETE CASCADE`、`WITHOUT ROWID`；`StartCapture` 清空列表加入两张表）：
  - `capture_tls_messages`，主键 `(capture_id, seq)`：`capture_id, seq, ts_ns, src_ip, dst_ip, src_port, dst_port, is_client, sni, version, cipher_suites, selected_cipher, alpn, ja3, ja4`。端口可空；`cipher_suites` 为 JSON 数字数组（线上顺序、包含 GREASE）；`is_client` 0/1；`selected_cipher` 形如 `0x%04x`。
  - `capture_certs`，主键 `(capture_id, sha256)`：`capture_id, sha256, seq, ts_ns, subject, subject_cn, issuer, issuer_cn, serial, not_before_ns, not_after_ns, signature_algorithm, public_key_algorithm, key_bits, self_signed, sans, der`。`sans` 为 JSON 字符串数组；`der` 为原始 DER 字节；插入冲突时 `DO NOTHING`（同一捕获同一证书保留首次出现）。
- `internal/model/app_tls.go` 定义：
  - `TLSMessage`：包身份字段 `seq/ts_ns/src_ip/dst_ip/src_port/dst_port`，以及 `is_client/sni/version/cipher_suites/selected_cipher/alpn/ja3/ja4`。
  - `TLSSession`：`client_ip/client_port/server_ip/server_port/sni/version/cipher/alpn/ja3/ja4/client_seq/server_seq/client_ts/server_ts/responded`；时间戳为 `*NanoTime`，缺失为 `null`。
  - `TLSSummary`：`client_hellos/server_hellos/matched/incomplete/orphans/unique_sni/old_versions`；`TLSReport {total, items, summary}`。
  - `Certificate`：`sha256/seq/timestamp/subject/subject_cn/issuer/issuer_cn/serial/not_before/not_after/signature_algorithm/public_key_algorithm/key_bits/self_signed/sans`，`DER []byte` 使用 `json:"-"` 不进入 JSON；`CertificateReport {total, self_signed, items}`。

#### 17.5.2 TLS 解析器、解码接入与过滤器字段

新增 `internal/app/tls.go`（纯解析，只依赖标准库与 model）：

- `ParseTLS(data []byte) (*model.TLSMessage, []model.Certificate)`：从单个 TCP 载荷段顺序扫描 TLS 记录（记录头 5 字节：content type、版本、长度；长度超过剩余数据则停止）。只处理 handshake 记录（content type `0x16`），在记录内循环解析握手消息（type 1 字节 + 3 字节长度；长度超过剩余数据则停止）。
  - ClientHello（类型 1）：解析 legacy version、32 字节 random、session id、密码套件列表（保留顺序）、压缩方法、扩展列表。仅取首个 Hello（ClientHello 或 ServerHello）；同一记录中可继续解析 Certificate。
    - 扩展：`server_name(0)` 取首个 `host_name` 类型的 SNI；`ALPN(16)` 取首个协议；`supported_groups(10)`、`ec_point_formats(11)`、`signature_algorithms(13)` 供 JA3/JA4；`supported_versions(43)` 客户端取列表中最大数值作为有效版本（无该扩展时取 legacy version）；`padding(21)` 保留在扩展列表但 JA4 计算时忽略。
    - 版本名：`0x0304 -> "TLS 1.3"`、`0x0303 -> "TLS 1.2"`、`0x0302 -> "TLS 1.1"`、`0x0301 -> "TLS 1.0"`、`0x0300 -> "SSL 3.0"`，其余 `0x%04x`。
    - 结果：`IsClient=true`，`Version` 为有效版本名，`CipherSuites` 为线上原始列表，`SNI`、`ALPN`、`JA3`、`JA4`；`SelectedCipher` 为空。
  - ServerHello（类型 2）：解析 legacy version、random、session id、选中密码套件（`SelectedCipher = "0x%04x"`）、压缩方法、扩展；扩展 `supported_versions(43)` 为 2 字节选中版本（无则沿用 legacy），`ALPN(16)` 取首个协议。`IsClient=false`，`SNI/JA3/JA4` 为空，`CipherSuites` 为空数组。
  - JA3（仅 ClientHello）：对 `legacyVersion`（十进制）与排除 GREASE 后的密码套件、扩展类型（保持线上顺序）、supported_groups、ec_point_formats 分别用十进制逗号连接为五段，段内以 `-` 连接：`<legacyVersion>,<ciphers>,<extensions>,<curves>,<pointFormats>`；对该字符串计算 MD5 小写十六进制。GREASE 判定 `v&0x0f0f == 0x0a0a`。
  - JA4（仅 ClientHello）：`a_b_c` 三段：
    - `a = "t" + 版本码 + SNI 标志 + 两位密码套件数 + 两位扩展数 + ALPN 首末字符`；版本码 `13/12/11/10/s` 对应 `0x0304/0x0303/0x0302/0x0301/0x0300`，其余 `00`；SNI 非空为 `d`，否则 `i`；计数统计排除 GREASE 的密码套件与排除 GREASE 及 padding(21) 的扩展（上限 99，`%02d`）；ALPN 为空为 `00`，否则取首个 ALPN 首字节与末字节。
    - `b`：对排除 GREASE 的密码套件按数值升序格式化为 4 位小写十六进制，逗号连接，计算 SHA-256，取十六进制前 12 位。
    - `c`：对排除 GREASE 与 padding(21) 的扩展类型按数值升序格式化为 4 位小写十六进制，逗号连接；若存在 `signature_algorithms(13)` 扩展且含非 GREASE 算法，追加 `_` 与升序、4 位小写十六进制、逗号连接的算法列表；对组合字符串计算 SHA-256，取十六进制前 12 位。
  - Certificate（类型 11）：读取 3 字节证书列表总长与每张证书的 3 字节 DER 长度（多证书最多解析 32 张；不完整或越界停止）。每张 DER 用 `crypto/x509` 解析，失败则跳过；字段：`SHA256` 为 DER 的 SHA-256 小写十六进制，`Subject/Issuer` 为 `pkix.Name.String()`，`SubjectCN/IssuerCN` 为 CommonName，`Serial` 为无前导零大写十六进制，`NotBefore/NotAfter` 为 UTC `NanoTime`，`SignatureAlgorithm/PublicKeyAlgorithm` 为 `String()`，`KeyBits`（RSA 模位数/ECDSA 曲线位数/Ed25519 位数 256），`SelfSigned` 为 `RawSubject==RawIssuer` 且证书自签名可用自身公钥验证（不要求 CA 约束），`SANs` 为 DNSNames 后接 IPAddresses 字符串，`DER` 复制原始字节。解析器不修改包的 `Seq/Timestamp`，由解码层填充。
  - 畸形/截断/越界输入返回 nil 或跳过而不 panic。
- `decode.Result` 增加 `TLS *model.TLSMessage`、`Certificates []model.Certificate`；`decode.Packet` 在 TLS 层（`layers.LayerTypeTLS`）调用 `ParseTLS(l.LayerContents())`，为 TLS 消息填充 `seq/ts_ns/src_ip/dst_ip/src_port/dst_port`，为每张证书填充 `seq` 与 `timestamp`；把 TLS 消息的 `sni`/`version` 写入包列 `tls_sni`/`tls_version`（ServerHello 的 SNI 为空，版本为协商版本）。
- 显示过滤器（`internal/filter`）新增字符串字段：
  - `tls.sni` 与别名 `tls.handshake.extensions_server_name`：列 `tls_sni`，大小写不敏感，支持 `contains`。
  - `tls.version` 与别名 `tls.handshake.version`：列 `tls_version`，大小写不敏感。
  - 其余语法、参数化 SQL 与 400 错误规则不变。

#### 17.5.3 批事实存储、TLS 会话报表与证书查询（`internal/store`）

- `model.BatchFacts` 增加 `TLSMessages []TLSMessage`、`Certificates []Certificate`。`analyze.Analyzer` 在 `Observe` 中追加 `res.TLS`（非 nil）与 `res.Certificates`；`Snapshot` 浅拷贝两切片、`ResetBatch` 清空；`InsertBatch` 在同一事务内写入 `capture_tls_messages`（按 `(capture_id, seq)` upsert，密码套件 JSON 编码，nil 写 `[]`）与 `capture_certs`（按 `(capture_id, sha256)` 冲突保留首次，SANs JSON 编码，nil 写 `[]`，零值时间戳存 0）。
- `Store.TLSReport(ctx, captureID, limit, offset)`：
  - 按 `seq` 读取消息；连接键与 HTTP 一样为无序 `ip:port` 端点（端口 5 位零填充、缺失按 0）按字典序连接。ClientHello 进入该连接 FIFO 队列；ServerHello 弹出最早未匹配 ClientHello 配对：`client` 侧取 ClientHello 的端点/SNI/JA3/JA4，`version` 取 ServerHello 版本（为空回退 ClientHello 版本），`cipher` 取 ServerHello `selected_cipher`，`alpn` 取 ServerHello ALPN（为空回退 ClientHello），`client_seq/server_seq/client_ts/server_ts` 取两侧，`responded=true`。
  - ServerHello 无等待 ClientHello：生成孤立会话（`client=dst`、`server=src`、`client_seq=0`、`responded=false`，取服务端版本/密码套件/ALPN）；扫描结束剩余 ClientHello 生成未完成会话（`server_seq=0`、`responded=false`，保留 SNI/版本/ALPN/JA3/JA4/Client 端点）。
  - 汇总：`client_hellos`、`server_hellos`、`matched`、`incomplete`、`orphans`、`unique_sni`（ClientHello 中非空 SNI 去重数量）、`old_versions`（全部会话中有效版本为 `SSL 3.0`/`TLS 1.0`/`TLS 1.1` 的数量）。
  - 会话按首包序号（`client_seq`，无则 `server_seq`）升序，并列按 `client_seq`、`server_seq` 升序；`total` 为全部会话数；`limit/offset` 切片，空捕获返回 `total:0, items:[], summary` 零值，缺失捕获 `ErrNotFound`；存储层防御性将 `limit <= 0` 视为空页（`items` 非 nil）。
- `Store.CertificateReport(ctx, captureID, limit, offset)`：按 `seq, sha256` 升序读取 `capture_certs`（SQL 不读取 `der` 列），扫描字段并还原时间戳、`SelfSigned`、SANs JSON；`total` 与 `self_signed` 统计全部证书，`items` 按 `limit/offset` 分页（空数组 `[]`，`limit <= 0` 空页）；缺失捕获 `ErrNotFound`。
- `Store.CertificateDER(ctx, captureID, sha256)`：先检查捕获存在，再按小写去空白后的摘要查询 `der`；证书不存在或捕获不存在均返回 `ErrNotFound`。

#### 17.5.4 TLS/证书 API

新增 GET 路由（错误响应与 405 规则沿用既有）：

- `GET /api/v1/captures/{id}/app/tls?limit=&offset=`：分页规则同 DNS/HTTP（`limit` 默认 200、1–1000；`offset` 默认 0、0–1073741824），返回 `TLSReport` JSON。
- `GET /api/v1/captures/{id}/app/certs?limit=&offset=`：分页规则同上，返回 `CertificateReport` JSON（`der` 不出现在 JSON 中；空数组为 `[]`）。
- `GET /api/v1/captures/{id}/app/certs/{sha}/download`：
  - `{sha}` 必须为 64 位十六进制（大小写均可），否则 400 `bad_request`；捕获不存在或证书不存在 404 `not_found`。
  - 响应头 `Content-Type: application/pkix-cert`、`Content-Disposition: attachment; filename="capture-<id>-cert-<sha 小写>.der"`、`X-Content-Type-Options: nosniff`；响应体为原始 DER 字节。
- 三个路由加入 405 方法表（`Allow: GET`）。

#### 17.5.5 前端 TLS 与证书页面

- `web/src/api/types.ts`：`Packet` 增加 `tls_sni`、`tls_version`；新增 `TLSSession`、`TLSSummary`、`TLSReport`、`Certificate`、`CertificateReport`。
- `web/src/api/app.ts`：`getTLSReport(captureId,{limit,offset})`、`getCertificateReport(...)` 与 `certificateDownloadURL(captureId,sha256)`（`/api/v1/captures/{id}/app/certs/{sha}/download`）。
- `web/src/lib/app.ts`：`tlsSessionFilter(tx)`（两端 `ip.addr==` + 去重 `tcp.port==` + 有字段时追加 `tls`，无字段退化为 `tls`）；配单元测试。
- 工作区侧栏“应用层”分组新增 `TLS / 证书`（`/app/tls`），`App.tsx` 注册子路由。
- TLS 分析页（`web/src/pages/workspace/AppTLS/index.tsx`）：
  - 两个卡片：“TLS 分析”（会话）与“证书”。
  - TLS 分析卡片：摘要 KPI（ClientHello/ServerHello/匹配握手/未完成/孤立响应/唯一 SNI/旧版本握手/证书总数/自签证书）；会话表列序号、客户端 `ip:port`、服务器 `ip:port`、SNI、版本、密码套件、ALPN、JA3、JA4、结果标签（匹配/未完成/孤立响应）；服务端分页（默认 50，`total` 用 API `total`）；点击行跳转数据包页 `filter=tlsSessionFilter(tx)`。
  - 证书卡片：列序号、Subject（优先 CN，title 全名）、Issuer、序列号、有效期（本地日期范围）、签名算法、公钥算法/位数、SAN、自签标签、SHA-256（短摘要，title 全摘要）、下载链接（`certificateDownloadURL`，`download`）；服务端分页（默认 50）。
  - 两卡片均有加载/错误/空状态（空数据用 `Empty`）；已有数据时后台刷新失败保留旧表格并上方提示；活动捕获每秒刷新，捕获进入终态时由既有 `['app']` 失效刷新。
- Playwright 验收追加第二个独立用例：上传 `buildTLSPcap()` 生成的 2 帧 TLS 抓包（ClientHello SNI `example.com`、支持 TLS 1.3/ALPN `h2`；ServerHello 选 `0x1302` 并携带自签 `example.com` ECDSA 证书），在“TLS / 证书”页断言会话与证书表格、KPI、下载 DER 文件名与内容大小、点击会话行跳转数据包页显示 2 包；既有验收用例保留。
- 本阶段明确限制：仅单个 TCP 载荷段内的 TLS 记录与握手消息；不做跨段重组、不做加密应用数据解密、不解析 TLS 1.3 加密扩展/证书验证消息；证书仅解析同段内完整 DER；旧捕获不自动重解析；明文凭据/令牌与 HTTP 文件提取留到阶段 3b-2。

### 17.6 阶段 3b-2：应用层分析（三）：明文凭据、令牌与文件提取（第 12 份计划）

本阶段落地应用层分析最后一部分：从单包 HTTP/FTP 载荷中提取明文凭据与令牌，从单包 HTTP 响应中提取文件体（SHA-256、魔数、元数据与下载）；按批写入凭据/文件表；提供分页查询与文件下载 API；前端新增“明文凭据”和“提取的文件”页面。TLS 加密应用数据解密、跨 TCP 段重组、HTTP 非标准端口解码、Telnet/SNMP 等其他协议凭据提取留到后续阶段；与 17.4/17.5 相同，本阶段只处理单个 TCP 载荷段，不改变既有 API 与表语义。

#### 17.6.1 迁移 006 与凭据/文件模型

`internal/store/migrations/006_extract.sql`：

- 新表 `capture_credentials`（`id INTEGER PRIMARY KEY AUTOINCREMENT`，`capture_id REFERENCES captures(id) ON DELETE CASCADE`）：`capture_id, seq, ts_ns, src_ip, dst_ip, src_port, dst_port, source, username, password, token, detail`；端口可空；建索引 `(capture_id, seq)`；`StartCapture` 清空。
- 新表 `capture_files`（`WITHOUT ROWID`，`PRIMARY KEY (capture_id, sha256)`，`capture_id REFERENCES captures(id) ON DELETE CASCADE`）：`capture_id, sha256, seq, ts_ns, source, filename, content_type, size, magic, data BLOB NOT NULL`；同一捕获重复摘要 `ON CONFLICT DO NOTHING` 保留首次；`StartCapture` 清空。
- `internal/model/app_extract.go`：
  - `Credential`（包身份 + `source/username/password/token/detail`，用于解析/批事实/存储）；`CredentialInfo`（`seq, timestamp, src_ip, dst_ip, src_port, dst_port, source, username, password, token, detail`）用于报表；`CredentialReport {total, with_password, with_token, items}`。
  - `ExtractedFile`（`seq, ts_ns, source, filename, content_type, size, sha256, magic, data json:"-"`）；`FileInfo`（`seq, timestamp, source, filename, content_type, size, sha256, magic`）用于报表；`FileReport {total, total_bytes, items}`；`FileDownload {filename, content_type, data}`（存储下载返回，不直接序列化）。
- `model.BatchFacts` 增加 `Credentials []Credential`、`Files []ExtractedFile`。

#### 17.6.2 HTTP/FTP 提取解析器与解码接入

`internal/app/app.go` 把现有 `ParseHTTP` 的内部逻辑抽为 `parseHTTP(data, isRequest) (*parsedHTTP, bool)` 形式（返回 `msg`、小写头映射与头部之后的 `body` 切片），`ParseHTTP` 行为不变；新增 `internal/app/extract.go`：

- `ExtractHTTP(data []byte, msg *model.HTTPMessage) ([]model.Credential, *model.ExtractedFile)`：
  - 复用 `parseHTTP` 的头部（重复头首次优先、obs-fold 忽略）与 body；`msg == nil` 或无法解析返回 `nil, nil`。所有凭据/token 字段去除控制字符（`<0x20`、`0x7f`）并截断到 512 字节。
  - 请求（`msg.IsRequest=true`）按固定顺序提取：
    1. `Authorization` 值大小写不敏感匹配 `Basic `：Base64 解码后按第一个 `:` 拆分用户名/密码，须含冒号且用户名或密码非空；`source=http_basic`，`detail="Authorization: Basic"`。
    2. `Authorization` 匹配 `Bearer `：非空 token；`source=http_bearer`，`detail="Authorization: Bearer"`（Basic 与 Bearer 互斥，按首个生效）。
    3. `Cookie` 头非空：整段作为 token；`source=http_cookie`，`detail="Cookie"`。
    4. 表单：`Content-Type` 以 `application/x-www-form-urlencoded` 开头（大小写不敏感）时取 body 前 64 KiB 用 `url.ParseQuery` 解析；用户名候选键按优先级 `username,user,email,login,account,uname`，密码候选键按优先级 `password,pass,pwd,passwd,passphrase`，大小写不敏感匹配并取首个非空值；密码非空时生成 `source=http_form`（用户名可为空），`detail` 为命中的小写字段名（有用户名为 `"<userField>,<passField>"`，否则为 `passField`）；查询解析失败不产生。
  - 响应（`msg.IsRequest=false`）：
    1. `Set-Cookie` 非空：整段作为 token；`source=http_set_cookie`，`detail="Set-Cookie"`。
    2. 文件：body 非空且 `len(body) <= 1 MiB` 时生成 `ExtractedFile`：`source="http"`；`size=len(body)`；`sha256` 为 body 的 SHA-256 小写十六进制；`magic = http.DetectContentType(body)`；`content_type` 为响应 `Content-Type` 去控制字符截断 255 字节；`filename` 取 `Content-Disposition` 的首个 `filename=` 参数（去首尾引号），再按允许字符 `[A-Za-z0-9._-]` 清洗（其他字符替换 `_`，去首尾 `._`，最多 80 字节），无/清洗后为空时保留空串由解码层回退为 `response-<seq>`；`data` 为 body 副本。body 超过 1 MiB 时不提取文件（Set-Cookie 仍提取）。
- `ParseFTP(data []byte) *model.Credential`：按 `
` 或 `
` 分行并 trim；大小写不敏感匹配 `USER ` / `PASS ` 前缀，每段取首个非空用户名/密码（值清洗截断 512 字节），`source="ftp"`；`detail` 为实际出现的命令按首次出现顺序去重、逗号连接（如 `USER,PASS`）；无用户名且无密码返回 nil；FTP 服务器响应返回 nil。
- `decode.Result` 增加 `Credentials []model.Credential`、`File *model.ExtractedFile`。`decode.Packet`：
  - 当解码出 HTTP 层时，用 HTTP 层的原始载荷调用 `ExtractHTTP`，为每条凭据填充 `seq/ts_ns/src_ip/dst_ip/src_port/dst_port`，文件填充 `seq/ts_ns` 并在文件名为空时回退 `response-<seq>`；仅端口 80 解码出的 HTTP 层会触发。
  - 当 `pkt.Service == "ftp"`（TCP 端口 21 服务识别）时，取 TCP 载荷调用 `ParseFTP`，填充同样的包身份字段。
  - 不新增包列/过滤器字段；HTTP 凭据/文件与 FTP 凭据均为单 TCP 段解析。

#### 17.6.3 批事实存储、凭据/文件报表与下载查询（`internal/store`）

- `analyze.Analyzer` 在 `Observe` 中追加 `res.Credentials` 与 `res.File`（非 nil 时追加值），`Snapshot` 浅拷贝两切片，`ResetBatch` 清空；`InsertBatch` 在同一事务内：`capture_credentials` 逐行插入（保持批内顺序与自增 id），`capture_files` 冲突 `DO NOTHING`（data 为 nil 时写空 `[]byte{}`）。
- `Store.CredentialReport(ctx, captureID, limit, offset)`：先以 `COUNT(*)`、`password <> ''` 计数、`token <> ''` 计数得到 `total/with_password/with_token`（统计全量，不受分页影响）；`limit <= 0` 返回非 nil 空 `items`，负 `offset` 钳制为 0；数据按 `seq, id` 升序 SQL `LIMIT/OFFSET` 返回 `CredentialInfo`（时间戳非零转 UTC `NanoTime`，端口可空）；空捕获零值 + `items:[]`，缺失捕获 `ErrNotFound`。
- `Store.FileReport(ctx, captureID, limit, offset)`：先统计 `total` 与 `total_bytes = COALESCE(SUM(size),0)`；分页规则同上，按 `seq, sha256` 升序返回 `FileInfo`（不读取 `data`）；空捕获/缺失捕获同上。
- `Store.FileDownload(ctx, captureID, sha256) (*model.FileDownload, error)`：检查捕获存在，按小写去空白摘要查询 `filename/content_type/data`；文件或捕获缺失返回 `ErrNotFound`。

#### 17.6.4 凭据与文件 API

新增 GET 路由（参数/错误/405 规则沿用既有）：

- `GET /api/v1/captures/{id}/app/credentials?limit=&offset=`：`limit` 默认 200、1–1000；`offset` 默认 0、0–1073741824；返回 `CredentialReport` JSON。
- `GET /api/v1/captures/{id}/app/files?limit=&offset=`：同上分页规则，返回 `FileReport` JSON（不含文件字节）。
- `GET /api/v1/captures/{id}/app/files/{sha}/download`：
  - `{sha}` 必须为 64 位十六进制（大小写均可），否则 400 `bad_request`；捕获或文件缺失 404 `not_found`。
  - `Content-Type` 取存储值并用 `mime.ParseMediaType` 校验，空/非法/含控制字符/超 255 字节时回退 `application/octet-stream`；`Content-Disposition: attachment; filename="capture-<id>-file-<sha 小写>-<安全文件名>"`，安全文件名按 `[A-Za-z0-9._-]` 清洗并去首尾 `._`（空则 `download`）；响应带 `X-Content-Type-Options: nosniff`，体为原始文件字节。
- 三个路由加入 405 方法表（`Allow: GET`）。

#### 17.6.5 前端明文凭据与文件页面

- `web/src/api/types.ts`：新增 `CredentialInfo`/`CredentialReport`/`FileInfo`/`FileReport`。
- `web/src/api/app.ts`：`getCredentialReport(captureId,{limit,offset})`、`getFileReport(...)`、`fileDownloadURL(captureId,sha256)`（`/api/v1/captures/{id}/app/files/{sha}/download`）。
- `web/src/lib/app.ts`：`credentialFilter(tx)`（两端 `ip.addr==` + 去重 `tcp.port==` + 来源为 `ftp` 时追加 `ftp`，否则追加 `http`；无字段退化为对应协议谓词）；配单元测试。
- 工作区侧栏“应用层”分组新增 `明文凭据`（`/app/credentials`）与 `提取的文件`（`/app/files`）；`App.tsx` 注册子路由。
- 明文凭据页（`web/src/pages/workspace/AppCredentials/index.tsx`）：KPI（凭据总数/含密码/含令牌）；表格列序号、来源标签（HTTP Basic/Bearer/Cookie/Set-Cookie/表单、FTP）、客户端 `ip:port`、服务器 `ip:port`、用户名、密码、令牌（长文本 title）、详情；服务端分页（默认 50，总数用 API `total`）；点击行跳转数据包页 `filter=credentialFilter(tx)`；加载/错误/空状态（Empty）、已有数据刷新失败保留旧表格并提示、活动捕获每秒刷新，既有 `['app']` 失效覆盖新查询。
- 提取的文件页（`web/src/pages/workspace/AppFiles/index.tsx`）：KPI（文件总数/总大小）；表格列序号、文件名、来源、类型、大小、魔数、SHA-256 短摘要（title 全摘要）、下载链接（`fileDownloadURL`，`download`）；服务端分页同上；加载/错误/空状态、陈旧数据提示与活动刷新同上。
- Playwright 验收追加第三个独立用例：上传 4 帧夹具（HTTP 请求 Bearer+Cookie+表单；HTTP 200 响应 Set-Cookie 与 `secret.txt` 文件体 `hello world`；HTTP Basic 请求；FTP `USER/PASS`），断言明文凭据页 6 行及关键值/来源/KPI、点击首行跳转数据包页显示 2 包、文件页 1 行（`secret.txt`、`text/plain`、11 B、魔数）并可下载得到 `hello world` 与文件名 `capture-<id>-file-<sha>-secret.txt`；既有验收用例保留。
- 本阶段明确限制：HTTP 凭据/文件仅对端口 80 解码出的单包 HTTP 消息提取；表单仅 `application/x-www-form-urlencoded`；文件仅 HTTP 响应体且单文件上限 1 MiB、超过则跳过；FTP 仅端口 21 服务识别的单包 `USER`/`PASS` 行；TLS 加密数据不解密；Telnet/SNMP/SMTP 等其他协议明文凭据与 HTTP 非标准端口/跨段重组留待后续；旧捕获不自动重解析。

### 17.7 阶段 4a：TCP/UDP 流分析与 Follow Stream（第 13 份计划）

本阶段落地路线图第 4 阶段的流分析部分：从既有 `packets` 元数据查询时聚合 TCP/UDP 流（规范化端点、包/字节双向统计、TCP 状态、握手 RTT、重传/异常计数、服务、持续时间与速率、排序/分页/汇总），从 `packet_details.raw` 重组单条流的双向载荷并提供 Follow Stream API，前端新增“流分析”页面与追踪流抽屉。**不新增数据库迁移**：流列表基于 `packets` 表字段，Follow Stream 基于已保存的原始帧；主机清单/取证页面留到阶段 4b（第 14 份计划）。与既有阶段相同，流重组的 TCP 序列窗口按 32 位差值处理、缺口以零填充、单方向上限 2 MiB；不做 HTTP/TLS 解密与跨抓包重组。

#### 17.7.1 流模型与纯聚合/重组包（`internal/model`、`internal/flow`）

- `internal/model/flow.go`：
  - `FlowSort` 字符串枚举 `bytes`、`packets`、`start`、`duration`、`retrans`、`rtt`（`Valid()`/`Effective()` 默认 `bytes`）。
  - `Flow {transport, a_ip, a_port, b_ip, b_port, service, state, packets, bytes, packets_ab, bytes_ab, packets_ba, bytes_ba, first_ts, last_ts, duration_s, rate_bps, rtt_ms, retrans, dup_ack, zero_window, gap}`：`transport` 为 `"TCP"`/`"UDP"`；`A`/`B` 为规范排序端点，端口始终为数字；`first_ts`/`last_ts` 为 `*NanoTime`（缺失 `null`）；`rtt_ms` 为 `*float64`（不可用 `null`）；`packets`/`bytes` 为双向合计，`*_ab`/`*_ba` 为 A→B/B→A 方向。
  - `FlowSummary {flows, tcp, udp, established, retrans, avg_rtt_ms}`；`FlowReport {total, items, summary}`。
  - `FlowStream {transport, a_ip, a_port, b_ip, b_port, direction, a_to_b, b_to_a, a_to_b_bytes, b_to_a_bytes, truncated}`：`a_to_b`/`b_to_a` 为重组字节的 Base64；字节数为解码后的长度（截断时为实际保留长度）。
- `internal/flow`：
  - `CanonicalEndpoints(ip1,p1,ip2,p2)` 以端点键 `ip:五位数零填充端口` 字典序确定 A/B（相同端点按键相等保持输入顺序）。
  - `BuildFlows(packets []PacketInfo) []model.Flow`：按 `Seq` 升序处理（输入可乱序）；只纳入 `Transport` 大小写归一后为 TCP/UDP 的包；按 `(transport, A, B)` 聚合。累计双向包数/`WireLen`、首个非空 `Service`、时间戳最小/最大、`duration_s = round((last-first)/1e6)/1000`（秒，3 位小数）、`rate_bps = round(bytes*8/duration_s)`（仅 duration > 0）。
    - TCP 状态（大写）：`RESET`（出现过 RST）> `CLOSED`（双向 FIN）> `CLOSING`（任一方向 FIN）> `SYN_SENT`（有 SYN 无 SYN-ACK）> `SYN_RECV`（有 SYN+SYN-ACK 但无后续非 SYN ACK）> `ESTABLISHED`（完成握手或抓包中途出现 ACK/载荷）> `UNKNOWN`。握手 RTT 为首个无 ACK 的 SYN 时间戳到首个 SYN+ACK 时间戳的差值（毫秒，3 位小数）；缺少任一或差值为负时 `rtt_ms=null`。`Retrans/DupAck/ZeroWindow/Gap` 分别统计 `tcp_anomalies` 四个位（仅 TCP；UDP 全部为 0 且 `state=""`、`rtt_ms=null`）。
  - `FilterFlows(flows, transport)`：空/`all` 返回副本；`tcp`/`udp` 大小写不敏感过滤（无匹配返回非 nil 空切片）。
  - `SortFlows(flows, key, desc)`：默认 `bytes`；`rtt` 排序把 `null` 视为 `-1`；`desc` 仅反转主键比较，相等时按 `(transport, AIP, APort, BIP, BPort)` 升序作为确定性 tie-break。
  - `SummarizeFlows(flows)`：统计 `flows/tcp/udp/established`（TCP 且状态 `ESTABLISHED`）、`retrans` 总和，`avg_rtt_ms` 为所有非空 RTT 的平均（四舍五入 3 位小数；无 RTT 为 0）。
  - `ReassembleTCP(segments []TCPSegment, maxBytes int)`：`maxBytes <= 0` 使用默认 `MaxStreamBytes = 2 MiB`；忽略空载荷；以首个段序列号为基准按 `int64(int32(seq-base))` 计算相对偏移并平移最小偏移；按偏移稳定排序（同偏移保持输入顺序）；丢弃完全覆盖的重复段、裁剪部分重叠尾部、对序列缺口补零字节；超过上限截断并返回 `truncated=true`（恰好等于上限且无更多数据不截断）；空输入返回 `nil,false`。
  - `AssembleUDP(datagrams [][]byte, maxBytes int)`：按抓包顺序拼接非空数据报，超过上限截断并标记 `truncated`。
  - `SegmentOf(raw []byte, linkType uint32) (Segment, bool)`：用 gopacket 从原始帧提取最外层 TCP（`Seq`、`SYN`、`Payload`）或 UDP（`Payload`）并复制载荷；空/畸形/未知链路类型/解析 panic 返回 `false`。

#### 17.7.2 流查询与 Follow Stream 存储层（`internal/store`）

- `Store.FlowReport(ctx, captureID, transport, sortKey, desc, limit, offset)`：在只读事务中校验捕获存在（`captureExistsTx`，缺失返回包装 `ErrNotFound`），查询该捕获中 IPv4/IPv6、TCP/UDP、源/目的 IP 非空且两端端口非空的包（列 `seq, ts_ns, src_ip, dst_ip, src_port, dst_port, transport, tcp_flags, tcp_anomalies, payload_len, wire_len, service`，按 `seq` 排序）；组装 `flow.PacketInfo` 后调用 `BuildFlows`/`FilterFlows`/`SummarizeFlows`/`SortFlows`；`total` 与 `summary` 在分页前计算；`limit <= 0` 返回非 nil 空 `items`（保留 total/summary）；负 `offset` 钳制为 0；`offset` 越界返回空 `items`；空捕获返回全零/空数组；端口越界行跳过。
- `Store.FlowStream(ctx, captureID, transport, ip1, port1, ip2, port2, direction)`：
  - 校验 `transport` 为 `tcp`/`udp`，`direction` 为空/`both`/`a_to_b`/`b_to_a`（否则返回错误）；通过 `GetCapture` 取链路类型（缺失返回 `ErrNotFound`）；用 `flow.CanonicalEndpoints` 规范化请求端点（请求可交换方向传入，响应始终返回规范 A/B）。
  - 查询 `packets JOIN packet_details` 中匹配该流任一端点方向的包（按 `seq`，读取 `src_ip/src_port/dst_ip/dst_port/tcp_flags/raw`）；无任何匹配包返回包装 `ErrNotFound`。对每行用 `flow.SegmentOf(raw, capture.LinkType)` 提取载荷：原始帧畸形/传输层不匹配则跳过；TCP 段若有 `SYN` 则载荷起始序列号 `Seq+1`，空载荷跳过并分别归入 A→B/B→A；UDP 载荷按抓包顺序分别归入两方向。
  - 根据 `direction` 重组选中方向（`both` 两者），TCP 用 `ReassembleTCP`、UDP 用 `AssembleUDP`，上限 `flow.MaxStreamBytes`；结果 Base64 编码（空为 `""`），字节数为解码后长度，`truncated` 为任一选中方向截断。
- 无表结构变更；活动捕获仍为查询时聚合。

#### 17.7.3 流 API

新增 GET 路由（错误结构、405 规则沿用既有）：

- `GET /api/v1/captures/{id}/flows?transport=&sort=&order=&limit=&offset=`：
  - `transport` 默认 `all`（`all`/`tcp`/`udp`）；`sort` 默认 `bytes`（`bytes`/`packets`/`start`/`duration`/`retrans`/`rtt`）；`order` 默认 `desc`（`asc`/`desc`）；`limit` 默认 200、1–1000；`offset` 默认 0、0–1073741824；非法值 400 `bad_request`；捕获缺失 404；返回 `FlowReport` JSON。
- `GET /api/v1/captures/{id}/flows/stream?transport=&a_ip=&a_port=&b_ip=&b_port=&direction=`：
  - `transport` 必填 `tcp`/`udp`；`a_ip`/`b_ip` 必填且通过 `netip.ParseAddr` 校验；`a_port`/`b_port` 必填 0–65535；`direction` 默认 `both`（`both`/`a_to_b`/`b_to_a`）；缺失或非法返回 400 `bad_request`；捕获或流缺失 404 `not_found`；返回 `FlowStream` JSON（Base64 载荷）。
- 两个路由加入 405 方法表（`Allow: GET`）。

#### 17.7.4 前端流分析与 Follow Stream

- `web/src/api/types.ts`：新增 `Flow`、`FlowSummary`、`FlowReport`、`FlowStream` 类型（与后端 JSON 字段一致）。
- `web/src/api/traffic.ts`：`FlowTransport`/`FlowSort`/`FlowDirection` 类型；`getFlows(captureId,{transport='all',sort='bytes',order='desc',limit=50,offset=0})` 与 `getFlowStream(captureId,{transport,a_ip,a_port,b_ip,b_port,direction='both'})`。
- `web/src/lib/flows.ts`：`flowFilter(flow)`（`tcp`/`udp` 谓词 + 两端 `ip.addr==` + 去重 `tcp.port`/`udp.port`）；`decodeFlowStreamText(base64)`（解码字节：保留 `	`/`
`/`
` 与可打印 ASCII 0x20–0x7e，其余替换为 `.`；非法 Base64 返回空串）；配单元测试。
- 工作区侧栏“流量”分组新增 `流分析`（`/flows`）；`App.tsx` 注册子路由。
- 流分析页（`web/src/pages/workspace/Flows/index.tsx`）：
  - 摘要 KPI（流总数/TCP 流/UDP 流/已建立/重传包/平均 RTT，平均 RTT 在 >0 时显示 1 位小数 ms，否则 `—`）；传输层 Tabs（全部/TCP/UDP，切换重置页码）。
  - 表格列传输层标签、端点 A `ip:port`、端点 B `ip:port`、服务、状态标签（ESTABLISHED/SYN_SENT/SYN_RECV/CLOSING/CLOSED/RESET/UNKNOWN 颜色映射，UDP 显示 `—`）、包数、字节数、重传、RTT（ms 1 位小数或 `—`）、持续、开始时间、操作“追踪流”按钮；服务端排序（包数/字节/重传/RTT/持续/开始，默认 bytes desc）与服务端分页（默认 50，页大小 50/100/200，`total` 用 API）；点击行跳转数据包页 `filter=flowFilter(flow)`；“追踪流”按钮阻止行点击并打开抽屉。
  - 追踪流抽屉（`Drawer`，标题 `追踪流 <A> ↔ <B>`，宽 720）：查询 `/flows/stream?direction=both`，Tabs（双方/A → B/B → A）；双方按两个方向显示 A→B 与 B→A 解密文本（无载荷显示 `（无载荷）`）与各自字节数，单方向 Tab 显示对应文本/字节；超过 2 MiB 显示截断警告；加载/错误/陈旧数据提示；关闭后清空选中流。
  - 流列表与追踪流查询键均以 `['traffic', ...]` 开头，复用既有活动捕获 1 秒轮询与进入终态时 `['traffic']` 失效；加载/错误/空状态/陈旧数据保留旧表与既有页面一致。
- Playwright 验收追加第四个独立用例：上传 7 帧 `buildFlowsPcap()` 夹具（TCP SYN、5ms 后 SYN+ACK、ACK、`hello ` 数据、`world` 反向数据、重复 `hello ` 触发重传异常、UDP `datagram` 到端口 9999），断言流分析页 2 行、ESTABLISHED、`5.0 ms`、UDP 行、KPI 文案；点击 TCP 行跳转数据包页显示 6 个包；返回后点击“追踪流”断言抽屉显示 `hello`/`world`/`6 B`/`5 B`，切到 `B → A` 只显示 `world`，关闭后再追踪 UDP 行显示 `datagram`；既有 3 个验收用例保留。
- 本阶段明确限制：流列表仅覆盖 IPv4/IPv6 且两端端口已知的 TCP/UDP 包；TCP 状态与握手 RTT 为启发式简化（非完整状态机、不基于数据包 RTT 估算）；TCP 重组仅基于抓包内原始帧载荷、按 32 位序列差值窗口排序，缺口补零，单方向上限 2 MiB，不做 HTTP/TLS 等应用层解密；UDP 按抓包顺序拼接；流列表为查询时全量扫描聚合（活动捕获 1 Hz 轮询重复聚合，后续可缓存/预聚合）；旧捕获无需迁移即可计算流。


### 17.8 阶段 4b：主机清单与取证页面（第 14 份计划）

本阶段落地路线图第 4 阶段的取证页面部分：复用阶段 1 已写入并暴露的 `capture_hosts`/`capture_host_macs`/`capture_host_ports`/`capture_arp`/`capture_dhcp` 数据与 `/hosts`、`/hosts/arp`、`/hosts/dhcp` API，新增前端“主机清单与取证”页面（主机清单/ARP 绑定/DHCP 事件三个标签页、搜索与行级数据包下钻），并为 ARP 绑定补齐 MAC 厂商字段。**不新增数据库迁移**，不改既有 API 路径与参数语义，仅向 `ARPPair` JSON 增加 `vendor` 字段（旧客户端可忽略未知字段）。DHCP 主机名、OS 猜测与端口清单沿用阶段 1 后端规则；主机清单 API 不支持服务端搜索/分页，本阶段页面加载前 500 台后在客户端筛选与分页。

#### 17.8.1 ARP 厂商字段（`internal/model`、`internal/store`）

- `model.ARPPair` 增加 `Vendor string`（JSON `vendor`），由 `model.VendorForMAC` 按 MAC 推导，未知厂商为空串；`Store.ARPPairs` 扫描绑定后填充该字段，`GET /api/v1/captures/{id}/hosts/arp` 原样返回。
- 单元测试更新：store 断言 ARP 绑定的 IP/MAC/厂商/包数/首末时间；API 断言 `/hosts/arp` 返回厂商；模型测试校验 `ARPPair` JSON 包含 `vendor`。

#### 17.8.2 前端主机类型、API 与辅助函数

- `web/src/api/types.ts`：新增 `HostMAC`、`HostPort`、`HostStat`、`HostStats`、`ARPPair`、`DHCPEvent` 类型，与后端 JSON 字段一致（时间戳 `string | null` 或 `string`）。
- `web/src/api/hosts.ts`：`getHosts(captureId, limit=500)` 调 `/hosts?limit=`，`getHostARP(captureId)` 调 `/hosts/arp`，`getHostDHCP(captureId)` 调 `/hosts/dhcp`。
- `web/src/lib/hosts.ts`：
  - `hostFilter(host)` → `ip.addr==<ip>`；`arpFilter(pair)` → `ip.addr==<ip> && eth.addr==<mac>`；`dhcpFilter(event)` → `dhcp && eth.addr==<mac>`。
  - `filterHosts(hosts, query)`：按空白分词并小写，所有词都需命中该主机的 IP、主机名、OS、MAC/厂商、`transport/port` 拼成的文本；空/纯空白查询返回原数组。
  - `dhcpKindLabel(kind)`：Discover→发现、Offer→提供、Request→请求、Ack→确认、Nak→拒绝、Release→释放、Decline→拒绝分配、Inform→信息；空为 `—`；未知原样返回。
  - 配 `web/src/lib/hosts.test.ts` 单元测试。

#### 17.8.3 主机清单与取证页面及导航

- 工作区侧栏新增“取证”分组，含 `主机清单`（`/captures/:id/hosts`）；`App.tsx` 注册子路由；工作区捕获进入终态时新增 `['hosts']` 查询失效。
- 页面 `web/src/pages/workspace/Hosts/index.tsx`：
  - Card 标题“主机清单与取证”，副标题说明数据来源与主机清单最多加载前 500 台；KPI（主机总数取 `/hosts` 的 `total`、已识别主机名、含厂商 MAC、ARP 绑定、DHCP 事件；后四项按已加载数据统计）。
  - Tabs 无条件渲染，三个标签页：主机清单 / ARP 绑定 / DHCP 事件；每个标签页独立处理加载、错误、空状态，刷新失败保留旧数据并提示；活动捕获每秒轮询，查询键以 `['hosts', ...]` 开头。
  - 主机清单：搜索框按 `filterHosts` 客户端过滤（无匹配显示“没有匹配的主机”）；表格列 IP、主机名、操作系统、MAC/厂商、TTL、包数、字节数、端口（`transport/port` 列表）、首次出现、最近出现；点击行跳数据包页 `filter=hostFilter(host)`；客户端分页默认 50（选项 50/100/200），底部总数用 `formatTableTotal`（搜索时显示筛选台数）。
  - ARP 绑定：表格列 IP、MAC、厂商、包数、首次出现、最近出现；点击行跳数据包页 `filter=arpFilter(pair)`；空状态“暂无 ARP 绑定数据”。
  - DHCP 事件：表格列序号、时间、类型标签（`dhcpKindLabel`，Discover/Request=processing、Ack=success、Nak=error、Decline=warning、其余 default；title 保留原始 kind）、MAC、主机名、分配 IP、厂商选项；点击行跳数据包页 `filter=dhcpFilter(event)`；空状态“暂无 DHCP 事件”。
- Playwright 验收追加第五个独立用例：上传 5 帧 `buildHostsPcap()` 夹具（ARP 请求/应答、客户端→服务端 UDP 9000 `hi`、DHCP Discover/Offer；客户端 MAC `b8:27:eb:11:22:33`、服务端 MAC `b8:27:eb:44:55:66`；DHCP hostname `alice-laptop`、vendor `MSFT 5.0`），断言主机清单 4 行且含 10.0.0.1/alice-laptop/Raspberry Pi Foundation/UDP/9000；搜索 `10.0.0.1` 后 1 行并含 alice-laptop、无匹配空状态、清空恢复 4 行；点击 10.0.0.1 行跳数据包页显示 3 个包；返回后 ARP 绑定 2 行含两 IP/MAC/厂商，点击首行显示 3 个包；返回后 DHCP 事件 2 行含发现/提供/alice-laptop/MSFT 5.0/10.0.0.50，点击发现行显示 2 个包；既有 4 个验收用例保留。
- 本阶段明确限制：主机清单 API 仅支持 `limit`（最大 500），页面加载前 500 台后在客户端搜索/分页，超大捕获的 500 台之外主机不在页面展示；KPI 中已识别主机名/含厂商 MAC 按已加载的主机统计；ARP/DHCP 不提供搜索；行级下钻依赖既有 `ip.addr`/`eth.addr`/`dhcp` 过滤语义；DHCP 仅 DHCPv4 事件（阶段 1 规则）；旧捕获无需迁移。


### 17.9 阶段 5a：安全诊断规则与态势研判（第 15 份计划）

本阶段落地路线图第 5 阶段的首个切片：在既有包/主机/应用层事实上增加查询时确定性安全诊断规则引擎（首批 9 条内置规则），输出规范化告警流（严重级别、分类、ATT&CK 技术/战术、杀伤链阶段、实体、证据包序号与可编译的显示过滤器），按实体聚合评分形成资产风险榜与 IoC 指标，并提供 `GET /api/v1/captures/{id}/security` API 与前端“安全分析与态势研判”页面。**不新增数据库迁移**，不改入库管线与既有表/API 语义；研判裁决持久化、案件/证据导出、抑制规则/白名单与更多规则留到阶段 5b（第 16 份计划）。本阶段不接入外部情报库、GeoIP/ASN、信标统计检测或文件内容扫描。

#### 17.9.1 安全模型与诊断规则引擎（`internal/model`、`internal/security`）

- `internal/model/security.go`：
  - 实体类型常量 `EntityIP="ip"`、`EntityDomain="domain"`、`EntityMAC="mac"`、`EntityHash="hash"`、`EntityFile="file"`、`EntityOther="other"`；`SecurityEntity {kind, value}`。
  - `Alert {id, rule_id, title, severity, category, description, remediation, technique, technique_name, tactic, kill_chain, entities[], evidence_seq, filter, count, first_ts, last_ts}`；时间戳为 `*NanoTime`（缺失 `null`）。
  - `AssetRisk {asset, kind, score, level, alerts, signals[], techniques[]}`；`IoC {value, kind, score, level, alerts, signals[], techniques[]}`。
  - `SecuritySummary {total, critical, high, medium, low, info, assets, iocs, kill_chain}`；`kill_chain` 是始终包含 6 个阶段键的对象（`reconnaissance`、`delivery`、`credential-access`、`command-and-control`、`exfiltration`、`defense-evasion`），未命中为 0。
  - `SecurityReport {total, items[], summary, assets[], iocs[]}`。
- `internal/security`：
  - 事实输入 `Facts {Packets, ARP, DNS, TLS, Certs, Credentials, Files}` 及各轻量 Fact 结构（只含规则所需列）；`Options {Severity, Category, Limit, Offset}`；`ValidSeverityFilter` 接受空/`all`/`critical`/`high`/`medium`/`low`/`info`，`ValidCategoryFilter` 接受空/`all`/`recon`/`credential`/`c2`/`tls`/`file`。
  - 9 条确定性规则（严重级别/分类/技术/战术/杀伤链/触发条件/实体/过滤）：
    | 规则 | 级别 | 分类 | ATT&CK（技术/战术） | 杀伤链 | 触发与聚合 | 实体与过滤 |
    |---|---|---|---|---|---|---|
    | `port_scan` | high | recon | T1046 Network Service Discovery / Discovery | reconnaissance | 同一源 IP 的 TCP/UDP 包访问 ≥10 个不同目的端口；按源 IP 聚合，`count` 为不同端口数 | 源 IP；`ip.addr==<src>` |
    | `suspicious_port` | high | c2 | T1571 Non-Standard Port / Command and Control | command-and-control | 目的端口属于 `{1337,4444,5555,6666,6667,31337}` 的 TCP/UDP 包；按 `(src,dst,transport,port)` 聚合，`count` 为包数 | 源/目的 IP；`<proto> && ip.addr==src && ip.addr==dst && <proto>.port==port`（相同 IP 去重） |
    | `arp_spoof` | critical | credential | T1557 Adversary-in-the-Middle / Credential Access | credential-access | ARP 绑定中同一 IP 关联 ≥2 个不同 MAC；`count` 为 MAC 数；证据包取首个涉及该 IP 的 ARP 包 | IP 与各 MAC；`arp && ip.addr==<ip>` |
    | `cleartext_credentials` | high | credential | T1040 Network Sniffing / Credential Access | credential-access | 每条已提取凭据一行（描述含来源与用户名，不含密码/令牌）；`count=1` | 源/目的 IP；来源以 `http`/`ftp` 开头时加 `http`/`ftp` 谓词，再加非空 IP 条件 |
    | `dns_tunnel` | high | c2 | T1071.004 Application Layer Protocol: DNS / Command and Control | command-and-control | DNS 查询（忽略响应）域名小写去尾点后总长度 ≥48 或任一标签 ≥32；按域名聚合，`count` 为查询次数 | 域名与客户端 IP；`dns && dns.qry.name=="<qname>"`（引号转义） |
    | `dga_domain` | medium | c2 | T1568.002 Domain Generation Algorithms / Command and Control | command-and-control | 查询域名二级标签长度 ≥12 且仅字母数字，数字占比 ≥0.2 或元音占比（元音/字母）≤0.2；按域名聚合 | 域名与客户端 IP；同 DNS 引号过滤 |
    | `weak_tls` | medium | tls | T1573 Encrypted Channel / Command and Control | command-and-control | TLS 消息版本为 `SSL 3.0`/`TLS 1.0`/`TLS 1.1`；按规范化 IP 对与版本聚合，`count` 为消息数 | 两端 IP 与 SNI 域名；`tls && ip.addr==<a> && ip.addr==<b>`（相同 IP 去重） |
    | `suspicious_cert` | medium | tls | T1553.004 Subvert Trust Controls: Install Root Certificate / Defense Evasion | defense-evasion | 证书自签名，或相对抓包最后时间戳已过期/尚未生效；`count=1` | SHA-256（hash）与 Subject CN（other）；`tls` |
    | `suspicious_file` | high | file | T1105 Ingress Tool Transfer / Command and Control | command-and-control | 文件名扩展名为 `.exe/.dll/.bat/.cmd/.com/.msi/.ps1/.vbs/.js/.jar/.scr`，或 Content-Type/Magic 含 `msdownload`/`x-dosexec`/`x-executable`/`x-sharedlib`/`x-shellscript`；按 SHA-256 聚合 | SHA-256（hash）与文件名（file）；`http` |
  - 告警 ID 为 `<rule_id>-<sha256(rule_id+"\x00"+key) 前 8 字节 hex>`，相同键重复出现追加 `-2` 等后缀保证唯一；告警按严重级别（critical→high→medium→low→info）→ `evidence_seq` → `rule_id` → `id` 升序排序。
  - 实体去重；按实体聚合告警数、最高严重级别权重与去重后的 signals（告警标题）/techniques（技术编号，字典序）：分值 `min(100, maxWeight + 5*(alerts-1))`，权重 critical=100、high=80、medium=50、low=20、info=10；等级阈值 critical≥90、high≥70、medium≥40、low≥15，其余 info。资产榜仅保留 `ip`/`domain`/`mac` 实体；IoC 包含全部实体类型；两者按分值降序、值升序、kind 升序排序。
  - `Report(facts, options)`：先对全部告警计算 summary/assets/iocs；`items` 按 severity/category（空/`all` 不过滤）过滤后分页，`total` 为过滤后数量；`limit<=0` 返回非 nil 空 `items`，负 offset 钳制为 0，offset 越界返回非 nil 空 `items`；空输入返回全零 summary、6 个杀伤链键与空数组。告警过滤表达式均可被 `internal/filter.Compile` 编译。

#### 17.9.2 安全报告存储层（`internal/store`）

- `Store.SecurityReport(ctx, captureID, severity, category, limit, offset)`：在只读事务中用 `captureExistsTx` 校验捕获（缺失返回包装 `ErrNotFound`），顺序读取：
  - `packets` 的 `seq, ts_ns, src_ip, dst_ip, dst_port, transport, network`（按 `seq`；dst_port 越界视为 nil）；
  - `capture_arp` 的 `ip, mac, packets, first_ts_ns, last_ts_ns`；`capture_dns_messages` 的 `seq, ts_ns, src_ip, is_response, qname, qtype`；`capture_tls_messages` 的 `seq, ts_ns, src_ip, dst_ip, sni, version`；`capture_certs` 的 `sha256, seq, ts_ns, subject_cn, self_signed, not_before_ns, not_after_ns`；`capture_credentials` 的 `seq, ts_ns, src_ip, dst_ip, source, username, detail`；`capture_files` 的元数据 `seq, ts_ns, filename, content_type, magic, sha256, size`（不读 data BLOB）。
  - 组装 `security.Facts` 调用 `security.Report` 返回 `*model.SecurityReport`；不写任何表。

#### 17.9.3 安全报告 API

- `GET /api/v1/captures/{id}/security?severity=&category=&limit=&offset=`：
  - `severity` 默认 `all`（`all`/`critical`/`high`/`medium`/`low`/`info`，空视为 all）；`category` 默认 `all`（`all`/`recon`/`credential`/`c2`/`tls`/`file`，空视为 all）；大小写不敏感；非法 400 `bad_request`。
  - `limit` 默认 200、范围 1–1000；`offset` 默认 0、范围 0–1073741824；非法 400 `bad_request`。
  - 捕获不存在 404 `not_found`；返回 `SecurityReport` JSON；数组为空返回 `[]`。
- 路由加入 405 方法表（`Allow: GET`）。

#### 17.9.4 前端安全态势页面

- `web/src/api/types.ts`：新增 `SecurityEntity`、`SecurityAlert`、`AssetRisk`、`IoC`、`SecuritySummary`、`SecurityReport`。
- `web/src/api/security.ts`：`SecuritySeverity`、`SecurityCategory` 与 `getSecurityReport(captureId,{severity='all',category='all',limit=200,offset=0})`。
- `web/src/lib/security.ts`：`SECURITY_SEVERITIES`（严重/高危/中危/低危/信息）、`SECURITY_CATEGORIES`（侦察/凭据访问/命令与控制/传输安全/文件传输）、`KILL_CHAIN_ORDER`（6 阶段固定顺序）与 `severityLabel`/`severityColor`/`categoryLabel`/`categoryColor`/`killChainLabel`/`killChainCounts`/`entityKindLabel`/`attackTechnique`；映射使用 `Object.hasOwn` 防原型键，未知值原样透传、空值显示 `—`；`killChainCounts` 对缺失阶段返回 0；`attackTechnique` 拼接 `technique technique_name` 或回退到非空一侧/`—`；配 Vitest 测试。
- 工作区侧栏新增“安全”分组，含“态势研判”（`/captures/:id/security`）；`App.tsx` 注册子路由；捕获进入终态时新增 `['security']` 查询失效。
- 安全态势页（`web/src/pages/workspace/Security/index.tsx`）：
  - Card 标题“安全分析与态势研判”；KPI（告警总数、严重、高危、中危、资产风险、威胁指标）；攻击链条（`kill-chain-strip` 展示 6 个阶段名称与告警数，始终渲染）。
  - Tabs 无条件渲染：告警队列 / 资产风险榜 / IoC 指标。
  - 告警队列：`severity`/`category` 下拉过滤（切换重置页码）；服务端分页（默认 50，页大小 50/100/200，`total` 用过滤后的 API total）；列严重级别标签、规则/标题（标题 + rule_id）、攻击链阶段标签、分类标签、ATT&CK 技术（title 含战术）、描述、实体值、证据包序号、首次时间；空结果显示“暂无告警数据”；点击行跳转数据包页 `filter=<alert.filter>`（URLSearchParams 编码）。
  - 资产风险榜：列资产、类型、风险分、等级、告警数、命中信号、ATT&CK；客户端分页（默认 50），空结果显示“暂无资产风险数据”。
  - IoC 指标：列指标、类型、评分、等级、告警数、命中信号、ATT&CK；客户端分页，空结果显示“暂无威胁指标”。
  - 查询键以 `['security', ...]` 开头，活动捕获 1 秒轮询；加载/错误/空/陈旧数据提示保留旧表；过滤/分页状态在请求间保持。
- Playwright 验收追加第六个独立用例：上传 20 帧 `buildSecurityPcap()` 夹具（2 帧同 IP 不同 MAC 的 ARP、10 个 SYN 端口扫描帧、4444 端口 TCP、HTTP Basic 请求、`payload.exe` HTTP 响应、超长 DNS 查询、DGA 域名查询、TLS 1.0 ClientHello 与自签名证书 ServerHello），断言“态势研判”导航、KPI/攻击链条、告警队列 9 行及关键告警/T1046/严重/高危、严重级别过滤 1 行、低危过滤空态仍保留过滤条、恢复全部后点击 ARP 行跳转数据包页显示 2 个包、资产风险榜含 `10.0.0.1`/`100`/`MAC`/`ARP 欺骗嫌疑`、IoC 指标含 `payload.exe`/`文件`/`T1105`；既有 5 个验收用例保留。
- 本阶段明确限制：安全报告在查询时扫描既有事实表并实时评估（活动捕获 1 Hz 轮询会重复计算，后续可缓存/预聚合）；仅 9 条确定性启发式规则，不做外部情报库导入、离线加权信号评分库、GeoIP/ASN、信标统计检测或文件内容扫描；告警描述不回显密码/令牌；证书过期/尚未生效以抓包最后时间戳为基准；研判状态持久化、案件/证据导出与抑制/白名单规则留待 5b；旧捕获无需迁移即可评估。


### 17.10 阶段 5b-1：研判裁决与抑制规则（第 16 份计划）

本阶段落地路线图第 5 阶段研判工作流的第一个切片：为安全态势告警增加服务端持久化的分析师研判状态/备注，增加按捕获生效的抑制规则（整条规则或按实体值匹配），把两者集成进 `/security` 报告计算（抑制命中从队列、摘要、资产榜与 IoC 中排除并计入 `suppressed`），并在前端安全态势页提供研判抽屉与抑制规则页签。**新增数据库迁移 007**；不改既有诊断规则语义、不改入库解析逻辑（除在重解析时清空工作流表）、不改既有 API 契约。案件管理、证据导出、审计追踪与扩展规则留到阶段 5b-2（第 17 份计划）。

#### 17.10.1 工作流模型与引擎（`internal/model`、`internal/security`）

- `internal/model/security.go`：
  - `Alert` 增加 `status`（默认 `pending`）与 `note`（默认空串）JSON 字段；`SecuritySummary` 增加 `suppressed` 计数。
  - 研判状态常量 `TriagePending="pending"`、`TriageInvestigating="investigating"`、`TriageConfirmed="confirmed"`、`TriageDismissed="dismissed"`、`TriageEscalated="escalated"`（前端显示待研判/调查中/已确认/已排除/已升级）与 `ValidTriageStatus(s)`。
  - `AlertTriage {alert_id, status, note, updated_at}`（`updated_at` 为 `NanoTime`）；`Suppression {id, rule_id, value, note, created_at}`（`created_at` 为 `NanoTime`；`value` 空表示匹配整条规则）。
- `internal/security/security.go`：
  - 新增 `ValidRuleID(id)`（白名单 9 条内置规则 ID）与 `Evaluate(facts)`（返回全部已排序告警，状态默认 `pending`、备注空）。
  - `Options` 增加 `Triage map[string]model.AlertTriage` 与 `Suppressions []model.Suppression`。
  - `Report`：先评估全部告警并应用 triage（匹配告警 ID 时覆盖 status/note，否则保持默认）；再应用抑制：告警的 `rule_id` 与抑制规则相同且抑制 `value` 为空、或 `value` 与任一告警实体值大小写不敏感相等时命中；命中告警从活动集合移除并累加 `summary.suppressed`；`summary`/`assets`/`iocs` 只基于活动告警计算，`items` 在活动告警上按 severity/category 过滤分页；`summary.total` 为活动告警数。未传 triage/suppressions 时行为与 17.9 一致（状态默认 `pending`，`suppressed=0`）。

#### 17.10.2 迁移与存储（`internal/store`）

- `internal/store/migrations/007_workflow.sql`：
  - `capture_alert_triage(capture_id, alert_id, status, note, updated_at_ns)`，主键 `(capture_id, alert_id)`，`WITHOUT ROWID`，捕获删除级联。
  - `capture_suppressions(id AUTOINCREMENT, capture_id, rule_id, value, note, created_at_ns)`；唯一索引 `(capture_id, rule_id, value)` 与 `(capture_id, id)` 索引；捕获删除级联。
- `Store.StartCapture` 清理事实表时同时删除 `capture_alert_triage` 与 `capture_suppressions`（重解析清空研判/抑制状态）。
- `Store.SecurityReport` 将既有事实装载抽取为 `loadSecurityFacts(ctx, tx, captureID)`，并在只读事务内额外加载 triage（`alert_id` -> `AlertTriage`）与按 id 排序的 suppressions 传给 `security.Report`。
- 新增方法：
  - `SetAlertTriage(ctx, captureID, alertID, status, note) (*model.AlertTriage, error)`：校验状态合法（否则返回普通错误）；事务内校验捕获存在（缺失 `ErrNotFound`），用 `security.Evaluate` 校验告警 ID 属于当前捕获（缺失返回包装 `ErrAlertNotFound`）；按 `(capture_id, alert_id)` upsert，`updated_at_ns` 取当前 UTC 纳秒，提交后返回 `AlertTriage`。
  - `Suppressions(ctx, captureID) ([]model.Suppression, error)`：只读事务校验捕获，返回非 nil 列表按 id 升序。
  - `CreateSuppression(ctx, captureID, ruleID, value, note) (*model.Suppression, error)`：校验 `security.ValidRuleID(ruleID)`；事务内校验捕获；按 `(capture_id, rule_id, value)` 唯一键插入或仅更新 note（保留原 id 与 created_at_ns），返回保存后的记录。
  - `DeleteSuppression(ctx, captureID, suppressionID) error`：事务内校验捕获，按 `capture_id` 与 `id` 删除，未命中返回包装 `ErrNotFound`。
  - 导出 `ErrAlertNotFound` 哨兵错误。
- schema 测试同步：预期表清单加入 `capture_alert_triage`/`capture_suppressions`，迁移数量 6→7。

#### 17.10.3 工作流 API

- `PATCH /api/v1/captures/{id}/security/alerts/{alert_id}`：JSON 体 `{status, note}`；`alert_id` 去空格后非空且 ≤128 字节；`status` 大小写不敏感并 trim，须为 `pending`/`investigating`/`confirmed`/`dismissed`/`escalated`；`note` trim 后 ≤2000 字节；请求体最大 64 KiB、必须是单个完整 JSON 对象；非法 400 `bad_request`；缺失告警 404 `not_found`（消息 `alert <alert_id> not found in capture <id>`）；缺失捕获 404；成功 200 返回 `AlertTriage`。加入 405 方法表（`Allow: PATCH`）。
- `GET /api/v1/captures/{id}/security/suppressions`：200 `{items:[]Suppression}`，缺失捕获 404。
- `POST /api/v1/captures/{id}/security/suppressions`：JSON 体 `{rule_id, value?, note?}`；`rule_id` 必须为内置 9 条规则之一；`value` trim 后 ≤512 字节；`note` trim 后 ≤1000 字节；重复 `(rule_id, value)` 更新 note 并返回同一记录；成功 201 返回 `Suppression`；非法 400；缺失捕获 404。集合路径 405 `Allow: GET, POST`。
- `DELETE /api/v1/captures/{id}/security/suppressions/{sid}`：`sid` 为正整数；成功 204 无正文；缺失捕获/抑制规则 404 `not_found`；非法 sid 400；加入 405 方法表（`Allow: DELETE`）。

#### 17.10.4 前端研判与抑制规则

- `web/src/api/client.ts`：新增 `apiPost<T>(path, body)` 与 `apiPatch<T>(path, body)`（JSON 发送、统一错误解析）。
- `web/src/api/types.ts`：`SecurityAlert` 增加 `status`/`note`；`SecuritySummary` 增加 `suppressed`；新增 `AlertTriage`、`Suppression`。
- `web/src/api/security.ts`：`TriageStatus`；`updateAlertTriage(captureId, alertId, {status, note})`（对 alertId `encodeURIComponent`）、`getSuppressions(captureId)`、`createSuppression(captureId, {rule_id, value?, note?})`、`deleteSuppression(captureId, suppressionId)`。
- `web/src/lib/security.ts`：`TRIAGE_STATUS_OPTIONS`、`SECURITY_RULES`（9 条规则 ID 与中文标签）、`triageStatusLabel`（空为待研判，未知原样，原型键安全）、`triageStatusColor`（pending/dismissed=default、investigating=processing、confirmed=success、escalated=warning）、`ruleLabel`（空为 `—`、未知/原型键原样回退）；更新既有测试夹具字段并新增 `securityWorkflow.test.ts`。
- 安全态势页（`web/src/pages/workspace/Security/index.tsx`）：
  - KPI 增加“已抑制”（`summary.suppressed`）。
  - 告警表新增“研判状态”标签列（title 显示备注/状态）与“操作”列“研判”按钮（阻止行点击）；点击打开 `Drawer`（标题 `研判告警：<title>`，展示规则/证据包提示、研判状态下拉、备注 `TextArea` 最多 2000 字与计数）；“保存研判”调用 PATCH，成功提示后关闭并 `invalidateQueries(['security'])`；失败提示错误；关闭/取消清空选中告警。
  - 新增第四个 Tab“抑制规则”：独立查询 `['security','suppressions',capture.id]`（活动捕获 1 秒轮询）；表单含内置规则下拉、匹配实体值输入（留空=整条规则）、备注输入与“添加抑制”按钮；表格列规则（中文标签 + rule_id）、匹配值（空显示“全部实体”）、备注、创建时间、操作“删除”（Popconfirm 确认）；成功/失败 `message` 反馈并失效 `['security']`；加载/错误/空/陈旧数据状态。
  - 告警页签在抑制命中后总数减少、`page` 收敛逻辑继续生效；查询键保持 `['security', ...]` 前缀以复用终态失效。
- Playwright 验收追加第七个独立用例：上传同一 20 帧 `buildSecurityPcap()` 夹具（文件名 `workflow.pcap`），断言告警队列 9 行；点击 `dga_domain` 行“研判”打开抽屉，选择“已确认”、填写备注并保存，关闭后行显示“已确认”；刷新页面后仍显示 9 行且该行仍为“已确认”；切到“抑制规则”页签显示“暂无抑制规则”，表单选择“疑似 DGA 域名”并填写备注新增抑制，列表出现 1 行；切回告警队列显示 8 行且不再含 `dga_domain`、KPI 含“已抑制”；删除该抑制规则后列表恢复空态；切回告警队列恢复 9 行且 `dga_domain` 行仍为“已确认”；既有 6 个验收用例保留。
- 本阶段明确限制：研判状态/备注按告警 ID 持久化，告警 ID 由规则与关键实体哈希生成，重解析会清空；无操作者身份/审计日志（无鉴权前提）、无并发冲突提示；抑制规则仅支持 `rule_id` + 精确实体值（大小写不敏感）匹配，不支持正则/时间窗/全局跨捕获；`summary.total`/资产/IoC 不含已抑制告警；案件、证据导出、审计追踪与扩展规则留待 5b-2。


### 17.11 阶段 5b-2：案件管理、证据导出与审计追踪（第 17 份计划）

本阶段落地路线图第 5 阶段研判工作流的第二个切片：在既有告警研判/抑制规则基础上增加案件（关联一组当前告警 ID）、证据导出（Markdown/JSON 含案件元数据、告警证据与最新研判状态/备注）和操作审计追踪（研判、抑制规则增删、案件创建/删除），并在前端安全态势页增加“案件”与“审计日志”页签。**新增数据库迁移 008**；不改诊断规则语义与既有评测契约；扩展检测规则集与情报评分增强留待阶段 5b-3。

#### 17.11.1 案件/审计模型与导出格式（`internal/model`、`internal/security`）

- `internal/model/security_case.go`：
  - `Case {id, capture_id, title, note, alert_ids[], created_at, updated_at}`（时间戳为 `NanoTime`；`alert_ids` 非 nil）。
  - `CaseExport {case, alerts[]}`：`alerts` 为案件选中告警的实时快照（含 triage `status`/`note`）。
  - `AuditEvent {id, actor, action, target, detail, created_at}`；`AuditReport {total, items[]}`。
- `internal/security/case_export.go`：
  - `BuildCaseExport(c, all, triage) model.CaseExport`：对 `all` 应用 triage（默认 `pending`/空备注），按引擎告警顺序选择 `c.AlertIDs` 中存在的告警（去重、跳过未知 ID）；`CaseExport.Case.AlertIDs` 非 nil。
  - `FormatCaseMarkdown(export) string`：输出 `# Case: <title>`，列表 `- Capture: #<capture_id>`、`- Case ID`、`- Alerts: N`、`- Created/Updated`、可选 `- Note`，再输出 `## Alerts` 与逐条告警：`### N. [SEVERITY] <title> (<rule_id>)`、`- Status`、可选 `- Triage note`、`- ATT&CK: <technique> <technique_name> (<tactic>)`、`- Kill chain`、`- Description`、`- Remediation`、可选 `- Evidence packet: #<seq>`、`- Filter: \`<filter>\``、可选 `- Entities: kind:value, ...`；无告警输出 `_No alerts in this case._`。

#### 17.11.2 迁移 008 与存储（`internal/store`）

- `internal/store/migrations/008_cases.sql`：
  - `capture_cases(id AUTOINCREMENT, capture_id FK cascade, title, note, created_at_ns, updated_at_ns)` 与 `(capture_id, id)` 索引。
  - `capture_case_alerts(case_id FK cascade, alert_id, position, PRIMARY KEY(case_id, alert_id)) WITHOUT ROWID`。
  - `capture_audit_events(id AUTOINCREMENT, capture_id FK cascade, actor DEFAULT 'analyst', action, target, detail, created_at_ns)` 与 `(capture_id, id)` 索引。
- `StartCapture` 清理列表包含 `capture_cases`（`capture_case_alerts` 随外键级联删除）与 `capture_audit_events`；`DeleteCapture` 通过外键级联清理。
- 审计写入：所有工作流写操作在同一事务内插入 `capture_audit_events`，`actor` 固定 `analyst`：
  - `SetAlertTriage`：action `triage`，target `alert_id`，detail `status=<status>`；
  - `CreateSuppression`：`suppression.create`，target `rule_id`，detail `value=<value>`；
  - `DeleteSuppression`：`suppression.delete`，target 原 `rule_id`，detail `value=<value>`（删除前先查询，未命中 `ErrNotFound`）；
  - `CreateCase`：`case.create`，target `<case_id>`，detail `title`；
  - `DeleteCase`：`case.delete`，target `<case_id>`，detail `title`（删除前查询）。
- 新增方法（`internal/store/security_case.go`）：
  - `Cases(ctx, captureID)`：只读事务 + 捕获校验，返回非 nil 列表，按 `id DESC`，附带按 `position` 排序的 `alert_ids`。
  - `Case(ctx, captureID, caseID)`：返回单个案件（`alert_ids` 非 nil）；缺失 `ErrNotFound`。
  - `CreateCase(ctx, captureID, title, note, alertIDs)`：title trim 非空、至少一个 alert ID；事务内校验捕获并用 `security.Evaluate` 校验每个 ID（缺失 `ErrAlertNotFound`），去重保留输入顺序，插入案件与关联（`position` 从 0），写 `case.create` 审计，返回含时间戳的案件。
  - `DeleteCase(ctx, captureID, caseID)`：缺失捕获/案件 `ErrNotFound`，删除案件（关联级联）并写 `case.delete` 审计。
  - `CaseExport(ctx, captureID, caseID)`：只读事务加载案件、事实、triage，调用 `security.BuildCaseExport` 返回 `*model.CaseExport`；缺失 `ErrNotFound`。
  - `AuditEvents(ctx, captureID, limit, offset)`：只读事务校验捕获，返回 `AuditReport{total, items}`，按 `id DESC`；`limit<=0` 返回非 nil 空 items；负 offset 钳制 0。
- schema 测试更新：预期表清单加入 `capture_audit_events`/`capture_case_alerts`/`capture_cases`，迁移数量 7→8。

#### 17.11.3 案件、导出与审计 API

- `GET /api/v1/captures/{id}/security/cases` → 200 `{items: []Case}`；缺失捕获 404。`POST .../cases`：JSON `{title, note?, alert_ids}`（64 KiB、单对象）；title trim 非空且 ≤200 字节，note trim ≤2000 字节，`alert_ids` 非空且每个 trim 非空 ≤128 字节；非法 400；未知告警 404 `not_found`；缺失捕获 404；成功 201 返回 `Case`。方法表 `GET, POST`。
- `GET .../cases/{case_id}` → 200 `Case`；`DELETE .../cases/{case_id}` → 204 无正文；缺失捕获/案件 404，`case_id` 非正整数 400；方法表 `GET, DELETE`。
- `GET .../cases/{case_id}/export?format=markdown|json`（默认 `markdown`）：非法 format 400；缺失捕获/案件 404；成功 200 并设置 `X-Content-Type-Options: nosniff`、`Content-Disposition: attachment; filename="capture-<capture_id>-case-<case_id>.md|.json"`；Markdown `Content-Type: text/markdown; charset=utf-8` 正文为 `FormatCaseMarkdown`；JSON `Content-Type: application/json; charset=utf-8` 正文为缩进 `CaseExport` + 换行；方法表 `GET`。
- `GET .../security/audit?limit=&offset=`：limit 默认 200、范围 1–1000；offset 默认 0、范围 0–1073741824；非法 400；缺失捕获 404；返回 `AuditReport`；方法表 `GET`。

#### 17.11.4 前端案件/审计页签与验收

- `web/src/api/types.ts`：新增 `Case`、`CaseExport`、`AuditEvent`、`AuditReport`。
- `web/src/api/security.ts`：`getCases`、`createCase`、`getCase`、`deleteCase`、`caseExportURL(captureId, caseId, format)`、`getAuditEvents(captureId, {limit=200, offset=0})`。
- `web/src/lib/security.ts`：`auditActionLabel`（triage→研判更新、suppression.create→添加抑制、suppression.delete→删除抑制、case.create→创建案件、case.delete→删除案件；空→`—`、未知/原型键原样回退）与 `auditActionColor`（blue/orange/default/green/red）；新增 Vitest `securityCase.test.ts`。
- 安全态势页（`web/src/pages/workspace/Security/index.tsx`）：
  - 新增“案件”Tab：查询 `['security','cases',capture.id]`（活动捕获 1 秒轮询）；表单（案件标题、案件备注、多选关联告警——选项来自当前报告页告警，显示严重级别+标题+规则 ID）与“创建案件”按钮（标题必填、至少一条告警，成功/失败 `message` 并失效 `['security']`）；表格列案件（标题+备注）、关联告警数、创建时间、更新时间、操作（`Markdown` 与 `JSON` 下载链接使用 `caseExportURL`、Popconfirm 删除按钮）；加载/错误/空（“暂无案件”）/陈旧状态。
  - 新增“审计日志”Tab：查询 `['security','audit',capture.id]`（取 `limit=200`，活动捕获 1 秒轮询，支持并发/刷新失效）；表格列时间、动作标签（`auditActionLabel`/`auditActionColor`）、对象（等宽 target）、详情、操作者；客户端分页默认 50，若 `total>items.length` 用 `formatTableTotal` 显示截断；加载/错误/空（“暂无审计日志”）/陈旧状态。
  - 案件创建/删除及既有研判/抑制操作均通过 `invalidateQueries(['security'])` 刷新审计与案件状态。
- Playwright 验收追加第八个独立用例：上传同一 20 帧 `buildSecurityPcap()`（`issue.pcap`），断言告警队列 9 行；对 `ARP 欺骗嫌疑` 行设置研判“已确认”与备注 `case evidence`；切到“案件”页签（初始“暂无案件”），填写标题 `Incident-1`、备注 `investigate arp`，多选 `ARP 欺骗嫌疑` 与 `端口扫描嫌疑` 创建案件；断言案件表 1 行；下载 Markdown 断言文件名 `capture-<id>-case-<id>.md` 与正文含 `# Case: Incident-1`、两条告警标题、`Status: confirmed`、`Triage note: case evidence`；下载 JSON 断言文件名 `.json`、`case.title`、2 条告警及 ARP 告警 `status=confirmed`/`note=case evidence`；Popconfirm 删除案件后恢复“暂无案件”；切到“审计日志”页签断言含“创建案件”“删除案件”“研判更新”；既有 7 个验收用例保留。
- 本阶段明确限制：案件仅关联当前捕获的告警 ID，不存证据快照，导出为实时评估结果（重解析清空案件与审计）；无操作者身份（固定 `analyst`，无鉴权前提）、无案件编辑/合并/状态流转、无 HTML/CSV 导出；审计不分页游标，仅 offset 分页并保留全部历史；导出不含原始包字节（仅证据包序号与显示过滤器）；扩展检测规则与外部情报评分留待 5b-3。


### 17.12 阶段 5b-3：扩展检测规则与威胁评分增强（第 18 份计划）

本阶段补齐路线图第 5 阶段的扩展检测规则与评分增强：在既有 9 条规则基础上新增 `icmp_sweep`（ICMP/ICMPv6 主机发现扫描）、`weak_cipher`（弱 TLS 密码套件）、`large_transfer`（大流量外传）三条确定性规则与 `exfiltration` 分类；为资产风险榜与 IoC 增加 0–100 置信度评分字段并在前端展示；新增第 9 个 Playwright 夹具与验收。**不新增数据库迁移**，不改入库解析逻辑与既有 API 契约（仅增量返回 `confidence` 字段并接受 `category=exfiltration`）。

#### 17.12.1 扩展规则与置信度评分（`internal/model`、`internal/security`）

- `internal/model/security.go`：`AssetRisk` 与 `IoC` 增加 `Confidence int json:"confidence"`（0–100）。
- `internal/security/security.go`：
  - 新分类常量 `CategoryExfiltration="exfiltration"` 并加入 `categories`（`ValidCategoryFilter` 接受）；`ruleIDs` 白名单加入三条新规则 ID。
  - 事实字段：`PacketFact` 增加 `Protocol string`、`WireLen int64`；`TLSFact` 增加 `SelectedCipher string`（既有测试未赋值时保持零值，不影响原 9 条规则）。
  - 新规则（级别/分类/ATT&CK/杀伤链/触发/聚合/实体/过滤）：
    | 规则 | 级别 | 分类 | ATT&CK（技术/战术） | 杀伤链 | 触发与聚合 | 实体与过滤 |
    |---|---|---|---|---|---|---|
    | `icmp_sweep` | medium | recon | T1018 Remote System Discovery / Discovery | reconnaissance | 同一源 IP 的协议为 ICMP/ICMPv6 的包访问 ≥5 个不同目的 IP；`count` 为不同目的 IP 数；忽略非 ICMP 协议与空 IP | 源 IP；`(icmp || icmpv6) && ip.addr==<src>` |
    | `weak_cipher` | high | tls | T1573 Encrypted Channel / Command and Control | command-and-control | TLS 消息 `SelectedCipher`（trim+小写）属于弱套件集合 `{0x0000..0x000a, 0x0016}`；按规范化 IP 对与套件聚合，`count` 为消息数 | 两端 IP 与 SNI 域名；`tls && ip.addr==<a> && ip.addr==<b>` |
    | `large_transfer` | high | exfiltration | T1041 Exfiltration Over C2 Channel / Exfiltration | exfiltration | 按有向 `(src,dst)` 聚合所有非空源/目的 IP、`WireLen>0` 且 `src!=dst` 的包，累计 `wire_len` ≥ 1 MiB（1,048,576 字节）；`count` 为包数 | 源/目的 IP；`ip.addr==<src> && ip.addr==<dst>` |
  - 置信度：`severityConfidence(level)` 权重为 critical=95、high=85、medium=70、low=50、info=30；实体置信度 `min(100, severityConfidence(levelForScore(entryScore(e))) + 5*(alerts-1))`，写入每个 `AssetRisk`/`IoC` 的 `confidence`；分值/等级/排序/过滤/抑制/triage 逻辑不变。
- 测试：`internal/model/security_extended_test.go` 校验 `confidence` JSON；`internal/security/extended_test.go` 覆盖三条新规则、混合 ICMP/ICMPv6、阈值边界（4/5 个目的 IP、1,048,575/1,048,576 字节、同 IP 不聚合、弱/强套件、套件 trim 大小写）、`exfiltration` 分类过滤、`ValidRuleID`/`ValidCategoryFilter`、告警过滤器、实体置信度（单告警 medium=70、high=85；两告警 high=90）与摘要/资产/IoC。

#### 17.12.2 存储事实投影与扩展 API 测试（`internal/store`、`internal/api`）

- `Store.SecurityReport` 的事实装载：`packets` 查询增加 `protocol, wire_len` 并扫描到 `PacketFact.Protocol/WireLen`；`capture_tls_messages` 查询增加 `selected_cipher` 扫描到 `TLSFact.SelectedCipher`；其余查询/事务/错误语义不变。
- 测试：`internal/store/extended_test.go` 写入 5 个 ICMP 包、2 个大包与 1 条弱套件 TLS 消息，断言报告含 `icmp_sweep`/`large_transfer`/`weak_cipher` 及各字段、资产置信度与 `category=exfiltration`/`recon` 过滤；`internal/api/security_extended_test.go` 通过真实 InsertBatch + `GET /security` 断言三条新规则、`confidence` 字段与 `category=exfiltration`/`recon` 过滤返回 200 及正确数量（API 处理器无需改动，沿用 `ValidCategoryFilter`）。

#### 17.12.3 前端类型、标签与页面置信度展示

- `web/src/api/types.ts`：`AssetRisk` 与 `IoC` 增加 `confidence: number`。
- `web/src/lib/security.ts`：`SECURITY_CATEGORIES` 增加 `{value:'exfiltration',label:'数据渗出'}`；`CATEGORY_LABELS/COLORS` 增加 `exfiltration: '数据渗出'/'volcano'`；`SECURITY_RULES` 与 `RULE_LABELS` 增加 `icmp_sweep→ICMP 扫描嫌疑`、`weak_cipher→弱 TLS 密码套件`、`large_transfer→大流量外传嫌疑`；同步更新 `security.test.ts`（分类列表/标签颜色）与 `securityWorkflow.test.ts`（12 条规则列表与标签）。
- 安全态势页（`web/src/pages/workspace/Security/index.tsx`）：资产风险榜与 IoC 指标表在分值后增加“置信度”列，渲染 `<confidence>%`；表格横向滚动宽度相应增加。
- Playwright 追加第九个独立用例：新增 `buildExtendedPcap()` 5 帧 ICMP echo 夹具（10.0.9.9 → 10.0.9.1..5），上传 `extended.pcap` 后进入态势研判页，断言 1 条 `ICMP 扫描嫌疑`/`T1018`/`中危` 告警；切到资产风险榜与 IoC 指标页签断言含 `10.0.9.9`、`置信度` 列与 `70%`（单告警 medium）；既有 8 个验收用例保留。
- 本阶段限制：仍为确定性启发式规则（无外部情报库/ML 评分）；`large_transfer` 以整次抓包有向累计 `wire_len` 1 MiB 为阈值，未区分业务大文件；`weak_cipher` 仅识别 ServerHello 选中套件是否在固定弱集合；`icmp_sweep` 忽略请求/应答语义，仅按源 IP 与目的 IP 计数；置信度是规则级别与告警数量的启发式派生值，非概率校准结果；无数据库迁移，旧捕获无需重解析即可评估新规则（新规则读取既有 packets/capture_tls_messages 列）。

### 17.13 阶段 6a：综合报告导出与报告页面（第 19 份计划）

本阶段落地路线图第 6 阶段的第一个切片：在既有流量统计、应用层、主机/流与安全研判数据之上组装单次捕获的完整分析快照，提供 `GET /api/v1/captures/{id}/report` JSON 报告与 `GET /api/v1/captures/{id}/report/export?format=markdown|html|json|csv|ioc|pcap` 下载（Markdown/HTML 离线可读、完整 JSON、告警明细 CSV、IoC 清单文本、经典 pcap 原始包），并在前端新增“分析报告”页面展示预览与全部导出入口。**不新增数据库迁移**，不改入库解析与既有 API/表语义（仅新增两个 GET 端点）；工作区换文件、吞吐缩略时间轴、帮助、中/英文切换、TLS 密钥导入/解密与 HTTP/2 明文还原留到 6b/6c。

#### 17.13.1 报告模型与格式化（`internal/model`、`internal/report`）

- `internal/model/report.go`：`CaptureReport{GeneratedAt NanoTime, Capture Capture, Protocols []ProtocolStat, Layers []LayerStat, Conversations []ConversationStat, Endpoints EndpointStats, Hosts HostStats, Flows FlowReport, DNS DNSReport, HTTP HTTPReport, TLS TLSReport, Certificates CertificateReport, Credentials CredentialReport, Files FileReport, Security SecurityReport, Cases []Case, Suppressions []Suppression}`，JSON 字段使用既有 snake_case 命名。
- `internal/report/report.go`：
  - `JSON(model.CaptureReport) ([]byte, error)`：`json.MarshalIndent` 两空格缩进并追加换行。
  - `Markdown(model.CaptureReport) string` 与 `HTML(model.CaptureReport) string`：共享同一组内容块（基本信息、安全态势、流量概览、应用层、案件与抑制规则）；Markdown 使用表格，空表输出 `_无记录_`；HTML 为自包含 `<!DOCTYPE html>` 文档（内联 CSS、`html.EscapeString` 转义所有值、空表输出 `<p class="empty">无记录</p>`）；所有单行化字段折叠换行/制表符，Markdown 单元格转义 `|` 为 `\|`，HTML 标题/单元格转义 HTML 元字符。
  - 内容：元数据（ID/名称/文件名/格式/链路层/状态/起止时间/包数/字节数/时长/SHA-256/生成时间）；安全态势（告警摘要、告警表含级别/规则/标题/状态/分类/ATT&CK/证据包/实体/过滤器、资产风险表、IoC 表含置信度 `N%`）；流量概览（协议分布、协议分层、会话、端点、主机、流含 RTT/重传）；应用层（DNS/HTTP/TLS/证书/凭据/文件摘要行与明细表）；案件与抑制规则表。
  - `FindingsCSV(model.CaptureReport) string`：表头固定 `severity,rule_id,title,status,category,technique,technique_name,tactic,kill_chain,evidence_seq,count,filter,entities,description,remediation,note`，每行一条 `Security.Items` 告警，`entities` 格式 `kind:value; kind:value`，使用 `encoding/csv` 处理引号/逗号/换行。
  - `IoCs(model.CaptureReport) string`：文本清单，前两行为 `# IoC list for capture <id>: <name>` 与 `# kind\tvalue\tlevel\tscore\tconfidence\ttechniques`，随后每个 IoC 一行制表符分隔（技术标签逗号连接）。
- 测试：`internal/report/report_test.go` 覆盖 JSON 往返、Markdown/HTML 全部分节与换行/管道/`<script>` 转义、空报告空表、CSV 表头/告警行/引号换行与空报告仅表头、IoC 文本行格式与空报告。

#### 17.13.2 存储聚合与报告 API（`internal/store`、`internal/api`）

- `Store.CaptureReport(ctx, captureID) (*model.CaptureReport, error)`（`internal/store/report.go`）：先 `GetCapture`（缺失返回包装 `ErrNotFound`），再复用既有查询方法组装报告；上限常量：会话 20、端点 20、主机 200、流 100（按字节降序）、DNS/HTTP/TLS/证书/凭据/文件各 100、安全告警 1000（`all/all`，含抑制/研判状态）；案件与抑制规则取全部；`GeneratedAt` 为当前 UTC 时间；任一子查询错误包装上下文返回。
- `internal/api/report.go` 与 `internal/api/api.go` 新增路由（并加入 405 `Allow: GET` 表）：
  - `GET /api/v1/captures/{id}/report`：返回 `model.CaptureReport` JSON（200；非法 ID 400，捕获不存在 404，其他方法 405）。
  - `GET /api/v1/captures/{id}/report/export?format=`：`format` 缺省 `markdown`，允许 `markdown|html|json|csv|ioc|pcap`，大小写不敏感；非法值 400（消息列出全部可选格式）；捕获不存在 404 且在写响应头前校验；所有响应带 `X-Content-Type-Options: nosniff` 与 `Content-Disposition: attachment; filename="<name>"`。文件名与 Content-Type：`capture-<id>-report.md`（`text/markdown; charset=utf-8`）、`capture-<id>-report.html`（`text/html; charset=utf-8`）、`capture-<id>-report.json`（`application/json; charset=utf-8`）、`capture-<id>-findings.csv`（`text/csv; charset=utf-8`）、`capture-<id>-iocs.txt`（`text/plain; charset=utf-8`）、`capture-<id>-report.pcap`（`application/vnd.tcpdump.pcap`）；JSON 格式复用 `report.JSON`，pcap 使用 `pcapgo.NewWriterNanos` 流式导出整次捕获全部数据包，其余复用对应渲染函数。
- 测试：`internal/store/report_test.go` 使用安全研判种子数据并写入研判/案件/抑制后断言报告各段（告警/研判状态/案件/抑制/凭据/文件/流/端点/会话，空应用层）、空捕获切片非 nil 与缺失捕获 `ErrNotFound`；`internal/api/report_test.go` 断言 `GET /report` 字段、全部 6 种导出格式的 Content-Type/文件名/nosniff/正文（Markdown 分节、HTML DOCTYPE、JSON 解析、CSV 表头+告警行、IoC 清单）、pcap 可被读出全部 11 个包、默认 markdown、非法格式 400、缺失捕获 404 与 POST 405 `Allow: GET`。

#### 17.13.3 前端分析报告页与导出入口

- `web/src/api/types.ts` 增加 `CaptureReport` 接口（与后端 JSON 对齐）；`web/src/api/report.ts` 新增 `ReportFormat`、`getCaptureReport(captureId)`、`reportExportURL(captureId, format)`；`web/src/lib/report.ts` 新增 `REPORT_FORMATS`（顺序 markdown/html/json/csv/pcap/ioc，标签 `导出 Markdown/HTML/JSON/CSV/PCAP/IoC` 与说明）与 `reportFormatLabel`。
- 路由与导航：`web/src/App.tsx` 增加 `/captures/:id/report` → `Report`；`web/src/pages/workspace/index.tsx` 侧栏新增“报告 → 分析报告”（`report`），并在活动→终态失效查询时加入 `['report']`。
- `web/src/pages/workspace/Report/index.tsx`：查询 `['report', capture.id]`（不自动轮询，按需生成；解析中显示提示并在解析完成后由工作区失效刷新）；加载/错误（带重试）/陈旧错误提示；顶部 6 个导出按钮（`href` 指向 `reportExportURL`）与刷新按钮；8 个 KPI 卡（数据包/字节数/时长/告警/资产/IoC/明文凭据/提取文件）；内嵌小卡“安全态势”告警表（级别/规则/标题/状态/ATT&CK/证据包/过滤器）、“资产风险与 IoC”（资产/IoC 表含类型/分值/等级/置信度 `%`/告警数/技术）、“流量概览”（协议分布/主机/流）、“应用层摘要”（DNS/HTTP/TLS/证书/凭据/文件数量）、“案件与抑制规则”（案件/抑制表）。
- 测试：`web/src/lib/report.test.ts` 断言格式顺序/标签/说明、回退标签与导出 URL；`npx tsc --noEmit` 与 `pnpm test`、`pnpm build`。

#### 17.13.4 Playwright 验收与阶段限制

- 新增第十个 Playwright 用例：上传 `buildSecurityPcap()` 为 `report.pcap`（20 包、9 条告警），打开工作区进入“分析报告”页，断言标题、告警表含 `ARP 欺骗嫌疑`/`端口扫描嫌疑`、KPI 告警 9；依次通过导出链接下载并校验 `capture-<id>-report.md`（`# 流量分析报告：report.pcap`、告警标题、`明文凭据` 分节）、`-report.html`（`<!DOCTYPE html>`、`report.pcap`、告警标题）、`-report.json`（`capture.name`、`security.summary.total=9`、9 条告警、`files.total=1`、`credentials.total=1`）、`-findings.csv`（表头、`arp_spoof` 行、10 行）、`-iocs.txt`（`# IoC list for capture `、`report.pcap`、`10.0.0.1`、`payload.exe`）、`-report.pcap`（长度 > 24）；既有 9 个验收用例保留。
- 本阶段限制：报告在请求时实时聚合既有事实表（无缓存/预计算），大捕获或活动捕获可能较慢；各段固定 Top-N 上限（会话/端点 20、主机 200、流 100、应用层各 100、告警 1000），案件/抑制全量；pcap 导出为整次捕获未过滤包（过滤导出仍用既有 `/packets/export`）；报告含凭据/文件元数据（不含文件原始字节），凭据文本沿用既有明文展示；无数据库迁移，旧捕获无需重解析即可生成报告；不包含工作区换文件、顶部吞吐缩略时间轴、帮助、中/英文切换、TLS 密钥导入/解密与 HTTP/2 明文还原（后续 6b/6c）。

### 17.14 阶段 6b-1：工作区换文件、顶部吞吐缩略时间轴与帮助页面（第 20 份计划）

本阶段落地路线图第 6 阶段的第二个切片（纯前端平台体验增强）：在工作区顶部提供捕获文件切换（选择已有捕获或直接上传新文件并打开）与吞吐缩略时间轴，新增全局帮助页面并从首页/工作区提供入口。**不新增数据库迁移、后端接口或依赖**；中/英文切换留到 6b-2，TLS 密钥导入/解密与 HTTP/2 明文还原留到 6c。

#### 17.14.1 工作区换文件（`web/src/lib/workspace.ts`、`web/src/pages/workspace/index.tsx`）

- `switchCapturePath(pathname, currentId, nextId)`：当 `pathname` 以 `/captures/<currentId>/` 开头时保留视图子路径（如 `/captures/5/packets` → `/captures/9/packets`、`/captures/5/app/tls` → `/captures/9/app/tls`），否则回到 `/captures/<nextId>/overview`；要求前缀带尾斜杠避免 `/captures/5` 误匹配 `/captures/50/...`。
- `captureSwitchOptions(current, captures)`：当前捕获排第一，按 id 去重合并列表，选项标签 `<name> · #<id>`；测试覆盖去重/顺序/空列表。
- 工作区标题行右侧新增切换区域：查询 `['captures']`（`listCaptures`，最近 100 条）驱动可搜索 `Select`（`aria-label="切换文件"`，当前 `capture.id`，选择后按 `switchCapturePath(location.pathname, captureId, nextId)` 导航，丢弃当前查询参数）；隐藏 `input[type=file]`（`accept=".pcap,.pcapng"`、`aria-label="上传新文件"`）与“上传新文件”按钮，通过既有 `uploadCapture(file, () => {})` 上传，成功后 `message.success`、失效 `['captures']` 并导航到新捕获 `/captures/<newId>/overview`，失败显示 `上传 <file> 失败：<error>`，上传期间按钮 loading。

#### 17.14.2 顶部吞吐缩略时间轴（`web/src/lib/sparkline.ts`、`web/src/components/ThroughputSparkline.tsx`、`web/src/pages/workspace/index.tsx`）

- `sparklineGeometry(items, width=120, height=32, padding=2)`：基于每个时间桶的 `bytes` 归一化到 `[padding, height-padding]`，返回 `{points, area, peakBytes}`；空数组返回空字符串与 0；单桶居中于 `width/2`；非有限/负数按 0 处理；`area` 为折线加底部基线闭合的面点串；测试覆盖空、多桶峰值/零值/基线、单桶居中、非法值与负值钳制。
- `ThroughputSparkline`：`useMemo` 计算几何；空数据渲染 `<span className="throughput-sparkline throughput-sparkline-empty" aria-label="吞吐缩略时间轴">—</span>`；否则渲染 `svg.throughput-sparkline`（`role="img"`、`aria-label="吞吐缩略时间轴"`），含 `polygon` 面积填充与 `polyline` 折线。
- 工作区查询 `['stats','timeline', captureId]`（`getTimeline(captureId)`，活动捕获 1 秒刷新，与总览页共享缓存键），在标题行操作区显示 `.workspace-sparkline` 内缩略图与 `.workspace-sparkline-meta`（“峰值吞吐” + `formatThroughput(peakBytes, bucket_ns/1e9)`；无数据或 `bucket_ns<=0` 显示 `—`）；CSS 增加 `.workspace-title-actions`（右对齐换行）、`.workspace-sparkline`、`.workspace-sparkline-meta` 等样式。

#### 17.14.3 帮助页面与导航入口（`web/src/lib/help.ts`、`web/src/pages/HelpPage`、`web/src/App.tsx`、`web/src/pages/CapturesPage/index.tsx`、`web/src/pages/workspace/index.tsx`）

- `web/src/lib/help.ts`：导出 `HELP_FILTER_EXAMPLES`（7 条显示过滤器示例：`tcp`、`ip.addr==10.0.0.1`、`tcp.port==443`、`http.request`、`dns.qry.name contains example`、`tls.sni == example.com`、`(icmp || icmpv6) && ip.addr==10.0.0.1`）、`HELP_SHORTCUTS`（3 条：`↑ / ↓`、`Enter`、`Esc`）、`HELP_API_ENDPOINTS`（7 条：health、captures list、upload、packets、security、report、report export）；测试断言数量、唯一性与说明非空。
- 新增 `/help` 页面（`HelpPage`）：页头“使用帮助”与“← 返回列表”；Card 分节：快速开始（有序步骤）、显示过滤器（说明 + 示例表）、键盘快捷键、工作区视图（11 行视图/用途表）、安全检测规则（来自 `SECURITY_RULES` 的 12 条规则）、报告导出格式（来自 `REPORT_FORMATS` 的 6 种格式）、API 概览（来自 `HELP_API_ENDPOINTS`，说明错误结构）；规则/API/过滤器表使用 `packet-table` 类。
- 路由与入口：`App.tsx` 增加 `/help` 路由；首页页头增加“使用帮助”链接；工作区侧栏顶部改为 `.workspace-sidebar-links` 同行“← 返回列表”与“帮助”链接（CSS 两端对齐）；`web/src/styles/global.css` 增加 `.workspace-sidebar-links` 样式。

#### 17.14.4 Playwright 验收与阶段限制

- 新增第十一个 Playwright 用例：上传 `buildDemoPcap()`（105 包）为 `demo.pcap` 与 `buildSecurityPcap()`（20 包）为 `report.pcap`（列表中按名称取`.first()` 以适配跨用例共享后端数据库产生的同名捕获；下拉选项同样取`.first()`），打开 `demo.pcap` 进入总览，断言 `.workspace-sparkline svg polyline` 可见且 `.workspace-sparkline-meta` 含“峰值吞吐”；切到数据包页（共 105 个包），通过 `combobox` “切换文件”选择 `report.pcap`，断言标题变为 `report.pcap`、当前仍为数据包页且共 20 个包、URL 捕获 ID 变化；通过工作区隐藏文件输入上传 `buildExtendedPcap()` 为 `switched.pcap`，断言跳转 `/captures/<new>/overview` 且标题为 `switched.pcap`；点击侧栏“帮助”进入 `/help`，断言“使用帮助”“显示过滤器”卡片、安全规则表含 `ARP 欺骗嫌疑`、API 概览含 `/api/v1/captures/{id}/report`；点击“← 返回列表”回到首页并可见“使用帮助”链接；既有 10 个验收用例保留。
- 本阶段限制：工作区切换下拉仅加载 `listCaptures()` 的最近 100 条捕获，更多捕获需回列表或搜索；切换捕获时丢弃当前视图查询参数（过滤/选中包等）；工作区上传不显示百分比进度（仅按钮 loading，成功/失败 message），上传后直接跳转新捕获总览；缩略时间轴为无交互 SVG（无 tooltip/缩放），峰值吞吐按时间桶字节峰值换算，不替代总览页可切换包数/字节的完整时间轴；帮助内容为静态中文，尚未接入 6b-2 的中/英文切换；无后端/迁移改动。

### 17.15 阶段 6b-2a：i18n 基础设施、语言切换与壳层翻译（第 21 份计划）

本阶段落地中/英文切换的第一个切片：引入零依赖轻量 i18n 模块（中/英词典、变量插值、本地存储持久化、`document.documentElement.lang` 与 antd locale 同步）、语言切换控件，并翻译首页（上传区、捕获列表）与工作区壳层（侧栏导航、顶部元信息、换文件/上传、缩略时间轴提示、进度与错误提示）。数据包工作台与流量分析页面翻译留到 6b-2b；应用层/安全/取证/报告/帮助页面与共享标签（规则/等级/状态/类别等）翻译留到 6b-2c。**不改后端、无数据库迁移、不新增依赖**。

#### 17.15.1 i18n 核心与语言切换（`web/src/i18n`、`web/src/components/LanguageSwitch.tsx`、`web/src/App.tsx`）

- `web/src/i18n/messages.ts`：`Lang='zh'|'en'`、`LANG_STORAGE_KEY='acapa.lang'`；`zh` 字典（`as const`）定义首页/上传/列表/导航/工作区壳层共 70 余条 key，`en` 为 `Record<MessageKey,string>` 保证键集编译期对齐；`messages` 导出双语映射；`normalizeLang(value)` 大小写不敏感识别 `en`，其余回退 `zh`；`loadLang(storage?)` 安全读取（storage 为空/抛错回退 `zh`）；`persistLang(lang, storage?)` 写入（抛错静默）；`translate(lang, key, vars?)` 使用 `{name}` 占位符插值，缺失变量保留占位符，未知 key 回退 key。
- `web/src/i18n/index.tsx`：`I18nProvider` 从 `window.localStorage` 初始化语言（SSR/无 window 回退 zh），`setLang` 经 `normalizeLang` 更新，effect 中持久化并设置 `document.documentElement.lang`（`zh-CN`/`en`）；`useI18n()` 返回 `{lang, setLang, t}`，无 Provider 时默认中文。
- `web/src/components/LanguageSwitch.tsx`：`Segmented` 选项 `中文`/`EN`（`size="small"`，外层 `.language-switch`），调用 `setLang`。
- `web/src/App.tsx`：`App` 包 `I18nProvider`；`AppShell` 读取 `lang` 并向 `ConfigProvider` 传 `enUS`/`zhCN`，其余主题/路由/QueryClient 不变。
- 测试：`web/src/i18n/messages.test.ts` 断言中英键集一致且全部非空、翻译与变量插值（含缺失变量与未知 key）、`normalizeLang`/`loadLang`（含抛错/空存储）与 `persistLang`（含抛错/空存储）。

#### 17.15.2 首页与工作区壳层翻译及第 12 个 Playwright 验收

- 首页：`CapturesPage/index.tsx` 使用 `useI18n` 翻译副标题、帮助链接、列表错误/空状态，并在页头加入 `LanguageSwitch`；`UploadArea.tsx` 翻译拖拽提示/说明/脚注/上传失败消息；`CapturesTable.tsx` 翻译列头、状态标签/失败 tooltip、删除禁用提示、删除/打开按钮、Popconfirm 标题/确认文案/按钮与成功/失败 message；默认中文文案与既有行为保持一致。
- 工作区壳层：`workspace/index.tsx` 将 `NAV_SECTIONS` 改为 `titleKey`/`labelKey`（`MessageKey`）并通过 `t` 渲染全部分组与导航项；翻译返回列表/帮助、加载失败/文件不存在、返回列表按钮、峰值吞吐/sparkline title、切换文件 aria-label、上传新文件、上传成功/失败消息、列表加载失败提示、元信息四个标签、排队中/等待解析/解析中（带 `{percent}`/`{count}`）/解析失败/未知错误、解析中提示；在标题行操作区加入 `LanguageSwitch`；所有既有换文件/上传/缩略图/失效逻辑不变。
- 新增第十二个 Playwright 用例：首页默认中文（副标题 `pcap 分析平台`），点击 `.language-switch` 的 `EN` 后断言 `pcap analysis platform`、英文上传提示与 `Help` 链接；上传 `buildExtendedPcap()` 为 `lang.pcap`，断言表头 `Name` 与行 `5` 包并点击 `Open`；进入工作区断言侧栏 `← Back to list`/`Help`、导航 `Packets`/`Security Posture`/`Analysis Report`、元信息 `Packets:`、`Peak throughput`、`Switch file` combobox 与 `Upload new file` 按钮；`reload()` 后仍为英文（localStorage 持久化）；切回 `中文` 断言 `← 返回列表`/`数据包`/`切换文件`/`峰值吞吐`；点击侧栏返回列表回到首页并恢复中文；既有 11 个验收用例保留。
- 本阶段限制：仅首页与工作区壳层完成英文化，其余分析页面（总览/数据包/协议分层/会话/流/图表/拓扑/应用层/安全/取证/分析报告/帮助）及共享标签在后端派生文本暂保持中文，待 6b-2b/6b-2c 补齐；后端错误消息与导出的 Markdown/HTML/CSV/IoC 报告保持既有中文；语言仅保存在当前浏览器 localStorage（不随账户/服务端同步，不写 URL 参数）；不引入复数规则、日期/数字 locale 格式化或富文本插值；antd 组件内置文案随 `ConfigProvider` 切换 `zhCN`/`enUS`。

### 17.16 阶段 6b-2b：数据包工作台与流量分析页面翻译（第 22 份计划）

本阶段落地中/英文切换的第二个切片：扩展词典并本地化工作区的数据包工作台与流量分析页面——总览（KPI/协议构成/时间轴/TOP 会话与端点）、数据包（过滤器/快捷 chips/时间范围/协议树/十六进制/详情占位/导出/分页）、协议分层、会话/端点、流分析（含追踪流抽屉）、图表与拓扑；同时本地化共享辅助（快捷 chips 标签、拓扑节点类别与图表类别、表格总数文案）。**不改后端、无数据库迁移、不新增依赖**；应用层/安全/取证/分析报告/帮助页与共享安全/主机/报告标签留到 6b-2c；默认中文与既有 12 个 Playwright 用例不变。

#### 17.16.1 词典扩展与共享辅助本地化（`web/src/i18n/messages.ts`、`web/src/lib/packetChips.ts`、`web/src/lib/topology.ts`、`web/src/lib/traffic.ts`）

- `messages.ts` 新增 `common.*`、`overview.*`、`packets.*`、`layers.*`、`conversations.*`、`flows.*`、`charts.*`、`topology.*` 中英键（成对、默认中文值与既有文案逐字一致）；`messages.test.ts` 新增工作区流量页/辅助标签翻译测试（`packets.total`、`overview.endpoints.total`、`flows.followTitle`、`charts.footnote`、`topology.kind.internal`、`packets.chip.httpRequest`）。
- `packetChips.ts`：`PacketChip` 由 `label: string` 改为 `labelKey: MessageKey`，19 个 chip 使用 `packets.chip.*` 键（`FilterBar` 以 `t(chip.labelKey)` 渲染）；`packetChips.test.ts` 断言首项 `labelKey='packets.chip.all'`、中文标签集合不变、英文标签含 `All`/`HTTP Request`/`Retransmission`/`Plaintext ports`、键唯一。
- `topology.ts`：导出 `TOPOLOGY_KIND_LABEL_KEYS`（四类 `topology.kind.*`）与 `topologyKindLabel(kind, lang='zh')`；`buildTopologyOption(topology, lang='zh')` 的 ECharts categories 使用本地化名称；`topology.test.ts` 断言中英标签与 categories（默认中文、`en` 为 `Internal/External/Multicast/Loopback`）。
- `traffic.ts`：`formatTableTotal(shown, total, lang='zh')` 增加语言参数，英文截断为 `Showing first X of Y`、总数为 `Y total`，中文保持原样；`traffic.test.ts` 断言英文分支（默认语言调用方行为不变，Security/Hosts 页留待 6b-2c 传参）。

#### 17.16.2 分析页面翻译（`Overview`、`Packets`、`Layers`、`Conversations`、`Flows`、`Charts`、`Topology`）

- 总览：`Overview/index.tsx`（查询错误/等待解析）、`KpiCards.tsx`（6 个 KPI 标签）、`ProtocolDonut.tsx`（标题/空态/按字节与按包数）、`TrafficTimeline.tsx`（标题/空态/模式切换/系列名）、`TopConversations.tsx` 与 `TopEndpoints.tsx`（标题、空态、表头、`Top Endpoints (N addresses)` 总数后缀、收发标题）均改用 `useI18n().t`。
- 数据包：`Packets/index.tsx`（9 列列头、时间模式、键盘提示、导出菜单/按钮、分页总数 `{total} packets`、错误/详情占位/详情错误）、`FilterBar.tsx`（过滤表达式占位符、协议/地址/端口/关键字占位、端口校验错误、应用/重置、chip 用 `labelKey`）、`TimeRangeBrush.tsx`（标题/提示/最早最晚/清除/空态/tooltip/桶标题）、`ProtocolTree.tsx`（协议树/全部展开/全部折叠）、`HexView.tsx`（十六进制/`N bytes`/无原始字节）。
- 协议分层：`Layers/index.tsx` 标题、节点数、6 列列头、错误与空态。
- 会话/端点：`Conversations/index.tsx` 8 个页签（数组改为 `labelKey` 经 `t` 渲染）、卡片标题、3 张表列头、空态/错误、`formatTableTotal(..., lang)` 与服务端口分页总数。
- 流分析：`Flows/index.tsx` 卡片标题/副标题、KPI 6 标签、Tabs 全部、12 列列头、`Follow stream` 按钮与抽屉标题/页签/`(no payload)`/截断提示/无文本载荷/空态/错误/分页总数；`StreamPane` 使用 `t('flows.noPayload')`。
- 图表：`Charts/index.tsx` 5 个卡片标题/空态、加载错误、指标切换/对数坐标、系列名与 TCP 事件图例（重传/重复 ACK/零窗口/缺口）、脚注（`charts.footnote` 含 packets/maxBytes 插值）；`useMemo` 依赖包含 `t` 以随语言切换更新图表。
- 拓扑：`Topology/index.tsx` 卡片标题、节点数 Segmented（`{count} nodes`）、图例（`TOPOLOGY_KIND_LABEL_KEYS` + `t`）、说明文案、显示统计与按流量截断提示；`buildTopologyOption(..., lang)` 随语言切换类别标签。

#### 17.16.3 第 13 个 Playwright 验收与阶段限制

- 新增第十三个 Playwright 用例：切换 `EN` 后上传 `buildDemoPcap()`（105 包）为 `lang-demo.pcap` 并打开；断言总览卡片 `Protocol Composition`/`Traffic Timeline`/`Top Conversations`/`Top Endpoints` 与 KPI `IP endpoints`；进入 `Packets` 断言英文过滤器占位符、`HTTP Request` chip、`Source` 列头与 `105 packets`；`Protocol Layers` 断言卡片标题与 `Protocol Layer` 列头；`Conversations / Endpoints` 断言 `IPv4 Conversations`/`Service Ports` 页签；`Flow Analysis` 断言 `TCP/UDP Flows`、`Follow stream` 按钮与 `Established` KPI；`Charts` 断言 `Protocol Throughput`/`Packet Length Distribution`/`Log scale`；`Topology` 断言 `Topology Graph`/`Internal`/`20 nodes`；既有 12 个验收用例保持通过。
- 本阶段限制：仅上述工作区分析与流量页面完成英文化；应用层（DNS/HTTP/TLS/凭据/文件）、安全态势、主机清单、分析报告、帮助页与共享安全/主机/报告标签仍为中文，待 6b-2c；后端返回的错误文本与导出报告保持既有中文；ECharts 图表内坐标轴/图例仅系列名、类别与标题随语言切换，时间轴与协议名不翻译；语言/持久化机制与 6b-2a 相同（localStorage `acapa.lang`，无服务端/URL 同步）；无后端/迁移改动。

### 17.17 阶段 6b-2c-1：共享标签辅助与主机清单/分析报告/帮助页面翻译（第 23 份计划）

本阶段落地中/英文切换的第三个切片：本地化安全/报告/主机/帮助共享辅助（等级、分类、杀伤链、研判状态、规则、实体类型、审计动作、导出格式、DHCP 类型、帮助示例/快捷键/API 列表）并翻译主机清单、分析报告与帮助页面。**不改后端、无数据库迁移、不新增依赖**；应用层五页留到 6b-2c-2，安全态势页与全站语言验收留到 6b-2c-3；默认中文与既有 13 个 Playwright 用例不变。

#### 17.17.1 共享辅助本地化（`web/src/i18n/messages.ts`、`lib/security.ts`、`lib/report.ts`、`lib/hosts.ts`、`lib/help.ts`）

- `messages.ts` 新增 `security.severity.*`/`security.category.*`/`security.killchain.*`/`security.triage.*`/`security.rule.*`/`security.entity.*`/`security.audit.*`/`security.allSeverities`/`security.allCategories`、`report.format.<fmt>.label/description`（6 种格式）、`hosts.dhcp.*`（8 类）、`hosts.*`、`report.*`、`help.*` 及 `help.filter.*`/`help.shortcut.*`/`help.api.*` 中英键；默认中文值与原硬编码逐字一致。
- `lib/security.ts`：将标签映射改为 `MessageKey` 映射 + `translate`；保留原导出数组 `SECURITY_SEVERITIES`/`SECURITY_CATEGORIES`/`TRIAGE_STATUS_OPTIONS`/`SECURITY_RULES`（仍为中文 `{value,label}`，兼容既有安全页与测试）；新增 `securitySeverityOptions(lang='zh')`/`securityCategoryOptions(lang)`/`triageStatusOptions(lang)`/`securityRuleOptions(lang)`；`severityLabel`/`categoryLabel`/`killChainLabel`/`killChainCounts`/`entityKindLabel`/`triageStatusLabel`/`auditActionLabel`/`ruleLabel` 增加可选 `lang='zh'` 参数（未知值/原型键回退原值，颜色函数不变）。
- `lib/report.ts`：内部 `REPORT_FORMAT_DEFS` 持 key；新增 `reportFormats(lang='zh')`，保留 `REPORT_FORMATS = reportFormats('zh')`；`reportFormatLabel(format, lang='zh')` 支持语言。
- `lib/hosts.ts`：`dhcpKindLabel(kind, lang='zh')` 使用 `hosts.dhcp.*` 键并保留原型安全回退。
- `lib/help.ts`：内部 defs 持 key，新增 `helpFilterExamples(lang='zh')`/`helpShortcuts(lang)`/`helpApiEndpoints(lang)`，保留原导出常量（中文）以兼容现有帮助页；内容与顺序不变。
- 测试：`messages.test.ts` 增加安全规则/报告格式/主机 DHCP/帮助/过滤器 key 断言；`security.test.ts`/`securityWorkflow.test.ts`/`securityCase.test.ts`/`report.test.ts`/`hosts.test.ts`/`help.test.ts` 增加英文断言并保留中文默认断言（Vitest 24 文件 95 测试）。

#### 17.17.2 主机清单、分析报告与帮助页面翻译及第 14 个 Playwright 验收

- 主机清单 `Hosts/index.tsx`：接入 `useI18n`（`t` 与 `lang`）；卡片标题/副标题、5 个 KPI、3 个页签、主机/ARP/DHCP 三表全部列头与空态/错误、搜索占位符与筛选总数、DHCP 类型 `dhcpKindLabel(event.kind, lang)`、分页 `formatTableTotal(total, total, lang)`、`EmptyState` 错误消息本地化。
- 分析报告 `Report/index.tsx`：接入 `useI18n`（`t` 与 `lang`）；全部卡片/小节标题、8 个 KPI、告警/资产/IoC/协议/主机/流/案件/抑制/摘要表列头与空态/错误/重试/刷新/解析中提示、分页 `common.total`、导出按钮改用 `reportFormats(lang)`、安全标签函数均传 `lang`（`severityLabel`/`ruleLabel`/`triageStatusLabel`/`entityKindLabel`）、`item.value || t('report.allEntities')`；枚举值 `IoC`、`IP`、`ID`、`A`/`B` 保持原样。
- 帮助页 `HelpPage/index.tsx`：接入 `useI18n`（`t` 与 `lang`）与 `LanguageSwitch`；页头标题/返回链接/语言切换、快速开始 4 步、显示过滤器提示、快捷键、工作区视图 11 行（`help.viewName.*`/`help.viewDesc.*`）、安全检测规则（`securityRuleOptions(lang)`）、报告导出格式（`reportFormats(lang)`）、API 概览与 `helpApiEndpoints(lang)`、各表列头全部本地化；API 提示改为统一段落文本（保留 `help.apiHint` 中 `/api/v1` 与错误结构说明）。
- 新增第十四个 Playwright 用例：切换 `EN` 后上传 `buildSecurityPcap()`（20 包）为 `l10n-pages.pcap` 并打开；进入 `Host Inventory` 断言卡片 `Host Inventory & Forensics`、KPI `Total hosts`、`ARP Bindings` 页签与 `Hostname` 列头，切到 `DHCP Events` 断言空态 `No DHCP event data`；进入 `Analysis Report` 断言卡片标题、`Export Markdown` 链接与 `Confidence` 文本；点击侧栏 `Help` 进入 `/help` 断言标题 `Help`、`Quick Start`/`Display Filters`、安全规则含 `Port Scan Suspicion`、导出格式含 `Export Markdown`、API 概览含 `/api/v1/captures/{id}/report`；在帮助页用语言切换切回 `中文` 断言标题 `使用帮助`，点击返回列表回首页；既有 13 个验收用例保留。
- 本阶段限制：应用层五页（DNS/HTTP/TLS/凭据/文件）与安全态势页仍保持中文（6b-2c-2/6b-2c-3）；后端返回的错误文本、捕获/告警标题/描述与导出报告保持后端语言；安全页筛选选项/规则下拉仍使用原中文常量（待 6b-2c-3 切换本地化 options）；英文复数边界、日期/数字 locale 格式化与协议/服务/状态枚举值不翻译；无后端/迁移改动。

### 17.18 阶段 6b-2c-2：应用层页面翻译（第 24 份计划）

本阶段落地中/英文切换的第四个切片：扩展应用层词典并本地化 DNS 分析、HTTP 事务、TLS / 证书、明文凭据与提取的文件五个页面，新增凭据来源标签本地化辅助与第 15 个 Playwright 验收。**不改后端、无数据库迁移、不新增依赖**；安全态势页与全站语言验收留到 6b-2c-3；默认中文与既有 14 个 Playwright 用例不变。

#### 17.18.1 词典扩展与凭据来源标签辅助（`web/src/i18n/messages.ts`、`lib/app.ts`）

- `messages.ts` 新增 `app.status.matched/unanswered/incomplete/orphan`、`app.download`、`app.col.seq/client/server/result` 共享键，以及 `app.dns.*`（标题/副标题/错误/空态/KPI/列头）、`app.http.*`（同）、`app.tls.*`（TLS 与证书双卡片标题/副标题/错误/空态/KPI/列头/自签/证书总数 `{total} 张`）、`app.credentials.*`（标题/副标题/错误/空态/KPI/列头/6 类来源标签）、`app.files.*`（标题/副标题/错误/空态/KPI/列头）中英键；默认中文值与既有文案逐字一致。
- `lib/app.ts`：新增 `credentialSourceLabel(source, lang='zh')`，以 `MessageKey` 映射 6 类凭据来源（HTTP Basic/Bearer/Cookie/Set-Cookie、HTTP 表单、FTP），空值返回 `—`，未知值与原型键通过 `Object.hasOwn` 回退原值；既有 `quoteFilterValue`/`dnsTransactionFilter`/`httpTransactionFilter`/`tlsSessionFilter`/`credentialFilter` 不变。
- 测试：`messages.test.ts` 增加应用层标题、凭据来源、证书总数中英插值断言；`app.test.ts` 增加中英来源标签、空值、未知值与原型键回退断言（Vitest 24 文件 96 测试）。

#### 17.18.2 应用层五页翻译（`AppDNS`、`AppHTTP`、`AppTLS`、`AppCredentials`、`AppFiles`）

- DNS 分析 `AppDNS/index.tsx`：接入 `useI18n`（`t`）；卡片标题/副标题、错误/空态、8 个 KPI（NXDOMAIN/SERVFAIL 技术值保持原样）、9 列列头、状态标签（匹配/未响应/孤立响应）与分页 `common.total` 本地化；查询键、行点击 `dnsTransactionFilter` 与分页逻辑不变。
- HTTP 事务 `AppHTTP/index.tsx`：卡片标题/副标题、错误/空态、8 个 KPI（4xx/5xx 保持原样）、11 列列头、状态标签（匹配/未完成/孤立响应）与分页 `common.total` 本地化；查询键与行点击 `httpTransactionFilter` 不变。
- TLS / 证书 `AppTLS/index.tsx`：TLS 与证书两张卡片标题/副标题、错误/空态、9 个 KPI（ClientHello/ServerHello 保持原样）、会话 10 列与证书 11 列列头、状态标签、`自签` 标签、`下载` 链接与分页（会话 `common.total`、证书 `app.tls.certTotal`）本地化；证书下载 URL、查询键与行点击 `tlsSessionFilter` 不变。
- 明文凭据 `AppCredentials/index.tsx`：卡片标题/副标题、错误/空态、3 个 KPI、8 列列头、来源标签改用 `credentialSourceLabel(tx.source, lang)` 与颜色映射、分页 `common.total` 本地化；Set-Cookie 方向解析、查询键与行点击 `credentialFilter` 不变。
- 提取的文件 `AppFiles/index.tsx`：卡片标题/副标题、错误/空态、2 个 KPI、8 列列头、`下载` 链接与分页 `common.total` 本地化；文件下载 URL 与查询键不变。

#### 17.18.3 第 15 个 Playwright 验收与阶段限制

- 新增第十五个 Playwright 用例：切换 `EN` 后依次上传 `l10n-app-demo.pcap`（`buildDemoPcap()` 105 包）、`l10n-app-tls.pcap`（`buildTLSPcap()` 2 包）与 `l10n-app-creds.pcap`（`buildCredsPcap()` 4 包），每次返回列表后通过 `.upload-box input[type="file"]` 上传并以包数单元格确认解析完成；DNS 页断言卡片标题/副标题、`Queries`/`Average latency`、`Domain`/`Answers`/`Result` 列、`35 total`、`example.com`/`Unanswered` 与行点击进入数据包过滤；HTTP 页断言标题/KPI `Requests`/`Average duration`、`Method`/`Response Body` 列、`35 total`、`GET`/`Incomplete`；TLS 页断言 `TLS Analysis`/`Certificates` 卡片、`Matched handshakes`/`Total certificates`/`Self-signed certificates`、`Cipher Suite` 列、`Matched`、`Self-signed`、`Download` 链接与 `1 certificates`；凭据页断言 `Plaintext Credentials`、KPI、`Source`/`Username` 列、`HTTP Form`/`HTTP Bearer`/`FTP` 与 `6 total`；文件页断言 `Extracted Files`、KPI `Total files`/`Total size`、`Filename`/`Content Type`/`Magic Bytes` 列、`secret.txt`/`text/plain`、`Download` 链接与 `1 total`；既有 14 个验收用例保留。
- 本阶段限制：安全态势页与共享安全标签的完整本地化仍待 6b-2c-3；后端返回的错误文本、捕获/告警标题/描述与导出报告保持后端语言；协议名、状态码、HTTP 方法、域名、IP、SHA-256、TLS 版本/密码套件与 JA3/JA4 等技术值不翻译；英文复数边界（如 `1 certificates`）与日期/数字 locale 格式化不处理；语言/持久化机制不变（localStorage `acapa.lang`）；无后端/迁移改动。

### 17.19 阶段 6b-2c-3：安全态势页翻译与全站语言验收（第 25 份计划）

本阶段落地中/英文切换的最后一个页面切片：扩展安全页词典并本地化安全态势页（告警队列、资产风险榜、IoC 指标、案件、抑制规则、审计日志、研判抽屉与操作消息），将安全页筛选/研判状态/抑制规则下拉切换到既有本地化 options，并把分页总数与攻击链统计传入语言参数；新增第 16 个 Playwright 用例完成安全页英文验证、页内中英切换与全站工作区视图英文走查。**不改后端、无数据库迁移、不新增依赖**；默认中文与既有 15 个 Playwright 用例不变。

#### 17.19.1 安全页词典键与测试（`web/src/i18n/messages.ts`、`messages.test.ts`）

- `messages.ts` 新增 `security.title`/`security.subtitle`/`security.loadError`/`security.error.suppressions|cases|audit`、`security.kpi.*`（7）、`security.tab.*`（6）、`security.empty.*`（6）、`security.col.*`（30）、`security.allEntities`、`security.action.delete|triage`、`security.suppression.*`（占位符/按钮/删除确认/成功失败消息）、`security.case.*`（占位符/按钮/删除确认/校验与成功失败消息/`caseAlertLabel` 插值）、`security.triage.*`（抽屉标题/标题含告警/状态/备注/`ruleInfo` 插值/保存与结果消息）中英键；默认中文值与既有文案逐字一致。
- 测试：`messages.test.ts` 增加安全页标题、页签、研判抽屉标题插值与案件告警标签插值断言（Vitest 24 文件 96 测试）。

#### 17.19.2 安全态势页翻译与本地化选项切换（`Security/index.tsx`）

- 接入 `useI18n`（`t` 与 `lang`）；卡片标题/副标题、加载/子查询错误、7 个 KPI、6 个页签、告警/资产/IoC/抑制/案件/审计表列头与空态、告警与案件/抑制删除确认、研判抽屉（标题/状态/备注/规则与证据信息/按钮）与全部成功/失败消息本地化。
- 筛选下拉使用 `t('security.allSeverities')` + `securitySeverityOptions(lang)`、`t('security.allCategories')` + `securityCategoryOptions(lang)`；抑制规则下拉使用 `securityRuleOptions(lang)`；研判状态下拉使用 `triageStatusOptions(lang)`；`severityLabel`/`categoryLabel`/`killChainLabel`/`triageStatusLabel`/`entityKindLabel`/`ruleLabel`/`auditActionLabel` 传入 `lang`；`killChainCounts(summary, lang)`；资产/IoC/抑制/案件/审计分页改用 `formatTableTotal(..., lang)`，告警分页改用 `common.total`；告警选择标签缓存原始元数据（`severity`/`title`/`rule_id`）并在渲染时用 `security.caseAlertLabel` 与当前 `lang` 派生（过滤/翻页后切换语言不残留旧语言标签）；实体/信号分隔符中文为 `、`、英文为 `, `；告警标题/描述等后端数据与 ATT&CK/规则 ID/实体值不翻译。

#### 17.19.3 第 16 个 Playwright 全站语言验收与阶段限制

- 新增第十六个 Playwright 用例：切换 `EN` 后上传 `buildSecurityPcap()`（20 包）为 `l10n-site.pcap` 并以 `td.nth(2)` 确认解析完成；进入 `Security Posture` 断言卡片 `Security Analysis & Posture`/副标题、KPI `Total alerts`/`Asset risk`/`Threat indicators`/`Suppressed`、攻击链 `Reconnaissance`/`Credential Access`、6 个页签、告警列头与行内 `Critical`/`Pending`/`High`/`Reconnaissance`、筛选下拉 `All severities`/`All categories` 与选项、研判抽屉 `Triage Alert:`/`Triage Status`/`Rule ARP Spoofing Suspicion`/`Evidence packet #`/`Pending`/`Confirmed`；在安全页用 `.language-switch` 切到 `中文` 断言标题/页签/KPI 即时恢复中文，再切回 `EN`；验证资产表 `Asset`/`Risk Score`/`Matched Signals` 与 `10.0.0.1`/`MAC`、IoC 表 `Indicator`/`Score` 与 `payload.exe`/`File`、案件表单 `Case title`/`Case note (optional)`/`Select linked alerts`/`Create Case` 与空态、抑制表单占位符/`Add Suppression`/规则下拉 `Port Scan Suspicion` 与空态、审计空态 `No audit events`；随后以侧栏英文链接依次走查 Overview（`Protocol Composition`）、Packets（英文过滤器占位符与 `Protocol` 列）、Layers、Conversations / Endpoints、Flows（`TCP/UDP Flows`）、Charts（`Protocol Throughput`）、Topology（`Topology Graph`）、DNS（`DNS Analysis`）、HTTP（`HTTP Transactions`）、TLS（`TLS Analysis`）、Credentials（`Plaintext Credentials`）、Files（`Extracted Files`）、Hosts（`Host Inventory & Forensics`）、Report（`Analysis Report`）与 Help 页标题 `Help`；既有 15 个验收用例保留。
- 本阶段限制：全站页面与共享辅助中英切换已完成；后端返回的错误文本、捕获/告警标题/描述与导出报告保持后端语言；ATT&CK 技术名、规则 ID、实体值、协议/服务/状态枚举值等技术字段不翻译；英文复数边界与日期/数字 locale 格式化不处理；语言/持久化机制不变（localStorage `acapa.lang`）；无后端/迁移改动。

### 17.20 阶段 6c-1：TLS 密钥导入与解密（第 26 份计划）

本阶段落地 TLS 解密切片的第一个子阶段：导入 SSLKEYLOGFILE 文本并按捕获持久化密钥；按 TCP 流重组并用密钥解密 TLS 1.2/1.3 AES-GCM 应用数据；提供密钥管理/解密报告 API 与 TLS 页解密面板。**不新增 Go/前端依赖，仅用 Go 标准库 crypto**；HTTP/2 帧与 HPACK 明文还原留到 6c-2；支持 AES-GCM（009c/009d/c02b/c02c/c02f/c030/1301/1302），ChaCha20-Poly1305/CBC 与 pcapng 内嵌 DSB 密钥块报告不支持原因；新增迁移 009；既有 16 个 Playwright 用例与既有中文文案不变。

#### 17.20.1 解密引擎（`internal/tlsdec`、`internal/testpackets/tls_decrypt.go`）

- `ParseKeylog(text, source)` 解析 SSLKEYLOGFILE（`LABEL <64 hex client_random> <32–128 hex secret>`，已知 8 种标签，忽略空行/`#` 注释，非法行计入 Skipped，重复 `(label, client_random)` 后者覆盖，输出按 label/random 排序）；`MaxKeylogBytes = 1 MiB`。
- `DecryptConnection(clientStream, serverStream, keys)` 解析单方向重组流中的 TLS 记录与 ClientHello/ServerHello（random/SNI/ALPN/selected cipher/supported_versions），支持 TLS 1.2（`CLIENT_RANDOM` master secret + PRF SHA256/384 key expansion（AES-256 套件使用 SHA-384）+ AES-GCM 显式 nonce/顺序号 AAD）与 TLS 1.3（4 个 handshake/application traffic secret + HKDF-Expand-Label key/iv（AES-256 套件使用 SHA-384）+ inner plaintext 去零填充），返回明文、状态（`decrypted`/`no_key`/`unsupported_cipher`/`decrypt_failed`/`no_app_data`/`incomplete`）、原因、记录数、字节数、客户端/服务端预览与协议识别（HTTP/2 前言、HTTP/1.1、unknown）；可自动识别客户端/服务端流顺序颠倒。
- `LooksLikeTLS`/`HasClientHello` 供 Store 过滤非 TLS 连接。
- `testpackets.TLS12AES128GCMFixture()`/`TLS13AES128GCMFixture()`/`TLS12AES256GCMFixture()`（0xc030）/`TLS13AES256GCMFixture()`（0x1302）生成确定性握手、加密记录与 keylog 供单元/集成/e2e 夹具使用；测试 `TestParseKeylog`（含 BOM 处理 `TestParseKeylogStripsBOM`）、`TestDecryptTLS12AES128GCM`、`TestDecryptTLS13AES128GCM`、`TestDecryptTLS12AES256GCM`、`TestDecryptTLS13AES256GCM`、`TestDecryptFailures`（含 TLS 1.3 篡改）、`TestDecryptTLS13MissingTrafficSecrets`、`TestDecryptTLS13UnsupportedCipher`。

#### 17.20.2 存储与解密报告（迁移 009、`internal/model/tls_decrypt.go`、`internal/store/tlskeys.go`）

- 迁移 `009_tls_decrypt.sql` 新增 `capture_tls_keys(capture_id, label, client_random, secret, source)` 主键 `(capture_id, label, client_random)` WITHOUT ROWID，级联删除；`StartCapture` 不清空（重新解析保留已导入密钥）；`store_test.go` 表清单与迁移计数同步（9）。
- Store 方法：`ImportTLSKeys`（事务内 upsert，更新 secret/source）、`TLSKeySummary`（总数、按标签计数、非空 source 去重排序，初始为 `{}`/`[]`）、`ClearTLSKeys`、`TLSDecryptReport`（读取 capture link type、全部密钥与非 malformed 且有 TCP 载荷的原始帧，按规范化端点/方向用 `flow.SegmentOf`/`ReassembleTCP` 重组（单方向输入预算 2 MiB+64 KiB、跨流全局保留预算 64 MiB），过滤非 TLS 流，调用 `tlsdec.DecryptConnection`，生成 `TLSSessionDecrypt` 并按首包 seq 排序、分页；摘要统计 total/decrypted/no_key/unsupported_cipher/failed/no_app_data/incomplete/plaintext_bytes/http2）。缺失捕获返回 `ErrNotFound`。
- 测试：`TestTLSKeyImportAndSummary`（导入/upsert/清空/缺失捕获）、`TestTLSKeysSurviveReparseAndCascade`（StartCapture 保留、删除捕获级联清理）、`TestTLSDecryptReport`（无密钥 no_key、导入后 TLS 1.2/1.3 均解密、摘要与明文字节、HTTP/2 计数、排除明文 TCP 流、分页/offset/缺失捕获）。

#### 17.20.3 API 与前端（`internal/api/tls_decrypt.go`、`web/src/api/*`、`web/src/pages/workspace/AppTLS`）

- API：`GET/POST/DELETE /api/v1/captures/{id}/app/tls/keys`、`GET .../app/tls/decrypt?limit=&offset=`；POST JSON `{name?, content}`（body 上限 2 MiB、content 上限 1 MiB，默认 name `keylog`，空/无有效行/name>200 字节 400），成功 200 返回 `TLSKeyImportResult{name, lines, accepted, skipped, summary}`；DELETE 204；GET 返回摘要/报告；错误沿用统一 JSON，缺失捕获 404，错误方法 405 且 `Allow` 为 `GET, POST, DELETE`/`GET`；解密报告 limit 默认 200（1–1000）、offset 默认 0。
- 前端词典新增 `app.tls.decrypt.*` 中英键（标题/副标题、密钥摘要/导入/清除/Modal/占位符/提示/成功失败消息、空态/加载错误、6 个 KPI、列头、6 种状态标签、未知协议），`messages.test.ts` 增加断言；`api/types.ts` 新增 `TLSKeySummary`/`TLSKeyImportResult`/`TLSSessionDecrypt`/`TLSDecryptSummary`/`TLSDecryptReport`；`api/app.ts` 新增 `getTLSKeys`/`importTLSKeys`/`clearTLSKeys`/`getTLSDecryptReport`。
- `AppTLS/index.tsx` 新增“TLS 解密”卡片（位于证书卡片之后）：展示密钥摘要（`尚未导入 TLS 密钥`/`已导入 N 条密钥`）、`导入密钥` 按钮与条件 `清除密钥` Popconfirm；导入 Modal 支持文件选择（`File.text()` 读入 textarea）与粘贴、空内容/成功/失败消息；解密摘要 KPI（已解密/无密钥/不支持套件/解密失败/明文字节/HTTP/2）与解密会话表（客户端/服务器/SNI/版本/密码套件/ALPN/协议/状态/明文字节/明文预览，预览合并客户端与服务器），分页用 `common.total`；`keysQuery` 与 `decryptQuery`（活动捕获 1s 轮询、`keepPreviousData`）随 `['app']` 失效刷新；既有 TLS 分析/证书卡片与第 2 个 e2e 不变。
- 新增第 17 个 Playwright 用例：上传 `buildTLSDecryptPcap()`（2 包确定性 TLS 1.2 AES-128-GCM，客户端 `GET /secret`、服务端 `HTTP/1.1 200 ... hello from tls`）为 `tlsdec.pcap` 并打开；进入 `TLS / 证书`，断言 `TLS 解密` 卡片、`尚未导入 TLS 密钥` 与行 `无密钥`；点击 `导入密钥`，在 Modal 通过 `选择密钥日志文件` 上传 `TLS_DECRYPT_KEYLOG`，点击 `导入` 断言成功消息 `已导入 1 条有效密钥`、摘要 `已导入 1 条密钥`、KPI `已解密会话`/`明文字节`、行含 `已解密`/`HTTP/1.1`/`GET /secret`/`hello from tls`；点击 `清除密钥` 并确认，断言恢复 `尚未导入 TLS 密钥` 与 `无密钥`；既有 16 个验收用例保留。
- 本阶段限制：仅 AES-GCM 套件；ChaCha20-Poly1305/CBC 返回 `unsupported_cipher` 原因；不支持 pcapng DSB 内嵌密钥；明文仅预览/统计，不提取凭据/文件，不解析 HTTP/1.1/HTTP/2 事务（HTTP/2 HPACK 明文还原留待 6c-2）；明文预览截断 256 字节/方向且后端原因为英文；查询时全量重组捕获（无缓存，单方向 2 MiB+64 KiB、全局保留预算 64 MiB）；前端密钥文件选择前置 1 MiB 校验；无鉴权。

### 17.21 阶段 6c-2：HTTP/2 明文还原（第 27 份计划）

本阶段落地 TLS 解密切片的第二个子阶段：解析明文 h2c 与已解密 TLS h2 流量中的 HTTP/2 帧并用 HPACK 还原请求/响应事务，提供 HTTP/2 事务报告 API 与 HTTP 事务页面展示。**无数据库迁移**；将既有间接依赖 `golang.org/x/net v0.55.0` 提升为直接 require（仅用其 `http2/hpack` 解码器），不新增模块版本、`go.sum`/前端依赖不变；复用 6c-1 的 TCP 流重组与 TLS 密钥/解密引擎；既有 17 个 Playwright 用例与既有中文文案不变。

#### 17.21.1 解析引擎（`internal/http2`、`internal/testpackets/http2.go`）

- `StartsWithPreface(stream)` 判断客户端流是否以 HTTP/2 连接前言 `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` 开头；`ParseConnection(clientStream, serverStream)` 分别按方向解析帧（9 字节头：24 位长度、类型、标志、31 位流 ID），支持 DATA/HEADERS/CONTINUATION（拼接 END_HEADERS 未置位的头块），剥离 HEADERS 的 PADDED 与 PRIORITY 字段、DATA 的 PADDED 字段，忽略 SETTINGS/PING/WINDOW_UPDATE/RST/GOAWAY/PRIORITY/PUSH_PROMISE 及其他未知帧；每方向维护独立 `hpack.Decoder`（4096 动态表）以支持跨流索引引用。
- 事务字段：`StreamID`、`:method`/`:scheme`/`:authority`/`:path`、`:status`、响应 `content-type`、请求 `user-agent`、请求/响应体累计字节数（完整 DATA 载荷）、256 字节截断并净化非可打印字节的请求/响应预览、`Responded`（仅请求与响应均出现时为 true；仅响应/推送流 `Method` 为空且计为未完成，不计入 matched）；按流 ID 升序返回；无有效请求/响应/请求体的流丢弃；HEADERS 流 ID 0 视为无效跳过。资源上限：单头块（HEADERS+CONTINUATION 累计）64 KiB、单头块 512 字段、每连接 4096 流，超限头块/字段丢弃、超限新流忽略（已有流照常更新）；单次报告最多保留 65536 条事务（`maxHTTP2Transactions`）。`testpackets.H2ClientPreface`/`H2Frame`/`H2SettingsFrame`/`H2HeaderBlock`/`H2HeadersFrame`/`H2ContinuationHeadersFrame`/`H2DataFrame`/`H2PlainConnection` 构造确定性 HTTP/2 帧；`testpackets.TLS12AES128GCMFixtureWithPayloads(clientApp, serverApp, alpn)` 支持任意应用载荷（既有 `TLS12AES128GCMFixture()` 委托到它）。
- 测试：`TestParseConnectionRequestResponse`、`TestParseConnectionContinuationAndPaddedFrames`、`TestParseConnectionDynamicTableAcrossStreams`、`TestParseConnectionPreviewSanitizedAndTruncated`、`TestParseConnectionRequestOnlyAndInvalidPreface`、`TestParseConnectionResourceCaps`、`TestParseConnectionResponseOnly`、`TestParseConnectionMultiDataFrames`。

#### 17.21.2 存储与报告（`internal/store/tcpflows.go`、`internal/model/http2.go`、`internal/store/http2.go`）

- 从 `TLSDecryptReport` 抽出 `Store.collectTCPFlows`：读取 capture link type 与非 malformed 且有 TCP 载荷的原始帧，按规范化端点/方向用 `flow.SegmentOf`/`ReassembleTCP` 重组（单方向输入预算 2 MiB+64 KiB、跨流全局保留预算 `maxReportRetainedBytes = 64 MiB`），按首包 seq/端点排序；`TLSDecryptReport` 复用该结果且行为不变。
- `HTTP2Report(ctx, captureID, limit, offset)`：读取密钥与共享 TCP 流；对明文 h2c 按连接前言识别客户端方向；对 TLS 流用 `tlsdec` 识别客户端、解密，仅当 `Status == "decrypted"` 且 `Protocol == "http/2"` 时取解密明文；再调用 `http2.ParseConnection` 生成 `HTTP2Transaction`（额外含客户端/服务端地址端口与 `Encrypted`），按首包 seq、客户端端点、流 ID 排序；摘要统计 total/matched（Responded）/incomplete/encrypted/plaintext/status_4xx/status_5xx；分页；缺失捕获返回 `ErrNotFound`；未导入密钥的 TLS 流不产生事务。
- 测试：`TestHTTP2Report`（h2c 与 TLS h2、已解密但 HTTP/1.1 的 TLS 流排除、仅请求未响应、反向规范化方向、摘要含 4xx/5xx、分页/offset、缺失捕获）、`TestHTTP2ReportWithoutKeys`（未导入密钥时仅明文 h2c 可见、加密项排除）、`TestHTTP2ReportTransactionCap`（事务上限设为 1 验证保留数量与摘要），既有 `TestTLS*` 回归。

#### 17.21.3 API 与前端（`internal/api/http2.go`、`web/src/api/*`、`web/src/pages/workspace/AppHTTP`）

- API：`GET /api/v1/captures/{id}/app/http2?limit=&offset=`（limit 默认 200，1–1000；offset 默认 0），返回 `HTTP2Report{total, items, summary}`；错误沿用统一 JSON，缺失捕获 404，非 GET 405 且 `Allow: GET`。测试 `TestAppHTTP2API`（校验 400/404/405、`Allow: GET` 与错误信封）。
- 前端词典新增 `app.http2.*` 中英键（标题 `HTTP/2 事务`/`HTTP/2 Transactions`、副标题、加载错误、空态、5 个本地化 KPI 标签及列头；4xx/5xx 为固定标签），`messages.test.ts` 增加断言；`api/types.ts` 新增 `HTTP2Transaction`/`HTTP2Summary`/`HTTP2Report`；`api/app.ts` 新增 `getHTTP2Report`。
- `AppHTTP/index.tsx` 在既有“HTTP 事务”卡片下方挂载 `HTTP2Card`（标题不含连续子串 `HTTP 事务`/`HTTP Transactions` 以免影响既有验收定位）：KPI（事务/已匹配/未完成/已解密/明文/4xx/5xx）、事务表（流 ID/客户端/服务器/传输标签 `TLS` 或 `h2c`/方法/主机/路径/状态/请求体/响应体/内容类型/User-Agent/预览/结果标签），活动捕获 1s 轮询、`keepPreviousData`、分页用 `common.total`；无数据时仅显示空态，既有 HTTP 事务卡片与 demo.pcap 验收不变。
- e2e 夹具 `buildHTTP2Pcap()`（4 包：10.0.0.5:40000→10.0.0.6:80 明文 h2c `POST /submit`→200 `plain-ok`；10.0.0.1:40001→10.0.0.2:443 TLS 1.2 AES-128-GCM h2 `GET /secure`→200 `secure-ok`）与 `HTTP2_KEYLOG`；既有第 16 个英文验收增加 `HTTP/2 Transactions` 标题与空态断言；新增第 18 个中文验收：上传 `h2.pcap` 后进入 HTTP 页断言仅 1 条 h2c 事务（`POST`/`/submit`/`plain-ok`/`abc`），到 TLS 页导入 `HTTP2_KEYLOG` 后返回 HTTP 页断言 2 条（新增 `TLS`/`GET`/`/secure`/`example.com`/`secure-ok` 且 h2c 行仍在），既有 17 个验收用例保留。
- 本阶段限制：仅解析明文 h2c（prior knowledge，连接开头即前言）与 `tlsdec` 成功解密的 TLS h2；TLS 连接需先导入密钥；不解析 HTTP/1.1 应用数据（仅预览）；正文不做解压/解码（HPACK 头由内置 `x/net/http2/hpack` 支持 Huffman 与动态表）；不解析 PUSH_PROMISE 流量；不处理 HTTP/2 流优先级语义；正文仅保留 256 字节净化预览与完整长度；查询时全量重组捕获（共享 64 MiB 全局预算，并设每连接 4096 流/64 KiB 头块/512 字段与单次报告 65536 事务上限，超限丢弃后续事务；无缓存）；后端字段/错误为英文；无鉴权。

### 17.22 阶段 6c-3：pcapng DSB 密钥块与 ChaCha20-Poly1305 TLS 解密（第 28 份计划）

本阶段补齐 PacketLens TLS 解密能力的剩余两项：支持 TLS 1.2/1.3 ChaCha20-Poly1305 套件；解析 pcapng 内嵌 Decryption Secrets Block（DSB）TLS keylog 并在入库解析时自动导入密钥。**无数据库迁移**；新增直接依赖 `golang.org/x/crypto v0.51.0`（仅 `chacha20poly1305`，`go.mod` 加一行、`go.sum` 加两行）；复用 `capture_tls_keys`（source 固定 `pcapng-dsb`）与既有密钥摘要/解密报告/卡片；仅更新 TLS 解密卡片副标题说明，既有 18 个 Playwright 用例不变并新增第 19 个。

#### 17.22.1 ChaCha20-Poly1305 解密引擎（`internal/tlsdec/decrypt.go`、`internal/testpackets/tls_decrypt.go`）

- 新增套件：TLS 1.3 `0x1303`（TLS_CHACHA20_POLY1305_SHA256）；TLS 1.2 `0xcca8`/`0xcca9`/`0xccaa`（ECDHE_RSA/ECDHE_ECDSA/DHE_RSA ChaCha20-Poly1305）。`tls12Suite` 返回 keyLen 32 + SHA-256；`tls13Suite` 返回 keyLen 32 + SHA-256；`isChaChaSuite`/`newSuiteAEAD` 统一选择 `chacha20poly1305.New` 或 AES-GCM。
- TLS 1.2 ChaCha 按 RFC 7905：key block 长度 `2*32 + 2*12`（fixed IV 12 字节/方向），记录载荷为纯 ciphertext+tag（无 8 字节显式 nonce），nonce = 12 字节 fixed IV 与 8 字节大端顺序号右对齐 XOR；AAD 仍为 13 字节 `seq||type||version||length`。TLS 1.3 按 RFC 8446：HKDF-Expand-Label 派生 key 32/iv 12、iv XOR seq、inner plaintext 去零填充。不支持的套件原因文案改为 `(AES-GCM and ChaCha20-Poly1305 only)`。
- 夹具：`testpackets.TLS12ChaCha20Poly1305Fixture()`（0xcca9，HTTP/1.1 `GET /secret` / `hello from chacha`，无显式 nonce 记录）与 `TLS13ChaCha20Poly1305Fixture()`（0x1303，HTTP/2 前言负载）；测试 `TestDecryptTLS12ChaCha20Poly1305`（含交换方向与篡改失败）、`TestDecryptTLS13ChaCha20Poly1305`（含交换方向）；原 `TestDecryptTLS13UnsupportedCipher` 改用 `0x1304` 断言仍返回 `unsupported_cipher`。

#### 17.22.2 DSB 扫描与入库自动导入（`internal/pcapfile/secrets.go`、`internal/ingest/secrets.go`、`internal/tlsdec/keylog.go`）

- `pcapfile.DSBSecretsTypeTLS = 0x544c534b`；`DecryptionSecret{Type, Data}`；`ReadDecryptionSecrets(path)` 仅扫描 pcapng（非 pcapng/过短文件返回空）：支持多小节与大小端字节序（每个 SHB 重新识别 0x1A2B3C4D）、校验块长度（>=12、4 字节对齐、不越界）与尾部长一致、解析 DSB block type `0x0000000A` 的 secrets type/length 与 padding、校验 secret length 不越块；单 secret 上限 1 MiB、总量上限 4 MiB（超限跳过），坏块返回错误；返回所有 secret 类型（worker 只导入 TLS）。
- `tlsdec.SourceDSB = "pcapng-dsb"`。ingest worker 在 `InsertPackets` 成功之后、`FinishCapture(completed)` 之前调用 `importDSBKeys`：仅 pcapng 扫描；扫描错误 `slog.WarnContext` 后继续（不阻塞抓包入库）；对每个 `DSBSecretsTypeTLS` 用 `ParseKeylog(..., SourceDSB)` 解析，经 `withBusy` + `Store.ImportTLSKeys` upsert 导入；无密钥不写库；导入错误按取消/失败路径 requeue 或置 failed；`StartCapture` 仍保留已导入密钥。
- 测试：`TestReadDecryptionSecrets`（TLS 与 SSH 多类型、pcap/短文件空）、`TestReadDecryptionSecretsBigEndianAndLimits`（大端小节 + 单块/总量上限跳过）、`TestReadDecryptionSecretsMalformed`（截断/坏长度错误）；`TestWorkerImportsDSBKeysAndDecryptsChaCha`（上传含 DSB 的 pcapng 后密钥摘要 source `pcapng-dsb`，TLS 解密报告 `decrypted`/`0xcca9`/`TLS 1.2`/`GET /secret`/`hello from chacha`）、`TestWorkerWithoutDSBImportsNoKeys`、`TestWorkerImportsMultipleDSBKeylogs`（两个 TLS DSB 导入 2 条密钥）、`TestImportDSBKeysScannerErrorIsNonFatal`（坏 pcapng 扫描错误仅 warning、不阻塞且不写密钥）。

#### 17.22.3 前端与端到端（`web/src/i18n/*`、`web/e2e/*`）

- 更新 `app.tls.decrypt.subtitle` 中英文案：说明可从 SSLKEYLOGFILE 导入或从 pcapng DSB 自动读取密钥，支持 TLS 1.2/1.3 AES-GCM 与 ChaCha20-Poly1305；`messages.test.ts` 增加对应断言（Vitest 仍 24 文件 96 测试）。
- e2e 新增 `DSB_CHACHA_KEYLOG` 与 `buildDSBChaChaPcapng()`：Node `chacha20-poly1305` 构造 TLS 1.2 `0xcca9` 记录（RFC 7905 隐式 nonce），手写小端 pcapng（SHB/IDB/DSB/2×EPB，2 个包，客户端 `GET /dsb`、服务端 `hello from dsb`）。
- 新增第 19 个中文 Playwright 用例：上传 `dsb.pcapng` 后直接进入 `TLS / 证书`，断言 `已导入 1 条密钥`、`已解密会话`、行含 `已解密`/`0xcca9`/`TLS 1.2`/`GET /dsb`/`hello from dsb`（无需手动导入）；点击 `清除密钥` 并确认后恢复 `尚未导入 TLS 密钥` 与 `无密钥`；既有 18 个验收保留。
- 本阶段限制：仅 ChaCha20-Poly1305（CBC/其他套件仍 `unsupported_cipher`）；仅 TLS key log 类型 DSB 自动导入（SSH/WireGuard 等忽略）；DSB 单 secret 1 MiB、总量 4 MiB 上限（超限静默跳过）；扫描器坏块仅 warning 不使解析失败；DSB 密钥在解析完成前写入且与手工密钥共存；明文预览仍 256 字节 ASCII 净化；扫描器逐块 `ReadAt`（大捕获可后续缓冲优化）；无缓存、无鉴权。

### 17.23 阶段 6d-1：HTTP/1.1 流式还原与解密流量回灌（第 29 份计划）

本阶段开始 PacketLens 对标补全（路线图第 7 阶段），优先补齐对标清单前两项的第一块：把 HTTP/1.1 从单包解析升级为 TCP 流重组解析（跨段、chunked、响应体 gzip/deflate 解压与 256 字节预览），并把 TLS 解密成功且协议识别为 HTTP/1.1 的流量回灌 HTTP 事务报告。**不新增 Go/前端依赖，无数据库迁移**；API 路径与既有字段语义不变，仅增量返回 `encrypted` 与 `response_preview`；无流解析结果时保留原 `capture_http_messages` 单包数据库路径作为回退；凭据/文件/安全规则消费解密流量与明文单包重组留到 6d-2，GeoIP/情报/规则扩充留到 6d-3/6d-4；既有 19 个 Playwright 用例不变并新增第 20 个。

#### 17.23.1 HTTP/1.x 流解析器（`internal/http1`）

- `Message`：请求/响应起始行（Method/URI/Version 或 StatusCode/Reason）、Host/Content-Type/Content-Encoding/Content-Length/User-Agent、Body（解码后字节，上限 1 MiB；`KeepBody=false` 时为 nil）、BodyLen、Preview（256 字节 ASCII 净化）、Decoded；`StartsWithRequest`/`StartsWithResponse` 基于方法前缀与 `HTTP/1.`；`ParseStreamWithOptions(data, isRequest, ParseOptions{KeepBody, RequestMethods, MaxMessages, MaxDecodedBytes})` 顺序解析同一方向重组流中的多条 HTTP/1.x 消息：头上限 64 KiB，显式 `content-length` 存在性判定（`Content-Length: 0`/非法值不落入 close-delimited）、`Transfer-Encoding: chunked`（含 chunk 扩展与 trailer）、204/205/304 与配对请求方法为 HEAD 的响应统一按无体（忽略 CL/TE，且在 chunked 之前判断）、无长度响应按连接关闭读到流尾、1xx 响应跳过；每流默认最多 4096 条消息、累计正文/解码预算 8 MiB（跨过预算的消息不保留并停止）；截断/畸形时保留已解析消息并停止；`ParseStream` 等价 `KeepBody:true` 默认选项；仅响应体做 `Content-Encoding` 解压；`Preview` 返回 256 字节 ASCII 净化预览。
- 响应体按 `Content-Encoding` 解压：gzip（`compress/gzip`）、deflate（`compress/zlib`，失败回退 `compress/flate`）；解压上限 1 MiB，失败保留原字节；不做 brotli。
- 测试：`TestParseRequestAndResponseStreams`（连续请求/响应与 Content-Length）、`TestParseChunked`、`TestParseGzipAndDeflate`、`TestParseNoBodyStatusCloseDelimitedAndPartial`（204/304/close-delimited/半包）、`TestHelpersAndPreview`、`TestParseZeroContentLengthResponses`（Content-Length 0/非法值后仍解析后续响应）、`TestParseResponsesRequestAware`（HEAD/205 后有后续响应）、`TestParseStreamCaps`（消息数/解码预算/预览模式）。

#### 17.23.2 流式 HTTP 报告与解密回灌（`internal/model/app.go`、`internal/store/tcpflows.go`、`internal/store/http1.go`、`internal/store/app.go`）

- `model.HTTPTransaction` 增量字段：`Encrypted bool`（`json:"encrypted"`）、`ResponsePreview string`（`json:"response_preview"`）。
- `tcpFlow`/`tcpFlowAccum` 增加 `firstTSNs`/`lastTSNs`（采集保留载荷分段的最小/最大时间戳；`tlsdec`/HTTP2 报告不受影响）。
- `httpReportFromFlows`：读取 capture/keys/共享 `collectTCPFlows`；明文流按 `StartsWithRequest`/`StartsWithResponse` 判定客户端/服务端方向；TLS 流按 `HasClientHello` 定向并 `DecryptConnection`，仅当 `StatusDecrypted` 且 `Protocol == "http/1.1"`（或解密明文以 HTTP/1 起始）时取其明文；用 `ParseStreamWithOptions`（请求/响应均 `KeepBody:false`，请求方法列表传给响应解析以处理 HEAD/205）解析并按序配对生成事务：`Encrypted` 标记、响应 `ResponsePreview=resp.Preview`、请求/响应字节数为解码后 BodyLen、流内第 i 条事务的 `RequestSeq`/`ResponseSeq` 使用 `firstSeq+i` 作为稳定排序/行键、流首/末时间戳填 `RequestTS`/`ResponseTS` 并计算 `DurationMS`（流级近似）、摘要统计 requests/responses/matched/incomplete/orphans/4xx/5xx 与平均耗时；未解密 TLS 流不产生事务；单次报告上限 `maxHTTP1Transactions = 65536`。
- `HTTPReport`：先取流式结果；若流式事务非空则用它（排序/分页）返回；否则回退既有 `capture_http_messages` 单包数据库路径（兼容旧捕获与仅存消息的测试/调用方）。
- 测试：`TestHTTPReportFlows`（明文多段 + gzip 响应、TLS 解密 HTTP/1.1 + gzip 预览、请求无响应 incomplete、正 duration、分页/缺失捕获）、`TestHTTPReportTransactionCap`（上限设为 1 验证保留数量与摘要）；既有 `TestHTTPReport`（DB 回退）与 ingest `TestE2EAppReportsPairDNSAndHTTP` 回归；`internal/model/app_test.go` 增加 `encrypted`/`response_preview` JSON 字段断言。

#### 17.23.3 前端与端到端（`web/src/api/types.ts`、`web/src/i18n/*`、`web/src/lib/app.ts`、`web/src/pages/workspace/AppHTTP`、`web/e2e/*`）

- `HTTPTransaction` 类型新增 `encrypted`/`response_preview`；词典新增 `app.http.col.transport`（传输/Transport）与 `app.http.col.preview`（响应预览/Response Preview）并在 `messages.test.ts` 断言。
- `AppHTTP/index.tsx` 新增“传输”列（加密事务蓝色 `TLS` Tag，否则 `HTTP`）与“响应预览”列（`response_preview` 或 `—`），表格横向滚动 1550；既有 HTTP 卡片/HTTP2 卡片定位与列不变。
- `httpTransactionFilter`：加密事务不追加 `http` 谓词（TLS 数据包 `service` 非 http），保留 IP 对与 TCP 端口，使点击加密事务下钻到对应 TLS 数据包；普通事务行为不变；`app.test.ts` 增加加密过滤器断言。
- e2e：新增 `TLS_HTTP1_GZIP_KEYLOG` 与 `buildTLSHTTP1GzipPcap()`（2 包 TLS 1.2 AES-128-GCM，客户端 `GET /gzip`，服务端 `Content-Encoding: gzip` 响应 `gzip response preview body`，Node `gzipSync`）；第 20 个中文用例上传 `tlsgzip.pcap` → TLS 页导入密钥 → HTTP 页断言唯一行含 `TLS`/`GET`/`/gzip`/`gzip response preview body` 且 KPI 匹配；既有 19 个验收保留。
- 本阶段限制：仅 HTTP/1.x 流式解析与 gzip/deflate（无 brotli）；每流默认 4096 消息/8 MiB 累计正文预算，单次报告 65536 事务上限（超限静默停止保留，跨预算消息丢弃）；HEAD/204/205/304 响应按无体，CONNECT/Upgrade 隧道不解析；TLS 解密仅覆盖 HTTP/1.1（HTTP/2 已在 6c-2 独立卡片）；流式事务序号为 `firstSeq+i` 合成、时间戳/耗时为 TCP 流首末近似；解密流暂未回灌凭据/文件/安全规则（6d-2）；有流数据时流式结果优先于旧单包消息；无缓存、无鉴权。

### 17.24 阶段 6d-2a：HTTP 敏感信息提取扩展与解密流量取证回灌（第 30 份计划）

本阶段承接 6d-1，把 TLS 解密出的 HTTP/1.1 流量纳入取证闭环，并对齐 PacketLens 的 HTTP 敏感信息提取：扩展 HTTP 提取覆盖 Digest、通用 Authorization、API Key 头、查询/表单/JSON 嵌套字段与 JWT/云 AccessKey/手机号/身份证；让解密流量的凭据、文件、文件下载、安全告警/裁决/案件/导出与前端展示可用。**不新增 Go/前端依赖，无数据库迁移**；凭据/文件 API 路径与既有字段语义不变，仅增量返回 `encrypted`；明文数据库路径保留，仅当捕获存在解密凭据/文件时与数据库行合并排序分页；非 HTTP 协议提取（Telnet/SMTP/Redis 等）留待 6d-2b，GeoIP/情报/规则扩充留待 6d-3/6d-4；既有 20 个 Playwright 用例不变并新增第 21 个。

#### 17.24.1 HTTP/1.1 头映射与敏感信息提取（`internal/http1`、`internal/app`）

- `http1.Message` 新增 `Headers map[string]string` 与 `Truncated bool`：`ParseStreamWithOptions` 在解析头后直接保留 `parseHeaders` 生成的小写头映射，供流式 HTTP 与解密回灌复用；`Truncated` 标记正文不完整（Content-Length/chunked 未收全）、超过 1 MiB 被截断（Content-Length/chunked/close-delimited）或 gzip/deflate 解压输出超过 1 MiB（`readLimited` 读取 `maxBodyBytes+1` 判定）；无体响应保持 false；既有字段/解析行为不变；`http1_test.go` 的 `TestParseRequestAndResponseStreams` 增加 `host`/`content-type`/`user-agent` 头断言，新增 `TestParseMarksTruncatedBodies` 覆盖完整小响应、超限/不完整 Content-Length、超限 chunked 与 gzip 膨胀超限。
- `app.ExtractHTTPParts(headers map[string]string, body []byte, uri string, isRequest bool) ([]model.Credential, *model.ExtractedFile)`：nil 头映射按空映射处理；`ExtractHTTP` 改为 `parseHTTP` 后委托该函数，单包与流式共用同一提取实现；常量 `maxSensitiveScanBytes=8192`、`maxHTTPFields=256`（沿用 `maxHTTPFormBytes`、`maxCredentialValueBytes`、1 MiB 文件上限）。
- 请求侧凭据提取：
  - `Authorization` 保持原有 Basic（`http_basic`，base64 `user:pass`，失败忽略）与 Bearer（`http_bearer`，token 前 1024 净化）；新增 Digest（正则提取 `username`，来源 `http_digest`，Detail `Authorization: Digest`）与其他非空 scheme（来源 `http_auth`，Token 为 scheme 后的值、Detail `Authorization: <scheme>`）。
  - `Cookie` 保持 `http_cookie`；新增 API Key 头按 `x-api-key`、`api-key`、`x-auth-token` 顺序取首个非空值，来源 `http_api_key`、Detail 为命中的头名。
  - `application/x-www-form-urlencoded` 分支保留原有 `firstFormValue` 用户名/口令（`http_form`）行为，并对解析后的表单字段生成 `http_param` 令牌（字段名非 user/password 且判定为 token，值长度 > 6，每消息最多 16 个，按字段+值去重）。
  - 非表单分支收集查询串字段（去 fragment，排序键，`maxHTTPFields` 上限）与 JSON 正文（`application/json` 或 trim 后以 `{`/`[` 开头；`UseNumber`；排序键递归扁平化为 `a.b[0]` 路径，字符串/数字/布尔为值，总字段上限 256）；字段名按分节符 `. _ - [ ]` 与整体小写归类：口令集合（`pass`/`passwd`/`password`/`pwd`/`user_pass`/`login_pass`/`secret`/`credential`）优先，其次用户集合（`user`/`username`/`uname`/`login`/`email`/`userid`/`user_id`/`usr`/`account`/`acct`/`logon`/`mail`/`phone`/`mobile`），否则字段名含 `token`/`apikey`/`api_key`/`session`/`access_token`/`refresh_token`/`auth`/`bearer`/`jwt` 视为 token；首个用户名/口令生成账号口令凭据（JSON 正文为 `http_json`，否则 `http_form`，Detail 为命中的 `userField,passField` 或 `passField`）；token 字段值长度 > 6 生成 `http_param`（Detail 为字段路径，每消息 16 个、按字段+值去重）。
  - 请求/响应正文前 8 KiB 执行 `appendSensitiveTokens`：JWT（`eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`，三段 base64url 且首段以 `eyJ` 开头）、阿里云 AccessKey（`LTAI[0-9a-zA-Z]{16,}`）、中国大陆手机号（`1[3-9]\d{9}` 全匹配后以 `isDigitAt` 做非消费数字边界检查）、18 位身份证号（同样非消费数字边界、地区码首位 1-9、年份 18/19/20、合法月日、3 位顺序码 + 校验位 0-9/X/x），每类均通过 `FindAllString`/`FindAllStringIndex` 提取全部匹配，来源分别为 `token_jwt`/`token_accesskey`/`sensitive_phone`/`sensitive_idcard`，Token 经净化截断，按 `source+token` 去重；响应侧保留 `Set-Cookie`（`http_set_cookie`）并在敏感令牌之后继续提取文件。
- 响应侧文件提取保持不变：正文 1 B–1 MiB 时生成来源 `http` 的 `ExtractedFile`（`Content-Disposition` 净化文件名、`Content-Type`、len、SHA-256、`http.DetectContentType` magic、字节拷贝）。
- 测试：`TestExtractHTTPEnhancedRequestFieldsAndTokens`（Digest、API Key、嵌套 JSON `http_json`、查询 token、`refresh_token` 参数、JWT、AccessKey、手机号、身份证、通用 `Token` Authorization、仅查询串账号口令、`ExtractHTTPParts` API Key/JSON）、`TestExtractHTTPResponseSensitiveTokens`（Set-Cookie + 手机号/身份证/JWT + 文件大小）、`TestExtractHTTPSensitiveTokensAllMatches`（多匹配/逗号相邻/重复去重、`e30` 载荷 JWT、`113800138000` 数字串误报排除与纯误报响应无凭据）；既有 `TestExtractHTTPRequestCredentials`/`TestExtractHTTPResponseFileAndCookie`/`TestParseFTP` 回归。

#### 17.24.2 解密 HTTP/1.1 凭据/文件/安全回灌（`internal/model`、`internal/security`、`internal/store`）

- `model.CredentialInfo` 与 `model.FileInfo` 增量 `Encrypted bool`（`json:"encrypted"`）；`model/app_test.go` 既有 JSON 契约增加 `"encrypted":false`。
- `security.CredFact`/`FileFact` 增量 `Encrypted bool`；`credentialFilter` 在 `Encrypted` 为真时只追加 `tls`（否则保持按来源前缀 `http`/`ftp` + 既有 IP/端口谓词）；`cleartextCredentials` 加密凭据标题为“TLS 解密凭据”、描述为“检测到来自 %s 的 TLS 解密还原凭据（%s）”（明文标题/描述不变）；`suspiciousFiles` 加密文件过滤器为 `tls`、明文仍为 `http`。
- 新增 `internal/store/decrypted.go`：
  - 包级上限变量 `maxDecryptedCredentials=4096`、`maxDecryptedFiles=256`、`maxDecryptedFileBytes=8<<20`；`decryptedAnalysis{credentials, files, fileData map[sha256][]byte, fileBytes int}`。
  - `decryptedAnalysis(ctx, captureID)`：`GetCapture` 失败直接返回错误；缺密钥（`tlsKeys` 为空）立即返回空结果；`collectTCPFlows` + `tlsdec.NewKeyStore`；对每个流调用 `http1Orient`，仅处理 `ok && encrypted` 的流；请求/响应均用 `ParseStreamWithOptions(..., KeepBody:true)`（响应传请求方法列表），配对循环取 `max(len(reqs), len(resps))`，第 i 对 `baseSeq=f.firstSeq+int64(i*2)`：请求用 `baseSeq`、`firstTSNs`、客户端→服务端地址端口，响应用 `baseSeq+1`、`lastTSNs`、服务端→客户端；每条消息调用 `app.ExtractHTTPParts`，若 `msg.Truncated` 为真则丢弃返回的文件（仍保留凭据/Set-Cookie/令牌提取），避免把截断/不完整/解压超限响应落成错误大小与 SHA-256 的文件；凭据填 `Encrypted:true`、合成 Seq/时间（`NewNanoTime`）与 `tlsPortPtr` 端口；响应文件来源保持 `http`、空文件名回退 `response-<seq>`、按 SHA-256 去重、以 `fileBytes` 累计存储字节并拒绝超过 8 MiB 总预算的新文件，元数据 `Encrypted:true`；达到凭据与文件双上限时提前停止。
  - `mergeDecryptedSecurityFacts(facts, dec)`：把解密凭据/文件追加为 `security.CredFact`/`FileFact`（`Encrypted` 透传，TSNs 由时间戳还原，零时间记 0）。
- `internal/store/extract.go`：`CredentialReport`/`FileReport` 先计算 `decryptedAnalysis`（错误上抛）；解密项非空时调用 `credentialReportMerged`/`fileReportMerged`：读取该捕获数据库全部明文行（既有列与空值处理不变），追加解密项，`sort.SliceStable` 按 `Seq` 排序，重算 `Total`/`WithPassword`/`WithToken`/`TotalBytes`，`limit<=0` 仅返回全量统计与非 nil 空 `Items` 切片（与既有数据库路径契约一致），否则 `paginate` 截页；解密项为空时保留原只读事务数据库快路径。`FileDownload` 归一化 digest 后先查数据库，`sql.ErrNoRows` 时回退 `decryptedAnalysis.fileData` 并匹配 `dec.files` 返回文件名/类型/字节，否则 `ErrNotFound`。
- `internal/store/security.go`：`SecurityReport` 与 `SetAlertTriage` 先计算 `decryptedAnalysis`（错误上抛），`loadSecurityFacts` 后调用 `mergeDecryptedSecurityFacts` 再评估规则；`internal/store/security_case.go` 的 `CreateCase`（校验告警 ID 前）与 `CaseExport` 同样合并，确保解密告警可裁决、建案与导出。
- 测试：`TestDecryptedCredentialFileAndSecurityReports`（TLS 1.2 AES-128-GCM 夹具请求 `POST /login?token=...` + `X-API-Key` + JSON 账号/刷新令牌，响应 Set-Cookie + `payload.exe` 文件；再插入数据库 FTP 凭据与文件；断言凭据 Total 6/带口令 2/带令牌 4、解密项 `encrypted=true`/Seq/时间与方向、分页 offset 4 保留 ftp、文件 Total 2/总字节/解密文件元数据与下载字节、安全报告“TLS 解密凭据”过滤器含 tls 不含 http 与 `tls` 文件告警、`SetAlertTriage`/`CreateCase`/`CaseExport` 识别解密告警）、`TestAddDecryptedMessageEnforcesFileByteBudget`（10 字节预算下 6 字节文件成功、同摘要去重不重复计数、不同 6 字节文件被拒）、`TestDecryptedAnalysisSkipsTruncatedResponseFiles`（>1 MiB 响应与不完整 `Content-Length: 10` 响应解析后均 `Truncated` 且不落文件）；既有 `TestCredentialReport`/`TestFileReportAndDownload` 与全套安全测试回归。

#### 17.24.3 前端已解密溯源展示与第 21 个 Playwright 验收（`web/src`、`web/e2e`）

- `web/src/api/types.ts`：`CredentialInfo` 与 `FileInfo` 增量 `encrypted: boolean`。
- `web/src/i18n/messages.ts`：新增 9 个成对来源键——`http_json`（HTTP JSON/HTTP JSON）、`http_digest`（HTTP Digest/HTTP Digest）、`http_auth`（HTTP Authorization/HTTP Authorization）、`http_api_key`（HTTP API Key/HTTP API Key）、`http_param`（HTTP 敏感参数/HTTP Sensitive Param）、`token_jwt`（JWT Token/JWT Token）、`token_accesskey`（云 AccessKey/Cloud AccessKey）、`sensitive_phone`（手机号/Phone Number）、`sensitive_idcard`（身份证/ID Card）；`messages.test.ts` 增加中英断言。
- `web/src/lib/app.ts`：`CREDENTIAL_SOURCE_KEYS` 补全新来源；`credentialFilter` 协议谓词改为 `tx.encrypted ? 'tls' : tx.source === 'ftp' ? 'ftp' : 'http'`，加密凭据下钻 TLS 数据包；`app.test.ts` 凭据夹具补 `encrypted:false`，增加加密凭据 `tls` 过滤器断言与新来源标签断言。
- `web/src/pages/workspace/AppCredentials/index.tsx`：来源 Tag 颜色表补 9 个新来源；来源列在来源 Tag 后为 `tx.encrypted` 追加蓝色“已解密”Tag（`app.tls.decrypt.status.decrypted`）。`web/src/pages/workspace/AppFiles/index.tsx`：来源列宽 140，保留来源文本并在 `file.encrypted` 时追加同样的“已解密”Tag。
- e2e：`web/e2e/fixtures.ts` 新增 `TLS_HTTP1_FORENSICS_KEYLOG` 与 `buildTLSHTTP1ForensicsPcap()`（2 包 TLS 1.2 AES-128-GCM，客户端 `POST /login?token=qtok123456` + `X-API-Key: ak-123456` + JSON `{"auth":{"username":"bob","password":"pw123"},"refresh_token":"refresh-123456","note":"<JWT>"}`，服务端 `Set-Cookie: sid=xyz` + `Content-Disposition: attachment; filename="payload.exe"` + 正文 `MZ\x90\x00decrypted payload`）；第 21 个中文用例 `reanalyze decrypted TLS credentials, files and alerts` 上传 `decforensics.pcap`（2 包）→ TLS 页导入密钥 → 明文凭据页 6 行且含 HTTP API Key/JSON/敏感参数/JWT/Set-Cookie、`bob`/`pw123`/`refresh-123456`/“已解密”→ 提取的文件页唯一 `payload.exe` 带“已解密”且下载字节含 `decrypted payload` → 态势研判页可见“TLS 解密凭据”与“可疑文件传输”；既有 20 个验收保留。
- 本阶段限制：解密回灌仅覆盖 TLS 解密成功且协议为 HTTP/1.1 的流（HTTP/2 不参与凭据/文件/告警回灌）；不新增非 HTTP 协议提取（Telnet/SMTP/POP3/IMAP/Redis/MQTT/LDAP/SMB/TFTP 等留 6d-2b）；HTTP 敏感扫描正文最多前 8 KiB，JSON/表单正文最多 `maxHTTPFormBytes`、字段最多 256（查询与 JSON 字段各自最多 256），单消息 `http_param` 最多 16 个；不解析 multipart；API Key 头只匹配 `x-api-key`/`api-key`/`x-auth-token`；每捕获解密提取上限 4096 凭据/256 文件/8 MiB 文件数据，超限静默截断；`Truncated` 响应不落解密文件（仍提取凭据/令牌），完整但压缩内容损坏的响应仍按既有契约保留原字节且不标 `Truncated`；解密流量无缓存（每次报告/下载/态势/裁决/案件/导出重算）；无鉴权。

### 17.25 阶段 6d-2b：明文协议凭据与 TFTP/SMB 文件提取（第 31 份计划）

本阶段补齐 HTTP/FTP 之外的明文协议取证：从重组 TCP 流与 UDP 报文提取 Telnet/SMTP/POP3/IMAP/IRC/Redis/MQTT/LDAP/SNMP/RADIUS 凭据以及 TFTP/SMB2 传输文件，统一并入凭据报告、文件报告/下载、安全告警/裁决/案件/导出与前端展示。**不新增 Go/前端依赖，无数据库迁移**；提取在报告/下载/安全/裁决/案件/导出查询时对原始包即时分析，不改变 ingestion 与数据库表；既有 HTTP/FTP/TLS 解密回灌行为不变；明文协议项 `encrypted=false`；TLS 包裹的非 HTTP 协议不解析；无缓存、无鉴权。

#### 17.25.1 协议解析器（`internal/app/protocols.go`）

- `ParseTelnet(client, server)`：剥离 IAC 协商序列（WILL/WONT/DO/DONT、SB…SE、转义 FF），从服务端提示（`login:`/`username:`/`user:`/`password:` 等）推导 user/password 角色并按客户端行配对（无提示时 2+ 行回退首行 user 次行 password），来源 `telnet`，Detail `Telnet plaintext login`。
- `ParseSMTP(client, server)`：`AUTH PLAIN <base64>` 解码后按 NUL 分隔取 user/pass（2 段时首段为 user），`AUTH LOGIN` 后提取最多两行 Base64（同首行或后续行）解出 user/pass，来源 `smtp`，Detail `SMTP AUTH PLAIN`/`SMTP AUTH LOGIN`；`ParsePOP3` 从客户端 `USER`/`PASS` 行提取；`ParseIMAP` 解析 tagged `LOGIN "user" "pass"` 或未加引号形式；`ParseIRC` 从 `NICK`/`PASS` 行提取。来源分别为 `pop3`/`imap`/`irc`。
- `ParseRedis(client, server)`：解析 RESP 数组 `AUTH <pass>`（默认用户名 `(default)`）与 `AUTH <user> <pass>`，回退解析行内 `AUTH ...`；来源 `redis`，Detail `Redis AUTH`。
- `ParseSNMP(data)`：BER 解析外层 Sequence 的 version 与 community，v1/v2c（version < 3）返回来源 `snmp`、Username `(community)`、Password community、Detail `SNMPv1/v2c community`；v3/畸形报文忽略。
- `ParseRADIUS(data)`：校验 20 字节头与长度，遍历属性提取 type 1 User-Name 与 type 2 标记；User-Name 非空返回来源 `radius`，若存在 User-Password 属性 Password 为 `(encrypted User-Password)`，Detail `RADIUS User-Name`。
- `ParseMQTT(data)`：仅 CONNECT（固定头 type 1），解析剩余长度 varint、协议名/level/flags/keepalive、clientID/will 字段后按 flags 取 username/password，来源 `mqtt`，Detail `MQTT CONNECT`。
- `ParseLDAP(data)`：BER 解析 LDAPMessage Sequence → messageID → BindRequest（0x60）→ version → name octet string → simple auth（0x80），密码非空返回来源 `ldap`，Detail `LDAP simple bind`。
- `ParseTFTPRequest(data)` 解析 RRQ/WRQ 文件名（净化）与 `blksize` 选项（8–65464，默认 512）；`ParseTFTPData(data)` 返回 block 号（1 起）与载荷；`ExtractSMB2Files(client, server)` 拆分 NBSS 封装的 SMB2 帧（支持直接 `þSMB`），从 CREATE 请求（cmd 5，NameOffset/NameLength 位于帧 108..112）UTF-16LE 文件名与 CREATE 响应（FileId 位于帧 128..144）建立 MessageId→FileId 映射，再提取 WRITE 请求（cmd 9，DataOffset/Length 位于帧 66..72，FileId 位于帧 80..96）与 READ 响应（cmd 8，DataOffset 字节 66、DataLength 68..72）中 1 B–1 MiB 数据为来源 `smb` 文件（缺文件名时 `smb-<msgid>.bin`，`Content-Type=application/octet-stream`、magic 由 `http.DetectContentType` 识别）。
- 解析边界加固：`parseRESPCommand` 使用溢出安全长度判断并拒绝超大/负 bulk 长度，`ParseRedis` 失败时按行推进避免 O(n²)；MQTT 剩余长度必须 <=4 字节终止且字符串读取限制在声明的报文切片内；SNMP 仅接受单字节版本 0/1；RADIUS 拒绝声明长度超出报文；Telnet 不丢弃字面值 `login`/`password` 的客户端行；测试新增 `TestParseRedisHostileInputs`、`TestParseRedisLargeMalformed`、`TestParseMQTTHostileInputs`。
- 测试：`TestParseTelnet`、`TestParseSMTP`（PLAIN/LOGIN）、`TestParseMailAndChatProtocols`、`TestParseRedis`、`TestParseSNMP`、`TestParseRADIUS`、`TestParseMQTT`、`TestParseLDAP`、`TestParseTFTP`、`TestExtractSMB2Files`。

#### 17.25.2 统一 captureAnalysis 与协议事实合并（`internal/store`、`internal/filter`、`internal/security`）

- `internal/store/decrypted.go` 重构为 `internal/store/analysis.go`：`analysisResult{credentials, files, fileData, fileBytes}`、共享上限变量 `maxAnalysisCredentials=4096`、`maxAnalysisFiles=256`、`maxAnalysisFileBytes=8<<20`、`maxAnalysisUDPScanBytes=16<<20`；`addCredential`/`addFile`（SHA-256 去重、累计字节预算、空文件名回退）、`addAnalysisMessage`（TLS 解密 HTTP/1.1，`Truncated` 仍跳过文件）、`mergeAnalysisSecurityFacts`。
- `Store.captureAnalysis(ctx, captureID)`：`GetCapture`→`tlsKeys`→`collectTCPFlows`（无 TLS 密钥时先检查是否存在协议端口 TCP 包，不存在则跳过 TCP 重组）；有密钥时按 6d-2a 逻辑解密 HTTP/1.1 流提取；随后 `extractProtocolFlows` 按服务端端口映射（23 telnet、25/587 smtp、110 pop3、143 imap、194/6667 irc、6379 redis、1883 mqtt、389 ldap、139/445 smb）定向客户端/服务端流并调用对应解析器，凭据按 `firstSeq+i` 合成 Seq、`firstTSNs` 时间与客户端→服务端端口，文件按 `lastTSNs`/`firstSeq` 合成；`extractProtocolUDP` 先用端口 `69/161/162/1812/1813/1645/1646` 加载 UDP 载荷解析 SNMP/RADIUS 与 TFTP 请求，存在请求时再按已知 transfer 端点（客户端 IP/端口 + 服务端 IP 双向）加载相关 UDP 报文（上限 128 个 transfer、`tftpKey` O(1) 索引、按保留原始字节计入 16 MiB 预算并在耗尽时停止）重组连续块号（重复/乱序块忽略，收到短块完成，单文件 <=1 MiB，来源 `tftp`）；所有发现共享 4096/256/8 MiB 上限；双协议端口歧义流跳过。
- `CredentialReport`/`FileReport`/`FileDownload` 改用 `captureAnalysis`（原 decrypted 合并路径/下载回退不变）；`SecurityReport`/`SetAlertTriage`/`CreateCase`/`CaseExport` 合并 `mergeAnalysisSecurityFacts`。
- `security.FileFact` 增加 `Source string`，`loadSecurityFacts` 查询 `capture_files.source`，`mergeAnalysisSecurityFacts` 透传；`suspiciousFiles` 对 `tftp`/`smb` 来源使用对应过滤谓词；`credentialFilter` 为协议来源映射过滤谓词（telnet/smtp/pop3/imap/irc/redis/mqtt/ldap/snmp/radius/smb），HTTP/FTP/TLS 逻辑不变。
- `internal/filter` 新增谓词：`telnet`（service 或 23 端口）、`smtp`（25/587）、`pop3`（110）、`imap`（143）、`irc`（194/6667）、`redis`（6379）、`mqtt`（1883）、`ldap`（389）、`snmp`（161/162）、`radius`（1812/1813/1645/1646）、`smb`（139/445）、`tftp`（service 或 69）；既有字段与谓词语义不变，全部可被 `filter.Compile` 编译。
- 测试：更新 `decrypted_test.go` 命名（`analysisResult`/`addAnalysisMessage`/`maxAnalysisFileBytes`）并保持 6d-2a 行为断言；新增 `TestCaptureAnalysisProtocols`（Redis TCP 流 + SNMP UDP + TFTP 两块 `payload.exe` 重组；断言凭据 Total 2、来源/用户名/口令/非加密，文件 Total 1/字节数/SHA-256/下载内容，安全报告存在 redis/snmp 凭据告警与 `tftp` 文件告警）、`TestProtocolAnalysisTFTPSurvivesUDPCrowd`（大量无关 UDP 不挤占 TFTP 预算）、`TestProtocolAnalysisTFTPBlockOrdering`（重复/乱序/不完整块）与 `TestExtractProtocolFlowsSkipsDualService`；`filter_test.go` 断言 12 个协议谓词可编译；既有 app/filter/security/store/api 测试回归。

#### 17.25.3 前端协议来源与第 22 个 Playwright 验收（`web/src`、`web/e2e`）

- `messages.ts` 新增 10 个成对来源键（zh/en 同名）：`telnet`/`smtp`/`pop3`/`imap`/`irc`/`redis`/`snmp`/`radius`/`mqtt`/`ldap`；`messages.test.ts` 断言 `redis`（zh）与 `snmp`（en）。
- `lib/app.ts`：`CREDENTIAL_SOURCE_KEYS` 补 10 个来源；`PROTOCOL_CREDENTIAL_PREDICATES` 映射协议来源到同名谓词；`credentialFilter` 协议谓词优先级 `tls`（加密）→ `ftp` → 协议谓词 → `http`；`app.test.ts` 增加 `redis` 下钻断言与来源标签断言。
- `AppCredentials/index.tsx`：新增 10 个来源颜色，行 key 增加 `detail`/`password`/`encrypted` 避免同一 token 不同字段重复；`AppFiles` 来源列继续显示原始 `tftp`/`smb`。
- e2e：`fixtures.ts` 新增 `buildProtocolsPcap()` 4 帧（SNMP community `public`、Redis `AUTH secret`、TFTP RRQ `payload.exe`、TFTP DATA 含 `MZ\x90\x00protocol payload`）；`credentialFilter` 对 `snmp`/`radius` 使用 `udp.port`、其他保持 `tcp.port`；`app.files.subtitle` 中英更新为 HTTP/TFTP/SMB/TLS 解密来源；第 22 个中文用例 `extract protocol credentials and TFTP files` 上传 `protocols.pcap` → 明文凭据页 2 行含 `Redis`/`(default)`/`secret`/`SNMP`/`(community)`/`public` → 文件页唯一 `payload.exe` 来源 `tftp` 下载字节含 `protocol payload` → 态势研判页可见“可疑文件传输”；既有 21 个验收保留。
- 本阶段限制：协议提取仅针对明文 TCP/UDP（TLS 内非 HTTP 协议不解析）；仅查询时分析，未写入 `capture_credentials`/`capture_files` 表；TCP 凭据使用流级首时间戳与 `firstSeq+i` 合成序号，文件使用 `lastTSNs`/`firstSeq` 近似；TFTP 仅连续 block 重组（重复/乱序块忽略、缺请求/缺终止短块不落文件，单文件 1 MiB，最多跟踪 128 个 transfer）；SMB2 仅未压缩 NBSS/直连帧的 WRITE 请求/READ 响应单消息数据（不处理 SMB1、加密、压缩、跨消息分片、compound request）；共享总上限 4096 凭据/256 文件/8 MiB 文件数据；被跟踪 TFTP 端点的 UDP 载荷按原始字节计入 16 MiB 预算；HTTP 敏感开启的 64 KiB JSON 上限等 6d-2a 限制不变；协议谓词按 service 或端口匹配（TFTP 数据包位于临时端口时仅初始请求匹配 `service=tftp/port=69`）；无缓存、无鉴权。

### 17.26 阶段 6d-3：GeoIP/ASN、本地 IoC 库与威胁情报页面（第 32 份计划）

本阶段对标 PacketLens 威胁研判：新增全局本地 IoC 库、白名单与 GeoIP/ASN 离线数据（SQLite 新表，可导入/替换/清空），从每捕获的主机/DNS/HTTP/TLS/证书/提取文件构建指标集，结合本地库、安全告警 IoC 与内网分类离线评分，提供外部情报查询链接；主机清单增加 Geo/ASN 列；前端新增“威胁情报”页面与第 23 个 Playwright 验收。**不新增 Go/前端依赖，新增迁移 010（仅创建 `intel_iocs`/`intel_allowlist`/`intel_geo` 三张全局表，不修改既有表）**；外部情报仅生成查询链接，不发起网络请求；无鉴权、无缓存。

#### 17.26.1 本地情报解析与匹配包（`internal/intel`）

- `DetectKind(value)`：IPv4/IPv6 与 CIDR（`netip.ParseAddr/ParsePrefix`）→ `ip`；`http://`/`https://` → `url`；32 位十六进制 → `ja3`；40/64 位十六进制 → `hash`；常见文件后缀（`.exe/.dll/.bin/.ps1/.bat/.cmd/.js/.jar/.msi/.doc/.docx/.pdf/.zip/.txt/.sh/.py/.php/.asp/.aspx/.jsp/.vbs/.scr/.so/.elf/.apk/.iso/.img`，不含 `.com` 以免误判域名）→ `file`；合法域名正则（标签字母数字下划线连字符，点分多标签）→ `domain`；否则空串。
- `ParseList(text)`：按行解析，忽略空行、`#`/`//` 注释；每行按 `, ; Tab |` 分词并去除引号，对每个字段调用 `DetectKind`，有效字段生成 `IoCInput{Kind,Value}`，整行无有效字段计入 skipped；用于本地 IoC 库与白名单。
- `NewMatcher(entries)`/`Matcher.Match(kind, value)` 与 `MatchList(entries, kind, value)`：索引化精确/前缀查找；IP 支持精确规范化（`Unmap`）与 CIDR 包含（返回 `cidr:<prefix>`/`ip:<addr>`）；域名大小写不敏感、去尾点，支持精确与父域后缀（`a.b.evil.example` 命中 `evil.example`）；其余类型（hash/ja3/ja4/file/cert/url）按同 kind 值大小写不敏感相等。
- `ParseGeoIP(text)`：按首个引号外语义分隔符（`,`/`;`/Tab/`|`）解析 `cidr,country,country_code,asn,org`，保留空列并支持双引号字段（含逗号与 `""` 转义）；跳过表头 `cidr`/`network` 与非法/空字段行计入 skipped；单 IP 转 /32 或 /128 前缀并 `Masked()`；`NewGeoDB` 以掩码前缀映射索引，`Lookup` 从满位数向下查找最长前缀 `GeoInfo`；`ClassifyIP` 标记 Private/Loopback/Link-Local/Multicast/Unspecified。
- 测试：`TestDetectKind`、`TestParseList`、`TestMatchList`、`TestParseGeoIPAndLookup`、`TestParseGeoIPQuotedAndEmptyFields`、`TestMatcherAndGeoDBIndexes`。

#### 17.26.2 本地库、Intel 报告与主机 GeoIP 富化（`internal/model`、`internal/store`）

- 迁移 `010_intel.sql`：`intel_iocs(id, kind, value, note, created_at)`+value 索引、`intel_allowlist(id, kind, value, note, created_at)`+value 索引、`intel_geo(id, cidr, country, country_code, asn, org, created_at)`+cidr 索引；既有表不变；`store_test.go` 表清单与迁移数更新为 10。
- `model/intel.go`：`IntelLink`、`IntelIndicator{value,kind,sources,level,score,confidence,signals,techniques,country,country_code,asn,org,internal,allowlisted,local_match,local_note,external_urls}`、`IntelSummary{total,local_matches,allowlisted,internal,public,by_kind,by_level}`、`IntelLibraries{iocs,allowlist,geoip}`、`IntelReport{total,summary,libraries,items}`、`IntelImportResult{imported,skipped,total}`；`HostStat` 增加 `country/country_code/asn/org/internal` JSON 字段。
- `store/intel.go`：`ImportIocs/ImportAllowlist/ImportGeoIP(ctx, text, mode)` 支持 append（默认）/replace（事务内清空后插入），返回导入/跳过/总数；`ClearIocs/ClearAllowlist/ClearGeoIP` 事务外删除；`IntelReport(ctx, captureID, kind, level, query, limit, offset)`：
  - 采集指标（按 kind+value 合并 sources）：`capture_hosts` IP（host）、DNS qname（dns）、HTTP 指标（`capture_http_messages` host/URI 分别限 5000，另合并 `httpReportFromFlows` 重组/解密 HTTP/1.1 与 `HTTP2Report` 的 host/URI，按加密标志或 443 端口推导 `http`/`https`，支持绝对形式 URI，来源 `http`/`http2`）、TLS SNI/JA3/JA4（tls，限 5000）、证书 SHA-256 与去通配符 SubjectCN（tls_cert，限 5000）、文件报告文件名与 SHA-256（file，限 1000）；上限 hosts 20000、DNS 5000。
  - 结合 `SecurityReport` IoC（按 value 小写匹配）写入 level/score/confidence/signals/techniques；IP 调用 `ClassifyIP` 与 GeoDB Lookup 填充 country/code/asn/org/internal；`IntelReport` 复用单次 `captureAnalysis` 结果（`securityReportWithAnalysis`/`fileReportWithAnalysis`）。
  - 评分覆盖顺序：安全告警基础 → 本地 IoC 命中（`LocalMatch=true`、level `critical`、score 100、confidence 95、追加 `local_ioc`）→ 白名单（`Allowlisted=true`、level `allow`、score 0、confidence 100、追加 `allowlisted`，优先于本地 IoC）→ 仍为 clean 且内网（level `internal`、confidence 50、追加 `internal`），否则保留 clean(30)；外部链接按 kind 生成 AbuseIPDB/VirusTotal/Shodan/URLhaus 查询 URL。
  - 汇总按全量指标计算；过滤 kind/level/q 后按 level 序（critical/high/medium/low/info/internal/clean/allow）→ score 降序 → value → kind 排序；`limit<=0` 返回汇总与空 `items`；分页使用 `paginate`。
- `store/facts.go`：`HostStats` 的 `geoDB` 仅读取 `intel_geo` 补全每个主机的 `country/country_code/asn/org/internal`（内网无 GeoIP 时 country 为分类标签如 Private）。
- 测试：`TestImportAndIntelReport`（导入 GeoIP/IoC/白名单 + 追加/替换/清空；捕获含 hosts 10.0.0.1/8.8.8.8、DNS evil.example、HTTP example.com/path、TLS sni/ja3/ja4、证书、payload.exe 文件；断言 11 指标、汇总总数/本地命中 2/白名单 1/内网 1/公网 1、10.0.0.1 allow+Private、8.8.8.8 critical+US/AS15169/Google LLC、example.com 双来源 clean、payload.exe/hash high+techniques、URL 指标、kind/level/q 过滤、分页、limit 0、HostStats 富化、清空与缺失捕获）；`TestIntelReportDecryptedFlowHTTP` 覆盖解密 HTTP/1.1 与绝对形式 URI 指标；既有 store/model 测试回归。

#### 17.26.3 API（`internal/api`）

- 路由：`GET /api/v1/captures/{id}/intel`（query `limit` 默认 200/1–1000、`offset` 默认 0/0–1<<30、`kind`/`level`/`q`）；`POST /api/v1/intel/iocs|allowlist|geoip`、`DELETE /api/v1/intel/iocs|allowlist|geoip`；方法表补齐 405。
- 导入 handler：JSON `{text, mode}`，body 上限 1MiB；空文本、无效 mode、解析无有效条目返回 400 `bad_request`；成功返回 `IntelImportResult`；清空返回零值结果；报告缺失捕获 404、参数非法 400。
- 测试：`TestIntelEndpoints`（POST 三库 replace、GET 报告与过滤、缺失捕获 404、GET 导入 405、空文本/无效模式/无有效条目/limit=0/offset 非法 400、DELETE 清空后库计数为 0）；既有 API 测试回归。

#### 17.26.4 前端威胁情报页与第 23 个 Playwright 验收（`web/src`、`web/e2e`）

- 类型与 API：`types.ts` `HostStat` 新字段与 intel 模型类型；`api/intel.ts` `getIntelReport`（kind/level/q/limit/offset）、`importIntelLibrary(which,{text,mode})`、`clearIntelLibrary`。
- 辅助与词典：`lib/intel.ts` kind/level 标签与颜色、`intelKindOptions`/`intelLevelOptions`、`indicatorGeoText`；`lib/intel.test.ts` 覆盖中英标签/未知回退/颜色/Geo 文本；`messages.ts` 增加约 70 个中英成对 intel 键与 `nav.intel`、`hosts.col.geo`、`hosts.col.internal`；`messages.test.ts` 断言 `nav.intel`（zh）与 `intel.kind.domain`（en）。
- 路由与导航：`App.tsx` 增加 `/captures/:id/intel` 路由；workspace 导航安全分组增加“威胁情报”项；任务完成时 invalidate `intel` 查询；`Hosts` 页面新增 Geo/ASN 列（显示 country · asn · org）且 `filterHosts` 搜索纳入 country/country_code/asn/org；`hosts.test.ts` 主机夹具补字段。
- Intel 页面：KPI（指标总数/本地 IoC 命中/白名单/内网 IP/公网 IP）、库计数、kind/level 过滤器、搜索框（250ms 防抖）、刷新按钮、导入 IoC/白名单/GeoIP 按钮与弹窗（textarea + append/replace 模式选择，成功提示 `intel.import.success` 并 invalidate intel/hosts 查询）、三个本地库清空按钮（Popconfirm 确认，调用 `clearIntelLibrary`，提示并 invalidate intel/hosts 查询）、服务端分页表格（指标/类型/评级/评分/置信度/Geo/来源/信号/外部情报链接，外链新窗口打开）。
- e2e：`acceptance.spec.ts` 全站语言用例列表增加 `['Threat Intel', /\/intel$/, 'Threat Intelligence']`；第 23 个中文用例 `score indicators with local IoC, allowlist and GeoIP` 上传 `buildDemoPcap(3)` 为 `intel.pcap`（3 包）→ 威胁情报页依次用替换模式导入 GeoIP `8.8.8.0/24,United States,US,AS15169,Google LLC`、IoC `example.com`、白名单 `10.0.0.1` → 断言 6 行指标、example.com 行含“严重”、8.8.8.8 行含 United States/AS15169/Google LLC、10.0.0.1 行含“白名单”、KPI 含“指标总数”→ 切到主机清单页断言表格含 United States/AS15169；既有 22 个验收保留。
- 本阶段限制：GeoIP 为本地 CSV/TSV/分隔符规则而非 MMDB；外部情报仅查询链接不联网；Intel 报告指标采集上限 hosts 20000、DNS 5000、HTTP host/URI 各 5000、TLS 5000、证书 5000、files 1000；本地库为全局共享表（跨捕获）；白名单只影响情报评分不改安全告警；不做手动裁决/评分持久化；每次报告即时计算无缓存（流式 HTTP/HTTP2 指标每轮重新收集）；`ParseList` 行内注释不支持（仅整行 `#`/`//`）；无鉴权。

### 17.27 阶段 6d-4：40+ 安全诊断规则扩充（第 33 份计划）

本阶段把安全分析与态势研判的内置诊断规则从 12 条扩充到 42 条：在既有 `internal/security` 纯函数规则引擎上扩展 `Facts` 事实字段并新增 30 条规则，从既有 packets/DNS/TLS/certs/credentials 表加载所需列；前端规则选择器与帮助页展示全部 42 条中英标签。**不新增 Go/前端依赖，无数据库迁移**；既有 12 条规则与既有测试/验收告警数量保持不变；不新增第 24 个 Playwright 用例，仅在既有帮助页用例增加新规则标签断言；无鉴权。

#### 17.27.1 规则引擎与事实扩展（`internal/security`）

- `PacketFact` 扩展：`SrcPort/DstPort/SrcMAC/DstMAC/Service/TCPFlags/TCPAnomalies/PayloadLen/Malformed/ChecksumBad/AppFlags/HTTPMethod/HTTPHost/HTTPURI/HTTPStatus/TLSVersion/TLSSNI/DNSQName/DNSQType`；`DNSFact` 扩展 `DstIP/RCode`；`TLSFact` 扩展 `IsClient/JA3/JA4`；`CertFact` 扩展 `IssuerCN/SignatureAlgorithm/PublicKeyAlgorithm/KeyBits`；`CredFact` 扩展 `Password/Token`。
- `rules_more.go` 新增 `extraRuleIDs` 30 条并在 `init` 注册到 `ruleIDs`（总计 42 条 `ValidRuleID`）；`evaluate` 在 `largeTransfer` 之后、排序之前调用 `evaluateMore(facts, b, &alerts)`；`fileAlertFilter(source, encrypted)` 统一 `suspicious_file`/`file_script_transfer` 的 tls/tftp/smb/http 过滤前缀。
- 30 条规则（按源 IP/指标聚合，均产出统一 `model.Alert`，Severity/Category/Technique/Tactic/KillChain/Entities/Filter/Count/FirstTS/LastTS 完整且 `Filter` 可被 `filter.Compile` 解析）：
  - TCP/通用：`tcp_syn_flood`（SYN 且非 ACK ≥100，High/recon）、`tcp_rst_flood`（RST ≥20，Medium/recon）、`tcp_retransmission_burst`（重传 ≥10，Medium/recon）、`tcp_dup_ack_burst`（重复 ACK ≥10，Low/recon）、`tcp_zero_window`（零窗口 ≥1，Medium/recon）、`tcp_gap_burst`（序列缺口 ≥10，Medium/recon）、`malformed_packet`（畸形包 ≥1，High/recon）、`icmp_flood`（ICMP/ICMPv6 ≥50，Medium/recon）、`many_destinations`（源访问不同目的 IP ≥20，Medium/recon）。
  - DNS：`dns_nxdomain_burst`（响应 RCode NXDOMAIN ≥5，Medium/recon）、`dns_txt_burst`（TXT 查询 ≥5，Medium/c2）、`dns_suspicious_tld`（请求方向、高风险 TLD 后缀 20 个，Low/c2）、`dns_excessive_query_length`（请求方向、查询名长度 >100，Medium/c2）、`dns_query_burst`（查询 ≥100，Low/c2）。
  - HTTP：`http_directory_traversal`（URI 含 `../`、`..\`、`..%2f`、`%2e%2e`，High/credential）、`http_sql_injection`（union select / `' or '1'='1` / sleep( / benchmark( / information_schema / load_file(，High/credential）、`http_xss_attempt`（`<script`、`%3cscript`、`javascript:`、`onerror=`、`onload=`、`<svg`，Medium/credential）、`http_path_probe`（不同 URI ≥10，Medium/recon）、`http_error_burst`（HTTP ≥400 响应 ≥5，Low/recon）、`http_sensitive_path_scan`（敏感前缀 `/admin,/login,/wp-admin,/phpmyadmin,/.git,/.env,/actuator,/config,/debug` 中不同路径 ≥3，Medium/recon）、`http_suspicious_method`（TRACE/TRACK/DEBUG/CONNECT，Low/recon）、`http_large_upload`（按 5 元组流聚合：POST/PUT/PATCH 请求行包起始状态并累计同流所有包的 `PayloadLen`，合计 ≥64 KiB 触发，Count 为包数，High/exfiltration）。
  - TLS/证书：`cert_weak_key`（RSA <2048、ECDSA <256、DSA <2048 且位数 >0；`DSA` 仅精确匹配算法名避免命中 `ECDSA`，High/tls）、`cert_sha1_signature`（签名算法含 sha1/md5，High/tls）、`tls_ja3_known_bad`（JA3 命中内置两条可疑指纹，跳过空源 IP，High/tls）、`tls_sni_suspicious`（复用 `isDGAqname` 判定 SNI 随机标签，跳过空源 IP，Medium/tls）。
  - 凭据/文件：`snmp_default_community`（Source 为 snmp 且 Password 为 public/private，跳过空源 IP，High/credential）、`telnet_plaintext`（Source 为 telnet 且源 IP 非空，按源/目的聚合，High/credential）；`analysisResult` 合并安全事实时传递 `Password/Token`，确保 SNMP 等分析路径凭据能触发规则、`credential_high_volume`（源 IP 凭据 ≥10，Low/credential）、`file_script_transfer`（文件扩展名 `.ps1/.sh/.bat/.cmd/.vbs/.js`，Medium/file）。
- 测试：`TestExtendedRuleCatalogAndLabels`（30+12=42、`ValidRuleID`）、`TestMoreRulesTriggerIndividually`（30 个子用例：每条规则触发、Severity/Category 正确、字段完整、Filter 可编译）、`TestMoreRuleBoundaries`（各阈值下方不触发、RSA 2048/ECDSA 256 不触发、ECDSA 224 触发、非默认 SNMP community、payload.exe 不触发脚本规则）、`TestMoreRulesEmptyAndHostileInputs`（空 Facts 零告警、退化字段不 panic 且不误报）。

#### 17.27.2 事实加载（`internal/store`）

- `loadSecurityFacts` 扩展查询与扫描：packets 增加 `src_port/src_mac/dst_mac/service/tcp_flags/tcp_anomalies/payload_len/malformed/checksum_bad/app_flags/http_method/http_host/http_uri/http_status/tls_version/tls_sni/dns_qname/dns_qtype`（nullable 安全扫描，端口校验 0–65535，bool/整型按 !=0/类型转换）；DNS 增加 `dst_ip/rcode`；TLS 增加 `is_client/ja3/ja4`；certificates 增加 `issuer_cn/signature_algorithm/public_key_algorithm/key_bits`；credentials 增加 `password/token`。
- 测试 `TestSecurityReportExtendedFacts`：真实插入 HTTP SQL 注入/大上传/畸形包行、5 条 NXDOMAIN DNS、已知恶意 JA3 TLS、弱密钥+SHA1 证书、默认 community SNMP 凭据与 `.ps1` 文件，断言 9 类新规则均触发且关键过滤/计数正确。

#### 17.27.3 前端规则标签与帮助页（`web/src`、`web/e2e`）

- `security.ts` 的 `RULE_KEYS`/`RULE_ORDER` 追加 30 个新规则 ID（总 42，既有 12 条顺序不变，索引 9 仍为 `icmp_sweep`，索引 41 为 `file_script_transfer`）；`messages.ts` 新增 30 对 `security.rule.<id>` 中英标签；`securityWorkflow.test.ts` 断言 42 条完整顺序与样例中英标签；`messages.test.ts` 增加 `http_sql_injection` 中英断言。
- `acceptance.spec.ts` 既有帮助页用例增加“安全检测规则”表含 `HTTP SQL 注入尝试` 与 `已知恶意 TLS 指纹` 断言；既有 23 个 e2e 保持通过。
- 本阶段限制：每条 HTTP/证书规则按单包/证书事实或按源 IP 聚合，不做跨事务关联建模；`http_large_upload` 按单包 payload 阈值计数而非流级累计；DGA/SNI 复用既有随机标签启发式；只扩充规则与展示，不新增手动规则配置/阈值持久化；无鉴权。

### 17.28 阶段 6d-5：容器格式、正则过滤与报告导出补齐（第 34 份计划）

本阶段完成路线图第 7 阶段最后一片：`internal/pcapfile` 新增 Snoop v2 抓包读取；显示过滤器新增正则操作符 `matches`（RE2，大小写不敏感，SQLite 确定性函数 `acapa_regexp`）；报告导出新增 IoC CSV 与资产 CSV 两种格式；前端上传接受 `.snoop`、帮助页展示正则示例、报告/帮助页渲染 8 种导出格式，并新增第 24 个 Playwright 验收。**不新增 Go/前端依赖，无数据库迁移**；既有 pcap/pcapng 读取与 6 种导出格式语义保持不变；无鉴权。

#### 17.28.1 Snoop v2 容器（`internal/pcapfile`）

- `Format` 增加 `SNOOP="snoop"`；`Sniff(head)` 在 pcap/pcapng magic 之后识别 8 字节 `snoop\0\0\0`（不足 8 字节不识别）；`Open` 读取最多 8 字节头部后仍 seek 回起点，Snoop 分支读取 16 字节头（8 字节 magic、be32 version=2、be32 datalink），version 非 2 或 datalink 不在 `{0:1,2:6,4:1,5:104,8:10}` 时返回错误；测试覆盖 magic 截断。
- `Reader` 增加 `snoop *snoopReader`；`snoopReader` 通过 `countingReader` 读取 24 字节记录头（origLen、inclLen、recLen、sec、usec、drops）：recLen<24、负载 >64 MiB 或超过剩余文件大小、inclLen > recLen-24、usec>=1e6 返回错误；读取 `inclLen` 字节数据并丢弃剩余负载；截断数据/填充的 `io.EOF` 统一转为 `io.ErrUnexpectedEOF` 等非 EOF 损坏错误，避免被 `Reader.Read` 当作正常结束；时间戳 `sec*1e9+usec*1e3`；`CaptureLength=len(data)`、`Length=origLen`；正常 EOF 返回 `io.EOF`，其他错误设置 `Reader.failed` 后后续返回 EOF；`LinkType()` 返回映射后的链路类型；`BytesRead` 沿用 counter。
- 测试：`TestSniff` 增加 snoop/截断 magic；新增 `TestOpenReadsSnoop`（3 帧原始/捕获长度、时间戳、序列、BytesRead/Size/EOF、尾部填充跳过）、`TestSnoopDatalinksAndCaps`（5 种 datalink 映射、inclLen 截断与空 Snoop 文件）、`TestSnoopMalformed`（截断头/记录头、错误 magic/version/datalink、记录过短、超限/截断数据、inclLen 过大、usec 越界，并断言损坏错误非 EOF 且后续 Read 返回 EOF）、`TestSnoopRecordDataEOFIsError`。

#### 17.28.2 正则显示过滤器（`internal/filter`、`internal/store`）

- `filter.go`：导出 `RegexFunc="acapa_regexp"`、`maxRegexPatternLength=256`；解析器在 `contains` 之后支持 `field matches "pattern"`；`compileStringComparison` 增加 `quoted` 参数：`matches` 要求带引号、非空、<=256 字节且 `regexp.Compile("(?i)"+pattern)` 成功，否则返回可读错误；SQL 为 `acapa_regexp(<column>, ?)` 并绑定模式参数，不做字符串拼接；仅字符串字段与 `eth.src`/`eth.dst` 可使用（`eth.src`/`eth.dst` 的 `matches` 保留模式原文大小写，由 `(?i)` 实现大小写不敏感），数值/布尔/端口字段按既有不支持错误拒绝。
- `store.go`：`init` 注册确定性标量函数 `acapa_regexp`（2 参数）；`compiledRegex` 用 RWMutex 保护最多 256 条编译缓存（超限清空重建），`(?i)` 大小写不敏感；参数非字符串/模式非法/不匹配返回 `int64(0)`，匹配返回 `int64(1)`。
- 测试：`filter_test.go` 增加 `http.request.uri matches`、组合 `matches && tcp`、转义 `\\.` 正则、`eth.src matches` 编译断言与未加引号/空模式/非法正则/超长/数值与布尔字段拒绝断言；`packet_query_test.go` 增加大小写不敏感 URI/info 匹配、组合与 `not (...)` 查询断言。

#### 17.28.3 报告 CSV 导出（`internal/report`、`internal/api`）

- `report.go`：`IoCCSV(r)` 表头 `value,kind,level,score,confidence,alerts,techniques`，每个 `Security.IoCs` 一行，文本经 `csvGuard` 防公式注入，技术以 `; ` 连接；`AssetsCSV(r)` 表头 `ip,hostname,os_guess,country,country_code,asn,org,internal,packets,bytes,risk_score,risk_level,risk_confidence,risk_alerts,risk_techniques,macs`，主机清单合并 `Security.Assets` 风险列（按 asset 匹配），并追加未出现在主机页的资产行；空报告仅表头。
- `api/report.go`：`reportFormats` 增加 `ioccsv`（`-iocs.csv`）与 `assets`（`-assets.csv`），均 `text/csv; charset=utf-8`；非法格式提示更新为 `want markdown, html, json, csv, ioc, ioccsv, assets or pcap`；其余导出与 pcap 流式导出不变。
- 测试：`report_test.go` 新增 `TestIoCAndAssetsCSV`（表头/行/公式注入/空报告）；`report_test.go` API 表驱动增加两种 CSV 导出（Content-Type/文件名/nosniff/解析行）并更新非法格式错误断言。

#### 17.28.4 前端与第 24 个 Playwright 验收（`web/src`、`web/e2e`）

- `ReportFormat` 增加 `ioccsv`/`assets`；`REPORT_FORMATS` 顺序 `markdown,html,json,csv,pcap,ioc,ioccsv,assets`，中英标签 `导出 IoC CSV`/`Export IoC CSV`、`导出资产 CSV`/`Export Assets CSV` 与说明词条；`report.test.ts` 断言 8 种格式/标签/说明/URL。
- 帮助示例增加第 8 条 `http.request.uri matches "^/api/"` 与 `help.filter.regex` 中英词条；`help.test.ts` 更新 8 条断言；`messages.ts` 更新上传标题/步骤/视图说明/过滤器提示/API 上传说明提及 snoop 与 `matches`/IoC CSV/资产 CSV，并更新 `messages.test.ts`；`UploadArea.tsx` 与工作区隐藏文件输入 `accept` 增加 `.cap,.snoop`。
- e2e：`fixtures.ts` 增加 `plainSnoop`/`buildSnoopPcap()`（Snoop v2、Ethernet datalink=4、5 帧：2 个 ARP 冲突 + HTTP `/api/v1/secret` + HTTP `/health` + DNS 查询 `snoop.example`）；既有报告导出用例改用精确链接名并追加 `-iocs.csv`/`-assets.csv` 下载断言；语言切换用例更新上传标题英文文案；新增第 24 个用例 `read snoop captures, filter with regex and export CSV reports` 上传 `snoop-demo.snoop` 断言 5 包 → 数据包页 `http.request.uri matches "^/api/v1/"` 过滤到 1 包并含 `/api/v1/secret` → 报告页下载 `导出 IoC CSV`（表头+`10.0.0.1,ip`）与 `导出资产 CSV`（表头+`10.0.0.1`）；既有 23 个验收保留。
- 本阶段限制：Snoop 仅支持 v2 与 5 种 datalink 映射，单记录负载上限 64 MiB，不解析 Snoop 丢弃计数，未校验 origLen>=inclLen；正则使用 RE2（不支持反向引用/环视），模式长度上限 256 字节，既有过滤器词法会消费未知反斜杠转义，`matches` 正则中的 `\\.` 等需按过滤器转义规则双写（`eth.src/eth.dst` 的 `matches` 保留模式原文并由 `(?i)` 大小写不敏感）；`matches` 仅支持字符串字段（多列 `eth.addr` 不支持），否定 `! field matches` 会把 NULL 字段视为不匹配而命中；资产 CSV 仅导出报告快照中的前 200 台主机加其余风险资产（非 IP 资产放入 ip 列），`csvGuard` 只处理首字符 `= + - @`；无鉴权。

### 17.29 PacketLens 深度对标（P0-1）：信标回连与长连接行为分析（第 35 份计划）

本阶段补齐 PacketLens 的行为统计检测：从已入库数据包重建客户端发起的连接，按 `源 IP > 目的 IP:端口` 聚合连接起始时间与字节数，计算间隔中位数、归一化 MAD 离散度与字节离散度，识别周期性信标、抖动信标与长时间低流量连接，并作为安全告警参与既有态势摘要/资产/IoC/情报评分链路。**不新增 Go/前端依赖，无数据库迁移**；既有 42 条规则与既有捕获告警数量不变；无鉴权。

#### 17.29.1 连接事实与行为规则（`internal/security`、`internal/store`）

- `security.ConnectionFact{Transport, SrcIP, DstIP, DstPort, StartNS, EndNS, Bytes, Packets, FirstSeq}`，`Facts` 增加 `Connections`；`evaluate` 在 `evaluateMore` 之后调用 `evaluateBehavior`。
- `store/behavior.go` `buildConnectionFacts(packets)`：按 seq 顺序遍历包，TCP/UDP 且 IP/端口完整、端口 0–65535；无序端点键（`transport|ip:port|ip:port`）归并双向包，保留首包方向为 `Src→Dst`，累计 `WireLen`/包数并更新 `StartNS/EndNS`；无端口/非 TCP/UDP 跳过。
- `security/behavior.go` 规则（`ruleIDs` 注册 3 条，总数 45）：
  - 连接过滤：排除目的端口 `53/123/67/68/5353`；源和目的均为非公网（非法/私网/回环/链路本地/组播/未指定）跳过；按 `SrcIP|DstIP|DstPort` 分组并按起始时间排序。
  - 信标：≥8 个连接且相邻间隔全 >0、间隔中位数 ≥1 秒；计算间隔归一化 MAD（`median(|x-med|)/med`）与连接字节归一化 MAD；`beacon_regular`（High/c2，mT1071，`周期性信标回连`）：间隔离散度 ≤0.25 且字节离散度 ≤0.15；否则 `beacon_jitter`（Medium/c2，`抖动信标回连`）：间隔离散度 ≤0.75 且字节离散度 ≤0.15。告警 Count=连接数，实体为源/目的 IP，Filter=`ip.addr==src && ip.addr==dst && port==dport`。
  - 长连接 `long_connection`（Medium/c2，`长时间低流量连接`）：单连接 `EndNS-StartNS >= 300s`、`Bytes < 8 KiB` 且目的 IP 公网；Count=1，按连接起始时间生成唯一告警 ID。
- 测试：`TestBehaviorBeaconsAndLongConnection`（规则/抖动/长连接触发、字段/技术与过滤编译）、`TestBehaviorBoundariesAndExclusions`（7 连接、53 端口、内网互访、高字节离散度、299s、8KiB、内网长连接、空/非法连接）；`TestBuildConnectionFacts`（TCP 双向归并、源端口新连接、UDP 聚合、缺端口跳过）、`TestSecurityReportBeaconAndLongConnection`（真实插入 8 个 SYN + 一条 301 秒长连接行，报告触发两条告警且过滤正确）。
- 本阶段限制：TCP 不按 SYN 序号拆分同一四元组复用（源端口不同才视为新连接），无 SYN 中途接入按首包定方向；UDP 按 5 元组视为单连接；仅基于连接起始时间与总字节的启发式，不做包级时序/上下行业务语义判断；TCP 规则要求观测到客户端 SYN（`SynSeen`，避免把无握手单包 HTTP 夹具误判为信标），UDP 不要求 SYN；源/目的 IP 必须均可解析，否则跳过；非公网判定按 `netip` 全球单播并排除私网/回环/链路本地/组播；无持久化阈值配置；无鉴权。

#### 17.29.2 前端规则标签与第 25 个验收（`web/src`、`web/e2e`）

- `security.ts` 追加 `beacon_regular`/`beacon_jitter`/`long_connection`（`RULE_ORDER` 末尾，总 45；既有索引 9/41 不变）；`messages.ts` 增 3 对中英 `security.rule.*`；`securityWorkflow.test.ts`/`messages.test.ts` 更新断言。
- `fixtures.ts` 新增 `buildBeaconPcap()`（8 帧每秒一次到 `203.0.113.10:8443` 的 TCP SYN）；`acceptance.spec.ts` 新增第 25 个用例 `detect periodic beacon behavior`：上传 `beacon.pcap` 8 包 → 态势研判页唯一样式行含 `周期性信标回连`/`高危`/`T1071`；既有 24 个验收保留。

### 17.30 PacketLens 深度对标（P0-2）：HTTP/2 明文取证回灌（第 36 份计划）

本阶段把明文 h2c 与 TLS 解密 h2 流量接入既有取证管线：HTTP/2 解析器在保持原有帧/摘要/预览行为的前提下，额外保留有上限的请求/响应头与正文；`captureAnalysis` 对 HTTP/2 事务运行 `app.ExtractHTTPParts`，将凭据、敏感令牌、`Set-Cookie` 与响应文件（受限）回灌到凭据/文件/安全报告，并复用现有 4096 凭据/256 文件/8 MiB 文件上限。**不新增依赖，无数据库迁移**；既有 HTTP/1.1、协议提取、HTTP/2 报告顺序/上限/256 字节预览与 25 个 Playwright 验收保持不变（仅加强第 18 个 e2e）；无鉴权。

#### 17.30.1 HTTP/2 解析器头/正文保留与分片上限（`internal/http2`）

- `Transaction` 新增 `RequestHeaders/ResponseHeaders map[string]string`、`RequestBody/ResponseBody []byte`、`RequestTruncated/ResponseTruncated bool`；`streamState` 对应保存头/正文/截断标记、`reqEnded/respEnded` 与单流向头字节计数；`connectionParser` 增加单连接正文总预算与头字节预算计数。
- `addHeader`：归一化小写、跳过伪头（`:...`，伪头仍写入既有 Method/Scheme/Authority/Path/StatusCode），重复头逗号拼接（`cookie`/`set-cookie` 用 `; `）；保留头字节预算 `maxStreamHeaderBytes=64 KiB`/单流、`maxTotalHeaderBytes=512 KiB`/单连接，超限头字段直接丢弃。
- 正文保留上限 `maxBodyBytes=1 MiB`/单流、`maxTotalBodyBytes=8 MiB`/单连接：超限时保存可容纳前缀并标记 truncated，`RequestBodyLen/ResponseBodyLen` 仍统计完整长度；256 字节 ASCII 预览保持独立逻辑不变。
- 截断判定：只有当流内出现未完成帧（按 streamID 精确标记已有流）或 DATA/HEADERS 缺少 `END_STREAM` 且已有正文字节时才标记 `RequestTruncated/ResponseTruncated`；不使用连接级标记，避免一个被截断的复用流误伤已完成的其他流。
- 测试：`TestParseConnectionForensicsHeadersAndBodies` 验证请求/响应头 map 与正文；`TestParseConnectionBodyCaps` 验证 >1 MiB 响应仅保留 1 MiB 且截断标记正确，小请求不受影响；`TestParseConnectionIncompleteStreamsTruncated` 验证缺 END_STREAM、DATA 帧被截断、请求缺 END_STREAM 与已完成复用流不受后续截断影响；`TestParseConnectionHeaderByteCap` 验证重复头受 64 KiB 单流预算约束。

#### 17.30.2 存储回灌与安全告警（`internal/store`）

- `parseHTTP2Flows(flows, keyStore, limit)` 抽取既有 HTTP/2 流量重建逻辑并携带 `firstSeq/flowIndex/firstTSNs/lastTSNs/h2`；`HTTP2Report` 复用该函数后排序/摘要/分页，行为与上限（65536）不变。
- `captureHasHTTP2Candidate` 在无密钥且无协议端口时检测 `service='http'` 或 TCP 80/443/8080/8443 且 `payload_len>0` 的候选包，触发重组。
- `captureAnalysis` 对每个 `http2Item` 调用 `extractHTTP2Analysis`：
  - 请求方向：`ExtractHTTPParts(RequestHeaders, RequestBody, Path, true)` 提取 Basic/Bearer/Digest/API Key/Cookie/表单/JSON 参数/敏感令牌，`Encrypted` 按 h2c/TLS 标记，序号 `firstSeq+flowIndex*2`（按连接内事务序号，与 HTTP/1 一致，重置于每条流）。
  - 响应方向：`ExtractHTTPParts(ResponseHeaders, ResponseBody, Path, false)` 提取 Set-Cookie/敏感令牌与响应文件（≤1 MiB）；`ResponseTruncated` 时不落文件但仍提取凭据。
  - 合并使用既有 `addCredential`/`addFile` 预算；文件来源 `http`，Encrypted 与连接一致。
- 测试：`TestHTTP2ForensicsBackfill`（h2c 与 TLS h2 两子用例：Basic/Cookie/API Key/JSON/Set-Cookie 凭据及 Encrypted 标记、`payload.exe` 文件下载、`suspicious_file` 过滤 `http`/`tls` 与 `cleartext_credentials` 告警）、`TestHTTP2ForensicsSkipsTruncatedResponseFile`（>1 MiB 响应不落文件但仍提取 Set-Cookie）、`TestHTTP2ForensicsMissingEndStreamSkipsFile`（缺 END_STREAM 响应不落文件）、`TestHTTP2ForensicsPerFlowSequence`（多流序号按流重置）、`TestHTTP2ForensicsCompletedStreamKeepsFileWhenAnotherCut`（复用流个别截断不影响已完成流落文件）；既有 HTTP/2/安全/协议测试回归。
- 本阶段限制：HTTP/2 候选检测仅标准端口/service=http，非标准端口直连 h2c 不保证；正文仅保存前缀且不做 gzip/deflate 解压；文件取原文（未解压），响应截断或缺少 END_STREAM 不落文件；HTTP/2 凭据/文件序号按流内事务序号与流首末时间近似合成；头 map 受单流 64 KiB/单连接 512 KiB 预算约束（超限头字段丢弃，不标记正文截断）；每连接正文预算独立；无缓存/无鉴权。

#### 17.30.3 HTTP/2 夹具与 e2e（`web/e2e`）

- `buildHTTP2Pcap()`：h2c 请求添加 `authorization: Basic YWxpY2U6c2VjcmV0`、`cookie: session=h2-cookie`；h2c 响应添加 `set-cookie: sid=h2-set` 与 `content-disposition: attachment; filename="h2-plain.txt"`；TLS h2 响应添加 `filename="h2-secure.txt"` 附件头。
- 第 18 个 e2e 导入密钥后追加：凭据页含 `HTTP Basic`/`alice`/`secret`/`HTTP Set-Cookie`/`sid=h2-set`；文件页 2 行含 `h2-plain.txt` 与 `h2-secure.txt`；既有 25 个验收保留。

### 17.31 PacketLens 深度对标（P0-3a）：指标人工裁决（第 37 份计划）

本阶段为捕获级指标增加分析员人工裁决：按 `(capture_id, kind, value)` 持久化 `benign/suspicious/malicious` 与备注，在 `IntelReport` 的自动评分后覆盖分级/评分并追加 `analyst_*` 信号；前端情报页提供裁决列与设置/清除弹窗，不新增路由或 e2e 编号。**不新增依赖；新增迁移 011**；既有 25 个 Playwright 验收与 Vitest 25/98 保留（仅追加断言）；无鉴权。

#### 17.31.1 裁决存储与报告覆盖（`internal/model`、`internal/store`）

- 迁移 `011_intel_verdicts.sql` 创建 `capture_intel_verdicts(capture_id, kind, value, verdict, note, updated_at_ns)`，主键 `(capture_id, kind, value)`、`WITHOUT ROWID`、`capture_id` 外键 `ON DELETE CASCADE`；`StartCapture` 清空表；`store_test.go` 表清单与迁移数更新为 11。
- `model.IntelIndicator` 增加 `verdict`/`verdict_note`；新增 `IntelVerdict`、`IntelVerdictBenign/Suspicious/Malicious` 与 `ValidIntelVerdict`。
- `Store.SetIntelVerdict(ctx, captureID, kind, value, verdict, note)`：归一化 kind/verdict 小写、value/note 去空白；kind 须属于 `intel.Kind*`（ip/domain/url/hash/ja3/ja4/file/cert），value 非空且 ≤512 字节，note ≤2000 字节，verdict 为空或合法三值；校验捕获存在（`ErrNotFound`）；空 verdict 删除记录，否则 upsert（value 以小写存储，匹配键 `kind+"\x00"+lower(value)`）。
- `IntelReport` 加载裁决映射，在 allowlist/internal 自动覆盖之后套用：`malicious`→level `critical`/score 100/confidence 95 + `analyst_malicious`；`suspicious`→`high`/80/85 + `analyst_suspicious`；`benign`→`benign`/0/100 + `analyst_benign`；保留 `Verdict`/`VerdictNote`；`intelLevelRank` 增加 `benign`。
- 测试：`TestIntelVerdicts` 覆盖设置/覆盖/清除、非法输入与缺失捕获、对白名单与内网指标的覆盖、信号与备注透传。

#### 17.31.2 PATCH API（`internal/api`）

- `PATCH /api/v1/captures/{id}/intel/verdicts`：JSON `{kind, value, verdict, note}`；校验规则与 store 一致（非法 kind/value/note/verdict 返回 400）；成功 200 返回 `model.IntelVerdict`；不存在捕获 404；方法表登记 `PATCH`。
- 测试：`TestIntelVerdictEndpoint` 覆盖成功保存与报告反映、清除恢复、400 校验、404 与错误方法。

#### 17.31.3 前端裁决工作流与 e2e（`web/src`、`web/e2e`）

- `types.ts` 增加 `verdict/verdict_note` 与 `IntelVerdict`；`api/intel.ts` 增加 `IntelLevelFilter` 的 `benign`、`IntelVerdictValue` 与 `setIntelVerdict`（复用 `apiPatch`）。
- `lib/intel.ts` 增加 `benign` 级别映射/顺序/颜色（lime）、`intelVerdictLabel`（空裁决显示 `无裁决`）、`intelVerdictColor`、`intelVerdictOptions`（`''/benign/suspicious/malicious`）；`messages.ts` 增加中英 `intel.level.benign`、`intel.col.verdict` 与 `intel.verdict.*` 共 13 键。
- Intel 页增加“人工裁决”列与设置按钮、裁决 Modal（Select + 备注 TextArea + 保存/取消），保存后失效 `['intel', captureId]` 查询刷新；信号列同时展示 `verdict_note`；表格横向滚动 1550。
- 第 23 个 e2e（`score indicators with local IoC, allowlist and GeoIP`）追加：对白名单 `10.0.0.1` 设置恶意裁决并填写备注 → 行显示 恶意/严重/备注；清除裁决 → 恢复 白名单；既有 25 个验收保留。

#### 17.31.4 本阶段限制

- 裁决仅按捕获隔离，不跨捕获共享；只有指标粒度的三档裁决与备注，无自定义分数/自由文本裁决；裁决不会改变原始指标证据或 allowlist 库内容，只影响该捕获 `IntelReport` 输出；无审计事件记录；无鉴权。
- 清除裁决的 PATCH 响应 `updated_at` 为零值（JSON `null`），前端 TS 类型当前声明为 `string`；备注前端 `maxLength` 按 UTF-16 字符计，而后端按 2000 UTF-8 字节校验，超长中文备注会返回 400；store 与 API 各自维护一份 kind 白名单，后续新增指标类型需同步。

### 17.32 PacketLens 深度对标（P0-3b）：证据清单导出（第 38 份计划）

本阶段新增版本化证据清单导出（`acapa-evidence-manifest/1`），把捕获/提取文件/证书的 SHA-256、告警、资产、IoC、人工裁决、案件与抑制规则以及列表截断与披露限制汇总为可验证快照，提供 JSON 与 Markdown 两种格式并接入报告页与既有导出验收。**不新增依赖，无数据库迁移**（读取既有 011 裁决表）；既有 8 种报告导出格式、25 个 Playwright 验收与 Vitest 25/98 保留（仅扩展第 16 个 e2e 与报告格式列表）；无鉴权。

#### 17.32.1 清单结构（`internal/model`）

- `EvidenceManifestSchema = "acapa-evidence-manifest/1"`；`EvidenceManifest{Schema, GeneratedAt, Tool{Name,Version}, Capture, Counts, Alerts, Assets, IoCs, Files, Certificates, Cases, Suppressions, Verdicts, Limits}`。
- `EvidenceCapture` 记录捕获 ID/名称/文件名/状态/格式/链路层/大小/SHA-256/包数/字节数/时长/首末时间戳/创建与起止时间；`EvidenceCounts` 记录包/字节/告警分级计数/已抑制/资产/IoC/文件数/文件字节/凭据数/含密码/含令牌/证书/案件/抑制/裁决计数。
- `EvidenceAlert` 含 ID/规则/标题/级别/分类/ATT&CK/战术/杀伤链/状态/计数/证据包/过滤/实体/首末时间/备注；`EvidenceFile` 与 `EvidenceCertificate` 仅含元数据与 SHA-256（不含文件字节、DER）；`EvidenceCase`、`Suppression`、`IntelVerdict` 复用既有结构。
- `EvidenceLimits` 记录告警/文件/证书/凭据的返回数与总数、`truncated` 与中文 `notes`。

#### 17.32.2 清单组装与限制（`internal/store`）

- `Store.CaptureManifest(ctx, captureID)` 复用 `CaptureReport`，并通过 `captureIntelVerdicts` 只读查询 `capture_intel_verdicts`（按 `updated_at_ns DESC, kind, value` 排序）填入 `Verdicts`；工具版本取 `debug.ReadBuildInfo` 主模块版本（空则 `dev`）。
- 严禁泄露凭据明文与文件字节：清单不含凭据对象，仅 `Counts.Credentials/CredentialPasswords/CredentialTokens`；`notes` 固定三条中文说明（凭据仅计数、文件/证书仅指纹、报告上限与 `truncated` 语义）。
- `limits.truncated` 在任一数据集返回数小于总数时为 true；所有空列表初始化为空切片 `[]`（JSON 非 `null`）；缺失捕获返回 `ErrNotFound`。
- 测试：`TestCaptureManifestStore` 覆盖 schema/工具/捕获 SHA-256、计数、告警状态与备注、文件 SHA-256、裁决、案件 AlertIDs、空捕获切片与缺失捕获错误。

#### 17.32.3 渲染与导出（`internal/report`、`internal/api`）

- `report.ManifestJSON` 缩进编码并追加换行；`report.ManifestMarkdown` 输出 `# 证据清单：<捕获名>`，依次包含基本信息、证据边界与限制（计数、返回/总数表、限制说明）、告警、资产与 IoC、文件哈希、证书指纹、人工裁决、案件与抑制规则表格；复用 `mdInline/mdTable` 转义 `|` 与单行化输入，空列表渲染 `_无记录_`。
- `GET /api/v1/captures/{id}/report/export` 新增 `format=manifest`（`capture-<id>-manifest.json`，`application/json; charset=utf-8`）与 `format=manifestmd`（`capture-<id>-manifest.md`，`text/markdown; charset=utf-8`）；格式参数小写归一化，响应带 `X-Content-Type-Options: nosniff` 与附件文件名；非法格式错误信息追加列出 `manifest`/`manifestmd`。
- 测试：`TestManifestJSONRoundTrip`（schema/哈希/无明文密码/空结构）、`TestManifestMarkdown`（各章节/转义/空表）、`TestReportEndpointAndExports`（新增两种格式的内容类型/文件名/nosniff/JSON 字段与 Markdown 关键内容，保持既有 8 种格式断言）。

#### 17.32.4 前端与 e2e（`web/src`、`web/e2e`）

- `api/report.ts` `ReportFormat` 增加 `manifest`/`manifestmd`；`lib/report.ts` 在格式列表末尾追加 `导出证据清单` 与 `导出清单 Markdown`；`messages.ts` 增 4 对中英 `report.format.manifest*` 文案；`report.test.ts`/`messages.test.ts` 更新顺序、标签、URL 与翻译断言。
- 既有 e2e `export analysis report in all formats` 在资产 CSV 后追加下载 `导出证据清单` 与 `导出清单 Markdown`：校验文件名、schema、捕获与文件 SHA-256 一致、告警数 9/文件 1/凭据计数 1、裁决为空数组、限制说明非空且未截断、JSON 不含 `credentials` 对象，Markdown 含 `# 证据清单：report.pcap`/schema/捕获哈希/`payload.exe`；既有 25 个验收保留。

#### 17.32.5 本阶段限制

- 清单不包含凭据明文、文件字节、数据包负载或证书 DER，需结合对应导出/下载接口核验；资产/IoC 为既有安全报告的派生列表；清单沿用报告上限（告警 1000，文件/证书/凭据各 100），超出时通过 `limits.truncated` 与指示获取完整列表；不支持签名/时间戳机构（TSA）或外部锚定；无审计事件；无鉴权。

### 17.33 PacketLens 深度对标（P1-1）：原生 MMDB GeoIP/ASN（第 39 份计划）

本阶段实现纯 Go 的 MaxMind DB（`.mmdb`）读取与上传：支持 Country/City 与 ASN 数据库，持久化原始 MMDB 字节并在主机清单/威胁情报中补充国家、国家代码、ASN 与组织，同时保持既有 CSV GeoIP 库逐字段优先与情报页 MMDB 上传/计数展示。**不新增依赖；新增迁移 012**；既有 25 个 Playwright 验收与 Vitest 25/98 保留（扩展情报页用例）；无鉴权。

#### 17.33.1 MMDB 解析与 GeoDB 合并（`internal/intel`、`internal/testpackets`）

- `ParseMMDB(data) (*MMDB, error)`：在文件末尾 128 KiB 窗口查找 `\xab\xcd\xefMaxMind.com` 元数据标记，解码 metadata map 并校验 `record_size ∈ {24,28,32}`、`ip_version ∈ {4,6}`、`node_count > 0` 与搜索树不越过数据段；`Metadata()` 返回数据库类型/IP 版本/记录位宽/节点数/构建时间；`Kind()` 将 ASN/ISP/Organization 数据库归为 `asn`，其余归为 `country`。
- 数据段解码器支持字符串、字节、uint16/32/64、int32、uint128（按声明长度 0–16 字节消费）、布尔、double/float、map、array、container、end marker 与 4 种大小（11/19/27/32 位）指针（基址 0/2048/526336/0，相对数据段起点），限制嵌套深度 32、集合元素上限 100000、单次解码步数预算（元数据 100000、Lookup 4096）并检查边界与循环；`Lookup` 按数据偏移缓存叶子记录（最多 100000 条，互斥保护）。查找遍历 IPv4（或 IPv6 数据库中的 IPv4 映射 96 位零前缀）与 IPv6 位路径；从 `country`/`registered_country`/`represented_country` 提取 `iso_code` 与英文名，从 `autonomous_system_number`/`autonomous_system_organization` 提取 `AS<n>` 与组织。
- `GeoDB.WithMMDB(country, asn)`：CSV 最长前缀条目逐字段优先，MMDB 只补齐缺失字段（国家字段来自 Country DB，ASN/Org 来自 ASN DB）；无 CSV 时两者合并；`Lookup` 无匹配返回 false。
- `internal/testpackets/mmdb.go` `BuildMMDB(ipVersion, databaseType, entries)` 生成最小 24 位记录 MMDB 夹具（支持 /16、/24 嵌套与 IPv6），供 intel/store/api/e2e 测试复用。

#### 17.33.2 存储、Geo 富化与上传 API（`internal/store`、`internal/model`、`internal/api`）

- 迁移 `012_intel_mmdb.sql`：`intel_mmdb(kind TEXT PRIMARY KEY, filename, sha256, database_type, build_epoch, imported_at, data BLOB) WITHOUT ROWID`；`schema_migrations` 为 12。
- `Store.ImportMMDB(ctx, filename, data)` 校验并解析 MMDB，文件名去空白、空则 `import.mmdb`、>255 字节报错；按 `db.Kind()` 覆盖同类型数据库（保留 Country 与 ASN 各一份）；返回 `IntelImportResult{Imported:1, Skipped:0, Total:<MMDB 总数>}`；非法 MMDB 返回错误不改库。
- `loadMMDBs` 读取并解析已存数据库；`loadGeoDB` 组合 CSV 与 MMDB，供 `IntelReport`、`HostStats` 与 `geoDB` 共用；`IntelLibraries` 增加 `mmdb` 计数（`geoip` 仍为 CSV 条目数）；`ClearGeoIP` 在事务内清空 `intel_geo` 与 `intel_mmdb`。
- `POST /api/v1/intel/mmdb?filename=<name>` 接收原始 `application/octet-stream`（32 MiB 上限）：空体/非法 MMDB/超长文件名 400 `bad_request`，超限 413 `payload_too_large`，成功 200 返回 `IntelImportResult`（未传 filename 默认 `import.mmdb`）；`GET` 返回 405；路由方法表登记 `POST`。
- 测试：`TestParseMMDBCountryAndASN`、`TestParseMMDBIPv6`、`TestGeoDBWithMMDBMerge`、`TestParseMMDBInvalidInputs`、`TestMMDBPointerDecode`、`TestMMDBRecordSizes`、`TestMMDBDecodeBudget`、`TestMMDBShortUint128`、`TestImportMMDBAndGeoEnrichment`（含 CSV 覆盖/清理后撤销富化）、`TestIntelMMDBEndpoint`。

#### 17.33.3 前端上传与 e2e（`web/src`、`web/e2e`）

- `client.ts` 增加 `apiUploadFile<T>(path, file)`（raw POST `application/octet-stream`，复用 `parseError`）；`api/intel.ts` 增加 `uploadIntelMMDB(file)`（query 携带 `filename`）；`IntelLibraries` 增加 `mmdb`。
- 情报页在“导入 GeoIP”旁增加“导入 MMDB”按钮与隐藏 `<input type="file" accept=".mmdb">`，上传中按钮 loading，成功后提示并失效 `['intel', id]`/`['hosts', id]` 查询；库计数行追加 `MMDB 库: N 个数据库`；`messages.ts` 增中英 `intel.libraries.mmdb/mmdbCount` 与 `intel.import.mmdb`。
- `fixtures.ts` 增加 `buildMMDBCountry()`/`buildMMDBASN()`（内嵌最小 MMDB base64，将 `93.184.216.0/24` 映射为 `Testland/TL` 与 `AS64512/MMDB Org`）；既有 `score indicators with local IoC, allowlist and GeoIP` 用例在导入 CSV GeoIP 后上传两个 MMDB，断言情报行出现 `Testland`/`AS64512`/`MMDB Org`、库计数显示 `2 个数据库`，主机清单页展示 `Testland` 与 `MMDB Org`；既有 25 个验收保留。

#### 17.33.4 本阶段限制

- 仅提取国家/国家代码与 ASN/组织，不提取城市/经纬度/时区/网络类型；数据库需手动上传 `.mmdb`，不自动下载/更新 MaxMind 数据；原始文件整块存入 SQLite（每类仅保留最新一份），单次上传上限 32 MiB；元数据指针/自定义类型未覆盖，非 Country/City/ASN 类型默认按 country 处理；`ClearGeoIP` 同时清空 CSV 与 MMDB；无审计事件；无鉴权。

### 17.34 PacketLens 深度对标（P1-2）：TLS JA3S 与 PQC/国密元数据（第 40 份计划）

本阶段补全 TLS 指纹与算法识别元数据：为 ServerHello 计算 JA3S 并解析 key_share 选定组，保留 ClientHello 的支持组与签名算法，识别 ML-KEM/ML-DSA/SLH-DSA 等 PQC 以及 SM2/SM3/SM4 国密编码，在 TLS 会话/摘要/报告与前端 TLS 页展示 `JA3S`、密钥交换与 `PQC`/`国密` 标记，新增第 26 个 Playwright 验收。**不新增依赖；新增迁移 013**；既有 TLS 规则、解密、JA3/JA4 与 25 个验收保留；无鉴权。

#### 17.34.1 算法编码表与 JA3S 解析（`internal/app`、`internal/model`）

- `app.TLSGroupName(code)` 映射常见组与 PQC/国密组名（如 `0x11EC X25519MLKEM768`、`0x0029 curveSM2`、`0x11EE curveSM2MLKEM768`、`0x0200–0x0202 MLKEM*`、`0x11E9–0x11EF` 混合组、`0x6399/0x639A` Kyber 草案），未知回退 `0x%04x`。
- `app.TLSCryptoFlags(msg) (pqc, sm)`：PQC 由组 `0x0200–0x0202/0x11E9–0x11EF/0x6399/0x639A`、签名 `0x0904–0x0906 ML-DSA-*` 与 `0x0911–0x091C SLH-DSA-*`、key_exchange 名称判断；国密由组 `0x0029/0x11EE`、套件 `0x00C6 TLS_SM4_GCM_SM3`/`0x00C7 TLS_SM4_CCM_SM3`、签名 `0x0708 sm2sig_sm3` 与 selected_cipher/key_exchange 判断。
- `parseHelloBody` 解析扩展 51 key_share（ServerHello 取前 2 字节组）；`parseClientHello` 填充 `SupportedGroups`/`SignatureAlgorithms`（非 nil 数组）；`parseServerHello` 计算 `JA3S = md5("legacyVersion,cipher,extTypes-…")`（跳过 GREASE）并设置 `KeyExchange = TLSGroupName(group)`。
- `model.TLSMessage` 增加 `ja3s/supported_groups/signature_algorithms/key_exchange`；`TLSSession` 增加 `ja3s/key_exchange/pqc_support/sm_support`；`TLSSummary` 增加 `pqc_sessions/sm_sessions`。
- 测试：`TestParseTLSJA3SAndCryptoMetadata` 覆盖 supported_groups/signature_algorithms、纯 ServerHello JA3S `5bd19e3cf824f32070b4f1e664826f7f`、带 key_share 的 JA3S `79ef0059b73c5a00859414ff4a314461` 与 `X25519MLKEM768`、11 组 PQC/国密/经典标志用例与未知组名回退。

#### 17.34.2 持久化、报告与摘要（`internal/store`、`internal/report`）

- 迁移 `013_tls_ja3s_pqc.sql` 为 `capture_tls_messages` 增加 `ja3s TEXT`、`supported_groups TEXT DEFAULT '[]'`、`signature_algorithms TEXT DEFAULT '[]'`、`key_exchange TEXT`；`schema_migrations` 为 13。
- `facts.go` 写入上述列（数组 JSON 编码，nil 存 `[]`）；`TLSReport` 读取并解码，按 ClientHello/ServerHello 两侧 `TLSCryptoFlags` 取或生成会话 `pqc_support/sm_support`、`JA3S` 与 `KeyExchange`，同时累计 `Summary.PQCSessions/SMSessions`；缺失/空 JSON 解码为空数组。
- 报告 Markdown/HTML TLS 会话表增加 `JA3S`、`密钥交换`、`算法特性` 列（`PQC`/`国密` 逗号分隔）。
- 测试：`TestTLSReportJA3SAndCryptoFlags` 插入 PQC、国密与经典三组会话，校验会话字段、摘要计数 `PQC=1/SM=1`；`TestReportMarkdown` 校验新列与 `| PQC |` 输出。

#### 17.34.3 前端展示与第 26 个验收（`web/src`、`web/e2e`）

- `types.ts` 为 `TLSSession`/`TLSSummary` 增加新字段；AppTLS 表格增加 `JA3S`、`密钥交换`、`算法特性` 列（紫色 `PQC`、金色 `国密` Tag，无标记显示 `—`）与 `PQC 握手`/`国密握手` KPI；`messages.ts` 增加中英 `app.tls.kpi.pqc/sm`、`app.tls.col.keyExchange/crypto`、`app.tls.tag.pqc/sm`；`app.test.ts`/`messages.test.ts` 更新夹具与断言。
- `fixtures.ts` 新增 `buildTLSCryptoPcap()`（4 帧两条 TLS 1.3 握手：`pqc.example` 组 `0x11EC`、签名 `0x0904`、套件 `0x1302`、服务端 key_share `0x11EC`；`sm.example` 套件 `0x00C6`、组 `0x0029`、签名 `0x0708`、服务端 key_share `0x0029`）。
- 第 26 个验收 `detect PQC and ShangMi TLS handshakes`：上传 `tls-crypto.pcap`（4 包）→ TLS 页 KPI 含 `PQC 握手`/`国密握手`、2 行会话；`pqc.example` 行含 `X25519MLKEM768`/`PQC`/JA3S `15af977ce25de452b96affa2addb1036`；`sm.example` 行含 `curveSM2`/`国密`/`0x00c6`/JA3S `5d6883ba3e9763ab4fd750f5ca55e50c`；既有 25 个验收保留。

#### 17.34.4 本阶段限制

- 仅识别 IANA/RFC 8998 列出的 PQC/国密编码，不覆盖未注册私有套件、客户端 key_share 组列表或国密 TLS 1.2 私有 `0xE0xx` 套件；JA3S 使用旧 JA3 规范（MD5、legacy_version）；不验证服务端签名/`supported_versions` 协商一致性；不解密时仅能基于握手字段识别，不解析证书中的 SM2/ML-DSA 公钥；无告警规则变更；无鉴权。编码表在 `tls_algo.go` 的名字表、code 判断与名字判断中存在重复条目，新增编码需同步三处；升级测试未插入 pre-013 TLS 消息验证默认列值，JA3S 的 GREASE 跳过未单独断言。

### 17.35 PacketLens 深度对标（P1-3）：高级抑制规则（第 41 份计划）

本阶段把每捕获告警抑制从“规则 + 实体精确值”扩展为可选择匹配方式（实体、CIDR、域名后缀、端口/端口段、协议）与可选过期时间的规则；匹配在 `security.Report` 内基于当前 UTC 时间评估，前端安全页新增匹配方式/过期时间输入与展示列，并扩展既有 Playwright 抑制工作流验收。**不新增依赖；新增迁移 014**；既有 `CreateSuppression`、entity 抑制、triage/case/audit 行为与 26 个验收保留（扩展既有用例）；无鉴权。

#### 17.35.1 模型、规范化与匹配（`internal/model`、`internal/security`）

- `model.Suppression` 增加 `MatchType string json:"match_type"`（默认 `entity`）与 `ExpiresAt *NanoTime json:"expires_at"`；常量 `SuppressionMatchEntity/CIDR/DomainSuffix/Port/Protocol`。
- `security.NormalizeSuppression(matchType, value)`：`entity` 去空白、≤512 字节允许空值（整条规则）；`cidr` 接受 CIDR 或单个 IP 并规范化为 masked 前缀（IPv4/IPv6）；`domain_suffix` 小写、去 `*.`/前导点/尾点、允许点分标签且 ≤253 字节；`port` 支持 `1–65535` 单端口或 `a-b`（a≤b），规范化为无空格形式；`protocol` 小写匹配 `[a-z][a-z0-9_-]{0,15}`；非法类型/值返回错误。
- 匹配顺序与语义：先比较 `RuleID`；若 `ExpiresAt` 非空且 `now >= ExpiresAt`（UTC）则不抑制；`entity` 空值全匹配否则忽略大小写匹配任一告警实体值；`cidr` 对可解析 IP 实体做 `Prefix.Contains`；`domain_suffix` 对实体去尾点小写后相等或以 `.suffix` 结尾；`port` 从 `alert.Filter` 提取 `(tcp.|udp.)?port==N` 或 `kind=port` 实体后判断端口/区间；`protocol` 将 `alert.Filter` 按 `&&`/`||`/括号/`!` 分词后比较 token 等于协议或以 `协议.` 开头；未知 `match_type` 不匹配。
- `security.Report` 使用 `time.Now().UTC()` 传入 `suppressedBy`，既有规则与摘要计数逻辑不变。
- 测试：`TestNormalizeSuppression`（合法/非法表）、`TestAdvancedSuppressionMatching`（五类匹配命中/未命中、域名后缀边界、过期、未知类型、规则不匹配）。

#### 17.35.2 存储、迁移与 API（`internal/store`、`internal/api`）

- 迁移 `014_suppression_advanced.sql`：为 `capture_suppressions` 增加 `match_type TEXT NOT NULL DEFAULT 'entity'`、`expires_at_ns INTEGER NOT NULL DEFAULT 0`，DROP 旧唯一索引并重建 `(capture_id, rule_id, match_type, value)` 唯一索引；`schema_migrations` 为 14。
- `Store.CreateSuppressionRule(ctx,captureID,ruleID,matchType,value,note,expiresAt)` 校验规则与规范化、note ≤1000 字节，按新唯一键 upsert `note/expires_at_ns`，回读完整字段并写审计（entity 保持 `value=<v>`，其他类型 `match_type=<t> value=<v>`）；既有 `CreateSuppression` 委托保持兼容；`loadSecuritySuppressions` 读取新列、旧空 `match_type` 归一为 `entity`、`expires_at_ns>0` 转 `*NanoTime`。
- POST `/api/v1/captures/{id}/security/suppressions` 请求新增 `match_type`、`expires_at`（RFC3339/null），调用 `NormalizeSuppression` 并将错误映射为 400 `bad_request`；保存后返回含 `match_type`/`expires_at` 的 `Suppression`。
- 测试：`TestAdvancedSuppressionStore`（CIDR 抑制/过期过去不抑制/更新未来生效/非法类型与 CIDR/域名后缀字段回读）、`TestAdvancedSuppressionEndpoint`（POST 规范化与 201、报告抑制计数、列表字段、非法 match_type/CIDR/端口/域名后缀/expires_at 400）。

#### 17.35.3 前端表单/列展示与 e2e 扩展（`web/src`、`web/e2e`）

- `types.ts` `Suppression` 增加 `match_type`/`expires_at`；`api/security.ts` `createSuppression` 选项增加字段；`lib/security.ts` 新增 `SuppressionMatchType`、`suppressionMatchOptions(lang)`、`suppressionMatchLabel(value,lang)`；`messages.ts` 增中英匹配类型/占位符/过期时间/列文案键；`security.test.ts`/`messages.test.ts` 更新断言。
- Security 页新增状态 `suppressionMatchType`（默认 `entity`）与 `suppressionExpires`；表单在规则 Select 后新增匹配方式 Select（aria-label 匹配方式）、值输入占位符随匹配方式切换、过期时间 Input（RFC3339 可选）；upsert 判重含 match_type，提交 `match_type` 与 `expires_at`（空为 null）并重置；表格新增“匹配方式”与“过期时间”列（无过期显示 `永不过期`），横向滚动 1100。
- 既有 `triage alerts and manage suppression rules` 中文/英文用例将规则下拉选择器改为 `.ant-select.first()`（适配第二个匹配方式 Select），中文用例追加高级抑制：选择 `端口扫描嫌疑` + `CIDR` + `10.0.0.0/8` + 过期 `2099-01-01T00:00:00Z` + 备注，断言行显示 `CIDR`/`10.0.0.0/8`/`2099-01-01`，告警队列 9→8、已抑制 1；Playwright 26 个用例保留。

#### 17.35.4 本阶段限制

- 端口/协议匹配基于告警 `Filter` 文本解析（`(tcp.|udp.)?port==N` 与过滤器 token 前缀）而非包级五元组；不解析过滤器中的端口区间表达式；`domain_suffix` 仅匹配 `kind=domain` 的告警实体，不匹配标题/URL 主机以外的派生字段；过期时间必须在 `1970-01-01T00:00:00Z` 之后且不晚于 `2262-04-11T23:47:16Z`，无定时清理/自动删除，仅匹配时判定；无时区本地输入（要求 RFC3339，UTC 推荐）；无迁移回填 `match_type`（旧行默认 entity）；IPv4 映射 CIDR 归一为 IPv4 前缀；无审计查看新字段展示；无鉴权。

### 17.36 PacketLens 深度对标（P2）：协议树扩展（第 42 份计划）

本阶段按 P2 清单扩展协议树覆盖（不做性能优化）：为 gopacket 仅留作载荷的 QUIC、SMB、MQTT、MySQL、PostgreSQL、Syslog、NBNS 以及 FTP/SMTP/POP3/IMAP/IRC/Redis 行协议增加识别层、字段解码、服务名与 Info 摘要，前端无需业务改动并新增第 27 个 Playwright 验收。**不新增依赖，无数据库迁移**；既有协议解码与服务映射保持兼容；无鉴权。

#### 17.36.1 新层类型、检测与解码器（`internal/prototree`）

- `app_extra.go` 定义新层类型（从 `3100` 起）：`LayerTypeQUIC/SMB/MQTT/MySQL/PostgreSQL/Syslog/NBNS/FTP/SMTP/POP3/IMAP/IRC/Redis` 与同名构造器；`extraTCPLayer/extraUDPLayer` 仅在既定端口且载荷特征成立时返回层，否则保持 `Data`。
- 检测规则：TCP 445/139 SMB（NetBIOS 长度前缀或直接 `\xfeSMB`/`\xffSMB`）、1883 MQTT（类型 1–14 且剩余长度 varint 合法）、3306 MySQL（3 字节小端长度 ≤ 剩余载荷）、5432 PostgreSQL（Startup 3.0/SSLRequest 或 `[A-Z]` 消息长度合法）、21 FTP / 25、587 SMTP / 110 POP3 / 143 IMAP / 6667 IRC / 6379 Redis 可打印行（Redis 另接受 `*N` 数组）；UDP 443/8443 QUIC（长头版本非零或短头固定位 `0x40`）、514 Syslog（`<数字>` PRI）、137 NBNS（≥12 字节）。
- 解码器（`builder` 字段，带上限/边界检查）：QUIC 头形式/版本/DCID/SCID；SMB NetBIOS 长度/协议 ID/状态/SMB2 命令与消息 ID；MQTT 类型/标志/剩余长度/CONNECT 协议名与等级/PUBLISH 主题；MySQL 长度/序列/命令（COM_QUERY 等/Handshake）；PostgreSQL Startup/SSLRequest/消息类型/Query；Syslog 优先级/设施/严重级别/消息；NBNS 事务/标志/查询名；行协议首行/命令。
- Info 摘要：`QUIC Long Header, Version 0x%08x`/`QUIC Short Header`、`SMB2 <Command> (0x%08x)`/`SMB1`、`MQTT CONNECT`/`MQTT PUBLISH <topic>`/`MQTT <TYPE>`、`MySQL <label>`、`PostgreSQL Startup|SSLRequest|Query: <text>|<message>`、`Syslog [<severity>] <text>`、`NBNS Query <name>`/`NBNS Response`、`<FTP|SMTP|POP3|IMAP|IRC|Redis> <first line>`；对应缩写加入 `ownSummary`。
- `applayers.go` 在 TLS/HTTP/mDNS 判定后调用额外检测；`names.go` 注册显示名/短名/缩写（如 `pgsql`、`nbns`）。

#### 17.36.2 服务映射与测试（`internal/decode`、`internal/prototree`）

- `decode/facts.go` `serviceLayers` 增加 13 个新层对应服务名（`quic/smb/mqtt/mysql/postgresql/syslog/nbns/ftp/smtp/pop3/imap/irc/redis`）；`servicePorts` 137 改为 `nbns`，新增 587 `smtp`、1883 `mqtt`、6667 `irc`；既有 53/5353/80/443 等映射不变。
- 测试：`TestApplicationLayersExtraProtocols`（13 种协议层识别 + 5 类同端口非协议字节不误判）、`TestExtraApplicationProtocols`（16 个协议/方向用例的 Protocol/Service/Layers/Info 与 MQTT/非 QUIC 边界）；既有 prototree/decode 测试与 fuzz 全部保留。

#### 17.36.3 夹具与第 27 个验收（`web/e2e`）

- `fixtures.ts` 新增 `buildExtraProtocolsPcap()`（8 帧：QUIC UDP/443 长头、SMB2 TCP/445 NetBIOS、MQTT CONNECT TCP/1883、MySQL COM_QUERY TCP/3306、PostgreSQL Startup TCP/5432、Syslog UDP/514、NBNS Query UDP/137、FTP USER TCP/21）。
- 第 27 个验收 `decode additional application protocols in packet list and tree`：上传 `extra-protocols.pcap`（8 包）→ 数据包页 8 行包含 8 个协议名及固定 Info；点击 `MQTT CONNECT` 行进入包详情，协议树显示 `MQTT`、`Packet Type: CONNECT`、`Remaining Length: 14`；既有 26 个验收保留。

#### 17.36.4 本阶段限制

- 仅按固定端口与首段载荷启发式识别，不处理非标准端口、TCP 分片重组后的跨段消息或 TLS 加密内容；MySQL/PostgreSQL/SMB2（仅 SMB2 头部/命令级字段，含小端状态/命令与完整命令表；SMB1 仅识别魔数）不解析完整会话、认证或文件内容；MQTT 仅解析固定头与 CONNECT/PUBLISH 基础字段；QUIC 不解密/不解析帧与加密载荷；NBNS 支持标准 32 字符 NetBIOS 半字节编码名与长度标签回退；Redis 仅首行摘要；行协议仅首行（可打印行最多 512 字节）；PostgreSQL 支持 5 字节短消息与 Startup/SSLRequest/Query；新增协议不产生凭据/文件/安全告警；按 P2 要求不做性能优化（逐包反射/字段构建保持现状）；无鉴权。


### 17.37 前端响应式全屏工作台布局（页面布局优化）

本阶段参考 PacketLens 的紧凑深色工作台，移除页面 1440px 最大宽度限制，让捕获列表与工作区自适应铺满视口，所有独立滚动区域使用细滚动条，避免页面或组件横向溢出。**仅调整前端布局 CSS、组件包裹与表格滚动属性，不改后端/API/数据模型与业务文案**；无鉴权。

#### 17.37.1 全屏壳层与滚动容器（`web/src/styles/global.css`、`web/src/pages`）

- 全局：`html/body/#root` 占满高度；统一细滚动条（`scrollbar-width: thin` 与 WebKit 样式）；`body` 禁止横向溢出；`.page` 改为 `width:100%; min-height:100vh; padding:14px 18px; flex column; gap:12px`，取消 `max-width:1440px`。
- 首页：根节点增加 `captures-page`（视口高度、`overflow:hidden`），上传区压缩并修正 `.ant-upload-wrapper { display:block }` 使提示行包含在边框内；表格包在 `.captures-table-wrap` 弹性面板中铺满剩余高度并带卡片边框，`CapturesTable` 使用 `scroll={{ x:1100, y:'calc(100vh - 320px)' }}`；≤900px 时恢复页面自然滚动、取消表格最大高度。
- 工作区：根节点增加 `workspace-page`；`.workspace-shell` 占满剩余高度（侧栏 196px + 主区 `minmax(0,1fr)`，`align-items:stretch`）；侧栏占满高度并独立纵向滚动；`.workspace-main` 为 `overflow:hidden` 的纵向弹性列；`<Outlet>` 与活动提示包在 `.workspace-content` 中，由该容器承担纵向滚动（`overflow-y:auto; scrollbar-gutter:stable`）。
- 响应式：≤900px 时工作区恢复文档流滚动；侧栏导航（`.workspace-view-switch`）改为单行横向滚动导航（隐藏分组标题、取消分组包裹布局、链接不换行）；≤600px 收紧页面边距、过滤器下拉占满宽度、TOP 列表在极窄宽度下启用内部横向滚动。
- 组件防溢出：KPI/图表网格使用 `minmax(min(Npx, 100%), 1fr)`；TOP 会话/端点网格列改为可收缩并在桌面端完整显示；donut 布局允许换行；`panel-header` 允许换行；Ant Design 卡片/表格/Tabs/Spin 容器统一 `min-width:0; max-width:100%`；表格单元格允许断词；卡片标题/额外区裁剪或滚动；Tabs 导航改为原生横向滚动（覆盖 antd transform，隐藏操作按钮）；`kpi-value` 响应式字号并单行省略；过滤表达式输入框弹性收缩。
- 表格滚动兜底：`CapturesTable`、`Layers` 与帮助页全部表格补充横向滚动属性；`TopConversations`、`TopEndpoints` 列表包裹 `.top-list-scroll`。

#### 17.37.2 第 28 个验收与验证（`web/e2e/acceptance.spec.ts`）

- 第 28 个 Playwright 用例 `keep pages within the viewport with internal scrolling`：在 1440×900 断言首页表格面板延伸至视口底部、工作区内容容器 `overflow-y:auto` 且不超出视口、TOP 列表无横向溢出；遍历首页、帮助、总览、数据包、态势研判、分析报告不产生文档横向溢出；在 390×844 断言文档无横向溢出、首页表格通过内部横向滚动承载列宽、帮助与工作区各页面仍无文档横向溢出。
- 验证：`npm run build`（`tsc --noEmit && vite build`）通过；Vitest 25 文件/98 测试通过；Playwright 28/28 通过（既有 27 个验收全部保留）。

### 17.38 左侧“工具”分类与 TCPDUMP 命令可视化生成器

本阶段在工作区左侧菜单新增“工具”分类及“TCPDUMP 命令生成”页面，作为纯前端工具通过可视化表单实时生成可复制的 tcpdump 命令。**不改后端/API/数据模型**；中英文文案与导出/复制均在浏览器本地完成；无鉴权。

#### 17.38.1 命令构建库（`web/src/lib/tcpdump.ts`）

- 定义 `TcpdumpOptions`（网卡接口、解析方式 `default/n/nn`、详细程度 `v/vv/vvv`、绝对时间戳、关闭混杂模式、载荷显示 `none/X/A`、快照长度、抓包数量、保存文件、协议、主机/网段与方向、端口/端口范围与方向、条件组合 `and/or`、附加 BPF 表达式）与默认值 `DEFAULT_TCPDUMP_OPTIONS`（`-i any -nn`）。
- `shellQuote(value)` 对空串、含空格/单引号/Shell 元字符的参数做单引号转义；`parseTcpdumpPort(value)` 校验并解析 `1–65535` 单端口或合法 `start-end` 端口范围，返回 `port N`/`portrange A-B` 与合法性标志。
- `buildTcpdumpFilter(options)` 生成协议、主机/网段（含 `/` 自动使用 `net`，否则 `host`，支持 `src/dst` 方向）、端口/端口范围（支持 `src/dst` 方向）条件，按所选 `and`/`or` 连接；附加 BPF 表达式存在时用 `(...) and (...)` 显式组合以避免优先级歧义。
- `buildTcpdumpCommand(options)` 按 `tcpdump -i <iface> [-n|-nn] [-v...] [-tttt] [-p] [-X|-A] [-s N] [-c N] [-w file] '<filter>'` 顺序拼接并整体引用过滤表达式；非法端口不进入命令。
- Vitest `tcpdump.test.ts` 覆盖默认命令、Shell 引号转义、端口/范围及非法值、host/net 与方向、`and/or` 组合、自定义 BPF 括号组合、完整参数命令与包含 `&`/`!=` 的自定义过滤引用。

#### 17.38.2 页面、导航与样式（`web/src/pages/workspace/Tools/Tcpdump/index.tsx`、`web/src/pages/workspace/index.tsx`、`web/src/App.tsx`、`web/src/i18n/messages.ts`、`web/src/styles/global.css`）

- 路由 `/captures/:id/tools/tcpdump`；左侧菜单新增最后一个分组 `nav.section.tools`（工具 / Tools）与导航项 `nav.tcpdump`（TCPDUMP 命令生成 / TCPDUMP Generator）；补充中英文 `tools.tcpdump.*` 全部文案。
- 页面顶部“TCPDUMP 命令生成”卡片包含实时 `<pre class="tcpdump-command">`、重置与复制命令按钮（`navigator.clipboard.writeText`，降级 `execCommand('copy')`，成功/失败消息提示）及权限提示；下方“捕获参数”与“过滤条件”两张卡片提供可视化表单、端口非法校验提示与字段说明，`.tool-cards` 使用 `align-items:stretch` 且卡片 `height:100%` 保证并排时高度一致。
- 两张卡片下方新增“TCPDUMP 教程与参数说明”卡片（`.tcpdump-guide`）：包含基本用法/权限、抓包与保存、过滤表达式三段教程，4 条常用示例命令，以及 14 行参数参考表（`-i`、`-n/-nn`、`-v/-vv/-vvv`、`-tttt`、`-p`、`-X/-A`、`-s`、`-c`、`-w`、协议、主机/网段、端口/范围、`and/or`、BPF 表达式，逐项给出名称与详细说明），窄屏（≤700px）参数表转为单列堆叠。
- 新增 `.tool-cards`、`.tool-form-grid`、`.form-field*`、`.filter-pair`、`.checkbox-row`、`.tcpdump-command`、`.tcpdump-guide*`、`.tcpdump-example*`、`.tcpdump-param-*` 响应式样式，窄屏自动单列并处理输入框/下拉换行；侧栏子项 `flex:none` 避免新增菜单后内容被压缩，导航略收紧以在 900px 高度内完整展示。
- 侧栏不依赖后端；页面仅使用本地状态与 `useMemo` 实时计算命令。

#### 17.38.3 验收与验证（`web/e2e/acceptance.spec.ts`、`web/src/i18n/messages.test.ts`）

- 新增第 29 个 Playwright 用例 `build tcpdump commands in the frontend generator`：上传夹具进入工作区，验证“工具”分组与导航跳转；断言默认命令 `tcpdump -i any -nn`，并校验“捕获参数”与“过滤条件”两张卡片高度相等、教程/参数说明块包含 4 条示例与 14 行参数表；通过表单设置网卡、`-vv`、数量、带空格文件名、协议 TCP、源主机、目的端口生成完整命令及引号；验证非法端口 `70000` 错误提示与命令排除、端口范围 `8000-8080`、附加 BPF 表达式括号组合；验证复制命令写入剪贴板与重置恢复默认。
- 既有第 28 个布局验收的路由覆盖扩展到 `tools/tcpdump`（桌面与 390px 移动视口均无文档横向溢出）；`messages.test.ts` 增加工具/生成器中英文断言。
- 验证：`npm run build` 通过；Vitest 26 文件/105 测试通过；Playwright 29/29 通过（既有 28 个验收保留）。

### 17.39 前端路由懒加载与构建分包

本阶段消除 `make build` 时 Vite 的大 chunk 警告：此前所有页面与 ECharts 依赖打包进单个约 2.5MB 的 JS 入口，超过 `chunkSizeWarningLimit: 2500`。**仅调整前端路由加载方式，不改业务行为、后端或依赖**；无鉴权。

- `web/src/App.tsx` 将全部页面（首页、帮助页、工作区壳层及各工作区视图/工具页）改为 `React.lazy(() => import(...))` 动态导入，并在 `<Routes>` 外层增加 `<Suspense>`，以居中 `Spin` 作为加载占位。
- 构建产物按路由与共享依赖自动分包：最大 chunk 为 ECharts 约 1.12MB（gzip 约 371kB），主入口约 677kB，各页面/组件 chunk 均远低于 2500kB；`internal/webui` 的 `//go:embed all:dist` 与 SPA handler 直接服务全部分包资源，无需后端改动。
- pnpm 9.15.1 在 Node 26 下调用其内部 `url.parse()` 触发 DEP0169；`web/package.json` 增加 `packageManager: pnpm@12.30.1`，由 corepack 自动使用已修复该问题的 pnpm 12（不再调用弃用的 `url.parse`），`Makefile` 保持普通 `pnpm install --frozen-lockfile`，不通过 `NODE_OPTIONS` 屏蔽警告；`pnpm-lock.yaml` 由 pnpm 12 追加 `packageManagerDependencies`（锁定 pnpm 12.30.1 及可选二进制包）且保持 `lockfileVersion: '9.0'`。首次使用新版本时 corepack 会下载一次 pnpm 二进制并缓存。
- 验证：`make build`（`pnpm install --frozen-lockfile` → `tsc --noEmit && vite build` → `go build`）无 chunk 大小警告与 DEP0169 警告；`go test ./internal/webui/...` 通过；Vitest 26 文件/105 测试通过；Playwright 29/29 通过。

### 17.40 TCPDUMP 生成器捕获参数扩展

本阶段在 TCPDUMP 命令生成器“捕获参数”中补充常用显示、抓包与文件轮转参数，并将时间戳升级为格式选择；仍为纯前端实现，不改后端/API。无鉴权。

#### 17.40.1 构建库与命令顺序（`web/src/lib/tcpdump.ts`）

- `TcpdumpOptions` 新增：`readFile`、`timestampFormat`（`''/t/tt/ttt/tttt/ttttt`，替代原布尔 `timestamp`）、`nanoTimestamp`、`showLinkHeader`、`quickOutput`、`absoluteSeq`、`noChecksum`、`packetBuffered`、`bufferSize`、`dropUser`、`rotationMode`（`''/C/G`）、`rotationValue`、`rotationFiles`；默认值保持 `tcpdump -i any -nn`。
- `buildTcpdumpCommand` 顺序：`-r` 或 `-i` → `-n/-nn` → `-v...` → `-t...` → `--time-stamp-precision=nano` → `-e`/`-q`/`-S`/`-K` → `-p`（实时抓包）→ `-X/-A` → `-s` → `-c` → `-B`/`-Z`（实时抓包）→ `-U` → `-w` → `-C/-G`/`-W`（仅当设置 `-w` 时）→ 过滤表达式；所有路径/用户/过滤参数均经 `shellQuote`。
- 填写 `readFile` 时使用 `-r <file>` 并忽略 `-i`、`-p`、`-B`、`-Z`；轮转参数仅在存在 `writeFile` 且填写阈值时输出（`-W` 需同时有轮转方式与阈值）。
- `tcpdump.test.ts` 新增 4 个测试：时间戳格式与纳秒精度、附加显示/抓包选项、读取文件忽略实时参数、文件轮转条件与 `-C/-G/-W` 输出；既有测试同步改用 `timestampFormat`（Vitest 26 文件/109 测试）。

#### 17.40.2 页面、校验与教程更新（`web/src/pages/workspace/Tools/Tcpdump/index.tsx`、`web/src/styles/global.css`、`web/src/i18n/messages.ts`）

- 主表单：网卡接口与保存文件改为双列；“时间戳格式”下拉替换原 `-tttt` 复选框；新增复选框 `-e`、`-q`、`-S`、`-K`、`-U`、`-p`、纳秒时间戳。
- 新增折叠的“高级选项（-r、-B、-Z、文件轮转）”`<details>`：读取文件（含忽略实时参数提示）、捕获缓冲区（`-B KiB`）、降权用户（`-Z`）、文件轮转（方式 `none/C/G`、阈值、保留文件数 `-W`）；选择读取文件时禁用网卡接口、`-p`、`-B`、`-Z`；轮转缺少 `-w`、阈值为空/0、保留文件数非法时显示校验错误；切换为“不轮转”清空轮转值。
- 教程“参数详细说明”扩展到 24 行并新增 `-r`、`-e`、`-q`、`-S`、`-K`、`-U`、`-B`、`-Z`、`--time-stamp-precision=nano`、`-C/-G/-W` 说明，时间戳行更新为五种格式；常用示例新增第 5 条“从 pcap 文件读取并过滤”；教程文案补充 `-r` 离线过滤说明；中英文文案同步。
- 样式新增 `.advanced-options`、`.rotation-grid`，两张主卡片仍保持等高（桌面实测 472px）。

#### 17.40.3 验收与验证（`web/e2e/acceptance.spec.ts`）

- 第 29 个 Playwright 用例扩展：教程示例改为 5 条、参数表改为 24 行；追加生成全新选项组合（`-tttt`、`--time-stamp-precision=nano`、`-e -q -S -K -U`、`-c 10 -B 4096 -Z nobody -w capture.pcap -C 100 -W 5`），再填写读取文件 `capture file.pcap` 断言命令使用 `-r` 且不包含 `-i/-B/-Z`、网卡与 `-p` 被禁用，最后重置恢复默认。
- 验证：`npm run build` 通过；Vitest 26 文件/109 测试通过；Playwright 29/29 通过（布局验收仍覆盖工具页桌面与移动视口无横向溢出）。

### 17.41 TCPDUMP 生成器高级过滤条件

本阶段在 TCPDUMP 命令生成器“过滤条件”卡片新增折叠的“高级过滤”区域，支持 MAC、排除条件、TCP 标志位、报文长度与 VLAN 过滤，并扩展端口输入支持逗号分隔的多端口列表。**纯前端实现，不改后端/API**；无鉴权。

#### 17.41.1 过滤构建库（`web/src/lib/tcpdump.ts`）

- `TcpdumpOptions` 新增：`vlanId`、`macAddress/macDirection`、`excludeHost/excludeHostDirection`、`excludePort/excludePortDirection`、`tcpFlagsMatch/tcpFlagsExclude`（`syn/ack/fin/rst/psh/urg`）、`minLength/maxLength`；默认全部为空且不改变默认命令。
- 解析辅助：`parseTcpdumpPorts` 支持单端口、`start-end` 范围以及逗号分隔列表（去重；如 `80,443` → `['port 80','port 443']`）；`parseTcpdumpMac` 接受冒号/连字符并规范化为小写冒号格式；`parseTcpdumpVlan` 校验 `1–4094`；`parseTcpdumpLength` 校验最小 ≤ 最大值并生成 `len >= N`/`len <= M`。
- `buildTcpdumpFilter`：主条件组（按所选 `and/or` 连接）顺序为 VLAN → 协议 → MAC（`ether host/src/dst`）→ 主机/网段（含方向）→ 端口/范围（多端口生成 `(dst port 80 or dst port 443)` 形式）；高级约束始终以 `and` 追加：`not [src|dst] host|net`、`not ... port/portrange`（多端口为 `not (...)`）、匹配标志 `tcp[tcpflags] & tcp-<flag> != 0`、排除标志 `... == 0`、最小/最大包长；附加 BPF 仍以括号并 `and` 组合。非法 MAC/VLAN/包长/端口条件被忽略且不生成命令片段。
- `tcpdump.test.ts` 新增 MAC/VLAN/包长解析与多端口测试、完整高级过滤组合测试（13 个测试）。

#### 17.41.2 页面与教程（`web/src/pages/workspace/Tools/Tcpdump/index.tsx`、`web/src/i18n/messages.ts`）

- 过滤卡片新增折叠 `<details class="advanced-options">`“高级过滤（MAC、排除、TCP 标志、长度、VLAN）”：MAC 地址+方向、排除主机/网段+方向、排除端口/范围+方向、匹配/排除 TCP 标志多选（`Select mode="multiple"`）、最小/最大包长、VLAN ID；MAC、端口、包长与 VLAN 输入提供错误提示，端口占位符与提示更新为支持逗号多端口；主卡片仍与捕获参数卡片等高（桌面实测均 501px）。
- 教程参数表扩充至 30 行，新增 `ether host/src/dst`、`not host/net`、`not port/portrange`、`tcp[tcpflags]`、`len >= N / len <= M`、`vlan <id>` 说明，并更新端口与过滤表达式教程文案；中英文同步。
- 过滤提示明确语义：协议、主机/网段、端口（以及 MAC、VLAN）按所选操作符组合；排除、TCP 标志与包长始终以 `and` 追加；留空字段不出现在命令中。

#### 17.41.3 验收与验证（`web/e2e/acceptance.spec.ts`）

- 第 29 个 Playwright 用例扩展：将参数表行数断言改为 30；追加多端口 `80,443` 生成 `'(port 80 or port 443)'`；展开“高级过滤”后填写 MAC `AA-BB-CC-DD-EE-FF`（源）、排除主机 `192.168.0.0/16`（目的）、排除端口 `22,8000-8080`（源）、匹配 TCP 标志 SYN、排除 TCP 标志 ACK、包长 60–1500、VLAN 100，断言完整命令为 `tcpdump -i any -nn '(vlan 100 and ether src aa:bb:cc:dd:ee:ff) and not dst net 192.168.0.0/16 and not (src port 22 or src portrange 8000-8080) and tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0 and len >= 60 and len <= 1500'`，最后重置恢复默认。
- 验证：`npm run build` 通过；Vitest 26 文件/111 测试通过；Playwright 布局与生成器用例通过（既有 29 个验收与工具页桌面/移动端无溢出覆盖保留）。

### 17.42 工作区页面头部与文件名去重

本阶段重构工作区顶部布局：新增横跨页面的头部 block，标题为“ACAPA 离线抓包分析工作台”，把 pcap 文件下拉选择框放在标题之后，并将 pcap 包信息（格式/链路层、数据包数、字节数、时长）纳入头部 block；同时移除侧栏与顶栏中重复显示的 pcap 文件名，只保留在下拉选择框内展示。**仅调整前端布局与文案，不改后端/API**；无鉴权。

- `web/src/pages/workspace/index.tsx`：在 `.workspace-shell` 之前新增 `<header class="workspace-header">`；第一行 `.workspace-header-leading` 依次为 `<h1 class="workspace-header-title">`（新增 i18n `workspace.title`，中文 `ACAPA 离线抓包分析工作台`、英文 `ACAPA Offline Packet Analysis Workbench`）与文件切换 Select（宽度 240，保持 `切换文件`/`Switch file` 无障碍标签），其后为失败标签与列表加载失败提示；右侧 `.workspace-header-actions` 保留吞吐缩略图、峰值吞吐、上传新文件与语言切换；第二行 `.workspace-meta` 展示 pcap 包信息；排队/解析进度与失败告警仍在头部 block 内；下方工作区主体为侧栏 + 内容区，移除侧栏文件名 `.workspace-sidebar-title` 与旧顶栏 `h4` 文件名。
- `web/src/styles/global.css`：新增 `.workspace-header`、`.workspace-header-row`、`.workspace-header-leading`、`.workspace-header-title`、`.workspace-header-actions` 并移除旧 `.workspace-top`/`.workspace-title-row`/`.workspace-title-actions` 规则；侧栏链接区增加底部分隔线，导航项收紧为 `padding:5px 10px`、分组标题 `margin-top:6px`，在 1440×900 下全部导航项无需滚动即可显示；`.workspace-content` 去掉顶部额外间距；≤900px 头部自动换行且操作区占满整行。
- 测试：`messages.test.ts` 增加中英文标题断言；e2e 工作区切换用例改为断言页面 `h1` 标题、`.workspace-header-leading` 含当前文件名（含下拉选择后与上传切换后）、侧栏不再包含文件名、头部 `.workspace-meta` 含 pcap 信息；语言切换用例断言中英文标题；布局验收覆盖新头部在桌面与 390px 视口无横向溢出。Vitest 26 文件/111 测试通过，Playwright 29/29 通过。

### 17.43 工作区头部操作调整与独立吞吐缩略时间轴

本阶段按页面头部布局继续调整：上传新文件按钮移动到 pcap 文件下拉选择框之后；pcap 包信息移动到头部 block 右侧；吞吐缩略时间轴从头部 block 抽离为头部下方的独立全宽 block。**仅前端布局与组件展示调整，不改后端/API**；无鉴权。

- `web/src/pages/workspace/index.tsx`：`.workspace-header-leading` 依次为页面标题、文件切换 Select、隐藏文件输入、`上传新文件` Button、失败标签与列表错误提示；`.workspace-header-side` 位于头部右侧，放置 `.workspace-meta`（格式/链路层、数据包数、字节数、时长）与语言切换；头部下方新增 `.workspace-throughput` block，顶部左侧显示 `workspace.sparklineTitle` 文案、右侧显示 `workspace-sparkline-meta`（峰值吞吐与峰值），下方 `.workspace-throughput-graph` 承载全宽缩略图；随后才是 `.workspace-shell`。
- `web/src/components/ThroughputSparkline.tsx` 新增 `fluid?: boolean` 属性，流体模式输出 `preserveAspectRatio="none"`；工作区使用 `width={1200} height={44} fluid`，SVG 通过 CSS `width:100%; height:44px` 拉伸至与页面头部/内容同宽，空态同样占满宽度。
- `web/src/styles/global.css`：移除旧 `.workspace-sparkline` 包装规则与 `.workspace-header-actions`，新增 `.workspace-header-side`、`.workspace-throughput`、`.workspace-throughput-head`、`.workspace-throughput-graph`；头部 meta 在右侧 `margin-top:0` 并右对齐；≤900px 右侧区域换行至整行并左对齐，桌面端头部高度收敛为 58px（1440×900 实测），独立吞吐 block 高约 89px 且宽度与头部一致（1404px）。
- 测试：e2e 工作区用例断言上传按钮位于 `.workspace-header-leading` 内、`.workspace-header-side .workspace-meta` 含 pcap 信息、`.workspace-throughput-graph svg polyline` 可见、峰值吞吐文案位于吞吐 block，并校验吞吐 block 宽度与头部一致且图表接近满宽；其余 sparkline 选择器更新为 `.workspace-throughput .workspace-sparkline-meta`。`npm run build` 通过；Vitest 26 文件/111 测试通过；Playwright 29/29 通过（含桌面与 390px 移动端无横向溢出检查）。

### 17.44 工作区帮助入口、标题回首页、首页头部统一与吞吐块信息整合

本阶段继续统一首页与分析页头部：帮助链接移动至工作区头部语言切换前；点击标题跳转首页；首页头部采用与分析页一致的卡片头部 block；pcap 包信息与峰值吞吐整体移入吞吐缩略时间轴 block 的标题之后。**仅前端布局/交互调整，不改后端/API**；无鉴权。

- `web/src/pages/workspace/index.tsx`：标题用 `<Link to="/" class="workspace-header-title-link">` 包裹 `h1`，点击返回首页；工作区头部右侧 `.workspace-header-side` 仅保留 `帮助` 链接（`workspace-header-link`）与 `<LanguageSwitch />`，帮助链接位于中英文切换按钮之前；侧栏仅保留“返回列表”；pcap 包信息（格式/链路层、数据包、字节数、时长）从头部右侧移入 `.workspace-throughput-head` 的 block title 之后，峰值吞吐作为 `.workspace-meta` 的最后一项（保留 `.workspace-sparkline-meta` 类）。
- `web/src/pages/CapturesPage/index.tsx` 与 `web/src/styles/global.css`：首页头部改为 `.captures-header` 卡片 block，与 `.workspace-header` 共用背景、边框、圆角、内边距、行列布局与标题样式；左侧显示 `acapa` 标题与副标题，右侧显示“使用帮助”链接与语言切换；标题链接 hover 显示主题蓝。
- `web/src/styles/global.css`：`.workspace-throughput-head` 改为从标题开始排列（`justify-content:flex-start`），新增 `.workspace-throughput-title` 与 `.workspace-throughput .workspace-meta { margin-top:0 }`；移动端头部右侧与首页头部右侧均换行并左对齐。
- 测试：e2e 断言帮助链接位于 `.workspace-header-side` 且侧栏不再包含帮助；pcap 信息/峰值吞吐位于 `.workspace-throughput .workspace-meta`；点击 `.workspace-header-title` 返回 `/` 后可重新打开捕获；首页 `.captures-header` 可见；英文用例更新 Help 入口与标题断言。另为安全页抑制规则 Select 增加 `showSearch`/`optionFilterProp="label"`，e2e 使用搜索定位虚拟列表中的“端口扫描嫌疑”选项，避免新增头部后可用高度变化导致的虚拟列表渲染不稳定。
- 验证：`npm run build` 通过；Vitest 26 文件/111 测试通过；Playwright 29/29 通过。

### 17.45 移除工作区返回按钮、统一首页标题与帮助文案

本阶段统一首页与分析页的品牌标题交互并精简工作区侧栏：移除工作区“← 返回列表”按钮，首页标题与分析页标题使用相同文案、字体样式与点击回首页行为，“使用帮助”文案在首页与分析页统一。**仅前端布局/交互与文案调整，不改后端/API**；无鉴权。

- `web/src/pages/workspace/index.tsx` 与 `web/src/styles/global.css`：删除侧栏 `.workspace-sidebar-links`/`.workspace-back-link` 及 `workspace.back` 的使用，侧栏直接从导航分组开始（首个分组标题 `margin-top:0`）；返回首页统一通过可点击的页面标题完成。分析页右侧帮助链接文案改为 `workspace.help`（中文“使用帮助”，英文 “Help”），仍位于语言切换之前。
- `web/src/pages/CapturesPage/index.tsx`：首页头部标题改为与分析页一致的 `workspace.title`（中文 `ACAPA 离线抓包分析工作台`、英文 `ACAPA Offline Packet Analysis Workbench`），复用 `.workspace-header-title-link` 包裹 `Link to="/"` 与合并后的 `.workspace-header-title, .captures-header-title` 样式（相同字号/字重/溢出处理与 hover 行为）；移除首页头部副标题，右侧仍为“使用帮助”与语言切换。
- 测试：`messages.test.ts` 增加 `workspace.help` 中文断言；e2e 校验首页与分析页标题均为 `h1` 链接且 `href="/"`、计算字号一致；工作区标题点击返回首页替代原侧栏“返回列表”操作（用例 1、12、13、16 及工作区切换用例）；断言侧栏不再包含返回列表/帮助，标题文案与中英文切换一致。验证：`npm run build` 通过；Vitest 26 文件/111 测试通过；Playwright 29 个验收用例通过。

### 17.46 吞吐缩略时间轴悬停坐标值

本阶段为工作区吞吐缩略时间轴 block 增加鼠标悬停交互：鼠标移入 block 时按当前时间桶显示横轴（时间）与纵轴（吞吐）值，并绘制竖向指示线、数据点与浮动提示框。**仅前端交互与展示调整，不改后端/API**；无鉴权。

- `web/src/lib/sparkline.ts`：导出 `SparklinePoint` 与 `sparklinePointAt(items, index, width, height, padding)`，按与 `sparklineGeometry` 相同的坐标公式将桶下标映射到 SVG 坐标（越界返回 `null`）；`sparkline.test.ts` 增加坐标映射与越界/单桶/零值测试（Vitest 26 文件/112 测试）。
- `web/src/components/ThroughputSparkline.tsx`：新增受控 `hoverIndex` 与 `bucketNs` 属性；根据悬停桶计算 `sparklinePointAt`，渲染 `.throughput-sparkline-guide`、`.throughput-sparkline-dot` 与 `role="tooltip"` 的 `.throughput-sparkline-tooltip`，显示 `时间：<本地时间>` 与 `吞吐：<formatThroughput 结果>`（`bucketNs` 缺失时回退 `formatBytes`）；提示框按位置使用 `align-start`/`align-center`/`align-end` 避免越出图表宽度。
- `web/src/pages/workspace/index.tsx`：为 `.workspace-throughput` 绑定 `onPointerMove`/`onPointerLeave`，根据 `.workspace-throughput-graph` 的横向位置计算最近时间桶下标并传入 `ThroughputSparkline`，传入 `timelineQuery.data?.bucket_ns`；离开 block 清除悬停。新增 i18n `workspace.sparklineTooltipTime`（`时间：`/`Time: `）与 `workspace.sparklineTooltipValue`（`吞吐：`/`Throughput: `）。
- `web/src/styles/global.css`：新增 `.throughput-sparkline-wrap`（相对定位、全宽）、指示线、高亮点与紧凑双行 tooltip 样式（11px，`pointer-events:none`，深色背景与边框）。
- 验收：e2e 工作区用例将鼠标移入 `.workspace-throughput` 中心，断言 `.throughput-sparkline-tooltip` 可见且包含 `时间：`、`吞吐：`、本地日期时间与吞吐数值，移出后 tooltip 移除；`npm run build` 通过；Vitest 26 文件/112 测试通过；Playwright 工作区/语言/布局用例 3/3 通过。

### 17.47 移除吞吐缩略时间轴 block 并将 pcap 信息移入头部

本阶段按页面精简要求移除独立吞吐缩略时间轴 block，将 pcap 包信息（格式/链路层、数据包数、字节数、时长、峰值吞吐）移动到头部 block 的“上传新文件”按钮之后。**仅前端布局与清理，不改后端/API**；无鉴权。

- `web/src/pages/workspace/index.tsx`：删除 `.workspace-throughput` block、`ThroughputSparkline` 引入、悬停下标状态/引用与指针事件处理；`.workspace-header-leading` 内顺序为标题、文件选择框、上传新文件按钮、`.workspace-meta`（含 `.workspace-peak-meta` 峰值吞吐）、失败标签/列表错误提示；右侧 `.workspace-header-side` 保持“使用帮助”与语言切换；保留 `timelineQuery`/`sparklinePeak` 仅用于计算峰值吞吐（`—` 或 `formatThroughput`）。
- 删除不再使用的 `web/src/components/ThroughputSparkline.tsx`；`web/src/lib/sparkline.ts` 精简为仅保留 `sparklinePeak`（移除 `sparklineGeometry`/`sparklinePointAt` 与相关类型），`sparkline.test.ts` 仅保留峰值计算测试；移除 `workspace.sparklineTitle`/`sparklineAria`/`sparklineTooltip*` 中英文文案与 `.workspace-throughput*`/`.throughput-sparkline*`/`.workspace-sparkline-meta` 样式。
- `web/src/styles/global.css` 新增 `.workspace-header-leading .workspace-meta { margin-top:0; gap:12px }`；桌面端头部允许换行（1440×900 实测高度 92px：第一行为标题、下拉、上传按钮与包信息，帮助/语言位于右侧次行），移动端依次换行；侧栏正好完整显示全部导航。
- 验收：e2e 工作区用例断言 pcap 信息位于 `.workspace-header-leading .workspace-meta` 且在“上传新文件”按钮之后、`.workspace-throughput` 不存在；语言用例更新峰值吞吐断言位置；`npm run build` 通过；Vitest 26 文件/108 测试通过；Playwright 29/29 通过。

### 17.48 数据包页面紧凑布局与固定高度列表

本阶段将数据包页面改为适配工作区可视高度的紧凑布局：固定数据包列表 block 的滚动高度，压缩时间范围与过滤 block，使协议树与十六进制 block 在桌面视口内无需滚动页面即可同时展示，各区域仅在自身内部滚动。**仅前端布局调整，不改后端/API**；无鉴权。

- `web/src/pages/workspace/Packets/index.tsx`：Table 外包 `.packet-list-panel`，`scroll` 增加 `y: 'clamp(120px, calc(100vh - 690px), 240px)'`，列表体内滚动并保留分页；`FilterBar.tsx` 的 FILTER 输入框、协议多选、地址/端口/关键字输入与“应用/重置”按钮改用 `size="small"`。
- `web/src/styles/global.css`：
  - `.packet-layout` 改为 `height:100%; min-height:0; display:flex; flex-direction:column; gap:8px`；`.packet-detail-grid { flex:1; min-height:0; gap:12px }`；`.tree-panel/.hex-panel` 为纵向 flex 且 `min-height:0; overflow:hidden`，`.panel-header` 不收缩，`.tree-body/.hex-body { flex:1; min-height:0; overflow:auto }` 取代固定 `max-height:520px`；分页上边距收为 8px。
  - 时间范围 block 压缩为 `padding:6px 10px`、头部间距 4px、画刷高度 28px；过滤 block 压缩为 `padding:6px 10px; gap:6px`、`filter-bar` 间距 6px、快捷 chips 改为单行横向滚动（`flex-wrap:nowrap; overflow-x:auto`）；工具栏去掉底部额外外边距。
  - ≤1000px 时 `.packet-layout` 恢复 `height:auto`、详情单列排布，`.tree-body/.hex-body` 限制 `max-height:320px`。
- 实测（1440×900）：工作区内容区高度 768px，页面 `scrollHeight == clientHeight == 768`；时间范围 65px、过滤 100px、工具栏 24px、列表 block 281px（表头 39 + 表格体 210 + 分页 32）、协议树/十六进制 block 266px，列表体内部滚动。1280×720 下同样满足页面无滚动、列表体内部滚动、协议树与十六进制均在可视区内。
- 验收：e2e 用例 1 在选择数据包后断言 `.workspace-content` 无纵向滚动、`.packet-table .ant-table-body` 内部滚动、`.tree-panel` 与 `.hex-panel` 底部均位于内容区底部以内；`npm run build` 通过；Vitest 26 文件/108 测试通过；Playwright 29/29 通过。

### 17.49 首页抓包状态展示“就绪”

本阶段完善首页抓包列表“状态”列：解析完成（`completed`）显示绿色“就绪 / Ready”标签，解析中继续显示进度条与百分比，解析失败显示“失败”标签（保留错误提示），排队中显示“排队中”。**仅前端展示与文案调整，不改后端/API**；无鉴权。

- `web/src/i18n/messages.ts` 新增 `status.ready`（中文“就绪”、英文“Ready”）。
- `web/src/pages/CapturesPage/CapturesTable.tsx` 的 `StatusCell` 增加 `case 'completed'` 返回 `<Tag color="success">{t('status.ready')}</Tag>`；既有 `processing` 进度条与 `failed` 错误标签保持不变。
- 验收：e2e 中文上传用例断言完成行显示“就绪”，英文语言切换用例断言显示“Ready”；`npm run build` 通过；Vitest 26 文件/108 测试通过；相关 Playwright 用例 2/2 通过。

### 17.50 协议分层跳转过滤与移除展开/收起按钮

本阶段为协议分层页面增加层级下钻：点击某个协议层（层链接或整行）跳转到数据包页面，并携带 `filter=layer==<层>` 过滤表达式展示该层相关数据包；同时移除协议树面板的“全部展开/全部折叠”按钮，仅保留节点折叠箭头交互。**仅新增显示过滤字段与前端导航，不改数据库结构/外部 API 契约**；无鉴权。

#### 17.50.1 显示过滤器与 SQLite 函数（`internal/filter`、`internal/store`）

- `internal/store/store.go` 注册确定性标量函数 `acapa_has_layer(layers_json, layer)`：解析 packets.layers 的 JSON 数组，忽略大小写匹配层缩写；非字符串/非法 JSON/NULL 返回 0。
- `internal/filter/filter.go` 新增 `layer` 字段比较：`layer == <name>` 生成 `acapa_has_layer(layers, ?)`，`layer != <name>` 生成 `NOT acapa_has_layer(layers, ?)`；值 trim+小写，拒绝空值、超过 64 字节及除 `==`/`!=` 外的操作符。
- 测试：`filter_test.go` 增加 `layer == tcp`、`layer != IPV6` 与非法规格断言；`packet_query_test.go` 为测试种子写入真实层列表（HTTP: eth/ipv4/tcp/http、DNS: eth/ipv4/udp/dns、TLS: eth/ipv4/tcp/tls），断言 `layer == tcp/http/dns/eth`、`layer != dns` 过滤结果，并新增 `TestLayerSQLFunction`。

#### 17.50.2 前端跳转与协议树按钮清理（`web/src`）

- `web/src/lib/layers.ts` 新增 `layerFilterExpression(layer)`（`layer==<layer>`）与 `layerPacketsPath(captureId, layer)`（`/captures/<id>/packets?filter=layer%3D%3D<layer>`），配 `layers.test.ts`。
- `Layers/index.tsx`：协议层名称渲染为 `<Link class="layer-link">`（点击阻止冒泡由 Link 自身导航），整行通过 `onRow` 点击同样调用 `navigate(layerPacketsPath(capture.id, row.layer))`，表格加 `layer-table` 类；数据包页 FILTER 输入框自动显示 `layer==<层>` 并返回对应过滤结果。`.layer-link` 样式保持文本色并在 hover 变蓝。
- `Packets/ProtocolTree.tsx` 移除面板头部的“全部展开/全部折叠”按钮、`Button` 与相关工具导入；面板仅保留标题与节点自身折叠箭头；移除未使用的 `packets.tree.expandAll`/`collapseAll` 中英文文案。
- 验收：e2e 用例 1 断言协议树头部无按钮；在协议分层页点击 `http` 层链接后断言 URL 为 `/captures/<id>/packets?filter=layer%3D%3Dhttp`、FILTER 输入框值为 `layer==http`、显示“共 35 个包”且列表 35 行；`npm run build` 通过；Vitest 26 文件/109 测试通过；`go test ./...` 全部通过；相关 Playwright 用例通过。

### 17.51 协议分层表格去除 Ant Design 自动展开按钮

上阶段移除的是协议树面板的“全部展开/全部折叠”按钮，但协议分层页面仍出现每行 `+` 展开按钮：原因是 `FlatLayerNode` 携带 `children` 字段，Ant Design Table 按默认 `children` 列将其识别为可展开树形数据并自动渲染展开控件。本阶段修复该问题并恢复协议树面板原有按钮（其不属于协议分层页面控件）。

- `web/src/pages/workspace/Layers/index.tsx`：Table 增加 `childrenColumnName="__flat"`，关闭 Ant Design 自动树形展开列；层级缩进继续由 `row.depth` 的 `paddingLeft` 表达；层名称链接与整行点击仍跳转到 `/captures/<id>/packets?filter=layer==<层>`。
- `web/src/pages/workspace/Packets/ProtocolTree.tsx` 与 `web/src/i18n/messages.ts`：恢复协议树面板的“全部展开/全部折叠”按钮及 `packets.tree.expandAll/collapseAll` 中英文文案。
- 验收：e2e 用例 1 断言 `.layer-table button` 数量为 0，且点击 `http` 层链接仍显示 `layer==http` 与 35 个包；`npm run build` 通过；Vitest 26 文件/109 测试通过；相关 Playwright 用例通过。

### 17.52 协议分层补齐 data 层与 TLS 版本细分

本阶段让协议分层与 PacketLens 保持一致：TLS 记录层不再统一记为 `tls`，而是按版本细分为 `tlsv1.3`、`tlsv1.2`、`tlsv1.1`、`tlsv1.0`、`sslv3`、`tlcp`；443 等 TLS 端口上不从 TLS 记录边界开始的分段续传载荷（如被 TCP 切开的记录中段）归入 `data` 层，而不是误记为 `tls`。**不改数据库结构/外部 API 契约**；无鉴权。

- `internal/decode/facts.go`：新增 `tlsRecordPrefix`、`tlsVersionLayerName`、`tlsLayerName`；`layerSpans` 与 `layerAbbrs` 共用 `tlsLayerName`，TLS 层按 ClientHello/ServerHello 的 `TLSMessage.Version` 或首记录头版本命名为 `tlsvX.Y`，非 TLS 记录前缀归为 `data`；`LayerSpan` 与包的 `layers` 列保持一致，`layer==data` 可筛选到该层。
- `internal/decode/decode.go`：TLS 事实解析完成后再生成 `Result.Layers` 与 `Packet.Layers`，使版本名可用。
- `internal/store/store.go`：`acapa_has_layer` 保留 `tls` 别名，`layer == tls` 匹配任意 `tlsv*` 层；`layer == tlsv1.3`、`layer == data` 为精确匹配。
- 测试：`facts_test.go` 新增 `TestTLSLayerNames` 覆盖 TLS 1.3/1.2 ClientHello、TLS 1.2 Application Data 与非 TLS 载荷归入 `data`；更新 `decode_test.go`/`app_test.go` 的 TLS 与 data 层名断言；`packet_query_test.go` 覆盖 `tls` 别名、版本层与 `data` 层 SQL 函数；`go test ./...` 全部通过。

### 17.53 亮色模式与明暗切换

本阶段新增亮色模式，并在语言切换按钮之后增加明暗切换按钮。默认仍为暗色（现有外观不变），点击按钮切换，选择保存在当前浏览器 localStorage；首页头部、工作区头部与使用帮助页三处均有该按钮。**仅前端展示，不改后端/API/数据库**；无鉴权。

- 主题状态（`web/src/theme`）：`ThemeProvider` / `useTheme()` 提供 `theme`（`dark` | `light`）、`setTheme`、`toggleTheme`；偏好键 `acapa.theme`（与 `acapa.lang` 一样仅存 localStorage），读取到未知值或存储不可用时回退暗色；切换时在 `<html>` 上写入 `data-theme`。
- 防闪烁：`web/index.html` 的内联脚本在首屏渲染前读取 `acapa.theme`，为亮色偏好预先设置 `data-theme="light"`。
- 样式变量（`web/src/styles/global.css`）：原先写死的暗色配色收敛为 `:root` 上的 21 个 CSS 变量（背景、边框、文字、链接、强调色、代码色、滚动条等），`:root[data-theme='light']` 覆盖为亮色值并切换 `color-scheme`；样式表与组件内联样式中不再出现写死的颜色。
- antd 主题（`web/src/App.tsx`）：`ConfigProvider.theme.algorithm` 随主题在 `theme.darkAlgorithm` 与 `theme.defaultAlgorithm` 之间切换，token 取自 `THEME_COLORS[theme]`（`web/src/theme/prefs.ts`，供 canvas 图表与 antd 使用，暗色值与改造前一致，需与 `global.css` 的变量保持同步）。
- 协议色板（`web/src/lib/protocol.ts`）：`protocolColor(name, theme)` 与 `paletteColor(index, theme)` 增加主题参数（默认 `dark`）；亮色使用同一色相的更深色阶，保证白底上的彩色文字与图表可读；未知协议按哈希取色，两种主题下保持相同的色相序号。
- 图表（`lib/charts.ts`、`lib/topology.ts`、`Overview/TrafficTimeline.tsx`、`Overview/ProtocolDonut.tsx`、`Charts/index.tsx`、`Topology/index.tsx`）：坐标轴文字、网格线、图例、拓扑标签与连线、TCP 事件及系列颜色随主题取值，相关 `useMemo` 依赖加入 `theme`；`buildProtocolOption` 与 `buildTopologyOption` 新增末位 `theme` 参数，`TOPOLOGY_KIND_COLORS` 改为 `topologyKindColor(kind, theme)`。
- 明暗切换按钮（`web/src/components/ThemeToggle.tsx`）：内联 SVG 图标按钮，暗色下显示太阳、亮色下显示月亮，带 `aria-label`/`title`（`theme.toLight` / `theme.toDark` 中英文案），紧跟三处 `LanguageSwitch` 渲染。
- 验收：Vitest 27 文件/115 测试通过；Playwright 30 用例通过，新增“toggle light and dark theme from the header”（按钮紧随语言切换、切换后 `data-theme` 与背景色变化、刷新后保持且首屏渲染前已生效、英文文案、数据包页选中行与十六进制高亮随主题变化、图表与拓扑在亮色下正常渲染、帮助页按钮位置）；暗色回归：对改造前后的构建逐页截图像素对比，除头部新增按钮区域外逐像素一致。

### 17.54 损坏 pcap 的重新对齐与解析告警

背景：云端抓包导出的一份 pcap 在第 5001 个包处解析失败，报 `read packet 5001: capture length exceeds snap length: 466323952 > 1024`。检查文件后发现它由两段完好的记录组成（5000 + 2756 个包），中间夹着 817 字节不是数据包记录的内容；466323952 是把这 817 字节开头的 16 字节当作帧头读出的结果，与文件的 snaplen 无关。gopacket 的读取器遇到不合理的帧头即报错，整份抓包被置为 `failed`，后半段完好的记录全部丢失。PacketLens 对同类文件的处理是向后扫描、对齐到下一条合法帧并继续，acapa 采用相同策略。**不改既有 API 路径；`captures` 表新增一列（迁移 015）**；无鉴权。

- 读取器（`internal/pcapfile/resync.go`）：`Reader` 记录 pcap 的字节序、时间戳精度、文件头和下一条记录的文件偏移。读到 gopacket 拒绝的记录时，直接从文件读出该处的 16 字节：
  - 16 字节读不全，或其长度与时间戳合理：文件在记录头或记录数据中间被截断。返回 `read packet N at file offset X: the file ends inside the record…; the capture is cut`，抓包为 `failed`。行为与之前一致，信息更明确。
  - 帧头不合理（`caplen` 为 0 或超过 max(snaplen, 256 KiB)、`origlen` 小于 `caplen` 或超过 1 MiB、时间戳小数部分越界、偏离上一个包的时间早于一天或多于 30 天）：从下一字节起扫描下一条记录，要求帧头合理且整条记录在文件内；文件开头还没有时间戳可比，另外要求其后紧跟另一条合理帧头或文件末尾。找到后用“文件头 + 文件剩余部分”重建 gopacket 读取器继续解析，并把跳过的范围记入 `Skips()`（`Skip{Packet, Offset, Bytes, Length}`）。
  - 扫描上限：每处损坏向后最多 8 MiB，每个文件累计 32 MiB，每个文件最多 16 处。超出上限或找不到时返回 `read packet N at file offset X: not a packet record (capture length …, packet length …) and no further record was found; the file is damaged`，抓包为 `failed`。
  - `BytesRead()` 改为单调递增且不超过文件大小，跳过的字节计入已读，解析进度不会回退。
- 入库（`internal/ingest/worker.go`）：解析正常结束时把 `Skips()` 拼成告警写入 `warning`，例如 `file offset 3292655: 817 bytes are not a packet record (capture length 466323952) and were skipped; reading resumed after them`；`StartCapture` 清空 `warning`。
- 存储：迁移 `015_capture_warning.sql` 为 `captures` 增加 `warning TEXT NOT NULL DEFAULT ''`；新增 `Store.SetCaptureWarning`，列表与详情查询返回该列。
- API：`Capture` JSON 增加 `warning`，解析成功且没有跳过任何字节时为空字符串。
- 报告：`warning` 非空时，Markdown / HTML 报告的“捕获元数据”增加“解析告警”一行；JSON 报告随 `Capture` 字段带出。
- 前端：首页状态列在“就绪”旁显示“有告警”标签，悬停显示告警原文；抓包 `completed` 且 `warning` 非空时，工作区头部显示警告 Alert（标题“文件已解析完成，但有一部分内容无法按数据包读取”）。
- 测试：`internal/pcapfile/resync_test.go` 覆盖两处损坏只隔一个包、进度单调、文件开头看似帧头的误判、窗口 / 预算 / 次数上限和截断位置；`internal/ingest` 验证损坏文件解析为 `completed` 并带告警；`internal/store` 验证告警的写入、列表返回和重新解析时清空；`internal/api` 与 `internal/report` 验证字段输出；Playwright 新增“parse a capture with damaged bytes part-way and report what was skipped”。
- 结果：上述文件解析为 `completed`，共 7756 个包，`warning` 指出在文件偏移 3292655 处跳过了 817 字节。pcapng 与 snoop 读取器不变。

### 17.55 采样 / 单向抓包的 HTTP 事务

背景：解析云端抓包工具导出的一份 `.cap`（5000 个包）时，HTTP 事务页能列出事务，但方法、Host、URI、耗时、响应体、User-Agent 都是空的。检查文件后确认，其中大部分不是解析能补回的信息：包全部是服务器 → 客户端方向（`183.36.31.73:80 → 119.29.87.57`），文件里没有任何 HTTP 请求，而上述字段除响应体外都来自请求方向；并且抓包经过采样，每条连接只留下少数几段，多数段只有响应头、没有响应体。acapa 自身有三处做得不对，本节修正：

- TCP 流重组用 0 填充序号空洞，解析器把填充的 0 当成响应体：`response_body_len` 等于 `Content-Length`、预览是一串点，看似完整。
- 假响应体吞掉了同一连接上后面的响应，从响应体中间开始的连接被整体跳过，加上零填充提前用尽 2 MiB 预算，文件里的 1963 个响应头只列出了 140 个。
- 响应体和预览只在“已匹配”的事务上显示，孤立响应一律为“—”，页面也没有说明请求方向的字段为什么为空。

**不改既有 API 路径；事务与汇总 JSON 各增加字段，`request_seq` / `response_seq` 的取值更为准确**；无鉴权。

- 流（`internal/flow/runs.go`）：新增 `ReassembleTCPRuns(segments, maxBytes) ([]Run, truncated)`，与 `ReassembleTCP` 共用排序去重（`orderSegments`），但不填充空洞：序号连续的一段字节是一个 `Run{Data, Marks}`，`Mark{Offset, At, Num}` 记录每个被捕获的报文在 run 中的位置、时间和包序号。`TCPSegment` 增加 `At`、`Num`。`ReassembleTCP` 行为不变，其余报告不受影响。
- 解析（`internal/http1/runs.go`、`http1.go`）：
  - `ParseRuns(runs, cut, isRequest, opts) []Parsed` 逐 run 解析，`Parsed{Message, Offset, At, LastAt, Num}` 给出消息首字节所在的包序号与时间。run 不以消息开头时（抓包从响应体中间开始），跳到其中第一个严格成立的消息起始处：状态行或请求行合法、后随格式正确的头部，请求还须是常见方法，以免把二进制内容当成消息。
  - 解析到不完整的消息即停（响应体被 run 末尾截断）。不完整的响应体若在其后的字节里遇到下一个消息的起始，则在该处结束并继续解析下一个消息：抓包工具可能丢弃响应体却保持序号连续（本例中相邻两个响应头直接相连），否则后一个响应会被前一个的“响应体”吞掉。
  - `Message` 增加 `Incomplete`（解析到的数据在消息内部结束，即抓包缺字节）和 `Binary`（响应体为二进制内容）；`Truncated` 含义不变（超出 1 MiB 保留上限或缺字节），文件提取等既有用法不受影响。`Start`、`End` 记录消息在输入中的偏移。
  - 预览：`Preview` 按 UTF-8 解码，可打印字符原样保留（中文不再变成点），控制字符和非法字节仍显示为点；二进制响应体（Content-Type 不是文本，且前 256 字节中可打印的不足九成）不生成预览。
- 报告（`internal/store/tcpflows.go`、`http1.go`、`analysis.go`）：
  - `collectTCPFlows` 为每条连接保留两个方向的原始报文段，记录连接中是否有被识别为 HTTP 的包（`hasHTTP`），以及某个方向是否因预算而未读完（`cutAB`、`cutBA`）。
  - 明文连接由 `plainHTTP` 读取。只有某方向开头就是 HTTP 消息、连接中有被识别为 HTTP 的包、或端口是常见 HTTP 端口（80、8000、8008、8080、8081、8888、3128）时才深入扫描，其他协议内容里的 HTTP 文本不受影响。有请求的方向是客户端方向；没有请求时，发出响应的一侧是服务器。TLS 连接的解密分支提取为 `decryptedHTTP`，事务报告与文件 / 凭据提取共用。
  - `request_seq` / `response_seq` 改为承载消息首字节的实际包序号，`request_ts` 为该包的时间，`response_ts` 为响应最后一个被捕获字节所在包的时间，耗时为两者之差。解密流量没有逐包信息，沿用连接内序号。
  - 事务 JSON 增加 `response_truncated`（抓包只有响应体的开头：`response_body_len` 字节，声明长度为 `content_length`）和 `response_binary`（二进制响应体，`response_preview` 为空）；汇总增加 `truncated`（响应体不完整的响应数）。因单条连接 2 MiB 预算而未读完的响应体不标为不完整。
- 前端（HTTP 事务页）：
  - “响应体”对每个有响应的事务都显示；抓包缺字节时显示“已捕获大小 / 声明长度”并加“不完整”标签，悬停给出具体数值。没有声明长度（分块传输）时只显示已捕获大小。
  - “响应预览”对二进制响应体显示“二进制内容 (类型)”。
  - 汇总增加“响应体不完整”。抓包只有响应没有请求时，表格上方说明方法、Host、URI、User-Agent、耗时来自请求方向、无法解析；存在不完整响应体时说明常见原因。
  - 行键加入服务器端点，避免客户端用同一端口连接不同服务器时键重复。
- 测试：`internal/flow` 覆盖 run 的切分与预算；`internal/http1` 覆盖采样流的响应、从消息中间开始的 run、伪消息起始、不完整响应体在下一消息处结束、预算截断、二进制与中文预览；`internal/store` 覆盖采样抓包列出全部响应、同一连接多事务的耗时与包序号、其他协议不受影响、预算截断不误标；Vitest 覆盖响应体与预览文案；Playwright 新增“list the responses of a sampled one-directional capture and say what is missing”。
- 结果：该文件列出全部 1963 个响应（此前 140 个），全部为孤立响应、响应体不完整，页面给出原因。方法、Host、URI、User-Agent、耗时需要抓包同时包含请求方向才能解析，请检查抓包工具的方向与采样配置。

### 17.56 不完整响应体的预览

背景：§17.55 之后，响应体不完整的事务在“响应预览”一列仍多是“—”：抓包只保留了响应头的响应没有响应体字节可预览；抓到的字节是二进制内容时只显示“二进制内容 (类型)”。用户希望不完整的响应体也展示预览。PacketLens 对不完整和二进制的响应体同样给出已捕获字节的预览，acapa 采用相同的取舍。**API 字段不变，`response_preview` 的取值范围扩大**；无鉴权。

- 解析（`internal/http1/http1.go`）：
  - `Message` 增加 `Head`：状态行或请求行与各头部行，每行一条。
  - 抓包不完整的二进制响应体给出预览：前 64 字节逐字节写出，可打印 ASCII 原样，反斜杠写作 `\\`，其余写作 `\xNN`，例如 `\xff\xd8\xff\xe0\x00\x10JFIF\x00`。完整的二进制响应体仍只置 `response_binary`，不生成预览。
- 报告（`internal/store/http1.go`）：响应体不完整且一个字节都没抓到时，`response_preview` 为响应头，各行以 `\n` 分隔；其余情况仍是响应体已捕获字节的预览。
- 前端（HTTP 事务页）：响应头形式的预览在一行内以“ · ”分隔显示，悬停用 Tooltip 逐行完整展示（最宽 640 px，等宽字体）。响应体形式的预览不变。
- 测试：`internal/http1` 覆盖不完整的二进制 / 文本响应体的预览与 `Head`；`internal/store` 覆盖只有响应头的响应以响应头为预览；Vitest 覆盖单行形式与响应头预览的判定；Playwright 的采样抓包用例增加转义预览、响应头预览与悬停内容的断言。
- 结果：§17.55 那份抓包的 1962 个不完整响应都显示响应头预览，悬停可读到 `Server`、`Date`、`Content-Length`、`ETag`、`x-oss-request-id` 等全部头部。

### 17.57 威胁情报库改为启动时从目录加载

背景：威胁情报页靠“导入 IoC 库 / 白名单 / GeoIP”“导入 MMDB”和三个“清空”按钮维护本地库，库保存在数据库的 `intel_iocs`、`intel_allowlist`、`intel_geo`、`intel_mmdb` 表里，每次出报告都从库里读出并重新解析。用户要求不在前端维护这些库，改为后端启动时全局加载 `bin/data/lib/` 下的库文件；文件不存在、加载失败或为空时，页面提示“xx 库为空”并给出下载地址。**移除 6 个导入 / 清空接口，新增 1 个只读接口；`GET /captures/{id}/intel` 的响应结构不变**；无鉴权。

- 库目录：数据目录下的 `lib/`（`Config.LibDir()`，按 `bin/acapa serve` 的启动方式即 `bin/data/lib/`），启动时自动创建。acapa 启动时读一次，所有抓包的情报报告和主机归属共用；增删或替换文件后需要重启。每个库的结果写一行日志（`intel: library read` / `library not available`）。
- 文件（`internal/intel/library.go` 的 `LoadDir`）：
  - `*.mmdb`：MaxMind 库，按内容（`database_type`）区分国家库和 ASN 库，改名也可以；同一种有多个时取文件名序在前的。
  - `allowlist*`：白名单；`geoip*`：自定义网段归属（`cidr,国家,国家代码,ASN,组织`），优先于 MMDB。两者可选，没有时不提示。
  - 其余文件都算 IoC 库，多个文件累加、去重。隐藏文件、子目录和 `.md` 不读。
- IoC 库格式：`https://cybercrime-tracker.net/all.php` 返回纯文本，每行一个 `主机[:端口]/路径`，不带协议。原来的列表解析会把这样的行当成文件名，永远匹配不上，所以 `intel.ParseList` 增加对它的识别：主机（IP 或域名）作为指标，`http://` 和 `https://` 两种形式的目标各作为一条 URL 指标；路径保留大小写。带协议的 URL、同一行多个指标保持原有读法。实测该列表 22,700 行、15,893 个主机，去重后 60,851 条指标。
- 状态：每个库为 `ready`、`missing`（没有文件）、`empty`（文件里没有条目）或 `invalid`（文件读不了或解析失败，`error` 指明文件和原因，例如把网页或二进制文件存成了库文件、MMDB 损坏）。
- 存储：`Store` 持有启动时载入的 `intel.Libraries`（IoC / 白名单匹配器、GeoDB 与计数），`IntelReport` 和主机归属直接使用，不再每次从数据库读取和解析 MMDB。库文件不存在不影响启动。旧版本导入到数据库 `intel_*` 表的内容不再读取，表本身保持不动。
- API：移除 `POST` / `DELETE /api/v1/intel/iocs`、`/intel/allowlist`、`/intel/geoip` 与 `POST /api/v1/intel/mmdb`（现为 404）；新增 `GET /api/v1/intel/libraries`，返回库目录的绝对路径和每个库的 `name`、`state`、`files`、`entries`、`error`、`built_at`（MMDB 构建时间）。
- 前端（威胁情报页）：去掉导入、上传 MMDB、清空按钮和导入对话框；新增 `GET /api/v1/intel/libraries` 查询，国家库、ASN 库、IoC 库任一不是 `ready` 时，页面顶部给出警告“以下威胁情报库为空：…”，正文列出库目录的绝对路径、每个库的下载地址（国家库与 ASN 库为 Loyalsoldier geoip 的两个 mmdb，IoC 库为 cybercrime-tracker 的 `all.php`，并注明文件名不限），加载失败的库附上原因。库状态加载失败时给出错误提示。“刷新”同时刷新指标和库状态。
- 测试：`internal/intel` 覆盖 `主机/路径` 行的解析、目录加载（各种库就绪、说明文件被忽略）和不可用库的状态（空文件、损坏的 MMDB、空列表、网页、二进制文件）；`internal/store` 与 `internal/api` 的情报测试改为从目录加载，并覆盖库状态接口与旧接口 404；`cmd` 覆盖启动时读取库、创建 `lib/` 与损坏文件的报告；`internal/config` 覆盖 `LibDir()`；Vitest 覆盖库标签、下载地址和需要提示的库；Playwright 在服务启动前写入库文件，原用例改名为“score indicators with the IoC library, allowlist and GeoIP read at start-up”，新增“warn about missing threat intel libraries and say where to get them”（另起一个库目录里只有损坏文件的服务，核对提示文字、目录路径、三个下载地址与按钮已移除）。
- 结果：用 Loyalsoldier 的 `GeoLite2-Country.mmdb`（3.4 MB）、`GeoLite2-ASN.mmdb`（9.1 MB）和真实的 `all.php` 启动，三个库共约 107 ms 读入；情报报告与主机清单的归属正确，例如 `183.36.31.73` → China / AS4134 Chinanet，请求耗时与改动前持平。

### 17.58 Makefile 下载威胁情报库

背景：§17.57 之后威胁情报库是 `bin/data/lib/` 下的文件，需要用户自己从三个地址下载。用户要求在 Makefile 中增加下载库文件的能力。

- `make libs`：下载 `GeoLite2-Country.mmdb`、`GeoLite2-ASN.mmdb`（Loyalsoldier geoip 的 release）和 `all.php`（cybercrime-tracker），三个地址与页面提示的一致。可覆盖的变量：
  - `LIBDIR`：下载位置，默认 `bin/data/lib`（acapa 默认数据目录下的 `lib/`）；
  - `PROXY`：经该代理下载，例如 `make libs PROXY=http://127.0.0.1:10811`；不设置时 curl 按环境变量 `https_proxy` 等行事；
  - `GEOIP_RELEASE`、`IOC_LIST`：下载来源，留给镜像或测试用。
- 每个文件先下到同目录下以 `.` 开头的临时文件，校验通过后才 `mv` 替换旧文件；acapa 不读隐藏文件，下载中断留下的临时文件不影响库状态，下次运行会覆盖。
  - `.mmdb`：末尾 128 KiB 内必须有 MaxMind 的元数据标记，否则报“not a MaxMind database”；
  - IoC 列表：不能是空文件，开头不能是网页（`<!doctype html` 或 `<html`），否则报“empty or a web page”。
  - curl 带 `-f`，HTTP 错误直接失败；失败时 `make` 以非零退出，已下载成功的其他文件照常替换，出错的文件保持原样。
- `make libs` 不挂在 `make build` 上（构建不应依赖网络），也可以用来更新库，更新后同样需要重启 acapa。
- 文档：两份 README 的“威胁情报库”一节改为 `make libs` 的用法，“构建与运行”的命令里加一行；`config.yaml` 的数据目录注释提到 `make libs`。
- 验证：经代理真实下载三个文件后启动 acapa，三个库均为 `ready`（国家库构建于 2026-12-22，ASN 库 2026-12-23，IoC 60,851 条）；代理不可达时 `make` 退出码为 2 且已有文件未被改动；用本地文件模拟网页、空文件和截断的 MMDB，均被拒绝且原文件保持不变。

### 17.59 IoC 库改用 PhishTank 的 online-valid.csv

背景：用户要求 IoC 库改为从 `https://data.phishtank.com/data/online-valid.csv` 下载。该文件是 CSV，每行一条钓鱼记录，列为 `phish_id`、`url`、`phish_detail_url`、`submission_time`、`verified`、`verification_time`、`online`、`target`，其中 `url` 是完整钓鱼 URL，也是核心拦截指标。**API 与目录约定不变；`make libs` 的下载地址和 User-Agent 变了**；无鉴权。

- 解析（`internal/intel/phishtank.go`）：`ParseList` 先看文本首行是否为含 `phish_id` 和 `url` 列的表头，是则按 PhishTank CSV 读取（`encoding/csv`，兼容引号内逗号），否则按原有列表读。每条记录只取 `url`：
  - 归一化为“主机 + 路径 + 查询”：主机小写、去掉端口与用户信息、去掉末尾的点；空路径补 `/`；去掉 `#` 片段；空格和非 ASCII 字节按浏览器做法写成百分号编码；记录里混入的 HTML 实体（`&amp;`）还原为字符。
  - 每条记录生成 `http://` 和 `https://` 两条 URL 指标，因为抓包一侧的协议是按端口 / TLS 推断的。
  - 主机、IP 不作为指标，`phish_detail_url`、`target` 等其他列不使用。
- 为什么不把主机当指标：实测 2026-12-26 的文件有 40,013 条记录，约 58% 落在 90 个公共服务上（`qrco.de` 4,530 条、`q-r.to`、`l.ead.me`、`docs.google.com`、`bit.ly`、`sites.google.com`、Adobe、Dropbox、jotform 等）；而且 `www.surveymonkey.com`、`pay.hotmart.com`、`www.cognitoforms.com`、`t.me` 这类正常服务也各有十条左右的记录，靠“记录数阈值”区分不出专用钓鱼域名。把主机当指标会让任何访问这些服务的抓包被判严重。因此 PhishTank 记录只在抓包里能看到完整请求 URL 时命中（明文 HTTP 或已解密的 TLS）；`主机/路径` 形式的列表（cybercrime-tracker）仍然支持，其主机和 URL 都是指标，可同时放入 `lib/`。
- 结果（实测）：40,007 条记录有效、6 条因主机含非 ASCII 字符等被跳过，去重后 78,882 条 URL 指标，解析约 70 ms。
- 下载：`make libs` 的 `IOC_LIST` 改为该地址，文件名 `online-valid.csv`。PhishTank 对 curl 默认 User-Agent 返回 403，对带应用标识的返回 302 / 200，所以 curl 带 `-A "$(USER_AGENT)"`（默认 `acapa/1.0`，可覆盖）；这台机器直连被 Cloudflare 拒绝，经代理可用。
- 前端：库为空时提示的 IoC 库下载地址改为该 CSV，仍注明文件名不限。
- 测试：`internal/intel` 覆盖 PhishTank 记录的读取（端口、片段、空路径、引号内逗号、HTML 实体、用户信息、IP 主机、空格、非 ASCII 主机被跳过、其他 CSV 按列表读）以及目录加载时与其他 IoC 文件合并去重；Vitest 覆盖新的下载地址；Playwright 的库夹具改为含一条 PhishTank 记录的 `online-valid.csv`，断言 URL 行判严重、主机行保持正常、缺库提示给出新地址。
