# acapa

[English](README.en.md) | **简体中文**

**acapa** 是一个服务端的离线抓包分析平台：上传 pcap / pcapng / snoop 抓包文件，由服务端逐包解析并存入 SQLite，通过 REST API 供外部系统取用解析结果，同时提供效仿 [PacketLens](https://github.com/ddosi/PacketLens) 体验的 Web 分析工作台。

PacketLens 完全在浏览器内解析；acapa 把解析放到服务端并持久化，因此解析结果可以被程序直接消费，多人也可以共享同一份结果。整个平台是一个 Go 二进制，前端构建产物嵌入其中，除 SQLite 外没有外部依赖。

## 功能特性

- **文件格式**：pcap、pcapng、snoop。
- **逐包入库**：每个数据包一行摘要（地址、端口、协议、Info、TCP 标志与异常等），外加协议树和原始字节。截断或畸形的数据包不会中断解析；服务中途重启后，未完成的任务自动恢复。pcap 文件中间有无法识别的字节时，跳过并继续解析后面的数据包，同时在抓包上给出告警。
- **协议树**：Wireshark 风格的逐字段展开，与十六进制视图双向联动高亮。以太网、VLAN、ARP、IPv4、IPv6 及扩展头、TCP、UDP、ICMPv4/v6、DNS/mDNS、HTTP、TLS、QUIC、SMB、MQTT、MySQL、PostgreSQL、Syslog、NBNS、FTP、SMTP、POP3、IMAP、IRC、Redis 有专用解码器，其余协议自动生成通用字段树。
- **数据包工作台**：Wireshark 风格显示过滤器、快捷条件、时间范围框选、相对 / 绝对时间、键盘翻包，以及按过滤结果导出 CSV / pcap。
- **流量分析**：总览（KPI、协议构成、流量时间轴、TOP 会话与端点）、协议分层（点击层级下钻过滤）、会话 / 端点 / 服务端口、TCP/UDP 流分析（RTT、重传、Follow Stream）、图表和拓扑图。
- **应用层分析**：DNS 事务、HTTP 事务（HTTP/1.1 与 HTTP/2）、TLS 握手（SNI、版本、密码套件、ALPN、JA3/JA4/JA3S、后量子与国密套件）、X.509 证书（可下载 DER）、明文凭据，以及从 HTTP、TFTP、SMB 中提取的文件。
- **TLS 解密**：导入 SSLKEYLOGFILE，或自动读取 pcapng 中的解密密钥块（DSB）；支持 TLS 1.2 / 1.3 的 AES-GCM 与 ChaCha20-Poly1305。解密后的明文会回灌到 HTTP 事务、凭据、文件和告警。
- **安全诊断**：45 条内置规则（端口扫描、SYN Flood、DNS 隧道、DGA 域名、明文凭据、SQL 注入 / XSS、可疑证书、弱 TLS 等），以及信标回连与长连接行为分析；提供告警研判、资产风险榜、IoC 指标、抑制规则、案件与证据导出、审计日志。
- **威胁情报**：启动时从 `data/lib/` 读取的 IoC 库、白名单和 GeoIP / ASN 库（MMDB 或 CSV），离线评分和人工裁决；库为空时页面给出下载地址。
- **主机取证与报告**：主机清单（MAC、OUI 厂商、操作系统猜测、ARP 绑定、DHCP 事件）；报告可导出为 Markdown、HTML、JSON、CSV、pcap、IoC 清单、资产清单或证据清单。
- **工具与界面**：TCPDUMP 命令可视化生成器；中文 / 英文切换；暗色 / 亮色主题；自适应布局。
- **REST API**：界面用到的全部数据都可以通过 JSON API 获取，数据包接口支持与界面相同的显示过滤器表达式。

## 工作原理

```
浏览器（React 单页应用，构建产物嵌入二进制）
   │  /api/v1/*（JSON）+ 静态资源
   ▼
acapa serve ─────────────────────────────────────────────
  api        HTTP 路由与 handler
  ingest     上传、任务队列、解析 worker、启动恢复
  pcapfile   pcap / pcapng / snoop 读取
  decode     分层解码，产出摘要列与 Info
  prototree  协议树
  analyze    TCP 异常与协议分层等事实聚合
  store      SQLite 仓储与迁移
  webui      内嵌前端
   │
   ▼
{data.dir}/acapa.db    {data.dir}/uploads/    {data.dir}/tmp/

外部系统 ──► /api/v1/*
```

上传的文件先落盘并记为 `queued`，进程内的单个 worker 按顺序解析。每个数据包解码后，与协议树、原始字节一起批量写入 SQLite，同时累计协议分层、主机、应用层事务、告警等事实。解析结束后（无论成功或失败）原始文件即被删除，之后的查询与导出都基于数据库。

## 快速开始

### 环境要求

- Go 1.27.5 或更高
- Node.js 与 pnpm。pnpm 版本由 `web/package.json` 的 `packageManager` 固定为 12.30.1，启用 corepack（`corepack enable`）后自动使用
- 只运行已构建好的二进制时，不需要以上工具

当前在 Go 1.27.5、Node.js 26、pnpm 12.30.1 下验证。SQLite 驱动是纯 Go 实现，构建不依赖 CGO。

### 构建并运行

```bash
make build                               # 构建前端，编译出 bin/acapa，并复制示例配置
make libs                                # 可选：下载威胁情报库（GeoIP 与 IoC）到 bin/data/lib
cd bin
./acapa serve --config ./config.yaml
```

示例配置监听 `0.0.0.0:8080`。用浏览器打开 `http://<主机>:8080`，把抓包文件拖进上传区即可。

不带参数的 `./acapa serve` 使用内置默认值，只监听 `127.0.0.1:8080`。在源码目录调试时也可以直接 `make run`。

### 配置

| 配置项 | Flag | 环境变量 | 默认值 | 说明 |
|---|---|---|---|---|
| `server.addr` | `--addr` | `ACAPA_SERVER_ADDR` | `127.0.0.1:8080` | HTTP 监听地址 |
| `data.dir` | `--data-dir` | `ACAPA_DATA_DIR` | `data` | 数据目录，数据库、上传文件、临时文件和威胁情报库（`lib/`）都在这里 |
| `upload.max_size` | `--max-upload-size` | `ACAPA_UPLOAD_MAX_SIZE` | `2GiB` | 单个上传文件上限，支持 `500MiB`、`2GiB` 等写法，纯数字按字节计 |

```yaml
server:
  addr: "0.0.0.0:8080"
data:
  dir: "data"
upload:
  max_size: "2GiB"
```

- 优先级：flag > 环境变量 > 配置文件 > 默认值。
- 配置文件由 `--config` 指定；未指定时依次查找 `./acapa.yaml`、`$HOME/.acapa.yaml`，找不到不报错。
- 仓库根目录的 `config.yaml` 是示例配置，`make build` 会把它复制为 `bin/config.yaml`。
- 完整的 flag 列表见 `./acapa serve --help`。

## 使用

### 页面

打开一个抓包文件后进入工作台，左侧导航按用途分组：

| 页面 | 用途 |
|---|---|
| 总览 | KPI、协议构成、流量时间轴、TOP 会话与端点 |
| 数据包 | 显示过滤器、时间范围框选、数据包列表、协议树与十六进制联动、导出 CSV / pcap |
| 协议分层 | 按封装路径统计包数与字节，点击层级跳转到对应的数据包 |
| 会话 / 端点 | IPv4 / IPv6 / TCP / UDP / 以太网会话，端点与服务端口统计 |
| 流分析 | TCP/UDP 流的 RTT、重传与 Follow Stream |
| 图表 | 协议吞吐、包长分布、TCP 事件、TCP 标志分布、TOP 服务端口 |
| 拓扑 | 主机之间的流量关系图，双击节点查看相关数据包 |
| DNS 分析、HTTP 事务、TLS / 证书 | 应用层事务、握手、证书与 TLS 解密 |
| 明文凭据、提取的文件 | 从明文和解密流量中提取的凭据与文件 |
| 态势研判 | 告警队列、资产风险榜、IoC 指标、案件、抑制规则、审计日志 |
| 威胁情报 | IoC 库、白名单、GeoIP / ASN 与评分 |
| 主机清单 | 主机、ARP 绑定、DHCP 事件 |
| 分析报告 | 汇总流量、应用层与安全结论，支持多种格式导出 |
| TCPDUMP 命令生成 | 纯前端的 tcpdump 命令生成器，附参数说明 |

在数据包页面，`↑` / `↓` 切换数据包，`Enter` 应用过滤器，`Esc` 关闭抽屉。

### 显示过滤器

过滤器由字段、比较运算符和逻辑运算符组成，表达式最长 512 字节。

- 逻辑运算：`&&`（and）、`||`（or）、`!`（not），可用括号分组。
- 比较：`==`、`!=`。数值字段还支持 `<`、`<=`、`>`、`>=`；文本字段支持 `contains` 和 `matches`（正则）。
- 协议可以直接作为条件：`tcp`、`udp`、`ip`、`ipv4`、`ipv6`、`arp`、`icmp`、`icmpv6`、`dns`、`http`、`tls`、`dhcp`、`smb`、`snmp`、`telnet`、`smtp`、`pop3`、`imap`、`irc`、`redis`、`mqtt`、`ldap`、`tftp`、`ftp` 等，另有 `payload`、`plaintext`、`broadcast`。
- 常用字段：
  - 地址：`ip.addr`、`ip.src`、`ip.dst`（支持 CIDR）、`eth.addr`、`eth.src`、`eth.dst`
  - 端口：`tcp.port`、`udp.port`、`port`，以及对应的 `srcport`、`dstport`
  - 帧与载荷：`frame.len`、`frame.time_ns`、`payload_len`、`malformed`、`checksum_bad`、`layer`
  - TCP：`tcp.flags.syn` 等标志位，`tcp.analysis.retransmission` 等 TCP 异常
  - 应用层：`dns.qry.name`、`dns.qry.type`、`http.host`、`http.request.method`、`http.request.uri`、`http.response.code`、`tls.sni`、`tls.version`
  - 其他：`protocol`、`service`、`info`

```
tcp
ip.addr==10.0.0.1
tcp.port==443 && ip.addr==192.168.1.0/24
http.request
dns.qry.name contains example
tls.sni == example.com
http.request.uri matches "^/api/"
(icmp || icmpv6) && ip.addr==10.0.0.1
```

更多示例见界面内的“使用帮助”页。同样的表达式可以用在 API 的 `filter` 参数上。

### HTTP 事务

HTTP 事务按 TCP 连接还原：同一连接上的请求与响应按先后顺序配对，方法、Host、URI、User-Agent 和耗时来自请求方向。抓包只有响应、没有请求时（例如只抓了服务器到客户端的单向流量），这些列为空，响应仍会全部列出并标为“孤立响应”。

抓包经过采样、丢包或在传输完成前结束时，响应体不完整：“响应体”一列显示“已捕获大小 / 声明长度”并标记“不完整”（API 字段 `response_truncated`）。预览始终针对抓包实际保留的内容：不完整的响应体如果抓到了二进制字节，按 `\xNN` 转义显示；一个字节都没抓到时，预览显示响应头，悬停可看完整内容。完整的二进制内容不生成预览（`response_binary` 为 `true`）。

### 威胁情报库

威胁情报库是数据目录下的 `lib/`（按上面的启动方式即 `bin/data/lib/`）。acapa 启动时读取一次，所有抓包共用；增删或替换文件后需要重启。目录不存在时会自动创建，缺少某个库时“威胁情报”页会列出下载地址。

| 文件 | 说明 |
|---|---|
| `GeoLite2-Country.mmdb` | GeoIP 国家库，从 <https://raw.githubusercontent.com/Loyalsoldier/geoip/release/GeoLite2-Country.mmdb> 下载 |
| `GeoLite2-ASN.mmdb` | GeoIP ASN 库，从 <https://raw.githubusercontent.com/Loyalsoldier/geoip/release/GeoLite2-ASN.mmdb> 下载 |
| `online-valid.csv`（文件名不限） | IoC 库，从 <https://data.phishtank.com/data/online-valid.csv> 下载；每行一条已核验且在线的钓鱼记录，取其中的 `url` 作为指标 |
| `allowlist*.txt` | 可选，白名单：每行一条 IP / 域名 / URL / 哈希 / 文件名 |
| `geoip*.csv` | 可选，自定义网段归属：每行 `cidr,国家,国家代码,ASN,组织`，优先于 MMDB |

`.mmdb` 文件按内容区分国家库和 ASN 库，改名也可以。隐藏文件、子目录和 `.md` 文件不读取。

IoC 的匹配方式：

- PhishTank 记录只以完整 URL 作为指标（`http://` 和 `https://` 两种形式，去掉端口和 `#` 片段），抓包里能看到完整请求 URL（明文 HTTP 或已解密的 TLS）时才命中。主机本身不算指标：钓鱼页面大量存在于 `docs.google.com`、短链服务等公共平台上，只看到域名或 SNI 时无法据此判定。
- 每行一个 `主机/路径` 的列表（如 cybercrime-tracker）同样可用，这种列表的主机和 URL 都是指标。

在源码目录执行 `make libs` 即可下载上表的前三个文件：

```bash
make libs                                    # 下载到 bin/data/lib
make libs PROXY=http://127.0.0.1:10811       # 访问 GitHub 需要代理时
make libs LIBDIR=/var/lib/acapa/lib          # 数据目录不在 bin/data 时
```

每个文件先下到临时文件，确认是 MaxMind 库或非网页的文本后才替换旧文件；下载失败或内容不对时 `make` 报错退出，已有的库保持不变。`make libs` 也可以用来更新库，更新后同样需要重启。

`GET /api/v1/intel/libraries` 返回库目录和每个库的状态（`ready`、`missing`、`empty` 或 `invalid`）、条目数，以及 MMDB 的构建日期。

### TLS 解密

在“TLS / 证书”页导入 SSLKEYLOGFILE（支持 TLS 1.2 的 CLIENT_RANDOM 和 TLS 1.3 的流量密钥），密钥只保存在当前抓包中。pcapng 文件内嵌解密密钥块（DSB）时会自动读取。

- 支持的密码套件：AES-GCM 与 ChaCha20-Poly1305。
- 解密出的明文会还原为 HTTP/1.1、HTTP/2 事务，并回灌到凭据、文件和告警。
- 无法解密时面板会说明原因，例如无密钥、不支持的套件或握手不完整。

### 语言与主题

右上角可以切换中文 / English，旁边的按钮切换暗色 / 亮色主题（默认暗色）。语言和主题都保存在当前浏览器中。界面支持中英文，但后端导出的报告正文目前是中文。

## REST API

API 位于 `/api/v1`，返回 JSON，目前没有鉴权。

### 从上传到读取结果

```bash
# 上传：multipart 表单，字段名 file，可选的 name 字段指定显示名称；返回 202 与抓包记录
curl -F "file=@sample.pcap" http://127.0.0.1:8080/api/v1/captures

# 轮询状态：status 依次为 queued、processing、completed，失败时为 failed
curl http://127.0.0.1:8080/api/v1/captures/1

# 分页读取数据包，filter 接受显示过滤器表达式
curl "http://127.0.0.1:8080/api/v1/captures/1/packets?page=1&page_size=100&filter=tcp.port%3D%3D80"

# 读取单个数据包的协议树与原始字节（raw_hex、raw_base64）
curl http://127.0.0.1:8080/api/v1/packets/2

# 导出报告与过滤后的 pcap
curl -o report.md "http://127.0.0.1:8080/api/v1/captures/1/report/export?format=markdown"
curl -o http.pcap "http://127.0.0.1:8080/api/v1/captures/1/packets/export?format=pcap&filter=tcp.port%3D%3D80"
```

- 分页接口返回 `{ "total": N, "page": N, "page_size": N, "items": [...] }`。
- 解析时跳过了文件中无法识别的字节，抓包记录的 `warning` 字段说明跳过了哪些；其余情况为空字符串。
- 出错时返回 `{"error":{"code":"...","message":"..."}}`，状态码为 400、404、405、409、413 或 500。
- 数据包列表支持的结构化参数：`protocol`、`ip`、`src_ip`、`dst_ip`、`port`、`src_port`、`dst_port`、`from`、`to`、`q`，以及 `sort`、`order`、`page`、`page_size`。

### 接口一览

`{id}` 是抓包记录的 ID。除特别说明外，路径都以 `/api/v1/captures/{id}` 开头。

| 分类 | 接口 |
|---|---|
| 健康检查 | `GET /api/v1/health` |
| 抓包文件 | `GET`、`POST /api/v1/captures`；`GET`、`DELETE /api/v1/captures/{id}` |
| 数据包 | `GET /packets`；`GET /packets/export`（`format=csv` 或 `pcap`）；`GET /api/v1/packets/{id}` |
| 统计 | `GET /stats/` 下的 `protocols`、`endpoints`、`conversations`、`timeline`、`protocol-timeline`、`lengths`、`tcp-events`、`tcp-flags`、`layers` |
| 流量 | `GET /traffic/` 下的 `conversations`、`endpoints`、`services`、`topology` |
| 应用层 | `GET /app/` 下的 `dns`、`http`、`http2`、`tls`、`certs`、`credentials`、`files` |
| TLS 解密 | `GET`、`POST`、`DELETE /app/tls/keys`；`GET /app/tls/decrypt` |
| 下载 | `GET /app/certs/{sha}/download`；`GET /app/files/{sha}/download` |
| 流 | `GET /flows`；`GET /flows/stream` |
| 主机 | `GET /hosts`；`GET /hosts/arp`；`GET /hosts/dhcp` |
| 安全 | `GET /security`；`PATCH /security/alerts/{alert_id}`；`GET`、`POST /security/suppressions`；`DELETE /security/suppressions/{sid}`；`GET`、`POST /security/cases`；`GET`、`DELETE /security/cases/{case_id}`；`GET /security/cases/{case_id}/export`；`GET /security/audit` |
| 报告 | `GET /report`；`GET /report/export`（`format` 取 `markdown`、`html`、`json`、`csv`、`ioc`、`ioccsv`、`assets`、`pcap`、`manifest`、`manifestmd`） |
| 威胁情报 | `GET /intel`；`PATCH /intel/verdicts`；库状态 `GET /api/v1/intel/libraries` 不以 `/api/v1/captures/{id}` 开头 |

各接口的查询参数以 `internal/api` 中的 handler 为准。

## 运维须知

- **没有鉴权**：能访问端口的任何人都可以上传、读取和删除数据。内置默认只监听回环地址；需要对外服务时，请放在受信网络中，或在反向代理上增加访问控制。
- **数据目录**：`{data.dir}/acapa.db` 是数据库，`uploads/` 存放排队或解析中的文件，`tmp/` 存放正在接收的上传，启动时自动创建。备份时停止服务，再复制整个目录。
- **原始文件不保留**：解析结束后上传的文件即被删除，也不提供原文件下载；pcap 导出是由数据库中的数据包重新生成的。
- **磁盘占用**：除协议树和原始字节外，数据库还保存各类分析事实，因此明显大于抓包文件。参考值：100 万个 60 字节小包的抓包，数据库约为抓包文件的 85 倍，解析入库约 1.2 万包/秒；小包占比越高，倍数越大。请按上传上限（默认 2 GiB）预留磁盘空间。
- **损坏的文件**：pcap 中段无法识别的字节会被跳过并给出告警。文件在末尾被截断，或损坏处之后找不到完好的记录时，抓包记为失败，已解析出的数据包仍可浏览。
- **排队解析**：单个 worker 按顺序解析，一次上传多个文件时会依次处理，首页每秒刷新进度。解析途中删除文件会返回 409。

## 开发

```bash
make dev        # 启动 Go 服务（8080）和 Vite 开发服务器（5173，/api 代理到 8080）
make test       # Go 测试 + 前端 Vitest 单元测试
make vet

# 浏览器验收：需要本机的 Playwright Chromium 和已构建的前端
cd web
pnpm exec playwright install chromium
pnpm build && pnpm e2e
```

测试分三层：Go 的单元与集成测试（`go test ./...`，用真实的临时 SQLite，手写解码器另有 fuzz 目标）；前端的 Vitest 单元测试；以及 Playwright 在真实浏览器里走完整流程的验收用例，测试用的抓包文件由 `web/e2e/fixtures.ts` 在内存中生成。

只执行 `go build` 也能编译通过，但此时二进制里没有前端，访问页面会返回 503 并提示先执行 `make web`。

```
cmd/                  命令行（Cobra）
internal/config/      配置项、默认值与配置文件查找
internal/model/       领域类型与 JSON 结构
internal/pcapfile/    pcap / pcapng / snoop 读取与 DSB 密钥块
internal/decode/      分层解码，产出数据包摘要列与 Info
internal/prototree/   协议树：专用解码器与通用回退
internal/analyze/     TCP 异常与事实聚合
internal/app/         应用层解析：DNS、HTTP、TLS、明文协议、凭据与文件
internal/filter/      显示过滤器编译为 SQL 条件
internal/flow/        TCP/UDP 流重组
internal/http1/       HTTP/1.1 流式还原
internal/http2/       HTTP/2 与 HPACK 解码
internal/tlsdec/      TLS 解密
internal/security/    诊断规则、研判、抑制规则、案件与审计
internal/intel/       IoC、白名单、GeoIP / ASN 与 MMDB 读取
internal/report/      报告与证据清单导出
internal/store/       SQLite 仓储与迁移
internal/ingest/      上传、任务队列、解析 worker、启动恢复
internal/api/         HTTP 路由与 handler
internal/webui/       go:embed 前端产物与 SPA 回退
web/                  React + TypeScript + Vite 前端工程
docs/superpowers/     设计文档与实施计划
```

前端栈：React 19、TypeScript、Vite、Ant Design、Apache ECharts、TanStack Query、React Router。

## 文档

- [设计文档](docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md)（中文）：架构、数据模型、API、各阶段的功能设计与验收标准。
- [实施计划](docs/superpowers/plans/)：每个阶段对应的任务拆解。
- 界面内的“使用帮助”页：过滤示例、快捷键和常用接口。

## 许可证

[MIT](LICENSE)

## 致谢

- [PacketLens](https://github.com/ddosi/PacketLens)：Web 工作台的交互与信息组织方式以它为参照。
- [gopacket](https://github.com/gopacket/gopacket)：抓包文件读取与分层解码；协议树和 Info 列的呈现方式参考 Wireshark。
- [Ant Design](https://ant.design/) 与 [Apache ECharts](https://echarts.apache.org/)：前端组件与图表。
