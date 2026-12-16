# 入库管线 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把上传的抓包文件接到解码器与 SQLite：`POST /api/v1/captures` 流式接收并校验，后台 worker 分批解析入库并更新进度与统计，启动恢复未完成的任务，删除时清掉上传文件，并记录 spec 第 14 节的性能数据。

**Architecture:** `internal/ingest` 的 `Service` 同时负责上传接收和唯一的解析 worker。`Receive` 把 multipart 的 `file` 分片流式写到 `tmp/` 下的临时文件，算 SHA-256/大小、嗅探格式，读完整个请求后插入 `queued` 记录、把文件改名到 `uploads/{id}`、唤醒 worker；`Run` 循环取 id 最小的 `queued` 记录，打开文件，逐包调 `decode.Packet`，按 1000 包或 8 MiB 攒批，每批一个事务写入 `packets`、`packet_details` 和进度列，终态写 `completed`/`failed` 并删上传文件。`internal/store` 增加队列、开始/重入的方法；API 加 `POST /api/v1/captures`，删除改经服务；`cmd/serve` 启动时 `Recover` 再起 worker 协程，退出时等它收尾。worker 用 `model.MarshalNode` 编码协议树以满足吞吐门槛。

**Tech Stack:** Go 1.27.5、已有的 `github.com/gopacket/gopacket` v1.8.1、`modernc.org/sqlite` v1.64.0（含 `modernc.org/sqlite/lib` 的错误码）、标准库（`mime/multipart`、`net/http`、`log/slog`）。不新增依赖。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md`，主要是第 8 节（8.1–8.5 入库管线）、9.2（上传与删除接口）、9.6（错误响应）、第 11 节（错误处理）、第 12 节（安全）、第 13 节（入库管线的测试）、第 14 节（性能）。

**验证记录:** 计划写完后，把这份文档里的代码块原样抽出来，在仓库之外的临时副本上按任务重放了一遍：每个任务结束时都能编译，`gofmt` 和 `go vet` 无输出，测试全部通过；每个"确认失败"的步骤里，失败的方式和写的一致。各任务结束时全仓库的测试数（`go test -v` 输出里 `--- PASS` 的行数）依次为 167、172、181、183、186、191、192，起点是上一份计划留下的 163 个。性能记录（任务 7，100 万包合成 pcap，帧长 60 字节，`/tmp` 上的临时数据目录）：解析入库 **1,000,000 包 / 68.3 秒 = 14,634 包/秒**（门槛 10,000）；数据库体积 `acapa.db` 6,459,310,080 字节 + WAL 6,732,112 字节 = 6,466,042,192 字节，pcap 76,000,024 字节，比值 **85.08**；在该文件上的接口耗时（3 次平均）：列表翻页（`page=5000&page_size=100`）81.6 ms、单包详情 0.4 ms、协议统计 0.1 ms、端点统计 1619.7 ms、会话统计 2487.2 ms、时间轴 466.2 ms。手写树编码前同样条件的吞吐是 9,431 包/秒，低于门槛，所以加了 `model.MarshalNode`。照着计划执行时如果遇到编译错误或测试失败，说明执行偏离了计划。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 8.1 状态机 `queued → processing → completed/failed` | 任务 1、3、4 |
| 8.2 上传：流式落临时文件、SHA-256、魔数、name 前后均可、插入记录、改名、通知、出错清理 | 任务 2、5 |
| 8.3 worker：取最小 id、缺失文件、开始事务、攒批、进度与统计、完成/失败、busy 重试、终态删上传文件、取消后置回 queued | 任务 1、3、6、7 |
| 8.4 启动恢复：清空 tmp、queued/processing 置回 queued | 任务 1、4、5、6 |
| 8.5 删除：queued/processing 返回 409、分批删除、删上传文件 | 任务 4、5、6 |
| 9.2 `POST /api/v1/captures`（202 + Capture）、`DELETE` | 任务 5、6 |
| 9.6 错误响应：400 `bad_request`、400 `unsupported_format`、413 `payload_too_large` | 任务 5 |
| 11 错误处理各行 | 任务 2、3、4、6 |
| 12 安全：文件名不参与路径、临时文件、上传大小上限 | 任务 2、4、5 |
| 13 入库管线：端到端上传→等待→API 取回、失败保留部分结果、启动恢复、删除 409 | 任务 5、6 |
| 14 性能：100 万包的吞吐、库大小比、翻页/详情/四个统计的耗时；吞吐低于 10000 包/秒先优化 | 任务 7 |
| 1.3 非目标（取消解析等） | 不做 |

## 取舍与出入

下面是本计划相对 spec 字面的取舍。请评审时一并确认；执行者和评审者不需要再就它们提问，但发现实现与这里的描述不符时要指出来。

1. **上传解析放在 `ingest.Service.Receive`**，API handler 只映射错误码。`Receive` 接受 Content-Type 和 body：`mime.ParseMediaType` 不是 `multipart/form-data` 或没有 boundary 报 `ErrBadMultipart`；`file` 分片用 `io.LimitReader` 式的限额读（读满上限 + 1 字节即 `ErrTooLarge`），一边算 SHA-256、大小和头 12 字节，一边写 `os.CreateTemp(tmpDir, "upload-*")`；`name` 分片可出现在 `file` 前后，去首尾空白，缺失或空时取上传文件名；`name` 超过 1024 字节报 bad_request（spec 没规定上限，防止名分片耗内存）；其他分片忽略。临时文件改名到 `uploads/{id}`，从不用文件名拼路径。
2. **上传与 worker 的可见性用一把互斥锁**。spec 8.2 是先插入 `queued` 记录再改名文件，worker 若在两步之间查询队列，会拿到记录却找不到文件并误判"上传文件不存在"。`Service.mu` 由 `Receive` 从 `CreateCapture` 到改名完成（含 `Notify`）一直持有，worker 的 `nextQueued` 取同一把锁，保证 worker 看到 `queued` 记录时上传文件已经就位。
3. **改名失败**（磁盘错误等）：已插入的记录置为 `failed`（error 写 `store the upload file: …`），临时文件删除，接口返回 500。spec 没有这条路径；这样不会把记录留在 `queued` 卡住队列。
4. **`link_type` / `link_type_name` 在 worker 打开文件后写入**（随 `StartCapture`），上传时只写 `format`（按前 12 字节魔数嗅探）。所以刚上传返回的 `queued` 记录里 link type 还是 0/空串；spec 8.2 本来就只在打开文件后取链路类型。
5. **`StartCapture` 清得比 spec 列的多**：除了删包、置 `processing`、清 `error`/`bytes_read`、写 `started_at`，还把 `packet_count`、`total_bytes`、`first_ts_ns`、`last_ts_ns`、`protocol_stats` 清零，`finished_at` 置空，并写入 `format`/`link_type`/`link_type_name`。重新解析从头开始，旧计数不能残留。删除旧包用一条 `DELETE FROM packets WHERE capture_id = ?`（外键级联删明细）。
6. **worker 的失败语义**：
   - 上传文件不存在：`error` 用 spec 原文"上传文件不存在，请重新上传"（给界面展示）；打开文件失败（魔数对但头损坏/太短）直接置 failed，error 是打开错误文本。
   - 读包出错：先把攒着的那批已经解出的包和进度写入，再置 failed；`error` 取 `pcapfile.Reader` 的错误文本，形如 `read packet 3: …`（已带包序号），不额外拼字节偏移。
   - 每包解码外层 `recover`：解码或编码 panic 变成 `decode packet N: panic: …`，该 capture 置 failed，当前批里已解出的前一包仍提交，服务继续处理下一个 capture。
   - 写库遇到 SQLite busy/locked（`*sqlite.Error` 主错误码为 `SQLITE_BUSY` 或 `SQLITE_LOCKED`）：初始尝试后最多重试 5 次，第 n 次重试前等 100ms×n；仍失败按读包失败处理（置 failed，保留已提交的批次）。`StartCapture`、`InsertPackets`、`FinishCapture`、`RequeueCapture` 都走这个重试。
   - 上下文取消：每轮检查 ctx；取消时用不随取消的 context 提交当前批、把记录置回 `queued`、保留上传文件并退出；重启后从头解析（`StartCapture` 删旧包）。最终进度写入阶段被取消也同样置回 `queued`。
   - 正常 EOF：剩余批写入后，再写一条只有进度、没有包的事务把 `bytes_read` 置为文件大小（0 包文件完成后进度也是 1、完成记录进度为 1），置 `completed`，删上传文件。`failed` 进入终态后同样删上传文件（spec 8.3 第 7 步对两种终态都适用）。
7. **批与进度**：一批不超过 1000 个包（加第 1001 个之前先落批），也不超过 8 MiB 原始字节（再加一个包会超出时先落批；单个包自身大于 8 MiB 时单独成批）。`protocol_stats` 按包数降序、同数按协议名升序；每个协议的 `bytes` 是已入库包的 `wire_len` 之和（与端点、会话统计一致）。`first_ts_ns`/`last_ts_ns` 是已入库包采集时间的最小/最大值；每批的 `bytes_read` 取 `pcapfile.Reader.BytesRead()`（带缓冲，可能略领先，spec 6.2 已说明）。
8. **启动恢复在 `cmd/serve` 启动 worker 之前调用**（`Recover` 清空 `tmp/` 下的文件与子目录，把所有 `queued`、`processing` 记录置为 `queued`）。`runServe` 退出时先 cancel worker 的 context，等它把当前批提交并置回 `queued` 后，再关闭数据库。
9. **删除经 `ingest.Service.DeleteCapture`**：先 `store.DeleteCapture`（沿用 409/404 和分批删包），再删 `uploads/{id}`（不存在忽略；其他错误只记警告仍返回 204——残留文件不影响正确性，只占磁盘）。分批删除仍不是端到端原子，延续上一份计划的搁置项。
10. **性能与 `model.MarshalNode`**：spec 14 的 100 万包记录由 `ACAPA_PERF=1` 启用的测试产出（默认跳过，常规 `go test ./...` 不变慢）。测试直接造 `queued` 记录并放好上传文件，由服务 worker 解析，计时从 `Notify` 到状态变为 `completed`（每 2ms 轮询一次）；列表翻页取 `page=5000&page_size=100`，单包详情取该页第一个包，四个统计接口用默认参数，各请求 3 次取平均；数据库体积取 `acapa.db` 加 `acapa.db-wal` 之和。手写 `model.MarshalNode` 与 `encoding/json` 对 `model.Node` 的输出逐字节一致（含转义规则），只为 worker 每包编码协议树时省下约一半 CPU（15µs → 8µs），把吞吐从 9,431 提到 14,634 包/秒。
11. **测试里的静态隔离**：`cmd/serve_ingest_test.go` 用独立的 `pflag.FlagSet` 调 `runServe`，不改 `serveCmd` 的全局 flags，避免影响其它测试；API 测试的 `newTestAPIWithSize` 在同一临时目录下建数据库、`uploads/`、`tmp/` 并返回两个目录路径。

## 交给下一份计划（前端）的事项

- `POST /api/v1/captures`：`multipart/form-data`，`file` 必填且只能一个，`name` 可选；成功 202 返回 Capture JSON（此时 `status=queued`、`link_type_name` 为空串、`progress=0`）；错误码：400 `bad_request`（不是 multipart、畸形 multipart、缺 file、多个 file、空文件、name 过长）、400 `unsupported_format`（魔数不对）、413 `payload_too_large`。
- `DELETE /api/v1/captures/{id}`：queued/processing 返回 409 `conflict`，其他状态 204 并删掉可能残留的上传文件。
- 进度与状态：`progress` 是 `bytes_read/size`，解析中随批更新；完成时 1。失败记录的 `error` 是英文原因（唯一的中文串是"上传文件不存在，请重新上传"），可直接显示在横幅/悬停提示里。
- 列表/数据包/统计接口契约不变；`GET /api/v1/packets/{id}` 的 `tree` 由 worker 用 `model.MarshalNode` 编码，字节与 `encoding/json` 一致。
- spec 9.3 的 `protocol` 筛选是单值、10.3 的筛选栏要多选——前端计划开始前仍需决定（发多次请求或逗号分隔）；`Cache-Control` 留给前端计划。
- 性能参考值见上面的"验证记录"：在 100 万包文件上端点统计和会话统计约 1.6–2.5 秒，时间轴约 0.47 秒，翻页 82 毫秒，详情小于 1 毫秒。

## Global Constraints

- 模块路径 `github.com/sre-zone/acapa`，Go 1.27.5。不新增依赖，go.mod 和 go.sum 不变。
- 每个新的 `.go` 文件以 `cmd/root.go` 顶部的 MIT 许可头开头：原样复制它的第 1–21 行，后面跟一个空行。本计划的代码块从 `package` 行开始，省略了许可头。修改的已有文件保留原有的 21 行许可头（没有这个空行）。
- 代码通过 `gofmt -l .`（无输出）和 `go vet ./...`。
- 数据库 schema 不变（不加迁移）；连接参数不变（WAL、synchronous=NORMAL、busy_timeout=5000、foreign_keys=1、journal_size_limit=64MiB）。测试用真实的临时文件 SQLite，不 mock 仓储；HTTP 测试用 `httptest`。
- API 错误体沿用 `{"error":{"code":...,"message":...}}`；新增 413 的 code 是 `payload_too_large`，格式错误 400 是 `bad_request`，魔数不对 400 是 `unsupported_format`。
- worker 把 Info/协议树按既有解码结果入库，不改 `internal/decode`、`internal/prototree` 的输出；`model.MarshalNode` 必须与 `encoding/json` 对 `model.Node` 的输出逐字节一致。
- 提交信息用英文：`feat:`、`fix:`、`test:`。每次只 `git add` 任务里列出的文件。
- 默认不写代码注释；只在原因不明显时写一行。

## Review Focus

以下是 spec 隐含、但主流程测试不会自然覆盖、最容易伤到使用者的输入或情形。每一条都在对应任务里补了测试。

1. **上传的边界与清理**：不是 multipart、畸形 multipart、缺 `file`、多个 `file`、空文件、魔数不对、刚好等于/超过大小上限、`name` 在 `file` 前后或超长。预期：按 400/413 拒绝，不建记录，临时目录和上传目录不留文件。测试在任务 2 的 `TestReceiveRejectsBadUploads`、`TestReceiveAcceptsAFileAtTheSizeLimit`，任务 5 的 `TestUploadCaptureRejectsBadRequests`。
2. **上传记录已插入、文件还没改名时被 worker 看到**（否则会被误判"上传文件不存在"）。预期：worker 等上传持有锁的这段完成后再取记录。测试在任务 3 的 `TestWorkerWaitsForTheUploadFileToBeInPlace`。
3. **损坏/截断的文件、解码 panic、缺失的上传文件、0 包文件、超过一批的记录**：预期：失败也保留已解出的包和统计，错误写明原因与包序号；0 包文件完成且进度为 1；超过 1000 包时按批入库且序号不重复。测试在任务 3 的 `TestWorkerFailsMidFileAndKeepsStoredPackets`、`TestWorkerFailsWhenDecodingPanics`、`TestWorkerFailsWhenTheUploadFileIsMissing`、`TestWorkerFinishesAPcapWithNoPackets`、`TestWorkerStoresMoreThanOneBatch`。
4. **服务在解析中途关闭**：预期：当前批提交、状态回到 `queued`、上传文件保留；重启（或同一服务再处理）从头解析，旧包被删掉不重复。测试在任务 3 的 `TestWorkerStopsAndRequeuesWhenCancelled`，任务 4 的 `TestRecoverClearsTempAndRequeuesActive`，任务 6 的 `TestE2EStartupRecoveryReparsesFromScratch`、`TestServeProcessesAQueuedCaptureOnStartup`。
5. **删除的并发语义与残留文件**：queued/processing 删除必须 409 且上传文件保留；完成后删除要连上传文件一起删；上传文件已丢失的完成记录也能删；删除后再取返回 404。测试在任务 4 的 `TestDeleteCaptureRemovesTheUploadFile`，任务 5 的 `TestDeleteCaptureRemovesTheUploadFile`，任务 6 的 `TestE2EDeleteWhileQueuedReturns409`。
6. **性能与编码一致**：100 万包吞吐不低于 10000 包/秒、协议树 JSON 与 `encoding/json` 逐字节一致。测试在任务 7 的 `TestMarshalNodeMatchesEncodingJSON`、`TestPerformanceRecord`。

## 已知行为（写代码前先看）

- **`pcapfile.Reader.Read`**：返回的 `Data` 只在下一次 `Read` 之前有效（必须拷贝）；`io.EOF` 表示正常结束；其他错误文本形如 `read packet N: …`，此后读取器耗尽。`BytesRead()` 带缓冲会略领先；`Size()` 是文件字节数；`Open` 后 `Format()`、`LinkType()` 立即可用。
- **`decode.Packet`** 不返回错误、不 panic（内部有 recover）；`Result.Packet` 的摘要列已填好（`ID`/`CaptureID` 是 0，由仓储忽略），`Result.Tree` 是 `*model.Node`。
- **`store.InsertPackets(ctx, id, rows, progress)`**：一个事务里写 `packets`、`packet_details` 和（`progress` 非空时）进度列；`PacketRow{Packet, Tree []byte, Raw []byte}`。删除 `packets` 行会经外键级联删 `packet_details`。`FinishCapture` 只接受 `completed`/`failed`；`ErrBusy` 来自对 `queued`/`processing` 的 `DeleteCapture`。
- **`modernc.org/sqlite`**：错误类型 `*sqlite.Error`（import `"modernc.org/sqlite"`），主导出码 `err.Code() & 0xff`，`SQLITE_BUSY`/`SQLITE_LOCKED` 常量在 `modernc.org/sqlite/lib`（包名 `sqlite3`）。DSN 带 `busy_timeout(5000)`，测试里造 busy 错误要用自己的无 busy_timeout 连接（任务 3 的 `busyError`）。
- **`model.Capture` 的 JSON**：`first_ts`/`last_ts` 等是 RFC 3339 Nano 字符串；`model.Int64` 序列化成字符串且没有反序列化方法，测试里经 HTTP 解数据包用本地结构体（任务 6 的 `packetItem`）。
- **`pcapgo`**：pcap 时间戳是微秒精度；测试时间用整秒（`testBase`）；Ethernet 帧序列化会补齐到 60 字节。

## 文件结构

| 文件 | 职责 |
|---|---|
| `internal/store/ingest.go` | 仓储的入库方法：`NextQueued`、`StartCapture`、`RequeueActive`、`RequeueCapture` |
| `internal/ingest/service.go` | `Service`：构造、`Notify`、上传路径、`Recover`、`DeleteCapture` |
| `internal/ingest/upload.go` | 接收 multipart 上传：临时文件、SHA-256、格式嗅探、建记录、改名、错误类型 |
| `internal/ingest/worker.go` | worker 循环、单文件解析、攒批入库、进度统计、busy 重试、取消收尾、每包解码 |
| `internal/model/treejson.go` | 与 `encoding/json` 等价的快速协议树编码器 |
| `internal/api/api.go`、`captures.go` | 上传路由与 handler、错误映射、删除走服务 |
| `cmd/serve.go` | 启动时创建服务、`Recover`、起 worker 协程、退出时等它结束 |
| `internal/store/ingest_test.go`、`internal/ingest/*_test.go`、`internal/api/upload_test.go`、`cmd/serve_ingest_test.go` | 各层测试与端到端测试、默认跳过的性能测试 |

本计划修改的已有文件：`internal/api/api.go`、`internal/api/captures.go`、`internal/api/api_test.go`、`cmd/serve.go`、`cmd/serve_test.go`（任务 5、6）；其余是新增。

---

### Task 1: 仓储的入库方法

**Files:**
- Create: `internal/store/ingest.go`
- Create: `internal/store/ingest_test.go`

**Interfaces:**
- Consumes: 已有的 `Store`、`ErrNotFound`、`model.CaptureStatus`、`model.ProtocolStat`、`CaptureProgress`、`InsertPackets`。
- Produces:
  - `NextQueued(ctx) (id int64, ok bool, err error)`：状态为 `queued` 的最小 id，没有时 `ok=false`。
  - `StartCapture(ctx, id int64, format string, linkType uint32, linkTypeName string) error`：一个事务里删掉该捕获已有的包、清空计数和错误、写入格式与链路类型、置 `processing` 和 `started_at`、清空 `finished_at`；不存在时返回包裹 `ErrNotFound` 的错误。
  - `RequeueActive(ctx) error`：把 `queued` 和 `processing` 都置为 `queued`。
  - `RequeueCapture(ctx, id int64) error`：把 `processing` 的记录置回 `queued`；不是 processing 或不存在时返回包裹 `ErrNotFound` 的错误。

- [ ] **Step 1: 写失败的测试**

`internal/store/ingest_test.go`（完整文件）：

```go
package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestNextQueued(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if id, ok, err := s.NextQueued(ctx); err != nil || ok {
		t.Fatalf("NextQueued on an empty store = %d, %v, %v; want 0, false, nil", id, ok, err)
	}
	first := createCapture(t, s, "first")
	second := createCapture(t, s, "second")
	if err := s.StartCapture(ctx, second.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	id, ok, err := s.NextQueued(ctx)
	if err != nil || !ok || id != first.ID {
		t.Fatalf("NextQueued = %d, %v, %v; want %d, true, nil", id, ok, err, first.ID)
	}
	if err := s.StartCapture(ctx, first.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	if id, ok, err := s.NextQueued(ctx); err != nil || ok {
		t.Fatalf("NextQueued with nothing queued = %d, %v, %v; want 0, false, nil", id, ok, err)
	}
	third := createCapture(t, s, "third")
	if id, ok, err := s.NextQueued(ctx); err != nil || !ok || id != third.ID {
		t.Fatalf("NextQueued = %d, %v, %v; want %d, true, nil", id, ok, err, third.ID)
	}
}

func TestStartCaptureResetsACapture(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "demo")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC).UnixNano()
	progress := CaptureProgress{BytesRead: 50, PacketCount: 1, TotalBytes: 64, FirstTSNs: &ts, LastTSNs: &ts,
		Protocols: []model.ProtocolStat{{Name: "TCP", Packets: 1, Bytes: 64}}}
	if err := s.InsertPackets(ctx, c.ID, []PacketRow{{Packet: model.Packet{Seq: 1, TSNs: model.Int64(ts), WireLen: 64, Protocol: "TCP"}, Tree: []byte(`{}`), Raw: []byte{1}}}, &progress); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusFailed, "broken"); err != nil {
		t.Fatal(err)
	}
	page, err := s.ListPackets(ctx, c.ID, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("before StartCapture: %d packets, %v; want 1", len(page.Items), err)
	}
	oldPacket := page.Items[0].ID

	if err := s.StartCapture(ctx, c.ID, "pcapng", 101, "Raw IP"); err != nil {
		t.Fatalf("StartCapture: %v", err)
	}
	got, err := s.GetCapture(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusProcessing || got.Error != "" || got.Format != "pcapng" || got.LinkType != 101 || got.LinkTypeName != "Raw IP" {
		t.Errorf("after StartCapture: status %q error %q format %q link type %d %q", got.Status, got.Error, got.Format, got.LinkType, got.LinkTypeName)
	}
	if got.PacketCount != 0 || got.TotalBytes != 0 || got.BytesRead != 0 || got.Progress != 0 || got.DurationS != 0 || got.FirstTS != nil || got.LastTS != nil {
		t.Errorf("after StartCapture the counters should be cleared: %+v", got)
	}
	if len(got.Protocols) != 0 || got.Protocols == nil {
		t.Errorf("after StartCapture protocols = %#v, want an empty slice", got.Protocols)
	}
	if got.StartedAt == nil || got.FinishedAt != nil {
		t.Errorf("after StartCapture started_at = %v finished_at = %v", got.StartedAt, got.FinishedAt)
	}
	page, err = s.ListPackets(ctx, c.ID, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 0 || len(page.Items) != 0 {
		t.Errorf("after StartCapture packets = %d total %d, %v; want none", len(page.Items), page.Total, err)
	}
	if _, err := s.GetPacket(ctx, oldPacket); !errors.Is(err, ErrNotFound) {
		t.Errorf("old packet detail error = %v, want ErrNotFound", err)
	}
	if err := s.StartCapture(ctx, 999, "pcap", 1, "Ethernet"); !errors.Is(err, ErrNotFound) {
		t.Errorf("StartCapture on a missing capture error = %v, want ErrNotFound", err)
	}
}

func TestRequeueActive(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	queued := createCapture(t, s, "queued")
	processing := createCapture(t, s, "processing")
	if err := s.StartCapture(ctx, processing.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	completed := createCapture(t, s, "completed")
	if err := s.FinishCapture(ctx, completed.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	failed := createCapture(t, s, "failed")
	if err := s.FinishCapture(ctx, failed.ID, model.StatusFailed, "broken"); err != nil {
		t.Fatal(err)
	}
	if err := s.RequeueActive(ctx); err != nil {
		t.Fatalf("RequeueActive: %v", err)
	}
	for id, want := range map[int64]model.CaptureStatus{
		queued.ID: model.StatusQueued, processing.ID: model.StatusQueued, completed.ID: model.StatusCompleted, failed.ID: model.StatusFailed,
	} {
		got, err := s.GetCapture(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != want {
			t.Errorf("capture %d status = %q, want %q", id, got.Status, want)
		}
	}
}

func TestRequeueCapture(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "demo")
	if err := s.RequeueCapture(ctx, c.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("RequeueCapture on a queued capture error = %v, want ErrNotFound", err)
	}
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	if err := s.RequeueCapture(ctx, c.ID); err != nil {
		t.Fatalf("RequeueCapture: %v", err)
	}
	got, err := s.GetCapture(ctx, c.ID)
	if err != nil || got.Status != model.StatusQueued {
		t.Fatalf("after RequeueCapture status = %q, %v; want queued", got.Status, err)
	}
	if err := s.RequeueCapture(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("RequeueCapture on a missing capture error = %v, want ErrNotFound", err)
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/store/`

Expected: FAIL（编译不过：`undefined: (*Store).NextQueued`、`(*Store).StartCapture`、`(*Store).RequeueActive`、`(*Store).RequeueCapture`）。

- [ ] **Step 3: 实现入库方法**

`internal/store/ingest.go`（完整文件）：

```go
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

// NextQueued returns the smallest id among queued captures. ok is false when none is queued.
func (s *Store) NextQueued(ctx context.Context) (id int64, ok bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT id FROM captures WHERE status = ? ORDER BY id LIMIT 1`, model.StatusQueued).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("query next queued capture: %w", err)
	}
	return id, true, nil
}

// StartCapture prepares a capture for parsing: in one transaction it removes the packets stored for it, clears the counters and the error, records the file's format and link type, sets started_at and moves it to processing.
func (s *Store) StartCapture(ctx context.Context, id int64, format string, linkType uint32, linkTypeName string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin start capture %d: %w", id, err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM packets WHERE capture_id = ?`, id); err != nil {
		return fmt.Errorf("clear packets of capture %d: %w", id, err)
	}
	startedAt := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	res, err := tx.ExecContext(ctx, `UPDATE captures SET status = ?, error = '', format = ?, link_type = ?, link_type_name = ?,
		packet_count = 0, total_bytes = 0, bytes_read = 0, first_ts_ns = NULL, last_ts_ns = NULL, protocol_stats = '[]', started_at = ?, finished_at = NULL
		WHERE id = ?`, model.StatusProcessing, format, linkType, linkTypeName, startedAt, id)
	if err != nil {
		return fmt.Errorf("start capture %d: %w", id, err)
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("start capture %d: %w", id, err)
	}
	if changed == 0 {
		return fmt.Errorf("capture %d: %w", id, ErrNotFound)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit start capture %d: %w", id, err)
	}
	return nil
}

// RequeueActive moves every queued or processing capture back to the queue, the startup recovery step.
func (s *Store) RequeueActive(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE captures SET status = ? WHERE status IN (?, ?)`,
		model.StatusQueued, model.StatusQueued, model.StatusProcessing); err != nil {
		return fmt.Errorf("requeue active captures: %w", err)
	}
	return nil
}

// RequeueCapture moves a processing capture back to queued, for a worker that stops in the middle of a parse.
func (s *Store) RequeueCapture(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE captures SET status = ? WHERE id = ? AND status = ?`,
		model.StatusQueued, id, model.StatusProcessing)
	if err != nil {
		return fmt.Errorf("requeue capture %d: %w", id, err)
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("requeue capture %d: %w", id, err)
	}
	if changed == 0 {
		return fmt.Errorf("capture %d is not processing: %w", id, ErrNotFound)
	}
	return nil
}
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/store/ -v`

Expected: PASS（新增 `TestNextQueued`、`TestStartCaptureResetsACapture`、`TestRequeueActive`、`TestRequeueCapture`）。

- [ ] **Step 5: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 6: 提交**

```bash
git add internal/store/ingest.go internal/store/ingest_test.go
git commit -m "feat: add the store methods for the ingest queue"
```

---

### Task 2: 上传接收与校验

**Files:**
- Create: `internal/ingest/service.go`
- Create: `internal/ingest/upload.go`
- Create: `internal/ingest/upload_test.go`

**Interfaces:**
- Consumes: 任务 1 的 `store.NextQueued` 等（本任务只用 `CreateCapture`、`FinishCapture`）；`pcapfile.Sniff`、`model`。
- Produces:
  - `Service`、`New(st *store.Store, uploadsDir, tmpDir string, maxSize int64) *Service`、`Notify()`、`uploadPath(id)`；`Service` 有 `mu sync.Mutex`（worker 在任务 3 会用）。本任务里 `service.go` 没有 `Recover` 和 `DeleteCapture`，它们在任务 4 加。
  - 错误：`ErrBadMultipart`、`ErrNoFile`、`ErrTooManyFiles`、`ErrEmptyFile`、`ErrTooLarge`；格式不对返回包裹 `pcapfile.ErrUnsupportedFormat` 的错误。
  - `Receive(ctx context.Context, contentType string, body io.Reader) (*model.Capture, error)`：按本计划"取舍与出入"第 1、2、3 条实现。

- [ ] **Step 1: 写失败的测试**

`internal/ingest/upload_test.go`（完整文件）：

```go
package ingest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"mime/multipart"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/pcapfile"
	"github.com/sre-zone/acapa/internal/store"
	"github.com/sre-zone/acapa/internal/testpackets"
)

var testBase = time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)

// testEnv is a service over a fresh store with uploads and temp directories under one temporary directory.
type testEnv struct {
	t   *testing.T
	svc *Service
	st  *store.Store
	dir string
}

func newTestEnv(t *testing.T, maxSize int64) *testEnv {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "acapa.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	for _, name := range []string{"uploads", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return &testEnv{t: t, svc: New(st, filepath.Join(dir, "uploads"), filepath.Join(dir, "tmp"), maxSize), st: st, dir: dir}
}

func (e *testEnv) uploadPath(id int64) string {
	return filepath.Join(e.dir, "uploads", strconv.FormatInt(id, 10))
}

// entries lists the file names in one of the data directories.
func (e *testEnv) entries(dir string) []string {
	items, err := os.ReadDir(filepath.Join(e.dir, dir))
	if err != nil {
		e.t.Fatal(err)
	}
	names := make([]string, len(items))
	for i, item := range items {
		names[i] = item.Name()
	}
	return names
}

// sampleFrames returns three Ethernet frames: an HTTP request over IPv4, an ARP request and an mDNS query over IPv6.
func sampleFrames() [][]byte {
	return [][]byte{
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 80),
			gopacket.Payload([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(5353, 5353),
			gopacket.Payload(testpackets.DNSQuery(0, "printer.local"))),
	}
}

// buildPcap encodes frames into pcap bytes, each frame one second after the one before.
func buildPcap(t *testing.T, frames [][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for i, data := range frames {
		info := gopacket.CaptureInfo{Timestamp: testBase.Add(time.Duration(i) * time.Second), CaptureLength: len(data), Length: len(data)}
		if err := w.WritePacket(info, data); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

type formPart struct {
	field    string
	filename string // non-empty makes a file part
	content  []byte
}

// multipartUpload encodes parts into a multipart/form-data body and returns its Content-Type.
func multipartUpload(t *testing.T, parts ...formPart) (string, []byte) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for _, part := range parts {
		if part.filename != "" {
			fw, err := w.CreateFormFile(part.field, part.filename)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fw.Write(part.content); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := w.WriteField(part.field, string(part.content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return w.FormDataContentType(), buf.Bytes()
}

// assertNoCapture checks that no capture was stored and that neither data directory holds a file.
func assertNoCapture(t *testing.T, env *testEnv) {
	t.Helper()
	page, err := env.st.ListCaptures(context.Background(), model.CaptureFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 0 {
		t.Errorf("captures stored = %d, %v; want none", page.Total, err)
	}
	for _, dir := range []string{"tmp", "uploads"} {
		if names := env.entries(dir); len(names) != 0 {
			t.Errorf("%s holds %v, want no files", dir, names)
		}
	}
}

func TestReceiveStoresAQueuedCapture(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	content := buildPcap(t, sampleFrames())
	sum := sha256.Sum256(content)
	ct, body := multipartUpload(t,
		formPart{field: "file", filename: "demo.pcap", content: content},
		formPart{field: "name", content: []byte("  My demo  ")})
	c, err := env.svc.Receive(context.Background(), ct, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("Receive: %v", err)
	}
	if c.Status != model.StatusQueued || c.Name != "My demo" || c.Filename != "demo.pcap" || c.Size != int64(len(content)) ||
		c.SHA256 != hex.EncodeToString(sum[:]) || c.Format != "pcap" {
		t.Errorf("capture = %+v", c)
	}
	stored, err := os.ReadFile(env.uploadPath(c.ID))
	if err != nil || !bytes.Equal(stored, content) {
		t.Errorf("upload file: %v, equal = %v", err, bytes.Equal(stored, content))
	}
	if names := env.entries("tmp"); len(names) != 0 {
		t.Errorf("tmp holds %v after Receive, want empty", names)
	}
	select {
	case <-env.svc.wake:
	default:
		t.Error("Receive did not notify the worker")
	}
	row, err := env.st.GetCapture(context.Background(), c.ID)
	if err != nil || row.Status != model.StatusQueued {
		t.Errorf("stored capture = %+v, %v; want queued", row, err)
	}
}

func TestReceiveAcceptsTheNamePartAnywhere(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	content := buildPcap(t, sampleFrames()[:1])
	for _, c := range []struct {
		name  string
		parts []formPart
		want  string
	}{
		{"name before the file", []formPart{{field: "name", content: []byte("first")}, {field: "file", filename: "a.pcap", content: content}}, "first"},
		{"no name part", []formPart{{field: "file", filename: "b.pcap", content: content}}, "b.pcap"},
		{"blank name part", []formPart{{field: "file", filename: "c.pcap", content: content}, {field: "name", content: []byte("   ")}}, "c.pcap"},
	} {
		ct, body := multipartUpload(t, c.parts...)
		got, err := env.svc.Receive(context.Background(), ct, bytes.NewReader(body))
		if err != nil {
			t.Fatalf("%s: Receive: %v", c.name, err)
		}
		if got.Name != c.want {
			t.Errorf("%s: name = %q, want %q", c.name, got.Name, c.want)
		}
	}
}

func TestReceiveSniffsTheFormat(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	content := []byte{0x0a, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0}
	ct, body := multipartUpload(t, formPart{field: "file", filename: "demo.pcapng", content: content})
	c, err := env.svc.Receive(context.Background(), ct, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("Receive: %v", err)
	}
	if c.Format != string(pcapfile.PCAPNG) {
		t.Errorf("format = %q, want pcapng", c.Format)
	}
}

func TestReceiveAcceptsAFileAtTheSizeLimit(t *testing.T) {
	content := buildPcap(t, sampleFrames()[:1])
	env := newTestEnv(t, int64(len(content)))
	ct, body := multipartUpload(t, formPart{field: "file", filename: "demo.pcap", content: content})
	if _, err := env.svc.Receive(context.Background(), ct, bytes.NewReader(body)); err != nil {
		t.Fatalf("Receive of a file at the size limit: %v", err)
	}
}

func TestReceiveRejectsBadUploads(t *testing.T) {
	good := buildPcap(t, sampleFrames())
	for _, c := range []struct {
		name        string
		contentType string
		body        []byte
		parts       []formPart
		maxSize     int64
		want        error
	}{
		{"not multipart", "application/json", []byte(`{}`), nil, 1 << 20, ErrBadMultipart},
		{"no boundary", "multipart/form-data", nil, nil, 1 << 20, ErrBadMultipart},
		{"malformed body", "multipart/form-data; boundary=xyz", []byte("--xyz\r\nnot a header\r\n\r\nbody\r\n--xyz--\r\n"), nil, 1 << 20, ErrBadMultipart},
		{"no file part", "", nil, []formPart{{field: "name", content: []byte("only a name")}}, 1 << 20, ErrNoFile},
		{"two file parts", "", nil, []formPart{{field: "file", filename: "a.pcap", content: good}, {field: "file", filename: "b.pcap", content: good}}, 1 << 20, ErrTooManyFiles},
		{"empty file", "", nil, []formPart{{field: "file", filename: "a.pcap"}}, 1 << 20, ErrEmptyFile},
		{"not a capture", "", nil, []formPart{{field: "file", filename: "a.pcap", content: []byte("hello")}}, 1 << 20, pcapfile.ErrUnsupportedFormat},
		{"too short to sniff", "", nil, []formPart{{field: "file", filename: "a.pcap", content: []byte{0xd4, 0xc3, 0xb2}}}, 1 << 20, pcapfile.ErrUnsupportedFormat},
		{"name too long", "", nil, []formPart{{field: "file", filename: "a.pcap", content: good}, {field: "name", content: bytes.Repeat([]byte("a"), maxNameSize+1)}}, 1 << 20, ErrBadMultipart},
		{"over the limit", "", nil, []formPart{{field: "file", filename: "a.pcap", content: good}}, int64(len(good)) - 1, ErrTooLarge},
	} {
		t.Run(c.name, func(t *testing.T) {
			env := newTestEnv(t, c.maxSize)
			ct, body := c.contentType, c.body
			if len(c.parts) > 0 {
				ct, body = multipartUpload(t, c.parts...)
			}
			if _, err := env.svc.Receive(context.Background(), ct, bytes.NewReader(body)); !errors.Is(err, c.want) {
				t.Fatalf("Receive error = %v, want %v", err, c.want)
			}
			assertNoCapture(t, env)
		})
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/ingest/`

Expected: FAIL（编译不过，例如 `undefined: Service`、`undefined: New`、`undefined: ErrBadMultipart`、`undefined: maxNameSize`）。

- [ ] **Step 3: 实现服务骨架与上传接收**

`internal/ingest/service.go`（完整文件）：

```go
package ingest

import (
	"path/filepath"
	"strconv"
	"sync"

	"github.com/sre-zone/acapa/internal/store"
)

// Service receives uploaded capture files and runs the single parsing worker.
type Service struct {
	store      *store.Store
	uploadsDir string
	tmpDir     string
	maxSize    int64
	mu         sync.Mutex
	wake       chan struct{}
}

// New creates a service over st. Uploads are streamed into tmpDir while they arrive and moved to uploadsDir once stored; maxSize is the largest upload accepted, in bytes. mu keeps the worker from picking up a capture between its record being inserted and its upload file being moved into place.
func New(st *store.Store, uploadsDir, tmpDir string, maxSize int64) *Service {
	return &Service{store: st, uploadsDir: uploadsDir, tmpDir: tmpDir, maxSize: maxSize, wake: make(chan struct{}, 1)}
}

// Notify wakes the worker, which waits when the queue is empty.
func (s *Service) Notify() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Service) uploadPath(id int64) string {
	return filepath.Join(s.uploadsDir, strconv.FormatInt(id, 10))
}
```

`internal/ingest/upload.go`（完整文件）：

```go
package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"os"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/pcapfile"
	"github.com/sre-zone/acapa/internal/store"
)

// Upload errors the API turns into client errors.
var (
	ErrBadMultipart = errors.New("malformed multipart upload")
	ErrNoFile       = errors.New("the upload has no file part")
	ErrTooManyFiles = errors.New("the upload has more than one file part")
	ErrEmptyFile    = errors.New("the uploaded file is empty")
	ErrTooLarge     = errors.New("the uploaded file is too large")
)

const (
	headBytes   = 12
	maxNameSize = 1024
)

// upload is the temporary file of one multipart file part while it is being received.
type upload struct {
	path     string
	file     *os.File
	filename string
	size     int64
	sum      string
	head     [headBytes]byte
	headN    int
}

// cleanup closes and removes the temporary file; after a successful rename path is empty and nothing is removed.
func (u *upload) cleanup() {
	if u.file != nil {
		u.file.Close()
		u.file = nil
	}
	if u.path != "" {
		os.Remove(u.path)
		u.path = ""
	}
}

// readFile streams part into a new temporary file in tmpDir, hashing it, counting its bytes and keeping the first headBytes for Sniff. A file larger than maxSize is refused.
func (u *upload) readFile(part *multipart.Part, tmpDir string, maxSize int64) error {
	f, err := os.CreateTemp(tmpDir, "upload-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	u.path, u.file, u.filename = f.Name(), f, part.FileName()
	hasher := sha256.New()
	var buf [32 * 1024]byte
	limited := &io.LimitedReader{R: part, N: maxSize + 1}
	for {
		n, rerr := limited.Read(buf[:])
		if n > 0 {
			u.size += int64(n)
			if u.size > maxSize {
				return fmt.Errorf("%w: more than %d bytes", ErrTooLarge, maxSize)
			}
			if _, werr := f.Write(buf[:n]); werr != nil {
				return fmt.Errorf("write temp file: %w", werr)
			}
			hasher.Write(buf[:n])
			if u.headN < headBytes {
				u.headN += copy(u.head[u.headN:], buf[:n])
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return fmt.Errorf("%w: read file part: %v", ErrBadMultipart, rerr)
		}
	}
	u.sum = hex.EncodeToString(hasher.Sum(nil))
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	u.file = nil
	return nil
}

// Receive reads a multipart/form-data upload from body. The file part is streamed into a temporary file in the temp directory while its SHA-256 and size are computed and its first bytes kept for format sniffing; the name part may come before or after it. After the whole body has been read a queued capture record is created, the file is moved to uploads/{id} and the worker is woken. Any failure removes the temporary file.
func (s *Service) Receive(ctx context.Context, contentType string, body io.Reader) (*model.Capture, error) {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType != "multipart/form-data" || params["boundary"] == "" {
		return nil, fmt.Errorf("%w: Content-Type must be multipart/form-data", ErrBadMultipart)
	}
	mr := multipart.NewReader(body, params["boundary"])
	var (
		a     upload
		name  string
		files int
	)
	defer a.cleanup()
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrBadMultipart, err)
		}
		err = s.handlePart(part, &a, &name, &files)
		part.Close()
		if err != nil {
			return nil, err
		}
	}
	if files == 0 {
		return nil, ErrNoFile
	}
	if a.size == 0 {
		return nil, ErrEmptyFile
	}
	format, err := pcapfile.Sniff(a.head[:a.headN])
	if err != nil {
		return nil, err
	}
	if name == "" {
		name = a.filename
	}
	// The worker may not see the queued record until its upload file is in place.
	s.mu.Lock()
	defer s.mu.Unlock()
	capture, err := s.store.CreateCapture(ctx, store.NewCapture{
		Name: name, Filename: a.filename, Size: a.size, SHA256: a.sum, Format: string(format),
	})
	if err != nil {
		return nil, err
	}
	if err := os.Rename(a.path, s.uploadPath(capture.ID)); err != nil {
		a.cleanup()
		if ferr := s.store.FinishCapture(context.WithoutCancel(ctx), capture.ID, model.StatusFailed, fmt.Sprintf("store the upload file: %v", err)); ferr != nil {
			slog.Error("ingest: mark capture failed after a rename error", "capture", capture.ID, "err", ferr)
		}
		return nil, fmt.Errorf("store upload file of capture %d: %w", capture.ID, err)
	}
	a.path = ""
	s.Notify()
	return capture, nil
}

// handlePart receives one part: the file part goes to a temporary file and the name part to name. Other parts are ignored.
func (s *Service) handlePart(part *multipart.Part, a *upload, name *string, files *int) error {
	switch part.FormName() {
	case "file":
		*files++
		if *files > 1 {
			return ErrTooManyFiles
		}
		return a.readFile(part, s.tmpDir, s.maxSize)
	case "name":
		value, err := io.ReadAll(io.LimitReader(part, maxNameSize+1))
		if err != nil {
			return fmt.Errorf("%w: read name part: %v", ErrBadMultipart, err)
		}
		if len(value) > maxNameSize {
			return fmt.Errorf("%w: the name part is longer than %d bytes", ErrBadMultipart, maxNameSize)
		}
		*name = strings.TrimSpace(string(value))
	}
	return nil
}
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/ingest/ -v`

Expected: PASS（`TestReceiveStoresAQueuedCapture`、`TestReceiveAcceptsTheNamePartAnywhere`、`TestReceiveSniffsTheFormat`、`TestReceiveAcceptsAFileAtTheSizeLimit`、`TestReceiveRejectsBadUploads` 的 10 个子用例）。

- [ ] **Step 5: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 6: 提交**

```bash
git add internal/ingest/service.go internal/ingest/upload.go internal/ingest/upload_test.go
git commit -m "feat: receive capture uploads"
```

---

### Task 3: 解析 worker

**Files:**
- Create: `internal/ingest/worker.go`
- Create: `internal/ingest/worker_test.go`

**Interfaces:**
- Consumes: 任务 2 的 `Service`、`uploadPath`、`Notify`、`wake`、`mu`；任务 1 的 store 方法；`pcapfile.Open`、`decode.Packet`、`decode.LinkTypeName`、`store.InsertPackets`、`store.FinishCapture`。
- Produces:
  - `Run(ctx context.Context)`：worker 循环（等 `Notify`、取最小 id、`process`）。
  - `process(ctx, id)`、`readBatches`、`decodeRow`、`finish`、`withBusy` / `withBusyRetry`、`isBusy`、`nextQueued`；包级变量 `decodePacket = decode.Packet`（测试替换它来制造 panic 或取消）与常量 `batchMaxPackets = 1000`、`batchMaxBytes = 8 << 20`、`busyRetries = 5`、`busyBaseDelay = 100ms`、`missingUpload = "上传文件不存在，请重新上传"`。
  - 本任务的 `worker.go` 用 `json.Marshal` 编码协议树；任务 7 换成 `model.MarshalNode`。

- [ ] **Step 1: 写失败的测试**

`internal/ingest/worker_test.go`（完整文件）：

```go
package ingest

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/decode"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

// waitFor polls the capture until done reports true, failing the test after five seconds.
func (e *testEnv) waitFor(id int64, done func(*model.Capture) bool) *model.Capture {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := e.st.GetCapture(context.Background(), id)
		if err != nil {
			e.t.Fatal(err)
		}
		if done(c) {
			return c
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("capture %d did not reach the expected state; last %+v", id, c)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (e *testEnv) waitForStatus(id int64, want model.CaptureStatus) *model.Capture {
	e.t.Helper()
	return e.waitFor(id, func(c *model.Capture) bool { return c.Status == want })
}

// upload sends content through Receive as the file part named filename.
func (e *testEnv) upload(filename string, content []byte) *model.Capture {
	e.t.Helper()
	ct, body := multipartUpload(e.t, formPart{field: "file", filename: filename, content: content})
	c, err := e.svc.Receive(context.Background(), ct, bytes.NewReader(body))
	if err != nil {
		e.t.Fatalf("Receive: %v", err)
	}
	return c
}

func TestWorkerParsesAQueuedCapture(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.svc.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	frames := sampleFrames()
	c := env.upload("demo.pcap", buildPcap(t, frames))
	got := env.waitForStatus(c.ID, model.StatusCompleted)

	var wire, firstFrameBytes int64
	for _, f := range frames {
		wire += int64(len(f))
	}
	firstFrameBytes = int64(len(frames[0]))
	if got.Error != "" || got.Format != "pcap" || got.LinkType != uint32(layers.LinkTypeEthernet) || got.LinkTypeName != "Ethernet" {
		t.Errorf("capture = %+v", got)
	}
	if got.PacketCount != int64(len(frames)) || got.TotalBytes != wire || got.Progress != 1 || got.DurationS != 2 {
		t.Errorf("counters = count %d bytes %d progress %v duration %v", got.PacketCount, got.TotalBytes, got.Progress, got.DurationS)
	}
	if got.FirstTS == nil || got.LastTS == nil || !got.FirstTS.Time.Equal(testBase) || !got.LastTS.Time.Equal(testBase.Add(2*time.Second)) {
		t.Errorf("time range = %v .. %v, want %v .. %v", got.FirstTS, got.LastTS, testBase, testBase.Add(2*time.Second))
	}
	if got.StartedAt == nil || got.FinishedAt == nil {
		t.Errorf("started_at = %v, finished_at = %v; want both set", got.StartedAt, got.FinishedAt)
	}
	wantProtocols := []model.ProtocolStat{
		{Name: "ARP", Packets: 1, Bytes: int64(len(frames[1]))},
		{Name: "HTTP", Packets: 1, Bytes: firstFrameBytes},
		{Name: "mDNS", Packets: 1, Bytes: int64(len(frames[2]))},
	}
	if len(got.Protocols) != len(wantProtocols) {
		t.Fatalf("protocols = %+v, want %+v", got.Protocols, wantProtocols)
	}
	for i := range wantProtocols {
		if got.Protocols[i] != wantProtocols[i] {
			t.Errorf("protocol %d = %+v, want %+v", i, got.Protocols[i], wantProtocols[i])
		}
	}
	if _, err := os.Stat(env.uploadPath(c.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("upload file after completion: %v, want it removed", err)
	}
	if names := env.entries("tmp"); len(names) != 0 {
		t.Errorf("tmp holds %v, want empty", names)
	}

	page, err := env.st.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 3 || len(page.Items) != 3 {
		t.Fatalf("packets = total %d items %d, %v; want 3", page.Total, len(page.Items), err)
	}
	wantInfo := []string{"GET / HTTP/1.1", "Who has 10.0.0.9? Tell 10.0.0.1", `Standard query 0x0000 A printer.local, "QM" question`}
	wantProto := []string{"HTTP", "ARP", "mDNS"}
	for i, p := range page.Items {
		if p.Seq != int64(i+1) || p.CaptureID != c.ID || p.TSNs != model.Int64(testBase.Add(time.Duration(i)*time.Second).UnixNano()) ||
			p.CapLen != int64(len(frames[i])) || p.WireLen != int64(len(frames[i])) || p.Protocol != wantProto[i] || p.Info != wantInfo[i] {
			t.Errorf("packet %d = %+v", i, p)
		}
		if len(p.Layers) == 0 {
			t.Errorf("packet %d has no layers", i)
		}
		detail, err := env.st.GetPacket(context.Background(), p.ID)
		if err != nil {
			t.Fatalf("GetPacket(%d): %v", p.ID, err)
		}
		var tree model.Node
		if err := json.Unmarshal(detail.Tree, &tree); err != nil {
			t.Fatalf("packet %d tree: %v", i, err)
		}
		if tree.Name != "Frame" || len(tree.Children) == 0 {
			t.Errorf("packet %d tree root = %q with %d children", i, tree.Name, len(tree.Children))
		}
		if detail.RawHex != hex.EncodeToString(frames[i]) || detail.RawBase64 != base64.StdEncoding.EncodeToString(frames[i]) {
			t.Errorf("packet %d raw bytes do not match the frame", i)
		}
	}
}

func TestWorkerWaitsForTheUploadFileToBeInPlace(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	ctx, cancel := context.WithCancel(context.Background())
	// Hold the lock that Receive holds from inserting the record to moving the upload file into place.
	env.svc.mu.Lock()
	locked := true
	defer func() {
		if locked {
			env.svc.mu.Unlock()
		}
	}()
	c, err := env.st.CreateCapture(ctx, store.NewCapture{Name: "mid", Filename: "mid.pcap", Size: 10, SHA256: "x", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.svc.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	time.Sleep(50 * time.Millisecond)
	got, err := env.st.GetCapture(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusQueued {
		t.Fatalf("capture status = %q while the upload held the lock, want queued", got.Status)
	}
	frames := sampleFrames()
	if err := os.WriteFile(env.uploadPath(c.ID), buildPcap(t, frames[:1]), 0o644); err != nil {
		t.Fatal(err)
	}
	locked = false
	env.svc.mu.Unlock()
	got = env.waitForStatus(c.ID, model.StatusCompleted)
	if got.PacketCount != 1 {
		t.Errorf("packet count after the upload became visible = %d, want 1", got.PacketCount)
	}
}

func TestWorkerFailsWhenTheUploadFileIsMissing(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	ctx := context.Background()
	c, err := env.st.CreateCapture(ctx, store.NewCapture{Name: "gone", Filename: "gone.pcap", Size: 10, SHA256: "x", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	env.svc.process(ctx, c.ID)
	got, err := env.st.GetCapture(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusFailed || got.Error != missingUpload || got.FinishedAt == nil {
		t.Errorf("capture = status %q error %q finished_at %v", got.Status, got.Error, got.FinishedAt)
	}
}

func TestWorkerFailsMidFileAndKeepsStoredPackets(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	ctx := context.Background()
	frames := sampleFrames()
	full := buildPcap(t, frames)
	c := env.upload("cut.pcap", full[:len(full)-10])
	env.svc.process(ctx, c.ID)
	got, err := env.st.GetCapture(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusFailed || !strings.Contains(got.Error, "read packet 3") || got.FinishedAt == nil {
		t.Errorf("capture = status %q error %q finished_at %v; want failed with a read packet 3 error", got.Status, got.Error, got.FinishedAt)
	}
	wantBytes := int64(len(frames[0]) + len(frames[1]))
	if got.PacketCount != 2 || got.TotalBytes != wantBytes || got.DurationS != 1 {
		t.Errorf("counters = count %d bytes %d duration %v; want 2, %d, 1", got.PacketCount, got.TotalBytes, got.DurationS, wantBytes)
	}
	if got.FirstTS == nil || got.LastTS == nil || !got.LastTS.Time.Equal(testBase.Add(time.Second)) {
		t.Errorf("time range = %v .. %v", got.FirstTS, got.LastTS)
	}
	if len(got.Protocols) != 2 || got.Protocols[0].Name != "ARP" || got.Protocols[1].Name != "HTTP" {
		t.Errorf("protocols = %+v, want ARP and HTTP", got.Protocols)
	}
	if _, err := os.Stat(env.uploadPath(c.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("upload file after failure: %v, want it removed", err)
	}
	page, err := env.st.ListPackets(ctx, c.ID, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 2 || len(page.Items) != 2 || page.Items[1].Seq != 2 {
		t.Errorf("kept packets = total %d items %d, %v; want 2", page.Total, len(page.Items), err)
	}
}

func TestWorkerFinishesAPcapWithNoPackets(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	c := env.upload("empty.pcap", buildPcap(t, nil))
	env.svc.process(context.Background(), c.ID)
	got, err := env.st.GetCapture(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusCompleted || got.PacketCount != 0 || got.TotalBytes != 0 || got.Progress != 1 || got.FirstTS != nil || got.LastTS != nil || len(got.Protocols) != 0 {
		t.Errorf("capture = %+v; want completed with no packets and progress 1", got)
	}
}

func TestWorkerStoresMoreThanOneBatch(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	const packetCount = 2505
	frame := sampleFrames()[0]
	frames := make([][]byte, packetCount)
	for i := range frames {
		frames[i] = frame
	}
	c := env.upload("big.pcap", buildPcap(t, frames))
	env.svc.process(context.Background(), c.ID)
	got, err := env.st.GetCapture(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusCompleted || got.PacketCount != packetCount || got.TotalBytes != int64(packetCount*len(frame)) || got.DurationS != packetCount-1 {
		t.Errorf("capture = status %q count %d bytes %d duration %v", got.Status, got.PacketCount, got.TotalBytes, got.DurationS)
	}
	if len(got.Protocols) != 1 || got.Protocols[0] != (model.ProtocolStat{Name: "HTTP", Packets: packetCount, Bytes: int64(packetCount * len(frame))}) {
		t.Errorf("protocols = %+v", got.Protocols)
	}
	page, err := env.st.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 3, PageSize: 1000})
	if err != nil || page.Total != packetCount || len(page.Items) != packetCount-2000 || page.Items[len(page.Items)-1].Seq != packetCount {
		t.Errorf("third page = total %d items %d, %v", page.Total, len(page.Items), err)
	}
}

func TestWorkerFailsWhenDecodingPanics(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	original := decodePacket
	t.Cleanup(func() { decodePacket = original })
	decodePacket = func(data []byte, link layers.LinkType, frame model.Frame) decode.Result {
		if frame.Seq == 2 {
			panic("boom")
		}
		return original(data, link, frame)
	}
	c := env.upload("panic.pcap", buildPcap(t, sampleFrames()))
	env.svc.process(context.Background(), c.ID)
	got, err := env.st.GetCapture(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusFailed || got.Error != "decode packet 2: panic: boom" || got.PacketCount != 1 || got.FinishedAt == nil {
		t.Errorf("capture = status %q error %q count %d finished_at %v", got.Status, got.Error, got.PacketCount, got.FinishedAt)
	}
	if _, err := os.Stat(env.uploadPath(c.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("upload file after failure: %v, want it removed", err)
	}
}

func TestWorkerStopsAndRequeuesWhenCancelled(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	original := decodePacket
	t.Cleanup(func() { decodePacket = original })
	frame := sampleFrames()[0]
	frames := make([][]byte, 5)
	for i := range frames {
		frames[i] = frame
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	decodePacket = func(data []byte, link layers.LinkType, frame model.Frame) decode.Result {
		calls++
		if calls == 3 {
			cancel()
		}
		return original(data, link, frame)
	}
	c := env.upload("five.pcap", buildPcap(t, frames))
	env.svc.process(ctx, c.ID)
	got, err := env.st.GetCapture(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusQueued || got.PacketCount != 3 || got.TotalBytes != int64(3*len(frame)) || got.FinishedAt != nil || got.Error != "" {
		t.Errorf("stopped capture = status %q error %q count %d finished_at %v; want queued with 3 packets", got.Status, got.Error, got.PacketCount, got.FinishedAt)
	}
	if _, err := os.Stat(env.uploadPath(c.ID)); err != nil {
		t.Errorf("upload file of a stopped capture: %v, want it kept", err)
	}

	decodePacket = original
	env.svc.process(context.Background(), c.ID)
	got, err = env.st.GetCapture(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusCompleted || got.PacketCount != 5 || got.TotalBytes != int64(5*len(frame)) {
		t.Errorf("resumed capture = status %q count %d bytes %d; want completed with 5 packets", got.Status, got.PacketCount, got.TotalBytes)
	}
	page, err := env.st.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 5 || len(page.Items) != 5 {
		t.Errorf("resumed packets = total %d items %d, %v; want 5", page.Total, len(page.Items), err)
	}
	for i, p := range page.Items {
		if p.Seq != int64(i+1) {
			t.Errorf("packet %d has seq %d", i, p.Seq)
		}
	}
}

// busyError produces a real SQLITE_BUSY error: an exclusive transaction on one connection blocks another with no busy timeout.
func busyError(t *testing.T) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "busy.db")
	dsn := "file:" + path + "?_pragma=busy_timeout(0)"
	holder, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	holder.SetMaxOpenConns(1)
	ctx := context.Background()
	if _, err := holder.ExecContext(ctx, "CREATE TABLE t (x INTEGER)"); err != nil {
		t.Fatal(err)
	}
	if _, err := holder.ExecContext(ctx, "INSERT INTO t VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	conn, err := holder.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN EXCLUSIVE"); err != nil {
		t.Fatal(err)
	}
	other, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	_, err = other.ExecContext(ctx, "INSERT INTO t VALUES (2)")
	if err == nil {
		t.Fatal("a second connection wrote while an exclusive transaction was open")
	}
	if !isBusy(err) {
		t.Fatalf("error %v is not reported as busy", err)
	}
	return err
}

func TestWithBusyRetry(t *testing.T) {
	busy := busyError(t)
	if isBusy(errors.New("boom")) {
		t.Error("a plain error is reported as busy")
	}

	t.Run("retries and succeeds", func(t *testing.T) {
		var waits []time.Duration
		calls := 0
		err := withBusyRetry(context.Background(), func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }, func(context.Context) error {
			calls++
			if calls <= 2 {
				return busy
			}
			return nil
		})
		if err != nil || calls != 3 {
			t.Errorf("err = %v, calls = %d; want nil after 3 calls", err, calls)
		}
		want := []time.Duration{100 * time.Millisecond, 200 * time.Millisecond}
		if len(waits) != len(want) || waits[0] != want[0] || waits[1] != want[1] {
			t.Errorf("waits = %v, want %v", waits, want)
		}
	})
	t.Run("gives up after five retries", func(t *testing.T) {
		var waits []time.Duration
		calls := 0
		err := withBusyRetry(context.Background(), func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }, func(context.Context) error {
			calls++
			return busy
		})
		if !isBusy(err) || calls != busyRetries+1 {
			t.Errorf("err = %v, calls = %d; want the busy error after %d calls", err, calls, busyRetries+1)
		}
		want := []time.Duration{100, 200, 300, 400, 500}
		if len(waits) != len(want) {
			t.Fatalf("waits = %v, want %v milliseconds", waits, want)
		}
		for i, d := range want {
			if waits[i] != d*time.Millisecond {
				t.Errorf("wait %d = %v, want %v", i, waits[i], d*time.Millisecond)
			}
		}
	})
	t.Run("does not retry other errors", func(t *testing.T) {
		calls := 0
		err := withBusyRetry(context.Background(), func(context.Context, time.Duration) error { t.Error("slept on a non-busy error"); return nil }, func(context.Context) error {
			calls++
			return errors.New("boom")
		})
		if err == nil || err.Error() != "boom" || calls != 1 {
			t.Errorf("err = %v, calls = %d; want boom after one call", err, calls)
		}
	})
	t.Run("stops waiting when the context is done", func(t *testing.T) {
		calls := 0
		err := withBusyRetry(context.Background(), func(context.Context, time.Duration) error { return context.Canceled }, func(context.Context) error {
			calls++
			return busy
		})
		if !isBusy(err) || calls != 1 {
			t.Errorf("err = %v, calls = %d; want the busy error after one call", err, calls)
		}
	})
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/ingest/`

Expected: FAIL（编译不过，例如 `env.svc.Run undefined`、`env.svc.process undefined`、`undefined: missingUpload`、`undefined: decodePacket`）。

- [ ] **Step 3: 实现 worker**

`internal/ingest/worker.go`（完整文件）：

```go
package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"sort"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/sre-zone/acapa/internal/decode"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/pcapfile"
	"github.com/sre-zone/acapa/internal/store"
)

const (
	batchMaxPackets = 1000
	batchMaxBytes   = 8 << 20
	busyRetries     = 5
	busyBaseDelay   = 100 * time.Millisecond
	missingUpload   = "上传文件不存在，请重新上传"
)

// decodePacket decodes one captured packet; tests replace it to observe or stop the worker.
var decodePacket = decode.Packet

// Run is the worker loop: it parses queued captures one at a time, smallest id first, and waits for Notify when the queue is empty. It returns when ctx is cancelled, after putting the capture it was parsing back to queued.
func (s *Service) Run(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		id, ok, err := s.nextQueued(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.ErrorContext(ctx, "ingest: query queued captures", "err", err)
			if !s.wait(ctx, time.Second) {
				return
			}
			continue
		}
		if !ok {
			if !s.wait(ctx, 0) {
				return
			}
			continue
		}
		s.process(ctx, id)
	}
}

// nextQueued returns the smallest queued capture id, under the lock that Receive holds while it inserts the record and moves the upload file into place.
func (s *Service) nextQueued(ctx context.Context) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.store.NextQueued(ctx)
}

// wait sleeps until Notify, until the timeout (0 waits without a timeout) or until ctx is done; it reports whether it woke before cancellation.
func (s *Service) wait(ctx context.Context, timeout time.Duration) bool {
	var tick <-chan time.Time
	if timeout > 0 {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		tick = timer.C
	}
	select {
	case <-ctx.Done():
		return false
	case <-s.wake:
		return true
	case <-tick:
		return true
	}
}

// process parses one queued capture through to completed or failed. A cancelled context returns the capture to the queue after storing the batch in hand.
func (s *Service) process(ctx context.Context, id int64) {
	if ctx.Err() != nil {
		return
	}
	path := s.uploadPath(id)
	if _, err := os.Stat(path); err != nil {
		message := fmt.Sprintf("open upload file: %v", err)
		if errors.Is(err, fs.ErrNotExist) {
			message = missingUpload
		}
		s.finish(ctx, id, model.StatusFailed, message)
		return
	}
	r, err := pcapfile.Open(path)
	if err != nil {
		s.finish(ctx, id, model.StatusFailed, err.Error())
		return
	}
	defer r.Close()
	err = s.withBusy(ctx, func(c context.Context) error {
		return s.store.StartCapture(c, id, string(r.Format()), uint32(r.LinkType()), decode.LinkTypeName(r.LinkType()))
	})
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		s.finish(ctx, id, model.StatusFailed, err.Error())
		return
	}
	state := &progress{}
	result := s.readBatches(ctx, id, r, state)
	if result.cancelled {
		return
	}
	if result.err != "" {
		s.finish(ctx, id, model.StatusFailed, result.err)
		return
	}
	final := state.snapshot(r.Size())
	if err := s.withBusy(ctx, func(c context.Context) error {
		return s.store.InsertPackets(c, id, nil, &final)
	}); err != nil {
		if ctx.Err() != nil {
			shutdownCtx := context.WithoutCancel(ctx)
			if rerr := s.withBusy(shutdownCtx, func(c context.Context) error { return s.store.RequeueCapture(c, id) }); rerr != nil {
				slog.Error("ingest: requeue stopped capture", "capture", id, "err", rerr)
			}
			return
		}
		s.finish(ctx, id, model.StatusFailed, err.Error())
		return
	}
	s.finish(ctx, id, model.StatusCompleted, "")
}

// batchOutcome is how readBatches ended: at the end of the file, on an error that fails the capture, or because the service is stopping.
type batchOutcome struct {
	completed bool
	cancelled bool
	err       string
}

// readBatches reads the file packet by packet, decoding each into a row and storing rows in batches of at most batchMaxPackets packets or batchMaxBytes raw bytes, whichever comes first, with the progress counters in the same transaction. When the context is cancelled it stores the rows in hand and moves the capture back to queued.
func (s *Service) readBatches(ctx context.Context, id int64, r *pcapfile.Reader, state *progress) batchOutcome {
	rows := make([]store.PacketRow, 0, batchMaxPackets)
	size := 0
	flush := func(c context.Context) error {
		if len(rows) == 0 {
			return nil
		}
		snapshot := state.snapshot(r.BytesRead())
		if err := s.withBusy(c, func(c context.Context) error { return s.store.InsertPackets(c, id, rows, &snapshot) }); err != nil {
			return err
		}
		rows = rows[:0]
		size = 0
		return nil
	}
	shutdown := func() batchOutcome {
		c := context.WithoutCancel(ctx)
		if err := flush(c); err != nil {
			slog.Error("ingest: store the batch of a stopped capture", "capture", id, "err", err)
		}
		if err := s.withBusy(c, func(c context.Context) error { return s.store.RequeueCapture(c, id) }); err != nil {
			slog.Error("ingest: requeue stopped capture", "capture", id, "err", err)
		}
		return batchOutcome{cancelled: true}
	}
	fail := func(message string) batchOutcome {
		if err := flush(ctx); err != nil {
			if ctx.Err() != nil {
				return shutdown()
			}
			message += "; storing the batch: " + err.Error()
		}
		return batchOutcome{err: message}
	}
	for {
		if ctx.Err() != nil {
			return shutdown()
		}
		p, err := r.Read()
		if errors.Is(err, io.EOF) {
			if err := flush(ctx); err != nil {
				if ctx.Err() != nil {
					return shutdown()
				}
				return batchOutcome{err: err.Error()}
			}
			return batchOutcome{completed: true}
		}
		if err != nil {
			return fail(err.Error())
		}
		row, err := decodeRow(p)
		if err != nil {
			return fail(err.Error())
		}
		if len(rows) >= batchMaxPackets || (len(rows) > 0 && size+len(row.Raw) > batchMaxBytes) {
			if err := flush(ctx); err != nil {
				if ctx.Err() != nil {
					return shutdown()
				}
				return batchOutcome{err: err.Error()}
			}
		}
		rows = append(rows, row)
		size += len(row.Raw)
		state.add(row.Packet)
	}
}

// decodeRow decodes one captured packet into a row: the tree as JSON and a copy of the raw bytes, which the reader makes valid only until the next packet is read. A panic in the pipeline becomes an error that fails the capture instead of the process.
func decodeRow(p *pcapfile.Packet) (row store.PacketRow, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("decode packet %d: panic: %v", p.Seq, v)
		}
	}()
	frame := model.Frame{Seq: p.Seq, Timestamp: p.Timestamp, CapLen: p.CapLen, WireLen: p.WireLen}
	res := decodePacket(p.Data, p.LinkType, frame)
	tree, jerr := json.Marshal(res.Tree)
	if jerr != nil {
		return store.PacketRow{}, fmt.Errorf("encode the tree of packet %d: %w", p.Seq, jerr)
	}
	raw := append([]byte(nil), p.Data...)
	return store.PacketRow{Packet: res.Packet, Tree: tree, Raw: raw}, nil
}

// finish writes a terminal status and removes the upload file. It works with a fresh context so that a stopping service still records the state.
func (s *Service) finish(ctx context.Context, id int64, status model.CaptureStatus, message string) {
	c := context.WithoutCancel(ctx)
	if err := s.withBusy(c, func(c context.Context) error { return s.store.FinishCapture(c, id, status, message) }); err != nil {
		slog.Error("ingest: finish capture", "capture", id, "status", status, "err", err)
		return
	}
	if err := os.Remove(s.uploadPath(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("ingest: remove upload file", "capture", id, "err", err)
	}
}

// progress accumulates what the capture row reports about the packets stored so far.
type progress struct {
	packets   int64
	total     int64
	firstNS   int64
	lastNS    int64
	hasTS     bool
	protocols map[string]*model.ProtocolStat
}

// add counts one stored packet: its wire length, its timestamp into the time range and its protocol into the per-protocol totals.
func (p *progress) add(pkt model.Packet) {
	p.packets++
	p.total += pkt.WireLen
	ts := int64(pkt.TSNs)
	if !p.hasTS || ts < p.firstNS {
		p.firstNS = ts
	}
	if !p.hasTS || ts > p.lastNS {
		p.lastNS = ts
	}
	p.hasTS = true
	if p.protocols == nil {
		p.protocols = map[string]*model.ProtocolStat{}
	}
	stat := p.protocols[pkt.Protocol]
	if stat == nil {
		stat = &model.ProtocolStat{Name: pkt.Protocol}
		p.protocols[pkt.Protocol] = stat
	}
	stat.Packets++
	stat.Bytes += pkt.WireLen
}

// snapshot returns the counters for a progress update; protocols are sorted by packets descending, then by name.
func (p *progress) snapshot(bytesRead int64) store.CaptureProgress {
	list := make([]model.ProtocolStat, 0, len(p.protocols))
	for _, stat := range p.protocols {
		list = append(list, *stat)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Packets != list[j].Packets {
			return list[i].Packets > list[j].Packets
		}
		return list[i].Name < list[j].Name
	})
	out := store.CaptureProgress{BytesRead: bytesRead, PacketCount: p.packets, TotalBytes: p.total, Protocols: list}
	if p.hasTS {
		first, last := p.firstNS, p.lastNS
		out.FirstTSNs, out.LastTSNs = &first, &last
	}
	return out
}

type sleeper func(context.Context, time.Duration) error

// withBusy runs op and retries when SQLite reports the database busy or locked: after retry number n it waits 100ms × n, up to five retries.
func (s *Service) withBusy(ctx context.Context, op func(context.Context) error) error {
	return withBusyRetry(ctx, sleepContext, op)
}

func withBusyRetry(ctx context.Context, sleep sleeper, op func(context.Context) error) error {
	var err error
	for retry := 0; retry <= busyRetries; retry++ {
		err = op(ctx)
		if err == nil || !isBusy(err) || retry == busyRetries {
			return err
		}
		if sleepErr := sleep(ctx, time.Duration(retry+1)*busyBaseDelay); sleepErr != nil {
			return err
		}
	}
	return err
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// isBusy reports whether err is SQLite saying the database or a table is locked.
func isBusy(err error) bool {
	var e *sqlite.Error
	if errors.As(err, &e) {
		code := e.Code() & 0xff
		return code == sqlite3.SQLITE_BUSY || code == sqlite3.SQLITE_LOCKED
	}
	return false
}
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/ingest/ -v`

Expected: PASS（新增 `TestWorkerParsesAQueuedCapture`、`TestWorkerWaitsForTheUploadFileToBeInPlace`、`TestWorkerFailsWhenTheUploadFileIsMissing`、`TestWorkerFailsMidFileAndKeepsStoredPackets`、`TestWorkerFinishesAPcapWithNoPackets`、`TestWorkerStoresMoreThanOneBatch`、`TestWorkerFailsWhenDecodingPanics`、`TestWorkerStopsAndRequeuesWhenCancelled`、`TestWithBusyRetry` 的 4 个子用例）。

- [ ] **Step 5: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 6: 提交**

```bash
git add internal/ingest/worker.go internal/ingest/worker_test.go
git commit -m "feat: parse queued captures in a worker"
```

---

### Task 4: 启动恢复与删除清理

**Files:**
- Modify: `internal/ingest/service.go`
- Create: `internal/ingest/recovery_test.go`

**Interfaces:**
- Consumes: 任务 2 的 `Service`、`store` 字段、`uploadPath`；任务 1 的 `RequeueActive`；已有的 `store.DeleteCapture`。
- Produces:
  - `Recover(ctx context.Context) error`：清空 `tmpDir` 下所有文件与子目录，再调 `RequeueActive`。
  - `DeleteCapture(ctx context.Context, id int64) error`：先 `store.DeleteCapture`，成功后尝试删除 `uploads/{id}`（不存在忽略，其他错误记 warning）。

- [ ] **Step 1: 写失败的测试**

`internal/ingest/recovery_test.go`（完整文件）：

```go
package ingest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

func TestRecoverClearsTempAndRequeuesActive(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	ctx := context.Background()
	content := buildPcap(t, sampleFrames()[:1])
	queued := env.upload("queued.pcap", content)
	processing := env.upload("processing.pcap", content)
	if err := env.st.StartCapture(ctx, processing.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	completed := env.upload("completed.pcap", content)
	if err := env.st.FinishCapture(ctx, completed.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	failed := env.upload("failed.pcap", content)
	if err := env.st.FinishCapture(ctx, failed.ID, model.StatusFailed, "broken"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.dir, "tmp", "piece"), []byte("half an upload"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(env.dir, "tmp", "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.dir, "tmp", "dir", "inner"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := env.svc.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if names := env.entries("tmp"); len(names) != 0 {
		t.Errorf("tmp still holds %v after Recover, want empty", names)
	}
	for id, want := range map[int64]model.CaptureStatus{
		queued.ID: model.StatusQueued, processing.ID: model.StatusQueued, completed.ID: model.StatusCompleted, failed.ID: model.StatusFailed,
	} {
		got, err := env.st.GetCapture(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != want {
			t.Errorf("capture %d status = %q, want %q", id, got.Status, want)
		}
	}
	// Processing a requeued capture again parses it from the start.
	env.svc.process(ctx, processing.ID)
	if got, err := env.st.GetCapture(ctx, processing.ID); err != nil || got.Status != model.StatusCompleted || got.PacketCount != 1 {
		t.Errorf("requeued capture after process = %+v, %v; want completed with 1 packet", got, err)
	}
}

func TestDeleteCaptureRemovesTheUploadFile(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	ctx := context.Background()
	c := env.upload("demo.pcap", buildPcap(t, sampleFrames()[:1]))

	if err := env.svc.DeleteCapture(ctx, c.ID); !errors.Is(err, store.ErrBusy) {
		t.Fatalf("DeleteCapture of a queued capture error = %v, want ErrBusy", err)
	}
	if _, err := os.Stat(env.uploadPath(c.ID)); err != nil {
		t.Errorf("upload file after a refused delete: %v, want it kept", err)
	}
	if err := env.st.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	if err := env.svc.DeleteCapture(ctx, c.ID); err != nil {
		t.Fatalf("DeleteCapture: %v", err)
	}
	if _, err := os.Stat(env.uploadPath(c.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("upload file after deletion: %v, want it removed", err)
	}
	if _, err := env.st.GetCapture(ctx, c.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("capture after deletion error = %v, want ErrNotFound", err)
	}
	if err := env.svc.DeleteCapture(ctx, c.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("second DeleteCapture error = %v, want ErrNotFound", err)
	}

	withoutFile := env.upload("gone.pcap", buildPcap(t, sampleFrames()[:1]))
	if err := env.st.FinishCapture(ctx, withoutFile.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(env.uploadPath(withoutFile.ID)); err != nil {
		t.Fatal(err)
	}
	if err := env.svc.DeleteCapture(ctx, withoutFile.ID); err != nil {
		t.Errorf("DeleteCapture of a finished capture without an upload file: %v", err)
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/ingest/`

Expected: FAIL（编译不过，例如 `env.svc.Recover undefined`、`env.svc.DeleteCapture undefined`）。

- [ ] **Step 3: 实现恢复与删除**

在 `internal/ingest/service.go` 里，把 import 块的开头换成加上恢复与删除要用的包：

```go
import (
```

换成：

```go
import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
```

在 `internal/ingest/service.go` 里，把 `uploadPath` 的结尾换成它加上 `Recover` 和 `DeleteCapture`：

```go
	return filepath.Join(s.uploadsDir, strconv.FormatInt(id, 10))
}
```

换成：

```go
	return filepath.Join(s.uploadsDir, strconv.FormatInt(id, 10))
}

// Recover clears the temporary upload directory and moves every queued or processing capture back to the queue. It runs at startup, before the worker.
func (s *Service) Recover(ctx context.Context) error {
	entries, err := os.ReadDir(s.tmpDir)
	if err != nil {
		return fmt.Errorf("read temp directory %s: %w", s.tmpDir, err)
	}
	for _, entry := range entries {
		path := filepath.Join(s.tmpDir, entry.Name())
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("clear temp path %s: %w", path, err)
		}
	}
	if err := s.store.RequeueActive(ctx); err != nil {
		return fmt.Errorf("recover captures: %w", err)
	}
	return nil
}

// DeleteCapture removes a capture and its packets; a queued or processing capture is refused with store.ErrBusy. The upload file, if one is left behind, is removed too.
func (s *Service) DeleteCapture(ctx context.Context, id int64) error {
	if err := s.store.DeleteCapture(ctx, id); err != nil {
		return err
	}
	if err := os.Remove(s.uploadPath(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.WarnContext(ctx, "ingest: remove upload file", "capture", id, "err", err)
	}
	return nil
}
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/ingest/ -v`

Expected: PASS（新增 `TestRecoverClearsTempAndRequeuesActive`、`TestDeleteCaptureRemovesTheUploadFile`）。

- [ ] **Step 5: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 6: 提交**

```bash
git add internal/ingest/service.go internal/ingest/recovery_test.go
git commit -m "feat: recover captures at startup and delete upload files"
```

---

### Task 5: 上传 API 与 serve 装配

**Files:**
- Create: `internal/api/upload_test.go`
- Modify: `internal/api/api.go`
- Modify: `internal/api/captures.go`
- Modify: `internal/api/api_test.go`
- Modify: `cmd/serve.go`
- Modify: `cmd/serve_test.go`

**Interfaces:**
- Consumes: 任务 2 的 `ingest.Service.Receive` 与错误类型；任务 4 的 `ingest.Service.DeleteCapture`；`pcapfile.ErrUnsupportedFormat`。
- Produces:
  - `api.New(st *store.Store, svc *ingest.Service) *API`；新增 `POST /api/v1/captures`（`uploadCapture`，错误映射在 `uploadError`：`ErrUnsupportedFormat`→400 `unsupported_format`、`ErrTooLarge`→413 `payload_too_large`、`ErrBadMultipart`/`ErrNoFile`/`ErrTooManyFiles`/`ErrEmptyFile`→400 `bad_request`、其他→500）；`/api/v1/captures` 的 405 兜底 `Allow` 改为 `GET, POST`；`DELETE /api/v1/captures/{id}` 改调 `a.ingest.DeleteCapture`。
  - `cmd/serve.go` 里 `runServe` 创建 `ingest.Service`、调 `Recover`，`buildHandler(st, svc)` 把服务交给 `api.New`；本任务还不启动 worker（任务 6 启动）。

- [ ] **Step 1: 写失败的测试**

`internal/api/upload_test.go`（完整文件）：

```go
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

type uploadPart struct {
	field    string
	filename string // non-empty makes a file part
	content  []byte
}

// uploadMultipart encodes parts into a multipart/form-data body and returns its Content-Type.
func uploadMultipart(t *testing.T, parts ...uploadPart) (string, []byte) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for _, part := range parts {
		if part.filename != "" {
			fw, err := w.CreateFormFile(part.field, part.filename)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fw.Write(part.content); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := w.WriteField(part.field, string(part.content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return w.FormDataContentType(), buf.Bytes()
}

// callUpload posts a multipart body to the captures endpoint.
func callUpload(t *testing.T, h http.Handler, contentType string, body []byte) response {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/captures", bytes.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	h.ServeHTTP(rec, req)
	res := response{status: rec.Code, header: rec.Header()}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &res.body); err != nil {
			t.Fatalf("upload response is not a JSON object: %q", rec.Body.String())
		}
	}
	return res
}

// pcapContent builds a one-packet pcap file with an HTTP request over IPv4.
func pcapContent(t *testing.T) []byte {
	t.Helper()
	frame := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 80),
		gopacket.Payload([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")))
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(frame), Length: len(frame)}, frame); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestUploadCapture(t *testing.T) {
	api, _, uploads, tmp := newTestAPIWithSize(t, 1<<20)
	h := api.Routes()
	content := pcapContent(t)
	sum := sha256.Sum256(content)
	ct, body := uploadMultipart(t,
		uploadPart{field: "file", filename: "demo.pcap", content: content},
		uploadPart{field: "name", content: []byte("my capture")})
	res := callUpload(t, h, ct, body)
	if res.status != http.StatusAccepted {
		t.Fatalf("upload status = %d, want 202; body %s", res.status, res.body)
	}
	if got := res.header.Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Errorf("upload response Content-Type = %q, want application/json", got)
	}
	var c model.Capture
	decode(t, res, &c)
	if c.ID == 0 || c.Name != "my capture" || c.Filename != "demo.pcap" || c.Status != model.StatusQueued || c.Size != int64(len(content)) ||
		c.SHA256 != hex.EncodeToString(sum[:]) || c.Format != "pcap" || c.Progress != 0 {
		t.Errorf("upload response = %+v", c)
	}
	stored, err := os.ReadFile(filepath.Join(uploads, id(c.ID)))
	if err != nil || !bytes.Equal(stored, content) {
		t.Errorf("upload file: %v, equal = %v", err, bytes.Equal(stored, content))
	}
	if entries, err := os.ReadDir(tmp); err != nil || len(entries) != 0 {
		t.Errorf("tmp holds %d entries, %v; want empty", len(entries), err)
	}

	// Without a name part the display name is the uploaded file name.
	ct, body = uploadMultipart(t, uploadPart{field: "file", filename: "other.pcap", content: content})
	res = callUpload(t, h, ct, body)
	if res.status != http.StatusAccepted {
		t.Fatalf("upload without a name status = %d, want 202; body %s", res.status, res.body)
	}
	var other model.Capture
	decode(t, res, &other)
	if other.Name != "other.pcap" {
		t.Errorf("name without a name part = %q, want other.pcap", other.Name)
	}
}

func TestUploadCaptureRejectsBadRequests(t *testing.T) {
	content := pcapContent(t)
	for _, c := range []struct {
		name        string
		contentType string
		body        []byte
		parts       []uploadPart
		maxSize     int64
		status      int
		code        string
	}{
		{"not multipart", "application/json", []byte(`{}`), nil, 1 << 20, http.StatusBadRequest, "bad_request"},
		{"malformed body", "multipart/form-data; boundary=xyz", []byte("--xyz\r\nnot a header\r\n\r\nbody\r\n--xyz--\r\n"), nil, 1 << 20, http.StatusBadRequest, "bad_request"},
		{"no file part", "", nil, []uploadPart{{field: "name", content: []byte("only a name")}}, 1 << 20, http.StatusBadRequest, "bad_request"},
		{"two file parts", "", nil, []uploadPart{{field: "file", filename: "a.pcap", content: content}, {field: "file", filename: "b.pcap", content: content}}, 1 << 20, http.StatusBadRequest, "bad_request"},
		{"empty file", "", nil, []uploadPart{{field: "file", filename: "a.pcap"}}, 1 << 20, http.StatusBadRequest, "bad_request"},
		{"not a capture", "", nil, []uploadPart{{field: "file", filename: "a.pcap", content: []byte("hello")}}, 1 << 20, http.StatusBadRequest, "unsupported_format"},
		{"over the limit", "", nil, []uploadPart{{field: "file", filename: "a.pcap", content: content}}, int64(len(content)) - 1, http.StatusRequestEntityTooLarge, "payload_too_large"},
	} {
		t.Run(c.name, func(t *testing.T) {
			api, st, uploads, tmp := newTestAPIWithSize(t, c.maxSize)
			ct, body := c.contentType, c.body
			if len(c.parts) > 0 {
				ct, body = uploadMultipart(t, c.parts...)
			}
			wantError(t, callUpload(t, api.Routes(), ct, body), c.status, c.code)
			page, err := st.ListCaptures(context.Background(), model.CaptureFilter{Page: 1, PageSize: 10})
			if err != nil || page.Total != 0 {
				t.Errorf("captures = %d, %v; want none", page.Total, err)
			}
			for _, dir := range []string{uploads, tmp} {
				if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
					t.Errorf("%s holds %d entries, %v; want empty", dir, len(entries), err)
				}
			}
		})
	}
}

func TestDeleteCaptureRemovesTheUploadFile(t *testing.T) {
	api, st, uploads, _ := newTestAPIWithSize(t, 1<<20)
	h := api.Routes()
	content := pcapContent(t)
	ct, body := uploadMultipart(t, uploadPart{field: "file", filename: "demo.pcap", content: content})
	res := callUpload(t, h, ct, body)
	if res.status != http.StatusAccepted {
		t.Fatalf("upload status = %d, want 202", res.status)
	}
	var c model.Capture
	decode(t, res, &c)

	wantError(t, call(t, h, http.MethodDelete, "/api/v1/captures/"+id(c.ID)), http.StatusConflict, "conflict")
	if _, err := os.Stat(filepath.Join(uploads, id(c.ID))); err != nil {
		t.Errorf("upload file after a refused delete: %v, want it kept", err)
	}
	if err := st.FinishCapture(context.Background(), c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	res = call(t, h, http.MethodDelete, "/api/v1/captures/"+id(c.ID))
	if res.status != http.StatusNoContent || res.body != nil {
		t.Errorf("DELETE of a finished capture = %d %s, want 204 without a body", res.status, res.body)
	}
	if _, err := os.Stat(filepath.Join(uploads, id(c.ID))); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("upload file after deletion: %v, want it removed", err)
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/"+id(c.ID)), http.StatusNotFound, "not_found")
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/api/`

Expected: FAIL（编译不过：`undefined: newTestAPIWithSize`；此时上传路由还不存在）。

- [ ] **Step 3: 实现 API 与 serve 装配**

在 `internal/api/api_test.go` 里，把 `"time"` 的 import 换成加上 `ingest`：

```go
	"time"
```

换成：

```go
	"time"

	"github.com/sre-zone/acapa/internal/ingest"
```

在 `internal/api/api_test.go` 里，把 `newTestAPI` 里创建仓储的那一行换成新的 `newTestAPI` 加 `newTestAPIWithSize` 开头（直到 `store.Open` 那一行）：

```go
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "acapa.db"))
```

换成：

```go
	api, st, _, _ := newTestAPIWithSize(t, 1<<20)
	return api, st
}

// newTestAPIWithSize builds the API over a fresh store and ingest service and returns the uploads and temp directories.
func newTestAPIWithSize(t *testing.T, maxSize int64) (*API, *store.Store, string, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "acapa.db"))
```

在 `internal/api/api_test.go` 里，把 `newTestAPI` 的返回语句换成建目录、建服务并返回四个值：

```go
	return New(st), st
```

换成：

```go
	uploads, tmp := filepath.Join(dir, "uploads"), filepath.Join(dir, "tmp")
	for _, d := range []string{uploads, tmp} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return New(st, ingest.New(st, uploads, tmp, maxSize)), st, uploads, tmp
```

在 `internal/api/api_test.go` 里，把 `TestWrongMethodReturnsJSON405` 里对 `POST /api/v1/captures` 的 405 断言换成对 `PUT /api/v1/captures` 的断言和新的 `Allow`：

```go
	wantError(t, call(t, h, http.MethodPost, "/api/v1/captures"), http.StatusMethodNotAllowed, "method_not_allowed")
```

换成：

```go
	res = call(t, h, http.MethodPut, "/api/v1/captures")
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET, POST" {
		t.Errorf("Allow = %q, want GET, POST", allow)
	}
```

在 `internal/api/api.go` 里，把 `net/http` 那组 import 换成加上 `ingest`：

```go
	"net/http"
```

换成：

```go
	"net/http"

	"github.com/sre-zone/acapa/internal/ingest"
```

在 `internal/api/api.go` 里，把 `API` 的字段换成加上服务：

```go
	store *store.Store
```

换成：

```go
	store  *store.Store
	ingest *ingest.Service
```

在 `internal/api/api.go` 里，把 `New` 换成接受服务：

```go
// New creates the JSON API backed by st.
func New(st *store.Store) *API {
	return &API{store: st}
```

换成：

```go
// New creates the JSON API backed by st; uploads and deletions go through the ingest service.
func New(st *store.Store, svc *ingest.Service) *API {
	return &API{store: st, ingest: svc}
```

在 `internal/api/api.go` 里，把 `GET /api/v1/captures` 的注册换成它加上 `POST`：

```go
	mux.HandleFunc("GET /api/v1/captures", a.listCaptures)
```

换成：

```go
	mux.HandleFunc("GET /api/v1/captures", a.listCaptures)
	mux.HandleFunc("POST /api/v1/captures", a.uploadCapture)
```

在 `internal/api/api.go` 里，把 `/api/v1/captures` 的 `Allow` 改为 `GET, POST`：

```go
		"/api/v1/captures":                          "GET",
```

换成：

```go
		"/api/v1/captures":                          "GET, POST",
```

在 `internal/api/captures.go` 里，把 `"encoding/json"` 的 import 换成加上 `errors`：

```go
	"encoding/json"
```

换成：

```go
	"encoding/json"
	"errors"
```

在 `internal/api/captures.go` 里，把 `net/http` 那组 import 换成加上 `ingest`：

```go
	"net/http"
```

换成：

```go
	"net/http"

	"github.com/sre-zone/acapa/internal/ingest"
```

在 `internal/api/captures.go` 里，把 `model` 的 import 换成加上 `pcapfile`：

```go
	"github.com/sre-zone/acapa/internal/model"
```

换成：

```go
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/pcapfile"
```

在 `internal/api/captures.go` 里，把 `getCapture` 的结尾换成它加上 `uploadCapture` 和 `uploadError`：

```go
	writeJSON(w, http.StatusOK, c)
}
```

换成：

```go
	writeJSON(w, http.StatusOK, c)
}

// uploadCapture accepts a multipart upload with one file part and an optional name part, stores the capture as queued and returns it; the worker parses it later.
func (a *API) uploadCapture(w http.ResponseWriter, r *http.Request) {
	c, err := a.ingest.Receive(r.Context(), r.Header.Get("Content-Type"), r.Body)
	if err != nil {
		writeError(w, r, uploadError(err))
		return
	}
	writeJSON(w, http.StatusAccepted, c)
}

func uploadError(err error) *Error {
	switch {
	case errors.Is(err, pcapfile.ErrUnsupportedFormat):
		return &Error{Status: http.StatusBadRequest, Code: "unsupported_format", Message: err.Error()}
	case errors.Is(err, ingest.ErrTooLarge):
		return &Error{Status: http.StatusRequestEntityTooLarge, Code: "payload_too_large", Message: err.Error()}
	case errors.Is(err, ingest.ErrBadMultipart), errors.Is(err, ingest.ErrNoFile), errors.Is(err, ingest.ErrTooManyFiles), errors.Is(err, ingest.ErrEmptyFile):
		return badRequest("%v", err)
	default:
		return internal(err)
	}
}
```

在 `internal/api/captures.go` 里，把 `deleteCapture` 里调仓储的那一行换成调服务：

```go
	if err := a.store.DeleteCapture(r.Context(), captureID); err != nil {
```

换成：

```go
	if err := a.ingest.DeleteCapture(r.Context(), captureID); err != nil {
```

在 `cmd/serve.go` 里，把 `config` 的 import 换成加上 `ingest`：

```go
	"github.com/sre-zone/acapa/internal/config"
```

换成：

```go
	"github.com/sre-zone/acapa/internal/config"
	"github.com/sre-zone/acapa/internal/ingest"
```

在 `cmd/serve.go` 里，把 `runServe` 里启动服务器的那一行换成创建服务、恢复、再用带服务的 handler：

```go
	return server.New(buildHandler(st)).Run(ctx, cfg.Server.Addr)
```

换成：

```go
	svc := ingest.New(st, cfg.UploadsDir(), cfg.TmpDir(), cfg.Upload.MaxSize)
	if err := svc.Recover(ctx); err != nil {
		return err
	}
	return server.New(buildHandler(st, svc)).Run(ctx, cfg.Server.Addr)
```

在 `cmd/serve.go` 里，把 `buildHandler` 的参数换成加上服务：

```go
func buildHandler(st *store.Store) http.Handler {
```

换成：

```go
func buildHandler(st *store.Store, svc *ingest.Service) http.Handler {
```

在 `cmd/serve.go` 里，把构建 API 路由的那一行换成传服务：

```go
	root.Handle("/api/", api.New(st).Routes())
```

换成：

```go
	root.Handle("/api/", api.New(st, svc).Routes())
```

在 `cmd/serve_test.go` 里，把 `config` 的 import 换成加上 `ingest`：

```go
	"github.com/sre-zone/acapa/internal/config"
```

换成：

```go
	"github.com/sre-zone/acapa/internal/config"
	"github.com/sre-zone/acapa/internal/ingest"
```

在 `cmd/serve_test.go` 里，把 `TestBuildHandlerServesAPIAndKeepsErrorsInJSON` 里建服务器的那一行换成建目录、建服务再建服务器：

```go
	srv := httptest.NewServer(buildHandler(st))
```

换成：

```go
	dir := t.TempDir()
	uploads, tmp := filepath.Join(dir, "uploads"), filepath.Join(dir, "tmp")
	for _, d := range []string{uploads, tmp} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(buildHandler(st, ingest.New(st, uploads, tmp, 1<<20)))
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/api/ ./cmd/ -v`

Expected: PASS（新增 `TestUploadCapture`、`TestUploadCaptureRejectsBadRequests` 的 7 个子用例、`TestDeleteCaptureRemovesTheUploadFile`）。

- [ ] **Step 5: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 6: 提交**

```bash
git add internal/api/upload_test.go internal/api/api.go internal/api/captures.go internal/api/api_test.go cmd/serve.go cmd/serve_test.go
git commit -m "feat: accept capture uploads over the API"
```

---

### Task 6: worker 启动与端到端测试

**Files:**
- Create: `cmd/serve_ingest_test.go`
- Create: `internal/ingest/e2e_test.go`
- Modify: `cmd/serve.go`

**Interfaces:**
- Consumes: 任务 3 的 `Service.Run`；任务 5 的 `runServe` / `api.New(st, svc)`。
- Produces: `runServe` 退出时先 cancel worker 的 context、等它结束后再返回（`defer st.Close()` 在 worker 停后执行）。

- [ ] **Step 1: 写失败的测试**

`cmd/serve_ingest_test.go`（完整文件）：

```go
package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/spf13/pflag"

	"github.com/sre-zone/acapa/internal/config"
	"github.com/sre-zone/acapa/internal/store"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestServeProcessesAQueuedCaptureOnStartup(t *testing.T) {
	addr := freeAddr(t)
	dir := t.TempDir()
	uploads := filepath.Join(dir, "uploads")
	for _, d := range []string{uploads, filepath.Join(dir, "tmp")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	frame := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 80),
		gopacket.Payload([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")))
	var pcap bytes.Buffer
	w := pcapgo.NewWriter(&pcap)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC), CaptureLength: len(frame), Length: len(frame)}, frame); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(context.Background(), filepath.Join(dir, "acapa.db"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := st.CreateCapture(context.Background(), store.NewCapture{Name: "queued.pcap", Filename: "queued.pcap", Size: int64(pcap.Len()), SHA256: "x", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(uploads, strconv.FormatInt(c.ID, 10)), pcap.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	st.Close()

	flags := pflag.NewFlagSet("serve", pflag.ContinueOnError)
	flags.String("addr", "", "")
	flags.String("data-dir", "", "")
	flags.String("max-upload-size", "", "")
	if err := flags.Set("addr", addr); err != nil {
		t.Fatal(err)
	}
	if err := flags.Set("data-dir", dir); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runServe(ctx, config.New(), flags, "") }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("runServe returned %v", err)
		}
	}()

	base := "http://" + addr + "/api/v1/captures/" + strconv.FormatInt(c.ID, 10)
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := http.Get(base)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			var got struct {
				Status      string `json:"status"`
				PacketCount int64  `json:"packet_count"`
				Error       string `json:"error"`
			}
			if resp.StatusCode == http.StatusOK && json.Unmarshal(body, &got) == nil && got.Status == "completed" {
				if got.PacketCount != 1 {
					t.Errorf("packet_count = %d, want 1", got.PacketCount)
				}
				return
			}
			if got.Status == "failed" {
				t.Fatalf("queued capture failed: %s", got.Error)
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the queued capture was not parsed after the server started")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./cmd/ -run TestServeProcessesAQueuedCaptureOnStartup -v`

Expected: FAIL，约 5 秒后报 `the queued capture was not parsed after the server started`（任务 5 的 `runServe` 还没有启动 worker，记录停在 queued）。

- [ ] **Step 3: 在 serve 里启动 worker**

在 `cmd/serve.go` 里，把 `"os"` 的 import 换成加上 `sync`：

```go
	"os"
```

换成：

```go
	"os"
	"sync"
```

在 `cmd/serve.go` 里，把 `runServe` 里启动服务器的那一行换成启动 worker 协程、运行服务器、退出时取消并等待 worker：

```go
	return server.New(buildHandler(st, svc)).Run(ctx, cfg.Server.Addr)
```

换成：

```go
	runCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		svc.Run(runCtx)
	}()
	err = server.New(buildHandler(st, svc)).Run(ctx, cfg.Server.Addr)
	cancel()
	wg.Wait()
	return err
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./cmd/ -run TestServeProcessesAQueuedCaptureOnStartup -v`

Expected: PASS。

- [ ] **Step 5: 写端到端测试**

`internal/ingest/e2e_test.go`（完整文件）：

```go
package ingest_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/api"
	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestMain(m *testing.M) {
	// The request logger writes one line per request; keep test output readable.
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	os.Exit(m.Run())
}

var testBase = time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)

// packetItem is the part of a packet in the list response the tests check; ts_ns comes as a string and model.Packet cannot decode it directly.
type packetItem struct {
	ID        int64    `json:"id"`
	CaptureID int64    `json:"capture_id"`
	Seq       int64    `json:"seq"`
	Protocol  string   `json:"protocol"`
	Info      string   `json:"info"`
	Layers    []string `json:"layers"`
}

type packetPage struct {
	Total int64        `json:"total"`
	Items []packetItem `json:"items"`
}

// env is the data directory and store of one end-to-end test.
type env struct {
	dir          string
	uploads, tmp string
	st           *store.Store
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "acapa.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	e := &env{dir: dir, uploads: filepath.Join(dir, "uploads"), tmp: filepath.Join(dir, "tmp"), st: st}
	for _, d := range []string{e.uploads, e.tmp} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// serve exposes the API for svc and closes the server when the test ends.
func (e *env) serve(t *testing.T, svc *ingest.Service) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(api.New(e.st, svc).Routes())
	t.Cleanup(srv.Close)
	return srv
}

// run starts the worker of svc and stops it when the test ends.
func (e *env) run(t *testing.T, svc *ingest.Service) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

type formPart struct {
	field    string
	filename string
	content  []byte
}

func multipartUpload(t *testing.T, parts ...formPart) (string, []byte) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for _, part := range parts {
		if part.filename != "" {
			fw, err := w.CreateFormFile(part.field, part.filename)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fw.Write(part.content); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := w.WriteField(part.field, string(part.content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return w.FormDataContentType(), buf.Bytes()
}

func sampleFrames() [][]byte {
	return [][]byte{
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 80),
			gopacket.Payload([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(5353, 5353),
			gopacket.Payload(testpackets.DNSQuery(0, "printer.local"))),
	}
}

func buildPcap(t *testing.T, frames [][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for i, data := range frames {
		info := gopacket.CaptureInfo{Timestamp: testBase.Add(time.Duration(i) * time.Second), CaptureLength: len(data), Length: len(data)}
		if err := w.WritePacket(info, data); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func (e *env) upload(t *testing.T, srv *httptest.Server, filename string, content []byte, name string) model.Capture {
	t.Helper()
	parts := []formPart{{field: "file", filename: filename, content: content}}
	if name != "" {
		parts = append(parts, formPart{field: "name", content: []byte(name)})
	}
	ct, body := multipartUpload(t, parts...)
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/captures", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", ct)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("upload = %d %s, want 202", resp.StatusCode, data)
	}
	var c model.Capture
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatalf("upload response: %v; body %s", err, data)
	}
	return c
}

func (e *env) uploadDirect(t *testing.T, svc *ingest.Service, filename string, content []byte) model.Capture {
	t.Helper()
	ct, body := multipartUpload(t, formPart{field: "file", filename: filename, content: content})
	c, err := svc.Receive(context.Background(), ct, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("Receive: %v", err)
	}
	return *c
}

func getJSON(t *testing.T, srv *httptest.Server, method, path string, out any) int {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if out != nil && len(body) > 0 {
		if err := json.Unmarshal(body, out); err != nil {
			t.Fatalf("%s %s: %v; body %s", method, path, err, body)
		}
	}
	return resp.StatusCode
}

func (e *env) waitStatus(t *testing.T, srv *httptest.Server, id int64, want model.CaptureStatus) model.Capture {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var c model.Capture
		if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(id, 10), &c); code != http.StatusOK {
			t.Fatalf("GET capture %d = %d", id, code)
		}
		if c.Status == want {
			return c
		}
		if time.Now().After(deadline) {
			t.Fatalf("capture %d did not reach %q: %+v", id, want, c)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (e *env) uploadFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(e.uploads)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(entries))
	for i, entry := range entries {
		names[i] = entry.Name()
	}
	return names
}

func TestE2EUploadParseAndRetrieve(t *testing.T) {
	e := newEnv(t)
	svc := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	srv := e.serve(t, svc)
	e.run(t, svc)
	frames := sampleFrames()
	c := e.upload(t, srv, "demo.pcap", buildPcap(t, frames), "e2e demo")
	if c.Status != model.StatusQueued || c.ID == 0 {
		t.Fatalf("upload response = %+v, want queued", c)
	}
	got := e.waitStatus(t, srv, c.ID, model.StatusCompleted)
	var wire int64
	for _, f := range frames {
		wire += int64(len(f))
	}
	if got.Name != "e2e demo" || got.Error != "" || got.Format != "pcap" || got.LinkType != 1 || got.LinkTypeName != "Ethernet" {
		t.Errorf("capture = %+v", got)
	}
	if got.PacketCount != 3 || got.TotalBytes != wire || got.Progress != 1 || got.DurationS != 2 {
		t.Errorf("counters = count %d bytes %d progress %v duration %v", got.PacketCount, got.TotalBytes, got.Progress, got.DurationS)
	}
	if len(got.Protocols) != 3 || got.Protocols[0].Name != "ARP" || got.Protocols[1].Name != "HTTP" || got.Protocols[2].Name != "mDNS" {
		t.Errorf("protocols = %+v", got.Protocols)
	}
	if len(e.uploadFiles(t)) != 0 {
		t.Errorf("uploads holds %v after completion, want empty", e.uploadFiles(t))
	}

	var page packetPage
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/packets?page_size=10", &page); code != http.StatusOK || page.Total != 3 {
		t.Fatalf("packets = %d items %d, code %d; want 3", page.Total, len(page.Items), code)
	}
	if page.Items[0].Info != "GET / HTTP/1.1" || page.Items[1].Protocol != "ARP" || page.Items[2].Protocol != "mDNS" {
		t.Errorf("packet list = %+v", page.Items)
	}
	var filtered packetPage
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/packets?protocol=http", &filtered); code != http.StatusOK || filtered.Total != 1 || filtered.Items[0].Protocol != "HTTP" {
		t.Errorf("protocol=HTTP filter = total %d items %+v, code %d", filtered.Total, filtered.Items, code)
	}

	var detail struct {
		Tree      json.RawMessage `json:"tree"`
		RawHex    string          `json:"raw_hex"`
		RawBase64 string          `json:"raw_base64"`
	}
	packetID := page.Items[0].ID
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/packets/"+strconv.FormatInt(packetID, 10), &detail); code != http.StatusOK {
		t.Fatalf("GET packet %d = %d", packetID, code)
	}
	var tree model.Node
	if err := json.Unmarshal(detail.Tree, &tree); err != nil || tree.Name != "Frame" || len(tree.Children) == 0 {
		t.Errorf("packet tree = %q (%d children), %v", tree.Name, len(tree.Children), err)
	}
	if detail.RawHex != hex.EncodeToString(frames[0]) || detail.RawBase64 == "" {
		t.Error("packet raw bytes do not match the first frame")
	}

	var protocols struct {
		Items []model.ProtocolStat `json:"items"`
	}
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/protocols", &protocols); code != http.StatusOK || len(protocols.Items) != 3 {
		t.Errorf("protocol stats = %+v, code %d", protocols.Items, code)
	}
	var endpoints model.EndpointStats
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/endpoints", &endpoints); code != http.StatusOK || endpoints.Total != 4 {
		t.Errorf("endpoint stats = total %d items %d, code %d; want 4", endpoints.Total, len(endpoints.Items), code)
	}
	var conversations struct {
		Items []model.ConversationStat `json:"items"`
	}
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/conversations", &conversations); code != http.StatusOK || len(conversations.Items) != 2 {
		t.Errorf("conversation stats = %+v, code %d; want 2", conversations.Items, code)
	}
	var timeline model.Timeline
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/timeline", &timeline); code != http.StatusOK || len(timeline.Items) == 0 {
		t.Fatalf("timeline = %+v, code %d", timeline, code)
	}
	var inBuckets int64
	for _, b := range timeline.Items {
		inBuckets += b.Packets
	}
	if inBuckets != 3 {
		t.Errorf("timeline buckets hold %d packets, want 3", inBuckets)
	}

	if code := getJSON(t, srv, http.MethodDelete, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10), nil); code != http.StatusNoContent {
		t.Errorf("DELETE capture = %d, want 204", code)
	}
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10), nil); code != http.StatusNotFound {
		t.Errorf("GET deleted capture = %d, want 404", code)
	}
}

func TestE2EFailedCaptureKeepsPartialPackets(t *testing.T) {
	e := newEnv(t)
	svc := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	srv := e.serve(t, svc)
	e.run(t, svc)
	full := buildPcap(t, sampleFrames())
	c := e.upload(t, srv, "cut.pcap", full[:len(full)-10], "")
	got := e.waitStatus(t, srv, c.ID, model.StatusFailed)
	if !strings.Contains(got.Error, "read packet 3") || got.PacketCount != 2 || got.FinishedAt == nil {
		t.Errorf("failed capture = error %q count %d finished_at %v", got.Error, got.PacketCount, got.FinishedAt)
	}
	var page packetPage
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/packets", &page); code != http.StatusOK || page.Total != 2 {
		t.Errorf("kept packets = total %d, code %d; want 2", page.Total, code)
	}
	if len(e.uploadFiles(t)) != 0 {
		t.Errorf("uploads holds %v after a failure, want empty", e.uploadFiles(t))
	}
	if code := getJSON(t, srv, http.MethodDelete, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10), nil); code != http.StatusNoContent {
		t.Errorf("DELETE of a failed capture = %d, want 204", code)
	}
}

func TestE2EDeleteWhileQueuedReturns409(t *testing.T) {
	e := newEnv(t)
	svc := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	srv := e.serve(t, svc)
	c := e.upload(t, srv, "demo.pcap", buildPcap(t, sampleFrames()[:1]), "")
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if code := getJSON(t, srv, http.MethodDelete, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10), &body); code != http.StatusConflict || body.Error.Code != "conflict" {
		t.Errorf("DELETE of a queued capture = %d %+v, want 409 conflict", code, body)
	}
	if len(e.uploadFiles(t)) != 1 {
		t.Errorf("uploads holds %v after a refused delete, want the upload file", e.uploadFiles(t))
	}
}

func TestE2EStartupRecoveryReparsesFromScratch(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	first := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	frames := sampleFrames()
	full := buildPcap(t, frames)
	parsed := e.uploadDirect(t, first, "first.pcap", full)
	queued := e.uploadDirect(t, first, "second.pcap", buildPcap(t, frames[:1]))

	// State a crashed run leaves behind: the capture is processing with one packet stored, and the temp directory holds half an upload.
	if err := e.st.StartCapture(ctx, parsed.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := testBase.UnixNano()
	progress := store.CaptureProgress{BytesRead: 50, PacketCount: 1, TotalBytes: 60, FirstTSNs: &ts, LastTSNs: &ts,
		Protocols: []model.ProtocolStat{{Name: "HTTP", Packets: 1, Bytes: 60}}}
	if err := e.st.InsertPackets(ctx, parsed.ID, []store.PacketRow{{Packet: model.Packet{Seq: 1, TSNs: model.Int64(ts), WireLen: 60, Protocol: "HTTP"}, Tree: []byte(`{"name":"Frame"}`), Raw: []byte{1}}}, &progress); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.tmp, "half"), []byte("half an upload"), 0o644); err != nil {
		t.Fatal(err)
	}

	// A new process: recover, then run the worker and the API.
	second := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	if err := second.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if entries, err := os.ReadDir(e.tmp); err != nil || len(entries) != 0 {
		t.Errorf("tmp holds %d entries after Recover, %v; want empty", len(entries), err)
	}
	srv := e.serve(t, second)
	e.run(t, second)

	got := e.waitStatus(t, srv, parsed.ID, model.StatusCompleted)
	if got.PacketCount != 3 || got.TotalBytes != int64(len(frames[0])+len(frames[1])+len(frames[2])) {
		t.Errorf("recovered capture = count %d bytes %d; want 3 packets", got.PacketCount, got.TotalBytes)
	}
	other := e.waitStatus(t, srv, queued.ID, model.StatusCompleted)
	if other.PacketCount != 1 {
		t.Errorf("second capture = count %d, want 1", other.PacketCount)
	}
	var page packetPage
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(parsed.ID, 10)+"/packets?page_size=10", &page); code != http.StatusOK || page.Total != 3 {
		t.Fatalf("recovered packets = total %d, code %d; want 3", page.Total, code)
	}
	for i, p := range page.Items {
		if p.Seq != int64(i+1) {
			t.Errorf("packet %d has seq %d; want no duplicates after the reparse", i, p.Seq)
		}
	}
	if len(e.uploadFiles(t)) != 0 {
		t.Errorf("uploads holds %v after recovery, want empty", e.uploadFiles(t))
	}
}
```

- [ ] **Step 6: 运行测试，确认通过**

Run: `go test ./internal/ingest/ ./cmd/ -v`

Expected: PASS（新增 `TestE2EUploadParseAndRetrieve`、`TestE2EFailedCaptureKeepsPartialPackets`、`TestE2EDeleteWhileQueuedReturns409`、`TestE2EStartupRecoveryReparsesFromScratch`、`TestServeProcessesAQueuedCaptureOnStartup`）。

- [ ] **Step 7: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 8: 提交**

```bash
git add cmd/serve.go cmd/serve_ingest_test.go internal/ingest/e2e_test.go
git commit -m "feat: run the ingest worker in acapa serve"
```

---

### Task 7: 性能测试与协议树编码优化

**Files:**
- Create: `internal/model/treejson.go`
- Create: `internal/model/treejson_test.go`
- Create: `internal/ingest/perf_test.go`
- Modify: `internal/ingest/worker.go`

**Interfaces:**
- Consumes: `model.Node`、`encoding/json`（测试对照用）。
- Produces:
  - `model.MarshalNode(n *Node) []byte`：把一棵协议树编码成 JSON，输出与 `encoding/json.Marshal` 对 `Node` 的结果逐字节一致。
  - worker 的 `decodeRow` 改用 `model.MarshalNode(res.Tree)`（不再有 `json.Marshal` 的错误分支）。
  - `TestPerformanceRecord`：`ACAPA_PERF=1` 时跑 100 万包合成 pcap 并记录吞吐、库大小比与接口耗时；不设该环境变量时跳过。

- [ ] **Step 1: 写失败的测试**

`internal/model/treejson_test.go`（完整文件）：

```go
package model

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMarshalNodeMatchesEncodingJSON(t *testing.T) {
	nodes := []*Node{
		nil,
		{Name: "Frame"},
		{Name: "Transport Layer Security", Abbr: "tls", Show: "Client Hello", Offset: 54, Length: 52},
		{Name: "Data", Abbr: "data", Show: `2 byte(s)`},
		{Name: "q", Field: "dns.qry.name", Value: "a", Offset: -3, Length: 0},
		{Name: "Domain Name System", Abbr: "dns", Show: `Standard query 0x0000 A printer.local, "QM" question`, Offset: 42, Length: 93, Children: []*Node{
			{Name: "Flags", Show: "Flags: 0x0100 <standard> & \"query\"", Value: "x\\y", Offset: 44, Length: 2},
			{Name: "ctrl\x01\b\f\n\r\t", Show: "tab\there"},
		}},
		{Name: "unicode 中文 😀 \u2028 \u2029", Show: "±°"},
		{Name: "invalid \xff\xfe", Show: "ok"},
		{Name: "children with nil", Children: []*Node{nil}},
		{Name: strings.Repeat("long", 1000)},
	}
	for i, n := range nodes {
		want, err := json.Marshal(n)
		if err != nil {
			t.Fatalf("node %d: json.Marshal: %v", i, err)
		}
		if got := MarshalNode(n); string(got) != string(want) {
			t.Errorf("node %d:\n got %s\nwant %s", i, got, want)
		}
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/model/`

Expected: FAIL（编译不过：`undefined: MarshalNode`）。

- [ ] **Step 3: 实现快速编码器**

`internal/model/treejson.go`（完整文件）：

```go
package model

import (
	"strconv"
	"unicode/utf8"
)

// MarshalNode encodes a protocol tree as JSON, byte for byte as encoding/json encodes the Node struct. It exists because encoding/json spends about 15 microseconds on a tree of a few kilobytes, and the ingest worker encodes one tree per packet.
func MarshalNode(n *Node) []byte {
	return appendNode(make([]byte, 0, 4096), n)
}

func appendNode(dst []byte, n *Node) []byte {
	if n == nil {
		return append(dst, "null"...)
	}
	dst = append(dst, `{"name":`...)
	dst = appendJSONString(dst, n.Name)
	if n.Abbr != "" {
		dst = append(dst, `,"abbr":`...)
		dst = appendJSONString(dst, n.Abbr)
	}
	if n.Show != "" {
		dst = append(dst, `,"show":`...)
		dst = appendJSONString(dst, n.Show)
	}
	if n.Field != "" {
		dst = append(dst, `,"field":`...)
		dst = appendJSONString(dst, n.Field)
	}
	if n.Value != "" {
		dst = append(dst, `,"value":`...)
		dst = appendJSONString(dst, n.Value)
	}
	dst = append(dst, `,"offset":`...)
	dst = strconv.AppendInt(dst, int64(n.Offset), 10)
	dst = append(dst, `,"length":`...)
	dst = strconv.AppendInt(dst, int64(n.Length), 10)
	if len(n.Children) > 0 {
		dst = append(dst, `,"children":[`...)
		for i, child := range n.Children {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendNode(dst, child)
		}
		dst = append(dst, ']')
	}
	return append(dst, '}')
}

const hexDigits = "0123456789abcdef"

// appendJSONString appends s as a JSON string with the escaping encoding/json applies: quotes, backslashes, control characters, the HTML characters <, > and &, and the line separators U+2028 and U+2029; invalid UTF-8 bytes become U+FFFD, the replacement character.
func appendJSONString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			if b >= 0x20 && b != '"' && b != '\\' && b != '<' && b != '>' && b != '&' {
				i++
				continue
			}
			dst = append(dst, s[start:i]...)
			switch b {
			case '\\', '"':
				dst = append(dst, '\\', b)
			case '\b':
				dst = append(dst, '\\', 'b')
			case '\f':
				dst = append(dst, '\\', 'f')
			case '\n':
				dst = append(dst, '\\', 'n')
			case '\r':
				dst = append(dst, '\\', 'r')
			case '\t':
				dst = append(dst, '\\', 't')
			default:
				dst = append(dst, '\\', 'u', '0', '0', hexDigits[b>>4], hexDigits[b&0xf])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			dst = append(dst, s[start:i]...)
			dst = append(dst, '\xef', '\xbf', '\xbd')
			i++
			start = i
			continue
		}
		if r == '\u2028' || r == '\u2029' {
			dst = append(dst, s[start:i]...)
			dst = append(dst, '\\', 'u', '2', '0', '2', hexDigits[r&0xf])
			i += size
			start = i
			continue
		}
		i += size
	}
	dst = append(dst, s[start:]...)
	return append(dst, '"')
}
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/model/ -v`

Expected: PASS（`TestMarshalNodeMatchesEncodingJSON`）。

- [ ] **Step 5: worker 改用快速编码器**

在 `internal/ingest/worker.go` 里，把 import 块里的 `"encoding/json"` 去掉：

```go
import (
	"context"
	"encoding/json"
	"errors"
```

换成：

```go
import (
	"context"
	"errors"
```

在 `internal/ingest/worker.go` 里，把 `decodeRow` 里 `json.Marshal` 那几行换成 `model.MarshalNode`：

```go
	tree, jerr := json.Marshal(res.Tree)
	if jerr != nil {
		return store.PacketRow{}, fmt.Errorf("encode the tree of packet %d: %w", p.Seq, jerr)
	}
```

换成：

```go
	tree := model.MarshalNode(res.Tree)
```

- [ ] **Step 6: 写性能测试**

`internal/ingest/perf_test.go`（完整文件）：

```go
package ingest_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/api"
	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
	"github.com/sre-zone/acapa/internal/testpackets"
)

// TestPerformanceRecord writes the record of spec section 14 on a synthetic pcap of one million packets: the ingest throughput, the database to pcap size ratio and the latency of the list, detail and stats endpoints. It is skipped unless ACAPA_PERF=1 because it takes minutes and writes millions of rows.
func TestPerformanceRecord(t *testing.T) {
	if os.Getenv("ACAPA_PERF") == "" {
		t.Skip("set ACAPA_PERF=1 to run the one-million-packet performance record")
	}
	const packetCount = 1_000_000
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	frame := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 80),
		gopacket.Payload([]byte("hello")))
	pcapPath := filepath.Join(e.dir, "perf.pcap")
	f, err := os.Create(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	for i := 0; i < packetCount; i++ {
		info := gopacket.CaptureInfo{Timestamp: base.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(frame), Length: len(frame)}
		if err := w.WritePacket(info, frame); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	c, err := e.st.CreateCapture(context.Background(), store.NewCapture{Name: "perf.pcap", Filename: "perf.pcap", Size: stat.Size(), SHA256: "perf", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(pcapPath, filepath.Join(e.uploads, strconv.FormatInt(c.ID, 10))); err != nil {
		t.Fatal(err)
	}

	svc := ingest.New(e.st, e.uploads, e.tmp, 1<<40)
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.Run(ctx)
	}()
	start := time.Now()
	svc.Notify()
	for {
		got, err := e.st.GetCapture(context.Background(), c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status == model.StatusFailed {
			t.Fatalf("perf capture failed: %s", got.Error)
		}
		if got.Status == model.StatusCompleted {
			break
		}
		if time.Since(start) > 20*time.Minute {
			t.Fatal("perf capture did not finish in 20 minutes")
		}
		time.Sleep(2 * time.Millisecond)
	}
	elapsed := time.Since(start)
	cancel()
	<-done
	throughput := float64(packetCount) / elapsed.Seconds()
	t.Logf("ingest: %d packets in %v = %.0f packets/s", packetCount, elapsed.Round(time.Millisecond), throughput)
	if throughput < 10000 {
		t.Errorf("ingest throughput %.0f packets/s is below the 10000 packets/s threshold of spec section 14", throughput)
	}

	var dbBytes, walBytes int64
	if info, err := os.Stat(filepath.Join(e.dir, "acapa.db")); err == nil {
		dbBytes = info.Size()
	}
	if info, err := os.Stat(filepath.Join(e.dir, "acapa.db-wal")); err == nil {
		walBytes = info.Size()
	}
	dbTotal := dbBytes + walBytes
	t.Logf("database: acapa.db %d + wal %d = %d bytes; pcap %d bytes; ratio %.3f", dbBytes, walBytes, dbTotal, stat.Size(), float64(dbTotal)/float64(stat.Size()))

	srv := httptest.NewServer(api.New(e.st, svc).Routes())
	defer srv.Close()
	baseURL := srv.URL
	packetsPath := "/api/v1/captures/" + strconv.FormatInt(c.ID, 10) + "/packets"
	var listPage struct {
		Items []struct {
			ID int64 `json:"id"`
		} `json:"items"`
	}
	measure := func(name, path string) {
		t.Helper()
		const runs = 3
		var total time.Duration
		var out []byte
		for i := 0; i < runs; i++ {
			begin := time.Now()
			resp, err := http.Get(baseURL + path)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			out, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			total += time.Since(begin)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s %s = %d: %s", name, path, resp.StatusCode, out)
			}
		}
		t.Logf("%s: %.1f ms (average of %d)", name, float64(total)/float64(runs)/float64(time.Millisecond), runs)
		if name == "list page" {
			if err := json.Unmarshal(out, &listPage); err != nil || len(listPage.Items) != 100 {
				t.Fatalf("list page body: %v, %d items", err, len(listPage.Items))
			}
		}
	}
	measure("list page", packetsPath+"?page=5000&page_size=100")
	if len(listPage.Items) == 0 {
		t.Fatal("list page returned no packets")
	}
	measure("packet detail", "/api/v1/packets/"+strconv.FormatInt(listPage.Items[0].ID, 10))
	measure("stats protocols", "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/protocols")
	measure("stats endpoints", "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/endpoints")
	measure("stats conversations", "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/conversations")
	measure("stats timeline", "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/timeline")
}
```

- [ ] **Step 7: 运行全部测试**

Run: `go test ./...`

Expected: PASS；`TestPerformanceRecord` 被跳过（未设 `ACAPA_PERF`）。

- [ ] **Step 8: 跑 100 万包性能记录**

Run: `ACAPA_PERF=1 go test ./internal/ingest/ -run TestPerformanceRecord -v -timeout 30m`

Expected: PASS（约 1.5 分钟）。输出里记下：吞吐（应不低于 10000 包/秒；本计划写作时测得 14,634 包/秒）、`acapa.db` 与 WAL 字节数、库/pcap 比值、列表翻页与单包详情与四个统计接口的平均耗时。把这些数字写进任务报告。

- [ ] **Step 9: 静态检查**

Run: `gofmt -l . && go vet ./...`

Expected: 都无输出。

- [ ] **Step 10: 提交**

```bash
git add internal/model/treejson.go internal/model/treejson_test.go internal/ingest/perf_test.go internal/ingest/worker.go
git commit -m "feat: encode protocol trees faster and record the million-packet performance"
```

---

## 执行后修订（2026-12-16）

计划于 2026-12-16 按 Subagent-driven 执行完毕：7 个任务各过一次独立评审，整分支终审结论是可合并（无 Critical/Important，只有次要建议），没有修复轮；快进合并回 `main`（`b39649e`）。最终 192 个测试、`gofmt -l .` 无输出、`go vet ./...` 无输出。各任务实现与计划文字一致，没有代码层面的偏离；下面是执行时测得的数据、对评审次要建议的裁定和需要后续知道的事。

### 性能实测（任务 7，本机）

- 100 万包合成 pcap（60 字节以太网/IPv4/TCP 帧）：解析入库 **1,000,000 包 / 69.6 秒 = 14,364 包/秒**（门槛 10,000）。计划写作时测得 14,634 包/秒，差异来自运行环境。
- 数据库体积：`acapa.db` + WAL 与 pcap 的比值 **85.079**（计划写作时 85.08）。按默认 2 GiB 上传上限推算，一个最大文件可能产生约 170 GiB 的 SQLite 数据，运维文档里需要提醒。
- 接口耗时（3 次平均）：列表翻页 84.6 ms、单包详情 0.5 ms、协议统计 0.1 ms、端点统计 1556.4 ms、会话统计 2355.4 ms、时间轴 437.1 ms。
- 手写 `model.MarshalNode` 之前的同等条件吞吐是 9,431 包/秒；编码器输出经 `TestMarshalNodeMatchesEncodingJSON` 与 `encoding/json` 逐字节比对（用例含 `<`、`>`、`&`、控制字符、U+2028/U+2029、无效 UTF-8）。

### 评审次要建议的裁定（均延后，不阻塞合并）

- `internal/ingest/upload.go`：从 `part.FileName()` 回退得到的 `filename`/展示名没有长度上限和去空白（只有显式 `name` 分片限 1024 字节）。计划只规定了 `name` 上限；launch 阶段无鉴权、仅回环，风险有限。后续可对 `FileName()` 同样限制并补测试。
- `internal/ingest/upload.go`：大小上限只作用于 `file` 分片，被忽略的其他分片和整个请求体没有总量预算。磁盘不受影响；后续可用 `http.MaxBytesReader` 或计数 reader 限制总请求（含 multipart 余量），或提前拒绝未知分片。
- `internal/ingest/service.go`：`Recover` 只清 `tmp/` 并重置状态，不扫描 `uploads/`。终态转移后、删上传文件前崩溃会留下孤儿文件。崩溃窗口很小，后续可在启动时清理没有活动记录的上传文件。
- `internal/ingest/service.go` / `internal/store/ingest.go`：从 `processing` 恢复为 `queued` 的记录在 worker 重新开始前保留旧的进度/统计字段；`StartCapture` 时会清零。属暂时显示，非数据错误。
- `internal/ingest/upload.go`、`service.go`：`Receive` 的 `CreateCapture` 和 `DeleteCapture` 没走 `withBusy` 重试；`busy_timeout(5000)` 覆盖正常竞争，只有批写入持锁超过 5 秒时才可能返回 500。后续可复用重试逻辑。
- `internal/store/ingest.go`：`NextQueued` 没有 `captures(status)` 索引；当前规模可接受，后续迁移再加 `(status, id)` 索引。
- 终审提出“`treejson_test.go` 没有 `<`/`>`/`&` 用例”不成立：`treejson_test.go:39` 的 `Show: "Flags: 0x0100 <standard> & \"query\""` 已覆盖，不需要改动。

### 各任务评审搁置的次要问题

- 任务 1：`StartCapture` 先删包再检查记录是否存在（不存在时事务回滚，实际正确；计划规定的顺序）；`TestRequeueActive` 未断言已经是 `queued` 的记录的 `started_at` 不变。
- 任务 2：改名失败路径没有测试；`New`/`Receive`/`readFile` 的多行注释超出“一行注释”约定（计划规定文本）；`os.Rename` 假设 `tmp/` 与 `uploads/` 在同一文件系统（计划规定）。
- 任务 3：取消上下文时 `StartCapture` 失败不走 `RequeueCapture`（只有提交结果不明时才可能留在 `processing`，重启恢复会处理）；8 MiB 批切分和单包超过 8 MiB 的分支没有测试（只测了 1000 包上限）。
- 任务 5：`uploadCapture` 注释措辞说 handler 存储记录，实际由 `a.ingest.Receive` 完成（计划规定文本）。
- 任务 6：`serve_ingest_test.go` 清理时等 `<-done` 没有超时（计划规定片段）；`e2e_test.go` 的 `env.dir` 后被 `perf_test.go` 使用，不再搁置；`cmd/serve_test.go` 修改包级全局 `serveCmd.Flags()`，导致 `go test -count=3` 失败（先前已有，单次运行通过）。
- 任务 7：`perf_test.go` 在 `t.Fatal` 路径不关闭 pcap 文件句柄；`io.ReadAll` 错误被忽略；`len(listPage.Items)==0` 检查是死代码（计划规定片段）。

### 与 spec 相关、需要知道的

- spec 已按本计划的实现同步：8.2（`name` 分片 1024 字节上限、`link_type` 在打开文件后写入、改名失败置 failed、上传插入与改名互斥保证 worker 不会提前取到记录）、8.3（`StartCapture` 清空全部计数与统计、`protocol_stats` 按包数降序同数按名字升序、读包错误文本形如 `read packet N: …`、解码 panic 变 failed、busy 重试间隔 100ms×n、两种终态都删上传文件、进度写入阶段取消也置回 `queued`）、8.4（`tmp/` 含子目录；恢复后的记录旧进度保留到 `StartCapture`）、8.5（删上传文件失败只记警告仍返回 204）、第 14 节（实测数据）。
- 上传文件不存在是“轮到该任务时”才发现并置 failed（spec 第 11 节允许），启动恢复不预先扫描。

### 留给前端

沿用上面的“交给下一份计划（前端）的事项”，补两点实测参考：

- 100 万包文件上端点统计、会话统计约 1.6–2.4 秒，时间轴约 0.44 秒，翻页约 85 毫秒，详情小于 1 毫秒。
- 刚上传得到的 `queued` 记录里 `link_type_name` 为空串、`progress=0`；失败的 `error` 是英文原因（“上传文件不存在，请重新上传”除外）。
