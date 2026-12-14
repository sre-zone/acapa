# 后端基座 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让 `acapa serve` 能启动并提供完整的 JSON API（文件、数据包、统计）和内嵌前端的骨架，数据落在 SQLite。

**Architecture:** 单进程模块化单体。`cmd` 用 Cobra 定义 `serve` 命令并装配依赖；`internal/store` 封装 SQLite；`internal/api` 用标准库 `net/http` 暴露 `/api/v1`；`internal/webui` 用 `go:embed` 托管单页应用。上传与解析 worker 不在本计划内，`POST /api/v1/captures` 留给“入库管线”计划。

**Tech Stack:** Go 1.27.5、Cobra v1.10.2、Viper v1.21.0（已在 go.mod）、`modernc.org/sqlite` v1.64.0（本计划新增）、标准库 `net/http`、`encoding/json`、`log/slog`。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md`

**验证记录:** 本计划的全部代码已抽取到仓库之外的临时模块中运行过：`gofmt` 和 `go vet` 无输出，9 个任务各自结束时都能编译通过，共 70 个测试全部通过。照着计划执行时如果遇到编译错误或测试失败，说明执行偏离了计划，而不是计划本身有问题。

## Global Constraints

- 模块路径 `github.com/sre-zone/acapa`，Go 1.27.5。
- 每个新的 `.go` 文件以 `cmd/root.go` 顶部的 MIT 许可头开头（原样复制第 1–21 行）。本计划的代码块从 `package` 行开始，省略了许可头。
- 代码通过 `gofmt -l .`（无输出）和 `go vet ./...`。
- 不引入 Web 框架。路由与 JSON 用标准库 `net/http`、`encoding/json`，日志用 `log/slog`。
- 依赖只新增一个：`modernc.org/sqlite`，固定 `v1.64.0`。
- SQLite 连接参数写在 DSN：`busy_timeout=5000`、`journal_mode=WAL`、`synchronous=NORMAL`、`foreign_keys=1`、`journal_size_limit=67108864`。
- 配置键与默认值：`server.addr` = `127.0.0.1:8080`，`data.dir` = `data`，`upload.max_size` = `2GiB`。环境变量前缀 `ACAPA_`，键里的 `.` 换成 `_`。
- API 前缀 `/api/v1`。错误体一律是 `{"error":{"code":"...","message":"..."}}`，包括 `/api/` 下的 404 和 405。`message` 用英文。
- JSON 约定：`timestamp`、`first_ts`、`last_ts` 是固定 9 位小数的 RFC 3339 UTC；`ts_ns` 是字符串；端口没有值时是 `null`；列表字段为空时是 `[]` 而不是 `null`。
- 上限：文件列表 `page_size` 默认 20、最大 100；数据包列表默认 100、最大 1000；统计 `limit` 默认 20、最大 100；`buckets` 默认 120、范围 1–1000。
- 测试不 mock 数据库：仓储和 API 测试都打开临时文件上的 SQLite。
- 提交信息用英文：`feat:`、`fix:`、`test:`、`chore:`、`docs:`。每次只 `git add` 任务里列出的文件。
- 默认不写代码注释；只在原因不明显时写一行。

## Review Focus

以下是 spec 隐含、但任务的主流程测试不会覆盖、最容易伤到使用者的输入或情形。每一条都在对应任务里补了测试。

1. **静态处理器的异常路径**：`/../go.mod`、`/assets/`（目录）、不存在的带扩展名文件。预期：永远读不到 `dist` 之外的内容，目录当作前端路由回退，带扩展名的缺失文件返回 404。测试在任务 1。
2. **并发写遇到锁竞争**：另一个连接正持有写锁时，写入必须等待（最长 `busy_timeout`）而不是立刻报错。测试在任务 5。
3. **关键字里的 `%` 和 `_`**：`q=100%` 必须按字面匹配，不能被当成 LIKE 通配符。测试在任务 5 和任务 6。
4. **只有一个包的文件**：首末时间相同，时间轴必须是 1 个桶，不能除零或返回空。测试在任务 7。
5. **结构化筛选参数带首尾空白**：`ip=%2010.0.0.1%20` 应裁剪后匹配。测试在任务 8。

## 文件结构

| 文件 | 职责 |
|---|---|
| `.gitignore`、`Makefile` | 忽略运行产物；`build`、`test`、`vet`、`run` |
| `internal/webui/` | `go:embed` 前端产物，SPA 回退，未构建时返回 503 |
| `internal/config/` | viper 实例的默认值与环境变量绑定、配置文件查找、大小写法解析 |
| `internal/model/` | 领域类型与 JSON 约定（`Capture`、`Packet`、`Node`、统计、筛选、分页） |
| `internal/store/` | 打开数据库与迁移；`captures`、`packets`、`packet_details` 的仓储；统计查询 |
| `internal/api/` | JSON 错误体、参数解析、各接口 handler、路由与中间件 |
| `internal/server/` | 带超时和优雅退出的 HTTP 服务 |
| `cmd/root.go`、`cmd/serve.go`、`main.go` | 命令定义与装配 |

任务 9 之前不要动 `cmd/` 和 `main.go`。

---

### Task 1: 工程基线与内嵌前端处理器

**Files:**
- Create: `.gitignore`
- Create: `Makefile`
- Create: `internal/webui/embed.go`
- Create: `internal/webui/handler.go`
- Create: `internal/webui/handler_test.go`
- Create: `internal/webui/dist/.gitkeep`（空文件）

**Interfaces:**
- Consumes: 无。
- Produces: `webui.Handler() http.Handler`，任务 9 把它挂在 `/`。

设计上有一处比 spec 更细：spec 10.5 说“非 API 的 GET 请求找不到文件时回退到 `index.html`”。这里收窄为“找不到文件且路径不含扩展名时才回退”，这样缺失的静态资源（如旧的长哈希文件名）返回 404，而不是拿到一份 HTML。

- [ ] **Step 1: 创建目录和占位文件**

```bash
mkdir -p internal/webui/dist && touch internal/webui/dist/.gitkeep
```

`.gitkeep` 必须纳入 git，否则没有构建前端时 `go:embed all:dist` 会因为匹配不到文件而编译失败。

- [ ] **Step 2: 写失败的测试**

`internal/webui/handler_test.go`：

```go
package webui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func appFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":    &fstest.MapFile{Data: []byte("<html>app</html>")},
		"assets/app.js": &fstest.MapFile{Data: []byte("console.log(1)")},
	}
}

func get(h http.Handler, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func TestHandlerServesIndexAndAssets(t *testing.T) {
	h := handler(appFS())

	rec := get(h, "/")
	if rec.Code != http.StatusOK || rec.Body.String() != "<html>app</html>" {
		t.Fatalf("GET / = %d %q, want 200 <html>app</html>", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("GET / Content-Type = %q, want text/html", ct)
	}

	rec = get(h, "/assets/app.js")
	if rec.Code != http.StatusOK || rec.Body.String() != "console.log(1)" {
		t.Fatalf("GET /assets/app.js = %d %q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Errorf("GET /assets/app.js Content-Type = %q, want javascript", ct)
	}
}

func TestHandlerFallsBackToIndexForClientRoutes(t *testing.T) {
	h := handler(appFS())
	for _, target := range []string{"/captures/1/overview", "/captures/1/packets"} {
		if rec := get(h, target); rec.Code != http.StatusOK || rec.Body.String() != "<html>app</html>" {
			t.Errorf("GET %s = %d %q, want 200 with index.html", target, rec.Code, rec.Body.String())
		}
	}
}

func TestHandlerDoesNotServeOutsideDist(t *testing.T) {
	h := handler(appFS())
	for _, target := range []string{"/../go.mod", "/assets/missing.js"} {
		if rec := get(h, target); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d %q, want 404", target, rec.Code, rec.Body.String())
		}
	}
}

func TestHandlerTreatsDirectoriesAsClientRoutes(t *testing.T) {
	h := handler(appFS())
	if rec := get(h, "/assets/"); rec.Code != http.StatusOK || rec.Body.String() != "<html>app</html>" {
		t.Fatalf("GET /assets/ = %d %q, want 200 with index.html", rec.Code, rec.Body.String())
	}
}

func TestHandlerRejectsOtherMethods(t *testing.T) {
	rec := httptest.NewRecorder()
	handler(appFS()).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST / = %d Allow=%q, want 405 Allow=GET, HEAD", rec.Code, rec.Header().Get("Allow"))
	}
}

func TestHandlerReportsUnbuiltFrontend(t *testing.T) {
	rec := get(handler(fstest.MapFS{}), "/")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "make web") {
		t.Fatalf("GET / without index.html = %d %q, want 503 mentioning make web", rec.Code, rec.Body.String())
	}
}
```

- [ ] **Step 3: 运行测试，确认失败**

Run: `go test ./internal/webui/ -run .`

Expected: FAIL，编译错误 `undefined: handler`。

- [ ] **Step 4: 实现处理器**

`internal/webui/embed.go`：

```go
package webui

import "embed"

//go:embed all:dist
var embedded embed.FS
```

`internal/webui/handler.go`：

```go
package webui

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

const notBuiltMessage = "frontend is not built; run `make web` first\n"

// Handler serves the single-page app embedded at build time.
func Handler() http.Handler {
	sub, err := fs.Sub(embedded, "dist")
	if err != nil {
		panic(err)
	}
	return handler(sub)
}

func handler(fsys fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "" {
			name = "index.html"
		}
		if !isFile(fsys, name) && path.Ext(name) != "" && name != "index.html" {
			http.NotFound(w, r)
			return
		}
		if !isFile(fsys, name) {
			if !isFile(fsys, "index.html") {
				http.Error(w, notBuiltMessage, http.StatusServiceUnavailable)
				return
			}
			name = "index.html"
		}
		http.ServeFileFS(w, r, fsys, name)
	})
}

func isFile(fsys fs.FS, name string) bool {
	info, err := fs.Stat(fsys, name)
	return err == nil && !info.IsDir()
}
```

- [ ] **Step 5: 运行测试，确认通过**

Run: `go test ./internal/webui/ -run .`

Expected: PASS（6 个测试）。

- [ ] **Step 6: 添加 `.gitignore` 和 `Makefile`**

`.gitignore`：

```
/bin/
/data/
/internal/webui/dist/*
!/internal/webui/dist/.gitkeep
```

`Makefile`（`web` 和 `dev` 里启动 Vite 的部分由前端计划补充，现在 `dev` 等同 `run`）：

```make
.PHONY: build test vet run dev clean

build:
	go build -o bin/acapa .

test:
	go test ./...

vet:
	go vet ./...

run:
	go run . serve

dev: run

clean:
	rm -rf bin
```

- [ ] **Step 7: 提交**

```bash
git add .gitignore Makefile internal/webui
git commit -m "feat: add embedded SPA handler and project baseline files"
```

---

### Task 2: 配置加载

**Files:**
- Create: `internal/config/config.go`
- Create: `internal/config/size.go`
- Create: `internal/config/config_test.go`
- Create: `internal/config/size_test.go`
- Test: 同上两个 `_test.go`

**Interfaces:**
- Consumes: 无。
- Produces:
  - `config.New() *viper.Viper`
  - `config.Load(v *viper.Viper, configFile string) (*config.Config, error)`
  - `config.ParseSize(s string) (int64, error)`
  - `config.Config` 的字段：`Server.Addr string`、`Data.Dir string`、`Upload.MaxSize int64`；方法 `DBPath() string`

任务 9 在调用 `Load` 之前用 `v.BindPFlag(key, flag)` 把 flag 逐个绑定到配置键。不能用 `BindPFlags` 整体绑定：它拿 flag 名当键，`data-dir` 这样的连字符名字对不上 `data.dir`。Viper 的查找顺序是：`Set` > 已修改的 flag > 环境变量 > 配置文件 > 默认值；未修改的 flag 不参与。

- [ ] **Step 1: 写失败的测试**

`internal/config/size_test.go`：

```go
package config

import "testing"

func TestParseSize(t *testing.T) {
	cases := []struct {
		in   string
		want int64
	}{
		{"1024", 1024},
		{"2GiB", 2 << 30},
		{"500MiB", 500 << 20},
		{" 1 KiB ", 1 << 10},
		{"3g", 3 << 30},
		{"1T", 1 << 40},
		{"0", 0},
	}
	for _, c := range cases {
		got, err := ParseSize(c.in)
		if err != nil || got != c.want {
			t.Errorf("ParseSize(%q) = %d, %v; want %d, nil", c.in, got, err, c.want)
		}
	}
}

func TestParseSizeRejectsInvalidInput(t *testing.T) {
	for _, in := range []string{"", "MiB", "-5", "1.5GiB", "99999999999TiB", "2 XB"} {
		if _, err := ParseSize(in); err == nil {
			t.Errorf("ParseSize(%q) succeeded, want error", in)
		}
	}
}
```

`internal/config/config_test.go`：

```go
package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

func TestLoadReturnsDefaults(t *testing.T) {
	cfg, err := Load(New(), "")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Addr != "127.0.0.1:8080" {
		t.Errorf("Server.Addr = %q", cfg.Server.Addr)
	}
	if cfg.Data.Dir != "data" {
		t.Errorf("Data.Dir = %q", cfg.Data.Dir)
	}
	if cfg.Upload.MaxSize != 2<<30 {
		t.Errorf("Upload.MaxSize = %d, want %d", cfg.Upload.MaxSize, 2<<30)
	}
	if want := filepath.Join("data", "acapa.db"); cfg.DBPath() != want {
		t.Errorf("DBPath() = %q, want %q", cfg.DBPath(), want)
	}
}

func TestLoadReadsConfigFileAndEnvOverridesIt(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "acapa.yaml")
	if err := os.WriteFile(file, []byte("server:\n  addr: 1.2.3.4:80\ndata:\n  dir: /srv/acapa\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ACAPA_SERVER_ADDR", "0.0.0.0:9000")

	cfg, err := Load(New(), file)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Addr != "0.0.0.0:9000" {
		t.Errorf("Server.Addr = %q, want env value 0.0.0.0:9000", cfg.Server.Addr)
	}
	if cfg.Data.Dir != "/srv/acapa" {
		t.Errorf("Data.Dir = %q, want file value /srv/acapa", cfg.Data.Dir)
	}
}

func TestLoadChangedFlagOverridesEnv(t *testing.T) {
	t.Setenv("ACAPA_SERVER_ADDR", "0.0.0.0:9000")
	v := New()
	flags := pflag.NewFlagSet("serve", pflag.ContinueOnError)
	flags.String("addr", "", "")
	flags.String("data-dir", "", "")
	if err := flags.Set("addr", "127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	// Flags are bound one by one so a hyphenated flag name maps onto its nested config key.
	for key, name := range map[string]string{"server.addr": "addr", "data.dir": "data-dir"} {
		if err := v.BindPFlag(key, flags.Lookup(name)); err != nil {
			t.Fatal(err)
		}
	}

	cfg, err := Load(v, "")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Addr != "127.0.0.1:1" {
		t.Errorf("Server.Addr = %q, want flag value 127.0.0.1:1", cfg.Server.Addr)
	}
	if cfg.Data.Dir != "data" {
		t.Errorf("Data.Dir = %q, want default data; an unchanged flag must not override it", cfg.Data.Dir)
	}
}

func TestLoadParsesSizeFromEnv(t *testing.T) {
	t.Setenv("ACAPA_UPLOAD_MAX_SIZE", "500MiB")
	cfg, err := Load(New(), "")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Upload.MaxSize != 500<<20 {
		t.Errorf("Upload.MaxSize = %d, want %d", cfg.Upload.MaxSize, 500<<20)
	}
}

func TestLoadRejectsInvalidSize(t *testing.T) {
	t.Setenv("ACAPA_UPLOAD_MAX_SIZE", "a lot")
	if _, err := Load(New(), ""); err == nil || !strings.Contains(err.Error(), "upload.max_size") {
		t.Fatalf("Load error = %v, want one mentioning upload.max_size", err)
	}
}

func TestLoadRejectsMissingExplicitFile(t *testing.T) {
	if _, err := Load(New(), filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("Load with a missing explicit file succeeded, want error")
	}
}

func TestLoadRejectsMalformedFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "acapa.yaml")
	if err := os.WriteFile(file, []byte("server: [unclosed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(New(), file); err == nil {
		t.Fatal("Load with a malformed file succeeded, want error")
	}
}

func TestLoadFindsDefaultConfigFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "acapa.yaml"), []byte("data:\n  dir: from-local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	cfg, err := Load(New(), "")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Data.Dir != "from-local" {
		t.Errorf("Data.Dir = %q, want from-local", cfg.Data.Dir)
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/config/ -run .`

Expected: FAIL，编译错误 `undefined: Load`、`undefined: ParseSize`。

- [ ] **Step 3: 实现大小解析**

`internal/config/size.go`：

```go
package config

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

var sizeRe = regexp.MustCompile(`^(\d+)\s*(B|[KMGT]I?B?)?$`)

// ParseSize converts "1024", "500MiB" or "2G" to bytes using binary multiples.
func ParseSize(s string) (int64, error) {
	m := sizeRe.FindStringSubmatch(strings.ToUpper(strings.TrimSpace(s)))
	if m == nil {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid size %q: %w", s, err)
	}
	var mult int64 = 1
	switch {
	case strings.HasPrefix(m[2], "K"):
		mult = 1 << 10
	case strings.HasPrefix(m[2], "M"):
		mult = 1 << 20
	case strings.HasPrefix(m[2], "G"):
		mult = 1 << 30
	case strings.HasPrefix(m[2], "T"):
		mult = 1 << 40
	}
	if n > math.MaxInt64/mult {
		return 0, fmt.Errorf("size %q overflows int64", s)
	}
	return n * mult, nil
}
```

- [ ] **Step 4: 实现配置加载**

`internal/config/config.go`：

```go
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/viper"
)

const (
	envPrefix          = "acapa"
	localConfigName    = "acapa.yaml"
	homeConfigName     = ".acapa.yaml"
	defaultAddr        = "127.0.0.1:8080"
	defaultDataDir     = "data"
	defaultMaxSizeText = "2GiB"
	keyMaxSize         = "upload.max_size"
)

type Config struct {
	Server struct {
		Addr string `mapstructure:"addr"`
	} `mapstructure:"server"`
	Data struct {
		Dir string `mapstructure:"dir"`
	} `mapstructure:"data"`
	Upload struct {
		MaxSize int64 `mapstructure:"max_size"`
	} `mapstructure:"upload"`
}

// DBPath is the SQLite file inside the data directory.
func (c *Config) DBPath() string {
	return filepath.Join(c.Data.Dir, "acapa.db")
}

// New returns a viper instance with environment binding and defaults applied.
// Precedence when reading values: Set, changed flags, environment, config file, defaults.
func New() *viper.Viper {
	v := viper.New()
	v.SetEnvPrefix(envPrefix)
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()
	v.SetDefault("server.addr", defaultAddr)
	v.SetDefault("data.dir", defaultDataDir)
	v.SetDefault(keyMaxSize, defaultMaxSizeText)
	return v
}

// Load reads the config file when one is given or found in a default location, then builds the Config.
func Load(v *viper.Viper, configFile string) (*Config, error) {
	path, found, err := FindConfigFile(configFile)
	if err != nil {
		return nil, err
	}
	if found {
		v.SetConfigFile(path)
		if err := v.ReadInConfig(); err != nil {
			return nil, fmt.Errorf("read config file %s: %w", path, err)
		}
	}
	if text, ok := v.Get(keyMaxSize).(string); ok {
		n, err := ParseSize(text)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", keyMaxSize, err)
		}
		v.Set(keyMaxSize, n)
	}
	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	return &cfg, nil
}

// FindConfigFile returns the config file to load: configFile when set, otherwise
// ./acapa.yaml, otherwise $HOME/.acapa.yaml. found is false when none exists.
func FindConfigFile(configFile string) (path string, found bool, err error) {
	if configFile != "" {
		return configFile, true, nil
	}
	if _, err := os.Stat(localConfigName); err == nil {
		return localConfigName, true, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", false, nil
	}
	path = filepath.Join(home, homeConfigName)
	if _, err := os.Stat(path); err == nil {
		return path, true, nil
	}
	return "", false, nil
}
```

- [ ] **Step 5: 运行测试，确认通过**

Run: `go test ./internal/config/ -run . -v`

Expected: PASS（10 个测试）。

- [ ] **Step 6: 提交**

```bash
git add internal/config
git commit -m "feat: add configuration loading"
```

### Task 3: 领域模型与 JSON 约定

**Files:**
- Create: `internal/model/json.go`
- Create: `internal/model/capture.go`
- Create: `internal/model/packet.go`
- Create: `internal/model/stats.go`
- Create: `internal/model/query.go`
- Test: `internal/model/model_test.go`

**Interfaces:**
- Consumes: 无。
- Produces:
  - `model.NanoTime`（`NewNanoTime(t time.Time) NanoTime`）、`model.Int64`
  - `model.CaptureStatus` 及常量 `StatusQueued`、`StatusProcessing`、`StatusCompleted`、`StatusFailed`；方法 `Valid() bool`、`Active() bool`
  - `model.ProtocolStat`、`model.Capture`；函数 `model.Progress(c *Capture) float64`、`model.DurationS(c *Capture) float64`
  - `model.Packet`（时间戳字段 `Timestamp NanoTime`、`TSNs Int64`，端口 `SrcPort`、`DstPort *uint16`，层级 `Layers []string`）
  - `model.Node`、`model.PacketWithDetail`（内嵌 `Packet`，加 `Tree json.RawMessage`、`RawHex`、`RawBase64 string`）
  - `model.SortBy`（`SortByPackets`、`SortByBytes`；方法 `Valid()`、`Effective()`）
  - `model.EndpointStat`、`model.EndpointStats{Total int64; Items []EndpointStat}`、`model.ConversationStat`、`model.Timeline`、`model.TimelineBucket`
  - `model.CaptureFilter`、`model.PacketFilter`、`model.Page[T]{Total int64; Page, PageSize int; Items []T}`

- [ ] **Step 1: 写失败的测试**

`internal/model/model_test.go`：

```go
package model

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func ptr[T any](v T) *T { return &v }

func TestCaptureJSON(t *testing.T) {
	first := NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	last := NewNanoTime(time.Date(2026, 7, 29, 11, 59, 22, 898000000, time.UTC))
	c := &Capture{
		ID: 1, Name: "demo.pcap", Filename: "demo.pcap", Status: StatusCompleted,
		Size: 39664, SHA256: "abc", Format: "pcap", LinkType: 1, LinkTypeName: "Ethernet",
		PacketCount: 303, TotalBytes: 38800, BytesRead: 19832,
		FirstTS: &first, LastTS: &last,
		Protocols: []ProtocolStat{{Name: "TCP", Packets: 180, Bytes: 22000}},
		CreatedAt: time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC),
	}
	c.Progress = Progress(c)
	c.DurationS = DurationS(c)

	got, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"id":1,"name":"demo.pcap","filename":"demo.pcap","status":"completed","error":"","size":39664,"sha256":"abc","format":"pcap","link_type":1,"link_type_name":"Ethernet","packet_count":303,"total_bytes":38800,"progress":0.5,"duration_s":40.898,"first_ts":"2026-07-29T11:58:42.000000000Z","last_ts":"2026-07-29T11:59:22.898000000Z","protocols":[{"name":"TCP","packets":180,"bytes":22000}],"created_at":"2026-12-14T08:00:00Z","started_at":null,"finished_at":null}`
	if string(got) != want {
		t.Errorf("Capture JSON\n got %s\nwant %s", got, want)
	}
}

func TestCaptureJSONWithoutPackets(t *testing.T) {
	c := &Capture{ID: 2, Name: "empty.pcap", Filename: "empty.pcap", Status: StatusQueued, Size: 10, Protocols: []ProtocolStat{}}
	got, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{`"progress":0`, `"duration_s":0`, `"first_ts":null`, `"last_ts":null`, `"protocols":[]`} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("Capture JSON %s is missing %s", got, fragment)
		}
	}
}

func TestPacketJSON(t *testing.T) {
	ts := time.Date(2026, 7, 29, 11, 58, 42, 123456000, time.UTC)
	p := Packet{
		ID: 42, CaptureID: 1, Seq: 1, Timestamp: NewNanoTime(ts), TSNs: Int64(ts.UnixNano()),
		CapLen: 74, WireLen: 74, Src: "192.168.1.66", Dst: "192.168.1.10",
		SrcMAC: "b8:27:eb:11:22:33", DstMAC: "ff:ff:ff:ff:ff:ff",
		SrcIP: "192.168.1.66", DstIP: "192.168.1.10", SrcPort: ptr(uint16(52100)), DstPort: ptr(uint16(80)),
		Network: "IPv4", Transport: "TCP", Protocol: "HTTP", Info: "GET / HTTP/1.1",
		Layers: []string{"eth", "ipv4", "tcp", "http"},
	}
	got, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(`{"id":42,"capture_id":1,"seq":1,"timestamp":"2026-07-29T11:58:42.123456000Z","ts_ns":"%d","cap_len":74,"wire_len":74,"src":"192.168.1.66","dst":"192.168.1.10","src_mac":"b8:27:eb:11:22:33","dst_mac":"ff:ff:ff:ff:ff:ff","src_ip":"192.168.1.66","dst_ip":"192.168.1.10","src_port":52100,"dst_port":80,"network":"IPv4","transport":"TCP","protocol":"HTTP","info":"GET / HTTP/1.1","layers":["eth","ipv4","tcp","http"]}`, ts.UnixNano())
	if string(got) != want {
		t.Errorf("Packet JSON\n got %s\nwant %s", got, want)
	}
}

func TestPacketJSONWithoutPorts(t *testing.T) {
	got, err := json.Marshal(Packet{Layers: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{`"timestamp":null`, `"ts_ns":"0"`, `"src_port":null`, `"dst_port":null`, `"layers":[]`} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("Packet JSON %s is missing %s", got, fragment)
		}
	}
}

func TestNodeJSONOmitsOptionalFields(t *testing.T) {
	got, err := json.Marshal(&Node{Name: "Frame"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"name":"Frame","offset":0,"length":0}`; string(got) != want {
		t.Errorf("bare Node JSON = %s, want %s", got, want)
	}

	got, err = json.Marshal(&Node{
		Name: "Transmission Control Protocol", Abbr: "tcp", Show: "Seq=1", Offset: 34, Length: 20,
		Children: []*Node{{Name: "Source Port", Show: "Source Port: 443", Field: "tcp.srcport", Value: "443", Offset: 34, Length: 2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"name":"Transmission Control Protocol","abbr":"tcp","show":"Seq=1","offset":34,"length":20,"children":[{"name":"Source Port","show":"Source Port: 443","field":"tcp.srcport","value":"443","offset":34,"length":2}]}`
	if string(got) != want {
		t.Errorf("Node JSON\n got %s\nwant %s", got, want)
	}
}

func TestProgress(t *testing.T) {
	cases := []struct {
		size, read int64
		want       float64
	}{
		{0, 0, 0},
		{100, 0, 0},
		{200, 50, 0.25},
		{100, 100, 1},
		{100, 150, 1},
	}
	for _, c := range cases {
		if got := Progress(&Capture{Size: c.size, BytesRead: c.read}); got != c.want {
			t.Errorf("Progress(size=%d, read=%d) = %v, want %v", c.size, c.read, got, c.want)
		}
	}
}

func TestDurationS(t *testing.T) {
	if got := DurationS(&Capture{}); got != 0 {
		t.Errorf("DurationS without packets = %v, want 0", got)
	}
	first := NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	last := NewNanoTime(time.Date(2026, 7, 29, 11, 59, 22, 897600000, time.UTC))
	if got := DurationS(&Capture{FirstTS: &first, LastTS: &last}); got != 40.898 {
		t.Errorf("DurationS = %v, want 40.898", got)
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/model/ -run .`

Expected: FAIL，编译错误 `undefined: NewNanoTime`。

- [ ] **Step 3: 实现 JSON 类型**

`internal/model/json.go`：

```go
package model

import (
	"strconv"
	"time"
)

const nanoLayout = "2006-01-02T15:04:05.000000000Z07:00"

// NanoTime is a time.Time that marshals to RFC 3339 UTC with nine fractional digits, or null when zero.
type NanoTime struct{ time.Time }

// NewNanoTime wraps t.
func NewNanoTime(t time.Time) NanoTime { return NanoTime{t} }

// MarshalJSON implements json.Marshaler.
func (t NanoTime) MarshalJSON() ([]byte, error) {
	if t.IsZero() {
		return []byte("null"), nil
	}
	return []byte(`"` + t.UTC().Format(nanoLayout) + `"`), nil
}

// Int64 is an int64 marshaled as a JSON string, so JavaScript keeps full precision.
type Int64 int64

// MarshalJSON implements json.Marshaler.
func (n Int64) MarshalJSON() ([]byte, error) {
	return []byte(`"` + strconv.FormatInt(int64(n), 10) + `"`), nil
}
```

- [ ] **Step 4: 实现文件相关类型**

`internal/model/capture.go`：

```go
package model

import (
	"math"
	"time"
)

type CaptureStatus string

const (
	StatusQueued     CaptureStatus = "queued"
	StatusProcessing CaptureStatus = "processing"
	StatusCompleted  CaptureStatus = "completed"
	StatusFailed     CaptureStatus = "failed"
)

// Valid reports whether s is one of the defined statuses.
func (s CaptureStatus) Valid() bool {
	return s == StatusQueued || s == StatusProcessing || s == StatusCompleted || s == StatusFailed
}

// Active reports whether a capture is still queued or being parsed.
func (s CaptureStatus) Active() bool {
	return s == StatusQueued || s == StatusProcessing
}

type ProtocolStat struct {
	Name    string `json:"name"`
	Packets int64  `json:"packets"`
	Bytes   int64  `json:"bytes"`
}

type Capture struct {
	ID           int64          `json:"id"`
	Name         string         `json:"name"`
	Filename     string         `json:"filename"`
	Status       CaptureStatus  `json:"status"`
	Error        string         `json:"error"`
	Size         int64          `json:"size"`
	SHA256       string         `json:"sha256"`
	Format       string         `json:"format"`
	LinkType     uint32         `json:"link_type"`
	LinkTypeName string         `json:"link_type_name"`
	PacketCount  int64          `json:"packet_count"`
	TotalBytes   int64          `json:"total_bytes"`
	BytesRead    int64          `json:"-"`
	Progress     float64        `json:"progress"`
	DurationS    float64        `json:"duration_s"`
	FirstTS      *NanoTime      `json:"first_ts"`
	LastTS       *NanoTime      `json:"last_ts"`
	Protocols    []ProtocolStat `json:"protocols"`
	CreatedAt    time.Time      `json:"created_at"`
	StartedAt    *time.Time     `json:"started_at"`
	FinishedAt   *time.Time     `json:"finished_at"`
}

// Progress is the fraction of the uploaded file read so far, from 0 to 1.
func Progress(c *Capture) float64 {
	switch {
	case c.Size <= 0:
		return 0
	case c.BytesRead >= c.Size:
		return 1
	default:
		return float64(c.BytesRead) / float64(c.Size)
	}
}

// DurationS is the span between the first and last stored packet, in seconds with 3 decimals.
func DurationS(c *Capture) float64 {
	if c.FirstTS == nil || c.LastTS == nil {
		return 0
	}
	return math.Round(c.LastTS.Sub(c.FirstTS.Time).Seconds()*1000) / 1000
}
```

`internal/model/packet.go`：

```go
package model

import "encoding/json"

type Packet struct {
	ID        int64    `json:"id"`
	CaptureID int64    `json:"capture_id"`
	Seq       int64    `json:"seq"`
	Timestamp NanoTime `json:"timestamp"`
	TSNs      Int64    `json:"ts_ns"`
	CapLen    int64    `json:"cap_len"`
	WireLen   int64    `json:"wire_len"`
	Src       string   `json:"src"`
	Dst       string   `json:"dst"`
	SrcMAC    string   `json:"src_mac"`
	DstMAC    string   `json:"dst_mac"`
	SrcIP     string   `json:"src_ip"`
	DstIP     string   `json:"dst_ip"`
	SrcPort   *uint16  `json:"src_port"`
	DstPort   *uint16  `json:"dst_port"`
	Network   string   `json:"network"`
	Transport string   `json:"transport"`
	Protocol  string   `json:"protocol"`
	Info      string   `json:"info"`
	Layers    []string `json:"layers"`
}

// Node is one line of the protocol tree. Offset and Length locate its bytes within the packet; Length is 0 when it maps to no bytes.
type Node struct {
	Name     string  `json:"name"`
	Abbr     string  `json:"abbr,omitempty"`
	Show     string  `json:"show,omitempty"`
	Field    string  `json:"field,omitempty"`
	Value    string  `json:"value,omitempty"`
	Offset   int     `json:"offset"`
	Length   int     `json:"length"`
	Children []*Node `json:"children,omitempty"`
}

// PacketWithDetail is a Packet with the columns stored in packet_details.
type PacketWithDetail struct {
	Packet
	Tree      json.RawMessage `json:"tree"`
	RawHex    string          `json:"raw_hex"`
	RawBase64 string          `json:"raw_base64"`
}
```

- [ ] **Step 5: 实现统计与查询类型**

`internal/model/stats.go`：

```go
package model

type SortBy string

const (
	SortByPackets SortBy = "packets"
	SortByBytes   SortBy = "bytes"
)

// Valid reports whether s is empty or a defined sort key.
func (s SortBy) Valid() bool {
	return s == "" || s == SortByPackets || s == SortByBytes
}

// Effective returns the sort key to use; an empty value means packets.
func (s SortBy) Effective() SortBy {
	if s == "" {
		return SortByPackets
	}
	return s
}

type EndpointStat struct {
	IP        string `json:"ip"`
	Packets   int64  `json:"packets"`
	Bytes     int64  `json:"bytes"`
	PacketsTx int64  `json:"packets_tx"`
	BytesTx   int64  `json:"bytes_tx"`
	PacketsRx int64  `json:"packets_rx"`
	BytesRx   int64  `json:"bytes_rx"`
}

type EndpointStats struct {
	Total int64          `json:"total"`
	Items []EndpointStat `json:"items"`
}

type ConversationStat struct {
	A         string `json:"a"`
	B         string `json:"b"`
	Transport string `json:"transport"`
	Packets   int64  `json:"packets"`
	Bytes     int64  `json:"bytes"`
	PacketsAB int64  `json:"packets_ab"`
	BytesAB   int64  `json:"bytes_ab"`
	PacketsBA int64  `json:"packets_ba"`
	BytesBA   int64  `json:"bytes_ba"`
}

type TimelineBucket struct {
	TS      NanoTime `json:"ts"`
	Packets int64    `json:"packets"`
	Bytes   int64    `json:"bytes"`
}

type Timeline struct {
	StartTS  NanoTime         `json:"start_ts"`
	BucketNS int64            `json:"bucket_ns"`
	Items    []TimelineBucket `json:"items"`
}
```

`internal/model/query.go`：

```go
package model

type CaptureFilter struct {
	Q        string
	Status   CaptureStatus
	Page     int
	PageSize int
}

// PacketFilter lists packets. Empty strings and nil pointers mean "any".
type PacketFilter struct {
	Protocol string
	IP       string
	SrcIP    string
	DstIP    string
	Port     *uint16
	SrcPort  *uint16
	DstPort  *uint16
	Q        string
	FromTSNs *int64
	ToTSNs   *int64
	Page     int
	PageSize int
}

type Page[T any] struct {
	Total    int64 `json:"total"`
	Page     int   `json:"page"`
	PageSize int   `json:"page_size"`
	Items    []T   `json:"items"`
}
```

- [ ] **Step 6: 运行测试，确认通过**

Run: `go test ./internal/model/ -run . -v`

Expected: PASS（7 个测试）。

- [ ] **Step 7: 提交**

```bash
git add internal/model
git commit -m "feat: add domain model types"
```

---

### Task 4: 打开数据库与迁移

**Files:**
- Create: `internal/store/store.go`
- Create: `internal/store/migrations.go`
- Create: `internal/store/migrations/001_init.sql`
- Create: `internal/store/store_test.go`
- Modify: `go.mod`、`go.sum`（`go get` 产生）

**Interfaces:**
- Consumes: 无。
- Produces:
  - `store.ErrNotFound`（哨兵错误，`errors.Is` 判断）
  - `type Store struct`；`store.Open(ctx context.Context, path string) (*Store, error)`；`(*Store).Close() error`；`(*Store).Ping(ctx context.Context) error`

背景：`modernc.org/sqlite` 是纯 Go 驱动，通过 DSN 上的 `_pragma` 参数对连接池里的每个连接生效。驱动的 `Exec` 支持一次执行多条语句，所以整个迁移文件可以用一次 `ExecContext` 跑完。

- [ ] **Step 1: 添加依赖**

Run:

```bash
go get modernc.org/sqlite@v1.64.0 && go mod tidy
```

Expected: go.mod 的 require 里出现 `modernc.org/sqlite v1.64.0`，命令无报错。

- [ ] **Step 2: 写失败的测试**

`internal/store/store_test.go`：

```go
package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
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
	if got, want := strings.Join(tables, ","), "captures,packet_details,packets,schema_migrations"; got != want {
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
	for table, want := range map[string]int{"captures": 1, "schema_migrations": 1} {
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
```

- [ ] **Step 3: 运行测试，确认失败**

Run: `go test ./internal/store/ -run .`

Expected: FAIL，编译错误 `undefined: Open`。

- [ ] **Step 4: 写迁移文件**

`internal/store/migrations/001_init.sql`（表结构来自 spec 第 5 节）：

```sql
CREATE TABLE captures (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  name            TEXT    NOT NULL,
  filename        TEXT    NOT NULL,
  status          TEXT    NOT NULL CHECK (status IN ('queued', 'processing', 'completed', 'failed')),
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

CREATE UNIQUE INDEX packets_capture_seq      ON packets(capture_id, seq);
CREATE INDEX        packets_capture_src_ip   ON packets(capture_id, src_ip);
CREATE INDEX        packets_capture_dst_ip   ON packets(capture_id, dst_ip);
CREATE INDEX        packets_capture_src_port ON packets(capture_id, src_port);
CREATE INDEX        packets_capture_dst_port ON packets(capture_id, dst_port);
CREATE INDEX        packets_capture_ts       ON packets(capture_id, ts_ns);
CREATE INDEX        packets_capture_protocol ON packets(capture_id, protocol);

CREATE TABLE packet_details (
  packet_id INTEGER PRIMARY KEY REFERENCES packets(id) ON DELETE CASCADE,
  tree      TEXT NOT NULL,
  raw       BLOB NOT NULL
);
```

- [ ] **Step 5: 实现 Open 与迁移**

`internal/store/store.go`：

```go
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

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

`internal/store/migrations.go`：

```go
package store

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"time"
)

//go:embed migrations/*.sql
var migrations embed.FS

// migrate applies every pending migration file, each in its own transaction, tracked by numeric version.
func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	entries, err := fs.ReadDir(migrations, "migrations")
	if err != nil {
		return fmt.Errorf("read migrations: %w", err)
	}
	for _, entry := range entries {
		// File names look like 001_init.sql: the number before the first underscore is the version.
		number, _, _ := strings.Cut(strings.TrimSuffix(entry.Name(), ".sql"), "_")
		version, err := strconv.Atoi(number)
		if err != nil {
			return fmt.Errorf("bad migration file name %q: %w", entry.Name(), err)
		}
		applied, err := s.migrationApplied(ctx, version)
		if err != nil {
			return err
		}
		if !applied {
			if err := s.applyMigration(ctx, version, entry.Name()); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) migrationApplied(ctx context.Context, version int) (bool, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, version).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("check migration %d: %w", version, err)
	}
	return count > 0, nil
}

func (s *Store) applyMigration(ctx context.Context, version int, name string) error {
	sqlBytes, err := migrations.ReadFile("migrations/" + name)
	if err != nil {
		return fmt.Errorf("read migration %s: %w", name, err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin migration %d: %w", version, err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, string(sqlBytes)); err != nil {
		return fmt.Errorf("apply migration %s: %w", name, err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, version, time.Now().UTC().Format(time.RFC3339)); err != nil {
		return fmt.Errorf("record migration %d: %w", version, err)
	}
	return tx.Commit()
}
```

- [ ] **Step 6: 运行测试，确认通过**

Run: `go test ./internal/store/ -run . -v`

Expected: PASS（3 个测试）。第一次运行要编译 `modernc.org/sqlite`，可能需要好几分钟，属正常现象；之后再跑有构建缓存，几秒内完成。

- [ ] **Step 7: 提交**

```bash
git add go.mod go.sum internal/store
git commit -m "feat: open SQLite database with migrations"
```

### Task 5: 文件仓储

**Files:**
- Create: `internal/store/captures.go`
- Create: `internal/store/scan.go`
- Create: `internal/store/captures_test.go`

**Interfaces:**
- Consumes: `Store`、`ErrNotFound`（任务 4）；`model.Capture`、`model.CaptureStatus`、`model.CaptureFilter`、`model.Page`、`model.Progress`、`model.DurationS`（任务 3）。
- Produces:
  - `store.ErrBusy`（哨兵错误：文件在排队或解析中）
  - `store.NewCapture{Name, Filename string; Size int64; SHA256, Format string}`
  - `(*Store).CreateCapture(ctx, in NewCapture) (*model.Capture, error)`：插入一条 `queued` 记录并返回
  - `(*Store).GetCapture(ctx, id int64) (*model.Capture, error)`
  - `(*Store).ListCaptures(ctx, f model.CaptureFilter) (model.Page[model.Capture], error)`：`id` 降序
  - `(*Store).DeleteCapture(ctx, id int64) error`：每批删 10000 个包；活动中的文件返回 `ErrBusy`
  - `(*Store).FinishCapture(ctx, id int64, status model.CaptureStatus, errMsg string) error`：把文件置为 `completed` 或 `failed`，写入原因和结束时间
  - 包内共享：`escapeLike`、`nanoPtr`、`timePtr`（`scan.go`）；`rowScanner`、`scanCapture`（`captures.go`）。任务 6、7 复用

- [ ] **Step 1: 写失败的测试**

`internal/store/captures_test.go`：

```go
package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func createCapture(t *testing.T, s *Store, name string) *model.Capture {
	t.Helper()
	c, err := s.CreateCapture(context.Background(), NewCapture{Name: name, Filename: name + ".pcap", Size: 100, SHA256: "sha-" + name, Format: "pcap"})
	if err != nil {
		t.Fatalf("CreateCapture(%q): %v", name, err)
	}
	return c
}

func TestFinishCapture(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	failed := createCapture(t, s, "broken")

	if err := s.FinishCapture(ctx, failed.ID, model.StatusFailed, "truncated file"); err != nil {
		t.Fatalf("FinishCapture: %v", err)
	}
	got, err := s.GetCapture(ctx, failed.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusFailed || got.Error != "truncated file" || got.FinishedAt == nil {
		t.Errorf("capture after FinishCapture = status %q error %q finished %v", got.Status, got.Error, got.FinishedAt)
	}
	if err := s.FinishCapture(ctx, failed.ID, model.StatusQueued, ""); err == nil {
		t.Error("FinishCapture with a non-terminal status succeeded, want error")
	}
	if err := s.FinishCapture(ctx, 999, model.StatusCompleted, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("FinishCapture on a missing capture error = %v, want ErrNotFound", err)
	}
}

func TestCreateCaptureReturnsQueuedRow(t *testing.T) {
	s := newTestStore(t)
	c := createCapture(t, s, "demo")

	if c.ID == 0 || c.Name != "demo" || c.Filename != "demo.pcap" || c.Size != 100 || c.SHA256 != "sha-demo" || c.Format != "pcap" {
		t.Errorf("stored fields are wrong: %+v", c)
	}
	if c.Status != model.StatusQueued || c.Error != "" || c.PacketCount != 0 || c.Progress != 0 || c.DurationS != 0 {
		t.Errorf("a new capture should be empty and queued: %+v", c)
	}
	if c.Protocols == nil {
		t.Error("Protocols is nil, want an empty slice so JSON renders []")
	}
	if c.CreatedAt.IsZero() {
		t.Error("CreatedAt is zero")
	}
}

func TestGetCaptureNotFound(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.GetCapture(context.Background(), 999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetCapture(999) error = %v, want ErrNotFound", err)
	}
}

func TestListCapturesIsNewestFirstAndPaged(t *testing.T) {
	s := newTestStore(t)
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		createCapture(t, s, name)
	}

	page, err := s.ListCaptures(context.Background(), model.CaptureFilter{Page: 1, PageSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 5 || len(page.Items) != 2 || page.Items[0].Name != "e" || page.Items[1].Name != "d" {
		t.Errorf("page 1 = %+v, want total 5 and items [e d]", page)
	}

	page, err = s.ListCaptures(context.Background(), model.CaptureFilter{Page: 3, PageSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 5 || len(page.Items) != 1 || page.Items[0].Name != "a" {
		t.Errorf("page 3 = %+v, want total 5 and the last remaining item a", page)
	}

	page, err = s.ListCaptures(context.Background(), model.CaptureFilter{Page: 4, PageSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 5 || page.Items == nil || len(page.Items) != 0 {
		t.Errorf("page 4 = %+v, want total 5 and an empty, non-nil Items", page)
	}
}

func TestListCapturesFiltersByQAndStatus(t *testing.T) {
	s := newTestStore(t)
	failed := createCapture(t, s, "http-one")
	createCapture(t, s, "http-two")
	createCapture(t, s, "dns-one")
	if err := s.FinishCapture(context.Background(), failed.ID, model.StatusFailed, "boom"); err != nil {
		t.Fatal(err)
	}

	page, err := s.ListCaptures(context.Background(), model.CaptureFilter{Q: "http", Page: 1, PageSize: 10})
	if err != nil || page.Total != 2 {
		t.Fatalf("Q=http = %+v, %v; want total 2", page, err)
	}
	page, err = s.ListCaptures(context.Background(), model.CaptureFilter{Status: model.StatusFailed, Page: 1, PageSize: 10})
	if err != nil || page.Total != 1 || page.Items[0].Name != "http-one" {
		t.Fatalf("Status=failed = %+v, %v; want only http-one", page, err)
	}
	page, err = s.ListCaptures(context.Background(), model.CaptureFilter{Q: "http", Status: model.StatusCompleted, Page: 1, PageSize: 10})
	if err != nil || page.Total != 0 {
		t.Fatalf("Q=http Status=completed = %+v, %v; want total 0", page, err)
	}
}

func TestListCapturesTreatsLikeWildcardsLiterally(t *testing.T) {
	s := newTestStore(t)
	createCapture(t, s, "100% done")
	createCapture(t, s, "100 x done")

	for q, want := range map[string]int64{"100%": 1, "10_": 0, "100": 2} {
		page, err := s.ListCaptures(context.Background(), model.CaptureFilter{Q: q, Page: 1, PageSize: 10})
		if err != nil || page.Total != want {
			t.Errorf("Q=%q total = %d, %v; want %d", q, page.Total, err, want)
		}
	}
}

func TestDeleteCaptureRemovesRowAndCascades(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "demo")
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO packets (capture_id, seq, ts_ns, cap_len, wire_len, src, dst, network, transport, protocol, info, layers)
		VALUES (?, 1, 0, 10, 10, 'a', 'b', 'IPv4', 'TCP', 'TCP', '', '[]')`, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO packet_details (packet_id, tree, raw) VALUES (1, '{}', X'00')`); err != nil {
		t.Fatal(err)
	}

	if err := s.DeleteCapture(ctx, c.ID); err != nil {
		t.Fatalf("DeleteCapture: %v", err)
	}
	for _, table := range []string{"packets", "packet_details", "captures"} {
		var count int
		if err := s.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Errorf("%s still has %d rows after delete", table, count)
		}
	}
	if err := s.DeleteCapture(ctx, c.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting twice error = %v, want ErrNotFound", err)
	}
}

func TestDeleteCaptureRefusesActiveCaptures(t *testing.T) {
	s := newTestStore(t)
	queued := createCapture(t, s, "queued")
	if err := s.DeleteCapture(context.Background(), queued.ID); !errors.Is(err, ErrBusy) {
		t.Fatalf("deleting a queued capture error = %v, want ErrBusy", err)
	}

	processing := createCapture(t, s, "processing")
	if _, err := s.db.Exec(`UPDATE captures SET status = 'processing' WHERE id = ?`, processing.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCapture(context.Background(), processing.ID); !errors.Is(err, ErrBusy) {
		t.Fatalf("deleting a processing capture error = %v, want ErrBusy", err)
	}
}

func TestCreateCaptureWaitsForAnotherWriter(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	locker, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Close()
	if _, err := locker.ExecContext(ctx, `BEGIN EXCLUSIVE`); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := s.CreateCapture(context.Background(), NewCapture{Name: "x", Filename: "x", Format: "pcap"})
		done <- err
	}()

	select {
	case err := <-done:
		t.Fatalf("CreateCapture returned while another connection held the write lock (err=%v); it must wait", err)
	case <-time.After(300 * time.Millisecond):
	}
	if _, err := locker.ExecContext(ctx, `COMMIT`); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("CreateCapture after the lock was released: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("CreateCapture did not finish after the lock was released")
	}
	if elapsed := time.Since(start); elapsed < 300*time.Millisecond {
		t.Errorf("CreateCapture returned after %v; it should have waited for the lock", elapsed)
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/store/ -run 'Capture'`

Expected: FAIL，编译错误 `undefined: NewCapture`。

- [ ] **Step 3: 实现扫描辅助**

`internal/store/scan.go`（时间与小工具的转换，供扫描函数使用）：

```go
package store

import (
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

// escapeLike makes s match itself inside a LIKE pattern that uses ESCAPE '\'.
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func nanoPtr(ns int64) *model.NanoTime {
	t := model.NewNanoTime(time.Unix(0, ns).UTC())
	return &t
}

func timePtr(text string) (*time.Time, error) {
	t, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return nil, err
	}
	return &t, nil
}
```

- [ ] **Step 4: 实现文件仓储**

`internal/store/captures.go`：

```go
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

const deleteChunkSize = 10000

// ErrBusy is returned when an operation is not allowed on a queued or processing capture.
var ErrBusy = errors.New("capture is queued or processing")

type NewCapture struct {
	Name     string
	Filename string
	Size     int64
	SHA256   string
	Format   string
}

const captureColumns = `id, name, filename, status, error, size, sha256, format, link_type, link_type_name,
	packet_count, total_bytes, bytes_read, first_ts_ns, last_ts_ns, protocol_stats, created_at, started_at, finished_at`

// CreateCapture stores a new queued capture and returns it.
func (s *Store) CreateCapture(ctx context.Context, in NewCapture) (*model.Capture, error) {
	createdAt := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `INSERT INTO captures (name, filename, status, size, sha256, format, protocol_stats, created_at)
		VALUES (?, ?, ?, ?, ?, ?, '[]', ?)`, in.Name, in.Filename, model.StatusQueued, in.Size, in.SHA256, in.Format, createdAt)
	if err != nil {
		return nil, fmt.Errorf("insert capture: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("insert capture: %w", err)
	}
	return s.GetCapture(ctx, id)
}

// GetCapture returns one capture, or an error wrapping ErrNotFound.
func (s *Store) GetCapture(ctx context.Context, id int64) (*model.Capture, error) {
	c, err := scanCapture(s.db.QueryRowContext(ctx, `SELECT `+captureColumns+` FROM captures WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("capture %d: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("query capture %d: %w", id, err)
	}
	return c, nil
}

// ListCaptures returns one page of captures, newest first.
func (s *Store) ListCaptures(ctx context.Context, f model.CaptureFilter) (model.Page[model.Capture], error) {
	where, args := captureWhere(f)
	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM captures`+where, args...).Scan(&total); err != nil {
		return model.Page[model.Capture]{}, fmt.Errorf("count captures: %w", err)
	}
	page := model.Page[model.Capture]{Total: total, Page: f.Page, PageSize: f.PageSize, Items: make([]model.Capture, 0, f.PageSize)}
	rows, err := s.db.QueryContext(ctx, `SELECT `+captureColumns+` FROM captures`+where+` ORDER BY id DESC LIMIT ? OFFSET ?`,
		append(args, f.PageSize, (f.Page-1)*f.PageSize)...)
	if err != nil {
		return page, fmt.Errorf("query captures: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		c, err := scanCapture(rows)
		if err != nil {
			return page, err
		}
		page.Items = append(page.Items, *c)
	}
	if err := rows.Err(); err != nil {
		return page, fmt.Errorf("query captures: %w", err)
	}
	return page, nil
}

// DeleteCapture removes a capture and all of its packets. Queued and processing captures return an error wrapping ErrBusy.
func (s *Store) DeleteCapture(ctx context.Context, id int64) error {
	var status model.CaptureStatus
	err := s.db.QueryRowContext(ctx, `SELECT status FROM captures WHERE id = ?`, id).Scan(&status)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("capture %d: %w", id, ErrNotFound)
	case err != nil:
		return fmt.Errorf("query capture %d status: %w", id, err)
	case status.Active():
		return fmt.Errorf("capture %d: %w", id, ErrBusy)
	}
	for {
		deleted, err := s.deletePacketChunk(ctx, id)
		if err != nil {
			return err
		}
		if deleted == 0 {
			break
		}
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM captures WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete capture %d: %w", id, err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return fmt.Errorf("capture %d: %w", id, ErrNotFound)
	}
	return nil
}

// FinishCapture moves a capture to completed or failed, recording the reason and the finish time.
func (s *Store) FinishCapture(ctx context.Context, id int64, status model.CaptureStatus, errMsg string) error {
	if status != model.StatusCompleted && status != model.StatusFailed {
		return fmt.Errorf("capture %d: invalid finish status %q", id, status)
	}
	finishedAt := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `UPDATE captures SET status = ?, error = ?, finished_at = ? WHERE id = ?`, status, errMsg, finishedAt, id)
	if err != nil {
		return fmt.Errorf("finish capture %d: %w", id, err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return fmt.Errorf("capture %d: %w", id, ErrNotFound)
	}
	return nil
}

func (s *Store) deletePacketChunk(ctx context.Context, id int64) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin delete chunk for capture %d: %w", id, err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM packets WHERE id IN (SELECT id FROM packets WHERE capture_id = ? LIMIT ?)`, id, deleteChunkSize)
	if err != nil {
		return 0, fmt.Errorf("delete packet chunk for capture %d: %w", id, err)
	}
	deleted, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("delete packet chunk for capture %d: %w", id, err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit delete chunk for capture %d: %w", id, err)
	}
	return deleted, nil
}

// rowScanner is satisfied by *sql.Row and *sql.Rows.
type rowScanner interface {
	Scan(dest ...any) error
}

func captureWhere(f model.CaptureFilter) (string, []any) {
	var conds []string
	var args []any
	if f.Q != "" {
		conds = append(conds, `name LIKE ? ESCAPE '\'`)
		args = append(args, "%"+escapeLike(f.Q)+"%")
	}
	if f.Status != "" {
		conds = append(conds, `status = ?`)
		args = append(args, string(f.Status))
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func scanCapture(row rowScanner) (*model.Capture, error) {
	var (
		c          model.Capture
		firstNS    sql.NullInt64
		lastNS     sql.NullInt64
		protocols  string
		createdAt  string
		startedAt  sql.NullString
		finishedAt sql.NullString
	)
	if err := row.Scan(&c.ID, &c.Name, &c.Filename, &c.Status, &c.Error, &c.Size, &c.SHA256, &c.Format, &c.LinkType, &c.LinkTypeName,
		&c.PacketCount, &c.TotalBytes, &c.BytesRead, &firstNS, &lastNS, &protocols, &createdAt, &startedAt, &finishedAt); err != nil {
		return nil, fmt.Errorf("scan capture: %w", err)
	}
	if err := json.Unmarshal([]byte(protocols), &c.Protocols); err != nil {
		return nil, fmt.Errorf("decode protocol_stats of capture %d: %w", c.ID, err)
	}
	createdAtTime, err := time.Parse(time.RFC3339, createdAt)
	if err != nil {
		return nil, fmt.Errorf("decode created_at of capture %d: %w", c.ID, err)
	}
	c.CreatedAt = createdAtTime
	if firstNS.Valid {
		c.FirstTS = nanoPtr(firstNS.Int64)
	}
	if lastNS.Valid {
		c.LastTS = nanoPtr(lastNS.Int64)
	}
	if startedAt.Valid {
		if c.StartedAt, err = timePtr(startedAt.String); err != nil {
			return nil, fmt.Errorf("decode started_at of capture %d: %w", c.ID, err)
		}
	}
	if finishedAt.Valid {
		if c.FinishedAt, err = timePtr(finishedAt.String); err != nil {
			return nil, fmt.Errorf("decode finished_at of capture %d: %w", c.ID, err)
		}
	}
	c.Progress = model.Progress(&c)
	c.DurationS = model.DurationS(&c)
	return &c, nil
}
```

- [ ] **Step 5: 运行测试，确认通过**

Run: `go test ./internal/store/ -run . -v`

Expected: PASS（任务 4 的 3 个测试加本任务的 9 个）。

- [ ] **Step 6: 提交**

```bash
git add internal/store
git commit -m "feat: add capture repository"
```

### Task 6: 数据包仓储

**Files:**
- Create: `internal/store/packets.go`
- Create: `internal/store/packets_test.go`

**Interfaces:**
- Consumes: `Store`、`ErrNotFound`、`escapeLike`、`rowScanner`、`DeleteCapture`（任务 4、5）；`model.Packet`、`model.PacketWithDetail`、`model.PacketFilter`、`model.ProtocolStat`（任务 3）。
- Produces:
  - `store.PacketRow{Packet model.Packet; Tree, Raw []byte}`
  - `store.CaptureProgress{BytesRead, PacketCount, TotalBytes int64; FirstTSNs, LastTSNs *int64; Protocols []model.ProtocolStat}`
  - `(*Store).InsertPackets(ctx, captureID int64, rows []PacketRow, progress *CaptureProgress) error`：一个事务；`progress` 非空时在同一事务里更新文件记录上的计数
  - `(*Store).ListPackets(ctx, captureID int64, f model.PacketFilter) (model.Page[model.Packet], error)`：`seq` 升序；文件不存在返回 `ErrNotFound`
  - `(*Store).GetPacket(ctx, id int64) (*model.PacketWithDetail, error)`：`ErrNotFound`

- [ ] **Step 1: 写失败的测试**

`internal/store/packets_test.go`：

```go
package store

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func ptr[T any](v T) *T { return &v }

var seedBase = time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)

// seedPackets stores five packets with distinct endpoints, ports, protocols and times. They are the fixture for the packet and statistics tests.
func seedPackets(t *testing.T, s *Store, captureID int64) []model.Packet {
	t.Helper()
	at := func(seconds int64) model.NanoTime {
		return model.NewNanoTime(seedBase.Add(time.Duration(seconds) * time.Second))
	}
	packets := []model.Packet{
		{Seq: 1, Timestamp: at(0), TSNs: model.Int64(at(0).UnixNano()), CapLen: 74, WireLen: 100,
			Src: "10.0.0.1", Dst: "10.0.0.2", SrcMAC: "b8:27:eb:11:22:33", DstMAC: "aa:bb:cc:dd:ee:ff",
			SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: ptr(uint16(1234)), DstPort: ptr(uint16(80)),
			Network: "IPv4", Transport: "TCP", Protocol: "HTTP", Info: "GET / HTTP/1.1", Layers: []string{"eth", "ipv4", "tcp", "http"}},
		{Seq: 2, Timestamp: at(1), TSNs: model.Int64(at(1).UnixNano()), CapLen: 74, WireLen: 200,
			Src: "10.0.0.2", Dst: "10.0.0.1", SrcMAC: "aa:bb:cc:dd:ee:ff", DstMAC: "b8:27:eb:11:22:33",
			SrcIP: "10.0.0.2", DstIP: "10.0.0.1", SrcPort: ptr(uint16(80)), DstPort: ptr(uint16(1234)),
			Network: "IPv4", Transport: "TCP", Protocol: "HTTP", Info: "HTTP/1.1 200 OK", Layers: []string{"eth", "ipv4", "tcp", "http"}},
		{Seq: 3, Timestamp: at(2), TSNs: model.Int64(at(2).UnixNano()), CapLen: 80, WireLen: 300,
			Src: "10.0.0.1", Dst: "224.0.0.251", SrcMAC: "b8:27:eb:11:22:33", DstMAC: "01:00:5e:00:00:fb",
			SrcIP: "10.0.0.1", DstIP: "224.0.0.251", SrcPort: ptr(uint16(5353)), DstPort: ptr(uint16(5353)),
			Network: "IPv4", Transport: "UDP", Protocol: "DNS", Info: "Standard query 0x0000 A x.local", Layers: []string{"eth", "ipv4", "udp", "dns"}},
		{Seq: 4, Timestamp: at(3), TSNs: model.Int64(at(3).UnixNano()), CapLen: 42, WireLen: 60,
			Src: "b8:27:eb:11:22:33", Dst: "ff:ff:ff:ff:ff:ff", SrcMAC: "b8:27:eb:11:22:33", DstMAC: "ff:ff:ff:ff:ff:ff",
			Network: "ARP", Protocol: "ARP", Info: "Who has 10.0.0.9? Tell 10.0.0.1", Layers: []string{"eth", "arp"}},
		{Seq: 5, Timestamp: at(4), TSNs: model.Int64(at(4).UnixNano()), CapLen: 60, WireLen: 42,
			Src: "10.0.0.3", Dst: "10.0.0.1", SrcMAC: "0c:29:00:00:00:01", DstMAC: "b8:27:eb:11:22:33",
			SrcIP: "10.0.0.3", DstIP: "10.0.0.1", Network: "IPv4", Transport: "ICMP", Protocol: "ICMP",
			Info: "Echo (ping) request id=0x0001 seq=1/256 (ttl=64)", Layers: []string{"eth", "ipv4", "icmp"}},
	}
	rows := make([]PacketRow, 0, len(packets))
	for _, p := range packets {
		rows = append(rows, PacketRow{Packet: p, Tree: []byte(`{"name":"frame","offset":0,"length":0}`), Raw: []byte{0x00, 0x01, byte(p.Seq)}})
	}
	if err := s.InsertPackets(context.Background(), captureID, rows, nil); err != nil {
		t.Fatalf("InsertPackets: %v", err)
	}
	return packets
}

func seqs(page model.Page[model.Packet]) []int64 {
	out := make([]int64, 0, len(page.Items))
	for _, p := range page.Items {
		out = append(out, p.Seq)
	}
	return out
}

func TestInsertPacketsStoresRowsAndProgress(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "demo")
	first, last := seedBase.UnixNano(), seedBase.Add(4*time.Second).UnixNano()

	seedPackets(t, s, c.ID)
	progress := CaptureProgress{
		BytesRead: 50, PacketCount: 5, TotalBytes: 702, FirstTSNs: &first, LastTSNs: &last,
		Protocols: []model.ProtocolStat{{Name: "HTTP", Packets: 2, Bytes: 300}},
	}
	if err := s.InsertPackets(ctx, c.ID, nil, &progress); err != nil {
		t.Fatalf("InsertPackets with only progress: %v", err)
	}

	stored, err := s.GetCapture(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	// The capture was created with Size 100, so 50 bytes read is half of it.
	if stored.BytesRead != 50 || stored.PacketCount != 5 || stored.TotalBytes != 702 || stored.Progress != 0.5 || stored.DurationS != 4 {
		t.Errorf("capture after progress update: BytesRead=%d PacketCount=%d TotalBytes=%d Progress=%v DurationS=%v",
			stored.BytesRead, stored.PacketCount, stored.TotalBytes, stored.Progress, stored.DurationS)
	}
	if stored.FirstTS == nil || stored.FirstTS.UnixNano() != first || stored.LastTS == nil || stored.LastTS.UnixNano() != last {
		t.Errorf("capture time range = %v .. %v", stored.FirstTS, stored.LastTS)
	}
	if len(stored.Protocols) != 1 || stored.Protocols[0].Name != "HTTP" {
		t.Errorf("capture protocols = %+v", stored.Protocols)
	}
}

func TestInsertPacketsRejectsUnknownCapture(t *testing.T) {
	s := newTestStore(t)
	err := s.InsertPackets(context.Background(), 999, []PacketRow{{Packet: model.Packet{Seq: 1}, Tree: []byte(`{}`), Raw: []byte{0}}}, nil)
	if err == nil {
		t.Fatal("InsertPackets into a missing capture succeeded, want error")
	}
}

func TestInsertPacketsIsAtomicOnFailure(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "demo")
	batch := func(seqs ...int64) []PacketRow {
		rows := make([]PacketRow, 0, len(seqs))
		for _, seq := range seqs {
			rows = append(rows, PacketRow{Packet: model.Packet{Seq: seq}, Tree: []byte(`{}`), Raw: []byte{0}})
		}
		return rows
	}
	if err := s.InsertPackets(ctx, c.ID, batch(1, 2), nil); err != nil {
		t.Fatal(err)
	}

	if err := s.InsertPackets(ctx, c.ID, batch(3, 1), nil); err == nil {
		t.Fatal("inserting a duplicate seq succeeded, want error")
	}
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM packets WHERE capture_id = ?`, c.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Errorf("packets after a failed batch = %d, want 2; the whole batch must roll back", count)
	}
}

func TestListPacketsFilters(t *testing.T) {
	s := newTestStore(t)
	c := createCapture(t, s, "demo")
	seedPackets(t, s, c.ID)
	from, to := seedBase.Add(time.Second).UnixNano(), seedBase.Add(3*time.Second).UnixNano()

	cases := []struct {
		name string
		f    model.PacketFilter
		want []int64
	}{
		{"no filter", model.PacketFilter{}, []int64{1, 2, 3, 4, 5}},
		{"protocol is case-insensitive", model.PacketFilter{Protocol: "dns"}, []int64{3}},
		{"ip matches either side", model.PacketFilter{IP: "10.0.0.2"}, []int64{1, 2}},
		{"src_ip", model.PacketFilter{SrcIP: "10.0.0.1"}, []int64{1, 3}},
		{"dst_ip", model.PacketFilter{DstIP: "10.0.0.1"}, []int64{2, 5}},
		{"ip and src_ip combine with AND", model.PacketFilter{IP: "224.0.0.251", SrcIP: "10.0.0.1"}, []int64{3}},
		{"port matches either side", model.PacketFilter{Port: ptr(uint16(80))}, []int64{1, 2}},
		{"src_port", model.PacketFilter{SrcPort: ptr(uint16(80))}, []int64{2}},
		{"dst_port", model.PacketFilter{DstPort: ptr(uint16(5353))}, []int64{3}},
		{"q searches info, src and dst ignoring case", model.PacketFilter{Q: "WHO HAS"}, []int64{4}},
		{"q matches an address", model.PacketFilter{Q: "10.0.0.3"}, []int64{5}},
		{"q treats LIKE wildcards literally", model.PacketFilter{Q: "GET %"}, []int64{}},
		{"time window is inclusive on both ends", model.PacketFilter{FromTSNs: &from, ToTSNs: &to}, []int64{2, 3, 4}},
	}
	for _, tc := range cases {
		tc.f.Page, tc.f.PageSize = 1, 50
		page, err := s.ListPackets(context.Background(), c.ID, tc.f)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if page.Total != int64(len(tc.want)) || !reflect.DeepEqual(seqs(page), tc.want) {
			t.Errorf("%s: total=%d seqs=%v, want %d %v", tc.name, page.Total, seqs(page), len(tc.want), tc.want)
		}
	}
}

func TestListPacketsPaginatesInSeqOrder(t *testing.T) {
	s := newTestStore(t)
	c := createCapture(t, s, "demo")
	seedPackets(t, s, c.ID)

	page, err := s.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 2, PageSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 5 || page.Page != 2 || page.PageSize != 2 || !reflect.DeepEqual(seqs(page), []int64{3, 4}) {
		t.Errorf("page 2 = %+v, want seqs [3 4]", page)
	}
	first := page.Items[0]
	if first.ID == 0 || first.CaptureID != c.ID || first.Timestamp.UnixNano() != int64(first.TSNs) || first.TSNs != model.Int64(seedBase.Add(2*time.Second).UnixNano()) {
		t.Errorf("first item was not scanned back correctly: %+v", first)
	}
}

func TestListPacketsUnknownCapture(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.ListPackets(context.Background(), 999, model.PacketFilter{Page: 1, PageSize: 10}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ListPackets on a missing capture error = %v, want ErrNotFound", err)
	}
}

func TestGetPacketReturnsDetail(t *testing.T) {
	s := newTestStore(t)
	c := createCapture(t, s, "demo")
	seedPackets(t, s, c.ID)

	page, err := s.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 1, PageSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.GetPacket(context.Background(), page.Items[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if string(d.Tree) != `{"name":"frame","offset":0,"length":0}` {
		t.Errorf("Tree = %s", d.Tree)
	}
	if want := hex.EncodeToString([]byte{0x00, 0x01, 0x01}); d.RawHex != want {
		t.Errorf("RawHex = %s, want %s", d.RawHex, want)
	}
	if want := base64.StdEncoding.EncodeToString([]byte{0x00, 0x01, 0x01}); d.RawBase64 != want {
		t.Errorf("RawBase64 = %s, want %s", d.RawBase64, want)
	}
	if d.Seq != 1 || d.Protocol != "HTTP" || !reflect.DeepEqual(d.Layers, []string{"eth", "ipv4", "tcp", "http"}) {
		t.Errorf("summary columns = %+v", d.Packet)
	}

	page, err = s.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 1, PageSize: 5})
	if err != nil {
		t.Fatal(err)
	}
	d, err = s.GetPacket(context.Background(), page.Items[3].ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.SrcPort != nil || d.DstPort != nil || d.Layers == nil {
		t.Errorf("ARP packet should have nil ports and a non-nil Layers: %+v", d.Packet)
	}
}

func TestGetPacketNotFound(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.GetPacket(context.Background(), 999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetPacket(999) error = %v, want ErrNotFound", err)
	}
}

func TestDeleteCaptureRemovesMoreThanOneChunk(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "big")
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	for batch := 0; batch < 3; batch++ {
		rows := make([]PacketRow, 0, 10000)
		for i := 0; i < 10000; i++ {
			seq := int64(batch*10000 + i + 1)
			rows = append(rows, PacketRow{Packet: model.Packet{Seq: seq, Layers: []string{"eth"}}, Tree: []byte(`{}`), Raw: []byte{0}})
		}
		if err := s.InsertPackets(ctx, c.ID, rows, nil); err != nil {
			t.Fatalf("InsertPackets batch %d: %v", batch, err)
		}
	}
	if err := s.DeleteCapture(ctx, c.ID); err != nil {
		t.Fatalf("DeleteCapture: %v", err)
	}
	for _, table := range []string{"packets", "packet_details", "captures"} {
		var count int
		if err := s.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Errorf("%s still has %d rows", table, count)
		}
	}
}

func TestGetPacketHandlesEmptyRaw(t *testing.T) {
	s := newTestStore(t)
	c := createCapture(t, s, "demo")
	rows := []PacketRow{{Packet: model.Packet{Seq: 1}, Tree: []byte(`{}`), Raw: []byte{}}}
	if err := s.InsertPackets(context.Background(), c.ID, rows, nil); err != nil {
		t.Fatalf("InsertPackets with an empty raw payload: %v", err)
	}
	d, err := s.GetPacket(context.Background(), 1)
	if err != nil || d.RawHex != "" || !strings.HasPrefix(string(d.Tree), "{") {
		t.Errorf("GetPacket = %+v, %v", d, err)
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/store/ -run 'Packets|Packet'`

Expected: FAIL，编译错误 `undefined: PacketRow`。

- [ ] **Step 3: 实现数据包仓储**

`internal/store/packets.go`：

```go
package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

const packetColumns = `id, capture_id, seq, ts_ns, cap_len, wire_len, src, dst, src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port,
	network, transport, protocol, info, layers`

// PacketRow is one packet together with its detail columns, ready to be inserted.
type PacketRow struct {
	Packet model.Packet
	Tree   []byte
	Raw    []byte
}

// CaptureProgress holds the ingest counters written to the capture row after a batch.
type CaptureProgress struct {
	BytesRead   int64
	PacketCount int64
	TotalBytes  int64
	FirstTSNs   *int64
	LastTSNs    *int64
	Protocols   []model.ProtocolStat
}

// InsertPackets stores rows in one transaction. When progress is non-nil, the counters are written in the same transaction.
func (s *Store) InsertPackets(ctx context.Context, captureID int64, rows []PacketRow, progress *CaptureProgress) error {
	if len(rows) == 0 && progress == nil {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin insert packets for capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := s.insertPacketRows(ctx, tx, captureID, rows); err != nil {
		return err
	}
	if progress != nil {
		if err := writeProgress(ctx, tx, captureID, *progress); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit packets for capture %d: %w", captureID, err)
	}
	return nil
}

func (s *Store) insertPacketRows(ctx context.Context, tx *sql.Tx, captureID int64, rows []PacketRow) error {
	if len(rows) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO packets (capture_id, seq, ts_ns, cap_len, wire_len, src, dst, src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port,
		network, transport, protocol, info, layers)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare packet insert: %w", err)
	}
	defer stmt.Close()
	details, err := tx.PrepareContext(ctx, `INSERT INTO packet_details (packet_id, tree, raw) VALUES (?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare packet_details insert: %w", err)
	}
	defer details.Close()
	for _, row := range rows {
		p := row.Packet
		layers := []byte("[]")
		if p.Layers != nil {
			if layers, err = json.Marshal(p.Layers); err != nil {
				return fmt.Errorf("encode layers of packet %d: %w", p.Seq, err)
			}
		}
		res, err := stmt.ExecContext(ctx, captureID, p.Seq, int64(p.TSNs), p.CapLen, p.WireLen, p.Src, p.Dst, p.SrcMAC, p.DstMAC,
			p.SrcIP, p.DstIP, p.SrcPort, p.DstPort, p.Network, p.Transport, p.Protocol, p.Info, string(layers))
		if err != nil {
			return fmt.Errorf("insert packet %d of capture %d: %w", p.Seq, captureID, err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			return fmt.Errorf("insert packet %d of capture %d: %w", p.Seq, captureID, err)
		}
		if _, err := details.ExecContext(ctx, id, row.Tree, row.Raw); err != nil {
			return fmt.Errorf("insert detail of packet %d in capture %d: %w", p.Seq, captureID, err)
		}
	}
	return nil
}

func writeProgress(ctx context.Context, tx *sql.Tx, captureID int64, p CaptureProgress) error {
	protocols := p.Protocols
	if protocols == nil {
		protocols = []model.ProtocolStat{}
	}
	stats, err := json.Marshal(protocols)
	if err != nil {
		return fmt.Errorf("encode protocol stats of capture %d: %w", captureID, err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE captures SET bytes_read = ?, packet_count = ?, total_bytes = ?, first_ts_ns = ?, last_ts_ns = ?, protocol_stats = ?
		WHERE id = ?`, p.BytesRead, p.PacketCount, p.TotalBytes, p.FirstTSNs, p.LastTSNs, string(stats), captureID); err != nil {
		return fmt.Errorf("update progress of capture %d: %w", captureID, err)
	}
	return nil
}

// ListPackets returns one page of a capture's packets in seq order. The count and the page come from one read snapshot.
func (s *Store) ListPackets(ctx context.Context, captureID int64, f model.PacketFilter) (model.Page[model.Packet], error) {
	page := model.Page[model.Packet]{Page: f.Page, PageSize: f.PageSize, Items: make([]model.Packet, 0, f.PageSize)}
	if err := s.captureExists(ctx, captureID); err != nil {
		return page, err
	}
	where, args := packetWhere(f)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return page, fmt.Errorf("begin read for packets of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM packets WHERE capture_id = ?`+where, prepend(captureID, args)...).Scan(&page.Total); err != nil {
		return page, fmt.Errorf("count packets of capture %d: %w", captureID, err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+packetColumns+` FROM packets WHERE capture_id = ?`+where+` ORDER BY seq LIMIT ? OFFSET ?`,
		append(prepend(captureID, args), f.PageSize, (f.Page-1)*f.PageSize)...)
	if err != nil {
		return page, fmt.Errorf("query packets of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		d, err := scanPacket(rows, false)
		if err != nil {
			return page, err
		}
		page.Items = append(page.Items, d.Packet)
	}
	if err := rows.Err(); err != nil {
		return page, fmt.Errorf("query packets of capture %d: %w", captureID, err)
	}
	return page, nil
}

// GetPacket returns a packet with its protocol tree and raw bytes.
func (s *Store) GetPacket(ctx context.Context, id int64) (*model.PacketWithDetail, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+packetColumns+`, packet_details.tree, packet_details.raw
		FROM packets JOIN packet_details ON packet_details.packet_id = packets.id WHERE packets.id = ?`, id)
	d, err := scanPacket(row, true)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("packet %d: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("query packet %d: %w", id, err)
	}
	return d, nil
}

func (s *Store) captureExists(ctx context.Context, id int64) error {
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM captures WHERE id = ?`, id).Scan(&one)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("capture %d: %w", id, ErrNotFound)
	case err != nil:
		return fmt.Errorf("query capture %d: %w", id, err)
	}
	return nil
}

func prepend(v any, args []any) []any {
	return append([]any{v}, args...)
}

func packetWhere(f model.PacketFilter) (string, []any) {
	var conds []string
	var args []any
	if f.Protocol != "" {
		conds = append(conds, `protocol = ? COLLATE NOCASE`)
		args = append(args, f.Protocol)
	}
	if f.IP != "" {
		conds = append(conds, `(src_ip = ? OR dst_ip = ?)`)
		args = append(args, f.IP, f.IP)
	}
	if f.SrcIP != "" {
		conds = append(conds, `src_ip = ?`)
		args = append(args, f.SrcIP)
	}
	if f.DstIP != "" {
		conds = append(conds, `dst_ip = ?`)
		args = append(args, f.DstIP)
	}
	if f.Port != nil {
		conds = append(conds, `(src_port = ? OR dst_port = ?)`)
		args = append(args, *f.Port, *f.Port)
	}
	if f.SrcPort != nil {
		conds = append(conds, `src_port = ?`)
		args = append(args, *f.SrcPort)
	}
	if f.DstPort != nil {
		conds = append(conds, `dst_port = ?`)
		args = append(args, *f.DstPort)
	}
	if f.Q != "" {
		conds = append(conds, `(info LIKE ? ESCAPE '\' OR src LIKE ? ESCAPE '\' OR dst LIKE ? ESCAPE '\')`)
		pattern := "%" + escapeLike(f.Q) + "%"
		args = append(args, pattern, pattern, pattern)
	}
	if f.FromTSNs != nil {
		conds = append(conds, `ts_ns >= ?`)
		args = append(args, *f.FromTSNs)
	}
	if f.ToTSNs != nil {
		conds = append(conds, `ts_ns <= ?`)
		args = append(args, *f.ToTSNs)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " AND " + strings.Join(conds, " AND "), args
}

func scanPacket(row rowScanner, withDetail bool) (*model.PacketWithDetail, error) {
	var (
		d      model.PacketWithDetail
		ns     int64
		layers string
		tree   []byte
		raw    []byte
	)
	dests := []any{&d.ID, &d.CaptureID, &d.Seq, &ns, &d.CapLen, &d.WireLen, &d.Src, &d.Dst, &d.SrcMAC, &d.DstMAC, &d.SrcIP, &d.DstIP,
		&d.SrcPort, &d.DstPort, &d.Network, &d.Transport, &d.Protocol, &d.Info, &layers}
	if withDetail {
		dests = append(dests, &tree, &raw)
	}
	if err := row.Scan(dests...); err != nil {
		return nil, fmt.Errorf("scan packet: %w", err)
	}
	d.TSNs = model.Int64(ns)
	d.Timestamp = model.NewNanoTime(time.Unix(0, ns).UTC())
	if err := json.Unmarshal([]byte(layers), &d.Layers); err != nil {
		return nil, fmt.Errorf("decode layers of packet %d: %w", d.ID, err)
	}
	if d.Layers == nil {
		d.Layers = []string{}
	}
	if withDetail {
		d.Tree = json.RawMessage(tree)
		d.RawHex = hex.EncodeToString(raw)
		d.RawBase64 = base64.StdEncoding.EncodeToString(raw)
	}
	return &d, nil
}
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/store/ -run . -v`

Expected: PASS（本任务 10 个测试，之前的测试也都通过）。

- [ ] **Step 5: 提交**

```bash
git add internal/store
git commit -m "feat: add packet repository"
```

### Task 7: 统计查询

**Files:**
- Create: `internal/store/stats.go`
- Create: `internal/store/stats_test.go`

**Interfaces:**
- Consumes: `Store`、`captureExists`、`seedPackets` 测试夹具（任务 6）；`model.SortBy`、`model.EndpointStats`、`model.ConversationStat`、`model.Timeline`（任务 3）。
- Produces:
  - `(*Store).ProtocolStats(ctx, captureID int64) ([]model.ProtocolStat, error)`：读 `captures.protocol_stats`
  - `(*Store).EndpointStats(ctx, captureID int64, by model.SortBy, limit int) (model.EndpointStats, error)`
  - `(*Store).ConversationStats(ctx, captureID int64, by model.SortBy, limit int) ([]model.ConversationStat, error)`
  - `(*Store).Timeline(ctx, captureID int64, buckets int) (*model.Timeline, error)`
  - 四个方法在文件不存在时都返回 `ErrNotFound`；空结果的切片非 nil。

- [ ] **Step 1: 写失败的测试**

`internal/store/stats_test.go`：

```go
package store

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestProtocolStatsReadsCaptureRow(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "demo")
	want := []model.ProtocolStat{{Name: "HTTP", Packets: 2, Bytes: 300}, {Name: "DNS", Packets: 1, Bytes: 300}}
	if err := s.InsertPackets(ctx, c.ID, nil, &CaptureProgress{Protocols: want}); err != nil {
		t.Fatal(err)
	}

	got, err := s.ProtocolStats(ctx, c.ID)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("ProtocolStats = %+v, %v", got, err)
	}
}

func TestProtocolStatsOfNewCaptureIsEmptyArray(t *testing.T) {
	s := newTestStore(t)
	c := createCapture(t, s, "demo")
	got, err := s.ProtocolStats(context.Background(), c.ID)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("ProtocolStats = %+v, %v; want an empty non-nil slice", got, err)
	}
	if encoded, _ := json.Marshal(got); string(encoded) != "[]" {
		t.Errorf("ProtocolStats JSON = %s, want []", encoded)
	}
}

func TestEndpointStats(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "demo")
	seedPackets(t, s, c.ID)

	want := model.EndpointStats{Total: 4, Items: []model.EndpointStat{
		{IP: "10.0.0.1", Packets: 4, Bytes: 642, PacketsTx: 2, BytesTx: 400, PacketsRx: 2, BytesRx: 242},
		{IP: "10.0.0.2", Packets: 2, Bytes: 300, PacketsTx: 1, BytesTx: 200, PacketsRx: 1, BytesRx: 100},
		{IP: "10.0.0.3", Packets: 1, Bytes: 42, PacketsTx: 1, BytesTx: 42},
		{IP: "224.0.0.251", Packets: 1, Bytes: 300, PacketsRx: 1, BytesRx: 300},
	}}
	for name, by := range map[string]model.SortBy{"packets": model.SortByPackets, "default": ""} {
		got, err := s.EndpointStats(ctx, c.ID, by, 10)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("EndpointStats(by=%s) = %+v, %v", name, got, err)
		}
	}

	got, err := s.EndpointStats(ctx, c.ID, model.SortByBytes, 3)
	wantBytes := model.EndpointStats{Total: 4, Items: []model.EndpointStat{
		want.Items[0], want.Items[1], want.Items[3],
	}}
	if err != nil || !reflect.DeepEqual(got, wantBytes) {
		t.Errorf("EndpointStats(by=bytes, limit=3) = %+v, %v", got, err)
	}
}

func TestConversationStats(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "demo")
	seedPackets(t, s, c.ID)

	want := []model.ConversationStat{
		{A: "10.0.0.1:1234", B: "10.0.0.2:80", Transport: "TCP", Packets: 2, Bytes: 300, PacketsAB: 1, BytesAB: 100, PacketsBA: 1, BytesBA: 200},
		{A: "10.0.0.1:0", B: "10.0.0.3:0", Transport: "ICMP", Packets: 1, Bytes: 42, PacketsBA: 1, BytesBA: 42},
		{A: "10.0.0.1:5353", B: "224.0.0.251:5353", Transport: "UDP", Packets: 1, Bytes: 300, PacketsAB: 1, BytesAB: 300},
	}
	got, err := s.ConversationStats(ctx, c.ID, model.SortByPackets, 10)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("ConversationStats = %+v, %v", got, err)
	}
	// By bytes the two 300-byte conversations come first, ordered by their smaller endpoint.
	got, err = s.ConversationStats(ctx, c.ID, model.SortByBytes, 2)
	if wantByBytes := []model.ConversationStat{want[0], want[2]}; err != nil || !reflect.DeepEqual(got, wantByBytes) {
		t.Errorf("ConversationStats(by=bytes, limit=2) = %+v, %v", got, err)
	}
}

func TestTimeline(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "demo")
	seedPackets(t, s, c.ID)
	first, last := seedBase.UnixNano(), seedBase.Add(4*time.Second).UnixNano()
	if err := s.InsertPackets(ctx, c.ID, nil, &CaptureProgress{FirstTSNs: &first, LastTSNs: &last}); err != nil {
		t.Fatal(err)
	}

	tl, err := s.Timeline(ctx, c.ID, 4)
	if err != nil {
		t.Fatal(err)
	}
	if tl.StartTS.UnixNano() != first || tl.BucketNS != int64(time.Second) || len(tl.Items) != 5 {
		t.Fatalf("Timeline(4) start=%v bucket_ns=%d items=%d, want start=seedBase bucket_ns=1s items=5", tl.StartTS, tl.BucketNS, len(tl.Items))
	}
	wantBytes := []int64{100, 200, 300, 60, 42}
	for i, item := range tl.Items {
		if item.Packets != 1 || item.Bytes != wantBytes[i] || item.TS.UnixNano() != first+int64(i)*int64(time.Second) {
			t.Errorf("Timeline(4) item %d = %+v", i, item)
		}
	}

	tl, err = s.Timeline(ctx, c.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	if tl.BucketNS != 40000000 || len(tl.Items) != 101 {
		t.Fatalf("Timeline(100) bucket_ns=%d items=%d, want 40000000 and 101", tl.BucketNS, len(tl.Items))
	}
	if tl.Items[1].Packets != 0 || tl.Items[25].Packets != 1 || tl.Items[25].Bytes != 200 {
		t.Errorf("Timeline(100): item 1 = %+v (want 0 packets), item 25 = %+v (want 1 packet, 200 bytes)", tl.Items[1], tl.Items[25])
	}
}

func TestTimelineOfSinglePacket(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "single")
	at := seedBase.Add(90 * time.Millisecond)
	ns := at.UnixNano()
	rows := []PacketRow{{Packet: model.Packet{Seq: 1, Timestamp: model.NewNanoTime(at), TSNs: model.Int64(ns), WireLen: 60, Layers: []string{"eth"}}, Tree: []byte(`{}`), Raw: []byte{0}}}
	if err := s.InsertPackets(ctx, c.ID, rows, &CaptureProgress{PacketCount: 1, TotalBytes: 60, FirstTSNs: &ns, LastTSNs: &ns}); err != nil {
		t.Fatal(err)
	}

	tl, err := s.Timeline(ctx, c.ID, 120)
	if err != nil {
		t.Fatal(err)
	}
	if tl.StartTS.UnixNano() != ns || tl.BucketNS != 1 || len(tl.Items) != 1 || tl.Items[0].Packets != 1 || tl.Items[0].Bytes != 60 {
		t.Errorf("Timeline of one packet = %+v, want a single bucket holding that packet", tl)
	}
}

func TestStatsOfUnknownCapture(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if _, err := s.EndpointStats(ctx, 999, "", 10); !errors.Is(err, ErrNotFound) {
		t.Errorf("EndpointStats error = %v, want ErrNotFound", err)
	}
	if _, err := s.ConversationStats(ctx, 999, "", 10); !errors.Is(err, ErrNotFound) {
		t.Errorf("ConversationStats error = %v, want ErrNotFound", err)
	}
	if _, err := s.Timeline(ctx, 999, 120); !errors.Is(err, ErrNotFound) {
		t.Errorf("Timeline error = %v, want ErrNotFound", err)
	}
}

func TestStatsOfCaptureWithoutPackets(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "empty")

	endpoints, err := s.EndpointStats(ctx, c.ID, "", 10)
	if err != nil || endpoints.Total != 0 || endpoints.Items == nil || len(endpoints.Items) != 0 {
		t.Errorf("EndpointStats = %+v, %v; want total 0 and an empty Items", endpoints, err)
	}
	conversations, err := s.ConversationStats(ctx, c.ID, "", 10)
	if err != nil || conversations == nil || len(conversations) != 0 {
		t.Errorf("ConversationStats = %+v, %v; want an empty non-nil slice", conversations, err)
	}
	tl, err := s.Timeline(ctx, c.ID, 120)
	if err != nil || tl.Items == nil || len(tl.Items) != 0 {
		t.Errorf("Timeline = %+v, %v; want an empty Items", tl, err)
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/store/ -run 'ProtocolStats|EndpointStats|ConversationStats|Timeline|StatsOf'`

Expected: FAIL，编译错误，提示 `*Store` 没有 `ProtocolStats` 等方法。

- [ ] **Step 3: 实现统计查询**

`internal/store/stats.go`：

```go
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

const ipPackets = `network IN ('IPv4', 'IPv6')`

var orderBy = map[model.SortBy]string{
	model.SortByPackets: "packets",
	model.SortByBytes:   "bytes",
}

// ProtocolStats returns the per-protocol counters stored on the capture row.
func (s *Store) ProtocolStats(ctx context.Context, captureID int64) ([]model.ProtocolStat, error) {
	var stats string
	err := s.db.QueryRowContext(ctx, `SELECT protocol_stats FROM captures WHERE id = ?`, captureID).Scan(&stats)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, fmt.Errorf("capture %d: %w", captureID, ErrNotFound)
	case err != nil:
		return nil, fmt.Errorf("query protocol stats of capture %d: %w", captureID, err)
	}
	out := []model.ProtocolStat{}
	if err := json.Unmarshal([]byte(stats), &out); err != nil {
		return nil, fmt.Errorf("decode protocol stats of capture %d: %w", captureID, err)
	}
	if out == nil {
		out = []model.ProtocolStat{}
	}
	return out, nil
}

// EndpointStats ranks IP addresses by traffic; tx is traffic sent by the address, rx is traffic sent to it.
func (s *Store) EndpointStats(ctx context.Context, captureID int64, by model.SortBy, limit int) (model.EndpointStats, error) {
	out := model.EndpointStats{Items: []model.EndpointStat{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT ip, packets, bytes, packets_tx, bytes_tx, packets_rx, bytes_rx, total FROM (
			SELECT ip,
				SUM(packets_tx) + SUM(packets_rx) AS packets,
				SUM(bytes_tx) + SUM(bytes_rx) AS bytes,
				SUM(packets_tx) AS packets_tx,
				SUM(bytes_tx) AS bytes_tx,
				SUM(packets_rx) AS packets_rx,
				SUM(bytes_rx) AS bytes_rx,
				COUNT(*) OVER () AS total
			FROM (
				SELECT src_ip AS ip, 1 AS packets_tx, wire_len AS bytes_tx, 0 AS packets_rx, 0 AS bytes_rx
					FROM packets WHERE capture_id = ? AND `+ipPackets+`
				UNION ALL
				SELECT dst_ip, 0, 0, 1, wire_len
					FROM packets WHERE capture_id = ? AND `+ipPackets+`
			) GROUP BY ip
		) ORDER BY `+orderBy[by.Effective()]+` DESC, ip LIMIT ?`, captureID, captureID, limit)
	if err != nil {
		return out, fmt.Errorf("query endpoints of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var e model.EndpointStat
		if err := rows.Scan(&e.IP, &e.Packets, &e.Bytes, &e.PacketsTx, &e.BytesTx, &e.PacketsRx, &e.BytesRx, &out.Total); err != nil {
			return out, fmt.Errorf("scan endpoint of capture %d: %w", captureID, err)
		}
		out.Items = append(out.Items, e)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query endpoints of capture %d: %w", captureID, err)
	}
	return out, nil
}

// ConversationStats ranks two-way conversations. A is the lexicographically smaller endpoint, written as "address:port".
func (s *Store) ConversationStats(ctx context.Context, captureID int64, by model.SortBy, limit int) ([]model.ConversationStat, error) {
	out := []model.ConversationStat{}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT a, b, transport, packets, bytes, packets_ab, bytes_ab, packets_ba, bytes_ba FROM (
			SELECT a, b, transport,
				SUM(packets_ab) + SUM(packets_ba) AS packets,
				SUM(bytes_ab) + SUM(bytes_ba) AS bytes,
				SUM(packets_ab) AS packets_ab,
				SUM(bytes_ab) AS bytes_ab,
				SUM(packets_ba) AS packets_ba,
				SUM(bytes_ba) AS bytes_ba
			FROM (
				SELECT
					CASE WHEN sa < sb THEN sa ELSE sb END AS a,
					CASE WHEN sa < sb THEN sb ELSE sa END AS b,
					transport,
					CASE WHEN sa < sb THEN 1 ELSE 0 END AS packets_ab,
					CASE WHEN sa < sb THEN wire_len ELSE 0 END AS bytes_ab,
					CASE WHEN sa < sb THEN 0 ELSE 1 END AS packets_ba,
					CASE WHEN sa < sb THEN 0 ELSE wire_len END AS bytes_ba
				FROM (
					SELECT src_ip || ':' || COALESCE(src_port, 0) AS sa, dst_ip || ':' || COALESCE(dst_port, 0) AS sb, transport, wire_len
					FROM packets WHERE capture_id = ? AND `+ipPackets+`
				)
			) GROUP BY a, b, transport
		) ORDER BY `+orderBy[by.Effective()]+` DESC, a, b LIMIT ?`, captureID, limit)
	if err != nil {
		return out, fmt.Errorf("query conversations of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var c model.ConversationStat
		if err := rows.Scan(&c.A, &c.B, &c.Transport, &c.Packets, &c.Bytes, &c.PacketsAB, &c.BytesAB, &c.PacketsBA, &c.BytesBA); err != nil {
			return out, fmt.Errorf("scan conversation of capture %d: %w", captureID, err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query conversations of capture %d: %w", captureID, err)
	}
	return out, nil
}

// Timeline buckets the capture's packets evenly from the first to the last timestamp. Empty buckets are included.
func (s *Store) Timeline(ctx context.Context, captureID int64, buckets int) (*model.Timeline, error) {
	out := &model.Timeline{Items: []model.TimelineBucket{}}
	var firstNS, lastNS sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT first_ts_ns, last_ts_ns FROM captures WHERE id = ?`, captureID).Scan(&firstNS, &lastNS)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return out, fmt.Errorf("capture %d: %w", captureID, ErrNotFound)
	case err != nil:
		return out, fmt.Errorf("query time range of capture %d: %w", captureID, err)
	}
	if !firstNS.Valid || !lastNS.Valid {
		return out, nil
	}

	span := lastNS.Int64 - firstNS.Int64
	bucketNS := int64(1)
	if span >= int64(buckets) {
		bucketNS = (span + int64(buckets) - 1) / int64(buckets)
	}
	count := span/bucketNS + 1
	packets := make([]int64, count)
	sizes := make([]int64, count)

	rows, err := s.db.QueryContext(ctx, `SELECT (ts_ns - ?) / ?, COUNT(*), COALESCE(SUM(wire_len), 0)
		FROM packets WHERE capture_id = ? GROUP BY 1 ORDER BY 1`, firstNS.Int64, bucketNS, captureID)
	if err != nil {
		return out, fmt.Errorf("query timeline of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var index, n, size int64
		if err := rows.Scan(&index, &n, &size); err != nil {
			return out, fmt.Errorf("scan timeline of capture %d: %w", captureID, err)
		}
		if index >= 0 && index < int64(count) {
			packets[index] = n
			sizes[index] = size
		}
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query timeline of capture %d: %w", captureID, err)
	}

	out.StartTS = model.NewNanoTime(time.Unix(0, firstNS.Int64).UTC())
	out.BucketNS = bucketNS
	for i := int64(0); i < count; i++ {
		out.Items = append(out.Items, model.TimelineBucket{
			TS:      model.NewNanoTime(time.Unix(0, firstNS.Int64+i*bucketNS).UTC()),
			Packets: packets[i],
			Bytes:   sizes[i],
		})
	}
	return out, nil
}
```

- [ ] **Step 4: 运行测试，确认通过**

Run: `go test ./internal/store/ -run . -v`

Expected: PASS（本任务 8 个测试，之前的测试也都通过）。

- [ ] **Step 5: 提交**

```bash
git add internal/store
git commit -m "feat: add statistics queries"
```

### Task 8: JSON API

**Files:**
- Create: `internal/api/api.go`
- Create: `internal/api/errors.go`
- Create: `internal/api/params.go`
- Create: `internal/api/middleware.go`
- Create: `internal/api/captures.go`
- Create: `internal/api/packets.go`
- Create: `internal/api/stats.go`
- Create: `internal/api/api_test.go`

**Interfaces:**
- Consumes: `store.Store` 的全部仓储与统计方法（任务 4–7）；`model` 的类型（任务 3）。
- Produces:
  - `api.New(st *store.Store) *API`；`(*API).Routes() http.Handler`
  - 包内共享：`Error`、`writeError`、`writeJSON`、`pathID`、`queryText`、`queryInt`、`queryPort`、`queryTime`、`pagination`、`sortBy`、`recoverPanics`、`requestLogger`

`POST /api/v1/captures` 属于“入库管线”计划。本任务里对它的请求会落到方法兜底，返回 405；那个计划把它注册成 `POST` 并把 `Allow` 改成 `GET, POST`。

spec 的错误表没有列 405 的错误码，这里定为 `method_not_allowed`。

- [ ] **Step 1: 写失败的测试**

`internal/api/api_test.go`：

```go
package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

func newTestAPI(t *testing.T) (*API, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "acapa.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return New(st), st
}

type response struct {
	status int
	header http.Header
	body   map[string]json.RawMessage
}

func call(t *testing.T, h http.Handler, method, target string) response {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	res := response{status: rec.Code, header: rec.Header()}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &res.body); err != nil {
			t.Fatalf("%s %s: body is not a JSON object: %q", method, target, rec.Body.String())
		}
	}
	return res
}

// decode unmarshals a response body into v.
func decode(t *testing.T, res response, v any) {
	t.Helper()
	raw, err := json.Marshal(res.body)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("decode response %s: %v", raw, err)
	}
}

// wantError checks the status and the error code of a failed response.
func wantError(t *testing.T, res response, status int, code string) {
	t.Helper()
	if res.status != status {
		t.Fatalf("status = %d, want %d; body = %s", res.status, status, res.body)
	}
	var detail struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(res.body["error"], &detail); err != nil || detail.Code != code || detail.Message == "" {
		t.Errorf("error = %s, want code %q with a message", res.body["error"], code)
	}
}

var seedTS = time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)

// seedAPICapture stores a capture with two packets: HTTP over TCP and DNS over UDP, one second apart.
// status is empty to leave it queued, or a terminal status to set before returning.
func seedAPICapture(t *testing.T, st *store.Store, status model.CaptureStatus) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "demo.pcap", Filename: "demo.pcap", Size: 1000, SHA256: "abc", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	port := func(p uint16) *uint16 { return &p }
	later := seedTS.Add(time.Second)
	rows := []store.PacketRow{
		{Packet: model.Packet{Seq: 1, Timestamp: model.NewNanoTime(seedTS), TSNs: model.Int64(seedTS.UnixNano()), CapLen: 74, WireLen: 100,
			Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(1234), DstPort: port(80),
			Network: "IPv4", Transport: "TCP", Protocol: "HTTP", Info: "GET / HTTP/1.1", Layers: []string{"eth", "ipv4", "tcp", "http"}},
			Tree: []byte(`{"name":"frame","offset":0,"length":0}`), Raw: []byte{0xde, 0xad}},
		{Packet: model.Packet{Seq: 2, Timestamp: model.NewNanoTime(later), TSNs: model.Int64(later.UnixNano()), CapLen: 80, WireLen: 300,
			Src: "10.0.0.1", Dst: "224.0.0.251", SrcIP: "10.0.0.1", DstIP: "224.0.0.251", SrcPort: port(5353), DstPort: port(5353),
			Network: "IPv4", Transport: "UDP", Protocol: "DNS", Info: "Standard query 0x0000 A x.local", Layers: []string{"eth", "ipv4", "udp", "dns"}},
			Tree: []byte(`{"name":"frame","offset":0,"length":0}`), Raw: []byte{0x00}},
	}
	first, last := seedTS.UnixNano(), later.UnixNano()
	progress := store.CaptureProgress{BytesRead: 1000, PacketCount: 2, TotalBytes: 400, FirstTSNs: &first, LastTSNs: &last,
		Protocols: []model.ProtocolStat{{Name: "DNS", Packets: 1, Bytes: 300}, {Name: "HTTP", Packets: 1, Bytes: 100}}}
	if err := st.InsertPackets(ctx, c.ID, rows, &progress); err != nil {
		t.Fatal(err)
	}
	if status != "" {
		if err := st.FinishCapture(ctx, c.ID, status, ""); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func id(n int64) string { return strconv.FormatInt(n, 10) }

func TestHealth(t *testing.T) {
	api, _ := newTestAPI(t)
	res := call(t, api.Routes(), http.MethodGet, "/api/v1/health")
	if res.status != http.StatusOK || string(res.body["status"]) != `"ok"` {
		t.Errorf("health = %d %s, want 200 {\"status\":\"ok\"}", res.status, res.body)
	}
}

func TestUnknownAPIPathReturnsJSON404(t *testing.T) {
	api, _ := newTestAPI(t)
	h := api.Routes()
	for _, target := range []string{"/api/v1/nope", "/api/v1/captures/1/stats/nothing", "/api/"} {
		res := call(t, h, http.MethodGet, target)
		wantError(t, res, http.StatusNotFound, "not_found")
		if ct := res.header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("GET %s Content-Type = %q, want application/json", target, ct)
		}
	}
}

func TestWrongMethodReturnsJSON405(t *testing.T) {
	api, _ := newTestAPI(t)
	h := api.Routes()

	res := call(t, h, http.MethodPost, "/api/v1/captures/1")
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET, DELETE" {
		t.Errorf("Allow = %q, want GET, DELETE", allow)
	}
	wantError(t, call(t, h, http.MethodPost, "/api/v1/captures"), http.StatusMethodNotAllowed, "method_not_allowed")
	wantError(t, call(t, h, http.MethodPut, "/api/v1/captures/1/packets"), http.StatusMethodNotAllowed, "method_not_allowed")
}

func TestListCaptures(t *testing.T) {
	api, st := newTestAPI(t)
	ctx := context.Background()
	h := api.Routes()
	type page struct {
		Total    int64             `json:"total"`
		Page     int               `json:"page"`
		PageSize int               `json:"page_size"`
		Items    []json.RawMessage `json:"items"`
	}
	list := func(target string) page {
		t.Helper()
		res := call(t, h, http.MethodGet, target)
		if res.status != http.StatusOK {
			t.Fatalf("GET %s = %d %s", target, res.status, res.body)
		}
		var p page
		decode(t, res, &p)
		return p
	}

	if empty := list("/api/v1/captures"); empty.Total != 0 || empty.Items == nil || empty.Page != 1 || empty.PageSize != 20 {
		t.Errorf("empty list = %+v, want total 0, an empty Items, page 1, page_size 20", empty)
	}

	httpCap, err := st.CreateCapture(ctx, store.NewCapture{Name: "http.pcap", Filename: "http.pcap", Size: 10, Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	dns, err := st.CreateCapture(ctx, store.NewCapture{Name: "dns.pcap", Filename: "dns.pcap", Size: 20, Format: "pcapng"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.FinishCapture(ctx, httpCap.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}

	all := list("/api/v1/captures")
	if all.Total != 2 || len(all.Items) != 2 {
		t.Fatalf("list = %+v, want total 2", all)
	}
	var first struct {
		ID     int64  `json:"id"`
		Name   string `json:"name"`
		Status string `json:"status"`
		Format string `json:"format"`
	}
	if err := json.Unmarshal(all.Items[0], &first); err != nil || first.ID != dns.ID || first.Name != "dns.pcap" || first.Status != "queued" || first.Format != "pcapng" {
		t.Errorf("first item = %+v (%v), want the newest capture", first, err)
	}
	if got := list("/api/v1/captures?q=dns&status=queued"); got.Total != 1 {
		t.Errorf("q=dns status=queued total = %d, want 1", got.Total)
	}
	if got := list("/api/v1/captures?status=completed"); got.Total != 1 {
		t.Errorf("status=completed total = %d, want 1", got.Total)
	}
	if got := list("/api/v1/captures?page=2&page_size=1"); got.Total != 2 || len(got.Items) != 1 || got.Page != 2 {
		t.Errorf("page 2 of size 1 = %+v", got)
	}
}

func TestListCapturesRejectsInvalidParameters(t *testing.T) {
	api, _ := newTestAPI(t)
	for _, target := range []string{"/api/v1/captures?status=done", "/api/v1/captures?page=0", "/api/v1/captures?page_size=101"} {
		wantError(t, call(t, api.Routes(), http.MethodGet, target), http.StatusBadRequest, "bad_request")
	}
}

func TestGetCapture(t *testing.T) {
	api, st := newTestAPI(t)
	h := api.Routes()
	c := seedAPICapture(t, st, model.StatusCompleted)

	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/abc"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/0"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999"), http.StatusNotFound, "not_found")

	res := call(t, h, http.MethodGet, "/api/v1/captures/"+id(c.ID))
	var got struct {
		Status     string               `json:"status"`
		Progress   float64              `json:"progress"`
		DurationS  float64              `json:"duration_s"`
		FirstTS    string               `json:"first_ts"`
		LastTS     string               `json:"last_ts"`
		Protocols  []model.ProtocolStat `json:"protocols"`
		FinishedAt string               `json:"finished_at"`
	}
	decode(t, res, &got)
	if res.status != http.StatusOK || got.Status != "completed" || got.Progress != 1 || got.DurationS != 1 {
		t.Errorf("capture = %d %+v", res.status, got)
	}
	if got.FirstTS != "2026-07-29T11:58:42.000000000Z" || got.LastTS != "2026-07-29T11:58:43.000000000Z" || got.FinishedAt == "" {
		t.Errorf("capture times = %+v", got)
	}
	if len(got.Protocols) != 2 || got.Protocols[0].Name != "DNS" || got.Protocols[1].Packets != 1 {
		t.Errorf("capture protocols = %+v", got.Protocols)
	}
	if _, exposed := res.body["bytes_read"]; exposed {
		t.Error("bytes_read must not be part of the API response")
	}
}

func TestDeleteCapture(t *testing.T) {
	api, st := newTestAPI(t)
	h := api.Routes()
	queued := seedAPICapture(t, st, "")
	done := seedAPICapture(t, st, model.StatusFailed)

	res := call(t, h, http.MethodDelete, "/api/v1/captures/"+id(queued.ID))
	wantError(t, res, http.StatusConflict, "conflict")

	res = call(t, h, http.MethodDelete, "/api/v1/captures/"+id(done.ID))
	if res.status != http.StatusNoContent || res.body != nil {
		t.Errorf("DELETE of a finished capture = %d %s, want 204 without a body", res.status, res.body)
	}
	wantError(t, call(t, h, http.MethodDelete, "/api/v1/captures/"+id(done.ID)), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodDelete, "/api/v1/captures/0"), http.StatusBadRequest, "bad_request")
}

func TestListPackets(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedAPICapture(t, st, model.StatusCompleted)
	h := api.Routes()
	type packetJSON struct {
		ID        int64    `json:"id"`
		CaptureID int64    `json:"capture_id"`
		Seq       int64    `json:"seq"`
		Timestamp string   `json:"timestamp"`
		TSNs      string   `json:"ts_ns"`
		SrcIP     string   `json:"src_ip"`
		SrcPort   *uint16  `json:"src_port"`
		Protocol  string   `json:"protocol"`
		Info      string   `json:"info"`
		Layers    []string `json:"layers"`
	}
	type page struct {
		Total    int64        `json:"total"`
		Page     int          `json:"page"`
		PageSize int          `json:"page_size"`
		Items    []packetJSON `json:"items"`
	}
	base := "/api/v1/captures/" + id(c.ID) + "/packets"
	list := func(query string) page {
		t.Helper()
		res := call(t, h, http.MethodGet, base+query)
		if res.status != http.StatusOK {
			t.Fatalf("GET %s%s = %d %s", base, query, res.status, res.body)
		}
		var p page
		decode(t, res, &p)
		return p
	}

	all := list("")
	if all.Total != 2 || len(all.Items) != 2 || all.Page != 1 || all.PageSize != 100 {
		t.Fatalf("default list = %+v, want total 2, page 1, page_size 100", all)
	}
	first := all.Items[0]
	if first.CaptureID != c.ID || first.Seq != 1 || first.Timestamp != "2026-07-29T11:58:42.000000000Z" ||
		first.TSNs != strconv.FormatInt(seedTS.UnixNano(), 10) || first.SrcIP != "10.0.0.1" || first.SrcPort == nil || *first.SrcPort != 1234 ||
		first.Protocol != "HTTP" || first.Info != "GET / HTTP/1.1" || !reflect.DeepEqual(first.Layers, []string{"eth", "ipv4", "tcp", "http"}) {
		t.Errorf("first packet = %+v", first)
	}

	if p := list("?protocol=dns"); p.Total != 1 || p.Items[0].Protocol != "DNS" {
		t.Errorf("protocol=dns = %+v", p)
	}
	// Structured filters are trimmed before matching.
	if p := list("?ip=%2010.0.0.2%20"); p.Total != 1 || p.Items[0].Seq != 1 {
		t.Errorf("ip with surrounding spaces = %+v, want only seq 1", p)
	}
	if p := list("?ip=224.0.0.251&port=5353"); p.Total != 1 || p.Items[0].Seq != 2 {
		t.Errorf("ip+port = %+v, want only seq 2", p)
	}
	if p := list("?q=who"); p.Total != 0 || p.Items == nil {
		t.Errorf("q=who = %+v, want total 0 and an empty Items", p)
	}
	if p := list("?from=" + url.QueryEscape(seedTS.Format(time.RFC3339Nano)) + "&to=" + url.QueryEscape(seedTS.Add(time.Second).Format(time.RFC3339Nano))); p.Total != 2 {
		t.Errorf("time window = %+v, want both packets", p)
	}
	if p := list("?page=2&page_size=1"); p.Total != 2 || len(p.Items) != 1 || p.Items[0].Seq != 2 || p.Page != 2 {
		t.Errorf("page 2 of size 1 = %+v", p)
	}
}

func TestListPacketsRejectsInvalidParameters(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedAPICapture(t, st, model.StatusCompleted)
	h := api.Routes()
	for _, query := range []string{"page=0", "page_size=1001", "port=70000", "src_port=-1", "from=yesterday"} {
		wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/"+id(c.ID)+"/packets?"+query), http.StatusBadRequest, "bad_request")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/packets"), http.StatusNotFound, "not_found")
}

func TestGetPacket(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedAPICapture(t, st, model.StatusCompleted)
	h := api.Routes()

	res := call(t, h, http.MethodGet, "/api/v1/captures/"+id(c.ID)+"/packets")
	var list struct {
		Items []struct {
			ID int64 `json:"id"`
		} `json:"items"`
	}
	decode(t, res, &list)

	res = call(t, h, http.MethodGet, "/api/v1/packets/"+id(list.Items[0].ID))
	var got struct {
		Seq  int64 `json:"seq"`
		Tree struct {
			Name string `json:"name"`
		} `json:"tree"`
		RawHex    string `json:"raw_hex"`
		RawBase64 string `json:"raw_base64"`
	}
	decode(t, res, &got)
	if res.status != http.StatusOK || got.Seq != 1 || got.Tree.Name != "frame" || got.RawHex != "dead" || got.RawBase64 != base64.StdEncoding.EncodeToString([]byte{0xde, 0xad}) {
		t.Errorf("packet detail = %d %+v", res.status, got)
	}

	wantError(t, call(t, h, http.MethodGet, "/api/v1/packets/abc"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/packets/999"), http.StatusNotFound, "not_found")
}

func TestStatsEndpoints(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedAPICapture(t, st, model.StatusCompleted)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/stats/"

	var protocols struct {
		Items []model.ProtocolStat `json:"items"`
	}
	decode(t, call(t, h, http.MethodGet, base+"protocols"), &protocols)
	if len(protocols.Items) != 2 || protocols.Items[0].Name != "DNS" {
		t.Errorf("protocols = %+v", protocols)
	}

	var endpoints model.EndpointStats
	decode(t, call(t, h, http.MethodGet, base+"endpoints"), &endpoints)
	if endpoints.Total != 3 || len(endpoints.Items) != 3 || endpoints.Items[0].IP != "10.0.0.1" || endpoints.Items[0].Packets != 2 || endpoints.Items[0].Bytes != 400 {
		t.Errorf("endpoints = %+v", endpoints)
	}
	endpoints = model.EndpointStats{}
	decode(t, call(t, h, http.MethodGet, base+"endpoints?by=bytes&limit=1"), &endpoints)
	if len(endpoints.Items) != 1 || endpoints.Total != 3 {
		t.Errorf("endpoints by=bytes limit=1 = %+v, want one item and total 3", endpoints)
	}

	var conversations struct {
		Items []model.ConversationStat `json:"items"`
	}
	decode(t, call(t, h, http.MethodGet, base+"conversations"), &conversations)
	if len(conversations.Items) != 2 || conversations.Items[0].Transport != "TCP" || conversations.Items[0].Packets != 1 {
		t.Errorf("conversations = %+v", conversations)
	}

	var timeline struct {
		BucketNS int64 `json:"bucket_ns"`
		Items    []struct {
			Packets int64 `json:"packets"`
		} `json:"items"`
	}
	decode(t, call(t, h, http.MethodGet, base+"timeline"), &timeline)
	// One second of traffic split into 120 buckets: each bucket is ceil(1e9 / 120) ns wide.
	if timeline.BucketNS != 8333334 || len(timeline.Items) != 120 || timeline.Items[0].Packets != 1 || timeline.Items[119].Packets != 1 || timeline.Items[1].Packets != 0 {
		t.Errorf("timeline = bucket_ns %d, %d items", timeline.BucketNS, len(timeline.Items))
	}

	for _, target := range []string{
		base + "endpoints?by=speed", base + "endpoints?limit=101", base + "endpoints?limit=0",
		base + "timeline?buckets=0", base + "timeline?buckets=1001",
	} {
		wantError(t, call(t, h, http.MethodGet, target), http.StatusBadRequest, "bad_request")
	}
	for _, name := range []string{"protocols", "endpoints", "conversations", "timeline"} {
		wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/stats/"+name), http.StatusNotFound, "not_found")
	}
}

func TestPanicReturnsJSON500(t *testing.T) {
	h := recoverPanics(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic("boom") }))
	res := call(t, h, http.MethodGet, "/api/v1/health")
	wantError(t, res, http.StatusInternalServerError, "internal")
	if strings.Contains(string(res.body["error"]), "boom") {
		t.Error("the panic value leaked to the client")
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/api/ -run .`

Expected: FAIL，编译错误 `undefined: New`、`undefined: recoverPanics`。

- [ ] **Step 3: 实现错误体、参数解析和中间件**

`internal/api/errors.go`：

```go
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/sre-zone/acapa/internal/store"
)

// Error is an API failure rendered as {"error":{"code":...,"message":...}}.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message)
}

func badRequest(format string, args ...any) *Error {
	return &Error{Status: http.StatusBadRequest, Code: "bad_request", Message: fmt.Sprintf(format, args...)}
}

func internal(err error) *Error {
	return &Error{Status: http.StatusInternalServerError, Code: "internal", Message: err.Error()}
}

type errorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type errorBody struct {
	Error errorDetail `json:"error"`
}

// writeError sends e as JSON. The message of a 5xx response is logged and replaced by a generic one.
func writeError(w http.ResponseWriter, r *http.Request, e *Error) {
	message := e.Message
	if e.Status >= http.StatusInternalServerError {
		slog.ErrorContext(r.Context(), "api error", "method", r.Method, "path", r.URL.Path, "err", e.Message)
		message = "internal server error"
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(errorBody{Error: errorDetail{Code: e.Code, Message: message}})
}

// storeError maps a storage error for the resource kind and id to an API error.
func storeError(err error, kind string, id int64) *Error {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return &Error{Status: http.StatusNotFound, Code: "not_found", Message: fmt.Sprintf("%s %d not found", kind, id)}
	case errors.Is(err, store.ErrBusy):
		return &Error{Status: http.StatusConflict, Code: "conflict", Message: fmt.Sprintf("%s %d is queued or processing", kind, id)}
	default:
		return internal(err)
	}
}

func methodNotAllowed(allow string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", allow)
		writeError(w, r, &Error{Status: http.StatusMethodNotAllowed, Code: "method_not_allowed", Message: fmt.Sprintf("method %s is not allowed", r.Method)})
	}
}

func notFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, r, &Error{Status: http.StatusNotFound, Code: "not_found", Message: "route not found"})
}
```

`internal/api/params.go`：

```go
package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func ptr[T any](v T) *T { return &v }

// pathID returns the positive integer in the named path segment.
func pathID(r *http.Request, name string) (int64, *Error) {
	raw := r.PathValue(name)
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, badRequest("invalid %s %q", name, raw)
	}
	return id, nil
}

// queryText returns a trimmed query parameter, or "" when absent.
func queryText(r *http.Request, key string) string {
	return strings.TrimSpace(r.URL.Query().Get(key))
}

// queryInt returns the query parameter as an integer in [min, max], or def when absent.
func queryInt(r *http.Request, key string, def, min, max int) (int, *Error) {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < min || n > max {
		return 0, badRequest("invalid %s %q", key, raw)
	}
	return n, nil
}

// queryPort returns the query parameter as a port number, or nil when absent.
func queryPort(r *http.Request, key string) (*uint16, *Error) {
	raw := queryText(r, key)
	if raw == "" {
		return nil, nil
	}
	n, err := strconv.ParseUint(raw, 10, 16)
	if err != nil {
		return nil, badRequest("invalid %s %q", key, raw)
	}
	return ptr(uint16(n)), nil
}

// queryTime returns the query parameter as Unix nanoseconds, or nil when absent.
// It accepts RFC 3339; a value without a zone is read as UTC.
func queryTime(r *http.Request, key string) (*int64, *Error) {
	raw := queryText(r, key)
	if raw == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		if t, err = time.Parse("2006-01-02T15:04:05.999999999", raw); err != nil {
			return nil, badRequest("invalid %s %q: want RFC 3339", key, raw)
		}
	}
	return ptr(t.UnixNano()), nil
}

// pagination returns page and page_size from the query, bounded by maxSize.
func pagination(r *http.Request, defSize, maxSize int) (int, int, *Error) {
	page, apiErr := queryInt(r, "page", 1, 1, 1<<30)
	if apiErr != nil {
		return 0, 0, apiErr
	}
	size, apiErr := queryInt(r, "page_size", defSize, 1, maxSize)
	if apiErr != nil {
		return 0, 0, apiErr
	}
	return page, size, nil
}

func sortBy(r *http.Request) (model.SortBy, *Error) {
	by := model.SortBy(queryText(r, "by"))
	if !by.Valid() {
		return "", badRequest("invalid by %q: want packets or bytes", by)
	}
	return by, nil
}
```

`internal/api/middleware.go`：

```go
package api

import (
	"log/slog"
	"net/http"
	"time"
)

// recoverPanics turns a panic in a handler into a JSON 500 instead of a dropped connection.
func recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				slog.ErrorContext(r.Context(), "panic serving request", "method", r.Method, "path", r.URL.Path, "panic", v)
				writeError(w, r, &Error{Status: http.StatusInternalServerError, Code: "internal", Message: "panic"})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

// requestLogger logs one line per request with its status and duration.
func requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		slog.InfoContext(r.Context(), "http request", "method", r.Method, "path", r.URL.Path, "status", rec.status,
			"duration_ms", time.Since(start).Milliseconds())
	})
}
```

- [ ] **Step 4: 实现路由与各接口**

`internal/api/api.go`：

```go
package api

import (
	"net/http"

	"github.com/sre-zone/acapa/internal/store"
)

type API struct {
	store *store.Store
}

// New creates the JSON API backed by st.
func New(st *store.Store) *API {
	return &API{store: st}
}

// Routes returns the handler for the API tree. Every response under /api/, including 404 and 405, is JSON.
func (a *API) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", a.health)
	mux.HandleFunc("GET /api/v1/captures", a.listCaptures)
	mux.HandleFunc("GET /api/v1/captures/{id}", a.getCapture)
	mux.HandleFunc("DELETE /api/v1/captures/{id}", a.deleteCapture)
	mux.HandleFunc("GET /api/v1/captures/{id}/packets", a.listPackets)
	mux.HandleFunc("GET /api/v1/packets/{id}", a.getPacket)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/protocols", a.protocolStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/endpoints", a.endpointStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/conversations", a.conversationStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/timeline", a.timelineStats)

	// Without a method-less twin, a wrong-method request would fall through to the catch-all 404.
	for path, allow := range map[string]string{
		"/api/v1/health":                            "GET",
		"/api/v1/captures":                          "GET",
		"/api/v1/captures/{id}":                     "GET, DELETE",
		"/api/v1/captures/{id}/packets":             "GET",
		"/api/v1/packets/{id}":                      "GET",
		"/api/v1/captures/{id}/stats/protocols":     "GET",
		"/api/v1/captures/{id}/stats/endpoints":     "GET",
		"/api/v1/captures/{id}/stats/conversations": "GET",
		"/api/v1/captures/{id}/stats/timeline":      "GET",
	} {
		mux.HandleFunc(path, methodNotAllowed(allow))
	}
	mux.HandleFunc("/api/", notFound)
	return recoverPanics(requestLogger(mux))
}
```

`internal/api/captures.go`：

```go
package api

import (
	"encoding/json"
	"net/http"

	"github.com/sre-zone/acapa/internal/model"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *API) health(w http.ResponseWriter, r *http.Request) {
	if err := a.store.Ping(r.Context()); err != nil {
		writeError(w, r, internal(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *API) listCaptures(w http.ResponseWriter, r *http.Request) {
	page, size, apiErr := pagination(r, 20, 100)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	status := model.CaptureStatus(queryText(r, "status"))
	if status != "" && !status.Valid() {
		writeError(w, r, badRequest("invalid status %q", status))
		return
	}
	result, err := a.store.ListCaptures(r.Context(), model.CaptureFilter{Q: queryText(r, "q"), Status: status, Page: page, PageSize: size})
	if err != nil {
		writeError(w, r, internal(err))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) getCapture(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	c, err := a.store.GetCapture(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (a *API) deleteCapture(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if err := a.store.DeleteCapture(r.Context(), captureID); err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
```

`internal/api/packets.go`：

```go
package api

import (
	"net/http"

	"github.com/sre-zone/acapa/internal/model"
)

func (a *API) listPackets(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	f := model.PacketFilter{
		Protocol: queryText(r, "protocol"),
		IP:       queryText(r, "ip"),
		SrcIP:    queryText(r, "src_ip"),
		DstIP:    queryText(r, "dst_ip"),
		Q:        queryText(r, "q"),
	}
	if f.Port, apiErr = queryPort(r, "port"); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if f.SrcPort, apiErr = queryPort(r, "src_port"); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if f.DstPort, apiErr = queryPort(r, "dst_port"); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if f.FromTSNs, apiErr = queryTime(r, "from"); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if f.ToTSNs, apiErr = queryTime(r, "to"); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	if f.Page, f.PageSize, apiErr = pagination(r, 100, 1000); apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.ListPackets(r.Context(), captureID, f)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) getPacket(w http.ResponseWriter, r *http.Request) {
	packetID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	d, err := a.store.GetPacket(r.Context(), packetID)
	if err != nil {
		writeError(w, r, storeError(err, "packet", packetID))
		return
	}
	writeJSON(w, http.StatusOK, d)
}
```

`internal/api/stats.go`：

```go
package api

import (
	"net/http"
)

func (a *API) protocolStats(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	stats, err := a.store.ProtocolStats(r.Context(), captureID)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": stats})
}

func (a *API) endpointStats(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	by, apiErr := sortBy(r)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	limit, apiErr := queryInt(r, "limit", 20, 1, 100)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.EndpointStats(r.Context(), captureID, by, limit)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) conversationStats(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	by, apiErr := sortBy(r)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	limit, apiErr := queryInt(r, "limit", 20, 1, 100)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.ConversationStats(r.Context(), captureID, by, limit)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": result})
}

func (a *API) timelineStats(w http.ResponseWriter, r *http.Request) {
	captureID, apiErr := pathID(r, "id")
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	buckets, apiErr := queryInt(r, "buckets", 120, 1, 1000)
	if apiErr != nil {
		writeError(w, r, apiErr)
		return
	}
	result, err := a.store.Timeline(r.Context(), captureID, buckets)
	if err != nil {
		writeError(w, r, storeError(err, "capture", captureID))
		return
	}
	writeJSON(w, http.StatusOK, result)
}
```

- [ ] **Step 5: 运行测试，确认通过**

Run: `go test ./internal/api/ -run . -v`

Expected: PASS（12 个测试）。

- [ ] **Step 6: 静态检查**

Run: `gofmt -l ./internal ./cmd . && go vet ./...`

Expected: `gofmt` 无输出，`go vet` 无输出。

- [ ] **Step 7: 提交**

```bash
git add internal/api
git commit -m "feat: add JSON API for captures, packets and statistics"
```

### Task 9: `acapa serve` 命令与服务骨架

**Files:**
- Create: `internal/server/server.go`
- Create: `internal/server/server_test.go`
- Create: `cmd/serve.go`
- Create: `cmd/serve_test.go`
- Modify: `cmd/root.go`（整体替换 `package cmd` 之后的内容）
- Modify: `main.go`（替换 `main` 函数）

**Interfaces:**
- Consumes: `api.New`、`api.Routes`（任务 8）；`store.Open`（任务 4）；`config.New`、`config.Load`、`config.Config`（任务 2）；`webui.Handler`（任务 1）。
- Produces:
  - `server.New(handler http.Handler) *Server`；`(*Server).Run(ctx context.Context, addr string) error`：阻塞到 `ctx` 取消，然后最多用 10 秒排空在途请求；监听失败返回错误
  - `cmd.Execute(ctx context.Context)`
  - 包内：`buildHandler(st *store.Store) http.Handler`、`bindServeFlags(v *viper.Viper, flags *pflag.FlagSet) error`、`runServe(ctx context.Context, v *viper.Viper, flags *pflag.FlagSet, configFile string) error`
  - CLI：`acapa serve`，flag 有 `--addr`、`--data-dir`、`--max-upload-size`，以及根命令的 `--config`

超时取值：读头 10 秒、空闲 120 秒、读和写各 1 小时。读写给到 1 小时是因为大文件在一次请求里流式读完，超时是绝对时限而不是空闲时限。“入库管线”计划处理上传时如果需要更严格的空闲超时，再在 handler 里逐次延长读截止时间。

- [ ] **Step 1: 写服务器的失败测试**

`internal/server/server_test.go`：

```go
package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// freeAddr reserves a loopback port and releases it so the server under test can bind it.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func TestRunServesUntilContextIsCancelled(t *testing.T) {
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	srv := New(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hello")
	}))

	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx, addr) }()

	var resp *http.Response
	var err error
	for i := 0; i < 100; i++ {
		resp, err = http.Get("http://" + addr)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("server did not answer: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello" {
		t.Errorf("body = %q, want hello", body)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run returned %v after cancellation, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
}

func TestRunReportsListenErrors(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	err = New(http.NotFoundHandler()).Run(context.Background(), ln.Addr().String())
	if err == nil {
		t.Fatal("Run on an occupied port succeeded, want error")
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

Run: `go test ./internal/server/ -run .`

Expected: FAIL，编译错误 `undefined: New`。

- [ ] **Step 3: 实现 HTTP 服务**

`internal/server/server.go`：

```go
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"
)

const (
	readHeaderTimeout = 10 * time.Second
	readWriteTimeout  = time.Hour
	idleTimeout       = 2 * time.Minute
	shutdownTimeout   = 10 * time.Second
)

type Server struct {
	Handler http.Handler
}

func New(handler http.Handler) *Server {
	return &Server{Handler: handler}
}

// Run serves until ctx is cancelled, then drains in-flight requests for up to ten seconds. A listen failure is returned.
func (s *Server) Run(ctx context.Context, addr string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readWriteTimeout,
		WriteTimeout:      readWriteTimeout,
		IdleTimeout:       idleTimeout,
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", addr, err)
	}
	slog.InfoContext(ctx, "acapa is listening", "addr", "http://"+ln.Addr().String())

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("http server: %w", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown http server: %w", err)
		}
		return nil
	}
}
```

- [ ] **Step 4: 运行服务器测试，确认通过**

Run: `go test ./internal/server/ -run . -v`

Expected: PASS（2 个测试）。

- [ ] **Step 5: 写命令的失败测试**

`cmd/serve_test.go`：

```go
package cmd

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/config"
	"github.com/sre-zone/acapa/internal/store"
)

// freeAddr reserves a loopback port and releases it so the server under test can bind it.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func TestBuildHandlerServesAPIAndKeepsErrorsInJSON(t *testing.T) {
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "acapa.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := httptest.NewServer(buildHandler(st))
	defer srv.Close()

	for path, want := range map[string]int{
		"/api/v1/health":   http.StatusOK,
		"/api/v1/captures": http.StatusOK,
		"/api/v1/nope":     http.StatusNotFound,
	} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s = %d, want %d; body %s", path, resp.StatusCode, want, body)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("GET %s Content-Type = %q, want application/json", path, ct)
		}
		if path == "/api/v1/captures" && !strings.Contains(string(body), `"items":[]`) {
			t.Errorf("GET %s body = %s, want an empty items array", path, body)
		}
	}
}

func TestServeFlagsOverrideEnvironment(t *testing.T) {
	t.Setenv("ACAPA_SERVER_ADDR", "0.0.0.0:9000")
	t.Setenv("ACAPA_DATA_DIR", "/from/env")
	t.Setenv("ACAPA_UPLOAD_MAX_SIZE", "1GiB")

	if err := serveCmd.Flags().Set("addr", "127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	v := config.New()
	if err := bindServeFlags(v, serveCmd.Flags()); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(v, "")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Addr != "127.0.0.1:1" {
		t.Errorf("Server.Addr = %q, want the flag value 127.0.0.1:1", cfg.Server.Addr)
	}
	if cfg.Data.Dir != "/from/env" {
		t.Errorf("Data.Dir = %q, want the env value /from/env", cfg.Data.Dir)
	}
	if cfg.Upload.MaxSize != 1<<30 {
		t.Errorf("Upload.MaxSize = %d, want the env value %d", cfg.Upload.MaxSize, 1<<30)
	}
}

func TestServeCommandRunsUntilCancelled(t *testing.T) {
	addr := freeAddr(t)
	dir := t.TempDir()
	if err := serveCmd.Flags().Set("addr", addr); err != nil {
		t.Fatal(err)
	}
	if err := serveCmd.Flags().Set("data-dir", dir); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runServe(ctx, config.New(), serveCmd.Flags(), "") }()

	base := "http://" + addr
	var resp *http.Response
	var err error
	for i := 0; i < 200; i++ {
		resp, err = http.Get(base + "/api/v1/health")
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("acapa serve did not answer at %s: %v", base, err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != `{"status":"ok"}`+"\n" {
		t.Errorf("health body = %q", body)
	}
	if _, err := os.Stat(filepath.Join(dir, "acapa.db")); err != nil {
		t.Errorf("database file was not created in the data directory: %v", err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("runServe returned %v after cancellation, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runServe did not return after cancellation")
	}
}
```

- [ ] **Step 6: 运行命令测试，确认失败**

Run: `go test ./cmd/ -run .`

Expected: FAIL，编译错误 `undefined: buildHandler`、`undefined: bindServeFlags`、`undefined: runServe`。

- [ ] **Step 7: 实现 `serve` 命令并更新根命令**

`cmd/serve.go`：

```go
package cmd

import (
	"context"
	"fmt"
	"net/http"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/sre-zone/acapa/internal/api"
	"github.com/sre-zone/acapa/internal/config"
	"github.com/sre-zone/acapa/internal/server"
	"github.com/sre-zone/acapa/internal/store"
	"github.com/sre-zone/acapa/internal/webui"
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the pcap analysis platform",
	RunE: func(cmd *cobra.Command, args []string) error {
		return runServe(cmd.Context(), v, cmd.Flags(), cfgFile)
	},
}

func init() {
	flags := serveCmd.Flags()
	flags.String("addr", "", "HTTP listen address (default 127.0.0.1:8080)")
	flags.String("data-dir", "", "data directory holding the database and uploads (default data)")
	flags.String("max-upload-size", "", "maximum size of one uploaded capture, e.g. 500MiB or 2GiB (default 2GiB)")
	rootCmd.AddCommand(serveCmd)
}

// bindServeFlags maps each serve flag onto its config key. A changed flag outranks environment and file values.
func bindServeFlags(v *viper.Viper, flags *pflag.FlagSet) error {
	for key, name := range map[string]string{
		"server.addr":     "addr",
		"data.dir":        "data-dir",
		"upload.max_size": "max-upload-size",
	} {
		if err := v.BindPFlag(key, flags.Lookup(name)); err != nil {
			return fmt.Errorf("bind --%s: %w", name, err)
		}
	}
	return nil
}

// runServe receives its context and flags as parameters instead of reading the serveCmd variable:
// serveCmd's initializer refers to this function, so referring back to serveCmd would be an initialization cycle.
func runServe(ctx context.Context, v *viper.Viper, flags *pflag.FlagSet, configFile string) error {
	if err := bindServeFlags(v, flags); err != nil {
		return err
	}
	cfg, err := config.Load(v, configFile)
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		return err
	}
	defer st.Close()
	return server.New(buildHandler(st)).Run(ctx, cfg.Server.Addr)
}

// buildHandler assembles the root handler: the JSON API under /api/ and the embedded web UI everywhere else.
func buildHandler(st *store.Store) http.Handler {
	root := http.NewServeMux()
	root.Handle("/api/", api.New(st).Routes())
	root.Handle("/", webui.Handler())
	return root
}
```

`cmd/root.go` 整体替换（许可头保留）：

```go
package cmd

import (
	"context"
	"os"

	"github.com/spf13/cobra"

	"github.com/sre-zone/acapa/internal/config"
)

var (
	cfgFile string
	v       = config.New()
)

var rootCmd = &cobra.Command{
	Use:   "acapa",
	Short: "Server-side pcap analysis platform",
	Long: `acapa parses uploaded pcap and pcapng captures into SQLite and exposes the
results through a JSON API and a web UI.

Start the platform with:
  acapa serve`,
	SilenceUsage: true,
}

// Execute runs the root command until it finishes or ctx is cancelled. It exits the process on failure.
func Execute(ctx context.Context) {
	if err := rootCmd.ExecuteContext(ctx); err != nil {
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default: ./acapa.yaml or $HOME/.acapa.yaml)")
}
```

`main.go` 的 `main` 函数替换为：

```go
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd.Execute(ctx)
}
```

并把 import 块改为：

```go
import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/sre-zone/acapa/cmd"
)
```

- [ ] **Step 8: 运行全部测试，确认通过**

Run: `go test ./... `

Expected: PASS，所有包 `ok`（`cmd` 包 3 个测试）。

- [ ] **Step 9: 启动真实的二进制做手工验证**

Run:

```bash
make build
tmp=$(mktemp -d)
./bin/acapa serve --data-dir "$tmp" &
pid=$!
sleep 1
curl -s http://127.0.0.1:8080/api/v1/health; echo
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/
kill -INT $pid; wait $pid; echo "exit=$?"
```

Expected:
- 第一条 `curl` 输出 `{"status":"ok"}`。
- 第二条 `curl` 输出 `503`（前端还没构建；前端计划完成后变成 200）。
- 最后一行 `exit=0`，进程日志里没有 panic。

- [ ] **Step 10: 提交**

```bash
git add cmd main.go internal/server
git commit -m "feat: add serve command with HTTP server"
```

## 收尾验证

全部任务完成后执行：

```bash
gofmt -l ./internal ./cmd . ; go vet ./... && make test
```

Expected: `gofmt` 和 `go vet` 无输出，`make test` 全部 `ok`。

## 执行后修订（2026-12-14）

执行过程中和最终评审后对计划的修订。代码以仓库为准。

- 任务 4：步骤 1 的 `go mod tidy` 在还没有代码 import 驱动时会把它从 go.mod 里删掉；在 `store.go` 写完后重跑同一条命令即可。
- 任务 8、9：测试文件各加了一个 `TestMain`，把 `log/slog` 的输出丢掉，否则请求日志会让测试输出变得嘈杂。`internal/server` 的测试文件在最终评审后同样加上了。
- 任务 9（最终评审的 Important）：补上 spec 第 4 节的数据目录布局。`config.Config` 新增 `UploadsDir()` 和 `TmpDir()`，`runServe` 在启动时创建数据目录及其下的 `uploads/`、`tmp/`。
- 最终评审后的其他修正：
  - `packets_capture_protocol` 索引改为 `(capture_id, protocol COLLATE NOCASE, seq)`。列表查询以 `ORDER BY seq` 结尾，不带 `seq` 的索引不会被选中，协议筛选原来走不到索引。
  - `Timeline` 在末尾时间早于起始时间时返回错误，不再 panic。
  - 迁移执行后检查数据库的版本是否比二进制新，是则拒绝启动。
  - 请求日志中间件移到 panic 恢复中间件的外层，panic 的请求也会留下访问日志。
  - `statusRecorder` 实现 `Unwrap`，`http.ResponseController` 能穿过中间件。
  - `recoverPanics` 对 `http.ErrAbortHandler` 重新 panic，遵守标准库的约定。
  - API 和静态资源的响应带上 `X-Content-Type-Options: nosniff`。
  - 内嵌目录里的点文件不再对外提供。
  - 配置包的测试在启动时清掉环境里的 `ACAPA_*` 变量，开发者的 shell 不会改变测试期望的默认值。
- 留给后续计划的事项：
  - spec 9.3 的 `protocol` 筛选是单值，10.3 的筛选栏却是多选。前端计划开始前要定下来：接受逗号分隔的多值，或由前端发多次请求。
  - spec 第 14 节的性能记录需要指定归属任务，建议放在入库管线之后。`ip`、`port` 这类 OR 条件用不上单列索引，需要实测；`ListCaptures` 的计数和分页是两条独立查询。
  - `Cache-Control`（`index.html` 不缓存、带哈希的资源长期缓存）由前端计划在确定资源命名后一并处理。
  - 入库管线需要留意：`writeProgress` 不检查影响行数；`FinishCapture` 对非终态返回普通错误；`DeleteCapture` 不是端到端原子的。
