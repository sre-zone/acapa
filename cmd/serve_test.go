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
package cmd

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/config"
	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/store"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestMain(m *testing.M) {
	// The request logger and the server write log lines; keep test output readable.
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	os.Exit(m.Run())
}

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
	dir := t.TempDir()
	uploads, tmp := filepath.Join(dir, "uploads"), filepath.Join(dir, "tmp")
	for _, d := range []string{uploads, tmp} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(buildHandler(st, ingest.New(st, uploads, tmp, 1<<20)))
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
	for _, name := range []string{"uploads", "tmp", "lib"} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || !info.IsDir() {
			t.Errorf("directory %s was not created in the data directory: %v", name, err)
		}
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

func TestServeLoadsIntelLibrariesOnStartup(t *testing.T) {
	addr := freeAddr(t)
	dir := t.TempDir()
	lib := filepath.Join(dir, "lib")
	if err := os.MkdirAll(lib, 0o755); err != nil {
		t.Fatal(err)
	}
	country := testpackets.BuildMMDB(4, "GeoLite2-Country", []testpackets.MMDBEntry{{
		Prefix: "203.0.113.0/24",
		Value:  map[string]any{"country": map[string]any{"iso_code": "US", "names": map[string]any{"en": "United States"}}},
	}})
	for name, data := range map[string][]byte{
		"GeoLite2-Country.mmdb": country,
		"all.php":               []byte("achillharpfestival.ie/wp-content/plugins/dbzytgojke/mail.php\n"),
		"GeoLite2-ASN.mmdb":     []byte("damaged"),
	} {
		if err := os.WriteFile(filepath.Join(lib, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := serveCmd.Flags().Set("addr", addr); err != nil {
		t.Fatal(err)
	}
	if err := serveCmd.Flags().Set("data-dir", dir); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runServe(ctx, config.New(), serveCmd.Flags(), "") }()

	base := "http://" + addr
	var resp *http.Response
	var err error
	for i := 0; i < 200; i++ {
		resp, err = http.Get(base + "/api/v1/intel/libraries")
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("acapa serve did not answer at %s: %v", base, err)
	}
	var status struct {
		Dir       string `json:"dir"`
		Libraries []struct {
			Name    string   `json:"name"`
			State   string   `json:"state"`
			Files   []string `json:"files"`
			Entries int64    `json:"entries"`
			Error   string   `json:"error"`
		} `json:"libraries"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	want := map[string]string{"country": "ready", "asn": "invalid", "ioc": "ready", "allowlist": "missing", "geoip": "missing"}
	entries := map[string]int64{}
	for _, state := range status.Libraries {
		if want[state.Name] != state.State {
			t.Errorf("library %s = %s (%q); want %s", state.Name, state.State, state.Error, want[state.Name])
		}
		entries[state.Name] = state.Entries
	}
	if status.Dir != lib {
		t.Errorf("libraries were read from %q; want %q", status.Dir, lib)
	}
	if entries["ioc"] != 3 {
		t.Errorf("IoC library holds %d indicators; want the host and the two URLs of the list line", entries["ioc"])
	}
}
