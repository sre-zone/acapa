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

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

func TestMain(m *testing.M) {
	// Tests that need an override set it with t.Setenv; start from a clean environment.
	for _, entry := range os.Environ() {
		if name, _, found := strings.Cut(entry, "="); found && strings.HasPrefix(name, "ACAPA_") {
			os.Unsetenv(name)
		}
	}
	os.Exit(m.Run())
}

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
	if want := filepath.Join("data", "uploads"); cfg.UploadsDir() != want {
		t.Errorf("UploadsDir() = %q, want %q", cfg.UploadsDir(), want)
	}
	if want := filepath.Join("data", "tmp"); cfg.TmpDir() != want {
		t.Errorf("TmpDir() = %q, want %q", cfg.TmpDir(), want)
	}
	if want := filepath.Join("data", "lib"); cfg.LibDir() != want {
		t.Errorf("LibDir() = %q, want %q", cfg.LibDir(), want)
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

func TestLoadFindsConfigFileInHome(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".acapa.yaml"), []byte("data:\n  dir: from-home\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Chdir(t.TempDir())

	cfg, err := Load(New(), "")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Data.Dir != "from-home" {
		t.Errorf("Data.Dir = %q, want from-home", cfg.Data.Dir)
	}
}
