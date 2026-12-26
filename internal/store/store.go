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
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/sre-zone/acapa/internal/intel"
	"modernc.org/sqlite"
)

func init() {
	sqlite.MustRegisterDeterministicScalarFunction("acapa_ip_in_cidr", 2, ipInCIDR)
	sqlite.MustRegisterDeterministicScalarFunction("acapa_regexp", 2, regexMatches)
	sqlite.MustRegisterDeterministicScalarFunction("acapa_has_layer", 2, hasLayer)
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

func hasLayer(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
	layersText, ok := args[0].(string)
	if !ok {
		return int64(0), nil
	}
	layer, ok := args[1].(string)
	if !ok {
		return int64(0), nil
	}
	var layers []string
	if err := json.Unmarshal([]byte(layersText), &layers); err != nil {
		return int64(0), nil
	}
	for _, item := range layers {
		if strings.EqualFold(item, layer) || (strings.EqualFold(layer, "tls") && strings.HasPrefix(strings.ToLower(item), "tlsv")) {
			return int64(1), nil
		}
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
	// The threat intel libraries, read once from the library directory and shared by every capture's reports.
	intelMu sync.RWMutex
	intel   intel.Libraries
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
