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

// queryList returns a comma-separated query parameter as trimmed non-empty values.
func queryList(r *http.Request, key string) []string {
	var out []string
	for _, part := range strings.Split(r.URL.Query().Get(key), ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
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
