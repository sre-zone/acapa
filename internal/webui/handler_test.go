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
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("static responses must carry X-Content-Type-Options: nosniff")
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
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("the 503 page must carry X-Content-Type-Options: nosniff")
	}
}

func TestHandlerDoesNotServeDotFiles(t *testing.T) {
	fsys := fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<html>app</html>")},
		".gitkeep":   &fstest.MapFile{Data: []byte{}},
	}
	if rec := get(handler(fsys), "/.gitkeep"); rec.Code != http.StatusNotFound {
		t.Errorf("GET /.gitkeep = %d %q, want 404", rec.Code, rec.Body.String())
	}
}
