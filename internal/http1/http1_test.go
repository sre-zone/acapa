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

package http1

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"strconv"
	"strings"
	"testing"
)

func TestParseRequestAndResponseStreams(t *testing.T) {
	req := []byte("POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nContent-Length: 10\r\nUser-Agent: t/1\r\n\r\n{\"a\":\"bc\"}GET /next HTTP/1.1\r\nHost: example.com\r\n\r\n")
	reqs := ParseStream(req, true)
	if len(reqs) != 2 {
		t.Fatalf("requests = %d, want 2", len(reqs))
	}
	if !reqs[0].IsRequest || reqs[0].Method != "POST" || reqs[0].URI != "/submit" || reqs[0].Host != "example.com" ||
		reqs[0].ContentType != "application/json" || reqs[0].UserAgent != "t/1" || reqs[0].ContentLength != 10 ||
		string(reqs[0].Body) != `{"a":"bc"}` || reqs[0].BodyLen != 10 {
		t.Errorf("first request = %+v", reqs[0])
	}
	if reqs[0].Headers["host"] != "example.com" || reqs[0].Headers["content-type"] != "application/json" || reqs[0].Headers["user-agent"] != "t/1" {
		t.Errorf("request headers = %v", reqs[0].Headers)
	}
	if reqs[1].Method != "GET" || reqs[1].URI != "/next" || reqs[1].BodyLen != 0 || len(reqs[1].Body) != 0 {
		t.Errorf("second request = %+v", reqs[1])
	}

	resp := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhelloHTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nmiss")
	resps := ParseStream(resp, false)
	if len(resps) != 2 {
		t.Fatalf("responses = %d, want 2", len(resps))
	}
	if resps[0].StatusCode != 200 || resps[0].Reason != "OK" || resps[0].ContentType != "text/plain" ||
		string(resps[0].Body) != "hello" || resps[0].BodyLen != 5 {
		t.Errorf("first response = %+v", resps[0])
	}
	if resps[1].StatusCode != 404 || resps[1].Reason != "Not Found" || string(resps[1].Body) != "miss" {
		t.Errorf("second response = %+v", resps[1])
	}
}

func TestParseChunked(t *testing.T) {
	resp := []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: y\r\n\r\n")
	resps := ParseStream(resp, false)
	if len(resps) != 1 {
		t.Fatalf("responses = %d, want 1", len(resps))
	}
	if string(resps[0].Body) != "hello world" || resps[0].BodyLen != 11 {
		t.Errorf("chunked body = %q len %d", resps[0].Body, resps[0].BodyLen)
	}
}

func TestParseGzipAndDeflate(t *testing.T) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte("decompressed gzip body"))
	_ = zw.Close()
	resp := append([]byte("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: "+strconv.Itoa(gz.Len())+"\r\n\r\n"), gz.Bytes()...)
	resps := ParseStream(resp, false)
	if len(resps) != 1 || !resps[0].Decoded || string(resps[0].Body) != "decompressed gzip body" || resps[0].ContentLength != gz.Len() {
		t.Errorf("gzip response = %+v", resps)
	}

	var zb bytes.Buffer
	zw2 := zlib.NewWriter(&zb)
	_, _ = zw2.Write([]byte("decompressed deflate body"))
	_ = zw2.Close()
	resp = append([]byte("HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: "+strconv.Itoa(zb.Len())+"\r\n\r\n"), zb.Bytes()...)
	resps = ParseStream(resp, false)
	if len(resps) != 1 || !resps[0].Decoded || string(resps[0].Body) != "decompressed deflate body" {
		t.Errorf("deflate response = %+v", resps)
	}
}

func TestParseNoBodyStatusCloseDelimitedAndPartial(t *testing.T) {
	resps := ParseStream([]byte("HTTP/1.1 204 No Content\r\n\r\nHTTP/1.1 304 Not Modified\r\n\r\n"), false)
	if len(resps) != 2 || resps[0].StatusCode != 204 || resps[1].StatusCode != 304 || resps[0].BodyLen != 0 || resps[1].BodyLen != 0 {
		t.Errorf("no-body responses = %+v", resps)
	}
	closeDelimited := ParseStream([]byte("HTTP/1.1 200 OK\r\n\r\nbody until close"), false)
	if len(closeDelimited) != 1 || string(closeDelimited[0].Body) != "body until close" {
		t.Errorf("close-delimited response = %+v", closeDelimited)
	}
	partial := ParseStream([]byte("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"), false)
	if len(partial) != 1 || string(partial[0].Body) != "abc" {
		t.Errorf("partial response = %+v", partial)
	}
	if got := ParseStream([]byte("GET / HTTP/1.1\r\nHost: x\r\n"), true); len(got) != 0 {
		t.Errorf("incomplete request parsed as %+v", got)
	}
}

func TestParseZeroContentLengthResponses(t *testing.T) {
	stream := []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnext")
	resps := ParseStream(stream, false)
	if len(resps) != 2 || resps[0].BodyLen != 0 || string(resps[1].Body) != "next" {
		t.Fatalf("zero content-length responses = %+v", resps)
	}

	invalid := []byte("HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nmore")
	resps = ParseStream(invalid, false)
	if len(resps) != 2 || resps[0].BodyLen != 0 || string(resps[1].Body) != "more" {
		t.Fatalf("invalid content-length responses = %+v", resps)
	}
}

func TestParseResponsesRequestAware(t *testing.T) {
	stream := []byte("HTTP/1.1 200 OK\r\nContent-Length: 123\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok")
	resps := ParseStreamWithOptions(stream, false, ParseOptions{KeepBody: true, RequestMethods: []string{"HEAD", "GET"}})
	if len(resps) != 2 {
		t.Fatalf("responses = %d, want 2", len(resps))
	}
	if resps[0].StatusCode != 200 || resps[0].BodyLen != 0 || resps[0].Preview != "" || len(resps[0].Body) != 0 {
		t.Errorf("HEAD response = %+v", resps[0])
	}
	if resps[1].StatusCode != 201 || resps[1].BodyLen != 2 || string(resps[1].Body) != "ok" {
		t.Errorf("GET response = %+v", resps[1])
	}

	stream205 := []byte("HTTP/1.1 205 Reset Content\r\nContent-Length: 10\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	resps = ParseStreamWithOptions(stream205, false, ParseOptions{KeepBody: true, RequestMethods: []string{"GET", "GET"}})
	if len(resps) != 2 {
		t.Fatalf("responses after 205 = %d, want 2", len(resps))
	}
	if resps[0].StatusCode != 205 || resps[0].BodyLen != 0 || string(resps[1].Body) != "ok" {
		t.Errorf("205 responses = %+v", resps)
	}
}

func TestParseStreamCaps(t *testing.T) {
	stream := []byte("GET /1 HTTP/1.1\r\nHost: x\r\n\r\nGET /2 HTTP/1.1\r\nHost: x\r\n\r\nGET /3 HTTP/1.1\r\nHost: x\r\n\r\n")
	reqs := ParseStreamWithOptions(stream, true, ParseOptions{KeepBody: true, MaxMessages: 2})
	if len(reqs) != 2 || reqs[0].URI != "/1" || reqs[1].URI != "/2" {
		t.Fatalf("capped messages = %+v, want 2", reqs)
	}

	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(strings.Repeat("A", 100)))
	_ = zw.Close()
	one := append([]byte("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: "+strconv.Itoa(gz.Len())+"\r\n\r\n"), gz.Bytes()...)
	stream = append(append([]byte{}, one...), one...)
	resps := ParseStreamWithOptions(stream, false, ParseOptions{KeepBody: false, MaxDecodedBytes: 150})
	if len(resps) != 1 {
		t.Fatalf("decoded byte capped responses = %d, want 1", len(resps))
	}
	if resps[0].Body != nil || resps[0].BodyLen != 100 || resps[0].Preview != strings.Repeat("A", 100) || !resps[0].Decoded {
		t.Errorf("capped response = %+v", resps[0])
	}
}

func TestParseMarksTruncatedBodies(t *testing.T) {
	complete := []byte("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
	resps := ParseStream(complete, false)
	if len(resps) != 1 || resps[0].Truncated {
		t.Errorf("complete response = %+v, want Truncated false", resps)
	}

	big := bytes.Repeat([]byte("A"), maxBodyBytes+1)
	resp := append([]byte("HTTP/1.1 200 OK\r\nContent-Length: "+strconv.Itoa(len(big))+"\r\n\r\n"), big...)
	resps = ParseStream(resp, false)
	if len(resps) != 1 || !resps[0].Truncated || resps[0].BodyLen != maxBodyBytes {
		t.Errorf("oversized content-length response = %+v", resps)
	}

	partial := []byte("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")
	resps = ParseStream(partial, false)
	if len(resps) != 1 || !resps[0].Truncated {
		t.Errorf("incomplete content-length response = %+v, want Truncated true", resps)
	}

	var chunked bytes.Buffer
	chunked.WriteString("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
	chunked.WriteString(strconv.FormatInt(int64(len(big)), 16))
	chunked.WriteString("\r\n")
	chunked.Write(big)
	chunked.WriteString("\r\n0\r\n\r\n")
	resps = ParseStream(chunked.Bytes(), false)
	if len(resps) != 1 || !resps[0].Truncated || resps[0].BodyLen != maxBodyBytes {
		t.Errorf("oversized chunked response = %+v", resps)
	}

	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(big)
	_ = zw.Close()
	resp = append([]byte("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: "+strconv.Itoa(gz.Len())+"\r\n\r\n"), gz.Bytes()...)
	resps = ParseStream(resp, false)
	if len(resps) != 1 || !resps[0].Truncated || !resps[0].Decoded || resps[0].BodyLen != maxBodyBytes {
		t.Errorf("oversized gzip response = %+v", resps)
	}
}

func TestHelpersAndPreview(t *testing.T) {
	if !StartsWithRequest([]byte("GET / HTTP/1.1\r\n")) || !StartsWithResponse([]byte("HTTP/1.1 200")) {
		t.Error("HTTP start detection failed")
	}
	if StartsWithRequest([]byte("PRI * HTTP/2.0\r\n")) || StartsWithResponse([]byte("hello")) {
		t.Error("non-HTTP/1 start detected")
	}
	body := append([]byte("line\x00\xff "), bytes.Repeat([]byte("A"), 300)...)
	prev := Preview(body)
	if len(prev) != previewLimit || !strings.HasPrefix(prev, "line..") {
		t.Errorf("preview = %q len %d", prev, len(prev))
	}
	if len(Preview(nil)) != 0 {
		t.Error("empty preview not empty")
	}
}
