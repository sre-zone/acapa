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

package http2

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/net/http2/hpack"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestParseConnectionRequestResponse(t *testing.T) {
	client, server := testpackets.H2PlainConnection(
		[][2]string{
			{":method", "POST"},
			{":scheme", "https"},
			{":authority", "api.example.com"},
			{":path", "/v1/items?q=1"},
			{"user-agent", "acapa-test/1.0"},
			{"content-type", "application/json"},
		},
		[][2]string{
			{":status", "201"},
			{"content-type", "application/json"},
		},
		[]byte(`{"name":"widget"}`),
		[]byte(`{"id":7}`),
	)
	txs := ParseConnection(client, server)
	if len(txs) != 1 {
		t.Fatalf("got %d transactions, want 1", len(txs))
	}
	tx := txs[0]
	if tx.StreamID != 1 || tx.Method != "POST" || tx.Scheme != "https" || tx.Authority != "api.example.com" || tx.Path != "/v1/items?q=1" {
		t.Fatalf("unexpected request: %+v", tx)
	}
	if tx.StatusCode != 201 || tx.ContentType != "application/json" || tx.UserAgent != "acapa-test/1.0" {
		t.Fatalf("unexpected response metadata: %+v", tx)
	}
	if tx.RequestBodyLen != 17 || tx.ResponseBodyLen != 8 || !tx.Responded {
		t.Fatalf("unexpected body metrics: %+v", tx)
	}
	if tx.RequestPreview != `{"name":"widget"}` || tx.ResponsePreview != `{"id":7}` {
		t.Fatalf("unexpected previews: %q %q", tx.RequestPreview, tx.ResponsePreview)
	}
}

func TestParseConnectionContinuationAndPaddedFrames(t *testing.T) {
	var encBuf bytes.Buffer
	enc := hpack.NewEncoder(&encBuf)
	for _, f := range []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/split"},
		{Name: ":scheme", Value: "http"},
		{Name: ":authority", Value: "h2c.example"},
	} {
		if err := enc.WriteField(f); err != nil {
			t.Fatal(err)
		}
	}
	block := encBuf.Bytes()
	split := len(block) / 2
	hdrPayload := append([]byte{2, 0, 0, 0, 0, 1}, block[:split]...)
	hdrPayload = append(hdrPayload, 0, 0)
	headers := testpackets.H2Frame(1, 0x8|0x20, 1, hdrPayload)
	cont := testpackets.H2Frame(9, 0x4, 1, block[split:])
	data := testpackets.H2Frame(0, 0x8|0x1, 1, []byte{1, 'o', 'k', 0})

	var resp bytes.Buffer
	renc := hpack.NewEncoder(&resp)
	_ = renc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
	_ = renc.WriteField(hpack.HeaderField{Name: "content-type", Value: "text/plain"})
	server := append(testpackets.H2SettingsFrame(), testpackets.H2Frame(1, 0x4, 1, resp.Bytes())...)
	server = append(server, data...)

	client := append([]byte(testpackets.H2ClientPreface), headers...)
	client = append(client, cont...)
	txs := ParseConnection(client, server)
	if len(txs) != 1 {
		t.Fatalf("got %d transactions, want 1", len(txs))
	}
	tx := txs[0]
	if tx.Method != "GET" || tx.Path != "/split" || tx.Authority != "h2c.example" || tx.StatusCode != 200 {
		t.Fatalf("unexpected transaction: %+v", tx)
	}
	if tx.ResponseBodyLen != 2 || tx.ResponsePreview != "ok" {
		t.Fatalf("unexpected body: %+v", tx)
	}
}

func TestParseConnectionDynamicTableAcrossStreams(t *testing.T) {
	var encBuf bytes.Buffer
	enc := hpack.NewEncoder(&encBuf)
	write := func(values ...string) []byte {
		encBuf.Reset()
		for i := 0; i < len(values); i += 2 {
			if err := enc.WriteField(hpack.HeaderField{Name: values[i], Value: values[i+1]}); err != nil {
				t.Fatal(err)
			}
		}
		return append([]byte(nil), encBuf.Bytes()...)
	}
	var client bytes.Buffer
	client.WriteString(testpackets.H2ClientPreface)
	client.Write(testpackets.H2SettingsFrame())
	client.Write(testpackets.H2Frame(1, 0x4, 1, write(":method", "GET", ":scheme", "https", ":authority", "dyn.example", ":path", "/one", "user-agent", "agent-x")))
	client.Write(testpackets.H2Frame(1, 0x4, 3, write(":method", "GET", ":scheme", "https", ":authority", "dyn.example", ":path", "/two", "user-agent", "agent-x")))

	var server bytes.Buffer
	server.Write(testpackets.H2SettingsFrame())
	server.Write(testpackets.H2Frame(1, 0x4, 1, write(":status", "204")))
	server.Write(testpackets.H2Frame(1, 0x4, 3, write(":status", "200")))

	txs := ParseConnection(client.Bytes(), server.Bytes())
	if len(txs) != 2 {
		t.Fatalf("got %d transactions, want 2", len(txs))
	}
	if txs[0].StreamID != 1 || txs[0].Path != "/one" || txs[0].StatusCode != 204 || txs[0].UserAgent != "agent-x" {
		t.Fatalf("unexpected first transaction: %+v", txs[0])
	}
	if txs[1].StreamID != 3 || txs[1].Path != "/two" || txs[1].StatusCode != 200 || txs[1].UserAgent != "agent-x" {
		t.Fatalf("unexpected second transaction: %+v", txs[1])
	}
}

func TestParseConnectionPreviewSanitizedAndTruncated(t *testing.T) {
	body := append([]byte("line\x00\xff"), bytes.Repeat([]byte("A"), 400)...)
	client, server := testpackets.H2PlainConnection(
		[][2]string{{":method", "PUT"}, {":scheme", "http"}, {":authority", "a"}, {":path", "/blob"}},
		[][2]string{{":status", "200"}},
		nil, body,
	)
	txs := ParseConnection(client, server)
	if len(txs) != 1 {
		t.Fatalf("got %d transactions, want 1", len(txs))
	}
	if txs[0].ResponseBodyLen != len(body) {
		t.Fatalf("body len = %d, want %d", txs[0].ResponseBodyLen, len(body))
	}
	if len(txs[0].ResponsePreview) != previewLimit {
		t.Fatalf("preview len = %d, want %d", len(txs[0].ResponsePreview), previewLimit)
	}
	if !strings.HasPrefix(txs[0].ResponsePreview, "line..") {
		t.Fatalf("preview not sanitized: %q", txs[0].ResponsePreview[:20])
	}
}

func TestParseConnectionRequestOnlyAndInvalidPreface(t *testing.T) {
	client := append([]byte(testpackets.H2ClientPreface), testpackets.H2SettingsFrame()...)
	client = append(client, testpackets.H2HeadersFrame(5, [][2]string{
		{":method", "DELETE"}, {":scheme", "http"}, {":authority", "a"}, {":path", "/x"},
	}, true)...)
	txs := ParseConnection(client, nil)
	if len(txs) != 1 || txs[0].Responded || txs[0].StatusCode != 0 || txs[0].Method != "DELETE" {
		t.Fatalf("unexpected transaction: %+v", txs)
	}
	if got := ParseConnection([]byte("GET / HTTP/1.1\r\n\r\n"), nil); len(got) != 0 {
		t.Fatalf("non-HTTP/2 stream parsed %d transactions", len(got))
	}
}

func TestParseConnectionResourceCaps(t *testing.T) {
	t.Run("too many header fields", func(t *testing.T) {
		headers := [][2]string{
			{":method", "GET"}, {":scheme", "http"}, {":authority", "a"}, {":path", "/many"},
		}
		for len(headers) <= maxHeaderFields {
			headers = append(headers, [2]string{"x-pad", "v"})
		}
		client := append([]byte(testpackets.H2ClientPreface), testpackets.H2SettingsFrame()...)
		client = append(client, testpackets.H2HeadersFrame(1, headers, true)...)
		if txs := ParseConnection(client, nil); len(txs) != 0 {
			t.Fatalf("got %d transactions, want 0", len(txs))
		}
	})

	t.Run("oversized header block", func(t *testing.T) {
		block := oversizedHeaderBlock("/big")
		client := append([]byte(testpackets.H2ClientPreface), testpackets.H2SettingsFrame()...)
		client = append(client, testpackets.H2Frame(1, 0x4|0x1, 1, block)...)
		if txs := ParseConnection(client, nil); len(txs) != 0 {
			t.Fatalf("single oversized HEADERS got %d transactions, want 0", len(txs))
		}
	})

	t.Run("oversized continuation accumulation", func(t *testing.T) {
		block := oversizedHeaderBlock("/split-big")
		split := len(block) / 2
		var client bytes.Buffer
		client.WriteString(testpackets.H2ClientPreface)
		client.Write(testpackets.H2SettingsFrame())
		client.Write(testpackets.H2Frame(1, 0, 1, block[:split]))
		client.Write(testpackets.H2Frame(9, 0x4, 1, block[split:]))
		if txs := ParseConnection(client.Bytes(), nil); len(txs) != 0 {
			t.Fatalf("oversized CONTINUATION block got %d transactions, want 0", len(txs))
		}
	})

	t.Run("max streams per connection", func(t *testing.T) {
		var client bytes.Buffer
		client.WriteString(testpackets.H2ClientPreface)
		client.Write(testpackets.H2SettingsFrame())
		headers := [][2]string{
			{":method", "GET"}, {":scheme", "http"}, {":authority", "a"}, {":path", "/many"},
		}
		for i := 0; i < maxStreamsPerConnection+8; i++ {
			id := uint32(i*2 + 1)
			client.Write(testpackets.H2HeadersFrame(id, headers, false))
			client.Write(testpackets.H2DataFrame(id, []byte("x"), true))
		}
		txs := ParseConnection(client.Bytes(), nil)
		if len(txs) != maxStreamsPerConnection {
			t.Fatalf("got %d transactions, want %d", len(txs), maxStreamsPerConnection)
		}
		lastID := uint32((maxStreamsPerConnection-1)*2 + 1)
		if txs[0].StreamID != 1 || txs[len(txs)-1].StreamID != lastID {
			t.Fatalf("unexpected stream range: first=%d last=%d", txs[0].StreamID, txs[len(txs)-1].StreamID)
		}
	})
}

func TestParseConnectionResponseOnly(t *testing.T) {
	server := append(testpackets.H2SettingsFrame(), testpackets.H2HeadersFrame(1, [][2]string{
		{":status", "200"}, {"content-type", "text/plain"},
	}, false)...)
	server = append(server, testpackets.H2DataFrame(1, []byte("hello"), true)...)
	txs := ParseConnection([]byte(testpackets.H2ClientPreface), server)
	if len(txs) != 1 {
		t.Fatalf("got %d transactions, want 1", len(txs))
	}
	tx := txs[0]
	if tx.Method != "" || tx.Responded || tx.StatusCode != 200 || tx.ResponseBodyLen != 5 || tx.ResponsePreview != "hello" {
		t.Fatalf("unexpected response-only transaction: %+v", tx)
	}
}

func TestParseConnectionMultiDataFrames(t *testing.T) {
	var client bytes.Buffer
	client.WriteString(testpackets.H2ClientPreface)
	client.Write(testpackets.H2SettingsFrame())
	client.Write(testpackets.H2HeadersFrame(1, [][2]string{
		{":method", "POST"}, {":scheme", "http"}, {":authority", "a"}, {":path", "/multi"},
	}, false))
	client.Write(testpackets.H2DataFrame(1, []byte("abc\x00"), false))
	client.Write(testpackets.H2DataFrame(1, []byte("def"), true))

	var server bytes.Buffer
	server.Write(testpackets.H2SettingsFrame())
	server.Write(testpackets.H2HeadersFrame(1, [][2]string{{":status", "200"}}, false))
	server.Write(testpackets.H2DataFrame(1, []byte("hel\x01"), false))
	server.Write(testpackets.H2DataFrame(1, []byte("lo"), true))

	txs := ParseConnection(client.Bytes(), server.Bytes())
	if len(txs) != 1 {
		t.Fatalf("got %d transactions, want 1", len(txs))
	}
	tx := txs[0]
	if tx.RequestBodyLen != 7 || tx.ResponseBodyLen != 6 || tx.RequestPreview != "abc.def" ||
		tx.ResponsePreview != "hel.lo" || !tx.Responded {
		t.Fatalf("unexpected multi-DATA transaction: %+v", tx)
	}
}

func appendHPACKString(dst []byte, s string) []byte {
	n := len(s)
	if n < 127 {
		dst = append(dst, byte(n))
	} else {
		dst = append(dst, 127)
		n -= 127
		for n >= 128 {
			dst = append(dst, byte(n%128|0x80))
			n /= 128
		}
		dst = append(dst, byte(n))
	}
	return append(dst, s...)
}

func oversizedHeaderBlock(path string) []byte {
	block := testpackets.H2HeaderBlock([][2]string{
		{":method", "GET"}, {":scheme", "http"}, {":authority", "a"}, {":path", path},
	})
	block = append(block, 0x00) // literal header field without indexing, new name
	block = appendHPACKString(block, "x-big")
	block = appendHPACKString(block, strings.Repeat("a", maxHeaderBlockBytes+1))
	return block
}

func TestParseConnectionForensicsHeadersAndBodies(t *testing.T) {
	client, server := testpackets.H2PlainConnection(
		[][2]string{
			{":method", "POST"}, {":scheme", "https"}, {":authority", "secure.example"}, {":path", "/login?token=qtoken"},
			{"authorization", "Basic YWxpY2U6c2VjcmV0"}, {"cookie", "session=cookie-123"},
			{"x-api-key", "api-key-456"}, {"content-type", "application/json"}, {"user-agent", "forensics/1.0"},
		},
		[][2]string{
			{":status", "200"}, {"content-type", "application/octet-stream"},
			{"set-cookie", "sid=set-123; HttpOnly"}, {"content-disposition", `attachment; filename="payload.exe"`},
		},
		[]byte(`{"username":"alice","password":"hunter2"}`),
		[]byte("MZfakeh2file"),
	)
	txs := ParseConnection(client, server)
	if len(txs) != 1 {
		t.Fatalf("got %d transactions, want 1", len(txs))
	}
	tx := txs[0]
	if tx.RequestHeaders["authorization"] != "Basic YWxpY2U6c2VjcmV0" || tx.RequestHeaders["cookie"] != "session=cookie-123" ||
		tx.RequestHeaders["x-api-key"] != "api-key-456" || tx.RequestHeaders["content-type"] != "application/json" {
		t.Errorf("request headers = %+v", tx.RequestHeaders)
	}
	if tx.ResponseHeaders["set-cookie"] != "sid=set-123; HttpOnly" ||
		tx.ResponseHeaders["content-disposition"] != `attachment; filename="payload.exe"` {
		t.Errorf("response headers = %+v", tx.ResponseHeaders)
	}
	if string(tx.RequestBody) != `{"username":"alice","password":"hunter2"}` || string(tx.ResponseBody) != "MZfakeh2file" {
		t.Errorf("bodies = req %q resp %q", tx.RequestBody, tx.ResponseBody)
	}
	if tx.RequestTruncated || tx.ResponseTruncated {
		t.Errorf("unexpected truncation: %+v", tx)
	}
}

func TestParseConnectionBodyCaps(t *testing.T) {
	body := append([]byte("prefix-"), bytes.Repeat([]byte("A"), maxBodyBytes+10)...)
	client, server := testpackets.H2PlainConnection(
		[][2]string{{":method", "POST"}, {":scheme", "http"}, {":authority", "a"}, {":path", "/large"}},
		[][2]string{{":status", "200"}, {"content-type", "application/octet-stream"}},
		[]byte("small-request"),
		body,
	)
	txs := ParseConnection(client, server)
	if len(txs) != 1 {
		t.Fatalf("got %d transactions, want 1", len(txs))
	}
	tx := txs[0]
	if tx.ResponseBodyLen != len(body) || len(tx.ResponseBody) != maxBodyBytes || !tx.ResponseTruncated {
		t.Errorf("large response body = len %d stored %d truncated %v", tx.ResponseBodyLen, len(tx.ResponseBody), tx.ResponseTruncated)
	}
	if string(tx.RequestBody) != "small-request" || tx.RequestTruncated || len(tx.RequestHeaders) != 0 {
		t.Errorf("small request body = %q truncated %v", tx.RequestBody, tx.RequestTruncated)
	}
}

func TestParseConnectionIncompleteStreamsTruncated(t *testing.T) {
	respHeaders := [][2]string{{":status", "200"}, {"content-type", "application/octet-stream"}}
	t.Run("response without END_STREAM", func(t *testing.T) {
		server := append(testpackets.H2SettingsFrame(), testpackets.H2HeadersFrame(1, respHeaders, false)...)
		server = append(server, testpackets.H2DataFrame(1, []byte("partial"), false)...)
		txs := ParseConnection([]byte(testpackets.H2ClientPreface), server)
		if len(txs) != 1 || !txs[0].ResponseTruncated {
			t.Fatalf("response without END_STREAM = %+v, want truncated", txs)
		}
	})
	t.Run("response cut mid DATA frame", func(t *testing.T) {
		data := testpackets.H2DataFrame(1, []byte("partial-payload"), true)
		server := append(testpackets.H2SettingsFrame(), testpackets.H2HeadersFrame(1, respHeaders, false)...)
		server = append(server, data[:len(data)-4]...)
		txs := ParseConnection([]byte(testpackets.H2ClientPreface), server)
		if len(txs) != 1 || !txs[0].ResponseTruncated {
			t.Fatalf("response cut mid frame = %+v, want truncated", txs)
		}
	})
	t.Run("completed stream unaffected by later cut stream", func(t *testing.T) {
		var server bytes.Buffer
		server.Write(testpackets.H2SettingsFrame())
		server.Write(testpackets.H2HeadersFrame(1, respHeaders, false))
		server.Write(testpackets.H2DataFrame(1, []byte("complete"), true))
		server.Write(testpackets.H2HeadersFrame(3, respHeaders, false))
		cut := testpackets.H2DataFrame(3, []byte("partial-payload"), true)
		server.Write(cut[:len(cut)-4])
		txs := ParseConnection([]byte(testpackets.H2ClientPreface), server.Bytes())
		if len(txs) != 2 {
			t.Fatalf("got %d transactions, want 2", len(txs))
		}
		if txs[0].StreamID != 1 || txs[0].ResponseTruncated {
			t.Errorf("completed stream = %+v, want not truncated", txs[0])
		}
		if txs[1].StreamID != 3 || !txs[1].ResponseTruncated {
			t.Errorf("cut stream = %+v, want truncated", txs[1])
		}
	})
	t.Run("request without END_STREAM", func(t *testing.T) {
		client := append([]byte(testpackets.H2ClientPreface), testpackets.H2SettingsFrame()...)
		client = append(client, testpackets.H2HeadersFrame(1, [][2]string{
			{":method", "POST"}, {":scheme", "http"}, {":authority", "a"}, {":path", "/up"},
		}, false)...)
		client = append(client, testpackets.H2DataFrame(1, []byte("unterminated"), false)...)
		txs := ParseConnection(client, nil)
		if len(txs) != 1 || !txs[0].RequestTruncated || txs[0].ResponseTruncated {
			t.Fatalf("request without END_STREAM = %+v, want request truncated only", txs)
		}
	})
}

func TestParseConnectionHeaderByteCap(t *testing.T) {
	big := strings.Repeat("b", 30<<10)
	var server bytes.Buffer
	server.Write(testpackets.H2SettingsFrame())
	for i := 0; i < 4; i++ {
		server.Write(testpackets.H2HeadersFrame(1, [][2]string{{":status", "200"}, {"x-big", big}}, i == 3))
	}
	txs := ParseConnection([]byte(testpackets.H2ClientPreface), server.Bytes())
	if len(txs) != 1 {
		t.Fatalf("got %d transactions, want 1", len(txs))
	}
	got := len(txs[0].ResponseHeaders["x-big"])
	if got == 0 {
		t.Fatalf("expected first header value retained")
	}
	if got > maxStreamHeaderBytes {
		t.Fatalf("retained header bytes = %d, want <= %d", got, maxStreamHeaderBytes)
	}
	if got >= 3*len(big) {
		t.Fatalf("retained header bytes = %d, expected cap to drop repeated values", got)
	}
}
