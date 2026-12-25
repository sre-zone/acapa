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
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxHeaderBytes        = 64 << 10
	maxBodyBytes          = 1 << 20
	previewLimit          = 256
	escapedPreviewBytes   = 64
	maxMessagesPerStream  = 4096
	maxStreamDecodedBytes = 8 << 20
)

// ParseOptions controls memory bounds and request-aware response framing.
type ParseOptions struct {
	KeepBody        bool
	RequestMethods  []string
	MaxMessages     int
	MaxDecodedBytes int
}

var requestMethods = []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "PATCH ", "OPTIONS ", "CONNECT ", "TRACE "}

// Message is one parsed HTTP/1.x request or response from a reassembled TCP direction stream.
type Message struct {
	IsRequest       bool
	Method          string
	URI             string
	Version         string
	StatusCode      int
	Reason          string
	Host            string
	ContentType     string
	ContentEncoding string
	ContentLength   int
	UserAgent       string
	Headers         map[string]string
	Body            []byte
	BodyLen         int
	Preview         string
	Decoded         bool
	Truncated       bool
	// Incomplete says the data parsed ends inside the message, so bytes of its body are missing; Truncated also covers a body cut
	// by the size limit.
	Incomplete bool
	Start      int // offset of the first byte in the data the message was parsed from
	End        int // offset behind the last byte of the message, as far as the data reaches
	// Binary says the body is binary content. Preview is empty for it, unless the capture truncates the body: what it holds
	// of it is then written as it is.
	Binary bool
	// Head is the start line and the header lines of the message, one per line.
	Head string
}

// StartsWithRequest reports whether stream begins with an HTTP/1.x request line.
func StartsWithRequest(stream []byte) bool {
	return HasMethodPrefix(stream)
}

// StartsWithResponse reports whether stream begins with an HTTP/1.x response status line.
func StartsWithResponse(stream []byte) bool {
	return bytes.HasPrefix(stream, []byte("HTTP/1."))
}

func validVersion(s string) bool {
	return s == "HTTP/1.0" || s == "HTTP/1.1"
}

func parseHeaders(lines []string) map[string]string {
	headers := make(map[string]string, len(lines))
	for _, line := range lines {
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:colon]))
		if _, seen := headers[key]; seen {
			continue
		}
		headers[key] = strings.TrimSpace(line[colon+1:])
	}
	return headers
}

func parseStartLine(line string, msg *Message) bool {
	parts := strings.SplitN(line, " ", 3)
	if msg.IsRequest {
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || !validVersion(parts[2]) {
			return false
		}
		msg.Method, msg.URI, msg.Version = parts[0], parts[1], parts[2]
		return true
	}
	if len(parts) < 2 || !validVersion(parts[0]) {
		return false
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil || code < 100 || code > 599 {
		return false
	}
	msg.Version = parts[0]
	msg.StatusCode = code
	if len(parts) == 3 {
		msg.Reason = parts[2]
	}
	return true
}

func appendLimited(dst, src []byte, limit int) []byte {
	if len(dst) >= limit {
		return dst
	}
	room := limit - len(dst)
	if len(src) > room {
		src = src[:room]
	}
	return append(dst, src...)
}

func parseChunked(data []byte) (body []byte, consumed int, complete bool, truncated bool) {
	off := 0
	for {
		lineEnd := bytes.Index(data[off:], []byte("\r\n"))
		if lineEnd < 0 {
			return body, off, false, truncated
		}
		line := strings.TrimSpace(string(data[off : off+lineEnd]))
		if semi := strings.IndexByte(line, ';'); semi >= 0 {
			line = strings.TrimSpace(line[:semi])
		}
		size, err := strconv.ParseInt(line, 16, 64)
		if err != nil || size < 0 {
			return body, off, false, truncated
		}
		off += lineEnd + 2
		if size == 0 {
			if bytes.HasPrefix(data[off:], []byte("\r\n")) {
				return body, off + 2, true, truncated
			}
			if idx := bytes.Index(data[off:], []byte("\r\n\r\n")); idx >= 0 {
				return body, off + idx + 4, true, truncated
			}
			return body, len(data), false, truncated
		}
		if size > int64(len(data)-off) {
			if len(body)+len(data[off:]) > maxBodyBytes {
				truncated = true
			}
			body = appendLimited(body, data[off:], maxBodyBytes)
			return body, len(data), false, truncated
		}
		if len(body)+int(size) > maxBodyBytes {
			truncated = true
		}
		body = appendLimited(body, data[off:off+int(size)], maxBodyBytes)
		off += int(size)
		if off+2 > len(data) || data[off] != '\r' || data[off+1] != '\n' {
			return body, off, false, truncated
		}
		off += 2
	}
}

func readLimited(r io.Reader) ([]byte, bool, bool) {
	defer func() {
		if closer, ok := r.(io.Closer); ok {
			_ = closer.Close()
		}
	}()
	data, err := io.ReadAll(io.LimitReader(r, maxBodyBytes+1))
	if err != nil {
		return nil, false, false
	}
	if len(data) > maxBodyBytes {
		return data[:maxBodyBytes], true, true
	}
	return data, true, false
}

func decodeBody(raw []byte, contentEncoding string) ([]byte, bool, bool) {
	enc := strings.ToLower(strings.TrimSpace(contentEncoding))
	if enc == "" || enc == "identity" {
		return raw, false, false
	}
	if strings.Contains(enc, "gzip") {
		if zr, err := gzip.NewReader(bytes.NewReader(raw)); err == nil {
			if body, ok, truncated := readLimited(zr); ok {
				return body, true, truncated
			}
		}
		return raw, false, false
	}
	if strings.Contains(enc, "deflate") {
		if zr, err := zlib.NewReader(bytes.NewReader(raw)); err == nil {
			if body, ok, truncated := readLimited(zr); ok {
				return body, true, truncated
			}
		}
		if fr := flate.NewReader(bytes.NewReader(raw)); fr != nil {
			if body, ok, truncated := readLimited(fr); ok {
				return body, true, truncated
			}
		}
		return raw, false, false
	}
	return raw, false, false
}

// ParseStream parses consecutive HTTP/1.x messages from one direction of a reassembled TCP stream.
// It retains decoded bodies for each message.
func ParseStream(data []byte, isRequest bool) []Message {
	return ParseStreamWithOptions(data, isRequest, ParseOptions{KeepBody: true})
}

// ParseStreamWithOptions parses consecutive HTTP/1.x messages with memory caps and optional
// request-aware response framing.
func ParseStreamWithOptions(data []byte, isRequest bool, opts ParseOptions) []Message {
	maxMessages := opts.MaxMessages
	if maxMessages <= 0 {
		maxMessages = maxMessagesPerStream
	}
	maxDecoded := opts.MaxDecodedBytes
	if maxDecoded <= 0 {
		maxDecoded = maxStreamDecodedBytes
	}
	var out []Message
	decodedBytes := 0
	off := 0
	for off < len(data) {
		if len(out) >= maxMessages {
			break
		}
		for off+2 <= len(data) && data[off] == '\r' && data[off+1] == '\n' {
			off += 2
		}
		relEnd := bytes.Index(data[off:], []byte("\r\n\r\n"))
		if relEnd < 0 || relEnd > maxHeaderBytes {
			break
		}
		lines := strings.Split(string(data[off:off+relEnd]), "\r\n")
		if len(lines) == 0 {
			break
		}
		msg := Message{IsRequest: isRequest, Start: off}
		if !parseStartLine(lines[0], &msg) {
			break
		}
		headers := parseHeaders(lines[1:])
		msg.Headers = headers
		msg.Host = headers["host"]
		msg.ContentType = headers["content-type"]
		msg.ContentEncoding = headers["content-encoding"]
		msg.UserAgent = headers["user-agent"]
		rawLen, hasContentLength := headers["content-length"]
		if hasContentLength {
			if n, err := strconv.Atoi(rawLen); err == nil && n >= 0 {
				msg.ContentLength = n
			}
		}
		bodyStart := off + relEnd + 4
		if bodyStart > len(data) {
			break
		}
		msg.Head = strings.ReplaceAll(strings.TrimSuffix(string(data[off:bodyStart]), "\r\n\r\n"), "\r\n", "\n")
		if !isRequest && msg.StatusCode >= 100 && msg.StatusCode < 200 {
			off = bodyStart
			continue
		}
		method := ""
		if !isRequest && len(opts.RequestMethods) > len(out) {
			method = strings.ToUpper(opts.RequestMethods[len(out)])
		}
		noBody := !isRequest && (method == "HEAD" || msg.StatusCode == 204 || msg.StatusCode == 205 || msg.StatusCode == 304)
		remaining := data[bodyStart:]
		var (
			body      []byte
			next      int
			complete  = true
			truncated = false
		)
		chunked := strings.Contains(strings.ToLower(headers["transfer-encoding"]), "chunked")
		switch {
		case noBody:
			next = bodyStart
		case chunked:
			var consumed int
			body, consumed, complete, truncated = parseChunked(remaining)
			next = bodyStart + consumed
		case hasContentLength:
			if msg.ContentLength <= len(remaining) {
				if msg.ContentLength > maxBodyBytes {
					truncated = true
				}
				body = remaining[:msg.ContentLength]
				next = bodyStart + msg.ContentLength
			} else {
				body, next, complete = remaining, bodyStart, false
			}
			body = appendLimited(nil, body, maxBodyBytes)
		case !isRequest:
			if len(remaining) > maxBodyBytes {
				truncated = true
			}
			body = appendLimited(nil, remaining, maxBodyBytes)
			next = len(data)
		default:
			next = bodyStart
		}
		resumes := false
		if !complete {
			// A capture can lack bytes of the body with no gap in the sequence numbers to show for it. Where the next message
			// starts behind the bytes there are, the body ends there and the next message is read.
			if at := messageStartBehind(data[next:], isRequest); at >= 0 {
				if end := next + at - bodyStart; end < len(body) {
					body = body[:end]
				}
				next += at
				resumes = true
			} else {
				next = len(data)
			}
		}
		if len(body) > 0 && !isRequest {
			if decoded, ok, decTruncated := decodeBody(body, msg.ContentEncoding); ok {
				body = decoded
				msg.Decoded = true
				if decTruncated {
					truncated = true
				}
			}
		}
		if len(body) > maxBodyBytes {
			body = body[:maxBodyBytes]
		}
		if !complete {
			truncated = true
		}
		msg.Truncated = truncated
		msg.Incomplete = !complete
		if decodedBytes+len(body) > maxDecoded {
			break
		}
		decodedBytes += len(body)
		msg.End = next
		msg.BodyLen = len(body)
		msg.Preview, msg.Binary = bodyPreview(body, msg.ContentType, msg.Incomplete)
		if opts.KeepBody {
			msg.Body = append([]byte(nil), body...)
		}
		out = append(out, msg)
		if !complete && !resumes {
			break
		}
		off = next
	}
	return out
}

// bodyPreview is the preview of the bytes of a body that read as text. A body of binary content has none, unless the data
// parsed ends inside the body: the bytes there are then written as they are.
func bodyPreview(body []byte, contentType string, incomplete bool) (preview string, binary bool) {
	if len(body) == 0 {
		return "", false
	}
	if !textualContentType(contentType) && !readsAsText(body) {
		if !incomplete {
			return "", true
		}
		return escapedPreview(body), true
	}
	return Preview(body), false
}

// escapedPreview writes up to escapedPreviewBytes bytes with each byte outside the printable ASCII range, and the backslash,
// as \xNN.
func escapedPreview(data []byte) string {
	var b strings.Builder
	for _, c := range data[:min(len(data), escapedPreviewBytes)] {
		switch {
		case c == '\\':
			b.WriteString(`\\`)
		case c >= 0x20 && c < 0x7f:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, `\x%02x`, c)
		}
	}
	return b.String()
}

// textualContentType reports whether a Content-Type names text, whatever its character set.
func textualContentType(contentType string) bool {
	lower := strings.ToLower(contentType)
	for _, mark := range []string{"text/", "json", "xml", "javascript", "form-urlencoded", "charset="} {
		if strings.Contains(lower, mark) {
			return true
		}
	}
	return false
}

// readsAsText reports whether at least nine in ten of the first bytes are text: valid UTF-8 outside the control characters.
func readsAsText(data []byte) bool {
	sample := data[:min(len(data), previewLimit)]
	text := 0
	for i := 0; i < len(sample); {
		r, size := utf8.DecodeRune(sample[i:])
		if (r != utf8.RuneError || size > 1) && (r == '\t' || r == '\n' || r == '\r' || r >= 0x20 && r != 0x7f && (r < 0x80 || r > 0x9f)) {
			text += size
		}
		i += size
	}
	return text*10 >= len(sample)*9
}

// Preview returns a printable preview of up to 256 bytes of text, with a dot in place of each control character and each
// byte that is no character.
func Preview(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	data = data[:min(len(data), previewLimit)]
	var b strings.Builder
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		switch {
		case r == utf8.RuneError && size == 1, r < 0x20 && r != '\n' && r != '\r' && r != '\t', r >= 0x7f && r <= 0x9f:
			b.WriteByte('.')
		default:
			b.Write(data[i : i+size])
		}
		i += size
	}
	return strings.TrimSpace(b.String())
}
