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

package prototree

import (
	"fmt"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
)

func init() {
	decoders[LayerTypeHTTPRequest] = decodeHTTPRequest
	decoders[LayerTypeHTTPResponse] = decodeHTTPResponse
}

// httpHeaderFields maps a header name, in lower case, to the filter name of its field; other headers are unknown ones.
var httpHeaderFields = map[string]string{
	"authorization": "http.authorization", "proxy-authenticate": "http.proxy_authenticate",
	"proxy-authorization": "http.proxy_authorization", "www-authenticate": "http.www_authenticate",
	"content-type": "http.content_type", "content-length": "http.content_length_header",
	"content-encoding": "http.content_encoding", "transfer-encoding": "http.transfer_encoding", "upgrade": "http.upgrade",
	"user-agent": "http.user_agent", "host": "http.host", "range": "http.range", "content-range": "http.content_range",
	"connection": "http.connection", "cookie": "http.cookie", "accept": "http.accept", "accept-query": "http.accept_query",
	"referer": "http.referer", "accept-language": "http.accept_language", "accept-encoding": "http.accept_encoding",
	"date": "http.date", "cache-control": "http.cache_control", "server": "http.server", "location": "http.location",
	"sec-websocket-accept": "http.sec_websocket_accept", "sec-websocket-extensions": "http.sec_websocket_extensions",
	"sec-websocket-key": "http.sec_websocket_key", "sec-websocket-protocol": "http.sec_websocket_protocol",
	"sec-websocket-version": "http.sec_websocket_version", "set-cookie": "http.set_cookie",
	"last-modified": "http.last_modified", "x-forwarded-for": "http.x_forwarded_for", "http2-settings": "http.http2_settings",
}

func decodeHTTPRequest(b *builder) { decodeHTTP(b, false) }

func decodeHTTPResponse(b *builder) { decodeHTTP(b, true) }

func decodeHTTP(b *builder, response bool) {
	n := b.node
	start, ok := readHTTPStart(b.buf)
	if !ok || start.response != response {
		b.fail(0, "the first line is neither a request line nor a status line")
		return
	}
	if response {
		b.field(n, start.from[0], start.to[0]-start.from[0], "Response Version", "http.response.version", start.parts[0], start.parts[0])
		b.field(n, start.from[1], start.to[1]-start.from[1], "Status Code", "http.response.code", start.parts[1], start.parts[1])
		if start.parts[2] != "" {
			b.field(n, start.from[2], start.to[2]-start.from[2], "Response Phrase", "http.response.phrase", start.parts[2], start.parts[2])
		}
	} else {
		b.field(n, start.from[0], start.to[0]-start.from[0], "Request Method", "http.request.method", start.parts[0], start.parts[0])
		b.field(n, start.from[1], start.to[1]-start.from[1], "Request URI", "http.request.uri", start.parts[1], start.parts[1])
		b.field(n, start.from[2], start.to[2]-start.from[2], "Request Version", "http.request.version", start.parts[2], start.parts[2])
	}
	contentType, at := addHTTPHeaders(b, n, start.size)
	if at < len(b.buf) {
		body := b.buf[at:]
		plural := "s"
		if len(body) == 1 {
			plural = ""
		}
		b.field(n, at, len(body), "File Data", "http.file_data", blob(body), fmt.Sprintf("%d byte%s", len(body), plural))
	}
	if response {
		info := start.parts[0] + " " + start.parts[1]
		if start.parts[2] != "" {
			info += " " + start.parts[2]
		}
		if contentType != "" {
			info += " (" + contentType + ")"
		}
		n.Show = printable(info)
		return
	}
	n.Show = printable(strings.Join(start.parts[:], " "))
}

// addHTTPHeaders adds the header lines that start at at. It returns the value of the Content-Type header and where
// the message body starts: behind the empty line that ends the headers, or at the end of the message when the headers
// stop at a line that is not one.
func addHTTPHeaders(b *builder, n *model.Node, at int) (string, int) {
	var contentType string
	var last *model.Node
	var lastAt int
	for at < len(b.buf) {
		line, size, complete := httpLine(b.buf, at)
		if line == "" {
			if !complete {
				break
			}
			return contentType, at + size
		}
		if line[0] == ' ' || line[0] == '\t' {
			// A folded continuation of the header before it; RFC 9112 says not to send these any more.
			if last == nil {
				b.fail(at, "continuation line without a header")
				return contentType, len(b.buf)
			}
			last.Length = at + size - lastAt
			last.Value = printable(last.Value + " " + strings.Trim(line, " \t"))
			last.Show = last.Name + ": " + last.Value
			at += size
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 || strings.ContainsAny(line[:colon], " \t") {
			if !complete {
				// The capture ends inside a header line; show what there is of it.
				b.add(n, &model.Node{Name: line, Field: "http.unknown_header", Show: printable(line)}, at, size)
				break
			}
			b.fail(at, "the line is not a header: no name and colon")
			return contentType, len(b.buf)
		}
		name, value := line[:colon], strings.Trim(line[colon+1:], " \t")
		id, known := httpHeaderFields[strings.ToLower(name)]
		if !known {
			id = "http.unknown_header"
		}
		last, lastAt = b.add(n, &model.Node{Name: name, Field: id, Value: printable(value), Show: printable(line)}, at, size), at
		if strings.EqualFold(name, "content-type") {
			contentType = value
		}
		at += size
	}
	return contentType, at
}
