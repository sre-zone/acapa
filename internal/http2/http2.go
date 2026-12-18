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
	"encoding/binary"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/http2/hpack"
)

const (
	ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

	frameData         = 0
	frameHeaders      = 1
	framePushPromise  = 5
	frameContinuation = 9

	flagEndStream  = 0x1
	flagEndHeaders = 0x4
	flagPadded     = 0x8
	flagPriority   = 0x20

	previewLimit = 256

	maxHeaderBlockBytes     = 64 << 10
	maxHeaderFields         = 512
	maxStreamsPerConnection = 4096
	maxBodyBytes            = 1 << 20
	maxTotalBodyBytes       = 8 << 20
	maxStreamHeaderBytes    = 64 << 10
	maxTotalHeaderBytes     = 512 << 10
)

// Transaction is one HTTP/2 request/response pair or partial exchange on a stream.
type Transaction struct {
	StreamID        uint32
	Method          string
	Scheme          string
	Authority       string
	Path            string
	StatusCode      int
	ContentType     string
	UserAgent       string
	RequestBodyLen  int
	ResponseBodyLen int
	RequestPreview  string
	ResponsePreview string
	Responded       bool

	RequestHeaders    map[string]string
	ResponseHeaders   map[string]string
	RequestBody       []byte
	ResponseBody      []byte
	RequestTruncated  bool
	ResponseTruncated bool
}

type streamState struct {
	t               Transaction
	requestSeen     bool
	responseSeen    bool
	reqEnded        bool
	respEnded       bool
	reqPreview      []byte
	respPreview     []byte
	reqHeaders      map[string]string
	respHeaders     map[string]string
	reqHeaderBytes  int
	respHeaderBytes int
	reqBody         []byte
	respBody        []byte
	reqTruncated    bool
	respTruncated   bool
}

type connectionParser struct {
	streams      map[uint32]*streamState
	clientDec    *hpack.Decoder
	serverDec    *hpack.Decoder
	clientPend   uint32
	serverPend   uint32
	clientBlock  []byte
	serverBlock  []byte
	clientEnd    bool
	serverEnd    bool
	clientBroken bool
	serverBroken bool
	bodyBytes    int
	headerBytes  int
}

func (p *connectionParser) stream(id uint32) *streamState {
	st := p.streams[id]
	if st == nil {
		if len(p.streams) >= maxStreamsPerConnection {
			return nil
		}
		st = &streamState{t: Transaction{StreamID: id}}
		p.streams[id] = st
	}
	return st
}

// StartsWithPreface reports whether the stream begins with the HTTP/2 client connection preface.
func StartsWithPreface(stream []byte) bool {
	return bytes.HasPrefix(stream, []byte(ClientPreface))
}

func headerFragment(payload []byte, flags byte) ([]byte, bool) {
	idx := 0
	pad := 0
	if flags&flagPadded != 0 {
		if len(payload) < 1 {
			return nil, false
		}
		pad = int(payload[0])
		idx = 1
	}
	if flags&flagPriority != 0 {
		if len(payload)-idx < 5 {
			return nil, false
		}
		idx += 5
	}
	if idx+pad > len(payload) {
		return nil, false
	}
	return payload[idx : len(payload)-pad], true
}

func dataPayload(payload []byte, flags byte) ([]byte, bool) {
	if flags&flagPadded == 0 {
		return payload, true
	}
	if len(payload) < 1 {
		return nil, false
	}
	pad := int(payload[0])
	if 1+pad > len(payload) {
		return nil, false
	}
	return payload[1 : len(payload)-pad], true
}

func (p *connectionParser) applyHeaders(request bool, streamID uint32, block []byte, endStream bool) {
	dec := p.serverDec
	if request {
		dec = p.clientDec
	}
	fields, err := dec.DecodeFull(block)
	if err != nil || len(fields) > maxHeaderFields {
		return
	}
	st := p.stream(streamID)
	if st == nil {
		return
	}
	for _, field := range fields {
		if !strings.HasPrefix(field.Name, ":") {
			p.addHeader(st, request, field.Name, field.Value)
		}
		switch field.Name {
		case ":method":
			if request {
				st.t.Method = field.Value
				st.requestSeen = true
			}
		case ":scheme":
			if request {
				st.t.Scheme = field.Value
			}
		case ":authority":
			if request {
				st.t.Authority = field.Value
			}
		case ":path":
			if request {
				st.t.Path = field.Value
			}
		case ":status":
			if !request {
				code, err := strconv.Atoi(field.Value)
				if err == nil {
					st.t.StatusCode = code
				}
				st.responseSeen = true
			}
		case "content-type":
			if !request && st.t.ContentType == "" {
				st.t.ContentType = field.Value
			}
		case "user-agent":
			if request && st.t.UserAgent == "" {
				st.t.UserAgent = field.Value
			}
		}
	}
	if request && endStream {
		st.requestSeen = true
		st.reqEnded = true
	}
	if !request {
		st.responseSeen = true
		if endStream {
			st.respEnded = true
		}
	}
}

func (p *connectionParser) addHeader(st *streamState, request bool, name, value string) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return
	}
	headers, used := &st.reqHeaders, &st.reqHeaderBytes
	if !request {
		headers, used = &st.respHeaders, &st.respHeaderBytes
	}
	if *headers == nil {
		*headers = map[string]string{}
	}
	add := len(name) + len(value) + 2
	sep := ""
	if old, ok := (*headers)[name]; ok {
		sep = ", "
		if name == "cookie" || name == "set-cookie" {
			sep = "; "
		}
		add = len(sep) + len(value)
		_ = old
	}
	if *used+add > maxStreamHeaderBytes || p.headerBytes+add > maxTotalHeaderBytes {
		return
	}
	if sep != "" {
		(*headers)[name] += sep + value
	} else {
		(*headers)[name] = value
	}
	*used += add
	p.headerBytes += add
}

func (p *connectionParser) appendBody(st *streamState, request bool, chunk []byte) {
	var (
		body      *[]byte
		truncated *bool
	)
	if request {
		body, truncated = &st.reqBody, &st.reqTruncated
	} else {
		body, truncated = &st.respBody, &st.respTruncated
	}
	if *truncated || len(chunk) == 0 {
		return
	}
	remainingStream := maxBodyBytes - len(*body)
	remainingTotal := maxTotalBodyBytes - p.bodyBytes
	remaining := remainingStream
	if remainingTotal < remaining {
		remaining = remainingTotal
	}
	if remaining < 0 {
		remaining = 0
	}
	if len(chunk) > remaining {
		if remaining > 0 {
			*body = append(*body, chunk[:remaining]...)
			p.bodyBytes += remaining
		}
		*truncated = true
		return
	}
	*body = append(*body, chunk...)
	p.bodyBytes += len(chunk)
}

func (p *connectionParser) parseDirection(data []byte, request bool) {
	off := 0
	for off+9 <= len(data) {
		length := int(data[off])<<16 | int(data[off+1])<<8 | int(data[off+2])
		typ := data[off+3]
		flags := data[off+4]
		streamID := binary.BigEndian.Uint32(data[off+5:off+9]) & 0x7fffffff
		off += 9
		if length > len(data)-off {
			if st := p.streams[streamID]; st != nil {
				if request {
					st.reqTruncated = true
				} else {
					st.respTruncated = true
				}
			}
			p.markDirectionBroken(request)
			break
		}
		payload := data[off : off+length]
		off += length
		switch typ {
		case frameHeaders:
			if streamID == 0 {
				continue
			}
			fragment, ok := headerFragment(payload, flags)
			if !ok || len(fragment) > maxHeaderBlockBytes {
				if request {
					p.clientPend, p.clientBlock, p.clientEnd = 0, nil, false
				} else {
					p.serverPend, p.serverBlock, p.serverEnd = 0, nil, false
				}
				continue
			}
			endStream := flags&flagEndStream != 0
			if flags&flagEndHeaders != 0 {
				p.applyHeaders(request, streamID, fragment, endStream)
				continue
			}
			if request {
				p.clientPend, p.clientBlock, p.clientEnd = streamID, append([]byte(nil), fragment...), endStream
			} else {
				p.serverPend, p.serverBlock, p.serverEnd = streamID, append([]byte(nil), fragment...), endStream
			}
		case frameContinuation:
			if request {
				if p.clientPend == 0 || p.clientPend != streamID {
					p.clientPend, p.clientBlock, p.clientEnd = 0, nil, false
					continue
				}
				if len(p.clientBlock)+len(payload) > maxHeaderBlockBytes {
					p.clientPend, p.clientBlock, p.clientEnd = 0, nil, false
					continue
				}
				p.clientBlock = append(p.clientBlock, payload...)
				if flags&flagEndHeaders != 0 {
					p.applyHeaders(true, p.clientPend, p.clientBlock, p.clientEnd)
					p.clientPend, p.clientBlock, p.clientEnd = 0, nil, false
				}
			} else {
				if p.serverPend == 0 || p.serverPend != streamID {
					p.serverPend, p.serverBlock, p.serverEnd = 0, nil, false
					continue
				}
				if len(p.serverBlock)+len(payload) > maxHeaderBlockBytes {
					p.serverPend, p.serverBlock, p.serverEnd = 0, nil, false
					continue
				}
				p.serverBlock = append(p.serverBlock, payload...)
				if flags&flagEndHeaders != 0 {
					p.applyHeaders(false, p.serverPend, p.serverBlock, p.serverEnd)
					p.serverPend, p.serverBlock, p.serverEnd = 0, nil, false
				}
			}
		case frameData:
			if streamID == 0 {
				continue
			}
			chunk, ok := dataPayload(payload, flags)
			if !ok {
				continue
			}
			st := p.stream(streamID)
			if st == nil {
				continue
			}
			if request {
				st.t.RequestBodyLen += len(chunk)
				st.reqPreview = appendPreview(st.reqPreview, chunk)
				p.appendBody(st, true, chunk)
				if flags&flagEndStream != 0 {
					st.requestSeen = true
					st.reqEnded = true
				}
			} else {
				st.t.ResponseBodyLen += len(chunk)
				st.respPreview = appendPreview(st.respPreview, chunk)
				p.appendBody(st, false, chunk)
				if flags&flagEndStream != 0 {
					st.responseSeen = true
					st.respEnded = true
				}
			}
		case framePushPromise:
			continue
		}
	}
	if off != len(data) {
		p.markDirectionBroken(request)
	}
}

func (p *connectionParser) markDirectionBroken(request bool) {
	if request {
		p.clientBroken = true
	} else {
		p.serverBroken = true
	}
}

func appendPreview(dst, data []byte) []byte {
	if len(dst) >= previewLimit {
		return dst
	}
	remaining := previewLimit - len(dst)
	if len(data) > remaining {
		data = data[:remaining]
	}
	return append(dst, data...)
}

func previewText(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	var b strings.Builder
	for _, c := range data {
		if c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c < 0x7f) {
			b.WriteByte(c)
		} else {
			b.WriteByte('.')
		}
	}
	return strings.TrimSpace(b.String())
}

// ParseConnection decodes HTTP/2 frames and HPACK headers from reassembled client and server streams of one connection.
func ParseConnection(clientStream, serverStream []byte) []Transaction {
	if !StartsWithPreface(clientStream) {
		return nil
	}
	p := &connectionParser{
		streams:   map[uint32]*streamState{},
		clientDec: hpack.NewDecoder(4096, nil),
		serverDec: hpack.NewDecoder(4096, nil),
	}
	p.parseDirection(clientStream[len(ClientPreface):], true)
	p.parseDirection(serverStream, false)
	ids := make([]uint32, 0, len(p.streams))
	for id, st := range p.streams {
		if !st.requestSeen && !st.responseSeen && st.t.RequestBodyLen == 0 && st.t.ResponseBodyLen == 0 {
			continue
		}
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	out := make([]Transaction, 0, len(ids))
	for _, id := range ids {
		st := p.streams[id]
		t := st.t
		t.Responded = st.requestSeen && st.responseSeen
		t.RequestPreview = previewText(st.reqPreview)
		t.ResponsePreview = previewText(st.respPreview)
		t.RequestHeaders = st.reqHeaders
		t.ResponseHeaders = st.respHeaders
		t.RequestBody = append([]byte(nil), st.reqBody...)
		t.ResponseBody = append([]byte(nil), st.respBody...)
		t.RequestTruncated = st.reqTruncated || (len(st.reqBody) > 0 && (!st.reqEnded || p.clientBroken))
		t.ResponseTruncated = st.respTruncated || (len(st.respBody) > 0 && (!st.respEnded || p.serverBroken))
		out = append(out, t)
	}
	return out
}
