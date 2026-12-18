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

package testpackets

import (
	"bytes"
	"encoding/binary"

	"golang.org/x/net/http2/hpack"
)

// H2ClientPreface is the fixed HTTP/2 connection preface sent by clients.
const H2ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// H2Frame builds one HTTP/2 frame with a 9-byte header.
func H2Frame(typ, flags byte, streamID uint32, payload []byte) []byte {
	frame := make([]byte, 9+len(payload))
	frame[0] = byte(len(payload) >> 16)
	frame[1] = byte(len(payload) >> 8)
	frame[2] = byte(len(payload))
	frame[3] = typ
	frame[4] = flags
	binary.BigEndian.PutUint32(frame[5:9], streamID&0x7fffffff)
	copy(frame[9:], payload)
	return frame
}

// H2SettingsFrame returns an empty SETTINGS frame.
func H2SettingsFrame() []byte { return H2Frame(4, 0, 0, nil) }

// H2HeaderBlock encodes headers with HPACK using a fresh encoder.
func H2HeaderBlock(headers [][2]string) []byte {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	for _, h := range headers {
		if err := enc.WriteField(hpack.HeaderField{Name: h[0], Value: h[1]}); err != nil {
			panic(err)
		}
	}
	return buf.Bytes()
}

// H2HeadersFrame returns a HEADERS frame carrying the headers with END_HEADERS (and optional END_STREAM).
func H2HeadersFrame(streamID uint32, headers [][2]string, endStream bool) []byte {
	flags := byte(0x4)
	if endStream {
		flags |= 0x1
	}
	return H2Frame(1, flags, streamID, H2HeaderBlock(headers))
}

// H2ContinuationHeadersFrame returns a CONTINUATION frame with END_HEADERS carrying the remaining header block.
func H2ContinuationHeadersFrame(streamID uint32, headers [][2]string) []byte {
	return H2Frame(9, 0x4, streamID, H2HeaderBlock(headers))
}

// H2DataFrame returns a DATA frame with optional END_STREAM.
func H2DataFrame(streamID uint32, data []byte, endStream bool) []byte {
	flags := byte(0)
	if endStream {
		flags |= 0x1
	}
	return H2Frame(0, flags, streamID, data)
}

// H2PlainConnection builds a complete prior-knowledge h2c client/server stream pair for stream 1.
func H2PlainConnection(reqHeaders, respHeaders [][2]string, reqBody, respBody []byte) ([]byte, []byte) {
	client := append([]byte(H2ClientPreface), H2SettingsFrame()...)
	client = append(client, H2HeadersFrame(1, reqHeaders, len(reqBody) == 0)...)
	if len(reqBody) > 0 {
		client = append(client, H2DataFrame(1, reqBody, true)...)
	}
	server := append(H2SettingsFrame(), H2HeadersFrame(1, respHeaders, len(respBody) == 0)...)
	if len(respBody) > 0 {
		server = append(server, H2DataFrame(1, respBody, true)...)
	}
	return client, server
}
