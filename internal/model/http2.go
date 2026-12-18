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

package model

// HTTP2Transaction is one reconstructed HTTP/2 stream from plaintext h2c or TLS-decrypted h2 traffic.
type HTTP2Transaction struct {
	StreamID        uint32  `json:"stream_id"`
	ClientIP        string  `json:"client_ip"`
	ClientPort      *uint16 `json:"client_port"`
	ServerIP        string  `json:"server_ip"`
	ServerPort      *uint16 `json:"server_port"`
	Encrypted       bool    `json:"encrypted"`
	Method          string  `json:"method"`
	Scheme          string  `json:"scheme"`
	Authority       string  `json:"authority"`
	Path            string  `json:"path"`
	StatusCode      int     `json:"status_code"`
	ContentType     string  `json:"content_type"`
	UserAgent       string  `json:"user_agent"`
	RequestBodyLen  int     `json:"request_body_len"`
	ResponseBodyLen int     `json:"response_body_len"`
	RequestPreview  string  `json:"request_preview"`
	ResponsePreview string  `json:"response_preview"`
	Responded       bool    `json:"responded"`
}

// HTTP2Summary aggregates HTTP/2 transaction counts across a capture.
type HTTP2Summary struct {
	Total      int64 `json:"total"`
	Matched    int64 `json:"matched"`
	Incomplete int64 `json:"incomplete"`
	Encrypted  int64 `json:"encrypted"`
	Plaintext  int64 `json:"plaintext"`
	Status4xx  int64 `json:"status_4xx"`
	Status5xx  int64 `json:"status_5xx"`
}

// HTTP2Report lists reconstructed HTTP/2 transactions of a capture.
type HTTP2Report struct {
	Total   int64              `json:"total"`
	Items   []HTTP2Transaction `json:"items"`
	Summary HTTP2Summary       `json:"summary"`
}
