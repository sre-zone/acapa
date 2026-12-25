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

// DNSMessage is one DNS query or response message extracted from a packet.
type DNSMessage struct {
	Seq        int64    `json:"seq"`
	TSNs       int64    `json:"ts_ns"`
	SrcIP      string   `json:"src_ip"`
	DstIP      string   `json:"dst_ip"`
	ID         uint16   `json:"id"`
	IsResponse bool     `json:"is_response"`
	QName      string   `json:"qname"`
	QType      string   `json:"qtype"`
	RCode      string   `json:"rcode"`
	Answers    []string `json:"answers"`
}

// DNSTransaction pairs a DNS query with its response (or leaves one side missing).
type DNSTransaction struct {
	ID          uint16    `json:"id"`
	ClientIP    string    `json:"client_ip"`
	ServerIP    string    `json:"server_ip"`
	QName       string    `json:"qname"`
	QType       string    `json:"qtype"`
	RCode       string    `json:"rcode"`
	Answers     []string  `json:"answers"`
	QuerySeq    int64     `json:"query_seq"`
	ResponseSeq int64     `json:"response_seq"`
	QueryTS     *NanoTime `json:"query_ts"`
	ResponseTS  *NanoTime `json:"response_ts"`
	LatencyMS   float64   `json:"latency_ms"`
	Responded   bool      `json:"responded"`
}

type DNSSummary struct {
	Queries      int64   `json:"queries"`
	Responses    int64   `json:"responses"`
	Matched      int64   `json:"matched"`
	NXDomain     int64   `json:"nxdomain"`
	ServFail     int64   `json:"servfail"`
	Unanswered   int64   `json:"unanswered"`
	Orphans      int64   `json:"orphans"`
	AvgLatencyMS float64 `json:"avg_latency_ms"`
}

type DNSReport struct {
	Total   int64            `json:"total"`
	Items   []DNSTransaction `json:"items"`
	Summary DNSSummary       `json:"summary"`
}

// HTTPMessage is one HTTP request or response message extracted from a single TCP payload.
type HTTPMessage struct {
	Seq           int64   `json:"seq"`
	TSNs          int64   `json:"ts_ns"`
	SrcIP         string  `json:"src_ip"`
	DstIP         string  `json:"dst_ip"`
	SrcPort       *uint16 `json:"src_port"`
	DstPort       *uint16 `json:"dst_port"`
	IsRequest     bool    `json:"is_request"`
	Method        string  `json:"method"`
	URI           string  `json:"uri"`
	Version       string  `json:"version"`
	Host          string  `json:"host"`
	StatusCode    int     `json:"status_code"`
	Reason        string  `json:"reason"`
	ContentType   string  `json:"content_type"`
	ContentLength int     `json:"content_length"`
	UserAgent     string  `json:"user_agent"`
	BodyLen       int     `json:"body_len"`
}

// HTTPTransaction pairs a request with its response on the same TCP connection.
type HTTPTransaction struct {
	ClientIP        string    `json:"client_ip"`
	ClientPort      *uint16   `json:"client_port"`
	ServerIP        string    `json:"server_ip"`
	ServerPort      *uint16   `json:"server_port"`
	RequestSeq      int64     `json:"request_seq"`
	ResponseSeq     int64     `json:"response_seq"`
	RequestTS       *NanoTime `json:"request_ts"`
	ResponseTS      *NanoTime `json:"response_ts"`
	Method          string    `json:"method"`
	URI             string    `json:"uri"`
	Version         string    `json:"version"`
	Host            string    `json:"host"`
	StatusCode      int       `json:"status_code"`
	Reason          string    `json:"reason"`
	ContentType     string    `json:"content_type"`
	ContentLength   int       `json:"content_length"`
	UserAgent       string    `json:"user_agent"`
	RequestBodyLen  int       `json:"request_body_len"`
	ResponseBodyLen int       `json:"response_body_len"`
	DurationMS      float64   `json:"duration_ms"`
	Responded       bool      `json:"responded"`
	Encrypted       bool      `json:"encrypted"`
	ResponsePreview string    `json:"response_preview"`
	// ResponseTruncated says the capture holds only the start of the response body: ResponseBodyLen bytes of ContentLength.
	ResponseTruncated bool `json:"response_truncated"`
	// ResponseBinary says the body is binary content. ResponsePreview is empty for it, unless the capture truncates the body.
	ResponseBinary bool `json:"response_binary"`
}

type HTTPSummary struct {
	Requests      int64   `json:"requests"`
	Responses     int64   `json:"responses"`
	Matched       int64   `json:"matched"`
	Incomplete    int64   `json:"incomplete"`
	Orphans       int64   `json:"orphans"`
	Status4xx     int64   `json:"status_4xx"`
	Status5xx     int64   `json:"status_5xx"`
	AvgDurationMS float64 `json:"avg_duration_ms"`
	Truncated     int64   `json:"truncated"` // responses whose body the capture does not hold in full
}

type HTTPReport struct {
	Total   int64             `json:"total"`
	Items   []HTTPTransaction `json:"items"`
	Summary HTTPSummary       `json:"summary"`
}
