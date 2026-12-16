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

import "encoding/json"

type Packet struct {
	ID           int64    `json:"id"`
	CaptureID    int64    `json:"capture_id"`
	Seq          int64    `json:"seq"`
	Timestamp    NanoTime `json:"timestamp"`
	TSNs         Int64    `json:"ts_ns"`
	CapLen       int64    `json:"cap_len"`
	WireLen      int64    `json:"wire_len"`
	Src          string   `json:"src"`
	Dst          string   `json:"dst"`
	SrcMAC       string   `json:"src_mac"`
	DstMAC       string   `json:"dst_mac"`
	SrcIP        string   `json:"src_ip"`
	DstIP        string   `json:"dst_ip"`
	SrcPort      *uint16  `json:"src_port"`
	DstPort      *uint16  `json:"dst_port"`
	Network      string   `json:"network"`
	Transport    string   `json:"transport"`
	Protocol     string   `json:"protocol"`
	Info         string   `json:"info"`
	Layers       []string `json:"layers"`
	TCPFlags     uint16   `json:"tcp_flags"`
	TCPAnomalies uint8    `json:"tcp_anomalies"`
	PayloadLen   int64    `json:"payload_len"`
	Malformed    bool     `json:"malformed"`
	ChecksumBad  bool     `json:"checksum_bad"`
	Service      string   `json:"service"`
	AppFlags     uint32   `json:"app_flags"`
	DNSQName     string   `json:"dns_qname"`
	DNSQType     string   `json:"dns_qtype"`
	HTTPMethod   string   `json:"http_method"`
	HTTPHost     string   `json:"http_host"`
	HTTPURI      string   `json:"http_uri"`
	HTTPStatus   int      `json:"http_status"`
	TLSSNI       string   `json:"tls_sni"`
	TLSVersion   string   `json:"tls_version"`
}

// Node is one line of the protocol tree. Offset and Length locate its bytes within the packet; Length is 0 when it maps to no bytes.
type Node struct {
	Name     string  `json:"name"`
	Abbr     string  `json:"abbr,omitempty"`
	Show     string  `json:"show,omitempty"`
	Field    string  `json:"field,omitempty"`
	Value    string  `json:"value,omitempty"`
	Offset   int     `json:"offset"`
	Length   int     `json:"length"`
	Children []*Node `json:"children,omitempty"`
}

// PacketWithDetail is a Packet with the columns stored in packet_details.
type PacketWithDetail struct {
	Packet
	Tree      json.RawMessage `json:"tree"`
	RawHex    string          `json:"raw_hex"`
	RawBase64 string          `json:"raw_base64"`
}
