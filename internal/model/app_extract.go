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

// Credential is one plaintext credential or token extracted from a packet.
type Credential struct {
	Seq      int64   `json:"seq"`
	TSNs     int64   `json:"ts_ns"`
	SrcIP    string  `json:"src_ip"`
	DstIP    string  `json:"dst_ip"`
	SrcPort  *uint16 `json:"src_port"`
	DstPort  *uint16 `json:"dst_port"`
	Source   string  `json:"source"`
	Username string  `json:"username"`
	Password string  `json:"password"`
	Token    string  `json:"token"`
	Detail   string  `json:"detail"`
}

// CredentialInfo is one report row of a capture's extracted credentials.
type CredentialInfo struct {
	Seq       int64    `json:"seq"`
	Timestamp NanoTime `json:"timestamp"`
	SrcIP     string   `json:"src_ip"`
	DstIP     string   `json:"dst_ip"`
	SrcPort   *uint16  `json:"src_port"`
	DstPort   *uint16  `json:"dst_port"`
	Source    string   `json:"source"`
	Username  string   `json:"username"`
	Password  string   `json:"password"`
	Token     string   `json:"token"`
	Detail    string   `json:"detail"`
	Encrypted bool     `json:"encrypted"`
}

type CredentialReport struct {
	Total        int64            `json:"total"`
	WithPassword int64            `json:"with_password"`
	WithToken    int64            `json:"with_token"`
	Items        []CredentialInfo `json:"items"`
}

// ExtractedFile is one file body extracted from a packet, with its bytes.
type ExtractedFile struct {
	Seq         int64  `json:"seq"`
	TSNs        int64  `json:"ts_ns"`
	Source      string `json:"source"`
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Size        int    `json:"size"`
	SHA256      string `json:"sha256"`
	Magic       string `json:"magic"`
	Data        []byte `json:"-"`
}

// FileInfo is one report row of a capture's extracted files (metadata only).
type FileInfo struct {
	Seq         int64    `json:"seq"`
	Timestamp   NanoTime `json:"timestamp"`
	Source      string   `json:"source"`
	Filename    string   `json:"filename"`
	ContentType string   `json:"content_type"`
	Size        int64    `json:"size"`
	SHA256      string   `json:"sha256"`
	Magic       string   `json:"magic"`
	Encrypted   bool     `json:"encrypted"`
}

type FileReport struct {
	Total      int64      `json:"total"`
	TotalBytes int64      `json:"total_bytes"`
	Items      []FileInfo `json:"items"`
}

// FileDownload is the stored metadata and bytes returned when downloading an extracted file.
type FileDownload struct {
	Filename    string
	ContentType string
	Data        []byte
}
