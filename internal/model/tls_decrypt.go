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

// TLSKeySummary summarizes the TLS keylog entries imported for a capture without exposing secrets.
type TLSKeySummary struct {
	Total   int            `json:"total"`
	Labels  map[string]int `json:"labels"`
	Sources []string       `json:"sources"`
}

// TLSKeyImportResult reports how many lines of an imported keylog were accepted or skipped and the resulting stored summary.
type TLSKeyImportResult struct {
	Name     string        `json:"name"`
	Lines    int           `json:"lines"`
	Accepted int           `json:"accepted"`
	Skipped  int           `json:"skipped"`
	Summary  TLSKeySummary `json:"summary"`
}

// TLSSessionDecrypt is one TLS connection with its decryption outcome and decrypted plaintext previews.
type TLSSessionDecrypt struct {
	ClientIP         string  `json:"client_ip"`
	ClientPort       *uint16 `json:"client_port"`
	ServerIP         string  `json:"server_ip"`
	ServerPort       *uint16 `json:"server_port"`
	SNI              string  `json:"sni"`
	ALPN             string  `json:"alpn"`
	Version          string  `json:"version"`
	Cipher           string  `json:"cipher"`
	Status           string  `json:"status"`
	Reason           string  `json:"reason"`
	AppRecords       int     `json:"app_records"`
	DecryptedRecords int     `json:"decrypted_records"`
	ClientBytes      int     `json:"client_bytes"`
	ServerBytes      int     `json:"server_bytes"`
	ClientPreview    string  `json:"client_preview"`
	ServerPreview    string  `json:"server_preview"`
	Protocol         string  `json:"protocol"`
}

// TLSDecryptSummary aggregates decryption statuses across all TLS connections of a capture.
type TLSDecryptSummary struct {
	Total          int64 `json:"total"`
	Decrypted      int64 `json:"decrypted"`
	NoKey          int64 `json:"no_key"`
	Unsupported    int64 `json:"unsupported_cipher"`
	Failed         int64 `json:"failed"`
	NoAppData      int64 `json:"no_app_data"`
	Incomplete     int64 `json:"incomplete"`
	PlaintextBytes int64 `json:"plaintext_bytes"`
	HTTP2          int64 `json:"http2"`
}

// TLSDecryptReport lists TLS connections of a capture with their decryption status.
type TLSDecryptReport struct {
	Total   int64               `json:"total"`
	Items   []TLSSessionDecrypt `json:"items"`
	Summary TLSDecryptSummary   `json:"summary"`
}
