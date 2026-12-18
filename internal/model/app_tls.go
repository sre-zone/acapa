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

// TLSMessage is one ClientHello or ServerHello extracted from a single TLS record segment.
type TLSMessage struct {
	Seq                 int64    `json:"seq"`
	TSNs                int64    `json:"ts_ns"`
	SrcIP               string   `json:"src_ip"`
	DstIP               string   `json:"dst_ip"`
	SrcPort             *uint16  `json:"src_port"`
	DstPort             *uint16  `json:"dst_port"`
	IsClient            bool     `json:"is_client"`
	SNI                 string   `json:"sni"`
	Version             string   `json:"version"`
	CipherSuites        []uint16 `json:"cipher_suites"`
	SelectedCipher      string   `json:"selected_cipher"`
	ALPN                string   `json:"alpn"`
	JA3                 string   `json:"ja3"`
	JA4                 string   `json:"ja4"`
	JA3S                string   `json:"ja3s"`
	SupportedGroups     []uint16 `json:"supported_groups"`
	SignatureAlgorithms []uint16 `json:"signature_algorithms"`
	KeyExchange         string   `json:"key_exchange"`
}

// TLSSession pairs a ClientHello with the matching ServerHello on one TCP connection.
type TLSSession struct {
	ClientIP    string    `json:"client_ip"`
	ClientPort  *uint16   `json:"client_port"`
	ServerIP    string    `json:"server_ip"`
	ServerPort  *uint16   `json:"server_port"`
	SNI         string    `json:"sni"`
	Version     string    `json:"version"`
	Cipher      string    `json:"cipher"`
	ALPN        string    `json:"alpn"`
	JA3         string    `json:"ja3"`
	JA4         string    `json:"ja4"`
	JA3S        string    `json:"ja3s"`
	KeyExchange string    `json:"key_exchange"`
	PQCSupport  bool      `json:"pqc_support"`
	SMSupport   bool      `json:"sm_support"`
	ClientSeq   int64     `json:"client_seq"`
	ServerSeq   int64     `json:"server_seq"`
	ClientTS    *NanoTime `json:"client_ts"`
	ServerTS    *NanoTime `json:"server_ts"`
	Responded   bool      `json:"responded"`
}

type TLSSummary struct {
	ClientHellos int64 `json:"client_hellos"`
	ServerHellos int64 `json:"server_hellos"`
	Matched      int64 `json:"matched"`
	Incomplete   int64 `json:"incomplete"`
	Orphans      int64 `json:"orphans"`
	UniqueSNI    int64 `json:"unique_sni"`
	OldVersions  int64 `json:"old_versions"`
	PQCSessions  int64 `json:"pqc_sessions"`
	SMSessions   int64 `json:"sm_sessions"`
}

type TLSReport struct {
	Total   int64        `json:"total"`
	Items   []TLSSession `json:"items"`
	Summary TLSSummary   `json:"summary"`
}

// Certificate is an X.509 certificate seen in a TLS Certificate handshake message.
type Certificate struct {
	SHA256             string   `json:"sha256"`
	Seq                int64    `json:"seq"`
	Timestamp          NanoTime `json:"timestamp"`
	Subject            string   `json:"subject"`
	SubjectCN          string   `json:"subject_cn"`
	Issuer             string   `json:"issuer"`
	IssuerCN           string   `json:"issuer_cn"`
	Serial             string   `json:"serial"`
	NotBefore          NanoTime `json:"not_before"`
	NotAfter           NanoTime `json:"not_after"`
	SignatureAlgorithm string   `json:"signature_algorithm"`
	PublicKeyAlgorithm string   `json:"public_key_algorithm"`
	KeyBits            int      `json:"key_bits"`
	SelfSigned         bool     `json:"self_signed"`
	SANs               []string `json:"sans"`
	DER                []byte   `json:"-"`
}

type CertificateReport struct {
	Total      int64         `json:"total"`
	SelfSigned int64         `json:"self_signed"`
	Items      []Certificate `json:"items"`
}
