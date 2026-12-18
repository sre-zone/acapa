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

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestAppReportJSON(t *testing.T) {
	ts := NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	dns := DNSReport{
		Total: 1,
		Items: []DNSTransaction{{
			ID: 7, ClientIP: "10.0.0.1", ServerIP: "8.8.8.8", QName: "example.com", QType: "A",
			RCode: "NOERROR", Answers: []string{"example.com A 93.184.216.34"},
			QuerySeq: 1, ResponseSeq: 2, QueryTS: &ts, ResponseTS: &ts, LatencyMS: 1.5, Responded: true,
		}},
		Summary: DNSSummary{Queries: 1, Responses: 1, Matched: 1, AvgLatencyMS: 1.5},
	}
	got, err := json.Marshal(dns)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		`"total":1`, `"qname":"example.com"`, `"query_seq":1`, `"response_seq":2`, `"latency_ms":1.5`,
		`"responded":true`, `"nxdomain":0`, `"avg_latency_ms":1.5`,
	} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("DNS report JSON %s is missing %s", got, fragment)
		}
	}
	httpReport := HTTPReport{
		Total: 1,
		Items: []HTTPTransaction{{
			ClientIP: "10.0.0.1", ClientPort: ptr(uint16(1234)), ServerIP: "93.184.216.34", ServerPort: ptr(uint16(80)),
			RequestSeq: 1, ResponseSeq: 2, Method: "GET", URI: "/", Host: "example.com", StatusCode: 200, DurationMS: 12.25, Responded: true,
		}},
		Summary: HTTPSummary{Requests: 1, Responses: 1, Matched: 1},
	}
	got, err = json.Marshal(httpReport)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		`"client_port":1234`, `"server_port":80`, `"method":"GET"`, `"status_code":200`, `"duration_ms":12.25`,
		`"request_body_len":0`, `"status_4xx":0`, `"matched":1`,
		`"encrypted":false`, `"response_preview":""`,
	} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("HTTP report JSON %s is missing %s", got, fragment)
		}
	}
}

func TestTLSCertificateReportJSON(t *testing.T) {
	ts := NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	report := TLSReport{
		Total: 1,
		Items: []TLSSession{{
			ClientIP: "10.0.0.1", ClientPort: ptr(uint16(40000)), ServerIP: "93.184.216.34", ServerPort: ptr(uint16(443)),
			SNI: "example.com", Version: "TLS 1.3", Cipher: "0x1302", ALPN: "h2", JA3: "ja3", JA4: "ja4",
			ClientSeq: 1, ServerSeq: 2, ClientTS: &ts, ServerTS: &ts, Responded: true,
		}},
		Summary: TLSSummary{ClientHellos: 1, ServerHellos: 1, Matched: 1, UniqueSNI: 1},
	}
	got, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		`"total":1`, `"sni":"example.com"`, `"version":"TLS 1.3"`, `"cipher":"0x1302"`, `"alpn":"h2"`,
		`"ja3":"ja3"`, `"ja4":"ja4"`, `"client_seq":1`, `"server_seq":2`, `"responded":true`,
		`"client_hellos":1`, `"unique_sni":1`, `"old_versions":0`,
	} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("TLS report JSON %s is missing %s", got, fragment)
		}
	}
	certReport := CertificateReport{
		Total: 1, SelfSigned: 1,
		Items: []Certificate{{
			SHA256: "abc", Seq: 2, Timestamp: ts, Subject: "CN=example.com", SubjectCN: "example.com",
			Issuer: "CN=example.com", IssuerCN: "example.com", Serial: "2A", NotBefore: ts, NotAfter: ts,
			SignatureAlgorithm: "ECDSA-SHA256", PublicKeyAlgorithm: "ECDSA", KeyBits: 256, SelfSigned: true,
			SANs: []string{"example.com"}, DER: []byte{1, 2, 3},
		}},
	}
	got, err = json.Marshal(certReport)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		`"total":1`, `"self_signed":1`, `"subject_cn":"example.com"`, `"issuer_cn":"example.com"`,
		`"serial":"2A"`, `"not_before":"2026-07-29T11:58:42.000000000Z"`, `"public_key_algorithm":"ECDSA"`,
		`"key_bits":256`, `"sans":["example.com"]`,
	} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("certificate report JSON %s is missing %s", got, fragment)
		}
	}
	if strings.Contains(string(got), `"der"`) || strings.Contains(string(got), `"DER"`) {
		t.Errorf("certificate report JSON %s must omit DER bytes", got)
	}
	msgJSON, err := json.Marshal(TLSMessage{Seq: 1, IsClient: true, SNI: "example.com", CipherSuites: []uint16{0x1301}})
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{`"is_client":true`, `"sni":"example.com"`, `"cipher_suites":[4865]`, `"selected_cipher":""`} {
		if !strings.Contains(string(msgJSON), fragment) {
			t.Errorf("TLS message JSON %s is missing %s", msgJSON, fragment)
		}
	}
}

func TestCredentialFileReportJSON(t *testing.T) {
	ts := NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	credReport := CredentialReport{
		Total: 1, WithPassword: 1, WithToken: 0,
		Items: []CredentialInfo{{
			Seq: 3, Timestamp: ts, SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			SrcPort: ptr(uint16(40000)), DstPort: ptr(uint16(80)),
			Source: "http_basic", Username: "alice", Password: "secret", Detail: "Authorization: Basic",
		}},
	}
	got, err := json.Marshal(credReport)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		`"total":1`, `"with_password":1`, `"with_token":0`, `"source":"http_basic"`,
		`"src_port":40000`, `"dst_port":80`, `"username":"alice"`, `"password":"secret"`,
		`"token":""`, `"detail":"Authorization: Basic"`, `"timestamp":"2026-07-29T11:58:42.000000000Z"`, `"encrypted":false`,
	} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("credential report JSON %s is missing %s", got, fragment)
		}
	}
	fileReport := FileReport{
		Total: 1, TotalBytes: 11,
		Items: []FileInfo{{
			Seq: 4, Timestamp: ts, Source: "http", Filename: "secret.txt", ContentType: "text/plain",
			Size: 11, SHA256: "abc", Magic: "text/plain; charset=utf-8",
		}},
	}
	got, err = json.Marshal(fileReport)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		`"total":1`, `"total_bytes":11`, `"seq":4`, `"filename":"secret.txt"`,
		`"content_type":"text/plain"`, `"size":11`, `"sha256":"abc"`, `"magic":"text/plain; charset=utf-8"`, `"encrypted":false`,
	} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("file report JSON %s is missing %s", got, fragment)
		}
	}
	if strings.Contains(string(got), `"data"`) {
		t.Errorf("file report JSON %s must not include file bytes", got)
	}
	msgJSON, err := json.Marshal(Credential{Seq: 1, Source: "ftp", Username: "bob", Password: "hunter2"})
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{`"source":"ftp"`, `"username":"bob"`, `"password":"hunter2"`, `"src_port":null`} {
		if !strings.Contains(string(msgJSON), fragment) {
			t.Errorf("credential JSON %s is missing %s", msgJSON, fragment)
		}
	}
}
