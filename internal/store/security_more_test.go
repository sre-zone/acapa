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

package store

import (
	"context"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestSecurityReportExtendedFacts(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "security-extended")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(offset time.Duration) int64 { return ts.Add(offset).UnixNano() }
	port := func(p uint16) *uint16 { return &p }
	row := func(seq int64, offset time.Duration, p model.Packet) PacketRow {
		p.Seq = seq
		p.Timestamp = model.NewNanoTime(ts.Add(offset))
		p.TSNs = model.Int64(ts.Add(offset).UnixNano())
		p.Layers = []string{"eth"}
		p.CapLen = 60
		p.WireLen = 60
		return PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: []byte{byte(seq)}}
	}
	var rows []PacketRow
	rows = append(rows,
		row(1, time.Second, model.Packet{
			SrcIP: "10.7.0.1", DstIP: "10.7.0.2", SrcPort: port(50000), DstPort: port(80), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			Service: "http", HTTPMethod: "GET", HTTPHost: "app.example", HTTPURI: "/search?q=1' or '1'='1",
		}),
		row(2, 2*time.Second, model.Packet{
			SrcIP: "10.7.0.1", DstIP: "10.7.0.2", SrcPort: port(50001), DstPort: port(80), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			Service: "http", HTTPMethod: "POST", HTTPURI: "/upload", PayloadLen: 70000,
		}),
		row(3, 3*time.Second, model.Packet{
			SrcIP: "10.7.0.3", DstIP: "10.7.0.2", SrcPort: port(50002), DstPort: port(80), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			Malformed: true,
		}),
	)
	dns := make([]model.DNSMessage, 5)
	for i := range dns {
		dns[i] = model.DNSMessage{
			Seq: int64(10 + i), TSNs: at(time.Duration(10+i) * time.Second), SrcIP: "8.8.8.8", DstIP: "10.7.0.4",
			ID: uint16(i + 1), IsResponse: true, QName: "miss" + string(rune('a'+i)) + ".example", QType: "A", RCode: "NXDOMAIN", Answers: []string{},
		}
	}
	facts := model.BatchFacts{
		DNSMessages: dns,
		TLSMessages: []model.TLSMessage{{
			Seq: 20, TSNs: at(20 * time.Second), SrcIP: "10.7.0.5", DstIP: "10.7.0.6", SrcPort: port(50005), DstPort: port(443),
			IsClient: true, SNI: "c2.example", Version: "TLS 1.3", CipherSuites: []uint16{}, JA3: "2f4d6b1c3a5e7f9012345678abcdef01",
		}},
		Certificates: []model.Certificate{{
			SHA256: "cert-weak-1", Seq: 20, Timestamp: model.NewNanoTime(ts.Add(20 * time.Second)),
			Subject: "CN=legacy.example", SubjectCN: "legacy.example", Issuer: "CN=legacy.example", IssuerCN: "legacy.example",
			NotBefore: model.NewNanoTime(ts.Add(-time.Hour)), NotAfter: model.NewNanoTime(ts.Add(time.Hour)),
			SignatureAlgorithm: "SHA1-RSA", PublicKeyAlgorithm: "RSA", KeyBits: 1024, SelfSigned: false, SANs: []string{}, DER: []byte{1},
		}},
		Credentials: []model.Credential{{
			Seq: 21, TSNs: at(21 * time.Second), SrcIP: "10.7.0.7", DstIP: "10.7.0.8", SrcPort: port(50007), DstPort: port(161),
			Source: "snmp", Username: "(community)", Password: "public",
		}},
		Files: []model.ExtractedFile{{
			Seq: 22, TSNs: at(22 * time.Second), Source: "http", Filename: "run.ps1", ContentType: "application/octet-stream",
			Size: 10, SHA256: "script-sha-1", Magic: "text/plain", Data: []byte("echo hi"),
		}},
	}
	if err := s.InsertBatch(ctx, c.ID, rows, nil, &facts); err != nil {
		t.Fatal(err)
	}
	report, err := s.SecurityReport(ctx, c.ID, "all", "all", 200, 0)
	if err != nil {
		t.Fatal(err)
	}
	byRule := map[string]model.Alert{}
	for _, a := range report.Items {
		byRule[a.RuleID] = a
	}
	for _, rule := range []string{
		"http_sql_injection", "http_large_upload", "malformed_packet", "dns_nxdomain_burst",
		"tls_ja3_known_bad", "cert_weak_key", "cert_sha1_signature", "snmp_default_community", "file_script_transfer",
	} {
		if _, ok := byRule[rule]; !ok {
			t.Errorf("rule %s did not trigger; alerts = %+v", rule, report.Items)
		}
	}
	if got := byRule["malformed_packet"]; got.Filter != "malformed && ip.addr==10.7.0.3" || got.Count != 1 {
		t.Errorf("malformed alert = %+v", got)
	}
	if got := byRule["dns_nxdomain_burst"]; got.Count != 5 || got.Filter != "dns && ip.addr==8.8.8.8" {
		t.Errorf("nxdomain alert = %+v", got)
	}
	if got := byRule["cert_weak_key"]; got.Filter != "tls" || got.Severity != "high" {
		t.Errorf("weak key alert = %+v", got)
	}
}
