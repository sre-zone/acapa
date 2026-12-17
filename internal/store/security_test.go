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
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestSecurityReport(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "security")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(offset time.Duration) int64 { return ts.Add(offset).UnixNano() }
	port := func(p uint16) *uint16 { return &p }
	row := func(seq int64, offset time.Duration, p model.Packet) PacketRow {
		p.Seq = seq
		when := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(when)
		p.TSNs = model.Int64(when.UnixNano())
		p.Layers = []string{"eth"}
		return PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: []byte{byte(seq)}}
	}
	var rows []PacketRow
	for p := 1; p <= 10; p++ {
		rows = append(rows, row(int64(p), time.Duration(p)*time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.0.9", Dst: "10.0.0.2", SrcIP: "10.0.0.9", DstIP: "10.0.0.2",
			SrcPort: port(50000), DstPort: port(uint16(p)), Network: "IPv4", Transport: "TCP", Protocol: "TCP", Info: "SYN",
		}))
	}
	rows = append(rows,
		row(11, 11*time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.0.8", Dst: "10.0.0.7", SrcIP: "10.0.0.8", DstIP: "10.0.0.7",
			SrcPort: port(50001), DstPort: port(4444), Network: "IPv4", Transport: "TCP", Protocol: "TCP", Info: "SYN",
		}),
		row(12, 12*time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			Network: "ARP", Protocol: "ARP", Info: "Who has 10.0.0.2? Tell 10.0.0.1",
		}),
		row(13, 40*time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			SrcPort: port(40000), DstPort: port(443), Network: "IPv4", Transport: "TCP", Protocol: "TLS", Info: "Client Hello",
		}),
	)
	notAfter := ts.Add(20 * time.Second)
	facts := model.BatchFacts{
		ARP: []model.ARPDelta{
			{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:01", Packets: 1, FirstTSNs: at(12 * time.Second), LastTSNs: at(12 * time.Second)},
			{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:02", Packets: 2, FirstTSNs: at(12 * time.Second), LastTSNs: at(12 * time.Second)},
		},
		DNSMessages: []model.DNSMessage{
			{Seq: 15, TSNs: at(15 * time.Second), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 1, QName: strings.Repeat("a", 36) + ".tunnel.example.com", QType: "TXT", Answers: []string{}},
			{Seq: 16, TSNs: at(16 * time.Second), SrcIP: "10.0.0.3", DstIP: "8.8.8.8", ID: 2, QName: "xq7v9k2m4z8b1n6p3.bad", QType: "A", Answers: []string{}},
		},
		TLSMessages: []model.TLSMessage{{
			Seq: 13, TSNs: at(13 * time.Second), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40000), DstPort: port(443),
			IsClient: true, SNI: "example.com", Version: "TLS 1.0", CipherSuites: []uint16{},
		}},
		Certificates: []model.Certificate{{
			SHA256: "cert-sha-1", Seq: 13, Timestamp: model.NewNanoTime(ts.Add(13 * time.Second)),
			Subject: "CN=example.com", SubjectCN: "example.com", Issuer: "CN=example.com", IssuerCN: "example.com",
			NotBefore: model.NewNanoTime(ts.Add(-10 * time.Second)), NotAfter: model.NewNanoTime(notAfter),
			SelfSigned: true, SANs: []string{}, DER: []byte{1},
		}},
		Credentials: []model.Credential{{
			Seq: 14, TSNs: at(14 * time.Second), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40000), DstPort: port(80),
			Source: "http_basic", Username: "alice", Password: "secret", Detail: "Authorization: Basic",
		}},
		Files: []model.ExtractedFile{{
			Seq: 17, TSNs: at(17 * time.Second), Source: "http", Filename: "payload.exe", ContentType: "application/octet-stream",
			Size: 123, SHA256: "file-sha-1", Magic: "application/octet-stream", Data: []byte{1, 2, 3},
		}},
	}
	if err := s.InsertBatch(ctx, c.ID, rows, nil, &facts); err != nil {
		t.Fatal(err)
	}

	report, err := s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 9 || len(report.Items) != 9 || report.Summary.Total != 9 || report.Summary.Critical != 1 ||
		report.Summary.High != 5 || report.Summary.Medium != 3 {
		t.Fatalf("security report = total %d items %d summary %+v", report.Total, len(report.Items), report.Summary)
	}
	byRule := map[string]model.Alert{}
	for _, a := range report.Items {
		byRule[a.RuleID] = a
	}
	if arp := byRule["arp_spoof"]; arp.EvidenceSeq != 12 || arp.Filter != "arp && ip.addr==10.0.0.1" || len(arp.Entities) != 3 {
		t.Errorf("arp alert = %+v", arp)
	}
	if scan := byRule["port_scan"]; scan.EvidenceSeq != 1 || scan.Count != 10 || scan.Filter != "ip.addr==10.0.0.9" {
		t.Errorf("port scan alert = %+v", scan)
	}
	if tlsAlert := byRule["weak_tls"]; tlsAlert.EvidenceSeq != 13 || tlsAlert.Count != 1 || tlsAlert.Filter != "tls && ip.addr==10.0.0.1 && ip.addr==10.0.0.2" {
		t.Errorf("weak tls alert = %+v", tlsAlert)
	}
	if cert := byRule["suspicious_cert"]; !strings.Contains(cert.Description, "自签名") || !strings.Contains(cert.Description, "已过期") {
		t.Errorf("cert alert = %+v", cert)
	}
	if len(report.Assets) == 0 || report.Assets[0].Asset != "10.0.0.1" || report.Assets[0].Score != 100 {
		t.Errorf("top asset = %+v", report.Assets)
	}
	if len(report.IoCs) == 0 || report.Summary.IoCs != int64(len(report.IoCs)) {
		t.Errorf("iocs = %+v summary = %+v", report.IoCs, report.Summary)
	}

	highPage, err := s.SecurityReport(ctx, c.ID, "high", "", 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	if highPage.Total != 5 || len(highPage.Items) != 2 || highPage.Items[0].RuleID != "suspicious_port" ||
		highPage.Items[1].RuleID != "cleartext_credentials" || highPage.Summary.Total != 9 {
		t.Errorf("high page = %+v", highPage.Items)
	}
	tlsOnly, err := s.SecurityReport(ctx, c.ID, "all", "tls", 10, 0)
	if err != nil || tlsOnly.Total != 2 || len(tlsOnly.Items) != 2 {
		t.Errorf("tls category = %+v, %v", tlsOnly, err)
	}
	negOffset, err := s.SecurityReport(ctx, c.ID, "", "", 2, -3)
	if err != nil || len(negOffset.Items) != 2 || negOffset.Items[0].RuleID != "arp_spoof" {
		t.Errorf("negative offset = %+v, %v", negOffset.Items, err)
	}
	zero, err := s.SecurityReport(ctx, c.ID, "", "", 0, 0)
	if err != nil || zero.Total != 9 || zero.Items == nil || len(zero.Items) != 0 {
		t.Errorf("limit 0 = %+v, %v", zero, err)
	}
	beyond, err := s.SecurityReport(ctx, c.ID, "", "", 10, 50)
	if err != nil || beyond.Total != 9 || beyond.Items == nil || len(beyond.Items) != 0 {
		t.Errorf("offset beyond = %+v, %v", beyond, err)
	}

	empty, err := s.SecurityReport(ctx, createCapture(t, s, "empty").ID, "", "", 10, 0)
	if err != nil || empty.Total != 0 || empty.Items == nil || len(empty.Items) != 0 || empty.Assets == nil || empty.IoCs == nil ||
		len(empty.Assets) != 0 || len(empty.IoCs) != 0 || len(empty.Summary.KillChain) != 6 {
		t.Errorf("empty report = %+v, %v", empty, err)
	}
	if _, err := s.SecurityReport(ctx, 999, "", "", 10, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture err = %v, want ErrNotFound", err)
	}
}
