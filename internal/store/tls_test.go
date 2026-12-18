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
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestTLSReport(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "tls")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(offset time.Duration) int64 { return ts.Add(offset).UnixNano() }
	port := func(p uint16) *uint16 { return &p }
	msgs := []model.TLSMessage{
		{Seq: 1, TSNs: at(0), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(40000), DstPort: port(443), IsClient: true,
			SNI: "example.com", Version: "TLS 1.3", CipherSuites: []uint16{0x1301, 0x1302}, ALPN: "h2", JA3: "ja3-one", JA4: "ja4-one"},
		{Seq: 2, TSNs: at(time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.1", SrcPort: port(443), DstPort: port(40000),
			Version: "TLS 1.3", SelectedCipher: "0x1302", ALPN: "h2"},
		{Seq: 3, TSNs: at(2 * time.Second), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(40000), DstPort: port(443), IsClient: true,
			SNI: "second.example", Version: "TLS 1.2", CipherSuites: []uint16{0xc02f}, ALPN: "http/1.1", JA3: "ja3-two", JA4: "ja4-two"},
		{Seq: 4, TSNs: at(3 * time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.1", SrcPort: port(443), DstPort: port(40000),
			Version: "TLS 1.2", SelectedCipher: "0xc02f"},
		{Seq: 5, TSNs: at(4 * time.Second), SrcIP: "10.0.0.2", DstIP: "example.org", SrcPort: port(40001), DstPort: port(443), IsClient: true,
			SNI: "old.example", Version: "TLS 1.1", CipherSuites: []uint16{0xc013}, JA3: "ja3-old", JA4: "ja4-old"},
		{Seq: 6, TSNs: at(5 * time.Second), SrcIP: "10.0.0.3", DstIP: "10.0.0.1", SrcPort: port(443), DstPort: port(40002),
			Version: "TLS 1.0", SelectedCipher: "0xc013"},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{TLSMessages: msgs}); err != nil {
		t.Fatal(err)
	}
	report, err := s.TLSReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 4 || len(report.Items) != 4 {
		t.Fatalf("TLS report = %+v, want 4 sessions", report)
	}
	wantSummary := model.TLSSummary{ClientHellos: 3, ServerHellos: 3, Matched: 2, Incomplete: 1, Orphans: 1, UniqueSNI: 3, OldVersions: 2}
	if report.Summary != wantSummary {
		t.Errorf("TLS summary = %+v, want %+v", report.Summary, wantSummary)
	}
	first := report.Items[0]
	if first.ClientIP != "10.0.0.1" || first.ClientPort == nil || *first.ClientPort != 40000 || first.ServerIP != "93.184.216.34" ||
		first.ServerPort == nil || *first.ServerPort != 443 || first.SNI != "example.com" || first.Version != "TLS 1.3" ||
		first.Cipher != "0x1302" || first.ALPN != "h2" || first.JA3 != "ja3-one" || first.JA4 != "ja4-one" ||
		first.ClientSeq != 1 || first.ServerSeq != 2 || !first.Responded ||
		first.ClientTS == nil || first.ServerTS == nil || !first.ClientTS.Time.Equal(ts) || !first.ServerTS.Time.Equal(ts.Add(time.Second)) {
		t.Errorf("first TLS session = %+v", first)
	}
	second := report.Items[1]
	if second.SNI != "second.example" || second.Version != "TLS 1.2" || second.Cipher != "0xc02f" || second.ALPN != "http/1.1" || !second.Responded {
		t.Errorf("second TLS session = %+v", second)
	}
	incomplete := report.Items[2]
	if incomplete.SNI != "old.example" || incomplete.Version != "TLS 1.1" || incomplete.ClientSeq != 5 || incomplete.ServerSeq != 0 ||
		incomplete.Responded || incomplete.JA3 != "ja3-old" || incomplete.JA4 != "ja4-old" || incomplete.Cipher != "" {
		t.Errorf("incomplete TLS session = %+v", incomplete)
	}
	orphan := report.Items[3]
	if orphan.ClientIP != "10.0.0.1" || orphan.ClientPort == nil || *orphan.ClientPort != 40002 || orphan.ServerIP != "10.0.0.3" ||
		orphan.ServerPort == nil || *orphan.ServerPort != 443 || orphan.ServerSeq != 6 || orphan.ClientSeq != 0 || orphan.Responded ||
		orphan.Version != "TLS 1.0" || orphan.Cipher != "0xc013" {
		t.Errorf("orphan TLS session = %+v", orphan)
	}
	page, err := s.TLSReport(ctx, c.ID, 2, 1)
	if err != nil || page.Total != 4 || len(page.Items) != 2 || page.Items[0].ClientSeq != 3 || page.Items[1].ClientSeq != 5 {
		t.Errorf("paged TLS report = %+v, %v", page, err)
	}
	emptyCapture := createCapture(t, s, "empty")
	empty, err := s.TLSReport(ctx, emptyCapture.ID, 10, 0)
	if err != nil || empty.Total != 0 || empty.Items == nil || len(empty.Items) != 0 || empty.Summary != (model.TLSSummary{}) {
		t.Errorf("empty TLS report = %+v, %v", empty, err)
	}
	for _, limit := range []int{0, -1} {
		zero, err := s.TLSReport(ctx, c.ID, limit, 0)
		if err != nil || zero.Total != 4 || zero.Items == nil || len(zero.Items) != 0 {
			t.Errorf("TLS report with limit %d = %+v, %v; want total 4 and no items", limit, zero, err)
		}
	}
	negOffset, err := s.TLSReport(ctx, c.ID, 2, -3)
	if err != nil || negOffset.Total != 4 || len(negOffset.Items) != 2 || negOffset.Items[0].ClientSeq != 1 || negOffset.Items[1].ClientSeq != 3 {
		t.Errorf("TLS report with negative offset = %+v, %v", negOffset, err)
	}
	if _, err := s.TLSReport(ctx, 999, 10, 0); err == nil {
		t.Error("missing capture TLS report succeeded")
	}
}

func TestCertificateReportAndDER(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "certs")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	notBefore := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	notAfter := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	certs := []model.Certificate{
		{SHA256: "aa", Seq: 2, Timestamp: model.NewNanoTime(ts), Subject: "CN=example.com", SubjectCN: "example.com",
			Issuer: "CN=example.com", IssuerCN: "example.com", Serial: "2A", NotBefore: model.NewNanoTime(notBefore),
			NotAfter: model.NewNanoTime(notAfter), SignatureAlgorithm: "ECDSA-SHA256", PublicKeyAlgorithm: "ECDSA",
			KeyBits: 256, SelfSigned: true, SANs: []string{"example.com", "10.0.0.1"}, DER: []byte{1, 2, 3}},
		{SHA256: "bb", Seq: 5, Timestamp: model.NewNanoTime(ts.Add(time.Second)), Subject: "CN=intermediate", SubjectCN: "intermediate",
			Issuer: "CN=root", IssuerCN: "root", Serial: "BB", NotBefore: model.NewNanoTime(notBefore),
			NotAfter: model.NewNanoTime(notAfter), SignatureAlgorithm: "SHA256-RSA", PublicKeyAlgorithm: "RSA",
			KeyBits: 2048, SelfSigned: false, SANs: []string{}, DER: []byte{4, 5}},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{Certificates: certs}); err != nil {
		t.Fatal(err)
	}
	// Re-inserting the same certificate keeps the first occurrence.
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{Certificates: []model.Certificate{{
		SHA256: "aa", Seq: 9, Timestamp: model.NewNanoTime(ts.Add(5 * time.Second)), SubjectCN: "changed", DER: []byte{9},
	}}}); err != nil {
		t.Fatal(err)
	}
	report, err := s.CertificateReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 2 || report.SelfSigned != 1 || len(report.Items) != 2 {
		t.Fatalf("certificate report = %+v", report)
	}
	first := report.Items[0]
	if first.SHA256 != "aa" || first.Seq != 2 || first.SubjectCN != "example.com" || first.IssuerCN != "example.com" ||
		first.Serial != "2A" || first.KeyBits != 256 || !first.SelfSigned || first.DER != nil ||
		!reflect.DeepEqual(first.SANs, []string{"example.com", "10.0.0.1"}) ||
		!first.Timestamp.Time.Equal(ts) || !first.NotBefore.Time.Equal(notBefore) || !first.NotAfter.Time.Equal(notAfter) {
		t.Errorf("first certificate = %+v", first)
	}
	if second := report.Items[1]; second.SHA256 != "bb" || second.SelfSigned || second.SANs == nil || len(second.SANs) != 0 {
		t.Errorf("second certificate = %+v", second)
	}
	page, err := s.CertificateReport(ctx, c.ID, 1, 1)
	if err != nil || page.Total != 2 || page.SelfSigned != 1 || len(page.Items) != 1 || page.Items[0].SHA256 != "bb" {
		t.Errorf("paged certificate report = %+v, %v", page, err)
	}
	empty, err := s.CertificateReport(ctx, createCapture(t, s, "empty").ID, 10, 0)
	if err != nil || empty.Total != 0 || empty.SelfSigned != 0 || empty.Items == nil || len(empty.Items) != 0 {
		t.Errorf("empty certificate report = %+v, %v", empty, err)
	}
	zero, err := s.CertificateReport(ctx, c.ID, 0, 0)
	if err != nil || zero.Total != 2 || zero.Items == nil || len(zero.Items) != 0 {
		t.Errorf("zero-limit certificate report = %+v, %v", zero, err)
	}
	if _, err := s.CertificateReport(ctx, 999, 10, 0); err == nil {
		t.Error("missing capture certificate report succeeded")
	}

	der, err := s.CertificateDER(ctx, c.ID, "AA")
	if err != nil || !bytes.Equal(der, []byte{1, 2, 3}) {
		t.Errorf("CertificateDER = %v, %v; want [1 2 3]", der, err)
	}
	if _, err := s.CertificateDER(ctx, c.ID, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("CertificateDER missing digest error = %v, want ErrNotFound", err)
	}
	if _, err := s.CertificateDER(ctx, 999, "aa"); !errors.Is(err, ErrNotFound) {
		t.Errorf("CertificateDER missing capture error = %v, want ErrNotFound", err)
	}
}

func TestTLSReportJA3SAndCryptoFlags(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "tls-crypto")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(offset time.Duration) int64 { return ts.Add(offset).UnixNano() }
	port := func(p uint16) *uint16 { return &p }
	msgs := []model.TLSMessage{
		{Seq: 1, TSNs: at(0), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(40000), DstPort: port(443), IsClient: true,
			SNI: "pqc.example", Version: "TLS 1.3", CipherSuites: []uint16{0x1301},
			SupportedGroups: []uint16{0x11ec, 0x001d}, SignatureAlgorithms: []uint16{0x0904, 0x0403}, JA3: "ja3-pqc"},
		{Seq: 2, TSNs: at(time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.1", SrcPort: port(443), DstPort: port(40000),
			Version: "TLS 1.3", SelectedCipher: "0x1302", JA3S: "ja3s-pqc", KeyExchange: "X25519MLKEM768"},
		{Seq: 3, TSNs: at(2 * time.Second), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(40001), DstPort: port(443), IsClient: true,
			SNI: "sm.example", Version: "TLS 1.3", CipherSuites: []uint16{0x00c6},
			SupportedGroups: []uint16{0x0029}, SignatureAlgorithms: []uint16{0x0708}, JA3: "ja3-sm"},
		{Seq: 4, TSNs: at(3 * time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.1", SrcPort: port(443), DstPort: port(40001),
			Version: "TLS 1.3", SelectedCipher: "0x00c6", JA3S: "ja3s-sm", KeyExchange: "curveSM2"},
		{Seq: 5, TSNs: at(4 * time.Second), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(40002), DstPort: port(443), IsClient: true,
			SNI: "classic.example", Version: "TLS 1.2", CipherSuites: []uint16{0xc02f},
			SupportedGroups: []uint16{0x001d}, SignatureAlgorithms: []uint16{0x0403}, JA3: "ja3-classic"},
		{Seq: 6, TSNs: at(5 * time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.1", SrcPort: port(443), DstPort: port(40002),
			Version: "TLS 1.2", SelectedCipher: "0xc02f", JA3S: "ja3s-classic"},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{TLSMessages: msgs}); err != nil {
		t.Fatal(err)
	}
	report, err := s.TLSReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 3 || report.Summary.PQCSessions != 1 || report.Summary.SMSessions != 1 {
		t.Fatalf("TLS report = total %d summary %+v", report.Total, report.Summary)
	}
	pqc := report.Items[0]
	if pqc.SNI != "pqc.example" || pqc.JA3S != "ja3s-pqc" || pqc.KeyExchange != "X25519MLKEM768" || !pqc.PQCSupport || pqc.SMSupport {
		t.Errorf("pqc session = %+v", pqc)
	}
	sm := report.Items[1]
	if sm.SNI != "sm.example" || sm.JA3S != "ja3s-sm" || sm.KeyExchange != "curveSM2" || sm.PQCSupport || !sm.SMSupport {
		t.Errorf("sm session = %+v", sm)
	}
	classic := report.Items[2]
	if classic.SNI != "classic.example" || classic.JA3S != "ja3s-classic" || classic.KeyExchange != "" || classic.PQCSupport || classic.SMSupport {
		t.Errorf("classic session = %+v", classic)
	}
}
