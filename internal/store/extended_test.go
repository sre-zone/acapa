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

func seedExtendedRulesCapture(t *testing.T, s *Store) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c := createCapture(t, s, "extended")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	row := func(seq int64, offset time.Duration, p model.Packet) PacketRow {
		p.Seq = seq
		when := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(when)
		p.TSNs = model.Int64(when.UnixNano())
		p.Layers = []string{"eth"}
		if p.CapLen == 0 {
			p.CapLen = p.WireLen
		}
		return PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: []byte{byte(seq)}}
	}
	var rows []PacketRow
	for i, dst := range []string{"10.0.9.1", "10.0.9.2", "10.0.9.3", "10.0.9.4", "10.0.9.5"} {
		rows = append(rows, row(int64(i+1), time.Duration(i+1)*time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.9.9", Dst: dst, SrcIP: "10.0.9.9", DstIP: dst,
			Network: "IPv4", Transport: "ICMP", Protocol: "ICMP", Info: "Echo (ping) request",
		}))
	}
	for i := 0; i < 2; i++ {
		rows = append(rows, row(int64(6+i), time.Duration(6+i)*time.Second, model.Packet{
			WireLen: 600000, CapLen: 600000, Src: "10.0.9.9", Dst: "8.8.8.8", SrcIP: "10.0.9.9", DstIP: "8.8.8.8",
			SrcPort: port(40000), DstPort: port(9999), Network: "IPv4", Transport: "TCP", Protocol: "TCP", Info: "data",
		}))
	}
	facts := model.BatchFacts{TLSMessages: []model.TLSMessage{{
		Seq: 8, TSNs: ts.Add(8 * time.Second).UnixNano(), SrcIP: "10.0.9.2", DstIP: "10.0.9.1", SrcPort: port(443), DstPort: port(40001),
		IsClient: false, SNI: "example.com", Version: "TLS 1.2", CipherSuites: []uint16{0x0004}, SelectedCipher: "0x0004",
	}}}
	if err := s.InsertBatch(ctx, c.ID, rows, nil, &facts); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSecurityExtendedRules(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := seedExtendedRulesCapture(t, s)

	report, err := s.SecurityReport(ctx, c.ID, "all", "all", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 3 || len(report.Items) != 3 {
		t.Fatalf("extended report = total %d items %+v", report.Total, report.Items)
	}
	byRule := map[string]model.Alert{}
	for _, a := range report.Items {
		byRule[a.RuleID] = a
	}
	if a := byRule["icmp_sweep"]; a.Title != "ICMP 扫描嫌疑" || a.Count != 5 || a.EvidenceSeq != 1 ||
		a.Filter != "(icmp || icmpv6) && ip.addr==10.0.9.9" || a.Technique != "T1018" {
		t.Errorf("icmp_sweep alert = %+v", a)
	}
	if a := byRule["large_transfer"]; a.Count != 2 || a.EvidenceSeq != 6 || a.Category != "exfiltration" ||
		a.Filter != "ip.addr==10.0.9.9 && ip.addr==8.8.8.8" || a.Technique != "T1041" {
		t.Errorf("large_transfer alert = %+v", a)
	}
	if a := byRule["weak_cipher"]; a.EvidenceSeq != 8 || a.Count != 1 || a.Severity != "high" || a.Technique != "T1573" ||
		a.Filter != "tls && ip.addr==10.0.9.1 && ip.addr==10.0.9.2" {
		t.Errorf("weak_cipher alert = %+v", a)
	}
	if report.Summary.KillChain["exfiltration"] != 1 || report.Summary.KillChain["reconnaissance"] != 1 {
		t.Errorf("kill chain = %+v", report.Summary.KillChain)
	}
	asset := map[string]model.AssetRisk{}
	for _, a := range report.Assets {
		asset[a.Asset] = a
	}
	if a := asset["10.0.9.9"]; a.Score != 85 || a.Level != "high" || a.Confidence != 90 || a.Alerts != 2 {
		t.Errorf("asset 10.0.9.9 = %+v", a)
	}
	if a := asset["10.0.9.2"]; a.Confidence != 85 {
		t.Errorf("asset 10.0.9.2 = %+v", a)
	}
	ioc := map[string]model.IoC{}
	for _, i := range report.IoCs {
		if i.Confidence <= 0 {
			t.Errorf("ioc %s:%s confidence = %d, want > 0", i.Kind, i.Value, i.Confidence)
		}
		ioc[i.Kind+":"+i.Value] = i
	}
	if i := ioc[model.EntityIP+":10.0.9.9"]; i.Confidence != 90 || i.Score != 85 {
		t.Errorf("ioc 10.0.9.9 = %+v, want score 85 confidence 90", i)
	}
	if i := ioc[model.EntityIP+":8.8.8.8"]; i.Confidence != 85 || i.Score != 80 {
		t.Errorf("ioc 8.8.8.8 = %+v, want score 80 confidence 85", i)
	}
	exfil, err := s.SecurityReport(ctx, c.ID, "all", "exfiltration", 100, 0)
	if err != nil || exfil.Total != 1 || len(exfil.Items) != 1 || exfil.Items[0].RuleID != "large_transfer" ||
		exfil.Summary.Total != 3 {
		t.Errorf("exfiltration category = %+v, %v", exfil, err)
	}
	recon, err := s.SecurityReport(ctx, c.ID, "all", "recon", 100, 0)
	if err != nil || recon.Total != 1 || len(recon.Items) != 1 || recon.Items[0].RuleID != "icmp_sweep" {
		t.Errorf("recon category = %+v, %v", recon, err)
	}
}
