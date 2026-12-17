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

package security

import (
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/filter"
	"github.com/sre-zone/acapa/internal/model"
)

func TestExtendedRulesAndConfidence(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	ns := func(sec int64) int64 { return base.Add(time.Duration(sec) * time.Second).UnixNano() }
	var packets []PacketFact
	for i, dst := range []string{"10.0.9.1", "10.0.9.2", "10.0.9.3", "10.0.9.4", "10.0.9.5"} {
		packets = append(packets, PacketFact{
			Seq: int64(i + 1), TSNs: ns(int64(i + 1)), SrcIP: "10.0.9.9", DstIP: dst,
			Transport: "ICMP", Network: "IPv4", Protocol: "ICMP", WireLen: 60,
		})
	}
	packets = append(packets,
		PacketFact{Seq: 20, TSNs: ns(20), SrcIP: "10.0.9.9", DstIP: "8.8.8.8", Transport: "TCP", Network: "IPv4", Protocol: "TCP", WireLen: 600000},
		PacketFact{Seq: 21, TSNs: ns(21), SrcIP: "10.0.9.9", DstIP: "8.8.8.8", Transport: "TCP", Network: "IPv4", Protocol: "TCP", WireLen: 600000},
	)
	for i, dst := range []string{"10.0.9.21", "10.0.9.22", "10.0.9.23", "10.0.9.24", "10.0.9.25"} {
		proto := "ICMP"
		if i >= 3 {
			proto = "ICMPv6"
		}
		packets = append(packets, PacketFact{
			Seq: int64(30 + i), TSNs: ns(int64(30 + i)), SrcIP: "10.0.9.11", DstIP: dst,
			Transport: proto, Network: "IPv4", Protocol: proto, WireLen: 60,
		})
	}
	packets = append(packets, PacketFact{
		Seq: 40, TSNs: ns(40), SrcIP: "10.0.9.12", DstIP: "10.0.9.26",
		Transport: "ICMP", Network: "IPv4", Protocol: "ICMP", WireLen: 60,
	})
	facts := Facts{
		Packets: packets,
		TLS: []TLSFact{
			{Seq: 50, TSNs: ns(50), SrcIP: "10.0.9.1", DstIP: "10.0.9.2", SNI: "example.com", Version: "TLS 1.2", SelectedCipher: "0x0004"},
			{Seq: 51, TSNs: ns(51), SrcIP: "10.0.9.3", DstIP: "10.0.9.4", SNI: "ok.example", Version: "TLS 1.3", SelectedCipher: "0x1302"},
		},
	}
	report := Report(facts, Options{Limit: 100})
	if report.Total != 4 || len(report.Items) != 4 {
		t.Fatalf("extended report = total %d items %+v", report.Total, report.Items)
	}
	byRule := map[string][]model.Alert{}
	for _, a := range report.Items {
		byRule[a.RuleID] = append(byRule[a.RuleID], a)
		if _, _, err := filter.Compile(a.Filter); err != nil {
			t.Errorf("alert %s filter %q does not compile: %v", a.RuleID, a.Filter, err)
		}
	}
	if len(byRule["icmp_sweep"]) != 2 || len(byRule["weak_cipher"]) != 1 || len(byRule["large_transfer"]) != 1 {
		t.Fatalf("rules = %+v", byRule)
	}
	sweep := byRule["icmp_sweep"][0]
	if sweep.Severity != SeverityMedium || sweep.Category != CategoryRecon || sweep.Technique != "T1018" ||
		sweep.TechniqueName != "Remote System Discovery" || sweep.KillChain != KillChainReconnaissance ||
		sweep.Count != 5 || sweep.EvidenceSeq != 1 || sweep.Filter != "(icmp || icmpv6) && ip.addr==10.0.9.9" {
		t.Errorf("icmp sweep alert = %+v", sweep)
	}
	for _, a := range byRule["icmp_sweep"] {
		if a.Count != 5 {
			t.Errorf("icmp sweep count = %d, want 5 (4-dst source must not alert)", a.Count)
		}
	}
	cipher := byRule["weak_cipher"][0]
	if cipher.Severity != SeverityHigh || cipher.Category != CategoryTLS || cipher.Technique != "T1573" ||
		cipher.EvidenceSeq != 50 || cipher.Count != 1 || cipher.Filter != "tls && ip.addr==10.0.9.1 && ip.addr==10.0.9.2" ||
		!containsEntity(cipher.Entities, model.EntityDomain, "example.com") {
		t.Errorf("weak cipher alert = %+v", cipher)
	}
	transfer := byRule["large_transfer"][0]
	if transfer.Severity != SeverityHigh || transfer.Category != CategoryExfiltration || transfer.Technique != "T1041" ||
		transfer.TechniqueName != "Exfiltration Over C2 Channel" || transfer.KillChain != KillChainExfiltration ||
		transfer.EvidenceSeq != 20 || transfer.Count != 2 || transfer.Filter != "ip.addr==10.0.9.9 && ip.addr==8.8.8.8" {
		t.Errorf("large transfer alert = %+v", transfer)
	}
	if !containsEntity(transfer.Entities, model.EntityIP, "10.0.9.9") || !containsEntity(transfer.Entities, model.EntityIP, "8.8.8.8") {
		t.Errorf("large transfer entities = %+v", transfer.Entities)
	}
	if report.Summary.KillChain[KillChainExfiltration] != 1 || report.Summary.KillChain[KillChainReconnaissance] != 2 ||
		report.Summary.High != 2 || report.Summary.Medium != 2 {
		t.Errorf("summary = %+v", report.Summary)
	}
	assets := map[string]model.AssetRisk{}
	for _, a := range report.Assets {
		assets[a.Asset] = a
	}
	if a := assets["10.0.9.9"]; a.Score != 85 || a.Level != SeverityHigh || a.Alerts != 2 || a.Confidence != 90 {
		t.Errorf("asset 10.0.9.9 = %+v, want score 85 high 2 alerts confidence 90", a)
	}
	if a := assets["10.0.9.11"]; a.Score != 50 || a.Level != SeverityMedium || a.Confidence != 70 {
		t.Errorf("asset 10.0.9.11 = %+v, want score 50 medium confidence 70", a)
	}
	iocs := map[string]model.IoC{}
	for _, i := range report.IoCs {
		iocs[i.Kind+":"+i.Value] = i
	}
	if i := iocs[model.EntityIP+":10.0.9.9"]; i.Confidence != 90 || i.Score != 85 {
		t.Errorf("ioc 10.0.9.9 = %+v", i)
	}
	if i := iocs[model.EntityDomain+":example.com"]; i.Confidence != 85 || i.Level != SeverityHigh {
		t.Errorf("ioc example.com = %+v", i)
	}
	exfil := Report(facts, Options{Category: CategoryExfiltration, Limit: 10})
	if exfil.Total != 1 || exfil.Items[0].RuleID != "large_transfer" || !ValidCategoryFilter("exfiltration") {
		t.Errorf("exfiltration filter = %+v", exfil)
	}
	for _, id := range []string{"icmp_sweep", "weak_cipher", "large_transfer"} {
		if !ValidRuleID(id) {
			t.Errorf("ValidRuleID(%q) = false", id)
		}
	}
}

func containsEntity(entities []model.SecurityEntity, kind, value string) bool {
	for _, e := range entities {
		if e.Kind == kind && e.Value == value {
			return true
		}
	}
	return false
}

func TestExtendedRuleBoundaries(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	ns := func(sec int64) int64 { return base.Add(time.Duration(sec) * time.Second).UnixNano() }
	var fourDst []PacketFact
	for i, dst := range []string{"10.0.9.1", "10.0.9.2", "10.0.9.3", "10.0.9.4"} {
		fourDst = append(fourDst, PacketFact{Seq: int64(i + 1), TSNs: ns(int64(i + 1)), SrcIP: "10.0.9.9", DstIP: dst, Protocol: "ICMP"})
	}
	if r := Report(Facts{Packets: fourDst}, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("4-dst ICMP sweep triggered: %+v", r.Items)
	}
	fiveDst := append(append([]PacketFact{}, fourDst...), PacketFact{Seq: 5, TSNs: ns(5), SrcIP: "10.0.9.9", DstIP: "10.0.9.5", Protocol: "ICMP"})
	if r := Report(Facts{Packets: fiveDst}, Options{Limit: 10}); r.Total != 1 || r.Items[0].RuleID != "icmp_sweep" {
		t.Errorf("5-dst ICMP sweep = %+v", r.Items)
	}
	below := Facts{Packets: []PacketFact{
		{Seq: 1, TSNs: ns(1), SrcIP: "10.0.9.9", DstIP: "8.8.8.8", WireLen: 1048575},
	}}
	if r := Report(below, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("below threshold transfer triggered: %+v", r.Items)
	}
	exact := Facts{Packets: []PacketFact{
		{Seq: 1, TSNs: ns(1), SrcIP: "10.0.9.9", DstIP: "8.8.8.8", WireLen: 524288},
		{Seq: 2, TSNs: ns(2), SrcIP: "10.0.9.9", DstIP: "8.8.8.8", WireLen: 524288},
	}}
	if r := Report(exact, Options{Limit: 10}); r.Total != 1 || r.Items[0].RuleID != "large_transfer" || r.Items[0].Count != 2 {
		t.Errorf("exact threshold transfer = %+v", r.Items)
	}
	if r := Report(Facts{Packets: []PacketFact{{Seq: 1, SrcIP: "10.0.9.9", DstIP: "8.8.8.8", WireLen: 2000000}}}, Options{Limit: 10}); r.Total != 1 {
		t.Errorf("single-packet large transfer not triggered: %+v", r.Items)
	}
	emptyIPs := Facts{Packets: []PacketFact{
		{Seq: 1, TSNs: ns(1), SrcIP: "10.0.9.9", DstIP: "", Protocol: "ICMP"},
		{Seq: 2, TSNs: ns(2), SrcIP: "", DstIP: "10.0.9.1", Protocol: "ICMP"},
		{Seq: 3, TSNs: ns(3), SrcIP: "10.0.9.9", DstIP: "", Protocol: "ICMP"},
		{Seq: 4, TSNs: ns(4), SrcIP: "10.0.9.9", DstIP: "", Protocol: "ICMP"},
		{Seq: 5, TSNs: ns(5), SrcIP: "10.0.9.9", DstIP: "", Protocol: "ICMP"},
	}}
	if r := Report(emptyIPs, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("ICMP with empty IPs triggered: %+v", r.Items)
	}
	zeroLen := Facts{Packets: []PacketFact{
		{Seq: 1, TSNs: ns(1), SrcIP: "10.0.9.9", DstIP: "8.8.8.8", WireLen: 0},
		{Seq: 2, TSNs: ns(2), SrcIP: "10.0.9.9", DstIP: "8.8.8.8", WireLen: 0},
	}}
	if r := Report(zeroLen, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("zero-length transfer triggered: %+v", r.Items)
	}
	same := Facts{Packets: []PacketFact{{Seq: 1, SrcIP: "10.0.9.9", DstIP: "10.0.9.9", WireLen: 2000000}}}
	if r := Report(same, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("same-IP transfer triggered: %+v", r.Items)
	}
	strong := Facts{TLS: []TLSFact{{Seq: 1, SrcIP: "10.0.9.1", DstIP: "10.0.9.2", SelectedCipher: "0x1302"}}}
	if r := Report(strong, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("strong cipher triggered: %+v", r.Items)
	}
	weak := Facts{TLS: []TLSFact{{Seq: 1, SrcIP: "10.0.9.1", DstIP: "10.0.9.2", SelectedCipher: " 0x000A "}}}
	if r := Report(weak, Options{Limit: 10}); r.Total != 1 || r.Items[0].RuleID != "weak_cipher" {
		t.Errorf("weak cipher = %+v", r.Items)
	}
}

func TestWeakCipherAggregatesReversedEndpoints(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	ns := func(sec int64) int64 { return base.Add(time.Duration(sec) * time.Second).UnixNano() }
	facts := Facts{TLS: []TLSFact{
		{Seq: 10, TSNs: ns(10), SrcIP: "10.0.9.2", DstIP: "10.0.9.1", SNI: "example.com", SelectedCipher: "0x0004"},
		{Seq: 12, TSNs: ns(12), SrcIP: "10.0.9.1", DstIP: "10.0.9.2", SNI: "example.com", SelectedCipher: "0x0004"},
	}}
	report := Report(facts, Options{Limit: 10})
	if report.Total != 1 || len(report.Items) != 1 {
		t.Fatalf("weak cipher aggregation = total %d items %+v", report.Total, report.Items)
	}
	alert := report.Items[0]
	if alert.RuleID != "weak_cipher" || alert.Count != 2 || alert.EvidenceSeq != 10 ||
		alert.Filter != "tls && ip.addr==10.0.9.1 && ip.addr==10.0.9.2" {
		t.Errorf("weak cipher aggregate = %+v", alert)
	}
	if alert.FirstTS == nil || alert.LastTS == nil ||
		alert.FirstTS.Time.UnixNano() != ns(10) || alert.LastTS.Time.UnixNano() != ns(12) {
		t.Errorf("weak cipher range = first %v last %v", alert.FirstTS, alert.LastTS)
	}
	if !containsEntity(alert.Entities, model.EntityDomain, "example.com") {
		t.Errorf("weak cipher entities = %+v", alert.Entities)
	}
}
