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
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/filter"
	"github.com/sre-zone/acapa/internal/model"
)

func intPtr(v int) *int { return &v }

func testFacts() Facts {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	ns := func(sec int64) int64 { return base.Add(time.Duration(sec) * time.Second).UnixNano() }
	var packets []PacketFact
	for port := 1; port <= 10; port++ {
		packets = append(packets, PacketFact{
			Seq: int64(port), TSNs: ns(int64(port)), SrcIP: "10.0.0.9", DstIP: "10.0.0.2",
			DstPort: intPtr(port), Transport: "TCP", Network: "IPv4",
		})
	}
	packets = append(packets,
		PacketFact{Seq: 11, TSNs: ns(11), SrcIP: "10.0.0.8", DstIP: "10.0.0.7", DstPort: intPtr(4444), Transport: "TCP", Network: "IPv4"},
		PacketFact{Seq: 12, TSNs: ns(12), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Transport: "", Network: "ARP"},
		PacketFact{Seq: 16, TSNs: ns(15), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Transport: "TCP", Network: "IPv4"},
	)
	return Facts{
		Packets: packets,
		ARP: []ARPFact{
			{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:01", Packets: 1, FirstTSNs: ns(12), LastTSNs: ns(12)},
			{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:02", Packets: 2, FirstTSNs: ns(12), LastTSNs: ns(12)},
		},
		DNS: []DNSFact{
			{Seq: 14, TSNs: ns(14), SrcIP: "10.0.0.1", QName: strings.Repeat("a", 36) + ".tunnel.example.com", QType: "TXT"},
			{Seq: 15, TSNs: ns(14), SrcIP: "10.0.0.3", QName: "xq7v9k2m4z8b1n6p3.bad", QType: "A"},
		},
		TLS: []TLSFact{
			{Seq: 16, TSNs: ns(15), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SNI: "example.com", Version: "TLS 1.0"},
			{Seq: 17, TSNs: ns(16), SrcIP: "10.0.0.2", DstIP: "10.0.0.1", Version: "TLS 1.0"},
		},
		Certs: []CertFact{{
			SHA256: "cert-sha-1", Seq: 16, TSNs: ns(15), SubjectCN: "example.com", SelfSigned: true,
			NotBeforeNS: ns(-10), NotAfterNS: ns(10),
		}},
		Credentials: []CredFact{{
			Seq: 13, TSNs: ns(13), SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			Source: "http_basic", Username: "alice", Detail: "Authorization: Basic",
		}},
		Files: []FileFact{{
			Seq: 18, TSNs: ns(18), Filename: "payload.exe", ContentType: "application/octet-stream",
			Magic: "application/octet-stream", SHA256: "file-sha-1", Size: 123,
		}},
	}
}

func TestReportAllRules(t *testing.T) {
	facts := testFacts()
	report := Report(facts, Options{Limit: 100})
	if report.Total != 9 || len(report.Items) != 9 {
		t.Fatalf("report total = %d items = %d, want 9", report.Total, len(report.Items))
	}
	if report.Summary.Total != 9 || report.Summary.Critical != 1 || report.Summary.High != 5 || report.Summary.Medium != 3 ||
		report.Summary.Low != 0 || report.Summary.Info != 0 {
		t.Errorf("summary = %+v", report.Summary)
	}
	if report.Summary.KillChain[KillChainReconnaissance] != 1 || report.Summary.KillChain[KillChainCredential] != 2 ||
		report.Summary.KillChain[KillChainC2] != 5 || report.Summary.KillChain[KillChainDefenseEvasion] != 1 ||
		report.Summary.KillChain[KillChainDelivery] != 0 || report.Summary.KillChain[KillChainExfiltration] != 0 {
		t.Errorf("kill chain = %+v", report.Summary.KillChain)
	}
	byRule := map[string]model.Alert{}
	for _, a := range report.Items {
		byRule[a.RuleID] = a
		if a.ID == "" || a.Title == "" || a.Description == "" || a.Remediation == "" || a.Filter == "" {
			t.Errorf("alert %s missing required text", a.RuleID)
		}
		if a.Technique == "" || a.TechniqueName == "" || a.Tactic == "" || a.KillChain == "" {
			t.Errorf("alert %s missing ATT&CK mapping", a.RuleID)
		}
		if a.Entities == nil || len(a.Entities) == 0 {
			t.Errorf("alert %s has no entities", a.RuleID)
		}
		if _, _, err := filter.Compile(a.Filter); err != nil {
			t.Errorf("alert %s filter %q does not compile: %v", a.RuleID, a.Filter, err)
		}
	}
	if len(byRule) != 9 {
		t.Fatalf("rules = %v, want 9 unique", byRule)
	}
	checks := map[string]struct {
		severity, category, technique, killChain string
		seq                                      int64
		count                                    int64
	}{
		"port_scan":             {SeverityHigh, CategoryRecon, "T1046", KillChainReconnaissance, 1, 10},
		"suspicious_port":       {SeverityHigh, CategoryC2, "T1571", KillChainC2, 11, 1},
		"arp_spoof":             {SeverityCritical, CategoryCredential, "T1557", KillChainCredential, 12, 2},
		"cleartext_credentials": {SeverityHigh, CategoryCredential, "T1040", KillChainCredential, 13, 1},
		"dns_tunnel":            {SeverityHigh, CategoryC2, "T1071.004", KillChainC2, 14, 1},
		"dga_domain":            {SeverityMedium, CategoryC2, "T1568.002", KillChainC2, 15, 1},
		"weak_tls":              {SeverityMedium, CategoryTLS, "T1573", KillChainC2, 16, 2},
		"suspicious_cert":       {SeverityMedium, CategoryTLS, "T1553.004", KillChainDefenseEvasion, 16, 1},
		"suspicious_file":       {SeverityHigh, CategoryFile, "T1105", KillChainC2, 18, 1},
	}
	for rule, want := range checks {
		a := byRule[rule]
		if a.Severity != want.severity || a.Category != want.category || a.Technique != want.technique ||
			a.KillChain != want.killChain || a.EvidenceSeq != want.seq || a.Count != want.count {
			t.Errorf("alert %s = %+v, want %+v", rule, a, want)
		}
	}
	if got := byRule["port_scan"].Filter; got != "ip.addr==10.0.0.9" {
		t.Errorf("port_scan filter = %q", got)
	}
	if got := byRule["suspicious_port"].Filter; got != "tcp && ip.addr==10.0.0.8 && ip.addr==10.0.0.7 && tcp.port==4444" {
		t.Errorf("suspicious_port filter = %q", got)
	}
	if got := byRule["arp_spoof"].Filter; got != "arp && ip.addr==10.0.0.1" {
		t.Errorf("arp_spoof filter = %q", got)
	}
	if got := byRule["cleartext_credentials"].Filter; got != "http && ip.addr==10.0.0.1 && ip.addr==10.0.0.2" {
		t.Errorf("cleartext_credentials filter = %q", got)
	}
	if got := byRule["weak_tls"].Filter; got != "tls && ip.addr==10.0.0.1 && ip.addr==10.0.0.2" {
		t.Errorf("weak_tls filter = %q", got)
	}
	if got := byRule["suspicious_cert"].Filter; got != "tls" {
		t.Errorf("suspicious_cert filter = %q", got)
	}
	if got := byRule["suspicious_file"].Filter; got != "http" {
		t.Errorf("suspicious_file filter = %q", got)
	}
	if !strings.Contains(byRule["dns_tunnel"].Filter, "dns && dns.qry.name==") ||
		byRule["dns_tunnel"].Entities[0].Kind != model.EntityDomain {
		t.Errorf("dns_tunnel alert = %+v", byRule["dns_tunnel"])
	}
	if a := byRule["arp_spoof"]; len(a.Entities) != 3 ||
		a.Entities[0] != (model.SecurityEntity{Kind: model.EntityIP, Value: "10.0.0.1"}) ||
		a.Entities[1] != (model.SecurityEntity{Kind: model.EntityMAC, Value: "aa:aa:aa:aa:aa:01"}) {
		t.Errorf("arp_spoof entities = %+v", a.Entities)
	}
	if a := byRule["suspicious_cert"]; !strings.Contains(a.Description, "自签名") || !strings.Contains(a.Description, "已过期") {
		t.Errorf("suspicious_cert description = %q", a.Description)
	}
	if report.Items[0].RuleID != "arp_spoof" {
		t.Errorf("first alert = %s, want critical arp_spoof first", report.Items[0].RuleID)
	}
}

func TestAssetsAndIoCs(t *testing.T) {
	report := Report(testFacts(), Options{Limit: 100})
	if report.Summary.Assets != int64(len(report.Assets)) || report.Summary.IoCs != int64(len(report.IoCs)) {
		t.Errorf("summary counts assets=%d/%d iocs=%d/%d", report.Summary.Assets, len(report.Assets), report.Summary.IoCs, len(report.IoCs))
	}
	assets := map[string]model.AssetRisk{}
	for _, a := range report.Assets {
		assets[a.Asset] = a
	}
	top := assets["10.0.0.1"]
	if top.Score != 100 || top.Level != SeverityCritical || top.Alerts != 4 || top.Kind != model.EntityIP {
		t.Errorf("top asset = %+v", top)
	}
	if len(top.Signals) != 4 || len(top.Techniques) != 4 {
		t.Errorf("top asset signals = %+v techniques = %+v", top.Signals, top.Techniques)
	}
	if second := assets["10.0.0.2"]; second.Score != 85 || second.Level != SeverityHigh || second.Alerts != 2 {
		t.Errorf("second asset = %+v", second)
	}
	for _, a := range report.Assets {
		if a.Kind == model.EntityHash || a.Kind == model.EntityFile || a.Kind == model.EntityOther {
			t.Errorf("asset list contains non-asset kind: %+v", a)
		}
	}
	iocs := map[string]model.IoC{}
	for _, i := range report.IoCs {
		iocs[i.Kind+":"+i.Value] = i
	}
	if file := iocs[model.EntityFile+":payload.exe"]; file.Score != 80 || file.Level != SeverityHigh {
		t.Errorf("file ioc = %+v", file)
	}
	if hash := iocs[model.EntityHash+":file-sha-1"]; hash.Score != 80 || hash.Alerts != 1 {
		t.Errorf("hash ioc = %+v", hash)
	}
	if _, ok := iocs[model.EntityDomain+":example.com"]; !ok {
		t.Errorf("missing domain ioc, got %+v", report.IoCs)
	}
}

func TestFilterPaginateAndEmpty(t *testing.T) {
	facts := testFacts()
	all := Report(facts, Options{Limit: 0})
	if all.Total != 9 || all.Items == nil || len(all.Items) != 0 || all.Summary.Total != 9 {
		t.Errorf("limit 0 report = %+v", all)
	}
	high := Report(facts, Options{Severity: "high", Limit: 50})
	if high.Total != 5 || len(high.Items) != 5 || high.Summary.Total != 9 {
		t.Errorf("high filter report = total %d items %d summary %+v", high.Total, len(high.Items), high.Summary)
	}
	page := Report(facts, Options{Severity: "high", Limit: 2, Offset: 1})
	want := []string{"suspicious_port", "cleartext_credentials"}
	if page.Total != 5 || len(page.Items) != 2 || page.Items[0].RuleID != want[0] || page.Items[1].RuleID != want[1] {
		t.Errorf("paged high = %+v", page.Items)
	}
	neg := Report(facts, Options{Limit: 2, Offset: -5})
	if len(neg.Items) != 2 || neg.Items[0].RuleID != "arp_spoof" {
		t.Errorf("negative offset = %+v", neg.Items)
	}
	beyond := Report(facts, Options{Limit: 2, Offset: 99})
	if beyond.Items == nil || len(beyond.Items) != 0 || beyond.Total != 9 {
		t.Errorf("offset beyond = %+v", beyond)
	}
	tlsOnly := Report(facts, Options{Category: "tls", Limit: 10})
	if tlsOnly.Total != 2 || len(tlsOnly.Items) != 2 || tlsOnly.Summary.Total != 9 {
		t.Errorf("tls category = %+v", tlsOnly)
	}
	both := Report(facts, Options{Severity: "all", Category: "all", Limit: 10})
	if both.Total != 9 || len(both.Items) != 9 {
		t.Errorf("all/all = total %d items %d", both.Total, len(both.Items))
	}
	empty := Report(Facts{}, Options{Limit: 10})
	if empty.Total != 0 || empty.Items == nil || len(empty.Items) != 0 || empty.Assets == nil || empty.IoCs == nil ||
		len(empty.Assets) != 0 || len(empty.IoCs) != 0 || len(empty.Summary.KillChain) != len(KillChainStages) {
		t.Errorf("empty report = %+v", empty)
	}
	first := Report(facts, Options{Limit: 100})
	second := Report(facts, Options{Limit: 100})
	for i := range first.Items {
		if first.Items[i].ID != second.Items[i].ID || first.Items[i].RuleID != second.Items[i].RuleID {
			t.Errorf("non-deterministic alert order/ID at %d", i)
			break
		}
	}
	seen := map[string]bool{}
	for _, a := range first.Items {
		if seen[a.ID] {
			t.Errorf("duplicate alert id %s", a.ID)
		}
		seen[a.ID] = true
	}
}

func TestRuleBoundaries(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	ns := func(sec int64) int64 { return base.Add(time.Duration(sec) * time.Second).UnixNano() }
	// 9 ports do not trigger port_scan.
	var packets []PacketFact
	for port := 1; port <= 9; port++ {
		packets = append(packets, PacketFact{Seq: int64(port), TSNs: ns(int64(port)), SrcIP: "10.0.0.9", DstPort: intPtr(port), Transport: "TCP"})
	}
	if r := Report(Facts{Packets: packets}, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("9 ports triggered alerts: %+v", r.Items)
	}
	// ARP duplicate same MAC is not spoofing.
	arpSame := Facts{ARP: []ARPFact{{IP: "10.0.0.1", MAC: "aa", Packets: 1}, {IP: "10.0.0.1", MAC: "aa", Packets: 1}}}
	if r := Report(arpSame, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("same MAC ARP spoof alert: %+v", r.Items)
	}
	// DNS tunnel thresholds: label 32 triggers, label 31 with short total does not.
	if label, ok := isDGAqname("example.com"); ok || label != "" {
		t.Errorf("example.com classified as DGA")
	}
	short := Facts{DNS: []DNSFact{{Seq: 1, TSNs: ns(1), SrcIP: "10.0.0.1", QName: strings.Repeat("a", 31) + ".x"}}}
	if r := Report(short, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("31-char label triggered DNS rule: %+v", r.Items)
	}
	long := Facts{DNS: []DNSFact{{Seq: 1, TSNs: ns(1), SrcIP: "10.0.0.1", QName: strings.Repeat("a", 32) + ".x"}}}
	if r := Report(long, Options{Limit: 10}); r.Total != 1 || r.Items[0].RuleID != "dns_tunnel" {
		t.Errorf("32-char label = %+v", r.Items)
	}
	// TLS 1.2 is not weak; clean cert does not alert; not-yet-valid cert alerts.
	clean := Facts{
		Packets: []PacketFact{{Seq: 1, TSNs: ns(5), SrcIP: "10.0.0.1", DstIP: "10.0.0.2"}},
		TLS:     []TLSFact{{Seq: 1, TSNs: ns(1), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Version: "TLS 1.2"}},
		Certs:   []CertFact{{SHA256: "ok", Seq: 1, TSNs: ns(1), SubjectCN: "ok.example", NotBeforeNS: ns(-1), NotAfterNS: ns(100)}},
	}
	if r := Report(clean, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("clean TLS/cert alerts = %+v", r.Items)
	}
	future := Facts{
		Packets: []PacketFact{{Seq: 1, TSNs: ns(5), SrcIP: "10.0.0.1", DstIP: "10.0.0.2"}},
		Certs:   []CertFact{{SHA256: "future", Seq: 1, TSNs: ns(1), SubjectCN: "future.example", NotBeforeNS: ns(50), NotAfterNS: ns(100)}},
	}
	if r := Report(future, Options{Limit: 10}); r.Total != 1 || !strings.Contains(r.Items[0].Description, "尚未生效") {
		t.Errorf("future cert = %+v", r.Items)
	}
	// File rule: text file ignored, executable extension/type triggers.
	text := Facts{Files: []FileFact{{Seq: 1, TSNs: ns(1), Filename: "notes.txt", ContentType: "text/plain", SHA256: "t"}}}
	if r := Report(text, Options{Limit: 10}); r.Total != 0 {
		t.Errorf("text file alerts = %+v", r.Items)
	}
	exe := Facts{Files: []FileFact{{Seq: 1, TSNs: ns(1), Filename: "payload.exe", ContentType: "application/octet-stream", SHA256: "e"}}}
	if r := Report(exe, Options{Limit: 10}); r.Total != 1 || r.Items[0].RuleID != "suspicious_file" {
		t.Errorf("exe file = %+v", r.Items)
	}
	msi := Facts{Files: []FileFact{{Seq: 1, TSNs: ns(1), Filename: "drop.bin", ContentType: "application/x-msdownload", SHA256: "m"}}}
	if r := Report(msi, Options{Limit: 10}); r.Total != 1 || r.Items[0].RuleID != "suspicious_file" {
		t.Errorf("msdownload content type = %+v", r.Items)
	}
	// Duplicate credential keys still get unique alert ids.
	credFacts := Facts{Credentials: []CredFact{
		{Seq: 1, TSNs: ns(1), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Source: "ftp", Username: "bob", Detail: "USER,PASS"},
		{Seq: 1, TSNs: ns(1), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Source: "ftp", Username: "bob", Detail: "USER,PASS"},
	}}
	dup := Report(credFacts, Options{Limit: 10})
	if dup.Total != 2 || dup.Items[0].ID == dup.Items[1].ID {
		t.Errorf("duplicate credential alerts = %+v", dup.Items)
	}
}

func TestDGAAndDNSFilterEdges(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	ns := func(sec int64) int64 { return base.Add(time.Duration(sec) * time.Second).UnixNano() }
	dgaCount := func(qname string) int {
		facts := Facts{DNS: []DNSFact{{Seq: 1, TSNs: ns(1), SrcIP: "10.0.0.1", QName: qname, QType: "A"}}}
		count := 0
		for _, a := range Report(facts, Options{Limit: 10}).Items {
			if a.RuleID == "dga_domain" {
				count++
			}
		}
		return count
	}
	if got := dgaCount("123456789012.bad"); got != 1 {
		t.Errorf("12-digit SLD DGA alerts = %d, want 1", got)
	}
	if got := dgaCount("12345678901.bad"); got != 0 {
		t.Errorf("11-digit SLD DGA alerts = %d, want 0", got)
	}
	if got := dgaCount("bcdfghjklmnp.bad"); got != 1 {
		t.Errorf("12-consonant SLD DGA alerts = %d, want 1", got)
	}
	if got := dgaCount("example.com"); got != 0 {
		t.Errorf("example.com DGA alerts = %d, want 0", got)
	}

	tunnelQ := strings.Repeat("a", 20) + `"` + `\` + strings.Repeat("b", 12) + ".example.com"
	facts := Facts{DNS: []DNSFact{{Seq: 2, TSNs: ns(2), SrcIP: "10.0.0.1", QName: tunnelQ, QType: "TXT"}}}
	report := Report(facts, Options{Limit: 10})
	if report.Total != 1 || report.Items[0].RuleID != "dns_tunnel" {
		t.Fatalf("quoted tunnel qname alerts = %+v", report.Items)
	}
	_, args, err := filter.Compile(report.Items[0].Filter)
	if err != nil {
		t.Fatalf("dns tunnel filter %q does not compile: %v", report.Items[0].Filter, err)
	}
	found := false
	for _, arg := range args {
		if s, ok := arg.(string); ok && s == strings.ToLower(tunnelQ) {
			found = true
		}
	}
	if !found {
		t.Errorf("compiled filter args = %#v, want qname %q", args, strings.ToLower(tunnelQ))
	}

	dotted := strings.Repeat("a", 32) + ".x.."
	facts = Facts{DNS: []DNSFact{{Seq: 3, TSNs: ns(3), SrcIP: "10.0.0.1", QName: dotted, QType: "TXT"}}}
	report = Report(facts, Options{Limit: 10})
	if report.Total != 1 || report.Items[0].RuleID != "dns_tunnel" {
		t.Fatalf("dotted tunnel qname alerts = %+v", report.Items)
	}
	wantQ := strings.Repeat("a", 32) + ".x"
	if got := report.Items[0].Entities[0].Value; got != wantQ {
		t.Errorf("dotted entity = %q, want %q", got, wantQ)
	}
	if strings.Contains(report.Items[0].Filter, "..") || !strings.Contains(report.Items[0].Filter, `"`+wantQ+`"`) {
		t.Errorf("dotted filter = %q, want normalized %q", report.Items[0].Filter, wantQ)
	}

	for _, v := range []string{"", "all", "ALL", "critical", "High", " medium ", "low", "info"} {
		if !ValidSeverityFilter(v) {
			t.Errorf("ValidSeverityFilter(%q) = false, want true", v)
		}
	}
	for _, v := range []string{"bogus", "severe", "0"} {
		if ValidSeverityFilter(v) {
			t.Errorf("ValidSeverityFilter(%q) = true, want false", v)
		}
	}
	for _, v := range []string{"", "all", "Recon", "credential", "c2", "tls", "file"} {
		if !ValidCategoryFilter(v) {
			t.Errorf("ValidCategoryFilter(%q) = false, want true", v)
		}
	}
	for _, v := range []string{"bogus", "network", "credentials"} {
		if ValidCategoryFilter(v) {
			t.Errorf("ValidCategoryFilter(%q) = true, want false", v)
		}
	}
}
