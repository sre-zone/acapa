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

func moreFactsNS(base time.Time, sec int) int64 {
	return base.Add(time.Duration(sec) * time.Second).UnixNano()
}

func morePackets(base time.Time, src, dst string, n int, mut func(i int, p *PacketFact)) []PacketFact {
	out := make([]PacketFact, 0, n)
	for i := 0; i < n; i++ {
		p := PacketFact{Seq: int64(i + 1), TSNs: moreFactsNS(base, i+1), SrcIP: src, DstIP: dst, Transport: "TCP", Network: "IPv4", Protocol: "TCP"}
		if mut != nil {
			mut(i, &p)
		}
		out = append(out, p)
	}
	return out
}

func TestExtendedRuleCatalogAndLabels(t *testing.T) {
	if len(extraRuleIDs) != 30 {
		t.Fatalf("extraRuleIDs = %d, want 30", len(extraRuleIDs))
	}
	for _, id := range append([]string{
		"port_scan", "suspicious_port", "arp_spoof", "cleartext_credentials", "dns_tunnel", "dga_domain",
		"weak_tls", "suspicious_cert", "suspicious_file", "icmp_sweep", "weak_cipher", "large_transfer",
	}, extraRuleIDs...) {
		if !ValidRuleID(id) {
			t.Errorf("ValidRuleID(%q) = false", id)
		}
	}
	if ValidRuleID("not_a_rule") {
		t.Error("ValidRuleID(not_a_rule) = true")
	}
}

func TestMoreRulesTriggerIndividually(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	ns := func(i int) int64 { return moreFactsNS(base, i) }
	port := func(p int) *int { return &p }

	cases := []struct {
		rule     string
		severity string
		category string
		facts    Facts
	}{
		{"tcp_syn_flood", SeverityHigh, CategoryRecon, Facts{Packets: morePackets(base, "10.1.0.1", "10.1.0.2", 100, func(_ int, p *PacketFact) { p.TCPFlags = model.TCPFlagSYN })}},
		{"tcp_rst_flood", SeverityMedium, CategoryRecon, Facts{Packets: morePackets(base, "10.1.1.1", "10.1.1.2", 20, func(_ int, p *PacketFact) { p.TCPFlags = model.TCPFlagRST })}},
		{"tcp_retransmission_burst", SeverityMedium, CategoryRecon, Facts{Packets: morePackets(base, "10.1.2.1", "10.1.2.2", 10, func(_ int, p *PacketFact) { p.TCPAnomalies = model.TCPAnomalyRetransmission })}},
		{"tcp_dup_ack_burst", SeverityLow, CategoryRecon, Facts{Packets: morePackets(base, "10.1.3.1", "10.1.3.2", 10, func(_ int, p *PacketFact) { p.TCPAnomalies = model.TCPAnomalyDupACK })}},
		{"tcp_zero_window", SeverityMedium, CategoryRecon, Facts{Packets: morePackets(base, "10.1.4.1", "10.1.4.2", 1, func(_ int, p *PacketFact) { p.TCPAnomalies = model.TCPAnomalyZeroWindow })}},
		{"tcp_gap_burst", SeverityMedium, CategoryRecon, Facts{Packets: morePackets(base, "10.1.5.1", "10.1.5.2", 10, func(_ int, p *PacketFact) { p.TCPAnomalies = model.TCPAnomalyGap })}},
		{"malformed_packet", SeverityHigh, CategoryRecon, Facts{Packets: morePackets(base, "10.1.6.1", "10.1.6.2", 1, func(_ int, p *PacketFact) { p.Malformed = true })}},
		{"icmp_flood", SeverityMedium, CategoryRecon, Facts{Packets: morePackets(base, "10.1.7.1", "10.1.7.2", 50, func(_ int, p *PacketFact) { p.Protocol = "ICMP"; p.Transport = "ICMP" })}},
		{"dns_nxdomain_burst", SeverityMedium, CategoryRecon, Facts{DNS: func() []DNSFact {
			out := make([]DNSFact, 5)
			for i := range out {
				out[i] = DNSFact{Seq: int64(i + 1), TSNs: ns(i + 1), SrcIP: "8.8.8.8", DstIP: "10.1.8.1", IsResponse: true, QName: "n" + string(rune('a'+i)) + ".example", QType: "A", RCode: "NXDOMAIN"}
			}
			return out
		}()}},
		{"dns_txt_burst", SeverityMedium, CategoryC2, Facts{DNS: func() []DNSFact {
			out := make([]DNSFact, 5)
			for i := range out {
				out[i] = DNSFact{Seq: int64(i + 1), TSNs: ns(i + 1), SrcIP: "10.1.9.1", DstIP: "8.8.8.8", QName: "a.example.com", QType: "TXT"}
			}
			return out
		}()}},
		{"dns_suspicious_tld", SeverityLow, CategoryC2, Facts{DNS: []DNSFact{{Seq: 1, TSNs: ns(1), SrcIP: "10.1.10.1", DstIP: "8.8.8.8", QName: "bad.top", QType: "A"}}}},
		{"dns_excessive_query_length", SeverityMedium, CategoryC2, Facts{DNS: []DNSFact{{Seq: 1, TSNs: ns(1), SrcIP: "10.1.11.1", DstIP: "8.8.8.8", QName: strings.Repeat("a", 101) + ".example.com", QType: "A"}}}},
		{"http_directory_traversal", SeverityHigh, CategoryCredential, Facts{Packets: morePackets(base, "10.2.0.1", "10.2.0.2", 1, func(_ int, p *PacketFact) { p.HTTPMethod = "GET"; p.HTTPURI = "/../../etc/passwd" })}},
		{"http_sql_injection", SeverityHigh, CategoryCredential, Facts{Packets: morePackets(base, "10.2.1.1", "10.2.1.2", 1, func(_ int, p *PacketFact) { p.HTTPMethod = "GET"; p.HTTPURI = "/search?q=1' or '1'='1" })}},
		{"http_xss_attempt", SeverityMedium, CategoryCredential, Facts{Packets: morePackets(base, "10.2.2.1", "10.2.2.2", 1, func(_ int, p *PacketFact) { p.HTTPMethod = "GET"; p.HTTPURI = "/search?q=<script>alert(1)</script>" })}},
		{"http_path_probe", SeverityMedium, CategoryRecon, Facts{Packets: morePackets(base, "10.2.3.1", "10.2.3.2", 10, func(i int, p *PacketFact) {
			p.HTTPMethod = "GET"
			p.HTTPURI = "/p" + string(rune('a'+i))
		})}},
		{"http_error_burst", SeverityLow, CategoryRecon, Facts{Packets: morePackets(base, "10.2.4.2", "10.2.4.1", 5, func(_ int, p *PacketFact) { p.HTTPStatus = 500 })}},
		{"http_sensitive_path_scan", SeverityMedium, CategoryRecon, Facts{Packets: func() []PacketFact {
			out := morePackets(base, "10.2.5.1", "10.2.5.2", 3, nil)
			out[0].HTTPMethod, out[0].HTTPURI = "GET", "/admin"
			out[1].HTTPMethod, out[1].HTTPURI = "GET", "/login"
			out[2].HTTPMethod, out[2].HTTPURI = "GET", "/.env"
			return out
		}()}},
		{"http_suspicious_method", SeverityLow, CategoryRecon, Facts{Packets: morePackets(base, "10.2.6.1", "10.2.6.2", 1, func(_ int, p *PacketFact) { p.HTTPMethod = "TRACE"; p.HTTPURI = "/" })}},
		{"http_large_upload", SeverityHigh, CategoryExfiltration, Facts{Packets: func() []PacketFact {
			pkts := morePackets(base, "10.2.7.1", "10.2.7.2", 50, nil)
			sport, dport := 50000, 80
			for i := range pkts {
				pkts[i].SrcPort, pkts[i].DstPort, pkts[i].PayloadLen = &sport, &dport, 1500
				if i == 0 {
					pkts[i].HTTPMethod, pkts[i].HTTPURI = "POST", "/upload"
				}
			}
			return pkts
		}()}},
		{"cert_weak_key", SeverityHigh, CategoryTLS, Facts{Certs: []CertFact{{SHA256: "weak-key-cert", Seq: 1, TSNs: ns(1), SubjectCN: "old.example", PublicKeyAlgorithm: "RSA", KeyBits: 1024, SignatureAlgorithm: "SHA256-RSA"}}}},
		{"cert_sha1_signature", SeverityHigh, CategoryTLS, Facts{Certs: []CertFact{{SHA256: "sha1-cert", Seq: 1, TSNs: ns(1), SubjectCN: "sha1.example", PublicKeyAlgorithm: "RSA", KeyBits: 2048, SignatureAlgorithm: "SHA1-RSA"}}}},
		{"tls_ja3_known_bad", SeverityHigh, CategoryTLS, Facts{TLS: []TLSFact{{Seq: 1, TSNs: ns(1), SrcIP: "10.3.0.1", DstIP: "10.3.0.2", SNI: "c2.example", JA3: "2f4d6b1c3a5e7f9012345678abcdef01"}}}},
		{"tls_sni_suspicious", SeverityMedium, CategoryTLS, Facts{TLS: []TLSFact{{Seq: 1, TSNs: ns(1), SrcIP: "10.3.1.1", DstIP: "10.3.1.2", SNI: "xq7v9k2m4z8b1n6p3.bad"}}}},
		{"snmp_default_community", SeverityHigh, CategoryCredential, Facts{Credentials: []CredFact{{Seq: 1, TSNs: ns(1), SrcIP: "10.4.0.1", DstIP: "10.4.0.2", Source: "snmp", Username: "(community)", Password: "public"}}}},
		{"telnet_plaintext", SeverityHigh, CategoryCredential, Facts{Credentials: []CredFact{{Seq: 1, TSNs: ns(1), SrcIP: "10.4.1.1", DstIP: "10.4.1.2", Source: "telnet", Username: "root", Password: "secret"}}}},
		{"credential_high_volume", SeverityLow, CategoryCredential, Facts{Credentials: func() []CredFact {
			out := make([]CredFact, 10)
			for i := range out {
				out[i] = CredFact{Seq: int64(i + 1), TSNs: ns(i + 1), SrcIP: "10.4.2.1", DstIP: "10.4.2.2", Source: "http_form", Username: "u" + string(rune('a'+i)), Password: "p"}
			}
			return out
		}()}},
		{"many_destinations", SeverityMedium, CategoryRecon, Facts{Packets: func() []PacketFact {
			out := morePackets(base, "10.5.0.1", "", 20, nil)
			for i := range out {
				out[i].DstIP = "10.5.1." + string(rune('a'+i))
			}
			return out
		}()}},
		{"dns_query_burst", SeverityLow, CategoryC2, Facts{DNS: func() []DNSFact {
			out := make([]DNSFact, 100)
			for i := range out {
				out[i] = DNSFact{Seq: int64(i + 1), TSNs: ns(i + 1), SrcIP: "10.1.12.1", DstIP: "8.8.8.8", QName: "example.com", QType: "A"}
			}
			return out
		}()}},
		{"file_script_transfer", SeverityMedium, CategoryFile, Facts{Files: []FileFact{{Seq: 1, TSNs: ns(1), Source: "http", Filename: "run.ps1", ContentType: "application/octet-stream", Size: 10, SHA256: "script-sha-1", Magic: "text/plain"}}}},
	}

	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			report := Report(tc.facts, Options{Limit: 200})
			var found *model.Alert
			for i := range report.Items {
				if report.Items[i].RuleID == tc.rule {
					found = &report.Items[i]
					break
				}
			}
			if found == nil {
				t.Fatalf("rule %s did not trigger; alerts = %+v", tc.rule, report.Items)
			}
			if found.Severity != tc.severity || found.Category != tc.category {
				t.Errorf("alert = severity %q category %q, want %q %q", found.Severity, found.Category, tc.severity, tc.category)
			}
			if found.Title == "" || found.Description == "" || found.Remediation == "" || found.Filter == "" ||
				found.Technique == "" || found.TechniqueName == "" || found.Tactic == "" || found.KillChain == "" ||
				len(found.Entities) == 0 {
				t.Errorf("incomplete alert = %+v", *found)
			}
			if _, _, err := filter.Compile(found.Filter); err != nil {
				t.Errorf("filter %q does not compile: %v", found.Filter, err)
			}
		})
	}
	_ = port
}

func TestMoreRuleBoundaries(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	ns := func(i int) int64 { return moreFactsNS(base, i) }
	hasRule := func(facts Facts, rule string) bool {
		for _, a := range Report(facts, Options{Limit: 500}).Items {
			if a.RuleID == rule {
				return true
			}
		}
		return false
	}
	below := map[string]Facts{
		"tcp_syn_flood": {Packets: morePackets(base, "10.1.0.1", "10.1.0.2", 99, func(_ int, p *PacketFact) { p.TCPFlags = model.TCPFlagSYN })},
		"icmp_flood":    {Packets: morePackets(base, "10.1.7.1", "10.1.7.2", 49, func(_ int, p *PacketFact) { p.Protocol = "ICMP" })},
		"dns_nxdomain_burst": {DNS: func() []DNSFact {
			out := make([]DNSFact, 4)
			for i := range out {
				out[i] = DNSFact{Seq: int64(i + 1), TSNs: ns(i + 1), SrcIP: "8.8.8.8", IsResponse: true, QName: "n.example", QType: "A", RCode: "NXDOMAIN"}
			}
			return out
		}()},
		"http_path_probe":  {Packets: morePackets(base, "10.2.3.1", "10.2.3.2", 9, func(i int, p *PacketFact) { p.HTTPMethod = "GET"; p.HTTPURI = "/p" + string(rune('a'+i)) })},
		"http_error_burst": {Packets: morePackets(base, "10.2.4.2", "10.2.4.1", 4, func(_ int, p *PacketFact) { p.HTTPStatus = 500 })},
		"http_sensitive_path_scan": {Packets: func() []PacketFact {
			out := morePackets(base, "10.2.5.1", "10.2.5.2", 2, nil)
			out[0].HTTPMethod, out[0].HTTPURI = "GET", "/admin"
			out[1].HTTPMethod, out[1].HTTPURI = "GET", "/login"
			return out
		}()},
		"many_destinations": {Packets: func() []PacketFact {
			out := morePackets(base, "10.5.0.1", "", 19, nil)
			for i := range out {
				out[i].DstIP = "10.5.1." + string(rune('a'+i))
			}
			return out
		}()},
		"dns_query_burst": {DNS: func() []DNSFact {
			out := make([]DNSFact, 99)
			for i := range out {
				out[i] = DNSFact{Seq: int64(i + 1), TSNs: ns(i + 1), SrcIP: "10.1.12.1", QName: "example.com", QType: "A"}
			}
			return out
		}()},
		"http_large_upload": {Packets: func() []PacketFact {
			var all []PacketFact
			for _, flow := range []struct {
				src, dst     string
				sport, dport int
			}{
				{"10.2.7.1", "10.2.7.2", 50000, 80},
				{"10.2.7.1", "10.2.7.3", 50001, 80},
			} {
				pkts := morePackets(base, flow.src, flow.dst, 40, nil)
				sport, dport := flow.sport, flow.dport
				for i := range pkts {
					pkts[i].SrcPort, pkts[i].DstPort, pkts[i].PayloadLen = &sport, &dport, 1500
					if i == 0 {
						pkts[i].HTTPMethod, pkts[i].HTTPURI = "POST", "/upload"
					}
				}
				all = append(all, pkts...)
			}
			return all
		}()},
	}
	for rule, facts := range below {
		if hasRule(facts, rule) {
			t.Errorf("%s triggered below threshold", rule)
		}
	}
	if hasRule(Facts{Certs: []CertFact{{SHA256: "ok", Seq: 1, TSNs: ns(1), SubjectCN: "ok.example", PublicKeyAlgorithm: "RSA", KeyBits: 2048, SignatureAlgorithm: "SHA256-RSA"}}}, "cert_weak_key") {
		t.Error("2048-bit RSA cert triggered cert_weak_key")
	}
	if hasRule(Facts{Certs: []CertFact{{SHA256: "ec-256", Seq: 1, TSNs: ns(1), SubjectCN: "ok.example", PublicKeyAlgorithm: "ECDSA", KeyBits: 256, SignatureAlgorithm: "ECDSA-SHA256"}}}, "cert_weak_key") {
		t.Error("256-bit ECDSA cert triggered cert_weak_key")
	}
	if !hasRule(Facts{Certs: []CertFact{{SHA256: "ec-224", Seq: 1, TSNs: ns(1), SubjectCN: "old.example", PublicKeyAlgorithm: "ECDSA", KeyBits: 224, SignatureAlgorithm: "ECDSA-SHA256"}}}, "cert_weak_key") {
		t.Error("224-bit ECDSA cert did not trigger cert_weak_key")
	}
	if hasRule(Facts{Credentials: []CredFact{{Seq: 1, TSNs: ns(1), SrcIP: "10.4.0.1", DstIP: "10.4.0.2", Source: "snmp", Password: "custom-community"}}}, "snmp_default_community") {
		t.Error("custom SNMP community triggered snmp_default_community")
	}
	if hasRule(Facts{Files: []FileFact{{Seq: 1, TSNs: ns(1), Source: "http", Filename: "payload.exe", SHA256: "exe", Size: 2}}}, "file_script_transfer") {
		t.Error("exe file triggered file_script_transfer")
	}
}

func TestMoreRulesEmptyAndHostileInputs(t *testing.T) {
	if items := Report(Facts{}, Options{Limit: 20}).Items; len(items) != 0 {
		t.Errorf("empty facts produced alerts: %+v", items)
	}
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	facts := Facts{
		Packets: []PacketFact{
			{Seq: 1, TSNs: moreFactsNS(base, 1), SrcIP: "", HTTPMethod: "TRACE", HTTPURI: "", HTTPStatus: 399},
			{Seq: 2, TSNs: moreFactsNS(base, 2), SrcIP: "10.9.9.9", HTTPMethod: "POST", HTTPURI: "/x", PayloadLen: 65535},
			{Seq: 3, TSNs: moreFactsNS(base, 3), SrcIP: "10.9.9.8", Protocol: "icmp"},
		},
		DNS: []DNSFact{
			{Seq: 1, TSNs: moreFactsNS(base, 1), QName: "", QType: "", RCode: "NXDOMAIN"},
			{Seq: 2, TSNs: moreFactsNS(base, 2), SrcIP: "10.9.9.7", QName: "example.com", QType: "TXT"},
		},
		TLS: []TLSFact{
			{Seq: 1, TSNs: moreFactsNS(base, 1), SrcIP: "10.9.9.6", SNI: "", JA3: ""},
			{Seq: 2, TSNs: moreFactsNS(base, 2), SrcIP: "", SNI: "xq7v9k2m4z8b1n6p3.bad", JA3: "2f4d6b1c3a5e7f9012345678abcdef01"},
		},
		Certs: []CertFact{
			{Seq: 1, TSNs: moreFactsNS(base, 1), PublicKeyAlgorithm: "ECDSA", KeyBits: 0, SignatureAlgorithm: ""},
			{Seq: 2, TSNs: moreFactsNS(base, 2), PublicKeyAlgorithm: "Ed25519", KeyBits: 256, SignatureAlgorithm: "PureEd25519"},
		},
		Credentials: []CredFact{
			{Seq: 1, TSNs: moreFactsNS(base, 1), Source: "SNMP", Password: ""},
			{Seq: 2, TSNs: moreFactsNS(base, 2), Source: "telnet", Username: "", SrcIP: ""},
		},
		Files: []FileFact{{Seq: 1, TSNs: moreFactsNS(base, 1), Filename: "", ContentType: "", Size: 0}},
	}
	for _, a := range Report(facts, Options{Limit: 200}).Items {
		if a.RuleID == "cert_weak_key" || a.RuleID == "file_script_transfer" || a.RuleID == "dns_nxdomain_burst" ||
			a.RuleID == "http_large_upload" || a.RuleID == "http_suspicious_method" || a.RuleID == "snmp_default_community" ||
			a.RuleID == "telnet_plaintext" || a.RuleID == "tls_ja3_known_bad" || a.RuleID == "tls_sni_suspicious" {
			t.Errorf("degenerate input triggered %s: %+v", a.RuleID, a)
		}
	}
}
