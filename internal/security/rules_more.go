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
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
)

const (
	synFloodMin          = 100
	rstFloodMin          = 20
	retransBurstMin      = 10
	dupAckBurstMin       = 10
	gapBurstMin          = 10
	icmpFloodMin         = 50
	nxdomainBurstMin     = 5
	txtBurstMin          = 5
	dnsQueryBurstMin     = 100
	dnsLongQueryLen      = 100
	httpPathProbeMin     = 10
	httpErrorBurstMin    = 5
	httpSensitivePathMin = 3
	httpLargeUploadBytes = 64 << 10
	manyDestinationsMin  = 20
	credentialVolumeMin  = 10
)

var extraRuleIDs = []string{
	"tcp_syn_flood", "tcp_rst_flood", "tcp_retransmission_burst", "tcp_dup_ack_burst",
	"tcp_zero_window", "tcp_gap_burst", "malformed_packet", "icmp_flood",
	"dns_nxdomain_burst", "dns_txt_burst", "dns_suspicious_tld", "dns_excessive_query_length",
	"http_directory_traversal", "http_sql_injection", "http_xss_attempt", "http_path_probe",
	"http_error_burst", "http_sensitive_path_scan", "http_suspicious_method", "http_large_upload",
	"cert_weak_key", "cert_sha1_signature", "tls_ja3_known_bad", "tls_sni_suspicious",
	"snmp_default_community", "telnet_plaintext", "credential_high_volume", "many_destinations",
	"dns_query_burst", "file_script_transfer",
}

func init() {
	for _, id := range extraRuleIDs {
		ruleIDs[id] = true
	}
}

var suspiciousTLDs = map[string]bool{
	".top": true, ".xyz": true, ".tk": true, ".ml": true, ".ga": true, ".cf": true, ".gq": true,
	".work": true, ".click": true, ".zip": true, ".quest": true, ".country": true, ".stream": true,
	".download": true, ".men": true, ".loan": true, ".review": true, ".racing": true, ".win": true,
}

var knownBadJA3 = map[string]bool{
	"2f4d6b1c3a5e7f9012345678abcdef01": true,
	"d4e5f60718293a4b5c6d7e8f90a1b2c3": true,
}

var scriptExtensions = map[string]bool{
	".ps1": true, ".sh": true, ".bat": true, ".cmd": true, ".vbs": true, ".js": true,
}

var sensitiveHTTPPaths = []string{"/admin", "/login", "/wp-admin", "/phpmyadmin", "/.git", "/.env", "/actuator", "/config", "/debug"}

var suspiciousHTTPMethods = map[string]bool{"TRACE": true, "TRACK": true, "DEBUG": true, "CONNECT": true}

func fileAlertFilter(source string, encrypted bool) string {
	switch {
	case encrypted:
		return "tls"
	case source == "tftp":
		return "tftp"
	case source == "smb":
		return "smb"
	}
	return "http"
}

func evaluateMore(facts Facts, b *alertBuilder, out *[]model.Alert) {
	tcpFlagFlood(facts, b, out, "tcp_syn_flood", "TCP SYN 洪泛嫌疑", "SYN", func(p PacketFact) bool {
		return p.TCPFlags&model.TCPFlagSYN != 0 && p.TCPFlags&model.TCPFlagACK == 0
	}, synFloodMin, SeverityHigh, "T1498", "Network Denial of Service", "Impact")
	tcpFlagFlood(facts, b, out, "tcp_rst_flood", "TCP RST 洪泛嫌疑", "RST", func(p PacketFact) bool {
		return p.TCPFlags&model.TCPFlagRST != 0
	}, rstFloodMin, SeverityMedium, "T1498", "Network Denial of Service", "Impact")
	tcpAnomalyRule(facts, b, out, "tcp_retransmission_burst", "TCP 重传突发", model.TCPAnomalyRetransmission, retransBurstMin, SeverityMedium, "T1498", "Network Denial of Service", "Impact")
	tcpAnomalyRule(facts, b, out, "tcp_dup_ack_burst", "TCP 重复 ACK 突发", model.TCPAnomalyDupACK, dupAckBurstMin, SeverityLow, "T1498", "Network Denial of Service", "Impact")
	tcpAnomalyRule(facts, b, out, "tcp_zero_window", "TCP 零窗口异常", model.TCPAnomalyZeroWindow, 1, SeverityMedium, "T1498", "Network Denial of Service", "Impact")
	tcpAnomalyRule(facts, b, out, "tcp_gap_burst", "TCP 序列缺口突发", model.TCPAnomalyGap, gapBurstMin, SeverityMedium, "T1498", "Network Denial of Service", "Impact")
	malformedPackets(facts, b, out)
	icmpFlood(facts, b, out)
	dnsNXDomainBurst(facts, b, out)
	dnsTxtBurst(facts, b, out)
	dnsSuspiciousTLD(facts, b, out)
	dnsExcessiveQueryLength(facts, b, out)
	httpURIThreat(facts, b, out, "http_directory_traversal", "HTTP 目录遍历尝试", []string{"../", "..\\", "..%2f", "%2e%2e"}, SeverityHigh, "T1190", "Exploit Public-Facing Application", "Initial Access", KillChainDelivery)
	httpURIThreat(facts, b, out, "http_sql_injection", "HTTP SQL 注入尝试", []string{"union select", "' or '1'='1", "\" or \"1\"=\"1", "sleep(", "benchmark(", "information_schema", "load_file("}, SeverityHigh, "T1190", "Exploit Public-Facing Application", "Initial Access", KillChainDelivery)
	httpURIThreat(facts, b, out, "http_xss_attempt", "HTTP XSS 尝试", []string{"<script", "%3cscript", "javascript:", "onerror=", "onload=", "<svg"}, SeverityMedium, "T1059.007", "JavaScript", "Execution", KillChainDelivery)
	httpPathProbe(facts, b, out)
	httpErrorBurst(facts, b, out)
	httpSensitivePathScan(facts, b, out)
	httpSuspiciousMethod(facts, b, out)
	httpLargeUpload(facts, b, out)
	certWeakKey(facts, b, out)
	certSHA1Signature(facts, b, out)
	tlsJa3KnownBad(facts, b, out)
	tlsSuspiciousSNI(facts, b, out)
	snmpDefaultCommunity(facts, b, out)
	telnetPlaintext(facts, b, out)
	credentialHighVolume(facts, b, out)
	manyDestinations(facts, b, out)
	dnsQueryBurst(facts, b, out)
	fileScriptTransfer(facts, b, out)
}

func tcpFlagFlood(facts Facts, b *alertBuilder, out *[]model.Alert, ruleID, title, flagName string, match func(PacketFact) bool, min int64, severity, technique, techniqueName, tactic string) {
	type state struct {
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
	}
	bySrc := map[string]*state{}
	for _, p := range facts.Packets {
		if p.SrcIP == "" || !match(p) {
			continue
		}
		st := bySrc[p.SrcIP]
		if st == nil {
			st = &state{}
			bySrc[p.SrcIP] = st
		}
		st.count++
		updateRange(p.Seq, p.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, src := range sortedStringKeys(bySrc) {
		st := bySrc[src]
		if st.count < min {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, src)
		alert := model.Alert{
			RuleID: ruleID, Title: title, Severity: severity, Category: CategoryRecon,
			Description: fmt.Sprintf("源 IP %s 发送了 %d 个 %s 报文（阈值 %d），疑似拒绝服务或异常扫描行为", src, st.count, flagName, min),
			Remediation: "核查来源主机与目的服务状态，在边界启用速率限制/连接跟踪保护，确认是否存在异常扫描或拒绝服务",
			Technique:   technique, TechniqueName: techniqueName, Tactic: tactic, KillChain: KillChainReconnaissance,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "tcp && ip.addr==" + src,
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, src)
	}
}

func tcpAnomalyRule(facts Facts, b *alertBuilder, out *[]model.Alert, ruleID, title string, bit uint8, min int64, severity, technique, techniqueName, tactic string) {
	type state struct {
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
	}
	bySrc := map[string]*state{}
	for _, p := range facts.Packets {
		if p.SrcIP == "" || p.TCPAnomalies&bit == 0 {
			continue
		}
		st := bySrc[p.SrcIP]
		if st == nil {
			st = &state{}
			bySrc[p.SrcIP] = st
		}
		st.count++
		updateRange(p.Seq, p.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, src := range sortedStringKeys(bySrc) {
		st := bySrc[src]
		if st.count < min {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, src)
		alert := model.Alert{
			RuleID: ruleID, Title: title, Severity: severity, Category: CategoryRecon,
			Description: fmt.Sprintf("源 IP %s 触发 %d 次 TCP 异常（阈值 %d），可能为网络故障、中间设备干扰或流量注入", src, st.count, min),
			Remediation: "检查链路质量与 MTU/防火墙状态，确认是否为重传、零窗口或报文丢失导致的协议异常",
			Technique:   technique, TechniqueName: techniqueName, Tactic: tactic, KillChain: KillChainReconnaissance,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "tcp && ip.addr==" + src,
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, src)
	}
}

func malformedPackets(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
	}
	bySrc := map[string]*state{}
	for _, p := range facts.Packets {
		if !p.Malformed || p.SrcIP == "" {
			continue
		}
		st := bySrc[p.SrcIP]
		if st == nil {
			st = &state{}
			bySrc[p.SrcIP] = st
		}
		st.count++
		updateRange(p.Seq, p.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, src := range sortedStringKeys(bySrc) {
		st := bySrc[src]
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, src)
		alert := model.Alert{
			RuleID: "malformed_packet", Title: "畸形报文", Severity: SeverityHigh, Category: CategoryRecon,
			Description: fmt.Sprintf("源 IP %s 发送了 %d 个畸形或无法解码的报文，可能为协议混淆、模糊测试或规避检测", src, st.count),
			Remediation: "检查来源主机与链路设备，确认是否存在畸形报文攻击或解析规避尝试",
			Technique:   "T1027", TechniqueName: "Obfuscated Files or Information", Tactic: "Defense Evasion", KillChain: KillChainDefenseEvasion,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "malformed && ip.addr==" + src,
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, src)
	}
}

func icmpFlood(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
	}
	bySrc := map[string]*state{}
	for _, p := range facts.Packets {
		if p.SrcIP == "" {
			continue
		}
		proto := strings.ToUpper(strings.TrimSpace(p.Protocol))
		if proto != "ICMP" && proto != "ICMPV6" {
			continue
		}
		st := bySrc[p.SrcIP]
		if st == nil {
			st = &state{}
			bySrc[p.SrcIP] = st
		}
		st.count++
		updateRange(p.Seq, p.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, src := range sortedStringKeys(bySrc) {
		st := bySrc[src]
		if st.count < icmpFloodMin {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, src)
		alert := model.Alert{
			RuleID: "icmp_flood", Title: "ICMP 洪泛嫌疑", Severity: SeverityMedium, Category: CategoryRecon,
			Description: fmt.Sprintf("源 IP %s 发送了 %d 个 ICMP/ICMPv6 报文（阈值 %d），疑似洪泛或探测行为", src, st.count, icmpFloodMin),
			Remediation: "限制 ICMP 速率并排查来源主机，确认是否需要保留必要的连通性探测",
			Technique:   "T1498", TechniqueName: "Network Denial of Service", Tactic: "Impact", KillChain: KillChainReconnaissance,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "(icmp || icmpv6) && ip.addr==" + src,
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, src)
	}
}

func dnsNXDomainBurst(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
		qname             string
	}
	bySrc := map[string]*state{}
	for _, d := range facts.DNS {
		if !d.IsResponse || !strings.EqualFold(strings.TrimSpace(d.RCode), "NXDOMAIN") || d.SrcIP == "" {
			continue
		}
		st := bySrc[d.SrcIP]
		if st == nil {
			st = &state{qname: d.QName}
			bySrc[d.SrcIP] = st
		}
		st.count++
		if st.qname == "" {
			st.qname = d.QName
		}
		updateRange(d.Seq, d.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, src := range sortedStringKeys(bySrc) {
		st := bySrc[src]
		if st.count < nxdomainBurstMin {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, src)
		appendEntity(&entities, seen, model.EntityDomain, st.qname)
		alert := model.Alert{
			RuleID: "dns_nxdomain_burst", Title: "DNS NXDOMAIN 突发", Severity: SeverityMedium, Category: CategoryRecon,
			Description: fmt.Sprintf("DNS 服务器 %s 返回 %d 次 NXDOMAIN（阈值 %d），疑似域名枚举或子域爆破", src, st.count, nxdomainBurstMin),
			Remediation: "检查 DNS 查询来源与域名枚举行为，在 DNS 服务器上启用响应速率限制和日志审计",
			Technique:   "T1590", TechniqueName: "Gather Victim Network Information", Tactic: "Reconnaissance", KillChain: KillChainReconnaissance,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "dns && ip.addr==" + src,
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, src)
	}
}

func dnsTxtBurst(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
	}
	bySrc := map[string]*state{}
	for _, d := range facts.DNS {
		if d.IsResponse || !strings.EqualFold(strings.TrimSpace(d.QType), "TXT") || d.SrcIP == "" {
			continue
		}
		st := bySrc[d.SrcIP]
		if st == nil {
			st = &state{}
			bySrc[d.SrcIP] = st
		}
		st.count++
		updateRange(d.Seq, d.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, src := range sortedStringKeys(bySrc) {
		st := bySrc[src]
		if st.count < txtBurstMin {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, src)
		alert := model.Alert{
			RuleID: "dns_txt_burst", Title: "DNS TXT 查询突发", Severity: SeverityMedium, Category: CategoryC2,
			Description: fmt.Sprintf("源 IP %s 发起 %d 次 TXT 查询（阈值 %d），可能利用 DNS TXT 记录进行隐蔽数据通道", src, st.count, txtBurstMin),
			Remediation: "核查 TXT 查询目标与内容，阻断可疑域名并检查主机是否存在隧道工具",
			Technique:   "T1071.004", TechniqueName: "Application Layer Protocol: DNS", Tactic: "Command and Control", KillChain: KillChainC2,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "dns && ip.addr==" + src,
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, src)
	}
}

func dnsSuspiciousTLD(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
		clientIP          string
		tld               string
	}
	states := map[string]*state{}
	for _, d := range facts.DNS {
		if d.IsResponse {
			continue
		}
		q := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d.QName), "."))
		if q == "" {
			continue
		}
		tld := ""
		for suffix := range suspiciousTLDs {
			if strings.HasSuffix(q, suffix) {
				tld = suffix
				break
			}
		}
		if tld == "" {
			continue
		}
		st := states[q]
		if st == nil {
			st = &state{clientIP: d.SrcIP, tld: tld}
			states[q] = st
		}
		st.count++
		updateRange(d.Seq, d.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, q := range sortedStringKeys(states) {
		st := states[q]
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityDomain, q)
		appendEntity(&entities, seen, model.EntityIP, st.clientIP)
		alert := model.Alert{
			RuleID: "dns_suspicious_tld", Title: "可疑顶级域查询", Severity: SeverityLow, Category: CategoryC2,
			Description: fmt.Sprintf("域名 %s 使用高风险或滥用常见顶级域 %s，疑似恶意基础设施", q, st.tld),
			Remediation: "核实域名信誉与业务必要性，必要时在 DNS 层阻断该顶级域",
			Technique:   "T1583.001", TechniqueName: "Acquire Infrastructure: Domains", Tactic: "Resource Development", KillChain: KillChainDelivery,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: dnsFilter(q),
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, q)
	}
}

func dnsExcessiveQueryLength(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
		clientIP          string
	}
	states := map[string]*state{}
	for _, d := range facts.DNS {
		if d.IsResponse {
			continue
		}
		q := strings.TrimSpace(d.QName)
		if len(q) <= dnsLongQueryLen {
			continue
		}
		st := states[q]
		if st == nil {
			st = &state{clientIP: d.SrcIP}
			states[q] = st
		}
		st.count++
		updateRange(d.Seq, d.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, q := range sortedStringKeys(states) {
		st := states[q]
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityDomain, q)
		appendEntity(&entities, seen, model.EntityIP, st.clientIP)
		alert := model.Alert{
			RuleID: "dns_excessive_query_length", Title: "DNS 查询名过长", Severity: SeverityMedium, Category: CategoryC2,
			Description: fmt.Sprintf("域名查询 %q 长度 %d 超过阈值 %d，可能用于 DNS 隧道数据编码", q, len(q), dnsLongQueryLen),
			Remediation: "检查该域名与查询主机，确认是否存在 DNS 隧道工具或异常业务",
			Technique:   "T1071.004", TechniqueName: "Application Layer Protocol: DNS", Tactic: "Command and Control", KillChain: KillChainC2,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: dnsFilter(q),
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, q)
	}
}

func httpURIThreat(facts Facts, b *alertBuilder, out *[]model.Alert, ruleID, title string, markers []string, severity, technique, techniqueName, tactic, killChain string) {
	type state struct {
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
		uri               string
		dstIP             string
	}
	states := map[string]*state{}
	for _, p := range facts.Packets {
		if p.SrcIP == "" || p.HTTPURI == "" {
			continue
		}
		lower := strings.ToLower(p.HTTPURI)
		matched := false
		for _, marker := range markers {
			if strings.Contains(lower, marker) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		st := states[p.SrcIP]
		if st == nil {
			st = &state{uri: p.HTTPURI, dstIP: p.DstIP}
			states[p.SrcIP] = st
		}
		st.count++
		updateRange(p.Seq, p.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, src := range sortedStringKeys(states) {
		st := states[src]
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, src)
		appendEntity(&entities, seen, model.EntityIP, st.dstIP)
		alert := model.Alert{
			RuleID: ruleID, Title: title, Severity: severity, Category: CategoryCredential,
			Description: fmt.Sprintf("源 IP %s 发起 %d 次可疑 HTTP 请求，示例 URI %q，疑似 Web 应用攻击尝试", src, st.count, st.uri),
			Remediation: "检查 Web 服务访问日志与 WAF 规则，修补对应应用漏洞并阻断恶意来源",
			Technique:   technique, TechniqueName: techniqueName, Tactic: tactic, KillChain: killChain,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "http && ip.addr==" + src,
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, src)
	}
}

func httpPathProbe(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		uris              map[string]struct{}
		firstSeq, firstTS int64
		lastTS            int64
	}
	bySrc := map[string]*state{}
	for _, p := range facts.Packets {
		if p.SrcIP == "" || p.HTTPURI == "" || p.HTTPMethod == "" {
			continue
		}
		st := bySrc[p.SrcIP]
		if st == nil {
			st = &state{uris: map[string]struct{}{}}
			bySrc[p.SrcIP] = st
		}
		st.uris[p.HTTPURI] = struct{}{}
		updateRange(p.Seq, p.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, src := range sortedStringKeys(bySrc) {
		st := bySrc[src]
		if len(st.uris) < httpPathProbeMin {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, src)
		alert := model.Alert{
			RuleID: "http_path_probe", Title: "HTTP 路径探测嫌疑", Severity: SeverityMedium, Category: CategoryRecon,
			Description: fmt.Sprintf("源 IP %s 请求了 %d 个不同 HTTP URI（阈值 %d），疑似目录/路径枚举探测", src, len(st.uris), httpPathProbeMin),
			Remediation: "检查 Web 服务访问日志与异常请求来源，启用访问频率限制并阻断探测源",
			Technique:   "T1595.002", TechniqueName: "Active Scanning: Vulnerability Scanning", Tactic: "Reconnaissance", KillChain: KillChainReconnaissance,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "http && ip.addr==" + src,
			Count: int64(len(st.uris)), FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, src)
	}
}

func httpErrorBurst(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
	}
	bySrc := map[string]*state{}
	for _, p := range facts.Packets {
		if p.SrcIP == "" || p.HTTPStatus < 400 {
			continue
		}
		st := bySrc[p.SrcIP]
		if st == nil {
			st = &state{}
			bySrc[p.SrcIP] = st
		}
		st.count++
		updateRange(p.Seq, p.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, src := range sortedStringKeys(bySrc) {
		st := bySrc[src]
		if st.count < httpErrorBurstMin {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, src)
		alert := model.Alert{
			RuleID: "http_error_burst", Title: "HTTP 错误响应突发", Severity: SeverityLow, Category: CategoryRecon,
			Description: fmt.Sprintf("HTTP 服务 %s 返回了 %d 个 4xx/5xx 响应（阈值 %d），可能存在探测、故障或暴力破解", src, st.count, httpErrorBurstMin),
			Remediation: "检查服务端错误日志与请求来源，修复异常接口并限制高频失败请求",
			Technique:   "T1595", TechniqueName: "Active Scanning", Tactic: "Reconnaissance", KillChain: KillChainReconnaissance,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "http && ip.addr==" + src,
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, src)
	}
}

func httpSensitivePathScan(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		paths             map[string]struct{}
		firstSeq, firstTS int64
		lastTS            int64
	}
	bySrc := map[string]*state{}
	for _, p := range facts.Packets {
		if p.SrcIP == "" || p.HTTPURI == "" || p.HTTPMethod == "" {
			continue
		}
		lower := strings.ToLower(p.HTTPURI)
		sensitive := false
		for _, prefix := range sensitiveHTTPPaths {
			if strings.HasPrefix(lower, prefix) {
				sensitive = true
				break
			}
		}
		if !sensitive {
			continue
		}
		st := bySrc[p.SrcIP]
		if st == nil {
			st = &state{paths: map[string]struct{}{}}
			bySrc[p.SrcIP] = st
		}
		st.paths[p.HTTPURI] = struct{}{}
		updateRange(p.Seq, p.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, src := range sortedStringKeys(bySrc) {
		st := bySrc[src]
		if len(st.paths) < httpSensitivePathMin {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, src)
		alert := model.Alert{
			RuleID: "http_sensitive_path_scan", Title: "HTTP 敏感路径探测", Severity: SeverityMedium, Category: CategoryRecon,
			Description: fmt.Sprintf("源 IP %s 探测了 %d 个敏感管理/配置路径（阈值 %d），疑似后台与敏感文件枚举", src, len(st.paths), httpSensitivePathMin),
			Remediation: "限制管理路径公网暴露，启用认证与访问控制并检查 Web 日志",
			Technique:   "T1595.002", TechniqueName: "Active Scanning: Vulnerability Scanning", Tactic: "Reconnaissance", KillChain: KillChainReconnaissance,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "http && ip.addr==" + src,
			Count: int64(len(st.paths)), FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, src)
	}
}

func httpSuspiciousMethod(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		methods           map[string]struct{}
		firstSeq, firstTS int64
		lastTS            int64
	}
	bySrc := map[string]*state{}
	for _, p := range facts.Packets {
		method := strings.ToUpper(strings.TrimSpace(p.HTTPMethod))
		if p.SrcIP == "" || !suspiciousHTTPMethods[method] {
			continue
		}
		st := bySrc[p.SrcIP]
		if st == nil {
			st = &state{methods: map[string]struct{}{}}
			bySrc[p.SrcIP] = st
		}
		st.methods[method] = struct{}{}
		updateRange(p.Seq, p.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, src := range sortedStringKeys(bySrc) {
		st := bySrc[src]
		methods := make([]string, 0, len(st.methods))
		for m := range st.methods {
			methods = append(methods, m)
		}
		sort.Strings(methods)
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, src)
		alert := model.Alert{
			RuleID: "http_suspicious_method", Title: "可疑 HTTP 方法", Severity: SeverityLow, Category: CategoryRecon,
			Description: fmt.Sprintf("源 IP %s 使用了可疑 HTTP 方法 %s，可能用于探测或跨站追踪", src, strings.Join(methods, "/")),
			Remediation: "在 Web 服务器禁用 TRACE/TRACK/DEBUG 等不必要方法，检查访问日志与来源",
			Technique:   "T1595.002", TechniqueName: "Active Scanning: Vulnerability Scanning", Tactic: "Reconnaissance", KillChain: KillChainReconnaissance,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "http && ip.addr==" + src,
			Count: int64(len(methods)), FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, src)
	}
}

func factPort(p *int) int {
	if p == nil {
		return -1
	}
	return *p
}

func httpLargeUpload(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		bytes             int64
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
		src, dst, uri     string
	}
	states := map[string]*state{}
	for _, p := range facts.Packets {
		method := strings.ToUpper(strings.TrimSpace(p.HTTPMethod))
		key := fmt.Sprintf("%s|%d|%s|%d", p.SrcIP, factPort(p.SrcPort), p.DstIP, factPort(p.DstPort))
		st := states[key]
		if st == nil {
			if p.SrcIP == "" || method != "POST" && method != "PUT" && method != "PATCH" {
				continue
			}
			st = &state{src: p.SrcIP, dst: p.DstIP, uri: p.HTTPURI}
			states[key] = st
		}
		if p.PayloadLen <= 0 {
			continue
		}
		st.bytes += p.PayloadLen
		st.count++
		updateRange(p.Seq, p.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, key := range sortedStringKeys(states) {
		st := states[key]
		if st.bytes < httpLargeUploadBytes {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, st.src)
		appendEntity(&entities, seen, model.EntityIP, st.dst)
		filter := "http && ip.addr==" + st.src
		if st.dst != "" && st.dst != st.src {
			filter += " && ip.addr==" + st.dst
		}
		alert := model.Alert{
			RuleID: "http_large_upload", Title: "HTTP 大流量上传", Severity: SeverityHigh, Category: CategoryExfiltration,
			Description: fmt.Sprintf("源 IP %s 通过 %s 向 %s 上传了 %d 字节数据（%d 个包），疑似数据外传", st.src, st.uri, st.dst, st.bytes, st.count),
			Remediation: "核实上传接口与目的主机，检查是否存在敏感数据外泄并限制异常大文件上传",
			Technique:   "T1041", TechniqueName: "Exfiltration Over C2 Channel", Tactic: "Exfiltration", KillChain: KillChainExfiltration,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: filter,
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, key)
	}
}

func certWeakKey(facts Facts, b *alertBuilder, out *[]model.Alert) {
	for _, c := range facts.Certs {
		alg := strings.ToUpper(strings.TrimSpace(c.PublicKeyAlgorithm))
		weak := false
		switch {
		case strings.Contains(alg, "RSA") && c.KeyBits > 0 && c.KeyBits < 2048:
			weak = true
		case (strings.Contains(alg, "EC") || strings.Contains(alg, "ECDSA")) && c.KeyBits > 0 && c.KeyBits < 256:
			weak = true
		case alg == "DSA" && c.KeyBits > 0 && c.KeyBits < 2048:
			weak = true
		}
		if !weak {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityHash, c.SHA256)
		appendEntity(&entities, seen, model.EntityDomain, c.SubjectCN)
		alert := model.Alert{
			RuleID: "cert_weak_key", Title: "弱证书密钥长度", Severity: SeverityHigh, Category: CategoryTLS,
			Description: fmt.Sprintf("证书 %s 使用 %s %d 位密钥，低于安全基线，可能被暴力破解", c.SubjectCN, c.PublicKeyAlgorithm, c.KeyBits),
			Remediation: "更换为 RSA >= 2048 位或 ECDSA >= 256 位的证书并更新服务端配置",
			Technique:   "T1600", TechniqueName: "Weaken Encryption", Tactic: "Defense Evasion", KillChain: KillChainDefenseEvasion,
			Entities: entities, EvidenceSeq: c.Seq, Filter: "tls", Count: 1,
			FirstTS: nanoPtr(c.TSNs), LastTS: nanoPtr(c.TSNs),
		}
		b.add(out, alert, c.SHA256)
	}
}

func certSHA1Signature(facts Facts, b *alertBuilder, out *[]model.Alert) {
	for _, c := range facts.Certs {
		alg := strings.ToLower(strings.TrimSpace(c.SignatureAlgorithm))
		if !strings.Contains(alg, "sha1") && !strings.Contains(alg, "md5") {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityHash, c.SHA256)
		appendEntity(&entities, seen, model.EntityDomain, c.SubjectCN)
		alert := model.Alert{
			RuleID: "cert_sha1_signature", Title: "证书弱签名算法", Severity: SeverityHigh, Category: CategoryTLS,
			Description: fmt.Sprintf("证书 %s 使用弱签名算法 %s，存在伪造和碰撞风险", c.SubjectCN, c.SignatureAlgorithm),
			Remediation: "重新签发使用 SHA-256 或更强签名算法的证书",
			Technique:   "T1553.004", TechniqueName: "Subvert Trust Controls: Install Root Certificate", Tactic: "Defense Evasion", KillChain: KillChainDefenseEvasion,
			Entities: entities, EvidenceSeq: c.Seq, Filter: "tls", Count: 1,
			FirstTS: nanoPtr(c.TSNs), LastTS: nanoPtr(c.TSNs),
		}
		b.add(out, alert, c.SHA256)
	}
}

func tlsJa3KnownBad(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
		src, dst, sni     string
	}
	states := map[string]*state{}
	for _, t := range facts.TLS {
		ja3 := strings.ToLower(strings.TrimSpace(t.JA3))
		if t.SrcIP == "" || !knownBadJA3[ja3] {
			continue
		}
		st := states[ja3]
		if st == nil {
			st = &state{src: t.SrcIP, dst: t.DstIP, sni: t.SNI}
			states[ja3] = st
		}
		st.count++
		updateRange(t.Seq, t.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, ja3 := range sortedStringKeys(states) {
		st := states[ja3]
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, st.src)
		appendEntity(&entities, seen, model.EntityIP, st.dst)
		appendEntity(&entities, seen, model.EntityDomain, st.sni)
		appendEntity(&entities, seen, model.EntityOther, ja3)
		alert := model.Alert{
			RuleID: "tls_ja3_known_bad", Title: "已知恶意 TLS 指纹", Severity: SeverityHigh, Category: CategoryTLS,
			Description: fmt.Sprintf("TLS 客户端指纹 JA3 %s 命中已知可疑指纹库，可能为恶意工具或自动化框架", ja3),
			Remediation: "结合主机进程与流量上下文确认客户端身份，阻断可疑外联并排查失陷主机",
			Technique:   "T1071.001", TechniqueName: "Application Layer Protocol: Web Protocols", Tactic: "Command and Control", KillChain: KillChainC2,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "tls && ip.addr==" + st.src,
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, ja3)
	}
}

func tlsSuspiciousSNI(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
		src               string
	}
	states := map[string]*state{}
	for _, t := range facts.TLS {
		sni := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(t.SNI), "."))
		if t.SrcIP == "" || sni == "" {
			continue
		}
		if _, ok := isDGAqname(sni); !ok {
			continue
		}
		st := states[sni]
		if st == nil {
			st = &state{src: t.SrcIP}
			states[sni] = st
		}
		st.count++
		updateRange(t.Seq, t.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, sni := range sortedStringKeys(states) {
		st := states[sni]
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityDomain, sni)
		appendEntity(&entities, seen, model.EntityIP, st.src)
		alert := model.Alert{
			RuleID: "tls_sni_suspicious", Title: "可疑 TLS SNI 域名", Severity: SeverityMedium, Category: CategoryTLS,
			Description: fmt.Sprintf("TLS 握手 SNI %s 具有高度随机标签，疑似 DGA 或 C2 域名", sni),
			Remediation: "核实目标域名与业务来源，阻断可疑 TLS 外联并检查主机",
			Technique:   "T1071.001", TechniqueName: "Application Layer Protocol: Web Protocols", Tactic: "Command and Control", KillChain: KillChainC2,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "tls && ip.addr==" + st.src,
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, sni)
	}
}

func snmpDefaultCommunity(facts Facts, b *alertBuilder, out *[]model.Alert) {
	seenCred := map[string]bool{}
	for _, c := range facts.Credentials {
		if strings.ToLower(strings.TrimSpace(c.Source)) != "snmp" || c.SrcIP == "" {
			continue
		}
		community := strings.ToLower(strings.TrimSpace(c.Password))
		if community != "public" && community != "private" {
			continue
		}
		key := c.SrcIP + "|" + c.DstIP + "|" + community
		if seenCred[key] {
			continue
		}
		seenCred[key] = true
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, c.SrcIP)
		appendEntity(&entities, seen, model.EntityIP, c.DstIP)
		filter := credentialFilter(c)
		if strings.TrimSpace(filter) == "" {
			filter = "plaintext"
		}
		alert := model.Alert{
			RuleID: "snmp_default_community", Title: "SNMP 默认 community", Severity: SeverityHigh, Category: CategoryCredential,
			Description: fmt.Sprintf("检测到来自 %s 的 SNMP 默认 community 字符串 %q，可被用于读取或篡改设备配置", c.SrcIP, c.Password),
			Remediation: "修改 SNMP community 为强随机值或升级到 SNMPv3，并限制管理网络访问",
			Technique:   "T1040", TechniqueName: "Network Sniffing", Tactic: "Credential Access", KillChain: KillChainCredential,
			Entities: entities, EvidenceSeq: c.Seq, Filter: filter,
			Count: 1, FirstTS: nanoPtr(c.TSNs), LastTS: nanoPtr(c.TSNs),
		}
		b.add(out, alert, key)
	}
}

func telnetPlaintext(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
		cred              CredFact
	}
	byKey := map[string]*state{}
	for _, c := range facts.Credentials {
		if strings.ToLower(strings.TrimSpace(c.Source)) != "telnet" || c.SrcIP == "" {
			continue
		}
		key := c.SrcIP + "|" + c.DstIP
		st := byKey[key]
		if st == nil {
			st = &state{cred: c}
			byKey[key] = st
		}
		st.count++
		updateRange(c.Seq, c.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, key := range sortedStringKeys(byKey) {
		st := byKey[key]
		c := st.cred
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, c.SrcIP)
		appendEntity(&entities, seen, model.EntityIP, c.DstIP)
		filter := credentialFilter(c)
		if strings.TrimSpace(filter) == "" {
			filter = "telnet"
		}
		alert := model.Alert{
			RuleID: "telnet_plaintext", Title: "Telnet 明文认证", Severity: SeverityHigh, Category: CategoryCredential,
			Description: fmt.Sprintf("检测到来自 %s 的 Telnet 明文登录凭据（用户 %s）", c.SrcIP, c.Username),
			Remediation: "停用 Telnet 并改用 SSH，轮换已暴露的账号口令",
			Technique:   "T1040", TechniqueName: "Network Sniffing", Tactic: "Credential Access", KillChain: KillChainCredential,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: filter,
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, key)
	}
}

func credentialHighVolume(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
	}
	bySrc := map[string]*state{}
	for _, c := range facts.Credentials {
		if c.SrcIP == "" {
			continue
		}
		st := bySrc[c.SrcIP]
		if st == nil {
			st = &state{}
			bySrc[c.SrcIP] = st
		}
		st.count++
		updateRange(c.Seq, c.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, src := range sortedStringKeys(bySrc) {
		st := bySrc[src]
		if st.count < credentialVolumeMin {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, src)
		alert := model.Alert{
			RuleID: "credential_high_volume", Title: "高频凭据传输", Severity: SeverityLow, Category: CategoryCredential,
			Description: fmt.Sprintf("源 IP %s 触发了 %d 条明文凭据提取记录（阈值 %d），可能存在批量认证或凭据枚举", src, st.count, credentialVolumeMin),
			Remediation: "审查来源主机的认证行为与业务脚本，启用加密协议并限制认证重试",
			Technique:   "T1078", TechniqueName: "Valid Accounts", Tactic: "Credential Access", KillChain: KillChainCredential,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "ip.addr==" + src,
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, src)
	}
}

func manyDestinations(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		dsts              map[string]struct{}
		firstSeq, firstTS int64
		lastTS            int64
	}
	bySrc := map[string]*state{}
	for _, p := range facts.Packets {
		if p.SrcIP == "" || p.DstIP == "" || p.SrcIP == p.DstIP {
			continue
		}
		st := bySrc[p.SrcIP]
		if st == nil {
			st = &state{dsts: map[string]struct{}{}}
			bySrc[p.SrcIP] = st
		}
		st.dsts[p.DstIP] = struct{}{}
		updateRange(p.Seq, p.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, src := range sortedStringKeys(bySrc) {
		st := bySrc[src]
		if len(st.dsts) < manyDestinationsMin {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, src)
		alert := model.Alert{
			RuleID: "many_destinations", Title: "主机访问大量目的地址", Severity: SeverityMedium, Category: CategoryRecon,
			Description: fmt.Sprintf("源 IP %s 访问了 %d 个不同目的 IP（阈值 %d），疑似横向扫描或蠕虫扩散", src, len(st.dsts), manyDestinationsMin),
			Remediation: "核查来源主机的行为与进程，隔离异常主机并检查内网横向移动迹象",
			Technique:   "T1046", TechniqueName: "Network Service Discovery", Tactic: "Discovery", KillChain: KillChainReconnaissance,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "ip.addr==" + src,
			Count: int64(len(st.dsts)), FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, src)
	}
}

func dnsQueryBurst(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
	}
	bySrc := map[string]*state{}
	for _, d := range facts.DNS {
		if d.IsResponse || d.SrcIP == "" {
			continue
		}
		st := bySrc[d.SrcIP]
		if st == nil {
			st = &state{}
			bySrc[d.SrcIP] = st
		}
		st.count++
		updateRange(d.Seq, d.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, src := range sortedStringKeys(bySrc) {
		st := bySrc[src]
		if st.count < dnsQueryBurstMin {
			continue
		}
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityIP, src)
		alert := model.Alert{
			RuleID: "dns_query_burst", Title: "DNS 查询突发", Severity: SeverityLow, Category: CategoryC2,
			Description: fmt.Sprintf("源 IP %s 发起了 %d 次 DNS 查询（阈值 %d），疑似域名扫描、隧道或异常客户端", src, st.count, dnsQueryBurstMin),
			Remediation: "检查客户端 DNS 行为与解析日志，确认是否存在恶意软件或隧道活动",
			Technique:   "T1071.004", TechniqueName: "Application Layer Protocol: DNS", Tactic: "Command and Control", KillChain: KillChainC2,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: "dns && ip.addr==" + src,
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, src)
	}
}

func fileScriptTransfer(facts Facts, b *alertBuilder, out *[]model.Alert) {
	type state struct {
		file              FileFact
		count             int64
		firstSeq, firstTS int64
		lastTS            int64
	}
	states := map[string]*state{}
	for _, f := range facts.Files {
		ext := strings.ToLower(filepath.Ext(f.Filename))
		if !scriptExtensions[ext] {
			continue
		}
		key := f.SHA256
		if key == "" {
			key = fmt.Sprintf("%d|%s", f.Seq, f.Filename)
		}
		st := states[key]
		if st == nil {
			st = &state{file: f}
			states[key] = st
		}
		st.count++
		updateRange(f.Seq, f.TSNs, &st.firstSeq, &st.firstTS, &st.lastTS)
	}
	for _, key := range sortedStringKeys(states) {
		st := states[key]
		f := st.file
		seen := map[entityKey]bool{}
		var entities []model.SecurityEntity
		appendEntity(&entities, seen, model.EntityHash, f.SHA256)
		appendEntity(&entities, seen, model.EntityFile, f.Filename)
		alert := model.Alert{
			RuleID: "file_script_transfer", Title: "脚本文件传输", Severity: SeverityMedium, Category: CategoryFile,
			Description: fmt.Sprintf("传输脚本文件 %s（%s，%d B，SHA-256 %s），可能用于执行恶意命令", f.Filename, f.ContentType, f.Size, f.SHA256),
			Remediation: "隔离并审查脚本内容，确认来源可信后再允许落地执行",
			Technique:   "T1059", TechniqueName: "Command and Scripting Interpreter", Tactic: "Execution", KillChain: KillChainDelivery,
			Entities: entities, EvidenceSeq: st.firstSeq, Filter: fileAlertFilter(f.Source, f.Encrypted),
			Count: st.count, FirstTS: nanoPtr(st.firstTS), LastTS: nanoPtr(st.lastTS),
		}
		b.add(out, alert, key)
	}
}

func sortedStringKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
