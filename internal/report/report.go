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

package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"strconv"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

type table struct {
	title   string
	headers []string
	rows    [][]string
}

type block struct {
	title      string
	paragraphs []string
	tables     []table
}

var findingsCSVHeader = []string{
	"severity", "rule_id", "title", "status", "category", "technique", "technique_name",
	"tactic", "kill_chain", "evidence_seq", "count", "filter", "entities",
	"description", "remediation", "note",
}

// JSON renders the structured report as indented JSON terminated by a newline.
func JSON(r model.CaptureReport) ([]byte, error) {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// Markdown renders the human-readable Markdown report.
func Markdown(r model.CaptureReport) string {
	var b strings.Builder
	b.WriteString("# 流量分析报告：")
	b.WriteString(mdInline(r.Capture.Name))
	b.WriteString("\n\n")
	for _, blk := range buildBlocks(r) {
		b.WriteString("## ")
		b.WriteString(blk.title)
		b.WriteString("\n\n")
		for _, p := range blk.paragraphs {
			b.WriteString(mdInline(p))
			b.WriteString("\n\n")
		}
		for _, t := range blk.tables {
			b.WriteString("### ")
			b.WriteString(t.title)
			b.WriteString("\n\n")
			b.WriteString(mdTable(t.headers, t.rows))
			b.WriteString("\n")
		}
	}
	return b.String()
}

// HTML renders the self-contained printable HTML report.
func HTML(r model.CaptureReport) string {
	name := htmlesc(oneLine(r.Capture.Name))
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"utf-8\">\n")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	b.WriteString("<title>流量分析报告 - ")
	b.WriteString(name)
	b.WriteString("</title>\n<style>\n")
	b.WriteString(htmlStyle)
	b.WriteString("</style>\n</head>\n<body>\n<header>\n<h1>流量分析报告：")
	b.WriteString(name)
	b.WriteString("</h1>\n</header>\n")
	for _, blk := range buildBlocks(r) {
		b.WriteString("<section>\n<h2>")
		b.WriteString(htmlesc(blk.title))
		b.WriteString("</h2>\n")
		for _, p := range blk.paragraphs {
			b.WriteString("<p>")
			b.WriteString(htmlesc(p))
			b.WriteString("</p>\n")
		}
		for _, t := range blk.tables {
			b.WriteString("<h3>")
			b.WriteString(htmlesc(t.title))
			b.WriteString("</h3>\n")
			b.WriteString(htmlTable(t.headers, t.rows))
		}
		b.WriteString("</section>\n")
	}
	b.WriteString("</body>\n</html>\n")
	return b.String()
}

// FindingsCSV renders the security alerts as one CSV row per alert.
func FindingsCSV(r model.CaptureReport) string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write(findingsCSVHeader)
	for _, a := range r.Security.Items {
		_ = w.Write([]string{
			csvGuard(a.Severity), csvGuard(a.RuleID), csvGuard(a.Title), csvGuard(a.Status), csvGuard(a.Category),
			csvGuard(a.Technique), csvGuard(a.TechniqueName), csvGuard(a.Tactic), csvGuard(a.KillChain),
			strconv.FormatInt(a.EvidenceSeq, 10), strconv.FormatInt(a.Count, 10),
			csvGuard(a.Filter), csvGuard(formatEntities(a.Entities)), csvGuard(a.Description),
			csvGuard(a.Remediation), csvGuard(a.Note),
		})
	}
	w.Flush()
	return b.String()
}

// csvGuard prefixes ' to formula-like cells so spreadsheets do not evaluate them.
func csvGuard(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@':
		return "'" + s
	default:
		return s
	}
}

var iocsCSVHeader = []string{"value", "kind", "level", "score", "confidence", "alerts", "techniques"}

var assetsCSVHeader = []string{
	"ip", "hostname", "os_guess", "country", "country_code", "asn", "org", "internal",
	"packets", "bytes", "risk_score", "risk_level", "risk_confidence", "risk_alerts", "risk_techniques", "macs",
}

// IoCCSV renders the security IoC list as one CSV row per indicator.
func IoCCSV(r model.CaptureReport) string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write(iocsCSVHeader)
	for _, ioc := range r.Security.IoCs {
		_ = w.Write([]string{
			csvGuard(ioc.Value), csvGuard(ioc.Kind), csvGuard(ioc.Level),
			strconv.Itoa(ioc.Score), strconv.Itoa(ioc.Confidence), strconv.FormatInt(ioc.Alerts, 10),
			csvGuard(strings.Join(ioc.Techniques, "; ")),
		})
	}
	w.Flush()
	return b.String()
}

// AssetsCSV renders the host inventory enriched with security asset-risk columns as CSV.
func AssetsCSV(r model.CaptureReport) string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write(assetsCSVHeader)
	riskByAsset := make(map[string]model.AssetRisk, len(r.Security.Assets))
	for _, a := range r.Security.Assets {
		riskByAsset[a.Asset] = a
	}
	seen := make(map[string]bool, len(r.Hosts.Items))
	writeRow := func(host model.HostStat) {
		macs := make([]string, 0, len(host.MACs))
		for _, m := range host.MACs {
			macs = append(macs, m.MAC)
		}
		risk := riskByAsset[host.IP]
		_ = w.Write([]string{
			csvGuard(host.IP), csvGuard(host.Hostname), csvGuard(host.OSGuess), csvGuard(host.Country),
			csvGuard(host.CountryCode), csvGuard(host.ASN), csvGuard(host.Org), strconv.FormatBool(host.Internal),
			strconv.FormatInt(host.Packets, 10), strconv.FormatInt(host.Bytes, 10),
			strconv.Itoa(risk.Score), csvGuard(risk.Level), strconv.Itoa(risk.Confidence),
			strconv.FormatInt(risk.Alerts, 10), csvGuard(strings.Join(risk.Techniques, "; ")),
			csvGuard(strings.Join(macs, " ")),
		})
	}
	for _, h := range r.Hosts.Items {
		seen[h.IP] = true
		writeRow(h)
	}
	for _, a := range r.Security.Assets {
		if seen[a.Asset] {
			continue
		}
		seen[a.Asset] = true
		writeRow(model.HostStat{IP: a.Asset})
	}
	w.Flush()
	return b.String()
}

// IoCs renders the indicator list as tab-separated text with leading comment lines.
func IoCs(r model.CaptureReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# IoC list for capture %d: %s\n", r.Capture.ID, oneLine(r.Capture.Name))
	b.WriteString("# kind\tvalue\tlevel\tscore\tconfidence\ttechniques\n")
	for _, ioc := range r.Security.IoCs {
		fmt.Fprintf(&b, "%s\t%s\t%s\t%d\t%d\t%s\n",
			oneLine(ioc.Kind), oneLine(ioc.Value), oneLine(ioc.Level),
			ioc.Score, ioc.Confidence, oneLine(strings.Join(ioc.Techniques, ",")))
	}
	return b.String()
}

const htmlStyle = `body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Noto Sans SC",sans-serif;color:#1f2328;background:#fff;margin:0;padding:32px;line-height:1.5}
header{border-bottom:1px solid #d0d7de;margin-bottom:24px}
h1{font-size:26px;margin:0 0 16px}
h2{font-size:20px;margin:28px 0 12px;border-bottom:1px solid #eaeef2;padding-bottom:6px}
h3{font-size:15px;margin:18px 0 8px}
p{margin:6px 0;color:#424a53}
.table-wrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:12px;margin-bottom:8px}
th,td{border:1px solid #d0d7de;padding:4px 8px;text-align:left;vertical-align:top;word-break:break-word}
th{background:#f6f8fa}
.empty{color:#6e7781;font-style:italic}
@media print{body{padding:12px}}`

func buildBlocks(r model.CaptureReport) []block {
	return []block{metadataBlock(r), securityBlock(r), trafficBlock(r), applicationBlock(r), workflowBlock(r)}
}

func metadataBlock(r model.CaptureReport) block {
	rows := [][]string{
		{"捕获 ID", strconv.FormatInt(r.Capture.ID, 10)},
		{"名称", r.Capture.Name},
		{"文件名", r.Capture.Filename},
		{"格式", strings.ToUpper(r.Capture.Format)},
		{"链路层", r.Capture.LinkTypeName},
		{"状态", string(r.Capture.Status)},
	}
	if r.Capture.Warning != "" {
		rows = append(rows, []string{"解析告警", r.Capture.Warning})
	}
	rows = append(rows,
		[]string{"起始时间", formatTimePtr(r.Capture.FirstTS)},
		[]string{"结束时间", formatTimePtr(r.Capture.LastTS)},
		[]string{"数据包数", strconv.FormatInt(r.Capture.PacketCount, 10)},
		[]string{"字节数", strconv.FormatInt(r.Capture.TotalBytes, 10)},
		[]string{"时长（秒）", strconv.FormatFloat(r.Capture.DurationS, 'f', 3, 64)},
		[]string{"SHA-256", r.Capture.SHA256},
		[]string{"生成时间", formatNano(r.GeneratedAt)},
	)
	return block{
		title: "基本信息",
		tables: []table{{
			title:   "捕获元数据",
			headers: []string{"项目", "值"},
			rows:    rows,
		}},
	}
}

func securityBlock(r model.CaptureReport) block {
	s := r.Security.Summary
	summary := fmt.Sprintf("告警总数 %d（严重 %d / 高危 %d / 中危 %d / 低危 %d / 信息 %d）；已抑制 %d；资产 %d；IoC %d",
		s.Total, s.Critical, s.High, s.Medium, s.Low, s.Info, s.Suppressed, s.Assets, s.IoCs)
	alertRows := make([][]string, 0, len(r.Security.Items))
	for _, a := range r.Security.Items {
		alertRows = append(alertRows, []string{
			severityName(a.Severity), a.RuleID, a.Title, triageName(a.Status), a.Category,
			techniqueText(a.Technique, a.TechniqueName), strconv.FormatInt(a.EvidenceSeq, 10),
			formatEntities(a.Entities), a.Filter,
		})
	}
	assetRows := make([][]string, 0, len(r.Security.Assets))
	for _, a := range r.Security.Assets {
		assetRows = append(assetRows, []string{
			a.Asset, entityKindName(a.Kind), strconv.Itoa(a.Score), a.Level,
			strconv.Itoa(a.Confidence) + "%", strconv.FormatInt(a.Alerts, 10),
			strings.Join(a.Techniques, ", "),
		})
	}
	iocRows := make([][]string, 0, len(r.Security.IoCs))
	for _, i := range r.Security.IoCs {
		iocRows = append(iocRows, []string{
			i.Value, entityKindName(i.Kind), strconv.Itoa(i.Score), i.Level,
			strconv.Itoa(i.Confidence) + "%", strconv.FormatInt(i.Alerts, 10),
			strings.Join(i.Techniques, ", "),
		})
	}
	return block{
		title:      "安全态势",
		paragraphs: []string{summary},
		tables: []table{
			{title: "告警", headers: []string{"级别", "规则", "标题", "状态", "分类", "ATT&CK", "证据包", "实体", "过滤器"}, rows: alertRows},
			{title: "资产风险", headers: []string{"资产", "类型", "分值", "等级", "置信度", "告警数", "技术"}, rows: assetRows},
			{title: "IoC 指标", headers: []string{"指标", "类型", "分值", "等级", "置信度", "告警数", "技术"}, rows: iocRows},
		},
	}
}

func trafficBlock(r model.CaptureReport) block {
	protocolRows := make([][]string, 0, len(r.Protocols))
	for _, p := range r.Protocols {
		protocolRows = append(protocolRows, []string{p.Name, strconv.FormatInt(p.Packets, 10), strconv.FormatInt(p.Bytes, 10)})
	}
	layerRows := make([][]string, 0, len(r.Layers))
	for _, l := range r.Layers {
		layerRows = append(layerRows, []string{l.Parent, l.Layer, strconv.FormatInt(l.Packets, 10), strconv.FormatInt(l.Bytes, 10)})
	}
	conversationRows := make([][]string, 0, len(r.Conversations))
	for _, c := range r.Conversations {
		conversationRows = append(conversationRows, []string{
			c.A, c.B, c.Transport, strconv.FormatInt(c.Packets, 10), strconv.FormatInt(c.Bytes, 10),
		})
	}
	endpointRows := make([][]string, 0, len(r.Endpoints.Items))
	for _, e := range r.Endpoints.Items {
		endpointRows = append(endpointRows, []string{
			e.IP, strconv.FormatInt(e.Packets, 10), strconv.FormatInt(e.Bytes, 10),
			strconv.FormatInt(e.PacketsTx, 10), strconv.FormatInt(e.PacketsRx, 10),
		})
	}
	hostRows := make([][]string, 0, len(r.Hosts.Items))
	for _, h := range r.Hosts.Items {
		macs := make([]string, 0, len(h.MACs))
		for _, m := range h.MACs {
			macs = append(macs, m.MAC)
		}
		hostRows = append(hostRows, []string{
			h.IP, h.Hostname, h.OSGuess, strconv.FormatInt(h.Packets, 10),
			strconv.FormatInt(h.Bytes, 10), strings.Join(macs, ", "),
		})
	}
	flowRows := make([][]string, 0, len(r.Flows.Items))
	for _, f := range r.Flows.Items {
		flowRows = append(flowRows, []string{
			f.Transport, fmt.Sprintf("%s:%d", f.AIP, f.APort), fmt.Sprintf("%s:%d", f.BIP, f.BPort),
			f.Service, f.State, strconv.FormatInt(f.Packets, 10), strconv.FormatInt(f.Bytes, 10),
			strconv.FormatInt(f.Retrans, 10), formatFloatPtr(f.RTTMS),
		})
	}
	return block{
		title: "流量概览",
		tables: []table{
			{title: "协议分布", headers: []string{"协议", "包数", "字节数"}, rows: protocolRows},
			{title: "协议分层", headers: []string{"父层", "层", "包数", "字节数"}, rows: layerRows},
			{title: "会话", headers: []string{"A", "B", "传输", "包数", "字节数"}, rows: conversationRows},
			{title: "端点", headers: []string{"IP", "包数", "字节数", "发送包数", "接收包数"}, rows: endpointRows},
			{title: "主机", headers: []string{"IP", "主机名", "OS 猜测", "包数", "字节数", "MAC"}, rows: hostRows},
			{title: "流", headers: []string{"传输", "A", "B", "服务", "状态", "包数", "字节数", "重传", "RTT(ms)"}, rows: flowRows},
		},
	}
}

func applicationBlock(r model.CaptureReport) block {
	paragraphs := []string{
		fmt.Sprintf("DNS 事务 %d（查询 %d / 响应 %d / 匹配 %d / NXDOMAIN %d / 未应答 %d / 孤立 %d）",
			r.DNS.Total, r.DNS.Summary.Queries, r.DNS.Summary.Responses, r.DNS.Summary.Matched,
			r.DNS.Summary.NXDomain, r.DNS.Summary.Unanswered, r.DNS.Summary.Orphans),
		fmt.Sprintf("HTTP 事务 %d（请求 %d / 响应 %d / 匹配 %d / 4xx %d / 5xx %d）",
			r.HTTP.Total, r.HTTP.Summary.Requests, r.HTTP.Summary.Responses, r.HTTP.Summary.Matched,
			r.HTTP.Summary.Status4xx, r.HTTP.Summary.Status5xx),
		fmt.Sprintf("TLS 会话 %d（ClientHello %d / ServerHello %d / 匹配 %d / 旧版本 %d）",
			r.TLS.Total, r.TLS.Summary.ClientHellos, r.TLS.Summary.ServerHellos, r.TLS.Summary.Matched,
			r.TLS.Summary.OldVersions),
		fmt.Sprintf("证书 %d（自签名 %d）", r.Certificates.Total, r.Certificates.SelfSigned),
		fmt.Sprintf("明文凭据 %d（含密码 %d / 含令牌 %d）", r.Credentials.Total, r.Credentials.WithPassword, r.Credentials.WithToken),
		fmt.Sprintf("提取文件 %d（共 %d 字节）", r.Files.Total, r.Files.TotalBytes),
	}
	dnsRows := make([][]string, 0, len(r.DNS.Items))
	for _, d := range r.DNS.Items {
		dnsRows = append(dnsRows, []string{
			strconv.FormatInt(d.QuerySeq, 10), d.ClientIP, d.ServerIP, d.QName, d.QType,
			d.RCode, strconv.FormatFloat(d.LatencyMS, 'f', 3, 64), strings.Join(d.Answers, "; "),
		})
	}
	httpRows := make([][]string, 0, len(r.HTTP.Items))
	for _, h := range r.HTTP.Items {
		httpRows = append(httpRows, []string{
			strconv.FormatInt(h.RequestSeq, 10), h.Method, h.URI, h.Host, strconv.Itoa(h.StatusCode),
			h.ClientIP, h.ServerIP, strconv.FormatFloat(h.DurationMS, 'f', 3, 64),
		})
	}
	tlsRows := make([][]string, 0, len(r.TLS.Items))
	for _, s := range r.TLS.Items {
		flags := make([]string, 0, 2)
		if s.PQCSupport {
			flags = append(flags, "PQC")
		}
		if s.SMSupport {
			flags = append(flags, "国密")
		}
		tlsRows = append(tlsRows, []string{
			s.SNI, s.Version, s.Cipher, s.ALPN, s.ClientIP, s.ServerIP, s.JA3, s.JA3S, s.KeyExchange, strings.Join(flags, ", "),
		})
	}
	certRows := make([][]string, 0, len(r.Certificates.Items))
	for _, c := range r.Certificates.Items {
		certRows = append(certRows, []string{
			c.SubjectCN, c.IssuerCN, c.Serial, formatNano(c.NotBefore), formatNano(c.NotAfter),
			strconv.FormatBool(c.SelfSigned), c.SHA256,
		})
	}
	credentialRows := make([][]string, 0, len(r.Credentials.Items))
	for _, c := range r.Credentials.Items {
		credentialRows = append(credentialRows, []string{
			strconv.FormatInt(c.Seq, 10), c.Source, c.SrcIP, c.DstIP, c.Username, c.Password, c.Token, c.Detail,
		})
	}
	fileRows := make([][]string, 0, len(r.Files.Items))
	for _, f := range r.Files.Items {
		fileRows = append(fileRows, []string{
			strconv.FormatInt(f.Seq, 10), f.Filename, f.Source, f.ContentType,
			strconv.FormatInt(f.Size, 10), f.SHA256,
		})
	}
	return block{
		title:      "应用层",
		paragraphs: paragraphs,
		tables: []table{
			{title: "DNS 事务", headers: []string{"序号", "客户端", "服务端", "查询", "类型", "响应码", "延迟(ms)", "应答"}, rows: dnsRows},
			{title: "HTTP 事务", headers: []string{"请求序号", "方法", "URI", "主机", "状态码", "客户端", "服务端", "耗时(ms)"}, rows: httpRows},
			{title: "TLS 会话", headers: []string{"SNI", "版本", "套件", "ALPN", "客户端", "服务端", "JA3", "JA3S", "密钥交换", "算法特性"}, rows: tlsRows},
			{title: "证书", headers: []string{"CN", "颁发者 CN", "序列号", "生效时间", "过期时间", "自签名", "SHA-256"}, rows: certRows},
			{title: "明文凭据", headers: []string{"序号", "来源", "源", "目的", "用户名", "密码", "令牌", "详情"}, rows: credentialRows},
			{title: "提取文件", headers: []string{"序号", "文件名", "来源", "类型", "大小", "SHA-256"}, rows: fileRows},
		},
	}
}

func workflowBlock(r model.CaptureReport) block {
	caseRows := make([][]string, 0, len(r.Cases))
	for _, c := range r.Cases {
		caseRows = append(caseRows, []string{
			strconv.FormatInt(c.ID, 10), c.Title, strconv.Itoa(len(c.AlertIDs)), c.Note,
		})
	}
	suppressionRows := make([][]string, 0, len(r.Suppressions))
	for _, s := range r.Suppressions {
		suppressionRows = append(suppressionRows, []string{
			strconv.FormatInt(s.ID, 10), s.RuleID, s.Value, s.Note,
		})
	}
	return block{
		title: "案件与抑制规则",
		tables: []table{
			{title: "案件", headers: []string{"ID", "标题", "关联告警数", "备注"}, rows: caseRows},
			{title: "抑制规则", headers: []string{"ID", "规则", "实体值", "备注"}, rows: suppressionRows},
		},
	}
}

func mdTable(headers []string, rows [][]string) string {
	if len(rows) == 0 {
		return "_无记录_"
	}
	var b strings.Builder
	writeRow := func(cells []string) {
		b.WriteString("|")
		for _, cell := range cells {
			b.WriteString(" ")
			b.WriteString(mdInline(cell))
			b.WriteString(" |")
		}
		b.WriteString("\n")
	}
	writeRow(headers)
	b.WriteString("|")
	for range headers {
		b.WriteString(" --- |")
	}
	b.WriteString("\n")
	for _, row := range rows {
		writeRow(row)
	}
	return b.String()
}

func htmlTable(headers []string, rows [][]string) string {
	if len(rows) == 0 {
		return "<p class=\"empty\">无记录</p>\n"
	}
	var b strings.Builder
	b.WriteString("<div class=\"table-wrap\"><table>\n<thead><tr>")
	for _, h := range headers {
		b.WriteString("<th>")
		b.WriteString(htmlesc(h))
		b.WriteString("</th>")
	}
	b.WriteString("</tr></thead>\n<tbody>\n")
	for _, row := range rows {
		b.WriteString("<tr>")
		for _, cell := range row {
			b.WriteString("<td>")
			b.WriteString(htmlesc(cell))
			b.WriteString("</td>")
		}
		b.WriteString("</tr>\n")
	}
	b.WriteString("</tbody>\n</table></div>\n")
	return b.String()
}

func mdInline(s string) string {
	s = oneLine(s)
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "|", "\\|")
	return s
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	return s
}

func htmlesc(s string) string { return html.EscapeString(s) }

func formatEntities(entities []model.SecurityEntity) string {
	if len(entities) == 0 {
		return ""
	}
	parts := make([]string, 0, len(entities))
	for _, e := range entities {
		parts = append(parts, e.Kind+":"+e.Value)
	}
	return strings.Join(parts, "; ")
}

func techniqueText(technique, name string) string {
	switch {
	case technique != "" && name != "":
		return technique + " " + name
	case technique != "":
		return technique
	default:
		return name
	}
}

func severityName(s string) string {
	switch s {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	case "info":
		return "信息"
	default:
		return s
	}
}

func triageName(s string) string {
	switch s {
	case "", model.TriagePending:
		return "待研判"
	case model.TriageInvestigating:
		return "调查中"
	case model.TriageConfirmed:
		return "已确认"
	case model.TriageDismissed:
		return "已排除"
	case model.TriageEscalated:
		return "已升级"
	default:
		return s
	}
}

func entityKindName(kind string) string {
	switch kind {
	case model.EntityIP:
		return "IP"
	case model.EntityDomain:
		return "域名"
	case model.EntityMAC:
		return "MAC"
	case model.EntityHash:
		return "哈希"
	case model.EntityFile:
		return "文件"
	case model.EntityOther:
		return "其他"
	default:
		return kind
	}
}

func formatTimePtr(ts *model.NanoTime) string {
	if ts == nil || ts.IsZero() {
		return "—"
	}
	return ts.UTC().Format(time.RFC3339)
}

func formatNano(ts model.NanoTime) string {
	if ts.IsZero() {
		return "—"
	}
	return ts.UTC().Format(time.RFC3339)
}

func formatFloatPtr(v *float64) string {
	if v == nil {
		return "—"
	}
	return strconv.FormatFloat(*v, 'f', 3, 64)
}
