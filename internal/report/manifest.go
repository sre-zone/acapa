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
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

// ManifestJSON renders the evidence manifest as indented JSON terminated by a newline.
func ManifestJSON(m model.EvidenceManifest) ([]byte, error) {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// ManifestMarkdown renders the human-readable evidence manifest with hashes and disclosure limits.
func ManifestMarkdown(m model.EvidenceManifest) string {
	var b strings.Builder
	b.WriteString("# 证据清单：")
	b.WriteString(mdInline(m.Capture.Name))
	b.WriteString("\n\n## 基本信息\n\n")
	basicRows := [][]string{
		{"格式版本", m.Schema},
		{"生成时间", formatNano(m.GeneratedAt)},
		{"生成工具", oneLine(m.Tool.Name + " " + m.Tool.Version)},
		{"捕获 ID", strconv.FormatInt(m.Capture.ID, 10)},
		{"名称", m.Capture.Name},
		{"文件名", m.Capture.Filename},
		{"状态", string(m.Capture.Status)},
		{"格式", strings.ToUpper(m.Capture.Format)},
		{"链路层", m.Capture.LinkTypeName},
		{"捕获文件大小", strconv.FormatInt(m.Capture.Size, 10)},
		{"捕获文件 SHA-256", m.Capture.SHA256},
		{"数据包数", strconv.FormatInt(m.Capture.PacketCount, 10)},
		{"字节数", strconv.FormatInt(m.Capture.TotalBytes, 10)},
		{"时长（秒）", strconv.FormatFloat(m.Capture.DurationS, 'f', 3, 64)},
		{"起始时间", formatTimePtr(m.Capture.FirstTS)},
		{"结束时间", formatTimePtr(m.Capture.LastTS)},
		{"创建时间", formatTime(&m.Capture.CreatedAt)},
	}
	b.WriteString(mdTable([]string{"项目", "值"}, basicRows))
	b.WriteString("\n## 证据边界与限制\n\n")
	c := m.Counts
	b.WriteString(fmt.Sprintf("数据包 %d（%d 字节）；告警 %d（严重 %d / 高危 %d / 中危 %d / 低危 %d / 信息 %d，已抑制 %d）；资产 %d；IoC %d；文件 %d（%d 字节）；凭据 %d（含密码 %d / 含令牌 %d）；证书 %d；案件 %d；抑制规则 %d；人工裁决 %d。\n\n",
		c.Packets, c.Bytes, c.Alerts, c.Critical, c.High, c.Medium, c.Low, c.Info, c.Suppressed,
		c.Assets, c.IoCs, c.Files, c.FileBytes, c.Credentials, c.CredentialPasswords, c.CredentialTokens,
		c.Certificates, c.Cases, c.Suppressions, c.Verdicts))
	limitRows := [][]string{
		{"告警", strconv.Itoa(m.Limits.AlertsReturned), strconv.FormatInt(m.Limits.AlertsTotal, 10)},
		{"文件", strconv.Itoa(m.Limits.FilesReturned), strconv.FormatInt(m.Limits.FilesTotal, 10)},
		{"证书", strconv.Itoa(m.Limits.CertificatesReturned), strconv.FormatInt(m.Limits.CertificatesTotal, 10)},
		{"凭据", strconv.Itoa(m.Limits.CredentialsReturned), strconv.FormatInt(m.Limits.CredentialsTotal, 10)},
		{"是否截断", strconv.FormatBool(m.Limits.Truncated), ""},
	}
	b.WriteString(mdTable([]string{"数据集", "返回", "总数"}, limitRows))
	b.WriteString("\n")
	for _, note := range m.Limits.Notes {
		b.WriteString("- ")
		b.WriteString(mdInline(note))
		b.WriteString("\n")
	}
	if len(m.Limits.Notes) > 0 {
		b.WriteString("\n")
	}

	b.WriteString("## 告警\n\n")
	alertRows := make([][]string, 0, len(m.Alerts))
	for _, a := range m.Alerts {
		alertRows = append(alertRows, []string{
			severityName(a.Severity), a.RuleID, a.Title, triageName(a.Status), a.Category,
			techniqueText(a.Technique, a.TechniqueName), strconv.FormatInt(a.EvidenceSeq, 10),
			formatEntities(a.Entities), a.Filter,
		})
	}
	b.WriteString(mdTable([]string{"级别", "规则", "标题", "状态", "分类", "ATT&CK", "证据包", "实体", "过滤器"}, alertRows))

	b.WriteString("\n## 资产与 IoC\n\n")
	assetRows := make([][]string, 0, len(m.Assets))
	for _, a := range m.Assets {
		assetRows = append(assetRows, []string{
			a.Asset, entityKindName(a.Kind), strconv.Itoa(a.Score), a.Level,
			strconv.Itoa(a.Confidence) + "%", strconv.FormatInt(a.Alerts, 10), strings.Join(a.Techniques, ", "),
		})
	}
	b.WriteString(mdTable([]string{"资产", "类型", "分值", "等级", "置信度", "告警数", "技术"}, assetRows))
	b.WriteString("\n")
	iocRows := make([][]string, 0, len(m.IoCs))
	for _, ioc := range m.IoCs {
		iocRows = append(iocRows, []string{
			ioc.Value, entityKindName(ioc.Kind), strconv.Itoa(ioc.Score), ioc.Level,
			strconv.Itoa(ioc.Confidence) + "%", strconv.FormatInt(ioc.Alerts, 10), strings.Join(ioc.Techniques, ", "),
		})
	}
	b.WriteString(mdTable([]string{"指标", "类型", "分值", "等级", "置信度", "告警数", "技术"}, iocRows))

	b.WriteString("\n## 文件哈希\n\n")
	fileRows := make([][]string, 0, len(m.Files))
	for _, f := range m.Files {
		fileRows = append(fileRows, []string{
			strconv.FormatInt(f.Seq, 10), f.Filename, f.Source, f.ContentType,
			strconv.FormatInt(f.Size, 10), f.SHA256, strconv.FormatBool(f.Encrypted),
		})
	}
	b.WriteString(mdTable([]string{"序号", "文件名", "来源", "内容类型", "大小", "SHA-256", "加密"}, fileRows))

	b.WriteString("\n## 证书指纹\n\n")
	certRows := make([][]string, 0, len(m.Certificates))
	for _, cert := range m.Certificates {
		certRows = append(certRows, []string{
			cert.SHA256, cert.SubjectCN, cert.IssuerCN, cert.Serial,
			formatNano(cert.NotBefore), formatNano(cert.NotAfter),
			cert.SignatureAlgorithm, cert.PublicKeyAlgorithm, strconv.Itoa(cert.KeyBits),
			strconv.FormatBool(cert.SelfSigned), strings.Join(cert.SANs, ", "),
		})
	}
	b.WriteString(mdTable([]string{"SHA-256", "主体 CN", "颁发者 CN", "序列号", "生效", "过期", "签名算法", "公钥算法", "位数", "自签名", "SAN"}, certRows))

	b.WriteString("\n## 人工裁决\n\n")
	verdictRows := make([][]string, 0, len(m.Verdicts))
	for _, v := range m.Verdicts {
		verdictRows = append(verdictRows, []string{
			v.Kind, v.Value, v.Verdict, v.Note, formatNano(v.UpdatedAt),
		})
	}
	b.WriteString(mdTable([]string{"类型", "指标", "裁决", "备注", "更新时间"}, verdictRows))

	b.WriteString("\n## 案件与抑制规则\n\n")
	caseRows := make([][]string, 0, len(m.Cases))
	for _, cs := range m.Cases {
		caseRows = append(caseRows, []string{
			strconv.FormatInt(cs.ID, 10), cs.Title, strings.Join(cs.AlertIDs, ", "), cs.Note,
			formatNano(cs.CreatedAt), formatNano(cs.UpdatedAt),
		})
	}
	b.WriteString(mdTable([]string{"ID", "标题", "告警", "备注", "创建时间", "更新时间"}, caseRows))
	b.WriteString("\n")
	supRows := make([][]string, 0, len(m.Suppressions))
	for _, s := range m.Suppressions {
		supRows = append(supRows, []string{
			strconv.FormatInt(s.ID, 10), s.RuleID, s.Value, s.Note, formatNano(s.CreatedAt),
		})
	}
	b.WriteString(mdTable([]string{"ID", "规则", "值", "备注", "创建时间"}, supRows))
	return b.String()
}

func formatTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04:05.000")
}
