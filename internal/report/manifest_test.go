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
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func sampleManifest() model.EvidenceManifest {
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	nt := model.NewNanoTime(ts)
	return model.EvidenceManifest{
		Schema:      model.EvidenceManifestSchema,
		GeneratedAt: nt,
		Tool:        model.EvidenceTool{Name: "acapa", Version: "v1.2.3"},
		Capture: model.EvidenceCapture{
			ID: 7, Name: "evil|name\n#", Filename: "evil.pcap", Status: model.StatusCompleted,
			Format: "pcap", LinkTypeName: "Ethernet", Size: 4096, SHA256: "cap-sha",
			PacketCount: 20, TotalBytes: 4096, DurationS: 12.5, FirstTS: ptrNT(ts), LastTS: ptrNT(ts.Add(12500 * time.Millisecond)),
			CreatedAt: ts,
		},
		Counts: model.EvidenceCounts{
			Packets: 20, Bytes: 4096, Alerts: 1, Critical: 1, Assets: 1, IoCs: 1,
			Files: 1, FileBytes: 123, Credentials: 1, CredentialPasswords: 1, Certificates: 1,
			Cases: 1, Suppressions: 1, Verdicts: 1,
		},
		Alerts: []model.EvidenceAlert{{
			ID: "arp_spoof-x", RuleID: "arp_spoof", Title: "ARP 欺骗|标题\n<script>alert(1)</script>",
			Severity: "critical", Category: "credential", Technique: "T1557",
			TechniqueName: "Adversary-in-the-Middle", Tactic: "Credential Access",
			KillChain: "credential-access", Status: model.TriageConfirmed, Count: 2,
			EvidenceSeq: 11, Filter: "arp", Note: "ok",
			Entities: []model.SecurityEntity{{Kind: "ip", Value: "10.0.0.1"}},
		}},
		Assets: []model.AssetRisk{{Asset: "10.0.0.1", Kind: "ip", Score: 100, Level: "critical", Alerts: 1, Confidence: 95, Techniques: []string{"T1557"}}},
		IoCs:   []model.IoC{{Value: "10.0.0.1", Kind: "ip", Score: 100, Level: "critical", Alerts: 1, Confidence: 95, Techniques: []string{"T1557"}}},
		Files: []model.EvidenceFile{{
			Seq: 4, Timestamp: nt, Source: "http", Filename: "payload.exe",
			ContentType: "application/octet-stream", Size: 123, SHA256: "file-sha", Encrypted: false,
		}},
		Certificates: []model.EvidenceCertificate{{
			SHA256: "cert-sha", SubjectCN: "example.com", IssuerCN: "example.com", Serial: "01",
			NotBefore: nt, NotAfter: model.NewNanoTime(ts.Add(24 * time.Hour)),
			SignatureAlgorithm: "SHA256-RSA", PublicKeyAlgorithm: "RSA", KeyBits: 2048, SelfSigned: true,
			SANs: []string{"example.com"},
		}},
		Cases:        []model.EvidenceCase{{ID: 1, Title: "Incident", Note: "check", AlertIDs: []string{"arp_spoof-x"}, CreatedAt: nt, UpdatedAt: nt}},
		Suppressions: []model.Suppression{{ID: 1, RuleID: "port_scan", Value: "", Note: "noise", CreatedAt: nt}},
		Verdicts:     []model.IntelVerdict{{Kind: "ip", Value: "10.0.0.1", Verdict: "malicious", Note: "reviewed", UpdatedAt: nt}},
		Limits: model.EvidenceLimits{
			AlertsReturned: 1, AlertsTotal: 2, FilesReturned: 1, FilesTotal: 1,
			CertificatesReturned: 1, CertificatesTotal: 1, CredentialsReturned: 1, CredentialsTotal: 1,
			Truncated: true, Notes: []string{"凭据仅统计数量。"},
		},
	}
}

func TestManifestJSONRoundTrip(t *testing.T) {
	m := sampleManifest()
	data, err := ManifestJSON(m)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(data), "\n") || !strings.Contains(string(data), `"schema": "acapa-evidence-manifest/1"`) {
		t.Errorf("manifest JSON = %s", data)
	}
	var got model.EvidenceManifest
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Capture.SHA256 != "cap-sha" || len(got.Alerts) != 1 || got.Alerts[0].RuleID != "arp_spoof" ||
		len(got.Files) != 1 || got.Files[0].SHA256 != "file-sha" || len(got.Certificates) != 1 ||
		got.Certificates[0].SHA256 != "cert-sha" || len(got.Verdicts) != 1 || got.Verdicts[0].Verdict != "malicious" ||
		!got.Limits.Truncated || got.Counts.Credentials != 1 {
		t.Errorf("manifest round trip = %+v", got)
	}
	if strings.Contains(string(data), "password") && strings.Contains(string(data), "secret") {
		t.Errorf("manifest leaked credential secrets: %s", data)
	}
	empty, err := ManifestJSON(model.EvidenceManifest{})
	if err != nil || !strings.Contains(string(empty), `"capture"`) {
		t.Errorf("empty manifest JSON = %s, %v", empty, err)
	}
}

func TestManifestMarkdown(t *testing.T) {
	out := ManifestMarkdown(sampleManifest())
	for _, want := range []string{
		"# 证据清单：evil\\|name #", "## 基本信息", "acapa v1.2.3", "acapa-evidence-manifest/1",
		"| 捕获文件 SHA-256 | cap-sha |", "## 证据边界与限制", "| 告警 | 1 | 2 |", "| 是否截断 | true |",
		"- 凭据仅统计数量。", "## 告警", "| 严重 | arp_spoof | ARP 欺骗\\|标题 <script>alert(1)</script> | 已确认 |",
		"## 资产与 IoC", "## 文件哈希", "| 4 | payload.exe | http | application/octet-stream | 123 | file-sha | false |",
		"## 证书指纹", "| cert-sha | example.com | example.com | 01 |", "## 人工裁决", "| ip | 10.0.0.1 | malicious | reviewed |",
		"## 案件与抑制规则", "| 1 | Incident | arp_spoof-x | check |", "| 1 | port_scan |  | noise |",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("manifest markdown missing %q\n%s", want, out)
		}
	}
	empty := ManifestMarkdown(model.EvidenceManifest{})
	if !strings.Contains(empty, "# 证据清单：") || !strings.Contains(empty, "_无记录_") {
		t.Errorf("empty manifest markdown = %q", empty)
	}
}
