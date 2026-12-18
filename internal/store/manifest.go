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
	"fmt"
	"runtime/debug"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

var evidenceManifestNotes = []string{
	"凭据仅统计数量与来源，清单不包含用户名、密码或令牌明文。",
	"提取文件与证书仅包含 SHA-256 指纹和元数据，不内嵌文件字节或数据包负载。",
	"告警、文件、证书与凭据列表受分析报告上限约束（告警 1000、文件/证书/凭据各 100），truncated 为 true 时请通过对应导出格式获取完整列表。",
}

func evidenceToolVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "dev"
}

func (s *Store) captureIntelVerdicts(ctx context.Context, captureID int64) ([]model.IntelVerdict, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kind, value, verdict, note, updated_at_ns
		FROM capture_intel_verdicts WHERE capture_id = ? ORDER BY updated_at_ns DESC, kind, value`, captureID)
	if err != nil {
		return nil, fmt.Errorf("query intel verdicts of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	out := []model.IntelVerdict{}
	for rows.Next() {
		var (
			v  model.IntelVerdict
			ns int64
		)
		if err := rows.Scan(&v.Kind, &v.Value, &v.Verdict, &v.Note, &ns); err != nil {
			return nil, fmt.Errorf("scan intel verdict of capture %d: %w", captureID, err)
		}
		v.UpdatedAt = model.NanoTime{Time: time.Unix(0, ns).UTC()}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate intel verdicts of capture %d: %w", captureID, err)
	}
	return out, nil
}

// CaptureManifest builds the versioned evidence manifest snapshot for a capture.
func (s *Store) CaptureManifest(ctx context.Context, captureID int64) (*model.EvidenceManifest, error) {
	rep, err := s.CaptureReport(ctx, captureID)
	if err != nil {
		return nil, err
	}
	verdicts, err := s.captureIntelVerdicts(ctx, captureID)
	if err != nil {
		return nil, err
	}
	c := rep.Capture
	manifest := &model.EvidenceManifest{
		Schema:      model.EvidenceManifestSchema,
		GeneratedAt: model.NewNanoTime(time.Now().UTC()),
		Tool:        model.EvidenceTool{Name: "acapa", Version: evidenceToolVersion()},
		Capture: model.EvidenceCapture{
			ID: c.ID, Name: c.Name, Filename: c.Filename, Status: c.Status, Format: c.Format,
			LinkType: c.LinkType, LinkTypeName: c.LinkTypeName, Size: c.Size, SHA256: c.SHA256,
			PacketCount: c.PacketCount, TotalBytes: c.TotalBytes, DurationS: c.DurationS,
			FirstTS: c.FirstTS, LastTS: c.LastTS, CreatedAt: c.CreatedAt, StartedAt: c.StartedAt, FinishedAt: c.FinishedAt,
		},
		Counts: model.EvidenceCounts{
			Packets: c.PacketCount, Bytes: c.TotalBytes,
			Alerts: rep.Security.Summary.Total, Critical: rep.Security.Summary.Critical,
			High: rep.Security.Summary.High, Medium: rep.Security.Summary.Medium,
			Low: rep.Security.Summary.Low, Info: rep.Security.Summary.Info,
			Suppressed: rep.Security.Summary.Suppressed, Assets: rep.Security.Summary.Assets,
			IoCs: rep.Security.Summary.IoCs, Files: rep.Files.Total, FileBytes: rep.Files.TotalBytes,
			Credentials: rep.Credentials.Total, CredentialPasswords: rep.Credentials.WithPassword,
			CredentialTokens: rep.Credentials.WithToken, Certificates: rep.Certificates.Total,
			Cases: int64(len(rep.Cases)), Suppressions: int64(len(rep.Suppressions)), Verdicts: int64(len(verdicts)),
		},
		Alerts:       make([]model.EvidenceAlert, 0, len(rep.Security.Items)),
		Assets:       append([]model.AssetRisk{}, rep.Security.Assets...),
		IoCs:         append([]model.IoC{}, rep.Security.IoCs...),
		Files:        make([]model.EvidenceFile, 0, len(rep.Files.Items)),
		Certificates: make([]model.EvidenceCertificate, 0, len(rep.Certificates.Items)),
		Cases:        make([]model.EvidenceCase, 0, len(rep.Cases)),
		Suppressions: append([]model.Suppression{}, rep.Suppressions...),
		Verdicts:     verdicts,
	}
	for _, a := range rep.Security.Items {
		entities := append([]model.SecurityEntity{}, a.Entities...)
		manifest.Alerts = append(manifest.Alerts, model.EvidenceAlert{
			ID: a.ID, RuleID: a.RuleID, Title: a.Title, Severity: a.Severity, Category: a.Category,
			Technique: a.Technique, TechniqueName: a.TechniqueName, Tactic: a.Tactic, KillChain: a.KillChain,
			Status: a.Status, Count: a.Count, EvidenceSeq: a.EvidenceSeq, Filter: a.Filter,
			Entities: entities, FirstTS: a.FirstTS, LastTS: a.LastTS, Note: a.Note,
		})
	}
	for _, f := range rep.Files.Items {
		manifest.Files = append(manifest.Files, model.EvidenceFile{
			Seq: f.Seq, Timestamp: f.Timestamp, Source: f.Source, Filename: f.Filename,
			ContentType: f.ContentType, Size: f.Size, SHA256: f.SHA256, Magic: f.Magic, Encrypted: f.Encrypted,
		})
	}
	for _, cert := range rep.Certificates.Items {
		sans := append([]string{}, cert.SANs...)
		manifest.Certificates = append(manifest.Certificates, model.EvidenceCertificate{
			SHA256: cert.SHA256, SubjectCN: cert.SubjectCN, IssuerCN: cert.IssuerCN, Serial: cert.Serial,
			NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, SignatureAlgorithm: cert.SignatureAlgorithm,
			PublicKeyAlgorithm: cert.PublicKeyAlgorithm, KeyBits: cert.KeyBits, SelfSigned: cert.SelfSigned, SANs: sans,
		})
	}
	for _, c := range rep.Cases {
		ids := append([]string{}, c.AlertIDs...)
		manifest.Cases = append(manifest.Cases, model.EvidenceCase{
			ID: c.ID, Title: c.Title, Note: c.Note, AlertIDs: ids, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
		})
	}
	limits := model.EvidenceLimits{
		AlertsReturned: len(rep.Security.Items), AlertsTotal: rep.Security.Summary.Total,
		FilesReturned: len(rep.Files.Items), FilesTotal: rep.Files.Total,
		CertificatesReturned: len(rep.Certificates.Items), CertificatesTotal: rep.Certificates.Total,
		CredentialsReturned: len(rep.Credentials.Items), CredentialsTotal: rep.Credentials.Total,
		Notes: append([]string{}, evidenceManifestNotes...),
	}
	limits.Truncated = int64(limits.AlertsReturned) < limits.AlertsTotal ||
		int64(limits.FilesReturned) < limits.FilesTotal ||
		int64(limits.CertificatesReturned) < limits.CertificatesTotal ||
		int64(limits.CredentialsReturned) < limits.CredentialsTotal
	manifest.Limits = limits
	return manifest, nil
}
