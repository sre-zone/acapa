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

package model

import "time"

// EvidenceManifestSchema identifies the versioned JSON evidence manifest format.
const EvidenceManifestSchema = "acapa-evidence-manifest/1"

// EvidenceTool identifies the generator of an evidence manifest.
type EvidenceTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// EvidenceCapture is the immutable capture metadata anchored by an evidence manifest.
type EvidenceCapture struct {
	ID           int64         `json:"id"`
	Name         string        `json:"name"`
	Filename     string        `json:"filename"`
	Status       CaptureStatus `json:"status"`
	Format       string        `json:"format"`
	LinkType     uint32        `json:"link_type"`
	LinkTypeName string        `json:"link_type_name"`
	Size         int64         `json:"size"`
	SHA256       string        `json:"sha256"`
	PacketCount  int64         `json:"packet_count"`
	TotalBytes   int64         `json:"total_bytes"`
	DurationS    float64       `json:"duration_s"`
	FirstTS      *NanoTime     `json:"first_ts"`
	LastTS       *NanoTime     `json:"last_ts"`
	CreatedAt    time.Time     `json:"created_at"`
	StartedAt    *time.Time    `json:"started_at"`
	FinishedAt   *time.Time    `json:"finished_at"`
}

// EvidenceCounts summarizes capture-wide evidence totals.
type EvidenceCounts struct {
	Packets             int64 `json:"packets"`
	Bytes               int64 `json:"bytes"`
	Alerts              int64 `json:"alerts"`
	Critical            int64 `json:"critical"`
	High                int64 `json:"high"`
	Medium              int64 `json:"medium"`
	Low                 int64 `json:"low"`
	Info                int64 `json:"info"`
	Suppressed          int64 `json:"suppressed"`
	Assets              int64 `json:"assets"`
	IoCs                int64 `json:"iocs"`
	Files               int64 `json:"files"`
	FileBytes           int64 `json:"file_bytes"`
	Credentials         int64 `json:"credentials"`
	CredentialPasswords int64 `json:"credential_passwords"`
	CredentialTokens    int64 `json:"credential_tokens"`
	Certificates        int64 `json:"certificates"`
	Cases               int64 `json:"cases"`
	Suppressions        int64 `json:"suppressions"`
	Verdicts            int64 `json:"verdicts"`
}

// EvidenceAlert is one security alert entry in the evidence manifest.
type EvidenceAlert struct {
	ID            string           `json:"id"`
	RuleID        string           `json:"rule_id"`
	Title         string           `json:"title"`
	Severity      string           `json:"severity"`
	Category      string           `json:"category"`
	Technique     string           `json:"technique"`
	TechniqueName string           `json:"technique_name"`
	Tactic        string           `json:"tactic"`
	KillChain     string           `json:"kill_chain"`
	Status        string           `json:"status"`
	Count         int64            `json:"count"`
	EvidenceSeq   int64            `json:"evidence_seq"`
	Filter        string           `json:"filter"`
	Entities      []SecurityEntity `json:"entities"`
	FirstTS       *NanoTime        `json:"first_ts"`
	LastTS        *NanoTime        `json:"last_ts"`
	Note          string           `json:"note"`
}

// EvidenceFile is one extracted file reference; bytes stay outside the manifest.
type EvidenceFile struct {
	Seq         int64    `json:"seq"`
	Timestamp   NanoTime `json:"timestamp"`
	Source      string   `json:"source"`
	Filename    string   `json:"filename"`
	ContentType string   `json:"content_type"`
	Size        int64    `json:"size"`
	SHA256      string   `json:"sha256"`
	Magic       string   `json:"magic"`
	Encrypted   bool     `json:"encrypted"`
}

// EvidenceCertificate is one observed certificate fingerprint entry.
type EvidenceCertificate struct {
	SHA256             string   `json:"sha256"`
	SubjectCN          string   `json:"subject_cn"`
	IssuerCN           string   `json:"issuer_cn"`
	Serial             string   `json:"serial"`
	NotBefore          NanoTime `json:"not_before"`
	NotAfter           NanoTime `json:"not_after"`
	SignatureAlgorithm string   `json:"signature_algorithm"`
	PublicKeyAlgorithm string   `json:"public_key_algorithm"`
	KeyBits            int      `json:"key_bits"`
	SelfSigned         bool     `json:"self_signed"`
	SANs               []string `json:"sans"`
}

// EvidenceCase is one investigation case recorded for the capture.
type EvidenceCase struct {
	ID        int64    `json:"id"`
	Title     string   `json:"title"`
	Note      string   `json:"note"`
	AlertIDs  []string `json:"alert_ids"`
	CreatedAt NanoTime `json:"created_at"`
	UpdatedAt NanoTime `json:"updated_at"`
}

// EvidenceLimits records what the report pipelines returned versus totals and disclosure notes.
type EvidenceLimits struct {
	AlertsReturned       int      `json:"alerts_returned"`
	AlertsTotal          int64    `json:"alerts_total"`
	FilesReturned        int      `json:"files_returned"`
	FilesTotal           int64    `json:"files_total"`
	CertificatesReturned int      `json:"certificates_returned"`
	CertificatesTotal    int64    `json:"certificates_total"`
	CredentialsReturned  int      `json:"credentials_returned"`
	CredentialsTotal     int64    `json:"credentials_total"`
	Truncated            bool     `json:"truncated"`
	Notes                []string `json:"notes"`
}

// EvidenceManifest is the versioned evidence snapshot exported for a capture.
type EvidenceManifest struct {
	Schema       string                `json:"schema"`
	GeneratedAt  NanoTime              `json:"generated_at"`
	Tool         EvidenceTool          `json:"tool"`
	Capture      EvidenceCapture       `json:"capture"`
	Counts       EvidenceCounts        `json:"counts"`
	Alerts       []EvidenceAlert       `json:"alerts"`
	Assets       []AssetRisk           `json:"assets"`
	IoCs         []IoC                 `json:"iocs"`
	Files        []EvidenceFile        `json:"files"`
	Certificates []EvidenceCertificate `json:"certificates"`
	Cases        []EvidenceCase        `json:"cases"`
	Suppressions []Suppression         `json:"suppressions"`
	Verdicts     []IntelVerdict        `json:"verdicts"`
	Limits       EvidenceLimits        `json:"limits"`
}
