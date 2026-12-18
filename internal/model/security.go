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

// Security entity kinds reported by diagnosis rules.
const (
	EntityIP     = "ip"
	EntityDomain = "domain"
	EntityMAC    = "mac"
	EntityHash   = "hash"
	EntityFile   = "file"
	EntityOther  = "other"
)

// SecurityEntity is one observable (IP, domain, MAC, hash, filename...) referenced by an alert.
type SecurityEntity struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// Alert is one normalized security diagnosis finding.
type Alert struct {
	ID            string           `json:"id"`
	RuleID        string           `json:"rule_id"`
	Title         string           `json:"title"`
	Severity      string           `json:"severity"`
	Category      string           `json:"category"`
	Description   string           `json:"description"`
	Remediation   string           `json:"remediation"`
	Technique     string           `json:"technique"`
	TechniqueName string           `json:"technique_name"`
	Tactic        string           `json:"tactic"`
	KillChain     string           `json:"kill_chain"`
	Entities      []SecurityEntity `json:"entities"`
	EvidenceSeq   int64            `json:"evidence_seq"`
	Filter        string           `json:"filter"`
	Count         int64            `json:"count"`
	Status        string           `json:"status"`
	Note          string           `json:"note"`
	FirstTS       *NanoTime        `json:"first_ts"`
	LastTS        *NanoTime        `json:"last_ts"`
}

// AssetRisk is one ranked asset (IP, domain or MAC) aggregated from alert entities.
type AssetRisk struct {
	Asset      string   `json:"asset"`
	Kind       string   `json:"kind"`
	Score      int      `json:"score"`
	Level      string   `json:"level"`
	Alerts     int64    `json:"alerts"`
	Confidence int      `json:"confidence"`
	Signals    []string `json:"signals"`
	Techniques []string `json:"techniques"`
}

// IoC is one indicator of compromise aggregated from alert entities.
type IoC struct {
	Value      string   `json:"value"`
	Kind       string   `json:"kind"`
	Score      int      `json:"score"`
	Level      string   `json:"level"`
	Alerts     int64    `json:"alerts"`
	Confidence int      `json:"confidence"`
	Signals    []string `json:"signals"`
	Techniques []string `json:"techniques"`
}

// SecuritySummary is the capture-wide alert posture before severity/category filtering.
type SecuritySummary struct {
	Total      int64            `json:"total"`
	Critical   int64            `json:"critical"`
	High       int64            `json:"high"`
	Medium     int64            `json:"medium"`
	Low        int64            `json:"low"`
	Info       int64            `json:"info"`
	Assets     int64            `json:"assets"`
	IoCs       int64            `json:"iocs"`
	Suppressed int64            `json:"suppressed"`
	KillChain  map[string]int64 `json:"kill_chain"`
}

// SecurityReport is one filtered page of alerts plus capture-wide summary, asset ranking and IoC list.
type SecurityReport struct {
	Total   int64           `json:"total"`
	Items   []Alert         `json:"items"`
	Summary SecuritySummary `json:"summary"`
	Assets  []AssetRisk     `json:"assets"`
	IoCs    []IoC           `json:"iocs"`
}

// Analyst triage statuses persisted per alert.
const (
	TriagePending       = "pending"
	TriageInvestigating = "investigating"
	TriageConfirmed     = "confirmed"
	TriageDismissed     = "dismissed"
	TriageEscalated     = "escalated"
)

// ValidTriageStatus reports whether s is one of the persisted triage statuses.
func ValidTriageStatus(s string) bool {
	switch s {
	case TriagePending, TriageInvestigating, TriageConfirmed, TriageDismissed, TriageEscalated:
		return true
	default:
		return false
	}
}

// AlertTriage is the persisted analyst decision for one alert.
type AlertTriage struct {
	AlertID   string   `json:"alert_id"`
	Status    string   `json:"status"`
	Note      string   `json:"note"`
	UpdatedAt NanoTime `json:"updated_at"`
}

// Suppression match types select how Value is interpreted against an alert.
const (
	SuppressionMatchEntity       = "entity"
	SuppressionMatchCIDR         = "cidr"
	SuppressionMatchDomainSuffix = "domain_suffix"
	SuppressionMatchPort         = "port"
	SuppressionMatchProtocol     = "protocol"
)

// Suppression is one per-capture suppression rule; MatchType defaults to entity and an empty value suppresses the whole rule.
type Suppression struct {
	ID        int64     `json:"id"`
	RuleID    string    `json:"rule_id"`
	MatchType string    `json:"match_type"`
	Value     string    `json:"value"`
	Note      string    `json:"note"`
	ExpiresAt *NanoTime `json:"expires_at"`
	CreatedAt NanoTime  `json:"created_at"`
}
