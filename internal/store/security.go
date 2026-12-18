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
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/security"
)

// ErrAlertNotFound reports that an alert id does not correspond to any current finding of the capture.
var ErrAlertNotFound = errors.New("alert not found")

// SecurityReport evaluates the built-in diagnosis rules over a capture's stored facts in a read-only transaction.
func (s *Store) SecurityReport(ctx context.Context, captureID int64, severity, category string, limit, offset int) (*model.SecurityReport, error) {
	dec, err := s.captureAnalysis(ctx, captureID)
	if err != nil {
		return &model.SecurityReport{Items: []model.Alert{}}, err
	}
	return s.securityReportWithAnalysis(ctx, captureID, severity, category, limit, offset, dec)
}

func (s *Store) securityReportWithAnalysis(ctx context.Context, captureID int64, severity, category string, limit, offset int, dec *analysisResult) (*model.SecurityReport, error) {
	out := &model.SecurityReport{Items: []model.Alert{}}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, fmt.Errorf("begin read for security report of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return out, err
	}
	facts, err := loadSecurityFacts(ctx, tx, captureID)
	if err != nil {
		return out, err
	}
	mergeAnalysisSecurityFacts(&facts, dec)
	triage, err := loadSecurityTriage(ctx, tx, captureID)
	if err != nil {
		return out, err
	}
	suppressions, err := loadSecuritySuppressions(ctx, tx, captureID)
	if err != nil {
		return out, err
	}
	report := security.Report(facts, security.Options{
		Severity: severity, Category: category, Limit: limit, Offset: offset,
		Triage: triage, Suppressions: suppressions,
	})
	return &report, nil
}

func loadSecurityFacts(ctx context.Context, tx *sql.Tx, captureID int64) (security.Facts, error) {
	var facts security.Facts

	packetRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, dst_port, transport, network, protocol, wire_len
		FROM packets WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query packets for security report of capture %d: %w", captureID, err)
	}
	for packetRows.Next() {
		var (
			p       security.PacketFact
			dstPort sql.NullInt64
		)
		if err := packetRows.Scan(&p.Seq, &p.TSNs, &p.SrcIP, &p.DstIP, &dstPort, &p.Transport, &p.Network, &p.Protocol, &p.WireLen); err != nil {
			packetRows.Close()
			return facts, fmt.Errorf("scan packet for security report of capture %d: %w", captureID, err)
		}
		if dstPort.Valid && dstPort.Int64 >= 0 && dstPort.Int64 <= 65535 {
			port := int(dstPort.Int64)
			p.DstPort = &port
		}
		facts.Packets = append(facts.Packets, p)
	}
	if err := packetRows.Err(); err != nil {
		packetRows.Close()
		return facts, fmt.Errorf("query packets for security report of capture %d: %w", captureID, err)
	}
	packetRows.Close()

	arpRows, err := tx.QueryContext(ctx, `SELECT ip, mac, packets, first_ts_ns, last_ts_ns
		FROM capture_arp WHERE capture_id = ? ORDER BY ip, mac`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query ARP for security report of capture %d: %w", captureID, err)
	}
	for arpRows.Next() {
		var a security.ARPFact
		if err := arpRows.Scan(&a.IP, &a.MAC, &a.Packets, &a.FirstTSNs, &a.LastTSNs); err != nil {
			arpRows.Close()
			return facts, fmt.Errorf("scan ARP for security report of capture %d: %w", captureID, err)
		}
		facts.ARP = append(facts.ARP, a)
	}
	if err := arpRows.Err(); err != nil {
		arpRows.Close()
		return facts, fmt.Errorf("query ARP for security report of capture %d: %w", captureID, err)
	}
	arpRows.Close()

	dnsRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, is_response, qname, qtype
		FROM capture_dns_messages WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query DNS for security report of capture %d: %w", captureID, err)
	}
	for dnsRows.Next() {
		var (
			d          security.DNSFact
			isResponse int64
		)
		if err := dnsRows.Scan(&d.Seq, &d.TSNs, &d.SrcIP, &isResponse, &d.QName, &d.QType); err != nil {
			dnsRows.Close()
			return facts, fmt.Errorf("scan DNS for security report of capture %d: %w", captureID, err)
		}
		d.IsResponse = isResponse != 0
		facts.DNS = append(facts.DNS, d)
	}
	if err := dnsRows.Err(); err != nil {
		dnsRows.Close()
		return facts, fmt.Errorf("query DNS for security report of capture %d: %w", captureID, err)
	}
	dnsRows.Close()

	tlsRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, sni, version, selected_cipher
		FROM capture_tls_messages WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query TLS for security report of capture %d: %w", captureID, err)
	}
	for tlsRows.Next() {
		var t security.TLSFact
		if err := tlsRows.Scan(&t.Seq, &t.TSNs, &t.SrcIP, &t.DstIP, &t.SNI, &t.Version, &t.SelectedCipher); err != nil {
			tlsRows.Close()
			return facts, fmt.Errorf("scan TLS for security report of capture %d: %w", captureID, err)
		}
		facts.TLS = append(facts.TLS, t)
	}
	if err := tlsRows.Err(); err != nil {
		tlsRows.Close()
		return facts, fmt.Errorf("query TLS for security report of capture %d: %w", captureID, err)
	}
	tlsRows.Close()

	certRows, err := tx.QueryContext(ctx, `SELECT sha256, seq, ts_ns, subject_cn, self_signed, not_before_ns, not_after_ns
		FROM capture_certs WHERE capture_id = ? ORDER BY seq, sha256`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query certificates for security report of capture %d: %w", captureID, err)
	}
	for certRows.Next() {
		var (
			c          security.CertFact
			selfSigned int64
		)
		if err := certRows.Scan(&c.SHA256, &c.Seq, &c.TSNs, &c.SubjectCN, &selfSigned, &c.NotBeforeNS, &c.NotAfterNS); err != nil {
			certRows.Close()
			return facts, fmt.Errorf("scan certificate for security report of capture %d: %w", captureID, err)
		}
		c.SelfSigned = selfSigned != 0
		facts.Certs = append(facts.Certs, c)
	}
	if err := certRows.Err(); err != nil {
		certRows.Close()
		return facts, fmt.Errorf("query certificates for security report of capture %d: %w", captureID, err)
	}
	certRows.Close()

	credRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, source, username, detail
		FROM capture_credentials WHERE capture_id = ? ORDER BY seq, id`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query credentials for security report of capture %d: %w", captureID, err)
	}
	for credRows.Next() {
		var c security.CredFact
		if err := credRows.Scan(&c.Seq, &c.TSNs, &c.SrcIP, &c.DstIP, &c.Source, &c.Username, &c.Detail); err != nil {
			credRows.Close()
			return facts, fmt.Errorf("scan credential for security report of capture %d: %w", captureID, err)
		}
		facts.Credentials = append(facts.Credentials, c)
	}
	if err := credRows.Err(); err != nil {
		credRows.Close()
		return facts, fmt.Errorf("query credentials for security report of capture %d: %w", captureID, err)
	}
	credRows.Close()

	fileRows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, source, filename, content_type, magic, sha256, size
		FROM capture_files WHERE capture_id = ? ORDER BY seq, sha256`, captureID)
	if err != nil {
		return facts, fmt.Errorf("query files for security report of capture %d: %w", captureID, err)
	}
	for fileRows.Next() {
		var f security.FileFact
		if err := fileRows.Scan(&f.Seq, &f.TSNs, &f.Source, &f.Filename, &f.ContentType, &f.Magic, &f.SHA256, &f.Size); err != nil {
			fileRows.Close()
			return facts, fmt.Errorf("scan file for security report of capture %d: %w", captureID, err)
		}
		facts.Files = append(facts.Files, f)
	}
	if err := fileRows.Err(); err != nil {
		fileRows.Close()
		return facts, fmt.Errorf("query files for security report of capture %d: %w", captureID, err)
	}
	fileRows.Close()

	return facts, nil
}

func loadSecurityTriage(ctx context.Context, tx *sql.Tx, captureID int64) (map[string]model.AlertTriage, error) {
	out := map[string]model.AlertTriage{}
	rows, err := tx.QueryContext(ctx, `SELECT alert_id, status, note, updated_at_ns
		FROM capture_alert_triage WHERE capture_id = ? ORDER BY alert_id`, captureID)
	if err != nil {
		return nil, fmt.Errorf("query alert triage of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			t       model.AlertTriage
			updated int64
		)
		if err := rows.Scan(&t.AlertID, &t.Status, &t.Note, &updated); err != nil {
			return nil, fmt.Errorf("scan alert triage of capture %d: %w", captureID, err)
		}
		if updated > 0 {
			t.UpdatedAt = model.NewNanoTime(time.Unix(0, updated).UTC())
		}
		out[t.AlertID] = t
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query alert triage of capture %d: %w", captureID, err)
	}
	return out, nil
}

func loadSecuritySuppressions(ctx context.Context, tx *sql.Tx, captureID int64) ([]model.Suppression, error) {
	out := []model.Suppression{}
	rows, err := tx.QueryContext(ctx, `SELECT id, rule_id, value, note, created_at_ns
		FROM capture_suppressions WHERE capture_id = ? ORDER BY id`, captureID)
	if err != nil {
		return out, fmt.Errorf("query suppressions of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			s       model.Suppression
			created int64
		)
		if err := rows.Scan(&s.ID, &s.RuleID, &s.Value, &s.Note, &created); err != nil {
			return out, fmt.Errorf("scan suppression of capture %d: %w", captureID, err)
		}
		if created > 0 {
			s.CreatedAt = model.NewNanoTime(time.Unix(0, created).UTC())
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query suppressions of capture %d: %w", captureID, err)
	}
	return out, nil
}

// SetAlertTriage persists the analyst status and note of one alert id.
func (s *Store) SetAlertTriage(ctx context.Context, captureID int64, alertID, status, note string) (*model.AlertTriage, error) {
	if !model.ValidTriageStatus(status) {
		return nil, fmt.Errorf("invalid triage status %q", status)
	}
	dec, err := s.captureAnalysis(ctx, captureID)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin triage of alert %s in capture %d: %w", alertID, captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return nil, err
	}
	facts, err := loadSecurityFacts(ctx, tx, captureID)
	if err != nil {
		return nil, err
	}
	mergeAnalysisSecurityFacts(&facts, dec)
	found := false
	for _, a := range security.Evaluate(facts) {
		if a.ID == alertID {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("alert %s of capture %d: %w", alertID, captureID, ErrAlertNotFound)
	}
	now := time.Now().UTC().UnixNano()
	if _, err := tx.ExecContext(ctx, `INSERT INTO capture_alert_triage (capture_id, alert_id, status, note, updated_at_ns)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(capture_id, alert_id) DO UPDATE SET status = excluded.status, note = excluded.note, updated_at_ns = excluded.updated_at_ns`,
		captureID, alertID, status, note, now); err != nil {
		return nil, fmt.Errorf("save triage of alert %s in capture %d: %w", alertID, captureID, err)
	}
	if err := insertAuditTx(ctx, tx, captureID, "triage", alertID, "status="+status, now); err != nil {
		return nil, fmt.Errorf("audit triage of alert %s in capture %d: %w", alertID, captureID, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit triage of alert %s in capture %d: %w", alertID, captureID, err)
	}
	return &model.AlertTriage{
		AlertID: alertID, Status: status, Note: note,
		UpdatedAt: model.NewNanoTime(time.Unix(0, now).UTC()),
	}, nil
}

// Suppressions lists a capture's alert suppression rules ordered by id.
func (s *Store) Suppressions(ctx context.Context, captureID int64) ([]model.Suppression, error) {
	out := []model.Suppression{}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, fmt.Errorf("begin read for suppressions of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return out, err
	}
	return loadSecuritySuppressions(ctx, tx, captureID)
}

// CreateSuppression inserts or updates (same rule_id and value) one suppression rule of a capture.
func (s *Store) CreateSuppression(ctx context.Context, captureID int64, ruleID, value, note string) (*model.Suppression, error) {
	if !security.ValidRuleID(ruleID) {
		return nil, fmt.Errorf("invalid rule_id %q", ruleID)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin suppression of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return nil, err
	}
	now := time.Now().UTC().UnixNano()
	if _, err := tx.ExecContext(ctx, `INSERT INTO capture_suppressions (capture_id, rule_id, value, note, created_at_ns)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(capture_id, rule_id, value) DO UPDATE SET note = excluded.note`,
		captureID, ruleID, value, note, now); err != nil {
		return nil, fmt.Errorf("save suppression of capture %d: %w", captureID, err)
	}
	var (
		sup     model.Suppression
		created int64
	)
	if err := tx.QueryRowContext(ctx, `SELECT id, rule_id, value, note, created_at_ns
		FROM capture_suppressions WHERE capture_id = ? AND rule_id = ? AND value = ?`,
		captureID, ruleID, value).Scan(&sup.ID, &sup.RuleID, &sup.Value, &sup.Note, &created); err != nil {
		return nil, fmt.Errorf("query saved suppression of capture %d: %w", captureID, err)
	}
	if created > 0 {
		sup.CreatedAt = model.NewNanoTime(time.Unix(0, created).UTC())
	}
	if err := insertAuditTx(ctx, tx, captureID, "suppression.create", ruleID, "value="+value, now); err != nil {
		return nil, fmt.Errorf("audit suppression of capture %d: %w", captureID, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit suppression of capture %d: %w", captureID, err)
	}
	return &sup, nil
}

// DeleteSuppression removes one suppression rule of a capture.
func (s *Store) DeleteSuppression(ctx context.Context, captureID, suppressionID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete suppression %d of capture %d: %w", suppressionID, captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return err
	}
	var ruleID, value string
	err = tx.QueryRowContext(ctx, `SELECT rule_id, value FROM capture_suppressions WHERE capture_id = ? AND id = ?`,
		captureID, suppressionID).Scan(&ruleID, &value)
	if err == sql.ErrNoRows {
		return fmt.Errorf("suppression %d of capture %d: %w", suppressionID, captureID, ErrNotFound)
	}
	if err != nil {
		return fmt.Errorf("query suppression %d of capture %d: %w", suppressionID, captureID, err)
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM capture_suppressions WHERE capture_id = ? AND id = ?`, captureID, suppressionID)
	if err != nil {
		return fmt.Errorf("delete suppression %d of capture %d: %w", suppressionID, captureID, err)
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete suppression %d of capture %d: %w", suppressionID, captureID, err)
	}
	if changed == 0 {
		return fmt.Errorf("suppression %d of capture %d: %w", suppressionID, captureID, ErrNotFound)
	}
	now := time.Now().UTC().UnixNano()
	if err := insertAuditTx(ctx, tx, captureID, "suppression.delete", ruleID, "value="+value, now); err != nil {
		return fmt.Errorf("audit delete suppression %d of capture %d: %w", suppressionID, captureID, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete suppression %d of capture %d: %w", suppressionID, captureID, err)
	}
	return nil
}
