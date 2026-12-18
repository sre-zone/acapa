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
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/security"
)

func insertAuditTx(ctx context.Context, tx *sql.Tx, captureID int64, action, target, detail string, now int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO capture_audit_events (capture_id, actor, action, target, detail, created_at_ns)
		VALUES (?, 'analyst', ?, ?, ?, ?)`, captureID, action, target, detail, now)
	if err != nil {
		return fmt.Errorf("insert audit event %s of capture %d: %w", action, captureID, err)
	}
	return nil
}

func loadCaseTx(ctx context.Context, tx *sql.Tx, captureID, caseID int64) (*model.Case, error) {
	var (
		c              model.Case
		created, updat int64
	)
	err := tx.QueryRowContext(ctx, `SELECT id, capture_id, title, note, created_at_ns, updated_at_ns
		FROM capture_cases WHERE id = ? AND capture_id = ?`, caseID, captureID).Scan(
		&c.ID, &c.CaptureID, &c.Title, &c.Note, &created, &updat)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("case %d of capture %d: %w", caseID, captureID, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("query case %d of capture %d: %w", caseID, captureID, err)
	}
	if created > 0 {
		c.CreatedAt = model.NewNanoTime(time.Unix(0, created).UTC())
	}
	if updat > 0 {
		c.UpdatedAt = model.NewNanoTime(time.Unix(0, updat).UTC())
	}
	c.AlertIDs = []string{}
	rows, err := tx.QueryContext(ctx, `SELECT alert_id FROM capture_case_alerts WHERE case_id = ? ORDER BY position, alert_id`, caseID)
	if err != nil {
		return nil, fmt.Errorf("query alerts of case %d of capture %d: %w", caseID, captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var alertID string
		if err := rows.Scan(&alertID); err != nil {
			return nil, fmt.Errorf("scan alert of case %d of capture %d: %w", caseID, captureID, err)
		}
		c.AlertIDs = append(c.AlertIDs, alertID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query alerts of case %d of capture %d: %w", caseID, captureID, err)
	}
	return &c, nil
}

// Cases lists a capture's cases (newest first) with their selected alert IDs.
func (s *Store) Cases(ctx context.Context, captureID int64) ([]model.Case, error) {
	out := []model.Case{}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, fmt.Errorf("begin read for cases of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return out, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, capture_id, title, note, created_at_ns, updated_at_ns
		FROM capture_cases WHERE capture_id = ? ORDER BY id DESC`, captureID)
	if err != nil {
		return out, fmt.Errorf("query cases of capture %d: %w", captureID, err)
	}
	for rows.Next() {
		var (
			c              model.Case
			created, updat int64
		)
		if err := rows.Scan(&c.ID, &c.CaptureID, &c.Title, &c.Note, &created, &updat); err != nil {
			rows.Close()
			return out, fmt.Errorf("scan case of capture %d: %w", captureID, err)
		}
		if created > 0 {
			c.CreatedAt = model.NewNanoTime(time.Unix(0, created).UTC())
		}
		if updat > 0 {
			c.UpdatedAt = model.NewNanoTime(time.Unix(0, updat).UTC())
		}
		c.AlertIDs = []string{}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return out, fmt.Errorf("query cases of capture %d: %w", captureID, err)
	}
	rows.Close()
	linkRows, err := tx.QueryContext(ctx, `SELECT ca.case_id, ca.alert_id FROM capture_case_alerts ca
		JOIN capture_cases c ON c.id = ca.case_id WHERE c.capture_id = ? ORDER BY ca.case_id, ca.position, ca.alert_id`, captureID)
	if err != nil {
		return out, fmt.Errorf("query case alerts of capture %d: %w", captureID, err)
	}
	defer linkRows.Close()
	byCase := map[int64][]string{}
	for linkRows.Next() {
		var caseID int64
		var alertID string
		if err := linkRows.Scan(&caseID, &alertID); err != nil {
			return out, fmt.Errorf("scan case alert of capture %d: %w", captureID, err)
		}
		byCase[caseID] = append(byCase[caseID], alertID)
	}
	if err := linkRows.Err(); err != nil {
		return out, fmt.Errorf("query case alerts of capture %d: %w", captureID, err)
	}
	for i := range out {
		if ids := byCase[out[i].ID]; ids != nil {
			out[i].AlertIDs = ids
		}
	}
	return out, nil
}

// Case returns one case of a capture with its alert IDs.
func (s *Store) Case(ctx context.Context, captureID, caseID int64) (*model.Case, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin read for case %d of capture %d: %w", caseID, captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return nil, err
	}
	return loadCaseTx(ctx, tx, captureID, caseID)
}

// CreateCase creates a case with deduplicated alert IDs and records a case.create audit event.
func (s *Store) CreateCase(ctx context.Context, captureID int64, title, note string, alertIDs []string) (*model.Case, error) {
	title = strings.TrimSpace(title)
	if title == "" {
		return nil, fmt.Errorf("case title is required")
	}
	if len(alertIDs) == 0 {
		return nil, fmt.Errorf("case requires at least one alert")
	}
	dec, err := s.decryptedAnalysis(ctx, captureID)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin create case of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return nil, err
	}
	facts, err := loadSecurityFacts(ctx, tx, captureID)
	if err != nil {
		return nil, err
	}
	mergeDecryptedSecurityFacts(&facts, dec)
	valid := map[string]bool{}
	for _, a := range security.Evaluate(facts) {
		valid[a.ID] = true
	}
	dedup := make([]string, 0, len(alertIDs))
	seen := map[string]bool{}
	for _, raw := range alertIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			return nil, fmt.Errorf("case alert_id is required")
		}
		if !valid[id] {
			return nil, fmt.Errorf("alert %s of capture %d: %w", id, captureID, ErrAlertNotFound)
		}
		if !seen[id] {
			seen[id] = true
			dedup = append(dedup, id)
		}
	}
	now := time.Now().UTC().UnixNano()
	res, err := tx.ExecContext(ctx, `INSERT INTO capture_cases (capture_id, title, note, created_at_ns, updated_at_ns)
		VALUES (?, ?, ?, ?, ?)`, captureID, title, note, now, now)
	if err != nil {
		return nil, fmt.Errorf("insert case of capture %d: %w", captureID, err)
	}
	caseID, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("case id of capture %d: %w", captureID, err)
	}
	for pos, id := range dedup {
		if _, err := tx.ExecContext(ctx, `INSERT INTO capture_case_alerts (case_id, alert_id, position) VALUES (?, ?, ?)`,
			caseID, id, pos); err != nil {
			return nil, fmt.Errorf("insert alert %s of case %d: %w", id, caseID, err)
		}
	}
	if err := insertAuditTx(ctx, tx, captureID, "case.create", strconv.FormatInt(caseID, 10), title, now); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit case %d of capture %d: %w", caseID, captureID, err)
	}
	created := model.NewNanoTime(time.Unix(0, now).UTC())
	return &model.Case{
		ID: caseID, CaptureID: captureID, Title: title, Note: note, AlertIDs: dedup,
		CreatedAt: created, UpdatedAt: created,
	}, nil
}

// DeleteCase removes one case (its alert links cascade) and records a case.delete audit event.
func (s *Store) DeleteCase(ctx context.Context, captureID, caseID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete case %d of capture %d: %w", caseID, captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return err
	}
	var title string
	err = tx.QueryRowContext(ctx, `SELECT title FROM capture_cases WHERE id = ? AND capture_id = ?`, caseID, captureID).Scan(&title)
	if err == sql.ErrNoRows {
		return fmt.Errorf("case %d of capture %d: %w", caseID, captureID, ErrNotFound)
	}
	if err != nil {
		return fmt.Errorf("query case %d of capture %d: %w", caseID, captureID, err)
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM capture_cases WHERE id = ? AND capture_id = ?`, caseID, captureID)
	if err != nil {
		return fmt.Errorf("delete case %d of capture %d: %w", caseID, captureID, err)
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete case %d of capture %d: %w", caseID, captureID, err)
	}
	if changed == 0 {
		return fmt.Errorf("case %d of capture %d: %w", caseID, captureID, ErrNotFound)
	}
	now := time.Now().UTC().UnixNano()
	if err := insertAuditTx(ctx, tx, captureID, "case.delete", strconv.FormatInt(caseID, 10), title, now); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete case %d of capture %d: %w", caseID, captureID, err)
	}
	return nil
}

// CaseExport builds the live evidence export of a case with current alerts and triage state.
func (s *Store) CaseExport(ctx context.Context, captureID, caseID int64) (*model.CaseExport, error) {
	dec, err := s.decryptedAnalysis(ctx, captureID)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin read for case export %d of capture %d: %w", caseID, captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return nil, err
	}
	c, err := loadCaseTx(ctx, tx, captureID, caseID)
	if err != nil {
		return nil, err
	}
	facts, err := loadSecurityFacts(ctx, tx, captureID)
	if err != nil {
		return nil, err
	}
	mergeDecryptedSecurityFacts(&facts, dec)
	triage, err := loadSecurityTriage(ctx, tx, captureID)
	if err != nil {
		return nil, err
	}
	export := security.BuildCaseExport(*c, security.Evaluate(facts), triage)
	return &export, nil
}

// AuditEvents lists a capture's audit events newest first with total and pagination.
func (s *Store) AuditEvents(ctx context.Context, captureID int64, limit, offset int) (*model.AuditReport, error) {
	out := &model.AuditReport{Items: []model.AuditEvent{}}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, fmt.Errorf("begin read for audit of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return out, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM capture_audit_events WHERE capture_id = ?`, captureID).Scan(&out.Total); err != nil {
		return out, fmt.Errorf("count audit of capture %d: %w", captureID, err)
	}
	if limit <= 0 {
		return out, nil
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, actor, action, target, detail, created_at_ns
		FROM capture_audit_events WHERE capture_id = ? ORDER BY id DESC LIMIT ? OFFSET ?`, captureID, limit, offset)
	if err != nil {
		return out, fmt.Errorf("query audit of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			e       model.AuditEvent
			created int64
		)
		if err := rows.Scan(&e.ID, &e.Actor, &e.Action, &e.Target, &e.Detail, &created); err != nil {
			return out, fmt.Errorf("scan audit of capture %d: %w", captureID, err)
		}
		if created > 0 {
			e.CreatedAt = model.NewNanoTime(time.Unix(0, created).UTC())
		}
		out.Items = append(out.Items, e)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query audit of capture %d: %w", captureID, err)
	}
	return out, nil
}
