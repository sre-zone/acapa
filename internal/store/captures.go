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
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

const deleteChunkSize = 10000

// ErrBusy is returned when an operation is not allowed on a queued or processing capture.
var ErrBusy = errors.New("capture is queued or processing")

type NewCapture struct {
	Name     string
	Filename string
	Size     int64
	SHA256   string
	Format   string
}

const captureColumns = `id, name, filename, status, error, warning, size, sha256, format, link_type, link_type_name,
	packet_count, total_bytes, bytes_read, first_ts_ns, last_ts_ns, protocol_stats, created_at, started_at, finished_at`

// CreateCapture stores a new queued capture and returns it.
func (s *Store) CreateCapture(ctx context.Context, in NewCapture) (*model.Capture, error) {
	createdAt := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `INSERT INTO captures (name, filename, status, size, sha256, format, protocol_stats, created_at)
		VALUES (?, ?, ?, ?, ?, ?, '[]', ?)`, in.Name, in.Filename, model.StatusQueued, in.Size, in.SHA256, in.Format, createdAt)
	if err != nil {
		return nil, fmt.Errorf("insert capture: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("insert capture: %w", err)
	}
	return s.GetCapture(ctx, id)
}

// GetCapture returns one capture, or an error wrapping ErrNotFound.
func (s *Store) GetCapture(ctx context.Context, id int64) (*model.Capture, error) {
	c, err := scanCapture(s.db.QueryRowContext(ctx, `SELECT `+captureColumns+` FROM captures WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("capture %d: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("query capture %d: %w", id, err)
	}
	return c, nil
}

// ListCaptures returns one page of captures, newest first.
func (s *Store) ListCaptures(ctx context.Context, f model.CaptureFilter) (model.Page[model.Capture], error) {
	where, args := captureWhere(f)
	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM captures`+where, args...).Scan(&total); err != nil {
		return model.Page[model.Capture]{}, fmt.Errorf("count captures: %w", err)
	}
	page := model.Page[model.Capture]{Total: total, Page: f.Page, PageSize: f.PageSize, Items: make([]model.Capture, 0, f.PageSize)}
	rows, err := s.db.QueryContext(ctx, `SELECT `+captureColumns+` FROM captures`+where+` ORDER BY id DESC LIMIT ? OFFSET ?`,
		append(args, f.PageSize, (f.Page-1)*f.PageSize)...)
	if err != nil {
		return page, fmt.Errorf("query captures: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		c, err := scanCapture(rows)
		if err != nil {
			return page, err
		}
		page.Items = append(page.Items, *c)
	}
	if err := rows.Err(); err != nil {
		return page, fmt.Errorf("query captures: %w", err)
	}
	return page, nil
}

// DeleteCapture removes a capture and all of its packets. Queued and processing captures return an error wrapping ErrBusy.
func (s *Store) DeleteCapture(ctx context.Context, id int64) error {
	var status model.CaptureStatus
	err := s.db.QueryRowContext(ctx, `SELECT status FROM captures WHERE id = ?`, id).Scan(&status)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("capture %d: %w", id, ErrNotFound)
	case err != nil:
		return fmt.Errorf("query capture %d status: %w", id, err)
	case status.Active():
		return fmt.Errorf("capture %d: %w", id, ErrBusy)
	}
	for {
		deleted, err := s.deletePacketChunk(ctx, id)
		if err != nil {
			return err
		}
		if deleted == 0 {
			break
		}
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM captures WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete capture %d: %w", id, err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return fmt.Errorf("capture %d: %w", id, ErrNotFound)
	}
	return nil
}

// SetCaptureWarning records what the parse of a capture left out of its file.
func (s *Store) SetCaptureWarning(ctx context.Context, id int64, warning string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE captures SET warning = ? WHERE id = ?`, warning, id)
	if err != nil {
		return fmt.Errorf("set the warning of capture %d: %w", id, err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return fmt.Errorf("capture %d: %w", id, ErrNotFound)
	}
	return nil
}

// FinishCapture moves a capture to completed or failed, recording the reason and the finish time.
func (s *Store) FinishCapture(ctx context.Context, id int64, status model.CaptureStatus, errMsg string) error {
	if status != model.StatusCompleted && status != model.StatusFailed {
		return fmt.Errorf("capture %d: invalid finish status %q", id, status)
	}
	finishedAt := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `UPDATE captures SET status = ?, error = ?, finished_at = ? WHERE id = ?`, status, errMsg, finishedAt, id)
	if err != nil {
		return fmt.Errorf("finish capture %d: %w", id, err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return fmt.Errorf("capture %d: %w", id, ErrNotFound)
	}
	return nil
}

func (s *Store) deletePacketChunk(ctx context.Context, id int64) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin delete chunk for capture %d: %w", id, err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM packets WHERE id IN (SELECT id FROM packets WHERE capture_id = ? LIMIT ?)`, id, deleteChunkSize)
	if err != nil {
		return 0, fmt.Errorf("delete packet chunk for capture %d: %w", id, err)
	}
	deleted, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("delete packet chunk for capture %d: %w", id, err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit delete chunk for capture %d: %w", id, err)
	}
	return deleted, nil
}

// rowScanner is satisfied by *sql.Row and *sql.Rows.
type rowScanner interface {
	Scan(dest ...any) error
}

func captureWhere(f model.CaptureFilter) (string, []any) {
	var conds []string
	var args []any
	if f.Q != "" {
		conds = append(conds, `name LIKE ? ESCAPE '\'`)
		args = append(args, "%"+escapeLike(f.Q)+"%")
	}
	if f.Status != "" {
		conds = append(conds, `status = ?`)
		args = append(args, string(f.Status))
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func scanCapture(row rowScanner) (*model.Capture, error) {
	var (
		c          model.Capture
		firstNS    sql.NullInt64
		lastNS     sql.NullInt64
		protocols  string
		createdAt  string
		startedAt  sql.NullString
		finishedAt sql.NullString
	)
	if err := row.Scan(&c.ID, &c.Name, &c.Filename, &c.Status, &c.Error, &c.Warning, &c.Size, &c.SHA256, &c.Format, &c.LinkType, &c.LinkTypeName,
		&c.PacketCount, &c.TotalBytes, &c.BytesRead, &firstNS, &lastNS, &protocols, &createdAt, &startedAt, &finishedAt); err != nil {
		return nil, fmt.Errorf("scan capture: %w", err)
	}
	if err := json.Unmarshal([]byte(protocols), &c.Protocols); err != nil {
		return nil, fmt.Errorf("decode protocol_stats of capture %d: %w", c.ID, err)
	}
	createdAtTime, err := time.Parse(time.RFC3339, createdAt)
	if err != nil {
		return nil, fmt.Errorf("decode created_at of capture %d: %w", c.ID, err)
	}
	c.CreatedAt = createdAtTime
	if firstNS.Valid {
		c.FirstTS = nanoPtr(firstNS.Int64)
	}
	if lastNS.Valid {
		c.LastTS = nanoPtr(lastNS.Int64)
	}
	if startedAt.Valid {
		if c.StartedAt, err = timePtr(startedAt.String); err != nil {
			return nil, fmt.Errorf("decode started_at of capture %d: %w", c.ID, err)
		}
	}
	if finishedAt.Valid {
		if c.FinishedAt, err = timePtr(finishedAt.String); err != nil {
			return nil, fmt.Errorf("decode finished_at of capture %d: %w", c.ID, err)
		}
	}
	c.Progress = model.Progress(&c)
	c.DurationS = model.DurationS(&c)
	return &c, nil
}
