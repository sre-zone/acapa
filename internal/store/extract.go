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
	"sort"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func captureExistsTx(ctx context.Context, tx *sql.Tx, id int64) error {
	var one int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM captures WHERE id = ?`, id).Scan(&one)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("capture %d: %w", id, ErrNotFound)
	case err != nil:
		return fmt.Errorf("query capture %d: %w", id, err)
	}
	return nil
}

// CredentialReport lists a capture's extracted plaintext credentials and their password/token counts.
func (s *Store) CredentialReport(ctx context.Context, captureID int64, limit, offset int) (*model.CredentialReport, error) {
	out := &model.CredentialReport{Items: []model.CredentialInfo{}}
	dec, err := s.captureAnalysis(ctx, captureID)
	if err != nil {
		return out, err
	}
	if len(dec.credentials) > 0 {
		return s.credentialReportMerged(ctx, captureID, dec, limit, offset)
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, fmt.Errorf("begin read for credentials of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return out, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*),
			COALESCE(SUM(CASE WHEN password <> '' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN token <> '' THEN 1 ELSE 0 END), 0)
		FROM capture_credentials WHERE capture_id = ?`, captureID).Scan(&out.Total, &out.WithPassword, &out.WithToken); err != nil {
		return out, fmt.Errorf("count credentials of capture %d: %w", captureID, err)
	}
	if limit <= 0 {
		return out, nil
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, src_port, dst_port, source, username, password, token, detail
		FROM capture_credentials WHERE capture_id = ? ORDER BY seq, id LIMIT ? OFFSET ?`, captureID, limit, offset)
	if err != nil {
		return out, fmt.Errorf("query credentials of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			c                model.CredentialInfo
			tsNS             int64
			srcPort, dstPort sql.NullInt64
		)
		if err := rows.Scan(&c.Seq, &tsNS, &c.SrcIP, &c.DstIP, &srcPort, &dstPort, &c.Source, &c.Username,
			&c.Password, &c.Token, &c.Detail); err != nil {
			return out, fmt.Errorf("scan credential of capture %d: %w", captureID, err)
		}
		if tsNS > 0 {
			c.Timestamp = model.NewNanoTime(time.Unix(0, tsNS).UTC())
		}
		c.SrcPort, c.DstPort = portNull(srcPort), portNull(dstPort)
		out.Items = append(out.Items, c)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query credentials of capture %d: %w", captureID, err)
	}
	return out, nil
}

func (s *Store) credentialReportMerged(ctx context.Context, captureID int64, dec *analysisResult, limit, offset int) (*model.CredentialReport, error) {
	out := &model.CredentialReport{Items: []model.CredentialInfo{}}
	rows, err := s.db.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, src_port, dst_port, source, username, password, token, detail
		FROM capture_credentials WHERE capture_id = ? ORDER BY seq, id`, captureID)
	if err != nil {
		return out, fmt.Errorf("query credentials of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	items := []model.CredentialInfo{}
	for rows.Next() {
		var (
			c                model.CredentialInfo
			tsNS             int64
			srcPort, dstPort sql.NullInt64
		)
		if err := rows.Scan(&c.Seq, &tsNS, &c.SrcIP, &c.DstIP, &srcPort, &dstPort, &c.Source, &c.Username,
			&c.Password, &c.Token, &c.Detail); err != nil {
			return out, fmt.Errorf("scan credential of capture %d: %w", captureID, err)
		}
		if tsNS > 0 {
			c.Timestamp = model.NewNanoTime(time.Unix(0, tsNS).UTC())
		}
		c.SrcPort, c.DstPort = portNull(srcPort), portNull(dstPort)
		items = append(items, c)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query credentials of capture %d: %w", captureID, err)
	}
	items = append(items, dec.credentials...)
	sort.SliceStable(items, func(i, j int) bool { return items[i].Seq < items[j].Seq })
	out.Total = int64(len(items))
	for _, c := range items {
		if c.Password != "" {
			out.WithPassword++
		}
		if c.Token != "" {
			out.WithToken++
		}
	}
	if limit <= 0 {
		return out, nil
	}
	start, end := paginate(len(items), limit, offset)
	out.Items = append(out.Items, items[start:end]...)
	return out, nil
}

// FileReport lists metadata of a capture's extracted files and their total size.
func (s *Store) FileReport(ctx context.Context, captureID int64, limit, offset int) (*model.FileReport, error) {
	dec, err := s.captureAnalysis(ctx, captureID)
	if err != nil {
		return &model.FileReport{Items: []model.FileInfo{}}, err
	}
	return s.fileReportWithAnalysis(ctx, captureID, limit, offset, dec)
}

func (s *Store) fileReportWithAnalysis(ctx context.Context, captureID int64, limit, offset int, dec *analysisResult) (*model.FileReport, error) {
	out := &model.FileReport{Items: []model.FileInfo{}}
	if len(dec.files) > 0 {
		return s.fileReportMerged(ctx, captureID, dec, limit, offset)
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, fmt.Errorf("begin read for files of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return out, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(size), 0) FROM capture_files WHERE capture_id = ?`,
		captureID).Scan(&out.Total, &out.TotalBytes); err != nil {
		return out, fmt.Errorf("count files of capture %d: %w", captureID, err)
	}
	if limit <= 0 {
		return out, nil
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, source, filename, content_type, size, sha256, magic
		FROM capture_files WHERE capture_id = ? ORDER BY seq, sha256 LIMIT ? OFFSET ?`, captureID, limit, offset)
	if err != nil {
		return out, fmt.Errorf("query files of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			f    model.FileInfo
			tsNS int64
		)
		if err := rows.Scan(&f.Seq, &tsNS, &f.Source, &f.Filename, &f.ContentType, &f.Size, &f.SHA256, &f.Magic); err != nil {
			return out, fmt.Errorf("scan file of capture %d: %w", captureID, err)
		}
		if tsNS > 0 {
			f.Timestamp = model.NewNanoTime(time.Unix(0, tsNS).UTC())
		}
		out.Items = append(out.Items, f)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query files of capture %d: %w", captureID, err)
	}
	return out, nil
}

func (s *Store) fileReportMerged(ctx context.Context, captureID int64, dec *analysisResult, limit, offset int) (*model.FileReport, error) {
	out := &model.FileReport{Items: []model.FileInfo{}}
	rows, err := s.db.QueryContext(ctx, `SELECT seq, ts_ns, source, filename, content_type, size, sha256, magic
		FROM capture_files WHERE capture_id = ? ORDER BY seq, sha256`, captureID)
	if err != nil {
		return out, fmt.Errorf("query files of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	items := []model.FileInfo{}
	for rows.Next() {
		var (
			f    model.FileInfo
			tsNS int64
		)
		if err := rows.Scan(&f.Seq, &tsNS, &f.Source, &f.Filename, &f.ContentType, &f.Size, &f.SHA256, &f.Magic); err != nil {
			return out, fmt.Errorf("scan file of capture %d: %w", captureID, err)
		}
		if tsNS > 0 {
			f.Timestamp = model.NewNanoTime(time.Unix(0, tsNS).UTC())
		}
		items = append(items, f)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query files of capture %d: %w", captureID, err)
	}
	items = append(items, dec.files...)
	sort.SliceStable(items, func(i, j int) bool { return items[i].Seq < items[j].Seq })
	out.Total = int64(len(items))
	for _, f := range items {
		out.TotalBytes += f.Size
	}
	if limit <= 0 {
		return out, nil
	}
	start, end := paginate(len(items), limit, offset)
	out.Items = append(out.Items, items[start:end]...)
	return out, nil
}

// FileDownload returns the stored filename, content type and bytes of one extracted file.
func (s *Store) FileDownload(ctx context.Context, captureID int64, sha256 string) (*model.FileDownload, error) {
	if err := s.captureExists(ctx, captureID); err != nil {
		return nil, err
	}
	var f model.FileDownload
	digest := strings.ToLower(strings.TrimSpace(sha256))
	err := s.db.QueryRowContext(ctx, `SELECT filename, content_type, data FROM capture_files WHERE capture_id = ? AND sha256 = ?`,
		captureID, digest).Scan(&f.Filename, &f.ContentType, &f.Data)
	if err == sql.ErrNoRows {
		dec, derr := s.captureAnalysis(ctx, captureID)
		if derr != nil {
			return nil, derr
		}
		if data, ok := dec.fileData[digest]; ok {
			for _, item := range dec.files {
				if item.SHA256 == digest {
					return &model.FileDownload{Filename: item.Filename, ContentType: item.ContentType, Data: data}, nil
				}
			}
		}
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query file %q of capture %d: %w", sha256, captureID, err)
	}
	return &f, nil
}
