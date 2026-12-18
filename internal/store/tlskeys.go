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
	"sort"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

// ImportTLSKeys upserts keylog entries for a capture without removing keys imported earlier.
func (s *Store) ImportTLSKeys(ctx context.Context, captureID int64, keys []tlsdec.Key) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin import TLS keys of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return err
	}
	for _, key := range keys {
		if _, err := tx.ExecContext(ctx, `INSERT INTO capture_tls_keys (capture_id, label, client_random, secret, source)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(capture_id, label, client_random) DO UPDATE SET secret = excluded.secret, source = excluded.source`,
			captureID, key.Label, key.ClientRandom, key.Secret, key.Source); err != nil {
			return fmt.Errorf("store TLS key %s of capture %d: %w", key.Label, captureID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit import TLS keys of capture %d: %w", captureID, err)
	}
	return nil
}

// ClearTLSKeys removes every imported keylog entry of a capture.
func (s *Store) ClearTLSKeys(ctx context.Context, captureID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin clear TLS keys of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM capture_tls_keys WHERE capture_id = ?`, captureID); err != nil {
		return fmt.Errorf("clear TLS keys of capture %d: %w", captureID, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit clear TLS keys of capture %d: %w", captureID, err)
	}
	return nil
}

// TLSKeySummary counts stored keylog entries per label and lists their sources.
func (s *Store) TLSKeySummary(ctx context.Context, captureID int64) (model.TLSKeySummary, error) {
	out := model.TLSKeySummary{Labels: map[string]int{}, Sources: []string{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT label, source, COUNT(*)
		FROM capture_tls_keys WHERE capture_id = ? GROUP BY label, source ORDER BY label, source`, captureID)
	if err != nil {
		return out, fmt.Errorf("query TLS key summary of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	seenSources := map[string]bool{}
	for rows.Next() {
		var (
			label, source string
			count         int
		)
		if err := rows.Scan(&label, &source, &count); err != nil {
			return out, fmt.Errorf("scan TLS key summary of capture %d: %w", captureID, err)
		}
		out.Labels[label] += count
		out.Total += count
		if source != "" && !seenSources[source] {
			seenSources[source] = true
			out.Sources = append(out.Sources, source)
		}
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query TLS key summary of capture %d: %w", captureID, err)
	}
	sort.Strings(out.Sources)
	return out, nil
}

func (s *Store) tlsKeys(ctx context.Context, captureID int64) ([]tlsdec.Key, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT label, client_random, secret, source
		FROM capture_tls_keys WHERE capture_id = ? ORDER BY label, client_random`, captureID)
	if err != nil {
		return nil, fmt.Errorf("query TLS keys of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	keys := []tlsdec.Key{}
	for rows.Next() {
		var key tlsdec.Key
		if err := rows.Scan(&key.Label, &key.ClientRandom, &key.Secret, &key.Source); err != nil {
			return nil, fmt.Errorf("scan TLS key of capture %d: %w", captureID, err)
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query TLS keys of capture %d: %w", captureID, err)
	}
	return keys, nil
}

type tlsDecryptedSession struct {
	firstSeq int64
	session  model.TLSSessionDecrypt
}

func tlsStatusSummary(summary *model.TLSDecryptSummary, session model.TLSSessionDecrypt) {
	summary.Total++
	summary.PlaintextBytes += int64(session.ClientBytes + session.ServerBytes)
	if session.Protocol == "http/2" {
		summary.HTTP2++
	}
	switch session.Status {
	case tlsdec.StatusDecrypted:
		summary.Decrypted++
	case tlsdec.StatusNoKey:
		summary.NoKey++
	case tlsdec.StatusUnsupportedCipher:
		summary.Unsupported++
	case tlsdec.StatusDecryptFailed:
		summary.Failed++
	case tlsdec.StatusNoAppData:
		summary.NoAppData++
	case tlsdec.StatusIncomplete:
		summary.Incomplete++
	}
}

func tlsPortPtr(v uint16) *uint16 {
	return &v
}

// TLSDecryptReport reassembles TCP connections of a capture with stored raw frames and decrypts TLS 1.2/1.3 AES-GCM and ChaCha20-Poly1305 application data using imported keys.
func (s *Store) TLSDecryptReport(ctx context.Context, captureID int64, limit, offset int) (*model.TLSDecryptReport, error) {
	out := &model.TLSDecryptReport{Items: []model.TLSSessionDecrypt{}}
	capture, err := s.GetCapture(ctx, captureID)
	if err != nil {
		return out, err
	}
	keys, err := s.tlsKeys(ctx, captureID)
	if err != nil {
		return out, err
	}
	keyStore := tlsdec.NewKeyStore(keys)
	flows, err := s.collectTCPFlows(ctx, captureID, capture.LinkType)
	if err != nil {
		return out, err
	}
	var sessions []tlsDecryptedSession
	for _, f := range flows {
		if !tlsdec.LooksLikeTLS(f.streamAB) && !tlsdec.LooksLikeTLS(f.streamBA) {
			continue
		}
		clientStream, serverStream := f.streamAB, f.streamBA
		clientIP, clientPort := f.aIP, f.aPort
		serverIP, serverPort := f.bIP, f.bPort
		if tlsdec.HasClientHello(f.streamBA) && !tlsdec.HasClientHello(f.streamAB) {
			clientStream, serverStream = f.streamBA, f.streamAB
			clientIP, clientPort = f.bIP, f.bPort
			serverIP, serverPort = f.aIP, f.aPort
		}
		res := tlsdec.DecryptConnection(clientStream, serverStream, keyStore)
		session := model.TLSSessionDecrypt{
			ClientIP: clientIP, ClientPort: tlsPortPtr(clientPort), ServerIP: serverIP, ServerPort: tlsPortPtr(serverPort),
			SNI: res.SNI, ALPN: res.ALPN, Version: res.Version, Cipher: res.Cipher,
			Status: res.Status, Reason: res.Reason,
			AppRecords: res.AppRecords, DecryptedRecords: res.DecryptedRecords,
			ClientBytes: res.ClientAppBytes, ServerBytes: res.ServerAppBytes,
			ClientPreview: res.ClientPreview, ServerPreview: res.ServerPreview, Protocol: res.Protocol,
		}
		if res.Protocol == "" {
			session.Protocol = "unknown"
		}
		sessions = append(sessions, tlsDecryptedSession{firstSeq: f.firstSeq, session: session})
	}
	sort.Slice(sessions, func(i, j int) bool {
		if sessions[i].firstSeq != sessions[j].firstSeq {
			return sessions[i].firstSeq < sessions[j].firstSeq
		}
		si, sj := sessions[i].session, sessions[j].session
		if si.ClientIP != sj.ClientIP {
			return si.ClientIP < sj.ClientIP
		}
		if si.ClientPort != nil && sj.ClientPort != nil && *si.ClientPort != *sj.ClientPort {
			return *si.ClientPort < *sj.ClientPort
		}
		return si.ServerIP < sj.ServerIP
	})
	out.Total = int64(len(sessions))
	for _, item := range sessions {
		tlsStatusSummary(&out.Summary, item.session)
	}
	start, end := paginate(len(sessions), limit, offset)
	for _, item := range sessions[start:end] {
		out.Items = append(out.Items, item.session)
	}
	return out, nil
}
