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
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/app"
	"github.com/sre-zone/acapa/internal/model"
)

func isOldTLSVersion(version string) bool {
	switch version {
	case "SSL 3.0", "TLS 1.0", "TLS 1.1":
		return true
	default:
		return false
	}
}

// TLSReport pairs TLS ClientHello and ServerHello messages per TCP connection and summarizes the handshakes.
func (s *Store) TLSReport(ctx context.Context, captureID int64, limit, offset int) (*model.TLSReport, error) {
	out := &model.TLSReport{Items: []model.TLSSession{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, src_port, dst_port, is_client, sni, version,
			cipher_suites, selected_cipher, alpn, ja3, ja4, ja3s, supported_groups, signature_algorithms, key_exchange
		FROM capture_tls_messages WHERE capture_id = ? ORDER BY seq`, captureID)
	if err != nil {
		return out, fmt.Errorf("query TLS messages of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	pending := map[string][]model.TLSMessage{}
	var sessions []model.TLSSession
	uniqueSNI := map[string]struct{}{}
	for rows.Next() {
		var (
			msg                             model.TLSMessage
			srcPort, dstPort                sql.NullInt64
			isClient                        int
			cipherJSON, groupsJSON, sigJSON string
		)
		if err := rows.Scan(&msg.Seq, &msg.TSNs, &msg.SrcIP, &msg.DstIP, &srcPort, &dstPort, &isClient, &msg.SNI,
			&msg.Version, &cipherJSON, &msg.SelectedCipher, &msg.ALPN, &msg.JA3, &msg.JA4,
			&msg.JA3S, &groupsJSON, &sigJSON, &msg.KeyExchange); err != nil {
			return out, fmt.Errorf("scan TLS message of capture %d: %w", captureID, err)
		}
		msg.SrcPort, msg.DstPort = portNull(srcPort), portNull(dstPort)
		msg.IsClient = isClient != 0
		if err := json.Unmarshal([]byte(cipherJSON), &msg.CipherSuites); err != nil {
			return out, fmt.Errorf("decode cipher suites of packet %d in capture %d: %w", msg.Seq, captureID, err)
		}
		if msg.CipherSuites == nil {
			msg.CipherSuites = []uint16{}
		}
		if err := decodeTLSAlgorithmJSON(groupsJSON, &msg.SupportedGroups); err != nil {
			return out, fmt.Errorf("decode supported groups of packet %d in capture %d: %w", msg.Seq, captureID, err)
		}
		if err := decodeTLSAlgorithmJSON(sigJSON, &msg.SignatureAlgorithms); err != nil {
			return out, fmt.Errorf("decode signature algorithms of packet %d in capture %d: %w", msg.Seq, captureID, err)
		}
		key := httpConnectionKey(msg.SrcIP, msg.SrcPort, msg.DstIP, msg.DstPort)
		if msg.IsClient {
			out.Summary.ClientHellos++
			if msg.SNI != "" {
				uniqueSNI[msg.SNI] = struct{}{}
			}
			pending[key] = append(pending[key], msg)
			continue
		}
		out.Summary.ServerHellos++
		queue := pending[key]
		serverPQC, serverSM := app.TLSCryptoFlags(msg)
		if len(queue) == 0 {
			out.Summary.Orphans++
			sessions = append(sessions, model.TLSSession{
				ClientIP: msg.DstIP, ClientPort: msg.DstPort, ServerIP: msg.SrcIP, ServerPort: msg.SrcPort,
				Version: msg.Version, Cipher: msg.SelectedCipher, ALPN: msg.ALPN,
				JA3S: msg.JA3S, KeyExchange: msg.KeyExchange, PQCSupport: serverPQC, SMSupport: serverSM,
				ServerSeq: msg.Seq, ServerTS: nanoPtr(msg.TSNs),
			})
			continue
		}
		hello := queue[0]
		pending[key] = queue[1:]
		clientPQC, clientSM := app.TLSCryptoFlags(hello)
		version := msg.Version
		if version == "" {
			version = hello.Version
		}
		alpn := msg.ALPN
		if alpn == "" {
			alpn = hello.ALPN
		}
		sessions = append(sessions, model.TLSSession{
			ClientIP: hello.SrcIP, ClientPort: hello.SrcPort, ServerIP: hello.DstIP, ServerPort: hello.DstPort,
			SNI: hello.SNI, Version: version, Cipher: msg.SelectedCipher, ALPN: alpn,
			JA3: hello.JA3, JA4: hello.JA4, JA3S: msg.JA3S, KeyExchange: msg.KeyExchange,
			PQCSupport: clientPQC || serverPQC, SMSupport: clientSM || serverSM,
			ClientSeq: hello.Seq, ServerSeq: msg.Seq,
			ClientTS: nanoPtr(hello.TSNs), ServerTS: nanoPtr(msg.TSNs), Responded: true,
		})
		out.Summary.Matched++
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query TLS messages of capture %d: %w", captureID, err)
	}
	for _, queue := range pending {
		for _, hello := range queue {
			out.Summary.Incomplete++
			pqc, sm := app.TLSCryptoFlags(hello)
			sessions = append(sessions, model.TLSSession{
				ClientIP: hello.SrcIP, ClientPort: hello.SrcPort, ServerIP: hello.DstIP, ServerPort: hello.DstPort,
				SNI: hello.SNI, Version: hello.Version, ALPN: hello.ALPN, JA3: hello.JA3, JA4: hello.JA4,
				PQCSupport: pqc, SMSupport: sm,
				ClientSeq: hello.Seq, ClientTS: nanoPtr(hello.TSNs),
			})
		}
	}
	out.Summary.UniqueSNI = int64(len(uniqueSNI))
	for _, session := range sessions {
		if isOldTLSVersion(session.Version) {
			out.Summary.OldVersions++
		}
		if session.PQCSupport {
			out.Summary.PQCSessions++
		}
		if session.SMSupport {
			out.Summary.SMSessions++
		}
	}
	sort.Slice(sessions, func(i, j int) bool {
		si, sj := sessions[i].ClientSeq, sessions[j].ClientSeq
		if si == 0 {
			si = sessions[i].ServerSeq
		}
		if sj == 0 {
			sj = sessions[j].ServerSeq
		}
		if si != sj {
			return si < sj
		}
		ci, cj := sessions[i].ClientSeq, sessions[j].ClientSeq
		if ci != cj {
			return ci < cj
		}
		return sessions[i].ServerSeq < sessions[j].ServerSeq
	})
	out.Total = int64(len(sessions))
	start, end := paginate(len(sessions), limit, offset)
	out.Items = append(out.Items, sessions[start:end]...)
	return out, nil
}

// CertificateReport lists the X.509 certificates seen in a capture, ordered by first packet sequence.
func (s *Store) CertificateReport(ctx context.Context, captureID int64, limit, offset int) (*model.CertificateReport, error) {
	out := &model.CertificateReport{Items: []model.Certificate{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT sha256, seq, ts_ns, subject, subject_cn, issuer, issuer_cn, serial,
			not_before_ns, not_after_ns, signature_algorithm, public_key_algorithm, key_bits, self_signed, sans
		FROM capture_certs WHERE capture_id = ? ORDER BY seq, sha256`, captureID)
	if err != nil {
		return out, fmt.Errorf("query certificates of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	var certs []model.Certificate
	for rows.Next() {
		var (
			cert       model.Certificate
			tsNS       int64
			notBefore  int64
			notAfter   int64
			selfSigned int
			sansJSON   string
		)
		if err := rows.Scan(&cert.SHA256, &cert.Seq, &tsNS, &cert.Subject, &cert.SubjectCN, &cert.Issuer, &cert.IssuerCN,
			&cert.Serial, &notBefore, &notAfter, &cert.SignatureAlgorithm, &cert.PublicKeyAlgorithm, &cert.KeyBits,
			&selfSigned, &sansJSON); err != nil {
			return out, fmt.Errorf("scan certificate of capture %d: %w", captureID, err)
		}
		if tsNS > 0 {
			cert.Timestamp = model.NewNanoTime(time.Unix(0, tsNS).UTC())
		}
		if notBefore > 0 {
			cert.NotBefore = model.NewNanoTime(time.Unix(0, notBefore).UTC())
		}
		if notAfter > 0 {
			cert.NotAfter = model.NewNanoTime(time.Unix(0, notAfter).UTC())
		}
		cert.SelfSigned = selfSigned != 0
		if err := json.Unmarshal([]byte(sansJSON), &cert.SANs); err != nil {
			return out, fmt.Errorf("decode SANs of certificate %q in capture %d: %w", cert.SHA256, captureID, err)
		}
		if cert.SANs == nil {
			cert.SANs = []string{}
		}
		if cert.SelfSigned {
			out.SelfSigned++
		}
		certs = append(certs, cert)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query certificates of capture %d: %w", captureID, err)
	}
	out.Total = int64(len(certs))
	start, end := paginate(len(certs), limit, offset)
	out.Items = append(out.Items, certs[start:end]...)
	return out, nil
}

// CertificateDER returns the raw DER bytes of one certificate stored for a capture.
func (s *Store) CertificateDER(ctx context.Context, captureID int64, sha256 string) ([]byte, error) {
	if err := s.captureExists(ctx, captureID); err != nil {
		return nil, err
	}
	var der []byte
	err := s.db.QueryRowContext(ctx, `SELECT der FROM capture_certs WHERE capture_id = ? AND sha256 = ?`,
		captureID, strings.ToLower(strings.TrimSpace(sha256))).Scan(&der)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query certificate %q of capture %d: %w", sha256, captureID, err)
	}
	return der, nil
}

func decodeTLSAlgorithmJSON(raw string, dst *[]uint16) error {
	*dst = []uint16{}
	if raw == "" || raw == "null" {
		return nil
	}
	if err := json.Unmarshal([]byte(raw), dst); err != nil {
		return err
	}
	if *dst == nil {
		*dst = []uint16{}
	}
	return nil
}
