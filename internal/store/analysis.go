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
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/app"
	"github.com/sre-zone/acapa/internal/flow"
	"github.com/sre-zone/acapa/internal/http1"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/security"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

var (
	maxAnalysisCredentials  = 4096
	maxAnalysisFiles        = 256
	maxAnalysisFileBytes    = 8 << 20
	maxAnalysisUDPScanBytes = 16 << 20
)

const maxProtocolExtractedFileBytes = 1 << 20

type analysisResult struct {
	credentials []model.CredentialInfo
	files       []model.FileInfo
	fileData    map[string][]byte
	fileBytes   int
}

func newAnalysisResult() *analysisResult {
	return &analysisResult{fileData: map[string][]byte{}}
}

func nanoFromNS(tsNS int64) model.NanoTime {
	if tsNS <= 0 {
		return model.NanoTime{}
	}
	return model.NewNanoTime(time.Unix(0, tsNS).UTC())
}

func (out *analysisResult) addCredential(c model.Credential, seq, tsNS int64, srcIP, dstIP string, srcPort, dstPort uint16, encrypted bool) {
	if len(out.credentials) >= maxAnalysisCredentials {
		return
	}
	out.credentials = append(out.credentials, model.CredentialInfo{
		Seq: seq, Timestamp: nanoFromNS(tsNS), SrcIP: srcIP, DstIP: dstIP,
		SrcPort: tlsPortPtr(srcPort), DstPort: tlsPortPtr(dstPort),
		Source: c.Source, Username: c.Username, Password: c.Password, Token: c.Token, Detail: c.Detail,
		Encrypted: encrypted,
	})
}

func (out *analysisResult) addFile(file *model.ExtractedFile, seq, tsNS int64, encrypted bool, fallback string) {
	if file == nil || len(out.files) >= maxAnalysisFiles {
		return
	}
	if _, exists := out.fileData[file.SHA256]; exists {
		return
	}
	if out.fileBytes+len(file.Data) > maxAnalysisFileBytes {
		return
	}
	filename := file.Filename
	if filename == "" {
		filename = fallback
	}
	if filename == "" {
		filename = fmt.Sprintf("file-%d", seq)
	}
	out.files = append(out.files, model.FileInfo{
		Seq: seq, Timestamp: nanoFromNS(tsNS), Source: file.Source, Filename: filename,
		ContentType: file.ContentType, Size: int64(file.Size), SHA256: file.SHA256, Magic: file.Magic,
		Encrypted: encrypted,
	})
	out.fileData[file.SHA256] = append([]byte(nil), file.Data...)
	out.fileBytes += len(file.Data)
}

func addAnalysisMessage(out *analysisResult, msg http1.Message, isRequest bool, seq, tsNS int64, srcIP string, srcPort uint16, dstIP string, dstPort uint16) {
	creds, file := app.ExtractHTTPParts(msg.Headers, msg.Body, msg.URI, isRequest)
	if msg.Truncated {
		file = nil
	}
	for _, c := range creds {
		out.addCredential(c, seq, tsNS, srcIP, dstIP, srcPort, dstPort, true)
	}
	out.addFile(file, seq, tsNS, true, fmt.Sprintf("response-%d", seq))
}

var protocolServerPorts = map[uint16]string{
	23: "telnet", 25: "smtp", 587: "smtp", 110: "pop3", 143: "imap",
	194: "irc", 6667: "irc", 6379: "redis", 1883: "mqtt", 389: "ldap",
	139: "smb", 445: "smb",
}

func parseProtocolTCP(service string, client, server []byte) ([]model.Credential, []*model.ExtractedFile) {
	switch service {
	case "telnet":
		return app.ParseTelnet(client, server), nil
	case "smtp":
		return app.ParseSMTP(client, server), nil
	case "pop3":
		return app.ParsePOP3(client, server), nil
	case "imap":
		return app.ParseIMAP(client, server), nil
	case "irc":
		return app.ParseIRC(client, server), nil
	case "redis":
		return app.ParseRedis(client, server), nil
	case "mqtt":
		return app.ParseMQTT(client), nil
	case "ldap":
		return app.ParseLDAP(client), nil
	case "smb":
		return nil, app.ExtractSMB2Files(client, server)
	}
	return nil, nil
}

func extractProtocolFlows(out *analysisResult, flows []tcpFlow) {
	for _, f := range flows {
		if len(out.credentials) >= maxAnalysisCredentials && len(out.files) >= maxAnalysisFiles {
			break
		}
		svcA, okA := protocolServerPorts[f.aPort]
		svcB, okB := protocolServerPorts[f.bPort]
		var (
			service                    string
			clientStream, serverStream []byte
			clientIP, serverIP         string
			clientPort, serverPort     uint16
		)
		switch {
		case okA && !okB:
			service, clientStream, serverStream = svcA, f.streamBA, f.streamAB
			clientIP, clientPort, serverIP, serverPort = f.bIP, f.bPort, f.aIP, f.aPort
		case okB && !okA:
			service, clientStream, serverStream = svcB, f.streamAB, f.streamBA
			clientIP, clientPort, serverIP, serverPort = f.aIP, f.aPort, f.bIP, f.bPort
		case okA && okB:
			continue
		default:
			continue
		}
		creds, files := parseProtocolTCP(service, clientStream, serverStream)
		for i, c := range creds {
			out.addCredential(c, f.firstSeq+int64(i), f.firstTSNs, clientIP, serverIP, clientPort, serverPort, false)
		}
		for i, file := range files {
			out.addFile(file, f.firstSeq+int64(len(creds)+i), f.lastTSNs, false, "")
		}
	}
}

type udpPacket struct {
	seq     int64
	tsNS    int64
	srcIP   string
	dstIP   string
	srcPort uint16
	dstPort uint16
	payload []byte
}

const maxTFTPTransfers = 128

const udpPacketSelect = `SELECT p.seq, p.ts_ns, p.src_ip, p.dst_ip, p.src_port, p.dst_port, d.raw
	FROM packets p JOIN packet_details d ON d.packet_id = p.id
	WHERE p.capture_id = ? AND p.transport = 'UDP' AND p.network IN ('IPv4', 'IPv6')
		AND p.malformed = 0 AND p.payload_len > 0 AND p.src_port IS NOT NULL AND p.dst_port IS NOT NULL`

func (s *Store) scanUDPPackets(ctx context.Context, captureID int64, linkType uint32, query string, args []any, budget int) ([]udpPacket, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query UDP packets of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	var out []udpPacket
	retained := 0
	for rows.Next() {
		var (
			p       udpPacket
			srcPort sql.NullInt64
			dstPort sql.NullInt64
			raw     []byte
		)
		if err := rows.Scan(&p.seq, &p.tsNS, &p.srcIP, &p.dstIP, &srcPort, &dstPort, &raw); err != nil {
			return nil, fmt.Errorf("scan UDP packet of capture %d: %w", captureID, err)
		}
		if !srcPort.Valid || !dstPort.Valid {
			continue
		}
		seg, ok := flow.SegmentOf(raw, linkType)
		if !ok || seg.Transport != "UDP" || len(seg.Payload) == 0 {
			continue
		}
		if len(raw) > budget-retained {
			break
		}
		retained += len(raw)
		p.srcPort, p.dstPort = uint16(srcPort.Int64), uint16(dstPort.Int64)
		p.payload = seg.Payload
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query UDP packets of capture %d: %w", captureID, err)
	}
	return out, nil
}

func (s *Store) loadUDPPackets(ctx context.Context, captureID int64, linkType uint32, ports []uint16, budget int) ([]udpPacket, error) {
	query := udpPacketSelect
	args := []any{captureID}
	if len(ports) > 0 {
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ports)), ",")
		query += " AND (p.src_port IN (" + placeholders + ") OR p.dst_port IN (" + placeholders + "))"
		for _, port := range ports {
			args = append(args, port)
		}
		for _, port := range ports {
			args = append(args, port)
		}
	}
	query += " ORDER BY p.seq"
	return s.scanUDPPackets(ctx, captureID, linkType, query, args, budget)
}

func (s *Store) loadTFTPPackets(ctx context.Context, captureID int64, linkType uint32, transfers map[tftpKey]*tftpState, budget int) ([]udpPacket, error) {
	if len(transfers) == 0 {
		return nil, nil
	}
	conds := make([]string, 0, len(transfers))
	args := []any{captureID}
	for key := range transfers {
		conds = append(conds, "((p.src_ip = ? AND p.dst_ip = ? AND p.src_port = ?) OR (p.src_ip = ? AND p.dst_ip = ? AND p.dst_port = ?))")
		args = append(args, key.clientIP, key.serverIP, key.clientPort, key.serverIP, key.clientIP, key.clientPort)
	}
	query := udpPacketSelect + " AND (" + strings.Join(conds, " OR ") + ") ORDER BY p.seq"
	return s.scanUDPPackets(ctx, captureID, linkType, query, args, budget)
}

var radiusPorts = map[uint16]bool{1812: true, 1813: true, 1645: true, 1646: true}
var snmpPorts = map[uint16]bool{161: true, 162: true}

type tftpKey struct {
	clientIP   string
	clientPort uint16
	serverIP   string
}

type tftpState struct {
	filename  string
	blockSize int
	data      []byte
	nextBlock int
}

func tftpPacketKey(p udpPacket) (tftpKey, bool) {
	switch {
	case p.dstPort == 69 && p.srcPort != 69:
		return tftpKey{clientIP: p.srcIP, clientPort: p.srcPort, serverIP: p.dstIP}, true
	case p.srcPort == 69 && p.dstPort != 69:
		return tftpKey{clientIP: p.dstIP, clientPort: p.dstPort, serverIP: p.srcIP}, true
	}
	return tftpKey{}, false
}

func (s *Store) extractProtocolUDP(ctx context.Context, captureID int64, linkType uint32, out *analysisResult) error {
	initial, err := s.loadUDPPackets(ctx, captureID, linkType, []uint16{69, 161, 162, 1812, 1813, 1645, 1646}, maxAnalysisUDPScanBytes)
	if err != nil {
		return err
	}
	transfers := map[tftpKey]*tftpState{}
	for _, p := range initial {
		switch {
		case radiusPorts[p.srcPort] || radiusPorts[p.dstPort]:
			for _, c := range app.ParseRADIUS(p.payload) {
				out.addCredential(c, p.seq, p.tsNS, p.srcIP, p.dstIP, p.srcPort, p.dstPort, false)
			}
		case snmpPorts[p.srcPort] || snmpPorts[p.dstPort]:
			for _, c := range app.ParseSNMP(p.payload) {
				out.addCredential(c, p.seq, p.tsNS, p.srcIP, p.dstIP, p.srcPort, p.dstPort, false)
			}
		}
		if key, ok := tftpPacketKey(p); ok {
			if filename, blockSize, ok := app.ParseTFTPRequest(p.payload); ok {
				if _, exists := transfers[key]; !exists {
					if len(transfers) >= maxTFTPTransfers {
						continue
					}
					transfers[key] = &tftpState{filename: filename, blockSize: blockSize, nextBlock: 1}
				}
			}
		}
	}
	if len(transfers) == 0 {
		return nil
	}
	all, err := s.loadTFTPPackets(ctx, captureID, linkType, transfers, maxAnalysisUDPScanBytes)
	if err != nil {
		return err
	}
	for _, p := range all {
		block, payload, ok := app.ParseTFTPData(p.payload)
		if !ok {
			continue
		}
		matchedKey := tftpKey{clientIP: p.dstIP, clientPort: p.dstPort, serverIP: p.srcIP}
		state := transfers[matchedKey]
		if state == nil {
			matchedKey = tftpKey{clientIP: p.srcIP, clientPort: p.srcPort, serverIP: p.dstIP}
			state = transfers[matchedKey]
		}
		if state == nil || block != state.nextBlock {
			continue
		}
		if len(state.data)+len(payload) > maxProtocolExtractedFileBytes {
			delete(transfers, matchedKey)
			continue
		}
		state.data = append(state.data, payload...)
		state.nextBlock++
		if len(payload) < state.blockSize {
			sum := sha256.Sum256(state.data)
			file := &model.ExtractedFile{
				Source: "tftp", Filename: state.filename, ContentType: "application/octet-stream",
				Size: len(state.data), SHA256: hex.EncodeToString(sum[:]), Magic: http.DetectContentType(state.data),
				Data: append([]byte(nil), state.data...),
			}
			out.addFile(file, p.seq, p.tsNS, false, "")
			delete(transfers, matchedKey)
		}
	}
	return nil
}

func (s *Store) captureHasProtocolTCP(ctx context.Context, captureID int64) (bool, error) {
	ports := make([]uint16, 0, len(protocolServerPorts))
	for port := range protocolServerPorts {
		ports = append(ports, port)
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ports)), ",")
	query := `SELECT EXISTS(SELECT 1 FROM packets WHERE capture_id = ? AND transport = 'TCP'
		AND (src_port IN (` + placeholders + `) OR dst_port IN (` + placeholders + `)) LIMIT 1)`
	args := make([]any, 0, 1+len(ports)*2)
	args = append(args, captureID)
	for _, port := range ports {
		args = append(args, port)
	}
	for _, port := range ports {
		args = append(args, port)
	}
	var exists int
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&exists); err != nil {
		return false, fmt.Errorf("query protocol TCP packets of capture %d: %w", captureID, err)
	}
	return exists != 0, nil
}

func (s *Store) captureHasHTTP2Candidate(ctx context.Context, captureID int64) (bool, error) {
	var exists int
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM packets WHERE capture_id = ? AND transport = 'TCP'
		AND payload_len > 0 AND (service = 'http' OR src_port IN (80, 443, 8080, 8443) OR dst_port IN (80, 443, 8080, 8443)) LIMIT 1)`, captureID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("query HTTP/2 TCP candidates of capture %d: %w", captureID, err)
	}
	return exists != 0, nil
}

func extractHTTP2Analysis(out *analysisResult, items []http2Item) {
	for _, item := range items {
		if len(out.credentials) >= maxAnalysisCredentials && len(out.files) >= maxAnalysisFiles {
			break
		}
		tx := item.tx
		encrypted := tx.Encrypted
		clientPort, serverPort := uint16(0), uint16(0)
		if tx.ClientPort != nil {
			clientPort = *tx.ClientPort
		}
		if tx.ServerPort != nil {
			serverPort = *tx.ServerPort
		}
		seq := item.firstSeq + int64(item.flowIndex*2)
		requestSeen := item.h2.Method != "" || item.h2.Path != "" || item.h2.Authority != "" || len(item.h2.RequestHeaders) > 0 || item.h2.RequestBodyLen > 0
		if requestSeen {
			creds, _ := app.ExtractHTTPParts(item.h2.RequestHeaders, item.h2.RequestBody, item.h2.Path, true)
			for _, c := range creds {
				out.addCredential(c, seq, item.firstTSNs, tx.ClientIP, tx.ServerIP, clientPort, serverPort, encrypted)
			}
		}
		responseSeen := item.h2.StatusCode != 0 || len(item.h2.ResponseHeaders) > 0 || item.h2.ResponseBodyLen > 0
		if responseSeen {
			creds, file := app.ExtractHTTPParts(item.h2.ResponseHeaders, item.h2.ResponseBody, item.h2.Path, false)
			if item.h2.ResponseTruncated {
				file = nil
			}
			for _, c := range creds {
				out.addCredential(c, seq+1, item.lastTSNs, tx.ServerIP, tx.ClientIP, serverPort, clientPort, encrypted)
			}
			if file != nil {
				out.addFile(file, seq+1, item.lastTSNs, encrypted, fmt.Sprintf("response-%d", seq+1))
			}
		}
	}
}

// captureAnalysis decodes TLS HTTP/1.1 traffic and plaintext protocol streams of a capture into credential and file findings.
func (s *Store) captureAnalysis(ctx context.Context, captureID int64) (*analysisResult, error) {
	out := newAnalysisResult()
	capture, err := s.GetCapture(ctx, captureID)
	if err != nil {
		return out, err
	}
	keys, err := s.tlsKeys(ctx, captureID)
	if err != nil {
		return out, err
	}
	var flows []tcpFlow
	needFlows := len(keys) > 0
	if !needFlows {
		needFlows, err = s.captureHasProtocolTCP(ctx, captureID)
		if err != nil {
			return out, err
		}
	}
	if !needFlows {
		needFlows, err = s.captureHasHTTP2Candidate(ctx, captureID)
		if err != nil {
			return out, err
		}
	}
	if needFlows {
		flows, err = s.collectTCPFlows(ctx, captureID, capture.LinkType)
		if err != nil {
			return out, err
		}
	}
	if len(keys) > 0 {
		keyStore := tlsdec.NewKeyStore(keys)
		for _, f := range flows {
			if len(out.credentials) >= maxAnalysisCredentials && len(out.files) >= maxAnalysisFiles {
				break
			}
			client, server, clientIP, clientPort, serverIP, serverPort, encrypted, ok := http1Orient(f, keyStore)
			if !ok || !encrypted {
				continue
			}
			reqs := http1.ParseStreamWithOptions(client, true, http1.ParseOptions{KeepBody: true})
			methods := make([]string, len(reqs))
			for i := range reqs {
				methods[i] = reqs[i].Method
			}
			resps := http1.ParseStreamWithOptions(server, false, http1.ParseOptions{KeepBody: true, RequestMethods: methods})
			count := len(reqs)
			if len(resps) > count {
				count = len(resps)
			}
			for i := 0; i < count; i++ {
				baseSeq := f.firstSeq + int64(i*2)
				if i < len(reqs) {
					addAnalysisMessage(out, reqs[i], true, baseSeq, f.firstTSNs, clientIP, clientPort, serverIP, serverPort)
				}
				if i < len(resps) {
					addAnalysisMessage(out, resps[i], false, baseSeq+1, f.lastTSNs, serverIP, serverPort, clientIP, clientPort)
				}
			}
		}
	}
	if len(flows) > 0 {
		keyStore := tlsdec.NewKeyStore(keys)
		extractHTTP2Analysis(out, parseHTTP2Flows(flows, keyStore, maxHTTP2Transactions))
	}
	extractProtocolFlows(out, flows)
	if err := s.extractProtocolUDP(ctx, captureID, capture.LinkType, out); err != nil {
		return out, err
	}
	return out, nil
}

func mergeAnalysisSecurityFacts(facts *security.Facts, analysis *analysisResult) {
	if analysis == nil {
		return
	}
	for _, c := range analysis.credentials {
		ts := int64(0)
		if !c.Timestamp.IsZero() {
			ts = c.Timestamp.Time.UnixNano()
		}
		facts.Credentials = append(facts.Credentials, security.CredFact{
			Seq: c.Seq, TSNs: ts, SrcIP: c.SrcIP, DstIP: c.DstIP,
			Source: c.Source, Username: c.Username, Password: c.Password, Token: c.Token, Detail: c.Detail, Encrypted: c.Encrypted,
		})
	}
	for _, f := range analysis.files {
		ts := int64(0)
		if !f.Timestamp.IsZero() {
			ts = f.Timestamp.Time.UnixNano()
		}
		facts.Files = append(facts.Files, security.FileFact{
			Seq: f.Seq, TSNs: ts, Source: f.Source, Filename: f.Filename, ContentType: f.ContentType,
			Magic: f.Magic, SHA256: f.SHA256, Size: f.Size, Encrypted: f.Encrypted,
		})
	}
}
