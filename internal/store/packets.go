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
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

const packetColumns = `id, capture_id, seq, ts_ns, cap_len, wire_len, src, dst, src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port,
	network, transport, protocol, info, layers, tcp_flags, tcp_anomalies, payload_len, malformed, checksum_bad, service, app_flags,
	dns_qname, dns_qtype, http_method, http_host, http_uri, http_status, tls_sni, tls_version`

// PacketRow is one packet together with its detail columns, ready to be inserted.
type PacketRow struct {
	Packet model.Packet
	Tree   []byte
	Raw    []byte
}

// CaptureProgress holds the ingest counters written to the capture row after a batch.
type CaptureProgress struct {
	BytesRead   int64
	PacketCount int64
	TotalBytes  int64
	FirstTSNs   *int64
	LastTSNs    *int64
	Protocols   []model.ProtocolStat
}

// InsertPackets stores rows in one transaction. When progress is non-nil, the counters are written in the same transaction.
func (s *Store) InsertPackets(ctx context.Context, captureID int64, rows []PacketRow, progress *CaptureProgress) error {
	return s.InsertBatch(ctx, captureID, rows, progress, nil)
}

// InsertBatch stores rows, their fact deltas and, when non-nil, the progress counters in one transaction.
func (s *Store) InsertBatch(ctx context.Context, captureID int64, rows []PacketRow, progress *CaptureProgress, facts *model.BatchFacts) error {
	if len(rows) == 0 && progress == nil && facts == nil {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin insert packets for capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := s.insertPacketRows(ctx, tx, captureID, rows); err != nil {
		return err
	}
	if facts != nil {
		if err := insertFacts(ctx, tx, captureID, facts); err != nil {
			return err
		}
	}
	if progress != nil {
		if err := writeProgress(ctx, tx, captureID, *progress); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit packets for capture %d: %w", captureID, err)
	}
	return nil
}

func (s *Store) insertPacketRows(ctx context.Context, tx *sql.Tx, captureID int64, rows []PacketRow) error {
	if len(rows) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO packets (capture_id, seq, ts_ns, cap_len, wire_len, src, dst, src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port,
		network, transport, protocol, info, layers, tcp_flags, tcp_anomalies, payload_len, malformed, checksum_bad, service, app_flags,
		dns_qname, dns_qtype, http_method, http_host, http_uri, http_status, tls_sni, tls_version)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare packet insert: %w", err)
	}
	defer stmt.Close()
	details, err := tx.PrepareContext(ctx, `INSERT INTO packet_details (packet_id, tree, raw) VALUES (?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare packet_details insert: %w", err)
	}
	defer details.Close()
	for _, row := range rows {
		p := row.Packet
		layers := []byte("[]")
		if p.Layers != nil {
			if layers, err = json.Marshal(p.Layers); err != nil {
				return fmt.Errorf("encode layers of packet %d: %w", p.Seq, err)
			}
		}
		res, err := stmt.ExecContext(ctx, captureID, p.Seq, int64(p.TSNs), p.CapLen, p.WireLen, p.Src, p.Dst, p.SrcMAC, p.DstMAC,
			p.SrcIP, p.DstIP, p.SrcPort, p.DstPort, p.Network, p.Transport, p.Protocol, p.Info, string(layers),
			p.TCPFlags, p.TCPAnomalies, p.PayloadLen, boolInt(p.Malformed), boolInt(p.ChecksumBad), p.Service, p.AppFlags,
			p.DNSQName, p.DNSQType, p.HTTPMethod, p.HTTPHost, p.HTTPURI, p.HTTPStatus, p.TLSSNI, p.TLSVersion)
		if err != nil {
			return fmt.Errorf("insert packet %d of capture %d: %w", p.Seq, captureID, err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			return fmt.Errorf("insert packet %d of capture %d: %w", p.Seq, captureID, err)
		}
		if _, err := details.ExecContext(ctx, id, row.Tree, row.Raw); err != nil {
			return fmt.Errorf("insert detail of packet %d in capture %d: %w", p.Seq, captureID, err)
		}
	}
	return nil
}

func writeProgress(ctx context.Context, tx *sql.Tx, captureID int64, p CaptureProgress) error {
	protocols := p.Protocols
	if protocols == nil {
		protocols = []model.ProtocolStat{}
	}
	stats, err := json.Marshal(protocols)
	if err != nil {
		return fmt.Errorf("encode protocol stats of capture %d: %w", captureID, err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE captures SET bytes_read = ?, packet_count = ?, total_bytes = ?, first_ts_ns = ?, last_ts_ns = ?, protocol_stats = ?
		WHERE id = ?`, p.BytesRead, p.PacketCount, p.TotalBytes, p.FirstTSNs, p.LastTSNs, string(stats), captureID); err != nil {
		return fmt.Errorf("update progress of capture %d: %w", captureID, err)
	}
	return nil
}

// ListPackets returns one page of a capture's packets in seq order. The count and the page come from one read snapshot.
func (s *Store) ListPackets(ctx context.Context, captureID int64, f model.PacketFilter) (model.Page[model.Packet], error) {
	page := model.Page[model.Packet]{Page: f.Page, PageSize: f.PageSize, Items: make([]model.Packet, 0, f.PageSize)}
	if err := s.captureExists(ctx, captureID); err != nil {
		return page, err
	}
	where, args := packetWhere(f)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return page, fmt.Errorf("begin read for packets of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM packets WHERE capture_id = ?`+where, prepend(captureID, args)...).Scan(&page.Total); err != nil {
		return page, fmt.Errorf("count packets of capture %d: %w", captureID, err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+packetColumns+` FROM packets WHERE capture_id = ?`+where+` ORDER BY `+packetOrder(f)+` LIMIT ? OFFSET ?`,
		append(prepend(captureID, args), f.PageSize, (f.Page-1)*f.PageSize)...)
	if err != nil {
		return page, fmt.Errorf("query packets of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		d, err := scanPacket(rows, false)
		if err != nil {
			return page, err
		}
		page.Items = append(page.Items, d.Packet)
	}
	if err := rows.Err(); err != nil {
		return page, fmt.Errorf("query packets of capture %d: %w", captureID, err)
	}
	return page, nil
}

// StreamPackets calls fn for every packet matching f in seq order, in the same read snapshot, with its raw bytes.
func (s *Store) StreamPackets(ctx context.Context, captureID int64, f model.PacketFilter, fn func(model.Packet, []byte) error) error {
	if err := s.captureExists(ctx, captureID); err != nil {
		return err
	}
	where, args := packetWhere(f)
	rows, err := s.db.QueryContext(ctx, `SELECT `+packetColumns+`, packet_details.raw
		FROM packets JOIN packet_details ON packet_details.packet_id = packets.id
		WHERE packets.capture_id = ?`+where+` ORDER BY seq`, prepend(captureID, args)...)
	if err != nil {
		return fmt.Errorf("query packets of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		p, _, raw, err := scanPacketValues(rows, false, true)
		if err != nil {
			return err
		}
		if err := fn(p, raw); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("query packets of capture %d: %w", captureID, err)
	}
	return nil
}

// GetPacket returns a packet with its protocol tree and raw bytes.
func (s *Store) GetPacket(ctx context.Context, id int64) (*model.PacketWithDetail, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+packetColumns+`, packet_details.tree, packet_details.raw
		FROM packets JOIN packet_details ON packet_details.packet_id = packets.id WHERE packets.id = ?`, id)
	d, err := scanPacket(row, true)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("packet %d: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("query packet %d: %w", id, err)
	}
	return d, nil
}

func (s *Store) captureExists(ctx context.Context, id int64) error {
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM captures WHERE id = ?`, id).Scan(&one)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("capture %d: %w", id, ErrNotFound)
	case err != nil:
		return fmt.Errorf("query capture %d: %w", id, err)
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func prepend(v any, args []any) []any {
	return append([]any{v}, args...)
}

func packetWhere(f model.PacketFilter) (string, []any) {
	var conds []string
	var args []any
	if len(f.Protocols) > 0 {
		marks := strings.TrimSuffix(strings.Repeat("?, ", len(f.Protocols)), ", ")
		conds = append(conds, `protocol COLLATE NOCASE IN (`+marks+`)`)
		for _, p := range f.Protocols {
			args = append(args, p)
		}
	}
	if f.IP != "" {
		conds = append(conds, `(src_ip = ? OR dst_ip = ?)`)
		args = append(args, f.IP, f.IP)
	}
	if f.SrcIP != "" {
		conds = append(conds, `src_ip = ?`)
		args = append(args, f.SrcIP)
	}
	if f.DstIP != "" {
		conds = append(conds, `dst_ip = ?`)
		args = append(args, f.DstIP)
	}
	if f.Port != nil {
		conds = append(conds, `(src_port = ? OR dst_port = ?)`)
		args = append(args, *f.Port, *f.Port)
	}
	if f.SrcPort != nil {
		conds = append(conds, `src_port = ?`)
		args = append(args, *f.SrcPort)
	}
	if f.DstPort != nil {
		conds = append(conds, `dst_port = ?`)
		args = append(args, *f.DstPort)
	}
	if f.Q != "" {
		conds = append(conds, `(info LIKE ? ESCAPE '\' OR src LIKE ? ESCAPE '\' OR dst LIKE ? ESCAPE '\')`)
		pattern := "%" + escapeLike(f.Q) + "%"
		args = append(args, pattern, pattern, pattern)
	}
	if f.FromTSNs != nil {
		conds = append(conds, `ts_ns >= ?`)
		args = append(args, *f.FromTSNs)
	}
	if f.ToTSNs != nil {
		conds = append(conds, `ts_ns <= ?`)
		args = append(args, *f.ToTSNs)
	}
	if f.FilterWhere != "" {
		conds = append(conds, `(`+f.FilterWhere+`)`)
		args = append(args, f.FilterArgs...)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " AND " + strings.Join(conds, " AND "), args
}

func scanPacket(row rowScanner, withDetail bool) (*model.PacketWithDetail, error) {
	p, tree, raw, err := scanPacketValues(row, withDetail, withDetail)
	if err != nil {
		return nil, err
	}
	d := &model.PacketWithDetail{Packet: p}
	if withDetail {
		d.Tree = json.RawMessage(tree)
		d.RawHex = hex.EncodeToString(raw)
		d.RawBase64 = base64.StdEncoding.EncodeToString(raw)
	}
	return d, nil
}

func scanPacketValues(row rowScanner, withTree, withRaw bool) (model.Packet, []byte, []byte, error) {
	var (
		d            model.Packet
		ns           int64
		tcpFlags     uint16
		tcpAnomalies uint8
		payloadLen   int64
		malformed    int
		checksumBad  int
		appFlags     uint32
		httpStatus   int
		layers       string
		tree         []byte
		raw          []byte
	)
	dests := []any{&d.ID, &d.CaptureID, &d.Seq, &ns, &d.CapLen, &d.WireLen, &d.Src, &d.Dst, &d.SrcMAC, &d.DstMAC, &d.SrcIP, &d.DstIP,
		&d.SrcPort, &d.DstPort, &d.Network, &d.Transport, &d.Protocol, &d.Info, &layers,
		&tcpFlags, &tcpAnomalies, &payloadLen, &malformed, &checksumBad, &d.Service, &appFlags,
		&d.DNSQName, &d.DNSQType, &d.HTTPMethod, &d.HTTPHost, &d.HTTPURI, &httpStatus, &d.TLSSNI, &d.TLSVersion}
	if withTree {
		dests = append(dests, &tree)
	}
	if withRaw {
		dests = append(dests, &raw)
	}
	if err := row.Scan(dests...); err != nil {
		return model.Packet{}, nil, nil, fmt.Errorf("scan packet: %w", err)
	}
	d.TSNs = model.Int64(ns)
	d.Timestamp = model.NewNanoTime(time.Unix(0, ns).UTC())
	d.TCPFlags = tcpFlags
	d.TCPAnomalies = tcpAnomalies
	d.PayloadLen = payloadLen
	d.Malformed = malformed != 0
	d.ChecksumBad = checksumBad != 0
	d.AppFlags = appFlags
	d.HTTPStatus = httpStatus
	if err := json.Unmarshal([]byte(layers), &d.Layers); err != nil {
		return model.Packet{}, nil, nil, fmt.Errorf("decode layers of packet %d: %w", d.ID, err)
	}
	if d.Layers == nil {
		d.Layers = []string{}
	}
	return d, tree, raw, nil
}

func packetOrder(f model.PacketFilter) string {
	column := "seq"
	switch f.Sort {
	case model.PacketSortTime:
		column = "ts_ns"
	case model.PacketSortLength:
		column = "wire_len"
	case model.PacketSortProtocol:
		column = "protocol COLLATE NOCASE"
	case model.PacketSortSrc:
		column = "src"
	case model.PacketSortDst:
		column = "dst"
	case model.PacketSortSrcPort:
		column = "src_port"
	case model.PacketSortDstPort:
		column = "dst_port"
	}
	direction := "ASC"
	if f.Desc {
		direction = "DESC"
	}
	if column == "seq" {
		return "seq " + direction
	}
	return column + " " + direction + ", seq ASC"
}
