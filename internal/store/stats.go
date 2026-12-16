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
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

const ipPackets = `network IN ('IPv4', 'IPv6')`

var orderBy = map[model.SortBy]string{
	model.SortByPackets: "packets",
	model.SortByBytes:   "bytes",
}

// ProtocolStats returns the per-protocol counters stored on the capture row.
func (s *Store) ProtocolStats(ctx context.Context, captureID int64) ([]model.ProtocolStat, error) {
	var stats string
	err := s.db.QueryRowContext(ctx, `SELECT protocol_stats FROM captures WHERE id = ?`, captureID).Scan(&stats)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, fmt.Errorf("capture %d: %w", captureID, ErrNotFound)
	case err != nil:
		return nil, fmt.Errorf("query protocol stats of capture %d: %w", captureID, err)
	}
	out := []model.ProtocolStat{}
	if err := json.Unmarshal([]byte(stats), &out); err != nil {
		return nil, fmt.Errorf("decode protocol stats of capture %d: %w", captureID, err)
	}
	if out == nil {
		out = []model.ProtocolStat{}
	}
	return out, nil
}

// EndpointStats ranks IP addresses by traffic; tx is traffic sent by the address, rx is traffic sent to it.
func (s *Store) EndpointStats(ctx context.Context, captureID int64, by model.SortBy, limit int) (model.EndpointStats, error) {
	out := model.EndpointStats{Items: []model.EndpointStat{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT ip, packets, bytes, packets_tx, bytes_tx, packets_rx, bytes_rx, total FROM (
			SELECT ip,
				SUM(packets_tx) + SUM(packets_rx) AS packets,
				SUM(bytes_tx) + SUM(bytes_rx) AS bytes,
				SUM(packets_tx) AS packets_tx,
				SUM(bytes_tx) AS bytes_tx,
				SUM(packets_rx) AS packets_rx,
				SUM(bytes_rx) AS bytes_rx,
				COUNT(*) OVER () AS total
			FROM (
				SELECT src_ip AS ip, 1 AS packets_tx, wire_len AS bytes_tx, 0 AS packets_rx, 0 AS bytes_rx
					FROM packets WHERE capture_id = ? AND `+ipPackets+`
				UNION ALL
				SELECT dst_ip, 0, 0, 1, wire_len
					FROM packets WHERE capture_id = ? AND `+ipPackets+`
			) GROUP BY ip
		) ORDER BY `+orderBy[by.Effective()]+` DESC, ip LIMIT ?`, captureID, captureID, limit)
	if err != nil {
		return out, fmt.Errorf("query endpoints of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var e model.EndpointStat
		if err := rows.Scan(&e.IP, &e.Packets, &e.Bytes, &e.PacketsTx, &e.BytesTx, &e.PacketsRx, &e.BytesRx, &out.Total); err != nil {
			return out, fmt.Errorf("scan endpoint of capture %d: %w", captureID, err)
		}
		out.Items = append(out.Items, e)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query endpoints of capture %d: %w", captureID, err)
	}
	return out, nil
}

// ConversationStats ranks two-way conversations. A is the lexicographically smaller endpoint, written as "address:port".
func (s *Store) ConversationStats(ctx context.Context, captureID int64, by model.SortBy, limit int) ([]model.ConversationStat, error) {
	out := []model.ConversationStat{}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT a, b, transport, packets, bytes, packets_ab, bytes_ab, packets_ba, bytes_ba FROM (
			SELECT a, b, transport,
				SUM(packets_ab) + SUM(packets_ba) AS packets,
				SUM(bytes_ab) + SUM(bytes_ba) AS bytes,
				SUM(packets_ab) AS packets_ab,
				SUM(bytes_ab) AS bytes_ab,
				SUM(packets_ba) AS packets_ba,
				SUM(bytes_ba) AS bytes_ba
			FROM (
				SELECT
					CASE WHEN sa < sb THEN sa ELSE sb END AS a,
					CASE WHEN sa < sb THEN sb ELSE sa END AS b,
					transport,
					CASE WHEN sa < sb THEN 1 ELSE 0 END AS packets_ab,
					CASE WHEN sa < sb THEN wire_len ELSE 0 END AS bytes_ab,
					CASE WHEN sa < sb THEN 0 ELSE 1 END AS packets_ba,
					CASE WHEN sa < sb THEN 0 ELSE wire_len END AS bytes_ba
				FROM (
					SELECT src_ip || ':' || COALESCE(src_port, 0) AS sa, dst_ip || ':' || COALESCE(dst_port, 0) AS sb, transport, wire_len
					FROM packets WHERE capture_id = ? AND `+ipPackets+`
				)
			) GROUP BY a, b, transport
		) ORDER BY `+orderBy[by.Effective()]+` DESC, a, b LIMIT ?`, captureID, limit)
	if err != nil {
		return out, fmt.Errorf("query conversations of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var c model.ConversationStat
		if err := rows.Scan(&c.A, &c.B, &c.Transport, &c.Packets, &c.Bytes, &c.PacketsAB, &c.BytesAB, &c.PacketsBA, &c.BytesBA); err != nil {
			return out, fmt.Errorf("scan conversation of capture %d: %w", captureID, err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query conversations of capture %d: %w", captureID, err)
	}
	return out, nil
}

// Timeline buckets the capture's packets evenly from the first to the last timestamp. Empty buckets are included.
func (s *Store) Timeline(ctx context.Context, captureID int64, buckets int) (*model.Timeline, error) {
	out := &model.Timeline{Items: []model.TimelineBucket{}}
	range_, err := s.timeBuckets(ctx, captureID, buckets)
	if err != nil {
		return out, err
	}
	if range_.count == 0 {
		return out, nil
	}
	packets := make([]int64, range_.count)
	sizes := make([]int64, range_.count)

	rows, err := s.db.QueryContext(ctx, `SELECT (ts_ns - ?) / ?, COUNT(*), COALESCE(SUM(wire_len), 0)
		FROM packets WHERE capture_id = ? GROUP BY 1 ORDER BY 1`, range_.firstNS, range_.bucketNS, captureID)
	if err != nil {
		return out, fmt.Errorf("query timeline of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var index, n, size int64
		if err := rows.Scan(&index, &n, &size); err != nil {
			return out, fmt.Errorf("scan timeline of capture %d: %w", captureID, err)
		}
		if index >= 0 && index < int64(range_.count) {
			packets[index] = n
			sizes[index] = size
		}
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query timeline of capture %d: %w", captureID, err)
	}

	out.StartTS = model.NewNanoTime(time.Unix(0, range_.firstNS).UTC())
	out.BucketNS = range_.bucketNS
	for i := 0; i < range_.count; i++ {
		out.Items = append(out.Items, model.TimelineBucket{
			TS:      model.NewNanoTime(time.Unix(0, range_.firstNS+int64(i)*range_.bucketNS).UTC()),
			Packets: packets[i],
			Bytes:   sizes[i],
		})
	}
	return out, nil
}
