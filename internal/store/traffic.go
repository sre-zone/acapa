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
	"math"
	"sort"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func roundMillis(ns int64) float64 {
	return math.Round(float64(ns)/1e6) / 1000
}

func portNull(v sql.NullInt64) *uint16 {
	if !v.Valid || v.Int64 < 0 || v.Int64 > 65535 {
		return nil
	}
	p := uint16(v.Int64)
	return &p
}

func trafficOrderColumn(sort model.TrafficSort) string {
	switch sort {
	case model.TrafficSortPackets:
		return "packets"
	case model.TrafficSortStart:
		return "first_ts_ns"
	case model.TrafficSortDuration:
		return "duration_ns"
	default:
		return "bytes"
	}
}

func (s *Store) TrafficConversations(ctx context.Context, captureID int64, kind model.ConversationKind, sort model.TrafficSort, desc bool, limit int) (model.TrafficConversations, error) {
	out := model.TrafficConversations{Items: []model.TrafficConversation{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	var inner string
	var args []any
	switch kind {
	case model.ConversationKindIPv4, model.ConversationKindIPv6:
		network := "IPv4"
		if kind == model.ConversationKindIPv6 {
			network = "IPv6"
		}
		inner = `SELECT CASE WHEN src_ip < dst_ip THEN src_ip ELSE dst_ip END AS a,
				CASE WHEN src_ip < dst_ip THEN dst_ip ELSE src_ip END AS b,
				NULL AS a_port, NULL AS b_port, '' AS transport,
				CASE WHEN src_ip < dst_ip THEN 1 ELSE 0 END AS packets_ab,
				CASE WHEN src_ip < dst_ip THEN wire_len ELSE 0 END AS bytes_ab,
				CASE WHEN src_ip < dst_ip THEN 0 ELSE 1 END AS packets_ba,
				CASE WHEN src_ip < dst_ip THEN 0 ELSE wire_len END AS bytes_ba,
				ts_ns
			FROM packets WHERE capture_id = ? AND network = ? AND src_ip <> '' AND dst_ip <> ''`
		args = []any{captureID, network}
	case model.ConversationKindTCP, model.ConversationKindUDP:
		transport := "TCP"
		if kind == model.ConversationKindUDP {
			transport = "UDP"
		}
		inner = `SELECT CASE WHEN sk < dk THEN sa ELSE da END AS a,
				CASE WHEN sk < dk THEN da ELSE sa END AS b,
				CASE WHEN sk < dk THEN sp ELSE dp END AS a_port,
				CASE WHEN sk < dk THEN dp ELSE sp END AS b_port,
				? AS transport,
				CASE WHEN sk < dk THEN 1 ELSE 0 END AS packets_ab,
				CASE WHEN sk < dk THEN wire_len ELSE 0 END AS bytes_ab,
				CASE WHEN sk < dk THEN 0 ELSE 1 END AS packets_ba,
				CASE WHEN sk < dk THEN 0 ELSE wire_len END AS bytes_ba,
				ts_ns
			FROM (
				SELECT src_ip AS sa, src_port AS sp, dst_ip AS da, dst_port AS dp,
					src_ip || ':' || printf('%05d', COALESCE(src_port, 0)) AS sk,
					dst_ip || ':' || printf('%05d', COALESCE(dst_port, 0)) AS dk,
					wire_len, ts_ns
				FROM packets WHERE capture_id = ? AND network IN ('IPv4', 'IPv6') AND transport = ?
					AND src_ip <> '' AND dst_ip <> ''
			)`
		args = []any{transport, captureID, transport}
	case model.ConversationKindEth:
		inner = `SELECT CASE WHEN src_mac < dst_mac THEN src_mac ELSE dst_mac END AS a,
				CASE WHEN src_mac < dst_mac THEN dst_mac ELSE src_mac END AS b,
				NULL AS a_port, NULL AS b_port, '' AS transport,
				CASE WHEN src_mac < dst_mac THEN 1 ELSE 0 END AS packets_ab,
				CASE WHEN src_mac < dst_mac THEN wire_len ELSE 0 END AS bytes_ab,
				CASE WHEN src_mac < dst_mac THEN 0 ELSE 1 END AS packets_ba,
				CASE WHEN src_mac < dst_mac THEN 0 ELSE wire_len END AS bytes_ba,
				ts_ns
			FROM packets WHERE capture_id = ? AND src_mac <> '' AND dst_mac <> ''`
		args = []any{captureID}
	default:
		return out, fmt.Errorf("unsupported conversation kind %q", kind)
	}
	direction := "DESC"
	if !desc {
		direction = "ASC"
	}
	query := `SELECT a, b, a_port, b_port, transport,
			SUM(packets_ab) + SUM(packets_ba) AS packets,
			SUM(bytes_ab) + SUM(bytes_ba) AS bytes,
			SUM(packets_ab) AS packets_ab, SUM(bytes_ab) AS bytes_ab,
			SUM(packets_ba) AS packets_ba, SUM(bytes_ba) AS bytes_ba,
			MIN(ts_ns) AS first_ts_ns, MAX(ts_ns) AS last_ts_ns,
			MAX(ts_ns) - MIN(ts_ns) AS duration_ns,
			COUNT(*) OVER () AS total
		FROM (` + inner + `)
		GROUP BY a, b, a_port, b_port, transport
		ORDER BY ` + trafficOrderColumn(sort) + ` ` + direction + `, a ASC, b ASC, COALESCE(a_port, 0) ASC, COALESCE(b_port, 0) ASC, transport ASC
		LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return out, fmt.Errorf("query %s conversations of capture %d: %w", kind, captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			item        model.TrafficConversation
			ap, bp      sql.NullInt64
			first, last sql.NullInt64
			duration    int64
		)
		if err := rows.Scan(&item.A, &item.B, &ap, &bp, &item.Transport,
			&item.Packets, &item.Bytes, &item.PacketsAB, &item.BytesAB, &item.PacketsBA, &item.BytesBA,
			&first, &last, &duration, &out.Total); err != nil {
			return out, fmt.Errorf("scan %s conversation of capture %d: %w", kind, captureID, err)
		}
		item.APort, item.BPort = portNull(ap), portNull(bp)
		if first.Valid && last.Valid {
			item.FirstTS, item.LastTS = nanoPtr(first.Int64), nanoPtr(last.Int64)
			item.DurationS = roundMillis(duration)
			if item.DurationS > 0 {
				item.RateBps = math.Round(float64(item.Bytes) * 8 / item.DurationS)
			}
		}
		out.Items = append(out.Items, item)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query %s conversations of capture %d: %w", kind, captureID, err)
	}
	return out, nil
}

func (s *Store) TrafficEndpoints(ctx context.Context, captureID int64, family model.EndpointFamily, sort model.TrafficSort, desc bool, limit int) (model.TrafficEndpoints, error) {
	out := model.TrafficEndpoints{Items: []model.TrafficEndpoint{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	networkCondition := "network IN ('IPv4', 'IPv6')"
	switch family {
	case model.EndpointFamilyIPv4:
		networkCondition = "network = 'IPv4'"
	case model.EndpointFamilyIPv6:
		networkCondition = "network = 'IPv6'"
	case model.EndpointFamilyAll, "":
	default:
		return out, fmt.Errorf("unsupported endpoint family %q", family)
	}
	column := "bytes"
	if sort == model.TrafficSortPackets {
		column = "packets"
	}
	direction := "DESC"
	if !desc {
		direction = "ASC"
	}
	query := `SELECT ip, packets, bytes, packets_tx, bytes_tx, packets_rx, bytes_rx, first_ts_ns, last_ts_ns, total FROM (
		SELECT ip,
			SUM(packets_tx) + SUM(packets_rx) AS packets,
			SUM(bytes_tx) + SUM(bytes_rx) AS bytes,
			SUM(packets_tx) AS packets_tx,
			SUM(bytes_tx) AS bytes_tx,
			SUM(packets_rx) AS packets_rx,
			SUM(bytes_rx) AS bytes_rx,
			MIN(ts_ns) AS first_ts_ns,
			MAX(ts_ns) AS last_ts_ns,
			COUNT(*) OVER () AS total
		FROM (
			SELECT src_ip AS ip, 1 AS packets_tx, wire_len AS bytes_tx, 0 AS packets_rx, 0 AS bytes_rx, ts_ns
				FROM packets WHERE capture_id = ? AND ` + networkCondition + ` AND src_ip <> ''
			UNION ALL
			SELECT dst_ip, 0, 0, 1, wire_len, ts_ns
				FROM packets WHERE capture_id = ? AND ` + networkCondition + ` AND dst_ip <> ''
		) GROUP BY ip
	) ORDER BY ` + column + ` ` + direction + `, ip ASC LIMIT ?`
	rows, err := s.db.QueryContext(ctx, query, captureID, captureID, limit)
	if err != nil {
		return out, fmt.Errorf("query endpoints of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			item        model.TrafficEndpoint
			first, last sql.NullInt64
		)
		if err := rows.Scan(&item.IP, &item.Packets, &item.Bytes, &item.PacketsTx, &item.BytesTx, &item.PacketsRx, &item.BytesRx, &first, &last, &out.Total); err != nil {
			return out, fmt.Errorf("scan endpoint of capture %d: %w", captureID, err)
		}
		if first.Valid && last.Valid {
			item.FirstTS, item.LastTS = nanoPtr(first.Int64), nanoPtr(last.Int64)
			item.DurationS = roundMillis(last.Int64 - first.Int64)
		}
		out.Items = append(out.Items, item)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query endpoints of capture %d: %w", captureID, err)
	}
	return out, nil
}

func (s *Store) ServiceStats(ctx context.Context, captureID int64, limit int) ([]model.ServiceStat, error) {
	out := []model.ServiceStat{}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT transport, port, COALESCE(MAX(NULLIF(service, '')), '') AS service, COUNT(*) AS packets, COALESCE(SUM(wire_len), 0) AS bytes
		FROM (
			SELECT transport,
				CASE WHEN src_port IS NULL THEN dst_port
					WHEN dst_port IS NULL THEN src_port
					WHEN src_port <= dst_port THEN src_port
					ELSE dst_port END AS port,
				service, wire_len
			FROM packets
			WHERE capture_id = ? AND transport IN ('TCP', 'UDP') AND (src_port IS NOT NULL OR dst_port IS NOT NULL)
		)
		WHERE port IS NOT NULL
		GROUP BY transport, port
		ORDER BY bytes DESC, packets DESC, transport ASC, port ASC
		LIMIT ?`, captureID, limit)
	if err != nil {
		return out, fmt.Errorf("query services of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var item model.ServiceStat
		var port int64
		if err := rows.Scan(&item.Transport, &port, &item.Service, &item.Packets, &item.Bytes); err != nil {
			return out, fmt.Errorf("scan service of capture %d: %w", captureID, err)
		}
		item.Port = int(port)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query services of capture %d: %w", captureID, err)
	}
	return out, nil
}

// serviceTimeBuckets computes the shared timeline buckets for travel statistics. A capture without packets yields count 0.
type serviceTimeBuckets struct {
	firstNS  int64
	bucketNS int64
	count    int
}

func (s *Store) timeBuckets(ctx context.Context, captureID int64, buckets int) (serviceTimeBuckets, error) {
	var firstNS, lastNS sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT first_ts_ns, last_ts_ns FROM captures WHERE id = ?`, captureID).Scan(&firstNS, &lastNS)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return serviceTimeBuckets{}, fmt.Errorf("capture %d: %w", captureID, ErrNotFound)
	case err != nil:
		return serviceTimeBuckets{}, fmt.Errorf("query time range of capture %d: %w", captureID, err)
	}
	if !firstNS.Valid || !lastNS.Valid {
		return serviceTimeBuckets{}, nil
	}
	if lastNS.Int64 < firstNS.Int64 {
		return serviceTimeBuckets{}, fmt.Errorf("capture %d: last timestamp %d precedes first %d", captureID, lastNS.Int64, firstNS.Int64)
	}
	span := lastNS.Int64 - firstNS.Int64
	bucketNS := int64(1)
	if span >= int64(buckets) {
		bucketNS = (span + int64(buckets) - 1) / int64(buckets)
	}
	count := int(span/bucketNS + 1)
	return serviceTimeBuckets{firstNS: firstNS.Int64, bucketNS: bucketNS, count: count}, nil
}

// ProtocolTimeline returns per-bucket packet and byte counts for the top protocols by total bytes; the remainder is grouped as "Other".
func (s *Store) ProtocolTimeline(ctx context.Context, captureID int64, buckets, top int) (*model.ProtocolTimeline, error) {
	out := &model.ProtocolTimeline{Series: []model.ProtocolSeries{}}
	b, err := s.timeBuckets(ctx, captureID, buckets)
	if err != nil {
		return out, err
	}
	if b.count == 0 {
		return out, nil
	}
	type acc struct {
		packets    []int64
		bytes      []int64
		totalBytes int64
	}
	accs := map[string]*acc{}
	rows, err := s.db.QueryContext(ctx, `SELECT (ts_ns - ?) / ?, protocol, COUNT(*), COALESCE(SUM(wire_len), 0)
		FROM packets WHERE capture_id = ? GROUP BY 1, 2`, b.firstNS, b.bucketNS, captureID)
	if err != nil {
		return out, fmt.Errorf("query protocol timeline of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var index, n, size int64
		var protocol string
		if err := rows.Scan(&index, &protocol, &n, &size); err != nil {
			return out, fmt.Errorf("scan protocol timeline of capture %d: %w", captureID, err)
		}
		if index < 0 || index >= int64(b.count) {
			continue
		}
		a := accs[protocol]
		if a == nil {
			a = &acc{packets: make([]int64, b.count), bytes: make([]int64, b.count)}
			accs[protocol] = a
		}
		a.packets[index] += n
		a.bytes[index] += size
		a.totalBytes += size
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query protocol timeline of capture %d: %w", captureID, err)
	}
	names := make([]string, 0, len(accs))
	for name := range accs {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if accs[names[i]].totalBytes != accs[names[j]].totalBytes {
			return accs[names[i]].totalBytes > accs[names[j]].totalBytes
		}
		return names[i] < names[j]
	})
	var other *acc
	if top > 0 && len(names) > top {
		other = &acc{packets: make([]int64, b.count), bytes: make([]int64, b.count)}
		for _, name := range names[top:] {
			a := accs[name]
			for i := 0; i < b.count; i++ {
				other.packets[i] += a.packets[i]
				other.bytes[i] += a.bytes[i]
			}
		}
		names = names[:top]
	}
	out.StartTS = model.NewNanoTime(time.Unix(0, b.firstNS).UTC())
	out.BucketNS = b.bucketNS
	out.BucketCount = int64(b.count)
	for _, name := range names {
		a := accs[name]
		out.Series = append(out.Series, model.ProtocolSeries{Protocol: name, Packets: a.packets, Bytes: a.bytes})
	}
	if other != nil {
		out.Series = append(out.Series, model.ProtocolSeries{Protocol: "Other", Packets: other.packets, Bytes: other.bytes})
	}
	return out, nil
}

var lengthRanges = []string{"0-63", "64-127", "128-255", "256-511", "512-1023", "1024-1513", "1514+"}

// LengthHistogram counts packets in fixed wire-length buckets.
func (s *Store) LengthHistogram(ctx context.Context, captureID int64) (*model.LengthHistogram, error) {
	out := &model.LengthHistogram{Items: make([]model.LengthBucket, len(lengthRanges))}
	for i, label := range lengthRanges {
		out.Items[i].Range = label
	}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT
			CASE WHEN wire_len < 64 THEN 0
				WHEN wire_len < 128 THEN 1
				WHEN wire_len < 256 THEN 2
				WHEN wire_len < 512 THEN 3
				WHEN wire_len < 1024 THEN 4
				WHEN wire_len < 1514 THEN 5
				ELSE 6 END AS bucket,
			COUNT(*), COALESCE(SUM(wire_len), 0)
		FROM packets WHERE capture_id = ? GROUP BY 1 ORDER BY 1`, captureID)
	if err != nil {
		return out, fmt.Errorf("query length histogram of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var index, packets, bytes int64
		if err := rows.Scan(&index, &packets, &bytes); err != nil {
			return out, fmt.Errorf("scan length histogram of capture %d: %w", captureID, err)
		}
		if index >= 0 && index < int64(len(out.Items)) {
			out.Items[index].Packets = packets
			out.Items[index].Bytes = bytes
		}
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query length histogram of capture %d: %w", captureID, err)
	}
	return out, nil
}

// TCPEvents returns per-bucket counts of TCP flags and analysis anomalies.
func (s *Store) TCPEvents(ctx context.Context, captureID int64, buckets int) (*model.TCPEvents, error) {
	out := &model.TCPEvents{Items: []model.TCPEventBucket{}}
	b, err := s.timeBuckets(ctx, captureID, buckets)
	if err != nil {
		return out, err
	}
	if b.count == 0 {
		return out, nil
	}
	items := make([]model.TCPEventBucket, b.count)
	for i := range items {
		items[i].TS = model.NewNanoTime(time.Unix(0, b.firstNS+int64(i)*b.bucketNS).UTC())
	}
	rows, err := s.db.QueryContext(ctx, `SELECT (ts_ns - ?) / ? AS idx,
			SUM(CASE WHEN (tcp_flags & 2) != 0 THEN 1 ELSE 0 END),
			SUM(CASE WHEN (tcp_flags & 1) != 0 THEN 1 ELSE 0 END),
			SUM(CASE WHEN (tcp_flags & 4) != 0 THEN 1 ELSE 0 END),
			SUM(CASE WHEN (tcp_anomalies & 1) != 0 THEN 1 ELSE 0 END),
			SUM(CASE WHEN (tcp_anomalies & 2) != 0 THEN 1 ELSE 0 END),
			SUM(CASE WHEN (tcp_anomalies & 4) != 0 THEN 1 ELSE 0 END),
			SUM(CASE WHEN (tcp_anomalies & 8) != 0 THEN 1 ELSE 0 END)
		FROM packets WHERE capture_id = ? AND transport = 'TCP' GROUP BY 1 ORDER BY 1`, b.firstNS, b.bucketNS, captureID)
	if err != nil {
		return out, fmt.Errorf("query tcp events of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			index int64
			item  model.TCPEventBucket
		)
		if err := rows.Scan(&index, &item.SYN, &item.FIN, &item.RST, &item.Retrans, &item.DupACK, &item.ZeroWindow, &item.Gap); err != nil {
			return out, fmt.Errorf("scan tcp events of capture %d: %w", captureID, err)
		}
		if index >= 0 && index < int64(b.count) {
			items[index].SYN = item.SYN
			items[index].FIN = item.FIN
			items[index].RST = item.RST
			items[index].Retrans = item.Retrans
			items[index].DupACK = item.DupACK
			items[index].ZeroWindow = item.ZeroWindow
			items[index].Gap = item.Gap
		}
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query tcp events of capture %d: %w", captureID, err)
	}
	out.StartTS = model.NewNanoTime(time.Unix(0, b.firstNS).UTC())
	out.BucketNS = b.bucketNS
	out.Items = items
	return out, nil
}

// TCPFlagStats counts TCP packets by flag mask, most frequent first.
func (s *Store) TCPFlagStats(ctx context.Context, captureID int64) ([]model.TCPFlagStat, error) {
	out := []model.TCPFlagStat{}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT tcp_flags, COUNT(*), COALESCE(SUM(wire_len), 0)
		FROM packets WHERE capture_id = ? AND transport = 'TCP' AND tcp_flags <> 0
		GROUP BY tcp_flags ORDER BY COUNT(*) DESC, tcp_flags ASC`, captureID)
	if err != nil {
		return out, fmt.Errorf("query tcp flags of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var flags int64
		var item model.TCPFlagStat
		if err := rows.Scan(&flags, &item.Packets, &item.Bytes); err != nil {
			return out, fmt.Errorf("scan tcp flags of capture %d: %w", captureID, err)
		}
		if flags < 0 || flags > 65535 {
			continue
		}
		item.Flags = uint16(flags)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query tcp flags of capture %d: %w", captureID, err)
	}
	return out, nil
}

// Topology builds a host graph: the busiest hosts as nodes and the largest IP-pair edges among them.
func (s *Store) Topology(ctx context.Context, captureID int64, nodesLimit, edgeLimit int) (*model.Topology, error) {
	out := &model.Topology{Nodes: []model.TopologyNode{}, Edges: []model.TopologyEdge{}}
	if err := s.captureExists(ctx, captureID); err != nil {
		return out, err
	}
	hosts, err := s.HostStats(ctx, captureID, nodesLimit)
	if err != nil {
		return out, err
	}
	out.TotalHosts = hosts.Total
	nodes := map[string]bool{}
	for _, h := range hosts.Items {
		out.Nodes = append(out.Nodes, model.TopologyNode{
			IP: h.IP, Packets: h.Packets, Bytes: h.Bytes, Kind: model.IPKind(h.IP),
			Hostname: h.Hostname, OSGuess: h.OSGuess, TTL: h.TTL,
		})
		nodes[h.IP] = true
	}
	if len(out.Nodes) == 0 || edgeLimit <= 0 {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT a, b, COUNT(*) AS packets, COALESCE(SUM(wire_len), 0) AS bytes FROM (
			SELECT CASE WHEN src_ip < dst_ip THEN src_ip ELSE dst_ip END AS a,
				CASE WHEN src_ip < dst_ip THEN dst_ip ELSE src_ip END AS b, wire_len
			FROM packets WHERE capture_id = ? AND network IN ('IPv4', 'IPv6') AND src_ip <> '' AND dst_ip <> ''
		) GROUP BY a, b ORDER BY bytes DESC, packets DESC, a ASC, b ASC`, captureID)
	if err != nil {
		return out, fmt.Errorf("query topology edges of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	for len(out.Edges) < edgeLimit && rows.Next() {
		var edge model.TopologyEdge
		if err := rows.Scan(&edge.A, &edge.B, &edge.Packets, &edge.Bytes); err != nil {
			return out, fmt.Errorf("scan topology edge of capture %d: %w", captureID, err)
		}
		if edge.A == edge.B || !nodes[edge.A] || !nodes[edge.B] {
			continue
		}
		out.Edges = append(out.Edges, edge)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query topology edges of capture %d: %w", captureID, err)
	}
	return out, nil
}
