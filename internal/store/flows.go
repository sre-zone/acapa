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
	"fmt"
	"strings"

	"github.com/sre-zone/acapa/internal/flow"
	"github.com/sre-zone/acapa/internal/model"
)

// FlowReport aggregates TCP/UDP flows of a capture from stored packet metadata and returns a sorted page with summary.
func (s *Store) FlowReport(ctx context.Context, captureID int64, transport string, sortKey model.FlowSort, desc bool, limit, offset int) (*model.FlowReport, error) {
	out := &model.FlowReport{Items: []model.Flow{}}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, fmt.Errorf("begin read for flows of capture %d: %w", captureID, err)
	}
	defer tx.Rollback()
	if err := captureExistsTx(ctx, tx, captureID); err != nil {
		return out, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT seq, ts_ns, src_ip, dst_ip, src_port, dst_port, transport,
			tcp_flags, tcp_anomalies, payload_len, wire_len, service
		FROM packets WHERE capture_id = ? AND transport IN ('TCP', 'UDP') AND network IN ('IPv4', 'IPv6')
			AND src_ip <> '' AND dst_ip <> '' AND src_port IS NOT NULL AND dst_port IS NOT NULL
		ORDER BY seq`, captureID)
	if err != nil {
		return out, fmt.Errorf("query packets for flows of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	var packets []flow.PacketInfo
	for rows.Next() {
		var (
			pkt                         flow.PacketInfo
			srcPort, dstPort            int64
			flags, anomalies            int64
			payloadLen, wireLen         int64
			srcIP, dstIP, transportText string
			seq, ts                     int64
			service                     string
		)
		if err := rows.Scan(&seq, &ts, &srcIP, &dstIP, &srcPort, &dstPort, &transportText,
			&flags, &anomalies, &payloadLen, &wireLen, &service); err != nil {
			return out, fmt.Errorf("scan packet for flows of capture %d: %w", captureID, err)
		}
		if srcPort < 0 || srcPort > 65535 || dstPort < 0 || dstPort > 65535 {
			continue
		}
		pkt = flow.PacketInfo{
			Seq: seq, TSNs: ts, SrcIP: srcIP, DstIP: dstIP,
			SrcPort: uint16(srcPort), DstPort: uint16(dstPort), Transport: transportText,
			TCPFlags: uint16(flags), TCPAnomalies: uint8(anomalies),
			PayloadLen: int(payloadLen), WireLen: wireLen, Service: service,
		}
		packets = append(packets, pkt)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("query packets for flows of capture %d: %w", captureID, err)
	}
	flows := flow.FilterFlows(flow.BuildFlows(packets), transport)
	out.Total = int64(len(flows))
	out.Summary = flow.SummarizeFlows(flows)
	flow.SortFlows(flows, sortKey, desc)
	if limit <= 0 {
		return out, nil
	}
	if offset < 0 {
		offset = 0
	}
	start, end := paginate(len(flows), limit, offset)
	out.Items = append(out.Items, flows[start:end]...)
	return out, nil
}

// maxStreamInputBytes bounds the raw payload bytes decoded per direction before reassembly,
// leaving a little headroom over the output cap so truncation is reported consistently.
const maxStreamInputBytes = flow.MaxStreamBytes + 64*1024

// FlowStream reassembles the Follow Stream payloads of one TCP/UDP flow from stored raw frames.
func (s *Store) FlowStream(ctx context.Context, captureID int64, transport, ip1 string, port1 uint16, ip2 string, port2 uint16, direction string) (*model.FlowStream, error) {
	transport = strings.ToLower(strings.TrimSpace(transport))
	if transport != "tcp" && transport != "udp" {
		return nil, fmt.Errorf("unsupported flow transport %q", transport)
	}
	switch direction {
	case "", "both":
		direction = "both"
	case "a_to_b", "b_to_a":
	default:
		return nil, fmt.Errorf("invalid flow direction %q", direction)
	}
	capture, err := s.GetCapture(ctx, captureID)
	if err != nil {
		return nil, err
	}
	aIP, aPort, bIP, bPort := flow.CanonicalEndpoints(ip1, port1, ip2, port2)
	upperTransport := strings.ToUpper(transport)
	rows, err := s.db.QueryContext(ctx, `SELECT p.seq, p.src_ip, p.dst_ip, p.src_port, p.dst_port, p.tcp_flags, p.payload_len, d.raw
		FROM packets p JOIN packet_details d ON d.packet_id = p.id
		WHERE p.capture_id = ? AND p.transport = ? AND p.network IN ('IPv4', 'IPv6') AND p.malformed = 0
			AND ((p.src_ip = ? AND p.src_port = ? AND p.dst_ip = ? AND p.dst_port = ?)
				OR (p.src_ip = ? AND p.src_port = ? AND p.dst_ip = ? AND p.dst_port = ?))
		ORDER BY p.seq`, captureID, upperTransport,
		aIP, aPort, bIP, bPort, bIP, bPort, aIP, aPort)
	if err != nil {
		return nil, fmt.Errorf("query flow stream of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	var (
		tcpAB, tcpBA   []flow.TCPSegment
		udpAB, udpBA   [][]byte
		matchedPackets int
		inputBytes     [2]int64
		inputTruncated [2]bool
	)
	for rows.Next() {
		var (
			seq              int64
			srcIP, dstIP     string
			srcPort, dstPort sql.NullInt64
			flags            int64
			payloadLen       int64
			raw              []byte
		)
		if err := rows.Scan(&seq, &srcIP, &dstIP, &srcPort, &dstPort, &flags, &payloadLen, &raw); err != nil {
			return nil, fmt.Errorf("scan flow stream row of capture %d: %w", captureID, err)
		}
		matchedPackets++
		if !srcPort.Valid || !dstPort.Valid {
			continue
		}
		aToB := srcIP == aIP && uint16(srcPort.Int64) == aPort && dstIP == bIP && uint16(dstPort.Int64) == bPort
		if !aToB && !(srcIP == bIP && uint16(srcPort.Int64) == bPort && dstIP == aIP && uint16(dstPort.Int64) == aPort) {
			continue
		}
		if (direction == "a_to_b" && !aToB) || (direction == "b_to_a" && aToB) {
			continue
		}
		dir := 1
		if aToB {
			dir = 0
		}
		if inputBytes[dir] >= maxStreamInputBytes && payloadLen > 0 {
			inputTruncated[dir] = true
			continue
		}
		segment, ok := flow.SegmentOf(raw, capture.LinkType)
		if !ok || len(segment.Payload) == 0 {
			continue
		}
		if transport == "tcp" {
			if segment.Transport != "TCP" {
				continue
			}
		} else {
			if segment.Transport != "UDP" {
				continue
			}
		}
		if inputBytes[dir]+int64(len(segment.Payload)) > maxStreamInputBytes {
			inputTruncated[dir] = true
			continue
		}
		inputBytes[dir] += int64(len(segment.Payload))
		if transport == "tcp" {
			seqStart := segment.TCPSeq
			if segment.SYN {
				seqStart++
			}
			tcpSeg := flow.TCPSegment{Seq: seqStart, Payload: segment.Payload}
			if aToB {
				tcpAB = append(tcpAB, tcpSeg)
			} else {
				tcpBA = append(tcpBA, tcpSeg)
			}
		} else {
			if aToB {
				udpAB = append(udpAB, segment.Payload)
			} else {
				udpBA = append(udpBA, segment.Payload)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query flow stream of capture %d: %w", captureID, err)
	}
	if matchedPackets == 0 {
		return nil, fmt.Errorf("flow of capture %d: %w", captureID, ErrNotFound)
	}
	result := &model.FlowStream{
		Transport: upperTransport, AIP: aIP, APort: aPort, BIP: bIP, BPort: bPort, Direction: direction,
	}
	assemble := func(tcpSegs []flow.TCPSegment, datagrams [][]byte) (string, int64, bool) {
		var (
			data      []byte
			truncated bool
		)
		if transport == "tcp" {
			data, truncated = flow.ReassembleTCP(tcpSegs, flow.MaxStreamBytes)
		} else {
			data, truncated = flow.AssembleUDP(datagrams, flow.MaxStreamBytes)
		}
		return base64.StdEncoding.EncodeToString(data), int64(len(data)), truncated
	}
	if direction != "b_to_a" {
		encoded, size, truncated := assemble(tcpAB, udpAB)
		result.AToB, result.AToBBytes = encoded, size
		result.Truncated = result.Truncated || truncated || inputTruncated[0]
	}
	if direction != "a_to_b" {
		encoded, size, truncated := assemble(tcpBA, udpBA)
		result.BToA, result.BToABytes = encoded, size
		result.Truncated = result.Truncated || truncated || inputTruncated[1]
	}
	return result, nil
}
