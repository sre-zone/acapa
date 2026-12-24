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
	"sort"
	"time"

	"github.com/sre-zone/acapa/internal/flow"
)

const maxTCPStreamInputBytes = flow.MaxStreamBytes + 64*1024

var maxReportRetainedBytes = 64 << 20

type tcpFlowKey struct {
	aIP   string
	aPort uint16
	bIP   string
	bPort uint16
}

type tcpFlowAccum struct {
	aIP        string
	aPort      uint16
	bIP        string
	bPort      uint16
	firstSeq   int64
	firstTSNs  int64
	lastTSNs   int64
	segsAB     []flow.TCPSegment
	segsBA     []flow.TCPSegment
	inputBytes [2]int
	hasHTTP    bool
	// cut says the bytes of a direction behind the ones kept were not read, the budget of the connection being spent.
	cut [2]bool
}

// tcpFlow is one reassembled bidirectional TCP connection with canonical endpoints.
type tcpFlow struct {
	aIP       string
	aPort     uint16
	bIP       string
	bPort     uint16
	firstSeq  int64
	firstTSNs int64
	lastTSNs  int64
	streamAB  []byte
	streamBA  []byte
	// The captured segments behind the streams, kept with the time and the packet number of each one.
	segsAB []flow.TCPSegment
	segsBA []flow.TCPSegment
	// hasHTTP says a packet of the connection was read as an HTTP request or response on its own.
	hasHTTP bool
	cutAB   bool
	cutBA   bool
}

// collectTCPFlows reassembles every TCP connection of a capture within per-direction and global input budgets.
func (s *Store) collectTCPFlows(ctx context.Context, captureID int64, linkType uint32) ([]tcpFlow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT p.seq, p.ts_ns, p.src_ip, p.dst_ip, p.src_port, p.dst_port, p.protocol, d.raw
		FROM packets p JOIN packet_details d ON d.packet_id = p.id
		WHERE p.capture_id = ? AND p.transport = 'TCP' AND p.network IN ('IPv4', 'IPv6')
			AND p.malformed = 0 AND p.payload_len > 0
		ORDER BY p.seq`, captureID)
	if err != nil {
		return nil, fmt.Errorf("query TCP flows of capture %d: %w", captureID, err)
	}
	defer rows.Close()
	accs := map[tcpFlowKey]*tcpFlowAccum{}
	totalRetained := 0
	for rows.Next() {
		var (
			seq              int64
			tsNS             int64
			srcIP, dstIP     string
			srcPort, dstPort sql.NullInt64
			protocol         string
			raw              []byte
		)
		if err := rows.Scan(&seq, &tsNS, &srcIP, &dstIP, &srcPort, &dstPort, &protocol, &raw); err != nil {
			return nil, fmt.Errorf("scan TCP flow packet of capture %d: %w", captureID, err)
		}
		if !srcPort.Valid || !dstPort.Valid {
			continue
		}
		sPort, dPort := uint16(srcPort.Int64), uint16(dstPort.Int64)
		aIP, aPort, bIP, bPort := flow.CanonicalEndpoints(srcIP, sPort, dstIP, dPort)
		key := tcpFlowKey{aIP: aIP, aPort: aPort, bIP: bIP, bPort: bPort}
		acc := accs[key]
		if acc == nil {
			acc = &tcpFlowAccum{aIP: aIP, aPort: aPort, bIP: bIP, bPort: bPort, firstSeq: seq}
			accs[key] = acc
		}
		if protocol == "HTTP" {
			acc.hasHTTP = true
		}
		aToB := srcIP == aIP && sPort == aPort && dstIP == bIP && dPort == bPort
		dir := 1
		if aToB {
			dir = 0
		}
		if acc.inputBytes[dir] >= maxTCPStreamInputBytes {
			acc.cut[dir] = true
			continue
		}
		segment, ok := flow.SegmentOf(raw, linkType)
		if !ok || segment.Transport != "TCP" || len(segment.Payload) == 0 {
			continue
		}
		if acc.inputBytes[dir]+len(segment.Payload) > maxTCPStreamInputBytes {
			acc.cut[dir] = true
			continue
		}
		if totalRetained+len(segment.Payload) > maxReportRetainedBytes {
			acc.cut[dir] = true
			continue
		}
		totalRetained += len(segment.Payload)
		acc.inputBytes[dir] += len(segment.Payload)
		if acc.firstTSNs == 0 || (tsNS > 0 && tsNS < acc.firstTSNs) {
			acc.firstTSNs = tsNS
		}
		if tsNS > acc.lastTSNs {
			acc.lastTSNs = tsNS
		}
		seqStart := segment.TCPSeq
		if segment.SYN {
			seqStart++
		}
		// A timestamp of zero is no timestamp, as for a packet written without one.
		var at time.Time
		if tsNS > 0 {
			at = time.Unix(0, tsNS).UTC()
		}
		seg := flow.TCPSegment{Seq: seqStart, Payload: segment.Payload, At: at, Num: seq}
		if aToB {
			acc.segsAB = append(acc.segsAB, seg)
		} else {
			acc.segsBA = append(acc.segsBA, seg)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query TCP flows of capture %d: %w", captureID, err)
	}
	flows := make([]tcpFlow, 0, len(accs))
	for _, acc := range accs {
		streamAB, _ := flow.ReassembleTCP(acc.segsAB, flow.MaxStreamBytes)
		streamBA, _ := flow.ReassembleTCP(acc.segsBA, flow.MaxStreamBytes)
		flows = append(flows, tcpFlow{
			aIP: acc.aIP, aPort: acc.aPort, bIP: acc.bIP, bPort: acc.bPort,
			firstSeq: acc.firstSeq, firstTSNs: acc.firstTSNs, lastTSNs: acc.lastTSNs,
			streamAB: streamAB, streamBA: streamBA, segsAB: acc.segsAB, segsBA: acc.segsBA, hasHTTP: acc.hasHTTP,
			cutAB: acc.cut[0], cutBA: acc.cut[1],
		})
	}
	sort.Slice(flows, func(i, j int) bool {
		a, b := flows[i], flows[j]
		if a.firstSeq != b.firstSeq {
			return a.firstSeq < b.firstSeq
		}
		if a.aIP != b.aIP {
			return a.aIP < b.aIP
		}
		if a.aPort != b.aPort {
			return a.aPort < b.aPort
		}
		if a.bIP != b.bIP {
			return a.bIP < b.bIP
		}
		return a.bPort < b.bPort
	})
	return flows, nil
}
