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

package flow

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

const (
	MaxStreamBytes = 2 << 20

	StateSynSent     = "SYN_SENT"
	StateSynRecv     = "SYN_RECV"
	StateEstablished = "ESTABLISHED"
	StateClosing     = "CLOSING"
	StateClosed      = "CLOSED"
	StateReset       = "RESET"
	StateUnknown     = "UNKNOWN"
)

type PacketInfo struct {
	Seq          int64
	TSNs         int64
	SrcIP        string
	DstIP        string
	SrcPort      uint16
	DstPort      uint16
	Transport    string
	TCPFlags     uint16
	TCPAnomalies uint8
	PayloadLen   int
	WireLen      int64
	Service      string
}

func endpointKey(ip string, port uint16) string {
	return fmt.Sprintf("%s:%05d", ip, port)
}

// CanonicalEndpoints returns the two endpoints in canonical order so both directions share one flow key.
func CanonicalEndpoints(ip1 string, p1 uint16, ip2 string, p2 uint16) (aIP string, aPort uint16, bIP string, bPort uint16) {
	if endpointKey(ip1, p1) <= endpointKey(ip2, p2) {
		return ip1, p1, ip2, p2
	}
	return ip2, p2, ip1, p1
}

type flowKey struct {
	transport string
	aIP       string
	aPort     uint16
	bIP       string
	bPort     uint16
}

type flowAccum struct {
	flow       model.Flow
	firstTS    int64
	lastTS     int64
	synTS      int64
	synAckTS   int64
	syn        bool
	synAck     bool
	ackAfter   bool
	anyAckData bool
	finAB      bool
	finBA      bool
	rst        bool
	rtt        *float64
}

func roundSeconds(ns int64) float64 {
	return math.Round(float64(ns)/1e6) / 1000
}

func roundMilliseconds(ns int64) float64 {
	return math.Round(float64(ns)/1e3) / 1000
}

func (a *flowAccum) tcpState() string {
	switch {
	case a.rst:
		return StateReset
	case a.finAB && a.finBA:
		return StateClosed
	case a.finAB || a.finBA:
		return StateClosing
	case a.syn && !a.synAck:
		return StateSynSent
	case a.syn && a.synAck && !a.ackAfter:
		return StateSynRecv
	case (a.syn && a.synAck) || a.anyAckData:
		return StateEstablished
	default:
		return StateUnknown
	}
}

// BuildFlows aggregates packet metadata into TCP/UDP flows. Packets are processed in Seq order.
func BuildFlows(packets []PacketInfo) []model.Flow {
	ordered := append([]PacketInfo(nil), packets...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Seq < ordered[j].Seq })
	accs := map[flowKey]*flowAccum{}
	for _, pkt := range ordered {
		transport := strings.ToUpper(pkt.Transport)
		if transport != "TCP" && transport != "UDP" {
			continue
		}
		aIP, aPort, bIP, bPort := CanonicalEndpoints(pkt.SrcIP, pkt.SrcPort, pkt.DstIP, pkt.DstPort)
		key := flowKey{transport: transport, aIP: aIP, aPort: aPort, bIP: bIP, bPort: bPort}
		acc := accs[key]
		if acc == nil {
			acc = &flowAccum{flow: model.Flow{Transport: transport, AIP: aIP, APort: aPort, BIP: bIP, BPort: bPort}}
			accs[key] = acc
		}
		aToB := pkt.SrcIP == aIP && pkt.SrcPort == aPort && pkt.DstIP == bIP && pkt.DstPort == bPort
		acc.flow.Packets++
		acc.flow.Bytes += pkt.WireLen
		if aToB {
			acc.flow.PacketsAB++
			acc.flow.BytesAB += pkt.WireLen
		} else {
			acc.flow.PacketsBA++
			acc.flow.BytesBA += pkt.WireLen
		}
		if acc.flow.Service == "" && pkt.Service != "" {
			acc.flow.Service = pkt.Service
		}
		if pkt.TSNs > 0 {
			if acc.firstTS == 0 || pkt.TSNs < acc.firstTS {
				acc.firstTS = pkt.TSNs
			}
			if pkt.TSNs > acc.lastTS {
				acc.lastTS = pkt.TSNs
			}
		}
		if transport != "TCP" {
			continue
		}
		flags := pkt.TCPFlags
		if flags&model.TCPFlagRST != 0 {
			acc.rst = true
		}
		if flags&model.TCPFlagFIN != 0 {
			if aToB {
				acc.finAB = true
			} else {
				acc.finBA = true
			}
		}
		if flags&model.TCPFlagSYN != 0 {
			if flags&model.TCPFlagACK != 0 {
				acc.synAck = true
				if acc.synAckTS == 0 {
					acc.synAckTS = pkt.TSNs
				}
			} else {
				acc.syn = true
				if acc.synTS == 0 {
					acc.synTS = pkt.TSNs
				}
			}
		} else {
			if acc.synAck && flags&model.TCPFlagACK != 0 {
				acc.ackAfter = true
			}
			if flags&model.TCPFlagACK != 0 || pkt.PayloadLen > 0 {
				acc.anyAckData = true
			}
		}
		if pkt.TCPAnomalies&model.TCPAnomalyRetransmission != 0 {
			acc.flow.Retrans++
		}
		if pkt.TCPAnomalies&model.TCPAnomalyDupACK != 0 {
			acc.flow.DupAck++
		}
		if pkt.TCPAnomalies&model.TCPAnomalyZeroWindow != 0 {
			acc.flow.ZeroWindow++
		}
		if pkt.TCPAnomalies&model.TCPAnomalyGap != 0 {
			acc.flow.Gap++
		}
		if acc.syn && acc.synAck && acc.synTS > 0 && acc.synAckTS >= acc.synTS && acc.rtt == nil {
			rtt := roundMilliseconds(acc.synAckTS - acc.synTS)
			acc.rtt = &rtt
		}
	}
	keys := make([]flowKey, 0, len(accs))
	for key := range accs {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		ki, kj := keys[i], keys[j]
		if ki.transport != kj.transport {
			return ki.transport < kj.transport
		}
		if ki.aIP != kj.aIP {
			return ki.aIP < kj.aIP
		}
		if ki.aPort != kj.aPort {
			return ki.aPort < kj.aPort
		}
		if ki.bIP != kj.bIP {
			return ki.bIP < kj.bIP
		}
		return ki.bPort < kj.bPort
	})
	out := make([]model.Flow, 0, len(keys))
	for _, key := range keys {
		acc := accs[key]
		f := acc.flow
		if acc.firstTS > 0 {
			first := model.NewNanoTime(time.Unix(0, acc.firstTS).UTC())
			last := model.NewNanoTime(time.Unix(0, acc.lastTS).UTC())
			f.FirstTS, f.LastTS = &first, &last
			f.DurationS = roundSeconds(acc.lastTS - acc.firstTS)
		}
		if f.DurationS > 0 {
			f.RateBps = math.Round(float64(f.Bytes) * 8 / f.DurationS)
		}
		if f.Transport == "TCP" {
			f.State = acc.tcpState()
			f.RTTMS = acc.rtt
		}
		out = append(out, f)
	}
	return out
}

// FilterFlows keeps flows of one transport ("tcp"/"udp"); empty or "all" keeps every flow.
func FilterFlows(flows []model.Flow, transport string) []model.Flow {
	transport = strings.ToLower(strings.TrimSpace(transport))
	if transport == "" || transport == "all" {
		return append([]model.Flow(nil), flows...)
	}
	want := strings.ToUpper(transport)
	out := make([]model.Flow, 0, len(flows))
	for _, f := range flows {
		if f.Transport == want {
			out = append(out, f)
		}
	}
	return out
}

func flowIdentityLess(a, b model.Flow) bool {
	if a.Transport != b.Transport {
		return a.Transport < b.Transport
	}
	if a.AIP != b.AIP {
		return a.AIP < b.AIP
	}
	if a.APort != b.APort {
		return a.APort < b.APort
	}
	if a.BIP != b.BIP {
		return a.BIP < b.BIP
	}
	return a.BPort < b.BPort
}

func flowSortCompare(a, b model.Flow, key model.FlowSort) int {
	switch key {
	case model.FlowSortPackets:
		return cmpInt64(a.Packets, b.Packets)
	case model.FlowSortStart:
		return cmpInt64(flowStartNS(a), flowStartNS(b))
	case model.FlowSortDuration:
		return cmpFloat(a.DurationS, b.DurationS)
	case model.FlowSortRetrans:
		return cmpInt64(a.Retrans, b.Retrans)
	case model.FlowSortRTT:
		return cmpFloat(rttSortValue(a.RTTMS), rttSortValue(b.RTTMS))
	default:
		return cmpInt64(a.Bytes, b.Bytes)
	}
}

func cmpInt64(a, b int64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func cmpFloat(a, b float64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func flowStartNS(f model.Flow) int64 {
	if f.FirstTS == nil {
		return 0
	}
	return f.FirstTS.Time.UnixNano()
}

func rttSortValue(rtt *float64) float64 {
	if rtt == nil {
		return -1
	}
	return *rtt
}

// SortFlows orders flows by key; descending order reverses the primary key while identity tie-breaks stay ascending.
func SortFlows(flows []model.Flow, key model.FlowSort, desc bool) {
	key = key.Effective()
	sort.SliceStable(flows, func(i, j int) bool {
		cmp := flowSortCompare(flows[i], flows[j], key)
		if cmp != 0 {
			if desc {
				return cmp > 0
			}
			return cmp < 0
		}
		return flowIdentityLess(flows[i], flows[j])
	})
}

// SummarizeFlows computes counts and average RTT across the filtered flow set.
func SummarizeFlows(flows []model.Flow) model.FlowSummary {
	var summary model.FlowSummary
	var rttSum float64
	var rttCount int64
	for _, f := range flows {
		summary.Flows++
		switch f.Transport {
		case "TCP":
			summary.TCP++
			if f.State == StateEstablished {
				summary.Established++
			}
		case "UDP":
			summary.UDP++
		}
		summary.Retrans += f.Retrans
		if f.RTTMS != nil {
			rttSum += *f.RTTMS
			rttCount++
		}
	}
	if rttCount > 0 {
		summary.AvgRTTMS = math.Round(rttSum/float64(rttCount)*1000) / 1000
	}
	return summary
}
