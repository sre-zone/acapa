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
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestCanonicalEndpoints(t *testing.T) {
	aIP, aPort, bIP, bPort := CanonicalEndpoints("10.0.0.2", 80, "10.0.0.1", 40000)
	if aIP != "10.0.0.1" || aPort != 40000 || bIP != "10.0.0.2" || bPort != 80 {
		t.Errorf("canonical endpoints = %s:%d %s:%d", aIP, aPort, bIP, bPort)
	}
	aIP, aPort, bIP, bPort = CanonicalEndpoints("10.0.0.1", 40000, "10.0.0.2", 80)
	if aIP != "10.0.0.1" || aPort != 40000 || bIP != "10.0.0.2" || bPort != 80 {
		t.Errorf("canonical endpoints (already ordered) = %s:%d %s:%d", aIP, aPort, bIP, bPort)
	}
	aIP, aPort, bIP, bPort = CanonicalEndpoints("10.0.0.1", 10, "10.0.0.1", 9)
	if aIP != "10.0.0.1" || aPort != 9 || bIP != "10.0.0.1" || bPort != 10 {
		t.Errorf("zero-padded same-IP endpoints = %s:%d %s:%d", aIP, aPort, bIP, bPort)
	}
	aIP, aPort, bIP, bPort = CanonicalEndpoints("2001:db8::2", 53, "2001:db8::1", 5353)
	if aIP != "2001:db8::1" || aPort != 5353 || bIP != "2001:db8::2" || bPort != 53 {
		t.Errorf("IPv6 canonical endpoints = %s:%d %s:%d", aIP, aPort, bIP, bPort)
	}
}

func TestBuildFlowsTCP(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC).UnixNano()
	at := func(ms int64) int64 { return base + ms*int64(time.Millisecond) }
	const (
		clientIP, serverIP     = "10.0.0.1", "10.0.0.2"
		clientPort, serverPort = uint16(40000), uint16(80)
	)
	packets := []PacketInfo{
		{Seq: 1, TSNs: at(0), SrcIP: clientIP, DstIP: serverIP, SrcPort: clientPort, DstPort: serverPort, Transport: "TCP", TCPFlags: model.TCPFlagSYN, WireLen: 60, Service: "http"},
		{Seq: 2, TSNs: at(5), SrcIP: serverIP, DstIP: clientIP, SrcPort: serverPort, DstPort: clientPort, Transport: "TCP", TCPFlags: model.TCPFlagSYN | model.TCPFlagACK, WireLen: 60},
		{Seq: 3, TSNs: at(6), SrcIP: clientIP, DstIP: serverIP, SrcPort: clientPort, DstPort: serverPort, Transport: "TCP", TCPFlags: model.TCPFlagACK, WireLen: 54},
		{Seq: 4, TSNs: at(10), SrcIP: clientIP, DstIP: serverIP, SrcPort: clientPort, DstPort: serverPort, Transport: "TCP", TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, WireLen: 60, PayloadLen: 6},
		{Seq: 5, TSNs: at(11), SrcIP: serverIP, DstIP: clientIP, SrcPort: serverPort, DstPort: clientPort, Transport: "TCP", TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, WireLen: 60, PayloadLen: 5},
		{Seq: 6, TSNs: at(12), SrcIP: clientIP, DstIP: serverIP, SrcPort: clientPort, DstPort: serverPort, Transport: "TCP", TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, TCPAnomalies: model.TCPAnomalyRetransmission | model.TCPAnomalyDupACK | model.TCPAnomalyZeroWindow | model.TCPAnomalyGap, WireLen: 60, PayloadLen: 6},
	}
	fields := BuildFlows(packets)
	if len(fields) != 1 {
		t.Fatalf("BuildFlows = %+v, want 1 flow", fields)
	}
	f := fields[0]
	if f.Transport != "TCP" || f.AIP != clientIP || f.APort != clientPort || f.BIP != serverIP || f.BPort != serverPort ||
		f.Service != "http" || f.State != StateEstablished || f.Packets != 6 || f.Bytes != 354 ||
		f.PacketsAB != 4 || f.BytesAB != 234 || f.PacketsBA != 2 || f.BytesBA != 120 ||
		f.DurationS != 0.012 || f.RateBps != 236000 || f.RTTMS == nil || *f.RTTMS != 5 ||
		f.Retrans != 1 || f.DupAck != 1 || f.ZeroWindow != 1 || f.Gap != 1 {
		t.Errorf("TCP flow = %+v (rtt=%v)", f, f.RTTMS)
	}
	if f.FirstTS == nil || !f.FirstTS.Time.Equal(time.Unix(0, at(0)).UTC()) || f.LastTS == nil || !f.LastTS.Time.Equal(time.Unix(0, at(12)).UTC()) {
		t.Errorf("flow timestamps = %v .. %v", f.FirstTS, f.LastTS)
	}
}

func TestBuildFlowsTCPStates(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC).UnixNano()
	client := "10.0.0.1"
	mk := func(seq int64, srcIP string, srcPort, dstPort uint16, flags uint16, payload int) PacketInfo {
		dstIP := "10.0.0.2"
		if srcIP == "10.0.0.2" {
			dstIP = client
		}
		return PacketInfo{Seq: seq, TSNs: base + seq*1000, SrcIP: srcIP, DstIP: dstIP, SrcPort: srcPort, DstPort: dstPort, Transport: "TCP", TCPFlags: flags, PayloadLen: payload, WireLen: 60}
	}
	const cp, sp = uint16(40000), uint16(80)
	cases := []struct {
		name    string
		packets []PacketInfo
		state   string
		rttNil  bool
	}{
		{"syn sent", []PacketInfo{mk(1, client, cp, sp, model.TCPFlagSYN, 0)}, StateSynSent, true},
		{"syn recv", []PacketInfo{
			mk(1, client, cp, sp, model.TCPFlagSYN, 0),
			mk(2, "10.0.0.2", sp, cp, model.TCPFlagSYN|model.TCPFlagACK, 0),
		}, StateSynRecv, false},
		{"established", []PacketInfo{
			mk(1, client, cp, sp, model.TCPFlagSYN, 0),
			mk(2, "10.0.0.2", sp, cp, model.TCPFlagSYN|model.TCPFlagACK, 0),
			mk(3, client, cp, sp, model.TCPFlagACK, 0),
		}, StateEstablished, false},
		{"midstream", []PacketInfo{mk(1, client, cp, sp, model.TCPFlagACK, 4)}, StateEstablished, true},
		{"closing", []PacketInfo{
			mk(1, client, cp, sp, model.TCPFlagSYN, 0),
			mk(2, "10.0.0.2", sp, cp, model.TCPFlagSYN|model.TCPFlagACK, 0),
			mk(3, client, cp, sp, model.TCPFlagACK, 0),
			mk(4, client, cp, sp, model.TCPFlagFIN|model.TCPFlagACK, 0),
		}, StateClosing, false},
		{"closed", []PacketInfo{
			mk(1, client, cp, sp, model.TCPFlagSYN, 0),
			mk(2, "10.0.0.2", sp, cp, model.TCPFlagSYN|model.TCPFlagACK, 0),
			mk(3, client, cp, sp, model.TCPFlagACK, 0),
			mk(4, client, cp, sp, model.TCPFlagFIN|model.TCPFlagACK, 0),
			mk(5, "10.0.0.2", sp, cp, model.TCPFlagFIN|model.TCPFlagACK, 0),
		}, StateClosed, false},
		{"reset", []PacketInfo{
			mk(1, client, cp, sp, model.TCPFlagSYN, 0),
			mk(2, "10.0.0.2", sp, cp, model.TCPFlagRST|model.TCPFlagACK, 0),
		}, StateReset, true},
		{"unknown", []PacketInfo{mk(1, client, cp, sp, 0, 0)}, StateUnknown, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flows := BuildFlows(tc.packets)
			if len(flows) != 1 {
				t.Fatalf("flows = %+v, want 1", flows)
			}
			if flows[0].State != tc.state {
				t.Errorf("state = %q, want %q", flows[0].State, tc.state)
			}
			if (flows[0].RTTMS == nil) != tc.rttNil {
				t.Errorf("rtt = %v, want nil=%v", flows[0].RTTMS, tc.rttNil)
			}
		})
	}
	neg := []PacketInfo{
		{Seq: 1, TSNs: base + 5_000_000, SrcIP: client, DstIP: "10.0.0.2", SrcPort: cp, DstPort: sp, Transport: "TCP", TCPFlags: model.TCPFlagSYN, WireLen: 60},
		{Seq: 2, TSNs: base, SrcIP: "10.0.0.2", DstIP: client, SrcPort: sp, DstPort: cp, Transport: "TCP", TCPFlags: model.TCPFlagSYN | model.TCPFlagACK, WireLen: 60},
	}
	if flows := BuildFlows(neg); len(flows) != 1 || flows[0].RTTMS != nil {
		t.Errorf("negative RTT flows = %+v, want nil RTT", flows)
	}
}

func TestBuildFlowsUDPAndFilter(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC).UnixNano()
	packets := []PacketInfo{
		{Seq: 1, TSNs: base, SrcIP: "10.0.0.1", DstIP: "8.8.8.8", SrcPort: 53000, DstPort: 53, Transport: "udp", TCPAnomalies: 0xff, WireLen: 60, Service: "dns"},
		{Seq: 2, TSNs: base + 1_000_000, SrcIP: "8.8.8.8", DstIP: "10.0.0.1", SrcPort: 53, DstPort: 53000, Transport: "UDP", TCPAnomalies: 0xff, WireLen: 100},
		{Seq: 3, TSNs: base, SrcIP: "10.0.0.1", DstIP: "8.8.8.8", SrcPort: 1, DstPort: 2, Transport: "ICMP", WireLen: 40},
	}
	flows := BuildFlows(packets)
	if len(flows) != 1 {
		t.Fatalf("UDP flows = %+v, want 1", flows)
	}
	f := flows[0]
	if f.Transport != "UDP" || f.State != "" || f.RTTMS != nil || f.Retrans != 0 || f.DupAck != 0 || f.ZeroWindow != 0 || f.Gap != 0 {
		t.Errorf("UDP flow = %+v", f)
	}
	if f.AIP != "10.0.0.1" || f.APort != 53000 || f.BIP != "8.8.8.8" || f.BPort != 53 || f.Service != "dns" ||
		f.Packets != 2 || f.Bytes != 160 || f.PacketsAB != 1 || f.BytesAB != 60 || f.PacketsBA != 1 || f.BytesBA != 100 || f.DurationS != 0.001 {
		t.Errorf("UDP flow fields = %+v", f)
	}
	if got := FilterFlows(flows, ""); len(got) != 1 {
		t.Errorf("FilterFlows empty = %+v", got)
	}
	if got := FilterFlows(flows, "all"); len(got) != 1 {
		t.Errorf("FilterFlows all = %+v", got)
	}
	if got := FilterFlows(flows, "udp"); len(got) != 1 {
		t.Errorf("FilterFlows udp = %+v", got)
	}
	if got := FilterFlows(flows, "TCP"); len(got) != 0 || got == nil {
		t.Errorf("FilterFlows tcp = %#v, want non-nil empty", got)
	}
	if got := FilterFlows(nil, "all"); len(got) != 0 {
		t.Errorf("FilterFlows nil = %#v", got)
	}
}

func TestSortAndSummarizeFlows(t *testing.T) {
	ts := model.NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	ts1 := model.NewNanoTime(time.Date(2026, 7, 29, 11, 58, 43, 0, time.UTC))
	ts2 := model.NewNanoTime(time.Date(2026, 7, 29, 11, 58, 44, 0, time.UTC))
	rtt2, rtt5 := 2.5, 5.0
	flows := []model.Flow{
		{Transport: "UDP", AIP: "10.0.0.1", APort: 53, BIP: "8.8.8.8", BPort: 9999, Packets: 2, Bytes: 100, FirstTS: &ts2},
		{Transport: "TCP", AIP: "10.0.0.1", APort: 40000, BIP: "10.0.0.2", BPort: 80, State: StateEstablished, Packets: 6, Bytes: 600, Retrans: 2, RTTMS: &rtt5, FirstTS: &ts1},
		{Transport: "TCP", AIP: "10.0.0.1", APort: 40001, BIP: "10.0.0.2", BPort: 443, State: StateSynSent, Packets: 1, Bytes: 600, Retrans: 0, RTTMS: &rtt2, FirstTS: &ts},
	}
	SortFlows(flows, model.FlowSortBytes, true)
	if flows[0].APort != 40000 || flows[1].APort != 40001 || flows[2].APort != 53 {
		t.Errorf("bytes desc order = %d,%d,%d", flows[0].APort, flows[1].APort, flows[2].APort)
	}
	SortFlows(flows, model.FlowSortRTT, true)
	if flows[0].APort != 40000 || flows[1].APort != 40001 || flows[2].APort != 53 {
		t.Errorf("rtt desc order = %d,%d,%d", flows[0].APort, flows[1].APort, flows[2].APort)
	}
	SortFlows(flows, model.FlowSortRTT, false)
	if flows[0].APort != 53 || flows[1].APort != 40001 || flows[2].APort != 40000 {
		t.Errorf("rtt asc order = %d,%d,%d", flows[0].APort, flows[1].APort, flows[2].APort)
	}
	SortFlows(flows, model.FlowSortRetrans, true)
	if flows[0].APort != 40000 {
		t.Errorf("retrans desc order = %+v", flows)
	}
	SortFlows(flows, model.FlowSortStart, false)
	if flows[0].APort != 40001 || flows[1].APort != 40000 || flows[2].APort != 53 {
		t.Errorf("start asc order = %d,%d,%d", flows[0].APort, flows[1].APort, flows[2].APort)
	}
	summary := SummarizeFlows(flows)
	if summary.Flows != 3 || summary.TCP != 2 || summary.UDP != 1 || summary.Established != 1 || summary.Retrans != 2 || summary.AvgRTTMS != 3.75 {
		t.Errorf("summary = %+v", summary)
	}
	if zero := SummarizeFlows(nil); zero != (model.FlowSummary{}) {
		t.Errorf("empty summary = %+v", zero)
	}
	filtered := FilterFlows(flows, "tcp")
	summary = SummarizeFlows(filtered)
	if summary.Flows != 2 || summary.UDP != 0 || summary.TCP != 2 {
		t.Errorf("filtered summary = %+v", summary)
	}
}
