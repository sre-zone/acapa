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
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/security"
)

func TestBuildConnectionFacts(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p int) *int { return &p }
	packets := []security.PacketFact{
		{Seq: 1, TSNs: base.UnixNano(), SrcIP: "10.0.0.1", DstIP: "203.0.113.10", SrcPort: port(40000), DstPort: port(8443), Transport: "TCP", TCPFlags: model.TCPFlagSYN, WireLen: 60},
		{Seq: 2, TSNs: base.Add(time.Second).UnixNano(), SrcIP: "203.0.113.10", DstIP: "10.0.0.1", SrcPort: port(8443), DstPort: port(40000), Transport: "TCP", TCPFlags: model.TCPFlagSYN | model.TCPFlagACK, WireLen: 60},
		{Seq: 3, TSNs: base.Add(2 * time.Second).UnixNano(), SrcIP: "10.0.0.1", DstIP: "203.0.113.10", SrcPort: port(40001), DstPort: port(8443), Transport: "TCP", TCPFlags: model.TCPFlagSYN, WireLen: 60},
		{Seq: 4, TSNs: base.Add(3 * time.Second).UnixNano(), SrcIP: "10.0.0.2", DstIP: "8.8.8.8", SrcPort: port(53000), DstPort: port(53), Transport: "UDP", WireLen: 80},
		{Seq: 5, TSNs: base.Add(4 * time.Second).UnixNano(), SrcIP: "10.0.0.2", DstIP: "8.8.8.8", SrcPort: port(53000), DstPort: port(53), Transport: "UDP", WireLen: 70},
		{Seq: 6, TSNs: base.Add(5 * time.Second).UnixNano(), SrcIP: "10.0.0.3", DstIP: "10.0.0.4", SrcPort: nil, DstPort: port(80), Transport: "TCP", WireLen: 60},
	}
	conns := buildConnectionFacts(packets)
	if len(conns) != 3 {
		t.Fatalf("connections = %+v, want 3", conns)
	}
	if conns[0].SrcIP != "10.0.0.1" || conns[0].DstIP != "203.0.113.10" || conns[0].DstPort != 8443 ||
		conns[0].Bytes != 120 || conns[0].Packets != 2 || conns[0].EndNS != base.Add(time.Second).UnixNano() {
		t.Errorf("first TCP connection = %+v", conns[0])
	}
	if conns[1].SrcIP != "10.0.0.1" || conns[1].Bytes != 60 || conns[1].DstPort != 8443 || !conns[1].SynSeen {
		t.Errorf("second TCP connection = %+v", conns[1])
	}
	noSyn := buildConnectionFacts([]security.PacketFact{{Seq: 1, TSNs: base.UnixNano(), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(50000), DstPort: port(80), Transport: "TCP", TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, WireLen: 60}})
	if len(noSyn) != 1 || noSyn[0].SynSeen {
		t.Errorf("non-SYN TCP connection = %+v", noSyn)
	}
	if conns[2].Transport != "UDP" || conns[2].Bytes != 150 || conns[2].Packets != 2 || conns[2].DstPort != 53 {
		t.Errorf("UDP connection = %+v", conns[2])
	}
}

func TestSecurityReportBeaconAndLongConnection(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "behavior")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	row := func(seq int64, offset time.Duration, p model.Packet) PacketRow {
		p.Seq = seq
		at := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(at)
		p.TSNs = model.Int64(at.UnixNano())
		p.Layers = []string{"eth", "ipv4", "tcp"}
		p.Network, p.Transport, p.Protocol, p.Info = "IPv4", "TCP", "TCP", "SYN"
		p.CapLen, p.WireLen = 60, 60
		return PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: []byte{byte(seq)}}
	}
	var rows []PacketRow
	for i := 0; i < 8; i++ {
		rows = append(rows, row(int64(i+1), time.Duration(i)*60*time.Second, model.Packet{
			SrcIP: "10.0.0.1", DstIP: "203.0.113.10", SrcPort: port(uint16(40000 + i)), DstPort: port(8443),
			TCPFlags: model.TCPFlagSYN,
		}))
	}
	rows = append(rows,
		row(20, 10*time.Second, model.Packet{SrcIP: "10.0.0.2", DstIP: "198.51.100.20", SrcPort: port(40010), DstPort: port(443), TCPFlags: model.TCPFlagSYN}),
		row(21, 312*time.Second, model.Packet{SrcIP: "10.0.0.2", DstIP: "198.51.100.20", SrcPort: port(40010), DstPort: port(443), TCPFlags: model.TCPFlagACK}),
	)
	if err := s.InsertPackets(ctx, c.ID, rows, nil); err != nil {
		t.Fatal(err)
	}
	report, err := s.SecurityReport(ctx, c.ID, "", "", 200, 0)
	if err != nil {
		t.Fatal(err)
	}
	byRule := map[string]model.Alert{}
	for _, a := range report.Items {
		byRule[a.RuleID] = a
	}
	beacon, ok := byRule["beacon_regular"]
	if !ok {
		t.Fatalf("beacon_regular missing in %+v", report.Items)
	}
	if beacon.Count != 8 || beacon.EvidenceSeq != 1 || !strings.Contains(beacon.Filter, "port==8443") {
		t.Errorf("beacon alert = %+v", beacon)
	}
	if _, ok := byRule["beacon_jitter"]; ok {
		t.Errorf("regular beacon also emitted jitter: %+v", byRule["beacon_jitter"])
	}
	long, ok := byRule["long_connection"]
	if !ok {
		t.Fatalf("long_connection missing in %+v", report.Items)
	}
	if long.Count != 1 || long.EvidenceSeq != 20 || !strings.Contains(long.Filter, "port==443") {
		t.Errorf("long connection alert = %+v", long)
	}
}
