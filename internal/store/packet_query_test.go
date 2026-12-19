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
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/filter"
	"github.com/sre-zone/acapa/internal/model"
)

func seedQueryPackets(t *testing.T, s *Store) (*model.Capture, time.Time) {
	t.Helper()
	ctx := context.Background()
	c := createCapture(t, s, "query")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	makeRow := func(seq int64, offset time.Duration, p model.Packet, raw ...byte) PacketRow {
		p.Seq = seq
		at := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(at)
		p.TSNs = model.Int64(at.UnixNano())
		if p.Layers == nil {
			switch p.Protocol {
			case "HTTP":
				p.Layers = []string{"eth", "ipv4", "tcp", "http"}
			case "DNS":
				p.Layers = []string{"eth", "ipv4", "udp", "dns"}
			case "TLS":
				p.Layers = []string{"eth", "ipv4", "tcp", "tlsv1.3"}
			default:
				p.Layers = []string{"eth", "ipv4"}
			}
		}
		return PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: raw}
	}
	rows := []PacketRow{
		makeRow(1, 0, model.Packet{
			CapLen: 100, WireLen: 100, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			SrcPort: port(1234), DstPort: port(80), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			Info: "GET / HTTP/1.1", TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, PayloadLen: 42,
			Service: "http", AppFlags: model.AppFlagHTTPRequest,
		}, 1, 2, 3),
		makeRow(2, time.Second, model.Packet{
			CapLen: 60, WireLen: 60, Src: "10.0.0.2", Dst: "10.0.0.1", SrcIP: "10.0.0.2", DstIP: "10.0.0.1",
			SrcPort: port(80), DstPort: port(1234), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			Info: "HTTP/1.1 200 OK", TCPFlags: model.TCPFlagACK, PayloadLen: 15, Service: "http",
			AppFlags: model.AppFlagHTTPResponse, SrcMAC: "00:11:22:33:44:55", DstMAC: "aa:bb:cc:dd:ee:ff",
		}, 4),
		makeRow(3, 2*time.Second, model.Packet{
			CapLen: 80, WireLen: 80, Src: "10.1.0.5", Dst: "8.8.8.8", SrcIP: "10.1.0.5", DstIP: "8.8.8.8",
			SrcPort: port(53000), DstPort: port(53), Network: "IPv4", Transport: "UDP", Protocol: "DNS",
			Info: "Standard query A example.com", PayloadLen: 21, Service: "dns", TCPAnomalies: model.TCPAnomalyRetransmission,
		}, 5, 6),
		makeRow(4, 3*time.Second, model.Packet{
			CapLen: 200, WireLen: 200, Src: "10.0.0.1", Dst: "93.184.216.34", SrcIP: "10.0.0.1", DstIP: "93.184.216.34",
			SrcPort: port(443), DstPort: port(443), Network: "IPv4", Transport: "TCP", Protocol: "TLS",
			Info: "Client Hello", TCPFlags: model.TCPFlagSYN, Service: "tls", AppFlags: model.AppFlagTLSHandshake,
			Malformed: true, ChecksumBad: true,
		}, 7),
	}
	if err := s.InsertPackets(ctx, c.ID, rows, nil); err != nil {
		t.Fatal(err)
	}
	return c, ts
}

func queryPackets(t *testing.T, s *Store, c *model.Capture, expr string, f model.PacketFilter) []model.Packet {
	t.Helper()
	if expr != "" {
		where, args, err := filter.Compile(expr)
		if err != nil {
			t.Fatalf("Compile(%q): %v", expr, err)
		}
		f.FilterWhere, f.FilterArgs = where, args
	}
	if f.Page == 0 {
		f.Page, f.PageSize = 1, 100
	}
	page, err := s.ListPackets(context.Background(), c.ID, f)
	if err != nil {
		t.Fatalf("ListPackets(%q): %v", expr, err)
	}
	return page.Items
}

func packetSeqs(items []model.Packet) []int64 {
	out := make([]int64, len(items))
	for i, p := range items {
		out[i] = p.Seq
	}
	return out
}

func samePacketSeqs(got []model.Packet, want ...int64) bool {
	if len(got) != len(want) {
		return false
	}
	for i, p := range got {
		if p.Seq != want[i] {
			return false
		}
	}
	return true
}

func TestListPacketsFilterExpressions(t *testing.T) {
	s := newTestStore(t)
	c, _ := seedQueryPackets(t, s)
	cases := []struct {
		expr string
		want []int64
	}{
		{"", []int64{1, 2, 3, 4}},
		{"tcp", []int64{1, 2, 4}},
		{"udp", []int64{3}},
		{"http.request", []int64{1}},
		{"http.response", []int64{2}},
		{"tls.handshake", []int64{4}},
		{"dns", []int64{3}},
		{"tcp.port==80", []int64{1, 2}},
		{"tcp.srcport==80", []int64{2}},
		{"tcp.port!=80", []int64{3, 4}},
		{"ip.addr==10.0.0.0/24", []int64{1, 2, 4}},
		{"ip.addr!=10.0.0.0/24", []int64{3}},
		{"ip.src==10.1.0.0/16", []int64{3}},
		{"ip.dst==8.8.8.8", []int64{3}},
		{"tcp.flags.syn && !tcp.flags.ack", []int64{4}},
		{"tcp.analysis.retransmission", []int64{3}},
		{"malformed && checksum_bad", []int64{4}},
		{"payload_len > 0", []int64{1, 2, 3}},
		{"protocol == http", []int64{1, 2}},
		{"service == dns", []int64{3}},
		{"info contains \"GET\"", []int64{1}},
		{"info matches \"^get /\"", []int64{1}},
		{"info matches \"http/1\\.1 200\"", []int64{2}},
		{"dns.qry.name matches \"^example\\.com$\" || info matches \"client hello\"", []int64{4}},
		{"not (info matches \"^GET\")", []int64{2, 3, 4}},
		{"eth.addr == AA:BB:CC:DD:EE:FF", []int64{2}},
		{"layer == tcp", []int64{1, 2, 4}},
		{"layer == HTTP", []int64{1, 2}},
		{"layer == dns", []int64{3}},
		{"layer == tls", []int64{4}},
		{"layer == tlsv1.3", []int64{4}},
		{"layer == tlsv1.2", nil},
		{"layer != dns", []int64{1, 2, 4}},
		{"layer == eth", []int64{1, 2, 3, 4}},
		{"(tcp && tcp.port==80) || dns", []int64{1, 2, 3}},
		{"ip.addr==10.0.0.0/24 && !tcp.port==80", []int64{4}},
	}
	for _, tc := range cases {
		if got := queryPackets(t, s, c, tc.expr, model.PacketFilter{}); !samePacketSeqs(got, tc.want...) {
			t.Errorf("filter %q = %v, want %v", tc.expr, packetSeqs(got), tc.want)
		}
	}
	combined := queryPackets(t, s, c, "tcp", model.PacketFilter{Protocols: []string{"HTTP"}})
	if !samePacketSeqs(combined, 1, 2) {
		t.Errorf("structured protocol=HTTP AND filter tcp = %v, want [1 2]", packetSeqs(combined))
	}
}

func TestListPacketsSorting(t *testing.T) {
	s := newTestStore(t)
	c, _ := seedQueryPackets(t, s)
	cases := []struct {
		name string
		sort model.PacketSort
		desc bool
		want []int64
	}{
		{"default seq", "", false, []int64{1, 2, 3, 4}},
		{"seq desc", model.PacketSortSeq, true, []int64{4, 3, 2, 1}},
		{"time desc", model.PacketSortTime, true, []int64{4, 3, 2, 1}},
		{"length asc", model.PacketSortLength, false, []int64{2, 3, 1, 4}},
		{"length desc ties by seq", model.PacketSortLength, true, []int64{4, 1, 3, 2}},
		{"protocol asc", model.PacketSortProtocol, false, []int64{3, 1, 2, 4}},
		{"protocol desc", model.PacketSortProtocol, true, []int64{4, 1, 2, 3}},
		{"src asc", model.PacketSortSrc, false, []int64{1, 4, 2, 3}},
		{"dst desc", model.PacketSortDst, true, []int64{4, 3, 1, 2}},
		{"src_port asc", model.PacketSortSrcPort, false, []int64{2, 4, 1, 3}},
		{"dst_port desc", model.PacketSortDstPort, true, []int64{2, 4, 1, 3}},
	}
	for _, tc := range cases {
		got := queryPackets(t, s, c, "", model.PacketFilter{Sort: tc.sort, Desc: tc.desc})
		if !samePacketSeqs(got, tc.want...) {
			t.Errorf("%s: order = %v, want %v", tc.name, packetSeqs(got), tc.want)
		}
	}
}

func TestListPacketsNullPorts(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "null-ports")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	makeRow := func(seq int64, offset time.Duration, p model.Packet, raw ...byte) PacketRow {
		p.Seq = seq
		at := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(at)
		p.TSNs = model.Int64(at.UnixNano())
		return PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: raw}
	}
	rows := []PacketRow{
		makeRow(1, 0, model.Packet{
			CapLen: 42, WireLen: 42, Src: "00:11:22:33:44:55", Dst: "ff:ff:ff:ff:ff:ff",
			SrcMAC: "00:11:22:33:44:55", DstMAC: "ff:ff:ff:ff:ff:ff",
			Network: "ARP", Protocol: "ARP", Info: "Who has 10.0.0.1? Tell 10.0.0.2",
			Layers: []string{"eth", "arp"},
		}, 1),
		makeRow(2, time.Second, model.Packet{
			CapLen: 60, WireLen: 60, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			SrcPort: port(80), DstPort: port(1234), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			Info: "HTTP/1.1 200 OK", Layers: []string{"eth", "ipv4", "tcp"},
		}, 2),
	}
	if err := s.InsertPackets(ctx, c.ID, rows, nil); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		expr string
		want []int64
	}{
		{"tcp.port==80", []int64{2}},
		{"tcp.port!=80", []int64{1}},
		{"!(tcp.port==80)", []int64{1}},
		// Multi-column tcp.port range comparisons are rejected by the compiler; single-side range uses COALESCE.
		{"tcp.srcport < 100", []int64{2}},
	}
	for _, tc := range cases {
		if got := queryPackets(t, s, c, tc.expr, model.PacketFilter{}); !samePacketSeqs(got, tc.want...) {
			t.Errorf("filter %q = %v, want %v", tc.expr, packetSeqs(got), tc.want)
		}
	}

	sorted := queryPackets(t, s, c, "", model.PacketFilter{Sort: model.PacketSortSrcPort})
	if !samePacketSeqs(sorted, 1, 2) {
		t.Errorf("src_port asc = %v, want [1 2]", packetSeqs(sorted))
	}
	for _, p := range sorted {
		if p.Seq == 1 && (p.SrcPort != nil || p.DstPort != nil) {
			t.Errorf("no-port packet ports = %v/%v, want nil", p.SrcPort, p.DstPort)
		}
	}
	again := queryPackets(t, s, c, "", model.PacketFilter{Sort: model.PacketSortSrcPort})
	if !samePacketSeqs(again, 1, 2) {
		t.Errorf("repeated src_port asc = %v, want [1 2]", packetSeqs(again))
	}
}

func TestStreamPackets(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, _ := seedQueryPackets(t, s)
	where, args, err := filter.Compile("tcp && ip.addr==10.0.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	var gotSeqs []int64
	var gotRaw [][]byte
	err = s.StreamPackets(ctx, c.ID, model.PacketFilter{FilterWhere: where, FilterArgs: args}, func(p model.Packet, raw []byte) error {
		gotSeqs = append(gotSeqs, p.Seq)
		gotRaw = append(gotRaw, append([]byte(nil), raw...))
		return nil
	})
	if err != nil {
		t.Fatalf("StreamPackets: %v", err)
	}
	if len(gotSeqs) != 3 || gotSeqs[0] != 1 || gotSeqs[1] != 2 || gotSeqs[2] != 4 {
		t.Errorf("streamed seqs = %v, want [1 2 4]", gotSeqs)
	}
	if !bytes.Equal(gotRaw[0], []byte{1, 2, 3}) || !bytes.Equal(gotRaw[1], []byte{4}) || !bytes.Equal(gotRaw[2], []byte{7}) {
		t.Errorf("streamed raw = %v", gotRaw)
	}
	stop := errors.New("stop")
	calls := 0
	if err := s.StreamPackets(ctx, c.ID, model.PacketFilter{}, func(model.Packet, []byte) error {
		calls++
		return stop
	}); !errors.Is(err, stop) || calls != 1 {
		t.Errorf("stream with failing callback = %v after %d calls, want stop after 1", err, calls)
	}
	if err := s.StreamPackets(ctx, 999, model.PacketFilter{}, func(model.Packet, []byte) error { return nil }); !errors.Is(err, ErrNotFound) {
		t.Errorf("stream missing capture error = %v, want ErrNotFound", err)
	}
}

func TestLayerSQLFunction(t *testing.T) {
	s := newTestStore(t)
	var matched, mismatch, invalid, nullLayers, tlsAlias, tlsVersion, data int64
	err := s.db.QueryRow(`SELECT acapa_has_layer('["eth","ipv4","tcp"]', 'TCP'), acapa_has_layer('["eth"]', 'tcp'), acapa_has_layer('not-json', 'tcp'), acapa_has_layer(NULL, 'tcp'),
		acapa_has_layer('["eth","ipv4","tcp","tlsv1.3"]', 'tls'), acapa_has_layer('["eth","ipv4","tcp","tlsv1.2"]', 'TLSV1.2'), acapa_has_layer('["eth","ipv4","tcp","data"]', 'data')`).
		Scan(&matched, &mismatch, &invalid, &nullLayers, &tlsAlias, &tlsVersion, &data)
	if err != nil {
		t.Fatal(err)
	}
	if matched != 1 || mismatch != 0 || invalid != 0 || nullLayers != 0 || tlsAlias != 1 || tlsVersion != 1 || data != 1 {
		t.Errorf("acapa_has_layer results = matched %d mismatch %d invalid %d null %d tls alias %d tls version %d data %d; want 1 0 0 0 1 1 1",
			matched, mismatch, invalid, nullLayers, tlsAlias, tlsVersion, data)
	}
}

func TestRegexSQLFunction(t *testing.T) {
	s := newTestStore(t)
	var invalid, nullText, matched, missed int64
	err := s.db.QueryRow(`SELECT acapa_regexp('abc', '['), acapa_regexp(NULL, 'a'), acapa_regexp('ABC', '^abc$'), acapa_regexp('xyz', '^abc$')`).
		Scan(&invalid, &nullText, &matched, &missed)
	if err != nil {
		t.Fatal(err)
	}
	if invalid != 0 || nullText != 0 || matched != 1 || missed != 0 {
		t.Errorf("acapa_regexp results = invalid %d null %d matched %d missed %d; want 0 0 1 0", invalid, nullText, matched, missed)
	}
}
