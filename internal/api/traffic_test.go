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

package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

func seedTrafficAPICapture(t *testing.T, st *store.Store) (*model.Capture, time.Time) {
	t.Helper()
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "traffic.pcap", Filename: "traffic.pcap", Size: 1000, SHA256: "abc", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StartCapture(ctx, c.ID, "pcap", uint32(layers.LinkTypeEthernet), "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	row := func(seq int64, offset time.Duration, p model.Packet) store.PacketRow {
		p.Seq = seq
		at := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(at)
		p.TSNs = model.Int64(at.UnixNano())
		p.Layers = []string{"eth"}
		return store.PacketRow{Packet: p, Tree: []byte(`{"name":"frame","offset":0,"length":0}`), Raw: []byte{byte(seq)}}
	}
	rows := []store.PacketRow{
		row(1, 0, model.Packet{
			WireLen: 100, CapLen: 100, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			SrcPort: port(1234), DstPort: port(80), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			SrcMAC: "aa:aa:aa:aa:aa:aa", DstMAC: "bb:bb:bb:bb:bb:bb", TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, Service: "http",
		}),
		row(2, time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.0.2", Dst: "10.0.0.1", SrcIP: "10.0.0.2", DstIP: "10.0.0.1",
			SrcPort: port(80), DstPort: port(1234), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			SrcMAC: "bb:bb:bb:bb:bb:bb", DstMAC: "aa:aa:aa:aa:aa:aa", TCPFlags: model.TCPFlagACK,
			TCPAnomalies: model.TCPAnomalyRetransmission, Service: "http",
		}),
		row(3, 2*time.Second, model.Packet{
			WireLen: 80, CapLen: 80, Src: "10.0.0.1", Dst: "8.8.8.8", SrcIP: "10.0.0.1", DstIP: "8.8.8.8",
			SrcPort: port(53000), DstPort: port(53), Network: "IPv4", Transport: "UDP", Protocol: "DNS",
			SrcMAC: "aa:aa:aa:aa:aa:aa", DstMAC: "cc:cc:cc:cc:cc:cc", Service: "dns",
		}),
		row(4, 3*time.Second, model.Packet{
			WireLen: 120, CapLen: 120, Src: "8.8.8.8", Dst: "10.0.0.1", SrcIP: "8.8.8.8", DstIP: "10.0.0.1",
			SrcPort: port(53), DstPort: port(53000), Network: "IPv4", Transport: "UDP", Protocol: "DNS",
			SrcMAC: "cc:cc:cc:cc:cc:cc", DstMAC: "aa:aa:aa:aa:aa:aa", Service: "dns",
		}),
		row(5, 4*time.Second, model.Packet{
			WireLen: 200, CapLen: 200, Src: "2001:db8::1", Dst: "2001:db8::2", SrcIP: "2001:db8::1", DstIP: "2001:db8::2",
			SrcPort: port(443), DstPort: port(50000), Network: "IPv6", Transport: "TCP", Protocol: "TLS",
			SrcMAC: "dd:dd:dd:dd:dd:dd", DstMAC: "ee:ee:ee:ee:ee:ee", TCPFlags: model.TCPFlagSYN, Service: "tls",
		}),
	}
	first, last := ts.UnixNano(), ts.Add(4*time.Second).UnixNano()
	progress := store.CaptureProgress{
		BytesRead: 1000, PacketCount: 5, TotalBytes: 560, FirstTSNs: &first, LastTSNs: &last,
		Protocols: []model.ProtocolStat{{Name: "HTTP", Packets: 2, Bytes: 160}, {Name: "DNS", Packets: 2, Bytes: 200}, {Name: "TLS", Packets: 1, Bytes: 200}},
	}
	facts := model.BatchFacts{Hosts: []model.HostDelta{
		{IP: "10.0.0.1", Packets: 4, Bytes: 360, PacketsTx: 2, BytesTx: 180, PacketsRx: 2, BytesRx: 180, TTL: 64, FirstTSNs: ts.UnixNano(), LastTSNs: ts.Add(3 * time.Second).UnixNano()},
		{IP: "10.0.0.2", Packets: 2, Bytes: 160, PacketsTx: 1, BytesTx: 60, PacketsRx: 1, BytesRx: 100, TTL: 64, FirstTSNs: ts.UnixNano(), LastTSNs: ts.Add(time.Second).UnixNano()},
		{IP: "8.8.8.8", Packets: 2, Bytes: 200, PacketsTx: 1, BytesTx: 120, PacketsRx: 1, BytesRx: 80, TTL: 64, FirstTSNs: ts.Add(2 * time.Second).UnixNano(), LastTSNs: ts.Add(3 * time.Second).UnixNano()},
		{IP: "2001:db8::1", Packets: 1, Bytes: 200, PacketsTx: 1, BytesTx: 200, TTL: 64, FirstTSNs: ts.Add(4 * time.Second).UnixNano(), LastTSNs: ts.Add(4 * time.Second).UnixNano()},
		{IP: "2001:db8::2", Packets: 1, Bytes: 200, PacketsRx: 1, BytesRx: 200, FirstTSNs: ts.Add(4 * time.Second).UnixNano(), LastTSNs: ts.Add(4 * time.Second).UnixNano()},
	}}
	if err := st.InsertBatch(ctx, c.ID, rows, &progress, &facts); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	return c, ts
}

func TestTrafficConversationsAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c, ts := seedTrafficAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/traffic/conversations"
	get := func(query string, v any) response {
		t.Helper()
		res := call(t, h, http.MethodGet, base+query)
		if res.status != http.StatusOK {
			t.Fatalf("GET %s%s = %d %s", base, query, res.status, res.body)
		}
		decode(t, res, v)
		return res
	}

	var ipv4 model.TrafficConversations
	get("", &ipv4)
	if ipv4.Total != 2 || len(ipv4.Items) != 2 {
		t.Fatalf("default conversations = %+v", ipv4)
	}
	first := ipv4.Items[0]
	if first.A != "10.0.0.1" || first.B != "8.8.8.8" || first.APort != nil || first.BPort != nil || first.Transport != "" ||
		first.Packets != 2 || first.Bytes != 200 || first.BytesAB != 80 || first.BytesBA != 120 || first.DurationS != 1 || first.RateBps != 1600 ||
		first.FirstTS == nil || !first.FirstTS.Time.Equal(ts.Add(2*time.Second)) {
		t.Errorf("first conversation = %+v", first)
	}

	var tcp model.TrafficConversations
	get("?kind=tcp&sort=bytes&order=desc&limit=1", &tcp)
	if tcp.Total != 2 || len(tcp.Items) != 1 || tcp.Items[0].Transport != "TCP" || tcp.Items[0].APort == nil || *tcp.Items[0].APort != 443 {
		t.Errorf("tcp conversations = %+v", tcp)
	}
	for kind, wantTotal := range map[string]int64{"ipv4": 2, "ipv6": 1, "tcp": 2, "udp": 1, "eth": 3} {
		var got model.TrafficConversations
		get("?kind="+kind, &got)
		if got.Total != wantTotal {
			t.Errorf("kind=%s total = %d, want %d", kind, got.Total, wantTotal)
		}
	}
	var startAsc model.TrafficConversations
	get("?kind=ipv4&sort=start&order=asc", &startAsc)
	if len(startAsc.Items) != 2 || startAsc.Items[0].B != "10.0.0.2" {
		t.Errorf("start asc conversations = %+v", startAsc.Items)
	}
	for _, query := range []string{"?kind=bad", "?sort=bad", "?order=sideways", "?limit=0", "?limit=5001"} {
		wantError(t, call(t, h, http.MethodGet, base+query), http.StatusBadRequest, "bad_request")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/traffic/conversations"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodPost, base), http.StatusMethodNotAllowed, "method_not_allowed")
}

func TestTrafficEndpointsAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c, _ := seedTrafficAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/traffic/endpoints"
	var all model.TrafficEndpoints
	res := call(t, h, http.MethodGet, base)
	if res.status != http.StatusOK {
		t.Fatalf("endpoints = %d %s", res.status, res.body)
	}
	decode(t, res, &all)
	if all.Total != 5 || len(all.Items) != 5 || all.Items[0].IP != "10.0.0.1" || all.Items[0].Bytes != 360 || all.Items[0].PacketsTx != 2 || all.Items[0].DurationS != 3 {
		t.Errorf("endpoints = %+v", all)
	}
	var ipv6 model.TrafficEndpoints
	res = call(t, h, http.MethodGet, base+"?family=ipv6&sort=packets&order=asc")
	if res.status != http.StatusOK {
		t.Fatalf("ipv6 endpoints = %d %s", res.status, res.body)
	}
	decode(t, res, &ipv6)
	if ipv6.Total != 2 || len(ipv6.Items) != 2 {
		t.Errorf("ipv6 endpoints = %+v", ipv6)
	}
	for _, query := range []string{"?family=bad", "?sort=start", "?sort=duration", "?order=up", "?limit=0", "?limit=5001"} {
		wantError(t, call(t, h, http.MethodGet, base+query), http.StatusBadRequest, "bad_request")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/traffic/endpoints"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodPost, base), http.StatusMethodNotAllowed, "method_not_allowed")
}

func TestTrafficServicesAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c, _ := seedTrafficAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/traffic/services"
	var got struct {
		Items []model.ServiceStat `json:"items"`
	}
	res := call(t, h, http.MethodGet, base)
	if res.status != http.StatusOK {
		t.Fatalf("services = %d %s", res.status, res.body)
	}
	decode(t, res, &got)
	if len(got.Items) != 3 || got.Items[0].Transport != "UDP" || got.Items[0].Port != 53 || got.Items[0].Service != "dns" || got.Items[0].Bytes != 200 {
		t.Errorf("services = %+v", got.Items)
	}
	res = call(t, h, http.MethodGet, base+"?limit=2")
	decode(t, res, &got)
	if len(got.Items) != 2 {
		t.Errorf("limited services = %+v", got.Items)
	}
	for _, query := range []string{"?limit=0", "?limit=501"} {
		wantError(t, call(t, h, http.MethodGet, base+query), http.StatusBadRequest, "bad_request")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/traffic/services"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodPost, base), http.StatusMethodNotAllowed, "method_not_allowed")
}

func TestTrafficTopologyAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c, _ := seedTrafficAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/traffic/topology"
	var got model.Topology
	res := call(t, h, http.MethodGet, base)
	if res.status != http.StatusOK {
		t.Fatalf("topology = %d %s", res.status, res.body)
	}
	decode(t, res, &got)
	if got.TotalHosts != 5 || len(got.Nodes) != 5 || len(got.Edges) != 3 || got.Nodes[0].Kind != model.TopologyKindInternal {
		t.Errorf("topology = %+v", got)
	}
	res = call(t, h, http.MethodGet, base+"?nodes=3&edges=10")
	decode(t, res, &got)
	if got.TotalHosts != 5 || len(got.Nodes) != 3 || len(got.Edges) != 1 {
		t.Errorf("limited topology = %+v", got)
	}
	for _, query := range []string{"?nodes=0", "?nodes=201", "?edges=0", "?edges=501"} {
		wantError(t, call(t, h, http.MethodGet, base+query), http.StatusBadRequest, "bad_request")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/traffic/topology"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodPost, base), http.StatusMethodNotAllowed, "method_not_allowed")
}

func TestChartStatsAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c, ts := seedTrafficAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/stats/"

	var timeline model.ProtocolTimeline
	res := call(t, h, http.MethodGet, base+"protocol-timeline?buckets=8&top=2")
	if res.status != http.StatusOK {
		t.Fatalf("protocol timeline = %d %s", res.status, res.body)
	}
	decode(t, res, &timeline)
	if timeline.BucketCount != 9 || timeline.BucketNS != 500_000_000 || !timeline.StartTS.Time.Equal(ts) || len(timeline.Series) != 3 ||
		timeline.Series[0].Protocol != "DNS" || timeline.Series[2].Protocol != "Other" || len(timeline.Series[0].Bytes) != 9 {
		t.Errorf("protocol timeline = %+v", timeline)
	}
	for _, query := range []string{"?buckets=0", "?buckets=1001", "?top=0", "?top=17"} {
		wantError(t, call(t, h, http.MethodGet, base+"protocol-timeline"+query), http.StatusBadRequest, "bad_request")
	}

	var lengths model.LengthHistogram
	res = call(t, h, http.MethodGet, base+"lengths")
	if res.status != http.StatusOK {
		t.Fatalf("lengths = %d %s", res.status, res.body)
	}
	decode(t, res, &lengths)
	if len(lengths.Items) != 7 || lengths.Items[0].Packets != 1 || lengths.Items[1].Packets != 3 || lengths.Items[2].Packets != 1 {
		t.Errorf("lengths = %+v", lengths.Items)
	}

	var events model.TCPEvents
	res = call(t, h, http.MethodGet, base+"tcp-events?buckets=5")
	if res.status != http.StatusOK {
		t.Fatalf("tcp events = %d %s", res.status, res.body)
	}
	decode(t, res, &events)
	if events.BucketNS != 800_000_000 || len(events.Items) != 6 || events.Items[1].Retrans != 1 || events.Items[5].SYN != 1 {
		t.Errorf("tcp events = %+v", events)
	}
	for _, query := range []string{"?buckets=0", "?buckets=1001"} {
		wantError(t, call(t, h, http.MethodGet, base+"tcp-events"+query), http.StatusBadRequest, "bad_request")
	}

	var flags struct {
		Items []model.TCPFlagStat `json:"items"`
	}
	res = call(t, h, http.MethodGet, base+"tcp-flags")
	if res.status != http.StatusOK {
		t.Fatalf("tcp flags = %d %s", res.status, res.body)
	}
	decode(t, res, &flags)
	if len(flags.Items) != 3 || flags.Items[0].Flags != model.TCPFlagSYN || flags.Items[1].Flags != model.TCPFlagACK || flags.Items[2].Flags != model.TCPFlagPSH|model.TCPFlagACK {
		t.Errorf("tcp flags = %+v", flags.Items)
	}

	for _, path := range []string{"protocol-timeline", "lengths", "tcp-events", "tcp-flags"} {
		wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/stats/"+path), http.StatusNotFound, "not_found")
		wantError(t, call(t, h, http.MethodPost, base+path), http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func TestTrafficAPIMethodNotAllowedAllowHeader(t *testing.T) {
	api, st := newTestAPI(t)
	c, _ := seedTrafficAPICapture(t, st)
	h := api.Routes()
	cid := id(c.ID)
	for _, path := range []string{
		"/api/v1/captures/" + cid + "/traffic/conversations",
		"/api/v1/captures/" + cid + "/traffic/endpoints",
		"/api/v1/captures/" + cid + "/traffic/services",
		"/api/v1/captures/" + cid + "/traffic/topology",
		"/api/v1/captures/" + cid + "/stats/protocol-timeline",
		"/api/v1/captures/" + cid + "/stats/lengths",
		"/api/v1/captures/" + cid + "/stats/tcp-events",
		"/api/v1/captures/" + cid + "/stats/tcp-flags",
	} {
		res := call(t, h, http.MethodDelete, path)
		wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
		if allow := res.header.Get("Allow"); allow != "GET" {
			t.Errorf("%s Allow = %q, want GET", path, allow)
		}
	}
}
