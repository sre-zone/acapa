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
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

func seedQueryAPICapture(t *testing.T, st *store.Store) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "query.pcap", Filename: "query.pcap", Size: 1000, SHA256: "abc", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	port := func(p uint16) *uint16 { return &p }
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	row := func(seq int64, offset time.Duration, p model.Packet, raw byte) store.PacketRow {
		p.Seq = seq
		at := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(at)
		p.TSNs = model.Int64(at.UnixNano())
		p.Layers = []string{"eth", "ipv4"}
		return store.PacketRow{Packet: p, Tree: []byte(`{"name":"frame","offset":0,"length":0}`), Raw: []byte{raw}}
	}
	rows := []store.PacketRow{
		row(1, 0, model.Packet{
			CapLen: 100, WireLen: 100, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			SrcPort: port(1234), DstPort: port(80), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			Info: "GET / HTTP/1.1", TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, PayloadLen: 42,
			Service: "http", AppFlags: model.AppFlagHTTPRequest,
		}, 0x01),
		row(2, time.Second, model.Packet{
			CapLen: 60, WireLen: 60, Src: "10.0.0.2", Dst: "10.0.0.1", SrcIP: "10.0.0.2", DstIP: "10.0.0.1",
			SrcPort: port(80), DstPort: port(1234), Network: "IPv4", Transport: "TCP", Protocol: "HTTP",
			Info: "HTTP/1.1 200 OK", TCPFlags: model.TCPFlagACK, PayloadLen: 15,
			Service: "http", AppFlags: model.AppFlagHTTPResponse,
		}, 0x02),
		row(3, 2*time.Second, model.Packet{
			CapLen: 80, WireLen: 80, Src: "10.1.0.5", Dst: "8.8.8.8", SrcIP: "10.1.0.5", DstIP: "8.8.8.8",
			SrcPort: port(53000), DstPort: port(53), Network: "IPv4", Transport: "UDP", Protocol: "DNS",
			Info: "Standard query A example.com", PayloadLen: 21, Service: "dns",
		}, 0x03),
		row(4, 3*time.Second, model.Packet{
			CapLen: 200, WireLen: 200, Src: "10.0.0.1", Dst: "93.184.216.34", SrcIP: "10.0.0.1", DstIP: "93.184.216.34",
			SrcPort: port(443), DstPort: port(443), Network: "IPv4", Transport: "TCP", Protocol: "TLS",
			Info: "Client Hello", TCPFlags: model.TCPFlagSYN, Service: "tls", AppFlags: model.AppFlagTLSHandshake,
			Malformed: true, ChecksumBad: true,
		}, 0x04),
	}
	if err := st.StartCapture(ctx, c.ID, "pcap", uint32(layers.LinkTypeEthernet), "Ethernet"); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertPackets(ctx, c.ID, rows, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	return c
}

type queryPacketJSON struct {
	Seq       int64  `json:"seq"`
	WireLen   int64  `json:"wire_len"`
	Protocol  string `json:"protocol"`
	AppFlags  uint32 `json:"app_flags"`
	Malformed bool   `json:"malformed"`
}

func TestListPacketsFilterSortAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedQueryAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/packets"
	type page struct {
		Total int64             `json:"total"`
		Items []queryPacketJSON `json:"items"`
	}
	list := func(rawQuery string) page {
		t.Helper()
		res := call(t, h, http.MethodGet, base+rawQuery)
		if res.status != http.StatusOK {
			t.Fatalf("GET %s%s = %d %s", base, rawQuery, res.status, res.body)
		}
		var p page
		decode(t, res, &p)
		return p
	}
	queryWithFilter := func(expr string) page {
		return list("?" + url.Values{"filter": {expr}}.Encode())
	}
	checkSeqs := func(name string, p page, want ...int64) {
		t.Helper()
		if int64(len(want)) != p.Total || len(p.Items) != len(want) {
			t.Fatalf("%s: total=%d items=%d, want seqs %v", name, p.Total, len(p.Items), want)
		}
		for i, w := range want {
			if p.Items[i].Seq != w {
				t.Errorf("%s: item %d seq=%d, want %d", name, i, p.Items[i].Seq, w)
			}
		}
	}

	checkSeqs("tcp", queryWithFilter("tcp"), 1, 2, 4)
	checkSeqs("http.request", queryWithFilter("http.request"), 1)
	checkSeqs("tls.handshake", queryWithFilter("tls.handshake"), 4)
	checkSeqs("malformed && checksum_bad", queryWithFilter("malformed && checksum_bad"), 4)
	checkSeqs("CIDR and port", queryWithFilter("ip.addr==10.0.0.0/24 && tcp.port==80"), 1, 2)
	checkSeqs("negated port", queryWithFilter("!(tcp.port==80)"), 3, 4)
	if p := queryWithFilter("http.request"); p.Items[0].AppFlags != model.AppFlagHTTPRequest {
		t.Errorf("http.request packet app_flags = %d, want %d", p.Items[0].AppFlags, model.AppFlagHTTPRequest)
	}
	// Structured and expression filters combine with AND.
	checkSeqs("structured AND filter", list("?protocol=HTTP&"+url.Values{"filter": {"tcp.port==80"}}.Encode()), 1, 2)
	checkSeqs("contradicting filters", list("?protocol=UDP&"+url.Values{"filter": {"tcp"}}.Encode()))

	checkSeqs("sort length desc", list("?sort=length&order=desc"), 4, 1, 3, 2)
	checkSeqs("sort length asc", list("?sort=length&order=asc"), 2, 3, 1, 4)
	checkSeqs("sort protocol", list("?sort=protocol"), 3, 1, 2, 4)
	checkSeqs("sort src_port desc", list("?sort=src_port&order=desc"), 3, 1, 4, 2)
	checkSeqs("filter with sort", list("?"+url.Values{"filter": {"tcp"}, "sort": {"length"}, "order": {"desc"}}.Encode()), 4, 1, 2)
}

func TestListPacketsRejectsInvalidFilterAndSort(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedQueryAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/packets?"
	cases := []string{
		url.Values{"filter": {"bogus == 1"}}.Encode(),
		url.Values{"filter": {"tcp AND"}}.Encode(),
		url.Values{"filter": {"tcp.port == 70000"}}.Encode(),
		"sort=wat",
		"order=sideways",
		"sort=length&order=up",
	}
	for _, q := range cases {
		wantError(t, call(t, h, http.MethodGet, base+q), http.StatusBadRequest, "bad_request")
	}
	res := call(t, h, http.MethodGet, base+url.Values{"filter": {"nope"}}.Encode())
	if !strings.Contains(string(res.body["error"]), "unknown field") {
		t.Errorf("unknown filter error = %s, want message naming the field", res.body["error"])
	}
	if res.header.Get("Content-Type") == "" {
		t.Errorf("invalid filter response has no content type")
	}
}
