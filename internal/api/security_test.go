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

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

func TestSecurityEndpoint(t *testing.T) {
	api, st := newTestAPI(t)
	c, err := st.CreateCapture(context.Background(), store.NewCapture{Name: "security.pcap", Filename: "security.pcap", Size: 1000, SHA256: "abc", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID)
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	row := func(seq int64, offset time.Duration, p model.Packet) store.PacketRow {
		p.Seq = seq
		when := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(when)
		p.TSNs = model.Int64(when.UnixNano())
		p.Layers = []string{"eth"}
		return store.PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: []byte{byte(seq)}}
	}
	var rows []store.PacketRow
	for p := 1; p <= 10; p++ {
		rows = append(rows, row(int64(p), time.Duration(p)*time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.0.9", Dst: "10.0.0.2", SrcIP: "10.0.0.9", DstIP: "10.0.0.2",
			SrcPort: port(50000), DstPort: port(uint16(p)), Network: "IPv4", Transport: "TCP", Protocol: "TCP", Info: "SYN",
		}))
	}
	rows = append(rows, row(11, 11*time.Second, model.Packet{
		WireLen: 60, CapLen: 60, Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
		Network: "ARP", Protocol: "ARP", Info: "Who has 10.0.0.2? Tell 10.0.0.1",
	}))
	facts := model.BatchFacts{
		ARP: []model.ARPDelta{
			{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:01", Packets: 1, FirstTSNs: ts.Add(11 * time.Second).UnixNano(), LastTSNs: ts.Add(11 * time.Second).UnixNano()},
			{IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:02", Packets: 1, FirstTSNs: ts.Add(11 * time.Second).UnixNano(), LastTSNs: ts.Add(11 * time.Second).UnixNano()},
		},
		Credentials: []model.Credential{{
			Seq: 12, TSNs: ts.Add(12 * time.Second).UnixNano(), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40000), DstPort: port(80),
			Source: "http_basic", Username: "alice", Password: "secret", Detail: "Authorization: Basic",
		}},
		Files: []model.ExtractedFile{{
			Seq: 13, TSNs: ts.Add(13 * time.Second).UnixNano(), Source: "http", Filename: "payload.exe",
			ContentType: "application/octet-stream", Size: 123, SHA256: "file-sha-1", Magic: "application/octet-stream", Data: []byte{1},
		}},
	}
	if err := st.InsertBatch(context.Background(), c.ID, rows, nil, &facts); err != nil {
		t.Fatal(err)
	}

	var report model.SecurityReport
	res := call(t, h, http.MethodGet, base+"/security")
	decode(t, res, &report)
	if res.status != http.StatusOK || report.Total != 4 || len(report.Items) != 4 ||
		report.Summary.Total != 4 || report.Summary.Critical != 1 || report.Summary.High != 3 ||
		report.Items[0].RuleID != "arp_spoof" || report.Items[0].Filter != "arp && ip.addr==10.0.0.1" ||
		len(report.Assets) == 0 || len(report.IoCs) == 0 || len(report.Summary.KillChain) != 6 {
		t.Errorf("security report = status %d %+v", res.status, report)
	}

	var critical model.SecurityReport
	res = call(t, h, http.MethodGet, base+"/security?severity=critical")
	decode(t, res, &critical)
	if res.status != http.StatusOK || critical.Total != 1 || len(critical.Items) != 1 || critical.Items[0].RuleID != "arp_spoof" ||
		critical.Summary.Total != 4 {
		t.Errorf("critical filter = status %d %+v", res.status, critical)
	}

	var recon model.SecurityReport
	res = call(t, h, http.MethodGet, base+"/security?category=recon&limit=1")
	decode(t, res, &recon)
	if res.status != http.StatusOK || recon.Total != 1 || len(recon.Items) != 1 || recon.Items[0].RuleID != "port_scan" {
		t.Errorf("category filter = status %d %+v", res.status, recon)
	}

	var page model.SecurityReport
	res = call(t, h, http.MethodGet, base+"/security?severity=high&limit=2&offset=1")
	decode(t, res, &page)
	if res.status != http.StatusOK || page.Total != 3 || len(page.Items) != 2 ||
		page.Items[0].RuleID != "cleartext_credentials" || page.Items[1].RuleID != "suspicious_file" {
		t.Errorf("high page = status %d %+v", res.status, page)
	}

	var all model.SecurityReport
	res = call(t, h, http.MethodGet, base+"/security?severity=all&category=all&limit=100")
	decode(t, res, &all)
	if res.status != http.StatusOK || all.Total != 4 || len(all.Items) != 4 {
		t.Errorf("all filter = status %d %+v", res.status, all)
	}

	var filtered model.SecurityReport
	res = call(t, h, http.MethodGet, base+"/security?severity=CRITICAL&category=CREDENTIAL")
	decode(t, res, &filtered)
	if res.status != http.StatusOK || filtered.Total != 1 || len(filtered.Items) != 1 || filtered.Items[0].RuleID != "arp_spoof" {
		t.Errorf("case-insensitive filter = status %d %+v", res.status, filtered)
	}

	var maxLimit model.SecurityReport
	res = call(t, h, http.MethodGet, base+"/security?limit=1000")
	decode(t, res, &maxLimit)
	if res.status != http.StatusOK || maxLimit.Total != 4 || len(maxLimit.Items) != 4 {
		t.Errorf("max limit = status %d total %d items %d", res.status, maxLimit.Total, len(maxLimit.Items))
	}

	var highOffset model.SecurityReport
	res = call(t, h, http.MethodGet, base+"/security?offset=1073741824")
	decode(t, res, &highOffset)
	if res.status != http.StatusOK || highOffset.Total != 4 || len(highOffset.Items) != 0 {
		t.Errorf("max offset = status %d total %d items %d", res.status, highOffset.Total, len(highOffset.Items))
	}

	wantError(t, call(t, h, http.MethodGet, base+"/security?limit=abc"), http.StatusBadRequest, "bad_request")

	for _, path := range []string{
		base + "/security?severity=bogus",
		base + "/security?category=bogus",
		base + "/security?limit=0",
		base + "/security?limit=1001",
		base + "/security?offset=-1",
		base + "/security?offset=1073741825",
	} {
		wantError(t, call(t, h, http.MethodGet, path), http.StatusBadRequest, "bad_request")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/security"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/abc/security"), http.StatusBadRequest, "bad_request")
	res = call(t, h, http.MethodPost, base+"/security")
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET" {
		t.Errorf("Allow = %q, want GET", allow)
	}
}
