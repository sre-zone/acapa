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

func TestSecurityExtendedRulesEndpoint(t *testing.T) {
	api, st := newTestAPI(t)
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "extended.pcap", Filename: "extended.pcap", Size: 1000, SHA256: "ext", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := func(p uint16) *uint16 { return &p }
	row := func(seq int64, offset time.Duration, p model.Packet) store.PacketRow {
		p.Seq = seq
		when := ts.Add(offset)
		p.Timestamp = model.NewNanoTime(when)
		p.TSNs = model.Int64(when.UnixNano())
		p.Layers = []string{"eth"}
		if p.CapLen == 0 {
			p.CapLen = p.WireLen
		}
		return store.PacketRow{Packet: p, Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: []byte{byte(seq)}}
	}
	var rows []store.PacketRow
	for i, dst := range []string{"10.0.9.1", "10.0.9.2", "10.0.9.3", "10.0.9.4", "10.0.9.5"} {
		rows = append(rows, row(int64(i+1), time.Duration(i+1)*time.Second, model.Packet{
			WireLen: 60, CapLen: 60, Src: "10.0.9.9", Dst: dst, SrcIP: "10.0.9.9", DstIP: dst,
			Network: "IPv4", Transport: "ICMP", Protocol: "ICMP", Info: "Echo (ping) request",
		}))
	}
	for i := 0; i < 2; i++ {
		rows = append(rows, row(int64(6+i), time.Duration(6+i)*time.Second, model.Packet{
			WireLen: 600000, CapLen: 600000, Src: "10.0.9.9", Dst: "8.8.8.8", SrcIP: "10.0.9.9", DstIP: "8.8.8.8",
			SrcPort: port(40000), DstPort: port(9999), Network: "IPv4", Transport: "TCP", Protocol: "TCP", Info: "data",
		}))
	}
	facts := model.BatchFacts{TLSMessages: []model.TLSMessage{{
		Seq: 8, TSNs: ts.Add(8 * time.Second).UnixNano(), SrcIP: "10.0.9.2", DstIP: "10.0.9.1", SrcPort: port(443), DstPort: port(40001),
		IsClient: false, SNI: "example.com", Version: "TLS 1.2", CipherSuites: []uint16{0x0004}, SelectedCipher: "0x0004",
	}}}
	if err := st.InsertBatch(ctx, c.ID, rows, nil, &facts); err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/captures/" + id(c.ID) + "/security"
	var report model.SecurityReport
	res := call(t, api.Routes(), http.MethodGet, base)
	decode(t, res, &report)
	if res.status != http.StatusOK || report.Total != 3 || len(report.Items) != 3 || report.Summary.Total != 3 {
		t.Fatalf("extended report = status %d total %d summary %+v", res.status, report.Total, report.Summary)
	}
	rules := map[string]model.Alert{}
	for _, a := range report.Items {
		rules[a.RuleID] = a
	}
	if _, ok := rules["icmp_sweep"]; !ok {
		t.Errorf("missing icmp_sweep in %+v", report.Items)
	}
	if _, ok := rules["weak_cipher"]; !ok {
		t.Errorf("missing weak_cipher in %+v", report.Items)
	}
	if _, ok := rules["large_transfer"]; !ok {
		t.Errorf("missing large_transfer in %+v", report.Items)
	}
	if len(report.Assets) == 0 || len(report.IoCs) == 0 {
		t.Fatalf("assets/iocs missing: assets=%+v iocs=%+v", report.Assets, report.IoCs)
	}
	assets := map[string]model.AssetRisk{}
	for _, a := range report.Assets {
		if a.Confidence <= 0 {
			t.Errorf("asset %s confidence = %d, want > 0", a.Asset, a.Confidence)
		}
		assets[a.Asset] = a
	}
	iocs := map[string]model.IoC{}
	for _, i := range report.IoCs {
		if i.Confidence <= 0 {
			t.Errorf("ioc %s:%s confidence = %d, want > 0", i.Kind, i.Value, i.Confidence)
		}
		iocs[i.Kind+":"+i.Value] = i
	}
	if a := assets["10.0.9.9"]; a.Confidence != 90 {
		t.Errorf("asset 10.0.9.9 = %+v, want confidence 90", a)
	}
	if i := iocs[model.EntityIP+":8.8.8.8"]; i.Confidence != 85 {
		t.Errorf("ioc 8.8.8.8 = %+v, want confidence 85", i)
	}
	var exfil model.SecurityReport
	res = call(t, api.Routes(), http.MethodGet, base+"?category=exfiltration")
	decode(t, res, &exfil)
	if res.status != http.StatusOK || exfil.Total != 1 || len(exfil.Items) != 1 || exfil.Items[0].RuleID != "large_transfer" ||
		exfil.Summary.Total != 3 {
		t.Errorf("exfiltration filter = status %d %+v", res.status, exfil)
	}
	var recon model.SecurityReport
	res = call(t, api.Routes(), http.MethodGet, base+"?category=recon")
	decode(t, res, &recon)
	if res.status != http.StatusOK || recon.Total != 1 || len(recon.Items) != 1 || recon.Items[0].RuleID != "icmp_sweep" {
		t.Errorf("recon filter = status %d %+v", res.status, recon)
	}
}
