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
	"github.com/sre-zone/acapa/internal/testpackets"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

func seedHTTP2APICapture(t *testing.T, st *store.Store) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "h2.pcap", Filename: "h2.pcap", Size: 2000, SHA256: "h2", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	plainClient, plainServer := testpackets.H2PlainConnection(
		[][2]string{{":method", "POST"}, {":scheme", "http"}, {":authority", "h2c.example"}, {":path", "/submit"}},
		[][2]string{{":status", "200"}, {"content-type", "text/plain"}},
		[]byte("abc"), []byte("plain-ok"),
	)
	tlsClientH2, tlsServerH2 := testpackets.H2PlainConnection(
		[][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", "example.com"}, {":path", "/secure"}},
		[][2]string{{":status", "200"}, {"content-type", "text/plain"}},
		nil, []byte("secure-ok"),
	)
	tlsH2 := testpackets.TLS12AES128GCMFixtureWithPayloads(tlsClientH2, tlsServerH2, "h2")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	mkRow := func(seq int64, srcIP, dstIP string, sport, dport uint16, seqNum uint32, payload []byte, off time.Duration) store.PacketRow {
		raw := tlsAPIFrame(t, srcIP, dstIP, sport, dport, seqNum, payload)
		return store.PacketRow{Packet: model.Packet{
			Seq: seq, Timestamp: model.NewNanoTime(ts.Add(off)), TSNs: model.Int64(ts.Add(off).UnixNano()),
			CapLen: int64(len(raw)), WireLen: int64(len(raw)), SrcIP: srcIP, DstIP: dstIP,
			SrcPort: ptr(sport), DstPort: ptr(dport), Network: "IPv4", Transport: "TCP",
			PayloadLen: int64(len(payload)),
		}, Tree: []byte(`{}`), Raw: raw}
	}
	rows := []store.PacketRow{
		mkRow(1, "10.0.0.1", "10.0.0.2", 40000, 80, 1000, plainClient, 0),
		mkRow(2, "10.0.0.2", "10.0.0.1", 80, 40000, 2000, plainServer, 10*time.Millisecond),
		mkRow(3, "10.0.0.3", "10.0.0.4", 40001, 443, 3000, tlsH2.ClientStream, 20*time.Millisecond),
		mkRow(4, "10.0.0.4", "10.0.0.3", 443, 40001, 4000, tlsH2.ServerStream, 30*time.Millisecond),
	}
	if err := st.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
		t.Fatal(err)
	}
	parsed := tlsdec.ParseKeylog(tlsH2.Keylog, "keys.log")
	if err := st.ImportTLSKeys(ctx, c.ID, parsed.Keys); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAppHTTP2API(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedHTTP2APICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/app/http2"

	var report model.HTTP2Report
	res := call(t, h, http.MethodGet, base)
	if res.status != http.StatusOK {
		t.Fatalf("GET http2 = %d %s", res.status, res.body)
	}
	decode(t, res, &report)
	if report.Total != 2 || len(report.Items) != 2 {
		t.Fatalf("http2 report = %+v", report)
	}
	if report.Items[0].Encrypted || report.Items[0].Method != "POST" || report.Items[0].Path != "/submit" ||
		report.Items[0].ResponsePreview != "plain-ok" || report.Items[0].StatusCode != 200 {
		t.Errorf("plaintext item = %+v", report.Items[0])
	}
	if !report.Items[1].Encrypted || report.Items[1].Method != "GET" || report.Items[1].Authority != "example.com" ||
		report.Items[1].Path != "/secure" || report.Items[1].ResponsePreview != "secure-ok" ||
		report.Items[1].ResponseBodyLen != 9 {
		t.Errorf("TLS item = %+v", report.Items[1])
	}
	want := model.HTTP2Summary{Total: 2, Matched: 2, Encrypted: 1, Plaintext: 1}
	if report.Summary != want {
		t.Errorf("summary = %+v, want %+v", report.Summary, want)
	}

	var paged model.HTTP2Report
	res = call(t, h, http.MethodGet, base+"?limit=1&offset=1")
	if res.status != http.StatusOK {
		t.Fatalf("GET paged http2 = %d %s", res.status, res.body)
	}
	decode(t, res, &paged)
	if paged.Total != 2 || len(paged.Items) != 1 || paged.Items[0].Path != "/secure" {
		t.Errorf("paged http2 = %+v", paged)
	}

	wantError(t, call(t, h, http.MethodGet, base+"?limit=0"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"?offset=-1"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/app/http2"), http.StatusNotFound, "not_found")
	res = call(t, h, http.MethodPost, base)
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET" {
		t.Errorf("POST http2 Allow = %q, want GET", allow)
	}
}
