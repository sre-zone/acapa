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

func seedAppAPICapture(t *testing.T, st *store.Store) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "app.pcap", Filename: "app.pcap", Size: 1000, SHA256: "abc", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(offset time.Duration) int64 { return ts.Add(offset).UnixNano() }
	port := func(p uint16) *uint16 { return &p }
	facts := model.BatchFacts{
		DNSMessages: []model.DNSMessage{
			{Seq: 1, TSNs: at(0), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 0x1111, QName: "example.com", QType: "A", Answers: []string{}},
			{Seq: 2, TSNs: at(time.Second), SrcIP: "8.8.8.8", DstIP: "10.0.0.1", ID: 0x1111, IsResponse: true, QName: "example.com", QType: "A", RCode: "NOERROR", Answers: []string{"example.com A 93.184.216.34"}},
			{Seq: 3, TSNs: at(2 * time.Second), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 0x2222, QName: "missing.test", QType: "A", Answers: []string{}},
		},
		HTTPMessages: []model.HTTPMessage{
			{Seq: 1, TSNs: at(0), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(40000), DstPort: port(80), IsRequest: true,
				Method: "GET", URI: "/a", Version: "HTTP/1.1", Host: "example.com", UserAgent: "test/1.0"},
			{Seq: 2, TSNs: at(time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.1", SrcPort: port(80), DstPort: port(40000),
				Version: "HTTP/1.1", StatusCode: 200, Reason: "OK", ContentType: "text/html", ContentLength: 5, BodyLen: 5},
		},
	}
	if err := st.InsertBatch(ctx, c.ID, nil, nil, &facts); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAppReportsAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedAppAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/app/"

	var dns model.DNSReport
	res := call(t, h, http.MethodGet, base+"dns")
	if res.status != http.StatusOK {
		t.Fatalf("DNS report = %d %s", res.status, res.body)
	}
	decode(t, res, &dns)
	if dns.Total != 2 || len(dns.Items) != 2 || dns.Summary.Queries != 2 || dns.Summary.Matched != 1 || dns.Summary.Unanswered != 1 ||
		dns.Items[0].QName != "example.com" || !dns.Items[0].Responded || dns.Items[0].LatencyMS != 1000 || dns.Items[1].Responded {
		t.Errorf("DNS report = %+v", dns)
	}
	var dnsPage model.DNSReport
	res = call(t, h, http.MethodGet, base+"dns?limit=1&offset=1")
	if res.status != http.StatusOK {
		t.Fatalf("paged DNS report = %d %s", res.status, res.body)
	}
	decode(t, res, &dnsPage)
	if dnsPage.Total != 2 || len(dnsPage.Items) != 1 || dnsPage.Items[0].QName != "missing.test" {
		t.Errorf("paged DNS report = %+v", dnsPage)
	}

	var httpReport model.HTTPReport
	res = call(t, h, http.MethodGet, base+"http")
	if res.status != http.StatusOK {
		t.Fatalf("HTTP report = %d %s", res.status, res.body)
	}
	decode(t, res, &httpReport)
	if httpReport.Total != 1 || len(httpReport.Items) != 1 || httpReport.Summary.Matched != 1 || httpReport.Summary.Requests != 1 ||
		httpReport.Items[0].Method != "GET" || httpReport.Items[0].StatusCode != 200 || !httpReport.Items[0].Responded || httpReport.Items[0].DurationMS != 1000 {
		t.Errorf("HTTP report = %+v", httpReport)
	}
	var emptyHTTP model.HTTPReport
	res = call(t, h, http.MethodGet, base+"http?limit=1&offset=5")
	if res.status != http.StatusOK {
		t.Fatalf("offset HTTP report = %d %s", res.status, res.body)
	}
	decode(t, res, &emptyHTTP)
	if emptyHTTP.Total != 1 || len(emptyHTTP.Items) != 0 || emptyHTTP.Items == nil {
		t.Errorf("offset HTTP report = %+v", emptyHTTP)
	}

	for _, target := range []string{
		base + "dns?limit=0", base + "dns?limit=1001", base + "dns?offset=-1",
		base + "http?limit=0", base + "http?limit=1001", base + "http?offset=-1",
	} {
		wantError(t, call(t, h, http.MethodGet, target), http.StatusBadRequest, "bad_request")
	}
	for _, path := range []string{"dns", "http"} {
		wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/app/"+path), http.StatusNotFound, "not_found")
		wantError(t, call(t, h, http.MethodPost, base+path), http.StatusMethodNotAllowed, "method_not_allowed")
		res := call(t, h, http.MethodDelete, base+path)
		if allow := res.header.Get("Allow"); allow != "GET" {
			t.Errorf("DELETE %s Allow = %q, want GET", path, allow)
		}
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/abc/app/dns"), http.StatusBadRequest, "bad_request")
}
