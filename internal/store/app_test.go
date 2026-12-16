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
	"reflect"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestDNSReport(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "dns")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(offset time.Duration) int64 { return ts.Add(offset).UnixNano() }
	msgs := []model.DNSMessage{
		{Seq: 1, TSNs: at(0), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 0x1111, QName: "example.com", QType: "A", Answers: []string{}},
		{Seq: 2, TSNs: at(time.Second), SrcIP: "8.8.8.8", DstIP: "10.0.0.1", ID: 0x1111, IsResponse: true, QName: "example.com", QType: "A", RCode: "NOERROR", Answers: []string{"example.com A 93.184.216.34"}},
		{Seq: 3, TSNs: at(2 * time.Second), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 0x2222, QName: "missing.test", QType: "A", Answers: []string{}},
		{Seq: 4, TSNs: at(3 * time.Second), SrcIP: "8.8.8.8", DstIP: "10.0.0.1", ID: 0x3333, IsResponse: true, QName: "nx.test", QType: "AAAA", RCode: "NXDOMAIN", Answers: []string{}},
		{Seq: 5, TSNs: at(4 * time.Second), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 0x4444, QName: "fail.test", QType: "A", Answers: []string{}},
		{Seq: 6, TSNs: at(5 * time.Second), SrcIP: "8.8.8.8", DstIP: "10.0.0.1", ID: 0x4444, IsResponse: true, QName: "fail.test", QType: "A", RCode: "SERVFAIL", Answers: []string{}},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{DNSMessages: msgs}); err != nil {
		t.Fatal(err)
	}
	report, err := s.DNSReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 4 || len(report.Items) != 4 {
		t.Fatalf("DNS report = %+v, want 4 transactions", report)
	}
	wantSummary := model.DNSSummary{Queries: 3, Responses: 3, Matched: 2, NXDomain: 1, ServFail: 1, Unanswered: 1, Orphans: 1, AvgLatencyMS: 1000}
	if report.Summary != wantSummary {
		t.Errorf("DNS summary = %+v, want %+v", report.Summary, wantSummary)
	}
	first := report.Items[0]
	if first.ID != 0x1111 || first.ClientIP != "10.0.0.1" || first.ServerIP != "8.8.8.8" || first.QName != "example.com" || first.QType != "A" ||
		first.RCode != "NOERROR" || !reflect.DeepEqual(first.Answers, []string{"example.com A 93.184.216.34"}) ||
		first.QuerySeq != 1 || first.ResponseSeq != 2 || !first.Responded || first.LatencyMS != 1000 ||
		first.QueryTS == nil || first.ResponseTS == nil || !first.QueryTS.Time.Equal(ts) || !first.ResponseTS.Time.Equal(ts.Add(time.Second)) {
		t.Errorf("matched DNS transaction = %+v", first)
	}
	second := report.Items[1]
	if second.ID != 0x2222 || second.QuerySeq != 3 || second.ResponseSeq != 0 || second.Responded || second.LatencyMS != 0 || second.Answers == nil || len(second.Answers) != 0 {
		t.Errorf("unanswered DNS transaction = %+v", second)
	}
	orphan := report.Items[2]
	if orphan.ID != 0x3333 || orphan.ClientIP != "10.0.0.1" || orphan.ServerIP != "8.8.8.8" || orphan.QuerySeq != 0 || orphan.ResponseSeq != 4 || orphan.RCode != "NXDOMAIN" || orphan.Responded {
		t.Errorf("orphan DNS transaction = %+v", orphan)
	}
	if last := report.Items[3]; last.ID != 0x4444 || last.RCode != "SERVFAIL" || !last.Responded || last.QuerySeq != 5 || last.ResponseSeq != 6 {
		t.Errorf("matched SERVFAIL transaction = %+v", last)
	}

	page, err := s.DNSReport(ctx, c.ID, 2, 1)
	if err != nil || page.Total != 4 || len(page.Items) != 2 || page.Items[0].QuerySeq != 3 || page.Items[1].ResponseSeq != 4 {
		t.Errorf("paged DNS report = %+v, %v", page, err)
	}
	emptyCapture := createCapture(t, s, "empty")
	empty, err := s.DNSReport(ctx, emptyCapture.ID, 10, 0)
	if err != nil || empty.Total != 0 || empty.Items == nil || len(empty.Items) != 0 || empty.Summary != (model.DNSSummary{}) {
		t.Errorf("empty DNS report = %+v, %v", empty, err)
	}
	for _, limit := range []int{0, -1} {
		zero, err := s.DNSReport(ctx, c.ID, limit, 0)
		if err != nil || zero.Total != 4 || zero.Items == nil || len(zero.Items) != 0 {
			t.Errorf("DNS report with limit %d = %+v, %v; want total 4 and no items", limit, zero, err)
		}
	}
	negOffset, err := s.DNSReport(ctx, c.ID, 2, -3)
	if err != nil || negOffset.Total != 4 || len(negOffset.Items) != 2 || negOffset.Items[0].QuerySeq != 1 || negOffset.Items[1].QuerySeq != 3 {
		t.Errorf("DNS report with negative offset = %+v, %v", negOffset, err)
	}
	if _, err := s.DNSReport(ctx, 999, 10, 0); err == nil {
		t.Error("missing capture DNS report succeeded")
	}
}

func TestHTTPReport(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "http")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(offset time.Duration) int64 { return ts.Add(offset).UnixNano() }
	port := func(p uint16) *uint16 { return &p }
	msgs := []model.HTTPMessage{
		{Seq: 1, TSNs: at(0), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(40000), DstPort: port(80), IsRequest: true,
			Method: "GET", URI: "/a", Version: "HTTP/1.1", Host: "example.com", UserAgent: "test/1.0"},
		{Seq: 2, TSNs: at(time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.1", SrcPort: port(80), DstPort: port(40000),
			Version: "HTTP/1.1", StatusCode: 200, Reason: "OK", ContentType: "text/html", ContentLength: 5, BodyLen: 5},
		{Seq: 3, TSNs: at(2 * time.Second), SrcIP: "10.0.0.1", DstIP: "93.184.216.34", SrcPort: port(40000), DstPort: port(80), IsRequest: true,
			Method: "GET", URI: "/b", Version: "HTTP/1.1", Host: "example.com", UserAgent: "test/1.0"},
		{Seq: 4, TSNs: at(3 * time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.1", SrcPort: port(80), DstPort: port(40000),
			Version: "HTTP/1.1", StatusCode: 404, Reason: "Not Found", ContentType: "text/plain", ContentLength: 4, BodyLen: 4},
		{Seq: 5, TSNs: at(4 * time.Second), SrcIP: "93.184.216.34", DstIP: "10.0.0.2", SrcPort: port(80), DstPort: port(40001),
			Version: "HTTP/1.1", StatusCode: 500, Reason: "Error", ContentType: "text/plain", ContentLength: 5, BodyLen: 5},
		{Seq: 6, TSNs: at(5 * time.Second), SrcIP: "10.0.0.2", DstIP: "93.184.216.34", SrcPort: port(40001), DstPort: port(80), IsRequest: true,
			Method: "GET", URI: "/c", Version: "HTTP/1.1", Host: "other.example", UserAgent: "ua/2"},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{HTTPMessages: msgs}); err != nil {
		t.Fatal(err)
	}
	report, err := s.HTTPReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 4 || len(report.Items) != 4 {
		t.Fatalf("HTTP report = %+v, want 4 transactions", report)
	}
	wantSummary := model.HTTPSummary{Requests: 3, Responses: 3, Matched: 2, Incomplete: 1, Orphans: 1, Status4xx: 1, Status5xx: 1, AvgDurationMS: 1000}
	if report.Summary != wantSummary {
		t.Errorf("HTTP summary = %+v, want %+v", report.Summary, wantSummary)
	}
	first := report.Items[0]
	if first.ClientIP != "10.0.0.1" || first.ClientPort == nil || *first.ClientPort != 40000 || first.ServerIP != "93.184.216.34" ||
		first.ServerPort == nil || *first.ServerPort != 80 || first.RequestSeq != 1 || first.ResponseSeq != 2 ||
		first.Method != "GET" || first.URI != "/a" || first.Version != "HTTP/1.1" || first.Host != "example.com" ||
		first.StatusCode != 200 || first.Reason != "OK" || first.ContentType != "text/html" || first.ContentLength != 5 ||
		first.UserAgent != "test/1.0" || first.RequestBodyLen != 0 || first.ResponseBodyLen != 5 || !first.Responded ||
		first.DurationMS != 1000 || first.RequestTS == nil || first.ResponseTS == nil || !first.RequestTS.Time.Equal(ts) {
		t.Errorf("first HTTP transaction = %+v", first)
	}
	if report.Items[1].URI != "/b" || report.Items[1].StatusCode != 404 || report.Items[1].Reason != "Not Found" || !report.Items[1].Responded {
		t.Errorf("second HTTP transaction = %+v", report.Items[1])
	}
	orphan := report.Items[2]
	if orphan.ClientIP != "10.0.0.2" || orphan.ClientPort == nil || *orphan.ClientPort != 40001 || orphan.ServerPort == nil || *orphan.ServerPort != 80 ||
		orphan.RequestSeq != 0 || orphan.ResponseSeq != 5 || orphan.StatusCode != 500 || orphan.Responded || orphan.Method != "" {
		t.Errorf("orphan HTTP transaction = %+v", orphan)
	}
	incomplete := report.Items[3]
	if incomplete.ClientIP != "10.0.0.2" || incomplete.RequestSeq != 6 || incomplete.ResponseSeq != 0 || incomplete.Method != "GET" ||
		incomplete.URI != "/c" || incomplete.Host != "other.example" || incomplete.UserAgent != "ua/2" || incomplete.Responded || incomplete.StatusCode != 0 {
		t.Errorf("incomplete HTTP transaction = %+v", incomplete)
	}
	page, err := s.HTTPReport(ctx, c.ID, 2, 1)
	if err != nil || page.Total != 4 || len(page.Items) != 2 || page.Items[0].RequestSeq != 3 || page.Items[1].ResponseSeq != 5 {
		t.Errorf("paged HTTP report = %+v, %v", page, err)
	}
	emptyCapture := createCapture(t, s, "empty")
	empty, err := s.HTTPReport(ctx, emptyCapture.ID, 10, 0)
	if err != nil || empty.Total != 0 || empty.Items == nil || len(empty.Items) != 0 || empty.Summary != (model.HTTPSummary{}) {
		t.Errorf("empty HTTP report = %+v, %v", empty, err)
	}
	for _, limit := range []int{0, -1} {
		zero, err := s.HTTPReport(ctx, c.ID, limit, 0)
		if err != nil || zero.Total != 4 || zero.Items == nil || len(zero.Items) != 0 {
			t.Errorf("HTTP report with limit %d = %+v, %v; want total 4 and no items", limit, zero, err)
		}
	}
	negOffset, err := s.HTTPReport(ctx, c.ID, 2, -3)
	if err != nil || negOffset.Total != 4 || len(negOffset.Items) != 2 || negOffset.Items[0].RequestSeq != 1 || negOffset.Items[1].RequestSeq != 3 {
		t.Errorf("HTTP report with negative offset = %+v, %v", negOffset, err)
	}
	if _, err := s.HTTPReport(ctx, 999, 10, 0); err == nil {
		t.Error("missing capture HTTP report succeeded")
	}
}
