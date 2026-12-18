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
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

func gzipHTTPResponse(t *testing.T, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	head := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n", buf.Len())
	return append([]byte(head), buf.Bytes()...)
}

func TestHTTPReportFlows(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "http1flows")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	var rows []PacketRow

	req := []byte("POST /submit HTTP/1.1\r\nHost: plain.example\r\nContent-Length: 5\r\nUser-Agent: plain/1\r\n\r\nhello")
	resp := gzipHTTPResponse(t, "plain gzip preview")
	rows = append(rows, tlsStreamRows("10.0.0.1", "10.0.0.2", 40000, 80, 1000, req, 1, t)...)
	rows = append(rows, tlsStreamRows("10.0.0.2", "10.0.0.1", 80, 40000, 2000, resp, 50, t)...)

	tlsClientApp := []byte("GET /secret HTTP/1.1\r\nHost: tls.example\r\n\r\n")
	tlsServerApp := gzipHTTPResponse(t, "tls gzip preview")
	fixture := testpackets.TLS12AES128GCMFixtureWithPayloads(tlsClientApp, tlsServerApp, "http/1.1")
	rows = append(rows, tlsStreamRows("10.0.0.3", "10.0.0.4", 40001, 443, 3000, fixture.ClientStream, 200, t)...)
	rows = append(rows, tlsStreamRows("10.0.0.4", "10.0.0.3", 443, 40001, 4000, fixture.ServerStream, 250, t)...)

	pending := []byte("GET /pending HTTP/1.1\r\nHost: pending.example\r\n\r\n")
	rows = append(rows, tlsStreamRows("10.0.0.5", "10.0.0.6", 40002, 8080, 5000, pending, 300, t)...)
	if err := s.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
		t.Fatal(err)
	}
	parsed := tlsdec.ParseKeylog(fixture.Keylog, "keys.log")
	if err := s.ImportTLSKeys(ctx, c.ID, parsed.Keys); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}

	report, err := s.HTTPReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 3 || len(report.Items) != 3 {
		t.Fatalf("HTTP report = %+v, want 3 transactions", report)
	}
	wantSummary := model.HTTPSummary{Requests: 3, Responses: 2, Matched: 2, Incomplete: 1, AvgDurationMS: report.Summary.AvgDurationMS}
	if report.Summary != wantSummary || report.Summary.AvgDurationMS <= 0 {
		t.Errorf("summary = %+v, want %+v with positive average duration", report.Summary, wantSummary)
	}
	plain := report.Items[0]
	if plain.Encrypted || plain.ClientIP != "10.0.0.1" || plain.ClientPort == nil || *plain.ClientPort != 40000 ||
		plain.ServerIP != "10.0.0.2" || plain.Method != "POST" || plain.URI != "/submit" || plain.Host != "plain.example" ||
		plain.StatusCode != 200 || plain.ResponseBodyLen != len("plain gzip preview") ||
		plain.ContentLength != len(resp)-bytes.Index(resp, []byte("\r\n\r\n"))-4 ||
		plain.ResponsePreview != "plain gzip preview" || plain.RequestBodyLen != 5 || !plain.Responded ||
		plain.DurationMS <= 0 || plain.RequestTS == nil || plain.ResponseTS == nil {
		t.Errorf("plain transaction = %+v", plain)
	}
	tlsTx := report.Items[1]
	if !tlsTx.Encrypted || tlsTx.Method != "GET" || tlsTx.URI != "/secret" || tlsTx.Host != "tls.example" ||
		tlsTx.StatusCode != 200 || tlsTx.ResponsePreview != "tls gzip preview" || !tlsTx.Responded {
		t.Errorf("TLS transaction = %+v", tlsTx)
	}
	incomplete := report.Items[2]
	if incomplete.Encrypted || incomplete.Method != "GET" || incomplete.URI != "/pending" || incomplete.Responded || incomplete.StatusCode != 0 {
		t.Errorf("incomplete transaction = %+v", incomplete)
	}
	page, err := s.HTTPReport(ctx, c.ID, 1, 1)
	if err != nil || page.Total != 3 || len(page.Items) != 1 || page.Items[0].URI != "/secret" {
		t.Errorf("paged report = %+v, %v", page, err)
	}
	if _, err := s.HTTPReport(ctx, 999, 10, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture error = %v, want ErrNotFound", err)
	}
}

func TestHTTPReportTransactionCap(t *testing.T) {
	prev := maxHTTP1Transactions
	t.Cleanup(func() { maxHTTP1Transactions = prev })
	maxHTTP1Transactions = 1

	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "http1cap")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	var rows []PacketRow
	reqA := []byte("GET /first HTTP/1.1\r\nHost: a.example\r\n\r\n")
	reqB := []byte("GET /second HTTP/1.1\r\nHost: b.example\r\n\r\n")
	rows = append(rows, tlsStreamRows("10.0.0.1", "10.0.0.2", 40000, 80, 1000, reqA, 1, t)...)
	rows = append(rows, tlsStreamRows("10.0.0.3", "10.0.0.4", 40001, 80, 2000, reqB, 2, t)...)
	if err := s.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	report, err := s.HTTPReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 1 || len(report.Items) != 1 || report.Summary.Requests != 1 || report.Summary.Incomplete != 1 {
		t.Fatalf("capped HTTP report = %+v", report)
	}
}
