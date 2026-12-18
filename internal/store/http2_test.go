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
	"errors"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

func seedHTTP2Capture(t *testing.T, s *Store, importKeys bool) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c := createCapture(t, s, "h2")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	plainReq := [][2]string{
		{":method", "POST"}, {":scheme", "http"}, {":authority", "h2c.example"}, {":path", "/submit"},
		{"content-type", "application/json"}, {"user-agent", "h2c-client/1.0"},
	}
	plainResp := [][2]string{{":status", "200"}, {"content-type", "text/plain"}}
	plainClient, plainServer := testpackets.H2PlainConnection(plainReq, plainResp, []byte("abc"), []byte("plain-ok"))

	tlsReq := [][2]string{
		{":method", "GET"}, {":scheme", "https"}, {":authority", "example.com"}, {":path", "/secure"},
		{"user-agent", "h2-client/2.0"},
	}
	tlsResp := [][2]string{{":status", "404"}, {"content-type", "text/plain"}}
	tlsClientH2, tlsServerH2 := testpackets.H2PlainConnection(tlsReq, tlsResp, nil, []byte("secure-ok"))
	tlsH2 := testpackets.TLS12AES128GCMFixtureWithPayloads(tlsClientH2, tlsServerH2, "h2")
	tlsHTTP1 := testpackets.TLS12AES128GCMFixture()

	incompleteClient := append([]byte(testpackets.H2ClientPreface), testpackets.H2SettingsFrame()...)
	incompleteClient = append(incompleteClient, testpackets.H2HeadersFrame(1, [][2]string{
		{":method", "GET"}, {":scheme", "http"}, {":authority", "pending.example"}, {":path", "/slow"},
	}, true)...)

	reverseReq := [][2]string{
		{":method", "GET"}, {":scheme", "http"}, {":authority", "reverse.example"}, {":path", "/reverse"},
	}
	reverseResp := [][2]string{{":status", "503"}, {"content-type", "text/plain"}}
	reverseClient, reverseServer := testpackets.H2PlainConnection(reverseReq, reverseResp, nil, []byte("down"))

	var rows []PacketRow
	rows = append(rows, tlsStreamRows("10.0.1.1", "10.0.1.2", 40000, 80, 1000, plainClient, 1, t)...)
	rows = append(rows, tlsStreamRows("10.0.1.2", "10.0.1.1", 80, 40000, 2000, plainServer, 40, t)...)
	rows = append(rows, tlsStreamRows("10.0.2.1", "10.0.2.2", 40001, 443, 3000, tlsH2.ClientStream, 100, t)...)
	rows = append(rows, tlsStreamRows("10.0.2.2", "10.0.2.1", 443, 40001, 4000, tlsH2.ServerStream, 140, t)...)
	rows = append(rows, tlsStreamRows("10.0.2.3", "10.0.2.4", 40002, 443, 5000, tlsHTTP1.ClientStream, 160, t)...)
	rows = append(rows, tlsStreamRows("10.0.2.4", "10.0.2.3", 443, 40002, 6000, tlsHTTP1.ServerStream, 200, t)...)
	rows = append(rows, tlsStreamRows("10.0.1.3", "10.0.1.4", 40003, 80, 7000, incompleteClient, 220, t)...)
	rows = append(rows, tlsStreamRows("10.0.3.9", "10.0.3.1", 45000, 8080, 8000, reverseClient, 300, t)...)
	rows = append(rows, tlsStreamRows("10.0.3.1", "10.0.3.9", 8080, 45000, 9000, reverseServer, 400, t)...)
	if err := s.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
		t.Fatal(err)
	}
	if importKeys {
		for _, fixture := range []testpackets.TLSDecryptFixture{tlsH2, tlsHTTP1} {
			parsed := tlsdec.ParseKeylog(fixture.Keylog, "keys.log")
			if err := s.ImportTLSKeys(ctx, c.ID, parsed.Keys); err != nil {
				t.Fatalf("ImportTLSKeys: %v", err)
			}
		}
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestHTTP2Report(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := seedHTTP2Capture(t, s, true)
	report, err := s.HTTP2Report(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatalf("HTTP2Report: %v", err)
	}
	if report.Total != 4 || len(report.Items) != 4 {
		t.Fatalf("report total/items = %d/%d, want 4/4", report.Total, len(report.Items))
	}
	plain := report.Items[0]
	if plain.Encrypted || plain.ClientIP != "10.0.1.1" || plain.ClientPort == nil || *plain.ClientPort != 40000 ||
		plain.ServerIP != "10.0.1.2" || plain.ServerPort == nil || *plain.ServerPort != 80 ||
		plain.StreamID != 1 || plain.Method != "POST" || plain.Scheme != "http" || plain.Authority != "h2c.example" ||
		plain.Path != "/submit" || plain.StatusCode != 200 || plain.ContentType != "text/plain" ||
		plain.UserAgent != "h2c-client/1.0" || plain.RequestBodyLen != 3 || plain.ResponseBodyLen != 8 ||
		plain.RequestPreview != "abc" || plain.ResponsePreview != "plain-ok" || !plain.Responded {
		t.Errorf("plaintext transaction = %+v", plain)
	}
	secure := report.Items[1]
	if !secure.Encrypted || secure.ClientIP != "10.0.2.1" || *secure.ClientPort != 40001 ||
		secure.ServerIP != "10.0.2.2" || *secure.ServerPort != 443 ||
		secure.Method != "GET" || secure.Scheme != "https" || secure.Authority != "example.com" || secure.Path != "/secure" ||
		secure.StatusCode != 404 || secure.ContentType != "text/plain" || secure.UserAgent != "h2-client/2.0" ||
		secure.ResponseBodyLen != 9 || secure.ResponsePreview != "secure-ok" || !secure.Responded {
		t.Errorf("TLS HTTP/2 transaction = %+v", secure)
	}
	pending := report.Items[2]
	if pending.Method != "GET" || pending.Path != "/slow" || pending.Responded || pending.StatusCode != 0 {
		t.Errorf("incomplete transaction = %+v", pending)
	}
	reverse := report.Items[3]
	if reverse.Encrypted || reverse.ClientIP != "10.0.3.9" || reverse.ClientPort == nil || *reverse.ClientPort != 45000 ||
		reverse.ServerIP != "10.0.3.1" || reverse.ServerPort == nil || *reverse.ServerPort != 8080 ||
		reverse.Method != "GET" || reverse.Path != "/reverse" || reverse.StatusCode != 503 ||
		reverse.ResponseBodyLen != 4 || reverse.ResponsePreview != "down" || !reverse.Responded {
		t.Errorf("reversed plaintext transaction = %+v", reverse)
	}
	wantSummary := model.HTTP2Summary{Total: 4, Matched: 3, Incomplete: 1, Encrypted: 1, Plaintext: 3, Status4xx: 1, Status5xx: 1}
	if report.Summary != wantSummary {
		t.Errorf("summary = %+v, want %+v", report.Summary, wantSummary)
	}
	page, err := s.HTTP2Report(ctx, c.ID, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 4 || len(page.Items) != 1 || page.Items[0].Path != "/secure" || page.Summary != wantSummary {
		t.Errorf("paged report = %+v", page)
	}
	empty, err := s.HTTP2Report(ctx, c.ID, 1, 10)
	if err != nil || empty.Total != 4 || empty.Items == nil || len(empty.Items) != 0 {
		t.Errorf("offset report = %+v, %v", empty, err)
	}
	if _, err := s.HTTP2Report(ctx, 999, 10, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture error = %v, want ErrNotFound", err)
	}
}

func TestHTTP2ReportWithoutKeys(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := seedHTTP2Capture(t, s, false)
	report, err := s.HTTP2Report(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatalf("HTTP2Report: %v", err)
	}
	if report.Total != 3 || len(report.Items) != 3 {
		t.Fatalf("report total/items = %d/%d, want 3/3", report.Total, len(report.Items))
	}
	wantPaths := []string{"/submit", "/slow", "/reverse"}
	for i, item := range report.Items {
		if item.Encrypted {
			t.Errorf("item %d unexpectedly encrypted: %+v", i, item)
		}
		if item.Path == "/secure" {
			t.Errorf("encrypted /secure item should be excluded: %+v", item)
		}
		if item.Path != wantPaths[i] {
			t.Errorf("item %d path = %q, want %q", i, item.Path, wantPaths[i])
		}
	}
	wantSummary := model.HTTP2Summary{Total: 3, Matched: 2, Incomplete: 1, Plaintext: 3, Status5xx: 1}
	if report.Summary != wantSummary {
		t.Errorf("summary = %+v, want %+v", report.Summary, wantSummary)
	}
}

func TestHTTP2ReportTransactionCap(t *testing.T) {
	prev := maxHTTP2Transactions
	t.Cleanup(func() { maxHTTP2Transactions = prev })
	maxHTTP2Transactions = 1
	s := newTestStore(t)
	ctx := context.Background()
	c := seedHTTP2Capture(t, s, true)
	report, err := s.HTTP2Report(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatalf("HTTP2Report: %v", err)
	}
	if report.Total != 1 || len(report.Items) != 1 {
		t.Fatalf("report total/items = %d/%d, want 1/1", report.Total, len(report.Items))
	}
	if report.Items[0].Path != "/submit" {
		t.Errorf("retained item = %+v, want /submit", report.Items[0])
	}
	wantSummary := model.HTTP2Summary{Total: 1, Matched: 1, Plaintext: 1}
	if report.Summary != wantSummary {
		t.Errorf("summary = %+v, want %+v", report.Summary, wantSummary)
	}
}
