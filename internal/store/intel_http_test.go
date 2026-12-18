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
	"testing"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

func TestIntelReportDecryptedFlowHTTP(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "intel-http")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := uint32(1_000_000_000)
	var rows []PacketRow
	req := []byte("GET /secret HTTP/1.1\r\nHost: tls.example\r\n\r\n")
	resp := []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	fixture := testpackets.TLS12AES128GCMFixtureWithPayloads(req, resp, "http/1.1")
	rows = append(rows, tlsStreamRows("10.9.0.1", "10.9.0.2", 41000, 443, ts, fixture.ClientStream, 100, t)...)
	rows = append(rows, tlsStreamRows("10.9.0.2", "10.9.0.1", 443, 41000, ts+500, fixture.ServerStream, 200, t)...)
	absReq := []byte("GET http://abs.example/from-proxy HTTP/1.1\r\nHost: abs.example\r\n\r\n")
	rows = append(rows, tlsStreamRows("10.9.0.3", "10.9.0.4", 41001, 8080, ts+1000, absReq, 300, t)...)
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
	if _, err := s.ImportIocs(ctx, "https://tls.example/secret\nhttp://abs.example/from-proxy\n", "replace"); err != nil {
		t.Fatal(err)
	}
	report, err := s.IntelReport(ctx, c.ID, "", "", "", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	byValue := map[string]model.IntelIndicator{}
	for _, ind := range report.Items {
		byValue[ind.Value] = ind
	}
	for _, value := range []string{"tls.example", "https://tls.example/secret", "abs.example", "http://abs.example/from-proxy"} {
		if _, ok := byValue[value]; !ok {
			t.Errorf("missing indicator %q in %+v", value, report.Items)
		}
	}
	if ind := byValue["https://tls.example/secret"]; !ind.LocalMatch || ind.Level != "critical" || ind.Kind != "url" {
		t.Errorf("decrypted URL indicator = %+v", ind)
	}
	if ind := byValue["http://abs.example/from-proxy"]; !ind.LocalMatch || ind.Kind != "url" {
		t.Errorf("absolute URI indicator = %+v", ind)
	}
}
