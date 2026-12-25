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
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

var streamBase = time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)

// segmentRow is one captured TCP segment: sent from srcIP:srcPort with the given sequence number, stored as packet number
// and captured ms milliseconds after streamBase.
func segmentRow(t *testing.T, srcIP string, srcPort uint16, dstIP string, dstPort uint16, seq uint32, number, ms int64, payload string) PacketRow {
	t.Helper()
	raw := tlsRawFrame(t, srcIP, dstIP, srcPort, dstPort, seq, []byte(payload))
	at := streamBase.Add(time.Duration(ms) * time.Millisecond)
	return PacketRow{Packet: model.Packet{
		Seq: number, Timestamp: model.NewNanoTime(at), TSNs: model.Int64(at.UnixNano()),
		CapLen: int64(len(raw)), WireLen: int64(len(raw)), SrcIP: srcIP, DstIP: dstIP,
		SrcPort: &srcPort, DstPort: &dstPort, Network: "IPv4", Transport: "TCP", PayloadLen: int64(len(payload)),
	}, Tree: []byte(`{}`), Raw: raw}
}

func httpReportOf(t *testing.T, rows []PacketRow) *model.HTTPReport {
	t.Helper()
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "http")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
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
	return report
}

func TestHTTPReportListsEveryResponseOfASampledCapture(t *testing.T) {
	head := "HTTP/1.1 200 OK\r\nServer: AliyunOSS\r\nContent-Type: image/jpeg\r\nContent-Length: 52005\r\n\r\n"
	body := strings.Repeat("\xff\xd8", 80)
	// A sampled capture holds a few segments of each connection and one direction only: far apart in sequence, so that
	// nothing between them was captured. The gaps must not be taken for bytes of the response bodies.
	report := httpReportOf(t, []PacketRow{
		segmentRow(t, "183.36.31.73", 80, "119.29.87.57", 38469, 1000, 1, 0, head+body),
		segmentRow(t, "183.36.31.73", 80, "119.29.87.57", 38469, 160000, 2, 550, "a slice from inside the body"),
		segmentRow(t, "183.36.31.73", 80, "119.29.87.57", 38469, 320000, 3, 1100, head+"tail"),
		// A response of which the capture holds the head and not one byte of the body.
		segmentRow(t, "183.36.31.73", 80, "119.29.87.57", 38469, 480000, 6, 1500, head),
		// A connection whose first captured segment lies inside a response.
		segmentRow(t, "183.36.31.73", 80, "119.29.87.57", 47507, 5000, 4, 100, "the end of a body"),
		segmentRow(t, "183.36.31.73", 80, "119.29.87.57", 47507, 90000, 5, 700, head+"x"),
	})
	wantSummary := model.HTTPSummary{Responses: 4, Orphans: 4, Truncated: 4}
	if report.Total != 4 || report.Summary != wantSummary {
		t.Fatalf("report = total %d, summary %+v; want 4 orphan responses with incomplete bodies, summary %+v", report.Total, report.Summary, wantSummary)
	}
	first, second, third, fourth := report.Items[0], report.Items[1], report.Items[2], report.Items[3]
	if first.ClientIP != "119.29.87.57" || first.ClientPort == nil || *first.ClientPort != 38469 || first.ServerIP != "183.36.31.73" ||
		first.ServerPort == nil || *first.ServerPort != 80 || first.Method != "" || first.URI != "" || first.Host != "" || first.UserAgent != "" ||
		first.RequestSeq != 0 || first.RequestTS != nil || first.Responded || first.DurationMS != 0 {
		t.Errorf("first response = %+v, want the client 119.29.87.57:38469 and no request", first)
	}
	if first.StatusCode != 200 || first.ContentType != "image/jpeg" || first.ContentLength != 52005 ||
		first.ResponseBodyLen != len(body) || !first.ResponseTruncated || !first.ResponseBinary || first.ResponsePreview != strings.Repeat(`\xff\xd8`, 32) {
		t.Errorf("first response body = %d of %d bytes, truncated %v binary %v preview %q; want the %d captured bytes of a 52005-byte image marked incomplete, previewed as written",
			first.ResponseBodyLen, first.ContentLength, first.ResponseTruncated, first.ResponseBinary, first.ResponsePreview, len(body))
	}
	if first.ResponseSeq != 1 || first.ResponseTS == nil || !first.ResponseTS.Time.Equal(streamBase) {
		t.Errorf("first response is packet %d at %v; want packet 1 at the base", first.ResponseSeq, first.ResponseTS)
	}
	if second.ResponseSeq != 3 || second.ResponseBodyLen != 4 || second.ResponsePreview != "tail" {
		t.Errorf("second response = packet %d with %d body bytes, preview %q; want packet 3 with 4 text bytes", second.ResponseSeq, second.ResponseBodyLen, second.ResponsePreview)
	}
	wantHead := "HTTP/1.1 200 OK\nServer: AliyunOSS\nContent-Type: image/jpeg\nContent-Length: 52005"
	if third.ResponseSeq != 6 || third.ResponseBodyLen != 0 || !third.ResponseTruncated || third.ResponseBinary || third.ResponsePreview != wantHead {
		t.Errorf("third response = packet %d with %d body bytes, truncated %v binary %v preview %q; want packet 6 without body bytes, previewed by its head %q",
			third.ResponseSeq, third.ResponseBodyLen, third.ResponseTruncated, third.ResponseBinary, third.ResponsePreview, wantHead)
	}
	if fourth.ClientPort == nil || *fourth.ClientPort != 47507 || fourth.ResponseSeq != 5 || fourth.ResponseBodyLen != 1 || fourth.ResponsePreview != "x" {
		t.Errorf("fourth response = packet %d with %d body bytes, preview %q; want the one of connection 47507: packet 5 with 1 body byte", fourth.ResponseSeq, fourth.ResponseBodyLen, fourth.ResponsePreview)
	}
}

func TestHTTPReportTimesEachTransactionOfAConnection(t *testing.T) {
	// Two request/response pairs on one keep-alive connection, four packets in a row.
	requestA := "GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"
	responseA := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	requestB := "GET /b HTTP/1.1\r\nHost: example.com\r\n\r\n"
	responseB := "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"
	report := httpReportOf(t, []PacketRow{
		segmentRow(t, "10.0.0.1", 40000, "10.0.0.2", 80, 1000, 1, 1, requestA),
		segmentRow(t, "10.0.0.2", 80, "10.0.0.1", 40000, 5000, 2, 2, responseA),
		segmentRow(t, "10.0.0.1", 40000, "10.0.0.2", 80, 1000+uint32(len(requestA)), 3, 100, requestB),
		segmentRow(t, "10.0.0.2", 80, "10.0.0.1", 40000, 5000+uint32(len(responseA)), 4, 110, responseB),
	})
	if report.Total != 2 || report.Summary.Matched != 2 || report.Summary.Truncated != 0 || report.Summary.AvgDurationMS != 5.5 {
		t.Fatalf("report = total %d, summary %+v; want two matched transactions of 1 and 10 ms", report.Total, report.Summary)
	}
	for i, want := range []struct {
		request, response int64
		ms                float64
	}{{1, 2, 1}, {3, 4, 10}} {
		tx := report.Items[i]
		if tx.RequestSeq != want.request || tx.ResponseSeq != want.response || tx.DurationMS != want.ms || tx.ResponseTruncated {
			t.Errorf("transaction %d = request packet %d, response packet %d, %v ms, truncated %v; want packets %d and %d, %v ms",
				i+1, tx.RequestSeq, tx.ResponseSeq, tx.DurationMS, tx.ResponseTruncated, want.request, want.response, want.ms)
		}
	}
}

func TestHTTPReportDoesNotCallABodyCutByTheBudgetIncomplete(t *testing.T) {
	// One response sent in 60,000-byte segments, more of them than a connection may give to the reports: the last segment is
	// not read, and the body ending there says nothing about the capture.
	const segments, piece = 37, 60000
	head := "HTTP/1.1 200 OK\r\nContent-Length: 3000000\r\n\r\n"
	rows := make([]PacketRow, 0, segments+1)
	for i := 0; i < segments; i++ {
		payload := strings.Repeat("x", piece)
		if i == 0 {
			payload = head + payload[len(head):]
		}
		rows = append(rows, segmentRow(t, "10.0.0.2", 80, "10.0.0.1", 40000, 1000+uint32(i*piece), int64(i+1), int64(i), payload))
	}
	// A response of another connection of which the capture itself lacks the bytes.
	rows = append(rows, segmentRow(t, "10.0.0.2", 80, "10.0.0.1", 40001, 1000, segments+1, segments, "HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\nfirst bytes"))
	report := httpReportOf(t, rows)
	if report.Total != 2 || report.Summary.Truncated != 1 {
		t.Fatalf("report = total %d, summary %+v; want two responses of which the one the capture lacks bytes of is incomplete", report.Total, report.Summary)
	}
	cut, sampled := report.Items[0], report.Items[1]
	if cut.ClientPort == nil || *cut.ClientPort != 40000 || cut.ResponseSeq != 1 || cut.ContentLength != 3000000 || cut.ResponseBodyLen != 1<<20 || cut.ResponseTruncated {
		t.Errorf("response behind the budget = packet %d, %d of %d bytes, truncated %v; want packet 1, the megabyte kept of 3000000 bytes, not marked incomplete",
			cut.ResponseSeq, cut.ResponseBodyLen, cut.ContentLength, cut.ResponseTruncated)
	}
	if sampled.ClientPort == nil || *sampled.ClientPort != 40001 || sampled.ResponseBodyLen != 11 || !sampled.ResponseTruncated {
		t.Errorf("sampled response = packet %d, %d body bytes, truncated %v; want the 11 captured bytes of connection 40001 marked incomplete",
			sampled.ResponseSeq, sampled.ResponseBodyLen, sampled.ResponseTruncated)
	}
}

func TestHTTPReportLeavesOtherProtocolsAlone(t *testing.T) {
	// A file that holds HTTP text, transferred over a data port: the flow does not start with HTTP and none of its packets
	// was read as HTTP, so the text in the middle is content, not a response.
	rows := []PacketRow{
		segmentRow(t, "10.0.0.1", 20, "10.0.0.2", 40001, 1000, 1, 0, "start of a file\r\n"),
		segmentRow(t, "10.0.0.1", 20, "10.0.0.2", 40001, 1020, 2, 1, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
	}
	report := httpReportOf(t, rows)
	if report.Total != 0 {
		t.Errorf("report = %+v, want no HTTP transaction", report.Items)
	}
}
