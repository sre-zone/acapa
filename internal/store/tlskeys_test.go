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
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

func tlsRawFrame(t *testing.T, srcIP, dstIP string, sport, dport uint16, seq uint32, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		DstMAC:       net.HardwareAddr{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP,
		SrcIP: net.ParseIP(srcIP).To4(), DstIP: net.ParseIP(dstIP).To4()}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), Seq: seq, Window: 65535, PSH: true, ACK: true}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum: %v", err)
	}
	return testpackets.Build(eth, ip, tcp, gopacket.Payload(payload))
}

func chunkBytes(data []byte, size int) [][]byte {
	var out [][]byte
	for len(data) > 0 {
		n := size
		if n > len(data) {
			n = len(data)
		}
		out = append(out, data[:n])
		data = data[n:]
	}
	return out
}

func tlsStreamRows(srcIP, dstIP string, sport, dport uint16, baseSeq uint32, stream []byte, seq int64, t *testing.T) []PacketRow {
	t.Helper()
	var rows []PacketRow
	seqNum := baseSeq
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	for i, chunk := range chunkBytes(stream, 80) {
		raw := tlsRawFrame(t, srcIP, dstIP, sport, dport, seqNum, chunk)
		seqNum += uint32(len(chunk))
		rows = append(rows, PacketRow{
			Packet: model.Packet{
				Seq: seq + int64(i), Timestamp: model.NewNanoTime(ts.Add(time.Duration(seq+int64(i)) * time.Millisecond)),
				TSNs:   model.Int64(ts.Add(time.Duration(seq+int64(i)) * time.Millisecond).UnixNano()),
				CapLen: int64(len(raw)), WireLen: int64(len(raw)), SrcIP: srcIP, DstIP: dstIP,
				SrcPort: &sport, DstPort: &dport, Network: "IPv4", Transport: "TCP",
				PayloadLen: int64(len(chunk)),
			},
			Tree: []byte(`{}`),
			Raw:  raw,
		})
	}
	return rows
}

func TestTLSKeyImportAndSummary(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "keys")
	fixture := testpackets.TLS12AES128GCMFixture()
	parsed := tlsdec.ParseKeylog(fixture.Keylog, "sslkeylog.txt")
	if len(parsed.Keys) != 1 {
		t.Fatalf("parsed keys = %+v", parsed)
	}
	if err := s.ImportTLSKeys(ctx, c.ID, parsed.Keys); err != nil {
		t.Fatalf("ImportTLSKeys: %v", err)
	}
	summary, err := s.TLSKeySummary(ctx, c.ID)
	if err != nil {
		t.Fatalf("TLSKeySummary: %v", err)
	}
	if summary.Total != 1 || summary.Labels[tlsdec.LabelClientRandom] != 1 || len(summary.Sources) != 1 || summary.Sources[0] != "sslkeylog.txt" {
		t.Errorf("summary = %+v", summary)
	}
	// Upserting the same key updates its source and keeps a single row.
	updated := parsed.Keys
	updated[0].Source = "second.log"
	if err := s.ImportTLSKeys(ctx, c.ID, updated); err != nil {
		t.Fatalf("ImportTLSKeys upsert: %v", err)
	}
	summary, err = s.TLSKeySummary(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 1 || len(summary.Sources) != 1 || summary.Sources[0] != "second.log" {
		t.Errorf("summary after upsert = %+v", summary)
	}
	if err := s.ClearTLSKeys(ctx, c.ID); err != nil {
		t.Fatalf("ClearTLSKeys: %v", err)
	}
	summary, err = s.TLSKeySummary(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 0 || len(summary.Labels) != 0 || len(summary.Sources) != 0 {
		t.Errorf("summary after clear = %+v", summary)
	}
	if err := s.ImportTLSKeys(ctx, 999, parsed.Keys); !errors.Is(err, ErrNotFound) {
		t.Errorf("import missing capture error = %v, want ErrNotFound", err)
	}
	if _, err := s.TLSKeySummary(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("summary missing capture error = %v, want ErrNotFound", err)
	}
	if err := s.ClearTLSKeys(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("clear missing capture error = %v, want ErrNotFound", err)
	}
}

func TestTLSKeysSurviveReparseAndCascade(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "reparse")
	fixture := testpackets.TLS12AES128GCMFixture()
	parsed := tlsdec.ParseKeylog(fixture.Keylog, "keys.log")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportTLSKeys(ctx, c.ID, parsed.Keys); err != nil {
		t.Fatal(err)
	}
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	summary, err := s.TLSKeySummary(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 1 {
		t.Errorf("keys after reparse = %+v, want 1 surviving key", summary)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCapture(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM capture_tls_keys WHERE capture_id = ?`, c.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Errorf("capture_tls_keys after delete = %d, want 0", count)
	}
}

func seedTLSDecryptCapture(t *testing.T, s *Store) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c := createCapture(t, s, "tlsdec")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	tls12 := testpackets.TLS12AES128GCMFixture()
	tls13 := testpackets.TLS13AES128GCMFixture()
	rows := []PacketRow{}
	rows = append(rows, tlsStreamRows("10.0.0.1", "10.0.0.2", 40000, 443, 1000, tls12.ClientStream, 1, t)...)
	rows = append(rows, tlsStreamRows("10.0.0.2", "10.0.0.1", 443, 40000, 2000, tls12.ServerStream, 100, t)...)
	rows = append(rows, tlsStreamRows("10.0.0.3", "10.0.0.4", 40001, 443, 3000, tls13.ClientStream, 200, t)...)
	rows = append(rows, tlsStreamRows("10.0.0.4", "10.0.0.3", 443, 40001, 4000, tls13.ServerStream, 300, t)...)
	// A plaintext TCP flow that must not appear in the TLS decrypt report.
	plain := []byte("GET / HTTP/1.1\r\nHost: plain\r\n\r\n")
	raw := tlsRawFrame(t, "10.0.0.5", "10.0.0.6", 40002, 80, 5000, plain)
	rows = append(rows, PacketRow{Packet: model.Packet{
		Seq: 400, SrcIP: "10.0.0.5", DstIP: "10.0.0.6", SrcPort: ptrPort(40002), DstPort: ptrPort(80),
		Network: "IPv4", Transport: "TCP", PayloadLen: int64(len(plain)), CapLen: int64(len(raw)), WireLen: int64(len(raw)),
	}, Tree: []byte(`{}`), Raw: raw})
	if err := s.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	return c
}

func ptrPort(p uint16) *uint16 { return &p }

func TestTLSDecryptReport(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := seedTLSDecryptCapture(t, s)
	report, err := s.TLSDecryptReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatalf("TLSDecryptReport without keys: %v", err)
	}
	if report.Total != 2 || len(report.Items) != 2 || report.Summary.NoKey != 2 || report.Summary.Decrypted != 0 {
		t.Fatalf("report without keys = %+v", report)
	}
	if report.Items[0].Status != tlsdec.StatusNoKey || report.Items[0].ClientIP != "10.0.0.1" || report.Items[0].Cipher != "0x009c" {
		t.Errorf("first no-key session = %+v", report.Items[0])
	}
	tls12 := testpackets.TLS12AES128GCMFixture()
	tls13 := testpackets.TLS13AES128GCMFixture()
	keys := append(tlsdec.ParseKeylog(tls12.Keylog, "tls12.log").Keys, tlsdec.ParseKeylog(tls13.Keylog, "tls13.log").Keys...)
	if err := s.ImportTLSKeys(ctx, c.ID, keys); err != nil {
		t.Fatal(err)
	}
	report, err = s.TLSDecryptReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatalf("TLSDecryptReport: %v", err)
	}
	if report.Total != 2 || len(report.Items) != 2 {
		t.Fatalf("report = %+v", report)
	}
	wantSummary := model.TLSDecryptSummary{
		Total: 2, Decrypted: 2, PlaintextBytes: int64(len(tls12.ClientApp) + len(tls12.ServerApp) + len(tls13.ClientApp) + len(tls13.ServerApp)), HTTP2: 1,
	}
	if report.Summary != wantSummary {
		t.Errorf("summary = %+v, want %+v", report.Summary, wantSummary)
	}
	first, second := report.Items[0], report.Items[1]
	if first.Status != tlsdec.StatusDecrypted || first.Protocol != "http/1.1" || first.SNI != "example.com" ||
		first.ClientIP != "10.0.0.1" || first.ClientPort == nil || *first.ClientPort != 40000 || first.ServerIP != "10.0.0.2" ||
		first.ClientBytes != len(tls12.ClientApp) || first.ServerBytes != len(tls12.ServerApp) ||
		first.ClientPreview == "" || first.ServerPreview != string(tls12.ServerApp) {
		t.Errorf("first decrypted session = %+v", first)
	}
	if second.Status != tlsdec.StatusDecrypted || second.Protocol != "http/2" || second.Version != "TLS 1.3" || second.Cipher != "0x1301" ||
		second.SNI != "example.com" || second.ALPN != "h2" || second.ClientBytes != len(tls13.ClientApp) || second.ServerBytes != len(tls13.ServerApp) {
		t.Errorf("second decrypted session = %+v", second)
	}
	page, err := s.TLSDecryptReport(ctx, c.ID, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 2 || len(page.Items) != 1 || page.Items[0].ClientIP != "10.0.0.3" || page.Summary != wantSummary {
		t.Errorf("paged report = %+v", page)
	}
	empty, err := s.TLSDecryptReport(ctx, c.ID, 1, 5)
	if err != nil || empty.Total != 2 || empty.Items == nil || len(empty.Items) != 0 {
		t.Errorf("offset report = %+v, %v", empty, err)
	}
	if _, err := s.TLSDecryptReport(ctx, 999, 10, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing capture error = %v, want ErrNotFound", err)
	}
}

func TestTLSDecryptReportGlobalBudget(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := seedTLSDecryptCapture(t, s)
	prev := maxTLSDecryptTotalBytes
	t.Cleanup(func() { maxTLSDecryptTotalBytes = prev })
	maxTLSDecryptTotalBytes = 1
	report, err := s.TLSDecryptReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatalf("TLSDecryptReport with global budget: %v", err)
	}
	if report.Total != 0 || len(report.Items) != 0 || report.Items == nil {
		t.Errorf("report with global budget = %+v", report)
	}
}
