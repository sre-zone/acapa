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

package ingest

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/pcapfile"
	"github.com/sre-zone/acapa/internal/testpackets"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

func dsbTLSFrame(t *testing.T, srcIP, dstIP string, sport, dport uint16, seq uint32, payload []byte) []byte {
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

func buildDSBPcapng(t *testing.T, keylogs [][]byte, frames [][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := pcapgo.NewNgWriter(&buf, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	for _, keylog := range keylogs {
		if err := w.WriteDecryptionSecretsBlock(pcapgo.DSB_SECRETS_TYPE_TLS, keylog); err != nil {
			t.Fatal(err)
		}
	}
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	for i, frame := range frames {
		ci := gopacket.CaptureInfo{Timestamp: base.Add(time.Duration(i) * time.Second), CaptureLength: len(frame), Length: len(frame)}
		if err := w.WritePacket(ci, frame); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestWorkerImportsDSBKeysAndDecryptsChaCha(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	fixture := testpackets.TLS12ChaCha20Poly1305Fixture()
	frames := [][]byte{
		dsbTLSFrame(t, "10.0.0.1", "10.0.0.2", 40000, 443, 1000, fixture.ClientStream),
		dsbTLSFrame(t, "10.0.0.2", "10.0.0.1", 443, 40000, 2000, fixture.ServerStream),
	}
	c := env.upload("dsb.pcapng", buildDSBPcapng(t, [][]byte{[]byte(fixture.Keylog)}, frames))
	env.svc.process(context.Background(), c.ID)
	got, err := env.st.GetCapture(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusCompleted || got.Format != "pcapng" || got.PacketCount != 2 {
		t.Fatalf("capture = %+v", got)
	}
	summary, err := env.st.TLSKeySummary(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 1 || summary.Labels[tlsdec.LabelClientRandom] != 1 || len(summary.Sources) != 1 || summary.Sources[0] != tlsdec.SourceDSB {
		t.Errorf("key summary = %+v", summary)
	}
	report, err := env.st.TLSDecryptReport(context.Background(), c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 1 || len(report.Items) != 1 || report.Summary.Decrypted != 1 {
		t.Fatalf("decrypt report = %+v", report)
	}
	item := report.Items[0]
	if item.Status != tlsdec.StatusDecrypted || item.Cipher != "0xcca9" || item.Version != "TLS 1.2" || item.Protocol != "http/1.1" ||
		!strings.Contains(item.ClientPreview, "GET /secret") || !strings.Contains(item.ServerPreview, "hello from chacha") {
		t.Errorf("decrypted item = %+v", item)
	}
}

func TestWorkerWithoutDSBImportsNoKeys(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	c := env.upload("plain.pcapng", buildDSBPcapng(t, nil, sampleFrames()))
	env.svc.process(context.Background(), c.ID)
	got, err := env.st.GetCapture(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusCompleted {
		t.Fatalf("capture = %+v", got)
	}
	summary, err := env.st.TLSKeySummary(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 0 || len(summary.Sources) != 0 {
		t.Errorf("key summary = %+v, want no keys", summary)
	}
	if _, err := pcapfile.ReadDecryptionSecrets(env.uploadPath(c.ID)); err == nil {
		t.Error("upload file should be removed after completion")
	}
}

func TestWorkerImportsMultipleDSBKeylogs(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	chacha := testpackets.TLS12ChaCha20Poly1305Fixture()
	aes := testpackets.TLS12AES128GCMFixture()
	keylogs := [][]byte{[]byte(chacha.Keylog), []byte(aes.Keylog)}
	c := env.upload("multi-dsb.pcapng", buildDSBPcapng(t, keylogs, sampleFrames()))
	env.svc.process(context.Background(), c.ID)
	got, err := env.st.GetCapture(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusCompleted {
		t.Fatalf("capture = %+v", got)
	}
	summary, err := env.st.TLSKeySummary(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 2 || summary.Labels[tlsdec.LabelClientRandom] != 2 || !slices.Equal(summary.Sources, []string{tlsdec.SourceDSB}) {
		t.Errorf("key summary = %+v", summary)
	}
}

func TestImportDSBKeysScannerErrorIsNonFatal(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	// pcapng magic followed by a section header block declaring 28 bytes in a 12-byte file.
	bad := []byte{0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0x00, 0x00, 0x00, 0x4d, 0x3c, 0x2b, 0x1a}
	path := filepath.Join(t.TempDir(), "malformed.pcapng")
	if err := os.WriteFile(path, bad, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := pcapfile.ReadDecryptionSecrets(path); err == nil {
		t.Fatal("ReadDecryptionSecrets accepted a malformed pcapng")
	}
	c := env.upload("malformed.pcapng", bad)
	if err := env.svc.importDSBKeys(context.Background(), c.ID, path, pcapfile.PCAPNG); err != nil {
		t.Fatalf("importDSBKeys on scanner error = %v, want nil", err)
	}
	summary, err := env.st.TLSKeySummary(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 0 || len(summary.Sources) != 0 {
		t.Errorf("key summary = %+v, want no keys", summary)
	}
	got, err := env.st.GetCapture(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusQueued {
		t.Errorf("capture status = %q, want queued", got.Status)
	}
}
