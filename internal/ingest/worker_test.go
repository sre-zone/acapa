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
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/decode"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
)

// waitFor polls the capture until done reports true, failing the test after five seconds.
func (e *testEnv) waitFor(id int64, done func(*model.Capture) bool) *model.Capture {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := e.st.GetCapture(context.Background(), id)
		if err != nil {
			e.t.Fatal(err)
		}
		if done(c) {
			return c
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("capture %d did not reach the expected state; last %+v", id, c)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (e *testEnv) waitForStatus(id int64, want model.CaptureStatus) *model.Capture {
	e.t.Helper()
	return e.waitFor(id, func(c *model.Capture) bool { return c.Status == want })
}

// upload sends content through Receive as the file part named filename.
func (e *testEnv) upload(filename string, content []byte) *model.Capture {
	e.t.Helper()
	ct, body := multipartUpload(e.t, formPart{field: "file", filename: filename, content: content})
	c, err := e.svc.Receive(context.Background(), ct, bytes.NewReader(body))
	if err != nil {
		e.t.Fatalf("Receive: %v", err)
	}
	return c
}

func TestWorkerParsesAQueuedCapture(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.svc.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	frames := sampleFrames()
	c := env.upload("demo.pcap", buildPcap(t, frames))
	got := env.waitForStatus(c.ID, model.StatusCompleted)

	var wire, firstFrameBytes int64
	for _, f := range frames {
		wire += int64(len(f))
	}
	firstFrameBytes = int64(len(frames[0]))
	if got.Error != "" || got.Format != "pcap" || got.LinkType != uint32(layers.LinkTypeEthernet) || got.LinkTypeName != "Ethernet" {
		t.Errorf("capture = %+v", got)
	}
	if got.PacketCount != int64(len(frames)) || got.TotalBytes != wire || got.Progress != 1 || got.DurationS != 2 {
		t.Errorf("counters = count %d bytes %d progress %v duration %v", got.PacketCount, got.TotalBytes, got.Progress, got.DurationS)
	}
	if got.FirstTS == nil || got.LastTS == nil || !got.FirstTS.Time.Equal(testBase) || !got.LastTS.Time.Equal(testBase.Add(2*time.Second)) {
		t.Errorf("time range = %v .. %v, want %v .. %v", got.FirstTS, got.LastTS, testBase, testBase.Add(2*time.Second))
	}
	if got.StartedAt == nil || got.FinishedAt == nil {
		t.Errorf("started_at = %v, finished_at = %v; want both set", got.StartedAt, got.FinishedAt)
	}
	wantProtocols := []model.ProtocolStat{
		{Name: "ARP", Packets: 1, Bytes: int64(len(frames[1]))},
		{Name: "HTTP", Packets: 1, Bytes: firstFrameBytes},
		{Name: "mDNS", Packets: 1, Bytes: int64(len(frames[2]))},
	}
	if len(got.Protocols) != len(wantProtocols) {
		t.Fatalf("protocols = %+v, want %+v", got.Protocols, wantProtocols)
	}
	for i := range wantProtocols {
		if got.Protocols[i] != wantProtocols[i] {
			t.Errorf("protocol %d = %+v, want %+v", i, got.Protocols[i], wantProtocols[i])
		}
	}
	if _, err := os.Stat(env.uploadPath(c.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("upload file after completion: %v, want it removed", err)
	}
	if names := env.entries("tmp"); len(names) != 0 {
		t.Errorf("tmp holds %v, want empty", names)
	}

	page, err := env.st.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 3 || len(page.Items) != 3 {
		t.Fatalf("packets = total %d items %d, %v; want 3", page.Total, len(page.Items), err)
	}
	wantInfo := []string{"GET / HTTP/1.1", "Who has 10.0.0.9? Tell 10.0.0.1", `Standard query 0x0000 A printer.local, "QM" question`}
	wantProto := []string{"HTTP", "ARP", "mDNS"}
	for i, p := range page.Items {
		if p.Seq != int64(i+1) || p.CaptureID != c.ID || p.TSNs != model.Int64(testBase.Add(time.Duration(i)*time.Second).UnixNano()) ||
			p.CapLen != int64(len(frames[i])) || p.WireLen != int64(len(frames[i])) || p.Protocol != wantProto[i] || p.Info != wantInfo[i] {
			t.Errorf("packet %d = %+v", i, p)
		}
		if len(p.Layers) == 0 {
			t.Errorf("packet %d has no layers", i)
		}
		detail, err := env.st.GetPacket(context.Background(), p.ID)
		if err != nil {
			t.Fatalf("GetPacket(%d): %v", p.ID, err)
		}
		var tree model.Node
		if err := json.Unmarshal(detail.Tree, &tree); err != nil {
			t.Fatalf("packet %d tree: %v", i, err)
		}
		if tree.Name != "Frame" || len(tree.Children) == 0 {
			t.Errorf("packet %d tree root = %q with %d children", i, tree.Name, len(tree.Children))
		}
		if detail.RawHex != hex.EncodeToString(frames[i]) || detail.RawBase64 != base64.StdEncoding.EncodeToString(frames[i]) {
			t.Errorf("packet %d raw bytes do not match the frame", i)
		}
	}
}

func TestWorkerWaitsForTheUploadFileToBeInPlace(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	ctx, cancel := context.WithCancel(context.Background())
	// Hold the lock that Receive holds from inserting the record to moving the upload file into place.
	env.svc.mu.Lock()
	locked := true
	defer func() {
		if locked {
			env.svc.mu.Unlock()
		}
	}()
	c, err := env.st.CreateCapture(ctx, store.NewCapture{Name: "mid", Filename: "mid.pcap", Size: 10, SHA256: "x", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.svc.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	time.Sleep(50 * time.Millisecond)
	got, err := env.st.GetCapture(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusQueued {
		t.Fatalf("capture status = %q while the upload held the lock, want queued", got.Status)
	}
	frames := sampleFrames()
	if err := os.WriteFile(env.uploadPath(c.ID), buildPcap(t, frames[:1]), 0o644); err != nil {
		t.Fatal(err)
	}
	locked = false
	env.svc.mu.Unlock()
	got = env.waitForStatus(c.ID, model.StatusCompleted)
	if got.PacketCount != 1 {
		t.Errorf("packet count after the upload became visible = %d, want 1", got.PacketCount)
	}
}

func TestWorkerFailsWhenTheUploadFileIsMissing(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	ctx := context.Background()
	c, err := env.st.CreateCapture(ctx, store.NewCapture{Name: "gone", Filename: "gone.pcap", Size: 10, SHA256: "x", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	env.svc.process(ctx, c.ID)
	got, err := env.st.GetCapture(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusFailed || got.Error != missingUpload || got.FinishedAt == nil {
		t.Errorf("capture = status %q error %q finished_at %v", got.Status, got.Error, got.FinishedAt)
	}
}

func TestWorkerReadsOnPastADamagedRecord(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	ctx := context.Background()
	frames := sampleFrames()
	// The same capture with 817 bytes that are no packet record between its first and second packet.
	var head, tail bytes.Buffer
	hw, tw := pcapgo.NewWriter(&head), pcapgo.NewWriter(&tail)
	for _, w := range []*pcapgo.Writer{hw, tw} {
		if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
			t.Fatal(err)
		}
	}
	write := func(w *pcapgo.Writer, i int) {
		info := gopacket.CaptureInfo{Timestamp: testBase.Add(time.Duration(i) * time.Second), CaptureLength: len(frames[i]), Length: len(frames[i])}
		if err := w.WritePacket(info, frames[i]); err != nil {
			t.Fatal(err)
		}
	}
	write(hw, 0)
	write(tw, 1)
	write(tw, 2)
	damaged := append(append(append([]byte{}, head.Bytes()...), bytes.Repeat([]byte{0xa5}, 817)...), tail.Bytes()[24:]...)

	c := env.upload("damaged.pcap", damaged)
	env.svc.process(ctx, c.ID)
	got, err := env.st.GetCapture(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusCompleted || got.Error != "" || got.FinishedAt == nil {
		t.Fatalf("capture = status %q error %q finished_at %v; want completed", got.Status, got.Error, got.FinishedAt)
	}
	if !strings.Contains(got.Warning, "817 bytes are not a packet record") || !strings.Contains(got.Warning, "were skipped; reading resumed after them") {
		t.Errorf("warning = %q, want it to name the 817 skipped bytes", got.Warning)
	}
	wantBytes := 0
	for _, frame := range frames {
		wantBytes += len(frame)
	}
	if got.PacketCount != 3 || got.TotalBytes != int64(wantBytes) {
		t.Errorf("counters = count %d bytes %d; want all 3 packets with %d bytes", got.PacketCount, got.TotalBytes, wantBytes)
	}
	if _, err := os.Stat(env.uploadPath(c.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("upload file after the parse: %v, want it removed", err)
	}
}

func TestWorkerFailsMidFileAndKeepsStoredPackets(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	ctx := context.Background()
	frames := sampleFrames()
	full := buildPcap(t, frames)
	c := env.upload("cut.pcap", full[:len(full)-10])
	env.svc.process(ctx, c.ID)
	got, err := env.st.GetCapture(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusFailed || !strings.Contains(got.Error, "read packet 3") || got.FinishedAt == nil {
		t.Errorf("capture = status %q error %q finished_at %v; want failed with a read packet 3 error", got.Status, got.Error, got.FinishedAt)
	}
	wantBytes := int64(len(frames[0]) + len(frames[1]))
	if got.PacketCount != 2 || got.TotalBytes != wantBytes || got.DurationS != 1 {
		t.Errorf("counters = count %d bytes %d duration %v; want 2, %d, 1", got.PacketCount, got.TotalBytes, got.DurationS, wantBytes)
	}
	if got.FirstTS == nil || got.LastTS == nil || !got.LastTS.Time.Equal(testBase.Add(time.Second)) {
		t.Errorf("time range = %v .. %v", got.FirstTS, got.LastTS)
	}
	if len(got.Protocols) != 2 || got.Protocols[0].Name != "ARP" || got.Protocols[1].Name != "HTTP" {
		t.Errorf("protocols = %+v, want ARP and HTTP", got.Protocols)
	}
	if _, err := os.Stat(env.uploadPath(c.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("upload file after failure: %v, want it removed", err)
	}
	page, err := env.st.ListPackets(ctx, c.ID, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 2 || len(page.Items) != 2 || page.Items[1].Seq != 2 {
		t.Errorf("kept packets = total %d items %d, %v; want 2", page.Total, len(page.Items), err)
	}
}

func TestWorkerFinishesAPcapWithNoPackets(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	c := env.upload("empty.pcap", buildPcap(t, nil))
	env.svc.process(context.Background(), c.ID)
	got, err := env.st.GetCapture(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusCompleted || got.PacketCount != 0 || got.TotalBytes != 0 || got.Progress != 1 || got.FirstTS != nil || got.LastTS != nil || len(got.Protocols) != 0 {
		t.Errorf("capture = %+v; want completed with no packets and progress 1", got)
	}
}

func TestWorkerStoresMoreThanOneBatch(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	const packetCount = 2505
	frame := sampleFrames()[0]
	frames := make([][]byte, packetCount)
	for i := range frames {
		frames[i] = frame
	}
	c := env.upload("big.pcap", buildPcap(t, frames))
	env.svc.process(context.Background(), c.ID)
	got, err := env.st.GetCapture(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusCompleted || got.PacketCount != packetCount || got.TotalBytes != int64(packetCount*len(frame)) || got.DurationS != packetCount-1 {
		t.Errorf("capture = status %q count %d bytes %d duration %v", got.Status, got.PacketCount, got.TotalBytes, got.DurationS)
	}
	if len(got.Protocols) != 1 || got.Protocols[0] != (model.ProtocolStat{Name: "HTTP", Packets: packetCount, Bytes: int64(packetCount * len(frame))}) {
		t.Errorf("protocols = %+v", got.Protocols)
	}
	page, err := env.st.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 3, PageSize: 1000})
	if err != nil || page.Total != packetCount || len(page.Items) != packetCount-2000 || page.Items[len(page.Items)-1].Seq != packetCount {
		t.Errorf("third page = total %d items %d, %v", page.Total, len(page.Items), err)
	}
	last := page.Items[len(page.Items)-1]
	if last.Service != "http" || last.PayloadLen == 0 || last.TCPAnomalies&model.TCPAnomalyRetransmission == 0 {
		t.Errorf("last packet facts = service %q payload_len %d anomalies %d", last.Service, last.PayloadLen, last.TCPAnomalies)
	}
	layers, err := env.st.LayerStats(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	foundEth, foundHTTP := false, false
	for _, l := range layers {
		if l.Parent == "" && l.Layer == "eth" && l.Packets == packetCount {
			foundEth = true
		}
		if l.Parent == "eth/ipv4/tcp" && l.Layer == "http" && l.Packets == packetCount {
			foundHTTP = true
		}
	}
	if !foundEth || !foundHTTP {
		t.Errorf("layer stats across batches = %+v, want eth and http counts of %d", layers, packetCount)
	}
	hosts, err := env.st.HostStats(context.Background(), c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if hosts.Total != 2 || hosts.Items[0].IP != "10.0.0.1" || hosts.Items[0].PacketsTx != packetCount {
		t.Errorf("host stats across batches = %+v, want 10.0.0.1 with %d sent packets", hosts, packetCount)
	}
}

func TestWorkerFailsWhenDecodingPanics(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	original := decodePacket
	t.Cleanup(func() { decodePacket = original })
	decodePacket = func(data []byte, link layers.LinkType, frame model.Frame) decode.Result {
		if frame.Seq == 2 {
			panic("boom")
		}
		return original(data, link, frame)
	}
	c := env.upload("panic.pcap", buildPcap(t, sampleFrames()))
	env.svc.process(context.Background(), c.ID)
	got, err := env.st.GetCapture(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusFailed || got.Error != "decode packet 2: panic: boom" || got.PacketCount != 1 || got.FinishedAt == nil {
		t.Errorf("capture = status %q error %q count %d finished_at %v", got.Status, got.Error, got.PacketCount, got.FinishedAt)
	}
	if _, err := os.Stat(env.uploadPath(c.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("upload file after failure: %v, want it removed", err)
	}
}

func TestWorkerStopsAndRequeuesWhenCancelled(t *testing.T) {
	env := newTestEnv(t, 1<<20)
	original := decodePacket
	t.Cleanup(func() { decodePacket = original })
	frame := sampleFrames()[0]
	frames := make([][]byte, 5)
	for i := range frames {
		frames[i] = frame
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	decodePacket = func(data []byte, link layers.LinkType, frame model.Frame) decode.Result {
		calls++
		if calls == 3 {
			cancel()
		}
		return original(data, link, frame)
	}
	c := env.upload("five.pcap", buildPcap(t, frames))
	env.svc.process(ctx, c.ID)
	got, err := env.st.GetCapture(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusQueued || got.PacketCount != 3 || got.TotalBytes != int64(3*len(frame)) || got.FinishedAt != nil || got.Error != "" {
		t.Errorf("stopped capture = status %q error %q count %d finished_at %v; want queued with 3 packets", got.Status, got.Error, got.PacketCount, got.FinishedAt)
	}
	if _, err := os.Stat(env.uploadPath(c.ID)); err != nil {
		t.Errorf("upload file of a stopped capture: %v, want it kept", err)
	}
	layers, err := env.st.LayerStats(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	ethPackets := int64(-1)
	for _, l := range layers {
		if l.Parent == "" && l.Layer == "eth" {
			ethPackets = l.Packets
		}
	}
	if ethPackets != 3 {
		t.Errorf("layer stats of the stopped capture = %+v, want eth with 3 packets", layers)
	}
	hosts, err := env.st.HostStats(context.Background(), c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if hosts.Total != 2 || len(hosts.Items) == 0 || hosts.Items[0].IP != "10.0.0.1" || hosts.Items[0].PacketsTx != 3 {
		t.Errorf("host stats of the stopped capture = %+v, want 10.0.0.1 with 3 sent packets", hosts)
	}

	decodePacket = original
	env.svc.process(context.Background(), c.ID)
	got, err = env.st.GetCapture(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.StatusCompleted || got.PacketCount != 5 || got.TotalBytes != int64(5*len(frame)) {
		t.Errorf("resumed capture = status %q count %d bytes %d; want completed with 5 packets", got.Status, got.PacketCount, got.TotalBytes)
	}
	page, err := env.st.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 5 || len(page.Items) != 5 {
		t.Errorf("resumed packets = total %d items %d, %v; want 5", page.Total, len(page.Items), err)
	}
	for i, p := range page.Items {
		if p.Seq != int64(i+1) {
			t.Errorf("packet %d has seq %d", i, p.Seq)
		}
	}
	layers, err = env.st.LayerStats(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	ethPackets = -1
	for _, l := range layers {
		if l.Parent == "" && l.Layer == "eth" {
			ethPackets = l.Packets
		}
	}
	if ethPackets != 5 {
		t.Errorf("layer stats after the resumed capture = %+v, want eth with 5 packets", layers)
	}
	hosts, err = env.st.HostStats(context.Background(), c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if hosts.Total != 2 || len(hosts.Items) == 0 || hosts.Items[0].IP != "10.0.0.1" || hosts.Items[0].PacketsTx != 5 {
		t.Errorf("host stats after the resumed capture = %+v, want 10.0.0.1 with 5 sent packets", hosts)
	}
}

// busyError produces a real SQLITE_BUSY error: an exclusive transaction on one connection blocks another with no busy timeout.
func busyError(t *testing.T) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "busy.db")
	dsn := "file:" + path + "?_pragma=busy_timeout(0)"
	holder, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	holder.SetMaxOpenConns(1)
	ctx := context.Background()
	if _, err := holder.ExecContext(ctx, "CREATE TABLE t (x INTEGER)"); err != nil {
		t.Fatal(err)
	}
	if _, err := holder.ExecContext(ctx, "INSERT INTO t VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	conn, err := holder.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN EXCLUSIVE"); err != nil {
		t.Fatal(err)
	}
	other, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	_, err = other.ExecContext(ctx, "INSERT INTO t VALUES (2)")
	if err == nil {
		t.Fatal("a second connection wrote while an exclusive transaction was open")
	}
	if !isBusy(err) {
		t.Fatalf("error %v is not reported as busy", err)
	}
	return err
}

func TestWithBusyRetry(t *testing.T) {
	busy := busyError(t)
	if isBusy(errors.New("boom")) {
		t.Error("a plain error is reported as busy")
	}

	t.Run("retries and succeeds", func(t *testing.T) {
		var waits []time.Duration
		calls := 0
		err := withBusyRetry(context.Background(), func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }, func(context.Context) error {
			calls++
			if calls <= 2 {
				return busy
			}
			return nil
		})
		if err != nil || calls != 3 {
			t.Errorf("err = %v, calls = %d; want nil after 3 calls", err, calls)
		}
		want := []time.Duration{100 * time.Millisecond, 200 * time.Millisecond}
		if len(waits) != len(want) || waits[0] != want[0] || waits[1] != want[1] {
			t.Errorf("waits = %v, want %v", waits, want)
		}
	})
	t.Run("gives up after five retries", func(t *testing.T) {
		var waits []time.Duration
		calls := 0
		err := withBusyRetry(context.Background(), func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }, func(context.Context) error {
			calls++
			return busy
		})
		if !isBusy(err) || calls != busyRetries+1 {
			t.Errorf("err = %v, calls = %d; want the busy error after %d calls", err, calls, busyRetries+1)
		}
		want := []time.Duration{100, 200, 300, 400, 500}
		if len(waits) != len(want) {
			t.Fatalf("waits = %v, want %v milliseconds", waits, want)
		}
		for i, d := range want {
			if waits[i] != d*time.Millisecond {
				t.Errorf("wait %d = %v, want %v", i, waits[i], d*time.Millisecond)
			}
		}
	})
	t.Run("does not retry other errors", func(t *testing.T) {
		calls := 0
		err := withBusyRetry(context.Background(), func(context.Context, time.Duration) error { t.Error("slept on a non-busy error"); return nil }, func(context.Context) error {
			calls++
			return errors.New("boom")
		})
		if err == nil || err.Error() != "boom" || calls != 1 {
			t.Errorf("err = %v, calls = %d; want boom after one call", err, calls)
		}
	})
	t.Run("stops waiting when the context is done", func(t *testing.T) {
		calls := 0
		err := withBusyRetry(context.Background(), func(context.Context, time.Duration) error { return context.Canceled }, func(context.Context) error {
			calls++
			return busy
		})
		if !isBusy(err) || calls != 1 {
			t.Errorf("err = %v, calls = %d; want the busy error after one call", err, calls)
		}
	})
}
