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

package ingest_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/api"
	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
	"github.com/sre-zone/acapa/internal/testpackets"
)

// TestPerformanceRecord writes the record of spec section 14 on a synthetic pcap of one million packets: the ingest throughput, the database to pcap size ratio and the latency of the list, detail and stats endpoints. It is skipped unless ACAPA_PERF=1 because it takes minutes and writes millions of rows.
func TestPerformanceRecord(t *testing.T) {
	if os.Getenv("ACAPA_PERF") == "" {
		t.Skip("set ACAPA_PERF=1 to run the one-million-packet performance record")
	}
	const packetCount = 1_000_000
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	frame := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 80),
		gopacket.Payload([]byte("hello")))
	pcapPath := filepath.Join(e.dir, "perf.pcap")
	f, err := os.Create(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	for i := 0; i < packetCount; i++ {
		info := gopacket.CaptureInfo{Timestamp: base.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(frame), Length: len(frame)}
		if err := w.WritePacket(info, frame); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	c, err := e.st.CreateCapture(context.Background(), store.NewCapture{Name: "perf.pcap", Filename: "perf.pcap", Size: stat.Size(), SHA256: "perf", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(pcapPath, filepath.Join(e.uploads, strconv.FormatInt(c.ID, 10))); err != nil {
		t.Fatal(err)
	}

	svc := ingest.New(e.st, e.uploads, e.tmp, 1<<40)
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.Run(ctx)
	}()
	start := time.Now()
	svc.Notify()
	for {
		got, err := e.st.GetCapture(context.Background(), c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status == model.StatusFailed {
			t.Fatalf("perf capture failed: %s", got.Error)
		}
		if got.Status == model.StatusCompleted {
			break
		}
		if time.Since(start) > 20*time.Minute {
			t.Fatal("perf capture did not finish in 20 minutes")
		}
		time.Sleep(2 * time.Millisecond)
	}
	elapsed := time.Since(start)
	cancel()
	<-done
	throughput := float64(packetCount) / elapsed.Seconds()
	t.Logf("ingest: %d packets in %v = %.0f packets/s", packetCount, elapsed.Round(time.Millisecond), throughput)
	if throughput < 10000 {
		t.Errorf("ingest throughput %.0f packets/s is below the 10000 packets/s threshold of spec section 14", throughput)
	}
	layers, err := e.st.LayerStats(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	foundHTTP := false
	for _, l := range layers {
		if l.Parent == "eth/ipv4/tcp" && l.Layer == "http" && l.Packets == packetCount && l.Bytes == int64(packetCount*5) {
			foundHTTP = true
		}
	}
	if !foundHTTP {
		t.Errorf("layer facts after the perf parse do not contain http under eth/ipv4/tcp with %d packets: %+v", packetCount, layers)
	}
	hosts, err := e.st.HostStats(context.Background(), c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if hosts.Total != 2 || len(hosts.Items) != 2 || hosts.Items[0].IP != "10.0.0.1" || hosts.Items[0].PacketsTx != packetCount {
		t.Errorf("host facts after the perf parse = %+v, want 10.0.0.1 with %d sent packets", hosts, packetCount)
	}
	if len(hosts.Items) > 0 {
		t.Logf("facts: %d layer rows, %d hosts; top host %s tx %d", len(layers), hosts.Total, hosts.Items[0].IP, hosts.Items[0].PacketsTx)
	} else {
		t.Logf("facts: %d layer rows, %d hosts", len(layers), hosts.Total)
	}

	var dbBytes, walBytes int64
	if info, err := os.Stat(filepath.Join(e.dir, "acapa.db")); err == nil {
		dbBytes = info.Size()
	}
	if info, err := os.Stat(filepath.Join(e.dir, "acapa.db-wal")); err == nil {
		walBytes = info.Size()
	}
	dbTotal := dbBytes + walBytes
	t.Logf("database: acapa.db %d + wal %d = %d bytes; pcap %d bytes; ratio %.3f", dbBytes, walBytes, dbTotal, stat.Size(), float64(dbTotal)/float64(stat.Size()))

	srv := httptest.NewServer(api.New(e.st, svc).Routes())
	defer srv.Close()
	baseURL := srv.URL
	packetsPath := "/api/v1/captures/" + strconv.FormatInt(c.ID, 10) + "/packets"
	var listPage struct {
		Items []struct {
			ID int64 `json:"id"`
		} `json:"items"`
	}
	measure := func(name, path string) {
		t.Helper()
		const runs = 3
		var total time.Duration
		var out []byte
		for i := 0; i < runs; i++ {
			begin := time.Now()
			resp, err := http.Get(baseURL + path)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			out, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			total += time.Since(begin)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s %s = %d: %s", name, path, resp.StatusCode, out)
			}
		}
		t.Logf("%s: %.1f ms (average of %d)", name, float64(total)/float64(runs)/float64(time.Millisecond), runs)
		if name == "list page" {
			if err := json.Unmarshal(out, &listPage); err != nil || len(listPage.Items) != 100 {
				t.Fatalf("list page body: %v, %d items", err, len(listPage.Items))
			}
		}
	}
	measure("list page", packetsPath+"?page=5000&page_size=100")
	if len(listPage.Items) == 0 {
		t.Fatal("list page returned no packets")
	}
	measure("packet detail", "/api/v1/packets/"+strconv.FormatInt(listPage.Items[0].ID, 10))
	measure("stats protocols", "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/protocols")
	measure("stats endpoints", "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/endpoints")
	measure("stats conversations", "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/conversations")
	measure("stats timeline", "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/timeline")
}
