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

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/spf13/pflag"

	"github.com/sre-zone/acapa/internal/config"
	"github.com/sre-zone/acapa/internal/store"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestServeProcessesAQueuedCaptureOnStartup(t *testing.T) {
	addr := freeAddr(t)
	dir := t.TempDir()
	uploads := filepath.Join(dir, "uploads")
	for _, d := range []string{uploads, filepath.Join(dir, "tmp")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	frame := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 80),
		gopacket.Payload([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")))
	var pcap bytes.Buffer
	w := pcapgo.NewWriter(&pcap)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC), CaptureLength: len(frame), Length: len(frame)}, frame); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(context.Background(), filepath.Join(dir, "acapa.db"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := st.CreateCapture(context.Background(), store.NewCapture{Name: "queued.pcap", Filename: "queued.pcap", Size: int64(pcap.Len()), SHA256: "x", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(uploads, strconv.FormatInt(c.ID, 10)), pcap.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	st.Close()

	flags := pflag.NewFlagSet("serve", pflag.ContinueOnError)
	flags.String("addr", "", "")
	flags.String("data-dir", "", "")
	flags.String("max-upload-size", "", "")
	if err := flags.Set("addr", addr); err != nil {
		t.Fatal(err)
	}
	if err := flags.Set("data-dir", dir); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runServe(ctx, config.New(), flags, "") }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("runServe returned %v", err)
		}
	}()

	base := "http://" + addr + "/api/v1/captures/" + strconv.FormatInt(c.ID, 10)
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := http.Get(base)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			var got struct {
				Status      string `json:"status"`
				PacketCount int64  `json:"packet_count"`
				Error       string `json:"error"`
			}
			if resp.StatusCode == http.StatusOK && json.Unmarshal(body, &got) == nil && got.Status == "completed" {
				if got.PacketCount != 1 {
					t.Errorf("packet_count = %d, want 1", got.PacketCount)
				}
				return
			}
			if got.Status == "failed" {
				t.Fatalf("queued capture failed: %s", got.Error)
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the queued capture was not parsed after the server started")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
