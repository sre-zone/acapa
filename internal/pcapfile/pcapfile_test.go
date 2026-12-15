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

package pcapfile

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/testpackets"
)

// base is on a microsecond boundary so that microsecond files round-trip it exactly.
var base = time.Date(2026, 7, 29, 11, 58, 42, 123456000, time.UTC)

// samples returns three Ethernet frames: TCP over IPv4, ARP, and UDP over IPv6.
func samples() [][]byte {
	return [][]byte{
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(1234, 80), gopacket.Payload([]byte("hello"))),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi"))),
	}
}

func captureInfo(i int, data []byte) gopacket.CaptureInfo {
	return gopacket.CaptureInfo{Timestamp: base.Add(time.Duration(i) * time.Second), CaptureLength: len(data), Length: len(data)}
}

func writePcap(t *testing.T, newWriter func(io.Writer) *pcapgo.Writer, packets [][]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "capture.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := newWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for i, data := range packets {
		if err := w.WritePacket(captureInfo(i, data), data); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func writePcapng(t *testing.T, packets []gopacket.CaptureInfo, data [][]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "capture.pcapng")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w, err := pcapgo.NewNgWriter(f, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	for i := range data {
		if err := w.WritePacket(packets[i], data[i]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// readAll reads every packet of a file and returns copies of them together with the reader.
func readAll(t *testing.T, path string) ([]*Packet, *Reader) {
	t.Helper()
	r, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { r.Close() })
	var out []*Packet
	for {
		p, err := r.Read()
		if errors.Is(err, io.EOF) {
			return out, r
		}
		if err != nil {
			t.Fatalf("Read packet %d: %v", len(out)+1, err)
		}
		p.Data = append([]byte(nil), p.Data...)
		out = append(out, p)
	}
}

func TestSniff(t *testing.T) {
	cases := []struct {
		name string
		head []byte
		want Format
		bad  bool
	}{
		{"pcapng", []byte{0x0a, 0x0d, 0x0d, 0x0a}, PCAPNG, false},
		{"pcap, microseconds, little-endian file", []byte{0xd4, 0xc3, 0xb2, 0xa1}, PCAP, false},
		{"pcap, microseconds, big-endian file", []byte{0xa1, 0xb2, 0xc3, 0xd4}, PCAP, false},
		{"pcap, nanoseconds, little-endian file", []byte{0x4d, 0x3c, 0xb2, 0xa1}, PCAP, false},
		{"pcap, nanoseconds, big-endian file", []byte{0xa1, 0xb2, 0x3c, 0x4d}, PCAP, false},
		{"gzip", []byte{0x1f, 0x8b, 0x08, 0x00}, "", true},
		{"text", []byte("HTTP"), "", true},
	}
	for _, c := range cases {
		got, err := Sniff(c.head)
		if c.bad {
			if !errors.Is(err, ErrUnsupportedFormat) {
				t.Errorf("%s: Sniff error = %v, want ErrUnsupportedFormat", c.name, err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%s: Sniff = %q, %v; want %q", c.name, got, err, c.want)
		}
	}
	if _, err := Sniff([]byte{0x0a}); !errors.Is(err, ErrUnsupportedFormat) {
		t.Errorf("Sniff of a 1-byte header error = %v, want ErrUnsupportedFormat", err)
	}
}

func TestOpenReadsPcap(t *testing.T) {
	packets := samples()
	writers := map[string]func(io.Writer) *pcapgo.Writer{"microseconds": pcapgo.NewWriter, "nanoseconds": pcapgo.NewWriterNanos}
	for name, newWriter := range writers {
		path := writePcap(t, newWriter, packets)
		got, r := readAll(t, path)
		if r.Format() != PCAP || r.LinkType() != layers.LinkTypeEthernet {
			t.Errorf("%s: format = %q, link type = %d; want pcap and Ethernet", name, r.Format(), r.LinkType())
		}
		if info, err := os.Stat(path); err != nil || r.Size() != info.Size() {
			t.Errorf("%s: Size = %d, %v; want the file size", name, r.Size(), err)
		}
		if len(got) != len(packets) {
			t.Fatalf("%s: read %d packets, want %d", name, len(got), len(packets))
		}
		for i, p := range got {
			if p.Seq != int64(i+1) || !bytes.Equal(p.Data, packets[i]) || p.LinkType != layers.LinkTypeEthernet {
				t.Errorf("%s: packet %d = seq %d, %d bytes, link type %d", name, i+1, p.Seq, len(p.Data), p.LinkType)
			}
			if p.CapLen != len(packets[i]) || p.WireLen != len(packets[i]) {
				t.Errorf("%s: packet %d lengths = %d captured of %d; want %d of %d", name, i+1, p.CapLen, p.WireLen, len(packets[i]), len(packets[i]))
			}
			if want := base.Add(time.Duration(i) * time.Second); !p.Timestamp.Equal(want) {
				t.Errorf("%s: packet %d timestamp = %v, want %v", name, i+1, p.Timestamp, want)
			}
		}
		if r.BytesRead() != r.Size() {
			t.Errorf("%s: BytesRead = %d after the last packet, want %d", name, r.BytesRead(), r.Size())
		}
		if _, err := r.Read(); !errors.Is(err, io.EOF) {
			t.Errorf("%s: Read after the last packet = %v, want io.EOF", name, err)
		}
	}
}

func TestOpenReadsPcapng(t *testing.T) {
	packets := samples()
	infos := make([]gopacket.CaptureInfo, len(packets))
	for i, data := range packets {
		infos[i] = captureInfo(i, data)
	}
	got, r := readAll(t, writePcapng(t, infos, packets))
	if r.Format() != PCAPNG || r.LinkType() != layers.LinkTypeEthernet {
		t.Errorf("format = %q, link type = %d; want pcapng and Ethernet", r.Format(), r.LinkType())
	}
	if len(got) != len(packets) {
		t.Fatalf("read %d packets, want %d", len(got), len(packets))
	}
	for i, p := range got {
		if p.Seq != int64(i+1) || !bytes.Equal(p.Data, packets[i]) || p.CapLen != len(packets[i]) || p.WireLen != len(packets[i]) {
			t.Errorf("packet %d = seq %d, %d bytes, %d of %d", i+1, p.Seq, len(p.Data), p.CapLen, p.WireLen)
		}
		if want := base.Add(time.Duration(i) * time.Second); !p.Timestamp.Equal(want) {
			t.Errorf("packet %d timestamp = %v, want %v", i+1, p.Timestamp, want)
		}
	}
	if r.BytesRead() != r.Size() {
		t.Errorf("BytesRead = %d after the last packet, want %d", r.BytesRead(), r.Size())
	}
	if _, err := r.Read(); !errors.Is(err, io.EOF) {
		t.Errorf("Read after the last packet = %v, want io.EOF", err)
	}
}

func TestOpenReadsFileWithoutPackets(t *testing.T) {
	for name, path := range map[string]string{
		"pcap":   writePcap(t, pcapgo.NewWriter, nil),
		"pcapng": writePcapng(t, nil, nil),
	} {
		got, r := readAll(t, path)
		if len(got) != 0 || r.LinkType() != layers.LinkTypeEthernet {
			t.Errorf("%s without packets: read %d packets, link type %d", name, len(got), r.LinkType())
		}
	}
}
