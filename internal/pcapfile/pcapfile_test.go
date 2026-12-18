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
	"encoding/binary"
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
		{"snoop", []byte{'s', 'n', 'o', 'o', 'p', 0, 0, 0}, SNOOP, false},
		{"truncated snoop magic", []byte("snoop"), "", true},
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

func encodeSnoop(t *testing.T, version, datalink uint32, records [][]byte, times []time.Time, origLens []int, inclLens []int, pad int) []byte {
	t.Helper()
	var b bytes.Buffer
	b.Write([]byte{'s', 'n', 'o', 'o', 'p', 0, 0, 0})
	for _, v := range []uint32{version, datalink} {
		var tmp [4]byte
		binary.BigEndian.PutUint32(tmp[:], v)
		b.Write(tmp[:])
	}
	for i, data := range records {
		orig := len(data)
		if origLens != nil {
			orig = origLens[i]
		}
		incl := len(data)
		if inclLens != nil {
			incl = inclLens[i]
		}
		payload := len(data) + pad
		var hdr [24]byte
		binary.BigEndian.PutUint32(hdr[0:4], uint32(orig))
		binary.BigEndian.PutUint32(hdr[4:8], uint32(incl))
		binary.BigEndian.PutUint32(hdr[8:12], uint32(24+payload))
		when := base.Add(time.Duration(i) * time.Second)
		if times != nil {
			when = times[i]
		}
		binary.BigEndian.PutUint32(hdr[12:16], uint32(when.Unix()))
		binary.BigEndian.PutUint32(hdr[16:20], uint32(when.Nanosecond()/1000))
		binary.BigEndian.PutUint32(hdr[20:24], 0)
		b.Write(hdr[:])
		b.Write(data)
		if pad > 0 {
			b.Write(make([]byte, pad))
		}
	}
	return b.Bytes()
}

func writeSnoopFile(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "capture.snoop")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestOpenReadsSnoop(t *testing.T) {
	packets := samples()
	origLens := make([]int, len(packets))
	for i, data := range packets {
		origLens[i] = len(data) + 10
	}
	path := writeSnoopFile(t, encodeSnoop(t, 2, 4, packets, nil, origLens, nil, 2))
	got, r := readAll(t, path)
	if r.Format() != SNOOP || r.LinkType() != layers.LinkTypeEthernet {
		t.Errorf("format = %q, link type = %d; want snoop and Ethernet", r.Format(), r.LinkType())
	}
	if len(got) != len(packets) {
		t.Fatalf("read %d packets, want %d", len(got), len(packets))
	}
	for i, p := range got {
		if p.Seq != int64(i+1) || !bytes.Equal(p.Data, packets[i]) || p.LinkType != layers.LinkTypeEthernet {
			t.Errorf("packet %d = seq %d, %d bytes, link type %d", i+1, p.Seq, len(p.Data), p.LinkType)
		}
		if p.CapLen != len(packets[i]) || p.WireLen != origLens[i] {
			t.Errorf("packet %d lengths = %d captured of %d; want %d of %d", i+1, p.CapLen, p.WireLen, len(packets[i]), origLens[i])
		}
		if want := base.Add(time.Duration(i) * time.Second); !p.Timestamp.Equal(want) {
			t.Errorf("packet %d timestamp = %v, want %v", i+1, p.Timestamp, want)
		}
	}
	if r.BytesRead() != r.Size() || r.Size() != int64(len(encodeSnoop(t, 2, 4, packets, nil, origLens, nil, 2))) {
		t.Errorf("BytesRead = %d, Size = %d", r.BytesRead(), r.Size())
	}
	if _, err := r.Read(); !errors.Is(err, io.EOF) {
		t.Errorf("Read after last snoop packet = %v, want io.EOF", err)
	}
}

func TestSnoopDatalinksAndCaps(t *testing.T) {
	packets := samples()
	for datalink, want := range map[uint32]layers.LinkType{
		0: layers.LinkTypeEthernet,
		2: layers.LinkTypeTokenRing,
		4: layers.LinkTypeEthernet,
		5: layers.LinkTypeC_HDLC,
		8: layers.LinkTypeFDDI,
	} {
		path := writeSnoopFile(t, encodeSnoop(t, 2, datalink, nil, nil, nil, nil, 0))
		r, err := Open(path)
		if err != nil {
			t.Fatalf("Open snoop datalink %d: %v", datalink, err)
		}
		if r.LinkType() != want {
			t.Errorf("snoop datalink %d link type = %d, want %d", datalink, r.LinkType(), want)
		}
		r.Close()
	}
	clipped := encodeSnoop(t, 2, 4, packets[:1], nil, nil, []int{10}, 0)
	got, _ := readAll(t, writeSnoopFile(t, clipped))
	if len(got) != 1 || len(got[0].Data) != 10 || got[0].CapLen != 10 || got[0].WireLen != len(packets[0]) {
		t.Errorf("incl_len clipping = %+v", got)
	}
	if !bytes.Equal(got[0].Data, packets[0][:10]) {
		t.Errorf("clipped data = %x", got[0].Data)
	}
	empty, r := readAll(t, writeSnoopFile(t, encodeSnoop(t, 2, 4, nil, nil, nil, nil, 0)))
	if len(empty) != 0 || r.Format() != SNOOP || r.BytesRead() != 16 || r.Size() != 16 {
		t.Errorf("empty snoop = %d packets, bytes %d/%d", len(empty), r.BytesRead(), r.Size())
	}
}

func TestSnoopRecordDataEOFIsError(t *testing.T) {
	rec := make([]byte, 24)
	binary.BigEndian.PutUint32(rec[0:4], 100)
	binary.BigEndian.PutUint32(rec[4:8], 100)
	binary.BigEndian.PutUint32(rec[8:12], 124)
	sr := &snoopReader{r: &countingReader{r: bytes.NewReader(rec)}, size: 1 << 20, linkType: layers.LinkTypeEthernet}
	if _, _, _, err := sr.read(); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("snoop truncated data error = %v, want non-EOF error", err)
	}
}

func TestSnoopMalformed(t *testing.T) {
	frame := samples()[0]
	valid := encodeSnoop(t, 2, 4, [][]byte{frame}, nil, nil, nil, 0)
	truncHeader := append([]byte(nil), valid[:12]...)
	badMagic := append([]byte(nil), valid...)
	badMagic[0] = 'x'
	badVersion := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(badVersion[8:12], 1)
	badDatalink := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(badDatalink[12:16], 99)
	shortRecord := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(shortRecord[16+8:16+12], 10)
	bigRecord := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(bigRecord[16+8:16+12], uint32(24+len(frame)+1000))
	hugeRecord := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(hugeRecord[16+8:16+12], uint32(maxSnoopPayload+100))
	truncData := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(truncData[16+8:16+12], uint32(24+len(frame)+5))
	truncRecord := append([]byte(nil), valid[:16+10]...)
	inclTooBig := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(inclTooBig[16+4:16+8], uint32(len(frame)+5))
	badUsec := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(badUsec[16+16:16+20], 1_000_000)
	for name, content := range map[string][]byte{
		"truncated header":     truncHeader,
		"bad magic":            badMagic,
		"bad version":          badVersion,
		"bad datalink":         badDatalink,
		"short record":         shortRecord,
		"oversized record":     bigRecord,
		"huge record":          hugeRecord,
		"truncated data":       truncData,
		"truncated record":     truncRecord,
		"included too large":   inclTooBig,
		"microseconds too big": badUsec,
	} {
		path := writeSnoopFile(t, content)
		r, err := Open(path)
		if err == nil {
			_, err = r.Read()
			if err == nil {
				r.Close()
				t.Errorf("%s: expected an error", name)
				continue
			}
			if errors.Is(err, io.EOF) {
				t.Errorf("%s: error = %v, want non-EOF corruption error", name, err)
			}
			if _, next := r.Read(); !errors.Is(next, io.EOF) {
				t.Errorf("%s: Read after failure = %v, want io.EOF", name, next)
			}
			r.Close()
		}
		if err == nil {
			t.Errorf("%s: expected either Open or Read error", name)
		}
	}
}
