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

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestOpenReadsPcapngWithMixedLinkTypes(t *testing.T) {
	ethernet := samples()[0]
	raw := testpackets.Build(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(1, 2))
	path := filepath.Join(t.TempDir(), "mixed.pcapng")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w, err := pcapgo.NewNgWriter(f, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	rawID, err := w.AddInterface(pcapgo.NgInterface{Name: "raw", LinkType: layers.LinkType(101), TimestampResolution: 9})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WritePacket(captureInfo(0, ethernet), ethernet); err != nil {
		t.Fatal(err)
	}
	rawInfo := captureInfo(1, raw)
	rawInfo.InterfaceIndex = rawID
	if err := w.WritePacket(rawInfo, raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	got, r := readAll(t, path)
	if r.LinkType() != layers.LinkTypeEthernet {
		t.Errorf("LinkType = %d, want the first interface's Ethernet", r.LinkType())
	}
	if len(got) != 2 || got[0].LinkType != layers.LinkTypeEthernet || got[1].LinkType != layers.LinkType(101) {
		t.Errorf("link types = %v, want Ethernet then 101 (raw IP), one per packet", linkTypes(got))
	}
	if len(got) == 2 && !bytes.Equal(got[1].Data, raw) {
		t.Error("the raw IP packet was read back with different bytes")
	}
}

func linkTypes(ps []*Packet) []layers.LinkType {
	var out []layers.LinkType
	for _, p := range ps {
		out = append(out, p.LinkType)
	}
	return out
}

func TestOpenKeepsCapturedAndOriginalLengths(t *testing.T) {
	full := samples()[0]
	short := full[:40]
	path := filepath.Join(t.TempDir(), "snaplen.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriterNanos(f)
	if err := w.WriteFileHeader(40, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	ci := captureInfo(0, full)
	ci.CaptureLength = len(short)
	if err := w.WritePacket(ci, short); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	got, _ := readAll(t, path)
	if len(got) != 1 {
		t.Fatalf("read %d packets, want 1", len(got))
	}
	if got[0].CapLen != 40 || got[0].WireLen != len(full) || len(got[0].Data) != 40 {
		t.Errorf("lengths = %d captured of %d with %d bytes of data; want 40 of %d with 40 bytes", got[0].CapLen, got[0].WireLen, len(got[0].Data), len(full))
	}
}

func TestOpenReadsBigEndianPcap(t *testing.T) {
	ip := testpackets.Build(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(1, 2))
	head := []byte{0xa1, 0xb2, 0xc3, 0xd4, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 101}
	record := binary.BigEndian.AppendUint32(nil, uint32(base.Unix()))
	record = binary.BigEndian.AppendUint32(record, 123456)
	record = binary.BigEndian.AppendUint32(record, uint32(len(ip)))
	record = binary.BigEndian.AppendUint32(record, uint32(len(ip)))
	path := filepath.Join(t.TempDir(), "big-endian.pcap")
	if err := os.WriteFile(path, append(append([]byte{}, head...), append(record, ip...)...), 0o644); err != nil {
		t.Fatal(err)
	}

	got, r := readAll(t, path)
	if r.Format() != PCAP || r.LinkType() != layers.LinkType(101) {
		t.Errorf("format = %q, link type = %d; want pcap and 101", r.Format(), r.LinkType())
	}
	if len(got) != 1 || !bytes.Equal(got[0].Data, ip) || !got[0].Timestamp.Equal(base) {
		t.Errorf("packet = %d read, data equal %v, timestamp %v; want one equal packet at %v", len(got), len(got) == 1 && bytes.Equal(got[0].Data, ip), got[0].Timestamp, base)
	}
}

func TestOpenReportsDamagedFiles(t *testing.T) {
	packets := samples()
	infos := make([]gopacket.CaptureInfo, len(packets))
	for i, data := range packets {
		infos[i] = captureInfo(i, data)
	}
	files := map[string]string{
		"pcap":   writePcap(t, pcapgo.NewWriterNanos, packets),
		"pcapng": writePcapng(t, infos, packets),
	}
	for name, path := range files {
		full, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		cut := filepath.Join(filepath.Dir(path), "damaged."+name)
		if err := os.WriteFile(cut, full[:len(full)-12], 0o644); err != nil {
			t.Fatal(err)
		}
		r, err := Open(cut)
		if err != nil {
			t.Fatalf("%s: Open of the damaged file: %v", name, err)
		}
		defer r.Close()
		for i := 1; i <= 2; i++ {
			if _, err := r.Read(); err != nil {
				t.Fatalf("%s: Read packet %d of the damaged file: %v", name, i, err)
			}
		}
		_, err = r.Read()
		if err == nil || errors.Is(err, io.EOF) {
			t.Errorf("%s: reading the cut-off third packet = %v, want an error other than io.EOF", name, err)
		}
		if _, err := r.Read(); !errors.Is(err, io.EOF) {
			t.Errorf("%s: Read after the error = %v, want io.EOF: the reader is exhausted", name, err)
		}
	}
}

func TestOpenKnowsThePcapngLinkTypeBeforeReading(t *testing.T) {
	packets := samples()
	infos := make([]gopacket.CaptureInfo, len(packets))
	for i, data := range packets {
		infos[i] = captureInfo(i, data)
	}
	for name, path := range map[string]string{
		"with packets":    writePcapng(t, infos, packets),
		"without packets": writePcapng(t, nil, nil),
	} {
		r, err := Open(path)
		if err != nil {
			t.Fatalf("%s: Open: %v", name, err)
		}
		t.Cleanup(func() { r.Close() })
		if r.LinkType() != layers.LinkTypeEthernet {
			t.Errorf("%s: LinkType() before the first Read = %d, want Ethernet", name, r.LinkType())
		}
	}
}

func TestOpenReadsBigEndianPcapng(t *testing.T) {
	// pcapgo's writer only produces little-endian files, so this one is written by hand.
	var b bytes.Buffer
	for _, v := range []uint32{0x0a0d0d0a, 28, 0x1a2b3c4d} { // section header block: type, total length, byte-order magic
		binary.Write(&b, binary.BigEndian, v)
	}
	binary.Write(&b, binary.BigEndian, []uint16{1, 0}) // version 1.0
	binary.Write(&b, binary.BigEndian, ^uint64(0))     // section length: not specified
	binary.Write(&b, binary.BigEndian, uint32(28))     // total length, again
	for _, v := range []uint32{1, 20} {                // interface description block: type, total length
		binary.Write(&b, binary.BigEndian, v)
	}
	binary.Write(&b, binary.BigEndian, uint16(layers.LinkTypeEthernet))
	binary.Write(&b, binary.BigEndian, uint16(0))     // reserved
	binary.Write(&b, binary.BigEndian, uint32(65535)) // snaplen
	binary.Write(&b, binary.BigEndian, uint32(20))    // total length, again
	path := filepath.Join(t.TempDir(), "big-endian.pcapng")
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	r, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer r.Close()
	if r.Format() != PCAPNG || r.LinkType() != layers.LinkTypeEthernet {
		t.Errorf("format = %q, link type = %d; want pcapng and Ethernet", r.Format(), r.LinkType())
	}
	if _, err := r.Read(); !errors.Is(err, io.EOF) {
		t.Errorf("Read = %v, want io.EOF", err)
	}
}

func TestOpenStopsAfterADamagedPacket(t *testing.T) {
	packets := samples()
	infos := make([]gopacket.CaptureInfo, len(packets))
	for i, data := range packets {
		infos[i] = captureInfo(i, data)
	}
	dir := t.TempDir()

	// A pcap record that claims more bytes than the snaplen allows is rejected before its data is consumed.
	pcapBytes, err := os.ReadFile(writePcap(t, pcapgo.NewWriter, packets))
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint32(pcapBytes[24+8:24+12], 300000)
	pcapPath := filepath.Join(dir, "damaged.pcap")
	if err := os.WriteFile(pcapPath, pcapBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// A pcapng packet block that claims more bytes than it holds is skipped for the next block.
	pcapngBytes, err := os.ReadFile(writePcapng(t, infos, packets))
	if err != nil {
		t.Fatal(err)
	}
	for offset := 0; offset+8 <= len(pcapngBytes); {
		if binary.LittleEndian.Uint32(pcapngBytes[offset:]) == 6 { // enhanced packet block: its captured length is the sixth 32-bit word
			binary.LittleEndian.PutUint32(pcapngBytes[offset+20:offset+24], 100)
			break
		}
		offset += int(binary.LittleEndian.Uint32(pcapngBytes[offset+4:]))
	}
	pcapngPath := filepath.Join(dir, "damaged.pcapng")
	if err := os.WriteFile(pcapngPath, pcapngBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	for name, path := range map[string]string{"pcap": pcapPath, "pcapng": pcapngPath} {
		r, err := Open(path)
		if err != nil {
			t.Fatalf("%s: Open of the damaged file: %v", name, err)
		}
		t.Cleanup(func() { r.Close() })
		if _, err := r.Read(); err == nil || errors.Is(err, io.EOF) {
			t.Errorf("%s: reading the damaged first packet = %v, want an error other than io.EOF", name, err)
		}
		for i := 2; i <= 3; i++ {
			if p, err := r.Read(); !errors.Is(err, io.EOF) || p != nil {
				t.Errorf("%s: Read %d after the error = packet %v, %v; want io.EOF: the reader is exhausted", name, i, p, err)
			}
		}
	}
}

func TestOpenReportsBadPcapHeader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "version0.pcap")
	if err := os.WriteFile(path, append([]byte{0xa1, 0xb2, 0xc3, 0xd4}, make([]byte, 20)...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil || errors.Is(err, ErrUnsupportedFormat) {
		t.Errorf("Open of a pcap file with version 0.0 error = %v, want a header error", err)
	}
}

func TestOpenRejectsNonCaptureFiles(t *testing.T) {
	dir := t.TempDir()
	text := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(text, []byte("just text, not a capture\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty.pcap")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"text file": text, "empty file": empty} {
		if _, err := Open(path); !errors.Is(err, ErrUnsupportedFormat) {
			t.Errorf("%s: Open error = %v, want ErrUnsupportedFormat", name, err)
		}
	}
	if _, err := Open(filepath.Join(dir, "missing.pcap")); err == nil {
		t.Error("Open of a missing file succeeded, want error")
	}
	if _, err := Open(dir); err == nil || errors.Is(err, ErrUnsupportedFormat) {
		t.Errorf("Open of a directory error = %v, want an error other than ErrUnsupportedFormat", err)
	}
}
