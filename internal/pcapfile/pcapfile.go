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
	"fmt"
	"io"
	"os"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/model"
)

// Format names a capture file format.
type Format string

const (
	PCAP   Format = "pcap"
	PCAPNG Format = "pcapng"
	SNOOP  Format = "snoop"
)

// ErrUnsupportedFormat is returned for files that are not pcap, pcapng or snoop.
var ErrUnsupportedFormat = errors.New("unsupported capture file format")

var pcapMagics = map[uint32]bool{0xa1b2c3d4: true, 0xd4c3b2a1: true, 0xa1b23c4d: true, 0x4d3cb2a1: true}

const pcapngMagic = 0x0a0d0d0a

var snoopMagic = []byte{'s', 'n', 'o', 'o', 'p', 0, 0, 0}

// snoopDatalinks maps snoop datalink types to gopacket link types.
var snoopDatalinks = map[uint32]layers.LinkType{
	0: layers.LinkTypeEthernet,
	2: layers.LinkTypeTokenRing,
	4: layers.LinkTypeEthernet,
	5: layers.LinkTypeC_HDLC,
	8: layers.LinkTypeFDDI,
}

const maxSnoopPayload = 64 << 20

// Sniff identifies the capture format from the first bytes of a file.
func Sniff(head []byte) (Format, error) {
	if len(head) < 4 {
		return "", fmt.Errorf("%w: %d byte(s) at the start of the file, need 4", ErrUnsupportedFormat, len(head))
	}
	magic := binary.BigEndian.Uint32(head[:4])
	switch {
	case magic == pcapngMagic:
		return PCAPNG, nil
	case pcapMagics[magic]:
		return PCAP, nil
	case len(head) >= len(snoopMagic) && bytes.Equal(head[:len(snoopMagic)], snoopMagic):
		return SNOOP, nil
	}
	return "", fmt.Errorf("%w: magic % x", ErrUnsupportedFormat, head[:4])
}

// Packet is one record of a capture file. Data is valid only until the next call to Reader.Read.
type Packet struct {
	model.Frame
	Data     []byte
	LinkType layers.LinkType
}

// Reader reads the packets of a capture file in order.
type Reader struct {
	file     *os.File
	counter  *countingReader
	format   Format
	size     int64
	linkType layers.LinkType
	pcap     *pcapgo.Reader
	pcapng   *pcapgo.NgReader
	snoop    *snoopReader
	seq      int64
	failed   error

	// State of the pcap file's records, kept to find the record behind a damaged one.
	header     []byte           // the file header, replayed when reading resumes behind a damaged record
	order      binary.ByteOrder // byte order of the records
	resolution uint32           // timestamp units per second
	maxCapture uint32           // longest capture length a record can declare
	lastTS     uint32           // seconds of the timestamp of the last packet read
	offset     int64            // file offset of the next record
	streamAt   int64            // file offset the current pcap input starts at
	replayed   int64            // bytes of the file header replayed into the current pcap input
	scanned    int64            // bytes spent looking for the record behind damaged ones
	consumed   int64            // largest byte count BytesRead has reported
	skips      []Skip
}

// Open opens a capture file, identifies its format and positions it at the first packet.
func Open(path string) (*Reader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open capture file: %w", err)
	}
	r, err := open(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return r, nil
}

func open(f *os.File) (*Reader, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat capture file: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s is a directory, not a capture file", f.Name())
	}
	head := make([]byte, 8)
	n, err := io.ReadFull(f, head)
	if err != nil && n < 4 {
		return nil, fmt.Errorf("%w: cannot read the file header: %v", ErrUnsupportedFormat, err)
	}
	head = head[:n]
	format, err := Sniff(head)
	if err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("rewind capture file: %w", err)
	}
	r := &Reader{file: f, counter: &countingReader{r: f}, format: format, size: info.Size()}
	switch format {
	case PCAP:
		r.pcap, err = pcapgo.NewReader(r.counter)
		if err == nil {
			err = r.initPcap()
		}
	case PCAPNG:
		// gopacket learns the interfaces only as it reads, so the first one is read here, before the file is rewound.
		r.linkType, err = firstInterface(f)
		if err == nil {
			_, err = f.Seek(0, io.SeekStart)
		}
		if err == nil {
			r.pcapng, err = pcapgo.NewNgReader(r.counter, pcapgo.NgReaderOptions{WantMixedLinkType: true})
		}
	case SNOOP:
		r.snoop, err = newSnoopReader(r.counter, r.size)
		if err == nil {
			r.linkType = r.snoop.linkType
		}
	}
	if err != nil {
		return nil, fmt.Errorf("read %s header: %w", format, err)
	}
	return r, nil
}

// Format returns the capture format of the file.
func (r *Reader) Format() Format {
	return r.format
}

// LinkType returns the link type of the file's first interface.
func (r *Reader) LinkType() layers.LinkType {
	if r.pcap != nil {
		return r.pcap.LinkType()
	}
	if r.snoop != nil {
		return r.snoop.linkType
	}
	if r.linkType != 0 {
		return r.linkType
	}
	// With mixed link types allowed, the pcapng reader leaves its own link type unset; ask the interface instead.
	iface, err := r.pcapng.Interface(0)
	if err != nil {
		return 0
	}
	return iface.LinkType
}

// Size returns the size of the file in bytes.
func (r *Reader) Size() int64 {
	return r.size
}

// BytesRead returns how many bytes of the file have been consumed so far. gopacket's readers buffer ahead, so the count can
// lead the real position by a few kilobytes. It never decreases and never passes the end of the file; the bytes behind a
// damaged record count once reading has resumed past them.
func (r *Reader) BytesRead() int64 {
	n := r.counter.n
	if r.replayed > 0 {
		n = min(r.size, r.streamAt+n-r.replayed)
	}
	r.consumed = max(r.consumed, n)
	return r.consumed
}

// firstInterface reads the link type of the first interface a pcapng file describes, which gopacket knows only after reading; no interface yields 0.
func firstInterface(f *os.File) (layers.LinkType, error) {
	head := make([]byte, 12)
	if _, err := io.ReadFull(f, head); err != nil {
		return 0, fmt.Errorf("section header: %w", err)
	}
	var order binary.ByteOrder = binary.BigEndian
	if binary.BigEndian.Uint32(head[8:12]) != 0x1a2b3c4d {
		order = binary.LittleEndian
	}
	block := make([]byte, 12)
	if _, err := f.Seek(int64(order.Uint32(head[4:8])), io.SeekStart); err != nil {
		return 0, fmt.Errorf("section header: %w", err)
	}
	if _, err := io.ReadFull(f, block); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil
		}
		return 0, fmt.Errorf("interface description: %w", err)
	}
	if order.Uint32(block[:4]) != 1 {
		return 0, nil
	}
	return layers.LinkType(order.Uint16(block[8:10])), nil
}

// Read returns the next packet. It returns io.EOF after the last one, and another error when the file is damaged; after that the
// reader is exhausted and returns io.EOF. A pcap file with a damaged record part-way is read on from the next intact record,
// and Skips lists what was left out.
func (r *Reader) Read() (*Packet, error) {
	if r.failed != nil {
		return nil, io.EOF
	}
	p := new(Packet)
	var ci gopacket.CaptureInfo
	var err error
	switch {
	case r.pcap != nil:
		p.Data, ci, err = r.readPcap()
		p.LinkType = r.pcap.LinkType()
	case r.pcapng != nil:
		p.Data, ci, err = r.pcapng.ZeroCopyReadPacketData()
		p.LinkType = r.LinkType()
		// With mixed link types allowed, each packet carries its own link type in the capture info.
		if len(ci.AncillaryData) > 0 {
			if lt, ok := ci.AncillaryData[0].(layers.LinkType); ok {
				p.LinkType = lt
			}
		}
	case r.snoop != nil:
		var lt layers.LinkType
		p.Data, ci, lt, err = r.snoop.read()
		p.LinkType = lt
	default:
		err = io.EOF
	}
	if errors.Is(err, io.EOF) {
		return nil, io.EOF
	}
	if err != nil {
		r.failed = fmt.Errorf("read packet %d: %w", r.seq+1, err)
		return nil, r.failed
	}
	r.seq++
	p.Seq = r.seq
	p.Timestamp = ci.Timestamp
	p.CapLen = ci.CaptureLength
	p.WireLen = ci.Length
	return p, nil
}

// Close releases the file.
func (r *Reader) Close() error {
	return r.file.Close()
}

// countingReader counts the bytes read through it. gopacket's readers buffer ahead, so the count can lead the real position by a few kilobytes.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

type snoopReader struct {
	r        *countingReader
	size     int64
	linkType layers.LinkType
}

func newSnoopReader(r *countingReader, size int64) (*snoopReader, error) {
	head := make([]byte, 16)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, fmt.Errorf("snoop header: %w", err)
	}
	if !bytes.Equal(head[:8], snoopMagic) {
		return nil, fmt.Errorf("%w: invalid snoop magic", ErrUnsupportedFormat)
	}
	version := binary.BigEndian.Uint32(head[8:12])
	if version != 2 {
		return nil, fmt.Errorf("unsupported snoop version %d: want 2", version)
	}
	datalink := binary.BigEndian.Uint32(head[12:16])
	linkType, ok := snoopDatalinks[datalink]
	if !ok {
		return nil, fmt.Errorf("unsupported snoop datalink type %d", datalink)
	}
	return &snoopReader{r: r, size: size, linkType: linkType}, nil
}

func (s *snoopReader) read() ([]byte, gopacket.CaptureInfo, layers.LinkType, error) {
	rec := make([]byte, 24)
	n, err := io.ReadFull(s.r, rec)
	if errors.Is(err, io.EOF) && n == 0 {
		return nil, gopacket.CaptureInfo{}, 0, io.EOF
	}
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, gopacket.CaptureInfo{}, 0, fmt.Errorf("snoop record header: %w", err)
	}
	origLen := binary.BigEndian.Uint32(rec[0:4])
	inclLen := binary.BigEndian.Uint32(rec[4:8])
	recLen := binary.BigEndian.Uint32(rec[8:12])
	sec := binary.BigEndian.Uint32(rec[12:16])
	usec := binary.BigEndian.Uint32(rec[16:20])
	if recLen < 24 {
		return nil, gopacket.CaptureInfo{}, 0, fmt.Errorf("snoop record length %d is shorter than its 24-byte header", recLen)
	}
	payloadLen := int64(recLen - 24)
	if payloadLen > maxSnoopPayload {
		return nil, gopacket.CaptureInfo{}, 0, fmt.Errorf("snoop record payload %d exceeds %d bytes", payloadLen, maxSnoopPayload)
	}
	if payloadLen > s.size-s.r.n {
		return nil, gopacket.CaptureInfo{}, 0, fmt.Errorf("snoop record payload %d exceeds remaining file size", payloadLen)
	}
	if int64(inclLen) > payloadLen {
		return nil, gopacket.CaptureInfo{}, 0, fmt.Errorf("snoop included length %d exceeds record payload %d", inclLen, payloadLen)
	}
	if usec >= 1_000_000 {
		return nil, gopacket.CaptureInfo{}, 0, fmt.Errorf("snoop timestamp microseconds %d out of range", usec)
	}
	dataLen := int64(inclLen)
	data := make([]byte, dataLen)
	if _, err := io.ReadFull(s.r, data); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, gopacket.CaptureInfo{}, 0, fmt.Errorf("snoop record data: %w", err)
	}
	if skip := payloadLen - dataLen; skip > 0 {
		if _, err := io.CopyN(io.Discard, s.r, skip); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, gopacket.CaptureInfo{}, 0, fmt.Errorf("snoop record padding: %w", err)
		}
	}
	ci := gopacket.CaptureInfo{
		Timestamp:     time.Unix(int64(sec), int64(usec)*1000).UTC(),
		CaptureLength: len(data),
		Length:        int(origLen),
	}
	return data, ci, s.linkType, nil
}
