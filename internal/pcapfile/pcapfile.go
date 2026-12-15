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
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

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
)

// ErrUnsupportedFormat is returned for files that are neither pcap nor pcapng.
var ErrUnsupportedFormat = errors.New("unsupported capture file format")

var pcapMagics = map[uint32]bool{0xa1b2c3d4: true, 0xd4c3b2a1: true, 0xa1b23c4d: true, 0x4d3cb2a1: true}

const pcapngMagic = 0x0a0d0d0a

// Sniff identifies the capture format from the first four bytes of a file.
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
	seq      int64
	failed   error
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
	head := make([]byte, 4)
	if _, err := io.ReadFull(f, head); err != nil {
		return nil, fmt.Errorf("%w: cannot read the file header: %v", ErrUnsupportedFormat, err)
	}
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
	case PCAPNG:
		// gopacket learns the interfaces only as it reads, so the first one is read here, before the file is rewound.
		r.linkType, err = firstInterface(f)
		if err == nil {
			_, err = f.Seek(0, io.SeekStart)
		}
		if err == nil {
			r.pcapng, err = pcapgo.NewNgReader(r.counter, pcapgo.NgReaderOptions{WantMixedLinkType: true})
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

// BytesRead returns how many bytes of the file have been consumed so far.
func (r *Reader) BytesRead() int64 {
	return r.counter.n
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

// Read returns the next packet. It returns io.EOF after the last one, and another error when the file is damaged; after that the reader is exhausted and returns io.EOF.
func (r *Reader) Read() (*Packet, error) {
	if r.failed != nil {
		return nil, io.EOF
	}
	p := new(Packet)
	var ci gopacket.CaptureInfo
	var err error
	if r.pcap != nil {
		p.Data, ci, err = r.pcap.ZeroCopyReadPacketData()
		p.LinkType = r.pcap.LinkType()
	} else {
		p.Data, ci, err = r.pcapng.ZeroCopyReadPacketData()
		p.LinkType = r.LinkType()
		// With mixed link types allowed, each packet carries its own link type in the capture info.
		if len(ci.AncillaryData) > 0 {
			if lt, ok := ci.AncillaryData[0].(layers.LinkType); ok {
				p.LinkType = lt
			}
		}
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
