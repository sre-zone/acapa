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

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcapgo"
)

const (
	pcapHeaderLen   = 24
	recordHeaderLen = 16
	// maxRecordCapture is the longest record gopacket's reader takes unless the file declares a longer snap length.
	maxRecordCapture = 262144
	maxRecordLength  = 1 << 20
	// A record that follows a damaged one lies within these many seconds of the last packet read.
	resyncPast   = 86400
	resyncFuture = 30 * 86400
)

// How far a parse goes to find the record that follows a damaged one.
var (
	resyncWindow = int64(8 << 20)  // bytes scanned behind one damaged record
	resyncBudget = int64(32 << 20) // bytes scanned behind all damaged records of a file
	maxResyncs   = 16              // damaged records one file may have
)

// Skip is a byte range of a pcap file that is not made of packet records. Whatever packets it once held are missing from the
// results.
type Skip struct {
	Packet int64  // number the first unreadable record would have had
	Offset int64  // file offset where the range starts
	Bytes  int64  // length of the range
	Length uint32 // capture length the first 16 bytes of the range declare
}

// Skips lists the byte ranges of a pcap file that were not read as packet records, in file order.
func (r *Reader) Skips() []Skip {
	return r.skips
}

// initPcap keeps what reading on behind a damaged record needs: the file header, to replay it, the layout of a record, and
// where the first one starts.
func (r *Reader) initPcap() error {
	r.header = make([]byte, pcapHeaderLen)
	if _, err := r.file.ReadAt(r.header, 0); err != nil {
		return fmt.Errorf("read %s header: %w", PCAP, err)
	}
	r.resolution = 1e6
	switch binary.BigEndian.Uint32(r.header) {
	case 0xd4c3b2a1:
		r.order = binary.LittleEndian
	case 0xa1b2c3d4:
		r.order = binary.BigEndian
	case 0x4d3cb2a1:
		r.order, r.resolution = binary.LittleEndian, 1e9
	default:
		r.order, r.resolution = binary.BigEndian, 1e9
	}
	r.maxCapture = min(max(r.order.Uint32(r.header[16:20]), maxRecordCapture), maxRecordLength)
	r.offset = pcapHeaderLen
	return nil
}

// readPcap returns the next record of a pcap file. A record header that cannot be right has left the reader misaligned: the
// bytes behind a record that was damaged or dropped, or that belong to another capture joined into the same file, are not
// where the next record starts. The rest of such a file is usually intact, so it is scanned for the next record that is
// plausible, as PacketLens does, and what lies in between is listed by Skips.
func (r *Reader) readPcap() ([]byte, gopacket.CaptureInfo, error) {
	data, ci, err := r.pcap.ZeroCopyReadPacketData()
	switch {
	case errors.Is(err, io.EOF):
		return nil, ci, io.EOF
	case err != nil:
		return r.damagedRecord(err)
	}
	r.afterRecord(r.offset, data, ci)
	return data, ci, nil
}

// damagedRecord handles the record at the current offset, which the pcap reader rejected. It says where a file that is cut
// ends, and otherwise resumes at the next record that is intact.
func (r *Reader) damagedRecord(cause error) ([]byte, gopacket.CaptureInfo, error) {
	at := r.offset
	var header [recordHeaderLen]byte
	n, err := r.file.ReadAt(header[:], at)
	if n < recordHeaderLen {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, gopacket.CaptureInfo{}, fmt.Errorf("read packet %d at file offset %d: the file ends inside the record header, %d of %d bytes; the capture is cut",
				r.seq+1, at, n, recordHeaderLen)
		}
		return nil, gopacket.CaptureInfo{}, fmt.Errorf("read packet %d at file offset %d: %w", r.seq+1, at, err)
	}
	caplen, length := r.order.Uint32(header[8:12]), r.order.Uint32(header[12:16])
	if r.saneRecord(header[:]) {
		if errors.Is(cause, io.ErrUnexpectedEOF) {
			return nil, gopacket.CaptureInfo{}, fmt.Errorf("read packet %d at file offset %d: the file ends inside the record, %d of %d bytes; the capture is cut",
				r.seq+1, at, r.size-at-recordHeaderLen, caplen)
		}
		return nil, gopacket.CaptureInfo{}, fmt.Errorf("read packet %d at file offset %d: %w", r.seq+1, at, cause)
	}
	next := int64(-1)
	if len(r.skips) < maxResyncs {
		next = r.findRecord(at + 1)
	}
	if next < 0 {
		return nil, gopacket.CaptureInfo{}, fmt.Errorf("read packet %d at file offset %d: not a packet record (capture length %d, packet length %d) and no further record was found; the file is damaged",
			r.seq+1, at, caplen, length)
	}
	if err := r.resumePcap(next); err != nil {
		return nil, gopacket.CaptureInfo{}, err
	}
	r.skips = append(r.skips, Skip{Packet: r.seq + 1, Offset: at, Bytes: next - at, Length: caplen})
	data, ci, err := r.pcap.ZeroCopyReadPacketData()
	if err != nil {
		return nil, ci, fmt.Errorf("read packet %d at file offset %d: %w", r.seq+1, next, err)
	}
	r.afterRecord(next, data, ci)
	return data, ci, nil
}

// findRecord scans the file from the given offset for the start of the next record: a sane header whose record lies entirely
// in the file. Until a packet has been read there is no timestamp to compare with, so the header must then also be followed
// by another sane header or by the end of the file. It returns -1 when there is none within the window that is left.
func (r *Reader) findRecord(from int64) int64 {
	limit := min(r.size, from+min(resyncWindow, max(resyncBudget-r.scanned, 0)))
	buf := make([]byte, 64<<10)
	for start := from; start < limit; start += int64(len(buf) - recordHeaderLen + 1) {
		n, _ := r.file.ReadAt(buf, start)
		for i := 0; i+recordHeaderLen <= n && start+int64(i) < limit; i++ {
			// Once a packet has been read, its timestamp narrows a sane header down to a negligible chance of a false match, so
			// the record is taken on its own: one that is followed by another damaged record would otherwise be skipped with it.
			at := start + int64(i)
			if header := buf[i : i+recordHeaderLen]; r.plausibleRecord(at, header) && (r.seq > 0 || r.followedByRecord(at, header)) {
				r.scanned += at - from + 1
				return at
			}
		}
	}
	r.scanned += max(limit-from, 0)
	return -1
}

// plausibleRecord reports whether the record header has lengths and a timestamp that a capture writer produces, and whether
// the whole record lies in the file.
func (r *Reader) plausibleRecord(at int64, header []byte) bool {
	if !r.saneRecord(header) {
		return false
	}
	return at+recordHeaderLen+int64(r.order.Uint32(header[8:12])) <= r.size
}

// saneRecord reports whether the 16 bytes can be a record header: a capture length the reader takes, a packet length that is
// not shorter, a timestamp fraction below one second, and a time close to that of the last packet read.
func (r *Reader) saneRecord(header []byte) bool {
	ts, frac := int64(r.order.Uint32(header[0:4])), r.order.Uint32(header[4:8])
	caplen, length := r.order.Uint32(header[8:12]), r.order.Uint32(header[12:16])
	if caplen == 0 || caplen > r.maxCapture || length < caplen || length > maxRecordLength || frac >= r.resolution {
		return false
	}
	return r.seq == 0 || (ts >= int64(r.lastTS)-resyncPast && ts <= int64(r.lastTS)+resyncFuture)
}

// followedByRecord reports whether the record whose header is at the given offset ends at the end of the file or at another
// plausible record header.
func (r *Reader) followedByRecord(at int64, header []byte) bool {
	next := at + recordHeaderLen + int64(r.order.Uint32(header[8:12]))
	if next == r.size {
		return true
	}
	if next+recordHeaderLen > r.size {
		return false
	}
	var following [recordHeaderLen]byte
	if _, err := r.file.ReadAt(following[:], next); err != nil {
		return false
	}
	return r.plausibleRecord(next, following[:])
}

// resumePcap continues with the record stored at the given offset. The pcap reader takes the file header from its input and
// keeps a buffer of its own, so it is rebuilt over the file header followed by the rest of the file.
func (r *Reader) resumePcap(at int64) error {
	rest := io.NewSectionReader(r.file, at, r.size-at)
	counter := &countingReader{r: io.MultiReader(bytes.NewReader(r.header), rest)}
	pcap, err := pcapgo.NewReader(counter)
	if err != nil {
		return fmt.Errorf("resume at file offset %d: %w", at, err)
	}
	r.pcap, r.counter, r.streamAt, r.replayed = pcap, counter, at, int64(len(r.header))
	return nil
}

// afterRecord notes where the next record starts once the one at the given offset has been read.
func (r *Reader) afterRecord(at int64, data []byte, ci gopacket.CaptureInfo) {
	r.offset = at + recordHeaderLen + int64(len(data))
	r.lastTS = uint32(ci.Timestamp.Unix())
}
