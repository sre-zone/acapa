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
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gopacket/gopacket/pcapgo"
)

// splicePcap writes the sample packets to a pcap file with extra bytes behind the given records: after record i (counting
// from 0) come inserts[i], and inserts[-1] go in front of the first record. A writer that drops bytes or joins several
// captures into one file leaves such holes behind. It returns the path and the offset of every record in the damaged file,
// followed by the offset of the end of the file.
func splicePcap(t *testing.T, inserts map[int][]byte) (string, []int) {
	t.Helper()
	packets := samples()
	path := writePcap(t, pcapgo.NewWriter, packets)
	full, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 0, len(full))
	out = append(out, full[:pcapHeaderLen]...)
	starts := make([]int, 0, len(packets)+1)
	orig := pcapHeaderLen
	for i, data := range packets {
		if i == 0 {
			out = append(out, inserts[-1]...)
		}
		starts = append(starts, len(out))
		end := orig + recordHeaderLen + len(data)
		out = append(out, full[orig:end]...)
		orig = end
		out = append(out, inserts[i]...)
	}
	starts = append(starts, len(out))
	out = append(out, full[orig:]...)
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
	return path, starts
}

func samePacket(got, want *Packet) bool {
	return got.Seq == want.Seq && got.Timestamp.Equal(want.Timestamp) && got.CapLen == want.CapLen && got.WireLen == want.WireLen &&
		got.LinkType == want.LinkType && bytes.Equal(got.Data, want.Data)
}

func TestOpenReadsOnPastDamagedRecords(t *testing.T) {
	// The second hole follows the record behind the first one, so that record is not followed by an intact record header.
	path, starts := splicePcap(t, map[int][]byte{0: bytes.Repeat([]byte{0xa5}, 817), 1: bytes.Repeat([]byte{0x5a}, 40)})
	intact, _ := readAll(t, writePcap(t, pcapgo.NewWriter, samples()))

	got, r := readAll(t, path)
	if len(got) != len(intact) {
		t.Fatalf("read %d packets, want the %d intact ones", len(got), len(intact))
	}
	for i := range got {
		if !samePacket(got[i], intact[i]) {
			t.Errorf("packet %d = seq %d at %v with %d bytes; want the intact packet %d at %v with %d bytes",
				i+1, got[i].Seq, got[i].Timestamp, len(got[i].Data), intact[i].Seq, intact[i].Timestamp, len(intact[i].Data))
		}
	}
	want := []Skip{
		{Packet: 2, Offset: int64(starts[1] - 817), Bytes: 817, Length: 0xa5a5a5a5},
		{Packet: 3, Offset: int64(starts[2] - 40), Bytes: 40, Length: 0x5a5a5a5a},
	}
	if skips := r.Skips(); !reflect.DeepEqual(skips, want) {
		t.Errorf("Skips = %+v, want %+v", skips, want)
	}
	if info, err := os.Stat(path); err != nil {
		t.Fatal(err)
	} else if r.BytesRead() != info.Size() {
		t.Errorf("BytesRead after the whole file = %d, want the file size %d", r.BytesRead(), info.Size())
	}
}

func TestOpenKeepsProgressMonotonicAcrossDamagedRecords(t *testing.T) {
	// A hole shorter than the reader's look-ahead makes the position step backwards unless the count is held.
	path, _ := splicePcap(t, map[int][]byte{0: bytes.Repeat([]byte{0xa5}, 50), 1: bytes.Repeat([]byte{0xa5}, 50)})
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer r.Close()
	previous := int64(0)
	for {
		if read := r.BytesRead(); read < previous || read > info.Size() {
			t.Fatalf("BytesRead = %d after %d, want a count between them and the file size %d", read, previous, info.Size())
		}
		previous = r.BytesRead()
		if _, err := r.Read(); err != nil {
			if !errors.Is(err, io.EOF) {
				t.Fatalf("Read: %v", err)
			}
			break
		}
	}
	if previous != info.Size() {
		t.Errorf("BytesRead at the end = %d, want %d", previous, info.Size())
	}
}

func TestOpenIgnoresALoneLookingRecordBeforeTheFirstPacket(t *testing.T) {
	// In front of the first record there is no timestamp to compare with, so a header that is sane on its own is not taken
	// for a record unless another one follows it.
	fake := make([]byte, 0, 64)
	fake = binary.LittleEndian.AppendUint32(fake, uint32(base.Unix()))
	fake = binary.LittleEndian.AppendUint32(fake, 123456)
	fake = binary.LittleEndian.AppendUint32(fake, 20)
	fake = binary.LittleEndian.AppendUint32(fake, 20)
	hole := append(append(bytes.Repeat([]byte{0xa5}, 10), fake...), bytes.Repeat([]byte{0xa5}, 200)...)
	path, _ := splicePcap(t, map[int][]byte{-1: hole})

	got, r := readAll(t, path)
	if len(got) != 3 {
		t.Fatalf("read %d packets, want 3", len(got))
	}
	want := []Skip{{Packet: 1, Offset: pcapHeaderLen, Bytes: int64(len(hole)), Length: binary.LittleEndian.Uint32(hole[8:12])}}
	if skips := r.Skips(); !reflect.DeepEqual(skips, want) {
		t.Errorf("Skips = %+v, want %+v", skips, want)
	}
}

func TestOpenFailsWhenDamagedRecordsLeadNowhere(t *testing.T) {
	garbage := bytes.Repeat([]byte{0xa5}, 817)
	cases := map[string]struct {
		inserts map[int][]byte
		set     func()
		read    int // packets that can be read before the reader gives up
		at      string
	}{
		"nothing follows the hole": {map[int][]byte{2: garbage}, func() {}, 3, "read packet 4 at file offset"},
		"the hole is longer than the window a record is sought in": {map[int][]byte{0: bytes.Repeat([]byte{0xa5}, 2000)},
			func() { resyncWindow = 1024 }, 1, "read packet 2 at file offset"},
		"the holes exhaust the scanning budget": {map[int][]byte{0: bytes.Repeat([]byte{0xa5}, 900), 1: bytes.Repeat([]byte{0xa5}, 900)},
			func() { resyncWindow, resyncBudget = 1024, 1500 }, 2, "read packet 3 at file offset"},
		"there are more holes than a file may have": {map[int][]byte{0: bytes.Repeat([]byte{0xa5}, 50), 1: bytes.Repeat([]byte{0xa5}, 50)},
			func() { maxResyncs = 1 }, 2, "read packet 3 at file offset"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			window, budget, resyncs := resyncWindow, resyncBudget, maxResyncs
			tc.set()
			t.Cleanup(func() { resyncWindow, resyncBudget, maxResyncs = window, budget, resyncs })
			path, _ := splicePcap(t, tc.inserts)
			r, err := Open(path)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer r.Close()
			read := 0
			_, err = r.Read()
			for err == nil {
				read++
				_, err = r.Read()
			}
			if err == nil || errors.Is(err, io.EOF) {
				t.Fatalf("Read = %v after %d packets, want an error other than io.EOF", err, read)
			}
			if read != tc.read {
				t.Errorf("read %d packets before the error, want %d", read, tc.read)
			}
			for _, want := range []string{tc.at, fmt.Sprintf("not a packet record (capture length %d, packet length %d)", 0xa5a5a5a5, 0xa5a5a5a5),
				"no further record was found"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error = %q, want it to mention %q", err, want)
				}
			}
			if _, err := r.Read(); !errors.Is(err, io.EOF) {
				t.Errorf("Read after the error = %v, want io.EOF: the reader is exhausted", err)
			}
		})
	}
}

func TestOpenReportsWhereACutFileEnds(t *testing.T) {
	packets := samples()
	full, err := os.ReadFile(writePcap(t, pcapgo.NewWriter, packets))
	if err != nil {
		t.Fatal(err)
	}
	second := pcapHeaderLen + recordHeaderLen + len(packets[0])
	cases := map[string]struct {
		data    []byte
		message string
	}{
		"inside the data": {full[:second+recordHeaderLen+10],
			fmt.Sprintf("read packet 2 at file offset %d: the file ends inside the record, 10 of %d bytes", second, len(packets[1]))},
		"inside the header": {full[:second+5],
			fmt.Sprintf("read packet 2 at file offset %d: the file ends inside the record header, 5 of 16 bytes", second)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cut.pcap")
			if err := os.WriteFile(path, tc.data, 0o644); err != nil {
				t.Fatal(err)
			}
			r, err := Open(path)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer r.Close()
			if _, err := r.Read(); err != nil {
				t.Fatalf("Read packet 1: %v", err)
			}
			if _, err := r.Read(); err == nil || errors.Is(err, io.EOF) || !strings.Contains(err.Error(), tc.message) {
				t.Errorf("Read packet 2 = %v, want an error mentioning %q", err, tc.message)
			}
		})
	}
}

func TestOpenSkipsARecordWithAnImpossibleLength(t *testing.T) {
	// The first record claims more bytes than any reader takes; the two behind it are intact.
	path := writePcap(t, pcapgo.NewWriter, samples())
	full, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	second := pcapHeaderLen + recordHeaderLen + int(binary.LittleEndian.Uint32(full[pcapHeaderLen+8:]))
	binary.LittleEndian.PutUint32(full[pcapHeaderLen+8:pcapHeaderLen+12], 300000)
	if err := os.WriteFile(path, full, 0o644); err != nil {
		t.Fatal(err)
	}

	got, r := readAll(t, path)
	intact, _ := readAll(t, writePcap(t, pcapgo.NewWriter, samples()))
	if len(got) != 2 {
		t.Fatalf("packets read = %d, want the second and third of the intact file", len(got))
	}
	for i, want := range intact[1:] {
		got[i].Seq = want.Seq // the packets read are numbered from 1
		if !samePacket(got[i], want) {
			t.Errorf("packet %d read behind the damaged one differs from intact packet %d", i+1, want.Seq)
		}
	}
	want := []Skip{{Packet: 1, Offset: pcapHeaderLen, Bytes: int64(second - pcapHeaderLen), Length: 300000}}
	if skips := r.Skips(); !reflect.DeepEqual(skips, want) {
		t.Errorf("Skips = %+v, want %+v", skips, want)
	}
}
