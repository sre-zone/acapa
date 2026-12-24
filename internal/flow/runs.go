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

package flow

import (
	"sort"
	"time"
)

// Mark is where one captured segment starts inside a run.
type Mark struct {
	Offset int       // offset of the segment's first byte in the run
	At     time.Time // when the segment was captured
	Num    int64     // number of the packet that carried the segment
}

// Run is a stretch of a stream's bytes that is contiguous in the capture: no byte is missing inside it.
type Run struct {
	Data  []byte
	Marks []Mark
}

// markAt returns the mark of the segment that holds the byte at the given offset: the last one that starts at or before it.
func (r Run) markAt(offset int) (Mark, bool) {
	if len(r.Marks) == 0 || offset < 0 {
		return Mark{}, false
	}
	i := sort.Search(len(r.Marks), func(i int) bool { return r.Marks[i].Offset > offset })
	if i == 0 {
		return Mark{}, false
	}
	return r.Marks[i-1], true
}

// TimeAt returns when the segment that holds the byte at the given offset was captured, or the zero time when the run has no
// mark at or before it.
func (r Run) TimeAt(offset int) time.Time {
	m, ok := r.markAt(offset)
	if !ok {
		return time.Time{}
	}
	return m.At
}

// NumAt returns the number of the packet that carried the segment holding the byte at the given offset, or 0 when the run has
// no mark at or before it.
func (r Run) NumAt(offset int) int64 {
	m, ok := r.markAt(offset)
	if !ok {
		return 0
	}
	return m.Num
}

// ReassembleTCPRuns orders the segments by sequence number, drops duplicates and overlaps, and returns what was captured as
// runs: one for every stretch between two gaps. Unlike ReassembleTCP it leaves the gaps open instead of filling them with
// zeros, so that a reader can tell the bytes the capture holds from those it is missing. maxBytes bounds the bytes kept.
func ReassembleTCPRuns(segments []TCPSegment, maxBytes int) (runs []Run, truncated bool) {
	if maxBytes <= 0 {
		maxBytes = MaxStreamBytes
	}
	entries := orderSegments(segments)
	kept := int64(0)
	// placed is the offset up to which bytes have been kept so far; have says whether there are any.
	var placed int64
	have := false
	for _, entry := range entries {
		start, end := entry.offset, entry.offset+int64(len(entry.payload))
		if have && end <= placed {
			continue
		}
		from := max(start, placed)
		if !have || from > placed {
			if kept >= int64(maxBytes) {
				return runs, true
			}
			runs = append(runs, Run{})
		}
		if kept+(end-from) > int64(maxBytes) {
			end = from + int64(maxBytes) - kept
			truncated = true
		}
		run := &runs[len(runs)-1]
		runStart := from - int64(len(run.Data))
		run.Data = append(run.Data, entry.payload[from-start:end-start]...)
		run.Marks = append(run.Marks, Mark{Offset: int(from - runStart), At: entry.at, Num: entry.num})
		kept += end - from
		placed = end
		have = true
		if truncated {
			break
		}
	}
	return runs, truncated
}
