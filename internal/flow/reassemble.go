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

// TCPSegment is one TCP payload as it was captured.
type TCPSegment struct {
	Seq     uint32
	Payload []byte
	At      time.Time // when the segment was captured
	Num     int64     // number of the packet that carried it
}

type tcpEntry struct {
	offset  int64
	order   int
	at      time.Time
	num     int64
	payload []byte
}

// orderSegments drops the segments without payload and sorts the rest by sequence number, relative to the first one given, with
// the earliest capture first among those at the same offset.
func orderSegments(segments []TCPSegment) []tcpEntry {
	var entries []tcpEntry
	base := uint32(0)
	seen := false
	minOffset := int64(0)
	for i, seg := range segments {
		if len(seg.Payload) == 0 {
			continue
		}
		if !seen {
			base = seg.Seq
			seen = true
		}
		offset := int64(int32(seg.Seq - base))
		if len(entries) == 0 || offset < minOffset {
			minOffset = offset
		}
		entries = append(entries, tcpEntry{offset: offset, order: i, at: seg.At, num: seg.Num, payload: seg.Payload})
	}
	for i := range entries {
		entries[i].offset -= minOffset
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].offset != entries[j].offset {
			return entries[i].offset < entries[j].offset
		}
		return entries[i].order < entries[j].order
	})
	return entries
}

// ReassembleTCP merges TCP payload segments by sequence number, dropping duplicates/overlaps and zero-filling gaps.
func ReassembleTCP(segments []TCPSegment, maxBytes int) (data []byte, truncated bool) {
	if maxBytes <= 0 {
		maxBytes = MaxStreamBytes
	}
	entries := orderSegments(segments)
	if len(entries) == 0 {
		return nil, false
	}
	maxLen := int64(maxBytes)
	result := make([]byte, 0)
	for _, entry := range entries {
		start := entry.offset
		end := start + int64(len(entry.payload))
		current := int64(len(result))
		if end <= current {
			continue
		}
		if start > current {
			if current >= maxLen {
				truncated = true
				break
			}
			gap := start - current
			if current+gap > maxLen {
				gap = maxLen - current
				truncated = true
			}
			result = append(result, make([]byte, gap)...)
			if truncated {
				break
			}
		}
		current = int64(len(result))
		skip := current - start
		if skip < 0 {
			skip = 0
		}
		remaining := entry.payload[skip:]
		if current+int64(len(remaining)) > maxLen {
			remaining = remaining[:maxLen-current]
			truncated = true
		}
		result = append(result, remaining...)
		if truncated {
			break
		}
	}
	return result, truncated
}

// AssembleUDP concatenates UDP payloads in capture order up to maxBytes.
func AssembleUDP(datagrams [][]byte, maxBytes int) (data []byte, truncated bool) {
	if maxBytes <= 0 {
		maxBytes = MaxStreamBytes
	}
	result := make([]byte, 0)
	for _, payload := range datagrams {
		if len(payload) == 0 {
			continue
		}
		if len(result)+len(payload) > maxBytes {
			remaining := maxBytes - len(result)
			if remaining > 0 {
				result = append(result, payload[:remaining]...)
			}
			return result, true
		}
		result = append(result, payload...)
	}
	return result, false
}
