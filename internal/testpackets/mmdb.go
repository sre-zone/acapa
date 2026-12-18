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

package testpackets

import (
	"encoding/binary"
	"math"
	"net/netip"
	"sort"
)

// MMDBEntry is one prefix-to-record mapping used to build a synthetic MMDB fixture.
type MMDBEntry struct {
	Prefix string
	Value  map[string]any
}

const mmdbMarker = "\xab\xcd\xefMaxMind.com"

type mmdbRecord struct {
	node   *mmdbNode
	dataID int
	has    bool
}

type mmdbNode struct {
	rec [2]mmdbRecord
}

// BuildMMDB builds a minimal valid 24-bit-record MaxMind DB binary fixture.
// ipVersion must be 4 or 6; entries may contain string, bool, uint/int values, []byte, []any and map[string]any.
func BuildMMDB(ipVersion int, databaseType string, entries []MMDBEntry) []byte {
	if ipVersion != 4 && ipVersion != 6 {
		ipVersion = 4
	}
	sorted := append([]MMDBEntry(nil), entries...)
	sort.SliceStable(sorted, func(i, j int) bool {
		pi, _ := netip.ParsePrefix(sorted[i].Prefix)
		pj, _ := netip.ParsePrefix(sorted[j].Prefix)
		return pi.Bits() < pj.Bits()
	})
	root := &mmdbNode{}
	var dataBytes [][]byte
	for _, entry := range sorted {
		prefix, err := netip.ParsePrefix(entry.Prefix)
		if err != nil {
			continue
		}
		prefix = prefix.Masked()
		addr := prefix.Addr().Unmap()
		var raw []byte
		if addr.Is4() {
			b := addr.As4()
			raw = b[:]
		} else {
			b := addr.As16()
			raw = b[:]
		}
		bitCount := prefix.Bits()
		if addr.Is4() && ipVersion == 6 {
			bitCount += 96
		}
		bitPath := make([]byte, 0, bitCount)
		for i := 0; i < bitCount; i++ {
			var bit byte
			if i < 96 && addr.Is4() && ipVersion == 6 {
				bit = 0
			} else {
				idx := i
				if ipVersion == 6 && addr.Is4() {
					idx = i - 96
				}
				bit = (raw[idx/8] >> uint(7-idx%8)) & 1
			}
			bitPath = append(bitPath, bit)
		}
		dataID := len(dataBytes)
		dataBytes = append(dataBytes, mmdbEncodeMap(entry.Value))
		mmdbInsert(root, bitPath, dataID)
	}
	var nodes []*mmdbNode
	index := map[*mmdbNode]int{}
	var walk func(n *mmdbNode)
	walk = func(n *mmdbNode) {
		index[n] = len(nodes)
		nodes = append(nodes, n)
		for i := 0; i < 2; i++ {
			if n.rec[i].node != nil {
				walk(n.rec[i].node)
			}
		}
	}
	walk(root)
	nodeCount := len(nodes)
	offsets := make([]int, len(dataBytes))
	offset := 0
	for i, b := range dataBytes {
		offsets[i] = offset
		offset += len(b)
	}
	var out []byte
	for _, n := range nodes {
		for bit := 0; bit < 2; bit++ {
			rec := n.rec[bit]
			var value uint32
			switch {
			case rec.node != nil:
				value = uint32(index[rec.node])
			case rec.has:
				value = uint32(nodeCount + 16 + offsets[rec.dataID])
			default:
				value = uint32(nodeCount)
			}
			out = append(out, byte(value>>16), byte(value>>8), byte(value))
		}
	}
	out = append(out, make([]byte, 16)...)
	for _, b := range dataBytes {
		out = append(out, b...)
	}
	out = append(out, []byte(mmdbMarker)...)
	meta := map[string]any{
		"node_count":    uint32(nodeCount),
		"record_size":   uint16(24),
		"ip_version":    uint16(ipVersion),
		"database_type": databaseType,
		"build_epoch":   uint64(1700000000),
		"description":   map[string]any{"en": "acapa test mmdb"},
	}
	out = append(out, mmdbEncodeMap(meta)...)
	return out
}

func mmdbInsert(n *mmdbNode, bits []byte, dataID int) {
	for i, bit := range bits {
		r := &n.rec[bit]
		if i == len(bits)-1 {
			if r.node != nil {
				return
			}
			r.has = true
			r.dataID = dataID
			return
		}
		if r.node == nil {
			if r.has {
				old := mmdbRecord{has: true, dataID: r.dataID}
				r.node = &mmdbNode{rec: [2]mmdbRecord{old, old}}
				r.has = false
				r.dataID = 0
			} else {
				r.node = &mmdbNode{}
			}
		}
		n = r.node
	}
}

func mmdbControl(typ byte, size int) []byte {
	ext := byte(0)
	if typ > 7 {
		ext = typ - 7
		typ = 0
	}
	var sizeField byte
	var extra []byte
	switch {
	case size < 29:
		sizeField = byte(size)
	case size < 285:
		sizeField = 29
		extra = []byte{byte(size - 29)}
	case size < 65821:
		sizeField = 30
		v := size - 285
		extra = []byte{byte(v >> 8), byte(v)}
	default:
		sizeField = 31
		v := size - 65821
		extra = []byte{byte(v >> 16), byte(v >> 8), byte(v)}
	}
	out := []byte{typ<<5 | sizeField}
	if typ == 0 {
		out = append(out, ext)
	}
	return append(out, extra...)
}

func mmdbEncodeMap(m map[string]any) []byte {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := mmdbControl(7, len(keys))
	for _, k := range keys {
		out = append(out, mmdbControl(2, len(k))...)
		out = append(out, k...)
		out = append(out, mmdbEncodeValue(m[k])...)
	}
	return out
}

func mmdbEncodeValue(v any) []byte {
	switch val := v.(type) {
	case string:
		out := mmdbControl(2, len(val))
		return append(out, val...)
	case bool:
		if val {
			return mmdbControl(14, 1)
		}
		return mmdbControl(14, 0)
	case uint16:
		return append(mmdbControl(5, 2), byte(val>>8), byte(val))
	case uint32:
		return append(mmdbControl(6, 4), byte(val>>24), byte(val>>16), byte(val>>8), byte(val))
	case uint64:
		return append(mmdbControl(9, 8), byte(val>>56), byte(val>>48), byte(val>>40), byte(val>>32),
			byte(val>>24), byte(val>>16), byte(val>>8), byte(val))
	case int:
		return mmdbEncodeInt32(int32(val))
	case int32:
		return mmdbEncodeInt32(val)
	case float64:
		out := mmdbControl(3, 8)
		return binary.BigEndian.AppendUint64(out, math.Float64bits(val))
	case float32:
		out := mmdbControl(15, 4)
		return binary.BigEndian.AppendUint32(out, math.Float32bits(val))
	case []byte:
		out := mmdbControl(4, len(val))
		return append(out, val...)
	case []any:
		out := mmdbControl(11, len(val))
		for _, item := range val {
			out = append(out, mmdbEncodeValue(item)...)
		}
		return out
	case map[string]any:
		return mmdbEncodeMap(val)
	default:
		return mmdbControl(14, 0)
	}
}

func mmdbEncodeInt32(v int32) []byte {
	u := uint32(v)
	return append(mmdbControl(8, 4), byte(u>>24), byte(u>>16), byte(u>>8), byte(u))
}
