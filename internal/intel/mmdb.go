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

package intel

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"sync"
)

const (
	mmdbMetadataMarker = "\xab\xcd\xefMaxMind.com"
	mmdbMetadataWindow = 128 << 10
	mmdbMaxDepth       = 32
	mmdbMaxItems       = 100000
	mmdbMaxDecodeSteps = 100000
	mmdbMaxLookupSteps = 4096
)

// MMDBMetadata is the decoded MaxMind DB metadata block.
type MMDBMetadata struct {
	DatabaseType string
	IPVersion    int
	RecordSize   int
	NodeCount    int
	BuildEpoch   uint64
}

// MMDB is a parsed MaxMind DB binary file supporting country and ASN lookups.
type mmdbLeaf struct {
	info GeoInfo
	ok   bool
}

type MMDB struct {
	data       []byte
	meta       MMDBMetadata
	nodeBytes  int
	dataStart  int
	metadataAt int
	mu         sync.Mutex
	leaves     map[int]mmdbLeaf
}

// ParseMMDB validates a MaxMind DB binary and prepares it for IP lookups.
func ParseMMDB(data []byte) (*MMDB, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("empty MMDB file")
	}
	windowStart := len(data) - mmdbMetadataWindow
	if windowStart < 0 {
		windowStart = 0
	}
	rel := bytes.LastIndex(data[windowStart:], []byte(mmdbMetadataMarker))
	if rel < 0 {
		return nil, fmt.Errorf("MMDB metadata marker not found")
	}
	markerStart := windowStart + rel
	metaStart := markerStart + len(mmdbMetadataMarker)
	d := mmdbDecoder{data: data, base: metaStart, dataStart: 0, dataEnd: len(data), budget: mmdbMaxDecodeSteps}
	value, _, err := d.decode(metaStart, 0)
	if err != nil {
		return nil, fmt.Errorf("decode MMDB metadata: %w", err)
	}
	metaMap, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("MMDB metadata is not a map")
	}
	meta := MMDBMetadata{
		DatabaseType: mmdbString(metaMap["database_type"]),
		IPVersion:    int(mmdbUint(metaMap["ip_version"])),
		RecordSize:   int(mmdbUint(metaMap["record_size"])),
		NodeCount:    int(mmdbUint(metaMap["node_count"])),
		BuildEpoch:   mmdbUint(metaMap["build_epoch"]),
	}
	if meta.RecordSize != 24 && meta.RecordSize != 28 && meta.RecordSize != 32 {
		return nil, fmt.Errorf("unsupported MMDB record size %d", meta.RecordSize)
	}
	if meta.IPVersion != 4 && meta.IPVersion != 6 {
		return nil, fmt.Errorf("unsupported MMDB IP version %d", meta.IPVersion)
	}
	if meta.NodeCount <= 0 {
		return nil, fmt.Errorf("invalid MMDB node count %d", meta.NodeCount)
	}
	nodeBytes := meta.RecordSize / 4
	if markerStart < 16 || meta.NodeCount > (markerStart-16)/nodeBytes {
		return nil, fmt.Errorf("MMDB search tree exceeds file size")
	}
	treeBytes := meta.NodeCount * nodeBytes
	dataStart := treeBytes + 16
	return &MMDB{data: data, meta: meta, nodeBytes: nodeBytes, dataStart: dataStart, metadataAt: markerStart}, nil
}

// Metadata returns the decoded metadata of the database.
func (m *MMDB) Metadata() MMDBMetadata { return m.meta }

// Kind classifies the database as "asn" or "country" for storage and reporting.
func (m *MMDB) Kind() string {
	lower := strings.ToLower(m.meta.DatabaseType)
	if strings.Contains(lower, "asn") || strings.Contains(lower, "isp") || strings.Contains(lower, "organization") {
		return "asn"
	}
	return "country"
}

// Lookup resolves the country/ASN fields of ip from this MMDB.
func (m *MMDB) Lookup(ip string) (GeoInfo, bool) {
	addr, ok := normalizeAddress(ip)
	if !ok {
		return GeoInfo{}, false
	}
	addr = addr.Unmap()
	var bits []byte
	switch {
	case addr.Is4() && m.meta.IPVersion == 4:
		b := addr.As4()
		bits = appendBits(nil, b[:])
	case addr.Is4() && m.meta.IPVersion == 6:
		bits = make([]byte, 0, 128)
		for i := 0; i < 96; i++ {
			bits = append(bits, 0)
		}
		b := addr.As4()
		bits = appendBits(bits, b[:])
	case addr.Is6() && m.meta.IPVersion == 6:
		b := addr.As16()
		bits = appendBits(nil, b[:])
	default:
		return GeoInfo{}, false
	}
	node := 0
	for _, bit := range bits {
		nodeOffset := node * m.nodeBytes
		if nodeOffset < 0 || nodeOffset+m.nodeBytes > m.dataStart-16 {
			return GeoInfo{}, false
		}
		record, err := m.readRecord(nodeOffset, bit)
		if err != nil {
			return GeoInfo{}, false
		}
		if record < uint32(m.meta.NodeCount) {
			node = int(record)
			continue
		}
		if record == uint32(m.meta.NodeCount) {
			return GeoInfo{}, false
		}
		offset := int(record) - m.meta.NodeCount - 16
		start := m.dataStart + offset
		if offset < 0 || start >= m.metadataAt {
			return GeoInfo{}, false
		}
		m.mu.Lock()
		if leaf, ok := m.leaves[start]; ok {
			m.mu.Unlock()
			return leaf.info, leaf.ok
		}
		m.mu.Unlock()
		d := mmdbDecoder{data: m.data, base: m.dataStart, dataStart: m.dataStart, dataEnd: m.metadataAt, budget: mmdbMaxLookupSteps}
		value, _, err := d.decode(start, 0)
		leaf := mmdbLeaf{}
		if err == nil {
			if rec, ok := value.(map[string]any); ok {
				leaf.info, leaf.ok = mmdbGeoInfo(rec)
			}
		}
		m.mu.Lock()
		if m.leaves == nil {
			m.leaves = map[int]mmdbLeaf{}
		}
		if len(m.leaves) < mmdbMaxItems {
			m.leaves[start] = leaf
		}
		m.mu.Unlock()
		return leaf.info, leaf.ok
	}
	return GeoInfo{}, false
}

func appendBits(dst []byte, raw []byte) []byte {
	for _, b := range raw {
		for shift := 7; shift >= 0; shift-- {
			dst = append(dst, (b>>shift)&1)
		}
	}
	return dst
}

func (m *MMDB) readRecord(nodeOffset int, bit byte) (uint32, error) {
	p := m.data[nodeOffset : nodeOffset+m.nodeBytes]
	switch m.meta.RecordSize {
	case 24:
		if bit == 0 {
			return uint32(p[0])<<16 | uint32(p[1])<<8 | uint32(p[2]), nil
		}
		return uint32(p[3])<<16 | uint32(p[4])<<8 | uint32(p[5]), nil
	case 28:
		if bit == 0 {
			return uint32(p[0])<<20 | uint32(p[1])<<12 | uint32(p[2])<<4 | uint32(p[3])>>4, nil
		}
		return (uint32(p[3])&0x0f)<<24 | uint32(p[4])<<16 | uint32(p[5])<<8 | uint32(p[6]), nil
	case 32:
		if bit == 0 {
			return binary.BigEndian.Uint32(p[:4]), nil
		}
		return binary.BigEndian.Uint32(p[4:8]), nil
	}
	return 0, fmt.Errorf("unsupported record size %d", m.meta.RecordSize)
}

func mmdbGeoInfo(rec map[string]any) (GeoInfo, bool) {
	var info GeoInfo
	numeric := func(v any) (uint64, bool) {
		switch n := v.(type) {
		case uint64:
			return n, true
		case uint32:
			return uint64(n), true
		case int64:
			if n >= 0 {
				return uint64(n), true
			}
		}
		return 0, false
	}
	if n, ok := numeric(rec["autonomous_system_number"]); ok {
		info.ASN = fmt.Sprintf("AS%d", n)
	}
	if org := mmdbString(rec["autonomous_system_organization"]); org != "" {
		info.Org = org
	}
	if info.Country == "" || info.CountryCode == "" {
		for _, key := range []string{"country", "registered_country", "represented_country"} {
			country, ok := rec[key].(map[string]any)
			if !ok {
				continue
			}
			if info.CountryCode == "" {
				info.CountryCode = mmdbString(country["iso_code"])
			}
			if info.Country == "" {
				if names, ok := country["names"].(map[string]any); ok {
					info.Country = mmdbString(names["en"])
					if info.Country == "" {
						for _, v := range names {
							if s := mmdbString(v); s != "" {
								info.Country = s
								break
							}
						}
					}
				}
			}
			if info.Country != "" || info.CountryCode != "" {
				break
			}
		}
	}
	return info, info.Country != "" || info.CountryCode != "" || info.ASN != "" || info.Org != ""
}

func mmdbString(v any) string {
	s, _ := v.(string)
	return s
}

func mmdbUint(v any) uint64 {
	switch n := v.(type) {
	case uint64:
		return n
	case uint32:
		return uint64(n)
	case int64:
		if n >= 0 {
			return uint64(n)
		}
	}
	return 0
}

type mmdbDecoder struct {
	data      []byte
	base      int
	dataStart int
	dataEnd   int
	budget    int
}

func (d *mmdbDecoder) decode(pos, depth int) (any, int, error) {
	if depth > mmdbMaxDepth {
		return nil, pos, fmt.Errorf("MMDB nesting too deep")
	}
	if d.budget <= 0 {
		return nil, pos, fmt.Errorf("MMDB decode budget exceeded")
	}
	d.budget--
	if pos < 0 || pos >= d.dataEnd {
		return nil, pos, fmt.Errorf("MMDB data out of bounds at %d", pos)
	}
	ctrl := d.data[pos]
	pos++
	typ := int(ctrl >> 5)
	sizeField := int(ctrl & 0x1f)
	if typ == 0 {
		if pos >= d.dataEnd {
			return nil, pos, fmt.Errorf("MMDB extended type truncated")
		}
		typ = int(d.data[pos]) + 7
		pos++
		if typ < 8 {
			return nil, pos, fmt.Errorf("MMDB invalid extended type %d", typ)
		}
	}
	if typ == 1 {
		return d.decodePointer(ctrl, sizeField, pos, depth)
	}
	size, next, err := d.readSize(sizeField, pos)
	if err != nil {
		return nil, pos, err
	}
	pos = next
	switch typ {
	case 2:
		if pos+size > d.dataEnd {
			return nil, pos, fmt.Errorf("MMDB string out of bounds")
		}
		return string(d.data[pos : pos+size]), pos + size, nil
	case 3:
		if pos+8 > d.dataEnd {
			return nil, pos, fmt.Errorf("MMDB double out of bounds")
		}
		return math.Float64frombits(binary.BigEndian.Uint64(d.data[pos : pos+8])), pos + 8, nil
	case 4:
		if pos+size > d.dataEnd {
			return nil, pos, fmt.Errorf("MMDB bytes out of bounds")
		}
		return append([]byte(nil), d.data[pos:pos+size]...), pos + size, nil
	case 5, 6, 9:
		if size > 8 || pos+size > d.dataEnd {
			return nil, pos, fmt.Errorf("MMDB uint out of bounds")
		}
		var n uint64
		for i := 0; i < size; i++ {
			n = n<<8 | uint64(d.data[pos+i])
		}
		return n, pos + size, nil
	case 7:
		if size > mmdbMaxItems {
			return nil, pos, fmt.Errorf("MMDB map too large")
		}
		m := make(map[string]any, size)
		for i := 0; i < size; i++ {
			key, next, err := d.decode(pos, depth+1)
			if err != nil {
				return nil, pos, err
			}
			pos = next
			ks, ok := key.(string)
			if !ok {
				return nil, pos, fmt.Errorf("MMDB map key is not a string")
			}
			val, next, err := d.decode(pos, depth+1)
			if err != nil {
				return nil, pos, err
			}
			pos = next
			m[ks] = val
		}
		return m, pos, nil
	case 8:
		if size > 8 || pos+size > d.dataEnd {
			return nil, pos, fmt.Errorf("MMDB int32 out of bounds")
		}
		var n uint64
		for i := 0; i < size; i++ {
			n = n<<8 | uint64(d.data[pos+i])
		}
		if size > 0 && d.data[pos]&0x80 != 0 {
			n |= ^uint64(0) << (uint(size) * 8)
		}
		return int64(n), pos + size, nil
	case 10:
		if size > 16 || pos+size > d.dataEnd {
			return nil, pos, fmt.Errorf("MMDB uint128 out of bounds")
		}
		return append([]byte(nil), d.data[pos:pos+size]...), pos + size, nil
	case 11, 12:
		if size > mmdbMaxItems {
			return nil, pos, fmt.Errorf("MMDB array too large")
		}
		arr := make([]any, 0, size)
		for i := 0; i < size; i++ {
			v, next, err := d.decode(pos, depth+1)
			if err != nil {
				return nil, pos, err
			}
			pos = next
			arr = append(arr, v)
		}
		return arr, pos, nil
	case 13:
		return nil, pos, nil
	case 14:
		return sizeField != 0, pos, nil
	case 15:
		if pos+4 > d.dataEnd {
			return nil, pos, fmt.Errorf("MMDB float out of bounds")
		}
		return math.Float32frombits(binary.BigEndian.Uint32(d.data[pos : pos+4])), pos + 4, nil
	}
	return nil, pos, fmt.Errorf("MMDB unsupported type %d", typ)
}

func (d *mmdbDecoder) decodePointer(ctrl byte, _ int, pos, depth int) (any, int, error) {
	ptrSize := (ctrl >> 3) & 0x3
	var offset int
	switch ptrSize {
	case 0:
		if pos+1 > d.dataEnd {
			return nil, pos, fmt.Errorf("MMDB pointer truncated")
		}
		offset = int(ctrl&0x7)<<8 | int(d.data[pos])
		pos++
	case 1:
		if pos+2 > d.dataEnd {
			return nil, pos, fmt.Errorf("MMDB pointer truncated")
		}
		offset = (int(ctrl&0x7)<<16 | int(d.data[pos])<<8 | int(d.data[pos+1])) + 2048
		pos += 2
	case 2:
		if pos+3 > d.dataEnd {
			return nil, pos, fmt.Errorf("MMDB pointer truncated")
		}
		offset = (int(ctrl&0x7)<<24 | int(d.data[pos])<<16 | int(d.data[pos+1])<<8 | int(d.data[pos+2])) + 526336
		pos += 3
	case 3:
		if pos+4 > d.dataEnd {
			return nil, pos, fmt.Errorf("MMDB pointer truncated")
		}
		offset = int(d.data[pos])<<24 | int(d.data[pos+1])<<16 | int(d.data[pos+2])<<8 | int(d.data[pos+3])
		pos += 4
	}
	target := d.base + offset
	if target < 0 || target >= d.dataEnd {
		return nil, pos, fmt.Errorf("MMDB pointer target out of bounds")
	}
	v, _, err := d.decode(target, depth+1)
	if err != nil {
		return nil, pos, err
	}
	return v, pos, nil
}

func (d *mmdbDecoder) readSize(sizeField, pos int) (int, int, error) {
	switch {
	case sizeField < 29:
		return sizeField, pos, nil
	case sizeField == 29:
		if pos+1 > d.dataEnd {
			return 0, pos, fmt.Errorf("MMDB size truncated")
		}
		return 29 + int(d.data[pos]), pos + 1, nil
	case sizeField == 30:
		if pos+2 > d.dataEnd {
			return 0, pos, fmt.Errorf("MMDB size truncated")
		}
		return 285 + int(binary.BigEndian.Uint16(d.data[pos:pos+2])), pos + 2, nil
	default:
		if pos+3 > d.dataEnd {
			return 0, pos, fmt.Errorf("MMDB size truncated")
		}
		return 65821 + int(d.data[pos])<<16 + int(d.data[pos+1])<<8 + int(d.data[pos+2]), pos + 3, nil
	}
}
