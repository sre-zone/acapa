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

package model

type CaptureFilter struct {
	Q        string
	Status   CaptureStatus
	Page     int
	PageSize int
}

// PacketSort names a sortable packet column.
type PacketSort string

const (
	PacketSortSeq      PacketSort = "seq"
	PacketSortTime     PacketSort = "time"
	PacketSortLength   PacketSort = "length"
	PacketSortProtocol PacketSort = "protocol"
	PacketSortSrc      PacketSort = "src"
	PacketSortDst      PacketSort = "dst"
	PacketSortSrcPort  PacketSort = "src_port"
	PacketSortDstPort  PacketSort = "dst_port"
)

// Valid reports whether s is a supported packet sort column.
func (s PacketSort) Valid() bool {
	switch s {
	case PacketSortSeq, PacketSortTime, PacketSortLength, PacketSortProtocol,
		PacketSortSrc, PacketSortDst, PacketSortSrcPort, PacketSortDstPort:
		return true
	}
	return false
}

// PacketFilter lists packets. Empty strings and nil pointers mean "any".
type PacketFilter struct {
	Protocols   []string
	IP          string
	SrcIP       string
	DstIP       string
	Port        *uint16
	SrcPort     *uint16
	DstPort     *uint16
	Q           string
	FromTSNs    *int64
	ToTSNs      *int64
	FilterWhere string
	FilterArgs  []any
	Sort        PacketSort
	Desc        bool
	Page        int
	PageSize    int
}

type Page[T any] struct {
	Total    int64 `json:"total"`
	Page     int   `json:"page"`
	PageSize int   `json:"page_size"`
	Items    []T   `json:"items"`
}
