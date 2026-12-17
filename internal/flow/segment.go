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
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

type Segment struct {
	Transport string
	TCPSeq    uint32
	SYN       bool
	Payload   []byte
}

// SegmentOf extracts the outermost TCP or UDP payload from a raw frame. It returns false on malformed or unsupported input.
func SegmentOf(raw []byte, linkType uint32) (seg Segment, ok bool) {
	defer func() {
		if recover() != nil {
			seg = Segment{}
			ok = false
		}
	}()
	if len(raw) == 0 {
		return Segment{}, false
	}
	pkt := gopacket.NewPacket(raw, layers.LinkType(linkType), gopacket.Default)
	for _, layer := range pkt.Layers() {
		switch v := layer.(type) {
		case *layers.TCP:
			// gopacket still appends a zero-value TCP layer when the header is
			// too short to decode; reject it rather than returning empty data.
			if len(v.Contents) < 20 || v.DataOffset < 5 || len(v.Contents) < int(v.DataOffset)*4 {
				return Segment{}, false
			}
			payload := v.LayerPayload()
			return Segment{Transport: "TCP", TCPSeq: v.Seq, SYN: v.SYN, Payload: append([]byte(nil), payload...)}, true
		case *layers.UDP:
			if len(v.Contents) < 8 {
				return Segment{}, false
			}
			payload := v.LayerPayload()
			return Segment{Transport: "UDP", Payload: append([]byte(nil), payload...)}, true
		case *gopacket.DecodeFailure:
			return Segment{}, false
		}
	}
	return Segment{}, false
}
