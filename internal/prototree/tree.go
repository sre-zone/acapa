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

package prototree

import (
	"encoding/binary"
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

const nanoLayout = "2006-01-02T15:04:05.000000000Z07:00"

// Build assembles the protocol tree of one packet: a frame root, then one node per decoded layer in order. describe,
// when given, returns the summary line of the layer at an index; a layer without one keeps the show its decoder wrote.
func Build(data []byte, frame model.Frame, ls []gopacket.Layer, describe func(ls []gopacket.Layer, i int) string) *model.Node {
	root := frameNode(frame)
	offset := 0
	for i := 0; i < len(ls); i++ {
		l, header := ls[i], i
		contents := l.LayerContents()
		// The message body and data that gopacket lists as layers after an ICMP header belong to the same node.
		if extra := withHeader(ls, i); extra > 0 {
			i += extra
			contents = data[offset:min(offset+len(contents)+len(l.LayerPayload()), len(data))]
		}
		lead := lead(ls, i, contents)
		node := layerNode(l, contents, data, offset, lead)
		if describe != nil && node.Abbr != "data" && node.Abbr != "malformed" {
			if s := describe(ls, header); s != "" {
				node.Show = s
			}
		}
		root.Children = append(root.Children, node)
		if _, failed := l.(*gopacket.DecodeFailure); failed {
			// Nothing follows a decode failure.
			return root
		}
		headerLen, payloadLen := len(l.LayerContents()), len(l.LayerPayload())
		next := offset + len(contents) + lead
		// A payload too long to lie behind the layer's header inside the frame lies within the header itself (802.11
		// information elements), so the next layers start there.
		if inside := offset + headerLen - payloadLen; headerLen+payloadLen > len(data)-offset && inside > offset {
			next = inside
		}
		offset = min(next, len(data))
	}
	if offset < len(data) {
		root.Children = append(root.Children, dataNode(data[offset:], offset))
	}
	return root
}

// Unknown builds the tree of a packet whose link type has no decoder: the frame and one node covering every byte.
func Unknown(data []byte, frame model.Frame, name string) *model.Node {
	root := frameNode(frame)
	root.Children = append(root.Children, &model.Node{Name: name, Abbr: "raw", Show: "Unsupported link type", Offset: 0, Length: len(data)})
	return root
}

// Malformed builds the tree of a packet the decoder could not process at all: the frame and one node naming the reason.
func Malformed(data []byte, frame model.Frame, reason string) *model.Node {
	root := frameNode(frame)
	root.Children = append(root.Children, &model.Node{Name: "Malformed Packet", Abbr: "malformed", Show: "Malformed Packet: " + reason, Offset: 0, Length: len(data)})
	return root
}

func frameNode(frame model.Frame) *model.Node {
	root := &model.Node{Name: "Frame", Abbr: "frame", Children: []*model.Node{
		leaf("Frame Number", "frame.number", strconv.FormatInt(frame.Seq, 10)),
		leaf("Arrival Time", "frame.time", frame.Timestamp.UTC().Format(nanoLayout)),
		leaf("Frame Length", "frame.len", strconv.Itoa(frame.WireLen)),
		leaf("Capture Length", "frame.cap_len", strconv.Itoa(frame.CapLen)),
	}}
	if frame.WireLen > frame.CapLen {
		root.Children = append(root.Children, &model.Node{Name: "Packet is truncated", Show: "Packet is truncated"})
	}
	return root
}

// withHeader returns how many layers after the one at index i are part of the same protocol node: gopacket splits an
// ICMPv6 message into a header and a body layer, and leaves the data of both ICMP versions in a Payload layer.
func withHeader(ls []gopacket.Layer, i int) int {
	switch ls[i].(type) {
	case *layers.ICMPv4, *layers.ICMPv6:
	default:
		return 0
	}
	v6 := ls[i].LayerType() == layers.LayerTypeICMPv6
	n := 0
	for i+n+1 < len(ls) {
		next := ls[i+n+1]
		if _, payload := next.(*gopacket.Payload); !payload && !(v6 && strings.HasPrefix(next.LayerType().String(), "ICMPv6")) {
			break
		}
		n++
	}
	return n
}

// lead returns how many bytes in front of the contents belong to the layer: gopacket hands a DNS message over TCP to
// the tree without the two-byte length in front of it.
func lead(ls []gopacket.Layer, i int, contents []byte) int {
	if i == 0 {
		return 0
	}
	if _, dns := ls[i].(*layers.DNS); !dns {
		return 0
	}
	payload := ls[i-1].LayerPayload()
	if len(payload) >= len(contents)+2 && int(binary.BigEndian.Uint16(payload)) == len(contents) {
		return 2
	}
	return 0
}

func layerNode(l gopacket.Layer, contents, data []byte, offset, lead int) *model.Node {
	switch v := l.(type) {
	case *gopacket.Payload, *gopacket.Fragment:
		return dataNode(contents, offset)
	case *gopacket.DecodeFailure:
		// Decoding stops here, so the failure stands for every byte that is left.
		return &model.Node{Name: "Malformed Packet", Abbr: "malformed", Show: "Malformed Packet: " + v.Error().Error(),
			Offset: offset, Length: max(len(data)-offset, 0)}
	}
	b := newBuilderBehind(&model.Node{Name: DisplayName(l.LayerType()), Abbr: Abbr(l.LayerType())}, data, offset, lead, contents)
	if b.node.Length == 0 {
		// A layer gopacket listed but failed to decode has no header bytes, so its fields are all zero.
		return b.node
	}
	if decode := decoders[l.LayerType()]; decode != nil {
		decode(b)
		return b.finish()
	}
	b.node.Children = structFields(reflect.ValueOf(l), b.node.Abbr)
	return b.node
}

func dataNode(b []byte, offset int) *model.Node {
	return &model.Node{Name: "Data", Abbr: "data", Show: fmt.Sprintf("%d byte(s)", len(b)), Offset: offset, Length: len(b)}
}
