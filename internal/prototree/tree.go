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
	"fmt"
	"reflect"
	"strconv"

	"github.com/gopacket/gopacket"

	"github.com/sre-zone/acapa/internal/model"
)

const nanoLayout = "2006-01-02T15:04:05.000000000Z07:00"

// Build assembles the protocol tree of one packet: a frame root, then one node per decoded layer in order.
func Build(data []byte, frame model.Frame, ls []gopacket.Layer) *model.Node {
	root := frameNode(frame)
	offset := 0
	for _, l := range ls {
		root.Children = append(root.Children, layerNode(l, data, offset))
		if _, failed := l.(*gopacket.DecodeFailure); failed {
			// Nothing follows a decode failure.
			return root
		}
		contents, payload := len(l.LayerContents()), len(l.LayerPayload())
		next := offset + contents
		// A payload too long to lie behind the layer's header inside the frame lies within the header itself (802.11
		// information elements), so the next layers start there.
		if inside := offset + contents - payload; contents+payload > len(data)-offset && inside > offset {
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
		root.Children = append(root.Children, &model.Node{Name: "Packet is truncated", Field: "frame.truncated", Show: "Packet is truncated"})
	}
	return root
}

func layerNode(l gopacket.Layer, data []byte, offset int) *model.Node {
	switch v := l.(type) {
	case *gopacket.Payload, *gopacket.Fragment:
		return dataNode(l.LayerContents(), offset)
	case *gopacket.DecodeFailure:
		// Decoding stops here, so the failure stands for every byte that is left.
		return &model.Node{Name: "Malformed Packet", Abbr: "malformed", Show: "Malformed Packet: " + v.Error().Error(),
			Offset: offset, Length: max(len(data)-offset, 0)}
	}
	node := &model.Node{Name: DisplayName(l.LayerType()), Abbr: Abbr(l.LayerType()), Offset: min(offset, len(data))}
	node.Length = min(len(l.LayerContents()), len(data)-node.Offset)
	if node.Length > 0 {
		// A layer gopacket listed but failed to decode has no header bytes, so its fields are all zero.
		node.Children = structFields(reflect.ValueOf(l), node.Abbr)
	}
	return node
}

func dataNode(b []byte, offset int) *model.Node {
	return &model.Node{Name: "Data", Abbr: "data", Show: fmt.Sprintf("%d byte(s)", len(b)), Offset: offset, Length: len(b)}
}
