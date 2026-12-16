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
	"strconv"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
)

type unsigned interface {
	~uint8 | ~uint16 | ~uint32 | ~uint64
}

type integer interface {
	~int | ~uint | unsigned
}

// builder fills the node of one protocol header that has a decoder of its own. Positions are relative to that header
// and become offsets in the whole packet, so the hex view can highlight every field.
type builder struct {
	node *model.Node
	buf  []byte
	base int
	lead int
	root *builder
	at   int
	why  string
}

// newBuilder starts a builder for the header of node: contents are its bytes and they start at offset of the packet.
func newBuilder(node *model.Node, data []byte, offset int, contents []byte) *builder {
	return newBuilderBehind(node, data, offset, 0, contents)
}

// newBuilderBehind is newBuilder for a header that gopacket handed over without the lead bytes in front of it (the
// length prefix of a DNS message over TCP). They belong to the node and can be given positions from -lead to 0.
func newBuilderBehind(node *model.Node, data []byte, offset, lead int, contents []byte) *builder {
	node.Offset = min(offset, len(data))
	node.Length = min(lead+len(contents), len(data)-node.Offset)
	b := &builder{node: node, buf: contents, base: min(node.Offset+lead, len(data)), lead: lead}
	b.root = b
	return b
}

// u8, u16 and u32 read a big-endian integer at at. Past the end of the header they mark it malformed and return 0.
func (b *builder) u8(at int) uint8 {
	if !b.has(at, 1) {
		return 0
	}
	return b.buf[at]
}

func (b *builder) u16(at int) uint16 {
	if !b.has(at, 2) {
		return 0
	}
	return uint16(b.buf[at])<<8 | uint16(b.buf[at+1])
}

func (b *builder) u32(at int) uint32 {
	if !b.has(at, 4) {
		return 0
	}
	return uint32(b.u16(at))<<16 | uint32(b.u16(at+2))
}

// bytes returns the n bytes at at, or nil when the header is shorter.
func (b *builder) bytes(at, n int) []byte {
	if !b.has(at, n) {
		return nil
	}
	return b.buf[at : at+n]
}

// has reports whether the header holds n bytes from at; when it does not, that becomes the header's problem.
func (b *builder) has(at, n int) bool {
	if at < -b.lead || n < 0 || at+n > len(b.buf) {
		b.fail(at, "%d byte(s) at %d lie beyond the %d-byte header", n, at, len(b.buf))
		return false
	}
	return true
}

// inside adds to parent a node titled title for [at, at+size) of the header and returns a builder over those bytes,
// for a header that is carried inside this one; a problem in it counts as a problem of this header.
func (b *builder) inside(parent *model.Node, at, size int, title string) *builder {
	end := min(max(at, 0), len(b.buf))
	n := b.group(parent, at, size, title, "")
	return &builder{node: n, buf: b.buf[end:min(end+size, len(b.buf))], base: b.base + end, root: b.root}
}

// fail records why the header is malformed, in the outermost builder; the first reason is the one kept.
func (b *builder) fail(at int, format string, args ...any) {
	r := b.root
	if r.why == "" {
		r.why, r.at = fmt.Sprintf(format, args...), max(b.base+at-r.base, 0)
	}
}

// ok reports whether the header has read as well-formed so far.
func (b *builder) ok() bool {
	return b.root.why == ""
}

// field adds to parent a field covering [at, at+size) of the header: value is the raw value, show what Wireshark
// displays after the title.
func (b *builder) field(parent *model.Node, at, size int, name, id, value, show string) *model.Node {
	return b.add(parent, &model.Node{Name: name, Field: id, Value: value, Show: name + ": " + show}, at, size)
}

// group adds to parent an intermediate node covering [at, at+size) of the header and returns it for its members;
// with a show it reads "name: show", as a list of options does in Wireshark.
func (b *builder) group(parent *model.Node, at, size int, name, show string) *model.Node {
	n := &model.Node{Name: name}
	if show != "" {
		n.Show = name + ": " + show
	}
	return b.add(parent, n, at, size)
}

func (b *builder) add(parent, n *model.Node, at, size int) *model.Node {
	n.Offset = b.base + min(max(at, -b.lead), len(b.buf))
	n.Length = min(size, max(len(b.buf)-max(at, -b.lead), 0))
	parent.Children = append(parent.Children, n)
	return n
}

// finish closes the header: when part of it could not be read, a [Malformed] node under the protocol node says what
// and covers the rest of the header.
func (b *builder) finish() *model.Node {
	if b.why != "" {
		// A failure recorded past the header's end maps to no bytes, so the node covers none.
		b.add(b.node, &model.Node{Name: "[Malformed]", Show: "[Malformed: " + b.why + "]"}, b.at, max(len(b.buf)-b.at, 0))
	}
	return b.node
}

// dec is the decimal text of a number, the way a field's value stores it.
func dec[V integer](v V) string {
	return strconv.FormatInt(int64(v), 10)
}

// hexOf is the hex text of a number, zero-padded to digits, the way Wireshark shows types, identifiers and checksums.
func hexOf[V unsigned](v V, digits int) string {
	return fmt.Sprintf("0x%0*x", digits, v)
}

// colonHex shows a run of bytes the way Wireshark shows a field that has no format of its own.
func colonHex(b []byte) string {
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = fmt.Sprintf("%02x", v)
	}
	return strings.Join(parts, ":")
}

// bit is the value of a one-bit flag: 1 or 0.
func bit(set bool) string {
	if set {
		return "1"
	}
	return "0"
}

// named shows a value that has a name table the way Wireshark does: "Name (value)", where value is the text of the
// value inside the parentheses; a value the table does not know shows as "Unknown (value)".
func named[V unsigned](names map[V]string, v V, value string) string {
	if name, ok := names[v]; ok {
		return name + " (" + value + ")"
	}
	return "Unknown (" + value + ")"
}

// setOrNot is the display of a boolean field that is a flag: Set or Not set.
func setOrNot(set bool) string {
	if set {
		return "Set"
	}
	return "Not set"
}

// yesNo is the display of a boolean field whose answers in Wireshark are Yes and No.
func yesNo(yes bool) string {
	if yes {
		return "Yes"
	}
	return "No"
}

// maxBlob is how many bytes of a byte-string field are shown; the rest is only counted.
const maxBlob = 128

// blob shows a byte string the way Wireshark shows a field of bytes, up to maxBlob bytes.
func blob(b []byte) string {
	if len(b) <= maxBlob {
		return colonHex(b)
	}
	return fmt.Sprintf("%s… (%d bytes)", colonHex(b[:maxBlob]), len(b))
}
