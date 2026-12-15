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
	"github.com/gopacket/gopacket/layers"
)

func init() {
	decoders[layers.LayerTypeUDP] = decodeUDP
}

func decodeUDP(b *builder) {
	if !b.has(0, 8) {
		return
	}
	n := b.node
	src, dst := b.u16(0), b.u16(2)
	b.field(n, 0, 2, "Source Port", "udp.srcport", dec(src), dec(src))
	b.field(n, 2, 2, "Destination Port", "udp.dstport", dec(dst), dec(dst))
	length := b.u16(4)
	show := dec(length)
	if length < 8 {
		show += " (bogus, must be >= 8)"
	}
	b.field(n, 4, 2, "Length", "udp.length", dec(length), show)
	sum := b.u16(6)
	b.field(n, 6, 2, "Checksum", "udp.checksum", hexOf(sum, 4), hexOf(sum, 4))
}
