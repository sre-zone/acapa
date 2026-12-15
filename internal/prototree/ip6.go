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
	"net"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

func init() {
	decoders[layers.LayerTypeIPv6] = decodeIPv6
}

func decodeIPv6(b *builder) {
	ipv6Fields(b, b.node)
}

// ipv6Fields adds the fields of an IPv6 header that starts where b starts. The ICMPv6 decoder uses it for the
// header an error message carries inside it.
func ipv6Fields(b *builder, n *model.Node) {
	if !b.has(0, 40) {
		return
	}
	version := b.u8(0) >> 4
	b.field(n, 0, 1, "Version", "ipv6.version", dec(version), dec(version))
	word := b.u32(0)
	class, flow := uint8(word>>20)&0xff, word&0xfffff
	f := b.field(n, 0, 4, "Traffic Class", "ipv6.tclass", hexOf(class, 8), hexOf(class, 8)+dsShow(class>>2, class&0x03))
	dscp, ecn := class>>2, class&0x03
	b.field(f, 0, 4, "Differentiated Services Codepoint", "ipv6.tclass.dscp", dec(dscp), named(dscpNames, dscp, dec(dscp)))
	b.field(f, 0, 4, "Explicit Congestion Notification", "ipv6.tclass.ecn", dec(ecn), named(ecnNames, ecn, dec(ecn)))
	b.field(n, 0, 4, "Flow Label", "ipv6.flow", hexOf(flow, 5), hexOf(flow, 5))
	b.field(n, 4, 2, "Payload Length", "ipv6.plen", dec(b.u16(4)), dec(b.u16(4)))
	next := b.u8(6)
	b.field(n, 6, 1, "Next Header", "ipv6.nxt", dec(next), named(ipProtocols, next, dec(next)))
	b.field(n, 7, 1, "Hop Limit", "ipv6.hlim", dec(b.u8(7)), dec(b.u8(7)))
	src, dst := net.IP(b.buf[8:24]).String(), net.IP(b.buf[24:40]).String()
	b.field(n, 8, 16, "Source Address", "ipv6.src", src, src)
	b.field(n, 24, 16, "Destination Address", "ipv6.dst", dst, dst)
}
