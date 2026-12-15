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
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

// behindExtension puts an extension header between an Ethernet and an IPv6 header and what follows it.
func behindExtension(next layers.IPProtocol, header, rest []byte) []byte {
	return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(next), gopacket.Payload(append(header, rest...)))
}

// address is a 2001:db8:: address that ends with the bytes given.
func address(last ...byte) []byte {
	a := make([]byte, 16)
	copy(a, []byte{0x20, 0x01, 0x0d, 0xb8})
	copy(a[len(a)-len(last):], last)
	return a
}

func TestIPv6Options(t *testing.T) {
	after := testpackets.Build(testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi")))
	home := address(1)
	checkGolden(t, "ipv6options.json", []goldenCase{
		{"hop-by-hop with Pad1, PadN, Router Alert and an unknown option",
			behindExtension(layers.IPProtocolIPv6HopByHop, []byte{17, 1, 0, 1, 2, 0, 0, 5, 2, 0, 0, 0x6a, 2, 0xaa, 0xbb, 0}, after), layers.LinkTypeEthernet, "ipv6_hopopts", 0},
		{"hop-by-hop with Router Alert, Jumbo Payload and PadN",
			behindExtension(layers.IPProtocolIPv6HopByHop, []byte{59, 2, 5, 2, 0, 0, 0xc2, 4, 0, 1, 0, 0, 1, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, nil), layers.LinkTypeEthernet, "ipv6_hopopts", 0},
		{"destination options with a Home Address",
			behindExtension(layers.IPProtocolIPv6Destination, append(append([]byte{17, 2, 0xc9, 16}, home...), 1, 2, 0, 0), after), layers.LinkTypeEthernet, "ipv6_dstopts", 0},
		{"destination options with a Home Address option that is too short",
			behindExtension(layers.IPProtocolIPv6Destination, []byte{17, 1, 0xc9, 2, 0xaa, 0xbb, 1, 8, 0, 0, 0, 0, 0, 0, 0, 0}, after), layers.LinkTypeEthernet, "ipv6_dstopts", 0},
		// gopacket keeps a Destination Options header whose options it cannot read, so this one reaches the decoder.
		{"destination option that runs past the header",
			behindExtension(layers.IPProtocolIPv6Destination, []byte{17, 0, 5, 20, 0, 0, 0, 0}, after), layers.LinkTypeEthernet, "ipv6_dstopts", 0},
	})
}

func TestIPv6OptionsRejectAnOptionThatDoesNotFit(t *testing.T) {
	frame := make([]byte, 62)
	copy(frame[54:], []byte{17, 0, 5, 9, 0, 0, 0, 0})
	node := &model.Node{Name: "IPv6 Hop-by-Hop Option", Abbr: "ipv6_hopopts"}
	b := newBuilder(node, frame, 54, frame[54:])
	decodeHopByHop(b)
	children := b.finish().Children
	last := children[len(children)-1]
	if last.Name != "[Malformed]" || last.Offset != 56 || last.Length != 6 || last.Show != "[Malformed: option 0x05 is 11 bytes long, which does not fit into the 6 bytes left]" {
		t.Errorf("last child = %+v, want [Malformed] covering the option and what follows it", last)
	}
}

func TestIPv6Routing(t *testing.T) {
	home, away := address(1), address(2)
	checkGolden(t, "ipv6routing.json", []goldenCase{
		{"type 2 with a home address", behindExtension(layers.IPProtocolIPv6Routing, append([]byte{59, 2, 2, 1, 0, 0, 0, 0}, home...), nil), layers.LinkTypeEthernet, "ipv6_routing", 0},
		{"segment routing with two segments", behindExtension(layers.IPProtocolIPv6Routing, append(append([]byte{59, 4, 4, 1, 1, 0, 0, 0}, home...), away...), nil), layers.LinkTypeEthernet, "ipv6_routing", 0},
		{"segment routing whose last entry runs past the header", behindExtension(layers.IPProtocolIPv6Routing, append([]byte{59, 2, 4, 1, 5, 0, 0, 0}, home...), nil), layers.LinkTypeEthernet, "ipv6_routing", 0},
		{"a type without a decoder", behindExtension(layers.IPProtocolIPv6Routing, []byte{59, 1, 99, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}, nil), layers.LinkTypeEthernet, "ipv6_routing", 0},
	})
}

func TestIPv6Fragment(t *testing.T) {
	// blocks is the offset in 8-byte blocks, the way the header carries it: its 13 bits start at bit 15 of the word.
	fragment := func(next layers.IPProtocol, blocks uint16, more bool, id uint32) []byte {
		word := blocks<<3 | uint16(boolByte(more))
		header := []byte{byte(next), 0, byte(word >> 8), byte(word), byte(id >> 24), byte(id >> 16), byte(id >> 8), byte(id)}
		return behindExtension(layers.IPProtocolIPv6Fragment, header, make([]byte, 8))
	}
	checkGolden(t, "ipv6fragment.json", []goldenCase{
		{"first fragment", fragment(layers.IPProtocolUDP, 0, true, 0x12345678), layers.LinkTypeEthernet, "ipv6_frag", 0},
		{"later fragment", fragment(layers.IPProtocolUDP, 185, false, 0xdeadbeef), layers.LinkTypeEthernet, "ipv6_frag", 0},
	})
}

func boolByte(b bool) byte {
	if b {
		return 1
	}
	return 0
}
