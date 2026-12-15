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
	"testing"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestTCP(t *testing.T) {
	build := func(tcp *layers.TCP) []byte {
		return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp)
	}
	plain := testpackets.TCP(50123, 443)
	plain.Seq, plain.Ack, plain.Window = 2233847212, 152177654, 501
	plain.ACK = true

	syn := testpackets.TCP(50123, 443)
	syn.Seq, syn.SYN, syn.Window = 2233847212, true, 64240
	syn.Options = []layers.TCPOption{
		{OptionType: 2, OptionData: []byte{0x05, 0xb4}},
		{OptionType: 1},
		{OptionType: 4},
		{OptionType: 8, OptionData: []byte{0x00, 0x00, 0x30, 0x39, 0x00, 0x00, 0x00, 0x00}},
		{OptionType: 3, OptionData: []byte{7}},
		{OptionType: 0},
	}

	var blocks []byte
	for _, edge := range [][2]uint32{{1501, 2421}, {3131, 4051}} {
		blocks = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(blocks, edge[0]), edge[1])
	}
	sack := testpackets.TCP(443, 50123)
	sack.Seq, sack.Ack, sack.Window = 2421, 1501, 501
	sack.ACK = true
	sack.Options = []layers.TCPOption{{OptionType: 5, OptionData: blocks}, {OptionType: 1}, {OptionType: 1}}

	every := testpackets.TCP(50123, 443)
	every.Seq, every.Ack, every.Window, every.Urgent = 300, 300, 5120, 37
	every.FIN, every.SYN, every.RST, every.PSH, every.ACK = true, true, true, true, true
	every.URG, every.ECE, every.CWR, every.NS = true, true, true, true
	allFlags := build(every)
	allFlags[34+12] |= 0x0e // the three reserved bits have no field in gopacket's struct

	withOptions := []layers.TCPOption{
		{OptionType: 2, OptionData: []byte{0x05, 0xb4}},
		{OptionType: 1},
		{OptionType: 3, OptionData: []byte{7}},
		{OptionType: 8, OptionData: []byte{0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02}},
	}
	mangled := testpackets.TCP(50123, 443)
	mangled.Seq, mangled.Ack, mangled.Window = 1, 1, 65535
	mangled.ACK = true
	mangled.Options = withOptions
	badLength := build(mangled)
	badLength[34+29] = 0xff // the timestamp option's length byte now runs past the data offset

	cut := testpackets.TCP(50123, 443)
	cut.Seq, cut.SYN, cut.Window = 1, true, 64240
	cut.Options = withOptions
	truncated := build(cut)[:34+30] // the capture ends two bytes into the timestamp option

	between := testpackets.TCP(40000, 40001)
	between.SYN = true
	between.Options = []layers.TCPOption{{OptionType: 2, OptionData: []byte{5, 0xb4}}, {OptionType: 1}, {OptionType: 3, OptionData: []byte{7}}}
	tfo := testpackets.TCP(40000, 40001)
	tfo.SYN = true
	tfo.Options = []layers.TCPOption{{OptionType: 34, OptionData: []byte{1, 2, 3, 4}}}

	checkGolden(t, "tcp.json", []goldenCase{
		{"Data segment without options", build(plain), layers.LinkTypeEthernet, "tcp", 0},
		{"SYN with options ending in EOL and padding", build(syn), layers.LinkTypeEthernet, "tcp", 0},
		{"SACK with two blocks", build(sack), layers.LinkTypeEthernet, "tcp", 0},
		{"Every flag set (reserved bits patched in)", allFlags, layers.LinkTypeEthernet, "tcp", 0},
		{"Option length past the data offset (length byte patched)", badLength, layers.LinkTypeEthernet, "tcp", 0},
		{"Frame cut inside the options (truncated)", truncated, layers.LinkTypeEthernet, "tcp", 0},
		{"Capture cut between two options", build(between)[:34+24], layers.LinkTypeEthernet, "tcp", 0},
		{"Fast Open cookie", build(tfo), layers.LinkTypeEthernet, "tcp", 0},
	})
}
