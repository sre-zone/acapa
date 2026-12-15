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

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestIPv4(t *testing.T) {
	with := func(ip *layers.IPv4) []byte {
		return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), ip, testpackets.TCP(40000, 40001))
	}
	alert := testpackets.IPv4(layers.IPProtocolTCP)
	alert.Options = []layers.IPv4Option{{OptionType: 1, OptionLength: 1}, {OptionType: 20, OptionLength: 4, OptionData: []byte{0, 0}}}
	doesNotFit := append([]byte{}, with(alert)...)
	doesNotFit[36] = 12
	// gopacket reads the options of the header it serializes; the other option lists go in by hand.
	unknown := testpackets.IPv4(layers.IPProtocolUDP)
	unknown.Options = []layers.IPv4Option{{OptionType: 0x9a, OptionLength: 4, OptionData: []byte{0xaa, 0xbb}}, {OptionType: 1}}
	fragment := testpackets.IPv4(layers.IPProtocolUDP)
	fragment.Id, fragment.Flags, fragment.FragOffset = 0x1a2b, layers.IPv4MoreFragments, 185
	expedited := testpackets.IPv4(layers.IPProtocolTCP)
	expedited.TOS, expedited.Id, expedited.TTL = 0xb8, 0x3c16, 1
	checkGolden(t, "ipv4.json", []goldenCase{
		{"Expedited Forwarding, TTL 1", with(expedited), layers.LinkTypeEthernet, "ipv4", 0},
		{"Don't fragment", with(&layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, Flags: layers.IPv4DontFragment, SrcIP: expedited.SrcIP, DstIP: expedited.DstIP}), layers.LinkTypeEthernet, "ipv4", 0},
		{"Fragment other than the first", with(fragment), layers.LinkTypeEthernet, "ipv4", 0},
		{"Options: a NOP and a Router Alert", with(alert), layers.LinkTypeEthernet, "ipv4", 0},
		{"Options: an unknown one and a NOP", with(unknown), layers.LinkTypeEthernet, "ipv4", 0},
		{"Option that does not fit into the header", doesNotFit, layers.LinkTypeEthernet, "ipv4", 0},
	})
}
