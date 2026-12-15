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

func TestIPv6(t *testing.T) {
	plain := testpackets.IPv6(layers.IPProtocolUDP)
	video := testpackets.IPv6(layers.IPProtocolUDP)
	video.TrafficClass, video.FlowLabel, video.HopLimit = 0xa2, 0x12345, 1
	checkGolden(t, "ipv6.json", []goldenCase{
		{"IPv6 header", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), plain, testpackets.UDP(40000, 40001)), layers.LinkTypeEthernet, "ipv6", 0},
		{"Traffic class and flow label", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), video, testpackets.UDP(40000, 40001)), layers.LinkTypeEthernet, "ipv6", 0},
	})
}
