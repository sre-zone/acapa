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

func TestARP(t *testing.T) {
	checkGolden(t, "arp.json", []goldenCase{
		{"request", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()), layers.LinkTypeEthernet, "arp", 0},
		{"reply", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPReply()), layers.LinkTypeEthernet, "arp", 0},
		{"reverse request", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP),
			&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4, Operation: 3,
				SourceHwAddress:   []byte{0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33},
				SourceProtAddress: []byte{10, 0, 0, 1},
				DstHwAddress:      []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff},
				DstProtAddress:    []byte{10, 0, 0, 2}}), layers.LinkTypeEthernet, "arp", 0},
		{"8-byte hardware addresses", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP),
			&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, Operation: 1,
				SourceHwAddress:   []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02},
				SourceProtAddress: []byte{10, 0, 0, 1},
				DstHwAddress:      []byte{0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33, 0x03, 0x04},
				DstProtAddress:    []byte{10, 0, 0, 2}}), layers.LinkTypeEthernet, "arp", 0},
	})
}
