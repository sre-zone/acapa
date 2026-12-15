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

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestICMPv4(t *testing.T) {
	embedded := testpackets.Build(testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(1, 2))
	message := func(typ, code uint8, sum uint16, id, seq uint16, body []byte) []byte {
		return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolICMPv4),
			&layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(typ, code), Checksum: sum, Id: id, Seq: seq}, gopacket.Payload(body))
	}
	stamps := make([]byte, 12)
	binary.BigEndian.PutUint32(stamps, 36000000)
	binary.BigEndian.PutUint32(stamps[4:], 36000500)
	binary.BigEndian.PutUint32(stamps[8:], 36001000)
	entries := []byte{10, 0, 0, 1, 0, 0, 0, 5, 10, 0, 0, 2, 0xff, 0xff, 0xff, 0xfb}
	alertHeader := testpackets.IPv4(layers.IPProtocolTCP)
	alertHeader.Options = []layers.IPv4Option{{OptionType: 1, OptionLength: 1}, {OptionType: 20, OptionLength: 4, OptionData: []byte{0, 0}}}
	checkGolden(t, "icmp.json", []goldenCase{
		{"Echo request", message(8, 0, 0x47ad, 1, 47, []byte("data!!data!!")), layers.LinkTypeEthernet, "icmp", 0},
		{"Echo reply", message(0, 0, 0xf4ad, 1, 47, []byte("reply!!")), layers.LinkTypeEthernet, "icmp", 0},
		{"Destination unreachable", message(3, 3, 0x8c7e, 0, 0, embedded), layers.LinkTypeEthernet, "icmp", 0},
		{"Fragmentation needed", message(3, 4, 0x8571, 0, 1500, embedded), layers.LinkTypeEthernet, "icmp", 0},
		{"Fragmentation needed, RFC 4884 length", message(3, 4, 0x8270, 5, 1500, embedded), layers.LinkTypeEthernet, "icmp", 0},
		{"Source quench", message(4, 0, 0x0b6d, 0, 0, embedded), layers.LinkTypeEthernet, "icmp", 0},
		{"Time exceeded", message(11, 0, 0xf4ff, 0, 0, embedded[:20]), layers.LinkTypeEthernet, "icmp", 0},
		{"Redirect", message(5, 1, 0xba81, 0x0a00, 9, embedded), layers.LinkTypeEthernet, "icmp", 0},
		{"Parameter problem", message(12, 1, 0xe4c5, 0x1400, 0, embedded), layers.LinkTypeEthernet, "icmp", 0},
		{"Timestamp request", message(13, 0, 0x3512, 1, 5, stamps), layers.LinkTypeEthernet, "icmp", 0},
		{"Router advertisement", message(9, 0, 0x71a2, 0x0202, 1800, entries), layers.LinkTypeEthernet, "icmp", 0},
		{"Address mask reply", message(18, 0, 0x6cf1, 1, 2, []byte{255, 255, 255, 0, 0, 0}), layers.LinkTypeEthernet, "icmp", 0},
		{"Address mask reply cut inside the mask", message(18, 0, 0x6cf1, 1, 2, []byte{255, 255}), layers.LinkTypeEthernet, "icmp", 0},
		{"Type without a described payload", message(6, 0, 0x62f7, 0, 0, []byte{1, 2, 3, 4, 5, 6}), layers.LinkTypeEthernet, "icmp", 0},
		{"Unknown type", message(200, 0, 0x38c4, 0, 0, []byte{1, 2, 3, 4}), layers.LinkTypeEthernet, "icmp", 0},
		{"Cut embedded IP header", message(3, 3, 0x8c7e, 0, 0, embedded[:8]), layers.LinkTypeEthernet, "icmp", 0},
		{"Embedded IPv4 header cut inside its options", message(3, 3, 0x8c7e, 0, 0, testpackets.Build(alertHeader)[:21]), layers.LinkTypeEthernet, "icmp", 0},
	})
}
