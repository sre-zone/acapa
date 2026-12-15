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

func TestLinuxSLL(t *testing.T) {
	payload := testpackets.Build(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(1, 2))
	mac := []byte{0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33}
	// sllHeader builds the 16-byte Linux cooked capture v1 header around the payload.
	sllHeader := func(pkt, hatype uint16, addr []byte, et layers.EthernetType) []byte {
		head := make([]byte, 16)
		binary.BigEndian.PutUint16(head[0:2], pkt)
		binary.BigEndian.PutUint16(head[2:4], hatype)
		binary.BigEndian.PutUint16(head[4:6], uint16(len(addr)))
		copy(head[6:], addr)
		binary.BigEndian.PutUint16(head[14:16], uint16(et))
		return append(head, payload...)
	}
	// sll2Header builds the 20-byte Linux cooked capture v2 header around the payload.
	sll2Header := func(pkt uint8, addr []byte, et layers.EthernetType) []byte {
		head := make([]byte, 20)
		binary.BigEndian.PutUint16(head[0:2], uint16(et))
		binary.BigEndian.PutUint32(head[4:8], 2)
		binary.BigEndian.PutUint16(head[8:10], 1)
		head[10] = pkt
		head[11] = uint8(len(addr))
		copy(head[12:], addr)
		return append(head, payload...)
	}
	checkGolden(t, "sll.json", []goldenCase{
		{"unicast to us", testpackets.SLL(layers.EthernetTypeIPv4, payload), layers.LinkType(113), "sll", 0},
		{"broadcast", sllHeader(1, 1, mac, layers.EthernetTypeIPv4), layers.LinkType(113), "sll", 0},
		{"sent by us", sllHeader(4, 1, mac, layers.EthernetTypeIPv4), layers.LinkType(113), "sll", 0},
		{"IPv4 source address", sllHeader(0, 1, []byte{10, 0, 0, 1}, layers.EthernetTypeIPv4), layers.LinkType(113), "sll", 0},
		{"8-byte source address", sllHeader(0, 1, []byte{0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33, 0x44, 0x55}, layers.EthernetTypeIPv4), layers.LinkType(113), "sll", 0},
		{"802.3 protocol type", sllHeader(0, 1, mac, layers.EthernetType(0x0001)), layers.LinkType(113), "sll", 0},
		{"Linux cooked capture v2", testpackets.SLL2(layers.EthernetTypeIPv4, payload), layers.LinkType(276), "sll2", 0},
		{"v2 multicast", sll2Header(2, mac, layers.EthernetTypeIPv4), layers.LinkType(276), "sll2", 0},
	})
}

func TestLoopback(t *testing.T) {
	ipv4 := testpackets.Build(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(1, 2))
	ipv6 := testpackets.Build(testpackets.IPv6(layers.IPProtocolTCP), testpackets.TCP(1, 2))
	checkGolden(t, "loopback.json", []goldenCase{
		{"IPv4", testpackets.Loopback(2, ipv4), layers.LinkType(0), "null", 0},
		{"IPv6 (Linux)", testpackets.Loopback(24, ipv6), layers.LinkType(0), "null", 0},
		{"IPv6 (FreeBSD)", testpackets.Loopback(28, ipv6), layers.LinkType(0), "null", 0},
		{"IPv6 (Darwin)", testpackets.Loopback(30, ipv6), layers.LinkType(0), "null", 0},
	})
}
