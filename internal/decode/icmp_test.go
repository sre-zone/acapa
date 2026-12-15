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

package decode

import (
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestICMPv4Info(t *testing.T) {
	cases := []struct {
		name string
		msg  layers.ICMPv4
		want string
	}{
		{"echo request", layers.ICMPv4{TypeCode: 8 << 8, Id: 1, Seq: 256}, "Echo (ping) request id=0x0001 seq=256 (ttl=64)"},
		{"echo reply", layers.ICMPv4{TypeCode: 0, Id: 0xabcd, Seq: 1}, "Echo (ping) reply id=0xabcd seq=1 (ttl=64)"},
		{"port unreachable", layers.ICMPv4{TypeCode: 3<<8 | 3}, "Destination unreachable (Port unreachable)"},
		{"host unreachable", layers.ICMPv4{TypeCode: 3<<8 | 1}, "Destination unreachable (Host unreachable)"},
		{"TTL exceeded", layers.ICMPv4{TypeCode: 11 << 8}, "Time-to-live exceeded (Time to live exceeded in transit)"},
		{"redirect for a host", layers.ICMPv4{TypeCode: 5<<8 | 1}, "Redirect (Redirect for host)"},
		{"timestamp request", layers.ICMPv4{TypeCode: 13 << 8}, "Timestamp request"},
		{"unknown code of a known type", layers.ICMPv4{TypeCode: 3<<8 | 99}, "Destination unreachable (Code: 99)"},
		{"unknown type", layers.ICMPv4{TypeCode: 99<<8 | 7}, "Type 99 (Code: 7)"},
	}
	for _, c := range cases {
		msg := c.msg
		data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolICMPv4), &msg, gopacket.Payload([]byte("payload")))
		if got := info(t, data, layers.LinkTypeEthernet); got != c.want {
			t.Errorf("%s: info = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestICMPv4EchoCarriesTheTTLOfThePacket(t *testing.T) {
	ip := testpackets.IPv4(layers.IPProtocolICMPv4)
	ip.TTL = 1
	data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), ip, &layers.ICMPv4{TypeCode: 8 << 8, Id: 7, Seq: 9}, gopacket.Payload([]byte("x")))
	if got := info(t, data, layers.LinkTypeEthernet); got != "Echo (ping) request id=0x0007 seq=9 (ttl=1)" {
		t.Errorf("info = %q, want the echo line with ttl=1", got)
	}
}

func TestICMPv6Info(t *testing.T) {
	body := make([]byte, 20)
	cases := []struct {
		name    string
		msg     layers.ICMPv6
		payload []byte
		want    string
	}{
		{"echo request", layers.ICMPv6{TypeCode: 128 << 8}, []byte{0, 1, 0, 2, 0xaa}, "Echo (ping) request id=0x0001 seq=2 (hop limit=64)"},
		{"echo reply", layers.ICMPv6{TypeCode: 129 << 8}, []byte{0, 1, 0, 2, 0xaa}, "Echo (ping) reply id=0x0001 seq=2 (hop limit=64)"},
		{"neighbor solicitation", layers.ICMPv6{TypeCode: 135 << 8}, body, "Neighbor Solicitation"},
		{"neighbor advertisement", layers.ICMPv6{TypeCode: 136 << 8}, body, "Neighbor Advertisement"},
		{"router solicitation", layers.ICMPv6{TypeCode: 133 << 8}, make([]byte, 4), "Router Solicitation"},
		{"router advertisement", layers.ICMPv6{TypeCode: 134 << 8}, make([]byte, 16), "Router Advertisement"},
		{"port unreachable", layers.ICMPv6{TypeCode: 1<<8 | 4}, make([]byte, 4), "Destination Unreachable (Port unreachable)"},
		{"hop limit exceeded", layers.ICMPv6{TypeCode: 3 << 8}, nil, "Time Exceeded (Hop limit exceeded in transit)"},
		{"unknown type", layers.ICMPv6{TypeCode: 200<<8 | 5}, nil, "Type 200 (Code: 5)"},
	}
	for _, c := range cases {
		msg := c.msg
		data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6), &msg, gopacket.Payload(c.payload))
		if got := info(t, data, layers.LinkTypeEthernet); got != c.want {
			t.Errorf("%s: info = %q, want %q", c.name, got, c.want)
		}
	}
}
