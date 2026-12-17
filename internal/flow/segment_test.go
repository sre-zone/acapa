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

package flow

import (
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestSegmentOf(t *testing.T) {
	tcp := testpackets.TCP(40000, 80)
	tcp.Seq = 12345
	tcp.SYN, tcp.PSH, tcp.ACK = true, true, true
	tcpFrame := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		tcp,
		gopacket.Payload([]byte("hello")),
	)
	seg, ok := SegmentOf(tcpFrame, uint32(layers.LinkTypeEthernet))
	if !ok || seg.Transport != "TCP" || seg.TCPSeq != 12345 || !seg.SYN || string(seg.Payload) != "hello" {
		t.Errorf("TCP segment = %+v, ok=%v", seg, ok)
	}

	udpFrame := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolUDP),
		testpackets.UDP(53000, 9999),
		gopacket.Payload([]byte("datagram")),
	)
	seg, ok = SegmentOf(udpFrame, uint32(layers.LinkTypeEthernet))
	if !ok || seg.Transport != "UDP" || seg.TCPSeq != 0 || seg.SYN || string(seg.Payload) != "datagram" {
		t.Errorf("UDP segment = %+v, ok=%v", seg, ok)
	}

	// gopacket's DNS decoder fails on non-DNS payloads to UDP/53, but the valid
	// transport payload must still be returned.
	dnsPortFrame := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolUDP),
		testpackets.UDP(53000, 53),
		gopacket.Payload([]byte("datagram")),
	)
	if pkt := gopacket.NewPacket(dnsPortFrame, layers.LinkTypeEthernet, gopacket.Default); pkt.ErrorLayer() == nil {
		t.Fatal("non-DNS payload to UDP/53 unexpectedly has no app-layer error")
	}
	seg, ok = SegmentOf(dnsPortFrame, uint32(layers.LinkTypeEthernet))
	if !ok || seg.Transport != "UDP" || string(seg.Payload) != "datagram" {
		t.Errorf("UDP/53 non-DNS segment = %+v, ok=%v", seg, ok)
	}

	if _, ok := SegmentOf(nil, uint32(layers.LinkTypeEthernet)); ok {
		t.Error("SegmentOf(nil) ok")
	}
	if _, ok := SegmentOf([]byte{1, 2, 3}, uint32(layers.LinkTypeEthernet)); ok {
		t.Error("SegmentOf(garbage) ok")
	}
	if _, ok := SegmentOf(tcpFrame, 9999); ok {
		t.Error("SegmentOf(unknown link type) ok")
	}

	truncatedTCP := tcpFrame[:14+20+4]
	if pkt := gopacket.NewPacket(truncatedTCP, layers.LinkTypeEthernet, gopacket.Default); pkt.ErrorLayer() == nil {
		t.Fatalf("truncated TCP header frame has no error layer: %v", pkt)
	}
	if seg, ok := SegmentOf(truncatedTCP, uint32(layers.LinkTypeEthernet)); ok {
		t.Errorf("SegmentOf(truncated TCP header) = %+v, ok=true", seg)
	}
}
