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

func info(t *testing.T, data []byte, linkType layers.LinkType) string {
	t.Helper()
	return decodeFrame(t, data, linkType).Packet.Info
}

func tcpSegment(tcp *layers.TCP, payload []byte) []byte {
	return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp, gopacket.Payload(payload))
}

func TestTCPInfo(t *testing.T) {
	cases := []struct {
		name    string
		tcp     layers.TCP
		payload int
		want    string
	}{
		{"acknowledgement", layers.TCP{SrcPort: 40001, DstPort: 40000, Seq: 100, Ack: 200, ACK: true, Window: 501}, 0,
			"40001 → 40000 [ACK] Seq=100 Ack=200 Win=501 Len=0"},
		{"data", layers.TCP{SrcPort: 40000, DstPort: 40001, Seq: 1, Ack: 1, PSH: true, ACK: true, Window: 227}, 20,
			"40000 → 40001 [PSH, ACK] Seq=1 Ack=1 Win=227 Len=20"},
		{"no flags", layers.TCP{SrcPort: 1, DstPort: 2, Window: 0}, 0, "1 → 2 [.] Seq=0 Ack=0 Win=0 Len=0"},
		{"reset", layers.TCP{SrcPort: 1, DstPort: 2, RST: true, Window: 0}, 0, "1 → 2 [RST] Seq=0 Ack=0 Win=0 Len=0"},
		{"fin", layers.TCP{SrcPort: 1, DstPort: 2, FIN: true, ACK: true, Window: 9}, 0, "1 → 2 [FIN, ACK] Seq=0 Ack=0 Win=9 Len=0"},
		{"every flag", layers.TCP{SrcPort: 1, DstPort: 2, NS: true, CWR: true, ECE: true, URG: true, ACK: true, PSH: true, RST: true, SYN: true, FIN: true}, 0,
			"1 → 2 [NS, CWR, ECE, URG, SYN, FIN, PSH, ACK, RST] Seq=0 Ack=0 Win=0 Len=0"},
	}
	for _, c := range cases {
		tcp := c.tcp
		if got := info(t, tcpSegment(&tcp, make([]byte, c.payload)), layers.LinkTypeEthernet); got != c.want {
			t.Errorf("%s: info = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestTCPInfoListsTheOptionsOfASYN(t *testing.T) {
	syn := &layers.TCP{SrcPort: 40000, DstPort: 80, SYN: true, Window: 65535, Options: []layers.TCPOption{
		{OptionType: layers.TCPOptionKindMSS, OptionData: []byte{0x05, 0xb4}},
		{OptionType: layers.TCPOptionKindNop},
		{OptionType: layers.TCPOptionKindSACKPermitted},
		{OptionType: layers.TCPOptionKindTimestamps, OptionData: []byte{0, 0, 0, 5, 0, 0, 0, 0}},
		{OptionType: layers.TCPOptionKindNop},
		{OptionType: layers.TCPOptionKindWindowScale, OptionData: []byte{7}},
	}}
	want := "40000 → 80 [SYN] Seq=0 Ack=0 Win=65535 Len=0 MSS=1460 SACK_PERM TSval=5 TSecr=0 WS=7"
	if got := info(t, tcpSegment(syn, nil), layers.LinkTypeEthernet); got != want {
		t.Errorf("info of the SYN = %q, want %q", got, want)
	}

	// Options on a segment that is not a SYN stay out of the Info column.
	ack := *syn
	ack.SYN, ack.ACK = false, true
	if got := info(t, tcpSegment(&ack, nil), layers.LinkTypeEthernet); got != "40000 → 80 [ACK] Seq=0 Ack=0 Win=65535 Len=0" {
		t.Errorf("info of an ACK with options = %q, want it without the options", got)
	}
}

func TestUDPInfo(t *testing.T) {
	payload := make([]byte, 29)
	data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload(payload))
	if got, want := info(t, data, layers.LinkTypeEthernet), "40000 → 40001 Len=29"; got != want {
		t.Errorf("info = %q, want %q", got, want)
	}
}

func TestARPInfo(t *testing.T) {
	reverse, odd := testpackets.ARPRequest(), testpackets.ARPReply()
	reverse.Operation, odd.Operation = 3, 0x1234
	cases := []struct {
		name string
		arp  *layers.ARP
		want string
	}{
		{"request", testpackets.ARPRequest(), "Who has 10.0.0.9? Tell 10.0.0.1"},
		{"reply", testpackets.ARPReply(), "10.0.0.9 is at aa:bb:cc:dd:ee:ff"},
		{"reverse request", reverse, "ARP reverse request"},
		{"unknown operation", odd, "Unknown ARP opcode 0x1234"},
	}
	for _, c := range cases {
		data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), c.arp)
		if got := info(t, data, layers.LinkTypeEthernet); got != c.want {
			t.Errorf("%s: info = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestFragmentInfo(t *testing.T) {
	ip := testpackets.IPv4(layers.IPProtocolUDP)
	ip.Flags, ip.FragOffset, ip.Id = layers.IPv4MoreFragments, 1480, 0x1a2b
	ipv4Fragment := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), ip, gopacket.Payload(make([]byte, 100)))
	if got, want := info(t, ipv4Fragment, layers.LinkTypeEthernet), "Fragmented IP protocol (proto=UDP 17, off=1480, ID=0x1a2b)"; got != want {
		t.Errorf("IPv4 fragment info = %q, want %q", got, want)
	}

	frag := &layers.IPv6Fragment{NextHeader: layers.IPProtocolUDP, FragmentOffset: 185, MoreFragments: true, Identification: 0xdeadbeef}
	ipv6Fragment := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolIPv6Fragment), frag, testpackets.UDP(40000, 40001), gopacket.Payload(make([]byte, 100)))
	if got, want := info(t, ipv6Fragment, layers.LinkTypeEthernet), "Fragmented IPv6 protocol (proto=UDP 17, off=1480, ID=0xdeadbeef)"; got != want {
		t.Errorf("IPv6 fragment info = %q, want %q", got, want)
	}
}

func TestInfoFallsBackToTheProtocol(t *testing.T) {
	data := ethernet(testpackets.IPv4(200), gopacket.Payload(make([]byte, 8)))
	if got := info(t, data, layers.LinkTypeEthernet); got != "IPv4" {
		t.Errorf("info of an IPv4 packet with an unknown protocol = %q, want IPv4", got)
	}
}

func TestInfoIgnoresAFailedDecode(t *testing.T) {
	data := ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 443), gopacket.Payload([]byte("hello")))
	want := "40000 → 443 [.] Seq=0 Ack=0 Win=65535 Len=5"
	if got := info(t, data, layers.LinkTypeEthernet); got != want {
		t.Errorf("info of TCP with an undecodable payload = %q, want the TCP line %q", got, want)
	}
}

func TestInfoCountsThePayloadACaptureCutOff(t *testing.T) {
	// Each capture keeps the start of a packet whose IP header announces the whole 100-byte payload.
	tcp := ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload(make([]byte, 100)))
	udp := ethernet(testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload(make([]byte, 100)))
	udp6 := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload(make([]byte, 100)))
	hopByHop := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolIPv6HopByHop),
		gopacket.Payload(testpackets.HopByHop(layers.IPProtocolTCP, testpackets.Build(testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!"))))))
	cases := []struct {
		name string
		data []byte
		want string
	}{
		{"TCP over IPv4", tcp[:60], "40000 → 40001 [.] Seq=0 Ack=0 Win=65535 Len=100"},
		{"UDP over IPv4", udp[:60], "40000 → 40001 Len=100"},
		{"UDP over IPv6", udp6[:70], "40000 → 40001 Len=100"},
		{"TCP over IPv6 with a hop-by-hop header", hopByHop[:85], "40000 → 40001 [.] Seq=0 Ack=0 Win=65535 Len=6"},
	}
	for _, c := range cases {
		if got := info(t, c.data, layers.LinkTypeEthernet); got != c.want {
			t.Errorf("%s: info = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestInfoSkipsALayerWhoseDecodeFailed(t *testing.T) {
	data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), gopacket.Payload(make([]byte, 6)))
	if got := info(t, data, layers.LinkTypeEthernet); got != "TCP" {
		t.Errorf("info of a packet with a cut-off TCP header = %q, want just TCP; the half-read header has no trustworthy values", got)
	}
}
