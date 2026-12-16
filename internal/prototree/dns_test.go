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
	"net"
	"strings"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

// dnsWireName encodes a name as length-prefixed labels; the empty name is the root.
func dnsWireName(name string) []byte {
	if name == "" {
		return []byte{0}
	}
	var out []byte
	for _, label := range strings.Split(name, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

func dnsWireQuestion(name string, typ, class uint16) []byte {
	out := dnsWireName(name)
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(out, typ), class)
}

func dnsWireRecord(name string, typ, class uint16, ttl uint32, rdata []byte) []byte {
	out := dnsWireName(name)
	out = binary.BigEndian.AppendUint16(out, typ)
	out = binary.BigEndian.AppendUint16(out, class)
	out = binary.BigEndian.AppendUint32(out, ttl)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
	return append(out, rdata...)
}

// dnsWireHeader encodes the twelve bytes every message starts with.
func dnsWireHeader(id, flags uint16, counts [4]int) []byte {
	out := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16([]byte{}, id), flags)
	for _, count := range counts {
		out = binary.BigEndian.AppendUint16(out, uint16(count))
	}
	return out
}

// dnsWireMessage joins a header with its four sections, each a list of the records it holds.
func dnsWireMessage(id, flags uint16, questions, answers, authority, additional [][]byte) []byte {
	out := dnsWireHeader(id, flags, [4]int{len(questions), len(answers), len(authority), len(additional)})
	for _, section := range [][][]byte{questions, answers, authority, additional} {
		for _, record := range section {
			out = append(out, record...)
		}
	}
	return out
}

func dnsJoin(records ...[]byte) []byte {
	var out []byte
	for _, r := range records {
		out = append(out, r...)
	}
	return out
}

func dnsOverUDP(sport, dport uint16, message []byte) []byte {
	return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(sport, dport), gopacket.Payload(message))
}

func TestDNS(t *testing.T) {
	question := dnsWireQuestion("www.example.com", 1, 1)
	questions := [][]byte{question}
	none := [][]byte(nil)
	// The answers point back at the question's name, which starts at byte 12 of the message.
	pointer := []byte{0xc0, 0x0c}
	withName := func(typ, class uint16, ttl uint32, rdata []byte) []byte {
		out := append([]byte{}, pointer...)
		out = binary.BigEndian.AppendUint16(out, typ)
		out = binary.BigEndian.AppendUint16(out, class)
		out = binary.BigEndian.AppendUint32(out, ttl)
		out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
		return append(out, rdata...)
	}
	message := dnsWireMessage(0x1a2b, 0x0100, questions, none, none, none)
	overTCP := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 53),
		gopacket.Payload(binary.BigEndian.AppendUint16([]byte{}, uint16(len(message)))), gopacket.Payload(message))
	checkGolden(t, "dns.json", []goldenCase{
		{"Query for an A record", dnsOverUDP(40000, 53, dnsWireMessage(0x1a2b, 0x0100, questions, none, none, none)), layers.LinkTypeEthernet, "dns", 0},
		{"Query with two questions", dnsOverUDP(40000, 53, dnsWireMessage(0x0001, 0x0120, [][]byte{question, dnsWireQuestion("example.com", 28, 1)}, none, none, none)), layers.LinkTypeEthernet, "dns", 0},
		{"Query with an opcode Wireshark does not know", dnsOverUDP(40000, 53, dnsWireMessage(0x0002, 0x4800, questions, none, none, none)), layers.LinkTypeEthernet, "dns", 0},
		{"Response with answers that use name compression", dnsOverUDP(40000, 53, dnsWireMessage(0x1a2b, 0x8180, questions,
			[][]byte{withName(5, 1, 300, dnsWireName("example.com")), withName(1, 1, 60, []byte{93, 184, 216, 34})},
			[][]byte{withName(2, 1, 3600, dnsWireName("ns1.example.com"))},
			[][]byte{withName(1, 1, 3600, []byte{192, 0, 2, 53})})), layers.LinkTypeEthernet, "dns", 0},
		{"Response with no such name", dnsOverUDP(40000, 53, dnsWireMessage(0x1a2c, 0x8183, questions, none, none, none)), layers.LinkTypeEthernet, "dns", 0},
		{"Response with MX, TXT and SRV records", dnsOverUDP(40000, 53, dnsWireMessage(0x0003, 0x8180, questions,
			[][]byte{dnsWireRecord("example.com", 15, 1, 600, append([]byte{0, 10}, dnsWireName("mail.example.com")...)),
				dnsWireRecord("example.com", 16, 1, 60, append([]byte{5}, "hello"...)),
				dnsWireRecord("_http._tcp.example.com", 33, 1, 120, append([]byte{0, 1, 0, 5, 0x1f, 0x90}, dnsWireName("svc.example.com")...))}, none, none)), layers.LinkTypeEthernet, "dns", 0},
		{"Response with an SOA record", dnsOverUDP(40000, 53, dnsWireMessage(0x0004, 0x8580, questions,
			[][]byte{dnsWireRecord("example.com", 6, 1, 1800, func() []byte {
				out := append(dnsWireName("ns1.example.com"), dnsWireName("hostmaster.example.com")...)
				for _, v := range []uint32{2024121501, 7200, 3600, 1209600, 300} {
					out = binary.BigEndian.AppendUint32(out, v)
				}
				return out
			}())}, none, none)), layers.LinkTypeEthernet, "dns", 0},
		{"Response with an AAAA record and a record of an unknown type and class", dnsOverUDP(40000, 53, dnsWireMessage(0x0005, 0x8180, questions,
			[][]byte{dnsWireRecord("example.com", 28, 1, 300, net.ParseIP("2001:db8::1").To16()),
				dnsWireRecord("example.com", 3000, 3, 300, []byte{1, 2, 3})}, none, none)), layers.LinkTypeEthernet, "dns", 0},
		{"Response with an OPT record", dnsOverUDP(40000, 53, dnsWireMessage(0x0006, 0x8180, questions, none, none,
			[][]byte{dnsWireRecord("", 41, 4096, 0x00008000, nil)})), layers.LinkTypeEthernet, "dns", 0},
		{"Response with an OPT record whose extended RCODE and version are not zero", dnsOverUDP(40000, 53, dnsWireMessage(0x0009, 0x8180, questions, none, none,
			[][]byte{dnsWireRecord("", 41, 4096, 0x01028000, nil)})), layers.LinkTypeEthernet, "dns", 0},
		{"Response with extraneous data", dnsOverUDP(40000, 53, append(dnsWireMessage(0x0007, 0x8180, questions, none, none, none), 1, 2, 3, 4, 5, 6)), layers.LinkTypeEthernet, "dns", 0},
		{"Dynamic update", dnsOverUDP(40000, 53, dnsWireMessage(0x0008, 0x2800, [][]byte{dnsWireQuestion("example.com", 6, 1)}, none,
			[][]byte{dnsWireRecord("www.example.com", 1, 1, 300, []byte{192, 0, 2, 7})}, none)), layers.LinkTypeEthernet, "dns", 0},
		{"Message over TCP", overTCP, layers.LinkTypeEthernet, "dns", 0},
		{"mDNS query with a QU question and a QM question", dnsOverUDP(5353, 5353, dnsWireMessage(0x0000, 0x0000,
			[][]byte{dnsWireQuestion("_services._dns-sd._udp.local", 12, 0x8001), dnsWireQuestion("printer.local", 1, 1)}, none, none, none)), layers.LinkTypeEthernet, "mdns", 0},
		{"mDNS response with cache flush", dnsOverUDP(5353, 5353, dnsWireMessage(0x0000, 0x8400, none,
			[][]byte{dnsWireRecord("printer.local", 1, 0x8001, 120, []byte{192, 168, 1, 20})}, none, none)), layers.LinkTypeEthernet, "mdns", 0},
	})
}

// dnsDecodeOf runs the decoder on a message that is not part of a packet.
func dnsDecodeOf(message []byte) *model.Node {
	b := newBuilder(&model.Node{Name: "Domain Name System", Abbr: "dns"}, message, 0, message)
	decodeDNS(b)
	return b.finish()
}

func TestDNSStopsAtARecordWhoseDataIsMissing(t *testing.T) {
	record := dnsWireRecord("example.com", 1, 1, 60, []byte{1, 2, 3, 4})
	record[len(record)-5] = 5 // the data length now claims a byte the message does not hold
	root := dnsDecodeOf(dnsWireMessage(1, 0x8180, nil, [][]byte{record}, nil, nil))
	last := root.Children[len(root.Children)-1]
	if last.Name != "[Malformed]" || last.Show != "[Malformed: the record data is 5 bytes long, the message holds 4]" {
		t.Errorf("last child = %+v, want [Malformed] about the record data", last)
	}
}

func TestDNSStopsAtANameThatPointsAtItself(t *testing.T) {
	root := dnsDecodeOf(dnsWireMessage(1, 0x0100, [][]byte{{0xc0, 0x0c, 0, 1, 0, 1}}, nil, nil, nil))
	last := root.Children[len(root.Children)-1]
	if last.Name != "[Malformed]" || last.Show != "[Malformed: the name points at byte 12, which holds no name it can use]" {
		t.Errorf("last child = %+v, want [Malformed] about the name", last)
	}
}

func TestDNSResolvesASharedPointerChainOnce(t *testing.T) {
	const questionCount, chainLength = 400, 3000
	const name = "www.example.com"
	chainStart := 12 + questionCount*6
	nameAt := chainStart + chainLength*2
	message := dnsWireHeader(0x1234, 0x0100, [4]int{questionCount, 0, 0, 0})
	for i := 0; i < questionCount; i++ {
		message = binary.BigEndian.AppendUint16(message, uint16(0xc000|chainStart))
		message = binary.BigEndian.AppendUint16(message, 1)
		message = binary.BigEndian.AppendUint16(message, 1)
	}
	for i := 0; i < chainLength; i++ {
		target := nameAt
		if i+1 < chainLength {
			target = chainStart + (i+1)*2
		}
		message = binary.BigEndian.AppendUint16(message, uint16(0xc000|target))
	}
	message = append(message, dnsWireName(name)...)
	root := dnsDecodeOf(message)
	var queries *model.Node
	for _, child := range root.Children {
		if child.Name == "[Malformed]" {
			t.Fatalf("unexpected malformed node: %s", child.Show)
		}
		if child.Name == "Queries" {
			queries = child
		}
	}
	if queries == nil {
		t.Fatal("no Queries node")
	}
	if len(queries.Children) != questionCount {
		t.Fatalf("got %d questions, want %d", len(queries.Children), questionCount)
	}
	for i, q := range queries.Children {
		if len(q.Children) != 3 || q.Children[0].Value != name || q.Children[0].Length != 2 {
			t.Fatalf("question %d = %+v, want name %q in 2 bytes", i, q, name)
		}
	}
}
