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
	"bytes"
	"fmt"
	"reflect"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func be16(vs ...uint16) []byte {
	var out []byte
	for _, v := range vs {
		out = append(out, byte(v>>8), byte(v))
	}
	return out
}

func be24(v int) []byte {
	return []byte{byte(v >> 16), byte(v >> 8), byte(v)}
}

func be32(v uint32) []byte {
	return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

// tlsRecord wraps a record body in its header.
func tlsRecord(typ byte, version uint16, body []byte) []byte {
	return append(append([]byte{typ}, be16(version, uint16(len(body)))...), body...)
}

// tlsHandshake wraps a handshake body in its header.
func tlsHandshake(typ byte, body []byte) []byte {
	return append(append([]byte{typ}, be24(len(body))...), body...)
}

// tlsExt wraps extension data in its type and length.
func tlsExt(typ uint16, data []byte) []byte {
	return append(be16(typ, uint16(len(data))), data...)
}

// tlsExtensions joins extensions behind the length of the list.
func tlsExtensions(exts ...[]byte) []byte {
	var all []byte
	for _, e := range exts {
		all = append(all, e...)
	}
	return append(be16(uint16(len(all))), all...)
}

func tlsALPN(names ...string) []byte {
	var list []byte
	for _, n := range names {
		list = append(list, byte(len(n)))
		list = append(list, n...)
	}
	return tlsExt(16, append(be16(uint16(len(list))), list...))
}

// tlsRandom returns 32 bytes: the given time in the first four, then the bytes 1 to 28.
func tlsRandom(secs uint32) []byte {
	out := be32(secs)
	for i := 1; i <= 28; i++ {
		out = append(out, byte(i))
	}
	return out
}

// tlsClientHello returns a Client Hello with the given session ID, cipher suites, compression methods and
// extension list (the bytes behind the length of the list).
func tlsClientHello(version uint16, secs uint32, sessionID []byte, suites []uint16, methods, exts []byte) []byte {
	body := be16(version)
	body = append(body, tlsRandom(secs)...)
	body = append(body, byte(len(sessionID)))
	body = append(body, sessionID...)
	body = append(body, be16(uint16(len(suites)*2))...)
	for _, s := range suites {
		body = append(body, be16(s)...)
	}
	body = append(body, byte(len(methods)))
	body = append(body, methods...)
	return append(body, exts...)
}

func tlsServerHello(version uint16, secs uint32, sessionID []byte, suite uint16, exts []byte) []byte {
	body := be16(version)
	body = append(body, tlsRandom(secs)...)
	body = append(body, byte(len(sessionID)))
	body = append(body, sessionID...)
	body = append(body, be16(suite)...)
	body = append(body, 0)
	return append(body, exts...)
}

func tlsOverTCP(sport, dport uint16, records []byte) []byte {
	return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(sport, dport), gopacket.Payload(records))
}

func TestTLS(t *testing.T) {
	const v12, v13 = 0x0303, 0x0304
	name := append(append(be16(14), 0), append(be16(11), "example.com"...)...)
	shares := append(append(be16(0x001d, 4), 1, 2, 3, 4), append(be16(0x0017, 2), 9, 9)...)
	certs := append(append(be24(5), 1, 2, 3, 4, 5), append(be24(3), 6, 7, 8)...)
	entry := append(append(be24(4), 1, 2, 3, 4), be16(0)...)
	checkGolden(t, "tls.json", []goldenCase{
		{"Client Hello with extensions", tlsOverTCP(40000, 443, tlsRecord(22, v12, tlsHandshake(1, tlsClientHello(v12, 1700000000, nil,
			[]uint16{0x1301, 0xc02f, 0x3a3a}, []byte{0}, tlsExtensions(
				tlsExt(0, name),
				tlsALPN("h2", "http/1.1"),
				tlsExt(10, be16(6, 0x001d, 0x0017, 0x3a3a)),
				tlsExt(43, append([]byte{6}, be16(v13, v12, 0x3a3a)...)),
				tlsExt(51, append(be16(uint16(len(shares))), shares...)),
				tlsExt(0x1234, []byte{1, 2, 3}),
				tlsExt(0x3a3a, nil),
				tlsExt(13, []byte{4, 3, 8, 4}),
			))))), layers.LinkTypeEthernet, "tls", 0},
		{"Client Hello without extensions", tlsOverTCP(40000, 443, testpackets.TLSClientHello()), layers.LinkTypeEthernet, "tls", 0},
		{"Client Hello in a record of version TLS 1.3", tlsOverTCP(40000, 443, tlsRecord(22, v13, tlsHandshake(1, tlsClientHello(v12, 1700000000, nil,
			[]uint16{0x1301}, []byte{0}, nil)))), layers.LinkTypeEthernet, "tls", 0},
		{"Server Hello with extensions", tlsOverTCP(443, 40000, tlsRecord(22, v12, tlsHandshake(2, tlsServerHello(v12, 1700000001, nil, 0x1301, tlsExtensions(
			tlsExt(43, be16(v13)),
			tlsExt(51, be16(0x001d, 4, 1, 2, 3, 4)),
			tlsALPN("h2"),
			tlsExt(11, []byte{1, 0}),
			tlsExt(65281, []byte{0}),
		))))), layers.LinkTypeEthernet, "tls", 0},
		{"Server Hello with a session ID", tlsOverTCP(443, 40000, tlsRecord(22, v12, tlsHandshake(2, tlsServerHello(v12, 1700000001, []byte{0xaa, 0xbb, 0xcc, 0xdd}, 0xc02f, nil)))),
			layers.LinkTypeEthernet, "tls", 0},
		{"Certificate with two certificates", tlsOverTCP(443, 40000, tlsRecord(22, v12, tlsHandshake(11, append(be24(len(certs)), certs...)))), layers.LinkTypeEthernet, "tls", 0},
		{"Certificate of TLS 1.3 with a request context", tlsOverTCP(443, 40000, tlsRecord(22, v12, tlsHandshake(11,
			append(append([]byte{3}, 'a', 'b', 'c'), append(be24(len(entry)), entry...)...)))), layers.LinkTypeEthernet, "tls", 0},
		{"Several handshake messages in one record", tlsOverTCP(443, 40000, tlsRecord(22, v12, append(tlsHandshake(14, nil), tlsHandshake(20, make([]byte, 12))...))),
			layers.LinkTypeEthernet, "tls", 0},
		{"Handshake message that goes on in another record", tlsOverTCP(443, 40000, tlsRecord(22, v12, append([]byte{11, 0, 0, 100}, make([]byte, 10)...))),
			layers.LinkTypeEthernet, "tls", 0},
		{"Handshake message that goes on behind another one", tlsOverTCP(443, 40000, tlsRecord(22, v12, append(tlsHandshake(14, nil), 1, 0, 0, 50, 9, 9))),
			layers.LinkTypeEthernet, "tls", 0},
		{"Encrypted handshake record", tlsOverTCP(443, 40000, tlsRecord(22, v12, append([]byte{99, 0, 0, 20}, make([]byte, 20)...))), layers.LinkTypeEthernet, "tls", 0},
		{"Encrypted handshake record that starts with zero bytes", tlsOverTCP(443, 40000, tlsRecord(22, v12, append(make([]byte, 9), tlsRandom(1700000000)...))), layers.LinkTypeEthernet, "tls", 0},
		{"Change Cipher Spec and an alert", tlsOverTCP(40000, 443, append(tlsRecord(20, v12, []byte{1}), tlsRecord(21, v12, []byte{2, 40})...)), layers.LinkTypeEthernet, "tls", 0},
		{"Alert that closes the connection", tlsOverTCP(40000, 443, tlsRecord(21, v12, []byte{1, 0})), layers.LinkTypeEthernet, "tls", 0},
		{"Alert of a level and a description Wireshark does not know", tlsOverTCP(40000, 443, tlsRecord(21, v12, []byte{7, 200})), layers.LinkTypeEthernet, "tls", 0},
		{"Encrypted alert", tlsOverTCP(40000, 443, tlsRecord(21, v12, []byte{1, 2, 3})), layers.LinkTypeEthernet, "tls", 0},
		{"Application Data", tlsOverTCP(40000, 443, tlsRecord(23, v12, []byte{1, 2, 3, 4, 5, 6, 7, 8})), layers.LinkTypeEthernet, "tls", 0},
		{"Application Data of 140 bytes", tlsOverTCP(40000, 443, tlsRecord(23, v12, bytes.Repeat([]byte{0x5a}, 140))), layers.LinkTypeEthernet, "tls", 0},
		{"Heartbeat record", tlsOverTCP(40000, 443, tlsRecord(24, v12, []byte{1, 0, 2})), layers.LinkTypeEthernet, "tls", 0},
		{"Record cut by the end of the segment", tlsOverTCP(40000, 443, append([]byte{22, 3, 3, 1, 44}, make([]byte, 10)...)), layers.LinkTypeEthernet, "tls", 0},
		{"Record of an unknown type", tlsOverTCP(40000, 443, tlsRecord(42, v12, []byte{1, 2, 3})), layers.LinkTypeEthernet, "tls", 0},
		{"Bytes that are not a record behind a record", tlsOverTCP(40000, 443, append(tlsRecord(20, v12, []byte{1}), 0x30, 0x82, 0x01, 0x1e, 1, 2, 3, 4, 5, 6, 7)), layers.LinkTypeEthernet, "tls", 0},
		{"Record of a version Wireshark does not know", tlsOverTCP(40000, 443, tlsRecord(22, 0x0305, tlsHandshake(1, tlsClientHello(v12, 1700000000, nil, []uint16{0x1301}, []byte{0}, nil)))),
			layers.LinkTypeEthernet, "tls", 0},
		{"Record whose header the segment cuts", tlsOverTCP(40000, 443, append(tlsRecord(20, v12, []byte{1}), 22, 3, 3)), layers.LinkTypeEthernet, "tls", 0},
		{"Client Hello that ends inside its cipher suites", tlsOverTCP(40000, 443, tlsRecord(22, v12, tlsHandshake(1, tlsClientHello(v12, 1700000000, nil, []uint16{0x1301}, []byte{0}, nil)[:37]))),
			layers.LinkTypeEthernet, "tls", 0},
	})
}

func TestTLSIsShownOnEveryPortGopacketTakesForTLS(t *testing.T) {
	cut := append([]byte{23, 3, 3, 0, 200}, 1, 2, 3)
	for _, port := range []uint16{443, 636, 989, 990, 992, 993, 994, 995, 5061, 5082, 5083} {
		for _, c := range []struct {
			name         string
			sport, dport uint16
		}{{"to the port", 40000, port}, {"from the port", port, 40000}} {
			t.Run(fmt.Sprintf("%d %s", port, c.name), func(t *testing.T) {
				data := tlsOverTCP(c.sport, c.dport, cut)
				root := Build(data, frameOf(data), decode(data, layers.LinkTypeEthernet), nil)
				want := []string{"eth@0+14", "ipv4@14+20", "tcp@34+20", "tls@54+8"}
				if got := outline(root); !reflect.DeepEqual(got, want) {
					t.Errorf("outline = %v, want %v", got, want)
				}
			})
		}
	}
}

func TestTLSStaysDataOnAPortGopacketDoesNotTakeForTLS(t *testing.T) {
	payload := append([]byte{23, 3, 3, 0, 200}, 1, 2, 3)
	data := tlsOverTCP(40000, 4443, payload)
	root := Build(data, frameOf(data), decode(data, layers.LinkTypeEthernet), nil)
	want := []string{"eth@0+14", "ipv4@14+20", "tcp@34+20", "data@54+8"}
	if got := outline(root); !reflect.DeepEqual(got, want) {
		t.Errorf("outline = %v, want %v", got, want)
	}
}

// TestTLSIsReadHereWhetherOrNotGopacketDecodesIt shows that the TLS layer is this package's own, over the whole
// payload, for segments gopacket decodes as TLS and for segments it does not.
func TestTLSIsReadHereWhetherOrNotGopacketDecodesIt(t *testing.T) {
	for _, c := range []struct {
		name    string
		payload []byte
	}{
		{"records gopacket decodes", testpackets.TLSClientHello()},
		{"a record gopacket cannot decode", append([]byte{23, 3, 3, 0, 200}, 1, 2, 3)},
		{"bytes that are not TLS", []byte("TCP payload that is not TLS")},
	} {
		t.Run(c.name, func(t *testing.T) {
			data := tlsOverTCP(40000, 443, c.payload)
			ls := decode(data, layers.LinkTypeEthernet)
			if len(ls) != 4 {
				t.Fatalf("layers = %d, want 4", len(ls))
			}
			m, ok := ls[3].(*Message)
			if !ok || m.LayerType() != layers.LayerTypeTLS || !bytes.Equal(m.LayerContents(), c.payload) {
				t.Errorf("layer = %#v, want the TLS layer of this package over %d bytes", ls[3], len(c.payload))
			}
		})
	}
}
