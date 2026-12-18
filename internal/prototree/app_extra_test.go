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
	"reflect"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func smb2Payload() []byte {
	b := make([]byte, 68)
	b[0] = 0x00
	b[3] = 64
	copy(b[4:], []byte{0xfe, 'S', 'M', 'B'})
	b[4+4] = 64
	b[4+12] = 0
	b[4+13] = 0
	b[4+24] = 1
	return b
}

func nbnsWire(flags uint16) []byte {
	b := make([]byte, 12+33+4)
	binary.BigEndian.PutUint16(b[0:2], 0x1234)
	binary.BigEndian.PutUint16(b[2:4], flags)
	binary.BigEndian.PutUint16(b[4:6], 1)
	b[12] = 32
	raw := make([]byte, 16)
	for i := range raw {
		raw[i] = ' '
	}
	copy(raw, []byte("TEST"))
	raw[15] = 0
	raw[15] = 0
	for i, c := range raw {
		b[13+i*2] = 'A' + c>>4
		b[14+i*2] = 'A' + c&0x0f
	}
	b[45], b[46] = 0, 0x20
	b[47], b[48] = 0, 1
	return b
}

func quicLongPayload() []byte {
	return []byte{0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 4, 1, 2, 3, 4}
}

func TestApplicationLayersExtraProtocols(t *testing.T) {
	eth, ip4, tcp, udp := layers.LayerTypeEthernet, layers.LayerTypeIPv4, layers.LayerTypeTCP, layers.LayerTypeUDP
	cases := []struct {
		name string
		data []byte
		want gopacket.LayerType
	}{
		{"QUIC long header", applayersUDP(40000, 443, quicLongPayload()), LayerTypeQUIC},
		{"SMB2 negotiate", applayersTCP(40000, 445, smb2Payload()), LayerTypeSMB},
		{"MQTT CONNECT", applayersTCP(40000, 1883, []byte{0x10, 14, 0, 4, 'M', 'Q', 'T', 'T', 4, 2, 0, 30, 0, 2, 'c', '1'}), LayerTypeMQTT},
		{"MySQL query", applayersTCP(40000, 3306, []byte{8, 0, 0, 0, 3, 'S', 'E', 'L', 'E', 'C', 'T', 1}), LayerTypeMySQL},
		{"PostgreSQL startup", applayersTCP(40000, 5432, []byte{0, 0, 0, 8, 0, 3, 0, 0}), LayerTypePostgreSQL},
		{"Syslog", applayersUDP(40000, 514, []byte("<34>Oct 11 22:14:15 host app: hello")), LayerTypeSyslog},
		{"NBNS query", applayersUDP(40000, 137, nbnsWire(0x0100)), LayerTypeNBNS},
		{"FTP response from server port", applayersTCP(21, 40000, []byte("220 ready\r\n")), LayerTypeFTP},
		{"SMTP response from server port", applayersTCP(25, 40000, []byte("220 mail ESMTP\r\n")), LayerTypeSMTP},
		{"MQTT from server port", applayersTCP(1883, 40000, []byte{0x20, 2, 0, 0}), LayerTypeMQTT},
		{"FTP line", applayersTCP(40000, 21, []byte("USER bob\r\n")), LayerTypeFTP},
		{"SMTP line", applayersTCP(40000, 25, []byte("EHLO mail.example\r\n")), LayerTypeSMTP},
		{"POP3 line", applayersTCP(40000, 110, []byte("+OK ready\r\n")), LayerTypePOP3},
		{"IMAP line", applayersTCP(40000, 143, []byte("a1 LOGIN bob pw\r\n")), LayerTypeIMAP},
		{"IRC line", applayersTCP(40000, 6667, []byte("NICK bob\r\n")), LayerTypeIRC},
		{"Redis line", applayersTCP(40000, 6379, []byte("PING\r\n")), LayerTypeRedis},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ls := decode(tc.data, layers.LinkTypeEthernet)
			got := make([]gopacket.LayerType, 0, len(ls))
			for _, l := range ls {
				got = append(got, l.LayerType())
			}
			want := []gopacket.LayerType{eth, ip4, tcp, tc.want}
			if tc.want == LayerTypeQUIC || tc.want == LayerTypeSyslog || tc.want == LayerTypeNBNS {
				want[2] = udp
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("layers = %v, want %v", got, want)
			}
		})
	}

	// Non-protocol payloads on the same ports stay undecoded data.
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"non-QUIC UDP 443", applayersUDP(40000, 443, []byte{0x16, 3, 3, 0, 5, 1, 2, 3, 4, 5})},
		{"non-SMB TCP 445", applayersTCP(40000, 445, []byte("hello world"))},
		{"non-MySQL TCP 3306", applayersTCP(40000, 3306, []byte{0xff, 0xff, 0xff, 0, 1})},
		{"non-syslog UDP 514", applayersUDP(40000, 514, []byte("hello"))},
		{"binary TCP 21", applayersTCP(40000, 21, []byte{0, 1, 2, 3})},
		{"zero-count NBNS UDP 137", applayersUDP(40000, 137, make([]byte, 12))},
		{"PostgreSQL length past payload", applayersTCP(40000, 5432, []byte{'Q', 0, 0, 0, 13, 'x'})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ls := decode(tc.data, layers.LinkTypeEthernet)
			if ls[len(ls)-1].LayerType() != gopacket.LayerTypePayload {
				t.Errorf("last layer = %v, want payload", ls[len(ls)-1].LayerType())
			}
		})
	}
}
