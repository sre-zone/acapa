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
	"encoding/binary"
	"reflect"
	"testing"

	"github.com/gopacket/gopacket/layers"
)

func smb2TestPayload(command uint16, status uint32) []byte {
	b := make([]byte, 68)
	b[3] = 64
	copy(b[4:], []byte{0xfe, 'S', 'M', 'B'})
	b[4+4] = 64
	b[4+8], b[4+9], b[4+10], b[4+11] = byte(status), byte(status>>8), byte(status>>16), byte(status>>24)
	b[4+12], b[4+13] = byte(command), byte(command>>8)
	b[4+24] = 1
	return b
}

func nbnsTestPayload(flags uint16) []byte {
	b := make([]byte, 12+33+4)
	binary.BigEndian.PutUint16(b[2:4], flags)
	binary.BigEndian.PutUint16(b[4:6], 1)
	b[12] = 32
	raw := make([]byte, 16)
	for i := range raw {
		raw[i] = ' '
	}
	copy(raw, []byte("TEST"))
	raw[15] = 0
	for i, c := range raw {
		b[13+i*2] = 'A' + c>>4
		b[14+i*2] = 'A' + c&0x0f
	}
	b[45], b[46] = 0, 0x20
	b[47], b[48] = 0, 1
	return b
}

func TestExtraApplicationProtocols(t *testing.T) {
	quic := []byte{0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 4, 1, 2, 3, 4}
	mqttConnect := []byte{0x10, 14, 0, 4, 'M', 'Q', 'T', 'T', 4, 2, 0, 30, 0, 2, 'c', '1'}
	mqttPublish := []byte{0x30, 9, 0, 3, 'a', '/', 'b', 0, 1, 'h', 'i'}
	pgQuery := append([]byte{'Q', 0, 0, 0, 13}, []byte("SELECT 1\x00")...)
	pgQueryNoNUL := append([]byte{'Q', 0, 0, 0, 12}, []byte("SELECT 1")...)
	nbns := nbnsTestPayload(0x0100)
	cases := []struct {
		name     string
		data     []byte
		protocol string
		service  string
		layers   []string
		info     string
	}{
		{"QUIC long header", appUDP(40000, 443, quic), "QUIC", "quic", []string{"eth", "ipv4", "udp", "quic"}, "QUIC Long Header, Version 0x00000001"},
		{"SMB2 negotiate", appTCP(40000, 445, smb2TestPayload(0, 0)), "SMB", "smb", []string{"eth", "ipv4", "tcp", "smb"}, "SMB2 Negotiate (0x00000000)"},
		{"SMB2 tree connect denied", appTCP(40000, 445, smb2TestPayload(3, 0xc0000022)), "SMB", "smb", []string{"eth", "ipv4", "tcp", "smb"}, "SMB2 Tree Connect (0xc0000022)"},
		{"MQTT CONNECT", appTCP(40000, 1883, mqttConnect), "MQTT", "mqtt", []string{"eth", "ipv4", "tcp", "mqtt"}, "MQTT CONNECT"},
		{"MQTT PUBLISH", appTCP(40000, 1883, mqttPublish), "MQTT", "mqtt", []string{"eth", "ipv4", "tcp", "mqtt"}, "MQTT PUBLISH a/b"},
		{"MySQL query", appTCP(40000, 3306, []byte{8, 0, 0, 0, 3, 'S', 'E', 'L', 'E', 'C', 'T', 1}), "MySQL", "mysql", []string{"eth", "ipv4", "tcp", "mysql"}, "MySQL COM_QUERY"},
		{"PostgreSQL startup", appTCP(40000, 5432, []byte{0, 0, 0, 8, 0, 3, 0, 0}), "PostgreSQL", "postgresql", []string{"eth", "ipv4", "tcp", "pgsql"}, "PostgreSQL Startup"},
		{"PostgreSQL SSLRequest", appTCP(40000, 5432, []byte{0, 0, 0, 8, 4, 210, 22, 47}), "PostgreSQL", "postgresql", []string{"eth", "ipv4", "tcp", "pgsql"}, "PostgreSQL SSLRequest"},
		{"PostgreSQL Sync five bytes", appTCP(40000, 5432, []byte{'S', 0, 0, 0, 4}), "PostgreSQL", "postgresql", []string{"eth", "ipv4", "tcp", "pgsql"}, "PostgreSQL Sync"},
		{"PostgreSQL query", appTCP(40000, 5432, pgQuery), "PostgreSQL", "postgresql", []string{"eth", "ipv4", "tcp", "pgsql"}, "PostgreSQL Query: SELECT 1"},
		{"PostgreSQL query without NUL", appTCP(40000, 5432, pgQueryNoNUL), "PostgreSQL", "postgresql", []string{"eth", "ipv4", "tcp", "pgsql"}, "PostgreSQL Query: SELECT 1"},
		{"Syslog", appUDP(40000, 514, []byte("<34>Oct 11 22:14:15 host app: hello")), "Syslog", "syslog", []string{"eth", "ipv4", "udp", "syslog"}, "Syslog [2] Oct 11 22:14:15 host app: hello"},
		{"NBNS query", appUDP(40000, 137, nbns), "NBNS", "nbns", []string{"eth", "ipv4", "udp", "nbns"}, "NBNS Query TEST"},
		{"NBNS response", appUDP(137, 40000, nbnsTestPayload(0x8500)), "NBNS", "nbns", []string{"eth", "ipv4", "udp", "nbns"}, "NBNS Response"},
		{"FTP response", appTCP(21, 40000, []byte("220 ready\r\n")), "FTP", "ftp", []string{"eth", "ipv4", "tcp", "ftp"}, "FTP 220 ready"},
		{"FTP line", appTCP(40000, 21, []byte("USER bob\r\n")), "FTP", "ftp", []string{"eth", "ipv4", "tcp", "ftp"}, "FTP USER bob"},
		{"SMTP line", appTCP(40000, 25, []byte("EHLO mail.example\r\n")), "SMTP", "smtp", []string{"eth", "ipv4", "tcp", "smtp"}, "SMTP EHLO mail.example"},
		{"POP3 line", appTCP(40000, 110, []byte("+OK ready\r\n")), "POP3", "pop3", []string{"eth", "ipv4", "tcp", "pop3"}, "POP3 +OK ready"},
		{"IMAP line", appTCP(40000, 143, []byte("a1 LOGIN bob pw\r\n")), "IMAP", "imap", []string{"eth", "ipv4", "tcp", "imap"}, "IMAP a1 LOGIN bob pw"},
		{"IRC line", appTCP(40000, 6667, []byte("NICK bob\r\n")), "IRC", "irc", []string{"eth", "ipv4", "tcp", "irc"}, "IRC NICK bob"},
		{"Redis line", appTCP(40000, 6379, []byte("PING\r\n")), "Redis", "redis", []string{"eth", "ipv4", "tcp", "redis"}, "Redis PING"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := decodeFrame(t, tc.data, layers.LinkTypeEthernet)
			if res.Packet.Protocol != tc.protocol || res.Packet.Service != tc.service {
				t.Errorf("protocol/service = %q/%q, want %q/%q", res.Packet.Protocol, res.Packet.Service, tc.protocol, tc.service)
			}
			if !reflect.DeepEqual(res.Packet.Layers, tc.layers) {
				t.Errorf("layers = %v, want %v", res.Packet.Layers, tc.layers)
			}
			if res.Packet.Info != tc.info {
				t.Errorf("info = %q, want %q", res.Packet.Info, tc.info)
			}
		})
	}
	if res := decodeFrame(t, appUDP(40000, 443, []byte{0x16, 3, 3, 0, 5, 1, 2, 3, 4, 5}), layers.LinkTypeEthernet); res.Packet.Service != "tls" || res.Packet.Protocol != "UDP" {
		t.Errorf("non-QUIC UDP 443 decoded as %q/%q", res.Packet.Protocol, res.Packet.Service)
	}
	if res := decodeFrame(t, appTCP(40000, 5432, []byte{'Q', 0, 0, 0, 13, 'x'}), layers.LinkTypeEthernet); res.Packet.Protocol != "TCP" || !reflect.DeepEqual(res.Packet.Layers, []string{"eth", "ipv4", "tcp"}) {
		t.Errorf("truncated PostgreSQL decoded as %q %v", res.Packet.Protocol, res.Packet.Layers)
	}
	if res := decodeFrame(t, appUDP(40000, 137, make([]byte, 12)), layers.LinkTypeEthernet); res.Packet.Protocol != "UDP" || !reflect.DeepEqual(res.Packet.Layers, []string{"eth", "ipv4", "udp"}) {
		t.Errorf("zero-count NBNS decoded as %q %v", res.Packet.Protocol, res.Packet.Layers)
	}
}
