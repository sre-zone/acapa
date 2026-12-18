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
	"fmt"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// Additional application protocols gopacket leaves as payload.
const (
	LayerTypeQUIC gopacket.LayerType = 3100 + iota
	LayerTypeSMB
	LayerTypeMQTT
	LayerTypeMySQL
	LayerTypePostgreSQL
	LayerTypeSyslog
	LayerTypeNBNS
	LayerTypeFTP
	LayerTypeSMTP
	LayerTypePOP3
	LayerTypeIMAP
	LayerTypeIRC
	LayerTypeRedis
)

func QUIC(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypeQUIC}
}
func SMB(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypeSMB}
}
func MQTT(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypeMQTT}
}
func MySQL(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypeMySQL}
}
func PostgreSQL(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypePostgreSQL}
}
func Syslog(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypeSyslog}
}
func NBNS(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypeNBNS}
}
func FTP(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypeFTP}
}
func SMTP(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypeSMTP}
}
func POP3(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypePOP3}
}
func IMAP(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypeIMAP}
}
func IRC(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypeIRC}
}
func Redis(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypeRedis}
}

func init() {
	decoders[LayerTypeQUIC] = decodeQUIC
	decoders[LayerTypeSMB] = decodeSMB
	decoders[LayerTypeMQTT] = decodeMQTT
	decoders[LayerTypeMySQL] = decodeMySQL
	decoders[LayerTypePostgreSQL] = decodePostgreSQL
	decoders[LayerTypeSyslog] = decodeSyslog
	decoders[LayerTypeNBNS] = decodeNBNS
	decoders[LayerTypeFTP] = decodeLineFTP
	decoders[LayerTypeSMTP] = decodeLineSMTP
	decoders[LayerTypePOP3] = decodeLinePOP3
	decoders[LayerTypeIMAP] = decodeLineIMAP
	decoders[LayerTypeIRC] = decodeLineIRC
	decoders[LayerTypeRedis] = decodeLineRedis
}

// extraTCPLayer recognises extra application protocols by well-known port and payload shape.
func extraTCPLayer(src, dst layers.TCPPort, payload []byte) gopacket.Layer {
	port := dst
	if isExtraProtocolPort(src) {
		port = src
	}
	switch uint16(port) {
	case 445, 139:
		if looksSMB(payload) {
			return SMB(payload)
		}
	case 1883:
		if looksMQTT(payload) {
			return MQTT(payload)
		}
	case 3306:
		if looksMySQL(payload) {
			return MySQL(payload)
		}
	case 5432:
		if looksPostgreSQL(payload) {
			return PostgreSQL(payload)
		}
	case 21:
		if looksPrintableLine(payload) {
			return FTP(payload)
		}
	case 25, 587:
		if looksPrintableLine(payload) {
			return SMTP(payload)
		}
	case 110:
		if looksPrintableLine(payload) {
			return POP3(payload)
		}
	case 143:
		if looksPrintableLine(payload) {
			return IMAP(payload)
		}
	case 6667:
		if looksPrintableLine(payload) {
			return IRC(payload)
		}
	case 6379:
		if looksPrintableLine(payload) || looksRedisArray(payload) {
			return Redis(payload)
		}
	}
	return nil
}

func isExtraProtocolPort(p layers.TCPPort) bool {
	switch uint16(p) {
	case 445, 139, 1883, 3306, 5432, 21, 25, 587, 110, 143, 6667, 6379:
		return true
	}
	return false
}

func extraUDPLayer(src, dst layers.UDPPort, payload []byte) gopacket.Layer {
	port := dst
	if src == 443 || src == 8443 || src == 514 || src == 137 {
		port = src
	}
	switch uint16(port) {
	case 443, 8443:
		if looksQUIC(payload) {
			return QUIC(payload)
		}
	case 514:
		if looksSyslog(payload) {
			return Syslog(payload)
		}
	case 137:
		if looksNBNS(payload) {
			return NBNS(payload)
		}
	}
	return nil
}

func looksQUIC(b []byte) bool {
	if len(b) < 5 {
		return false
	}
	if b[0]&0x80 != 0 {
		if len(b) < 7 {
			return false
		}
		return b[1]|b[2]|b[3]|b[4] != 0
	}
	return b[0]&0x40 != 0 && len(b) >= 9
}

func looksSMB(b []byte) bool {
	if len(b) >= 4 && (string(b[:4]) == "\xfeSMB" || string(b[:4]) == "\xffSMB") {
		return true
	}
	return len(b) >= 8 && b[0] == 0 && (string(b[4:8]) == "\xfeSMB" || string(b[4:8]) == "\xffSMB")
}

func looksMQTT(b []byte) bool {
	if len(b) < 2 {
		return false
	}
	typ := b[0] >> 4
	if typ < 1 || typ > 14 {
		return false
	}
	_, n, ok := mqttRemainingLength(b[1:])
	return ok && n > 0
}

func looksMySQL(b []byte) bool {
	if len(b) < 5 {
		return false
	}
	n := int(b[0]) | int(b[1])<<8 | int(b[2])<<16
	return n > 0 && n <= len(b)-4
}

func looksNBNS(b []byte) bool {
	if len(b) < 12 {
		return false
	}
	qd := int(binary.BigEndian.Uint16(b[4:6]))
	an := int(binary.BigEndian.Uint16(b[6:8]))
	ns := int(binary.BigEndian.Uint16(b[8:10]))
	ar := int(binary.BigEndian.Uint16(b[10:12]))
	if qd+an+ns+ar == 0 || qd > 8 || an > 32 || ns > 8 || ar > 8 {
		return false
	}
	return true
}

func looksPostgreSQL(b []byte) bool {
	if len(b) < 5 {
		return false
	}
	if len(b) >= 8 {
		n := int(binary.BigEndian.Uint32(b[:4]))
		if n >= 8 && n <= len(b) {
			if binary.BigEndian.Uint32(b[4:8]) == 0x00030000 || binary.BigEndian.Uint32(b[4:8]) == 80877103 {
				return true
			}
		}
	}
	if b[0] >= 'A' && b[0] <= 'Z' {
		n := int(binary.BigEndian.Uint32(b[1:5]))
		return n >= 4 && n <= len(b)-1
	}
	return false
}

func looksSyslog(b []byte) bool {
	if len(b) < 4 || b[0] != '<' {
		return false
	}
	i := 1
	for i < len(b) && i <= 4 && b[i] >= '0' && b[i] <= '9' {
		i++
	}
	return i > 1 && i < len(b) && b[i] == '>'
}

func looksPrintableLine(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	line := printableLine(b, 512)
	if line == "" {
		return false
	}
	for i := 0; i < len(line); i++ {
		if line[i] < 0x20 && line[i] != '\t' {
			return false
		}
	}
	return len(strings.TrimSpace(line)) >= 2
}

func looksRedisArray(b []byte) bool { return len(b) >= 3 && b[0] == '*' && b[1] >= '1' && b[1] <= '9' }

func printableLine(b []byte, max int) string {
	if len(b) > max {
		b = b[:max]
	}
	end := len(b)
	for i, c := range b {
		if c == '\r' || c == '\n' {
			end = i
			break
		}
	}
	line := b[:end]
	for _, c := range line {
		if c < 0x20 && c != '\t' || c > 0x7e {
			return ""
		}
	}
	return string(line)
}

func textSummary(s string, max int) string {
	s = strings.TrimSpace(printableText(s))
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

func printableText(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c == '\r' || c == '\n' || c == '\t' || c >= 0x20 && c < 0x7f {
			b.WriteRune(c)
		} else {
			b.WriteByte('.')
		}
	}
	return b.String()
}

func decodeQUIC(b *builder) {
	n := b.node
	first := b.u8(0)
	if !b.ok() {
		return
	}
	long := first&0x80 != 0
	form := "Short"
	if long {
		form = "Long"
	}
	b.field(n, 0, 1, "Header Form", "quic.header_form", dec(first>>7), form)
	var version string
	if long {
		v := b.u32(1)
		if !b.ok() {
			return
		}
		version = fmt.Sprintf("0x%08x", v)
		b.field(n, 1, 4, "Version", "quic.version", version, version)
		at := 5
		dcidLen := int(b.u8(at))
		if !b.ok() || !b.has(at+1, dcidLen) {
			return
		}
		b.field(n, at, 1, "Destination Connection ID Length", "quic.dcid_len", dec(dcidLen), dec(dcidLen))
		if dcidLen > 0 {
			b.field(n, at+1, dcidLen, "Destination Connection ID", "quic.dcid", blob(b.buf[at+1:at+1+dcidLen]), colonHex(b.buf[at+1:at+1+dcidLen]))
		}
		at += 1 + dcidLen
		scidLen := int(b.u8(at))
		if !b.ok() || !b.has(at+1, scidLen) {
			return
		}
		b.field(n, at, 1, "Source Connection ID Length", "quic.scid_len", dec(scidLen), dec(scidLen))
		if scidLen > 0 {
			b.field(n, at+1, scidLen, "Source Connection ID", "quic.scid", blob(b.buf[at+1:at+1+scidLen]), colonHex(b.buf[at+1:at+1+scidLen]))
		}
		n.Show = "QUIC Long Header, Version " + version
		return
	}
	n.Show = "QUIC Short Header"
}

func decodeSMB(b *builder) {
	n := b.node
	lead := 0
	if !looksSMB(b.buf) {
		b.fail(0, "no SMB header")
		return
	}
	if b.buf[0] == 0 && len(b.buf) >= 8 && (string(b.buf[4:8]) == "\xfeSMB" || string(b.buf[4:8]) == "\xffSMB") {
		lead = 4
		length := int(b.buf[1])<<16 | int(b.buf[2])<<8 | int(b.buf[3])
		b.field(n, 0, 4, "NetBIOS Session Length", "smb.netbios.length", dec(length), dec(length))
	}
	magic := string(b.buf[lead : lead+4])
	proto := "SMB2"
	if magic == "\xffSMB" {
		proto = "SMB1"
	}
	b.field(n, lead, 4, "Protocol ID", "smb.protocol_id", fmt.Sprintf("%x", b.buf[lead:lead+4]), fmt.Sprintf("%x", b.buf[lead:lead+4]))
	if proto == "SMB2" {
		if !b.has(lead, 64) {
			return
		}
		command := binary.LittleEndian.Uint16(b.buf[lead+12 : lead+14])
		status := binary.LittleEndian.Uint32(b.buf[lead+8 : lead+12])
		msgID := binary.LittleEndian.Uint64(b.buf[lead+24 : lead+32])
		b.field(n, lead+8, 4, "Status", "smb2.status", fmt.Sprintf("0x%08x", status), fmt.Sprintf("0x%08x", status))
		b.field(n, lead+12, 2, "Command", "smb2.command", dec(command), smb2CommandName(command))
		b.field(n, lead+24, 8, "Message ID", "smb2.message_id", dec(msgID), dec(msgID))
		n.Show = fmt.Sprintf("SMB2 %s (0x%08x)", smb2CommandName(command), status)
		return
	}
	n.Show = "SMB1"
}

func smb2CommandName(cmd uint16) string {
	names := map[uint16]string{0: "Negotiate", 1: "Session Setup", 2: "Logoff", 3: "Tree Connect", 4: "Tree Disconnect", 5: "Create", 6: "Close", 7: "Flush", 8: "Read", 9: "Write", 10: "Lock", 11: "IOCTL", 12: "Cancel", 13: "Echo", 14: "Query Directory", 15: "Change Notify", 16: "Query Info", 17: "Set Info", 18: "Oplock Break"}
	if name, ok := names[cmd]; ok {
		return name
	}
	return fmt.Sprintf("Unknown(%d)", cmd)
}

func mqttRemainingLength(b []byte) (int, int, bool) {
	multiplier, value := 1, 0
	for i := 0; i < 4 && i < len(b); i++ {
		digit := int(b[i])
		value += (digit & 127) * multiplier
		if digit&128 == 0 {
			return value, i + 1, true
		}
		multiplier *= 128
	}
	return 0, 0, false
}

func mqttPacketType(t byte) string {
	names := []string{"Reserved", "CONNECT", "CONNACK", "PUBLISH", "PUBACK", "PUBREC", "PUBREL", "PUBCOMP", "SUBSCRIBE", "SUBACK", "UNSUBSCRIBE", "UNSUBACK", "PINGREQ", "PINGRESP", "DISCONNECT", "AUTH"}
	if int(t) < len(names) {
		return names[t]
	}
	return fmt.Sprintf("Unknown(%d)", t)
}

func decodeMQTT(b *builder) {
	n := b.node
	if len(b.buf) < 2 {
		b.fail(0, "MQTT fixed header truncated")
		return
	}
	typ := b.buf[0] >> 4
	flags := b.buf[0] & 0x0f
	name := mqttPacketType(typ)
	b.field(n, 0, 1, "Packet Type", "mqtt.type", dec(typ), name)
	b.field(n, 0, 1, "Flags", "mqtt.flags", fmt.Sprintf("0x%x", flags), fmt.Sprintf("0x%x", flags))
	rem, size, ok := mqttRemainingLength(b.buf[1:])
	if !ok {
		b.fail(1, "invalid MQTT remaining length")
		return
	}
	b.field(n, 1, size, "Remaining Length", "mqtt.remaining_length", dec(rem), dec(rem))
	at := 1 + size
	if typ == 3 && at+2 <= len(b.buf) {
		topicLen := int(binary.BigEndian.Uint16(b.buf[at : at+2]))
		b.field(n, at, 2, "Topic Length", "mqtt.topic_len", dec(topicLen), dec(topicLen))
		if topicLen > 0 && at+2+topicLen <= len(b.buf) {
			topic := string(b.buf[at+2 : at+2+topicLen])
			b.field(n, at+2, topicLen, "Topic", "mqtt.topic", textSummary(topic, 128), textSummary(topic, 128))
			n.Show = fmt.Sprintf("MQTT PUBLISH %s", textSummary(topic, 80))
			return
		}
	}
	if typ == 1 && at+10 <= len(b.buf) {
		protoLen := int(binary.BigEndian.Uint16(b.buf[at : at+2]))
		if protoLen == 4 && string(b.buf[at+2:at+6]) == "MQTT" {
			b.field(n, at+2, 4, "Protocol Name", "mqtt.protocol_name", "MQTT", "MQTT")
			b.field(n, at+6, 1, "Protocol Level", "mqtt.protocol_level", dec(b.buf[at+6]), dec(b.buf[at+6]))
			b.field(n, at+7, 1, "Connect Flags", "mqtt.connect_flags", fmt.Sprintf("0x%02x", b.buf[at+7]), fmt.Sprintf("0x%02x", b.buf[at+7]))
		}
	}
	n.Show = "MQTT " + name
}

func decodeMySQL(b *builder) {
	n := b.node
	if len(b.buf) < 4 {
		b.fail(0, "MySQL packet truncated")
		return
	}
	length := int(b.buf[0]) | int(b.buf[1])<<8 | int(b.buf[2])<<16
	seq := b.buf[3]
	b.field(n, 0, 3, "Payload Length", "mysql.payload_length", dec(length), dec(length))
	b.field(n, 3, 1, "Sequence ID", "mysql.sequence_id", dec(seq), dec(seq))
	if len(b.buf) <= 4 {
		n.Show = "MySQL"
		return
	}
	cmd := b.buf[4]
	label := fmt.Sprintf("0x%02x", cmd)
	switch cmd {
	case 0x01:
		label = "COM_QUIT"
	case 0x02:
		label = "COM_INIT_DB"
	case 0x03:
		label = "COM_QUERY"
	case 0x0e:
		label = "COM_PING"
	case 0x0a:
		label = "Handshake"
	case 0x85:
		label = "Handshake Response"
	default:
		if cmd < 0x20 {
			label = fmt.Sprintf("Command(0x%02x)", cmd)
		} else {
			label = "Response"
		}
	}
	b.field(n, 4, 1, "Command", "mysql.command", fmt.Sprintf("0x%02x", cmd), label)
	n.Show = "MySQL " + label
}

func pgMessageName(t byte) string {
	names := map[byte]string{
		'Q': "Simple Query", 'P': "Parse", 'B': "Bind", 'E': "Execute", 'D': "Describe", 'S': "Sync",
		'X': "Terminate", 'R': "Authentication", 'Z': "Ready For Query", 'T': "Row Description",
		'C': "Command Complete", 'W': "Copy Both", 'd': "Copy Data", 'c': "Copy Done",
		'1': "Parse Complete", '2': "Bind Complete", '3': "Close Complete", 'n': "No Data",
		's': "Portal Suspended", 't': "Parameter Description", 'V': "Function Call Response", 'K': "Backend Key Data",
	}
	if name, ok := names[t]; ok {
		return name
	}
	if t >= 0x20 && t <= 0x7e {
		return fmt.Sprintf("Type '%c'", t)
	}
	return fmt.Sprintf("Type 0x%02x", t)
}

func decodePostgreSQL(b *builder) {
	n := b.node
	if len(b.buf) < 5 {
		b.fail(0, "PostgreSQL message truncated")
		return
	}
	firstLen := int(binary.BigEndian.Uint32(b.buf[0:4]))
	if len(b.buf) >= 8 && firstLen >= 8 && firstLen <= len(b.buf) && binary.BigEndian.Uint32(b.buf[4:8]) == 0x00030000 {
		b.field(n, 0, 4, "Length", "pgsql.length", dec(firstLen), dec(firstLen))
		b.field(n, 4, 4, "Protocol Version", "pgsql.version", "3.0", "3.0")
		n.Show = "PostgreSQL Startup"
		return
	}
	if len(b.buf) >= 8 && firstLen == 8 && binary.BigEndian.Uint32(b.buf[4:8]) == 80877103 {
		b.field(n, 0, 4, "Length", "pgsql.length", "8", "8")
		n.Show = "PostgreSQL SSLRequest"
		return
	}
	if len(b.buf) >= 5 {
		nLen := int(binary.BigEndian.Uint32(b.buf[1:5]))
		b.field(n, 0, 1, "Message Type", "pgsql.type", string(b.buf[0]), string(b.buf[0]))
		b.field(n, 1, 4, "Length", "pgsql.length", dec(nLen), dec(nLen))
		end := 1 + nLen
		if nLen < 4 || end > len(b.buf) {
			b.fail(1, "PostgreSQL message length %d exceeds %d bytes", nLen, len(b.buf)-1)
			return
		}
		if b.buf[0] == 'Q' && end > 5 {
			raw := b.buf[5:end]
			if len(raw) > 0 && raw[len(raw)-1] == 0 {
				raw = raw[:len(raw)-1]
			}
			q := string(raw)
			b.field(n, 5, len(raw), "Query", "pgsql.query", textSummary(q, 128), textSummary(q, 128))
			n.Show = "PostgreSQL Query: " + textSummary(q, 80)
			return
		}
		n.Show = "PostgreSQL " + pgMessageName(b.buf[0])
		return
	}
	b.fail(0, "PostgreSQL message truncated")
}

func decodeSyslog(b *builder) {
	n := b.node
	if !looksSyslog(b.buf) {
		b.fail(0, "no syslog PRI header")
		return
	}
	at := 1
	for at < len(b.buf) && b.buf[at] != '>' {
		at++
	}
	pri := 0
	for _, c := range b.buf[1:at] {
		pri = pri*10 + int(c-'0')
	}
	body := strings.TrimSpace(string(b.buf[at+1:]))
	b.field(n, 0, at+1, "Priority", "syslog.priority", dec(pri), dec(pri))
	b.field(n, 0, at+1, "Facility", "syslog.facility", dec(pri/8), fmt.Sprintf("%d", pri/8))
	b.field(n, 0, at+1, "Severity", "syslog.severity", dec(pri%8), fmt.Sprintf("%d", pri%8))
	b.field(n, at+1, len(b.buf)-at-1, "Message", "syslog.message", textSummary(body, 256), textSummary(body, 256))
	n.Show = fmt.Sprintf("Syslog [%d] %s", pri%8, textSummary(body, 80))
}

func decodeNBNS(b *builder) {
	n := b.node
	if len(b.buf) < 12 {
		b.fail(0, "NBNS header truncated")
		return
	}
	id := binary.BigEndian.Uint16(b.buf[0:2])
	flags := binary.BigEndian.Uint16(b.buf[2:4])
	b.field(n, 0, 2, "Transaction ID", "nbns.id", fmt.Sprintf("0x%04x", id), fmt.Sprintf("0x%04x", id))
	b.field(n, 2, 2, "Flags", "nbns.flags", fmt.Sprintf("0x%04x", flags), fmt.Sprintf("0x%04x", flags))
	qname := ""
	if len(b.buf) > 12 && b.buf[12] > 0 {
		name, next, ok := nbnsName(b.buf, 12)
		if ok && name != "" {
			qname = name
			b.field(n, 12, next-12, "Name", "nbns.name", textSummary(qname, 128), textSummary(qname, 128))
		}
	}
	if flags&0x8000 != 0 {
		n.Show = "NBNS Response"
	} else {
		n.Show = "NBNS Query " + textSummary(qname, 80)
	}
}

func nbnsName(b []byte, at int) (string, int, bool) {
	if at >= len(b) {
		return "", at, false
	}
	length := int(b[at])
	at++
	if length == 0 {
		return "", at, true
	}
	if length == 32 && at+32 <= len(b) {
		raw := make([]byte, 16)
		for i := 0; i < 32; i += 2 {
			hi, lo := b[at+i], b[at+i+1]
			if hi < 'A' || hi > 'P' || lo < 'A' || lo > 'P' {
				return "", at, false
			}
			raw[i/2] = (hi-'A')<<4 | (lo - 'A')
		}
		at += 32
		name := strings.TrimRight(string(raw[:15]), " ")
		if raw[15] != 0 {
			name += fmt.Sprintf("<%02x>", raw[15])
		}
		return name, at, true
	}
	if at+length > len(b) {
		return "", at, false
	}
	return string(b[at : at+length]), at + length, true
}

func decodeLine(b *builder, proto string) {
	n := b.node
	raw := printableLine(b.buf, 512)
	start := 0
	for start < len(raw) && (raw[start] == ' ' || raw[start] == '\t') {
		start++
	}
	line := raw[start:]
	if strings.TrimSpace(line) == "" {
		b.fail(0, "no printable line")
		return
	}
	text := textSummary(line, 512)
	b.field(n, start, len(line), "Line", strings.ToLower(proto)+".line", text, text)
	if fields := strings.Fields(text); len(fields) > 0 {
		cmd := fields[0]
		b.field(n, start, len(cmd), "Command", strings.ToLower(proto)+".command", cmd, cmd)
	}
	n.Show = proto + " " + textSummary(text, 80)
}

func decodeLineFTP(b *builder)   { decodeLine(b, "FTP") }
func decodeLineSMTP(b *builder)  { decodeLine(b, "SMTP") }
func decodeLinePOP3(b *builder)  { decodeLine(b, "POP3") }
func decodeLineIMAP(b *builder)  { decodeLine(b, "IMAP") }
func decodeLineIRC(b *builder)   { decodeLine(b, "IRC") }
func decodeLineRedis(b *builder) { decodeLine(b, "Redis") }
