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

package app

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

func TestParseTelnet(t *testing.T) {
	client := []byte("\xff\xfb\x01root\r\nsecret\r\n")
	server := []byte("Welcome\r\nlogin: \r\nPassword: ")
	creds := ParseTelnet(client, server)
	c := findCred(creds, "telnet", "", "root")
	if c == nil || c.Password != "secret" || c.Detail != "Telnet plaintext login" {
		t.Fatalf("telnet creds = %+v", creds)
	}
	creds = ParseTelnet([]byte("root\r\npassword\r\n"), []byte("login: \r\nPassword: "))
	c = findCred(creds, "telnet", "", "root")
	if c == nil || c.Password != "password" {
		t.Fatalf("telnet literal password creds = %+v", creds)
	}
}

func TestParseSMTP(t *testing.T) {
	plain := base64.StdEncoding.EncodeToString([]byte("\x00alice\x00pass123"))
	creds := ParseSMTP([]byte("EHLO x\r\nAUTH PLAIN "+plain+"\r\n"), nil)
	c := findCred(creds, "smtp", "", "alice")
	if c == nil || c.Password != "pass123" || c.Detail != "SMTP AUTH PLAIN" {
		t.Fatalf("smtp plain creds = %+v", creds)
	}
	login := base64.StdEncoding.EncodeToString([]byte("bob")) + "\r\n" + base64.StdEncoding.EncodeToString([]byte("pw456")) + "\r\n"
	creds = ParseSMTP([]byte("AUTH LOGIN\r\n"+login), nil)
	c = findCred(creds, "smtp", "", "bob")
	if c == nil || c.Password != "pw456" || c.Detail != "SMTP AUTH LOGIN" {
		t.Fatalf("smtp login creds = %+v", creds)
	}
}

func TestParseMailAndChatProtocols(t *testing.T) {
	creds := ParsePOP3([]byte("USER popuser\r\nPASS poppass\r\n"), nil)
	if c := findCred(creds, "pop3", "", "popuser"); c == nil || c.Password != "poppass" {
		t.Errorf("pop3 creds = %+v", creds)
	}
	creds = ParseIMAP([]byte("a1 LOGIN \"imuser\" \"impass\"\r\n"), nil)
	if c := findCred(creds, "imap", "", "imuser"); c == nil || c.Password != "impass" {
		t.Errorf("imap creds = %+v", creds)
	}
	creds = ParseIRC([]byte("NICK ircnick\r\nPASS ircpass\r\n"), nil)
	if c := findCred(creds, "irc", "", "ircnick"); c == nil || c.Password != "ircpass" {
		t.Errorf("irc creds = %+v", creds)
	}
}

func TestParseRedis(t *testing.T) {
	creds := ParseRedis([]byte("*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n"), nil)
	if c := findCred(creds, "redis", "", "(default)"); c == nil || c.Password != "secret" || c.Detail != "Redis AUTH" {
		t.Fatalf("redis default creds = %+v", creds)
	}
	creds = ParseRedis([]byte("*3\r\n$4\r\nAUTH\r\n$7\r\nacluser\r\n$7\r\naclpass\r\n"), nil)
	if c := findCred(creds, "redis", "", "acluser"); c == nil || c.Password != "aclpass" {
		t.Fatalf("redis acl creds = %+v", creds)
	}
	if creds := ParseRedis([]byte("PING\r\n"), nil); len(creds) != 0 {
		t.Errorf("ping redis creds = %+v", creds)
	}
}

func TestParseRedisHostileInputs(t *testing.T) {
	inputs := [][]byte{
		[]byte("*2\r\n$4\r\nAUTH\r\n$9223372036854775807\r\n"),
		[]byte("*2\r\n$4\r\nAUTH\r\n$9223372036854775806\r\n"),
		[]byte("*2\r\n$4\r\nAUTH\r\n$9223372036854775808\r\n"),
		[]byte("*2\r\n$4\r\nAUTH\r\n$18446744073709551615\r\n"),
	}
	for _, in := range inputs {
		if creds := ParseRedis(in, nil); len(creds) != 0 {
			t.Errorf("ParseRedis(%q) = %+v, want nil", in, creds)
		}
	}
}

func TestParseRedisLargeMalformed(t *testing.T) {
	stars := bytes.Repeat([]byte("*"), 512*1024)
	if creds := ParseRedis(stars, nil); len(creds) != 0 {
		t.Fatalf("ParseRedis(stars) = %+v, want nil", creds)
	}
	lines := bytes.Repeat([]byte("*2\r\n$4\r\nAUTH\r\n$9223372036854775807\r\n"), 4096)
	if creds := ParseRedis(lines, nil); len(creds) != 0 {
		t.Fatalf("ParseRedis(malformed lines) = %+v, want nil", creds)
	}
	bad := bytes.Repeat([]byte("*x\r\n$x\r\n"), 16384)
	if creds := ParseRedis(bad, nil); len(creds) != 0 {
		t.Fatalf("ParseRedis(bad lines) = %+v, want nil", creds)
	}
}

func berWrap(tag byte, content []byte) []byte {
	if len(content) < 128 {
		return append([]byte{tag, byte(len(content))}, content...)
	}
	return append([]byte{tag, 0x82, byte(len(content) >> 8), byte(len(content))}, content...)
}

func TestParseSNMP(t *testing.T) {
	body := append(berWrap(0x02, []byte{1}), berWrap(0x04, []byte("public"))...)
	packet := berWrap(0x30, body)
	creds := ParseSNMP(packet)
	if c := findCred(creds, "snmp", "", "(community)"); c == nil || c.Password != "public" {
		t.Fatalf("snmp creds = %+v", creds)
	}
	v3 := berWrap(0x30, append(berWrap(0x02, []byte{3}), berWrap(0x04, []byte("private"))...))
	if creds := ParseSNMP(v3); len(creds) != 0 {
		t.Errorf("snmp v3 creds = %+v", creds)
	}
	v2 := berWrap(0x30, append(berWrap(0x02, []byte{2}), berWrap(0x04, []byte("private"))...))
	if creds := ParseSNMP(v2); len(creds) != 0 {
		t.Errorf("snmp version 2 creds = %+v", creds)
	}
	multi := berWrap(0x30, append(berWrap(0x02, []byte{0, 1}), berWrap(0x04, []byte("public"))...))
	if creds := ParseSNMP(multi); len(creds) != 0 {
		t.Errorf("snmp multi-byte version creds = %+v", creds)
	}
	v1Zero := berWrap(0x30, append(berWrap(0x02, []byte{0}), berWrap(0x04, []byte("public"))...))
	if c := findCred(ParseSNMP(v1Zero), "snmp", "", "(community)"); c == nil || c.Password != "public" {
		t.Errorf("snmp version 0 creds = %+v", c)
	}
}

func TestParseRADIUS(t *testing.T) {
	header := make([]byte, 20)
	header[0] = 1
	header[1] = 7
	binary.BigEndian.PutUint16(header[2:4], 45)
	userAttr := append([]byte{1, 7}, []byte("alice")...)
	passAttr := append([]byte{2, 18}, make([]byte, 16)...)
	packet := append(append(header, userAttr...), passAttr...)
	creds := ParseRADIUS(packet)
	if c := findCred(creds, "radius", "", "alice"); c == nil || c.Password != "(encrypted User-Password)" {
		t.Fatalf("radius creds = %+v", creds)
	}
	tooLong := append([]byte(nil), packet...)
	binary.BigEndian.PutUint16(tooLong[2:4], uint16(len(tooLong)+1))
	if creds := ParseRADIUS(tooLong); len(creds) != 0 {
		t.Errorf("radius oversized length creds = %+v", creds)
	}
}

func TestParseMQTT(t *testing.T) {
	mqttStr := func(s string) []byte {
		b := make([]byte, 2+len(s))
		binary.BigEndian.PutUint16(b, uint16(len(s)))
		copy(b[2:], s)
		return b
	}
	body := append(mqttStr("MQTT"), 4, 0xc2, 0, 60)
	body = append(body, mqttStr("cid")...)
	body = append(body, mqttStr("muser")...)
	body = append(body, mqttStr("mpass")...)
	packet := append([]byte{0x10, byte(len(body))}, body...)
	creds := ParseMQTT(packet)
	if c := findCred(creds, "mqtt", "", "muser"); c == nil || c.Password != "mpass" || c.Detail != "MQTT CONNECT" {
		t.Fatalf("mqtt creds = %+v", creds)
	}
	if creds := ParseMQTT([]byte{0x30, 0x02, 0, 0}); len(creds) != 0 {
		t.Errorf("non-connect mqtt creds = %+v", creds)
	}
}

func TestParseMQTTHostileInputs(t *testing.T) {
	if creds := ParseMQTT([]byte{0x10, 0x80, 0x80, 0x80, 0x80, 0x00}); len(creds) != 0 {
		t.Errorf("unterminated remaining length creds = %+v", creds)
	}
	if creds := ParseMQTT([]byte{0x10, 0x10, 0x00, 0x04, 'M', 'Q', 'T', 'T'}); len(creds) != 0 {
		t.Errorf("truncated mqtt creds = %+v", creds)
	}
	mqttStr := func(s string) []byte {
		b := make([]byte, 2+len(s))
		binary.BigEndian.PutUint16(b, uint16(len(s)))
		copy(b[2:], s)
		return b
	}
	body := append(mqttStr("MQTT"), 4, 0xc2, 0, 60)
	body = append(body, mqttStr("cid")...)
	body = append(body, mqttStr("muser")...)
	body = append(body, mqttStr("mpass")...)
	shortRemaining := append([]byte{0x10, 20}, body...)
	if creds := ParseMQTT(shortRemaining); len(creds) != 0 {
		t.Errorf("short remaining length creds = %+v", creds)
	}
}

func TestParseLDAP(t *testing.T) {
	bind := append(berWrap(0x02, []byte{3}), berWrap(0x04, []byte("cn=admin,dc=example,dc=com"))...)
	bind = append(bind, berWrap(0x80, []byte("ldap-pass"))...)
	msg := append(berWrap(0x02, []byte{1}), berWrap(0x60, bind)...)
	packet := berWrap(0x30, msg)
	creds := ParseLDAP(packet)
	if c := findCred(creds, "ldap", "", "cn=admin,dc=example,dc=com"); c == nil || c.Password != "ldap-pass" {
		t.Fatalf("ldap creds = %+v", creds)
	}
}

func TestParseTFTP(t *testing.T) {
	req := append([]byte{0, 1}, []byte("boot.bin\x00octet\x00blksize\x00800\x00")...)
	name, blockSize, ok := ParseTFTPRequest(req)
	if !ok || name != "boot.bin" || blockSize != 800 {
		t.Fatalf("tftp request = %q %d %v", name, blockSize, ok)
	}
	data := append([]byte{0, 3, 0, 1}, []byte("payload")...)
	block, payload, ok := ParseTFTPData(data)
	if !ok || block != 1 || string(payload) != "payload" {
		t.Fatalf("tftp data = %d %q %v", block, payload, ok)
	}
	if _, _, ok := ParseTFTPRequest([]byte{0, 5}); ok {
		t.Error("error packet parsed as request")
	}
}

func smb2Frame(cmd uint16, response bool, msgID uint64, body []byte) []byte {
	frame := make([]byte, 64+len(body))
	copy(frame[0:4], []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(frame[4:6], 64)
	binary.LittleEndian.PutUint16(frame[12:14], cmd)
	var flags uint32
	if response {
		flags = 1
	}
	binary.LittleEndian.PutUint32(frame[16:20], flags)
	binary.LittleEndian.PutUint64(frame[24:32], msgID)
	copy(frame[64:], body)
	return frame
}

func nbssFrame(frame []byte) []byte {
	head := make([]byte, 4)
	binary.BigEndian.PutUint32(head, uint32(len(frame)))
	return append(head, frame...)
}

func utf16LE(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[i*2:], u)
	}
	return out
}

func TestExtractSMB2Files(t *testing.T) {
	fileID := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	name := utf16LE("report.txt")
	createReqBody := make([]byte, 56+len(name))
	binary.LittleEndian.PutUint16(createReqBody[0:2], 57)
	binary.LittleEndian.PutUint16(createReqBody[44:46], 120)
	binary.LittleEndian.PutUint16(createReqBody[46:48], uint16(len(name)))
	copy(createReqBody[56:], name)
	createReq := smb2Frame(5, false, 1, createReqBody)

	createRespBody := make([]byte, 88)
	binary.LittleEndian.PutUint16(createRespBody[0:2], 65)
	copy(createRespBody[64:80], fileID)
	createResp := smb2Frame(5, true, 1, createRespBody)

	writeData := []byte("hello smb write")
	writeBody := make([]byte, 48+len(writeData))
	binary.LittleEndian.PutUint16(writeBody[0:2], 49)
	binary.LittleEndian.PutUint16(writeBody[2:4], 112)
	binary.LittleEndian.PutUint32(writeBody[4:8], uint32(len(writeData)))
	copy(writeBody[16:32], fileID)
	copy(writeBody[48:], writeData)
	writeReq := smb2Frame(9, false, 2, writeBody)

	readReqBody := make([]byte, 48)
	binary.LittleEndian.PutUint16(readReqBody[0:2], 49)
	copy(readReqBody[16:32], fileID)
	readReq := smb2Frame(8, false, 3, readReqBody)

	readData := []byte("read smb data")
	readRespBody := make([]byte, 16+len(readData))
	binary.LittleEndian.PutUint16(readRespBody[0:2], 17)
	readRespBody[2] = 80
	binary.LittleEndian.PutUint32(readRespBody[4:8], uint32(len(readData)))
	copy(readRespBody[16:], readData)
	readResp := smb2Frame(8, true, 3, readRespBody)

	client := bytes.Join([][]byte{nbssFrame(createReq), nbssFrame(writeReq), nbssFrame(readReq)}, nil)
	server := bytes.Join([][]byte{nbssFrame(createResp), nbssFrame(readResp)}, nil)
	files := ExtractSMB2Files(client, server)
	if len(files) != 2 {
		t.Fatalf("smb2 files = %d, want 2", len(files))
	}
	contents := map[string]string{}
	for _, f := range files {
		if f.Source != "smb" || f.Filename != "report.txt" {
			t.Errorf("smb2 file meta = %+v", f)
		}
		contents[string(f.Data)] = f.SHA256
	}
	if contents[string(writeData)] == "" || contents[string(readData)] == "" {
		t.Errorf("smb2 file contents = %v", contents)
	}
}
