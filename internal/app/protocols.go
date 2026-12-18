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
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/sre-zone/acapa/internal/model"
)

const maxProtocolFileBytes = 1 << 20

var (
	smtpAuthPlainRe = regexp.MustCompile(`(?is)AUTH\s+PLAIN\s+([A-Za-z0-9+/=]+)`)
	smtpAuthLoginRe = regexp.MustCompile(`(?is)AUTH\s+LOGIN\b(.*)`)
	imapLoginRe     = regexp.MustCompile(`(?im)^\S+\s+LOGIN\s+(?:"([^"]*)"|(\S+))\s+(?:"([^"]*)"|([^\r\n]+))`)
	base64LineRe    = regexp.MustCompile(`^[A-Za-z0-9+/]{4,}={0,2}$`)
)

func stripTelnetIAC(data []byte) []byte {
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); {
		if data[i] != 0xff {
			out = append(out, data[i])
			i++
			continue
		}
		if i+1 >= len(data) {
			break
		}
		cmd := data[i+1]
		switch {
		case cmd >= 251 && cmd <= 254:
			i += 3
		case cmd == 250:
			i += 2
			for i+1 < len(data) && !(data[i] == 0xff && data[i+1] == 0xf0) {
				i++
			}
			if i+1 < len(data) {
				i += 2
			} else {
				i = len(data)
			}
		case cmd == 255:
			out = append(out, 0xff)
			i += 2
		default:
			i += 2
		}
	}
	return out
}

func telnetLines(data []byte) []string {
	text := strings.ReplaceAll(string(stripTelnetIAC(data)), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = sanitizeText(line, maxCredentialValueBytes)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func telnetPromptRole(line string) string {
	low := strings.ToLower(strings.TrimSpace(line))
	switch {
	case strings.HasSuffix(low, "password:") || strings.HasSuffix(low, "password"):
		return "password"
	case strings.HasSuffix(low, "login:"), strings.HasSuffix(low, "username:"),
		strings.HasSuffix(low, "user name:"), strings.HasSuffix(low, "user:"),
		strings.HasSuffix(low, "login"), strings.HasSuffix(low, "username"):
		return "user"
	}
	return ""
}

// ParseTelnet extracts a plaintext login from reassembled Telnet client and server streams.
func ParseTelnet(client, server []byte) []model.Credential {
	var roles []string
	for _, line := range telnetLines(server) {
		if role := telnetPromptRole(line); role != "" {
			roles = append(roles, role)
		}
	}
	clientLines := telnetLines(client)
	if len(roles) == 0 {
		if len(clientLines) >= 2 {
			roles = []string{"user", "password"}
		} else if len(clientLines) == 1 {
			roles = []string{"user"}
		}
	}
	var user, pass string
	for i, line := range clientLines {
		if i >= len(roles) {
			break
		}
		switch roles[i] {
		case "user":
			if user == "" {
				user = line
			}
		case "password":
			if pass == "" {
				pass = line
			}
		}
	}
	if user == "" && pass == "" {
		return nil
	}
	return []model.Credential{{Source: "telnet", Username: user, Password: pass, Detail: "Telnet plaintext login"}}
}

func normalizeLines(data []byte) []string {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func decodeBase64Bytes(s string) ([]byte, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, false
	}
	if raw, err := base64.StdEncoding.DecodeString(s); err == nil {
		return raw, true
	}
	if raw, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return raw, true
	}
	return nil, false
}

func decodeBase64Text(s string) (string, bool) {
	raw, ok := decodeBase64Bytes(s)
	if !ok {
		return "", false
	}
	return sanitizeText(string(raw), maxCredentialValueBytes), true
}

// ParseSMTP extracts AUTH PLAIN and AUTH LOGIN credentials from an SMTP stream.
func ParseSMTP(client, server []byte) []model.Credential {
	text := strings.ReplaceAll(string(client), "\r\n", "\n")
	var creds []model.Credential
	seen := map[string]bool{}
	if m := smtpAuthPlainRe.FindStringSubmatch(text); len(m) > 1 {
		if decodedBytes, ok := decodeBase64Bytes(m[1]); ok {
			parts := strings.Split(string(decodedBytes), "\x00")
			var user, pass string
			switch {
			case len(parts) >= 3:
				user, pass = sanitizeText(parts[1], maxCredentialValueBytes), sanitizeText(parts[2], maxCredentialValueBytes)
			case len(parts) == 2:
				user, pass = sanitizeText(parts[0], maxCredentialValueBytes), sanitizeText(parts[1], maxCredentialValueBytes)
			}
			if (user != "" || pass != "") && !seen["plain\x00"+user+"\x00"+pass] {
				seen["plain\x00"+user+"\x00"+pass] = true
				creds = append(creds, model.Credential{Source: "smtp", Username: user, Password: pass, Detail: "SMTP AUTH PLAIN"})
			}
		}
	}
	_ = server
	if loc := smtpAuthLoginRe.FindStringSubmatchIndex(text); loc != nil {
		rest := text[loc[2]:]
		var tokens []string
		for _, raw := range strings.Split(rest, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" {
				continue
			}
			if base64LineRe.MatchString(line) {
				tokens = append(tokens, line)
				if len(tokens) >= 2 {
					break
				}
			} else if len(tokens) > 0 {
				break
			}
		}
		if len(tokens) > 0 {
			user, _ := decodeBase64Text(tokens[0])
			pass := ""
			if len(tokens) > 1 {
				pass, _ = decodeBase64Text(tokens[1])
			}
			if (user != "" || pass != "") && !seen["login\x00"+user+"\x00"+pass] {
				creds = append(creds, model.Credential{Source: "smtp", Username: user, Password: pass, Detail: "SMTP AUTH LOGIN"})
			}
		}
	}
	return creds
}

// ParsePOP3 extracts USER/PASS credentials from a POP3 client stream.
func ParsePOP3(client, server []byte) []model.Credential {
	_ = server
	var user, pass string
	for _, line := range normalizeLines(client) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "USER":
			if user == "" {
				user = sanitizeText(fields[1], maxCredentialValueBytes)
			}
		case "PASS":
			if pass == "" {
				pass = sanitizeText(strings.Join(fields[1:], " "), maxCredentialValueBytes)
			}
		}
	}
	if user == "" && pass == "" {
		return nil
	}
	return []model.Credential{{Source: "pop3", Username: user, Password: pass, Detail: "POP3 USER/PASS"}}
}

// ParseIMAP extracts LOGIN credentials from an IMAP client stream.
func ParseIMAP(client, server []byte) []model.Credential {
	_ = server
	m := imapLoginRe.FindStringSubmatch(string(client))
	if len(m) < 5 {
		return nil
	}
	user := m[1]
	if user == "" {
		user = m[2]
	}
	pass := m[3]
	if pass == "" {
		pass = m[4]
	}
	user = sanitizeText(user, maxCredentialValueBytes)
	pass = sanitizeText(pass, maxCredentialValueBytes)
	if user == "" && pass == "" {
		return nil
	}
	return []model.Credential{{Source: "imap", Username: user, Password: pass, Detail: "IMAP LOGIN"}}
}

// ParseIRC extracts NICK/PASS credentials from an IRC client stream.
func ParseIRC(client, server []byte) []model.Credential {
	_ = server
	var nick, pass string
	for _, line := range normalizeLines(client) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "NICK":
			if nick == "" {
				nick = sanitizeText(fields[1], maxCredentialValueBytes)
			}
		case "PASS":
			if pass == "" {
				pass = sanitizeText(strings.Join(fields[1:], " "), maxCredentialValueBytes)
			}
		}
	}
	if nick == "" && pass == "" {
		return nil
	}
	return []model.Credential{{Source: "irc", Username: nick, Password: pass, Detail: "IRC NICK/PASS"}}
}

func readRESPLine(data []byte, off int) ([]byte, int, bool) {
	idx := bytes.Index(data[off:], []byte("\r\n"))
	if idx < 0 {
		return nil, off, false
	}
	return data[off : off+idx], off + idx + 2, true
}

func parseRESPCommand(data []byte, off int) ([]string, int, bool) {
	if off >= len(data) || data[off] != '*' {
		return nil, off, false
	}
	line, next, ok := readRESPLine(data, off)
	if !ok {
		return nil, off, false
	}
	n, err := strconv.Atoi(string(line[1:]))
	if err != nil || n < 1 || n > 8 {
		return nil, off, false
	}
	args := make([]string, 0, n)
	pos := next
	for i := 0; i < n; i++ {
		if pos >= len(data) || data[pos] != '$' {
			return nil, pos, false
		}
		head, nxt, ok := readRESPLine(data, pos)
		if !ok {
			return nil, pos, false
		}
		l, err := strconv.Atoi(string(head[1:]))
		if err != nil || l < 0 || nxt+2 > len(data) || l > len(data)-nxt-2 {
			return nil, pos, false
		}
		args = append(args, string(data[nxt:nxt+l]))
		pos = nxt + l + 2
	}
	return args, pos, true
}

// ParseRedis extracts AUTH credentials from inline or RESP Redis client streams.
func ParseRedis(client, server []byte) []model.Credential {
	_ = server
	data := client
	for off := 0; off < len(data); {
		if data[off] == '*' {
			args, next, ok := parseRESPCommand(data, off)
			if !ok {
				idx := bytes.IndexByte(data[off:], '\n')
				if idx < 0 {
					break
				}
				off += idx + 1
				continue
			}
			if len(args) >= 2 && strings.EqualFold(args[0], "AUTH") {
				user, pass := "(default)", sanitizeText(args[1], maxCredentialValueBytes)
				if len(args) >= 3 {
					user = sanitizeText(args[1], maxCredentialValueBytes)
					pass = sanitizeText(args[2], maxCredentialValueBytes)
				}
				if pass != "" {
					return []model.Credential{{Source: "redis", Username: user, Password: pass, Detail: "Redis AUTH"}}
				}
			}
			off = next
			continue
		}
		idx := bytes.IndexByte(data[off:], '\n')
		if idx < 0 {
			break
		}
		off += idx + 1
	}
	for _, line := range normalizeLines(data) {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "AUTH") {
			continue
		}
		user, pass := "(default)", sanitizeText(fields[1], maxCredentialValueBytes)
		if len(fields) >= 3 {
			user = sanitizeText(fields[1], maxCredentialValueBytes)
			pass = sanitizeText(fields[2], maxCredentialValueBytes)
		}
		if pass != "" {
			return []model.Credential{{Source: "redis", Username: user, Password: pass, Detail: "Redis AUTH"}}
		}
	}
	return nil
}

func berTLV(data []byte, off int) (byte, []byte, int, bool) {
	if off+2 > len(data) {
		return 0, nil, off, false
	}
	tag := data[off]
	off++
	length := int(data[off])
	off++
	if length&0x80 != 0 {
		n := length & 0x7f
		if n == 0 || n > 4 || off+n > len(data) {
			return 0, nil, off, false
		}
		length = 0
		for i := 0; i < n; i++ {
			length = length<<8 | int(data[off+i])
		}
		off += n
	}
	if length < 0 || off+length > len(data) {
		return 0, nil, off, false
	}
	return tag, data[off : off+length], off + length, true
}

// ParseSNMP extracts the v1/v2c community string from an SNMP datagram.
func ParseSNMP(data []byte) []model.Credential {
	tag, body, _, ok := berTLV(data, 0)
	if !ok || tag != 0x30 {
		return nil
	}
	vTag, vVal, off, ok := berTLV(body, 0)
	if !ok || vTag != 0x02 || len(vVal) != 1 {
		return nil
	}
	version := int(vVal[0])
	if version != 0 && version != 1 {
		return nil
	}
	cTag, cVal, _, ok := berTLV(body, off)
	if !ok || cTag != 0x04 {
		return nil
	}
	community := sanitizeText(string(cVal), maxCredentialValueBytes)
	if community == "" {
		return nil
	}
	return []model.Credential{{Source: "snmp", Username: "(community)", Password: community, Detail: "SNMPv1/v2c community"}}
}

// ParseRADIUS extracts the User-Name attribute from a RADIUS packet.
func ParseRADIUS(data []byte) []model.Credential {
	if len(data) < 20 {
		return nil
	}
	length := int(binary.BigEndian.Uint16(data[2:4]))
	if length < 20 || length > len(data) {
		return nil
	}
	var user string
	hasPassword := false
	for off := 20; off+2 <= length; {
		attrType := data[off]
		attrLen := int(data[off+1])
		if attrLen < 2 || off+attrLen > length {
			break
		}
		val := data[off+2 : off+attrLen]
		switch attrType {
		case 1:
			if user == "" {
				user = sanitizeText(string(val), maxCredentialValueBytes)
			}
		case 2:
			hasPassword = true
		}
		off += attrLen
	}
	if user == "" {
		return nil
	}
	pass := ""
	if hasPassword {
		pass = "(encrypted User-Password)"
	}
	return []model.Credential{{Source: "radius", Username: user, Password: pass, Detail: "RADIUS User-Name"}}
}

func readMQTTString(data []byte, off int) (string, int, bool) {
	if off+2 > len(data) {
		return "", off, false
	}
	l := int(binary.BigEndian.Uint16(data[off : off+2]))
	off += 2
	if off+l > len(data) {
		return "", off, false
	}
	return string(data[off : off+l]), off + l, true
}

// ParseMQTT extracts username/password from an MQTT CONNECT packet.
func ParseMQTT(data []byte) []model.Credential {
	if len(data) < 2 || data[0]>>4 != 1 {
		return nil
	}
	off := 1
	mult := 1
	remaining := 0
	terminated := false
	for i := 0; i < 4; i++ {
		if off >= len(data) {
			return nil
		}
		b := data[off]
		off++
		remaining += int(b&0x7f) * mult
		if b&0x80 == 0 {
			terminated = true
			break
		}
		mult *= 128
	}
	if !terminated || remaining < 10 || remaining > len(data)-off {
		return nil
	}
	end := off + remaining
	packet := data[:end]
	if _, next, ok := readMQTTString(packet, off); !ok {
		return nil
	} else {
		off = next
	}
	if off+4 > end {
		return nil
	}
	level := packet[off]
	_ = level
	flags := packet[off+1]
	off += 4
	if _, next, ok := readMQTTString(packet, off); !ok {
		return nil
	} else {
		off = next
	}
	if flags&0x04 != 0 {
		if _, next, ok := readMQTTString(packet, off); !ok {
			return nil
		} else {
			off = next
		}
		if _, next, ok := readMQTTString(packet, off); !ok {
			return nil
		} else {
			off = next
		}
	}
	var user, pass string
	if flags&0x80 != 0 {
		s, next, ok := readMQTTString(packet, off)
		if !ok {
			return nil
		}
		user = sanitizeText(s, maxCredentialValueBytes)
		off = next
	}
	if flags&0x40 != 0 {
		s, next, ok := readMQTTString(packet, off)
		if !ok {
			return nil
		}
		pass = sanitizeText(s, maxCredentialValueBytes)
		off = next
	}
	if user == "" && pass == "" {
		return nil
	}
	return []model.Credential{{Source: "mqtt", Username: user, Password: pass, Detail: "MQTT CONNECT"}}
}

// ParseLDAP extracts simple-bind DN and password from an LDAP BindRequest message.
func ParseLDAP(data []byte) []model.Credential {
	tag, body, _, ok := berTLV(data, 0)
	if !ok || tag != 0x30 {
		return nil
	}
	_, _, off, ok := berTLV(body, 0)
	if !ok {
		return nil
	}
	opTag, opVal, _, ok := berTLV(body, off)
	if !ok || opTag != 0x60 {
		return nil
	}
	_, _, pos, ok := berTLV(opVal, 0)
	if !ok {
		return nil
	}
	nTag, nVal, pos, ok := berTLV(opVal, pos)
	if !ok || nTag != 0x04 {
		return nil
	}
	pTag, pVal, _, ok := berTLV(opVal, pos)
	if !ok || pTag != 0x80 {
		return nil
	}
	dn := sanitizeText(string(nVal), maxCredentialValueBytes)
	pass := sanitizeText(string(pVal), maxCredentialValueBytes)
	if pass == "" {
		return nil
	}
	return []model.Credential{{Source: "ldap", Username: dn, Password: pass, Detail: "LDAP simple bind"}}
}

// ParseTFTPRequest parses a TFTP RRQ/WRQ packet for its filename and block size option.
func ParseTFTPRequest(data []byte) (string, int, bool) {
	if len(data) < 4 {
		return "", 0, false
	}
	op := binary.BigEndian.Uint16(data[0:2])
	if op != 1 && op != 2 {
		return "", 0, false
	}
	fields := bytes.Split(data[2:], []byte{0})
	if len(fields) < 2 || len(fields[0]) == 0 {
		return "", 0, false
	}
	filename := sanitizeFilename(string(fields[0]))
	if filename == "" {
		return "", 0, false
	}
	blockSize := 512
	for i := 2; i+1 < len(fields); i += 2 {
		if strings.EqualFold(string(fields[i]), "blksize") {
			if n, err := strconv.Atoi(string(fields[i+1])); err == nil && n >= 8 && n <= 65464 {
				blockSize = n
			}
		}
	}
	return filename, blockSize, true
}

// ParseTFTPData parses a TFTP DATA packet into its block number and payload.
func ParseTFTPData(data []byte) (int, []byte, bool) {
	if len(data) < 4 || binary.BigEndian.Uint16(data[0:2]) != 3 {
		return 0, nil, false
	}
	return int(binary.BigEndian.Uint16(data[2:4])), data[4:], true
}

type smb2Message struct {
	cmd      uint16
	response bool
	msgID    uint64
	frame    []byte
}

func splitSMB2Messages(data []byte) []smb2Message {
	var out []smb2Message
	for off := 0; off+4 <= len(data); {
		var frame []byte
		switch {
		case data[off] == 0 && off+8 <= len(data) && data[off+4] == 0xfe && data[off+5] == 'S' && data[off+6] == 'M' && data[off+7] == 'B':
			l := int(binary.BigEndian.Uint32(data[off : off+4]))
			if l < 64 || off+4+l > len(data) {
				return out
			}
			frame = data[off+4 : off+4+l]
			off += 4 + l
		case data[off] == 0xfe && data[off+1] == 'S' && data[off+2] == 'M' && data[off+3] == 'B':
			frame = data[off:]
			off = len(data)
		default:
			return out
		}
		if len(frame) < 64 {
			continue
		}
		flags := binary.LittleEndian.Uint32(frame[16:20])
		out = append(out, smb2Message{
			cmd:      binary.LittleEndian.Uint16(frame[12:14]),
			response: flags&1 != 0,
			msgID:    binary.LittleEndian.Uint64(frame[24:32]),
			frame:    frame,
		})
	}
	return out
}

func smb2FileName(frame []byte) string {
	if len(frame) < 112 {
		return ""
	}
	nameOff := int(binary.LittleEndian.Uint16(frame[108:110]))
	nameLen := int(binary.LittleEndian.Uint16(frame[110:112]))
	if nameOff < 64 || nameLen <= 0 || nameLen > 1024 || nameOff+nameLen > len(frame) || nameLen%2 != 0 {
		return ""
	}
	raw := frame[nameOff : nameOff+nameLen]
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[i*2 : i*2+2])
	}
	name := strings.TrimSpace(string(utf16.Decode(units)))
	return sanitizeFilename(name)
}

func smb2File(data []byte, name string, msgID uint64) *model.ExtractedFile {
	if len(data) == 0 || len(data) > maxProtocolFileBytes {
		return nil
	}
	if name == "" {
		name = "smb-" + strconv.FormatUint(msgID, 10) + ".bin"
	}
	sum := sha256.Sum256(data)
	return &model.ExtractedFile{
		Source: "smb", Filename: name, ContentType: "application/octet-stream",
		Size: len(data), SHA256: hex.EncodeToString(sum[:]), Magic: http.DetectContentType(data),
		Data: append([]byte(nil), data...),
	}
}

// ExtractSMB2Files extracts file data carried by SMB2 WRITE requests and READ responses.
func ExtractSMB2Files(client, server []byte) []*model.ExtractedFile {
	clientMsgs := splitSMB2Messages(client)
	serverMsgs := splitSMB2Messages(server)
	all := append(append([]smb2Message{}, clientMsgs...), serverMsgs...)
	nameByMsg := map[uint64]string{}
	fileByID := map[string]string{}
	for _, m := range all {
		if m.cmd != 5 || len(m.frame) < 112 {
			continue
		}
		if !m.response {
			if name := smb2FileName(m.frame); name != "" {
				nameByMsg[m.msgID] = name
			}
		} else if len(m.frame) >= 144 {
			if name := nameByMsg[m.msgID]; name != "" {
				fileByID[string(m.frame[128:144])] = name
			}
		}
	}
	var out []*model.ExtractedFile
	pendingRead := map[uint64]string{}
	for _, m := range clientMsgs {
		switch {
		case m.cmd == 8 && !m.response && len(m.frame) >= 96:
			name := fileByID[string(m.frame[80:96])]
			pendingRead[m.msgID] = name
		case m.cmd == 9 && !m.response && len(m.frame) >= 96:
			dataOff := int(binary.LittleEndian.Uint16(m.frame[66:68]))
			dataLen := int(binary.LittleEndian.Uint32(m.frame[68:72]))
			if dataOff < 64 || dataLen <= 0 || dataOff+dataLen > len(m.frame) {
				continue
			}
			if f := smb2File(m.frame[dataOff:dataOff+dataLen], fileByID[string(m.frame[80:96])], m.msgID); f != nil {
				out = append(out, f)
			}
		}
	}
	for _, m := range serverMsgs {
		if m.cmd != 8 || !m.response || len(m.frame) < 80 {
			continue
		}
		dataOff := int(m.frame[66])
		dataLen := int(binary.LittleEndian.Uint32(m.frame[68:72]))
		if dataOff < 64 || dataLen <= 0 || dataOff+dataLen > len(m.frame) {
			continue
		}
		if f := smb2File(m.frame[dataOff:dataOff+dataLen], pendingRead[m.msgID], m.msgID); f != nil {
			out = append(out, f)
		}
	}
	return out
}
