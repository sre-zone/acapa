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
	"net"
	"strconv"
	"strings"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

// ParseDNS extracts the transaction fields from a decoded DNS message.
func ParseDNS(d *layers.DNS) *model.DNSMessage {
	if d == nil {
		return nil
	}
	msg := &model.DNSMessage{
		ID:         d.ID,
		IsResponse: d.QR,
		Answers:    []string{},
	}
	if len(d.Questions) > 0 {
		msg.QName = string(d.Questions[0].Name)
		msg.QType = dnsTypeName(d.Questions[0].Type)
	}
	if d.QR {
		msg.RCode = dnsRCodeName(d.ResponseCode)
	}
	for _, rr := range d.Answers {
		msg.Answers = append(msg.Answers, dnsAnswerText(rr))
	}
	return msg
}

func dnsTypeName(t layers.DNSType) string {
	switch t {
	case layers.DNSTypeA:
		return "A"
	case layers.DNSTypeNS:
		return "NS"
	case layers.DNSTypeCNAME:
		return "CNAME"
	case layers.DNSTypeSOA:
		return "SOA"
	case layers.DNSTypePTR:
		return "PTR"
	case layers.DNSTypeMX:
		return "MX"
	case layers.DNSTypeTXT:
		return "TXT"
	case layers.DNSTypeAAAA:
		return "AAAA"
	case layers.DNSTypeSRV:
		return "SRV"
	case layers.DNSTypeOPT:
		return "OPT"
	case layers.DNSTypeHTTPS:
		return "HTTPS"
	case layers.DNSTypeSVCB:
		return "SVCB"
	case layers.DNSTypeURI:
		return "URI"
	default:
		return strconv.Itoa(int(t))
	}
}

func dnsRCodeName(code layers.DNSResponseCode) string {
	switch code {
	case layers.DNSResponseCodeNoErr:
		return "NOERROR"
	case layers.DNSResponseCodeFormErr:
		return "FORMERR"
	case layers.DNSResponseCodeServFail:
		return "SERVFAIL"
	case layers.DNSResponseCodeNXDomain:
		return "NXDOMAIN"
	case layers.DNSResponseCodeNotImp:
		return "NOTIMP"
	case layers.DNSResponseCodeRefused:
		return "REFUSED"
	default:
		return strconv.Itoa(int(code))
	}
}

func dnsAnswerText(rr layers.DNSResourceRecord) string {
	head := string(rr.Name) + " " + dnsTypeName(rr.Type) + " "
	var value string
	switch rr.Type {
	case layers.DNSTypeA, layers.DNSTypeAAAA:
		value = rr.IP.String()
	case layers.DNSTypeNS:
		value = string(rr.NS)
	case layers.DNSTypeCNAME:
		value = string(rr.CNAME)
	case layers.DNSTypePTR:
		value = string(rr.PTR)
	case layers.DNSTypeTXT:
		parts := make([]string, 0, len(rr.TXTs))
		for _, txt := range rr.TXTs {
			parts = append(parts, string(txt))
		}
		value = strings.Join(parts, " ")
	case layers.DNSTypeMX:
		value = strconv.Itoa(int(rr.MX.Preference)) + " " + string(rr.MX.Name)
	case layers.DNSTypeSRV:
		value = strconv.Itoa(int(rr.SRV.Priority)) + " " + strconv.Itoa(int(rr.SRV.Weight)) + " " +
			strconv.Itoa(int(rr.SRV.Port)) + " " + string(rr.SRV.Name)
	case layers.DNSTypeSOA:
		value = string(rr.SOA.MName) + " " + string(rr.SOA.RName)
	default:
		if len(rr.IP) > 0 {
			value = net.IP(rr.IP).String()
		} else if len(rr.Data) > 0 {
			value = "0x" + hexString(rr.Data)
		}
	}
	return strings.TrimSpace(head + value)
}

func hexString(data []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(data)*2)
	for _, b := range data {
		out = append(out, digits[b>>4], digits[b&0x0f])
	}
	return string(out)
}

const maxHTTPHeaderBytes = 64 * 1024

func validHTTPVersion(v string) bool {
	return len(v) == 8 && strings.HasPrefix(v, "HTTP/") && v[6] == '.' &&
		v[5] >= '0' && v[5] <= '9' && v[7] >= '0' && v[7] <= '9'
}

type parsedHTTP struct {
	msg     *model.HTTPMessage
	headers map[string]string
	body    []byte
}

// ParseHTTP extracts request or response metadata from a single TCP payload segment.
func ParseHTTP(data []byte, isRequest bool) *model.HTTPMessage {
	p := parseHTTP(data, isRequest)
	if p == nil {
		return nil
	}
	return p.msg
}

func parseHTTP(data []byte, isRequest bool) *parsedHTTP {
	if len(data) == 0 {
		return nil
	}
	head := data
	if len(head) > maxHTTPHeaderBytes {
		head = head[:maxHTTPHeaderBytes]
	}
	end := bytes.Index(head, []byte("\r\n\r\n"))
	if end < 0 {
		return nil
	}
	lines := strings.Split(string(head[:end]), "\r\n")
	if len(lines) == 0 {
		return nil
	}
	msg := &model.HTTPMessage{IsRequest: isRequest}
	start := lines[0]
	if isRequest {
		parts := strings.SplitN(start, " ", 3)
		if len(parts) != 3 || !validHTTPVersion(parts[2]) {
			return nil
		}
		msg.Method, msg.URI, msg.Version = parts[0], parts[1], parts[2]
	} else {
		parts := strings.SplitN(start, " ", 3)
		if len(parts) < 2 || !validHTTPVersion(parts[0]) {
			return nil
		}
		code, err := strconv.Atoi(parts[1])
		if err != nil || code < 100 || code > 599 {
			return nil
		}
		msg.Version, msg.StatusCode = parts[0], code
		if len(parts) == 3 {
			msg.Reason = parts[2]
		}
	}
	headers := map[string]string{}
	for _, line := range lines[1:] {
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue // obsolete line folding: ignore continuation lines
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:colon]))
		if _, seen := headers[key]; seen {
			continue // duplicate headers: keep the first value
		}
		headers[key] = strings.TrimSpace(line[colon+1:])
	}
	msg.Host = headers["host"]
	msg.ContentType = headers["content-type"]
	msg.UserAgent = headers["user-agent"]
	if contentLength := headers["content-length"]; contentLength != "" {
		if n, err := strconv.Atoi(contentLength); err == nil && n >= 0 {
			msg.ContentLength = n
		}
	}
	msg.BodyLen = len(data) - (end + 4)
	if msg.BodyLen < 0 {
		msg.BodyLen = 0
	}
	return &parsedHTTP{msg: msg, headers: headers, body: data[end+4:]}
}
