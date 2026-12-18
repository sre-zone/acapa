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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
)

const (
	tlsRecordHandshake = 0x16
	tlsHandshakeHello  = 1
	tlsHandshakeServer = 2
	tlsHandshakeCert   = 11
)

// ParseTLS extracts a ClientHello or ServerHello and any complete X.509 certificates from TLS records in one TCP segment.
func ParseTLS(data []byte) (*model.TLSMessage, []model.Certificate) {
	var (
		msg   *model.TLSMessage
		certs []model.Certificate
	)
	for off := 0; off+5 <= len(data); {
		contentType := data[off]
		recordLen := int(data[off+3])<<8 | int(data[off+4])
		off += 5
		if recordLen > len(data)-off {
			break
		}
		record := data[off : off+recordLen]
		off += recordLen
		if contentType != tlsRecordHandshake {
			continue
		}
		for hoff := 0; hoff+4 <= len(record); {
			typ := record[hoff]
			bodyLen := int(record[hoff+1])<<16 | int(record[hoff+2])<<8 | int(record[hoff+3])
			hoff += 4
			if bodyLen > len(record)-hoff {
				break
			}
			body := record[hoff : hoff+bodyLen]
			hoff += bodyLen
			switch typ {
			case tlsHandshakeHello:
				if msg == nil {
					msg = parseClientHello(body)
				}
			case tlsHandshakeServer:
				if msg == nil {
					msg = parseServerHello(body)
				}
			case tlsHandshakeCert:
				certs = append(certs, parseCertificates(body)...)
			}
		}
	}
	return msg, certs
}

type bytesReader struct {
	b   []byte
	off int
}

func (r *bytesReader) take(n int) ([]byte, bool) {
	if n < 0 || n > len(r.b)-r.off {
		return nil, false
	}
	v := r.b[r.off : r.off+n]
	r.off += n
	return v, true
}

func (r *bytesReader) u8() (uint8, bool) {
	v, ok := r.take(1)
	if !ok {
		return 0, false
	}
	return v[0], true
}

func (r *bytesReader) u16() (uint16, bool) {
	v, ok := r.take(2)
	if !ok {
		return 0, false
	}
	return uint16(v[0])<<8 | uint16(v[1]), true
}

func (r *bytesReader) u24() (int, bool) {
	v, ok := r.take(3)
	if !ok {
		return 0, false
	}
	return int(v[0])<<16 | int(v[1])<<8 | int(v[2]), true
}

func (r *bytesReader) remaining() int { return len(r.b) - r.off }

type tlsExtension struct {
	typ  uint16
	data []byte
}

type parsedHello struct {
	legacyVersion  uint16
	version        uint16
	hasVersion     bool
	SNI            string
	ALPN           string
	ciphers        []uint16
	extensions     []tlsExtension
	groups         []uint16
	pointFormats   []uint8
	sigAlgs        []uint16
	keyExchange    uint16
	hasKeyExchange bool
}

func parseHelloBody(r *bytesReader, client bool) (*parsedHello, bool) {
	legacy, ok := r.u16()
	if !ok {
		return nil, false
	}
	if _, ok := r.take(32); !ok {
		return nil, false
	}
	sidLen, ok := r.u8()
	if !ok {
		return nil, false
	}
	if _, ok := r.take(int(sidLen)); !ok {
		return nil, false
	}
	h := &parsedHello{legacyVersion: legacy, version: legacy}
	if client {
		cipherLen, ok := r.u16()
		if !ok || cipherLen%2 != 0 {
			return nil, false
		}
		ciphers, ok := r.take(int(cipherLen))
		if !ok {
			return nil, false
		}
		for i := 0; i < len(ciphers); i += 2 {
			h.ciphers = append(h.ciphers, uint16(ciphers[i])<<8|uint16(ciphers[i+1]))
		}
		compLen, ok := r.u8()
		if !ok {
			return nil, false
		}
		if _, ok := r.take(int(compLen)); !ok {
			return nil, false
		}
	} else {
		cipher, ok := r.u16()
		if !ok {
			return nil, false
		}
		h.ciphers = []uint16{cipher}
		comp, ok := r.u8()
		if !ok {
			return nil, false
		}
		_ = comp
	}
	if r.remaining() == 0 {
		return h, true
	}
	extLen, ok := r.u16()
	if !ok || int(extLen) > r.remaining() {
		return nil, false
	}
	extData, _ := r.take(int(extLen))
	er := &bytesReader{b: extData}
	for er.remaining() > 0 {
		typ, ok := er.u16()
		if !ok {
			return nil, false
		}
		length, ok := er.u16()
		if !ok {
			return nil, false
		}
		body, ok := er.take(int(length))
		if !ok {
			return nil, false
		}
		ext := tlsExtension{typ: typ, data: body}
		h.extensions = append(h.extensions, ext)
		switch typ {
		case 0:
			if h.SNI == "" {
				h.SNI = parseSNI(body)
			}
		case 10:
			h.groups = parseUint16List16(body)
		case 11:
			h.pointFormats = parsePointFormats(body)
		case 13:
			h.sigAlgs = parseUint16List16(body)
		case 16:
			if h.ALPN == "" {
				h.ALPN = parseALPN(body)
			}
		case 51:
			if !client && len(body) >= 2 {
				h.keyExchange = uint16(body[0])<<8 | uint16(body[1])
				h.hasKeyExchange = true
			}
		case 43:
			if client {
				versions := parseUint16List8(body)
				if len(versions) > 0 {
					selected := versions[0]
					for _, v := range versions[1:] {
						if v > selected {
							selected = v
						}
					}
					h.version = selected
					h.hasVersion = true
				}
			} else if len(body) >= 2 {
				h.version = uint16(body[0])<<8 | uint16(body[1])
				h.hasVersion = true
			}
		}
	}
	return h, true
}

func parseSNI(data []byte) string {
	r := &bytesReader{b: data}
	listLen, ok := r.u16()
	if !ok || int(listLen) > r.remaining() {
		return ""
	}
	list, _ := r.take(int(listLen))
	lr := &bytesReader{b: list}
	for lr.remaining() > 0 {
		nameType, ok := lr.u8()
		if !ok {
			return ""
		}
		nameLen, ok := lr.u16()
		if !ok {
			return ""
		}
		name, ok := lr.take(int(nameLen))
		if !ok {
			return ""
		}
		if nameType == 0 {
			return string(name)
		}
	}
	return ""
}

func parseALPN(data []byte) string {
	r := &bytesReader{b: data}
	listLen, ok := r.u16()
	if !ok || int(listLen) > r.remaining() {
		return ""
	}
	list, _ := r.take(int(listLen))
	lr := &bytesReader{b: list}
	for lr.remaining() > 0 {
		n, ok := lr.u8()
		if !ok {
			return ""
		}
		proto, ok := lr.take(int(n))
		if !ok {
			return ""
		}
		return string(proto)
	}
	return ""
}

func parseUint16List16(data []byte) []uint16 {
	r := &bytesReader{b: data}
	n, ok := r.u16()
	if !ok || int(n) > r.remaining() || n%2 != 0 {
		return nil
	}
	raw, _ := r.take(int(n))
	return bytesToUint16s(raw)
}

func parseUint16List8(data []byte) []uint16 {
	r := &bytesReader{b: data}
	n, ok := r.u8()
	if !ok || int(n) > r.remaining() || n%2 != 0 {
		return nil
	}
	raw, _ := r.take(int(n))
	return bytesToUint16s(raw)
}

func bytesToUint16s(raw []byte) []uint16 {
	out := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		out = append(out, uint16(raw[i])<<8|uint16(raw[i+1]))
	}
	return out
}

func parsePointFormats(data []byte) []uint8 {
	r := &bytesReader{b: data}
	n, ok := r.u8()
	if !ok || int(n) > r.remaining() {
		return nil
	}
	raw, _ := r.take(int(n))
	return append([]uint8(nil), raw...)
}

func parseClientHello(body []byte) *model.TLSMessage {
	r := &bytesReader{b: body}
	h, ok := parseHelloBody(r, true)
	if !ok {
		return nil
	}
	msg := &model.TLSMessage{
		IsClient:            true,
		SNI:                 h.SNI,
		Version:             tlsVersionName(h.version),
		CipherSuites:        append([]uint16(nil), h.ciphers...),
		ALPN:                h.ALPN,
		SupportedGroups:     append([]uint16(nil), h.groups...),
		SignatureAlgorithms: append([]uint16(nil), h.sigAlgs...),
	}
	if msg.CipherSuites == nil {
		msg.CipherSuites = []uint16{}
	}
	if msg.SupportedGroups == nil {
		msg.SupportedGroups = []uint16{}
	}
	if msg.SignatureAlgorithms == nil {
		msg.SignatureAlgorithms = []uint16{}
	}
	msg.JA3 = ja3(h)
	msg.JA4 = ja4(h)
	return msg
}

func parseServerHello(body []byte) *model.TLSMessage {
	r := &bytesReader{b: body}
	h, ok := parseHelloBody(r, false)
	if !ok {
		return nil
	}
	selected := ""
	if len(h.ciphers) > 0 {
		selected = fmt.Sprintf("0x%04x", h.ciphers[0])
	}
	keyExchange := ""
	if h.hasKeyExchange {
		keyExchange = TLSGroupName(h.keyExchange)
	}
	return &model.TLSMessage{
		IsClient:            false,
		Version:             tlsVersionName(h.version),
		SelectedCipher:      selected,
		ALPN:                h.ALPN,
		CipherSuites:        []uint16{},
		SupportedGroups:     []uint16{},
		SignatureAlgorithms: []uint16{},
		JA3S:                ja3s(h),
		KeyExchange:         keyExchange,
	}
}

func tlsVersionName(v uint16) string {
	switch v {
	case 0x0304:
		return "TLS 1.3"
	case 0x0303:
		return "TLS 1.2"
	case 0x0302:
		return "TLS 1.1"
	case 0x0301:
		return "TLS 1.0"
	case 0x0300:
		return "SSL 3.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func isGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a
}

func ja3s(h *parsedHello) string {
	if len(h.ciphers) == 0 {
		return ""
	}
	exts := make([]string, 0, len(h.extensions))
	for _, e := range h.extensions {
		if !isGREASE(e.typ) {
			exts = append(exts, fmt.Sprintf("%d", e.typ))
		}
	}
	text := fmt.Sprintf("%d,%d,%s", h.legacyVersion, h.ciphers[0], strings.Join(exts, "-"))
	sum := md5.Sum([]byte(text))
	return hex.EncodeToString(sum[:])
}

func ja3(h *parsedHello) string {
	ciphers := make([]string, 0, len(h.ciphers))
	for _, c := range h.ciphers {
		if !isGREASE(c) {
			ciphers = append(ciphers, fmt.Sprintf("%d", c))
		}
	}
	exts := make([]string, 0, len(h.extensions))
	for _, e := range h.extensions {
		if !isGREASE(e.typ) {
			exts = append(exts, fmt.Sprintf("%d", e.typ))
		}
	}
	groups := make([]string, 0, len(h.groups))
	for _, g := range h.groups {
		if !isGREASE(g) {
			groups = append(groups, fmt.Sprintf("%d", g))
		}
	}
	formats := make([]string, 0, len(h.pointFormats))
	for _, f := range h.pointFormats {
		formats = append(formats, fmt.Sprintf("%d", f))
	}
	text := fmt.Sprintf("%d,%s,%s,%s,%s", h.legacyVersion, strings.Join(ciphers, "-"), strings.Join(exts, "-"),
		strings.Join(groups, "-"), strings.Join(formats, "-"))
	sum := md5.Sum([]byte(text))
	return hex.EncodeToString(sum[:])
}

func ja4VersionCode(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s"
	default:
		return "00"
	}
}

func ja4(h *parsedHello) string {
	ciphers := make([]uint16, 0, len(h.ciphers))
	for _, c := range h.ciphers {
		if !isGREASE(c) {
			ciphers = append(ciphers, c)
		}
	}
	sort.Slice(ciphers, func(i, j int) bool { return ciphers[i] < ciphers[j] })
	cipherHex := make([]string, 0, len(ciphers))
	for _, c := range ciphers {
		cipherHex = append(cipherHex, fmt.Sprintf("%04x", c))
	}
	cipherPart := joinHash12(strings.Join(cipherHex, ","))

	extensions := make([]uint16, 0, len(h.extensions))
	hasSigAlgs := false
	for _, e := range h.extensions {
		if isGREASE(e.typ) || e.typ == 0x0015 {
			continue
		}
		extensions = append(extensions, e.typ)
		if e.typ == 13 {
			hasSigAlgs = true
		}
	}
	sort.Slice(extensions, func(i, j int) bool { return extensions[i] < extensions[j] })
	extHex := make([]string, 0, len(extensions))
	for _, e := range extensions {
		extHex = append(extHex, fmt.Sprintf("%04x", e))
	}
	extPart := strings.Join(extHex, ",")
	if hasSigAlgs {
		algs := make([]uint16, 0, len(h.sigAlgs))
		for _, a := range h.sigAlgs {
			if !isGREASE(a) {
				algs = append(algs, a)
			}
		}
		if len(algs) > 0 {
			sort.Slice(algs, func(i, j int) bool { return algs[i] < algs[j] })
			algHex := make([]string, 0, len(algs))
			for _, a := range algs {
				algHex = append(algHex, fmt.Sprintf("%04x", a))
			}
			extPart += "_" + strings.Join(algHex, ",")
		}
	}
	extHash := joinHash12(extPart)

	sniFlag := "i"
	if h.SNI != "" {
		sniFlag = "d"
	}
	alpn := "00"
	if h.ALPN != "" {
		alpn = string([]byte{h.ALPN[0], h.ALPN[len(h.ALPN)-1]})
	}
	a := fmt.Sprintf("t%s%s%02d%02d%s", ja4VersionCode(h.version), sniFlag, minInt(len(ciphers), 99), minInt(len(extensions), 99), alpn)
	return a + "_" + cipherPart + "_" + extHash
}

func joinHash12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func parseCertificates(body []byte) []model.Certificate {
	r := &bytesReader{b: body}
	totalLen, ok := r.u24()
	if !ok || totalLen > r.remaining() {
		return nil
	}
	list, _ := r.take(totalLen)
	lr := &bytesReader{b: list}
	var out []model.Certificate
	for lr.remaining() > 0 && len(out) < 32 {
		n, ok := lr.u24()
		if !ok {
			break
		}
		if n == 0 {
			continue
		}
		if n > lr.remaining() {
			break
		}
		der, _ := lr.take(n)
		if cert, ok := parseCertificate(der); ok {
			out = append(out, cert)
		}
	}
	return out
}

func parseCertificate(der []byte) (model.Certificate, bool) {
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return model.Certificate{}, false
	}
	sum := sha256.Sum256(der)
	sans := append([]string(nil), parsed.DNSNames...)
	for _, ip := range parsed.IPAddresses {
		sans = append(sans, ip.String())
	}
	if sans == nil {
		sans = []string{}
	}
	selfSigned := bytes.Equal(parsed.RawSubject, parsed.RawIssuer) &&
		parsed.CheckSignature(parsed.SignatureAlgorithm, parsed.RawTBSCertificate, parsed.Signature) == nil
	return model.Certificate{
		SHA256:             hex.EncodeToString(sum[:]),
		Subject:            parsed.Subject.String(),
		SubjectCN:          parsed.Subject.CommonName,
		Issuer:             parsed.Issuer.String(),
		IssuerCN:           parsed.Issuer.CommonName,
		Serial:             strings.ToUpper(parsed.SerialNumber.Text(16)),
		NotBefore:          model.NewNanoTime(parsed.NotBefore.UTC()),
		NotAfter:           model.NewNanoTime(parsed.NotAfter.UTC()),
		SignatureAlgorithm: parsed.SignatureAlgorithm.String(),
		PublicKeyAlgorithm: parsed.PublicKeyAlgorithm.String(),
		KeyBits:            publicKeyBits(parsed.PublicKey),
		SelfSigned:         selfSigned,
		SANs:               sans,
		DER:                append([]byte(nil), der...),
	}, true
}

func publicKeyBits(key any) int {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen()
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return len(k) * 8
	default:
		return 0
	}
}
