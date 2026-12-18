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

package tlsdec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	StatusDecrypted         = "decrypted"
	StatusNoKey             = "no_key"
	StatusUnsupportedCipher = "unsupported_cipher"
	StatusDecryptFailed     = "decrypt_failed"
	StatusNoAppData         = "no_app_data"
	StatusIncomplete        = "incomplete"
)

const (
	recordChangeCipherSpec = 0x14
	recordAlert            = 0x15
	recordHandshake        = 0x16
	recordApplicationData  = 0x17

	handshakeClientHello = 1
	handshakeServerHello = 2

	tls12SuiteAES128GCM   = 0x009c
	tls12SuiteAES256GCM   = 0x009d
	tls12ECDHEECDA128     = 0xc02b
	tls12ECDHEECDA256     = 0xc02c
	tls12ECDHERSA128      = 0xc02f
	tls12ECDHERSA256      = 0xc030
	tls13AES128GCM        = 0x1301
	tls13AES256GCM        = 0x1302
	tls13ChaCha20Poly1305 = 0x1303

	tls12ChaChaECDHERSA   = 0xcca8
	tls12ChaChaECDHEECDSA = 0xcca9
	tls12ChaChaDHERSA     = 0xccaa
)

// Result is the outcome of decrypting one TLS connection from its reassembled client and server streams.
type Result struct {
	ClientRandom     string
	SNI              string
	ALPN             string
	Version          string
	Cipher           string
	Status           string
	Reason           string
	AppRecords       int
	DecryptedRecords int
	ClientPlaintext  []byte
	ServerPlaintext  []byte
	ClientAppBytes   int
	ServerAppBytes   int
	ClientPreview    string
	ServerPreview    string
	Protocol         string
}

// KeyStore holds keylog secrets indexed by lowercase client random and uppercase label.
type KeyStore struct {
	byRandom map[string]map[string][]byte
}

// NewKeyStore builds a KeyStore from parsed keylog entries.
func NewKeyStore(keys []Key) KeyStore {
	byRandom := map[string]map[string][]byte{}
	for _, key := range keys {
		secret, err := hex.DecodeString(key.Secret)
		if err != nil || len(secret) == 0 {
			continue
		}
		random := strings.ToLower(key.ClientRandom)
		if byRandom[random] == nil {
			byRandom[random] = map[string][]byte{}
		}
		byRandom[random][strings.ToUpper(key.Label)] = secret
	}
	return KeyStore{byRandom: byRandom}
}

func (ks KeyStore) secret(random [32]byte, label string) ([]byte, bool) {
	entry := ks.byRandom[hex.EncodeToString(random[:])]
	if entry == nil {
		return nil, false
	}
	secret, ok := entry[label]
	return secret, ok && len(secret) > 0
}

type tlsRecord struct {
	typ     byte
	version uint16
	payload []byte
	header  [5]byte
}

func readRecords(data []byte) []tlsRecord {
	var out []tlsRecord
	for off := 0; off+5 <= len(data); {
		typ := data[off]
		version := binary.BigEndian.Uint16(data[off+1 : off+3])
		length := int(binary.BigEndian.Uint16(data[off+3 : off+5]))
		if off+5+length > len(data) {
			break
		}
		var header [5]byte
		copy(header[:], data[off:off+5])
		out = append(out, tlsRecord{typ: typ, version: version, payload: data[off+5 : off+5+length], header: header})
		off += 5 + length
	}
	return out
}

// LooksLikeTLS reports whether a TCP stream begins with a plausible TLS record header.
func LooksLikeTLS(stream []byte) bool {
	if len(stream) < 5 {
		return false
	}
	typ := stream[0]
	version := binary.BigEndian.Uint16(stream[1:3])
	length := int(binary.BigEndian.Uint16(stream[3:5]))
	if typ != recordChangeCipherSpec && typ != recordAlert && typ != recordHandshake && typ != recordApplicationData {
		return false
	}
	if version < 0x0300 || version > 0x0304 {
		return false
	}
	return length > 0 && length <= len(stream)-5
}

// HasClientHello reports whether the stream contains a ClientHello handshake message before any ChangeCipherSpec.
func HasClientHello(stream []byte) bool {
	_, ok := parseHello(stream, handshakeClientHello)
	return ok
}

type sliceReader struct {
	b   []byte
	off int
}

func (r *sliceReader) take(n int) ([]byte, bool) {
	if n < 0 || n > len(r.b)-r.off {
		return nil, false
	}
	v := r.b[r.off : r.off+n]
	r.off += n
	return v, true
}

func (r *sliceReader) u8() (byte, bool) {
	v, ok := r.take(1)
	if !ok {
		return 0, false
	}
	return v[0], true
}

func (r *sliceReader) u16() (uint16, bool) {
	v, ok := r.take(2)
	if !ok {
		return 0, false
	}
	return binary.BigEndian.Uint16(v), true
}

type helloInfo struct {
	random         [32]byte
	legacyVersion  uint16
	version        uint16
	hasVersion     bool
	sni            string
	alpn           string
	selectedCipher uint16
}

func parseHello(stream []byte, want byte) (*helloInfo, bool) {
	var handshake []byte
	for _, rec := range readRecords(stream) {
		if rec.typ == recordChangeCipherSpec {
			break
		}
		if rec.typ != recordHandshake {
			continue
		}
		handshake = append(handshake, rec.payload...)
		for off := 0; off+4 <= len(handshake); {
			typ := handshake[off]
			length := int(handshake[off+1])<<16 | int(handshake[off+2])<<8 | int(handshake[off+3])
			if length > len(handshake)-off-4 {
				break
			}
			body := handshake[off+4 : off+4+length]
			off += 4 + length
			if typ == want {
				info, ok := parseHelloBody(body, want == handshakeClientHello)
				return info, ok
			}
		}
	}
	return nil, false
}

func parseHelloBody(body []byte, client bool) (*helloInfo, bool) {
	r := &sliceReader{b: body}
	legacy, ok := r.u16()
	if !ok {
		return nil, false
	}
	random, ok := r.take(32)
	if !ok {
		return nil, false
	}
	info := &helloInfo{legacyVersion: legacy, version: legacy}
	copy(info.random[:], random)
	sidLen, ok := r.u8()
	if !ok {
		return nil, false
	}
	if _, ok := r.take(int(sidLen)); !ok {
		return nil, false
	}
	if client {
		cipherLen, ok := r.u16()
		if !ok || cipherLen%2 != 0 {
			return nil, false
		}
		if _, ok := r.take(int(cipherLen)); !ok {
			return nil, false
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
		info.selectedCipher = cipher
		if _, ok := r.u8(); !ok {
			return nil, false
		}
	}
	if len(r.b)-r.off < 2 {
		return info, true
	}
	extLen, ok := r.u16()
	if !ok || int(extLen) > len(r.b)-r.off {
		return nil, false
	}
	extData, _ := r.take(int(extLen))
	er := &sliceReader{b: extData}
	for len(er.b)-er.off >= 4 {
		typ, _ := er.u16()
		length, _ := er.u16()
		ext, ok := er.take(int(length))
		if !ok {
			return nil, false
		}
		switch typ {
		case 0:
			if info.sni == "" {
				info.sni = parseSNI(ext)
			}
		case 16:
			if info.alpn == "" {
				info.alpn = parseALPN(ext)
			}
		case 43:
			if client && len(ext) >= 1 {
				n := int(ext[0])
				if n <= len(ext)-1 && n%2 == 0 {
					version := uint16(0)
					for i := 1; i+1 <= n; i += 2 {
						v := binary.BigEndian.Uint16(ext[i : i+2])
						if v > version {
							version = v
						}
					}
					if version != 0 {
						info.version = version
						info.hasVersion = true
					}
				}
			} else if !client && len(ext) >= 2 {
				info.version = binary.BigEndian.Uint16(ext[:2])
				info.hasVersion = true
			}
		}
	}
	return info, true
}

func parseSNI(data []byte) string {
	r := &sliceReader{b: data}
	listLen, ok := r.u16()
	if !ok || int(listLen) > len(r.b)-r.off {
		return ""
	}
	list, _ := r.take(int(listLen))
	lr := &sliceReader{b: list}
	for len(lr.b)-lr.off >= 3 {
		nameType, _ := lr.u8()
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
	r := &sliceReader{b: data}
	listLen, ok := r.u16()
	if !ok || int(listLen) > len(r.b)-r.off {
		return ""
	}
	list, _ := r.take(int(listLen))
	lr := &sliceReader{b: list}
	if len(lr.b)-lr.off < 1 {
		return ""
	}
	n, _ := lr.u8()
	proto, ok := lr.take(int(n))
	if !ok {
		return ""
	}
	return string(proto)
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

type decryptFailure struct {
	status string
	reason string
}

func (e *decryptFailure) Error() string { return e.reason }

func isChaChaSuite(id uint16) bool {
	switch id {
	case tls13ChaCha20Poly1305, tls12ChaChaECDHERSA, tls12ChaChaECDHEECDSA, tls12ChaChaDHERSA:
		return true
	default:
		return false
	}
}

func newSuiteAEAD(suite uint16, key []byte) (cipher.AEAD, error) {
	if isChaChaSuite(suite) {
		return chacha20poly1305.New(key)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func tls12Suite(id uint16) (keyLen int, hashFunc func() hash.Hash, ok bool) {
	switch id {
	case tls12SuiteAES128GCM, tls12ECDHEECDA128, tls12ECDHERSA128:
		return 16, sha256.New, true
	case tls12SuiteAES256GCM, tls12ECDHEECDA256, tls12ECDHERSA256:
		return 32, sha512.New384, true
	case tls12ChaChaECDHERSA, tls12ChaChaECDHEECDSA, tls12ChaChaDHERSA:
		return 32, sha256.New, true
	default:
		return 0, nil, false
	}
}

func tls13Suite(id uint16) (keyLen int, hashFunc func() hash.Hash, ok bool) {
	switch id {
	case tls13AES128GCM:
		return 16, sha256.New, true
	case tls13AES256GCM:
		return 32, sha512.New384, true
	case tls13ChaCha20Poly1305:
		return 32, sha256.New, true
	default:
		return 0, nil, false
	}
}

func tls12PRF(hashFunc func() hash.Hash, secret []byte, label string, seed []byte, length int) []byte {
	out := make([]byte, 0, length)
	a := []byte(label)
	a = append(a, seed...)
	for len(out) < length {
		mac := hmac.New(hashFunc, secret)
		mac.Write(a)
		a = mac.Sum(nil)
		mac = hmac.New(hashFunc, secret)
		mac.Write(a)
		mac.Write([]byte(label))
		mac.Write(seed)
		out = append(out, mac.Sum(nil)...)
	}
	return out[:length]
}

func tls12KeyBlock(hashFunc func() hash.Hash, master, clientRandom, serverRandom []byte, keyLen, ivLen int) []byte {
	seed := make([]byte, 0, len(serverRandom)+len(clientRandom))
	seed = append(seed, serverRandom...)
	seed = append(seed, clientRandom...)
	return tls12PRF(hashFunc, master, "key expansion", seed, 2*keyLen+2*ivLen)
}

type directionResult struct {
	appRecords       int
	decryptedRecords int
	plaintext        []byte
}

func decryptTLS12Direction(stream []byte, suite uint16, key, iv []byte) (directionResult, error) {
	var out directionResult
	aead, err := newSuiteAEAD(suite, key)
	if err != nil {
		return out, &decryptFailure{status: StatusDecryptFailed, reason: "invalid TLS 1.2 cipher key"}
	}
	chacha := isChaChaSuite(suite)
	records := readRecords(stream)
	ccs := false
	var seq uint64
	for _, rec := range records {
		if rec.typ == recordChangeCipherSpec {
			ccs = true
			seq = 0
			continue
		}
		if !ccs {
			continue
		}
		var (
			ciphertext []byte
			nonce      []byte
		)
		if chacha {
			if len(rec.payload) < aead.Overhead() {
				return out, &decryptFailure{status: StatusDecryptFailed, reason: "truncated TLS 1.2 encrypted record"}
			}
			ciphertext = rec.payload
			nonce = make([]byte, 12)
			copy(nonce, iv[:12])
			var seqBytes [8]byte
			binary.BigEndian.PutUint64(seqBytes[:], seq)
			for i := 0; i < 8; i++ {
				nonce[4+i] ^= seqBytes[i]
			}
		} else {
			if len(rec.payload) < 8+aead.Overhead() {
				return out, &decryptFailure{status: StatusDecryptFailed, reason: "truncated TLS 1.2 encrypted record"}
			}
			explicit := rec.payload[:8]
			ciphertext = rec.payload[8:]
			nonce = make([]byte, 12)
			copy(nonce[:4], iv[:4])
			copy(nonce[4:], explicit)
		}
		plainLen := len(ciphertext) - aead.Overhead()
		aad := make([]byte, 13)
		binary.BigEndian.PutUint64(aad[:8], seq)
		aad[8] = rec.typ
		binary.BigEndian.PutUint16(aad[9:11], rec.version)
		binary.BigEndian.PutUint16(aad[11:13], uint16(plainLen))
		plain, err := aead.Open(nil, nonce, ciphertext, aad)
		if err != nil {
			return out, &decryptFailure{status: StatusDecryptFailed, reason: "TLS 1.2 record authentication failed"}
		}
		seq++
		if rec.typ == recordApplicationData {
			out.appRecords++
			out.decryptedRecords++
			out.plaintext = append(out.plaintext, plain...)
		}
	}
	return out, nil
}

func tls13Expand(hashFunc func() hash.Hash, secret []byte, label string, length int) ([]byte, error) {
	full := "tls13 " + label
	info := make([]byte, 0, 2+1+len(full)+1)
	info = append(info, byte(length>>8), byte(length), byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	return hkdf.Expand(hashFunc, secret, string(info), length)
}

func tls13TrafficKeyIV(hashFunc func() hash.Hash, secret []byte, keyLen int) ([]byte, []byte, error) {
	key, err := tls13Expand(hashFunc, secret, "key", keyLen)
	if err != nil {
		return nil, nil, err
	}
	iv, err := tls13Expand(hashFunc, secret, "iv", 12)
	if err != nil {
		return nil, nil, err
	}
	return key, iv, nil
}

type tls13Cipher struct {
	aead cipher.AEAD
	iv   []byte
}

func newTLS13Cipher(hashFunc func() hash.Hash, suite uint16, secret []byte, keyLen int) (*tls13Cipher, error) {
	key, iv, err := tls13TrafficKeyIV(hashFunc, secret, keyLen)
	if err != nil {
		return nil, err
	}
	aead, err := newSuiteAEAD(suite, key)
	if err != nil {
		return nil, err
	}
	return &tls13Cipher{aead: aead, iv: iv}, nil
}

func (c *tls13Cipher) open(seq uint64, header [5]byte, payload []byte) (byte, []byte, error) {
	nonce := make([]byte, 12)
	copy(nonce, c.iv)
	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], seq)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= seqBytes[i]
	}
	plain, err := c.aead.Open(nil, nonce, payload, header[:])
	if err != nil {
		return 0, nil, err
	}
	end := len(plain) - 1
	for end >= 0 && plain[end] == 0 {
		end--
	}
	if end < 0 {
		return 0, nil, errors.New("empty TLS 1.3 inner plaintext")
	}
	return plain[end], plain[:end], nil
}

func decryptTLS13Direction(stream []byte, hashFunc func() hash.Hash, suite uint16, keyLen int, handshakeSecret, appSecret []byte) (directionResult, error) {
	var out directionResult
	hsCipher, err := newTLS13Cipher(hashFunc, suite, handshakeSecret, keyLen)
	if err != nil {
		return out, &decryptFailure{status: StatusDecryptFailed, reason: "invalid TLS 1.3 handshake key"}
	}
	appCipher, err := newTLS13Cipher(hashFunc, suite, appSecret, keyLen)
	if err != nil {
		return out, &decryptFailure{status: StatusDecryptFailed, reason: "invalid TLS 1.3 application key"}
	}
	var hsSeq, appSeq uint64
	for _, rec := range readRecords(stream) {
		if rec.typ != recordApplicationData {
			continue
		}
		if inner, _, err := hsCipher.open(hsSeq, rec.header, rec.payload); err == nil {
			hsSeq++
			_ = inner
			continue
		}
		if inner, plain, err := appCipher.open(appSeq, rec.header, rec.payload); err == nil {
			appSeq++
			if inner == recordApplicationData {
				out.appRecords++
				out.decryptedRecords++
				out.plaintext = append(out.plaintext, plain...)
			}
			continue
		}
		return out, &decryptFailure{status: StatusDecryptFailed, reason: "TLS 1.3 record authentication failed"}
	}
	return out, nil
}

// DecryptConnection decrypts the application data of one TLS 1.2 or TLS 1.3 AES-GCM connection from its reassembled direction streams.
func DecryptConnection(clientStream, serverStream []byte, keys KeyStore) Result {
	if !HasClientHello(clientStream) && HasClientHello(serverStream) {
		clientStream, serverStream = serverStream, clientStream
	}
	clientHello, ok := parseHello(clientStream, handshakeClientHello)
	if !ok {
		return Result{Status: StatusIncomplete, Reason: "ClientHello not found", Protocol: "unknown"}
	}
	result := Result{
		ClientRandom: hex.EncodeToString(clientHello.random[:]),
		SNI:          clientHello.sni,
		ALPN:         clientHello.alpn,
		Protocol:     "unknown",
	}
	serverHello, ok := parseHello(serverStream, handshakeServerHello)
	if !ok {
		result.Status = StatusIncomplete
		result.Reason = "ServerHello not found"
		return result
	}
	version := serverHello.version
	if !serverHello.hasVersion {
		version = serverHello.legacyVersion
	}
	result.Version = tlsVersionName(version)
	result.Cipher = fmt.Sprintf("0x%04x", serverHello.selectedCipher)
	if version == 0x0304 {
		keyLen, hashFunc, ok := tls13Suite(serverHello.selectedCipher)
		if !ok {
			result.Status = StatusUnsupportedCipher
			result.Reason = fmt.Sprintf("cipher suite 0x%04x is not supported (AES-GCM and ChaCha20-Poly1305 only)", serverHello.selectedCipher)
			return result
		}
		clientHS, okCH := keys.secret(clientHello.random, LabelClientHandshake)
		serverHS, okSH := keys.secret(clientHello.random, LabelServerHandshake)
		clientApp, okCA := keys.secret(clientHello.random, LabelClientTraffic)
		serverApp, okSA := keys.secret(clientHello.random, LabelServerTraffic)
		if !okCH || !okSH || !okCA || !okSA {
			result.Status = StatusNoKey
			result.Reason = "missing TLS 1.3 handshake or application traffic secrets"
			return result
		}
		clientRes, err := decryptTLS13Direction(clientStream, hashFunc, serverHello.selectedCipher, keyLen, clientHS, clientApp)
		if err != nil {
			failure := &decryptFailure{status: StatusDecryptFailed, reason: err.Error()}
			if errors.As(err, &failure) {
				result.Status = failure.status
				result.Reason = failure.reason
			} else {
				result.Status = StatusDecryptFailed
				result.Reason = err.Error()
			}
			return result
		}
		serverRes, err := decryptTLS13Direction(serverStream, hashFunc, serverHello.selectedCipher, keyLen, serverHS, serverApp)
		if err != nil {
			failure := &decryptFailure{status: StatusDecryptFailed, reason: err.Error()}
			if errors.As(err, &failure) {
				result.Status = failure.status
				result.Reason = failure.reason
			} else {
				result.Status = StatusDecryptFailed
				result.Reason = err.Error()
			}
			return result
		}
		return finishResult(result, clientRes, serverRes)
	}
	keyLen, hashFunc, ok := tls12Suite(serverHello.selectedCipher)
	if !ok {
		result.Status = StatusUnsupportedCipher
		result.Reason = fmt.Sprintf("cipher suite 0x%04x is not supported (AES-GCM and ChaCha20-Poly1305 only)", serverHello.selectedCipher)
		return result
	}
	master, ok := keys.secret(clientHello.random, LabelClientRandom)
	if !ok {
		result.Status = StatusNoKey
		result.Reason = "no matching keylog entry for client random"
		return result
	}
	ivLen := 4
	if isChaChaSuite(serverHello.selectedCipher) {
		ivLen = 12
	}
	block := tls12KeyBlock(hashFunc, master, clientHello.random[:], serverHello.random[:], keyLen, ivLen)
	clientKey := block[:keyLen]
	serverKey := block[keyLen : 2*keyLen]
	clientIV := block[2*keyLen : 2*keyLen+ivLen]
	serverIV := block[2*keyLen+ivLen : 2*keyLen+2*ivLen]
	clientRes, err := decryptTLS12Direction(clientStream, serverHello.selectedCipher, clientKey, clientIV)
	if err != nil {
		result.Status = StatusDecryptFailed
		result.Reason = err.Error()
		return result
	}
	serverRes, err := decryptTLS12Direction(serverStream, serverHello.selectedCipher, serverKey, serverIV)
	if err != nil {
		result.Status = StatusDecryptFailed
		result.Reason = err.Error()
		return result
	}
	return finishResult(result, clientRes, serverRes)
}

func finishResult(result Result, clientRes, serverRes directionResult) Result {
	result.AppRecords = clientRes.appRecords + serverRes.appRecords
	result.DecryptedRecords = clientRes.decryptedRecords + serverRes.decryptedRecords
	result.ClientPlaintext = clientRes.plaintext
	result.ServerPlaintext = serverRes.plaintext
	result.ClientAppBytes = len(clientRes.plaintext)
	result.ServerAppBytes = len(serverRes.plaintext)
	result.ClientPreview = previewText(clientRes.plaintext)
	result.ServerPreview = previewText(serverRes.plaintext)
	result.Protocol = detectProtocol(clientRes.plaintext, serverRes.plaintext)
	if result.AppRecords == 0 {
		result.Status = StatusNoAppData
		result.Reason = "no application data records"
		return result
	}
	result.Status = StatusDecrypted
	result.Reason = ""
	return result
}

func previewText(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	if len(data) > 256 {
		data = data[:256]
	}
	var b strings.Builder
	for _, c := range data {
		if c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c < 0x7f) {
			b.WriteByte(c)
		} else {
			b.WriteByte('.')
		}
	}
	return strings.TrimSpace(b.String())
}

func detectProtocol(client, server []byte) string {
	if bytes.HasPrefix(client, []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")) {
		return "http/2"
	}
	if looksHTTP1(client) || looksHTTP1(server) {
		return "http/1.1"
	}
	return "unknown"
}

func looksHTTP1(data []byte) bool {
	if bytes.HasPrefix(data, []byte("HTTP/")) {
		return true
	}
	for _, method := range []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "PATCH ", "OPTIONS ", "CONNECT ", "TRACE "} {
		if bytes.HasPrefix(data, []byte(method)) {
			return true
		}
	}
	return false
}
