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

package testpackets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
)

// TLSDecryptFixture is a deterministic TLS connection whose keylog decrypts its application data.
type TLSDecryptFixture struct {
	Keylog       string
	ClientStream []byte
	ServerStream []byte
	ClientApp    []byte
	ServerApp    []byte
}

func deterministicBytes(start byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

func appendExtension(exts []byte, typ uint16, data []byte) []byte {
	var header [4]byte
	binary.BigEndian.PutUint16(header[:2], typ)
	binary.BigEndian.PutUint16(header[2:], uint16(len(data)))
	exts = append(exts, header[:]...)
	return append(exts, data...)
}

func sniExtension(host string) []byte {
	name := []byte(host)
	data := []byte{byte((len(name) + 3) >> 8), byte(len(name) + 3), 0, byte(len(name) >> 8), byte(len(name))}
	return append(data, name...)
}

func alpnExtension(proto string) []byte {
	p := []byte(proto)
	data := []byte{0, byte(len(p) + 1), byte(len(p))}
	return append(data, p...)
}

func clientHelloRecord(random []byte, cipher uint16, alpn string, supportedVersions bool) []byte {
	exts := appendExtension(nil, 0, sniExtension("example.com"))
	if alpn != "" {
		exts = appendExtension(exts, 16, alpnExtension(alpn))
	}
	if supportedVersions {
		exts = appendExtension(exts, 43, []byte{4, 0x03, 0x04, 0x03, 0x03})
	}
	body := []byte{0x03, 0x03}
	body = append(body, random...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, byte(cipher>>8), byte(cipher))
	body = append(body, 0x01, 0x00)
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	hs := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return wrapTLSRecord(0x16, 0x0301, append(hs, body...))
}

func serverHelloRecord(random []byte, cipher uint16, alpn string, tls13 bool) []byte {
	var exts []byte
	if alpn != "" {
		exts = appendExtension(exts, 16, alpnExtension(alpn))
	}
	if tls13 {
		exts = appendExtension(exts, 43, []byte{0x03, 0x04})
	}
	body := []byte{0x03, 0x03}
	body = append(body, random...)
	body = append(body, 0x00)
	body = append(body, byte(cipher>>8), byte(cipher), 0x00)
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	hs := []byte{0x02, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return wrapTLSRecord(0x16, 0x0303, append(hs, body...))
}

func wrapTLSRecord(typ byte, version uint16, payload []byte) []byte {
	rec := make([]byte, 5+len(payload))
	rec[0] = typ
	binary.BigEndian.PutUint16(rec[1:3], version)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload)))
	copy(rec[5:], payload)
	return rec
}

func fixturePRF(secret []byte, label string, seed []byte, length int) []byte {
	out := make([]byte, 0, length)
	a := append([]byte(label), seed...)
	for len(out) < length {
		mac := hmac.New(sha256.New, secret)
		mac.Write(a)
		a = mac.Sum(nil)
		mac = hmac.New(sha256.New, secret)
		mac.Write(a)
		mac.Write([]byte(label))
		mac.Write(seed)
		out = append(out, mac.Sum(nil)...)
	}
	return out[:length]
}

func tls12EncryptedRecord(typ byte, version uint16, seq uint64, key, iv, explicit, plaintext []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	nonce := make([]byte, 12)
	copy(nonce[:4], iv)
	copy(nonce[4:], explicit)
	aad := make([]byte, 13)
	binary.BigEndian.PutUint64(aad[:8], seq)
	aad[8] = typ
	binary.BigEndian.PutUint16(aad[9:11], version)
	binary.BigEndian.PutUint16(aad[11:13], uint16(len(plaintext)))
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	return wrapTLSRecord(typ, version, append(append([]byte{}, explicit...), sealed...))
}

// TLS12AES128GCMFixture returns a TLS 1.2 AES-128-GCM connection with encrypted HTTP/1.1 client and server application data.
func TLS12AES128GCMFixture() TLSDecryptFixture {
	clientRandom := deterministicBytes(0x01, 32)
	serverRandom := deterministicBytes(0x21, 32)
	master := deterministicBytes(0x41, 48)
	cipherID := uint16(0x009c)
	clientStream := clientHelloRecord(clientRandom, cipherID, "http/1.1", false)
	serverStream := serverHelloRecord(serverRandom, cipherID, "http/1.1", false)

	seed := append(append([]byte{}, serverRandom...), clientRandom...)
	keyBlock := fixturePRF(master, "key expansion", seed, 16*2+4*2)
	clientKey, serverKey := keyBlock[:16], keyBlock[16:32]
	clientIV, serverIV := keyBlock[32:36], keyBlock[36:40]
	ccs := wrapTLSRecord(0x14, 0x0303, []byte{1})
	clientFinished := []byte{0x14, 0x00, 0x00, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	serverFinished := []byte{0x14, 0x00, 0x00, 0x0c, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}
	clientApp := []byte("GET /secret HTTP/1.1\r\nHost: example.com\r\n\r\n")
	serverApp := []byte("HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nhello from tls")
	clientExplicit := []byte{0, 0, 0, 0, 0, 0, 0, 1}
	serverExplicit := []byte{0, 0, 0, 0, 0, 0, 0, 2}
	clientStream = append(clientStream, ccs...)
	clientStream = append(clientStream, tls12EncryptedRecord(0x16, 0x0303, 0, clientKey, clientIV, clientExplicit, clientFinished)...)
	clientStream = append(clientStream, tls12EncryptedRecord(0x17, 0x0303, 1, clientKey, clientIV, clientExplicit, clientApp)...)
	serverStream = append(serverStream, ccs...)
	serverStream = append(serverStream, tls12EncryptedRecord(0x16, 0x0303, 0, serverKey, serverIV, serverExplicit, serverFinished)...)
	serverStream = append(serverStream, tls12EncryptedRecord(0x17, 0x0303, 1, serverKey, serverIV, serverExplicit, serverApp)...)
	keylog := "CLIENT_RANDOM " + hex.EncodeToString(clientRandom) + " " + hex.EncodeToString(master) + "\n"
	return TLSDecryptFixture{
		Keylog:       keylog,
		ClientStream: clientStream,
		ServerStream: serverStream,
		ClientApp:    append([]byte(nil), clientApp...),
		ServerApp:    append([]byte(nil), serverApp...),
	}
}

func fixtureHKDFExpand(secret []byte, label string, length int) []byte {
	full := "tls13 " + label
	info := []byte{byte(length >> 8), byte(length), byte(len(full))}
	info = append(info, full...)
	info = append(info, 0)
	key, err := hkdf.Expand(func() hash.Hash { return sha256.New() }, secret, string(info), length)
	if err != nil {
		panic(err)
	}
	return key
}

func tls13EncryptedRecord(seq uint64, key, iv, plaintext []byte, innerType byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	var header [5]byte
	header[0] = 0x17
	binary.BigEndian.PutUint16(header[1:3], 0x0303)
	plain := append(append([]byte{}, plaintext...), innerType)
	binary.BigEndian.PutUint16(header[3:5], uint16(len(plain)+gcm.Overhead()))
	nonce := make([]byte, 12)
	copy(nonce, iv)
	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], seq)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= seqBytes[i]
	}
	sealed := gcm.Seal(nil, nonce, plain, header[:])
	return append(header[:], sealed...)
}

// TLS13AES128GCMFixture returns a TLS 1.3 AES-128-GCM connection whose decrypted client payload carries an HTTP/2 preface.
func TLS13AES128GCMFixture() TLSDecryptFixture {
	clientRandom := deterministicBytes(0x11, 32)
	serverRandom := deterministicBytes(0x31, 32)
	cipherID := uint16(0x1301)
	clientHello := clientHelloRecord(clientRandom, cipherID, "h2", true)
	serverHello := serverHelloRecord(serverRandom, cipherID, "h2", true)
	clientHS := deterministicBytes(0x51, 32)
	serverHS := deterministicBytes(0x71, 32)
	clientApp := deterministicBytes(0x91, 32)
	serverApp := deterministicBytes(0xb1, 32)
	derive := func(secret []byte) (key, iv []byte) {
		return fixtureHKDFExpand(secret, "key", 16), fixtureHKDFExpand(secret, "iv", 12)
	}
	cHSKey, cHSIV := derive(clientHS)
	sHSKey, sHSIV := derive(serverHS)
	cAppKey, cAppIV := derive(clientApp)
	sAppKey, sAppIV := derive(serverApp)
	clientFinished := []byte{0x14, 0x00, 0x00, 0x04, 0xaa, 0xbb, 0xcc, 0xdd}
	serverFinished := []byte{0x14, 0x00, 0x00, 0x04, 0xdd, 0xcc, 0xbb, 0xaa}
	clientPayload := append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), []byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}...)
	serverPayload := []byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}
	clientStream := append([]byte{}, clientHello...)
	clientStream = append(clientStream, tls13EncryptedRecord(0, cHSKey, cHSIV, clientFinished, 0x16)...)
	clientStream = append(clientStream, tls13EncryptedRecord(0, cAppKey, cAppIV, clientPayload, 0x17)...)
	serverStream := append([]byte{}, serverHello...)
	serverStream = append(serverStream, tls13EncryptedRecord(0, sHSKey, sHSIV, serverFinished, 0x16)...)
	serverStream = append(serverStream, tls13EncryptedRecord(0, sAppKey, sAppIV, serverPayload, 0x17)...)
	randomHex := hex.EncodeToString(clientRandom)
	keylog := "CLIENT_HANDSHAKE_TRAFFIC_SECRET " + randomHex + " " + hex.EncodeToString(clientHS) + "\n" +
		"SERVER_HANDSHAKE_TRAFFIC_SECRET " + randomHex + " " + hex.EncodeToString(serverHS) + "\n" +
		"CLIENT_TRAFFIC_SECRET_0 " + randomHex + " " + hex.EncodeToString(clientApp) + "\n" +
		"SERVER_TRAFFIC_SECRET_0 " + randomHex + " " + hex.EncodeToString(serverApp) + "\n"
	return TLSDecryptFixture{
		Keylog:       keylog,
		ClientStream: clientStream,
		ServerStream: serverStream,
		ClientApp:    clientPayload,
		ServerApp:    serverPayload,
	}
}
