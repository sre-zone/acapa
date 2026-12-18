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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func appendU16(b []byte, v uint16) []byte { return append(b, byte(v>>8), byte(v)) }

func appendU24(b []byte, v int) []byte {
	return append(b, byte(v>>16), byte(v>>8), byte(v))
}

func tlsExt(typ uint16, data []byte) []byte {
	out := appendU16(nil, typ)
	out = appendU16(out, uint16(len(data)))
	return append(out, data...)
}

func tlsRecord(contentType byte, payload []byte) []byte {
	out := []byte{contentType, 0x03, 0x03, byte(len(payload) >> 8), byte(len(payload))}
	return append(out, payload...)
}

func tlsHandshake(typ byte, body []byte) []byte {
	out := []byte{typ}
	out = appendU24(out, len(body))
	return append(out, body...)
}

func testClientHelloBody() []byte {
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	ciphers := []uint16{0x1301, 0x1302, 0x0a0a}
	body = appendU16(body, uint16(len(ciphers)*2))
	for _, c := range ciphers {
		body = appendU16(body, c)
	}
	body = append(body, 0x01, 0x00)
	sniName := []byte("example.com")
	sni := appendU16(nil, uint16(len(sniName)+3))
	sni = append(sni, 0x00)
	sni = appendU16(sni, uint16(len(sniName)))
	sni = append(sni, sniName...)
	alpn := []byte{0, 3, 2, 'h', '2'}
	groups := appendU16(nil, 6)
	groups = appendU16(groups, 0x001d)
	groups = appendU16(groups, 0x0017)
	groups = appendU16(groups, 0x2a2a)
	formats := []byte{1, 0}
	sigalgs := appendU16(nil, 4)
	sigalgs = appendU16(sigalgs, 0x0403)
	sigalgs = appendU16(sigalgs, 0x0804)
	versions := []byte{4, 0x03, 0x04, 0x03, 0x03}
	exts := tlsExt(0, sni)
	exts = append(exts, tlsExt(16, alpn)...)
	exts = append(exts, tlsExt(10, groups)...)
	exts = append(exts, tlsExt(11, formats)...)
	exts = append(exts, tlsExt(13, sigalgs)...)
	exts = append(exts, tlsExt(43, versions)...)
	exts = append(exts, tlsExt(0x1a1a, nil)...)
	exts = append(exts, tlsExt(21, []byte{0, 0})...)
	body = appendU16(body, uint16(len(exts)))
	return append(body, exts...)
}

func testServerHelloBody() []byte {
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = appendU16(body, 0x1302)
	body = append(body, 0x00)
	exts := tlsExt(43, []byte{0x03, 0x04})
	exts = append(exts, tlsExt(16, []byte{0, 3, 2, 'h', '2'})...)
	body = appendU16(body, uint16(len(exts)))
	return append(body, exts...)
}

func testCertificate(t *testing.T) ([]byte, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "example.com", Organization: []string{"Acapa"}},
		NotBefore:    time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"example.com", "www.example.com"},
		IPAddresses:  []net.IP{net.ParseIP("10.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, parsed
}

func certificateHandshakeBody(ders ...[]byte) []byte {
	list := []byte{}
	for _, der := range ders {
		list = appendU24(list, len(der))
		list = append(list, der...)
	}
	body := appendU24(nil, len(list))
	return append(body, list...)
}

func TestParseTLSClientHello(t *testing.T) {
	data := tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeHello, testClientHelloBody()))
	msg, certs := ParseTLS(data)
	if msg == nil {
		t.Fatal("ClientHello not parsed")
	}
	if len(certs) != 0 {
		t.Errorf("ClientHello certs = %d, want 0", len(certs))
	}
	if !msg.IsClient || msg.SNI != "example.com" || msg.Version != "TLS 1.3" || msg.ALPN != "h2" || msg.SelectedCipher != "" {
		t.Errorf("ClientHello fields = %+v", msg)
	}
	if want := []uint16{0x1301, 0x1302, 0x0a0a}; !reflect.DeepEqual(msg.CipherSuites, want) {
		t.Errorf("cipher suites = %v, want %v", msg.CipherSuites, want)
	}
	if msg.JA3 != "c1614772a14f6a5b0a199a65c7475f00" {
		t.Errorf("JA3 = %q", msg.JA3)
	}
	if want := "t13d0206h2_62ed6f6ca7ad_7051468abb01"; msg.JA4 != want {
		t.Errorf("JA4 = %q, want %q", msg.JA4, want)
	}

	minimal, _ := ParseTLS(tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeHello, []byte{
		0x03, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00, 0x00, 0x00,
	})))
	if minimal == nil || minimal.Version != "TLS 1.2" || minimal.SNI != "" || minimal.JA3 != "ea1e247991e541e39bf918cb7cfa5139" ||
		minimal.JA4 != "t12i010000_0f2cb44170f4_e3b0c44298fc" {
		t.Errorf("minimal ClientHello = %+v, JA3 %q JA4 %q", minimal, minimal.JA3, minimal.JA4)
	}
}

func TestParseTLSServerHelloAndCertificate(t *testing.T) {
	der, parsed := testCertificate(t)
	record := tlsRecord(tlsRecordHandshake, append(
		tlsHandshake(tlsHandshakeServer, testServerHelloBody()),
		tlsHandshake(tlsHandshakeCert, certificateHandshakeBody(der))...))
	msg, certs := ParseTLS(record)
	if msg == nil {
		t.Fatal("ServerHello not parsed")
	}
	if msg.IsClient || msg.Version != "TLS 1.3" || msg.SelectedCipher != "0x1302" || msg.ALPN != "h2" || msg.SNI != "" || msg.JA3 != "" || msg.JA4 != "" {
		t.Errorf("ServerHello fields = %+v", msg)
	}
	if len(certs) != 1 {
		t.Fatalf("certificates = %d, want 1", len(certs))
	}
	cert := certs[0]
	sum := sha256.Sum256(der)
	if cert.SHA256 != hex.EncodeToString(sum[:]) || !bytes.Equal(cert.DER, der) {
		t.Errorf("certificate digest/DER mismatch: %+v", cert)
	}
	if cert.SubjectCN != "example.com" || cert.IssuerCN != "example.com" || cert.Serial != "2A" ||
		cert.SignatureAlgorithm != parsed.SignatureAlgorithm.String() || cert.PublicKeyAlgorithm != "ECDSA" || cert.KeyBits != 256 || !cert.SelfSigned {
		t.Errorf("certificate metadata = %+v", cert)
	}
	if !cert.NotBefore.Time.Equal(parsed.NotBefore.UTC()) || !cert.NotAfter.Time.Equal(parsed.NotAfter.UTC()) {
		t.Errorf("certificate validity = %v .. %v", cert.NotBefore, cert.NotAfter)
	}
	if want := []string{"example.com", "www.example.com", "10.0.0.1"}; !reflect.DeepEqual(cert.SANs, want) {
		t.Errorf("certificate SANs = %v, want %v", cert.SANs, want)
	}
	if cert.Seq != 0 || cert.Timestamp.Time != (time.Time{}) {
		t.Errorf("parser should leave packet identity empty: %+v", cert)
	}
	var _ model.Certificate = cert
}

func TestParseTLSMalformed(t *testing.T) {
	if msg, certs := ParseTLS(nil); msg != nil || len(certs) != 0 {
		t.Errorf("empty ParseTLS = %+v, %v", msg, certs)
	}
	valid := tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeHello, testClientHelloBody()))
	for _, cut := range []int{1, 3, 5, 10, len(valid) - 1} {
		if msg, certs := ParseTLS(valid[:cut]); msg != nil || len(certs) != 0 {
			t.Errorf("cut at %d = %+v, %v; want nil", cut, msg, certs)
		}
	}
	garbage := append([]byte{}, valid...)
	for i := range garbage {
		garbage[i] = 0xff
	}
	if msg, _ := ParseTLS(garbage); msg != nil {
		t.Errorf("garbage = %+v, want nil", msg)
	}
	badCert := tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeCert, appendU24(nil, 5)))
	if msg, certs := ParseTLS(badCert); msg != nil || len(certs) != 0 {
		t.Errorf("bad certificate record = %+v, %v", msg, certs)
	}
}

func TestJA4IgnoresGREASEOnlySignatureAlgorithms(t *testing.T) {
	h := &parsedHello{
		legacyVersion: 0x0303,
		version:       0x0303,
		extensions:    []tlsExtension{{typ: 13, data: []byte{2, 0x0a, 0x0a}}},
		sigAlgs:       []uint16{0x0a0a},
	}
	const want = "t12i000100_e3b0c44298fc_06540eb5c95f"
	if got := ja4(h); got != want {
		t.Errorf("JA4 with GREASE-only sigalgs = %q, want %q", got, want)
	}
}

func TestParseCertificatesRobustness(t *testing.T) {
	der, _ := testCertificate(t)
	sum := sha256.Sum256(der)
	wantSHA := hex.EncodeToString(sum[:])

	body := certificateHandshakeBody(nil, []byte{0xde, 0xad, 0xbe, 0xef}, der)
	_, certs := ParseTLS(tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeCert, body)))
	if len(certs) != 1 || certs[0].SHA256 != wantSHA {
		t.Fatalf("certificates after zero/invalid entries = %+v, want single %s", certs, wantSHA)
	}

	repeated := make([][]byte, 33)
	for i := range repeated {
		repeated[i] = der
	}
	_, certs = ParseTLS(tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeCert, certificateHandshakeBody(repeated...))))
	if len(certs) != 32 {
		t.Errorf("repeated certificates = %d, want 32", len(certs))
	}

	zeroPrefixed := make([][]byte, 0, 33)
	for i := 0; i < 32; i++ {
		zeroPrefixed = append(zeroPrefixed, nil)
	}
	zeroPrefixed = append(zeroPrefixed, der)
	_, certs = ParseTLS(tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeCert, certificateHandshakeBody(zeroPrefixed...))))
	if len(certs) != 1 || certs[0].SHA256 != wantSHA {
		t.Errorf("certificate after 32 zero-length entries = %+v, want single %s", certs, wantSHA)
	}
}

func TestParseTLSJA3SAndCryptoMetadata(t *testing.T) {
	clientMsg, _ := ParseTLS(tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeHello, testClientHelloBody())))
	if clientMsg == nil {
		t.Fatal("ClientHello not parsed")
	}
	if want := []uint16{0x001d, 0x0017, 0x2a2a}; !reflect.DeepEqual(clientMsg.SupportedGroups, want) {
		t.Errorf("SupportedGroups = %v, want %v", clientMsg.SupportedGroups, want)
	}
	if want := []uint16{0x0403, 0x0804}; !reflect.DeepEqual(clientMsg.SignatureAlgorithms, want) {
		t.Errorf("SignatureAlgorithms = %v, want %v", clientMsg.SignatureAlgorithms, want)
	}
	plainServer, _ := ParseTLS(tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeServer, testServerHelloBody())))
	if plainServer == nil || plainServer.JA3S != "5bd19e3cf824f32070b4f1e664826f7f" || plainServer.KeyExchange != "" {
		t.Errorf("plain ServerHello JA3S = %+v", plainServer)
	}

	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = appendU16(body, 0x1302)
	body = append(body, 0x00)
	keyShare := appendU16(nil, 0x11ec)
	keyShare = appendU16(keyShare, 2)
	keyShare = append(keyShare, 1, 2)
	exts := tlsExt(43, []byte{0x03, 0x04})
	exts = append(exts, tlsExt(16, []byte{0, 3, 2, 'h', '2'})...)
	exts = append(exts, tlsExt(51, keyShare)...)
	body = appendU16(body, uint16(len(exts)))
	body = append(body, exts...)
	pqcServer, _ := ParseTLS(tlsRecord(tlsRecordHandshake, tlsHandshake(tlsHandshakeServer, body)))
	if pqcServer == nil || pqcServer.JA3S != "79ef0059b73c5a00859414ff4a314461" || pqcServer.KeyExchange != "X25519MLKEM768" {
		t.Errorf("PQC ServerHello = %+v (JA3S %q keyExchange %q)", pqcServer, pqcServer.JA3S, pqcServer.KeyExchange)
	}

	for _, tc := range []struct {
		name    string
		msg     model.TLSMessage
		wantPQC bool
		wantSM  bool
	}{
		{name: "classic", msg: model.TLSMessage{CipherSuites: []uint16{0x1301}, SupportedGroups: []uint16{0x001d}, SignatureAlgorithms: []uint16{0x0403}}},
		{name: "pqc group", msg: model.TLSMessage{SupportedGroups: []uint16{0x11ec}}, wantPQC: true},
		{name: "pqc signature", msg: model.TLSMessage{SignatureAlgorithms: []uint16{0x0904}}, wantPQC: true},
		{name: "slh dsa", msg: model.TLSMessage{SignatureAlgorithms: []uint16{0x091c}}, wantPQC: true},
		{name: "sm cipher", msg: model.TLSMessage{CipherSuites: []uint16{0x00c6}}, wantSM: true},
		{name: "sm group", msg: model.TLSMessage{SupportedGroups: []uint16{0x0029}}, wantSM: true},
		{name: "sm signature", msg: model.TLSMessage{SignatureAlgorithms: []uint16{0x0708}}, wantSM: true},
		{name: "selected sm cipher", msg: model.TLSMessage{SelectedCipher: "0x00c7"}, wantSM: true},
		{name: "key exchange pqc", msg: model.TLSMessage{KeyExchange: "SecP384r1MLKEM1024"}, wantPQC: true},
		{name: "key exchange sm", msg: model.TLSMessage{KeyExchange: "curveSM2"}, wantSM: true},
		{name: "hybrid sm pqc", msg: model.TLSMessage{KeyExchange: "curveSM2MLKEM768"}, wantPQC: true, wantSM: true},
	} {
		pqc, sm := TLSCryptoFlags(tc.msg)
		if pqc != tc.wantPQC || sm != tc.wantSM {
			t.Errorf("%s flags = pqc %v sm %v, want %v/%v", tc.name, pqc, sm, tc.wantPQC, tc.wantSM)
		}
	}
	if TLSGroupName(0x11ec) != "X25519MLKEM768" || TLSGroupName(0x0029) != "curveSM2" || TLSGroupName(0xffff) != "0xffff" {
		t.Errorf("TLSGroupName = %q %q %q", TLSGroupName(0x11ec), TLSGroupName(0x0029), TLSGroupName(0xffff))
	}
}
