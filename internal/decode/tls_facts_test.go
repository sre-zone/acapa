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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func tlsRecordBytes(payload []byte) []byte {
	return append([]byte{0x16, 0x03, 0x03, byte(len(payload) >> 8), byte(len(payload))}, payload...)
}

func tlsHandshakeBytes(typ byte, body []byte) []byte {
	out := []byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(out, body...)
}

func clientHelloWithSNI(sni string) []byte {
	name := []byte(sni)
	sniData := []byte{byte((len(name) + 3) >> 8), byte(len(name) + 3), 0, byte(len(name) >> 8), byte(len(name))}
	sniData = append(sniData, name...)
	ext := []byte{0, 0, byte(len(sniData) >> 8), byte(len(sniData))}
	ext = append(ext, sniData...)
	hello := []byte{0x03, 0x03}
	hello = append(hello, make([]byte, 32)...)
	hello = append(hello, 0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00)
	hello = append(hello, byte(len(ext)>>8), byte(len(ext)))
	hello = append(hello, ext...)
	return tlsRecordBytes(tlsHandshakeBytes(1, hello))
}

func TestDecodeTLSFacts(t *testing.T) {
	client := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		testpackets.TCP(40000, 443),
		gopacket.Payload(clientHelloWithSNI("example.com")),
	)
	res := decodeFrame(t, client, layers.LinkTypeEthernet)
	if res.TLS == nil {
		t.Fatal("TLS client hello message is nil")
	}
	if !res.TLS.IsClient || res.TLS.Seq != 1 || res.TLS.SrcIP != "10.0.0.1" || res.TLS.DstIP != "10.0.0.2" ||
		res.TLS.SrcPort == nil || *res.TLS.SrcPort != 40000 || res.TLS.DstPort == nil || *res.TLS.DstPort != 443 ||
		res.TLS.SNI != "example.com" || res.TLS.Version != "TLS 1.2" || res.TLS.JA3 == "" || res.TLS.JA4 == "" {
		t.Errorf("TLS client hello = %+v", res.TLS)
	}
	if res.Packet.TLSSNI != "example.com" || res.Packet.TLSVersion != "TLS 1.2" || res.Packet.AppFlags&4 == 0 {
		t.Errorf("packet TLS columns = %+v", res.Packet)
	}
	if len(res.Certificates) != 0 {
		t.Errorf("client hello certificates = %d, want 0", len(res.Certificates))
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "server.example"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}, &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "server.example"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	list := append([]byte{byte(len(der) >> 16), byte(len(der) >> 8), byte(len(der))}, der...)
	body := append([]byte{byte(len(list) >> 16), byte(len(list) >> 8), byte(len(list))}, list...)
	certRecord := tlsRecordBytes(tlsHandshakeBytes(11, body))
	server := testpackets.Build(
		testpackets.Ethernet(layers.EthernetTypeIPv4),
		testpackets.IPv4(layers.IPProtocolTCP),
		testpackets.TCP(443, 40000),
		gopacket.Payload(certRecord),
	)
	res = decodeFrame(t, server, layers.LinkTypeEthernet)
	if res.TLS != nil {
		t.Errorf("certificate-only segment TLS message = %+v, want nil", res.TLS)
	}
	if len(res.Certificates) != 1 {
		t.Fatalf("certificates = %d, want 1", len(res.Certificates))
	}
	cert := res.Certificates[0]
	if cert.Seq != 1 || cert.Timestamp.Time.IsZero() || cert.SubjectCN != "server.example" || cert.KeyBits != 256 {
		t.Errorf("decoded certificate = %+v", cert)
	}
}
