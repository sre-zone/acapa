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

package ingest_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func tlsE2ERecord(handshakes ...[]byte) []byte {
	var payload []byte
	for _, h := range handshakes {
		payload = append(payload, h...)
	}
	return append([]byte{0x16, 0x03, 0x03, byte(len(payload) >> 8), byte(len(payload))}, payload...)
}

func tlsE2EHandshake(typ byte, body []byte) []byte {
	out := []byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(out, body...)
}

func tlsE2EClientHello() []byte {
	name := []byte("example.com")
	sniData := []byte{byte((len(name) + 3) >> 8), byte(len(name) + 3), 0, 0, byte(len(name))}
	sniData = append(sniData, name...)
	ext := []byte{0, 0, byte(len(sniData) >> 8), byte(len(sniData))}
	ext = append(ext, sniData...)
	ext = append(ext, 0, 43, 0, 5, 4, 0x03, 0x04, 0x03, 0x03)
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	return tlsE2ERecord(tlsE2EHandshake(1, body))
}

func tlsE2EServerHello() []byte {
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00, 0x13, 0x02, 0x00)
	ext := []byte{0, 43, 0, 2, 0x03, 0x04}
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	return tlsE2EHandshake(2, body)
}

func tlsE2ECertificate(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		DNSNames:     []string{"example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	list := append([]byte{byte(len(der) >> 16), byte(len(der) >> 8), byte(len(der))}, der...)
	body := append([]byte{byte(len(list) >> 16), byte(len(list) >> 8), byte(len(list))}, list...)
	return tlsE2EHandshake(11, body), der
}

func TestE2ETLSReportAndCertificateDownload(t *testing.T) {
	e := newEnv(t)
	svc := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	srv := e.serve(t, svc)
	e.run(t, svc)

	tcp := func(sport, dport uint16) *layers.TCP {
		v := testpackets.TCP(sport, dport)
		v.PSH, v.ACK = true, true
		return v
	}
	certHandshake, der := tlsE2ECertificate(t)
	serverPayload := tlsE2ERecord(tlsE2EServerHello(), certHandshake)
	frames := [][]byte{
		testpackets.Build(
			testpackets.Ethernet(layers.EthernetTypeIPv4),
			testpackets.IPv4(layers.IPProtocolTCP),
			tcp(40000, 443),
			gopacket.Payload(tlsE2EClientHello()),
		),
		testpackets.Build(
			testpackets.Ethernet(layers.EthernetTypeIPv4),
			reversedIPv4(layers.IPProtocolTCP),
			tcp(443, 40000),
			gopacket.Payload(serverPayload),
		),
	}
	c := e.upload(t, srv, "tls.pcap", buildPcap(t, frames), "")
	e.waitStatus(t, srv, c.ID, model.StatusCompleted)

	base := "/api/v1/captures/" + strconv.FormatInt(c.ID, 10)
	var tlsReport model.TLSReport
	if code := getJSON(t, srv, http.MethodGet, base+"/app/tls", &tlsReport); code != http.StatusOK {
		t.Fatalf("GET app/tls = %d, want 200", code)
	}
	if tlsReport.Total != 1 || len(tlsReport.Items) != 1 || tlsReport.Summary.Matched != 1 ||
		tlsReport.Summary.ClientHellos != 1 || tlsReport.Summary.ServerHellos != 1 || tlsReport.Summary.UniqueSNI != 1 {
		t.Fatalf("TLS report = %+v, want 1 matched session", tlsReport)
	}
	session := tlsReport.Items[0]
	if !session.Responded || session.ClientIP != testpackets.SrcIP || session.ServerIP != testpackets.DstIP ||
		session.ClientPort == nil || *session.ClientPort != 40000 || session.ServerPort == nil || *session.ServerPort != 443 ||
		session.SNI != "example.com" || session.Version != "TLS 1.3" || session.Cipher != "0x1302" ||
		session.JA3 == "" || session.JA4 == "" || session.ClientSeq != 1 || session.ServerSeq != 2 {
		t.Errorf("TLS session = %+v", session)
	}

	var certReport model.CertificateReport
	if code := getJSON(t, srv, http.MethodGet, base+"/app/certs", &certReport); code != http.StatusOK {
		t.Fatalf("GET app/certs = %d, want 200", code)
	}
	sum := sha256.Sum256(der)
	digest := hex.EncodeToString(sum[:])
	if certReport.Total != 1 || certReport.SelfSigned != 1 || len(certReport.Items) != 1 ||
		certReport.Items[0].SHA256 != digest || certReport.Items[0].SubjectCN != "example.com" || certReport.Items[0].Seq != 2 {
		t.Fatalf("certificate report = %+v, want example.com certificate %s", certReport, digest)
	}
	resp, err := http.Get(srv.URL + base + "/app/certs/" + strings.ToUpper(digest) + "/download")
	if err != nil {
		t.Fatal(err)
	}
	gotDER, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || !bytes.Equal(gotDER, der) {
		t.Fatalf("certificate download = %d, %d bytes; want 200 and %d bytes", resp.StatusCode, len(gotDER), len(der))
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/pkix-cert" {
		t.Errorf("certificate download Content-Type = %q", ct)
	}

	page, err := e.st.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 2 {
		t.Fatalf("ListPackets = %+v, %v", page, err)
	}
	if page.Items[0].TLSSNI != "example.com" || page.Items[0].TLSVersion != "TLS 1.3" ||
		page.Items[1].TLSSNI != "" || page.Items[1].TLSVersion != "TLS 1.3" {
		t.Errorf("TLS packet columns = %+v / %+v", page.Items[0], page.Items[1])
	}
}
