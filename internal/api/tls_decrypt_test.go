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

package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/store"
	"github.com/sre-zone/acapa/internal/testpackets"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

func callJSON(t *testing.T, h http.Handler, method, target, body string) response {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	res := response{status: rec.Code, header: rec.Header()}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &res.body); err != nil {
			t.Fatalf("%s %s: body is not a JSON object: %q", method, target, rec.Body.String())
		}
	}
	return res
}

func tlsAPIFrame(t *testing.T, srcIP, dstIP string, sport, dport uint16, seq uint32, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		DstMAC:       net.HardwareAddr{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP,
		SrcIP: net.ParseIP(srcIP).To4(), DstIP: net.ParseIP(dstIP).To4()}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), Seq: seq, Window: 65535, PSH: true, ACK: true}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum: %v", err)
	}
	return testpackets.Build(eth, ip, tcp, gopacket.Payload(payload))
}

func seedTLSDecryptAPICapture(t *testing.T, st *store.Store) *model.Capture {
	t.Helper()
	ctx := context.Background()
	c, err := st.CreateCapture(ctx, store.NewCapture{Name: "tlsdec.pcap", Filename: "tlsdec.pcap", Size: 1000, SHA256: "tlsdec", Format: "pcap"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	fixture := testpackets.TLS12AES128GCMFixture()
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	clientRaw := tlsAPIFrame(t, "10.0.0.1", "10.0.0.2", 40000, 443, 1000, fixture.ClientStream)
	serverRaw := tlsAPIFrame(t, "10.0.0.2", "10.0.0.1", 443, 40000, 2000, fixture.ServerStream)
	rows := []store.PacketRow{
		{Packet: model.Packet{
			Seq: 1, Timestamp: model.NewNanoTime(ts), TSNs: model.Int64(ts.UnixNano()),
			CapLen: int64(len(clientRaw)), WireLen: int64(len(clientRaw)), SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			SrcPort: ptr(uint16(40000)), DstPort: ptr(uint16(443)), Network: "IPv4", Transport: "TCP",
			PayloadLen: int64(len(fixture.ClientStream)),
		}, Tree: []byte(`{}`), Raw: clientRaw},
		{Packet: model.Packet{
			Seq: 2, Timestamp: model.NewNanoTime(ts.Add(time.Second)), TSNs: model.Int64(ts.Add(time.Second).UnixNano()),
			CapLen: int64(len(serverRaw)), WireLen: int64(len(serverRaw)), SrcIP: "10.0.0.2", DstIP: "10.0.0.1",
			SrcPort: ptr(uint16(443)), DstPort: ptr(uint16(40000)), Network: "IPv4", Transport: "TCP",
			PayloadLen: int64(len(fixture.ServerStream)),
		}, Tree: []byte(`{}`), Raw: serverRaw},
	}
	if err := st.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAppTLSKeysAndDecryptAPI(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedTLSDecryptAPICapture(t, st)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID) + "/app/tls/"
	fixture := testpackets.TLS12AES128GCMFixture()

	var empty model.TLSKeySummary
	res := call(t, h, http.MethodGet, base+"keys")
	if res.status != http.StatusOK {
		t.Fatalf("GET keys = %d %s", res.status, res.body)
	}
	decode(t, res, &empty)
	if empty.Total != 0 || len(empty.Labels) != 0 || len(empty.Sources) != 0 {
		t.Errorf("empty keys summary = %+v", empty)
	}

	var noKey model.TLSDecryptReport
	res = call(t, h, http.MethodGet, base+"decrypt")
	if res.status != http.StatusOK {
		t.Fatalf("GET decrypt = %d %s", res.status, res.body)
	}
	decode(t, res, &noKey)
	if noKey.Total != 1 || len(noKey.Items) != 1 || noKey.Summary.NoKey != 1 || noKey.Items[0].Status != tlsdec.StatusNoKey {
		t.Errorf("decrypt without keys = %+v", noKey)
	}

	body, _ := json.Marshal(tlsKeyImportRequest{Name: "sslkeylog.txt", Content: fixture.Keylog})
	res = callJSON(t, h, http.MethodPost, base+"keys", string(body))
	if res.status != http.StatusOK {
		t.Fatalf("POST keys = %d %s", res.status, res.body)
	}
	var imported model.TLSKeyImportResult
	decode(t, res, &imported)
	if imported.Name != "sslkeylog.txt" || imported.Lines != 1 || imported.Accepted != 1 || imported.Skipped != 0 ||
		imported.Summary.Total != 1 || imported.Summary.Labels[tlsdec.LabelClientRandom] != 1 ||
		len(imported.Summary.Sources) != 1 || imported.Summary.Sources[0] != "sslkeylog.txt" {
		t.Errorf("import result = %+v", imported)
	}

	var summary model.TLSKeySummary
	res = call(t, h, http.MethodGet, base+"keys")
	if res.status != http.StatusOK {
		t.Fatalf("GET keys after import = %d %s", res.status, res.body)
	}
	decode(t, res, &summary)
	if summary.Total != 1 || summary.Labels[tlsdec.LabelClientRandom] != 1 || len(summary.Sources) != 1 {
		t.Errorf("keys summary after import = %+v", summary)
	}

	var decrypted model.TLSDecryptReport
	res = call(t, h, http.MethodGet, base+"decrypt")
	if res.status != http.StatusOK {
		t.Fatalf("GET decrypt after import = %d %s", res.status, res.body)
	}
	decode(t, res, &decrypted)
	if decrypted.Total != 1 || len(decrypted.Items) != 1 || decrypted.Summary.Decrypted != 1 ||
		decrypted.Summary.PlaintextBytes != int64(len(fixture.ClientApp)+len(fixture.ServerApp)) {
		t.Fatalf("decrypt report = %+v", decrypted)
	}
	item := decrypted.Items[0]
	if item.Status != tlsdec.StatusDecrypted || item.Protocol != "http/1.1" || item.SNI != "example.com" ||
		!strings.Contains(item.ServerPreview, "hello from tls") || item.ClientBytes != len(fixture.ClientApp) {
		t.Errorf("decrypted item = %+v", item)
	}

	var paged model.TLSDecryptReport
	res = call(t, h, http.MethodGet, base+"decrypt?limit=1&offset=1")
	if res.status != http.StatusOK {
		t.Fatalf("paged decrypt = %d %s", res.status, res.body)
	}
	decode(t, res, &paged)
	if paged.Total != 1 || len(paged.Items) != 0 || paged.Items == nil {
		t.Errorf("paged decrypt = %+v", paged)
	}

	// Default keylog name when omitted.
	body, _ = json.Marshal(tlsKeyImportRequest{Content: fixture.Keylog})
	res = callJSON(t, h, http.MethodPost, base+"keys", string(body))
	if res.status != http.StatusOK {
		t.Fatalf("POST keys default name = %d %s", res.status, res.body)
	}
	decode(t, res, &imported)
	if imported.Name != "keylog" || imported.Summary.Total != 1 || len(imported.Summary.Sources) != 1 || imported.Summary.Sources[0] != "keylog" {
		t.Errorf("default name import = %+v", imported)
	}

	for _, payload := range []string{
		"{",
		`{"content":""}`,
		`{"content":"not a keylog line"}`,
		`{"name":"` + strings.Repeat("n", 201) + `","content":"` + strings.TrimSpace(fixture.Keylog) + `"}`,
	} {
		wantError(t, callJSON(t, h, http.MethodPost, base+"keys", payload), http.StatusBadRequest, "bad_request")
	}
	tooLarge, _ := json.Marshal(tlsKeyImportRequest{Content: strings.Repeat("a", tlsdec.MaxKeylogBytes+1)})
	wantError(t, callJSON(t, h, http.MethodPost, base+"keys", string(tooLarge)), http.StatusBadRequest, "bad_request")

	res = call(t, h, http.MethodDelete, base+"keys")
	if res.status != http.StatusNoContent {
		t.Fatalf("DELETE keys = %d %s", res.status, res.body)
	}
	res = call(t, h, http.MethodGet, base+"keys")
	if res.status != http.StatusOK {
		t.Fatalf("GET keys after clear = %d", res.status)
	}
	decode(t, res, &summary)
	if summary.Total != 0 {
		t.Errorf("keys after clear = %+v", summary)
	}
	res = call(t, h, http.MethodGet, base+"decrypt")
	if res.status != http.StatusOK {
		t.Fatalf("GET decrypt after clear = %d", res.status)
	}
	decode(t, res, &noKey)
	if noKey.Summary.NoKey != 1 {
		t.Errorf("decrypt after clear = %+v", noKey)
	}

	for _, target := range []string{base + "decrypt?limit=0", base + "decrypt?limit=1001", base + "decrypt?offset=-1"} {
		wantError(t, call(t, h, http.MethodGet, target), http.StatusBadRequest, "bad_request")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/app/tls/keys"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodDelete, "/api/v1/captures/999/app/tls/keys"), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999/app/tls/decrypt"), http.StatusNotFound, "not_found")
	wantError(t, callJSON(t, h, http.MethodPost, "/api/v1/captures/999/app/tls/keys", `{"content":"`+strings.ReplaceAll(fixture.Keylog, "\n", "")+`"}`), http.StatusNotFound, "not_found")
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/abc/app/tls/keys"), http.StatusBadRequest, "bad_request")
	if res := call(t, h, http.MethodPatch, base+"keys"); res.status != http.StatusMethodNotAllowed || res.header.Get("Allow") != "GET, POST, DELETE" {
		t.Errorf("PATCH keys = %d Allow=%q", res.status, res.header.Get("Allow"))
	}
	res = call(t, h, http.MethodPost, base+"decrypt")
	if res.status != http.StatusMethodNotAllowed || res.header.Get("Allow") != "GET" {
		t.Errorf("POST decrypt = %d Allow=%q", res.status, res.header.Get("Allow"))
	}
}
