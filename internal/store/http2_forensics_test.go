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

package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

func h2ForensicsStreams() (client, server []byte) {
	return testpackets.H2PlainConnection(
		[][2]string{
			{":method", "POST"}, {":scheme", "https"}, {":authority", "h2.example"}, {":path", "/login?token=qtoken123"},
			{"authorization", "Basic YWxpY2U6c2VjcmV0"}, {"cookie", "session=cookie-123"},
			{"x-api-key", "api-key-456"}, {"content-type", "application/json"}, {"user-agent", "forensics/1.0"},
		},
		[][2]string{
			{":status", "200"}, {"content-type", "application/octet-stream"},
			{"set-cookie", "sid=set-123; HttpOnly"}, {"content-disposition", `attachment; filename="payload.exe"`},
		},
		[]byte(`{"username":"alice","password":"hunter2"}`),
		[]byte("MZfakeh2file"),
	)
}

func TestHTTP2ForensicsBackfill(t *testing.T) {
	for _, tc := range []struct {
		name string
		port uint16
		tls  bool
	}{
		{name: "plaintext h2c", port: 80, tls: false},
		{name: "TLS decrypted h2", port: 443, tls: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestStore(t)
			ctx := context.Background()
			c := createCapture(t, s, "h2-forensics")
			if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
				t.Fatal(err)
			}
			clientStream, serverStream := h2ForensicsStreams()
			var fixture testpackets.TLSDecryptFixture
			if tc.tls {
				fixture = testpackets.TLS12AES128GCMFixtureWithPayloads(clientStream, serverStream, "h2")
				clientStream, serverStream = fixture.ClientStream, fixture.ServerStream
			}
			var rows []PacketRow
			rows = append(rows, tlsStreamRows("10.2.0.1", "10.2.0.2", 40000, tc.port, 1000, clientStream, 1, t)...)
			rows = append(rows, tlsStreamRows("10.2.0.2", "10.2.0.1", tc.port, 40000, 2000, serverStream, 100, t)...)
			if err := s.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
				t.Fatal(err)
			}
			if tc.tls {
				parsed := tlsdec.ParseKeylog(fixture.Keylog, "keys.log")
				if err := s.ImportTLSKeys(ctx, c.ID, parsed.Keys); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
				t.Fatal(err)
			}

			creds, err := s.CredentialReport(ctx, c.ID, 100, 0)
			if err != nil {
				t.Fatal(err)
			}
			if creds.Total < 5 {
				t.Fatalf("credentials total = %d items=%+v", creds.Total, creds.Items)
			}
			foundBasic, foundCookie, foundAPIKey, foundJSON, foundSetCookie := false, false, false, false, false
			for _, cred := range creds.Items {
				if cred.Encrypted != tc.tls {
					t.Errorf("credential encrypted = %v, want %v: %+v", cred.Encrypted, tc.tls, cred)
				}
				switch cred.Source {
				case "http_basic":
					if cred.Username == "alice" && cred.Password == "secret" {
						foundBasic = true
					}
				case "http_cookie":
					if cred.Token == "session=cookie-123" {
						foundCookie = true
					}
				case "http_api_key":
					if cred.Token == "api-key-456" {
						foundAPIKey = true
					}
				case "http_json":
					if cred.Username == "alice" && cred.Password == "hunter2" {
						foundJSON = true
					}
				case "http_set_cookie":
					if cred.Token == "sid=set-123; HttpOnly" {
						foundSetCookie = true
					}
				}
			}
			if !foundBasic || !foundCookie || !foundAPIKey || !foundJSON || !foundSetCookie {
				t.Errorf("credentials mismatch basic=%v cookie=%v api=%v json=%v set-cookie=%v items=%+v",
					foundBasic, foundCookie, foundAPIKey, foundJSON, foundSetCookie, creds.Items)
			}

			files, err := s.FileReport(ctx, c.ID, 100, 0)
			if err != nil {
				t.Fatal(err)
			}
			if files.Total != 1 || len(files.Items) != 1 {
				t.Fatalf("files = %+v, want 1 extracted file", files)
			}
			file := files.Items[0]
			if file.Filename != "payload.exe" || file.Source != "http" || file.Encrypted != tc.tls || file.Size != int64(len("MZfakeh2file")) {
				t.Errorf("file = %+v", file)
			}
			download, err := s.FileDownload(ctx, c.ID, file.SHA256)
			if err != nil || string(download.Data) != "MZfakeh2file" {
				t.Errorf("download = %+v, %v", download, err)
			}

			security, err := s.SecurityReport(ctx, c.ID, "", "", 100, 0)
			if err != nil {
				t.Fatal(err)
			}
			foundSuspiciousFile, foundCleartext := false, false
			wantFileFilter := "http"
			if tc.tls {
				wantFileFilter = "tls"
			}
			for _, alert := range security.Items {
				if alert.RuleID == "suspicious_file" {
					if alert.Filter != wantFileFilter || len(alert.Entities) == 0 {
						t.Errorf("suspicious_file alert = %+v, want filter %q", alert, wantFileFilter)
					}
					foundSuspiciousFile = true
				}
				if alert.RuleID == "cleartext_credentials" {
					foundCleartext = true
				}
			}
			if !foundSuspiciousFile || !foundCleartext {
				t.Errorf("security alerts file=%v cleartext=%v items=%+v", foundSuspiciousFile, foundCleartext, security.Items)
			}
		})
	}
}

func TestHTTP2ForensicsSkipsTruncatedResponseFile(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "h2-truncated")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	bigBody := bytes.Repeat([]byte("A"), 1<<20+16)
	clientStream, serverStream := testpackets.H2PlainConnection(
		[][2]string{{":method", "GET"}, {":scheme", "http"}, {":authority", "big.example"}, {":path", "/big"}},
		[][2]string{{":status", "200"}, {"content-type", "application/octet-stream"}, {"content-disposition", `attachment; filename="big.exe"`}, {"set-cookie", "sid=big-session"}},
		nil, bigBody,
	)
	var rows []PacketRow
	rows = append(rows, tlsStreamRows("10.2.1.1", "10.2.1.2", 41000, 80, 1000, clientStream, 1, t)...)
	rows = append(rows, tlsStreamRows("10.2.1.2", "10.2.1.1", 80, 41000, 2000, serverStream, 100, t)...)
	if err := s.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	files, err := s.FileReport(ctx, c.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if files.Total != 0 {
		t.Errorf("truncated HTTP/2 response produced files: %+v", files.Items)
	}
	creds, err := s.CredentialReport(ctx, c.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	foundCookie := false
	for _, cred := range creds.Items {
		if cred.Source == "http_set_cookie" && cred.Token == "sid=big-session" {
			foundCookie = true
		}
	}
	if !foundCookie {
		t.Errorf("truncated HTTP/2 response missing set-cookie credential: %+v", creds.Items)
	}
}

func TestHTTP2ForensicsMissingEndStreamSkipsFile(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "h2-no-end-stream")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	client := append([]byte(testpackets.H2ClientPreface), testpackets.H2SettingsFrame()...)
	client = append(client, testpackets.H2HeadersFrame(1, [][2]string{
		{":method", "GET"}, {":scheme", "http"}, {":authority", "cut.example"}, {":path", "/cut"},
	}, true)...)
	server := append(testpackets.H2SettingsFrame(), testpackets.H2HeadersFrame(1, [][2]string{
		{":status", "200"}, {"content-type", "application/octet-stream"},
		{"content-disposition", `attachment; filename="cut.bin"`}, {"set-cookie", "sid=cut-session"},
	}, false)...)
	server = append(server, testpackets.H2DataFrame(1, []byte("partial-data"), false)...)
	var rows []PacketRow
	rows = append(rows, tlsStreamRows("10.2.2.1", "10.2.2.2", 42000, 80, 1000, client, 1, t)...)
	rows = append(rows, tlsStreamRows("10.2.2.2", "10.2.2.1", 80, 42000, 2000, server, 100, t)...)
	if err := s.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	files, err := s.FileReport(ctx, c.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if files.Total != 0 {
		t.Fatalf("unterminated HTTP/2 response produced file: %+v", files.Items)
	}
}

func TestHTTP2ForensicsPerFlowSequence(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "h2-seq")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	build := func(users ...string) ([]byte, []byte) {
		client := append([]byte(testpackets.H2ClientPreface), testpackets.H2SettingsFrame()...)
		server := append([]byte(nil), testpackets.H2SettingsFrame()...)
		for i, user := range users {
			id := uint32(i*2 + 1)
			auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":pw"))
			client = append(client, testpackets.H2HeadersFrame(id, [][2]string{
				{":method", "GET"}, {":scheme", "http"}, {":authority", "seq.example"}, {":path", "/" + user},
				{"authorization", auth},
			}, true)...)
			server = append(server, testpackets.H2HeadersFrame(id, [][2]string{{":status", "200"}}, true)...)
		}
		return client, server
	}
	client1, server1 := build("first", "second")
	client2, server2 := build("third", "fourth")
	var rows []PacketRow
	rows = append(rows, tlsStreamRows("10.2.3.1", "10.2.3.2", 43000, 80, 1000, client1, 1, t)...)
	rows = append(rows, tlsStreamRows("10.2.3.2", "10.2.3.1", 80, 43000, 2000, server1, 100, t)...)
	rows = append(rows, tlsStreamRows("10.2.4.1", "10.2.4.2", 44000, 80, 1000, client2, 10, t)...)
	rows = append(rows, tlsStreamRows("10.2.4.2", "10.2.4.1", 80, 44000, 2000, server2, 110, t)...)
	if err := s.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	creds, err := s.CredentialReport(ctx, c.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int64{"first": 1, "second": 3, "third": 10, "fourth": 12}
	got := map[string]int64{}
	for _, cred := range creds.Items {
		if cred.Source == "http_basic" {
			got[cred.Username] = cred.Seq
		}
	}
	for user, seq := range want {
		if got[user] != seq {
			t.Errorf("credential %q seq = %d, want %d (all=%+v)", user, got[user], seq, creds.Items)
		}
	}
}

func TestHTTP2ForensicsCompletedStreamKeepsFileWhenAnotherCut(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "h2-multiplex-cut")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	client := append([]byte(testpackets.H2ClientPreface), testpackets.H2SettingsFrame()...)
	for _, id := range []uint32{1, 3} {
		client = append(client, testpackets.H2HeadersFrame(id, [][2]string{
			{":method", "GET"}, {":scheme", "http"}, {":authority", "mux.example"}, {":path", "/file"},
		}, true)...)
	}
	server := append([]byte(nil), testpackets.H2SettingsFrame()...)
	server = append(server, testpackets.H2HeadersFrame(1, [][2]string{
		{":status", "200"}, {"content-type", "application/octet-stream"},
		{"content-disposition", `attachment; filename="complete.bin"`},
	}, false)...)
	server = append(server, testpackets.H2DataFrame(1, []byte("complete-file"), true)...)
	server = append(server, testpackets.H2HeadersFrame(3, [][2]string{
		{":status", "200"}, {"content-type", "application/octet-stream"},
		{"content-disposition", `attachment; filename="cut.bin"`},
	}, false)...)
	cut := testpackets.H2DataFrame(3, []byte("cut-file-payload"), true)
	server = append(server, cut[:len(cut)-4]...)
	var rows []PacketRow
	rows = append(rows, tlsStreamRows("10.2.5.1", "10.2.5.2", 45000, 80, 1000, client, 1, t)...)
	rows = append(rows, tlsStreamRows("10.2.5.2", "10.2.5.1", 80, 45000, 2000, server, 100, t)...)
	if err := s.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	files, err := s.FileReport(ctx, c.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if files.Total != 1 || files.Items[0].Filename != "complete.bin" {
		t.Fatalf("files = %+v, want only complete.bin", files.Items)
	}
}
