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
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestE2ECredentialsAndFiles(t *testing.T) {
	e := newEnv(t)
	svc := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	srv := e.serve(t, svc)
	e.run(t, svc)

	tcp := func(sport, dport uint16) *layers.TCP {
		v := testpackets.TCP(sport, dport)
		v.PSH, v.ACK = true, true
		return v
	}
	request1 := []byte("POST /login HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer tok-123\r\n" +
		"Cookie: session=cookie-123\r\nContent-Type: application/x-www-form-urlencoded\r\n" +
		"Content-Length: 26\r\n\r\nuser=alice&password=secret")
	response1 := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" +
		"Content-Disposition: attachment; filename=\"secret.txt\"\r\nSet-Cookie: sid=set-123; HttpOnly\r\n" +
		"Content-Length: 11\r\n\r\nhello world")
	request2 := []byte("GET /auth HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n")
	frames := [][]byte{
		testpackets.Build(
			testpackets.Ethernet(layers.EthernetTypeIPv4),
			testpackets.IPv4(layers.IPProtocolTCP),
			tcp(40000, 80),
			gopacket.Payload(request1),
		),
		testpackets.Build(
			testpackets.Ethernet(layers.EthernetTypeIPv4),
			reversedIPv4(layers.IPProtocolTCP),
			tcp(80, 40000),
			gopacket.Payload(response1),
		),
		testpackets.Build(
			testpackets.Ethernet(layers.EthernetTypeIPv4),
			testpackets.IPv4(layers.IPProtocolTCP),
			tcp(40001, 80),
			gopacket.Payload(request2),
		),
		testpackets.Build(
			testpackets.Ethernet(layers.EthernetTypeIPv4),
			testpackets.IPv4(layers.IPProtocolTCP),
			tcp(40002, 21),
			gopacket.Payload([]byte("USER bob\r\nPASS hunter2\r\n")),
		),
	}
	c := e.upload(t, srv, "extract.pcap", buildPcap(t, frames), "")
	e.waitStatus(t, srv, c.ID, model.StatusCompleted)

	base := "/api/v1/captures/" + strconv.FormatInt(c.ID, 10)
	var credReport model.CredentialReport
	if code := getJSON(t, srv, http.MethodGet, base+"/app/credentials", &credReport); code != http.StatusOK {
		t.Fatalf("GET app/credentials = %d, want 200", code)
	}
	if credReport.Total != 6 || credReport.WithPassword != 3 || credReport.WithToken != 3 || len(credReport.Items) != 6 {
		t.Fatalf("credential report = %+v, want 6 rows (3 passwords, 3 tokens)", credReport)
	}
	wantSources := []string{"http_bearer", "http_cookie", "http_form", "http_set_cookie", "http_basic", "ftp"}
	for i, want := range wantSources {
		if credReport.Items[i].Source != want {
			t.Errorf("credential[%d] source = %q, want %q (row %+v)", i, credReport.Items[i].Source, want, credReport.Items[i])
		}
	}
	if credReport.Items[0].Token != "tok-123" || credReport.Items[2].Username != "alice" || credReport.Items[2].Password != "secret" ||
		credReport.Items[3].Token != "sid=set-123; HttpOnly" || credReport.Items[4].Username != "alice" || credReport.Items[4].Password != "secret" ||
		credReport.Items[5].Username != "bob" || credReport.Items[5].Password != "hunter2" || credReport.Items[5].Detail != "USER,PASS" {
		t.Errorf("credential values = %+v", credReport.Items)
	}

	var fileReport model.FileReport
	if code := getJSON(t, srv, http.MethodGet, base+"/app/files", &fileReport); code != http.StatusOK {
		t.Fatalf("GET app/files = %d, want 200", code)
	}
	if fileReport.Total != 1 || fileReport.TotalBytes != 11 || len(fileReport.Items) != 1 {
		t.Fatalf("file report = %+v, want 1 file of 11 bytes", fileReport)
	}
	file := fileReport.Items[0]
	if file.Filename != "secret.txt" || file.ContentType != "text/plain" || file.Size != 11 ||
		file.Magic != "text/plain; charset=utf-8" || file.Source != "http" || len(file.SHA256) != 64 {
		t.Errorf("file report item = %+v", file)
	}

	resp, err := http.Get(srv.URL + base + "/app/files/" + strings.ToUpper(file.SHA256) + "/download")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "hello world" {
		t.Fatalf("file download = %d %q, want 200 hello world", resp.StatusCode, body)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.HasSuffix(cd, "-secret.txt\"") {
		t.Errorf("file download Content-Disposition = %q", cd)
	}
}
