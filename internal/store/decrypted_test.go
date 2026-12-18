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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/http1"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
	"github.com/sre-zone/acapa/internal/tlsdec"
)

func TestDecryptedCredentialFileAndSecurityReports(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "decrypted-analysis")
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	reqBody := `{"username":"bob","password":"pw123","refresh_token":"refresh-123456"}`
	req := []byte(fmt.Sprintf("POST /login?token=qtok123456 HTTP/1.1\r\nHost: tls.example\r\nX-API-Key: ak-123456\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(reqBody), reqBody))
	fileBody := []byte("MZ\x90\x00decrypted payload")
	resp := []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nSet-Cookie: sid=xyz\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"payload.exe\"\r\nContent-Length: %d\r\n\r\n%s", len(fileBody), fileBody))
	fixture := testpackets.TLS12AES128GCMFixtureWithPayloads(req, resp, "http/1.1")
	rows := []PacketRow{}
	rows = append(rows, tlsStreamRows("10.0.0.1", "10.0.0.2", 40000, 443, 1000, fixture.ClientStream, 1, t)...)
	rows = append(rows, tlsStreamRows("10.0.0.2", "10.0.0.1", 443, 40000, 2000, fixture.ServerStream, 50, t)...)
	if err := s.InsertBatch(ctx, c.ID, rows, nil, nil); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	dbCred := model.Credential{Seq: 500, TSNs: ts.UnixNano(), SrcIP: "10.0.0.9", DstIP: "10.0.0.10",
		Source: "ftp", Username: "dbuser", Password: "dbpass", Detail: "USER,PASS"}
	dbFile := model.ExtractedFile{Seq: 501, TSNs: ts.UnixNano(), Source: "http", Filename: "db.txt",
		ContentType: "text/plain", Size: 2, SHA256: "db-sha", Magic: "text/plain; charset=utf-8", Data: []byte("db")}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{Credentials: []model.Credential{dbCred}, Files: []model.ExtractedFile{dbFile}}); err != nil {
		t.Fatal(err)
	}
	parsed := tlsdec.ParseKeylog(fixture.Keylog, "keys.log")
	if err := s.ImportTLSKeys(ctx, c.ID, parsed.Keys); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}

	creds, err := s.CredentialReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if creds.Total != 6 || creds.WithPassword != 2 || creds.WithToken != 4 || len(creds.Items) != 6 {
		t.Fatalf("credential report = %+v", creds)
	}
	found := map[string]model.CredentialInfo{}
	for _, item := range creds.Items {
		found[item.Source] = item
		if item.Source == "http_json" || item.Source == "http_api_key" || item.Source == "http_param" || item.Source == "http_set_cookie" {
			if !item.Encrypted || item.Seq <= 0 || item.Timestamp.IsZero() {
				t.Errorf("decrypted credential = %+v", item)
			}
		}
	}
	if c := found["http_json"]; c.Username != "bob" || c.Password != "pw123" || c.Detail != "username,password" || c.SrcIP != "10.0.0.1" {
		t.Errorf("json credential = %+v", c)
	}
	if c := found["http_api_key"]; c.Token != "ak-123456" || c.Detail != "x-api-key" {
		t.Errorf("api key credential = %+v", c)
	}
	if c := found["http_set_cookie"]; c.Token != "sid=xyz" || c.SrcIP != "10.0.0.2" || c.DstIP != "10.0.0.1" {
		t.Errorf("set-cookie credential = %+v", c)
	}
	if c := found["ftp"]; c.Encrypted || c.Username != "dbuser" {
		t.Errorf("db credential = %+v", c)
	}
	page, err := s.CredentialReport(ctx, c.ID, 2, 4)
	if err != nil || page.Total != 6 || len(page.Items) != 2 || page.Items[1].Source != "ftp" {
		t.Errorf("paged credential report = %+v, %v", page, err)
	}

	files, err := s.FileReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(fileBody)
	sha := hex.EncodeToString(sum[:])
	if files.Total != 2 || files.TotalBytes != int64(len(fileBody)+2) || len(files.Items) != 2 {
		t.Fatalf("file report = %+v", files)
	}
	if files.Items[0].Filename != "payload.exe" || !files.Items[0].Encrypted || files.Items[0].SHA256 != sha || files.Items[0].Size != int64(len(fileBody)) {
		t.Errorf("decrypted file = %+v", files.Items[0])
	}
	if files.Items[1].Filename != "db.txt" || files.Items[1].Encrypted {
		t.Errorf("db file = %+v", files.Items[1])
	}
	download, err := s.FileDownload(ctx, c.ID, sha)
	if err != nil || download.Filename != "payload.exe" || !bytes.Equal(download.Data, fileBody) {
		t.Errorf("decrypted FileDownload = %+v, %v", download, err)
	}

	report, err := s.SecurityReport(ctx, c.ID, "", "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var decryptedAlertID string
	foundTLSFile := false
	for _, alert := range report.Items {
		if alert.RuleID == "cleartext_credentials" && alert.Title == "TLS 解密凭据" {
			if decryptedAlertID == "" {
				decryptedAlertID = alert.ID
			}
			if !bytes.Contains([]byte(alert.Filter), []byte("tls")) || bytes.Contains([]byte(alert.Filter), []byte("http")) {
				t.Errorf("decrypted credential alert filter = %q", alert.Filter)
			}
		}
		if alert.RuleID == "suspicious_file" && alert.Filter == "tls" {
			foundTLSFile = true
		}
	}
	if decryptedAlertID == "" || !foundTLSFile {
		t.Errorf("security alerts missing decrypted findings: %+v", report.Items)
	}
	if _, err := s.SetAlertTriage(ctx, c.ID, decryptedAlertID, "confirmed", "decrypted evidence"); err != nil {
		t.Errorf("SetAlertTriage decrypted alert: %v", err)
	}
	created, err := s.CreateCase(ctx, c.ID, "Decrypted case", "", []string{decryptedAlertID})
	if err != nil {
		t.Errorf("CreateCase decrypted alert: %v", err)
	} else if exported, err := s.CaseExport(ctx, c.ID, created.ID); err != nil || len(exported.Alerts) != 1 || exported.Alerts[0].ID != decryptedAlertID {
		t.Errorf("CaseExport decrypted case = %+v, %v", exported, err)
	}
}

func TestDecryptedAnalysisSkipsTruncatedResponseFiles(t *testing.T) {
	bigBody := bytes.Repeat([]byte("A"), (1<<20)+1)
	resp := append([]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"big.bin\"\r\nContent-Length: %d\r\n\r\n", len(bigBody))), bigBody...)
	msgs := http1.ParseStream(resp, false)
	if len(msgs) != 1 || !msgs[0].Truncated {
		t.Fatalf("oversized response = %+v", msgs)
	}
	out := &decryptedAnalysis{fileData: map[string][]byte{}}
	addDecryptedMessage(out, msgs[0], false, 1, 1000, "10.0.0.2", 443, "10.0.0.1", 40000)
	if len(out.files) != 0 || len(out.fileData) != 0 || out.fileBytes != 0 {
		t.Errorf("oversized truncated response stored files: files=%d data=%d bytes=%d", len(out.files), len(out.fileData), out.fileBytes)
	}

	partialResp := append([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"partial.exe\"\r\nContent-Length: 10\r\n\r\n"), []byte("MZ\x90\x00")...)
	msgs = http1.ParseStream(partialResp, false)
	if len(msgs) != 1 || !msgs[0].Truncated {
		t.Fatalf("partial response = %+v", msgs)
	}
	addDecryptedMessage(out, msgs[0], false, 2, 1000, "10.0.0.2", 443, "10.0.0.1", 40000)
	if len(out.files) != 0 || len(out.fileData) != 0 || out.fileBytes != 0 {
		t.Errorf("partial truncated response stored files: files=%d data=%d bytes=%d", len(out.files), len(out.fileData), out.fileBytes)
	}
}

func TestAddDecryptedMessageEnforcesFileByteBudget(t *testing.T) {
	old := maxDecryptedFileBytes
	maxDecryptedFileBytes = 10
	defer func() { maxDecryptedFileBytes = old }()
	out := &decryptedAnalysis{fileData: map[string][]byte{}}
	msg := func(body string) http1.Message {
		return http1.Message{Headers: map[string]string{"content-type": "application/octet-stream"}, Body: []byte(body)}
	}
	addDecryptedMessage(out, msg("AAAAAA"), false, 1, 1000, "10.0.0.2", 443, "10.0.0.1", 40000)
	addDecryptedMessage(out, msg("AAAAAA"), false, 2, 1000, "10.0.0.2", 443, "10.0.0.1", 40000)
	addDecryptedMessage(out, msg("BBBBBB"), false, 3, 1000, "10.0.0.2", 443, "10.0.0.1", 40000)
	if len(out.files) != 1 {
		t.Fatalf("stored files = %d, want 1", len(out.files))
	}
	if out.fileBytes != 6 {
		t.Errorf("stored file bytes = %d, want 6", out.fileBytes)
	}
	if len(out.fileData) != 1 {
		t.Errorf("stored file digests = %d, want 1", len(out.fileData))
	}
}
