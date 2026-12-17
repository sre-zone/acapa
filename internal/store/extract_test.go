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
	"errors"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestCredentialReport(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "creds")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(offset time.Duration) int64 { return ts.Add(offset).UnixNano() }
	port := func(p uint16) *uint16 { return &p }
	creds := []model.Credential{
		{Seq: 1, TSNs: at(0), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40000), DstPort: port(80),
			Source: "http_bearer", Token: "tok-1", Detail: "Authorization: Bearer"},
		{Seq: 1, TSNs: at(0), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40000), DstPort: port(80),
			Source: "http_form", Username: "alice", Password: "secret", Detail: "user,password"},
		{Seq: 2, TSNs: at(time.Second), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40001), DstPort: port(80),
			Source: "http_cookie", Token: "session=abc", Detail: "Cookie"},
		{Seq: 3, TSNs: at(2 * time.Second), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(40002), DstPort: port(21),
			Source: "ftp", Username: "bob", Password: "hunter2", Detail: "USER,PASS"},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{Credentials: creds}); err != nil {
		t.Fatal(err)
	}
	report, err := s.CredentialReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 4 || report.WithPassword != 2 || report.WithToken != 2 || len(report.Items) != 4 {
		t.Fatalf("credential report = %+v", report)
	}
	first := report.Items[0]
	if first.Seq != 1 || first.Source != "http_bearer" || first.Token != "tok-1" || first.Password != "" ||
		first.SrcIP != "10.0.0.1" || first.DstIP != "10.0.0.2" || first.SrcPort == nil || *first.SrcPort != 40000 ||
		first.DstPort == nil || *first.DstPort != 80 || !first.Timestamp.Time.Equal(ts) {
		t.Errorf("first credential = %+v", first)
	}
	if second := report.Items[1]; second.Source != "http_form" || second.Username != "alice" || second.Password != "secret" || second.Seq != 1 {
		t.Errorf("second credential (same seq order) = %+v", second)
	}
	if fourth := report.Items[3]; fourth.Source != "ftp" || fourth.Username != "bob" || fourth.Password != "hunter2" || fourth.Detail != "USER,PASS" {
		t.Errorf("fourth credential = %+v", fourth)
	}
	page, err := s.CredentialReport(ctx, c.ID, 2, 1)
	if err != nil || page.Total != 4 || page.WithPassword != 2 || page.WithToken != 2 || len(page.Items) != 2 ||
		page.Items[0].Source != "http_form" || page.Items[1].Source != "http_cookie" {
		t.Errorf("paged credential report = %+v, %v", page, err)
	}
	emptyCapture := createCapture(t, s, "empty")
	empty, err := s.CredentialReport(ctx, emptyCapture.ID, 10, 0)
	if err != nil || empty.Total != 0 || empty.WithPassword != 0 || empty.WithToken != 0 || empty.Items == nil || len(empty.Items) != 0 {
		t.Errorf("empty credential report = %+v, %v", empty, err)
	}
	zero, err := s.CredentialReport(ctx, c.ID, 0, 0)
	if err != nil || zero.Total != 4 || zero.WithPassword != 2 || zero.WithToken != 2 || zero.Items == nil || len(zero.Items) != 0 {
		t.Errorf("zero-limit credential report = %+v, %v", zero, err)
	}
	negOffset, err := s.CredentialReport(ctx, c.ID, 2, -3)
	if err != nil || negOffset.Total != 4 || len(negOffset.Items) != 2 || negOffset.Items[0].Source != "http_bearer" || negOffset.Items[1].Source != "http_form" {
		t.Errorf("negative-offset credential report = %+v, %v", negOffset, err)
	}
	if _, err := s.CredentialReport(ctx, 999, 10, 0); err == nil {
		t.Error("missing capture credential report succeeded")
	}
}

func TestFileReportAndDownload(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "files")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	files := []model.ExtractedFile{
		{Seq: 1, TSNs: ts.UnixNano(), Source: "http", Filename: "a.txt", ContentType: "text/plain",
			Size: 3, SHA256: "aa", Magic: "text/plain; charset=utf-8", Data: []byte("abc")},
		{Seq: 2, TSNs: ts.Add(time.Second).UnixNano(), Source: "http", Filename: "b.bin", ContentType: "application/octet-stream",
			Size: 4, SHA256: "bb", Magic: "application/octet-stream", Data: []byte{1, 2, 3, 4}},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{Files: files}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &model.BatchFacts{Files: []model.ExtractedFile{{
		Seq: 5, TSNs: ts.Add(5 * time.Second).UnixNano(), Source: "http", Filename: "changed.txt", Size: 1, SHA256: "aa", Data: []byte("z"),
	}}}); err != nil {
		t.Fatal(err)
	}
	report, err := s.FileReport(ctx, c.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 2 || report.TotalBytes != 7 || len(report.Items) != 2 {
		t.Fatalf("file report = %+v", report)
	}
	first := report.Items[0]
	if first.Seq != 1 || first.Filename != "a.txt" || first.ContentType != "text/plain" || first.Size != 3 ||
		first.SHA256 != "aa" || first.Magic != "text/plain; charset=utf-8" || first.Source != "http" || !first.Timestamp.Time.Equal(ts) {
		t.Errorf("first file = %+v", first)
	}
	if second := report.Items[1]; second.Seq != 2 || second.Filename != "b.bin" || second.Size != 4 || second.SHA256 != "bb" {
		t.Errorf("second file = %+v", second)
	}
	page, err := s.FileReport(ctx, c.ID, 1, 1)
	if err != nil || page.Total != 2 || page.TotalBytes != 7 || len(page.Items) != 1 || page.Items[0].SHA256 != "bb" {
		t.Errorf("paged file report = %+v, %v", page, err)
	}
	empty, err := s.FileReport(ctx, createCapture(t, s, "empty").ID, 10, 0)
	if err != nil || empty.Total != 0 || empty.TotalBytes != 0 || empty.Items == nil || len(empty.Items) != 0 {
		t.Errorf("empty file report = %+v, %v", empty, err)
	}
	zero, err := s.FileReport(ctx, c.ID, 0, 0)
	if err != nil || zero.Total != 2 || zero.TotalBytes != 7 || zero.Items == nil || len(zero.Items) != 0 {
		t.Errorf("zero-limit file report = %+v, %v", zero, err)
	}
	if _, err := s.FileReport(ctx, 999, 10, 0); err == nil {
		t.Error("missing capture file report succeeded")
	}

	download, err := s.FileDownload(ctx, c.ID, "AA")
	if err != nil || download.Filename != "a.txt" || download.ContentType != "text/plain" || !bytes.Equal(download.Data, []byte("abc")) {
		t.Errorf("FileDownload aa = %+v, %v", download, err)
	}
	download, err = s.FileDownload(ctx, c.ID, "bb")
	if err != nil || download.Filename != "b.bin" || !bytes.Equal(download.Data, []byte{1, 2, 3, 4}) {
		t.Errorf("FileDownload bb = %+v, %v", download, err)
	}
	if _, err := s.FileDownload(ctx, c.ID, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("FileDownload missing digest error = %v, want ErrNotFound", err)
	}
	if _, err := s.FileDownload(ctx, 999, "aa"); !errors.Is(err, ErrNotFound) {
		t.Errorf("FileDownload missing capture error = %v, want ErrNotFound", err)
	}

	nilCapture := createCapture(t, s, "nil-data")
	if err := s.InsertBatch(ctx, nilCapture.ID, nil, nil, &model.BatchFacts{Files: []model.ExtractedFile{{
		Seq: 1, TSNs: ts.UnixNano(), Source: "http", Filename: "empty.bin", ContentType: "application/octet-stream",
		Size: 7, SHA256: "cc", Magic: "application/octet-stream", Data: nil,
	}}}); err != nil {
		t.Fatal(err)
	}
	nilReport, err := s.FileReport(ctx, nilCapture.ID, 10, 0)
	if err != nil || nilReport.Total != 1 || nilReport.TotalBytes != 7 || len(nilReport.Items) != 1 || nilReport.Items[0].Size != 7 {
		t.Errorf("nil-data file report = %+v, %v", nilReport, err)
	}
	nilDownload, err := s.FileDownload(ctx, nilCapture.ID, "cc")
	if err != nil || len(nilDownload.Data) != 0 {
		t.Errorf("FileDownload nil-data = %+v, %v", nilDownload, err)
	}
}
