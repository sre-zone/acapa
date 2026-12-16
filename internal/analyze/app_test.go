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

package analyze

import (
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/decode"
	"github.com/sre-zone/acapa/internal/model"
)

func TestAnalyzerCollectsAppMessagesInBatch(t *testing.T) {
	an := New()
	an.Observe(&decode.Result{
		Packet: model.Packet{Seq: 1, TSNs: model.Int64(1000)},
		DNS:    &model.DNSMessage{Seq: 1, TSNs: 1000, SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 7, QName: "example.com", QType: "A", Answers: []string{}},
	})
	an.Observe(&decode.Result{
		Packet: model.Packet{Seq: 2, TSNs: model.Int64(2000)},
		HTTP:   &model.HTTPMessage{Seq: 2, TSNs: 2000, SrcIP: "10.0.0.1", DstIP: "93.184.216.34", IsRequest: true, Method: "GET", URI: "/", Host: "example.com"},
	})
	first := an.Snapshot()
	if len(first.DNSMessages) != 1 || first.DNSMessages[0].QName != "example.com" || len(first.HTTPMessages) != 1 || first.HTTPMessages[0].Method != "GET" {
		t.Fatalf("snapshot app messages = %+v / %+v", first.DNSMessages, first.HTTPMessages)
	}
	// Snapshot does not clear the batch.
	if again := an.Snapshot(); len(again.DNSMessages) != 1 || len(again.HTTPMessages) != 1 {
		t.Errorf("second snapshot after Snapshot = %d/%d messages", len(again.DNSMessages), len(again.HTTPMessages))
	}
	an.ResetBatch()
	if cleared := an.Snapshot(); len(cleared.DNSMessages) != 0 || len(cleared.HTTPMessages) != 0 {
		t.Errorf("messages after ResetBatch = %d/%d", len(cleared.DNSMessages), len(cleared.HTTPMessages))
	}
	an.Observe(&decode.Result{Packet: model.Packet{Seq: 3, TSNs: model.Int64(3000)}, DNS: &model.DNSMessage{Seq: 3, QName: "next.test"}})
	taken := an.Take()
	if len(taken.DNSMessages) != 1 || taken.DNSMessages[0].QName != "next.test" || len(taken.HTTPMessages) != 0 {
		t.Errorf("Take app messages = %+v / %+v", taken.DNSMessages, taken.HTTPMessages)
	}
	if after := an.Snapshot(); len(after.DNSMessages) != 0 {
		t.Errorf("messages after Take = %+v", after.DNSMessages)
	}
}

func TestAnalyzerCollectsTLSCertificatesInBatch(t *testing.T) {
	an := New()
	ts := model.NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	an.Observe(&decode.Result{
		Packet: model.Packet{Seq: 1, TSNs: model.Int64(1000)},
		TLS:    &model.TLSMessage{Seq: 1, TSNs: 1000, SrcIP: "10.0.0.1", DstIP: "93.184.216.34", IsClient: true, SNI: "example.com", Version: "TLS 1.3"},
		Certificates: []model.Certificate{
			{SHA256: "aa", Seq: 1, Timestamp: ts, SubjectCN: "example.com", SelfSigned: true, DER: []byte{1, 2, 3}},
		},
	})
	first := an.Snapshot()
	if len(first.TLSMessages) != 1 || first.TLSMessages[0].SNI != "example.com" || len(first.Certificates) != 1 || first.Certificates[0].SHA256 != "aa" {
		t.Fatalf("snapshot TLS facts = %+v / %+v", first.TLSMessages, first.Certificates)
	}
	if again := an.Snapshot(); len(again.TLSMessages) != 1 || len(again.Certificates) != 1 {
		t.Errorf("second snapshot TLS facts = %d/%d", len(again.TLSMessages), len(again.Certificates))
	}
	an.ResetBatch()
	if cleared := an.Snapshot(); len(cleared.TLSMessages) != 0 || len(cleared.Certificates) != 0 {
		t.Errorf("TLS facts after ResetBatch = %+v / %+v", cleared.TLSMessages, cleared.Certificates)
	}
	an.Observe(&decode.Result{
		Packet: model.Packet{Seq: 2, TSNs: model.Int64(2000)},
		TLS:    &model.TLSMessage{Seq: 2, TSNs: 2000, IsClient: false, Version: "TLS 1.2"},
	})
	taken := an.Take()
	if len(taken.TLSMessages) != 1 || taken.TLSMessages[0].Version != "TLS 1.2" || len(taken.Certificates) != 0 {
		t.Errorf("Take TLS facts = %+v / %+v", taken.TLSMessages, taken.Certificates)
	}
}

func TestAnalyzerCollectsExtractionFactsInBatch(t *testing.T) {
	an := New()
	an.Observe(&decode.Result{
		Packet: model.Packet{Seq: 1, TSNs: model.Int64(1000)},
		Credentials: []model.Credential{
			{Seq: 1, TSNs: 1000, Source: "http_bearer", Token: "tok"},
		},
		File: &model.ExtractedFile{Seq: 1, TSNs: 1000, Source: "http", Filename: "a.txt", SHA256: "aa", Size: 3, Data: []byte{1, 2, 3}},
	})
	first := an.Snapshot()
	if len(first.Credentials) != 1 || first.Credentials[0].Token != "tok" || len(first.Files) != 1 || first.Files[0].SHA256 != "aa" {
		t.Fatalf("snapshot extraction facts = %+v / %+v", first.Credentials, first.Files)
	}
	if again := an.Snapshot(); len(again.Credentials) != 1 || len(again.Files) != 1 {
		t.Errorf("second snapshot extraction facts = %d/%d", len(again.Credentials), len(again.Files))
	}
	an.ResetBatch()
	if cleared := an.Snapshot(); len(cleared.Credentials) != 0 || len(cleared.Files) != 0 {
		t.Errorf("extraction facts after ResetBatch = %+v / %+v", cleared.Credentials, cleared.Files)
	}
	an.Observe(&decode.Result{
		Packet:      model.Packet{Seq: 2, TSNs: model.Int64(2000)},
		Credentials: []model.Credential{{Seq: 2, TSNs: 2000, Source: "ftp", Username: "bob"}},
	})
	taken := an.Take()
	if len(taken.Credentials) != 1 || taken.Credentials[0].Source != "ftp" || len(taken.Files) != 0 {
		t.Errorf("Take extraction facts = %+v / %+v", taken.Credentials, taken.Files)
	}
}
