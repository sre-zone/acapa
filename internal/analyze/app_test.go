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
