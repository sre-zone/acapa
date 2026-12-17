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

package model

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestFlowReportJSON(t *testing.T) {
	ts := NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	rtt := 5.0
	report := FlowReport{
		Total: 1,
		Items: []Flow{{
			Transport: "TCP", AIP: "10.0.0.1", APort: 40000, BIP: "10.0.0.2", BPort: 80,
			Service: "http", State: "ESTABLISHED", Packets: 6, Bytes: 354,
			PacketsAB: 4, BytesAB: 234, PacketsBA: 2, BytesBA: 120,
			FirstTS: &ts, LastTS: &ts, DurationS: 0.012, RateBps: 236000,
			RTTMS: &rtt, Retrans: 1, DupAck: 1, ZeroWindow: 1, Gap: 1,
		}},
		Summary: FlowSummary{Flows: 1, TCP: 1, Established: 1, Retrans: 1, AvgRTTMS: 5},
	}
	got, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		`"total":1`, `"transport":"TCP"`, `"a_ip":"10.0.0.1"`, `"a_port":40000`, `"b_ip":"10.0.0.2"`, `"b_port":80`,
		`"service":"http"`, `"state":"ESTABLISHED"`, `"packets":6`, `"bytes":354`, `"packets_ab":4`, `"bytes_ab":234`,
		`"packets_ba":2`, `"bytes_ba":120`, `"duration_s":0.012`, `"rate_bps":236000`, `"rtt_ms":5`, `"retrans":1`,
		`"dup_ack":1`, `"zero_window":1`, `"gap":1`, `"flows":1`, `"established":1`, `"avg_rtt_ms":5`,
	} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("flow report JSON %s is missing %s", got, fragment)
		}
	}
	var stream FlowStream
	if err := json.Unmarshal([]byte(`{"transport":"TCP","a_ip":"10.0.0.1","a_port":40000,"b_ip":"10.0.0.2","b_port":80,"direction":"both","a_to_b":"aGVsbG8=","b_to_a":"d29ybGQ=","a_to_b_bytes":5,"b_to_a_bytes":5,"truncated":true}`), &stream); err != nil {
		t.Fatal(err)
	}
	if stream.Direction != "both" || stream.AToB != "aGVsbG8=" || stream.BToA != "d29ybGQ=" || stream.AToBBytes != 5 || stream.BToABytes != 5 || !stream.Truncated {
		t.Errorf("flow stream JSON = %+v", stream)
	}
	noRTT, err := json.Marshal(Flow{Transport: "UDP"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(noRTT), `"rtt_ms":null`) || !strings.Contains(string(noRTT), `"state":""`) {
		t.Errorf("UDP flow JSON = %s", noRTT)
	}
	if !FlowSort("").Effective().Valid() ||
		!FlowSortBytes.Valid() || !FlowSortPackets.Valid() || !FlowSortStart.Valid() || !FlowSortDuration.Valid() ||
		!FlowSortRetrans.Valid() || !FlowSortRTT.Valid() || FlowSort("nope").Valid() {
		t.Error("FlowSort Valid/Effective mismatch")
	}
}
