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

func TestAppReportJSON(t *testing.T) {
	ts := NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	dns := DNSReport{
		Total: 1,
		Items: []DNSTransaction{{
			ID: 7, ClientIP: "10.0.0.1", ServerIP: "8.8.8.8", QName: "example.com", QType: "A",
			RCode: "NOERROR", Answers: []string{"example.com A 93.184.216.34"},
			QuerySeq: 1, ResponseSeq: 2, QueryTS: &ts, ResponseTS: &ts, LatencyMS: 1.5, Responded: true,
		}},
		Summary: DNSSummary{Queries: 1, Responses: 1, Matched: 1, AvgLatencyMS: 1.5},
	}
	got, err := json.Marshal(dns)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		`"total":1`, `"qname":"example.com"`, `"query_seq":1`, `"response_seq":2`, `"latency_ms":1.5`,
		`"responded":true`, `"nxdomain":0`, `"avg_latency_ms":1.5`,
	} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("DNS report JSON %s is missing %s", got, fragment)
		}
	}
	httpReport := HTTPReport{
		Total: 1,
		Items: []HTTPTransaction{{
			ClientIP: "10.0.0.1", ClientPort: ptr(uint16(1234)), ServerIP: "93.184.216.34", ServerPort: ptr(uint16(80)),
			RequestSeq: 1, ResponseSeq: 2, Method: "GET", URI: "/", Host: "example.com", StatusCode: 200, DurationMS: 12.25, Responded: true,
		}},
		Summary: HTTPSummary{Requests: 1, Responses: 1, Matched: 1},
	}
	got, err = json.Marshal(httpReport)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		`"client_port":1234`, `"server_port":80`, `"method":"GET"`, `"status_code":200`, `"duration_ms":12.25`,
		`"request_body_len":0`, `"status_4xx":0`, `"matched":1`,
	} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("HTTP report JSON %s is missing %s", got, fragment)
		}
	}
}
