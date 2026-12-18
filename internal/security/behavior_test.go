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

package security

import (
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/filter"
)

func behaviorConns(base time.Time, offsets []time.Duration, src, dst string, dport int, bytes []int64) []ConnectionFact {
	out := make([]ConnectionFact, 0, len(offsets))
	for i, off := range offsets {
		b := int64(100)
		if len(bytes) > 0 {
			b = bytes[i]
		}
		out = append(out, ConnectionFact{
			Transport: "TCP", SrcIP: src, DstIP: dst, DstPort: dport,
			StartNS: int64(base.Add(off).UnixNano()), EndNS: int64(base.Add(off + time.Second).UnixNano()),
			Bytes: b, Packets: 2, FirstSeq: int64(i + 1), SynSeen: true,
		})
	}
	return out
}

func TestBehaviorBeaconsAndLongConnection(t *testing.T) {
	for _, id := range []string{"beacon_regular", "beacon_jitter", "long_connection"} {
		if !ValidRuleID(id) {
			t.Errorf("ValidRuleID(%q) = false", id)
		}
	}
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	regularOffsets := make([]time.Duration, 8)
	for i := range regularOffsets {
		regularOffsets[i] = time.Duration(i) * 60 * time.Second
	}
	regular := Facts{Connections: behaviorConns(base, regularOffsets, "10.0.0.5", "203.0.113.10", 8443, nil)}
	report := Report(regular, Options{Limit: 100})
	foundRegular := false
	for i := range report.Items {
		if report.Items[i].RuleID == "beacon_regular" {
			foundRegular = true
			a := report.Items[i]
			if a.Severity != SeverityHigh || a.Category != CategoryC2 || a.Count != 8 || a.Technique != "T1071" {
				t.Errorf("regular beacon alert = %+v", a)
			}
			if _, _, err := filter.Compile(a.Filter); err != nil {
				t.Errorf("regular beacon filter %q invalid: %v", a.Filter, err)
			}
		}
	}
	if !foundRegular {
		t.Fatalf("beacon_regular did not trigger: %+v", report.Items)
	}

	jitterOffsets := []time.Duration{0, 30 * time.Second, 120 * time.Second, 160 * time.Second, 240 * time.Second, 290 * time.Second, 390 * time.Second, 410 * time.Second}
	jitter := Facts{Connections: behaviorConns(base, jitterOffsets, "10.0.0.5", "203.0.113.11", 443, nil)}
	hasJitter, hasRegular := false, false
	for _, a := range Report(jitter, Options{Limit: 100}).Items {
		if a.RuleID == "beacon_jitter" {
			hasJitter = true
		}
		if a.RuleID == "beacon_regular" {
			hasRegular = true
		}
	}
	if !hasJitter || hasRegular {
		t.Errorf("jitter beacon: jitter=%v regular=%v items=%+v", hasJitter, hasRegular, Report(jitter, Options{Limit: 100}).Items)
	}

	long := Facts{Connections: []ConnectionFact{{
		Transport: "TCP", SrcIP: "10.0.0.6", DstIP: "198.51.100.20", DstPort: 443,
		StartNS: int64(base.UnixNano()), EndNS: int64(base.Add(301 * time.Second).UnixNano()),
		Bytes: 1024, Packets: 5, FirstSeq: 3, SynSeen: true,
	}}}
	foundLong := false
	for _, a := range Report(long, Options{Limit: 100}).Items {
		if a.RuleID == "long_connection" {
			foundLong = true
			if a.Severity != SeverityMedium || a.Category != CategoryC2 || a.Count != 1 {
				t.Errorf("long connection alert = %+v", a)
			}
			if _, _, err := filter.Compile(a.Filter); err != nil {
				t.Errorf("long connection filter %q invalid: %v", a.Filter, err)
			}
		}
	}
	if !foundLong {
		t.Fatal("long_connection did not trigger")
	}
}

func TestBehaviorBoundariesAndExclusions(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	offsets := func(n int, step time.Duration) []time.Duration {
		out := make([]time.Duration, n)
		for i := range out {
			out[i] = time.Duration(i) * step
		}
		return out
	}
	hasRule := func(facts Facts, rule string) bool {
		for _, a := range Report(facts, Options{Limit: 200}).Items {
			if a.RuleID == rule {
				return true
			}
		}
		return false
	}
	if hasRule(Facts{Connections: behaviorConns(base, offsets(7, 60*time.Second), "10.0.0.1", "203.0.113.1", 443, nil)}, "beacon_regular") {
		t.Error("7-connection beacon triggered")
	}
	if hasRule(Facts{Connections: behaviorConns(base, offsets(8, 60*time.Second), "10.0.0.1", "203.0.113.1", 53, nil)}, "beacon_regular") {
		t.Error("DNS beacon port 53 triggered")
	}
	if hasRule(Facts{Connections: behaviorConns(base, offsets(8, 60*time.Second), "10.0.0.1", "10.0.0.2", 443, nil)}, "beacon_regular") {
		t.Error("private-to-private beacon triggered")
	}
	bigSizes := []int64{100, 1000, 100, 1000, 100, 1000, 100, 1000}
	if hasRule(Facts{Connections: behaviorConns(base, offsets(8, 60*time.Second), "10.0.0.1", "203.0.113.1", 443, bigSizes)}, "beacon_regular") {
		t.Error("high size-dispersion beacon triggered")
	}
	if hasRule(Facts{Connections: []ConnectionFact{{Transport: "TCP", SrcIP: "10.0.0.1", DstIP: "198.51.100.1", DstPort: 443, StartNS: int64(base.UnixNano()), EndNS: int64(base.Add(299 * time.Second).UnixNano()), Bytes: 100, FirstSeq: 1, SynSeen: true}}}, "long_connection") {
		t.Error("299s connection triggered long_connection")
	}
	if hasRule(Facts{Connections: []ConnectionFact{{Transport: "TCP", SrcIP: "10.0.0.1", DstIP: "198.51.100.1", DstPort: 443, StartNS: int64(base.UnixNano()), EndNS: int64(base.Add(301 * time.Second).UnixNano()), Bytes: 8192, FirstSeq: 1, SynSeen: true}}}, "long_connection") {
		t.Error("8 KiB connection triggered long_connection")
	}
	if hasRule(Facts{Connections: []ConnectionFact{{Transport: "TCP", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", DstPort: 443, StartNS: int64(base.UnixNano()), EndNS: int64(base.Add(301 * time.Second).UnixNano()), Bytes: 100, FirstSeq: 1, SynSeen: true}}}, "long_connection") {
		t.Error("private long connection triggered long_connection")
	}
	if hasRule(Facts{Connections: behaviorConns(base, offsets(8, 60*time.Second), "10.0.0.1", "203.0.113.1", 443, nil)}, "beacon_regular") == false {
		t.Fatal("SYN-bearing beacon regression")
	}
	noSYN := behaviorConns(base, offsets(8, 60*time.Second), "10.0.0.1", "203.0.113.1", 443, nil)
	for i := range noSYN {
		noSYN[i].SynSeen = false
	}
	if hasRule(Facts{Connections: noSYN}, "beacon_regular") {
		t.Error("TCP flows without SYN triggered beacon_regular")
	}
	if hasRule(Facts{Connections: []ConnectionFact{{Transport: "TCP", SrcIP: "bad", DstIP: "203.0.113.1", DstPort: 443, StartNS: int64(base.UnixNano()), EndNS: int64(base.Add(301 * time.Second).UnixNano()), Bytes: 100, FirstSeq: 1, SynSeen: true}}}, "long_connection") {
		t.Error("invalid SrcIP long connection triggered")
	}
	badBeacon := behaviorConns(base, offsets(8, 60*time.Second), "bad", "203.0.113.1", 443, nil)
	if hasRule(Facts{Connections: badBeacon}, "beacon_regular") {
		t.Error("invalid SrcIP beacon triggered")
	}
	if items := Report(Facts{}, Options{Limit: 20}).Items; len(items) != 0 {
		t.Errorf("empty facts produced alerts: %+v", items)
	}
	if items := Report(Facts{Connections: []ConnectionFact{{SrcIP: "bad", DstIP: "bad", DstPort: 443}}}, Options{Limit: 20}).Items; len(items) != 0 {
		t.Errorf("invalid connections produced alerts: %+v", items)
	}
}
