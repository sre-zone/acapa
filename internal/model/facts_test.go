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

func TestVendorForMAC(t *testing.T) {
	cases := []struct{ mac, want string }{
		{"b8:27:eb:11:22:33", "Raspberry Pi Foundation"},
		{"B8:27:EB:AA:BB:CC", "Raspberry Pi Foundation"},
		{"00:0c:29:aa:bb:cc", "VMware"},
		{"00:50:56:01:02:03", "VMware"},
		{"ff:ff:ff:ff:ff:ff", ""},
		{"b8:27", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := VendorForMAC(tc.mac); got != tc.want {
			t.Errorf("VendorForMAC(%q) = %q, want %q", tc.mac, got, tc.want)
		}
	}
}

func TestTTLOSGuess(t *testing.T) {
	cases := []struct {
		ttl  int
		want string
	}{
		{0, ""},
		{64, "Linux/Unix/Android/iOS"},
		{63, "Linux/Unix/Android/iOS"},
		{65, "Windows"},
		{128, "Windows"},
		{129, "Network device"},
		{255, "Network device"},
	}
	for _, tc := range cases {
		if got := TTLOSGuess(tc.ttl); got != tc.want {
			t.Errorf("TTLOSGuess(%d) = %q, want %q", tc.ttl, got, tc.want)
		}
	}
}

func TestTCPFlagAndAnomalyBits(t *testing.T) {
	flags := map[string]uint16{
		"FIN": TCPFlagFIN, "SYN": TCPFlagSYN, "RST": TCPFlagRST, "PSH": TCPFlagPSH, "ACK": TCPFlagACK,
		"URG": TCPFlagURG, "ECE": TCPFlagECE, "CWR": TCPFlagCWR, "NS": TCPFlagNS,
	}
	wantFlags := map[string]uint16{"FIN": 1, "SYN": 2, "RST": 4, "PSH": 8, "ACK": 16, "URG": 32, "ECE": 64, "CWR": 128, "NS": 256}
	for name, got := range flags {
		if got != wantFlags[name] {
			t.Errorf("%s flag = %d, want %d", name, got, wantFlags[name])
		}
	}
	anomalies := map[string]uint8{
		"retransmission": TCPAnomalyRetransmission, "dup ack": TCPAnomalyDupACK,
		"zero window": TCPAnomalyZeroWindow, "gap": TCPAnomalyGap,
	}
	wantAnomalies := map[string]uint8{"retransmission": 1, "dup ack": 2, "zero window": 4, "gap": 8}
	for name, got := range anomalies {
		if got != wantAnomalies[name] {
			t.Errorf("%s anomaly = %d, want %d", name, got, wantAnomalies[name])
		}
	}
}

func TestAppFlagBits(t *testing.T) {
	if AppFlagHTTPRequest != 1 || AppFlagHTTPResponse != 2 || AppFlagTLSHandshake != 4 {
		t.Errorf("app flags = %d, %d, %d; want 1, 2, 4", AppFlagHTTPRequest, AppFlagHTTPResponse, AppFlagTLSHandshake)
	}
}

func TestARPPairJSON(t *testing.T) {
	ts := NewNanoTime(time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC))
	got, err := json.Marshal(ARPPair{IP: "10.0.0.1", MAC: "b8:27:eb:11:22:33", Vendor: "Raspberry Pi Foundation", Packets: 2, FirstTS: &ts, LastTS: &ts})
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{`"ip":"10.0.0.1"`, `"mac":"b8:27:eb:11:22:33"`, `"vendor":"Raspberry Pi Foundation"`, `"packets":2`} {
		if !strings.Contains(string(got), fragment) {
			t.Errorf("ARP pair JSON %s is missing %s", got, fragment)
		}
	}
}
