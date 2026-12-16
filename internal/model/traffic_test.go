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

import "testing"

func TestTrafficSortAndKinds(t *testing.T) {
	for _, s := range []TrafficSort{TrafficSortBytes, TrafficSortPackets, TrafficSortStart, TrafficSortDuration} {
		if !s.Valid() {
			t.Errorf("TrafficSort(%q).Valid() = false", s)
		}
	}
	if TrafficSort("other").Valid() {
		t.Error("TrafficSort(other).Valid() = true")
	}
	if got := TrafficSort("").Effective(); got != TrafficSortBytes {
		t.Errorf("empty TrafficSort effective = %q, want bytes", got)
	}
	if got := TrafficSortPackets.Effective(); got != TrafficSortPackets {
		t.Errorf("packets effective = %q", got)
	}
	for _, k := range []ConversationKind{ConversationKindIPv4, ConversationKindIPv6, ConversationKindTCP, ConversationKindUDP, ConversationKindEth} {
		if !k.Valid() {
			t.Errorf("ConversationKind(%q).Valid() = false", k)
		}
	}
	if ConversationKind("ip").Valid() {
		t.Error("ConversationKind(ip).Valid() = true")
	}
	for _, f := range []EndpointFamily{EndpointFamilyAll, EndpointFamilyIPv4, EndpointFamilyIPv6} {
		if !f.Valid() {
			t.Errorf("EndpointFamily(%q).Valid() = false", f)
		}
	}
	if EndpointFamily("ipv5").Valid() {
		t.Error("EndpointFamily(ipv5).Valid() = true")
	}
}

func TestIPKind(t *testing.T) {
	cases := map[string]TopologyNodeKind{
		"127.0.0.1":            TopologyKindLoopback,
		"::1":                  TopologyKindLoopback,
		"10.1.2.3":             TopologyKindInternal,
		"192.168.1.1":          TopologyKindInternal,
		"172.16.0.1":           TopologyKindInternal,
		"169.254.1.2":          TopologyKindInternal,
		"fe80::1":              TopologyKindInternal,
		"2001:db8::1":          TopologyKindExternal,
		"224.0.0.251":          TopologyKindMulticast,
		"ff02::1":              TopologyKindMulticast,
		"8.8.8.8":              TopologyKindExternal,
		"2001:4860:4860::8888": TopologyKindExternal,
		"":                     TopologyKindExternal,
		"not-an-ip":            TopologyKindExternal,
	}
	for ip, want := range cases {
		if got := IPKind(ip); got != want {
			t.Errorf("IPKind(%q) = %q, want %q", ip, got, want)
		}
	}
}
