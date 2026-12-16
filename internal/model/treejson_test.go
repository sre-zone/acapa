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
)

func TestMarshalNodeMatchesEncodingJSON(t *testing.T) {
	nodes := []*Node{
		nil,
		{Name: "Frame"},
		{Name: "Transport Layer Security", Abbr: "tls", Show: "Client Hello", Offset: 54, Length: 52},
		{Name: "Data", Abbr: "data", Show: `2 byte(s)`},
		{Name: "q", Field: "dns.qry.name", Value: "a", Offset: -3, Length: 0},
		{Name: "Domain Name System", Abbr: "dns", Show: `Standard query 0x0000 A printer.local, "QM" question`, Offset: 42, Length: 93, Children: []*Node{
			{Name: "Flags", Show: "Flags: 0x0100 <standard> & \"query\"", Value: "x\\y", Offset: 44, Length: 2},
			{Name: "ctrl\x01\b\f\n\r\t", Show: "tab\there"},
		}},
		{Name: "unicode 中文 😀 \u2028 \u2029", Show: "±°"},
		{Name: "invalid \xff\xfe", Show: "ok"},
		{Name: "children with nil", Children: []*Node{nil}},
		{Name: strings.Repeat("long", 1000)},
	}
	for i, n := range nodes {
		want, err := json.Marshal(n)
		if err != nil {
			t.Fatalf("node %d: json.Marshal: %v", i, err)
		}
		if got := MarshalNode(n); string(got) != string(want) {
			t.Errorf("node %d:\n got %s\nwant %s", i, got, want)
		}
	}
}
