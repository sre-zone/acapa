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

package prototree

import (
	"testing"

	"github.com/sre-zone/acapa/internal/model"
)

func TestMalformedPartOfAHeader(t *testing.T) {
	frame := make([]byte, 23)
	copy(frame[20:], []byte{1, 2, 3})
	node := &model.Node{Name: "Example", Abbr: "example"}
	b := newBuilder(node, frame, 20, frame[20:])
	b.field(node, 0, 1, "Kind", "example.kind", "1", "1")
	// Reading past the header, a second time with another length: the first problem is the one kept.
	b.bytes(1, 4)
	b.u16(2)
	// A field that claims more bytes than the header holds is cut back to what is there.
	b.field(node, 2, 5, "Value", "example.value", "3", "3")
	want := `{"name":"Example","abbr":"example","offset":20,"length":3,"children":[` +
		`{"name":"Kind","show":"Kind: 1","field":"example.kind","value":"1","offset":20,"length":1},` +
		`{"name":"Value","show":"Value: 3","field":"example.value","value":"3","offset":22,"length":1},` +
		`{"name":"[Malformed]","show":"[Malformed: 4 byte(s) at 1 lie beyond the 3-byte header]","offset":21,"length":2}]}`
	if got := marshal(t, b.finish()); got != want {
		t.Errorf("tree of the malformed header\n got %s\nwant %s", got, want)
	}
}

func TestMalformedNodeWhenTheFailureLiesBeyondTheHeader(t *testing.T) {
	frame := make([]byte, 22)
	node := &model.Node{Name: "Example", Abbr: "example"}
	b := newBuilder(node, frame, 20, frame[20:])
	b.u16(14)
	want := `{"name":"Example","abbr":"example","offset":20,"length":2,"children":[` +
		`{"name":"[Malformed]","show":"[Malformed: 2 byte(s) at 14 lie beyond the 2-byte header]","offset":22,"length":0}]}`
	if got := marshal(t, b.finish()); got != want {
		t.Errorf("tree of the header that fails past its end\n got %s\nwant %s", got, want)
	}
}

func TestAHeaderCarriedInsideAnother(t *testing.T) {
	frame := make([]byte, 15)
	copy(frame[10:], []byte{0, 0, 1, 2, 3})
	outer := &model.Node{Name: "Outer", Abbr: "outer"}
	b := newBuilder(outer, frame, 10, frame[10:])
	inner := b.inside(outer, 2, 8, "Inner")
	inner.has(0, 8)
	want := `{"name":"Outer","abbr":"outer","offset":10,"length":5,"children":[` +
		`{"name":"Inner","offset":12,"length":3},` +
		`{"name":"[Malformed]","show":"[Malformed: 8 byte(s) at 0 lie beyond the 3-byte header]","offset":12,"length":3}]}`
	if got := marshal(t, b.finish()); got != want {
		t.Errorf("tree of the outer header\n got %s\nwant %s", got, want)
	}
	if b.ok() || inner.ok() {
		t.Error("a problem inside the inner header has to count for the outer one too")
	}
}
