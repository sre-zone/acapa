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

package flow

import (
	"reflect"
	"testing"
	"time"
)

func TestReassembleTCPRunsKeepsGapsOpen(t *testing.T) {
	base := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	at := func(ms int) time.Time { return base.Add(time.Duration(ms) * time.Millisecond) }
	// A sampled capture: a response head, a retransmission across two segments, then a slice from far behind the response
	// body, then a duplicate of the first segment.
	runs, truncated := ReassembleTCPRuns([]TCPSegment{
		{Seq: 100, Payload: []byte("hello"), At: at(1), Num: 3},
		{Seq: 200, Payload: []byte("late"), At: at(9), Num: 9},
		{Seq: 105, Payload: []byte(" wor"), At: at(2), Num: 4},
		{Seq: 104, Payload: []byte("o wor"), At: at(8), Num: 7},
		{Seq: 100, Payload: []byte("hello"), At: at(5), Num: 12},
	}, 1<<20)
	want := []Run{
		{Data: []byte("hello wor"), Marks: []Mark{{Offset: 0, At: at(1), Num: 3}, {Offset: 5, At: at(8), Num: 7}}},
		{Data: []byte("late"), Marks: []Mark{{Offset: 0, At: at(9), Num: 9}}},
	}
	if truncated || !reflect.DeepEqual(runs, want) {
		t.Errorf("runs = %+v, truncated %v; want %+v", runs, truncated, want)
	}
	if got := runs[0].TimeAt(0); !got.Equal(at(1)) || !runs[0].TimeAt(4).Equal(at(1)) || !runs[0].TimeAt(5).Equal(at(8)) {
		t.Errorf("times inside the first run = %v %v %v, want %v %v %v", runs[0].TimeAt(0), runs[0].TimeAt(4), runs[0].TimeAt(5), at(1), at(1), at(8))
	}
	if runs[0].NumAt(4) != 3 || runs[0].NumAt(6) != 7 {
		t.Errorf("packet numbers inside the first run = %d and %d, want 3 and 7", runs[0].NumAt(4), runs[0].NumAt(6))
	}
	empty := Run{}
	if !empty.TimeAt(0).IsZero() || empty.NumAt(0) != 0 {
		t.Error("a run without marks reports a time or a packet number")
	}
}

func TestReassembleTCPRunsStopsAtTheByteBudget(t *testing.T) {
	runs, truncated := ReassembleTCPRuns([]TCPSegment{
		{Seq: 100, Payload: []byte("hello")},
		{Seq: 200, Payload: []byte(" world")},
		{Seq: 300, Payload: []byte("!")},
	}, 9)
	if !truncated || len(runs) != 2 {
		t.Fatalf("runs = %d, truncated %v; want 2 runs and the rest cut off", len(runs), truncated)
	}
	if string(runs[0].Data) != "hello" || string(runs[1].Data) != " wor" {
		t.Errorf("runs = %q and %q; want \"hello\" and \" wor\"", runs[0].Data, runs[1].Data)
	}
	if runs, truncated := ReassembleTCPRuns(nil, 10); runs != nil || truncated {
		t.Errorf("no segments = %+v, %v; want nothing", runs, truncated)
	}
	if runs, truncated := ReassembleTCPRuns([]TCPSegment{{Seq: 100}, {Seq: 200}}, 10); runs != nil || truncated {
		t.Errorf("segments without payload = %+v, %v; want nothing", runs, truncated)
	}
}
