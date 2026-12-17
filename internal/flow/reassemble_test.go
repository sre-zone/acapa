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

import "testing"

func TestReassembleTCP(t *testing.T) {
	data, truncated := ReassembleTCP([]TCPSegment{
		{Seq: 105, Payload: []byte("world")},
		{Seq: 100, Payload: []byte("hello")},
		{Seq: 100, Payload: []byte("hello")},
		{Seq: 110, Payload: []byte("!")},
	}, 1024)
	if string(data) != "helloworld!" || truncated {
		t.Errorf("out-of-order/duplicate reassembly = %q, truncated=%v", data, truncated)
	}

	data, truncated = ReassembleTCP([]TCPSegment{
		{Seq: 100, Payload: []byte("hello")},
		{Seq: 103, Payload: []byte("lo world")},
	}, 1024)
	if string(data) != "hello world" || truncated {
		t.Errorf("overlap reassembly = %q, truncated=%v", data, truncated)
	}

	data, truncated = ReassembleTCP([]TCPSegment{
		{Seq: 100, Payload: []byte("abc")},
		{Seq: 106, Payload: []byte("xyz")},
	}, 1024)
	if string(data) != "abc\x00\x00\x00xyz" || truncated {
		t.Errorf("gap reassembly = %q, truncated=%v", data, truncated)
	}

	data, truncated = ReassembleTCP([]TCPSegment{
		{Seq: 0xfffffffe, Payload: []byte("ab")},
		{Seq: 0x00000000, Payload: []byte("cd")},
	}, 1024)
	if string(data) != "abcd" || truncated {
		t.Errorf("wrapped sequence reassembly = %q, truncated=%v", data, truncated)
	}

	data, truncated = ReassembleTCP([]TCPSegment{
		{Seq: 100, Payload: []byte("hello")},
		{Seq: 105, Payload: []byte("world")},
	}, 7)
	if string(data) != "hellowo" || !truncated {
		t.Errorf("truncated reassembly = %q, truncated=%v", data, truncated)
	}
	data, truncated = ReassembleTCP([]TCPSegment{
		{Seq: 100, Payload: []byte("hello")},
		{Seq: 105, Payload: []byte("world")},
	}, 10)
	if string(data) != "helloworld" || truncated {
		t.Errorf("exact cap reassembly = %q, truncated=%v", data, truncated)
	}
	data, truncated = ReassembleTCP([]TCPSegment{
		{Seq: 100, Payload: []byte("abc")},
		{Seq: 110, Payload: []byte("xyz")},
	}, 5)
	if string(data) != "abc\x00\x00" || !truncated {
		t.Errorf("gap cap reassembly = %q, truncated=%v", data, truncated)
	}
	if data, truncated = ReassembleTCP([]TCPSegment{{Seq: 1}, {Seq: 2, Payload: nil}}, 10); len(data) != 0 || truncated {
		t.Errorf("empty TCP reassembly = %q, %v", data, truncated)
	}
	if data, truncated = ReassembleTCP(nil, 10); len(data) != 0 || truncated {
		t.Errorf("nil TCP reassembly = %q, %v", data, truncated)
	}
}

func TestAssembleUDP(t *testing.T) {
	data, truncated := AssembleUDP([][]byte{[]byte("one"), []byte(""), []byte("two")}, 1024)
	if string(data) != "onetwo" || truncated {
		t.Errorf("UDP assembly = %q, truncated=%v", data, truncated)
	}
	data, truncated = AssembleUDP([][]byte{[]byte("one"), []byte("two")}, 4)
	if string(data) != "onet" || !truncated {
		t.Errorf("UDP truncated assembly = %q, truncated=%v", data, truncated)
	}
	data, truncated = AssembleUDP([][]byte{[]byte("abcd")}, 4)
	if string(data) != "abcd" || truncated {
		t.Errorf("UDP exact cap = %q, truncated=%v", data, truncated)
	}
	if data, truncated = AssembleUDP(nil, 4); len(data) != 0 || truncated {
		t.Errorf("empty UDP assembly = %q, %v", data, truncated)
	}
}
