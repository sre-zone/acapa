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

package http1

import (
	"bytes"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/flow"
)

// Parsed is a message of a run with the place and time of its bytes.
type Parsed struct {
	Message
	Offset int       // offset of the first byte in the run
	At     time.Time // when the segment holding the first byte was captured; zero when the run does not say
	LastAt time.Time // when the segment holding the last captured byte of the message was sent; zero like At
	Num    int64     // number of the packet that carried the first byte; 0 when the run does not say
}

// ParseRuns parses the HTTP/1.x messages of a stream direction given as runs. A run that does not start with a message begins
// inside one whose start the capture is missing; its bytes are passed over up to the first message that starts in it. cut says
// the stream goes on behind the last run with bytes that were not kept, so that a message ending there is not known to be
// incomplete.
func ParseRuns(runs []flow.Run, cut bool, isRequest bool, opts ParseOptions) []Parsed {
	var out []Parsed
	for ri, run := range runs {
		start := MessageStart(run.Data, isRequest)
		if start < 0 {
			continue
		}
		for _, msg := range ParseStreamWithOptions(run.Data[start:], isRequest, opts) {
			first := start + msg.Start
			p := Parsed{Message: msg, Offset: first, At: run.TimeAt(first), Num: run.NumAt(first)}
			if msg.End > msg.Start {
				p.LastAt = run.TimeAt(start + msg.End - 1)
			}
			if cut && ri == len(runs)-1 && start+msg.End >= len(run.Data) {
				p.Incomplete = false
			}
			out = append(out, p)
		}
	}
	return out
}

// MessageStart returns the offset of the first byte of the first HTTP/1.x message in data, or -1 when there is none. At the
// start of the data a valid start line is enough, as it is wherever a run of the stream begins. Behind it, in bytes that no
// message whose start was seen accounts for, the start line must also be followed by well-formed headers, so that binary
// content is not taken for a message.
func MessageStart(data []byte, isRequest bool) int {
	if startsMessage(data, isRequest, false) {
		return 0
	}
	return messageStartBehind(data, isRequest)
}

// messageStartBehind returns the offset of the first HTTP/1.x message that starts anywhere in data, or -1 when there is none.
// What looks like a message must have a well-formed start line and headers, wherever it lies.
func messageStartBehind(data []byte, isRequest bool) int {
	if startsMessage(data, isRequest, true) {
		return 0
	}
	for from := 0; ; {
		at := nextCandidate(data, from, isRequest)
		if at < 0 {
			return -1
		}
		from = at
		if isRequest {
			// at is the space in front of the version; the message starts at the beginning of that line.
			low := max(at-maxHeaderBytes, 0)
			line := bytes.LastIndex(data[low:at], []byte("\r\n"))
			if line < 0 {
				continue
			}
			at = low + line + 2
		}
		if startsMessage(data[at:], isRequest, true) {
			return at
		}
	}
}

// nextCandidate returns the first offset behind from where a start line can begin, or -1.
func nextCandidate(data []byte, from int, isRequest bool) int {
	if from+1 >= len(data) {
		return -1
	}
	if isRequest {
		if i := bytes.Index(data[from+1:], []byte(" HTTP/1.")); i >= 0 {
			return from + 1 + i
		}
		return -1
	}
	if i := bytes.Index(data[from+1:], []byte("HTTP/1.")); i >= 0 {
		return from + 1 + i
	}
	return -1
}

// startsMessage reports whether a message begins at the start of data: a valid start line and a header block that ends
// within bounds. A strict check also asks for well-formed header lines and one of the common request methods.
func startsMessage(data []byte, isRequest, strict bool) bool {
	if !isRequest && !bytes.HasPrefix(data, []byte("HTTP/1.")) {
		return false
	}
	if isRequest && strict && !HasMethodPrefix(data) {
		return false
	}
	relEnd := bytes.Index(data, []byte("\r\n\r\n"))
	if relEnd < 0 || relEnd > maxHeaderBytes {
		return false
	}
	lines := strings.Split(string(data[:relEnd]), "\r\n")
	var msg Message
	msg.IsRequest = isRequest
	if !parseStartLine(lines[0], &msg) {
		return false
	}
	if !strict {
		return true
	}
	if !wellFormedHeaders(lines) {
		return false
	}
	return !isRequest || knownMethod(msg.Method)
}

// HasMethodPrefix reports whether data begins with the method of an HTTP/1.x request line.
func HasMethodPrefix(data []byte) bool {
	for _, method := range requestMethods {
		if bytes.HasPrefix(data, []byte(method)) {
			return true
		}
	}
	return false
}

func knownMethod(method string) bool {
	for _, m := range requestMethods {
		if m == method+" " {
			return true
		}
	}
	return false
}

// wellFormedHeaders reports whether the header lines of a message all have a name and a colon or continue the line before.
func wellFormedHeaders(lines []string) bool {
	if len(lines) < 2 {
		return false
	}
	for _, line := range lines[1:] {
		if line == "" || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 || strings.ContainsAny(line[:colon], " \t") {
			return false
		}
	}
	return true
}
