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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/flow"
)

func TestParseRunsKeepsTheResponsesOfASampledStream(t *testing.T) {
	base := time.Date(2026, 12, 23, 17, 48, 27, 0, time.UTC)
	at := func(ms int) time.Time { return base.Add(time.Duration(ms) * time.Millisecond) }
	head := "HTTP/1.1 200 OK\r\nServer: AliyunOSS\r\nContent-Type: image/jpeg\r\nContent-Length: 52005\r\n\r\n"
	// What a sampled capture keeps of one connection: the head of a response, a slice from inside its body, the head of a
	// response behind it, and a slice of body bytes only.
	runs := []flow.Run{
		{Data: []byte(head + strings.Repeat("\xff\xd8", 80)), Marks: []flow.Mark{{Offset: 0, At: at(0), Num: 1}}},
		{Data: []byte("\x12\x34\x56\x78HTTP/1.1 200\r\n"), Marks: []flow.Mark{{Offset: 0, At: at(550), Num: 64}}},
		{Data: []byte(head + "tail"), Marks: []flow.Mark{{Offset: 0, At: at(1100), Num: 120}}},
		{Data: []byte(strings.Repeat("\xa5", 200)), Marks: []flow.Mark{{Offset: 0, At: at(1200), Num: 130}}},
	}
	parsed := ParseRuns(runs, false, false, ParseOptions{})
	if len(parsed) != 2 {
		t.Fatalf("responses = %d, want the two whose heads were captured", len(parsed))
	}
	first, second := parsed[0], parsed[1]
	if first.StatusCode != 200 || first.ContentType != "image/jpeg" || first.ContentLength != 52005 || !first.Incomplete || first.BodyLen != 160 {
		t.Errorf("first response = status %d type %q length %d body %d incomplete %v; want a 52005-byte image of which 160 bytes were captured",
			first.StatusCode, first.ContentType, first.ContentLength, first.BodyLen, first.Incomplete)
	}
	if !first.Binary || first.Preview != strings.Repeat(`\xff\xd8`, 32) {
		t.Errorf("first response preview = %q binary %v; want the first 64 captured bytes of the image written as they are", first.Preview, first.Binary)
	}
	if want := "HTTP/1.1 200 OK\nServer: AliyunOSS\nContent-Type: image/jpeg\nContent-Length: 52005"; first.Head != want {
		t.Errorf("first response head = %q, want %q", first.Head, want)
	}
	if first.Offset != 0 || !first.At.Equal(at(0)) || !first.LastAt.Equal(at(0)) || first.Num != 1 {
		t.Errorf("first response is at offset %d, time %v to %v, packet %d; want offset 0, %v to %v, packet 1", first.Offset, first.At, first.LastAt, first.Num, at(0), at(0))
	}
	if second.BodyLen != 4 || !second.Incomplete || !second.At.Equal(at(1100)) || second.Num != 120 {
		t.Errorf("second response = body %d bytes, incomplete %v, at %v packet %d; want 4 bytes, incomplete, %v packet 120", second.BodyLen, second.Incomplete, second.At, second.Num, at(1100))
	}
}

func TestParseRunsPassesOverTheStartOfARunThatLiesInsideAMessage(t *testing.T) {
	first := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab"
	runs := []flow.Run{{Data: []byte("\x00\x01\x02" + first + "HTTP/1.1 204 No Content\r\nServer: s\r\n\r\n")}}
	responses := ParseRuns(runs, false, false, ParseOptions{})
	if len(responses) != 2 || responses[0].BodyLen != 2 || responses[0].Preview != "ab" || responses[0].Incomplete || responses[0].Truncated || responses[1].StatusCode != 204 {
		t.Fatalf("responses = %+v, want the complete 200 behind the three body bytes and the 204", responses)
	}
	if responses[0].Offset != 3 || responses[1].Offset != 3+len(first) {
		t.Errorf("offsets = %d and %d, want %d and %d", responses[0].Offset, responses[1].Offset, 3, 3+len(first))
	}

	requests := ParseRuns([]flow.Run{{Data: []byte("end of a body\r\nGET /next HTTP/1.1\r\nHost: example.com\r\n\r\n")}}, false, true, ParseOptions{})
	if len(requests) != 1 || requests[0].Method != "GET" || requests[0].URI != "/next" || requests[0].Offset != len("end of a body\r\n") {
		t.Errorf("requests = %+v, want GET /next behind the body bytes", requests)
	}
}

func TestBodyPreviewOfBinaryContent(t *testing.T) {
	cases := []struct {
		name, contentType, body, preview string
		declared                         int // the length the response declares where it is not the one of the body
		binary                           bool
	}{
		{"image", "image/jpeg", "\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x02\x03", "", 0, true},
		{"executable", "application/octet-stream", "MZ\x90\x00\x03\x00\x00\x00\x04", "", 0, true},
		{"text without a type", "", "<html>ok</html>", "<html>ok</html>", 0, false},
		{"UTF-8 text", "application/json", `{"name":"中文"}`, `{"name":"中文"}`, 0, false},
		{"text with a stray control byte", "text/plain", "line one\x00line two\x00line three", "line one.line two.line three", 0, false},
		{"text in another character set", "text/html; charset=gbk", "<p>\xd6\xd0\xce\xc4</p>", "<p>....</p>", 0, false},
		{"no body", "image/jpeg", "", "", 0, false},
		// The bytes the capture holds of a body it truncates are written as they are.
		{"truncated image", "image/jpeg", "\xff\xd8\xff\xe0\x00\x10JFIF\x00", `\xff\xd8\xff\xe0\x00\x10JFIF\x00`, 52005, true},
		{"truncated file", "application/octet-stream", "ab\x00\xff\\", `ab\x00\xff\\`, 727, true},
		{"truncated text", "text/html", "<html>part", "<html>part", 4000, false},
	}
	for _, c := range cases {
		length := c.declared
		if length == 0 {
			length = len(c.body)
		}
		data := "HTTP/1.1 200 OK\r\nContent-Type: " + c.contentType + "\r\nContent-Length: " + strconv.Itoa(length) + "\r\n\r\n" + c.body
		responses := ParseStreamWithOptions([]byte(data), false, ParseOptions{})
		if len(responses) != 1 || responses[0].Preview != c.preview || responses[0].Binary != c.binary {
			t.Errorf("%s: %d responses, preview %q binary %v; want %q binary %v", c.name, len(responses), responses[0].Preview, responses[0].Binary, c.preview, c.binary)
		}
	}
}

func TestParseRunsEndsAnIncompleteBodyWhereTheNextMessageStarts(t *testing.T) {
	head := func(length int) string {
		return "HTTP/1.1 200 OK\r\nServer: AliyunOSS\r\nContent-Type: image/jpeg\r\nContent-Length: " + strconv.Itoa(length) + "\r\n\r\n"
	}
	// A capture that lacks the bytes of the bodies with no gap in the sequence numbers to show for it: the head of a response
	// is followed at once by the head of the next, and by what was kept of the body of a third.
	runs := []flow.Run{{Data: []byte(head(52005) + head(43860) + head(33309) + "body bytes")}}
	responses := ParseRuns(runs, false, false, ParseOptions{})
	if len(responses) != 3 {
		t.Fatalf("responses = %d, want the three behind one another: %+v", len(responses), responses)
	}
	for i, resp := range responses {
		wantBody := []int{0, 0, 10}[i]
		if resp.ContentLength != []int{52005, 43860, 33309}[i] || resp.BodyLen != wantBody || !resp.Incomplete || resp.Offset != i*len(head(52005)) {
			t.Errorf("response %d = length %d, body %d bytes, incomplete %v, offset %d; want a body of %d captured bytes marked incomplete at offset %d",
				i+1, resp.ContentLength, resp.BodyLen, resp.Incomplete, resp.Offset, wantBody, i*len(head(52005)))
		}
	}

	// A body the capture holds in full is content, whatever it reads as.
	looksLikeAResponse := "HTTP/1.1 200 OK\r\nX-Example: yes\r\n\r\n"
	data := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " + strconv.Itoa(len(looksLikeAResponse)) + "\r\n\r\n" + looksLikeAResponse
	responses = ParseRuns([]flow.Run{{Data: []byte(data)}}, false, false, ParseOptions{})
	if len(responses) != 1 || responses[0].Incomplete || responses[0].BodyLen != len(looksLikeAResponse) {
		t.Errorf("responses = %+v, want the one with the response-looking text as its complete body", responses)
	}
}

func TestParseRunsLeavesOpenABodyThatEndsWhereTheBytesKeptEnd(t *testing.T) {
	head := "HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n"
	runs := []flow.Run{{Data: []byte(head + "first part")}}
	if responses := ParseRuns(runs, true, false, ParseOptions{}); len(responses) != 1 || responses[0].Incomplete {
		t.Errorf("responses behind a cut = %+v, want the one whose body is not known to be incomplete", responses)
	}
	// A gap behind the body says the capture lacks bytes, cut or not.
	runs = append(runs, flow.Run{Data: []byte("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlast")})
	responses := ParseRuns(runs, true, false, ParseOptions{})
	if len(responses) != 2 || !responses[0].Incomplete || responses[1].Incomplete {
		t.Errorf("responses = %+v, want the first incomplete and the second complete", responses)
	}
}

func TestMessageStartIgnoresWhatOnlyLooksLikeAMessage(t *testing.T) {
	// Binary content with a status line in it that has no headers, or a header line without a colon, is not a message.
	lookAlike := []byte(strings.Repeat("\xff", 40) + "HTTP/1.1 200 OK\r\n\r\n\x00\x00HTTP/1.1 200\r\nServer\r\n\r\n")
	real := "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx"
	if got := MessageStart(append(lookAlike, real...), false); got != len(lookAlike) {
		t.Errorf("MessageStart = %d, want the real response at %d", got, len(lookAlike))
	}
	if got := MessageStart([]byte("text HTTP/1.1\r\nno colon here\r\n\r\n"), true); got != -1 {
		t.Errorf("MessageStart of something that is not a request = %d, want -1", got)
	}
	for _, data := range [][]byte{nil, []byte("GET"), []byte("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n"), []byte("HTTP/1.1 200 OK\r\n")} {
		if got := MessageStart(data, false); got != -1 {
			t.Errorf("MessageStart(%q) = %d, want -1: the header block does not end", data, got)
		}
	}
	// Where a run begins, a start line is trusted without well-formed headers behind it.
	if got := MessageStart([]byte("HTTP/1.1 200 OK\r\n\r\n"), false); got != 0 {
		t.Errorf("MessageStart of a response without headers at the run start = %d, want 0", got)
	}
	if got := MessageStart([]byte("PROPFIND /dav HTTP/1.1\r\nHost: dav.example\r\n\r\n"), true); got != 0 {
		t.Errorf("MessageStart of a request with a method outside the common ones at the run start = %d, want 0", got)
	}
}
