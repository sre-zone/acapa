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
	"strconv"
	"unicode/utf8"
)

// MarshalNode encodes a protocol tree as JSON, byte for byte as encoding/json encodes the Node struct. It exists because encoding/json spends about 15 microseconds on a tree of a few kilobytes, and the ingest worker encodes one tree per packet.
func MarshalNode(n *Node) []byte {
	return appendNode(make([]byte, 0, 4096), n)
}

func appendNode(dst []byte, n *Node) []byte {
	if n == nil {
		return append(dst, "null"...)
	}
	dst = append(dst, `{"name":`...)
	dst = appendJSONString(dst, n.Name)
	if n.Abbr != "" {
		dst = append(dst, `,"abbr":`...)
		dst = appendJSONString(dst, n.Abbr)
	}
	if n.Show != "" {
		dst = append(dst, `,"show":`...)
		dst = appendJSONString(dst, n.Show)
	}
	if n.Field != "" {
		dst = append(dst, `,"field":`...)
		dst = appendJSONString(dst, n.Field)
	}
	if n.Value != "" {
		dst = append(dst, `,"value":`...)
		dst = appendJSONString(dst, n.Value)
	}
	dst = append(dst, `,"offset":`...)
	dst = strconv.AppendInt(dst, int64(n.Offset), 10)
	dst = append(dst, `,"length":`...)
	dst = strconv.AppendInt(dst, int64(n.Length), 10)
	if len(n.Children) > 0 {
		dst = append(dst, `,"children":[`...)
		for i, child := range n.Children {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendNode(dst, child)
		}
		dst = append(dst, ']')
	}
	return append(dst, '}')
}

const hexDigits = "0123456789abcdef"

// appendJSONString appends s as a JSON string with the escaping encoding/json applies: quotes, backslashes, control characters, the HTML characters <, > and &, and the line separators U+2028 and U+2029; invalid UTF-8 bytes become U+FFFD, the replacement character.
func appendJSONString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			if b >= 0x20 && b != '"' && b != '\\' && b != '<' && b != '>' && b != '&' {
				i++
				continue
			}
			dst = append(dst, s[start:i]...)
			switch b {
			case '\\', '"':
				dst = append(dst, '\\', b)
			case '\b':
				dst = append(dst, '\\', 'b')
			case '\f':
				dst = append(dst, '\\', 'f')
			case '\n':
				dst = append(dst, '\\', 'n')
			case '\r':
				dst = append(dst, '\\', 'r')
			case '\t':
				dst = append(dst, '\\', 't')
			default:
				dst = append(dst, '\\', 'u', '0', '0', hexDigits[b>>4], hexDigits[b&0xf])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			dst = append(dst, s[start:i]...)
			dst = append(dst, '\xef', '\xbf', '\xbd')
			i++
			start = i
			continue
		}
		if r == '\u2028' || r == '\u2029' {
			dst = append(dst, s[start:i]...)
			dst = append(dst, '\\', 'u', '2', '0', '2', hexDigits[r&0xf])
			i += size
			start = i
			continue
		}
		i += size
	}
	dst = append(dst, s[start:]...)
	return append(dst, '"')
}
