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

type SortBy string

const (
	SortByPackets SortBy = "packets"
	SortByBytes   SortBy = "bytes"
)

// Valid reports whether s is empty or a defined sort key.
func (s SortBy) Valid() bool {
	return s == "" || s == SortByPackets || s == SortByBytes
}

// Effective returns the sort key to use; an empty value means packets.
func (s SortBy) Effective() SortBy {
	if s == "" {
		return SortByPackets
	}
	return s
}

type EndpointStat struct {
	IP        string `json:"ip"`
	Packets   int64  `json:"packets"`
	Bytes     int64  `json:"bytes"`
	PacketsTx int64  `json:"packets_tx"`
	BytesTx   int64  `json:"bytes_tx"`
	PacketsRx int64  `json:"packets_rx"`
	BytesRx   int64  `json:"bytes_rx"`
}

type EndpointStats struct {
	Total int64          `json:"total"`
	Items []EndpointStat `json:"items"`
}

type ConversationStat struct {
	A         string `json:"a"`
	B         string `json:"b"`
	Transport string `json:"transport"`
	Packets   int64  `json:"packets"`
	Bytes     int64  `json:"bytes"`
	PacketsAB int64  `json:"packets_ab"`
	BytesAB   int64  `json:"bytes_ab"`
	PacketsBA int64  `json:"packets_ba"`
	BytesBA   int64  `json:"bytes_ba"`
}

type TimelineBucket struct {
	TS      NanoTime `json:"ts"`
	Packets int64    `json:"packets"`
	Bytes   int64    `json:"bytes"`
}

type Timeline struct {
	StartTS  NanoTime         `json:"start_ts"`
	BucketNS int64            `json:"bucket_ns"`
	Items    []TimelineBucket `json:"items"`
}
