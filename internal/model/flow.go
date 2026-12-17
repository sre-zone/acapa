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

// FlowSort names a sortable TCP/UDP flow column.
type FlowSort string

const (
	FlowSortBytes    FlowSort = "bytes"
	FlowSortPackets  FlowSort = "packets"
	FlowSortStart    FlowSort = "start"
	FlowSortDuration FlowSort = "duration"
	FlowSortRetrans  FlowSort = "retrans"
	FlowSortRTT      FlowSort = "rtt"
)

func (s FlowSort) Valid() bool {
	switch s {
	case FlowSortBytes, FlowSortPackets, FlowSortStart, FlowSortDuration, FlowSortRetrans, FlowSortRTT:
		return true
	}
	return false
}

func (s FlowSort) Effective() FlowSort {
	if s == "" {
		return FlowSortBytes
	}
	return s
}

// Flow is one aggregated TCP or UDP flow. A and B are canonically ordered endpoints.
type Flow struct {
	Transport  string    `json:"transport"`
	AIP        string    `json:"a_ip"`
	APort      uint16    `json:"a_port"`
	BIP        string    `json:"b_ip"`
	BPort      uint16    `json:"b_port"`
	Service    string    `json:"service"`
	State      string    `json:"state"`
	Packets    int64     `json:"packets"`
	Bytes      int64     `json:"bytes"`
	PacketsAB  int64     `json:"packets_ab"`
	BytesAB    int64     `json:"bytes_ab"`
	PacketsBA  int64     `json:"packets_ba"`
	BytesBA    int64     `json:"bytes_ba"`
	FirstTS    *NanoTime `json:"first_ts"`
	LastTS     *NanoTime `json:"last_ts"`
	DurationS  float64   `json:"duration_s"`
	RateBps    float64   `json:"rate_bps"`
	RTTMS      *float64  `json:"rtt_ms"`
	Retrans    int64     `json:"retrans"`
	DupAck     int64     `json:"dup_ack"`
	ZeroWindow int64     `json:"zero_window"`
	Gap        int64     `json:"gap"`
}

type FlowSummary struct {
	Flows       int64   `json:"flows"`
	TCP         int64   `json:"tcp"`
	UDP         int64   `json:"udp"`
	Established int64   `json:"established"`
	Retrans     int64   `json:"retrans"`
	AvgRTTMS    float64 `json:"avg_rtt_ms"`
}

type FlowReport struct {
	Total   int64       `json:"total"`
	Items   []Flow      `json:"items"`
	Summary FlowSummary `json:"summary"`
}

// FlowStream is the reassembled Follow Stream of one flow. Payloads are base64-encoded.
type FlowStream struct {
	Transport string `json:"transport"`
	AIP       string `json:"a_ip"`
	APort     uint16 `json:"a_port"`
	BIP       string `json:"b_ip"`
	BPort     uint16 `json:"b_port"`
	Direction string `json:"direction"`
	AToB      string `json:"a_to_b"`
	BToA      string `json:"b_to_a"`
	AToBBytes int64  `json:"a_to_b_bytes"`
	BToABytes int64  `json:"b_to_a_bytes"`
	Truncated bool   `json:"truncated"`
}
