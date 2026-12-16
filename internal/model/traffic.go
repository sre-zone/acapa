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

import "net/netip"

// TrafficSort names a sortable conversation/endpoint column.
type TrafficSort string

const (
	TrafficSortBytes    TrafficSort = "bytes"
	TrafficSortPackets  TrafficSort = "packets"
	TrafficSortStart    TrafficSort = "start"
	TrafficSortDuration TrafficSort = "duration"
)

// Valid reports whether s is a supported traffic sort key.
func (s TrafficSort) Valid() bool {
	switch s {
	case TrafficSortBytes, TrafficSortPackets, TrafficSortStart, TrafficSortDuration:
		return true
	}
	return false
}

// Effective returns the sort key to use; empty means bytes.
func (s TrafficSort) Effective() TrafficSort {
	if s == "" {
		return TrafficSortBytes
	}
	return s
}

// ConversationKind names a conversation table grouping.
type ConversationKind string

const (
	ConversationKindIPv4 ConversationKind = "ipv4"
	ConversationKindIPv6 ConversationKind = "ipv6"
	ConversationKindTCP  ConversationKind = "tcp"
	ConversationKindUDP  ConversationKind = "udp"
	ConversationKindEth  ConversationKind = "eth"
)

// Valid reports whether k is a supported conversation kind.
func (k ConversationKind) Valid() bool {
	switch k {
	case ConversationKindIPv4, ConversationKindIPv6, ConversationKindTCP, ConversationKindUDP, ConversationKindEth:
		return true
	}
	return false
}

// EndpointFamily selects the address family of endpoint or conversation statistics.
type EndpointFamily string

const (
	EndpointFamilyAll  EndpointFamily = "all"
	EndpointFamilyIPv4 EndpointFamily = "ipv4"
	EndpointFamilyIPv6 EndpointFamily = "ipv6"
)

// Valid reports whether f is a supported endpoint family.
func (f EndpointFamily) Valid() bool {
	return f == EndpointFamilyAll || f == EndpointFamilyIPv4 || f == EndpointFamilyIPv6
}

// TopologyNodeKind classifies a topology node by its IP address.
type TopologyNodeKind string

const (
	TopologyKindLoopback  TopologyNodeKind = "loopback"
	TopologyKindMulticast TopologyNodeKind = "multicast"
	TopologyKindInternal  TopologyNodeKind = "internal"
	TopologyKindExternal  TopologyNodeKind = "external"
)

// IPKind classifies an address for topology colouring.
func IPKind(text string) TopologyNodeKind {
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return TopologyKindExternal
	}
	switch {
	case addr.IsLoopback():
		return TopologyKindLoopback
	case addr.IsMulticast():
		return TopologyKindMulticast
	case addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsUnspecified():
		return TopologyKindInternal
	default:
		return TopologyKindExternal
	}
}

// TrafficConversation is one row of a traffic conversation table. A and B are IPs for IP/TCP/UDP kinds and MACs for eth.
type TrafficConversation struct {
	A         string    `json:"a"`
	B         string    `json:"b"`
	APort     *uint16   `json:"a_port"`
	BPort     *uint16   `json:"b_port"`
	Transport string    `json:"transport"`
	Packets   int64     `json:"packets"`
	Bytes     int64     `json:"bytes"`
	PacketsAB int64     `json:"packets_ab"`
	BytesAB   int64     `json:"bytes_ab"`
	PacketsBA int64     `json:"packets_ba"`
	BytesBA   int64     `json:"bytes_ba"`
	FirstTS   *NanoTime `json:"first_ts"`
	LastTS    *NanoTime `json:"last_ts"`
	DurationS float64   `json:"duration_s"`
	RateBps   float64   `json:"rate_bps"`
}

type TrafficConversations struct {
	Total int64                 `json:"total"`
	Items []TrafficConversation `json:"items"`
}

// TrafficEndpoint is one IP endpoint row with lifetime and directional counters.
type TrafficEndpoint struct {
	IP        string    `json:"ip"`
	Packets   int64     `json:"packets"`
	Bytes     int64     `json:"bytes"`
	PacketsTx int64     `json:"packets_tx"`
	BytesTx   int64     `json:"bytes_tx"`
	PacketsRx int64     `json:"packets_rx"`
	BytesRx   int64     `json:"bytes_rx"`
	FirstTS   *NanoTime `json:"first_ts"`
	LastTS    *NanoTime `json:"last_ts"`
	DurationS float64   `json:"duration_s"`
}

type TrafficEndpoints struct {
	Total int64             `json:"total"`
	Items []TrafficEndpoint `json:"items"`
}

// ServiceStat is one transport/port row of the service port table and chart.
type ServiceStat struct {
	Transport string `json:"transport"`
	Port      int    `json:"port"`
	Service   string `json:"service"`
	Packets   int64  `json:"packets"`
	Bytes     int64  `json:"bytes"`
}

// LengthBucket is one fixed packet-length histogram bucket.
type LengthBucket struct {
	Range   string `json:"range"`
	Packets int64  `json:"packets"`
	Bytes   int64  `json:"bytes"`
}

type LengthHistogram struct {
	Items []LengthBucket `json:"items"`
}

// ProtocolSeries is one protocol's per-bucket packet and byte counts.
type ProtocolSeries struct {
	Protocol string  `json:"protocol"`
	Packets  []int64 `json:"packets"`
	Bytes    []int64 `json:"bytes"`
}

type ProtocolTimeline struct {
	StartTS     NanoTime         `json:"start_ts"`
	BucketNS    int64            `json:"bucket_ns"`
	BucketCount int64            `json:"bucket_count"`
	Series      []ProtocolSeries `json:"series"`
}

// TCPEventBucket is one time bucket of TCP flag/anomaly event counts.
type TCPEventBucket struct {
	TS         NanoTime `json:"ts"`
	SYN        int64    `json:"syn"`
	FIN        int64    `json:"fin"`
	RST        int64    `json:"rst"`
	Retrans    int64    `json:"retrans"`
	DupACK     int64    `json:"dup_ack"`
	ZeroWindow int64    `json:"zero_window"`
	Gap        int64    `json:"gap"`
}

type TCPEvents struct {
	StartTS  NanoTime         `json:"start_ts"`
	BucketNS int64            `json:"bucket_ns"`
	Items    []TCPEventBucket `json:"items"`
}

// TCPFlagStat counts one TCP flag mask combination.
type TCPFlagStat struct {
	Flags   uint16 `json:"flags"`
	Packets int64  `json:"packets"`
	Bytes   int64  `json:"bytes"`
}

// TopologyNode is one host in the traffic topology graph.
type TopologyNode struct {
	IP       string           `json:"ip"`
	Packets  int64            `json:"packets"`
	Bytes    int64            `json:"bytes"`
	Kind     TopologyNodeKind `json:"kind"`
	Hostname string           `json:"hostname"`
	OSGuess  string           `json:"os_guess"`
	TTL      int              `json:"ttl"`
}

type TopologyEdge struct {
	A       string `json:"a"`
	B       string `json:"b"`
	Packets int64  `json:"packets"`
	Bytes   int64  `json:"bytes"`
}

type Topology struct {
	Nodes      []TopologyNode `json:"nodes"`
	Edges      []TopologyEdge `json:"edges"`
	TotalHosts int64          `json:"total_hosts"`
}
