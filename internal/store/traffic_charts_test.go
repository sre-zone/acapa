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

package store

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestProtocolTimeline(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, ts := seedTrafficPackets(t, s)
	got, err := s.ProtocolTimeline(ctx, c.ID, 8, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got.BucketCount != 9 || got.BucketNS != 500_000_000 || !got.StartTS.Time.Equal(ts) {
		t.Errorf("protocol timeline frame = %+v, want count 9 bucket 500ms start %s", got, ts)
	}
	want := []model.ProtocolSeries{
		{Protocol: "DNS", Packets: []int64{0, 0, 0, 0, 1, 0, 1, 0, 0}, Bytes: []int64{0, 0, 0, 0, 80, 0, 120, 0, 0}},
		{Protocol: "TLS", Packets: []int64{0, 0, 0, 0, 0, 0, 0, 0, 1}, Bytes: []int64{0, 0, 0, 0, 0, 0, 0, 0, 200}},
		{Protocol: "Other", Packets: []int64{1, 0, 1, 0, 0, 0, 0, 0, 0}, Bytes: []int64{100, 0, 60, 0, 0, 0, 0, 0, 0}},
	}
	if !reflect.DeepEqual(got.Series, want) {
		t.Errorf("top-2 protocol timeline = %+v\nwant %+v", got.Series, want)
	}

	all, err := s.ProtocolTimeline(ctx, c.ID, 8, 10)
	if err != nil || len(all.Series) != 3 || all.Series[0].Protocol != "DNS" || all.Series[1].Protocol != "TLS" || all.Series[2].Protocol != "HTTP" {
		t.Errorf("all protocol timeline = %+v, %v", all, err)
	}
	wide, err := s.ProtocolTimeline(ctx, c.ID, 2, 10)
	if err != nil {
		t.Fatal(err)
	}
	if wide.BucketCount != 3 || wide.BucketNS != 2_000_000_000 {
		t.Errorf("buckets=2 frame = count %d bucket %d, want 3 and 2s", wide.BucketCount, wide.BucketNS)
	}
	byName := map[string]model.ProtocolSeries{}
	for _, series := range wide.Series {
		byName[series.Protocol] = series
	}
	if !reflect.DeepEqual(byName["HTTP"].Bytes, []int64{160, 0, 0}) || !reflect.DeepEqual(byName["DNS"].Bytes, []int64{0, 200, 0}) {
		t.Errorf("buckets=2 series = %+v", wide.Series)
	}

	empty := createCapture(t, s, "empty")
	emptyTimeline, err := s.ProtocolTimeline(ctx, empty.ID, 8, 2)
	if err != nil || emptyTimeline.BucketCount != 0 || len(emptyTimeline.Series) != 0 || emptyTimeline.Series == nil {
		t.Errorf("empty protocol timeline = %+v, %v", emptyTimeline, err)
	}
	if _, err := s.ProtocolTimeline(ctx, 999, 8, 2); err == nil {
		t.Error("missing capture succeeded")
	}
}

func TestLengthHistogram(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, _ := seedTrafficPackets(t, s)
	got, err := s.LengthHistogram(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := []model.LengthBucket{
		{Range: "0-63", Packets: 1, Bytes: 60},
		{Range: "64-127", Packets: 3, Bytes: 300},
		{Range: "128-255", Packets: 1, Bytes: 200},
		{Range: "256-511"},
		{Range: "512-1023"},
		{Range: "1024-1513"},
		{Range: "1514+"},
	}
	if !reflect.DeepEqual(got.Items, want) {
		t.Errorf("length histogram = %+v\nwant %+v", got.Items, want)
	}
	empty := createCapture(t, s, "empty")
	got, err = s.LengthHistogram(ctx, empty.ID)
	if err != nil || len(got.Items) != 7 || got.Items[0].Packets != 0 {
		t.Errorf("empty length histogram = %+v, %v", got, err)
	}
	if _, err := s.LengthHistogram(ctx, 999); err == nil {
		t.Error("missing capture succeeded")
	}
}

func TestTCPEvents(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, ts := seedTrafficPackets(t, s)
	got, err := s.TCPEvents(ctx, c.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if got.BucketNS != 800_000_000 || len(got.Items) != 6 || !got.StartTS.Time.Equal(ts) {
		t.Fatalf("tcp events frame = %+v, want 6 buckets of 800ms", got)
	}
	if got.Items[0].SYN != 0 || got.Items[0].Retrans != 0 || got.Items[1].Retrans != 1 || got.Items[1].SYN != 0 || got.Items[5].SYN != 1 {
		t.Errorf("tcp event buckets = %+v, want retrans at 1 and SYN at 5", got.Items)
	}
	for i, item := range got.Items {
		if want := ts.Add(time.Duration(i) * 800 * time.Millisecond); !item.TS.Time.Equal(want) {
			t.Errorf("bucket %d ts = %s, want %s", i, item.TS.Time, want)
		}
	}
	wide, err := s.TCPEvents(ctx, c.ID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(wide.Items) != 3 || wide.Items[0].Retrans != 1 || wide.Items[2].SYN != 1 {
		t.Errorf("tcp events with 2 buckets = %+v", wide.Items)
	}
	empty := createCapture(t, s, "empty")
	emptyEvents, err := s.TCPEvents(ctx, empty.ID, 5)
	if err != nil || len(emptyEvents.Items) != 0 || emptyEvents.Items == nil {
		t.Errorf("empty tcp events = %+v, %v", emptyEvents, err)
	}
	if _, err := s.TCPEvents(ctx, 999, 5); err == nil {
		t.Error("missing capture succeeded")
	}
}

func TestTCPFlagStats(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, _ := seedTrafficPackets(t, s)
	got, err := s.TCPFlagStats(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := []model.TCPFlagStat{
		{Flags: model.TCPFlagSYN, Packets: 1, Bytes: 200},
		{Flags: model.TCPFlagACK, Packets: 1, Bytes: 60},
		{Flags: model.TCPFlagPSH | model.TCPFlagACK, Packets: 1, Bytes: 100},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("tcp flags = %+v, want %+v", got, want)
	}
	empty := createCapture(t, s, "empty")
	if got, err := s.TCPFlagStats(ctx, empty.ID); err != nil || len(got) != 0 || got == nil {
		t.Errorf("empty tcp flags = %+v, %v", got, err)
	}
	if _, err := s.TCPFlagStats(ctx, 999); err == nil {
		t.Error("missing capture succeeded")
	}
}

func TestTopology(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c, _ := seedTrafficPackets(t, s)
	got, err := s.Topology(ctx, c.ID, 10, 10)
	if err != nil {
		t.Fatal(err)
	}
	if got.TotalHosts != 5 || len(got.Nodes) != 5 || len(got.Edges) != 3 {
		t.Fatalf("topology = %+v, want 5 nodes/3 edges", got)
	}
	if got.Nodes[0].IP != "10.0.0.1" || got.Nodes[0].Kind != model.TopologyKindInternal || got.Nodes[0].Bytes != 360 {
		t.Errorf("top node = %+v", got.Nodes[0])
	}
	kinds := map[string]model.TopologyNodeKind{}
	for _, n := range got.Nodes {
		kinds[n.IP] = n.Kind
	}
	if kinds["2001:db8::1"] != model.TopologyKindExternal || kinds["8.8.8.8"] != model.TopologyKindExternal || kinds["10.0.0.2"] != model.TopologyKindInternal {
		t.Errorf("node kinds = %+v", kinds)
	}
	wantEdges := []model.TopologyEdge{
		{A: "10.0.0.1", B: "8.8.8.8", Packets: 2, Bytes: 200},
		{A: "2001:db8::1", B: "2001:db8::2", Packets: 1, Bytes: 200},
		{A: "10.0.0.1", B: "10.0.0.2", Packets: 2, Bytes: 160},
	}
	if !reflect.DeepEqual(got.Edges, wantEdges) {
		t.Errorf("edges = %+v, want %+v", got.Edges, wantEdges)
	}

	limited, err := s.Topology(ctx, c.ID, 3, 10)
	if err != nil {
		t.Fatal(err)
	}
	if limited.TotalHosts != 5 || len(limited.Nodes) != 3 || len(limited.Edges) != 1 || limited.Edges[0].A != "2001:db8::1" {
		t.Errorf("limited topology = %+v, want 3 nodes and only the IPv6 edge", limited)
	}
	oneEdge, err := s.Topology(ctx, c.ID, 10, 1)
	if err != nil || len(oneEdge.Edges) != 1 || oneEdge.Edges[0].A != "10.0.0.1" || oneEdge.Edges[0].B != "8.8.8.8" {
		t.Errorf("edge-limited topology = %+v, %v", oneEdge, err)
	}
	empty := createCapture(t, s, "empty")
	emptyTopo, err := s.Topology(ctx, empty.ID, 10, 10)
	if err != nil || len(emptyTopo.Nodes) != 0 || len(emptyTopo.Edges) != 0 || emptyTopo.Nodes == nil || emptyTopo.Edges == nil || emptyTopo.TotalHosts != 0 {
		t.Errorf("empty topology = %+v, %v", emptyTopo, err)
	}
	if _, err := s.Topology(ctx, 999, 10, 10); err == nil {
		t.Error("missing capture succeeded")
	}
}
