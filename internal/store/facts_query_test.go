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
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestFactQueries(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "facts")
	ts1 := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	ts2 := ts1.Add(2 * time.Second)

	batch1 := model.BatchFacts{
		Layers: []model.LayerDelta{
			{Parent: "", Layer: "eth", Packets: 1, Bytes: 100},
			{Parent: "eth", Layer: "ipv4", Packets: 1, Bytes: 86},
		},
		Hosts: []model.HostDelta{
			{IP: "10.0.0.1", Packets: 1, Bytes: 100, PacketsTx: 1, BytesTx: 100, TTL: 64, FirstTSNs: ts1.UnixNano(), LastTSNs: ts1.UnixNano()},
		},
		HostMACs:  []model.HostMACDelta{{IP: "10.0.0.1", MAC: "b8:27:eb:11:22:33", Packets: 1}},
		HostPorts: []model.HostPortDelta{{IP: "10.0.0.1", Transport: "TCP", Port: 40000, Packets: 1, Bytes: 100}},
		ARP:       []model.ARPDelta{{IP: "10.0.0.1", MAC: "b8:27:eb:11:22:33", Packets: 1, FirstTSNs: ts1.UnixNano(), LastTSNs: ts1.UnixNano()}},
		DHCP: []model.DHCPEvent{{
			Seq: 1, Timestamp: model.NewNanoTime(ts1), Kind: "Discover", MAC: "b8:27:eb:11:22:33", Hostname: "alice-laptop", Vendor: "MSFT 5.0",
		}},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &batch1); err != nil {
		t.Fatal(err)
	}
	batch2 := model.BatchFacts{
		Layers: []model.LayerDelta{{Parent: "", Layer: "eth", Packets: 2, Bytes: 250}},
		Hosts: []model.HostDelta{
			{IP: "10.0.0.1", Packets: 2, Bytes: 250, PacketsRx: 2, BytesRx: 250, TTL: 128, FirstTSNs: ts2.UnixNano(), LastTSNs: ts2.UnixNano()},
			{IP: "10.0.0.2", Packets: 1, Bytes: 50, PacketsRx: 1, BytesRx: 50, FirstTSNs: ts2.UnixNano(), LastTSNs: ts2.UnixNano()},
		},
		HostMACs:  []model.HostMACDelta{{IP: "10.0.0.1", MAC: "b8:27:eb:11:22:33", Packets: 2}, {IP: "10.0.0.1", MAC: "00:11:22:33:44:55", Packets: 1}},
		HostPorts: []model.HostPortDelta{{IP: "10.0.0.1", Transport: "TCP", Port: 40000, Packets: 2, Bytes: 250}, {IP: "10.0.0.1", Transport: "UDP", Port: 53, Packets: 1, Bytes: 10}},
		ARP:       []model.ARPDelta{{IP: "10.0.0.1", MAC: "b8:27:eb:11:22:33", Packets: 2, FirstTSNs: ts1.Add(-time.Second).UnixNano(), LastTSNs: ts2.UnixNano()}},
		DHCP: []model.DHCPEvent{{
			Seq: 4, Timestamp: model.NewNanoTime(ts2), Kind: "Ack", MAC: "b8:27:eb:11:22:33", Hostname: "", IP: "10.0.0.1",
		}},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &batch2); err != nil {
		t.Fatal(err)
	}

	layers, err := s.LayerStats(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	wantLayers := []model.LayerStat{
		{Parent: "", Layer: "eth", Packets: 3, Bytes: 350},
		{Parent: "eth", Layer: "ipv4", Packets: 1, Bytes: 86},
	}
	if len(layers) != len(wantLayers) || layers[0] != wantLayers[0] || layers[1] != wantLayers[1] {
		t.Errorf("LayerStats = %+v, want %+v", layers, wantLayers)
	}

	hosts, err := s.HostStats(ctx, c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if hosts.Total != 2 || len(hosts.Items) != 2 {
		t.Fatalf("HostStats = %+v, want 2 hosts", hosts)
	}
	top := hosts.Items[0]
	if top.IP != "10.0.0.1" || top.Packets != 3 || top.Bytes != 350 || top.PacketsTx != 1 || top.BytesTx != 100 ||
		top.PacketsRx != 2 || top.BytesRx != 250 || top.TTL != 128 || top.OSGuess != "Windows" || top.Hostname != "alice-laptop" {
		t.Errorf("top host = %+v", top)
	}
	if top.FirstTS == nil || top.FirstTS.Time != ts1 || top.LastTS == nil || top.LastTS.Time != ts2 {
		t.Errorf("top host timestamps = %v .. %v", top.FirstTS, top.LastTS)
	}
	if len(top.MACs) != 2 || top.MACs[0] != (model.HostMAC{MAC: "b8:27:eb:11:22:33", Vendor: "Raspberry Pi Foundation", Packets: 3}) ||
		top.MACs[1] != (model.HostMAC{MAC: "00:11:22:33:44:55", Vendor: "Cimsys", Packets: 1}) {
		t.Errorf("top host MACs = %+v", top.MACs)
	}
	if len(top.Ports) != 2 || top.Ports[0] != (model.HostPort{Transport: "TCP", Port: 40000, Packets: 3, Bytes: 350}) ||
		top.Ports[1] != (model.HostPort{Transport: "UDP", Port: 53, Packets: 1, Bytes: 10}) {
		t.Errorf("top host ports = %+v", top.Ports)
	}
	limited, err := s.HostStats(ctx, c.ID, 1)
	if err != nil || limited.Total != 2 || len(limited.Items) != 1 {
		t.Errorf("HostStats limit=1 = %+v, %v", limited, err)
	}

	arp, err := s.ARPPairs(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(arp) != 1 || arp[0].IP != "10.0.0.1" || arp[0].MAC != "b8:27:eb:11:22:33" || arp[0].Vendor != "Raspberry Pi Foundation" ||
		arp[0].Packets != 3 || arp[0].FirstTS == nil || arp[0].FirstTS.Time != ts1.Add(-time.Second) || arp[0].LastTS == nil || arp[0].LastTS.Time != ts2 {
		t.Errorf("ARPPairs = %+v", arp)
	}

	dhcp, err := s.DHCPEvents(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(dhcp) != 2 || dhcp[0].Kind != "Discover" || dhcp[0].Hostname != "alice-laptop" || dhcp[1].Kind != "Ack" || dhcp[1].IP != "10.0.0.1" || dhcp[1].Timestamp.Time != ts2 {
		t.Errorf("DHCPEvents = %+v", dhcp)
	}
}

func TestFactQueriesOnMissingCapture(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if _, err := s.LayerStats(ctx, 999); err == nil {
		t.Error("LayerStats on missing capture succeeded")
	}
	if _, err := s.HostStats(ctx, 999, 10); err == nil {
		t.Error("HostStats on missing capture succeeded")
	}
	if _, err := s.ARPPairs(ctx, 999); err == nil {
		t.Error("ARPPairs on missing capture succeeded")
	}
	if _, err := s.DHCPEvents(ctx, 999); err == nil {
		t.Error("DHCPEvents on missing capture succeeded")
	}
}
