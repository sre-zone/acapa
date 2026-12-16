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

package analyze

import (
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/decode"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func tcpPacket(src, dst string, sport, dport uint16, seq, ack, window uint32, flags uint16, payload int) decode.Result {
	sp, dp := sport, dport
	return decode.Result{
		Packet: model.Packet{
			SrcIP: src, DstIP: dst, SrcPort: &sp, DstPort: &dp, Network: "IPv4", Transport: "TCP", WireLen: 60,
		},
		TCP: &decode.TCPDetail{Seq: seq, Ack: ack, Window: window, Flags: flags, PayloadLen: payload},
	}
}

func TestTCPAnomalies(t *testing.T) {
	a := New()
	flow := func(seq, ack uint32, window uint32, flags uint16, payload int) uint8 {
		res := tcpPacket("10.0.0.1", "10.0.0.2", 40000, 80, seq, ack, window, flags, payload)
		a.Observe(&res)
		return res.Packet.TCPAnomalies
	}

	if got := flow(1000, 0, 65535, model.TCPFlagSYN, 0); got != 0 {
		t.Errorf("SYN = %d, want 0", got)
	}
	if got := flow(1001, 0, 65535, model.TCPFlagACK, 5); got != 0 {
		t.Errorf("first data = %d, want 0", got)
	}
	if got := flow(1006, 0, 65535, model.TCPFlagACK, 5); got != 0 {
		t.Errorf("second data = %d, want 0", got)
	}
	if got := flow(1001, 0, 65535, model.TCPFlagACK, 5); got&model.TCPAnomalyRetransmission == 0 {
		t.Errorf("retransmission = %d, want retransmission bit", got)
	}
	if got := flow(1004, 0, 65535, model.TCPFlagACK, 5); got&model.TCPAnomalyRetransmission == 0 {
		t.Errorf("overlapping retransmission = %d, want retransmission bit", got)
	}
	if got := flow(1100, 0, 65535, model.TCPFlagACK, 5); got&model.TCPAnomalyGap == 0 {
		t.Errorf("gap = %d, want gap bit", got)
	}
	if got := flow(1001, 0, 65535, model.TCPFlagACK, 5); got&model.TCPAnomalyRetransmission == 0 || got&model.TCPAnomalyGap != 0 {
		t.Errorf("old retransmission = %d, want retransmission and no gap", got)
	}

	syn := func() uint8 {
		res := tcpPacket("10.0.0.1", "10.0.0.2", 40001, 80, 50, 0, 65535, model.TCPFlagSYN, 0)
		a.Observe(&res)
		return res.Packet.TCPAnomalies
	}
	if got := syn(); got != 0 {
		t.Errorf("first SYN of new flow = %d, want 0", got)
	}
	if got := syn(); got&model.TCPAnomalyRetransmission == 0 {
		t.Errorf("retransmitted SYN = %d, want retransmission bit", got)
	}

	ack := func(srcPort uint16, ackNo uint32, flags uint16, payload int) uint8 {
		res := tcpPacket("10.0.0.1", "10.0.0.2", srcPort, 80, 1000, ackNo, 500, flags, payload)
		a.Observe(&res)
		return res.Packet.TCPAnomalies
	}
	if got := ack(40002, 700, model.TCPFlagACK, 0); got&model.TCPAnomalyDupACK != 0 {
		t.Errorf("first pure ACK = %d, want no dup ack", got)
	}
	if got := ack(40002, 701, model.TCPFlagACK, 0); got&model.TCPAnomalyDupACK != 0 {
		t.Errorf("differing pure ACK = %d, want no dup ack", got)
	}
	if got := ack(40002, 701, model.TCPFlagACK, 0); got&model.TCPAnomalyDupACK == 0 {
		t.Errorf("repeated pure ACK = %d, want dup ack", got)
	}
	if got := ack(40003, 700, model.TCPFlagACK, 0); got&model.TCPAnomalyDupACK != 0 {
		t.Errorf("first pure ACK of another flow = %d, want no dup ack", got)
	}

	res := tcpPacket("10.0.0.1", "10.0.0.2", 40004, 80, 1, 0, 0, model.TCPFlagACK, 0)
	a.Observe(&res)
	if res.Packet.TCPAnomalies&model.TCPAnomalyZeroWindow == 0 {
		t.Errorf("zero window anomaly = %d, want zero window bit", res.Packet.TCPAnomalies)
	}
}

func frame(ts time.Time, seq int64, data []byte, link layers.LinkType) decode.Result {
	return decode.Packet(data, link, model.Frame{Seq: seq, Timestamp: ts, CapLen: len(data), WireLen: len(data)})
}

func TestTakeAggregatesFacts(t *testing.T) {
	a := New()
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	tcp := testpackets.TCP(40000, 80)
	tcp.PSH, tcp.ACK = true, true
	httpFrame := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp, gopacket.Payload(request))
	for i := int64(0); i < 2; i++ {
		res := frame(ts.Add(time.Duration(i)*time.Second), i+1, httpFrame, layers.LinkTypeEthernet)
		a.Observe(&res)
	}
	arpFrame := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest())
	res := frame(ts.Add(2*time.Second), 3, arpFrame, layers.LinkTypeEthernet)
	a.Observe(&res)

	facts := a.Take()
	wantLayers := map[layerKey]layerCount{
		{"", "eth"}:              {3, int64(2*len(httpFrame) + len(arpFrame))},
		{"eth", "ipv4"}:          {2, int64(2 * (len(httpFrame) - 14))},
		{"eth/ipv4", "tcp"}:      {2, int64(2 * (20 + len(request)))},
		{"eth/ipv4/tcp", "http"}: {2, int64(2 * len(request))},
	}
	gotLayers := map[layerKey]layerCount{}
	for _, l := range facts.Layers {
		gotLayers[layerKey{l.Parent, l.Layer}] = layerCount{l.Packets, l.Bytes}
	}
	for key, want := range wantLayers {
		if got := gotLayers[key]; got != want {
			t.Errorf("layer %+v = %+v, want %+v", key, got, want)
		}
	}
	if _, ok := gotLayers[layerKey{"eth", "arp"}]; !ok {
		t.Errorf("missing ARP layer under eth: %+v", gotLayers)
	}

	if len(facts.Hosts) != 2 {
		t.Fatalf("hosts = %+v, want 2", facts.Hosts)
	}
	client, server := facts.Hosts[0], facts.Hosts[1]
	if client.IP != "10.0.0.1" || client.Packets != 2 || client.PacketsTx != 2 || client.PacketsRx != 0 || client.Bytes != int64(2*len(httpFrame)) || client.TTL != 64 || client.FirstTSNs != ts.UnixNano() || client.LastTSNs != ts.Add(time.Second).UnixNano() {
		t.Errorf("client host = %+v", client)
	}
	if server.IP != "10.0.0.2" || server.Packets != 2 || server.PacketsRx != 2 || server.PacketsTx != 0 || server.TTL != 0 {
		t.Errorf("server host = %+v", server)
	}
	wantMACs := []model.HostMACDelta{{IP: "10.0.0.1", MAC: testpackets.SrcMAC, Packets: 3}}
	if !reflect.DeepEqual(facts.HostMACs, wantMACs) {
		t.Errorf("host MACs = %+v, want %+v", facts.HostMACs, wantMACs)
	}
	wantPorts := []model.HostPortDelta{
		{IP: "10.0.0.1", Transport: "TCP", Port: 40000, Packets: 2, Bytes: int64(2 * len(httpFrame))},
		{IP: "10.0.0.2", Transport: "TCP", Port: 80, Packets: 2, Bytes: int64(2 * len(httpFrame))},
	}
	if !reflect.DeepEqual(facts.HostPorts, wantPorts) {
		t.Errorf("host ports = %+v, want %+v", facts.HostPorts, wantPorts)
	}
	wantARP := []model.ARPDelta{{IP: "10.0.0.1", MAC: testpackets.SrcMAC, Packets: 1, FirstTSNs: ts.Add(2 * time.Second).UnixNano(), LastTSNs: ts.Add(2 * time.Second).UnixNano()}}
	if !reflect.DeepEqual(facts.ARP, wantARP) {
		t.Errorf("ARP = %+v, want %+v", facts.ARP, wantARP)
	}

	empty := a.Take()
	if len(empty.Layers) != 0 || len(empty.Hosts) != 0 || len(empty.HostMACs) != 0 || len(empty.HostPorts) != 0 || len(empty.ARP) != 0 || len(empty.DHCP) != 0 {
		t.Errorf("second Take = %+v, want empty batch", empty)
	}
}

func TestDHCPFactAndTCPStateAcrossBatches(t *testing.T) {
	a := New()
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	clientMAC, err := net.ParseMAC(testpackets.SrcMAC)
	if err != nil {
		t.Fatal(err)
	}
	dhcp := &layers.DHCPv4{
		Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 1,
		ClientHWAddr: clientMAC,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeDiscover)}),
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte("alice-laptop")),
			layers.NewDHCPOption(layers.DHCPOptClassID, []byte("MSFT 5.0")),
		},
	}
	dhcpFrame := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(68, 67), dhcp)
	res := frame(ts, 7, dhcpFrame, layers.LinkTypeEthernet)
	a.Observe(&res)
	facts := a.Take()
	want := []model.DHCPEvent{{Seq: 7, Timestamp: model.NewNanoTime(ts), Kind: "Discover", MAC: testpackets.SrcMAC, Hostname: "alice-laptop", Vendor: "MSFT 5.0"}}
	if !reflect.DeepEqual(facts.DHCP, want) {
		t.Errorf("DHCP events = %+v, want %+v", facts.DHCP, want)
	}

	tcp1 := tcpPacket("10.0.0.1", "10.0.0.2", 40000, 80, 1000, 0, 65535, model.TCPFlagACK, 10)
	a.Observe(&tcp1)
	a.Take()
	tcp2 := tcpPacket("10.0.0.1", "10.0.0.2", 40000, 80, 1005, 0, 65535, model.TCPFlagACK, 10)
	a.Observe(&tcp2)
	if tcp2.Packet.TCPAnomalies&model.TCPAnomalyRetransmission == 0 {
		t.Errorf("retransmission across Take = %d, want retransmission bit", tcp2.Packet.TCPAnomalies)
	}
}

func TestSYNWithPayloadSequence(t *testing.T) {
	a := New()
	observe := func(seq uint32, flags uint16, payload int) uint8 {
		res := tcpPacket("10.0.0.1", "10.0.0.2", 40010, 80, seq, 0, 65535, flags, payload)
		a.Observe(&res)
		return res.Packet.TCPAnomalies
	}
	if got := observe(1000, model.TCPFlagSYN, 5); got != 0 {
		t.Errorf("SYN with payload = %d, want 0", got)
	}
	if got := observe(1006, model.TCPFlagACK, 5); got != 0 {
		t.Errorf("segment after SYN payload = %d, want no gap or retransmission", got)
	}
	if got := observe(1000, model.TCPFlagSYN, 5); got&model.TCPAnomalyRetransmission == 0 || got&model.TCPAnomalyGap != 0 {
		t.Errorf("retransmitted SYN payload = %d, want retransmission and no gap", got)
	}
	if got := observe(1011, model.TCPFlagACK, 5); got != 0 {
		t.Errorf("segment after retransmitted SYN payload = %d, want no gap", got)
	}
}

func TestTCPSequenceWrapAround(t *testing.T) {
	a := New()
	observe := func(srcPort uint16, seq uint32, payload int) uint8 {
		res := tcpPacket("10.0.0.1", "10.0.0.2", srcPort, 80, seq, 0, 65535, model.TCPFlagACK, payload)
		a.Observe(&res)
		return res.Packet.TCPAnomalies
	}
	if got := observe(40020, 0xfffffffe, 4); got != 0 {
		t.Errorf("first payload = %d, want 0", got)
	}
	if got := observe(40020, 2, 4); got != 0 {
		t.Errorf("wrapped payload = %d, want no gap or retransmission", got)
	}
	if got := observe(40020, 0xffffffff, 2); got&model.TCPAnomalyRetransmission == 0 {
		t.Errorf("wrapped retransmission = %d, want retransmission bit", got)
	}
}

func TestSnapshotAndResetBatch(t *testing.T) {
	a := New()
	res := tcpPacket("10.0.0.1", "10.0.0.2", 40000, 80, 1000, 0, 65535, model.TCPFlagACK, 10)
	a.Observe(&res)
	first := a.Snapshot()
	second := a.Snapshot()
	if len(first.Hosts) == 0 || len(first.HostPorts) == 0 {
		t.Fatalf("snapshot = %+v, want non-empty facts", first)
	}
	if !reflect.DeepEqual(first, second) {
		t.Errorf("second snapshot = %+v, want equal to first %+v", second, first)
	}
	a.ResetBatch()
	empty := a.Snapshot()
	if len(empty.Layers) != 0 || len(empty.Hosts) != 0 || len(empty.HostMACs) != 0 || len(empty.HostPorts) != 0 || len(empty.ARP) != 0 || len(empty.DHCP) != 0 {
		t.Errorf("snapshot after ResetBatch = %+v, want empty batch", empty)
	}
	retrans := tcpPacket("10.0.0.1", "10.0.0.2", 40000, 80, 1005, 0, 65535, model.TCPFlagACK, 10)
	a.Observe(&retrans)
	if retrans.Packet.TCPAnomalies&model.TCPAnomalyRetransmission == 0 {
		t.Errorf("retransmission across ResetBatch = %d, want retransmission bit", retrans.Packet.TCPAnomalies)
	}
}

func TestTCPManyGappedIntervals(t *testing.T) {
	a := New()
	observe := func(srcPort uint16, seq uint32, payload int) uint8 {
		res := tcpPacket("10.0.0.1", "10.0.0.2", srcPort, 80, seq, 0, 65535, model.TCPFlagACK, payload)
		a.Observe(&res)
		return res.Packet.TCPAnomalies
	}
	for i := 0; i < 50; i++ {
		got := observe(40030, uint32(1000+2*i), 1)
		if i == 0 {
			if got != 0 {
				t.Errorf("first gapped segment = %d, want 0", got)
			}
			continue
		}
		if got&model.TCPAnomalyGap == 0 || got&model.TCPAnomalyRetransmission != 0 {
			t.Errorf("segment %d = %d, want gap without retransmission", i, got)
		}
	}
	if got := observe(40030, 1000, 1); got&model.TCPAnomalyRetransmission == 0 {
		t.Errorf("retransmission at 1000 = %d, want retransmission bit", got)
	}
	if got := observe(40030, 1001, 2); got&model.TCPAnomalyRetransmission == 0 || got&model.TCPAnomalyGap != 0 {
		t.Errorf("overlapping segment at 1001 = %d, want retransmission and no gap", got)
	}

	contiguous := New()
	for i := 0; i < 20; i++ {
		res := tcpPacket("10.0.0.1", "10.0.0.2", 40031, 80, uint32(2000+5*i), 0, 65535, model.TCPFlagACK, 5)
		contiguous.Observe(&res)
		if got := res.Packet.TCPAnomalies; got != 0 {
			t.Errorf("contiguous segment %d = %d, want no anomalies", i, got)
		}
	}
}
