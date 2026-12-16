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

func TestInsertBatchStoresAndAccumulatesFacts(t *testing.T) {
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
			{IP: "10.0.0.2", Packets: 1, Bytes: 50, PacketsRx: 1, BytesRx: 50, TTL: 0, FirstTSNs: ts2.UnixNano(), LastTSNs: ts2.UnixNano()},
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

	var ethPackets, ethBytes int
	if err := s.db.QueryRowContext(ctx, `SELECT packets, bytes FROM capture_layers WHERE capture_id = ? AND parent = '' AND layer = 'eth'`, c.ID).Scan(&ethPackets, &ethBytes); err != nil {
		t.Fatal(err)
	}
	if ethPackets != 3 || ethBytes != 350 {
		t.Errorf("capture_layers eth = %d packets, %d bytes; want 3, 350", ethPackets, ethBytes)
	}

	var packets, bytes, packetsTx, bytesTx, packetsRx, bytesRx, ttl int64
	var firstTS, lastTS int64
	if err := s.db.QueryRowContext(ctx, `SELECT packets, bytes, packets_tx, bytes_tx, packets_rx, bytes_rx, ttl, first_ts_ns, last_ts_ns
		FROM capture_hosts WHERE capture_id = ? AND ip = '10.0.0.1'`, c.ID).Scan(&packets, &bytes, &packetsTx, &bytesTx, &packetsRx, &bytesRx, &ttl, &firstTS, &lastTS); err != nil {
		t.Fatal(err)
	}
	if packets != 3 || bytes != 350 || packetsTx != 1 || bytesTx != 100 || packetsRx != 2 || bytesRx != 250 || ttl != 128 || firstTS != ts1.UnixNano() || lastTS != ts2.UnixNano() {
		t.Errorf("capture_hosts 10.0.0.1 = packets %d bytes %d tx %d/%d rx %d/%d ttl %d ts %d..%d",
			packets, bytes, packetsTx, bytesTx, packetsRx, bytesRx, ttl, firstTS, lastTS)
	}

	var macPackets int
	if err := s.db.QueryRowContext(ctx, `SELECT packets FROM capture_host_macs WHERE capture_id = ? AND ip = '10.0.0.1' AND mac = 'b8:27:eb:11:22:33'`, c.ID).Scan(&macPackets); err != nil || macPackets != 3 {
		t.Errorf("capture_host_macs packets = %d, %v; want 3", macPackets, err)
	}
	var portPackets, portBytes int64
	if err := s.db.QueryRowContext(ctx, `SELECT packets, bytes FROM capture_host_ports WHERE capture_id = ? AND ip = '10.0.0.1' AND transport = 'TCP' AND port = 40000`, c.ID).Scan(&portPackets, &portBytes); err != nil || portPackets != 3 || portBytes != 350 {
		t.Errorf("capture_host_ports = %d/%d, %v; want 3/350", portPackets, portBytes, err)
	}
	var arpPackets int
	if err := s.db.QueryRowContext(ctx, `SELECT packets, first_ts_ns, last_ts_ns FROM capture_arp WHERE capture_id = ? AND ip = '10.0.0.1' AND mac = 'b8:27:eb:11:22:33'`, c.ID).Scan(&arpPackets, &firstTS, &lastTS); err != nil || arpPackets != 3 || firstTS != ts1.Add(-time.Second).UnixNano() || lastTS != ts2.UnixNano() {
		t.Errorf("capture_arp = packets %d ts %d..%d, %v", arpPackets, firstTS, lastTS, err)
	}
	var dhcpCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM capture_dhcp WHERE capture_id = ?`, c.ID).Scan(&dhcpCount); err != nil || dhcpCount != 2 {
		t.Errorf("capture_dhcp count = %d, %v; want 2", dhcpCount, err)
	}
}

func TestStartCaptureClearsFactsAndDeleteCascades(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "facts")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	facts := model.BatchFacts{
		Layers:    []model.LayerDelta{{Parent: "", Layer: "eth", Packets: 1, Bytes: 60}},
		Hosts:     []model.HostDelta{{IP: "10.0.0.1", Packets: 1, Bytes: 60, PacketsTx: 1, BytesTx: 60, TTL: 64, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano()}},
		HostMACs:  []model.HostMACDelta{{IP: "10.0.0.1", MAC: "b8:27:eb:11:22:33", Packets: 1}},
		HostPorts: []model.HostPortDelta{{IP: "10.0.0.1", Transport: "TCP", Port: 80, Packets: 1, Bytes: 60}},
		ARP:       []model.ARPDelta{{IP: "10.0.0.1", MAC: "b8:27:eb:11:22:33", Packets: 1, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano()}},
		DHCP:      []model.DHCPEvent{{Seq: 1, Timestamp: model.NewNanoTime(ts), Kind: "Discover"}},
		DNSMessages: []model.DNSMessage{{
			Seq: 1, TSNs: ts.UnixNano(), SrcIP: "10.0.0.1", DstIP: "8.8.8.8", ID: 0x1234,
			QName: "example.com", QType: "A", Answers: []string{},
		}},
		HTTPMessages: []model.HTTPMessage{{
			Seq: 1, TSNs: ts.UnixNano(), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", IsRequest: true,
			Method: "GET", URI: "/", Version: "HTTP/1.1", Host: "example.com",
		}},
		TLSMessages: []model.TLSMessage{{
			Seq: 1, TSNs: ts.UnixNano(), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", IsClient: true, SNI: "example.com", Version: "TLS 1.3",
		}},
		Certificates: []model.Certificate{{
			SHA256: "abc", Seq: 1, Timestamp: model.NewNanoTime(ts), SubjectCN: "example.com", DER: []byte{1, 2, 3},
		}},
		Credentials: []model.Credential{{
			Seq: 1, TSNs: ts.UnixNano(), SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Source: "http_bearer", Token: "token",
		}},
		Files: []model.ExtractedFile{{
			Seq: 1, TSNs: ts.UnixNano(), Source: "http", Filename: "a.txt", SHA256: "def", Size: 3, Data: []byte{1, 2, 3},
		}},
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &facts); err != nil {
		t.Fatal(err)
	}
	if err := s.StartCapture(ctx, c.ID, "pcap", 1, "Ethernet"); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"capture_layers", "capture_hosts", "capture_host_macs", "capture_host_ports", "capture_arp", "capture_dhcp", "capture_dns_messages", "capture_http_messages", "capture_tls_messages", "capture_certs", "capture_credentials", "capture_files"} {
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE capture_id = ?", c.ID).Scan(&count); err != nil || count != 0 {
			t.Errorf("%s rows after StartCapture = %d, %v; want 0", table, count, err)
		}
	}
	if err := s.InsertBatch(ctx, c.ID, nil, nil, &facts); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCapture(ctx, c.ID, model.StatusCompleted, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCapture(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"capture_layers", "capture_hosts", "capture_host_macs", "capture_host_ports", "capture_arp", "capture_dhcp", "capture_dns_messages", "capture_http_messages", "capture_tls_messages", "capture_certs", "capture_credentials", "capture_files"} {
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE capture_id = ?", c.ID).Scan(&count); err != nil || count != 0 {
			t.Errorf("%s rows after DeleteCapture = %d, %v; want 0", table, count, err)
		}
	}
}
