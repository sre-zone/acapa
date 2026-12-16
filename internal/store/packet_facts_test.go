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

func TestInsertPacketsStoresPacketFactColumns(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "facts")
	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	port := uint16(80)
	row := PacketRow{
		Packet: model.Packet{
			Seq: 1, Timestamp: model.NewNanoTime(ts), TSNs: model.Int64(ts.UnixNano()), CapLen: 60, WireLen: 64,
			Src: "10.0.0.1", Dst: "10.0.0.2", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", DstPort: &port,
			Network: "IPv4", Transport: "TCP", Protocol: "HTTP", Info: "GET / HTTP/1.1", Layers: []string{"eth", "ipv4", "tcp", "http"},
			TCPFlags: model.TCPFlagPSH | model.TCPFlagACK, TCPAnomalies: model.TCPAnomalyRetransmission | model.TCPAnomalyZeroWindow,
			PayloadLen: 42, Malformed: true, ChecksumBad: true, Service: "http", AppFlags: model.AppFlagHTTPRequest | model.AppFlagTLSHandshake,
			DNSQName: "example.com", DNSQType: "A", HTTPMethod: "GET", HTTPHost: "example.com", HTTPURI: "/", HTTPStatus: 200,
			TLSSNI: "example.com", TLSVersion: "TLS 1.3",
		},
		Tree: []byte(`{"name":"Frame","offset":0,"length":0}`), Raw: []byte{1, 2, 3},
	}
	if err := s.InsertPackets(ctx, c.ID, []PacketRow{row}, nil); err != nil {
		t.Fatal(err)
	}
	page, err := s.ListPackets(ctx, c.ID, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("ListPackets = %+v, %v", page, err)
	}
	p := page.Items[0]
	if p.TCPFlags != row.Packet.TCPFlags || p.TCPAnomalies != row.Packet.TCPAnomalies || p.PayloadLen != 42 ||
		!p.Malformed || !p.ChecksumBad || p.Service != "http" || p.AppFlags != model.AppFlagHTTPRequest|model.AppFlagTLSHandshake ||
		p.DNSQName != "example.com" || p.DNSQType != "A" || p.HTTPMethod != "GET" || p.HTTPHost != "example.com" || p.HTTPURI != "/" || p.HTTPStatus != 200 || p.TLSSNI != "example.com" || p.TLSVersion != "TLS 1.3" {
		t.Errorf("stored packet facts = %+v", p)
	}
	detail, err := s.GetPacket(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Service != "http" || detail.TCPFlags != row.Packet.TCPFlags || !detail.Malformed || !detail.ChecksumBad || detail.AppFlags != row.Packet.AppFlags || detail.HTTPStatus != 200 {
		t.Errorf("packet detail facts = %+v", detail.Packet)
	}
}
