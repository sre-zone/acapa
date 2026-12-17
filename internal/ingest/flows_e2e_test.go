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

package ingest_test

import (
	"encoding/base64"
	"net/http"
	"strconv"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func flowE2ETCP(sport, dport uint16, seq uint32, syn, psh, ack bool) *layers.TCP {
	tcp := testpackets.TCP(sport, dport)
	tcp.Seq = seq
	tcp.SYN, tcp.PSH, tcp.ACK = syn, psh, ack
	return tcp
}

func TestE2EFlowsAndFollowStream(t *testing.T) {
	e := newEnv(t)
	svc := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	srv := e.serve(t, svc)
	e.run(t, svc)

	build := func(ip *layers.IPv4, tcp *layers.TCP, payload []byte) []byte {
		return testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), ip, tcp, gopacket.Payload(payload))
	}
	udpIP := testpackets.IPv4(layers.IPProtocolUDP)
	udpIP.DstIP = []byte{8, 8, 8, 8}
	frames := [][]byte{
		build(testpackets.IPv4(layers.IPProtocolTCP), flowE2ETCP(40000, 80, 1000, true, false, false), nil),
		build(reversedIPv4(layers.IPProtocolTCP), flowE2ETCP(80, 40000, 5000, true, false, true), nil),
		build(testpackets.IPv4(layers.IPProtocolTCP), flowE2ETCP(40000, 80, 1001, false, false, true), nil),
		build(testpackets.IPv4(layers.IPProtocolTCP), flowE2ETCP(40000, 80, 1001, false, true, true), []byte("hello ")),
		build(reversedIPv4(layers.IPProtocolTCP), flowE2ETCP(80, 40000, 5001, false, true, true), []byte("world")),
		build(testpackets.IPv4(layers.IPProtocolTCP), flowE2ETCP(40000, 80, 1001, false, true, true), []byte("hello ")),
		testpackets.Build(
			testpackets.Ethernet(layers.EthernetTypeIPv4),
			udpIP,
			testpackets.UDP(53000, 9999),
			gopacket.Payload([]byte("datagram")),
		),
	}
	c := e.upload(t, srv, "flows.pcap", buildPcap(t, frames), "")
	e.waitStatus(t, srv, c.ID, model.StatusCompleted)

	base := "/api/v1/captures/" + strconv.FormatInt(c.ID, 10)
	var report model.FlowReport
	if code := getJSON(t, srv, http.MethodGet, base+"/flows", &report); code != http.StatusOK {
		t.Fatalf("GET flows = %d, want 200", code)
	}
	if report.Total != 2 || len(report.Items) != 2 || report.Summary.Flows != 2 || report.Summary.TCP != 1 ||
		report.Summary.UDP != 1 || report.Summary.Established != 1 || report.Summary.Retrans != 1 || report.Summary.AvgRTTMS != 1000 {
		t.Fatalf("flow report = %+v", report)
	}
	tcpFlow := report.Items[0]
	if tcpFlow.Transport != "TCP" || tcpFlow.State != "ESTABLISHED" || tcpFlow.RTTMS == nil || *tcpFlow.RTTMS != 1000 ||
		tcpFlow.Retrans != 1 || tcpFlow.AIP != "10.0.0.1" || tcpFlow.APort != 40000 || tcpFlow.BIP != "10.0.0.2" || tcpFlow.BPort != 80 {
		t.Errorf("TCP flow = %+v", tcpFlow)
	}
	if report.Items[1].Transport != "UDP" || report.Items[1].State != "" || report.Items[1].RTTMS != nil {
		t.Errorf("UDP flow = %+v", report.Items[1])
	}

	var stream model.FlowStream
	streamURL := base + "/flows/stream?transport=tcp&a_ip=10.0.0.1&a_port=40000&b_ip=10.0.0.2&b_port=80&direction=both"
	if code := getJSON(t, srv, http.MethodGet, streamURL, &stream); code != http.StatusOK {
		t.Fatalf("GET flow stream = %d, want 200", code)
	}
	aToB, err := base64.StdEncoding.DecodeString(stream.AToB)
	if err != nil || string(aToB) != "hello " {
		t.Errorf("stream a_to_b = %q, err=%v; want hello (deduped retransmission)", aToB, err)
	}
	bToA, err := base64.StdEncoding.DecodeString(stream.BToA)
	if err != nil || string(bToA) != "world" {
		t.Errorf("stream b_to_a = %q, err=%v; want world", bToA, err)
	}
	var udp model.FlowStream
	if code := getJSON(t, srv, http.MethodGet, base+"/flows/stream?transport=udp&a_ip=10.0.0.1&a_port=53000&b_ip=8.8.8.8&b_port=9999", &udp); code != http.StatusOK {
		t.Fatalf("GET UDP flow stream = %d, want 200", code)
	}
	udpData, _ := base64.StdEncoding.DecodeString(udp.AToB)
	if string(udpData) != "datagram" || udp.AToBBytes != 8 {
		t.Errorf("UDP stream = %+v, decoded %q", udp, udpData)
	}
}
