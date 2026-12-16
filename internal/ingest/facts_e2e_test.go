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
	"context"
	"net"
	"net/http"
	"strconv"
	"testing"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestE2EFactsFromParsedCapture(t *testing.T) {
	e := newEnv(t)
	svc := ingest.New(e.st, e.uploads, e.tmp, 1<<20)
	srv := e.serve(t, svc)
	e.run(t, svc)

	httpFrame := sampleFrames()[0]
	clientMAC, err := net.ParseMAC(testpackets.SrcMAC)
	if err != nil {
		t.Fatal(err)
	}
	dhcp := &layers.DHCPv4{
		Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 0x3903f326,
		ClientHWAddr: clientMAC,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeDiscover)}),
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte("alice-laptop")),
			layers.NewDHCPOption(layers.DHCPOptClassID, []byte("MSFT 5.0")),
		},
	}
	frames := [][]byte{
		httpFrame,
		httpFrame,
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(68, 67), dhcp),
	}
	c := e.upload(t, srv, "facts.pcap", buildPcap(t, frames), "")
	e.waitStatus(t, srv, c.ID, model.StatusCompleted)

	page, err := e.st.ListPackets(context.Background(), c.ID, model.PacketFilter{Page: 1, PageSize: 10})
	if err != nil || page.Total != 4 {
		t.Fatalf("ListPackets = %+v, %v", page, err)
	}
	first, second := page.Items[0], page.Items[1]
	if first.Service != "http" || first.PayloadLen == 0 || second.TCPAnomalies&model.TCPAnomalyRetransmission == 0 {
		t.Errorf("packet facts: first=%+v second=%+v", first, second)
	}
	if page.Items[3].Service != "dhcp" {
		t.Errorf("DHCP packet service = %q, want dhcp", page.Items[3].Service)
	}

	var layers struct {
		Items []model.LayerStat `json:"items"`
	}
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/stats/layers", &layers); code != http.StatusOK {
		t.Fatalf("layers status = %d", code)
	}
	foundHTTP := false
	for _, l := range layers.Items {
		if l.Parent == "eth/ipv4/tcp" && l.Layer == "http" && l.Packets == 2 {
			foundHTTP = true
		}
	}
	if !foundHTTP {
		t.Errorf("layers = %+v, want http under eth/ipv4/tcp with 2 packets", layers.Items)
	}

	var hosts model.HostStats
	if code := getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/hosts", &hosts); code != http.StatusOK {
		t.Fatalf("hosts status = %d", code)
	}
	var client *model.HostStat
	for i := range hosts.Items {
		if hosts.Items[i].IP == testpackets.SrcIP {
			client = &hosts.Items[i]
		}
	}
	if client == nil {
		t.Fatalf("hosts = %+v, want %s", hosts.Items, testpackets.SrcIP)
	}
	if client.PacketsTx != 3 || client.TTL != 64 || client.OSGuess != "Linux/Unix/Android/iOS" || client.Hostname != "alice-laptop" {
		t.Errorf("client host = %+v", *client)
	}
	if len(client.MACs) != 1 || client.MACs[0].MAC != testpackets.SrcMAC || client.MACs[0].Vendor != "Raspberry Pi Foundation" || client.MACs[0].Packets != 4 {
		t.Errorf("client MACs = %+v", client.MACs)
	}
	if len(client.Ports) == 0 {
		t.Errorf("client ports = %+v, want at least one", client.Ports)
	}

	var arp struct {
		Items []model.ARPPair `json:"items"`
	}
	getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/hosts/arp", &arp)
	if len(arp.Items) != 1 || arp.Items[0].IP != testpackets.SrcIP || arp.Items[0].MAC != testpackets.SrcMAC {
		t.Errorf("ARP = %+v", arp.Items)
	}

	var dhcpEvents struct {
		Items []model.DHCPEvent `json:"items"`
	}
	getJSON(t, srv, http.MethodGet, "/api/v1/captures/"+strconv.FormatInt(c.ID, 10)+"/hosts/dhcp", &dhcpEvents)
	if len(dhcpEvents.Items) != 1 || dhcpEvents.Items[0].Kind != "Discover" || dhcpEvents.Items[0].Hostname != "alice-laptop" {
		t.Errorf("DHCP events = %+v", dhcpEvents.Items)
	}
}
