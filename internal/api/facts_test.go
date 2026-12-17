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

package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestFactEndpoints(t *testing.T) {
	api, st := newTestAPI(t)
	c := seedAPICapture(t, st, model.StatusCompleted)
	h := api.Routes()
	base := "/api/v1/captures/" + id(c.ID)

	ts := time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC)
	facts := model.BatchFacts{
		Layers: []model.LayerDelta{
			{Parent: "", Layer: "eth", Packets: 2, Bytes: 400},
			{Parent: "eth", Layer: "ipv4", Packets: 2, Bytes: 372},
		},
		Hosts: []model.HostDelta{
			{IP: "10.0.0.1", Packets: 2, Bytes: 400, PacketsTx: 2, BytesTx: 400, TTL: 64, FirstTSNs: ts.UnixNano(), LastTSNs: ts.Add(time.Second).UnixNano()},
			{IP: "224.0.0.251", Packets: 1, Bytes: 300, PacketsRx: 1, BytesRx: 300, FirstTSNs: ts.Add(time.Second).UnixNano(), LastTSNs: ts.Add(time.Second).UnixNano()},
		},
		HostMACs:  []model.HostMACDelta{{IP: "10.0.0.1", MAC: "b8:27:eb:11:22:33", Packets: 2}},
		HostPorts: []model.HostPortDelta{{IP: "10.0.0.1", Transport: "TCP", Port: 80, Packets: 2, Bytes: 400}},
		ARP:       []model.ARPDelta{{IP: "10.0.0.1", MAC: "b8:27:eb:11:22:33", Packets: 1, FirstTSNs: ts.UnixNano(), LastTSNs: ts.UnixNano()}},
		DHCP: []model.DHCPEvent{{
			Seq: 1, Timestamp: model.NewNanoTime(ts), Kind: "Discover", MAC: "b8:27:eb:11:22:33", Hostname: "alice-laptop", Vendor: "MSFT 5.0",
		}},
	}
	if err := st.InsertBatch(context.Background(), c.ID, nil, nil, &facts); err != nil {
		t.Fatal(err)
	}

	var layers struct {
		Items []model.LayerStat `json:"items"`
	}
	res := call(t, h, http.MethodGet, base+"/stats/layers")
	decode(t, res, &layers)
	if res.status != http.StatusOK || len(layers.Items) != 2 || layers.Items[0] != (model.LayerStat{Parent: "", Layer: "eth", Packets: 2, Bytes: 400}) {
		t.Errorf("layers = %d %+v", res.status, layers)
	}

	var hosts model.HostStats
	res = call(t, h, http.MethodGet, base+"/hosts")
	decode(t, res, &hosts)
	if res.status != http.StatusOK || hosts.Total != 2 || len(hosts.Items) != 2 || hosts.Items[0].IP != "10.0.0.1" ||
		hosts.Items[0].OSGuess != "Linux/Unix/Android/iOS" || hosts.Items[0].Hostname != "alice-laptop" ||
		len(hosts.Items[0].MACs) != 1 || hosts.Items[0].MACs[0].Vendor != "Raspberry Pi Foundation" ||
		len(hosts.Items[0].Ports) != 1 || hosts.Items[0].Ports[0].Port != 80 || hosts.Items[0].FirstTS == nil {
		t.Errorf("hosts = %d %+v", res.status, hosts)
	}
	var limited model.HostStats
	res = call(t, h, http.MethodGet, base+"/hosts?limit=1")
	decode(t, res, &limited)
	if res.status != http.StatusOK || limited.Total != 2 || len(limited.Items) != 1 {
		t.Errorf("hosts limit=1 = %d %+v", res.status, limited)
	}
	wantError(t, call(t, h, http.MethodGet, base+"/hosts?limit=0"), http.StatusBadRequest, "bad_request")
	wantError(t, call(t, h, http.MethodGet, base+"/hosts?limit=501"), http.StatusBadRequest, "bad_request")

	var arp struct {
		Items []model.ARPPair `json:"items"`
	}
	res = call(t, h, http.MethodGet, base+"/hosts/arp")
	decode(t, res, &arp)
	if res.status != http.StatusOK || len(arp.Items) != 1 || arp.Items[0].IP != "10.0.0.1" || arp.Items[0].Packets != 1 ||
		arp.Items[0].Vendor != "Raspberry Pi Foundation" {
		t.Errorf("arp = %d %+v", res.status, arp)
	}

	var dhcp struct {
		Items []model.DHCPEvent `json:"items"`
	}
	res = call(t, h, http.MethodGet, base+"/hosts/dhcp")
	decode(t, res, &dhcp)
	if res.status != http.StatusOK || len(dhcp.Items) != 1 || dhcp.Items[0].Kind != "Discover" || dhcp.Items[0].Hostname != "alice-laptop" {
		t.Errorf("dhcp = %d %+v", res.status, dhcp)
	}
}

func TestFactEndpointsOnMissingCapture(t *testing.T) {
	api, _ := newTestAPI(t)
	h := api.Routes()
	for _, path := range []string{"/stats/layers", "/hosts", "/hosts/arp", "/hosts/dhcp"} {
		wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/999"+path), http.StatusNotFound, "not_found")
	}
	wantError(t, call(t, h, http.MethodGet, "/api/v1/captures/abc/hosts"), http.StatusBadRequest, "bad_request")
	res := call(t, h, http.MethodPut, "/api/v1/captures/1/hosts")
	wantError(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
	if allow := res.header.Get("Allow"); allow != "GET" {
		t.Errorf("Allow = %q, want GET", allow)
	}
}
