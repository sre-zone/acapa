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

package prototree

import (
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func TestLayerNames(t *testing.T) {
	cases := []struct {
		layer  gopacket.LayerType
		name   string
		short  string
		abbr   string
		isData bool
	}{
		{layers.LayerTypeEthernet, "Ethernet II", "Ethernet", "eth", false},
		{layers.LayerTypeDot1Q, "802.1Q Virtual LAN", "VLAN", "vlan", false},
		{layers.LayerTypeARP, "Address Resolution Protocol", "ARP", "arp", false},
		{layers.LayerTypeIPv4, "Internet Protocol Version 4", "IPv4", "ipv4", false},
		{layers.LayerTypeIPv6HopByHop, "IPv6 Hop-by-Hop Option", "IPv6HopByHop", "ipv6_hopopts", false},
		{layers.LayerTypeTCP, "Transmission Control Protocol", "TCP", "tcp", false},
		{layers.LayerTypeUDP, "User Datagram Protocol", "UDP", "udp", false},
		{layers.LayerTypeICMPv4, "Internet Control Message Protocol", "ICMP", "icmp", false},
		{layers.LayerTypeICMPv6, "Internet Control Message Protocol v6", "ICMPv6", "icmpv6", false},
		{layers.LayerTypeICMPv6NeighborSolicitation, "ICMPv6 Neighbor Solicitation", "ICMPv6", "icmpv6", false},
		{layers.LayerTypeDNS, "Domain Name System", "DNS", "dns", false},
		{layers.LayerTypeTLS, "Transport Layer Security", "TLS", "tls", false},
		{layers.LayerTypeNTP, "Network Time Protocol", "NTP", "ntp", false},
		{layers.LayerTypeVRRP, "VRRP", "VRRP", "vrrp", false},
		{gopacket.LayerTypePayload, "Data", "Payload", "data", true},
		{gopacket.LayerTypeFragment, "Data", "Fragment", "data", true},
		{gopacket.LayerTypeDecodeFailure, "Malformed Packet", "DecodeFailure", "malformed", true},
		{gopacket.LayerType(9999), "9999", "9999", "9999", false},
	}
	for _, c := range cases {
		if got := DisplayName(c.layer); got != c.name {
			t.Errorf("DisplayName(%v) = %q, want %q", c.layer, got, c.name)
		}
		if got := ShortName(c.layer); got != c.short {
			t.Errorf("ShortName(%v) = %q, want %q", c.layer, got, c.short)
		}
		if got := Abbr(c.layer); got != c.abbr {
			t.Errorf("Abbr(%v) = %q, want %q", c.layer, got, c.abbr)
		}
		if got := IsData(c.layer); got != c.isData {
			t.Errorf("IsData(%v) = %v, want %v", c.layer, got, c.isData)
		}
	}
}

func TestNamesOfUnregisteredLayerType(t *testing.T) {
	// gopacket names a layer type it does not know by its number.
	unknown := gopacket.LayerType(9999)
	if got, want := DisplayName(unknown), "9999"; got != want {
		t.Errorf("DisplayName of an unregistered type = %q, want %q", got, want)
	}
	if got, want := Abbr(unknown), "9999"; got != want {
		t.Errorf("Abbr of an unregistered type = %q, want %q", got, want)
	}
	if IsData(unknown) {
		t.Error("IsData of an unregistered type = true, want false")
	}
}
