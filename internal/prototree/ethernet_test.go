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

	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestEthernet(t *testing.T) {
	inside := []gopacket.SerializableLayer{testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001)}
	// An 802.3 frame: the field that holds the type in Ethernet II holds the length of what follows.
	ethernetII := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), inside[0], inside[1])
	ieee8023 := append(append(append([]byte{}, ethernetII[:12]...), 0x00, 46), ethernetII[14:]...)
	checkGolden(t, "ethernet.json", []goldenCase{
		{"Ethernet II", ethernetII, layers.LinkTypeEthernet, "eth", 0},
		{"IEEE 802.3, length instead of type", ieee8023, layers.LinkTypeEthernet, "eth", 0},
		{"unknown type", testpackets.Build(testpackets.Ethernet(layers.EthernetType(0x88b5)), gopacket.Payload([]byte{1, 2, 3, 4})), layers.LinkTypeEthernet, "eth", 0},
		{"neither a length nor a type", testpackets.Build(testpackets.Ethernet(layers.EthernetType(0x05dd)), gopacket.Payload([]byte{1, 2, 3, 4})), layers.LinkTypeEthernet, "eth", 0},
		{"802.1Q tag", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeDot1Q), &layers.Dot1Q{Priority: 3, DropEligible: true, VLANIdentifier: 100, Type: layers.EthernetTypeIPv4}, inside[0], inside[1]), layers.LinkTypeEthernet, "vlan", 0},
		{"802.1ad outer tag", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeQinQ), &layers.Dot1Q{Priority: 5, VLANIdentifier: 200, Type: layers.EthernetTypeQinQ}, &layers.Dot1Q{VLANIdentifier: 100, Type: layers.EthernetTypeIPv4}, inside[0], inside[1]), layers.LinkTypeEthernet, "vlan", 0},
		{"802.1ad inner tag", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeQinQ), &layers.Dot1Q{Priority: 5, VLANIdentifier: 200, Type: layers.EthernetTypeQinQ}, &layers.Dot1Q{VLANIdentifier: 100, Type: layers.EthernetTypeIPv4}, inside[0], inside[1]), layers.LinkTypeEthernet, "vlan", 1},
	})
}
