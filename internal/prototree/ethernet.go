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
	"net"

	"github.com/gopacket/gopacket/layers"
)

func init() {
	decoders[layers.LayerTypeEthernet] = decodeEthernet
	decoders[layers.LayerTypeDot1Q] = decodeVLAN
}

// etherTypes names the EtherTypes that come up in the captures this tree decodes; Wireshark's table is longer.
var etherTypes = map[uint16]string{
	0x0800: "IPv4", 0x0806: "ARP", 0x8035: "RARP", 0x8100: "802.1Q Virtual LAN", 0x8137: "Netware IPX/SPX",
	0x86dd: "IPv6", 0x8863: "PPPoE Discovery", 0x8864: "PPPoE Session", 0x88a8: "802.1ad Provider Bridge (Q-in-Q)",
	0x88cc: "802.1 Link Layer Discovery Protocol (LLDP)", 0x9000: "Loopback", 0x9100: "QinQ: old non-standard 802.1ad",
}

var vlanPriorities = [8]string{
	"Best Effort (default)", "Background", "Excellent Effort", "Critical Applications",
	"Video, < 100ms latency and jitter", "Voice, < 10ms latency and jitter", "Internetwork Control", "Network Control",
}

// etherType shows an EtherType the way Wireshark does, with the name of its entry in the EtherType table.
func etherType(t uint16) string {
	return named(etherTypes, t, hexOf(t, 4))
}

func decodeEthernet(b *builder) {
	if !b.has(0, 14) {
		return
	}
	n := b.node
	dst, src := net.HardwareAddr(b.buf[0:6]).String(), net.HardwareAddr(b.buf[6:12]).String()
	b.field(n, 0, 6, "Destination", "eth.dst", dst, dst)
	b.field(n, 6, 6, "Source", "eth.src", src, src)
	if t := b.u16(12); t > 1535 {
		b.field(n, 12, 2, "Type", "eth.type", hexOf(t, 4), etherType(t))
	} else if t > 1500 {
		// Too big for the length of an 802.3 frame and too small for an EtherType.
		b.field(n, 12, 2, "Invalid length/type", "eth.invalid_lentype", hexOf(t, 4), hexOf(t, 4)+" ("+dec(t)+")")
	} else {
		// An 802.3 frame carries its length where an Ethernet II frame carries the type.
		b.field(n, 12, 2, "Length", "eth.len", dec(t), dec(t))
	}
}

func decodeVLAN(b *builder) {
	if !b.has(0, 4) {
		return
	}
	n, tci := b.node, b.u16(0)
	priority := tci >> 13
	b.field(n, 0, 2, "Priority", "vlan.priority", dec(priority), vlanPriorities[priority]+" ("+dec(priority)+")")
	eligible := tci&0x1000 != 0
	b.field(n, 0, 2, "DEI", "vlan.dei", bit(eligible), map[bool]string{false: "Ineligible", true: "Eligible"}[eligible])
	b.field(n, 0, 2, "ID", "vlan.id", dec(tci&0x0fff), dec(tci&0x0fff))
	if t := b.u16(2); t > 1500 {
		b.field(n, 2, 2, "Type", "vlan.etype", hexOf(t, 4), etherType(t))
	} else {
		b.field(n, 2, 2, "Length", "vlan.len", dec(t), dec(t))
	}
}
