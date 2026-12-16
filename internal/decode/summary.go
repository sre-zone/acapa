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

package decode

import (
	"fmt"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/prototree"
)

// layerSummary is the line a protocol node shows next to its name. A layer with an Info text of its own uses that
// text; the others name their endpoints the way Wireshark's protocol lines do. A header gopacket could not read
// has nothing worth showing.
func layerSummary(ls []gopacket.Layer, i int) string {
	l := ls[i]
	if len(l.LayerContents()) == 0 {
		return ""
	}
	if prototree.OwnSummary(l.LayerType()) {
		// The application protocols write their own summary, the packet's Info.
		return ""
	}
	switch v := l.(type) {
	case *layers.Ethernet:
		return fmt.Sprintf("Src: %s, Dst: %s", v.SrcMAC, v.DstMAC)
	case *layers.Dot1Q:
		return fmt.Sprintf("PRI: %d, DEI: %d, ID: %d", v.Priority, boolNumber(v.DropEligible), v.VLANIdentifier)
	case *layers.ARP:
		return arpInfo(v)
	case *layers.IPv4:
		if fragmented(v) {
			return ipv4FragmentInfo(v)
		}
		return fmt.Sprintf("Src: %s, Dst: %s", ipText(v.SrcIP), ipText(v.DstIP))
	case *layers.IPv6:
		return fmt.Sprintf("Src: %s, Dst: %s", ipText(v.SrcIP), ipText(v.DstIP))
	case *layers.IPv6Fragment:
		return ipv6FragmentInfo(v)
	case *layers.TCP:
		return tcpInfo(v, dataLen(ls, i, int(v.DataOffset)*4))
	case *layers.UDP:
		return udpInfo(v, dataLen(ls, i, 8))
	case *layers.ICMPv4:
		ip4, _ := outermostIP(ls)
		return icmpv4Info(v, hopLimit(ip4, nil))
	case *layers.ICMPv6:
		_, ip6 := outermostIP(ls)
		return icmpv6Info(v, layerAfter(ls, i), hopLimit(nil, ip6))
	}
	return ""
}

func boolNumber(b bool) int {
	if b {
		return 1
	}
	return 0
}
