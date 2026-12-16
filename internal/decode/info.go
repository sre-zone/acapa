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
	"encoding/binary"
	"fmt"
	"net"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/prototree"
)

// infoOf builds the Info column: an application layer the tree decoder summarised decides, and otherwise, from the
// last layer back, the first one with a format of its own, skipping undecoded bytes and layers gopacket failed to
// decode.
func infoOf(ls []gopacket.Layer, fallback string, tree *model.Node) string {
	if s := prototree.Summary(tree); s != "" {
		return s
	}
	ip4, ip6 := outermostIP(ls)
	for i := len(ls) - 1; i >= 0; i-- {
		if len(ls[i].LayerContents()) == 0 {
			continue
		}
		switch v := ls[i].(type) {
		case *layers.TCP:
			return tcpInfo(v, dataLen(ls, i, int(v.DataOffset)*4))
		case *layers.UDP:
			return udpInfo(v, dataLen(ls, i, 8))
		case *layers.ARP:
			return arpInfo(v)
		case *layers.ICMPv4:
			return icmpv4Info(v, hopLimit(ip4, ip6))
		case *layers.ICMPv6:
			return icmpv6Info(v, layerAfter(ls, i), hopLimit(ip4, ip6))
		case *layers.IPv4:
			if fragmented(v) {
				return ipv4FragmentInfo(v)
			}
			return fallback
		case *layers.IPv6Fragment:
			return ipv6FragmentInfo(v)
		}
	}
	return fallback
}

// outermostIP returns the first IPv4 and the first IPv6 header of the packet.
func outermostIP(ls []gopacket.Layer) (*layers.IPv4, *layers.IPv6) {
	var ip4 *layers.IPv4
	var ip6 *layers.IPv6
	for _, l := range ls {
		switch v := l.(type) {
		case *layers.IPv4:
			if ip4 == nil {
				ip4 = v
			}
		case *layers.IPv6:
			if ip6 == nil {
				ip6 = v
			}
		}
	}
	return ip4, ip6
}

// fragmented reports whether an IPv4 header belongs to a fragment: a later one, or a first one with more to come.
func fragmented(v *layers.IPv4) bool {
	return v.Flags&layers.IPv4MoreFragments != 0 || v.FragOffset != 0
}

// ipv4FragmentInfo describes an IPv4 fragment; the offset counts 8-byte blocks and is shown in bytes.
func ipv4FragmentInfo(v *layers.IPv4) string {
	return fmt.Sprintf("Fragmented IP protocol (proto=%s %d, off=%d, ID=0x%04x)", v.Protocol, v.Protocol, int(v.FragOffset)*8, v.Id)
}

// ipv6FragmentInfo describes an IPv6 fragment; the offset counts 8-octet units and is shown in bytes like the IPv4 one.
func ipv6FragmentInfo(v *layers.IPv6Fragment) string {
	return fmt.Sprintf("Fragmented IPv6 protocol (proto=%s %d, off=%d, ID=0x%08x)", v.NextHeader, v.NextHeader, int(v.FragmentOffset)*8, v.Identification)
}

// layerAfter returns the layer following index i, or nil when i is the last one.
func layerAfter(ls []gopacket.Layer, i int) gopacket.Layer {
	if i+1 >= len(ls) {
		return nil
	}
	return ls[i+1]
}

// dataLen is the payload length the transport layer at index i announces through its IP header: a snaplen capture keeps only the start of the payload.
func dataLen(ls []gopacket.Layer, i, headerLen int) int {
	for j := i - 1; j >= 0; j-- {
		var total, head int
		switch v := ls[j].(type) {
		case *layers.IPv4:
			total, head = int(v.Length), int(v.IHL)*4
		case *layers.IPv6:
			// Unlike IPv4, IPv6 counts its payload without the fixed header.
			total, head = int(v.Length)+40, 40
		default:
			continue
		}
		// Extension headers between the IP header and the transport one are not payload.
		for _, between := range ls[j+1 : i] {
			head += len(between.LayerContents())
		}
		if n := total - head - headerLen; total > 0 && n >= 0 {
			return n
		}
		break
	}
	return len(ls[i].LayerPayload())
}

// tcpInfo describes a TCP segment: ports, flags, sequence numbers, window and payload length. A SYN also lists its options.
func tcpInfo(t *layers.TCP, payloadLen int) string {
	var flags []string
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"NS", t.NS}, {"CWR", t.CWR}, {"ECE", t.ECE}, {"URG", t.URG}, {"SYN", t.SYN},
		{"FIN", t.FIN}, {"PSH", t.PSH}, {"ACK", t.ACK}, {"RST", t.RST},
	} {
		if f.set {
			flags = append(flags, f.name)
		}
	}
	mark := strings.Join(flags, ", ")
	if mark == "" {
		mark = "."
	}
	s := fmt.Sprintf("%d → %d [%s] Seq=%d Ack=%d Win=%d Len=%d", uint16(t.SrcPort), uint16(t.DstPort), mark, t.Seq, t.Ack, t.Window, payloadLen)
	if t.SYN {
		s += tcpOptionsSummary(t.Options)
	}
	return s
}

// tcpOptionsSummary lists the options that matter, in order, each introduced by a space.
func tcpOptionsSummary(opts []layers.TCPOption) string {
	var b strings.Builder
	for _, o := range opts {
		switch o.OptionType {
		case layers.TCPOptionKindMSS:
			fmt.Fprintf(&b, " MSS=%d", be16(o.OptionData))
		case layers.TCPOptionKindSACKPermitted:
			b.WriteString(" SACK_PERM")
		case layers.TCPOptionKindWindowScale:
			fmt.Fprintf(&b, " WS=%d", be8(o.OptionData))
		case layers.TCPOptionKindTimestamps:
			if len(o.OptionData) >= 8 {
				fmt.Fprintf(&b, " TSval=%d TSecr=%d", be32(o.OptionData), be32(o.OptionData[4:]))
			}
		}
	}
	return b.String()
}

// udpInfo describes a UDP datagram: ports and payload length.
func udpInfo(u *layers.UDP, payloadLen int) string {
	return fmt.Sprintf("%d → %d Len=%d", uint16(u.SrcPort), uint16(u.DstPort), payloadLen)
}

// arpOperations names the ARP operations other than request and reply, as IANA lists them.
var arpOperations = map[uint16]string{
	3: "reverse request", 4: "reverse reply", 8: "inverse request", 9: "inverse reply",
}

// arpInfo describes an ARP message: who a request asks for, and who answers in a reply.
func arpInfo(a *layers.ARP) string {
	sender, target := arpAddr(a.Protocol, a.SourceProtAddress), arpAddr(a.Protocol, a.DstProtAddress)
	switch a.Operation {
	case 1:
		return fmt.Sprintf("Who has %s? Tell %s", target, sender)
	case 2:
		return fmt.Sprintf("%s is at %s", sender, net.HardwareAddr(a.SourceHwAddress))
	}
	if name, ok := arpOperations[a.Operation]; ok {
		return "ARP " + name
	}
	return fmt.Sprintf("Unknown ARP opcode 0x%04x", a.Operation)
}

// be8, be16 and be32 read big-endian numbers, returning 0 from data that is too short.
func be8(b []byte) uint16 {
	if len(b) == 0 {
		return 0
	}
	return uint16(b[0])
}

func be16(b []byte) uint16 {
	if len(b) < 2 {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func be32(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}
