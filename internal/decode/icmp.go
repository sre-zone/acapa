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
)

// icmpv4Types names the ICMPv4 types the way Wireshark does. Echoes are described separately.
var icmpv4Types = map[uint8]string{
	3: "Destination unreachable", 4: "Source quench (flow control)", 5: "Redirect", 6: "Alternate host address",
	9: "Router advertisement", 10: "Router solicitation", 11: "Time-to-live exceeded", 12: "Parameter problem",
	13: "Timestamp request", 14: "Timestamp reply", 15: "Information request", 16: "Information reply",
	17: "Address mask request", 18: "Address mask reply",
}

// icmpv4Codes names the codes of the ICMPv4 types that carry one.
var icmpv4Codes = map[uint8]map[uint8]string{
	3: {0: "Network unreachable", 1: "Host unreachable", 2: "Protocol unreachable", 3: "Port unreachable",
		4: "Fragmentation needed", 5: "Source route failed", 6: "Destination network unknown",
		7: "Destination host unknown", 8: "Source host isolated", 9: "Network administratively prohibited",
		10: "Host administratively prohibited", 11: "Network unreachable for TOS", 12: "Host unreachable for TOS",
		13: "Communication administratively filtered", 14: "Host precedence violation", 15: "Precedence cutoff in effect"},
	5:  {0: "Redirect for network", 1: "Redirect for host", 2: "Redirect for TOS and network", 3: "Redirect for TOS and host"},
	11: {0: "Time to live exceeded in transit", 1: "Fragment reassembly time exceeded"},
	12: {0: "Pointer indicates the error", 1: "Required option missing", 2: "Bad length"},
}

// icmpv6Types names the ICMPv6 types the way Wireshark does.
var icmpv6Types = map[uint8]string{
	1: "Destination Unreachable", 2: "Packet Too Big", 3: "Time Exceeded", 4: "Parameter Problem",
	128: "Echo (ping) request", 129: "Echo (ping) reply", 130: "Multicast Listener Query", 131: "Multicast Listener Report",
	132: "Multicast Listener Done", 133: "Router Solicitation", 134: "Router Advertisement", 135: "Neighbor Solicitation",
	136: "Neighbor Advertisement", 137: "Redirect", 138: "Router Renumbering", 139: "Node Information Query",
	140: "Node Information Reply", 141: "Inverse Neighbor Discovery Solicitation",
	142: "Inverse Neighbor Discovery Advertisement", 143: "Multicast Listener Report Message v2",
}

// icmpv6Codes names the codes of the ICMPv6 types that carry one.
var icmpv6Codes = map[uint8]map[uint8]string{
	1: {0: "No route to destination", 1: "Administratively prohibited", 2: "Beyond scope of source address",
		3: "Address unreachable", 4: "Port unreachable", 5: "Source address failed ingress/egress policy",
		6: "Reject route to destination", 7: "Error in Source Routing Header"},
	3: {0: "Hop limit exceeded in transit", 1: "Fragment reassembly time exceeded"},
	4: {0: "Erroneous header field encountered", 1: "Unrecognized Next Header type encountered",
		2: "Unrecognized IPv6 option encountered"},
}

// icmpv4Info describes an ICMPv4 message. An echo also names its id, its sequence and the TTL it arrived with.
func icmpv4Info(i *layers.ICMPv4, ttl int) string {
	typ, code := i.TypeCode.Type(), i.TypeCode.Code()
	if typ == 8 || typ == 0 {
		kind := "request"
		if typ == 0 {
			kind = "reply"
		}
		return fmt.Sprintf("Echo (ping) %s id=0x%04x seq=%d (ttl=%d)", kind, i.Id, i.Seq, ttl)
	}
	return icmpInfo(icmpv4Types, icmpv4Codes, typ, code)
}

// icmpv6Info describes an ICMPv6 message. gopacket decodes the body of an echo into the layer that follows the ICMPv6 header.
func icmpv6Info(i *layers.ICMPv6, body gopacket.Layer, hopLimit int) string {
	typ, code := i.TypeCode.Type(), i.TypeCode.Code()
	if echo, ok := body.(*layers.ICMPv6Echo); ok {
		kind := "reply"
		if typ == 128 {
			kind = "request"
		}
		return fmt.Sprintf("Echo (ping) %s id=0x%04x seq=%d (hop limit=%d)", kind, echo.Identifier, echo.SeqNumber, hopLimit)
	}
	return icmpInfo(icmpv6Types, icmpv6Codes, typ, code)
}

// icmpInfo names a message by type and, when the type has codes and this one is known, by code.
func icmpInfo(types map[uint8]string, codes map[uint8]map[uint8]string, typ, code uint8) string {
	name, known := types[typ]
	if !known {
		return fmt.Sprintf("Type %d (Code: %d)", typ, code)
	}
	if meaning, ok := codes[typ][code]; ok {
		return name + " (" + meaning + ")"
	}
	if code != 0 {
		return fmt.Sprintf("%s (Code: %d)", name, code)
	}
	return name
}

// hopLimit is the TTL of the outermost IPv4 header, or the hop limit of the outermost IPv6 one.
func hopLimit(ip4 *layers.IPv4, ip6 *layers.IPv6) int {
	switch {
	case ip4 != nil:
		return int(ip4.TTL)
	case ip6 != nil:
		return int(ip6.HopLimit)
	}
	return 0
}
