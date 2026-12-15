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
	"fmt"
	"net"
	"strings"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

func init() {
	decoders[layers.LayerTypeIPv4] = decodeIPv4
}

// ipProtocols names the IP protocol numbers that come up in the captures this tree decodes.
var ipProtocols = map[uint8]string{
	0: "HOPOPT", 1: "ICMP", 2: "IGMP", 4: "IPv4", 6: "TCP", 17: "UDP", 41: "IPv6", 43: "IPv6-Route", 44: "IPv6-Frag",
	46: "RSVP", 47: "GRE", 50: "ESP", 51: "AH", 58: "IPv6-ICMP", 59: "IPv6-NoNxt", 60: "IPv6-Opts", 89: "OSPFIGP",
	94: "IPIP", 97: "ETHERIP", 103: "PIM", 112: "VRRP", 115: "L2TP", 132: "SCTP", 135: "Mobility Header", 136: "UDPLite",
	137: "MPLS-in-IP", 139: "HIP", 140: "Shim6",
}

// ipOptionNames is Wireshark's value table for the number of an IPv4 option.
var ipOptionNames = map[uint8]string{
	0: "End of Option List (EOL)", 1: "No-Operation (NOP)",
	2: "Security", 3: "Loose source route", 4: "Time stamp", 5: "Extended security",
	6: "Commercial IP security option", 7: "Record route", 8: "Stream identifier", 9: "Strict source route",
	11: "MTU probe", 12: "MTU Reply", 18: "Traceroute", 20: "Router Alert", 25: "Quick-Start", 26: "Cilium DSR",
}

var ipOptionClasses = [4]string{"Control", "Reserved for future use", "Debugging and measurement", "Reserved for future use"}

// ipv4Flags are the flag bits of an IPv4 header, the one at bit 15 of the flags-and-offset word first.
var ipv4Flags = []struct {
	bit  uint8
	name string
	id   string
}{{4, "Reserved bit", "ip.flags.rb"}, {2, "Don't fragment", "ip.flags.df"}, {1, "More fragments", "ip.flags.mf"}}

var dscpNames = map[uint8]string{
	0: "Default", 1: "Lower Effort", 8: "Class Selector 1", 10: "Assured Forwarding 11", 12: "Assured Forwarding 12",
	14: "Assured Forwarding 13", 16: "Class Selector 2", 18: "Assured Forwarding 21", 20: "Assured Forwarding 22",
	22: "Assured Forwarding 23", 24: "Class Selector 3", 26: "Assured Forwarding 31", 28: "Assured Forwarding 32",
	30: "Assured Forwarding 33", 32: "Class Selector 4", 34: "Assured Forwarding 41", 36: "Assured Forwarding 42",
	38: "Assured Forwarding 43", 40: "Class Selector 5", 44: "Voice Admit", 46: "Expedited Forwarding", 48: "Class Selector 6",
	56: "Class Selector 7",
}

var dscpShortNames = map[uint8]string{
	0: "CS0", 1: "LE", 8: "CS1", 10: "AF11", 12: "AF12", 14: "AF13", 16: "CS2", 18: "AF21", 20: "AF22", 22: "AF23",
	24: "CS3", 26: "AF31", 28: "AF32", 30: "AF33", 32: "CS4", 34: "AF41", 36: "AF42", 38: "AF43", 40: "CS5",
	44: "VOICE-ADMIT", 46: "EF", 48: "CS6", 56: "CS7",
}

var ecnNames = map[uint8]string{
	0: "Not ECN-Capable Transport", 1: "ECN-Capable Transport codepoint '01'",
	2: "ECN-Capable Transport codepoint '10'", 3: "Congestion Experienced",
}

var ecnShortNames = [4]string{"Not-ECT", "ECT(1)", "ECT(0)", "CE"}

// dsShow is the "(DSCP: …, ECN: …)" Wireshark appends to a differentiated services field.
func dsShow(dscp, ecn uint8) string {
	short, ok := dscpShortNames[dscp]
	if !ok {
		short = "Unknown"
	}
	return " (DSCP: " + short + ", ECN: " + ecnShortNames[ecn] + ")"
}

func decodeIPv4(b *builder) {
	ipv4Fields(b, b.node)
}

// ipv4Fields adds the fields of an IPv4 header that starts where b starts. The ICMP decoders use it for the header
// an error message carries inside it.
func ipv4Fields(b *builder, n *model.Node) {
	if !b.has(0, 20) {
		return
	}
	ihl := int(b.u8(0) & 0x0f)
	if ihl < 5 {
		b.fail(0, "header length %d words is below the minimum of 5", ihl)
		return
	}
	version := b.u8(0) >> 4
	b.field(n, 0, 1, "Version", "ip.version", dec(version), dec(version))
	b.field(n, 0, 1, "Header Length", "ip.hdr_len", dec(ihl*4), fmt.Sprintf("%d bytes (%d)", ihl*4, ihl))
	ds := b.u8(1)
	f := b.field(n, 1, 1, "Differentiated Services Field", "ip.dsfield", hexOf(ds, 2), hexOf(ds, 2)+dsShow(ds>>2, ds&0x03))
	dscp, ecn := ds>>2, ds&0x03
	b.field(f, 1, 1, "Differentiated Services Codepoint", "ip.dsfield.dscp", dec(dscp), named(dscpNames, dscp, dec(dscp)))
	b.field(f, 1, 1, "Explicit Congestion Notification", "ip.dsfield.ecn", dec(ecn), named(ecnNames, ecn, dec(ecn)))
	b.field(n, 2, 2, "Total Length", "ip.len", dec(b.u16(2)), dec(b.u16(2)))
	id := b.u16(4)
	b.field(n, 4, 2, "Identification", "ip.id", hexOf(id, 4), hexOf(id, 4)+" ("+dec(id)+")")
	// Wireshark lists the flags that are set only.
	flags := b.u8(6) >> 5
	var set []string
	for _, flag := range ipv4Flags {
		if flags&flag.bit != 0 {
			set = append(set, flag.name)
		}
	}
	show := hexOf(flags, 2)
	if len(set) > 0 {
		show += ", " + strings.Join(set, ", ")
	}
	f = b.field(n, 6, 1, "Flags", "ip.flags", hexOf(flags, 2), show)
	for _, flag := range ipv4Flags {
		if flags&flag.bit != 0 {
			b.field(f, 6, 1, flag.name, flag.id, "1", "Set")
		}
	}
	offset := b.u16(6) & 0x1fff
	// The field counts 8-byte blocks; Wireshark's line is in bytes.
	b.field(n, 6, 2, "Fragment Offset", "ip.frag_offset", dec(offset), dec(offset*8))
	b.field(n, 8, 1, "Time to Live", "ip.ttl", dec(b.u8(8)), dec(b.u8(8)))
	protocol := b.u8(9)
	b.field(n, 9, 1, "Protocol", "ip.proto", dec(protocol), named(ipProtocols, protocol, dec(protocol)))
	b.field(n, 10, 2, "Header Checksum", "ip.checksum", hexOf(b.u16(10), 4), hexOf(b.u16(10), 4))
	b.field(n, 12, 4, "Source Address", "ip.src", net.IP(b.buf[12:16]).String(), net.IP(b.buf[12:16]).String())
	b.field(n, 16, 4, "Destination Address", "ip.dst", net.IP(b.buf[16:20]).String(), net.IP(b.buf[16:20]).String())
	if ihl > 5 {
		ipv4Options(b, n, min(ihl*4, len(b.buf)), ihl*4)
	}
	// A capture that ends inside the header keeps the fields that fit; the rest is reported as unread.
	b.has(len(b.buf), max(ihl*4-len(b.buf), 0))
}

// ipv4Options adds the options between the end of the fixed header and at, the end of the captured header; the Options
// node covers what the header claims, which a cut capture can fall short of.
func ipv4Options(b *builder, n *model.Node, end, claimed int) {
	options := b.group(n, 20, claimed-20, "Options", fmt.Sprintf("(%d bytes)", claimed-20))
	var listed []string
	for at := 20; at < end; {
		kind := b.u8(at)
		if kind == 0 || kind == 1 {
			o := b.group(options, at, 1, ipv4OptionName(kind), "")
			ipv4OptionType(b, o, at, kind)
			if kind == 0 {
				break
			}
			at++
			continue
		}
		length := int(b.u8(at + 1))
		if length < 2 || at+length > end {
			b.fail(at, "option %d is %d bytes long, which does not fit into the %d bytes left", kind, length, end-at)
			break
		}
		o := b.group(options, at, length, ipv4OptionName(kind), fmt.Sprintf("(%d bytes)", length))
		ipv4OptionType(b, o, at, kind)
		b.field(o, at+1, 1, "Length", "ip.opt.len", dec(length), dec(length))
		if kind == 20 && length >= 4 {
			alert := b.u16(at + 2)
			b.field(o, at+2, 2, "Router Alert", "ip.opt.ra", dec(alert), ipv4RouterAlert(alert))
		} else if length > 2 {
			data := b.buf[at+2 : at+length]
			b.field(o, at+2, length-2, "Data", "ip.opt.data", colonHex(data), colonHex(data))
		}
		if _, known := ipOptionNames[kind]; known {
			listed = append(listed, o.Name)
		}
		at += length
	}
	if len(listed) > 0 {
		options.Show += ", " + strings.Join(listed, ", ")
	}
}

// ipv4OptionName is the line Wireshark gives an option: its name, or a notice that it is unknown.
func ipv4OptionName(kind uint8) string {
	switch kind {
	case 0:
		return "End of Options List (EOL)"
	case 1:
		return "No Operation (NOP)"
	}
	if name, ok := ipOptionNames[kind]; ok {
		return name
	}
	return fmt.Sprintf("Unknown (0x%02x)", kind)
}

// ipv4OptionType adds the Type byte of the option at at with the three parts Wireshark splits it into.
func ipv4OptionType(b *builder, o *model.Node, at int, kind uint8) {
	t := b.field(o, at, 1, "Type", "ip.opt.type", dec(kind), dec(kind))
	b.field(t, at, 1, "Copy on fragmentation", "ip.opt.type.copy", bit(kind&0x80 != 0), yesNo(kind&0x80 != 0))
	class := kind >> 5 & 3
	b.field(t, at, 1, "Class", "ip.opt.type.class", dec(class), ipOptionClasses[class]+" ("+dec(class)+")")
	number := kind & 0x1f
	b.field(t, at, 1, "Number", "ip.opt.type.number", dec(number), named(ipOptionNames, number, dec(number)))
}

// ipv4RouterAlert shows the value of a Router Alert option the way Wireshark's range table does.
func ipv4RouterAlert(v uint16) string {
	if v == 0 {
		return "Router shall examine packet (0)"
	}
	return "Reserved (" + dec(v) + ")"
}
