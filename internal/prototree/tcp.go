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
	"strings"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

func init() {
	decoders[layers.LayerTypeTCP] = decodeTCP
}

// tcpOptionKinds is Wireshark's value table for the kind byte of a TCP option.
var tcpOptionKinds = map[uint8]string{
	0: "End of Option List", 1: "No-Operation", 2: "Maximum Segment Size", 3: "Window Scale", 4: "SACK Permitted",
	5: "SACK", 6: "Echo", 7: "Echo Reply", 8: "Time Stamp Option", 14: "TCP Alternate Checksum Request",
	15: "TCP Alternate Checksum Data", 18: "Trailer Checksum Option", 19: "MD5 Signature Option", 27: "Quick-Start Response",
	28: "User Timeout Option", 29: "The TCP Authentication Option", 30: "Multipath TCP", 34: "TCP Fast Open Cookie",
	172: "Accurate ECN Order 0", 174: "Accurate ECN Order 1", 253: "RFC3692-style Experiment 1", 254: "RFC3692-style Experiment 2",
}

func decodeTCP(b *builder) {
	if !b.has(0, 20) {
		return
	}
	n := b.node
	src, dst := b.u16(0), b.u16(2)
	b.field(n, 0, 2, "Source Port", "tcp.srcport", dec(src), dec(src))
	b.field(n, 2, 2, "Destination Port", "tcp.dstport", dec(dst), dec(dst))
	// Sequence and acknowledgment numbers are absolute: relative ones need the stream's first segment.
	seq := b.u32(4)
	b.field(n, 4, 4, "Sequence Number", "tcp.seq", dec(seq), dec(seq))
	b.field(n, 4, 4, "Sequence Number (raw)", "tcp.seq_raw", dec(seq), dec(seq))
	ack := b.u32(8)
	b.field(n, 8, 4, "Acknowledgment Number", "tcp.ack", dec(ack), dec(ack))
	b.field(n, 8, 4, "Acknowledgment number (raw)", "tcp.ack_raw", dec(ack), dec(ack))
	hlen := int(b.u8(12) >> 4)
	if hlen < 5 {
		b.fail(12, "data offset %d words is below the minimum of 5", hlen)
		return
	}
	b.field(n, 12, 1, "Header Length", "tcp.hdr_len", dec(hlen*4), fmt.Sprintf("%d bytes (%d)", hlen*4, hlen))
	flags := b.u16(12) & 0x0fff
	f := b.field(n, 12, 2, "Flags", "tcp.flags", hexOf(flags, 3), fmt.Sprintf("0x%03x (%s)", flags, tcpFlagNames(flags)))
	b.field(f, 12, 1, "Reserved", "tcp.flags.res", bit(flags&0x0e00 != 0), setOrNot(flags&0x0e00 != 0))
	b.field(f, 12, 1, "Accurate ECN", "tcp.flags.ae", bit(flags&0x0100 != 0), setOrNot(flags&0x0100 != 0))
	b.field(f, 13, 1, "Congestion Window Reduced", "tcp.flags.cwr", bit(flags&0x0080 != 0), setOrNot(flags&0x0080 != 0))
	b.field(f, 13, 1, "ECN-Echo", "tcp.flags.ece", bit(flags&0x0040 != 0), setOrNot(flags&0x0040 != 0))
	b.field(f, 13, 1, "Urgent", "tcp.flags.urg", bit(flags&0x0020 != 0), setOrNot(flags&0x0020 != 0))
	b.field(f, 13, 1, "Acknowledgment", "tcp.flags.ack", bit(flags&0x0010 != 0), setOrNot(flags&0x0010 != 0))
	b.field(f, 13, 1, "Push", "tcp.flags.push", bit(flags&0x0008 != 0), setOrNot(flags&0x0008 != 0))
	b.field(f, 13, 1, "Reset", "tcp.flags.reset", bit(flags&0x0004 != 0), setOrNot(flags&0x0004 != 0))
	b.field(f, 13, 1, "Syn", "tcp.flags.syn", bit(flags&0x0002 != 0), setOrNot(flags&0x0002 != 0))
	b.field(f, 13, 1, "Fin", "tcp.flags.fin", bit(flags&0x0001 != 0), setOrNot(flags&0x0001 != 0))
	window := b.u16(14)
	b.field(n, 14, 2, "Window", "tcp.window_size_value", dec(window), dec(window))
	checksum := b.u16(16)
	b.field(n, 16, 2, "Checksum", "tcp.checksum", hexOf(checksum, 4), hexOf(checksum, 4))
	urgent := b.u16(18)
	b.field(n, 18, 2, "Urgent Pointer", "tcp.urgent_pointer", dec(urgent), dec(urgent))
	if hlen > 5 {
		tcpOptions(b, n, hlen)
	}
}

// tcpFlagNames joins the names of the set flag bits the way Wireshark's Flags item does.
func tcpFlagNames(flags uint16) string {
	var set []string
	for _, f := range []struct {
		mask uint16
		name string
	}{{0x0001, "FIN"}, {0x0002, "SYN"}, {0x0004, "RST"}, {0x0008, "PSH"}, {0x0010, "ACK"}, {0x0020, "URG"},
		{0x0040, "ECE"}, {0x0080, "CWR"}, {0x0100, "AE"}} {
		if flags&f.mask != 0 {
			set = append(set, f.name)
		}
	}
	if flags&0x0e00 != 0 {
		set = append(set, "Reserved")
	}
	if len(set) == 0 {
		return "<None>"
	}
	return strings.Join(set, ", ")
}

// tcpOptions adds the options of a header that claims hlen words; a capture cut inside them ends the list early.
func tcpOptions(b *builder, n *model.Node, hlen int) {
	end := min(hlen*4, len(b.buf))
	options := b.group(n, 20, hlen*4-20, "Options", fmt.Sprintf("(%d bytes)", hlen*4-20))
	var names []string
	eol := false
	for at := 20; at < end; {
		kind := b.u8(at)
		// Only zero padding may follow the end of the option list; every zero byte shows as an EOL option.
		if eol && kind != 0 {
			b.fail(at, "byte 0x%02x after the end of the option list is not padding", kind)
			break
		}
		if kind == 0 {
			eol = true
			o := b.group(options, at, 1, "End of Option List (EOL)", "")
			b.field(o, at, 1, "Kind", "tcp.option_kind", dec(kind), named(tcpOptionKinds, kind, dec(kind)))
			names = append(names, o.Name)
			at++
			continue
		}
		if kind == 1 {
			o := b.group(options, at, 1, "No-Operation (NOP)", "")
			b.field(o, at, 1, "Kind", "tcp.option_kind", dec(kind), named(tcpOptionKinds, kind, dec(kind)))
			names = append(names, o.Name)
			at++
			continue
		}
		length := int(b.u8(at + 1))
		if length < 2 || at+length > end {
			b.fail(at, "option %d is %d bytes long, which does not fit into the %d bytes left", kind, length, end-at)
			break
		}
		names = append(names, tcpOption(b, options, at, length, kind))
		at += length
	}
	if end < hlen*4 {
		b.fail(end, "the header claims %d more option byte(s) than the capture holds", hlen*4-end)
	}
	if len(names) > 0 {
		options.Show = fmt.Sprintf("Options: (%d bytes), %s", hlen*4-20, strings.Join(names, ", "))
	}
}

// tcpOption adds one option: the kinds Wireshark dissects with their own fields, a named one for the kinds it only
// registers, or Unknown for the rest. It returns the option's name, which the list of options shows too.
func tcpOption(b *builder, options *model.Node, at, length int, kind uint8) string {
	switch kind {
	case 2:
		mss := ""
		if length == 4 {
			mss = fmt.Sprintf("%d bytes", b.u16(at+2))
		}
		o := b.group(options, at, length, "Maximum segment size", mss)
		tcpOptionHead(b, o, at, length, kind)
		if length == 4 {
			v := b.u16(at + 2)
			b.field(o, at+2, 2, "MSS Value", "tcp.options.mss_val", dec(v), dec(v))
		}
		return o.Name
	case 3:
		show, shift := "", 0
		if length == 3 {
			shift = int(b.u8(at + 2))
			// RFC 1323: a shift count above 14 is used as 14.
			show = fmt.Sprintf("%d (multiply by %d)", shift, 1<<min(shift, 14))
		}
		o := b.group(options, at, length, "Window scale", show)
		tcpOptionHead(b, o, at, length, kind)
		if length == 3 {
			b.field(o, at+2, 1, "Shift count", "tcp.options.wscale.shift", dec(shift), dec(shift))
		}
		return o.Name
	case 4:
		o := b.group(options, at, length, "SACK permitted", "")
		tcpOptionHead(b, o, at, length, kind)
		return o.Name
	case 5:
		return tcpSACK(b, options, at, length, kind)
	case 8:
		show, tsval, tsecr := "", uint32(0), uint32(0)
		if length == 10 {
			tsval, tsecr = b.u32(at+2), b.u32(at+6)
			show = fmt.Sprintf("TSval %d, TSecr %d", tsval, tsecr)
		}
		o := b.group(options, at, length, "Timestamps", show)
		tcpOptionHead(b, o, at, length, kind)
		if length == 10 {
			b.field(o, at+2, 4, "Timestamp value", "tcp.options.timestamp.tsval", dec(tsval), dec(tsval))
			b.field(o, at+6, 4, "Timestamp echo reply", "tcp.options.timestamp.tsecr", dec(tsecr), dec(tsecr))
		}
		return o.Name
	case 34:
		o := b.group(options, at, length, "TCP Fast Open", "")
		tcpOptionHead(b, o, at, length, kind)
		if length == 2 {
			b.group(o, at, 2, "Fast Open Cookie Request", "")
		} else if length > 2 {
			cookie := colonHex(b.bytes(at+2, length-2))
			b.field(o, at+2, length-2, "Fast Open Cookie", "tcp.options.tfo.cookie", cookie, cookie)
		}
		return o.Name
	}
	name, ok := tcpOptionKinds[kind]
	if !ok {
		name = fmt.Sprintf("Unknown (0x%02x)", kind)
	}
	o := b.group(options, at, length, name, "")
	tcpOptionHead(b, o, at, length, kind)
	if length > 2 {
		payload := b.bytes(at+2, length-2)
		b.field(o, at+2, length-2, "Payload", "tcp.options.unknown.payload", dec(len(payload)), fmt.Sprintf("%d bytes", len(payload)))
	}
	return o.Name
}

// tcpSACK adds a SACK option with one left and right edge pair per acknowledged block.
func tcpSACK(b *builder, options *model.Node, at, length int, kind uint8) string {
	var edges []uint32
	var ranges []string
	for p := at + 2; p+8 <= at+length; p += 8 {
		left, right := b.u32(p), b.u32(p+4)
		edges = append(edges, left, right)
		ranges = append(ranges, fmt.Sprintf("%d-%d", left, right))
	}
	o := b.group(options, at, length, "SACK", "")
	if len(ranges) > 0 {
		o.Show = "SACK " + strings.Join(ranges, " ")
	}
	tcpOptionHead(b, o, at, length, kind)
	for i := 0; i+1 < len(edges); i += 2 {
		b.field(o, at+2+i*4, 4, "TCP SACK Left Edge", "tcp.options.sack_le", dec(edges[i]), "left edge = "+dec(edges[i]))
		b.field(o, at+2+(i+1)*4, 4, "TCP SACK Right Edge", "tcp.options.sack_re", dec(edges[i+1]), "right edge = "+dec(edges[i+1]))
	}
	if (length-2)%8 != 0 {
		b.fail(at, "SACK option of %d bytes does not hold whole blocks", length)
	}
	return o.Name
}

// tcpOptionHead adds the Kind and Length fields that every option with a length byte carries.
func tcpOptionHead(b *builder, o *model.Node, at, length int, kind uint8) {
	b.field(o, at, 1, "Kind", "tcp.option_kind", dec(kind), named(tcpOptionKinds, kind, dec(kind)))
	b.field(o, at+1, 1, "Length", "tcp.option_len", dec(length), dec(length))
}
