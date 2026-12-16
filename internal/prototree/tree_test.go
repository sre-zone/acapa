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
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

var captured = time.Date(2026, 7, 29, 11, 58, 42, 123456789, time.UTC)

func frameOf(data []byte) model.Frame {
	return model.Frame{Seq: 7, Timestamp: captured, CapLen: len(data), WireLen: len(data)}
}

func decode(data []byte, linkType layers.LinkType) []gopacket.Layer {
	return ApplicationLayers(gopacket.NewPacket(data, linkType, gopacket.DecodeOptions{NoCopy: true, DecodeStreamsAsDatagrams: true}).Layers())
}

// outline lists the layer nodes of a tree, skipping the frame's own fields and notices, as abbr@offset+length.
func outline(root *model.Node) []string {
	var out []string
	for _, n := range root.Children {
		if n.Abbr != "" {
			out = append(out, fmt.Sprintf("%s@%d+%d", n.Abbr, n.Offset, n.Length))
		}
	}
	return out
}

// field returns the first node with the given field identifier.
func field(root *model.Node, name string) *model.Node {
	if root.Field == name {
		return root
	}
	for _, c := range root.Children {
		if n := field(c, name); n != nil {
			return n
		}
	}
	return nil
}

func TestBuildTCPPacket(t *testing.T) {
	data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!")))
	root := Build(data, frameOf(data), decode(data, layers.LinkTypeEthernet), nil)

	if root.Name != "Frame" || root.Abbr != "frame" || root.Offset != 0 || root.Length != 0 || len(root.Children) != 8 {
		t.Fatalf("root = %s %s@%d+%d with %d children; want Frame frame@0+0 with 8 children", root.Name, root.Abbr, root.Offset, root.Length, len(root.Children))
	}
	wantHead := `[{"name":"Frame Number","show":"Frame Number: 7","field":"frame.number","value":"7","offset":0,"length":0},` +
		`{"name":"Arrival Time","show":"Arrival Time: 2026-07-29T11:58:42.123456789Z","field":"frame.time","value":"2026-07-29T11:58:42.123456789Z","offset":0,"length":0},` +
		`{"name":"Frame Length","show":"Frame Length: 60","field":"frame.len","value":"60","offset":0,"length":0},` +
		`{"name":"Capture Length","show":"Capture Length: 60","field":"frame.cap_len","value":"60","offset":0,"length":0}]`
	if got := marshal(t, root.Children[:4]); got != wantHead {
		t.Errorf("frame fields\n got %s\nwant %s", got, wantHead)
	}
	if got, want := strings.Join(outline(root), " "), "eth@0+14 ipv4@14+20 tcp@34+20 data@54+6"; got != want {
		t.Errorf("layer nodes = %s, want %s", got, want)
	}
	// A layer with a decoder of its own gives every field its bytes.
	for _, c := range []struct {
		field        string
		offset, size int
	}{{"eth.dst", 0, 6}, {"eth.src", 6, 6}, {"eth.type", 12, 2}} {
		if n := field(root, c.field); n == nil || n.Offset != c.offset || n.Length != c.size {
			t.Errorf("field %s = %+v, want the byte range %d+%d", c.field, n, c.offset, c.size)
		}
	}
	for i, c := range []struct{ abbr, name string }{
		{"eth", "Ethernet II"},
		{"ipv4", "Internet Protocol Version 4"},
		{"tcp", "Transmission Control Protocol"},
		{"data", "Data"},
	} {
		found := root.Children[4+i]
		if found.Abbr != c.abbr {
			t.Errorf("layer node %d = %q, want %q", i, found.Abbr, c.abbr)
			continue
		}
		if found == nil || found.Name != c.name {
			t.Errorf("no node %q named %q", c.abbr, c.name)
		}
	}
}

func TestGenericFieldsOfLayersWithoutADecoder(t *testing.T) {
	data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 123), gopacket.Payload(make([]byte, 48)))
	ntp := nodeWithAbbr(Build(data, frameOf(data), decode(data, layers.LinkTypeEthernet), nil), "ntp", 0)
	if ntp == nil || len(ntp.Children) == 0 {
		t.Fatalf("no NTP node with generic fields: %+v", ntp)
	}
	for _, c := range ntp.Children {
		if !strings.HasPrefix(c.Field, "ntp.") || c.Offset != 0 || c.Length != 0 || c.Show != c.Name+": "+c.Value {
			t.Errorf("generic field = %+v", c)
		}
	}
}

func TestBuildLayersGopacketCannotDecode(t *testing.T) {
	garbage := testpackets.Build(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(443, 40000), gopacket.Payload([]byte("hello")))
	truncatedIP := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(1, 2))[:18]
	shortTCP := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), gopacket.Payload(make([]byte, 6)))
	arpWithPadding := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest())
	unknownEtherType := testpackets.Build(testpackets.Ethernet(layers.EthernetType(0x88b5)), gopacket.Payload([]byte{1, 2, 3, 4}))
	cases := []struct {
		name  string
		data  []byte
		link  layers.LinkType
		want  string
		error string
	}{
		{"TCP payload that is not DNS", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 53), gopacket.Payload([]byte("hello"))), layers.LinkTypeEthernet, "eth@0+14 ipv4@14+20 tcp@34+20 malformed@54+6", "DNS packet too short"},
		{"TCP payload that is not TLS", testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(443, 40000), gopacket.Payload([]byte("hello"))), layers.LinkTypeEthernet, "eth@0+14 ipv4@14+20 tcp@34+20 tls@54+5 data@59+1", ""},
		{"IPv4 header cut short", truncatedIP, layers.LinkTypeEthernet, "eth@0+14 ipv4@14+0 malformed@14+4", "Invalid ip4 header"},
		{"TCP header shorter than 20 bytes", shortTCP, layers.LinkTypeEthernet, "eth@0+14 ipv4@14+20 tcp@34+0 malformed@34+26", "Invalid TCP header"},
		{"ARP frame padded to 60 bytes", arpWithPadding, layers.LinkTypeEthernet, "eth@0+14 arp@14+28 data@42+18", ""},
		{"Ethernet type without a decoder", unknownEtherType, layers.LinkTypeEthernet, "eth@0+14 malformed@14+46", "Unable to decode EthernetType"},
		{"frame shorter than an Ethernet header", []byte{1, 2, 3}, layers.LinkTypeEthernet, "malformed@0+3", "Ethernet packet too small"},
		{"link type without a decoder", garbage, layers.LinkType(999), "malformed@0+45", "Unable to decode LinkType 999"},
		{"802.11 beacon with information elements", testpackets.Beacon(), layers.LinkType(127),
			"radiotap@0+8 wlan@8+24 dot11mgmtbeacon@32+26 dot11informationelement@44+5 dot11informationelement@49+6 dot11informationelement@55+3", ""},
		{"802.11 beacon captured without radiotap", testpackets.Beacon()[8:], layers.LinkType(105),
			"wlan@0+24 dot11mgmtbeacon@24+22 dot11informationelement@36+5 malformed@41+9", ""},
	}
	for _, c := range cases {
		root := Build(c.data, frameOf(c.data), decode(c.data, c.link), nil)
		if got, want := strings.Join(outline(root), " "), c.want; got != want {
			t.Errorf("%s: layer nodes = %s, want %s", c.name, got, want)
			continue
		}
		last := root.Children[len(root.Children)-1]
		if last.Abbr != "malformed" && c.error != "" {
			t.Errorf("%s: last node = %q, want a malformed node", c.name, last.Abbr)
		}
		if c.error != "" && !strings.Contains(last.Show, c.error) {
			t.Errorf("%s: malformed node says %q, want it to mention %q", c.name, last.Show, c.error)
		}
		for _, n := range root.Children {
			if n.Abbr != "" && (n.Offset < 0 || n.Offset+n.Length > len(c.data)) {
				t.Errorf("%s: node %s covers %d+%d of a %d-byte frame", c.name, n.Abbr, n.Offset, n.Length, len(c.data))
			}
			if n.Length == 0 && len(n.Children) > 0 {
				t.Errorf("%s: node %s covers no bytes yet lists %d fields, which would all be zero", c.name, n.Abbr, len(n.Children))
			}
		}
	}
}

func TestBuildTruncatedFrame(t *testing.T) {
	data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!")))
	frame := model.Frame{Seq: 7, Timestamp: captured, CapLen: 40, WireLen: 60}
	root := Build(data[:40], frame, decode(data[:40], layers.LinkTypeEthernet), nil)

	if n := field(root, "frame.len"); n == nil || n.Value != "60" {
		t.Errorf("frame.len = %+v, want 60", n)
	}
	if n := field(root, "frame.cap_len"); n == nil || n.Value != "40" {
		t.Errorf("frame.cap_len = %+v, want 40", n)
	}
	var notice *model.Node
	for _, n := range root.Children {
		if n.Name == "Packet is truncated" {
			notice = n
		}
	}
	if notice == nil || notice.Show != "Packet is truncated" || notice.Field != "" {
		t.Errorf("truncation notice = %+v, want the node Packet is truncated without a field identifier", notice)
	}
	if got, want := strings.Join(outline(root), " "), "eth@0+14 ipv4@14+20 tcp@34+0 malformed@34+6"; got != want {
		t.Errorf("layer nodes = %s, want %s", got, want)
	}
}

func TestBuildWithoutLayers(t *testing.T) {
	root := Build(nil, model.Frame{Seq: 1}, nil, nil)
	if root.Name != "Frame" || len(root.Children) != 4 {
		t.Errorf("tree of an undecoded frame = %s with %d children, want Frame with only its 4 fields", root.Name, len(root.Children))
	}
}

func TestUnknownAndMalformed(t *testing.T) {
	data := []byte{1, 2, 3, 4, 5}
	unknown := Unknown(data, frameOf(data), "LinkType 999")
	want := &model.Node{Name: "LinkType 999", Abbr: "raw", Show: "Unsupported link type", Offset: 0, Length: 5}
	if got := unknown.Children[4]; marshal(t, got) != marshal(t, want) {
		t.Errorf("unknown link type node = %s, want %s", marshal(t, got), marshal(t, want))
	}
	malformed := Malformed(data, frameOf(data), "decoder panicked")
	want = &model.Node{Name: "Malformed Packet", Abbr: "malformed", Show: "Malformed Packet: decoder panicked", Offset: 0, Length: 5}
	if got := malformed.Children[4]; marshal(t, got) != marshal(t, want) {
		t.Errorf("malformed node = %s, want %s", marshal(t, got), marshal(t, want))
	}
}
