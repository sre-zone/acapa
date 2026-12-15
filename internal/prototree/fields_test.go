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
	"encoding/json"
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

type inner struct {
	Count int
	Name  string
}

type sample struct {
	layers.BaseLayer
	Port   uint16
	Off    bool
	IP     net.IP
	MAC    net.HardwareAddr
	Raw    []byte
	Long   []byte
	Opts   []inner
	Ptr    *inner
	Nil    *inner
	When   time.Time
	Empty  string
	hidden int
}

// nodeJSON mirrors model.Node with every field present, so decoded trees compare cleanly.
type nodeJSON struct {
	Name     string     `json:"name"`
	Abbr     string     `json:"abbr"`
	Show     string     `json:"show"`
	Field    string     `json:"field"`
	Value    string     `json:"value"`
	Offset   int        `json:"offset"`
	Length   int        `json:"length"`
	Children []nodeJSON `json:"children"`
}

// L is a leaf node that carries a value.
func L(name, field, value string) nodeJSON {
	return nodeJSON{Name: name, Show: name + ": " + value, Field: field, Value: value}
}

// G is a group node that only holds children.
func G(name, field string, children ...nodeJSON) nodeJSON {
	return nodeJSON{Name: name, Field: field, Children: children}
}

func toJSON(t *testing.T, nodes []*model.Node) []nodeJSON {
	t.Helper()
	raw, err := json.Marshal(nodes)
	if err != nil {
		t.Fatal(err)
	}
	var out []nodeJSON
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestWordsAndSnake(t *testing.T) {
	cases := []struct{ in, words, snake string }{
		{"SrcPort", "Src Port", "src_port"},
		{"DstMAC", "Dst MAC", "dst_mac"},
		{"ARPHardwareType", "ARP Hardware Type", "arp_hardware_type"},
		{"TypeCode", "Type Code", "type_code"},
		{"TTL", "TTL", "ttl"},
		{"IHL", "IHL", "ihl"},
		{"Id", "Id", "id"},
		{"SrcIP", "Src IP", "src_ip"},
		{"DataOffset", "Data Offset", "data_offset"},
		{"HTTPServer", "HTTP Server", "http_server"},
		{"NS", "NS", "ns"},
		{"HopByHop", "Hop By Hop", "hop_by_hop"},
	}
	for _, c := range cases {
		if got := words(c.in); got != c.words {
			t.Errorf("words(%q) = %q, want %q", c.in, got, c.words)
		}
		if got := snake(c.in); got != c.snake {
			t.Errorf("snake(%q) = %q, want %q", c.in, got, c.snake)
		}
	}
}

func TestStructFields(t *testing.T) {
	long := make([]byte, 40)
	for i := range long {
		long[i] = byte(i)
	}
	s := &sample{
		Port: 443,
		Off:  false,
		IP:   net.IP{10, 0, 0, 1},
		MAC:  net.HardwareAddr{0xb8, 0x27, 0xeb, 0x11, 0x22, 0x33},
		Raw:  []byte{0xde, 0xad},
		Long: long,
		Opts: []inner{{1, "a"}, {2, ""}},
		Ptr:  &inner{3, "p"},
		When: time.Date(2026, 7, 29, 11, 58, 42, 0, time.UTC),
	}
	want := []nodeJSON{
		L("Port", "x.port", "443"),
		L("IP", "x.ip", "10.0.0.1"),
		L("MAC", "x.mac", "b8:27:eb:11:22:33"),
		L("Raw", "x.raw", "dead"),
		L("Long", "x.long", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f… (40 bytes)"),
		G("Opts", "x.opts",
			G("Opts [0]", "x.opts.0", L("Count", "x.opts.0.count", "1"), L("Name", "x.opts.0.name", "a")),
			G("Opts [1]", "x.opts.1", L("Count", "x.opts.1.count", "2"))),
		G("Ptr", "x.ptr", L("Count", "x.ptr.count", "3"), L("Name", "x.ptr.name", "p")),
		L("When", "x.when", "2026-07-29T11:58:42Z"),
	}
	if got := toJSON(t, structFields(reflect.ValueOf(s), "x")); !reflect.DeepEqual(got, want) {
		t.Errorf("structFields\n got %s\nwant %s", marshal(t, got), marshal(t, want))
	}
}

func marshal(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestStructFieldsKeepZeroNumbersAndOmitTheRest(t *testing.T) {
	// A zero number can be a real value, so it stays; empty and false fields carry nothing and go.
	want := []nodeJSON{L("Port", "x.port", "0")}
	if got := toJSON(t, structFields(reflect.ValueOf(&sample{}), "x")); !reflect.DeepEqual(got, want) {
		t.Errorf("zero sample\n got %s\nwant %s", marshal(t, got), marshal(t, want))
	}
}

func TestStructFieldsCapLongSlices(t *testing.T) {
	type many struct {
		Items []int
	}
	items := make([]int, maxElements+5)
	for i := range items {
		items[i] = i + 1
	}
	got := toJSON(t, structFields(reflect.ValueOf(&many{Items: items}), "m"))
	if len(got) != 1 || len(got[0].Children) != maxElements+1 {
		t.Fatalf("a slice of %d produced %d top-level nodes and %d children; want 1 node with %d children", len(items), len(got), len(got[0].Children), maxElements+1)
	}
	last := got[0].Children[len(got[0].Children)-1]
	if !reflect.DeepEqual(last, L("Remaining", "m.items.more", "5 more")) {
		t.Errorf("last child = %+v, want the remaining count", last)
	}
}

func TestValueMakesPacketTextSafe(t *testing.T) {
	control := "ab\x00\x1b[31m\xffcd"
	if got, want := value(reflect.ValueOf(control)), "ab..[31m.cd"; got != want {
		t.Errorf("value of a string with control characters = %q, want %q", got, want)
	}
	long := strings.Repeat("x", maxText+10)
	if got := value(reflect.ValueOf(long)); !strings.HasSuffix(got, fmt.Sprintf("… (%d characters)", len(long))) || len([]rune(got)) > maxText+20 {
		t.Errorf("value of a %d-character string = %q, want it capped", len(long), got)
	}
	type namedBytes []byte
	if got, want := value(reflect.ValueOf(namedBytes{0x01, 0x02})), "0102"; got != want {
		t.Errorf("value of a named byte slice = %q, want %q", got, want)
	}
	if got := value(reflect.ValueOf(net.IP(nil))); got != "" {
		t.Errorf("value of a nil IP = %q, want an empty string instead of <nil>", got)
	}
}
