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
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/pcapfile"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func TestReadAndDecodeACaptureFile(t *testing.T) {
	packets := [][]byte{
		ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!"))),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeARP), testpackets.ARPRequest()),
		testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi!"))),
	}
	path := filepath.Join(t.TempDir(), "capture.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriterNanos(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for i, data := range packets {
		at := time.Date(2026, 7, 29, 11, 58, 42, 123456000, time.UTC).Add(time.Duration(i) * time.Second)
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(data), Length: len(data)}, data); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	r, err := pcapfile.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer r.Close()
	if r.Format() != pcapfile.PCAP || r.LinkType() != layers.LinkTypeEthernet {
		t.Fatalf("format = %q, link type = %d; want pcap and Ethernet", r.Format(), r.LinkType())
	}
	want := []string{
		"1 2026-07-29T11:58:42.123456Z TCP 10.0.0.1 → 10.0.0.2 40000 → 40001 [.] Seq=0 Ack=0 Win=65535 Len=6",
		"2 2026-07-29T11:58:43.123456Z ARP 10.0.0.1 → 10.0.0.9 Who has 10.0.0.9? Tell 10.0.0.1",
		"3 2026-07-29T11:58:44.123456Z UDP 2001:db8::1 → 2001:db8::2 40000 → 40001 Len=3",
	}
	var got []string
	var trees []*model.Node
	for {
		p, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
		res := Packet(p.Data, p.LinkType, p.Frame)
		got = append(got, fmt.Sprintf("%d %s %s %s → %s %s", p.Seq, p.Timestamp.Format(time.RFC3339Nano), res.Packet.Protocol, res.Packet.Src, res.Packet.Dst, res.Packet.Info))
		trees = append(trees, res.Tree)
	}
	if len(got) != len(want) {
		t.Fatalf("read %d packets, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("packet %d:\n got %s\nwant %s", i+1, got[i], want[i])
		}
	}
	if trees[0].Children[4].Abbr != "eth" || trees[0].Children[6].Abbr != "tcp" {
		t.Errorf("tree of the first packet starts with %q then %q; want eth then (ipv4 then) tcp", trees[0].Children[4].Abbr, trees[0].Children[6].Abbr)
	}
	if r.BytesRead() != r.Size() {
		t.Errorf("BytesRead = %d after the last packet, want %d", r.BytesRead(), r.Size())
	}
}

func TestPacketSurvivesAPanickingDecoder(t *testing.T) {
	previous := newPacket
	newPacket = func([]byte, gopacket.Decoder, gopacket.DecodeOptions) gopacket.Packet { panic("decoder bug") }
	t.Cleanup(func() { newPacket = previous })

	data := ethernet(testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 40001), gopacket.Payload([]byte("hello!")))
	res := Packet(data, layers.LinkTypeEthernet, model.Frame{Seq: 3, Timestamp: captured, CapLen: len(data), WireLen: len(data)})
	if res.Packet.Protocol != "Undecoded" || res.Packet.Info != "Undecoded: decoder bug" {
		t.Errorf("columns = %q / %q; want Undecoded / Undecoded: decoder bug", res.Packet.Protocol, res.Packet.Info)
	}
	if res.Packet.Src != "" || res.Packet.SrcPort != nil || len(res.Packet.Layers) != 0 || res.Packet.Seq != 3 {
		t.Errorf("a frame the decoder could not run on still yielded columns: %+v", res.Packet)
	}
	last := res.Tree.Children[len(res.Tree.Children)-1]
	if last.Abbr != "malformed" || last.Show != "Malformed Packet: decoder bug" || last.Length != len(data) {
		t.Errorf("tree ends with %q %q covering %d bytes; want the malformed node covering the frame", last.Abbr, last.Show, last.Length)
	}
}
