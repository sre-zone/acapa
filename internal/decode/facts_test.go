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
	"net"
	"reflect"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func buildSigned(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	var netLayer gopacket.NetworkLayer
	for _, l := range ls {
		if n, ok := l.(gopacket.NetworkLayer); ok {
			netLayer = n
		}
		if c, ok := l.(interface {
			SetNetworkLayerForChecksum(gopacket.NetworkLayer) error
		}); ok {
			if netLayer == nil {
				t.Fatalf("layer %T before its network layer", l)
			}
			if err := c.SetNetworkLayerForChecksum(netLayer); err != nil {
				t.Fatalf("SetNetworkLayerForChecksum: %v", err)
			}
		}
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		t.Fatalf("SerializeLayers: %v", err)
	}
	return buf.Bytes()
}

func TestStaticPacketFacts(t *testing.T) {
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	hello := testpackets.TLSClientHello()
	dns := testpackets.DNSQuery(0x1234, "example.com")

	tcp := func(sport, dport uint16) *layers.TCP {
		v := testpackets.TCP(sport, dport)
		v.PSH, v.ACK = true, true
		v.Seq, v.Ack = 1000, 2000
		return v
	}
	cases := []struct {
		name       string
		data       []byte
		service    string
		payloadLen int64
		flags      uint16
		spans      []string
		lastBytes  int
	}{
		{
			"HTTP request on port 80",
			buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp(40000, 80), gopacket.Payload(request)),
			"http", int64(len(request)), model.TCPFlagPSH | model.TCPFlagACK, []string{"eth", "ipv4", "tcp", "http"}, len(request),
		},
		{
			"TLS on port 443",
			buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp(40000, 443), gopacket.Payload(hello)),
			"tls", int64(len(hello)), model.TCPFlagPSH | model.TCPFlagACK, []string{"eth", "ipv4", "tcp", "tlsv1.2"}, len(hello),
		},
		{
			"DNS over UDP",
			buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 53), gopacket.Payload(dns)),
			"dns", int64(len(dns)), 0, []string{"eth", "ipv4", "udp", "dns"}, len(dns),
		},
		{
			"mDNS over UDP",
			buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 5353), gopacket.Payload(dns)),
			"mdns", int64(len(dns)), 0, []string{"eth", "ipv4", "udp", "mdns"}, len(dns),
		},
		{
			"telnet on port 23",
			buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp(40000, 23), gopacket.Payload([]byte("login:"))),
			"telnet", 6, model.TCPFlagPSH | model.TCPFlagACK, []string{"eth", "ipv4", "tcp", "telnet"}, 6,
		},
		{
			"http on port 8080 is a proxy service",
			buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp(40000, 8080), gopacket.Payload(request)),
			"http-proxy", int64(len(request)), model.TCPFlagPSH | model.TCPFlagACK, []string{"eth", "ipv4", "tcp", "http-proxy"}, len(request),
		},
		{
			"unknown UDP port",
			buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi!"))),
			"", 3, 0, []string{"eth", "ipv4", "udp", "data"}, 3,
		},
	}
	for _, tc := range cases {
		res := decodeFrame(t, tc.data, layers.LinkTypeEthernet)
		p := res.Packet
		if p.Service != tc.service || p.PayloadLen != tc.payloadLen || p.TCPFlags != tc.flags {
			t.Errorf("%s: service=%q payload_len=%d tcp_flags=%d; want %q %d %d",
				tc.name, p.Service, p.PayloadLen, p.TCPFlags, tc.service, tc.payloadLen, tc.flags)
		}
		var names []string
		for _, span := range res.Layers {
			names = append(names, span.Name)
		}
		if !reflect.DeepEqual(names, tc.spans) {
			t.Errorf("%s: layer spans = %v, want %v", tc.name, names, tc.spans)
		}
		if len(res.Layers) == 0 || res.Layers[0].Bytes != len(tc.data) || res.Layers[len(res.Layers)-1].Bytes != tc.lastBytes {
			t.Errorf("%s: layer bytes = %+v, want first=%d last=%d", tc.name, res.Layers, len(tc.data), tc.lastBytes)
		}
		if p.Malformed || p.ChecksumBad {
			t.Errorf("%s: malformed=%v checksum_bad=%v; want false false", tc.name, p.Malformed, p.ChecksumBad)
		}
	}
}

func TestTLSLayerNames(t *testing.T) {
	hello13 := []byte{0x03, 0x03}
	hello13 = append(hello13, make([]byte, 32)...)
	hello13 = append(hello13, 0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00)
	hello13 = append(hello13, 0x00, 0x07, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04)
	handshake13 := append([]byte{0x01, 0x00, 0x00, byte(len(hello13))}, hello13...)
	clientHello13 := append([]byte{0x16, 0x03, 0x01, 0x00, byte(len(handshake13))}, handshake13...)
	cases := []struct {
		name       string
		payload    []byte
		wantSpans  []string
		wantLayers []string
	}{
		{"TLS 1.3 client hello", clientHello13, []string{"eth", "ipv4", "tcp", "tlsv1.3"}, []string{"eth", "ipv4", "tcp", "tlsv1.3"}},
		{"TLS 1.2 client hello", testpackets.TLSClientHello(), []string{"eth", "ipv4", "tcp", "tlsv1.2"}, []string{"eth", "ipv4", "tcp", "tlsv1.2"}},
		{"TLS 1.2 application data", []byte{0x17, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb}, []string{"eth", "ipv4", "tcp", "tlsv1.2"}, []string{"eth", "ipv4", "tcp", "tlsv1.2"}},
		{"non-TLS payload on port 443", []byte("hello"), []string{"eth", "ipv4", "tcp", "data"}, []string{"eth", "ipv4", "tcp", "data"}},
	}
	for _, tc := range cases {
		tcp := testpackets.TCP(40000, 443)
		data := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp, gopacket.Payload(tc.payload))
		res := decodeFrame(t, data, layers.LinkTypeEthernet)
		var spans []string
		for _, span := range res.Layers {
			spans = append(spans, span.Name)
		}
		if !reflect.DeepEqual(spans, tc.wantSpans) {
			t.Errorf("%s: layer spans = %v, want %v", tc.name, spans, tc.wantSpans)
		}
		if !reflect.DeepEqual(res.Packet.Layers, tc.wantLayers) {
			t.Errorf("%s: packet layers = %v, want %v", tc.name, res.Packet.Layers, tc.wantLayers)
		}
		if res.Layers[len(res.Layers)-1].Bytes != len(tc.payload) {
			t.Errorf("%s: last layer bytes = %d, want %d", tc.name, res.Layers[len(res.Layers)-1].Bytes, len(tc.payload))
		}
	}
}

func TestTCPDetail(t *testing.T) {
	tcp := testpackets.TCP(40000, 80)
	tcp.SYN, tcp.ACK, tcp.Window, tcp.Seq, tcp.Ack = true, true, 4096, 1000, 2000
	data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp, gopacket.Payload([]byte("hello")))
	res := decodeFrame(t, data, layers.LinkTypeEthernet)
	if res.TCP == nil {
		t.Fatal("TCP detail is nil")
	}
	want := TCPDetail{Seq: 1000, Ack: 2000, Window: 4096, Flags: model.TCPFlagSYN | model.TCPFlagACK, PayloadLen: 5}
	if *res.TCP != want {
		t.Errorf("TCP detail = %+v, want %+v", *res.TCP, want)
	}
	if res.TTL != 64 {
		t.Errorf("TTL = %d, want 64", res.TTL)
	}

	udp := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi!")))
	if got := decodeFrame(t, udp, layers.LinkTypeEthernet).TCP; got != nil {
		t.Errorf("UDP packet has TCP detail %+v", got)
	}
}

func TestDHCPDetail(t *testing.T) {
	clientMAC, err := net.ParseMAC(testpackets.SrcMAC)
	if err != nil {
		t.Fatal(err)
	}
	discover := &layers.DHCPv4{
		Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 0x3903f326,
		ClientHWAddr: clientMAC,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeDiscover)}),
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte("alice-laptop")),
			layers.NewDHCPOption(layers.DHCPOptClassID, []byte("MSFT 5.0")),
		},
	}
	data := testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(68, 67), discover)
	res := decodeFrame(t, data, layers.LinkTypeEthernet)
	if res.Packet.Service != "dhcp" {
		t.Errorf("service = %q, want dhcp", res.Packet.Service)
	}
	if res.DHCP == nil {
		t.Fatal("DHCP detail is nil")
	}
	want := DHCPDetail{Kind: "Discover", MAC: testpackets.SrcMAC, Hostname: "alice-laptop", Vendor: "MSFT 5.0"}
	if *res.DHCP != want {
		t.Errorf("DHCP detail = %+v, want %+v", *res.DHCP, want)
	}

	ack := &layers.DHCPv4{
		Operation: layers.DHCPOpReply, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 0x3903f326,
		YourClientIP: net.IPv4(192, 168, 1, 42).To4(),
		ClientHWAddr: clientMAC,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeAck)}),
		},
	}
	data = testpackets.Build(testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(67, 68), ack)
	res = decodeFrame(t, data, layers.LinkTypeEthernet)
	if res.DHCP == nil || res.DHCP.Kind != "Ack" || res.DHCP.IP != "192.168.1.42" || res.DHCP.Hostname != "" || res.DHCP.Vendor != "" {
		t.Errorf("DHCP ACK detail = %+v", res.DHCP)
	}
}

func TestMalformedFlag(t *testing.T) {
	data := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), gopacket.Payload(make([]byte, 6)))
	res := decodeFrame(t, data, layers.LinkTypeEthernet)
	if !res.Packet.Malformed {
		t.Errorf("truncated TCP header: malformed = false, want true")
	}
	if res.Packet.ChecksumBad {
		t.Errorf("truncated TCP header: checksum_bad = true, want false")
	}
}

func TestTruncatedUDPHeaderNotChecksumBad(t *testing.T) {
	data := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), gopacket.Payload(make([]byte, 4)))
	res := decodeFrame(t, data, layers.LinkTypeEthernet)
	if res.Packet.ChecksumBad {
		t.Errorf("truncated UDP header: checksum_bad = true, want false")
	}
}

func TestChecksumBad(t *testing.T) {
	validTCP := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), testpackets.TCP(40000, 80), gopacket.Payload([]byte("hello")))
	validUDP := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 53), gopacket.Payload([]byte("query")))
	validICMP := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolICMPv4), &layers.ICMPv4{TypeCode: 8 << 8, Id: 1, Seq: 1}, gopacket.Payload([]byte("ping")))
	validICMP6 := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6), &layers.ICMPv6{TypeCode: 128 << 8}, gopacket.Payload([]byte{0, 1, 0, 2, 0xaa}))

	cases := []struct {
		name string
		data []byte
		bad  bool
	}{
		{"valid TCP", validTCP, false},
		{"valid UDP", validUDP, false},
		{"valid ICMPv4", validICMP, false},
		{"valid ICMPv6", validICMP6, false},
	}
	for _, tc := range cases {
		res := decodeFrame(t, tc.data, layers.LinkTypeEthernet)
		if res.Packet.ChecksumBad != tc.bad {
			t.Errorf("%s: checksum_bad = %v, want %v", tc.name, res.Packet.ChecksumBad, tc.bad)
		}
	}
	if validTCP[14+20+16] == 0 {
		t.Fatal("TCP checksum byte is unexpectedly 0")
	}
	corrupt := func(data []byte, at int) []byte {
		out := append([]byte(nil), data...)
		out[at] ^= 0x01
		return out
	}
	badCases := []struct {
		name string
		data []byte
	}{
		{"corrupt IPv4 header checksum", corrupt(validTCP, 14+10)},
		{"corrupt TCP checksum", corrupt(validTCP, 14+20+16)},
		{"corrupt UDP checksum", corrupt(validUDP, 14+20+6)},
		{"corrupt ICMPv4 checksum", corrupt(validICMP, 14+20+2)},
		{"corrupt ICMPv6 checksum", corrupt(validICMP6, 14+40+2)},
	}
	for _, tc := range badCases {
		res := decodeFrame(t, tc.data, layers.LinkTypeEthernet)
		if !res.Packet.ChecksumBad {
			t.Errorf("%s: checksum_bad = false, want true", tc.name)
		}
	}

	truncated := Packet(validTCP, layers.LinkTypeEthernet, model.Frame{Seq: 1, Timestamp: captured, CapLen: len(validTCP) - 1, WireLen: len(validTCP)})
	if truncated.Packet.ChecksumBad {
		t.Errorf("truncated capture should not be marked checksum_bad")
	}
}

func TestLayerSpansICMPv6(t *testing.T) {
	data := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolICMPv6), &layers.ICMPv6{TypeCode: 128 << 8}, gopacket.Payload([]byte{0, 1, 0, 2}))
	res := decodeFrame(t, data, layers.LinkTypeEthernet)
	var names []string
	for _, span := range res.Layers {
		names = append(names, span.Name)
	}
	if want := []string{"eth", "ipv6", "icmpv6"}; !reflect.DeepEqual(names, want) {
		t.Errorf("layer spans = %v, want %v", names, want)
	}
	if want := len(data) - 14 - 40; len(res.Layers) != 3 || res.Layers[2].Bytes != want {
		t.Errorf("layer spans = %+v, want last bytes %d", res.Layers, want)
	}
	if res.Packet.ChecksumBad {
		t.Error("valid ICMPv6 echo has checksum_bad = true")
	}
}

func TestZeroUDPChecksum(t *testing.T) {
	zeroBytes := func(data []byte, at int) []byte {
		out := append([]byte(nil), data...)
		out[at], out[at+1] = 0, 0
		return out
	}
	ipv4 := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi!")))
	if decodeFrame(t, zeroBytes(ipv4, 14+20+6), layers.LinkTypeEthernet).Packet.ChecksumBad {
		t.Error("IPv4 UDP zero checksum reported as bad")
	}
	ipv6 := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv6), testpackets.IPv6(layers.IPProtocolUDP), testpackets.UDP(40000, 40001), gopacket.Payload([]byte("hi!")))
	if !decodeFrame(t, zeroBytes(ipv6, 14+40+6), layers.LinkTypeEthernet).Packet.ChecksumBad {
		t.Error("IPv6 UDP zero checksum not reported as bad")
	}
}

func TestOuterIPv4ChecksumOnly(t *testing.T) {
	data := buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolIPv4), testpackets.IPv4(layers.IPProtocolICMPv4), &layers.ICMPv4{TypeCode: 8 << 8, Id: 1, Seq: 1}, gopacket.Payload([]byte("ping")))
	corrupt := func(at int) []byte {
		out := append([]byte(nil), data...)
		out[at] ^= 0x01
		return out
	}
	if decodeFrame(t, corrupt(14+20+10), layers.LinkTypeEthernet).Packet.ChecksumBad {
		t.Error("corrupt inner IPv4 header checksum reported as bad")
	}
	if !decodeFrame(t, corrupt(14+10), layers.LinkTypeEthernet).Packet.ChecksumBad {
		t.Error("corrupt outer IPv4 header checksum not reported as bad")
	}
	res := decodeFrame(t, corrupt(14+20+10), layers.LinkTypeEthernet)
	ipv4s := 0
	for _, span := range res.Layers {
		if span.Name == "ipv4" {
			ipv4s++
		}
	}
	if ipv4s != 2 {
		t.Fatalf("nested packet has %d ipv4 spans, want 2", ipv4s)
	}
}

func TestFragmentedICMPv6SkipsChecksum(t *testing.T) {
	data := buildSigned(t,
		testpackets.Ethernet(layers.EthernetTypeIPv6),
		testpackets.IPv6(layers.IPProtocolIPv6Fragment),
		&layers.IPv6Fragment{NextHeader: layers.IPProtocolICMPv6, Identification: 0x12345678},
		&layers.ICMPv6{TypeCode: 128 << 8},
		gopacket.Payload([]byte{0, 1, 0, 2}))
	corrupt := append([]byte(nil), data...)
	corrupt[14+40+8+2] ^= 0x01
	res := decodeFrame(t, corrupt, layers.LinkTypeEthernet)
	if res.Packet.ChecksumBad {
		t.Error("fragmented ICMPv6 checksum reported as bad")
	}
	fragSpans := 0
	for _, span := range res.Layers {
		if span.Name == "ipv6_frag" {
			fragSpans++
		}
	}
	if fragSpans != 1 {
		t.Fatalf("fragmented packet has %d ipv6_frag spans, want 1", fragSpans)
	}
}

func TestAppFlags(t *testing.T) {
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	response := []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	hello := testpackets.TLSClientHello()
	applicationData := []byte{0x17, 0x03, 0x03, 0x00, 0x01, 0x00}
	tcp := func(sport, dport uint16) *layers.TCP {
		v := testpackets.TCP(sport, dport)
		v.PSH, v.ACK = true, true
		return v
	}
	cases := []struct {
		name string
		data []byte
		want uint32
	}{
		{"HTTP request", buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp(40000, 80), gopacket.Payload(request)), model.AppFlagHTTPRequest},
		{"HTTP response", buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp(80, 40000), gopacket.Payload(response)), model.AppFlagHTTPResponse},
		{"TLS handshake", buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp(40000, 443), gopacket.Payload(hello)), model.AppFlagTLSHandshake},
		{"TLS application data", buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolTCP), tcp(40000, 443), gopacket.Payload(applicationData)), 0},
		{"DNS", buildSigned(t, testpackets.Ethernet(layers.EthernetTypeIPv4), testpackets.IPv4(layers.IPProtocolUDP), testpackets.UDP(40000, 53), gopacket.Payload(testpackets.DNSQuery(1, "example.com"))), 0},
	}
	for _, tc := range cases {
		if got := decodeFrame(t, tc.data, layers.LinkTypeEthernet).Packet.AppFlags; got != tc.want {
			t.Errorf("%s: app_flags = %d, want %d", tc.name, got, tc.want)
		}
	}
}
