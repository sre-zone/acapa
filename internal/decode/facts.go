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
	"strings"

	"github.com/sre-zone/acapa/internal/app"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/prototree"
)

// LayerSpan is one protocol layer of a packet with the number of bytes from its start to the end of the frame.
type LayerSpan struct {
	Name  string
	Bytes int
}

// TCPDetail is the stateful-analysis input of the outermost TCP segment of a packet.
type TCPDetail struct {
	Seq        uint32
	Ack        uint32
	Window     uint32
	Flags      uint16
	PayloadLen int
}

// DHCPDetail is one decoded DHCPv4 message.
type DHCPDetail struct {
	Kind     string
	MAC      string
	Hostname string
	IP       string
	Vendor   string
}

var serviceLayers = map[gopacket.LayerType]string{
	layers.LayerTypeDNS:             "dns",
	prototree.LayerTypeMDNS:         "mdns",
	prototree.LayerTypeHTTPRequest:  "http",
	prototree.LayerTypeHTTPResponse: "http",
	layers.LayerTypeTLS:             "tls",
	layers.LayerTypeDHCPv4:          "dhcp",
	layers.LayerTypeDHCPv6:          "dhcpv6",
	layers.LayerTypeNTP:             "ntp",
	layers.LayerTypeSIP:             "sip",
	prototree.LayerTypeQUIC:         "quic",
	prototree.LayerTypeSMB:          "smb",
	prototree.LayerTypeMQTT:         "mqtt",
	prototree.LayerTypeMySQL:        "mysql",
	prototree.LayerTypePostgreSQL:   "postgresql",
	prototree.LayerTypeSyslog:       "syslog",
	prototree.LayerTypeNBNS:         "nbns",
	prototree.LayerTypeFTP:          "ftp",
	prototree.LayerTypeSMTP:         "smtp",
	prototree.LayerTypePOP3:         "pop3",
	prototree.LayerTypeIMAP:         "imap",
	prototree.LayerTypeIRC:          "irc",
	prototree.LayerTypeRedis:        "redis",
}

var servicePorts = map[uint16]string{
	20:   "ftp-data",
	21:   "ftp",
	22:   "ssh",
	23:   "telnet",
	25:   "smtp",
	53:   "dns",
	67:   "dhcp",
	68:   "dhcp",
	69:   "tftp",
	80:   "http",
	110:  "pop3",
	123:  "ntp",
	137:  "nbns",
	138:  "smb",
	139:  "smb",
	143:  "imap",
	161:  "snmp",
	162:  "snmp",
	443:  "tls",
	445:  "smb",
	514:  "syslog",
	587:  "smtp",
	1883: "mqtt",
	6667: "irc",
	853:  "dot",
	1900: "ssdp",
	2049: "nfs",
	3306: "mysql",
	5353: "mdns",
	5432: "postgresql",
	6379: "redis",
	8080: "http-proxy",
	8443: "tls",
}

func serviceOf(ls []gopacket.Layer, transport string, srcPort, dstPort *uint16) string {
	for _, l := range ls {
		if service, ok := serviceLayers[l.LayerType()]; ok {
			return service
		}
	}
	if transport != "TCP" && transport != "UDP" {
		return ""
	}
	if dstPort != nil {
		if service, ok := servicePorts[*dstPort]; ok {
			return service
		}
	}
	if srcPort != nil {
		if service, ok := servicePorts[*srcPort]; ok {
			return service
		}
	}
	return ""
}

func ttlOf(ls []gopacket.Layer) int {
	for _, l := range ls {
		switch v := l.(type) {
		case *layers.IPv4:
			return int(v.TTL)
		case *layers.IPv6:
			return int(v.HopLimit)
		}
	}
	return 0
}

func tcpDetailOf(ls []gopacket.Layer) *TCPDetail {
	for _, l := range ls {
		v, ok := l.(*layers.TCP)
		if !ok {
			continue
		}
		if len(v.LayerContents()) < 20 {
			return nil
		}
		var flags uint16
		for _, f := range []struct {
			set bool
			bit uint16
		}{
			{v.FIN, model.TCPFlagFIN}, {v.SYN, model.TCPFlagSYN}, {v.RST, model.TCPFlagRST},
			{v.PSH, model.TCPFlagPSH}, {v.ACK, model.TCPFlagACK}, {v.URG, model.TCPFlagURG},
			{v.ECE, model.TCPFlagECE}, {v.CWR, model.TCPFlagCWR}, {v.NS, model.TCPFlagNS},
		} {
			if f.set {
				flags |= f.bit
			}
		}
		return &TCPDetail{Seq: v.Seq, Ack: v.Ack, Window: uint32(v.Window), Flags: flags, PayloadLen: len(v.LayerPayload())}
	}
	return nil
}

func payloadLenOf(ls []gopacket.Layer) int64 {
	for _, l := range ls {
		switch v := l.(type) {
		case *layers.TCP:
			if len(v.LayerContents()) < 20 {
				return 0
			}
			return int64(len(v.LayerPayload()))
		case *layers.UDP:
			if len(v.LayerContents()) < 8 {
				return 0
			}
			return int64(len(v.LayerPayload()))
		}
	}
	return 0
}

func treeMalformed(n *model.Node) bool {
	if n == nil {
		return false
	}
	if n.Name == "Malformed Packet" || strings.HasPrefix(n.Name, "[Malformed") {
		return true
	}
	for _, child := range n.Children {
		if treeMalformed(child) {
			return true
		}
	}
	return false
}

func layerSpans(ls []gopacket.Layer, service string, tls *model.TLSMessage) []LayerSpan {
	spans := make([]LayerSpan, 0, len(ls))
	for i, l := range ls {
		if i > 0 && ls[i-1].LayerType() == layers.LayerTypeICMPv6 && strings.HasPrefix(l.LayerType().String(), "ICMPv6") {
			continue
		}
		spans = append(spans, LayerSpan{Name: layerSpanName(l, service, tls), Bytes: len(l.LayerContents()) + len(l.LayerPayload())})
	}
	return spans
}

func layerSpanName(l gopacket.Layer, service string, tls *model.TLSMessage) string {
	if l.LayerType() == layers.LayerTypeTLS {
		return tlsLayerName(tls, l.LayerContents())
	}
	name := prototree.Abbr(l.LayerType())
	if prototree.IsData(l.LayerType()) && service != "" {
		name = service
	}
	return name
}

// tlsLayerName names a TLS layer by version, or falls back to data for segments that do not start at a TLS record
// boundary (the remainder of a record cut by TCP segmentation), as PacketLens does.
func tlsLayerName(tls *model.TLSMessage, contents []byte) string {
	if !tlsRecordPrefix(contents) {
		return "data"
	}
	if tls != nil {
		switch tls.Version {
		case "TLS 1.3":
			return "tlsv1.3"
		case "TLS 1.2":
			return "tlsv1.2"
		case "TLS 1.1":
			return "tlsv1.1"
		case "TLS 1.0":
			return "tlsv1.0"
		case "SSL 3.0":
			return "sslv3"
		}
	}
	if name := tlsVersionLayerName(binary.BigEndian.Uint16(contents[1:3])); name != "" {
		return name
	}
	return "tls"
}

func tlsRecordPrefix(contents []byte) bool {
	if len(contents) < 5 || contents[0] < 0x14 || contents[0] > 0x19 {
		return false
	}
	version := binary.BigEndian.Uint16(contents[1:3])
	return (version >= 0x0300 && version <= 0x0304) || version == 0x0101
}

func tlsVersionLayerName(version uint16) string {
	switch version {
	case 0x0304:
		return "tlsv1.3"
	case 0x0303:
		return "tlsv1.2"
	case 0x0302:
		return "tlsv1.1"
	case 0x0301:
		return "tlsv1.0"
	case 0x0300:
		return "sslv3"
	case 0x0101:
		return "tlcp"
	default:
		return ""
	}
}

func dhcpDetailOf(ls []gopacket.Layer) *DHCPDetail {
	for _, l := range ls {
		v, ok := l.(*layers.DHCPv4)
		if !ok {
			continue
		}
		detail := &DHCPDetail{MAC: v.ClientHWAddr.String()}
		if mt := dhcpOption(v.Options, layers.DHCPOptMessageType); len(mt) == 1 {
			detail.Kind = layers.DHCPMsgType(mt[0]).String()
		} else {
			detail.Kind = v.Operation.String()
		}
		if h := dhcpOption(v.Options, layers.DHCPOptHostname); len(h) > 0 {
			detail.Hostname = strings.TrimSpace(strings.TrimRight(string(h), "\x00"))
		}
		if v.YourClientIP != nil && !v.YourClientIP.IsUnspecified() {
			detail.IP = v.YourClientIP.String()
		}
		if c := dhcpOption(v.Options, layers.DHCPOptClassID); len(c) > 0 {
			detail.Vendor = strings.TrimSpace(strings.TrimRight(string(c), "\x00"))
		}
		return detail
	}
	return nil
}

func dhcpOption(opts layers.DHCPOptions, typ layers.DHCPOpt) []byte {
	for _, o := range opts {
		if o.Type == typ {
			return o.Data
		}
	}
	return nil
}

func checksumBad(ls []gopacket.Layer, frame model.Frame) bool {
	if frame.WireLen > frame.CapLen {
		return false
	}
	var netLayer gopacket.NetworkLayer
	fragmented := false
	ipv4Seen := false
	for _, l := range ls {
		switch v := l.(type) {
		case *layers.IPv4:
			netLayer = v
			fragmented = v.Flags&layers.IPv4MoreFragments != 0 || v.FragOffset != 0
			if ipv4Seen {
				continue
			}
			ipv4Seen = true
			if len(v.Contents) < int(v.IHL)*4 {
				continue
			}
			if err, res := v.VerifyChecksum(); err == nil && !res.Valid {
				return true
			}
		case *layers.IPv6:
			netLayer = v
			fragmented = false
		case *layers.IPv6Fragment:
			fragmented = true
		case *layers.TCP:
			if fragmented || netLayer == nil || len(v.LayerContents()) < 20 {
				continue
			}
			if err := v.SetNetworkLayerForChecksum(netLayer); err != nil {
				continue
			}
			if err, res := v.VerifyChecksum(); err == nil && !res.Valid {
				return true
			}
		case *layers.UDP:
			if fragmented || netLayer == nil || len(v.LayerContents()) < 8 {
				continue
			}
			if v.Checksum == 0 {
				if _, ok := netLayer.(*layers.IPv4); !ok {
					return true
				}
				continue
			}
			if err := v.SetNetworkLayerForChecksum(netLayer); err != nil {
				continue
			}
			if err, res := v.VerifyChecksum(); err == nil && !res.Valid {
				return true
			}
		case *layers.ICMPv4:
			if fragmented {
				continue
			}
			if err, res := v.VerifyChecksum(); err == nil && !res.Valid {
				return true
			}
		case *layers.ICMPv6:
			if fragmented || netLayer == nil {
				continue
			}
			if err := v.SetNetworkLayerForChecksum(netLayer); err != nil {
				continue
			}
			if err, res := v.VerifyChecksum(); err == nil && !res.Valid {
				return true
			}
		}
	}
	return false
}

func appFlagsOf(ls []gopacket.Layer) uint32 {
	var flags uint32
	for _, l := range ls {
		switch l.LayerType() {
		case prototree.LayerTypeHTTPRequest:
			flags |= model.AppFlagHTTPRequest
		case prototree.LayerTypeHTTPResponse:
			flags |= model.AppFlagHTTPResponse
		case layers.LayerTypeTLS:
			if c := l.LayerContents(); len(c) > 0 && c[0] == 0x16 {
				flags |= model.AppFlagTLSHandshake
			}
		}
	}
	return flags
}

func dnsMessageOf(ls []gopacket.Layer) *model.DNSMessage {
	for _, l := range ls {
		if dns, ok := l.(*layers.DNS); ok {
			return app.ParseDNS(dns)
		}
	}
	return nil
}

func httpMessageOf(ls []gopacket.Layer) *model.HTTPMessage {
	for _, l := range ls {
		switch l.LayerType() {
		case prototree.LayerTypeHTTPRequest:
			return app.ParseHTTP(l.LayerContents(), true)
		case prototree.LayerTypeHTTPResponse:
			return app.ParseHTTP(l.LayerContents(), false)
		}
	}
	return nil
}

func tlsFactsOf(ls []gopacket.Layer) (*model.TLSMessage, []model.Certificate) {
	for _, l := range ls {
		if l.LayerType() == layers.LayerTypeTLS {
			return app.ParseTLS(l.LayerContents())
		}
	}
	return nil, nil
}

func httpContentsOf(ls []gopacket.Layer) []byte {
	for _, l := range ls {
		switch l.LayerType() {
		case prototree.LayerTypeHTTPRequest, prototree.LayerTypeHTTPResponse:
			return l.LayerContents()
		}
	}
	return nil
}

func tcpPayloadOf(ls []gopacket.Layer) []byte {
	for _, l := range ls {
		if tcp, ok := l.(*layers.TCP); ok {
			return tcp.LayerPayload()
		}
	}
	return nil
}
