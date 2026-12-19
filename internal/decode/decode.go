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
	"net"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/app"
	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/prototree"
)

// unknownLinkType is how gopacket names link types it has no decoder for.
const unknownLinkType = "UnknownLinkType"

// Result is everything the ingest pipeline stores for one packet, plus the facts the stateful analyzer reads.
type Result struct {
	Packet       model.Packet
	Tree         *model.Node
	Layers       []LayerSpan
	TTL          int
	TCP          *TCPDetail
	DHCP         *DHCPDetail
	DNS          *model.DNSMessage
	HTTP         *model.HTTPMessage
	TLS          *model.TLSMessage
	Certificates []model.Certificate
	Credentials  []model.Credential
	File         *model.ExtractedFile
}

// options decodes in place and follows TCP payloads into the application layer, as gopacket already does for UDP.
var options = gopacket.DecodeOptions{NoCopy: true, DecodeStreamsAsDatagrams: true}

// newPacket decodes a frame. Tests replace it to simulate a failing decoder.
var newPacket = gopacket.NewPacket

// Packet decodes one captured frame. It never fails: an undecodable frame still yields a result with a "Malformed Packet" node.
func Packet(data []byte, linkType layers.LinkType, frame model.Frame) (res Result) {
	defer func() {
		if v := recover(); v != nil {
			res = malformed(data, frame, fmt.Sprint(v))
		}
	}()
	if linkType.String() == unknownLinkType {
		name := LinkTypeName(linkType)
		res = newResult(frame)
		res.Packet.Protocol, res.Packet.Info = name, name
		res.Tree = prototree.Unknown(data, frame, name)
		return res
	}

	ls := prototree.ApplicationLayers(newPacket(data, linkType, options).Layers())
	s := newSummary(ls)
	res = newResult(frame)
	pkt := &res.Packet
	pkt.SrcMAC, pkt.DstMAC = s.srcMAC, s.dstMAC
	pkt.SrcIP, pkt.DstIP = s.srcIP, s.dstIP
	pkt.SrcPort, pkt.DstPort = s.srcPort, s.dstPort
	pkt.Network, pkt.Transport = s.network, s.transport
	pkt.Src, pkt.Dst = firstOf(s.srcIP, s.srcMAC), firstOf(s.dstIP, s.dstMAC)
	pkt.Protocol = protocolOf(ls, LinkTypeName(linkType))
	pkt.Service = serviceOf(ls, s.transport, s.srcPort, s.dstPort)
	res.Tree = prototree.Build(data, frame, ls, layerSummary)
	pkt.Info = infoOf(ls, pkt.Protocol, res.Tree)
	pkt.Malformed = treeMalformed(res.Tree)
	pkt.ChecksumBad = checksumBad(ls, frame)
	res.TTL = ttlOf(ls)
	res.TCP = tcpDetailOf(ls)
	res.DHCP = dhcpDetailOf(ls)
	if res.TCP != nil {
		pkt.TCPFlags = res.TCP.Flags
	}
	pkt.PayloadLen = payloadLenOf(ls)
	pkt.AppFlags = appFlagsOf(ls)
	res.DNS = dnsMessageOf(ls)
	if res.DNS != nil {
		res.DNS.Seq = pkt.Seq
		res.DNS.TSNs = int64(pkt.TSNs)
		res.DNS.SrcIP, res.DNS.DstIP = pkt.SrcIP, pkt.DstIP
		pkt.DNSQName, pkt.DNSQType = res.DNS.QName, res.DNS.QType
	}
	res.HTTP = httpMessageOf(ls)
	if res.HTTP != nil {
		res.HTTP.Seq = pkt.Seq
		res.HTTP.TSNs = int64(pkt.TSNs)
		res.HTTP.SrcIP, res.HTTP.DstIP = pkt.SrcIP, pkt.DstIP
		res.HTTP.SrcPort, res.HTTP.DstPort = pkt.SrcPort, pkt.DstPort
		if res.HTTP.IsRequest {
			pkt.HTTPMethod, pkt.HTTPHost, pkt.HTTPURI = res.HTTP.Method, res.HTTP.Host, res.HTTP.URI
		} else {
			pkt.HTTPStatus = res.HTTP.StatusCode
		}
		if raw := httpContentsOf(ls); len(raw) > 0 {
			creds, file := app.ExtractHTTP(raw, res.HTTP)
			for i := range creds {
				creds[i].Seq = pkt.Seq
				creds[i].TSNs = int64(pkt.TSNs)
				creds[i].SrcIP, creds[i].DstIP = pkt.SrcIP, pkt.DstIP
				creds[i].SrcPort, creds[i].DstPort = pkt.SrcPort, pkt.DstPort
			}
			res.Credentials = append(res.Credentials, creds...)
			if file != nil {
				file.Seq = pkt.Seq
				file.TSNs = int64(pkt.TSNs)
				if file.Filename == "" {
					file.Filename = fmt.Sprintf("response-%d", pkt.Seq)
				}
				res.File = file
			}
		}
	}
	if pkt.Service == "ftp" {
		if cred := app.ParseFTP(tcpPayloadOf(ls)); cred != nil {
			cred.Seq = pkt.Seq
			cred.TSNs = int64(pkt.TSNs)
			cred.SrcIP, cred.DstIP = pkt.SrcIP, pkt.DstIP
			cred.SrcPort, cred.DstPort = pkt.SrcPort, pkt.DstPort
			res.Credentials = append(res.Credentials, *cred)
		}
	}
	res.TLS, res.Certificates = tlsFactsOf(ls)
	if res.TLS != nil {
		res.TLS.Seq = pkt.Seq
		res.TLS.TSNs = int64(pkt.TSNs)
		res.TLS.SrcIP, res.TLS.DstIP = pkt.SrcIP, pkt.DstIP
		res.TLS.SrcPort, res.TLS.DstPort = pkt.SrcPort, pkt.DstPort
		pkt.TLSSNI, pkt.TLSVersion = res.TLS.SNI, res.TLS.Version
	}
	for i := range res.Certificates {
		res.Certificates[i].Seq = pkt.Seq
		res.Certificates[i].Timestamp = pkt.Timestamp
	}
	res.Layers = layerSpans(ls, pkt.Service, res.TLS)
	pkt.Layers = layerAbbrs(ls, res.TLS)
	return res
}

// LinkTypeName returns a readable name for a link type, including those gopacket cannot decode.
func LinkTypeName(linkType layers.LinkType) string {
	if name := linkType.String(); name != unknownLinkType {
		return name
	}
	return fmt.Sprintf("LinkType %d", linkType)
}

func newResult(frame model.Frame) Result {
	return Result{Packet: model.Packet{
		Seq:       frame.Seq,
		Timestamp: model.NewNanoTime(frame.Timestamp),
		TSNs:      model.Int64(frame.Timestamp.UnixNano()),
		CapLen:    int64(frame.CapLen),
		WireLen:   int64(frame.WireLen),
		Layers:    []string{},
	}}
}

// malformed is the result for a frame that made the decoder panic.
func malformed(data []byte, frame model.Frame, reason string) Result {
	res := newResult(frame)
	res.Packet.Protocol, res.Packet.Info = "Undecoded", "Undecoded: "+reason
	res.Packet.Malformed = true
	res.Tree = prototree.Malformed(data, frame, reason)
	return res
}

// summary holds the outermost addresses and ports of a packet.
type summary struct {
	srcMAC, dstMAC     string
	srcIP, dstIP       string
	srcPort, dstPort   *uint16
	network, transport string
}

// newSummary reads the columns from the decoded layers. The first layer that carries addresses of a kind decides them, so a tunneled inner packet never overrides the outer one.
func newSummary(ls []gopacket.Layer) summary {
	var s summary
	for _, l := range ls {
		switch v := l.(type) {
		case *layers.Ethernet:
			if s.srcMAC == "" && s.dstMAC == "" {
				s.srcMAC, s.dstMAC = v.SrcMAC.String(), v.DstMAC.String()
			}
		case *layers.LinuxSLL:
			if s.srcMAC == "" && s.dstMAC == "" {
				s.srcMAC = v.Addr.String()
			}
		case *layers.LinuxSLL2:
			if s.srcMAC == "" && s.dstMAC == "" {
				s.srcMAC = v.Addr.String()
			}
		case *layers.IPv4:
			if s.network == "" {
				s.network = "IPv4"
				s.srcIP, s.dstIP = ipText(v.SrcIP), ipText(v.DstIP)
			}
		case *layers.IPv6:
			if s.network == "" {
				s.network = "IPv6"
				s.srcIP, s.dstIP = ipText(v.SrcIP), ipText(v.DstIP)
			}
		case *layers.ARP:
			if s.network == "" {
				s.network = "ARP"
				s.srcIP, s.dstIP = arpAddr(v.Protocol, v.SourceProtAddress), arpAddr(v.Protocol, v.DstProtAddress)
			}
		case *layers.TCP:
			if s.transport == "" {
				s.transport = "TCP"
				s.srcPort, s.dstPort = ports(l, uint16(v.SrcPort), uint16(v.DstPort))
			}
		case *layers.UDP:
			if s.transport == "" {
				s.transport = "UDP"
				s.srcPort, s.dstPort = ports(l, uint16(v.SrcPort), uint16(v.DstPort))
			}
		case *layers.ICMPv4:
			s.once("ICMP")
		case *layers.ICMPv6:
			s.once("ICMPv6")
		case *layers.SCTP:
			s.once("SCTP")
		}
	}
	return s
}

func (s *summary) once(transport string) {
	if s.transport == "" {
		s.transport = transport
	}
}

// ipText renders an IP address, or nothing for the empty addresses of a header that was cut short.
func ipText(ip net.IP) string {
	if len(ip) == 0 {
		return ""
	}
	return ip.String()
}

// arpAddr renders an ARP protocol address as an IP when the protocol is IP, and as hex otherwise.
func arpAddr(protocol layers.EthernetType, addr []byte) string {
	switch {
	case len(addr) == 4 && protocol == layers.EthernetTypeIPv4, len(addr) == 16 && protocol == layers.EthernetTypeIPv6:
		return net.IP(addr).String()
	case len(addr) == 0:
		return ""
	}
	return fmt.Sprintf("%x", addr)
}

// ports returns the ports of a transport header, or none for a layer gopacket listed but failed to decode.
func ports(l gopacket.Layer, src, dst uint16) (*uint16, *uint16) {
	if len(l.LayerContents()) == 0 {
		return nil, nil
	}
	return &src, &dst
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// layerAbbrs lists the packet's protocols in order, without layers that only hold undecoded bytes and without the second layer of an ICMPv6 message. TLS layers carry their version, or data when the segment does not start a record.
func layerAbbrs(ls []gopacket.Layer, tls *model.TLSMessage) []string {
	abbrs := []string{}
	for i, l := range ls {
		if i > 0 && ls[i-1].LayerType() == layers.LayerTypeICMPv6 && strings.HasPrefix(l.LayerType().String(), "ICMPv6") {
			continue
		}
		if l.LayerType() == layers.LayerTypeTLS {
			abbrs = append(abbrs, tlsLayerName(tls, l.LayerContents()))
			continue
		}
		if prototree.IsData(l.LayerType()) {
			continue
		}
		abbrs = append(abbrs, prototree.Abbr(l.LayerType()))
	}
	return abbrs
}

// protocolOf names the last decoded layer that is a protocol of its own; layers that only hold undecoded bytes are skipped.
func protocolOf(ls []gopacket.Layer, fallback string) string {
	for i := len(ls) - 1; i >= 0; i-- {
		if !prototree.IsData(ls[i].LayerType()) {
			return prototree.ShortName(ls[i].LayerType())
		}
	}
	return fallback
}
