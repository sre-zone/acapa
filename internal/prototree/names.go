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
	"regexp"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

type layerName struct {
	name string
	abbr string
}

var layerNames = map[gopacket.LayerType]layerName{
	layers.LayerTypeEthernet:           {"Ethernet II", "eth"},
	layers.LayerTypeDot1Q:              {"802.1Q Virtual LAN", "vlan"},
	layers.LayerTypeARP:                {"Address Resolution Protocol", "arp"},
	layers.LayerTypeIPv4:               {"Internet Protocol Version 4", "ipv4"},
	layers.LayerTypeIPv6:               {"Internet Protocol Version 6", "ipv6"},
	layers.LayerTypeIPv6HopByHop:       {"IPv6 Hop-by-Hop Option", "ipv6_hopopts"},
	layers.LayerTypeIPv6Routing:        {"IPv6 Routing Header", "ipv6_routing"},
	layers.LayerTypeIPv6Fragment:       {"IPv6 Fragment Header", "ipv6_frag"},
	layers.LayerTypeIPv6Destination:    {"IPv6 Destination Options", "ipv6_dstopts"},
	layers.LayerTypeTCP:                {"Transmission Control Protocol", "tcp"},
	layers.LayerTypeUDP:                {"User Datagram Protocol", "udp"},
	layers.LayerTypeUDPLite:            {"User Datagram Protocol Lite", "udplite"},
	layers.LayerTypeSCTP:               {"Stream Control Transmission Protocol", "sctp"},
	layers.LayerTypeICMPv4:             {"Internet Control Message Protocol", "icmp"},
	layers.LayerTypeICMPv6:             {"Internet Control Message Protocol v6", "icmpv6"},
	layers.LayerTypeDNS:                {"Domain Name System", "dns"},
	layers.LayerTypeDHCPv4:             {"Dynamic Host Configuration Protocol", "dhcp"},
	layers.LayerTypeDHCPv6:             {"Dynamic Host Configuration Protocol v6", "dhcpv6"},
	layers.LayerTypeTLS:                {"Transport Layer Security", "tls"},
	LayerTypeMDNS:                      {"Multicast Domain Name System", "mdns"},
	LayerTypeHTTPRequest:               {"Hypertext Transfer Protocol", "http"},
	LayerTypeHTTPResponse:              {"Hypertext Transfer Protocol", "http"},
	LayerTypeQUIC:                      {"QUIC IETF", "quic"},
	LayerTypeSMB:                       {"Server Message Block", "smb"},
	LayerTypeMQTT:                      {"MQTT", "mqtt"},
	LayerTypeMySQL:                     {"MySQL Protocol", "mysql"},
	LayerTypePostgreSQL:                {"PostgreSQL Wire Protocol", "pgsql"},
	LayerTypeSyslog:                    {"Syslog", "syslog"},
	LayerTypeNBNS:                      {"NetBIOS Name Service", "nbns"},
	LayerTypeFTP:                       {"File Transfer Protocol", "ftp"},
	LayerTypeSMTP:                      {"Simple Mail Transfer Protocol", "smtp"},
	LayerTypePOP3:                      {"Post Office Protocol v3", "pop3"},
	LayerTypeIMAP:                      {"Internet Message Access Protocol", "imap"},
	LayerTypeIRC:                       {"Internet Relay Chat", "irc"},
	LayerTypeRedis:                     {"Redis Protocol", "redis"},
	layers.LayerTypeNTP:                {"Network Time Protocol", "ntp"},
	layers.LayerTypeLinuxSLL:           {"Linux cooked capture", "sll"},
	layers.LayerTypeLinuxSLL2:          {"Linux cooked capture v2", "sll2"},
	layers.LayerTypeLoopback:           {"Null/Loopback", "null"},
	layers.LayerTypePPP:                {"Point-to-Point Protocol", "ppp"},
	layers.LayerTypePPPoE:              {"PPP-over-Ethernet", "pppoe"},
	layers.LayerTypeMPLS:               {"MultiProtocol Label Switching Header", "mpls"},
	layers.LayerTypeVXLAN:              {"Virtual eXtensible Local Area Network", "vxlan"},
	layers.LayerTypeGeneve:             {"Geneve", "geneve"},
	layers.LayerTypeGRE:                {"Generic Routing Encapsulation", "gre"},
	layers.LayerTypeIGMP:               {"Internet Group Management Protocol", "igmp"},
	layers.LayerTypeLinkLayerDiscovery: {"Link Layer Discovery Protocol", "lldp"},
	layers.LayerTypeLLC:                {"Logical Link Control", "llc"},
	layers.LayerTypeIPSecAH:            {"Authentication Header", "ah"},
	layers.LayerTypeIPSecESP:           {"Encapsulating Security Payload", "esp"},
	layers.LayerTypeCiscoDiscovery:     {"Cisco Discovery Protocol", "cdp"},
	layers.LayerTypeSIP:                {"Session Initiation Protocol", "sip"},
	layers.LayerTypeDot11:              {"IEEE 802.11", "wlan"},
	layers.LayerTypeRadioTap:           {"Radiotap", "radiotap"},
	gopacket.LayerTypePayload:          {"Data", "data"},
	gopacket.LayerTypeFragment:         {"Data", "data"},
	gopacket.LayerTypeDecodeFailure:    {"Malformed Packet", "malformed"},
}

var nonAlnum = regexp.MustCompile(`[^a-z0-9]+`)

// DisplayName returns the name a layer is shown as in the protocol tree.
func DisplayName(t gopacket.LayerType) string {
	if n, ok := layerNames[t]; ok {
		return n.name
	}
	if name := t.String(); strings.HasPrefix(name, "ICMPv6") {
		// gopacket gives every ICMPv6 message its own layer type, such as ICMPv6NeighborSolicitation.
		return "ICMPv6 " + words(strings.TrimPrefix(name, "ICMPv6"))
	}
	return typeName(t)
}

// typeName is the name of a layer type; the ones this package defines itself are not known to gopacket.
func typeName(t gopacket.LayerType) string {
	switch t {
	case LayerTypeMDNS:
		return "mDNS"
	case LayerTypeHTTPRequest:
		return "HTTP request"
	case LayerTypeHTTPResponse:
		return "HTTP response"
	case LayerTypeQUIC:
		return "QUIC"
	case LayerTypeSMB:
		return "SMB"
	case LayerTypeMQTT:
		return "MQTT"
	case LayerTypeMySQL:
		return "MySQL"
	case LayerTypePostgreSQL:
		return "PostgreSQL"
	case LayerTypeSyslog:
		return "Syslog"
	case LayerTypeNBNS:
		return "NBNS"
	case LayerTypeFTP:
		return "FTP"
	case LayerTypeSMTP:
		return "SMTP"
	case LayerTypePOP3:
		return "POP3"
	case LayerTypeIMAP:
		return "IMAP"
	case LayerTypeIRC:
		return "IRC"
	case LayerTypeRedis:
		return "Redis"
	}
	return t.String()
}

// ShortName returns the name used in the protocol column of the packet list.
func ShortName(t gopacket.LayerType) string {
	switch name := typeName(t); {
	case t == layers.LayerTypeICMPv4:
		return "ICMP"
	case strings.HasPrefix(name, "ICMPv6"):
		return "ICMPv6"
	case t == layers.LayerTypeDot1Q:
		return "VLAN"
	case name == "HTTP request" || name == "HTTP response":
		return "HTTP"
	default:
		return name
	}
}

// Abbr returns the short identifier of a layer, used in field names and in the list of a packet's layers.
func Abbr(t gopacket.LayerType) string {
	if n, ok := layerNames[t]; ok {
		return n.abbr
	}
	name := typeName(t)
	if strings.HasPrefix(name, "ICMPv6") {
		return "icmpv6"
	}
	return strings.Trim(nonAlnum.ReplaceAllString(strings.ToLower(name), "_"), "_")
}

// IsData reports whether a layer holds undecoded bytes instead of being a protocol of its own.
func IsData(t gopacket.LayerType) bool {
	return t == gopacket.LayerTypePayload || t == gopacket.LayerTypeFragment || t == gopacket.LayerTypeDecodeFailure
}
