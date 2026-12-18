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
	"bytes"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
)

// The layer types of application protocols gopacket leaves as payload. They are not registered with gopacket: decode
// puts layers of these types into the list it hands to the tree.
const (
	LayerTypeMDNS gopacket.LayerType = 3000 + iota
	LayerTypeHTTPRequest
	LayerTypeHTTPResponse
)

// Message is a layer that holds the bytes of an application protocol gopacket did not decode itself.
type Message struct {
	layers.BaseLayer
	kind gopacket.LayerType
}

// TLS, MDNS, HTTPRequest and HTTPResponse return the layer for data that belongs to those protocols.
func TLS(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: layers.LayerTypeTLS}
}

func MDNS(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypeMDNS}
}

func HTTPRequest(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypeHTTPRequest}
}

func HTTPResponse(data []byte) *Message {
	return &Message{BaseLayer: layers.BaseLayer{Contents: data}, kind: LayerTypeHTTPResponse}
}

func (m *Message) LayerType() gopacket.LayerType     { return m.kind }
func (m *Message) CanDecode() gopacket.LayerClass    { return m.kind }
func (m *Message) NextLayerType() gopacket.LayerType { return gopacket.LayerTypeZero }

func (m *Message) DecodeFromBytes(data []byte, _ gopacket.DecodeFeedback) error {
	m.Contents = data
	return nil
}

const (
	httpPort = 80
	mdnsPort = 5353
)

// ApplicationLayers returns the layers of a decoded packet with the application protocols gopacket does not decode
// itself turned into layers of their own: mDNS and HTTP on their ports, and TLS wherever the port says TLS, so that
// a record the end of the segment cut off is shown as the record it is.
func ApplicationLayers(ls []gopacket.Layer) []gopacket.Layer {
	out := append([]gopacket.Layer{}, ls...)
	for i, l := range ls {
		payload := l.LayerPayload()
		if len(payload) == 0 || i+1 >= len(ls) {
			continue
		}
		var own gopacket.Layer
		switch v := l.(type) {
		case *layers.TCP:
			switch ls[i+1].(type) {
			case *layers.TLS:
				own = TLS(payload)
			case *gopacket.DecodeFailure:
				if isTLSPort(v.SrcPort) || isTLSPort(v.DstPort) {
					own = TLS(payload)
				}
			case *gopacket.Payload:
				if isTLSPort(v.SrcPort) || isTLSPort(v.DstPort) {
					own = TLS(payload)
				} else if v.SrcPort == httpPort || v.DstPort == httpPort {
					if m, ok := HTTPMessage(payload); ok {
						own = m
					}
				}
				if own == nil {
					own = extraTCPLayer(v.SrcPort, v.DstPort, payload)
				}
			}
		case *layers.UDP:
			if _, payloadLayer := ls[i+1].(*gopacket.Payload); payloadLayer {
				if v.SrcPort == mdnsPort || v.DstPort == mdnsPort {
					own = MDNS(payload)
				} else {
					own = extraUDPLayer(v.SrcPort, v.DstPort, payload)
				}
			}
		}
		if own != nil {
			out[i+1] = own
		}
	}
	return out
}

// isTLSPort reports whether gopacket decodes the payload of that TCP port as TLS.
func isTLSPort(p layers.TCPPort) bool { return p.LayerType() == layers.LayerTypeTLS }

// ownSummary lists the layers whose decoder writes the protocol node's show itself: the application protocols, whose
// show is the packet's Info.
var ownSummary = map[string]bool{"dns": true, "mdns": true, "http": true, "tls": true, "quic": true, "smb": true, "mqtt": true, "mysql": true, "pgsql": true, "syslog": true, "nbns": true, "ftp": true, "smtp": true, "pop3": true, "imap": true, "irc": true, "redis": true}

// OwnSummary reports whether the decoder of the layer writes the protocol node's show itself.
func OwnSummary(t gopacket.LayerType) bool { return ownSummary[Abbr(t)] }

// Summary returns the Info text of the topmost application layer of a tree, or "" when it has none.
func Summary(root *model.Node) string {
	for i := len(root.Children) - 1; i >= 0; i-- {
		if n := root.Children[i]; ownSummary[n.Abbr] && n.Show != "" {
			return n.Show
		}
	}
	return ""
}

// httpMethods are the request methods Wireshark recognises at the start of a request line.
var httpMethods = map[string]bool{
	"GET":              true,
	"PUT":              true,
	"COPY":             true,
	"HEAD":             true,
	"LOCK":             true,
	"MOVE":             true,
	"POLL":             true,
	"POST":             true,
	"BCOPY":            true,
	"BMOVE":            true,
	"MKCOL":            true,
	"TRACE":            true,
	"PATCH":            true,
	"LABEL":            true,
	"MERGE":            true,
	"QUERY":            true,
	"DELETE":           true,
	"SEARCH":           true,
	"UNLOCK":           true,
	"REPORT":           true,
	"UPDATE":           true,
	"NOTIFY":           true,
	"BDELETE":          true,
	"CONNECT":          true,
	"OPTIONS":          true,
	"CHECKIN":          true,
	"PROPFIND":         true,
	"CHECKOUT":         true,
	"CCM_POST":         true,
	"SUBSCRIBE":        true,
	"PROPPATCH":        true,
	"BPROPFIND":        true,
	"BPROPPATCH":       true,
	"UNCHECKOUT":       true,
	"MKACTIVITY":       true,
	"MKWORKSPACE":      true,
	"RPC_CONNECT":      true,
	"RPC_IN_DATA":      true,
	"UNSUBSCRIBE":      true,
	"RPC_OUT_DATA":     true,
	"VERSION-CONTROL":  true,
	"BASELINE-CONTROL": true,
	"SSTP_DUPLEX_POST": true,
}

// httpStart is the first line of an HTTP message: its three parts with the bytes each one covers in the message.
type httpStart struct {
	response bool
	parts    [3]string
	from, to [3]int
	size     int // bytes the line takes up, its terminator included
	complete bool
}

// HTTPMessage returns the layer for data that starts with an HTTP request line or status line.
func HTTPMessage(data []byte) (*Message, bool) {
	start, ok := readHTTPStart(data)
	if !ok {
		return nil, false
	}
	if start.response {
		return HTTPResponse(data), true
	}
	return HTTPRequest(data), true
}

// readHTTPStart reads data as the first line of an HTTP message: a method, a target and a version for a request, a
// version, a status code and the phrase for a response.
func readHTTPStart(data []byte) (httpStart, bool) {
	var s httpStart
	line, size, complete := httpLine(data, 0)
	s.size, s.complete = size, complete
	from, end := httpToken(line, 0)
	if from == 0 && isHTTPVersion(line[from:end]) {
		s.response = true
		s.to[0], s.parts[0] = end, line[:end]
		code, end := httpToken(line, end)
		if end-code != 3 || !isDigits(line[code:end]) {
			return s, false
		}
		s.from[1], s.to[1], s.parts[1] = code, end, line[code:end]
		s.from[2], s.to[2] = httpRest(line, end)
		s.parts[2] = line[s.from[2]:s.to[2]]
		return s, true
	}
	if !httpMethods[line[from:end]] {
		return s, false
	}
	s.to[0], s.parts[0] = end, line[from:end]
	target, end := httpToken(line, end)
	if target == end {
		return s, false
	}
	s.from[1], s.to[1], s.parts[1] = target, end, line[target:end]
	s.from[2], s.to[2] = httpRest(line, end)
	s.parts[2] = line[s.from[2]:s.to[2]]
	return s, isHTTPVersion(s.parts[2])
}

// httpLine returns the line that starts at at: its text without the terminator, the bytes it takes up, and whether
// it ended inside data.
func httpLine(data []byte, at int) (string, int, bool) {
	end := bytes.IndexByte(data[at:], '\n')
	if end < 0 {
		return string(data[at:]), len(data) - at, false
	}
	end += at
	if end > at && data[end-1] == '\r' {
		return string(data[at : end-1]), end + 1 - at, true
	}
	return string(data[at:end]), end + 1 - at, true
}

// httpToken returns the bounds of the token that follows the spaces from at.
func httpToken(line string, at int) (int, int) {
	for at < len(line) && line[at] == ' ' {
		at++
	}
	end := at
	for end < len(line) && line[end] != ' ' {
		end++
	}
	return at, end
}

// httpRest returns the bounds of what follows the spaces from at up to the end of the line.
func httpRest(line string, at int) (int, int) {
	start, _ := httpToken(line, at)
	end := len(strings.TrimRight(line, " \t"))
	return min(start, end), end
}

func isHTTPVersion(s string) bool {
	return len(s) == 8 && strings.HasPrefix(s, "HTTP/") && isDigits(s[5:6]) && s[6] == '.' && isDigits(s[7:8])
}

func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}
