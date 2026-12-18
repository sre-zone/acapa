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

package store

import (
	"fmt"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/security"
)

func canonicalConnKey(transport, srcIP string, srcPort int, dstIP string, dstPort int) string {
	a := fmt.Sprintf("%s:%d", srcIP, srcPort)
	b := fmt.Sprintf("%s:%d", dstIP, dstPort)
	if a > b {
		a, b = b, a
	}
	return transport + "|" + a + "|" + b
}

// buildConnectionFacts derives client-initiated TCP/UDP connections from the seq-ordered packet facts.
func buildConnectionFacts(packets []security.PacketFact) []security.ConnectionFact {
	out := []security.ConnectionFact{}
	active := map[string]int{}
	for _, p := range packets {
		transport := strings.ToUpper(strings.TrimSpace(p.Transport))
		if transport != "TCP" && transport != "UDP" {
			continue
		}
		if p.SrcIP == "" || p.DstIP == "" || p.SrcPort == nil || p.DstPort == nil {
			continue
		}
		srcPort, dstPort := *p.SrcPort, *p.DstPort
		if srcPort < 0 || srcPort > 65535 || dstPort < 0 || dstPort > 65535 {
			continue
		}
		key := canonicalConnKey(transport, p.SrcIP, srcPort, p.DstIP, dstPort)
		syn := transport == "TCP" && p.TCPFlags&model.TCPFlagSYN != 0 && p.TCPFlags&model.TCPFlagACK == 0
		if idx, ok := active[key]; ok {
			c := &out[idx]
			if p.TSNs > c.EndNS {
				c.EndNS = p.TSNs
			}
			if c.StartNS == 0 && p.TSNs > 0 {
				c.StartNS = p.TSNs
			}
			c.Bytes += p.WireLen
			c.Packets++
			if syn {
				c.SynSeen = true
			}
			continue
		}
		active[key] = len(out)
		out = append(out, security.ConnectionFact{
			Transport: transport, SrcIP: p.SrcIP, DstIP: p.DstIP, DstPort: dstPort,
			StartNS: p.TSNs, EndNS: p.TSNs, Bytes: p.WireLen, Packets: 1, FirstSeq: p.Seq,
			SynSeen: transport != "TCP" || syn,
		})
	}
	return out
}
