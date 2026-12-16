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

package analyze

import (
	"sort"

	"github.com/sre-zone/acapa/internal/decode"
	"github.com/sre-zone/acapa/internal/model"
)

// Analyzer turns decoded packets into per-packet TCP anomalies and per-capture fact deltas. One Analyzer serves one
// capture parse; the stateful TCP map lives for the whole parse while batch accumulators are drained by Take.
type Analyzer struct {
	tcp          map[flowKey]*tcpFlow
	layers       map[layerKey]*layerCount
	hosts        map[string]*hostCount
	hostMACs     map[macKey]int64
	hostPorts    map[portKey]*portCount
	arp          map[arpKey]*arpCount
	dhcp         []model.DHCPEvent
	dnsMessages  []model.DNSMessage
	httpMessages []model.HTTPMessage
	tlsMessages  []model.TLSMessage
	certificates []model.Certificate
	credentials  []model.Credential
	files        []model.ExtractedFile
	paths        map[pathKey]string
}

// New returns an Analyzer with empty state.
func New() *Analyzer {
	return &Analyzer{
		tcp:       map[flowKey]*tcpFlow{},
		layers:    map[layerKey]*layerCount{},
		hosts:     map[string]*hostCount{},
		hostMACs:  map[macKey]int64{},
		hostPorts: map[portKey]*portCount{},
		arp:       map[arpKey]*arpCount{},
		paths:     map[pathKey]string{},
	}
}

type pathKey struct{ parent, layer string }

// joinPath returns parent + "/" + layer, interning the strings so repeated layer sequences allocate once per parse.
func (a *Analyzer) joinPath(parent, layer string) string {
	key := pathKey{parent: parent, layer: layer}
	if path, ok := a.paths[key]; ok {
		return path
	}
	path := layer
	if parent != "" {
		path = parent + "/" + layer
	}
	a.paths[key] = path
	return path
}

type flowKey struct {
	srcIP, dstIP     string
	srcPort, dstPort uint16
}

type seqInterval struct {
	start, end int64
}

type tcpFlow struct {
	base        uint32
	hasBase     bool
	synSeen     bool
	synSeq      uint32
	intervals   []seqInterval
	expected    int64
	hasExpected bool
	lastAck     uint32
	lastWindow  uint32
	hasLastAck  bool
}

func (f *tcpFlow) offset(seq uint32) int64 {
	if !f.hasBase {
		f.base = seq
		f.hasBase = true
		return 0
	}
	return int64(int32(seq - f.base))
}

// Observe updates a decoded packet's TCP anomaly bits and accumulates the packet's facts in the current batch.
func (a *Analyzer) Observe(res *decode.Result) {
	pkt := &res.Packet
	if res.TCP != nil {
		key := flowKey{srcIP: pkt.SrcIP, dstIP: pkt.DstIP}
		if pkt.SrcPort != nil {
			key.srcPort = *pkt.SrcPort
		}
		if pkt.DstPort != nil {
			key.dstPort = *pkt.DstPort
		}
		flow := a.tcp[key]
		if flow == nil {
			flow = &tcpFlow{}
			a.tcp[key] = flow
		}
		pkt.TCPAnomalies |= flow.observe(res.TCP)
	}
	a.observeLayers(res.Layers)
	a.observeHosts(pkt, res.TTL)
	if res.DHCP != nil {
		a.dhcp = append(a.dhcp, model.DHCPEvent{
			Seq: pkt.Seq, Timestamp: pkt.Timestamp, Kind: res.DHCP.Kind,
			MAC: res.DHCP.MAC, Hostname: res.DHCP.Hostname, IP: res.DHCP.IP, Vendor: res.DHCP.Vendor,
		})
	}
	if res.DNS != nil {
		a.dnsMessages = append(a.dnsMessages, *res.DNS)
	}
	if res.HTTP != nil {
		a.httpMessages = append(a.httpMessages, *res.HTTP)
	}
	if res.TLS != nil {
		a.tlsMessages = append(a.tlsMessages, *res.TLS)
	}
	a.certificates = append(a.certificates, res.Certificates...)
	a.credentials = append(a.credentials, res.Credentials...)
	if res.File != nil {
		a.files = append(a.files, *res.File)
	}
}

func (f *tcpFlow) observe(tcp *decode.TCPDetail) uint8 {
	var anomalies uint8
	if tcp.Flags&model.TCPFlagSYN != 0 {
		if f.synSeen && tcp.Seq == f.synSeq {
			anomalies |= model.TCPAnomalyRetransmission
		}
		if !f.synSeen {
			f.synSeen = true
			f.synSeq = tcp.Seq
		}
		off := f.offset(tcp.Seq)
		if !f.hasExpected {
			f.expected = off + 1
			f.hasExpected = true
		}
	}
	if tcp.PayloadLen > 0 {
		start := f.offset(tcp.Seq)
		if tcp.Flags&model.TCPFlagSYN != 0 {
			start++
		}
		end := start + int64(tcp.PayloadLen)
		if f.overlaps(start, end) {
			anomalies |= model.TCPAnomalyRetransmission
		}
		f.addInterval(start, end)
		if f.hasExpected {
			if start > f.expected {
				anomalies |= model.TCPAnomalyGap
			}
			if end > f.expected {
				f.expected = end
			}
		} else {
			f.expected = end
			f.hasExpected = true
		}
	}
	if tcp.Window == 0 {
		anomalies |= model.TCPAnomalyZeroWindow
	}
	pureAck := tcp.Flags&model.TCPFlagACK != 0 && tcp.Flags&(model.TCPFlagSYN|model.TCPFlagFIN|model.TCPFlagRST) == 0 && tcp.PayloadLen == 0
	if pureAck {
		if f.hasLastAck && tcp.Ack == f.lastAck && tcp.Window == f.lastWindow {
			anomalies |= model.TCPAnomalyDupACK
		}
		f.lastAck, f.lastWindow, f.hasLastAck = tcp.Ack, tcp.Window, true
	}
	return anomalies
}

func (f *tcpFlow) overlaps(start, end int64) bool {
	for _, iv := range f.intervals {
		if iv.start >= end {
			break
		}
		if start < iv.end && iv.start < end {
			return true
		}
	}
	return false
}

func (f *tcpFlow) addInterval(start, end int64) {
	if len(f.intervals) == 0 {
		f.intervals = append(f.intervals, seqInterval{start: start, end: end})
		return
	}
	last := &f.intervals[len(f.intervals)-1]
	if start >= last.end {
		if start == last.end {
			if end > last.end {
				last.end = end
			}
			return
		}
		f.intervals = append(f.intervals, seqInterval{start: start, end: end})
		return
	}
	idx := sort.Search(len(f.intervals), func(i int) bool { return f.intervals[i].end >= start })
	newStart, newEnd := start, end
	j := idx
	for j < len(f.intervals) && f.intervals[j].start <= newEnd {
		if f.intervals[j].start < newStart {
			newStart = f.intervals[j].start
		}
		if f.intervals[j].end > newEnd {
			newEnd = f.intervals[j].end
		}
		j++
	}
	if j == idx {
		f.intervals = append(f.intervals, seqInterval{})
		copy(f.intervals[idx+1:], f.intervals[idx:])
		f.intervals[idx] = seqInterval{start: newStart, end: newEnd}
		return
	}
	f.intervals[idx] = seqInterval{start: newStart, end: newEnd}
	copy(f.intervals[idx+1:], f.intervals[j:])
	f.intervals = f.intervals[:len(f.intervals)-(j-idx-1)]
}

type layerKey struct{ parent, layer string }
type layerCount struct{ packets, bytes int64 }

func (a *Analyzer) observeLayers(spans []decode.LayerSpan) {
	parent := ""
	for _, span := range spans {
		key := layerKey{parent: parent, layer: span.Name}
		count := a.layers[key]
		if count == nil {
			count = &layerCount{}
			a.layers[key] = count
		}
		count.packets++
		count.bytes += int64(span.Bytes)
		parent = a.joinPath(parent, span.Name)
	}
}

type hostCount struct {
	packets, bytes                         int64
	packetsTx, packetsRx, bytesTx, bytesRx int64
	ttl                                    int
	firstTS, lastTS                        int64
}

type macKey struct{ ip, mac string }
type portKey struct {
	ip, transport string
	port          int
}
type portCount struct{ packets, bytes int64 }
type arpKey struct{ ip, mac string }
type arpCount struct {
	packets         int64
	firstTS, lastTS int64
}

func (a *Analyzer) observeHosts(pkt *model.Packet, ttl int) {
	ts := int64(pkt.TSNs)
	if pkt.Network == "IPv4" || pkt.Network == "IPv6" {
		if pkt.SrcIP != "" {
			host := a.host(pkt.SrcIP)
			host.packets++
			host.bytes += pkt.WireLen
			host.packetsTx++
			host.bytesTx += pkt.WireLen
			if ttl > host.ttl {
				host.ttl = ttl
			}
			touchHost(host, ts)
		}
		if pkt.DstIP != "" {
			host := a.host(pkt.DstIP)
			host.packets++
			host.bytes += pkt.WireLen
			host.packetsRx++
			host.bytesRx += pkt.WireLen
			touchHost(host, ts)
		}
		if pkt.Transport == "TCP" || pkt.Transport == "UDP" {
			if pkt.SrcIP != "" && pkt.SrcPort != nil {
				a.addPort(pkt.SrcIP, pkt.Transport, int(*pkt.SrcPort), pkt.WireLen)
			}
			if pkt.DstIP != "" && pkt.DstPort != nil {
				a.addPort(pkt.DstIP, pkt.Transport, int(*pkt.DstPort), pkt.WireLen)
			}
		}
	}
	if pkt.SrcIP != "" && pkt.SrcMAC != "" {
		a.hostMACs[macKey{ip: pkt.SrcIP, mac: pkt.SrcMAC}]++
	}
	if pkt.Network == "ARP" && pkt.SrcIP != "" && pkt.SrcMAC != "" {
		key := arpKey{ip: pkt.SrcIP, mac: pkt.SrcMAC}
		entry := a.arp[key]
		if entry == nil {
			entry = &arpCount{}
			a.arp[key] = entry
		}
		entry.packets++
		if entry.firstTS == 0 || ts < entry.firstTS {
			entry.firstTS = ts
		}
		if ts > entry.lastTS {
			entry.lastTS = ts
		}
	}
}

func (a *Analyzer) host(ip string) *hostCount {
	host := a.hosts[ip]
	if host == nil {
		host = &hostCount{}
		a.hosts[ip] = host
	}
	return host
}

func touchHost(host *hostCount, ts int64) {
	if host.firstTS == 0 || ts < host.firstTS {
		host.firstTS = ts
	}
	if ts > host.lastTS {
		host.lastTS = ts
	}
}

func (a *Analyzer) addPort(ip, transport string, port int, bytes int64) {
	key := portKey{ip: ip, transport: transport, port: port}
	count := a.hostPorts[key]
	if count == nil {
		count = &portCount{}
		a.hostPorts[key] = count
	}
	count.packets++
	count.bytes += bytes
}

// Take returns the facts accumulated since the last Take and starts a new batch. The stateful TCP map is kept.
func (a *Analyzer) Take() model.BatchFacts {
	facts := a.Snapshot()
	a.ResetBatch()
	return facts
}

// Snapshot returns the facts accumulated since the last ResetBatch without clearing them; the stateful TCP map is untouched.
func (a *Analyzer) Snapshot() model.BatchFacts {
	facts := model.BatchFacts{}
	for key, count := range a.layers {
		facts.Layers = append(facts.Layers, model.LayerDelta{Parent: key.parent, Layer: key.layer, Packets: count.packets, Bytes: count.bytes})
	}
	sort.Slice(facts.Layers, func(i, j int) bool {
		if facts.Layers[i].Parent != facts.Layers[j].Parent {
			return facts.Layers[i].Parent < facts.Layers[j].Parent
		}
		return facts.Layers[i].Layer < facts.Layers[j].Layer
	})
	for ip, host := range a.hosts {
		facts.Hosts = append(facts.Hosts, model.HostDelta{
			IP: ip, Packets: host.packets, Bytes: host.bytes,
			PacketsTx: host.packetsTx, BytesTx: host.bytesTx, PacketsRx: host.packetsRx, BytesRx: host.bytesRx,
			TTL: host.ttl, FirstTSNs: host.firstTS, LastTSNs: host.lastTS,
		})
	}
	sort.Slice(facts.Hosts, func(i, j int) bool { return facts.Hosts[i].IP < facts.Hosts[j].IP })
	for key, packets := range a.hostMACs {
		facts.HostMACs = append(facts.HostMACs, model.HostMACDelta{IP: key.ip, MAC: key.mac, Packets: packets})
	}
	sort.Slice(facts.HostMACs, func(i, j int) bool {
		if facts.HostMACs[i].IP != facts.HostMACs[j].IP {
			return facts.HostMACs[i].IP < facts.HostMACs[j].IP
		}
		return facts.HostMACs[i].MAC < facts.HostMACs[j].MAC
	})
	for key, count := range a.hostPorts {
		facts.HostPorts = append(facts.HostPorts, model.HostPortDelta{IP: key.ip, Transport: key.transport, Port: key.port, Packets: count.packets, Bytes: count.bytes})
	}
	sort.Slice(facts.HostPorts, func(i, j int) bool {
		if facts.HostPorts[i].IP != facts.HostPorts[j].IP {
			return facts.HostPorts[i].IP < facts.HostPorts[j].IP
		}
		if facts.HostPorts[i].Transport != facts.HostPorts[j].Transport {
			return facts.HostPorts[i].Transport < facts.HostPorts[j].Transport
		}
		return facts.HostPorts[i].Port < facts.HostPorts[j].Port
	})
	for key, entry := range a.arp {
		facts.ARP = append(facts.ARP, model.ARPDelta{IP: key.ip, MAC: key.mac, Packets: entry.packets, FirstTSNs: entry.firstTS, LastTSNs: entry.lastTS})
	}
	sort.Slice(facts.ARP, func(i, j int) bool {
		if facts.ARP[i].IP != facts.ARP[j].IP {
			return facts.ARP[i].IP < facts.ARP[j].IP
		}
		return facts.ARP[i].MAC < facts.ARP[j].MAC
	})
	facts.DHCP = append([]model.DHCPEvent(nil), a.dhcp...)
	facts.DNSMessages = append([]model.DNSMessage(nil), a.dnsMessages...)
	facts.HTTPMessages = append([]model.HTTPMessage(nil), a.httpMessages...)
	facts.TLSMessages = append([]model.TLSMessage(nil), a.tlsMessages...)
	facts.Certificates = append([]model.Certificate(nil), a.certificates...)
	facts.Credentials = append([]model.Credential(nil), a.credentials...)
	facts.Files = append([]model.ExtractedFile(nil), a.files...)
	return facts
}

// ResetBatch clears the batch accumulators while keeping the stateful TCP map and the path intern cache.
func (a *Analyzer) ResetBatch() {
	a.layers = map[layerKey]*layerCount{}
	a.hosts = map[string]*hostCount{}
	a.hostMACs = map[macKey]int64{}
	a.hostPorts = map[portKey]*portCount{}
	a.arp = map[arpKey]*arpCount{}
	a.dhcp = nil
	a.dnsMessages = nil
	a.httpMessages = nil
	a.tlsMessages = nil
	a.certificates = nil
	a.credentials = nil
	a.files = nil
}
