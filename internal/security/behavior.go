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

package security

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

const (
	beaconMinConnections       = 8
	beaconRegularMaxDispersion = 0.25
	beaconJitterMaxDispersion  = 0.75
	beaconMaxSizeDispersion    = 0.15
	beaconMinIntervalNS        = int64(time.Second)
	longConnMinDurationNS      = int64(300 * time.Second)
	longConnMaxBytes           = 8 * 1024
)

var behaviorRuleIDs = []string{"beacon_regular", "beacon_jitter", "long_connection"}

func init() {
	for _, id := range behaviorRuleIDs {
		ruleIDs[id] = true
	}
}

func parseIP(value string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func validIP(value string) bool {
	_, ok := parseIP(value)
	return ok
}

func publicIP(value string) bool {
	addr, ok := parseIP(value)
	if !ok {
		return false
	}
	return addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLoopback() &&
		!addr.IsLinkLocalUnicast() && !addr.IsMulticast() && !addr.IsUnspecified()
}

func excludedBehaviorPort(port int) bool {
	switch port {
	case 53, 123, 67, 68, 5353:
		return true
	default:
		return false
	}
}

func medianValue(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	copied := append([]float64(nil), values...)
	sort.Float64s(copied)
	mid := len(copied) / 2
	if len(copied)%2 == 1 {
		return copied[mid]
	}
	return (copied[mid-1] + copied[mid]) / 2
}

func normalizedMAD(values []float64) (float64, float64) {
	if len(values) == 0 {
		return 0, 0
	}
	med := medianValue(values)
	if med <= 0 {
		return med, 0
	}
	deviations := make([]float64, len(values))
	for i, v := range values {
		deviations[i] = absFloat(v - med)
	}
	return med, medianValue(deviations) / med
}

func absFloat(v float64) float64 {
	if v < 0 {
		return -v
	}
	return v
}

func behaviorFilter(c ConnectionFact) string {
	parts := []string{"ip.addr==" + c.SrcIP}
	if c.DstIP != "" && c.DstIP != c.SrcIP {
		parts = append(parts, "ip.addr=="+c.DstIP)
	}
	if c.DstPort > 0 {
		parts = append(parts, "port=="+strconv.Itoa(c.DstPort))
	}
	return strings.Join(parts, " && ")
}

func evaluateBehavior(facts Facts, b *alertBuilder, out *[]model.Alert) {
	groups := map[string][]ConnectionFact{}
	for _, c := range facts.Connections {
		if !validIP(c.SrcIP) || !validIP(c.DstIP) || c.DstPort <= 0 || c.DstPort > 65535 {
			continue
		}
		if strings.EqualFold(c.Transport, "TCP") && !c.SynSeen {
			continue
		}
		if excludedBehaviorPort(c.DstPort) {
			continue
		}
		if !publicIP(c.SrcIP) && !publicIP(c.DstIP) {
			continue
		}
		key := c.SrcIP + "|" + c.DstIP + "|" + strconv.Itoa(c.DstPort)
		groups[key] = append(groups[key], c)
	}
	for _, key := range sortedStringKeys(groups) {
		conns := groups[key]
		sort.SliceStable(conns, func(i, j int) bool {
			if conns[i].StartNS != conns[j].StartNS {
				return conns[i].StartNS < conns[j].StartNS
			}
			return conns[i].FirstSeq < conns[j].FirstSeq
		})
		if len(conns) >= beaconMinConnections {
			beaconRule(conns, key, b, out)
		}
		for _, c := range conns {
			longConnectionRule(c, b, out)
		}
	}
}

func beaconRule(conns []ConnectionFact, key string, b *alertBuilder, out *[]model.Alert) {
	intervals := make([]float64, 0, len(conns)-1)
	for i := 1; i < len(conns); i++ {
		delta := conns[i].StartNS - conns[i-1].StartNS
		if delta <= 0 {
			return
		}
		intervals = append(intervals, float64(delta))
	}
	medianInterval, dispersion := normalizedMAD(intervals)
	if medianInterval < float64(beaconMinIntervalNS) {
		return
	}
	sizes := make([]float64, len(conns))
	for i, c := range conns {
		sizes[i] = float64(c.Bytes)
	}
	_, sizeDispersion := normalizedMAD(sizes)
	ruleID, title, severity := "", "", ""
	switch {
	case dispersion <= beaconRegularMaxDispersion && sizeDispersion <= beaconMaxSizeDispersion:
		ruleID, title, severity = "beacon_regular", "周期性信标回连", SeverityHigh
	case dispersion <= beaconJitterMaxDispersion && sizeDispersion <= beaconMaxSizeDispersion:
		ruleID, title, severity = "beacon_jitter", "抖动信标回连", SeverityMedium
	default:
		return
	}
	first := conns[0]
	lastConn := conns[len(conns)-1]
	seen := map[entityKey]bool{}
	var entities []model.SecurityEntity
	appendEntity(&entities, seen, model.EntityIP, first.SrcIP)
	appendEntity(&entities, seen, model.EntityIP, first.DstIP)
	alert := model.Alert{
		RuleID: ruleID, Title: title, Severity: severity, Category: CategoryC2,
		Description: fmt.Sprintf("源 IP %s 向 %s:%d 发起 %d 个连接，间隔中位数约 %.1f 秒、间隔离散度 %.2f、字节离散度 %.2f，疑似周期性 C2 信标",
			first.SrcIP, first.DstIP, first.DstPort, len(conns), medianInterval/float64(time.Second), dispersion, sizeDispersion),
		Remediation: "核实目的主机与域名是否为业务监控/更新服务，否则阻断可疑回连并排查失陷主机",
		Technique:   "T1071", TechniqueName: "Application Layer Protocol", Tactic: "Command and Control", KillChain: KillChainC2,
		Entities: entities, EvidenceSeq: first.FirstSeq, Filter: behaviorFilter(first),
		Count: int64(len(conns)), FirstTS: nanoPtr(first.StartNS), LastTS: nanoPtr(lastConn.EndNS),
	}
	b.add(out, alert, key)
}

func longConnectionRule(c ConnectionFact, b *alertBuilder, out *[]model.Alert) {
	if !validIP(c.SrcIP) || !validIP(c.DstIP) || c.EndNS <= c.StartNS || !publicIP(c.DstIP) {
		return
	}
	if strings.EqualFold(c.Transport, "TCP") && !c.SynSeen {
		return
	}
	duration := c.EndNS - c.StartNS
	if duration < longConnMinDurationNS || c.Bytes >= longConnMaxBytes {
		return
	}
	seen := map[entityKey]bool{}
	var entities []model.SecurityEntity
	appendEntity(&entities, seen, model.EntityIP, c.SrcIP)
	appendEntity(&entities, seen, model.EntityIP, c.DstIP)
	alert := model.Alert{
		RuleID: "long_connection", Title: "长时间低流量连接", Severity: SeverityMedium, Category: CategoryC2,
		Description: fmt.Sprintf("源 IP %s 与 %s:%d 保持连接约 %.1f 秒但仅传输 %d 字节，疑似长连接保活或隐蔽 C2 通道",
			c.SrcIP, c.DstIP, c.DstPort, float64(duration)/float64(time.Second), c.Bytes),
		Remediation: "确认该长连接对应的进程与业务用途，必要时阻断异常外联并检查主机",
		Technique:   "T1071", TechniqueName: "Application Layer Protocol", Tactic: "Command and Control", KillChain: KillChainC2,
		Entities: entities, EvidenceSeq: c.FirstSeq, Filter: behaviorFilter(c),
		Count: 1, FirstTS: nanoPtr(c.StartNS), LastTS: nanoPtr(c.EndNS),
	}
	b.add(out, alert, fmt.Sprintf("%s|%s:%d|%d", c.SrcIP, c.DstIP, c.DstPort, c.StartNS))
}
