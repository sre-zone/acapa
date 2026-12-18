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

package tlsdec

import (
	"encoding/hex"
	"sort"
	"strings"
)

const (
	MaxKeylogBytes = 1 << 20

	SourceDSB = "pcapng-dsb"

	LabelClientRandom    = "CLIENT_RANDOM"
	LabelClientEarly     = "CLIENT_EARLY_TRAFFIC_SECRET"
	LabelClientHandshake = "CLIENT_HANDSHAKE_TRAFFIC_SECRET"
	LabelServerHandshake = "SERVER_HANDSHAKE_TRAFFIC_SECRET"
	LabelClientTraffic   = "CLIENT_TRAFFIC_SECRET_0"
	LabelServerTraffic   = "SERVER_TRAFFIC_SECRET_0"
	LabelEarlyExporter   = "EARLY_EXPORTER_SECRET"
	LabelExporter        = "EXPORTER_SECRET"
)

var validLabels = map[string]bool{
	LabelClientRandom:    true,
	LabelClientEarly:     true,
	LabelClientHandshake: true,
	LabelServerHandshake: true,
	LabelClientTraffic:   true,
	LabelServerTraffic:   true,
	LabelEarlyExporter:   true,
	LabelExporter:        true,
}

// Key is one normalized entry from an SSLKEYLOGFILE text.
type Key struct {
	Label        string
	ClientRandom string
	Secret       string
	Source       string
}

// KeylogResult summarizes ParseKeylog. Lines counts non-empty non-comment lines, Accepted counts valid lines (duplicates included), Skipped counts invalid lines, and Keys holds unique entries sorted by label and client random.
type KeylogResult struct {
	Lines    int
	Accepted int
	Skipped  int
	Keys     []Key
}

// ParseKeylog parses SSLKEYLOGFILE text (LABEL <hex client random> <hex secret>) into normalized unique keys.
func ParseKeylog(text, source string) KeylogResult {
	text = strings.TrimPrefix(text, "\ufeff")
	result := KeylogResult{Keys: []Key{}}
	source = strings.TrimSpace(source)
	type id struct{ label, random string }
	order := []id{}
	byID := map[id]Key{}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		result.Lines++
		fields := strings.Fields(line)
		if len(fields) != 3 {
			result.Skipped++
			continue
		}
		label := strings.ToUpper(fields[0])
		random := strings.ToLower(fields[1])
		secret := strings.ToLower(fields[2])
		if !validLabels[label] || len(random) != 64 || !validHex(random) {
			result.Skipped++
			continue
		}
		if len(secret) < 32 || len(secret) > 128 || !validHex(secret) {
			result.Skipped++
			continue
		}
		decoded, err := hex.DecodeString(secret)
		if err != nil || len(decoded) < 16 || len(decoded) > 64 {
			result.Skipped++
			continue
		}
		result.Accepted++
		key := id{label: label, random: random}
		if _, ok := byID[key]; !ok {
			order = append(order, key)
		}
		byID[key] = Key{Label: label, ClientRandom: random, Secret: secret, Source: source}
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].label != order[j].label {
			return order[i].label < order[j].label
		}
		return order[i].random < order[j].random
	})
	for _, key := range order {
		result.Keys = append(result.Keys, byID[key])
	}
	return result
}

func validHex(s string) bool {
	if len(s)%2 != 0 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
