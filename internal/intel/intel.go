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

package intel

import (
	"net/netip"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	KindIP     = "ip"
	KindDomain = "domain"
	KindURL    = "url"
	KindHash   = "hash"
	KindJA3    = "ja3"
	KindJA4    = "ja4"
	KindFile   = "file"
	KindCert   = "cert"
)

var (
	domainRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?)+$`)
	splitRe  = regexp.MustCompile(`[,;\t|]+`)
	hexRe    = regexp.MustCompile(`^[0-9a-f]+$`)
	fileExts = map[string]bool{
		".exe": true, ".dll": true, ".bin": true, ".ps1": true, ".bat": true, ".cmd": true, ".js": true,
		".jar": true, ".msi": true, ".doc": true, ".docx": true, ".pdf": true, ".zip": true, ".txt": true,
		".sh": true, ".py": true, ".php": true, ".asp": true, ".aspx": true, ".jsp": true, ".vbs": true,
		".scr": true, ".so": true, ".elf": true, ".apk": true, ".iso": true, ".img": true,
	}
)

// IoCInput is one normalized indicator value imported from a local list.
type IoCInput struct {
	Kind  string
	Value string
}

// GeoEntry is one CIDR-to-country/ASN mapping imported from a local GeoIP list.
type GeoEntry struct {
	Prefix      netip.Prefix
	Country     string
	CountryCode string
	ASN         string
	Org         string
}

// GeoInfo is the resolved geo/ASN metadata of one IP address.
type GeoInfo struct {
	Country     string
	CountryCode string
	ASN         string
	Org         string
}

// DetectKind classifies a raw indicator string into a supported indicator kind.
func DetectKind(value string) string {
	v := strings.TrimSpace(value)
	if v == "" {
		return ""
	}
	if _, err := netip.ParseAddr(v); err == nil {
		return KindIP
	}
	if _, err := netip.ParsePrefix(v); err == nil {
		return KindIP
	}
	low := strings.ToLower(v)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return KindURL
	}
	if hexRe.MatchString(low) {
		switch len(low) {
		case 32:
			return KindJA3
		case 40, 64:
			return KindHash
		}
	}
	if !strings.ContainsAny(low, " /\\") && fileExts[filepath.Ext(low)] {
		return KindFile
	}
	if domainRe.MatchString(low) {
		return KindDomain
	}
	return ""
}

// ParseList parses a line-based local IoC or allowlist text, accepting CSV/TSV fields and comment lines.
func ParseList(text string) ([]IoCInput, int) {
	var out []IoCInput
	skipped := 0
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		found := false
		for _, field := range splitRe.Split(line, -1) {
			value := strings.Trim(strings.TrimSpace(field), `"'`)
			if value == "" {
				continue
			}
			if kind := DetectKind(value); kind != "" {
				out = append(out, IoCInput{Kind: kind, Value: value})
				found = true
			}
		}
		if !found {
			skipped++
		}
	}
	return out, skipped
}

// ParseGeoIP parses CSV/TSV lines of "cidr,country,country_code,asn,org".
func ParseGeoIP(text string) ([]GeoEntry, int) {
	var out []GeoEntry
	skipped := 0
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		fields := splitRe.Split(line, -1)
		for i := range fields {
			fields[i] = strings.Trim(strings.TrimSpace(fields[i]), `"'`)
		}
		if len(fields) < 2 || strings.EqualFold(fields[0], "cidr") || strings.EqualFold(fields[0], "network") {
			skipped++
			continue
		}
		var prefix netip.Prefix
		var err error
		if strings.Contains(fields[0], "/") {
			prefix, err = netip.ParsePrefix(fields[0])
		} else {
			addr, aerr := netip.ParseAddr(fields[0])
			if aerr != nil {
				err = aerr
			} else {
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
		}
		if err != nil {
			skipped++
			continue
		}
		entry := GeoEntry{Prefix: prefix.Masked(), Country: fields[1]}
		if len(fields) > 2 {
			entry.CountryCode = fields[2]
		}
		if len(fields) > 3 {
			entry.ASN = fields[3]
		}
		if len(fields) > 4 {
			entry.Org = strings.TrimSpace(strings.Join(fields[4:], ","))
		}
		if entry.Country == "" && entry.CountryCode == "" && entry.ASN == "" && entry.Org == "" {
			skipped++
			continue
		}
		out = append(out, entry)
	}
	return out, skipped
}

func normalizeAddress(value string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// MatchList returns whether value matches any entry of a local IoC or allowlist list.
func MatchList(entries []IoCInput, kind, value string) (bool, string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return false, ""
	}
	addr, addrOK := normalizeAddress(value)
	lowValue := strings.ToLower(strings.TrimSuffix(value, "."))
	for _, e := range entries {
		switch kind {
		case KindIP:
			if e.Kind != KindIP {
				continue
			}
			if strings.Contains(e.Value, "/") {
				if prefix, err := netip.ParsePrefix(e.Value); err == nil && addrOK && prefix.Contains(addr) {
					return true, "cidr:" + prefix.String()
				}
				continue
			}
			if eAddr, ok := normalizeAddress(e.Value); ok && addrOK && eAddr == addr {
				return true, "ip:" + eAddr.String()
			}
		case KindDomain:
			if e.Kind != KindDomain {
				continue
			}
			ev := strings.ToLower(strings.TrimSuffix(e.Value, "."))
			if lowValue == ev || strings.HasSuffix(lowValue, "."+ev) {
				return true, "domain:" + ev
			}
		default:
			if strings.EqualFold(strings.TrimSpace(e.Value), value) {
				return true, e.Kind + ":" + value
			}
		}
	}
	return false, ""
}

// GeoDB is a longest-prefix-first collection of GeoIP entries.
type GeoDB struct {
	entries []GeoEntry
}

// NewGeoDB sorts entries so lookups prefer the most specific CIDR.
func NewGeoDB(entries []GeoEntry) GeoDB {
	copied := append([]GeoEntry(nil), entries...)
	sort.SliceStable(copied, func(i, j int) bool {
		if copied[i].Prefix.Bits() != copied[j].Prefix.Bits() {
			return copied[i].Prefix.Bits() > copied[j].Prefix.Bits()
		}
		return copied[i].Prefix.String() < copied[j].Prefix.String()
	})
	return GeoDB{entries: copied}
}

// Lookup resolves the most specific country/ASN entry containing ip.
func (g GeoDB) Lookup(ip string) (GeoInfo, bool) {
	addr, ok := normalizeAddress(ip)
	if !ok {
		return GeoInfo{}, false
	}
	for _, e := range g.entries {
		if e.Prefix.Contains(addr) {
			return GeoInfo{Country: e.Country, CountryCode: e.CountryCode, ASN: e.ASN, Org: e.Org}, true
		}
	}
	return GeoInfo{}, false
}

// ClassifyIP marks private, loopback, link-local, multicast and unspecified addresses.
func ClassifyIP(ip string) (bool, string) {
	addr, ok := normalizeAddress(ip)
	if !ok {
		return false, ""
	}
	switch {
	case addr.IsPrivate():
		return true, "Private"
	case addr.IsLoopback():
		return true, "Loopback"
	case addr.IsLinkLocalUnicast():
		return true, "Link-Local"
	case addr.IsMulticast():
		return true, "Multicast"
	case addr.IsUnspecified():
		return true, "Unspecified"
	}
	return false, ""
}
