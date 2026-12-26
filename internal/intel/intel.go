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
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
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

// ParseList parses a line-based local IoC or allowlist text, accepting CSV/TSV fields and comment lines. A line of the shape
// cybercrime-tracker lists have, "host/path" or "host:port/path" without a scheme, gives the host as an indicator and the
// resource as a URL, under http and under https. A PhishTank CSV is read by parsePhishTank.
func ParseList(text string) ([]IoCInput, int) {
	if entries, skipped, ok := parsePhishTank(text); ok {
		return entries, skipped
	}
	var out []IoCInput
	skipped := 0
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if host, authority, path, ok := hostPath(line); ok {
			kind := KindDomain
			if addr, err := netip.ParseAddr(host); err == nil {
				host, kind = addr.Unmap().String(), KindIP
			}
			out = append(out, IoCInput{Kind: kind, Value: host},
				IoCInput{Kind: KindURL, Value: "http://" + authority + path},
				IoCInput{Kind: KindURL, Value: "https://" + authority + path})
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

var decimalRe = regexp.MustCompile(`^[0-9]{1,5}$`)

// hostPath splits a line that names a web resource by its host alone, "host/path" or "host:port/path": without a scheme and
// without fields, so that a list of indicators on one line keeps its reading. ok is false for any other line. authority is the
// host as a URL carries it, with its port if there is one.
func hostPath(line string) (host, authority, path string, ok bool) {
	if strings.Contains(strings.ToLower(line), "://") || strings.ContainsAny(line, ",;\t|") {
		return "", "", "", false
	}
	slash := strings.IndexByte(line, '/')
	if slash <= 0 {
		return "", "", "", false
	}
	// The host has no case; the path keeps its own.
	authority, path = strings.ToLower(strings.TrimSuffix(line[:slash], ".")), line[slash:]
	host = authority
	if h, port, err := net.SplitHostPort(authority); err == nil {
		if !decimalRe.MatchString(port) {
			return "", "", "", false
		}
		host = h
	} else if strings.Contains(authority, ":") {
		return "", "", "", false
	}
	if _, err := netip.ParseAddr(host); err != nil && !domainRe.MatchString(host) {
		return "", "", "", false
	}
	return host, authority, path, true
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
		fields, delim := splitGeoRecord(line)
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
			sep := ","
			if delim != 0 {
				sep = string(delim)
			}
			entry.Org = strings.TrimSpace(strings.Join(fields[4:], sep))
		}
		if entry.Country == "" && entry.CountryCode == "" && entry.ASN == "" && entry.Org == "" {
			skipped++
			continue
		}
		out = append(out, entry)
	}
	return out, skipped
}

// splitGeoRecord splits one GeoIP line on its first top-level delimiter among comma, semicolon, tab or pipe.
// It keeps empty fields and honours double-quoted fields (including commas and "" escapes).
func splitGeoRecord(line string) ([]string, rune) {
	delim := rune(0)
	inQuote := false
	for i := 0; i < len(line); i++ {
		r := rune(line[i])
		if r == '"' {
			if inQuote && i+1 < len(line) && line[i+1] == '"' {
				i++
				continue
			}
			inQuote = !inQuote
			continue
		}
		if inQuote {
			continue
		}
		if r == ',' || r == ';' || r == '\t' || r == '|' {
			delim = r
			break
		}
	}
	if delim == 0 {
		return []string{strings.Trim(strings.TrimSpace(line), `"'`)}, 0
	}
	var fields []string
	var b strings.Builder
	inQuote = false
	atFieldStart := true
	quoted := false
	flush := func() {
		value := b.String()
		if quoted {
			value = strings.TrimSpace(value)
		} else {
			value = strings.Trim(strings.TrimSpace(value), `"'`)
		}
		fields = append(fields, value)
		b.Reset()
		quoted = false
		atFieldStart = true
	}
	for i := 0; i < len(line); i++ {
		r := rune(line[i])
		if inQuote {
			if r == '"' {
				if i+1 < len(line) && line[i+1] == '"' {
					b.WriteByte('"')
					i++
					continue
				}
				inQuote = false
				continue
			}
			b.WriteByte(line[i])
			continue
		}
		switch {
		case r == '"' && atFieldStart:
			inQuote = true
			quoted = true
			atFieldStart = false
		case r == delim:
			flush()
		default:
			if atFieldStart && r != ' ' && r != '\t' {
				atFieldStart = false
			}
			if !atFieldStart || r == ' ' || r == '\t' {
				b.WriteByte(line[i])
			}
		}
	}
	flush()
	return fields, delim
}

func normalizeAddress(value string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// Matcher is an indexed view of a local IoC or allowlist for repeated lookups.
type Matcher struct {
	ipExact  map[netip.Addr]string
	ipPrefix map[netip.Prefix]string
	domains  map[string]string
	exact    map[string]string
}

// NewMatcher builds lookup indexes for a local list.
func NewMatcher(entries []IoCInput) Matcher {
	m := Matcher{
		ipExact:  map[netip.Addr]string{},
		ipPrefix: map[netip.Prefix]string{},
		domains:  map[string]string{},
		exact:    map[string]string{},
	}
	for _, e := range entries {
		value := strings.TrimSpace(e.Value)
		if value == "" {
			continue
		}
		switch e.Kind {
		case KindIP:
			if strings.Contains(value, "/") {
				if prefix, err := netip.ParsePrefix(value); err == nil {
					prefix = prefix.Masked()
					if _, exists := m.ipPrefix[prefix]; !exists {
						m.ipPrefix[prefix] = "cidr:" + prefix.String()
					}
				}
				continue
			}
			if addr, ok := normalizeAddress(value); ok {
				if _, exists := m.ipExact[addr]; !exists {
					m.ipExact[addr] = "ip:" + addr.String()
				}
			}
		case KindDomain:
			ev := strings.ToLower(strings.TrimSuffix(value, "."))
			if ev != "" {
				if _, exists := m.domains[ev]; !exists {
					m.domains[ev] = "domain:" + ev
				}
			}
		default:
			key := e.Kind + "\x00" + strings.ToLower(value)
			if _, exists := m.exact[key]; !exists {
				m.exact[key] = e.Kind + ":" + value
			}
		}
	}
	return m
}

// Match reports whether value matches the indexed list for kind.
func (m Matcher) Match(kind, value string) (bool, string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return false, ""
	}
	switch kind {
	case KindIP:
		addr, ok := normalizeAddress(value)
		if !ok {
			return false, ""
		}
		if why, found := m.ipExact[addr]; found {
			return true, why
		}
		for bits := addr.BitLen(); bits >= 0; bits-- {
			if why, found := m.ipPrefix[netip.PrefixFrom(addr, bits).Masked()]; found {
				return true, why
			}
		}
	case KindDomain:
		low := strings.ToLower(strings.TrimSuffix(value, "."))
		for {
			if why, found := m.domains[low]; found {
				return true, why
			}
			idx := strings.IndexByte(low, '.')
			if idx < 0 {
				break
			}
			low = low[idx+1:]
		}
	default:
		if why, found := m.exact[kind+"\x00"+strings.ToLower(value)]; found {
			return true, why
		}
	}
	return false, ""
}

// MatchList returns whether value matches any entry of a local IoC or allowlist list.
func MatchList(entries []IoCInput, kind, value string) (bool, string) {
	return NewMatcher(entries).Match(kind, value)
}

// GeoDB is a longest-prefix-first collection of GeoIP entries with optional MMDB databases.
type GeoDB struct {
	byPrefix    map[netip.Prefix]GeoInfo
	mmdbCountry *MMDB
	mmdbASN     *MMDB
}

// NewGeoDB indexes entries by masked prefix for longest-prefix lookups.
func NewGeoDB(entries []GeoEntry) GeoDB {
	byPrefix := make(map[netip.Prefix]GeoInfo, len(entries))
	for _, e := range entries {
		prefix := e.Prefix.Masked()
		if _, exists := byPrefix[prefix]; exists {
			continue
		}
		byPrefix[prefix] = GeoInfo{Country: e.Country, CountryCode: e.CountryCode, ASN: e.ASN, Org: e.Org}
	}
	return GeoDB{byPrefix: byPrefix}
}

// WithMMDB attaches optional country and ASN MMDB readers to the GeoIP resolver.
func (g GeoDB) WithMMDB(country, asn *MMDB) GeoDB {
	g.mmdbCountry = country
	g.mmdbASN = asn
	return g
}

// Lookup resolves country/ASN fields from CSV entries and fallback MMDB databases.
func (g GeoDB) Lookup(ip string) (GeoInfo, bool) {
	addr, ok := normalizeAddress(ip)
	if !ok || (len(g.byPrefix) == 0 && g.mmdbCountry == nil && g.mmdbASN == nil) {
		return GeoInfo{}, false
	}
	var info GeoInfo
	found := false
	for bits := addr.BitLen(); bits >= 0; bits-- {
		if entry, ok := g.byPrefix[netip.PrefixFrom(addr, bits).Masked()]; ok {
			info = entry
			found = true
			break
		}
	}
	merge := func(geo GeoInfo) {
		if geo.Country == "" && geo.CountryCode == "" && geo.ASN == "" && geo.Org == "" {
			return
		}
		if info.Country == "" {
			info.Country = geo.Country
		}
		if info.CountryCode == "" {
			info.CountryCode = geo.CountryCode
		}
		if info.ASN == "" {
			info.ASN = geo.ASN
		}
		if info.Org == "" {
			info.Org = geo.Org
		}
		found = true
	}
	if g.mmdbCountry != nil {
		if geo, ok := g.mmdbCountry.Lookup(ip); ok {
			merge(geo)
		}
	}
	if g.mmdbASN != nil {
		if geo, ok := g.mmdbASN.Lookup(ip); ok {
			merge(geo)
		}
	}
	return info, found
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
