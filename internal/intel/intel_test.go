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
	"testing"

	"net/netip"
)

func TestDetectKind(t *testing.T) {
	cases := map[string]string{
		"8.8.8.8":                          KindIP,
		"2001:db8::1":                      KindIP,
		"10.0.0.0/8":                       KindIP,
		"evil.example":                     KindDomain,
		"http://bad.example/path":          KindURL,
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": KindJA3,
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": KindHash,
		"payload.exe":      KindFile,
		"not an indicator": "",
	}
	for input, want := range cases {
		if got := DetectKind(input); got != want {
			t.Errorf("DetectKind(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestParseList(t *testing.T) {
	text := `# comment
8.8.8.8
10.20.0.0/16, evil.example
http://bad.example/a; aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa | e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
not-valid !!
`
	got, skipped := ParseList(text)
	if len(got) != 6 || skipped != 1 {
		t.Fatalf("ParseList = %+v skipped=%d", got, skipped)
	}
	wantKinds := []string{KindIP, KindIP, KindDomain, KindURL, KindJA3, KindHash}
	for i, kind := range wantKinds {
		if got[i].Kind != kind {
			t.Errorf("entry %d kind = %q, want %q", i, got[i].Kind, kind)
		}
	}
}

func TestMatchList(t *testing.T) {
	entries := []IoCInput{
		{Kind: KindIP, Value: "10.20.0.0/16"},
		{Kind: KindIP, Value: "8.8.8.8"},
		{Kind: KindDomain, Value: "evil.example"},
		{Kind: KindHash, Value: "abc"},
	}
	if ok, why := MatchList(entries, KindIP, "10.20.1.5"); !ok || why != "cidr:10.20.0.0/16" {
		t.Errorf("cidr match = %v %q", ok, why)
	}
	if ok, _ := MatchList(entries, KindIP, "8.8.8.8"); !ok {
		t.Error("exact ip did not match")
	}
	if ok, _ := MatchList(entries, KindIP, "8.8.4.4"); ok {
		t.Error("wrong ip matched")
	}
	if ok, why := MatchList(entries, KindDomain, "a.b.evil.example"); !ok || why != "domain:evil.example" {
		t.Errorf("subdomain match = %v %q", ok, why)
	}
	if ok, _ := MatchList(entries, KindHash, "ABC"); !ok {
		t.Error("hash did not match case-insensitively")
	}
}

func TestParseGeoIPAndLookup(t *testing.T) {
	text := `cidr,country,country_code,asn,org
8.8.8.0/24,United States,US,AS15169,Google LLC
8.8.8.8,United States,US,AS15169,Google Specific
bad-line
10.0.0.0/8,Private,PRIVATE,AS0,LAN
`
	entries, skipped := ParseGeoIP(text)
	if len(entries) != 3 || skipped != 2 {
		t.Fatalf("ParseGeoIP entries=%+v skipped=%d", entries, skipped)
	}
	db := NewGeoDB(entries)
	if info, ok := db.Lookup("8.8.8.8"); !ok || info.Org != "Google Specific" || info.ASN != "AS15169" {
		t.Errorf("longest prefix lookup = %+v %v", info, ok)
	}
	if info, ok := db.Lookup("8.8.8.9"); !ok || info.Org != "Google LLC" || info.CountryCode != "US" {
		t.Errorf("cidr lookup = %+v %v", info, ok)
	}
	if _, ok := db.Lookup("1.1.1.1"); ok {
		t.Error("unexpected geo match for 1.1.1.1")
	}
	if internal, label := ClassifyIP("192.168.1.1"); !internal || label != "Private" {
		t.Errorf("private classify = %v %q", internal, label)
	}
	if internal, _ := ClassifyIP("8.8.8.8"); internal {
		t.Error("public IP classified internal")
	}
}

func TestParseGeoIPQuotedAndEmptyFields(t *testing.T) {
	text := `cidr,country,country_code,asn,org
8.8.8.0/24,United States,,AS15169,Google LLC
1.1.1.0/24,,AU,AS13335,"Cloudflare, Inc."
9.9.9.0/24;Germany;DE;AS19281;Quad9;9
2001:db8::/32	Testland	TL	AS64500	Test Org
`
	entries, skipped := ParseGeoIP(text)
	if len(entries) != 4 || skipped != 1 {
		t.Fatalf("ParseGeoIP entries=%+v skipped=%d", entries, skipped)
	}
	if e := entries[0]; e.Country != "United States" || e.CountryCode != "" || e.ASN != "AS15169" || e.Org != "Google LLC" {
		t.Errorf("empty middle field shifted = %+v", e)
	}
	if e := entries[1]; e.Country != "" || e.CountryCode != "AU" || e.ASN != "AS13335" || e.Org != "Cloudflare, Inc." {
		t.Errorf("quoted org = %+v", e)
	}
	if e := entries[2]; e.Country != "Germany" || e.CountryCode != "DE" || e.Org != "Quad9;9" {
		t.Errorf("semicolon record = %+v", e)
	}
	if e := entries[3]; e.Country != "Testland" || e.CountryCode != "TL" || e.Org != "Test Org" {
		t.Errorf("tab record = %+v", e)
	}
}

func TestMatcherAndGeoDBIndexes(t *testing.T) {
	m := NewMatcher([]IoCInput{
		{Kind: KindIP, Value: "10.0.0.0/8"},
		{Kind: KindIP, Value: "10.20.0.0/16"},
		{Kind: KindIP, Value: "8.8.8.8"},
		{Kind: KindDomain, Value: "evil.example"},
		{Kind: KindHash, Value: "abc"},
	})
	if ok, why := m.Match(KindIP, "10.20.1.5"); !ok || why != "cidr:10.20.0.0/16" {
		t.Errorf("longest cidr match = %v %q", ok, why)
	}
	if ok, why := m.Match(KindIP, "8.8.8.8"); !ok || why != "ip:8.8.8.8" {
		t.Errorf("exact ip match = %v %q", ok, why)
	}
	if ok, why := m.Match(KindDomain, "a.b.evil.example"); !ok || why != "domain:evil.example" {
		t.Errorf("domain suffix match = %v %q", ok, why)
	}
	if ok, _ := m.Match(KindHash, "ABC"); !ok {
		t.Error("hash match should be case-insensitive")
	}
	if ok, _ := m.Match(KindDomain, "notexample.com"); ok {
		t.Error("domain suffix matched unrelated domain")
	}
	db := NewGeoDB([]GeoEntry{
		{Prefix: mustPrefix(t, "2001:db8::/32"), Country: "Testland", CountryCode: "TL"},
		{Prefix: mustPrefix(t, "2001:db8:1::/48"), Country: "Innerland", CountryCode: "IN"},
	})
	if info, ok := db.Lookup("2001:db8:1::5"); !ok || info.CountryCode != "IN" {
		t.Errorf("ipv6 longest prefix = %+v %v", info, ok)
	}
	if info, ok := db.Lookup("2001:db8:2::5"); !ok || info.CountryCode != "TL" {
		t.Errorf("ipv6 outer prefix = %+v %v", info, ok)
	}
}

func mustPrefix(t *testing.T, raw string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
