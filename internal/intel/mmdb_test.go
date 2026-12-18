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
	"testing"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func countryRecord(code, name string) map[string]any {
	return map[string]any{
		"country": map[string]any{"iso_code": code, "names": map[string]any{"en": name}},
	}
}

func asnRecord(asn uint64, org string) map[string]any {
	return map[string]any{
		"autonomous_system_number":       asn,
		"autonomous_system_organization": org,
	}
}

func TestParseMMDBCountryAndASN(t *testing.T) {
	country := testpackets.BuildMMDB(4, "GeoLite2-Country", []testpackets.MMDBEntry{
		{Prefix: "203.0.0.0/16", Value: countryRecord("US", "United States")},
		{Prefix: "203.0.113.0/24", Value: countryRecord("CA", "Canada")},
		{Prefix: "198.51.100.0/24", Value: countryRecord("DE", "Germany")},
	})
	db, err := ParseMMDB(country)
	if err != nil {
		t.Fatalf("ParseMMDB country: %v", err)
	}
	if db.Kind() != "country" || db.Metadata().IPVersion != 4 || db.Metadata().RecordSize != 24 || db.Metadata().DatabaseType != "GeoLite2-Country" {
		t.Errorf("country metadata = %+v kind=%q", db.Metadata(), db.Kind())
	}
	for _, tc := range []struct {
		ip      string
		country string
		code    string
	}{
		{ip: "203.0.113.5", country: "Canada", code: "CA"},
		{ip: "203.0.1.5", country: "United States", code: "US"},
		{ip: "198.51.100.9", country: "Germany", code: "DE"},
	} {
		info, ok := db.Lookup(tc.ip)
		if !ok || info.Country != tc.country || info.CountryCode != tc.code || info.ASN != "" {
			t.Errorf("country lookup %s = %+v ok=%v", tc.ip, info, ok)
		}
	}
	if info, ok := db.Lookup("192.0.2.1"); ok {
		t.Errorf("unknown country lookup = %+v", info)
	}
	if _, ok := db.Lookup("not-an-ip"); ok {
		t.Errorf("invalid IP made a lookup succeed")
	}

	asn := testpackets.BuildMMDB(4, "GeoLite2-ASN", []testpackets.MMDBEntry{
		{Prefix: "203.0.0.0/16", Value: asnRecord(64500, "Example Net")},
		{Prefix: "203.0.113.0/24", Value: asnRecord(15169, "Google LLC")},
		{Prefix: "198.51.100.0/24", Value: asnRecord(64496, "Doc Org")},
	})
	adb, err := ParseMMDB(asn)
	if err != nil {
		t.Fatalf("ParseMMDB asn: %v", err)
	}
	if adb.Kind() != "asn" {
		t.Errorf("asn kind = %q", adb.Kind())
	}
	for _, tc := range []struct {
		ip  string
		asn string
		org string
	}{
		{ip: "203.0.113.5", asn: "AS15169", org: "Google LLC"},
		{ip: "203.0.1.5", asn: "AS64500", org: "Example Net"},
		{ip: "198.51.100.9", asn: "AS64496", org: "Doc Org"},
	} {
		info, ok := adb.Lookup(tc.ip)
		if !ok || info.ASN != tc.asn || info.Org != tc.org || info.Country != "" {
			t.Errorf("asn lookup %s = %+v ok=%v", tc.ip, info, ok)
		}
	}
	if info, ok := adb.Lookup("192.0.2.1"); ok {
		t.Errorf("unknown asn lookup = %+v", info)
	}
}

func TestParseMMDBIPv6(t *testing.T) {
	data := testpackets.BuildMMDB(6, "GeoLite2-Country", []testpackets.MMDBEntry{
		{Prefix: "2001:db8::/32", Value: countryRecord("JP", "Japan")},
	})
	db, err := ParseMMDB(data)
	if err != nil {
		t.Fatalf("ParseMMDB v6: %v", err)
	}
	if db.Metadata().IPVersion != 6 {
		t.Errorf("ip version = %d", db.Metadata().IPVersion)
	}
	if info, ok := db.Lookup("2001:db8::1"); !ok || info.CountryCode != "JP" || info.Country != "Japan" {
		t.Errorf("v6 lookup = %+v ok=%v", info, ok)
	}
	if info, ok := db.Lookup("2001:db9::1"); ok {
		t.Errorf("unknown v6 lookup = %+v", info)
	}
	if info, ok := db.Lookup("203.0.113.5"); ok {
		t.Errorf("v4 lookup in v6 db = %+v", info)
	}
}

func TestGeoDBWithMMDBMerge(t *testing.T) {
	country := testpackets.BuildMMDB(4, "GeoLite2-Country", []testpackets.MMDBEntry{
		{Prefix: "203.0.113.0/24", Value: countryRecord("US", "United States")},
		{Prefix: "198.51.100.0/24", Value: countryRecord("DE", "Germany")},
	})
	asn := testpackets.BuildMMDB(4, "GeoLite2-ASN", []testpackets.MMDBEntry{
		{Prefix: "203.0.113.0/24", Value: asnRecord(15169, "Google LLC")},
		{Prefix: "198.51.100.0/24", Value: asnRecord(64496, "Doc Org")},
	})
	cdb, err := ParseMMDB(country)
	if err != nil {
		t.Fatal(err)
	}
	adb, err := ParseMMDB(asn)
	if err != nil {
		t.Fatal(err)
	}
	prefix, _ := netip.ParsePrefix("203.0.113.0/24")
	csvEntries := []GeoEntry{{Prefix: prefix, Country: "Customland", CountryCode: "XX", ASN: "AS999", Org: "Custom Org"}}
	db := NewGeoDB(csvEntries).WithMMDB(cdb, adb)
	info, ok := db.Lookup("203.0.113.5")
	if !ok || info.CountryCode != "XX" || info.Country != "Customland" || info.ASN != "AS999" || info.Org != "Custom Org" {
		t.Errorf("csv should win over mmdb: %+v ok=%v", info, ok)
	}
	db = NewGeoDB(nil).WithMMDB(cdb, adb)
	info, ok = db.Lookup("203.0.113.5")
	if !ok || info.CountryCode != "US" || info.Country != "United States" || info.ASN != "AS15169" || info.Org != "Google LLC" {
		t.Errorf("mmdb merge lookup = %+v ok=%v", info, ok)
	}
	info, ok = db.Lookup("198.51.100.7")
	if !ok || info.CountryCode != "DE" || info.ASN != "AS64496" || info.Org != "Doc Org" {
		t.Errorf("mmdb merge second lookup = %+v ok=%v", info, ok)
	}
	if info, ok := db.Lookup("192.0.2.1"); ok {
		t.Errorf("unknown merge lookup = %+v", info)
	}
	partial := NewGeoDB([]GeoEntry{{Prefix: prefix, CountryCode: "XX"}}).WithMMDB(cdb, adb)
	info, ok = partial.Lookup("203.0.113.5")
	if !ok || info.CountryCode != "XX" || info.ASN != "AS15169" || info.Org != "Google LLC" || info.Country != "United States" {
		t.Errorf("partial csv merge = %+v ok=%v", info, ok)
	}
}

func TestParseMMDBInvalidInputs(t *testing.T) {
	valid := testpackets.BuildMMDB(4, "GeoLite2-Country", []testpackets.MMDBEntry{
		{Prefix: "203.0.113.0/24", Value: countryRecord("US", "United States")},
	})
	for name, data := range map[string][]byte{
		"empty":        nil,
		"no marker":    []byte("not an mmdb file"),
		"truncated":    valid[:len(valid)/2],
		"cut metadata": valid[:len(valid)-8],
	} {
		if _, err := ParseMMDB(data); err == nil {
			t.Errorf("%s: ParseMMDB succeeded, want error", name)
		}
	}
}

func TestMMDBPointerDecode(t *testing.T) {
	d := mmdbDecoder{data: []byte{0x20, 0x02, 0x42, 'o', 'k', 0, 0, 0}, base: 0, dataStart: 0, dataEnd: 8, budget: mmdbMaxDecodeSteps}
	v, next, err := d.decode(0, 0)
	if err != nil || v != "ok" || next != 2 {
		t.Errorf("pointer size 0 decode = %v next=%d err=%v", v, next, err)
	}
	big := make([]byte, 2052)
	big[0], big[1], big[2] = 0x28, 0x00, 0x00
	big[2048], big[2049], big[2050], big[2051] = 0x43, 'a', 'b', 'c'
	d = mmdbDecoder{data: big, base: 0, dataStart: 0, dataEnd: len(big), budget: mmdbMaxDecodeSteps}
	v, next, err = d.decode(0, 0)
	if err != nil || v != "abc" || next != 3 {
		t.Errorf("pointer size 1 decode = %v next=%d err=%v", v, next, err)
	}
	cycle := mmdbDecoder{data: []byte{0x20, 0x00}, base: 0, dataStart: 0, dataEnd: 2, budget: 1000}
	if _, _, err := cycle.decode(0, 0); err == nil {
		t.Errorf("cyclic pointer decode succeeded")
	}
}

func TestMMDBRecordSizes(t *testing.T) {
	m28 := &MMDB{data: []byte{0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x02}, meta: MMDBMetadata{RecordSize: 28, NodeCount: 1000}, nodeBytes: 7}
	left, err := m28.readRecord(0, 0)
	if err != nil || left != 1 {
		t.Errorf("28-bit left record = %d, %v; want 1", left, err)
	}
	right, err := m28.readRecord(0, 1)
	if err != nil || right != 2 {
		t.Errorf("28-bit right record = %d, %v; want 2", right, err)
	}
	m32 := &MMDB{data: []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}, meta: MMDBMetadata{RecordSize: 32, NodeCount: 1000}, nodeBytes: 8}
	left, err = m32.readRecord(0, 0)
	if err != nil || left != 0x01020304 {
		t.Errorf("32-bit left record = %#x, %v", left, err)
	}
	right, err = m32.readRecord(0, 1)
	if err != nil || right != 0x05060708 {
		t.Errorf("32-bit right record = %#x, %v", right, err)
	}
}

func TestMMDBDecodeBudget(t *testing.T) {
	d := mmdbDecoder{data: []byte{0xE2, 0x42, 'k', '1', 0x42, 'v', '1', 0x42, 'k', '2', 0x42, 'v', '2'}, base: 0, dataStart: 0, dataEnd: 13, budget: 3}
	if _, _, err := d.decode(0, 0); err == nil {
		t.Fatalf("decode with exhausted budget succeeded")
	}
}

func TestMMDBShortUint128(t *testing.T) {
	// Extended type 10 (uint128) with a 4-byte payload.
	d := mmdbDecoder{data: []byte{0x04, 0x03, 1, 2, 3, 4, 0x42, 'o', 'k'}, base: 0, dataStart: 0, dataEnd: 9, budget: 100}
	v, next, err := d.decode(0, 0)
	if err != nil || next != 6 {
		t.Fatalf("short uint128 = %v next=%d err=%v", v, next, err)
	}
	if b, ok := v.([]byte); !ok || len(b) != 4 || b[0] != 1 || b[3] != 4 {
		t.Fatalf("short uint128 value = %#v", v)
	}
}
