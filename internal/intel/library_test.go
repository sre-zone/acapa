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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/testpackets"
)

// c2List is the shape of a cybercrime-tracker list: one C2 address a line, as "host/path" without a scheme.
const c2List = "103.147.185.68/o2/login.php\nachillharpfestival.ie/wp-content/plugins/dbzytgojke/mail.php\n" +
	"193.56.146.60:44413/GtHODfM/qilZw/\n103.147.185.68/o2/login.php\n85.95.247.26\n"

func writeLibrary(t *testing.T, dir, name string, content []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
		t.Fatal(err)
	}
}

func statesByName(libs Libraries) map[string]LibraryState {
	out := map[string]LibraryState{}
	for _, state := range libs.States {
		out[state.Name] = state
	}
	return out
}

func TestParseListReadsHostAndPathLines(t *testing.T) {
	entries, skipped := ParseList(c2List + "Example.COM\nhttp://bad.example/a; e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nnot a host !!/x\n")
	got := map[string]bool{}
	for _, e := range entries {
		got[e.Kind+"="+e.Value] = true
	}
	want := []string{
		"ip=103.147.185.68", "url=http://103.147.185.68/o2/login.php", "url=https://103.147.185.68/o2/login.php",
		"domain=achillharpfestival.ie", "url=http://achillharpfestival.ie/wp-content/plugins/dbzytgojke/mail.php",
		"url=https://achillharpfestival.ie/wp-content/plugins/dbzytgojke/mail.php",
		"ip=193.56.146.60", "url=http://193.56.146.60:44413/GtHODfM/qilZw/", "url=https://193.56.146.60:44413/GtHODfM/qilZw/",
		"ip=85.95.247.26", "domain=Example.COM", "url=http://bad.example/a", "hash=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("indicator %q is missing from %+v", w, entries)
		}
	}
	// The line the list repeats gives its indicators twice here; the library keeps them once.
	if len(entries) != len(want)+3 || skipped != 1 {
		t.Errorf("ParseList = %+v skipped %d; want the %d indicators and those of the repeated line, 1 line skipped", entries, skipped, len(want))
	}
}

// phishTank is the shape of online-valid.csv: one verified, online phishing URL a record among other columns.
const phishTank = `phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target
1,http://Example.COM:8080/panel/login.php?next=/home#top,http://www.phishtank.com/phish_detail.php?phish_id=1,2026-12-25T13:09:37+00:00,yes,2026-12-25T13:31:37+00:00,yes,Other
2,"https://evil.example/a,b?x=1&amp;y=2","http://www.phishtank.org/phish_detail.php?phish_id=2",2026-12-25T13:09:37+00:00,yes,2026-12-25T13:31:37+00:00,yes,"PayPal, Inc."
3,https://btcchange24.sbs,http://www.phishtank.com/phish_detail.php?phish_id=3,2026-12-25T13:09:37+00:00,yes,2026-12-25T13:31:37+00:00,yes,Other
4,https://docs.google.com/document/d/1AbC/edit,http://www.phishtank.com/phish_detail.php?phish_id=4,2026-12-25T13:09:37+00:00,yes,2026-12-25T13:31:37+00:00,yes,Google
5,https://someone@185.199.110.153/site/index.html,http://www.phishtank.com/phish_detail.php?phish_id=5,2026-12-25T13:09:37+00:00,yes,2026-12-25T13:31:37+00:00,yes,Apple
6,https://certificadodigitaldnielectrónico.com/x,http://www.phishtank.com/phish_detail.php?phish_id=6,2026-12-25T13:09:37+00:00,yes,2026-12-25T13:31:37+00:00,yes,Other
7,https://spaces.example/my page?q=a b,http://www.phishtank.com/phish_detail.php?phish_id=7,2026-12-25T13:09:37+00:00,yes,2026-12-25T13:31:37+00:00,yes,Other
8,not a url,http://www.phishtank.com/phish_detail.php?phish_id=8,2026-12-25T13:09:37+00:00,yes,2026-12-25T13:31:37+00:00,yes,Other
`

func TestParseListReadsPhishTankRecords(t *testing.T) {
	entries, skipped := ParseList(phishTank)
	got := map[string]bool{}
	for _, e := range entries {
		got[e.Kind+"="+e.Value] = true
	}
	want := []string{
		"url=http://example.com/panel/login.php?next=/home", "url=https://example.com/panel/login.php?next=/home",
		"url=http://evil.example/a,b?x=1&y=2", "url=https://evil.example/a,b?x=1&y=2",
		"url=http://btcchange24.sbs/", "url=https://btcchange24.sbs/",
		"url=http://docs.google.com/document/d/1AbC/edit", "url=https://docs.google.com/document/d/1AbC/edit",
		"url=http://185.199.110.153/site/index.html", "url=https://185.199.110.153/site/index.html",
		"url=http://spaces.example/my%20page?q=a%20b", "url=https://spaces.example/my%20page?q=a%20b",
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("indicator %q is missing from %+v", w, entries)
		}
	}
	if len(entries) != len(want) || skipped != 2 {
		t.Errorf("ParseList = %d indicators, %d records skipped; want the %d URLs under http and https and 2 records skipped", len(entries), skipped, len(want))
	}
	// The host alone is no indicator: phishing also lives on services anyone publishes on.
	for value := range got {
		if !strings.HasPrefix(value, "url=") {
			t.Errorf("indicator %s is not a URL", value)
		}
	}
	if matched, _ := NewMatcher(entries).Match(KindDomain, "docs.google.com"); matched {
		t.Error("the host of a phishing URL on a document service matched")
	}
	// A CSV without the PhishTank columns is read as any other list.
	entries, _ = ParseList("name,url\nExample,https://evil.example/x\n")
	if len(entries) != 1 || entries[0].Value != "https://evil.example/x" {
		t.Errorf("ParseList of another CSV = %+v; want the one URL in it read as a list line", entries)
	}
}

func TestLoadDirReadsTheLibrariesOfTheDirectory(t *testing.T) {
	dir := t.TempDir()
	for name, state := range statesByName(LoadDir(filepath.Join(dir, "lib"))) {
		if state.State != LibraryMissing || state.Error != "" || state.Files != nil {
			t.Errorf("library %s of a directory that does not exist = %+v; want it missing and nothing else", name, state)
		}
	}

	country := testpackets.BuildMMDB(4, "GeoLite2-Country", []testpackets.MMDBEntry{
		{Prefix: "93.184.216.0/24", Value: countryRecord("TL", "Testland")},
	})
	asn := testpackets.BuildMMDB(4, "GeoLite2-ASN", []testpackets.MMDBEntry{
		{Prefix: "93.184.216.0/24", Value: asnRecord(64512, "MMDB Org")},
	})
	writeLibrary(t, dir, "GeoLite2-Country.mmdb", country)
	writeLibrary(t, dir, "GeoLite2-ASN.mmdb", asn)
	writeLibrary(t, dir, "all.php", []byte(c2List))
	writeLibrary(t, dir, "extra-iocs.txt", []byte("evil.example\nachillharpfestival.ie\n"))
	writeLibrary(t, dir, "online-valid.csv", []byte("phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n"+
		"1,http://achillharpfestival.ie/panel/login.php,http://www.phishtank.com/phish_detail.php?phish_id=1,2026-12-25T13:09:37+00:00,yes,2026-12-25T13:31:37+00:00,yes,Other\n"))
	writeLibrary(t, dir, "allowlist.txt", []byte("10.0.0.1\n"))
	writeLibrary(t, dir, "geoip.csv", []byte("cidr,country,country_code,asn,org\n8.8.8.0/24,United States,US,AS15169,Google LLC\n"))
	// Notes, hidden files and directories are no library.
	writeLibrary(t, dir, "README.md", []byte("1.2.3.4 is an example address"))
	writeLibrary(t, dir, ".notes", []byte("1.2.3.4"))
	if err := os.Mkdir(filepath.Join(dir, "backup"), 0o755); err != nil {
		t.Fatal(err)
	}

	libs := LoadDir(dir)
	states := statesByName(libs)
	built := time.Unix(1700000000, 0).UTC()
	for name, want := range map[string]LibraryState{
		LibraryCountry:   {State: LibraryReady, Files: []string{"GeoLite2-Country.mmdb"}, BuiltAt: built},
		LibraryASN:       {State: LibraryReady, Files: []string{"GeoLite2-ASN.mmdb"}, BuiltAt: built},
		LibraryIoC:       {State: LibraryReady, Files: []string{"all.php", "extra-iocs.txt", "online-valid.csv"}, Entries: 13},
		LibraryAllowlist: {State: LibraryReady, Files: []string{"allowlist.txt"}, Entries: 1},
		LibraryGeoIP:     {State: LibraryReady, Files: []string{"geoip.csv"}, Entries: 1},
	} {
		if got := states[name]; got.State != want.State || strings.Join(got.Files, ",") != strings.Join(want.Files, ",") ||
			got.Entries != want.Entries || !got.BuiltAt.Equal(want.BuiltAt) || got.Error != "" {
			t.Errorf("library %s = %+v; want state %q, files %v, %d entries, built %v", name, got, want.State, want.Files, want.Entries, want.BuiltAt)
		}
	}
	if libs.Dir != dir || libs.Counts != (LibraryCounts{IoCs: 13, Allowlist: 1, GeoIP: 1, MMDB: 2}) {
		t.Errorf("libraries = dir %q counts %+v; want dir %q and 13 IoCs, 1 allowlist entry, 1 GeoIP entry, 2 MMDBs", libs.Dir, libs.Counts, dir)
	}

	for _, c := range []struct{ kind, value string }{
		{KindIP, "103.147.185.68"}, {KindDomain, "achillharpfestival.ie"},
		{KindURL, "https://achillharpfestival.ie/wp-content/plugins/dbzytgojke/mail.php"},
		{KindURL, "http://193.56.146.60:44413/GtHODfM/qilZw/"}, {KindDomain, "evil.example"},
	} {
		if matched, _ := libs.IoCs.Match(c.kind, c.value); !matched {
			t.Errorf("IoC %s %s does not match", c.kind, c.value)
		}
	}
	if matched, _ := libs.IoCs.Match(KindIP, "1.2.3.4"); matched {
		t.Error("an address from the notes matches the IoC library")
	}
	if matched, _ := libs.IoCs.Match(KindURL, "https://achillharpfestival.ie/wp-admin/"); matched {
		t.Error("a path the library does not list matches")
	}
	if matched, _ := libs.Allowlist.Match(KindIP, "10.0.0.1"); !matched {
		t.Error("the allowlisted address does not match")
	}
	if info, ok := libs.Geo.Lookup("8.8.8.8"); !ok || info.Country != "United States" || info.ASN != "AS15169" {
		t.Errorf("GeoIP entry lookup = %+v %v", info, ok)
	}
	if info, ok := libs.Geo.Lookup("93.184.216.34"); !ok || info.Country != "Testland" || info.ASN != "AS64512" || info.Org != "MMDB Org" {
		t.Errorf("MMDB lookup = %+v %v; want Testland from the country database and AS64512 MMDB Org from the other", info, ok)
	}
}

func TestLoadDirReportsLibrariesItCannotUse(t *testing.T) {
	cases := []struct {
		name, library, file, content string
		want                         LibraryState
	}{
		{"empty database", LibraryASN, "GeoLite2-ASN.mmdb", "", LibraryState{State: LibraryEmpty, Files: []string{"GeoLite2-ASN.mmdb"}}},
		{"damaged database", LibraryCountry, "GeoLite2-Country.mmdb", "not a database",
			LibraryState{State: LibraryInvalid, Files: []string{"GeoLite2-Country.mmdb"}, Error: "x"}},
		{"list without indicators", LibraryIoC, "all.php", "# nothing yet\n\n", LibraryState{State: LibraryEmpty, Files: []string{"all.php"}}},
		{"saved web page", LibraryIoC, "iocs.html", "<!DOCTYPE html>\n<html><body>loading</body></html>",
			LibraryState{State: LibraryInvalid, Files: []string{"iocs.html"}, Error: "x"}},
		{"binary file", LibraryIoC, "list.dat", "MZ\x00\x00\x00evil.example",
			LibraryState{State: LibraryInvalid, Files: []string{"list.dat"}, Error: "x"}},
		{"GeoIP list without networks", LibraryGeoIP, "geoip.txt", "cidr,country\n", LibraryState{State: LibraryEmpty, Files: []string{"geoip.txt"}}},
	}
	for _, c := range cases {
		dir := t.TempDir()
		writeLibrary(t, dir, c.file, []byte(c.content))
		states := statesByName(LoadDir(dir))
		got, want := states[c.library], c.want
		if got.State != want.State || strings.Join(got.Files, ",") != strings.Join(want.Files, ",") ||
			(got.Error == "") != (want.Error == "") || got.Entries != 0 {
			t.Errorf("%s: library %s = %+v; want state %q with files %v and an error %v", c.name, c.name, got, want.State, want.Files, want.Error != "")
		}
	}
}
