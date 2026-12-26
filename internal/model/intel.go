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

package model

// IntelLink is one external intelligence lookup entry for an indicator.
type IntelLink struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// IntelIndicator is one scored IP, domain, fingerprint, certificate, hash, file or URL indicator.
type IntelIndicator struct {
	Value        string      `json:"value"`
	Kind         string      `json:"kind"`
	Sources      []string    `json:"sources"`
	Level        string      `json:"level"`
	Score        int         `json:"score"`
	Confidence   int         `json:"confidence"`
	Signals      []string    `json:"signals"`
	Techniques   []string    `json:"techniques"`
	Country      string      `json:"country"`
	CountryCode  string      `json:"country_code"`
	ASN          string      `json:"asn"`
	Org          string      `json:"org"`
	Internal     bool        `json:"internal"`
	Allowlisted  bool        `json:"allowlisted"`
	LocalMatch   bool        `json:"local_match"`
	LocalNote    string      `json:"local_note"`
	Verdict      string      `json:"verdict"`
	VerdictNote  string      `json:"verdict_note"`
	ExternalURLs []IntelLink `json:"external_urls"`
}

// Analyst indicator verdicts that override the automatic intel grade.
const (
	IntelVerdictBenign     = "benign"
	IntelVerdictSuspicious = "suspicious"
	IntelVerdictMalicious  = "malicious"
)

// ValidIntelVerdict reports whether s is one of the persisted analyst verdicts.
func ValidIntelVerdict(s string) bool {
	switch s {
	case IntelVerdictBenign, IntelVerdictSuspicious, IntelVerdictMalicious:
		return true
	}
	return false
}

// IntelVerdict is the persisted analyst verdict for one capture indicator.
type IntelVerdict struct {
	Kind      string   `json:"kind"`
	Value     string   `json:"value"`
	Verdict   string   `json:"verdict"`
	Note      string   `json:"note"`
	UpdatedAt NanoTime `json:"updated_at"`
}

// IntelSummary is the capture-wide indicator summary before kind/level/query filtering.
type IntelSummary struct {
	Total        int64            `json:"total"`
	LocalMatches int64            `json:"local_matches"`
	Allowlisted  int64            `json:"allowlisted"`
	Internal     int64            `json:"internal"`
	Public       int64            `json:"public"`
	ByKind       map[string]int64 `json:"by_kind"`
	ByLevel      map[string]int64 `json:"by_level"`
}

// IntelLibraries reports the sizes of the local IoC, allowlist and GeoIP libraries.
type IntelLibraries struct {
	IoCs      int64 `json:"iocs"`
	Allowlist int64 `json:"allowlist"`
	GeoIP     int64 `json:"geoip"`
	MMDB      int64 `json:"mmdb"`
}

// IntelReport is one filtered page of indicators plus library counts and capture-wide summary.
type IntelReport struct {
	Total     int64            `json:"total"`
	Summary   IntelSummary     `json:"summary"`
	Libraries IntelLibraries   `json:"libraries"`
	Items     []IntelIndicator `json:"items"`
}

// IntelLibraryState is what became of one threat intel library when the library directory was read at start-up: ready,
// missing, empty or invalid.
type IntelLibraryState struct {
	Name    string    `json:"name"`
	State   string    `json:"state"`
	Files   []string  `json:"files"`
	Entries int64     `json:"entries"`
	Error   string    `json:"error"`
	BuiltAt *NanoTime `json:"built_at"`
}

// IntelLibraryStatus says where the threat intel libraries were read from and what became of each.
type IntelLibraryStatus struct {
	Dir       string              `json:"dir"`
	Libraries []IntelLibraryState `json:"libraries"`
}
