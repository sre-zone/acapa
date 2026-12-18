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
	ExternalURLs []IntelLink `json:"external_urls"`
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
}

// IntelReport is one filtered page of indicators plus library counts and capture-wide summary.
type IntelReport struct {
	Total     int64            `json:"total"`
	Summary   IntelSummary     `json:"summary"`
	Libraries IntelLibraries   `json:"libraries"`
	Items     []IntelIndicator `json:"items"`
}

// IntelImportResult reports how many entries an import parsed and now exist in the library.
type IntelImportResult struct {
	Imported int64 `json:"imported"`
	Skipped  int64 `json:"skipped"`
	Total    int64 `json:"total"`
}
