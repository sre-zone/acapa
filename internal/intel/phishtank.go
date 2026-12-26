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
	"encoding/csv"
	"errors"
	"fmt"
	"html"
	"io"
	"net/netip"
	"net/url"
	"strings"
)

// parsePhishTank reads a PhishTank export such as online-valid.csv: one verified, online phishing URL a record among other
// columns. ok says whether the text is one. The URL of a record is the indicator, under http and under https, with the port
// and the fragment left out, as a captured request names it. The host alone is not an indicator: phishing pages also sit on
// services anyone publishes on, document hosts and link shorteners among them, which a capture is full of for good reasons.
func parsePhishTank(text string) (entries []IoCInput, skipped int, ok bool) {
	reader := csv.NewReader(strings.NewReader(strings.TrimPrefix(text, "\ufeff")))
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true
	reader.ReuseRecord = true
	header, err := reader.Read()
	if err != nil {
		return nil, 0, false
	}
	urlAt := -1
	for i, name := range header {
		if strings.EqualFold(strings.TrimSpace(name), "url") {
			urlAt = i
		}
	}
	if urlAt < 0 || !hasColumn(header, "phish_id") {
		return nil, 0, false
	}
	for {
		record, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || urlAt >= len(record) {
			skipped++
			continue
		}
		resource, valid := webResource(record[urlAt])
		if !valid {
			skipped++
			continue
		}
		entries = append(entries,
			IoCInput{Kind: KindURL, Value: "http://" + resource},
			IoCInput{Kind: KindURL, Value: "https://" + resource})
	}
	return entries, skipped, true
}

func hasColumn(header []string, name string) bool {
	for _, column := range header {
		if strings.EqualFold(strings.TrimSpace(column), name) {
			return true
		}
	}
	return false
}

// webResource is the host of an http or https URL and what follows it, as a captured request names the resource: the host in
// lower case without its port or its user, the path ("/" where there is none) and the query as they were written, and no
// fragment. ok is false for anything else.
func webResource(raw string) (resource string, ok bool) {
	// Some records carry HTML entities, "&amp;" for "&"; a request line has the character itself.
	for i := 0; i < 3; i++ {
		unescaped := html.UnescapeString(raw)
		if unescaped == raw {
			break
		}
		raw = unescaped
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.Unmap().String()
	} else if !domainRe.MatchString(host) {
		return "", false
	}
	resource = host + u.EscapedPath()
	if resource == host {
		resource += "/"
	}
	if u.RawQuery != "" {
		resource += "?" + minimalEscape(u.RawQuery)
	}
	return resource, true
}

// minimalEscape writes the bytes a request line does not carry as they are, the space, control and non-ASCII bytes among
// them, in percent notation, as a browser does.
func minimalEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= 0x20 || c >= 0x7f {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}
