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
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

var (
	suppressionProtocolRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,15}$`)
	suppressionDomainRe   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?)*$`)
	alertPortRe           = regexp.MustCompile(`(?i)(?:tcp\.|udp\.)?port\s*==\s*(\d+)`)
)

// NormalizeSuppression validates and canonicalizes a suppression match type and value.
func NormalizeSuppression(matchType, value string) (string, string, error) {
	mt := strings.ToLower(strings.TrimSpace(matchType))
	if mt == "" {
		mt = model.SuppressionMatchEntity
	}
	switch mt {
	case model.SuppressionMatchEntity:
		value = strings.TrimSpace(value)
		if len(value) > 512 {
			return "", "", fmt.Errorf("value is too long (max 512 bytes)")
		}
	case model.SuppressionMatchCIDR:
		prefix, err := parseSuppressionCIDR(value)
		if err != nil {
			return "", "", err
		}
		value = prefix.String()
	case model.SuppressionMatchDomainSuffix:
		v := strings.ToLower(strings.TrimSpace(value))
		v = strings.TrimPrefix(v, "*.")
		v = strings.TrimPrefix(v, ".")
		v = strings.TrimSuffix(v, ".")
		if v == "" || len(v) > 253 || !suppressionDomainRe.MatchString(v) {
			return "", "", fmt.Errorf("invalid domain suffix %q", value)
		}
		value = v
	case model.SuppressionMatchPort:
		start, end, err := parseSuppressionPort(value)
		if err != nil {
			return "", "", err
		}
		if start == end {
			value = strconv.Itoa(start)
		} else {
			value = fmt.Sprintf("%d-%d", start, end)
		}
	case model.SuppressionMatchProtocol:
		v := strings.ToLower(strings.TrimSpace(value))
		if !suppressionProtocolRe.MatchString(v) {
			return "", "", fmt.Errorf("invalid protocol %q", value)
		}
		value = v
	default:
		return "", "", fmt.Errorf("invalid match_type %q: want entity, cidr, domain_suffix, port or protocol", matchType)
	}
	return mt, value, nil
}

func parseSuppressionCIDR(value string) (netip.Prefix, error) {
	raw := strings.TrimSpace(value)
	var prefix netip.Prefix
	if p, err := netip.ParsePrefix(raw); err == nil {
		prefix = p
	} else if addr, err := netip.ParseAddr(raw); err == nil {
		addr = addr.Unmap()
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	} else {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", value)
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", value)
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked(), nil
}

// ValidateSuppressionExpiry rejects timestamps that cannot be represented as positive Unix nanoseconds.
func ValidateSuppressionExpiry(expiresAt *time.Time) error {
	if expiresAt == nil || expiresAt.IsZero() {
		return nil
	}
	t := expiresAt.UTC()
	if !t.After(time.Unix(0, 0).UTC()) || t.After(time.Date(2262, 4, 11, 23, 47, 16, 0, time.UTC)) {
		return fmt.Errorf("expires_at is out of range")
	}
	return nil
}

func parseSuppressionPort(value string) (int, int, error) {
	raw := strings.TrimSpace(value)
	parts := strings.Split(raw, "-")
	if len(parts) > 2 {
		return 0, 0, fmt.Errorf("invalid port %q", value)
	}
	start, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || start < 1 || start > 65535 {
		return 0, 0, fmt.Errorf("invalid port %q", value)
	}
	if len(parts) == 1 {
		return start, start, nil
	}
	end, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil || end < 1 || end > 65535 || end < start {
		return 0, 0, fmt.Errorf("invalid port range %q", value)
	}
	return start, end, nil
}

func suppressionMatchType(s model.Suppression) string {
	mt := strings.ToLower(strings.TrimSpace(s.MatchType))
	if mt == "" {
		return model.SuppressionMatchEntity
	}
	return mt
}

func matchesSuppression(alert model.Alert, s model.Suppression, now time.Time) bool {
	if alert.RuleID != s.RuleID {
		return false
	}
	if s.ExpiresAt != nil && !s.ExpiresAt.Time.IsZero() && !now.Before(s.ExpiresAt.Time) {
		return false
	}
	switch suppressionMatchType(s) {
	case model.SuppressionMatchEntity:
		if s.Value == "" {
			return true
		}
		for _, e := range alert.Entities {
			if strings.EqualFold(e.Value, s.Value) {
				return true
			}
		}
	case model.SuppressionMatchCIDR:
		prefix, err := parseSuppressionCIDR(s.Value)
		if err != nil {
			return false
		}
		for _, e := range alert.Entities {
			addr, err := netip.ParseAddr(strings.TrimSpace(e.Value))
			if err == nil && prefix.Contains(addr.Unmap()) {
				return true
			}
		}
	case model.SuppressionMatchDomainSuffix:
		suffix := strings.ToLower(strings.TrimSpace(s.Value))
		if suffix == "" {
			return false
		}
		for _, e := range alert.Entities {
			if !strings.EqualFold(e.Kind, model.EntityDomain) {
				continue
			}
			v := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(e.Value), "."))
			if v == suffix || strings.HasSuffix(v, "."+suffix) {
				return true
			}
		}
	case model.SuppressionMatchPort:
		start, end, err := parseSuppressionPort(s.Value)
		if err != nil {
			return false
		}
		for _, port := range alertPorts(alert) {
			if port >= start && port <= end {
				return true
			}
		}
	case model.SuppressionMatchProtocol:
		want := strings.ToLower(strings.TrimSpace(s.Value))
		if want == "" {
			return false
		}
		for _, token := range alertFilterTokens(alert.Filter) {
			if token == want || strings.HasPrefix(token, want+".") {
				return true
			}
		}
	}
	return false
}

func alertPorts(alert model.Alert) []int {
	var ports []int
	for _, m := range alertPortRe.FindAllStringSubmatch(alert.Filter, -1) {
		if n, err := strconv.Atoi(m[1]); err == nil && n >= 1 && n <= 65535 {
			ports = append(ports, n)
		}
	}
	for _, e := range alert.Entities {
		if strings.EqualFold(e.Kind, "port") {
			if n, err := strconv.Atoi(strings.TrimSpace(e.Value)); err == nil && n >= 1 && n <= 65535 {
				ports = append(ports, n)
			}
		}
	}
	return ports
}

func alertFilterTokens(filter string) []string {
	replaced := strings.NewReplacer("&&", " ", "||", " ", "(", " ", ")", " ", "!", " ").Replace(strings.ToLower(filter))
	return strings.Fields(replaced)
}

func suppressedBy(alert model.Alert, suppressions []model.Suppression, now time.Time) bool {
	for _, s := range suppressions {
		if matchesSuppression(alert, s, now) {
			return true
		}
	}
	return false
}
