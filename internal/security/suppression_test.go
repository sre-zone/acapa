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
	"strings"
	"testing"
	"time"

	"github.com/sre-zone/acapa/internal/model"
)

func TestNormalizeSuppression(t *testing.T) {
	for _, tc := range []struct {
		matchType string
		value     string
		wantType  string
		wantValue string
	}{
		{matchType: "", value: " 10.0.0.1 ", wantType: "entity", wantValue: "10.0.0.1"},
		{matchType: "entity", value: "", wantType: "entity", wantValue: ""},
		{matchType: "CIDR", value: "10.0.0.0/8", wantType: "cidr", wantValue: "10.0.0.0/8"},
		{matchType: "cidr", value: "10.0.0.1", wantType: "cidr", wantValue: "10.0.0.1/32"},
		{matchType: "cidr", value: "2001:db8::1", wantType: "cidr", wantValue: "2001:db8::1/128"},
		{matchType: "cidr", value: "10.1.2.3/8", wantType: "cidr", wantValue: "10.0.0.0/8"},
		{matchType: "domain_suffix", value: "*.Example.COM", wantType: "domain_suffix", wantValue: "example.com"},
		{matchType: "domain_suffix", value: ".example.com.", wantType: "domain_suffix", wantValue: "example.com"},
		{matchType: "port", value: " 80 ", wantType: "port", wantValue: "80"},
		{matchType: "port", value: "8000- 9000", wantType: "port", wantValue: "8000-9000"},
		{matchType: "protocol", value: " TCP ", wantType: "protocol", wantValue: "tcp"},
	} {
		mt, value, err := NormalizeSuppression(tc.matchType, tc.value)
		if err != nil || mt != tc.wantType || value != tc.wantValue {
			t.Errorf("NormalizeSuppression(%q,%q) = %q,%q,%v; want %q,%q", tc.matchType, tc.value, mt, value, err, tc.wantType, tc.wantValue)
		}
	}
	for _, tc := range []struct{ matchType, value string }{
		{"nope", "x"},
		{"cidr", "not-a-cidr"},
		{"domain_suffix", ""},
		{"domain_suffix", "bad domain"},
		{"domain_suffix", "a..b"},
		{"port", "0"},
		{"port", "70000"},
		{"port", "90-80"},
		{"port", "1-2-3"},
		{"protocol", "bad proto!"},
		{"entity", strings.Repeat("a", 513)},
	} {
		if mt, value, err := NormalizeSuppression(tc.matchType, tc.value); err == nil {
			t.Errorf("NormalizeSuppression(%q,%q) = %q,%q, want error", tc.matchType, tc.value, mt, value)
		}
	}
}

func TestAdvancedSuppressionMatching(t *testing.T) {
	future := model.NewNanoTime(time.Now().UTC().Add(time.Hour))
	past := model.NewNanoTime(time.Now().UTC().Add(-time.Hour))
	alert := model.Alert{
		RuleID: "port_scan",
		Entities: []model.SecurityEntity{
			{Kind: model.EntityIP, Value: "10.0.0.9"},
			{Kind: model.EntityDomain, Value: "evil.example.com"},
		},
		Filter: "tcp.port==22 && ip.addr==10.0.0.9",
	}
	now := time.Now().UTC()
	for _, tc := range []struct {
		name string
		sup  model.Suppression
		want bool
	}{
		{name: "wrong rule", sup: model.Suppression{RuleID: "other", MatchType: "entity"}, want: false},
		{name: "entity wildcard", sup: model.Suppression{RuleID: "port_scan", MatchType: "entity"}, want: true},
		{name: "entity case-insensitive", sup: model.Suppression{RuleID: "port_scan", MatchType: "entity", Value: "EVIL.EXAMPLE.COM"}, want: true},
		{name: "cidr match", sup: model.Suppression{RuleID: "port_scan", MatchType: "cidr", Value: "10.0.0.0/8"}, want: true},
		{name: "cidr miss", sup: model.Suppression{RuleID: "port_scan", MatchType: "cidr", Value: "192.168.0.0/16"}, want: false},
		{name: "mapped cidr", sup: model.Suppression{RuleID: "port_scan", MatchType: "cidr", Value: "::ffff:10.0.0.0/104"}, want: true},
		{name: "domain suffix", sup: model.Suppression{RuleID: "port_scan", MatchType: "domain_suffix", Value: "example.com"}, want: true},
		{name: "domain suffix boundary", sup: model.Suppression{RuleID: "port_scan", MatchType: "domain_suffix", Value: "ample.com"}, want: false},
		{name: "domain suffix ignores non-domain entities", sup: model.Suppression{RuleID: "port_scan", MatchType: "domain_suffix", Value: "100"}, want: false},
		{name: "port exact", sup: model.Suppression{RuleID: "port_scan", MatchType: "port", Value: "22"}, want: true},
		{name: "port range", sup: model.Suppression{RuleID: "port_scan", MatchType: "port", Value: "20-25"}, want: true},
		{name: "port miss", sup: model.Suppression{RuleID: "port_scan", MatchType: "port", Value: "23"}, want: false},
		{name: "protocol", sup: model.Suppression{RuleID: "port_scan", MatchType: "protocol", Value: "tcp"}, want: true},
		{name: "protocol miss", sup: model.Suppression{RuleID: "port_scan", MatchType: "protocol", Value: "http"}, want: false},
		{name: "expires future", sup: model.Suppression{RuleID: "port_scan", MatchType: "entity", ExpiresAt: &future}, want: true},
		{name: "expires past", sup: model.Suppression{RuleID: "port_scan", MatchType: "entity", ExpiresAt: &past}, want: false},
		{name: "unknown match type", sup: model.Suppression{RuleID: "port_scan", MatchType: "regex", Value: ".*"}, want: false},
	} {
		if got := matchesSuppression(alert, tc.sup, now); got != tc.want {
			t.Errorf("%s: matchesSuppression = %v, want %v", tc.name, got, tc.want)
		}
	}
	if !suppressedBy(alert, []model.Suppression{{RuleID: "port_scan", MatchType: "cidr", Value: "10.0.0.9/32"}}, now) {
		t.Errorf("suppressedBy cidr = false, want true")
	}
	if suppressedBy(alert, []model.Suppression{{RuleID: "port_scan", MatchType: "cidr", Value: "10.0.0.8/32"}}, now) {
		t.Errorf("suppressedBy cidr miss = true, want false")
	}
}

func TestSuppressionExpiryRange(t *testing.T) {
	for _, tc := range []struct {
		name    string
		t       time.Time
		wantErr bool
	}{
		{"valid", time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC), false},
		{"before epoch", time.Date(1969, 12, 31, 0, 0, 0, 0, time.UTC), true},
		{"exact epoch", time.Unix(0, 0).UTC(), true},
		{"after max", time.Date(2300, 1, 1, 0, 0, 0, 0, time.UTC), true},
	} {
		err := ValidateSuppressionExpiry(&tc.t)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: ValidateSuppressionExpiry = %v, wantErr %v", tc.name, err, tc.wantErr)
		}
	}
	if err := ValidateSuppressionExpiry(nil); err != nil {
		t.Errorf("nil expiry error = %v", err)
	}
}
