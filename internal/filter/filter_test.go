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

package filter

import (
	"reflect"
	"strings"
	"testing"
)

func TestCompile(t *testing.T) {
	cases := []struct {
		expr string
		sql  string
		args []any
	}{
		{"", "", nil},
		{"   ", "", nil},
		{"tcp", "(transport = 'TCP')", nil},
		{"tcp.port == 443", "(COALESCE(src_port = ?, 0) OR COALESCE(dst_port = ?, 0))", []any{int64(443), int64(443)}},
		{"tcp.srcport>=1024 && udp.dstport<53", "(COALESCE(src_port >= ?, 0) AND COALESCE(dst_port < ?, 0))", []any{int64(1024), int64(53)}},
		{"tcp.port==443 && ip.addr==192.168.1.0/24",
			"((COALESCE(src_port = ?, 0) OR COALESCE(dst_port = ?, 0)) AND (acapa_ip_in_cidr(src_ip, ?) OR acapa_ip_in_cidr(dst_ip, ?)))",
			[]any{int64(443), int64(443), "192.168.1.0/24", "192.168.1.0/24"}},
		{"ip.src==10.0.0.1", "(src_ip = ?)", []any{"10.0.0.1"}},
		{"ip.src!=10.0.0.0/8", "NOT (acapa_ip_in_cidr(src_ip, ?))", []any{"10.0.0.0/8"}},
		{"ip.addr==2001:db8::1", "(src_ip = ? OR dst_ip = ?)", []any{"2001:db8::1", "2001:db8::1"}},
		{"eth.addr == AA:BB:CC:DD:EE:FF", "(src_mac COLLATE NOCASE = ? OR dst_mac COLLATE NOCASE = ?)", []any{"aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff"}},
		{"layer == tcp", "acapa_has_layer(layers, ?)", []any{"tcp"}},
		{"layer != IPV6", "NOT acapa_has_layer(layers, ?)", []any{"ipv6"}},
		{"http.request", "(app_flags & 1) != 0", nil},
		{"http.request == false", "(app_flags & 1) = 0", nil},
		{"tcp.flags.syn && !tcp.flags.ack", "((tcp_flags & 2) != 0 AND NOT ((tcp_flags & 16) != 0))", nil},
		{"tcp.analysis.retransmission", "(tcp_anomalies & 1) != 0", nil},
		{"tcp.flags == 24", "tcp_flags == ?", []any{int64(24)}},
		{"frame.number>=10 && frame.len<=100", "(seq >= ? AND wire_len <= ?)", []any{int64(10), int64(100)}},
		{"payload_len > 0", "payload_len > ?", []any{int64(0)}},
		{"malformed", "(malformed = 1)", nil},
		{"malformed != true", "malformed = ?", []any{0}},
		{"protocol == HTTP", "protocol COLLATE NOCASE = ?", []any{"HTTP"}},
		{"service == dns", "service COLLATE NOCASE = ?", []any{"dns"}},
		{"info contains \"GET /\"", `info LIKE ? ESCAPE '\'`, []any{"%GET /%"}},
		{"info contains 100%_x", `info LIKE ? ESCAPE '\'`, []any{`%100\%\_x%`}},
		{"dns || tls.handshake || (arp && !malformed)",
			"((((service IN ('dns', 'mdns') OR protocol = 'DNS')) OR (app_flags & 4) != 0) OR ((protocol = 'ARP') AND NOT ((malformed = 1))))",
			nil},
		{"syn_no_ack", "((tcp_flags & 2) != 0 AND (tcp_flags & 16) = 0)", nil},
		{"not (tcp or udp)", "NOT (((transport = 'TCP') OR (transport = 'UDP')))", nil},
		{"!(tcp.port==80 && ip.addr==10.0.0.0/8)", "NOT (((COALESCE(src_port = ?, 0) OR COALESCE(dst_port = ?, 0)) AND (acapa_ip_in_cidr(src_ip, ?) OR acapa_ip_in_cidr(dst_ip, ?))))", []any{int64(80), int64(80), "10.0.0.0/8", "10.0.0.0/8"}},
		{"true", "1 = 1", nil},
		{"false", "1 = 0", nil},
		{"dns.qry.name contains \"example\"", `dns_qname LIKE ? ESCAPE '\'`, []any{"%example%"}},
		{"dns.qry.type == AAAA", "dns_qtype COLLATE NOCASE = ?", []any{"AAAA"}},
		{"http.host == example.com", "http_host COLLATE NOCASE = ?", []any{"example.com"}},
		{"http.host contains \"EXAMPLE\"", `http_host LIKE ? ESCAPE '\'`, []any{"%EXAMPLE%"}},
		{"tls.sni == example.com", "tls_sni COLLATE NOCASE = ?", []any{"example.com"}},
		{"tls.handshake.extensions_server_name contains \"EXAMPLE\"", `tls_sni LIKE ? ESCAPE '\'`, []any{"%EXAMPLE%"}},
		{"tls.version == \"TLS 1.3\"", "tls_version COLLATE NOCASE = ?", []any{"TLS 1.3"}},
		{"http.request.method == GET", "http_method COLLATE NOCASE = ?", []any{"GET"}},
		{"http.request.uri contains \"/api\"", `http_uri LIKE ? ESCAPE '\'`, []any{"%/api%"}},
		{"http.request.uri matches \"^/api/v[0-9]+/\"", "acapa_regexp(http_uri, ?)", []any{"^/api/v[0-9]+/"}},
		{"info matches \"GET|POST\" && tcp", "(acapa_regexp(info, ?) AND (transport = 'TCP'))", []any{"GET|POST"}},
		{`dns.qry.name matches ".*\\.example\\.com$"`, "acapa_regexp(dns_qname, ?)", []any{`.*\.example\.com$`}},
		{"eth.src matches \"^aa:bb\"", "acapa_regexp(src_mac, ?)", []any{"^aa:bb"}},
		{`eth.dst matches "\\D+"`, "acapa_regexp(dst_mac, ?)", []any{`\D+`}},
		{"http.response.code >= 400", "http_status >= ?", []any{int64(400)}},
		{"ftp", "(service = 'ftp')", nil},
		{"telnet", "((service = 'telnet' OR src_port = 23 OR dst_port = 23))", nil},
		{"smtp", "((service = 'smtp' OR src_port IN (25, 587) OR dst_port IN (25, 587)))", nil},
		{"pop3", "((service = 'pop3' OR src_port = 110 OR dst_port = 110))", nil},
		{"imap", "((service = 'imap' OR src_port = 143 OR dst_port = 143))", nil},
		{"irc", "((src_port IN (194, 6667) OR dst_port IN (194, 6667)))", nil},
		{"redis", "((service = 'redis' OR src_port = 6379 OR dst_port = 6379))", nil},
		{"mqtt", "((src_port = 1883 OR dst_port = 1883))", nil},
		{"ldap", "((src_port = 389 OR dst_port = 389))", nil},
		{"snmp", "((service = 'snmp' OR src_port IN (161, 162) OR dst_port IN (161, 162)))", nil},
		{"radius", "((src_port IN (1812, 1813, 1645, 1646) OR dst_port IN (1812, 1813, 1645, 1646)))", nil},
		{"smb", "((service = 'smb' OR src_port IN (139, 445) OR dst_port IN (139, 445)))", nil},
		{"tftp", "((service = 'tftp' OR src_port = 69 OR dst_port = 69))", nil},
	}
	for _, tc := range cases {
		sql, args, err := Compile(tc.expr)
		if err != nil {
			t.Errorf("Compile(%q) error = %v", tc.expr, err)
			continue
		}
		if sql != tc.sql || !reflect.DeepEqual(args, tc.args) {
			t.Errorf("Compile(%q)\n got sql=%q args=%#v\nwant sql=%q args=%#v", tc.expr, sql, args, tc.sql, tc.args)
		}
	}
}

func TestCompileRejectsInvalidExpressions(t *testing.T) {
	cases := []struct {
		expr string
		want string
	}{
		{"bogus", "unknown field or predicate"},
		{"bogus == 1", "unknown field"},
		{"tcp ==", "expected a value"},
		{"tcp.port == \"80\"", "port must be a number"},
		{"tcp.port == 70000", "invalid port"},
		{"tcp.port contains 80", "not supported for ports"},
		{"ip.addr == not-an-ip", "invalid IP address"},
		{"ip.addr == 10.0.0.0/99", "invalid CIDR"},
		{"ip.addr contains 10.0.0", "not supported for IP"},
		{"layer == \"\"", "layer must not be empty"},
		{"layer contains tcp", "not supported for layer"},
		{"layer == " + strings.Repeat("a", 65), "longer than 64"},
		{"seq > abc", "invalid number"},
		{"http.response.code == abc", "invalid number"},
		{"seq contains 1", "not supported for seq"},
		{"malformed == maybe", "invalid boolean"},
		{"tcp.flags.syn > true", "not supported for bit fields"},
		{"(tcp", "expected ')'"},
		{"tcp &&", "unexpected end"},
		{"tcp & udp", "unexpected '&'"},
		{"info contains \"GET", "unterminated string"},
		{"info matches ^GET", "must be quoted"},
		{"info matches \"\"", "must not be empty"},
		{"info matches \"(\"", "invalid regular expression"},
		{"info matches \"" + strings.Repeat("a", maxRegexPatternLength+1) + "\"", "longer than"},
		{`tcp.port matches "^80$"`, "port must be a number"},
		{"malformed matches \"true\"", "not supported for"},
		{"\"bare\"", "must follow a field"},
		{"tcp udp", "unexpected \"udp\""},
		{strings.Repeat("a", maxFilterLength+1), "longer than"},
		{strings.Repeat("tcp && ", maxFilterTokens/2+2) + "tcp", "more than"},
		{strings.Repeat("(", maxFilterDepth+1) + "tcp" + strings.Repeat(")", maxFilterDepth+1), "nesting is deeper"},
	}
	for _, tc := range cases {
		_, _, err := Compile(tc.expr)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Compile(%q) error = %v, want one containing %q", tc.expr, err, tc.want)
		}
	}
}
