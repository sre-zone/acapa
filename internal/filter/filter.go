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
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// CIDRFunc is the SQLite function that tests an IP address column against a CIDR literal.
const CIDRFunc = "acapa_ip_in_cidr"

// RegexFunc is the SQLite function that tests a text column against a regular expression.
const RegexFunc = "acapa_regexp"

const (
	maxFilterLength       = 512
	maxFilterTokens       = 128
	maxFilterDepth        = 16
	maxRegexPatternLength = 256
)

// Compile translates a display filter expression into a SQLite WHERE condition and its bind arguments.
func Compile(expr string) (string, []any, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return "", nil, nil
	}
	if len(expr) > maxFilterLength {
		return "", nil, fmt.Errorf("invalid filter: expression is longer than %d bytes", maxFilterLength)
	}
	toks, err := lex(expr)
	if err != nil {
		return "", nil, err
	}
	p := &parser{toks: toks}
	cond, err := p.parseOr()
	if err != nil {
		return "", nil, err
	}
	if p.peek().kind != tokEOF {
		return "", nil, fmt.Errorf("invalid filter: unexpected %q", p.peek().text)
	}
	return cond.sql, cond.args, nil
}

type tokKind int

const (
	tokEOF tokKind = iota
	tokWord
	tokString
	tokOp
	tokLParen
	tokRParen
)

type token struct {
	kind tokKind
	text string
}

func lex(s string) ([]token, error) {
	var toks []token
	for i := 0; i < len(s); {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}
		switch c {
		case '(':
			toks = append(toks, token{kind: tokLParen, text: "("})
			i++
		case ')':
			toks = append(toks, token{kind: tokRParen, text: ")"})
			i++
		case '&':
			if i+1 < len(s) && s[i+1] == '&' {
				toks = append(toks, token{kind: tokOp, text: "&&"})
				i += 2
			} else {
				return nil, fmt.Errorf("invalid filter: unexpected '&'")
			}
		case '|':
			if i+1 < len(s) && s[i+1] == '|' {
				toks = append(toks, token{kind: tokOp, text: "||"})
				i += 2
			} else {
				return nil, fmt.Errorf("invalid filter: unexpected '|'")
			}
		case '=':
			if i+1 < len(s) && s[i+1] == '=' {
				i += 2
			} else {
				i++
			}
			toks = append(toks, token{kind: tokOp, text: "=="})
		case '!':
			if i+1 < len(s) && s[i+1] == '=' {
				toks = append(toks, token{kind: tokOp, text: "!="})
				i += 2
			} else {
				toks = append(toks, token{kind: tokOp, text: "!"})
				i++
			}
		case '<', '>':
			op := string(c)
			i++
			if i < len(s) && s[i] == '=' {
				op += "="
				i++
			}
			toks = append(toks, token{kind: tokOp, text: op})
		case '"', '\'':
			quote := c
			i++
			var b strings.Builder
			closed := false
			for i < len(s) {
				ch := s[i]
				if ch == '\\' && i+1 < len(s) {
					i++
					switch s[i] {
					case 'n':
						b.WriteByte('\n')
					case 't':
						b.WriteByte('\t')
					default:
						b.WriteByte(s[i])
					}
					i++
					continue
				}
				if ch == quote {
					closed = true
					i++
					break
				}
				b.WriteByte(ch)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("invalid filter: unterminated string")
			}
			toks = append(toks, token{kind: tokString, text: b.String()})
		default:
			start := i
			for i < len(s) {
				ch := s[i]
				if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || strings.ContainsRune("()!<>=&|\"'", rune(ch)) {
					break
				}
				i++
			}
			toks = append(toks, token{kind: tokWord, text: s[start:i]})
		}
		if len(toks) > maxFilterTokens {
			return nil, fmt.Errorf("invalid filter: more than %d tokens", maxFilterTokens)
		}
	}
	toks = append(toks, token{kind: tokEOF})
	return toks, nil
}

type condition struct {
	sql  string
	args []any
}

type parser struct {
	toks  []token
	pos   int
	depth int
}

func (p *parser) peek() token { return p.toks[p.pos] }

func (p *parser) next() token {
	t := p.toks[p.pos]
	if p.pos < len(p.toks)-1 {
		p.pos++
	}
	return t
}

func isWord(t token, word string) bool {
	return t.kind == tokWord && strings.EqualFold(t.text, word)
}

func (p *parser) parseOr() (condition, error) {
	left, err := p.parseAnd()
	if err != nil {
		return condition{}, err
	}
	for {
		t := p.peek()
		if !(t.kind == tokOp && t.text == "||") && !isWord(t, "or") {
			return left, nil
		}
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return condition{}, err
		}
		left = condition{sql: "(" + left.sql + " OR " + right.sql + ")", args: append(left.args, right.args...)}
	}
}

func (p *parser) parseAnd() (condition, error) {
	left, err := p.parseUnary()
	if err != nil {
		return condition{}, err
	}
	for {
		t := p.peek()
		if !(t.kind == tokOp && t.text == "&&") && !isWord(t, "and") {
			return left, nil
		}
		p.next()
		right, err := p.parseUnary()
		if err != nil {
			return condition{}, err
		}
		left = condition{sql: "(" + left.sql + " AND " + right.sql + ")", args: append(left.args, right.args...)}
	}
}

func (p *parser) parseUnary() (condition, error) {
	t := p.peek()
	if (t.kind == tokOp && t.text == "!") || isWord(t, "not") {
		p.next()
		p.depth++
		if p.depth > maxFilterDepth {
			return condition{}, fmt.Errorf("invalid filter: nesting is deeper than %d", maxFilterDepth)
		}
		sub, err := p.parseUnary()
		p.depth--
		if err != nil {
			return condition{}, err
		}
		return condition{sql: "NOT (" + sub.sql + ")", args: sub.args}, nil
	}
	return p.parsePrimary()
}

func (p *parser) parsePrimary() (condition, error) {
	t := p.next()
	switch t.kind {
	case tokEOF:
		return condition{}, fmt.Errorf("invalid filter: unexpected end of expression")
	case tokLParen:
		p.depth++
		if p.depth > maxFilterDepth {
			return condition{}, fmt.Errorf("invalid filter: nesting is deeper than %d", maxFilterDepth)
		}
		inner, err := p.parseOr()
		p.depth--
		if err != nil {
			return condition{}, err
		}
		if p.peek().kind != tokRParen {
			return condition{}, fmt.Errorf("invalid filter: expected ')'")
		}
		p.next()
		return inner, nil
	case tokOp:
		return condition{}, fmt.Errorf("invalid filter: unexpected %q", t.text)
	case tokString:
		return condition{}, fmt.Errorf("invalid filter: string %q must follow a field", t.text)
	case tokWord:
		next := p.peek()
		if next.kind == tokOp && next.text != "!" && next.text != "&&" && next.text != "||" {
			p.next()
			val, quoted, err := p.readValue(next.text)
			if err != nil {
				return condition{}, err
			}
			return compileComparison(t.text, next.text, val, quoted)
		}
		if isWord(next, "contains") {
			p.next()
			val, quoted, err := p.readValue("contains")
			if err != nil {
				return condition{}, err
			}
			return compileComparison(t.text, "contains", val, quoted)
		}
		if isWord(next, "matches") {
			p.next()
			val, quoted, err := p.readValue("matches")
			if err != nil {
				return condition{}, err
			}
			return compileComparison(t.text, "matches", val, quoted)
		}
		return compilePredicate(t.text)
	}
	return condition{}, fmt.Errorf("invalid filter: unexpected %q", t.text)
}

func (p *parser) readValue(op string) (string, bool, error) {
	t := p.next()
	switch t.kind {
	case tokWord:
		return t.text, false, nil
	case tokString:
		return t.text, true, nil
	default:
		return "", false, fmt.Errorf("invalid filter: expected a value after %q", op)
	}
}

func compilePredicate(word string) (condition, error) {
	lower := strings.ToLower(word)
	if lower == "true" {
		return condition{sql: "1 = 1"}, nil
	}
	if lower == "false" {
		return condition{sql: "1 = 0"}, nil
	}
	if field, ok := bitPredicates[lower]; ok {
		return condition{sql: fmt.Sprintf("(%s & %d) != 0", field.column, field.mask)}, nil
	}
	if sqlText, ok := predicateSQL[lower]; ok {
		return condition{sql: "(" + sqlText + ")"}, nil
	}
	return condition{}, fmt.Errorf("invalid filter: unknown field or predicate %q", word)
}

func compileComparison(field, op string, value string, quoted bool) (condition, error) {
	name := strings.ToLower(field)
	switch name {
	case "ip.addr", "ipv6.addr":
		return compileIPComparison([]string{"src_ip", "dst_ip"}, op, value)
	case "ip.src", "ipv4.src", "ipv6.src":
		return compileIPComparison([]string{"src_ip"}, op, value)
	case "ip.dst", "ipv4.dst", "ipv6.dst":
		return compileIPComparison([]string{"dst_ip"}, op, value)
	case "eth.src":
		return compileStringComparison("src_mac", op, macComparisonValue(op, value), false, true, quoted)
	case "eth.dst":
		return compileStringComparison("dst_mac", op, macComparisonValue(op, value), false, true, quoted)
	case "eth.addr":
		return compileMultiString([]string{"src_mac", "dst_mac"}, op, strings.ToLower(value), true)
	case "layer":
		return compileLayerComparison(op, value)
	case "tcp.port", "udp.port", "port":
		return compilePortComparison([]string{"src_port", "dst_port"}, op, value, quoted)
	case "tcp.srcport", "udp.srcport", "src_port":
		return compilePortComparison([]string{"src_port"}, op, value, quoted)
	case "tcp.dstport", "udp.dstport", "dst_port":
		return compilePortComparison([]string{"dst_port"}, op, value, quoted)
	}
	if field, ok := bitPredicates[name]; ok {
		return compileBitComparison(field, op, value)
	}
	if field, ok := boolFields[name]; ok {
		return compileBoolComparison(field, op, value)
	}
	if field, ok := intFields[name]; ok {
		return compileIntComparison(field.column, op, value, quoted)
	}
	if field, ok := stringFields[name]; ok {
		return compileStringComparison(field.column, op, value, field.nocase, field.contains, quoted)
	}
	return condition{}, fmt.Errorf("invalid filter: unknown field %q", field)
}

func compileLayerComparison(op, value string) (condition, error) {
	layer := strings.ToLower(strings.TrimSpace(value))
	if layer == "" {
		return condition{}, fmt.Errorf("invalid filter: layer must not be empty")
	}
	if len(layer) > 64 {
		return condition{}, fmt.Errorf("invalid filter: layer is longer than 64 bytes")
	}
	switch op {
	case "==":
		return condition{sql: "acapa_has_layer(layers, ?)", args: []any{layer}}, nil
	case "!=":
		return condition{sql: "NOT acapa_has_layer(layers, ?)", args: []any{layer}}, nil
	default:
		return condition{}, fmt.Errorf("invalid filter: operator %q is not supported for layer", op)
	}
}

func compileIPComparison(cols []string, op, value string) (condition, error) {
	if op != "==" && op != "!=" {
		return condition{}, fmt.Errorf("invalid filter: operator %q is not supported for IP addresses", op)
	}
	var parts []string
	var args []any
	if strings.Contains(value, "/") {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return condition{}, fmt.Errorf("invalid filter: invalid CIDR %q", value)
		}
		for _, col := range cols {
			parts = append(parts, CIDRFunc+"("+col+", ?)")
			args = append(args, prefix.String())
		}
	} else {
		addr, err := netip.ParseAddr(value)
		if err != nil {
			return condition{}, fmt.Errorf("invalid filter: invalid IP address %q", value)
		}
		for _, col := range cols {
			parts = append(parts, col+" = ?")
			args = append(args, addr.String())
		}
	}
	sqlText := "(" + strings.Join(parts, " OR ") + ")"
	if op == "!=" {
		sqlText = "NOT " + sqlText
	}
	return condition{sql: sqlText, args: args}, nil
}

func compilePortComparison(cols []string, op, value string, quoted bool) (condition, error) {
	if quoted {
		return condition{}, fmt.Errorf("invalid filter: port must be a number")
	}
	n, err := strconv.ParseUint(value, 10, 16)
	if err != nil {
		return condition{}, fmt.Errorf("invalid filter: invalid port %q", value)
	}
	equal := make([]string, len(cols))
	args := make([]any, len(cols))
	for i, col := range cols {
		equal[i] = "COALESCE(" + col + " = ?, 0)"
		args[i] = int64(n)
	}
	anyEqual := "(" + strings.Join(equal, " OR ") + ")"
	switch op {
	case "==":
		return condition{sql: anyEqual, args: args}, nil
	case "!=":
		return condition{sql: "NOT " + anyEqual, args: args}, nil
	case "<", "<=", ">", ">=":
		if len(cols) == 1 {
			return condition{sql: "COALESCE(" + cols[0] + " " + op + " ?, 0)", args: []any{int64(n)}}, nil
		}
		return condition{}, fmt.Errorf("invalid filter: operator %q needs a single port side", op)
	default:
		return condition{}, fmt.Errorf("invalid filter: operator %q is not supported for ports", op)
	}
}

type stringField struct {
	column   string
	nocase   bool
	contains bool
}

func macComparisonValue(op, value string) string {
	if op == "matches" {
		return value
	}
	return strings.ToLower(value)
}

func compileStringComparison(column, op, value string, nocase, allowContains, quoted bool) (condition, error) {
	col := column
	if nocase {
		col += " COLLATE NOCASE"
	}
	switch op {
	case "==":
		return condition{sql: col + " = ?", args: []any{value}}, nil
	case "!=":
		return condition{sql: col + " != ?", args: []any{value}}, nil
	case "contains":
		if !allowContains {
			return condition{}, fmt.Errorf("invalid filter: operator %q is not supported for %s", op, column)
		}
		return condition{sql: column + ` LIKE ? ESCAPE '\'`, args: []any{"%" + escapeLike(value) + "%"}}, nil
	case "matches":
		if !quoted {
			return condition{}, fmt.Errorf("invalid filter: matches pattern must be quoted")
		}
		if value == "" {
			return condition{}, fmt.Errorf("invalid filter: matches pattern must not be empty")
		}
		if len(value) > maxRegexPatternLength {
			return condition{}, fmt.Errorf("invalid filter: regex pattern is longer than %d bytes", maxRegexPatternLength)
		}
		if _, err := regexp.Compile("(?i)" + value); err != nil {
			return condition{}, fmt.Errorf("invalid filter: invalid regular expression %q: %v", value, err)
		}
		return condition{sql: RegexFunc + "(" + column + ", ?)", args: []any{value}}, nil
	default:
		return condition{}, fmt.Errorf("invalid filter: operator %q is not supported for %s", op, column)
	}
}

func compileMultiString(cols []string, op, value string, nocase bool) (condition, error) {
	parts := make([]string, 0, len(cols))
	args := make([]any, 0, len(cols))
	for _, col := range cols {
		c := col
		if nocase {
			c += " COLLATE NOCASE"
		}
		parts = append(parts, c+" = ?")
		args = append(args, value)
	}
	sqlText := "(" + strings.Join(parts, " OR ") + ")"
	switch op {
	case "==":
		return condition{sql: sqlText, args: args}, nil
	case "!=":
		return condition{sql: "NOT " + sqlText, args: args}, nil
	default:
		return condition{}, fmt.Errorf("invalid filter: operator %q is not supported for %s", op, stringFieldName(cols))
	}
}

func stringFieldName(cols []string) string {
	return strings.Join(cols, "/")
}

func compileIntComparison(column, op, value string, quoted bool) (condition, error) {
	if quoted {
		return condition{}, fmt.Errorf("invalid filter: %s must be a number", column)
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return condition{}, fmt.Errorf("invalid filter: invalid number %q for %s", value, column)
	}
	switch op {
	case "==", "!=", "<", "<=", ">", ">=":
		return condition{sql: column + " " + op + " ?", args: []any{n}}, nil
	default:
		return condition{}, fmt.Errorf("invalid filter: operator %q is not supported for %s", op, column)
	}
}

func compileBoolComparison(column, op, value string) (condition, error) {
	v, err := boolValue(value)
	if err != nil {
		return condition{}, err
	}
	switch op {
	case "==":
		return condition{sql: column + " = ?", args: []any{boolInt(v)}}, nil
	case "!=":
		return condition{sql: column + " = ?", args: []any{boolInt(!v)}}, nil
	default:
		return condition{}, fmt.Errorf("invalid filter: operator %q is not supported for %s", op, column)
	}
}

func compileBitComparison(field bitField, op, value string) (condition, error) {
	v, err := boolValue(value)
	if err != nil {
		return condition{}, err
	}
	want := v
	if op == "!=" {
		want = !want
	} else if op != "==" {
		return condition{}, fmt.Errorf("invalid filter: operator %q is not supported for bit fields", op)
	}
	if want {
		return condition{sql: fmt.Sprintf("(%s & %d) != 0", field.column, field.mask)}, nil
	}
	return condition{sql: fmt.Sprintf("(%s & %d) = 0", field.column, field.mask)}, nil
}

func boolValue(value string) (bool, error) {
	switch strings.ToLower(value) {
	case "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	default:
		return false, fmt.Errorf("invalid filter: invalid boolean %q", value)
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func escapeLike(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\\' || r == '%' || r == '_' {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

type intField struct{ column string }

var intFields = map[string]intField{
	"seq":                {"seq"},
	"frame.number":       {"seq"},
	"frame.seq":          {"seq"},
	"frame.len":          {"wire_len"},
	"frame.wire_len":     {"wire_len"},
	"frame.cap_len":      {"cap_len"},
	"cap_len":            {"cap_len"},
	"wire_len":           {"wire_len"},
	"payload_len":        {"payload_len"},
	"tcp.len":            {"payload_len"},
	"tcp.flags":          {"tcp_flags"},
	"tcp_anomalies":      {"tcp_anomalies"},
	"app_flags":          {"app_flags"},
	"ts_ns":              {"ts_ns"},
	"frame.time_ns":      {"ts_ns"},
	"http.response.code": {"http_status"},
}

var boolFields = map[string]string{
	"malformed":    "malformed",
	"checksum_bad": "checksum_bad",
}

var stringFields = map[string]stringField{
	"protocol":                             {column: "protocol", nocase: true},
	"transport":                            {column: "transport", nocase: true},
	"network":                              {column: "network", nocase: true},
	"service":                              {column: "service", nocase: true, contains: true},
	"info":                                 {column: "info", contains: true},
	"src":                                  {column: "src", contains: true},
	"dst":                                  {column: "dst", contains: true},
	"dns.qry.name":                         {column: "dns_qname", nocase: true, contains: true},
	"dns.qry.type":                         {column: "dns_qtype", nocase: true},
	"http.host":                            {column: "http_host", nocase: true, contains: true},
	"http.request.method":                  {column: "http_method", nocase: true},
	"http.request.uri":                     {column: "http_uri", contains: true},
	"tls.sni":                              {column: "tls_sni", nocase: true, contains: true},
	"tls.handshake.extensions_server_name": {column: "tls_sni", nocase: true, contains: true},
	"tls.version":                          {column: "tls_version", nocase: true},
	"tls.handshake.version":                {column: "tls_version", nocase: true},
}

type bitField struct {
	column string
	mask   uint32
}

var bitPredicates = map[string]bitField{
	"tcp.flags.fin":               {"tcp_flags", 1},
	"tcp.flags.syn":               {"tcp_flags", 2},
	"tcp.flags.rst":               {"tcp_flags", 4},
	"tcp.flags.psh":               {"tcp_flags", 8},
	"tcp.flags.ack":               {"tcp_flags", 16},
	"tcp.flags.urg":               {"tcp_flags", 32},
	"tcp.flags.ece":               {"tcp_flags", 64},
	"tcp.flags.cwr":               {"tcp_flags", 128},
	"tcp.flags.ns":                {"tcp_flags", 256},
	"tcp.analysis.retransmission": {"tcp_anomalies", 1},
	"tcp.analysis.duplicate_ack":  {"tcp_anomalies", 2},
	"tcp.analysis.zero_window":    {"tcp_anomalies", 4},
	"tcp.analysis.lost_segment":   {"tcp_anomalies", 8},
	"http.request":                {"app_flags", 1},
	"http.response":               {"app_flags", 2},
	"tls.handshake":               {"app_flags", 4},
	"retransmission":              {"tcp_anomalies", 1},
	"dup_ack":                     {"tcp_anomalies", 2},
	"zero_window":                 {"tcp_anomalies", 4},
	"gap":                         {"tcp_anomalies", 8},
}

var predicateSQL = map[string]string{
	"tcp":          "transport = 'TCP'",
	"udp":          "transport = 'UDP'",
	"ip":           "(network = 'IPv4' OR network = 'IPv6')",
	"ipv4":         "network = 'IPv4'",
	"ipv6":         "network = 'IPv6'",
	"http":         "service = 'http'",
	"ftp":          "service = 'ftp'",
	"dns":          "(service IN ('dns', 'mdns') OR protocol = 'DNS')",
	"tls":          "(service = 'tls' OR protocol = 'TLS')",
	"ssl":          "(service = 'tls' OR protocol = 'TLS')",
	"arp":          "protocol = 'ARP'",
	"icmp":         "protocol = 'ICMP'",
	"icmpv6":       "protocol = 'ICMPv6'",
	"dhcp":         "service IN ('dhcp', 'dhcpv6')",
	"broadcast":    "dst_mac = 'ff:ff:ff:ff:ff:ff'",
	"malformed":    "malformed = 1",
	"checksum_bad": "checksum_bad = 1",
	"payload":      "payload_len > 0",
	"plaintext":    "service IN ('ftp', 'ftp-data', 'telnet', 'smtp', 'pop3', 'imap', 'snmp', 'syslog', 'tftp', 'http', 'http-proxy')",
	"syn_no_ack":   "(tcp_flags & 2) != 0 AND (tcp_flags & 16) = 0",
	"telnet":       "(service = 'telnet' OR src_port = 23 OR dst_port = 23)",
	"smtp":         "(service = 'smtp' OR src_port IN (25, 587) OR dst_port IN (25, 587))",
	"pop3":         "(service = 'pop3' OR src_port = 110 OR dst_port = 110)",
	"imap":         "(service = 'imap' OR src_port = 143 OR dst_port = 143)",
	"irc":          "(src_port IN (194, 6667) OR dst_port IN (194, 6667))",
	"redis":        "(service = 'redis' OR src_port = 6379 OR dst_port = 6379)",
	"mqtt":         "(src_port = 1883 OR dst_port = 1883)",
	"ldap":         "(src_port = 389 OR dst_port = 389)",
	"snmp":         "(service = 'snmp' OR src_port IN (161, 162) OR dst_port IN (161, 162))",
	"radius":       "(src_port IN (1812, 1813, 1645, 1646) OR dst_port IN (1812, 1813, 1645, 1646))",
	"smb":          "(service = 'smb' OR src_port IN (139, 445) OR dst_port IN (139, 445))",
	"tftp":         "(service = 'tftp' OR src_port = 69 OR dst_port = 69)",
}
