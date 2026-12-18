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

package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/sre-zone/acapa/internal/model"
)

const (
	maxCredentialValueBytes = 512
	maxHTTPFormBytes        = 64 * 1024
	maxExtractedFileBytes   = 1 << 20
	maxExtractedNameBytes   = 80
	maxContentTypeBytes     = 255
	maxSensitiveScanBytes   = 8192
	maxHTTPFields           = 256
)

var (
	digestUsernameRe = regexp.MustCompile(`(?i)username\s*=\s*"?([^",\s]+)"?`)
	jwtTokenRe       = regexp.MustCompile(`eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
	aliyunKeyRe      = regexp.MustCompile(`LTAI[0-9a-zA-Z]{16,}`)
	phoneRe          = regexp.MustCompile(`1[3-9][0-9]{9}`)
	idCardRe         = regexp.MustCompile(`[1-9][0-9]{5}(?:18|19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[1-2][0-9]|3[0-1])[0-9]{3}[0-9Xx]`)
)

func sanitizeText(s string, limit int) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r < 0x20 || r == 0x7f {
			continue
		}
		size := utf8.RuneLen(r)
		if size < 0 {
			size = utf8.RuneLen(utf8.RuneError)
		}
		if b.Len()+size > limit {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func sanitizeFilename(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if b.Len() >= maxExtractedNameBytes {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "._")
}

func parseContentDispositionFilename(header string) string {
	for _, part := range strings.Split(header, ";") {
		part = strings.TrimSpace(part)
		if len(part) < len("filename=") || !strings.EqualFold(part[:len("filename=")], "filename=") {
			continue
		}
		val := strings.TrimSpace(part[len("filename="):])
		if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
			val = val[1 : len(val)-1]
		}
		return val
	}
	return ""
}

func firstFormValue(values url.Values, candidates []string) (string, string) {
	for _, candidate := range candidates {
		if value := sanitizeText(values.Get(candidate), maxCredentialValueBytes); value != "" {
			return value, candidate
		}
		var keys []string
		for key := range values {
			if strings.EqualFold(key, candidate) {
				keys = append(keys, key)
			}
		}
		sort.Strings(keys)
		for _, key := range keys {
			if value := sanitizeText(values.Get(key), maxCredentialValueBytes); value != "" {
				return value, candidate
			}
		}
	}
	return "", ""
}

type httpField struct {
	key   string
	value string
}

func collectQueryFields(uri string) []httpField {
	idx := strings.IndexByte(uri, '?')
	if idx < 0 {
		return nil
	}
	raw := uri[idx+1:]
	if hi := strings.IndexByte(raw, '#'); hi >= 0 {
		raw = raw[:hi]
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return nil
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out []httpField
	for _, key := range keys {
		for _, value := range values[key] {
			out = append(out, httpField{key: key, value: value})
			if len(out) >= maxHTTPFields {
				return out
			}
		}
	}
	return out
}

func collectFormFields(body []byte) []httpField {
	if len(body) > maxHTTPFormBytes {
		body = body[:maxHTTPFormBytes]
	}
	values, err := url.ParseQuery(string(body))
	if err != nil {
		return nil
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out []httpField
	for _, key := range keys {
		for _, value := range values[key] {
			out = append(out, httpField{key: key, value: value})
			if len(out) >= maxHTTPFields {
				return out
			}
		}
	}
	return out
}

func flattenJSON(prefix string, value any, out *[]httpField) {
	if len(*out) >= maxHTTPFields {
		return
	}
	switch v := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			next := key
			if prefix != "" {
				next = prefix + "." + key
			}
			flattenJSON(next, v[key], out)
		}
	case []any:
		for i, item := range v {
			flattenJSON(prefix+"["+strconv.Itoa(i)+"]", item, out)
		}
	case string:
		*out = append(*out, httpField{key: prefix, value: v})
	case json.Number:
		*out = append(*out, httpField{key: prefix, value: v.String()})
	case bool:
		*out = append(*out, httpField{key: prefix, value: strconv.FormatBool(v)})
	}
}

func collectJSONFields(body []byte) []httpField {
	if len(body) > maxHTTPFormBytes {
		body = body[:maxHTTPFormBytes]
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil
	}
	var out []httpField
	flattenJSON("", value, &out)
	return out
}

func fieldKind(key string) (user bool, password bool, token bool) {
	low := strings.ToLower(strings.TrimSpace(key))
	if low == "" {
		return false, false, false
	}
	parts := strings.FieldsFunc(low, func(r rune) bool {
		return r == '.' || r == '_' || r == '-' || r == '[' || r == ']'
	})
	has := func(set map[string]bool) bool {
		if set[low] {
			return true
		}
		for _, part := range parts {
			if set[part] {
				return true
			}
		}
		return false
	}
	password = has(map[string]bool{
		"pass": true, "passwd": true, "password": true, "pwd": true,
		"user_pass": true, "login_pass": true, "secret": true, "credential": true,
	})
	if password {
		return false, true, false
	}
	user = has(map[string]bool{
		"user": true, "username": true, "uname": true, "login": true, "email": true,
		"userid": true, "user_id": true, "usr": true, "account": true, "acct": true,
		"logon": true, "mail": true, "phone": true, "mobile": true,
	})
	if user {
		return true, false, false
	}
	for _, needle := range []string{"token", "apikey", "api_key", "session", "access_token", "refresh_token", "auth", "bearer", "jwt"} {
		if strings.Contains(low, needle) {
			token = true
			break
		}
	}
	return false, false, token
}

func appendSensitiveTokens(creds *[]model.Credential, body []byte) {
	if len(body) == 0 {
		return
	}
	if len(body) > maxSensitiveScanBytes {
		body = body[:maxSensitiveScanBytes]
	}
	text := string(body)
	seen := map[string]bool{}
	add := func(source, token, detail string) {
		token = sanitizeText(token, maxCredentialValueBytes)
		if token == "" {
			return
		}
		key := source + "\x00" + token
		if seen[key] {
			return
		}
		seen[key] = true
		*creds = append(*creds, model.Credential{Source: source, Token: token, Detail: detail})
	}
	if strings.Contains(text, "eyJ") {
		for _, match := range jwtTokenRe.FindAllString(text, -1) {
			add("token_jwt", match, "JWT Token")
		}
	}
	if strings.Contains(text, "LTAI") {
		for _, match := range aliyunKeyRe.FindAllString(text, -1) {
			add("token_accesskey", match, "Alibaba Cloud AccessKey")
		}
	}
	for _, loc := range phoneRe.FindAllStringIndex(text, -1) {
		if isDigitAt(text, loc[0]-1) || isDigitAt(text, loc[1]) {
			continue
		}
		add("sensitive_phone", text[loc[0]:loc[1]], "Phone Number")
	}
	for _, loc := range idCardRe.FindAllStringIndex(text, -1) {
		if isDigitAt(text, loc[0]-1) || isDigitAt(text, loc[1]) {
			continue
		}
		add("sensitive_idcard", text[loc[0]:loc[1]], "ID Card")
	}
}

func isDigitAt(s string, i int) bool {
	return i >= 0 && i < len(s) && s[i] >= '0' && s[i] <= '9'
}

// ExtractHTTPParts extracts credentials/tokens and, for responses, an extracted file body from parsed HTTP parts.
func ExtractHTTPParts(headers map[string]string, body []byte, uri string, isRequest bool) ([]model.Credential, *model.ExtractedFile) {
	if headers == nil {
		headers = map[string]string{}
	}
	if isRequest {
		var creds []model.Credential
		if auth := headers["authorization"]; auth != "" {
			lower := strings.ToLower(auth)
			switch {
			case strings.HasPrefix(lower, "basic "):
				if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[len("basic "):])); err == nil {
					if user, pass, ok := strings.Cut(string(decoded), ":"); ok {
						user = sanitizeText(user, maxCredentialValueBytes)
						pass = sanitizeText(pass, maxCredentialValueBytes)
						if user != "" || pass != "" {
							creds = append(creds, model.Credential{
								Source: "http_basic", Username: user, Password: pass, Detail: "Authorization: Basic",
							})
						}
					}
				}
			case strings.HasPrefix(lower, "bearer "):
				if token := sanitizeText(auth[len("bearer "):], maxCredentialValueBytes); token != "" {
					creds = append(creds, model.Credential{
						Source: "http_bearer", Token: token, Detail: "Authorization: Bearer",
					})
				}
			case strings.HasPrefix(lower, "digest "):
				if match := digestUsernameRe.FindStringSubmatch(auth); len(match) > 1 {
					if user := sanitizeText(match[1], maxCredentialValueBytes); user != "" {
						creds = append(creds, model.Credential{
							Source: "http_digest", Username: user, Detail: "Authorization: Digest",
						})
					}
				}
			default:
				if scheme, value, ok := strings.Cut(strings.TrimSpace(auth), " "); ok && scheme != "" && value != "" {
					if token := sanitizeText(value, maxCredentialValueBytes); token != "" {
						creds = append(creds, model.Credential{
							Source: "http_auth", Token: token, Detail: "Authorization: " + scheme,
						})
					}
				}
			}
		}
		if cookie := sanitizeText(headers["cookie"], maxCredentialValueBytes); cookie != "" {
			creds = append(creds, model.Credential{
				Source: "http_cookie", Token: cookie, Detail: "Cookie",
			})
		}
		for _, name := range []string{"x-api-key", "api-key", "x-auth-token"} {
			if raw := headers[name]; raw != "" {
				if token := sanitizeText(raw, maxCredentialValueBytes); token != "" {
					creds = append(creds, model.Credential{Source: "http_api_key", Token: token, Detail: name})
				}
				break
			}
		}

		var fields []httpField
		bodyIsJSON := false
		contentType := strings.ToLower(headers["content-type"])
		if strings.HasPrefix(contentType, "application/x-www-form-urlencoded") {
			form := body
			if len(form) > maxHTTPFormBytes {
				form = form[:maxHTTPFormBytes]
			}
			if values, err := url.ParseQuery(string(form)); err == nil {
				username, userField := firstFormValue(values, []string{"username", "user", "email", "login", "account", "uname"})
				password, passField := firstFormValue(values, []string{"password", "pass", "pwd", "passwd", "passphrase"})
				if password != "" {
					detail := passField
					if userField != "" {
						detail = userField + "," + passField
					}
					creds = append(creds, model.Credential{
						Source: "http_form", Username: username, Password: password, Detail: detail,
					})
				}
			}
			fields = collectFormFields(body)
		} else {
			fields = collectQueryFields(uri)
			trimmed := bytes.TrimSpace(body)
			if strings.Contains(contentType, "json") || (len(trimmed) > 1 && (trimmed[0] == '{' || trimmed[0] == '[')) {
				if jsonFields := collectJSONFields(trimmed); jsonFields != nil {
					fields = append(fields, jsonFields...)
					bodyIsJSON = true
				}
			}
		}
		if !strings.HasPrefix(contentType, "application/x-www-form-urlencoded") {
			var username, password, userField, passField string
			var paramCreds []model.Credential
			seenTokens := map[string]bool{}
			for _, field := range fields {
				value := sanitizeText(field.value, maxCredentialValueBytes)
				if value == "" {
					continue
				}
				isUser, isPassword, isToken := fieldKind(field.key)
				switch {
				case isPassword:
					if password == "" {
						password, passField = value, field.key
					}
				case isUser:
					if username == "" {
						username, userField = value, field.key
					}
				case isToken && len(field.value) > 6:
					key := field.key + "\x00" + value
					if !seenTokens[key] && len(paramCreds) < 16 {
						seenTokens[key] = true
						paramCreds = append(paramCreds, model.Credential{Source: "http_param", Token: value, Detail: field.key})
					}
				}
			}
			if password != "" {
				detail := passField
				if userField != "" {
					detail = userField + "," + passField
				}
				source := "http_form"
				if bodyIsJSON {
					source = "http_json"
				}
				creds = append(creds, model.Credential{Source: source, Username: username, Password: password, Detail: detail})
			}
			creds = append(creds, paramCreds...)
		} else {
			var paramCreds []model.Credential
			seenTokens := map[string]bool{}
			for _, field := range fields {
				if len(field.value) <= 6 {
					continue
				}
				isUser, isPassword, isToken := fieldKind(field.key)
				if isUser || isPassword || !isToken {
					continue
				}
				value := sanitizeText(field.value, maxCredentialValueBytes)
				key := field.key + "\x00" + value
				if value == "" || seenTokens[key] || len(paramCreds) >= 16 {
					continue
				}
				seenTokens[key] = true
				paramCreds = append(paramCreds, model.Credential{Source: "http_param", Token: value, Detail: field.key})
			}
			creds = append(creds, paramCreds...)
		}
		appendSensitiveTokens(&creds, body)
		return creds, nil
	}

	var creds []model.Credential
	if cookie := sanitizeText(headers["set-cookie"], maxCredentialValueBytes); cookie != "" {
		creds = append(creds, model.Credential{
			Source: "http_set_cookie", Token: cookie, Detail: "Set-Cookie",
		})
	}
	appendSensitiveTokens(&creds, body)
	var file *model.ExtractedFile
	if len(body) > 0 && len(body) <= maxExtractedFileBytes {
		sum := sha256.Sum256(body)
		file = &model.ExtractedFile{
			Source:      "http",
			Filename:    sanitizeFilename(parseContentDispositionFilename(headers["content-disposition"])),
			ContentType: sanitizeText(headers["content-type"], maxContentTypeBytes),
			Size:        len(body),
			SHA256:      hex.EncodeToString(sum[:]),
			Magic:       http.DetectContentType(body),
			Data:        append([]byte(nil), body...),
		}
	}
	return creds, file
}

// ExtractHTTP extracts plaintext credentials/tokens and, for responses, an extracted file body from one HTTP segment.
func ExtractHTTP(data []byte, msg *model.HTTPMessage) ([]model.Credential, *model.ExtractedFile) {
	if msg == nil {
		return nil, nil
	}
	p := parseHTTP(data, msg.IsRequest)
	if p == nil {
		return nil, nil
	}
	return ExtractHTTPParts(p.headers, p.body, msg.URI, msg.IsRequest)
}

// ParseFTP extracts USER/PASS plaintext credentials from one FTP control-channel TCP payload.
func ParseFTP(data []byte) *model.Credential {
	if len(data) == 0 {
		return nil
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	cred := &model.Credential{Source: "ftp"}
	var commands []string
	addCommand := func(cmd string) {
		for _, existing := range commands {
			if existing == cmd {
				return
			}
		}
		commands = append(commands, cmd)
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if len(line) >= 5 && strings.EqualFold(line[:5], "USER ") {
			if cred.Username == "" {
				cred.Username = sanitizeText(line[5:], maxCredentialValueBytes)
			}
			addCommand("USER")
		} else if len(line) >= 5 && strings.EqualFold(line[:5], "PASS ") {
			if cred.Password == "" {
				cred.Password = sanitizeText(line[5:], maxCredentialValueBytes)
			}
			addCommand("PASS")
		}
	}
	if cred.Username == "" && cred.Password == "" {
		return nil
	}
	cred.Detail = strings.Join(commands, ",")
	return cred
}
