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
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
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

// ExtractHTTP extracts plaintext credentials/tokens and, for responses, an extracted file body from one HTTP segment.
func ExtractHTTP(data []byte, msg *model.HTTPMessage) ([]model.Credential, *model.ExtractedFile) {
	if msg == nil {
		return nil, nil
	}
	p := parseHTTP(data, msg.IsRequest)
	if p == nil {
		return nil, nil
	}
	var creds []model.Credential
	if msg.IsRequest {
		if auth := p.headers["authorization"]; auth != "" {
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
			}
		}
		if cookie := sanitizeText(p.headers["cookie"], maxCredentialValueBytes); cookie != "" {
			creds = append(creds, model.Credential{
				Source: "http_cookie", Token: cookie, Detail: "Cookie",
			})
		}
		if strings.HasPrefix(strings.ToLower(p.headers["content-type"]), "application/x-www-form-urlencoded") {
			form := p.body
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
		}
		return creds, nil
	}
	if cookie := sanitizeText(p.headers["set-cookie"], maxCredentialValueBytes); cookie != "" {
		creds = append(creds, model.Credential{
			Source: "http_set_cookie", Token: cookie, Detail: "Set-Cookie",
		})
	}
	var file *model.ExtractedFile
	if len(p.body) > 0 && len(p.body) <= maxExtractedFileBytes {
		sum := sha256.Sum256(p.body)
		file = &model.ExtractedFile{
			Source:      "http",
			Filename:    sanitizeFilename(parseContentDispositionFilename(p.headers["content-disposition"])),
			ContentType: sanitizeText(p.headers["content-type"], maxContentTypeBytes),
			Size:        len(p.body),
			SHA256:      hex.EncodeToString(sum[:]),
			Magic:       http.DetectContentType(p.body),
			Data:        append([]byte(nil), p.body...),
		}
	}
	return creds, file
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
