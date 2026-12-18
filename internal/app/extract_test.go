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
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/sre-zone/acapa/internal/model"
)

func TestExtractHTTPRequestCredentials(t *testing.T) {
	request := []byte("POST /login HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic YWxpY2U6c2VjcmV0\r\n" +
		"Cookie: session=abc; theme=dark\r\nContent-Type: application/x-www-form-urlencoded; charset=utf-8\r\n" +
		"Content-Length: 26\r\n\r\nuser=alice&password=secret")
	msg := ParseHTTP(request, true)
	if msg == nil {
		t.Fatal("ParseHTTP(request) = nil")
	}
	creds, file := ExtractHTTP(request, msg)
	if file != nil {
		t.Errorf("request file = %+v, want nil", file)
	}
	if len(creds) != 3 {
		t.Fatalf("request creds = %+v, want 3", creds)
	}
	if creds[0].Source != "http_basic" || creds[0].Username != "alice" || creds[0].Password != "secret" ||
		creds[0].Token != "" || creds[0].Detail != "Authorization: Basic" {
		t.Errorf("basic credential = %+v", creds[0])
	}
	if creds[1].Source != "http_cookie" || creds[1].Token != "session=abc; theme=dark" || creds[1].Detail != "Cookie" {
		t.Errorf("cookie credential = %+v", creds[1])
	}
	if creds[2].Source != "http_form" || creds[2].Username != "alice" || creds[2].Password != "secret" ||
		creds[2].Detail != "user,password" {
		t.Errorf("form credential = %+v", creds[2])
	}

	bearer := []byte("GET /api HTTP/1.1\r\nHost: example.com\r\nauthorization: bearer tok-123\r\n\r\n")
	creds, _ = ExtractHTTP(bearer, ParseHTTP(bearer, true))
	if len(creds) != 1 || creds[0].Source != "http_bearer" || creds[0].Token != "tok-123" || creds[0].Detail != "Authorization: Bearer" {
		t.Errorf("bearer credential = %+v", creds)
	}

	duplicate := []byte("GET / HTTP/1.1\r\nAuthorization: Bearer first\r\nAuthorization: Bearer second\r\n\r\n")
	creds, _ = ExtractHTTP(duplicate, ParseHTTP(duplicate, true))
	if len(creds) != 1 || creds[0].Token != "first" {
		t.Errorf("duplicate Authorization credentials = %+v, want first bearer", creds)
	}

	for _, auth := range []string{"Basic !!!", "Basic bm9jb2xvbg==", "Bearer ", "Digest abc"} {
		data := []byte("GET / HTTP/1.1\r\nAuthorization: " + auth + "\r\n\r\n")
		creds, _ = ExtractHTTP(data, ParseHTTP(data, true))
		if len(creds) != 0 {
			t.Errorf("Authorization %q extracted %+v, want none", auth, creds)
		}
	}

	form := []byte("POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n" +
		"email=Bob%40Example.com&pwd=p%40ss")
	creds, _ = ExtractHTTP(form, ParseHTTP(form, true))
	if len(creds) != 1 || creds[0].Source != "http_form" || creds[0].Username != "Bob@Example.com" ||
		creds[0].Password != "p@ss" || creds[0].Detail != "email,pwd" {
		t.Errorf("email/pwd form credential = %+v", creds)
	}
	noPassword := []byte("POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nemail=a%40b.test")
	if creds, _ = ExtractHTTP(noPassword, ParseHTTP(noPassword, true)); len(creds) != 0 {
		t.Errorf("username-only form credentials = %+v, want none", creds)
	}
	onlyPass := []byte("POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\npass=x")
	creds, _ = ExtractHTTP(onlyPass, ParseHTTP(onlyPass, true))
	if len(creds) != 1 || creds[0].Username != "" || creds[0].Password != "x" || creds[0].Detail != "pass" {
		t.Errorf("password-only form credential = %+v", creds)
	}
	badQuery := []byte("POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n%zz=1&password=x")
	if creds, _ = ExtractHTTP(badQuery, ParseHTTP(badQuery, true)); len(creds) != 0 {
		t.Errorf("bad form query credentials = %+v, want none", creds)
	}

	long := []byte("GET / HTTP/1.1\r\nAuthorization: Bearer " + strings.Repeat("a", 600) + "\r\n\r\n")
	creds, _ = ExtractHTTP(long, ParseHTTP(long, true))
	if len(creds) != 1 || len(creds[0].Token) != maxCredentialValueBytes {
		t.Errorf("long bearer token length = %d, want %d", len(creds[0].Token), maxCredentialValueBytes)
	}

	boundaryFit := []byte("GET / HTTP/1.1\r\nAuthorization: Bearer " + strings.Repeat("a", 509) + "界\r\n\r\n")
	creds, _ = ExtractHTTP(boundaryFit, ParseHTTP(boundaryFit, true))
	if len(creds) != 1 || len(creds[0].Token) != maxCredentialValueBytes {
		t.Errorf("boundary bearer token length = %d, want %d", len(creds[0].Token), maxCredentialValueBytes)
	}
	boundaryDrop := []byte("GET / HTTP/1.1\r\nAuthorization: Bearer " + strings.Repeat("a", 510) + "界\r\n\r\n")
	creds, _ = ExtractHTTP(boundaryDrop, ParseHTTP(boundaryDrop, true))
	if len(creds) != 1 || len(creds[0].Token) != 510 {
		t.Errorf("boundary drop bearer token length = %d, want 510", len(creds[0].Token))
	}

	caseVariant := []byte("POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nUser=first&user=second&password=p")
	creds, _ = ExtractHTTP(caseVariant, ParseHTTP(caseVariant, true))
	if len(creds) != 1 || creds[0].Username != "second" || creds[0].Password != "p" || creds[0].Detail != "user,password" {
		t.Errorf("case-variant form credential = %+v", creds)
	}
}

func TestExtractHTTPResponseFileAndCookie(t *testing.T) {
	response := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" +
		"Content-Disposition: attachment; filename=\"../../evil report.txt\"\r\n" +
		"Set-Cookie: sid=abc; HttpOnly\r\nContent-Length: 11\r\n\r\nhello world")
	msg := ParseHTTP(response, false)
	if msg == nil {
		t.Fatal("ParseHTTP(response) = nil")
	}
	creds, file := ExtractHTTP(response, msg)
	if len(creds) != 1 || creds[0].Source != "http_set_cookie" || creds[0].Token != "sid=abc; HttpOnly" || creds[0].Detail != "Set-Cookie" {
		t.Errorf("response credentials = %+v", creds)
	}
	if file == nil {
		t.Fatal("response file = nil")
	}
	if file.Source != "http" || file.Filename != "evil_report.txt" || file.ContentType != "text/plain" ||
		file.Size != 11 || file.SHA256 != "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9" ||
		file.Magic != "text/plain; charset=utf-8" || string(file.Data) != "hello world" {
		t.Errorf("extracted file = %+v", file)
	}

	noName := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\nabc")
	_, file = ExtractHTTP(noName, ParseHTTP(noName, false))
	if file == nil || file.Filename != "" || file.Size != 3 || file.Magic != "text/plain; charset=utf-8" {
		t.Errorf("unnamed file = %+v", file)
	}

	emptyBody := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n")
	if _, file = ExtractHTTP(emptyBody, ParseHTTP(emptyBody, false)); file != nil {
		t.Errorf("empty body file = %+v, want nil", file)
	}

	oversizedBody := strings.Repeat("a", maxExtractedFileBytes+1)
	big := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nSet-Cookie: a=b\r\n\r\n" + oversizedBody)
	creds, file = ExtractHTTP(big, ParseHTTP(big, false))
	if file != nil {
		t.Errorf("oversized file = %+v, want nil", file)
	}
	if len(creds) != 1 || creds[0].Token != "a=b" {
		t.Errorf("oversized response credentials = %+v", creds)
	}

	eviltContentType := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain; x=\"" + strings.Repeat("a", 300) + "\x01\"\r\n\r\nabc")
	_, file = ExtractHTTP(eviltContentType, ParseHTTP(eviltContentType, false))
	if file == nil {
		t.Fatal("long content-type file = nil")
	}
	if strings.ContainsRune(file.ContentType, '\x01') || len(file.ContentType) != maxContentTypeBytes ||
		!strings.HasPrefix(file.ContentType, `text/plain; x="`) {
		t.Errorf("long content-type file = %q (len %d)", file.ContentType, len(file.ContentType))
	}

	if creds, file = ExtractHTTP(nil, nil); creds != nil || file != nil {
		t.Errorf("ExtractHTTP(nil, nil) = %+v, %+v", creds, file)
	}
	if creds, file = ExtractHTTP([]byte("garbage"), &model.HTTPMessage{IsRequest: true}); creds != nil || file != nil {
		t.Errorf("ExtractHTTP(garbage) = %+v, %+v", creds, file)
	}
}

func TestParseFTP(t *testing.T) {
	cred := ParseFTP([]byte("USER bob\r\nPASS hunter2\r\n"))
	if cred == nil || cred.Source != "ftp" || cred.Username != "bob" || cred.Password != "hunter2" || cred.Detail != "USER,PASS" {
		t.Errorf("combined FTP credential = %+v", cred)
	}
	cred = ParseFTP([]byte("user alice\r\n"))
	if cred == nil || cred.Username != "alice" || cred.Password != "" || cred.Detail != "USER" {
		t.Errorf("USER-only FTP credential = %+v", cred)
	}
	cred = ParseFTP([]byte("PASS secret\nUSER bob\n"))
	if cred == nil || cred.Username != "bob" || cred.Password != "secret" || cred.Detail != "PASS,USER" {
		t.Errorf("multi-line FTP credential = %+v", cred)
	}
	cred = ParseFTP([]byte("PASS onlypass\r\n"))
	if cred == nil || cred.Username != "" || cred.Password != "onlypass" || cred.Detail != "PASS" {
		t.Errorf("PASS-only FTP credential = %+v", cred)
	}
	for _, data := range [][]byte{nil, []byte(""), []byte("331 Password required\r\n"), []byte("220 ready\r\n")} {
		if got := ParseFTP(data); got != nil {
			t.Errorf("ParseFTP(%q) = %+v, want nil", data, got)
		}
	}
	first := ParseFTP([]byte("USER one\r\nUSER two\r\nPASS p1\r\nPASS p2\r\n"))
	if first == nil || first.Username != "one" || first.Password != "p1" || !reflect.DeepEqual(first.Source, "ftp") {
		t.Errorf("first-wins FTP credential = %+v", first)
	}
}

func findCred(creds []model.Credential, source, token, username string) *model.Credential {
	for i := range creds {
		c := &creds[i]
		if c.Source != source {
			continue
		}
		if token != "" && c.Token != token {
			continue
		}
		if username != "" && c.Username != username {
			continue
		}
		return c
	}
	return nil
}

func TestExtractHTTPEnhancedRequestFieldsAndTokens(t *testing.T) {
	body := `{"auth":{"username":"bob","password":"pw123"},"meta":{"phone":"13800138000"},"note":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sigabcdef","ak":"LTAI1234567890abcdef","id":"110105199001011234","refresh_token":"refresh-123456"}`
	raw := "POST /login?token=querytok123 HTTP/1.1\r\nHost: example.com\r\nAuthorization: Digest username=\"bob\", realm=\"x\"\r\n" +
		"X-API-Key: key-123456\r\nContent-Type: application/json\r\n\r\n" + body
	creds, file := ExtractHTTP([]byte(raw), ParseHTTP([]byte(raw), true))
	if file != nil {
		t.Errorf("request file = %+v, want nil", file)
	}
	if c := findCred(creds, "http_digest", "", "bob"); c == nil || c.Detail != "Authorization: Digest" {
		t.Errorf("digest credential missing in %+v", creds)
	}
	if c := findCred(creds, "http_api_key", "key-123456", ""); c == nil || c.Detail != "x-api-key" {
		t.Errorf("api key credential missing in %+v", creds)
	}
	if c := findCred(creds, "http_json", "", "bob"); c == nil || c.Password != "pw123" || c.Detail != "auth.username,auth.password" {
		t.Errorf("json credential missing in %+v", creds)
	}
	if c := findCred(creds, "http_param", "querytok123", ""); c == nil || c.Detail != "token" {
		t.Errorf("query token param missing in %+v", creds)
	}
	if c := findCred(creds, "http_param", "refresh-123456", ""); c == nil || c.Detail != "refresh_token" {
		t.Errorf("json token param missing in %+v", creds)
	}
	if findCred(creds, "token_jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sigabcdef", "") == nil {
		t.Errorf("jwt token missing in %+v", creds)
	}
	if findCred(creds, "token_accesskey", "LTAI1234567890abcdef", "") == nil {
		t.Errorf("access key missing in %+v", creds)
	}
	if findCred(creds, "sensitive_phone", "13800138000", "") == nil {
		t.Errorf("phone missing in %+v", creds)
	}
	if findCred(creds, "sensitive_idcard", "110105199001011234", "") == nil {
		t.Errorf("id card missing in %+v", creds)
	}

	other := []byte("GET / HTTP/1.1\r\nAuthorization: Token abc123\r\n\r\n")
	creds, _ = ExtractHTTP(other, ParseHTTP(other, true))
	if c := findCred(creds, "http_auth", "abc123", ""); c == nil || c.Detail != "Authorization: Token" {
		t.Errorf("generic auth credential = %+v", creds)
	}

	queryForm := []byte("POST /submit?username=quser&password=qpass HTTP/1.1\r\nHost: example.com\r\n\r\n")
	creds, _ = ExtractHTTP(queryForm, ParseHTTP(queryForm, true))
	if c := findCred(creds, "http_form", "", "quser"); c == nil || c.Password != "qpass" || c.Detail != "username,password" {
		t.Errorf("query form credential = %+v", creds)
	}

	partsCreds, _ := ExtractHTTPParts(map[string]string{"content-type": "application/json", "x-auth-token": "part-token-123"}, []byte(`{"login":"partuser","passwd":"partpass"}`), "", true)
	if c := findCred(partsCreds, "http_api_key", "part-token-123", ""); c == nil {
		t.Errorf("ExtractHTTPParts api key = %+v", partsCreds)
	}
	if c := findCred(partsCreds, "http_json", "", "partuser"); c == nil || c.Detail != "login,passwd" {
		t.Errorf("ExtractHTTPParts json = %+v", partsCreds)
	}
}

func TestExtractHTTPResponseSensitiveTokens(t *testing.T) {
	body := "phone 13900139000 id 11010519900101123X jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIyIn0.othersig"
	raw := "HTTP/1.1 200 OK\r\nSet-Cookie: sid=1\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
	creds, file := ExtractHTTP([]byte(raw), ParseHTTP([]byte(raw), false))
	if file == nil || file.Size != len(body) {
		t.Errorf("response file = %+v", file)
	}
	if findCred(creds, "http_set_cookie", "sid=1", "") == nil || findCred(creds, "sensitive_phone", "13900139000", "") == nil ||
		findCred(creds, "sensitive_idcard", "11010519900101123X", "") == nil ||
		findCred(creds, "token_jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIyIn0.othersig", "") == nil {
		t.Errorf("response sensitive credentials = %+v", creds)
	}
}

func TestExtractHTTPSensitiveTokensAllMatches(t *testing.T) {
	body := "phones 13800138000,13900139000,13900139000 113800138000 " +
		"ids 110105199001011234,11010519900101123X " +
		"aks LTAI1234567890abcdef,LTAIabcdef1234567890 " +
		"jwts eyJhbGciOiJub25lIn0.e30.sig1,eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIyIn0.dupjwt,eyJhbGciOiJub25lIn0.e30.sig1"
	raw := "HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
	creds, _ := ExtractHTTP([]byte(raw), ParseHTTP([]byte(raw), false))
	countSource := func(source string) int {
		n := 0
		for _, c := range creds {
			if c.Source == source {
				n++
			}
		}
		return n
	}
	for source, want := range map[string]int{
		"token_jwt": 2, "token_accesskey": 2, "sensitive_phone": 2, "sensitive_idcard": 2,
	} {
		if got := countSource(source); got != want {
			t.Errorf("%s count = %d, want %d (%+v)", source, got, want, creds)
		}
	}
	if findCred(creds, "sensitive_phone", "113800138000", "") != nil {
		t.Errorf("digit-run false positive credential present in %+v", creds)
	}
	for _, c := range creds {
		if c.Source == "sensitive_phone" && c.Token != "13800138000" && c.Token != "13900139000" {
			t.Errorf("unexpected sensitive_phone credential = %+v", c)
		}
	}
	for _, token := range []string{"eyJhbGciOiJub25lIn0.e30.sig1", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIyIn0.dupjwt"} {
		if findCred(creds, "token_jwt", token, "") == nil {
			t.Errorf("jwt token %q missing in %+v", token, creds)
		}
	}
	for _, token := range []string{"LTAI1234567890abcdef", "LTAIabcdef1234567890"} {
		if findCred(creds, "token_accesskey", token, "") == nil {
			t.Errorf("access key %q missing in %+v", token, creds)
		}
	}
	for _, token := range []string{"13800138000", "13900139000"} {
		if findCred(creds, "sensitive_phone", token, "") == nil {
			t.Errorf("phone %q missing in %+v", token, creds)
		}
	}
	for _, token := range []string{"110105199001011234", "11010519900101123X"} {
		if findCred(creds, "sensitive_idcard", token, "") == nil {
			t.Errorf("id card %q missing in %+v", token, creds)
		}
	}
	falsePositive := []byte("HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n113800138000")
	fpCreds, _ := ExtractHTTP(falsePositive, ParseHTTP(falsePositive, false))
	if findCred(fpCreds, "sensitive_phone", "", "") != nil {
		t.Errorf("digit-run false positive extracted phone credential: %+v", fpCreds)
	}
}
