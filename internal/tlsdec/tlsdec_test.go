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

package tlsdec

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/sre-zone/acapa/internal/testpackets"
)

func storeFromKeylog(t *testing.T, keylog string) KeyStore {
	t.Helper()
	parsed := ParseKeylog(keylog, "test")
	if len(parsed.Keys) == 0 {
		t.Fatal("fixture keylog parsed no keys")
	}
	return NewKeyStore(parsed.Keys)
}

func TestParseKeylog(t *testing.T) {
	random := strings.Repeat("ab", 32)
	secret := strings.Repeat("cd", 48)
	text := "# comment\n\nCLIENT_RANDOM " + random + " " + secret + "\n" +
		"CLIENT_RANDOM " + random + " " + strings.Repeat("ef", 48) + "\n" +
		"BOGUS " + random + " " + secret + "\n" +
		"CLIENT_RANDOM short " + secret + "\n" +
		"CLIENT_RANDOM " + random + " zz\n" +
		"SERVER_TRAFFIC_SECRET_0 " + random + " " + strings.Repeat("01", 32) + "\n"
	got := ParseKeylog(text, "sslkeylog.txt")
	if got.Lines != 6 || got.Accepted != 3 || got.Skipped != 3 {
		t.Errorf("counts = lines %d accepted %d skipped %d; want 6/3/3", got.Lines, got.Accepted, got.Skipped)
	}
	if len(got.Keys) != 2 {
		t.Fatalf("keys = %+v, want 2 unique", got.Keys)
	}
	if got.Keys[0].Label != LabelClientRandom || got.Keys[0].ClientRandom != random || got.Keys[0].Secret != strings.Repeat("ef", 48) {
		t.Errorf("first key = %+v, want last duplicate CLIENT_RANDOM", got.Keys[0])
	}
	if got.Keys[0].Source != "sslkeylog.txt" {
		t.Errorf("source = %q", got.Keys[0].Source)
	}
	if got.Keys[1].Label != LabelServerTraffic {
		t.Errorf("second key label = %q", got.Keys[1].Label)
	}
	empty := ParseKeylog("only one field\n# comment\n", "")
	if empty.Lines != 1 || empty.Accepted != 0 || empty.Skipped != 1 || len(empty.Keys) != 0 {
		t.Errorf("invalid keylog = %+v", empty)
	}
}

func TestParseKeylogStripsBOM(t *testing.T) {
	fixture := testpackets.TLS12AES128GCMFixture()
	got := ParseKeylog("\ufeff"+fixture.Keylog, "test")
	if got.Lines != 1 || got.Accepted != 1 || got.Skipped != 0 || len(got.Keys) != 1 {
		t.Errorf("BOM keylog = %+v, want lines 1 accepted 1 skipped 0 keys 1", got)
	}
}

func splitRecords(data []byte) [][]byte {
	var out [][]byte
	for off := 0; off+5 <= len(data); {
		n := int(data[off+3])<<8 | int(data[off+4])
		if off+5+n > len(data) {
			break
		}
		out = append(out, data[off:off+5+n])
		off += 5 + n
	}
	return out
}

func joinRecords(records [][]byte, keep int) []byte {
	var out []byte
	for i, rec := range records {
		if i >= keep {
			break
		}
		out = append(out, rec...)
	}
	return out
}

func TestDecryptTLS12AES128GCM(t *testing.T) {
	fixture := testpackets.TLS12AES128GCMFixture()
	if !LooksLikeTLS(fixture.ClientStream) || !HasClientHello(fixture.ClientStream) {
		t.Fatal("fixture client stream is not detected as TLS/ClientHello")
	}
	keys := storeFromKeylog(t, fixture.Keylog)
	res := DecryptConnection(fixture.ClientStream, fixture.ServerStream, keys)
	if res.Status != StatusDecrypted {
		t.Fatalf("status = %q reason = %q", res.Status, res.Reason)
	}
	if res.Version != "TLS 1.2" || res.Cipher != "0x009c" || res.SNI != "example.com" || res.ALPN != "http/1.1" {
		t.Errorf("metadata = %+v", res)
	}
	wantRandom := make([]byte, 32)
	for i := range wantRandom {
		wantRandom[i] = byte(i + 1)
	}
	if res.ClientRandom != hex.EncodeToString(wantRandom) {
		t.Errorf("client random = %q, want %x", res.ClientRandom, wantRandom)
	}
	if !bytes.Equal(res.ClientPlaintext, fixture.ClientApp) || !bytes.Equal(res.ServerPlaintext, fixture.ServerApp) {
		t.Errorf("plaintext mismatch: client=%q server=%q", res.ClientPlaintext, res.ServerPlaintext)
	}
	if res.AppRecords != 2 || res.DecryptedRecords != 2 || res.ClientAppBytes != len(fixture.ClientApp) || res.ServerAppBytes != len(fixture.ServerApp) {
		t.Errorf("record counts = %+v", res)
	}
	if res.Protocol != "http/1.1" || !strings.Contains(res.ClientPreview, "GET /secret") || !strings.Contains(res.ServerPreview, "hello from tls") {
		t.Errorf("preview/protocol = %+v", res)
	}
	if swapped := DecryptConnection(fixture.ServerStream, fixture.ClientStream, keys); swapped.Status != StatusDecrypted {
		t.Errorf("swapped direction status = %q", swapped.Status)
	}
}

func TestDecryptTLS13AES128GCM(t *testing.T) {
	fixture := testpackets.TLS13AES128GCMFixture()
	keys := storeFromKeylog(t, fixture.Keylog)
	res := DecryptConnection(fixture.ClientStream, fixture.ServerStream, keys)
	if res.Status != StatusDecrypted {
		t.Fatalf("status = %q reason = %q", res.Status, res.Reason)
	}
	if res.Version != "TLS 1.3" || res.Cipher != "0x1301" || res.SNI != "example.com" || res.ALPN != "h2" {
		t.Errorf("metadata = %+v", res)
	}
	if !bytes.Equal(res.ClientPlaintext, fixture.ClientApp) || !bytes.Equal(res.ServerPlaintext, fixture.ServerApp) {
		t.Errorf("plaintext mismatch: client=%x server=%x", res.ClientPlaintext, res.ServerPlaintext)
	}
	if res.Protocol != "http/2" || res.AppRecords != 2 || res.DecryptedRecords != 2 {
		t.Errorf("protocol/records = %+v", res)
	}
}

func TestDecryptTLS12AES256GCM(t *testing.T) {
	fixture := testpackets.TLS12AES256GCMFixture()
	keys := storeFromKeylog(t, fixture.Keylog)
	res := DecryptConnection(fixture.ClientStream, fixture.ServerStream, keys)
	if res.Status != StatusDecrypted {
		t.Fatalf("status = %q reason = %q", res.Status, res.Reason)
	}
	if res.Version != "TLS 1.2" || res.Cipher != "0xc030" || res.SNI != "example.com" || res.ALPN != "http/1.1" {
		t.Errorf("metadata = %+v", res)
	}
	if !bytes.Equal(res.ClientPlaintext, fixture.ClientApp) || !bytes.Equal(res.ServerPlaintext, fixture.ServerApp) {
		t.Errorf("plaintext mismatch: client=%q server=%q", res.ClientPlaintext, res.ServerPlaintext)
	}
	if res.Protocol != "http/1.1" || res.AppRecords != 2 || res.DecryptedRecords != 2 {
		t.Errorf("protocol/records = %+v", res)
	}
}

func TestDecryptTLS13AES256GCM(t *testing.T) {
	fixture := testpackets.TLS13AES256GCMFixture()
	keys := storeFromKeylog(t, fixture.Keylog)
	res := DecryptConnection(fixture.ClientStream, fixture.ServerStream, keys)
	if res.Status != StatusDecrypted {
		t.Fatalf("status = %q reason = %q", res.Status, res.Reason)
	}
	if res.Version != "TLS 1.3" || res.Cipher != "0x1302" || res.SNI != "example.com" || res.ALPN != "h2" {
		t.Errorf("metadata = %+v", res)
	}
	if !bytes.Equal(res.ClientPlaintext, fixture.ClientApp) || !bytes.Equal(res.ServerPlaintext, fixture.ServerApp) {
		t.Errorf("plaintext mismatch: client=%x server=%x", res.ClientPlaintext, res.ServerPlaintext)
	}
	if res.Protocol != "http/2" || res.AppRecords != 2 || res.DecryptedRecords != 2 {
		t.Errorf("protocol/records = %+v", res)
	}
}

func TestDecryptFailures(t *testing.T) {
	fixture := testpackets.TLS12AES128GCMFixture()
	keys := storeFromKeylog(t, fixture.Keylog)

	res := DecryptConnection(fixture.ClientStream, fixture.ServerStream, NewKeyStore(nil))
	if res.Status != StatusNoKey || res.Reason == "" {
		t.Errorf("no key result = %+v", res)
	}

	unsupported := append([]byte(nil), fixture.ServerStream...)
	unsupported[44], unsupported[45] = 0xc0, 0x13
	res = DecryptConnection(fixture.ClientStream, unsupported, keys)
	if res.Status != StatusUnsupportedCipher || !strings.Contains(res.Reason, "0xc013") {
		t.Errorf("unsupported cipher result = %+v", res)
	}

	tampered := append([]byte(nil), fixture.ClientStream...)
	tampered[len(tampered)-1] ^= 0xff
	res = DecryptConnection(tampered, fixture.ServerStream, keys)
	if res.Status != StatusDecryptFailed {
		t.Errorf("tampered result = %+v", res)
	}

	tls13 := testpackets.TLS13AES128GCMFixture()
	tls13Keys := storeFromKeylog(t, tls13.Keylog)
	tamperedTLS13 := append([]byte(nil), tls13.ClientStream...)
	tamperedTLS13[len(tamperedTLS13)-1] ^= 0xff
	res = DecryptConnection(tamperedTLS13, tls13.ServerStream, tls13Keys)
	if res.Status != StatusDecryptFailed {
		t.Errorf("tampered TLS 1.3 result = %+v", res)
	}

	noAppClient := joinRecords(splitRecords(fixture.ClientStream), 3)
	noAppServer := joinRecords(splitRecords(fixture.ServerStream), 3)
	res = DecryptConnection(noAppClient, noAppServer, keys)
	if res.Status != StatusNoAppData || res.AppRecords != 0 {
		t.Errorf("no app data result = %+v", res)
	}

	res = DecryptConnection(nil, nil, keys)
	if res.Status != StatusIncomplete || res.Reason != "ClientHello not found" {
		t.Errorf("empty stream result = %+v", res)
	}
	if got := hex.EncodeToString(res.ClientPlaintext); got != "" {
		t.Errorf("empty stream plaintext = %q", got)
	}
}

func TestDecryptTLS13MissingTrafficSecrets(t *testing.T) {
	fixture := testpackets.TLS13AES128GCMFixture()
	lines := strings.Split(strings.TrimSpace(fixture.Keylog), "\n")
	onlyHandshake := strings.Join(lines[:2], "\n") + "\n"
	keys := storeFromKeylog(t, onlyHandshake)
	res := DecryptConnection(fixture.ClientStream, fixture.ServerStream, keys)
	if res.Status != StatusNoKey || !strings.Contains(res.Reason, "TLS 1.3") {
		t.Errorf("missing traffic secrets result = %+v", res)
	}
}

func TestDecryptTLS13UnsupportedCipher(t *testing.T) {
	fixture := testpackets.TLS13AES128GCMFixture()
	keys := storeFromKeylog(t, fixture.Keylog)
	unsupported := append([]byte(nil), fixture.ServerStream...)
	unsupported[44], unsupported[45] = 0x13, 0x04
	res := DecryptConnection(fixture.ClientStream, unsupported, keys)
	if res.Status != StatusUnsupportedCipher || !strings.Contains(res.Reason, "0x1304") {
		t.Errorf("TLS 1.3 unsupported cipher result = %+v", res)
	}
}

func TestDecryptTLS12ChaCha20Poly1305(t *testing.T) {
	fixture := testpackets.TLS12ChaCha20Poly1305Fixture()
	keys := storeFromKeylog(t, fixture.Keylog)
	res := DecryptConnection(fixture.ClientStream, fixture.ServerStream, keys)
	if res.Status != StatusDecrypted {
		t.Fatalf("status = %q reason = %q", res.Status, res.Reason)
	}
	if res.Version != "TLS 1.2" || res.Cipher != "0xcca9" || res.SNI != "example.com" || res.ALPN != "http/1.1" {
		t.Errorf("metadata = %+v", res)
	}
	if !bytes.Equal(res.ClientPlaintext, fixture.ClientApp) || !bytes.Equal(res.ServerPlaintext, fixture.ServerApp) {
		t.Errorf("plaintext mismatch: client=%q server=%q", res.ClientPlaintext, res.ServerPlaintext)
	}
	if res.Protocol != "http/1.1" || res.AppRecords != 2 || res.DecryptedRecords != 2 {
		t.Errorf("protocol/records = %+v", res)
	}
	if !strings.Contains(res.ServerPreview, "hello from chacha") {
		t.Errorf("server preview = %q", res.ServerPreview)
	}
	if swapped := DecryptConnection(fixture.ServerStream, fixture.ClientStream, keys); swapped.Status != StatusDecrypted {
		t.Errorf("swapped direction status = %q", swapped.Status)
	}
	tampered := append([]byte(nil), fixture.ClientStream...)
	tampered[len(tampered)-1] ^= 0xff
	if res := DecryptConnection(tampered, fixture.ServerStream, keys); res.Status != StatusDecryptFailed {
		t.Errorf("tampered ChaCha result = %+v", res)
	}
}

func TestDecryptTLS13ChaCha20Poly1305(t *testing.T) {
	fixture := testpackets.TLS13ChaCha20Poly1305Fixture()
	keys := storeFromKeylog(t, fixture.Keylog)
	res := DecryptConnection(fixture.ClientStream, fixture.ServerStream, keys)
	if res.Status != StatusDecrypted {
		t.Fatalf("status = %q reason = %q", res.Status, res.Reason)
	}
	if res.Version != "TLS 1.3" || res.Cipher != "0x1303" || res.SNI != "example.com" || res.ALPN != "h2" {
		t.Errorf("metadata = %+v", res)
	}
	if !bytes.Equal(res.ClientPlaintext, fixture.ClientApp) || !bytes.Equal(res.ServerPlaintext, fixture.ServerApp) {
		t.Errorf("plaintext mismatch: client=%x server=%x", res.ClientPlaintext, res.ServerPlaintext)
	}
	if res.Protocol != "http/2" || res.AppRecords != 2 || res.DecryptedRecords != 2 {
		t.Errorf("protocol/records = %+v", res)
	}
	if swapped := DecryptConnection(fixture.ServerStream, fixture.ClientStream, keys); swapped.Status != StatusDecrypted {
		t.Errorf("swapped direction status = %q", swapped.Status)
	}
}
