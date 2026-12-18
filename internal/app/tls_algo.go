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
	"fmt"
	"strconv"
	"strings"

	"github.com/sre-zone/acapa/internal/model"
)

var tlsGroupNames = map[uint16]string{
	0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001d: "X25519", 0x001e: "X448",
	0x0029: "curveSM2",
	0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
	0x11e9: "SecP256r1MLKEM512", 0x11ea: "MLKEM512X25519", 0x11eb: "SecP256r1MLKEM768",
	0x11ec: "X25519MLKEM768", 0x11ed: "SecP384r1MLKEM1024", 0x11ee: "curveSM2MLKEM768",
	0x11ef: "MLKEM1024X448", 0x6399: "X25519Kyber768Draft00", 0x639a: "SecP256r1Kyber768Draft00",
}

var tlsSMCipherNames = map[uint16]string{
	0x00c6: "TLS_SM4_GCM_SM3",
	0x00c7: "TLS_SM4_CCM_SM3",
}

var tlsPQCSignatureNames = map[uint16]string{
	0x0904: "ML-DSA-44",
	0x0905: "ML-DSA-65",
	0x0906: "ML-DSA-87",
	0x0911: "SLH-DSA-SHA2-128s",
	0x0912: "SLH-DSA-SHA2-128f",
	0x0913: "SLH-DSA-SHA2-192s",
	0x0914: "SLH-DSA-SHA2-192f",
	0x0915: "SLH-DSA-SHA2-256s",
	0x0916: "SLH-DSA-SHA2-256f",
	0x0917: "SLH-DSA-SHAKE-128s",
	0x0918: "SLH-DSA-SHAKE-128f",
	0x0919: "SLH-DSA-SHAKE-192s",
	0x091a: "SLH-DSA-SHAKE-192f",
	0x091b: "SLH-DSA-SHAKE-256s",
	0x091c: "SLH-DSA-SHAKE-256f",
}

var tlsSMSignatureNames = map[uint16]string{
	0x0708: "sm2sig_sm3",
}

// TLSGroupName returns the IANA name of a TLS supported group or its hexadecimal code.
func TLSGroupName(code uint16) string {
	if name, ok := tlsGroupNames[code]; ok {
		return name
	}
	return fmt.Sprintf("0x%04x", code)
}

func isPQCGroupCode(code uint16) bool {
	switch code {
	case 0x0200, 0x0201, 0x0202, 0x11e9, 0x11ea, 0x11eb, 0x11ec, 0x11ed, 0x11ee, 0x11ef, 0x6399, 0x639a:
		return true
	}
	return false
}

func isSMGroupCode(code uint16) bool {
	return code == 0x0029 || code == 0x11ee
}

func isSMCipherCode(code uint16) bool {
	_, ok := tlsSMCipherNames[code]
	return ok
}

func isSMSignatureCode(code uint16) bool {
	_, ok := tlsSMSignatureNames[code]
	return ok
}

func isPQCSignatureCode(code uint16) bool {
	_, ok := tlsPQCSignatureNames[code]
	return ok
}

func isPQCGroupName(name string) bool {
	switch name {
	case "MLKEM512", "MLKEM768", "MLKEM1024", "SecP256r1MLKEM512", "MLKEM512X25519", "SecP256r1MLKEM768",
		"X25519MLKEM768", "SecP384r1MLKEM1024", "curveSM2MLKEM768", "MLKEM1024X448",
		"X25519Kyber768Draft00", "SecP256r1Kyber768Draft00":
		return true
	}
	return false
}

func isSMGroupName(name string) bool {
	return name == "curveSM2" || name == "curveSM2MLKEM768"
}

func parseTLSHexCode(raw string) (uint16, bool) {
	s := strings.TrimSpace(raw)
	if len(s) < 3 || !strings.HasPrefix(strings.ToLower(s), "0x") || len(s) > 6 {
		return 0, false
	}
	v, err := strconv.ParseUint(s[2:], 16, 16)
	if err != nil {
		return 0, false
	}
	return uint16(v), true
}

// TLSCryptoFlags reports whether a TLS message advertises or selects PQC (ML-KEM/ML-DSA/SLH-DSA)
// or Chinese cryptographic (SM2/SM3/SM4) algorithms.
func TLSCryptoFlags(msg model.TLSMessage) (pqc, sm bool) {
	for _, g := range msg.SupportedGroups {
		if isPQCGroupCode(g) {
			pqc = true
		}
		if isSMGroupCode(g) {
			sm = true
		}
	}
	for _, c := range msg.CipherSuites {
		if isSMCipherCode(c) {
			sm = true
		}
	}
	for _, s := range msg.SignatureAlgorithms {
		if isPQCSignatureCode(s) {
			pqc = true
		}
		if isSMSignatureCode(s) {
			sm = true
		}
	}
	if code, ok := parseTLSHexCode(msg.SelectedCipher); ok && isSMCipherCode(code) {
		sm = true
	}
	if isPQCGroupName(msg.KeyExchange) {
		pqc = true
	}
	if isSMGroupName(msg.KeyExchange) {
		sm = true
	}
	return pqc, sm
}
