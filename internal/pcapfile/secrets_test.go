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

package pcapfile

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

func writeDSBPcapng(t *testing.T, secrets []struct {
	typ  uint32
	data []byte
}) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dsb.pcapng")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w, err := pcapgo.NewNgWriter(f, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if err := w.WriteDecryptionSecretsBlock(secret.typ, secret.data); err != nil {
			t.Fatal(err)
		}
	}
	frame := samples()[0]
	ci := captureInfo(0, frame)
	if err := w.WritePacket(ci, frame); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadDecryptionSecrets(t *testing.T) {
	keylog := []byte("CLIENT_RANDOM " + "ab" + " " + "cd" + "\n")
	path := writeDSBPcapng(t, []struct {
		typ  uint32
		data []byte
	}{{DSBSecretsTypeTLS, keylog}, {pcapgo.DSB_SECRETS_TYPE_SSH, []byte("ssh-secret")}})
	got, err := ReadDecryptionSecrets(path)
	if err != nil {
		t.Fatalf("ReadDecryptionSecrets: %v", err)
	}
	if len(got) != 2 || got[0].Type != DSBSecretsTypeTLS || !bytes.Equal(got[0].Data, keylog) || got[1].Type != pcapgo.DSB_SECRETS_TYPE_SSH || string(got[1].Data) != "ssh-secret" {
		t.Errorf("secrets = %+v", got)
	}

	pcapPath := writePcap(t, func(w io.Writer) *pcapgo.Writer { return pcapgo.NewWriter(w) }, nil)
	if got, err := ReadDecryptionSecrets(pcapPath); err != nil || len(got) != 0 {
		t.Errorf("pcap secrets = %+v, %v; want none", got, err)
	}
	notPcap := filepath.Join(t.TempDir(), "short.bin")
	if err := os.WriteFile(notPcap, []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadDecryptionSecrets(notPcap); err != nil || len(got) != 0 {
		t.Errorf("short file secrets = %+v, %v; want none", got, err)
	}
}

func TestReadDecryptionSecretsBigEndianAndLimits(t *testing.T) {
	log := []byte("CLIENT_RANDOM abcdef")
	path := writeBigEndianDSBPcapng(t, log)
	got, err := ReadDecryptionSecrets(path)
	if err != nil {
		t.Fatalf("big-endian ReadDecryptionSecrets: %v", err)
	}
	if len(got) != 1 || got[0].Type != DSBSecretsTypeTLS || !bytes.Equal(got[0].Data, log) {
		t.Errorf("big-endian secrets = %+v", got)
	}

	prevSecret, prevTotal := maxDSBSecretBytes, maxDSBTotalBytes
	t.Cleanup(func() { maxDSBSecretBytes, maxDSBTotalBytes = prevSecret, prevTotal })
	maxDSBSecretBytes, maxDSBTotalBytes = 4, 100
	got, err = ReadDecryptionSecrets(path)
	if err != nil || len(got) != 0 {
		t.Errorf("oversized single secret = %+v, %v; want none", got, err)
	}
	maxDSBSecretBytes = 100
	maxDSBTotalBytes = 10
	two := writeDSBPcapng(t, []struct {
		typ  uint32
		data []byte
	}{{DSBSecretsTypeTLS, []byte("123456")}, {DSBSecretsTypeTLS, []byte("abcdef")}})
	got, err = ReadDecryptionSecrets(two)
	if err != nil || len(got) != 1 || string(got[0].Data) != "123456" {
		t.Errorf("total cap secrets = %+v, %v; want first only", got, err)
	}
}

func TestReadDecryptionSecretsMalformed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.pcapng")
	data := make([]byte, 28)
	binary.LittleEndian.PutUint32(data[0:4], pcapngMagic)
	binary.LittleEndian.PutUint32(data[4:8], 28)
	binary.LittleEndian.PutUint32(data[8:12], 0x1a2b3c4d)
	binary.LittleEndian.PutUint32(data[24:28], 28)
	if err := os.WriteFile(path, data[:20], 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDecryptionSecrets(path); err == nil {
		t.Error("truncated section header returned no error")
	}
	badLen := append([]byte(nil), data...)
	binary.LittleEndian.PutUint32(badLen[4:8], 999)
	if err := os.WriteFile(path, badLen, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDecryptionSecrets(path); err == nil {
		t.Error("oversized block length returned no error")
	}
}

func writeBigEndianDSBPcapng(t *testing.T, secret []byte) string {
	t.Helper()
	block := func(typ uint32, body []byte) []byte {
		n := 12 + len(body)
		for n%4 != 0 {
			body = append(body, 0)
			n++
		}
		out := make([]byte, n)
		binary.BigEndian.PutUint32(out[0:4], typ)
		binary.BigEndian.PutUint32(out[4:8], uint32(n))
		copy(out[8:8+len(body)], body)
		binary.BigEndian.PutUint32(out[n-4:], uint32(n))
		return out
	}
	shb := make([]byte, 16)
	binary.BigEndian.PutUint32(shb[0:4], 0x1a2b3c4d)
	binary.BigEndian.PutUint16(shb[4:6], 1)
	binary.BigEndian.PutUint16(shb[6:8], 0)
	binary.BigEndian.PutUint64(shb[8:16], ^uint64(0))
	idb := make([]byte, 8)
	binary.BigEndian.PutUint16(idb[0:2], uint16(layers.LinkTypeEthernet))
	binary.BigEndian.PutUint32(idb[4:8], 65535)
	dsb := make([]byte, 8+len(secret))
	binary.BigEndian.PutUint32(dsb[0:4], DSBSecretsTypeTLS)
	binary.BigEndian.PutUint32(dsb[4:8], uint32(len(secret)))
	copy(dsb[8:], secret)
	content := append(append(block(pcapngMagic, shb), block(1, idb)...), block(dsbBlockType, dsb)...)
	path := filepath.Join(t.TempDir(), "be.pcapng")
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}
