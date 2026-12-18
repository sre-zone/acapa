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
	"encoding/binary"
	"fmt"
	"os"
)

const (
	DSBSecretsTypeTLS = 0x544c534b

	dsbBlockType = 0x0000000a
)

var (
	maxDSBSecretBytes = 1 << 20
	maxDSBTotalBytes  = 4 << 20
)

// DecryptionSecret is one pcapng Decryption Secrets Block payload.
type DecryptionSecret struct {
	Type uint32
	Data []byte
}

// ReadDecryptionSecrets scans a pcapng file for Decryption Secrets Blocks. Non-pcapng files and files without DSB entries return nil, nil.
func ReadDecryptionSecrets(path string) ([]DecryptionSecret, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open capture file: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat capture file: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s is a directory, not a capture file", path)
	}
	size := info.Size()
	if size < 4 {
		return nil, nil
	}
	var head [4]byte
	if _, err := f.ReadAt(head[:], 0); err != nil {
		return nil, fmt.Errorf("read capture header: %w", err)
	}
	if binary.BigEndian.Uint32(head[:]) != pcapngMagic {
		return nil, nil
	}
	var order binary.ByteOrder = binary.LittleEndian
	var out []DecryptionSecret
	total := 0
	var off int64
	for off+12 <= size {
		var raw [12]byte
		if _, err := f.ReadAt(raw[:], off); err != nil {
			return nil, fmt.Errorf("read block header at offset %d: %w", off, err)
		}
		if binary.BigEndian.Uint32(raw[:4]) == pcapngMagic {
			switch {
			case binary.BigEndian.Uint32(raw[8:12]) == 0x1a2b3c4d:
				order = binary.BigEndian
			case binary.LittleEndian.Uint32(raw[8:12]) == 0x1a2b3c4d:
				order = binary.LittleEndian
			default:
				return nil, fmt.Errorf("invalid pcapng section byte-order magic at offset %d", off)
			}
		}
		blockType := order.Uint32(raw[:4])
		blockLen := order.Uint32(raw[4:8])
		if blockLen < 12 || blockLen%4 != 0 || int64(blockLen) > size-off {
			return nil, fmt.Errorf("invalid pcapng block length %d at offset %d", blockLen, off)
		}
		var trailer [4]byte
		if _, err := f.ReadAt(trailer[:], off+int64(blockLen)-4); err != nil {
			return nil, fmt.Errorf("read block trailer at offset %d: %w", off, err)
		}
		if order.Uint32(trailer[:]) != blockLen {
			return nil, fmt.Errorf("mismatched pcapng block length at offset %d", off)
		}
		if blockType == dsbBlockType {
			if blockLen < 20 {
				return nil, fmt.Errorf("truncated pcapng decryption secrets block at offset %d", off)
			}
			var dsb [8]byte
			if _, err := f.ReadAt(dsb[:], off+8); err != nil {
				return nil, fmt.Errorf("read decryption secrets header at offset %d: %w", off, err)
			}
			secretType := order.Uint32(dsb[:4])
			secretLen := order.Uint32(dsb[4:8])
			if uint64(secretLen) > uint64(blockLen)-20 {
				return nil, fmt.Errorf("decryption secrets length %d exceeds block at offset %d", secretLen, off)
			}
			if uint64(secretLen) <= uint64(maxDSBSecretBytes) && uint64(total)+uint64(secretLen) <= uint64(maxDSBTotalBytes) {
				data := make([]byte, secretLen)
				if _, err := f.ReadAt(data, off+16); err != nil {
					return nil, fmt.Errorf("read decryption secrets data at offset %d: %w", off, err)
				}
				out = append(out, DecryptionSecret{Type: secretType, Data: data})
				total += len(data)
			}
		}
		off += int64(blockLen)
	}
	if off != size {
		return nil, fmt.Errorf("truncated pcapng block at offset %d", off)
	}
	return out, nil
}
