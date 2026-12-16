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

package model

import "strings"

var ouiVendors = map[string]string{
	"00:03:ff": "Microsoft",
	"00:05:69": "VMware",
	"00:0c:29": "VMware",
	"00:0d:3a": "Microsoft",
	"00:11:22": "Cimsys",
	"00:15:5d": "Microsoft (Hyper-V)",
	"00:16:3e": "Xen",
	"00:17:fa": "Microsoft",
	"00:1a:2b": "Ayecom Technology",
	"00:1b:21": "Intel",
	"00:1c:42": "Parallels",
	"00:1d:d8": "Microsoft",
	"00:1e:67": "Intel",
	"00:1e:c9": "Dell",
	"00:25:90": "Supermicro",
	"00:50:56": "VMware",
	"08:00:27": "Oracle VirtualBox",
	"3c:5a:b4": "Google",
	"52:54:00": "QEMU",
	"b8:27:eb": "Raspberry Pi Foundation",
	"dc:a6:32": "Raspberry Pi Trading",
	"e4:5f:01": "Raspberry Pi Trading",
	"f4:f5:d8": "Google",
	"f8:ff:c2": "Apple",
}

// VendorForMAC returns the vendor name of the OUI prefix of a colon-separated MAC, or "" when it is unknown.
func VendorForMAC(mac string) string {
	prefix := strings.ToLower(mac)
	if len(prefix) < 8 {
		return ""
	}
	return ouiVendors[prefix[:8]]
}

// TTLOSGuess returns a heuristic operating-system family from an observed initial TTL, or "" when ttl is unknown.
func TTLOSGuess(ttl int) string {
	switch {
	case ttl <= 0:
		return ""
	case ttl > 128:
		return "Network device"
	case ttl > 64:
		return "Windows"
	default:
		return "Linux/Unix/Android/iOS"
	}
}

// TCP flag bits stored in Packet.TCPFlags.
const (
	TCPFlagFIN uint16 = 1 << iota
	TCPFlagSYN
	TCPFlagRST
	TCPFlagPSH
	TCPFlagACK
	TCPFlagURG
	TCPFlagECE
	TCPFlagCWR
	TCPFlagNS
)

// TCP anomaly bits stored in Packet.TCPAnomalies.
const (
	TCPAnomalyRetransmission uint8 = 1 << iota
	TCPAnomalyDupACK
	TCPAnomalyZeroWindow
	TCPAnomalyGap
)
