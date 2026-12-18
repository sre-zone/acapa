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

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/sre-zone/acapa/internal/model"
	"github.com/sre-zone/acapa/internal/testpackets"
)

func protocolUDPFrame(t *testing.T, srcIP, dstIP string, sport, dport uint16, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		DstMAC:       net.HardwareAddr{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP,
		SrcIP: net.ParseIP(srcIP).To4(), DstIP: net.ParseIP(dstIP).To4()}
	udp := &layers.UDP{SrcPort: layers.UDPPort(sport), DstPort: layers.UDPPort(dport)}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum: %v", err)
	}
	return testpackets.Build(eth, ip, udp, gopacket.Payload(payload))
}

func TestCaptureAnalysisProtocols(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "protocols")
	if err := s.StartCapture(ctx, c.ID, "pcap", uint32(layers.LinkTypeEthernet), "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 12, 30, 0, 0, time.UTC)
	at := func(ms int64) time.Time { return ts.Add(time.Duration(ms) * time.Millisecond) }
	port := func(p uint16) *uint16 { return &p }
	redisPayload := []byte("*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n")
	snmpPayload := []byte{0x30, 0x0b, 0x02, 0x01, 0x01, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c'}
	tftpReq := append([]byte{0, 1}, []byte("payload.exe\x00octet\x00blksize\x008\x00")...)
	tftpData1 := append([]byte{0, 3, 0, 1}, []byte("hello wo")...)
	tftpData2 := append([]byte{0, 3, 0, 2}, []byte("rld")...)
	redisFrame := tlsRawFrame(t, "10.0.0.1", "10.0.0.2", 40001, 6379, 1000, redisPayload)
	redisResp := tlsRawFrame(t, "10.0.0.2", "10.0.0.1", 6379, 40001, 2000, []byte("+OK\r\n"))
	snmpFrame := protocolUDPFrame(t, "10.0.0.1", "10.0.0.2", 53000, 161, snmpPayload)
	reqFrame := protocolUDPFrame(t, "10.0.0.3", "10.0.0.4", 53001, 69, tftpReq)
	data1Frame := protocolUDPFrame(t, "10.0.0.4", "10.0.0.3", 50000, 53001, tftpData1)
	data2Frame := protocolUDPFrame(t, "10.0.0.4", "10.0.0.3", 50000, 53001, tftpData2)
	rows := []PacketRow{
		flowRow(1, at(1), "10.0.0.1", "10.0.0.2", port(40001), port(6379), "TCP", model.TCPFlagPSH|model.TCPFlagACK, 0, len(redisPayload), int64(len(redisFrame)), "redis", redisFrame),
		flowRow(2, at(2), "10.0.0.2", "10.0.0.1", port(6379), port(40001), "TCP", model.TCPFlagPSH|model.TCPFlagACK, 0, 4, int64(len(redisResp)), "", redisResp),
		flowRow(3, at(3), "10.0.0.1", "10.0.0.2", port(53000), port(161), "UDP", 0, 0, len(snmpPayload), int64(len(snmpFrame)), "snmp", snmpFrame),
		flowRow(4, at(4), "10.0.0.3", "10.0.0.4", port(53001), port(69), "UDP", 0, 0, len(tftpReq), int64(len(reqFrame)), "tftp", reqFrame),
		flowRow(5, at(5), "10.0.0.4", "10.0.0.3", port(50000), port(53001), "UDP", 0, 0, len(tftpData1), int64(len(data1Frame)), "", data1Frame),
		flowRow(6, at(6), "10.0.0.4", "10.0.0.3", port(50000), port(53001), "UDP", 0, 0, len(tftpData2), int64(len(data2Frame)), "", data2Frame),
	}
	if err := s.InsertPackets(ctx, c.ID, rows, nil); err != nil {
		t.Fatal(err)
	}

	creds, err := s.CredentialReport(ctx, c.ID, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	if creds.Total != 2 || len(creds.Items) != 2 {
		t.Fatalf("credential report = %+v", creds)
	}
	bySource := map[string]model.CredentialInfo{}
	for _, item := range creds.Items {
		bySource[item.Source] = item
		if item.Encrypted {
			t.Errorf("protocol credential marked encrypted: %+v", item)
		}
	}
	if c := bySource["redis"]; c.Username != "(default)" || c.Password != "secret" || c.Detail != "Redis AUTH" {
		t.Errorf("redis credential = %+v", c)
	}
	if c := bySource["snmp"]; c.Username != "(community)" || c.Password != "public" {
		t.Errorf("snmp credential = %+v", c)
	}

	files, err := s.FileReport(ctx, c.ID, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("hello world"))
	sha := hex.EncodeToString(sum[:])
	if files.Total != 1 || len(files.Items) != 1 || files.TotalBytes != 11 {
		t.Fatalf("file report = %+v", files)
	}
	file := files.Items[0]
	if file.Source != "tftp" || file.Filename != "payload.exe" || file.SHA256 != sha || file.Size != 11 || file.Encrypted {
		t.Errorf("tftp file = %+v", file)
	}
	download, err := s.FileDownload(ctx, c.ID, sha)
	if err != nil || !bytes.Equal(download.Data, []byte("hello world")) || download.Filename != "payload.exe" {
		t.Errorf("tftp download = %+v, %v", download, err)
	}

	report, err := s.SecurityReport(ctx, c.ID, "", "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	foundRedis, foundSNMP, foundFile, foundSNMPDefault := false, false, false, false
	for _, alert := range report.Items {
		if alert.RuleID == "cleartext_credentials" {
			if strings.Contains(alert.Filter, "redis") {
				foundRedis = true
			}
			if strings.Contains(alert.Filter, "snmp") {
				foundSNMP = true
			}
		}
		if alert.RuleID == "snmp_default_community" && strings.Contains(alert.Filter, "snmp") {
			foundSNMPDefault = true
		}
		if alert.RuleID == "suspicious_file" && alert.Filter == "tftp" {
			foundFile = true
		}
	}
	if !foundRedis || !foundSNMP || !foundFile || !foundSNMPDefault {
		t.Errorf("security alerts redis=%v snmp=%v file=%v snmp_default=%v in %+v", foundRedis, foundSNMP, foundFile, foundSNMPDefault, report.Items)
	}
}

func TestProtocolAnalysisTFTPSurvivesUDPCrowd(t *testing.T) {
	oldBudget := maxAnalysisUDPScanBytes
	maxAnalysisUDPScanBytes = 240
	defer func() { maxAnalysisUDPScanBytes = oldBudget }()

	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "tftp-crowd")
	if err := s.StartCapture(ctx, c.ID, "pcap", uint32(layers.LinkTypeEthernet), "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 12, 30, 0, 0, time.UTC)
	at := func(ms int64) time.Time { return ts.Add(time.Duration(ms) * time.Millisecond) }
	port := func(p uint16) *uint16 { return &p }
	var rows []PacketRow
	seq := int64(1)
	for i := 0; i < 60; i++ {
		payload := bytes.Repeat([]byte("d"), 120)
		frame := protocolUDPFrame(t, "10.9.0.1", "10.9.0.2", 5353, 53, payload)
		rows = append(rows, flowRow(seq, at(seq), "10.9.0.1", "10.9.0.2", port(5353), port(53), "UDP", 0, 0, len(payload), int64(len(frame)), "dns", frame))
		seq++
	}
	tftpReq := append([]byte{0, 1}, []byte("payload.exe\x00octet\x00blksize\x008\x00")...)
	tftpData1 := append([]byte{0, 3, 0, 1}, []byte("hello wo")...)
	tftpData2 := append([]byte{0, 3, 0, 2}, []byte("rld")...)
	add := func(srcIP, dstIP string, sport, dport uint16, service string, payload []byte) {
		frame := protocolUDPFrame(t, srcIP, dstIP, sport, dport, payload)
		rows = append(rows, flowRow(seq, at(seq), srcIP, dstIP, port(sport), port(dport), "UDP", 0, 0, len(payload), int64(len(frame)), service, frame))
		seq++
	}
	add("10.0.0.3", "10.0.0.4", 53001, 69, "tftp", tftpReq)
	add("10.0.0.4", "10.0.0.3", 50000, 53001, "", tftpData1)
	add("10.0.0.4", "10.0.0.3", 50000, 53001, "", tftpData2)
	if err := s.InsertPackets(ctx, c.ID, rows, nil); err != nil {
		t.Fatal(err)
	}

	files, err := s.FileReport(ctx, c.ID, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("hello world"))
	sha := hex.EncodeToString(sum[:])
	if files.Total != 1 || len(files.Items) != 1 || files.TotalBytes != 11 {
		t.Fatalf("file report = %+v", files)
	}
	if file := files.Items[0]; file.Source != "tftp" || file.Filename != "payload.exe" || file.SHA256 != sha {
		t.Fatalf("tftp file = %+v", file)
	}
	download, err := s.FileDownload(ctx, c.ID, sha)
	if err != nil || !bytes.Equal(download.Data, []byte("hello world")) || download.Filename != "payload.exe" {
		t.Fatalf("tftp download = %+v, %v", download, err)
	}
}

func TestProtocolAnalysisTFTPBlockOrdering(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := createCapture(t, s, "tftp-order")
	if err := s.StartCapture(ctx, c.ID, "pcap", uint32(layers.LinkTypeEthernet), "Ethernet"); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 7, 29, 12, 30, 0, 0, time.UTC)
	at := func(ms int64) time.Time { return ts.Add(time.Duration(ms) * time.Millisecond) }
	port := func(p uint16) *uint16 { return &p }
	var rows []PacketRow
	seq := int64(1)
	add := func(srcIP, dstIP string, sport, dport uint16, payload []byte) {
		frame := protocolUDPFrame(t, srcIP, dstIP, sport, dport, payload)
		rows = append(rows, flowRow(seq, at(seq), srcIP, dstIP, port(sport), port(dport), "UDP", 0, 0, len(payload), int64(len(frame)), "", frame))
		seq++
	}
	reqA := append([]byte{0, 1}, []byte("dup.bin\x00octet\x00blksize\x008\x00")...)
	dataA1 := append([]byte{0, 3, 0, 1}, []byte("hello wo")...)
	duplicateA1 := append([]byte{0, 3, 0, 1}, []byte("BADBADBA")...)
	outOfOrderA3 := append([]byte{0, 3, 0, 3}, []byte("rrrr")...)
	dataA2 := append([]byte{0, 3, 0, 2}, []byte("rld")...)
	reqB := append([]byte{0, 1}, []byte("incomplete.bin\x00octet\x00blksize\x008\x00")...)
	dataB1 := append([]byte{0, 3, 0, 1}, []byte("12345678")...)
	add("10.0.0.3", "10.0.0.4", 53001, 69, reqA)
	add("10.0.0.4", "10.0.0.3", 50000, 53001, dataA1)
	add("10.0.0.4", "10.0.0.3", 50000, 53001, duplicateA1)
	add("10.0.0.4", "10.0.0.3", 50000, 53001, outOfOrderA3)
	add("10.0.0.4", "10.0.0.3", 50000, 53001, dataA2)
	add("10.0.0.5", "10.0.0.6", 53002, 69, reqB)
	add("10.0.0.6", "10.0.0.5", 50001, 53002, dataB1)
	if err := s.InsertPackets(ctx, c.ID, rows, nil); err != nil {
		t.Fatal(err)
	}

	files, err := s.FileReport(ctx, c.ID, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("hello world"))
	sha := hex.EncodeToString(sum[:])
	if files.Total != 1 || len(files.Items) != 1 || files.TotalBytes != 11 {
		t.Fatalf("file report = %+v", files)
	}
	if file := files.Items[0]; file.Source != "tftp" || file.Filename != "dup.bin" || file.SHA256 != sha {
		t.Fatalf("tftp file = %+v", file)
	}
	download, err := s.FileDownload(ctx, c.ID, sha)
	if err != nil || !bytes.Equal(download.Data, []byte("hello world")) {
		t.Fatalf("tftp download = %+v, %v", download, err)
	}
}

func TestExtractProtocolFlowsSkipsDualService(t *testing.T) {
	out := newAnalysisResult()
	extractProtocolFlows(out, []tcpFlow{{
		aIP: "10.0.0.1", aPort: 23, bIP: "10.0.0.2", bPort: 25,
		streamAB: []byte("root\r\nsecret\r\n"),
		streamBA: []byte("login: \r\nPassword: "),
	}})
	if len(out.credentials) != 0 || len(out.files) != 0 {
		t.Fatalf("dual-service findings = creds %+v files %+v", out.credentials, out.files)
	}
}
