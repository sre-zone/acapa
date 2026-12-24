import { createCipheriv, createHmac } from 'node:crypto';
import { gzipSync } from 'node:zlib';

function mac(...octets: number[]): Buffer {
  return Buffer.from(octets);
}

function ipv4(...octets: number[]): Buffer {
  return Buffer.from(octets);
}

function ipv4Header(proto: number, src: Buffer, dst: Buffer, totalLength: number, id: number): Buffer {
  const header = Buffer.alloc(20);
  header[0] = 0x45;
  header[1] = 0;
  header.writeUInt16BE(totalLength, 2);
  header.writeUInt16BE(id & 0xffff, 4);
  header.writeUInt16BE(0, 6);
  header[8] = 64;
  header[9] = proto;
  header.writeUInt16BE(0, 10);
  src.copy(header, 12);
  dst.copy(header, 16);
  return header;
}

function tcpHeader(srcPort: number, dstPort: number, seq: number, flags: number): Buffer {
  const header = Buffer.alloc(20);
  header.writeUInt16BE(srcPort, 0);
  header.writeUInt16BE(dstPort, 2);
  header.writeUInt32BE(seq >>> 0, 4);
  header.writeUInt32BE(1, 8);
  header[12] = 5 << 4;
  header[13] = flags;
  header.writeUInt16BE(65535, 14);
  header.writeUInt16BE(0, 16);
  header.writeUInt16BE(0, 18);
  return header;
}

function udpHeader(srcPort: number, dstPort: number, length: number): Buffer {
  const header = Buffer.alloc(8);
  header.writeUInt16BE(srcPort, 0);
  header.writeUInt16BE(dstPort, 2);
  header.writeUInt16BE(length, 4);
  header.writeUInt16BE(0, 6);
  return header;
}

function ethernet(payload: Buffer): Buffer {
  const header = Buffer.alloc(14);
  mac(0x00, 0x11, 0x22, 0x33, 0x44, 0x55).copy(header, 0);
  mac(0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb).copy(header, 6);
  header.writeUInt16BE(0x0800, 12);
  const frame = Buffer.concat([header, payload]);
  if (frame.length < 60) {
    return Buffer.concat([frame, Buffer.alloc(60 - frame.length)]);
  }
  return frame;
}

function dnsQuery(id: number, name: string): Buffer {
  const labels = name.split('.').flatMap((label) => [Buffer.from([label.length]), Buffer.from(label, 'ascii')]);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id & 0xffff, 0);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  const question = Buffer.concat([...labels, Buffer.from([0, 0, 1, 0, 1])]);
  return Buffer.concat([header, question]);
}

function dnsFrame(index: number): Buffer {
  const query = dnsQuery(index, 'example.com');
  const src = ipv4(10, 0, 0, 1);
  const dst = ipv4(8, 8, 8, 8);
  const udp = udpHeader(53000 + (index % 1000), 53, 8 + query.length);
  const ip = ipv4Header(17, src, dst, 20 + udp.length + query.length, index);
  return ethernet(Buffer.concat([ip, udp, query]));
}

function httpFrame(index: number): Buffer {
  const request = Buffer.from(`GET /item/${index} HTTP/1.1\r\nHost: example.com\r\n\r\n`, 'ascii');
  const src = ipv4(10, 0, 0, 1);
  const dst = ipv4(93, 184, 216, 34);
  const tcp = tcpHeader(40000 + (index % 1000), 80, 1000 + index, 0x18);
  const ip = ipv4Header(6, src, dst, 20 + tcp.length + request.length, index);
  return ethernet(Buffer.concat([ip, tcp, request]));
}

function tcpFrame(index: number): Buffer {
  const payload = Buffer.from('hello!', 'ascii');
  const src = ipv4(10, 0, 0, 1);
  const dst = ipv4(10, 0, 0, 2);
  const tcp = tcpHeader(50000 + (index % 1000), 8080, 2000 + index, index === 3 ? 0x19 : 0x18);
  const ip = ipv4Header(6, src, dst, 20 + tcp.length + payload.length, index);
  return ethernet(Buffer.concat([ip, tcp, payload]));
}

export function buildDemoPcap(count = 105): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeInt32LE(0, 8);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);

  const records: Buffer[] = [globalHeader];
  for (let i = 1; i <= count; i += 1) {
    const frame = i % 3 === 1 ? dnsFrame(i) : i % 3 === 2 ? httpFrame(i) : tcpFrame(i);
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + i, 0);
    header.writeUInt32LE(0, 4);
    header.writeUInt32LE(frame.length, 8);
    header.writeUInt32LE(frame.length, 12);
    records.push(header, frame);
  }
  return Buffer.concat(records);
}

// withDamagedBytes returns the pcap with the given number of bytes behind its first packet that are no packet record, as a
// writer that drops bytes in the middle of a capture leaves behind.
export function withDamagedBytes(pcap: Buffer, bytes: number): Buffer {
  const firstRecordEnd = 24 + 16 + pcap.readUInt32LE(24 + 8);
  return Buffer.concat([pcap.subarray(0, firstRecordEnd), Buffer.alloc(bytes, 0xa5), pcap.subarray(firstRecordEnd)]);
}

const TLS_CERT_DER_BASE64 =
  'MIIBZTCCAQugAwIBAgIBKjAKBggqhkjOPQQDAjAmMQ4wDAYDVQQKEwVBY2FwYTEUMBIGA1UEAxMLZXhhbXBsZS5jb20wHhcNMjYwMTAxMDAwMDAwWhcNMjcwMTAxMDAwMDAwWjAmMQ4wDAYDVQQKEwVBY2FwYTEUMBIGA1UEAxMLZXhhbXBsZS5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASUFM7Nicw9Ja07tDdhHPtfCtq0pzpNtnRtVMeW3BU8TLdXJk9d2APEaW3gH2w+Zn2kbUPJFvgUzTz2DBCj5HVHoyowKDAOBgNVHQ8BAf8EBAMCB4AwFgYDVR0RBA8wDYILZXhhbXBsZS5jb20wCgYIKoZIzj0EAwIDSAAwRQIgShJcIT3zUt5NHFXRtCuv5ADBWPJosKA8wDzz00BoaPwCIQCCmqCAY8RAb1j1GmzJbz/kDlG8RqXGvAikFPKZaDRMgw==';

function tlsExtension(type: number, data: Buffer): Buffer {
  const header = Buffer.alloc(4);
  header.writeUInt16BE(type, 0);
  header.writeUInt16BE(data.length, 2);
  return Buffer.concat([header, data]);
}

function tlsHandshake(type: number, body: Buffer): Buffer {
  const header = Buffer.alloc(4);
  header[0] = type;
  header.writeUIntBE(body.length, 1, 3);
  return Buffer.concat([header, body]);
}

function tlsRecord(payload: Buffer): Buffer {
  const header = Buffer.alloc(5);
  header[0] = 0x16;
  header.writeUInt16BE(0x0303, 1);
  header.writeUInt16BE(payload.length, 3);
  return Buffer.concat([header, payload]);
}

function tlsClientHello(): Buffer {
  const sniName = Buffer.from('example.com', 'ascii');
  const sniList = Buffer.alloc(5);
  sniList.writeUInt16BE(sniName.length + 3, 0);
  sniList[2] = 0;
  sniList.writeUInt16BE(sniName.length, 3);
  const sni = tlsExtension(0, Buffer.concat([sniList, sniName]));
  const alpn = tlsExtension(16, Buffer.from([0, 3, 2, 0x68, 0x32]));
  const versions = tlsExtension(43, Buffer.from([4, 0x03, 0x04, 0x03, 0x03]));
  const extensions = Buffer.concat([sni, alpn, versions]);
  const body = Buffer.alloc(2 + 32 + 1 + 2 + 4 + 1 + 1 + 2);
  body.writeUInt16BE(0x0303, 0);
  body[34] = 0;
  body.writeUInt16BE(4, 35);
  body.writeUInt16BE(0x1301, 37);
  body.writeUInt16BE(0x1302, 39);
  body[41] = 1;
  body[42] = 0;
  body.writeUInt16BE(extensions.length, 43);
  return tlsRecord(tlsHandshake(1, Buffer.concat([body, extensions])));
}

function tlsServerHelloAndCertificate(): Buffer {
  const helloBody = Buffer.alloc(2 + 32 + 1 + 2 + 1 + 2);
  helloBody.writeUInt16BE(0x0303, 0);
  helloBody[34] = 0;
  helloBody.writeUInt16BE(0x1302, 35);
  helloBody[37] = 0;
  const extensions = Buffer.concat([
    tlsExtension(43, Buffer.from([0x03, 0x04])),
    tlsExtension(16, Buffer.from([0, 3, 2, 0x68, 0x32])),
  ]);
  helloBody.writeUInt16BE(extensions.length, 38);
  const serverHello = tlsHandshake(2, Buffer.concat([helloBody, extensions]));

  const der = Buffer.from(TLS_CERT_DER_BASE64, 'base64');
  const certEntry = Buffer.alloc(3);
  certEntry.writeUIntBE(der.length, 0, 3);
  const certList = Buffer.concat([certEntry, der]);
  const certBodyHeader = Buffer.alloc(3);
  certBodyHeader.writeUIntBE(certList.length, 0, 3);
  const certificate = tlsHandshake(11, Buffer.concat([certBodyHeader, certList]));
  return tlsRecord(Buffer.concat([serverHello, certificate]));
}

export function buildTLSPcap(): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);

  const clientHello = tlsClientHello();
  const serverHello = tlsServerHelloAndCertificate();
  const clientTCP = tcpHeader(40000, 443, 1000, 0x18);
  const serverTCP = tcpHeader(443, 40000, 2000, 0x18);
  const clientIP = ipv4Header(6, ipv4(10, 0, 0, 1), ipv4(10, 0, 0, 2), 20 + clientTCP.length + clientHello.length, 1);
  const serverIP = ipv4Header(6, ipv4(10, 0, 0, 2), ipv4(10, 0, 0, 1), 20 + serverTCP.length + serverHello.length, 2);
  const frames = [
    ethernet(Buffer.concat([clientIP, clientTCP, clientHello])),
    ethernet(Buffer.concat([serverIP, serverTCP, serverHello])),
  ];
  const records: Buffer[] = [globalHeader];
  frames.forEach((frame, index) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + index + 1, 0);
    header.writeUInt32LE(0, 4);
    header.writeUInt32LE(frame.length, 8);
    header.writeUInt32LE(frame.length, 12);
    records.push(header, frame);
  });
  return Buffer.concat(records);
}

export function buildCredsPcap(): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);

  const client = ipv4(10, 0, 0, 1);
  const server = ipv4(10, 0, 0, 2);
  const frame = (src: Buffer, dst: Buffer, sport: number, dport: number, seq: number, payload: Buffer, id: number) => {
    const tcp = tcpHeader(sport, dport, seq, 0x18);
    const ip = ipv4Header(6, src, dst, 20 + tcp.length + payload.length, id);
    return ethernet(Buffer.concat([ip, tcp, payload]));
  };
  const request1 = Buffer.from(
    'POST /login HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer tok-123\r\n' +
      'Cookie: session=cookie-123\r\nContent-Type: application/x-www-form-urlencoded\r\n' +
      'Content-Length: 26\r\n\r\nuser=alice&password=secret',
    'ascii',
  );
  const response1 = Buffer.from(
    'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n' +
      'Content-Disposition: attachment; filename="secret.txt"\r\nSet-Cookie: sid=set-123; HttpOnly\r\n' +
      'Content-Length: 11\r\n\r\nhello world',
    'ascii',
  );
  const request2 = Buffer.from(
    'GET /auth HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n',
    'ascii',
  );
  const ftp = Buffer.from('USER bob\r\nPASS hunter2\r\n', 'ascii');
  const frames = [
    frame(client, server, 40000, 80, 1000, request1, 1),
    frame(server, client, 80, 40000, 2000, response1, 2),
    frame(client, server, 40001, 80, 3000, request2, 3),
    frame(client, server, 40002, 21, 4000, ftp, 4),
  ];
  const records: Buffer[] = [globalHeader];
  frames.forEach((frameBytes, index) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + index + 1, 0);
    header.writeUInt32LE(0, 4);
    header.writeUInt32LE(frameBytes.length, 8);
    header.writeUInt32LE(frameBytes.length, 12);
    records.push(header, frameBytes);
  });
  return Buffer.concat(records);
}

export function buildFlowsPcap(): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);

  const client = ipv4(10, 0, 0, 1);
  const server = ipv4(10, 0, 0, 2);
  const external = ipv4(8, 8, 8, 8);
  const tcpFrame = (
    src: Buffer,
    dst: Buffer,
    sport: number,
    dport: number,
    seq: number,
    flags: number,
    payload: Buffer,
    id: number,
  ) => {
    const tcp = tcpHeader(sport, dport, seq, flags);
    const ip = ipv4Header(6, src, dst, 20 + tcp.length + payload.length, id);
    return ethernet(Buffer.concat([ip, tcp, payload]));
  };
  const hello = Buffer.from('hello ', 'ascii');
  const world = Buffer.from('world', 'ascii');
  const datagram = Buffer.from('datagram', 'ascii');
  const udp = udpHeader(53000, 9999, 8 + datagram.length);
  const udpIP = ipv4Header(17, client, external, 20 + udp.length + datagram.length, 7);
  const frames: Array<{ usec: number; data: Buffer }> = [
    { usec: 0, data: tcpFrame(client, server, 40000, 80, 1000, 0x02, Buffer.alloc(0), 1) },
    { usec: 5000, data: tcpFrame(server, client, 80, 40000, 5000, 0x12, Buffer.alloc(0), 2) },
    { usec: 6000, data: tcpFrame(client, server, 40000, 80, 1001, 0x10, Buffer.alloc(0), 3) },
    { usec: 10000, data: tcpFrame(client, server, 40000, 80, 1001, 0x18, hello, 4) },
    { usec: 11000, data: tcpFrame(server, client, 80, 40000, 5001, 0x18, world, 5) },
    { usec: 12000, data: tcpFrame(client, server, 40000, 80, 1001, 0x18, hello, 6) },
    { usec: 13000, data: ethernet(Buffer.concat([udpIP, udp, datagram])) },
  ];
  const records: Buffer[] = [globalHeader];
  frames.forEach(({ usec, data }) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds, 0);
    header.writeUInt32LE(usec, 4);
    header.writeUInt32LE(data.length, 8);
    header.writeUInt32LE(data.length, 12);
    records.push(header, data);
  });
  return Buffer.concat(records);
}

function macBytes(hex: string): Buffer {
  return Buffer.from(
    hex.split(':').map((part) => parseInt(part, 16)),
  );
}

function ethernetFrame(srcMac: string, dstMac: string, etherType: number, payload: Buffer): Buffer {
  const header = Buffer.alloc(14);
  macBytes(dstMac).copy(header, 0);
  macBytes(srcMac).copy(header, 6);
  header.writeUInt16BE(etherType, 12);
  const frame = Buffer.concat([header, payload]);
  if (frame.length < 60) {
    return Buffer.concat([frame, Buffer.alloc(60 - frame.length)]);
  }
  return frame;
}

function arpPayload(operation: number, senderMac: string, senderIP: Buffer, targetMac: string, targetIP: Buffer): Buffer {
  const arp = Buffer.alloc(28);
  arp.writeUInt16BE(1, 0);
  arp.writeUInt16BE(0x0800, 2);
  arp[4] = 6;
  arp[5] = 4;
  arp.writeUInt16BE(operation, 6);
  macBytes(senderMac).copy(arp, 8);
  senderIP.copy(arp, 14);
  macBytes(targetMac).copy(arp, 18);
  targetIP.copy(arp, 24);
  return arp;
}

function dhcpPayload(
  operation: number,
  xid: number,
  chaddr: string,
  yiaddr: Buffer,
  messageType: number,
  hostname: string,
  vendor: string,
): Buffer {
  const bootp = Buffer.alloc(236);
  bootp[0] = operation;
  bootp[1] = 1;
  bootp[2] = 6;
  bootp.writeUInt32BE(xid, 4);
  yiaddr.copy(bootp, 16);
  macBytes(chaddr).copy(bootp, 28);
  const options: Buffer[] = [
    Buffer.from([99, 130, 83, 99]),
    Buffer.from([53, 1, messageType]),
    Buffer.from([12, hostname.length]),
    Buffer.from(hostname, 'ascii'),
    Buffer.from([60, vendor.length]),
    Buffer.from(vendor, 'ascii'),
    Buffer.from([255]),
  ];
  return Buffer.concat([bootp, ...options]);
}

export function buildHostsPcap(): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);

  const clientMac = 'b8:27:eb:11:22:33';
  const serverMac = 'b8:27:eb:44:55:66';
  const broadcast = 'ff:ff:ff:ff:ff:ff';
  const zeroMac = '00:00:00:00:00:00';
  const clientIP = ipv4(10, 0, 0, 1);
  const serverIP = ipv4(10, 0, 0, 2);
  const zeroIP = ipv4(0, 0, 0, 0);
  const limitedBroadcast = ipv4(255, 255, 255, 255);

  const arpRequest = ethernetFrame(
    clientMac,
    broadcast,
    0x0806,
    arpPayload(1, clientMac, clientIP, zeroMac, serverIP),
  );
  const arpReply = ethernetFrame(
    serverMac,
    clientMac,
    0x0806,
    arpPayload(2, serverMac, serverIP, clientMac, clientIP),
  );
  const datagram = Buffer.from('hi', 'ascii');
  const udp = udpHeader(40000, 9000, 8 + datagram.length);
  const udpIP = ipv4Header(17, clientIP, serverIP, 20 + udp.length + datagram.length, 3);
  const udpFrame = ethernetFrame(clientMac, serverMac, 0x0800, Buffer.concat([udpIP, udp, datagram]));

  const discover = dhcpPayload(1, 0x12345678, clientMac, zeroIP, 1, 'alice-laptop', 'MSFT 5.0');
  const discoverUDP = udpHeader(68, 67, 8 + discover.length);
  const discoverIP = ipv4Header(17, zeroIP, limitedBroadcast, 20 + discoverUDP.length + discover.length, 4);
  const discoverFrame = ethernetFrame(clientMac, broadcast, 0x0800, Buffer.concat([discoverIP, discoverUDP, discover]));

  const offer = dhcpPayload(2, 0x12345678, clientMac, ipv4(10, 0, 0, 50), 2, 'alice-laptop', 'MSFT 5.0');
  const offerUDP = udpHeader(67, 68, 8 + offer.length);
  const offerIP = ipv4Header(17, serverIP, limitedBroadcast, 20 + offerUDP.length + offer.length, 5);
  const offerFrame = ethernetFrame(serverMac, clientMac, 0x0800, Buffer.concat([offerIP, offerUDP, offer]));

  const frames = [arpRequest, arpReply, udpFrame, discoverFrame, offerFrame];
  const records: Buffer[] = [globalHeader];
  frames.forEach((frame, index) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + index + 1, 0);
    header.writeUInt32LE(0, 4);
    header.writeUInt32LE(frame.length, 8);
    header.writeUInt32LE(frame.length, 12);
    records.push(header, frame);
  });
  return Buffer.concat(records);
}

function securityOldClientHello(): Buffer {
  const sniName = Buffer.from('example.com', 'ascii');
  const sniList = Buffer.alloc(5);
  sniList.writeUInt16BE(sniName.length + 3, 0);
  sniList[2] = 0;
  sniList.writeUInt16BE(sniName.length, 3);
  const sni = tlsExtension(0, Buffer.concat([sniList, sniName]));
  const body = Buffer.alloc(2 + 32 + 1 + 2 + 4 + 1 + 1 + 2);
  body.writeUInt16BE(0x0301, 0);
  body[34] = 0;
  body.writeUInt16BE(4, 35);
  body.writeUInt16BE(0x1301, 37);
  body.writeUInt16BE(0x1302, 39);
  body[41] = 1;
  body[42] = 0;
  body.writeUInt16BE(sni.length, 43);
  return tlsRecord(tlsHandshake(1, Buffer.concat([body, sni])));
}

export function buildSecurityPcap(): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);

  const client = ipv4(10, 0, 0, 1);
  const server = ipv4(10, 0, 0, 2);
  const dns = ipv4(8, 8, 8, 8);
  const scanner = ipv4(10, 0, 0, 9);
  const suspiciousSrc = ipv4(10, 0, 0, 8);
  const suspiciousDst = ipv4(10, 0, 0, 7);
  const dgaClient = ipv4(10, 0, 0, 3);
  const zeroMac = '00:00:00:00:00:00';
  const broadcast = 'ff:ff:ff:ff:ff:ff';
  const frames: Buffer[] = [];

  frames.push(ethernetFrame('aa:aa:aa:aa:aa:01', broadcast, 0x0806, arpPayload(1, 'aa:aa:aa:aa:aa:01', client, zeroMac, server)));
  frames.push(ethernetFrame('aa:aa:aa:aa:aa:02', broadcast, 0x0806, arpPayload(2, 'aa:aa:aa:aa:aa:02', client, zeroMac, server)));

  for (let portNumber = 1; portNumber <= 10; portNumber += 1) {
    const tcp = tcpHeader(50000, portNumber, 1000 + portNumber, 0x02);
    const ip = ipv4Header(6, scanner, server, 20 + tcp.length, 10 + portNumber);
    frames.push(ethernet(Buffer.concat([ip, tcp])));
  }

  const suspiciousTCP = tcpHeader(50001, 4444, 3000, 0x02);
  const suspiciousIP = ipv4Header(6, suspiciousSrc, suspiciousDst, 20 + suspiciousTCP.length, 30);
  frames.push(ethernet(Buffer.concat([suspiciousIP, suspiciousTCP])));

  const authRequest = Buffer.from(
    'GET /login HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n',
    'ascii',
  );
  const authTCP = tcpHeader(40000, 80, 2000, 0x18);
  const authIP = ipv4Header(6, client, server, 20 + authTCP.length + authRequest.length, 40);
  frames.push(ethernet(Buffer.concat([authIP, authTCP, authRequest])));

  const downloadRequest = Buffer.from('GET /download HTTP/1.1\r\nHost: example.com\r\n\r\n', 'ascii');
  const downloadReqTCP = tcpHeader(40001, 80, 2100, 0x18);
  const downloadReqIP = ipv4Header(6, client, server, 20 + downloadReqTCP.length + downloadRequest.length, 41);
  frames.push(ethernet(Buffer.concat([downloadReqIP, downloadReqTCP, downloadRequest])));

  const downloadResponse = Buffer.from(
    'HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n' +
      'Content-Disposition: attachment; filename="payload.exe"\r\nContent-Length: 6\r\n\r\nMZfake',
    'ascii',
  );
  const downloadRespTCP = tcpHeader(80, 40001, 5000, 0x18);
  const downloadRespIP = ipv4Header(6, server, client, 20 + downloadRespTCP.length + downloadResponse.length, 42);
  frames.push(ethernet(Buffer.concat([downloadRespIP, downloadRespTCP, downloadResponse])));

  const tunnelName = `${'a'.repeat(36)}.tunnel.example.com`;
  const tunnelQuery = dnsQuery(7, tunnelName);
  const tunnelUDP = udpHeader(53000, 53, 8 + tunnelQuery.length);
  const tunnelIP = ipv4Header(17, client, dns, 20 + tunnelUDP.length + tunnelQuery.length, 50);
  frames.push(ethernet(Buffer.concat([tunnelIP, tunnelUDP, tunnelQuery])));

  const dgaQuery = dnsQuery(8, 'xq7v9k2m4z8b1n6p3.bad');
  const dgaUDP = udpHeader(53001, 53, 8 + dgaQuery.length);
  const dgaIP = ipv4Header(17, dgaClient, dns, 20 + dgaUDP.length + dgaQuery.length, 51);
  frames.push(ethernet(Buffer.concat([dgaIP, dgaUDP, dgaQuery])));

  const clientHello = securityOldClientHello();
  const serverHello = tlsServerHelloAndCertificate();
  const clientTCP = tcpHeader(40002, 443, 3000, 0x18);
  const clientIP = ipv4Header(6, client, server, 20 + clientTCP.length + clientHello.length, 60);
  frames.push(ethernet(Buffer.concat([clientIP, clientTCP, clientHello])));
  const serverTCP = tcpHeader(443, 40002, 7000, 0x18);
  const serverIP = ipv4Header(6, server, client, 20 + serverTCP.length + serverHello.length, 61);
  frames.push(ethernet(Buffer.concat([serverIP, serverTCP, serverHello])));

  const records: Buffer[] = [globalHeader];
  frames.forEach((frame, index) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + index + 1, 0);
    header.writeUInt32LE(0, 4);
    header.writeUInt32LE(frame.length, 8);
    header.writeUInt32LE(frame.length, 12);
    records.push(header, frame);
  });
  return Buffer.concat(records);
}

function icmpChecksum(buffer: Buffer): number {
  let sum = 0;
  for (let i = 0; i < buffer.length; i += 2) {
    sum += buffer[i] << 8;
    if (i + 1 < buffer.length) {
      sum += buffer[i + 1];
    }
  }
  while (sum > 0xffff) {
    sum = (sum & 0xffff) + (sum >>> 16);
  }
  return ~sum & 0xffff;
}

function icmpEchoFrame(id: number, seq: number, dstOctet: number): Buffer {
  const icmp = Buffer.alloc(12);
  icmp[0] = 8;
  icmp[1] = 0;
  icmp.writeUInt16BE(id & 0xffff, 4);
  icmp.writeUInt16BE(seq & 0xffff, 6);
  icmp.write('ping', 8, 'ascii');
  icmp.writeUInt16BE(icmpChecksum(icmp), 2);
  const src = ipv4(10, 0, 9, 9);
  const dst = ipv4(10, 0, 9, dstOctet);
  const ip = ipv4Header(1, src, dst, 20 + icmp.length, id);
  return ethernet(Buffer.concat([ip, icmp]));
}

export function buildExtendedPcap(): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);

  const frames = [1, 2, 3, 4, 5].map((dstOctet, index) => icmpEchoFrame(index + 1, index + 1, dstOctet));
  const records: Buffer[] = [globalHeader];
  frames.forEach((frame, index) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + index + 1, 0);
    header.writeUInt32LE(0, 4);
    header.writeUInt32LE(frame.length, 8);
    header.writeUInt32LE(frame.length, 12);
    records.push(header, frame);
  });
  return Buffer.concat(records);
}

function deterministicBytes(start: number, count: number): Buffer {
  return Buffer.from(Array.from({ length: count }, (_, index) => (start + index) & 0xff));
}

function wrapTlsRecord(type: number, version: number, payload: Buffer): Buffer {
  const record = Buffer.alloc(5 + payload.length);
  record[0] = type;
  record.writeUInt16BE(version, 1);
  record.writeUInt16BE(payload.length, 3);
  payload.copy(record, 5);
  return record;
}

function appendTlsExtension(extensions: Buffer, type: number, data: Buffer): Buffer {
  const header = Buffer.alloc(4);
  header.writeUInt16BE(type, 0);
  header.writeUInt16BE(data.length, 2);
  return Buffer.concat([extensions, header, data]);
}

function tlsSniExtension(host: string): Buffer {
  const name = Buffer.from(host, 'ascii');
  const listLength = name.length + 3;
  const header = Buffer.alloc(5);
  header.writeUInt16BE(listLength, 0);
  header[2] = 0;
  header.writeUInt16BE(name.length, 3);
  return Buffer.concat([header, name]);
}

function tlsAlpnExtension(protocol: string): Buffer {
  const proto = Buffer.from(protocol, 'ascii');
  const listLength = proto.length + 1;
  const header = Buffer.alloc(3);
  header.writeUInt16BE(listLength, 0);
  header[2] = proto.length;
  return Buffer.concat([header, proto]);
}

function tlsClientHelloRecord(random: Buffer, cipher: number, alpn: string): Buffer {
  let extensions = appendTlsExtension(Buffer.alloc(0), 0, tlsSniExtension('example.com'));
  extensions = appendTlsExtension(extensions, 16, tlsAlpnExtension(alpn));
  const body = Buffer.alloc(2 + 32 + 1 + 2 + 2 + 1 + 1 + 2);
  let off = 0;
  body.writeUInt16BE(0x0303, off);
  off += 2;
  random.copy(body, off);
  off += 32;
  body[off++] = 0;
  body.writeUInt16BE(2, off);
  off += 2;
  body.writeUInt16BE(cipher, off);
  off += 2;
  body[off++] = 1;
  body[off++] = 0;
  body.writeUInt16BE(extensions.length, off);
  const handshake = Buffer.alloc(4 + body.length + extensions.length);
  handshake[0] = 0x01;
  handshake.writeUIntBE(body.length + extensions.length, 1, 3);
  body.copy(handshake, 4);
  extensions.copy(handshake, 4 + body.length);
  return wrapTlsRecord(0x16, 0x0301, handshake);
}

function tlsServerHelloRecord(random: Buffer, cipher: number, alpn: string): Buffer {
  const extensions = appendTlsExtension(Buffer.alloc(0), 16, tlsAlpnExtension(alpn));
  const body = Buffer.alloc(2 + 32 + 1 + 2 + 1 + 2);
  let off = 0;
  body.writeUInt16BE(0x0303, off);
  off += 2;
  random.copy(body, off);
  off += 32;
  body[off++] = 0;
  body.writeUInt16BE(cipher, off);
  off += 2;
  body[off++] = 0;
  body.writeUInt16BE(extensions.length, off);
  const handshake = Buffer.alloc(4 + body.length + extensions.length);
  handshake[0] = 0x02;
  handshake.writeUIntBE(body.length + extensions.length, 1, 3);
  body.copy(handshake, 4);
  extensions.copy(handshake, 4 + body.length);
  return wrapTlsRecord(0x16, 0x0303, handshake);
}

function tls12Prf(secret: Buffer, label: string, seed: Buffer, length: number): Buffer {
  const chunks: Buffer[] = [];
  let a = createHmac('sha256', secret).update(Buffer.concat([Buffer.from(label, 'ascii'), seed])).digest();
  let total = 0;
  while (total < length) {
    const block = createHmac('sha256', secret)
      .update(Buffer.concat([a, Buffer.from(label, 'ascii'), seed]))
      .digest();
    chunks.push(block);
    total += block.length;
    a = createHmac('sha256', secret).update(a).digest();
  }
  return Buffer.concat(chunks).subarray(0, length);
}

function tls12ExplicitNonce(seq: number): Buffer {
  const nonce = Buffer.alloc(8);
  nonce.writeBigUInt64BE(BigInt(seq), 0);
  return nonce;
}

function tls12EncryptedRecord(
  type: number,
  seq: number,
  key: Buffer,
  iv: Buffer,
  explicit: Buffer,
  plaintext: Buffer,
): Buffer {
  const nonce = Buffer.concat([iv, explicit]);
  const aad = Buffer.alloc(13);
  aad.writeBigUInt64BE(BigInt(seq), 0);
  aad[8] = type;
  aad.writeUInt16BE(0x0303, 9);
  aad.writeUInt16BE(plaintext.length, 11);
  const cipher = createCipheriv('aes-128-gcm', key, nonce);
  cipher.setAAD(aad);
  const sealed = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return wrapTlsRecord(type, 0x0303, Buffer.concat([explicit, sealed]));
}

function tlsDecryptFrame(
  src: [number, number, number, number],
  dst: [number, number, number, number],
  srcPort: number,
  dstPort: number,
  seq: number,
  payload: Buffer,
): Buffer {
  const tcp = tcpHeader(srcPort, dstPort, seq, 0x18);
  const ip = ipv4Header(6, ipv4(...src), ipv4(...dst), 20 + tcp.length + payload.length, seq);
  return ethernet(Buffer.concat([ip, tcp, payload]));
}

const TLS_DECRYPT_CLIENT_RANDOM = deterministicBytes(0x01, 32);
const TLS_DECRYPT_SERVER_RANDOM = deterministicBytes(0x21, 32);
const TLS_DECRYPT_MASTER_SECRET = deterministicBytes(0x41, 48);
const TLS_DECRYPT_CLIENT_APP = Buffer.from('GET /secret HTTP/1.1\r\nHost: example.com\r\n\r\n', 'ascii');
const TLS_DECRYPT_SERVER_APP = Buffer.from(
  'HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nhello from tls',
  'ascii',
);

export const TLS_DECRYPT_KEYLOG = `CLIENT_RANDOM ${TLS_DECRYPT_CLIENT_RANDOM.toString('hex')} ${TLS_DECRYPT_MASTER_SECRET.toString('hex')}\n`;

export function buildTLSDecryptPcap(): Buffer {
  const cipherId = 0x009c;
  const clientHello = tlsClientHelloRecord(TLS_DECRYPT_CLIENT_RANDOM, cipherId, 'http/1.1');
  const serverHello = tlsServerHelloRecord(TLS_DECRYPT_SERVER_RANDOM, cipherId, 'http/1.1');
  const keyBlock = tls12Prf(
    TLS_DECRYPT_MASTER_SECRET,
    'key expansion',
    Buffer.concat([TLS_DECRYPT_SERVER_RANDOM, TLS_DECRYPT_CLIENT_RANDOM]),
    40,
  );
  const clientKey = keyBlock.subarray(0, 16);
  const serverKey = keyBlock.subarray(16, 32);
  const clientIv = keyBlock.subarray(32, 36);
  const serverIv = keyBlock.subarray(36, 40);
  const ccs = wrapTlsRecord(0x14, 0x0303, Buffer.from([1]));
  const clientFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
  const serverFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]);
  const clientStream = Buffer.concat([
    clientHello,
    ccs,
    tls12EncryptedRecord(0x16, 0, clientKey, clientIv, tls12ExplicitNonce(0), clientFinished),
    tls12EncryptedRecord(0x17, 1, clientKey, clientIv, tls12ExplicitNonce(1), TLS_DECRYPT_CLIENT_APP),
  ]);
  const serverStream = Buffer.concat([
    serverHello,
    ccs,
    tls12EncryptedRecord(0x16, 0, serverKey, serverIv, tls12ExplicitNonce(0), serverFinished),
    tls12EncryptedRecord(0x17, 1, serverKey, serverIv, tls12ExplicitNonce(1), TLS_DECRYPT_SERVER_APP),
  ]);
  const frames = [
    tlsDecryptFrame([10, 0, 0, 1], [10, 0, 0, 2], 40000, 443, 1000, clientStream),
    tlsDecryptFrame([10, 0, 0, 2], [10, 0, 0, 1], 443, 40000, 2000, serverStream),
  ];
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);
  const records: Buffer[] = [globalHeader];
  frames.forEach((frame, index) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + index + 1, 0);
    header.writeUInt32LE(0, 4);
    header.writeUInt32LE(frame.length, 8);
    header.writeUInt32LE(frame.length, 12);
    records.push(header, frame);
  });
  return Buffer.concat(records);
}

const H2_PREFACE = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n', 'ascii');

function h2Frame(type: number, flags: number, streamId: number, payload: Buffer): Buffer {
  const header = Buffer.alloc(9);
  header.writeUIntBE(payload.length, 0, 3);
  header[3] = type;
  header[4] = flags;
  header.writeUInt32BE(streamId & 0x7fffffff, 5);
  return Buffer.concat([header, payload]);
}

function h2SettingsFrame(): Buffer {
  return h2Frame(4, 0, 0, Buffer.alloc(0));
}

function hpackLiteral(headers: Array<[string, string]>): Buffer {
  const parts: Buffer[] = [];
  for (const [name, value] of headers) {
    const nameBytes = Buffer.from(name, 'ascii');
    const valueBytes = Buffer.from(value, 'ascii');
    parts.push(Buffer.from([0x00, nameBytes.length]), nameBytes, Buffer.from([valueBytes.length]), valueBytes);
  }
  return Buffer.concat(parts);
}

function h2HeadersFrame(streamId: number, headers: Array<[string, string]>, endStream: boolean): Buffer {
  return h2Frame(1, 0x4 | (endStream ? 0x1 : 0), streamId, hpackLiteral(headers));
}

function h2DataFrame(streamId: number, data: Buffer, endStream: boolean): Buffer {
  return h2Frame(0, endStream ? 0x1 : 0, streamId, data);
}

function plainPcap(frames: Buffer[]): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);
  const records: Buffer[] = [globalHeader];
  frames.forEach((frame, index) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + index + 1, 0);
    header.writeUInt32LE(0, 4);
    header.writeUInt32LE(frame.length, 8);
    header.writeUInt32LE(frame.length, 12);
    records.push(header, frame);
  });
  return Buffer.concat(records);
}

const HTTP2_CLIENT_RANDOM = deterministicBytes(0x02, 32);
const HTTP2_SERVER_RANDOM = deterministicBytes(0x22, 32);
const HTTP2_MASTER_SECRET = deterministicBytes(0x42, 48);

export const HTTP2_KEYLOG = `CLIENT_RANDOM ${HTTP2_CLIENT_RANDOM.toString('hex')} ${HTTP2_MASTER_SECRET.toString('hex')}\n`;

export function buildHTTP2Pcap(): Buffer {
  const plainClient = Buffer.concat([
    H2_PREFACE,
    h2SettingsFrame(),
    h2HeadersFrame(
      1,
      [
        [':method', 'POST'],
        [':scheme', 'http'],
        [':authority', 'h2c.example'],
        [':path', '/submit'],
        ['authorization', 'Basic YWxpY2U6c2VjcmV0'],
        ['cookie', 'session=h2-cookie'],
        ['content-type', 'text/plain'],
        ['user-agent', 'h2c-e2e/1.0'],
      ],
      false,
    ),
    h2DataFrame(1, Buffer.from('abc', 'ascii'), true),
  ]);
  const plainServer = Buffer.concat([
    h2SettingsFrame(),
    h2HeadersFrame(
      1,
      [
        [':status', '200'],
        ['content-type', 'text/plain'],
        ['set-cookie', 'sid=h2-set'],
        ['content-disposition', 'attachment; filename="h2-plain.txt"'],
      ],
      false,
    ),
    h2DataFrame(1, Buffer.from('plain-ok', 'ascii'), true),
  ]);
  const tlsClientH2 = Buffer.concat([
    H2_PREFACE,
    h2SettingsFrame(),
    h2HeadersFrame(
      1,
      [
        [':method', 'GET'],
        [':scheme', 'https'],
        [':authority', 'example.com'],
        [':path', '/secure'],
        ['user-agent', 'h2-e2e/1.0'],
      ],
      true,
    ),
  ]);
  const tlsServerH2 = Buffer.concat([
    h2SettingsFrame(),
    h2HeadersFrame(
      1,
      [
        [':status', '200'],
        ['content-type', 'text/plain'],
        ['content-disposition', 'attachment; filename="h2-secure.txt"'],
      ],
      false,
    ),
    h2DataFrame(1, Buffer.from('secure-ok', 'ascii'), true),
  ]);

  const cipherId = 0x009c;
  const clientHello = tlsClientHelloRecord(HTTP2_CLIENT_RANDOM, cipherId, 'h2');
  const serverHello = tlsServerHelloRecord(HTTP2_SERVER_RANDOM, cipherId, 'h2');
  const keyBlock = tls12Prf(
    HTTP2_MASTER_SECRET,
    'key expansion',
    Buffer.concat([HTTP2_SERVER_RANDOM, HTTP2_CLIENT_RANDOM]),
    40,
  );
  const clientKey = keyBlock.subarray(0, 16);
  const serverKey = keyBlock.subarray(16, 32);
  const clientIv = keyBlock.subarray(32, 36);
  const serverIv = keyBlock.subarray(36, 40);
  const ccs = wrapTlsRecord(0x14, 0x0303, Buffer.from([1]));
  const clientFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
  const serverFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]);
  const tlsClientStream = Buffer.concat([
    clientHello,
    ccs,
    tls12EncryptedRecord(0x16, 0, clientKey, clientIv, tls12ExplicitNonce(0), clientFinished),
    tls12EncryptedRecord(0x17, 1, clientKey, clientIv, tls12ExplicitNonce(1), tlsClientH2),
  ]);
  const tlsServerStream = Buffer.concat([
    serverHello,
    ccs,
    tls12EncryptedRecord(0x16, 0, serverKey, serverIv, tls12ExplicitNonce(0), serverFinished),
    tls12EncryptedRecord(0x17, 1, serverKey, serverIv, tls12ExplicitNonce(1), tlsServerH2),
  ]);

  return plainPcap([
    tlsDecryptFrame([10, 0, 0, 5], [10, 0, 0, 6], 40000, 80, 1000, plainClient),
    tlsDecryptFrame([10, 0, 0, 6], [10, 0, 0, 5], 80, 40000, 2000, plainServer),
    tlsDecryptFrame([10, 0, 0, 1], [10, 0, 0, 2], 40001, 443, 3000, tlsClientStream),
    tlsDecryptFrame([10, 0, 0, 2], [10, 0, 0, 1], 443, 40001, 4000, tlsServerStream),
  ]);
}

const DSB_CHACHA_CLIENT_RANDOM = deterministicBytes(0x06, 32);
const DSB_CHACHA_SERVER_RANDOM = deterministicBytes(0x26, 32);
const DSB_CHACHA_MASTER_SECRET = deterministicBytes(0x46, 48);

export const DSB_CHACHA_KEYLOG = `CLIENT_RANDOM ${DSB_CHACHA_CLIENT_RANDOM.toString('hex')} ${DSB_CHACHA_MASTER_SECRET.toString('hex')}\n`;

function tls12ChaChaRecord(type: number, seq: number, key: Buffer, iv: Buffer, plaintext: Buffer): Buffer {
  const nonce = Buffer.from(iv);
  const seqBytes = Buffer.alloc(8);
  seqBytes.writeBigUInt64BE(BigInt(seq), 0);
  for (let i = 0; i < 8; i++) {
    nonce[4 + i] ^= seqBytes[i];
  }
  const aad = Buffer.alloc(13);
  aad.writeBigUInt64BE(BigInt(seq), 0);
  aad[8] = type;
  aad.writeUInt16BE(0x0303, 9);
  aad.writeUInt16BE(plaintext.length, 11);
  const cipher = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  const sealed = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return wrapTlsRecord(type, 0x0303, sealed);
}

function pcapngBlock(type: number, body: Buffer): Buffer {
  const padded = body.length % 4 === 0 ? body : Buffer.concat([body, Buffer.alloc(4 - (body.length % 4))]);
  const total = 12 + padded.length;
  const header = Buffer.alloc(8);
  header.writeUInt32LE(type, 0);
  header.writeUInt32LE(total, 4);
  const trailer = Buffer.alloc(4);
  trailer.writeUInt32LE(total, 0);
  return Buffer.concat([header, padded, trailer]);
}

function pcapngPacketBlock(packet: Buffer, tsMicros: number): Buffer {
  const body = Buffer.alloc(20 + packet.length);
  body.writeUInt32LE(0, 0);
  body.writeUInt32LE(Math.floor(tsMicros / 0x100000000), 4);
  body.writeUInt32LE(tsMicros >>> 0, 8);
  body.writeUInt32LE(packet.length, 12);
  body.writeUInt32LE(packet.length, 16);
  packet.copy(body, 20);
  return pcapngBlock(6, body);
}

export function buildDSBChaChaPcapng(): Buffer {
  const cipherId = 0xcca9;
  const clientHello = tlsClientHelloRecord(DSB_CHACHA_CLIENT_RANDOM, cipherId, 'http/1.1');
  const serverHello = tlsServerHelloRecord(DSB_CHACHA_SERVER_RANDOM, cipherId, 'http/1.1');
  const keyBlock = tls12Prf(
    DSB_CHACHA_MASTER_SECRET,
    'key expansion',
    Buffer.concat([DSB_CHACHA_SERVER_RANDOM, DSB_CHACHA_CLIENT_RANDOM]),
    32 * 2 + 12 * 2,
  );
  const clientKey = keyBlock.subarray(0, 32);
  const serverKey = keyBlock.subarray(32, 64);
  const clientIV = keyBlock.subarray(64, 76);
  const serverIV = keyBlock.subarray(76, 88);
  const ccs = wrapTlsRecord(0x14, 0x0303, Buffer.from([1]));
  const clientFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
  const serverFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]);
  const clientApp = Buffer.from('GET /dsb HTTP/1.1\r\nHost: example.com\r\n\r\n', 'ascii');
  const serverApp = Buffer.from('HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nhello from dsb', 'ascii');
  const clientStream = Buffer.concat([
    clientHello,
    ccs,
    tls12ChaChaRecord(0x16, 0, clientKey, clientIV, clientFinished),
    tls12ChaChaRecord(0x17, 1, clientKey, clientIV, clientApp),
  ]);
  const serverStream = Buffer.concat([
    serverHello,
    ccs,
    tls12ChaChaRecord(0x16, 0, serverKey, serverIV, serverFinished),
    tls12ChaChaRecord(0x17, 1, serverKey, serverIV, serverApp),
  ]);
  const frames = [
    tlsDecryptFrame([10, 0, 0, 1], [10, 0, 0, 2], 40000, 443, 1000, clientStream),
    tlsDecryptFrame([10, 0, 0, 2], [10, 0, 0, 1], 443, 40000, 2000, serverStream),
  ];

  const shb = Buffer.alloc(16);
  shb.writeUInt32LE(0x1a2b3c4d, 0);
  shb.writeUInt16LE(1, 4);
  shb.writeUInt16LE(0, 6);
  shb.writeBigUInt64LE(BigInt('0xffffffffffffffff'), 8);
  const idb = Buffer.alloc(8);
  idb.writeUInt16LE(1, 0);
  idb.writeUInt16LE(0, 2);
  idb.writeUInt32LE(65535, 4);
  const keylog = Buffer.from(DSB_CHACHA_KEYLOG, 'utf8');
  const dsb = Buffer.alloc(8 + keylog.length);
  dsb.writeUInt32LE(0x544c534b, 0);
  dsb.writeUInt32LE(keylog.length, 4);
  keylog.copy(dsb, 8);

  const baseMicros = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000) * 1_000_000;
  const records = [
    pcapngBlock(0x0a0d0d0a, shb),
    pcapngBlock(1, idb),
    pcapngBlock(0x0a, dsb),
    ...frames.map((frame, index) => pcapngPacketBlock(frame, baseMicros + (index + 1) * 1000)),
  ];
  return Buffer.concat(records);
}


const TLS_HTTP1_GZIP_CLIENT_RANDOM = deterministicBytes(0x07, 32);
const TLS_HTTP1_GZIP_SERVER_RANDOM = deterministicBytes(0x27, 32);
const TLS_HTTP1_GZIP_MASTER_SECRET = deterministicBytes(0x47, 48);

export const TLS_HTTP1_GZIP_KEYLOG = `CLIENT_RANDOM ${TLS_HTTP1_GZIP_CLIENT_RANDOM.toString('hex')} ${TLS_HTTP1_GZIP_MASTER_SECRET.toString('hex')}\n`;

export function buildTLSHTTP1GzipPcap(): Buffer {
  const cipherId = 0x009c;
  const clientHello = tlsClientHelloRecord(TLS_HTTP1_GZIP_CLIENT_RANDOM, cipherId, 'http/1.1');
  const serverHello = tlsServerHelloRecord(TLS_HTTP1_GZIP_SERVER_RANDOM, cipherId, 'http/1.1');
  const keyBlock = tls12Prf(
    TLS_HTTP1_GZIP_MASTER_SECRET,
    'key expansion',
    Buffer.concat([TLS_HTTP1_GZIP_SERVER_RANDOM, TLS_HTTP1_GZIP_CLIENT_RANDOM]),
    40,
  );
  const clientKey = keyBlock.subarray(0, 16);
  const serverKey = keyBlock.subarray(16, 32);
  const clientIv = keyBlock.subarray(32, 36);
  const serverIv = keyBlock.subarray(36, 40);
  const ccs = wrapTlsRecord(0x14, 0x0303, Buffer.from([1]));
  const clientFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
  const serverFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]);
  const clientApp = Buffer.from('GET /gzip HTTP/1.1\r\nHost: example.com\r\nUser-Agent: gzip-test/1.0\r\n\r\n', 'ascii');
  const gz = gzipSync(Buffer.from('gzip response preview body', 'ascii'));
  const serverApp = Buffer.concat([
    Buffer.from(
      `HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: ${gz.length}\r\n\r\n`,
      'ascii',
    ),
    gz,
  ]);
  const clientStream = Buffer.concat([
    clientHello,
    ccs,
    tls12EncryptedRecord(0x16, 0, clientKey, clientIv, tls12ExplicitNonce(0), clientFinished),
    tls12EncryptedRecord(0x17, 1, clientKey, clientIv, tls12ExplicitNonce(1), clientApp),
  ]);
  const serverStream = Buffer.concat([
    serverHello,
    ccs,
    tls12EncryptedRecord(0x16, 0, serverKey, serverIv, tls12ExplicitNonce(0), serverFinished),
    tls12EncryptedRecord(0x17, 1, serverKey, serverIv, tls12ExplicitNonce(1), serverApp),
  ]);
  const frames = [
    tlsDecryptFrame([10, 0, 0, 1], [10, 0, 0, 2], 40000, 443, 1000, clientStream),
    tlsDecryptFrame([10, 0, 0, 2], [10, 0, 0, 1], 443, 40000, 2000, serverStream),
  ];
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);
  const records: Buffer[] = [globalHeader];
  frames.forEach((frame, index) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + index + 1, 0);
    header.writeUInt32LE(0, 4);
    header.writeUInt32LE(frame.length, 8);
    header.writeUInt32LE(frame.length, 12);
    records.push(header, frame);
  });
  return Buffer.concat(records);
}


const TLS_HTTP1_FORENSICS_CLIENT_RANDOM = deterministicBytes(0x08, 32);
const TLS_HTTP1_FORENSICS_SERVER_RANDOM = deterministicBytes(0x28, 32);
const TLS_HTTP1_FORENSICS_MASTER_SECRET = deterministicBytes(0x48, 48);

export const TLS_HTTP1_FORENSICS_KEYLOG = `CLIENT_RANDOM ${TLS_HTTP1_FORENSICS_CLIENT_RANDOM.toString('hex')} ${TLS_HTTP1_FORENSICS_MASTER_SECRET.toString('hex')}\n`;

export function buildTLSHTTP1ForensicsPcap(): Buffer {
  const cipherId = 0x009c;
  const clientHello = tlsClientHelloRecord(TLS_HTTP1_FORENSICS_CLIENT_RANDOM, cipherId, 'http/1.1');
  const serverHello = tlsServerHelloRecord(TLS_HTTP1_FORENSICS_SERVER_RANDOM, cipherId, 'http/1.1');
  const keyBlock = tls12Prf(
    TLS_HTTP1_FORENSICS_MASTER_SECRET,
    'key expansion',
    Buffer.concat([TLS_HTTP1_FORENSICS_SERVER_RANDOM, TLS_HTTP1_FORENSICS_CLIENT_RANDOM]),
    40,
  );
  const clientKey = keyBlock.subarray(0, 16);
  const serverKey = keyBlock.subarray(16, 32);
  const clientIv = keyBlock.subarray(32, 36);
  const serverIv = keyBlock.subarray(36, 40);
  const ccs = wrapTlsRecord(0x14, 0x0303, Buffer.from([1]));
  const clientFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
  const serverFinished = Buffer.from([0x14, 0x00, 0x00, 0x0c, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]);
  const reqBody = JSON.stringify({
    auth: { username: 'bob', password: 'pw123' },
    refresh_token: 'refresh-123456',
    note: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sigabcdef',
  });
  const clientApp = Buffer.from(
    `POST /login?token=qtok123456 HTTP/1.1\r\nHost: example.com\r\nX-API-Key: ak-123456\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(reqBody)}\r\n\r\n${reqBody}`,
    'ascii',
  );
  const fileBytes = Buffer.concat([Buffer.from('MZ', 'ascii'), Buffer.from([0x90, 0x00]), Buffer.from('decrypted payload', 'ascii')]);
  const serverApp = Buffer.concat([
    Buffer.from(
      `HTTP/1.1 200 OK\r\nSet-Cookie: sid=xyz\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename="payload.exe"\r\nContent-Length: ${fileBytes.length}\r\n\r\n`,
      'ascii',
    ),
    fileBytes,
  ]);
  const clientStream = Buffer.concat([
    clientHello,
    ccs,
    tls12EncryptedRecord(0x16, 0, clientKey, clientIv, tls12ExplicitNonce(0), clientFinished),
    tls12EncryptedRecord(0x17, 1, clientKey, clientIv, tls12ExplicitNonce(1), clientApp),
  ]);
  const serverStream = Buffer.concat([
    serverHello,
    ccs,
    tls12EncryptedRecord(0x16, 0, serverKey, serverIv, tls12ExplicitNonce(0), serverFinished),
    tls12EncryptedRecord(0x17, 1, serverKey, serverIv, tls12ExplicitNonce(1), serverApp),
  ]);
  const frames = [
    tlsDecryptFrame([10, 0, 0, 1], [10, 0, 0, 2], 40000, 443, 1000, clientStream),
    tlsDecryptFrame([10, 0, 0, 2], [10, 0, 0, 1], 443, 40000, 2000, serverStream),
  ];
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);
  const records: Buffer[] = [globalHeader];
  frames.forEach((frame, index) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + index + 1, 0);
    header.writeUInt32LE(0, 4);
    header.writeUInt32LE(frame.length, 8);
    header.writeUInt32LE(frame.length, 12);
    records.push(header, frame);
  });
  return Buffer.concat(records);
}


function plainSnoop(frames: Buffer[]): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const header = Buffer.alloc(16);
  Buffer.from([0x73, 0x6e, 0x6f, 0x6f, 0x70, 0, 0, 0]).copy(header, 0);
  header.writeUInt32BE(2, 8);
  header.writeUInt32BE(4, 12);
  const records: Buffer[] = [header];
  frames.forEach((frame, index) => {
    const rec = Buffer.alloc(24);
    rec.writeUInt32BE(frame.length, 0);
    rec.writeUInt32BE(frame.length, 4);
    rec.writeUInt32BE(24 + frame.length, 8);
    rec.writeUInt32BE(baseSeconds + index + 1, 12);
    rec.writeUInt32BE(0, 16);
    rec.writeUInt32BE(0, 20);
    records.push(rec, frame);
  });
  return Buffer.concat(records);
}

export function buildSnoopPcap(): Buffer {
  const client = ipv4(10, 0, 0, 1);
  const server = ipv4(10, 0, 0, 2);
  const dns = ipv4(8, 8, 8, 8);
  const broadcast = 'ff:ff:ff:ff:ff:ff';
  const zeroMac = '00:00:00:00:00:00';
  const arp1 = ethernetFrame('aa:aa:aa:aa:aa:01', broadcast, 0x0806, arpPayload(1, 'aa:aa:aa:aa:aa:01', client, zeroMac, server));
  const arp2 = ethernetFrame('aa:aa:aa:aa:aa:02', broadcast, 0x0806, arpPayload(2, 'aa:aa:aa:aa:aa:02', client, zeroMac, server));
  const req = Buffer.from('GET /api/v1/secret HTTP/1.1\r\nHost: snoop.example\r\n\r\n', 'ascii');
  const tcp = tcpHeader(40000, 80, 1000, 0x18);
  const reqIp = ipv4Header(6, client, server, 20 + tcp.length + req.length, 10);
  const http = ethernet(Buffer.concat([reqIp, tcp, req]));
  const health = Buffer.from('GET /health HTTP/1.1\r\nHost: snoop.example\r\n\r\n', 'ascii');
  const tcp2 = tcpHeader(40001, 80, 1100, 0x18);
  const healthIp = ipv4Header(6, client, server, 20 + tcp2.length + health.length, 11);
  const healthFrame = ethernet(Buffer.concat([healthIp, tcp2, health]));
  const query = dnsQuery(9, 'snoop.example');
  const udp = udpHeader(53000, 53, 8 + query.length);
  const dnsIp = ipv4Header(17, client, dns, 20 + udp.length + query.length, 12);
  const dnsFrame = ethernet(Buffer.concat([dnsIp, udp, query]));
  return plainSnoop([arp1, arp2, http, healthFrame, dnsFrame]);
}

export function buildProtocolsPcap(): Buffer {
  const snmpPayload = Buffer.from([0x30, 0x0b, 0x02, 0x01, 0x01, 0x04, 0x06, ...Buffer.from('public', 'ascii')]);
  const snmpUdp = udpHeader(53000, 161, 8 + snmpPayload.length);
  const snmpIp = ipv4Header(17, ipv4(10, 0, 0, 1), ipv4(10, 0, 0, 2), 20 + snmpUdp.length + snmpPayload.length, 1);
  const snmpFrame = ethernet(Buffer.concat([snmpIp, snmpUdp, snmpPayload]));

  const redisPayload = Buffer.from('*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n', 'ascii');
  const redisTcp = tcpHeader(40001, 6379, 1000, 0x18);
  const redisIp = ipv4Header(6, ipv4(10, 0, 0, 1), ipv4(10, 0, 0, 2), 20 + redisTcp.length + redisPayload.length, 2);
  const redisFrame = ethernet(Buffer.concat([redisIp, redisTcp, redisPayload]));

  const tftpReqPayload = Buffer.concat([Buffer.from([0, 1]), Buffer.from('payload.exe\x00octet\x00', 'ascii')]);
  const tftpReqUdp = udpHeader(53001, 69, 8 + tftpReqPayload.length);
  const tftpReqIp = ipv4Header(17, ipv4(10, 0, 0, 3), ipv4(10, 0, 0, 4), 20 + tftpReqUdp.length + tftpReqPayload.length, 3);
  const tftpReqFrame = ethernet(Buffer.concat([tftpReqIp, tftpReqUdp, tftpReqPayload]));

  const tftpFile = Buffer.concat([Buffer.from([0x4d, 0x5a, 0x90, 0x00]), Buffer.from('protocol payload', 'ascii')]);
  const tftpDataPayload = Buffer.concat([Buffer.from([0, 3, 0, 1]), tftpFile]);
  const tftpDataUdp = udpHeader(50000, 53001, 8 + tftpDataPayload.length);
  const tftpDataIp = ipv4Header(17, ipv4(10, 0, 0, 4), ipv4(10, 0, 0, 3), 20 + tftpDataUdp.length + tftpDataPayload.length, 4);
  const tftpDataFrame = ethernet(Buffer.concat([tftpDataIp, tftpDataUdp, tftpDataPayload]));

  return plainPcap([snmpFrame, redisFrame, tftpReqFrame, tftpDataFrame]);
}

export function buildBeaconPcap(): Buffer {
  const src = ipv4(10, 0, 0, 1);
  const dst = ipv4(203, 0, 113, 10);
  const frames: Buffer[] = [];
  for (let i = 0; i < 8; i += 1) {
    const tcp = tcpHeader(40000 + i, 8443, 1000 + i, 0x02);
    const ip = ipv4Header(6, src, dst, 20 + tcp.length, 100 + i);
    frames.push(ethernet(Buffer.concat([ip, tcp])));
  }
  return plainPcap(frames);
}

const MMDB_COUNTRY_FIXTURE_BASE64 =
  'AAABAAAYAAAYAAACAAADAAAYAAAYAAAEAAAYAAAFAAAYAAAGAAAHAAAYAAAYAAAIAAAYAAAJAAAKAAAYAAAYAAALAAAYAAAMAAAYAAANAAAOAAAYAAAPAAAYAAAQAAAYAAAYAAARAAAYAAASAAATAAAYAAAYAAAUAAAYAAAVAAAWAAAYAAAXAAAYAAAoAAAYAAAAAAAAAAAAAAAAAAAAAOFHY291bnRyeeJIaXNvX2NvZGVCVExFbmFtZXPhQmVuSFRlc3RsYW5kq83vTWF4TWluZC5jb23mS2J1aWxkX2Vwb2NoCAIAAAAAZVPxAE1kYXRhYmFzZV90eXBlUEdlb0xpdGUyLUNvdW50cnlLZGVzY3JpcHRpb27hQmVuT2FjYXBhIHRlc3QgbW1kYkppcF92ZXJzaW9uogAESm5vZGVfY291bnTEAAAAGEtyZWNvcmRfc2l6ZaIAGA==';
const MMDB_ASN_FIXTURE_BASE64 =
  'AAABAAAYAAAYAAACAAADAAAYAAAYAAAEAAAYAAAFAAAYAAAGAAAHAAAYAAAYAAAIAAAYAAAJAAAKAAAYAAAYAAALAAAYAAAMAAAYAAANAAAOAAAYAAAPAAAYAAAQAAAYAAAYAAARAAAYAAASAAATAAAYAAAYAAAUAAAYAAAVAAAWAAAYAAAXAAAYAAAoAAAYAAAAAAAAAAAAAAAAAAAAAOJYYXV0b25vbW91c19zeXN0ZW1fbnVtYmVyCAIAAAAAAAD8AF0BYXV0b25vbW91c19zeXN0ZW1fb3JnYW5pemF0aW9uSE1NREIgT3Jnq83vTWF4TWluZC5jb23mS2J1aWxkX2Vwb2NoCAIAAAAAZVPxAE1kYXRhYmFzZV90eXBlTEdlb0xpdGUyLUFTTktkZXNjcmlwdGlvbuFCZW5PYWNhcGEgdGVzdCBtbWRiSmlwX3ZlcnNpb26iAARKbm9kZV9jb3VudMQAAAAYS3JlY29yZF9zaXplogAY';

export function buildMMDBCountry(): Buffer {
  return Buffer.from(MMDB_COUNTRY_FIXTURE_BASE64, 'base64');
}

export function buildMMDBASN(): Buffer {
  return Buffer.from(MMDB_ASN_FIXTURE_BASE64, 'base64');
}

function tlsCryptoClientHello(sniName: string, ciphers: number[], groups: number[], sigAlgs: number[]): Buffer {
  const sniRaw = Buffer.from(sniName, 'ascii');
  const sniList = Buffer.alloc(5);
  sniList.writeUInt16BE(sniRaw.length + 3, 0);
  sniList[2] = 0;
  sniList.writeUInt16BE(sniRaw.length, 3);
  const sni = tlsExtension(0, Buffer.concat([sniList, sniRaw]));
  const groupsBody = Buffer.alloc(2 + groups.length * 2);
  groupsBody.writeUInt16BE(groups.length * 2, 0);
  groups.forEach((g, i) => groupsBody.writeUInt16BE(g, 2 + i * 2));
  const sigBody = Buffer.alloc(2 + sigAlgs.length * 2);
  sigBody.writeUInt16BE(sigAlgs.length * 2, 0);
  sigAlgs.forEach((v, i) => sigBody.writeUInt16BE(v, 2 + i * 2));
  const versions = tlsExtension(43, Buffer.from([4, 0x03, 0x04, 0x03, 0x03]));
  const extensions = Buffer.concat([sni, tlsExtension(10, groupsBody), tlsExtension(13, sigBody), versions]);
  const body = Buffer.alloc(2 + 32 + 1 + 2 + ciphers.length * 2 + 1 + 1 + 2);
  body.writeUInt16BE(0x0303, 0);
  body[34] = 0;
  body.writeUInt16BE(ciphers.length * 2, 35);
  ciphers.forEach((c, i) => body.writeUInt16BE(c, 37 + i * 2));
  body[37 + ciphers.length * 2] = 1;
  body[38 + ciphers.length * 2] = 0;
  body.writeUInt16BE(extensions.length, 39 + ciphers.length * 2);
  return tlsRecord(tlsHandshake(1, Buffer.concat([body, extensions])));
}

function tlsCryptoServerHello(cipher: number, group: number): Buffer {
  const helloBody = Buffer.alloc(2 + 32 + 1 + 2 + 1 + 2);
  helloBody.writeUInt16BE(0x0303, 0);
  helloBody[34] = 0;
  helloBody.writeUInt16BE(cipher, 35);
  helloBody[37] = 0;
  const keyShare = Buffer.alloc(6);
  keyShare.writeUInt16BE(group, 0);
  keyShare.writeUInt16BE(2, 2);
  keyShare[4] = 1;
  keyShare[5] = 2;
  const extensions = Buffer.concat([
    tlsExtension(43, Buffer.from([0x03, 0x04])),
    tlsExtension(51, keyShare),
  ]);
  helloBody.writeUInt16BE(extensions.length, 38);
  return tlsRecord(tlsHandshake(2, Buffer.concat([helloBody, extensions])));
}

export function buildTLSCryptoPcap(): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);
  const clientIP = ipv4(10, 0, 0, 1);
  const serverIP = ipv4(10, 0, 0, 2);
  const frame = (src: Buffer, dst: Buffer, sport: number, dport: number, seq: number, payload: Buffer, id: number) => {
    const tcp = tcpHeader(sport, dport, seq, 0x18);
    const ip = ipv4Header(6, src, dst, 20 + tcp.length + payload.length, id);
    return ethernet(Buffer.concat([ip, tcp, payload]));
  };
  const pqcClient = tlsCryptoClientHello('pqc.example', [0x1301, 0x1302], [0x11ec, 0x001d], [0x0904, 0x0403]);
  const pqcServer = tlsCryptoServerHello(0x1302, 0x11ec);
  const smClient = tlsCryptoClientHello('sm.example', [0x00c6], [0x0029], [0x0708]);
  const smServer = tlsCryptoServerHello(0x00c6, 0x0029);
  const frames = [
    frame(clientIP, serverIP, 41000, 443, 1000, pqcClient, 1),
    frame(serverIP, clientIP, 443, 41000, 2000, pqcServer, 2),
    frame(clientIP, serverIP, 41001, 443, 3000, smClient, 3),
    frame(serverIP, clientIP, 443, 41001, 4000, smServer, 4),
  ];
  const records: Buffer[] = [globalHeader];
  frames.forEach((data, index) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + index + 1, 0);
    header.writeUInt32LE(0, 4);
    header.writeUInt32LE(data.length, 8);
    header.writeUInt32LE(data.length, 12);
    records.push(header, data);
  });
  return Buffer.concat(records);
}

export function buildExtraProtocolsPcap(): Buffer {
  const baseSeconds = Math.floor(Date.UTC(2026, 6, 29, 11, 58, 42) / 1000);
  const globalHeader = Buffer.alloc(24);
  globalHeader.writeUInt32LE(0xa1b2c3d4, 0);
  globalHeader.writeUInt16LE(2, 4);
  globalHeader.writeUInt16LE(4, 6);
  globalHeader.writeUInt32LE(0, 12);
  globalHeader.writeUInt32LE(65535, 16);
  globalHeader.writeUInt32LE(1, 20);
  const srcIP = ipv4(10, 1, 0, 1);
  const dstIP = ipv4(10, 1, 0, 2);
  const tcpFrame = (sport: number, dport: number, seq: number, payload: Buffer, id: number) => {
    const tcp = tcpHeader(sport, dport, seq, 0x18);
    const ip = ipv4Header(6, srcIP, dstIP, 20 + tcp.length + payload.length, id);
    return ethernet(Buffer.concat([ip, tcp, payload]));
  };
  const udpFrame = (sport: number, dport: number, payload: Buffer, id: number) => {
    const udp = udpHeader(sport, dport, 8 + payload.length);
    const ip = ipv4Header(17, srcIP, dstIP, 20 + udp.length + payload.length, id);
    return ethernet(Buffer.concat([ip, udp, payload]));
  };
  const quic = Buffer.from([0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 4, 1, 2, 3, 4]);
  const smb = Buffer.alloc(68);
  smb[3] = 64;
  smb.set([0xfe, 0x53, 0x4d, 0x42], 4);
  smb[8] = 64;
  smb[28] = 1;
  const mqtt = Buffer.from([0x10, 14, 0, 4, 0x4d, 0x51, 0x54, 0x54, 4, 2, 0, 30, 0, 2, 0x63, 0x31]);
  const mysql = Buffer.from([8, 0, 0, 0, 3, 0x53, 0x45, 0x4c, 0x45, 0x43, 0x54, 1]);
  const pgsql = Buffer.from([0, 0, 0, 8, 0, 3, 0, 0]);
  const syslog = Buffer.from('<34>Oct 11 22:14:15 host app: hello', 'ascii');
  const nbns = Buffer.alloc(12 + 33 + 4);
  nbns.writeUInt16BE(0x1234, 0);
  nbns.writeUInt16BE(0x0100, 2);
  nbns.writeUInt16BE(1, 4);
  nbns[12] = 32;
  const nbnsRaw = Buffer.alloc(16, 0x20);
  Buffer.from('TEST', 'ascii').copy(nbnsRaw);
  nbnsRaw[15] = 0;
  for (let i = 0; i < 16; i += 1) {
    nbns[13 + i * 2] = 0x41 + (nbnsRaw[i] >> 4);
    nbns[14 + i * 2] = 0x41 + (nbnsRaw[i] & 0x0f);
  }
  nbns.writeUInt16BE(0x0020, 45);
  nbns.writeUInt16BE(1, 47);
  const ftp = Buffer.from('USER bob\r\n', 'ascii');
  const frames = [
    udpFrame(50000, 443, quic, 1),
    tcpFrame(50001, 445, 1000, smb, 2),
    tcpFrame(50002, 1883, 2000, mqtt, 3),
    tcpFrame(50003, 3306, 3000, mysql, 4),
    tcpFrame(50004, 5432, 4000, pgsql, 5),
    udpFrame(50005, 514, syslog, 6),
    udpFrame(50006, 137, nbns, 7),
    tcpFrame(50007, 21, 5000, ftp, 8),
  ];
  const records: Buffer[] = [globalHeader];
  frames.forEach((frame, index) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(baseSeconds + index + 1, 0);
    header.writeUInt32LE(0, 4);
    header.writeUInt32LE(frame.length, 8);
    header.writeUInt32LE(frame.length, 12);
    records.push(header, frame);
  });
  return Buffer.concat(records);
}

// buildSampledHTTPPcap is what a sampling probe kept of HTTP traffic: the responses of a server alone, far apart in sequence
// number, with the head of each response and little or nothing of its body.
export function buildSampledHTTPPcap(): Buffer {
  const server = ipv4(183, 36, 31, 73);
  const client = ipv4(119, 29, 87, 57);
  const response = (headers: string[], body = ''): Buffer =>
    Buffer.from(`HTTP/1.1 200 OK\r\n${headers.join('\r\n')}\r\n\r\n${body}`, 'utf8');
  const imageHead = response(['Server: AliyunOSS', 'Content-Type: image/jpeg', 'Content-Length: 52005']);
  const jpegStart = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00]), Buffer.alloc(153, 0xa5)]);
  const secondImageHead = response(['Server: AliyunOSS', 'Content-Type: image/jpeg', 'Content-Length: 43860']);
  const partialJson = response(['Content-Type: application/json; charset=utf-8', 'Content-Length: 40'], '{"name":"中文"}');
  const file = Buffer.alloc(727);
  for (let i = 0; i < file.length; i += 1) file[i] = (i * 37 + 11) & 0xff;
  const wholeFile = response(['Content-Type: application/octet-stream', 'Content-Length: 727'], '');
  const segment = (clientPort: number, seq: number, payload: Buffer, id: number): Buffer => {
    const tcp = tcpHeader(80, clientPort, seq, 0x18);
    const ip = ipv4Header(6, server, client, 20 + tcp.length + payload.length, id);
    return ethernet(Buffer.concat([ip, tcp, payload]));
  };
  return plainPcap([
    segment(38469, 1000, Buffer.concat([imageHead, jpegStart]), 1),
    segment(38469, 160000, Buffer.from('a slice from inside the body', 'ascii'), 2),
    segment(38469, 320000, secondImageHead, 3),
    segment(38469, 320000 + secondImageHead.length, partialJson, 4),
    segment(47507, 5000, Buffer.from('the end of a body', 'ascii'), 5),
    segment(47507, 90000, Buffer.concat([wholeFile, file]), 6),
  ]);
}
