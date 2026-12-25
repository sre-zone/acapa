import { describe, expect, it } from 'vitest';
import type { CredentialInfo, DNSTransaction, HTTPTransaction, TLSSession } from '../api/types';
import {
  credentialFilter,
  credentialSourceLabel,
  dnsTransactionFilter,
  httpBodyLabel,
  httpPreviewIsHead,
  httpPreviewLabel,
  httpTransactionFilter,
  quoteFilterValue,
  tlsSessionFilter,
} from './app';

const dns: DNSTransaction = {
  id: 0x1234,
  client_ip: '10.0.0.1',
  server_ip: '8.8.8.8',
  qname: 'example.com',
  qtype: 'A',
  rcode: 'NOERROR',
  answers: ['example.com A 93.184.216.34'],
  query_seq: 1,
  response_seq: 2,
  query_ts: '2026-07-29T11:58:42Z',
  response_ts: '2026-07-29T11:58:43Z',
  latency_ms: 1000,
  responded: true,
};

const http: HTTPTransaction = {
  client_ip: '10.0.0.1',
  client_port: 40000,
  server_ip: '93.184.216.34',
  server_port: 80,
  request_seq: 1,
  response_seq: 2,
  request_ts: '2026-07-29T11:58:42Z',
  response_ts: '2026-07-29T11:58:43Z',
  method: 'GET',
  uri: '/a',
  version: 'HTTP/1.1',
  host: 'example.com',
  status_code: 200,
  reason: 'OK',
  content_type: 'text/html',
  content_length: 5,
  user_agent: 'test/1.0',
  request_body_len: 0,
  response_body_len: 5,
  duration_ms: 1000,
  responded: true,
  encrypted: false,
  response_preview: '',
  response_truncated: false,
  response_binary: false,
};

describe('HTTP response body labels', () => {
  it('gives the size of the body the capture holds, and the declared size where the capture falls short of it', () => {
    expect(httpBodyLabel(http)).toBe('5 B');
    expect(httpBodyLabel({ ...http, status_code: 0, responded: false })).toBe('—');
    const sampled = { ...http, content_length: 52005, response_body_len: 164, response_truncated: true };
    expect(httpBodyLabel(sampled)).toBe('164 B / 50.8 KB');
    expect(httpBodyLabel({ ...sampled, response_body_len: 0 })).toBe('0 B / 50.8 KB');
    // A body cut by the size limit of the reports, and a body of chunks with no declared length, shows its size alone.
    expect(httpBodyLabel({ ...http, content_length: 3000000, response_body_len: 1 << 20 })).toBe('1.00 MB');
    expect(httpBodyLabel({ ...sampled, content_length: 0 })).toBe('164 B');
  });

  it('names binary content in place of a preview', () => {
    expect(httpPreviewLabel(http, '二进制内容')).toBe('—');
    expect(httpPreviewLabel({ ...http, response_preview: '{"a":1}' }, '二进制内容')).toBe('{"a":1}');
    expect(httpPreviewLabel({ ...http, response_binary: true, content_type: 'image/jpeg' }, '二进制内容')).toBe('二进制内容 (image/jpeg)');
    expect(httpPreviewLabel({ ...http, response_binary: true, content_type: '' }, '二进制内容')).toBe('二进制内容');
    expect(httpPreviewLabel({ ...http, response_preview: String.raw`\xff\xd8\xff\xe0JFIF` }, '二进制内容')).toBe(String.raw`\xff\xd8\xff\xe0JFIF`);
  });

  it('puts the head of a response without captured body bytes on one line, to be shown in full on hover', () => {
    const head = 'HTTP/1.1 200 OK\nServer: AliyunOSS\nContent-Type: image/jpeg';
    const headOnly = { ...http, content_length: 52005, response_body_len: 0, response_truncated: true, response_preview: head };
    expect(httpPreviewLabel(headOnly, '二进制内容')).toBe('HTTP/1.1 200 OK · Server: AliyunOSS · Content-Type: image/jpeg');
    expect(httpPreviewIsHead(headOnly)).toBe(true);
    expect(httpPreviewIsHead(http)).toBe(false);
    expect(httpPreviewIsHead({ ...http, response_preview: '' })).toBe(false);
  });
});

describe('app transaction filter expressions', () => {
  it('builds DNS packet filters with quoted names', () => {
    expect(dnsTransactionFilter(dns)).toBe(
      'ip.addr==10.0.0.1 && ip.addr==8.8.8.8 && dns.qry.name=="example.com"',
    );
    expect(dnsTransactionFilter({ ...dns, qname: '' })).toBe('ip.addr==10.0.0.1 && ip.addr==8.8.8.8');
    expect(dnsTransactionFilter({ ...dns, client_ip: '', server_ip: '', qname: '' })).toBe('dns');
    expect(quoteFilterValue('a"b\\c')).toBe('"a\\"b\\\\c"');
  });

  it('builds HTTP packet filters with unique TCP ports', () => {
    expect(httpTransactionFilter(http)).toBe(
      'ip.addr==10.0.0.1 && ip.addr==93.184.216.34 && tcp.port==40000 && tcp.port==80 && http',
    );
    expect(httpTransactionFilter({ ...http, client_port: 80, server_port: 80 })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==93.184.216.34 && tcp.port==80 && http',
    );
    expect(httpTransactionFilter({ ...http, client_port: null, server_port: null, method: '' })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==93.184.216.34',
    );
    expect(httpTransactionFilter({ ...http, client_ip: '', server_ip: '', client_port: null, server_port: null, method: '' })).toBe('http');
    expect(httpTransactionFilter({ ...http, encrypted: true })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==93.184.216.34 && tcp.port==40000 && tcp.port==80',
    );
  });
});

describe('TLS session filter expressions', () => {
  const session: TLSSession = {
    client_ip: '10.0.0.1',
    client_port: 40000,
    server_ip: '93.184.216.34',
    server_port: 443,
    sni: 'example.com',
    version: 'TLS 1.3',
    cipher: '0x1302',
    alpn: 'h2',
    ja3: 'ja3-test',
    ja4: 'ja4-test',
    ja3s: 'ja3s-test',
    key_exchange: 'X25519MLKEM768',
    pqc_support: true,
    sm_support: false,
    client_seq: 1,
    server_seq: 2,
    client_ts: '2026-07-29T11:58:42Z',
    server_ts: '2026-07-29T11:58:43Z',
    responded: true,
  };

  it('builds TLS packet filters with unique TCP ports', () => {
    expect(tlsSessionFilter(session)).toBe(
      'ip.addr==10.0.0.1 && ip.addr==93.184.216.34 && tcp.port==40000 && tcp.port==443 && tls',
    );
    expect(tlsSessionFilter({ ...session, client_port: 443, server_port: 443 })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==93.184.216.34 && tcp.port==443 && tls',
    );
    expect(tlsSessionFilter({ ...session, client_port: null, server_port: null })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==93.184.216.34 && tls',
    );
    expect(tlsSessionFilter({ ...session, client_ip: '', server_ip: '', client_port: null, server_port: null })).toBe('tls');
  });
});

describe('credential packet filter expressions', () => {
  const cred: CredentialInfo = {
    seq: 1,
    timestamp: '2026-07-29T11:58:42Z',
    src_ip: '10.0.0.1',
    dst_ip: '10.0.0.2',
    src_port: 40000,
    dst_port: 80,
    source: 'http_bearer',
    username: '',
    password: '',
    token: 'tok-123',
    detail: 'Authorization: Bearer',
    encrypted: false,
  };

  it('builds HTTP and FTP credential packet filters with unique ports', () => {
    expect(credentialFilter(cred)).toBe(
      'ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && tcp.port==40000 && tcp.port==80 && http',
    );
    expect(credentialFilter({ ...cred, source: 'ftp', dst_port: 21 })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && tcp.port==40000 && tcp.port==21 && ftp',
    );
    expect(credentialFilter({ ...cred, src_port: 80, dst_port: 80 })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && tcp.port==80 && http',
    );
    expect(credentialFilter({ ...cred, encrypted: true })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && tcp.port==40000 && tcp.port==80 && tls',
    );

    expect(credentialFilter({ ...cred, source: 'redis' })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && tcp.port==40000 && tcp.port==80 && redis',
    );
    expect(credentialFilter({ ...cred, source: 'snmp', src_port: 53000, dst_port: 161 })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && udp.port==53000 && udp.port==161 && snmp',
    );
    expect(credentialFilter({ ...cred, source: 'radius', src_port: 53000, dst_port: 1812 })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && udp.port==53000 && udp.port==1812 && radius',
    );
    expect(credentialFilter({ ...cred, src_port: null, dst_port: null })).toBe(
      'ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && http',
    );
    expect(credentialFilter({ ...cred, src_ip: '', dst_ip: '', src_port: null, dst_port: null, source: 'ftp' })).toBe('ftp');
    expect(credentialFilter({ ...cred, src_ip: '', dst_ip: '', src_port: null, dst_port: null })).toBe('http');
  });
});

describe('credential source labels', () => {
  it('localizes known sources and falls back safely', () => {
    expect(credentialSourceLabel('http_form')).toBe('HTTP 表单');
    expect(credentialSourceLabel('http_form', 'en')).toBe('HTTP Form');
    expect(credentialSourceLabel('http_bearer', 'en')).toBe('HTTP Bearer');
    expect(credentialSourceLabel('ftp', 'zh')).toBe('FTP');
    expect(credentialSourceLabel('http_json', 'zh')).toBe('HTTP JSON');
    expect(credentialSourceLabel('token_jwt', 'en')).toBe('JWT Token');
    expect(credentialSourceLabel('snmp', 'zh')).toBe('SNMP');
    expect(credentialSourceLabel('mqtt', 'en')).toBe('MQTT');
    expect(credentialSourceLabel('')).toBe('—');
    expect(credentialSourceLabel('custom', 'en')).toBe('custom');
    expect(credentialSourceLabel('toString', 'en')).toBe('toString');
  });
});
