import { describe, expect, it } from 'vitest';
import type { Flow } from '../api/types';
import { decodeFlowStreamText, flowFilter } from './flows';

const tcpFlow: Flow = {
  transport: 'TCP',
  a_ip: '10.0.0.1',
  a_port: 40000,
  b_ip: '10.0.0.2',
  b_port: 80,
  service: 'http',
  state: 'ESTABLISHED',
  packets: 6,
  bytes: 354,
  packets_ab: 4,
  bytes_ab: 234,
  packets_ba: 2,
  bytes_ba: 120,
  first_ts: '2026-07-29T11:58:42Z',
  last_ts: '2026-07-29T11:58:42.012Z',
  duration_s: 0.012,
  rate_bps: 236000,
  rtt_ms: 5,
  retrans: 1,
  dup_ack: 0,
  zero_window: 0,
  gap: 0,
};

describe('flow helpers', () => {
  it('builds packet filters for TCP and UDP flows with unique ports', () => {
    expect(flowFilter(tcpFlow)).toBe(
      'tcp && ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && tcp.port==40000 && tcp.port==80',
    );
    expect(flowFilter({ ...tcpFlow, transport: 'UDP', a_port: 53, b_port: 53 })).toBe(
      'udp && ip.addr==10.0.0.1 && ip.addr==10.0.0.2 && udp.port==53',
    );
    expect(flowFilter({ ...tcpFlow, a_ip: '2001:db8::1', b_ip: '2001:db8::2', transport: 'UDP', a_port: 53, b_port: 5353 })).toBe(
      'udp && ip.addr==2001:db8::1 && ip.addr==2001:db8::2 && udp.port==53 && udp.port==5353',
    );
  });

  it('decodes base64 stream payloads into printable text', () => {
    expect(decodeFlowStreamText('')).toBe('');
    expect(decodeFlowStreamText('aGVsbG8gd29ybGQ=')).toBe('hello world');
    expect(decodeFlowStreamText('AAEC')).toBe('...');
    expect(decodeFlowStreamText('CQ==')).toBe('\t');
    expect(decodeFlowStreamText('!!!')).toBe('');
  });
});
