import { describe, expect, it } from 'vitest';
import type { TrafficConversation } from '../api/types';
import {
  bandRange,
  conversationFilter,
  endpointFilter,
  formatTableTotal,
  isWithinRange,
  portFilter,
  timelineLabels,
} from './traffic';

const base: TrafficConversation = {
  a: '10.0.0.1',
  b: '8.8.8.8',
  a_port: 1234,
  b_port: 80,
  transport: 'TCP',
  packets: 2,
  bytes: 200,
  packets_ab: 1,
  bytes_ab: 80,
  packets_ba: 1,
  bytes_ba: 120,
  first_ts: '2026-07-29T11:58:44Z',
  last_ts: '2026-07-29T11:58:45Z',
  duration_s: 1,
  rate_bps: 1600,
};

describe('traffic filter expressions', () => {
  it('builds IP pair filters', () => {
    expect(conversationFilter('ipv4', base)).toBe('ip.addr==10.0.0.1 && ip.addr==8.8.8.8');
    expect(conversationFilter('ipv6', base)).toBe('ip.addr==10.0.0.1 && ip.addr==8.8.8.8');
  });

  it('adds transport and unique ports for TCP/UDP conversations', () => {
    expect(conversationFilter('tcp', base)).toBe(
      'tcp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8 && tcp.port==1234 && tcp.port==80',
    );
    expect(conversationFilter('udp', base)).toBe(
      'udp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8 && udp.port==1234 && udp.port==80',
    );
    expect(conversationFilter('tcp', { ...base, a_port: 80, b_port: 80 })).toBe(
      'tcp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8 && tcp.port==80',
    );
    expect(conversationFilter('tcp', { ...base, a_port: null, b_port: null })).toBe(
      'tcp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8',
    );
  });

  it('builds Ethernet, endpoint and port filters', () => {
    expect(conversationFilter('eth', { ...base, a: 'aa:aa:aa:aa:aa:aa', b: 'bb:bb:bb:bb:bb:bb' })).toBe(
      'eth.addr==aa:aa:aa:aa:aa:aa && eth.addr==bb:bb:bb:bb:bb:bb',
    );
    expect(conversationFilter('ipv6', { ...base, a: '2001:db8::1', b: '2001:db8::2' })).toBe(
      'ip.addr==2001:db8::1 && ip.addr==2001:db8::2',
    );
    expect(
      conversationFilter('udp', { ...base, a: '2001:db8::1', b: '2001:db8::2', a_port: 53, b_port: 5353 }),
    ).toBe('udp && ip.addr==2001:db8::1 && ip.addr==2001:db8::2 && udp.port==53 && udp.port==5353');
    expect(conversationFilter('eth', { ...base, a: '00:11:22:33:44:55', b: '66:77:88:99:aa:bb' })).toBe(
      'eth.addr==00:11:22:33:44:55 && eth.addr==66:77:88:99:aa:bb',
    );
    expect(endpointFilter('10.0.0.1')).toBe('ip.addr==10.0.0.1');
    expect(portFilter('TCP', 443)).toBe('tcp && tcp.port==443');
    expect(portFilter('UDP', 53)).toBe('udp && udp.port==53');
  });

  it('derives bucket labels from a nanosecond start and bucket width', () => {
    expect(timelineLabels(null, 1_000_000_000, 3)).toEqual([]);
    expect(timelineLabels('', 1_000_000_000, 3)).toEqual([]);
    expect(timelineLabels('2026-07-29T11:58:42Z', 1_000_000_000, 0)).toEqual([]);
    const labels = timelineLabels('2026-07-29T11:58:42Z', 1_500_000_000, 3);
    expect(labels).toHaveLength(3);
    for (const label of labels) expect(label).toMatch(/^\d{2}:\d{2}:\d{2}$/);
  });

  it('formats pagination totals for shown, truncated and exact counts', () => {
    expect(formatTableTotal(5000, 12345)).toBe('显示前 5,000 条，共 12,345 条');
    expect(formatTableTotal(3, 3)).toBe('共 3 条');
    expect(formatTableTotal(1000, 1000)).toBe('共 1,000 条');
    expect(formatTableTotal(10, 8)).toBe('共 8 条');
    expect(formatTableTotal(5000, 12345, 'en')).toBe('Showing first 5,000 of 12,345');
    expect(formatTableTotal(3, 3, 'en')).toBe('3 total');
    expect(formatTableTotal(10, 8, 'en')).toBe('8 total');
  });

  it('computes inclusive bucket ranges and membership checks', () => {
    const timestamps = [
      '2026-07-29T11:58:42Z',
      '2026-07-29T11:58:43Z',
      '2026-07-29T11:58:44Z',
      null,
    ];
    expect(bandRange(timestamps, 1_000_000_000, 2, 1)).toEqual({
      from: '2026-07-29T11:58:43Z',
      to: '2026-07-29T11:58:44.999999999Z',
    });
    expect(bandRange(timestamps, 0, 0, 1)).toBeNull();
    expect(bandRange([], 1, 0, 0)).toBeNull();
    expect(bandRange([null], 1, 0, 0)).toBeNull();
    expect(bandRange(timestamps, 1_000_000_000, 0, 3)).toBeNull();
    expect(isWithinRange('2026-07-29T11:58:43Z', '', '')).toBe(true);
    expect(isWithinRange('2026-07-29T11:58:43Z', '2026-07-29T11:58:43Z', '2026-07-29T11:58:44Z')).toBe(true);
    expect(isWithinRange('2026-07-29T11:58:42Z', '2026-07-29T11:58:43Z', '2026-07-29T11:58:44Z')).toBe(false);
    expect(isWithinRange('2026-07-29T11:58:45Z', '', '2026-07-29T11:58:44Z')).toBe(false);
    expect(isWithinRange(null, '', '')).toBe(false);
    expect(isWithinRange('bad', '2026-07-29T11:58:43Z', '')).toBe(false);
  });
});
