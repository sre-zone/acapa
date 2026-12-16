import { describe, expect, it } from 'vitest';
import { activeChipKey, PACKET_CHIPS } from './packetChips';

describe('PACKET_CHIPS', () => {
  it('starts with 全部 and covers the PacketLens quick chips', () => {
    expect(PACKET_CHIPS[0]).toEqual({ key: 'all', label: '全部', expression: '' });
    const labels = PACKET_CHIPS.map((chip) => chip.label);
    for (const label of [
      'TCP',
      'UDP',
      'HTTP 请求',
      'DNS',
      'TLS 握手',
      'SYN 无 ACK',
      '重传',
      'RST',
      '零窗口',
      'ARP',
      'ICMP',
      '广播',
      '畸形',
      '校验错',
      '载荷 > 0',
      'IPv6',
      'DHCP',
      '明文端口',
    ]) {
      expect(labels).toContain(label);
    }
    const expressions = PACKET_CHIPS.filter((chip) => chip.key !== 'all').map((chip) => chip.expression);
    expect(new Set(expressions).size).toBe(expressions.length);
    expect(expressions.every((expression) => expression.trim().length > 0)).toBe(true);
  });

  it('matches only exact preset expressions', () => {
    expect(activeChipKey('')).toBe('all');
    expect(activeChipKey('  ')).toBe('all');
    expect(activeChipKey('tcp')).toBe('tcp');
    expect(activeChipKey(' tls.handshake ')).toBe('tls_handshake');
    expect(activeChipKey('tcp.port==443')).toBeNull();
  });
});
