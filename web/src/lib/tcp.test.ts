import { describe, expect, it } from 'vitest';
import { formatTCPFlags, tcpFlagNames } from './tcp';

describe('TCP flag formatting', () => {
  it('lists set flag names in wire order', () => {
    expect(tcpFlagNames(0)).toEqual([]);
    expect(formatTCPFlags(0)).toBe('—');
    expect(formatTCPFlags(2)).toBe('SYN');
    expect(formatTCPFlags(18)).toBe('SYN, ACK');
    expect(formatTCPFlags(24)).toBe('PSH, ACK');
    expect(formatTCPFlags(511)).toBe('FIN, SYN, RST, PSH, ACK, URG, ECE, CWR, NS');
  });
});
