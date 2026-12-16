import { describe, expect, it } from 'vitest';
import { protocolColor } from './protocol';

describe('protocolColor', () => {
  it('returns fixed colors case-insensitively and deterministic fallbacks', () => {
    expect(protocolColor('TCP')).toBe('#60a5fa');
    expect(protocolColor('tcp')).toBe('#60a5fa');
    expect(protocolColor('IPv4')).toBe('#94a3b8');
    expect(protocolColor('IPv6')).toBe('#94a3b8');
    expect(protocolColor('Ethernet')).toBe('#64748b');
    const unknown = protocolColor('CustomProto');
    expect(unknown).toMatch(/^#[0-9a-f]{6}$/);
    expect(protocolColor('customproto')).toBe(unknown);
  });
});
