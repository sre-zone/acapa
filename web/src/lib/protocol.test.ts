import { describe, expect, it } from 'vitest';
import { paletteColor, protocolColor } from './protocol';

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

  it('uses deeper shades of the same hues in the light theme', () => {
    expect(protocolColor('TCP', 'light')).toBe('#2563eb');
    expect(protocolColor('HTTP', 'light')).toBe('#b45309');
    expect(protocolColor('IPv4', 'light')).toBe(protocolColor('IPv6', 'light'));
    expect(protocolColor('IPv4', 'light')).toBe(paletteColor(10, 'light'));
    expect(protocolColor('DATA', 'light')).toBe(protocolColor('DATA', 'dark'));
    expect(protocolColor('CustomProto', 'light')).toMatch(/^#[0-9a-f]{6}$/);
    expect(protocolColor('CustomProto', 'light')).not.toBe(protocolColor('CustomProto'));
    expect(paletteColor(0)).toBe('#60a5fa');
    expect(paletteColor(0, 'light')).toBe('#2563eb');
    expect(paletteColor(12)).toBe(paletteColor(0));

    const hues = Array.from({ length: 12 }, (_, index) => index);
    for (const index of hues) {
      expect(paletteColor(index, 'light')).not.toBe(paletteColor(index, 'dark'));
    }
    const hue = hues.find((index) => paletteColor(index) === protocolColor('CustomProto'));
    expect(hue).toBeDefined();
    expect(protocolColor('CustomProto', 'light')).toBe(paletteColor(hue ?? -1, 'light'));
  });
});
