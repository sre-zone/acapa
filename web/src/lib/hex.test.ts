import { describe, expect, it } from 'vitest';
import { BYTES_PER_ROW, byteAscii, byteHex, byteOffsetOf, hexRows, hexToBytes } from './hex';

describe('hexToBytes', () => {
  it('decodes an even-length hex string', () => {
    expect(Array.from(hexToBytes('00ff10'))).toEqual([0, 255, 16]);
    expect(Array.from(hexToBytes(''))).toEqual([]);
  });
});

describe('hexRows', () => {
  it('splits bytes into rows of 16', () => {
    const bytes = new Uint8Array(20).map((_, i) => i);
    const rows = hexRows(bytes);
    expect(rows).toHaveLength(2);
    expect(rows[0].offset).toBe(0);
    expect(rows[0].bytes).toHaveLength(BYTES_PER_ROW);
    expect(rows[0].bytes[15]).toBe(15);
    expect(rows[1].offset).toBe(16);
    expect(rows[1].bytes).toEqual([16, 17, 18, 19]);
  });
});

describe('byte formatting and offsets', () => {
  it('formats hex and ascii with dots for non-printable bytes', () => {
    expect(byteHex(0)).toBe('00');
    expect(byteHex(171)).toBe('ab');
    expect(byteAscii(0x41)).toBe('A');
    expect(byteAscii(0x7e)).toBe('~');
    expect(byteAscii(0x0a)).toBe('.');
    expect(byteAscii(0x7f)).toBe('.');
    expect(byteOffsetOf(2, 3)).toBe(35);
  });
});
