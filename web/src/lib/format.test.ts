import { describe, expect, it } from 'vitest';
import { formatBytes, formatCount, formatDuration, formatPercent, formatThroughput, ratioPercent } from './format';

describe('formatBytes', () => {
  it('formats bytes with binary units and adaptive precision', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1024)).toBe('1.00 KB');
    expect(formatBytes(1536)).toBe('1.50 KB');
    expect(formatBytes(10 * 1024)).toBe('10.0 KB');
    expect(formatBytes(100 * 1024)).toBe('100 KB');
    expect(formatBytes(5 * 1024 * 1024 * 1024)).toBe('5.00 GB');
  });

  it('treats negative and non-finite values as zero', () => {
    expect(formatBytes(-1)).toBe('0 B');
    expect(formatBytes(Number.NaN)).toBe('0 B');
  });
});

describe('formatCount', () => {
  it('groups thousands', () => {
    expect(formatCount(0)).toBe('0');
    expect(formatCount(1234567)).toBe('1,234,567');
  });
});

describe('formatDuration', () => {
  it('uses seconds below a minute and mixed units above', () => {
    expect(formatDuration(0)).toBe('0 s');
    expect(formatDuration(0.5)).toBe('0.500 s');
    expect(formatDuration(59.999)).toBe('59.999 s');
    expect(formatDuration(125.5)).toBe('2 m 5.5 s');
    expect(formatDuration(3661.25)).toBe('1 h 1 m 1.3 s');
  });
});

describe('formatThroughput', () => {
  it('formats bits per second in decimal units', () => {
    expect(formatThroughput(0, 10)).toBe('0 bps');
    expect(formatThroughput(1000, 0)).toBe('0 bps');
    expect(formatThroughput(1_000_000, 1)).toBe('8.00 Mbps');
    expect(formatThroughput(125, 1)).toBe('1.00 Kbps');
    expect(formatThroughput(100, 1)).toBe('800 bps');
  });
});

describe('formatPercent and ratioPercent', () => {
  it('shows percentages and clamps ratio widths', () => {
    expect(formatPercent(1, 4)).toBe('25.0%');
    expect(formatPercent(1, 0)).toBe('0%');
    expect(ratioPercent(50, 200)).toBe(25);
    expect(ratioPercent(500, 200)).toBe(100);
    expect(ratioPercent(1, 0)).toBe(0);
  });
});
