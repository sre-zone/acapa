import { describe, expect, it } from 'vitest';
import type { TimelineBucket } from '../api/types';
import { sparklineGeometry, sparklinePeak, sparklinePointAt } from './sparkline';

function bucket(ts: string, bytes: number): TimelineBucket {
  return { ts, packets: 1, bytes };
}

describe('sparkline geometry', () => {
  it('returns empty geometry for no buckets', () => {
    expect(sparklineGeometry([])).toEqual({ points: '', area: '', peakBytes: 0 });
  });

  it('normalizes points against the peak with baseline area', () => {
    const items = [bucket('2026-07-29T11:58:42Z', 0), bucket('2026-07-29T11:58:43Z', 10), bucket('2026-07-29T11:58:44Z', 5)];
    const geometry = sparklineGeometry(items, 100, 30, 0);
    expect(geometry.peakBytes).toBe(10);
    expect(geometry.points).toBe('0.00,30.00 50.00,0.00 100.00,15.00');
    expect(geometry.area).toBe('0.00,30.00 0.00,30.00 50.00,0.00 100.00,15.00 100.00,30.00');
  });

  it('centers a single bucket and clamps invalid values', () => {
    const single = sparklineGeometry([bucket('2026-07-29T11:58:42Z', 7)], 100, 30, 2);
    expect(single.peakBytes).toBe(7);
    expect(single.points).toBe('50.00,2.00');
    expect(single.area).toBe('50.00,28.00 50.00,2.00 50.00,28.00');

    const clamped = sparklineGeometry([bucket('a', -5), bucket('b', Number.NaN)], 100, 30, 2);
    expect(clamped.peakBytes).toBe(0);
    expect(clamped.points).toBe('2.00,28.00 98.00,28.00');
  });
});

describe('sparklinePointAt', () => {
  it('maps bucket indexes to sparkline coordinates', () => {
    const items = [bucket('a', 0), bucket('b', 10), bucket('c', 5)];
    expect(sparklinePointAt(items, -1, 100, 30, 0)).toBeNull();
    expect(sparklinePointAt(items, 3, 100, 30, 0)).toBeNull();
    expect(sparklinePointAt(items, 1, 100, 30, 0)).toEqual({ x: 50, y: 0 });
    expect(sparklinePointAt(items, 2, 100, 30, 0)).toEqual({ x: 100, y: 15 });
    expect(sparklinePointAt([bucket('only', 7)], 0, 100, 30, 2)).toEqual({ x: 50, y: 2 });
    expect(sparklinePointAt([bucket('zero', 0)], 0, 100, 30, 2)).toEqual({ x: 50, y: 28 });
  });
});

describe('sparklinePeak', () => {
  it('returns 0 for empty input', () => {
    expect(sparklinePeak([])).toBe(0);
  });

  it('ignores negative and non-finite values and returns the max valid bytes', () => {
    const items = [
      bucket('a', -5),
      bucket('b', Number.NaN),
      bucket('c', Number.POSITIVE_INFINITY),
      bucket('d', 9),
      bucket('e', 3),
    ];
    expect(sparklinePeak(items)).toBe(9);
    expect(sparklinePeak([bucket('neg', -1), bucket('nan', Number.NaN)])).toBe(0);
  });
});
