import { describe, expect, it } from 'vitest';
import type { TimelineBucket } from '../api/types';
import { sparklineGeometry } from './sparkline';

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
