import { describe, expect, it } from 'vitest';
import type { TimelineBucket } from '../api/types';
import { sparklinePeak } from './sparkline';

function bucket(ts: string, bytes: number): TimelineBucket {
  return { ts, packets: 1, bytes };
}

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
