import { describe, expect, it } from 'vitest';
import { formatAbsoluteNs, formatAxisTime, formatLocalDateTime, formatRelativeNs, nsToRfc3339, rfc3339ToNs } from './time';

function pad(value: number, width: number): string {
  return String(value).padStart(width, '0');
}

describe('rfc3339ToNs', () => {
  it('parses UTC timestamps with nanoseconds', () => {
    const ns = rfc3339ToNs('2026-07-29T11:58:42.123456789Z');
    expect(ns).toBe(BigInt(Date.UTC(2026, 6, 29, 11, 58, 42)) * 1_000_000n + 123_456_789n);
  });

  it('handles a timezone offset and missing fraction', () => {
    const utc = rfc3339ToNs('2026-07-29T11:58:42Z');
    const shifted = rfc3339ToNs('2026-07-29T19:58:42+08:00');
    expect(shifted).toBe(utc);
  });

  it('rejects malformed timestamps', () => {
    expect(() => rfc3339ToNs('not a time')).toThrow();
  });

  it('rejects calendar-invalid dates and times instead of normalizing them', () => {
    for (const bad of [
      '2026-13-01T00:00:00Z',
      '2026-00-01T00:00:00Z',
      '2026-01-32T00:00:00Z',
      '2026-02-30T00:00:00Z',
      '2026-07-29T24:00:00Z',
      '2026-07-29T23:60:00Z',
      '2026-07-29T23:59:60Z',
      '2026-13-01T00:00:00+08:00',
    ]) {
      expect(() => rfc3339ToNs(bad), bad).toThrow();
    }
  });
});

describe('formatRelativeNs', () => {
  it('shows seconds with six decimals relative to the base', () => {
    const base = 1_000_000_000_000n;
    expect(formatRelativeNs(base, base)).toBe('0.000000');
    expect(formatRelativeNs(base + 1_500_000_123n, base)).toBe('1.500000');
    expect(formatRelativeNs(base - 1_000n, base)).toBe('-0.000001');
  });
});

describe('formatAbsoluteNs', () => {
  it('renders local time with microseconds', () => {
    const ns = BigInt(Date.UTC(2026, 6, 29, 11, 58, 42, 123)) * 1_000_000n + 456_789n;
    const date = new Date(Number(ns / 1_000_000n));
    const expected = `${date.getFullYear()}-${pad(date.getMonth() + 1, 2)}-${pad(date.getDate(), 2)} ${pad(date.getHours(), 2)}:${pad(date.getMinutes(), 2)}:${pad(date.getSeconds(), 2)}.123456`;
    expect(formatAbsoluteNs(ns)).toBe(expected);
  });
});

describe('formatLocalDateTime and formatAxisTime', () => {
  it('formats an ISO timestamp in local time without fractions', () => {
    const iso = '2026-07-29T11:58:42Z';
    const date = new Date(iso);
    const expected = `${date.getFullYear()}-${pad(date.getMonth() + 1, 2)}-${pad(date.getDate(), 2)} ${pad(date.getHours(), 2)}:${pad(date.getMinutes(), 2)}:${pad(date.getSeconds(), 2)}`;
    expect(formatLocalDateTime(iso)).toBe(expected);
  });

  it('returns the input when the timestamp is invalid', () => {
    expect(formatLocalDateTime('bad')).toBe('bad');
  });

  it('formats axis ticks as local HH:mm:ss', () => {
    const text = formatAxisTime(rfc3339ToNs('2026-07-29T11:58:42Z'));
    expect(text).toMatch(/^\d{2}:\d{2}:\d{2}$/);
  });

  it('handles pre-epoch timestamps with a non-negative fraction', () => {
    const ns = rfc3339ToNs('1969-12-31T23:59:59.5Z');
    const date = new Date(Number(ns / 1_000_000n));
    const expected = `${date.getFullYear()}-${pad(date.getMonth() + 1, 2)}-${pad(date.getDate(), 2)} ${pad(date.getHours(), 2)}:${pad(date.getMinutes(), 2)}:${pad(date.getSeconds(), 2)}.500000`;
    const formatted = formatAbsoluteNs(ns);
    expect(formatted).toBe(expected);
    expect(formatted.endsWith('.500000')).toBe(true);
    expect(formatAxisTime(ns)).toBe(
      `${pad(date.getHours(), 2)}:${pad(date.getMinutes(), 2)}:${pad(date.getSeconds(), 2)}`,
    );
  });
});

describe('nsToRfc3339', () => {
  it('round-trips UTC nanosecond timestamps and trims trailing zeros', () => {
    expect(nsToRfc3339(rfc3339ToNs('2026-07-29T11:58:42.123456789Z'))).toBe('2026-07-29T11:58:42.123456789Z');
    expect(nsToRfc3339(rfc3339ToNs('2026-07-29T11:58:42Z'))).toBe('2026-07-29T11:58:42Z');
    expect(nsToRfc3339(rfc3339ToNs('2026-07-29T11:58:42.5Z'))).toBe('2026-07-29T11:58:42.5Z');
  });
});
