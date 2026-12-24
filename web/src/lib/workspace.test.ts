import { describe, expect, it } from 'vitest';
import type { Capture } from '../api/types';
import { captureSwitchOptions, switchCapturePath } from './workspace';

function capture(id: number, name: string): Capture {
  return {
    id,
    name,
    filename: name,
    status: 'completed',
    error: '',
    warning: '',
    size: 100,
    sha256: 'x',
    format: 'pcap',
    link_type: 1,
    link_type_name: 'Ethernet',
    packet_count: 5,
    total_bytes: 100,
    progress: 1,
    duration_s: 1,
    first_ts: null,
    last_ts: null,
    protocols: [],
    created_at: '2026-07-29T11:58:42Z',
    started_at: null,
    finished_at: null,
  };
}

describe('workspace helpers', () => {
  it('rewrites the capture id while preserving the current view path', () => {
    expect(switchCapturePath('/captures/5/packets', 5, 9)).toBe('/captures/9/packets');
    expect(switchCapturePath('/captures/5/app/tls', 5, 9)).toBe('/captures/9/app/tls');
    expect(switchCapturePath('/captures/5/report', 5, 9)).toBe('/captures/9/report');
    expect(switchCapturePath('/captures/5', 5, 9)).toBe('/captures/9/overview');
    expect(switchCapturePath('/captures/50/packets', 5, 9)).toBe('/captures/9/overview');
    expect(switchCapturePath('/help', 5, 9)).toBe('/captures/9/overview');
  });

  it('lists the current capture first and deduplicates the capture list', () => {
    const current = capture(3, 'current.pcap');
    const older = capture(2, 'older.pcap');
    const newer = capture(4, 'newer.pcap');
    expect(captureSwitchOptions(current, [older, newer, older, current])).toEqual([
      { value: 3, label: 'current.pcap · #3' },
      { value: 2, label: 'older.pcap · #2' },
      { value: 4, label: 'newer.pcap · #4' },
    ]);
    expect(captureSwitchOptions(current, [])).toEqual([{ value: 3, label: 'current.pcap · #3' }]);
  });
});
