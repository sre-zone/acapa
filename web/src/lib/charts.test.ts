import { describe, expect, it } from 'vitest';
import * as echarts from 'echarts';
import type { ProtocolTimeline } from '../api/types';
import { buildProtocolOption } from './charts';
import { protocolColor } from './protocol';

const timeline: ProtocolTimeline = {
  start_ts: '2026-07-29T11:58:42Z',
  bucket_ns: 1_000_000_000,
  bucket_count: 3,
  series: [
    { protocol: 'DNS', bytes: [100, 0, 0], packets: [1, 0, 0] },
    { protocol: 'TLS', bytes: [0, 100, 0], packets: [0, 1, 0] },
  ],
};

describe('buildProtocolOption', () => {
  it('returns an empty option without data or series', () => {
    expect(buildProtocolOption(undefined, 'bytes', false)).toEqual({});
    expect(buildProtocolOption({ ...timeline, series: [] }, 'bytes', false)).toEqual({});
    expect(buildProtocolOption({ ...timeline, bucket_count: 0 }, 'bytes', false)).toEqual({});
  });

  it('stacks series on a linear axis and omits stacking on a log axis', () => {
    const linear = buildProtocolOption(timeline, 'bytes', false);
    const linearSeries = linear.series as Array<Record<string, unknown>>;
    expect(linearSeries).toHaveLength(2);
    for (const series of linearSeries) expect(series.stack).toBe('total');
    expect((linear.yAxis as { type: string }).type).toBe('value');

    const log = buildProtocolOption(timeline, 'bytes', true);
    const logSeries = log.series as Array<Record<string, unknown>>;
    expect(logSeries).toHaveLength(2);
    for (const series of logSeries) expect(series.stack).toBeUndefined();
    expect((log.yAxis as { type: string }).type).toBe('log');
  });

  it('renders non-zero bars for every protocol on a log axis', () => {
    const chart = echarts.init(null, null, { renderer: 'svg', ssr: true, width: 600, height: 300 });
    try {
      chart.setOption(buildProtocolOption(timeline, 'bytes', true));
      const svg = chart.renderToSVGString();
      expect(svg).toContain(protocolColor('DNS'));
      expect(svg).toContain(protocolColor('TLS'));
    } finally {
      chart.dispose();
    }
  });
});
