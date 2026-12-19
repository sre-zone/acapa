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

function pathBox(d: string): { width: number; height: number } {
  const tokens = d.match(/[a-zA-Z]|-?\d*\.?\d+(?:[eE][-+]?\d+)?/g) ?? [];
  let index = 0;
  let command = '';
  let x = 0;
  let y = 0;
  let startX = 0;
  let startY = 0;
  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;
  const mark = () => {
    minX = Math.min(minX, x);
    maxX = Math.max(maxX, x);
    minY = Math.min(minY, y);
    maxY = Math.max(maxY, y);
  };
  while (index < tokens.length) {
    const token = tokens[index];
    if (/^[a-zA-Z]$/.test(token)) {
      command = token;
      index += 1;
      if (command === 'Z' || command === 'z') {
        x = startX;
        y = startY;
        mark();
      }
      continue;
    }
    if (command === 'M' || command === 'm') {
      const dx = Number(tokens[index]);
      const dy = Number(tokens[index + 1]);
      index += 2;
      x = command === 'M' ? dx : x + dx;
      y = command === 'M' ? dy : y + dy;
      startX = x;
      startY = y;
      mark();
      command = command === 'M' ? 'L' : 'l';
    } else if (command === 'L' || command === 'l') {
      const dx = Number(tokens[index]);
      const dy = Number(tokens[index + 1]);
      index += 2;
      x = command === 'L' ? dx : x + dx;
      y = command === 'L' ? dy : y + dy;
      mark();
    } else if (command === 'H' || command === 'h') {
      const dx = Number(tokens[index]);
      index += 1;
      x = command === 'H' ? dx : x + dx;
      mark();
    } else if (command === 'V' || command === 'v') {
      const dy = Number(tokens[index]);
      index += 1;
      y = command === 'V' ? dy : y + dy;
      mark();
    } else {
      throw new Error(`unsupported SVG path command ${command}`);
    }
  }
  return { width: maxX - minX, height: maxY - minY };
}

function chartBars(svg: string) {
  const tags = svg.match(/<path\b[^>]*>/g) ?? [];
  return tags
    .filter((tag) => tag.includes('ecmeta_ssr_type="chart"'))
    .map((tag) => {
      const attr = (name: string) => new RegExp(`${name}="([^"]*)"`).exec(tag)?.[1] ?? '';
      return {
        series: Number(attr('ecmeta_series_index')),
        data: Number(attr('ecmeta_data_index')),
        fill: attr('fill'),
        ...pathBox(attr('d')),
      };
    });
}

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

  it('renders non-zero bar geometry for every protocol on a log axis', () => {
    const chart = echarts.init(null, null, { renderer: 'svg', ssr: true, width: 600, height: 300 });
    try {
      chart.setOption(buildProtocolOption(timeline, 'bytes', true));
      const bars = chartBars(chart.renderToSVGString());
      const dns = bars.find((bar) => bar.series === 0 && bar.data === 0);
      const tls = bars.find((bar) => bar.series === 1 && bar.data === 1);
      expect(dns).toMatchObject({ fill: protocolColor('DNS') });
      expect(tls).toMatchObject({ fill: protocolColor('TLS') });
      for (const bar of [dns, tls]) {
        expect(bar).toBeDefined();
        expect(bar?.width).toBeGreaterThan(0);
        expect(bar?.height).toBeGreaterThan(20);
      }
    } finally {
      chart.dispose();
    }
  });

  it('takes axis, legend and series colors from the theme', () => {
    type Axis = { axisLabel: { color: string }; splitLine: { lineStyle: { color: string } } };
    type Legend = { textStyle: { color: string } };
    const dark = buildProtocolOption(timeline, 'bytes', false);
    expect((dark.xAxis as Axis).axisLabel.color).toBe('#8b949e');
    expect((dark.yAxis as Axis).splitLine.lineStyle.color).toBe('#21262d');

    const light = buildProtocolOption(timeline, 'bytes', false, 'light');
    expect((light.xAxis as Axis).axisLabel.color).toBe('#656d76');
    expect((light.legend as Legend).textStyle.color).toBe('#656d76');
    const series = light.series as Array<{ itemStyle: { color: string } }>;
    expect(series.map((item) => item.itemStyle.color)).toEqual([
      protocolColor('DNS', 'light'),
      protocolColor('TLS', 'light'),
    ]);
    expect(series[0].itemStyle.color).not.toBe(protocolColor('DNS'));
  });
});
