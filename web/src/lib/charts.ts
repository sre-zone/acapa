import type { EChartsOption } from 'echarts';
import type { ProtocolTimeline } from '../api/types';
import { protocolColor } from './protocol';
import { timelineLabels } from './traffic';

export type ProtocolMetric = 'bytes' | 'packets';

export function buildProtocolOption(
  data: ProtocolTimeline | undefined,
  metric: ProtocolMetric,
  logScale: boolean,
): EChartsOption {
  if (!data || data.bucket_count === 0 || data.series.length === 0) return {};
  const labels = timelineLabels(data.start_ts, data.bucket_ns, data.bucket_count);
  return {
    grid: { left: 64, right: 16, top: 34, bottom: 36 },
    tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
    legend: { top: 0, textStyle: { color: '#8b949e' }, type: 'scroll' },
    xAxis: {
      type: 'category',
      data: labels,
      axisLabel: { color: '#8b949e', hideOverlap: true },
      axisLine: { lineStyle: { color: '#2a313a' } },
    },
    yAxis: {
      type: logScale ? 'log' : 'value',
      axisLabel: { color: '#8b949e' },
      splitLine: { lineStyle: { color: '#21262d' } },
    },
    series: data.series.map((series) => ({
      name: series.protocol,
      type: 'bar' as const,
      ...(logScale ? {} : { stack: 'total' }),
      data: series[metric],
      itemStyle: { color: series.protocol === 'Other' ? '#64748b' : protocolColor(series.protocol) },
      barMaxWidth: 22,
    })),
  };
}
