import type { EChartsOption } from 'echarts';
import type { ProtocolTimeline } from '../api/types';
import { THEME_COLORS } from '../theme/prefs';
import type { ThemeName } from '../theme/prefs';
import { protocolColor } from './protocol';
import { timelineLabels } from './traffic';

export type ProtocolMetric = 'bytes' | 'packets';

export function buildProtocolOption(
  data: ProtocolTimeline | undefined,
  metric: ProtocolMetric,
  logScale: boolean,
  theme: ThemeName = 'dark',
): EChartsOption {
  if (!data || data.bucket_count === 0 || data.series.length === 0) return {};
  const colors = THEME_COLORS[theme];
  const labels = timelineLabels(data.start_ts, data.bucket_ns, data.bucket_count);
  return {
    grid: { left: 64, right: 16, top: 34, bottom: 36 },
    tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
    legend: { top: 0, textStyle: { color: colors.textSecondary }, type: 'scroll' },
    xAxis: {
      type: 'category',
      data: labels,
      axisLabel: { color: colors.textSecondary, hideOverlap: true },
      axisLine: { lineStyle: { color: colors.border } },
    },
    yAxis: {
      type: logScale ? 'log' : 'value',
      axisLabel: { color: colors.textSecondary },
      splitLine: { lineStyle: { color: colors.borderSubtle } },
    },
    series: data.series.map((series) => ({
      name: series.protocol,
      type: 'bar' as const,
      ...(logScale ? {} : { stack: 'total' }),
      data: series[metric],
      itemStyle: {
        color: series.protocol === 'Other' ? colors.neutral : protocolColor(series.protocol, theme),
      },
      barMaxWidth: 22,
    })),
  };
}
