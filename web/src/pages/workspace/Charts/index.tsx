import { useMemo, useState } from 'react';
import { Alert, Button, Card, Empty, Segmented, Spin } from 'antd';
import type { EChartsOption } from 'echarts';
import { useQuery } from '@tanstack/react-query';
import { useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import {
  getLengthHistogram,
  getProtocolTimeline,
  getTCPEvents,
  getTCPFlagStats,
  getTrafficServices,
} from '../../../api/traffic';
import type { Capture } from '../../../api/types';
import { EChart } from '../../../components/EChart';
import { buildProtocolOption } from '../../../lib/charts';
import { formatBytes, formatCount } from '../../../lib/format';
import { paletteColor, protocolColor } from '../../../lib/protocol';
import { formatTCPFlags } from '../../../lib/tcp';
import { timelineLabels } from '../../../lib/traffic';
import { useI18n } from '../../../i18n';
import { useTheme } from '../../../theme';
import { THEME_COLORS } from '../../../theme/prefs';

type Metric = 'bytes' | 'packets';

const EVENT_FIELDS = ['syn', 'fin', 'rst', 'retrans', 'dup_ack', 'zero_window', 'gap'] as const;

function ChartFrame({
  title,
  extra,
  loading,
  error,
  empty,
  emptyText,
  children,
}: {
  title: string;
  extra?: React.ReactNode;
  loading: boolean;
  error: unknown;
  empty: boolean;
  emptyText: string;
  children: React.ReactNode;
}) {
  const { t } = useI18n();
  let body;
  if (loading) {
    body = (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  } else if (error) {
    body = <Alert type="error" showIcon message={t('charts.loadError')} description={errorMessage(error)} />;
  } else if (empty) {
    body = <Empty description={emptyText} />;
  } else {
    body = children;
  }
  return (
    <Card title={title} extra={extra}>
      {body}
    </Card>
  );
}

export default function Charts() {
  const capture = useOutletContext<Capture>();
  const { t } = useI18n();
  const { theme } = useTheme();
  const colors = THEME_COLORS[theme];
  const interval = isActiveStatus(capture.status) ? 1000 : false;
  const [metric, setMetric] = useState<Metric>('bytes');
  const [logScale, setLogScale] = useState(false);

  const protocolQuery = useQuery({
    queryKey: ['stats', 'protocol-timeline', capture.id],
    queryFn: () => getProtocolTimeline(capture.id, 120, 8),
    refetchInterval: interval,
  });
  const lengthsQuery = useQuery({
    queryKey: ['stats', 'lengths', capture.id],
    queryFn: () => getLengthHistogram(capture.id),
    refetchInterval: interval,
  });
  const eventsQuery = useQuery({
    queryKey: ['stats', 'tcp-events', capture.id],
    queryFn: () => getTCPEvents(capture.id, 120),
    refetchInterval: interval,
  });
  const flagsQuery = useQuery({
    queryKey: ['stats', 'tcp-flags', capture.id],
    queryFn: () => getTCPFlagStats(capture.id),
    refetchInterval: interval,
  });
  const servicesQuery = useQuery({
    queryKey: ['traffic', 'services', capture.id, 12],
    queryFn: () => getTrafficServices(capture.id, 12),
    refetchInterval: interval,
  });

  const protocolOption = useMemo<EChartsOption>(
    () => buildProtocolOption(protocolQuery.data, metric, logScale, theme),
    [protocolQuery.data, metric, logScale, theme],
  );

  const lengthsOption = useMemo<EChartsOption>(() => {
    const items = lengthsQuery.data?.items ?? [];
    return {
      grid: { left: 52, right: 16, top: 20, bottom: 36 },
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      xAxis: {
        type: 'category',
        data: items.map((item) => item.range),
        axisLabel: { color: colors.textSecondary },
        axisLine: { lineStyle: { color: colors.border } },
      },
      yAxis: {
        type: 'value',
        axisLabel: { color: colors.textSecondary },
        splitLine: { lineStyle: { color: colors.borderSubtle } },
      },
      series: [
        {
          name: t('charts.series.packets'),
          type: 'bar',
          data: items.map((item) => item.packets),
          itemStyle: { color: colors.accent },
          barMaxWidth: 36,
        },
      ],
    };
  }, [lengthsQuery.data, t, theme, colors]);

  const eventsOption = useMemo<EChartsOption>(() => {
    const data = eventsQuery.data;
    if (!data || data.items.length === 0) return {};
    if (!data.items.some((bucket) => EVENT_FIELDS.some((key) => bucket[key] !== 0))) return {};
    const labels = timelineLabels(data.start_ts, data.bucket_ns, data.items.length);
    const series: Array<{ key: keyof (typeof data.items)[number]; name: string; color: string }> = [
      { key: 'syn', name: 'SYN', color: paletteColor(0, theme) },
      { key: 'fin', name: 'FIN', color: paletteColor(1, theme) },
      { key: 'rst', name: 'RST', color: paletteColor(5, theme) },
      { key: 'retrans', name: t('charts.event.retrans'), color: paletteColor(2, theme) },
      { key: 'dup_ack', name: t('charts.event.dupAck'), color: paletteColor(4, theme) },
      { key: 'zero_window', name: t('charts.event.zeroWindow'), color: paletteColor(7, theme) },
      { key: 'gap', name: t('charts.event.gap'), color: paletteColor(3, theme) },
    ];
    return {
      grid: { left: 48, right: 16, top: 34, bottom: 36 },
      tooltip: { trigger: 'axis' },
      legend: { top: 0, textStyle: { color: colors.textSecondary }, type: 'scroll' },
      xAxis: {
        type: 'category',
        data: labels,
        axisLabel: { color: colors.textSecondary, hideOverlap: true },
        axisLine: { lineStyle: { color: colors.border } },
      },
      yAxis: {
        type: 'value',
        axisLabel: { color: colors.textSecondary },
        splitLine: { lineStyle: { color: colors.borderSubtle } },
      },
      series: series.map((item) => ({
        name: item.name,
        type: 'line' as const,
        showSymbol: false,
        data: data.items.map((bucket) => bucket[item.key]),
        lineStyle: { color: item.color },
        itemStyle: { color: item.color },
      })),
    };
  }, [eventsQuery.data, t, theme]);

  const flagsOption = useMemo<EChartsOption>(() => {
    const items = (flagsQuery.data?.items ?? []).slice(0, 12);
    return {
      grid: { left: 130, right: 24, top: 12, bottom: 28 },
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      xAxis: {
        type: 'value',
        axisLabel: { color: colors.textSecondary },
        splitLine: { lineStyle: { color: colors.borderSubtle } },
      },
      yAxis: {
        type: 'category',
        inverse: true,
        data: items.map((item) => formatTCPFlags(item.flags)),
        axisLabel: { color: colors.text },
        axisLine: { lineStyle: { color: colors.border } },
      },
      series: [
        {
          name: t('charts.series.packets'),
          type: 'bar',
          data: items.map((item) => item.packets),
          itemStyle: { color: paletteColor(4, theme) },
          barMaxWidth: 20,
        },
      ],
    };
  }, [flagsQuery.data, t, theme, colors]);

  const servicesOption = useMemo<EChartsOption>(() => {
    const items = servicesQuery.data?.items ?? [];
    return {
      grid: { left: 138, right: 24, top: 12, bottom: 28 },
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      xAxis: {
        type: 'value',
        axisLabel: { color: colors.textSecondary },
        splitLine: { lineStyle: { color: colors.borderSubtle } },
      },
      yAxis: {
        type: 'category',
        inverse: true,
        data: items.map((item) => `${item.transport}/${item.port}${item.service ? ` ${item.service}` : ''}`),
        axisLabel: { color: colors.text },
        axisLine: { lineStyle: { color: colors.border } },
      },
      series: [
        {
          name: t('charts.series.bytes'),
          type: 'bar',
          data: items.map((item) => ({
            value: item.bytes,
            itemStyle: { color: protocolColor(item.transport, theme) },
          })),
          barMaxWidth: 20,
        },
      ],
    };
  }, [servicesQuery.data, t, theme, colors]);

  const protocolData = protocolQuery.data;
  const protocolEmpty = !protocolData || protocolData.series.length === 0;
  const eventsEmpty =
    !eventsQuery.data ||
    !eventsQuery.data.items.some((bucket) => EVENT_FIELDS.some((key) => bucket[key] !== 0));
  const flagsItems = flagsQuery.data?.items ?? [];
  const serviceItems = servicesQuery.data?.items ?? [];
  const lengthsItems = lengthsQuery.data?.items ?? [];

  return (
    <div>
      <div className="chart-grid">
        <div className="chart-card-wide">
          <ChartFrame
            title={t('charts.protocol.title')}
            extra={
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Segmented
                  size="small"
                  value={metric}
                  options={[
                    { label: t('charts.protocol.bytes'), value: 'bytes' },
                    { label: t('charts.protocol.packets'), value: 'packets' },
                  ]}
                  onChange={(value) => setMetric(value as Metric)}
                />
                <Button size="small" type={logScale ? 'primary' : 'default'} onClick={() => setLogScale((value) => !value)}>
                  {t('charts.protocol.logScale')}
                </Button>
              </div>
            }
            loading={protocolQuery.isPending}
            error={protocolQuery.error}
            empty={protocolEmpty}
            emptyText={t('charts.protocol.empty')}
          >
            <EChart option={protocolOption} height={300} />
          </ChartFrame>
        </div>
        <ChartFrame
          title={t('charts.length.title')}
          loading={lengthsQuery.isPending}
          error={lengthsQuery.error}
          empty={lengthsItems.every((item) => item.packets === 0)}
          emptyText={t('charts.length.empty')}
        >
          <EChart option={lengthsOption} height={260} />
        </ChartFrame>
        <ChartFrame
          title={t('charts.events.title')}
          loading={eventsQuery.isPending}
          error={eventsQuery.error}
          empty={eventsEmpty}
          emptyText={t('charts.events.empty')}
        >
          <EChart option={eventsOption} height={280} />
        </ChartFrame>
        <ChartFrame
          title={t('charts.flags.title')}
          loading={flagsQuery.isPending}
          error={flagsQuery.error}
          empty={flagsItems.length === 0}
          emptyText={t('charts.flags.empty')}
        >
          <EChart option={flagsOption} height={280} />
        </ChartFrame>
        <ChartFrame
          title={t('charts.services.title')}
          loading={servicesQuery.isPending}
          error={servicesQuery.error}
          empty={serviceItems.length === 0}
          emptyText={t('charts.services.empty')}
        >
          <EChart option={servicesOption} height={280} />
        </ChartFrame>
      </div>
      <div className="page-subtitle">
        {t('charts.footnote', {
          packets: formatCount(lengthsItems.reduce((sum, item) => sum + item.packets, 0)),
          maxBytes: formatBytes(Math.max(0, ...lengthsItems.map((item) => item.bytes))),
        })}
      </div>
    </div>
  );
}
