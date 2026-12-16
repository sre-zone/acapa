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
import { formatBytes, formatCount } from '../../../lib/format';
import { protocolColor } from '../../../lib/protocol';
import { formatTCPFlags } from '../../../lib/tcp';
import { timelineLabels } from '../../../lib/traffic';

type Metric = 'bytes' | 'packets';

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
  let body;
  if (loading) {
    body = (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  } else if (error) {
    body = <Alert type="error" showIcon message="加载图表失败" description={errorMessage(error)} />;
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

  const protocolOption = useMemo<EChartsOption>(() => {
    const data = protocolQuery.data;
    if (!data || data.bucket_count === 0) return {};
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
        stack: 'total',
        data: series[metric],
        itemStyle: { color: series.protocol === 'Other' ? '#64748b' : protocolColor(series.protocol) },
        barMaxWidth: 22,
      })),
    };
  }, [protocolQuery.data, metric, logScale]);

  const lengthsOption = useMemo<EChartsOption>(() => {
    const items = lengthsQuery.data?.items ?? [];
    return {
      grid: { left: 52, right: 16, top: 20, bottom: 36 },
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      xAxis: {
        type: 'category',
        data: items.map((item) => item.range),
        axisLabel: { color: '#8b949e' },
        axisLine: { lineStyle: { color: '#2a313a' } },
      },
      yAxis: { type: 'value', axisLabel: { color: '#8b949e' }, splitLine: { lineStyle: { color: '#21262d' } } },
      series: [
        {
          name: '包数',
          type: 'bar',
          data: items.map((item) => item.packets),
          itemStyle: { color: '#3b82f6' },
          barMaxWidth: 36,
        },
      ],
    };
  }, [lengthsQuery.data]);

  const eventsOption = useMemo<EChartsOption>(() => {
    const data = eventsQuery.data;
    if (!data || data.items.length === 0) return {};
    const labels = timelineLabels(data.start_ts, data.bucket_ns, data.items.length);
    const series: Array<{ key: keyof (typeof data.items)[number]; name: string; color: string }> = [
      { key: 'syn', name: 'SYN', color: '#60a5fa' },
      { key: 'fin', name: 'FIN', color: '#34d399' },
      { key: 'rst', name: 'RST', color: '#f87171' },
      { key: 'retrans', name: '重传', color: '#fbbf24' },
      { key: 'dup_ack', name: '重复 ACK', color: '#a78bfa' },
      { key: 'zero_window', name: '零窗口', color: '#fb923c' },
      { key: 'gap', name: '缺口', color: '#f472b6' },
    ];
    return {
      grid: { left: 48, right: 16, top: 34, bottom: 36 },
      tooltip: { trigger: 'axis' },
      legend: { top: 0, textStyle: { color: '#8b949e' }, type: 'scroll' },
      xAxis: {
        type: 'category',
        data: labels,
        axisLabel: { color: '#8b949e', hideOverlap: true },
        axisLine: { lineStyle: { color: '#2a313a' } },
      },
      yAxis: { type: 'value', axisLabel: { color: '#8b949e' }, splitLine: { lineStyle: { color: '#21262d' } } },
      series: series.map((item) => ({
        name: item.name,
        type: 'line' as const,
        showSymbol: false,
        data: data.items.map((bucket) => bucket[item.key]),
        lineStyle: { color: item.color },
        itemStyle: { color: item.color },
      })),
    };
  }, [eventsQuery.data]);

  const flagsOption = useMemo<EChartsOption>(() => {
    const items = (flagsQuery.data?.items ?? []).slice(0, 12);
    return {
      grid: { left: 130, right: 24, top: 12, bottom: 28 },
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      xAxis: { type: 'value', axisLabel: { color: '#8b949e' }, splitLine: { lineStyle: { color: '#21262d' } } },
      yAxis: {
        type: 'category',
        inverse: true,
        data: items.map((item) => formatTCPFlags(item.flags)),
        axisLabel: { color: '#c9d1d9' },
        axisLine: { lineStyle: { color: '#2a313a' } },
      },
      series: [
        {
          name: '包数',
          type: 'bar',
          data: items.map((item) => item.packets),
          itemStyle: { color: '#a78bfa' },
          barMaxWidth: 20,
        },
      ],
    };
  }, [flagsQuery.data]);

  const servicesOption = useMemo<EChartsOption>(() => {
    const items = servicesQuery.data?.items ?? [];
    return {
      grid: { left: 138, right: 24, top: 12, bottom: 28 },
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      xAxis: { type: 'value', axisLabel: { color: '#8b949e' }, splitLine: { lineStyle: { color: '#21262d' } } },
      yAxis: {
        type: 'category',
        inverse: true,
        data: items.map((item) => `${item.transport}/${item.port}${item.service ? ` ${item.service}` : ''}`),
        axisLabel: { color: '#c9d1d9' },
        axisLine: { lineStyle: { color: '#2a313a' } },
      },
      series: [
        {
          name: '字节数',
          type: 'bar',
          data: items.map((item) => item.bytes),
          itemStyle: { color: protocolColor(items[0]?.transport ?? 'TCP') },
          barMaxWidth: 20,
        },
      ],
    };
  }, [servicesQuery.data]);

  const protocolData = protocolQuery.data;
  const protocolEmpty = !protocolData || protocolData.series.length === 0;
  const eventsEmpty = !eventsQuery.data || eventsQuery.data.items.length === 0;
  const flagsItems = flagsQuery.data?.items ?? [];
  const serviceItems = servicesQuery.data?.items ?? [];
  const lengthsItems = lengthsQuery.data?.items ?? [];

  return (
    <div>
      <div className="chart-grid">
        <div className="chart-card-wide">
          <ChartFrame
            title="协议吞吐"
            extra={
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Segmented
                  size="small"
                  value={metric}
                  options={[
                    { label: '字节', value: 'bytes' },
                    { label: '包数', value: 'packets' },
                  ]}
                  onChange={(value) => setMetric(value as Metric)}
                />
                <Button size="small" type={logScale ? 'primary' : 'default'} onClick={() => setLogScale((value) => !value)}>
                  对数坐标
                </Button>
              </div>
            }
            loading={protocolQuery.isPending}
            error={protocolQuery.error}
            empty={protocolEmpty}
            emptyText="暂无协议吞吐数据"
          >
            <EChart option={protocolOption} height={300} />
          </ChartFrame>
        </div>
        <ChartFrame
          title="包长分布"
          loading={lengthsQuery.isPending}
          error={lengthsQuery.error}
          empty={lengthsItems.every((item) => item.packets === 0)}
          emptyText="暂无包长数据"
        >
          <EChart option={lengthsOption} height={260} />
        </ChartFrame>
        <ChartFrame
          title="TCP 事件"
          loading={eventsQuery.isPending}
          error={eventsQuery.error}
          empty={eventsEmpty}
          emptyText="暂无 TCP 事件"
        >
          <EChart option={eventsOption} height={280} />
        </ChartFrame>
        <ChartFrame
          title="TCP 标志分布"
          loading={flagsQuery.isPending}
          error={flagsQuery.error}
          empty={flagsItems.length === 0}
          emptyText="暂无 TCP 标志数据"
        >
          <EChart option={flagsOption} height={280} />
        </ChartFrame>
        <ChartFrame
          title="TOP 服务端口"
          loading={servicesQuery.isPending}
          error={servicesQuery.error}
          empty={serviceItems.length === 0}
          emptyText="暂无服务端口数据"
        >
          <EChart option={servicesOption} height={280} />
        </ChartFrame>
      </div>
      <div className="page-subtitle">
        图表按整份抓包统计；包长单位为字节，服务端口按传输层/端口聚合（共 {formatCount(lengthsItems.reduce((sum, item) => sum + item.packets, 0))} 包，
        最大桶 {formatBytes(Math.max(0, ...lengthsItems.map((item) => item.bytes)))}）。
      </div>
    </div>
  );
}
