import { useMemo, useState } from 'react';
import { Card, Empty, Segmented, Spin } from 'antd';
import type { EChartsOption } from 'echarts';
import type { TimelineBucket } from '../../../api/types';
import { EChart } from '../../../components/EChart';
import { formatAxisTime, rfc3339ToNs } from '../../../lib/time';
import { useI18n } from '../../../i18n';
import { useTheme } from '../../../theme';
import { THEME_COLORS } from '../../../theme/prefs';

type Mode = 'packets' | 'bytes';

export function TrafficTimeline({ items, loading }: { items: TimelineBucket[]; loading: boolean }) {
  const { t } = useI18n();
  const { theme } = useTheme();
  const colors = THEME_COLORS[theme];
  const [mode, setMode] = useState<Mode>('packets');

  const option = useMemo<EChartsOption>(() => {
    const labels = items.map((bucket) => {
      if (!bucket.ts) return '';
      try {
        return formatAxisTime(rfc3339ToNs(bucket.ts));
      } catch {
        return '';
      }
    });
    const values = items.map((bucket) => (mode === 'packets' ? bucket.packets : bucket.bytes));
    return {
      grid: { left: 64, right: 16, top: 20, bottom: 32 },
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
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
      series: [
        {
          name: mode === 'packets' ? t('overview.timeline.seriesPackets') : t('overview.timeline.seriesBytes'),
          type: 'bar',
          data: values,
          itemStyle: { color: colors.accent },
          barMaxWidth: 18,
        },
      ],
    };
  }, [items, mode, t, theme, colors]);

  let body;
  if (loading && items.length === 0) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (items.length === 0) {
    body = <Empty description={t('overview.timeline.empty')} />;
  } else {
    body = <EChart option={option} height={260} />;
  }

  return (
    <Card
      title={t('overview.timeline.title')}
      extra={
        <Segmented
          size="small"
          value={mode}
          options={[
            { label: t('overview.mode.byPackets'), value: 'packets' },
            { label: t('overview.mode.byBytes'), value: 'bytes' },
          ]}
          onChange={(value) => setMode(value as Mode)}
        />
      }
    >
      {body}
    </Card>
  );
}
