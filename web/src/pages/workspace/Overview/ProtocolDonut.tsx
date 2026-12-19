import { useMemo, useState } from 'react';
import { Card, Empty, Segmented, Spin } from 'antd';
import type { EChartsOption } from 'echarts';
import type { ProtocolStat } from '../../../api/types';
import { EChart } from '../../../components/EChart';
import { formatCount, formatPercent } from '../../../lib/format';
import { protocolColor } from '../../../lib/protocol';
import { useI18n } from '../../../i18n';
import { useTheme } from '../../../theme';
import { THEME_COLORS } from '../../../theme/prefs';

type Mode = 'bytes' | 'packets';

export function ProtocolDonut({ items, loading }: { items: ProtocolStat[]; loading: boolean }) {
  const { t } = useI18n();
  const { theme } = useTheme();
  const colors = THEME_COLORS[theme];
  const [mode, setMode] = useState<Mode>('bytes');
  const valueOf = (item: ProtocolStat) => (mode === 'bytes' ? item.bytes : item.packets);
  const total = items.reduce((sum, item) => sum + valueOf(item), 0);

  const option = useMemo<EChartsOption>(
    () => ({
      tooltip: { trigger: 'item' },
      series: [
        {
          type: 'pie',
          radius: ['58%', '82%'],
          center: ['50%', '50%'],
          avoidLabelOverlap: true,
          label: { show: false },
          itemStyle: { borderColor: colors.container, borderWidth: 1 },
          data: items.map((item) => ({
            name: item.name,
            value: valueOf(item),
            itemStyle: { color: protocolColor(item.name, theme) },
          })),
        },
      ],
    }),
    [items, mode, theme, colors],
  );

  let body;
  if (loading && items.length === 0) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (items.length === 0) {
    body = <Empty description={t('overview.protocols.empty')} />;
  } else {
    body = (
      <div className="donut-layout">
        <div className="donut-chart">
          <EChart option={option} height={240} />
        </div>
        <div className="donut-legend">
          {items.map((item) => (
            <div className="legend-row" key={item.name}>
              <span className="legend-dot" style={{ background: protocolColor(item.name, theme) }} />
              <span className="legend-name">{item.name}</span>
              <span className="legend-value">{formatCount(valueOf(item))}</span>
              <span className="legend-percent">{formatPercent(valueOf(item), total)}</span>
            </div>
          ))}
        </div>
      </div>
    );
  }

  return (
    <Card
      title={t('overview.protocols.title')}
      extra={
        <Segmented
          size="small"
          value={mode}
          options={[
            { label: t('overview.mode.byBytes'), value: 'bytes' },
            { label: t('overview.mode.byPackets'), value: 'packets' },
          ]}
          onChange={(value) => setMode(value as Mode)}
        />
      }
    >
      {body}
    </Card>
  );
}
