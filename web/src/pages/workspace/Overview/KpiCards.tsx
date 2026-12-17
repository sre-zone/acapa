import type { Capture, EndpointStats, ProtocolStat } from '../../../api/types';
import { formatBytes, formatCount, formatDuration, formatThroughput } from '../../../lib/format';
import { useI18n } from '../../../i18n';

export function KpiCards({
  capture,
  endpoints,
  protocols,
}: {
  capture: Capture;
  endpoints: EndpointStats | undefined;
  protocols: ProtocolStat[];
}) {
  const { t } = useI18n();
  const cards = [
    { label: t('overview.kpi.packets'), value: formatCount(capture.packet_count) },
    { label: t('overview.kpi.bytes'), value: formatBytes(capture.total_bytes) },
    { label: t('overview.kpi.duration'), value: formatDuration(capture.duration_s) },
    { label: t('overview.kpi.avgThroughput'), value: formatThroughput(capture.total_bytes, capture.duration_s) },
    { label: t('overview.kpi.ipEndpoints'), value: endpoints ? formatCount(endpoints.total) : '—' },
    { label: t('overview.kpi.protocols'), value: formatCount(protocols.length) },
  ];
  return (
    <div className="kpi-grid">
      {cards.map((card) => (
        <div className="kpi-card" key={card.label}>
          <div className="kpi-label">{card.label}</div>
          <div className="kpi-value">{card.value}</div>
        </div>
      ))}
    </div>
  );
}
