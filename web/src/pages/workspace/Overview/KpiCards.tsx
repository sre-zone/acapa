import type { Capture, EndpointStats, ProtocolStat } from '../../../api/types';
import { formatBytes, formatCount, formatDuration, formatThroughput } from '../../../lib/format';

export function KpiCards({
  capture,
  endpoints,
  protocols,
}: {
  capture: Capture;
  endpoints: EndpointStats | undefined;
  protocols: ProtocolStat[];
}) {
  const cards = [
    { label: '数据包', value: formatCount(capture.packet_count) },
    { label: '字节', value: formatBytes(capture.total_bytes) },
    { label: '时长', value: formatDuration(capture.duration_s) },
    { label: '平均吞吐', value: formatThroughput(capture.total_bytes, capture.duration_s) },
    { label: 'IP 端点数', value: endpoints ? formatCount(endpoints.total) : '—' },
    { label: '协议数', value: formatCount(protocols.length) },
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
