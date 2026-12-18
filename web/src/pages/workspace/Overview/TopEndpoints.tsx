import { Card, Empty, Spin } from 'antd';
import type { EndpointStats as EndpointStatsData } from '../../../api/types';
import { formatBytes, formatCount, ratioPercent } from '../../../lib/format';
import { useI18n } from '../../../i18n';

export function TopEndpoints({ data, loading }: { data: EndpointStatsData | undefined; loading: boolean }) {
  const { t } = useI18n();
  const items = data?.items ?? [];
  const maxBytes = items.reduce((max, item) => Math.max(max, item.bytes), 0);

  let body;
  if (loading && items.length === 0) {
    body = (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  } else if (items.length === 0) {
    body = <Empty description={t('overview.endpoints.empty')} />;
  } else {
    body = (
      <div className="top-list-scroll">
        <div className="top-list-row endpoint header">
          <span>{t('overview.endpoints.colAddress')}</span>
          <span className="num">{t('common.packets')}</span>
          <span className="num">{t('common.bytes')}</span>
          <span>{t('overview.endpoints.colSplit')}</span>
          <span>{t('common.share')}</span>
        </div>
        {items.map((item) => (
          <div className="top-list-row endpoint" key={item.ip}>
            <span className="ellipsis mono" title={item.ip}>
              {item.ip}
            </span>
            <span className="num mono">{formatCount(item.packets)}</span>
            <span className="num mono">{formatBytes(item.bytes)}</span>
            <span className="ellipsis mono" title={t('overview.endpoints.titleSplit')}>
              ↑ {formatCount(item.packets_tx)} / {formatBytes(item.bytes_tx)} · ↓ {formatCount(item.packets_rx)} /{' '}
              {formatBytes(item.bytes_rx)}
            </span>
            <span className="ratio-bar" title={`${ratioPercent(item.bytes, maxBytes).toFixed(1)}%`}>
              <span className="ratio-fill" style={{ width: `${ratioPercent(item.bytes, maxBytes)}%` }} />
            </span>
          </div>
        ))}
      </div>
    );
  }

  const totalText = data ? t('overview.endpoints.total', { count: formatCount(data.total) }) : '';
  return <Card title={`${t('overview.endpoints.title')}${totalText}`}>{body}</Card>;
}
