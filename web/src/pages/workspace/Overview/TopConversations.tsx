import { Card, Empty, Spin, Tag } from 'antd';
import type { ConversationStat } from '../../../api/types';
import { formatBytes, formatCount, ratioPercent } from '../../../lib/format';
import { protocolColor } from '../../../lib/protocol';
import { useI18n } from '../../../i18n';
import { useTheme } from '../../../theme';

export function TopConversations({ items, loading }: { items: ConversationStat[]; loading: boolean }) {
  const { t } = useI18n();
  const { theme } = useTheme();
  const maxBytes = items.reduce((max, item) => Math.max(max, item.bytes), 0);

  let body;
  if (loading && items.length === 0) {
    body = (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  } else if (items.length === 0) {
    body = <Empty description={t('overview.conversations.empty')} />;
  } else {
    body = (
      <div className="top-list-scroll">
        <div className="top-list-row header">
          <span>{t('common.endpointA')}</span>
          <span>{t('common.endpointB')}</span>
          <span>{t('common.transport')}</span>
          <span className="num">{t('common.packets')}</span>
          <span className="num">{t('common.bytes')}</span>
          <span>{t('common.share')}</span>
        </div>
        {items.map((item) => (
          <div className="top-list-row" key={`${item.transport}-${item.a}-${item.b}`}>
            <span className="ellipsis mono" title={item.a}>
              {item.a}
            </span>
            <span className="ellipsis mono" title={item.b}>
              {item.b}
            </span>
            <span>
              <Tag color={protocolColor(item.transport, theme)} style={{ marginInlineEnd: 0 }}>
                {item.transport || '—'}
              </Tag>
            </span>
            <span className="num mono">{formatCount(item.packets)}</span>
            <span className="num mono">{formatBytes(item.bytes)}</span>
            <span className="ratio-bar" title={`${ratioPercent(item.bytes, maxBytes).toFixed(1)}%`}>
              <span className="ratio-fill" style={{ width: `${ratioPercent(item.bytes, maxBytes)}%` }} />
            </span>
          </div>
        ))}
      </div>
    );
  }

  return <Card title={t('overview.conversations.title')}>{body}</Card>;
}
