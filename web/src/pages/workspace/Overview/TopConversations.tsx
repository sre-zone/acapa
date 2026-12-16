import { Card, Empty, Spin, Tag } from 'antd';
import type { ConversationStat } from '../../../api/types';
import { formatBytes, formatCount, ratioPercent } from '../../../lib/format';
import { protocolColor } from '../../../lib/protocol';

export function TopConversations({ items, loading }: { items: ConversationStat[]; loading: boolean }) {
  const maxBytes = items.reduce((max, item) => Math.max(max, item.bytes), 0);

  let body;
  if (loading && items.length === 0) {
    body = (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  } else if (items.length === 0) {
    body = <Empty description="暂无会话数据" />;
  } else {
    body = (
      <div>
        <div className="top-list-row header">
          <span>端点 A</span>
          <span>端点 B</span>
          <span>传输层</span>
          <span className="num">包数</span>
          <span className="num">字节数</span>
          <span>比例</span>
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
              <Tag color={protocolColor(item.transport)} style={{ marginInlineEnd: 0 }}>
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

  return <Card title="TOP 会话">{body}</Card>;
}
