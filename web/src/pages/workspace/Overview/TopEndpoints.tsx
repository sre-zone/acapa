import { Card, Empty, Spin } from 'antd';
import type { EndpointStats as EndpointStatsData } from '../../../api/types';
import { formatBytes, formatCount, ratioPercent } from '../../../lib/format';

export function TopEndpoints({ data, loading }: { data: EndpointStatsData | undefined; loading: boolean }) {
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
    body = <Empty description="暂无端点数据" />;
  } else {
    body = (
      <div>
        <div className="top-list-row endpoint header">
          <span>地址</span>
          <span className="num">包数</span>
          <span className="num">字节数</span>
          <span>收发拆分（↑ 发送 / ↓ 接收）</span>
          <span>比例</span>
        </div>
        {items.map((item) => (
          <div className="top-list-row endpoint" key={item.ip}>
            <span className="ellipsis mono" title={item.ip}>
              {item.ip}
            </span>
            <span className="num mono">{formatCount(item.packets)}</span>
            <span className="num mono">{formatBytes(item.bytes)}</span>
            <span className="ellipsis mono" title="发送 / 接收">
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

  const totalText = data ? `（共 ${formatCount(data.total)} 个地址）` : '';
  return <Card title={`TOP 端点${totalText}`}>{body}</Card>;
}
