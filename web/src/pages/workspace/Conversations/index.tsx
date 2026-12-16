import { useState } from 'react';
import { Alert, Card, Empty, Spin, Table, Tabs, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import {
  getTrafficConversations,
  getTrafficEndpoints,
  getTrafficServices,
  type ConversationKind,
  type EndpointFamily,
  type TrafficOrder,
  type TrafficSort,
} from '../../../api/traffic';
import type { Capture, ServiceStat, TrafficConversation, TrafficEndpoint } from '../../../api/types';
import { formatBytes, formatCount, formatDuration, formatThroughput } from '../../../lib/format';
import { protocolColor } from '../../../lib/protocol';
import { formatLocalDateTime } from '../../../lib/time';
import { conversationFilter, endpointFilter, formatTableTotal, portFilter } from '../../../lib/traffic';

const CONVERSATION_TABS: Array<{ key: string; label: string; kind: ConversationKind }> = [
  { key: 'ipv4', label: 'IPv4 会话', kind: 'ipv4' },
  { key: 'ipv6', label: 'IPv6 会话', kind: 'ipv6' },
  { key: 'tcp', label: 'TCP 会话', kind: 'tcp' },
  { key: 'udp', label: 'UDP 会话', kind: 'udp' },
  { key: 'eth', label: '以太网会话', kind: 'eth' },
];

const ENDPOINT_TABS: Array<{ key: string; label: string; family: EndpointFamily }> = [
  { key: 'endpoints4', label: 'IPv4 端点', family: 'ipv4' },
  { key: 'endpoints6', label: 'IPv6 端点', family: 'ipv6' },
];

function PanelError({ error }: { error: unknown }) {
  return <Alert type="error" showIcon message="加载失败" description={errorMessage(error)} />;
}

function endpointLabel(item: TrafficConversation, side: 'a' | 'b'): string {
  const ip = item[side];
  const port = item[`${side}_port`];
  return port === null ? ip : `${ip}:${port}`;
}

function ConversationTable({ capture, kind }: { capture: Capture; kind: ConversationKind }) {
  const navigate = useNavigate();
  const [sort, setSort] = useState<TrafficSort>('bytes');
  const [order, setOrder] = useState<TrafficOrder>('desc');
  const query = useQuery({
    queryKey: ['traffic', 'conversations', capture.id, kind, sort, order],
    queryFn: () => getTrafficConversations(capture.id, { kind, sort, order, limit: 5000 }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const sortOrderFor = (key: TrafficSort) => (sort === key ? (order === 'asc' ? 'ascend' : 'descend') : null);
  const columns: TableProps<TrafficConversation>['columns'] = [
    {
      title: '端点 A',
      key: 'a',
      ellipsis: true,
      render: (_, item) => (
        <span className="mono" title={endpointLabel(item, 'a')}>
          {endpointLabel(item, 'a')}
        </span>
      ),
    },
    {
      title: '端点 B',
      key: 'b',
      ellipsis: true,
      render: (_, item) => (
        <span className="mono" title={endpointLabel(item, 'b')}>
          {endpointLabel(item, 'b')}
        </span>
      ),
    },
    {
      title: '传输层',
      key: 'transport',
      width: 90,
      render: (_, item) =>
        item.transport ? (
          <Tag color={protocolColor(item.transport)} style={{ marginInlineEnd: 0 }}>
            {item.transport}
          </Tag>
        ) : (
          '—'
        ),
    },
    {
      title: '包数',
      key: 'packets',
      width: 90,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('packets'),
      render: (_, item) => <span className="mono">{formatCount(item.packets)}</span>,
    },
    {
      title: '字节数',
      key: 'bytes',
      width: 100,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('bytes'),
      render: (_, item) => <span className="mono">{formatBytes(item.bytes)}</span>,
    },
    {
      title: 'A→B',
      key: 'bytes_ab',
      width: 100,
      align: 'right',
      render: (_, item) => <span className="mono">{formatBytes(item.bytes_ab)}</span>,
    },
    {
      title: 'B→A',
      key: 'bytes_ba',
      width: 100,
      align: 'right',
      render: (_, item) => <span className="mono">{formatBytes(item.bytes_ba)}</span>,
    },
    {
      title: '持续',
      key: 'duration',
      width: 100,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('duration'),
      render: (_, item) => <span className="mono">{item.duration_s > 0 ? formatDuration(item.duration_s) : '—'}</span>,
    },
    {
      title: '速率',
      key: 'rate',
      width: 100,
      align: 'right',
      render: (_, item) => (
        <span className="mono">{item.duration_s > 0 ? formatThroughput(item.bytes, item.duration_s) : '—'}</span>
      ),
    },
    {
      title: '开始时间',
      key: 'start',
      width: 170,
      sorter: true,
      sortOrder: sortOrderFor('start'),
      render: (_, item) => (
        <span className="mono">{item.first_ts ? formatLocalDateTime(item.first_ts) : '—'}</span>
      ),
    },
  ];

  const handleChange: TableProps<TrafficConversation>['onChange'] = (_pagination, _filters, sorter, extra) => {
    if (extra.action !== 'sort') return;
    const result = Array.isArray(sorter) ? sorter[0] : sorter;
    if (!result?.order) {
      setSort('bytes');
      setOrder('desc');
      return;
    }
    setSort(result.columnKey as TrafficSort);
    setOrder(result.order === 'ascend' ? 'asc' : 'desc');
  };

  if (query.isError) return <PanelError error={query.error} />;
  if (query.isPending && !query.data) {
    return (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  }
  const items = query.data?.items ?? [];
  if (items.length === 0) return <Empty description="暂无会话数据" />;
  return (
    <Table<TrafficConversation>
      rowKey={(item) => `${item.a}:${item.a_port}-${item.b}:${item.b_port}-${item.transport}`}
      size="small"
      className="packet-table"
      columns={columns}
      dataSource={items}
      loading={query.isFetching}
      onChange={handleChange}
      onRow={(item) => ({
        onClick: () =>
          navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: conversationFilter(kind, item) }).toString()}`),
        style: { cursor: 'pointer' },
      })}
      pagination={{
        pageSize: 50,
        showSizeChanger: true,
        pageSizeOptions: ['50', '100', '200'],
        showTotal: () => formatTableTotal(items.length, query.data?.total ?? items.length),
      }}
      scroll={{ x: 1150 }}
    />
  );
}

function EndpointTable({ capture, family }: { capture: Capture; family: EndpointFamily }) {
  const navigate = useNavigate();
  const [sort, setSort] = useState<'bytes' | 'packets'>('bytes');
  const [order, setOrder] = useState<TrafficOrder>('desc');
  const query = useQuery({
    queryKey: ['traffic', 'endpoints', capture.id, family, sort, order],
    queryFn: () => getTrafficEndpoints(capture.id, { family, sort, order, limit: 5000 }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const sortOrderFor = (key: 'bytes' | 'packets') => (sort === key ? (order === 'asc' ? 'ascend' : 'descend') : null);
  const columns: TableProps<TrafficEndpoint>['columns'] = [
    {
      title: 'IP 地址',
      key: 'ip',
      ellipsis: true,
      render: (_, item) => <span className="mono">{item.ip}</span>,
    },
    {
      title: '包数',
      key: 'packets',
      width: 100,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('packets'),
      render: (_, item) => <span className="mono">{formatCount(item.packets)}</span>,
    },
    {
      title: '字节数',
      key: 'bytes',
      width: 110,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('bytes'),
      render: (_, item) => <span className="mono">{formatBytes(item.bytes)}</span>,
    },
    {
      title: '发送包',
      key: 'packets_tx',
      width: 90,
      align: 'right',
      render: (_, item) => <span className="mono">{formatCount(item.packets_tx)}</span>,
    },
    {
      title: '发送字节',
      key: 'bytes_tx',
      width: 110,
      align: 'right',
      render: (_, item) => <span className="mono">{formatBytes(item.bytes_tx)}</span>,
    },
    {
      title: '接收包',
      key: 'packets_rx',
      width: 90,
      align: 'right',
      render: (_, item) => <span className="mono">{formatCount(item.packets_rx)}</span>,
    },
    {
      title: '接收字节',
      key: 'bytes_rx',
      width: 110,
      align: 'right',
      render: (_, item) => <span className="mono">{formatBytes(item.bytes_rx)}</span>,
    },
    {
      title: '首次时间',
      key: 'first',
      width: 170,
      render: (_, item) => (
        <span className="mono">{item.first_ts ? formatLocalDateTime(item.first_ts) : '—'}</span>
      ),
    },
    {
      title: '末次时间',
      key: 'last',
      width: 170,
      render: (_, item) => (
        <span className="mono">{item.last_ts ? formatLocalDateTime(item.last_ts) : '—'}</span>
      ),
    },
  ];

  const handleChange: TableProps<TrafficEndpoint>['onChange'] = (_pagination, _filters, sorter, extra) => {
    if (extra.action !== 'sort') return;
    const result = Array.isArray(sorter) ? sorter[0] : sorter;
    if (!result?.order) {
      setSort('bytes');
      setOrder('desc');
      return;
    }
    setSort(result.columnKey as 'bytes' | 'packets');
    setOrder(result.order === 'ascend' ? 'asc' : 'desc');
  };

  if (query.isError) return <PanelError error={query.error} />;
  if (query.isPending && !query.data) {
    return (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  }
  const items = query.data?.items ?? [];
  if (items.length === 0) return <Empty description="暂无端点数据" />;
  return (
    <Table<TrafficEndpoint>
      rowKey="ip"
      size="small"
      className="packet-table"
      columns={columns}
      dataSource={items}
      loading={query.isFetching}
      onChange={handleChange}
      onRow={(item) => ({
        onClick: () =>
          navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: endpointFilter(item.ip) }).toString()}`),
        style: { cursor: 'pointer' },
      })}
      pagination={{
        pageSize: 50,
        showSizeChanger: true,
        pageSizeOptions: ['50', '100', '200'],
        showTotal: () => formatTableTotal(items.length, query.data?.total ?? items.length),
      }}
      scroll={{ x: 1150 }}
    />
  );
}

function ServiceTable({ capture }: { capture: Capture }) {
  const navigate = useNavigate();
  const query = useQuery({
    queryKey: ['traffic', 'services', capture.id],
    queryFn: () => getTrafficServices(capture.id, 500),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const columns: TableProps<ServiceStat>['columns'] = [
    {
      title: '传输层',
      key: 'transport',
      width: 100,
      render: (_, item) => (
        <Tag color={protocolColor(item.transport)} style={{ marginInlineEnd: 0 }}>
          {item.transport}
        </Tag>
      ),
    },
    {
      title: '端口',
      key: 'port',
      width: 100,
      align: 'right',
      render: (_, item) => <span className="mono">{item.port}</span>,
    },
    {
      title: '服务',
      key: 'service',
      render: (_, item) => <span className="mono">{item.service || '—'}</span>,
    },
    {
      title: '包数',
      key: 'packets',
      width: 110,
      align: 'right',
      render: (_, item) => <span className="mono">{formatCount(item.packets)}</span>,
    },
    {
      title: '字节数',
      key: 'bytes',
      width: 120,
      align: 'right',
      render: (_, item) => <span className="mono">{formatBytes(item.bytes)}</span>,
    },
  ];
  if (query.isError) return <PanelError error={query.error} />;
  if (query.isPending && !query.data) {
    return (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  }
  const items = query.data?.items ?? [];
  if (items.length === 0) return <Empty description="暂无服务端口数据" />;
  return (
    <Table<ServiceStat>
      rowKey={(item) => `${item.transport}-${item.port}`}
      size="small"
      className="packet-table"
      columns={columns}
      dataSource={items}
      loading={query.isFetching}
      onRow={(item) => ({
        onClick: () =>
          navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: portFilter(item.transport, item.port) }).toString()}`),
        style: { cursor: 'pointer' },
      })}
      pagination={{
        pageSize: 50,
        showSizeChanger: true,
        pageSizeOptions: ['50', '100', '200'],
        showTotal: (total) => `共 ${formatCount(total)} 条`,
      }}
    />
  );
}

export default function Conversations() {
  const capture = useOutletContext<Capture>();
  const [tab, setTab] = useState('ipv4');
  const conversationTab = CONVERSATION_TABS.find((item) => item.key === tab);
  const endpointTab = ENDPOINT_TABS.find((item) => item.key === tab);
  let body;
  if (conversationTab) {
    body = <ConversationTable capture={capture} kind={conversationTab.kind} />;
  } else if (endpointTab) {
    body = <EndpointTable capture={capture} family={endpointTab.family} />;
  } else {
    body = <ServiceTable capture={capture} />;
  }
  return (
    <Card title="会话 / 端点">
      <Tabs
        activeKey={tab}
        onChange={setTab}
        items={[
          ...CONVERSATION_TABS.map((item) => ({ key: item.key, label: item.label })),
          ...ENDPOINT_TABS.map((item) => ({ key: item.key, label: item.label })),
          { key: 'ports', label: '服务端口' },
        ]}
      />
      {body}
    </Card>
  );
}
