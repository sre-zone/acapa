import { useState } from 'react';
import { Alert, Button, Card, Drawer, Empty, Spin, Table, Tabs, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { getFlowStream, getFlows, type FlowSort, type FlowTransport, type TrafficOrder } from '../../../api/traffic';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, Flow } from '../../../api/types';
import { decodeFlowStreamText, flowFilter } from '../../../lib/flows';
import { formatBytes, formatCount, formatDuration } from '../../../lib/format';
import { protocolColor } from '../../../lib/protocol';
import { formatLocalDateTime } from '../../../lib/time';

const STATE_COLORS: Record<string, string> = {
  ESTABLISHED: 'success',
  SYN_SENT: 'processing',
  SYN_RECV: 'processing',
  CLOSING: 'warning',
  CLOSED: 'default',
  RESET: 'error',
  UNKNOWN: 'default',
};

function endpoint(ip: string, port: number): string {
  return `${ip}:${port}`;
}

function stateTag(state: string) {
  if (!state) return '—';
  return <Tag color={STATE_COLORS[state] ?? 'default'} style={{ marginInlineEnd: 0 }}>{state}</Tag>;
}

function StreamPane({ label, encoded, bytes }: { label?: string; encoded: string; bytes: number }) {
  const text = decodeFlowStreamText(encoded);
  return (
    <div style={{ marginBottom: 12 }}>
      {label && <div className="page-subtitle mono" style={{ marginBottom: 4 }}>{label}</div>}
      <div
        className="mono"
        style={{
          whiteSpace: 'pre-wrap',
          wordBreak: 'break-all',
          background: '#0f1216',
          border: '1px solid #2a313a',
          borderRadius: 6,
          padding: 12,
          minHeight: 48,
        }}
      >
        {text || '（无载荷）'}
      </div>
      <div className="page-subtitle" style={{ marginTop: 4 }}>{formatBytes(bytes)}</div>
    </div>
  );
}

export default function Flows() {
  const capture = useOutletContext<Capture>();
  const navigate = useNavigate();
  const [transport, setTransport] = useState<FlowTransport>('all');
  const [sort, setSort] = useState<FlowSort>('bytes');
  const [order, setOrder] = useState<TrafficOrder>('desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const [streamFlow, setStreamFlow] = useState<Flow | null>(null);
  const [streamTab, setStreamTab] = useState('both');
  const polling = isActiveStatus(capture.status) ? 1000 : false;

  const query = useQuery({
    queryKey: ['traffic', 'flows', capture.id, transport, sort, order, page, pageSize],
    queryFn: () => getFlows(capture.id, { transport, sort, order, limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: polling,
  });

  const streamQuery = useQuery({
    queryKey: [
      'traffic',
      'flows',
      'stream',
      capture.id,
      streamFlow?.transport,
      streamFlow?.a_ip,
      streamFlow?.a_port,
      streamFlow?.b_ip,
      streamFlow?.b_port,
    ],
    queryFn: () =>
      getFlowStream(capture.id, {
        transport: (streamFlow?.transport.toLowerCase() ?? 'tcp') as 'tcp' | 'udp',
        a_ip: streamFlow?.a_ip ?? '',
        a_port: streamFlow?.a_port ?? 0,
        b_ip: streamFlow?.b_ip ?? '',
        b_port: streamFlow?.b_port ?? 0,
        direction: 'both',
      }),
    enabled: streamFlow !== null,
    refetchInterval: polling,
  });

  const sortOrderFor = (key: FlowSort) => (sort === key ? (order === 'asc' ? 'ascend' : 'descend') : null);

  const columns: TableProps<Flow>['columns'] = [
    {
      title: '传输层',
      key: 'transport',
      width: 90,
      render: (_, item) => (
        <Tag color={protocolColor(item.transport)} style={{ marginInlineEnd: 0 }}>
          {item.transport}
        </Tag>
      ),
    },
    { title: '端点 A', key: 'a', width: 170, ellipsis: true, render: (_, item) => <span className="mono">{endpoint(item.a_ip, item.a_port)}</span> },
    { title: '端点 B', key: 'b', width: 170, ellipsis: true, render: (_, item) => <span className="mono">{endpoint(item.b_ip, item.b_port)}</span> },
    { title: '服务', key: 'service', width: 90, render: (_, item) => <span className="mono">{item.service || '—'}</span> },
    { title: '状态', key: 'state', width: 130, render: (_, item) => stateTag(item.state) },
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
      title: '重传',
      key: 'retrans',
      width: 80,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('retrans'),
      render: (_, item) => <span className="mono">{formatCount(item.retrans)}</span>,
    },
    {
      title: 'RTT',
      key: 'rtt',
      width: 100,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('rtt'),
      render: (_, item) => <span className="mono">{item.rtt_ms !== null ? `${item.rtt_ms.toFixed(1)} ms` : '—'}</span>,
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
      title: '开始时间',
      key: 'start',
      width: 165,
      sorter: true,
      sortOrder: sortOrderFor('start'),
      render: (_, item) => <span className="mono">{item.first_ts ? formatLocalDateTime(item.first_ts) : '—'}</span>,
    },
    {
      title: '操作',
      key: 'stream',
      width: 100,
      fixed: 'right',
      render: (_, item) => (
        <Button
          size="small"
          onClick={(event) => {
            event.stopPropagation();
            setStreamTab('both');
            setStreamFlow(item);
          }}
        >
          追踪流
        </Button>
      ),
    },
  ];

  const handleTableChange: TableProps<Flow>['onChange'] = (_pagination, _filters, sorter, extra) => {
    if (extra.action !== 'sort') return;
    const result = Array.isArray(sorter) ? sorter[0] : sorter;
    if (!result?.order) {
      setSort('bytes');
      setOrder('desc');
      setPage(1);
      return;
    }
    setSort(result.columnKey as FlowSort);
    setOrder(result.order === 'ascend' ? 'asc' : 'desc');
    setPage(1);
  };

  const staleErrorAlert = query.isError && query.data && (
    <Alert type="error" showIcon message="加载流分析失败" description={errorMessage(query.error)} style={{ marginBottom: 12 }} />
  );

  let body;
  if (query.isPending && !query.data) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (query.isError && !query.data) {
    body = <Alert type="error" showIcon message="加载流分析失败" description={errorMessage(query.error)} />;
  } else {
    const hasFlows = !!query.data && query.data.total > 0;
    const summary = query.data?.summary;
    body = (
      <>
        {staleErrorAlert}
        {hasFlows && summary && (
          <div className="kpi-grid">
            <div className="kpi-card"><div className="kpi-label">流总数</div><div className="kpi-value mono">{formatCount(summary.flows)}</div></div>
            <div className="kpi-card"><div className="kpi-label">TCP 流</div><div className="kpi-value mono">{formatCount(summary.tcp)}</div></div>
            <div className="kpi-card"><div className="kpi-label">UDP 流</div><div className="kpi-value mono">{formatCount(summary.udp)}</div></div>
            <div className="kpi-card"><div className="kpi-label">已建立</div><div className="kpi-value mono">{formatCount(summary.established)}</div></div>
            <div className="kpi-card"><div className="kpi-label">重传包</div><div className="kpi-value mono">{formatCount(summary.retrans)}</div></div>
            <div className="kpi-card"><div className="kpi-label">平均 RTT</div><div className="kpi-value mono">{summary.avg_rtt_ms > 0 ? `${summary.avg_rtt_ms.toFixed(1)} ms` : '—'}</div></div>
          </div>
        )}
        <Tabs
          activeKey={transport}
          onChange={(key) => {
            setTransport(key as FlowTransport);
            setPage(1);
          }}
          items={[
            { key: 'all', label: '全部' },
            { key: 'tcp', label: 'TCP' },
            { key: 'udp', label: 'UDP' },
          ]}
        />
        {hasFlows && query.data ? (
          <Table<Flow>
            rowKey={(item) => `${item.transport}-${item.a_ip}-${item.a_port}-${item.b_ip}-${item.b_port}`}
            size="small"
            className="packet-table"
            columns={columns}
            dataSource={query.data.items}
            loading={query.isFetching}
            onChange={handleTableChange}
            onRow={(item) => ({
              onClick: () =>
                navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: flowFilter(item) }).toString()}`),
              style: { cursor: 'pointer' },
            })}
            pagination={{
              current: page,
              pageSize,
              total: query.data.total,
              showSizeChanger: true,
              pageSizeOptions: ['50', '100', '200'],
              showTotal: (total) => `共 ${formatCount(total)} 条`,
              onChange: (nextPage, nextSize) => {
                if (nextSize !== pageSize) {
                  setPage(1);
                  setPageSize(nextSize);
                } else {
                  setPage(nextPage);
                }
              },
            }}
            scroll={{ x: 1450 }}
          />
        ) : (
          <Empty description="暂无流数据" />
        )}
      </>
    );
  }

  let streamBody;
  if (streamQuery.isPending && !streamQuery.data) {
    streamBody = (
      <div style={{ textAlign: 'center', padding: 32 }}>
        <Spin />
      </div>
    );
  } else if (streamQuery.isError && !streamQuery.data) {
    streamBody = <Alert type="error" showIcon message="加载追踪流失败" description={errorMessage(streamQuery.error)} />;
  } else if (!streamQuery.data) {
    streamBody = <Empty description="暂无流载荷数据" />;
  } else {
    const stream = streamQuery.data;
    const aToB = decodeFlowStreamText(stream.a_to_b);
    const bToA = decodeFlowStreamText(stream.b_to_a);
    streamBody = (
      <>
        {streamQuery.isError && (
          <Alert type="error" showIcon message="加载追踪流失败" description={errorMessage(streamQuery.error)} style={{ marginBottom: 12 }} />
        )}
        {stream.truncated && (
          <Alert type="warning" showIcon message="流内容超过 2 MiB，已截断显示" style={{ marginBottom: 12 }} />
        )}
        <Tabs
          activeKey={streamTab}
          onChange={setStreamTab}
          items={[
            {
              key: 'both',
              label: '双方',
              children: (
                <>
                  <StreamPane
                    label={`${endpoint(stream.a_ip, stream.a_port)} → ${endpoint(stream.b_ip, stream.b_port)}`}
                    encoded={stream.a_to_b}
                    bytes={stream.a_to_b_bytes}
                  />
                  <StreamPane
                    label={`${endpoint(stream.b_ip, stream.b_port)} → ${endpoint(stream.a_ip, stream.a_port)}`}
                    encoded={stream.b_to_a}
                    bytes={stream.b_to_a_bytes}
                  />
                </>
              ),
            },
            {
              key: 'a_to_b',
              label: 'A → B',
              children: <StreamPane encoded={stream.a_to_b} bytes={stream.a_to_b_bytes} />,
            },
            {
              key: 'b_to_a',
              label: 'B → A',
              children: <StreamPane encoded={stream.b_to_a} bytes={stream.b_to_a_bytes} />,
            },
          ]}
        />
        <div className="page-subtitle" style={{ marginTop: 8 }}>
          A→B {formatBytes(stream.a_to_b_bytes)} · B→A {formatBytes(stream.b_to_a_bytes)}
          {aToB || bToA ? '' : ' · 无文本载荷'}
        </div>
      </>
    );
  }

  return (
    <Card title="TCP/UDP 流" extra={<span className="page-subtitle">流状态/RTT 基于单次解析的包元数据；点击行查看数据包，点击“追踪流”查看重组载荷</span>}>
      {body}
      <Drawer
        open={streamFlow !== null}
        onClose={() => setStreamFlow(null)}
        width={720}
        title={streamFlow ? `追踪流 ${endpoint(streamFlow.a_ip, streamFlow.a_port)} ↔ ${endpoint(streamFlow.b_ip, streamFlow.b_port)}` : '追踪流'}
        destroyOnHidden
      >
        {streamBody}
      </Drawer>
    </Card>
  );
}
