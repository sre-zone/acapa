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
import { useI18n } from '../../../i18n';
import { useTheme } from '../../../theme';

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
  const { t } = useI18n();
  const text = decodeFlowStreamText(encoded);
  return (
    <div style={{ marginBottom: 12 }}>
      {label && <div className="page-subtitle mono" style={{ marginBottom: 4 }}>{label}</div>}
      <div
        className="mono"
        style={{
          whiteSpace: 'pre-wrap',
          wordBreak: 'break-all',
          background: 'var(--bg-layout)',
          border: '1px solid var(--border)',
          borderRadius: 6,
          padding: 12,
          minHeight: 48,
        }}
      >
        {text || t('flows.noPayload')}
      </div>
      <div className="page-subtitle" style={{ marginTop: 4 }}>{formatBytes(bytes)}</div>
    </div>
  );
}

export default function Flows() {
  const capture = useOutletContext<Capture>();
  const { t } = useI18n();
  const { theme } = useTheme();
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
      title: t('common.transport'),
      key: 'transport',
      width: 90,
      render: (_, item) => (
        <Tag color={protocolColor(item.transport, theme)} style={{ marginInlineEnd: 0 }}>
          {item.transport}
        </Tag>
      ),
    },
    { title: t('common.endpointA'), key: 'a', width: 170, ellipsis: true, render: (_, item) => <span className="mono">{endpoint(item.a_ip, item.a_port)}</span> },
    { title: t('common.endpointB'), key: 'b', width: 170, ellipsis: true, render: (_, item) => <span className="mono">{endpoint(item.b_ip, item.b_port)}</span> },
    { title: t('common.service'), key: 'service', width: 90, render: (_, item) => <span className="mono">{item.service || '—'}</span> },
    { title: t('common.state'), key: 'state', width: 130, render: (_, item) => stateTag(item.state) },
    {
      title: t('common.packets'),
      key: 'packets',
      width: 90,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('packets'),
      render: (_, item) => <span className="mono">{formatCount(item.packets)}</span>,
    },
    {
      title: t('common.bytes'),
      key: 'bytes',
      width: 100,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('bytes'),
      render: (_, item) => <span className="mono">{formatBytes(item.bytes)}</span>,
    },
    {
      title: t('common.retrans'),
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
      title: t('common.duration'),
      key: 'duration',
      width: 100,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('duration'),
      render: (_, item) => <span className="mono">{item.duration_s > 0 ? formatDuration(item.duration_s) : '—'}</span>,
    },
    {
      title: t('common.startTime'),
      key: 'start',
      width: 165,
      sorter: true,
      sortOrder: sortOrderFor('start'),
      render: (_, item) => <span className="mono">{item.first_ts ? formatLocalDateTime(item.first_ts) : '—'}</span>,
    },
    {
      title: t('common.operation'),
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
          {t('flows.follow')}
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
    <Alert type="error" showIcon message={t('flows.loadError')} description={errorMessage(query.error)} style={{ marginBottom: 12 }} />
  );

  let body;
  if (query.isPending && !query.data) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (query.isError && !query.data) {
    body = <Alert type="error" showIcon message={t('flows.loadError')} description={errorMessage(query.error)} />;
  } else {
    const hasFlows = !!query.data && query.data.total > 0;
    const summary = query.data?.summary;
    body = (
      <>
        {staleErrorAlert}
        {hasFlows && summary && (
          <div className="kpi-grid">
            <div className="kpi-card"><div className="kpi-label">{t('flows.kpi.total')}</div><div className="kpi-value mono">{formatCount(summary.flows)}</div></div>
            <div className="kpi-card"><div className="kpi-label">{t('flows.kpi.tcp')}</div><div className="kpi-value mono">{formatCount(summary.tcp)}</div></div>
            <div className="kpi-card"><div className="kpi-label">{t('flows.kpi.udp')}</div><div className="kpi-value mono">{formatCount(summary.udp)}</div></div>
            <div className="kpi-card"><div className="kpi-label">{t('flows.kpi.established')}</div><div className="kpi-value mono">{formatCount(summary.established)}</div></div>
            <div className="kpi-card"><div className="kpi-label">{t('flows.kpi.retrans')}</div><div className="kpi-value mono">{formatCount(summary.retrans)}</div></div>
            <div className="kpi-card"><div className="kpi-label">{t('flows.kpi.avgRtt')}</div><div className="kpi-value mono">{summary.avg_rtt_ms > 0 ? `${summary.avg_rtt_ms.toFixed(1)} ms` : '—'}</div></div>
          </div>
        )}
        <Tabs
          activeKey={transport}
          onChange={(key) => {
            setTransport(key as FlowTransport);
            setPage(1);
          }}
          items={[
            { key: 'all', label: t('flows.tab.all') },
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
              showTotal: (total) => t('common.total', { total: formatCount(total) }),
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
          <Empty description={t('flows.empty')} />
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
    streamBody = <Alert type="error" showIcon message={t('flows.streamLoadError')} description={errorMessage(streamQuery.error)} />;
  } else if (!streamQuery.data) {
    streamBody = <Empty description={t('flows.streamEmpty')} />;
  } else {
    const stream = streamQuery.data;
    const aToB = decodeFlowStreamText(stream.a_to_b);
    const bToA = decodeFlowStreamText(stream.b_to_a);
    streamBody = (
      <>
        {streamQuery.isError && (
          <Alert type="error" showIcon message={t('flows.streamLoadError')} description={errorMessage(streamQuery.error)} style={{ marginBottom: 12 }} />
        )}
        {stream.truncated && (
          <Alert type="warning" showIcon message={t('flows.truncated')} style={{ marginBottom: 12 }} />
        )}
        <Tabs
          activeKey={streamTab}
          onChange={setStreamTab}
          items={[
            {
              key: 'both',
              label: t('flows.tab.both'),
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
              label: t('flows.tab.aToB'),
              children: <StreamPane encoded={stream.a_to_b} bytes={stream.a_to_b_bytes} />,
            },
            {
              key: 'b_to_a',
              label: t('flows.tab.bToA'),
              children: <StreamPane encoded={stream.b_to_a} bytes={stream.b_to_a_bytes} />,
            },
          ]}
        />
        <div className="page-subtitle" style={{ marginTop: 8 }}>
          A→B {formatBytes(stream.a_to_b_bytes)} · B→A {formatBytes(stream.b_to_a_bytes)}
          {aToB || bToA ? '' : ` · ${t('flows.noTextPayload')}`}
        </div>
      </>
    );
  }

  return (
    <Card title={t('flows.title')} extra={<span className="page-subtitle">{t('flows.subtitle')}</span>}>
      {body}
      <Drawer
        open={streamFlow !== null}
        onClose={() => setStreamFlow(null)}
        width={720}
        title={streamFlow ? t('flows.followTitle', { a: endpoint(streamFlow.a_ip, streamFlow.a_port), b: endpoint(streamFlow.b_ip, streamFlow.b_port) }) : t('flows.follow')}
        destroyOnHidden
      >
        {streamBody}
      </Drawer>
    </Card>
  );
}
