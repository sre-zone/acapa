import { useState } from 'react';
import { Alert, Card, Empty, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { getDNSReport } from '../../../api/app';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, DNSTransaction } from '../../../api/types';
import { dnsTransactionFilter } from '../../../lib/app';
import { formatCount } from '../../../lib/format';

function statusTag(tx: DNSTransaction) {
  if (tx.responded) return <Tag color="success">匹配</Tag>;
  if (tx.query_seq > 0) return <Tag color="warning">未响应</Tag>;
  return <Tag color="blue">孤立响应</Tag>;
}

function rcodeTag(rcode: string) {
  if (!rcode) return '—';
  const color = rcode === 'NXDOMAIN' || rcode === 'SERVFAIL' ? 'error' : rcode === 'NOERROR' ? 'success' : 'default';
  return <Tag color={color} style={{ marginInlineEnd: 0 }}>{rcode}</Tag>;
}

export default function AppDNS() {
  const capture = useOutletContext<Capture>();
  const navigate = useNavigate();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const query = useQuery({
    queryKey: ['app', 'dns', capture.id, page, pageSize],
    queryFn: () => getDNSReport(capture.id, { limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });

  const columns: TableProps<DNSTransaction>['columns'] = [
    {
      title: 'ID',
      key: 'id',
      width: 80,
      render: (_, tx) => <span className="mono">0x{tx.id.toString(16).padStart(4, '0')}</span>,
    },
    { title: '客户端', key: 'client', width: 140, ellipsis: true, render: (_, tx) => <span className="mono">{tx.client_ip || '—'}</span> },
    { title: '服务器', key: 'server', width: 140, ellipsis: true, render: (_, tx) => <span className="mono">{tx.server_ip || '—'}</span> },
    { title: '域名', key: 'qname', ellipsis: true, render: (_, tx) => <span className="mono">{tx.qname || '—'}</span> },
    { title: '类型', key: 'qtype', width: 70, render: (_, tx) => <span className="mono">{tx.qtype || '—'}</span> },
    { title: '响应', key: 'rcode', width: 110, render: (_, tx) => rcodeTag(tx.rcode) },
    {
      title: '延迟',
      key: 'latency',
      width: 100,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.responded ? `${tx.latency_ms.toFixed(1)} ms` : '—'}</span>,
    },
    { title: '回答', key: 'answers', ellipsis: true, render: (_, tx) => <span className="mono">{tx.answers.length > 0 ? tx.answers.join('; ') : '—'}</span> },
    { title: '结果', key: 'status', width: 90, render: (_, tx) => statusTag(tx) },
  ];

  const staleErrorAlert = query.isError && query.data && (
    <Alert
      type="error"
      showIcon
      message="加载 DNS 分析失败"
      description={errorMessage(query.error)}
      style={{ marginBottom: 12 }}
    />
  );

  let body;
  if (query.isPending && !query.data) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (query.isError && !query.data) {
    body = <Alert type="error" showIcon message="加载 DNS 分析失败" description={errorMessage(query.error)} />;
  } else if (!query.data || query.data.total === 0) {
    body = (
      <>
        {staleErrorAlert}
        <Empty description="暂无 DNS 事务数据" />
      </>
    );
  } else {
    const summary = query.data.summary;
    body = (
      <>
        {staleErrorAlert}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">查询</div><div className="kpi-value mono">{formatCount(summary.queries)}</div></div>
          <div className="kpi-card"><div className="kpi-label">响应</div><div className="kpi-value mono">{formatCount(summary.responses)}</div></div>
          <div className="kpi-card"><div className="kpi-label">匹配</div><div className="kpi-value mono">{formatCount(summary.matched)}</div></div>
          <div className="kpi-card"><div className="kpi-label">NXDOMAIN</div><div className="kpi-value mono">{formatCount(summary.nxdomain)}</div></div>
          <div className="kpi-card"><div className="kpi-label">SERVFAIL</div><div className="kpi-value mono">{formatCount(summary.servfail)}</div></div>
          <div className="kpi-card"><div className="kpi-label">未响应</div><div className="kpi-value mono">{formatCount(summary.unanswered)}</div></div>
          <div className="kpi-card"><div className="kpi-label">孤立响应</div><div className="kpi-value mono">{formatCount(summary.orphans)}</div></div>
          <div className="kpi-card"><div className="kpi-label">平均延迟</div><div className="kpi-value mono">{summary.matched > 0 ? `${summary.avg_latency_ms.toFixed(1)} ms` : '—'}</div></div>
        </div>
        <Table<DNSTransaction>
          rowKey={(tx) => `${tx.client_ip}-${tx.query_seq}-${tx.response_seq}-${tx.id}`}
          size="small"
          className="packet-table"
          columns={columns}
          dataSource={query.data.items}
          loading={query.isFetching}
          onRow={(tx) => ({
            onClick: () =>
              navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: dnsTransactionFilter(tx) }).toString()}`),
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
          scroll={{ x: 1100 }}
        />
      </>
    );
  }

  return (
    <Card title="DNS 分析" extra={<span className="page-subtitle">查询/响应按 ID 与端点配对；点击行查看相关数据包</span>}>
      {body}
    </Card>
  );
}
