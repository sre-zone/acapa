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
import { useI18n } from '../../../i18n';

function rcodeTag(rcode: string) {
  if (!rcode) return '—';
  const color = rcode === 'NXDOMAIN' || rcode === 'SERVFAIL' ? 'error' : rcode === 'NOERROR' ? 'success' : 'default';
  return <Tag color={color} style={{ marginInlineEnd: 0 }}>{rcode}</Tag>;
}

export default function AppDNS() {
  const capture = useOutletContext<Capture>();
  const { t } = useI18n();
  const navigate = useNavigate();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const query = useQuery({
    queryKey: ['app', 'dns', capture.id, page, pageSize],
    queryFn: () => getDNSReport(capture.id, { limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });

  const statusTag = (tx: DNSTransaction) => {
    if (tx.responded) return <Tag color="success">{t('app.status.matched')}</Tag>;
    if (tx.query_seq > 0) return <Tag color="warning">{t('app.status.unanswered')}</Tag>;
    return <Tag color="blue">{t('app.status.orphan')}</Tag>;
  };

  const columns: TableProps<DNSTransaction>['columns'] = [
    {
      title: 'ID',
      key: 'id',
      width: 80,
      render: (_, tx) => <span className="mono">0x{tx.id.toString(16).padStart(4, '0')}</span>,
    },
    { title: t('app.col.client'), key: 'client', width: 140, ellipsis: true, render: (_, tx) => <span className="mono">{tx.client_ip || '—'}</span> },
    { title: t('app.col.server'), key: 'server', width: 140, ellipsis: true, render: (_, tx) => <span className="mono">{tx.server_ip || '—'}</span> },
    { title: t('app.dns.col.domain'), key: 'qname', ellipsis: true, render: (_, tx) => <span className="mono">{tx.qname || '—'}</span> },
    { title: t('app.dns.col.type'), key: 'qtype', width: 70, render: (_, tx) => <span className="mono">{tx.qtype || '—'}</span> },
    { title: t('app.dns.col.response'), key: 'rcode', width: 110, render: (_, tx) => rcodeTag(tx.rcode) },
    {
      title: t('app.dns.col.latency'),
      key: 'latency',
      width: 100,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.responded ? `${tx.latency_ms.toFixed(1)} ms` : '—'}</span>,
    },
    { title: t('app.dns.col.answers'), key: 'answers', ellipsis: true, render: (_, tx) => <span className="mono">{tx.answers.length > 0 ? tx.answers.join('; ') : '—'}</span> },
    { title: t('app.col.result'), key: 'status', width: 90, render: (_, tx) => statusTag(tx) },
  ];

  const staleErrorAlert = query.isError && query.data && (
    <Alert
      type="error"
      showIcon
      message={t('app.dns.loadError')}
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
    body = <Alert type="error" showIcon message={t('app.dns.loadError')} description={errorMessage(query.error)} />;
  } else if (!query.data || query.data.total === 0) {
    body = (
      <>
        {staleErrorAlert}
        <Empty description={t('app.dns.empty')} />
      </>
    );
  } else {
    const summary = query.data.summary;
    body = (
      <>
        {staleErrorAlert}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">{t('app.dns.kpi.queries')}</div><div className="kpi-value mono">{formatCount(summary.queries)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.dns.kpi.responses')}</div><div className="kpi-value mono">{formatCount(summary.responses)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.dns.kpi.matched')}</div><div className="kpi-value mono">{formatCount(summary.matched)}</div></div>
          <div className="kpi-card"><div className="kpi-label">NXDOMAIN</div><div className="kpi-value mono">{formatCount(summary.nxdomain)}</div></div>
          <div className="kpi-card"><div className="kpi-label">SERVFAIL</div><div className="kpi-value mono">{formatCount(summary.servfail)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.dns.kpi.unanswered')}</div><div className="kpi-value mono">{formatCount(summary.unanswered)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.dns.kpi.orphans')}</div><div className="kpi-value mono">{formatCount(summary.orphans)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.dns.kpi.avgLatency')}</div><div className="kpi-value mono">{summary.matched > 0 ? `${summary.avg_latency_ms.toFixed(1)} ms` : '—'}</div></div>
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
          scroll={{ x: 1100 }}
        />
      </>
    );
  }

  return (
    <Card title={t('app.dns.title')} extra={<span className="page-subtitle">{t('app.dns.subtitle')}</span>}>
      {body}
    </Card>
  );
}
