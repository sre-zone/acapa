import { useState } from 'react';
import { Alert, Card, Empty, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { getHTTPReport } from '../../../api/app';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, HTTPTransaction } from '../../../api/types';
import { httpTransactionFilter } from '../../../lib/app';
import { formatBytes, formatCount } from '../../../lib/format';
import { useI18n } from '../../../i18n';
import HTTP2Card from './HTTP2Card';

function codeTag(code: number) {
  if (!code) return '—';
  const color = code >= 500 ? 'error' : code >= 400 ? 'warning' : code >= 300 ? 'blue' : 'success';
  return <Tag color={color} style={{ marginInlineEnd: 0 }}>{code}</Tag>;
}

function endpoint(ip: string, port: number | null): string {
  if (!ip) return '—';
  return port === null ? ip : `${ip}:${port}`;
}

export default function AppHTTP() {
  const capture = useOutletContext<Capture>();
  const { t } = useI18n();
  const navigate = useNavigate();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const query = useQuery({
    queryKey: ['app', 'http', capture.id, page, pageSize],
    queryFn: () => getHTTPReport(capture.id, { limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });

  const statusTag = (tx: HTTPTransaction) => {
    if (tx.responded) return <Tag color="success">{t('app.status.matched')}</Tag>;
    if (tx.request_seq > 0) return <Tag color="warning">{t('app.status.incomplete')}</Tag>;
    return <Tag color="magenta">{t('app.status.orphan')}</Tag>;
  };

  const columns: TableProps<HTTPTransaction>['columns'] = [
    {
      title: t('app.col.seq'),
      key: 'seq',
      width: 80,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.request_seq || tx.response_seq}</span>,
    },
    { title: t('app.col.client'), key: 'client', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.client_ip, tx.client_port)}</span> },
    { title: t('app.col.server'), key: 'server', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.server_ip, tx.server_port)}</span> },
    {
      title: t('app.http.col.transport'),
      key: 'transport',
      width: 90,
      render: (_, tx) => (tx.encrypted ? <Tag color="blue">TLS</Tag> : <Tag>HTTP</Tag>),
    },
    { title: t('app.http.col.method'), key: 'method', width: 80, render: (_, tx) => <span className="mono">{tx.method || '—'}</span> },
    { title: 'Host', key: 'host', width: 160, ellipsis: true, render: (_, tx) => <span className="mono">{tx.host || '—'}</span> },
    { title: 'URI', key: 'uri', ellipsis: true, render: (_, tx) => <span className="mono">{tx.uri || '—'}</span> },
    { title: t('app.http.col.status'), key: 'status', width: 80, render: (_, tx) => codeTag(tx.status_code) },
    {
      title: t('app.http.col.duration'),
      key: 'duration',
      width: 100,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.responded ? `${tx.duration_ms.toFixed(1)} ms` : '—'}</span>,
    },
    {
      title: t('app.http.col.body'),
      key: 'body',
      width: 100,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.responded ? formatBytes(tx.response_body_len) : '—'}</span>,
    },
    { title: t('app.http.col.preview'), key: 'preview', ellipsis: true, render: (_, tx) => <span className="mono">{tx.response_preview || '—'}</span> },
    { title: 'User-Agent', key: 'ua', ellipsis: true, render: (_, tx) => <span className="mono">{tx.user_agent || '—'}</span> },
    { title: t('app.col.result'), key: 'state', width: 90, render: (_, tx) => statusTag(tx) },
  ];

  const staleErrorAlert = query.isError && query.data && (
    <Alert
      type="error"
      showIcon
      message={t('app.http.loadError')}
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
    body = <Alert type="error" showIcon message={t('app.http.loadError')} description={errorMessage(query.error)} />;
  } else if (!query.data || query.data.total === 0) {
    body = (
      <>
        {staleErrorAlert}
        <Empty description={t('app.http.empty')} />
      </>
    );
  } else {
    const summary = query.data.summary;
    body = (
      <>
        {staleErrorAlert}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">{t('app.http.kpi.requests')}</div><div className="kpi-value mono">{formatCount(summary.requests)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.http.kpi.responses')}</div><div className="kpi-value mono">{formatCount(summary.responses)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.http.kpi.matched')}</div><div className="kpi-value mono">{formatCount(summary.matched)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.http.kpi.incomplete')}</div><div className="kpi-value mono">{formatCount(summary.incomplete)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.http.kpi.orphans')}</div><div className="kpi-value mono">{formatCount(summary.orphans)}</div></div>
          <div className="kpi-card"><div className="kpi-label">4xx</div><div className="kpi-value mono">{formatCount(summary.status_4xx)}</div></div>
          <div className="kpi-card"><div className="kpi-label">5xx</div><div className="kpi-value mono">{formatCount(summary.status_5xx)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.http.kpi.avgDuration')}</div><div className="kpi-value mono">{summary.matched > 0 ? `${summary.avg_duration_ms.toFixed(1)} ms` : '—'}</div></div>
        </div>
        <Table<HTTPTransaction>
          rowKey={(tx) => `${tx.client_ip}-${tx.client_port}-${tx.request_seq}-${tx.response_seq}`}
          size="small"
          className="packet-table"
          columns={columns}
          dataSource={query.data.items}
          loading={query.isFetching}
          onRow={(tx) => ({
            onClick: () =>
              navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: httpTransactionFilter(tx) }).toString()}`),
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
          scroll={{ x: 1550 }}
        />
      </>
    );
  }

  return (
    <>
      <Card title={t('app.http.title')} extra={<span className="page-subtitle">{t('app.http.subtitle')}</span>}>
        {body}
      </Card>
      <HTTP2Card capture={capture} />
    </>
  );
}
