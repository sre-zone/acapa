import { useState } from 'react';
import { Alert, Card, Empty, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { errorMessage } from '../../../api/client';
import { getHTTP2Report } from '../../../api/app';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, HTTP2Transaction } from '../../../api/types';
import { formatBytes, formatCount } from '../../../lib/format';
import { useI18n } from '../../../i18n';

function codeTag(code: number) {
  if (!code) return '—';
  const color = code >= 500 ? 'error' : code >= 400 ? 'warning' : code >= 300 ? 'blue' : 'success';
  return <Tag color={color} style={{ marginInlineEnd: 0 }}>{code}</Tag>;
}

function endpoint(ip: string, port: number | null): string {
  if (!ip) return '—';
  return port === null ? ip : `${ip}:${port}`;
}

function transactionPreview(tx: HTTP2Transaction): string {
  return [tx.request_preview, tx.response_preview].filter(Boolean).join(' → ');
}

export default function HTTP2Card({ capture }: { capture: Capture }) {
  const { t } = useI18n();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const query = useQuery({
    queryKey: ['app', 'http2', capture.id, page, pageSize],
    queryFn: () => getHTTP2Report(capture.id, { limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
    placeholderData: keepPreviousData,
  });

  const statusTag = (tx: HTTP2Transaction) => {
    if (tx.responded) return <Tag color="success">{t('app.status.matched')}</Tag>;
    return <Tag color="warning">{t('app.status.incomplete')}</Tag>;
  };

  const columns: TableProps<HTTP2Transaction>['columns'] = [
    {
      title: t('app.http2.col.stream'),
      key: 'stream',
      width: 80,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.stream_id}</span>,
    },
    { title: t('app.col.client'), key: 'client', width: 160, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.client_ip, tx.client_port)}</span> },
    { title: t('app.col.server'), key: 'server', width: 160, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.server_ip, tx.server_port)}</span> },
    {
      title: t('app.http2.col.transport'),
      key: 'transport',
      width: 100,
      render: (_, tx) =>
        tx.encrypted ? <Tag color="blue">TLS</Tag> : <Tag color="default">h2c</Tag>,
    },
    { title: t('app.http.col.method'), key: 'method', width: 80, render: (_, tx) => <span className="mono">{tx.method || '—'}</span> },
    { title: t('app.http2.col.authority'), key: 'authority', width: 160, ellipsis: true, render: (_, tx) => <span className="mono">{tx.authority || '—'}</span> },
    { title: t('app.http2.col.path'), key: 'path', ellipsis: true, render: (_, tx) => <span className="mono">{tx.path || '—'}</span> },
    { title: t('app.http.col.status'), key: 'status', width: 80, render: (_, tx) => codeTag(tx.status_code) },
    {
      title: t('app.http2.col.requestBody'),
      key: 'requestBody',
      width: 110,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.request_body_len > 0 ? formatBytes(tx.request_body_len) : '—'}</span>,
    },
    {
      title: t('app.http2.col.responseBody'),
      key: 'responseBody',
      width: 110,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.responded && tx.response_body_len > 0 ? formatBytes(tx.response_body_len) : '—'}</span>,
    },
    { title: t('app.http2.col.contentType'), key: 'contentType', width: 140, ellipsis: true, render: (_, tx) => <span className="mono">{tx.content_type || '—'}</span> },
    { title: 'User-Agent', key: 'ua', ellipsis: true, render: (_, tx) => <span className="mono">{tx.user_agent || '—'}</span> },
    { title: t('app.http2.col.preview'), key: 'preview', ellipsis: true, render: (_, tx) => <span className="mono">{transactionPreview(tx) || '—'}</span> },
    { title: t('app.col.result'), key: 'state', width: 90, render: (_, tx) => statusTag(tx) },
  ];

  const staleErrorAlert = query.isError && query.data && (
    <Alert
      type="error"
      showIcon
      message={t('app.http2.loadError')}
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
    body = <Alert type="error" showIcon message={t('app.http2.loadError')} description={errorMessage(query.error)} />;
  } else if (!query.data || query.data.total === 0) {
    body = (
      <>
        {staleErrorAlert}
        <Empty description={t('app.http2.empty')} />
      </>
    );
  } else {
    const summary = query.data.summary;
    body = (
      <>
        {staleErrorAlert}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">{t('app.http2.kpi.total')}</div><div className="kpi-value mono">{formatCount(summary.total)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.http2.kpi.matched')}</div><div className="kpi-value mono">{formatCount(summary.matched)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.http2.kpi.incomplete')}</div><div className="kpi-value mono">{formatCount(summary.incomplete)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.http2.kpi.encrypted')}</div><div className="kpi-value mono">{formatCount(summary.encrypted)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.http2.kpi.plaintext')}</div><div className="kpi-value mono">{formatCount(summary.plaintext)}</div></div>
          <div className="kpi-card"><div className="kpi-label">4xx</div><div className="kpi-value mono">{formatCount(summary.status_4xx)}</div></div>
          <div className="kpi-card"><div className="kpi-label">5xx</div><div className="kpi-value mono">{formatCount(summary.status_5xx)}</div></div>
        </div>
        <Table<HTTP2Transaction>
          rowKey={(tx) => `${tx.client_ip}-${tx.client_port}-${tx.server_ip}-${tx.server_port}-${tx.stream_id}`}
          size="small"
          className="packet-table"
          columns={columns}
          dataSource={query.data.items}
          loading={query.isFetching}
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
          scroll={{ x: 1700 }}
        />
      </>
    );
  }

  return (
    <Card
      title={t('app.http2.title')}
      style={{ marginTop: 16 }}
      extra={<span className="page-subtitle">{t('app.http2.subtitle')}</span>}
    >
      {body}
    </Card>
  );
}
