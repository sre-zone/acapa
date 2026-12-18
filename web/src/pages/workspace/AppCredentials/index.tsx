import { useState } from 'react';
import { Alert, Card, Empty, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { getCredentialReport } from '../../../api/app';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, CredentialInfo } from '../../../api/types';
import { credentialFilter, credentialSourceLabel } from '../../../lib/app';
import { formatCount } from '../../../lib/format';
import { useI18n } from '../../../i18n';

const CREDENTIAL_SOURCE_COLORS: Record<string, string> = {
  http_basic: 'blue',
  http_bearer: 'purple',
  http_cookie: 'cyan',
  http_set_cookie: 'geekblue',
  http_form: 'gold',
  http_json: 'gold',
  http_digest: 'blue',
  http_auth: 'purple',
  http_api_key: 'volcano',
  http_param: 'cyan',
  token_jwt: 'magenta',
  token_accesskey: 'orange',
  sensitive_phone: 'lime',
  sensitive_idcard: 'green',
  telnet: 'geekblue',
  smtp: 'purple',
  pop3: 'cyan',
  imap: 'blue',
  irc: 'magenta',
  redis: 'volcano',
  snmp: 'orange',
  radius: 'gold',
  mqtt: 'green',
  ldap: 'geekblue',
  ftp: 'orange',
};

function endpoint(ip: string, port: number | null): string {
  if (!ip) return '—';
  return port === null ? ip : `${ip}:${port}`;
}

export default function AppCredentials() {
  const capture = useOutletContext<Capture>();
  const { t, lang } = useI18n();
  const navigate = useNavigate();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const query = useQuery({
    queryKey: ['app', 'credentials', capture.id, page, pageSize],
    queryFn: () => getCredentialReport(capture.id, { limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });

  const columns: TableProps<CredentialInfo>['columns'] = [
    { title: t('app.col.seq'), key: 'seq', width: 70, align: 'right', render: (_, tx) => <span className="mono">{tx.seq}</span> },
    {
      title: t('app.credentials.col.source'),
      key: 'source',
      width: 140,
      render: (_, tx) => (
        <>
          <Tag color={Object.hasOwn(CREDENTIAL_SOURCE_COLORS, tx.source) ? CREDENTIAL_SOURCE_COLORS[tx.source] : undefined}>
            {credentialSourceLabel(tx.source, lang)}
          </Tag>
          {tx.encrypted && <Tag color="blue">{t('app.tls.decrypt.status.decrypted')}</Tag>}
        </>
      ),
    },
    {
      title: t('app.col.client'),
      key: 'client',
      width: 170,
      ellipsis: true,
      render: (_, tx) =>
        tx.source === 'http_set_cookie'
          ? <span className="mono">{endpoint(tx.dst_ip, tx.dst_port)}</span>
          : <span className="mono">{endpoint(tx.src_ip, tx.src_port)}</span>,
    },
    {
      title: t('app.col.server'),
      key: 'server',
      width: 170,
      ellipsis: true,
      render: (_, tx) =>
        tx.source === 'http_set_cookie'
          ? <span className="mono">{endpoint(tx.src_ip, tx.src_port)}</span>
          : <span className="mono">{endpoint(tx.dst_ip, tx.dst_port)}</span>,
    },
    { title: t('app.credentials.col.username'), key: 'username', width: 140, ellipsis: true, render: (_, tx) => <span className="mono">{tx.username || '—'}</span> },
    { title: t('app.credentials.col.password'), key: 'password', width: 160, ellipsis: true, render: (_, tx) => <span className="mono">{tx.password || '—'}</span> },
    { title: t('app.credentials.col.token'), key: 'token', ellipsis: true, render: (_, tx) => <span className="mono" title={tx.token}>{tx.token || '—'}</span> },
    { title: t('app.credentials.col.detail'), key: 'detail', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{tx.detail || '—'}</span> },
  ];

  const staleErrorAlert = query.isError && query.data && (
    <Alert
      type="error"
      showIcon
      message={t('app.credentials.loadError')}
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
    body = <Alert type="error" showIcon message={t('app.credentials.loadError')} description={errorMessage(query.error)} />;
  } else if (!query.data || query.data.total === 0) {
    body = (
      <>
        {staleErrorAlert}
        <Empty description={t('app.credentials.empty')} />
      </>
    );
  } else {
    body = (
      <>
        {staleErrorAlert}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">{t('app.credentials.kpi.total')}</div><div className="kpi-value mono">{formatCount(query.data.total)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.credentials.kpi.withPassword')}</div><div className="kpi-value mono">{formatCount(query.data.with_password)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.credentials.kpi.withToken')}</div><div className="kpi-value mono">{formatCount(query.data.with_token)}</div></div>
        </div>
        <Table<CredentialInfo>
          rowKey={(tx) => `${tx.seq}-${tx.source}-${tx.username}-${tx.token}-${tx.detail}-${tx.password}-${tx.encrypted}`}
          size="small"
          className="packet-table"
          columns={columns}
          dataSource={query.data.items}
          loading={query.isFetching}
          onRow={(tx) => ({
            onClick: () =>
              navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: credentialFilter(tx) }).toString()}`),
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
          scroll={{ x: 1250 }}
        />
      </>
    );
  }

  return (
    <Card title={t('app.credentials.title')} extra={<span className="page-subtitle">{t('app.credentials.subtitle')}</span>}>
      {body}
    </Card>
  );
}
