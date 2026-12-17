import { useState } from 'react';
import { Alert, Card, Empty, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { getCredentialReport } from '../../../api/app';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, CredentialInfo } from '../../../api/types';
import { credentialFilter } from '../../../lib/app';
import { formatCount } from '../../../lib/format';

const SOURCE_LABELS: Record<string, { label: string; color: string }> = {
  http_basic: { label: 'HTTP Basic', color: 'blue' },
  http_bearer: { label: 'HTTP Bearer', color: 'purple' },
  http_cookie: { label: 'HTTP Cookie', color: 'cyan' },
  http_set_cookie: { label: 'HTTP Set-Cookie', color: 'geekblue' },
  http_form: { label: 'HTTP 表单', color: 'gold' },
  ftp: { label: 'FTP', color: 'orange' },
};

function sourceTag(source: string) {
  const item = SOURCE_LABELS[source];
  return <Tag color={item?.color}>{item?.label ?? (source || '—')}</Tag>;
}

function endpoint(ip: string, port: number | null): string {
  if (!ip) return '—';
  return port === null ? ip : `${ip}:${port}`;
}

export default function AppCredentials() {
  const capture = useOutletContext<Capture>();
  const navigate = useNavigate();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const query = useQuery({
    queryKey: ['app', 'credentials', capture.id, page, pageSize],
    queryFn: () => getCredentialReport(capture.id, { limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });

  const columns: TableProps<CredentialInfo>['columns'] = [
    { title: '序号', key: 'seq', width: 70, align: 'right', render: (_, tx) => <span className="mono">{tx.seq}</span> },
    { title: '来源', key: 'source', width: 140, render: (_, tx) => sourceTag(tx.source) },
    {
      title: '客户端',
      key: 'client',
      width: 170,
      ellipsis: true,
      render: (_, tx) =>
        tx.source === 'http_set_cookie'
          ? <span className="mono">{endpoint(tx.dst_ip, tx.dst_port)}</span>
          : <span className="mono">{endpoint(tx.src_ip, tx.src_port)}</span>,
    },
    {
      title: '服务器',
      key: 'server',
      width: 170,
      ellipsis: true,
      render: (_, tx) =>
        tx.source === 'http_set_cookie'
          ? <span className="mono">{endpoint(tx.src_ip, tx.src_port)}</span>
          : <span className="mono">{endpoint(tx.dst_ip, tx.dst_port)}</span>,
    },
    { title: '用户名', key: 'username', width: 140, ellipsis: true, render: (_, tx) => <span className="mono">{tx.username || '—'}</span> },
    { title: '密码', key: 'password', width: 160, ellipsis: true, render: (_, tx) => <span className="mono">{tx.password || '—'}</span> },
    { title: '令牌', key: 'token', ellipsis: true, render: (_, tx) => <span className="mono" title={tx.token}>{tx.token || '—'}</span> },
    { title: '详情', key: 'detail', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{tx.detail || '—'}</span> },
  ];

  const staleErrorAlert = query.isError && query.data && (
    <Alert
      type="error"
      showIcon
      message="加载明文凭据失败"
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
    body = <Alert type="error" showIcon message="加载明文凭据失败" description={errorMessage(query.error)} />;
  } else if (!query.data || query.data.total === 0) {
    body = (
      <>
        {staleErrorAlert}
        <Empty description="暂无明文凭据数据" />
      </>
    );
  } else {
    body = (
      <>
        {staleErrorAlert}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">凭据总数</div><div className="kpi-value mono">{formatCount(query.data.total)}</div></div>
          <div className="kpi-card"><div className="kpi-label">含密码</div><div className="kpi-value mono">{formatCount(query.data.with_password)}</div></div>
          <div className="kpi-card"><div className="kpi-label">含令牌</div><div className="kpi-value mono">{formatCount(query.data.with_token)}</div></div>
        </div>
        <Table<CredentialInfo>
          rowKey={(tx) => `${tx.seq}-${tx.source}-${tx.username}-${tx.token}`}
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
          scroll={{ x: 1250 }}
        />
      </>
    );
  }

  return (
    <Card title="明文凭据" extra={<span className="page-subtitle">从 HTTP 与 FTP 单包载荷提取；点击行查看相关数据包</span>}>
      {body}
    </Card>
  );
}
