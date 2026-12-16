import { useState } from 'react';
import { Alert, Card, Empty, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { certificateDownloadURL, getCertificateReport, getTLSReport } from '../../../api/app';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, Certificate, TLSSession } from '../../../api/types';
import { tlsSessionFilter } from '../../../lib/app';
import { formatCount } from '../../../lib/format';
import { formatLocalDateTime } from '../../../lib/time';

function endpoint(ip: string, port: number | null): string {
  if (!ip) return '—';
  return port === null ? ip : `${ip}:${port}`;
}

function sessionState(tx: TLSSession) {
  if (tx.responded) return <Tag color="success">匹配</Tag>;
  if (tx.client_seq > 0) return <Tag color="warning">未完成</Tag>;
  return <Tag color="magenta">孤立响应</Tag>;
}

function shortDigest(sha: string): string {
  return sha.length > 16 ? `${sha.slice(0, 16)}…` : sha;
}

export default function AppTLS() {
  const capture = useOutletContext<Capture>();
  const navigate = useNavigate();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const [certPage, setCertPage] = useState(1);
  const [certPageSize, setCertPageSize] = useState(50);
  const polling = isActiveStatus(capture.status) ? 1000 : false;
  const tlsQuery = useQuery({
    queryKey: ['app', 'tls', capture.id, page, pageSize],
    queryFn: () => getTLSReport(capture.id, { limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: polling,
  });
  const certQuery = useQuery({
    queryKey: ['app', 'certs', capture.id, certPage, certPageSize],
    queryFn: () => getCertificateReport(capture.id, { limit: certPageSize, offset: (certPage - 1) * certPageSize }),
    refetchInterval: polling,
  });

  const sessionColumns: TableProps<TLSSession>['columns'] = [
    {
      title: '序号',
      key: 'seq',
      width: 80,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.client_seq || tx.server_seq}</span>,
    },
    { title: '客户端', key: 'client', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.client_ip, tx.client_port)}</span> },
    { title: '服务器', key: 'server', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.server_ip, tx.server_port)}</span> },
    { title: 'SNI', key: 'sni', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{tx.sni || '—'}</span> },
    { title: '版本', key: 'version', width: 90, render: (_, tx) => <span className="mono">{tx.version || '—'}</span> },
    { title: '密码套件', key: 'cipher', width: 100, render: (_, tx) => <span className="mono">{tx.cipher || '—'}</span> },
    { title: 'ALPN', key: 'alpn', width: 90, render: (_, tx) => <span className="mono">{tx.alpn || '—'}</span> },
    { title: 'JA3', key: 'ja3', width: 130, ellipsis: true, render: (_, tx) => <span className="mono" title={tx.ja3}>{tx.ja3 || '—'}</span> },
    { title: 'JA4', key: 'ja4', ellipsis: true, render: (_, tx) => <span className="mono" title={tx.ja4}>{tx.ja4 || '—'}</span> },
    { title: '结果', key: 'state', width: 90, render: (_, tx) => sessionState(tx) },
  ];

  const certColumns: TableProps<Certificate>['columns'] = [
    { title: '序号', key: 'seq', width: 70, align: 'right', render: (_, cert) => <span className="mono">{cert.seq}</span> },
    {
      title: 'Subject',
      key: 'subject',
      width: 180,
      ellipsis: true,
      render: (_, cert) => <span className="mono" title={cert.subject}>{cert.subject_cn || cert.subject || '—'}</span>,
    },
    {
      title: 'Issuer',
      key: 'issuer',
      width: 150,
      ellipsis: true,
      render: (_, cert) => <span className="mono" title={cert.issuer}>{cert.issuer_cn || cert.issuer || '—'}</span>,
    },
    { title: '序列号', key: 'serial', width: 100, ellipsis: true, render: (_, cert) => <span className="mono">{cert.serial || '—'}</span> },
    {
      title: '有效期',
      key: 'validity',
      width: 155,
      render: (_, cert) => (
        <span className="mono" title={`${cert.not_before ?? ''} ~ ${cert.not_after ?? ''}`}>
          {cert.not_before ? formatLocalDateTime(cert.not_before).slice(0, 10) : '—'} ~ {cert.not_after ? formatLocalDateTime(cert.not_after).slice(0, 10) : '—'}
        </span>
      ),
    },
    { title: '签名算法', key: 'sig', width: 120, render: (_, cert) => <span className="mono">{cert.signature_algorithm || '—'}</span> },
    {
      title: '公钥',
      key: 'key',
      width: 120,
      render: (_, cert) => (
        <span className="mono">
          {cert.public_key_algorithm ? `${cert.public_key_algorithm}${cert.key_bits ? ` ${cert.key_bits}` : ''}` : '—'}
        </span>
      ),
    },
    { title: 'SAN', key: 'san', ellipsis: true, render: (_, cert) => <span className="mono">{cert.sans.length > 0 ? cert.sans.join(', ') : '—'}</span> },
    { title: '自签', key: 'self', width: 70, render: (_, cert) => (cert.self_signed ? <Tag color="warning">自签</Tag> : '—') },
    {
      title: 'SHA-256',
      key: 'sha',
      width: 170,
      render: (_, cert) => <span className="mono" title={cert.sha256}>{shortDigest(cert.sha256)}</span>,
    },
    {
      title: '操作',
      key: 'download',
      width: 80,
      render: (_, cert) => (
        <a href={certificateDownloadURL(capture.id, cert.sha256)} download>
          下载
        </a>
      ),
    },
  ];

  let tlsBody;
  if (tlsQuery.isPending && !tlsQuery.data) {
    tlsBody = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (tlsQuery.isError && !tlsQuery.data) {
    tlsBody = <Alert type="error" showIcon message="加载 TLS 分析失败" description={errorMessage(tlsQuery.error)} />;
  } else if (!tlsQuery.data || tlsQuery.data.total === 0) {
    tlsBody = (
      <>
        {tlsQuery.isError && tlsQuery.data && (
          <Alert type="error" showIcon message="加载 TLS 分析失败" description={errorMessage(tlsQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Empty description="暂无 TLS 会话数据" />
      </>
    );
  } else {
    const summary = tlsQuery.data.summary;
    tlsBody = (
      <>
        {tlsQuery.isError && (
          <Alert type="error" showIcon message="加载 TLS 分析失败" description={errorMessage(tlsQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">ClientHello</div><div className="kpi-value mono">{formatCount(summary.client_hellos)}</div></div>
          <div className="kpi-card"><div className="kpi-label">ServerHello</div><div className="kpi-value mono">{formatCount(summary.server_hellos)}</div></div>
          <div className="kpi-card"><div className="kpi-label">匹配握手</div><div className="kpi-value mono">{formatCount(summary.matched)}</div></div>
          <div className="kpi-card"><div className="kpi-label">未完成</div><div className="kpi-value mono">{formatCount(summary.incomplete)}</div></div>
          <div className="kpi-card"><div className="kpi-label">孤立响应</div><div className="kpi-value mono">{formatCount(summary.orphans)}</div></div>
          <div className="kpi-card"><div className="kpi-label">唯一 SNI</div><div className="kpi-value mono">{formatCount(summary.unique_sni)}</div></div>
          <div className="kpi-card"><div className="kpi-label">旧版本握手</div><div className="kpi-value mono">{formatCount(summary.old_versions)}</div></div>
          <div className="kpi-card"><div className="kpi-label">证书总数</div><div className="kpi-value mono">{formatCount(certQuery.data?.total ?? 0)}</div></div>
          <div className="kpi-card"><div className="kpi-label">自签证书</div><div className="kpi-value mono">{formatCount(certQuery.data?.self_signed ?? 0)}</div></div>
        </div>
        <Table<TLSSession>
          rowKey={(tx) => `${tx.client_ip}-${tx.client_port}-${tx.client_seq}-${tx.server_seq}`}
          size="small"
          className="packet-table"
          columns={sessionColumns}
          dataSource={tlsQuery.data.items}
          loading={tlsQuery.isFetching}
          onRow={(tx) => ({
            onClick: () =>
              navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: tlsSessionFilter(tx) }).toString()}`),
            style: { cursor: 'pointer' },
          })}
          pagination={{
            current: page,
            pageSize,
            total: tlsQuery.data.total,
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
          scroll={{ x: 1300 }}
        />
      </>
    );
  }

  let certBody;
  if (certQuery.isPending && !certQuery.data) {
    certBody = (
      <div style={{ textAlign: 'center', padding: 32 }}>
        <Spin />
      </div>
    );
  } else if (certQuery.isError && !certQuery.data) {
    certBody = <Alert type="error" showIcon message="加载证书失败" description={errorMessage(certQuery.error)} />;
  } else if (!certQuery.data || certQuery.data.total === 0) {
    certBody = (
      <>
        {certQuery.isError && certQuery.data && (
          <Alert type="error" showIcon message="加载证书失败" description={errorMessage(certQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Empty description="暂无证书数据" />
      </>
    );
  } else {
    certBody = (
      <>
        {certQuery.isError && (
          <Alert type="error" showIcon message="加载证书失败" description={errorMessage(certQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Table<Certificate>
          rowKey={(cert) => cert.sha256}
          size="small"
          className="packet-table"
          columns={certColumns}
          dataSource={certQuery.data.items}
          loading={certQuery.isFetching}
          pagination={{
            current: certPage,
            pageSize: certPageSize,
            total: certQuery.data.total,
            showSizeChanger: true,
            pageSizeOptions: ['50', '100', '200'],
            showTotal: (total) => `共 ${formatCount(total)} 张`,
            onChange: (nextPage, nextSize) => {
              if (nextSize !== certPageSize) {
                setCertPage(1);
                setCertPageSize(nextSize);
              } else {
                setCertPage(nextPage);
              }
            },
          }}
          scroll={{ x: 1500 }}
        />
      </>
    );
  }

  return (
    <div>
      <Card title="TLS 分析" extra={<span className="page-subtitle">ClientHello/ServerHello 按 TCP 连接配对；点击行查看相关数据包</span>}>
        {tlsBody}
      </Card>
      <Card title="证书" style={{ marginTop: 16 }} extra={<span className="page-subtitle">解析 TLS Certificate 消息中的 X.509 证书；点击下载获取 DER 文件</span>}>
        {certBody}
      </Card>
    </div>
  );
}
