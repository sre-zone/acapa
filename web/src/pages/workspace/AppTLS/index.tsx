import { useState } from 'react';
import type { ChangeEvent } from 'react';
import { Alert, App, Button, Card, Empty, Input, Modal, Popconfirm, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import {
  certificateDownloadURL,
  clearTLSKeys,
  getCertificateReport,
  getTLSDecryptReport,
  getTLSKeys,
  getTLSReport,
  importTLSKeys,
} from '../../../api/app';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, Certificate, TLSSession, TLSSessionDecrypt } from '../../../api/types';
import { tlsSessionFilter } from '../../../lib/app';
import { formatBytes, formatCount } from '../../../lib/format';
import { formatLocalDateTime } from '../../../lib/time';
import { useI18n } from '../../../i18n';

function endpoint(ip: string, port: number | null): string {
  if (!ip) return '—';
  return port === null ? ip : `${ip}:${port}`;
}

function shortDigest(sha: string): string {
  return sha.length > 16 ? `${sha.slice(0, 16)}…` : sha;
}

function decryptPreview(item: TLSSessionDecrypt): string {
  return [item.client_preview, item.server_preview].filter(Boolean).join(' | ');
}

export default function AppTLS() {
  const capture = useOutletContext<Capture>();
  const { t } = useI18n();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { message } = App.useApp();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const [certPage, setCertPage] = useState(1);
  const [certPageSize, setCertPageSize] = useState(50);
  const [decryptPage, setDecryptPage] = useState(1);
  const [decryptPageSize, setDecryptPageSize] = useState(50);
  const [keyModalOpen, setKeyModalOpen] = useState(false);
  const [keylogText, setKeylogText] = useState('');
  const [keylogName, setKeylogName] = useState('');
  const [savingKeys, setSavingKeys] = useState(false);
  const [clearingKeys, setClearingKeys] = useState(false);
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
  const keysQuery = useQuery({
    queryKey: ['app', 'tls-keys', capture.id],
    queryFn: () => getTLSKeys(capture.id),
    refetchInterval: polling,
  });
  const decryptQuery = useQuery({
    queryKey: ['app', 'tls-decrypt', capture.id, decryptPage, decryptPageSize],
    queryFn: () =>
      getTLSDecryptReport(capture.id, { limit: decryptPageSize, offset: (decryptPage - 1) * decryptPageSize }),
    refetchInterval: polling,
    placeholderData: keepPreviousData,
  });

  const openKeyModal = () => {
    setKeylogText('');
    setKeylogName('');
    setKeyModalOpen(true);
  };

  const onKeyFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    if (file.size > 1024 * 1024) {
      message.error(t('app.tls.decrypt.keys.tooLarge'));
      event.target.value = '';
      return;
    }
    setKeylogName(file.name);
    try {
      setKeylogText(await file.text());
    } catch (err) {
      message.error(t('app.tls.decrypt.keys.importFailed', { error: errorMessage(err) }));
    } finally {
      event.target.value = '';
    }
  };

  const importKeys = async () => {
    if (!keylogText.trim()) {
      message.error(t('app.tls.decrypt.keys.empty'));
      return;
    }
    setSavingKeys(true);
    try {
      const result = await importTLSKeys(capture.id, { content: keylogText, name: keylogName || undefined });
      message.success(t('app.tls.decrypt.keys.imported', { accepted: result.accepted, skipped: result.skipped }));
      setKeyModalOpen(false);
      setKeylogText('');
      setKeylogName('');
      setDecryptPage(1);
      await queryClient.invalidateQueries({ queryKey: ['app'] });
    } catch (err) {
      message.error(t('app.tls.decrypt.keys.importFailed', { error: errorMessage(err) }));
    } finally {
      setSavingKeys(false);
    }
  };

  const clearKeys = async () => {
    setClearingKeys(true);
    try {
      await clearTLSKeys(capture.id);
      message.success(t('app.tls.decrypt.keys.cleared'));
      setDecryptPage(1);
      await queryClient.invalidateQueries({ queryKey: ['app'] });
    } catch (err) {
      message.error(t('app.tls.decrypt.keys.clearFailed', { error: errorMessage(err) }));
    } finally {
      setClearingKeys(false);
    }
  };

  const sessionState = (tx: TLSSession) => {
    if (tx.responded) return <Tag color="success">{t('app.status.matched')}</Tag>;
    if (tx.client_seq > 0) return <Tag color="warning">{t('app.status.incomplete')}</Tag>;
    return <Tag color="magenta">{t('app.status.orphan')}</Tag>;
  };

  const decryptStatus = (status: string) => {
    switch (status) {
      case 'decrypted':
        return { color: 'success', label: t('app.tls.decrypt.status.decrypted') };
      case 'no_key':
        return { color: 'default', label: t('app.tls.decrypt.status.noKey') };
      case 'unsupported_cipher':
        return { color: 'warning', label: t('app.tls.decrypt.status.unsupportedCipher') };
      case 'decrypt_failed':
        return { color: 'error', label: t('app.tls.decrypt.status.decryptFailed') };
      case 'no_app_data':
        return { color: 'default', label: t('app.tls.decrypt.status.noAppData') };
      case 'incomplete':
        return { color: 'default', label: t('app.tls.decrypt.status.incomplete') };
      default:
        return { color: 'default', label: status || '—' };
    }
  };

  const decryptProtocol = (protocol: string): string => {
    if (protocol === 'http/2') return 'HTTP/2';
    if (protocol === 'http/1.1') return 'HTTP/1.1';
    return t('app.tls.decrypt.protocol.unknown');
  };

  const sessionColumns: TableProps<TLSSession>['columns'] = [
    {
      title: t('app.col.seq'),
      key: 'seq',
      width: 80,
      align: 'right',
      render: (_, tx) => <span className="mono">{tx.client_seq || tx.server_seq}</span>,
    },
    { title: t('app.col.client'), key: 'client', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.client_ip, tx.client_port)}</span> },
    { title: t('app.col.server'), key: 'server', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{endpoint(tx.server_ip, tx.server_port)}</span> },
    { title: 'SNI', key: 'sni', width: 170, ellipsis: true, render: (_, tx) => <span className="mono">{tx.sni || '—'}</span> },
    { title: t('app.tls.col.version'), key: 'version', width: 90, render: (_, tx) => <span className="mono">{tx.version || '—'}</span> },
    { title: t('app.tls.col.cipher'), key: 'cipher', width: 100, render: (_, tx) => <span className="mono">{tx.cipher || '—'}</span> },
    { title: 'ALPN', key: 'alpn', width: 90, render: (_, tx) => <span className="mono">{tx.alpn || '—'}</span> },
    { title: 'JA3', key: 'ja3', width: 130, ellipsis: true, render: (_, tx) => <span className="mono" title={tx.ja3}>{tx.ja3 || '—'}</span> },
    { title: 'JA4', key: 'ja4', ellipsis: true, render: (_, tx) => <span className="mono" title={tx.ja4}>{tx.ja4 || '—'}</span> },
    { title: 'JA3S', key: 'ja3s', width: 130, ellipsis: true, render: (_, tx) => <span className="mono" title={tx.ja3s}>{tx.ja3s || '—'}</span> },
    { title: t('app.tls.col.keyExchange'), key: 'keyExchange', width: 150, ellipsis: true, render: (_, tx) => <span className="mono" title={tx.key_exchange}>{tx.key_exchange || '—'}</span> },
    {
      title: t('app.tls.col.crypto'),
      key: 'crypto',
      width: 130,
      render: (_, tx) => (
        <span>
          {tx.pqc_support && <Tag color="purple" style={{ marginInlineEnd: 4 }}>{t('app.tls.tag.pqc')}</Tag>}
          {tx.sm_support && <Tag color="gold" style={{ marginInlineEnd: 0 }}>{t('app.tls.tag.sm')}</Tag>}
          {!tx.pqc_support && !tx.sm_support ? '—' : null}
        </span>
      ),
    },
    { title: t('app.col.result'), key: 'state', width: 90, render: (_, tx) => sessionState(tx) },
  ];

  const certColumns: TableProps<Certificate>['columns'] = [
    { title: t('app.col.seq'), key: 'seq', width: 70, align: 'right', render: (_, cert) => <span className="mono">{cert.seq}</span> },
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
    { title: t('app.tls.col.serial'), key: 'serial', width: 100, ellipsis: true, render: (_, cert) => <span className="mono">{cert.serial || '—'}</span> },
    {
      title: t('app.tls.col.validity'),
      key: 'validity',
      width: 155,
      render: (_, cert) => (
        <span className="mono" title={`${cert.not_before ?? ''} ~ ${cert.not_after ?? ''}`}>
          {cert.not_before ? formatLocalDateTime(cert.not_before).slice(0, 10) : '—'} ~ {cert.not_after ? formatLocalDateTime(cert.not_after).slice(0, 10) : '—'}
        </span>
      ),
    },
    { title: t('app.tls.col.signatureAlgorithm'), key: 'sig', width: 120, render: (_, cert) => <span className="mono">{cert.signature_algorithm || '—'}</span> },
    {
      title: t('app.tls.col.publicKey'),
      key: 'key',
      width: 120,
      render: (_, cert) => (
        <span className="mono">
          {cert.public_key_algorithm ? `${cert.public_key_algorithm}${cert.key_bits ? ` ${cert.key_bits}` : ''}` : '—'}
        </span>
      ),
    },
    { title: 'SAN', key: 'san', ellipsis: true, render: (_, cert) => <span className="mono">{cert.sans.length > 0 ? cert.sans.join(', ') : '—'}</span> },
    { title: t('app.tls.selfSigned'), key: 'self', width: 70, render: (_, cert) => (cert.self_signed ? <Tag color="warning">{t('app.tls.selfSigned')}</Tag> : '—') },
    {
      title: 'SHA-256',
      key: 'sha',
      width: 170,
      render: (_, cert) => <span className="mono" title={cert.sha256}>{shortDigest(cert.sha256)}</span>,
    },
    {
      title: t('common.operation'),
      key: 'download',
      width: 80,
      render: (_, cert) => (
        <a href={certificateDownloadURL(capture.id, cert.sha256)} download>
          {t('app.download')}
        </a>
      ),
    },
  ];

  const decryptColumns: TableProps<TLSSessionDecrypt>['columns'] = [
    { title: t('app.col.client'), key: 'client', width: 170, ellipsis: true, render: (_, item) => <span className="mono">{endpoint(item.client_ip, item.client_port)}</span> },
    { title: t('app.col.server'), key: 'server', width: 170, ellipsis: true, render: (_, item) => <span className="mono">{endpoint(item.server_ip, item.server_port)}</span> },
    { title: 'SNI', key: 'sni', width: 150, ellipsis: true, render: (_, item) => <span className="mono">{item.sni || '—'}</span> },
    { title: t('app.tls.col.version'), key: 'version', width: 90, render: (_, item) => <span className="mono">{item.version || '—'}</span> },
    { title: t('app.tls.col.cipher'), key: 'cipher', width: 100, render: (_, item) => <span className="mono">{item.cipher || '—'}</span> },
    { title: 'ALPN', key: 'alpn', width: 80, render: (_, item) => <span className="mono">{item.alpn || '—'}</span> },
    { title: t('app.tls.decrypt.col.protocol'), key: 'protocol', width: 90, render: (_, item) => <span className="mono">{decryptProtocol(item.protocol)}</span> },
    {
      title: t('app.tls.decrypt.col.status'),
      key: 'status',
      width: 130,
      render: (_, item) => {
        const status = decryptStatus(item.status);
        return <Tag color={status.color} style={{ marginInlineEnd: 0 }} title={item.reason}>{status.label}</Tag>;
      },
    },
    {
      title: t('app.tls.decrypt.col.bytes'),
      key: 'bytes',
      width: 100,
      align: 'right',
      render: (_, item) => <span className="mono">{formatBytes(item.client_bytes + item.server_bytes)}</span>,
    },
    {
      title: t('app.tls.decrypt.col.preview'),
      key: 'preview',
      ellipsis: true,
      render: (_, item) => {
        const preview = decryptPreview(item);
        return <span className="mono" title={preview}>{preview || '—'}</span>;
      },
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
    tlsBody = <Alert type="error" showIcon message={t('app.tls.loadError')} description={errorMessage(tlsQuery.error)} />;
  } else if (!tlsQuery.data || tlsQuery.data.total === 0) {
    tlsBody = (
      <>
        {tlsQuery.isError && tlsQuery.data && (
          <Alert type="error" showIcon message={t('app.tls.loadError')} description={errorMessage(tlsQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Empty description={t('app.tls.empty')} />
      </>
    );
  } else {
    const summary = tlsQuery.data.summary;
    tlsBody = (
      <>
        {tlsQuery.isError && (
          <Alert type="error" showIcon message={t('app.tls.loadError')} description={errorMessage(tlsQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">ClientHello</div><div className="kpi-value mono">{formatCount(summary.client_hellos)}</div></div>
          <div className="kpi-card"><div className="kpi-label">ServerHello</div><div className="kpi-value mono">{formatCount(summary.server_hellos)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.kpi.matched')}</div><div className="kpi-value mono">{formatCount(summary.matched)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.kpi.incomplete')}</div><div className="kpi-value mono">{formatCount(summary.incomplete)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.kpi.orphans')}</div><div className="kpi-value mono">{formatCount(summary.orphans)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.kpi.uniqueSni')}</div><div className="kpi-value mono">{formatCount(summary.unique_sni)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.kpi.oldVersions')}</div><div className="kpi-value mono">{formatCount(summary.old_versions)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.kpi.pqc')}</div><div className="kpi-value mono">{formatCount(summary.pqc_sessions)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.kpi.sm')}</div><div className="kpi-value mono">{formatCount(summary.sm_sessions)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.kpi.certTotal')}</div><div className="kpi-value mono">{formatCount(certQuery.data?.total ?? 0)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.kpi.selfSigned')}</div><div className="kpi-value mono">{formatCount(certQuery.data?.self_signed ?? 0)}</div></div>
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
    certBody = <Alert type="error" showIcon message={t('app.tls.certLoadError')} description={errorMessage(certQuery.error)} />;
  } else if (!certQuery.data || certQuery.data.total === 0) {
    certBody = (
      <>
        {certQuery.isError && certQuery.data && (
          <Alert type="error" showIcon message={t('app.tls.certLoadError')} description={errorMessage(certQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Empty description={t('app.tls.certEmpty')} />
      </>
    );
  } else {
    certBody = (
      <>
        {certQuery.isError && (
          <Alert type="error" showIcon message={t('app.tls.certLoadError')} description={errorMessage(certQuery.error)} style={{ marginBottom: 12 }} />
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
            showTotal: (total) => t('app.tls.certTotal', { total: formatCount(total) }),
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

  let decryptBody;
  if (decryptQuery.isPending && !decryptQuery.data) {
    decryptBody = (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  } else if (decryptQuery.isError && !decryptQuery.data) {
    decryptBody = <Alert type="error" showIcon message={t('app.tls.decrypt.loadError')} description={errorMessage(decryptQuery.error)} />;
  } else if (!decryptQuery.data || decryptQuery.data.total === 0) {
    decryptBody = (
      <>
        {decryptQuery.isError && decryptQuery.data && (
          <Alert type="error" showIcon message={t('app.tls.decrypt.loadError')} description={errorMessage(decryptQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Empty description={t('app.tls.decrypt.empty')} />
      </>
    );
  } else {
    const summary = decryptQuery.data.summary;
    decryptBody = (
      <>
        {decryptQuery.isError && (
          <Alert type="error" showIcon message={t('app.tls.decrypt.loadError')} description={errorMessage(decryptQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.decrypt.kpi.decrypted')}</div><div className="kpi-value mono">{formatCount(summary.decrypted)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.decrypt.kpi.noKey')}</div><div className="kpi-value mono">{formatCount(summary.no_key)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.decrypt.kpi.unsupported')}</div><div className="kpi-value mono">{formatCount(summary.unsupported_cipher)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.decrypt.kpi.failed')}</div><div className="kpi-value mono">{formatCount(summary.failed)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.decrypt.kpi.bytes')}</div><div className="kpi-value mono">{formatBytes(summary.plaintext_bytes)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.tls.decrypt.kpi.http2')}</div><div className="kpi-value mono">{formatCount(summary.http2)}</div></div>
        </div>
        <Table<TLSSessionDecrypt>
          rowKey={(item) => `${item.client_ip}-${item.client_port}-${item.server_ip}-${item.server_port}`}
          size="small"
          className="packet-table"
          columns={decryptColumns}
          dataSource={decryptQuery.data.items}
          loading={decryptQuery.isFetching}
          pagination={{
            current: decryptPage,
            pageSize: decryptPageSize,
            total: decryptQuery.data.total,
            showSizeChanger: true,
            pageSizeOptions: ['50', '100', '200'],
            showTotal: (total) => t('common.total', { total: formatCount(total) }),
            onChange: (nextPage, nextSize) => {
              if (nextSize !== decryptPageSize) {
                setDecryptPage(1);
                setDecryptPageSize(nextSize);
              } else {
                setDecryptPage(nextPage);
              }
            },
          }}
          scroll={{ x: 1550 }}
        />
      </>
    );
  }

  const keySummary = keysQuery.data;
  const keySummaryLabel =
    keysQuery.isPending || keysQuery.isError
      ? ''
      : keySummary && keySummary.total > 0
        ? t('app.tls.decrypt.keys.summary', { count: formatCount(keySummary.total) })
        : t('app.tls.decrypt.keys.none');
  const decryptExtra = (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
      <span className="page-subtitle">{keySummaryLabel}</span>
      <Button size="small" type="primary" onClick={openKeyModal}>
        {t('app.tls.decrypt.keys.import')}
      </Button>
      {keySummary && keySummary.total > 0 && (
        <Popconfirm
          title={t('app.tls.decrypt.keys.clearTitle')}
          okText={t('app.tls.decrypt.keys.clearOk')}
          cancelText={t('common.cancel')}
          onConfirm={clearKeys}
        >
          <Button size="small" danger loading={clearingKeys}>
            {t('app.tls.decrypt.keys.clear')}
          </Button>
        </Popconfirm>
      )}
    </span>
  );

  return (
    <div>
      <Card title={t('app.tls.title')} extra={<span className="page-subtitle">{t('app.tls.subtitle')}</span>}>
        {tlsBody}
      </Card>
      <Card title={t('app.tls.certTitle')} style={{ marginTop: 16 }} extra={<span className="page-subtitle">{t('app.tls.certSubtitle')}</span>}>
        {certBody}
      </Card>
      <Card title={t('app.tls.decrypt.title')} style={{ marginTop: 16 }} extra={decryptExtra}>
        <div className="page-subtitle" style={{ marginBottom: 12 }}>{t('app.tls.decrypt.subtitle')}</div>
        {keysQuery.isError && (
          <Alert
            type="error"
            showIcon
            message={t('app.tls.decrypt.loadKeysError')}
            description={errorMessage(keysQuery.error)}
            style={{ marginBottom: 12 }}
          />
        )}
        {decryptBody}
      </Card>
      <Modal
        open={keyModalOpen}
        title={t('app.tls.decrypt.keys.modalTitle')}
        onCancel={() => {
          if (!savingKeys) setKeyModalOpen(false);
        }}
        onOk={importKeys}
        okText={t('app.tls.decrypt.keys.importConfirm')}
        cancelText={t('common.cancel')}
        confirmLoading={savingKeys}
        destroyOnHidden
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <span className="page-subtitle">{t('app.tls.decrypt.keys.hint')}</span>
          <input
            aria-label={t('app.tls.decrypt.keys.fileLabel')}
            type="file"
            accept=".log,.txt,.keys,.keylog,text/plain"
            onChange={onKeyFile}
          />
          <Input.TextArea
            value={keylogText}
            onChange={(event) => setKeylogText(event.target.value)}
            rows={6}
            placeholder={t('app.tls.decrypt.keys.pastePlaceholder')}
          />
        </div>
      </Modal>
    </div>
  );
}
