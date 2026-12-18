import { useState } from 'react';
import { Alert, Card, Empty, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { fileDownloadURL, getFileReport } from '../../../api/app';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, FileInfo } from '../../../api/types';
import { formatBytes, formatCount } from '../../../lib/format';
import { useI18n } from '../../../i18n';

function shortDigest(sha: string): string {
  return sha.length > 16 ? `${sha.slice(0, 16)}…` : sha;
}

export default function AppFiles() {
  const capture = useOutletContext<Capture>();
  const { t } = useI18n();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const query = useQuery({
    queryKey: ['app', 'files', capture.id, page, pageSize],
    queryFn: () => getFileReport(capture.id, { limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });

  const columns: TableProps<FileInfo>['columns'] = [
    { title: t('app.col.seq'), key: 'seq', width: 70, align: 'right', render: (_, file) => <span className="mono">{file.seq}</span> },
    { title: t('app.files.col.filename'), key: 'filename', width: 200, ellipsis: true, render: (_, file) => <span className="mono" title={file.filename}>{file.filename || '—'}</span> },
    { title: t('app.files.col.source'), key: 'source', width: 140, render: (_, file) => (<span>{file.source && <span className="mono">{file.source}</span>}{file.encrypted && <Tag color="blue" style={{ marginInlineStart: 6 }}>{t('app.tls.decrypt.status.decrypted')}</Tag>}</span>) },
    { title: t('app.files.col.contentType'), key: 'content_type', width: 180, ellipsis: true, render: (_, file) => <span className="mono" title={file.content_type}>{file.content_type || '—'}</span> },
    { title: t('app.files.col.size'), key: 'size', width: 100, align: 'right', render: (_, file) => <span className="mono">{formatBytes(file.size)}</span> },
    { title: t('app.files.col.magic'), key: 'magic', width: 190, ellipsis: true, render: (_, file) => <span className="mono" title={file.magic}>{file.magic || '—'}</span> },
    {
      title: 'SHA-256',
      key: 'sha',
      width: 170,
      render: (_, file) => <span className="mono" title={file.sha256}>{shortDigest(file.sha256)}</span>,
    },
    {
      title: t('common.operation'),
      key: 'download',
      width: 80,
      render: (_, file) => (
        <a href={fileDownloadURL(capture.id, file.sha256)} download>
          {t('app.download')}
        </a>
      ),
    },
  ];

  const staleErrorAlert = query.isError && query.data && (
    <Alert
      type="error"
      showIcon
      message={t('app.files.loadError')}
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
    body = <Alert type="error" showIcon message={t('app.files.loadError')} description={errorMessage(query.error)} />;
  } else if (!query.data || query.data.total === 0) {
    body = (
      <>
        {staleErrorAlert}
        <Empty description={t('app.files.empty')} />
      </>
    );
  } else {
    body = (
      <>
        {staleErrorAlert}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">{t('app.files.kpi.total')}</div><div className="kpi-value mono">{formatCount(query.data.total)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('app.files.kpi.totalBytes')}</div><div className="kpi-value mono">{formatBytes(query.data.total_bytes)}</div></div>
        </div>
        <Table<FileInfo>
          rowKey={(file) => file.sha256}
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
          scroll={{ x: 1100 }}
        />
      </>
    );
  }

  return (
    <Card title={t('app.files.title')} extra={<span className="page-subtitle">{t('app.files.subtitle')}</span>}>
      {body}
    </Card>
  );
}
