import { useState } from 'react';
import { Alert, Card, Empty, Spin, Table } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { fileDownloadURL, getFileReport } from '../../../api/app';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, FileInfo } from '../../../api/types';
import { formatBytes, formatCount } from '../../../lib/format';

function shortDigest(sha: string): string {
  return sha.length > 16 ? `${sha.slice(0, 16)}…` : sha;
}

export default function AppFiles() {
  const capture = useOutletContext<Capture>();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const query = useQuery({
    queryKey: ['app', 'files', capture.id, page, pageSize],
    queryFn: () => getFileReport(capture.id, { limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });

  const columns: TableProps<FileInfo>['columns'] = [
    { title: '序号', key: 'seq', width: 70, align: 'right', render: (_, file) => <span className="mono">{file.seq}</span> },
    { title: '文件名', key: 'filename', width: 200, ellipsis: true, render: (_, file) => <span className="mono" title={file.filename}>{file.filename || '—'}</span> },
    { title: '来源', key: 'source', width: 80, render: (_, file) => <span className="mono">{file.source || '—'}</span> },
    { title: '类型', key: 'content_type', width: 180, ellipsis: true, render: (_, file) => <span className="mono" title={file.content_type}>{file.content_type || '—'}</span> },
    { title: '大小', key: 'size', width: 100, align: 'right', render: (_, file) => <span className="mono">{formatBytes(file.size)}</span> },
    { title: '魔数', key: 'magic', width: 190, ellipsis: true, render: (_, file) => <span className="mono" title={file.magic}>{file.magic || '—'}</span> },
    {
      title: 'SHA-256',
      key: 'sha',
      width: 170,
      render: (_, file) => <span className="mono" title={file.sha256}>{shortDigest(file.sha256)}</span>,
    },
    {
      title: '操作',
      key: 'download',
      width: 80,
      render: (_, file) => (
        <a href={fileDownloadURL(capture.id, file.sha256)} download>
          下载
        </a>
      ),
    },
  ];

  const staleErrorAlert = query.isError && query.data && (
    <Alert
      type="error"
      showIcon
      message="加载文件列表失败"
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
    body = <Alert type="error" showIcon message="加载文件列表失败" description={errorMessage(query.error)} />;
  } else if (!query.data || query.data.total === 0) {
    body = (
      <>
        {staleErrorAlert}
        <Empty description="暂无提取的文件数据" />
      </>
    );
  } else {
    body = (
      <>
        {staleErrorAlert}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">文件总数</div><div className="kpi-value mono">{formatCount(query.data.total)}</div></div>
          <div className="kpi-card"><div className="kpi-label">总大小</div><div className="kpi-value mono">{formatBytes(query.data.total_bytes)}</div></div>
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
    <Card title="提取的文件" extra={<span className="page-subtitle">从 HTTP 响应体提取（单文件上限 1 MiB）；点击下载获取原始字节</span>}>
      {body}
    </Card>
  );
}
