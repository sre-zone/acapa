import { useQuery } from '@tanstack/react-query';
import { Alert, Empty, Spin } from 'antd';
import { Link } from 'react-router';
import { listCaptures } from '../../api/captures';
import { errorMessage } from '../../api/client';
import { isActiveStatus } from '../../api/hooks';
import { CapturesTable } from './CapturesTable';
import { UploadArea } from './UploadArea';

export default function CapturesPage() {
  const query = useQuery({
    queryKey: ['captures'],
    queryFn: listCaptures,
    refetchInterval: (q) =>
      q.state.data?.items.some((capture) => isActiveStatus(capture.status)) ? 1000 : false,
  });
  const captures = query.data?.items ?? [];

  return (
    <div className="page">
      <div className="page-header">
        <h1>acapa</h1>
        <span style={{ display: 'inline-flex', alignItems: 'baseline', gap: 12 }}>
          <span className="page-subtitle">pcap 分析平台</span>
          <Link to="/help">使用帮助</Link>
        </span>
      </div>
      <UploadArea />
      {query.isError && (
        <Alert
          type="error"
          showIcon
          message="加载文件列表失败"
          description={errorMessage(query.error)}
          style={{ marginBottom: 16 }}
        />
      )}
      {query.isPending ? (
        <div style={{ padding: 48, textAlign: 'center' }}>
          <Spin />
        </div>
      ) : query.isError ? null : captures.length === 0 ? (
        <Empty description="还没有上传任何抓包文件" />
      ) : (
        <CapturesTable captures={captures} loading={query.isPending} />
      )}
    </div>
  );
}
