import { useEffect, useRef } from 'react';
import { Alert, Button, Progress, Segmented, Spin, Tag } from 'antd';
import { useQueryClient } from '@tanstack/react-query';
import { Link, Outlet, useLocation, useNavigate, useParams } from 'react-router';
import { errorMessage } from '../../api/client';
import { isActiveCapture, useCapture } from '../../api/hooks';
import { formatBytes, formatCount, formatDuration } from '../../lib/format';

export default function Workspace() {
  const params = useParams();
  const captureId = Number(params.id);
  const query = useCapture(captureId);
  const navigate = useNavigate();
  const location = useLocation();
  const queryClient = useQueryClient();
  const wasActive = useRef(false);
  const active = isActiveCapture(query.data);

  useEffect(() => {
    if (wasActive.current && !active && query.data) {
      queryClient.invalidateQueries({ queryKey: ['stats'] });
      queryClient.invalidateQueries({ queryKey: ['packets', captureId] });
    }
    wasActive.current = active;
  }, [active, query.data, captureId, queryClient]);

  if (query.isPending) {
    return (
      <div className="page" style={{ textAlign: 'center', paddingTop: 64 }}>
        <Spin />
      </div>
    );
  }
  if (query.isError || !query.data) {
    return (
      <div className="page">
        <Alert
          type="error"
          showIcon
          message="无法加载文件"
          description={query.isError ? errorMessage(query.error) : '文件不存在'}
          action={
            <Button size="small" onClick={() => navigate('/')}>
              返回列表
            </Button>
          }
        />
      </div>
    );
  }
  const capture = query.data;
  const view = location.pathname.endsWith('/packets') ? 'packets' : 'overview';
  const percent = Math.round(capture.progress * 100);

  return (
    <div className="page">
      <div className="workspace-top">
        <div style={{ marginBottom: 8, fontSize: 13 }}>
          <Link to="/">← 返回列表</Link>
        </div>
        <div className="workspace-title-row">
          <h4>{capture.name}</h4>
          {capture.status === 'failed' && <Tag color="error">失败</Tag>}
        </div>
        <div className="workspace-meta">
          <span>
            格式/链路层：<strong>{capture.format ? capture.format.toUpperCase() : '—'}</strong>
            {capture.link_type_name ? ` · ${capture.link_type_name}` : ''}
          </span>
          <span>
            数据包：<strong className="mono">{formatCount(capture.packet_count)}</strong>
          </span>
          <span>
            字节数：<strong className="mono">{formatBytes(capture.total_bytes)}</strong>
          </span>
          <span>
            时长：<strong className="mono">{formatDuration(capture.duration_s)}</strong>
          </span>
        </div>
        {capture.status === 'queued' && (
          <div className="progress-row">
            <Tag color="processing" style={{ marginInlineEnd: 0 }}>
              排队中
            </Tag>
            <span className="progress-label">等待后台解析</span>
          </div>
        )}
        {capture.status === 'processing' && (
          <div className="progress-row">
            <Progress percent={percent} status="active" showInfo={false} />
            <span className="progress-label">
              解析中 · {percent}% · 已入库 {formatCount(capture.packet_count)} 个包
            </span>
          </div>
        )}
        {capture.status === 'failed' && (
          <Alert
            type="error"
            showIcon
            message="解析失败"
            description={capture.error || '未知错误'}
            style={{ marginTop: 12 }}
          />
        )}
      </div>
      {active && (
        <div style={{ marginBottom: 12, color: '#8b949e', fontSize: 13 }}>文件正在解析，视图中的数据会随进度自动刷新。</div>
      )}
      <div className="workspace-view-switch">
        <Segmented
          value={view}
          options={[
            { label: '总览', value: 'overview' },
            { label: '数据包', value: 'packets' },
          ]}
          onChange={(value) => navigate(`/captures/${captureId}/${value}`)}
        />
      </div>
      <Outlet context={capture} />
    </div>
  );
}
