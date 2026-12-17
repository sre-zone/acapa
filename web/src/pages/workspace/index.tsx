import { useEffect, useMemo, useRef, useState } from 'react';
import type { ChangeEvent } from 'react';
import { Alert, App, Button, Progress, Select, Spin, Tag } from 'antd';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, NavLink, Outlet, useLocation, useNavigate, useParams } from 'react-router';
import { listCaptures, uploadCapture } from '../../api/captures';
import type { TimelineBucket } from '../../api/types';
import { errorMessage } from '../../api/client';
import { isActiveCapture, isActiveStatus, useCapture } from '../../api/hooks';
import { getTimeline } from '../../api/stats';
import { ThroughputSparkline } from '../../components/ThroughputSparkline';
import { formatBytes, formatCount, formatDuration, formatThroughput } from '../../lib/format';
import { sparklinePeak } from '../../lib/sparkline';
import { captureSwitchOptions, switchCapturePath } from '../../lib/workspace';

const NAV_SECTIONS: Array<{ title: string; items: Array<{ path: string; label: string }> }> = [
  { title: '概况', items: [{ path: 'overview', label: '总览' }] },
  {
    title: '流量',
    items: [
      { path: 'packets', label: '数据包' },
      { path: 'layers', label: '协议分层' },
      { path: 'conversations', label: '会话 / 端点' },
      { path: 'flows', label: '流分析' },
      { path: 'charts', label: '图表' },
      { path: 'topology', label: '拓扑' },
    ],
  },
  {
    title: '应用层',
    items: [
      { path: 'app/dns', label: 'DNS 分析' },
      { path: 'app/http', label: 'HTTP 事务' },
      { path: 'app/tls', label: 'TLS / 证书' },
      { path: 'app/credentials', label: '明文凭据' },
      { path: 'app/files', label: '提取的文件' },
    ],
  },
  { title: '安全', items: [{ path: 'security', label: '态势研判' }] },
  { title: '取证', items: [{ path: 'hosts', label: '主机清单' }] },
  { title: '报告', items: [{ path: 'report', label: '分析报告' }] },
];

const EMPTY_TIMELINE_ITEMS: TimelineBucket[] = [];

export default function Workspace() {
  const params = useParams();
  const captureId = Number(params.id);
  const query = useCapture(captureId);
  const navigate = useNavigate();
  const location = useLocation();
  const queryClient = useQueryClient();
  const { message } = App.useApp();
  const wasActive = useRef(false);
  const mountedRef = useRef(true);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [switching, setSwitching] = useState(false);
  const active = isActiveCapture(query.data);
  const capturesQuery = useQuery({ queryKey: ['captures'], queryFn: listCaptures });
  const timelineQuery = useQuery({
    queryKey: ['stats', 'timeline', captureId],
    queryFn: () => getTimeline(captureId),
    enabled: query.isSuccess && Number.isFinite(captureId) && captureId > 0,
    refetchInterval: isActiveStatus(query.data?.status ?? 'completed') ? 1000 : false,
  });

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (wasActive.current && !active && query.data) {
      queryClient.invalidateQueries({ queryKey: ['stats'] });
      queryClient.invalidateQueries({ queryKey: ['packets', captureId] });
      queryClient.invalidateQueries({ queryKey: ['traffic'] });
      queryClient.invalidateQueries({ queryKey: ['app'] });
      queryClient.invalidateQueries({ queryKey: ['hosts'] });
      queryClient.invalidateQueries({ queryKey: ['security'] });
      queryClient.invalidateQueries({ queryKey: ['report'] });
    }
    wasActive.current = active;
  }, [active, query.data, captureId, queryClient]);

  const sparklineItems = timelineQuery.data?.items ?? EMPTY_TIMELINE_ITEMS;
  const peakBytes = useMemo(() => sparklinePeak(sparklineItems), [sparklineItems]);
  const peakLabel = useMemo(() => {
    const timeline = timelineQuery.data;
    if (!timeline || peakBytes <= 0 || timeline.bucket_ns <= 0) return '—';
    return formatThroughput(peakBytes, timeline.bucket_ns / 1_000_000_000);
  }, [peakBytes, timelineQuery.data]);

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
  const percent = Math.round(capture.progress * 100);

  const handleSwitch = (nextId: number) => {
    if (nextId === captureId) return;
    navigate(switchCapturePath(location.pathname, captureId, nextId));
  };

  const handleUpload = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    setSwitching(true);
    try {
      const created = await uploadCapture(file, () => {});
      if (!mountedRef.current) return;
      message.success(`已上传 ${created.name}，正在打开`);
      await queryClient.invalidateQueries({ queryKey: ['captures'] });
      if (!mountedRef.current) return;
      navigate(`/captures/${created.id}/overview`);
    } catch (err) {
      if (mountedRef.current) message.error(`上传 ${file.name} 失败：${errorMessage(err)}`);
    } finally {
      if (mountedRef.current) setSwitching(false);
    }
  };

  return (
    <div className="page">
      <div className="workspace-shell">
        <aside className="workspace-sidebar">
          <div className="workspace-sidebar-links">
            <Link to="/" className="workspace-back-link">
              ← 返回列表
            </Link>
            <Link to="/help" className="workspace-back-link">
              帮助
            </Link>
          </div>
          <div className="workspace-sidebar-title" title={capture.name}>
            {capture.name}
          </div>
          <nav className="workspace-view-switch">
            {NAV_SECTIONS.map((section) => (
              <div key={section.title}>
                <div className="nav-section">{section.title}</div>
                {section.items.map((item) => (
                  <NavLink
                    key={item.path}
                    to={`/captures/${captureId}/${item.path}`}
                    className={({ isActive }) =>
                      isActive ? 'workspace-nav-link active' : 'workspace-nav-link'
                    }
                  >
                    {item.label}
                  </NavLink>
                ))}
              </div>
            ))}
          </nav>
        </aside>
        <div className="workspace-main">
          <div className="workspace-top">
            <div className="workspace-title-row">
              <h4>{capture.name}</h4>
              {capture.status === 'failed' && <Tag color="error">失败</Tag>}
              <div className="workspace-title-actions">
                <span className="workspace-sparkline" title="吞吐缩略时间轴（时间桶字节峰值）">
                  <ThroughputSparkline items={sparklineItems} />
                </span>
                <span className="workspace-sparkline-meta">
                  <span className="page-subtitle">峰值吞吐</span>
                  <strong className="mono">{peakLabel}</strong>
                </span>
                <Select
                  className="workspace-switch-select"
                  value={capture.id}
                  options={captureSwitchOptions(capture, capturesQuery.data?.items ?? [])}
                  onChange={(nextId) => handleSwitch(nextId)}
                  showSearch
                  optionFilterProp="label"
                  loading={capturesQuery.isPending}
                  status={capturesQuery.isError ? 'warning' : undefined}
                  disabled={switching}
                  popupMatchSelectWidth={false}
                  style={{ width: 230 }}
                  aria-label="切换文件"
                />
                {capturesQuery.isError && (
                  <span className="page-subtitle" title="文件列表加载失败，暂时无法切换文件">
                    列表加载失败
                  </span>
                )}
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".pcap,.pcapng"
                  aria-label="上传新文件"
                  style={{ display: 'none' }}
                  onChange={handleUpload}
                />
                <Button size="small" loading={switching} onClick={() => fileInputRef.current?.click()}>
                  上传新文件
                </Button>
              </div>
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
            <div style={{ marginBottom: 12, color: '#8b949e', fontSize: 13 }}>
              文件正在解析，视图中的数据会随进度自动刷新。
            </div>
          )}
          <Outlet context={capture} />
        </div>
      </div>
    </div>
  );
}
