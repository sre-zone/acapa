import { useEffect, useRef } from 'react';
import { Alert, Button, Progress, Spin, Tag } from 'antd';
import { useQueryClient } from '@tanstack/react-query';
import { Link, NavLink, Outlet, useNavigate, useParams } from 'react-router';
import { errorMessage } from '../../api/client';
import { isActiveCapture, useCapture } from '../../api/hooks';
import { formatBytes, formatCount, formatDuration } from '../../lib/format';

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

export default function Workspace() {
  const params = useParams();
  const captureId = Number(params.id);
  const query = useCapture(captureId);
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const wasActive = useRef(false);
  const active = isActiveCapture(query.data);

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
