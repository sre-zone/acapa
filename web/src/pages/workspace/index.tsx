import { useEffect, useMemo, useRef, useState } from 'react';
import type { ChangeEvent, PointerEvent as ReactPointerEvent } from 'react';
import { Alert, App, Button, Progress, Select, Spin, Tag } from 'antd';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, NavLink, Outlet, useLocation, useNavigate, useParams } from 'react-router';
import { listCaptures, uploadCapture } from '../../api/captures';
import { errorMessage } from '../../api/client';
import { isActiveCapture, isActiveStatus, useCapture } from '../../api/hooks';
import { getTimeline } from '../../api/stats';
import type { TimelineBucket } from '../../api/types';
import { LanguageSwitch } from '../../components/LanguageSwitch';
import { ThroughputSparkline } from '../../components/ThroughputSparkline';
import { useI18n } from '../../i18n';
import type { MessageKey } from '../../i18n';
import { formatBytes, formatCount, formatDuration, formatThroughput } from '../../lib/format';
import { sparklinePeak } from '../../lib/sparkline';
import { captureSwitchOptions, switchCapturePath } from '../../lib/workspace';

const NAV_SECTIONS: Array<{
  titleKey: MessageKey;
  items: Array<{ path: string; labelKey: MessageKey }>;
}> = [
  { titleKey: 'nav.section.overview', items: [{ path: 'overview', labelKey: 'nav.overview' }] },
  {
    titleKey: 'nav.section.traffic',
    items: [
      { path: 'packets', labelKey: 'nav.packets' },
      { path: 'layers', labelKey: 'nav.layers' },
      { path: 'conversations', labelKey: 'nav.conversations' },
      { path: 'flows', labelKey: 'nav.flows' },
      { path: 'charts', labelKey: 'nav.charts' },
      { path: 'topology', labelKey: 'nav.topology' },
    ],
  },
  {
    titleKey: 'nav.section.application',
    items: [
      { path: 'app/dns', labelKey: 'nav.dns' },
      { path: 'app/http', labelKey: 'nav.http' },
      { path: 'app/tls', labelKey: 'nav.tls' },
      { path: 'app/credentials', labelKey: 'nav.credentials' },
      { path: 'app/files', labelKey: 'nav.files' },
    ],
  },
  { titleKey: 'nav.section.security', items: [{ path: 'security', labelKey: 'nav.security' }, { path: 'intel', labelKey: 'nav.intel' }] },
  { titleKey: 'nav.section.forensics', items: [{ path: 'hosts', labelKey: 'nav.hosts' }] },
  { titleKey: 'nav.section.reports', items: [{ path: 'report', labelKey: 'nav.report' }] },
  { titleKey: 'nav.section.tools', items: [{ path: 'tools/tcpdump', labelKey: 'nav.tcpdump' }] },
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
  const { t } = useI18n();
  const wasActive = useRef(false);
  const mountedRef = useRef(true);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const sparklineGraphRef = useRef<HTMLSpanElement | null>(null);
  const [switching, setSwitching] = useState(false);
  const [sparklineHover, setSparklineHover] = useState<number | null>(null);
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
      queryClient.invalidateQueries({ queryKey: ['intel'] });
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
          message={t('workspace.loadError')}
          description={query.isError ? errorMessage(query.error) : t('workspace.notFound')}
          action={
            <Button size="small" onClick={() => navigate('/')}>
              {t('workspace.backToList')}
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
      message.success(t('workspace.uploaded', { name: created.name }));
      await queryClient.invalidateQueries({ queryKey: ['captures'] });
      if (!mountedRef.current) return;
      navigate(`/captures/${created.id}/overview`);
    } catch (err) {
      if (mountedRef.current) {
        message.error(t('workspace.uploadFailed', { name: file.name, error: errorMessage(err) }));
      }
    } finally {
      if (mountedRef.current) setSwitching(false);
    }
  };

  const handleThroughputPointerMove = (event: ReactPointerEvent<HTMLDivElement>) => {
    const graph = sparklineGraphRef.current;
    if (!graph || sparklineItems.length === 0) return;
    const rect = graph.getBoundingClientRect();
    if (rect.width <= 0) return;
    const ratio = Math.min(1, Math.max(0, (event.clientX - rect.left) / rect.width));
    const index = sparklineItems.length === 1 ? 0 : Math.round(ratio * (sparklineItems.length - 1));
    setSparklineHover(index);
  };

  return (
    <div className="page workspace-page">
      <header className="workspace-header">
        <div className="workspace-header-row">
          <div className="workspace-header-leading">
            <Link to="/" className="workspace-header-title-link">
              <h1 className="workspace-header-title">{t('workspace.title')}</h1>
            </Link>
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
              style={{ width: 240 }}
              aria-label={t('workspace.switchFile')}
            />
            <input
              ref={fileInputRef}
              type="file"
              accept=".pcap,.pcapng,.cap,.snoop"
              aria-label={t('workspace.uploadNew')}
              style={{ display: 'none' }}
              onChange={handleUpload}
            />
            <Button size="small" loading={switching} onClick={() => fileInputRef.current?.click()}>
              {t('workspace.uploadNew')}
            </Button>
            {capture.status === 'failed' && <Tag color="error">{t('status.failed')}</Tag>}
            {capturesQuery.isError && (
              <span className="page-subtitle" title={t('workspace.listLoadFailedTitle')}>
                {t('workspace.listLoadFailed')}
              </span>
            )}
          </div>
          <div className="workspace-header-side">
            <Link to="/help" className="workspace-header-link">
              {t('workspace.help')}
            </Link>
            <LanguageSwitch />
          </div>
        </div>
        {capture.status === 'queued' && (
          <div className="progress-row">
            <Tag color="processing" style={{ marginInlineEnd: 0 }}>
              {t('workspace.queued')}
            </Tag>
            <span className="progress-label">{t('workspace.queuedHint')}</span>
          </div>
        )}
        {capture.status === 'processing' && (
          <div className="progress-row">
            <Progress percent={percent} status="active" showInfo={false} />
            <span className="progress-label">
              {t('workspace.processing', { percent, count: formatCount(capture.packet_count) })}
            </span>
          </div>
        )}
        {capture.status === 'failed' && (
          <Alert
            type="error"
            showIcon
            message={t('workspace.failed')}
            description={capture.error || t('workspace.unknownError')}
            style={{ marginTop: 12 }}
          />
        )}
      </header>
      <div
        className="workspace-throughput"
        onPointerMove={handleThroughputPointerMove}
        onPointerLeave={() => setSparklineHover(null)}
      >
        <div className="workspace-throughput-head">
          <span className="workspace-throughput-title">{t('workspace.sparklineTitle')}</span>
          <div className="workspace-meta">
            <span>
              {t('workspace.meta.format')}
              <strong>{capture.format ? capture.format.toUpperCase() : '—'}</strong>
              {capture.link_type_name ? ` · ${capture.link_type_name}` : ''}
            </span>
            <span>
              {t('workspace.meta.packets')}
              <strong className="mono">{formatCount(capture.packet_count)}</strong>
            </span>
            <span>
              {t('workspace.meta.bytes')}
              <strong className="mono">{formatBytes(capture.total_bytes)}</strong>
            </span>
            <span>
              {t('workspace.meta.duration')}
              <strong className="mono">{formatDuration(capture.duration_s)}</strong>
            </span>
            <span className="workspace-sparkline-meta">
              <span className="page-subtitle">{t('workspace.peakThroughput')}</span>
              <strong className="mono">{peakLabel}</strong>
            </span>
          </div>
        </div>
        <span ref={sparklineGraphRef} className="workspace-throughput-graph" title={t('workspace.sparklineTitle')}>
          <ThroughputSparkline
            items={sparklineItems}
            width={1200}
            height={44}
            fluid
            bucketNs={timelineQuery.data?.bucket_ns ?? 0}
            hoverIndex={sparklineHover}
          />
        </span>
      </div>
      <div className="workspace-shell">
        <aside className="workspace-sidebar">
          <nav className="workspace-view-switch">
            {NAV_SECTIONS.map((section) => (
              <div key={section.titleKey}>
                <div className="nav-section">{t(section.titleKey)}</div>
                {section.items.map((item) => (
                  <NavLink
                    key={item.path}
                    to={`/captures/${captureId}/${item.path}`}
                    className={({ isActive }) =>
                      isActive ? 'workspace-nav-link active' : 'workspace-nav-link'
                    }
                  >
                    {t(item.labelKey)}
                  </NavLink>
                ))}
              </div>
            ))}
          </nav>
        </aside>
        <div className="workspace-main">
          <div className="workspace-content">
            {active && (
              <div style={{ marginBottom: 12, color: '#8b949e', fontSize: 13 }}>
                {t('workspace.activeNotice')}
              </div>
            )}
            <Outlet context={capture} />
          </div>
        </div>
      </div>
    </div>
  );
}
