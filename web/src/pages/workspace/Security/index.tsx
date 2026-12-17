import { useEffect, useState } from 'react';
import { Alert, Card, Empty, Select, Spin, Table, Tabs, Tag } from 'antd';
import type { TableProps } from 'antd';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import { getSecurityReport, type SecurityCategory, type SecuritySeverity } from '../../../api/security';
import type { AssetRisk, Capture, IoC, SecurityAlert } from '../../../api/types';
import { formatCount } from '../../../lib/format';
import {
  attackTechnique,
  categoryColor,
  categoryLabel,
  entityKindLabel,
  killChainCounts,
  killChainLabel,
  SECURITY_CATEGORIES,
  SECURITY_SEVERITIES,
  severityColor,
  severityLabel,
} from '../../../lib/security';
import { formatLocalDateTime } from '../../../lib/time';
import { formatTableTotal } from '../../../lib/traffic';

const SEVERITY_OPTIONS = [{ value: 'all', label: '全部级别' }, ...SECURITY_SEVERITIES];
const CATEGORY_OPTIONS = [{ value: 'all', label: '全部分类' }, ...SECURITY_CATEGORIES];

export default function Security() {
  const capture = useOutletContext<Capture>();
  const navigate = useNavigate();
  const [severity, setSeverity] = useState<SecuritySeverity>('all');
  const [category, setCategory] = useState<SecurityCategory>('all');
  const [tab, setTab] = useState('alerts');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const polling = isActiveStatus(capture.status) ? 1000 : false;

  const query = useQuery({
    queryKey: ['security', capture.id, severity, category, page, pageSize],
    queryFn: () =>
      getSecurityReport(capture.id, {
        severity,
        category,
        limit: pageSize,
        offset: (page - 1) * pageSize,
      }),
    refetchInterval: polling,
    placeholderData: keepPreviousData,
  });

  useEffect(() => {
    if (!query.data || query.isFetching) return;
    const maxPage = Math.max(1, Math.ceil(query.data.total / pageSize));
    if (page > maxPage) setPage(maxPage);
  }, [query.data, query.isFetching, page, pageSize]);

  const alertColumns: TableProps<SecurityAlert>['columns'] = [
    {
      title: '严重级别',
      key: 'severity',
      width: 96,
      render: (_, alert) => (
        <Tag color={severityColor(alert.severity)} style={{ marginInlineEnd: 0 }}>
          {severityLabel(alert.severity)}
        </Tag>
      ),
    },
    {
      title: '规则 / 标题',
      key: 'title',
      width: 180,
      render: (_, alert) => (
        <div>
          <div>{alert.title}</div>
          <div className="page-subtitle mono">{alert.rule_id}</div>
        </div>
      ),
    },
    {
      title: '攻击链阶段',
      key: 'kill_chain',
      width: 110,
      render: (_, alert) => (
        <Tag style={{ marginInlineEnd: 0 }} title={alert.kill_chain}>
          {killChainLabel(alert.kill_chain)}
        </Tag>
      ),
    },
    {
      title: '分类',
      key: 'category',
      width: 110,
      render: (_, alert) => (
        <Tag color={categoryColor(alert.category)} style={{ marginInlineEnd: 0 }}>
          {categoryLabel(alert.category)}
        </Tag>
      ),
    },
    {
      title: 'ATT&CK',
      key: 'technique',
      width: 250,
      ellipsis: true,
      render: (_, alert) => (
        <span className="mono" title={`${attackTechnique(alert)} (${alert.tactic})`}>
          {attackTechnique(alert)}
        </span>
      ),
    },
    { title: '描述', key: 'description', width: 280, ellipsis: true, render: (_, alert) => <span title={alert.description}>{alert.description}</span> },
    {
      title: '实体',
      key: 'entities',
      width: 190,
      ellipsis: true,
      render: (_, alert) => {
        const text = alert.entities.map((item) => item.value).join('、');
        return <span className="mono" title={text}>{text || '—'}</span>;
      },
    },
    { title: '证据包', key: 'seq', width: 80, align: 'right', render: (_, alert) => <span className="mono">{alert.evidence_seq > 0 ? alert.evidence_seq : '—'}</span> },
    { title: '首次时间', key: 'first', width: 165, render: (_, alert) => <span className="mono">{alert.first_ts ? formatLocalDateTime(alert.first_ts) : '—'}</span> },
  ];

  const assetColumns: TableProps<AssetRisk>['columns'] = [
    { title: '资产', key: 'asset', width: 190, ellipsis: true, render: (_, item) => <span className="mono" title={item.asset}>{item.asset}</span> },
    { title: '类型', key: 'kind', width: 80, render: (_, item) => <Tag style={{ marginInlineEnd: 0 }}>{entityKindLabel(item.kind)}</Tag> },
    { title: '风险分', key: 'score', width: 90, align: 'right', render: (_, item) => <span className="mono">{item.score}</span> },
    {
      title: '等级',
      key: 'level',
      width: 90,
      render: (_, item) => (
        <Tag color={severityColor(item.level)} style={{ marginInlineEnd: 0 }}>
          {severityLabel(item.level)}
        </Tag>
      ),
    },
    { title: '告警数', key: 'alerts', width: 80, align: 'right', render: (_, item) => <span className="mono">{formatCount(item.alerts)}</span> },
    {
      title: '命中信号',
      key: 'signals',
      ellipsis: true,
      render: (_, item) => <span title={item.signals.join('、')}>{item.signals.join('、') || '—'}</span>,
    },
    {
      title: 'ATT&CK',
      key: 'techniques',
      width: 180,
      ellipsis: true,
      render: (_, item) => <span className="mono" title={item.techniques.join(', ')}>{item.techniques.join(', ') || '—'}</span>,
    },
  ];

  const iocColumns: TableProps<IoC>['columns'] = [
    { title: '指标', key: 'value', width: 240, ellipsis: true, render: (_, item) => <span className="mono" title={item.value}>{item.value}</span> },
    { title: '类型', key: 'kind', width: 80, render: (_, item) => <Tag style={{ marginInlineEnd: 0 }}>{entityKindLabel(item.kind)}</Tag> },
    { title: '评分', key: 'score', width: 90, align: 'right', render: (_, item) => <span className="mono">{item.score}</span> },
    {
      title: '等级',
      key: 'level',
      width: 90,
      render: (_, item) => (
        <Tag color={severityColor(item.level)} style={{ marginInlineEnd: 0 }}>
          {severityLabel(item.level)}
        </Tag>
      ),
    },
    { title: '告警数', key: 'alerts', width: 80, align: 'right', render: (_, item) => <span className="mono">{formatCount(item.alerts)}</span> },
    {
      title: '命中信号',
      key: 'signals',
      ellipsis: true,
      render: (_, item) => <span title={item.signals.join('、')}>{item.signals.join('、') || '—'}</span>,
    },
    {
      title: 'ATT&CK',
      key: 'techniques',
      width: 180,
      ellipsis: true,
      render: (_, item) => <span className="mono" title={item.techniques.join(', ')}>{item.techniques.join(', ') || '—'}</span>,
    },
  ];

  let body;
  if (query.isPending && !query.data) {
    body = <div style={{ textAlign: 'center', padding: 64 }}><Spin /></div>;
  } else if (query.isError && !query.data) {
    body = <Alert type="error" showIcon message="加载安全报告失败" description={errorMessage(query.error)} />;
  } else if (query.data) {
    const data = query.data;
    const summary = data.summary;
    const staleErrorAlert = query.isError && (
      <Alert type="error" showIcon message="加载安全报告失败" description={errorMessage(query.error)} style={{ marginBottom: 12 }} />
    );
    const alertsBody = (
      <>
        <div className="security-filters" style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
          <Select
            value={severity}
            options={SEVERITY_OPTIONS}
            style={{ width: 140 }}
            onChange={(value) => {
              setSeverity(value as SecuritySeverity);
              setPage(1);
            }}
          />
          <Select
            value={category}
            options={CATEGORY_OPTIONS}
            style={{ width: 160 }}
            onChange={(value) => {
              setCategory(value as SecurityCategory);
              setPage(1);
            }}
          />
        </div>
        {data.total === 0 ? (
          <Empty description="暂无告警数据" />
        ) : (
          <Table<SecurityAlert>
            rowKey={(alert) => alert.id}
            size="small"
            className="packet-table"
            columns={alertColumns}
            dataSource={data.items}
            loading={query.isFetching}
            onRow={(alert) => ({
              onClick: () => {
                if (!alert.filter) return;
                navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: alert.filter }).toString()}`);
              },
              style: { cursor: alert.filter ? 'pointer' : 'default' },
            })}
            pagination={{
              current: page,
              pageSize,
              total: data.total,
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
            scroll={{ x: 1450 }}
          />
        )}
      </>
    );
    const assetsBody = data.assets.length === 0 ? (
      <Empty description="暂无资产风险数据" />
    ) : (
      <Table<AssetRisk>
        rowKey={(item) => `${item.kind}-${item.asset}`}
        size="small"
        className="packet-table"
        columns={assetColumns}
        dataSource={data.assets}
        pagination={{
          defaultPageSize: 50,
          showSizeChanger: true,
          pageSizeOptions: ['50', '100', '200'],
          showTotal: (total) => formatTableTotal(total, total),
        }}
        scroll={{ x: 1000 }}
      />
    );
    const iocsBody = data.iocs.length === 0 ? (
      <Empty description="暂无威胁指标" />
    ) : (
      <Table<IoC>
        rowKey={(item) => `${item.kind}-${item.value}`}
        size="small"
        className="packet-table"
        columns={iocColumns}
        dataSource={data.iocs}
        pagination={{
          defaultPageSize: 50,
          showSizeChanger: true,
          pageSizeOptions: ['50', '100', '200'],
          showTotal: (total) => formatTableTotal(total, total),
        }}
        scroll={{ x: 1050 }}
      />
    );
    body = (
      <>
        {staleErrorAlert}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">告警总数</div><div className="kpi-value mono">{formatCount(summary.total)}</div></div>
          <div className="kpi-card"><div className="kpi-label">严重</div><div className="kpi-value mono">{formatCount(summary.critical)}</div></div>
          <div className="kpi-card"><div className="kpi-label">高危</div><div className="kpi-value mono">{formatCount(summary.high)}</div></div>
          <div className="kpi-card"><div className="kpi-label">中危</div><div className="kpi-value mono">{formatCount(summary.medium)}</div></div>
          <div className="kpi-card"><div className="kpi-label">资产风险</div><div className="kpi-value mono">{formatCount(summary.assets)}</div></div>
          <div className="kpi-card"><div className="kpi-label">威胁指标</div><div className="kpi-value mono">{formatCount(summary.iocs)}</div></div>
        </div>
        <div className="kill-chain-strip" style={{ display: 'flex', gap: 8, marginBottom: 16, flexWrap: 'wrap' }}>
          {killChainCounts(summary).map((item) => (
            <div
              key={item.stage}
              className="kill-chain-stage"
              style={{ flex: '1 1 120px', background: '#0f1216', border: '1px solid #2a313a', borderRadius: 6, padding: '8px 12px' }}
            >
              <div className="page-subtitle">{item.label}</div>
              <div className="mono" style={{ fontSize: 18 }}>{formatCount(item.count)}</div>
            </div>
          ))}
        </div>
        <Tabs
          activeKey={tab}
          onChange={setTab}
          items={[
            { key: 'alerts', label: '告警队列', children: alertsBody },
            { key: 'assets', label: '资产风险榜', children: assetsBody },
            { key: 'iocs', label: 'IoC 指标', children: iocsBody },
          ]}
        />
      </>
    );
  }

  return (
    <Card
      title="安全分析与态势研判"
      extra={<span className="page-subtitle">基于内置诊断规则评估主机/应用层事实；点击告警行查看对应数据包</span>}
    >
      {body}
    </Card>
  );
}
