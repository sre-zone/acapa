import { useEffect, useState } from 'react';
import { Alert, App, Button, Card, Drawer, Empty, Input, Popconfirm, Select, Spin, Table, Tabs, Tag } from 'antd';
import type { TableProps } from 'antd';
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import {
  createSuppression,
  deleteSuppression,
  getSecurityReport,
  getSuppressions,
  updateAlertTriage,
  type SecurityCategory,
  type SecuritySeverity,
  type TriageStatus,
} from '../../../api/security';
import type { AssetRisk, Capture, IoC, SecurityAlert, Suppression } from '../../../api/types';
import { formatCount } from '../../../lib/format';
import {
  attackTechnique,
  categoryColor,
  categoryLabel,
  entityKindLabel,
  killChainCounts,
  killChainLabel,
  ruleLabel,
  SECURITY_CATEGORIES,
  SECURITY_RULES,
  SECURITY_SEVERITIES,
  TRIAGE_STATUS_OPTIONS,
  triageStatusColor,
  triageStatusLabel,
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
  const queryClient = useQueryClient();
  const { message } = App.useApp();
  const [severity, setSeverity] = useState<SecuritySeverity>('all');
  const [category, setCategory] = useState<SecurityCategory>('all');
  const [tab, setTab] = useState('alerts');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const [selectedAlert, setSelectedAlert] = useState<SecurityAlert | null>(null);
  const [triageStatus, setTriageStatus] = useState<TriageStatus>('pending');
  const [triageNote, setTriageNote] = useState('');
  const [savingTriage, setSavingTriage] = useState(false);
  const [suppressionRule, setSuppressionRule] = useState('port_scan');
  const [suppressionValue, setSuppressionValue] = useState('');
  const [suppressionNote, setSuppressionNote] = useState('');
  const [savingSuppression, setSavingSuppression] = useState(false);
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

  const suppressionsQuery = useQuery({
    queryKey: ['security', 'suppressions', capture.id],
    queryFn: () => getSuppressions(capture.id),
    refetchInterval: polling,
  });

  const openTriage = (alert: SecurityAlert) => {
    setSelectedAlert(alert);
    setTriageStatus((alert.status || 'pending') as TriageStatus);
    setTriageNote(alert.note ?? '');
  };

  const saveTriage = async () => {
    if (!selectedAlert) return;
    const alertID = selectedAlert.id;
    setSavingTriage(true);
    try {
      await updateAlertTriage(capture.id, alertID, { status: triageStatus, note: triageNote });
      message.success('研判状态已保存');
      setSelectedAlert((current) => (current?.id === alertID ? null : current));
      await queryClient.invalidateQueries({ queryKey: ['security'] });
    } catch (err) {
      message.error(`保存研判失败：${errorMessage(err)}`);
    } finally {
      setSavingTriage(false);
    }
  };

  const addSuppression = async () => {
    const value = suppressionValue.trim();
    const note = suppressionNote.trim();
    const existing = suppressionsQuery.data?.items.find(
      (item) => item.rule_id === suppressionRule && item.value === value,
    );
    setSavingSuppression(true);
    try {
      await createSuppression(capture.id, {
        rule_id: suppressionRule,
        value: suppressionValue,
        note: note === '' && existing ? existing.note : suppressionNote,
      });
      message.success(existing ? '抑制规则已更新' : '抑制规则已添加');
      setSuppressionValue('');
      setSuppressionNote('');
      await queryClient.invalidateQueries({ queryKey: ['security'] });
    } catch (err) {
      message.error(`添加抑制规则失败：${errorMessage(err)}`);
    } finally {
      setSavingSuppression(false);
    }
  };

  const removeSuppression = async (id: number) => {
    try {
      await deleteSuppression(capture.id, id);
      message.success('抑制规则已删除');
      await queryClient.invalidateQueries({ queryKey: ['security'] });
    } catch (err) {
      message.error(`删除抑制规则失败：${errorMessage(err)}`);
    }
  };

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
      title: '研判状态',
      key: 'status',
      width: 100,
      render: (_, alert) => (
        <Tag color={triageStatusColor(alert.status)} style={{ marginInlineEnd: 0 }} title={alert.note || alert.status}>
          {triageStatusLabel(alert.status)}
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
    {
      title: '操作',
      key: 'triage',
      width: 90,
      fixed: 'right',
      render: (_, alert) => (
        <Button
          size="small"
          onClick={(event) => {
            event.stopPropagation();
            openTriage(alert);
          }}
        >
          研判
        </Button>
      ),
    },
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

  const suppressionColumns: TableProps<Suppression>['columns'] = [
    {
      title: '规则',
      key: 'rule',
      width: 210,
      render: (_, item) => (
        <div>
          <div>{ruleLabel(item.rule_id)}</div>
          <div className="page-subtitle mono">{item.rule_id}</div>
        </div>
      ),
    },
    {
      title: '匹配值',
      key: 'value',
      width: 220,
      ellipsis: true,
      render: (_, item) => <span className="mono" title={item.value}>{item.value || '全部实体'}</span>,
    },
    {
      title: '备注',
      key: 'note',
      ellipsis: true,
      render: (_, item) => <span title={item.note}>{item.note || '—'}</span>,
    },
    {
      title: '创建时间',
      key: 'created',
      width: 165,
      render: (_, item) => <span className="mono">{item.created_at ? formatLocalDateTime(item.created_at) : '—'}</span>,
    },
    {
      title: '操作',
      key: 'delete',
      width: 90,
      render: (_, item) => (
        <Popconfirm title="删除这条抑制规则？" okText="删除" cancelText="取消" onConfirm={() => removeSuppression(item.id)}>
          <Button size="small" danger>
            删除
          </Button>
        </Popconfirm>
      ),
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
            scroll={{ x: 1650 }}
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
    const suppressionsBody = (() => {
      if (suppressionsQuery.isPending && !suppressionsQuery.data) {
        return <div style={{ textAlign: 'center', padding: 48 }}><Spin /></div>;
      }
      if (suppressionsQuery.isError && !suppressionsQuery.data) {
        return <Alert type="error" showIcon message="加载抑制规则失败" description={errorMessage(suppressionsQuery.error)} />;
      }
      const items = suppressionsQuery.data?.items ?? [];
      return (
        <>
          {suppressionsQuery.isError && (
            <Alert type="error" showIcon message="加载抑制规则失败" description={errorMessage(suppressionsQuery.error)} style={{ marginBottom: 12 }} />
          )}
          <div className="suppression-form" style={{ display: 'flex', gap: 8, marginBottom: 12, flexWrap: 'wrap' }}>
            <Select
              value={suppressionRule}
              options={SECURITY_RULES}
              style={{ width: 190 }}
              onChange={(value) => setSuppressionRule(value)}
            />
            <Input
              value={suppressionValue}
              onChange={(event) => setSuppressionValue(event.target.value)}
              placeholder="匹配实体值（留空抑制整条规则）"
              style={{ width: 260 }}
            />
            <Input
              value={suppressionNote}
              onChange={(event) => setSuppressionNote(event.target.value)}
              placeholder="抑制备注（可选）"
              style={{ width: 220 }}
            />
            <Button type="primary" loading={savingSuppression} onClick={addSuppression}>
              添加抑制
            </Button>
          </div>
          {items.length === 0 ? (
            <Empty description="暂无抑制规则" />
          ) : (
            <Table<Suppression>
              rowKey={(item) => item.id}
              size="small"
              className="packet-table"
              columns={suppressionColumns}
              dataSource={items}
              loading={suppressionsQuery.isFetching}
              pagination={{
                defaultPageSize: 50,
                showSizeChanger: true,
                pageSizeOptions: ['50', '100', '200'],
                showTotal: (total) => formatTableTotal(total, total),
              }}
              scroll={{ x: 900 }}
            />
          )}
        </>
      );
    })();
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
          <div className="kpi-card"><div className="kpi-label">已抑制</div><div className="kpi-value mono">{formatCount(summary.suppressed)}</div></div>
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
            { key: 'suppressions', label: '抑制规则', children: suppressionsBody },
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
      <Drawer
        open={selectedAlert !== null}
        onClose={() => {
          if (!savingTriage) setSelectedAlert(null);
        }}
        width={520}
        title={selectedAlert ? `研判告警：${selectedAlert.title}` : '研判告警'}
        destroyOnHidden
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div>
            <div className="page-subtitle" style={{ marginBottom: 4 }}>研判状态</div>
            <Select
              value={triageStatus}
              options={TRIAGE_STATUS_OPTIONS}
              style={{ width: '100%' }}
              onChange={(value) => setTriageStatus(value as TriageStatus)}
            />
          </div>
          <div>
            <div className="page-subtitle" style={{ marginBottom: 4 }}>备注</div>
            <Input.TextArea
              value={triageNote}
              onChange={(event) => setTriageNote(event.target.value)}
              rows={4}
              maxLength={2000}
              showCount
              placeholder="研判备注（可选）"
            />
          </div>
          {selectedAlert && (
            <div className="page-subtitle">
              规则 {ruleLabel(selectedAlert.rule_id)}（{selectedAlert.rule_id}）· 证据包 #{selectedAlert.evidence_seq}
            </div>
          )}
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <Button disabled={savingTriage} onClick={() => setSelectedAlert(null)}>取消</Button>
            <Button type="primary" loading={savingTriage} onClick={saveTriage}>
              保存研判
            </Button>
          </div>
        </div>
      </Drawer>
    </Card>
  );
}
