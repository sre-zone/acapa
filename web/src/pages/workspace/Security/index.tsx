import { useEffect, useState } from 'react';
import { Alert, App, Button, Card, Drawer, Empty, Input, Popconfirm, Select, Spin, Table, Tabs, Tag } from 'antd';
import type { TableProps } from 'antd';
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import {
  caseExportURL,
  createCase,
  createSuppression,
  deleteCase,
  deleteSuppression,
  getAuditEvents,
  getCases,
  getSecurityReport,
  getSuppressions,
  updateAlertTriage,
  type SecurityCategory,
  type SecuritySeverity,
  type TriageStatus,
} from '../../../api/security';
import type { AssetRisk, AuditEvent, Capture, Case, IoC, SecurityAlert, Suppression } from '../../../api/types';
import { formatCount } from '../../../lib/format';
import {
  attackTechnique,
  auditActionColor,
  auditActionLabel,
  categoryColor,
  categoryLabel,
  entityKindLabel,
  killChainCounts,
  killChainLabel,
  ruleLabel,
  securityCategoryOptions,
  securityRuleOptions,
  securitySeverityOptions,
  suppressionMatchLabel,
  suppressionMatchOptions,
  triageStatusColor,
  triageStatusLabel,
  triageStatusOptions,
  severityColor,
  severityLabel,
  type SuppressionMatchType,
} from '../../../lib/security';
import { formatLocalDateTime } from '../../../lib/time';
import { formatTableTotal } from '../../../lib/traffic';
import { useI18n } from '../../../i18n';
import type { MessageKey } from '../../../i18n';

export default function Security() {
  const capture = useOutletContext<Capture>();
  const { t, lang } = useI18n();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { message } = App.useApp();
  const severityOptions = [{ value: 'all', label: t('security.allSeverities') }, ...securitySeverityOptions(lang)];
  const categoryOptions = [{ value: 'all', label: t('security.allCategories') }, ...securityCategoryOptions(lang)];
  const listSeparator = lang === 'zh' ? '、' : ', ';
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
  const [suppressionMatchType, setSuppressionMatchType] = useState<SuppressionMatchType>('entity');
  const [suppressionValue, setSuppressionValue] = useState('');
  const [suppressionExpires, setSuppressionExpires] = useState('');
  const [suppressionNote, setSuppressionNote] = useState('');
  const [savingSuppression, setSavingSuppression] = useState(false);
  const [caseTitle, setCaseTitle] = useState('');
  const [caseNote, setCaseNote] = useState('');
  const [selectedCaseAlertIDs, setSelectedCaseAlertIDs] = useState<string[]>([]);
  const [alertMeta, setAlertMeta] = useState<Record<string, Pick<SecurityAlert, 'severity' | 'title' | 'rule_id'>>>({});
  const [creatingCase, setCreatingCase] = useState(false);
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

  useEffect(() => {
    const items = query.data?.items;
    if (!items || items.length === 0) return;
    setAlertMeta((previous) => {
      let changed = false;
      const next = { ...previous };
      for (const alert of items) {
        const meta = { severity: alert.severity, title: alert.title, rule_id: alert.rule_id };
        const existing = next[alert.id];
        if (
          !existing ||
          existing.severity !== meta.severity ||
          existing.title !== meta.title ||
          existing.rule_id !== meta.rule_id
        ) {
          next[alert.id] = meta;
          changed = true;
        }
      }
      return changed ? next : previous;
    });
  }, [query.data]);

  const suppressionsQuery = useQuery({
    queryKey: ['security', 'suppressions', capture.id],
    queryFn: () => getSuppressions(capture.id),
    refetchInterval: polling,
  });

  const casesQuery = useQuery({
    queryKey: ['security', 'cases', capture.id],
    queryFn: () => getCases(capture.id),
    refetchInterval: polling,
  });

  const auditQuery = useQuery({
    queryKey: ['security', 'audit', capture.id],
    queryFn: () => getAuditEvents(capture.id, { limit: 200 }),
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
      message.success(t('security.triage.saved'));
      setSelectedAlert((current) => (current?.id === alertID ? null : current));
      await queryClient.invalidateQueries({ queryKey: ['security'] });
    } catch (err) {
      message.error(t('security.triage.saveFailed', { error: errorMessage(err) }));
    } finally {
      setSavingTriage(false);
    }
  };

  const suppressionPlaceholderKeys: Record<SuppressionMatchType, MessageKey> = {
    entity: 'security.suppression.valuePlaceholder',
    cidr: 'security.suppression.valuePlaceholder.cidr',
    domain_suffix: 'security.suppression.valuePlaceholder.domain_suffix',
    port: 'security.suppression.valuePlaceholder.port',
    protocol: 'security.suppression.valuePlaceholder.protocol',
  };

  const addSuppression = async () => {
    const value = suppressionValue.trim();
    const note = suppressionNote.trim();
    const expires = suppressionExpires.trim();
    const existing = suppressionsQuery.data?.items.find(
      (item) => item.rule_id === suppressionRule && (item.match_type || 'entity') === suppressionMatchType && item.value === value,
    );
    setSavingSuppression(true);
    try {
      await createSuppression(capture.id, {
        rule_id: suppressionRule,
        match_type: suppressionMatchType,
        value: suppressionValue,
        note: note === '' && existing ? existing.note : suppressionNote,
        expires_at: expires === '' ? null : expires,
      });
      message.success(existing ? t('security.suppression.updated') : t('security.suppression.added'));
      setSuppressionMatchType('entity');
      setSuppressionValue('');
      setSuppressionExpires('');
      setSuppressionNote('');
      await queryClient.invalidateQueries({ queryKey: ['security'] });
    } catch (err) {
      message.error(t('security.suppression.addFailed', { error: errorMessage(err) }));
    } finally {
      setSavingSuppression(false);
    }
  };

  const removeSuppression = async (id: number) => {
    try {
      await deleteSuppression(capture.id, id);
      message.success(t('security.suppression.deleted'));
      await queryClient.invalidateQueries({ queryKey: ['security'] });
    } catch (err) {
      message.error(t('security.suppression.deleteFailed', { error: errorMessage(err) }));
    }
  };

  const createCaseHandler = async () => {
    const title = caseTitle.trim();
    const note = caseNote.trim();
    if (!title) {
      message.error(t('security.case.titleRequired'));
      return;
    }
    if (selectedCaseAlertIDs.length === 0) {
      message.error(t('security.case.alertsRequired'));
      return;
    }
    setCreatingCase(true);
    try {
      await createCase(capture.id, {
        title,
        note,
        alert_ids: selectedCaseAlertIDs,
      });
      message.success(t('security.case.created'));
      setCaseTitle('');
      setCaseNote('');
      setSelectedCaseAlertIDs([]);
      await queryClient.invalidateQueries({ queryKey: ['security'] });
    } catch (err) {
      message.error(t('security.case.createFailed', { error: errorMessage(err) }));
    } finally {
      setCreatingCase(false);
    }
  };

  const removeCase = async (caseId: number) => {
    try {
      await deleteCase(capture.id, caseId);
      message.success(t('security.case.deleted'));
      await queryClient.invalidateQueries({ queryKey: ['security'] });
    } catch (err) {
      message.error(t('security.case.deleteFailed', { error: errorMessage(err) }));
    }
  };

  const alertColumns: TableProps<SecurityAlert>['columns'] = [
    {
      title: t('security.col.severity'),
      key: 'severity',
      width: 96,
      render: (_, alert) => (
        <Tag color={severityColor(alert.severity)} style={{ marginInlineEnd: 0 }}>
          {severityLabel(alert.severity, lang)}
        </Tag>
      ),
    },
    {
      title: t('security.col.triageStatus'),
      key: 'status',
      width: 100,
      render: (_, alert) => (
        <Tag color={triageStatusColor(alert.status)} style={{ marginInlineEnd: 0 }} title={alert.note || alert.status}>
          {triageStatusLabel(alert.status, lang)}
        </Tag>
      ),
    },
    {
      title: t('security.col.ruleTitle'),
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
      title: t('security.col.killChain'),
      key: 'kill_chain',
      width: 110,
      render: (_, alert) => (
        <Tag style={{ marginInlineEnd: 0 }} title={alert.kill_chain}>
          {killChainLabel(alert.kill_chain, lang)}
        </Tag>
      ),
    },
    {
      title: t('security.col.category'),
      key: 'category',
      width: 110,
      render: (_, alert) => (
        <Tag color={categoryColor(alert.category)} style={{ marginInlineEnd: 0 }}>
          {categoryLabel(alert.category, lang)}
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
    { title: t('security.col.description'), key: 'description', width: 280, ellipsis: true, render: (_, alert) => <span title={alert.description}>{alert.description}</span> },
    {
      title: t('security.col.entities'),
      key: 'entities',
      width: 190,
      ellipsis: true,
      render: (_, alert) => {
        const text = alert.entities.map((item) => item.value).join(listSeparator);
        return <span className="mono" title={text}>{text || '—'}</span>;
      },
    },
    { title: t('security.col.evidence'), key: 'seq', width: 80, align: 'right', render: (_, alert) => <span className="mono">{alert.evidence_seq > 0 ? alert.evidence_seq : '—'}</span> },
    { title: t('security.col.firstSeen'), key: 'first', width: 165, render: (_, alert) => <span className="mono">{alert.first_ts ? formatLocalDateTime(alert.first_ts) : '—'}</span> },
    {
      title: t('common.operation'),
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
          {t('security.action.triage')}
        </Button>
      ),
    },
  ];

  const assetColumns: TableProps<AssetRisk>['columns'] = [
    { title: t('security.col.asset'), key: 'asset', width: 190, ellipsis: true, render: (_, item) => <span className="mono" title={item.asset}>{item.asset}</span> },
    { title: t('security.col.kind'), key: 'kind', width: 80, render: (_, item) => <Tag style={{ marginInlineEnd: 0 }}>{entityKindLabel(item.kind, lang)}</Tag> },
    { title: t('security.col.riskScore'), key: 'score', width: 90, align: 'right', render: (_, item) => <span className="mono">{item.score}</span> },
    { title: t('security.col.confidence'), key: 'confidence', width: 90, align: 'right', render: (_, item) => <span className="mono">{item.confidence}%</span> },
    {
      title: t('security.col.level'),
      key: 'level',
      width: 90,
      render: (_, item) => (
        <Tag color={severityColor(item.level)} style={{ marginInlineEnd: 0 }}>
          {severityLabel(item.level, lang)}
        </Tag>
      ),
    },
    { title: t('security.col.alerts'), key: 'alerts', width: 80, align: 'right', render: (_, item) => <span className="mono">{formatCount(item.alerts)}</span> },
    {
      title: t('security.col.signals'),
      key: 'signals',
      ellipsis: true,
      render: (_, item) => <span title={item.signals.join(listSeparator)}>{item.signals.join(listSeparator) || '—'}</span>,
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
    { title: t('security.col.indicator'), key: 'value', width: 240, ellipsis: true, render: (_, item) => <span className="mono" title={item.value}>{item.value}</span> },
    { title: t('security.col.kind'), key: 'kind', width: 80, render: (_, item) => <Tag style={{ marginInlineEnd: 0 }}>{entityKindLabel(item.kind, lang)}</Tag> },
    { title: t('security.col.score'), key: 'score', width: 90, align: 'right', render: (_, item) => <span className="mono">{item.score}</span> },
    { title: t('security.col.confidence'), key: 'confidence', width: 90, align: 'right', render: (_, item) => <span className="mono">{item.confidence}%</span> },
    {
      title: t('security.col.level'),
      key: 'level',
      width: 90,
      render: (_, item) => (
        <Tag color={severityColor(item.level)} style={{ marginInlineEnd: 0 }}>
          {severityLabel(item.level, lang)}
        </Tag>
      ),
    },
    { title: t('security.col.alerts'), key: 'alerts', width: 80, align: 'right', render: (_, item) => <span className="mono">{formatCount(item.alerts)}</span> },
    {
      title: t('security.col.signals'),
      key: 'signals',
      ellipsis: true,
      render: (_, item) => <span title={item.signals.join(listSeparator)}>{item.signals.join(listSeparator) || '—'}</span>,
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
      title: t('security.col.rule'),
      key: 'rule',
      width: 210,
      render: (_, item) => (
        <div>
          <div>{ruleLabel(item.rule_id, lang)}</div>
          <div className="page-subtitle mono">{item.rule_id}</div>
        </div>
      ),
    },
    {
      title: t('security.col.matchType'),
      key: 'matchType',
      width: 110,
      render: (_, item) => <span>{suppressionMatchLabel(item.match_type || 'entity', lang)}</span>,
    },
    {
      title: t('security.col.matchValue'),
      key: 'value',
      width: 220,
      ellipsis: true,
      render: (_, item) => <span className="mono" title={item.value}>{item.value || t('security.allEntities')}</span>,
    },
    {
      title: t('security.col.note'),
      key: 'note',
      ellipsis: true,
      render: (_, item) => <span title={item.note}>{item.note || '—'}</span>,
    },
    {
      title: t('security.col.expiresAt'),
      key: 'expires',
      width: 165,
      render: (_, item) => (
        <span className="mono">
          {item.expires_at ? formatLocalDateTime(item.expires_at) : t('security.suppression.neverExpires')}
        </span>
      ),
    },
    {
      title: t('security.col.createdAt'),
      key: 'created',
      width: 165,
      render: (_, item) => <span className="mono">{item.created_at ? formatLocalDateTime(item.created_at) : '—'}</span>,
    },
    {
      title: t('common.operation'),
      key: 'delete',
      width: 90,
      render: (_, item) => (
        <Popconfirm title={t('security.suppression.deleteTitle')} okText={t('security.action.delete')} cancelText={t('common.cancel')} onConfirm={() => removeSuppression(item.id)}>
          <Button size="small" danger>
            {t('security.action.delete')}
          </Button>
        </Popconfirm>
      ),
    },
  ];

  const caseColumns: TableProps<Case>['columns'] = [
    {
      title: t('security.col.case'),
      key: 'title',
      width: 260,
      render: (_, item) => (
        <div>
          <div>{item.title}</div>
          {item.note && <div className="page-subtitle">{item.note}</div>}
        </div>
      ),
    },
    {
      title: t('security.col.linkedAlerts'),
      key: 'alerts',
      width: 90,
      align: 'right',
      render: (_, item) => <span className="mono">{formatCount(item.alert_ids.length)}</span>,
    },
    {
      title: t('security.col.createdAt'),
      key: 'created',
      width: 165,
      render: (_, item) => <span className="mono">{item.created_at ? formatLocalDateTime(item.created_at) : '—'}</span>,
    },
    {
      title: t('security.col.updatedAt'),
      key: 'updated',
      width: 165,
      render: (_, item) => <span className="mono">{item.updated_at ? formatLocalDateTime(item.updated_at) : '—'}</span>,
    },
    {
      title: t('common.operation'),
      key: 'actions',
      width: 220,
      render: (_, item) => (
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <a href={caseExportURL(capture.id, item.id, 'markdown')} download>
            Markdown
          </a>
          <a href={caseExportURL(capture.id, item.id, 'json')} download>
            JSON
          </a>
          <Popconfirm title={t('security.case.deleteTitle')} okText={t('security.action.delete')} cancelText={t('common.cancel')} onConfirm={() => removeCase(item.id)}>
            <Button size="small" danger>
              {t('security.action.delete')}
            </Button>
          </Popconfirm>
        </div>
      ),
    },
  ];

  const auditColumns: TableProps<AuditEvent>['columns'] = [
    {
      title: t('security.col.time'),
      key: 'time',
      width: 165,
      render: (_, item) => <span className="mono">{item.created_at ? formatLocalDateTime(item.created_at) : '—'}</span>,
    },
    {
      title: t('security.col.action'),
      key: 'action',
      width: 110,
      render: (_, item) => (
        <Tag color={auditActionColor(item.action)} style={{ marginInlineEnd: 0 }} title={item.action}>
          {auditActionLabel(item.action, lang)}
        </Tag>
      ),
    },
    {
      title: t('security.col.target'),
      key: 'target',
      width: 220,
      ellipsis: true,
      render: (_, item) => <span className="mono" title={item.target}>{item.target || '—'}</span>,
    },
    {
      title: t('security.col.detail'),
      key: 'detail',
      ellipsis: true,
      render: (_, item) => <span title={item.detail}>{item.detail || '—'}</span>,
    },
    {
      title: t('security.col.actor'),
      key: 'actor',
      width: 100,
      render: (_, item) => <span className="mono">{item.actor}</span>,
    },
  ];

  let body;
  if (query.isPending && !query.data) {
    body = <div style={{ textAlign: 'center', padding: 64 }}><Spin /></div>;
  } else if (query.isError && !query.data) {
    body = <Alert type="error" showIcon message={t('security.loadError')} description={errorMessage(query.error)} />;
  } else if (query.data) {
    const data = query.data;
    const summary = data.summary;
    const staleErrorAlert = query.isError && (
      <Alert type="error" showIcon message={t('security.loadError')} description={errorMessage(query.error)} style={{ marginBottom: 12 }} />
    );
    const alertsBody = (
      <>
        <div className="security-filters" style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
          <Select
            value={severity}
            options={severityOptions}
            style={{ width: 140 }}
            onChange={(value) => {
              setSeverity(value as SecuritySeverity);
              setPage(1);
            }}
          />
          <Select
            value={category}
            options={categoryOptions}
            style={{ width: 160 }}
            onChange={(value) => {
              setCategory(value as SecurityCategory);
              setPage(1);
            }}
          />
        </div>
        {data.total === 0 ? (
          <Empty description={t('security.empty.alerts')} />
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
            scroll={{ x: 1650 }}
          />
        )}
      </>
    );
    const assetsBody = data.assets.length === 0 ? (
      <Empty description={t('security.empty.assets')} />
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
          showTotal: (total) => formatTableTotal(total, total, lang),
        }}
        scroll={{ x: 1090 }}
      />
    );
    const iocsBody = data.iocs.length === 0 ? (
      <Empty description={t('security.empty.iocs')} />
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
          showTotal: (total) => formatTableTotal(total, total, lang),
        }}
        scroll={{ x: 1140 }}
      />
    );
    const suppressionsBody = (() => {
      if (suppressionsQuery.isPending && !suppressionsQuery.data) {
        return <div style={{ textAlign: 'center', padding: 48 }}><Spin /></div>;
      }
      if (suppressionsQuery.isError && !suppressionsQuery.data) {
        return <Alert type="error" showIcon message={t('security.error.suppressions')} description={errorMessage(suppressionsQuery.error)} />;
      }
      const items = suppressionsQuery.data?.items ?? [];
      return (
        <>
          {suppressionsQuery.isError && (
            <Alert type="error" showIcon message={t('security.error.suppressions')} description={errorMessage(suppressionsQuery.error)} style={{ marginBottom: 12 }} />
          )}
          <div className="suppression-form" style={{ display: 'flex', gap: 8, marginBottom: 12, flexWrap: 'wrap' }}>
            <Select
              value={suppressionRule}
              options={securityRuleOptions(lang)}
              style={{ width: 190 }}
              showSearch
              optionFilterProp="label"
              aria-label={t('security.col.rule')}
              onChange={(value) => setSuppressionRule(value)}
            />
            <Select
              value={suppressionMatchType}
              options={suppressionMatchOptions(lang)}
              style={{ width: 130 }}
              aria-label={t('security.suppression.matchType')}
              onChange={(value) => setSuppressionMatchType(value as SuppressionMatchType)}
            />
            <Input
              value={suppressionValue}
              onChange={(event) => setSuppressionValue(event.target.value)}
              placeholder={t(suppressionPlaceholderKeys[suppressionMatchType])}
              style={{ width: 260 }}
            />
            <Input
              value={suppressionExpires}
              onChange={(event) => setSuppressionExpires(event.target.value)}
              placeholder={t('security.suppression.expiresPlaceholder')}
              style={{ width: 280 }}
            />
            <Input
              value={suppressionNote}
              onChange={(event) => setSuppressionNote(event.target.value)}
              placeholder={t('security.suppression.notePlaceholder')}
              style={{ width: 220 }}
            />
            <Button type="primary" loading={savingSuppression} onClick={addSuppression}>
              {t('security.suppression.add')}
            </Button>
          </div>
          {items.length === 0 ? (
            <Empty description={t('security.empty.suppressions')} />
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
                showTotal: (total) => formatTableTotal(total, total, lang),
              }}
              scroll={{ x: 1100 }}
            />
          )}
        </>
      );
    })();
    const casesBody = (() => {
      if (casesQuery.isPending && !casesQuery.data) {
        return <div style={{ textAlign: 'center', padding: 48 }}><Spin /></div>;
      }
      if (casesQuery.isError && !casesQuery.data) {
        return <Alert type="error" showIcon message={t('security.error.cases')} description={errorMessage(casesQuery.error)} />;
      }
      const items = casesQuery.data?.items ?? [];
      const alertOptions = Object.entries(alertMeta).map(([value, meta]) => ({
        value,
        label: t('security.caseAlertLabel', {
          severity: severityLabel(meta.severity, lang),
          title: meta.title,
          rule: meta.rule_id,
        }),
      }));
      return (
        <>
          {casesQuery.isError && (
            <Alert type="error" showIcon message={t('security.error.cases')} description={errorMessage(casesQuery.error)} style={{ marginBottom: 12 }} />
          )}
          <div className="case-form" style={{ display: 'flex', gap: 8, marginBottom: 12, flexWrap: 'wrap' }}>
            <Input
              value={caseTitle}
              onChange={(event) => setCaseTitle(event.target.value)}
              placeholder={t('security.case.titlePlaceholder')}
              maxLength={200}
              style={{ width: 200 }}
            />
            <Input
              value={caseNote}
              onChange={(event) => setCaseNote(event.target.value)}
              placeholder={t('security.case.notePlaceholder')}
              maxLength={2000}
              style={{ width: 240 }}
            />
            <Select
              mode="multiple"
              value={selectedCaseAlertIDs}
              options={alertOptions}
              placeholder={t('security.case.alertsPlaceholder')}
              style={{ minWidth: 320, flex: '1 1 320px' }}
              onChange={(values) => setSelectedCaseAlertIDs(values as string[])}
            />
            <Button type="primary" loading={creatingCase} onClick={createCaseHandler}>
              {t('security.case.create')}
            </Button>
          </div>
          {items.length === 0 ? (
            <Empty description={t('security.empty.cases')} />
          ) : (
            <Table<Case>
              rowKey={(item) => item.id}
              size="small"
              className="packet-table"
              columns={caseColumns}
              dataSource={items}
              loading={casesQuery.isFetching}
              pagination={{
                defaultPageSize: 50,
                showSizeChanger: true,
                pageSizeOptions: ['50', '100', '200'],
                showTotal: (total) => formatTableTotal(total, total, lang),
              }}
              scroll={{ x: 1000 }}
            />
          )}
        </>
      );
    })();
    const auditBody = (() => {
      if (auditQuery.isPending && !auditQuery.data) {
        return <div style={{ textAlign: 'center', padding: 48 }}><Spin /></div>;
      }
      if (auditQuery.isError && !auditQuery.data) {
        return <Alert type="error" showIcon message={t('security.error.audit')} description={errorMessage(auditQuery.error)} />;
      }
      const items = auditQuery.data?.items ?? [];
      return (
        <>
          {auditQuery.isError && (
            <Alert type="error" showIcon message={t('security.error.audit')} description={errorMessage(auditQuery.error)} style={{ marginBottom: 12 }} />
          )}
          {items.length === 0 ? (
            <Empty description={t('security.empty.audit')} />
          ) : (
            <Table<AuditEvent>
              rowKey={(item) => item.id}
              size="small"
              className="packet-table"
              columns={auditColumns}
              dataSource={items}
              loading={auditQuery.isFetching}
              pagination={{
                defaultPageSize: 50,
                showSizeChanger: true,
                pageSizeOptions: ['50', '100', '200'],
                showTotal: (total) =>
                  auditQuery.data && auditQuery.data.total > items.length
                    ? formatTableTotal(items.length, auditQuery.data.total, lang)
                    : formatTableTotal(total, total, lang),
              }}
              scroll={{ x: 1100 }}
            />
          )}
        </>
      );
    })();
    body = (
      <>
        {staleErrorAlert}
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">{t('security.kpi.total')}</div><div className="kpi-value mono">{formatCount(summary.total)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('security.kpi.critical')}</div><div className="kpi-value mono">{formatCount(summary.critical)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('security.kpi.high')}</div><div className="kpi-value mono">{formatCount(summary.high)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('security.kpi.medium')}</div><div className="kpi-value mono">{formatCount(summary.medium)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('security.kpi.assets')}</div><div className="kpi-value mono">{formatCount(summary.assets)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('security.kpi.iocs')}</div><div className="kpi-value mono">{formatCount(summary.iocs)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('security.kpi.suppressed')}</div><div className="kpi-value mono">{formatCount(summary.suppressed)}</div></div>
        </div>
        <div className="kill-chain-strip" style={{ display: 'flex', gap: 8, marginBottom: 16, flexWrap: 'wrap' }}>
          {killChainCounts(summary, lang).map((item) => (
            <div
              key={item.stage}
              className="kill-chain-stage"
              style={{ flex: '1 1 120px', background: 'var(--bg-layout)', border: '1px solid var(--border)', borderRadius: 6, padding: '8px 12px' }}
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
            { key: 'alerts', label: t('security.tab.alerts'), children: alertsBody },
            { key: 'assets', label: t('security.tab.assets'), children: assetsBody },
            { key: 'iocs', label: t('security.tab.iocs'), children: iocsBody },
            { key: 'cases', label: t('security.tab.cases'), children: casesBody },
            { key: 'suppressions', label: t('security.tab.suppressions'), children: suppressionsBody },
            { key: 'audit', label: t('security.tab.audit'), children: auditBody },
          ]}
        />
      </>
    );
  }

  return (
    <Card
      title={t('security.title')}
      extra={<span className="page-subtitle">{t('security.subtitle')}</span>}
    >
      {body}
      <Drawer
        open={selectedAlert !== null}
        onClose={() => {
          if (!savingTriage) setSelectedAlert(null);
        }}
        width={520}
        title={selectedAlert ? t('security.triage.titleAlert', { title: selectedAlert.title }) : t('security.triage.title')}
        destroyOnHidden
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div>
            <div className="page-subtitle" style={{ marginBottom: 4 }}>{t('security.triage.status')}</div>
            <Select
              value={triageStatus}
              options={triageStatusOptions(lang)}
              style={{ width: '100%' }}
              onChange={(value) => setTriageStatus(value as TriageStatus)}
            />
          </div>
          <div>
            <div className="page-subtitle" style={{ marginBottom: 4 }}>{t('security.triage.note')}</div>
            <Input.TextArea
              value={triageNote}
              onChange={(event) => setTriageNote(event.target.value)}
              rows={4}
              maxLength={2000}
              showCount
              placeholder={t('security.triage.notePlaceholder')}
            />
          </div>
          {selectedAlert && (
            <div className="page-subtitle">
              {t('security.triage.ruleInfo', {
                rule: ruleLabel(selectedAlert.rule_id, lang),
                ruleId: selectedAlert.rule_id,
                seq: selectedAlert.evidence_seq,
              })}
            </div>
          )}
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <Button disabled={savingTriage} onClick={() => setSelectedAlert(null)}>{t('common.cancel')}</Button>
            <Button type="primary" loading={savingTriage} onClick={saveTriage}>
              {t('security.triage.save')}
            </Button>
          </div>
        </div>
      </Drawer>
    </Card>
  );
}
