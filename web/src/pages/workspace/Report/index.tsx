import { Alert, Button, Card, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import { getCaptureReport, reportExportURL } from '../../../api/report';
import type {
  AssetRisk,
  Capture,
  Case,
  Flow,
  HostStat,
  IoC,
  ProtocolStat,
  SecurityAlert,
  Suppression,
} from '../../../api/types';
import { formatBytes, formatCount, formatDuration } from '../../../lib/format';
import { reportFormats } from '../../../lib/report';
import { useI18n } from '../../../i18n';
import {
  entityKindLabel,
  ruleLabel,
  severityColor,
  severityLabel,
  triageStatusColor,
  triageStatusLabel,
} from '../../../lib/security';

interface SummaryRow {
  key: string;
  label: string;
  value: string;
}

export default function Report() {
  const capture = useOutletContext<Capture>();
  const { t, lang } = useI18n();
  const query = useQuery({
    queryKey: ['report', capture.id],
    queryFn: () => getCaptureReport(capture.id),
  });
  const data = query.data;

  const alertColumns: TableProps<SecurityAlert>['columns'] = [
    {
      title: t('report.col.severity'),
      key: 'severity',
      width: 80,
      render: (_, alert) => <Tag color={severityColor(alert.severity)}>{severityLabel(alert.severity, lang)}</Tag>,
    },
    { title: t('report.col.rule'), key: 'rule', width: 150, render: (_, alert) => ruleLabel(alert.rule_id, lang) },
    { title: t('report.col.title'), key: 'title', ellipsis: true, render: (_, alert) => alert.title },
    {
      title: t('report.col.status'),
      key: 'status',
      width: 90,
      render: (_, alert) => (
        <Tag color={triageStatusColor(alert.status)}>{triageStatusLabel(alert.status, lang)}</Tag>
      ),
    },
    { title: 'ATT&CK', key: 'technique', width: 120, render: (_, alert) => alert.technique || '—' },
    {
      title: t('report.col.evidence'),
      key: 'evidence',
      width: 80,
      align: 'right',
      render: (_, alert) => <span className="mono">{alert.evidence_seq}</span>,
    },
    {
      title: t('report.col.filter'),
      key: 'filter',
      width: 240,
      ellipsis: true,
      render: (_, alert) => <span className="mono">{alert.filter || '—'}</span>,
    },
  ];

  const assetColumns: TableProps<AssetRisk>['columns'] = [
    { title: t('report.col.asset'), key: 'asset', render: (_, item) => <span className="mono">{item.asset}</span> },
    { title: t('report.col.kind'), key: 'kind', width: 80, render: (_, item) => entityKindLabel(item.kind, lang) },
    { title: t('report.col.score'), key: 'score', width: 80, align: 'right', render: (_, item) => <span className="mono">{item.score}</span> },
    {
      title: t('report.col.level'),
      key: 'level',
      width: 90,
      render: (_, item) => <Tag color={severityColor(item.level)}>{severityLabel(item.level, lang)}</Tag>,
    },
    {
      title: t('report.col.confidence'),
      key: 'confidence',
      width: 90,
      render: (_, item) => <span className="mono">{item.confidence}%</span>,
    },
    { title: t('report.col.alerts'), key: 'alerts', width: 80, align: 'right', render: (_, item) => <span className="mono">{item.alerts}</span> },
    { title: t('report.col.techniques'), key: 'techniques', render: (_, item) => item.techniques.join(', ') || '—' },
  ];

  const iocColumns: TableProps<IoC>['columns'] = [
    { title: t('report.col.indicator'), key: 'value', render: (_, item) => <span className="mono">{item.value}</span> },
    { title: t('report.col.kind'), key: 'kind', width: 80, render: (_, item) => entityKindLabel(item.kind, lang) },
    { title: t('report.col.score'), key: 'score', width: 80, align: 'right', render: (_, item) => <span className="mono">{item.score}</span> },
    {
      title: t('report.col.level'),
      key: 'level',
      width: 90,
      render: (_, item) => <Tag color={severityColor(item.level)}>{severityLabel(item.level, lang)}</Tag>,
    },
    {
      title: t('report.col.confidence'),
      key: 'confidence',
      width: 90,
      render: (_, item) => <span className="mono">{item.confidence}%</span>,
    },
    { title: t('report.col.alerts'), key: 'alerts', width: 80, align: 'right', render: (_, item) => <span className="mono">{item.alerts}</span> },
    { title: t('report.col.techniques'), key: 'techniques', render: (_, item) => item.techniques.join(', ') || '—' },
  ];

  const protocolColumns: TableProps<ProtocolStat>['columns'] = [
    { title: t('report.col.protocol'), key: 'name', render: (_, item) => item.name },
    { title: t('common.packets'), key: 'packets', align: 'right', render: (_, item) => <span className="mono">{formatCount(item.packets)}</span> },
    { title: t('common.bytes'), key: 'bytes', align: 'right', render: (_, item) => <span className="mono">{formatBytes(item.bytes)}</span> },
  ];

  const hostColumns: TableProps<HostStat>['columns'] = [
    { title: 'IP', key: 'ip', render: (_, host) => <span className="mono">{host.ip}</span> },
    { title: t('report.col.hostname'), key: 'hostname', render: (_, host) => host.hostname || '—' },
    { title: t('report.col.os'), key: 'os', render: (_, host) => host.os_guess || '—' },
    { title: t('common.packets'), key: 'packets', align: 'right', render: (_, host) => <span className="mono">{formatCount(host.packets)}</span> },
    { title: t('common.bytes'), key: 'bytes', align: 'right', render: (_, host) => <span className="mono">{formatBytes(host.bytes)}</span> },
  ];

  const flowColumns: TableProps<Flow>['columns'] = [
    { title: t('report.col.transport'), key: 'transport', width: 70, render: (_, flow) => flow.transport },
    {
      title: 'A',
      key: 'a',
      render: (_, flow) => <span className="mono">{flow.a_ip}:{flow.a_port}</span>,
    },
    {
      title: 'B',
      key: 'b',
      render: (_, flow) => <span className="mono">{flow.b_ip}:{flow.b_port}</span>,
    },
    { title: t('report.col.service'), key: 'service', width: 90, render: (_, flow) => flow.service || '—' },
    { title: t('report.col.state'), key: 'state', width: 120, render: (_, flow) => flow.state || '—' },
    { title: t('common.packets'), key: 'packets', width: 90, align: 'right', render: (_, flow) => <span className="mono">{formatCount(flow.packets)}</span> },
    { title: t('common.bytes'), key: 'bytes', width: 110, align: 'right', render: (_, flow) => <span className="mono">{formatBytes(flow.bytes)}</span> },
  ];

  const caseColumns: TableProps<Case>['columns'] = [
    { title: 'ID', key: 'id', width: 70, render: (_, item) => <span className="mono">{item.id}</span> },
    { title: t('report.col.title'), key: 'title', render: (_, item) => item.title },
    {
      title: t('report.col.caseAlerts'),
      key: 'alerts',
      width: 110,
      align: 'right',
      render: (_, item) => <span className="mono">{item.alert_ids.length}</span>,
    },
    { title: t('report.col.note'), key: 'note', ellipsis: true, render: (_, item) => item.note || '—' },
  ];

  const suppressionColumns: TableProps<Suppression>['columns'] = [
    { title: 'ID', key: 'id', width: 70, render: (_, item) => <span className="mono">{item.id}</span> },
    { title: t('report.col.rule'), key: 'rule', render: (_, item) => ruleLabel(item.rule_id, lang) },
    { title: t('report.col.entityValue'), key: 'value', render: (_, item) => item.value || t('report.allEntities') },
    { title: t('report.col.note'), key: 'note', ellipsis: true, render: (_, item) => item.note || '—' },
  ];

  const summaryColumns: TableProps<SummaryRow>['columns'] = [
    { title: t('report.col.item'), dataIndex: 'label', key: 'label' },
    { title: t('report.col.count'), dataIndex: 'value', key: 'value', align: 'right', render: (value: string) => <span className="mono">{value}</span> },
  ];

  const staleErrorAlert = query.isError && data && (
    <Alert
      type="error"
      showIcon
      message={t('report.refreshError')}
      description={errorMessage(query.error)}
      style={{ marginBottom: 12 }}
    />
  );

  let body;
  if (query.isPending && !data) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (query.isError && !data) {
    body = (
      <Alert
        type="error"
        showIcon
        message={t('report.loadError')}
        description={errorMessage(query.error)}
        action={
          <Button size="small" onClick={() => query.refetch()}>
            {t('report.retry')}
          </Button>
        }
      />
    );
  } else if (!data) {
    body = <Alert type="warning" showIcon message={t('report.empty')} />;
  } else {
    const summaryRows: SummaryRow[] = [
      { key: 'dns', label: t('report.summary.dns'), value: formatCount(data.dns.total) },
      { key: 'http', label: t('report.summary.http'), value: formatCount(data.http.total) },
      { key: 'tls', label: t('report.summary.tls'), value: formatCount(data.tls.total) },
      { key: 'certs', label: t('report.summary.certs'), value: formatCount(data.certificates.total) },
      { key: 'credentials', label: t('report.summary.credentials'), value: formatCount(data.credentials.total) },
      { key: 'files', label: t('report.summary.files'), value: formatCount(data.files.total) },
    ];
    body = (
      <>
        {staleErrorAlert}
        {isActiveStatus(capture.status) && (
          <Alert
            type="info"
            showIcon
            message={t('report.parsingNote')}
            style={{ marginBottom: 12 }}
          />
        )}
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 16 }}>
          {reportFormats(lang).map((item) => (
            <Button key={item.format} href={reportExportURL(capture.id, item.format)} title={item.description}>
              {item.label}
            </Button>
          ))}
          <Button onClick={() => query.refetch()} loading={query.isFetching}>
            {t('report.refresh')}
          </Button>
        </div>
        <div className="kpi-grid">
          <div className="kpi-card">
            <div className="kpi-label">{t('report.kpi.packets')}</div>
            <div className="kpi-value mono">{formatCount(data.capture.packet_count)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">{t('report.kpi.bytes')}</div>
            <div className="kpi-value mono">{formatBytes(data.capture.total_bytes)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">{t('report.kpi.duration')}</div>
            <div className="kpi-value mono">{formatDuration(data.capture.duration_s)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">{t('report.kpi.alerts')}</div>
            <div className="kpi-value mono">{formatCount(data.security.summary.total)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">{t('report.kpi.assets')}</div>
            <div className="kpi-value mono">{formatCount(data.security.summary.assets)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">{t('report.kpi.iocs')}</div>
            <div className="kpi-value mono">{formatCount(data.security.summary.iocs)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">{t('report.kpi.credentials')}</div>
            <div className="kpi-value mono">{formatCount(data.credentials.total)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">{t('report.kpi.files')}</div>
            <div className="kpi-value mono">{formatCount(data.files.total)}</div>
          </div>
        </div>
        <Card size="small" title={t('report.card.security')} style={{ marginBottom: 12 }}>
          <Table<SecurityAlert>
            rowKey={(alert) => alert.id}
            size="small"
            className="packet-table"
            columns={alertColumns}
            dataSource={data.security.items}
            scroll={{ x: 1000 }}
            pagination={{
              pageSize: 20,
              showSizeChanger: false,
              showTotal: (total) => t('common.total', { total: formatCount(total) }),
            }}
          />
        </Card>
        <Card size="small" title={t('report.card.assetsIocs')} style={{ marginBottom: 12 }}>
          <div className="page-subtitle" style={{ marginBottom: 8 }}>
            {t('report.assetRanking')}
          </div>
          <Table<AssetRisk>
            rowKey={(item) => `${item.kind}:${item.asset}`}
            size="small"
            className="packet-table"
            columns={assetColumns}
            dataSource={data.security.assets}
            scroll={{ x: 900 }}
            pagination={{
              pageSize: 10,
              showSizeChanger: false,
              showTotal: (total) => t('common.total', { total: formatCount(total) }),
            }}
          />
          <div className="page-subtitle" style={{ margin: '16px 0 8px' }}>
            {t('report.iocList')}
          </div>
          <Table<IoC>
            rowKey={(item) => `${item.kind}:${item.value}`}
            size="small"
            className="packet-table"
            columns={iocColumns}
            dataSource={data.security.iocs}
            scroll={{ x: 900 }}
            pagination={{
              pageSize: 10,
              showSizeChanger: false,
              showTotal: (total) => t('common.total', { total: formatCount(total) }),
            }}
          />
        </Card>
        <Card size="small" title={t('report.card.traffic')} style={{ marginBottom: 12 }}>
          <div className="page-subtitle" style={{ marginBottom: 8 }}>
            {t('report.protocols')}
          </div>
          <Table<ProtocolStat>
            rowKey={(item) => item.name}
            size="small"
            className="packet-table"
            columns={protocolColumns}
            dataSource={data.protocols}
            pagination={false}
            scroll={{ x: 600 }}
          />
          <div className="page-subtitle" style={{ margin: '16px 0 8px' }}>
            {t('report.hosts')}
          </div>
          <Table<HostStat>
            rowKey={(item) => item.ip}
            size="small"
            className="packet-table"
            columns={hostColumns}
            dataSource={data.hosts.items}
            pagination={false}
            scroll={{ x: 800 }}
          />
          <div className="page-subtitle" style={{ margin: '16px 0 8px' }}>
            {t('report.flows')}
          </div>
          <Table<Flow>
            rowKey={(item) => `${item.transport}:${item.a_ip}:${item.a_port}:${item.b_ip}:${item.b_port}`}
            size="small"
            className="packet-table"
            columns={flowColumns}
            dataSource={data.flows.items}
            pagination={false}
            scroll={{ x: 900 }}
          />
        </Card>
        <Card size="small" title={t('report.card.application')} style={{ marginBottom: 12 }}>
          <Table<SummaryRow>
            rowKey={(item) => item.key}
            size="small"
            columns={summaryColumns}
            dataSource={summaryRows}
            pagination={false}
          />
        </Card>
        <Card size="small" title={t('report.card.workflow')}>
          <div className="page-subtitle" style={{ marginBottom: 8 }}>
            {t('report.cases')}
          </div>
          <Table<Case>
            rowKey={(item) => item.id}
            size="small"
            className="packet-table"
            columns={caseColumns}
            dataSource={data.cases}
            pagination={false}
            scroll={{ x: 600 }}
          />
          <div className="page-subtitle" style={{ margin: '16px 0 8px' }}>
            {t('report.suppressions')}
          </div>
          <Table<Suppression>
            rowKey={(item) => item.id}
            size="small"
            className="packet-table"
            columns={suppressionColumns}
            dataSource={data.suppressions}
            pagination={false}
            scroll={{ x: 600 }}
          />
        </Card>
      </>
    );
  }

  return (
    <Card
      title={t('report.title')}
      extra={<span className="page-subtitle">{t('report.subtitle')}</span>}
    >
      {body}
    </Card>
  );
}
