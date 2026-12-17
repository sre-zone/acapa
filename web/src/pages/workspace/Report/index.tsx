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
import { REPORT_FORMATS } from '../../../lib/report';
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
  const query = useQuery({
    queryKey: ['report', capture.id],
    queryFn: () => getCaptureReport(capture.id),
  });
  const data = query.data;

  const alertColumns: TableProps<SecurityAlert>['columns'] = [
    {
      title: '级别',
      key: 'severity',
      width: 80,
      render: (_, alert) => <Tag color={severityColor(alert.severity)}>{severityLabel(alert.severity)}</Tag>,
    },
    { title: '规则', key: 'rule', width: 150, render: (_, alert) => ruleLabel(alert.rule_id) },
    { title: '标题', key: 'title', ellipsis: true, render: (_, alert) => alert.title },
    {
      title: '状态',
      key: 'status',
      width: 90,
      render: (_, alert) => (
        <Tag color={triageStatusColor(alert.status)}>{triageStatusLabel(alert.status)}</Tag>
      ),
    },
    { title: 'ATT&CK', key: 'technique', width: 120, render: (_, alert) => alert.technique || '—' },
    {
      title: '证据包',
      key: 'evidence',
      width: 80,
      align: 'right',
      render: (_, alert) => <span className="mono">{alert.evidence_seq}</span>,
    },
    {
      title: '过滤器',
      key: 'filter',
      width: 240,
      ellipsis: true,
      render: (_, alert) => <span className="mono">{alert.filter || '—'}</span>,
    },
  ];

  const assetColumns: TableProps<AssetRisk>['columns'] = [
    { title: '资产', key: 'asset', render: (_, item) => <span className="mono">{item.asset}</span> },
    { title: '类型', key: 'kind', width: 80, render: (_, item) => entityKindLabel(item.kind) },
    { title: '分值', key: 'score', width: 80, align: 'right', render: (_, item) => <span className="mono">{item.score}</span> },
    {
      title: '等级',
      key: 'level',
      width: 90,
      render: (_, item) => <Tag color={severityColor(item.level)}>{severityLabel(item.level)}</Tag>,
    },
    {
      title: '置信度',
      key: 'confidence',
      width: 90,
      render: (_, item) => <span className="mono">{item.confidence}%</span>,
    },
    { title: '告警数', key: 'alerts', width: 80, align: 'right', render: (_, item) => <span className="mono">{item.alerts}</span> },
    { title: '技术', key: 'techniques', render: (_, item) => item.techniques.join(', ') || '—' },
  ];

  const iocColumns: TableProps<IoC>['columns'] = [
    { title: '指标', key: 'value', render: (_, item) => <span className="mono">{item.value}</span> },
    { title: '类型', key: 'kind', width: 80, render: (_, item) => entityKindLabel(item.kind) },
    { title: '分值', key: 'score', width: 80, align: 'right', render: (_, item) => <span className="mono">{item.score}</span> },
    {
      title: '等级',
      key: 'level',
      width: 90,
      render: (_, item) => <Tag color={severityColor(item.level)}>{severityLabel(item.level)}</Tag>,
    },
    {
      title: '置信度',
      key: 'confidence',
      width: 90,
      render: (_, item) => <span className="mono">{item.confidence}%</span>,
    },
    { title: '告警数', key: 'alerts', width: 80, align: 'right', render: (_, item) => <span className="mono">{item.alerts}</span> },
    { title: '技术', key: 'techniques', render: (_, item) => item.techniques.join(', ') || '—' },
  ];

  const protocolColumns: TableProps<ProtocolStat>['columns'] = [
    { title: '协议', key: 'name', render: (_, item) => item.name },
    { title: '包数', key: 'packets', align: 'right', render: (_, item) => <span className="mono">{formatCount(item.packets)}</span> },
    { title: '字节数', key: 'bytes', align: 'right', render: (_, item) => <span className="mono">{formatBytes(item.bytes)}</span> },
  ];

  const hostColumns: TableProps<HostStat>['columns'] = [
    { title: 'IP', key: 'ip', render: (_, host) => <span className="mono">{host.ip}</span> },
    { title: '主机名', key: 'hostname', render: (_, host) => host.hostname || '—' },
    { title: 'OS 猜测', key: 'os', render: (_, host) => host.os_guess || '—' },
    { title: '包数', key: 'packets', align: 'right', render: (_, host) => <span className="mono">{formatCount(host.packets)}</span> },
    { title: '字节数', key: 'bytes', align: 'right', render: (_, host) => <span className="mono">{formatBytes(host.bytes)}</span> },
  ];

  const flowColumns: TableProps<Flow>['columns'] = [
    { title: '传输', key: 'transport', width: 70, render: (_, flow) => flow.transport },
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
    { title: '服务', key: 'service', width: 90, render: (_, flow) => flow.service || '—' },
    { title: '状态', key: 'state', width: 120, render: (_, flow) => flow.state || '—' },
    { title: '包数', key: 'packets', width: 90, align: 'right', render: (_, flow) => <span className="mono">{formatCount(flow.packets)}</span> },
    { title: '字节数', key: 'bytes', width: 110, align: 'right', render: (_, flow) => <span className="mono">{formatBytes(flow.bytes)}</span> },
  ];

  const caseColumns: TableProps<Case>['columns'] = [
    { title: 'ID', key: 'id', width: 70, render: (_, item) => <span className="mono">{item.id}</span> },
    { title: '标题', key: 'title', render: (_, item) => item.title },
    {
      title: '关联告警数',
      key: 'alerts',
      width: 110,
      align: 'right',
      render: (_, item) => <span className="mono">{item.alert_ids.length}</span>,
    },
    { title: '备注', key: 'note', ellipsis: true, render: (_, item) => item.note || '—' },
  ];

  const suppressionColumns: TableProps<Suppression>['columns'] = [
    { title: 'ID', key: 'id', width: 70, render: (_, item) => <span className="mono">{item.id}</span> },
    { title: '规则', key: 'rule', render: (_, item) => ruleLabel(item.rule_id) },
    { title: '实体值', key: 'value', render: (_, item) => item.value || '全部实体' },
    { title: '备注', key: 'note', ellipsis: true, render: (_, item) => item.note || '—' },
  ];

  const summaryColumns: TableProps<SummaryRow>['columns'] = [
    { title: '项目', dataIndex: 'label', key: 'label' },
    { title: '数量', dataIndex: 'value', key: 'value', align: 'right', render: (value: string) => <span className="mono">{value}</span> },
  ];

  const staleErrorAlert = query.isError && data && (
    <Alert
      type="error"
      showIcon
      message="刷新报告失败"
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
        message="加载分析报告失败"
        description={errorMessage(query.error)}
        action={
          <Button size="small" onClick={() => query.refetch()}>
            重试
          </Button>
        }
      />
    );
  } else if (!data) {
    body = <Alert type="warning" showIcon message="暂无报告数据" />;
  } else {
    const summaryRows: SummaryRow[] = [
      { key: 'dns', label: 'DNS 事务', value: formatCount(data.dns.total) },
      { key: 'http', label: 'HTTP 事务', value: formatCount(data.http.total) },
      { key: 'tls', label: 'TLS 会话', value: formatCount(data.tls.total) },
      { key: 'certs', label: '证书', value: formatCount(data.certificates.total) },
      { key: 'credentials', label: '明文凭据', value: formatCount(data.credentials.total) },
      { key: 'files', label: '提取文件', value: formatCount(data.files.total) },
    ];
    body = (
      <>
        {staleErrorAlert}
        {isActiveStatus(capture.status) && (
          <Alert
            type="info"
            showIcon
            message="文件正在解析，报告数据可能不完整；解析完成后会自动刷新。"
            style={{ marginBottom: 12 }}
          />
        )}
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 16 }}>
          {REPORT_FORMATS.map((item) => (
            <Button key={item.format} href={reportExportURL(capture.id, item.format)} title={item.description}>
              {item.label}
            </Button>
          ))}
          <Button onClick={() => query.refetch()} loading={query.isFetching}>
            刷新
          </Button>
        </div>
        <div className="kpi-grid">
          <div className="kpi-card">
            <div className="kpi-label">数据包</div>
            <div className="kpi-value mono">{formatCount(data.capture.packet_count)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">字节数</div>
            <div className="kpi-value mono">{formatBytes(data.capture.total_bytes)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">时长</div>
            <div className="kpi-value mono">{formatDuration(data.capture.duration_s)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">告警</div>
            <div className="kpi-value mono">{formatCount(data.security.summary.total)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">资产</div>
            <div className="kpi-value mono">{formatCount(data.security.summary.assets)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">IoC</div>
            <div className="kpi-value mono">{formatCount(data.security.summary.iocs)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">明文凭据</div>
            <div className="kpi-value mono">{formatCount(data.credentials.total)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">提取文件</div>
            <div className="kpi-value mono">{formatCount(data.files.total)}</div>
          </div>
        </div>
        <Card size="small" title="安全态势" style={{ marginBottom: 12 }}>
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
              showTotal: (total) => `共 ${formatCount(total)} 条`,
            }}
          />
        </Card>
        <Card size="small" title="资产风险与 IoC" style={{ marginBottom: 12 }}>
          <div className="page-subtitle" style={{ marginBottom: 8 }}>
            资产风险榜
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
              showTotal: (total) => `共 ${formatCount(total)} 条`,
            }}
          />
          <div className="page-subtitle" style={{ margin: '16px 0 8px' }}>
            IoC 指标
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
              showTotal: (total) => `共 ${formatCount(total)} 条`,
            }}
          />
        </Card>
        <Card size="small" title="流量概览" style={{ marginBottom: 12 }}>
          <div className="page-subtitle" style={{ marginBottom: 8 }}>
            协议分布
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
            主机清单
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
            流（按字节数降序）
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
        <Card size="small" title="应用层摘要" style={{ marginBottom: 12 }}>
          <Table<SummaryRow>
            rowKey={(item) => item.key}
            size="small"
            columns={summaryColumns}
            dataSource={summaryRows}
            pagination={false}
          />
        </Card>
        <Card size="small" title="案件与抑制规则">
          <div className="page-subtitle" style={{ marginBottom: 8 }}>
            案件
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
            抑制规则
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
      title="分析报告"
      extra={<span className="page-subtitle">汇总当前捕获的流量、应用层与安全研判结果；报告按需生成</span>}
    >
      {body}
    </Card>
  );
}
