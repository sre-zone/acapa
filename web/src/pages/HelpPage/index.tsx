import { Card, Table } from 'antd';
import type { TableProps } from 'antd';
import { Link } from 'react-router';
import { LanguageSwitch } from '../../components/LanguageSwitch';
import { ThemeToggle } from '../../components/ThemeToggle';
import { helpApiEndpoints, helpFilterExamples, helpShortcuts } from '../../lib/help';
import type { HelpAPIEndpoint, HelpFilterExample, HelpShortcut } from '../../lib/help';
import { reportFormats } from '../../lib/report';
import type { ReportFormatOption } from '../../lib/report';
import { securityRuleOptions } from '../../lib/security';
import { useI18n } from '../../i18n';
import type { MessageKey } from '../../i18n';

const WORKSPACE_VIEWS: Array<{ nameKey: MessageKey; descKey: MessageKey }> = [
  { nameKey: 'help.viewName.overview', descKey: 'help.viewDesc.overview' },
  { nameKey: 'help.viewName.packets', descKey: 'help.viewDesc.packets' },
  { nameKey: 'help.viewName.layers', descKey: 'help.viewDesc.layers' },
  { nameKey: 'help.viewName.conversations', descKey: 'help.viewDesc.conversations' },
  { nameKey: 'help.viewName.flows', descKey: 'help.viewDesc.flows' },
  { nameKey: 'help.viewName.charts', descKey: 'help.viewDesc.charts' },
  { nameKey: 'help.viewName.topology', descKey: 'help.viewDesc.topology' },
  { nameKey: 'help.viewName.app', descKey: 'help.viewDesc.app' },
  { nameKey: 'help.viewName.security', descKey: 'help.viewDesc.security' },
  { nameKey: 'help.viewName.hosts', descKey: 'help.viewDesc.hosts' },
  { nameKey: 'help.viewName.report', descKey: 'help.viewDesc.report' },
];

export default function HelpPage() {
  const { t, lang } = useI18n();
  const filterColumns: TableProps<HelpFilterExample>['columns'] = [
    { title: t('help.col.expression'), dataIndex: 'expression', key: 'expression', render: (value: string) => <span className="mono">{value}</span> },
    { title: t('help.col.description'), dataIndex: 'description', key: 'description' },
  ];
  const shortcutColumns: TableProps<HelpShortcut>['columns'] = [
    { title: t('help.col.keys'), dataIndex: 'keys', key: 'keys', width: 120, render: (value: string) => <span className="mono">{value}</span> },
    { title: t('help.col.action'), dataIndex: 'description', key: 'description' },
  ];
  const ruleColumns: TableProps<{ value: string; label: string }>['columns'] = [
    { title: t('help.col.ruleId'), dataIndex: 'value', key: 'value', width: 220, render: (value: string) => <span className="mono">{value}</span> },
    { title: t('help.col.description'), dataIndex: 'label', key: 'label' },
  ];
  const exportColumns: TableProps<ReportFormatOption>['columns'] = [
    { title: t('help.col.format'), dataIndex: 'format', key: 'format', width: 120, render: (value: string) => <span className="mono">{value}</span> },
    { title: t('help.col.entry'), dataIndex: 'label', key: 'label', width: 180 },
    { title: t('help.col.description'), dataIndex: 'description', key: 'description' },
  ];
  const apiColumns: TableProps<HelpAPIEndpoint>['columns'] = [
    { title: t('help.col.method'), dataIndex: 'method', key: 'method', width: 90, render: (value: string) => <span className="mono">{value}</span> },
    { title: t('help.col.path'), dataIndex: 'path', key: 'path', render: (value: string) => <span className="mono">{value}</span> },
    { title: t('help.col.description'), dataIndex: 'description', key: 'description' },
  ];
  const viewColumns: TableProps<{ name: string; summary: string }>['columns'] = [
    { title: t('help.col.view'), dataIndex: 'name', key: 'name', width: 160 },
    { title: t('help.col.usage'), dataIndex: 'summary', key: 'summary' },
  ];

  return (
    <div className="page">
      <div className="page-header">
        <h1>{t('help.title')}</h1>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 12 }}>
          <LanguageSwitch />
          <ThemeToggle />
          <Link to="/">{t('help.back')}</Link>
        </span>
      </div>
      <Card title={t('help.quickStart')} style={{ marginBottom: 12 }}>
        <ol style={{ margin: 0, paddingLeft: 20, lineHeight: 1.9 }}>
          <li>{t('help.step.upload')}</li>
          <li>{t('help.step.open')}</li>
          <li>{t('help.step.navigate')}</li>
          <li>{t('help.step.report')}</li>
        </ol>
      </Card>
      <Card title={t('help.filtersTitle')} style={{ marginBottom: 12 }}>
        <p className="page-subtitle" style={{ marginTop: 0 }}>
          {t('help.filtersHint')}
        </p>
        <Table<HelpFilterExample>
          rowKey={(item) => item.expression}
          size="small"
          className="packet-table"
          columns={filterColumns}
          dataSource={helpFilterExamples(lang)}
          pagination={false}
          scroll={{ x: 'max-content' }}
        />
      </Card>
      <Card title={t('help.shortcutsTitle')} style={{ marginBottom: 12 }}>
        <Table<HelpShortcut>
          rowKey={(item) => item.keys}
          size="small"
          columns={shortcutColumns}
          dataSource={helpShortcuts(lang)}
          pagination={false}
          scroll={{ x: 'max-content' }}
        />
      </Card>
      <Card title={t('help.viewsTitle')} style={{ marginBottom: 12 }}>
        <Table<{ name: string; summary: string }>
          rowKey="name"
          size="small"
          columns={viewColumns}
          dataSource={WORKSPACE_VIEWS.map((item) => ({ name: t(item.nameKey), summary: t(item.descKey) }))}
          pagination={false}
          scroll={{ x: 'max-content' }}
        />
      </Card>
      <Card title={t('help.rulesTitle')} style={{ marginBottom: 12 }}>
        <Table<{ value: string; label: string }>
          rowKey="value"
          size="small"
          className="packet-table"
          columns={ruleColumns}
          dataSource={securityRuleOptions(lang)}
          pagination={false}
          scroll={{ x: 'max-content' }}
        />
      </Card>
      <Card title={t('help.formatsTitle')} style={{ marginBottom: 12 }}>
        <Table<ReportFormatOption>
          rowKey="format"
          size="small"
          columns={exportColumns}
          dataSource={reportFormats(lang)}
          pagination={false}
          scroll={{ x: 'max-content' }}
        />
      </Card>
      <Card title={t('help.apiTitle')}>
        <p className="page-subtitle" style={{ marginTop: 0 }}>
          {t('help.apiHint')}
        </p>
        <Table<HelpAPIEndpoint>
          rowKey={(item) => `${item.method} ${item.path}`}
          size="small"
          className="packet-table"
          columns={apiColumns}
          dataSource={helpApiEndpoints(lang)}
          pagination={false}
          scroll={{ x: 'max-content' }}
        />
      </Card>
    </div>
  );
}
