import { Card, Table } from 'antd';
import type { TableProps } from 'antd';
import { Link } from 'react-router';
import { HELP_API_ENDPOINTS, HELP_FILTER_EXAMPLES, HELP_SHORTCUTS } from '../../lib/help';
import type { HelpAPIEndpoint, HelpFilterExample, HelpShortcut } from '../../lib/help';
import { REPORT_FORMATS } from '../../lib/report';
import type { ReportFormatOption } from '../../lib/report';
import { SECURITY_RULES } from '../../lib/security';

const WORKSPACE_VIEWS = [
  ['总览', 'KPI、协议占比、流量时间轴、TOP 会话与端点'],
  ['数据包', '显示过滤器、快捷 chips、时间范围、协议树与十六进制联动'],
  ['协议分层', '按父层/子层聚合的包数与字节数'],
  ['会话 / 端点', 'IP/TCP/UDP/以太网会话、端点与服务端口排行'],
  ['流分析', 'TCP/UDP 流状态、RTT、重传与 Follow Stream'],
  ['图表', '协议吞吐、包长分布、TCP 事件、TCP 标志与 TOP 服务'],
  ['拓扑', '主机与通信边的力导向图'],
  ['应用层', 'DNS 分析、HTTP 事务、TLS / 证书、明文凭据、提取的文件'],
  ['态势研判', '安全告警、资产风险榜、IoC、案件、抑制规则与审计日志'],
  ['主机清单', '主机、ARP 绑定与 DHCP 事件'],
  ['分析报告', '报告预览与 Markdown/HTML/JSON/CSV/PCAP/IoC 导出'],
];

export default function HelpPage() {
  const filterColumns: TableProps<HelpFilterExample>['columns'] = [
    { title: '表达式', dataIndex: 'expression', key: 'expression', render: (value: string) => <span className="mono">{value}</span> },
    { title: '说明', dataIndex: 'description', key: 'description' },
  ];
  const shortcutColumns: TableProps<HelpShortcut>['columns'] = [
    { title: '按键', dataIndex: 'keys', key: 'keys', width: 120, render: (value: string) => <span className="mono">{value}</span> },
    { title: '作用', dataIndex: 'description', key: 'description' },
  ];
  const ruleColumns: TableProps<{ value: string; label: string }>['columns'] = [
    { title: '规则 ID', dataIndex: 'value', key: 'value', width: 220, render: (value: string) => <span className="mono">{value}</span> },
    { title: '说明', dataIndex: 'label', key: 'label' },
  ];
  const exportColumns: TableProps<ReportFormatOption>['columns'] = [
    { title: '格式', dataIndex: 'format', key: 'format', width: 120, render: (value: string) => <span className="mono">{value}</span> },
    { title: '导出入口', dataIndex: 'label', key: 'label', width: 180 },
    { title: '说明', dataIndex: 'description', key: 'description' },
  ];
  const apiColumns: TableProps<HelpAPIEndpoint>['columns'] = [
    { title: '方法', dataIndex: 'method', key: 'method', width: 90, render: (value: string) => <span className="mono">{value}</span> },
    { title: '路径', dataIndex: 'path', key: 'path', render: (value: string) => <span className="mono">{value}</span> },
    { title: '说明', dataIndex: 'description', key: 'description' },
  ];

  return (
    <div className="page">
      <div className="page-header">
        <h1>使用帮助</h1>
        <Link to="/">← 返回列表</Link>
      </div>
      <Card title="快速开始" style={{ marginBottom: 12 }}>
        <ol style={{ margin: 0, paddingLeft: 20, lineHeight: 1.9 }}>
          <li>在首页点击或拖拽上传 pcap / pcapng 文件，后台按批次解析并逐条写入数据库。</li>
          <li>解析完成后点击“打开”进入工作区，可随时在顶部切换或上传其它抓包文件。</li>
          <li>使用左侧导航浏览流量、应用层、安全研判、主机取证与分析报告等视图。</li>
          <li>在“分析报告”页可预览汇总结果并导出 Markdown / HTML / JSON / CSV / PCAP / IoC。</li>
        </ol>
      </Card>
      <Card title="显示过滤器" style={{ marginBottom: 12 }}>
        <p className="page-subtitle" style={{ marginTop: 0 }}>
          支持字段比较（==、!=、&gt;、&lt;、&gt;=、&lt;=）、子串匹配（contains）、协议谓词以及 &amp;&amp; / || / ! 组合；可点击数据包页的快捷 chips 快速填入。
        </p>
        <Table<HelpFilterExample>
          rowKey={(item) => item.expression}
          size="small"
          className="packet-table"
          columns={filterColumns}
          dataSource={HELP_FILTER_EXAMPLES}
          pagination={false}
        />
      </Card>
      <Card title="键盘快捷键" style={{ marginBottom: 12 }}>
        <Table<HelpShortcut>
          rowKey={(item) => item.keys}
          size="small"
          columns={shortcutColumns}
          dataSource={HELP_SHORTCUTS}
          pagination={false}
        />
      </Card>
      <Card title="工作区视图" style={{ marginBottom: 12 }}>
        <Table<{ name: string; summary: string }>
          rowKey="name"
          size="small"
          columns={[
            { title: '视图', dataIndex: 'name', key: 'name', width: 160 },
            { title: '用途', dataIndex: 'summary', key: 'summary' },
          ]}
          dataSource={WORKSPACE_VIEWS.map(([name, summary]) => ({ name, summary }))}
          pagination={false}
        />
      </Card>
      <Card title="安全检测规则" style={{ marginBottom: 12 }}>
        <Table<{ value: string; label: string }>
          rowKey="value"
          size="small"
          className="packet-table"
          columns={ruleColumns}
          dataSource={SECURITY_RULES}
          pagination={false}
        />
      </Card>
      <Card title="报告导出格式" style={{ marginBottom: 12 }}>
        <Table<ReportFormatOption>
          rowKey="format"
          size="small"
          columns={exportColumns}
          dataSource={REPORT_FORMATS}
          pagination={false}
        />
      </Card>
      <Card title="API 概览">
        <p className="page-subtitle" style={{ marginTop: 0 }}>
          所有接口位于 <span className="mono">/api/v1</span> 下，返回 JSON 或对应文件格式（错误统一为 <span className="mono">{'{"error":{"code":"...","message":"..."}}'}</span>）。
        </p>
        <Table<HelpAPIEndpoint>
          rowKey={(item) => `${item.method} ${item.path}`}
          size="small"
          className="packet-table"
          columns={apiColumns}
          dataSource={HELP_API_ENDPOINTS}
          pagination={false}
        />
      </Card>
    </div>
  );
}
