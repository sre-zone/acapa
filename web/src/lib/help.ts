export interface HelpFilterExample {
  expression: string;
  description: string;
}

export interface HelpShortcut {
  keys: string;
  description: string;
}

export interface HelpAPIEndpoint {
  method: string;
  path: string;
  description: string;
}

export const HELP_FILTER_EXAMPLES: HelpFilterExample[] = [
  { expression: 'tcp', description: '所有 TCP 数据包' },
  { expression: 'ip.addr==10.0.0.1', description: '源或目的 IP 为 10.0.0.1' },
  { expression: 'tcp.port==443', description: '源或目的 TCP 端口为 443' },
  { expression: 'http.request', description: 'HTTP 请求数据包' },
  { expression: 'dns.qry.name contains example', description: 'DNS 查询名包含 example' },
  { expression: 'tls.sni == example.com', description: 'TLS SNI 等于 example.com' },
  { expression: '(icmp || icmpv6) && ip.addr==10.0.0.1', description: 'ICMP/ICMPv6 且涉及指定 IP' },
];

export const HELP_SHORTCUTS: HelpShortcut[] = [
  { keys: '↑ / ↓', description: '在数据包工作台中切换上一条 / 下一条数据包' },
  { keys: 'Enter', description: '在显示过滤器输入框中应用过滤表达式' },
  { keys: 'Esc', description: '关闭当前抽屉或弹层' },
];

export const HELP_API_ENDPOINTS: HelpAPIEndpoint[] = [
  { method: 'GET', path: '/api/v1/health', description: '服务健康检查' },
  { method: 'GET', path: '/api/v1/captures', description: '列出捕获文件（分页/筛选）' },
  { method: 'POST', path: '/api/v1/captures', description: '上传 pcap / pcapng 并排队解析' },
  { method: 'GET', path: '/api/v1/captures/{id}/packets', description: '查询数据包（结构化过滤 + 显示过滤器）' },
  { method: 'GET', path: '/api/v1/captures/{id}/security', description: '获取安全态势报告（告警/资产/IoC）' },
  { method: 'GET', path: '/api/v1/captures/{id}/report', description: '获取完整分析报告 JSON' },
  { method: 'GET', path: '/api/v1/captures/{id}/report/export?format=markdown', description: '导出报告（markdown/html/json/csv/ioc/pcap）' },
];
