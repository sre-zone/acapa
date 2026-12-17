import type { ReportFormat } from '../api/report';

export interface ReportFormatOption {
  format: ReportFormat;
  label: string;
  description: string;
}

export const REPORT_FORMATS: ReportFormatOption[] = [
  { format: 'markdown', label: '导出 Markdown', description: '可读文本报告，适合粘贴到工单或笔记' },
  { format: 'html', label: '导出 HTML', description: '自包含离线 HTML 报告，可直接打印或另存为 PDF' },
  { format: 'json', label: '导出 JSON', description: '完整结构化分析数据，供外部系统消费' },
  { format: 'csv', label: '导出 CSV', description: '安全告警明细 CSV，每行一条告警' },
  { format: 'pcap', label: '导出 PCAP', description: '整次捕获的原始数据包（经典 pcap）' },
  { format: 'ioc', label: '导出 IoC', description: 'IoC 指标清单（制表符分隔文本）' },
];

export function reportFormatLabel(format: ReportFormat): string {
  return REPORT_FORMATS.find((item) => item.format === format)?.label ?? format;
}
