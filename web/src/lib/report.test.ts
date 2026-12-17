import { describe, expect, it } from 'vitest';
import { reportExportURL } from '../api/report';
import { REPORT_FORMATS, reportFormatLabel } from './report';

describe('report helpers', () => {
  it('lists every export format in the expected order', () => {
    expect(REPORT_FORMATS.map((item) => item.format)).toEqual([
      'markdown',
      'html',
      'json',
      'csv',
      'pcap',
      'ioc',
    ]);
    expect(REPORT_FORMATS.map((item) => item.label)).toEqual([
      '导出 Markdown',
      '导出 HTML',
      '导出 JSON',
      '导出 CSV',
      '导出 PCAP',
      '导出 IoC',
    ]);
    for (const item of REPORT_FORMATS) {
      expect(item.description.length).toBeGreaterThan(0);
    }
  });

  it('returns labels and falls back for unknown formats', () => {
    expect(reportFormatLabel('markdown')).toBe('导出 Markdown');
    expect(reportFormatLabel('ioc')).toBe('导出 IoC');
    expect(reportFormatLabel('pdf' as never)).toBe('pdf');
  });

  it('builds export URLs with the format query parameter', () => {
    expect(reportExportURL(12, 'markdown')).toBe('/api/v1/captures/12/report/export?format=markdown');
    expect(reportExportURL(3, 'pcap')).toBe('/api/v1/captures/3/report/export?format=pcap');
  });
});
