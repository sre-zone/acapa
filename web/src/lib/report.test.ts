import { describe, expect, it } from 'vitest';
import { reportExportURL } from '../api/report';
import { REPORT_FORMATS, reportFormatLabel, reportFormats } from './report';

describe('report helpers', () => {
  it('lists every export format in the expected order', () => {
    expect(REPORT_FORMATS.map((item) => item.format)).toEqual([
      'markdown',
      'html',
      'json',
      'csv',
      'pcap',
      'ioc',
      'ioccsv',
      'assets',
      'manifest',
      'manifestmd',
    ]);
    expect(REPORT_FORMATS.map((item) => item.label)).toEqual([
      '导出 Markdown',
      '导出 HTML',
      '导出 JSON',
      '导出 CSV',
      '导出 PCAP',
      '导出 IoC',
      '导出 IoC CSV',
      '导出资产 CSV',
      '导出证据清单',
      '导出清单 Markdown',
    ]);
    for (const item of REPORT_FORMATS) {
      expect(item.description.length).toBeGreaterThan(0);
    }
  });

  it('returns labels and falls back for unknown formats', () => {
    expect(reportFormatLabel('markdown')).toBe('导出 Markdown');
    expect(reportFormatLabel('ioc')).toBe('导出 IoC');
    expect(reportFormatLabel('ioccsv')).toBe('导出 IoC CSV');
    expect(reportFormatLabel('assets')).toBe('导出资产 CSV');
    expect(reportFormatLabel('manifest')).toBe('导出证据清单');
    expect(reportFormatLabel('manifestmd')).toBe('导出清单 Markdown');
    expect(reportFormatLabel('pdf' as never)).toBe('pdf');
  });

  it('localizes report format labels and descriptions', () => {
    const en = reportFormats('en');
    expect(en.map((item) => item.label)).toEqual([
      'Export Markdown',
      'Export HTML',
      'Export JSON',
      'Export CSV',
      'Export PCAP',
      'Export IoC',
      'Export IoC CSV',
      'Export Assets CSV',
      'Export Evidence Manifest',
      'Export Manifest Markdown',
    ]);
    for (const item of en) {
      expect(item.description.length).toBeGreaterThan(0);
      expect(item.description).not.toBe(REPORT_FORMATS.find((zhItem) => zhItem.format === item.format)?.description);
    }
    expect(reportFormatLabel('markdown', 'en')).toBe('Export Markdown');
    expect(reportFormatLabel('ioc', 'en')).toBe('Export IoC');
    expect(reportFormatLabel('ioccsv', 'en')).toBe('Export IoC CSV');
    expect(reportFormatLabel('assets', 'en')).toBe('Export Assets CSV');
    expect(reportFormatLabel('manifest', 'en')).toBe('Export Evidence Manifest');
    expect(reportFormatLabel('manifestmd', 'en')).toBe('Export Manifest Markdown');
  });

  it('builds export URLs with the format query parameter', () => {
    expect(reportExportURL(12, 'markdown')).toBe('/api/v1/captures/12/report/export?format=markdown');
    expect(reportExportURL(3, 'pcap')).toBe('/api/v1/captures/3/report/export?format=pcap');
    expect(reportExportURL(5, 'ioccsv')).toBe('/api/v1/captures/5/report/export?format=ioccsv');
    expect(reportExportURL(5, 'assets')).toBe('/api/v1/captures/5/report/export?format=assets');
    expect(reportExportURL(5, 'manifest')).toBe('/api/v1/captures/5/report/export?format=manifest');
    expect(reportExportURL(5, 'manifestmd')).toBe('/api/v1/captures/5/report/export?format=manifestmd');
  });
});
