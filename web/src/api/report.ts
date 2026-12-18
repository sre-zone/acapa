import { apiGet } from './client';
import type { CaptureReport } from './types';

export type ReportFormat = 'markdown' | 'html' | 'json' | 'csv' | 'ioc' | 'ioccsv' | 'assets' | 'pcap' | 'manifest' | 'manifestmd';

export function getCaptureReport(captureId: number): Promise<CaptureReport> {
  return apiGet<CaptureReport>(`/api/v1/captures/${captureId}/report`);
}

export function reportExportURL(captureId: number, format: ReportFormat): string {
  const qs = new URLSearchParams({ format });
  return `/api/v1/captures/${captureId}/report/export?${qs.toString()}`;
}
