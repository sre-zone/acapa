import { apiDelete, apiGet, apiPatch, apiPost, apiUploadFile } from './client';
import type { IntelImportResult, IntelReport, IntelVerdict } from './types';

export type IntelKindFilter = 'all' | 'ip' | 'domain' | 'url' | 'hash' | 'ja3' | 'ja4' | 'file' | 'cert';
export type IntelLevelFilter = 'all' | 'critical' | 'high' | 'medium' | 'low' | 'info' | 'internal' | 'clean' | 'allow' | 'benign';
export type IntelLibraryKind = 'iocs' | 'allowlist' | 'geoip';
export type IntelImportMode = 'append' | 'replace';
export type IntelVerdictValue = '' | 'benign' | 'suspicious' | 'malicious';

export function getIntelReport(
  captureId: number,
  options: {
    kind?: IntelKindFilter;
    level?: IntelLevelFilter;
    q?: string;
    limit?: number;
    offset?: number;
  } = {},
): Promise<IntelReport> {
  const qs = new URLSearchParams({
    kind: options.kind ?? 'all',
    level: options.level ?? 'all',
    limit: String(options.limit ?? 100),
    offset: String(options.offset ?? 0),
  });
  if (options.q) qs.set('q', options.q);
  return apiGet<IntelReport>(`/api/v1/captures/${captureId}/intel?${qs.toString()}`);
}

export function importIntelLibrary(
  which: IntelLibraryKind,
  options: { text: string; mode: IntelImportMode },
): Promise<IntelImportResult> {
  return apiPost<IntelImportResult>(`/api/v1/intel/${which}`, options);
}

export function uploadIntelMMDB(file: File): Promise<IntelImportResult> {
  const qs = new URLSearchParams({ filename: file.name });
  return apiUploadFile<IntelImportResult>(`/api/v1/intel/mmdb?${qs.toString()}`, file);
}

export function clearIntelLibrary(which: IntelLibraryKind): Promise<IntelImportResult> {
  return apiDelete(`/api/v1/intel/${which}`).then(() => ({ imported: 0, skipped: 0, total: 0 }));
}

export function setIntelVerdict(
  captureId: number,
  options: { kind: string; value: string; verdict: IntelVerdictValue; note: string },
): Promise<IntelVerdict> {
  return apiPatch<IntelVerdict>(`/api/v1/captures/${captureId}/intel/verdicts`, options);
}
