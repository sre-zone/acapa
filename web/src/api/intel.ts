import { apiGet, apiPatch } from './client';
import type { IntelLibraryStatus, IntelReport, IntelVerdict } from './types';

export type IntelKindFilter = 'all' | 'ip' | 'domain' | 'url' | 'hash' | 'ja3' | 'ja4' | 'file' | 'cert';
export type IntelLevelFilter = 'all' | 'critical' | 'high' | 'medium' | 'low' | 'info' | 'internal' | 'clean' | 'allow' | 'benign';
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

// getIntelLibraries says what became of each threat intel library when acapa read its library directory.
export function getIntelLibraries(): Promise<IntelLibraryStatus> {
  return apiGet<IntelLibraryStatus>('/api/v1/intel/libraries');
}

export function setIntelVerdict(
  captureId: number,
  options: { kind: string; value: string; verdict: IntelVerdictValue; note: string },
): Promise<IntelVerdict> {
  return apiPatch<IntelVerdict>(`/api/v1/captures/${captureId}/intel/verdicts`, options);
}
