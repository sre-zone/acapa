import { apiDelete, apiGet, apiPatch, apiPost } from './client';
import type { AlertTriage, AuditReport, Case, SecurityReport, Suppression } from './types';

export type SecuritySeverity = 'all' | 'critical' | 'high' | 'medium' | 'low' | 'info';
export type SecurityCategory = 'all' | 'recon' | 'credential' | 'c2' | 'tls' | 'file' | 'exfiltration';

export function getSecurityReport(
  captureId: number,
  options: {
    severity?: SecuritySeverity;
    category?: SecurityCategory;
    limit?: number;
    offset?: number;
  } = {},
): Promise<SecurityReport> {
  const qs = new URLSearchParams({
    severity: options.severity ?? 'all',
    category: options.category ?? 'all',
    limit: String(options.limit ?? 200),
    offset: String(options.offset ?? 0),
  });
  return apiGet<SecurityReport>(`/api/v1/captures/${captureId}/security?${qs.toString()}`);
}


export type TriageStatus = 'pending' | 'investigating' | 'confirmed' | 'dismissed' | 'escalated';

export function updateAlertTriage(
  captureId: number,
  alertId: string,
  options: { status: TriageStatus; note: string },
): Promise<AlertTriage> {
  return apiPatch<AlertTriage>(
    `/api/v1/captures/${captureId}/security/alerts/${encodeURIComponent(alertId)}`,
    options,
  );
}

export function getSuppressions(captureId: number): Promise<{ items: Suppression[] }> {
  return apiGet<{ items: Suppression[] }>(`/api/v1/captures/${captureId}/security/suppressions`);
}

export function createSuppression(
  captureId: number,
  options: { rule_id: string; match_type?: string; value?: string; note?: string; expires_at?: string | null },
): Promise<Suppression> {
  return apiPost<Suppression>(`/api/v1/captures/${captureId}/security/suppressions`, options);
}

export function deleteSuppression(captureId: number, suppressionId: number): Promise<void> {
  return apiDelete(`/api/v1/captures/${captureId}/security/suppressions/${suppressionId}`);
}


export function getCases(captureId: number): Promise<{ items: Case[] }> {
  return apiGet<{ items: Case[] }>(`/api/v1/captures/${captureId}/security/cases`);
}

export function createCase(
  captureId: number,
  options: { title: string; note?: string; alert_ids: string[] },
): Promise<Case> {
  return apiPost<Case>(`/api/v1/captures/${captureId}/security/cases`, options);
}

export function getCase(captureId: number, caseId: number): Promise<Case> {
  return apiGet<Case>(`/api/v1/captures/${captureId}/security/cases/${caseId}`);
}

export function deleteCase(captureId: number, caseId: number): Promise<void> {
  return apiDelete(`/api/v1/captures/${captureId}/security/cases/${caseId}`);
}

export function caseExportURL(captureId: number, caseId: number, format: 'markdown' | 'json'): string {
  return `/api/v1/captures/${captureId}/security/cases/${caseId}/export?format=${format}`;
}


export function getAuditEvents(
  captureId: number,
  options: { limit?: number; offset?: number } = {},
): Promise<AuditReport> {
  const qs = new URLSearchParams({
    limit: String(options.limit ?? 200),
    offset: String(options.offset ?? 0),
  });
  return apiGet<AuditReport>(`/api/v1/captures/${captureId}/security/audit?${qs.toString()}`);
}
