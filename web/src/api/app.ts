import { apiDelete, apiGet, apiPost } from './client';
import type {
  CertificateReport,
  CredentialReport,
  DNSReport,
  FileReport,
  HTTP2Report,
  HTTPReport,
  TLSDecryptReport,
  TLSKeyImportResult,
  TLSKeySummary,
  TLSReport,
} from './types';

export interface AppPageOptions {
  limit?: number;
  offset?: number;
}

function pageQuery(options: AppPageOptions): string {
  const params = new URLSearchParams();
  params.set('limit', String(options.limit ?? 50));
  params.set('offset', String(options.offset ?? 0));
  return params.toString();
}

export function getDNSReport(captureId: number, options: AppPageOptions = {}): Promise<DNSReport> {
  return apiGet<DNSReport>(`/api/v1/captures/${captureId}/app/dns?${pageQuery(options)}`);
}

export function getHTTPReport(captureId: number, options: AppPageOptions = {}): Promise<HTTPReport> {
  return apiGet<HTTPReport>(`/api/v1/captures/${captureId}/app/http?${pageQuery(options)}`);
}

export function getHTTP2Report(captureId: number, options: AppPageOptions = {}): Promise<HTTP2Report> {
  return apiGet<HTTP2Report>(`/api/v1/captures/${captureId}/app/http2?${pageQuery(options)}`);
}

export function getTLSReport(captureId: number, options: AppPageOptions = {}): Promise<TLSReport> {
  return apiGet<TLSReport>(`/api/v1/captures/${captureId}/app/tls?${pageQuery(options)}`);
}

export function getCertificateReport(captureId: number, options: AppPageOptions = {}): Promise<CertificateReport> {
  return apiGet<CertificateReport>(`/api/v1/captures/${captureId}/app/certs?${pageQuery(options)}`);
}

export function certificateDownloadURL(captureId: number, sha256: string): string {
  return `/api/v1/captures/${captureId}/app/certs/${encodeURIComponent(sha256)}/download`;
}

export function getCredentialReport(captureId: number, options: AppPageOptions = {}): Promise<CredentialReport> {
  return apiGet<CredentialReport>(`/api/v1/captures/${captureId}/app/credentials?${pageQuery(options)}`);
}

export function getFileReport(captureId: number, options: AppPageOptions = {}): Promise<FileReport> {
  return apiGet<FileReport>(`/api/v1/captures/${captureId}/app/files?${pageQuery(options)}`);
}

export function fileDownloadURL(captureId: number, sha256: string): string {
  return `/api/v1/captures/${captureId}/app/files/${encodeURIComponent(sha256)}/download`;
}

export function getTLSKeys(captureId: number): Promise<TLSKeySummary> {
  return apiGet<TLSKeySummary>(`/api/v1/captures/${captureId}/app/tls/keys`);
}

export function importTLSKeys(
  captureId: number,
  options: { name?: string; content: string },
): Promise<TLSKeyImportResult> {
  return apiPost<TLSKeyImportResult>(`/api/v1/captures/${captureId}/app/tls/keys`, options);
}

export function clearTLSKeys(captureId: number): Promise<void> {
  return apiDelete(`/api/v1/captures/${captureId}/app/tls/keys`);
}

export function getTLSDecryptReport(captureId: number, options: AppPageOptions = {}): Promise<TLSDecryptReport> {
  return apiGet<TLSDecryptReport>(`/api/v1/captures/${captureId}/app/tls/decrypt?${pageQuery(options)}`);
}
