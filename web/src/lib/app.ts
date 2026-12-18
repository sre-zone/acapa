import type { CredentialInfo, DNSTransaction, HTTPTransaction, TLSSession } from '../api/types';
import { translate } from '../i18n/messages';
import type { Lang, MessageKey } from '../i18n/messages';

const CREDENTIAL_SOURCE_KEYS: Record<string, MessageKey> = {
  http_basic: 'app.credentials.source.http_basic',
  http_bearer: 'app.credentials.source.http_bearer',
  http_cookie: 'app.credentials.source.http_cookie',
  http_set_cookie: 'app.credentials.source.http_set_cookie',
  http_form: 'app.credentials.source.http_form',
  http_json: 'app.credentials.source.http_json',
  http_digest: 'app.credentials.source.http_digest',
  http_auth: 'app.credentials.source.http_auth',
  http_api_key: 'app.credentials.source.http_api_key',
  http_param: 'app.credentials.source.http_param',
  token_jwt: 'app.credentials.source.token_jwt',
  token_accesskey: 'app.credentials.source.token_accesskey',
  sensitive_phone: 'app.credentials.source.sensitive_phone',
  sensitive_idcard: 'app.credentials.source.sensitive_idcard',
  ftp: 'app.credentials.source.ftp',
};

export function credentialSourceLabel(source: string, lang: Lang = 'zh'): string {
  if (!source) return '—';
  if (!Object.hasOwn(CREDENTIAL_SOURCE_KEYS, source)) return source;
  return translate(lang, CREDENTIAL_SOURCE_KEYS[source]);
}

export function quoteFilterValue(value: string): string {
  return `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

export function dnsTransactionFilter(tx: DNSTransaction): string {
  const parts: string[] = [];
  if (tx.client_ip && tx.server_ip) {
    parts.push(`ip.addr==${tx.client_ip}`, `ip.addr==${tx.server_ip}`);
  }
  if (tx.qname) {
    parts.push(`dns.qry.name==${quoteFilterValue(tx.qname)}`);
  }
  return parts.length > 0 ? parts.join(' && ') : 'dns';
}

export function httpTransactionFilter(tx: HTTPTransaction): string {
  const parts: string[] = [];
  if (tx.client_ip && tx.server_ip) {
    parts.push(`ip.addr==${tx.client_ip}`, `ip.addr==${tx.server_ip}`);
  }
  const ports = new Set<number>();
  if (tx.client_port !== null) ports.add(tx.client_port);
  if (tx.server_port !== null) ports.add(tx.server_port);
  for (const port of ports) parts.push(`tcp.port==${port}`);
  if (tx.method && !tx.encrypted) parts.push('http');
  return parts.length > 0 ? parts.join(' && ') : 'http';
}

export function tlsSessionFilter(tx: TLSSession): string {
  const parts: string[] = [];
  if (tx.client_ip && tx.server_ip) {
    parts.push(`ip.addr==${tx.client_ip}`, `ip.addr==${tx.server_ip}`);
  }
  const ports = new Set<number>();
  if (tx.client_port !== null) ports.add(tx.client_port);
  if (tx.server_port !== null) ports.add(tx.server_port);
  for (const port of ports) parts.push(`tcp.port==${port}`);
  if (parts.length > 0) parts.push('tls');
  return parts.length > 0 ? parts.join(' && ') : 'tls';
}

export function credentialFilter(tx: CredentialInfo): string {
  const parts: string[] = [];
  if (tx.src_ip && tx.dst_ip) {
    parts.push(`ip.addr==${tx.src_ip}`, `ip.addr==${tx.dst_ip}`);
  }
  const ports = new Set<number>();
  if (tx.src_port !== null) ports.add(tx.src_port);
  if (tx.dst_port !== null) ports.add(tx.dst_port);
  for (const port of ports) parts.push(`tcp.port==${port}`);
  const proto = tx.encrypted ? 'tls' : tx.source === 'ftp' ? 'ftp' : 'http';
  if (parts.length > 0) parts.push(proto);
  return parts.length > 0 ? parts.join(' && ') : proto;
}
