import type { CredentialInfo, DNSTransaction, HTTPTransaction, TLSSession } from '../api/types';
import { translate } from '../i18n/messages';
import type { Lang, MessageKey } from '../i18n/messages';
import { formatBytes } from './format';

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
  telnet: 'app.credentials.source.telnet',
  smtp: 'app.credentials.source.smtp',
  pop3: 'app.credentials.source.pop3',
  imap: 'app.credentials.source.imap',
  irc: 'app.credentials.source.irc',
  redis: 'app.credentials.source.redis',
  snmp: 'app.credentials.source.snmp',
  radius: 'app.credentials.source.radius',
  mqtt: 'app.credentials.source.mqtt',
  ldap: 'app.credentials.source.ldap',
  ftp: 'app.credentials.source.ftp',
};

const PROTOCOL_CREDENTIAL_PREDICATES: Record<string, string> = {
  telnet: 'telnet',
  smtp: 'smtp',
  pop3: 'pop3',
  imap: 'imap',
  irc: 'irc',
  redis: 'redis',
  snmp: 'snmp',
  radius: 'radius',
  mqtt: 'mqtt',
  ldap: 'ldap',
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

// httpBodyLabel is the size of the response body the capture holds, and behind a slash the size the response declares
// where the capture falls short of it.
export function httpBodyLabel(tx: HTTPTransaction): string {
  if (tx.status_code === 0) return '—';
  const captured = formatBytes(tx.response_body_len);
  if (tx.response_truncated && tx.content_length > tx.response_body_len) return `${captured} / ${formatBytes(tx.content_length)}`;
  return captured;
}

// httpPreviewLabel is the text of the response preview on one line, or the name of binary content that has no preview.
export function httpPreviewLabel(tx: HTTPTransaction, binaryLabel: string): string {
  if (tx.response_preview) return tx.response_preview.replace(/\n/g, ' · ');
  if (!tx.response_binary) return '—';
  return tx.content_type ? `${binaryLabel} (${tx.content_type})` : binaryLabel;
}

// httpPreviewIsHead says the preview is the response head, which stands in where the capture holds not one byte of an
// incomplete body.
export function httpPreviewIsHead(tx: HTTPTransaction): boolean {
  return tx.response_body_len === 0 && tx.response_preview !== '';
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
  const proto = tx.encrypted
    ? 'tls'
    : tx.source === 'ftp'
      ? 'ftp'
      : Object.hasOwn(PROTOCOL_CREDENTIAL_PREDICATES, tx.source)
        ? PROTOCOL_CREDENTIAL_PREDICATES[tx.source]
        : 'http';
  const portPredicate = proto === 'snmp' || proto === 'radius' ? 'udp.port' : 'tcp.port';
  const ports = new Set<number>();
  if (tx.src_port !== null) ports.add(tx.src_port);
  if (tx.dst_port !== null) ports.add(tx.dst_port);
  for (const port of ports) parts.push(`${portPredicate}==${port}`);
  if (parts.length > 0) parts.push(proto);
  return parts.length > 0 ? parts.join(' && ') : proto;
}
