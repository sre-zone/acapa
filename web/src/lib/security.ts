import type { SecurityAlert, SecuritySummary } from '../api/types';
import { translate } from '../i18n/messages';
import type { Lang, MessageKey } from '../i18n/messages';

export interface SecurityOption {
  value: string;
  label: string;
}

const SEVERITY_KEYS: Record<string, MessageKey> = {
  critical: 'security.severity.critical',
  high: 'security.severity.high',
  medium: 'security.severity.medium',
  low: 'security.severity.low',
  info: 'security.severity.info',
};

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const SEVERITY_COLORS: Record<string, string> = {
  critical: 'magenta',
  high: 'red',
  medium: 'orange',
  low: 'blue',
  info: 'default',
};

const CATEGORY_KEYS: Record<string, MessageKey> = {
  recon: 'security.category.recon',
  credential: 'security.category.credential',
  c2: 'security.category.c2',
  tls: 'security.category.tls',
  file: 'security.category.file',
  exfiltration: 'security.category.exfiltration',
};

const CATEGORY_ORDER = ['recon', 'credential', 'c2', 'tls', 'file', 'exfiltration'];
const CATEGORY_COLORS: Record<string, string> = {
  recon: 'blue',
  credential: 'orange',
  c2: 'red',
  tls: 'purple',
  file: 'gold',
  exfiltration: 'volcano',
};

const KILL_CHAIN_KEYS: Record<string, MessageKey> = {
  reconnaissance: 'security.killchain.reconnaissance',
  delivery: 'security.killchain.delivery',
  'credential-access': 'security.killchain.credential-access',
  'command-and-control': 'security.killchain.command-and-control',
  exfiltration: 'security.killchain.exfiltration',
  'defense-evasion': 'security.killchain.defense-evasion',
};

const TRIAGE_KEYS: Record<string, MessageKey> = {
  pending: 'security.triage.pending',
  investigating: 'security.triage.investigating',
  confirmed: 'security.triage.confirmed',
  dismissed: 'security.triage.dismissed',
  escalated: 'security.triage.escalated',
};

const TRIAGE_ORDER = ['pending', 'investigating', 'confirmed', 'dismissed', 'escalated'];
const TRIAGE_COLORS: Record<string, string> = {
  pending: 'default',
  investigating: 'processing',
  confirmed: 'success',
  dismissed: 'default',
  escalated: 'warning',
};

const RULE_KEYS: Record<string, MessageKey> = {
  port_scan: 'security.rule.port_scan',
  suspicious_port: 'security.rule.suspicious_port',
  arp_spoof: 'security.rule.arp_spoof',
  cleartext_credentials: 'security.rule.cleartext_credentials',
  dns_tunnel: 'security.rule.dns_tunnel',
  dga_domain: 'security.rule.dga_domain',
  weak_tls: 'security.rule.weak_tls',
  suspicious_cert: 'security.rule.suspicious_cert',
  suspicious_file: 'security.rule.suspicious_file',
  icmp_sweep: 'security.rule.icmp_sweep',
  weak_cipher: 'security.rule.weak_cipher',
  large_transfer: 'security.rule.large_transfer',
  tcp_syn_flood: 'security.rule.tcp_syn_flood',
  tcp_rst_flood: 'security.rule.tcp_rst_flood',
  tcp_retransmission_burst: 'security.rule.tcp_retransmission_burst',
  tcp_dup_ack_burst: 'security.rule.tcp_dup_ack_burst',
  tcp_zero_window: 'security.rule.tcp_zero_window',
  tcp_gap_burst: 'security.rule.tcp_gap_burst',
  malformed_packet: 'security.rule.malformed_packet',
  icmp_flood: 'security.rule.icmp_flood',
  dns_nxdomain_burst: 'security.rule.dns_nxdomain_burst',
  dns_txt_burst: 'security.rule.dns_txt_burst',
  dns_suspicious_tld: 'security.rule.dns_suspicious_tld',
  dns_excessive_query_length: 'security.rule.dns_excessive_query_length',
  http_directory_traversal: 'security.rule.http_directory_traversal',
  http_sql_injection: 'security.rule.http_sql_injection',
  http_xss_attempt: 'security.rule.http_xss_attempt',
  http_path_probe: 'security.rule.http_path_probe',
  http_error_burst: 'security.rule.http_error_burst',
  http_sensitive_path_scan: 'security.rule.http_sensitive_path_scan',
  http_suspicious_method: 'security.rule.http_suspicious_method',
  http_large_upload: 'security.rule.http_large_upload',
  cert_weak_key: 'security.rule.cert_weak_key',
  cert_sha1_signature: 'security.rule.cert_sha1_signature',
  tls_ja3_known_bad: 'security.rule.tls_ja3_known_bad',
  tls_sni_suspicious: 'security.rule.tls_sni_suspicious',
  snmp_default_community: 'security.rule.snmp_default_community',
  telnet_plaintext: 'security.rule.telnet_plaintext',
  credential_high_volume: 'security.rule.credential_high_volume',
  many_destinations: 'security.rule.many_destinations',
  dns_query_burst: 'security.rule.dns_query_burst',
  file_script_transfer: 'security.rule.file_script_transfer',
  beacon_regular: 'security.rule.beacon_regular',
  beacon_jitter: 'security.rule.beacon_jitter',
  long_connection: 'security.rule.long_connection',
};

const RULE_ORDER = [
  'port_scan',
  'suspicious_port',
  'arp_spoof',
  'cleartext_credentials',
  'dns_tunnel',
  'dga_domain',
  'weak_tls',
  'suspicious_cert',
  'suspicious_file',
  'icmp_sweep',
  'weak_cipher',
  'large_transfer',
  'tcp_syn_flood',
  'tcp_rst_flood',
  'tcp_retransmission_burst',
  'tcp_dup_ack_burst',
  'tcp_zero_window',
  'tcp_gap_burst',
  'malformed_packet',
  'icmp_flood',
  'dns_nxdomain_burst',
  'dns_txt_burst',
  'dns_suspicious_tld',
  'dns_excessive_query_length',
  'http_directory_traversal',
  'http_sql_injection',
  'http_xss_attempt',
  'http_path_probe',
  'http_error_burst',
  'http_sensitive_path_scan',
  'http_suspicious_method',
  'http_large_upload',
  'cert_weak_key',
  'cert_sha1_signature',
  'tls_ja3_known_bad',
  'tls_sni_suspicious',
  'snmp_default_community',
  'telnet_plaintext',
  'credential_high_volume',
  'many_destinations',
  'dns_query_burst',
  'file_script_transfer',
  'beacon_regular',
  'beacon_jitter',
  'long_connection',
];

export type SuppressionMatchType = 'entity' | 'cidr' | 'domain_suffix' | 'port' | 'protocol';

const SUPPRESSION_MATCH_KEYS: Record<string, MessageKey> = {
  entity: 'security.suppression.match.entity',
  cidr: 'security.suppression.match.cidr',
  domain_suffix: 'security.suppression.match.domain_suffix',
  port: 'security.suppression.match.port',
  protocol: 'security.suppression.match.protocol',
};

const SUPPRESSION_MATCH_ORDER = ['entity', 'cidr', 'domain_suffix', 'port', 'protocol'];

const ENTITY_KIND_KEYS: Record<string, MessageKey> = {
  ip: 'security.entity.ip',
  domain: 'security.entity.domain',
  mac: 'security.entity.mac',
  hash: 'security.entity.hash',
  file: 'security.entity.file',
  other: 'security.entity.other',
};

const AUDIT_ACTION_KEYS: Record<string, MessageKey> = {
  triage: 'security.audit.triage',
  'suppression.create': 'security.audit.suppression.create',
  'suppression.delete': 'security.audit.suppression.delete',
  'case.create': 'security.audit.case.create',
  'case.delete': 'security.audit.case.delete',
};

const AUDIT_ACTION_COLORS: Record<string, string> = {
  triage: 'blue',
  'suppression.create': 'orange',
  'suppression.delete': 'default',
  'case.create': 'green',
  'case.delete': 'red',
};

export const KILL_CHAIN_ORDER = [
  'reconnaissance',
  'delivery',
  'credential-access',
  'command-and-control',
  'exfiltration',
  'defense-evasion',
];

function localizeOptions(order: string[], keys: Record<string, MessageKey>, lang: Lang): SecurityOption[] {
  return order.map((value) => ({
    value,
    label: Object.hasOwn(keys, value) ? translate(lang, keys[value]) : value,
  }));
}

export const SECURITY_SEVERITIES: SecurityOption[] = localizeOptions(SEVERITY_ORDER, SEVERITY_KEYS, 'zh');
export const SECURITY_CATEGORIES: SecurityOption[] = localizeOptions(CATEGORY_ORDER, CATEGORY_KEYS, 'zh');
export const TRIAGE_STATUS_OPTIONS: SecurityOption[] = localizeOptions(TRIAGE_ORDER, TRIAGE_KEYS, 'zh');
export const SECURITY_RULES: SecurityOption[] = localizeOptions(RULE_ORDER, RULE_KEYS, 'zh');

export function securitySeverityOptions(lang: Lang = 'zh'): SecurityOption[] {
  return localizeOptions(SEVERITY_ORDER, SEVERITY_KEYS, lang);
}

export function securityCategoryOptions(lang: Lang = 'zh'): SecurityOption[] {
  return localizeOptions(CATEGORY_ORDER, CATEGORY_KEYS, lang);
}

export function triageStatusOptions(lang: Lang = 'zh'): SecurityOption[] {
  return localizeOptions(TRIAGE_ORDER, TRIAGE_KEYS, lang);
}

export function securityRuleOptions(lang: Lang = 'zh'): SecurityOption[] {
  return localizeOptions(RULE_ORDER, RULE_KEYS, lang);
}

export function suppressionMatchOptions(lang: Lang = 'zh'): SecurityOption[] {
  return localizeOptions(SUPPRESSION_MATCH_ORDER, SUPPRESSION_MATCH_KEYS, lang);
}

function ownLookup(map: Record<string, string>, key: string, fallback: string): string {
  return Object.hasOwn(map, key) ? map[key] : fallback;
}

function localizedLabel(map: Record<string, MessageKey>, key: string, lang: Lang): string | null {
  return Object.hasOwn(map, key) ? translate(lang, map[key]) : null;
}

export function severityLabel(severity: string, lang: Lang = 'zh'): string {
  if (!severity) return '—';
  return localizedLabel(SEVERITY_KEYS, severity, lang) ?? severity;
}

export function severityColor(severity: string): string {
  return ownLookup(SEVERITY_COLORS, severity, 'default');
}

export function categoryLabel(category: string, lang: Lang = 'zh'): string {
  if (!category) return '—';
  return localizedLabel(CATEGORY_KEYS, category, lang) ?? category;
}

export function categoryColor(category: string): string {
  return ownLookup(CATEGORY_COLORS, category, 'default');
}

export function killChainLabel(stage: string, lang: Lang = 'zh'): string {
  if (!stage) return '—';
  return localizedLabel(KILL_CHAIN_KEYS, stage, lang) ?? stage;
}

export function killChainCounts(
  summary: SecuritySummary | undefined,
  lang: Lang = 'zh',
): Array<{ stage: string; label: string; count: number }> {
  return KILL_CHAIN_ORDER.map((stage) => ({
    stage,
    label: killChainLabel(stage, lang),
    count: summary?.kill_chain?.[stage] ?? 0,
  }));
}

export function entityKindLabel(kind: string, lang: Lang = 'zh'): string {
  if (!kind) return '—';
  return localizedLabel(ENTITY_KIND_KEYS, kind, lang) ?? kind;
}

export function attackTechnique(alert: SecurityAlert): string {
  if (alert.technique && alert.technique_name) return `${alert.technique} ${alert.technique_name}`;
  return alert.technique || alert.technique_name || '—';
}

export function triageStatusLabel(status: string, lang: Lang = 'zh'): string {
  if (!status) return translate(lang, TRIAGE_KEYS.pending);
  return localizedLabel(TRIAGE_KEYS, status, lang) ?? status;
}

export function triageStatusColor(status: string): string {
  return ownLookup(TRIAGE_COLORS, status, 'default');
}

export function auditActionLabel(action: string, lang: Lang = 'zh'): string {
  if (!action) return '—';
  return localizedLabel(AUDIT_ACTION_KEYS, action, lang) ?? action;
}

export function auditActionColor(action: string): string {
  return ownLookup(AUDIT_ACTION_COLORS, action, 'default');
}

export function ruleLabel(ruleID: string, lang: Lang = 'zh'): string {
  if (!ruleID) return '—';
  return localizedLabel(RULE_KEYS, ruleID, lang) ?? ruleID;
}

export function suppressionMatchLabel(matchType: string, lang: Lang = 'zh'): string {
  const key = matchType || 'entity';
  return localizedLabel(SUPPRESSION_MATCH_KEYS, key, lang) ?? key;
}
