import type { SecurityAlert, SecuritySummary } from '../api/types';

export const SECURITY_SEVERITIES: Array<{ value: string; label: string }> = [
  { value: 'critical', label: '严重' },
  { value: 'high', label: '高危' },
  { value: 'medium', label: '中危' },
  { value: 'low', label: '低危' },
  { value: 'info', label: '信息' },
];

export const SECURITY_CATEGORIES: Array<{ value: string; label: string }> = [
  { value: 'recon', label: '侦察' },
  { value: 'credential', label: '凭据访问' },
  { value: 'c2', label: '命令与控制' },
  { value: 'tls', label: '传输安全' },
  { value: 'file', label: '文件传输' },
  { value: 'exfiltration', label: '数据渗出' },
];

const SEVERITY_LABELS: Record<string, string> = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
  info: '信息',
};

const SEVERITY_COLORS: Record<string, string> = {
  critical: 'magenta',
  high: 'red',
  medium: 'orange',
  low: 'blue',
  info: 'default',
};

const CATEGORY_LABELS: Record<string, string> = {
  recon: '侦察',
  credential: '凭据访问',
  c2: '命令与控制',
  tls: '传输安全',
  file: '文件传输',
  exfiltration: '数据渗出',
};

const CATEGORY_COLORS: Record<string, string> = {
  recon: 'blue',
  credential: 'orange',
  c2: 'red',
  tls: 'purple',
  file: 'gold',
  exfiltration: 'volcano',
};

const KILL_CHAIN_LABELS: Record<string, string> = {
  reconnaissance: '侦察',
  delivery: '投递',
  'credential-access': '凭据访问',
  'command-and-control': '命令与控制',
  exfiltration: '数据渗出',
  'defense-evasion': '防御规避',
};

export const TRIAGE_STATUS_OPTIONS: Array<{ value: string; label: string }> = [
  { value: 'pending', label: '待研判' },
  { value: 'investigating', label: '调查中' },
  { value: 'confirmed', label: '已确认' },
  { value: 'dismissed', label: '已排除' },
  { value: 'escalated', label: '已升级' },
];

export const SECURITY_RULES: Array<{ value: string; label: string }> = [
  { value: 'port_scan', label: '端口扫描嫌疑' },
  { value: 'suspicious_port', label: '可疑端口通信' },
  { value: 'arp_spoof', label: 'ARP 欺骗嫌疑' },
  { value: 'cleartext_credentials', label: '明文凭据传输' },
  { value: 'dns_tunnel', label: 'DNS 隧道嫌疑' },
  { value: 'dga_domain', label: '疑似 DGA 域名' },
  { value: 'weak_tls', label: '弱 TLS 版本' },
  { value: 'suspicious_cert', label: '可疑 TLS 证书' },
  { value: 'suspicious_file', label: '可疑文件传输' },
  { value: 'icmp_sweep', label: 'ICMP 扫描嫌疑' },
  { value: 'weak_cipher', label: '弱 TLS 密码套件' },
  { value: 'large_transfer', label: '大流量外传嫌疑' },
];

export const KILL_CHAIN_ORDER = [
  'reconnaissance',
  'delivery',
  'credential-access',
  'command-and-control',
  'exfiltration',
  'defense-evasion',
];

const TRIAGE_LABELS: Record<string, string> = {
  pending: '待研判',
  investigating: '调查中',
  confirmed: '已确认',
  dismissed: '已排除',
  escalated: '已升级',
};

const TRIAGE_COLORS: Record<string, string> = {
  pending: 'default',
  investigating: 'processing',
  confirmed: 'success',
  dismissed: 'default',
  escalated: 'warning',
};

const RULE_LABELS: Record<string, string> = {
  port_scan: '端口扫描嫌疑',
  suspicious_port: '可疑端口通信',
  arp_spoof: 'ARP 欺骗嫌疑',
  cleartext_credentials: '明文凭据传输',
  dns_tunnel: 'DNS 隧道嫌疑',
  dga_domain: '疑似 DGA 域名',
  weak_tls: '弱 TLS 版本',
  suspicious_cert: '可疑 TLS 证书',
  suspicious_file: '可疑文件传输',
  icmp_sweep: 'ICMP 扫描嫌疑',
  weak_cipher: '弱 TLS 密码套件',
  large_transfer: '大流量外传嫌疑',
};

const ENTITY_KIND_LABELS: Record<string, string> = {
  ip: 'IP',
  domain: '域名',
  mac: 'MAC',
  hash: '哈希',
  file: '文件',
  other: '其他',
};

function ownLookup(map: Record<string, string>, key: string, fallback: string): string {
  return Object.hasOwn(map, key) ? map[key] : fallback;
}

export function severityLabel(severity: string): string {
  if (!severity) return '—';
  return ownLookup(SEVERITY_LABELS, severity, severity);
}

export function severityColor(severity: string): string {
  return ownLookup(SEVERITY_COLORS, severity, 'default');
}

export function categoryLabel(category: string): string {
  if (!category) return '—';
  return ownLookup(CATEGORY_LABELS, category, category);
}

export function categoryColor(category: string): string {
  return ownLookup(CATEGORY_COLORS, category, 'default');
}

export function killChainLabel(stage: string): string {
  if (!stage) return '—';
  return ownLookup(KILL_CHAIN_LABELS, stage, stage);
}

export function killChainCounts(
  summary: SecuritySummary | undefined,
): Array<{ stage: string; label: string; count: number }> {
  return KILL_CHAIN_ORDER.map((stage) => ({
    stage,
    label: killChainLabel(stage),
    count: summary?.kill_chain?.[stage] ?? 0,
  }));
}

export function entityKindLabel(kind: string): string {
  if (!kind) return '—';
  return ownLookup(ENTITY_KIND_LABELS, kind, kind);
}

export function attackTechnique(alert: SecurityAlert): string {
  if (alert.technique && alert.technique_name) return `${alert.technique} ${alert.technique_name}`;
  return alert.technique || alert.technique_name || '—';
}


export function triageStatusLabel(status: string): string {
  if (!status) return '待研判';
  return ownLookup(TRIAGE_LABELS, status, status);
}

export function triageStatusColor(status: string): string {
  return ownLookup(TRIAGE_COLORS, status, 'default');
}

const AUDIT_ACTION_LABELS: Record<string, string> = {
  triage: '研判更新',
  'suppression.create': '添加抑制',
  'suppression.delete': '删除抑制',
  'case.create': '创建案件',
  'case.delete': '删除案件',
};

const AUDIT_ACTION_COLORS: Record<string, string> = {
  triage: 'blue',
  'suppression.create': 'orange',
  'suppression.delete': 'default',
  'case.create': 'green',
  'case.delete': 'red',
};

export function auditActionLabel(action: string): string {
  if (!action) return '—';
  return ownLookup(AUDIT_ACTION_LABELS, action, action);
}

export function auditActionColor(action: string): string {
  return ownLookup(AUDIT_ACTION_COLORS, action, 'default');
}

export function ruleLabel(ruleID: string): string {
  if (!ruleID) return '—';
  return ownLookup(RULE_LABELS, ruleID, ruleID);
}
