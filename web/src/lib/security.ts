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
};

const CATEGORY_COLORS: Record<string, string> = {
  recon: 'blue',
  credential: 'orange',
  c2: 'red',
  tls: 'purple',
  file: 'gold',
};

const KILL_CHAIN_LABELS: Record<string, string> = {
  reconnaissance: '侦察',
  delivery: '投递',
  'credential-access': '凭据访问',
  'command-and-control': '命令与控制',
  exfiltration: '数据渗出',
  'defense-evasion': '防御规避',
};

export const KILL_CHAIN_ORDER = [
  'reconnaissance',
  'delivery',
  'credential-access',
  'command-and-control',
  'exfiltration',
  'defense-evasion',
];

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
