import { describe, expect, it } from 'vitest';
import type { SecurityAlert, SecuritySummary } from '../api/types';
import {
  attackTechnique,
  auditActionLabel,
  categoryColor,
  categoryLabel,
  entityKindLabel,
  KILL_CHAIN_ORDER,
  killChainCounts,
  killChainLabel,
  ruleLabel,
  SECURITY_CATEGORIES,
  SECURITY_SEVERITIES,
  securityCategoryOptions,
  securitySeverityOptions,
  severityColor,
  severityLabel,
  suppressionMatchLabel,
  suppressionMatchOptions,
  triageStatusLabel,
} from './security';

const alert: SecurityAlert = {
  id: 'port_scan-1',
  rule_id: 'port_scan',
  title: '端口扫描嫌疑',
  severity: 'high',
  category: 'recon',
  description: 'desc',
  remediation: 'fix',
  technique: 'T1046',
  technique_name: 'Network Service Discovery',
  tactic: 'Discovery',
  kill_chain: 'reconnaissance',
  entities: [{ kind: 'ip', value: '10.0.0.9' }],
  evidence_seq: 1,
  filter: 'ip.addr==10.0.0.9',
  count: 10,
  status: 'pending',
  note: '',
  first_ts: null,
  last_ts: null,
};

const summary: SecuritySummary = {
  total: 2,
  critical: 1,
  high: 1,
  medium: 0,
  low: 0,
  info: 0,
  assets: 1,
  iocs: 2,
  suppressed: 0,
  kill_chain: { 'credential-access': 1, 'command-and-control': 1 },
};

describe('security helpers', () => {
  it('maps severities, categories and colors with fallbacks', () => {
    expect(SECURITY_SEVERITIES.map((item) => item.value)).toEqual(['critical', 'high', 'medium', 'low', 'info']);
    expect(SECURITY_CATEGORIES.map((item) => item.value)).toEqual(['recon', 'credential', 'c2', 'tls', 'file', 'exfiltration']);
    expect(suppressionMatchOptions('zh').map((item) => item.value)).toEqual(['entity', 'cidr', 'domain_suffix', 'port', 'protocol']);
    expect(suppressionMatchLabel('cidr', 'en')).toBe('CIDR');
    expect(suppressionMatchLabel('', 'zh')).toBe('实体');
    expect(severityLabel('critical')).toBe('严重');
    expect(severityLabel('high')).toBe('高危');
    expect(severityLabel('unknown')).toBe('unknown');
    expect(severityLabel('constructor')).toBe('constructor');
    expect(severityLabel('toString')).toBe('toString');
    expect(severityLabel('')).toBe('—');
    expect(severityColor('critical')).toBe('magenta');
    expect(severityColor('high')).toBe('red');
    expect(severityColor('constructor')).toBe('default');
    expect(categoryLabel('c2')).toBe('命令与控制');
    expect(categoryLabel('exfiltration')).toBe('数据渗出');
    expect(categoryColor('exfiltration')).toBe('volcano');
    expect(categoryLabel('')).toBe('—');
    expect(categoryColor('tls')).toBe('purple');
    expect(categoryColor('toString')).toBe('default');
  });

  it('maps kill chain stages and builds ordered counts', () => {
    expect(KILL_CHAIN_ORDER).toHaveLength(6);
    expect(killChainLabel('credential-access')).toBe('凭据访问');
    expect(killChainLabel('command-and-control')).toBe('命令与控制');
    expect(killChainLabel('custom')).toBe('custom');
    expect(killChainLabel('')).toBe('—');
    const counts = killChainCounts(summary);
    expect(counts.map((item) => item.stage)).toEqual(KILL_CHAIN_ORDER);
    expect(counts.find((item) => item.stage === 'reconnaissance')?.count).toBe(0);
    expect(counts.find((item) => item.stage === 'credential-access')?.count).toBe(1);
    expect(counts.find((item) => item.stage === 'command-and-control')).toEqual({
      stage: 'command-and-control',
      label: '命令与控制',
      count: 1,
    });
    expect(killChainCounts(undefined).every((item) => item.count === 0)).toBe(true);
  });

  it('localizes labels in English while keeping Chinese defaults', () => {
    expect(severityLabel('critical', 'en')).toBe('Critical');
    expect(severityLabel('high', 'en')).toBe('High');
    expect(categoryLabel('exfiltration', 'en')).toBe('Data Exfiltration');
    expect(killChainLabel('credential-access', 'en')).toBe('Credential Access');
    expect(killChainCounts(summary, 'en')[2]).toEqual({
      stage: 'credential-access',
      label: 'Credential Access',
      count: 1,
    });
    expect(entityKindLabel('domain', 'en')).toBe('Domain');
    expect(triageStatusLabel('confirmed', 'en')).toBe('Confirmed');
    expect(ruleLabel('icmp_sweep', 'en')).toBe('ICMP Sweep Suspicion');
    expect(auditActionLabel('case.create', 'en')).toBe('Case Created');
    expect(securitySeverityOptions('en').map((item) => item.label)).toEqual([
      'Critical',
      'High',
      'Medium',
      'Low',
      'Info',
    ]);
    expect(securitySeverityOptions().map((item) => item.label)).toEqual(['严重', '高危', '中危', '低危', '信息']);
    expect(securityCategoryOptions('en')[4].label).toBe('File Transfer');
  });

  it('labels entity kinds and formats ATT&CK techniques', () => {
    expect(entityKindLabel('ip')).toBe('IP');
    expect(entityKindLabel('domain')).toBe('域名');
    expect(entityKindLabel('hash')).toBe('哈希');
    expect(entityKindLabel('file')).toBe('文件');
    expect(entityKindLabel('')).toBe('—');
    expect(entityKindLabel('custom')).toBe('custom');
    expect(attackTechnique(alert)).toBe('T1046 Network Service Discovery');
    expect(attackTechnique({ ...alert, technique_name: '' })).toBe('T1046');
    expect(attackTechnique({ ...alert, technique: '', technique_name: 'Name' })).toBe('Name');
    expect(attackTechnique({ ...alert, technique: '', technique_name: '' })).toBe('—');
  });
});
