import { describe, expect, it } from 'vitest';
import {
  ruleLabel,
  SECURITY_RULES,
  securityRuleOptions,
  TRIAGE_STATUS_OPTIONS,
  triageStatusColor,
  triageStatusLabel,
  triageStatusOptions,
} from './security';

describe('security workflow helpers', () => {
  it('maps triage statuses with fallbacks', () => {
    expect(TRIAGE_STATUS_OPTIONS.map((item) => item.value)).toEqual([
      'pending',
      'investigating',
      'confirmed',
      'dismissed',
      'escalated',
    ]);
    expect(triageStatusLabel('pending')).toBe('待研判');
    expect(triageStatusLabel('investigating')).toBe('调查中');
    expect(triageStatusLabel('confirmed')).toBe('已确认');
    expect(triageStatusLabel('dismissed')).toBe('已排除');
    expect(triageStatusLabel('escalated')).toBe('已升级');
    expect(triageStatusLabel('')).toBe('待研判');
    expect(triageStatusLabel('unknown')).toBe('unknown');
    expect(triageStatusLabel('constructor')).toBe('constructor');
    expect(triageStatusColor('confirmed')).toBe('success');
    expect(triageStatusColor('escalated')).toBe('warning');
    expect(triageStatusColor('constructor')).toBe('default');
    expect(triageStatusLabel('pending', 'en')).toBe('Pending');
    expect(triageStatusOptions('en').map((item) => item.label)).toEqual([
      'Pending',
      'Investigating',
      'Confirmed',
      'Dismissed',
      'Escalated',
    ]);
  });

  it('lists built-in rules and labels them', () => {
    expect(SECURITY_RULES).toHaveLength(12);
    expect(SECURITY_RULES.map((item) => item.value)).toEqual([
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
    ]);
    expect(ruleLabel('port_scan')).toBe('端口扫描嫌疑');
    expect(ruleLabel('dga_domain')).toBe('疑似 DGA 域名');
    expect(ruleLabel('icmp_sweep')).toBe('ICMP 扫描嫌疑');
    expect(ruleLabel('weak_cipher')).toBe('弱 TLS 密码套件');
    expect(ruleLabel('large_transfer')).toBe('大流量外传嫌疑');
    expect(ruleLabel('bogus')).toBe('bogus');
    expect(ruleLabel('')).toBe('—');
    expect(ruleLabel('toString')).toBe('toString');
    expect(ruleLabel('port_scan', 'en')).toBe('Port Scan Suspicion');
    expect(ruleLabel('large_transfer', 'en')).toBe('Large Data Transfer Suspicion');
    expect(securityRuleOptions('en')[9].label).toBe('ICMP Sweep Suspicion');
  });
});
