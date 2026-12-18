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
    expect(SECURITY_RULES).toHaveLength(45);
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
    ]);
    expect(ruleLabel('port_scan')).toBe('端口扫描嫌疑');
    expect(ruleLabel('dga_domain')).toBe('疑似 DGA 域名');
    expect(ruleLabel('icmp_sweep')).toBe('ICMP 扫描嫌疑');
    expect(ruleLabel('weak_cipher')).toBe('弱 TLS 密码套件');
    expect(ruleLabel('large_transfer')).toBe('大流量外传嫌疑');
    expect(ruleLabel('http_sql_injection')).toBe('HTTP SQL 注入尝试');
    expect(ruleLabel('tls_ja3_known_bad')).toBe('已知恶意 TLS 指纹');
    expect(ruleLabel('file_script_transfer', 'en')).toBe('Script File Transfer');
    expect(ruleLabel('beacon_regular')).toBe('周期性信标回连');
    expect(ruleLabel('long_connection', 'en')).toBe('Long-Lived Low-Volume Connection');
    expect(ruleLabel('bogus')).toBe('bogus');
    expect(ruleLabel('')).toBe('—');
    expect(ruleLabel('toString')).toBe('toString');
    expect(ruleLabel('port_scan', 'en')).toBe('Port Scan Suspicion');
    expect(ruleLabel('large_transfer', 'en')).toBe('Large Data Transfer Suspicion');
    expect(securityRuleOptions('en')[9].label).toBe('ICMP Sweep Suspicion');
    expect(securityRuleOptions('en')[41].label).toBe('Script File Transfer');
    expect(securityRuleOptions('en')[44].label).toBe('Long-Lived Low-Volume Connection');
  });
});
