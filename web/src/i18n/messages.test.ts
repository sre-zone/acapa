import { describe, expect, it } from 'vitest';
import { LANG_STORAGE_KEY, loadLang, messages, normalizeLang, persistLang, translate } from './messages';

describe('i18n messages', () => {
  it('keeps Chinese and English dictionaries in parity', () => {
    const zhKeys = Object.keys(messages.zh).sort();
    const enKeys = Object.keys(messages.en).sort();
    expect(zhKeys).toEqual(enKeys);
    for (const lang of ['zh', 'en'] as const) {
      for (const key of zhKeys as Array<keyof typeof messages.zh>) {
        expect(messages[lang][key].trim().length).toBeGreaterThan(0);
      }
    }
  });

  it('translates keys and interpolates variables', () => {
    expect(translate('zh', 'app.subtitle')).toBe('pcap 分析平台');
    expect(translate('en', 'app.subtitle')).toBe('pcap analysis platform');
    expect(translate('en', 'workspace.processing', { percent: 50, count: 12 })).toBe(
      'Parsing · 50% · 12 packets stored',
    );
    expect(translate('zh', 'upload.failed', { name: 'a.pcap', error: 'boom' })).toBe('上传 a.pcap 失败：boom');
    expect(translate('en', 'workspace.processing', { percent: 10 })).toBe('Parsing · 10% · {count} packets stored');
    expect(translate('en', 'missing.key' as never)).toBe('missing.key');
  });

  it('translates workspace traffic pages and helper labels', () => {
    expect(translate('en', 'packets.total', { total: '105' })).toBe('105 packets');
    expect(translate('en', 'overview.endpoints.total', { count: '4' })).toBe(' (4 addresses)');
    expect(translate('en', 'flows.followTitle', { a: '1:1', b: '2:2' })).toBe('Follow stream 1:1 ↔ 2:2');
    expect(translate('en', 'charts.footnote', { packets: '105', maxBytes: '1 KB' })).toBe(
      'Charts cover the whole capture; packet lengths are in bytes and services aggregate by transport/port (105 packets total, largest bucket 1 KB).',
    );
    expect(translate('zh', 'charts.footnote', { packets: '105', maxBytes: '1 KB' })).toBe(
      '图表按整份抓包统计；包长单位为字节，服务端口按传输层/端口聚合（共 105 包， 最大桶 1 KB）。',
    );
    expect(translate('en', 'topology.kind.internal')).toBe('Internal');
    expect(translate('zh', 'packets.chip.httpRequest')).toBe('HTTP 请求');
    expect(translate('en', 'security.rule.icmp_sweep')).toBe('ICMP Sweep Suspicion');
    expect(translate('zh', 'intel.verdict.malicious')).toBe('恶意');
    expect(translate('zh', 'intel.lib.title', { names: 'GeoIP 国家库、IoC 库' })).toBe('以下威胁情报库为空：GeoIP 国家库、IoC 库');
    expect(translate('en', 'intel.lib.failed', { error: 'not a MaxMind database' })).toBe('failed to load: not a MaxMind database');
    expect(translate('en', 'intel.libraries.mmdbCount', { count: '2' })).toBe('2 databases');
    expect(translate('en', 'intel.level.benign')).toBe('Benign');
    expect(translate('zh', 'security.rule.beacon_regular')).toBe('周期性信标回连');
    expect(translate('zh', 'help.filter.regex')).toBe('HTTP 请求 URI 匹配正则 ^/api/');
    expect(translate('en', 'report.format.ioccsv.label')).toBe('Export IoC CSV');
    expect(translate('zh', 'report.format.manifest.label')).toBe('导出证据清单');
    expect(translate('en', 'report.format.manifestmd.label')).toBe('Export Manifest Markdown');
    expect(translate('zh', 'security.rule.http_sql_injection')).toBe('HTTP SQL 注入尝试');
    expect(translate('en', 'security.rule.http_sql_injection')).toBe('HTTP SQL Injection Attempt');
    expect(translate('en', 'report.format.markdown.label')).toBe('Export Markdown');
    expect(translate('en', 'app.tls.tag.sm')).toBe('ShangMi');
    expect(translate('en', 'security.suppression.match.domain_suffix')).toBe('Domain Suffix');
    expect(translate('zh', 'security.suppression.match.protocol')).toBe('协议');
    expect(translate('zh', 'app.tls.col.keyExchange')).toBe('密钥交换');
    expect(translate('en', 'hosts.dhcp.discover')).toBe('Discover');
    expect(translate('en', 'help.filter.tcp')).toBe('All TCP packets');
    expect(translate('zh', 'help.title')).toBe('使用帮助');
    expect(translate('en', 'app.dns.title')).toBe('DNS Analysis');
    expect(translate('en', 'app.credentials.source.http_form')).toBe('HTTP Form');
    expect(translate('zh', 'app.tls.certTotal', { total: '3' })).toBe('共 3 张');
    expect(translate('en', 'app.tls.certTotal', { total: '3' })).toBe('3 certificates');
    expect(translate('en', 'security.title')).toBe('Security Analysis & Posture');
    expect(translate('zh', 'security.tab.alerts')).toBe('告警队列');
    expect(translate('en', 'security.triage.titleAlert', { title: 'DGA' })).toBe('Triage Alert: DGA');
    expect(translate('en', 'security.caseAlertLabel', { severity: 'High', title: 'X', rule: 'port_scan' })).toBe(
      'High X (port_scan)',
    );
    expect(translate('en', 'app.tls.decrypt.title')).toBe('TLS Decryption');
    expect(translate('zh', 'app.tls.decrypt.keys.summary', { count: '2' })).toBe('已导入 2 条密钥');
    expect(translate('en', 'app.tls.decrypt.keys.imported', { accepted: 1, skipped: 0 })).toBe(
      'Imported 1 valid keys, skipped 0 lines',
    );
    expect(translate('zh', 'app.tls.decrypt.status.decrypted')).toBe('已解密');
    expect(translate('en', 'app.tls.decrypt.keys.tooLarge')).toBe('Keylog file is too large (max 1 MiB)');
    expect(translate('zh', 'app.http2.title')).toBe('HTTP/2 事务');
    expect(translate('en', 'app.http2.title')).toBe('HTTP/2 Transactions');
    expect(translate('en', 'app.http2.col.responseBody')).toBe('Response Body');
    expect(translate('zh', 'app.http.col.preview')).toBe('响应预览');
    expect(translate('en', 'app.http.col.transport')).toBe('Transport');
    expect(translate('zh', 'app.credentials.source.http_json')).toBe('HTTP JSON');
    expect(translate('en', 'app.credentials.source.sensitive_phone')).toBe('Phone Number');
    expect(translate('zh', 'app.credentials.source.redis')).toBe('Redis');
    expect(translate('en', 'app.credentials.source.snmp')).toBe('SNMP');
    expect(translate('zh', 'nav.intel')).toBe('威胁情报');
    expect(translate('en', 'intel.kind.domain')).toBe('Domain');
    expect(translate('zh', 'app.tls.decrypt.subtitle')).toContain('ChaCha20-Poly1305');
    expect(translate('en', 'app.tls.decrypt.subtitle')).toContain('pcapng DSB');
    expect(translate('zh', 'nav.section.tools')).toBe('工具');
    expect(translate('zh', 'workspace.title')).toBe('ACAPA 离线抓包分析工作台');
    expect(translate('zh', 'workspace.help')).toBe('使用帮助');
    expect(translate('en', 'workspace.title')).toBe('ACAPA Offline Packet Analysis Workbench');
    expect(translate('en', 'tools.tcpdump.title')).toBe('TCPDUMP Command Generator');
    expect(translate('zh', 'tools.tcpdump.copy')).toBe('复制命令');
    expect(translate('en', 'tools.tcpdump.guideTitle')).toBe('TCPDUMP Guide & Parameter Reference');
    expect(translate('zh', 'tools.tcpdump.guide.paramsTitle')).toBe('参数详细说明');
  });

  it('normalizes and loads a stored language with safe fallbacks', () => {
    expect(normalizeLang('en')).toBe('en');
    expect(normalizeLang('EN')).toBe('en');
    expect(normalizeLang('zh')).toBe('zh');
    expect(normalizeLang(null)).toBe('zh');
    expect(normalizeLang('fr')).toBe('zh');
    expect(loadLang({ getItem: () => 'en' })).toBe('en');
    expect(loadLang({ getItem: () => 'zh' })).toBe('zh');
    expect(loadLang({ getItem: () => null })).toBe('zh');
    expect(loadLang(null)).toBe('zh');
    expect(
      loadLang({
        getItem: () => {
          throw new Error('disabled');
        },
      }),
    ).toBe('zh');
  });

  it('persists the language and ignores unavailable storage', () => {
    const stored = new Map<string, string>();
    persistLang('en', { setItem: (key, value) => stored.set(key, value) });
    expect(stored.get(LANG_STORAGE_KEY)).toBe('en');
    expect(() =>
      persistLang('zh', {
        setItem: () => {
          throw new Error('quota');
        },
      }),
    ).not.toThrow();
    expect(() => persistLang('zh', null)).not.toThrow();
  });
});
