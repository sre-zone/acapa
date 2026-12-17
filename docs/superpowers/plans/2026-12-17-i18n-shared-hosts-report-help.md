# 共享标签辅助与主机清单/分析报告/帮助页面翻译 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 PacketLens 阶段 6b-2c-1：本地化安全/报告/主机/帮助共享辅助（标签、导出格式、DHCP 类型、帮助内容）并翻译主机清单、分析报告与帮助页面，补充第 14 个 Playwright 验收；应用层五页与安全态势页留到 6b-2c-2/6b-2c-3。

**Architecture:** 纯前端、不新增依赖/后端改动。`messages.ts` 追加 security/report/hosts/help 相关中英键；`lib/security.ts` 用 `MessageKey` 映射 + `translate` 实现带 `lang='zh'` 的标签函数与本地化 options，并保留原中文常量数组以兼容安全页；`lib/report.ts`/`lib/hosts.ts`/`lib/help.ts` 提供 `lang` 参数的本地化函数并保留原常量；`Hosts`/`Report`/`HelpPage` 改用 `useI18n().t` 与 `lang`；第 14 个 e2e 覆盖英文 Hosts/Report/Help 与帮助页语言切换回中文。

**Tech Stack:** React 19 + TypeScript + Vite + antd 6 + TanStack Query 5 + Vitest 5 + Playwright 1.66。不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改，后端 Go 代码不变。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md` 第 17.17 节（阶段 6b-2c-1），以及第 17.15–17.16 节已交付的 i18n 机制与页面约定。

**验证记录:** 计划写完后把本文档中的代码块原样抽出，在仓库外的临时副本按任务重放：每个任务的 RED 检查点按预期失败，GREEN 检查点通过；Go 顶层 `--- PASS` 始终为 333（起点 333，无 Go 改动）；Vitest 任务 1–4 为 24 个文件 95 个通过（起点 24 个文件 91 个通过）；任务 4 的 Playwright 验收 14 个通过（约 49 秒）。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 17.17.1 `messages.ts` 新键、`lib/security.ts`/`lib/report.ts`/`lib/hosts.ts`/`lib/help.ts` 本地化函数与测试 | 任务 1 |
| 17.17.2 主机清单页面翻译（KPI/页签/三表/搜索/空态/总数） | 任务 2 |
| 17.17.2 分析报告页面翻译（卡片/表头/导出/标签/空态） | 任务 3 |
| 17.17.2 帮助页翻译、帮助页语言切换与第 14 个 Playwright 验收 | 任务 4 |

## Global Constraints

- 只改前端 `web/` 文件；不改 Go 后端、API、数据库迁移；不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改。
- `web/` 文件不加许可头；默认不写代码注释；提交信息用英文 `feat:`/`test:`/`fix:`；每次只 `git add` 任务里列出的文件。
- 前端通过 `npx tsc --noEmit`、`pnpm test`、`pnpm build`，验收前构建前端再 `pnpm e2e`；构建产物 `internal/webui/dist/` 与 `web/.e2e-data`、`web/test-results`、`web/tsconfig.tsbuildinfo` 不入库。
- 默认语言中文且既有中文文案/交互/选择器/查询键与既有 13 个 Playwright 用例不得回归；`lib/security.ts` 原导出常量数组保持中文 `{value,label}`，安全页（6b-2c-3 前）行为不变；新增函数均带 `lang: Lang = 'zh'` 默认值。
- 本切片仅翻译 Hosts/Report/Help 页面及共享辅助；应用层五页与 Security 页保持中文，待 6b-2c-2/6b-2c-3；后端错误与导出报告保持中文。

## Review Focus

以下是主流程测试不会自然覆盖、但很容易出错的输入或情形。每一条都在对应任务里补了测试。

1. **共享辅助默认行为与英文切换**：`severityLabel`/`categoryLabel`/`killChainLabel`/`killChainCounts`/`entityKindLabel`/`triageStatusLabel`/`ruleLabel`/`auditActionLabel` 默认 zh 与原测试逐字一致、传 `'en'` 返回英文且未知/原型键（`constructor`/`toString`/`bogus`）安全回退；options 函数中英顺序一致；`reportFormats('en')` 标签/描述英文、`REPORT_FORMATS` 仍为中文；`dhcpKindLabel('Discover','en')`、`helpFilterExamples('en')` 等。测试在任务 1 的 7 个 helper 测试文件。
2. **Hosts 页面英文与链接/查询不变**：卡片/副标题/5 KPI/3 页签/三表列头/空态/搜索占位/筛选总数/总条数随 `lang` 切换，DHCP 类型标签本地化，行点击过滤表达式与查询键不变。由任务 2 代码与任务 4 第 14 个 e2e 覆盖。
3. **Report 页面英文与标签联动**：9 张表列头/空态/错误/重试/刷新/KPI/卡片标题/导出按钮 `Export Markdown` 随语言切换；资产/IoC 的等级/类型/规则/研判状态使用 `lang`；分页 `N total`；导出链接 URL 不变。由任务 3 代码与任务 4 第 14 个 e2e 覆盖。
4. **Help 页面英文与语言切换**：页头标题/返回链接/`LanguageSwitch`、快速开始 4 步、过滤器示例/快捷键/工作区视图/12 条安全规则/6 种导出格式/API 列表全部本地化；帮助页内切换到中文后标题/内容即时恢复中文且返回列表可用。测试在任务 4 的第 14 个 e2e。
5. **全量回归**：默认中文下既有 13 个 Playwright 用例（包括安全态势页使用中文标签常量、报告页、帮助页）全部通过；第 14 个用例独立上传 `buildSecurityPcap()` 为 `l10n-pages.pcap`，同名捕获用 `.first()`，DHCP 空态断言 `No DHCP event data`（security 夹具无 DHCP 事件）。测试在任务 4 的完整 `pnpm e2e`。

---

### Task 1: i18n 词典扩展与共享辅助本地化

**Files:**
- Modify: `web/src/i18n/messages.ts`
- Modify: `web/src/i18n/messages.test.ts`
- Modify: `web/src/lib/security.ts`
- Modify: `web/src/lib/security.test.ts`
- Modify: `web/src/lib/securityWorkflow.test.ts`
- Modify: `web/src/lib/securityCase.test.ts`
- Modify: `web/src/lib/report.ts`
- Modify: `web/src/lib/report.test.ts`
- Modify: `web/src/lib/hosts.ts`
- Modify: `web/src/lib/hosts.test.ts`
- Modify: `web/src/lib/help.ts`
- Modify: `web/src/lib/help.test.ts`

**Interfaces:**
- Consumes: 既有 `Lang`/`MessageKey`/`translate` 与全部现有 helper 调用方。
- Produces: security/report/hosts/help 中英键；带 `lang='zh'` 的标签函数与 `*Options(lang)`/`reportFormats(lang)`/`dhcpKindLabel(kind, lang)`/`helpFilterExamples(lang)`/`helpShortcuts(lang)`/`helpApiEndpoints(lang)`；保留原中文常量导出。

先更新 7 个测试文件确认 RED，再实现词典与共享辅助。

- [ ] **Step 1: 写失败测试**

`web/src/i18n/messages.test.ts`（完整文件）：

```ts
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
    expect(translate('en', 'report.format.markdown.label')).toBe('Export Markdown');
    expect(translate('en', 'hosts.dhcp.discover')).toBe('Discover');
    expect(translate('en', 'help.filter.tcp')).toBe('All TCP packets');
    expect(translate('zh', 'help.title')).toBe('使用帮助');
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
```

`web/src/lib/security.test.ts`（完整文件）：

```ts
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
```

`web/src/lib/securityWorkflow.test.ts`（完整文件）：

```ts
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
```

`web/src/lib/securityCase.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import { auditActionColor, auditActionLabel } from './security';

describe('security case helpers', () => {
  it('labels audit actions with prototype-safe fallbacks', () => {
    expect(auditActionLabel('triage')).toBe('研判更新');
    expect(auditActionLabel('suppression.create')).toBe('添加抑制');
    expect(auditActionLabel('suppression.delete')).toBe('删除抑制');
    expect(auditActionLabel('case.create')).toBe('创建案件');
    expect(auditActionLabel('case.delete')).toBe('删除案件');
    expect(auditActionLabel('')).toBe('—');
    expect(auditActionLabel('custom')).toBe('custom');
    expect(auditActionLabel('constructor')).toBe('constructor');
    expect(auditActionColor('triage')).toBe('blue');
    expect(auditActionColor('case.create')).toBe('green');
    expect(auditActionColor('constructor')).toBe('default');
    expect(auditActionLabel('triage', 'en')).toBe('Triage Updated');
    expect(auditActionLabel('suppression.create', 'en')).toBe('Suppression Added');
    expect(auditActionLabel('case.delete', 'en')).toBe('Case Deleted');
  });
});
```

`web/src/lib/report.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import { reportExportURL } from '../api/report';
import { REPORT_FORMATS, reportFormatLabel, reportFormats } from './report';

describe('report helpers', () => {
  it('lists every export format in the expected order', () => {
    expect(REPORT_FORMATS.map((item) => item.format)).toEqual([
      'markdown',
      'html',
      'json',
      'csv',
      'pcap',
      'ioc',
    ]);
    expect(REPORT_FORMATS.map((item) => item.label)).toEqual([
      '导出 Markdown',
      '导出 HTML',
      '导出 JSON',
      '导出 CSV',
      '导出 PCAP',
      '导出 IoC',
    ]);
    for (const item of REPORT_FORMATS) {
      expect(item.description.length).toBeGreaterThan(0);
    }
  });

  it('returns labels and falls back for unknown formats', () => {
    expect(reportFormatLabel('markdown')).toBe('导出 Markdown');
    expect(reportFormatLabel('ioc')).toBe('导出 IoC');
    expect(reportFormatLabel('pdf' as never)).toBe('pdf');
  });

  it('localizes report format labels and descriptions', () => {
    const en = reportFormats('en');
    expect(en.map((item) => item.label)).toEqual([
      'Export Markdown',
      'Export HTML',
      'Export JSON',
      'Export CSV',
      'Export PCAP',
      'Export IoC',
    ]);
    for (const item of en) {
      expect(item.description.length).toBeGreaterThan(0);
      expect(item.description).not.toBe(REPORT_FORMATS.find((zhItem) => zhItem.format === item.format)?.description);
    }
    expect(reportFormatLabel('markdown', 'en')).toBe('Export Markdown');
    expect(reportFormatLabel('ioc', 'en')).toBe('Export IoC');
  });

  it('builds export URLs with the format query parameter', () => {
    expect(reportExportURL(12, 'markdown')).toBe('/api/v1/captures/12/report/export?format=markdown');
    expect(reportExportURL(3, 'pcap')).toBe('/api/v1/captures/3/report/export?format=pcap');
  });
});
```

`web/src/lib/hosts.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import type { ARPPair, DHCPEvent, HostStat } from '../api/types';
import { arpFilter, dhcpFilter, dhcpKindLabel, filterHosts, hostFilter } from './hosts';

const linuxHost: HostStat = {
  ip: '10.0.0.1',
  packets: 4,
  bytes: 300,
  packets_tx: 3,
  bytes_tx: 200,
  packets_rx: 1,
  bytes_rx: 100,
  ttl: 64,
  macs: [{ mac: 'b8:27:eb:11:22:33', vendor: 'Raspberry Pi Foundation', packets: 4 }],
  hostname: 'alice-laptop',
  os_guess: 'Linux/Unix/Android/iOS',
  ports: [
    { transport: 'UDP', port: 9000, packets: 2, bytes: 100 },
    { transport: 'TCP', port: 80, packets: 2, bytes: 200 },
  ],
  first_ts: '2026-07-29T11:58:42Z',
  last_ts: '2026-07-29T11:58:45Z',
};

const windowsHost: HostStat = {
  ...linuxHost,
  ip: '10.0.0.2',
  macs: [{ mac: '00:50:56:aa:bb:cc', vendor: 'VMware', packets: 2 }],
  hostname: '',
  os_guess: 'Windows',
  ports: [],
};

const arp: ARPPair = {
  ip: '10.0.0.1',
  mac: 'b8:27:eb:11:22:33',
  vendor: 'Raspberry Pi Foundation',
  packets: 2,
  first_ts: '2026-07-29T11:58:42Z',
  last_ts: '2026-07-29T11:58:43Z',
};

const dhcp: DHCPEvent = {
  seq: 1,
  timestamp: '2026-07-29T11:58:42Z',
  kind: 'Discover',
  mac: 'b8:27:eb:11:22:33',
  hostname: 'alice-laptop',
  ip: '0.0.0.0',
  vendor: 'MSFT 5.0',
};

describe('host helpers', () => {
  it('builds packet filters for hosts, ARP pairs and DHCP events', () => {
    expect(hostFilter(linuxHost)).toBe('ip.addr==10.0.0.1');
    expect(arpFilter(arp)).toBe('ip.addr==10.0.0.1 && eth.addr==b8:27:eb:11:22:33');
    expect(dhcpFilter(dhcp)).toBe('dhcp && eth.addr==b8:27:eb:11:22:33');
  });

  it('filters hosts by IP, hostname, OS, vendor, MAC and port terms', () => {
    const hosts = [linuxHost, windowsHost];
    expect(filterHosts(hosts, '')).toEqual(hosts);
    expect(filterHosts(hosts, '   ')).toEqual(hosts);
    expect(filterHosts(hosts, 'alice')).toEqual([linuxHost]);
    expect(filterHosts(hosts, '10.0.0.2')).toEqual([windowsHost]);
    expect(filterHosts(hosts, 'windows')).toEqual([windowsHost]);
    expect(filterHosts(hosts, 'RASPBERRY')).toEqual([linuxHost]);
    expect(filterHosts(hosts, 'b8:27:eb')).toEqual([linuxHost]);
    expect(filterHosts(hosts, 'udp/9000')).toEqual([linuxHost]);
    expect(filterHosts(hosts, 'raspberry 80')).toEqual([linuxHost]);
    expect(filterHosts(hosts, 'alice windows')).toEqual([]);
    expect(filterHosts(hosts, 'nomatch')).toEqual([]);
  });

  it('labels DHCP message kinds', () => {
    expect(dhcpKindLabel('Discover')).toBe('发现');
    expect(dhcpKindLabel('Offer')).toBe('提供');
    expect(dhcpKindLabel('Request')).toBe('请求');
    expect(dhcpKindLabel('Ack')).toBe('确认');
    expect(dhcpKindLabel('Nak')).toBe('拒绝');
    expect(dhcpKindLabel('Release')).toBe('释放');
    expect(dhcpKindLabel('Decline')).toBe('拒绝分配');
    expect(dhcpKindLabel('Inform')).toBe('信息');
    expect(dhcpKindLabel('Custom')).toBe('Custom');
    expect(dhcpKindLabel('')).toBe('—');
    expect(dhcpKindLabel('Discover', 'en')).toBe('Discover');
    expect(dhcpKindLabel('Decline', 'en')).toBe('Decline');
    expect(dhcpKindLabel('Custom', 'en')).toBe('Custom');
  });
});
```

`web/src/lib/help.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import {
  HELP_API_ENDPOINTS,
  HELP_FILTER_EXAMPLES,
  HELP_SHORTCUTS,
  helpApiEndpoints,
  helpFilterExamples,
  helpShortcuts,
} from './help';

describe('help content', () => {
  it('provides unique filter examples, shortcuts and API endpoints', () => {
    expect(HELP_FILTER_EXAMPLES).toHaveLength(7);
    expect(new Set(HELP_FILTER_EXAMPLES.map((item) => item.expression)).size).toBe(7);
    expect(HELP_FILTER_EXAMPLES.some((item) => item.expression === 'tcp.port==443')).toBe(true);
    expect(HELP_SHORTCUTS).toHaveLength(3);
    expect(HELP_SHORTCUTS.map((item) => item.keys)).toEqual(['↑ / ↓', 'Enter', 'Esc']);
    expect(HELP_API_ENDPOINTS).toHaveLength(7);
    expect(new Set(HELP_API_ENDPOINTS.map((item) => `${item.method} ${item.path}`)).size).toBe(7);
    for (const item of [...HELP_FILTER_EXAMPLES, ...HELP_SHORTCUTS, ...HELP_API_ENDPOINTS]) {
      expect(item.description.length).toBeGreaterThan(0);
    }
  });

  it('localizes help descriptions in English', () => {
    const filters = helpFilterExamples('en');
    expect(filters).toHaveLength(7);
    expect(filters[0].description).toBe('All TCP packets');
    expect(filters[6].expression).toBe('(icmp || icmpv6) && ip.addr==10.0.0.1');
    const shortcuts = helpShortcuts('en');
    expect(shortcuts).toHaveLength(3);
    expect(shortcuts.map((item) => item.keys)).toEqual(['↑ / ↓', 'Enter', 'Esc']);
    for (const item of shortcuts) expect(item.description.length).toBeGreaterThan(0);
    const endpoints = helpApiEndpoints('en');
    expect(endpoints).toHaveLength(7);
    expect(endpoints[6].path).toBe('/api/v1/captures/{id}/report/export?format=markdown');
    for (const item of endpoints) expect(item.description.length).toBeGreaterThan(0);
    expect(helpFilterExamples()).toEqual(HELP_FILTER_EXAMPLES);
  });
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm test`

Expected: FAIL（新增英文断言拿到中文/未定义，`securityRuleOptions`/`reportFormats`/`helpFilterExamples` 等导出尚不存在）。

- [ ] **Step 3: 实现词典扩展与共享辅助函数**

`web/src/i18n/messages.ts`（完整文件）：

```ts
export type Lang = 'zh' | 'en';

export const LANG_STORAGE_KEY = 'acapa.lang';

const zh = {
  'app.subtitle': 'pcap 分析平台',
  'captures.loadError': '加载文件列表失败',
  'captures.empty': '还没有上传任何抓包文件',
  'captures.help': '使用帮助',
  'upload.title': '点击或拖拽 pcap / pcapng 文件到此处上传',
  'upload.hint': '支持一次选择多个文件，每个文件单独并发上传',
  'upload.footnote': '上传后由后台排队解析，列表每秒自动刷新进度。',
  'upload.failed': '上传 {name} 失败：{error}',
  'table.name': '名称',
  'table.status': '状态',
  'table.packets': '包数',
  'table.size': '大小',
  'table.duration': '时长',
  'table.protocols': '协议',
  'table.uploadedAt': '上传时间',
  'table.actions': '操作',
  'status.queued': '排队中',
  'status.processing': '解析中',
  'status.failed': '失败',
  'status.failedTooltip': '解析失败',
  'capture.deleteDisabled': '排队中或解析中的文件不能删除',
  'capture.deleted': '已删除 {name}',
  'capture.deleteFailed': '删除失败：{error}',
  'capture.delete': '删除',
  'capture.open': '打开',
  'capture.deleteTitle': '删除文件',
  'capture.deleteConfirm': '确定删除 {name}？此操作不可恢复。',
  'common.cancel': '取消',
  'lang.label': '语言',
  'nav.section.overview': '概况',
  'nav.overview': '总览',
  'nav.section.traffic': '流量',
  'nav.packets': '数据包',
  'nav.layers': '协议分层',
  'nav.conversations': '会话 / 端点',
  'nav.flows': '流分析',
  'nav.charts': '图表',
  'nav.topology': '拓扑',
  'nav.section.application': '应用层',
  'nav.dns': 'DNS 分析',
  'nav.http': 'HTTP 事务',
  'nav.tls': 'TLS / 证书',
  'nav.credentials': '明文凭据',
  'nav.files': '提取的文件',
  'nav.section.security': '安全',
  'nav.security': '态势研判',
  'nav.section.forensics': '取证',
  'nav.hosts': '主机清单',
  'nav.section.reports': '报告',
  'nav.report': '分析报告',
  'workspace.back': '← 返回列表',
  'workspace.help': '帮助',
  'workspace.loadError': '无法加载文件',
  'workspace.notFound': '文件不存在',
  'workspace.backToList': '返回列表',
  'workspace.peakThroughput': '峰值吞吐',
  'workspace.sparklineTitle': '吞吐缩略时间轴（时间桶字节峰值）',
  'workspace.sparklineAria': '吞吐缩略时间轴',
  'workspace.switchFile': '切换文件',
  'workspace.uploadNew': '上传新文件',
  'workspace.uploaded': '已上传 {name}，正在打开',
  'workspace.uploadFailed': '上传 {name} 失败：{error}',
  'workspace.listLoadFailed': '列表加载失败',
  'workspace.listLoadFailedTitle': '文件列表加载失败，暂时无法切换文件',
  'workspace.meta.format': '格式/链路层：',
  'workspace.meta.packets': '数据包：',
  'workspace.meta.bytes': '字节数：',
  'workspace.meta.duration': '时长：',
  'workspace.queued': '排队中',
  'workspace.queuedHint': '等待后台解析',
  'workspace.processing': '解析中 · {percent}% · 已入库 {count} 个包',
  'workspace.failed': '解析失败',
  'workspace.unknownError': '未知错误',
  'workspace.activeNotice': '文件正在解析，视图中的数据会随进度自动刷新。',
  'common.packets': '包数',
  'common.bytes': '字节数',
  'common.share': '比例',
  'common.retrans': '重传',
  'common.service': '服务',
  'common.state': '状态',
  'common.transport': '传输层',
  'common.endpointA': '端点 A',
  'common.endpointB': '端点 B',
  'common.operation': '操作',
  'common.startTime': '开始时间',
  'common.duration': '持续',
  'common.rate': '速率',
  'common.apply': '应用',
  'common.reset': '重置',
  'common.total': '共 {total} 条',
  'overview.loadError': '加载统计失败',
  'overview.waiting': '等待解析…',
  'overview.kpi.packets': '数据包',
  'overview.kpi.bytes': '字节',
  'overview.kpi.duration': '时长',
  'overview.kpi.avgThroughput': '平均吞吐',
  'overview.kpi.ipEndpoints': 'IP 端点数',
  'overview.kpi.protocols': '协议数',
  'overview.protocols.title': '协议构成',
  'overview.protocols.empty': '暂无协议数据',
  'overview.mode.byBytes': '按字节',
  'overview.mode.byPackets': '按包数',
  'overview.timeline.title': '流量时间轴',
  'overview.timeline.empty': '暂无时间轴数据',
  'overview.timeline.seriesPackets': '包数',
  'overview.timeline.seriesBytes': '字节数',
  'overview.conversations.title': 'TOP 会话',
  'overview.conversations.empty': '暂无会话数据',
  'overview.endpoints.title': 'TOP 端点',
  'overview.endpoints.total': '（共 {count} 个地址）',
  'overview.endpoints.empty': '暂无端点数据',
  'overview.endpoints.colAddress': '地址',
  'overview.endpoints.colSplit': '收发拆分（↑ 发送 / ↓ 接收）',
  'overview.endpoints.titleSplit': '发送 / 接收',
  'packets.loadError': '加载数据包失败',
  'packets.detailError': '加载数据包详情失败',
  'packets.placeholder': '选择数据包查看协议树与十六进制内容',
  'packets.filterPlaceholder': '显示过滤器，例如 tcp.port==443 && ip.addr==192.168.1.0/24',
  'packets.portError': '端口必须是 0 到 65535 的整数',
  'packets.filter.protocols': '协议（可多选）',
  'packets.filter.address': '地址（精确匹配）',
  'packets.filter.port': '端口（0-65535）',
  'packets.filter.keyword': '关键字',
  'packets.col.seq': '序号',
  'packets.col.time': '时间',
  'packets.col.src': '源',
  'packets.col.srcPort': '源端口',
  'packets.col.dst': '目的',
  'packets.col.dstPort': '目的端口',
  'packets.col.protocol': '协议',
  'packets.col.length': '长度',
  'packets.timeDisplay': '时间显示：',
  'packets.relative': '相对时间',
  'packets.absolute': '绝对时间',
  'packets.kbdHint': '↑ ↓ 键在当前页移动选中行',
  'packets.export': '导出结果',
  'packets.exportCsv': '导出 CSV',
  'packets.exportPcap': '导出 PCAP',
  'packets.total': '共 {total} 个包',
  'packets.chip.all': '全部',
  'packets.chip.tcp': 'TCP',
  'packets.chip.udp': 'UDP',
  'packets.chip.httpRequest': 'HTTP 请求',
  'packets.chip.dns': 'DNS',
  'packets.chip.tlsHandshake': 'TLS 握手',
  'packets.chip.synNoAck': 'SYN 无 ACK',
  'packets.chip.retrans': '重传',
  'packets.chip.rst': 'RST',
  'packets.chip.zeroWindow': '零窗口',
  'packets.chip.arp': 'ARP',
  'packets.chip.icmp': 'ICMP',
  'packets.chip.broadcast': '广播',
  'packets.chip.malformed': '畸形',
  'packets.chip.checksumBad': '校验错',
  'packets.chip.payloadPositive': '载荷 > 0',
  'packets.chip.ipv6': 'IPv6',
  'packets.chip.dhcp': 'DHCP',
  'packets.chip.plaintext': '明文端口',
  'packets.timeRange.title': '时间范围',
  'packets.timeRange.hint': '图表上拖动选择时间范围 · 双击清除',
  'packets.timeRange.earliest': '最早',
  'packets.timeRange.latest': '最晚',
  'packets.timeRange.clear': '清除范围',
  'packets.timeRange.empty': '暂无时间轴数据',
  'packets.timeRange.tooltip': '拖动选择时间范围，双击清除',
  'packets.timeRange.bucket': '{packets} 包 / {bytes} 字节',
  'packets.tree.title': '协议树',
  'packets.tree.expandAll': '全部展开',
  'packets.tree.collapseAll': '全部折叠',
  'packets.hex.title': '十六进制',
  'packets.hex.bytes': '{count} 字节',
  'packets.hex.empty': '没有原始字节',
  'layers.title': '协议分层',
  'layers.loadError': '加载协议分层失败',
  'layers.empty': '暂无协议分层数据（旧抓包请重新解析）',
  'layers.nodeCount': '共 {count} 个协议节点',
  'layers.col.layer': '协议层',
  'layers.col.packets': '包数',
  'layers.col.packetShare': '包占比',
  'layers.col.bytes': '字节数',
  'layers.col.byteShare': '字节占比',
  'layers.col.avgLength': '平均长度',
  'conversations.title': '会话 / 端点',
  'conversations.loadError': '加载失败',
  'conversations.empty': '暂无会话数据',
  'conversations.endpointsEmpty': '暂无端点数据',
  'conversations.servicesEmpty': '暂无服务端口数据',
  'conversations.tab.ipv4': 'IPv4 会话',
  'conversations.tab.ipv6': 'IPv6 会话',
  'conversations.tab.tcp': 'TCP 会话',
  'conversations.tab.udp': 'UDP 会话',
  'conversations.tab.eth': '以太网会话',
  'conversations.tab.endpoints4': 'IPv4 端点',
  'conversations.tab.endpoints6': 'IPv6 端点',
  'conversations.tab.ports': '服务端口',
  'conversations.col.ip': 'IP 地址',
  'conversations.col.sentPackets': '发送包',
  'conversations.col.sentBytes': '发送字节',
  'conversations.col.receivedPackets': '接收包',
  'conversations.col.receivedBytes': '接收字节',
  'conversations.col.firstSeen': '首次时间',
  'conversations.col.lastSeen': '末次时间',
  'conversations.col.port': '端口',
  'flows.title': 'TCP/UDP 流',
  'flows.subtitle': '流状态/RTT 基于单次解析的包元数据；点击行查看数据包，点击“追踪流”查看重组载荷',
  'flows.loadError': '加载流分析失败',
  'flows.empty': '暂无流数据',
  'flows.kpi.total': '流总数',
  'flows.kpi.tcp': 'TCP 流',
  'flows.kpi.udp': 'UDP 流',
  'flows.kpi.established': '已建立',
  'flows.kpi.retrans': '重传包',
  'flows.kpi.avgRtt': '平均 RTT',
  'flows.tab.all': '全部',
  'flows.follow': '追踪流',
  'flows.followTitle': '追踪流 {a} ↔ {b}',
  'flows.streamLoadError': '加载追踪流失败',
  'flows.streamEmpty': '暂无流载荷数据',
  'flows.truncated': '流内容超过 2 MiB，已截断显示',
  'flows.tab.both': '双方',
  'flows.tab.aToB': 'A → B',
  'flows.tab.bToA': 'B → A',
  'flows.noPayload': '（无载荷）',
  'flows.noTextPayload': '无文本载荷',
  'charts.loadError': '加载图表失败',
  'charts.series.packets': '包数',
  'charts.series.bytes': '字节数',
  'charts.event.retrans': '重传',
  'charts.event.dupAck': '重复 ACK',
  'charts.event.zeroWindow': '零窗口',
  'charts.event.gap': '缺口',
  'charts.protocol.title': '协议吞吐',
  'charts.protocol.empty': '暂无协议吞吐数据',
  'charts.protocol.bytes': '字节',
  'charts.protocol.packets': '包数',
  'charts.protocol.logScale': '对数坐标',
  'charts.length.title': '包长分布',
  'charts.length.empty': '暂无包长数据',
  'charts.events.title': 'TCP 事件',
  'charts.events.empty': '暂无 TCP 事件',
  'charts.flags.title': 'TCP 标志分布',
  'charts.flags.empty': '暂无 TCP 标志数据',
  'charts.services.title': 'TOP 服务端口',
  'charts.services.empty': '暂无服务端口数据',
  'charts.footnote': '图表按整份抓包统计；包长单位为字节，服务端口按传输层/端口聚合（共 {packets} 包， 最大桶 {maxBytes}）。',
  'topology.kind.internal': '内网',
  'topology.kind.external': '外网',
  'topology.kind.multicast': '组播',
  'topology.kind.loopback': '环回',
  'topology.loadError': '加载拓扑失败',
  'topology.empty': '暂无拓扑数据',
  'topology.title': '拓扑图',
  'topology.nodes': '{count} 节点',
  'topology.hint': '节点大小表示流量，连线表示主机对流量；拖拽可调整布局，双击节点查看其数据包。',
  'topology.showing': '显示主机 {shown} / {total}，连线 {edges} 条',
  'topology.topOnly': '（按流量取前 N 台主机）',
  'security.severity.critical': '严重',
  'security.severity.high': '高危',
  'security.severity.medium': '中危',
  'security.severity.low': '低危',
  'security.severity.info': '信息',
  'security.category.recon': '侦察',
  'security.category.credential': '凭据访问',
  'security.category.c2': '命令与控制',
  'security.category.tls': '传输安全',
  'security.category.file': '文件传输',
  'security.category.exfiltration': '数据渗出',
  'security.killchain.reconnaissance': '侦察',
  'security.killchain.delivery': '投递',
  'security.killchain.credential-access': '凭据访问',
  'security.killchain.command-and-control': '命令与控制',
  'security.killchain.exfiltration': '数据渗出',
  'security.killchain.defense-evasion': '防御规避',
  'security.triage.pending': '待研判',
  'security.triage.investigating': '调查中',
  'security.triage.confirmed': '已确认',
  'security.triage.dismissed': '已排除',
  'security.triage.escalated': '已升级',
  'security.rule.port_scan': '端口扫描嫌疑',
  'security.rule.suspicious_port': '可疑端口通信',
  'security.rule.arp_spoof': 'ARP 欺骗嫌疑',
  'security.rule.cleartext_credentials': '明文凭据传输',
  'security.rule.dns_tunnel': 'DNS 隧道嫌疑',
  'security.rule.dga_domain': '疑似 DGA 域名',
  'security.rule.weak_tls': '弱 TLS 版本',
  'security.rule.suspicious_cert': '可疑 TLS 证书',
  'security.rule.suspicious_file': '可疑文件传输',
  'security.rule.icmp_sweep': 'ICMP 扫描嫌疑',
  'security.rule.weak_cipher': '弱 TLS 密码套件',
  'security.rule.large_transfer': '大流量外传嫌疑',
  'security.entity.ip': 'IP',
  'security.entity.domain': '域名',
  'security.entity.mac': 'MAC',
  'security.entity.hash': '哈希',
  'security.entity.file': '文件',
  'security.entity.other': '其他',
  'security.audit.triage': '研判更新',
  'security.audit.suppression.create': '添加抑制',
  'security.audit.suppression.delete': '删除抑制',
  'security.audit.case.create': '创建案件',
  'security.audit.case.delete': '删除案件',
  'security.allSeverities': '全部级别',
  'security.allCategories': '全部分类',
  'report.format.markdown.label': '导出 Markdown',
  'report.format.markdown.description': '可读文本报告，适合粘贴到工单或笔记',
  'report.format.html.label': '导出 HTML',
  'report.format.html.description': '自包含离线 HTML 报告，可直接打印或另存为 PDF',
  'report.format.json.label': '导出 JSON',
  'report.format.json.description': '完整结构化分析数据，供外部系统消费',
  'report.format.csv.label': '导出 CSV',
  'report.format.csv.description': '安全告警明细 CSV，每行一条告警',
  'report.format.pcap.label': '导出 PCAP',
  'report.format.pcap.description': '整次捕获的原始数据包（经典 pcap）',
  'report.format.ioc.label': '导出 IoC',
  'report.format.ioc.description': 'IoC 指标清单（制表符分隔文本）',
  'hosts.dhcp.discover': '发现',
  'hosts.dhcp.offer': '提供',
  'hosts.dhcp.request': '请求',
  'hosts.dhcp.ack': '确认',
  'hosts.dhcp.nak': '拒绝',
  'hosts.dhcp.release': '释放',
  'hosts.dhcp.decline': '拒绝分配',
  'hosts.dhcp.inform': '信息',
  'hosts.title': '主机清单与取证',
  'hosts.subtitle': '基于解析得到的主机、ARP 与 DHCP 事实；点击行查看对应数据包，主机清单最多加载前 500 台',
  'hosts.kpi.total': '主机总数',
  'hosts.kpi.named': '已识别主机名',
  'hosts.kpi.vendor': '含厂商 MAC',
  'hosts.kpi.arp': 'ARP 绑定',
  'hosts.kpi.dhcp': 'DHCP 事件',
  'hosts.tab.hosts': '主机清单',
  'hosts.tab.arp': 'ARP 绑定',
  'hosts.tab.dhcp': 'DHCP 事件',
  'hosts.col.hostname': '主机名',
  'hosts.col.os': '操作系统',
  'hosts.col.macs': 'MAC / 厂商',
  'hosts.col.packets': '包数',
  'hosts.col.bytes': '字节数',
  'hosts.col.ports': '端口',
  'hosts.col.first': '首次出现',
  'hosts.col.last': '最近出现',
  'hosts.col.vendor': '厂商',
  'hosts.col.seq': '序号',
  'hosts.col.time': '时间',
  'hosts.col.kind': '类型',
  'hosts.col.allocatedIp': '分配 IP',
  'hosts.error.load': '加载主机数据失败',
  'hosts.error.hosts': '加载主机清单失败',
  'hosts.error.arp': '加载 ARP 绑定失败',
  'hosts.error.dhcp': '加载 DHCP 事件失败',
  'hosts.empty.hosts': '暂无主机数据',
  'hosts.empty.filtered': '没有匹配的主机',
  'hosts.empty.arp': '暂无 ARP 绑定数据',
  'hosts.empty.dhcp': '暂无 DHCP 事件',
  'hosts.search.placeholder': '搜索 IP、主机名、操作系统、厂商、MAC 或端口',
  'hosts.filter.total': '筛选 {count} 台',
  'report.title': '分析报告',
  'report.subtitle': '汇总当前捕获的流量、应用层与安全研判结果；报告按需生成',
  'report.refreshError': '刷新报告失败',
  'report.loadError': '加载分析报告失败',
  'report.retry': '重试',
  'report.empty': '暂无报告数据',
  'report.parsingNote': '文件正在解析，报告数据可能不完整；解析完成后会自动刷新。',
  'report.refresh': '刷新',
  'report.kpi.packets': '数据包',
  'report.kpi.bytes': '字节数',
  'report.kpi.duration': '时长',
  'report.kpi.alerts': '告警',
  'report.kpi.assets': '资产',
  'report.kpi.iocs': 'IoC',
  'report.kpi.credentials': '明文凭据',
  'report.kpi.files': '提取文件',
  'report.card.security': '安全态势',
  'report.card.assetsIocs': '资产风险与 IoC',
  'report.assetRanking': '资产风险榜',
  'report.iocList': 'IoC 指标',
  'report.card.traffic': '流量概览',
  'report.protocols': '协议分布',
  'report.hosts': '主机清单',
  'report.flows': '流（按字节数降序）',
  'report.card.application': '应用层摘要',
  'report.card.workflow': '案件与抑制规则',
  'report.cases': '案件',
  'report.suppressions': '抑制规则',
  'report.col.severity': '级别',
  'report.col.rule': '规则',
  'report.col.title': '标题',
  'report.col.status': '状态',
  'report.col.evidence': '证据包',
  'report.col.filter': '过滤器',
  'report.col.asset': '资产',
  'report.col.kind': '类型',
  'report.col.score': '分值',
  'report.col.level': '等级',
  'report.col.confidence': '置信度',
  'report.col.alerts': '告警数',
  'report.col.techniques': '技术',
  'report.col.indicator': '指标',
  'report.col.protocol': '协议',
  'report.col.hostname': '主机名',
  'report.col.os': 'OS 猜测',
  'report.col.transport': '传输',
  'report.col.service': '服务',
  'report.col.state': '状态',
  'report.col.caseAlerts': '关联告警数',
  'report.col.note': '备注',
  'report.col.entityValue': '实体值',
  'report.allEntities': '全部实体',
  'report.col.item': '项目',
  'report.col.count': '数量',
  'report.summary.dns': 'DNS 事务',
  'report.summary.http': 'HTTP 事务',
  'report.summary.tls': 'TLS 会话',
  'report.summary.certs': '证书',
  'report.summary.credentials': '明文凭据',
  'report.summary.files': '提取文件',
  'help.title': '使用帮助',
  'help.back': '← 返回列表',
  'help.quickStart': '快速开始',
  'help.step.upload': '在首页点击或拖拽上传 pcap / pcapng 文件，后台按批次解析并逐条写入数据库。',
  'help.step.open': '解析完成后点击“打开”进入工作区，可随时在顶部切换或上传其它抓包文件。',
  'help.step.navigate': '使用左侧导航浏览流量、应用层、安全研判、主机取证与分析报告等视图。',
  'help.step.report': '在“分析报告”页可预览汇总结果并导出 Markdown / HTML / JSON / CSV / PCAP / IoC。',
  'help.filtersTitle': '显示过滤器',
  'help.filtersHint': '支持字段比较（==、!=、>、<、>=、<=）、子串匹配（contains）、协议谓词以及 && / || / ! 组合；可点击数据包页的快捷 chips 快速填入。',
  'help.col.expression': '表达式',
  'help.col.description': '说明',
  'help.col.keys': '按键',
  'help.col.action': '作用',
  'help.col.ruleId': '规则 ID',
  'help.col.format': '格式',
  'help.col.entry': '导出入口',
  'help.col.method': '方法',
  'help.col.path': '路径',
  'help.col.view': '视图',
  'help.col.usage': '用途',
  'help.shortcutsTitle': '键盘快捷键',
  'help.viewsTitle': '工作区视图',
  'help.viewName.overview': '总览',
  'help.viewDesc.overview': 'KPI、协议占比、流量时间轴、TOP 会话与端点',
  'help.viewName.packets': '数据包',
  'help.viewDesc.packets': '显示过滤器、快捷 chips、时间范围、协议树与十六进制联动',
  'help.viewName.layers': '协议分层',
  'help.viewDesc.layers': '按父层/子层聚合的包数与字节数',
  'help.viewName.conversations': '会话 / 端点',
  'help.viewDesc.conversations': 'IP/TCP/UDP/以太网会话、端点与服务端口排行',
  'help.viewName.flows': '流分析',
  'help.viewDesc.flows': 'TCP/UDP 流状态、RTT、重传与 Follow Stream',
  'help.viewName.charts': '图表',
  'help.viewDesc.charts': '协议吞吐、包长分布、TCP 事件、TCP 标志与 TOP 服务',
  'help.viewName.topology': '拓扑',
  'help.viewDesc.topology': '主机与通信边的力导向图',
  'help.viewName.app': '应用层',
  'help.viewDesc.app': 'DNS 分析、HTTP 事务、TLS / 证书、明文凭据、提取的文件',
  'help.viewName.security': '态势研判',
  'help.viewDesc.security': '安全告警、资产风险榜、IoC、案件、抑制规则与审计日志',
  'help.viewName.hosts': '主机清单',
  'help.viewDesc.hosts': '主机、ARP 绑定与 DHCP 事件',
  'help.viewName.report': '分析报告',
  'help.viewDesc.report': '报告预览与 Markdown/HTML/JSON/CSV/PCAP/IoC 导出',
  'help.rulesTitle': '安全检测规则',
  'help.formatsTitle': '报告导出格式',
  'help.apiTitle': 'API 概览',
  'help.apiHint': '所有接口位于 /api/v1 下，返回 JSON 或对应文件格式（错误统一为 {"error":{"code":"...","message":"..."}}）。',
  'help.filter.tcp': '所有 TCP 数据包',
  'help.filter.ip': '源或目的 IP 为 10.0.0.1',
  'help.filter.port': '源或目的 TCP 端口为 443',
  'help.filter.http': 'HTTP 请求数据包',
  'help.filter.dns': 'DNS 查询名包含 example',
  'help.filter.tls': 'TLS SNI 等于 example.com',
  'help.filter.icmp': 'ICMP/ICMPv6 且涉及指定 IP',
  'help.shortcut.nav': '在数据包工作台中切换上一条 / 下一条数据包',
  'help.shortcut.apply': '在显示过滤器输入框中应用过滤表达式',
  'help.shortcut.esc': '关闭当前抽屉或弹层',
  'help.api.health': '服务健康检查',
  'help.api.captures': '列出捕获文件（分页/筛选）',
  'help.api.upload': '上传 pcap / pcapng 并排队解析',
  'help.api.packets': '查询数据包（结构化过滤 + 显示过滤器）',
  'help.api.security': '获取安全态势报告（告警/资产/IoC）',
  'help.api.report': '获取完整分析报告 JSON',
  'help.api.reportExport': '导出报告（markdown/html/json/csv/ioc/pcap）',
} as const;

export type MessageKey = keyof typeof zh;

const en: Record<MessageKey, string> = {
  'app.subtitle': 'pcap analysis platform',
  'captures.loadError': 'Failed to load captures',
  'captures.empty': 'No capture files uploaded yet',
  'captures.help': 'Help',
  'upload.title': 'Click or drag pcap / pcapng files here to upload',
  'upload.hint': 'Select multiple files; each uploads concurrently',
  'upload.footnote': 'Uploads are queued for background parsing; the list refreshes progress every second.',
  'upload.failed': 'Failed to upload {name}: {error}',
  'table.name': 'Name',
  'table.status': 'Status',
  'table.packets': 'Packets',
  'table.size': 'Size',
  'table.duration': 'Duration',
  'table.protocols': 'Protocols',
  'table.uploadedAt': 'Uploaded',
  'table.actions': 'Actions',
  'status.queued': 'Queued',
  'status.processing': 'Parsing',
  'status.failed': 'Failed',
  'status.failedTooltip': 'Parsing failed',
  'capture.deleteDisabled': 'Queued or parsing captures cannot be deleted',
  'capture.deleted': 'Deleted {name}',
  'capture.deleteFailed': 'Delete failed: {error}',
  'capture.delete': 'Delete',
  'capture.open': 'Open',
  'capture.deleteTitle': 'Delete capture',
  'capture.deleteConfirm': 'Delete {name}? This cannot be undone.',
  'common.cancel': 'Cancel',
  'lang.label': 'Language',
  'nav.section.overview': 'Overview',
  'nav.overview': 'Overview',
  'nav.section.traffic': 'Traffic',
  'nav.packets': 'Packets',
  'nav.layers': 'Protocol Layers',
  'nav.conversations': 'Conversations / Endpoints',
  'nav.flows': 'Flow Analysis',
  'nav.charts': 'Charts',
  'nav.topology': 'Topology',
  'nav.section.application': 'Application',
  'nav.dns': 'DNS Analysis',
  'nav.http': 'HTTP Transactions',
  'nav.tls': 'TLS / Certificates',
  'nav.credentials': 'Credentials',
  'nav.files': 'Extracted Files',
  'nav.section.security': 'Security',
  'nav.security': 'Security Posture',
  'nav.section.forensics': 'Forensics',
  'nav.hosts': 'Host Inventory',
  'nav.section.reports': 'Reports',
  'nav.report': 'Analysis Report',
  'workspace.back': '← Back to list',
  'workspace.help': 'Help',
  'workspace.loadError': 'Failed to load capture',
  'workspace.notFound': 'Capture not found',
  'workspace.backToList': 'Back to list',
  'workspace.peakThroughput': 'Peak throughput',
  'workspace.sparklineTitle': 'Throughput sparkline (peak bytes per time bucket)',
  'workspace.sparklineAria': 'Throughput sparkline',
  'workspace.switchFile': 'Switch file',
  'workspace.uploadNew': 'Upload new file',
  'workspace.uploaded': 'Uploaded {name}, opening',
  'workspace.uploadFailed': 'Failed to upload {name}: {error}',
  'workspace.listLoadFailed': 'Failed to load list',
  'workspace.listLoadFailedTitle': 'Failed to load capture list; switching is unavailable',
  'workspace.meta.format': 'Format / Link type: ',
  'workspace.meta.packets': 'Packets: ',
  'workspace.meta.bytes': 'Bytes: ',
  'workspace.meta.duration': 'Duration: ',
  'workspace.queued': 'Queued',
  'workspace.queuedHint': 'Waiting for background parsing',
  'workspace.processing': 'Parsing · {percent}% · {count} packets stored',
  'workspace.failed': 'Parsing failed',
  'workspace.unknownError': 'Unknown error',
  'workspace.activeNotice': 'The capture is being parsed; views refresh automatically as progress advances.',
  'common.packets': 'Packets',
  'common.bytes': 'Bytes',
  'common.share': 'Share',
  'common.retrans': 'Retransmission',
  'common.service': 'Service',
  'common.state': 'State',
  'common.transport': 'Transport',
  'common.endpointA': 'Endpoint A',
  'common.endpointB': 'Endpoint B',
  'common.operation': 'Actions',
  'common.startTime': 'Start time',
  'common.duration': 'Duration',
  'common.rate': 'Rate',
  'common.apply': 'Apply',
  'common.reset': 'Reset',
  'common.total': '{total} total',
  'overview.loadError': 'Failed to load statistics',
  'overview.waiting': 'Waiting for parsing…',
  'overview.kpi.packets': 'Packets',
  'overview.kpi.bytes': 'Bytes',
  'overview.kpi.duration': 'Duration',
  'overview.kpi.avgThroughput': 'Avg throughput',
  'overview.kpi.ipEndpoints': 'IP endpoints',
  'overview.kpi.protocols': 'Protocols',
  'overview.protocols.title': 'Protocol Composition',
  'overview.protocols.empty': 'No protocol data',
  'overview.mode.byBytes': 'By bytes',
  'overview.mode.byPackets': 'By packets',
  'overview.timeline.title': 'Traffic Timeline',
  'overview.timeline.empty': 'No timeline data',
  'overview.timeline.seriesPackets': 'Packets',
  'overview.timeline.seriesBytes': 'Bytes',
  'overview.conversations.title': 'Top Conversations',
  'overview.conversations.empty': 'No conversation data',
  'overview.endpoints.title': 'Top Endpoints',
  'overview.endpoints.total': ' ({count} addresses)',
  'overview.endpoints.empty': 'No endpoint data',
  'overview.endpoints.colAddress': 'Address',
  'overview.endpoints.colSplit': 'Sent / Received split (↑ sent / ↓ received)',
  'overview.endpoints.titleSplit': 'Sent / Received',
  'packets.loadError': 'Failed to load packets',
  'packets.detailError': 'Failed to load packet details',
  'packets.placeholder': 'Select a packet to view the protocol tree and hex bytes',
  'packets.filterPlaceholder': 'Display filter, e.g. tcp.port==443 && ip.addr==192.168.1.0/24',
  'packets.portError': 'Port must be an integer between 0 and 65535',
  'packets.filter.protocols': 'Protocols (multi-select)',
  'packets.filter.address': 'Address (exact match)',
  'packets.filter.port': 'Port (0-65535)',
  'packets.filter.keyword': 'Keyword',
  'packets.col.seq': 'No.',
  'packets.col.time': 'Time',
  'packets.col.src': 'Source',
  'packets.col.srcPort': 'Src Port',
  'packets.col.dst': 'Destination',
  'packets.col.dstPort': 'Dst Port',
  'packets.col.protocol': 'Protocol',
  'packets.col.length': 'Length',
  'packets.timeDisplay': 'Time display: ',
  'packets.relative': 'Relative time',
  'packets.absolute': 'Absolute time',
  'packets.kbdHint': '↑ ↓ keys move selection on the current page',
  'packets.export': 'Export results',
  'packets.exportCsv': 'Export CSV',
  'packets.exportPcap': 'Export PCAP',
  'packets.total': '{total} packets',
  'packets.chip.all': 'All',
  'packets.chip.tcp': 'TCP',
  'packets.chip.udp': 'UDP',
  'packets.chip.httpRequest': 'HTTP Request',
  'packets.chip.dns': 'DNS',
  'packets.chip.tlsHandshake': 'TLS Handshake',
  'packets.chip.synNoAck': 'SYN no ACK',
  'packets.chip.retrans': 'Retransmission',
  'packets.chip.rst': 'RST',
  'packets.chip.zeroWindow': 'Zero Window',
  'packets.chip.arp': 'ARP',
  'packets.chip.icmp': 'ICMP',
  'packets.chip.broadcast': 'Broadcast',
  'packets.chip.malformed': 'Malformed',
  'packets.chip.checksumBad': 'Bad checksum',
  'packets.chip.payloadPositive': 'Payload > 0',
  'packets.chip.ipv6': 'IPv6',
  'packets.chip.dhcp': 'DHCP',
  'packets.chip.plaintext': 'Plaintext ports',
  'packets.timeRange.title': 'Time range',
  'packets.timeRange.hint': 'Drag on the chart to select a time range · Double-click to clear',
  'packets.timeRange.earliest': 'Earliest',
  'packets.timeRange.latest': 'Latest',
  'packets.timeRange.clear': 'Clear range',
  'packets.timeRange.empty': 'No timeline data',
  'packets.timeRange.tooltip': 'Drag to select a time range, double-click to clear',
  'packets.timeRange.bucket': '{packets} packets / {bytes} bytes',
  'packets.tree.title': 'Protocol Tree',
  'packets.tree.expandAll': 'Expand all',
  'packets.tree.collapseAll': 'Collapse all',
  'packets.hex.title': 'Hex',
  'packets.hex.bytes': '{count} bytes',
  'packets.hex.empty': 'No raw bytes',
  'layers.title': 'Protocol Layers',
  'layers.loadError': 'Failed to load protocol layers',
  'layers.empty': 'No protocol hierarchy data (reparse old captures)',
  'layers.nodeCount': '{count} protocol nodes',
  'layers.col.layer': 'Protocol Layer',
  'layers.col.packets': 'Packets',
  'layers.col.packetShare': 'Packet Share',
  'layers.col.bytes': 'Bytes',
  'layers.col.byteShare': 'Byte Share',
  'layers.col.avgLength': 'Avg Length',
  'conversations.title': 'Conversations / Endpoints',
  'conversations.loadError': 'Failed to load',
  'conversations.empty': 'No conversation data',
  'conversations.endpointsEmpty': 'No endpoint data',
  'conversations.servicesEmpty': 'No service port data',
  'conversations.tab.ipv4': 'IPv4 Conversations',
  'conversations.tab.ipv6': 'IPv6 Conversations',
  'conversations.tab.tcp': 'TCP Conversations',
  'conversations.tab.udp': 'UDP Conversations',
  'conversations.tab.eth': 'Ethernet Conversations',
  'conversations.tab.endpoints4': 'IPv4 Endpoints',
  'conversations.tab.endpoints6': 'IPv6 Endpoints',
  'conversations.tab.ports': 'Service Ports',
  'conversations.col.ip': 'IP Address',
  'conversations.col.sentPackets': 'Sent Packets',
  'conversations.col.sentBytes': 'Sent Bytes',
  'conversations.col.receivedPackets': 'Received Packets',
  'conversations.col.receivedBytes': 'Received Bytes',
  'conversations.col.firstSeen': 'First Seen',
  'conversations.col.lastSeen': 'Last Seen',
  'conversations.col.port': 'Port',
  'flows.title': 'TCP/UDP Flows',
  'flows.subtitle': 'Flow state/RTT uses metadata from a single parse; click a row for packets, or "Follow stream" for reassembled payload',
  'flows.loadError': 'Failed to load flow analysis',
  'flows.empty': 'No flow data',
  'flows.kpi.total': 'Flows',
  'flows.kpi.tcp': 'TCP flows',
  'flows.kpi.udp': 'UDP flows',
  'flows.kpi.established': 'Established',
  'flows.kpi.retrans': 'Retransmissions',
  'flows.kpi.avgRtt': 'Avg RTT',
  'flows.tab.all': 'All',
  'flows.follow': 'Follow stream',
  'flows.followTitle': 'Follow stream {a} ↔ {b}',
  'flows.streamLoadError': 'Failed to load stream',
  'flows.streamEmpty': 'No stream payload data',
  'flows.truncated': 'Stream exceeds 2 MiB and was truncated',
  'flows.tab.both': 'Both',
  'flows.tab.aToB': 'A → B',
  'flows.tab.bToA': 'B → A',
  'flows.noPayload': '(no payload)',
  'flows.noTextPayload': 'No text payload',
  'charts.loadError': 'Failed to load charts',
  'charts.series.packets': 'Packets',
  'charts.series.bytes': 'Bytes',
  'charts.event.retrans': 'Retransmission',
  'charts.event.dupAck': 'Duplicate ACK',
  'charts.event.zeroWindow': 'Zero Window',
  'charts.event.gap': 'Gap',
  'charts.protocol.title': 'Protocol Throughput',
  'charts.protocol.empty': 'No protocol throughput data',
  'charts.protocol.bytes': 'Bytes',
  'charts.protocol.packets': 'Packets',
  'charts.protocol.logScale': 'Log scale',
  'charts.length.title': 'Packet Length Distribution',
  'charts.length.empty': 'No packet length data',
  'charts.events.title': 'TCP Events',
  'charts.events.empty': 'No TCP events',
  'charts.flags.title': 'TCP Flag Distribution',
  'charts.flags.empty': 'No TCP flag data',
  'charts.services.title': 'Top Service Ports',
  'charts.services.empty': 'No service port data',
  'charts.footnote': 'Charts cover the whole capture; packet lengths are in bytes and services aggregate by transport/port ({packets} packets total, largest bucket {maxBytes}).',
  'topology.kind.internal': 'Internal',
  'topology.kind.external': 'External',
  'topology.kind.multicast': 'Multicast',
  'topology.kind.loopback': 'Loopback',
  'topology.loadError': 'Failed to load topology',
  'topology.empty': 'No topology data',
  'topology.title': 'Topology Graph',
  'topology.nodes': '{count} nodes',
  'topology.hint': 'Node size shows traffic, edges show host-pair traffic; drag to adjust layout, double-click a node to view its packets.',
  'topology.showing': 'Showing {shown} / {total} hosts, {edges} edges',
  'topology.topOnly': ' (top hosts by traffic)',
  'security.severity.critical': 'Critical',
  'security.severity.high': 'High',
  'security.severity.medium': 'Medium',
  'security.severity.low': 'Low',
  'security.severity.info': 'Info',
  'security.category.recon': 'Reconnaissance',
  'security.category.credential': 'Credential Access',
  'security.category.c2': 'Command and Control',
  'security.category.tls': 'Transport Security',
  'security.category.file': 'File Transfer',
  'security.category.exfiltration': 'Data Exfiltration',
  'security.killchain.reconnaissance': 'Reconnaissance',
  'security.killchain.delivery': 'Delivery',
  'security.killchain.credential-access': 'Credential Access',
  'security.killchain.command-and-control': 'Command and Control',
  'security.killchain.exfiltration': 'Exfiltration',
  'security.killchain.defense-evasion': 'Defense Evasion',
  'security.triage.pending': 'Pending',
  'security.triage.investigating': 'Investigating',
  'security.triage.confirmed': 'Confirmed',
  'security.triage.dismissed': 'Dismissed',
  'security.triage.escalated': 'Escalated',
  'security.rule.port_scan': 'Port Scan Suspicion',
  'security.rule.suspicious_port': 'Suspicious Port Traffic',
  'security.rule.arp_spoof': 'ARP Spoofing Suspicion',
  'security.rule.cleartext_credentials': 'Cleartext Credentials',
  'security.rule.dns_tunnel': 'DNS Tunneling Suspicion',
  'security.rule.dga_domain': 'Suspected DGA Domain',
  'security.rule.weak_tls': 'Weak TLS Version',
  'security.rule.suspicious_cert': 'Suspicious TLS Certificate',
  'security.rule.suspicious_file': 'Suspicious File Transfer',
  'security.rule.icmp_sweep': 'ICMP Sweep Suspicion',
  'security.rule.weak_cipher': 'Weak TLS Cipher Suite',
  'security.rule.large_transfer': 'Large Data Transfer Suspicion',
  'security.entity.ip': 'IP',
  'security.entity.domain': 'Domain',
  'security.entity.mac': 'MAC',
  'security.entity.hash': 'Hash',
  'security.entity.file': 'File',
  'security.entity.other': 'Other',
  'security.audit.triage': 'Triage Updated',
  'security.audit.suppression.create': 'Suppression Added',
  'security.audit.suppression.delete': 'Suppression Deleted',
  'security.audit.case.create': 'Case Created',
  'security.audit.case.delete': 'Case Deleted',
  'security.allSeverities': 'All severities',
  'security.allCategories': 'All categories',
  'report.format.markdown.label': 'Export Markdown',
  'report.format.markdown.description': 'Readable text report for tickets or notes',
  'report.format.html.label': 'Export HTML',
  'report.format.html.description': 'Self-contained offline HTML report, ready to print or save as PDF',
  'report.format.json.label': 'Export JSON',
  'report.format.json.description': 'Complete structured analysis data for external systems',
  'report.format.csv.label': 'Export CSV',
  'report.format.csv.description': 'Security findings CSV, one alert per row',
  'report.format.pcap.label': 'Export PCAP',
  'report.format.pcap.description': 'All raw packets of the capture (classic pcap)',
  'report.format.ioc.label': 'Export IoC',
  'report.format.ioc.description': 'IoC indicator list (tab-separated text)',
  'hosts.dhcp.discover': 'Discover',
  'hosts.dhcp.offer': 'Offer',
  'hosts.dhcp.request': 'Request',
  'hosts.dhcp.ack': 'Ack',
  'hosts.dhcp.nak': 'Nak',
  'hosts.dhcp.release': 'Release',
  'hosts.dhcp.decline': 'Decline',
  'hosts.dhcp.inform': 'Inform',
  'hosts.title': 'Host Inventory & Forensics',
  'hosts.subtitle': 'Based on parsed host, ARP and DHCP facts; click a row to view packets; host list loads up to the first 500 hosts',
  'hosts.kpi.total': 'Total hosts',
  'hosts.kpi.named': 'Named hosts',
  'hosts.kpi.vendor': 'Hosts with vendor MAC',
  'hosts.kpi.arp': 'ARP bindings',
  'hosts.kpi.dhcp': 'DHCP events',
  'hosts.tab.hosts': 'Hosts',
  'hosts.tab.arp': 'ARP Bindings',
  'hosts.tab.dhcp': 'DHCP Events',
  'hosts.col.hostname': 'Hostname',
  'hosts.col.os': 'OS',
  'hosts.col.macs': 'MAC / Vendor',
  'hosts.col.packets': 'Packets',
  'hosts.col.bytes': 'Bytes',
  'hosts.col.ports': 'Ports',
  'hosts.col.first': 'First Seen',
  'hosts.col.last': 'Last Seen',
  'hosts.col.vendor': 'Vendor',
  'hosts.col.seq': 'No.',
  'hosts.col.time': 'Time',
  'hosts.col.kind': 'Type',
  'hosts.col.allocatedIp': 'Assigned IP',
  'hosts.error.load': 'Failed to load host data',
  'hosts.error.hosts': 'Failed to load host inventory',
  'hosts.error.arp': 'Failed to load ARP bindings',
  'hosts.error.dhcp': 'Failed to load DHCP events',
  'hosts.empty.hosts': 'No host data',
  'hosts.empty.filtered': 'No matching hosts',
  'hosts.empty.arp': 'No ARP binding data',
  'hosts.empty.dhcp': 'No DHCP event data',
  'hosts.search.placeholder': 'Search by IP, hostname, OS, vendor, MAC or port',
  'hosts.filter.total': '{count} filtered',
  'report.title': 'Analysis Report',
  'report.subtitle': 'Summarize traffic, application-layer and security posture results for this capture; generated on demand',
  'report.refreshError': 'Failed to refresh report',
  'report.loadError': 'Failed to load analysis report',
  'report.retry': 'Retry',
  'report.empty': 'No report data',
  'report.parsingNote': 'The capture is being parsed; report data may be incomplete and refreshes automatically when parsing finishes.',
  'report.refresh': 'Refresh',
  'report.kpi.packets': 'Packets',
  'report.kpi.bytes': 'Bytes',
  'report.kpi.duration': 'Duration',
  'report.kpi.alerts': 'Alerts',
  'report.kpi.assets': 'Assets',
  'report.kpi.iocs': 'IoCs',
  'report.kpi.credentials': 'Credentials',
  'report.kpi.files': 'Extracted Files',
  'report.card.security': 'Security Posture',
  'report.card.assetsIocs': 'Assets & IoCs',
  'report.assetRanking': 'Asset Risk Ranking',
  'report.iocList': 'IoC Indicators',
  'report.card.traffic': 'Traffic Overview',
  'report.protocols': 'Protocol Distribution',
  'report.hosts': 'Host Inventory',
  'report.flows': 'Flows (by bytes desc)',
  'report.card.application': 'Application Summary',
  'report.card.workflow': 'Cases & Suppressions',
  'report.cases': 'Cases',
  'report.suppressions': 'Suppression Rules',
  'report.col.severity': 'Severity',
  'report.col.rule': 'Rule',
  'report.col.title': 'Title',
  'report.col.status': 'Status',
  'report.col.evidence': 'Evidence Packet',
  'report.col.filter': 'Filter',
  'report.col.asset': 'Asset',
  'report.col.kind': 'Type',
  'report.col.score': 'Score',
  'report.col.level': 'Level',
  'report.col.confidence': 'Confidence',
  'report.col.alerts': 'Alerts',
  'report.col.techniques': 'Techniques',
  'report.col.indicator': 'Indicator',
  'report.col.protocol': 'Protocol',
  'report.col.hostname': 'Hostname',
  'report.col.os': 'OS Guess',
  'report.col.transport': 'Transport',
  'report.col.service': 'Service',
  'report.col.state': 'State',
  'report.col.caseAlerts': 'Linked Alerts',
  'report.col.note': 'Note',
  'report.col.entityValue': 'Entity Value',
  'report.allEntities': 'All entities',
  'report.col.item': 'Item',
  'report.col.count': 'Count',
  'report.summary.dns': 'DNS Transactions',
  'report.summary.http': 'HTTP Transactions',
  'report.summary.tls': 'TLS Sessions',
  'report.summary.certs': 'Certificates',
  'report.summary.credentials': 'Credentials',
  'report.summary.files': 'Extracted Files',
  'help.title': 'Help',
  'help.back': '← Back to list',
  'help.quickStart': 'Quick Start',
  'help.step.upload': 'Click or drag pcap / pcapng files on the home page; the backend parses them in batches and stores each packet in the database.',
  'help.step.open': 'Once parsing finishes click "Open" to enter the workspace; you can switch or upload other captures from the top bar at any time.',
  'help.step.navigate': 'Use the left navigation to browse traffic, application, security, host forensics and analysis report views.',
  'help.step.report': 'Preview the summary and export Markdown / HTML / JSON / CSV / PCAP / IoC on the Analysis Report page.',
  'help.filtersTitle': 'Display Filters',
  'help.filtersHint': 'Supports field comparisons (==, !=, >, <, >=, <=), substring matching (contains), protocol predicates and && / || / ! combinations; quick chips on the Packets page fill common filters.',
  'help.col.expression': 'Expression',
  'help.col.description': 'Description',
  'help.col.keys': 'Keys',
  'help.col.action': 'Action',
  'help.col.ruleId': 'Rule ID',
  'help.col.format': 'Format',
  'help.col.entry': 'Export entry',
  'help.col.method': 'Method',
  'help.col.path': 'Path',
  'help.col.view': 'View',
  'help.col.usage': 'Purpose',
  'help.shortcutsTitle': 'Keyboard Shortcuts',
  'help.viewsTitle': 'Workspace Views',
  'help.viewName.overview': 'Overview',
  'help.viewDesc.overview': 'KPIs, protocol share, traffic timeline, top conversations and endpoints',
  'help.viewName.packets': 'Packets',
  'help.viewDesc.packets': 'Display filters, quick chips, time range, protocol tree and hex linkage',
  'help.viewName.layers': 'Protocol Layers',
  'help.viewDesc.layers': 'Packet and byte counts aggregated by parent/child layer',
  'help.viewName.conversations': 'Conversations / Endpoints',
  'help.viewDesc.conversations': 'IP/TCP/UDP/Ethernet conversations, endpoints and service port ranking',
  'help.viewName.flows': 'Flow Analysis',
  'help.viewDesc.flows': 'TCP/UDP flow state, RTT, retransmissions and Follow Stream',
  'help.viewName.charts': 'Charts',
  'help.viewDesc.charts': 'Protocol throughput, packet lengths, TCP events, TCP flags and top services',
  'help.viewName.topology': 'Topology',
  'help.viewDesc.topology': 'Force-directed graph of hosts and communication edges',
  'help.viewName.app': 'Application',
  'help.viewDesc.app': 'DNS analysis, HTTP transactions, TLS / certificates, credentials, extracted files',
  'help.viewName.security': 'Security Posture',
  'help.viewDesc.security': 'Security alerts, asset ranking, IoCs, cases, suppressions and audit log',
  'help.viewName.hosts': 'Host Inventory',
  'help.viewDesc.hosts': 'Hosts, ARP bindings and DHCP events',
  'help.viewName.report': 'Analysis Report',
  'help.viewDesc.report': 'Report preview and Markdown/HTML/JSON/CSV/PCAP/IoC exports',
  'help.rulesTitle': 'Security Detection Rules',
  'help.formatsTitle': 'Report Export Formats',
  'help.apiTitle': 'API Overview',
  'help.apiHint': 'All endpoints live under /api/v1 and return JSON or a file download (errors use {"error":{"code":"...","message":"..."}}).',
  'help.filter.tcp': 'All TCP packets',
  'help.filter.ip': 'Source or destination IP is 10.0.0.1',
  'help.filter.port': 'Source or destination TCP port is 443',
  'help.filter.http': 'HTTP request packets',
  'help.filter.dns': 'DNS query name contains example',
  'help.filter.tls': 'TLS SNI equals example.com',
  'help.filter.icmp': 'ICMP/ICMPv6 involving the given IP',
  'help.shortcut.nav': 'Move to the previous / next packet in the packet workbench',
  'help.shortcut.apply': 'Apply the display filter from the filter input',
  'help.shortcut.esc': 'Close the current drawer or popup',
  'help.api.health': 'Service health check',
  'help.api.captures': 'List captures (paged / filtered)',
  'help.api.upload': 'Upload pcap / pcapng and queue for parsing',
  'help.api.packets': 'Query packets (structured filters + display filter)',
  'help.api.security': 'Get the security posture report (alerts/assets/IoCs)',
  'help.api.report': 'Get the full analysis report JSON',
  'help.api.reportExport': 'Export the report (markdown/html/json/csv/ioc/pcap)',
};

export const messages: Record<Lang, Record<MessageKey, string>> = { zh, en };

export function normalizeLang(value: string | null | undefined): Lang {
  return value?.toLowerCase() === 'en' ? 'en' : 'zh';
}

export function loadLang(storage?: Pick<Storage, 'getItem'> | null): Lang {
  if (!storage) return 'zh';
  try {
    return normalizeLang(storage.getItem(LANG_STORAGE_KEY));
  } catch {
    return 'zh';
  }
}

export function persistLang(lang: Lang, storage?: Pick<Storage, 'setItem'> | null): void {
  if (!storage) return;
  try {
    storage.setItem(LANG_STORAGE_KEY, lang);
  } catch {
    return;
  }
}

export function translate(lang: Lang, key: MessageKey, vars?: Record<string, string | number>): string {
  const template = messages[lang]?.[key] ?? messages.zh[key] ?? key;
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) => {
    const value = vars[name];
    return value === undefined ? match : String(value);
  });
}
```

`web/src/lib/security.ts`（完整文件）：

```ts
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
];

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
  return order.map((value) => ({ value, label: translate(lang, keys[value]) }));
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
```

`web/src/lib/report.ts`（完整文件）：

```ts
import type { ReportFormat } from '../api/report';
import { translate } from '../i18n/messages';
import type { Lang, MessageKey } from '../i18n/messages';

export interface ReportFormatOption {
  format: ReportFormat;
  label: string;
  description: string;
}

const REPORT_FORMAT_DEFS: Array<{ format: ReportFormat; labelKey: MessageKey; descriptionKey: MessageKey }> = [
  {
    format: 'markdown',
    labelKey: 'report.format.markdown.label',
    descriptionKey: 'report.format.markdown.description',
  },
  { format: 'html', labelKey: 'report.format.html.label', descriptionKey: 'report.format.html.description' },
  { format: 'json', labelKey: 'report.format.json.label', descriptionKey: 'report.format.json.description' },
  { format: 'csv', labelKey: 'report.format.csv.label', descriptionKey: 'report.format.csv.description' },
  { format: 'pcap', labelKey: 'report.format.pcap.label', descriptionKey: 'report.format.pcap.description' },
  { format: 'ioc', labelKey: 'report.format.ioc.label', descriptionKey: 'report.format.ioc.description' },
];

export function reportFormats(lang: Lang = 'zh'): ReportFormatOption[] {
  return REPORT_FORMAT_DEFS.map((item) => ({
    format: item.format,
    label: translate(lang, item.labelKey),
    description: translate(lang, item.descriptionKey),
  }));
}

export const REPORT_FORMATS: ReportFormatOption[] = reportFormats('zh');

export function reportFormatLabel(format: ReportFormat, lang: Lang = 'zh'): string {
  const item = REPORT_FORMAT_DEFS.find((entry) => entry.format === format);
  return item ? translate(lang, item.labelKey) : format;
}
```

`web/src/lib/hosts.ts`（完整文件）：

```ts
import type { ARPPair, DHCPEvent, HostStat } from '../api/types';
import { translate } from '../i18n/messages';
import type { Lang, MessageKey } from '../i18n/messages';

export function hostFilter(host: HostStat): string {
  return `ip.addr==${host.ip}`;
}

export function arpFilter(pair: ARPPair): string {
  return `ip.addr==${pair.ip} && eth.addr==${pair.mac}`;
}

export function dhcpFilter(event: DHCPEvent): string {
  return `dhcp && eth.addr==${event.mac}`;
}

export function filterHosts(hosts: HostStat[], query: string): HostStat[] {
  const terms = query
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  if (terms.length === 0) return hosts;
  return hosts.filter((host) => {
    const parts = [host.ip, host.hostname, host.os_guess];
    for (const item of host.macs) parts.push(item.mac, item.vendor);
    for (const port of host.ports) parts.push(`${port.transport}/${port.port}`);
    const haystack = parts.join(' ').toLowerCase();
    return terms.every((term) => haystack.includes(term));
  });
}

const DHCP_KIND_KEYS: Record<string, MessageKey> = {
  Discover: 'hosts.dhcp.discover',
  Offer: 'hosts.dhcp.offer',
  Request: 'hosts.dhcp.request',
  Ack: 'hosts.dhcp.ack',
  Nak: 'hosts.dhcp.nak',
  Release: 'hosts.dhcp.release',
  Decline: 'hosts.dhcp.decline',
  Inform: 'hosts.dhcp.inform',
};

export function dhcpKindLabel(kind: string, lang: Lang = 'zh'): string {
  if (!kind) return '—';
  return Object.hasOwn(DHCP_KIND_KEYS, kind) ? translate(lang, DHCP_KIND_KEYS[kind]) : kind;
}
```

`web/src/lib/help.ts`（完整文件）：

```ts
import { translate } from '../i18n/messages';
import type { Lang, MessageKey } from '../i18n/messages';

export interface HelpFilterExample {
  expression: string;
  description: string;
}

export interface HelpShortcut {
  keys: string;
  description: string;
}

export interface HelpAPIEndpoint {
  method: string;
  path: string;
  description: string;
}

const HELP_FILTER_DEFS: Array<{ expression: string; descriptionKey: MessageKey }> = [
  { expression: 'tcp', descriptionKey: 'help.filter.tcp' },
  { expression: 'ip.addr==10.0.0.1', descriptionKey: 'help.filter.ip' },
  { expression: 'tcp.port==443', descriptionKey: 'help.filter.port' },
  { expression: 'http.request', descriptionKey: 'help.filter.http' },
  { expression: 'dns.qry.name contains example', descriptionKey: 'help.filter.dns' },
  { expression: 'tls.sni == example.com', descriptionKey: 'help.filter.tls' },
  { expression: '(icmp || icmpv6) && ip.addr==10.0.0.1', descriptionKey: 'help.filter.icmp' },
];

const HELP_SHORTCUT_DEFS: Array<{ keys: string; descriptionKey: MessageKey }> = [
  { keys: '↑ / ↓', descriptionKey: 'help.shortcut.nav' },
  { keys: 'Enter', descriptionKey: 'help.shortcut.apply' },
  { keys: 'Esc', descriptionKey: 'help.shortcut.esc' },
];

const HELP_API_DEFS: Array<{ method: string; path: string; descriptionKey: MessageKey }> = [
  { method: 'GET', path: '/api/v1/health', descriptionKey: 'help.api.health' },
  { method: 'GET', path: '/api/v1/captures', descriptionKey: 'help.api.captures' },
  { method: 'POST', path: '/api/v1/captures', descriptionKey: 'help.api.upload' },
  { method: 'GET', path: '/api/v1/captures/{id}/packets', descriptionKey: 'help.api.packets' },
  { method: 'GET', path: '/api/v1/captures/{id}/security', descriptionKey: 'help.api.security' },
  { method: 'GET', path: '/api/v1/captures/{id}/report', descriptionKey: 'help.api.report' },
  {
    method: 'GET',
    path: '/api/v1/captures/{id}/report/export?format=markdown',
    descriptionKey: 'help.api.reportExport',
  },
];

export function helpFilterExamples(lang: Lang = 'zh'): HelpFilterExample[] {
  return HELP_FILTER_DEFS.map((item) => ({
    expression: item.expression,
    description: translate(lang, item.descriptionKey),
  }));
}

export function helpShortcuts(lang: Lang = 'zh'): HelpShortcut[] {
  return HELP_SHORTCUT_DEFS.map((item) => ({
    keys: item.keys,
    description: translate(lang, item.descriptionKey),
  }));
}

export function helpApiEndpoints(lang: Lang = 'zh'): HelpAPIEndpoint[] {
  return HELP_API_DEFS.map((item) => ({
    method: item.method,
    path: item.path,
    description: translate(lang, item.descriptionKey),
  }));
}

export const HELP_FILTER_EXAMPLES = helpFilterExamples('zh');
export const HELP_SHORTCUTS = helpShortcuts('zh');
export const HELP_API_ENDPOINTS = helpApiEndpoints('zh');
```

- [ ] **Step 4: 运行检查确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build`

Expected: PASS（TypeScript 无错误；Vitest 24 个文件 95 个测试通过；构建成功）。

- [ ] **Step 5: 提交**

```bash
git add web/src/i18n/messages.ts web/src/i18n/messages.test.ts web/src/lib/security.ts web/src/lib/security.test.ts web/src/lib/securityWorkflow.test.ts web/src/lib/securityCase.test.ts web/src/lib/report.ts web/src/lib/report.test.ts web/src/lib/hosts.ts web/src/lib/hosts.test.ts web/src/lib/help.ts web/src/lib/help.test.ts
git commit -m "feat: add localized labels for security, report, hosts and help"
```

---

### Task 2: 主机清单页面翻译

**Files:**
- Modify: `web/src/pages/workspace/Hosts/index.tsx`

**Interfaces:**
- Consumes: 任务 1 的 `hosts.*` 键、`dhcpKindLabel(kind, lang)`、既有 `formatTableTotal(total, total, lang)` 与 `useI18n`。
- Produces: 主机清单页双语渲染（默认中文逐字不变）。

按完整文件替换 `Hosts/index.tsx`，接入 `t`/`lang` 并保持查询键、过滤表达式与行点击逻辑不变。

- [ ] **Step 1: 实现主机清单页面本地化**

`web/src/pages/workspace/Hosts/index.tsx`（完整文件）：

```tsx
import { useState } from 'react';
import { Alert, Card, Empty, Input, Spin, Table, Tabs, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { getHostARP, getHostDHCP, getHosts } from '../../../api/hosts';
import { isActiveStatus } from '../../../api/hooks';
import type { ARPPair, Capture, DHCPEvent, HostStat } from '../../../api/types';
import { formatBytes, formatCount } from '../../../lib/format';
import { arpFilter, dhcpFilter, dhcpKindLabel, filterHosts, hostFilter } from '../../../lib/hosts';
import { formatLocalDateTime } from '../../../lib/time';
import { formatTableTotal } from '../../../lib/traffic';
import { useI18n } from '../../../i18n';

const DHCP_KIND_COLORS: Record<string, string> = {
  Discover: 'processing',
  Offer: 'default',
  Request: 'processing',
  Ack: 'success',
  Nak: 'error',
  Release: 'default',
  Decline: 'warning',
  Inform: 'default',
};

function EmptyState({ error, message }: { error?: unknown; message: string }) {
  const { t } = useI18n();
  if (error) {
    return <Alert type="error" showIcon message={t('hosts.error.load')} description={errorMessage(error)} />;
  }
  return <Empty description={message} />;
}

export default function Hosts() {
  const capture = useOutletContext<Capture>();
  const { t, lang } = useI18n();
  const navigate = useNavigate();
  const [tab, setTab] = useState('hosts');
  const [search, setSearch] = useState('');
  const polling = isActiveStatus(capture.status) ? 1000 : false;

  const hostsQuery = useQuery({
    queryKey: ['hosts', capture.id],
    queryFn: () => getHosts(capture.id, 500),
    refetchInterval: polling,
  });
  const arpQuery = useQuery({
    queryKey: ['hosts', 'arp', capture.id],
    queryFn: () => getHostARP(capture.id),
    refetchInterval: polling,
  });
  const dhcpQuery = useQuery({
    queryKey: ['hosts', 'dhcp', capture.id],
    queryFn: () => getHostDHCP(capture.id),
    refetchInterval: polling,
  });

  const openPackets = (filter: string) => {
    navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter }).toString()}`);
  };

  const hostItems = hostsQuery.data?.items ?? [];
  const arpItems = arpQuery.data?.items ?? [];
  const dhcpItems = dhcpQuery.data?.items ?? [];
  const filteredHosts = filterHosts(hostItems, search);
  const namedHosts = hostItems.filter((host) => host.hostname !== '').length;
  const vendorHosts = hostItems.filter((host) => host.macs.some((item) => item.vendor !== '')).length;

  const hostColumns: TableProps<HostStat>['columns'] = [
    { title: 'IP', key: 'ip', width: 150, render: (_, host) => <span className="mono">{host.ip}</span> },
    { title: t('hosts.col.hostname'), key: 'hostname', width: 160, ellipsis: true, render: (_, host) => <span className="mono" title={host.hostname}>{host.hostname || '—'}</span> },
    { title: t('hosts.col.os'), key: 'os', width: 190, ellipsis: true, render: (_, host) => <span title={host.os_guess}>{host.os_guess || '—'}</span> },
    {
      title: t('hosts.col.macs'),
      key: 'macs',
      width: 280,
      ellipsis: true,
      render: (_, host) => {
        const text = host.macs
          .map((item) => (item.vendor ? `${item.mac} (${item.vendor})` : item.mac))
          .join(', ');
        return <span className="mono" title={text}>{text || '—'}</span>;
      },
    },
    { title: 'TTL', key: 'ttl', width: 70, align: 'right', render: (_, host) => <span className="mono">{host.ttl || '—'}</span> },
    { title: t('hosts.col.packets'), key: 'packets', width: 90, align: 'right', render: (_, host) => <span className="mono">{formatCount(host.packets)}</span> },
    { title: t('hosts.col.bytes'), key: 'bytes', width: 100, align: 'right', render: (_, host) => <span className="mono">{formatBytes(host.bytes)}</span> },
    {
      title: t('hosts.col.ports'),
      key: 'ports',
      width: 200,
      ellipsis: true,
      render: (_, host) => {
        const text = host.ports.map((port) => `${port.transport}/${port.port}`).join(', ');
        return <span className="mono" title={text}>{text || '—'}</span>;
      },
    },
    { title: t('hosts.col.first'), key: 'first', width: 165, render: (_, host) => <span className="mono">{host.first_ts ? formatLocalDateTime(host.first_ts) : '—'}</span> },
    { title: t('hosts.col.last'), key: 'last', width: 165, render: (_, host) => <span className="mono">{host.last_ts ? formatLocalDateTime(host.last_ts) : '—'}</span> },
  ];

  const arpColumns: TableProps<ARPPair>['columns'] = [
    { title: 'IP', key: 'ip', width: 150, render: (_, pair) => <span className="mono">{pair.ip}</span> },
    { title: 'MAC', key: 'mac', width: 170, render: (_, pair) => <span className="mono">{pair.mac}</span> },
    { title: t('hosts.col.vendor'), key: 'vendor', ellipsis: true, render: (_, pair) => <span title={pair.vendor}>{pair.vendor || '—'}</span> },
    { title: t('hosts.col.packets'), key: 'packets', width: 90, align: 'right', render: (_, pair) => <span className="mono">{formatCount(pair.packets)}</span> },
    { title: t('hosts.col.first'), key: 'first', width: 165, render: (_, pair) => <span className="mono">{pair.first_ts ? formatLocalDateTime(pair.first_ts) : '—'}</span> },
    { title: t('hosts.col.last'), key: 'last', width: 165, render: (_, pair) => <span className="mono">{pair.last_ts ? formatLocalDateTime(pair.last_ts) : '—'}</span> },
  ];

  const dhcpColumns: TableProps<DHCPEvent>['columns'] = [
    { title: t('hosts.col.seq'), key: 'seq', width: 80, align: 'right', render: (_, event) => <span className="mono">{event.seq}</span> },
    { title: t('hosts.col.time'), key: 'time', width: 165, render: (_, event) => <span className="mono">{event.timestamp ? formatLocalDateTime(event.timestamp) : '—'}</span> },
    {
      title: t('hosts.col.kind'),
      key: 'kind',
      width: 100,
      render: (_, event) => (
        <Tag color={DHCP_KIND_COLORS[event.kind] ?? 'default'} style={{ marginInlineEnd: 0 }} title={event.kind}>
          {dhcpKindLabel(event.kind, lang)}
        </Tag>
      ),
    },
    { title: 'MAC', key: 'mac', width: 170, render: (_, event) => <span className="mono">{event.mac || '—'}</span> },
    { title: t('hosts.col.hostname'), key: 'hostname', width: 160, ellipsis: true, render: (_, event) => <span className="mono" title={event.hostname}>{event.hostname || '—'}</span> },
    { title: t('hosts.col.allocatedIp'), key: 'ip', width: 140, render: (_, event) => <span className="mono">{event.ip || '—'}</span> },
    { title: t('hosts.col.vendor'), key: 'vendor', ellipsis: true, render: (_, event) => <span title={event.vendor}>{event.vendor || '—'}</span> },
  ];

  const hostsBody = (() => {
    if (hostsQuery.isPending && !hostsQuery.data) {
      return <div style={{ textAlign: 'center', padding: 48 }}><Spin /></div>;
    }
    if (hostsQuery.isError && !hostsQuery.data) {
      return <EmptyState error={hostsQuery.error} message={t('hosts.empty.hosts')} />;
    }
    if (!hostsQuery.data) return <Empty description={t('hosts.empty.hosts')} />;
    const total = hostsQuery.data.total;
    return (
      <>
        {hostsQuery.isError && (
          <Alert type="error" showIcon message={t('hosts.error.hosts')} description={errorMessage(hostsQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Input
          allowClear
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          placeholder={t('hosts.search.placeholder')}
          style={{ maxWidth: 420, marginBottom: 12 }}
        />
        {filteredHosts.length === 0 ? (
          <Empty description={search.trim() ? t('hosts.empty.filtered') : t('hosts.empty.hosts')} />
        ) : (
          <Table<HostStat>
            rowKey={(host) => host.ip}
            size="small"
            className="packet-table"
            columns={hostColumns}
            dataSource={filteredHosts}
            loading={hostsQuery.isFetching}
            onRow={(host) => ({ onClick: () => openPackets(hostFilter(host)), style: { cursor: 'pointer' } })}
            pagination={{
              defaultPageSize: 50,
              showSizeChanger: true,
              pageSizeOptions: ['50', '100', '200'],
              showTotal: (shown) => (search.trim() ? t('hosts.filter.total', { count: formatCount(shown) }) : formatTableTotal(total, total, lang)),
            }}
            scroll={{ x: 1400 }}
          />
        )}
      </>
    );
  })();

  const arpBody = (() => {
    if (arpQuery.isPending && !arpQuery.data) {
      return <div style={{ textAlign: 'center', padding: 48 }}><Spin /></div>;
    }
    if (arpQuery.isError && !arpQuery.data) {
      return <Alert type="error" showIcon message={t('hosts.error.arp')} description={errorMessage(arpQuery.error)} />;
    }
    if (arpItems.length === 0) return <Empty description={t('hosts.empty.arp')} />;
    return (
      <>
        {arpQuery.isError && (
          <Alert type="error" showIcon message={t('hosts.error.arp')} description={errorMessage(arpQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Table<ARPPair>
          rowKey={(pair) => `${pair.ip}-${pair.mac}`}
          size="small"
          className="packet-table"
          columns={arpColumns}
          dataSource={arpItems}
          loading={arpQuery.isFetching}
          onRow={(pair) => ({ onClick: () => openPackets(arpFilter(pair)), style: { cursor: 'pointer' } })}
          pagination={{
            defaultPageSize: 50,
            showSizeChanger: true,
            pageSizeOptions: ['50', '100', '200'],
            showTotal: (total) => formatTableTotal(total, total, lang),
          }}
          scroll={{ x: 900 }}
        />
      </>
    );
  })();

  const dhcpBody = (() => {
    if (dhcpQuery.isPending && !dhcpQuery.data) {
      return <div style={{ textAlign: 'center', padding: 48 }}><Spin /></div>;
    }
    if (dhcpQuery.isError && !dhcpQuery.data) {
      return <Alert type="error" showIcon message={t('hosts.error.dhcp')} description={errorMessage(dhcpQuery.error)} />;
    }
    if (dhcpItems.length === 0) return <Empty description={t('hosts.empty.dhcp')} />;
    return (
      <>
        {dhcpQuery.isError && (
          <Alert type="error" showIcon message={t('hosts.error.dhcp')} description={errorMessage(dhcpQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Table<DHCPEvent>
          rowKey={(event) => event.seq}
          size="small"
          className="packet-table"
          columns={dhcpColumns}
          dataSource={dhcpItems}
          loading={dhcpQuery.isFetching}
          onRow={(event) => ({ onClick: () => openPackets(dhcpFilter(event)), style: { cursor: 'pointer' } })}
          pagination={{
            defaultPageSize: 50,
            showSizeChanger: true,
            pageSizeOptions: ['50', '100', '200'],
            showTotal: (total) => formatTableTotal(total, total, lang),
          }}
          scroll={{ x: 1000 }}
        />
      </>
    );
  })();

  return (
    <Card
      title={t('hosts.title')}
      extra={<span className="page-subtitle">{t('hosts.subtitle')}</span>}
    >
      <div className="kpi-grid">
        <div className="kpi-card"><div className="kpi-label">{t('hosts.kpi.total')}</div><div className="kpi-value mono">{formatCount(hostsQuery.data?.total ?? 0)}</div></div>
        <div className="kpi-card"><div className="kpi-label">{t('hosts.kpi.named')}</div><div className="kpi-value mono">{formatCount(namedHosts)}</div></div>
        <div className="kpi-card"><div className="kpi-label">{t('hosts.kpi.vendor')}</div><div className="kpi-value mono">{formatCount(vendorHosts)}</div></div>
        <div className="kpi-card"><div className="kpi-label">{t('hosts.kpi.arp')}</div><div className="kpi-value mono">{formatCount(arpItems.length)}</div></div>
        <div className="kpi-card"><div className="kpi-label">{t('hosts.kpi.dhcp')}</div><div className="kpi-value mono">{formatCount(dhcpItems.length)}</div></div>
      </div>
      <Tabs
        activeKey={tab}
        onChange={setTab}
        items={[
          { key: 'hosts', label: t('hosts.tab.hosts'), children: hostsBody },
          { key: 'arp', label: t('hosts.tab.arp'), children: arpBody },
          { key: 'dhcp', label: t('hosts.tab.dhcp'), children: dhcpBody },
        ]}
      />
    </Card>
  );
}
```

- [ ] **Step 2: 运行检查确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build`

Expected: PASS（TypeScript 无错误；Vitest 24 个文件 95 个测试通过；构建成功）。

- [ ] **Step 3: 提交**

```bash
git add web/src/pages/workspace/Hosts/index.tsx
git commit -m "feat: localize host inventory page"
```

---

### Task 3: 分析报告页面翻译

**Files:**
- Modify: `web/src/pages/workspace/Report/index.tsx`

**Interfaces:**
- Consumes: 任务 1 的 `report.*` 键、`reportFormats(lang)`、带 `lang` 的安全标签函数；既有导出 URL/查询键与卡片结构。
- Produces: 分析报告页双语渲染（默认中文逐字不变）。

按完整文件替换 `Report/index.tsx`，接入 `t`/`lang` 并将安全标签/导出格式切换为本地化调用。

- [ ] **Step 1: 实现分析报告页面本地化**

`web/src/pages/workspace/Report/index.tsx`（完整文件）：

```tsx
import { Alert, Button, Card, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import { getCaptureReport, reportExportURL } from '../../../api/report';
import type {
  AssetRisk,
  Capture,
  Case,
  Flow,
  HostStat,
  IoC,
  ProtocolStat,
  SecurityAlert,
  Suppression,
} from '../../../api/types';
import { formatBytes, formatCount, formatDuration } from '../../../lib/format';
import { reportFormats } from '../../../lib/report';
import { useI18n } from '../../../i18n';
import {
  entityKindLabel,
  ruleLabel,
  severityColor,
  severityLabel,
  triageStatusColor,
  triageStatusLabel,
} from '../../../lib/security';

interface SummaryRow {
  key: string;
  label: string;
  value: string;
}

export default function Report() {
  const capture = useOutletContext<Capture>();
  const { t, lang } = useI18n();
  const query = useQuery({
    queryKey: ['report', capture.id],
    queryFn: () => getCaptureReport(capture.id),
  });
  const data = query.data;

  const alertColumns: TableProps<SecurityAlert>['columns'] = [
    {
      title: t('report.col.severity'),
      key: 'severity',
      width: 80,
      render: (_, alert) => <Tag color={severityColor(alert.severity)}>{severityLabel(alert.severity, lang)}</Tag>,
    },
    { title: t('report.col.rule'), key: 'rule', width: 150, render: (_, alert) => ruleLabel(alert.rule_id, lang) },
    { title: t('report.col.title'), key: 'title', ellipsis: true, render: (_, alert) => alert.title },
    {
      title: t('report.col.status'),
      key: 'status',
      width: 90,
      render: (_, alert) => (
        <Tag color={triageStatusColor(alert.status)}>{triageStatusLabel(alert.status, lang)}</Tag>
      ),
    },
    { title: 'ATT&CK', key: 'technique', width: 120, render: (_, alert) => alert.technique || '—' },
    {
      title: t('report.col.evidence'),
      key: 'evidence',
      width: 80,
      align: 'right',
      render: (_, alert) => <span className="mono">{alert.evidence_seq}</span>,
    },
    {
      title: t('report.col.filter'),
      key: 'filter',
      width: 240,
      ellipsis: true,
      render: (_, alert) => <span className="mono">{alert.filter || '—'}</span>,
    },
  ];

  const assetColumns: TableProps<AssetRisk>['columns'] = [
    { title: t('report.col.asset'), key: 'asset', render: (_, item) => <span className="mono">{item.asset}</span> },
    { title: t('report.col.kind'), key: 'kind', width: 80, render: (_, item) => entityKindLabel(item.kind, lang) },
    { title: t('report.col.score'), key: 'score', width: 80, align: 'right', render: (_, item) => <span className="mono">{item.score}</span> },
    {
      title: t('report.col.level'),
      key: 'level',
      width: 90,
      render: (_, item) => <Tag color={severityColor(item.level)}>{severityLabel(item.level, lang)}</Tag>,
    },
    {
      title: t('report.col.confidence'),
      key: 'confidence',
      width: 90,
      render: (_, item) => <span className="mono">{item.confidence}%</span>,
    },
    { title: t('report.col.alerts'), key: 'alerts', width: 80, align: 'right', render: (_, item) => <span className="mono">{item.alerts}</span> },
    { title: t('report.col.techniques'), key: 'techniques', render: (_, item) => item.techniques.join(', ') || '—' },
  ];

  const iocColumns: TableProps<IoC>['columns'] = [
    { title: t('report.col.indicator'), key: 'value', render: (_, item) => <span className="mono">{item.value}</span> },
    { title: t('report.col.kind'), key: 'kind', width: 80, render: (_, item) => entityKindLabel(item.kind, lang) },
    { title: t('report.col.score'), key: 'score', width: 80, align: 'right', render: (_, item) => <span className="mono">{item.score}</span> },
    {
      title: t('report.col.level'),
      key: 'level',
      width: 90,
      render: (_, item) => <Tag color={severityColor(item.level)}>{severityLabel(item.level, lang)}</Tag>,
    },
    {
      title: t('report.col.confidence'),
      key: 'confidence',
      width: 90,
      render: (_, item) => <span className="mono">{item.confidence}%</span>,
    },
    { title: t('report.col.alerts'), key: 'alerts', width: 80, align: 'right', render: (_, item) => <span className="mono">{item.alerts}</span> },
    { title: t('report.col.techniques'), key: 'techniques', render: (_, item) => item.techniques.join(', ') || '—' },
  ];

  const protocolColumns: TableProps<ProtocolStat>['columns'] = [
    { title: t('report.col.protocol'), key: 'name', render: (_, item) => item.name },
    { title: t('common.packets'), key: 'packets', align: 'right', render: (_, item) => <span className="mono">{formatCount(item.packets)}</span> },
    { title: t('common.bytes'), key: 'bytes', align: 'right', render: (_, item) => <span className="mono">{formatBytes(item.bytes)}</span> },
  ];

  const hostColumns: TableProps<HostStat>['columns'] = [
    { title: 'IP', key: 'ip', render: (_, host) => <span className="mono">{host.ip}</span> },
    { title: t('report.col.hostname'), key: 'hostname', render: (_, host) => host.hostname || '—' },
    { title: t('report.col.os'), key: 'os', render: (_, host) => host.os_guess || '—' },
    { title: t('common.packets'), key: 'packets', align: 'right', render: (_, host) => <span className="mono">{formatCount(host.packets)}</span> },
    { title: t('common.bytes'), key: 'bytes', align: 'right', render: (_, host) => <span className="mono">{formatBytes(host.bytes)}</span> },
  ];

  const flowColumns: TableProps<Flow>['columns'] = [
    { title: t('report.col.transport'), key: 'transport', width: 70, render: (_, flow) => flow.transport },
    {
      title: 'A',
      key: 'a',
      render: (_, flow) => <span className="mono">{flow.a_ip}:{flow.a_port}</span>,
    },
    {
      title: 'B',
      key: 'b',
      render: (_, flow) => <span className="mono">{flow.b_ip}:{flow.b_port}</span>,
    },
    { title: t('report.col.service'), key: 'service', width: 90, render: (_, flow) => flow.service || '—' },
    { title: t('report.col.state'), key: 'state', width: 120, render: (_, flow) => flow.state || '—' },
    { title: t('common.packets'), key: 'packets', width: 90, align: 'right', render: (_, flow) => <span className="mono">{formatCount(flow.packets)}</span> },
    { title: t('common.bytes'), key: 'bytes', width: 110, align: 'right', render: (_, flow) => <span className="mono">{formatBytes(flow.bytes)}</span> },
  ];

  const caseColumns: TableProps<Case>['columns'] = [
    { title: 'ID', key: 'id', width: 70, render: (_, item) => <span className="mono">{item.id}</span> },
    { title: t('report.col.title'), key: 'title', render: (_, item) => item.title },
    {
      title: t('report.col.caseAlerts'),
      key: 'alerts',
      width: 110,
      align: 'right',
      render: (_, item) => <span className="mono">{item.alert_ids.length}</span>,
    },
    { title: t('report.col.note'), key: 'note', ellipsis: true, render: (_, item) => item.note || '—' },
  ];

  const suppressionColumns: TableProps<Suppression>['columns'] = [
    { title: 'ID', key: 'id', width: 70, render: (_, item) => <span className="mono">{item.id}</span> },
    { title: t('report.col.rule'), key: 'rule', render: (_, item) => ruleLabel(item.rule_id, lang) },
    { title: t('report.col.entityValue'), key: 'value', render: (_, item) => item.value || t('report.allEntities') },
    { title: t('report.col.note'), key: 'note', ellipsis: true, render: (_, item) => item.note || '—' },
  ];

  const summaryColumns: TableProps<SummaryRow>['columns'] = [
    { title: t('report.col.item'), dataIndex: 'label', key: 'label' },
    { title: t('report.col.count'), dataIndex: 'value', key: 'value', align: 'right', render: (value: string) => <span className="mono">{value}</span> },
  ];

  const staleErrorAlert = query.isError && data && (
    <Alert
      type="error"
      showIcon
      message={t('report.refreshError')}
      description={errorMessage(query.error)}
      style={{ marginBottom: 12 }}
    />
  );

  let body;
  if (query.isPending && !data) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (query.isError && !data) {
    body = (
      <Alert
        type="error"
        showIcon
        message={t('report.loadError')}
        description={errorMessage(query.error)}
        action={
          <Button size="small" onClick={() => query.refetch()}>
            {t('report.retry')}
          </Button>
        }
      />
    );
  } else if (!data) {
    body = <Alert type="warning" showIcon message={t('report.empty')} />;
  } else {
    const summaryRows: SummaryRow[] = [
      { key: 'dns', label: t('report.summary.dns'), value: formatCount(data.dns.total) },
      { key: 'http', label: t('report.summary.http'), value: formatCount(data.http.total) },
      { key: 'tls', label: t('report.summary.tls'), value: formatCount(data.tls.total) },
      { key: 'certs', label: t('report.summary.certs'), value: formatCount(data.certificates.total) },
      { key: 'credentials', label: t('report.summary.credentials'), value: formatCount(data.credentials.total) },
      { key: 'files', label: t('report.summary.files'), value: formatCount(data.files.total) },
    ];
    body = (
      <>
        {staleErrorAlert}
        {isActiveStatus(capture.status) && (
          <Alert
            type="info"
            showIcon
            message={t('report.parsingNote')}
            style={{ marginBottom: 12 }}
          />
        )}
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 16 }}>
          {reportFormats(lang).map((item) => (
            <Button key={item.format} href={reportExportURL(capture.id, item.format)} title={item.description}>
              {item.label}
            </Button>
          ))}
          <Button onClick={() => query.refetch()} loading={query.isFetching}>
            {t('report.refresh')}
          </Button>
        </div>
        <div className="kpi-grid">
          <div className="kpi-card">
            <div className="kpi-label">{t('report.kpi.packets')}</div>
            <div className="kpi-value mono">{formatCount(data.capture.packet_count)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">{t('report.kpi.bytes')}</div>
            <div className="kpi-value mono">{formatBytes(data.capture.total_bytes)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">{t('report.kpi.duration')}</div>
            <div className="kpi-value mono">{formatDuration(data.capture.duration_s)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">{t('report.kpi.alerts')}</div>
            <div className="kpi-value mono">{formatCount(data.security.summary.total)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">{t('report.kpi.assets')}</div>
            <div className="kpi-value mono">{formatCount(data.security.summary.assets)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">{t('report.kpi.iocs')}</div>
            <div className="kpi-value mono">{formatCount(data.security.summary.iocs)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">{t('report.kpi.credentials')}</div>
            <div className="kpi-value mono">{formatCount(data.credentials.total)}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">{t('report.kpi.files')}</div>
            <div className="kpi-value mono">{formatCount(data.files.total)}</div>
          </div>
        </div>
        <Card size="small" title={t('report.card.security')} style={{ marginBottom: 12 }}>
          <Table<SecurityAlert>
            rowKey={(alert) => alert.id}
            size="small"
            className="packet-table"
            columns={alertColumns}
            dataSource={data.security.items}
            scroll={{ x: 1000 }}
            pagination={{
              pageSize: 20,
              showSizeChanger: false,
              showTotal: (total) => t('common.total', { total: formatCount(total) }),
            }}
          />
        </Card>
        <Card size="small" title={t('report.card.assetsIocs')} style={{ marginBottom: 12 }}>
          <div className="page-subtitle" style={{ marginBottom: 8 }}>
            {t('report.assetRanking')}
          </div>
          <Table<AssetRisk>
            rowKey={(item) => `${item.kind}:${item.asset}`}
            size="small"
            className="packet-table"
            columns={assetColumns}
            dataSource={data.security.assets}
            scroll={{ x: 900 }}
            pagination={{
              pageSize: 10,
              showSizeChanger: false,
              showTotal: (total) => t('common.total', { total: formatCount(total) }),
            }}
          />
          <div className="page-subtitle" style={{ margin: '16px 0 8px' }}>
            {t('report.iocList')}
          </div>
          <Table<IoC>
            rowKey={(item) => `${item.kind}:${item.value}`}
            size="small"
            className="packet-table"
            columns={iocColumns}
            dataSource={data.security.iocs}
            scroll={{ x: 900 }}
            pagination={{
              pageSize: 10,
              showSizeChanger: false,
              showTotal: (total) => t('common.total', { total: formatCount(total) }),
            }}
          />
        </Card>
        <Card size="small" title={t('report.card.traffic')} style={{ marginBottom: 12 }}>
          <div className="page-subtitle" style={{ marginBottom: 8 }}>
            {t('report.protocols')}
          </div>
          <Table<ProtocolStat>
            rowKey={(item) => item.name}
            size="small"
            className="packet-table"
            columns={protocolColumns}
            dataSource={data.protocols}
            pagination={false}
            scroll={{ x: 600 }}
          />
          <div className="page-subtitle" style={{ margin: '16px 0 8px' }}>
            {t('report.hosts')}
          </div>
          <Table<HostStat>
            rowKey={(item) => item.ip}
            size="small"
            className="packet-table"
            columns={hostColumns}
            dataSource={data.hosts.items}
            pagination={false}
            scroll={{ x: 800 }}
          />
          <div className="page-subtitle" style={{ margin: '16px 0 8px' }}>
            {t('report.flows')}
          </div>
          <Table<Flow>
            rowKey={(item) => `${item.transport}:${item.a_ip}:${item.a_port}:${item.b_ip}:${item.b_port}`}
            size="small"
            className="packet-table"
            columns={flowColumns}
            dataSource={data.flows.items}
            pagination={false}
            scroll={{ x: 900 }}
          />
        </Card>
        <Card size="small" title={t('report.card.application')} style={{ marginBottom: 12 }}>
          <Table<SummaryRow>
            rowKey={(item) => item.key}
            size="small"
            columns={summaryColumns}
            dataSource={summaryRows}
            pagination={false}
          />
        </Card>
        <Card size="small" title={t('report.card.workflow')}>
          <div className="page-subtitle" style={{ marginBottom: 8 }}>
            {t('report.cases')}
          </div>
          <Table<Case>
            rowKey={(item) => item.id}
            size="small"
            className="packet-table"
            columns={caseColumns}
            dataSource={data.cases}
            pagination={false}
            scroll={{ x: 600 }}
          />
          <div className="page-subtitle" style={{ margin: '16px 0 8px' }}>
            {t('report.suppressions')}
          </div>
          <Table<Suppression>
            rowKey={(item) => item.id}
            size="small"
            className="packet-table"
            columns={suppressionColumns}
            dataSource={data.suppressions}
            pagination={false}
            scroll={{ x: 600 }}
          />
        </Card>
      </>
    );
  }

  return (
    <Card
      title={t('report.title')}
      extra={<span className="page-subtitle">{t('report.subtitle')}</span>}
    >
      {body}
    </Card>
  );
}
```

- [ ] **Step 2: 运行检查确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build`

Expected: PASS（TypeScript 无错误；Vitest 24 个文件 95 个测试通过；构建成功）。

- [ ] **Step 3: 提交**

```bash
git add web/src/pages/workspace/Report/index.tsx
git commit -m "feat: localize analysis report page"
```

---

### Task 4: 帮助页面翻译与第 14 个 Playwright 验收

**Files:**
- Modify: `web/src/pages/HelpPage/index.tsx`
- Test: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: 任务 1 的 `help.*` 键与 `helpFilterExamples(lang)`/`helpShortcuts(lang)`/`helpApiEndpoints(lang)`/`securityRuleOptions(lang)`/`reportFormats(lang)`、`LanguageSwitch`、`useI18n`；任务 2/3 已翻译的 Hosts/Report。
- Produces: 帮助页双语渲染与页头语言切换；第 14 个 Playwright 用例。

先写失败验收测试并确认 RED（帮助页仍是中文），再实现帮助页本地化。

- [ ] **Step 1: 写失败验收测试**

`web/e2e/acceptance.spec.ts`（完整文件）：

```ts
import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { buildCredsPcap, buildDemoPcap, buildExtendedPcap, buildFlowsPcap, buildHostsPcap, buildSecurityPcap, buildTLSPcap } from './fixtures';

test('upload, browse, link tree and hex, and delete a capture', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'acapa' })).toBeVisible();

  await page.locator('input[type="file"]').setInputFiles({
    name: 'not-a-capture.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('this is not a pcap file'),
  });
  await expect(page.locator('.ant-message')).toContainText('not-a-capture.txt');
  await expect(page.locator('.ant-message')).toContainText('失败');

  await page.locator('input[type="file"]').setInputFiles({
    name: 'demo.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildDemoPcap(105),
  });

  const row = page.locator('tr', { hasText: 'demo.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('105', { timeout: 15_000 });
  await expect(row).toContainText('DNS');

  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);
  await expect(page.getByText('TOP 会话')).toBeVisible();
  await expect(page.getByText('TOP 端点')).toBeVisible();
  await expect(page.locator('canvas')).toHaveCount(2);
  await expect(page.locator('.donut-legend')).toContainText('HTTP');

  await page.locator('.workspace-view-switch').getByText('数据包', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/packets$/);
  const rows = page.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(100);
  await expect(page.getByText('共 105 个包')).toBeVisible();

  await page.locator('.ant-pagination-next button').click();
  await expect(page).toHaveURL(/page=2/);
  await expect(rows).toHaveCount(5);

  await page.locator('.filter-bar .ant-select').click();
  await page.locator('.ant-select-item-option', { hasText: 'DNS' }).click();
  await page.keyboard.press('Escape');
  await page.getByRole('button', { name: '应用' }).click();
  await expect(page).toHaveURL(/protocols=DNS/);
  await expect(rows).toHaveCount(35);
  await expect(page.getByText('共 35 个包')).toBeVisible();

  await page.reload();
  await expect(rows).toHaveCount(35);
  await expect(page.getByText('共 35 个包')).toBeVisible();

  await page.getByRole('button', { name: '重置' }).click();
  await expect(rows).toHaveCount(100);
  await expect(page.getByText('共 105 个包')).toBeVisible();

  // Quick chips and the Wireshark-style display filter drive the same URL state.
  await page.getByRole('button', { name: 'TCP', exact: true }).click();
  await expect.poll(() => new URL(page.url()).searchParams.get('filter')).toBe('tcp');
  await expect(page.getByText('共 70 个包')).toBeVisible();
  await expect(rows).toHaveCount(70);

  await page.getByRole('button', { name: 'HTTP 请求', exact: true }).click();
  await expect.poll(() => new URL(page.url()).searchParams.get('filter')).toBe('http.request');
  await expect(page.getByText('共 35 个包')).toBeVisible();
  await expect(rows).toHaveCount(35);

  await page.getByRole('button', { name: '全部', exact: true }).click();
  await expect(page.getByText('共 105 个包')).toBeVisible();

  const filterInput = page.getByPlaceholder('显示过滤器，例如 tcp.port==443 && ip.addr==192.168.1.0/24');
  await filterInput.fill('tcp.port==8080');
  await filterInput.press('Enter');
  await expect.poll(() => new URL(page.url()).searchParams.get('filter')).toBe('tcp.port==8080');
  await expect(page.getByText('共 35 个包')).toBeVisible();
  await expect(rows).toHaveCount(35);

  await page.getByRole('button', { name: '重置' }).click();
  await expect(page.getByText('共 105 个包')).toBeVisible();

  // Clicking a column header sorts on the server; the tie-breaker keeps paging stable.
  await page.getByRole('columnheader', { name: /长度/ }).click();
  await expect(page).toHaveURL(/sort=length/);
  await expect(rows.first().locator('td').nth(7)).toHaveText('60');
  await page.getByRole('columnheader', { name: /长度/ }).click();
  await expect(page).toHaveURL(/order=desc/);
  await expect.poll(async () => Number(await rows.first().locator('td').nth(7).textContent())).toBeGreaterThan(
    Number(await rows.last().locator('td').nth(7).textContent()),
  );

  await page.getByRole('button', { name: '重置' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/packets$/);
  await expect(rows).toHaveCount(100);

  // Exports use the current filters in capture sequence order.
  await page.getByRole('button', { name: 'TCP', exact: true }).click();
  await expect(page.getByText('共 70 个包')).toBeVisible();
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    (async () => {
      await page.getByRole('button', { name: '导出结果' }).click();
      await page.getByText('导出 CSV', { exact: true }).click();
    })(),
  ]);
  expect(download.suggestedFilename()).toMatch(/^capture-\d+-packets\.csv$/);
  const csvText = await readFile((await download.path()) as string, 'utf8');
  expect(csvText).toContain('seq,time,src,src_port,dst,dst_port,protocol,length,info');
  expect(csvText.trim().split('\n')).toHaveLength(71);

  const [pcapDownload] = await Promise.all([
    page.waitForEvent('download'),
    (async () => {
      await page.getByRole('button', { name: '导出结果' }).click();
      await page.getByText('导出 PCAP', { exact: true }).click();
    })(),
  ]);
  expect(pcapDownload.suggestedFilename()).toMatch(/^capture-\d+-packets\.pcap$/);
  const pcapBytes = await readFile((await pcapDownload.path()) as string);
  expect(pcapBytes.length).toBeGreaterThan(24);

  await page.getByRole('button', { name: '重置' }).click();
  await expect(rows).toHaveCount(100);
  await expect(page.getByText('共 105 个包')).toBeVisible();

  await expect(rows.first().locator('td').nth(1)).toHaveText(/^0\.000000$/);
  await rows.first().click();
  await expect(page).toHaveURL(/packet=\d+/);
  const treePanel = page.locator('.tree-panel');
  const hexPanel = page.locator('.hex-panel');
  await expect(treePanel.locator('.tree-row').first()).toBeVisible();
  await expect(hexPanel.locator('.hex-byte').first()).toBeVisible();

  await page.locator('.table-toolbar').getByText('绝对时间', { exact: true }).click();
  await expect(rows.first().locator('td').nth(1)).toHaveText(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{6}$/);

  const ethernetRow = treePanel.locator('.tree-row', { hasText: 'Ethernet II:' }).first();
  await ethernetRow.hover();
  await expect.poll(async () => hexPanel.locator('.hex-byte.highlighted').count()).toBe(14);

  await treePanel.locator('.tree-row', { hasText: 'Destination:' }).first().click();
  await expect.poll(async () => hexPanel.locator('.hex-byte.highlighted').count()).toBe(6);
  await expect(treePanel.locator('.tree-row.selected')).toContainText('Destination:');

  await treePanel.locator('.tree-row', { hasText: 'Source:' }).first().click();
  await expect(treePanel.locator('.tree-row.selected')).toContainText('Source:');

  await hexPanel.locator('[data-hex-byte="0"]').click();
  await expect(treePanel.locator('.tree-row.selected')).toContainText('Destination:');

  await page.keyboard.press('ArrowDown');
  await expect(page).toHaveURL(/packet=2(?:&|$)/);

  // Traffic overview pages: hierarchy, conversations/endpoints, charts, topology.
  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('协议分层', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/layers$/);
  await expect(page.locator('.ant-card-head-title', { hasText: '协议分层' })).toBeVisible();
  const layerRows = page.locator('.packet-table tbody tr.ant-table-row');
  await expect(layerRows.first()).toBeVisible();
  await expect(page.locator('.packet-table')).toContainText('http');

  await nav.getByText('会话 / 端点', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/conversations$/);
  const convRows = page.locator('.packet-table tbody tr.ant-table-row');
  await expect(convRows).toHaveCount(3);
  await expect(page.locator('.packet-table')).toContainText('10.0.0.1');
  await convRows.first().click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 35 个包')).toBeVisible();

  await nav.getByText('会话 / 端点', { exact: true }).click();
  await page.getByRole('tab', { name: 'TCP 会话' }).click();
  await expect(convRows.first()).toBeVisible();
  await page.getByRole('tab', { name: 'IPv4 端点' }).click();
  await expect(page.locator('.packet-table')).toContainText('10.0.0.1');
  await page.getByRole('tab', { name: '服务端口' }).click();
  await expect(page.locator('.packet-table')).toContainText('http');

  await nav.getByText('图表', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/charts$/);
  for (const title of ['协议吞吐', '包长分布', 'TCP 事件', 'TCP 标志分布', 'TOP 服务端口']) {
    await expect(page.locator('.ant-card-head-title', { hasText: title })).toBeVisible();
  }
  await expect(page.locator('canvas')).toHaveCount(5, { timeout: 10_000 });
  await page.getByRole('button', { name: '对数坐标', exact: true }).click();
  await expect(page.locator('canvas')).toHaveCount(5, { timeout: 10_000 });
  await expect(page.locator('.ant-alert-error')).toHaveCount(0);
  await page.getByRole('button', { name: '对数坐标', exact: true }).click();
  await expect(page.locator('canvas')).toHaveCount(5, { timeout: 10_000 });

  await nav.getByText('拓扑', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/topology$/);
  await expect(page.locator('.topology-legend')).toContainText('内网');
  await expect(page.getByText(/显示主机/)).toBeVisible();
  await expect(page.locator('canvas')).toHaveCount(1, { timeout: 10_000 });

  // Application-layer views: DNS transactions and HTTP transactions.
  await nav.getByText('DNS 分析', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/dns$/);
  await expect(page.locator('.ant-card-head-title', { hasText: 'DNS 分析' })).toBeVisible();
  const appRows = page.locator('.packet-table tbody tr.ant-table-row');
  await expect(page.getByText('共 35 条')).toBeVisible();
  await expect(appRows).toHaveCount(35);
  await expect(page.locator('.packet-table')).toContainText('example.com');
  await appRows.first().click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 35 个包')).toBeVisible();

  await nav.getByText('HTTP 事务', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/http$/);
  await expect(page.locator('.ant-card-head-title', { hasText: 'HTTP 事务' })).toBeVisible();
  await expect(page.getByText('共 35 条')).toBeVisible();
  await expect(appRows).toHaveCount(35);
  await expect(page.locator('.packet-table')).toContainText('GET');
  await appRows.first().click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 1 个包')).toBeVisible();

  await nav.getByText('数据包', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/packets$/);
  await expect(page.getByText('共 105 个包')).toBeVisible();
  const brush = page.locator('.time-range-brush');
  await expect(brush).toBeVisible();
  const box = await brush.boundingBox();
  expect(box).not.toBeNull();
  if (!box) throw new Error('time range brush has no bounding box');
  await page.mouse.move(box.x + box.width * 0.2, box.y + box.height / 2);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width * 0.45, box.y + box.height / 2, { steps: 5 });
  await page.mouse.up();
  await expect.poll(() => new URL(page.url()).searchParams.get('from')).not.toBeNull();
  await expect.poll(() => new URL(page.url()).searchParams.get('to')).not.toBeNull();
  await expect(page.getByText('共 105 个包')).toHaveCount(0);
  const totalText = await page.locator('.ant-pagination-total-text').textContent();
  const filteredTotal = Number((totalText ?? '').replace(/[^0-9]/g, ''));
  expect(filteredTotal).toBeGreaterThan(0);
  expect(filteredTotal).toBeLessThan(105);
  await brush.dblclick();
  await expect.poll(() => new URL(page.url()).searchParams.get('from')).toBeNull();
  await expect.poll(() => new URL(page.url()).searchParams.get('to')).toBeNull();
  await expect(page.getByText('共 105 个包')).toBeVisible();

  await page.getByRole('link', { name: '← 返回列表' }).click();
  await expect(page).toHaveURL(/\/$/);
  const listRow = page.locator('tr', { hasText: 'demo.pcap' });
  await listRow.getByRole('button', { name: '删除' }).click();
  await page.locator('.ant-popconfirm').getByRole('button', { name: '删除' }).click();
  await expect(listRow).toHaveCount(0);
  await expect(page.getByText('还没有上传任何抓包文件')).toBeVisible();
});

test('TLS analysis and certificate download', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'tls.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildTLSPcap(),
  });
  const row = page.locator('tr', { hasText: 'tls.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('2', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('TLS / 证书', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/tls$/);
  const tlsCard = page.locator('.ant-card', { hasText: 'TLS 分析' });
  await expect(tlsCard.locator('.ant-card-head-title', { hasText: 'TLS 分析' })).toBeVisible();
  await expect(tlsCard.locator('.kpi-grid')).toContainText('匹配握手');
  await expect(tlsCard.locator('.packet-table tbody tr.ant-table-row')).toHaveCount(1);
  await expect(tlsCard.locator('.packet-table')).toContainText('example.com');
  await expect(tlsCard.locator('.packet-table')).toContainText('TLS 1.3');
  await expect(tlsCard.locator('.packet-table')).toContainText('0x1302');
  await expect(tlsCard.locator('.packet-table')).toContainText('h2');
  await expect(tlsCard.locator('.packet-table')).toContainText('匹配');

  const certCard = page.locator('.ant-card', { hasText: '证书' }).filter({ has: page.locator('.ant-card-head-title', { hasText: '证书' }) });
  await expect(certCard.locator('.packet-table tbody tr.ant-table-row')).toHaveCount(1);
  await expect(certCard.locator('.packet-table')).toContainText('example.com');
  await expect(certCard.locator('.packet-table')).toContainText('ECDSA');
  await expect(certCard.locator('.packet-table')).toContainText('自签');

  const [download] = await Promise.all([
    page.waitForEvent('download'),
    certCard.getByRole('link', { name: '下载' }).click(),
  ]);
  expect(download.suggestedFilename()).toMatch(/^capture-\d+-cert-[0-9a-f]{64}\.der$/);
  const bytes = await readFile((await download.path()) as string);
  expect(bytes.length).toBeGreaterThan(200);

  await tlsCard.locator('.packet-table tbody tr.ant-table-row').click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 2 个包')).toBeVisible();

  await nav.getByText('TLS / 证书', { exact: true }).click();
  await expect(tlsCard.locator('.packet-table tbody tr.ant-table-row')).toHaveCount(1);
});

test('extract plaintext credentials and files', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'creds.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildCredsPcap(),
  });
  const row = page.locator('tr', { hasText: 'creds.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('4', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('明文凭据', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/credentials$/);
  const credCard = page.locator('.ant-card', { hasText: '明文凭据' });
  await expect(credCard.locator('.ant-card-head-title', { hasText: '明文凭据' })).toBeVisible();
  await expect(credCard.locator('.kpi-grid')).toContainText('凭据总数');
  await expect(credCard.locator('.kpi-grid')).toContainText('含密码');
  await expect(credCard.locator('.kpi-grid')).toContainText('含令牌');
  const credRows = credCard.locator('.packet-table tbody tr.ant-table-row');
  await expect(credRows).toHaveCount(6);
  await expect(page.getByText('共 6 条')).toBeVisible();
  await expect(credCard.locator('.packet-table')).toContainText('HTTP Bearer');
  await expect(credCard.locator('.packet-table')).toContainText('tok-123');
  await expect(credCard.locator('.packet-table')).toContainText('HTTP 表单');
  await expect(credCard.locator('.packet-table')).toContainText('alice');
  await expect(credCard.locator('.packet-table')).toContainText('secret');
  await expect(credCard.locator('.packet-table')).toContainText('HTTP Set-Cookie');
  await expect(credCard.locator('.packet-table')).toContainText('FTP');
  await expect(credCard.locator('.packet-table')).toContainText('bob');
  await expect(credCard.locator('.packet-table')).toContainText('hunter2');

  // Response credentials orient client/server by direction: Set-Cookie packet is server -> client.
  const setCookieRow = credRows.filter({ hasText: 'HTTP Set-Cookie' });
  await expect(setCookieRow.locator('td').nth(2)).toContainText('10.0.0.1:40000');
  await expect(setCookieRow.locator('td').nth(3)).toContainText('10.0.0.2:80');

  await credRows.first().click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 2 个包')).toBeVisible();

  await nav.getByText('明文凭据', { exact: true }).click();
  await expect(credCard.locator('.packet-table tbody tr.ant-table-row')).toHaveCount(6);
  await credRows.filter({ hasText: 'FTP' }).click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 1 个包')).toBeVisible();

  await nav.getByText('明文凭据', { exact: true }).click();
  await expect(credCard.locator('.packet-table tbody tr.ant-table-row')).toHaveCount(6);
  await nav.getByText('提取的文件', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/app\/files$/);
  const fileCard = page.locator('.ant-card', { hasText: '提取的文件' });
  await expect(fileCard.locator('.ant-card-head-title', { hasText: '提取的文件' })).toBeVisible();
  await expect(fileCard.locator('.packet-table tbody tr.ant-table-row')).toHaveCount(1);
  await expect(page.getByText('共 1 条')).toBeVisible();
  await expect(fileCard.locator('.packet-table')).toContainText('secret.txt');
  await expect(fileCard.locator('.packet-table')).toContainText('text/plain');
  await expect(fileCard.locator('.packet-table')).toContainText('11 B');
  await expect(fileCard.locator('.packet-table')).toContainText('text/plain; charset=utf-8');

  const [download] = await Promise.all([
    page.waitForEvent('download'),
    fileCard.getByRole('link', { name: '下载' }).click(),
  ]);
  expect(download.suggestedFilename()).toMatch(/^capture-\d+-file-[0-9a-f]{64}-secret\.txt$/);
  const bytes = await readFile((await download.path()) as string, 'utf8');
  expect(bytes).toBe('hello world');

  // The TCP-only capture has no UDP flows; the transport tabs must stay usable on an empty result.
  await nav.getByText('流分析', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/flows$/);
  const flowCard = page.locator('.ant-card', { hasText: 'TCP/UDP 流' });
  const flowRows = flowCard.locator('.packet-table tbody tr.ant-table-row');
  await expect(flowRows.first()).toBeVisible();
  await flowCard.getByRole('tab', { name: 'UDP', exact: true }).click();
  await expect(flowCard.getByText('暂无流数据')).toBeVisible();
  await expect(flowCard.getByRole('tab', { name: '全部', exact: true })).toBeVisible();
  await flowCard.getByRole('tab', { name: '全部', exact: true }).click();
  await expect(flowRows.first()).toBeVisible();
});

test('analyze flows and follow stream', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'flows.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildFlowsPcap(),
  });
  const row = page.locator('tr', { hasText: 'flows.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('7', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('流分析', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/flows$/);
  const flowCard = page.locator('.ant-card', { hasText: 'TCP/UDP 流' });
  await expect(flowCard.locator('.ant-card-head-title', { hasText: 'TCP/UDP 流' })).toBeVisible();
  await expect(flowCard.locator('.kpi-grid')).toContainText('流总数');
  await expect(flowCard.locator('.kpi-grid')).toContainText('重传包');
  await expect(flowCard.locator('.kpi-grid')).toContainText('平均 RTT');
  const rows = flowCard.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(2);
  await expect(flowCard.locator('.packet-table')).toContainText('ESTABLISHED');
  await expect(flowCard.locator('.packet-table')).toContainText('10.0.0.1:40000');
  await expect(flowCard.locator('.packet-table')).toContainText('10.0.0.2:80');
  await expect(flowCard.locator('.packet-table')).toContainText('5.0 ms');
  await expect(flowCard.locator('.packet-table')).toContainText('UDP');

  await rows.filter({ hasText: 'ESTABLISHED' }).click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 6 个包')).toBeVisible();

  await nav.getByText('流分析', { exact: true }).click();
  await expect(rows).toHaveCount(2);
  await rows.filter({ hasText: 'ESTABLISHED' }).getByRole('button', { name: '追踪流' }).click();
  const drawer = page.getByRole('dialog');
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText('追踪流');
  await expect(drawer).toContainText('hello');
  await expect(drawer).toContainText('world');
  await expect(drawer).toContainText('6 B');
  await expect(drawer).toContainText('5 B');
  await drawer.getByRole('tab', { name: 'B → A' }).click();
  await expect(drawer.getByRole('tabpanel')).toContainText('world');
  await expect(drawer.getByRole('tabpanel')).not.toContainText('hello');
  await drawer.getByRole('button', { name: '关闭' }).click();
  await expect(drawer).toHaveCount(0);

  await rows.filter({ hasText: 'UDP' }).getByRole('button', { name: '追踪流' }).click();
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText('datagram');
});


test('inventory hosts, ARP bindings and DHCP events', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'hosts.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildHostsPcap(),
  });
  const row = page.locator('tr', { hasText: 'hosts.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('5', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('主机清单', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/hosts$/);
  const card = page.locator('.ant-card', { hasText: '主机清单与取证' });
  await expect(card.locator('.ant-card-head-title', { hasText: '主机清单与取证' })).toBeVisible();
  await expect(card.locator('.kpi-grid')).toContainText('主机总数');
  await expect(card.locator('.kpi-grid')).toContainText('ARP 绑定');
  await expect(card.locator('.kpi-grid')).toContainText('DHCP 事件');

  let panel = card.getByRole('tabpanel');
  let rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(4);
  await expect(panel.locator('.packet-table')).toContainText('10.0.0.1');
  await expect(panel.locator('.packet-table')).toContainText('alice-laptop');
  await expect(panel.locator('.packet-table')).toContainText('Raspberry Pi Foundation');
  await expect(panel.locator('.packet-table')).toContainText('UDP/9000');

  const search = panel.getByPlaceholder('搜索 IP、主机名、操作系统、厂商、MAC 或端口');
  await search.fill('10.0.0.1');
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText('alice-laptop');
  await search.fill('no-such-host');
  await expect(panel.getByText('没有匹配的主机')).toBeVisible();
  await search.fill('');
  await expect(rows).toHaveCount(4);

  await rows.filter({ hasText: '10.0.0.1' }).click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 3 个包')).toBeVisible();

  await nav.getByText('主机清单', { exact: true }).click();
  await expect(rows).toHaveCount(4);
  await card.getByRole('tab', { name: 'ARP 绑定' }).click();
  panel = card.getByRole('tabpanel');
  rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(2);
  await expect(panel.locator('.packet-table')).toContainText('10.0.0.1');
  await expect(panel.locator('.packet-table')).toContainText('b8:27:eb:11:22:33');
  await expect(panel.locator('.packet-table')).toContainText('Raspberry Pi Foundation');
  await expect(panel.locator('.packet-table')).toContainText('10.0.0.2');
  await rows.filter({ hasText: '10.0.0.1' }).click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 3 个包')).toBeVisible();

  await nav.getByText('主机清单', { exact: true }).click();
  await expect(rows).toHaveCount(4);
  await card.getByRole('tab', { name: 'DHCP 事件' }).click();
  panel = card.getByRole('tabpanel');
  rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(2);
  await expect(panel.locator('.packet-table')).toContainText('发现');
  await expect(panel.locator('.packet-table')).toContainText('提供');
  await expect(panel.locator('.packet-table')).toContainText('alice-laptop');
  await expect(panel.locator('.packet-table')).toContainText('MSFT 5.0');
  await expect(panel.locator('.packet-table')).toContainText('10.0.0.50');
  await rows.filter({ hasText: '发现' }).click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 2 个包')).toBeVisible();
});


test('diagnose security findings and triage posture', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'security.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildSecurityPcap(),
  });
  const row = page.locator('tr', { hasText: 'security.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('20', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('态势研判', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/security$/);
  const card = page.locator('.ant-card', { hasText: '安全分析与态势研判' });
  await expect(card.locator('.ant-card-head-title', { hasText: '安全分析与态势研判' })).toBeVisible();
  await expect(card.locator('.kpi-grid')).toContainText('告警总数');
  await expect(card.locator('.kpi-grid')).toContainText('资产风险');
  await expect(card.locator('.kpi-grid')).toContainText('威胁指标');
  await expect(card.locator('.kill-chain-strip')).toContainText('命令与控制');
  await expect(card.locator('.kill-chain-strip')).toContainText('凭据访问');

  let panel = card.getByRole('tabpanel');
  let rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(9);
  await expect(panel.locator('.packet-table')).toContainText('ARP 欺骗嫌疑');
  await expect(panel.locator('.packet-table')).toContainText('端口扫描嫌疑');
  await expect(panel.locator('.packet-table')).toContainText('T1046 Network Service Discovery');
  await expect(panel.locator('.packet-table')).toContainText('严重');
  await expect(panel.locator('.packet-table')).toContainText('高危');

  const filters = card.locator('.security-filters');
  await filters.locator('.ant-select').nth(0).click();
  await page.locator('.ant-select-item-option', { hasText: '严重' }).click();
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText('ARP 欺骗嫌疑');

  await filters.locator('.ant-select').nth(0).click();
  await page.locator('.ant-select-item-option', { hasText: '低危' }).click();
  await expect(rows).toHaveCount(0);
  await expect(panel.getByText('暂无告警数据')).toBeVisible();
  await expect(filters).toBeVisible();

  await filters.locator('.ant-select').nth(0).click();
  await page.locator('.ant-select-item-option', { hasText: '全部级别' }).click();
  await expect(rows).toHaveCount(9);
  await rows.filter({ hasText: 'ARP 欺骗嫌疑' }).click();
  await expect(page).toHaveURL(/\/packets\?filter=/);
  await expect(page.getByText('共 2 个包')).toBeVisible();

  await nav.getByText('态势研判', { exact: true }).click();
  await expect(rows).toHaveCount(9);
  await card.getByRole('tab', { name: '资产风险榜' }).click();
  panel = card.getByRole('tabpanel');
  await expect(panel.locator('.packet-table')).toContainText('10.0.0.1');
  await expect(panel.locator('.packet-table')).toContainText('100');
  await expect(panel.locator('.packet-table')).toContainText('MAC');
  await expect(panel.locator('.packet-table')).toContainText('ARP 欺骗嫌疑');

  await card.getByRole('tab', { name: 'IoC 指标' }).click();
  panel = card.getByRole('tabpanel');
  await expect(panel.locator('.packet-table')).toContainText('payload.exe');
  await expect(panel.locator('.packet-table')).toContainText('文件');
  await expect(panel.locator('.packet-table')).toContainText('T1105');
});

test('triage alerts and manage suppression rules', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'workflow.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildSecurityPcap(),
  });
  const row = page.locator('tr', { hasText: 'workflow.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('20', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('态势研判', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/security$/);
  const card = page.locator('.ant-card', { hasText: '安全分析与态势研判' });
  let panel = card.getByRole('tabpanel');
  let rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(9);

  await rows.filter({ hasText: 'dga_domain' }).getByRole('button', { name: '研判' }).click();
  const drawer = page.getByRole('dialog');
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText('疑似 DGA 域名');
  await drawer.locator('.ant-select').click();
  await page.locator('.ant-select-item-option', { hasText: '已确认' }).click();
  await drawer.getByPlaceholder('研判备注（可选）').fill('confirmed in review');
  await drawer.getByRole('button', { name: '保存研判' }).click();
  await expect(drawer).toHaveCount(0);
  await expect(rows.filter({ hasText: 'dga_domain' })).toContainText('已确认');

  await page.reload();
  await expect(page).toHaveURL(/\/captures\/\d+\/security$/);
  panel = card.getByRole('tabpanel');
  rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(9);
  await expect(rows.filter({ hasText: 'dga_domain' })).toContainText('已确认');

  await card.getByRole('tab', { name: '抑制规则' }).click();
  panel = card.getByRole('tabpanel');
  await expect(panel.getByText('暂无抑制规则')).toBeVisible();
  const form = panel.locator('.suppression-form');
  await form.locator('.ant-select').click();
  await page.locator('.ant-select-item-option', { hasText: '疑似 DGA 域名' }).click();
  await form.getByPlaceholder('抑制备注（可选）').fill('known test noise');
  await form.getByRole('button', { name: '添加抑制' }).click();
  let supRows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(supRows).toHaveCount(1);
  await expect(panel.locator('.packet-table')).toContainText('疑似 DGA 域名');
  await expect(panel.locator('.packet-table')).toContainText('known test noise');

  await card.getByRole('tab', { name: '告警队列' }).click();
  panel = card.getByRole('tabpanel');
  rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(8);
  await expect(panel.locator('.packet-table')).not.toContainText('dga_domain');
  await expect(card.locator('.kpi-grid')).toContainText('已抑制');
  await expect(card.locator('.kpi-card', { hasText: '已抑制' })).toContainText('1');

  await card.getByRole('tab', { name: '抑制规则' }).click();
  panel = card.getByRole('tabpanel');
  supRows = panel.locator('.packet-table tbody tr.ant-table-row');
  await supRows.filter({ hasText: '疑似 DGA 域名' }).getByRole('button', { name: '删除' }).click();
  await page.locator('.ant-popconfirm').getByRole('button', { name: '删除' }).click();
  await expect(panel.getByText('暂无抑制规则')).toBeVisible();

  await card.getByRole('tab', { name: '告警队列' }).click();
  panel = card.getByRole('tabpanel');
  rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(9);
  await expect(card.locator('.kpi-card', { hasText: '已抑制' })).toContainText('0');
  await expect(rows.filter({ hasText: 'dga_domain' })).toContainText('已确认');
});

test('export case evidence and audit actions', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'issue.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildSecurityPcap(),
  });
  const row = page.locator('tr', { hasText: 'issue.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('20', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('态势研判', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/security$/);
  const card = page.locator('.ant-card', { hasText: '安全分析与态势研判' });
  let panel = card.getByRole('tabpanel');
  let rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(9);

  await rows.filter({ hasText: 'ARP 欺骗嫌疑' }).getByRole('button', { name: '研判' }).click();
  const drawer = page.getByRole('dialog');
  await expect(drawer).toBeVisible();
  await drawer.locator('.ant-select').click();
  await page.locator('.ant-select-item-option', { hasText: '已确认' }).click();
  await drawer.getByPlaceholder('研判备注（可选）').fill('case evidence');
  await drawer.getByRole('button', { name: '保存研判' }).click();
  await expect(drawer).toHaveCount(0);
  await expect(rows.filter({ hasText: 'ARP 欺骗嫌疑' })).toContainText('已确认');

  await card.getByRole('tab', { name: '案件' }).click();
  panel = card.getByRole('tabpanel');
  await expect(panel.getByText('暂无案件')).toBeVisible();
  const caseForm = panel.locator('.case-form');
  await caseForm.getByPlaceholder('案件标题').fill('Incident-1');
  await caseForm.getByPlaceholder('案件备注（可选）').fill('investigate arp');
  await caseForm.locator('.ant-select').click();
  await page.locator('.ant-select-item-option', { hasText: 'ARP 欺骗嫌疑' }).click();
  await page.locator('.ant-select-item-option', { hasText: '端口扫描嫌疑' }).click();
  await page.keyboard.press('Escape');
  await caseForm.getByRole('button', { name: '创建案件' }).click();
  const caseRows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(caseRows).toHaveCount(1);
  await expect(panel.locator('.packet-table')).toContainText('Incident-1');
  await expect(panel.locator('.packet-table')).toContainText('investigate arp');

  const [mdDownload] = await Promise.all([
    page.waitForEvent('download'),
    panel.getByRole('link', { name: 'Markdown' }).click(),
  ]);
  expect(mdDownload.suggestedFilename()).toMatch(/^capture-\d+-case-\d+\.md$/);
  const md = await readFile((await mdDownload.path()) as string, 'utf8');
  expect(md).toContain('# Case: Incident-1');
  expect(md).toContain('ARP 欺骗嫌疑');
  expect(md).toContain('端口扫描嫌疑');
  expect(md).toContain('Status: confirmed');
  expect(md).toContain('Triage note: case evidence');

  const [jsonDownload] = await Promise.all([
    page.waitForEvent('download'),
    panel.getByRole('link', { name: 'JSON' }).click(),
  ]);
  expect(jsonDownload.suggestedFilename()).toMatch(/^capture-\d+-case-\d+\.json$/);
  const exported = JSON.parse(await readFile((await jsonDownload.path()) as string, 'utf8'));
  expect(exported.case.title).toBe('Incident-1');
  expect(exported.alerts).toHaveLength(2);
  const arpAlert = exported.alerts.find((alert: { rule_id: string }) => alert.rule_id === 'arp_spoof');
  expect(arpAlert).toBeDefined();
  expect(arpAlert?.status).toBe('confirmed');
  expect(arpAlert?.note).toBe('case evidence');

  await caseRows.getByRole('button', { name: '删除' }).click();
  await page.locator('.ant-popconfirm').getByRole('button', { name: '删除' }).click();
  await expect(panel.getByText('暂无案件')).toBeVisible();

  await card.getByRole('tab', { name: '审计日志' }).click();
  panel = card.getByRole('tabpanel');
  const auditRows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(auditRows.first()).toBeVisible();
  await expect(panel.locator('.packet-table')).toContainText('创建案件');
  await expect(panel.locator('.packet-table')).toContainText('删除案件');
  await expect(panel.locator('.packet-table')).toContainText('研判更新');
});

test('flag ICMP sweep and show confidence', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'extended.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildExtendedPcap(),
  });
  const row = page.locator('tr', { hasText: 'extended.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('5', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('态势研判', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/security$/);
  const card = page.locator('.ant-card', { hasText: '安全分析与态势研判' });
  let panel = card.getByRole('tabpanel');
  const rows = panel.locator('.packet-table tbody tr.ant-table-row');
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText('ICMP 扫描嫌疑');
  await expect(rows.first()).toContainText('T1018');
  await expect(rows.first()).toContainText('中危');

  await card.getByRole('tab', { name: '资产风险榜' }).click();
  panel = card.getByRole('tabpanel');
  await expect(panel.locator('.packet-table')).toContainText('10.0.9.9');
  await expect(panel.locator('.packet-table')).toContainText('置信度');
  await expect(panel.locator('.packet-table')).toContainText('70%');

  await card.getByRole('tab', { name: 'IoC 指标' }).click();
  panel = card.getByRole('tabpanel');
  await expect(panel.locator('.packet-table')).toContainText('置信度');
  await expect(panel.locator('.packet-table')).toContainText('10.0.9.9');
  await expect(panel.locator('.packet-table')).toContainText('70%');
});

test('export analysis report in all formats', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'report.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildSecurityPcap(),
  });
  const row = page.locator('tr', { hasText: 'report.pcap' });
  await expect(row).toBeVisible();
  await expect(row).toContainText('20', { timeout: 15_000 });
  await row.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('分析报告', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/report$/);
  await expect(page.locator('.ant-card-head-title', { hasText: '分析报告' })).toBeVisible();
  await expect(page.locator('.packet-table').first()).toContainText('ARP 欺骗嫌疑');
  await expect(page.locator('.packet-table').first()).toContainText('端口扫描嫌疑');
  await expect(page.locator('.kpi-card', { hasText: '告警' })).toContainText('9');

  const download = async (label: string) => {
    const [item] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('link', { name: label }).click(),
    ]);
    return item;
  };

  const markdown = await download('导出 Markdown');
  expect(markdown.suggestedFilename()).toMatch(/^capture-\d+-report\.md$/);
  const markdownText = await readFile((await markdown.path()) as string, 'utf8');
  expect(markdownText).toContain('# 流量分析报告：report.pcap');
  expect(markdownText).toContain('ARP 欺骗嫌疑');
  expect(markdownText).toContain('端口扫描嫌疑');
  expect(markdownText).toContain('明文凭据');

  const html = await download('导出 HTML');
  expect(html.suggestedFilename()).toMatch(/^capture-\d+-report\.html$/);
  const htmlText = await readFile((await html.path()) as string, 'utf8');
  expect(htmlText).toContain('<!DOCTYPE html>');
  expect(htmlText).toContain('report.pcap');
  expect(htmlText).toContain('ARP 欺骗嫌疑');

  const json = await download('导出 JSON');
  expect(json.suggestedFilename()).toMatch(/^capture-\d+-report\.json$/);
  const report = JSON.parse(await readFile((await json.path()) as string, 'utf8'));
  expect(report.capture.name).toBe('report.pcap');
  expect(report.security.summary.total).toBe(9);
  expect(report.security.items).toHaveLength(9);
  expect(report.files.total).toBe(1);
  expect(report.credentials.total).toBe(1);

  const csv = await download('导出 CSV');
  expect(csv.suggestedFilename()).toMatch(/^capture-\d+-findings\.csv$/);
  const csvText = await readFile((await csv.path()) as string, 'utf8');
  expect(csvText).toContain('severity,rule_id,title,status,category,technique,technique_name,tactic,kill_chain,evidence_seq,count,filter,entities,description,remediation,note');
  expect(csvText).toContain(',arp_spoof,');
  expect(csvText.trim().split('\n')).toHaveLength(10);

  const ioc = await download('导出 IoC');
  expect(ioc.suggestedFilename()).toMatch(/^capture-\d+-iocs\.txt$/);
  const iocText = await readFile((await ioc.path()) as string, 'utf8');
  expect(iocText).toContain('# IoC list for capture ');
  expect(iocText).toContain('report.pcap');
  expect(iocText).toContain('10.0.0.1');
  expect(iocText).toContain('payload.exe');

  const pcap = await download('导出 PCAP');
  expect(pcap.suggestedFilename()).toMatch(/^capture-\d+-report\.pcap$/);
  const pcapBytes = await readFile((await pcap.path()) as string);
  expect(pcapBytes.length).toBeGreaterThan(24);
});

test('switch workspace files, show throughput sparkline and open help', async ({ page }) => {
  await page.goto('/');
  await page.locator('input[type="file"]').setInputFiles({
    name: 'demo.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildDemoPcap(),
  });
  const demoRow = page.locator('tr', { hasText: 'demo.pcap' }).first();
  await expect(demoRow).toBeVisible();
  await expect(demoRow).toContainText('105', { timeout: 15_000 });

  await page.locator('input[type="file"]').setInputFiles({
    name: 'report.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildSecurityPcap(),
  });
  const reportRow = page.locator('tr', { hasText: 'report.pcap' }).first();
  await expect(reportRow).toBeVisible();
  await expect(reportRow).toContainText('20', { timeout: 15_000 });

  await demoRow.getByRole('button', { name: '打开' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);
  const demoPacketsUrl = page.url().replace('/overview', '/packets');
  await expect(page.locator('.workspace-sparkline svg polyline')).toBeVisible();
  await expect(page.locator('.workspace-sparkline-meta')).toContainText('峰值吞吐');

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('数据包', { exact: true }).click();
  await expect(page.getByText('共 105 个包')).toBeVisible();
  await expect(page).toHaveURL(/\/captures\/\d+\/packets$/);
  await page.getByRole('combobox', { name: '切换文件' }).click();
  await page.locator('.ant-select-item-option', { hasText: 'report.pcap' }).first().click();
  await expect(page.locator('.workspace-title-row h4')).toHaveText('report.pcap');
  await expect(page.getByText('共 20 个包')).toBeVisible();
  await expect(page).toHaveURL(/\/captures\/\d+\/packets$/);
  const reportPacketsUrl = page.url();
  expect(reportPacketsUrl).not.toBe(demoPacketsUrl);

  await page.locator('input[type="file"]').setInputFiles({
    name: 'switched.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildExtendedPcap(),
  });
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);
  await expect(page.locator('.workspace-title-row h4')).toHaveText('switched.pcap');
  expect(page.url()).not.toBe(reportPacketsUrl);

  await page.locator('.workspace-sidebar').getByRole('link', { name: '帮助' }).click();
  await expect(page).toHaveURL(/\/help$/);
  await expect(page.getByRole('heading', { name: '使用帮助' })).toBeVisible();
  await expect(page.locator('.ant-card-head-title', { hasText: '显示过滤器' })).toBeVisible();
  await expect(page.locator('.ant-card', { hasText: '安全检测规则' })).toContainText('ARP 欺骗嫌疑');
  await expect(page.locator('.ant-card', { hasText: 'API 概览' })).toContainText('/api/v1/captures/{id}/report');
  await page.getByRole('link', { name: /返回列表/ }).click();
  await expect(page).toHaveURL('/');
  await expect(page.getByRole('link', { name: '使用帮助' })).toBeVisible();
});

test('switch interface language between Chinese and English', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByText('pcap 分析平台')).toBeVisible();
  await expect(page.locator('.language-switch')).toBeVisible();

  await page.locator('.language-switch').getByText('EN', { exact: true }).click();
  await expect(page.getByText('pcap analysis platform')).toBeVisible();
  await expect(page.getByText('Click or drag pcap / pcapng files here to upload')).toBeVisible();
  await expect(page.getByRole('link', { name: 'Help' })).toBeVisible();

  await page.locator('input[type="file"]').setInputFiles({
    name: 'lang.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildExtendedPcap(),
  });
  const row = page.locator('tr', { hasText: 'lang.pcap' }).first();
  await expect(row).toBeVisible();
  await expect(row).toContainText('5', { timeout: 15_000 });
  await expect(page.getByRole('columnheader', { name: 'Name' })).toBeVisible();
  await row.getByRole('button', { name: 'Open' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  await expect(page.locator('.workspace-sidebar')).toContainText('← Back to list');
  await expect(page.locator('.workspace-sidebar')).toContainText('Help');
  await expect(page.locator('.workspace-view-switch')).toContainText('Packets');
  await expect(page.locator('.workspace-view-switch')).toContainText('Security Posture');
  await expect(page.locator('.workspace-view-switch')).toContainText('Analysis Report');
  await expect(page.locator('.workspace-meta')).toContainText('Packets:');
  await expect(page.locator('.workspace-sparkline-meta')).toContainText('Peak throughput');
  await expect(page.getByRole('combobox', { name: 'Switch file' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Upload new file' })).toBeVisible();

  await page.reload();
  await expect(page.locator('.workspace-sidebar')).toContainText('← Back to list');
  await expect(page.getByRole('combobox', { name: 'Switch file' })).toBeVisible();

  await page.locator('.language-switch').getByText('中文', { exact: true }).click();
  await expect(page.locator('.workspace-sidebar')).toContainText('← 返回列表');
  await expect(page.locator('.workspace-view-switch')).toContainText('数据包');
  await expect(page.getByRole('combobox', { name: '切换文件' })).toBeVisible();
  await expect(page.locator('.workspace-sparkline-meta')).toContainText('峰值吞吐');

  await page.locator('.workspace-sidebar').getByRole('link', { name: /返回列表/ }).click();
  await expect(page).toHaveURL('/');
  await expect(page.getByText('pcap 分析平台')).toBeVisible();
  await expect(page.getByRole('link', { name: '使用帮助' })).toBeVisible();
});

test('show analysis pages in English', async ({ page }) => {
  await page.goto('/');
  await page.locator('.language-switch').getByText('EN', { exact: true }).click();
  await expect(page.getByText('pcap analysis platform')).toBeVisible();
  await page.locator('input[type="file"]').setInputFiles({
    name: 'lang-demo.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildDemoPcap(),
  });
  const row = page.locator('tr', { hasText: 'lang-demo.pcap' }).first();
  await expect(row).toBeVisible();
  await expect(row).toContainText('105', { timeout: 15_000 });
  await row.getByRole('button', { name: 'Open' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  await expect(page.locator('.ant-card-head-title', { hasText: 'Protocol Composition' })).toBeVisible();
  await expect(page.locator('.ant-card-head-title', { hasText: 'Traffic Timeline' })).toBeVisible();
  await expect(page.locator('.ant-card-head-title', { hasText: 'Top Conversations' })).toBeVisible();
  await expect(page.locator('.ant-card-head-title', { hasText: 'Top Endpoints' })).toBeVisible();
  await expect(page.locator('.kpi-card', { hasText: 'IP endpoints' })).toBeVisible();

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('Packets', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/packets$/);
  await expect(page.getByPlaceholder('Display filter, e.g. tcp.port==443 && ip.addr==192.168.1.0/24')).toBeVisible();
  await expect(page.getByRole('button', { name: 'HTTP Request', exact: true })).toBeVisible();
  await expect(page.getByRole('columnheader', { name: /Source/ })).toBeVisible();
  await expect(page.getByText('105 packets')).toBeVisible();

  await nav.getByText('Protocol Layers', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/layers$/);
  await expect(page.locator('.ant-card-head-title', { hasText: 'Protocol Layers' })).toBeVisible();
  await expect(page.getByRole('columnheader', { name: 'Protocol Layer' })).toBeVisible();

  await nav.getByText('Conversations / Endpoints', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/conversations$/);
  await expect(page.getByRole('tab', { name: 'IPv4 Conversations' })).toBeVisible();
  await expect(page.getByRole('tab', { name: 'Service Ports' })).toBeVisible();

  await nav.getByText('Flow Analysis', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/flows$/);
  await expect(page.locator('.ant-card-head-title', { hasText: 'TCP/UDP Flows' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Follow stream' }).first()).toBeVisible();
  await expect(page.locator('.kpi-card', { hasText: 'Established' })).toBeVisible();

  await nav.getByText('Charts', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/charts$/);
  await expect(page.locator('.ant-card-head-title', { hasText: 'Protocol Throughput' })).toBeVisible();
  await expect(page.locator('.ant-card-head-title', { hasText: 'Packet Length Distribution' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Log scale' })).toBeVisible();

  await page.locator('.language-switch').getByText('中文', { exact: true }).click();
  await expect(page.locator('.ant-card-head-title', { hasText: '协议吞吐' })).toBeVisible();
  await page.locator('.language-switch').getByText('EN', { exact: true }).click();
  await expect(page.locator('.ant-card-head-title', { hasText: 'Protocol Throughput' })).toBeVisible();

  await nav.getByText('Topology', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/topology$/);
  await expect(page.locator('.ant-card-head-title', { hasText: 'Topology Graph' })).toBeVisible();
  await expect(page.getByText('Internal', { exact: true })).toBeVisible();
  await expect(page.getByText('20 nodes', { exact: true })).toBeVisible();
});

test('show hosts, report and help pages in English', async ({ page }) => {
  await page.goto('/');
  await page.locator('.language-switch').getByText('EN', { exact: true }).click();
  await page.locator('input[type="file"]').setInputFiles({
    name: 'l10n-pages.pcap',
    mimeType: 'application/vnd.tcpdump.pcap',
    buffer: buildSecurityPcap(),
  });
  const row = page.locator('tr', { hasText: 'l10n-pages.pcap' }).first();
  await expect(row).toBeVisible();
  await expect(row).toContainText('20', { timeout: 15_000 });
  await row.getByRole('button', { name: 'Open' }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/overview$/);

  const nav = page.locator('.workspace-view-switch');
  await nav.getByText('Host Inventory', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/hosts$/);
  await expect(page.locator('.ant-card-head-title', { hasText: 'Host Inventory & Forensics' })).toBeVisible();
  await expect(page.locator('.kpi-card', { hasText: 'Total hosts' })).toBeVisible();
  await expect(page.getByRole('tab', { name: 'ARP Bindings' })).toBeVisible();
  await expect(page.getByRole('columnheader', { name: 'Hostname' })).toBeVisible();
  await page.getByRole('tab', { name: 'DHCP Events' }).click();
  await expect(page.getByText('No DHCP event data')).toBeVisible();

  await nav.getByText('Analysis Report', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/report$/);
  await expect(page.locator('.ant-card-head-title', { hasText: 'Analysis Report' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Export Markdown' })).toBeVisible();
  await expect(page.getByText('Confidence').first()).toBeVisible();

  await page.locator('.workspace-sidebar').getByRole('link', { name: 'Help' }).click();
  await expect(page).toHaveURL(/\/help$/);
  await expect(page.getByRole('heading', { name: 'Help' })).toBeVisible();
  await expect(page.locator('.ant-card-head-title', { hasText: 'Quick Start' })).toBeVisible();
  await expect(page.locator('.ant-card-head-title', { hasText: 'Display Filters' })).toBeVisible();
  await expect(page.locator('.ant-card', { hasText: 'Security Detection Rules' })).toContainText('Port Scan Suspicion');
  await expect(page.locator('.ant-card', { hasText: 'Report Export Formats' })).toContainText('Export Markdown');
  await expect(page.locator('.ant-card', { hasText: 'API Overview' })).toContainText('/api/v1/captures/{id}/report');
  await page.locator('.language-switch').getByText('中文', { exact: true }).click();
  await expect(page.getByRole('heading', { name: '使用帮助' })).toBeVisible();
  await page.getByRole('link', { name: /返回列表/ }).click();
  await expect(page).toHaveURL('/');
});
```

- [ ] **Step 2: 运行验收确认 RED**

Run: `cd web && pnpm build && pnpm exec playwright test -g "show hosts, report and help"`

Expected: FAIL（Hosts/Report 已为英文，但点击 Help 后等待英文标题 `Help` 超时）；此时帮助页尚未本地化。

- [ ] **Step 3: 实现帮助页面本地化与语言切换**

`web/src/pages/HelpPage/index.tsx`（完整文件）：

```tsx
import { Card, Table } from 'antd';
import type { TableProps } from 'antd';
import { Link } from 'react-router';
import { LanguageSwitch } from '../../components/LanguageSwitch';
import { helpApiEndpoints, helpFilterExamples, helpShortcuts } from '../../lib/help';
import type { HelpAPIEndpoint, HelpFilterExample, HelpShortcut } from '../../lib/help';
import { reportFormats } from '../../lib/report';
import type { ReportFormatOption } from '../../lib/report';
import { securityRuleOptions } from '../../lib/security';
import { useI18n } from '../../i18n';
import type { MessageKey } from '../../i18n';

const WORKSPACE_VIEWS: Array<{ nameKey: MessageKey; descKey: MessageKey }> = [
  { nameKey: 'help.viewName.overview', descKey: 'help.viewDesc.overview' },
  { nameKey: 'help.viewName.packets', descKey: 'help.viewDesc.packets' },
  { nameKey: 'help.viewName.layers', descKey: 'help.viewDesc.layers' },
  { nameKey: 'help.viewName.conversations', descKey: 'help.viewDesc.conversations' },
  { nameKey: 'help.viewName.flows', descKey: 'help.viewDesc.flows' },
  { nameKey: 'help.viewName.charts', descKey: 'help.viewDesc.charts' },
  { nameKey: 'help.viewName.topology', descKey: 'help.viewDesc.topology' },
  { nameKey: 'help.viewName.app', descKey: 'help.viewDesc.app' },
  { nameKey: 'help.viewName.security', descKey: 'help.viewDesc.security' },
  { nameKey: 'help.viewName.hosts', descKey: 'help.viewDesc.hosts' },
  { nameKey: 'help.viewName.report', descKey: 'help.viewDesc.report' },
];

export default function HelpPage() {
  const { t, lang } = useI18n();
  const filterColumns: TableProps<HelpFilterExample>['columns'] = [
    { title: t('help.col.expression'), dataIndex: 'expression', key: 'expression', render: (value: string) => <span className="mono">{value}</span> },
    { title: t('help.col.description'), dataIndex: 'description', key: 'description' },
  ];
  const shortcutColumns: TableProps<HelpShortcut>['columns'] = [
    { title: t('help.col.keys'), dataIndex: 'keys', key: 'keys', width: 120, render: (value: string) => <span className="mono">{value}</span> },
    { title: t('help.col.action'), dataIndex: 'description', key: 'description' },
  ];
  const ruleColumns: TableProps<{ value: string; label: string }>['columns'] = [
    { title: t('help.col.ruleId'), dataIndex: 'value', key: 'value', width: 220, render: (value: string) => <span className="mono">{value}</span> },
    { title: t('help.col.description'), dataIndex: 'label', key: 'label' },
  ];
  const exportColumns: TableProps<ReportFormatOption>['columns'] = [
    { title: t('help.col.format'), dataIndex: 'format', key: 'format', width: 120, render: (value: string) => <span className="mono">{value}</span> },
    { title: t('help.col.entry'), dataIndex: 'label', key: 'label', width: 180 },
    { title: t('help.col.description'), dataIndex: 'description', key: 'description' },
  ];
  const apiColumns: TableProps<HelpAPIEndpoint>['columns'] = [
    { title: t('help.col.method'), dataIndex: 'method', key: 'method', width: 90, render: (value: string) => <span className="mono">{value}</span> },
    { title: t('help.col.path'), dataIndex: 'path', key: 'path', render: (value: string) => <span className="mono">{value}</span> },
    { title: t('help.col.description'), dataIndex: 'description', key: 'description' },
  ];
  const viewColumns: TableProps<{ name: string; summary: string }>['columns'] = [
    { title: t('help.col.view'), dataIndex: 'name', key: 'name', width: 160 },
    { title: t('help.col.usage'), dataIndex: 'summary', key: 'summary' },
  ];

  return (
    <div className="page">
      <div className="page-header">
        <h1>{t('help.title')}</h1>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 12 }}>
          <LanguageSwitch />
          <Link to="/">{t('help.back')}</Link>
        </span>
      </div>
      <Card title={t('help.quickStart')} style={{ marginBottom: 12 }}>
        <ol style={{ margin: 0, paddingLeft: 20, lineHeight: 1.9 }}>
          <li>{t('help.step.upload')}</li>
          <li>{t('help.step.open')}</li>
          <li>{t('help.step.navigate')}</li>
          <li>{t('help.step.report')}</li>
        </ol>
      </Card>
      <Card title={t('help.filtersTitle')} style={{ marginBottom: 12 }}>
        <p className="page-subtitle" style={{ marginTop: 0 }}>
          {t('help.filtersHint')}
        </p>
        <Table<HelpFilterExample>
          rowKey={(item) => item.expression}
          size="small"
          className="packet-table"
          columns={filterColumns}
          dataSource={helpFilterExamples(lang)}
          pagination={false}
        />
      </Card>
      <Card title={t('help.shortcutsTitle')} style={{ marginBottom: 12 }}>
        <Table<HelpShortcut>
          rowKey={(item) => item.keys}
          size="small"
          columns={shortcutColumns}
          dataSource={helpShortcuts(lang)}
          pagination={false}
        />
      </Card>
      <Card title={t('help.viewsTitle')} style={{ marginBottom: 12 }}>
        <Table<{ name: string; summary: string }>
          rowKey="name"
          size="small"
          columns={viewColumns}
          dataSource={WORKSPACE_VIEWS.map((item) => ({ name: t(item.nameKey), summary: t(item.descKey) }))}
          pagination={false}
        />
      </Card>
      <Card title={t('help.rulesTitle')} style={{ marginBottom: 12 }}>
        <Table<{ value: string; label: string }>
          rowKey="value"
          size="small"
          className="packet-table"
          columns={ruleColumns}
          dataSource={securityRuleOptions(lang)}
          pagination={false}
        />
      </Card>
      <Card title={t('help.formatsTitle')} style={{ marginBottom: 12 }}>
        <Table<ReportFormatOption>
          rowKey="format"
          size="small"
          columns={exportColumns}
          dataSource={reportFormats(lang)}
          pagination={false}
        />
      </Card>
      <Card title={t('help.apiTitle')}>
        <p className="page-subtitle" style={{ marginTop: 0 }}>
          {t('help.apiHint')}
        </p>
        <Table<HelpAPIEndpoint>
          rowKey={(item) => `${item.method} ${item.path}`}
          size="small"
          className="packet-table"
          columns={apiColumns}
          dataSource={helpApiEndpoints(lang)}
          pagination={false}
        />
      </Card>
    </div>
  );
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build && pnpm e2e`

Expected: PASS（TypeScript 无错误；Vitest 24 个文件 95 个测试通过；构建成功；Playwright 14 个验收通过，约 49 秒）。

- [ ] **Step 5: 提交**

```bash
git add web/src/pages/HelpPage/index.tsx web/e2e/acceptance.spec.ts
git commit -m "feat: localize help page and add pages e2e"
```

---

## 执行后修订（2026-12-17）

按 Subagent-driven 方式在 worktree `app-i18n-shared` 执行 4 个任务并 fast-forward 合并到本地 `main`。实现提交为 `14b369b`（Task 1 词典扩展与共享安全/报告/主机/帮助辅助本地化）、`b7ebe5c`（Task 2 主机清单页面翻译）、`8af8999`（Task 3 分析报告页面翻译）、`3264c4b`（Task 4 帮助页翻译、页头语言切换与第 14 个 Playwright 验收），收尾修复 `bfbf9fc`（e2e 解析就绪断言限定到包数单元格、`localizeOptions` 原型安全守卫）。任务评审 Task 1–4 均 Spec Compliance PASS / Quality APPROVED；整分支终审结论 **READY TO MERGE — Yes**（无 Critical/Important，2 个 Minor），随后进行一轮小幅修复并经定向复审：两项均 ADDRESSED，无新增破坏。合并后 `main` 代码提交为 `bfbf9fc`。

### 最终验证（合并后 main，`bfbf9fc`）

- Go：`gofmt -l internal cmd` 无输出，`go vet ./...` 无输出，`go test -count=1 -v ./...` 全通过，顶层 `--- PASS` 333 行、`--- FAIL` 0 行（起点 333；本计划无 Go 改动）；`go.mod`、`go.sum`、`web/pnpm-lock.yaml`、`web/package.json` 未变化；无新增数据库迁移。
- 前端：`npx tsc --noEmit` 通过；`pnpm test` 24 个文件 95 个测试通过（计划基线记 91，实际合并前 main 因第 22 份计划修复轮新增中文脚注断言已是 92，本计划新增 3 个英文断言测试到 95）；`pnpm build` 成功；`pnpm e2e` 14 个 Playwright 验收通过（约 50.7 秒，含既有 13 个与第 14 个 `show hosts, report and help pages in English`）。
- 任务评审：Task 1–4 均 Approved；终审 READY TO MERGE；修复轮定向复审通过。

### 裁决与修复记录

1. **终审 Minor 修复（`bfbf9fc`）**：
   - 第 14 个 Playwright 用例的解析就绪断言由 `expect(row).toContainText('20')` 改为 `expect(row.locator('td').nth(2)).toHaveText('20')`，避免行内上传时间戳（`2026-…`）提前满足 `'20'` 导致后续页面在解析未完成时竞态；第 3 列为包数单元格。
   - `web/src/lib/security.ts` 的 `localizeOptions` 增加 `Object.hasOwn(keys, value)` 守卫，缺失/原型键回退原始 value，避免未来顺序与映射漂移时渲染空标签。
   - 定向复审：两项均 ADDRESSED，无新增 Critical/Important。
2. **接受的非阻塞 Minor / Declined-to-judge**：
   - 任务 1 评审 Minor（`localizeOptions` 守卫）已随修复轮解决；任务 2 `EmptyState` 与页面各自调用 `useI18n()`、任务 4 帮助页头内联 flex 样式均按计划原文保留，无功能影响。
   - 应用层五页（DNS/HTTP/TLS/凭据/文件）与安全态势页保持中文，按 spec 留待 6b-2c-2/6b-2c-3；安全页继续使用原中文常量数组，新增本地化 options 为 6b-2c-3 预留；后端错误、捕获/告警标题/描述与导出报告保持中文。
   - 英文复数边界（`1 addresses` 等）与日期/数字 locale 格式化不引入；协议/服务/状态枚举值、`IP`/`TTL`/`MAC`/`ATT&CK`/`ID`/`A`/`B`、格式 ID 与 API 路径不翻译；帮助页 API 提示按 spec 改为统一段落文本。
   - 计划验证记录中的 Vitest 起点 91 与实际 92 的差异仅为文档记账（第 22 份计划修复轮新增 1 个断言），测试总数 95 与预期一致。
3. **产物与清理**：worktree 的 `web/node_modules` 符号链接与构建/e2e 产物未入库，合并前已清理（恢复受跟踪的 `internal/webui/dist/.gitkeep`）；合并后清理 worktree、分支、SDD 工作区与 `/tmp/acapa-plan23`。

### 明确阶段限制

见 spec §17.17.2 末条：仅共享安全/报告/主机/帮助辅助与主机清单、分析报告、帮助页完成英文化；应用层（DNS/HTTP/TLS/凭据/文件）与安全态势页仍为中文，待 6b-2c-2/6b-2c-3；后端返回的错误文本、捕获/告警标题/描述与导出报告保持既有语言；安全页筛选/规则下拉仍使用原中文常量；语言/持久化机制不变（localStorage `acapa.lang`）；无后端/迁移改动。

### 下一阶段交接

阶段 6b-2c-1 已交付共享辅助与 Hosts/Report/Help 三页完整中英双语、帮助页语言切换与第 14 个 Playwright 验收。下一步建议第 24 份计划实现阶段 6b-2c-2：应用层五页（DNS/HTTP/TLS/凭据/文件）翻译；随后第 25 份计划 6b-2c-3 安全态势页翻译与全站语言验收；最后第 26 份计划 6c：TLS 密钥导入与解密、HTTP/2 明文还原。
