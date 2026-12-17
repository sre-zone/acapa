# 数据包工作台与流量分析页面翻译 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 PacketLens 阶段 6b-2b：扩展 i18n 词典并本地化工作区的数据包工作台与流量分析页面（总览、数据包、协议分层、会话/端点、流分析、图表、拓扑）及共享辅助（快捷 chips 标签、拓扑类别/图表类别、表格总数），并补充第 13 个 Playwright 验收；应用层/安全/取证/报告/帮助页与共享安全/主机/报告标签留到 6b-2c。

**Architecture:** 纯前端、不新增依赖/后端改动。`web/src/i18n/messages.ts` 增加 `common/overview/packets/layers/conversations/flows/charts/topology` 中英键；`lib/packetChips.ts` 改为 `labelKey` 由 FilterBar 用 `t()` 渲染；`lib/topology.ts` 增加类别 key 与 `lang` 参数的 `buildTopologyOption`；`lib/traffic.ts` 的 `formatTableTotal` 增加可选 `lang`；各分析页面与子组件改用 `useI18n().t`，保持默认中文文案逐字不变；第 13 个 e2e 覆盖英文总览/数据包/协议分层/会话/流/图表/拓扑。

**Tech Stack:** React 19 + TypeScript + Vite + antd 6 + TanStack Query 5 + ECharts 6 + Vitest 5 + Playwright 1.66。不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改，后端 Go 代码不变。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md` 第 17.16 节（阶段 6b-2b），以及第 17.15 节已交付的 i18n 机制与壳层约定。

**验证记录:** 计划写完后把本文档中的代码块原样抽出，在仓库外的临时副本按任务重放：每个任务的 RED 检查点按预期失败，GREEN 检查点通过；Go 顶层 `--- PASS` 始终为 333（起点 333，无 Go 改动；期间一次运行曾命中既有偶发 `internal/ingest.TestWorkerParsesAQueuedCapture` 超时，重跑 333/0）；Vitest 任务 1–5 均为 24 个文件 92 个通过（起点 24 个文件 91 个通过）；任务 5 的 Playwright 验收 13 个通过（约 45 秒）。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 17.16.1 `messages.ts` 词典扩展、`traffic.ts` 语言参数与测试 | 任务 1 |
| 17.16.2 总览页面与组件翻译（KPI/协议构成/时间轴/TOP 会话与端点） | 任务 2 |
| 17.16.1/17.16.2 数据包工作台与子组件翻译、`packetChips.ts` labelKey 与测试 | 任务 3 |
| 17.16.2 协议分层、会话/端点、流分析页面翻译（含 `common.retrans` 键） | 任务 4 |
| 17.16.1–17.16.3 图表与拓扑翻译、`topology.ts` 语言参数与测试、第 13 个 Playwright 验收 | 任务 5 |

## Global Constraints

- 只改前端 `web/` 文件；不改 Go 后端、API、数据库迁移；不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改。
- `web/` 文件不加许可头；默认不写代码注释；提交信息用英文 `feat:`/`test:`/`fix:`；每次只 `git add` 任务里列出的文件。
- 前端通过 `npx tsc --noEmit`、`pnpm test`、`pnpm build`，验收前构建前端再 `pnpm e2e`；构建产物 `internal/webui/dist/` 与 `web/.e2e-data`、`web/test-results`、`web/tsconfig.tsbuildinfo` 不入库。
- 默认语言中文且中文文案/交互/选择器/查询键与既有 12 个 Playwright 用例不得回归；词典 key 中英成对；`formatTableTotal` 与 `buildTopologyOption` 默认参数保持既有调用方行为（Security/Hosts 留待 6b-2c）。
- 本切片仅翻译工作区数据包工作台与流量分析页面；应用层、安全态势、主机清单、分析报告、帮助页与共享安全/主机/报告标签保持中文，待 6b-2c；后端错误与导出报告保持中文。

## Review Focus

以下是主流程测试不会自然覆盖、但很容易出错的输入或情形。每一条都在对应任务里补了测试。

1. **词典与辅助函数默认行为**：新增 key 中英成对且非空；`packets.total`/`overview.endpoints.total`/`flows.followTitle`/`charts.footnote`/`topology.kind.internal`/`packets.chip.httpRequest` 中英翻译与插值正确；`formatTableTotal` 带 `en` 时截断/总数为英文，默认 `zh` 保持原样；`topologyKindLabel`/`buildTopologyOption` 默认 zh、传入 `en` 时类别为 `Internal/External/Multicast/Loopback`；`packetChips` 全部 `labelKey` 可翻译且键唯一。测试在任务 1 的 `messages.test.ts`/`traffic.test.ts`、任务 3 的 `packetChips.test.ts` 与任务 5 的 `topology.test.ts`。
2. **总览页英文与中文回归**：KPI 6 标签、`Protocol Composition`/`Traffic Timeline`/`Top Conversations`/`Top Endpoints` 标题、切换按字节/按包数、端点总数副标题与空态；中文默认值逐字不变（如 `TOP 会话`、`收发拆分（↑ 发送 / ↓ 接收）`）。由任务 2 代码与任务 5 第 13 个 e2e 覆盖。
3. **数据包工作台英文**：过滤器占位符、chip 标签（`HTTP Request` 等）、9 列列头、时间模式、导出菜单、分页 `105 packets`、时间范围提示、协议树按钮、Hex 标题/字节数与详情占位；chip 点击后仍写入原过滤表达式（`http.request` 等）。测试在任务 3 的 `packetChips.test.ts` 与任务 5 的第 13 个 e2e。
4. **分层/会话/流/图表/拓扑英文**：8 个会话页签、3 张表列头与空态、`formatTableTotal(..., lang)` 截断文案、流 KPI/Tabs/列头/`Follow stream` 抽屉标题与 `(no payload)`、5 个图表卡片标题/空态/图例/脚注、拓扑图例与 `N nodes`/显示统计；ECharts 系列名/类别随语言切换（`useMemo` 依赖含 `t`/`lang`）。测试在任务 4/5 代码与任务 5 的第 13 个 e2e。
5. **全量回归**：默认中文下既有 12 个 Playwright 用例（上传/工作台/流/TLS/凭据/主机/安全/研判/报告/换文件/壳层语言）全部通过；第 13 个用例独立上传 `buildDemoPcap()` 并走完 7 个英文视图，同名捕获用 `.first()`。测试在任务 5 的完整 `pnpm e2e`。

---

### Task 1: i18n 词典扩展与表格总数辅助本地化

**Files:**
- Modify: `web/src/i18n/messages.ts`
- Modify: `web/src/i18n/messages.test.ts`
- Modify: `web/src/lib/traffic.ts`
- Modify: `web/src/lib/traffic.test.ts`

**Interfaces:**
- Consumes: 既有 `Lang`/`MessageKey`/`translate`/`messages`；既有 `traffic.ts` 测试辅助。
- Produces: `common.*`/`overview.*`/`packets.*`/`layers.*`/`conversations.*`/`flows.*`/`charts.*`/`topology.*` 中英词典键；`formatTableTotal(shown, total, lang='zh')`。

先写失败测试并确认 RED，再补词典与语言参数。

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
    expect(translate('en', 'topology.kind.internal')).toBe('Internal');
    expect(translate('zh', 'packets.chip.httpRequest')).toBe('HTTP 请求');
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

`web/src/lib/traffic.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import type { TrafficConversation } from '../api/types';
import {
  bandRange,
  conversationFilter,
  endpointFilter,
  formatTableTotal,
  isWithinRange,
  portFilter,
  timelineLabels,
} from './traffic';

const base: TrafficConversation = {
  a: '10.0.0.1',
  b: '8.8.8.8',
  a_port: 1234,
  b_port: 80,
  transport: 'TCP',
  packets: 2,
  bytes: 200,
  packets_ab: 1,
  bytes_ab: 80,
  packets_ba: 1,
  bytes_ba: 120,
  first_ts: '2026-07-29T11:58:44Z',
  last_ts: '2026-07-29T11:58:45Z',
  duration_s: 1,
  rate_bps: 1600,
};

describe('traffic filter expressions', () => {
  it('builds IP pair filters', () => {
    expect(conversationFilter('ipv4', base)).toBe('ip.addr==10.0.0.1 && ip.addr==8.8.8.8');
    expect(conversationFilter('ipv6', base)).toBe('ip.addr==10.0.0.1 && ip.addr==8.8.8.8');
  });

  it('adds transport and unique ports for TCP/UDP conversations', () => {
    expect(conversationFilter('tcp', base)).toBe(
      'tcp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8 && tcp.port==1234 && tcp.port==80',
    );
    expect(conversationFilter('udp', base)).toBe(
      'udp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8 && udp.port==1234 && udp.port==80',
    );
    expect(conversationFilter('tcp', { ...base, a_port: 80, b_port: 80 })).toBe(
      'tcp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8 && tcp.port==80',
    );
    expect(conversationFilter('tcp', { ...base, a_port: null, b_port: null })).toBe(
      'tcp && ip.addr==10.0.0.1 && ip.addr==8.8.8.8',
    );
  });

  it('builds Ethernet, endpoint and port filters', () => {
    expect(conversationFilter('eth', { ...base, a: 'aa:aa:aa:aa:aa:aa', b: 'bb:bb:bb:bb:bb:bb' })).toBe(
      'eth.addr==aa:aa:aa:aa:aa:aa && eth.addr==bb:bb:bb:bb:bb:bb',
    );
    expect(conversationFilter('ipv6', { ...base, a: '2001:db8::1', b: '2001:db8::2' })).toBe(
      'ip.addr==2001:db8::1 && ip.addr==2001:db8::2',
    );
    expect(
      conversationFilter('udp', { ...base, a: '2001:db8::1', b: '2001:db8::2', a_port: 53, b_port: 5353 }),
    ).toBe('udp && ip.addr==2001:db8::1 && ip.addr==2001:db8::2 && udp.port==53 && udp.port==5353');
    expect(conversationFilter('eth', { ...base, a: '00:11:22:33:44:55', b: '66:77:88:99:aa:bb' })).toBe(
      'eth.addr==00:11:22:33:44:55 && eth.addr==66:77:88:99:aa:bb',
    );
    expect(endpointFilter('10.0.0.1')).toBe('ip.addr==10.0.0.1');
    expect(portFilter('TCP', 443)).toBe('tcp && tcp.port==443');
    expect(portFilter('UDP', 53)).toBe('udp && udp.port==53');
  });

  it('derives bucket labels from a nanosecond start and bucket width', () => {
    expect(timelineLabels(null, 1_000_000_000, 3)).toEqual([]);
    expect(timelineLabels('', 1_000_000_000, 3)).toEqual([]);
    expect(timelineLabels('2026-07-29T11:58:42Z', 1_000_000_000, 0)).toEqual([]);
    const labels = timelineLabels('2026-07-29T11:58:42Z', 1_500_000_000, 3);
    expect(labels).toHaveLength(3);
    for (const label of labels) expect(label).toMatch(/^\d{2}:\d{2}:\d{2}$/);
  });

  it('formats pagination totals for shown, truncated and exact counts', () => {
    expect(formatTableTotal(5000, 12345)).toBe('显示前 5,000 条，共 12,345 条');
    expect(formatTableTotal(3, 3)).toBe('共 3 条');
    expect(formatTableTotal(1000, 1000)).toBe('共 1,000 条');
    expect(formatTableTotal(10, 8)).toBe('共 8 条');
    expect(formatTableTotal(5000, 12345, 'en')).toBe('Showing first 5,000 of 12,345');
    expect(formatTableTotal(3, 3, 'en')).toBe('3 total');
    expect(formatTableTotal(10, 8, 'en')).toBe('8 total');
  });

  it('computes inclusive bucket ranges and membership checks', () => {
    const timestamps = [
      '2026-07-29T11:58:42Z',
      '2026-07-29T11:58:43Z',
      '2026-07-29T11:58:44Z',
      null,
    ];
    expect(bandRange(timestamps, 1_000_000_000, 2, 1)).toEqual({
      from: '2026-07-29T11:58:43Z',
      to: '2026-07-29T11:58:44.999999999Z',
    });
    expect(bandRange(timestamps, 0, 0, 1)).toBeNull();
    expect(bandRange([], 1, 0, 0)).toBeNull();
    expect(bandRange([null], 1, 0, 0)).toBeNull();
    expect(bandRange(timestamps, 1_000_000_000, 0, 3)).toBeNull();
    expect(isWithinRange('2026-07-29T11:58:43Z', '', '')).toBe(true);
    expect(isWithinRange('2026-07-29T11:58:43Z', '2026-07-29T11:58:43Z', '2026-07-29T11:58:44Z')).toBe(true);
    expect(isWithinRange('2026-07-29T11:58:42Z', '2026-07-29T11:58:43Z', '2026-07-29T11:58:44Z')).toBe(false);
    expect(isWithinRange('2026-07-29T11:58:45Z', '', '2026-07-29T11:58:44Z')).toBe(false);
    expect(isWithinRange(null, '', '')).toBe(false);
    expect(isWithinRange('bad', '2026-07-29T11:58:43Z', '')).toBe(false);
  });
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm test`

Expected: FAIL（新增翻译断言拿到 key 占位或 `translate` 返回未定义；`formatTableTotal(..., 'en')` 忽略语言参数仍返回中文，测试失败）。

- [ ] **Step 3: 实现词典扩展与表格总数语言参数**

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
  'charts.footnote': '图表按整份抓包统计；包长单位为字节，服务端口按传输层/端口聚合（共 {packets} 包，最大桶 {maxBytes}）。',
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
  'flows.subtitle': 'Flow state/RTT uses parsed packet metadata; click a row for packets, or "Follow stream" for reassembled payload',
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

`web/src/lib/traffic.ts`（完整文件）：

```ts
import type { TrafficConversation } from '../api/types';
import type { Lang } from '../i18n/messages';
import { formatAxisTime, nsToRfc3339, rfc3339ToNs } from './time';

export type ConversationFilterKind = 'ipv4' | 'ipv6' | 'tcp' | 'udp' | 'eth';

export function conversationFilter(kind: ConversationFilterKind, item: TrafficConversation): string {
  if (kind === 'eth') {
    return `eth.addr==${item.a} && eth.addr==${item.b}`;
  }
  if (kind === 'tcp' || kind === 'udp') {
    const parts = [kind, `ip.addr==${item.a}`, `ip.addr==${item.b}`];
    const ports = new Set<number>();
    if (item.a_port !== null) ports.add(item.a_port);
    if (item.b_port !== null) ports.add(item.b_port);
    for (const port of ports) parts.push(`${kind}.port==${port}`);
    return parts.join(' && ');
  }
  return `ip.addr==${item.a} && ip.addr==${item.b}`;
}

export function endpointFilter(ip: string): string {
  return `ip.addr==${ip}`;
}

export function portFilter(transport: string, port: number): string {
  const proto = transport.toLowerCase();
  return `${proto} && ${proto}.port==${port}`;
}

export function formatTableTotal(shown: number, total: number, lang: Lang = 'zh'): string {
  if (lang === 'en') {
    if (total > shown) {
      return `Showing first ${shown.toLocaleString('en-US')} of ${total.toLocaleString('en-US')}`;
    }
    return `${total.toLocaleString('en-US')} total`;
  }
  if (total > shown) {
    return `显示前 ${shown.toLocaleString('en-US')} 条，共 ${total.toLocaleString('en-US')} 条`;
  }
  return `共 ${total.toLocaleString('en-US')} 条`;
}

export function timelineLabels(startTs: string | null, bucketNs: number, count: number): string[] {
  if (!startTs || count <= 0) return [];
  const start = rfc3339ToNs(startTs);
  const step = BigInt(bucketNs);
  return Array.from({ length: count }, (_, index) => formatAxisTime(start + step * BigInt(index)));
}

export function bandRange(
  timestamps: Array<string | null>,
  bucketNs: number,
  startIndex: number,
  endIndex: number,
): { from: string; to: string } | null {
  if (timestamps.length === 0 || bucketNs <= 0) return null;
  const first = Math.max(0, Math.min(timestamps.length - 1, Math.min(startIndex, endIndex)));
  const last = Math.max(0, Math.min(timestamps.length - 1, Math.max(startIndex, endIndex)));
  const firstTs = timestamps[first];
  const lastTs = timestamps[last];
  if (!firstTs || !lastTs) return null;
  try {
    const fromNs = rfc3339ToNs(firstTs);
    const toNs = rfc3339ToNs(lastTs) + BigInt(bucketNs) - 1n;
    return { from: nsToRfc3339(fromNs), to: nsToRfc3339(toNs) };
  } catch {
    return null;
  }
}

export function isWithinRange(ts: string | null, from: string, to: string): boolean {
  if (!ts) return false;
  if (!from && !to) return true;
  try {
    const ns = rfc3339ToNs(ts);
    if (from && ns < rfc3339ToNs(from)) return false;
    if (to && ns > rfc3339ToNs(to)) return false;
    return true;
  } catch {
    return false;
  }
}
```

- [ ] **Step 4: 运行检查确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build`

Expected: PASS（TypeScript 无错误；Vitest 24 个文件 92 个测试通过；构建成功）。

- [ ] **Step 5: 提交**

```bash
git add web/src/i18n/messages.ts web/src/i18n/messages.test.ts web/src/lib/traffic.ts web/src/lib/traffic.test.ts
git commit -m "feat: extend i18n messages for workspace analysis pages"
```

---

### Task 2: 总览页面与组件翻译

**Files:**
- Modify: `web/src/pages/workspace/Overview/index.tsx`
- Modify: `web/src/pages/workspace/Overview/KpiCards.tsx`
- Modify: `web/src/pages/workspace/Overview/ProtocolDonut.tsx`
- Modify: `web/src/pages/workspace/Overview/TrafficTimeline.tsx`
- Modify: `web/src/pages/workspace/Overview/TopConversations.tsx`
- Modify: `web/src/pages/workspace/Overview/TopEndpoints.tsx`

**Interfaces:**
- Consumes: 任务 1 的 `overview.*`/`common.*` 词典键与既有 `useI18n`。
- Produces: 总览页与 5 个子组件的双语渲染（默认中文逐字不变）。

按完整文件替换六个组件，接入 `t()` 并保持查询键、ECharts 选项结构与交互不变。

- [ ] **Step 1: 实现总览页与组件本地化**

`web/src/pages/workspace/Overview/index.tsx`（完整文件）：

```tsx
import { useQuery } from '@tanstack/react-query';
import { Alert, Spin } from 'antd';
import { useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import { getConversationStats, getEndpointStats, getProtocolStats, getTimeline } from '../../../api/stats';
import type { Capture } from '../../../api/types';
import { useI18n } from '../../../i18n';
import { KpiCards } from './KpiCards';
import { ProtocolDonut } from './ProtocolDonut';
import { TopConversations } from './TopConversations';
import { TopEndpoints } from './TopEndpoints';
import { TrafficTimeline } from './TrafficTimeline';

function QueryError({ error }: { error: unknown }) {
  const { t } = useI18n();
  return <Alert type="error" showIcon message={t('overview.loadError')} description={errorMessage(error)} />;
}

export default function Overview() {
  const capture = useOutletContext<Capture>();
  const { t } = useI18n();
  const interval = isActiveStatus(capture.status) ? 1000 : false;

  const protocolsQuery = useQuery({
    queryKey: ['stats', 'protocols', capture.id],
    queryFn: () => getProtocolStats(capture.id),
    refetchInterval: interval,
  });
  const endpointsQuery = useQuery({
    queryKey: ['stats', 'endpoints', capture.id],
    queryFn: () => getEndpointStats(capture.id),
    refetchInterval: interval,
  });
  const conversationsQuery = useQuery({
    queryKey: ['stats', 'conversations', capture.id],
    queryFn: () => getConversationStats(capture.id),
    refetchInterval: interval,
  });
  const timelineQuery = useQuery({
    queryKey: ['stats', 'timeline', capture.id],
    queryFn: () => getTimeline(capture.id),
    refetchInterval: interval,
  });

  const protocols = protocolsQuery.data?.items ?? [];

  return (
    <div>
      {capture.status === 'queued' && capture.packet_count === 0 ? (
        <div style={{ padding: 32, textAlign: 'center', color: '#8b949e' }}>
          <Spin /> <span style={{ marginLeft: 8 }}>{t('overview.waiting')}</span>
        </div>
      ) : (
        <>
          <KpiCards capture={capture} endpoints={endpointsQuery.data} protocols={protocols} />
          <div className="chart-grid">
            {protocolsQuery.isError ? (
              <QueryError error={protocolsQuery.error} />
            ) : (
              <ProtocolDonut items={protocols} loading={protocolsQuery.isPending} />
            )}
            {timelineQuery.isError ? (
              <QueryError error={timelineQuery.error} />
            ) : (
              <TrafficTimeline items={timelineQuery.data?.items ?? []} loading={timelineQuery.isPending} />
            )}
          </div>
          <div className="chart-grid">
            {conversationsQuery.isError ? (
              <QueryError error={conversationsQuery.error} />
            ) : (
              <TopConversations items={conversationsQuery.data?.items ?? []} loading={conversationsQuery.isPending} />
            )}
            {endpointsQuery.isError ? (
              <QueryError error={endpointsQuery.error} />
            ) : (
              <TopEndpoints data={endpointsQuery.data} loading={endpointsQuery.isPending} />
            )}
          </div>
        </>
      )}
    </div>
  );
}
```

`web/src/pages/workspace/Overview/KpiCards.tsx`（完整文件）：

```tsx
import type { Capture, EndpointStats, ProtocolStat } from '../../../api/types';
import { formatBytes, formatCount, formatDuration, formatThroughput } from '../../../lib/format';
import { useI18n } from '../../../i18n';

export function KpiCards({
  capture,
  endpoints,
  protocols,
}: {
  capture: Capture;
  endpoints: EndpointStats | undefined;
  protocols: ProtocolStat[];
}) {
  const { t } = useI18n();
  const cards = [
    { label: t('overview.kpi.packets'), value: formatCount(capture.packet_count) },
    { label: t('overview.kpi.bytes'), value: formatBytes(capture.total_bytes) },
    { label: t('overview.kpi.duration'), value: formatDuration(capture.duration_s) },
    { label: t('overview.kpi.avgThroughput'), value: formatThroughput(capture.total_bytes, capture.duration_s) },
    { label: t('overview.kpi.ipEndpoints'), value: endpoints ? formatCount(endpoints.total) : '—' },
    { label: t('overview.kpi.protocols'), value: formatCount(protocols.length) },
  ];
  return (
    <div className="kpi-grid">
      {cards.map((card) => (
        <div className="kpi-card" key={card.label}>
          <div className="kpi-label">{card.label}</div>
          <div className="kpi-value">{card.value}</div>
        </div>
      ))}
    </div>
  );
}
```

`web/src/pages/workspace/Overview/ProtocolDonut.tsx`（完整文件）：

```tsx
import { useMemo, useState } from 'react';
import { Card, Empty, Segmented, Spin } from 'antd';
import type { EChartsOption } from 'echarts';
import type { ProtocolStat } from '../../../api/types';
import { EChart } from '../../../components/EChart';
import { formatCount, formatPercent } from '../../../lib/format';
import { protocolColor } from '../../../lib/protocol';
import { useI18n } from '../../../i18n';

type Mode = 'bytes' | 'packets';

export function ProtocolDonut({ items, loading }: { items: ProtocolStat[]; loading: boolean }) {
  const { t } = useI18n();
  const [mode, setMode] = useState<Mode>('bytes');
  const valueOf = (item: ProtocolStat) => (mode === 'bytes' ? item.bytes : item.packets);
  const total = items.reduce((sum, item) => sum + valueOf(item), 0);

  const option = useMemo<EChartsOption>(
    () => ({
      tooltip: { trigger: 'item' },
      series: [
        {
          type: 'pie',
          radius: ['58%', '82%'],
          center: ['50%', '50%'],
          avoidLabelOverlap: true,
          label: { show: false },
          itemStyle: { borderColor: '#161b22', borderWidth: 1 },
          data: items.map((item) => ({
            name: item.name,
            value: valueOf(item),
            itemStyle: { color: protocolColor(item.name) },
          })),
        },
      ],
    }),
    [items, mode],
  );

  let body;
  if (loading && items.length === 0) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (items.length === 0) {
    body = <Empty description={t('overview.protocols.empty')} />;
  } else {
    body = (
      <div className="donut-layout">
        <div className="donut-chart">
          <EChart option={option} height={240} />
        </div>
        <div className="donut-legend">
          {items.map((item) => (
            <div className="legend-row" key={item.name}>
              <span className="legend-dot" style={{ background: protocolColor(item.name) }} />
              <span className="legend-name">{item.name}</span>
              <span className="legend-value">{formatCount(valueOf(item))}</span>
              <span className="legend-percent">{formatPercent(valueOf(item), total)}</span>
            </div>
          ))}
        </div>
      </div>
    );
  }

  return (
    <Card
      title={t('overview.protocols.title')}
      extra={
        <Segmented
          size="small"
          value={mode}
          options={[
            { label: t('overview.mode.byBytes'), value: 'bytes' },
            { label: t('overview.mode.byPackets'), value: 'packets' },
          ]}
          onChange={(value) => setMode(value as Mode)}
        />
      }
    >
      {body}
    </Card>
  );
}
```

`web/src/pages/workspace/Overview/TrafficTimeline.tsx`（完整文件）：

```tsx
import { useMemo, useState } from 'react';
import { Card, Empty, Segmented, Spin } from 'antd';
import type { EChartsOption } from 'echarts';
import type { TimelineBucket } from '../../../api/types';
import { EChart } from '../../../components/EChart';
import { formatAxisTime, rfc3339ToNs } from '../../../lib/time';
import { useI18n } from '../../../i18n';

type Mode = 'packets' | 'bytes';

export function TrafficTimeline({ items, loading }: { items: TimelineBucket[]; loading: boolean }) {
  const { t } = useI18n();
  const [mode, setMode] = useState<Mode>('packets');

  const option = useMemo<EChartsOption>(() => {
    const labels = items.map((bucket) => {
      if (!bucket.ts) return '';
      try {
        return formatAxisTime(rfc3339ToNs(bucket.ts));
      } catch {
        return '';
      }
    });
    const values = items.map((bucket) => (mode === 'packets' ? bucket.packets : bucket.bytes));
    return {
      grid: { left: 64, right: 16, top: 20, bottom: 32 },
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      xAxis: {
        type: 'category',
        data: labels,
        axisLabel: { color: '#8b949e', hideOverlap: true },
        axisLine: { lineStyle: { color: '#2a313a' } },
      },
      yAxis: {
        type: 'value',
        axisLabel: { color: '#8b949e' },
        splitLine: { lineStyle: { color: '#21262d' } },
      },
      series: [
        {
          name: mode === 'packets' ? t('overview.timeline.seriesPackets') : t('overview.timeline.seriesBytes'),
          type: 'bar',
          data: values,
          itemStyle: { color: '#3b82f6' },
          barMaxWidth: 18,
        },
      ],
    };
  }, [items, mode, t]);

  let body;
  if (loading && items.length === 0) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (items.length === 0) {
    body = <Empty description={t('overview.timeline.empty')} />;
  } else {
    body = <EChart option={option} height={260} />;
  }

  return (
    <Card
      title={t('overview.timeline.title')}
      extra={
        <Segmented
          size="small"
          value={mode}
          options={[
            { label: t('overview.mode.byPackets'), value: 'packets' },
            { label: t('overview.mode.byBytes'), value: 'bytes' },
          ]}
          onChange={(value) => setMode(value as Mode)}
        />
      }
    >
      {body}
    </Card>
  );
}
```

`web/src/pages/workspace/Overview/TopConversations.tsx`（完整文件）：

```tsx
import { Card, Empty, Spin, Tag } from 'antd';
import type { ConversationStat } from '../../../api/types';
import { formatBytes, formatCount, ratioPercent } from '../../../lib/format';
import { protocolColor } from '../../../lib/protocol';
import { useI18n } from '../../../i18n';

export function TopConversations({ items, loading }: { items: ConversationStat[]; loading: boolean }) {
  const { t } = useI18n();
  const maxBytes = items.reduce((max, item) => Math.max(max, item.bytes), 0);

  let body;
  if (loading && items.length === 0) {
    body = (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  } else if (items.length === 0) {
    body = <Empty description={t('overview.conversations.empty')} />;
  } else {
    body = (
      <div>
        <div className="top-list-row header">
          <span>{t('common.endpointA')}</span>
          <span>{t('common.endpointB')}</span>
          <span>{t('common.transport')}</span>
          <span className="num">{t('common.packets')}</span>
          <span className="num">{t('common.bytes')}</span>
          <span>{t('common.share')}</span>
        </div>
        {items.map((item) => (
          <div className="top-list-row" key={`${item.transport}-${item.a}-${item.b}`}>
            <span className="ellipsis mono" title={item.a}>
              {item.a}
            </span>
            <span className="ellipsis mono" title={item.b}>
              {item.b}
            </span>
            <span>
              <Tag color={protocolColor(item.transport)} style={{ marginInlineEnd: 0 }}>
                {item.transport || '—'}
              </Tag>
            </span>
            <span className="num mono">{formatCount(item.packets)}</span>
            <span className="num mono">{formatBytes(item.bytes)}</span>
            <span className="ratio-bar" title={`${ratioPercent(item.bytes, maxBytes).toFixed(1)}%`}>
              <span className="ratio-fill" style={{ width: `${ratioPercent(item.bytes, maxBytes)}%` }} />
            </span>
          </div>
        ))}
      </div>
    );
  }

  return <Card title={t('overview.conversations.title')}>{body}</Card>;
}
```

`web/src/pages/workspace/Overview/TopEndpoints.tsx`（完整文件）：

```tsx
import { Card, Empty, Spin } from 'antd';
import type { EndpointStats as EndpointStatsData } from '../../../api/types';
import { formatBytes, formatCount, ratioPercent } from '../../../lib/format';
import { useI18n } from '../../../i18n';

export function TopEndpoints({ data, loading }: { data: EndpointStatsData | undefined; loading: boolean }) {
  const { t } = useI18n();
  const items = data?.items ?? [];
  const maxBytes = items.reduce((max, item) => Math.max(max, item.bytes), 0);

  let body;
  if (loading && items.length === 0) {
    body = (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  } else if (items.length === 0) {
    body = <Empty description={t('overview.endpoints.empty')} />;
  } else {
    body = (
      <div>
        <div className="top-list-row endpoint header">
          <span>{t('overview.endpoints.colAddress')}</span>
          <span className="num">{t('common.packets')}</span>
          <span className="num">{t('common.bytes')}</span>
          <span>{t('overview.endpoints.colSplit')}</span>
          <span>{t('common.share')}</span>
        </div>
        {items.map((item) => (
          <div className="top-list-row endpoint" key={item.ip}>
            <span className="ellipsis mono" title={item.ip}>
              {item.ip}
            </span>
            <span className="num mono">{formatCount(item.packets)}</span>
            <span className="num mono">{formatBytes(item.bytes)}</span>
            <span className="ellipsis mono" title={t('overview.endpoints.titleSplit')}>
              ↑ {formatCount(item.packets_tx)} / {formatBytes(item.bytes_tx)} · ↓ {formatCount(item.packets_rx)} /{' '}
              {formatBytes(item.bytes_rx)}
            </span>
            <span className="ratio-bar" title={`${ratioPercent(item.bytes, maxBytes).toFixed(1)}%`}>
              <span className="ratio-fill" style={{ width: `${ratioPercent(item.bytes, maxBytes)}%` }} />
            </span>
          </div>
        ))}
      </div>
    );
  }

  const totalText = data ? t('overview.endpoints.total', { count: formatCount(data.total) }) : '';
  return <Card title={`${t('overview.endpoints.title')}${totalText}`}>{body}</Card>;
}
```

- [ ] **Step 2: 运行检查确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build`

Expected: PASS（TypeScript 无错误；Vitest 24 个文件 92 个测试通过；构建成功；英文界面由任务 5 的 Playwright 覆盖）。

- [ ] **Step 3: 提交**

```bash
git add web/src/pages/workspace/Overview/index.tsx web/src/pages/workspace/Overview/KpiCards.tsx web/src/pages/workspace/Overview/ProtocolDonut.tsx web/src/pages/workspace/Overview/TrafficTimeline.tsx web/src/pages/workspace/Overview/TopConversations.tsx web/src/pages/workspace/Overview/TopEndpoints.tsx
git commit -m "feat: localize overview page and components"
```

---

### Task 3: 数据包工作台与子组件翻译（含快捷 chips）

**Files:**
- Modify: `web/src/lib/packetChips.ts`
- Test: `web/src/lib/packetChips.test.ts`
- Modify: `web/src/pages/workspace/Packets/index.tsx`
- Modify: `web/src/pages/workspace/Packets/FilterBar.tsx`
- Modify: `web/src/pages/workspace/Packets/TimeRangeBrush.tsx`
- Modify: `web/src/pages/workspace/Packets/ProtocolTree.tsx`
- Modify: `web/src/pages/workspace/Packets/HexView.tsx`

**Interfaces:**
- Consumes: 任务 1 的 `packets.*`/`common.*` 词典键与 `useI18n`；既有 `PacketQuery`/过滤表达式/查询键。
- Produces: `PacketChip.labelKey`（`MessageKey`）与 `packets.chip.*` 标签；数据包页及 FilterBar/TimeRangeBrush/ProtocolTree/HexView 双语渲染。

先更新 `packetChips.test.ts` 确认 RED（`label` 字段不再存在/英文标签缺失），再改辅助与页面组件。

- [ ] **Step 1: 写失败测试**

`web/src/lib/packetChips.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import { translate } from '../i18n/messages';
import { activeChipKey, PACKET_CHIPS } from './packetChips';

describe('PACKET_CHIPS', () => {
  it('starts with the all chip and covers the PacketLens quick chips in both languages', () => {
    expect(PACKET_CHIPS[0]).toEqual({ key: 'all', labelKey: 'packets.chip.all', expression: '' });
    const labels = PACKET_CHIPS.map((chip) => translate('zh', chip.labelKey));
    for (const label of [
      '全部',
      'TCP',
      'UDP',
      'HTTP 请求',
      'DNS',
      'TLS 握手',
      'SYN 无 ACK',
      '重传',
      'RST',
      '零窗口',
      'ARP',
      'ICMP',
      '广播',
      '畸形',
      '校验错',
      '载荷 > 0',
      'IPv6',
      'DHCP',
      '明文端口',
    ]) {
      expect(labels).toContain(label);
    }
    const english = PACKET_CHIPS.map((chip) => translate('en', chip.labelKey));
    expect(english).toContain('All');
    expect(english).toContain('HTTP Request');
    expect(english).toContain('Retransmission');
    expect(english).toContain('Plaintext ports');
    expect(new Set(PACKET_CHIPS.map((chip) => chip.labelKey)).size).toBe(PACKET_CHIPS.length);
    const expressions = PACKET_CHIPS.filter((chip) => chip.key !== 'all').map((chip) => chip.expression);
    expect(new Set(expressions).size).toBe(expressions.length);
    expect(expressions.every((expression) => expression.trim().length > 0)).toBe(true);
  });

  it('matches only exact preset expressions', () => {
    expect(activeChipKey('')).toBe('all');
    expect(activeChipKey('  ')).toBe('all');
    expect(activeChipKey('tcp')).toBe('tcp');
    expect(activeChipKey(' tls.handshake ')).toBe('tls_handshake');
    expect(activeChipKey('tcp.port==443')).toBeNull();
  });
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm test`

Expected: FAIL（`PACKET_CHIPS[0]` 仍含 `label` 且无 `labelKey`；`translate('en', chip.labelKey)` 得到未定义/缺英文标签）。

- [ ] **Step 3: 实现标签键与数据包页本地化**

`web/src/lib/packetChips.ts`（完整文件）：

```ts
import type { MessageKey } from '../i18n/messages';

export interface PacketChip {
  key: string;
  labelKey: MessageKey;
  expression: string;
}

export const PACKET_CHIPS: PacketChip[] = [
  { key: 'all', labelKey: 'packets.chip.all', expression: '' },
  { key: 'tcp', labelKey: 'packets.chip.tcp', expression: 'tcp' },
  { key: 'udp', labelKey: 'packets.chip.udp', expression: 'udp' },
  { key: 'http_request', labelKey: 'packets.chip.httpRequest', expression: 'http.request' },
  { key: 'dns', labelKey: 'packets.chip.dns', expression: 'dns' },
  { key: 'tls_handshake', labelKey: 'packets.chip.tlsHandshake', expression: 'tls.handshake' },
  { key: 'syn_no_ack', labelKey: 'packets.chip.synNoAck', expression: 'tcp.flags.syn && !tcp.flags.ack' },
  { key: 'retrans', labelKey: 'packets.chip.retrans', expression: 'tcp.analysis.retransmission' },
  { key: 'rst', labelKey: 'packets.chip.rst', expression: 'tcp.flags.rst' },
  { key: 'zero_window', labelKey: 'packets.chip.zeroWindow', expression: 'tcp.analysis.zero_window' },
  { key: 'arp', labelKey: 'packets.chip.arp', expression: 'arp' },
  { key: 'icmp', labelKey: 'packets.chip.icmp', expression: 'icmp || icmpv6' },
  { key: 'broadcast', labelKey: 'packets.chip.broadcast', expression: 'broadcast' },
  { key: 'malformed', labelKey: 'packets.chip.malformed', expression: 'malformed' },
  { key: 'checksum_bad', labelKey: 'packets.chip.checksumBad', expression: 'checksum_bad' },
  { key: 'payload', labelKey: 'packets.chip.payloadPositive', expression: 'payload_len > 0' },
  { key: 'ipv6', labelKey: 'packets.chip.ipv6', expression: 'ipv6' },
  { key: 'dhcp', labelKey: 'packets.chip.dhcp', expression: 'dhcp' },
  { key: 'plaintext', labelKey: 'packets.chip.plaintext', expression: 'plaintext' },
];

export function activeChipKey(filter: string): string | null {
  const normalized = filter.trim();
  if (normalized === '') return 'all';
  return PACKET_CHIPS.find((chip) => chip.expression === normalized)?.key ?? null;
}
```

`web/src/pages/workspace/Packets/index.tsx`（完整文件）：

```tsx
import { useCallback, useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Alert, Button, Dropdown, Segmented, Spin, Table } from 'antd';
import type { TableProps } from 'antd';
import { useOutletContext, useSearchParams } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import { getPacket, listPackets, packetExportUrl } from '../../../api/packets';
import { getTimeline } from '../../../api/stats';
import type { Capture, Packet } from '../../../api/types';
import { formatCount } from '../../../lib/format';
import {
  defaultPacketQuery,
  PAGE_SIZES,
  parsePacketQuery,
  serializePacketQuery,
  toApiParams,
  type PacketQuery,
  type PacketSort,
} from '../../../lib/filters';
import { protocolColor } from '../../../lib/protocol';
import { formatAbsoluteNs, formatRelativeNs, rfc3339ToNs } from '../../../lib/time';
import { useI18n } from '../../../i18n';
import { FilterBar } from './FilterBar';
import { PacketDetail } from './PacketDetail';
import { TimeRangeBrush } from './TimeRangeBrush';

type TimeMode = 'relative' | 'absolute';

function triggerDownload(url: string) {
  const link = document.createElement('a');
  link.href = url;
  link.download = '';
  document.body.appendChild(link);
  link.click();
  link.remove();
}

export default function Packets() {
  const capture = useOutletContext<Capture>();
  const { t } = useI18n();
  const [searchParams, setSearchParams] = useSearchParams();
  const query = useMemo(() => parsePacketQuery(searchParams.toString()), [searchParams]);
  const apiParams = useMemo(() => toApiParams(query).toString(), [query]);
  const [timeMode, setTimeMode] = useState<TimeMode>('relative');

  const packetsQuery = useQuery({
    queryKey: ['packets', capture.id, apiParams],
    queryFn: () => listPackets(capture.id, query),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const timelineQuery = useQuery({
    queryKey: ['stats', 'timeline', capture.id],
    queryFn: () => getTimeline(capture.id),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const selectedId = query.packetId;
  const detailQuery = useQuery({
    queryKey: ['packet', selectedId],
    queryFn: () => getPacket(selectedId as number),
    enabled: selectedId !== null,
    staleTime: 5 * 60 * 1000,
  });

  const updateQuery = useCallback(
    (next: PacketQuery, replace = false) => {
      setSearchParams(new URLSearchParams(serializePacketQuery(next)), { replace });
    },
    [setSearchParams],
  );

  const items = packetsQuery.data?.items ?? [];

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'ArrowUp' && event.key !== 'ArrowDown') return;
      const target = event.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.isContentEditable ||
          target.closest('.ant-select'))
      ) {
        return;
      }
      if (items.length === 0) return;
      event.preventDefault();
      const currentIndex = items.findIndex((packet) => packet.id === query.packetId);
      let nextIndex: number;
      if (currentIndex === -1) {
        nextIndex = event.key === 'ArrowDown' ? 0 : items.length - 1;
      } else {
        nextIndex = Math.min(
          items.length - 1,
          Math.max(0, currentIndex + (event.key === 'ArrowDown' ? 1 : -1)),
        );
      }
      const next = items[nextIndex];
      if (next.id !== query.packetId) {
        updateQuery({ ...query, packetId: next.id }, true);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [items, query, updateQuery]);

  let baseNs: bigint | null = null;
  if (capture.first_ts) {
    try {
      baseNs = rfc3339ToNs(capture.first_ts);
    } catch {
      baseNs = null;
    }
  }

  const formatPacketTime = (packet: Packet): string => {
    try {
      const ns = BigInt(packet.ts_ns);
      if (timeMode === 'absolute') return formatAbsoluteNs(ns);
      const base = baseNs ?? ns;
      return formatRelativeNs(ns, base);
    } catch {
      return packet.timestamp;
    }
  };

  const sortOrderFor = (key: PacketSort): 'ascend' | 'descend' | null => {
    if (query.sort !== key) return null;
    return query.order === 'asc' ? 'ascend' : 'descend';
  };

  const columns: TableProps<Packet>['columns'] = [
    { title: t('packets.col.seq'), key: 'seq', dataIndex: 'seq', width: 80, align: 'right', sorter: true, sortOrder: sortOrderFor('seq') },
    {
      title: t('packets.col.time'),
      key: 'time',
      width: 190,
      sorter: true,
      sortOrder: sortOrderFor('time'),
      render: (_, packet) => <span className="mono">{formatPacketTime(packet)}</span>,
    },
    { title: t('packets.col.src'), key: 'src', dataIndex: 'src', ellipsis: true, sorter: true, sortOrder: sortOrderFor('src') },
    {
      title: t('packets.col.srcPort'),
      key: 'src_port',
      dataIndex: 'src_port',
      width: 90,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('src_port'),
      render: (value: number | null) => <span className="mono">{value ?? '—'}</span>,
    },
    { title: t('packets.col.dst'), key: 'dst', dataIndex: 'dst', ellipsis: true, sorter: true, sortOrder: sortOrderFor('dst') },
    {
      title: t('packets.col.dstPort'),
      key: 'dst_port',
      dataIndex: 'dst_port',
      width: 90,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('dst_port'),
      render: (value: number | null) => <span className="mono">{value ?? '—'}</span>,
    },
    {
      title: t('packets.col.protocol'),
      key: 'protocol',
      dataIndex: 'protocol',
      width: 100,
      sorter: true,
      sortOrder: sortOrderFor('protocol'),
      render: (value: string) => (
        <span style={{ color: protocolColor(value), fontWeight: 500 }}>{value || '—'}</span>
      ),
    },
    {
      title: t('packets.col.length'),
      key: 'length',
      dataIndex: 'wire_len',
      width: 90,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('length'),
      render: (value: number) => <span className="mono">{value}</span>,
    },
    {
      title: 'Info',
      key: 'info',
      dataIndex: 'info',
      ellipsis: true,
      render: (value: string) => <span className="mono">{value}</span>,
    },
  ];

  const handleTableChange: TableProps<Packet>['onChange'] = (_pagination, _filters, sorter, extra) => {
    if (extra.action !== 'sort') return;
    const result = Array.isArray(sorter) ? sorter[0] : sorter;
    if (!result?.order) {
      updateQuery({ ...query, sort: 'seq', order: 'asc', page: 1, packetId: null });
      return;
    }
    const sort = (result.columnKey ?? 'seq') as PacketSort;
    updateQuery({
      ...query,
      sort,
      order: result.order === 'ascend' ? 'asc' : 'desc',
      page: 1,
      packetId: null,
    });
  };

  return (
    <div className="packet-layout">
      <TimeRangeBrush
        items={timelineQuery.data?.items ?? []}
        bucketNs={timelineQuery.data?.bucket_ns ?? 0}
        loading={timelineQuery.isPending}
        from={query.from}
        to={query.to}
        onChange={(from, to) => updateQuery({ ...query, from, to, page: 1, packetId: null })}
        onClear={() => updateQuery({ ...query, from: '', to: '', page: 1, packetId: null })}
      />
      <FilterBar
        query={query}
        protocolOptions={(capture.protocols ?? []).map((item) => item.name)}
        onApply={(filters) => updateQuery({ ...query, ...filters, page: 1, packetId: null })}
        onReset={() => updateQuery({ ...defaultPacketQuery(), pageSize: query.pageSize })}
      />
      {packetsQuery.isError && (
        <Alert type="error" showIcon message={t('packets.loadError')} description={errorMessage(packetsQuery.error)} />
      )}
      <div className="table-toolbar">
        <div className="table-toolbar-left">
          <span style={{ color: '#8b949e', fontSize: 13 }}>{t('packets.timeDisplay')}</span>
          <Segmented
            size="small"
            value={timeMode}
            options={[
              { label: t('packets.relative'), value: 'relative' },
              { label: t('packets.absolute'), value: 'absolute' },
            ]}
            onChange={(value) => setTimeMode(value as TimeMode)}
          />
        </div>
        <div className="table-toolbar-right">
          <span className="page-subtitle">{t('packets.kbdHint')}</span>
          <Dropdown
            disabled={packetsQuery.isError}
            menu={{
              items: [
                { key: 'csv', label: t('packets.exportCsv') },
                { key: 'pcap', label: t('packets.exportPcap') },
              ],
              onClick: ({ key }) => triggerDownload(packetExportUrl(capture.id, query, key as 'csv' | 'pcap')),
            }}
          >
            <Button size="small">{t('packets.export')}</Button>
          </Dropdown>
        </div>
      </div>
      <Table<Packet>
        rowKey="id"
        size="small"
        className="packet-table"
        columns={columns}
        dataSource={items}
        loading={packetsQuery.isPending}
        onChange={handleTableChange}
        onRow={(packet) => ({
          onClick: () => updateQuery({ ...query, packetId: packet.id }, true),
          style: { cursor: 'pointer' },
        })}
        rowClassName={(packet) => (packet.id === query.packetId ? 'packet-row-selected' : '')}
        pagination={{
          current: query.page,
          pageSize: query.pageSize,
          total: packetsQuery.data?.total ?? 0,
          showSizeChanger: true,
          pageSizeOptions: PAGE_SIZES.map(String),
          showTotal: (total) => t('packets.total', { total: formatCount(total) }),
          onChange: (page, pageSize) => {
            if (pageSize !== query.pageSize) {
              updateQuery({ ...query, page: 1, pageSize, packetId: null });
            } else {
              updateQuery({ ...query, page, packetId: null });
            }
          },
        }}
        scroll={{ x: 1250 }}
      />
      {selectedId === null ? (
        <div className="detail-placeholder">{t('packets.placeholder')}</div>
      ) : detailQuery.isPending ? (
        <div style={{ textAlign: 'center', padding: 32 }}>
          <Spin />
        </div>
      ) : detailQuery.isError ? (
        <Alert type="error" showIcon message={t('packets.detailError')} description={errorMessage(detailQuery.error)} />
      ) : detailQuery.data ? (
        <PacketDetail detail={detailQuery.data} />
      ) : null}
    </div>
  );
}
```

`web/src/pages/workspace/Packets/FilterBar.tsx`（完整文件）：

```tsx
import { useEffect, useState } from 'react';
import { App, Button, Input, Select } from 'antd';
import { activeChipKey, PACKET_CHIPS } from '../../../lib/packetChips';
import type { PacketQuery } from '../../../lib/filters';
import { useI18n } from '../../../i18n';

interface Filters {
  protocols: string[];
  ip: string;
  port: string;
  q: string;
  filter: string;
}


export function FilterBar({
  query,
  protocolOptions,
  onApply,
  onReset,
}: {
  query: PacketQuery;
  protocolOptions: string[];
  onApply: (filters: Filters) => void;
  onReset: () => void;
}) {
  const { message } = App.useApp();
  const { t } = useI18n();
  const [protocols, setProtocols] = useState<string[]>(query.protocols);
  const [ip, setIp] = useState(query.ip);
  const [port, setPort] = useState(query.port);
  const [q, setQ] = useState(query.q);
  const [filter, setFilter] = useState(query.filter);
  const appliedProtocols = query.protocols.join(',');

  useEffect(() => {
    setProtocols(query.protocols);
    setIp(query.ip);
    setPort(query.port);
    setQ(query.q);
    setFilter(query.filter);
  }, [appliedProtocols, query.ip, query.port, query.q, query.filter]);

  const collect = (): Filters | null => {
    const portText = port.trim();
    if (portText !== '') {
      if (!/^\d+$/.test(portText) || Number(portText) > 65535) {
        message.error(t('packets.portError'));
        return null;
      }
    }
    return { protocols, ip: ip.trim(), port: portText, q: q.trim(), filter: filter.trim() };
  };

  const apply = () => {
    const filters = collect();
    if (filters) onApply(filters);
  };

  const applyChip = (expression: string) => {
    const filters = collect();
    if (!filters) return;
    setFilter(expression);
    onApply({ ...filters, filter: expression });
  };

  const chipKey = activeChipKey(query.filter);

  return (
    <div className="filter-panel">
      <div className="filter-expression-row">
        <span className="filter-label">FILTER</span>
        <Input
          placeholder={t('packets.filterPlaceholder')}
          value={filter}
          allowClear
          onChange={(e) => setFilter(e.target.value)}
          onPressEnter={apply}
        />
      </div>
      <div className="filter-bar">
        <Select
          mode="multiple"
          allowClear
          placeholder={t('packets.filter.protocols')}
          value={protocols}
          options={protocolOptions.map((name) => ({ label: name, value: name }))}
          onChange={(value: string[]) => setProtocols(value)}
          style={{ minWidth: 240 }}
          maxTagCount="responsive"
        />
        <Input
          placeholder={t('packets.filter.address')}
          value={ip}
          allowClear
          onChange={(e) => setIp(e.target.value)}
          onPressEnter={apply}
          style={{ width: 180 }}
        />
        <Input
          placeholder={t('packets.filter.port')}
          value={port}
          allowClear
          onChange={(e) => setPort(e.target.value)}
          onPressEnter={apply}
          style={{ width: 150 }}
        />
        <Input
          placeholder={t('packets.filter.keyword')}
          value={q}
          allowClear
          onChange={(e) => setQ(e.target.value)}
          onPressEnter={apply}
          style={{ width: 180 }}
        />
        <Button type="primary" onClick={apply}>
          {t('common.apply')}
        </Button>
        <Button
          onClick={() => {
            setProtocols([]);
            setIp('');
            setPort('');
            setQ('');
            setFilter('');
            onReset();
          }}
        >
          {t('common.reset')}
        </Button>
      </div>
      <div className="filter-chips">
        {PACKET_CHIPS.map((chip) => (
          <Button
            key={chip.key}
            size="small"
            type={chipKey === chip.key ? 'primary' : 'default'}
            onClick={() => applyChip(chip.expression)}
          >
            {t(chip.labelKey)}
          </Button>
        ))}
      </div>
    </div>
  );
}
```

`web/src/pages/workspace/Packets/TimeRangeBrush.tsx`（完整文件）：

```tsx
import { useState } from 'react';
import { Button, Spin } from 'antd';
import type { TimelineBucket } from '../../../api/types';
import { formatLocalDateTime } from '../../../lib/time';
import { bandRange, isWithinRange } from '../../../lib/traffic';
import { useI18n } from '../../../i18n';

function indexAt(clientX: number, element: HTMLDivElement, count: number): number {
  const rect = element.getBoundingClientRect();
  if (rect.width <= 0 || count === 0) return 0;
  const ratio = (clientX - rect.left) / rect.width;
  return Math.max(0, Math.min(count - 1, Math.floor(ratio * count)));
}

export function TimeRangeBrush({
  items,
  bucketNs,
  loading,
  from,
  to,
  onChange,
  onClear,
}: {
  items: TimelineBucket[];
  bucketNs: number;
  loading: boolean;
  from: string;
  to: string;
  onChange: (from: string, to: string) => void;
  onClear: () => void;
}) {
  const { t } = useI18n();
  const [dragStart, setDragStart] = useState<number | null>(null);
  const [dragEnd, setDragEnd] = useState<number | null>(null);
  const maxPackets = items.reduce((max, item) => Math.max(max, item.packets), 0);
  const timestamps = items.map((item) => item.ts);
  const active = Boolean(from || to);

  const releaseCapture = (event: React.PointerEvent<HTMLDivElement>) => {
    try {
      if (event.currentTarget.hasPointerCapture(event.pointerId)) {
        event.currentTarget.releasePointerCapture(event.pointerId);
      }
    } catch {
      // Pointer capture may already be gone if the browser cancelled the gesture.
    }
  };

  const handlePointerDown = (event: React.PointerEvent<HTMLDivElement>) => {
    if (event.button !== 0 || items.length === 0) return;
    const index = indexAt(event.clientX, event.currentTarget, items.length);
    event.currentTarget.setPointerCapture(event.pointerId);
    setDragStart(index);
    setDragEnd(index);
  };

  const handlePointerMove = (event: React.PointerEvent<HTMLDivElement>) => {
    if (dragStart === null) return;
    setDragEnd(indexAt(event.clientX, event.currentTarget, items.length));
  };

  const handlePointerUp = (event: React.PointerEvent<HTMLDivElement>) => {
    releaseCapture(event);
    if (dragStart === null) return;
    const end = indexAt(event.clientX, event.currentTarget, items.length);
    const start = dragStart;
    setDragStart(null);
    setDragEnd(null);
    const range = bandRange(timestamps, bucketNs, start, end);
    if (range) onChange(range.from, range.to);
  };

  const handlePointerCancel = (event: React.PointerEvent<HTMLDivElement>) => {
    releaseCapture(event);
    setDragStart(null);
    setDragEnd(null);
  };

  const handleDoubleClick = () => {
    if (active) onClear();
  };

  const previewStart = dragStart !== null && dragEnd !== null ? Math.min(dragStart, dragEnd) : null;
  const previewEnd = dragStart !== null && dragEnd !== null ? Math.max(dragStart, dragEnd) : null;

  return (
    <div className="time-range-panel">
      <div className="time-range-head">
        <span className="filter-label">{t('packets.timeRange.title')}</span>
        <span className="page-subtitle">
          {active
            ? `${from ? formatLocalDateTime(from) : t('packets.timeRange.earliest')} — ${to ? formatLocalDateTime(to) : t('packets.timeRange.latest')}`
            : t('packets.timeRange.hint')}
        </span>
        {active && (
          <Button size="small" onClick={onClear}>
            {t('packets.timeRange.clear')}
          </Button>
        )}
      </div>
      {loading && items.length === 0 ? (
        <Spin size="small" />
      ) : items.length === 0 ? (
        <span className="page-subtitle">{t('packets.timeRange.empty')}</span>
      ) : (
        <div
          className="time-range-brush"
          data-testid="time-range-brush"
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerCancel={handlePointerCancel}
          onDoubleClick={handleDoubleClick}
          title={t('packets.timeRange.tooltip')}
        >
          {items.map((item, index) => {
            const selected = active && isWithinRange(item.ts, from, to);
            const preview = previewStart !== null && previewEnd !== null && index >= previewStart && index <= previewEnd;
            const height = maxPackets > 0 ? Math.max(4, Math.round((item.packets / maxPackets) * 100)) : 4;
            return (
              <div
                key={item.ts ?? index}
                data-bucket-index={index}
                className={`time-range-bar${selected ? ' selected' : ''}${preview ? ' preview' : ''}`}
                style={{ height: `${height}%` }}
                title={t('packets.timeRange.bucket', { packets: item.packets, bytes: item.bytes })}
              />
            );
          })}
        </div>
      )}
    </div>
  );
}
```

`web/src/pages/workspace/Packets/ProtocolTree.tsx`（完整文件）：

```tsx
import { useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { Button } from 'antd';
import type { TreeNode } from '../../../api/types';
import {
  allExpandableKeys,
  ancestorKeys,
  collapseAllKeys,
  defaultExpandedKeys,
  nodeLabel,
} from '../../../lib/tree';
import { useI18n } from '../../../i18n';

export function ProtocolTree({
  root,
  selectedKey,
  onHover,
  onSelect,
}: {
  root: TreeNode;
  selectedKey: string | null;
  onHover: (node: TreeNode | null) => void;
  onSelect: (key: string, node: TreeNode) => void;
}) {
  const { t } = useI18n();
  const [expanded, setExpanded] = useState<Set<string>>(() => defaultExpandedKeys(root));
  const rowRefs = useRef<Map<string, HTMLDivElement>>(new Map());
  const pendingScroll = useRef<string | null>(null);

  useEffect(() => {
    setExpanded(defaultExpandedKeys(root));
  }, [root]);

  useEffect(() => {
    if (!selectedKey) {
      pendingScroll.current = null;
      return;
    }
    pendingScroll.current = selectedKey;
    setExpanded((prev) => {
      const next = new Set(prev);
      for (const key of ancestorKeys(selectedKey)) next.add(key);
      return next;
    });
  }, [selectedKey]);

  useEffect(() => {
    const key = pendingScroll.current;
    if (!key) return;
    const row = rowRefs.current.get(key);
    if (!row) return;
    row.scrollIntoView({ block: 'nearest' });
    pendingScroll.current = null;
  }, [selectedKey, expanded]);

  const toggle = (key: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const rows: ReactNode[] = [];
  const renderNode = (node: TreeNode, key: string, depth: number) => {
    const children = node.children ?? [];
    const hasChildren = children.length > 0;
    const open = expanded.has(key);
    const label = nodeLabel(node);
    rows.push(
      <div
        key={key}
        data-tree-key={key}
        ref={(el) => {
          if (el) rowRefs.current.set(key, el);
          else rowRefs.current.delete(key);
        }}
        className={`tree-row${selectedKey === key ? ' selected' : ''}`}
        style={{ paddingLeft: 8 + depth * 16 }}
        onMouseEnter={() => onHover(node.length > 0 ? node : null)}
        onMouseLeave={() => onHover(null)}
        onClick={(event) => {
          event.stopPropagation();
          onSelect(key, node);
        }}
      >
        {hasChildren ? (
          <span
            className="tree-caret"
            onClick={(event) => {
              event.stopPropagation();
              toggle(key);
            }}
          >
            {open ? '▾' : '▸'}
          </span>
        ) : (
          <span className="tree-caret empty">·</span>
        )}
        <span className="tree-label" title={label}>{label}</span>
      </div>,
    );
    if (hasChildren && open) {
      children.forEach((child, index) => renderNode(child, key ? `${key}.${index}` : String(index), depth + 1));
    }
  };
  renderNode(root, '', 0);

  return (
    <>
      <div className="panel-header">
        <span>{t('packets.tree.title')}</span>
        <span style={{ display: 'inline-flex', gap: 6 }}>
          <Button size="small" onClick={() => setExpanded(allExpandableKeys(root))}>
            {t('packets.tree.expandAll')}
          </Button>
          <Button size="small" onClick={() => setExpanded(collapseAllKeys(root))}>
            {t('packets.tree.collapseAll')}
          </Button>
        </span>
      </div>
      <div className="tree-body">{rows}</div>
    </>
  );
}
```

`web/src/pages/workspace/Packets/HexView.tsx`（完整文件）：

```tsx
import { useEffect, useMemo, useRef } from 'react';
import { Empty } from 'antd';
import { BYTES_PER_ROW, byteAscii, byteHex, hexRows } from '../../../lib/hex';
import type { ByteRange } from '../../../lib/tree';
import { useI18n } from '../../../i18n';

export function HexView({
  bytes,
  highlight,
  scrollRange,
  onSelectByte,
}: {
  bytes: Uint8Array;
  highlight: ByteRange | null;
  scrollRange: ByteRange | null;
  onSelectByte: (index: number) => void;
}) {
  const { t } = useI18n();
  const rows = useMemo(() => hexRows(bytes), [bytes]);
  const bodyRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!scrollRange || !bodyRef.current) return;
    const rowOffset = Math.floor(scrollRange.start / BYTES_PER_ROW) * BYTES_PER_ROW;
    const row = bodyRef.current.querySelector<HTMLElement>(`[data-row-offset="${rowOffset}"]`);
    row?.scrollIntoView({ block: 'nearest' });
  }, [scrollRange]);

  const isHighlighted = (index: number) =>
    highlight !== null && index >= highlight.start && index < highlight.end;

  return (
    <>
      <div className="panel-header">
        <span>{t('packets.hex.title')}</span>
        <span>{t('packets.hex.bytes', { count: bytes.length })}</span>
      </div>
      {bytes.length === 0 ? (
        <div style={{ padding: 24 }}>
          <Empty description={t('packets.hex.empty')} />
        </div>
      ) : (
        <div className="hex-body" ref={bodyRef}>
          {rows.map((row) => (
            <div className="hex-row" key={row.offset} data-row-offset={row.offset}>
              <span className="hex-offset">{row.offset}</span>
              <span className="hex-bytes">
                {Array.from({ length: BYTES_PER_ROW }, (_, column) => {
                  const index = row.offset + column;
                  const byte = row.bytes[column];
                  if (byte === undefined) {
                    return (
                      <span className="hex-byte empty" key={column}>
                        &nbsp;&nbsp;
                      </span>
                    );
                  }
                  return (
                    <span
                      key={column}
                      data-hex-byte={index}
                      className={`hex-byte${isHighlighted(index) ? ' highlighted' : ''}`}
                      onClick={() => onSelectByte(index)}
                    >
                      {byteHex(byte)}
                    </span>
                  );
                })}
              </span>
              <span className="hex-ascii">
                {Array.from({ length: BYTES_PER_ROW }, (_, column) => {
                  const index = row.offset + column;
                  const byte = row.bytes[column];
                  if (byte === undefined) return <span key={column}>&nbsp;</span>;
                  return (
                    <span
                      key={column}
                      className={`hex-ascii-char${isHighlighted(index) ? ' highlighted' : ''}`}
                      onClick={() => onSelectByte(index)}
                    >
                      {byteAscii(byte)}
                    </span>
                  );
                })}
              </span>
            </div>
          ))}
        </div>
      )}
    </>
  );
}
```

- [ ] **Step 4: 运行检查确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build`

Expected: PASS（TypeScript 无错误；Vitest 24 个文件 92 个测试通过；构建成功）。

- [ ] **Step 5: 提交**

```bash
git add web/src/lib/packetChips.ts web/src/lib/packetChips.test.ts web/src/pages/workspace/Packets/index.tsx web/src/pages/workspace/Packets/FilterBar.tsx web/src/pages/workspace/Packets/TimeRangeBrush.tsx web/src/pages/workspace/Packets/ProtocolTree.tsx web/src/pages/workspace/Packets/HexView.tsx
git commit -m "feat: localize packet workbench pages and chips"
```

---

### Task 4: 协议分层、会话/端点与流分析页面翻译

**Files:**
- Modify: `web/src/i18n/messages.ts`
- Modify: `web/src/pages/workspace/Layers/index.tsx`
- Modify: `web/src/pages/workspace/Conversations/index.tsx`
- Modify: `web/src/pages/workspace/Flows/index.tsx`

**Interfaces:**
- Consumes: 任务 1 的 `layers.*`/`conversations.*`/`flows.*`/`common.*` 键与 `formatTableTotal(..., lang)`；`useI18n`。
- Produces: `common.retrans` 词典键；Layers、Conversations（含 8 页签与 3 张表）、Flows（含追踪流抽屉）双语渲染。

- [ ] **Step 1: 实现三层页面本地化**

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
  'charts.footnote': '图表按整份抓包统计；包长单位为字节，服务端口按传输层/端口聚合（共 {packets} 包，最大桶 {maxBytes}）。',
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
  'flows.subtitle': 'Flow state/RTT uses parsed packet metadata; click a row for packets, or "Follow stream" for reassembled payload',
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

`web/src/pages/workspace/Layers/index.tsx`（完整文件）：

```tsx
import { useMemo } from 'react';
import { Alert, Card, Empty, Spin, Table } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import { getLayerStats } from '../../../api/stats';
import type { Capture } from '../../../api/types';
import { formatBytes, formatCount, formatPercent } from '../../../lib/format';
import { buildLayerTree, flattenLayerTree, type FlatLayerNode } from '../../../lib/layers';
import { useI18n } from '../../../i18n';

export default function Layers() {
  const capture = useOutletContext<Capture>();
  const { t } = useI18n();
  const layersQuery = useQuery({
    queryKey: ['stats', 'layers', capture.id],
    queryFn: () => getLayerStats(capture.id),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const rows = useMemo(
    () => flattenLayerTree(buildLayerTree(layersQuery.data?.items ?? [])),
    [layersQuery.data?.items],
  );

  const columns: TableProps<FlatLayerNode>['columns'] = [
    {
      title: t('layers.col.layer'),
      key: 'layer',
      render: (_, row) => (
        <span style={{ paddingLeft: row.depth * 18 }}>
          <span style={{ color: '#8b949e', marginRight: 6 }}>{row.depth === 0 ? '■' : '└'}</span>
          <span className="mono">{row.layer}</span>
        </span>
      ),
    },
    {
      title: t('layers.col.packets'),
      key: 'packets',
      width: 110,
      align: 'right',
      render: (_, row) => <span className="mono">{formatCount(row.packets)}</span>,
    },
    {
      title: t('layers.col.packetShare'),
      key: 'packet_pct',
      width: 100,
      align: 'right',
      render: (_, row) => formatPercent(row.packets, capture.packet_count),
    },
    {
      title: t('layers.col.bytes'),
      key: 'bytes',
      width: 120,
      align: 'right',
      render: (_, row) => <span className="mono">{formatBytes(row.bytes)}</span>,
    },
    {
      title: t('layers.col.byteShare'),
      key: 'byte_pct',
      width: 100,
      align: 'right',
      render: (_, row) => formatPercent(row.bytes, capture.total_bytes),
    },
    {
      title: t('layers.col.avgLength'),
      key: 'avg',
      width: 110,
      align: 'right',
      render: (_, row) => <span className="mono">{row.packets > 0 ? (row.bytes / row.packets).toFixed(1) : '0'} B</span>,
    },
  ];

  let body;
  if (layersQuery.isPending && rows.length === 0) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (layersQuery.isError) {
    body = <Alert type="error" showIcon message={t('layers.loadError')} description={errorMessage(layersQuery.error)} />;
  } else if (rows.length === 0) {
    body = <Empty description={t('layers.empty')} />;
  } else {
    body = (
      <Table<FlatLayerNode>
        rowKey="key"
        size="small"
        className="packet-table"
        columns={columns}
        dataSource={rows}
        pagination={false}
      />
    );
  }

  return (
    <Card title={t('layers.title')} extra={<span className="page-subtitle">{t('layers.nodeCount', { count: formatCount(rows.length) })}</span>}>
      {body}
    </Card>
  );
}
```

`web/src/pages/workspace/Conversations/index.tsx`（完整文件）：

```tsx
import { useState } from 'react';
import { Alert, Card, Empty, Spin, Table, Tabs, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import {
  getTrafficConversations,
  getTrafficEndpoints,
  getTrafficServices,
  type ConversationKind,
  type EndpointFamily,
  type TrafficOrder,
  type TrafficSort,
} from '../../../api/traffic';
import type { Capture, ServiceStat, TrafficConversation, TrafficEndpoint } from '../../../api/types';
import { formatBytes, formatCount, formatDuration, formatThroughput } from '../../../lib/format';
import { protocolColor } from '../../../lib/protocol';
import { formatLocalDateTime } from '../../../lib/time';
import { conversationFilter, endpointFilter, formatTableTotal, portFilter } from '../../../lib/traffic';
import { useI18n } from '../../../i18n';
import type { MessageKey } from '../../../i18n';

const CONVERSATION_TABS: Array<{ key: string; labelKey: MessageKey; kind: ConversationKind }> = [
  { key: 'ipv4', labelKey: 'conversations.tab.ipv4', kind: 'ipv4' },
  { key: 'ipv6', labelKey: 'conversations.tab.ipv6', kind: 'ipv6' },
  { key: 'tcp', labelKey: 'conversations.tab.tcp', kind: 'tcp' },
  { key: 'udp', labelKey: 'conversations.tab.udp', kind: 'udp' },
  { key: 'eth', labelKey: 'conversations.tab.eth', kind: 'eth' },
];

const ENDPOINT_TABS: Array<{ key: string; labelKey: MessageKey; family: EndpointFamily }> = [
  { key: 'endpoints4', labelKey: 'conversations.tab.endpoints4', family: 'ipv4' },
  { key: 'endpoints6', labelKey: 'conversations.tab.endpoints6', family: 'ipv6' },
];

function PanelError({ error }: { error: unknown }) {
  const { t } = useI18n();
  return <Alert type="error" showIcon message={t('conversations.loadError')} description={errorMessage(error)} />;
}

function endpointLabel(item: TrafficConversation, side: 'a' | 'b'): string {
  const ip = item[side];
  const port = item[`${side}_port`];
  return port === null ? ip : `${ip}:${port}`;
}

function ConversationTable({ capture, kind }: { capture: Capture; kind: ConversationKind }) {
  const { t, lang } = useI18n();
  const navigate = useNavigate();
  const [sort, setSort] = useState<TrafficSort>('bytes');
  const [order, setOrder] = useState<TrafficOrder>('desc');
  const query = useQuery({
    queryKey: ['traffic', 'conversations', capture.id, kind, sort, order],
    queryFn: () => getTrafficConversations(capture.id, { kind, sort, order, limit: 5000 }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const sortOrderFor = (key: TrafficSort) => (sort === key ? (order === 'asc' ? 'ascend' : 'descend') : null);
  const columns: TableProps<TrafficConversation>['columns'] = [
    {
      title: t('common.endpointA'),
      key: 'a',
      ellipsis: true,
      render: (_, item) => (
        <span className="mono" title={endpointLabel(item, 'a')}>
          {endpointLabel(item, 'a')}
        </span>
      ),
    },
    {
      title: t('common.endpointB'),
      key: 'b',
      ellipsis: true,
      render: (_, item) => (
        <span className="mono" title={endpointLabel(item, 'b')}>
          {endpointLabel(item, 'b')}
        </span>
      ),
    },
    {
      title: t('common.transport'),
      key: 'transport',
      width: 90,
      render: (_, item) =>
        item.transport ? (
          <Tag color={protocolColor(item.transport)} style={{ marginInlineEnd: 0 }}>
            {item.transport}
          </Tag>
        ) : (
          '—'
        ),
    },
    {
      title: t('common.packets'),
      key: 'packets',
      width: 90,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('packets'),
      render: (_, item) => <span className="mono">{formatCount(item.packets)}</span>,
    },
    {
      title: t('common.bytes'),
      key: 'bytes',
      width: 100,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('bytes'),
      render: (_, item) => <span className="mono">{formatBytes(item.bytes)}</span>,
    },
    {
      title: 'A→B',
      key: 'bytes_ab',
      width: 100,
      align: 'right',
      render: (_, item) => <span className="mono">{formatBytes(item.bytes_ab)}</span>,
    },
    {
      title: 'B→A',
      key: 'bytes_ba',
      width: 100,
      align: 'right',
      render: (_, item) => <span className="mono">{formatBytes(item.bytes_ba)}</span>,
    },
    {
      title: t('common.duration'),
      key: 'duration',
      width: 100,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('duration'),
      render: (_, item) => <span className="mono">{item.duration_s > 0 ? formatDuration(item.duration_s) : '—'}</span>,
    },
    {
      title: t('common.rate'),
      key: 'rate',
      width: 100,
      align: 'right',
      render: (_, item) => (
        <span className="mono">{item.duration_s > 0 ? formatThroughput(item.bytes, item.duration_s) : '—'}</span>
      ),
    },
    {
      title: t('common.startTime'),
      key: 'start',
      width: 170,
      sorter: true,
      sortOrder: sortOrderFor('start'),
      render: (_, item) => (
        <span className="mono">{item.first_ts ? formatLocalDateTime(item.first_ts) : '—'}</span>
      ),
    },
  ];

  const handleChange: TableProps<TrafficConversation>['onChange'] = (_pagination, _filters, sorter, extra) => {
    if (extra.action !== 'sort') return;
    const result = Array.isArray(sorter) ? sorter[0] : sorter;
    if (!result?.order) {
      setSort('bytes');
      setOrder('desc');
      return;
    }
    setSort(result.columnKey as TrafficSort);
    setOrder(result.order === 'ascend' ? 'asc' : 'desc');
  };

  if (query.isError) return <PanelError error={query.error} />;
  if (query.isPending && !query.data) {
    return (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  }
  const items = query.data?.items ?? [];
  if (items.length === 0) return <Empty description={t('conversations.empty')} />;
  return (
    <Table<TrafficConversation>
      rowKey={(item) => `${item.a}:${item.a_port}-${item.b}:${item.b_port}-${item.transport}`}
      size="small"
      className="packet-table"
      columns={columns}
      dataSource={items}
      loading={query.isFetching}
      onChange={handleChange}
      onRow={(item) => ({
        onClick: () =>
          navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: conversationFilter(kind, item) }).toString()}`),
        style: { cursor: 'pointer' },
      })}
      pagination={{
        pageSize: 50,
        showSizeChanger: true,
        pageSizeOptions: ['50', '100', '200'],
        showTotal: () => formatTableTotal(items.length, query.data?.total ?? items.length, lang),
      }}
      scroll={{ x: 1150 }}
    />
  );
}

function EndpointTable({ capture, family }: { capture: Capture; family: EndpointFamily }) {
  const { t, lang } = useI18n();
  const navigate = useNavigate();
  const [sort, setSort] = useState<'bytes' | 'packets'>('bytes');
  const [order, setOrder] = useState<TrafficOrder>('desc');
  const query = useQuery({
    queryKey: ['traffic', 'endpoints', capture.id, family, sort, order],
    queryFn: () => getTrafficEndpoints(capture.id, { family, sort, order, limit: 5000 }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const sortOrderFor = (key: 'bytes' | 'packets') => (sort === key ? (order === 'asc' ? 'ascend' : 'descend') : null);
  const columns: TableProps<TrafficEndpoint>['columns'] = [
    {
      title: t('conversations.col.ip'),
      key: 'ip',
      ellipsis: true,
      render: (_, item) => <span className="mono">{item.ip}</span>,
    },
    {
      title: t('common.packets'),
      key: 'packets',
      width: 100,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('packets'),
      render: (_, item) => <span className="mono">{formatCount(item.packets)}</span>,
    },
    {
      title: t('common.bytes'),
      key: 'bytes',
      width: 110,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('bytes'),
      render: (_, item) => <span className="mono">{formatBytes(item.bytes)}</span>,
    },
    {
      title: t('conversations.col.sentPackets'),
      key: 'packets_tx',
      width: 90,
      align: 'right',
      render: (_, item) => <span className="mono">{formatCount(item.packets_tx)}</span>,
    },
    {
      title: t('conversations.col.sentBytes'),
      key: 'bytes_tx',
      width: 110,
      align: 'right',
      render: (_, item) => <span className="mono">{formatBytes(item.bytes_tx)}</span>,
    },
    {
      title: t('conversations.col.receivedPackets'),
      key: 'packets_rx',
      width: 90,
      align: 'right',
      render: (_, item) => <span className="mono">{formatCount(item.packets_rx)}</span>,
    },
    {
      title: t('conversations.col.receivedBytes'),
      key: 'bytes_rx',
      width: 110,
      align: 'right',
      render: (_, item) => <span className="mono">{formatBytes(item.bytes_rx)}</span>,
    },
    {
      title: t('conversations.col.firstSeen'),
      key: 'first',
      width: 170,
      render: (_, item) => (
        <span className="mono">{item.first_ts ? formatLocalDateTime(item.first_ts) : '—'}</span>
      ),
    },
    {
      title: t('conversations.col.lastSeen'),
      key: 'last',
      width: 170,
      render: (_, item) => (
        <span className="mono">{item.last_ts ? formatLocalDateTime(item.last_ts) : '—'}</span>
      ),
    },
  ];

  const handleChange: TableProps<TrafficEndpoint>['onChange'] = (_pagination, _filters, sorter, extra) => {
    if (extra.action !== 'sort') return;
    const result = Array.isArray(sorter) ? sorter[0] : sorter;
    if (!result?.order) {
      setSort('bytes');
      setOrder('desc');
      return;
    }
    setSort(result.columnKey as 'bytes' | 'packets');
    setOrder(result.order === 'ascend' ? 'asc' : 'desc');
  };

  if (query.isError) return <PanelError error={query.error} />;
  if (query.isPending && !query.data) {
    return (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  }
  const items = query.data?.items ?? [];
  if (items.length === 0) return <Empty description={t('conversations.endpointsEmpty')} />;
  return (
    <Table<TrafficEndpoint>
      rowKey="ip"
      size="small"
      className="packet-table"
      columns={columns}
      dataSource={items}
      loading={query.isFetching}
      onChange={handleChange}
      onRow={(item) => ({
        onClick: () =>
          navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: endpointFilter(item.ip) }).toString()}`),
        style: { cursor: 'pointer' },
      })}
      pagination={{
        pageSize: 50,
        showSizeChanger: true,
        pageSizeOptions: ['50', '100', '200'],
        showTotal: () => formatTableTotal(items.length, query.data?.total ?? items.length, lang),
      }}
      scroll={{ x: 1150 }}
    />
  );
}

function ServiceTable({ capture }: { capture: Capture }) {
  const { t } = useI18n();
  const navigate = useNavigate();
  const query = useQuery({
    queryKey: ['traffic', 'services', capture.id],
    queryFn: () => getTrafficServices(capture.id, 500),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const columns: TableProps<ServiceStat>['columns'] = [
    {
      title: t('common.transport'),
      key: 'transport',
      width: 100,
      render: (_, item) => (
        <Tag color={protocolColor(item.transport)} style={{ marginInlineEnd: 0 }}>
          {item.transport}
        </Tag>
      ),
    },
    {
      title: t('conversations.col.port'),
      key: 'port',
      width: 100,
      align: 'right',
      render: (_, item) => <span className="mono">{item.port}</span>,
    },
    {
      title: t('common.service'),
      key: 'service',
      render: (_, item) => <span className="mono">{item.service || '—'}</span>,
    },
    {
      title: t('common.packets'),
      key: 'packets',
      width: 110,
      align: 'right',
      render: (_, item) => <span className="mono">{formatCount(item.packets)}</span>,
    },
    {
      title: t('common.bytes'),
      key: 'bytes',
      width: 120,
      align: 'right',
      render: (_, item) => <span className="mono">{formatBytes(item.bytes)}</span>,
    },
  ];
  if (query.isError) return <PanelError error={query.error} />;
  if (query.isPending && !query.data) {
    return (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  }
  const items = query.data?.items ?? [];
  if (items.length === 0) return <Empty description={t('conversations.servicesEmpty')} />;
  return (
    <Table<ServiceStat>
      rowKey={(item) => `${item.transport}-${item.port}`}
      size="small"
      className="packet-table"
      columns={columns}
      dataSource={items}
      loading={query.isFetching}
      onRow={(item) => ({
        onClick: () =>
          navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: portFilter(item.transport, item.port) }).toString()}`),
        style: { cursor: 'pointer' },
      })}
      pagination={{
        pageSize: 50,
        showSizeChanger: true,
        pageSizeOptions: ['50', '100', '200'],
        showTotal: (total) => t('common.total', { total: formatCount(total) }),
      }}
    />
  );
}

export default function Conversations() {
  const capture = useOutletContext<Capture>();
  const { t } = useI18n();
  const [tab, setTab] = useState('ipv4');
  const conversationTab = CONVERSATION_TABS.find((item) => item.key === tab);
  const endpointTab = ENDPOINT_TABS.find((item) => item.key === tab);
  let body;
  if (conversationTab) {
    body = <ConversationTable capture={capture} kind={conversationTab.kind} />;
  } else if (endpointTab) {
    body = <EndpointTable capture={capture} family={endpointTab.family} />;
  } else {
    body = <ServiceTable capture={capture} />;
  }
  return (
    <Card title={t('conversations.title')}>
      <Tabs
        activeKey={tab}
        onChange={setTab}
        items={[
          ...CONVERSATION_TABS.map((item) => ({ key: item.key, label: t(item.labelKey) })),
          ...ENDPOINT_TABS.map((item) => ({ key: item.key, label: t(item.labelKey) })),
          { key: 'ports', label: t('conversations.tab.ports') },
        ]}
      />
      {body}
    </Card>
  );
}
```

`web/src/pages/workspace/Flows/index.tsx`（完整文件）：

```tsx
import { useState } from 'react';
import { Alert, Button, Card, Drawer, Empty, Spin, Table, Tabs, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { getFlowStream, getFlows, type FlowSort, type FlowTransport, type TrafficOrder } from '../../../api/traffic';
import { isActiveStatus } from '../../../api/hooks';
import type { Capture, Flow } from '../../../api/types';
import { decodeFlowStreamText, flowFilter } from '../../../lib/flows';
import { formatBytes, formatCount, formatDuration } from '../../../lib/format';
import { protocolColor } from '../../../lib/protocol';
import { formatLocalDateTime } from '../../../lib/time';
import { useI18n } from '../../../i18n';

const STATE_COLORS: Record<string, string> = {
  ESTABLISHED: 'success',
  SYN_SENT: 'processing',
  SYN_RECV: 'processing',
  CLOSING: 'warning',
  CLOSED: 'default',
  RESET: 'error',
  UNKNOWN: 'default',
};

function endpoint(ip: string, port: number): string {
  return `${ip}:${port}`;
}

function stateTag(state: string) {
  if (!state) return '—';
  return <Tag color={STATE_COLORS[state] ?? 'default'} style={{ marginInlineEnd: 0 }}>{state}</Tag>;
}

function StreamPane({ label, encoded, bytes }: { label?: string; encoded: string; bytes: number }) {
  const { t } = useI18n();
  const text = decodeFlowStreamText(encoded);
  return (
    <div style={{ marginBottom: 12 }}>
      {label && <div className="page-subtitle mono" style={{ marginBottom: 4 }}>{label}</div>}
      <div
        className="mono"
        style={{
          whiteSpace: 'pre-wrap',
          wordBreak: 'break-all',
          background: '#0f1216',
          border: '1px solid #2a313a',
          borderRadius: 6,
          padding: 12,
          minHeight: 48,
        }}
      >
        {text || t('flows.noPayload')}
      </div>
      <div className="page-subtitle" style={{ marginTop: 4 }}>{formatBytes(bytes)}</div>
    </div>
  );
}

export default function Flows() {
  const capture = useOutletContext<Capture>();
  const { t } = useI18n();
  const navigate = useNavigate();
  const [transport, setTransport] = useState<FlowTransport>('all');
  const [sort, setSort] = useState<FlowSort>('bytes');
  const [order, setOrder] = useState<TrafficOrder>('desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const [streamFlow, setStreamFlow] = useState<Flow | null>(null);
  const [streamTab, setStreamTab] = useState('both');
  const polling = isActiveStatus(capture.status) ? 1000 : false;

  const query = useQuery({
    queryKey: ['traffic', 'flows', capture.id, transport, sort, order, page, pageSize],
    queryFn: () => getFlows(capture.id, { transport, sort, order, limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: polling,
  });

  const streamQuery = useQuery({
    queryKey: [
      'traffic',
      'flows',
      'stream',
      capture.id,
      streamFlow?.transport,
      streamFlow?.a_ip,
      streamFlow?.a_port,
      streamFlow?.b_ip,
      streamFlow?.b_port,
    ],
    queryFn: () =>
      getFlowStream(capture.id, {
        transport: (streamFlow?.transport.toLowerCase() ?? 'tcp') as 'tcp' | 'udp',
        a_ip: streamFlow?.a_ip ?? '',
        a_port: streamFlow?.a_port ?? 0,
        b_ip: streamFlow?.b_ip ?? '',
        b_port: streamFlow?.b_port ?? 0,
        direction: 'both',
      }),
    enabled: streamFlow !== null,
    refetchInterval: polling,
  });

  const sortOrderFor = (key: FlowSort) => (sort === key ? (order === 'asc' ? 'ascend' : 'descend') : null);

  const columns: TableProps<Flow>['columns'] = [
    {
      title: t('common.transport'),
      key: 'transport',
      width: 90,
      render: (_, item) => (
        <Tag color={protocolColor(item.transport)} style={{ marginInlineEnd: 0 }}>
          {item.transport}
        </Tag>
      ),
    },
    { title: t('common.endpointA'), key: 'a', width: 170, ellipsis: true, render: (_, item) => <span className="mono">{endpoint(item.a_ip, item.a_port)}</span> },
    { title: t('common.endpointB'), key: 'b', width: 170, ellipsis: true, render: (_, item) => <span className="mono">{endpoint(item.b_ip, item.b_port)}</span> },
    { title: t('common.service'), key: 'service', width: 90, render: (_, item) => <span className="mono">{item.service || '—'}</span> },
    { title: t('common.state'), key: 'state', width: 130, render: (_, item) => stateTag(item.state) },
    {
      title: t('common.packets'),
      key: 'packets',
      width: 90,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('packets'),
      render: (_, item) => <span className="mono">{formatCount(item.packets)}</span>,
    },
    {
      title: t('common.bytes'),
      key: 'bytes',
      width: 100,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('bytes'),
      render: (_, item) => <span className="mono">{formatBytes(item.bytes)}</span>,
    },
    {
      title: t('common.retrans'),
      key: 'retrans',
      width: 80,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('retrans'),
      render: (_, item) => <span className="mono">{formatCount(item.retrans)}</span>,
    },
    {
      title: 'RTT',
      key: 'rtt',
      width: 100,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('rtt'),
      render: (_, item) => <span className="mono">{item.rtt_ms !== null ? `${item.rtt_ms.toFixed(1)} ms` : '—'}</span>,
    },
    {
      title: t('common.duration'),
      key: 'duration',
      width: 100,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('duration'),
      render: (_, item) => <span className="mono">{item.duration_s > 0 ? formatDuration(item.duration_s) : '—'}</span>,
    },
    {
      title: t('common.startTime'),
      key: 'start',
      width: 165,
      sorter: true,
      sortOrder: sortOrderFor('start'),
      render: (_, item) => <span className="mono">{item.first_ts ? formatLocalDateTime(item.first_ts) : '—'}</span>,
    },
    {
      title: t('common.operation'),
      key: 'stream',
      width: 100,
      fixed: 'right',
      render: (_, item) => (
        <Button
          size="small"
          onClick={(event) => {
            event.stopPropagation();
            setStreamTab('both');
            setStreamFlow(item);
          }}
        >
          {t('flows.follow')}
        </Button>
      ),
    },
  ];

  const handleTableChange: TableProps<Flow>['onChange'] = (_pagination, _filters, sorter, extra) => {
    if (extra.action !== 'sort') return;
    const result = Array.isArray(sorter) ? sorter[0] : sorter;
    if (!result?.order) {
      setSort('bytes');
      setOrder('desc');
      setPage(1);
      return;
    }
    setSort(result.columnKey as FlowSort);
    setOrder(result.order === 'ascend' ? 'asc' : 'desc');
    setPage(1);
  };

  const staleErrorAlert = query.isError && query.data && (
    <Alert type="error" showIcon message={t('flows.loadError')} description={errorMessage(query.error)} style={{ marginBottom: 12 }} />
  );

  let body;
  if (query.isPending && !query.data) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (query.isError && !query.data) {
    body = <Alert type="error" showIcon message={t('flows.loadError')} description={errorMessage(query.error)} />;
  } else {
    const hasFlows = !!query.data && query.data.total > 0;
    const summary = query.data?.summary;
    body = (
      <>
        {staleErrorAlert}
        {hasFlows && summary && (
          <div className="kpi-grid">
            <div className="kpi-card"><div className="kpi-label">{t('flows.kpi.total')}</div><div className="kpi-value mono">{formatCount(summary.flows)}</div></div>
            <div className="kpi-card"><div className="kpi-label">{t('flows.kpi.tcp')}</div><div className="kpi-value mono">{formatCount(summary.tcp)}</div></div>
            <div className="kpi-card"><div className="kpi-label">{t('flows.kpi.udp')}</div><div className="kpi-value mono">{formatCount(summary.udp)}</div></div>
            <div className="kpi-card"><div className="kpi-label">{t('flows.kpi.established')}</div><div className="kpi-value mono">{formatCount(summary.established)}</div></div>
            <div className="kpi-card"><div className="kpi-label">{t('flows.kpi.retrans')}</div><div className="kpi-value mono">{formatCount(summary.retrans)}</div></div>
            <div className="kpi-card"><div className="kpi-label">{t('flows.kpi.avgRtt')}</div><div className="kpi-value mono">{summary.avg_rtt_ms > 0 ? `${summary.avg_rtt_ms.toFixed(1)} ms` : '—'}</div></div>
          </div>
        )}
        <Tabs
          activeKey={transport}
          onChange={(key) => {
            setTransport(key as FlowTransport);
            setPage(1);
          }}
          items={[
            { key: 'all', label: t('flows.tab.all') },
            { key: 'tcp', label: 'TCP' },
            { key: 'udp', label: 'UDP' },
          ]}
        />
        {hasFlows && query.data ? (
          <Table<Flow>
            rowKey={(item) => `${item.transport}-${item.a_ip}-${item.a_port}-${item.b_ip}-${item.b_port}`}
            size="small"
            className="packet-table"
            columns={columns}
            dataSource={query.data.items}
            loading={query.isFetching}
            onChange={handleTableChange}
            onRow={(item) => ({
              onClick: () =>
                navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter: flowFilter(item) }).toString()}`),
              style: { cursor: 'pointer' },
            })}
            pagination={{
              current: page,
              pageSize,
              total: query.data.total,
              showSizeChanger: true,
              pageSizeOptions: ['50', '100', '200'],
              showTotal: (total) => t('common.total', { total: formatCount(total) }),
              onChange: (nextPage, nextSize) => {
                if (nextSize !== pageSize) {
                  setPage(1);
                  setPageSize(nextSize);
                } else {
                  setPage(nextPage);
                }
              },
            }}
            scroll={{ x: 1450 }}
          />
        ) : (
          <Empty description={t('flows.empty')} />
        )}
      </>
    );
  }

  let streamBody;
  if (streamQuery.isPending && !streamQuery.data) {
    streamBody = (
      <div style={{ textAlign: 'center', padding: 32 }}>
        <Spin />
      </div>
    );
  } else if (streamQuery.isError && !streamQuery.data) {
    streamBody = <Alert type="error" showIcon message={t('flows.streamLoadError')} description={errorMessage(streamQuery.error)} />;
  } else if (!streamQuery.data) {
    streamBody = <Empty description={t('flows.streamEmpty')} />;
  } else {
    const stream = streamQuery.data;
    const aToB = decodeFlowStreamText(stream.a_to_b);
    const bToA = decodeFlowStreamText(stream.b_to_a);
    streamBody = (
      <>
        {streamQuery.isError && (
          <Alert type="error" showIcon message={t('flows.streamLoadError')} description={errorMessage(streamQuery.error)} style={{ marginBottom: 12 }} />
        )}
        {stream.truncated && (
          <Alert type="warning" showIcon message={t('flows.truncated')} style={{ marginBottom: 12 }} />
        )}
        <Tabs
          activeKey={streamTab}
          onChange={setStreamTab}
          items={[
            {
              key: 'both',
              label: t('flows.tab.both'),
              children: (
                <>
                  <StreamPane
                    label={`${endpoint(stream.a_ip, stream.a_port)} → ${endpoint(stream.b_ip, stream.b_port)}`}
                    encoded={stream.a_to_b}
                    bytes={stream.a_to_b_bytes}
                  />
                  <StreamPane
                    label={`${endpoint(stream.b_ip, stream.b_port)} → ${endpoint(stream.a_ip, stream.a_port)}`}
                    encoded={stream.b_to_a}
                    bytes={stream.b_to_a_bytes}
                  />
                </>
              ),
            },
            {
              key: 'a_to_b',
              label: 'A → B',
              children: <StreamPane encoded={stream.a_to_b} bytes={stream.a_to_b_bytes} />,
            },
            {
              key: 'b_to_a',
              label: 'B → A',
              children: <StreamPane encoded={stream.b_to_a} bytes={stream.b_to_a_bytes} />,
            },
          ]}
        />
        <div className="page-subtitle" style={{ marginTop: 8 }}>
          A→B {formatBytes(stream.a_to_b_bytes)} · B→A {formatBytes(stream.b_to_a_bytes)}
          {aToB || bToA ? '' : ` · ${t('flows.noTextPayload')}`}
        </div>
      </>
    );
  }

  return (
    <Card title={t('flows.title')} extra={<span className="page-subtitle">{t('flows.subtitle')}</span>}>
      {body}
      <Drawer
        open={streamFlow !== null}
        onClose={() => setStreamFlow(null)}
        width={720}
        title={streamFlow ? t('flows.followTitle', { a: endpoint(streamFlow.a_ip, streamFlow.a_port), b: endpoint(streamFlow.b_ip, streamFlow.b_port) }) : t('flows.follow')}
        destroyOnHidden
      >
        {streamBody}
      </Drawer>
    </Card>
  );
}
```

- [ ] **Step 2: 运行检查确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build`

Expected: PASS（TypeScript 无错误；Vitest 24 个文件 92 个测试通过；构建成功）。

- [ ] **Step 3: 提交**

```bash
git add web/src/i18n/messages.ts web/src/pages/workspace/Layers/index.tsx web/src/pages/workspace/Conversations/index.tsx web/src/pages/workspace/Flows/index.tsx
git commit -m "feat: localize layers, conversations and flows pages"
```

---

### Task 5: 图表与拓扑翻译及第 13 个 Playwright 验收

**Files:**
- Modify: `web/src/lib/topology.ts`
- Test: `web/src/lib/topology.test.ts`
- Modify: `web/src/pages/workspace/Charts/index.tsx`
- Modify: `web/src/pages/workspace/Topology/index.tsx`
- Test: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: 任务 1 的 `charts.*`/`topology.*` 键；任务 1–4 已翻译的总览/数据包/分层/会话/流页面；既有 `buildTopologyOption`/`TOPOLOGY_KINDS`/`TOPOLOGY_KIND_COLORS`。
- Produces: `TOPOLOGY_KIND_LABEL_KEYS`、`topologyKindLabel(kind, lang)`、`buildTopologyOption(topology, lang='zh')`；Charts/Topology 双语渲染；第 13 个 Playwright 用例。

先写失败验收测试并确认 RED（图表与拓扑尚未翻译），再实现拓扑辅助/图表/拓扑页面。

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

  await nav.getByText('Topology', { exact: true }).click();
  await expect(page).toHaveURL(/\/captures\/\d+\/topology$/);
  await expect(page.locator('.ant-card-head-title', { hasText: 'Topology Graph' })).toBeVisible();
  await expect(page.getByText('Internal', { exact: true })).toBeVisible();
  await expect(page.getByText('20 nodes', { exact: true })).toBeVisible();
});
```

- [ ] **Step 2: 运行验收确认 RED**

Run: `cd web && pnpm build && pnpm exec playwright test -g "show analysis pages in English"`

Expected: FAIL（等待英文 `Protocol Throughput`/`Topology Graph` 等标题超时）；此时 Charts/Topology 仍为中文。

- [ ] **Step 3: 实现拓扑辅助、图表与拓扑页面本地化**

`web/src/lib/topology.ts`（完整文件）：

```ts
import type { EChartsOption } from 'echarts';
import type { Topology, TopologyNode } from '../api/types';
import { translate } from '../i18n/messages';
import type { Lang, MessageKey } from '../i18n/messages';

export const TOPOLOGY_KINDS: TopologyNode['kind'][] = ['internal', 'external', 'multicast', 'loopback'];

export const TOPOLOGY_KIND_LABEL_KEYS: Record<TopologyNode['kind'], MessageKey> = {
  internal: 'topology.kind.internal',
  external: 'topology.kind.external',
  multicast: 'topology.kind.multicast',
  loopback: 'topology.kind.loopback',
};

export function topologyKindLabel(kind: TopologyNode['kind'], lang: Lang = 'zh'): string {
  return translate(lang, TOPOLOGY_KIND_LABEL_KEYS[kind]);
}

export const TOPOLOGY_KIND_COLORS: Record<TopologyNode['kind'], string> = {
  internal: '#60a5fa',
  external: '#f87171',
  multicast: '#fbbf24',
  loopback: '#34d399',
};

export function topologyNodeSize(bytes: number, maxBytes: number): number {
  const ratio = maxBytes > 0 ? Math.max(0, bytes) / maxBytes : 0;
  return 18 + Math.round(26 * Math.sqrt(ratio));
}

export function buildTopologyOption(topology: Topology, lang: Lang = 'zh'): EChartsOption {
  const maxBytes = Math.max(1, ...topology.nodes.map((node) => node.bytes));
  const maxEdgeBytes = Math.max(1, ...topology.edges.map((edge) => edge.bytes));
  const data = topology.nodes.map((node) => ({
    id: node.ip,
    name: node.ip,
    value: node.bytes,
    symbolSize: topologyNodeSize(node.bytes, maxBytes),
    category: TOPOLOGY_KINDS.indexOf(node.kind),
    itemStyle: { color: TOPOLOGY_KIND_COLORS[node.kind] },
  }));
  const links = topology.edges.map((edge) => ({
    source: edge.a,
    target: edge.b,
    value: edge.bytes,
    lineStyle: { width: 1 + Math.round(4 * Math.sqrt(edge.bytes / maxEdgeBytes)) },
  }));
  return {
    tooltip: { trigger: 'item' },
    series: [
      {
        type: 'graph',
        layout: 'force',
        roam: true,
        draggable: true,
        categories: TOPOLOGY_KINDS.map((kind) => ({ name: topologyKindLabel(kind, lang) })),
        data,
        links,
        force: { repulsion: 220, edgeLength: [60, 180], gravity: 0.08 },
        label: { show: true, position: 'right', color: '#c9d1d9', fontSize: 11 },
        lineStyle: { color: '#3b4a5c', opacity: 0.7, curveness: 0.1 },
        emphasis: { focus: 'adjacency' },
      },
    ],
  };
}
```

`web/src/lib/topology.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import type { Topology } from '../api/types';
import {
  buildTopologyOption,
  TOPOLOGY_KIND_COLORS,
  TOPOLOGY_KIND_LABEL_KEYS,
  TOPOLOGY_KINDS,
  topologyKindLabel,
  topologyNodeSize,
} from './topology';

const sample: Topology = {
  nodes: [
    { ip: '10.0.0.1', packets: 4, bytes: 360, kind: 'internal', hostname: '', os_guess: 'Linux', ttl: 64 },
    { ip: '8.8.8.8', packets: 2, bytes: 200, kind: 'external', hostname: '', os_guess: '', ttl: 64 },
    { ip: '224.0.0.251', packets: 1, bytes: 90, kind: 'multicast', hostname: '', os_guess: '', ttl: 1 },
  ],
  edges: [
    { a: '10.0.0.1', b: '8.8.8.8', packets: 2, bytes: 200 },
    { a: '10.0.0.1', b: '224.0.0.251', packets: 1, bytes: 90 },
  ],
  total_hosts: 7,
};

describe('topology option builder', () => {
  it('exposes kind labels and colours for every kind', () => {
    expect(TOPOLOGY_KINDS).toEqual(['internal', 'external', 'multicast', 'loopback']);
    for (const kind of TOPOLOGY_KINDS) {
      expect(TOPOLOGY_KIND_LABEL_KEYS[kind]).toBeTruthy();
      expect(topologyKindLabel(kind)).toBeTruthy();
      expect(topologyKindLabel(kind, 'en')).toBeTruthy();
      expect(TOPOLOGY_KIND_COLORS[kind]).toMatch(/^#[0-9a-f]{6}$/);
    }
    expect(topologyKindLabel('internal')).toBe('内网');
    expect(topologyKindLabel('internal', 'en')).toBe('Internal');
    expect(topologyKindLabel('external', 'en')).toBe('External');
    expect(topologyNodeSize(0, 100)).toBeLessThan(topologyNodeSize(100, 100));
    expect(topologyNodeSize(100, 0)).toBe(18);
  });

  it('maps nodes and edges into a force graph series', () => {
    const option = buildTopologyOption(sample);
    const series = (option.series as Array<Record<string, unknown>>)[0];
    expect(series.type).toBe('graph');
    expect(series.layout).toBe('force');
    const categories = series.categories as Array<{ name: string }>;
    expect(categories.map((item) => item.name)).toEqual(['内网', '外网', '组播', '环回']);
    const english = buildTopologyOption(sample, 'en');
    const englishSeries = (english.series as Array<Record<string, unknown>>)[0];
    const englishCategories = englishSeries.categories as Array<{ name: string }>;
    expect(englishCategories.map((item) => item.name)).toEqual(['Internal', 'External', 'Multicast', 'Loopback']);
    const data = series.data as Array<{ id: string; value: number; category: number; itemStyle: { color: string } }>;
    expect(data.map((node) => node.id)).toEqual(['10.0.0.1', '8.8.8.8', '224.0.0.251']);
    expect(data[0].category).toBe(0);
    expect(data[1].category).toBe(1);
    expect(data[2].category).toBe(2);
    expect(data[0].itemStyle.color).toBe(TOPOLOGY_KIND_COLORS.internal);
    expect(data[0].value).toBeGreaterThan(data[1].value);
    const links = series.links as Array<{ source: string; target: string; value: number }>;
    expect(links).toEqual([
      { source: '10.0.0.1', target: '8.8.8.8', value: 200, lineStyle: expect.objectContaining({ width: expect.any(Number) }) },
      { source: '10.0.0.1', target: '224.0.0.251', value: 90, lineStyle: expect.objectContaining({ width: expect.any(Number) }) },
    ]);
  });

  it('handles an empty topology', () => {
    const option = buildTopologyOption({ nodes: [], edges: [], total_hosts: 0 });
    const series = (option.series as Array<Record<string, unknown>>)[0];
    expect(series.data).toEqual([]);
    expect(series.links).toEqual([]);
  });
});
```

`web/src/pages/workspace/Charts/index.tsx`（完整文件）：

```tsx
import { useMemo, useState } from 'react';
import { Alert, Button, Card, Empty, Segmented, Spin } from 'antd';
import type { EChartsOption } from 'echarts';
import { useQuery } from '@tanstack/react-query';
import { useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import {
  getLengthHistogram,
  getProtocolTimeline,
  getTCPEvents,
  getTCPFlagStats,
  getTrafficServices,
} from '../../../api/traffic';
import type { Capture } from '../../../api/types';
import { EChart } from '../../../components/EChart';
import { buildProtocolOption } from '../../../lib/charts';
import { formatBytes, formatCount } from '../../../lib/format';
import { protocolColor } from '../../../lib/protocol';
import { formatTCPFlags } from '../../../lib/tcp';
import { timelineLabels } from '../../../lib/traffic';
import { useI18n } from '../../../i18n';

type Metric = 'bytes' | 'packets';

const EVENT_FIELDS = ['syn', 'fin', 'rst', 'retrans', 'dup_ack', 'zero_window', 'gap'] as const;

function ChartFrame({
  title,
  extra,
  loading,
  error,
  empty,
  emptyText,
  children,
}: {
  title: string;
  extra?: React.ReactNode;
  loading: boolean;
  error: unknown;
  empty: boolean;
  emptyText: string;
  children: React.ReactNode;
}) {
  const { t } = useI18n();
  let body;
  if (loading) {
    body = (
      <div style={{ textAlign: 'center', padding: 48 }}>
        <Spin />
      </div>
    );
  } else if (error) {
    body = <Alert type="error" showIcon message={t('charts.loadError')} description={errorMessage(error)} />;
  } else if (empty) {
    body = <Empty description={emptyText} />;
  } else {
    body = children;
  }
  return (
    <Card title={title} extra={extra}>
      {body}
    </Card>
  );
}

export default function Charts() {
  const capture = useOutletContext<Capture>();
  const { t } = useI18n();
  const interval = isActiveStatus(capture.status) ? 1000 : false;
  const [metric, setMetric] = useState<Metric>('bytes');
  const [logScale, setLogScale] = useState(false);

  const protocolQuery = useQuery({
    queryKey: ['stats', 'protocol-timeline', capture.id],
    queryFn: () => getProtocolTimeline(capture.id, 120, 8),
    refetchInterval: interval,
  });
  const lengthsQuery = useQuery({
    queryKey: ['stats', 'lengths', capture.id],
    queryFn: () => getLengthHistogram(capture.id),
    refetchInterval: interval,
  });
  const eventsQuery = useQuery({
    queryKey: ['stats', 'tcp-events', capture.id],
    queryFn: () => getTCPEvents(capture.id, 120),
    refetchInterval: interval,
  });
  const flagsQuery = useQuery({
    queryKey: ['stats', 'tcp-flags', capture.id],
    queryFn: () => getTCPFlagStats(capture.id),
    refetchInterval: interval,
  });
  const servicesQuery = useQuery({
    queryKey: ['traffic', 'services', capture.id, 12],
    queryFn: () => getTrafficServices(capture.id, 12),
    refetchInterval: interval,
  });

  const protocolOption = useMemo<EChartsOption>(
    () => buildProtocolOption(protocolQuery.data, metric, logScale),
    [protocolQuery.data, metric, logScale],
  );

  const lengthsOption = useMemo<EChartsOption>(() => {
    const items = lengthsQuery.data?.items ?? [];
    return {
      grid: { left: 52, right: 16, top: 20, bottom: 36 },
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      xAxis: {
        type: 'category',
        data: items.map((item) => item.range),
        axisLabel: { color: '#8b949e' },
        axisLine: { lineStyle: { color: '#2a313a' } },
      },
      yAxis: { type: 'value', axisLabel: { color: '#8b949e' }, splitLine: { lineStyle: { color: '#21262d' } } },
      series: [
        {
          name: t('charts.series.packets'),
          type: 'bar',
          data: items.map((item) => item.packets),
          itemStyle: { color: '#3b82f6' },
          barMaxWidth: 36,
        },
      ],
    };
  }, [lengthsQuery.data, t]);

  const eventsOption = useMemo<EChartsOption>(() => {
    const data = eventsQuery.data;
    if (!data || data.items.length === 0) return {};
    if (!data.items.some((bucket) => EVENT_FIELDS.some((key) => bucket[key] !== 0))) return {};
    const labels = timelineLabels(data.start_ts, data.bucket_ns, data.items.length);
    const series: Array<{ key: keyof (typeof data.items)[number]; name: string; color: string }> = [
      { key: 'syn', name: 'SYN', color: '#60a5fa' },
      { key: 'fin', name: 'FIN', color: '#34d399' },
      { key: 'rst', name: 'RST', color: '#f87171' },
      { key: 'retrans', name: t('charts.event.retrans'), color: '#fbbf24' },
      { key: 'dup_ack', name: t('charts.event.dupAck'), color: '#a78bfa' },
      { key: 'zero_window', name: t('charts.event.zeroWindow'), color: '#fb923c' },
      { key: 'gap', name: t('charts.event.gap'), color: '#f472b6' },
    ];
    return {
      grid: { left: 48, right: 16, top: 34, bottom: 36 },
      tooltip: { trigger: 'axis' },
      legend: { top: 0, textStyle: { color: '#8b949e' }, type: 'scroll' },
      xAxis: {
        type: 'category',
        data: labels,
        axisLabel: { color: '#8b949e', hideOverlap: true },
        axisLine: { lineStyle: { color: '#2a313a' } },
      },
      yAxis: { type: 'value', axisLabel: { color: '#8b949e' }, splitLine: { lineStyle: { color: '#21262d' } } },
      series: series.map((item) => ({
        name: item.name,
        type: 'line' as const,
        showSymbol: false,
        data: data.items.map((bucket) => bucket[item.key]),
        lineStyle: { color: item.color },
        itemStyle: { color: item.color },
      })),
    };
  }, [eventsQuery.data, t]);

  const flagsOption = useMemo<EChartsOption>(() => {
    const items = (flagsQuery.data?.items ?? []).slice(0, 12);
    return {
      grid: { left: 130, right: 24, top: 12, bottom: 28 },
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      xAxis: { type: 'value', axisLabel: { color: '#8b949e' }, splitLine: { lineStyle: { color: '#21262d' } } },
      yAxis: {
        type: 'category',
        inverse: true,
        data: items.map((item) => formatTCPFlags(item.flags)),
        axisLabel: { color: '#c9d1d9' },
        axisLine: { lineStyle: { color: '#2a313a' } },
      },
      series: [
        {
          name: t('charts.series.packets'),
          type: 'bar',
          data: items.map((item) => item.packets),
          itemStyle: { color: '#a78bfa' },
          barMaxWidth: 20,
        },
      ],
    };
  }, [flagsQuery.data, t]);

  const servicesOption = useMemo<EChartsOption>(() => {
    const items = servicesQuery.data?.items ?? [];
    return {
      grid: { left: 138, right: 24, top: 12, bottom: 28 },
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      xAxis: { type: 'value', axisLabel: { color: '#8b949e' }, splitLine: { lineStyle: { color: '#21262d' } } },
      yAxis: {
        type: 'category',
        inverse: true,
        data: items.map((item) => `${item.transport}/${item.port}${item.service ? ` ${item.service}` : ''}`),
        axisLabel: { color: '#c9d1d9' },
        axisLine: { lineStyle: { color: '#2a313a' } },
      },
      series: [
        {
          name: t('charts.series.bytes'),
          type: 'bar',
          data: items.map((item) => ({
            value: item.bytes,
            itemStyle: { color: protocolColor(item.transport) },
          })),
          barMaxWidth: 20,
        },
      ],
    };
  }, [servicesQuery.data, t]);

  const protocolData = protocolQuery.data;
  const protocolEmpty = !protocolData || protocolData.series.length === 0;
  const eventsEmpty =
    !eventsQuery.data ||
    !eventsQuery.data.items.some((bucket) => EVENT_FIELDS.some((key) => bucket[key] !== 0));
  const flagsItems = flagsQuery.data?.items ?? [];
  const serviceItems = servicesQuery.data?.items ?? [];
  const lengthsItems = lengthsQuery.data?.items ?? [];

  return (
    <div>
      <div className="chart-grid">
        <div className="chart-card-wide">
          <ChartFrame
            title={t('charts.protocol.title')}
            extra={
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Segmented
                  size="small"
                  value={metric}
                  options={[
                    { label: t('charts.protocol.bytes'), value: 'bytes' },
                    { label: t('charts.protocol.packets'), value: 'packets' },
                  ]}
                  onChange={(value) => setMetric(value as Metric)}
                />
                <Button size="small" type={logScale ? 'primary' : 'default'} onClick={() => setLogScale((value) => !value)}>
                  {t('charts.protocol.logScale')}
                </Button>
              </div>
            }
            loading={protocolQuery.isPending}
            error={protocolQuery.error}
            empty={protocolEmpty}
            emptyText={t('charts.protocol.empty')}
          >
            <EChart option={protocolOption} height={300} />
          </ChartFrame>
        </div>
        <ChartFrame
          title={t('charts.length.title')}
          loading={lengthsQuery.isPending}
          error={lengthsQuery.error}
          empty={lengthsItems.every((item) => item.packets === 0)}
          emptyText={t('charts.length.empty')}
        >
          <EChart option={lengthsOption} height={260} />
        </ChartFrame>
        <ChartFrame
          title={t('charts.events.title')}
          loading={eventsQuery.isPending}
          error={eventsQuery.error}
          empty={eventsEmpty}
          emptyText={t('charts.events.empty')}
        >
          <EChart option={eventsOption} height={280} />
        </ChartFrame>
        <ChartFrame
          title={t('charts.flags.title')}
          loading={flagsQuery.isPending}
          error={flagsQuery.error}
          empty={flagsItems.length === 0}
          emptyText={t('charts.flags.empty')}
        >
          <EChart option={flagsOption} height={280} />
        </ChartFrame>
        <ChartFrame
          title={t('charts.services.title')}
          loading={servicesQuery.isPending}
          error={servicesQuery.error}
          empty={serviceItems.length === 0}
          emptyText={t('charts.services.empty')}
        >
          <EChart option={servicesOption} height={280} />
        </ChartFrame>
      </div>
      <div className="page-subtitle">
        {t('charts.footnote', {
          packets: formatCount(lengthsItems.reduce((sum, item) => sum + item.packets, 0)),
          maxBytes: formatBytes(Math.max(0, ...lengthsItems.map((item) => item.bytes))),
        })}
      </div>
    </div>
  );
}
```

`web/src/pages/workspace/Topology/index.tsx`（完整文件）：

```tsx
import { useMemo, useState } from 'react';
import { Alert, Card, Empty, Segmented, Spin } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import { getTrafficTopology } from '../../../api/traffic';
import type { Capture } from '../../../api/types';
import { EChart, type ChartEventHandlers } from '../../../components/EChart';
import { formatCount } from '../../../lib/format';
import { endpointFilter } from '../../../lib/traffic';
import {
  buildTopologyOption,
  TOPOLOGY_KIND_COLORS,
  TOPOLOGY_KIND_LABEL_KEYS,
  TOPOLOGY_KINDS,
} from '../../../lib/topology';
import { useI18n } from '../../../i18n';

export default function Topology() {
  const capture = useOutletContext<Capture>();
  const { t, lang } = useI18n();
  const navigate = useNavigate();
  const [nodeLimit, setNodeLimit] = useState(50);
  const query = useQuery({
    queryKey: ['traffic', 'topology', capture.id, nodeLimit],
    queryFn: () => getTrafficTopology(capture.id, nodeLimit, 100),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const option = useMemo(
    () => buildTopologyOption(query.data ?? { nodes: [], edges: [], total_hosts: 0 }, lang),
    [query.data, lang],
  );
  const onEvents = useMemo<ChartEventHandlers>(
    () => ({
      dblclick: (params: unknown) => {
        const event = params as { dataType?: string; data?: { id?: string; name?: string } };
        const ip = event.data?.id ?? event.data?.name;
        if (event.dataType === 'node' && ip) {
          navigate(
            `/captures/${capture.id}/packets?${new URLSearchParams({ filter: endpointFilter(ip) }).toString()}`,
          );
        }
      },
    }),
    [capture.id, navigate],
  );

  const data = query.data;
  let body;
  if (query.isPending) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (query.isError) {
    body = <Alert type="error" showIcon message={t('topology.loadError')} description={errorMessage(query.error)} />;
  } else if (!data || data.nodes.length === 0) {
    body = <Empty description={t('topology.empty')} />;
  } else {
    body = <EChart option={option} height={540} onEvents={onEvents} />;
  }

  return (
    <Card
      title={t('topology.title')}
      extra={
        <Segmented
          size="small"
          value={nodeLimit}
          options={[
            { label: t('topology.nodes', { count: 20 }), value: 20 },
            { label: t('topology.nodes', { count: 50 }), value: 50 },
            { label: t('topology.nodes', { count: 100 }), value: 100 },
          ]}
          onChange={(value) => setNodeLimit(value as number)}
        />
      }
    >
      <div className="topology-toolbar">
        <div className="topology-legend">
          {TOPOLOGY_KINDS.map((kind) => (
            <span key={kind} className="topology-legend-item">
              <span className="legend-dot" style={{ background: TOPOLOGY_KIND_COLORS[kind] }} />
              {t(TOPOLOGY_KIND_LABEL_KEYS[kind])}
            </span>
          ))}
        </div>
        <span className="page-subtitle">{t('topology.hint')}</span>
      </div>
      {data && (
        <div className="page-subtitle" style={{ marginBottom: 8 }}>
          {t('topology.showing', {
            shown: formatCount(data.nodes.length),
            total: formatCount(data.total_hosts),
            edges: formatCount(data.edges.length),
          })}
          {data.total_hosts > data.nodes.length ? t('topology.topOnly') : ''}
        </div>
      )}
      {body}
    </Card>
  );
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build && pnpm e2e`

Expected: PASS（TypeScript 无错误；Vitest 24 个文件 92 个测试通过；构建成功；Playwright 13 个验收通过，约 45 秒）。

- [ ] **Step 5: 提交**

```bash
git add web/src/lib/topology.ts web/src/lib/topology.test.ts web/src/pages/workspace/Charts/index.tsx web/src/pages/workspace/Topology/index.tsx web/e2e/acceptance.spec.ts
git commit -m "feat: localize charts and topology with analysis pages e2e"
```

---

## 执行后修订（2026-12-17）

按 Subagent-driven 方式在 worktree `app-i18n-pages` 执行 5 个任务并 fast-forward 合并到本地 `main`。实现提交为 `f9c7915`（Task 1 词典扩展与 `formatTableTotal` 语言参数）、`d5115de`（Task 2 总览页面与组件翻译）、`acaf877`（Task 3 数据包工作台/子组件/chips 翻译）、`0467744`（Task 4 协议分层/会话端点/流分析翻译）、`41f6095`（Task 5 图表/拓扑翻译与第 13 个 Playwright 验收），收尾修复 `5526255`（中文脚注空格对齐、实时语言切换 e2e、流副标题英文与 tab 键接线）。任务评审 Task 1–5 均 Spec Compliance PASS / Quality APPROVED；整分支终审结论 **READY TO MERGE — Yes**（无 Critical/Important，4 个 Minor 与 1 个空行 nit），随后进行一轮小幅修复并经定向复审：全部 ADDRESSED，无新增 Critical/Important。合并后 `main` 代码提交为 `5526255`。

### 最终验证（合并后 main，`5526255`）

- Go：`gofmt -l internal cmd` 无输出，`go vet ./...` 无输出，`go test -count=1 ./...` 全通过，顶层 `--- PASS` 333 行（与起点持平；本计划无 Go 改动；计划阶段一次运行曾命中既有偶发 `internal/ingest.TestWorkerParsesAQueuedCapture` 超时，重跑 333/0，分支与合并后验证均一次通过）；`go.mod`、`go.sum`、`web/pnpm-lock.yaml`、`web/package.json` 未变化；无新增数据库迁移。
- 前端：`npx tsc --noEmit` 通过；`pnpm test` 24 个文件 92 个测试通过（起点 24 个文件 91 个测试；修复轮在 `messages.test.ts` 增加中文脚注断言）；`pnpm build` 成功；`pnpm e2e` 13 个 Playwright 验收通过（约 45.6 秒）。
- 任务评审：Task 1–5 均 Approved；终审 READY TO MERGE；修复轮定向复审通过。

### 裁决与修复记录

1. **终审 Minor 全部修复（`5526255`）**：
   - 恢复 `charts.footnote` 中文模板中 `包， 最大桶` 的单空格（与原 JSX 折行渲染结果一致），并在 `messages.test.ts` 增加中文插值断言。
   - 第 13 个 Playwright 用例在 Charts 页新增实时语言切换断言：切到 `中文` 断言卡片标题 `协议吞吐`，再切回 `EN` 断言 `Protocol Throughput`，随后继续拓扑页英文断言，覆盖 `useMemo` 翻译依赖的响应式路径。
   - `flows.subtitle` 英文改为 `uses metadata from a single parse`，保留“单次解析”语义。
   - `Flows` 追踪流页签改用既有 `flows.tab.aToB`/`flows.tab.bToA` 词典键（中英文值不变），消除未使用键；确认第 13 个 e2e 前空行存在。
   - 定向复审：全部 ADDRESSED，无新增 Critical/Important。
2. **接受的非阻塞 Minor / Declined-to-judge**：
   - 应用层（DNS/HTTP/TLS/凭据/文件）、安全态势、主机清单、分析报告、帮助页及共享安全/主机/报告/状态标签仍为中文，按 spec 范围留待 6b-2c；`Hosts`/`Security` 的 `formatTableTotal` 暂未传 `lang`，由 6b-2c 处理。
   - 英文复数边界（`1 addresses`/`1 nodes`/`1 packets`）按 spec 不引入复数规则；协议名、时间轴格式、TCP 标志缩写、流状态枚举、服务名与协议树节点标签不翻译（后端/共享标签）；`Info` 列头与 `FILTER` 标签原本中英一致；`formatTableTotal` 与词典各自维护 `N total` 文案属小幅重复；不做日期/数字 locale 格式化；未跟踪的 `web/node_modules` 为环境符号链接。
3. **产物与清理**：worktree 的 `web/node_modules` 符号链接与构建/e2e 产物未入库，合并前已清理；合并后清理 worktree、分支、SDD 工作区与 `/tmp/acapa-plan22`。

### 明确阶段限制

见 spec §17.16.3：仅上述工作区分析与流量页面完成英文化；应用层（DNS/HTTP/TLS/凭据/文件）、安全态势、主机清单、分析报告、帮助页与共享安全/主机/报告标签仍为中文，待 6b-2c；后端返回的错误文本与导出报告保持既有中文；ECharts 图表内坐标轴/图例仅系列名、类别与标题随语言切换，时间轴与协议名不翻译；语言/持久化机制与 6b-2a 相同（localStorage `acapa.lang`，无服务端/URL 同步）；无后端/迁移改动。

### 下一阶段交接

阶段 6b-2b 已交付工作区分析/流量相关 7 个视图与共享辅助的完整中英双语、13 个 Playwright 验收。下一步建议第 23 份计划实现阶段 6b-2c：应用层（DNS/HTTP/TLS/凭据/文件）、安全态势、主机清单、分析报告、帮助页及共享安全/主机/报告/状态标签翻译与 Hosts/Security 总数语言参数；最后第 24 份计划 6c：TLS 密钥导入与解密、HTTP/2 明文还原。
