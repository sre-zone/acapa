# 工作区换文件、顶部吞吐缩略时间轴与帮助页面 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 PacketLens 阶段 6b-1：在工作区顶部提供捕获文件切换（选择已有捕获或上传新文件并打开）与吞吐缩略时间轴，新增全局帮助页面并在首页/工作区提供入口；补充第 11 个 Playwright 验收。

**Architecture:** 纯前端改动，不新增后端接口、数据库迁移或依赖。`lib/workspace.ts` 负责切换路径/选项合并，`lib/sparkline.ts` 负责由时间桶计算 SVG 折线几何，`components/ThroughputSparkline.tsx` 为无交互缩略图；`Workspace` 复用 `listCaptures`/`uploadCapture` 与 `['stats','timeline',id]` 查询；`lib/help.ts` 保存帮助示例/快捷键/API 列表，`pages/HelpPage` 静态渲染并接入 `/help` 路由与两处导航链接；`global.css` 增加顶部操作区与侧栏链接样式；第 11 个 e2e 覆盖换文件、上传切换、缩略图与帮助页。

**Tech Stack:** React 19 + TypeScript + Vite + antd 6 + TanStack Query 5 + Vitest 5 + Playwright。不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改，后端 Go 代码不变。

**Spec:** `docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md` 第 17.14 节（阶段 6b-1），以及第 17.13 节已交付的报告页面/导航约束。

**验证记录:** 计划写完后把本文档中的代码块原样抽出，在仓库外的临时副本按任务重放：每个任务的 RED 检查点按预期失败，GREEN 检查点通过；Go 顶层 `--- PASS` 始终为 333（起点 333，无 Go 改动）；Vitest 任务 1 为 21 个文件 81 个通过（起点 19 个文件 76 个通过），任务 2/3 为 22 个文件 82 个通过；任务 3 的 Playwright 验收 11 个通过（约 40 秒）。

## Spec 覆盖

| Spec 条目 | 本计划 |
|---|---|
| 17.14.1 `switchCapturePath`/`captureSwitchOptions` 与工作区换文件/上传切换 UI | 任务 1（辅助函数）+ 任务 3（Workspace 集成） |
| 17.14.2 `sparklineGeometry`、`ThroughputSparkline` 与工作区顶部缩略时间轴/峰值吞吐 | 任务 1（几何与组件）+ 任务 3（查询与布局） |
| 17.14.3 `help.ts` 内容、`HelpPage`、`/help` 路由、首页/工作区入口、侧栏样式 | 任务 2 |
| 17.14.4 第 11 个 Playwright 验收（换文件/上传/缩略图/帮助）与既有 10 个用例保留 | 任务 3 |

## Global Constraints

- 只改前端 `web/` 文件；不改 Go 后端、API、数据库迁移；不新增依赖，`go.mod`/`go.sum`/`web/pnpm-lock.yaml` 不修改。
- `web/` 文件不加许可头；默认不写代码注释；提交信息用英文 `feat:`/`test:`/`fix:`；每次只 `git add` 任务里列出的文件。
- 前端通过 `npx tsc --noEmit`、`pnpm test`、`pnpm build`，验收前构建前端再 `pnpm e2e`；构建产物 `internal/webui/dist/` 与 `web/.e2e-data`、`web/test-results`、`web/tsconfig.tsbuildinfo` 不入库。
- 工作区换文件复用既有 `listCaptures`/`uploadCapture` 与 `['captures']` 查询键；缩略时间轴复用 `['stats','timeline',id]` 查询键并沿用活动捕获 1 秒刷新；不改变既有页面查询键/接口契约。
- 帮助页面为静态中文内容，复用 `SECURITY_RULES` 与 `REPORT_FORMATS`；不提前引入 6b-2 的 i18n 框架。
- 保持既有 10 个 Playwright 验收与全部 Vitest/Go 测试通过；新增 e2e 在跨用例共享后端数据库场景下使用 `.first()` 处理同名捕获/选项。

## Review Focus

以下是主流程测试不会自然覆盖、但很容易出错的输入或情形。每一条都在对应任务里补了测试。

1. **切换路径与选项边界**：`/captures/5/packets`/`app/tls` 保留子路径，`/captures/5`（无尾斜杠）、`/help`、`/captures/50/packets` 回到 overview；选项当前捕获优先、按 id 去重、空列表仅当前项。测试在任务 1 的 `workspace.test.ts`。
2. **缩略图几何边界**：空数组返回空 geometry/0 峰值；0/峰值/中间值归一化的点串与基线面积；单桶居中；负值/NaN 钳制为 0。测试在任务 1 的 `sparkline.test.ts`。
3. **帮助内容与导航**：示例/快捷键/API 列表数量、唯一性、说明非空；帮助页渲染过滤器/快捷键/工作区视图/12 条安全规则/6 种导出格式/API 概览；首页与工作区链接进入 `/help` 并可返回。测试在任务 2 的 `help.test.ts` 与任务 3 的第 11 个 Playwright 用例。
4. **工作区换文件/上传与缩略图集成**：在数据包视图切换捕获保持视图并加载新捕获包数（20 vs 105）；工作区上传新文件后跳转新捕获总览且标题更新；缩略图在 demo 捕获上显示 `svg polyline` 与“峰值吞吐”；活动捕获时间轴共享缓存并刷新。测试在任务 3 的第 11 个 Playwright 用例。
5. **跨用例共享后端数据与回归**：完整 Playwright 套件中同名捕获会出现多行/多个下拉选项，按名称定位需 `.first()`；既有 10 个用例（上传/解析/工作台/TLS/凭据/流/主机/安全/研判/报告）全部保持通过。测试在任务 3 的完整 `pnpm e2e`。

---

### Task 1: 工作区与缩略时间轴辅助函数及 SVG 组件

**Files:**
- Create: `web/src/lib/workspace.ts`
- Test: `web/src/lib/workspace.test.ts`
- Create: `web/src/lib/sparkline.ts`
- Test: `web/src/lib/sparkline.test.ts`
- Create: `web/src/components/ThroughputSparkline.tsx`

**Interfaces:**
- Consumes: 既有 `Capture`/`TimelineBucket` 类型。
- Produces: `switchCapturePath(pathname, currentId, nextId)`、`captureSwitchOptions(current, captures)`；`sparklineGeometry(items, width?, height?, padding?)`、`SparklineGeometry`；`ThroughputSparkline` 组件。

先写失败测试并确认 RED，再实现辅助函数与 SVG 组件。

- [ ] **Step 1: 写失败测试**

`web/src/lib/workspace.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import type { Capture } from '../api/types';
import { captureSwitchOptions, switchCapturePath } from './workspace';

function capture(id: number, name: string): Capture {
  return {
    id,
    name,
    filename: name,
    status: 'completed',
    error: '',
    size: 100,
    sha256: 'x',
    format: 'pcap',
    link_type: 1,
    link_type_name: 'Ethernet',
    packet_count: 5,
    total_bytes: 100,
    progress: 1,
    duration_s: 1,
    first_ts: null,
    last_ts: null,
    protocols: [],
    created_at: '2026-07-29T11:58:42Z',
    started_at: null,
    finished_at: null,
  };
}

describe('workspace helpers', () => {
  it('rewrites the capture id while preserving the current view path', () => {
    expect(switchCapturePath('/captures/5/packets', 5, 9)).toBe('/captures/9/packets');
    expect(switchCapturePath('/captures/5/app/tls', 5, 9)).toBe('/captures/9/app/tls');
    expect(switchCapturePath('/captures/5/report', 5, 9)).toBe('/captures/9/report');
    expect(switchCapturePath('/captures/5', 5, 9)).toBe('/captures/9/overview');
    expect(switchCapturePath('/captures/50/packets', 5, 9)).toBe('/captures/9/overview');
    expect(switchCapturePath('/help', 5, 9)).toBe('/captures/9/overview');
  });

  it('lists the current capture first and deduplicates the capture list', () => {
    const current = capture(3, 'current.pcap');
    const older = capture(2, 'older.pcap');
    const newer = capture(4, 'newer.pcap');
    expect(captureSwitchOptions(current, [older, newer, older, current])).toEqual([
      { value: 3, label: 'current.pcap · #3' },
      { value: 2, label: 'older.pcap · #2' },
      { value: 4, label: 'newer.pcap · #4' },
    ]);
    expect(captureSwitchOptions(current, [])).toEqual([{ value: 3, label: 'current.pcap · #3' }]);
  });
});
```

`web/src/lib/sparkline.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import type { TimelineBucket } from '../api/types';
import { sparklineGeometry } from './sparkline';

function bucket(ts: string, bytes: number): TimelineBucket {
  return { ts, packets: 1, bytes };
}

describe('sparkline geometry', () => {
  it('returns empty geometry for no buckets', () => {
    expect(sparklineGeometry([])).toEqual({ points: '', area: '', peakBytes: 0 });
  });

  it('normalizes points against the peak with baseline area', () => {
    const items = [bucket('2026-07-29T11:58:42Z', 0), bucket('2026-07-29T11:58:43Z', 10), bucket('2026-07-29T11:58:44Z', 5)];
    const geometry = sparklineGeometry(items, 100, 30, 0);
    expect(geometry.peakBytes).toBe(10);
    expect(geometry.points).toBe('0.00,30.00 50.00,0.00 100.00,15.00');
    expect(geometry.area).toBe('0.00,30.00 0.00,30.00 50.00,0.00 100.00,15.00 100.00,30.00');
  });

  it('centers a single bucket and clamps invalid values', () => {
    const single = sparklineGeometry([bucket('2026-07-29T11:58:42Z', 7)], 100, 30, 2);
    expect(single.peakBytes).toBe(7);
    expect(single.points).toBe('50.00,2.00');
    expect(single.area).toBe('50.00,28.00 50.00,2.00 50.00,28.00');

    const clamped = sparklineGeometry([bucket('a', -5), bucket('b', Number.NaN)], 100, 30, 2);
    expect(clamped.peakBytes).toBe(0);
    expect(clamped.points).toBe('2.00,28.00 98.00,28.00');
  });
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm test`

Expected: FAIL（无法解析 `./workspace` 与 `./sparkline` 模块）；此时尚未创建 `web/src/lib/workspace.ts` 与 `web/src/lib/sparkline.ts`。

- [ ] **Step 3: 实现辅助函数与缩略图组件**

`web/src/lib/workspace.ts`（完整文件）：

```ts
import type { Capture } from '../api/types';

export interface CaptureSwitchOption {
  value: number;
  label: string;
}

export function switchCapturePath(pathname: string, currentId: number, nextId: number): string {
  const prefix = `/captures/${currentId}/`;
  if (pathname.startsWith(prefix)) {
    return `/captures/${nextId}/${pathname.slice(prefix.length)}`;
  }
  return `/captures/${nextId}/overview`;
}

export function captureSwitchOptions(current: Capture, captures: Capture[]): CaptureSwitchOption[] {
  const seen = new Set<number>();
  const options: CaptureSwitchOption[] = [];
  for (const capture of [current, ...captures]) {
    if (seen.has(capture.id)) continue;
    seen.add(capture.id);
    options.push({ value: capture.id, label: `${capture.name} · #${capture.id}` });
  }
  return options;
}
```

`web/src/lib/sparkline.ts`（完整文件）：

```ts
import type { TimelineBucket } from '../api/types';

export interface SparklineGeometry {
  points: string;
  area: string;
  peakBytes: number;
}

export function sparklineGeometry(
  items: TimelineBucket[],
  width = 120,
  height = 32,
  padding = 2,
): SparklineGeometry {
  if (items.length === 0) {
    return { points: '', area: '', peakBytes: 0 };
  }
  const values = items.map((bucket) => (Number.isFinite(bucket.bytes) && bucket.bytes > 0 ? bucket.bytes : 0));
  const peakBytes = Math.max(...values);
  const base = height - padding;
  const span = height - padding * 2;
  const xs = values.map((_, index) =>
    values.length === 1 ? width / 2 : padding + (index * (width - padding * 2)) / (values.length - 1),
  );
  const points = values
    .map((value, index) => {
      const ratio = peakBytes > 0 ? value / peakBytes : 0;
      const y = base - ratio * span;
      return `${xs[index].toFixed(2)},${y.toFixed(2)}`;
    })
    .join(' ');
  const firstX = xs[0].toFixed(2);
  const lastX = xs[xs.length - 1].toFixed(2);
  return {
    points,
    area: `${firstX},${base.toFixed(2)} ${points} ${lastX},${base.toFixed(2)}`,
    peakBytes,
  };
}
```

`web/src/components/ThroughputSparkline.tsx`（完整文件）：

```tsx
import { useMemo } from 'react';
import type { TimelineBucket } from '../api/types';
import { sparklineGeometry } from '../lib/sparkline';

export function ThroughputSparkline({
  items,
  width = 140,
  height = 34,
}: {
  items: TimelineBucket[];
  width?: number;
  height?: number;
}) {
  const geometry = useMemo(() => sparklineGeometry(items, width, height), [items, width, height]);
  if (items.length === 0 || geometry.points === '') {
    return (
      <span className="throughput-sparkline throughput-sparkline-empty" aria-label="吞吐缩略时间轴">
        —
      </span>
    );
  }
  return (
    <svg
      className="throughput-sparkline"
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      role="img"
      aria-label="吞吐缩略时间轴"
    >
      <polygon points={geometry.area} fill="rgba(59, 130, 246, 0.18)" />
      <polyline
        points={geometry.points}
        fill="none"
        stroke="#3b82f6"
        strokeWidth="1.5"
        strokeLinejoin="round"
        strokeLinecap="round"
      />
    </svg>
  );
}
```

- [ ] **Step 4: 运行检查确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test`

Expected: PASS（TypeScript 无错误；Vitest 21 个文件 81 个测试通过）。

- [ ] **Step 5: 提交**

```bash
git add web/src/lib/workspace.ts web/src/lib/workspace.test.ts web/src/lib/sparkline.ts web/src/lib/sparkline.test.ts web/src/components/ThroughputSparkline.tsx
git commit -m "feat: add workspace switch and sparkline helpers"
```

---

### Task 2: 帮助内容、帮助页面与导航入口

**Files:**
- Create: `web/src/lib/help.ts`
- Test: `web/src/lib/help.test.ts`
- Create: `web/src/pages/HelpPage/index.tsx`
- Modify: `web/src/App.tsx`
- Modify: `web/src/pages/CapturesPage/index.tsx`
- Modify: `web/src/pages/workspace/index.tsx`

**Interfaces:**
- Consumes: 既有 `SECURITY_RULES`（12 条）与 `REPORT_FORMATS`（6 种）；既有 `Router` 路由结构、CapturesPage 页头、Workspace 侧栏（已含“分析报告”导航）。
- Produces: `HELP_FILTER_EXAMPLES`/`HELP_SHORTCUTS`/`HELP_API_ENDPOINTS`；`/help` 路由与 `HelpPage`；首页“使用帮助”链接；工作区侧栏“帮助”链接与 `.workspace-sidebar-links` 容器。

先写帮助内容失败测试并确认 RED，再实现页面/路由/链接。

- [ ] **Step 1: 写失败测试**

`web/src/lib/help.test.ts`（完整文件）：

```ts
import { describe, expect, it } from 'vitest';
import { HELP_API_ENDPOINTS, HELP_FILTER_EXAMPLES, HELP_SHORTCUTS } from './help';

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
});
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `cd web && pnpm test`

Expected: FAIL（无法解析 `./help` 模块）；此时尚未创建 `web/src/lib/help.ts`。

- [ ] **Step 3: 实现帮助内容、页面、路由与入口**

`web/src/lib/help.ts`（完整文件）：

```ts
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

export const HELP_FILTER_EXAMPLES: HelpFilterExample[] = [
  { expression: 'tcp', description: '所有 TCP 数据包' },
  { expression: 'ip.addr==10.0.0.1', description: '源或目的 IP 为 10.0.0.1' },
  { expression: 'tcp.port==443', description: '源或目的 TCP 端口为 443' },
  { expression: 'http.request', description: 'HTTP 请求数据包' },
  { expression: 'dns.qry.name contains example', description: 'DNS 查询名包含 example' },
  { expression: 'tls.sni == example.com', description: 'TLS SNI 等于 example.com' },
  { expression: '(icmp || icmpv6) && ip.addr==10.0.0.1', description: 'ICMP/ICMPv6 且涉及指定 IP' },
];

export const HELP_SHORTCUTS: HelpShortcut[] = [
  { keys: '↑ / ↓', description: '在数据包工作台中切换上一条 / 下一条数据包' },
  { keys: 'Enter', description: '在显示过滤器输入框中应用过滤表达式' },
  { keys: 'Esc', description: '关闭当前抽屉或弹层' },
];

export const HELP_API_ENDPOINTS: HelpAPIEndpoint[] = [
  { method: 'GET', path: '/api/v1/health', description: '服务健康检查' },
  { method: 'GET', path: '/api/v1/captures', description: '列出捕获文件（分页/筛选）' },
  { method: 'POST', path: '/api/v1/captures', description: '上传 pcap / pcapng 并排队解析' },
  { method: 'GET', path: '/api/v1/captures/{id}/packets', description: '查询数据包（结构化过滤 + 显示过滤器）' },
  { method: 'GET', path: '/api/v1/captures/{id}/security', description: '获取安全态势报告（告警/资产/IoC）' },
  { method: 'GET', path: '/api/v1/captures/{id}/report', description: '获取完整分析报告 JSON' },
  { method: 'GET', path: '/api/v1/captures/{id}/report/export?format=markdown', description: '导出报告（markdown/html/json/csv/ioc/pcap）' },
];
```

`web/src/pages/HelpPage/index.tsx`（完整文件）：

```tsx
import { Card, Table } from 'antd';
import type { TableProps } from 'antd';
import { Link } from 'react-router';
import { HELP_API_ENDPOINTS, HELP_FILTER_EXAMPLES, HELP_SHORTCUTS } from '../../lib/help';
import type { HelpAPIEndpoint, HelpFilterExample, HelpShortcut } from '../../lib/help';
import { REPORT_FORMATS } from '../../lib/report';
import type { ReportFormatOption } from '../../lib/report';
import { SECURITY_RULES } from '../../lib/security';

const WORKSPACE_VIEWS = [
  ['总览', 'KPI、协议占比、流量时间轴、TOP 会话与端点'],
  ['数据包', '显示过滤器、快捷 chips、时间范围、协议树与十六进制联动'],
  ['协议分层', '按父层/子层聚合的包数与字节数'],
  ['会话 / 端点', 'IP/TCP/UDP/以太网会话、端点与服务端口排行'],
  ['流分析', 'TCP/UDP 流状态、RTT、重传与 Follow Stream'],
  ['图表', '协议吞吐、包长分布、TCP 事件、TCP 标志与 TOP 服务'],
  ['拓扑', '主机与通信边的力导向图'],
  ['应用层', 'DNS 分析、HTTP 事务、TLS / 证书、明文凭据、提取的文件'],
  ['态势研判', '安全告警、资产风险榜、IoC、案件、抑制规则与审计日志'],
  ['主机清单', '主机、ARP 绑定与 DHCP 事件'],
  ['分析报告', '报告预览与 Markdown/HTML/JSON/CSV/PCAP/IoC 导出'],
];

export default function HelpPage() {
  const filterColumns: TableProps<HelpFilterExample>['columns'] = [
    { title: '表达式', dataIndex: 'expression', key: 'expression', render: (value: string) => <span className="mono">{value}</span> },
    { title: '说明', dataIndex: 'description', key: 'description' },
  ];
  const shortcutColumns: TableProps<HelpShortcut>['columns'] = [
    { title: '按键', dataIndex: 'keys', key: 'keys', width: 120, render: (value: string) => <span className="mono">{value}</span> },
    { title: '作用', dataIndex: 'description', key: 'description' },
  ];
  const ruleColumns: TableProps<{ value: string; label: string }>['columns'] = [
    { title: '规则 ID', dataIndex: 'value', key: 'value', width: 220, render: (value: string) => <span className="mono">{value}</span> },
    { title: '说明', dataIndex: 'label', key: 'label' },
  ];
  const exportColumns: TableProps<ReportFormatOption>['columns'] = [
    { title: '格式', dataIndex: 'format', key: 'format', width: 120, render: (value: string) => <span className="mono">{value}</span> },
    { title: '导出入口', dataIndex: 'label', key: 'label', width: 180 },
    { title: '说明', dataIndex: 'description', key: 'description' },
  ];
  const apiColumns: TableProps<HelpAPIEndpoint>['columns'] = [
    { title: '方法', dataIndex: 'method', key: 'method', width: 90, render: (value: string) => <span className="mono">{value}</span> },
    { title: '路径', dataIndex: 'path', key: 'path', render: (value: string) => <span className="mono">{value}</span> },
    { title: '说明', dataIndex: 'description', key: 'description' },
  ];

  return (
    <div className="page">
      <div className="page-header">
        <h1>使用帮助</h1>
        <Link to="/">← 返回列表</Link>
      </div>
      <Card title="快速开始" style={{ marginBottom: 12 }}>
        <ol style={{ margin: 0, paddingLeft: 20, lineHeight: 1.9 }}>
          <li>在首页点击或拖拽上传 pcap / pcapng 文件，后台按批次解析并逐条写入数据库。</li>
          <li>解析完成后点击“打开”进入工作区，可随时在顶部切换或上传其它抓包文件。</li>
          <li>使用左侧导航浏览流量、应用层、安全研判、主机取证与分析报告等视图。</li>
          <li>在“分析报告”页可预览汇总结果并导出 Markdown / HTML / JSON / CSV / PCAP / IoC。</li>
        </ol>
      </Card>
      <Card title="显示过滤器" style={{ marginBottom: 12 }}>
        <p className="page-subtitle" style={{ marginTop: 0 }}>
          支持字段比较（==、!=、&gt;、&lt;、&gt;=、&lt;=）、子串匹配（contains）、协议谓词以及 &amp;&amp; / || / ! 组合；可点击数据包页的快捷 chips 快速填入。
        </p>
        <Table<HelpFilterExample>
          rowKey={(item) => item.expression}
          size="small"
          className="packet-table"
          columns={filterColumns}
          dataSource={HELP_FILTER_EXAMPLES}
          pagination={false}
        />
      </Card>
      <Card title="键盘快捷键" style={{ marginBottom: 12 }}>
        <Table<HelpShortcut>
          rowKey={(item) => item.keys}
          size="small"
          columns={shortcutColumns}
          dataSource={HELP_SHORTCUTS}
          pagination={false}
        />
      </Card>
      <Card title="工作区视图" style={{ marginBottom: 12 }}>
        <Table<{ name: string; summary: string }>
          rowKey="name"
          size="small"
          columns={[
            { title: '视图', dataIndex: 'name', key: 'name', width: 160 },
            { title: '用途', dataIndex: 'summary', key: 'summary' },
          ]}
          dataSource={WORKSPACE_VIEWS.map(([name, summary]) => ({ name, summary }))}
          pagination={false}
        />
      </Card>
      <Card title="安全检测规则" style={{ marginBottom: 12 }}>
        <Table<{ value: string; label: string }>
          rowKey="value"
          size="small"
          className="packet-table"
          columns={ruleColumns}
          dataSource={SECURITY_RULES}
          pagination={false}
        />
      </Card>
      <Card title="报告导出格式" style={{ marginBottom: 12 }}>
        <Table<ReportFormatOption>
          rowKey="format"
          size="small"
          columns={exportColumns}
          dataSource={REPORT_FORMATS}
          pagination={false}
        />
      </Card>
      <Card title="API 概览">
        <p className="page-subtitle" style={{ marginTop: 0 }}>
          所有接口位于 <span className="mono">/api/v1</span> 下，返回 JSON 或对应文件格式（错误统一为 <span className="mono">{'{"error":{"code":"...","message":"..."}}'}</span>）。
        </p>
        <Table<HelpAPIEndpoint>
          rowKey={(item) => `${item.method} ${item.path}`}
          size="small"
          className="packet-table"
          columns={apiColumns}
          dataSource={HELP_API_ENDPOINTS}
          pagination={false}
        />
      </Card>
    </div>
  );
}
```

`web/src/App.tsx`（完整文件）：

```tsx
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { App as AntdApp, ConfigProvider, theme } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router';
import CapturesPage from './pages/CapturesPage';
import Workspace from './pages/workspace';
import AppCredentials from './pages/workspace/AppCredentials';
import AppDNS from './pages/workspace/AppDNS';
import AppFiles from './pages/workspace/AppFiles';
import AppHTTP from './pages/workspace/AppHTTP';
import AppTLS from './pages/workspace/AppTLS';
import Charts from './pages/workspace/Charts';
import Conversations from './pages/workspace/Conversations';
import Flows from './pages/workspace/Flows';
import HelpPage from './pages/HelpPage';
import Hosts from './pages/workspace/Hosts';
import Layers from './pages/workspace/Layers';
import Overview from './pages/workspace/Overview';
import Packets from './pages/workspace/Packets';
import Report from './pages/workspace/Report';
import Security from './pages/workspace/Security';
import Topology from './pages/workspace/Topology';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

export function App() {
  return (
    <ConfigProvider
      locale={zhCN}
      button={{ autoInsertSpace: false }}
      theme={{
        algorithm: theme.darkAlgorithm,
        token: {
          colorBgLayout: '#0f1216',
          colorBgContainer: '#161b22',
          colorBgElevated: '#1c222b',
          colorBorderSecondary: '#2a313a',
          colorText: '#c9d1d9',
          colorTextSecondary: '#8b949e',
          colorPrimary: '#3b82f6',
          borderRadius: 6,
        },
      }}
    >
      <AntdApp>
        <QueryClientProvider client={queryClient}>
          <BrowserRouter>
            <Routes>
              <Route path="/" element={<CapturesPage />} />
              <Route path="/help" element={<HelpPage />} />
              <Route path="/captures/:id" element={<Workspace />}>
                <Route index element={<Navigate to="overview" replace />} />
                <Route path="overview" element={<Overview />} />
                <Route path="packets" element={<Packets />} />
                <Route path="layers" element={<Layers />} />
                <Route path="conversations" element={<Conversations />} />
                <Route path="flows" element={<Flows />} />
                <Route path="charts" element={<Charts />} />
                <Route path="topology" element={<Topology />} />
                <Route path="app/dns" element={<AppDNS />} />
                <Route path="app/http" element={<AppHTTP />} />
                <Route path="app/tls" element={<AppTLS />} />
                <Route path="app/credentials" element={<AppCredentials />} />
                <Route path="app/files" element={<AppFiles />} />
                <Route path="hosts" element={<Hosts />} />
                <Route path="security" element={<Security />} />
                <Route path="report" element={<Report />} />
              </Route>
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </BrowserRouter>
        </QueryClientProvider>
      </AntdApp>
    </ConfigProvider>
  );
}
```

`web/src/pages/CapturesPage/index.tsx`（完整文件）：

```tsx
import { useQuery } from '@tanstack/react-query';
import { Alert, Empty, Spin } from 'antd';
import { Link } from 'react-router';
import { listCaptures } from '../../api/captures';
import { errorMessage } from '../../api/client';
import { isActiveStatus } from '../../api/hooks';
import { CapturesTable } from './CapturesTable';
import { UploadArea } from './UploadArea';

export default function CapturesPage() {
  const query = useQuery({
    queryKey: ['captures'],
    queryFn: listCaptures,
    refetchInterval: (q) =>
      q.state.data?.items.some((capture) => isActiveStatus(capture.status)) ? 1000 : false,
  });
  const captures = query.data?.items ?? [];

  return (
    <div className="page">
      <div className="page-header">
        <h1>acapa</h1>
        <span style={{ display: 'inline-flex', alignItems: 'baseline', gap: 12 }}>
          <span className="page-subtitle">pcap 分析平台</span>
          <Link to="/help">使用帮助</Link>
        </span>
      </div>
      <UploadArea />
      {query.isError && (
        <Alert
          type="error"
          showIcon
          message="加载文件列表失败"
          description={errorMessage(query.error)}
          style={{ marginBottom: 16 }}
        />
      )}
      {query.isPending ? (
        <div style={{ padding: 48, textAlign: 'center' }}>
          <Spin />
        </div>
      ) : query.isError ? null : captures.length === 0 ? (
        <Empty description="还没有上传任何抓包文件" />
      ) : (
        <CapturesTable captures={captures} loading={query.isPending} />
      )}
    </div>
  );
}
```

`web/src/pages/workspace/index.tsx`（完整文件）：

```tsx
import { useEffect, useRef } from 'react';
import { Alert, Button, Progress, Spin, Tag } from 'antd';
import { useQueryClient } from '@tanstack/react-query';
import { Link, NavLink, Outlet, useNavigate, useParams } from 'react-router';
import { errorMessage } from '../../api/client';
import { isActiveCapture, useCapture } from '../../api/hooks';
import { formatBytes, formatCount, formatDuration } from '../../lib/format';

const NAV_SECTIONS: Array<{ title: string; items: Array<{ path: string; label: string }> }> = [
  { title: '概况', items: [{ path: 'overview', label: '总览' }] },
  {
    title: '流量',
    items: [
      { path: 'packets', label: '数据包' },
      { path: 'layers', label: '协议分层' },
      { path: 'conversations', label: '会话 / 端点' },
      { path: 'flows', label: '流分析' },
      { path: 'charts', label: '图表' },
      { path: 'topology', label: '拓扑' },
    ],
  },
  {
    title: '应用层',
    items: [
      { path: 'app/dns', label: 'DNS 分析' },
      { path: 'app/http', label: 'HTTP 事务' },
      { path: 'app/tls', label: 'TLS / 证书' },
      { path: 'app/credentials', label: '明文凭据' },
      { path: 'app/files', label: '提取的文件' },
    ],
  },
  { title: '安全', items: [{ path: 'security', label: '态势研判' }] },
  { title: '取证', items: [{ path: 'hosts', label: '主机清单' }] },
  { title: '报告', items: [{ path: 'report', label: '分析报告' }] },
];

export default function Workspace() {
  const params = useParams();
  const captureId = Number(params.id);
  const query = useCapture(captureId);
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const wasActive = useRef(false);
  const active = isActiveCapture(query.data);

  useEffect(() => {
    if (wasActive.current && !active && query.data) {
      queryClient.invalidateQueries({ queryKey: ['stats'] });
      queryClient.invalidateQueries({ queryKey: ['packets', captureId] });
      queryClient.invalidateQueries({ queryKey: ['traffic'] });
      queryClient.invalidateQueries({ queryKey: ['app'] });
      queryClient.invalidateQueries({ queryKey: ['hosts'] });
      queryClient.invalidateQueries({ queryKey: ['security'] });
      queryClient.invalidateQueries({ queryKey: ['report'] });
    }
    wasActive.current = active;
  }, [active, query.data, captureId, queryClient]);

  if (query.isPending) {
    return (
      <div className="page" style={{ textAlign: 'center', paddingTop: 64 }}>
        <Spin />
      </div>
    );
  }
  if (query.isError || !query.data) {
    return (
      <div className="page">
        <Alert
          type="error"
          showIcon
          message="无法加载文件"
          description={query.isError ? errorMessage(query.error) : '文件不存在'}
          action={
            <Button size="small" onClick={() => navigate('/')}>
              返回列表
            </Button>
          }
        />
      </div>
    );
  }
  const capture = query.data;
  const percent = Math.round(capture.progress * 100);

  return (
    <div className="page">
      <div className="workspace-shell">
        <aside className="workspace-sidebar">
          <div className="workspace-sidebar-links">
            <Link to="/" className="workspace-back-link">
              ← 返回列表
            </Link>
            <Link to="/help" className="workspace-back-link">
              帮助
            </Link>
          </div>
          <div className="workspace-sidebar-title" title={capture.name}>
            {capture.name}
          </div>
          <nav className="workspace-view-switch">
            {NAV_SECTIONS.map((section) => (
              <div key={section.title}>
                <div className="nav-section">{section.title}</div>
                {section.items.map((item) => (
                  <NavLink
                    key={item.path}
                    to={`/captures/${captureId}/${item.path}`}
                    className={({ isActive }) =>
                      isActive ? 'workspace-nav-link active' : 'workspace-nav-link'
                    }
                  >
                    {item.label}
                  </NavLink>
                ))}
              </div>
            ))}
          </nav>
        </aside>
        <div className="workspace-main">
          <div className="workspace-top">
            <div className="workspace-title-row">
              <h4>{capture.name}</h4>
              {capture.status === 'failed' && <Tag color="error">失败</Tag>}
            </div>
            <div className="workspace-meta">
              <span>
                格式/链路层：<strong>{capture.format ? capture.format.toUpperCase() : '—'}</strong>
                {capture.link_type_name ? ` · ${capture.link_type_name}` : ''}
              </span>
              <span>
                数据包：<strong className="mono">{formatCount(capture.packet_count)}</strong>
              </span>
              <span>
                字节数：<strong className="mono">{formatBytes(capture.total_bytes)}</strong>
              </span>
              <span>
                时长：<strong className="mono">{formatDuration(capture.duration_s)}</strong>
              </span>
            </div>
            {capture.status === 'queued' && (
              <div className="progress-row">
                <Tag color="processing" style={{ marginInlineEnd: 0 }}>
                  排队中
                </Tag>
                <span className="progress-label">等待后台解析</span>
              </div>
            )}
            {capture.status === 'processing' && (
              <div className="progress-row">
                <Progress percent={percent} status="active" showInfo={false} />
                <span className="progress-label">
                  解析中 · {percent}% · 已入库 {formatCount(capture.packet_count)} 个包
                </span>
              </div>
            )}
            {capture.status === 'failed' && (
              <Alert
                type="error"
                showIcon
                message="解析失败"
                description={capture.error || '未知错误'}
                style={{ marginTop: 12 }}
              />
            )}
          </div>
          {active && (
            <div style={{ marginBottom: 12, color: '#8b949e', fontSize: 13 }}>
              文件正在解析，视图中的数据会随进度自动刷新。
            </div>
          )}
          <Outlet context={capture} />
        </div>
      </div>
    </div>
  );
}
```

- [ ] **Step 4: 运行检查确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build`

Expected: PASS（TypeScript 无错误；Vitest 22 个文件 82 个测试通过；构建成功）。

- [ ] **Step 5: 提交**

```bash
git add web/src/lib/help.ts web/src/lib/help.test.ts web/src/pages/HelpPage/index.tsx web/src/App.tsx web/src/pages/CapturesPage/index.tsx web/src/pages/workspace/index.tsx
git commit -m "feat: add help page and navigation links"
```

---

### Task 3: 工作区换文件、顶部吞吐缩略时间轴与第 11 个 Playwright 验收

**Files:**
- Modify: `web/src/pages/workspace/index.tsx`
- Modify: `web/src/styles/global.css`
- Test: `web/e2e/acceptance.spec.ts`

**Interfaces:**
- Consumes: 任务 1 的 `switchCapturePath`/`captureSwitchOptions`/`sparklineGeometry`/`ThroughputSparkline`；任务 2 的 `/help` 页面与工作区“帮助”链接；既有 `listCaptures`/`uploadCapture`/`getTimeline`/`formatThroughput`/`isActiveStatus`/`App.useApp`。
- Produces: 工作区标题行 `.workspace-title-actions`（缩略时间轴 `.workspace-sparkline`、`.workspace-sparkline-meta`、`Select` 切换文件、隐藏文件输入与“上传新文件”按钮）；`global.css` 布局样式；第 11 个 Playwright 用例。

先写失败验收测试并确认 RED（工作区尚未实现切换/缩略图），再实现工作区集成与样式。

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
```

- [ ] **Step 2: 运行验收确认 RED**

Run: `cd web && pnpm build && pnpm exec playwright test -g "switch workspace files"`

Expected: FAIL（等待 `.workspace-sparkline svg polyline` 或“切换文件”combobox 超时）；此时工作区尚未实现缩略图与换文件控件。

- [ ] **Step 3: 实现工作区集成与样式**

`web/src/pages/workspace/index.tsx`（完整文件）：

```tsx
import { useEffect, useMemo, useRef, useState } from 'react';
import type { ChangeEvent } from 'react';
import { Alert, App, Button, Progress, Select, Spin, Tag } from 'antd';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, NavLink, Outlet, useLocation, useNavigate, useParams } from 'react-router';
import { listCaptures, uploadCapture } from '../../api/captures';
import { errorMessage } from '../../api/client';
import { isActiveCapture, isActiveStatus, useCapture } from '../../api/hooks';
import { getTimeline } from '../../api/stats';
import { ThroughputSparkline } from '../../components/ThroughputSparkline';
import { formatBytes, formatCount, formatDuration, formatThroughput } from '../../lib/format';
import { sparklineGeometry } from '../../lib/sparkline';
import { captureSwitchOptions, switchCapturePath } from '../../lib/workspace';

const NAV_SECTIONS: Array<{ title: string; items: Array<{ path: string; label: string }> }> = [
  { title: '概况', items: [{ path: 'overview', label: '总览' }] },
  {
    title: '流量',
    items: [
      { path: 'packets', label: '数据包' },
      { path: 'layers', label: '协议分层' },
      { path: 'conversations', label: '会话 / 端点' },
      { path: 'flows', label: '流分析' },
      { path: 'charts', label: '图表' },
      { path: 'topology', label: '拓扑' },
    ],
  },
  {
    title: '应用层',
    items: [
      { path: 'app/dns', label: 'DNS 分析' },
      { path: 'app/http', label: 'HTTP 事务' },
      { path: 'app/tls', label: 'TLS / 证书' },
      { path: 'app/credentials', label: '明文凭据' },
      { path: 'app/files', label: '提取的文件' },
    ],
  },
  { title: '安全', items: [{ path: 'security', label: '态势研判' }] },
  { title: '取证', items: [{ path: 'hosts', label: '主机清单' }] },
  { title: '报告', items: [{ path: 'report', label: '分析报告' }] },
];

export default function Workspace() {
  const params = useParams();
  const captureId = Number(params.id);
  const query = useCapture(captureId);
  const navigate = useNavigate();
  const location = useLocation();
  const queryClient = useQueryClient();
  const { message } = App.useApp();
  const wasActive = useRef(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [switching, setSwitching] = useState(false);
  const active = isActiveCapture(query.data);
  const capturesQuery = useQuery({ queryKey: ['captures'], queryFn: listCaptures });
  const timelineQuery = useQuery({
    queryKey: ['stats', 'timeline', captureId],
    queryFn: () => getTimeline(captureId),
    refetchInterval: isActiveStatus(query.data?.status ?? 'completed') ? 1000 : false,
  });

  useEffect(() => {
    if (wasActive.current && !active && query.data) {
      queryClient.invalidateQueries({ queryKey: ['stats'] });
      queryClient.invalidateQueries({ queryKey: ['packets', captureId] });
      queryClient.invalidateQueries({ queryKey: ['traffic'] });
      queryClient.invalidateQueries({ queryKey: ['app'] });
      queryClient.invalidateQueries({ queryKey: ['hosts'] });
      queryClient.invalidateQueries({ queryKey: ['security'] });
      queryClient.invalidateQueries({ queryKey: ['report'] });
    }
    wasActive.current = active;
  }, [active, query.data, captureId, queryClient]);

  const sparklineItems = timelineQuery.data?.items ?? [];
  const peakBytes = useMemo(() => sparklineGeometry(sparklineItems).peakBytes, [sparklineItems]);
  const peakLabel = useMemo(() => {
    const timeline = timelineQuery.data;
    if (!timeline || peakBytes <= 0 || timeline.bucket_ns <= 0) return '—';
    return formatThroughput(peakBytes, timeline.bucket_ns / 1_000_000_000);
  }, [peakBytes, timelineQuery.data]);

  if (query.isPending) {
    return (
      <div className="page" style={{ textAlign: 'center', paddingTop: 64 }}>
        <Spin />
      </div>
    );
  }
  if (query.isError || !query.data) {
    return (
      <div className="page">
        <Alert
          type="error"
          showIcon
          message="无法加载文件"
          description={query.isError ? errorMessage(query.error) : '文件不存在'}
          action={
            <Button size="small" onClick={() => navigate('/')}>
              返回列表
            </Button>
          }
        />
      </div>
    );
  }
  const capture = query.data;
  const percent = Math.round(capture.progress * 100);

  const handleSwitch = (nextId: number) => {
    if (nextId === captureId) return;
    navigate(switchCapturePath(location.pathname, captureId, nextId));
  };

  const handleUpload = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    setSwitching(true);
    try {
      const created = await uploadCapture(file, () => {});
      message.success(`已上传 ${created.name}，正在打开`);
      await queryClient.invalidateQueries({ queryKey: ['captures'] });
      navigate(`/captures/${created.id}/overview`);
    } catch (err) {
      message.error(`上传 ${file.name} 失败：${errorMessage(err)}`);
    } finally {
      setSwitching(false);
    }
  };

  return (
    <div className="page">
      <div className="workspace-shell">
        <aside className="workspace-sidebar">
          <div className="workspace-sidebar-links">
            <Link to="/" className="workspace-back-link">
              ← 返回列表
            </Link>
            <Link to="/help" className="workspace-back-link">
              帮助
            </Link>
          </div>
          <div className="workspace-sidebar-title" title={capture.name}>
            {capture.name}
          </div>
          <nav className="workspace-view-switch">
            {NAV_SECTIONS.map((section) => (
              <div key={section.title}>
                <div className="nav-section">{section.title}</div>
                {section.items.map((item) => (
                  <NavLink
                    key={item.path}
                    to={`/captures/${captureId}/${item.path}`}
                    className={({ isActive }) =>
                      isActive ? 'workspace-nav-link active' : 'workspace-nav-link'
                    }
                  >
                    {item.label}
                  </NavLink>
                ))}
              </div>
            ))}
          </nav>
        </aside>
        <div className="workspace-main">
          <div className="workspace-top">
            <div className="workspace-title-row">
              <h4>{capture.name}</h4>
              {capture.status === 'failed' && <Tag color="error">失败</Tag>}
              <div className="workspace-title-actions">
                <span className="workspace-sparkline" title="吞吐缩略时间轴（时间桶字节峰值）">
                  <ThroughputSparkline items={sparklineItems} />
                </span>
                <span className="workspace-sparkline-meta">
                  <span className="page-subtitle">峰值吞吐</span>
                  <strong className="mono">{peakLabel}</strong>
                </span>
                <Select
                  className="workspace-switch-select"
                  value={capture.id}
                  options={captureSwitchOptions(capture, capturesQuery.data?.items ?? [])}
                  onChange={(nextId) => handleSwitch(nextId)}
                  showSearch
                  optionFilterProp="label"
                  loading={capturesQuery.isPending}
                  popupMatchSelectWidth={false}
                  style={{ width: 230 }}
                  aria-label="切换文件"
                />
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".pcap,.pcapng"
                  aria-label="上传新文件"
                  style={{ display: 'none' }}
                  onChange={handleUpload}
                />
                <Button size="small" loading={switching} onClick={() => fileInputRef.current?.click()}>
                  上传新文件
                </Button>
              </div>
            </div>
            <div className="workspace-meta">
              <span>
                格式/链路层：<strong>{capture.format ? capture.format.toUpperCase() : '—'}</strong>
                {capture.link_type_name ? ` · ${capture.link_type_name}` : ''}
              </span>
              <span>
                数据包：<strong className="mono">{formatCount(capture.packet_count)}</strong>
              </span>
              <span>
                字节数：<strong className="mono">{formatBytes(capture.total_bytes)}</strong>
              </span>
              <span>
                时长：<strong className="mono">{formatDuration(capture.duration_s)}</strong>
              </span>
            </div>
            {capture.status === 'queued' && (
              <div className="progress-row">
                <Tag color="processing" style={{ marginInlineEnd: 0 }}>
                  排队中
                </Tag>
                <span className="progress-label">等待后台解析</span>
              </div>
            )}
            {capture.status === 'processing' && (
              <div className="progress-row">
                <Progress percent={percent} status="active" showInfo={false} />
                <span className="progress-label">
                  解析中 · {percent}% · 已入库 {formatCount(capture.packet_count)} 个包
                </span>
              </div>
            )}
            {capture.status === 'failed' && (
              <Alert
                type="error"
                showIcon
                message="解析失败"
                description={capture.error || '未知错误'}
                style={{ marginTop: 12 }}
              />
            )}
          </div>
          {active && (
            <div style={{ marginBottom: 12, color: '#8b949e', fontSize: 13 }}>
              文件正在解析，视图中的数据会随进度自动刷新。
            </div>
          )}
          <Outlet context={capture} />
        </div>
      </div>
    </div>
  );
}
```

`web/src/styles/global.css`（完整文件）：

```css
:root {
  color-scheme: dark;
}

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  background: #0f1216;
  color: #c9d1d9;
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, 'Noto Sans SC', sans-serif;
}

a {
  color: #60a5fa;
  text-decoration: none;
}

a:hover {
  text-decoration: underline;
}

.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
}

.packet-table .ant-table-cell {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
}

.page {
  max-width: 1440px;
  margin: 0 auto;
  padding: 24px;
}

.page-header {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  margin-bottom: 16px;
}

.page-header h1 {
  margin: 0;
  font-size: 24px;
  font-weight: 600;
}

.page-subtitle {
  color: #8b949e;
  font-size: 13px;
}

.upload-box {
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 16px;
  margin-bottom: 16px;
}

.upload-hint {
  color: #8b949e;
  font-size: 13px;
  margin-top: 8px;
}

.workspace-top {
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 16px 20px;
  margin-bottom: 12px;
}

.workspace-title-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 12px;
}

.workspace-title-actions {
  margin-left: auto;
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.workspace-sparkline {
  display: inline-flex;
  align-items: center;
}

.workspace-sparkline svg {
  display: block;
}

.workspace-sparkline-empty {
  color: #8b949e;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
}

.workspace-sparkline-meta {
  display: inline-flex;
  align-items: baseline;
  gap: 4px;
  font-size: 12px;
  white-space: nowrap;
}

.workspace-title-row h4 {
  margin: 0;
  font-size: 20px;
}

.workspace-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  color: #8b949e;
  font-size: 13px;
  margin-top: 8px;
}

.workspace-meta strong {
  color: #c9d1d9;
  font-weight: 500;
}

.progress-row {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-top: 12px;
}

.progress-row .ant-progress {
  flex: 1;
  margin: 0;
}

.progress-label {
  font-size: 13px;
  color: #8b949e;
  white-space: nowrap;
}

.workspace-shell {
  display: grid;
  grid-template-columns: 180px minmax(0, 1fr);
  gap: 20px;
  align-items: start;
}

.workspace-sidebar {
  position: sticky;
  top: 16px;
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.workspace-sidebar-links {
  display: flex;
  justify-content: space-between;
  gap: 8px;
}

.workspace-back-link {
  font-size: 13px;
}

.workspace-sidebar-title {
  font-size: 13px;
  font-weight: 600;
  color: #c9d1d9;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  padding-bottom: 6px;
  border-bottom: 1px solid #21262d;
}

.workspace-view-switch {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.nav-section {
  margin-top: 10px;
  margin-bottom: 4px;
  padding: 0 8px;
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.06em;
  color: #8b949e;
}

.workspace-nav-link {
  display: block;
  padding: 7px 10px;
  border-radius: 6px;
  color: #c9d1d9;
  font-size: 13px;
}

.workspace-nav-link:hover {
  background: #1f2937;
  text-decoration: none;
}

.workspace-nav-link.active {
  background: #1d4ed84d;
  color: #ffffff;
  font-weight: 500;
}

.workspace-main {
  min-width: 0;
}

@media (max-width: 900px) {
  .workspace-shell {
    grid-template-columns: minmax(0, 1fr);
  }

  .workspace-sidebar {
    position: static;
  }

  .workspace-view-switch {
    flex-direction: row;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px;
  }

  .nav-section {
    margin-top: 0;
    width: 100%;
  }
}

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin-bottom: 16px;
}

.kpi-card {
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 14px 16px;
}

.kpi-label {
  font-size: 12px;
  color: #8b949e;
  margin-bottom: 6px;
}

.kpi-value {
  font-size: 20px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}

.chart-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
  gap: 16px;
  margin-bottom: 16px;
}

.donut-layout {
  display: flex;
  align-items: center;
  gap: 12px;
}

.donut-chart {
  flex: 0 0 54%;
  min-width: 0;
}

.donut-legend {
  flex: 1;
  min-width: 0;
  max-height: 260px;
  overflow: auto;
}

.legend-row {
  display: grid;
  grid-template-columns: 12px 1fr auto auto;
  gap: 8px;
  align-items: center;
  font-size: 13px;
  padding: 3px 0;
}

.legend-dot {
  width: 10px;
  height: 10px;
  border-radius: 2px;
}

.legend-name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.legend-value,
.legend-percent {
  color: #8b949e;
  font-variant-numeric: tabular-nums;
  text-align: right;
}

.top-list-row {
  display: grid;
  grid-template-columns: minmax(120px, 2fr) minmax(120px, 2fr) 64px 80px 90px 90px;
  gap: 10px;
  align-items: center;
  font-size: 13px;
  padding: 5px 0;
  border-bottom: 1px solid #21262d;
}

.top-list-row.endpoint {
  grid-template-columns: minmax(120px, 1.4fr) 70px 90px minmax(160px, 1.5fr) 90px;
}

.top-list-row.header {
  color: #8b949e;
  font-size: 12px;
  font-weight: 500;
}

.top-list-row .ellipsis {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.top-list-row .num {
  text-align: right;
  font-variant-numeric: tabular-nums;
}

.ratio-bar {
  width: 100%;
  height: 6px;
  background: #21262d;
  border-radius: 3px;
  overflow: hidden;
}

.ratio-fill {
  display: block;
  height: 100%;
  background: #3b82f6;
  border-radius: 3px;
}

.filter-panel {
  display: flex;
  flex-direction: column;
  gap: 10px;
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 12px;
  margin-bottom: 12px;
}

.filter-expression-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.filter-expression-row .ant-input {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
}

.filter-label {
  color: #8b949e;
  font-size: 12px;
  font-weight: 600;
  letter-spacing: 0.04em;
  flex: none;
}

.filter-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
}

.filter-bar .ant-select {
  min-width: 240px;
}

.filter-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.table-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 8px;
  flex-wrap: wrap;
}

.table-toolbar-left,
.table-toolbar-right {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.packet-layout {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 16px;
}

.packet-detail-grid {
  display: grid;
  grid-template-columns: minmax(320px, 5fr) minmax(360px, 6fr);
  gap: 16px;
}

@media (max-width: 1000px) {
  .packet-detail-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}

.tree-panel,
.hex-panel {
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  min-width: 0;
}

.panel-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 12px;
  border-bottom: 1px solid #2a313a;
  font-size: 13px;
  font-weight: 500;
}

.tree-body {
  max-height: 520px;
  overflow: auto;
  padding: 6px 0;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
  font-size: 12.5px;
  line-height: 22px;
}

.tree-row {
  display: flex;
  align-items: center;
  white-space: nowrap;
  cursor: pointer;
  padding-right: 10px;
  user-select: none;
}

.tree-row:hover {
  background: #1f2937;
}

.tree-row.selected {
  background: #1d4ed84d;
  outline: 1px solid #3b82f6;
  outline-offset: -1px;
}

.tree-caret {
  display: inline-block;
  width: 16px;
  text-align: center;
  color: #8b949e;
  flex: none;
}

.tree-caret.empty {
  visibility: hidden;
}

.tree-label {
  overflow: hidden;
  text-overflow: ellipsis;
}

.hex-body {
  max-height: 520px;
  overflow: auto;
  padding: 8px 10px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace;
  font-size: 12.5px;
  line-height: 20px;
  white-space: pre;
}

.hex-row {
  display: flex;
  align-items: center;
}

.hex-offset {
  color: #8b949e;
  width: 60px;
  flex: none;
  text-align: right;
  padding-right: 12px;
  user-select: none;
}

.hex-bytes {
  display: flex;
  flex: none;
}

.hex-byte {
  display: inline-block;
  width: 22px;
  text-align: center;
  border-radius: 2px;
  cursor: pointer;
}

.hex-byte.empty,
.hex-ascii.empty {
  cursor: default;
}

.hex-byte.highlighted,
.hex-ascii.highlighted {
  background: #3b82f680;
  color: #ffffff;
}

.hex-ascii {
  margin-left: 12px;
  color: #8b949e;
  display: inline-flex;
}

.hex-ascii-char {
  cursor: pointer;
  width: 8px;
  text-align: center;
}

.hex-ascii-char.highlighted {
  background: #3b82f680;
  color: #ffffff;
}

.packet-row-selected > td {
  background: #1d4ed84d !important;
}

.detail-placeholder {
  background: #161b22;
  border: 1px dashed #2a313a;
  border-radius: 8px;
  padding: 32px;
  color: #8b949e;
  text-align: center;
}

.chart-card-wide {
  grid-column: 1 / -1;
}

.topology-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 8px;
}

.topology-legend {
  display: flex;
  align-items: center;
  gap: 14px;
  flex-wrap: wrap;
  font-size: 13px;
}

.topology-legend-item {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.time-range-panel {
  background: #161b22;
  border: 1px solid #2a313a;
  border-radius: 8px;
  padding: 10px 12px;
}

.time-range-head {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-bottom: 8px;
  flex-wrap: wrap;
}

.time-range-head .page-subtitle {
  flex: 1;
  min-width: 160px;
}

.time-range-brush {
  display: flex;
  align-items: flex-end;
  gap: 1px;
  height: 48px;
  cursor: crosshair;
  user-select: none;
  touch-action: none;
}

.time-range-bar {
  flex: 1;
  min-width: 1px;
  background: #3b82f6;
  opacity: 0.55;
  border-radius: 1px 1px 0 0;
}

.time-range-bar.selected {
  opacity: 1;
  background: #60a5fa;
}

.time-range-bar.preview {
  opacity: 0.9;
  background: #93c5fd;
}
```

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `cd web && npx tsc --noEmit && pnpm test && pnpm build && pnpm e2e`

Expected: PASS（TypeScript 无错误；Vitest 22 个文件 82 个测试通过；构建成功；Playwright 11 个验收通过，约 40 秒）。

- [ ] **Step 5: 提交**

```bash
git add web/src/pages/workspace/index.tsx web/src/styles/global.css web/e2e/acceptance.spec.ts
git commit -m "feat: add workspace file switch, throughput sparkline and e2e"
```

---

## 执行后修订（2026-12-17）

按 Subagent-driven 方式在 worktree `app-workspace` 执行 3 个任务并 fast-forward 合并到本地 `main`。实现提交为 `78e53ea`（Task 1 工作区/缩略图辅助函数与 SVG 组件）、`a948aaa`（Task 2 帮助内容/页面/路由与导航入口）、`2220ac6`（Task 3 工作区换文件/缩略图集成/样式与第 11 个 Playwright 验收），收尾修复 `e9fdbf9`（缩略图空态样式与工作区切换状态打磨）。任务评审 Task 1–3 均 Spec Compliance PASS / Quality APPROVED（Task 2 实现方报告的 `.workspace-sidebar-links` 样式缺失按计划留到 Task 3，评审确认非缺口）；整分支终审结论 **READY TO MERGE**（无 Critical/Important，5 个 Minor），随后进行一轮小幅修复并经定向复审：5 项全部 ADDRESSED，无新增 Critical/Important。合并后 `main` 代码提交为 `e9fdbf9`。

### 最终验证（合并后 main，`e9fdbf9`）

- Go：`gofmt -l internal cmd` 无输出，`go vet ./...` 无输出，`go test -count=1 ./...` 全通过，顶层 `--- PASS` 333 行（与起点持平；本计划无 Go 改动）；`go.mod`、`go.sum`、`web/pnpm-lock.yaml`、`web/package.json` 未变化；无新增数据库迁移。
- 前端：`npx tsc --noEmit` 通过；`pnpm test` 22 个文件 84 个测试通过（起点 19 个文件 76 个测试；Task 1 后 21/81、Task 2 后 22/82，修复轮新增 2 个 `sparklinePeak` 测试）；`pnpm build` 成功；`pnpm e2e` 11 个 Playwright 验收通过（约 39.4 秒）。
- 任务评审：Task 1–3 均 Approved；终审 READY TO MERGE；修复轮定向复审通过。

### 裁决与修复记录

1. **终审 5 个 Minor 全部修复（`e9fdbf9`）**：
   - 将空态样式选择器改为 `.throughput-sparkline-empty`（与组件类名一致），预留 140×34 居中 muted 等宽样式避免时间轴数据到达时头部跳动；空态 `<span>` 增加 `role="img"`。
   - `lib/sparkline.ts` 导出 `sparklinePeak(items)` 并复用内部 `bucketBytes` 归一化；`sparklineGeometry` 改用该函数；Workspace 使用模块级稳定 `EMPTY_TIMELINE_ITEMS` 与 `sparklinePeak`，不再为读取峰值构建完整几何；`sparkline.test.ts` 新增 2 个覆盖空/负值/NaN/Infinity/混合输入的测试。
   - 时间轴查询增加 `enabled: query.isSuccess && Number.isFinite(captureId) && captureId > 0`，避免等待中/加载失败/非法 ID 产生多余失败请求；查询键与活动刷新逻辑不变。
   - `capturesQuery.isError` 时切换 `Select` 设置 `status="warning"` 并显示“列表加载失败”提示（带 title 说明），当前捕获仍保持可选项。
   - 工作区上传使用 `mountedRef` 在卸载后跳过成功提示、`invalidateQueries`、导航与错误提示/状态复位；上传期间禁用切换 `Select`。
   - 定向复审：5 项全部 ADDRESSED，无新增 Critical/Important。
2. **接受的非阻塞 Minor / Declined-to-judge**：
   - 空态占位硬编码 140×34 与组件默认尺寸一致（自定义宽高调用方目前不存在）；`sparklineGeometry` 内对 items 映射两次属可忽略开销；`useCapture(Number(params.id))` 对非法数字 ID 仍会请求一次 `captures/NaN` 属既有行为，本次未改。
   - 按 spec §17.14.4 接受的限制/设计：切换捕获丢弃查询参数；切换下拉仅最近 100 条；工作区上传不显示百分比进度；缩略时间轴无交互 tooltip/缩放；帮助内容为静态中文；帮助列表为常量；无组件级单测（测试环境为 node-only，采用纯逻辑 Vitest + Playwright）；切换捕获加载中显示既有整页 spinner。
3. **产物与清理**：worktree 的 `web/node_modules` 符号链接与构建/e2e 产物未入库，合并前已清理；合并后清理 worktree、分支、SDD 工作区与 `/tmp/acapa-plan20`。

### 明确阶段限制

见 spec §17.14.4：工作区切换下拉仅加载 `listCaptures()` 最近 100 条；切换捕获时丢弃当前视图查询参数；工作区上传仅按钮 loading（无百分比），成功后直接跳转新捕获总览；缩略时间轴为无交互 SVG，峰值吞吐按时间桶字节峰值换算，不替代总览页完整时间轴；帮助内容为静态中文，尚未接入中/英文切换；无后端/迁移改动。

### 下一阶段交接

阶段 6b-1 已交付工作区换文件（选择已有捕获 + 上传新文件）、顶部吞吐缩略时间轴与峰值吞吐、全局帮助页面与首页/工作区入口、第 11 个 Playwright 验收。下一步建议第 21 份计划实现阶段 6b-2：中/英文切换（i18n 框架与全站文案）；再下一份计划 6c 实现 TLS 密钥导入与解密、HTTP/2 明文还原。
