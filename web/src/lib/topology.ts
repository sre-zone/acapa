import type { EChartsOption } from 'echarts';
import type { Topology, TopologyNode } from '../api/types';
import { translate } from '../i18n/messages';
import type { Lang, MessageKey } from '../i18n/messages';
import { paletteColor } from './protocol';
import { THEME_COLORS } from '../theme/prefs';
import type { ThemeName } from '../theme/prefs';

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

const TOPOLOGY_KIND_PALETTE_INDEX: Record<TopologyNode['kind'], number> = {
  internal: 0,
  external: 5,
  multicast: 2,
  loopback: 1,
};

export function topologyKindColor(kind: TopologyNode['kind'], theme: ThemeName = 'dark'): string {
  return paletteColor(TOPOLOGY_KIND_PALETTE_INDEX[kind], theme);
}

export function topologyNodeSize(bytes: number, maxBytes: number): number {
  const ratio = maxBytes > 0 ? Math.max(0, bytes) / maxBytes : 0;
  return 18 + Math.round(26 * Math.sqrt(ratio));
}

export function buildTopologyOption(
  topology: Topology,
  lang: Lang = 'zh',
  theme: ThemeName = 'dark',
): EChartsOption {
  const colors = THEME_COLORS[theme];
  const maxBytes = Math.max(1, ...topology.nodes.map((node) => node.bytes));
  const maxEdgeBytes = Math.max(1, ...topology.edges.map((edge) => edge.bytes));
  const data = topology.nodes.map((node) => ({
    id: node.ip,
    name: node.ip,
    value: node.bytes,
    symbolSize: topologyNodeSize(node.bytes, maxBytes),
    category: TOPOLOGY_KINDS.indexOf(node.kind),
    itemStyle: { color: topologyKindColor(node.kind, theme) },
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
        label: { show: true, position: 'right', color: colors.text, fontSize: 11 },
        lineStyle: { color: colors.connector, opacity: 0.7, curveness: 0.1 },
        emphasis: { focus: 'adjacency' },
      },
    ],
  };
}
