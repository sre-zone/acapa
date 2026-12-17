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
