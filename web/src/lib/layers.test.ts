import { describe, expect, it } from 'vitest';
import { buildLayerTree, flattenLayerTree, layerFilterExpression, layerPacketsPath } from './layers';

describe('buildLayerTree', () => {
  it('builds parent paths and sorts each level by packets then name', () => {
    const roots = buildLayerTree([
      { parent: '', layer: 'eth', packets: 10, bytes: 1000 },
      { parent: 'eth', layer: 'ipv4', packets: 8, bytes: 800 },
      { parent: 'eth/ipv4', layer: 'tcp', packets: 5, bytes: 500 },
      { parent: 'eth', layer: 'arp', packets: 2, bytes: 200 },
      { parent: 'eth/ipv4/tcp', layer: 'http', packets: 3, bytes: 300 },
      { parent: 'missing', layer: 'orphan', packets: 1, bytes: 10 },
    ]);
    expect(roots.map((node) => node.layer)).toEqual(['eth', 'orphan']);
    expect(roots[0].path).toBe('eth');
    expect(roots[0].children.map((node) => node.layer)).toEqual(['ipv4', 'arp']);
    expect(roots[0].children[0].path).toBe('eth/ipv4');
    expect(roots[0].children[0].children[0].children[0]).toMatchObject({
      layer: 'http',
      path: 'eth/ipv4/tcp/http',
      packets: 3,
      bytes: 300,
    });
    expect(roots[1]).toMatchObject({ layer: 'orphan', children: [] });
  });

  it('returns an empty array for no layers', () => {
    expect(buildLayerTree([])).toEqual([]);
    expect(flattenLayerTree([])).toEqual([]);
  });

  it('flattens depth-first with depths', () => {
    const tree = buildLayerTree([
      { parent: '', layer: 'eth', packets: 10, bytes: 1000 },
      { parent: 'eth', layer: 'ipv4', packets: 8, bytes: 800 },
      { parent: 'eth/ipv4', layer: 'tcp', packets: 5, bytes: 500 },
      { parent: 'eth', layer: 'arp', packets: 2, bytes: 200 },
    ]);
    expect(flattenLayerTree(tree).map((node) => [node.layer, node.depth])).toEqual([
      ['eth', 0],
      ['ipv4', 1],
      ['tcp', 2],
      ['arp', 1],
    ]);
  });
});

describe('layer filter links', () => {
  it('builds layer filter expressions and packet page paths', () => {
    expect(layerFilterExpression('http')).toBe('layer==http');
    expect(layerPacketsPath(7, 'tcp')).toBe('/captures/7/packets?filter=layer%3D%3Dtcp');
    expect(layerFilterExpression(' ipv6_hopopts ')).toBe('layer==ipv6_hopopts');
    expect(layerFilterExpression('tlsv1.3')).toBe('layer==tlsv1.3');
    expect(layerFilterExpression('data')).toBe('layer==data');
  });
});
