import type { LayerStat } from '../api/types';

export interface LayerNode {
  key: string;
  layer: string;
  path: string;
  packets: number;
  bytes: number;
  children: LayerNode[];
}

export function buildLayerTree(items: LayerStat[]): LayerNode[] {
  const nodes = new Map<string, LayerNode>();
  for (const item of items) {
    const path = item.parent ? `${item.parent}/${item.layer}` : item.layer;
    nodes.set(path, {
      key: path,
      layer: item.layer,
      path,
      packets: item.packets,
      bytes: item.bytes,
      children: [],
    });
  }
  const roots: LayerNode[] = [];
  for (const node of nodes.values()) {
    const slash = node.path.lastIndexOf('/');
    const parentKey = slash >= 0 ? node.path.slice(0, slash) : '';
    const parent = parentKey ? nodes.get(parentKey) : undefined;
    if (parent) parent.children.push(node);
    else roots.push(node);
  }
  const sortLevel = (list: LayerNode[]) => {
    list.sort((a, b) => b.packets - a.packets || a.layer.localeCompare(b.layer));
    for (const node of list) sortLevel(node.children);
  };
  sortLevel(roots);
  return roots;
}

export interface FlatLayerNode extends LayerNode {
  depth: number;
}

export function flattenLayerTree(nodes: LayerNode[], depth = 0): FlatLayerNode[] {
  const out: FlatLayerNode[] = [];
  for (const node of nodes) {
    out.push({ ...node, depth });
    out.push(...flattenLayerTree(node.children, depth + 1));
  }
  return out;
}

export function layerFilterExpression(layer: string): string {
  return `layer==${layer.trim()}`;
}

export function layerPacketsPath(captureId: number, layer: string): string {
  const params = new URLSearchParams({ filter: layerFilterExpression(layer) });
  return `/captures/${captureId}/packets?${params.toString()}`;
}
