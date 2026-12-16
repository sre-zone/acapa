import type { TreeNode } from '../api/types';

export interface IndexedNode {
  key: string;
  node: TreeNode;
  depth: number;
}

export interface ByteRange {
  start: number;
  end: number;
}

export function nodeLabel(node: TreeNode): string {
  if (node.abbr) return node.show ? `${node.name}: ${node.show}` : node.name;
  return node.show || node.name;
}

export function isGroupNode(node: TreeNode): boolean {
  return Boolean(node.children?.length) && !node.field && !node.abbr;
}

export function buildNodeIndex(root: TreeNode): IndexedNode[] {
  const out: IndexedNode[] = [];
  const walk = (node: TreeNode, key: string, depth: number) => {
    out.push({ key, node, depth });
    node.children?.forEach((child, index) => walk(child, key ? `${key}.${index}` : String(index), depth + 1));
  };
  walk(root, '', 0);
  return out;
}

export function deepestNodeAt(index: IndexedNode[], byteIndex: number): IndexedNode | null {
  let best: IndexedNode | null = null;
  for (const item of index) {
    const { offset, length } = item.node;
    if (length <= 0 || byteIndex < offset || byteIndex >= offset + length) continue;
    if (
      !best ||
      item.depth > best.depth ||
      (item.depth === best.depth && item.node.length < best.node.length)
    ) {
      best = item;
    }
  }
  return best;
}

export function highlightedRange(node: TreeNode | null, byteCount: number): ByteRange | null {
  if (!node || node.length <= 0 || byteCount <= 0) return null;
  const start = Math.max(0, node.offset);
  const end = Math.min(node.offset + node.length, byteCount);
  if (start >= end) return null;
  return { start, end };
}

export function defaultExpandedKeys(root: TreeNode): Set<string> {
  const keys = new Set<string>();
  const walk = (node: TreeNode, key: string, isRoot: boolean) => {
    const hasChildren = Boolean(node.children?.length);
    if (hasChildren && (isRoot || !isGroupNode(node))) keys.add(key);
    node.children?.forEach((child, index) => walk(child, key ? `${key}.${index}` : String(index), false));
  };
  walk(root, '', true);
  return keys;
}

export function allExpandableKeys(root: TreeNode): Set<string> {
  const keys = new Set<string>();
  const walk = (node: TreeNode, key: string) => {
    if (node.children?.length) keys.add(key);
    node.children?.forEach((child, index) => walk(child, key ? `${key}.${index}` : String(index)));
  };
  walk(root, '');
  return keys;
}

export function collapseAllKeys(root: TreeNode): Set<string> {
  return new Set(root.children?.length ? [''] : []);
}

export function ancestorKeys(key: string): string[] {
  if (!key) return [];
  const parts = key.split('.');
  const out: string[] = [];
  for (let i = 1; i < parts.length; i += 1) {
    out.push(parts.slice(0, i).join('.'));
  }
  out.push('');
  return out;
}
