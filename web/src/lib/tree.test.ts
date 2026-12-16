import { describe, expect, it } from 'vitest';
import type { TreeNode } from '../api/types';
import {
  allExpandableKeys,
  ancestorKeys,
  buildNodeIndex,
  collapseAllKeys,
  deepestNodeAt,
  defaultExpandedKeys,
  highlightedRange,
  isGroupNode,
  nodeLabel,
} from './tree';

const root: TreeNode = {
  name: 'Frame',
  offset: 0,
  length: 0,
  children: [
    { name: 'Frame number', field: 'frame.number', show: 'Frame number: 1', offset: 0, length: 0 },
    {
      name: 'Ethernet',
      abbr: 'eth',
      show: 'Src: aa, Dst: bb',
      offset: 0,
      length: 14,
      children: [
        { name: 'Destination', field: 'eth.dst', show: 'Destination: bb', offset: 0, length: 6 },
        { name: 'Source', field: 'eth.src', show: 'Source: aa', offset: 6, length: 6 },
      ],
    },
    {
      name: 'IPv4',
      abbr: 'ip',
      show: 'Src: 10.0.0.1, Dst: 10.0.0.2',
      offset: 14,
      length: 20,
      children: [
        {
          name: 'Flags',
          field: 'ip.flags',
          show: 'Flags: 0x02',
          offset: 20,
          length: 1,
          children: [{ name: 'Dont fragment', field: 'ip.flags.df', show: 'Dont fragment: Set', offset: 20, length: 1 }],
        },
        {
          name: 'Options',
          offset: 21,
          length: 2,
          children: [{ name: 'NOP', field: 'ip.opt.nop', show: 'NOP', offset: 21, length: 1 }],
        },
      ],
    },
  ],
};

describe('nodeLabel', () => {
  it('combines protocol names with summaries', () => {
    expect(nodeLabel(root)).toBe('Frame');
    expect(nodeLabel(root.children![1])).toBe('Ethernet: Src: aa, Dst: bb');
    expect(nodeLabel(root.children![1].children![0])).toBe('Destination: bb');
  });

  it('falls back to the short show text or the name', () => {
    expect(nodeLabel({ name: 'Questions', show: 'Questions: 1', offset: 0, length: 0 })).toBe('Questions: 1');
    expect(nodeLabel({ name: 'Queries', offset: 0, length: 0 })).toBe('Queries');
  });
});

describe('isGroupNode', () => {
  it('identifies nodes with children but no field or abbr', () => {
    expect(isGroupNode(root.children![2].children![1])).toBe(true);
    expect(isGroupNode(root.children![2])).toBe(false);
    expect(isGroupNode(root.children![2].children![0])).toBe(false);
  });
});

describe('expansion keys', () => {
  it('expands the root, protocols and fields by default but collapses group nodes', () => {
    const keys = defaultExpandedKeys(root);
    expect(keys.has('')).toBe(true);
    expect(keys.has('1')).toBe(true);
    expect(keys.has('2')).toBe(true);
    expect(keys.has('2.0')).toBe(true);
    expect(keys.has('2.1')).toBe(false);
  });

  it('can list all expandable keys and collapse to the root', () => {
    expect(Array.from(allExpandableKeys(root)).sort()).toEqual(['', '1', '2', '2.0', '2.1']);
    expect(Array.from(collapseAllKeys(root))).toEqual(['']);
    expect(Array.from(collapseAllKeys({ name: 'Frame', offset: 0, length: 0 }))).toEqual([]);
  });

  it('lists ancestors from the parent up to the root', () => {
    expect(ancestorKeys('2.0.0')).toEqual(['2', '2.0', '']);
    expect(ancestorKeys('')).toEqual([]);
  });
});

describe('byte lookup', () => {
  const index = buildNodeIndex(root);

  it('indexes every node with a path key and depth', () => {
    expect(index.some((item) => item.key === '2.0.0' && item.depth === 3)).toBe(true);
    expect(index).toHaveLength(10);
  });

  it('finds the deepest node containing a byte', () => {
    expect(deepestNodeAt(index, 0)?.key).toBe('1.0');
    expect(deepestNodeAt(index, 6)?.key).toBe('1.1');
    expect(deepestNodeAt(index, 20)?.key).toBe('2.0.0');
    expect(deepestNodeAt(index, 33)?.key).toBe('2');
    expect(deepestNodeAt(index, 100)).toBeNull();
  });

  it('ignores nodes with zero length', () => {
    expect(deepestNodeAt(index, 0)?.node.field).not.toBe('frame.number');
  });

  it('turns a node into a clamped byte range', () => {
    expect(highlightedRange(root.children![1].children![1], 40)).toEqual({ start: 6, end: 12 });
    expect(highlightedRange(root.children![0], 40)).toBeNull();
    expect(highlightedRange(null, 40)).toBeNull();
    expect(highlightedRange({ name: 'tail', offset: 38, length: 10 }, 40)).toEqual({ start: 38, end: 40 });
    expect(highlightedRange({ name: 'out', offset: 50, length: 2 }, 40)).toBeNull();
    expect(highlightedRange({ name: 'neg', offset: -3, length: 2 }, 40)).toBeNull();
    expect(highlightedRange(root.children![1], 0)).toBeNull();
  });
});
