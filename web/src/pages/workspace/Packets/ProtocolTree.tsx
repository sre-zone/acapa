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
