import { useEffect, useMemo, useState } from 'react';
import type { PacketDetail as PacketDetailData, TreeNode } from '../../../api/types';
import { hexToBytes } from '../../../lib/hex';
import { buildNodeIndex, deepestNodeAt, highlightedRange } from '../../../lib/tree';
import { HexView } from './HexView';
import { ProtocolTree } from './ProtocolTree';

export function PacketDetail({ detail }: { detail: PacketDetailData }) {
  const bytes = useMemo(() => hexToBytes(detail.raw_hex), [detail.raw_hex]);
  const index = useMemo(() => buildNodeIndex(detail.tree), [detail.tree]);
  const nodeByKey = useMemo(() => new Map(index.map((item) => [item.key, item.node])), [index]);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [hoveredNode, setHoveredNode] = useState<TreeNode | null>(null);

  useEffect(() => {
    setSelectedKey(null);
    setHoveredNode(null);
  }, [detail.id]);

  const selectedNode = selectedKey !== null ? (nodeByKey.get(selectedKey) ?? null) : null;
  const activeNode = hoveredNode ?? selectedNode;
  const highlight = useMemo(() => highlightedRange(activeNode, bytes.length), [activeNode, bytes.length]);
  const scrollRange = useMemo(() => highlightedRange(selectedNode, bytes.length), [selectedNode, bytes.length]);

  const selectByte = (byteIndex: number) => {
    const found = deepestNodeAt(index, byteIndex);
    setSelectedKey(found?.key ?? null);
  };

  return (
    <div className="packet-detail-grid">
      <div className="tree-panel">
        <ProtocolTree
          root={detail.tree}
          selectedKey={selectedKey}
          onHover={setHoveredNode}
          onSelect={(key) => {
            setSelectedKey(key);
            setHoveredNode(null);
          }}
        />
      </div>
      <div className="hex-panel">
        <HexView bytes={bytes} highlight={highlight} scrollRange={scrollRange} onSelectByte={selectByte} />
      </div>
    </div>
  );
}
