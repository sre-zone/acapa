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
      <span
        className="throughput-sparkline throughput-sparkline-empty"
        role="img"
        aria-label="吞吐缩略时间轴"
      >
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
