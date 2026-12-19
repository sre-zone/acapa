import { useMemo } from 'react';
import type { TimelineBucket } from '../api/types';
import { sparklineGeometry } from '../lib/sparkline';
import { useI18n } from '../i18n';

export function ThroughputSparkline({
  items,
  width = 140,
  height = 34,
  fluid = false,
}: {
  items: TimelineBucket[];
  width?: number;
  height?: number;
  fluid?: boolean;
}) {
  const { t } = useI18n();
  const geometry = useMemo(() => sparklineGeometry(items, width, height), [items, width, height]);
  const ariaLabel = t('workspace.sparklineAria');
  if (items.length === 0 || geometry.points === '') {
    return (
      <span
        className="throughput-sparkline throughput-sparkline-empty"
        role="img"
        aria-label={ariaLabel}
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
      preserveAspectRatio={fluid ? 'none' : undefined}
      role="img"
      aria-label={ariaLabel}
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
