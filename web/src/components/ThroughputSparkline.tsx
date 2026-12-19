import { useMemo } from 'react';
import type { TimelineBucket } from '../api/types';
import { useI18n } from '../i18n';
import { formatBytes, formatThroughput } from '../lib/format';
import { sparklineGeometry, sparklinePointAt } from '../lib/sparkline';
import { formatLocalDateTime } from '../lib/time';

export function ThroughputSparkline({
  items,
  width = 140,
  height = 34,
  fluid = false,
  bucketNs = 0,
  hoverIndex = null,
}: {
  items: TimelineBucket[];
  width?: number;
  height?: number;
  fluid?: boolean;
  bucketNs?: number;
  hoverIndex?: number | null;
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
  const activeHover =
    hoverIndex !== null && hoverIndex >= 0 && hoverIndex < items.length ? hoverIndex : null;
  const hoverBucket = activeHover !== null ? items[activeHover] : null;
  const hoverPoint = activeHover !== null ? sparklinePointAt(items, activeHover, width, height) : null;
  const xRatio = hoverPoint ? hoverPoint.x / width : 0;
  const align = xRatio < 0.12 ? 'align-start' : xRatio > 0.88 ? 'align-end' : 'align-center';
  const hoverTime = hoverBucket ? (hoverBucket.ts ? formatLocalDateTime(hoverBucket.ts) : '—') : '';
  const hoverValue = hoverBucket
    ? bucketNs > 0
      ? formatThroughput(hoverBucket.bytes, bucketNs / 1_000_000_000)
      : formatBytes(hoverBucket.bytes)
    : '';
  return (
    <span className="throughput-sparkline-wrap" style={{ height }}>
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
      {hoverBucket && hoverPoint && (
        <>
          <span
            className="throughput-sparkline-guide"
            style={{ left: `${(hoverPoint.x / width) * 100}%` }}
          />
          <span
            className="throughput-sparkline-dot"
            style={{
              left: `${(hoverPoint.x / width) * 100}%`,
              top: `${(hoverPoint.y / height) * 100}%`,
            }}
          />
          <span
            className={`throughput-sparkline-tooltip ${align}`}
            style={{ left: `${(hoverPoint.x / width) * 100}%` }}
            role="tooltip"
          >
            <span>
              {t('workspace.sparklineTooltipTime')}
              {hoverTime}
            </span>
            <span>
              {t('workspace.sparklineTooltipValue')}
              <strong>{hoverValue}</strong>
            </span>
          </span>
        </>
      )}
    </span>
  );
}
