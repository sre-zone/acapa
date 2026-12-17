import { useState } from 'react';
import { Button, Spin } from 'antd';
import type { TimelineBucket } from '../../../api/types';
import { formatLocalDateTime } from '../../../lib/time';
import { bandRange, isWithinRange } from '../../../lib/traffic';
import { useI18n } from '../../../i18n';

function indexAt(clientX: number, element: HTMLDivElement, count: number): number {
  const rect = element.getBoundingClientRect();
  if (rect.width <= 0 || count === 0) return 0;
  const ratio = (clientX - rect.left) / rect.width;
  return Math.max(0, Math.min(count - 1, Math.floor(ratio * count)));
}

export function TimeRangeBrush({
  items,
  bucketNs,
  loading,
  from,
  to,
  onChange,
  onClear,
}: {
  items: TimelineBucket[];
  bucketNs: number;
  loading: boolean;
  from: string;
  to: string;
  onChange: (from: string, to: string) => void;
  onClear: () => void;
}) {
  const { t } = useI18n();
  const [dragStart, setDragStart] = useState<number | null>(null);
  const [dragEnd, setDragEnd] = useState<number | null>(null);
  const maxPackets = items.reduce((max, item) => Math.max(max, item.packets), 0);
  const timestamps = items.map((item) => item.ts);
  const active = Boolean(from || to);

  const releaseCapture = (event: React.PointerEvent<HTMLDivElement>) => {
    try {
      if (event.currentTarget.hasPointerCapture(event.pointerId)) {
        event.currentTarget.releasePointerCapture(event.pointerId);
      }
    } catch {
      // Pointer capture may already be gone if the browser cancelled the gesture.
    }
  };

  const handlePointerDown = (event: React.PointerEvent<HTMLDivElement>) => {
    if (event.button !== 0 || items.length === 0) return;
    const index = indexAt(event.clientX, event.currentTarget, items.length);
    event.currentTarget.setPointerCapture(event.pointerId);
    setDragStart(index);
    setDragEnd(index);
  };

  const handlePointerMove = (event: React.PointerEvent<HTMLDivElement>) => {
    if (dragStart === null) return;
    setDragEnd(indexAt(event.clientX, event.currentTarget, items.length));
  };

  const handlePointerUp = (event: React.PointerEvent<HTMLDivElement>) => {
    releaseCapture(event);
    if (dragStart === null) return;
    const end = indexAt(event.clientX, event.currentTarget, items.length);
    const start = dragStart;
    setDragStart(null);
    setDragEnd(null);
    const range = bandRange(timestamps, bucketNs, start, end);
    if (range) onChange(range.from, range.to);
  };

  const handlePointerCancel = (event: React.PointerEvent<HTMLDivElement>) => {
    releaseCapture(event);
    setDragStart(null);
    setDragEnd(null);
  };

  const handleDoubleClick = () => {
    if (active) onClear();
  };

  const previewStart = dragStart !== null && dragEnd !== null ? Math.min(dragStart, dragEnd) : null;
  const previewEnd = dragStart !== null && dragEnd !== null ? Math.max(dragStart, dragEnd) : null;

  return (
    <div className="time-range-panel">
      <div className="time-range-head">
        <span className="filter-label">{t('packets.timeRange.title')}</span>
        <span className="page-subtitle">
          {active
            ? `${from ? formatLocalDateTime(from) : t('packets.timeRange.earliest')} — ${to ? formatLocalDateTime(to) : t('packets.timeRange.latest')}`
            : t('packets.timeRange.hint')}
        </span>
        {active && (
          <Button size="small" onClick={onClear}>
            {t('packets.timeRange.clear')}
          </Button>
        )}
      </div>
      {loading && items.length === 0 ? (
        <Spin size="small" />
      ) : items.length === 0 ? (
        <span className="page-subtitle">{t('packets.timeRange.empty')}</span>
      ) : (
        <div
          className="time-range-brush"
          data-testid="time-range-brush"
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerCancel={handlePointerCancel}
          onDoubleClick={handleDoubleClick}
          title={t('packets.timeRange.tooltip')}
        >
          {items.map((item, index) => {
            const selected = active && isWithinRange(item.ts, from, to);
            const preview = previewStart !== null && previewEnd !== null && index >= previewStart && index <= previewEnd;
            const height = maxPackets > 0 ? Math.max(4, Math.round((item.packets / maxPackets) * 100)) : 4;
            return (
              <div
                key={item.ts ?? index}
                data-bucket-index={index}
                className={`time-range-bar${selected ? ' selected' : ''}${preview ? ' preview' : ''}`}
                style={{ height: `${height}%` }}
                title={t('packets.timeRange.bucket', { packets: item.packets, bytes: item.bytes })}
              />
            );
          })}
        </div>
      )}
    </div>
  );
}
