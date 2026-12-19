import type { TimelineBucket } from '../api/types';

export interface SparklineGeometry {
  points: string;
  area: string;
  peakBytes: number;
}

export interface SparklinePoint {
  x: number;
  y: number;
}

function bucketBytes(bucket: TimelineBucket): number {
  return Number.isFinite(bucket.bytes) && bucket.bytes > 0 ? bucket.bytes : 0;
}

export function sparklinePeak(items: TimelineBucket[]): number {
  if (items.length === 0) return 0;
  return Math.max(...items.map(bucketBytes));
}

export function sparklineGeometry(
  items: TimelineBucket[],
  width = 120,
  height = 32,
  padding = 2,
): SparklineGeometry {
  if (items.length === 0) {
    return { points: '', area: '', peakBytes: 0 };
  }
  const values = items.map(bucketBytes);
  const peakBytes = sparklinePeak(items);
  const base = height - padding;
  const span = height - padding * 2;
  const xs = values.map((_, index) =>
    values.length === 1 ? width / 2 : padding + (index * (width - padding * 2)) / (values.length - 1),
  );
  const points = values
    .map((value, index) => {
      const ratio = peakBytes > 0 ? value / peakBytes : 0;
      const y = base - ratio * span;
      return `${xs[index].toFixed(2)},${y.toFixed(2)}`;
    })
    .join(' ');
  const firstX = xs[0].toFixed(2);
  const lastX = xs[xs.length - 1].toFixed(2);
  return {
    points,
    area: `${firstX},${base.toFixed(2)} ${points} ${lastX},${base.toFixed(2)}`,
    peakBytes,
  };
}

export function sparklinePointAt(
  items: TimelineBucket[],
  index: number,
  width = 120,
  height = 32,
  padding = 2,
): SparklinePoint | null {
  if (index < 0 || index >= items.length) return null;
  const values = items.map(bucketBytes);
  const peakBytes = sparklinePeak(items);
  const base = height - padding;
  const span = height - padding * 2;
  const x = items.length === 1 ? width / 2 : padding + (index * (width - padding * 2)) / (items.length - 1);
  const ratio = peakBytes > 0 ? values[index] / peakBytes : 0;
  return { x, y: base - ratio * span };
}
