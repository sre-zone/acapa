import type { TimelineBucket } from '../api/types';

function bucketBytes(bucket: TimelineBucket): number {
  return Number.isFinite(bucket.bytes) && bucket.bytes > 0 ? bucket.bytes : 0;
}

export function sparklinePeak(items: TimelineBucket[]): number {
  if (items.length === 0) return 0;
  return Math.max(...items.map(bucketBytes));
}
