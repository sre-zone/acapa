import type { TrafficConversation } from '../api/types';
import type { Lang } from '../i18n/messages';
import { formatAxisTime, nsToRfc3339, rfc3339ToNs } from './time';

export type ConversationFilterKind = 'ipv4' | 'ipv6' | 'tcp' | 'udp' | 'eth';

export function conversationFilter(kind: ConversationFilterKind, item: TrafficConversation): string {
  if (kind === 'eth') {
    return `eth.addr==${item.a} && eth.addr==${item.b}`;
  }
  if (kind === 'tcp' || kind === 'udp') {
    const parts = [kind, `ip.addr==${item.a}`, `ip.addr==${item.b}`];
    const ports = new Set<number>();
    if (item.a_port !== null) ports.add(item.a_port);
    if (item.b_port !== null) ports.add(item.b_port);
    for (const port of ports) parts.push(`${kind}.port==${port}`);
    return parts.join(' && ');
  }
  return `ip.addr==${item.a} && ip.addr==${item.b}`;
}

export function endpointFilter(ip: string): string {
  return `ip.addr==${ip}`;
}

export function portFilter(transport: string, port: number): string {
  const proto = transport.toLowerCase();
  return `${proto} && ${proto}.port==${port}`;
}

export function formatTableTotal(shown: number, total: number, lang: Lang = 'zh'): string {
  if (lang === 'en') {
    if (total > shown) {
      return `Showing first ${shown.toLocaleString('en-US')} of ${total.toLocaleString('en-US')}`;
    }
    return `${total.toLocaleString('en-US')} total`;
  }
  if (total > shown) {
    return `显示前 ${shown.toLocaleString('en-US')} 条，共 ${total.toLocaleString('en-US')} 条`;
  }
  return `共 ${total.toLocaleString('en-US')} 条`;
}

export function timelineLabels(startTs: string | null, bucketNs: number, count: number): string[] {
  if (!startTs || count <= 0) return [];
  const start = rfc3339ToNs(startTs);
  const step = BigInt(bucketNs);
  return Array.from({ length: count }, (_, index) => formatAxisTime(start + step * BigInt(index)));
}

export function bandRange(
  timestamps: Array<string | null>,
  bucketNs: number,
  startIndex: number,
  endIndex: number,
): { from: string; to: string } | null {
  if (timestamps.length === 0 || bucketNs <= 0) return null;
  const first = Math.max(0, Math.min(timestamps.length - 1, Math.min(startIndex, endIndex)));
  const last = Math.max(0, Math.min(timestamps.length - 1, Math.max(startIndex, endIndex)));
  const firstTs = timestamps[first];
  const lastTs = timestamps[last];
  if (!firstTs || !lastTs) return null;
  try {
    const fromNs = rfc3339ToNs(firstTs);
    const toNs = rfc3339ToNs(lastTs) + BigInt(bucketNs) - 1n;
    return { from: nsToRfc3339(fromNs), to: nsToRfc3339(toNs) };
  } catch {
    return null;
  }
}

export function isWithinRange(ts: string | null, from: string, to: string): boolean {
  if (!ts) return false;
  if (!from && !to) return true;
  try {
    const ns = rfc3339ToNs(ts);
    if (from && ns < rfc3339ToNs(from)) return false;
    if (to && ns > rfc3339ToNs(to)) return false;
    return true;
  } catch {
    return false;
  }
}
