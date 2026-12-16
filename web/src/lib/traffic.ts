import type { TrafficConversation } from '../api/types';
import { formatAxisTime, rfc3339ToNs } from './time';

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

export function timelineLabels(startTs: string, bucketNs: number, count: number): string[] {
  if (!startTs || count <= 0) return [];
  const start = rfc3339ToNs(startTs);
  const step = BigInt(bucketNs);
  return Array.from({ length: count }, (_, index) => formatAxisTime(start + step * BigInt(index)));
}
