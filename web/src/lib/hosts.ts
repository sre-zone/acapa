import type { ARPPair, DHCPEvent, HostStat } from '../api/types';

export function hostFilter(host: HostStat): string {
  return `ip.addr==${host.ip}`;
}

export function arpFilter(pair: ARPPair): string {
  return `ip.addr==${pair.ip} && eth.addr==${pair.mac}`;
}

export function dhcpFilter(event: DHCPEvent): string {
  return `dhcp && eth.addr==${event.mac}`;
}

export function filterHosts(hosts: HostStat[], query: string): HostStat[] {
  const terms = query
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  if (terms.length === 0) return hosts;
  return hosts.filter((host) => {
    const parts = [host.ip, host.hostname, host.os_guess];
    for (const item of host.macs) parts.push(item.mac, item.vendor);
    for (const port of host.ports) parts.push(`${port.transport}/${port.port}`);
    const haystack = parts.join(' ').toLowerCase();
    return terms.every((term) => haystack.includes(term));
  });
}

const DHCP_KIND_LABELS: Record<string, string> = {
  Discover: '发现',
  Offer: '提供',
  Request: '请求',
  Ack: '确认',
  Nak: '拒绝',
  Release: '释放',
  Decline: '拒绝分配',
  Inform: '信息',
};

export function dhcpKindLabel(kind: string): string {
  if (!kind) return '—';
  return DHCP_KIND_LABELS[kind] ?? kind;
}
