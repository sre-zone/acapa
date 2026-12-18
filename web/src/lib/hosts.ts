import type { ARPPair, DHCPEvent, HostStat } from '../api/types';
import { translate } from '../i18n/messages';
import type { Lang, MessageKey } from '../i18n/messages';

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
    const parts = [host.ip, host.hostname, host.os_guess, host.country, host.country_code, host.asn, host.org];
    for (const item of host.macs) parts.push(item.mac, item.vendor);
    for (const port of host.ports) parts.push(`${port.transport}/${port.port}`);
    const haystack = parts.join(' ').toLowerCase();
    return terms.every((term) => haystack.includes(term));
  });
}

const DHCP_KIND_KEYS: Record<string, MessageKey> = {
  Discover: 'hosts.dhcp.discover',
  Offer: 'hosts.dhcp.offer',
  Request: 'hosts.dhcp.request',
  Ack: 'hosts.dhcp.ack',
  Nak: 'hosts.dhcp.nak',
  Release: 'hosts.dhcp.release',
  Decline: 'hosts.dhcp.decline',
  Inform: 'hosts.dhcp.inform',
};

export function dhcpKindLabel(kind: string, lang: Lang = 'zh'): string {
  if (!kind) return '—';
  return Object.hasOwn(DHCP_KIND_KEYS, kind) ? translate(lang, DHCP_KIND_KEYS[kind]) : kind;
}
