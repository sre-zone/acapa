import { describe, expect, it } from 'vitest';
import type { ARPPair, DHCPEvent, HostStat } from '../api/types';
import { arpFilter, dhcpFilter, dhcpKindLabel, filterHosts, hostFilter } from './hosts';

const linuxHost: HostStat = {
  ip: '10.0.0.1',
  packets: 4,
  bytes: 300,
  packets_tx: 3,
  bytes_tx: 200,
  packets_rx: 1,
  bytes_rx: 100,
  ttl: 64,
  macs: [{ mac: 'b8:27:eb:11:22:33', vendor: 'Raspberry Pi Foundation', packets: 4 }],
  hostname: 'alice-laptop',
  os_guess: 'Linux/Unix/Android/iOS',
  country: 'Private',
  country_code: '',
  asn: '',
  org: '',
  internal: true,
  ports: [
    { transport: 'UDP', port: 9000, packets: 2, bytes: 100 },
    { transport: 'TCP', port: 80, packets: 2, bytes: 200 },
  ],
  first_ts: '2026-07-29T11:58:42Z',
  last_ts: '2026-07-29T11:58:45Z',
};

const windowsHost: HostStat = {
  ...linuxHost,
  ip: '10.0.0.2',
  macs: [{ mac: '00:50:56:aa:bb:cc', vendor: 'VMware', packets: 2 }],
  hostname: '',
  os_guess: 'Windows',
  ports: [],
};

const arp: ARPPair = {
  ip: '10.0.0.1',
  mac: 'b8:27:eb:11:22:33',
  vendor: 'Raspberry Pi Foundation',
  packets: 2,
  first_ts: '2026-07-29T11:58:42Z',
  last_ts: '2026-07-29T11:58:43Z',
};

const dhcp: DHCPEvent = {
  seq: 1,
  timestamp: '2026-07-29T11:58:42Z',
  kind: 'Discover',
  mac: 'b8:27:eb:11:22:33',
  hostname: 'alice-laptop',
  ip: '0.0.0.0',
  vendor: 'MSFT 5.0',
};

describe('host helpers', () => {
  it('builds packet filters for hosts, ARP pairs and DHCP events', () => {
    expect(hostFilter(linuxHost)).toBe('ip.addr==10.0.0.1');
    expect(arpFilter(arp)).toBe('ip.addr==10.0.0.1 && eth.addr==b8:27:eb:11:22:33');
    expect(dhcpFilter(dhcp)).toBe('dhcp && eth.addr==b8:27:eb:11:22:33');
  });

  it('filters hosts by IP, hostname, OS, vendor, MAC, geo/ASN and port terms', () => {
    const publicHost: HostStat = {
      ...windowsHost,
      ip: '8.8.8.8',
      hostname: 'dns.google',
      os_guess: 'Network Device',
      country: 'United States',
      country_code: 'US',
      asn: 'AS15169',
      org: 'Google LLC',
      internal: false,
    };
    const hosts = [linuxHost, windowsHost, publicHost];
    expect(filterHosts(hosts, '')).toEqual(hosts);
    expect(filterHosts(hosts, '   ')).toEqual(hosts);
    expect(filterHosts(hosts, 'alice')).toEqual([linuxHost]);
    expect(filterHosts(hosts, '10.0.0.2')).toEqual([windowsHost]);
    expect(filterHosts(hosts, 'windows')).toEqual([windowsHost]);
    expect(filterHosts(hosts, 'RASPBERRY')).toEqual([linuxHost]);
    expect(filterHosts(hosts, 'united states')).toEqual([publicHost]);
    expect(filterHosts(hosts, 'as15169')).toEqual([publicHost]);
    expect(filterHosts(hosts, 'google llc')).toEqual([publicHost]);
    expect(filterHosts(hosts, 'b8:27:eb')).toEqual([linuxHost]);
    expect(filterHosts(hosts, 'udp/9000')).toEqual([linuxHost]);
    expect(filterHosts(hosts, 'raspberry 80')).toEqual([linuxHost]);
    expect(filterHosts(hosts, 'alice windows')).toEqual([]);
    expect(filterHosts(hosts, 'nomatch')).toEqual([]);
  });

  it('labels DHCP message kinds', () => {
    expect(dhcpKindLabel('Discover')).toBe('发现');
    expect(dhcpKindLabel('Offer')).toBe('提供');
    expect(dhcpKindLabel('Request')).toBe('请求');
    expect(dhcpKindLabel('Ack')).toBe('确认');
    expect(dhcpKindLabel('Nak')).toBe('拒绝');
    expect(dhcpKindLabel('Release')).toBe('释放');
    expect(dhcpKindLabel('Decline')).toBe('拒绝分配');
    expect(dhcpKindLabel('Inform')).toBe('信息');
    expect(dhcpKindLabel('Custom')).toBe('Custom');
    expect(dhcpKindLabel('')).toBe('—');
    expect(dhcpKindLabel('Discover', 'en')).toBe('Discover');
    expect(dhcpKindLabel('Decline', 'en')).toBe('Decline');
    expect(dhcpKindLabel('Custom', 'en')).toBe('Custom');
  });
});
