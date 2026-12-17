import { apiGet } from './client';
import type { ARPPair, DHCPEvent, HostStats } from './types';

export function getHosts(captureId: number, limit = 500): Promise<HostStats> {
  return apiGet<HostStats>(`/api/v1/captures/${captureId}/hosts?limit=${limit}`);
}

export function getHostARP(captureId: number): Promise<{ items: ARPPair[] }> {
  return apiGet<{ items: ARPPair[] }>(`/api/v1/captures/${captureId}/hosts/arp`);
}

export function getHostDHCP(captureId: number): Promise<{ items: DHCPEvent[] }> {
  return apiGet<{ items: DHCPEvent[] }>(`/api/v1/captures/${captureId}/hosts/dhcp`);
}
