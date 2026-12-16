import { apiGet } from './client';
import type { Packet, PacketDetail, Page } from './types';
import { toApiParams, type PacketQuery } from '../lib/filters';

export function listPackets(captureId: number, query: PacketQuery): Promise<Page<Packet>> {
  const params = toApiParams(query);
  return apiGet<Page<Packet>>(`/api/v1/captures/${captureId}/packets?${params.toString()}`);
}

export function getPacket(packetId: number): Promise<PacketDetail> {
  return apiGet<PacketDetail>(`/api/v1/packets/${packetId}`);
}
