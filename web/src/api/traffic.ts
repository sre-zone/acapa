import { apiGet } from './client';
import type {
  FlowReport,
  FlowStream,
  LengthHistogram,
  ProtocolTimeline,
  ServiceStat,
  TCPEvents,
  TCPFlagStat,
  Topology,
  TrafficConversations,
  TrafficEndpoints,
} from './types';

export type ConversationKind = 'ipv4' | 'ipv6' | 'tcp' | 'udp' | 'eth';
export type TrafficSort = 'bytes' | 'packets' | 'start' | 'duration';
export type EndpointFamily = 'all' | 'ipv4' | 'ipv6';
export type TrafficOrder = 'asc' | 'desc';

function queryString(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== '') search.set(key, String(value));
  }
  return search.toString();
}

export function getTrafficConversations(
  captureId: number,
  options: { kind: ConversationKind; sort: TrafficSort; order: TrafficOrder; limit?: number },
): Promise<TrafficConversations> {
  const qs = queryString({
    kind: options.kind,
    sort: options.sort,
    order: options.order,
    limit: options.limit ?? 200,
  });
  return apiGet<TrafficConversations>(`/api/v1/captures/${captureId}/traffic/conversations?${qs}`);
}

export function getTrafficEndpoints(
  captureId: number,
  options: { family: EndpointFamily; sort: 'bytes' | 'packets'; order: TrafficOrder; limit?: number },
): Promise<TrafficEndpoints> {
  const qs = queryString({
    family: options.family,
    sort: options.sort,
    order: options.order,
    limit: options.limit ?? 500,
  });
  return apiGet<TrafficEndpoints>(`/api/v1/captures/${captureId}/traffic/endpoints?${qs}`);
}

export function getTrafficServices(captureId: number, limit = 20): Promise<{ items: ServiceStat[] }> {
  return apiGet<{ items: ServiceStat[] }>(`/api/v1/captures/${captureId}/traffic/services?limit=${limit}`);
}

export function getTrafficTopology(captureId: number, nodes = 50, edges = 100): Promise<Topology> {
  return apiGet<Topology>(`/api/v1/captures/${captureId}/traffic/topology?nodes=${nodes}&edges=${edges}`);
}

export function getProtocolTimeline(captureId: number, buckets = 120, top = 8): Promise<ProtocolTimeline> {
  return apiGet<ProtocolTimeline>(
    `/api/v1/captures/${captureId}/stats/protocol-timeline?buckets=${buckets}&top=${top}`,
  );
}

export function getLengthHistogram(captureId: number): Promise<LengthHistogram> {
  return apiGet<LengthHistogram>(`/api/v1/captures/${captureId}/stats/lengths`);
}

export function getTCPEvents(captureId: number, buckets = 120): Promise<TCPEvents> {
  return apiGet<TCPEvents>(`/api/v1/captures/${captureId}/stats/tcp-events?buckets=${buckets}`);
}

export function getTCPFlagStats(captureId: number): Promise<{ items: TCPFlagStat[] }> {
  return apiGet<{ items: TCPFlagStat[] }>(`/api/v1/captures/${captureId}/stats/tcp-flags`);
}

export type FlowTransport = 'all' | 'tcp' | 'udp';
export type FlowSort = 'bytes' | 'packets' | 'start' | 'duration' | 'retrans' | 'rtt';
export type FlowDirection = 'both' | 'a_to_b' | 'b_to_a';

export function getFlows(
  captureId: number,
  options: {
    transport?: FlowTransport;
    sort?: FlowSort;
    order?: TrafficOrder;
    limit?: number;
    offset?: number;
  } = {},
): Promise<FlowReport> {
  const qs = queryString({
    transport: options.transport ?? 'all',
    sort: options.sort ?? 'bytes',
    order: options.order ?? 'desc',
    limit: options.limit ?? 50,
    offset: options.offset ?? 0,
  });
  return apiGet<FlowReport>(`/api/v1/captures/${captureId}/flows?${qs}`);
}

export function getFlowStream(
  captureId: number,
  options: {
    transport: 'tcp' | 'udp';
    a_ip: string;
    a_port: number;
    b_ip: string;
    b_port: number;
    direction?: FlowDirection;
  },
): Promise<FlowStream> {
  const qs = queryString({
    transport: options.transport,
    a_ip: options.a_ip,
    a_port: options.a_port,
    b_ip: options.b_ip,
    b_port: options.b_port,
    direction: options.direction ?? 'both',
  });
  return apiGet<FlowStream>(`/api/v1/captures/${captureId}/flows/stream?${qs}`);
}
