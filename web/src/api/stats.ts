import { apiGet } from './client';
import type { ConversationStat, EndpointStats, LayerStat, ProtocolStat, Timeline } from './types';

export function getProtocolStats(captureId: number): Promise<{ items: ProtocolStat[] }> {
  return apiGet<{ items: ProtocolStat[] }>(`/api/v1/captures/${captureId}/stats/protocols`);
}

export function getEndpointStats(captureId: number, limit = 20): Promise<EndpointStats> {
  return apiGet<EndpointStats>(`/api/v1/captures/${captureId}/stats/endpoints?limit=${limit}`);
}

export function getConversationStats(captureId: number, limit = 20): Promise<{ items: ConversationStat[] }> {
  return apiGet<{ items: ConversationStat[] }>(`/api/v1/captures/${captureId}/stats/conversations?limit=${limit}`);
}

export function getTimeline(captureId: number, buckets = 120): Promise<Timeline> {
  return apiGet<Timeline>(`/api/v1/captures/${captureId}/stats/timeline?buckets=${buckets}`);
}

export function getLayerStats(captureId: number): Promise<{ items: LayerStat[] }> {
  return apiGet<{ items: LayerStat[] }>(`/api/v1/captures/${captureId}/stats/layers`);
}
