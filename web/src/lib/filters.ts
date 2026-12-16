export const PAGE_SIZES = [50, 100, 200, 500, 1000];
export const DEFAULT_PAGE_SIZE = 100;

export interface PacketQuery {
  protocols: string[];
  ip: string;
  port: string;
  q: string;
  page: number;
  pageSize: number;
  packetId: number | null;
}

export function defaultPacketQuery(): PacketQuery {
  return { protocols: [], ip: '', port: '', q: '', page: 1, pageSize: DEFAULT_PAGE_SIZE, packetId: null };
}

function positiveInt(value: string | null, fallback: number): number {
  if (!value) return fallback;
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1) return fallback;
  return n;
}

export function parsePacketQuery(search: string): PacketQuery {
  const params = new URLSearchParams(search);
  const protocols = (params.get('protocols') ?? '')
    .split(',')
    .map((item) => item.trim())
    .filter((item, index, all) => item.length > 0 && all.indexOf(item) === index);
  const pageSizeRaw = positiveInt(params.get('page_size'), DEFAULT_PAGE_SIZE);
  const pageSize = PAGE_SIZES.includes(pageSizeRaw) ? pageSizeRaw : DEFAULT_PAGE_SIZE;
  const packetRaw = positiveInt(params.get('packet'), 0);
  return {
    protocols,
    ip: (params.get('ip') ?? '').trim(),
    port: (params.get('port') ?? '').trim(),
    q: (params.get('q') ?? '').trim(),
    page: positiveInt(params.get('page'), 1),
    pageSize,
    packetId: packetRaw > 0 ? packetRaw : null,
  };
}

export function serializePacketQuery(query: PacketQuery): string {
  const params = new URLSearchParams();
  if (query.protocols.length > 0) params.set('protocols', query.protocols.join(','));
  if (query.ip) params.set('ip', query.ip);
  if (query.port) params.set('port', query.port);
  if (query.q) params.set('q', query.q);
  if (query.page > 1) params.set('page', String(query.page));
  if (query.pageSize !== DEFAULT_PAGE_SIZE) params.set('page_size', String(query.pageSize));
  if (query.packetId !== null) params.set('packet', String(query.packetId));
  return params.toString();
}

export function toApiParams(query: PacketQuery): URLSearchParams {
  const params = new URLSearchParams();
  if (query.protocols.length > 0) params.set('protocol', query.protocols.join(','));
  if (query.ip) params.set('ip', query.ip);
  if (query.port) params.set('port', query.port);
  if (query.q) params.set('q', query.q);
  params.set('page', String(query.page));
  params.set('page_size', String(query.pageSize));
  return params;
}
