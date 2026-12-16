import { rfc3339ToNs } from './time';

export const PAGE_SIZES = [50, 100, 200, 500, 1000];
export const DEFAULT_PAGE_SIZE = 100;

export type PacketSort = 'seq' | 'time' | 'length' | 'protocol' | 'src' | 'dst' | 'src_port' | 'dst_port';
export type PacketOrder = 'asc' | 'desc';

export const PACKET_SORTS: PacketSort[] = ['seq', 'time', 'length', 'protocol', 'src', 'dst', 'src_port', 'dst_port'];

export interface PacketQuery {
  protocols: string[];
  ip: string;
  port: string;
  q: string;
  filter: string;
  from: string;
  to: string;
  sort: PacketSort;
  order: PacketOrder;
  page: number;
  pageSize: number;
  packetId: number | null;
}

export function defaultPacketQuery(): PacketQuery {
  return {
    protocols: [],
    ip: '',
    port: '',
    q: '',
    filter: '',
    from: '',
    to: '',
    sort: 'seq',
    order: 'asc',
    page: 1,
    pageSize: DEFAULT_PAGE_SIZE,
    packetId: null,
  };
}

const MAX_PAGE = 1 << 30;
const MAX_PORT = 65535;

function timestampOrEmpty(value: string | null): string {
  const raw = (value ?? '').trim();
  if (!raw) return '';
  try {
    rfc3339ToNs(raw);
    return raw;
  } catch {
    return '';
  }
}

function positiveInt(value: string | null, fallback: number, max = Number.MAX_SAFE_INTEGER): number {
  if (!value || !/^\d+$/.test(value)) return fallback;
  const n = Number(value);
  if (!Number.isSafeInteger(n) || n < 1 || n > max) return fallback;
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
  const portRaw = (params.get('port') ?? '').trim();
  const port = /^\d+$/.test(portRaw) && Number(portRaw) <= MAX_PORT ? portRaw : '';
  const sortRaw = (params.get('sort') ?? '').trim();
  const sort = PACKET_SORTS.includes(sortRaw as PacketSort) ? (sortRaw as PacketSort) : 'seq';
  const order = params.get('order') === 'desc' ? 'desc' : 'asc';
  return {
    protocols,
    ip: (params.get('ip') ?? '').trim(),
    port,
    q: (params.get('q') ?? '').trim(),
    filter: (params.get('filter') ?? '').trim(),
    from: timestampOrEmpty(params.get('from')),
    to: timestampOrEmpty(params.get('to')),
    sort,
    order,
    page: positiveInt(params.get('page'), 1, MAX_PAGE),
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
  if (query.filter) params.set('filter', query.filter);
  if (query.from) params.set('from', query.from);
  if (query.to) params.set('to', query.to);
  if (query.sort !== 'seq') params.set('sort', query.sort);
  if (query.order !== 'asc') params.set('order', query.order);
  if (query.page > 1) params.set('page', String(query.page));
  if (query.pageSize !== DEFAULT_PAGE_SIZE) params.set('page_size', String(query.pageSize));
  if (query.packetId !== null) params.set('packet', String(query.packetId));
  return params.toString();
}

function appendFilterParams(params: URLSearchParams, query: PacketQuery): void {
  if (query.protocols.length > 0) params.set('protocol', query.protocols.join(','));
  if (query.ip) params.set('ip', query.ip);
  if (query.port) params.set('port', query.port);
  if (query.q) params.set('q', query.q);
  if (query.filter) params.set('filter', query.filter);
  if (query.from) params.set('from', query.from);
  if (query.to) params.set('to', query.to);
}

export function toApiParams(query: PacketQuery): URLSearchParams {
  const params = new URLSearchParams();
  appendFilterParams(params, query);
  if (query.sort !== 'seq') params.set('sort', query.sort);
  if (query.order !== 'asc') params.set('order', query.order);
  params.set('page', String(query.page));
  params.set('page_size', String(query.pageSize));
  return params;
}

export function toExportParams(query: PacketQuery): URLSearchParams {
  const params = new URLSearchParams();
  appendFilterParams(params, query);
  return params;
}
