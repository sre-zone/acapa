import { describe, expect, it } from 'vitest';
import { DEFAULT_PAGE_SIZE, defaultPacketQuery, parsePacketQuery, serializePacketQuery, toApiParams, toExportParams } from './filters';

describe('parsePacketQuery', () => {
  it('returns defaults for an empty query string', () => {
    expect(parsePacketQuery('')).toEqual(defaultPacketQuery());
  });

  it('parses filters, paging and selected packet', () => {
    const parsed = parsePacketQuery(
      'protocols=TCP,DNS,TCP&ip=10.0.0.1&port=80&q=GET&filter=tcp.port%3D%3D80&from=2026-07-29T11%3A58%3A42Z&to=2026-07-29T11%3A59%3A22.5Z&sort=length&order=desc&page=3&page_size=500&packet=42',
    );
    expect(parsed).toEqual({
      protocols: ['TCP', 'DNS'],
      ip: '10.0.0.1',
      port: '80',
      q: 'GET',
      filter: 'tcp.port==80',
      from: '2026-07-29T11:58:42Z',
      to: '2026-07-29T11:59:22.5Z',
      sort: 'length',
      order: 'desc',
      page: 3,
      pageSize: 500,
      packetId: 42,
    });
  });

  it('falls back on invalid paging and ignores empty protocols', () => {
    const parsed = parsePacketQuery('protocols=,%20,&page=0&page_size=77&packet=-1');
    expect(parsed.protocols).toEqual([]);
    expect(parsed.page).toBe(1);
    expect(parsed.pageSize).toBe(DEFAULT_PAGE_SIZE);
    expect(parsed.packetId).toBeNull();
    expect(parsePacketQuery('page=abc&page_size=abc&packet=abc').page).toBe(1);
    expect(parsePacketQuery('page_size=1000').pageSize).toBe(1000);
  });

  it('falls back on malformed or out-of-range port and page bounds', () => {
    expect(parsePacketQuery('port=abc').port).toBe('');
    expect(parsePacketQuery('port=70000').port).toBe('');
    expect(parsePacketQuery('port=65535').port).toBe('65535');
    expect(parsePacketQuery('port=0').port).toBe('0');

    expect(parsePacketQuery('page=1073741825').page).toBe(1);
    expect(parsePacketQuery('page=99999999999').page).toBe(1);
    expect(parsePacketQuery('page=1e3').page).toBe(1);
    expect(parsePacketQuery('page=0x10').page).toBe(1);
    expect(parsePacketQuery('page=1073741824').page).toBe(1073741824);

    expect(parsePacketQuery('page_size=1e3').pageSize).toBe(DEFAULT_PAGE_SIZE);
  });

  it('falls back on invalid filter sort and order without dropping the filter', () => {
    const parsed = parsePacketQuery('filter=%20tcp%20%26%26%20udp%20&sort=bogus&order=sideways');
    expect(parsed.filter).toBe('tcp && udp');
    expect(parsed.sort).toBe('seq');
    expect(parsed.order).toBe('asc');
    expect(parsePacketQuery('sort=src_port&order=asc').sort).toBe('src_port');
    expect(parsePacketQuery('sort=dst_port&order=desc').order).toBe('desc');
  });

  it('keeps valid from/to timestamps and drops malformed ones', () => {
    const parsed = parsePacketQuery('from=2026-07-29T11%3A58%3A42Z&to=yesterday');
    expect(parsed.from).toBe('2026-07-29T11:58:42Z');
    expect(parsed.to).toBe('');
    const bad = parsePacketQuery('from=not-a-time&to=2026-07-29T11%3A58%3A42');
    expect(bad.from).toBe('');
    expect(bad.to).toBe('');
    const calendarBad = parsePacketQuery(
      'from=2026-07-29T11%3A58%3A42Z&to=2026-13-01T00%3A00%3A00Z',
    );
    expect(calendarBad.from).toBe('2026-07-29T11:58:42Z');
    expect(calendarBad.to).toBe('');
  });
});

describe('serializePacketQuery', () => {
  it('omits defaults and round-trips non-default state', () => {
    expect(serializePacketQuery(defaultPacketQuery())).toBe('');
    const query = {
      protocols: ['DNS', 'TCP'],
      ip: '10.0.0.1',
      port: '53',
      q: 'query',
      filter: 'dns && tcp.port==53',
      from: '2026-07-29T11:58:42Z',
      to: '2026-07-29T11:59:42Z',
      sort: 'protocol' as const,
      order: 'desc' as const,
      page: 2,
      pageSize: 50,
      packetId: 9,
    };
    const encoded = serializePacketQuery(query);
    expect(encoded).not.toContain('page=1');
    expect(parsePacketQuery(`?${encoded}`)).toEqual(query);
  });
});

describe('toApiParams', () => {
  it('maps filters to the API query names and always includes paging', () => {
    const params = toApiParams({
      protocols: ['DNS', 'HTTP'],
      ip: '10.0.0.1',
      port: '80',
      q: 'GET',
      filter: 'dns || http',
      from: '2026-07-29T11:58:42Z',
      to: '2026-07-29T11:59:42Z',
      sort: 'length',
      order: 'desc',
      page: 2,
      pageSize: 200,
      packetId: 5,
    });
    expect(params.get('protocol')).toBe('DNS,HTTP');
    expect(params.get('ip')).toBe('10.0.0.1');
    expect(params.get('port')).toBe('80');
    expect(params.get('q')).toBe('GET');
    expect(params.get('filter')).toBe('dns || http');
    expect(params.get('from')).toBe('2026-07-29T11:58:42Z');
    expect(params.get('to')).toBe('2026-07-29T11:59:42Z');
    expect(params.get('sort')).toBe('length');
    expect(params.get('order')).toBe('desc');
    expect(params.get('page')).toBe('2');
    expect(params.get('page_size')).toBe('200');
    expect(params.has('packet')).toBe(false);

    const empty = toApiParams(defaultPacketQuery());
    expect(empty.has('protocol')).toBe(false);
    expect(empty.has('filter')).toBe(false);
    expect(empty.has('from')).toBe(false);
    expect(empty.has('to')).toBe(false);
    expect(empty.has('sort')).toBe(false);
    expect(empty.has('order')).toBe(false);
    expect(empty.get('page')).toBe('1');
    expect(empty.get('page_size')).toBe('100');
  });
});

describe('toExportParams', () => {
  it('keeps filters and drops paging, selection and sorting', () => {
    const params = toExportParams({
      protocols: ['TCP'],
      ip: '10.0.0.1',
      port: '443',
      q: 'GET',
      filter: 'tls.handshake',
      from: '2026-07-29T11:58:42Z',
      to: '2026-07-29T11:59:42Z',
      sort: 'length',
      order: 'desc',
      page: 3,
      pageSize: 50,
      packetId: 7,
    });
    expect(params.get('protocol')).toBe('TCP');
    expect(params.get('ip')).toBe('10.0.0.1');
    expect(params.get('port')).toBe('443');
    expect(params.get('q')).toBe('GET');
    expect(params.get('filter')).toBe('tls.handshake');
    expect(params.get('from')).toBe('2026-07-29T11:58:42Z');
    expect(params.get('to')).toBe('2026-07-29T11:59:42Z');
    for (const key of ['sort', 'order', 'page', 'page_size', 'packet']) {
      expect(params.has(key)).toBe(false);
    }
    expect(toExportParams(defaultPacketQuery()).toString()).toBe('');
  });
});
