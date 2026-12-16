import { describe, expect, it } from 'vitest';
import { DEFAULT_PAGE_SIZE, defaultPacketQuery, parsePacketQuery, serializePacketQuery, toApiParams } from './filters';

describe('parsePacketQuery', () => {
  it('returns defaults for an empty query string', () => {
    expect(parsePacketQuery('')).toEqual(defaultPacketQuery());
  });

  it('parses filters, paging and selected packet', () => {
    const parsed = parsePacketQuery('protocols=TCP,DNS,TCP&ip=10.0.0.1&port=80&q=GET&page=3&page_size=500&packet=42');
    expect(parsed).toEqual({
      protocols: ['TCP', 'DNS'],
      ip: '10.0.0.1',
      port: '80',
      q: 'GET',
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
});

describe('serializePacketQuery', () => {
  it('omits defaults and round-trips non-default state', () => {
    expect(serializePacketQuery(defaultPacketQuery())).toBe('');
    const query = {
      protocols: ['DNS', 'TCP'],
      ip: '10.0.0.1',
      port: '53',
      q: 'query',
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
      page: 2,
      pageSize: 200,
      packetId: 5,
    });
    expect(params.get('protocol')).toBe('DNS,HTTP');
    expect(params.get('ip')).toBe('10.0.0.1');
    expect(params.get('port')).toBe('80');
    expect(params.get('q')).toBe('GET');
    expect(params.get('page')).toBe('2');
    expect(params.get('page_size')).toBe('200');
    expect(params.has('packet')).toBe(false);

    const empty = toApiParams(defaultPacketQuery());
    expect(empty.has('protocol')).toBe(false);
    expect(empty.get('page')).toBe('1');
    expect(empty.get('page_size')).toBe('100');
  });
});
