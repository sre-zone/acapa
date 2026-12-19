import { describe, expect, it } from 'vitest';
import {
  DEFAULT_TCPDUMP_OPTIONS,
  buildTcpdumpCommand,
  buildTcpdumpFilter,
  parseTcpdumpLength,
  parseTcpdumpMac,
  parseTcpdumpPorts,
  parseTcpdumpVlan,
  shellQuote,
} from './tcpdump';
import type { TcpdumpOptions } from './tcpdump';

function options(overrides: Partial<TcpdumpOptions> = {}): TcpdumpOptions {
  return { ...DEFAULT_TCPDUMP_OPTIONS, ...overrides };
}

describe('tcpdump command builder', () => {
  it('builds the default command', () => {
    expect(buildTcpdumpCommand(DEFAULT_TCPDUMP_OPTIONS)).toBe('tcpdump -i any -nn');
    expect(buildTcpdumpFilter(DEFAULT_TCPDUMP_OPTIONS)).toBe('');
  });

  it('quotes shell arguments safely', () => {
    expect(shellQuote('any')).toBe('any');
    expect(shellQuote('capture.pcap')).toBe('capture.pcap');
    expect(shellQuote('my capture.pcap')).toBe("'my capture.pcap'");
    expect(shellQuote("it's capture.pcap")).toBe("'it'\\''s capture.pcap'");
    expect(shellQuote('')).toBe("''");
  });

  it('parses single ports, ranges, lists and invalid values', () => {
    expect(parseTcpdumpPorts('')).toEqual({ terms: [], valid: true });
    expect(parseTcpdumpPorts('443')).toEqual({ terms: ['port 443'], valid: true });
    expect(parseTcpdumpPorts(' 8000 - 8080 ')).toEqual({ terms: ['portrange 8000-8080'], valid: true });
    expect(parseTcpdumpPorts('80, 443, 8000-8080, 80')).toEqual({
      terms: ['port 80', 'port 443', 'portrange 8000-8080'],
      valid: true,
    });
    expect(parseTcpdumpPorts('0')).toEqual({ terms: [], valid: false });
    expect(parseTcpdumpPorts('65536')).toEqual({ terms: [], valid: false });
    expect(parseTcpdumpPorts('8080-8000')).toEqual({ terms: [], valid: false });
    expect(parseTcpdumpPorts('http')).toEqual({ terms: [], valid: false });
    expect(parseTcpdumpPorts('80,')).toEqual({ terms: [], valid: false });
  });

  it('parses MAC, VLAN and packet length filters', () => {
    expect(parseTcpdumpMac('')).toEqual({ mac: null, valid: true });
    expect(parseTcpdumpMac('AA-BB-CC-DD-EE-FF')).toEqual({ mac: 'aa:bb:cc:dd:ee:ff', valid: true });
    expect(parseTcpdumpMac('aa:bb:cc:dd:ee')).toEqual({ mac: null, valid: false });
    expect(parseTcpdumpVlan('')).toEqual({ term: null, valid: true });
    expect(parseTcpdumpVlan('0100')).toEqual({ term: 'vlan 100', valid: true });
    expect(parseTcpdumpVlan('0')).toEqual({ term: null, valid: false });
    expect(parseTcpdumpVlan('4095')).toEqual({ term: null, valid: false });
    expect(parseTcpdumpLength('', '')).toEqual({ terms: [], valid: true });
    expect(parseTcpdumpLength('60', '1500')).toEqual({ terms: ['len >= 60', 'len <= 1500'], valid: true });
    expect(parseTcpdumpLength('200', '100')).toEqual({ terms: [], valid: false });
  });

  it('builds host, network and port filters with directions', () => {
    expect(buildTcpdumpFilter(options({ protocol: 'tcp' }))).toBe('tcp');
    expect(buildTcpdumpFilter(options({ host: '10.0.0.5' }))).toBe('host 10.0.0.5');
    expect(buildTcpdumpFilter(options({ host: '192.168.1.0/24', hostDirection: 'src' }))).toBe(
      'src net 192.168.1.0/24',
    );
    expect(buildTcpdumpFilter(options({ port: '443', portDirection: 'dst' }))).toBe('dst port 443');
    expect(buildTcpdumpFilter(options({ port: '8000-8080' }))).toBe('portrange 8000-8080');
    expect(
      buildTcpdumpFilter(
        options({
          protocol: 'tcp',
          host: '10.0.0.5',
          hostDirection: 'src',
          port: '443',
          portDirection: 'dst',
        }),
      ),
    ).toBe('tcp and src host 10.0.0.5 and dst port 443');
    expect(buildTcpdumpFilter(options({ protocol: 'tcp', port: '53', operator: 'or' }))).toBe(
      'tcp or port 53',
    );
    expect(buildTcpdumpFilter(options({ protocol: 'tcp', port: '80,443', portDirection: 'dst' }))).toBe(
      'tcp and (dst port 80 or dst port 443)',
    );
  });

  it('builds MAC, VLAN, exclusion, TCP flag and packet length conditions', () => {
    const filter = buildTcpdumpFilter(
      options({
        vlanId: '100',
        protocol: 'tcp',
        macAddress: 'AA-BB-CC-DD-EE-FF',
        macDirection: 'src',
        host: '10.0.0.5',
        port: '80,443',
        portDirection: 'dst',
        excludeHost: '192.168.0.0/16',
        excludeHostDirection: 'dst',
        excludePort: '22,8000-8080',
        excludePortDirection: 'src',
        tcpFlagsMatch: ['syn'],
        tcpFlagsExclude: ['ack', 'rst'],
        minLength: '60',
        maxLength: '1500',
      }),
    );
    expect(filter).toBe(
      '(vlan 100 and tcp and ether src aa:bb:cc:dd:ee:ff and host 10.0.0.5 and (dst port 80 or dst port 443)) ' +
        'and not dst net 192.168.0.0/16 ' +
        'and not (src port 22 or src portrange 8000-8080) ' +
        'and tcp[tcpflags] & tcp-syn != 0 ' +
        'and tcp[tcpflags] & tcp-ack == 0 ' +
        'and tcp[tcpflags] & tcp-rst == 0 ' +
        'and len >= 60 and len <= 1500',
    );
    expect(buildTcpdumpFilter(options({ macAddress: 'bad-mac', vlanId: '4095' }))).toBe('');
    expect(buildTcpdumpFilter(options({ minLength: '200', maxLength: '100' }))).toBe('');
    expect(buildTcpdumpFilter(options({ macAddress: 'aa-bb-cc-dd-ee-ff' }))).toBe('ether host aa:bb:cc:dd:ee:ff');
    expect(buildTcpdumpFilter(options({ excludePort: '22', excludePortDirection: 'dst' }))).toBe('not dst port 22');
  });

  it('combines a custom BPF expression with parentheses', () => {
    expect(buildTcpdumpFilter(options({ customFilter: 'tcp[tcpflags] & tcp-syn != 0' }))).toBe(
      'tcp[tcpflags] & tcp-syn != 0',
    );
    expect(
      buildTcpdumpFilter(
        options({
          protocol: 'tcp',
          port: '443',
          operator: 'or',
          customFilter: 'tcp[tcpflags] & tcp-syn != 0',
        }),
      ),
    ).toBe('(tcp or port 443) and (tcp[tcpflags] & tcp-syn != 0)');
    expect(buildTcpdumpFilter(options({ port: '99999' }))).toBe('');
  });

  it('builds capture flags and quotes the filter', () => {
    const cmd = buildTcpdumpCommand(
      options({
        interfaceName: 'eth0',
        resolution: 'n',
        verbose: 'vv',
        timestampFormat: 'tttt',
        noPromiscuous: true,
        payload: 'X',
        snaplen: '128',
        count: '100',
        writeFile: 'capture web.pcap',
        protocol: 'tcp',
        host: '10.0.0.5',
        hostDirection: 'src',
        port: '443',
        portDirection: 'dst',
      }),
    );
    expect(cmd).toBe(
      "tcpdump -i eth0 -n -vv -tttt -p -X -s 128 -c 100 -w 'capture web.pcap' 'tcp and src host 10.0.0.5 and dst port 443'",
    );
  });

  it('quotes custom filters containing shell operators', () => {
    expect(buildTcpdumpCommand(options({ interfaceName: '', resolution: 'default', customFilter: 'tcp[tcpflags] & tcp-syn != 0' }))).toBe(
      "tcpdump 'tcp[tcpflags] & tcp-syn != 0'",
    );
  });

  it('supports timestamp formats and nanosecond precision', () => {
    const formats = [
      ['t', '-t'],
      ['tt', '-tt'],
      ['ttt', '-ttt'],
      ['tttt', '-tttt'],
      ['ttttt', '-ttttt'],
    ] as const;
    for (const [format, flag] of formats) {
      expect(buildTcpdumpCommand(options({ interfaceName: '', resolution: 'default', timestampFormat: format }))).toBe(
        `tcpdump ${flag}`,
      );
    }
    expect(
      buildTcpdumpCommand(
        options({ interfaceName: '', resolution: 'default', timestampFormat: 'tttt', nanoTimestamp: true }),
      ),
    ).toBe('tcpdump -tttt --time-stamp-precision=nano');
  });

  it('supports additional display and capture options', () => {
    expect(
      buildTcpdumpCommand(
        options({
          interfaceName: 'eth0',
          showLinkHeader: true,
          quickOutput: true,
          absoluteSeq: true,
          noChecksum: true,
          packetBuffered: true,
          bufferSize: '4096',
          dropUser: 'nobody',
          snaplen: '128',
          count: '100',
          writeFile: 'capture.pcap',
        }),
      ),
    ).toBe('tcpdump -i eth0 -nn -e -q -S -K -s 128 -c 100 -B 4096 -Z nobody -U -w capture.pcap');
  });

  it('supports reading a capture file and ignores live-only options', () => {
    expect(
      buildTcpdumpCommand(
        options({
          interfaceName: 'eth0',
          readFile: 'capture file.pcap',
          resolution: 'nn',
          noPromiscuous: true,
          bufferSize: '4096',
          dropUser: 'nobody',
          protocol: 'tcp',
          port: '443',
        }),
      ),
    ).toBe("tcpdump -r 'capture file.pcap' -nn 'tcp and port 443'");
  });

  it('supports file rotation only when writing a capture file', () => {
    expect(
      buildTcpdumpCommand(
        options({
          interfaceName: 'eth0',
          writeFile: 'capture.pcap',
          rotationMode: 'C',
          rotationValue: '100',
          rotationFiles: '5',
        }),
      ),
    ).toBe('tcpdump -i eth0 -nn -w capture.pcap -C 100 -W 5');
    expect(
      buildTcpdumpCommand(
        options({
          interfaceName: 'eth0',
          writeFile: 'capture.pcap',
          rotationMode: 'G',
          rotationValue: '60',
        }),
      ),
    ).toBe('tcpdump -i eth0 -nn -w capture.pcap -G 60');
    expect(
      buildTcpdumpCommand(options({ rotationMode: 'C', rotationValue: '100', rotationFiles: '5' })),
    ).toBe('tcpdump -i any -nn');
  });
});
