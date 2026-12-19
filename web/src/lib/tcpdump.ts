export type TcpdumpResolution = 'default' | 'n' | 'nn';
export type TcpdumpVerbose = '' | 'v' | 'vv' | 'vvv';
export type TcpdumpTimestampFormat = '' | 't' | 'tt' | 'ttt' | 'tttt' | 'ttttt';
export type TcpdumpPayload = 'none' | 'X' | 'A';
export type TcpdumpDirection = '' | 'src' | 'dst';
export type TcpdumpOperator = 'and' | 'or';
export type TcpdumpRotationMode = '' | 'C' | 'G';

export const TCPDUMP_PROTOCOLS = ['tcp', 'udp', 'icmp', 'icmp6', 'arp', 'ip', 'ip6', 'sctp'] as const;
export const TCPDUMP_TCP_FLAGS = ['syn', 'ack', 'fin', 'rst', 'psh', 'urg'] as const;
export type TcpdumpTcpFlag = (typeof TCPDUMP_TCP_FLAGS)[number];

export interface TcpdumpOptions {
  interfaceName: string;
  readFile: string;
  resolution: TcpdumpResolution;
  verbose: TcpdumpVerbose;
  timestampFormat: TcpdumpTimestampFormat;
  nanoTimestamp: boolean;
  showLinkHeader: boolean;
  quickOutput: boolean;
  absoluteSeq: boolean;
  noChecksum: boolean;
  packetBuffered: boolean;
  noPromiscuous: boolean;
  payload: TcpdumpPayload;
  snaplen: string;
  count: string;
  bufferSize: string;
  dropUser: string;
  writeFile: string;
  rotationMode: TcpdumpRotationMode;
  rotationValue: string;
  rotationFiles: string;
  vlanId: string;
  protocol: string;
  macAddress: string;
  macDirection: TcpdumpDirection;
  host: string;
  hostDirection: TcpdumpDirection;
  port: string;
  portDirection: TcpdumpDirection;
  excludeHost: string;
  excludeHostDirection: TcpdumpDirection;
  excludePort: string;
  excludePortDirection: TcpdumpDirection;
  tcpFlagsMatch: TcpdumpTcpFlag[];
  tcpFlagsExclude: TcpdumpTcpFlag[];
  minLength: string;
  maxLength: string;
  operator: TcpdumpOperator;
  customFilter: string;
}

export const DEFAULT_TCPDUMP_OPTIONS: TcpdumpOptions = {
  interfaceName: 'any',
  readFile: '',
  resolution: 'nn',
  verbose: '',
  timestampFormat: '',
  nanoTimestamp: false,
  showLinkHeader: false,
  quickOutput: false,
  absoluteSeq: false,
  noChecksum: false,
  packetBuffered: false,
  noPromiscuous: false,
  payload: 'none',
  snaplen: '',
  count: '',
  bufferSize: '',
  dropUser: '',
  writeFile: '',
  rotationMode: '',
  rotationValue: '',
  rotationFiles: '',
  vlanId: '',
  protocol: '',
  macAddress: '',
  macDirection: '',
  host: '',
  hostDirection: '',
  port: '',
  portDirection: '',
  excludeHost: '',
  excludeHostDirection: '',
  excludePort: '',
  excludePortDirection: '',
  tcpFlagsMatch: [],
  tcpFlagsExclude: [],
  minLength: '',
  maxLength: '',
  operator: 'and',
  customFilter: '',
};

export interface TcpdumpPortParse {
  terms: string[];
  valid: boolean;
}

export function parseTcpdumpPorts(value: string): TcpdumpPortParse {
  const trimmed = value.trim();
  if (!trimmed) return { terms: [], valid: true };
  const parts = trimmed.split(',').map((part) => part.trim());
  if (parts.some((part) => !part)) return { terms: [], valid: false };
  const terms: string[] = [];
  for (const part of parts) {
    const range = part.match(/^(\d+)\s*-\s*(\d+)$/);
    if (range) {
      const start = Number(range[1]);
      const end = Number(range[2]);
      if (!(start >= 1 && end <= 65535 && start <= end)) return { terms: [], valid: false };
      terms.push(`portrange ${start}-${end}`);
      continue;
    }
    if (/^\d+$/.test(part)) {
      const port = Number(part);
      if (port >= 1 && port <= 65535) {
        terms.push(`port ${port}`);
        continue;
      }
    }
    return { terms: [], valid: false };
  }
  return { terms: Array.from(new Set(terms)), valid: true };
}

export interface TcpdumpMacParse {
  mac: string | null;
  valid: boolean;
}

export function parseTcpdumpMac(value: string): TcpdumpMacParse {
  const trimmed = value.trim();
  if (!trimmed) return { mac: null, valid: true };
  const mac = trimmed.replace(/-/g, ':').toLowerCase();
  if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)) return { mac: null, valid: false };
  return { mac, valid: true };
}

export interface TcpdumpVlanParse {
  term: string | null;
  valid: boolean;
}

export function parseTcpdumpVlan(value: string): TcpdumpVlanParse {
  const trimmed = value.trim();
  if (!trimmed) return { term: null, valid: true };
  if (!/^\d+$/.test(trimmed)) return { term: null, valid: false };
  const id = Number(trimmed);
  if (id < 1 || id > 4094) return { term: null, valid: false };
  return { term: `vlan ${id}`, valid: true };
}

export interface TcpdumpLengthParse {
  terms: string[];
  valid: boolean;
}

export function parseTcpdumpLength(minLength: string, maxLength: string): TcpdumpLengthParse {
  const min = minLength.trim();
  const max = maxLength.trim();
  if ((min && !/^\d+$/.test(min)) || (max && !/^\d+$/.test(max))) {
    return { terms: [], valid: false };
  }
  if (min && max && Number(min) > Number(max)) return { terms: [], valid: false };
  const terms: string[] = [];
  if (min) terms.push(`len >= ${Number(min)}`);
  if (max) terms.push(`len <= ${Number(max)}`);
  return { terms, valid: true };
}

export function shellQuote(value: string): string {
  if (value === '') return "''";
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(value)) return value;
  return `'${value.replace(/'/g, "'\\''")}'`;
}

function directionPrefix(direction: TcpdumpDirection): string {
  return direction === 'src' ? 'src ' : direction === 'dst' ? 'dst ' : '';
}

function buildPortExpression(value: string, direction: TcpdumpDirection): string | null {
  const parsed = parseTcpdumpPorts(value);
  if (!parsed.valid || parsed.terms.length === 0) return null;
  const qualified = parsed.terms.map((term) => `${directionPrefix(direction)}${term}`);
  return qualified.length === 1 ? qualified[0] : `(${qualified.join(' or ')})`;
}

export function buildTcpdumpFilter(options: TcpdumpOptions): string {
  const terms: string[] = [];
  const vlan = parseTcpdumpVlan(options.vlanId);
  if (vlan.term) terms.push(vlan.term);

  const protocol = options.protocol.trim();
  if (protocol) terms.push(protocol);

  const mac = parseTcpdumpMac(options.macAddress);
  if (mac.mac) {
    const qualifier =
      options.macDirection === 'src' ? 'ether src' : options.macDirection === 'dst' ? 'ether dst' : 'ether host';
    terms.push(`${qualifier} ${mac.mac}`);
  }

  const host = options.host.trim();
  if (host) {
    const kind = host.includes('/') ? 'net' : 'host';
    terms.push(`${directionPrefix(options.hostDirection)}${kind} ${host}`);
  }

  const port = buildPortExpression(options.port, options.portDirection);
  if (port) terms.push(port);

  const constraints: string[] = [];
  const excludeHost = options.excludeHost.trim();
  if (excludeHost) {
    const kind = excludeHost.includes('/') ? 'net' : 'host';
    constraints.push(`not ${directionPrefix(options.excludeHostDirection)}${kind} ${excludeHost}`);
  }
  const excludePort = buildPortExpression(options.excludePort, options.excludePortDirection);
  if (excludePort) constraints.push(`not ${excludePort}`);
  for (const flag of TCPDUMP_TCP_FLAGS) {
    if (options.tcpFlagsMatch.includes(flag)) constraints.push(`tcp[tcpflags] & tcp-${flag} != 0`);
  }
  for (const flag of TCPDUMP_TCP_FLAGS) {
    if (options.tcpFlagsExclude.includes(flag)) constraints.push(`tcp[tcpflags] & tcp-${flag} == 0`);
  }
  const length = parseTcpdumpLength(options.minLength, options.maxLength);
  if (length.valid) constraints.push(...length.terms);

  const generated = terms.join(` ${options.operator} `);
  const custom = options.customFilter.trim();
  if (!generated) {
    if (constraints.length === 0) return custom;
    if (!custom) return constraints.join(' and ');
    return `${constraints.join(' and ')} and (${custom})`;
  }
  if (constraints.length === 0) {
    return custom ? `(${generated}) and (${custom})` : generated;
  }
  const parts = [terms.length > 1 ? `(${generated})` : generated, ...constraints];
  if (custom) parts.push(`(${custom})`);
  return parts.join(' and ');
}

export function buildTcpdumpCommand(options: TcpdumpOptions): string {
  const args = ['tcpdump'];
  const readFile = options.readFile.trim();
  if (readFile) {
    args.push('-r', shellQuote(readFile));
  } else {
    const iface = options.interfaceName.trim();
    if (iface) args.push('-i', shellQuote(iface));
  }
  if (options.resolution === 'n' || options.resolution === 'nn') args.push(`-${options.resolution}`);
  if (options.verbose) args.push(`-${options.verbose}`);
  if (options.timestampFormat) args.push(`-${options.timestampFormat}`);
  if (options.nanoTimestamp) args.push('--time-stamp-precision=nano');
  if (options.showLinkHeader) args.push('-e');
  if (options.quickOutput) args.push('-q');
  if (options.absoluteSeq) args.push('-S');
  if (options.noChecksum) args.push('-K');
  if (!readFile && options.noPromiscuous) args.push('-p');
  if (options.payload !== 'none') args.push(`-${options.payload}`);
  const snaplen = options.snaplen.trim();
  if (snaplen) args.push('-s', shellQuote(snaplen));
  const count = options.count.trim();
  if (count) args.push('-c', shellQuote(count));
  if (!readFile) {
    const bufferSize = options.bufferSize.trim();
    if (bufferSize) args.push('-B', shellQuote(bufferSize));
    const dropUser = options.dropUser.trim();
    if (dropUser) args.push('-Z', shellQuote(dropUser));
  }
  if (options.packetBuffered) args.push('-U');
  const writeFile = options.writeFile.trim();
  if (writeFile) args.push('-w', shellQuote(writeFile));
  if (writeFile && options.rotationMode) {
    const rotationValue = options.rotationValue.trim();
    if (rotationValue) args.push(`-${options.rotationMode}`, shellQuote(rotationValue));
    const rotationFiles = options.rotationFiles.trim();
    if (rotationValue && rotationFiles) args.push('-W', shellQuote(rotationFiles));
  }
  const filter = buildTcpdumpFilter(options);
  if (filter) args.push(shellQuote(filter));
  return args.join(' ');
}
