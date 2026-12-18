export type TcpdumpResolution = 'default' | 'n' | 'nn';
export type TcpdumpVerbose = '' | 'v' | 'vv' | 'vvv';
export type TcpdumpPayload = 'none' | 'X' | 'A';
export type TcpdumpDirection = '' | 'src' | 'dst';
export type TcpdumpOperator = 'and' | 'or';

export const TCPDUMP_PROTOCOLS = ['tcp', 'udp', 'icmp', 'icmp6', 'arp', 'ip', 'ip6', 'sctp'] as const;

export interface TcpdumpOptions {
  interfaceName: string;
  resolution: TcpdumpResolution;
  verbose: TcpdumpVerbose;
  timestamp: boolean;
  noPromiscuous: boolean;
  payload: TcpdumpPayload;
  snaplen: string;
  count: string;
  writeFile: string;
  protocol: string;
  host: string;
  hostDirection: TcpdumpDirection;
  port: string;
  portDirection: TcpdumpDirection;
  operator: TcpdumpOperator;
  customFilter: string;
}

export const DEFAULT_TCPDUMP_OPTIONS: TcpdumpOptions = {
  interfaceName: 'any',
  resolution: 'nn',
  verbose: '',
  timestamp: false,
  noPromiscuous: false,
  payload: 'none',
  snaplen: '',
  count: '',
  writeFile: '',
  protocol: '',
  host: '',
  hostDirection: '',
  port: '',
  portDirection: '',
  operator: 'and',
  customFilter: '',
};

export interface TcpdumpPortParse {
  term: string | null;
  valid: boolean;
}

export function parseTcpdumpPort(value: string): TcpdumpPortParse {
  const trimmed = value.trim();
  if (!trimmed) return { term: null, valid: true };
  const range = trimmed.match(/^(\d+)\s*-\s*(\d+)$/);
  if (range) {
    const start = Number(range[1]);
    const end = Number(range[2]);
    if (start >= 1 && end <= 65535 && start <= end) {
      return { term: `portrange ${start}-${end}`, valid: true };
    }
    return { term: null, valid: false };
  }
  if (/^\d+$/.test(trimmed)) {
    const port = Number(trimmed);
    if (port >= 1 && port <= 65535) return { term: `port ${port}`, valid: true };
  }
  return { term: null, valid: false };
}

export function shellQuote(value: string): string {
  if (value === '') return "''";
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(value)) return value;
  return `'${value.replace(/'/g, "'\\''")}'`;
}

function directionPrefix(direction: TcpdumpDirection): string {
  return direction === 'src' ? 'src ' : direction === 'dst' ? 'dst ' : '';
}

export function buildTcpdumpFilter(options: TcpdumpOptions): string {
  const terms: string[] = [];
  const protocol = options.protocol.trim();
  if (protocol) terms.push(protocol);

  const host = options.host.trim();
  if (host) {
    const kind = host.includes('/') ? 'net' : 'host';
    terms.push(`${directionPrefix(options.hostDirection)}${kind} ${host}`);
  }

  const port = parseTcpdumpPort(options.port);
  if (port.term) {
    terms.push(`${directionPrefix(options.portDirection)}${port.term}`);
  }

  const generated = terms.join(` ${options.operator} `);
  const custom = options.customFilter.trim();
  if (!generated) return custom;
  if (!custom) return generated;
  return `(${generated}) and (${custom})`;
}

export function buildTcpdumpCommand(options: TcpdumpOptions): string {
  const args = ['tcpdump'];
  const iface = options.interfaceName.trim();
  if (iface) args.push('-i', shellQuote(iface));
  if (options.resolution === 'n' || options.resolution === 'nn') args.push(`-${options.resolution}`);
  if (options.verbose) args.push(`-${options.verbose}`);
  if (options.timestamp) args.push('-tttt');
  if (options.noPromiscuous) args.push('-p');
  if (options.payload !== 'none') args.push(`-${options.payload}`);
  const snaplen = options.snaplen.trim();
  if (snaplen) args.push('-s', shellQuote(snaplen));
  const count = options.count.trim();
  if (count) args.push('-c', shellQuote(count));
  const writeFile = options.writeFile.trim();
  if (writeFile) args.push('-w', shellQuote(writeFile));
  const filter = buildTcpdumpFilter(options);
  if (filter) args.push(shellQuote(filter));
  return args.join(' ');
}
