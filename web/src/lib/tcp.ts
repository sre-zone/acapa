const FLAG_BITS: Array<[number, string]> = [
  [1, 'FIN'],
  [2, 'SYN'],
  [4, 'RST'],
  [8, 'PSH'],
  [16, 'ACK'],
  [32, 'URG'],
  [64, 'ECE'],
  [128, 'CWR'],
  [256, 'NS'],
];

export function tcpFlagNames(mask: number): string[] {
  return FLAG_BITS.filter(([bit]) => (mask & bit) !== 0).map(([, name]) => name);
}

export function formatTCPFlags(mask: number): string {
  const names = tcpFlagNames(mask);
  return names.length > 0 ? names.join(', ') : '—';
}
