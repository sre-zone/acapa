const PALETTE = [
  '#60a5fa',
  '#34d399',
  '#fbbf24',
  '#f472b6',
  '#a78bfa',
  '#f87171',
  '#22d3ee',
  '#fb923c',
  '#4ade80',
  '#e879f9',
  '#94a3b8',
  '#facc15',
];

const FIXED: Record<string, string> = {
  TCP: '#60a5fa',
  UDP: '#34d399',
  HTTP: '#fbbf24',
  DNS: '#f472b6',
  MDNS: '#e879f9',
  TLS: '#a78bfa',
  ICMP: '#f87171',
  ICMPV6: '#fb923c',
  ARP: '#22d3ee',
  IPV4: '#94a3b8',
  IPV6: '#94a3b8',
  ETHERNET: '#64748b',
  DATA: '#4b5563',
};

export function protocolColor(name: string): string {
  const key = name.toUpperCase();
  if (FIXED[key]) return FIXED[key];
  let hash = 0;
  for (let i = 0; i < key.length; i += 1) {
    hash = (hash * 31 + key.charCodeAt(i)) >>> 0;
  }
  return PALETTE[hash % PALETTE.length];
}
