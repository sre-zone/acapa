export interface PacketChip {
  key: string;
  label: string;
  expression: string;
}

export const PACKET_CHIPS: PacketChip[] = [
  { key: 'all', label: '全部', expression: '' },
  { key: 'tcp', label: 'TCP', expression: 'tcp' },
  { key: 'udp', label: 'UDP', expression: 'udp' },
  { key: 'http_request', label: 'HTTP 请求', expression: 'http.request' },
  { key: 'dns', label: 'DNS', expression: 'dns' },
  { key: 'tls_handshake', label: 'TLS 握手', expression: 'tls.handshake' },
  { key: 'syn_no_ack', label: 'SYN 无 ACK', expression: 'tcp.flags.syn && !tcp.flags.ack' },
  { key: 'retrans', label: '重传', expression: 'tcp.analysis.retransmission' },
  { key: 'rst', label: 'RST', expression: 'tcp.flags.rst' },
  { key: 'zero_window', label: '零窗口', expression: 'tcp.analysis.zero_window' },
  { key: 'arp', label: 'ARP', expression: 'arp' },
  { key: 'icmp', label: 'ICMP', expression: 'icmp || icmpv6' },
  { key: 'broadcast', label: '广播', expression: 'broadcast' },
  { key: 'malformed', label: '畸形', expression: 'malformed' },
  { key: 'checksum_bad', label: '校验错', expression: 'checksum_bad' },
  { key: 'payload', label: '载荷 > 0', expression: 'payload_len > 0' },
  { key: 'ipv6', label: 'IPv6', expression: 'ipv6' },
  { key: 'dhcp', label: 'DHCP', expression: 'dhcp' },
  { key: 'plaintext', label: '明文端口', expression: 'plaintext' },
];

export function activeChipKey(filter: string): string | null {
  const normalized = filter.trim();
  if (normalized === '') return 'all';
  return PACKET_CHIPS.find((chip) => chip.expression === normalized)?.key ?? null;
}
