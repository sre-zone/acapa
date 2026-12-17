import type { MessageKey } from '../i18n/messages';

export interface PacketChip {
  key: string;
  labelKey: MessageKey;
  expression: string;
}

export const PACKET_CHIPS: PacketChip[] = [
  { key: 'all', labelKey: 'packets.chip.all', expression: '' },
  { key: 'tcp', labelKey: 'packets.chip.tcp', expression: 'tcp' },
  { key: 'udp', labelKey: 'packets.chip.udp', expression: 'udp' },
  { key: 'http_request', labelKey: 'packets.chip.httpRequest', expression: 'http.request' },
  { key: 'dns', labelKey: 'packets.chip.dns', expression: 'dns' },
  { key: 'tls_handshake', labelKey: 'packets.chip.tlsHandshake', expression: 'tls.handshake' },
  { key: 'syn_no_ack', labelKey: 'packets.chip.synNoAck', expression: 'tcp.flags.syn && !tcp.flags.ack' },
  { key: 'retrans', labelKey: 'packets.chip.retrans', expression: 'tcp.analysis.retransmission' },
  { key: 'rst', labelKey: 'packets.chip.rst', expression: 'tcp.flags.rst' },
  { key: 'zero_window', labelKey: 'packets.chip.zeroWindow', expression: 'tcp.analysis.zero_window' },
  { key: 'arp', labelKey: 'packets.chip.arp', expression: 'arp' },
  { key: 'icmp', labelKey: 'packets.chip.icmp', expression: 'icmp || icmpv6' },
  { key: 'broadcast', labelKey: 'packets.chip.broadcast', expression: 'broadcast' },
  { key: 'malformed', labelKey: 'packets.chip.malformed', expression: 'malformed' },
  { key: 'checksum_bad', labelKey: 'packets.chip.checksumBad', expression: 'checksum_bad' },
  { key: 'payload', labelKey: 'packets.chip.payloadPositive', expression: 'payload_len > 0' },
  { key: 'ipv6', labelKey: 'packets.chip.ipv6', expression: 'ipv6' },
  { key: 'dhcp', labelKey: 'packets.chip.dhcp', expression: 'dhcp' },
  { key: 'plaintext', labelKey: 'packets.chip.plaintext', expression: 'plaintext' },
];

export function activeChipKey(filter: string): string | null {
  const normalized = filter.trim();
  if (normalized === '') return 'all';
  return PACKET_CHIPS.find((chip) => chip.expression === normalized)?.key ?? null;
}
