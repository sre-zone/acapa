import type { Flow } from '../api/types';

export function flowFilter(flow: Flow): string {
  const proto = flow.transport.toLowerCase();
  const parts = [proto, `ip.addr==${flow.a_ip}`, `ip.addr==${flow.b_ip}`];
  const ports = new Set<number>([flow.a_port, flow.b_port]);
  for (const port of ports) parts.push(`${proto}.port==${port}`);
  return parts.join(' && ');
}

export function decodeFlowStreamText(encoded: string): string {
  if (!encoded) return '';
  let binary: string;
  try {
    binary = atob(encoded);
  } catch {
    return '';
  }
  let out = '';
  for (let i = 0; i < binary.length; i += 1) {
    const code = binary.charCodeAt(i);
    if (code === 0x09 || code === 0x0a || code === 0x0d) {
      out += String.fromCharCode(code);
    } else if (code >= 0x20 && code <= 0x7e) {
      out += String.fromCharCode(code);
    } else {
      out += '.';
    }
  }
  return out;
}
