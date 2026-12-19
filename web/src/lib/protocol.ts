import type { ThemeName } from '../theme/prefs';

// Both palettes list the same hues in the same order. The light shades are deep enough to carry white
// text in tags and to be read as text on white.
const PALETTES: Record<ThemeName, string[]> = {
  dark: [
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
  ],
  light: [
    '#2563eb',
    '#047857',
    '#b45309',
    '#db2777',
    '#7c3aed',
    '#dc2626',
    '#0e7490',
    '#c2410c',
    '#15803d',
    '#c026d3',
    '#475569',
    '#a16207',
  ],
};

const FIXED: Record<ThemeName, Record<string, string>> = {
  dark: {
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
  },
  light: {
    TCP: '#2563eb',
    UDP: '#047857',
    HTTP: '#b45309',
    DNS: '#db2777',
    MDNS: '#c026d3',
    TLS: '#7c3aed',
    ICMP: '#dc2626',
    ICMPV6: '#c2410c',
    ARP: '#0e7490',
    IPV4: '#475569',
    IPV6: '#475569',
    ETHERNET: '#334155',
    DATA: '#4b5563',
  },
};

export function paletteColor(index: number, theme: ThemeName = 'dark'): string {
  const palette = PALETTES[theme];
  return palette[index % palette.length];
}

export function protocolColor(name: string, theme: ThemeName = 'dark'): string {
  const key = name.toUpperCase();
  const fixed = FIXED[theme][key];
  if (fixed) return fixed;
  let hash = 0;
  for (let i = 0; i < key.length; i += 1) {
    hash = (hash * 31 + key.charCodeAt(i)) >>> 0;
  }
  return paletteColor(hash, theme);
}
