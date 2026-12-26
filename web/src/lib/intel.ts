import type { IntelIndicator, IntelLibraryState, IntelLibraryStatus } from '../api/types';
import { translate } from '../i18n/messages';
import type { Lang, MessageKey } from '../i18n/messages';

export interface IntelOption {
  value: string;
  label: string;
}

const KIND_KEYS: Record<string, MessageKey> = {
  all: 'intel.kind.all',
  ip: 'intel.kind.ip',
  domain: 'intel.kind.domain',
  url: 'intel.kind.url',
  hash: 'intel.kind.hash',
  ja3: 'intel.kind.ja3',
  ja4: 'intel.kind.ja4',
  file: 'intel.kind.file',
  cert: 'intel.kind.cert',
};

const KIND_ORDER = ['all', 'ip', 'domain', 'url', 'hash', 'ja3', 'ja4', 'file', 'cert'];

const KIND_COLORS: Record<string, string> = {
  ip: 'blue',
  domain: 'geekblue',
  url: 'cyan',
  hash: 'purple',
  ja3: 'magenta',
  ja4: 'volcano',
  file: 'gold',
  cert: 'green',
};

const LEVEL_KEYS: Record<string, MessageKey> = {
  all: 'intel.level.all',
  critical: 'intel.level.critical',
  high: 'intel.level.high',
  medium: 'intel.level.medium',
  low: 'intel.level.low',
  info: 'intel.level.info',
  internal: 'intel.level.internal',
  clean: 'intel.level.clean',
  allow: 'intel.level.allow',
  benign: 'intel.level.benign',
};

const LEVEL_ORDER = ['all', 'critical', 'high', 'medium', 'low', 'info', 'internal', 'clean', 'allow', 'benign'];

const LEVEL_COLORS: Record<string, string> = {
  critical: 'magenta',
  high: 'red',
  medium: 'orange',
  low: 'blue',
  info: 'default',
  internal: 'cyan',
  clean: 'default',
  allow: 'green',
  benign: 'lime',
};

const VERDICT_KEYS: Record<string, MessageKey> = {
  '': 'intel.verdict.none',
  benign: 'intel.verdict.benign',
  suspicious: 'intel.verdict.suspicious',
  malicious: 'intel.verdict.malicious',
};

const VERDICT_ORDER = ['', 'benign', 'suspicious', 'malicious'];

const VERDICT_COLORS: Record<string, string> = {
  benign: 'green',
  suspicious: 'orange',
  malicious: 'magenta',
};

function label(map: Record<string, MessageKey>, value: string, lang: Lang): string {
  if (!value) return '—';
  return Object.hasOwn(map, value) ? translate(lang, map[value]) : value;
}

export function intelKindLabel(kind: string, lang: Lang = 'zh'): string {
  return label(KIND_KEYS, kind, lang);
}

export function intelKindColor(kind: string): string {
  return Object.hasOwn(KIND_COLORS, kind) ? KIND_COLORS[kind] : 'default';
}

export function intelLevelLabel(level: string, lang: Lang = 'zh'): string {
  return label(LEVEL_KEYS, level, lang);
}

export function intelLevelColor(level: string): string {
  return Object.hasOwn(LEVEL_COLORS, level) ? LEVEL_COLORS[level] : 'default';
}

function options(order: string[], keys: Record<string, MessageKey>, lang: Lang): IntelOption[] {
  return order.map((value) => ({
    value,
    label: Object.hasOwn(keys, value) ? translate(lang, keys[value]) : value,
  }));
}

export function intelKindOptions(lang: Lang = 'zh'): IntelOption[] {
  return options(KIND_ORDER, KIND_KEYS, lang);
}

export function intelLevelOptions(lang: Lang = 'zh'): IntelOption[] {
  return options(LEVEL_ORDER, LEVEL_KEYS, lang);
}

export function intelVerdictLabel(verdict: string, lang: Lang = 'zh'): string {
  return Object.hasOwn(VERDICT_KEYS, verdict) ? translate(lang, VERDICT_KEYS[verdict]) : verdict || '—';
}

export function intelVerdictColor(verdict: string): string {
  return Object.hasOwn(VERDICT_COLORS, verdict) ? VERDICT_COLORS[verdict] : 'default';
}

export function intelVerdictOptions(lang: Lang = 'zh'): IntelOption[] {
  return options(VERDICT_ORDER, VERDICT_KEYS, lang);
}

export function indicatorGeoText(indicator: IntelIndicator): string {
  const parts = [indicator.country];
  if (indicator.asn) parts.push(indicator.asn);
  if (indicator.org) parts.push(indicator.org);
  return parts.filter(Boolean).join(' · ') || '—';
}

export const INTEL_REQUIRED_LIBRARIES = ['country', 'asn', 'ioc'] as const;

type RequiredLibrary = (typeof INTEL_REQUIRED_LIBRARIES)[number];

const LIBRARY_LABEL_KEYS: Record<RequiredLibrary, MessageKey> = {
  country: 'intel.lib.country',
  asn: 'intel.lib.asn',
  ioc: 'intel.lib.ioc',
};

// INTEL_LIBRARY_DOWNLOADS is where the file of a library the threat intel page needs is downloaded from.
export const INTEL_LIBRARY_DOWNLOADS: Record<RequiredLibrary, { url: string; filename: string }> = {
  country: {
    url: 'https://raw.githubusercontent.com/Loyalsoldier/geoip/release/GeoLite2-Country.mmdb',
    filename: 'GeoLite2-Country.mmdb',
  },
  asn: {
    url: 'https://raw.githubusercontent.com/Loyalsoldier/geoip/release/GeoLite2-ASN.mmdb',
    filename: 'GeoLite2-ASN.mmdb',
  },
  ioc: { url: 'https://data.phishtank.com/data/online-valid.csv', filename: 'online-valid.csv' },
};

export function intelLibraryLabel(name: string, lang: Lang = 'zh'): string {
  const key = LIBRARY_LABEL_KEYS[name as RequiredLibrary];
  return key ? translate(lang, key) : name;
}

// IntelLibraryIssue is a library the threat intel page needs and that holds nothing.
export type IntelLibraryIssue = IntelLibraryState & { name: RequiredLibrary };

// intelLibraryIssues lists, in a fixed order, the libraries the threat intel page needs that hold nothing.
export function intelLibraryIssues(status: IntelLibraryStatus | undefined): IntelLibraryIssue[] {
  return INTEL_REQUIRED_LIBRARIES.flatMap((name) => {
    const library = status?.libraries.find((item) => item.name === name);
    return library && library.state !== 'ready' ? [library as IntelLibraryIssue] : [];
  });
}

