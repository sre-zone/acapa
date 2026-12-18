import { translate } from '../i18n/messages';
import type { Lang, MessageKey } from '../i18n/messages';

export interface HelpFilterExample {
  expression: string;
  description: string;
}

export interface HelpShortcut {
  keys: string;
  description: string;
}

export interface HelpAPIEndpoint {
  method: string;
  path: string;
  description: string;
}

const HELP_FILTER_DEFS: Array<{ expression: string; descriptionKey: MessageKey }> = [
  { expression: 'tcp', descriptionKey: 'help.filter.tcp' },
  { expression: 'ip.addr==10.0.0.1', descriptionKey: 'help.filter.ip' },
  { expression: 'tcp.port==443', descriptionKey: 'help.filter.port' },
  { expression: 'http.request', descriptionKey: 'help.filter.http' },
  { expression: 'dns.qry.name contains example', descriptionKey: 'help.filter.dns' },
  { expression: 'tls.sni == example.com', descriptionKey: 'help.filter.tls' },
  { expression: '(icmp || icmpv6) && ip.addr==10.0.0.1', descriptionKey: 'help.filter.icmp' },
  { expression: 'http.request.uri matches "^/api/"', descriptionKey: 'help.filter.regex' },
];

const HELP_SHORTCUT_DEFS: Array<{ keys: string; descriptionKey: MessageKey }> = [
  { keys: '↑ / ↓', descriptionKey: 'help.shortcut.nav' },
  { keys: 'Enter', descriptionKey: 'help.shortcut.apply' },
  { keys: 'Esc', descriptionKey: 'help.shortcut.esc' },
];

const HELP_API_DEFS: Array<{ method: string; path: string; descriptionKey: MessageKey }> = [
  { method: 'GET', path: '/api/v1/health', descriptionKey: 'help.api.health' },
  { method: 'GET', path: '/api/v1/captures', descriptionKey: 'help.api.captures' },
  { method: 'POST', path: '/api/v1/captures', descriptionKey: 'help.api.upload' },
  { method: 'GET', path: '/api/v1/captures/{id}/packets', descriptionKey: 'help.api.packets' },
  { method: 'GET', path: '/api/v1/captures/{id}/security', descriptionKey: 'help.api.security' },
  { method: 'GET', path: '/api/v1/captures/{id}/report', descriptionKey: 'help.api.report' },
  {
    method: 'GET',
    path: '/api/v1/captures/{id}/report/export?format=markdown',
    descriptionKey: 'help.api.reportExport',
  },
];

export function helpFilterExamples(lang: Lang = 'zh'): HelpFilterExample[] {
  return HELP_FILTER_DEFS.map((item) => ({
    expression: item.expression,
    description: translate(lang, item.descriptionKey),
  }));
}

export function helpShortcuts(lang: Lang = 'zh'): HelpShortcut[] {
  return HELP_SHORTCUT_DEFS.map((item) => ({
    keys: item.keys,
    description: translate(lang, item.descriptionKey),
  }));
}

export function helpApiEndpoints(lang: Lang = 'zh'): HelpAPIEndpoint[] {
  return HELP_API_DEFS.map((item) => ({
    method: item.method,
    path: item.path,
    description: translate(lang, item.descriptionKey),
  }));
}

export const HELP_FILTER_EXAMPLES = helpFilterExamples('zh');
export const HELP_SHORTCUTS = helpShortcuts('zh');
export const HELP_API_ENDPOINTS = helpApiEndpoints('zh');
