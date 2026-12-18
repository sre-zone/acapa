import { describe, expect, it } from 'vitest';
import {
  HELP_API_ENDPOINTS,
  HELP_FILTER_EXAMPLES,
  HELP_SHORTCUTS,
  helpApiEndpoints,
  helpFilterExamples,
  helpShortcuts,
} from './help';

describe('help content', () => {
  it('provides unique filter examples, shortcuts and API endpoints', () => {
    expect(HELP_FILTER_EXAMPLES).toHaveLength(8);
    expect(new Set(HELP_FILTER_EXAMPLES.map((item) => item.expression)).size).toBe(8);
    expect(HELP_FILTER_EXAMPLES.some((item) => item.expression === 'tcp.port==443')).toBe(true);
    expect(HELP_FILTER_EXAMPLES[7].expression).toBe('http.request.uri matches "^/api/"');
    expect(HELP_SHORTCUTS).toHaveLength(3);
    expect(HELP_SHORTCUTS.map((item) => item.keys)).toEqual(['↑ / ↓', 'Enter', 'Esc']);
    expect(HELP_API_ENDPOINTS).toHaveLength(7);
    expect(new Set(HELP_API_ENDPOINTS.map((item) => `${item.method} ${item.path}`)).size).toBe(7);
    for (const item of [...HELP_FILTER_EXAMPLES, ...HELP_SHORTCUTS, ...HELP_API_ENDPOINTS]) {
      expect(item.description.length).toBeGreaterThan(0);
    }
  });

  it('localizes help descriptions in English', () => {
    const filters = helpFilterExamples('en');
    expect(filters).toHaveLength(8);
    expect(filters[0].description).toBe('All TCP packets');
    expect(filters[6].expression).toBe('(icmp || icmpv6) && ip.addr==10.0.0.1');
    expect(filters[7].expression).toBe('http.request.uri matches "^/api/"');
    const shortcuts = helpShortcuts('en');
    expect(shortcuts).toHaveLength(3);
    expect(shortcuts.map((item) => item.keys)).toEqual(['↑ / ↓', 'Enter', 'Esc']);
    for (const item of shortcuts) expect(item.description.length).toBeGreaterThan(0);
    const endpoints = helpApiEndpoints('en');
    expect(endpoints).toHaveLength(7);
    expect(endpoints[6].path).toBe('/api/v1/captures/{id}/report/export?format=markdown');
    for (const item of endpoints) expect(item.description.length).toBeGreaterThan(0);
    expect(helpFilterExamples()).toEqual(HELP_FILTER_EXAMPLES);
  });
});
