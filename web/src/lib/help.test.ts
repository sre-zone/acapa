import { describe, expect, it } from 'vitest';
import { HELP_API_ENDPOINTS, HELP_FILTER_EXAMPLES, HELP_SHORTCUTS } from './help';

describe('help content', () => {
  it('provides unique filter examples, shortcuts and API endpoints', () => {
    expect(HELP_FILTER_EXAMPLES).toHaveLength(7);
    expect(new Set(HELP_FILTER_EXAMPLES.map((item) => item.expression)).size).toBe(7);
    expect(HELP_FILTER_EXAMPLES.some((item) => item.expression === 'tcp.port==443')).toBe(true);
    expect(HELP_SHORTCUTS).toHaveLength(3);
    expect(HELP_SHORTCUTS.map((item) => item.keys)).toEqual(['↑ / ↓', 'Enter', 'Esc']);
    expect(HELP_API_ENDPOINTS).toHaveLength(7);
    expect(new Set(HELP_API_ENDPOINTS.map((item) => `${item.method} ${item.path}`)).size).toBe(7);
    for (const item of [...HELP_FILTER_EXAMPLES, ...HELP_SHORTCUTS, ...HELP_API_ENDPOINTS]) {
      expect(item.description.length).toBeGreaterThan(0);
    }
  });
});
