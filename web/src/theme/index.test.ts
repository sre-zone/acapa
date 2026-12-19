import { describe, expect, it } from 'vitest';
import { THEME_COLORS, THEME_STORAGE_KEY, loadTheme, normalizeTheme, persistTheme } from './prefs';

describe('theme preferences', () => {
  it('falls back to the dark theme for missing or unknown values', () => {
    expect(normalizeTheme('light')).toBe('light');
    expect(normalizeTheme('dark')).toBe('dark');
    expect(normalizeTheme(undefined)).toBe('dark');
    expect(normalizeTheme('blue')).toBe('dark');
    expect(loadTheme({ getItem: () => null })).toBe('dark');
    expect(loadTheme({ getItem: () => 'light' })).toBe('light');
    expect(loadTheme(null)).toBe('dark');
    expect(
      loadTheme({
        getItem: () => {
          throw new Error('SecurityError');
        },
      }),
    ).toBe('dark');
  });

  it('saves the theme and ignores a storage that cannot be written', () => {
    const stored = new Map<string, string>();
    const storage = {
      getItem: (key: string) => stored.get(key) ?? null,
      setItem: (key: string, value: string) => void stored.set(key, value),
    };
    persistTheme('light', storage);
    expect(stored.get(THEME_STORAGE_KEY)).toBe('light');
    expect(loadTheme(storage)).toBe('light');
    expect(() => persistTheme('dark', null)).not.toThrow();
    expect(() =>
      persistTheme('dark', {
        setItem: () => {
          throw new Error('QuotaExceededError');
        },
      }),
    ).not.toThrow();
  });

  it('gives both themes the same set of color roles', () => {
    expect(Object.keys(THEME_COLORS.light)).toEqual(Object.keys(THEME_COLORS.dark));
    for (const name of ['dark', 'light'] as const) {
      for (const [role, value] of Object.entries(THEME_COLORS[name])) {
        expect(value, `${name}.${role}`).toMatch(/^#[0-9a-f]{6}$/);
      }
    }
  });
});
