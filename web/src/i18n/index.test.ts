import { describe, expect, it } from 'vitest';
import { browserStorage } from './index';

describe('browserStorage', () => {
  it('returns null when window is undefined or null', () => {
    expect(browserStorage(undefined)).toBeNull();
    expect(browserStorage(null)).toBeNull();
  });

  it('returns null when accessing localStorage throws', () => {
    const win = {} as Pick<Window, 'localStorage'>;
    Object.defineProperty(win, 'localStorage', {
      get() {
        throw new Error('SecurityError');
      },
    });
    expect(browserStorage(win)).toBeNull();
  });

  it('returns the storage object when available', () => {
    const storage = {
      length: 0,
      clear: () => {},
      getItem: () => null,
      key: () => null,
      removeItem: () => {},
      setItem: () => {},
    } as unknown as Storage;
    expect(browserStorage({ localStorage: storage })).toBe(storage);
  });
});
