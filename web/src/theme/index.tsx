import { createContext, useContext, useEffect, useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { browserStorage } from '../i18n';
import { loadTheme, normalizeTheme, persistTheme } from './prefs';
import type { ThemeName } from './prefs';

interface ThemeValue {
  theme: ThemeName;
  setTheme: (theme: ThemeName) => void;
  toggleTheme: () => void;
}

const ThemeContext = createContext<ThemeValue>({
  theme: 'dark',
  setTheme: () => {},
  toggleTheme: () => {},
});

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setThemeState] = useState<ThemeName>(() => loadTheme(browserStorage()));
  useEffect(() => {
    persistTheme(theme, browserStorage());
    if (typeof document !== 'undefined') {
      document.documentElement.dataset.theme = theme;
    }
  }, [theme]);
  const value = useMemo<ThemeValue>(
    () => ({
      theme,
      setTheme: (next) => setThemeState(normalizeTheme(next)),
      toggleTheme: () => setThemeState((current) => (current === 'dark' ? 'light' : 'dark')),
    }),
    [theme],
  );
  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme(): ThemeValue {
  return useContext(ThemeContext);
}

export type { ThemeName };
