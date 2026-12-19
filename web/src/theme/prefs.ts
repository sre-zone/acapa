export type ThemeName = 'dark' | 'light';

export const THEME_STORAGE_KEY = 'acapa.theme';

// Colors for the places CSS cannot reach: canvas charts and the antd tokens.
// Keep them in sync with the :root variables in styles/global.css.
export interface ThemeColors {
  layout: string;
  container: string;
  elevated: string;
  text: string;
  textSecondary: string;
  border: string;
  borderSubtle: string;
  accent: string;
  link: string;
  onAccent: string;
  danger: string;
  neutral: string;
  connector: string;
}

export const THEME_COLORS: Record<ThemeName, ThemeColors> = {
  dark: {
    layout: '#0f1216',
    container: '#161b22',
    elevated: '#1c222b',
    text: '#c9d1d9',
    textSecondary: '#8b949e',
    border: '#2a313a',
    borderSubtle: '#21262d',
    accent: '#3b82f6',
    link: '#60a5fa',
    onAccent: '#ffffff',
    danger: '#f85149',
    neutral: '#64748b',
    connector: '#3b4a5c',
  },
  light: {
    layout: '#f6f8fa',
    container: '#ffffff',
    elevated: '#ffffff',
    text: '#1f2328',
    textSecondary: '#656d76',
    border: '#d0d7de',
    borderSubtle: '#e5e9ef',
    accent: '#2563eb',
    link: '#2563eb',
    onAccent: '#ffffff',
    danger: '#cf222e',
    neutral: '#8c959f',
    connector: '#9aa7b4',
  },
};

export function normalizeTheme(value: unknown): ThemeName {
  return value === 'light' ? 'light' : 'dark';
}

export function loadTheme(storage?: Pick<Storage, 'getItem'> | null): ThemeName {
  if (!storage) return 'dark';
  try {
    return normalizeTheme(storage.getItem(THEME_STORAGE_KEY));
  } catch {
    return 'dark';
  }
}

export function persistTheme(theme: ThemeName, storage?: Pick<Storage, 'setItem'> | null): void {
  if (!storage) return;
  try {
    storage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    return;
  }
}
