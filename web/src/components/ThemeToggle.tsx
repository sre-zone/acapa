import { Button } from 'antd';
import { useI18n } from '../i18n';
import { useTheme } from '../theme';

function SunIcon() {
  return (
    <svg
      viewBox="0 0 16 16"
      width="14"
      height="14"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      aria-hidden="true"
    >
      <circle cx="8" cy="8" r="3.2" />
      <path d="M8 1.2v1.6M8 13.2v1.6M1.2 8h1.6M13.2 8h1.6" />
      <path d="M3.2 3.2l1.13 1.13M11.67 11.67l1.13 1.13M3.2 12.8l1.13-1.13M11.67 4.33l1.13-1.13" />
    </svg>
  );
}

function MoonIcon() {
  return (
    <svg viewBox="0 0 16 16" width="14" height="14" fill="currentColor" aria-hidden="true">
      <path d="M8 1.6A6.4 6.4 0 0 0 8 14.4A8.3 8.3 0 0 1 8 1.6z" />
    </svg>
  );
}

export function ThemeToggle() {
  const { theme, toggleTheme } = useTheme();
  const { t } = useI18n();
  const label = theme === 'dark' ? t('theme.toLight') : t('theme.toDark');
  return (
    <Button
      className="theme-toggle"
      size="small"
      title={label}
      aria-label={label}
      icon={theme === 'dark' ? <SunIcon /> : <MoonIcon />}
      onClick={toggleTheme}
    />
  );
}
