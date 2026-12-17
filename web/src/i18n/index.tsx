import { createContext, useContext, useEffect, useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { loadLang, normalizeLang, persistLang, translate } from './messages';
import type { Lang, MessageKey } from './messages';

interface I18nValue {
  lang: Lang;
  setLang: (lang: Lang) => void;
  t: (key: MessageKey, vars?: Record<string, string | number>) => string;
}

const I18nContext = createContext<I18nValue>({
  lang: 'zh',
  setLang: () => {},
  t: (key, vars) => translate('zh', key, vars),
});

export function browserStorage(
  win: Pick<Window, 'localStorage'> | null | undefined = typeof window === 'undefined' ? null : window,
): Pick<Storage, 'getItem' | 'setItem'> | null {
  if (!win) return null;
  try {
    return win.localStorage;
  } catch {
    return null;
  }
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(() => loadLang(browserStorage()));
  useEffect(() => {
    persistLang(lang, browserStorage());
    if (typeof document !== 'undefined') {
      document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
    }
  }, [lang]);
  const value = useMemo<I18nValue>(
    () => ({ lang, setLang: (next) => setLangState(normalizeLang(next)), t: (key, vars) => translate(lang, key, vars) }),
    [lang],
  );
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nValue {
  return useContext(I18nContext);
}

export type { Lang, MessageKey };
