import { Segmented } from 'antd';
import { useI18n } from '../i18n';
import type { Lang } from '../i18n';

export function LanguageSwitch() {
  const { lang, setLang } = useI18n();
  return (
    <span className="language-switch" aria-label="语言 / Language">
      <Segmented
        size="small"
        value={lang}
        options={[
          { label: '中文', value: 'zh' },
          { label: 'EN', value: 'en' },
        ]}
        onChange={(value) => setLang(value as Lang)}
      />
    </span>
  );
}
