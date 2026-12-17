import { Segmented } from 'antd';
import { useI18n } from '../i18n';
import type { Lang } from '../i18n';

export function LanguageSwitch() {
  const { lang, setLang, t } = useI18n();
  return (
    <span className="language-switch" role="group" aria-label={t('lang.label')}>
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
