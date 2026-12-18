import { useQuery } from '@tanstack/react-query';
import { Alert, Empty, Spin } from 'antd';
import { Link } from 'react-router';
import { listCaptures } from '../../api/captures';
import { errorMessage } from '../../api/client';
import { isActiveStatus } from '../../api/hooks';
import { LanguageSwitch } from '../../components/LanguageSwitch';
import { useI18n } from '../../i18n';
import { CapturesTable } from './CapturesTable';
import { UploadArea } from './UploadArea';

export default function CapturesPage() {
  const { t } = useI18n();
  const query = useQuery({
    queryKey: ['captures'],
    queryFn: listCaptures,
    refetchInterval: (q) =>
      q.state.data?.items.some((capture) => isActiveStatus(capture.status)) ? 1000 : false,
  });
  const captures = query.data?.items ?? [];

  return (
    <div className="page captures-page">
      <div className="page-header">
        <h1>acapa</h1>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 12 }}>
          <span className="page-subtitle">{t('app.subtitle')}</span>
          <Link to="/help">{t('captures.help')}</Link>
          <LanguageSwitch />
        </span>
      </div>
      <UploadArea />
      {query.isError && (
        <Alert
          type="error"
          showIcon
          message={t('captures.loadError')}
          description={errorMessage(query.error)}
        />
      )}
      {query.isPending ? (
        <div style={{ padding: 48, textAlign: 'center' }}>
          <Spin />
        </div>
      ) : query.isError ? null : captures.length === 0 ? (
        <Empty description={t('captures.empty')} />
      ) : (
        <div className="captures-table-wrap">
          <CapturesTable captures={captures} loading={query.isPending} />
        </div>
      )}
    </div>
  );
}
