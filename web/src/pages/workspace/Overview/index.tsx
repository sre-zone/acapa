import { useQuery } from '@tanstack/react-query';
import { Alert, Spin } from 'antd';
import { useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import { getConversationStats, getEndpointStats, getProtocolStats, getTimeline } from '../../../api/stats';
import type { Capture } from '../../../api/types';
import { useI18n } from '../../../i18n';
import { KpiCards } from './KpiCards';
import { ProtocolDonut } from './ProtocolDonut';
import { TopConversations } from './TopConversations';
import { TopEndpoints } from './TopEndpoints';
import { TrafficTimeline } from './TrafficTimeline';

function QueryError({ error }: { error: unknown }) {
  const { t } = useI18n();
  return <Alert type="error" showIcon message={t('overview.loadError')} description={errorMessage(error)} />;
}

export default function Overview() {
  const capture = useOutletContext<Capture>();
  const { t } = useI18n();
  const interval = isActiveStatus(capture.status) ? 1000 : false;

  const protocolsQuery = useQuery({
    queryKey: ['stats', 'protocols', capture.id],
    queryFn: () => getProtocolStats(capture.id),
    refetchInterval: interval,
  });
  const endpointsQuery = useQuery({
    queryKey: ['stats', 'endpoints', capture.id],
    queryFn: () => getEndpointStats(capture.id),
    refetchInterval: interval,
  });
  const conversationsQuery = useQuery({
    queryKey: ['stats', 'conversations', capture.id],
    queryFn: () => getConversationStats(capture.id),
    refetchInterval: interval,
  });
  const timelineQuery = useQuery({
    queryKey: ['stats', 'timeline', capture.id],
    queryFn: () => getTimeline(capture.id),
    refetchInterval: interval,
  });

  const protocols = protocolsQuery.data?.items ?? [];

  return (
    <div>
      {capture.status === 'queued' && capture.packet_count === 0 ? (
        <div style={{ padding: 32, textAlign: 'center', color: 'var(--text-secondary)' }}>
          <Spin /> <span style={{ marginLeft: 8 }}>{t('overview.waiting')}</span>
        </div>
      ) : (
        <>
          <KpiCards capture={capture} endpoints={endpointsQuery.data} protocols={protocols} />
          <div className="chart-grid">
            {protocolsQuery.isError ? (
              <QueryError error={protocolsQuery.error} />
            ) : (
              <ProtocolDonut items={protocols} loading={protocolsQuery.isPending} />
            )}
            {timelineQuery.isError ? (
              <QueryError error={timelineQuery.error} />
            ) : (
              <TrafficTimeline items={timelineQuery.data?.items ?? []} loading={timelineQuery.isPending} />
            )}
          </div>
          <div className="chart-grid">
            {conversationsQuery.isError ? (
              <QueryError error={conversationsQuery.error} />
            ) : (
              <TopConversations items={conversationsQuery.data?.items ?? []} loading={conversationsQuery.isPending} />
            )}
            {endpointsQuery.isError ? (
              <QueryError error={endpointsQuery.error} />
            ) : (
              <TopEndpoints data={endpointsQuery.data} loading={endpointsQuery.isPending} />
            )}
          </div>
        </>
      )}
    </div>
  );
}
