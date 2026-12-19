import { useMemo, useState } from 'react';
import { Alert, Card, Empty, Segmented, Spin } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import { getTrafficTopology } from '../../../api/traffic';
import type { Capture } from '../../../api/types';
import { EChart, type ChartEventHandlers } from '../../../components/EChart';
import { formatCount } from '../../../lib/format';
import { endpointFilter } from '../../../lib/traffic';
import {
  buildTopologyOption,
  TOPOLOGY_KIND_LABEL_KEYS,
  TOPOLOGY_KINDS,
  topologyKindColor,
} from '../../../lib/topology';
import { useI18n } from '../../../i18n';
import { useTheme } from '../../../theme';

export default function Topology() {
  const capture = useOutletContext<Capture>();
  const { t, lang } = useI18n();
  const { theme } = useTheme();
  const navigate = useNavigate();
  const [nodeLimit, setNodeLimit] = useState(50);
  const query = useQuery({
    queryKey: ['traffic', 'topology', capture.id, nodeLimit],
    queryFn: () => getTrafficTopology(capture.id, nodeLimit, 100),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const option = useMemo(
    () => buildTopologyOption(query.data ?? { nodes: [], edges: [], total_hosts: 0 }, lang, theme),
    [query.data, lang, theme],
  );
  const onEvents = useMemo<ChartEventHandlers>(
    () => ({
      dblclick: (params: unknown) => {
        const event = params as { dataType?: string; data?: { id?: string; name?: string } };
        const ip = event.data?.id ?? event.data?.name;
        if (event.dataType === 'node' && ip) {
          navigate(
            `/captures/${capture.id}/packets?${new URLSearchParams({ filter: endpointFilter(ip) }).toString()}`,
          );
        }
      },
    }),
    [capture.id, navigate],
  );

  const data = query.data;
  let body;
  if (query.isPending) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (query.isError) {
    body = <Alert type="error" showIcon message={t('topology.loadError')} description={errorMessage(query.error)} />;
  } else if (!data || data.nodes.length === 0) {
    body = <Empty description={t('topology.empty')} />;
  } else {
    body = <EChart option={option} height={540} onEvents={onEvents} />;
  }

  return (
    <Card
      title={t('topology.title')}
      extra={
        <Segmented
          size="small"
          value={nodeLimit}
          options={[
            { label: t('topology.nodes', { count: 20 }), value: 20 },
            { label: t('topology.nodes', { count: 50 }), value: 50 },
            { label: t('topology.nodes', { count: 100 }), value: 100 },
          ]}
          onChange={(value) => setNodeLimit(value as number)}
        />
      }
    >
      <div className="topology-toolbar">
        <div className="topology-legend">
          {TOPOLOGY_KINDS.map((kind) => (
            <span key={kind} className="topology-legend-item">
              <span className="legend-dot" style={{ background: topologyKindColor(kind, theme) }} />
              {t(TOPOLOGY_KIND_LABEL_KEYS[kind])}
            </span>
          ))}
        </div>
        <span className="page-subtitle">{t('topology.hint')}</span>
      </div>
      {data && (
        <div className="page-subtitle" style={{ marginBottom: 8 }}>
          {t('topology.showing', {
            shown: formatCount(data.nodes.length),
            total: formatCount(data.total_hosts),
            edges: formatCount(data.edges.length),
          })}
          {data.total_hosts > data.nodes.length ? t('topology.topOnly') : ''}
        </div>
      )}
      {body}
    </Card>
  );
}
