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
  TOPOLOGY_KIND_COLORS,
  TOPOLOGY_KIND_LABELS,
  TOPOLOGY_KINDS,
} from '../../../lib/topology';

export default function Topology() {
  const capture = useOutletContext<Capture>();
  const navigate = useNavigate();
  const [nodeLimit, setNodeLimit] = useState(50);
  const query = useQuery({
    queryKey: ['traffic', 'topology', capture.id, nodeLimit],
    queryFn: () => getTrafficTopology(capture.id, nodeLimit, 100),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const option = useMemo(() => buildTopologyOption(query.data ?? { nodes: [], edges: [], total_hosts: 0 }), [query.data]);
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
    body = <Alert type="error" showIcon message="加载拓扑失败" description={errorMessage(query.error)} />;
  } else if (!data || data.nodes.length === 0) {
    body = <Empty description="暂无拓扑数据" />;
  } else {
    body = <EChart option={option} height={540} onEvents={onEvents} />;
  }

  return (
    <Card
      title="拓扑图"
      extra={
        <Segmented
          size="small"
          value={nodeLimit}
          options={[
            { label: '20 节点', value: 20 },
            { label: '50 节点', value: 50 },
            { label: '100 节点', value: 100 },
          ]}
          onChange={(value) => setNodeLimit(value as number)}
        />
      }
    >
      <div className="topology-toolbar">
        <div className="topology-legend">
          {TOPOLOGY_KINDS.map((kind) => (
            <span key={kind} className="topology-legend-item">
              <span className="legend-dot" style={{ background: TOPOLOGY_KIND_COLORS[kind] }} />
              {TOPOLOGY_KIND_LABELS[kind]}
            </span>
          ))}
        </div>
        <span className="page-subtitle">
          节点大小表示流量，连线表示主机对流量；拖拽可调整布局，双击节点查看其数据包。
        </span>
      </div>
      {data && (
        <div className="page-subtitle" style={{ marginBottom: 8 }}>
          显示主机 {formatCount(data.nodes.length)} / {formatCount(data.total_hosts)}，连线 {formatCount(data.edges.length)} 条
          {data.total_hosts > data.nodes.length ? '（按流量取前 N 台主机）' : ''}
        </div>
      )}
      {body}
    </Card>
  );
}
