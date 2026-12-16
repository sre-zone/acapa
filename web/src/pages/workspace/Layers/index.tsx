import { useMemo } from 'react';
import { Alert, Card, Empty, Spin, Table } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import { getLayerStats } from '../../../api/stats';
import type { Capture } from '../../../api/types';
import { formatBytes, formatCount, formatPercent } from '../../../lib/format';
import { buildLayerTree, flattenLayerTree, type FlatLayerNode } from '../../../lib/layers';

export default function Layers() {
  const capture = useOutletContext<Capture>();
  const layersQuery = useQuery({
    queryKey: ['stats', 'layers', capture.id],
    queryFn: () => getLayerStats(capture.id),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const rows = useMemo(
    () => flattenLayerTree(buildLayerTree(layersQuery.data?.items ?? [])),
    [layersQuery.data?.items],
  );

  const columns: TableProps<FlatLayerNode>['columns'] = [
    {
      title: '协议层',
      key: 'layer',
      render: (_, row) => (
        <span style={{ paddingLeft: row.depth * 18 }}>
          <span style={{ color: '#8b949e', marginRight: 6 }}>{row.depth === 0 ? '■' : '└'}</span>
          <span className="mono">{row.layer}</span>
        </span>
      ),
    },
    {
      title: '包数',
      key: 'packets',
      width: 110,
      align: 'right',
      render: (_, row) => <span className="mono">{formatCount(row.packets)}</span>,
    },
    {
      title: '包占比',
      key: 'packet_pct',
      width: 100,
      align: 'right',
      render: (_, row) => formatPercent(row.packets, capture.packet_count),
    },
    {
      title: '字节数',
      key: 'bytes',
      width: 120,
      align: 'right',
      render: (_, row) => <span className="mono">{formatBytes(row.bytes)}</span>,
    },
    {
      title: '字节占比',
      key: 'byte_pct',
      width: 100,
      align: 'right',
      render: (_, row) => formatPercent(row.bytes, capture.total_bytes),
    },
    {
      title: '平均长度',
      key: 'avg',
      width: 110,
      align: 'right',
      render: (_, row) => <span className="mono">{row.packets > 0 ? (row.bytes / row.packets).toFixed(1) : '0'} B</span>,
    },
  ];

  let body;
  if (layersQuery.isPending && rows.length === 0) {
    body = (
      <div style={{ textAlign: 'center', padding: 64 }}>
        <Spin />
      </div>
    );
  } else if (layersQuery.isError) {
    body = <Alert type="error" showIcon message="加载协议分层失败" description={errorMessage(layersQuery.error)} />;
  } else if (rows.length === 0) {
    body = <Empty description="暂无协议分层数据（旧抓包请重新解析）" />;
  } else {
    body = (
      <Table<FlatLayerNode>
        rowKey="key"
        size="small"
        className="packet-table"
        columns={columns}
        dataSource={rows}
        pagination={false}
      />
    );
  }

  return (
    <Card title="协议分层" extra={<span className="page-subtitle">共 {formatCount(rows.length)} 个协议节点</span>}>
      {body}
    </Card>
  );
}
