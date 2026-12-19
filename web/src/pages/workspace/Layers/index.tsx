import { useMemo } from 'react';
import { Alert, Card, Empty, Spin, Table } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import { getLayerStats } from '../../../api/stats';
import type { Capture } from '../../../api/types';
import { formatBytes, formatCount, formatPercent } from '../../../lib/format';
import { buildLayerTree, flattenLayerTree, layerPacketsPath, type FlatLayerNode } from '../../../lib/layers';
import { useI18n } from '../../../i18n';

export default function Layers() {
  const capture = useOutletContext<Capture>();
  const { t } = useI18n();
  const navigate = useNavigate();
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
      title: t('layers.col.layer'),
      key: 'layer',
      render: (_, row) => (
        <span style={{ paddingLeft: row.depth * 18 }}>
          <span style={{ color: 'var(--text-secondary)', marginRight: 6 }}>{row.depth === 0 ? '■' : '└'}</span>
          <Link
            to={layerPacketsPath(capture.id, row.layer)}
            className="layer-link mono"
            onClick={(event) => event.stopPropagation()}
          >
            {row.layer}
          </Link>
        </span>
      ),
    },
    {
      title: t('layers.col.packets'),
      key: 'packets',
      width: 110,
      align: 'right',
      render: (_, row) => <span className="mono">{formatCount(row.packets)}</span>,
    },
    {
      title: t('layers.col.packetShare'),
      key: 'packet_pct',
      width: 100,
      align: 'right',
      render: (_, row) => formatPercent(row.packets, capture.packet_count),
    },
    {
      title: t('layers.col.bytes'),
      key: 'bytes',
      width: 120,
      align: 'right',
      render: (_, row) => <span className="mono">{formatBytes(row.bytes)}</span>,
    },
    {
      title: t('layers.col.byteShare'),
      key: 'byte_pct',
      width: 100,
      align: 'right',
      render: (_, row) => formatPercent(row.bytes, capture.total_bytes),
    },
    {
      title: t('layers.col.avgLength'),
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
    body = <Alert type="error" showIcon message={t('layers.loadError')} description={errorMessage(layersQuery.error)} />;
  } else if (rows.length === 0) {
    body = <Empty description={t('layers.empty')} />;
  } else {
    body = (
      <Table<FlatLayerNode>
        rowKey="key"
        size="small"
        className="packet-table layer-table"
        columns={columns}
        dataSource={rows}
        pagination={false}
        scroll={{ x: 900 }}
        childrenColumnName="__flat"
        onRow={(row) => ({
          onClick: () => navigate(layerPacketsPath(capture.id, row.layer)),
          style: { cursor: 'pointer' },
        })}
      />
    );
  }

  return (
    <Card title={t('layers.title')} extra={<span className="page-subtitle">{t('layers.nodeCount', { count: formatCount(rows.length) })}</span>}>
      {body}
    </Card>
  );
}
