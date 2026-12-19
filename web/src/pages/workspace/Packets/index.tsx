import { useCallback, useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Alert, Button, Dropdown, Segmented, Spin, Table } from 'antd';
import type { TableProps } from 'antd';
import { useOutletContext, useSearchParams } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import { getPacket, listPackets, packetExportUrl } from '../../../api/packets';
import { getTimeline } from '../../../api/stats';
import type { Capture, Packet } from '../../../api/types';
import { formatCount } from '../../../lib/format';
import {
  defaultPacketQuery,
  PAGE_SIZES,
  parsePacketQuery,
  serializePacketQuery,
  toApiParams,
  type PacketQuery,
  type PacketSort,
} from '../../../lib/filters';
import { protocolColor } from '../../../lib/protocol';
import { formatAbsoluteNs, formatRelativeNs, rfc3339ToNs } from '../../../lib/time';
import { useI18n } from '../../../i18n';
import { useTheme } from '../../../theme';
import { FilterBar } from './FilterBar';
import { PacketDetail } from './PacketDetail';
import { TimeRangeBrush } from './TimeRangeBrush';

type TimeMode = 'relative' | 'absolute';

function triggerDownload(url: string) {
  const link = document.createElement('a');
  link.href = url;
  link.download = '';
  document.body.appendChild(link);
  link.click();
  link.remove();
}

export default function Packets() {
  const capture = useOutletContext<Capture>();
  const { t } = useI18n();
  const { theme } = useTheme();
  const [searchParams, setSearchParams] = useSearchParams();
  const query = useMemo(() => parsePacketQuery(searchParams.toString()), [searchParams]);
  const apiParams = useMemo(() => toApiParams(query).toString(), [query]);
  const [timeMode, setTimeMode] = useState<TimeMode>('relative');

  const packetsQuery = useQuery({
    queryKey: ['packets', capture.id, apiParams],
    queryFn: () => listPackets(capture.id, query),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const timelineQuery = useQuery({
    queryKey: ['stats', 'timeline', capture.id],
    queryFn: () => getTimeline(capture.id),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const selectedId = query.packetId;
  const detailQuery = useQuery({
    queryKey: ['packet', selectedId],
    queryFn: () => getPacket(selectedId as number),
    enabled: selectedId !== null,
    staleTime: 5 * 60 * 1000,
  });

  const updateQuery = useCallback(
    (next: PacketQuery, replace = false) => {
      setSearchParams(new URLSearchParams(serializePacketQuery(next)), { replace });
    },
    [setSearchParams],
  );

  const items = packetsQuery.data?.items ?? [];

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'ArrowUp' && event.key !== 'ArrowDown') return;
      const target = event.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.isContentEditable ||
          target.closest('.ant-select'))
      ) {
        return;
      }
      if (items.length === 0) return;
      event.preventDefault();
      const currentIndex = items.findIndex((packet) => packet.id === query.packetId);
      let nextIndex: number;
      if (currentIndex === -1) {
        nextIndex = event.key === 'ArrowDown' ? 0 : items.length - 1;
      } else {
        nextIndex = Math.min(
          items.length - 1,
          Math.max(0, currentIndex + (event.key === 'ArrowDown' ? 1 : -1)),
        );
      }
      const next = items[nextIndex];
      if (next.id !== query.packetId) {
        updateQuery({ ...query, packetId: next.id }, true);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [items, query, updateQuery]);

  let baseNs: bigint | null = null;
  if (capture.first_ts) {
    try {
      baseNs = rfc3339ToNs(capture.first_ts);
    } catch {
      baseNs = null;
    }
  }

  const formatPacketTime = (packet: Packet): string => {
    try {
      const ns = BigInt(packet.ts_ns);
      if (timeMode === 'absolute') return formatAbsoluteNs(ns);
      const base = baseNs ?? ns;
      return formatRelativeNs(ns, base);
    } catch {
      return packet.timestamp;
    }
  };

  const sortOrderFor = (key: PacketSort): 'ascend' | 'descend' | null => {
    if (query.sort !== key) return null;
    return query.order === 'asc' ? 'ascend' : 'descend';
  };

  const columns: TableProps<Packet>['columns'] = [
    { title: t('packets.col.seq'), key: 'seq', dataIndex: 'seq', width: 80, align: 'right', sorter: true, sortOrder: sortOrderFor('seq') },
    {
      title: t('packets.col.time'),
      key: 'time',
      width: 190,
      sorter: true,
      sortOrder: sortOrderFor('time'),
      render: (_, packet) => <span className="mono">{formatPacketTime(packet)}</span>,
    },
    { title: t('packets.col.src'), key: 'src', dataIndex: 'src', ellipsis: true, sorter: true, sortOrder: sortOrderFor('src') },
    {
      title: t('packets.col.srcPort'),
      key: 'src_port',
      dataIndex: 'src_port',
      width: 90,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('src_port'),
      render: (value: number | null) => <span className="mono">{value ?? '—'}</span>,
    },
    { title: t('packets.col.dst'), key: 'dst', dataIndex: 'dst', ellipsis: true, sorter: true, sortOrder: sortOrderFor('dst') },
    {
      title: t('packets.col.dstPort'),
      key: 'dst_port',
      dataIndex: 'dst_port',
      width: 90,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('dst_port'),
      render: (value: number | null) => <span className="mono">{value ?? '—'}</span>,
    },
    {
      title: t('packets.col.protocol'),
      key: 'protocol',
      dataIndex: 'protocol',
      width: 100,
      sorter: true,
      sortOrder: sortOrderFor('protocol'),
      render: (value: string) => (
        <span style={{ color: protocolColor(value, theme), fontWeight: 500 }}>{value || '—'}</span>
      ),
    },
    {
      title: t('packets.col.length'),
      key: 'length',
      dataIndex: 'wire_len',
      width: 90,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderFor('length'),
      render: (value: number) => <span className="mono">{value}</span>,
    },
    {
      title: 'Info',
      key: 'info',
      dataIndex: 'info',
      ellipsis: true,
      render: (value: string) => <span className="mono">{value}</span>,
    },
  ];

  const handleTableChange: TableProps<Packet>['onChange'] = (_pagination, _filters, sorter, extra) => {
    if (extra.action !== 'sort') return;
    const result = Array.isArray(sorter) ? sorter[0] : sorter;
    if (!result?.order) {
      updateQuery({ ...query, sort: 'seq', order: 'asc', page: 1, packetId: null });
      return;
    }
    const sort = (result.columnKey ?? 'seq') as PacketSort;
    updateQuery({
      ...query,
      sort,
      order: result.order === 'ascend' ? 'asc' : 'desc',
      page: 1,
      packetId: null,
    });
  };

  return (
    <div className="packet-layout">
      <TimeRangeBrush
        items={timelineQuery.data?.items ?? []}
        bucketNs={timelineQuery.data?.bucket_ns ?? 0}
        loading={timelineQuery.isPending}
        from={query.from}
        to={query.to}
        onChange={(from, to) => updateQuery({ ...query, from, to, page: 1, packetId: null })}
        onClear={() => updateQuery({ ...query, from: '', to: '', page: 1, packetId: null })}
      />
      <FilterBar
        query={query}
        protocolOptions={(capture.protocols ?? []).map((item) => item.name)}
        onApply={(filters) => updateQuery({ ...query, ...filters, page: 1, packetId: null })}
        onReset={() => updateQuery({ ...defaultPacketQuery(), pageSize: query.pageSize })}
      />
      {packetsQuery.isError && (
        <Alert type="error" showIcon message={t('packets.loadError')} description={errorMessage(packetsQuery.error)} />
      )}
      <div className="table-toolbar">
        <div className="table-toolbar-left">
          <span style={{ color: 'var(--text-secondary)', fontSize: 13 }}>{t('packets.timeDisplay')}</span>
          <Segmented
            size="small"
            value={timeMode}
            options={[
              { label: t('packets.relative'), value: 'relative' },
              { label: t('packets.absolute'), value: 'absolute' },
            ]}
            onChange={(value) => setTimeMode(value as TimeMode)}
          />
        </div>
        <div className="table-toolbar-right">
          <span className="page-subtitle">{t('packets.kbdHint')}</span>
          <Dropdown
            disabled={packetsQuery.isError}
            menu={{
              items: [
                { key: 'csv', label: t('packets.exportCsv') },
                { key: 'pcap', label: t('packets.exportPcap') },
              ],
              onClick: ({ key }) => triggerDownload(packetExportUrl(capture.id, query, key as 'csv' | 'pcap')),
            }}
          >
            <Button size="small">{t('packets.export')}</Button>
          </Dropdown>
        </div>
      </div>
      <div className="packet-list-panel">
        <Table<Packet>
          rowKey="id"
          size="small"
          className="packet-table"
          columns={columns}
          dataSource={items}
          loading={packetsQuery.isPending}
          onChange={handleTableChange}
          onRow={(packet) => ({
            onClick: () => updateQuery({ ...query, packetId: packet.id }, true),
            style: { cursor: 'pointer' },
          })}
          rowClassName={(packet) => (packet.id === query.packetId ? 'packet-row-selected' : '')}
          pagination={{
            current: query.page,
            pageSize: query.pageSize,
            total: packetsQuery.data?.total ?? 0,
            showSizeChanger: true,
            pageSizeOptions: PAGE_SIZES.map(String),
            showTotal: (total) => t('packets.total', { total: formatCount(total) }),
            onChange: (page, pageSize) => {
              if (pageSize !== query.pageSize) {
                updateQuery({ ...query, page: 1, pageSize, packetId: null });
              } else {
                updateQuery({ ...query, page, packetId: null });
              }
            },
          }}
          scroll={{ x: 1250, y: 'clamp(120px, calc(100vh - 690px), 240px)' }}
        />
      </div>
      {selectedId === null ? (
        <div className="detail-placeholder">{t('packets.placeholder')}</div>
      ) : detailQuery.isPending ? (
        <div style={{ textAlign: 'center', padding: 32 }}>
          <Spin />
        </div>
      ) : detailQuery.isError ? (
        <Alert type="error" showIcon message={t('packets.detailError')} description={errorMessage(detailQuery.error)} />
      ) : detailQuery.data ? (
        <PacketDetail detail={detailQuery.data} />
      ) : null}
    </div>
  );
}
