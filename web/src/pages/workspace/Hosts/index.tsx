import { useState } from 'react';
import { Alert, Card, Empty, Input, Spin, Table, Tabs, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery } from '@tanstack/react-query';
import { useNavigate, useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { getHostARP, getHostDHCP, getHosts } from '../../../api/hosts';
import { isActiveStatus } from '../../../api/hooks';
import type { ARPPair, Capture, DHCPEvent, HostStat } from '../../../api/types';
import { formatBytes, formatCount } from '../../../lib/format';
import { arpFilter, dhcpFilter, dhcpKindLabel, filterHosts, hostFilter } from '../../../lib/hosts';
import { formatLocalDateTime } from '../../../lib/time';
import { formatTableTotal } from '../../../lib/traffic';
import { useI18n } from '../../../i18n';

const DHCP_KIND_COLORS: Record<string, string> = {
  Discover: 'processing',
  Offer: 'default',
  Request: 'processing',
  Ack: 'success',
  Nak: 'error',
  Release: 'default',
  Decline: 'warning',
  Inform: 'default',
};

function EmptyState({ error, message }: { error?: unknown; message: string }) {
  const { t } = useI18n();
  if (error) {
    return <Alert type="error" showIcon message={t('hosts.error.load')} description={errorMessage(error)} />;
  }
  return <Empty description={message} />;
}

export default function Hosts() {
  const capture = useOutletContext<Capture>();
  const { t, lang } = useI18n();
  const navigate = useNavigate();
  const [tab, setTab] = useState('hosts');
  const [search, setSearch] = useState('');
  const polling = isActiveStatus(capture.status) ? 1000 : false;

  const hostsQuery = useQuery({
    queryKey: ['hosts', capture.id],
    queryFn: () => getHosts(capture.id, 500),
    refetchInterval: polling,
  });
  const arpQuery = useQuery({
    queryKey: ['hosts', 'arp', capture.id],
    queryFn: () => getHostARP(capture.id),
    refetchInterval: polling,
  });
  const dhcpQuery = useQuery({
    queryKey: ['hosts', 'dhcp', capture.id],
    queryFn: () => getHostDHCP(capture.id),
    refetchInterval: polling,
  });

  const openPackets = (filter: string) => {
    navigate(`/captures/${capture.id}/packets?${new URLSearchParams({ filter }).toString()}`);
  };

  const hostItems = hostsQuery.data?.items ?? [];
  const arpItems = arpQuery.data?.items ?? [];
  const dhcpItems = dhcpQuery.data?.items ?? [];
  const filteredHosts = filterHosts(hostItems, search);
  const namedHosts = hostItems.filter((host) => host.hostname !== '').length;
  const vendorHosts = hostItems.filter((host) => host.macs.some((item) => item.vendor !== '')).length;

  const hostColumns: TableProps<HostStat>['columns'] = [
    { title: 'IP', key: 'ip', width: 150, render: (_, host) => <span className="mono">{host.ip}</span> },
    { title: t('hosts.col.hostname'), key: 'hostname', width: 160, ellipsis: true, render: (_, host) => <span className="mono" title={host.hostname}>{host.hostname || '—'}</span> },
    { title: t('hosts.col.os'), key: 'os', width: 190, ellipsis: true, render: (_, host) => <span title={host.os_guess}>{host.os_guess || '—'}</span> },
    {
      title: t('hosts.col.geo'),
      key: 'geo',
      width: 220,
      ellipsis: true,
      render: (_, host) => {
        const text = [host.country, host.asn, host.org].filter(Boolean).join(' · ');
        return <span title={text}>{text || '—'}</span>;
      },
    },
    {
      title: t('hosts.col.macs'),
      key: 'macs',
      width: 280,
      ellipsis: true,
      render: (_, host) => {
        const text = host.macs
          .map((item) => (item.vendor ? `${item.mac} (${item.vendor})` : item.mac))
          .join(', ');
        return <span className="mono" title={text}>{text || '—'}</span>;
      },
    },
    { title: 'TTL', key: 'ttl', width: 70, align: 'right', render: (_, host) => <span className="mono">{host.ttl || '—'}</span> },
    { title: t('hosts.col.packets'), key: 'packets', width: 90, align: 'right', render: (_, host) => <span className="mono">{formatCount(host.packets)}</span> },
    { title: t('hosts.col.bytes'), key: 'bytes', width: 100, align: 'right', render: (_, host) => <span className="mono">{formatBytes(host.bytes)}</span> },
    {
      title: t('hosts.col.ports'),
      key: 'ports',
      width: 200,
      ellipsis: true,
      render: (_, host) => {
        const text = host.ports.map((port) => `${port.transport}/${port.port}`).join(', ');
        return <span className="mono" title={text}>{text || '—'}</span>;
      },
    },
    { title: t('hosts.col.first'), key: 'first', width: 165, render: (_, host) => <span className="mono">{host.first_ts ? formatLocalDateTime(host.first_ts) : '—'}</span> },
    { title: t('hosts.col.last'), key: 'last', width: 165, render: (_, host) => <span className="mono">{host.last_ts ? formatLocalDateTime(host.last_ts) : '—'}</span> },
  ];

  const arpColumns: TableProps<ARPPair>['columns'] = [
    { title: 'IP', key: 'ip', width: 150, render: (_, pair) => <span className="mono">{pair.ip}</span> },
    { title: 'MAC', key: 'mac', width: 170, render: (_, pair) => <span className="mono">{pair.mac}</span> },
    { title: t('hosts.col.vendor'), key: 'vendor', ellipsis: true, render: (_, pair) => <span title={pair.vendor}>{pair.vendor || '—'}</span> },
    { title: t('hosts.col.packets'), key: 'packets', width: 90, align: 'right', render: (_, pair) => <span className="mono">{formatCount(pair.packets)}</span> },
    { title: t('hosts.col.first'), key: 'first', width: 165, render: (_, pair) => <span className="mono">{pair.first_ts ? formatLocalDateTime(pair.first_ts) : '—'}</span> },
    { title: t('hosts.col.last'), key: 'last', width: 165, render: (_, pair) => <span className="mono">{pair.last_ts ? formatLocalDateTime(pair.last_ts) : '—'}</span> },
  ];

  const dhcpColumns: TableProps<DHCPEvent>['columns'] = [
    { title: t('hosts.col.seq'), key: 'seq', width: 80, align: 'right', render: (_, event) => <span className="mono">{event.seq}</span> },
    { title: t('hosts.col.time'), key: 'time', width: 165, render: (_, event) => <span className="mono">{event.timestamp ? formatLocalDateTime(event.timestamp) : '—'}</span> },
    {
      title: t('hosts.col.kind'),
      key: 'kind',
      width: 100,
      render: (_, event) => (
        <Tag color={DHCP_KIND_COLORS[event.kind] ?? 'default'} style={{ marginInlineEnd: 0 }} title={event.kind}>
          {dhcpKindLabel(event.kind, lang)}
        </Tag>
      ),
    },
    { title: 'MAC', key: 'mac', width: 170, render: (_, event) => <span className="mono">{event.mac || '—'}</span> },
    { title: t('hosts.col.hostname'), key: 'hostname', width: 160, ellipsis: true, render: (_, event) => <span className="mono" title={event.hostname}>{event.hostname || '—'}</span> },
    { title: t('hosts.col.allocatedIp'), key: 'ip', width: 140, render: (_, event) => <span className="mono">{event.ip || '—'}</span> },
    { title: t('hosts.col.vendor'), key: 'vendor', ellipsis: true, render: (_, event) => <span title={event.vendor}>{event.vendor || '—'}</span> },
  ];

  const hostsBody = (() => {
    if (hostsQuery.isPending && !hostsQuery.data) {
      return <div style={{ textAlign: 'center', padding: 48 }}><Spin /></div>;
    }
    if (hostsQuery.isError && !hostsQuery.data) {
      return <EmptyState error={hostsQuery.error} message={t('hosts.empty.hosts')} />;
    }
    if (!hostsQuery.data) return <Empty description={t('hosts.empty.hosts')} />;
    const total = hostsQuery.data.total;
    return (
      <>
        {hostsQuery.isError && (
          <Alert type="error" showIcon message={t('hosts.error.hosts')} description={errorMessage(hostsQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Input
          allowClear
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          placeholder={t('hosts.search.placeholder')}
          style={{ maxWidth: 420, marginBottom: 12 }}
        />
        {filteredHosts.length === 0 ? (
          <Empty description={search.trim() ? t('hosts.empty.filtered') : t('hosts.empty.hosts')} />
        ) : (
          <Table<HostStat>
            rowKey={(host) => host.ip}
            size="small"
            className="packet-table"
            columns={hostColumns}
            dataSource={filteredHosts}
            loading={hostsQuery.isFetching}
            onRow={(host) => ({ onClick: () => openPackets(hostFilter(host)), style: { cursor: 'pointer' } })}
            pagination={{
              defaultPageSize: 50,
              showSizeChanger: true,
              pageSizeOptions: ['50', '100', '200'],
              showTotal: (shown) => (search.trim() ? t('hosts.filter.total', { count: formatCount(shown) }) : formatTableTotal(total, total, lang)),
            }}
            scroll={{ x: 1400 }}
          />
        )}
      </>
    );
  })();

  const arpBody = (() => {
    if (arpQuery.isPending && !arpQuery.data) {
      return <div style={{ textAlign: 'center', padding: 48 }}><Spin /></div>;
    }
    if (arpQuery.isError && !arpQuery.data) {
      return <Alert type="error" showIcon message={t('hosts.error.arp')} description={errorMessage(arpQuery.error)} />;
    }
    if (arpItems.length === 0) return <Empty description={t('hosts.empty.arp')} />;
    return (
      <>
        {arpQuery.isError && (
          <Alert type="error" showIcon message={t('hosts.error.arp')} description={errorMessage(arpQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Table<ARPPair>
          rowKey={(pair) => `${pair.ip}-${pair.mac}`}
          size="small"
          className="packet-table"
          columns={arpColumns}
          dataSource={arpItems}
          loading={arpQuery.isFetching}
          onRow={(pair) => ({ onClick: () => openPackets(arpFilter(pair)), style: { cursor: 'pointer' } })}
          pagination={{
            defaultPageSize: 50,
            showSizeChanger: true,
            pageSizeOptions: ['50', '100', '200'],
            showTotal: (total) => formatTableTotal(total, total, lang),
          }}
          scroll={{ x: 900 }}
        />
      </>
    );
  })();

  const dhcpBody = (() => {
    if (dhcpQuery.isPending && !dhcpQuery.data) {
      return <div style={{ textAlign: 'center', padding: 48 }}><Spin /></div>;
    }
    if (dhcpQuery.isError && !dhcpQuery.data) {
      return <Alert type="error" showIcon message={t('hosts.error.dhcp')} description={errorMessage(dhcpQuery.error)} />;
    }
    if (dhcpItems.length === 0) return <Empty description={t('hosts.empty.dhcp')} />;
    return (
      <>
        {dhcpQuery.isError && (
          <Alert type="error" showIcon message={t('hosts.error.dhcp')} description={errorMessage(dhcpQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Table<DHCPEvent>
          rowKey={(event) => event.seq}
          size="small"
          className="packet-table"
          columns={dhcpColumns}
          dataSource={dhcpItems}
          loading={dhcpQuery.isFetching}
          onRow={(event) => ({ onClick: () => openPackets(dhcpFilter(event)), style: { cursor: 'pointer' } })}
          pagination={{
            defaultPageSize: 50,
            showSizeChanger: true,
            pageSizeOptions: ['50', '100', '200'],
            showTotal: (total) => formatTableTotal(total, total, lang),
          }}
          scroll={{ x: 1000 }}
        />
      </>
    );
  })();

  return (
    <Card
      title={t('hosts.title')}
      extra={<span className="page-subtitle">{t('hosts.subtitle')}</span>}
    >
      <div className="kpi-grid">
        <div className="kpi-card"><div className="kpi-label">{t('hosts.kpi.total')}</div><div className="kpi-value mono">{formatCount(hostsQuery.data?.total ?? 0)}</div></div>
        <div className="kpi-card"><div className="kpi-label">{t('hosts.kpi.named')}</div><div className="kpi-value mono">{formatCount(namedHosts)}</div></div>
        <div className="kpi-card"><div className="kpi-label">{t('hosts.kpi.vendor')}</div><div className="kpi-value mono">{formatCount(vendorHosts)}</div></div>
        <div className="kpi-card"><div className="kpi-label">{t('hosts.kpi.arp')}</div><div className="kpi-value mono">{formatCount(arpItems.length)}</div></div>
        <div className="kpi-card"><div className="kpi-label">{t('hosts.kpi.dhcp')}</div><div className="kpi-value mono">{formatCount(dhcpItems.length)}</div></div>
      </div>
      <Tabs
        activeKey={tab}
        onChange={setTab}
        items={[
          { key: 'hosts', label: t('hosts.tab.hosts'), children: hostsBody },
          { key: 'arp', label: t('hosts.tab.arp'), children: arpBody },
          { key: 'dhcp', label: t('hosts.tab.dhcp'), children: dhcpBody },
        ]}
      />
    </Card>
  );
}
