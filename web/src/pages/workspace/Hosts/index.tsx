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
  if (error) {
    return <Alert type="error" showIcon message="加载主机数据失败" description={errorMessage(error)} />;
  }
  return <Empty description={message} />;
}

export default function Hosts() {
  const capture = useOutletContext<Capture>();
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
    { title: '主机名', key: 'hostname', width: 160, ellipsis: true, render: (_, host) => <span className="mono" title={host.hostname}>{host.hostname || '—'}</span> },
    { title: '操作系统', key: 'os', width: 190, ellipsis: true, render: (_, host) => <span title={host.os_guess}>{host.os_guess || '—'}</span> },
    {
      title: 'MAC / 厂商',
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
    { title: '包数', key: 'packets', width: 90, align: 'right', render: (_, host) => <span className="mono">{formatCount(host.packets)}</span> },
    { title: '字节数', key: 'bytes', width: 100, align: 'right', render: (_, host) => <span className="mono">{formatBytes(host.bytes)}</span> },
    {
      title: '端口',
      key: 'ports',
      width: 200,
      ellipsis: true,
      render: (_, host) => {
        const text = host.ports.map((port) => `${port.transport}/${port.port}`).join(', ');
        return <span className="mono" title={text}>{text || '—'}</span>;
      },
    },
    { title: '首次出现', key: 'first', width: 165, render: (_, host) => <span className="mono">{host.first_ts ? formatLocalDateTime(host.first_ts) : '—'}</span> },
    { title: '最近出现', key: 'last', width: 165, render: (_, host) => <span className="mono">{host.last_ts ? formatLocalDateTime(host.last_ts) : '—'}</span> },
  ];

  const arpColumns: TableProps<ARPPair>['columns'] = [
    { title: 'IP', key: 'ip', width: 150, render: (_, pair) => <span className="mono">{pair.ip}</span> },
    { title: 'MAC', key: 'mac', width: 170, render: (_, pair) => <span className="mono">{pair.mac}</span> },
    { title: '厂商', key: 'vendor', ellipsis: true, render: (_, pair) => <span title={pair.vendor}>{pair.vendor || '—'}</span> },
    { title: '包数', key: 'packets', width: 90, align: 'right', render: (_, pair) => <span className="mono">{formatCount(pair.packets)}</span> },
    { title: '首次出现', key: 'first', width: 165, render: (_, pair) => <span className="mono">{pair.first_ts ? formatLocalDateTime(pair.first_ts) : '—'}</span> },
    { title: '最近出现', key: 'last', width: 165, render: (_, pair) => <span className="mono">{pair.last_ts ? formatLocalDateTime(pair.last_ts) : '—'}</span> },
  ];

  const dhcpColumns: TableProps<DHCPEvent>['columns'] = [
    { title: '序号', key: 'seq', width: 80, align: 'right', render: (_, event) => <span className="mono">{event.seq}</span> },
    { title: '时间', key: 'time', width: 165, render: (_, event) => <span className="mono">{event.timestamp ? formatLocalDateTime(event.timestamp) : '—'}</span> },
    {
      title: '类型',
      key: 'kind',
      width: 100,
      render: (_, event) => (
        <Tag color={DHCP_KIND_COLORS[event.kind] ?? 'default'} style={{ marginInlineEnd: 0 }} title={event.kind}>
          {dhcpKindLabel(event.kind)}
        </Tag>
      ),
    },
    { title: 'MAC', key: 'mac', width: 170, render: (_, event) => <span className="mono">{event.mac || '—'}</span> },
    { title: '主机名', key: 'hostname', width: 160, ellipsis: true, render: (_, event) => <span className="mono" title={event.hostname}>{event.hostname || '—'}</span> },
    { title: '分配 IP', key: 'ip', width: 140, render: (_, event) => <span className="mono">{event.ip || '—'}</span> },
    { title: '厂商', key: 'vendor', ellipsis: true, render: (_, event) => <span title={event.vendor}>{event.vendor || '—'}</span> },
  ];

  const hostsBody = (() => {
    if (hostsQuery.isPending && !hostsQuery.data) {
      return <div style={{ textAlign: 'center', padding: 48 }}><Spin /></div>;
    }
    if (hostsQuery.isError && !hostsQuery.data) {
      return <EmptyState error={hostsQuery.error} message="暂无主机数据" />;
    }
    if (!hostsQuery.data) return <Empty description="暂无主机数据" />;
    const total = hostsQuery.data.total;
    return (
      <>
        {hostsQuery.isError && (
          <Alert type="error" showIcon message="加载主机清单失败" description={errorMessage(hostsQuery.error)} style={{ marginBottom: 12 }} />
        )}
        <Input
          allowClear
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          placeholder="搜索 IP、主机名、操作系统、厂商、MAC 或端口"
          style={{ maxWidth: 420, marginBottom: 12 }}
        />
        {filteredHosts.length === 0 ? (
          <Empty description={search.trim() ? '没有匹配的主机' : '暂无主机数据'} />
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
              showTotal: (shown) => (search.trim() ? `筛选 ${formatCount(shown)} 台` : formatTableTotal(total, total)),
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
      return <Alert type="error" showIcon message="加载 ARP 绑定失败" description={errorMessage(arpQuery.error)} />;
    }
    if (arpItems.length === 0) return <Empty description="暂无 ARP 绑定数据" />;
    return (
      <>
        {arpQuery.isError && (
          <Alert type="error" showIcon message="加载 ARP 绑定失败" description={errorMessage(arpQuery.error)} style={{ marginBottom: 12 }} />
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
            showTotal: (total) => formatTableTotal(total, total),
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
      return <Alert type="error" showIcon message="加载 DHCP 事件失败" description={errorMessage(dhcpQuery.error)} />;
    }
    if (dhcpItems.length === 0) return <Empty description="暂无 DHCP 事件" />;
    return (
      <>
        {dhcpQuery.isError && (
          <Alert type="error" showIcon message="加载 DHCP 事件失败" description={errorMessage(dhcpQuery.error)} style={{ marginBottom: 12 }} />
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
            showTotal: (total) => formatTableTotal(total, total),
          }}
          scroll={{ x: 1000 }}
        />
      </>
    );
  })();

  return (
    <Card
      title="主机清单与取证"
      extra={<span className="page-subtitle">基于解析得到的主机、ARP 与 DHCP 事实；点击行查看对应数据包，主机清单最多加载前 500 台</span>}
    >
      <div className="kpi-grid">
        <div className="kpi-card"><div className="kpi-label">主机总数</div><div className="kpi-value mono">{formatCount(hostsQuery.data?.total ?? 0)}</div></div>
        <div className="kpi-card"><div className="kpi-label">已识别主机名</div><div className="kpi-value mono">{formatCount(namedHosts)}</div></div>
        <div className="kpi-card"><div className="kpi-label">含厂商 MAC</div><div className="kpi-value mono">{formatCount(vendorHosts)}</div></div>
        <div className="kpi-card"><div className="kpi-label">ARP 绑定</div><div className="kpi-value mono">{formatCount(arpItems.length)}</div></div>
        <div className="kpi-card"><div className="kpi-label">DHCP 事件</div><div className="kpi-value mono">{formatCount(dhcpItems.length)}</div></div>
      </div>
      <Tabs
        activeKey={tab}
        onChange={setTab}
        items={[
          { key: 'hosts', label: '主机清单', children: hostsBody },
          { key: 'arp', label: 'ARP 绑定', children: arpBody },
          { key: 'dhcp', label: 'DHCP 事件', children: dhcpBody },
        ]}
      />
    </Card>
  );
}
