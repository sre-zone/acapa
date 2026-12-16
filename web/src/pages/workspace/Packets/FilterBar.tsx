import { useEffect, useState } from 'react';
import { App, Button, Input, Select } from 'antd';
import { activeChipKey, PACKET_CHIPS } from '../../../lib/packetChips';
import type { PacketQuery } from '../../../lib/filters';

interface Filters {
  protocols: string[];
  ip: string;
  port: string;
  q: string;
  filter: string;
}

const FILTER_PLACEHOLDER = '显示过滤器，例如 tcp.port==443 && ip.addr==192.168.1.0/24';

export function FilterBar({
  query,
  protocolOptions,
  onApply,
  onReset,
}: {
  query: PacketQuery;
  protocolOptions: string[];
  onApply: (filters: Filters) => void;
  onReset: () => void;
}) {
  const { message } = App.useApp();
  const [protocols, setProtocols] = useState<string[]>(query.protocols);
  const [ip, setIp] = useState(query.ip);
  const [port, setPort] = useState(query.port);
  const [q, setQ] = useState(query.q);
  const [filter, setFilter] = useState(query.filter);
  const appliedProtocols = query.protocols.join(',');

  useEffect(() => {
    setProtocols(query.protocols);
    setIp(query.ip);
    setPort(query.port);
    setQ(query.q);
    setFilter(query.filter);
  }, [appliedProtocols, query.ip, query.port, query.q, query.filter]);

  const collect = (): Filters | null => {
    const portText = port.trim();
    if (portText !== '') {
      if (!/^\d+$/.test(portText) || Number(portText) > 65535) {
        message.error('端口必须是 0 到 65535 的整数');
        return null;
      }
    }
    return { protocols, ip: ip.trim(), port: portText, q: q.trim(), filter: filter.trim() };
  };

  const apply = () => {
    const filters = collect();
    if (filters) onApply(filters);
  };

  const applyChip = (expression: string) => {
    const filters = collect();
    if (!filters) return;
    setFilter(expression);
    onApply({ ...filters, filter: expression });
  };

  const chipKey = activeChipKey(query.filter);

  return (
    <div className="filter-panel">
      <div className="filter-expression-row">
        <span className="filter-label">FILTER</span>
        <Input
          placeholder={FILTER_PLACEHOLDER}
          value={filter}
          allowClear
          onChange={(e) => setFilter(e.target.value)}
          onPressEnter={apply}
        />
      </div>
      <div className="filter-bar">
        <Select
          mode="multiple"
          allowClear
          placeholder="协议（可多选）"
          value={protocols}
          options={protocolOptions.map((name) => ({ label: name, value: name }))}
          onChange={(value: string[]) => setProtocols(value)}
          style={{ minWidth: 240 }}
          maxTagCount="responsive"
        />
        <Input
          placeholder="地址（精确匹配）"
          value={ip}
          allowClear
          onChange={(e) => setIp(e.target.value)}
          onPressEnter={apply}
          style={{ width: 180 }}
        />
        <Input
          placeholder="端口（0-65535）"
          value={port}
          allowClear
          onChange={(e) => setPort(e.target.value)}
          onPressEnter={apply}
          style={{ width: 150 }}
        />
        <Input
          placeholder="关键字"
          value={q}
          allowClear
          onChange={(e) => setQ(e.target.value)}
          onPressEnter={apply}
          style={{ width: 180 }}
        />
        <Button type="primary" onClick={apply}>
          应用
        </Button>
        <Button
          onClick={() => {
            setProtocols([]);
            setIp('');
            setPort('');
            setQ('');
            setFilter('');
            onReset();
          }}
        >
          重置
        </Button>
      </div>
      <div className="filter-chips">
        {PACKET_CHIPS.map((chip) => (
          <Button
            key={chip.key}
            size="small"
            type={chipKey === chip.key ? 'primary' : 'default'}
            onClick={() => applyChip(chip.expression)}
          >
            {chip.label}
          </Button>
        ))}
      </div>
    </div>
  );
}
