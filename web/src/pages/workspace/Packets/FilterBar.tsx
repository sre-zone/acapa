import { useEffect, useState } from 'react';
import { App, Button, Input, Select } from 'antd';
import { activeChipKey, PACKET_CHIPS } from '../../../lib/packetChips';
import type { PacketQuery } from '../../../lib/filters';
import { useI18n } from '../../../i18n';

interface Filters {
  protocols: string[];
  ip: string;
  port: string;
  q: string;
  filter: string;
}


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
  const { t } = useI18n();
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
        message.error(t('packets.portError'));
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
          size="small"
          placeholder={t('packets.filterPlaceholder')}
          value={filter}
          allowClear
          onChange={(e) => setFilter(e.target.value)}
          onPressEnter={apply}
        />
      </div>
      <div className="filter-bar">
        <Select
          size="small"
          mode="multiple"
          allowClear
          placeholder={t('packets.filter.protocols')}
          value={protocols}
          options={protocolOptions.map((name) => ({ label: name, value: name }))}
          onChange={(value: string[]) => setProtocols(value)}
          style={{ minWidth: 240 }}
          maxTagCount="responsive"
        />
        <Input
          size="small"
          placeholder={t('packets.filter.address')}
          value={ip}
          allowClear
          onChange={(e) => setIp(e.target.value)}
          onPressEnter={apply}
          style={{ width: 180 }}
        />
        <Input
          size="small"
          placeholder={t('packets.filter.port')}
          value={port}
          allowClear
          onChange={(e) => setPort(e.target.value)}
          onPressEnter={apply}
          style={{ width: 150 }}
        />
        <Input
          size="small"
          placeholder={t('packets.filter.keyword')}
          value={q}
          allowClear
          onChange={(e) => setQ(e.target.value)}
          onPressEnter={apply}
          style={{ width: 180 }}
        />
        <Button size="small" type="primary" onClick={apply}>
          {t('common.apply')}
        </Button>
        <Button
          size="small"
          onClick={() => {
            setProtocols([]);
            setIp('');
            setPort('');
            setQ('');
            setFilter('');
            onReset();
          }}
        >
          {t('common.reset')}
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
            {t(chip.labelKey)}
          </Button>
        ))}
      </div>
    </div>
  );
}
