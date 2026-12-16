import { useEffect, useState } from 'react';
import { App, Button, Input, Select } from 'antd';
import type { PacketQuery } from '../../../lib/filters';

interface Filters {
  protocols: string[];
  ip: string;
  port: string;
  q: string;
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
  const [protocols, setProtocols] = useState<string[]>(query.protocols);
  const [ip, setIp] = useState(query.ip);
  const [port, setPort] = useState(query.port);
  const [q, setQ] = useState(query.q);
  const appliedProtocols = query.protocols.join(',');

  useEffect(() => {
    setProtocols(query.protocols);
    setIp(query.ip);
    setPort(query.port);
    setQ(query.q);
  }, [appliedProtocols, query.ip, query.port, query.q]);

  const apply = () => {
    const portText = port.trim();
    if (portText !== '') {
      if (!/^\d+$/.test(portText) || Number(portText) > 65535) {
        message.error('端口必须是 0 到 65535 的整数');
        return;
      }
    }
    onApply({ protocols, ip: ip.trim(), port: portText, q: q.trim() });
  };

  return (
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
          onReset();
        }}
      >
        重置
      </Button>
    </div>
  );
}
