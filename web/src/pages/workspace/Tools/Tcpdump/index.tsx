import { useMemo, useState } from 'react';
import { App, Button, Card, Checkbox, Input, Select } from 'antd';
import { useI18n } from '../../../../i18n';
import {
  DEFAULT_TCPDUMP_OPTIONS,
  TCPDUMP_PROTOCOLS,
  buildTcpdumpCommand,
  parseTcpdumpPort,
} from '../../../../lib/tcpdump';
import type {
  TcpdumpDirection,
  TcpdumpOperator,
  TcpdumpOptions,
  TcpdumpPayload,
  TcpdumpResolution,
  TcpdumpVerbose,
} from '../../../../lib/tcpdump';

const PROTOCOL_LABELS: Record<(typeof TCPDUMP_PROTOCOLS)[number], string> = {
  tcp: 'TCP',
  udp: 'UDP',
  icmp: 'ICMP',
  icmp6: 'ICMPv6',
  arp: 'ARP',
  ip: 'IP',
  ip6: 'IPv6',
  sctp: 'SCTP',
};

export default function TcpdumpGenerator() {
  const { t } = useI18n();
  const { message } = App.useApp();
  const [options, setOptions] = useState<TcpdumpOptions>(DEFAULT_TCPDUMP_OPTIONS);
  const command = useMemo(() => buildTcpdumpCommand(options), [options]);
  const portInvalid = !parseTcpdumpPort(options.port).valid;

  const update = <K extends keyof TcpdumpOptions>(key: K, value: TcpdumpOptions[K]) => {
    setOptions((prev) => ({ ...prev, [key]: value }));
  };

  const copyCommand = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(command);
      } else {
        const textarea = document.createElement('textarea');
        textarea.value = command;
        document.body.appendChild(textarea);
        textarea.select();
        document.execCommand('copy');
        textarea.remove();
      }
      message.success(t('tools.tcpdump.copied'));
    } catch {
      message.error(t('tools.tcpdump.copyFailed'));
    }
  };

  const resolutionOptions: Array<{ value: TcpdumpResolution; label: string }> = [
    { value: 'default', label: t('tools.tcpdump.resolution.default') },
    { value: 'n', label: t('tools.tcpdump.resolution.n') },
    { value: 'nn', label: t('tools.tcpdump.resolution.nn') },
  ];
  const verboseOptions: Array<{ value: TcpdumpVerbose; label: string }> = [
    { value: '', label: t('tools.tcpdump.verbose.none') },
    { value: 'v', label: '-v' },
    { value: 'vv', label: '-vv' },
    { value: 'vvv', label: '-vvv' },
  ];
  const payloadOptions: Array<{ value: TcpdumpPayload; label: string }> = [
    { value: 'none', label: t('tools.tcpdump.payload.none') },
    { value: 'X', label: t('tools.tcpdump.payload.X') },
    { value: 'A', label: t('tools.tcpdump.payload.A') },
  ];
  const directionOptions: Array<{ value: TcpdumpDirection; label: string }> = [
    { value: '', label: t('tools.tcpdump.direction.any') },
    { value: 'src', label: t('tools.tcpdump.direction.src') },
    { value: 'dst', label: t('tools.tcpdump.direction.dst') },
  ];
  const operatorOptions: Array<{ value: TcpdumpOperator; label: string }> = [
    { value: 'and', label: t('tools.tcpdump.operator.and') },
    { value: 'or', label: t('tools.tcpdump.operator.or') },
  ];

  return (
    <div className="tool-page">
      <Card
        size="small"
        title={t('tools.tcpdump.title')}
        style={{ marginBottom: 12 }}
        extra={
          <span style={{ display: 'inline-flex', flexWrap: 'wrap', gap: 8 }}>
            <Button size="small" onClick={() => setOptions(DEFAULT_TCPDUMP_OPTIONS)}>
              {t('tools.tcpdump.reset')}
            </Button>
            <Button size="small" type="primary" onClick={copyCommand}>
              {t('tools.tcpdump.copy')}
            </Button>
          </span>
        }
      >
        <p className="page-subtitle" style={{ margin: '0 0 10px' }}>
          {t('tools.tcpdump.subtitle')}
        </p>
        <pre className="tcpdump-command" aria-label={t('tools.tcpdump.outputTitle')}>
          {command}
        </pre>
        <div className="page-subtitle" style={{ marginTop: 8 }}>
          {t('tools.tcpdump.commandHint')}
        </div>
      </Card>

      <div className="tool-cards">
        <Card size="small" title={t('tools.tcpdump.captureCard')}>
          <div className="tool-form-grid">
            <div className="form-field">
              <label className="field-label" htmlFor="tcpdump-interface">
                {t('tools.tcpdump.interface')}
              </label>
              <Input
                id="tcpdump-interface"
                value={options.interfaceName}
                placeholder={t('tools.tcpdump.interfacePlaceholder')}
                onChange={(event) => update('interfaceName', event.target.value)}
              />
            </div>
            <div className="form-field">
              <label className="field-label" htmlFor="tcpdump-resolution">
                {t('tools.tcpdump.resolution')}
              </label>
              <Select
                id="tcpdump-resolution"
                aria-label={t('tools.tcpdump.resolution')}
                value={options.resolution}
                options={resolutionOptions}
                onChange={(value) => update('resolution', value)}
              />
            </div>
            <div className="form-field">
              <label className="field-label" htmlFor="tcpdump-verbose">
                {t('tools.tcpdump.verbose')}
              </label>
              <Select
                id="tcpdump-verbose"
                aria-label={t('tools.tcpdump.verbose')}
                value={options.verbose}
                options={verboseOptions}
                onChange={(value) => update('verbose', value)}
              />
            </div>
            <div className="form-field">
              <label className="field-label" htmlFor="tcpdump-payload">
                {t('tools.tcpdump.payload')}
              </label>
              <Select
                id="tcpdump-payload"
                aria-label={t('tools.tcpdump.payload')}
                value={options.payload}
                options={payloadOptions}
                onChange={(value) => update('payload', value)}
              />
            </div>
            <div className="form-field">
              <label className="field-label" htmlFor="tcpdump-snaplen">
                {t('tools.tcpdump.snaplen')}
              </label>
              <Input
                id="tcpdump-snaplen"
                inputMode="numeric"
                value={options.snaplen}
                placeholder={t('tools.tcpdump.snaplenPlaceholder')}
                onChange={(event) => update('snaplen', event.target.value.replace(/\D/g, ''))}
              />
            </div>
            <div className="form-field">
              <label className="field-label" htmlFor="tcpdump-count">
                {t('tools.tcpdump.count')}
              </label>
              <Input
                id="tcpdump-count"
                inputMode="numeric"
                value={options.count}
                placeholder={t('tools.tcpdump.countPlaceholder')}
                onChange={(event) => update('count', event.target.value.replace(/\D/g, ''))}
              />
            </div>
            <div className="form-field form-field-wide">
              <label className="field-label" htmlFor="tcpdump-write">
                {t('tools.tcpdump.writeFile')}
              </label>
              <Input
                id="tcpdump-write"
                value={options.writeFile}
                placeholder={t('tools.tcpdump.writePlaceholder')}
                onChange={(event) => update('writeFile', event.target.value)}
              />
            </div>
            <div className="checkbox-row form-field-wide">
              <Checkbox
                checked={options.timestamp}
                onChange={(event) => update('timestamp', event.target.checked)}
              >
                {t('tools.tcpdump.timestamp')}
              </Checkbox>
              <Checkbox
                checked={options.noPromiscuous}
                onChange={(event) => update('noPromiscuous', event.target.checked)}
              >
                {t('tools.tcpdump.noPromiscuous')}
              </Checkbox>
            </div>
          </div>
        </Card>

        <Card size="small" title={t('tools.tcpdump.filterCard')}>
          <p className="page-subtitle" style={{ margin: '0 0 10px' }}>
            {t('tools.tcpdump.filterHint')}
          </p>
          <div className="tool-form-grid">
            <div className="form-field">
              <label className="field-label" htmlFor="tcpdump-protocol">
                {t('tools.tcpdump.protocol')}
              </label>
              <Select
                id="tcpdump-protocol"
                aria-label={t('tools.tcpdump.protocol')}
                value={options.protocol}
                options={[
                  { value: '', label: t('tools.tcpdump.protocol.any') },
                  ...TCPDUMP_PROTOCOLS.map((value) => ({ value, label: PROTOCOL_LABELS[value] })),
                ]}
                onChange={(value) => update('protocol', value)}
              />
            </div>
            <div className="form-field">
              <label className="field-label" htmlFor="tcpdump-operator">
                {t('tools.tcpdump.operator')}
              </label>
              <Select
                id="tcpdump-operator"
                aria-label={t('tools.tcpdump.operator')}
                value={options.operator}
                options={operatorOptions}
                onChange={(value) => update('operator', value)}
              />
            </div>
            <div className="form-field form-field-wide">
              <label className="field-label" htmlFor="tcpdump-host">
                {t('tools.tcpdump.host')}
              </label>
              <div className="filter-pair">
                <Input
                  id="tcpdump-host"
                  value={options.host}
                  placeholder={t('tools.tcpdump.hostPlaceholder')}
                  onChange={(event) => update('host', event.target.value)}
                />
                <Select
                  aria-label={t('tools.tcpdump.hostDirection')}
                  value={options.hostDirection}
                  options={directionOptions}
                  onChange={(value) => update('hostDirection', value)}
                />
              </div>
              <div className="field-hint">{t('tools.tcpdump.hostHint')}</div>
            </div>
            <div className="form-field form-field-wide">
              <label className="field-label" htmlFor="tcpdump-port">
                {t('tools.tcpdump.port')}
              </label>
              <div className="filter-pair">
                <Input
                  id="tcpdump-port"
                  status={portInvalid ? 'error' : undefined}
                  value={options.port}
                  placeholder={t('tools.tcpdump.portPlaceholder')}
                  onChange={(event) => update('port', event.target.value)}
                />
                <Select
                  aria-label={t('tools.tcpdump.portDirection')}
                  value={options.portDirection}
                  options={directionOptions}
                  onChange={(value) => update('portDirection', value)}
                />
              </div>
              {portInvalid && <div className="field-error">{t('tools.tcpdump.portInvalid')}</div>}
            </div>
            <div className="form-field form-field-wide">
              <label className="field-label" htmlFor="tcpdump-custom">
                {t('tools.tcpdump.customFilter')}
              </label>
              <Input.TextArea
                id="tcpdump-custom"
                autoSize={{ minRows: 2, maxRows: 4 }}
                value={options.customFilter}
                placeholder={t('tools.tcpdump.customPlaceholder')}
                onChange={(event) => update('customFilter', event.target.value)}
              />
              <div className="field-hint">{t('tools.tcpdump.customHint')}</div>
            </div>
          </div>
        </Card>
      </div>
    </div>
  );
}
