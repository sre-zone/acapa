import { useMemo, useState } from 'react';
import { App, Button, Card, Checkbox, Input, Select } from 'antd';
import { useI18n } from '../../../../i18n';
import type { MessageKey } from '../../../../i18n';
import {
  DEFAULT_TCPDUMP_OPTIONS,
  TCPDUMP_PROTOCOLS,
  TCPDUMP_TCP_FLAGS,
  buildTcpdumpCommand,
  parseTcpdumpLength,
  parseTcpdumpMac,
  parseTcpdumpPorts,
  parseTcpdumpVlan,
} from '../../../../lib/tcpdump';
import type {
  TcpdumpDirection,
  TcpdumpOperator,
  TcpdumpOptions,
  TcpdumpPayload,
  TcpdumpResolution,
  TcpdumpRotationMode,
  TcpdumpTcpFlag,
  TcpdumpTimestampFormat,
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

const GUIDE_EXAMPLES: Array<{ labelKey: MessageKey; command: string }> = [
  { labelKey: 'tools.tcpdump.guide.example.web', command: "tcpdump -i any -nn 'tcp and (port 80 or port 443)'" },
  { labelKey: 'tools.tcpdump.guide.example.dns', command: "tcpdump -i any -nn 'udp port 53'" },
  {
    labelKey: 'tools.tcpdump.guide.example.syn',
    command: "tcpdump -i any -nn 'tcp[tcpflags] & tcp-syn != 0'",
  },
  { labelKey: 'tools.tcpdump.guide.example.save', command: 'tcpdump -i any -nn -s 0 -w capture.pcap' },
  { labelKey: 'tools.tcpdump.guide.example.read', command: "tcpdump -r capture.pcap -nn 'tcp port 443'" },
];

const GUIDE_PARAMS: Array<{ flag: string; nameKey: MessageKey; descKey: MessageKey }> = [
  { flag: '-i <interface>', nameKey: 'tools.tcpdump.interface', descKey: 'tools.tcpdump.guide.param.interface' },
  { flag: '-r <file>', nameKey: 'tools.tcpdump.readFile', descKey: 'tools.tcpdump.guide.param.readFile' },
  { flag: '-n / -nn', nameKey: 'tools.tcpdump.resolution', descKey: 'tools.tcpdump.guide.param.resolution' },
  { flag: '-v / -vv / -vvv', nameKey: 'tools.tcpdump.verbose', descKey: 'tools.tcpdump.guide.param.verbose' },
  {
    flag: '-t / -tt / -ttt / -tttt / -ttttt',
    nameKey: 'tools.tcpdump.timestamp',
    descKey: 'tools.tcpdump.guide.param.timestamp',
  },
  {
    flag: '--time-stamp-precision=nano',
    nameKey: 'tools.tcpdump.nanoTimestamp',
    descKey: 'tools.tcpdump.guide.param.nanoTimestamp',
  },
  {
    flag: '-e',
    nameKey: 'tools.tcpdump.showLinkHeader',
    descKey: 'tools.tcpdump.guide.param.showLinkHeader',
  },
  { flag: '-q', nameKey: 'tools.tcpdump.quickOutput', descKey: 'tools.tcpdump.guide.param.quickOutput' },
  { flag: '-S', nameKey: 'tools.tcpdump.absoluteSeq', descKey: 'tools.tcpdump.guide.param.absoluteSeq' },
  { flag: '-K', nameKey: 'tools.tcpdump.noChecksum', descKey: 'tools.tcpdump.guide.param.noChecksum' },
  {
    flag: '-U',
    nameKey: 'tools.tcpdump.packetBuffered',
    descKey: 'tools.tcpdump.guide.param.packetBuffered',
  },
  { flag: '-p', nameKey: 'tools.tcpdump.noPromiscuous', descKey: 'tools.tcpdump.guide.param.noPromiscuous' },
  { flag: '-X / -A', nameKey: 'tools.tcpdump.payload', descKey: 'tools.tcpdump.guide.param.payload' },
  { flag: '-s <snaplen>', nameKey: 'tools.tcpdump.snaplen', descKey: 'tools.tcpdump.guide.param.snaplen' },
  { flag: '-c <count>', nameKey: 'tools.tcpdump.count', descKey: 'tools.tcpdump.guide.param.count' },
  { flag: '-B <KiB>', nameKey: 'tools.tcpdump.bufferSize', descKey: 'tools.tcpdump.guide.param.bufferSize' },
  { flag: '-Z <user>', nameKey: 'tools.tcpdump.dropUser', descKey: 'tools.tcpdump.guide.param.dropUser' },
  { flag: '-w <file>', nameKey: 'tools.tcpdump.writeFile', descKey: 'tools.tcpdump.guide.param.writeFile' },
  { flag: '-C <MB> / -G <sec> / -W <count>', nameKey: 'tools.tcpdump.rotation', descKey: 'tools.tcpdump.guide.param.rotation' },
  { flag: 'vlan <id>', nameKey: 'tools.tcpdump.vlan', descKey: 'tools.tcpdump.guide.param.vlan' },
  { flag: 'tcp / udp / icmp / ip / ip6 / arp', nameKey: 'tools.tcpdump.protocol', descKey: 'tools.tcpdump.guide.param.protocol' },
  { flag: 'ether host / src / dst <MAC>', nameKey: 'tools.tcpdump.mac', descKey: 'tools.tcpdump.guide.param.mac' },
  { flag: 'host / net + src / dst', nameKey: 'tools.tcpdump.host', descKey: 'tools.tcpdump.guide.param.host' },
  { flag: 'port / portrange + src / dst', nameKey: 'tools.tcpdump.port', descKey: 'tools.tcpdump.guide.param.port' },
  { flag: 'not host / net + src / dst', nameKey: 'tools.tcpdump.excludeHost', descKey: 'tools.tcpdump.guide.param.excludeHost' },
  { flag: 'not port / portrange + src / dst', nameKey: 'tools.tcpdump.excludePort', descKey: 'tools.tcpdump.guide.param.excludePort' },
  { flag: 'tcp[tcpflags] & tcp-<flag>', nameKey: 'tools.tcpdump.tcpFlags', descKey: 'tools.tcpdump.guide.param.tcpFlags' },
  { flag: 'len >= N / len <= M', nameKey: 'tools.tcpdump.packetLength', descKey: 'tools.tcpdump.guide.param.packetLength' },
  { flag: 'and / or', nameKey: 'tools.tcpdump.operator', descKey: 'tools.tcpdump.guide.param.operator' },
  { flag: 'BPF expression', nameKey: 'tools.tcpdump.customFilter', descKey: 'tools.tcpdump.guide.param.customFilter' },
];

export default function TcpdumpGenerator() {
  const { t } = useI18n();
  const { message } = App.useApp();
  const [options, setOptions] = useState<TcpdumpOptions>(DEFAULT_TCPDUMP_OPTIONS);
  const command = useMemo(() => buildTcpdumpCommand(options), [options]);
  const portInvalid = !parseTcpdumpPorts(options.port).valid;
  const excludePortInvalid = !parseTcpdumpPorts(options.excludePort).valid;
  const macInvalid = !parseTcpdumpMac(options.macAddress).valid;
  const lengthInvalid = !parseTcpdumpLength(options.minLength, options.maxLength).valid;
  const vlanInvalid = !parseTcpdumpVlan(options.vlanId).valid;
  const readingFile = options.readFile.trim() !== '';
  const rotationError: MessageKey | null = useMemo(() => {
    if (!options.rotationMode) return null;
    if (!options.writeFile.trim()) return 'tools.tcpdump.rotationNeedWrite';
    if (!(Number(options.rotationValue) > 0)) return 'tools.tcpdump.rotationNeedValue';
    if (options.rotationFiles.trim() && !(Number(options.rotationFiles) > 0)) {
      return 'tools.tcpdump.rotationFilesInvalid';
    }
    return null;
  }, [options.rotationMode, options.rotationValue, options.rotationFiles, options.writeFile]);

  const update = <K extends keyof TcpdumpOptions>(key: K, value: TcpdumpOptions[K]) => {
    setOptions((prev) => ({ ...prev, [key]: value }));
  };

  const updateRotationMode = (value: TcpdumpRotationMode) => {
    setOptions((prev) => ({
      ...prev,
      rotationMode: value,
      rotationValue: value ? prev.rotationValue : '',
      rotationFiles: value ? prev.rotationFiles : '',
    }));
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
  const timestampOptions: Array<{ value: TcpdumpTimestampFormat; label: string }> = [
    { value: '', label: t('tools.tcpdump.timestamp.default') },
    { value: 't', label: t('tools.tcpdump.timestamp.t') },
    { value: 'tt', label: t('tools.tcpdump.timestamp.tt') },
    { value: 'ttt', label: t('tools.tcpdump.timestamp.ttt') },
    { value: 'tttt', label: t('tools.tcpdump.timestamp.tttt') },
    { value: 'ttttt', label: t('tools.tcpdump.timestamp.ttttt') },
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
  const rotationOptions: Array<{ value: TcpdumpRotationMode; label: string }> = [
    { value: '', label: t('tools.tcpdump.rotation.none') },
    { value: 'C', label: t('tools.tcpdump.rotation.C') },
    { value: 'G', label: t('tools.tcpdump.rotation.G') },
  ];
  const tcpFlagOptions: Array<{ value: TcpdumpTcpFlag; label: string }> = TCPDUMP_TCP_FLAGS.map((flag) => ({
    value: flag,
    label: flag.toUpperCase(),
  }));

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
                disabled={readingFile}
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
              <label className="field-label" htmlFor="tcpdump-timestamp">
                {t('tools.tcpdump.timestamp')}
              </label>
              <Select
                id="tcpdump-timestamp"
                aria-label={t('tools.tcpdump.timestamp')}
                value={options.timestampFormat}
                options={timestampOptions}
                onChange={(value) => update('timestampFormat', value)}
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
            <div className="form-field">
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
                checked={options.showLinkHeader}
                onChange={(event) => update('showLinkHeader', event.target.checked)}
              >
                {t('tools.tcpdump.showLinkHeader')}
              </Checkbox>
              <Checkbox
                checked={options.quickOutput}
                onChange={(event) => update('quickOutput', event.target.checked)}
              >
                {t('tools.tcpdump.quickOutput')}
              </Checkbox>
              <Checkbox
                checked={options.absoluteSeq}
                onChange={(event) => update('absoluteSeq', event.target.checked)}
              >
                {t('tools.tcpdump.absoluteSeq')}
              </Checkbox>
              <Checkbox
                checked={options.noChecksum}
                onChange={(event) => update('noChecksum', event.target.checked)}
              >
                {t('tools.tcpdump.noChecksum')}
              </Checkbox>
              <Checkbox
                checked={options.packetBuffered}
                onChange={(event) => update('packetBuffered', event.target.checked)}
              >
                {t('tools.tcpdump.packetBuffered')}
              </Checkbox>
              <Checkbox
                disabled={readingFile}
                checked={options.noPromiscuous}
                onChange={(event) => update('noPromiscuous', event.target.checked)}
              >
                {t('tools.tcpdump.noPromiscuous')}
              </Checkbox>
              <Checkbox
                checked={options.nanoTimestamp}
                onChange={(event) => update('nanoTimestamp', event.target.checked)}
              >
                {t('tools.tcpdump.nanoTimestamp')}
              </Checkbox>
            </div>
            <details className="advanced-options form-field-wide">
              <summary>{t('tools.tcpdump.advanced')}</summary>
              <div className="tool-form-grid">
                <div className="form-field form-field-wide">
                  <label className="field-label" htmlFor="tcpdump-read">
                    {t('tools.tcpdump.readFile')}
                  </label>
                  <Input
                    id="tcpdump-read"
                    value={options.readFile}
                    placeholder={t('tools.tcpdump.writePlaceholder')}
                    onChange={(event) => update('readFile', event.target.value)}
                  />
                  <div className="field-hint">{t('tools.tcpdump.readHint')}</div>
                </div>
                <div className="form-field">
                  <label className="field-label" htmlFor="tcpdump-buffer">
                    {t('tools.tcpdump.bufferSize')}
                  </label>
                  <Input
                    id="tcpdump-buffer"
                    disabled={readingFile}
                    inputMode="numeric"
                    value={options.bufferSize}
                    placeholder={t('tools.tcpdump.bufferPlaceholder')}
                    onChange={(event) => update('bufferSize', event.target.value.replace(/\D/g, ''))}
                  />
                </div>
                <div className="form-field">
                  <label className="field-label" htmlFor="tcpdump-drop-user">
                    {t('tools.tcpdump.dropUser')}
                  </label>
                  <Input
                    id="tcpdump-drop-user"
                    disabled={readingFile}
                    value={options.dropUser}
                    placeholder={t('tools.tcpdump.dropUserPlaceholder')}
                    onChange={(event) => update('dropUser', event.target.value)}
                  />
                </div>
                <div className="form-field form-field-wide">
                  <div className="rotation-grid">
                    <div className="form-field">
                      <label className="field-label" htmlFor="tcpdump-rotation">
                        {t('tools.tcpdump.rotation')}
                      </label>
                      <Select
                        id="tcpdump-rotation"
                        aria-label={t('tools.tcpdump.rotation')}
                        value={options.rotationMode}
                        options={rotationOptions}
                        onChange={updateRotationMode}
                      />
                    </div>
                    <div className="form-field">
                      <label className="field-label" htmlFor="tcpdump-rotation-value">
                        {t('tools.tcpdump.rotationValue')}
                      </label>
                      <Input
                        id="tcpdump-rotation-value"
                        disabled={!options.rotationMode}
                        inputMode="numeric"
                        value={options.rotationValue}
                        placeholder={t('tools.tcpdump.rotationValuePlaceholder')}
                        onChange={(event) => update('rotationValue', event.target.value.replace(/\D/g, ''))}
                      />
                    </div>
                    <div className="form-field">
                      <label className="field-label" htmlFor="tcpdump-rotation-files">
                        {t('tools.tcpdump.rotationFiles')}
                      </label>
                      <Input
                        id="tcpdump-rotation-files"
                        disabled={!options.rotationMode}
                        inputMode="numeric"
                        value={options.rotationFiles}
                        placeholder={t('tools.tcpdump.rotationFilesPlaceholder')}
                        onChange={(event) => update('rotationFiles', event.target.value.replace(/\D/g, ''))}
                      />
                    </div>
                  </div>
                  <div className="field-hint">{t('tools.tcpdump.rotationHint')}</div>
                  {rotationError && <div className="field-error">{t(rotationError)}</div>}
                </div>
              </div>
            </details>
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
            <details className="advanced-options form-field-wide">
              <summary>{t('tools.tcpdump.filterAdvanced')}</summary>
              <div className="tool-form-grid">
                <div className="form-field form-field-wide">
                  <label className="field-label" htmlFor="tcpdump-mac">
                    {t('tools.tcpdump.mac')}
                  </label>
                  <div className="filter-pair">
                    <Input
                      id="tcpdump-mac"
                      status={macInvalid ? 'error' : undefined}
                      value={options.macAddress}
                      placeholder={t('tools.tcpdump.macPlaceholder')}
                      onChange={(event) => update('macAddress', event.target.value)}
                    />
                    <Select
                      aria-label={t('tools.tcpdump.macDirection')}
                      value={options.macDirection}
                      options={directionOptions}
                      onChange={(value) => update('macDirection', value)}
                    />
                  </div>
                  <div className="field-hint">{t('tools.tcpdump.macHint')}</div>
                  {macInvalid && <div className="field-error">{t('tools.tcpdump.macInvalid')}</div>}
                </div>
                <div className="form-field form-field-wide">
                  <label className="field-label" htmlFor="tcpdump-exclude-host">
                    {t('tools.tcpdump.excludeHost')}
                  </label>
                  <div className="filter-pair">
                    <Input
                      id="tcpdump-exclude-host"
                      value={options.excludeHost}
                      placeholder={t('tools.tcpdump.excludeHostPlaceholder')}
                      onChange={(event) => update('excludeHost', event.target.value)}
                    />
                    <Select
                      aria-label={t('tools.tcpdump.excludeHostDirection')}
                      value={options.excludeHostDirection}
                      options={directionOptions}
                      onChange={(value) => update('excludeHostDirection', value)}
                    />
                  </div>
                </div>
                <div className="form-field form-field-wide">
                  <label className="field-label" htmlFor="tcpdump-exclude-port">
                    {t('tools.tcpdump.excludePort')}
                  </label>
                  <div className="filter-pair">
                    <Input
                      id="tcpdump-exclude-port"
                      status={excludePortInvalid ? 'error' : undefined}
                      value={options.excludePort}
                      placeholder={t('tools.tcpdump.excludePortPlaceholder')}
                      onChange={(event) => update('excludePort', event.target.value)}
                    />
                    <Select
                      aria-label={t('tools.tcpdump.excludePortDirection')}
                      value={options.excludePortDirection}
                      options={directionOptions}
                      onChange={(value) => update('excludePortDirection', value)}
                    />
                  </div>
                  {excludePortInvalid && <div className="field-error">{t('tools.tcpdump.portInvalid')}</div>}
                  <div className="field-hint">{t('tools.tcpdump.excludeHint')}</div>
                </div>
                <div className="form-field">
                  <label className="field-label" htmlFor="tcpdump-tcp-flags-match">
                    {t('tools.tcpdump.tcpFlagsMatch')}
                  </label>
                  <Select
                    id="tcpdump-tcp-flags-match"
                    mode="multiple"
                    allowClear
                    aria-label={t('tools.tcpdump.tcpFlagsMatch')}
                    value={options.tcpFlagsMatch}
                    options={tcpFlagOptions}
                    placeholder={t('tools.tcpdump.tcpFlagsPlaceholder')}
                    onChange={(value) => update('tcpFlagsMatch', value as TcpdumpTcpFlag[])}
                  />
                </div>
                <div className="form-field">
                  <label className="field-label" htmlFor="tcpdump-tcp-flags-exclude">
                    {t('tools.tcpdump.tcpFlagsExclude')}
                  </label>
                  <Select
                    id="tcpdump-tcp-flags-exclude"
                    mode="multiple"
                    allowClear
                    aria-label={t('tools.tcpdump.tcpFlagsExclude')}
                    value={options.tcpFlagsExclude}
                    options={tcpFlagOptions}
                    placeholder={t('tools.tcpdump.tcpFlagsPlaceholder')}
                    onChange={(value) => update('tcpFlagsExclude', value as TcpdumpTcpFlag[])}
                  />
                </div>
                <div className="form-field form-field-wide">
                  <div className="field-hint">{t('tools.tcpdump.tcpFlagsHint')}</div>
                </div>
                <div className="form-field">
                  <label className="field-label" htmlFor="tcpdump-min-length">
                    {t('tools.tcpdump.minLength')}
                  </label>
                  <Input
                    id="tcpdump-min-length"
                    inputMode="numeric"
                    value={options.minLength}
                    placeholder={t('tools.tcpdump.lengthPlaceholder')}
                    onChange={(event) => update('minLength', event.target.value.replace(/\D/g, ''))}
                  />
                </div>
                <div className="form-field">
                  <label className="field-label" htmlFor="tcpdump-max-length">
                    {t('tools.tcpdump.maxLength')}
                  </label>
                  <Input
                    id="tcpdump-max-length"
                    inputMode="numeric"
                    value={options.maxLength}
                    placeholder={t('tools.tcpdump.lengthPlaceholder')}
                    onChange={(event) => update('maxLength', event.target.value.replace(/\D/g, ''))}
                  />
                </div>
                {lengthInvalid && (
                  <div className="form-field form-field-wide">
                    <div className="field-error">{t('tools.tcpdump.lengthInvalid')}</div>
                  </div>
                )}
                <div className="form-field form-field-wide">
                  <label className="field-label" htmlFor="tcpdump-vlan">
                    {t('tools.tcpdump.vlan')}
                  </label>
                  <Input
                    id="tcpdump-vlan"
                    status={vlanInvalid ? 'error' : undefined}
                    inputMode="numeric"
                    value={options.vlanId}
                    placeholder={t('tools.tcpdump.vlanPlaceholder')}
                    onChange={(event) => update('vlanId', event.target.value.replace(/\D/g, ''))}
                  />
                  <div className="field-hint">{t('tools.tcpdump.vlanHint')}</div>
                  {vlanInvalid && <div className="field-error">{t('tools.tcpdump.vlanInvalid')}</div>}
                </div>
              </div>
            </details>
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

      <Card size="small" title={t('tools.tcpdump.guideTitle')} className="tcpdump-guide">
        <div className="tcpdump-guide-intro">
          <section>
            <h4>{t('tools.tcpdump.guide.basicsTitle')}</h4>
            <p>{t('tools.tcpdump.guide.basicsBody')}</p>
            <p>{t('tools.tcpdump.guide.permissions')}</p>
          </section>
          <section>
            <h4>{t('tools.tcpdump.guide.captureTitle')}</h4>
            <p>{t('tools.tcpdump.guide.captureBody')}</p>
          </section>
          <section>
            <h4>{t('tools.tcpdump.guide.filterTitle')}</h4>
            <p>{t('tools.tcpdump.guide.filterBody')}</p>
          </section>
        </div>

        <div className="tcpdump-examples">
          <h4>{t('tools.tcpdump.guide.examplesTitle')}</h4>
          <div className="tcpdump-example-grid">
            {GUIDE_EXAMPLES.map((example) => (
              <div className="tcpdump-example" key={example.labelKey}>
                <div className="tcpdump-example-label">{t(example.labelKey)}</div>
                <code>{example.command}</code>
              </div>
            ))}
          </div>
        </div>

        <h4 className="tcpdump-params-title">{t('tools.tcpdump.guide.paramsTitle')}</h4>
        <div className="tcpdump-param-table">
          <div className="tcpdump-param-row header">
            <span>{t('tools.tcpdump.guide.col.flag')}</span>
            <span>{t('tools.tcpdump.guide.col.name')}</span>
            <span>{t('tools.tcpdump.guide.col.desc')}</span>
          </div>
          {GUIDE_PARAMS.map((param) => (
            <div className="tcpdump-param-row" key={param.flag}>
              <code>{param.flag}</code>
              <span className="tcpdump-param-name">{t(param.nameKey)}</span>
              <span className="tcpdump-param-desc">{t(param.descKey)}</span>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
