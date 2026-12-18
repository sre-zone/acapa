import { useEffect, useRef, useState } from 'react';
import type { ChangeEvent } from 'react';
import { Alert, App, Button, Card, Empty, Input, Modal, Popconfirm, Select, Spin, Table, Tag } from 'antd';
import type { TableProps } from 'antd';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useOutletContext } from 'react-router';
import { errorMessage } from '../../../api/client';
import { isActiveStatus } from '../../../api/hooks';
import {
  clearIntelLibrary,
  getIntelReport,
  importIntelLibrary,
  setIntelVerdict,
  uploadIntelMMDB,
  type IntelKindFilter,
  type IntelLevelFilter,
  type IntelLibraryKind,
  type IntelImportMode,
  type IntelVerdictValue,
} from '../../../api/intel';
import type { Capture, IntelIndicator } from '../../../api/types';
import { formatCount } from '../../../lib/format';
import {
  indicatorGeoText,
  intelKindColor,
  intelKindLabel,
  intelKindOptions,
  intelLevelColor,
  intelLevelLabel,
  intelLevelOptions,
  intelVerdictColor,
  intelVerdictLabel,
  intelVerdictOptions,
} from '../../../lib/intel';
import { useI18n } from '../../../i18n';
import type { MessageKey } from '../../../i18n';

const IMPORT_TITLE_KEYS: Record<IntelLibraryKind, MessageKey> = {
  iocs: 'intel.import.title.iocs',
  allowlist: 'intel.import.title.allowlist',
  geoip: 'intel.import.title.geoip',
};

const IMPORT_PLACEHOLDER_KEYS: Record<IntelLibraryKind, MessageKey> = {
  iocs: 'intel.import.placeholder.iocs',
  allowlist: 'intel.import.placeholder.allowlist',
  geoip: 'intel.import.placeholder.geoip',
};

const CLEAR_LABEL_KEYS: Record<IntelLibraryKind, MessageKey> = {
  iocs: 'intel.clear.iocs',
  allowlist: 'intel.clear.allowlist',
  geoip: 'intel.clear.geoip',
};

export default function Intel() {
  const capture = useOutletContext<Capture>();
  const { t, lang } = useI18n();
  const { message } = App.useApp();
  const queryClient = useQueryClient();
  const [kind, setKind] = useState<IntelKindFilter>('all');
  const [level, setLevel] = useState<IntelLevelFilter>('all');
  const [q, setQ] = useState('');
  const [debouncedQ, setDebouncedQ] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(100);
  const [importKind, setImportKind] = useState<IntelLibraryKind | null>(null);
  const [importText, setImportText] = useState('');
  const [importMode, setImportMode] = useState<IntelImportMode>('append');
  const [submitting, setSubmitting] = useState(false);
  const [verdictTarget, setVerdictTarget] = useState<IntelIndicator | null>(null);
  const [verdictValue, setVerdictValue] = useState<IntelVerdictValue>('');
  const [verdictNote, setVerdictNote] = useState('');
  const [verdictSaving, setVerdictSaving] = useState(false);
  const [uploadingMMDB, setUploadingMMDB] = useState(false);
  const mmdbInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedQ(q.trim()), 250);
    return () => window.clearTimeout(timer);
  }, [q]);

  const query = useQuery({
    queryKey: ['intel', capture.id, kind, level, debouncedQ, page, pageSize],
    queryFn: () => getIntelReport(capture.id, { kind, level, q: debouncedQ, limit: pageSize, offset: (page - 1) * pageSize }),
    refetchInterval: isActiveStatus(capture.status) ? 1000 : false,
  });
  const data = query.data;

  const openImport = (which: IntelLibraryKind) => {
    setImportKind(which);
    setImportText('');
    setImportMode('append');
  };

  const submitImport = async () => {
    if (!importKind) return;
    setSubmitting(true);
    try {
      const res = await importIntelLibrary(importKind, { text: importText, mode: importMode });
      message.success(t('intel.import.success', { imported: res.imported, skipped: res.skipped, total: res.total }));
      setImportKind(null);
      await queryClient.invalidateQueries({ queryKey: ['intel', capture.id] });
      await queryClient.invalidateQueries({ queryKey: ['hosts', capture.id] });
    } catch (err) {
      message.error(`${t('intel.import.error')}: ${errorMessage(err)}`);
    } finally {
      setSubmitting(false);
    }
  };

  const handleMMDBFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    setUploadingMMDB(true);
    try {
      const res = await uploadIntelMMDB(file);
      message.success(t('intel.import.success', { imported: res.imported, skipped: res.skipped, total: res.total }));
      await queryClient.invalidateQueries({ queryKey: ['intel', capture.id] });
      await queryClient.invalidateQueries({ queryKey: ['hosts', capture.id] });
    } catch (err) {
      message.error(`${t('intel.import.error')}: ${errorMessage(err)}`);
    } finally {
      setUploadingMMDB(false);
    }
  };

  const openVerdict = (item: IntelIndicator) => {
    setVerdictTarget(item);
    setVerdictValue((item.verdict || '') as IntelVerdictValue);
    setVerdictNote(item.verdict_note || '');
  };

  const submitVerdict = async () => {
    if (!verdictTarget) return;
    setVerdictSaving(true);
    try {
      await setIntelVerdict(capture.id, {
        kind: verdictTarget.kind,
        value: verdictTarget.value,
        verdict: verdictValue,
        note: verdictNote,
      });
      message.success(t('intel.verdict.success'));
      setVerdictTarget(null);
      await queryClient.invalidateQueries({ queryKey: ['intel', capture.id] });
    } catch (err) {
      message.error(`${t('intel.verdict.error')}: ${errorMessage(err)}`);
    } finally {
      setVerdictSaving(false);
    }
  };

  const clearLibrary = async (which: IntelLibraryKind) => {
    try {
      await clearIntelLibrary(which);
      message.success(t('intel.clear.success'));
      await queryClient.invalidateQueries({ queryKey: ['intel', capture.id] });
      await queryClient.invalidateQueries({ queryKey: ['hosts', capture.id] });
    } catch (err) {
      message.error(`${t('intel.clear.error')}: ${errorMessage(err)}`);
    }
  };

  const columns: TableProps<IntelIndicator>['columns'] = [
    {
      title: t('intel.col.indicator'),
      key: 'value',
      width: 230,
      ellipsis: true,
      render: (_, item) => <span className="mono" title={item.value}>{item.value}</span>,
    },
    {
      title: t('intel.col.kind'),
      key: 'kind',
      width: 100,
      render: (_, item) => <Tag color={intelKindColor(item.kind)}>{intelKindLabel(item.kind, lang)}</Tag>,
    },
    {
      title: t('intel.col.level'),
      key: 'level',
      width: 100,
      render: (_, item) => <Tag color={intelLevelColor(item.level)}>{intelLevelLabel(item.level, lang)}</Tag>,
    },
    { title: t('intel.col.score'), key: 'score', width: 70, align: 'right', render: (_, item) => <span className="mono">{item.score}</span> },
    {
      title: t('intel.col.confidence'),
      key: 'confidence',
      width: 90,
      align: 'right',
      render: (_, item) => <span className="mono">{item.confidence}%</span>,
    },
    {
      title: t('intel.col.geo'),
      key: 'geo',
      width: 230,
      ellipsis: true,
      render: (_, item) => {
        const text = indicatorGeoText(item);
        return <span title={text}>{text}</span>;
      },
    },
    {
      title: t('intel.col.sources'),
      key: 'sources',
      width: 140,
      ellipsis: true,
      render: (_, item) => <span className="mono">{item.sources.join(', ') || '—'}</span>,
    },
    {
      title: t('intel.col.verdict'),
      key: 'verdict',
      width: 170,
      render: (_, item) => (
        <span style={{ display: 'inline-flex', gap: 4, alignItems: 'center' }}>
          {item.verdict ? <Tag color={intelVerdictColor(item.verdict)}>{intelVerdictLabel(item.verdict, lang)}</Tag> : null}
          <Button size="small" onClick={() => openVerdict(item)}>{t('intel.verdict.action')}</Button>
        </span>
      ),
    },
    {
      title: t('intel.col.signals'),
      key: 'signals',
      ellipsis: true,
      render: (_, item) => {
        const signals = [item.local_note, item.verdict_note, ...item.signals].filter(Boolean);
        return <span title={signals.join(', ')}>{signals.join(', ') || '—'}</span>;
      },
    },
    {
      title: t('intel.col.external'),
      key: 'external',
      width: 170,
      render: (_, item) => (
        <span>
          {item.external_urls.map((link, index) => (
            <span key={link.name}>
              {index > 0 && ' · '}
              <a href={link.url} target="_blank" rel="noreferrer">{link.name}</a>
            </span>
          ))}
        </span>
      ),
    },
  ];

  const staleErrorAlert = query.isError && data && (
    <Alert
      type="error"
      showIcon
      message={t('intel.loadError')}
      description={errorMessage(query.error)}
      style={{ marginBottom: 12 }}
    />
  );

  let body;
  if (query.isPending && !data) {
    body = <div style={{ textAlign: 'center', padding: 64 }}><Spin /></div>;
  } else if (query.isError && !data) {
    body = (
      <Alert
        type="error"
        showIcon
        message={t('intel.loadError')}
        description={errorMessage(query.error)}
        action={<Button size="small" onClick={() => query.refetch()}>{t('intel.refresh')}</Button>}
      />
    );
  } else if (!data) {
    body = <Empty description={t('intel.empty')} />;
  } else {
    body = (
      <>
        {staleErrorAlert}
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 12, alignItems: 'center' }}>
          <Select
            value={kind}
            options={intelKindOptions(lang)}
            onChange={(value) => { setKind(value as IntelKindFilter); setPage(1); }}
            style={{ width: 140 }}
            aria-label={t('intel.filter.kind')}
          />
          <Select
            value={level}
            options={intelLevelOptions(lang)}
            onChange={(value) => { setLevel(value as IntelLevelFilter); setPage(1); }}
            style={{ width: 140 }}
            aria-label={t('intel.filter.level')}
          />
          <Input
            allowClear
            value={q}
            onChange={(event) => { setQ(event.target.value); setPage(1); }}
            placeholder={t('intel.filter.search')}
            style={{ width: 280 }}
          />
          <Button onClick={() => query.refetch()} loading={query.isFetching}>{t('intel.refresh')}</Button>
          <span style={{ flex: 1 }} />
          <Button type="primary" onClick={() => openImport('iocs')}>{t('intel.import.iocs')}</Button>
          <Button onClick={() => openImport('allowlist')}>{t('intel.import.allowlist')}</Button>
          <Button onClick={() => openImport('geoip')}>{t('intel.import.geoip')}</Button>
          <Button loading={uploadingMMDB} onClick={() => mmdbInputRef.current?.click()}>{t('intel.import.mmdb')}</Button>
          <input
            ref={mmdbInputRef}
            type="file"
            accept=".mmdb,application/octet-stream"
            aria-label={t('intel.import.mmdb')}
            style={{ display: 'none' }}
            onChange={handleMMDBFile}
          />
          {(['iocs', 'allowlist', 'geoip'] as IntelLibraryKind[]).map((which) => (
            <Popconfirm
              key={which}
              title={t(CLEAR_LABEL_KEYS[which])}
              onConfirm={() => clearLibrary(which)}
            >
              <Button danger size="small">{t(CLEAR_LABEL_KEYS[which])}</Button>
            </Popconfirm>
          ))}
        </div>
        <div className="page-subtitle" style={{ marginBottom: 12 }}>
          {t('intel.libraries.iocs')}: {t('intel.libraries.count', { count: formatCount(data.libraries.iocs) })} · {t('intel.libraries.allowlist')}: {t('intel.libraries.count', { count: formatCount(data.libraries.allowlist) })} · {t('intel.libraries.geoip')}: {t('intel.libraries.count', { count: formatCount(data.libraries.geoip) })} · {t('intel.libraries.mmdb')}: {t('intel.libraries.mmdbCount', { count: formatCount(data.libraries.mmdb) })}
        </div>
        <div className="kpi-grid">
          <div className="kpi-card"><div className="kpi-label">{t('intel.kpi.total')}</div><div className="kpi-value mono">{formatCount(data.summary.total)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('intel.kpi.local')}</div><div className="kpi-value mono">{formatCount(data.summary.local_matches)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('intel.kpi.allowlisted')}</div><div className="kpi-value mono">{formatCount(data.summary.allowlisted)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('intel.kpi.internal')}</div><div className="kpi-value mono">{formatCount(data.summary.internal)}</div></div>
          <div className="kpi-card"><div className="kpi-label">{t('intel.kpi.public')}</div><div className="kpi-value mono">{formatCount(data.summary.public)}</div></div>
        </div>
        {data.total === 0 ? (
          <Empty description={t('intel.empty')} />
        ) : (
          <Table<IntelIndicator>
            rowKey={(item) => `${item.kind}-${item.value}`}
            size="small"
            className="packet-table"
            columns={columns}
            dataSource={data.items}
            loading={query.isFetching}
            pagination={{
              current: page,
              pageSize,
              total: query.data.total,
              showSizeChanger: true,
              pageSizeOptions: ['100', '200', '500'],
              showTotal: (total) => t('common.total', { total: formatCount(total) }),
              onChange: (nextPage, nextSize) => {
                if (nextSize !== pageSize) {
                  setPage(1);
                  setPageSize(nextSize);
                } else {
                  setPage(nextPage);
                }
              },
            }}
            scroll={{ x: 1550 }}
          />
        )}
      </>
    );
  }

  return (
    <>
      <Card title={t('intel.title')} extra={<span className="page-subtitle">{t('intel.subtitle')}</span>}>
        {body}
      </Card>
      <Modal
        open={importKind !== null}
        title={importKind ? t(IMPORT_TITLE_KEYS[importKind]) : ''}
        onCancel={() => setImportKind(null)}
        onOk={submitImport}
        confirmLoading={submitting}
        okText={t('intel.import.submit')}
        cancelText={t('intel.import.cancel')}
        width={640}
      >
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 8 }}>
          <span>{t('intel.import.mode')}</span>
          <Select
            value={importMode}
            onChange={(value) => setImportMode(value as IntelImportMode)}
            options={[
              { value: 'append', label: t('intel.import.mode.append') },
              { value: 'replace', label: t('intel.import.mode.replace') },
            ]}
            style={{ width: 140 }}
            aria-label={t('intel.import.mode')}
          />
        </div>
        <Input.TextArea
          value={importText}
          onChange={(event) => setImportText(event.target.value)}
          rows={10}
          placeholder={importKind ? t(IMPORT_PLACEHOLDER_KEYS[importKind]) : ''}
          aria-label={importKind ? t(IMPORT_TITLE_KEYS[importKind]) : ''}
        />
      </Modal>
      <Modal
        open={verdictTarget !== null}
        title={t('intel.verdict.title')}
        onCancel={() => setVerdictTarget(null)}
        onOk={submitVerdict}
        confirmLoading={verdictSaving}
        okText={t('intel.verdict.save')}
        cancelText={t('intel.verdict.cancel')}
      >
        {verdictTarget && (
          <div className="page-subtitle mono" style={{ marginBottom: 8 }}>
            {verdictTarget.kind} · {verdictTarget.value}
          </div>
        )}
        <Select
          value={verdictValue}
          onChange={(value) => setVerdictValue(value as IntelVerdictValue)}
          options={intelVerdictOptions(lang)}
          style={{ width: 180 }}
          aria-label={t('intel.verdict.title')}
        />
        <Input.TextArea
          value={verdictNote}
          onChange={(event) => setVerdictNote(event.target.value)}
          rows={3}
          maxLength={2000}
          placeholder={t('intel.verdict.note')}
          style={{ marginTop: 8 }}
        />
      </Modal>
    </>
  );
}
