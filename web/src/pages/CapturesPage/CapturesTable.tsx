import { useQueryClient } from '@tanstack/react-query';
import { App, Button, Popconfirm, Progress, Table, Tag, Tooltip } from 'antd';
import type { TableProps } from 'antd';
import { Link, useNavigate } from 'react-router';
import { deleteCapture } from '../../api/captures';
import { errorMessage } from '../../api/client';
import { isActiveStatus } from '../../api/hooks';
import type { Capture } from '../../api/types';
import { useI18n } from '../../i18n';
import { useTheme } from '../../theme';
import { formatBytes, formatCount, formatDuration } from '../../lib/format';
import { formatLocalDateTime } from '../../lib/time';
import { protocolColor } from '../../lib/protocol';

function StatusCell({ capture }: { capture: Capture }) {
  const { t } = useI18n();
  switch (capture.status) {
    case 'queued':
      return <Tag color="processing">{t('status.queued')}</Tag>;
    case 'processing': {
      const percent = Math.round(capture.progress * 100);
      return (
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 140 }}>
          <Tag color="processing" style={{ marginInlineEnd: 0 }}>
            {t('status.processing')}
          </Tag>
          <Progress percent={percent} size="small" showInfo={false} style={{ flex: 1, margin: 0 }} />
          <span className="mono" style={{ fontSize: 12 }}>
            {percent}%
          </span>
        </div>
      );
    }
    case 'completed':
      return (
        <span style={{ display: 'inline-flex', gap: 4 }}>
          <Tag color="success" style={{ marginInlineEnd: 0 }}>
            {t('status.ready')}
          </Tag>
          {capture.warning !== '' && (
            <Tooltip title={capture.warning}>
              <Tag color="warning" style={{ marginInlineEnd: 0 }}>
                {t('status.warning')}
              </Tag>
            </Tooltip>
          )}
        </span>
      );
    case 'failed':
      return (
        <Tooltip title={capture.error || t('status.failedTooltip')}>
          <Tag color="error">{t('status.failed')}</Tag>
        </Tooltip>
      );
    default:
      return null;
  }
}

function ProtocolCell({ capture }: { capture: Capture }) {
  const { theme } = useTheme();
  const protocols = capture.protocols ?? [];
  const shown = protocols.slice(0, 3);
  const rest = protocols.length - shown.length;
  if (protocols.length === 0) return <span style={{ color: 'var(--text-secondary)' }}>—</span>;
  return (
    <span style={{ display: 'inline-flex', flexWrap: 'wrap', gap: 4 }}>
      {shown.map((p) => (
        <Tag key={p.name} color={protocolColor(p.name, theme)} style={{ marginInlineEnd: 0 }}>
          {p.name}
        </Tag>
      ))}
      {rest > 0 && <Tag style={{ marginInlineEnd: 0 }}>+{rest}</Tag>}
    </span>
  );
}

export function CapturesTable({ captures, loading }: { captures: Capture[]; loading: boolean }) {
  const { message } = App.useApp();
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const navigate = useNavigate();

  const remove = async (capture: Capture) => {
    try {
      await deleteCapture(capture.id);
      message.success(t('capture.deleted', { name: capture.name }));
      await queryClient.invalidateQueries({ queryKey: ['captures'] });
    } catch (err) {
      message.error(t('capture.deleteFailed', { error: errorMessage(err) }));
    }
  };

  const columns: TableProps<Capture>['columns'] = [
    {
      title: t('table.name'),
      dataIndex: 'name',
      render: (_, capture) => <Link to={`/captures/${capture.id}/overview`}>{capture.name}</Link>,
    },
    {
      title: t('table.status'),
      key: 'status',
      width: 240,
      render: (_, capture) => <StatusCell capture={capture} />,
    },
    {
      title: t('table.packets'),
      dataIndex: 'packet_count',
      align: 'right',
      render: (value: number) => <span className="mono">{formatCount(value)}</span>,
    },
    {
      title: t('table.size'),
      dataIndex: 'size',
      align: 'right',
      render: (value: number) => <span className="mono">{formatBytes(value)}</span>,
    },
    {
      title: t('table.duration'),
      dataIndex: 'duration_s',
      align: 'right',
      render: (value: number) => <span className="mono">{formatDuration(value)}</span>,
    },
    {
      title: t('table.protocols'),
      key: 'protocols',
      render: (_, capture) => <ProtocolCell capture={capture} />,
    },
    {
      title: t('table.uploadedAt'),
      dataIndex: 'created_at',
      render: (value: string) => <span className="mono">{formatLocalDateTime(value)}</span>,
    },
    {
      title: t('table.actions'),
      key: 'actions',
      width: 140,
      render: (_, capture) => {
        const active = isActiveStatus(capture.status);
        const deleteButton = (
          <Button size="small" danger disabled={active}>
            {t('capture.delete')}
          </Button>
        );
        return (
          <span style={{ display: 'inline-flex', gap: 8 }}>
            <Button size="small" onClick={() => navigate(`/captures/${capture.id}/overview`)}>
              {t('capture.open')}
            </Button>
            {active ? (
              <Tooltip title={t('capture.deleteDisabled')}>
                <span>{deleteButton}</span>
              </Tooltip>
            ) : (
              <Popconfirm
                title={t('capture.deleteTitle')}
                description={t('capture.deleteConfirm', { name: capture.name })}
                okText={t('capture.delete')}
                cancelText={t('common.cancel')}
                okButtonProps={{ danger: true }}
                onConfirm={() => remove(capture)}
              >
                {deleteButton}
              </Popconfirm>
            )}
          </span>
        );
      },
    },
  ];

  return (
    <Table<Capture>
      rowKey="id"
      columns={columns}
      dataSource={captures}
      loading={loading}
      pagination={false}
      size="middle"
      scroll={{ x: 1100, y: 'calc(100vh - 320px)' }}
    />
  );
}
