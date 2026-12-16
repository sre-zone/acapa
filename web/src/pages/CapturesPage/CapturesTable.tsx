import { useQueryClient } from '@tanstack/react-query';
import { App, Button, Popconfirm, Progress, Table, Tag, Tooltip } from 'antd';
import type { TableProps } from 'antd';
import { Link, useNavigate } from 'react-router';
import { deleteCapture } from '../../api/captures';
import { errorMessage } from '../../api/client';
import { isActiveStatus } from '../../api/hooks';
import type { Capture } from '../../api/types';
import { formatBytes, formatCount, formatDuration } from '../../lib/format';
import { formatLocalDateTime } from '../../lib/time';
import { protocolColor } from '../../lib/protocol';

function StatusCell({ capture }: { capture: Capture }) {
  switch (capture.status) {
    case 'queued':
      return <Tag color="processing">排队中</Tag>;
    case 'processing': {
      const percent = Math.round(capture.progress * 100);
      return (
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 140 }}>
          <Tag color="processing" style={{ marginInlineEnd: 0 }}>
            解析中
          </Tag>
          <Progress percent={percent} size="small" showInfo={false} style={{ flex: 1, margin: 0 }} />
          <span className="mono" style={{ fontSize: 12 }}>
            {percent}%
          </span>
        </div>
      );
    }
    case 'failed':
      return (
        <Tooltip title={capture.error || '解析失败'}>
          <Tag color="error">失败</Tag>
        </Tooltip>
      );
    default:
      return null;
  }
}

function ProtocolCell({ capture }: { capture: Capture }) {
  const protocols = capture.protocols ?? [];
  const shown = protocols.slice(0, 3);
  const rest = protocols.length - shown.length;
  if (protocols.length === 0) return <span style={{ color: '#8b949e' }}>—</span>;
  return (
    <span style={{ display: 'inline-flex', flexWrap: 'wrap', gap: 4 }}>
      {shown.map((p) => (
        <Tag key={p.name} color={protocolColor(p.name)} style={{ marginInlineEnd: 0 }}>
          {p.name}
        </Tag>
      ))}
      {rest > 0 && <Tag style={{ marginInlineEnd: 0 }}>+{rest}</Tag>}
    </span>
  );
}

export function CapturesTable({ captures, loading }: { captures: Capture[]; loading: boolean }) {
  const { message } = App.useApp();
  const queryClient = useQueryClient();
  const navigate = useNavigate();

  const remove = async (capture: Capture) => {
    try {
      await deleteCapture(capture.id);
      message.success(`已删除 ${capture.name}`);
      await queryClient.invalidateQueries({ queryKey: ['captures'] });
    } catch (err) {
      message.error(`删除失败：${errorMessage(err)}`);
    }
  };

  const columns: TableProps<Capture>['columns'] = [
    {
      title: '名称',
      dataIndex: 'name',
      render: (_, capture) => <Link to={`/captures/${capture.id}/overview`}>{capture.name}</Link>,
    },
    {
      title: '状态',
      key: 'status',
      width: 240,
      render: (_, capture) => <StatusCell capture={capture} />,
    },
    {
      title: '包数',
      dataIndex: 'packet_count',
      align: 'right',
      render: (value: number) => <span className="mono">{formatCount(value)}</span>,
    },
    {
      title: '大小',
      dataIndex: 'size',
      align: 'right',
      render: (value: number) => <span className="mono">{formatBytes(value)}</span>,
    },
    {
      title: '时长',
      dataIndex: 'duration_s',
      align: 'right',
      render: (value: number) => <span className="mono">{formatDuration(value)}</span>,
    },
    {
      title: '协议',
      key: 'protocols',
      render: (_, capture) => <ProtocolCell capture={capture} />,
    },
    {
      title: '上传时间',
      dataIndex: 'created_at',
      render: (value: string) => <span className="mono">{formatLocalDateTime(value)}</span>,
    },
    {
      title: '操作',
      key: 'actions',
      width: 140,
      render: (_, capture) => {
        const active = isActiveStatus(capture.status);
        const deleteButton = (
          <Button size="small" danger disabled={active}>
            删除
          </Button>
        );
        return (
          <span style={{ display: 'inline-flex', gap: 8 }}>
            <Button size="small" onClick={() => navigate(`/captures/${capture.id}/overview`)}>
              打开
            </Button>
            {active ? (
              <Tooltip title="排队中或解析中的文件不能删除">
                <span>{deleteButton}</span>
              </Tooltip>
            ) : (
              <Popconfirm
                title="删除文件"
                description={`确定删除 ${capture.name}？此操作不可恢复。`}
                okText="删除"
                cancelText="取消"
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
    />
  );
}
