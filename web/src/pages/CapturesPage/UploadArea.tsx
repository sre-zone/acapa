import { useQueryClient } from '@tanstack/react-query';
import { App, Upload } from 'antd';
import type { UploadProps } from 'antd';
import { uploadCapture } from '../../api/captures';
import { errorMessage } from '../../api/client';
import { useI18n } from '../../i18n';

export function UploadArea() {
  const { message } = App.useApp();
  const { t } = useI18n();
  const queryClient = useQueryClient();

  const props: UploadProps = {
    name: 'file',
    multiple: true,
    accept: '.pcap,.pcapng,.cap,.snoop',
    showUploadList: { showRemoveIcon: true },
    customRequest: async (options) => {
      const file = options.file as File;
      try {
        await uploadCapture(file, (percent) => {
          options.onProgress?.({ percent });
        });
        options.onSuccess?.(undefined);
        await queryClient.invalidateQueries({ queryKey: ['captures'] });
      } catch (err) {
        options.onError?.(err as Error);
        message.error(t('upload.failed', { name: file.name, error: errorMessage(err) }));
      }
    },
  };

  return (
    <div className="upload-box">
      <Upload.Dragger {...props}>
        <p className="ant-upload-text">{t('upload.title')}</p>
        <p className="ant-upload-hint">{t('upload.hint')}</p>
      </Upload.Dragger>
      <div className="upload-hint">{t('upload.footnote')}</div>
    </div>
  );
}
