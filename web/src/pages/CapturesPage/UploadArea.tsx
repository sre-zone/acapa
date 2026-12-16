import { useQueryClient } from '@tanstack/react-query';
import { App, Upload } from 'antd';
import type { UploadProps } from 'antd';
import { uploadCapture } from '../../api/captures';
import { errorMessage } from '../../api/client';

export function UploadArea() {
  const { message } = App.useApp();
  const queryClient = useQueryClient();

  const props: UploadProps = {
    name: 'file',
    multiple: true,
    accept: '.pcap,.pcapng',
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
        message.error(`上传 ${file.name} 失败：${errorMessage(err)}`);
      }
    },
  };

  return (
    <div className="upload-box">
      <Upload.Dragger {...props}>
        <p className="ant-upload-text">点击或拖拽 pcap / pcapng 文件到此处上传</p>
        <p className="ant-upload-hint">支持一次选择多个文件，每个文件单独并发上传</p>
      </Upload.Dragger>
      <div className="upload-hint">上传后由后台排队解析，列表每秒自动刷新进度。</div>
    </div>
  );
}
