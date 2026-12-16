import { ApiError, apiDelete, apiErrorFromBody, apiGet } from './client';
import type { Capture, Page } from './types';

export function listCaptures(): Promise<Page<Capture>> {
  return apiGet<Page<Capture>>('/api/v1/captures?page=1&page_size=100');
}

export function getCapture(id: number): Promise<Capture> {
  return apiGet<Capture>(`/api/v1/captures/${id}`);
}

export function deleteCapture(id: number): Promise<void> {
  return apiDelete(`/api/v1/captures/${id}`);
}

export function uploadCapture(file: File, onProgress: (percent: number) => void): Promise<Capture> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/api/v1/captures');
    xhr.responseType = 'text';
    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable && event.total > 0) {
        onProgress(Math.round((event.loaded / event.total) * 100));
      }
    };
    xhr.onload = () => {
      if (xhr.status === 202) {
        try {
          resolve(JSON.parse(xhr.responseText) as Capture);
        } catch {
          reject(new Error('invalid upload response'));
        }
        return;
      }
      reject(apiErrorFromBody(xhr.status, xhr.responseText));
    };
    xhr.onerror = () => reject(new ApiError(0, 'network_error', 'network error'));
    xhr.onabort = () => reject(new ApiError(0, 'aborted', 'upload aborted'));
    const form = new FormData();
    form.append('file', file);
    xhr.send(form);
  });
}
