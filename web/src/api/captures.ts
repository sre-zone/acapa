import { apiDelete, apiGet } from './client';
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
      let code = 'http_error';
      let message = `HTTP ${xhr.status}`;
      try {
        const body = JSON.parse(xhr.responseText) as { error?: { code?: string; message?: string } };
        if (body.error?.code) code = body.error.code;
        if (body.error?.message) message = body.error.message;
      } catch {
        // Keep the HTTP status fallback when the body is not JSON.
      }
      reject(Object.assign(new Error(message), { status: xhr.status, code }));
    };
    xhr.onerror = () => reject(new Error('network error'));
    xhr.onabort = () => reject(new Error('upload aborted'));
    const form = new FormData();
    form.append('file', file);
    xhr.send(form);
  });
}
