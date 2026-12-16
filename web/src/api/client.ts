import type { ErrorBody } from './types';

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

export function apiErrorFromBody(status: number, bodyText: string): ApiError {
  let code = 'http_error';
  let message = `HTTP ${status}`;
  try {
    const body = JSON.parse(bodyText) as ErrorBody;
    if (body?.error?.code) code = body.error.code;
    if (body?.error?.message) message = body.error.message;
  } catch {
    // Keep the HTTP status fallback when the body is not JSON.
  }
  return new ApiError(status, code, message);
}

async function parseError(res: Response): Promise<ApiError> {
  return apiErrorFromBody(res.status, await res.text());
}

export async function apiGet<T>(path: string): Promise<T> {
  const res = await fetch(path, { headers: { Accept: 'application/json' } });
  if (!res.ok) throw await parseError(res);
  return (await res.json()) as T;
}

export async function apiDelete(path: string): Promise<void> {
  const res = await fetch(path, { method: 'DELETE' });
  if (!res.ok) throw await parseError(res);
}

export function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}
