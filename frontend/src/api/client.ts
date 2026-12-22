const browserOrigin = typeof window !== 'undefined'
  ? window.location.origin.replace(/\/$/, '')
  : '';
const browserWebSocketOrigin = typeof window !== 'undefined'
  ? `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}`
  : '';

export const API_URL = (
  (import.meta.env.VITE_API_URL as string | undefined)?.trim() ||
  browserOrigin
);
export const API_BASE_URL = API_URL;
export const WS_URL =
  (import.meta.env.VITE_WS_URL as string | undefined)?.trim() ||
  (browserWebSocketOrigin ? `${browserWebSocketOrigin}/ws/dashboard` : '');
export const DASHBOARD_WS_URL = WS_URL;

export class ApiUnavailableError extends Error {
  constructor(message = 'FastAPI is not configured or unavailable.') {
    super(message);
    this.name = 'ApiUnavailableError';
  }
}

export class ApiHttpError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiHttpError';
    this.status = status;
  }
}

export function getApiUrl(path: string): string {
  if (!API_BASE_URL) throw new ApiUnavailableError();
  return `${API_BASE_URL}/api/v1${path}`;
}

export async function apiRequest<T>(
  path: string,
  accessToken?: string,
  init: RequestInit = {},
): Promise<T> {
  const url = getApiUrl(path);
  const headers = new Headers(init.headers);
  headers.set('Accept', 'application/json');
  if (init.body) headers.set('Content-Type', 'application/json');
  if (accessToken) headers.set('Authorization', `Bearer ${accessToken}`);

  const response = await fetch(url, { ...init, headers });
  if (!response.ok) {
    const text = await response.text();
    throw new ApiHttpError(response.status, text || `Request failed (${response.status})`);
  }
  return response.json() as Promise<T>;
}
