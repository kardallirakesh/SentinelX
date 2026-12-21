import { useEffect, useRef, useState } from 'react';
import { DASHBOARD_WS_URL } from '../api/client';

export type SocketStatus = 'live' | 'reconnecting' | 'offline';

export function useDashboardSocket(accessToken?: string) {
  const [status, setStatus] = useState<SocketStatus>(
    DASHBOARD_WS_URL ? 'reconnecting' : 'offline',
  );
  const [lastPayload, setLastPayload] = useState<unknown>(null);
  const socketRef = useRef<WebSocket | null>(null);

  useEffect(() => {
    if (!DASHBOARD_WS_URL) {
      setStatus('offline');
      return;
    }
    let attempt = 0;
    let stopped = false;
    let retryTimer: number | undefined;

    const connect = () => {
      if (stopped) return;
      setStatus(attempt === 0 ? 'reconnecting' : 'reconnecting');
      const separator = DASHBOARD_WS_URL.includes('?') ? '&' : '?';
      const url = accessToken
        ? `${DASHBOARD_WS_URL}${separator}token=${encodeURIComponent(accessToken)}`
        : DASHBOARD_WS_URL;
      const socket = new WebSocket(url);
      socketRef.current = socket;

      socket.onopen = () => {
        attempt = 0;
        setStatus('live');
      };
      socket.onmessage = (event) => {
        try {
          setLastPayload(JSON.parse(event.data as string) as unknown);
        } catch {
          setLastPayload(null);
        }
      };
      socket.onclose = () => {
        if (stopped) return;
        setStatus('reconnecting');
        attempt += 1;
        const delay = Math.min(1000 * (2 ** Math.min(attempt, 5)), 30000);
        retryTimer = window.setTimeout(connect, delay);
      };
      socket.onerror = () => socket.close();
    };

    connect();
    return () => {
      stopped = true;
      if (retryTimer) window.clearTimeout(retryTimer);
      socketRef.current?.close();
      socketRef.current = null;
    };
  }, [accessToken]);

  return { status, lastPayload };
}
