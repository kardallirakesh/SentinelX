import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { DASHBOARD_WS_URL } from '../api/client';
import type { SocketStatus } from './useDashboardSocket';

type MessageListener = (payload: unknown) => void;

interface DashboardSocketContextValue {
  status: SocketStatus;
  lastPayload: unknown;
  subscribe: (listener: MessageListener) => () => void;
}

const DashboardSocketContext = createContext<DashboardSocketContextValue | null>(null);

/**
 * Single shared dashboard WebSocket provider.
 *
 * Guarantees at most one open WebSocket per mounted Shell session (even when
 * React StrictMode double-mounts children) and delivers every frame in arrival
 * order to subscribed listeners without React state batching drops.
 */
export function DashboardSocketProvider({
  accessToken,
  children,
}: {
  accessToken?: string;
  children: ReactNode;
}) {
  const [status, setStatus] = useState<SocketStatus>(
    DASHBOARD_WS_URL ? 'reconnecting' : 'offline',
  );
  const [lastPayload, setLastPayload] = useState<unknown>(null);
  const socketRef = useRef<WebSocket | null>(null);
  const listenersRef = useRef<Set<MessageListener>>(new Set());

  const subscribe = useCallback((listener: MessageListener) => {
    listenersRef.current.add(listener);
    return () => {
      listenersRef.current.delete(listener);
    };
  }, []);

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
      setStatus('reconnecting');
      const separator = DASHBOARD_WS_URL.includes('?') ? '&' : '?';
      const url = accessToken
        ? `${DASHBOARD_WS_URL}${separator}token=${encodeURIComponent(accessToken)}`
        : DASHBOARD_WS_URL;
      const socket = new WebSocket(url);
      socketRef.current = socket;

      socket.onopen = () => {
        if (stopped) {
          socket.close();
          return;
        }
        attempt = 0;
        setStatus('live');
      };
      socket.onmessage = (event) => {
        if (stopped) return;
        let parsed: unknown = null;
        try {
          parsed = JSON.parse(event.data as string) as unknown;
        } catch {
          return;
        }
        setLastPayload(parsed);
        for (const listener of Array.from(listenersRef.current)) {
          try {
            listener(parsed);
          } catch {
            // Isolate listener errors so other subscribers still receive frames
          }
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
      const sock = socketRef.current;
      socketRef.current = null;
      sock?.close();
    };
  }, [accessToken]);

  const value = useMemo<DashboardSocketContextValue>(
    () => ({ status, lastPayload, subscribe }),
    [status, lastPayload, subscribe],
  );

  return (
    <DashboardSocketContext.Provider value={value}>
      {children}
    </DashboardSocketContext.Provider>
  );
}

export function useDashboardSocketContext(): DashboardSocketContextValue {
  const ctx = useContext(DashboardSocketContext);
  if (!ctx) {
    throw new Error('useDashboardSocketContext must be used inside DashboardSocketProvider');
  }
  return ctx;
}
