import { createContext, useCallback, useContext, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';

export interface ScanHeaderState {
  disabled: boolean;
  reason?: string;
  running: boolean;
}

interface ScanTriggerContextValue {
  headerState: ScanHeaderState;
  registerHandler: (handler: (() => void) | null, state: ScanHeaderState) => void;
  triggerScan: () => boolean;
}

const DEFAULT_HEADER_STATE: ScanHeaderState = { disabled: false, running: false };

const ScanTriggerContext = createContext<ScanTriggerContextValue>({
  headerState: DEFAULT_HEADER_STATE,
  registerHandler: () => undefined,
  triggerScan: () => false,
});

export function ScanTriggerProvider({ children }: { children: ReactNode }) {
  const handlerRef = useRef<(() => void) | null>(null);
  const [headerState, setHeaderState] = useState<ScanHeaderState>(DEFAULT_HEADER_STATE);

  const registerHandler = useCallback((handler: (() => void) | null, state: ScanHeaderState) => {
    handlerRef.current = handler;
    setHeaderState((prev) =>
      prev.disabled === state.disabled && prev.reason === state.reason && prev.running === state.running
        ? prev
        : state,
    );
  }, []);

  const triggerScan = useCallback(() => {
    if (!handlerRef.current) return false;
    handlerRef.current();
    return true;
  }, []);

  const value = useMemo(
    () => ({ headerState, registerHandler, triggerScan }),
    [headerState, registerHandler, triggerScan],
  );

  return (
    <ScanTriggerContext.Provider value={value}>
      {children}
    </ScanTriggerContext.Provider>
  );
}

export function useScanTrigger() {
  return useContext(ScanTriggerContext);
}
