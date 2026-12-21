import { createContext, useContext, useMemo } from 'react';
import type { ReactNode } from 'react';
interface AuthContextValue {
  session: null;
  accessToken: string | undefined;
  isConfigured: true;
  isLoading: false;
  supabase: null;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const value = useMemo<AuthContextValue>(() => ({
    session: null,
    accessToken: undefined,
    isConfigured: true,
    isLoading: false,
    supabase: null,
  }), []);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) throw new Error('useAuth must be used within AuthProvider');
  return context;
}
