import { createContext, useCallback, useContext, useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import {
  isDemoAuthenticated,
  setDemoAuthenticated,
  validateDemoCredentials,
} from '../utils/demoAuth';

interface AuthContextValue {
  session: null;
  accessToken: string | undefined;
  isConfigured: true;
  isLoading: false;
  supabase: null;
  isAuthenticated: boolean;
  login: (username: string, password: string) => boolean;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [isAuthenticated, setIsAuthenticated] = useState<boolean>(() => isDemoAuthenticated());

  const login = useCallback((username: string, password: string): boolean => {
    const valid = validateDemoCredentials(username, password);
    if (valid) {
      setDemoAuthenticated(true);
      setIsAuthenticated(true);
    }
    return valid;
  }, []);

  const logout = useCallback(() => {
    setDemoAuthenticated(false);
    setIsAuthenticated(false);
  }, []);

  const value = useMemo<AuthContextValue>(() => ({
    session: null,
    accessToken: undefined,
    isConfigured: true,
    isLoading: false,
    supabase: null,
    isAuthenticated,
    login,
    logout,
  }), [isAuthenticated, login, logout]);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) throw new Error('useAuth must be used within AuthProvider');
  return context;
}
