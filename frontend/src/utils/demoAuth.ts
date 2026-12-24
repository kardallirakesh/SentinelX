const DEMO_USERNAME = 'shravd';
const DEMO_PASSWORD = 'shravd';

export const DEMO_SESSION_KEY = 'sentinelx_demo_authenticated';

export function validateDemoCredentials(username: string, password: string): boolean {
  return username === DEMO_USERNAME && password === DEMO_PASSWORD;
}

export function isDemoAuthenticated(): boolean {
  if (typeof window === 'undefined') return false;
  try {
    return window.sessionStorage.getItem(DEMO_SESSION_KEY) === 'true';
  } catch {
    return false;
  }
}

export function setDemoAuthenticated(authenticated: boolean): void {
  if (typeof window === 'undefined') return;
  try {
    if (authenticated) {
      window.sessionStorage.setItem(DEMO_SESSION_KEY, 'true');
    } else {
      window.sessionStorage.removeItem(DEMO_SESSION_KEY);
    }
  } catch {
    // Ignore storage quota/privacy errors
  }
}
