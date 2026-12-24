import { useState } from 'react';
import type { FormEvent } from 'react';
import { Eye, EyeOff, Lock, ShieldCheck } from 'lucide-react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';

function BrandMark() {
  return (
    <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-full bg-[#C8BAFF] shadow-[0_0_28px_rgba(200,186,255,0.28)]">
      <svg
        viewBox="0 0 24 24"
        className="h-6 w-6 text-[#14131D]"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.2"
        strokeLinecap="round"
        aria-hidden="true"
      >
        <line x1="12" y1="3.5" x2="12" y2="9" />
        <line x1="12" y1="15" x2="12" y2="20.5" />
        <line x1="3.5" y1="12" x2="9" y2="12" />
        <line x1="15" y1="12" x2="20.5" y2="12" />
        <line x1="6" y1="6" x2="9.8" y2="9.8" />
        <line x1="14.2" y1="14.2" x2="18" y2="18" />
        <line x1="18" y1="6" x2="14.2" y2="9.8" />
        <line x1="9.8" y1="14.2" x2="6" y2="18" />
      </svg>
    </div>
  );
}

interface LocationState {
  from?: {
    pathname: string;
    search?: string;
  };
}

export function LoginPage() {
  const { isAuthenticated, login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const state = (location.state as LocationState | null) ?? null;
  const redirectTarget =
    state?.from?.pathname && state.from.pathname !== '/login'
      ? `${state.from.pathname}${state.from.search ?? ''}`
      : '/dashboard';

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (isAuthenticated) {
    return <Navigate to={redirectTarget} replace />;
  }

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (submitting) return;
    setError(null);

    if (!username.trim() || !password) {
      setError('Please enter both username and password.');
      return;
    }

    setSubmitting(true);
    const ok = login(username, password);
    if (!ok) {
      setError('Invalid username or password.');
      setSubmitting(false);
      return;
    }

    navigate(redirectTarget, { replace: true });
  };

  return (
    <main className="relative flex min-h-screen w-full items-center justify-center overflow-x-hidden bg-[#0B0B0F] px-5 py-10 text-[#F4F4F6]">
      {/* Subtle SOC grid & restrained lavender glow */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 opacity-[0.18]"
        style={{
          backgroundImage:
            'linear-gradient(to right, #22222E 1px, transparent 1px), linear-gradient(to bottom, #22222E 1px, transparent 1px)',
          backgroundSize: '48px 48px',
        }}
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -left-32 top-1/4 h-[420px] w-[420px] rounded-full bg-[#C8BAFF]/[0.07] blur-[120px]"
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -right-32 bottom-1/4 h-[380px] w-[380px] rounded-full bg-[#7C6CE0]/[0.08] blur-[120px]"
      />

      <div className="relative z-10 grid w-full max-w-[1040px] items-center gap-10 lg:grid-cols-[1.15fr_0.85fr] lg:gap-16">
        {/* Left: Branding */}
        <section className="space-y-6 text-center lg:text-left">
          <div className="inline-flex items-center gap-3.5">
            <BrandMark />
            <span className="text-[20px] font-semibold tracking-[0.16em] text-white">
              SENTINELX
            </span>
          </div>

          <div className="space-y-4">
            <h1 className="text-3xl font-semibold leading-tight tracking-tight text-white sm:text-4xl lg:text-[42px]">
              Your Security Operations Centre.
            </h1>
            <p className="mx-auto max-w-md text-[15px] leading-relaxed text-[#9E9EAE] lg:mx-0">
              Autonomous intelligence. Real-time threat detection. Verified defence.
            </p>
          </div>

          {/* Subtle abstract node indicator row */}
          <div className="mx-auto flex max-w-md flex-wrap items-center justify-center gap-2 pt-2 lg:mx-0 lg:justify-start">
            {[
              { label: 'Watchtower', color: '#60A5FA' },
              { label: 'Lookout', color: '#22D3EE' },
              { label: 'Detective', color: '#A78BFA' },
              { label: 'Bouncer', color: '#FB923C' },
              { label: 'Proof Checker', color: '#34D399' },
            ].map((node) => (
              <span
                key={node.label}
                className="inline-flex items-center gap-1.5 rounded-full border border-[#22222E] bg-[#121218]/90 px-2.5 py-1 text-[11px] font-medium text-[#9E9EAE]"
              >
                <span
                  className="h-1.5 w-1.5 rounded-full"
                  style={{ backgroundColor: node.color }}
                />
                {node.label}
              </span>
            ))}
          </div>
        </section>

        {/* Right: Login Card */}
        <section className="mx-auto w-full max-w-[420px] rounded-[16px] border border-[#22222E] bg-[#121218]/95 p-7 shadow-[0_24px_80px_rgba(0,0,0,0.55)] backdrop-blur-md sm:p-8">
          <div className="mb-6 flex items-start justify-between gap-3">
            <div>
              <h2 className="text-[20px] font-semibold tracking-tight text-white">
                Welcome back, Operator.
              </h2>
              <p className="mt-1.5 text-[13px] text-[#8E8E9E]">
                Sign in to access your security command centre.
              </p>
            </div>
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] border border-[#262634] bg-[#16161F] text-[#C8BAFF]">
              <Lock className="h-4 w-4" aria-hidden="true" />
            </div>
          </div>

          <form onSubmit={handleSubmit} noValidate className="space-y-4">
            <div>
              <label
                htmlFor="demo-username"
                className="mb-1.5 block text-[12px] font-medium text-[#D4D4DE]"
              >
                Username
              </label>
              <input
                id="demo-username"
                name="username"
                type="text"
                autoComplete="username"
                autoFocus
                value={username}
                onChange={(e) => {
                  setUsername(e.target.value);
                  if (error) setError(null);
                }}
                placeholder="Enter username"
                className="netops-input h-11 w-full rounded-[9px] px-3.5 text-[13.5px] text-white placeholder:text-[#666676] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C4B5FD]/60"
                disabled={submitting}
              />
            </div>

            <div>
              <label
                htmlFor="demo-password"
                className="mb-1.5 block text-[12px] font-medium text-[#D4D4DE]"
              >
                Password
              </label>
              <div className="relative">
                <input
                  id="demo-password"
                  name="password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    if (error) setError(null);
                  }}
                  placeholder="Enter password"
                  className="netops-input h-11 w-full rounded-[9px] pl-3.5 pr-11 text-[13.5px] text-white placeholder:text-[#666676] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C4B5FD]/60"
                  disabled={submitting}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  aria-pressed={showPassword}
                  className="absolute right-2 top-1/2 flex h-8 w-8 -translate-y-1/2 items-center justify-center rounded-[7px] text-[#8E8E9E] transition-colors hover:bg-[#1C1C26] hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C4B5FD]/60"
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            {error && (
              <div
                role="alert"
                className="rounded-[9px] border border-[#F44E5E]/40 bg-[#F44E5E]/10 px-3.5 py-2.5 text-[12.5px] text-[#FF8A95]"
              >
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="mt-2 inline-flex h-11 w-full items-center justify-center gap-2 rounded-[9px] bg-[#CBC0FF] px-4 text-[13.5px] font-semibold text-[#111018] transition-colors hover:bg-[#DCD3FF] active:bg-[#B8AAFF] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C4B5FD] focus-visible:ring-offset-2 focus-visible:ring-offset-[#121218] disabled:cursor-not-allowed disabled:opacity-60"
            >
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              {submitting ? 'Accessing…' : 'Access Command Centre'}
            </button>
          </form>
        </section>
      </div>
    </main>
  );
}
