import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  ArrowLeft,
  Bell,
  Calendar,
  ChevronRight,
  ChevronsUpDown,
  Headphones,
  LayoutGrid,
  LogOut,
  Plus,
  Server,
  Settings,
  ShieldCheck,
  UserRound,
} from 'lucide-react';
import { apiRequest } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { DashboardSocketProvider, useDashboardSocketContext } from '../hooks/DashboardSocketContext';
import { ScanTriggerProvider, useScanTrigger } from '../hooks/ScanTriggerContext';
import type { Server as ServerType } from '../types/contracts';

const mainNavItems = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutGrid },
  { to: '/servers', label: 'Servers', icon: Server },
  { to: '/agents', label: 'Agents', icon: ShieldCheck },
  { to: '/profile', label: 'Profile', icon: UserRound },
];

function BrandMark() {
  return (
    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-[#C8BAFF] shadow-[0_0_20px_rgba(200,186,255,0.22)]">
      <svg viewBox="0 0 24 24" className="h-5 w-5 text-[#14131D]" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round">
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

export function Shell() {
  const { accessToken } = useAuth();
  return (
    <DashboardSocketProvider accessToken={accessToken}>
      <ScanTriggerProvider>
        <ShellInner />
      </ScanTriggerProvider>
    </DashboardSocketProvider>
  );
}

function ShellInner() {
  const [collapsed, setCollapsed] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const { accessToken, logout } = useAuth();
  const { status } = useDashboardSocketContext();
  const { headerState, triggerScan } = useScanTrigger();
  const location = useLocation();
  const navigate = useNavigate();

  const serversQuery = useQuery({
    queryKey: ['servers', accessToken],
    queryFn: () => apiRequest<ServerType[]>('/servers', accessToken),
    staleTime: 15_000,
  });
  const servers = Array.isArray(serversQuery.data) ? serversQuery.data : [];

  const operatorName =
    (typeof window !== 'undefined' && window.localStorage.getItem('sentinelx.operatorName')?.trim()) ||
    'Operator';
  const operatorInitials = operatorName
    .split(/\s+/)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase() ?? '')
    .join('') || 'OP';

  const statusLabel =
    status === 'live' ? 'Active' : status === 'reconnecting' ? 'Reconnecting' : 'Offline';

  const isServersSection = location.pathname.startsWith('/servers');
  const isDetailView = /^\/servers\/.+/.test(location.pathname);

  const pageMeta = location.pathname.startsWith('/dashboard')
    ? { title: 'Security Dashboard', subtitle: 'Real-time operational telemetry' }
    : location.pathname.startsWith('/agents')
      ? { title: 'Command Centre', subtitle: 'Multi-agent / Live Pipeline' }
      : location.pathname.startsWith('/profile')
        ? { title: 'Profile & Settings', subtitle: 'Local operator configuration' }
        : isDetailView
          ? { title: servers.find((s) => location.pathname === `/servers/${encodeURIComponent(s.id)}`)?.hostname ?? 'Server Detail', subtitle: 'Virtual / Registered Host' }
          : { title: 'Servers', subtitle: 'Registered Linux fleet' };

  return (
    <div className="min-h-screen bg-[#0B0B0F] text-[#F4F4F6]">
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex flex-col border-r border-[#1E1E28] bg-[#111116] transition-[width] duration-200 ${
          collapsed ? 'w-[72px]' : 'w-[244px]'
        }`}
      >
        {/* Top Brand Area */}
        <div className={`flex h-[74px] items-center justify-between px-4 ${collapsed ? 'justify-center px-2' : ''}`}>
          <div className="flex min-w-0 items-center gap-3">
            <BrandMark />
            {!collapsed && (
              <span className="truncate text-[17px] font-semibold tracking-tight text-white">
                SentinelX
              </span>
            )}
          </div>
          {!collapsed && (
            <button
              type="button"
              onClick={() => setCollapsed(true)}
              className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[6px] border border-[#262632] bg-[#15151C] text-[#8E8E9E] hover:border-[#3A3A4A] hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C4B5FD]"
              aria-label="Collapse sidebar"
            >
              <ChevronsUpDown className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        {/* Navigation */}
        <div className="netops-scrollbar flex-1 overflow-y-auto px-3 pb-4 pt-2">
          {!collapsed && (
            <p className="mb-2.5 px-3 text-[10px] font-semibold uppercase tracking-[0.08em] text-[#666676]">
              Main
            </p>
          )}
          <nav className="space-y-1" aria-label="Primary navigation">
            {mainNavItems.map(({ to, label, icon: Icon }) => (
              <div key={to}>
                <NavLink
                  to={to}
                  title={collapsed ? label : undefined}
                  className={({ isActive }) =>
                    `relative flex h-10 items-center gap-3 rounded-[8px] px-3 text-[13.5px] font-medium transition-all ${
                      collapsed ? 'justify-center px-0' : ''
                    } ${
                      isActive
                        ? 'netops-nav-active text-white'
                        : 'border border-transparent text-[#9494A6] hover:bg-[#191922] hover:text-white'
                    }`
                  }
                >
                  {({ isActive }) => (
                    <>
                      <Icon
                        className={`h-4 w-4 shrink-0 ${isActive ? 'text-white' : 'text-[#848496]'}`}
                        aria-hidden="true"
                      />
                      {!collapsed && <span className="truncate">{label}</span>}
                      {isActive && !collapsed && (
                        <span
                          className="absolute right-0 top-1/2 h-5 w-[3px] -translate-y-1/2 rounded-l-full bg-[#ECE7FF] shadow-[0_0_10px_#C4B5FD]"
                          aria-hidden="true"
                        />
                      )}
                    </>
                  )}
                </NavLink>

                {/* Signature tree list under Servers using real registered servers */}
                {!collapsed && to === '/servers' && (isServersSection || servers.length > 0) && (
                  <div className="ml-[21px] mt-1.5 space-y-0.5 border-l border-[#23232F] pl-3.5 pb-1.5">
                    <button
                      type="button"
                      onClick={() => navigate('/servers')}
                      className="flex w-full items-center justify-between rounded-[6px] px-2 py-1.5 text-left text-[12.5px] text-[#7E7E90] hover:bg-[#191922] hover:text-white"
                    >
                      <span>Add Server</span>
                      <Plus className="h-3.5 w-3.5" />
                    </button>
                    {servers.slice(0, 5).map((server) => {
                      const target = `/servers/${encodeURIComponent(server.id)}`;
                      const active = location.pathname === target;
                      return (
                        <NavLink
                          key={server.id}
                          to={target}
                          className={`flex items-center justify-between rounded-[6px] px-2 py-1.5 text-[12.5px] transition-colors ${
                            active
                              ? 'bg-[#1D1C28] font-medium text-[#E9E3FF]'
                              : 'text-[#8A8A9C] hover:bg-[#181822] hover:text-[#E6E6EE]'
                          }`}
                        >
                          <span className="truncate">{server.hostname}</span>
                          <span
                            className={`ml-2 h-1.5 w-1.5 shrink-0 rounded-full ${
                              server.status === 'online'
                                ? 'bg-[#4ADE80]'
                                : server.status === 'stale'
                                  ? 'bg-[#FBB064]'
                                  : 'bg-[#525264]'
                            }`}
                          />
                        </NavLink>
                      );
                    })}
                  </div>
                )}
              </div>
            ))}
          </nav>
        </div>

        {/* Bottom Utility Links + Profile Card */}
        <div className="space-y-1.5 px-3 pb-4 pt-2">
          {collapsed && (
            <button
              type="button"
              onClick={() => setCollapsed(false)}
              className="mx-auto mb-2 flex h-9 w-9 items-center justify-center rounded-[8px] border border-[#262632] bg-[#15151C] text-[#8E8E9E] hover:text-white"
              aria-label="Expand sidebar"
            >
              <ChevronRight className="h-4 w-4" />
            </button>
          )}
          <NavLink
            to="/profile"
            title={collapsed ? 'Settings' : undefined}
            className={`flex h-9 items-center gap-3 rounded-[8px] px-3 text-[13px] text-[#8E8E9E] hover:bg-[#191922] hover:text-white ${
              collapsed ? 'justify-center px-0' : ''
            }`}
          >
            <Settings className="h-4 w-4 shrink-0" />
            {!collapsed && <span>Settings</span>}
          </NavLink>
          <button
            type="button"
            onClick={() => setNotificationsOpen(true)}
            title={collapsed ? 'Notifications' : undefined}
            className={`flex h-9 w-full items-center gap-3 rounded-[8px] px-3 text-[13px] text-[#8E8E9E] hover:bg-[#191922] hover:text-white ${
              collapsed ? 'justify-center px-0' : ''
            }`}
          >
            <Headphones className="h-4 w-4 shrink-0" />
            {!collapsed && <span>Notifications</span>}
          </button>
          <button
            type="button"
            onClick={() => {
              logout();
              navigate('/login', { replace: true });
            }}
            title={collapsed ? 'Logout' : undefined}
            className={`flex h-9 w-full items-center gap-3 rounded-[8px] px-3 text-[13px] text-[#8E8E9E] hover:bg-[#24161A] hover:text-[#FF8A95] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C4B5FD] ${
              collapsed ? 'justify-center px-0' : ''
            }`}
          >
            <LogOut className="h-4 w-4 shrink-0" />
            {!collapsed && <span>Logout</span>}
          </button>

          <NavLink
            to="/profile"
            className={`mt-2 flex items-center gap-2.5 rounded-[12px] border border-[#23232F] bg-[#171720] p-2 hover:border-[#323244] ${
              collapsed ? 'justify-center p-1.5' : ''
            }`}
          >
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-gradient-to-br from-[#C8BAFF] to-[#7C6CE0] text-xs font-semibold text-[#111018]">
              {operatorInitials}
            </div>
            {!collapsed && (
              <>
                <div className="min-w-0 flex-1">
                  <p className="truncate text-[13px] font-medium text-white">{operatorName}</p>
                  <p className="truncate text-[11px] text-[#7E7E90]">
                    {status === 'live' ? 'Live operator' : status === 'reconnecting' ? 'Reconnecting' : 'Local operator'}
                  </p>
                </div>
                <ChevronRight className="h-4 w-4 shrink-0 text-[#7E7E90]" />
              </>
            )}
          </NavLink>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className={`transition-[padding] duration-200 ${collapsed ? 'pl-[72px]' : 'pl-[244px]'}`}>
        <header className="sticky top-0 z-30 flex min-h-[76px] flex-wrap items-center justify-between gap-3 border-b border-[#1A1A24] bg-[#0B0B0F]/95 px-5 py-3 backdrop-blur-md lg:px-7">
          <div className="flex min-w-0 items-center gap-3.5">
            <button
              type="button"
              onClick={() => (isDetailView ? navigate('/servers') : navigate('/dashboard'))}
              aria-label="Go back"
              className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-[#242432] bg-[#14141C] text-[#D4D4DE] hover:border-[#38384C] hover:text-white"
            >
              <ArrowLeft className="h-4 w-4" />
            </button>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="truncate text-[19px] font-medium tracking-tight text-white">
                  {pageMeta.title}
                </h1>
                <span
                  role="status"
                  className={`inline-flex items-center gap-1.5 rounded-[6px] border px-2 py-0.5 text-[11px] font-medium ${
                    status === 'live'
                      ? 'border-[#1E4731] bg-[#13291E] text-[#4ADE80]'
                      : status === 'reconnecting'
                        ? 'border-[#4A381D] bg-[#261D10] text-[#FBB064]'
                        : 'border-[#2A2A38] bg-[#171720] text-[#8E8E9E]'
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      status === 'live'
                        ? 'bg-[#4ADE80]'
                        : status === 'reconnecting'
                          ? 'bg-[#FBB064]'
                          : 'bg-[#7A7A8C]'
                    }`}
                  />
                  {statusLabel}
                </span>
              </div>
              <p className="mt-0.5 truncate text-[12px] text-[#7E7E90]">{pageMeta.subtitle}</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Server"
              className="netops-input h-9 rounded-[8px] px-3 text-[12.5px] text-[#D4D4DE]"
            >
              <option value="">All servers</option>
              {servers.map((server) => (
                <option key={server.id} value={server.id}>
                  {server.hostname}
                </option>
              ))}
            </select>
            <div className="relative flex items-center">
              <Calendar className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-[#8E8E9E]" />
              <select
                aria-label="Time range"
                className="netops-input h-9 rounded-[8px] pl-8 pr-3 text-[12.5px] text-[#D4D4DE]"
              >
                <option>15m</option>
                <option>1h</option>
                <option>6h</option>
                <option>24h</option>
                <option>7d</option>
              </select>
            </div>
            <button
              type="button"
              onClick={() => setNotificationsOpen(true)}
              className="flex h-9 items-center gap-2 rounded-[8px] border border-[#242432] bg-[#14141C] px-3.5 text-[12.5px] font-medium text-[#E4E4EC] hover:border-[#363648] hover:bg-[#191924]"
              aria-label="Open notifications"
            >
              <Bell className="h-3.5 w-3.5 text-[#A4A4B4]" />
              <span className="hidden sm:inline">Alerts</span>
            </button>
            <button
              type="button"
              onClick={() => {
                if (location.pathname.startsWith('/agents')) {
                  triggerScan();
                } else {
                  navigate('/agents');
                }
              }}
              disabled={location.pathname.startsWith('/agents') && headerState.disabled}
              title={location.pathname.startsWith('/agents') ? headerState.reason : 'Go to Command Centre'}
              className="flex h-9 items-center gap-1.5 rounded-[8px] bg-[#CBC0FF] px-4 text-[12.5px] font-semibold text-[#111018] hover:bg-[#DCD3FF] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C4B5FD] disabled:cursor-not-allowed disabled:opacity-50"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">{location.pathname.startsWith('/agents') && headerState.running ? 'Scanning…' : 'Scan'}</span>
            </button>
          </div>
        </header>

        <main className="mx-auto min-h-[calc(100vh-76px)] max-w-[1680px] p-5 lg:p-6">
          <Outlet />
        </main>
      </div>

      {/* Notifications Drawer */}
      {notificationsOpen && (
        <div className="fixed inset-0 z-50" role="dialog" aria-modal="true" aria-label="Notifications">
          <button
            className="absolute inset-0 bg-black/65 backdrop-blur-[2px]"
            type="button"
            aria-label="Close notifications"
            onClick={() => setNotificationsOpen(false)}
          />
          <aside className="absolute right-0 top-0 h-full w-full max-w-sm border-l border-[#22222E] bg-[#121218] p-5 shadow-2xl">
            <div className="mb-4 flex items-center justify-between border-b border-[#22222E] pb-4">
              <h2 className="text-[15px] font-semibold text-white">Notifications</h2>
              <button
                type="button"
                onClick={() => setNotificationsOpen(false)}
                className="rounded-[6px] border border-[#262634] bg-[#181822] px-2.5 py-1 text-xs text-[#9E9EAE] hover:text-white"
              >
                Close
              </button>
            </div>
            <div className="rounded-[10px] border border-dashed border-[#262634] bg-[#16161F] p-5 text-center text-sm text-[#8E8E9E]">
              No notifications available.
            </div>
          </aside>
        </div>
      )}
    </div>
  );
}
