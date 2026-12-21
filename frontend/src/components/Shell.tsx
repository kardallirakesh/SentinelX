import { useState } from 'react';
import { NavLink, Outlet } from 'react-router-dom';
import {
  Bell,
  ChevronLeft,
  ChevronRight,
  LayoutDashboard,
  Server,
  ShieldCheck,
  UserRound,
} from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { useDashboardSocket } from '../hooks/useDashboardSocket';

const navItems = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/agents', label: 'Agents', icon: ShieldCheck },
  { to: '/servers', label: 'Servers', icon: Server },
  { to: '/profile', label: 'Profile', icon: UserRound },
];

export function Shell() {
  const [collapsed, setCollapsed] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const { accessToken } = useAuth();
  const { status } = useDashboardSocket(accessToken);

  const statusLabel =
    status === 'live' ? 'Live' : status === 'reconnecting' ? 'Reconnecting' : 'Offline';

  return (
    <div className="min-h-screen bg-[#070B14] text-[#E6EDF7]">
      <aside className={`fixed inset-y-0 left-0 z-40 flex flex-col border-r border-[#1F2B45] bg-[#0D1424] transition-[width] ${collapsed ? 'w-16' : 'w-56'}`}>
        <div className="flex h-16 items-center gap-3 border-b border-[#1F2B45] px-4">
          <ShieldCheck className="h-7 w-7 shrink-0 text-[#22D3EE]" aria-hidden="true" />
          {!collapsed && <span className="font-semibold">SentinelX</span>}
        </div>
        <nav className="flex-1 space-y-1 p-2" aria-label="Primary navigation">
          {navItems.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              className={({ isActive }) =>
                `relative flex h-10 items-center gap-3 rounded-[6px] px-3 text-sm transition-colors ${
                  isActive
                    ? 'bg-[#22D3EE14] text-[#E6EDF7]'
                    : 'text-[#8B98AD] hover:bg-[#141D31] hover:text-[#E6EDF7]'
                }`
              }
            >
              {({ isActive }) => (
                <>
                  {isActive && <span className="absolute left-0 h-6 w-0.5 rounded-r bg-[#22D3EE]" />}
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  {!collapsed && <span>{label}</span>}
                </>
              )}
            </NavLink>
          ))}
        </nav>
        <button
          type="button"
          onClick={() => setCollapsed((value) => !value)}
          className="m-2 flex h-9 items-center justify-center rounded-[6px] text-[#8B98AD] hover:bg-[#141D31] hover:text-[#E6EDF7] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22D3EE]"
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
        </button>
      </aside>

      <div className={`transition-[padding] ${collapsed ? 'pl-16' : 'pl-56'}`}>
        <header className="sticky top-0 z-30 flex h-16 items-center justify-between border-b border-[#1F2B45] bg-[#0D1424]/95 px-4 backdrop-blur">
          <div className="flex items-center gap-3">
            <select aria-label="Server" className="h-9 rounded-[6px] border border-[#1F2B45] bg-[#141D31] px-3 text-sm">
              <option value="">All servers</option>
            </select>
            <select aria-label="Time range" className="h-9 rounded-[6px] border border-[#1F2B45] bg-[#141D31] px-3 text-sm">
              <option>15m</option>
              <option>1h</option>
              <option>6h</option>
              <option>24h</option>
              <option>7d</option>
            </select>
          </div>
          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-2 text-xs text-[#8B98AD]" role="status">
              <span className={`h-2 w-2 rounded-full ${status === 'live' ? 'bg-[#34D399]' : status === 'reconnecting' ? 'bg-[#FBBF24]' : 'bg-[#8B98AD]'}`} />
              {statusLabel}
            </span>
            <button
              type="button"
              onClick={() => setNotificationsOpen(true)}
              className="relative flex h-9 w-9 items-center justify-center rounded-[6px] text-[#8B98AD] hover:bg-[#141D31] hover:text-[#E6EDF7]"
              aria-label="Open notifications"
            >
              <Bell className="h-4 w-4" />
            </button>
          </div>
        </header>
        <main className="mx-auto min-h-[calc(100vh-4rem)] max-w-[1920px] p-4 lg:p-6">
          <Outlet />
        </main>
      </div>

      {notificationsOpen && (
        <div className="fixed inset-0 z-50" role="dialog" aria-modal="true" aria-label="Notifications">
          <button className="absolute inset-0 bg-black/50" type="button" aria-label="Close notifications" onClick={() => setNotificationsOpen(false)} />
          <aside className="absolute right-0 top-0 h-full w-full max-w-sm border-l border-[#1F2B45] bg-[#141D31] p-4">
            <div className="mb-4 flex items-center justify-between">
              <h2 className="font-semibold">Notifications</h2>
              <button type="button" onClick={() => setNotificationsOpen(false)} className="text-sm text-[#8B98AD]">Close</button>
            </div>
            <div className="text-sm text-[#8B98AD]">No notifications available.</div>
          </aside>
        </div>
      )}
    </div>
  );
}
