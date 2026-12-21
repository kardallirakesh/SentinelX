import { Radio, WifiOff } from 'lucide-react';

export type NavSectionId =
  | 'overview'
  | 'threat-activity'
  | 'recent-events'
  | 'ai-investigation'
  | 'response-status'
  | 'server-health';

export type BackendConnectionState = 'connected' | 'reconnecting' | 'demo';

interface NavItem {
  id: NavSectionId;
  label: string;
  href: string;
  planned?: boolean;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Command Centre', href: '#overview' },
  { id: 'threat-activity', label: 'Live Monitoring', href: '#threat-activity' },
  { id: 'recent-events', label: 'Incidents', href: '#incidents' },
  { id: 'ai-investigation', label: 'AI Investigation', href: '#ai-investigation' },
  { id: 'response-status', label: 'Response Centre', href: '#response-status', planned: true },
  { id: 'server-health', label: 'Server Health', href: '#server-health' },
];

const MOBILE_PAGE_ITEMS: { id: NavSectionId; label: string }[] = [
  { id: 'overview', label: 'Command Centre' },
  { id: 'recent-events', label: 'Incidents' },
  { id: 'ai-investigation', label: 'AI Investigation' },
];

interface TopNavBarProps {
  activeSection: NavSectionId;
  onSelectSection: (section: NavSectionId) => void;
  connectionState: BackendConnectionState;
}

const CONNECTION_BADGE_MAP: Record<
  BackendConnectionState,
  {
    label: string;
    dotClass: string;
    textClass: string;
    isConnected: boolean;
  }
> = {
  connected: {
    label: 'Backend Connected',
    dotClass: 'bg-success',
    textClass: 'text-on-surface-muted',
    isConnected: true,
  },
  reconnecting: {
    label: 'Reconnecting',
    dotClass: 'bg-warning',
    textClass: 'text-on-warning-container',
    isConnected: false,
  },
  demo: {
    label: 'Demo Mode · Awaiting Backend',
    dotClass: 'bg-warning',
    textClass: 'text-on-surface-muted',
    isConnected: false,
  },
};

/**
 * Sticky Command Centre navigation bar with brand identity, section/page
 * switching, mobile page switcher, and backend connectivity status indicator.
 */
export function TopNavBar({
  activeSection,
  onSelectSection,
  connectionState,
}: TopNavBarProps) {
  const status = CONNECTION_BADGE_MAP[connectionState];

  return (
    <header className="sticky top-0 z-30 border-b border-outline bg-background/95 backdrop-blur-sm">
      <div className="max-w-[1440px] mx-auto px-6 sm:px-8 lg:px-page-margin h-20 flex items-center justify-between gap-gutter-lg">
        {/* Brand Mark */}
        <a
          href="#overview"
          onClick={(e) => {
            e.preventDefault();
            onSelectSection('overview');
          }}
          className="flex items-center gap-3 shrink-0 focus-visible:outline-2 focus-visible:outline-primary rounded-sm"
        >
          <svg
            width="32"
            height="32"
            viewBox="0 0 32 32"
            fill="none"
            aria-hidden="true"
            className="shrink-0"
          >
            <rect
              x="2"
              y="2"
              width="28"
              height="28"
              rx="7"
              fill="#0A0D14"
              stroke="#1E2636"
              strokeWidth="1.2"
            />
            <path
              d="M9.5 9.5L16 16M16 16L22.5 22.5M22.5 9.5L16 16"
              stroke="#66E6FF"
              strokeWidth="2.2"
              strokeLinecap="round"
            />
            <path
              d="M16 16L9.5 22.5"
              stroke="#9B8CFF"
              strokeWidth="2.2"
              strokeLinecap="round"
            />
            <circle cx="16" cy="16" r="2.2" fill="#F4F5FA" />
          </svg>
          <span className="font-headline font-semibold text-[25px] leading-none tracking-[-0.03em] text-on-background">
            SentinelX
          </span>
        </a>

        {/* Desktop Primary Navigation */}
        <nav
          aria-label="Primary navigation"
          className="hidden md:flex items-center gap-gutter-lg min-w-0 overflow-x-auto"
        >
          {NAV_ITEMS.map((item) => {
            const isActive = activeSection === item.id;
            if (item.planned) {
              return (
                <span
                  key={item.id}
                  aria-disabled="true"
                  title="Response Centre (Planned in M4)"
                  className="py-[29px] font-label text-label-lg whitespace-nowrap text-on-surface-muted/45 cursor-not-allowed select-none"
                >
                  {item.label}
                </span>
              );
            }

            return (
              <a
                key={item.id}
                href={item.href}
                aria-current={isActive ? 'page' : undefined}
                onClick={(e) => {
                  e.preventDefault();
                  onSelectSection(item.id);
                }}
                className={`relative py-[29px] font-label text-label-lg whitespace-nowrap transition-colors duration-state-change ease-state-change ${
                  isActive
                    ? 'text-on-background'
                    : 'text-on-surface-muted hover:text-on-background'
                }`}
              >
                <span>{item.label}</span>
                {isActive && (
                  <span className="absolute bottom-0 left-0 right-0 h-0.5 bg-primary rounded-full" />
                )}
              </a>
            );
          })}
        </nav>

        {/* Honest Connectivity Status */}
        <div className="flex items-center shrink-0">
          <div
            role="status"
            aria-label={status.label}
            className={`flex items-center gap-2 font-label text-label-sm sm:text-label-lg ${status.textClass}`}
          >
            {status.isConnected ? (
              <Radio className="w-3.5 h-3.5 text-success shrink-0" aria-hidden="true" />
            ) : (
              <WifiOff className="w-3.5 h-3.5 text-warning shrink-0" aria-hidden="true" />
            )}
            <span
              className={`inline-block w-2 h-2 rounded-full shrink-0 ${status.dotClass}`}
            />
            <span className="hidden lg:inline">{status.label}</span>
            <span className="lg:hidden">
              {status.isConnected ? 'Live' : 'Demo'}
            </span>
          </div>
        </div>
      </div>

      {/* Mobile View Switcher */}
      <nav
        aria-label="Mobile page navigation"
        className="md:hidden border-t border-outline px-6 py-2 flex items-center gap-2 overflow-x-auto"
      >
        {MOBILE_PAGE_ITEMS.map((item) => {
          const isActive = activeSection === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectSection(item.id)}
              className={`px-3 py-1 rounded-sm font-label text-label-sm whitespace-nowrap transition-colors duration-state-change ${
                isActive
                  ? 'bg-surface-elevated text-primary border border-outline-bright'
                  : 'text-on-surface-muted hover:text-on-surface'
              }`}
            >
              {item.label}
            </button>
          );
        })}
      </nav>
    </header>
  );
}
