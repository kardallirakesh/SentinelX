import { useEffect, useState } from 'react';
import {
  QueryClient,
  QueryClientProvider,
  useQuery,
} from '@tanstack/react-query';
import { BackgroundArtwork } from './components/layout/BackgroundArtwork';
import {
  TopNavBar,
  type BackendConnectionState,
  type NavSectionId,
} from './components/layout/TopNavBar';
import { SecurityOverviewHero } from './components/overview/SecurityOverviewHero';
import { ThreatActivityChart } from './components/telemetry/ThreatActivityChart';
import { ServerHealthStrip } from './components/telemetry/ServerHealthStrip';
import { RecentEventsPanel } from './components/events/RecentEventsPanel';
import { IncidentManagementPage } from './components/incidents/IncidentManagementPage';
import { AiInvestigationPage } from './components/investigation/AiInvestigationPage';
import { ResponseCentrePage } from './components/response/ResponseCentrePage';
import {
  DEMO_SECURITY_EVENTS,
  DEMO_SECURITY_POSTURE,
  DEMO_SERVER_HEALTH,
  DEMO_THREAT_RANGES,
} from './data/mockCommandCentre';
import { DEMO_INCIDENTS } from './data/mockIncidents';
import {
  fetchResponseCentreState,
  submitApprovalDecision,
} from './services/responseService';
import type {
  ApprovalDecisionPayload,
  ResponseCentreSnapshot,
} from './types/response';

type ActivePage = 'command-centre' | 'incidents' | 'investigation' | 'response';

const HASH_BY_SECTION: Record<NavSectionId, string> = {
  overview: '#overview',
  'threat-activity': '#threat-activity',
  'recent-events': '#incidents',
  'ai-investigation': '#ai-investigation',
  'response-status': '#response-status',
};

function resolveRouteFromHash(hash: string): {
  page: ActivePage;
  section: NavSectionId;
} {
  switch (hash) {
    case '#threat-activity':
      return { page: 'command-centre', section: 'threat-activity' };
    case '#incidents':
    case '#recent-events':
      return { page: 'incidents', section: 'recent-events' };
    case '#ai-investigation':
      return { page: 'investigation', section: 'ai-investigation' };
    case '#response-status':
      return { page: 'response', section: 'response-status' };
    default:
      return { page: 'command-centre', section: 'overview' };
  }
}

function syncUrlHash(section: NavSectionId) {
  if (typeof window === 'undefined') return;
  const targetHash = HASH_BY_SECTION[section];
  if (window.location.hash !== targetHash) {
    window.history.pushState(null, '', targetHash);
  }
}

const DISCONNECTED_FALLBACK_SNAPSHOT: ResponseCentreSnapshot = {
  backendConnected: false,
  recommendations: [],
  verifications: [],
  lastSyncedAtUtc: null,
  unavailableReason:
    'FastAPI response and verification endpoints are not connected. Actual records will appear here after FastAPI integration.',
};

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: 1,
    },
  },
});

/**
 * SentinelX application shell preserving M1-M3 pages while integrating the M4
 * Response & Verification Centre and synchronizing URL hash navigation.
 */
function SentinelXShell() {
  const [initialRoute] = useState(() =>
    typeof window !== 'undefined'
      ? resolveRouteFromHash(window.location.hash)
      : { page: 'command-centre' as ActivePage, section: 'overview' as NavSectionId },
  );

  const [activePage, setActivePage] = useState<ActivePage>(initialRoute.page);
  const [activeSection, setActiveSection] = useState<NavSectionId>(
    initialRoute.section,
  );
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>(
    DEMO_INCIDENTS[0].incidentId,
  );

  useEffect(() => {
    const handleHashOrHistoryChange = () => {
      const resolved = resolveRouteFromHash(window.location.hash);
      setActivePage(resolved.page);
      setActiveSection(resolved.section);

      if (resolved.section === 'threat-activity') {
        window.requestAnimationFrame(() => {
          document
            .getElementById('threat-activity')
            ?.scrollIntoView({ behavior: 'smooth' });
        });
      } else {
        window.scrollTo({ top: 0, behavior: 'smooth' });
      }
    };

    window.addEventListener('hashchange', handleHashOrHistoryChange);
    window.addEventListener('popstate', handleHashOrHistoryChange);
    return () => {
      window.removeEventListener('hashchange', handleHashOrHistoryChange);
      window.removeEventListener('popstate', handleHashOrHistoryChange);
    };
  }, []);

  const responseQuery = useQuery({
    queryKey: ['response-centre-state'],
    queryFn: fetchResponseCentreState,
  });

  const responseSnapshot =
    responseQuery.data ?? DISCONNECTED_FALLBACK_SNAPSHOT;
  const connectionState: BackendConnectionState =
    responseSnapshot.backendConnected ? 'connected' : 'demo';

  const selectedIncident =
    DEMO_INCIDENTS.find((item) => item.incidentId === selectedIncidentId) ??
    DEMO_INCIDENTS[0];

  const handleSelectNav = (section: NavSectionId) => {
    setActiveSection(section);
    syncUrlHash(section);

    if (section === 'recent-events') {
      setActivePage('incidents');
      window.scrollTo({ top: 0, behavior: 'smooth' });
      return;
    }

    if (section === 'ai-investigation') {
      setActivePage('investigation');
      window.scrollTo({ top: 0, behavior: 'smooth' });
      return;
    }

    if (section === 'response-status') {
      setActivePage('response');
      window.scrollTo({ top: 0, behavior: 'smooth' });
      return;
    }

    const wasDifferentPage = activePage !== 'command-centre';
    setActivePage('command-centre');

    if (section === 'overview') {
      window.scrollTo({ top: 0, behavior: 'smooth' });
      return;
    }

    const scrollTarget = () => {
      document.getElementById(section)?.scrollIntoView({ behavior: 'smooth' });
    };

    if (wasDifferentPage) {
      window.requestAnimationFrame(scrollTarget);
    } else {
      scrollTarget();
    }
  };

  const handleOpenInvestigation = (incidentId: string) => {
    setSelectedIncidentId(incidentId);
    setActivePage('investigation');
    setActiveSection('ai-investigation');
    syncUrlHash('ai-investigation');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleBackToIncidents = () => {
    setActivePage('incidents');
    setActiveSection('recent-events');
    syncUrlHash('recent-events');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleSubmitDecision = (payload: ApprovalDecisionPayload) => {
    void submitApprovalDecision(payload).catch(() => undefined);
  };

  return (
    <div className="relative min-h-screen bg-background text-on-background">
      <BackgroundArtwork />

      <div className="relative z-10 min-h-screen flex flex-col">
        <TopNavBar
          activeSection={activeSection}
          onSelectSection={handleSelectNav}
          connectionState={connectionState}
        />

        <main className="flex-1 max-w-[1440px] w-full mx-auto px-6 sm:px-8 lg:px-page-margin py-section flex flex-col gap-section">
          {activePage === 'command-centre' && (
            <>
              <SecurityOverviewHero posture={DEMO_SECURITY_POSTURE} />
              <ThreatActivityChart datasets={DEMO_THREAT_RANGES} />
              <ServerHealthStrip health={DEMO_SERVER_HEALTH} />
              <RecentEventsPanel events={DEMO_SECURITY_EVENTS} />
            </>
          )}

          {activePage === 'incidents' && (
            <IncidentManagementPage
              incidents={DEMO_INCIDENTS}
              selectedIncidentId={selectedIncident.incidentId}
              onSelectIncident={setSelectedIncidentId}
              onOpenInvestigation={handleOpenInvestigation}
            />
          )}

          {activePage === 'investigation' && (
            <AiInvestigationPage
              incidents={DEMO_INCIDENTS}
              selectedIncident={selectedIncident}
              onSelectIncident={setSelectedIncidentId}
              onBackToIncidents={handleBackToIncidents}
            />
          )}

          {activePage === 'response' && (
            <ResponseCentrePage
              snapshot={responseSnapshot}
              isLoading={responseQuery.isLoading}
              onSubmitDecision={handleSubmitDecision}
            />
          )}
        </main>
      </div>
    </div>
  );
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <SentinelXShell />
    </QueryClientProvider>
  );
}

export default App;
