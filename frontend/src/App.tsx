import { useState } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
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
import {
  DEMO_SECURITY_EVENTS,
  DEMO_SECURITY_POSTURE,
  DEMO_SERVER_HEALTH,
  DEMO_THREAT_RANGES,
} from './data/mockCommandCentre';
import { DEMO_INCIDENTS } from './data/mockIncidents';

type ActivePage = 'command-centre' | 'incidents' | 'investigation';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: 1,
    },
  },
});

/**
 * SentinelX application shell preserving the M2 Command Centre while connecting
 * M3 Incident Management and AI Investigation workspaces.
 */
function SentinelXShell() {
  const [activePage, setActivePage] = useState<ActivePage>('command-centre');
  const [activeSection, setActiveSection] = useState<NavSectionId>('overview');
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>(
    DEMO_INCIDENTS[0].incidentId,
  );

  const connectionState: BackendConnectionState = 'demo';

  const selectedIncident =
    DEMO_INCIDENTS.find((item) => item.incidentId === selectedIncidentId) ??
    DEMO_INCIDENTS[0];

  const handleSelectNav = (section: NavSectionId) => {
    setActiveSection(section);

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
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleBackToIncidents = () => {
    setActivePage('incidents');
    setActiveSection('recent-events');
    window.scrollTo({ top: 0, behavior: 'smooth' });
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
