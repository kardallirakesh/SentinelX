import { useMemo, useState } from 'react';
import { FlaskConical, Search } from 'lucide-react';
import type {
  IncidentSeverity,
  IncidentStatus,
  SecurityIncident,
} from '../../types/incidents';
import { IncidentDetailPanel } from './IncidentDetailPanel';

interface IncidentManagementPageProps {
  incidents: SecurityIncident[];
  selectedIncidentId: string;
  onSelectIncident: (incidentId: string) => void;
  onOpenInvestigation: (incidentId: string) => void;
}

type SeverityFilter = 'all' | IncidentSeverity;
type StatusFilter = 'all' | IncidentStatus;

const SEVERITY_FILTERS: { id: SeverityFilter; label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'critical', label: 'Critical' },
  { id: 'high', label: 'High' },
  { id: 'medium', label: 'Medium' },
  { id: 'low', label: 'Low' },
];

const SEVERITY_ACCENT: Record<
  IncidentSeverity,
  { bar: string; pill: string; label: string }
> = {
  critical: {
    bar: 'bg-critical',
    pill: 'bg-critical-container text-on-critical-container',
    label: 'Critical',
  },
  high: {
    bar: 'bg-warning',
    pill: 'bg-warning-container text-on-warning-container',
    label: 'High',
  },
  medium: {
    bar: 'bg-secondary',
    pill: 'bg-secondary-container text-on-secondary-container',
    label: 'Medium',
  },
  low: {
    bar: 'bg-primary',
    pill: 'bg-primary-container text-on-primary-container',
    label: 'Low',
  },
};

const STATUS_LABELS: Record<IncidentStatus, string> = {
  open: 'Open',
  investigating: 'Investigating',
  awaiting_approval: 'Awaiting Approval',
  mitigated: 'Mitigated',
};

/**
 * Incident Management workspace allowing operators to search, filter by
 * severity/status, inspect correlated SSH & audit evidence, and pivot into AI Investigation.
 */
export function IncidentManagementPage({
  incidents,
  selectedIncidentId,
  onSelectIncident,
  onOpenInvestigation,
}: IncidentManagementPageProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');

  const severityCounts = useMemo(() => {
    const counts: Record<IncidentSeverity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    };
    for (const item of incidents) {
      counts[item.severity] += 1;
    }
    return counts;
  }, [incidents]);

  const filteredIncidents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return incidents.filter((item) => {
      if (severityFilter !== 'all' && item.severity !== severityFilter) {
        return false;
      }
      if (statusFilter !== 'all' && item.status !== statusFilter) {
        return false;
      }
      if (!q) return true;

      return (
        item.incidentId.toLowerCase().includes(q) ||
        item.title.toLowerCase().includes(q) ||
        item.affectedHost.toLowerCase().includes(q) ||
        item.ruleName.toLowerCase().includes(q) ||
        (item.sourceIp?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [incidents, searchQuery, severityFilter, statusFilter]);

  const activeIncident =
    filteredIncidents.find((item) => item.incidentId === selectedIncidentId) ??
    filteredIncidents[0] ??
    incidents.find((item) => item.incidentId === selectedIncidentId) ??
    incidents[0];

  return (
    <div className="sx-reveal sx-delay-1 flex flex-col gap-gutter-xl">
      {/* Page Header & Severity Totals */}
      <div className="flex flex-wrap items-end justify-between gap-gutter-lg pb-gutter-lg border-b border-outline">
        <div className="flex flex-col gap-gutter-sm">
          <div className="inline-flex items-center gap-2 self-start px-3 py-1 rounded-full bg-warning-container border border-outline-bright font-label text-label-sm text-on-warning-container">
            <FlaskConical className="w-3.5 h-3.5 text-warning shrink-0" aria-hidden="true" />
            <span>DEMO DATA · Simulated Incident Queue</span>
          </div>
          <h1 className="font-display text-display-lg-mobile sm:text-display-lg text-on-background">
            Incident Management
          </h1>
          <p className="font-body text-body-md text-on-surface-muted max-w-prose">
            Triage correlated SSH and Linux audit incidents, review confirmed telemetry
            against unverified hypotheses, and pivot to AI investigation.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-gutter-lg pl-gutter-md border-l border-outline">
          <div>
            <span className="block font-label text-label-sm text-on-surface-muted">
              Critical
            </span>
            <span className="font-mono text-headline-md text-critical tabular-nums">
              {severityCounts.critical}
            </span>
          </div>
          <div>
            <span className="block font-label text-label-sm text-on-surface-muted">
              High
            </span>
            <span className="font-mono text-headline-md text-warning tabular-nums">
              {severityCounts.high}
            </span>
          </div>
          <div>
            <span className="block font-label text-label-sm text-on-surface-muted">
              Medium
            </span>
            <span className="font-mono text-headline-md text-secondary tabular-nums">
              {severityCounts.medium}
            </span>
          </div>
          <div>
            <span className="block font-label text-label-sm text-on-surface-muted">
              Low
            </span>
            <span className="font-mono text-headline-md text-primary tabular-nums">
              {severityCounts.low}
            </span>
          </div>
        </div>
      </div>

      {/* Search & Filter Controls */}
      <div className="flex flex-wrap items-center justify-between gap-gutter-md">
        <div className="relative flex-1 min-w-[240px] max-w-md">
          <Search
            className="w-4 h-4 text-on-surface-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search by incident ID, host, IP, or rule..."
            aria-label="Search incidents"
            className="w-full pl-9 pr-3 py-2 rounded-[10px] bg-background-secondary border border-outline text-on-background placeholder:text-on-surface-muted font-body text-body-sm focus-visible:outline-2 focus-visible:outline-primary"
          />
        </div>

        <div className="flex flex-wrap items-center gap-gutter-md">
          <div
            role="tablist"
            aria-label="Filter incidents by severity"
            className="inline-flex flex-wrap items-center gap-1 p-1 rounded-[10px] bg-background-secondary border border-outline"
          >
            {SEVERITY_FILTERS.map((option) => {
              const selected = severityFilter === option.id;
              return (
                <button
                  key={option.id}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  onClick={() => setSeverityFilter(option.id)}
                  className={`px-2.5 py-1 rounded-sm font-label text-label-sm transition-colors duration-state-change ${
                    selected
                      ? 'bg-surface-elevated text-on-background border border-outline-bright'
                      : 'text-on-surface-muted hover:text-on-surface border border-transparent'
                  }`}
                >
                  {option.label}
                </button>
              );
            })}
          </div>

          <select
            aria-label="Filter incidents by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as StatusFilter)}
            className="px-3 py-2 rounded-[10px] bg-background-secondary border border-outline text-on-surface font-label text-label-sm focus-visible:outline-2 focus-visible:outline-primary"
          >
            <option value="all">All Statuses</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="awaiting_approval">Awaiting Approval</option>
            <option value="mitigated">Mitigated</option>
          </select>
        </div>
      </div>

      {/* Master-Detail Split View */}
      <div className="grid grid-cols-12 gap-gutter-xl items-start">
        {/* Left: Incident Queue */}
        <div className="col-span-12 lg:col-span-5 rounded-lg bg-background-secondary/70 border border-outline divide-y divide-outline overflow-hidden">
          {filteredIncidents.length === 0 ? (
            <div className="p-gutter-xl text-center flex flex-col items-center gap-2">
              <p className="font-body text-body-sm text-on-surface-muted">
                No demonstration incidents match the current filters.
              </p>
              <button
                type="button"
                onClick={() => {
                  setSearchQuery('');
                  setSeverityFilter('all');
                  setStatusFilter('all');
                }}
                className="font-label text-label-sm text-primary hover:underline"
              >
                Reset filters
              </button>
            </div>
          ) : (
            filteredIncidents.map((item) => {
              const isSelected = activeIncident?.incidentId === item.incidentId;
              const sev = SEVERITY_ACCENT[item.severity];

              return (
                <button
                  key={item.incidentId}
                  type="button"
                  onClick={() => onSelectIncident(item.incidentId)}
                  aria-current={isSelected ? 'true' : undefined}
                  className={`w-full text-left px-gutter-lg py-gutter-md flex items-start gap-3 transition-colors duration-state-change focus-visible:outline-2 focus-visible:outline-primary ${
                    isSelected
                      ? 'bg-surface-elevated/90'
                      : 'hover:bg-surface/60'
                  }`}
                >
                  <span
                    className={`w-1 self-stretch rounded-full shrink-0 mt-0.5 ${sev.bar}`}
                  />
                  <div className="flex-1 min-w-0 flex flex-col gap-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-mono-sm text-primary tabular-nums">
                        {item.incidentId}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded-full font-label text-[11px] ${sev.pill}`}
                      >
                        {sev.label}
                      </span>
                    </div>

                    <span className="font-title text-title-sm text-on-background text-pretty">
                      {item.title}
                    </span>

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5 font-mono text-mono-sm text-on-surface-muted">
                      <span>{item.affectedHost}</span>
                      <span className="tabular-nums">
                        Risk {item.riskScore} · {STATUS_LABELS[item.status]}
                      </span>
                    </div>
                    <span className="font-mono text-[11px] text-on-surface-muted tabular-nums">
                      {item.detectedAtUtc}
                    </span>
                  </div>
                </button>
              );
            })
          )}
        </div>

        {/* Right: Detailed Incident View */}
        <div className="col-span-12 lg:col-span-7">
          {activeIncident && (
            <IncidentDetailPanel
              incident={activeIncident}
              onOpenInvestigation={onOpenInvestigation}
            />
          )}
        </div>
      </div>
    </div>
  );
}
