import {
  ArrowRight,
  CheckCircle2,
  Clock,
  HelpCircle,
  Server,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import type {
  IncidentSeverity,
  IncidentStatus,
  SecurityIncident,
} from '../../types/incidents';

interface IncidentDetailPanelProps {
  incident: SecurityIncident;
  onOpenInvestigation: (incidentId: string) => void;
}

const SEVERITY_BADGE: Record<
  IncidentSeverity,
  { label: string; containerClass: string; dotClass: string }
> = {
  critical: {
    label: 'Critical',
    containerClass: 'bg-critical-container text-on-critical-container',
    dotClass: 'bg-critical',
  },
  high: {
    label: 'High',
    containerClass: 'bg-warning-container text-on-warning-container',
    dotClass: 'bg-warning',
  },
  medium: {
    label: 'Medium',
    containerClass: 'bg-secondary-container text-on-secondary-container',
    dotClass: 'bg-secondary',
  },
  low: {
    label: 'Low',
    containerClass: 'bg-primary-container text-on-primary-container',
    dotClass: 'bg-primary',
  },
};

const STATUS_BADGE: Record<
  IncidentStatus,
  { label: string; className: string }
> = {
  open: {
    label: 'Open',
    className: 'bg-surface-elevated text-on-surface border border-outline-bright',
  },
  investigating: {
    label: 'Investigating',
    className: 'bg-secondary-container text-on-secondary-container border border-secondary/30',
  },
  awaiting_approval: {
    label: 'Awaiting Approval',
    className: 'bg-warning-container text-on-warning-container border border-warning/30',
  },
  mitigated: {
    label: 'Mitigated (Demo)',
    className: 'bg-success-container text-on-success-container border border-success/30',
  },
};

/**
 * Detailed inspection view for a selected security incident, explicitly separating
 * confirmed SSH/audit telemetry from unverified investigation hypotheses.
 */
export function IncidentDetailPanel({
  incident,
  onOpenInvestigation,
}: IncidentDetailPanelProps) {
  const sev = SEVERITY_BADGE[incident.severity];
  const status = STATUS_BADGE[incident.status];

  return (
    <div className="rounded-lg bg-surface/90 border border-outline p-gutter-lg flex flex-col gap-gutter-lg">
      {/* Header & Action */}
      <div className="flex flex-wrap items-start justify-between gap-gutter-md pb-gutter-md border-b border-outline">
        <div className="flex flex-col gap-2 min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-mono-md text-primary tabular-nums">
              {incident.incidentId}
            </span>
            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full font-label text-label-sm ${sev.containerClass}`}
            >
              <span className={`w-1.5 h-1.5 rounded-full ${sev.dotClass}`} />
              <span>{sev.label}</span>
            </span>
            <span
              className={`inline-flex items-center px-2.5 py-0.5 rounded-full font-label text-label-sm ${status.className}`}
            >
              {status.label}
            </span>
          </div>

          <h2 className="font-headline text-headline-lg text-on-background text-balance">
            {incident.title}
          </h2>
          <p className="font-body text-body-md text-on-surface-muted text-pretty">
            {incident.summary}
          </p>
        </div>

        <button
          type="button"
          onClick={() => onOpenInvestigation(incident.incidentId)}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-[10px] bg-primary text-on-primary font-label text-label-lg transition-colors duration-state-change hover:bg-on-primary-container focus-visible:outline-2 focus-visible:outline-primary shrink-0"
        >
          <span>Open AI Investigation</span>
          <ArrowRight className="w-4 h-4" aria-hidden="true" />
        </button>
      </div>

      {/* Key Incident Metadata Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-gutter-md py-gutter-sm border-b border-outline">
        <div className="flex flex-col gap-1">
          <span className="font-label text-label-sm text-on-surface-muted flex items-center gap-1.5">
            <Server className="w-3.5 h-3.5 text-primary" aria-hidden="true" />
            <span>Affected Host</span>
          </span>
          <span className="font-mono text-mono-md text-on-background">
            {incident.affectedHost}
          </span>
        </div>

        <div className="flex flex-col gap-1">
          <span className="font-label text-label-sm text-on-surface-muted flex items-center gap-1.5">
            <Clock className="w-3.5 h-3.5 text-on-surface-muted" aria-hidden="true" />
            <span>Detected (UTC)</span>
          </span>
          <span className="font-mono text-mono-sm text-on-surface tabular-nums">
            {incident.detectedAtUtc}
          </span>
        </div>

        <div className="flex flex-col gap-1">
          <span className="font-label text-label-sm text-on-surface-muted flex items-center gap-1.5">
            <ShieldAlert className="w-3.5 h-3.5 text-warning" aria-hidden="true" />
            <span>Risk Score (Demo)</span>
          </span>
          <div className="flex items-center gap-2">
            <span className="font-mono text-mono-md text-on-background tabular-nums">
              {incident.riskScore} / 100
            </span>
            <div className="flex-1 h-1.5 rounded-full bg-background overflow-hidden max-w-[72px]">
              <div
                className={`h-full rounded-full ${
                  incident.riskScore >= 80
                    ? 'bg-critical'
                    : incident.riskScore >= 60
                      ? 'bg-warning'
                      : 'bg-primary'
                }`}
                style={{ width: `${incident.riskScore}%` }}
              />
            </div>
          </div>
        </div>

        <div className="flex flex-col gap-1">
          <span className="font-label text-label-sm text-on-surface-muted">
            Detection Rule
          </span>
          <span className="font-mono text-mono-sm text-secondary truncate" title={incident.ruleName}>
            {incident.ruleName}
          </span>
        </div>
      </div>

      {/* Confirmed Evidence vs. Investigation Hypotheses */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-gutter-md">
        <div className="rounded-[10px] bg-background-secondary/80 border border-outline p-gutter-md flex flex-col gap-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 font-label text-label-lg text-primary">
              <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Confirmed Evidence</span>
            </span>
            <span className="font-mono text-mono-sm text-on-surface-muted">
              Telemetry Facts
            </span>
          </div>
          <ul className="flex flex-col gap-2">
            {incident.confirmedEvidence.map((fact) => (
              <li
                key={fact}
                className="font-body text-body-sm text-on-surface pl-3 border-l-2 border-primary/60 text-pretty"
              >
                {fact}
              </li>
            ))}
          </ul>
        </div>

        <div className="rounded-[10px] bg-background-secondary/80 border border-outline p-gutter-md flex flex-col gap-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 font-label text-label-lg text-secondary">
              <HelpCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Investigation Hypotheses</span>
            </span>
            <span className="font-mono text-mono-sm text-secondary">
              Unverified · DEMO
            </span>
          </div>
          <ul className="flex flex-col gap-2">
            {incident.hypotheses.map((hypothesis) => (
              <li
                key={hypothesis}
                className="font-body text-body-sm text-on-surface-muted pl-3 border-l-2 border-secondary/60 text-pretty"
              >
                {hypothesis}
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* Correlated SSH & Audit Timeline */}
      <div className="flex flex-col gap-gutter-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-headline text-headline-md text-on-background">
            Correlated Evidence Timeline
          </h3>
          <span className="font-mono text-mono-sm text-on-surface-muted">
            {incident.timeline.length} entries · SSH &amp; Linux Audit
          </span>
        </div>

        <div className="relative pl-5 border-l border-outline-bright flex flex-col gap-4 ml-1.5">
          {incident.timeline.map((entry) => {
            const isConfirmed = entry.classification === 'confirmed';
            return (
              <div key={entry.id} className="relative flex flex-col gap-1.5">
                <span
                  className={`absolute -left-[25px] top-1.5 w-2.5 h-2.5 rounded-full border-2 border-surface ${
                    isConfirmed ? 'bg-primary' : 'bg-secondary'
                  }`}
                />

                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-title text-title-sm text-on-background">
                      {entry.title}
                    </span>
                    <span
                      className={`font-label text-[11px] px-2 py-0.5 rounded-full ${
                        isConfirmed
                          ? 'bg-primary-container text-on-primary-container'
                          : 'bg-secondary-container text-on-secondary-container'
                      }`}
                    >
                      {isConfirmed ? 'Confirmed Telemetry' : 'Hypothesis (Demo)'}
                    </span>
                  </div>
                  <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
                    {entry.timestampUtc}
                  </span>
                </div>

                <p className="font-body text-body-sm text-on-surface-muted">
                  {entry.detail}
                </p>

                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-mono-sm text-on-surface-muted">
                  <span>
                    Source: <span className="text-on-surface">{entry.sourcePath}</span>
                  </span>
                  <span>
                    Event ID: <span className="text-on-surface">{entry.eventId}</span>
                  </span>
                  {entry.auditEventId && (
                    <span>
                      audit_event_id:{' '}
                      <span className="text-primary">{entry.auditEventId}</span>
                    </span>
                  )}
                </div>

                {entry.rawLine && (
                  <div className="mt-1 flex items-start gap-2 rounded-sm bg-background border border-outline px-3 py-1.5">
                    <Terminal
                      className="w-3.5 h-3.5 text-primary shrink-0 mt-0.5"
                      aria-hidden="true"
                    />
                    <code className="font-mono text-mono-sm text-on-surface-muted break-all">
                      {entry.rawLine}
                    </code>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
