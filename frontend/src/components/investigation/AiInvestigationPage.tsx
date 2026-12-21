import { useState } from 'react';
import {
  ArrowLeft,
  BrainCircuit,
  CheckCircle2,
  FlaskConical,
  HelpCircle,
  Lock,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import type {
  InvestigationStatus,
  SecurityIncident,
} from '../../types/incidents';
import { EvidenceRelationshipGraph } from './EvidenceRelationshipGraph';

interface AiInvestigationPageProps {
  incidents: SecurityIncident[];
  selectedIncident: SecurityIncident;
  onSelectIncident: (incidentId: string) => void;
  onBackToIncidents: () => void;
}

const INVESTIGATION_STATUS_BADGE: Record<
  InvestigationStatus,
  string
> = {
  awaiting_review:
    'bg-warning-container text-on-warning-container border border-warning/30',
  in_progress:
    'bg-secondary-container text-on-secondary-container border border-secondary/30',
  draft_ready:
    'bg-primary-container text-on-primary-container border border-primary/30',
};

/**
 * AI Investigation workspace presenting simulated AI findings, confidence
 * rationale, interactive evidence graph, risk factors, and allowlisted
 * defensive action recommendations without claiming live LLM execution.
 */
export function AiInvestigationPage({
  incidents,
  selectedIncident,
  onSelectIncident,
  onBackToIncidents,
}: AiInvestigationPageProps) {
  const [previewedActionId, setPreviewedActionId] = useState<string | null>(
    null,
  );
  const { investigation } = selectedIncident;

  return (
    <div className="sx-reveal sx-delay-1 flex flex-col gap-gutter-xl">
      {/* Workspace Header & Incident Switcher */}
      <div className="flex flex-wrap items-start justify-between gap-gutter-lg pb-gutter-lg border-b border-outline">
        <div className="flex flex-col gap-gutter-sm">
          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={onBackToIncidents}
              className="inline-flex items-center gap-1.5 font-label text-label-sm text-primary hover:underline focus-visible:outline-2 focus-visible:outline-primary rounded-sm"
            >
              <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Back to Incident Management</span>
            </button>
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-warning-container border border-outline-bright font-label text-label-sm text-on-warning-container">
              <FlaskConical className="w-3.5 h-3.5 text-warning shrink-0" aria-hidden="true" />
              <span>DEMO AI INVESTIGATION · No Live LLM Connected</span>
            </span>
          </div>

          <h1 className="font-display text-display-lg-mobile sm:text-display-lg text-on-background">
            AI Investigation
          </h1>
          <p className="font-body text-body-md text-on-surface-muted max-w-prose">
            Simulated investigation findings and correlation evidence for{' '}
            <span className="font-mono text-mono-md text-primary">
              {selectedIncident.incidentId}
            </span>{' '}
            on{' '}
            <span className="font-mono text-mono-md text-on-surface">
              {selectedIncident.affectedHost}
            </span>
            . AI hypotheses are separated from confirmed log facts.
          </p>
        </div>

        <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-gutter-md">
          <select
            aria-label="Select incident to investigate"
            value={selectedIncident.incidentId}
            onChange={(e) => {
              setPreviewedActionId(null);
              onSelectIncident(e.target.value);
            }}
            className="px-3 py-2 rounded-[10px] bg-background-secondary border border-outline text-on-surface font-mono text-mono-sm focus-visible:outline-2 focus-visible:outline-primary"
          >
            {incidents.map((item) => (
              <option key={item.incidentId} value={item.incidentId}>
                {item.incidentId} · {item.affectedHost} ({item.severity.toUpperCase()})
              </option>
            ))}
          </select>

          <span
            className={`inline-flex items-center justify-center px-3 py-2 rounded-[10px] font-label text-label-sm ${INVESTIGATION_STATUS_BADGE[investigation.status]}`}
          >
            {investigation.statusLabel}
          </span>
        </div>
      </div>

      {/* Confidence Explanation Strip */}
      <div className="rounded-lg bg-surface/80 border border-outline px-gutter-lg py-gutter-md flex flex-col md:flex-row md:items-center justify-between gap-gutter-md">
        <div className="flex items-start gap-3">
          <BrainCircuit
            className="w-5 h-5 text-secondary shrink-0 mt-0.5"
            aria-hidden="true"
          />
          <div className="flex flex-col gap-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-label text-label-lg text-on-background">
                Confidence Assessment · {investigation.overallConfidence}%
              </span>
              <span className="font-mono text-mono-sm text-secondary">
                {investigation.modelLabel}
              </span>
            </div>
            <p className="font-body text-body-sm text-on-surface-muted text-pretty">
              {investigation.confidenceExplanation}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          <div className="w-32 h-2 rounded-full bg-background overflow-hidden border border-outline">
            <div
              className="h-full bg-gradient-to-r from-primary to-secondary rounded-full"
              style={{ width: `${investigation.overallConfidence}%` }}
            />
          </div>
          <span className="font-mono text-mono-md text-primary tabular-nums">
            {investigation.overallConfidence}%
          </span>
        </div>
      </div>

      {/* Top Grid: Summary + AI Findings (5 cols) | Evidence Graph (7 cols) */}
      <div className="grid grid-cols-12 gap-gutter-xl items-stretch">
        <div className="col-span-12 lg:col-span-5 rounded-lg bg-surface border border-outline p-gutter-lg flex flex-col gap-gutter-lg">
          <div className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="font-label text-label-sm text-on-surface-muted">
                Incident Summary
              </span>
              <span className="font-mono text-mono-sm text-primary">
                {selectedIncident.incidentId}
              </span>
            </div>
            <h2 className="font-headline text-headline-md text-on-background">
              {selectedIncident.title}
            </h2>
            <p className="font-body text-body-sm text-on-surface-muted text-pretty">
              {investigation.executiveSummary}
            </p>
          </div>

          {/* AI-Generated Findings (Confirmed vs Hypothesis) */}
          <div className="flex flex-col gap-3 pt-gutter-md border-t border-outline">
            <div className="flex items-center justify-between gap-2">
              <span className="font-label text-label-lg text-on-background">
                Investigation Findings (DEMO)
              </span>
              <span className="font-mono text-mono-sm text-on-surface-muted">
                {investigation.findings.length} items
              </span>
            </div>

            <div className="flex flex-col gap-3">
              {investigation.findings.map((finding) => {
                const isFact = finding.classification === 'confirmed';
                return (
                  <div
                    key={finding.id}
                    className="rounded-[10px] bg-background-secondary/80 border border-outline p-3 flex flex-col gap-1.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span
                        className={`inline-flex items-center gap-1.5 font-label text-[11px] px-2 py-0.5 rounded-full ${
                          isFact
                            ? 'bg-primary-container text-on-primary-container'
                            : 'bg-secondary-container text-on-secondary-container'
                        }`}
                      >
                        {isFact ? (
                          <CheckCircle2 className="w-3 h-3" aria-hidden="true" />
                        ) : (
                          <HelpCircle className="w-3 h-3" aria-hidden="true" />
                        )}
                        <span>
                          {isFact ? 'Confirmed Fact' : 'AI Hypothesis (DEMO)'}
                        </span>
                      </span>
                      <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
                        {finding.confidencePercent}% conf
                      </span>
                    </div>
                    <p className="font-body text-body-sm text-on-surface text-pretty">
                      {finding.statement}
                    </p>
                    <span className="font-body text-[12px] text-on-surface-muted">
                      Rationale: {finding.rationale}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        <div className="col-span-12 lg:col-span-7 flex flex-col">
          <EvidenceRelationshipGraph
            key={selectedIncident.incidentId}
            incidentId={selectedIncident.incidentId}
            nodes={investigation.graphNodes}
            edges={investigation.graphEdges}
            confidencePercent={investigation.overallConfidence}
          />
        </div>
      </div>

      {/* Middle Band: Risk Assessment Factors + Correlated Events */}
      <div className="grid grid-cols-12 gap-gutter-xl items-start">
        {/* Risk Assessment */}
        <div className="col-span-12 lg:col-span-5 rounded-lg bg-background-secondary/70 border border-outline p-gutter-lg flex flex-col gap-gutter-md">
          <div className="flex items-baseline justify-between gap-2">
            <h2 className="font-headline text-headline-md text-on-background">
              Risk Assessment (DEMO)
            </h2>
            <span className="font-mono text-headline-md text-primary tabular-nums">
              {selectedIncident.riskScore} / 100
            </span>
          </div>

          <div className="flex flex-col gap-3">
            {investigation.riskFactors.map((factor) => {
              const isConfirmed = factor.classification === 'confirmed';
              return (
                <div
                  key={factor.id}
                  className="flex flex-col gap-1 pb-3 border-b border-outline last:border-b-0 last:pb-0"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-title text-title-sm text-on-surface">
                      {factor.label}
                    </span>
                    <span className="font-mono text-mono-sm text-primary tabular-nums">
                      +{factor.points} pts
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-body text-body-sm text-on-surface-muted">
                      {factor.detail}
                    </span>
                    <span
                      className={`font-label text-[11px] px-2 py-0.5 rounded-full shrink-0 ${
                        isConfirmed
                          ? 'bg-primary-container text-on-primary-container'
                          : 'bg-secondary-container text-on-secondary-container'
                      }`}
                    >
                      {isConfirmed ? 'Confirmed' : 'Hypothesis'}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Correlated Security Events */}
        <div className="col-span-12 lg:col-span-7 rounded-lg bg-background-secondary/70 border border-outline p-gutter-lg flex flex-col gap-gutter-md">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h2 className="font-headline text-headline-md text-on-background">
              Correlated Security Events
            </h2>
            <span className="font-mono text-mono-sm text-on-surface-muted">
              {selectedIncident.timeline.length} linked records
            </span>
          </div>

          <div className="divide-y divide-outline">
            {selectedIncident.timeline.map((evt) => (
              <div
                key={evt.id}
                className="py-3 first:pt-0 last:pb-0 flex flex-col gap-1"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-title text-title-sm text-on-background">
                    {evt.title}
                  </span>
                  <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
                    {evt.timestampUtc}
                  </span>
                </div>
                <p className="font-body text-body-sm text-on-surface-muted">
                  {evt.detail}
                </p>
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-mono-sm text-on-surface-muted">
                  <span>{evt.sourcePath}</span>
                  <span>event_id: {evt.eventId}</span>
                  {evt.auditEventId && (
                    <span className="text-primary">
                      audit_event_id: {evt.auditEventId}
                    </span>
                  )}
                </div>
                {evt.rawLine && (
                  <div className="mt-1 flex items-start gap-2 rounded-sm bg-background border border-outline px-2.5 py-1.5">
                    <Terminal
                      className="w-3.5 h-3.5 text-primary shrink-0 mt-0.5"
                      aria-hidden="true"
                    />
                    <code className="font-mono text-mono-sm text-on-surface-muted break-all">
                      {evt.rawLine}
                    </code>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Recommended Defensive Actions (Policy-Gated / No Fake Execution) */}
      <div className="rounded-lg bg-surface border border-outline p-gutter-lg flex flex-col gap-gutter-md">
        <div className="flex flex-wrap items-center justify-between gap-2 pb-gutter-sm border-b border-outline">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-primary" aria-hidden="true" />
            <h2 className="font-headline text-headline-md text-on-background">
              Recommended Defensive Actions (DEMO)
            </h2>
          </div>
          <span className="inline-flex items-center gap-1.5 font-mono text-mono-sm text-on-surface-muted">
            <Lock className="w-3.5 h-3.5 text-warning" aria-hidden="true" />
            <span>Execution requires FastAPI approval &amp; VM verification</span>
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-gutter-md">
          {investigation.recommendedActions.map((action) => {
            const isPreviewed = previewedActionId === action.id;
            return (
              <div
                key={action.id}
                className="rounded-[10px] bg-background-secondary/80 border border-outline p-gutter-md flex flex-col justify-between gap-3"
              >
                <div className="flex flex-col gap-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-mono-sm text-primary">
                      {action.actionType}
                    </span>
                    <span
                      className={`font-label text-[11px] px-2 py-0.5 rounded-full ${
                        action.requiresHumanApproval
                          ? 'bg-warning-container text-on-warning-container'
                          : 'bg-surface-elevated text-on-surface-muted border border-outline'
                      }`}
                    >
                      {action.requiresHumanApproval
                        ? 'Requires Operator Approval'
                        : 'Read-only Check'}
                    </span>
                  </div>

                  <h3 className="font-title text-title-sm text-on-background">
                    {action.title}
                  </h3>
                  <p className="font-body text-body-sm text-on-surface-muted">
                    {action.rationale}
                  </p>
                  <div className="font-mono text-mono-sm text-on-surface-muted flex flex-col gap-0.5">
                    <span>
                      Target: <span className="text-on-surface">{action.target}</span>
                    </span>
                    <span>Scope: {action.scopeOrTtl}</span>
                  </div>
                </div>

                <div className="pt-2 border-t border-outline flex flex-col gap-2">
                  <button
                    type="button"
                    onClick={() =>
                      setPreviewedActionId(isPreviewed ? null : action.id)
                    }
                    className="self-start px-3 py-1.5 rounded-sm bg-surface-elevated border border-outline-bright text-on-surface font-label text-label-sm transition-colors duration-state-change hover:border-primary hover:text-primary focus-visible:outline-2 focus-visible:outline-primary"
                  >
                    {isPreviewed
                      ? 'Hide Policy Preview'
                      : 'Inspect Execution Policy (Demo)'}
                  </button>

                  {isPreviewed && (
                    <p className="font-body text-[12px] text-on-warning-container bg-warning-container/60 border border-warning/30 rounded-sm px-2.5 py-2">
                      Demo notice: Allowlisted commands are not executed from the browser.
                      In production, FastAPI validates operator approval, dispatches the
                      command to the Ubuntu agent, and reports independent system-state
                      verification.
                    </p>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
