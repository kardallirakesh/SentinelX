import { useState } from 'react';
import {
  CheckCircle2,
  Eye,
  HelpCircle,
  Terminal,
  XCircle,
} from 'lucide-react';
import type {
  IndependentVerificationRecord,
  VerificationResultStatus,
} from '../../types/response';

interface VerificationCentreSectionProps {
  backendConnected: boolean;
  verifications: IndependentVerificationRecord[];
}

type VerificationFilter = 'all' | VerificationResultStatus;

const RESULT_FILTERS: { id: VerificationFilter; label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'verified', label: 'Verified' },
  { id: 'failed', label: 'Failed' },
  { id: 'inconclusive', label: 'Inconclusive' },
];

const RESULT_STYLES: Record<
  VerificationResultStatus,
  {
    label: string;
    badgeClass: string;
    description: string;
  }
> = {
  verified: {
    label: 'Verified',
    badgeClass: 'bg-success-container text-on-success-container border border-success/30',
    description: 'Observed Linux system state matches expected defensive state.',
  },
  failed: {
    label: 'Failed',
    badgeClass: 'bg-critical-container text-on-critical-container border border-critical/30',
    description: 'Observed system state contradicts expected post-action state.',
  },
  inconclusive: {
    label: 'Inconclusive',
    badgeClass: 'bg-warning-container text-on-warning-container border border-warning/30',
    description: 'Read-only inspection could not confirm or refute state change.',
  },
};

/**
 * Independent Verification Centre displaying read-only system-state proof
 * separate from command execution exit codes.
 */
export function VerificationCentreSection({
  backendConnected,
  verifications,
}: VerificationCentreSectionProps) {
  const [resultFilter, setResultFilter] = useState<VerificationFilter>('all');
  const hasRecords = verifications.length > 0;

  const visibleRecords =
    resultFilter === 'all'
      ? verifications
      : verifications.filter((record) => record.result === resultFilter);

  return (
    <section
      aria-labelledby="verification-centre-heading"
      className="flex flex-col gap-gutter-lg pt-gutter-lg border-t border-outline"
    >
      <div className="flex flex-wrap items-end justify-between gap-gutter-md">
        <div className="flex flex-col gap-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2
              id="verification-centre-heading"
              className="font-headline text-headline-lg text-on-background"
            >
              Verification Centre
            </h2>
            <span className="font-mono text-mono-sm px-2 py-0.5 rounded bg-surface border border-outline text-primary">
              Independent State Check
            </span>
          </div>
          <p className="font-body text-body-sm text-on-surface-muted max-w-prose">
            A successful command exit code is never treated as proof. Verification
            inspects the actual Linux system state after execution.
          </p>
        </div>

        {/* Result Filter Tabs */}
        <div
          role="tablist"
          aria-label="Filter verification results"
          className="inline-flex flex-wrap items-center gap-1 p-1 rounded-[10px] bg-background-secondary border border-outline"
        >
          {RESULT_FILTERS.map((option) => {
            const isSelected = resultFilter === option.id;
            return (
              <button
                key={option.id}
                type="button"
                role="tab"
                disabled={!hasRecords}
                aria-disabled={!hasRecords}
                aria-selected={isSelected}
                title={
                  hasRecords
                    ? undefined
                    : 'Filters become active once FastAPI returns real verification records'
                }
                onClick={() => {
                  if (hasRecords) {
                    setResultFilter(option.id);
                  }
                }}
                className={`px-2.5 py-1 rounded-sm font-label text-label-sm transition-colors duration-state-change ${
                  !hasRecords
                    ? isSelected
                      ? 'bg-surface-elevated/60 text-on-surface-muted/60 border border-outline cursor-not-allowed'
                      : 'text-on-surface-muted/40 border border-transparent cursor-not-allowed'
                    : isSelected
                      ? 'bg-surface-elevated text-on-background border border-outline-bright'
                      : 'text-on-surface-muted hover:text-on-surface border border-transparent'
                }`}
              >
                {option.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* Verification Outcome Semantics */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-gutter-md">
        <div className="rounded-[10px] bg-background-secondary/70 border border-outline p-gutter-md flex items-start gap-2.5">
          <CheckCircle2 className="w-4 h-4 text-success shrink-0 mt-0.5" aria-hidden="true" />
          <div className="flex flex-col gap-0.5">
            <span className="font-label text-label-sm text-on-success-container">
              {RESULT_STYLES.verified.label}
            </span>
            <span className="font-body text-[12px] text-on-surface-muted">
              {RESULT_STYLES.verified.description}
            </span>
          </div>
        </div>

        <div className="rounded-[10px] bg-background-secondary/70 border border-outline p-gutter-md flex items-start gap-2.5">
          <XCircle className="w-4 h-4 text-critical shrink-0 mt-0.5" aria-hidden="true" />
          <div className="flex flex-col gap-0.5">
            <span className="font-label text-label-sm text-on-critical-container">
              {RESULT_STYLES.failed.label}
            </span>
            <span className="font-body text-[12px] text-on-surface-muted">
              {RESULT_STYLES.failed.description}
            </span>
          </div>
        </div>

        <div className="rounded-[10px] bg-background-secondary/70 border border-outline p-gutter-md flex items-start gap-2.5">
          <HelpCircle className="w-4 h-4 text-warning shrink-0 mt-0.5" aria-hidden="true" />
          <div className="flex flex-col gap-0.5">
            <span className="font-label text-label-sm text-on-warning-container">
              {RESULT_STYLES.inconclusive.label}
            </span>
            <span className="font-body text-[12px] text-on-surface-muted">
              {RESULT_STYLES.inconclusive.description}
            </span>
          </div>
        </div>
      </div>

      {/* Records or Honest Awaiting-Integration State */}
      {visibleRecords.length === 0 ? (
        <div className="rounded-lg bg-surface/90 border border-outline p-gutter-lg flex flex-col gap-gutter-lg">
          <div className="flex items-start gap-3 pb-gutter-md border-b border-outline">
            <Eye className="w-5 h-5 text-primary shrink-0 mt-0.5" aria-hidden="true" />
            <div className="flex flex-col gap-1">
              <span className="font-title text-title-sm text-on-background">
                {backendConnected
                  ? `No ${resultFilter === 'all' ? '' : `${resultFilter} `}verification records returned`
                  : 'Independent Verification Awaiting FastAPI Integration'}
              </span>
              <p className="font-body text-body-sm text-on-surface-muted max-w-prose">
                {backendConnected
                  ? 'No independent verification records match the selected outcome filter.'
                  : 'Verification evidence is only populated from real backend and Linux agent state checks. No synthetic verification outputs are shown while disconnected.'}
              </p>
            </div>
          </div>

          {/* 7 Required Verification Inspection Fields */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-gutter-md">
            <div>
              <span className="block font-label text-label-sm text-on-surface-muted">
                1. Incident &amp; Action ID
              </span>
              <span className="font-mono text-mono-sm text-on-surface-muted">
                — Awaiting FastAPI record
              </span>
            </div>
            <div>
              <span className="block font-label text-label-sm text-on-surface-muted">
                2. Expected System State
              </span>
              <span className="font-body text-body-sm text-on-surface-muted">
                — Awaiting FastAPI record
              </span>
            </div>
            <div>
              <span className="block font-label text-label-sm text-on-surface-muted">
                3. Actual Observed State
              </span>
              <span className="font-body text-body-sm text-on-surface-muted">
                — Awaiting Linux inspection
              </span>
            </div>
            <div>
              <span className="block font-label text-label-sm text-on-surface-muted">
                4. Verification Method
              </span>
              <span className="font-mono text-mono-sm text-on-surface-muted">
                — Read-only host check
              </span>
            </div>
            <div>
              <span className="block font-label text-label-sm text-on-surface-muted">
                5. Verification Timestamp
              </span>
              <span className="font-mono text-mono-sm text-on-surface-muted">
                — UTC timestamp pending
              </span>
            </div>
            <div className="lg:col-span-2">
              <span className="block font-label text-label-sm text-on-surface-muted">
                6. Verification Evidence
              </span>
              <span className="font-mono text-mono-sm text-on-surface-muted">
                — Awaiting observed firewall/system output
              </span>
            </div>
            <div>
              <span className="block font-label text-label-sm text-on-surface-muted">
                7. Outcome
              </span>
              <span className="font-mono text-mono-sm text-warning">
                Unavailable (Disconnected)
              </span>
            </div>
          </div>
        </div>
      ) : (
        <div className="flex flex-col gap-gutter-md">
          {visibleRecords.map((record) => {
            const outcome = RESULT_STYLES[record.result];
            return (
              <article
                key={record.verificationId}
                className="rounded-lg bg-surface border border-outline p-gutter-lg flex flex-col gap-gutter-md"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 pb-gutter-sm border-b border-outline">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-mono-md text-primary">
                      {record.verificationId}
                    </span>
                    <span className="font-mono text-mono-sm text-on-surface-muted">
                      {record.incidentId} · {record.actionId}
                    </span>
                    <span
                      className={`px-2.5 py-0.5 rounded-full font-label text-label-sm ${outcome.badgeClass}`}
                    >
                      {outcome.label}
                    </span>
                  </div>
                  <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
                    {record.verifiedAtUtc}
                  </span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-gutter-md">
                  <div>
                    <span className="block font-label text-label-sm text-on-surface-muted">
                      Target Host
                    </span>
                    <span className="font-mono text-mono-sm text-on-background">
                      {record.targetServer}
                    </span>
                  </div>
                  <div>
                    <span className="block font-label text-label-sm text-on-surface-muted">
                      Verification Method
                    </span>
                    <span className="font-mono text-mono-sm text-on-surface">
                      {record.verificationMethod}
                    </span>
                  </div>
                  <div>
                    <span className="block font-label text-label-sm text-on-surface-muted">
                      Expected System State
                    </span>
                    <span className="font-body text-body-sm text-on-surface">
                      {record.expectedState}
                    </span>
                  </div>
                  <div>
                    <span className="block font-label text-label-sm text-on-surface-muted">
                      Observed System State
                    </span>
                    <span className="font-body text-body-sm text-on-surface">
                      {record.observedState}
                    </span>
                  </div>
                </div>

                <div className="flex items-start gap-2 rounded-sm bg-background border border-outline px-3 py-2">
                  <Terminal
                    className="w-3.5 h-3.5 text-primary shrink-0 mt-0.5"
                    aria-hidden="true"
                  />
                  <code className="font-mono text-mono-sm text-on-surface-muted break-all">
                    {record.evidenceOutput}
                  </code>
                </div>
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}
