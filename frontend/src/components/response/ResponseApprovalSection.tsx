import {
  AlertTriangle,
  Ban,
  Check,
  Clock,
  Lock,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import type {
  AllowlistedActionPolicy,
  ApprovalDecisionPayload,
  ResponseApprovalStatus,
  ResponseRecommendation,
} from '../../types/response';

interface ResponseApprovalSectionProps {
  backendConnected: boolean;
  recommendations: ResponseRecommendation[];
  allowlistedPolicies: readonly AllowlistedActionPolicy[];
  onSubmitDecision?: (payload: ApprovalDecisionPayload) => void;
}

const APPROVAL_STATUS_STYLES: Record<
  ResponseApprovalStatus,
  { label: string; className: string }
> = {
  pending_approval: {
    label: 'Pending Human Approval',
    className: 'bg-warning-container text-on-warning-container border border-warning/30',
  },
  approved: {
    label: 'Approved',
    className: 'bg-primary-container text-on-primary-container border border-primary/30',
  },
  rejected: {
    label: 'Rejected',
    className: 'bg-critical-container text-on-critical-container border border-critical/30',
  },
  expired: {
    label: 'Expired',
    className: 'bg-surface-elevated text-on-surface-muted border border-outline',
  },
  dispatched: {
    label: 'Dispatched to Agent',
    className: 'bg-secondary-container text-on-secondary-container border border-secondary/30',
  },
  executed: {
    label: 'Executed (Awaiting Verification)',
    className: 'bg-primary-container text-on-primary-container border border-primary/30',
  },
  failed: {
    label: 'Execution Failed',
    className: 'bg-critical-container text-on-critical-container border border-critical/30',
  },
};

/**
 * Controlled Response & Human Approval queue. When FastAPI is disconnected,
 * shows an honest unavailable state with disabled controls rather than
 * fabricating pending approvals or local state transitions.
 */
export function ResponseApprovalSection({
  backendConnected,
  recommendations,
  allowlistedPolicies,
  onSubmitDecision,
}: ResponseApprovalSectionProps) {
  return (
    <section
      aria-labelledby="response-approvals-heading"
      className="flex flex-col gap-gutter-lg"
    >
      <div className="flex flex-wrap items-end justify-between gap-gutter-md">
        <div className="flex flex-col gap-1">
          <h2
            id="response-approvals-heading"
            className="font-headline text-headline-lg text-on-background"
          >
            Controlled Response &amp; Approval Queue
          </h2>
          <p className="font-body text-body-sm text-on-surface-muted max-w-prose">
            Target architecture restricts execution to predefined defensive action
            types validated by FastAPI and the Ubuntu agent.
          </p>
        </div>

        <span
          className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full font-label text-label-sm ${
            backendConnected
              ? 'bg-success-container text-on-success-container'
              : 'bg-surface-elevated text-on-surface-muted border border-outline-bright'
          }`}
        >
          <Lock className="w-3.5 h-3.5" aria-hidden="true" />
          <span>
            {backendConnected
              ? `${recommendations.length} backend record(s)`
              : 'Approval Controls Disabled (Backend Offline)'}
          </span>
        </span>
      </div>

      {recommendations.length === 0 ? (
        <div className="rounded-lg bg-surface/90 border border-outline p-gutter-lg flex flex-col gap-gutter-lg">
          {/* Honest Unavailable Notice */}
          <div className="flex flex-wrap items-start justify-between gap-gutter-md pb-gutter-md border-b border-outline">
            <div className="flex items-start gap-3">
              <ShieldAlert
                className="w-5 h-5 text-warning shrink-0 mt-0.5"
                aria-hidden="true"
              />
              <div className="flex flex-col gap-1">
                <span className="font-title text-title-sm text-on-background">
                  No Live Response Recommendations Available
                </span>
                <p className="font-body text-body-sm text-on-surface-muted max-w-prose text-pretty">
                  {backendConnected
                    ? 'No response recommendations are currently queued by FastAPI.'
                    : 'FastAPI response endpoints are not connected. Actual response recommendations, approval controls, and execution results will appear here after FastAPI integration.'}
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                disabled
                aria-disabled="true"
                title="Unavailable while FastAPI backend is disconnected"
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[10px] bg-surface-elevated border border-outline text-on-surface-muted/50 font-label text-label-sm cursor-not-allowed"
              >
                <Check className="w-4 h-4" aria-hidden="true" />
                <span>Approve Action</span>
              </button>
              <button
                type="button"
                disabled
                aria-disabled="true"
                title="Unavailable while FastAPI backend is disconnected"
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[10px] bg-surface-elevated border border-outline text-on-surface-muted/50 font-label text-label-sm cursor-not-allowed"
              >
                <X className="w-4 h-4" aria-hidden="true" />
                <span>Reject Action</span>
              </button>
            </div>
          </div>

          {/* Contract-Ready 8-Field Inspection Layout */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-gutter-md">
            <div className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-on-surface-muted">
                1. Recommended Action
              </span>
              <span className="font-mono text-mono-sm text-on-surface-muted">
                — Awaiting FastAPI record
              </span>
            </div>

            <div className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-on-surface-muted">
                2. Incident &amp; Evidence IDs
              </span>
              <span className="font-mono text-mono-sm text-on-surface-muted">
                — Awaiting FastAPI record
              </span>
            </div>

            <div className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-on-surface-muted">
                3. Target Server &amp; Scope
              </span>
              <span className="font-mono text-mono-sm text-on-surface-muted">
                — Awaiting FastAPI record
              </span>
            </div>

            <div className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-on-surface-muted">
                4. Security Rationale
              </span>
              <span className="font-body text-body-sm text-on-surface-muted">
                — Awaiting FastAPI record
              </span>
            </div>

            <div className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-on-surface-muted">
                5. Expected Impact &amp; Risks
              </span>
              <span className="font-body text-body-sm text-on-surface-muted">
                — Awaiting FastAPI record
              </span>
            </div>

            <div className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-on-surface-muted">
                6. Approval Workflow State
              </span>
              <span className="font-mono text-mono-sm text-warning">
                Unavailable (Backend Disconnected)
              </span>
            </div>

            <div className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-on-surface-muted">
                7. Expiry TTL &amp; Rollback
              </span>
              <span className="font-body text-body-sm text-on-surface-muted">
                — Awaiting FastAPI policy parameters
              </span>
            </div>

            <div className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-on-surface-muted">
                8. Execution Status &amp; Result
              </span>
              <span className="font-mono text-mono-sm text-on-surface-muted">
                — Not executed
              </span>
            </div>
          </div>
        </div>
      ) : (
        <div className="flex flex-col gap-gutter-md">
          {recommendations.map((rec) => {
            const statusStyle = APPROVAL_STATUS_STYLES[rec.status];
            const canDecide =
              backendConnected && rec.status === 'pending_approval';

            return (
              <article
                key={rec.actionId}
                className="rounded-lg bg-surface border border-outline p-gutter-lg flex flex-col gap-gutter-md"
              >
                <div className="flex flex-wrap items-start justify-between gap-gutter-md pb-gutter-md border-b border-outline">
                  <div className="flex flex-col gap-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-mono-md text-primary">
                        {rec.actionId}
                      </span>
                      <span className="font-mono text-mono-sm text-on-surface-muted">
                        {rec.incidentId}
                      </span>
                      <span
                        className={`px-2.5 py-0.5 rounded-full font-label text-label-sm ${statusStyle.className}`}
                      >
                        {statusStyle.label}
                      </span>
                    </div>
                    <h3 className="font-headline text-headline-md text-on-background">
                      {rec.title}
                    </h3>
                    <span className="font-mono text-mono-sm text-secondary">
                      Allowlisted Action: {rec.actionType}
                    </span>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      disabled={!canDecide}
                      onClick={() =>
                        onSubmitDecision?.({
                          actionId: rec.actionId,
                          incidentId: rec.incidentId,
                          decision: 'approve',
                        })
                      }
                      className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[10px] font-label text-label-sm transition-colors duration-state-change ${
                        canDecide
                          ? 'bg-primary text-on-primary hover:bg-on-primary-container'
                          : 'bg-surface-elevated border border-outline text-on-surface-muted/50 cursor-not-allowed'
                      }`}
                    >
                      <Check className="w-4 h-4" aria-hidden="true" />
                      <span>Approve Action</span>
                    </button>
                    <button
                      type="button"
                      disabled={!canDecide}
                      onClick={() =>
                        onSubmitDecision?.({
                          actionId: rec.actionId,
                          incidentId: rec.incidentId,
                          decision: 'reject',
                        })
                      }
                      className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[10px] font-label text-label-sm transition-colors duration-state-change ${
                        canDecide
                          ? 'bg-critical-container text-on-critical-container border border-critical/40 hover:bg-critical/20'
                          : 'bg-surface-elevated border border-outline text-on-surface-muted/50 cursor-not-allowed'
                      }`}
                    >
                      <X className="w-4 h-4" aria-hidden="true" />
                      <span>Reject Action</span>
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-gutter-md">
                  <div className="flex flex-col gap-1">
                    <span className="font-label text-label-sm text-on-surface-muted">
                      Target Server &amp; Scope
                    </span>
                    <span className="font-mono text-mono-sm text-on-background">
                      {rec.targetServer}
                    </span>
                    <span className="font-body text-body-sm text-on-surface-muted">
                      {rec.actionScope}
                    </span>
                  </div>

                  <div className="flex flex-col gap-1">
                    <span className="font-label text-label-sm text-on-surface-muted">
                      Supporting Evidence IDs
                    </span>
                    <span className="font-mono text-mono-sm text-primary break-all">
                      {rec.supportingEvidenceIds.join(', ')}
                    </span>
                  </div>

                  <div className="flex flex-col gap-1">
                    <span className="font-label text-label-sm text-on-surface-muted">
                      Security Rationale
                    </span>
                    <p className="font-body text-body-sm text-on-surface">
                      {rec.securityRationale}
                    </p>
                  </div>

                  <div className="flex flex-col gap-1">
                    <span className="font-label text-label-sm text-on-surface-muted">
                      Expected Impact &amp; Operational Risks
                    </span>
                    <p className="font-body text-body-sm text-on-surface">
                      {rec.expectedImpact}
                    </p>
                    {rec.operationalRisks.length > 0 && (
                      <ul className="text-body-sm text-on-warning-container list-disc pl-4">
                        {rec.operationalRisks.map((risk) => (
                          <li key={risk}>{risk}</li>
                        ))}
                      </ul>
                    )}
                  </div>

                  <div className="flex flex-col gap-1">
                    <span className="font-label text-label-sm text-on-surface-muted flex items-center gap-1.5">
                      <Clock className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Expiry &amp; Rollback</span>
                    </span>
                    <span className="font-mono text-mono-sm text-on-surface">
                      {rec.ttlSeconds !== null
                        ? `TTL ${rec.ttlSeconds}s`
                        : 'No TTL'}{' '}
                      {rec.expiryTimestampUtc ? `· ${rec.expiryTimestampUtc}` : ''}
                    </span>
                    <span className="font-body text-body-sm text-on-surface-muted flex items-start gap-1.5">
                      <RotateCcw className="w-3.5 h-3.5 shrink-0 mt-0.5" aria-hidden="true" />
                      <span>{rec.rollbackStrategy}</span>
                    </span>
                  </div>

                  <div className="flex flex-col gap-1">
                    <span className="font-label text-label-sm text-on-surface-muted">
                      Execution Status &amp; Result
                    </span>
                    <span className="font-mono text-mono-sm text-on-background">
                      {rec.executionStatusLabel ?? 'Awaiting execution'}
                    </span>
                    {rec.executionSummary && (
                      <span className="font-body text-body-sm text-on-surface-muted">
                        {rec.executionSummary}
                      </span>
                    )}
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      )}

      {/* Proposed Defensive Action Policies */}
      <div className="rounded-lg bg-background-secondary/70 border border-outline p-gutter-lg flex flex-col gap-gutter-md">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-primary" aria-hidden="true" />
            <h3 className="font-title text-title-sm text-on-background">
              Proposed Defensive Action Policies — Pending Backend Implementation
            </h3>
          </div>
          <span className="inline-flex items-center gap-1.5 font-mono text-mono-sm text-on-surface-muted">
            <Ban className="w-3.5 h-3.5 text-warning" aria-hidden="true" />
            <span>Enforced by FastAPI &amp; VM executor (not React)</span>
          </span>
        </div>

        <div className="divide-y divide-outline">
          {allowlistedPolicies.map((policy) => (
            <div
              key={policy.actionType}
              className="py-3 first:pt-0 last:pb-0 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3"
            >
              <div>
                <span className="block font-mono text-mono-sm text-primary">
                  {policy.actionType}
                </span>
                <span className="font-body text-body-sm text-on-surface">
                  {policy.label}
                </span>
              </div>
              <div>
                <span className="block font-label text-label-sm text-on-surface-muted">
                  Permitted Scope
                </span>
                <span className="font-body text-body-sm text-on-surface-muted">
                  {policy.targetScope}
                </span>
              </div>
              <div>
                <span className="block font-label text-label-sm text-on-surface-muted">
                  Expiry &amp; Rollback
                </span>
                <span className="font-body text-body-sm text-on-surface-muted">
                  {policy.expiryConstraint} · {policy.rollbackPath}
                </span>
              </div>
              <div>
                <span className="block font-label text-label-sm text-on-surface-muted">
                  Required Verification
                </span>
                <span className="font-body text-body-sm text-on-surface-muted">
                  {policy.verificationMethod}
                </span>
              </div>
            </div>
          ))}
        </div>

        <div className="flex items-start gap-2 pt-2 border-t border-outline font-body text-[12px] text-on-surface-muted">
          <AlertTriangle
            className="w-3.5 h-3.5 text-warning shrink-0 mt-0.5"
            aria-hidden="true"
          />
          <span>
            Management SSH access and backend connectivity routes must remain protected
            from automated or operator-approved blocking actions.
          </span>
        </div>
      </div>
    </section>
  );
}
