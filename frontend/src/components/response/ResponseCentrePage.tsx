import { useState } from 'react';
import { WifiOff } from 'lucide-react';
import {
  ALLOWLISTED_ACTION_POLICIES,
} from '../../services/responseService';
import type {
  ApprovalDecisionPayload,
  ResponseCentreSnapshot,
} from '../../types/response';
import { ResponseApprovalSection } from './ResponseApprovalSection';
import { VerificationCentreSection } from './VerificationCentreSection';

interface ResponseCentrePageProps {
  snapshot: ResponseCentreSnapshot;
  isLoading: boolean;
  onSubmitDecision: (payload: ApprovalDecisionPayload) => void;
}

type ResponseTab = 'all' | 'approvals' | 'verification';

const TABS: { id: ResponseTab; label: string }[] = [
  { id: 'all', label: 'Combined View' },
  { id: 'approvals', label: 'Response Approvals' },
  { id: 'verification', label: 'Verification Centre' },
];

/**
 * M4 Response & Verification Centre page uniting controlled human-approved
 * response recommendations with independent Linux system-state verification.
 */
export function ResponseCentrePage({
  snapshot,
  isLoading,
  onSubmitDecision,
}: ResponseCentrePageProps) {
  const [activeTab, setActiveTab] = useState<ResponseTab>('all');

  const showApprovals = activeTab === 'all' || activeTab === 'approvals';
  const showVerification = activeTab === 'all' || activeTab === 'verification';

  return (
    <div className="sx-reveal sx-delay-1 flex flex-col gap-gutter-xl">
      {/* Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-gutter-lg pb-gutter-lg border-b border-outline">
        <div className="flex flex-col gap-gutter-sm">
          <div className="inline-flex items-center gap-2 self-start px-3 py-1 rounded-full bg-warning-container border border-outline-bright font-label text-label-sm text-on-warning-container">
            <WifiOff className="w-3.5 h-3.5 text-warning shrink-0" aria-hidden="true" />
            <span>
              {snapshot.backendConnected
                ? 'FastAPI Response Pipeline Connected'
                : 'Backend Disconnected · Awaiting FastAPI Contract'}
            </span>
          </div>

          <h1 className="font-display text-display-lg-mobile sm:text-display-lg text-on-background">
            Response &amp; Verification Centre
          </h1>
          <p className="font-body text-body-md text-on-surface-muted max-w-prose text-pretty">
            Human-in-the-loop defensive action review and independent Linux
            system-state verification.
          </p>
        </div>

        {/* Sub-view Switcher */}
        <div
          role="tablist"
          aria-label="Response Centre views"
          className="inline-flex flex-wrap items-center gap-1 p-1 rounded-[10px] bg-background-secondary border border-outline"
        >
          {TABS.map((tab) => {
            const isSelected = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={isSelected}
                onClick={() => setActiveTab(tab.id)}
                className={`px-3 py-1.5 rounded-sm font-label text-label-sm transition-colors duration-state-change ${
                  isSelected
                    ? 'bg-surface-elevated text-primary border border-outline-bright'
                    : 'text-on-surface-muted hover:text-on-surface border border-transparent'
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>
      </div>

      {isLoading ? (
        <div className="rounded-lg bg-surface border border-outline p-gutter-xl font-body text-body-sm text-on-surface-muted">
          Checking backend response availability...
        </div>
      ) : (
        <>
          {!snapshot.backendConnected && snapshot.unavailableReason && (
            <div
              role="status"
              className="rounded-[10px] bg-background-secondary/80 border border-outline-bright px-gutter-lg py-gutter-md flex flex-wrap items-center justify-between gap-gutter-md"
            >
              <span className="font-body text-body-sm text-on-surface-muted text-pretty">
                {snapshot.unavailableReason}
              </span>
              <span className="font-mono text-mono-sm text-warning shrink-0">
                No response records available
              </span>
            </div>
          )}

          {showApprovals && (
            <ResponseApprovalSection
              backendConnected={snapshot.backendConnected}
              recommendations={snapshot.recommendations}
              allowlistedPolicies={ALLOWLISTED_ACTION_POLICIES}
              onSubmitDecision={onSubmitDecision}
            />
          )}

          {showVerification && (
            <VerificationCentreSection
              backendConnected={snapshot.backendConnected}
              verifications={snapshot.verifications}
            />
          )}
        </>
      )}
    </div>
  );
}
