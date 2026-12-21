import type {
  AllowlistedActionPolicy,
  ApprovalDecisionPayload,
  ResponseCentreSnapshot,
} from '../types/response';

/**
 * Architectural allowlist reference describing the predefined defensive action
 * classes permitted by SentinelX policy. These are static guardrail definitions,
 * not live operational records or fabricated approval items.
 */
export const ALLOWLISTED_ACTION_POLICIES: readonly AllowlistedActionPolicy[] = [
  {
    actionType: 'temporary_ip_block',
    label: 'Temporary Source IP Block',
    targetScope: 'Single non-management source IP on host firewall',
    expiryConstraint: 'Short-lived TTL with automatic expiration required',
    rollbackPath: 'Automatic TTL expiry or explicit rule removal by rule ID',
    verificationMethod: 'Read-only Linux firewall state inspection (ufw / nftables)',
  },
  {
    actionType: 'revoke_session_token',
    label: 'Session / Credential Revocation',
    targetScope: 'Compromised service account or active SSH session',
    expiryConstraint: 'Immediate revocation with audit trail',
    rollbackPath: 'Controlled credential re-issuance via operator workflow',
    verificationMethod: 'Read-only session and authentication state inspection',
  },
];

/**
 * Error thrown when an operator decision is attempted while the FastAPI
 * backend contract is not yet connected.
 */
export class BackendUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BackendUnavailableError';
  }
}

/**
 * Fetches Response Centre and Verification Centre state from FastAPI.
 * Because FastAPI endpoints and payload schemas are not yet defined/connected,
 * this returns an honest disconnected snapshot with empty operational lists
 * instead of fabricating pending approvals, executions, or verification evidence.
 */
export async function fetchResponseCentreState(): Promise<ResponseCentreSnapshot> {
  return {
    backendConnected: false,
    recommendations: [],
    verifications: [],
    lastSyncedAtUtc: null,
    unavailableReason:
      'FastAPI response and verification endpoints are not connected. Actual records will appear here after FastAPI integration.',
  };
}

/**
 * Submits a human approval or rejection decision to FastAPI.
 * Intentionally rejects while backend integration is unavailable so the UI
 * never fakes approval state transitions or defensive execution.
 */
export async function submitApprovalDecision(
  _payload: ApprovalDecisionPayload,
): Promise<never> {
  throw new BackendUnavailableError(
    'Cannot submit approval or rejection: FastAPI response endpoint is not connected.',
  );
}
