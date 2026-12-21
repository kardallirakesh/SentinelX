export type ResponseApprovalStatus =
  | 'pending_approval'
  | 'approved'
  | 'rejected'
  | 'expired'
  | 'dispatched'
  | 'executed'
  | 'failed';

export type VerificationResultStatus = 'verified' | 'failed' | 'inconclusive';

export interface AllowlistedActionPolicy {
  actionType: string;
  label: string;
  targetScope: string;
  expiryConstraint: string;
  rollbackPath: string;
  verificationMethod: string;
}

export interface ResponseRecommendation {
  actionId: string;
  incidentId: string;
  actionType: string;
  title: string;
  targetServer: string;
  actionScope: string;
  supportingEvidenceIds: string[];
  securityRationale: string;
  expectedImpact: string;
  operationalRisks: string[];
  ttlSeconds: number | null;
  expiryTimestampUtc: string | null;
  rollbackStrategy: string;
  status: ResponseApprovalStatus;
  approvedBy?: string;
  decidedAtUtc?: string;
  rejectionReason?: string;
  executionStatusLabel?: string;
  executionSummary?: string;
}

export interface IndependentVerificationRecord {
  verificationId: string;
  incidentId: string;
  actionId: string;
  targetServer: string;
  expectedState: string;
  observedState: string;
  verificationMethod: string;
  verifiedAtUtc: string;
  evidenceOutput: string;
  result: VerificationResultStatus;
}

export interface ResponseCentreSnapshot {
  backendConnected: boolean;
  recommendations: ResponseRecommendation[];
  verifications: IndependentVerificationRecord[];
  lastSyncedAtUtc: string | null;
  unavailableReason: string | null;
}

export interface ApprovalDecisionPayload {
  actionId: string;
  incidentId: string;
  decision: 'approve' | 'reject';
  reason?: string;
}
