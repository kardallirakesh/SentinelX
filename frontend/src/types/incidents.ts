export type IncidentSeverity = 'critical' | 'high' | 'medium' | 'low';

export type IncidentStatus =
  | 'open'
  | 'investigating'
  | 'awaiting_approval'
  | 'mitigated';

export type InvestigationStatus =
  | 'awaiting_review'
  | 'in_progress'
  | 'draft_ready';

export type EvidenceClassification = 'confirmed' | 'hypothesis';

export interface TimelineEvidenceItem {
  id: string;
  eventId: string;
  auditEventId?: string;
  sourceType: 'ssh' | 'audit' | 'metrics';
  sourcePath: string;
  timestampUtc: string;
  title: string;
  detail: string;
  classification: EvidenceClassification;
  rawLine?: string;
}

export interface AiFindingItem {
  id: string;
  statement: string;
  classification: EvidenceClassification;
  confidencePercent: number;
  rationale: string;
}

export interface RiskFactor {
  id: string;
  label: string;
  points: number;
  classification: EvidenceClassification;
  detail: string;
}

export interface EvidenceGraphNode {
  id: string;
  label: string;
  shortTag: string;
  x: number;
  y: number;
  tone: 'cyan' | 'violet' | 'critical' | 'warning' | 'hub';
  classification: EvidenceClassification;
  detail: string;
}

export interface EvidenceGraphEdge {
  id: string;
  from: string;
  to: string;
  confidence: number;
  labelX: number;
  labelY: number;
  tone: 'cyan' | 'violet' | 'critical' | 'warning';
}

export interface RecommendedDefensiveAction {
  id: string;
  actionType: string;
  title: string;
  target: string;
  scopeOrTtl: string;
  requiresHumanApproval: boolean;
  rationale: string;
}

export interface IncidentInvestigation {
  status: InvestigationStatus;
  statusLabel: string;
  modelLabel: string;
  overallConfidence: number;
  confidenceExplanation: string;
  executiveSummary: string;
  findings: AiFindingItem[];
  riskFactors: RiskFactor[];
  graphNodes: EvidenceGraphNode[];
  graphEdges: EvidenceGraphEdge[];
  recommendedActions: RecommendedDefensiveAction[];
}

export interface SecurityIncident {
  incidentId: string;
  title: string;
  summary: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  affectedHost: string;
  detectedAtUtc: string;
  riskScore: number;
  sourceIp?: string;
  ruleName: string;
  correlatedEventIds: string[];
  correlatedAuditIds: string[];
  confirmedEvidence: string[];
  hypotheses: string[];
  timeline: TimelineEvidenceItem[];
  investigation: IncidentInvestigation;
  isDemoData: true;
}
