export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational';
export type ServerStatus = 'online' | 'stale' | 'offline';
export type AgentStatus = 'idle' | 'running' | 'waiting_for_approval' | 'completed' | 'failed';
export type VerificationStatus = 'verified' | 'failed' | 'unknown';
export type Role = 'Admin' | 'Security Analyst' | 'Viewer';

export interface Server {
  id: string;
  hostname: string;
  ipAddresses: string[];
  osName?: string;
  osVersion?: string;
  kernel?: string;
  architecture?: string;
  uptimeSeconds?: number;
  cpuCores?: number;
  totalRamBytes?: number;
  diskSizeBytes?: number;
  agentVersion?: string;
  status: ServerStatus;
  cpuPercent?: number;
  ramPercent?: number;
  diskPercent?: number;
  openIncidentCount?: number;
  lastHeartbeatUtc?: string;
}

export interface SecurityEvent {
  id: string;
  timestampUtc: string;
  type: string;
  sourceIp?: string;
  username?: string;
  serverId: string;
  serverHostname?: string;
  severity: Severity;
  message: string;
  rawMessage?: string;
}

export interface Incident {
  id: string;
  title: string;
  severity: Severity;
  riskScore: number;
  serverId: string;
  serverHostname?: string;
  sourceIp?: string;
  status: string;
  detectedAtUtc: string;
  updatedAtUtc?: string;
  ruleName?: string;
}

export interface MetricPoint {
  timestampUtc: string;
  value: number;
  secondaryValue?: number;
}

export interface MetricSeries {
  cpu: MetricPoint[];
  ram: MetricPoint[];
  networkDownload: MetricPoint[];
  networkUpload: MetricPoint[];
  sshFailed: MetricPoint[];
  sshSuccessful: MetricPoint[];
  diskUsagePercent?: number;
}

export interface AgentRun {
  id: string;
  incidentId: string;
  status: AgentStatus;
  stages: Array<{
    name: 'detection' | 'investigation' | 'response' | 'human_approval' | 'execution' | 'verification';
    status: 'pending' | 'running' | 'completed' | 'failed' | 'waiting';
    updatedAtUtc?: string;
  }>;
  replayable: boolean;
  replayLabel?: 'REPLAY';
  detection?: unknown;
  investigation?: unknown;
  response?: unknown;
  verification?: unknown;
}

export interface ResponseAction {
  id: string;
  incidentId: string;
  serverId: string;
  serverHostname?: string;
  sourceIp: string;
  port?: number;
  durationSeconds: number;
  proposedRule: string;
  expectedImpact: string;
  approvalStatus: 'pending' | 'approved' | 'rejected' | 'expired';
  executionStatus: 'not_started' | 'dispatched' | 'executed' | 'failed';
  verificationStatus: VerificationStatus;
}

export type ScanAgentName =
  | 'monitor'
  | 'detection'
  | 'investigation'
  | 'response'
  | 'verification';

export type ScanAgentState =
  | 'waiting'
  | 'running'
  | 'needs_approval'
  | 'completed'
  | 'skipped'
  | 'failed';

export interface ScanAgentProgress {
  name: ScanAgentName;
  state: ScanAgentState;
  lifecycleStatus?: string;
  currentStep?: string;
  skipReason?: string;
  startedAtUtc?: string;
  endedAtUtc?: string;
  durationMs?: number;
  result?: unknown;
  error?: string;
  responseActionId?: string;
}

export interface ScanProgress {
  scanId: string;
  serverId: string;
  windowMinutes: 0 | 5 | 15 | 60;
  status: 'running' | 'waiting_for_approval' | 'completed' | 'failed' | 'cancelled' | 'expired' | 'interrupted';
  runKind?: 'scan';
  seq?: number;
  threatDetected?: boolean;
  noThreatDetected?: boolean;
  agents: ScanAgentProgress[];
  updatedAtUtc?: string;
  window?: {
    minutes?: number;
    start_utc?: string;
    end_utc?: string;
  };
}

export interface Profile {
  id: string;
  name: string;
  email: string;
  role: Role;
  memberSinceUtc: string;
  notificationSeverities: Severity[];
}

export interface NotificationItem {
  id: string;
  title: string;
  message: string;
  read: boolean;
  createdAtUtc: string;
}

export interface Paginated<T> {
  items: T[];
  total: number;
  page: number;
  pageSize: number;
}
