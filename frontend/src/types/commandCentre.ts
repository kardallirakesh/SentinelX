export type ThreatTimeRange = '1h' | '6h' | '24h' | '7d';

export type SecurityEventSeverity = 'critical' | 'warning' | 'info';

export type SecurityEventCategory =
  | 'ssh_auth_failure'
  | 'ssh_auth_success'
  | 'ssh_invalid_user'
  | 'audit_process_activity'
  | 'audit_configuration_change'
  | 'audit_authentication';

export interface SecurityPostureSummary {
  score: number;
  postureLabel: string;
  connectedServers: number;
  totalServers: number;
  primaryHostname: string;
  availabilityLabel: string;
  activeIncidents: number;
  criticalIncidents: number;
  isDemoData: true;
}

export interface ThreatMarker {
  x: number;
  y: number;
  timeUtc: string;
  severity: 'critical' | 'warning';
  note: string;
}

export interface ThreatRangeDataset {
  range: ThreatTimeRange;
  label: string;
  cyanPath: string;
  violetPath: string;
  axisLabels: readonly [string, string, string, string, string, string];
  criticalMarker: ThreatMarker;
  warningMarker: ThreatMarker;
  maxEventsPerMin: number;
  startMinutesUtc: number;
  spanMinutes: number;
  mode: 'time' | 'week';
}

export interface ServerHealthSnapshot {
  hostname: string;
  cpuPercent: number;
  cpuDetail: string;
  cpuBars: readonly number[];
  memoryPercent: number;
  memoryDetail: string;
  diskPercent: number;
  diskDetail: string;
  processCount: number;
  isDemoData: true;
}

export interface EventEvidenceField {
  label: string;
  value: string;
  mono?: boolean;
}

export interface SecurityEventItem {
  eventId: string;
  auditEventId?: string;
  category: SecurityEventCategory;
  severity: SecurityEventSeverity;
  title: string;
  summary: string;
  hostname: string;
  source: string;
  timestampUtc: string;
  evidenceFields: EventEvidenceField[];
  rawMessage?: string;
}
