import type {
  SecurityEventItem,
  SecurityPostureSummary,
  ServerHealthSnapshot,
  ThreatRangeDataset,
  ThreatTimeRange,
} from '../types/commandCentre';

/**
 * Isolated demonstration dataset for Command Centre visual review.
 * Shaped to match the Ubuntu monitoring agent collector schemas
 * without claiming live FastAPI telemetry delivery.
 */
export const DEMO_SECURITY_POSTURE: SecurityPostureSummary = {
  score: 94.2,
  postureLabel: 'Simulated Posture',
  connectedServers: 1,
  totalServers: 1,
  primaryHostname: 'ubuntu-node-01',
  availabilityLabel: 'Demo Host',
  activeIncidents: 2,
  criticalIncidents: 1,
  isDemoData: true,
};

export const DEMO_THREAT_RANGES: Record<ThreatTimeRange, ThreatRangeDataset> = {
  '1h': {
    range: '1h',
    label: '1H',
    cyanPath:
      'M0 175 C160 165, 280 145, 420 150 C560 155, 720 120, 880 132 C1020 140, 1140 110, 1280 122',
    violetPath:
      'M0 192 C180 188, 340 175, 520 178 C680 182, 820 140, 950 108 C1080 135, 1180 170, 1280 168',
    axisLabels: ['01:35', '01:45', '01:55', '02:05', '02:15', '02:35'],
    criticalMarker: {
      x: 950,
      y: 108,
      timeUtc: '02:20 UTC',
      severity: 'critical',
      note: 'ubuntu-node-01 · Repeated SSH brute-force attempts (Demo)',
    },
    warningMarker: {
      x: 690,
      y: 158,
      timeUtc: '02:07 UTC',
      severity: 'warning',
      note: 'ubuntu-node-01 · Invalid username SSH probe detected (Demo)',
    },
    maxEventsPerMin: 480,
    startMinutesUtc: 95,
    spanMinutes: 60,
    mode: 'time',
  },
  '6h': {
    range: '6h',
    label: '6H',
    cyanPath:
      'M0 160 C140 140, 260 155, 390 115 C520 78, 660 120, 800 100 C940 80, 1100 130, 1280 110',
    violetPath:
      'M0 186 C150 180, 310 160, 470 152 C640 144, 810 75, 950 68 C1090 85, 1180 155, 1280 158',
    axisLabels: ['20:30', '21:40', '22:50', '00:00', '01:10', '02:30'],
    criticalMarker: {
      x: 950,
      y: 68,
      timeUtc: '01:02 UTC',
      severity: 'critical',
      note: 'prod-auth-01 · Multiple failed SSH logins detected (Demo)',
    },
    warningMarker: {
      x: 470,
      y: 152,
      timeUtc: '22:42 UTC',
      severity: 'warning',
      note: 'ubuntu-node-01 · SSH daemon configuration accessed (Demo)',
    },
    maxEventsPerMin: 720,
    startMinutesUtc: 20 * 60 + 30,
    spanMinutes: 360,
    mode: 'time',
  },
  '24h': {
    range: '24h',
    label: '24H',
    cyanPath:
      'M0 165 C110 155, 190 110, 310 125 C420 138, 510 82, 640 95 C760 108, 840 50, 950 65 C1060 80, 1170 115, 1280 100',
    violetPath:
      'M0 188 C140 185, 240 162, 360 170 C480 178, 580 130, 710 144 C820 155, 895 38, 950 38 C1005 38, 1090 140, 1280 152',
    axisLabels: ['00:00', '04:00', '08:00', '12:00', '16:00', '24:00'],
    criticalMarker: {
      x: 950,
      y: 38,
      timeUtc: '14:22 UTC',
      severity: 'critical',
      note: 'ubuntu-node-01 · SSH brute-force & process execution spike (Demo)',
    },
    warningMarker: {
      x: 605,
      y: 134,
      timeUtc: '11:20 UTC',
      severity: 'warning',
      note: 'Linux server · Sudoers configuration modified (Demo)',
    },
    maxEventsPerMin: 960,
    startMinutesUtc: 0,
    spanMinutes: 1440,
    mode: 'time',
  },
  '7d': {
    range: '7d',
    label: '7D',
    cyanPath:
      'M0 145 C140 120, 270 85, 410 105 C540 125, 690 65, 840 82 C990 100, 1140 75, 1280 85',
    violetPath:
      'M0 180 C150 170, 290 130, 440 145 C600 160, 760 55, 950 52 C1100 62, 1190 135, 1280 140',
    axisLabels: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sun'],
    criticalMarker: {
      x: 950,
      y: 52,
      timeUtc: 'Fri · 14:22 UTC',
      severity: 'critical',
      note: 'prod-auth-01 · Elevated SSH authentication failure rate (Demo)',
    },
    warningMarker: {
      x: 440,
      y: 145,
      timeUtc: 'Wed · 09:15 UTC',
      severity: 'warning',
      note: 'linux-server-01 · Account identity file watch triggered (Demo)',
    },
    maxEventsPerMin: 1420,
    startMinutesUtc: 0,
    spanMinutes: 1440,
    mode: 'week',
  },
};

export const DEMO_SERVER_HEALTH: ServerHealthSnapshot = {
  hostname: 'ubuntu-node-01',
  cpuPercent: 5.4,
  cpuDetail: '498 processes',
  cpuBars: [18, 24, 30, 22, 34, 26, 20],
  memoryPercent: 33.8,
  memoryDetail: '5.23 / 15.57 GB',
  diskPercent: 38.5,
  diskDetail: '35.5 / 97.4 GB',
  processCount: 498,
  isDemoData: true,
};

export const DEMO_SECURITY_EVENTS: SecurityEventItem[] = [
  {
    eventId: 'demo-evt-9f2a4c10-7b1e-4b3a-a821-1001',
    category: 'ssh_auth_failure',
    severity: 'critical',
    title: 'Failed SSH password authentication',
    summary:
      'Repeated SSH authentication rejections targeting unrecognised account deploy-test.',
    hostname: 'ubuntu-node-01',
    source: '/var/log/auth.log',
    timestampUtc: '02:34:18 UTC',
    evidenceFields: [
      { label: 'Event ID', value: 'demo-evt-9f2a4c10...1001', mono: true },
      { label: 'Source IP', value: '198.51.100.42:58372', mono: true },
      { label: 'Username', value: 'deploy-test', mono: true },
      { label: 'Collector', value: 'ssh_auth_failure', mono: true },
    ],
    rawMessage:
      'Failed password for invalid user deploy-test from 198.51.100.42 port 58372 ssh2',
  },
  {
    eventId: 'demo-evt-9f2a4c10-7b1e-4b3a-a821-1002',
    auditEventId: '1797836453.193:1100',
    category: 'audit_process_activity',
    severity: 'warning',
    title: 'Interactive process execution audited',
    summary:
      'Process execution recorded under Linux audit policy key sentinelx_process_execution.',
    hostname: 'ubuntu-node-01',
    source: '/var/log/audit/audit.log',
    timestampUtc: '02:34:17 UTC',
    evidenceFields: [
      { label: 'Event ID', value: 'demo-evt-9f2a4c10...1002', mono: true },
      { label: 'Audit Correlation', value: '1797836453.193:1100', mono: true },
      { label: 'Executable', value: '/usr/bin/ssh (comm=ssh)', mono: true },
      { label: 'Audit Key', value: 'sentinelx_process_execution', mono: true },
    ],
  },
  {
    eventId: 'demo-evt-9f2a4c10-7b1e-4b3a-a821-1003',
    category: 'ssh_invalid_user',
    severity: 'warning',
    title: 'Invalid SSH username probe',
    summary:
      'SSH connection attempt received for non-existent service account svc-backup.',
    hostname: 'prod-auth-01',
    source: '/var/log/auth.log',
    timestampUtc: '02:31:04 UTC',
    evidenceFields: [
      { label: 'Event ID', value: 'demo-evt-9f2a4c10...1003', mono: true },
      { label: 'Source IP', value: '198.51.100.42:58372', mono: true },
      { label: 'Username', value: 'svc-backup', mono: true },
      { label: 'Collector', value: 'ssh_invalid_user', mono: true },
    ],
    rawMessage: 'Invalid user svc-backup from 198.51.100.42 port 58372',
  },
  {
    eventId: 'demo-evt-9f2a4c10-7b1e-4b3a-a821-1004',
    auditEventId: '1797836210.044:1084',
    category: 'audit_configuration_change',
    severity: 'warning',
    title: 'SSH configuration audit watch triggered',
    summary:
      'File integrity watch matched /etc/ssh/sshd_config under policy key sentinelx_ssh_config.',
    hostname: 'linux-server-01',
    source: '/var/log/audit/audit.log',
    timestampUtc: '02:26:49 UTC',
    evidenceFields: [
      { label: 'Event ID', value: 'demo-evt-9f2a4c10...1004', mono: true },
      { label: 'Audit Correlation', value: '1797836210.044:1084', mono: true },
      { label: 'Record Type', value: 'PATH', mono: true },
      { label: 'Audit Key', value: 'sentinelx_ssh_config', mono: true },
    ],
  },
  {
    eventId: 'demo-evt-9f2a4c10-7b1e-4b3a-a821-1005',
    auditEventId: '1797835988.712:1062',
    category: 'audit_authentication',
    severity: 'info',
    title: 'Operator session authenticated',
    summary:
      'PAM authentication and session accounting recorded for administrative account ops-admin.',
    hostname: 'ubuntu-node-01',
    source: '/var/log/audit/audit.log',
    timestampUtc: '02:19:12 UTC',
    evidenceFields: [
      { label: 'Event ID', value: 'demo-evt-9f2a4c10...1005', mono: true },
      { label: 'Audit Correlation', value: '1797835988.712:1062', mono: true },
      { label: 'Record Type', value: 'USER_AUTH / USER_ACCT', mono: true },
      { label: 'Account', value: 'ops-admin (uid=1000)', mono: true },
    ],
  },
];
