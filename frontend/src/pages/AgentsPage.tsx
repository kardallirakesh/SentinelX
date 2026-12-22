import { useEffect, useMemo, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, ChevronDown, ChevronRight, Circle, Radar, XCircle } from 'lucide-react';
import { useSearchParams } from 'react-router-dom';
import { ApiHttpError, ApiUnavailableError, apiRequest } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { Button, EmptyState, Panel, SeverityBadge } from '../components/common';
import { useDashboardSocket } from '../hooks/useDashboardSocket';
import type {
  AgentRun,
  Incident,
  ResponseAction,
  ScanAgentName,
  ScanAgentProgress,
  ScanProgress,
  Server,
} from '../types/contracts';

const SCAN_AGENT_ORDER: ScanAgentName[] = [
  'detection',
  'investigation',
  'response',
  'verification',
];

const AGENT_META: Record<ScanAgentName, {
  name: string;
  role: string;
  color: string;
  description: string;
}> = {
  detection: {
    name: 'Detection Agent',
    role: 'The Lookout',
    color: '#C4B5FD',
    description: "Checks the selected server's logs, processes, metrics and audit events.",
  },
  investigation: {
    name: 'Investigation Agent',
    role: 'The Detective',
    color: '#2DD4BF',
    description: 'Summarizes evidence and reports severity and confidence.',
  },
  response: {
    name: 'Response Agent',
    role: 'The Bouncer',
    color: '#FBB064',
    description: 'Proposes an allowlisted defensive action.',
  },
  verification: {
    name: 'Verification Agent',
    role: 'The Proof Checker',
    color: '#F44E5E',
    description: 'Compares the expected state with observed firewall state.',
  },
};

function payloadRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null
    ? value as Record<string, unknown>
    : null;
}

function elapsedLabel(startedAtUtc?: string): string {
  if (!startedAtUtc) return '0s';
  const elapsed = Date.now() - new Date(startedAtUtc).getTime();
  if (!Number.isFinite(elapsed) || elapsed < 0) return '0s';
  const seconds = Math.floor(elapsed / 1000);
  if (seconds < 60) return `${seconds}s`;
  return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
}

function ScanAgentCard({
  agent,
  expanded,
  onExpand,
  responseAction,
  onApprove,
  onReject,
}: {
  agent: ScanAgentProgress;
  expanded: boolean;
  onExpand: () => void;
  responseAction: ResponseAction | null;
  onApprove: (action: ResponseAction) => void;
  onReject: (action: ResponseAction) => void;
}) {
  const [, setElapsedTick] = useState(0);

  useEffect(() => {
    if (agent.state !== 'running') return;
    const interval = window.setInterval(() => setElapsedTick((value) => value + 1), 1000);
    return () => window.clearInterval(interval);
  }, [agent.state]);

  const meta = AGENT_META[agent.name];
  const isRunning = agent.state === 'running';
  const isCompleted = agent.state === 'completed';
  const canExpand = isCompleted || agent.state === 'failed';
  const statusLabel = agent.state
    .replace('_', ' ')
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
  const verificationRecord = payloadRecord(agent.result);
  const verificationStatus = String(
    verificationRecord?.status ??
    verificationRecord?.verification_status ??
    verificationRecord?.result ??
    '',
  ).toLowerCase();
  const verificationLabel = verificationStatus === 'failed'
    ? 'Failed'
    : verificationStatus === 'unknown'
      ? 'Unknown'
      : verificationStatus === 'verified'
        ? 'Verified'
        : agent.state === 'failed'
          ? 'Failed'
          : 'Unknown';
  const resultText = typeof agent.result === 'string'
    ? agent.result
    : agent.result == null
      ? null
      : JSON.stringify(agent.result);

  return (
    <section
      className={`relative min-w-0 overflow-hidden rounded-[12px] border bg-[#121218] transition-[border-color,box-shadow] ${
        isRunning ? 'scan-agent-running' : ''
      }`}
      style={{
        borderColor: isRunning ? meta.color : '#22222E',
        boxShadow: isRunning ? `0 0 22px ${meta.color}28` : undefined,
      }}
    >
      {isRunning && (
        <div className="scan-line pointer-events-none absolute inset-y-0 w-px opacity-70" style={{ backgroundColor: meta.color }} aria-hidden="true" />
      )}
      <button
        type="button"
        onClick={canExpand ? onExpand : undefined}
        disabled={!canExpand}
        aria-expanded={canExpand ? expanded : undefined}
        className="w-full p-4 text-left disabled:cursor-default"
      >
        <div className="flex items-start justify-between gap-2">
          <span className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ backgroundColor: meta.color }} />
          {isCompleted ? (
            <CheckCircle2 className="h-4 w-4 text-[#4ADE80]" aria-label="Completed" />
          ) : agent.state === 'failed' ? (
            <XCircle className="h-4 w-4 text-[#F44E5E]" aria-label="Failed" />
          ) : expanded ? (
            <ChevronDown className="h-4 w-4 text-[#8E8E9E]" />
          ) : (
            <ChevronRight className="h-4 w-4 text-[#8E8E9E]" />
          )}
        </div>
        <h3 className="mt-3 text-[15px] font-medium text-white">{meta.name}</h3>
        <p className="mt-0.5 text-xs font-medium" style={{ color: meta.color }}>{meta.role}</p>
        <p className="mt-3 min-h-10 text-xs text-[#8E8E9E]">{meta.description}</p>
        <div className="mt-4 flex items-center justify-between gap-2 border-t border-[#1F1F2B] pt-3">
          <span className="text-xs text-[#8E8E9E]">{statusLabel}</span>
          {isRunning && (
            <span className="font-mono text-xs" style={{ color: meta.color }}>
              {elapsedLabel(agent.startedAtUtc)}
            </span>
          )}
        </div>
        {isRunning && agent.currentStep && (
          <p className="mt-2 truncate font-mono text-[11px] text-[#8E8E9E]">{agent.currentStep}</p>
        )}
        {isCompleted && resultText && (
          <p className="mt-2 line-clamp-2 text-xs text-[#F4F4F6]">{resultText}</p>
        )}
        {agent.state === 'skipped' && (
          <p className="mt-2 text-xs text-[#8E8E9E]">Skipped</p>
        )}
      </button>

      {agent.name === 'response' && agent.state === 'needs_approval' && responseAction && (
        <div className="border-t border-[#1F1F2B] p-4">
          <dl className="space-y-2 text-xs">
            <div><dt className="text-[#8E8E9E]">Target IP</dt><dd className="mt-0.5 font-mono text-white">{responseAction.sourceIp}</dd></div>
            <div><dt className="text-[#8E8E9E]">Proposed action</dt><dd className="mt-0.5 text-[#E4E4EC]">{responseAction.proposedRule}</dd></div>
          </dl>
          <div className="mt-3 flex gap-2">
            <Button variant="approve" onClick={() => onApprove(responseAction)}>Approve</Button>
            <Button variant="danger" onClick={() => onReject(responseAction)}>Reject</Button>
          </div>
        </div>
      )}

      {expanded && canExpand && (
        <div className="border-t border-[#1F1F2B] p-4">
          {agent.error ? (
            <p className="text-sm text-[#F44E5E]">{agent.error}</p>
          ) : agent.result == null ? (
            <p className="text-sm text-[#8E8E9E]">No result details reported.</p>
          ) : (
            <pre className="netops-scrollbar max-h-64 overflow-auto whitespace-pre-wrap font-mono text-xs text-[#9E9EAE]">
              {resultText}
            </pre>
          )}
        </div>
      )}

      {agent.name === 'verification' && (agent.state === 'completed' || agent.state === 'failed') && (
        <div className="border-t border-[#1F1F2B] px-4 py-3 text-xs">
          <span className="text-[#8E8E9E]">Verification: </span>
          <span className={
            verificationLabel === 'Verified'
              ? 'text-[#4ADE80]'
              : verificationLabel === 'Failed'
                ? 'text-[#F44E5E]'
                : 'text-[#FBB064]'
          }>
            {verificationLabel}
          </span>
        </div>
      )}
    </section>
  );
}

export function AgentsPage() {
  const { accessToken } = useAuth();
  const queryClient = useQueryClient();
  const [searchParams] = useSearchParams();
  const [selectedIncident, setSelectedIncident] = useState(searchParams.get('incident') ?? '');
  const [history, setHistory] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const [confirmAction, setConfirmAction] = useState<ResponseAction | null>(null);
  const [rejectReason, setRejectReason] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [osChoice, setOsChoice] = useState('All');
  const [selectedServerId, setSelectedServerId] = useState('');
  const [windowMinutes, setWindowMinutes] = useState<5 | 15 | 60>(15);
  const [scanId, setScanId] = useState<string | null>(null);
  const [scanRunning, setScanRunning] = useState(false);
  const [scanEnded, setScanEnded] = useState(false);
  const [scanNotice, setScanNotice] = useState<string | null>(null);
  const [scanProgress, setScanProgress] = useState<ScanProgress | null>(null);
  const [expandedScanAgents, setExpandedScanAgents] = useState<Set<ScanAgentName>>(new Set());
  const [responseAction, setResponseAction] = useState<ResponseAction | null>(null);
  const pendingSocketUpdates = useRef<unknown[]>([]);
  const socketUpdateTimer = useRef<number | null>(null);
  const { status: socketStatus, lastPayload } = useDashboardSocket(accessToken);

  const initialWaitingAgents = useMemo<ScanAgentProgress[]>(
    () => SCAN_AGENT_ORDER.map((name) => ({ name, state: 'waiting' })),
    [],
  );

  const incidentsQuery = useQuery({
    queryKey: ['incidents', accessToken],
    queryFn: () => apiRequest<{ items: Incident[] }>('/incidents?page=1&pageSize=100', accessToken),
  });
  const runsQuery = useQuery({
    queryKey: ['agent-runs', accessToken, selectedIncident],
    queryFn: () => apiRequest<{ items: AgentRun[] }>(`/agents/runs${selectedIncident ? `?incidentId=${encodeURIComponent(selectedIncident)}` : ''}`, accessToken),
  });
  const actionsQuery = useQuery({
    queryKey: ['response-actions', accessToken, selectedIncident],
    queryFn: () => apiRequest<{ items: ResponseAction[] }>(`/response-actions${selectedIncident ? `?incidentId=${encodeURIComponent(selectedIncident)}` : ''}`, accessToken),
  });
  const serversQuery = useQuery({
    queryKey: ['servers', accessToken],
    queryFn: () => apiRequest<Server[]>('/servers', accessToken),
    refetchInterval: 5000,
  });
  const aiTestQuery = useQuery({
    queryKey: ['ai-provider-test'],
    queryFn: () => apiRequest<{
      configured: boolean;
      provider: string;
      model: string;
      available?: boolean;
      result?: unknown;
      error?: string;
    }>('/ai/test', accessToken, { method: 'POST' }),
    retry: false,
  });
  const aiProviderError: string =
    typeof aiTestQuery.data?.error === 'string'
      ? aiTestQuery.data.error
      : 'Groq could not answer.';
  const aiProviderModel: string =
    typeof aiTestQuery.data?.model === 'string'
      ? aiTestQuery.data.model
      : 'configured model';

  const incidents = incidentsQuery.data?.items ?? [];
  const activeIncident = incidents.find((incident) => incident.id === selectedIncident);
  const runs = runsQuery.data?.items ?? [];
  const actions = actionsQuery.data?.items ?? [];
  const servers = serversQuery.data ?? [];
  const run = runs[0];

  const osNames = useMemo(
    () => Array.from(new Set(
      servers
        .map((server) => server.osName?.trim())
        .filter((name): name is string => Boolean(name)),
    )),
    [servers],
  );
  const filteredServers = useMemo(
    () => osChoice === 'All'
      ? servers
      : servers.filter((server) => server.osName === osChoice),
    [osChoice, servers],
  );
  const selectedServer = servers.find((server) => server.id === selectedServerId);

  useEffect(() => {
    if (!selectedServerId) return;
    if (!filteredServers.some((server) => server.id === selectedServerId)) {
      setSelectedServerId('');
    }
  }, [filteredServers, selectedServerId]);

  useEffect(() => {
    const savedScanId = window.localStorage.getItem('sentinelx:active-scan-id');
    if (!savedScanId) return;
    setScanId(savedScanId);
    void apiRequest<ScanProgress>(`/scans/${encodeURIComponent(savedScanId)}`, accessToken)
      .then((savedScan) => {
        setScanProgress(savedScan);
        setScanRunning(savedScan.status === 'running');
        setScanEnded(savedScan.status !== 'running');
        if (savedScan.status !== 'running') {
          window.localStorage.removeItem('sentinelx:active-scan-id');
        }
      })
      .catch((error) => {
        if (error instanceof ApiUnavailableError) setScanNotice('Scan service not available');
        else setScanNotice(error instanceof Error ? error.message : 'The scan could not be restored.');
        window.localStorage.removeItem('sentinelx:active-scan-id');
      });
  }, [accessToken]);

  useEffect(() => {
    if (socketStatus !== 'reconnecting' || !scanId) return;
    setScanNotice('Reconnecting');
    void apiRequest<ScanProgress>(`/scans/${encodeURIComponent(scanId)}`, accessToken)
      .then((savedScan) => {
        setScanProgress(savedScan);
        setScanRunning(savedScan.status === 'running');
        setScanEnded(savedScan.status !== 'running');
        if (savedScan.status !== 'running') {
          window.localStorage.removeItem('sentinelx:active-scan-id');
        }
      })
      .catch((error) => {
        setScanNotice(error instanceof Error ? error.message : 'The scan could not be refreshed.');
      });
  }, [socketStatus, scanId, accessToken]);

  useEffect(() => {
    if (!scanRunning || !scanId) return;

    const refresh = () => {
      void apiRequest<ScanProgress>(`/scans/${encodeURIComponent(scanId)}`, accessToken)
        .then((savedScan) => {
          setScanProgress(savedScan);
          setScanRunning(savedScan.status === 'running');
          setScanEnded(savedScan.status !== 'running');
          if (savedScan.status !== 'running') {
            window.localStorage.removeItem('sentinelx:active-scan-id');
          }
        })
        .catch((error) => {
          if (error instanceof ApiUnavailableError) setScanNotice('Scan service not available');
        });
    };

    const timer = window.setInterval(refresh, 1500);
    return () => window.clearInterval(timer);
  }, [scanRunning, scanId, accessToken]);

  const applySocketUpdate = (value: unknown) => {
    const payload = payloadRecord(value);
    if (!payload) return;
    const messageType = String(payload.type ?? payload.event_type ?? payload.event ?? '');
    if (messageType !== 'scan.updated' && messageType !== 'agent.run') return;

    const nestedPayload =
      payloadRecord(payload.payload) ??
      payloadRecord(payload.data) ??
      payload;
    const incomingScanId = String(
      nestedPayload.scan_id ?? nestedPayload.scanId ?? payload.scan_id ?? payload.scanId ?? '',
    );
    if (!incomingScanId || (scanId && incomingScanId !== scanId)) return;

    if (messageType === 'scan.updated') {
      const scanStatus = String(nestedPayload.status ?? 'running');
      setScanRunning(scanStatus === 'running');
      setScanEnded(scanStatus !== 'running');

      setScanProgress((current) => {
        const agents = initialWaitingAgents.map((waiting) =>
          current?.agents.find((agent) => agent.name === waiting.name) ?? waiting,
        );
        const incomingAgents = Array.isArray(nestedPayload.agents)
          ? nestedPayload.agents as unknown[]
          : [];

        const mappedUpdates = incomingAgents.map((incoming): ScanAgentProgress | null => {
          const record = payloadRecord(incoming);
          if (!record) return null;
          const rawName = String(record.name ?? record.agent_name ?? record.agent ?? '');
          const name = rawName.toLowerCase() as ScanAgentName;
          if (!SCAN_AGENT_ORDER.includes(name)) return null;
          const rawState = String(record.state ?? record.status ?? 'waiting').toLowerCase();
          let state: ScanAgentProgress['state'];
          if (rawState === 'needs_approval' || rawState === 'waiting_for_approval') state = 'needs_approval';
          else if (rawState === 'running') state = 'running';
          else if (rawState === 'completed' || rawState === 'verified') state = 'completed';
          else if (rawState === 'skipped') state = 'skipped';
          else if (rawState === 'failed') state = 'failed';
          else state = 'waiting';
          return {
            name,
            state,
            currentStep: typeof record.current_step === 'string'
              ? record.current_step
              : typeof record.currentStep === 'string'
                ? record.currentStep
                : undefined,
            startedAtUtc: typeof record.started_at === 'string'
              ? record.started_at
              : typeof record.startedAtUtc === 'string'
                ? record.startedAtUtc
                : undefined,
            endedAtUtc: typeof record.ended_at === 'string'
              ? record.ended_at
              : typeof record.endedAtUtc === 'string'
                ? record.endedAtUtc
                : undefined,
            result: record.result,
            error: typeof record.error === 'string' ? record.error : undefined,
            responseActionId: typeof record.response_action_id === 'string'
              ? record.response_action_id
              : typeof record.responseActionId === 'string'
                ? record.responseActionId
                : undefined,
          };
        }).filter((agent): agent is ScanAgentProgress => agent !== null);

        let activeIndex = agents.findIndex((agent) =>
          agent.state === 'waiting' || agent.state === 'running' || agent.state === 'needs_approval',
        );
        if (activeIndex < 0) activeIndex = agents.length - 1;

        for (const update of mappedUpdates) {
          const updateIndex = SCAN_AGENT_ORDER.indexOf(update.name);
          if (updateIndex > activeIndex) continue;
          agents[updateIndex] = update;

          if (update.state === 'completed' || update.state === 'failed' || update.state === 'skipped') {
            activeIndex = SCAN_AGENT_ORDER.findIndex((_name, index) => {
              if (index <= updateIndex) return false;
              const agent = agents[index];
              return agent.state === 'waiting';
            });
            if (activeIndex < 0) activeIndex = agents.length;
          }
        }

        const noThreatDetected = nestedPayload.no_threat_detected === true ||
          nestedPayload.noThreatDetected === true ||
          nestedPayload.threat_detected === false ||
          nestedPayload.threatDetected === false;
        if (noThreatDetected) {
          for (let index = 0; index < agents.length; index += 1) {
            if (index > 0 && agents[index].state === 'waiting') {
              agents[index] = { ...agents[index], state: 'skipped' };
            }
          }
        }

        return {
          scanId: incomingScanId,
          serverId: typeof nestedPayload.server_id === 'string'
            ? nestedPayload.server_id
            : typeof nestedPayload.serverId === 'string'
              ? nestedPayload.serverId
              : current?.serverId ?? '',
          windowMinutes: (typeof nestedPayload.window_minutes === 'number'
            ? nestedPayload.window_minutes
            : typeof nestedPayload.windowMinutes === 'number'
              ? nestedPayload.windowMinutes
              : current?.windowMinutes ?? windowMinutes) as ScanProgress['windowMinutes'],
          status: scanStatus === 'failed' ? 'failed' : scanStatus === 'completed' ? 'completed' : 'running',
          threatDetected: typeof nestedPayload.threat_detected === 'boolean'
            ? nestedPayload.threat_detected
            : typeof nestedPayload.threatDetected === 'boolean'
              ? nestedPayload.threatDetected
              : current?.threatDetected,
          noThreatDetected,
          agents,
          updatedAtUtc: typeof nestedPayload.updated_at === 'string'
            ? nestedPayload.updated_at
            : typeof nestedPayload.updatedAtUtc === 'string'
              ? nestedPayload.updatedAtUtc
              : current?.updatedAtUtc,
        };
      });
      return;
    }

    const rawAgentName = String(
      nestedPayload.agent_name ?? nestedPayload.agentName ?? nestedPayload.agent ?? nestedPayload.name ?? '',
    ).toLowerCase();
    if (!SCAN_AGENT_ORDER.includes(rawAgentName as ScanAgentName)) return;
    const agentName = rawAgentName as ScanAgentName;
    const rawState = String(nestedPayload.state ?? nestedPayload.status ?? 'running').toLowerCase();
    let state: ScanAgentProgress['state'];
    if (rawState === 'needs_approval' || rawState === 'waiting_for_approval') state = 'needs_approval';
    else if (rawState === 'running') state = 'running';
    else if (rawState === 'completed' || rawState === 'verified') state = 'completed';
    else if (rawState === 'skipped') state = 'skipped';
    else if (rawState === 'failed') state = 'failed';
    else state = 'waiting';

    setScanProgress((current) => {
      const agents = initialWaitingAgents.map((waiting) =>
        current?.agents.find((agent) => agent.name === waiting.name) ?? waiting,
      );
      const agentIndex = SCAN_AGENT_ORDER.indexOf(agentName);
      let activeIndex = agents.findIndex((agent) =>
        agent.state === 'waiting' || agent.state === 'running' || agent.state === 'needs_approval',
      );
      if (activeIndex < 0) activeIndex = 0;
      if (agentIndex > activeIndex) return current;

      agents[agentIndex] = {
        name: agentName,
        state,
        currentStep: typeof nestedPayload.current_step === 'string'
          ? nestedPayload.current_step
          : typeof nestedPayload.currentStep === 'string'
            ? nestedPayload.currentStep
            : undefined,
        startedAtUtc: typeof nestedPayload.started_at === 'string'
          ? nestedPayload.started_at
          : typeof nestedPayload.startedAtUtc === 'string'
            ? nestedPayload.startedAtUtc
            : agents[agentIndex].startedAtUtc,
        endedAtUtc: typeof nestedPayload.ended_at === 'string'
          ? nestedPayload.ended_at
          : typeof nestedPayload.endedAtUtc === 'string'
            ? nestedPayload.endedAtUtc
            : undefined,
        result: nestedPayload.result,
        error: typeof nestedPayload.error === 'string' ? nestedPayload.error : undefined,
        responseActionId: typeof nestedPayload.response_action_id === 'string'
          ? nestedPayload.response_action_id
          : typeof nestedPayload.responseActionId === 'string'
            ? nestedPayload.responseActionId
            : undefined,
      };

      if (nestedPayload.no_threat_detected === true || nestedPayload.noThreatDetected === true) {
        for (let index = 1; index < agents.length; index += 1) {
          if (agents[index].state === 'waiting') agents[index] = { ...agents[index], state: 'skipped' };
        }
        setScanRunning(false);
        setScanEnded(true);
      }

      return {
        scanId: incomingScanId,
        serverId: current?.serverId ?? '',
        windowMinutes: current?.windowMinutes ?? windowMinutes,
        status: state === 'failed' ? 'failed' : 'running',
        threatDetected: typeof nestedPayload.threat_detected === 'boolean'
          ? nestedPayload.threat_detected
          : current?.threatDetected,
        noThreatDetected: nestedPayload.no_threat_detected === true || nestedPayload.noThreatDetected === true,
        agents,
        updatedAtUtc: typeof nestedPayload.updated_at === 'string'
          ? nestedPayload.updated_at
          : typeof nestedPayload.updatedAtUtc === 'string'
            ? nestedPayload.updatedAtUtc
            : current?.updatedAtUtc,
      };
    });
  };

  useEffect(() => {
    if (lastPayload == null) return;
    const payload = payloadRecord(lastPayload);
    if (payload?.type === 'server.status') {
      void queryClient.invalidateQueries({ queryKey: ['servers'] });
      void queryClient.refetchQueries({ queryKey: ['servers'] });
    }
    pendingSocketUpdates.current.push(lastPayload);
    if (socketUpdateTimer.current !== null) return;

    const drain = () => {
      const update = pendingSocketUpdates.current.shift();
      if (update !== undefined) {
        applySocketUpdate(update);
      }
      if (pendingSocketUpdates.current.length > 0) {
        socketUpdateTimer.current = window.setTimeout(drain, 600);
      } else {
        socketUpdateTimer.current = null;
      }
    };
    socketUpdateTimer.current = window.setTimeout(drain, 600);
  }, [lastPayload]);

  useEffect(() => () => {
    if (socketUpdateTimer.current !== null) window.clearTimeout(socketUpdateTimer.current);
  }, []);

  useEffect(() => {
    const responseAgent = scanProgress?.agents.find((agent) => agent.name === 'response');
    const responseActionId = responseAgent?.responseActionId;
    if (!responseActionId) {
      setResponseAction(null);
      return;
    }
    void apiRequest<ResponseAction>(
      `/response-actions/${encodeURIComponent(responseActionId)}`,
      accessToken,
    )
      .then(setResponseAction)
      .catch(() => setResponseAction(null));
  }, [scanProgress, accessToken]);

  const startScan = async () => {
    if (!selectedServer || selectedServer.status !== 'online' || scanRunning) return;
    setScanNotice(null);
    setScanProgress(null);
    setScanEnded(false);
    setExpandedScanAgents(new Set());
    setResponseAction(null);
    try {
      const result = await apiRequest<{ scan_id: string }>(
        '/scans',
        accessToken,
        {
          method: 'POST',
          body: JSON.stringify({
            server_id: selectedServer.id,
            window_minutes: windowMinutes,
          }),
        },
      );
      setScanId(result.scan_id);
      setScanRunning(true);
      window.localStorage.setItem('sentinelx:active-scan-id', result.scan_id);

      try {
        const restored = await apiRequest<ScanProgress>(
          `/scans/${encodeURIComponent(result.scan_id)}`,
          accessToken,
        );
        setScanProgress(restored);
        setScanRunning(restored.status === 'running');
        setScanEnded(restored.status !== 'running');
      } catch {
        setScanProgress({
          scanId: result.scan_id,
          serverId: selectedServer.id,
          windowMinutes,
          status: 'running',
          agents: initialWaitingAgents,
        });
      }
    } catch (error) {
      setScanRunning(false);
      if (error instanceof ApiHttpError && error.status === 409) {
        try {
          const savedScan = await apiRequest<ScanProgress>(
            `/scans/${encodeURIComponent(scanId)}`,
            accessToken,
          );
          setScanProgress(savedScan);
          setScanRunning(savedScan.status === 'running');
          setScanEnded(savedScan.status !== 'running');
          if (savedScan.status !== 'running') {
            setScanNotice(`Scan ended with status: ${savedScan.status}.`);
            window.localStorage.removeItem('sentinelx:active-scan-id');
            return;
          }
        } catch {
          // The scan is already no longer running, so continue with the normal 409 notice.
        }
      }
      if (error instanceof ApiHttpError && error.status === 409) {
        setScanNotice('The server is offline or already being scanned.');
      } else if (error instanceof ApiHttpError && error.status === 404) {
        setScanNotice('Scan service not available');
      } else if (error instanceof ApiUnavailableError) {
        setScanNotice('Scan service not available');
      } else {
        setScanNotice(error instanceof Error ? error.message : 'The scan could not be started.');
      }
    }
  };

  const newScan = () => {
    setScanId(null);
    setScanRunning(false);
    setScanEnded(false);
    setScanNotice(null);
    setScanProgress(null);
    setExpandedScanAgents(new Set());
    setResponseAction(null);
    window.localStorage.removeItem('sentinelx:active-scan-id');
  };

  const cancelScan = async () => {
    if (!scanId) return;
    try {
      await apiRequest<{ scan_id: string; status: string }>(
        `/scans/${encodeURIComponent(scanId)}/cancel`,
        accessToken,
        { method: 'POST' },
      );
      setScanRunning(false);
      setScanEnded(true);
      setScanNotice('Scan cancelled.');
      window.localStorage.removeItem('sentinelx:active-scan-id');
    } catch (error) {
      setScanNotice(error instanceof Error ? error.message : 'The scan could not be cancelled.');
    }
  };

  const replay = () => {
    if (!run?.replayable) return;
    setExpanded(true);
    setNotice('Replay started. Advancing only through recorded outputs.');
  };

  const submitAction = async (decision: 'approve' | 'reject') => {
    if (!confirmAction) return;
    const operatorName = window.localStorage.getItem('sentinelx.operatorName')?.trim();
    if (!operatorName) {
      setNotice('Set your operator name in Profile before approving or rejecting.');
      return;
    }
    if (decision === 'reject' && !rejectReason.trim()) {
      setNotice('A rejection reason is required.');
      return;
    }
    setSubmitting(true);
    setNotice(null);
    try {
      await apiRequest(
        `/response-actions/${encodeURIComponent(confirmAction.id)}/${decision}`,
        accessToken,
        { method: 'POST', body: JSON.stringify(decision === 'reject'
          ? { operator_name: operatorName, reason: rejectReason }
          : { operator_name: operatorName }) },
      );
      setNotice(decision === 'approve' ? 'Approval sent to the backend.' : 'Rejection sent to the backend.');
      setConfirmAction(null);
      setRejectReason('');
    } catch (error) {
      setNotice(error instanceof Error ? error.message : 'The decision could not be submitted.');
    } finally {
      setSubmitting(false);
    }
  };

  const pipeline = useMemo(() => run?.stages ?? [], [run]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-[12.5px] text-[#8E8E9E]">Recorded and live multi-agent security workflow</p>
        <div className="flex rounded-[8px] border border-[#242432] bg-[#121218] p-1">
          <button type="button" onClick={() => setHistory(false)} className={`rounded-[6px] px-3.5 py-1 text-[12.5px] font-medium ${!history ? 'bg-[#CBC0FF] text-[#111018]' : 'text-[#8E8E9E] hover:text-white'}`}>Live</button>
          <button type="button" onClick={() => setHistory(true)} className={`rounded-[6px] px-3.5 py-1 text-[12.5px] font-medium ${history ? 'bg-[#CBC0FF] text-[#111018]' : 'text-[#8E8E9E] hover:text-white'}`}>History</button>
        </div>
      </div>

      {notice && <div role="status" className="rounded-[10px] border border-[#2A2A3A] bg-[#16161F] px-4 py-2.5 text-[12.5px] text-[#C4B5FD]">{notice}</div>}

      {!history && (
        <section className="rounded-[12px] border border-[#22222E] bg-[#121218] p-5">
          <div className="grid gap-3 lg:grid-cols-[minmax(180px,1fr)_minmax(260px,1.4fr)_150px_auto_auto] lg:items-end">
            <label className="text-[11.5px] text-[#8E8E9E]">
              Operating System
              <select
                value={osChoice}
                onChange={(event) => setOsChoice(event.target.value)}
                className="netops-input mt-1.5 h-10 w-full rounded-[8px] px-3 text-[13px]"
              >
                <option value="All">All</option>
                {osNames.map((name) => <option key={name} value={name}>{name}</option>)}
              </select>
            </label>

            <label className="text-[11.5px] text-[#8E8E9E]">
              Server
              <select
                value={selectedServerId}
                onChange={(event) => setSelectedServerId(event.target.value)}
                className="netops-input mt-1.5 h-10 w-full rounded-[8px] px-3 text-[13px]"
              >
                <option value="">Select a server</option>
                {filteredServers.map((server) => (
                  <option key={server.id} value={server.id}>
                    {server.hostname} · {server.ipAddresses.join(', ') || 'IP not reported'} · {server.osVersion ?? 'OS version not reported'} · {server.status}
                  </option>
                ))}
              </select>
            </label>

            <label className="text-[11.5px] text-[#8E8E9E]">
              Time Window
              <select
                value={windowMinutes}
                onChange={(event) => setWindowMinutes(Number(event.target.value) as 5 | 15 | 60)}
                className="netops-input mt-1.5 h-10 w-full rounded-[8px] px-3 text-[13px]"
              >
                <option value={5}>5m</option>
                <option value={15}>15m</option>
                <option value={60}>1h</option>
              </select>
            </label>

            <Button
              variant="primary"
              onClick={() => void startScan()}
              disabled={!selectedServer || selectedServer.status !== 'online' || scanRunning}
              disabledReason={
                scanRunning
                  ? 'A scan is already running.'
                  : selectedServer?.status !== 'online'
                    ? 'Select an online server.'
                    : undefined
              }
            >
              <Radar className="h-4 w-4" />
              Start Scan
            </Button>

            {scanEnded && (
              <Button variant="secondary" onClick={newScan}>New Scan</Button>
            )}
            {scanRunning && scanId && (
              <Button variant="danger" onClick={() => void cancelScan()}>Stop Scan</Button>
            )}
          </div>

          {selectedServer && (
            <div className="mt-3 flex items-center gap-2 text-xs text-[#8E8E9E]">
              <span
                className={`h-2 w-2 rounded-full ${
                  selectedServer.status === 'online'
                    ? 'bg-[#4ADE80]'
                    : selectedServer.status === 'stale'
                      ? 'bg-[#FBB064]'
                      : 'bg-[#7A7A8C]'
                }`}
              />
              <span className="capitalize">{selectedServer.status}</span>
              <span className="font-mono text-[#E4E4EC]">{selectedServer.hostname}</span>
              {selectedServer.ipAddresses.length > 0 && (
                <span className="font-mono">{selectedServer.ipAddresses.join(', ')}</span>
              )}
            </div>
          )}

          {selectedServer && selectedServer.status !== 'online' && (
            <p role="status" className="mt-3 text-sm text-[#FBB064]">
              Start Scan is unavailable until the SentinelX agent on this server sends a recent heartbeat.
            </p>
          )}

          {scanNotice && (
            <p role="status" className="mt-3 text-sm text-[#FBB064]">{scanNotice}</p>
          )}
          {aiTestQuery.isLoading && (
            <p role="status" className="mt-3 text-xs text-[#8E8E9E]">Testing Groq provider…</p>
          )}
          {aiTestQuery.data?.available === false && (
            <p role="alert" className="mt-3 text-sm text-[#F44E5E]">
              Investigation Agent unavailable: {aiProviderError}
            </p>
          )}
          {Boolean(aiTestQuery.data?.result) && (
            <p role="status" className="mt-3 text-sm text-[#4ADE80]">
              Groq provider ready: {aiProviderModel}
            </p>
          )}
        </section>
      )}

      {!history && (
        <>
          {scanProgress?.noThreatDetected && (
            <div className="rounded-[12px] border border-[#1E4731] bg-[#13291E] px-4 py-3 text-sm text-[#4ADE80]" role="status">
              No threats detected
            </div>
          )}

          <section aria-label="Four-agent scan pipeline">
            <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
              {SCAN_AGENT_ORDER.map((name, index) => {
                const agent = scanProgress?.agents.find((item) => item.name === name) ?? {
                  name,
                  state: 'waiting' as const,
                };
                return (
                  <div key={name} className="relative min-w-0">
                    <ScanAgentCard
                      agent={agent}
                      expanded={expandedScanAgents.has(name)}
                      onExpand={() => setExpandedScanAgents((current) => {
                        const next = new Set(current);
                        if (next.has(name)) next.delete(name);
                        else next.add(name);
                        return next;
                      })}
                      responseAction={responseAction}
                      onApprove={(action) => setConfirmAction(action)}
                      onReject={(action) => setConfirmAction(action)}
                    />
                    {index < SCAN_AGENT_ORDER.length - 1 && (
                      <ChevronRight
                        className="absolute -right-5 top-1/2 hidden -translate-y-1/2 text-[#323244] xl:block"
                        aria-hidden="true"
                      />
                    )}
                  </div>
                );
              })}
            </div>
          </section>
        </>
      )}

      {history ? (
        <Panel title="Response action history">
          {actions.length ? (
            <div className="netops-scrollbar overflow-x-auto">
              <table className="w-full text-left text-[12.5px]">
                <thead className="border-b border-[#22222E] text-[11px] uppercase tracking-[0.04em] text-[#7E7E90]"><tr><th className="py-3 font-medium">Action</th><th className="font-medium">Target</th><th className="font-medium">Approval</th><th className="font-medium">Execution</th><th className="font-medium">Verification</th></tr></thead>
                <tbody className="text-[#D8D8E4]">{actions.map((action) => <tr key={action.id} className="border-b border-[#1D1D28] hover:bg-[#171721]"><td className="py-3 font-mono text-xs text-[#C4B5FD]">{action.id}</td><td className="font-mono">{action.sourceIp}</td><td>{action.approvalStatus}</td><td>{action.executionStatus}</td><td>{action.verificationStatus}</td></tr>)}</tbody>
              </table>
            </div>
          ) : <EmptyState title="No action history" detail="The backend has not reported past response actions." />}
        </Panel>
      ) : (
        <div className="grid gap-4 lg:grid-cols-[290px_1fr]">
          <aside className="space-y-2">
            <Panel title="Incident queue">
              {incidentsQuery.isLoading ? <EmptyState title="Loading incidents" detail="Waiting for the backend." /> :
                incidents.length ? incidents.map((incident) => (
                  <button key={incident.id} type="button" onClick={() => setSelectedIncident(incident.id)} className={`mb-2 w-full rounded-[10px] border p-3 text-left transition-colors ${selectedIncident === incident.id ? 'border-[#C4B5FD]/60 bg-[#C4B5FD]/10' : 'border-[#22222E] bg-[#16161F] hover:border-[#323244]'}`}>
                    <div className="flex items-center justify-between gap-2"><SeverityBadge severity={incident.severity} /><span className="font-mono text-xs text-[#D8D8E4]">{incident.riskScore}</span></div>
                    <p className="mt-2 font-medium text-white">{incident.title}</p>
                    <p className="mt-1 text-xs text-[#8E8E9E]">{incident.serverHostname ?? incident.serverId} · {incident.sourceIp ?? 'Source unavailable'}</p>
                    <p className="mt-1 text-xs text-[#7A7A8C]">{incident.status} · {incident.detectedAtUtc}</p>
                  </button>
                )) : <EmptyState title="No incidents" detail="No incident queue data is available." />}
            </Panel>
          </aside>

          <section className="min-w-0 space-y-4">
            {activeIncident && <div className="rounded-[12px] border border-[#22222E] bg-[#121218] p-4"><h2 className="font-medium text-white">{activeIncident.title}</h2><p className="mt-1 text-sm text-[#8E8E9E]">{activeIncident.ruleName ?? 'Detection rule not reported'}</p></div>}
            <Panel title="Run pipeline">
              {pipeline.length ? (
                <div className="flex flex-wrap items-center gap-2">
                  {pipeline.map((stage, index) => (
                    <div key={stage.name} className="flex items-center gap-2">
                      {index > 0 && <span className="h-px w-5 bg-[#2A2A38]" />}
                      <span className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-1 text-xs ${stage.status === 'completed' ? 'border-[#1E4731] bg-[#13291E] text-[#4ADE80]' : stage.status === 'running' ? 'border-[#C4B5FD]/50 bg-[#C4B5FD]/10 text-[#C4B5FD]' : 'border-[#262634] bg-[#16161F] text-[#8E8E9E]'}`}>
                        {stage.status === 'completed' ? <CheckCircle2 className="h-3 w-3" /> : stage.status === 'failed' ? <XCircle className="h-3 w-3" /> : <Circle className="h-3 w-3" />}
                        {stage.name.replace('_', ' ')}
                      </span>
                    </div>
                  ))}
                </div>
              ) : <EmptyState title="No run stages" detail="Agent pipeline updates will appear when the backend reports a run." />}
            </Panel>

            {run ? (
              <div className="space-y-3">
                {([
                  { name: 'Detection', role: 'The Lookout', color: '#C4B5FD', output: run.detection },
                  { name: 'Investigation', role: 'The Detective', color: '#2DD4BF', output: run.investigation },
                  { name: 'Response', role: 'The Bouncer', color: '#FBB064', output: run.response },
                  { name: 'Verification', role: 'The Proof Checker', color: '#F44E5E', output: run.verification },
                ] as const).map(({ name, role, color, output }) => (
                  <section key={name} className="rounded-[12px] border border-[#22222E] bg-[#121218]">
                    <button type="button" onClick={() => setExpanded((value) => !value)} className="flex w-full items-center justify-between px-4 py-3.5 text-left">
                      <div className="flex items-center gap-3"><span className="h-2.5 w-2.5 rounded-full" style={{ background: String(color) }} /><div><p className="font-medium text-white">{name}</p><p className="text-xs text-[#8E8E9E]">{role}</p></div></div>
                      {expanded ? <ChevronDown className="h-4 w-4 text-[#8E8E9E]" /> : <ChevronRight className="h-4 w-4 text-[#8E8E9E]" />}
                    </button>
                    {expanded && <div className="border-t border-[#1F1F2B] p-4 text-sm text-[#9E9EAE]">{output == null ? 'Not reported by the backend.' : <pre className="netops-scrollbar overflow-auto whitespace-pre-wrap font-mono text-xs">{typeof output === 'string' ? output : JSON.stringify(output, null, 2)}</pre>}</div>}
                  </section>
                ))}
              </div>
            ) : <EmptyState title="No agent run" detail="Select an incident after the backend reports an agent run." />}

            {run?.replayable && <Button variant="primary" onClick={replay}>Replay Run</Button>}

            {actions.map((action) => (
              <Panel key={action.id} title="Pending response action">
                <div className="grid gap-3 text-sm sm:grid-cols-2">
                  <div><span className="text-xs text-[#7E7E90]">Target IP</span><p className="font-mono text-white">{action.sourceIp}</p></div>
                  <div><span className="text-xs text-[#7E7E90]">Port</span><p className="font-mono text-white">{action.port ?? 'Not reported'}</p></div>
                  <div><span className="text-xs text-[#7E7E90]">Duration</span><p className="text-[#E4E4EC]">{action.durationSeconds} seconds</p></div>
                  <div><span className="text-xs text-[#7E7E90]">Proposed rule</span><p className="font-mono text-[#C4B5FD]">{action.proposedRule}</p></div>
                  <div><span className="text-xs text-[#7E7E90]">Approval</span><p className="text-[#E4E4EC]">{action.approvalStatus}</p></div>
                  <div><span className="text-xs text-[#7E7E90]">Execution</span><p className="text-[#E4E4EC]">{action.executionStatus}</p></div>
                  <div><span className="text-xs text-[#7E7E90]">Verification</span><p className="text-[#E4E4EC]">{action.verificationStatus}</p></div>
                </div>
                {action.approvalStatus === 'pending' && (
                  <div className="mt-4 flex gap-2">
                    <Button variant="approve" onClick={() => setConfirmAction(action)}>Approve Action</Button>
                    <Button variant="danger" onClick={() => setConfirmAction(action)}>Reject</Button>
                  </div>
                )}
              </Panel>
            ))}
          </section>
        </div>
      )}

      {confirmAction && (
        <div role="dialog" aria-modal="true" aria-label="Response action confirmation" className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-[2px]">
          <div className="w-full max-w-lg rounded-[12px] border border-[#2A2A3A] bg-[#121218] p-5 shadow-2xl">
            <h2 className="text-[16px] font-semibold text-white">Confirm response action</h2>
            <dl className="mt-4 grid grid-cols-2 gap-3 text-sm"><dt className="text-[#8E8E9E]">Server</dt><dd className="text-white">{confirmAction.serverHostname ?? confirmAction.serverId}</dd><dt className="text-[#8E8E9E]">IP</dt><dd className="font-mono text-white">{confirmAction.sourceIp}</dd><dt className="text-[#8E8E9E]">Port</dt><dd className="text-white">{confirmAction.port ?? 'Not reported'}</dd><dt className="text-[#8E8E9E]">Duration</dt><dd className="text-white">{confirmAction.durationSeconds} seconds</dd></dl>
            <label className="mt-4 block text-[12.5px] text-[#9E9EAE]">Rejection reason (required to reject)<textarea value={rejectReason} onChange={(event) => setRejectReason(event.target.value)} className="netops-input mt-1.5 h-20 w-full rounded-[8px] p-3 text-sm" /></label>
            <div className="mt-5 flex justify-end gap-2">
              <Button variant="ghost" onClick={() => { setConfirmAction(null); setRejectReason(''); }}>Cancel</Button>
              <Button variant="approve" loading={submitting} onClick={() => void submitAction('approve')}>Confirm Approval</Button>
              <Button variant="danger" loading={submitting} onClick={() => void submitAction('reject')}>Reject</Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
