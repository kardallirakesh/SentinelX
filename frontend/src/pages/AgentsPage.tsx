import { useCallback, useEffect, useMemo, useReducer, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, ChevronDown, ChevronRight, Radar, XCircle } from 'lucide-react';
import { useSearchParams } from 'react-router-dom';
import { ApiHttpError, ApiUnavailableError, apiRequest } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { Button, EmptyState, Panel } from '../components/common';
import {
  IncidentFeedContainer,
  InvestigationContainer,
  ReportsContainer,
  ResponseContainer,
  VerificationContainer,
  fetchIncidentArtifacts,
  type IncidentFeedItem,
  type ReportSummaryItem,
} from '../components/AgentContainers';
import { useDashboardSocketContext } from '../hooks/DashboardSocketContext';
import { useScanTrigger } from '../hooks/ScanTriggerContext';
import {
  SCAN_AGENT_ORDER,
  createInitialScanViewState,
  createWaitingAgents,
  enqueuePresentationFrame,
  extractWatchTick,
  isActiveScanPhase,
  scanViewReducer,
  stepPresentationQueue,
  toScanProgressView,
  type HoldQueueItem,
  type WatchStripStats,
} from '../state/scanViewReducer';
import type {
  ResponseAction,
  ScanAgentName,
  ScanAgentProgress,
  ScanProgress,
  SecurityEvent,
  Server,
} from '../types/contracts';

const AGENT_META: Record<ScanAgentName, {
  name: string;
  role: string;
  color: string;
  description: string;
}> = {
  monitor: {
    name: 'Monitor Agent',
    role: 'The Watchtower',
    color: '#60A5FA',
    description: 'Watches Network (tshark) and System logs lanes, collector health, and sequence gaps.',
  },
  detection: {
    name: 'Detection Agent',
    role: 'The Lookout',
    color: '#22D3EE',
    description: "Checks the selected server's logs, processes, metrics and audit events.",
  },
  investigation: {
    name: 'Investigation Agent',
    role: 'The Detective',
    color: '#A78BFA',
    description: 'Summarizes evidence and reports severity and confidence.',
  },
  response: {
    name: 'Response Agent',
    role: 'The Bouncer',
    color: '#FB923C',
    description: 'Proposes an allowlisted defensive action.',
  },
  verification: {
    name: 'Verification Agent',
    role: 'The Proof Checker',
    color: '#34D399',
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

function formatDurationMs(durationMs?: number): string | null {
  if (typeof durationMs !== 'number' || !Number.isFinite(durationMs) || durationMs < 0) return null;
  if (durationMs < 1000) return `${Math.round(durationMs)} ms`;
  return `${(durationMs / 1000).toFixed(2)} s`;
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
  const isWaiting = agent.state === 'waiting';
  const isRunning = agent.state === 'running';
  const isCompleted = agent.state === 'completed';
  const isSkipped = agent.state === 'skipped';
  const isFailed = agent.state === 'failed';
  const isNeedsApproval = agent.state === 'needs_approval';
  const canExpand = isCompleted || isFailed;
  const realDuration = formatDurationMs(agent.durationMs);
  const statusLabel = isRunning
    ? 'Scanning'
    : isNeedsApproval
      ? 'Needs approval'
      : isSkipped
        ? 'Skipped'
        : isFailed
          ? 'Failed'
          : isCompleted
            ? 'Completed'
            : 'Waiting';
  const verificationRecord = payloadRecord(agent.result);
  const verificationStatus = String(
    verificationRecord?.status ??
    verificationRecord?.verification_status ??
    verificationRecord?.result ??
    '',
  ).toLowerCase();
  const verificationLabel = verificationStatus === 'failed'
    ? 'Failed'
    : verificationStatus === 'not_applicable'
      ? 'Not Applicable'
      : verificationStatus === 'partially_verified'
        ? 'Partially Verified'
        : verificationStatus === 'insufficient_telemetry'
          ? 'Insufficient Telemetry'
          : verificationStatus === 'verified'
            ? 'Verified'
            : verificationStatus === 'unknown'
              ? 'Unknown'
              : agent.state === 'failed'
                ? 'Failed'
                : 'Unknown';
  const integrityRecord = payloadRecord(verificationRecord?.integrity_audit);
  const integrityStatus = typeof integrityRecord?.status === 'string'
    ? integrityRecord.status
    : null;
  const adviceVerRecord = payloadRecord(verificationRecord?.response_advice_verification);
  const adviceVerStatus = typeof adviceVerRecord?.status === 'string'
    ? adviceVerRecord.status
    : null;
  const finalReportRecord = payloadRecord(verificationRecord?.final_report);
  const finalReportMd = typeof finalReportRecord?.markdown === 'string'
    ? finalReportRecord.markdown
    : null;
  const resultRecord = payloadRecord(agent.result);
  const suggestedScript = agent.name === 'investigation' && typeof resultRecord?.suggested_bash_script === 'string' && resultRecord.suggested_bash_script.trim()
    ? resultRecord.suggested_bash_script
    : null;
  const aiSuggestions = agent.name === 'response' ? payloadRecord(resultRecord?.ai_suggestions) : null;
  const compactSummary = (() => {
    if (!resultRecord) return null;
    if (agent.name === 'monitor') {
      const counts = payloadRecord(resultRecord.event_counts_by_type);
      const total = counts ? Object.values(counts).reduce<number>((sum, v) => sum + (typeof v === 'number' ? v : 0), 0) : null;
      return total !== null
        ? `${total} events${resultRecord.monitoring_degraded ? ' · degraded' : ''}`
        : null;
    }
    if (agent.name === 'detection') {
      const findings = Array.isArray(resultRecord.findings) ? resultRecord.findings.length : (typeof resultRecord.rule_id === 'string' ? 1 : 0);
      const sev = typeof resultRecord.severity === 'string' ? resultRecord.severity : 'info';
      const ruleTag = typeof resultRecord.rule_id === 'string' ? `${resultRecord.rule_id} · ` : '';
      return `${ruleTag}${findings} finding(s) · ${sev}`;
    }
    if (agent.name === 'investigation') {
      const summary = typeof resultRecord.summary === 'string' ? resultRecord.summary : null;
      return summary;
    }
    if (agent.name === 'response') {
      const dec = typeof resultRecord.decision === 'string' ? resultRecord.decision : typeof resultRecord.selected_action === 'string' ? resultRecord.selected_action : null;
      const reason = typeof resultRecord.reason === 'string' ? resultRecord.reason : null;
      const advTag = aiSuggestions?.status === 'completed' ? ' · Groq guidance ready' : '';
      return dec ? `${dec.replaceAll('_', ' ')}${advTag}${reason ? ` — ${reason}` : ''}` : reason;
    }
    if (agent.name === 'verification') {
      return `Action: ${verificationLabel}${adviceVerStatus && adviceVerStatus !== 'NOT_APPLICABLE' ? ` · Advice: ${adviceVerStatus}` : ''}${integrityStatus ? ` · Integrity: ${integrityStatus}` : ''}`;
    }
    return null;
  })();
  const resultText = typeof agent.result === 'string'
    ? agent.result
    : agent.result == null
      ? null
      : JSON.stringify(agent.result, null, 2);

  const borderColor = isRunning || isCompleted
    ? meta.color
    : isNeedsApproval
      ? '#FBB064'
      : isFailed
        ? '#F44E5E'
        : '#22222E';

  return (
    <section
      className={`relative flex h-full min-w-0 flex-col overflow-hidden rounded-[12px] border bg-[#121218] transition-[border-color,box-shadow,opacity] ${
        isRunning ? 'scan-agent-running' : isNeedsApproval ? 'scan-approval-pulse' : ''
      } ${isSkipped ? 'border-dashed' : ''} ${isWaiting ? 'opacity-75' : 'opacity-100'}`}
      style={{
        borderColor,
        boxShadow: isRunning
          ? `0 0 22px ${meta.color}30`
          : isNeedsApproval
            ? '0 0 18px rgba(251, 176, 100, 0.22)'
            : undefined,
      }}
    >
      {isRunning && (
        <div
          className="scan-beam pointer-events-none"
          style={{
            background: `linear-gradient(90deg, transparent 0%, ${meta.color} 50%, transparent 100%)`,
            boxShadow: `0 0 12px ${meta.color}`,
          }}
          aria-hidden="true"
        />
      )}
      <button
        type="button"
        onClick={canExpand ? onExpand : undefined}
        disabled={!canExpand}
        aria-expanded={canExpand ? expanded : undefined}
        className="w-full p-4 text-left disabled:cursor-default"
      >
        <div className="flex items-start justify-between gap-2">
          <span
            className={`h-2.5 w-2.5 shrink-0 rounded-full ${isWaiting ? 'opacity-45' : 'opacity-100'}`}
            style={{ backgroundColor: meta.color }}
          />
          {isCompleted ? (
            <CheckCircle2 className="h-4 w-4 text-[#4ADE80]" aria-label="Completed" />
          ) : isFailed ? (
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
          <span
            className={`inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-medium ${
              isRunning
                ? 'scan-dots border border-transparent text-white'
                : isCompleted
                  ? 'border border-[#1E4731] bg-[#13291E] text-[#4ADE80]'
                  : isNeedsApproval
                    ? 'border border-[#4A381D] bg-[#261D10] text-[#FBB064]'
                    : isFailed
                      ? 'border border-[#3A282D] bg-[#24161A] text-[#F44E5E]'
                      : isSkipped
                        ? 'border border-dashed border-[#343446] bg-[#16161F] text-[#9E9EAE]'
                        : 'text-[#8E8E9E]'
            }`}
            style={isRunning ? { backgroundColor: `${meta.color}22`, borderColor: `${meta.color}66`, color: meta.color } : undefined}
          >
            {statusLabel}
          </span>
          {isRunning ? (
            <span className="font-mono text-xs" style={{ color: meta.color }}>
              {elapsedLabel(agent.startedAtUtc)}
            </span>
          ) : realDuration && (isCompleted || isFailed) ? (
            <span className="font-mono text-[11px] text-[#9E9EAE]" title="Measured backend duration">
              {realDuration}
            </span>
          ) : null}
        </div>
        {isRunning && (
          <div className="mt-2 space-y-1.5">
            {agent.currentStep && (
              <p className="truncate font-mono text-[11px] text-[#C4C4D4]">{agent.currentStep}</p>
            )}
            <div className="scan-shimmer h-3 w-full bg-[#1B1B26]" aria-hidden="true" />
          </div>
        )}
        {isCompleted && (compactSummary || resultText) && (
          <p className="mt-2 line-clamp-2 text-xs text-[#F4F4F6]">{compactSummary ?? resultText}</p>
        )}
        {isFailed && agent.error && (
          <p className="mt-2 line-clamp-2 text-xs text-[#F44E5E]">{agent.error}</p>
        )}
        {isSkipped && (
          <p className="mt-2 line-clamp-2 text-xs text-[#8E8E9E]">{agent.skipReason || agent.currentStep || 'Skipped'}</p>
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
        <div className="space-y-3 border-t border-[#1F1F2B] p-4 text-xs">
          {agent.error ? (
            <p className="text-sm text-[#F44E5E]">{agent.error}</p>
          ) : agent.result == null ? (
            <p className="text-sm text-[#8E8E9E]">No result details reported.</p>
          ) : (
            <>
              {suggestedScript && (
                <div>
                  <p className="mb-1 font-medium text-[#C4B5FD]">Suggested bash script (review only — never auto-executed)</p>
                  <pre className="netops-scrollbar max-h-48 overflow-auto whitespace-pre rounded-[8px] border border-[#22222E] bg-[#0B0B10] p-2.5 font-mono text-[11px] text-[#E4E4EC]">
                    {suggestedScript}
                  </pre>
                </div>
              )}
              {aiSuggestions && aiSuggestions.status === 'completed' && (
                <div className="space-y-2 rounded-[8px] border border-[#22222E] bg-[#0B0B10] p-2.5">
                  <p className="font-medium text-[#FBB064]">AI Response Suggestions (Groq · advisory only)</p>
                  {typeof aiSuggestions.attack_summary === 'string' && aiSuggestions.attack_summary && (
                    <p className="text-[#E4E4EC]">{aiSuggestions.attack_summary}</p>
                  )}
                  {Array.isArray(aiSuggestions.next_steps) && aiSuggestions.next_steps.length > 0 && (
                    <div>
                      <p className="text-[#8E8E9E]">Next steps:</p>
                      <ul className="ml-4 list-disc space-y-0.5 text-[#D8D8E4]">
                        {aiSuggestions.next_steps.map((s, idx) => <li key={idx}>{String(s)}</li>)}
                      </ul>
                    </div>
                  )}
                  {Array.isArray(aiSuggestions.how_to_tackle) && aiSuggestions.how_to_tackle.length > 0 && (
                    <div>
                      <p className="text-[#8E8E9E]">How to tackle it:</p>
                      <ul className="ml-4 list-disc space-y-0.5 text-[#D8D8E4]">
                        {aiSuggestions.how_to_tackle.map((s, idx) => <li key={idx}>{String(s)}</li>)}
                      </ul>
                    </div>
                  )}
                  {typeof aiSuggestions.script_review === 'string' && aiSuggestions.script_review && (
                    <p className="text-[#9E9EAE]"><span className="text-[#8E8E9E]">Script review: </span>{aiSuggestions.script_review}</p>
                  )}
                  {Array.isArray(aiSuggestions.warnings) && aiSuggestions.warnings.length > 0 && (
                    <p className="text-[#FBB064]">Warning: {aiSuggestions.warnings.map(String).join(' · ')}</p>
                  )}
                  {Array.isArray(aiSuggestions.rollback_steps) && aiSuggestions.rollback_steps.length > 0 && (
                    <p className="text-[#93C5FD]">Rollback: {aiSuggestions.rollback_steps.map(String).join(' · ')}</p>
                  )}
                </div>
              )}
              {agent.name === 'verification' && Array.isArray(adviceVerRecord?.checks) && adviceVerRecord.checks.length > 0 && (
                <div className="space-y-1 rounded-[8px] border border-[#22222E] bg-[#0B0B10] p-2.5">
                  <p className="font-medium text-[#4ADE80]">AI Response Verification ({adviceVerStatus})</p>
                  {adviceVerRecord.checks.map((chk, idx) => {
                    const c = payloadRecord(chk);
                    const st = String(c?.status ?? '');
                    return (
                      <p key={idx} className="text-[11px] text-[#D8D8E4]">
                        <span className={st === 'PASS' ? 'text-[#4ADE80]' : st === 'FAIL' ? 'text-[#F44E5E]' : 'text-[#FBB064]'}>[{st}]</span>{' '}
                        {String(c?.check_id ?? '')} {String(c?.title ?? '')}: <span className="text-[#8E8E9E]">{String(c?.detail ?? '')}</span>
                      </p>
                    );
                  })}
                </div>
              )}
              {finalReportMd && (
                <div>
                  <p className="mb-1 font-medium text-[#4ADE80]">Final Report</p>
                  <pre className="netops-scrollbar max-h-56 overflow-auto whitespace-pre-wrap rounded-[8px] border border-[#22222E] bg-[#0B0B10] p-2.5 font-mono text-[11px] text-[#D8D8E4]">
                    {finalReportMd}
                  </pre>
                </div>
              )}
              <details>
                <summary className="cursor-pointer text-[11px] text-[#8E8E9E] hover:text-white">Raw JSON</summary>
                <pre className="netops-scrollbar mt-1.5 max-h-56 overflow-auto whitespace-pre-wrap font-mono text-[11px] text-[#9E9EAE]">
                  {resultText}
                </pre>
              </details>
            </>
          )}
        </div>
      )}

      {agent.name === 'verification' && (agent.state === 'completed' || agent.state === 'failed') && (
        <div className="space-y-1 border-t border-[#1F1F2B] px-4 py-3 text-xs">
          <div>
            <span className="text-[#8E8E9E]">Outcome: </span>
            <span className={
              verificationLabel === 'Verified'
                ? 'text-[#4ADE80]'
                : verificationLabel === 'Not Applicable'
                  ? 'text-[#93C5FD]'
                  : verificationLabel === 'Failed'
                    ? 'text-[#F44E5E]'
                    : 'text-[#FBB064]'
            }>
              {verificationLabel}
            </span>
          </div>
          {adviceVerStatus && adviceVerStatus !== 'NOT_APPLICABLE' && (
            <div>
              <span className="text-[#8E8E9E]">AI Advice: </span>
              <span className={
                adviceVerStatus === 'VERIFIED'
                  ? 'text-[#4ADE80]'
                  : adviceVerStatus === 'FAILED'
                    ? 'text-[#F44E5E]'
                    : 'text-[#FBB064]'
              }>
                {adviceVerStatus}
              </span>
            </div>
          )}
          {integrityStatus && (
            <div>
              <span className="text-[#8E8E9E]">Integrity: </span>
              <span className={
                integrityStatus === 'HEALTHY'
                  ? 'text-[#4ADE80]'
                  : integrityStatus === 'INTERRUPTED'
                    ? 'text-[#F44E5E]'
                    : 'text-[#FBB064]'
              }>
                {integrityStatus}
              </span>
            </div>
          )}
        </div>
      )}
    </section>
  );
}

export function AgentsPage() {
  const { accessToken } = useAuth();
  const queryClient = useQueryClient();
  const [searchParams] = useSearchParams();
  const selectedIncident = searchParams.get('incident') ?? '';
  const [history, setHistory] = useState(false);
  const [confirmAction, setConfirmAction] = useState<ResponseAction | null>(null);
  const [rejectReason, setRejectReason] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [osChoice, setOsChoice] = useState('All');
  const [selectedServerId, setSelectedServerId] = useState('');
  const [windowMinutes, setWindowMinutes] = useState<0 | 5 | 15 | 60>(0);
  const [scanView, dispatchScan] = useReducer(scanViewReducer, undefined, () => createInitialScanViewState(null, 0));
  const [watchStrip, setWatchStrip] = useState<WatchStripStats | null>(null);
  const [expandedScanAgents, setExpandedScanAgents] = useState<Set<ScanAgentName>>(new Set());
  const [responseAction, setResponseAction] = useState<ResponseAction | null>(null);
  const [loopBusy, setLoopBusy] = useState(false);
  const [pinnedIncidentId, setPinnedIncidentId] = useState<string | null>(null);
  const [pinnedArtifacts, setPinnedArtifacts] = useState<{
    investigation: unknown;
    responseAdvice: unknown;
    lintReport: unknown;
    verification: unknown;
    integrityAudit: unknown;
  } | null>(null);
  const [reportSeverity, setReportSeverity] = useState('');
  const [eventIdFilter, setEventIdFilter] = useState<string | null>(null);
  const [highlightedContainer, setHighlightedContainer] = useState<string | null>(null);
  const [displayAgents, setDisplayAgents] = useState<ScanAgentProgress[]>(() => createWaitingAgents());
  const [pulsingArrowIndex, setPulsingArrowIndex] = useState<number | null>(null);
  const holdQueueRef = useRef<HoldQueueItem[]>([]);
  const holdTimerRef = useRef<number | null>(null);
  const lastDisplayMsRef = useRef<number>(0);
  const prevDisplayedRef = useRef<ScanAgentProgress[]>(createWaitingAgents());
  const prevSocketStatusRef = useRef<string>('offline');
  const reducedMotionRef = useRef<boolean>(false);

  const { status: socketStatus, subscribe } = useDashboardSocketContext();
  const { registerHandler } = useScanTrigger();

  const scanId = scanView.scanId;
  const scanRunning = isActiveScanPhase(scanView.phase);
  const scanEnded = scanView.phase === 'COMPLETED' || scanView.phase === 'FAILED' || scanView.phase === 'CANCELLED';
  const scanNotice = scanView.notice;
  const scanProgress = useMemo(() => toScanProgressView(scanView), [scanView]);

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    reducedMotionRef.current = mq.matches;
    const onChange = (e: MediaQueryListEvent) => { reducedMotionRef.current = e.matches; };
    mq.addEventListener?.('change', onChange);
    return () => mq.removeEventListener?.('change', onChange);
  }, []);

  const clearHoldQueue = useCallback(() => {
    holdQueueRef.current = [];
    if (holdTimerRef.current !== null) {
      window.clearTimeout(holdTimerRef.current);
      holdTimerRef.current = null;
    }
    lastDisplayMsRef.current = 0;
    const waiting = createWaitingAgents();
    prevDisplayedRef.current = waiting;
    setDisplayAgents(waiting);
    setPulsingArrowIndex(null);
  }, []);

  const pumpHoldQueue = useCallback(() => {
    const decision = stepPresentationQueue(
      holdQueueRef.current,
      lastDisplayMsRef.current,
      performance.now(),
      reducedMotionRef.current,
    );
    if (!decision) {
      holdTimerRef.current = null;
      return;
    }
    if (decision.waitMs > 0) {
      holdTimerRef.current = window.setTimeout(pumpHoldQueue, decision.waitMs);
      return;
    }
    holdQueueRef.current = decision.remaining;
    lastDisplayMsRef.current = performance.now();

    const prev = prevDisplayedRef.current;
    const next = decision.display.agents;
    // Detect first agent that transitioned to completed/skipped to trigger a single handoff arrow pulse
    let arrowIdx: number | null = null;
    for (let i = 0; i < SCAN_AGENT_ORDER.length - 1; i += 1) {
      if (prev[i]?.state !== 'completed' && next[i]?.state === 'completed') {
        arrowIdx = i;
        break;
      }
    }
    prevDisplayedRef.current = next;
    setDisplayAgents(next);
    if (arrowIdx !== null && !reducedMotionRef.current) {
      setPulsingArrowIndex(arrowIdx);
      window.setTimeout(() => {
        setPulsingArrowIndex((cur) => (cur === arrowIdx ? null : cur));
      }, 700);
    }

    if (holdQueueRef.current.length > 0) {
      holdTimerRef.current = window.setTimeout(pumpHoldQueue, 700);
    } else {
      holdTimerRef.current = null;
    }
  }, []);

  useEffect(() => () => {
    if (holdTimerRef.current !== null) window.clearTimeout(holdTimerRef.current);
  }, []);

  // Push every accepted scanView snapshot into the FIFO presentation-hold queue
  useEffect(() => {
    if (scanView.phase === 'IDLE') {
      clearHoldQueue();
      return;
    }
    const item: HoldQueueItem = {
      agents: scanView.agents,
      phase: scanView.phase,
      enqueuedAtMs: performance.now(),
      changedAgent: scanView.activeAgent,
    };
    holdQueueRef.current = enqueuePresentationFrame(holdQueueRef.current, item, reducedMotionRef.current);
    if (holdTimerRef.current === null) {
      pumpHoldQueue();
    }
  }, [scanView.revision, scanView.phase, clearHoldQueue, pumpHoldQueue]);

  const actionsQuery = useQuery({
    queryKey: ['response-actions', accessToken, selectedIncident],
    queryFn: () => apiRequest<{ items: ResponseAction[] }>(`/response-actions${selectedIncident ? `?incidentId=${encodeURIComponent(selectedIncident)}` : ''}`, accessToken),
  });
  const serversQuery = useQuery({
    queryKey: ['servers', accessToken],
    queryFn: () => apiRequest<Server[]>('/servers', accessToken),
    refetchInterval: 2000,
  });
  const loopStatusQuery = useQuery({
    queryKey: ['loop-status', accessToken, selectedServerId],
    queryFn: () => apiRequest<{
      server_id: string;
      enabled: boolean;
      running: boolean;
      cycle_count: number;
      empty_cycle_count: number;
      tick_interval_seconds: number;
      ai_queue_depth?: number;
      last_stage?: string | null;
      last_error?: string | null;
      active_incident_tasks?: number;
      live?: {
        cycle_count?: number;
        cycle_duration_ms?: number;
        strictly_new_events?: number;
        threats_this_cycle?: number;
        ai_queue_depth?: number;
        dispatched_incident_ids?: string[];
        tick_at_utc?: string;
      };
      clean_agents?: Array<{
        name: string;
        state: string;
        current_step?: string;
        skip_reason?: string;
        started_at?: string;
        ended_at?: string;
        result?: unknown;
      }> | null;
      latest_pipeline?: {
        incident_id?: string;
        rule_id?: string;
        severity?: string;
        risk_score?: number;
        status?: string;
        updated_at_utc?: string;
        agents?: Array<{
          name: string;
          state: string;
          current_step?: string;
          started_at?: string;
          ended_at?: string;
          result?: unknown;
          error?: string;
          response_action_id?: string;
        }>;
        final_report?: Record<string, unknown> | null;
      } | null;
    }>(`/loop/latest?server_id=${encodeURIComponent(selectedServerId)}`, accessToken),
    enabled: Boolean(selectedServerId) && !history,
    refetchInterval: 2000,
  });
  const incidentFeedQuery = useQuery({
    queryKey: ['incident-feed', accessToken, selectedServerId],
    queryFn: () => apiRequest<{ items: IncidentFeedItem[]; total: number }>(
      `/incidents?page=1&pageSize=20${selectedServerId ? `&server_id=${encodeURIComponent(selectedServerId)}` : ''}`,
      accessToken,
    ),
    enabled: !history,
    refetchInterval: 3000,
  });
  const reportsQuery = useQuery({
    queryKey: ['reports-list', accessToken, selectedServerId, reportSeverity],
    queryFn: () => apiRequest<{ items: ReportSummaryItem[] }>(
      `/reports?limit=30${selectedServerId ? `&server_id=${encodeURIComponent(selectedServerId)}` : ''}${reportSeverity ? `&severity=${encodeURIComponent(reportSeverity)}` : ''}`,
      accessToken,
    ),
    enabled: !history,
    refetchInterval: 5000,
  });
  const liveEventsQuery = useQuery({
    queryKey: ['live-events', accessToken, selectedServerId],
    queryFn: () => apiRequest<{ items: SecurityEvent[]; total: number }>(
      `/events?page=1&pageSize=25${selectedServerId ? `&serverId=${encodeURIComponent(selectedServerId)}` : ''}`,
      accessToken,
    ),
    refetchInterval: 1000,
    enabled: !history,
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

  const actions = actionsQuery.data?.items ?? [];
  const servers = serversQuery.data ?? [];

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

  // On server select/change: reset strictly to IDLE (5 Waiting cards), then
  // rebind ONLY if that server currently has an active/waiting scan.
  useEffect(() => {
    clearHoldQueue();
    setExpandedScanAgents(new Set());
    setResponseAction(null);
    setWatchStrip(null);
    dispatchScan({ type: 'RESET_TO_IDLE', serverId: selectedServerId || null, windowMinutes });
    if (!selectedServerId) return;

    let cancelled = false;
    void apiRequest<{ scan: ScanProgress | null }>(
      `/scans/active?server_id=${encodeURIComponent(selectedServerId)}`,
      accessToken,
    )
      .then((res) => {
        if (cancelled || !res?.scan) return;
        dispatchScan({ type: 'BIND_SNAPSHOT', snapshot: res.scan });
      })
      .catch(() => {
        // Stay IDLE if active-scan lookup fails
      });
    return () => { cancelled = true; };
  }, [selectedServerId, accessToken, clearHoldQueue]);

  // Refetch active scan snapshot once when a sequence gap is detected
  useEffect(() => {
    if (!scanView.needsRefetch || !scanView.scanId) return;
    let cancelled = false;
    void apiRequest<ScanProgress>(`/scans/${encodeURIComponent(scanView.scanId)}`, accessToken)
      .then((snapshot) => {
        if (cancelled) return;
        dispatchScan({ type: 'BIND_SNAPSHOT', snapshot });
      })
      .catch(() => {
        if (!cancelled) dispatchScan({ type: 'CLEAR_REFETCH' });
      });
    return () => { cancelled = true; };
  }, [scanView.needsRefetch, scanView.scanId, accessToken]);

  // Refetch active scan snapshot once on WebSocket reconnect (never while idle)
  useEffect(() => {
    const prev = prevSocketStatusRef.current;
    prevSocketStatusRef.current = socketStatus;
    if (prev !== 'live' && socketStatus === 'live' && scanView.scanId && isActiveScanPhase(scanView.phase)) {
      void apiRequest<ScanProgress>(`/scans/${encodeURIComponent(scanView.scanId)}`, accessToken)
        .then((snapshot) => {
          dispatchScan({ type: 'BIND_SNAPSHOT', snapshot });
        })
        .catch(() => undefined);
    }
  }, [socketStatus, scanView.scanId, scanView.phase, accessToken]);

  // Single ordered WebSocket subscription: zero dropped frames, strict isolation
  useEffect(() => {
    return subscribe((rawMessage) => {
      const payload = payloadRecord(rawMessage);
      if (!payload) return;
      const msgType = String(payload.type ?? '');

      if (msgType === 'server.status') {
        void queryClient.invalidateQueries({ queryKey: ['servers'] });
        return;
      }
      if (msgType === 'event.new') {
        void queryClient.invalidateQueries({ queryKey: ['live-events'] });
        return;
      }
      // 24/7 watch updates ONLY the watch strip & incident feed — NEVER the 5 cards
      const tick = extractWatchTick(rawMessage);
      if (tick) {
        const data = payloadRecord(payload.data);
        if (!selectedServerId || !data?.server_id || data.server_id === selectedServerId) {
          setWatchStrip(tick);
        }
        if (tick.threatsThisCycle > 0) {
          void queryClient.invalidateQueries({ queryKey: ['incident-feed'] });
        }
        return;
      }
      if (msgType === 'investigation.ready' || msgType === 'response.ready' || msgType === 'verification.update' || msgType === 'report.ready') {
        void queryClient.invalidateQueries({ queryKey: ['incident-feed'] });
        if (msgType === 'report.ready' || msgType === 'verification.update') {
          void queryClient.invalidateQueries({ queryKey: ['reports-list'] });
        }
        return;
      }
      if (msgType === 'approval.pending') {
        void queryClient.invalidateQueries({ queryKey: ['response-actions'] });
        const data = payloadRecord(payload.data);
        const actId = typeof data?.action_id === 'string' ? data.action_id : null;
        if (actId && scanView.scanId && data?.scan_id === scanView.scanId) {
          void apiRequest<ResponseAction>(`/response-actions/${encodeURIComponent(actId)}`, accessToken)
            .then(setResponseAction)
            .catch(() => undefined);
        }
        return;
      }
      if (msgType === 'scan.updated') {
        dispatchScan({ type: 'APPLY_WS_MESSAGE', message: rawMessage });
      }
    });
  }, [subscribe, queryClient, selectedServerId, scanView.scanId, accessToken]);

  useEffect(() => {
    const responseAgent = scanView.agents.find((agent) => agent.name === 'response');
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
  }, [scanView.agents, accessToken]);

  const startScan = useCallback(async (overrideServerId?: string) => {
    const targetServer = overrideServerId
      ? servers.find((s) => s.id === overrideServerId)
      : selectedServer;
    if (!targetServer || targetServer.status !== 'online' || isActiveScanPhase(scanView.phase)) return;
    if (overrideServerId && overrideServerId !== selectedServerId) {
      setSelectedServerId(overrideServerId);
    }
    clearHoldQueue();
    setExpandedScanAgents(new Set());
    setResponseAction(null);
    dispatchScan({ type: 'START_REQUESTED', serverId: targetServer.id, windowMinutes });
    try {
      const result = await apiRequest<Record<string, unknown>>(
        '/scans',
        accessToken,
        {
          method: 'POST',
          body: JSON.stringify({
            server_id: targetServer.id,
            window_minutes: windowMinutes,
          }),
        },
      );
      dispatchScan({ type: 'BIND_SNAPSHOT', snapshot: result });
    } catch (error) {
      if (error instanceof ApiHttpError && error.status === 409) {
        try {
          const active = await apiRequest<{ scan: ScanProgress | null }>(
            `/scans/active?server_id=${encodeURIComponent(targetServer.id)}`,
            accessToken,
          );
          if (active?.scan) {
            dispatchScan({ type: 'BIND_SNAPSHOT', snapshot: active.scan });
            dispatchScan({ type: 'SET_NOTICE', notice: 'An active scan is already running for this server.' });
            return;
          }
        } catch {
          // Fall through to standard error notice
        }
        dispatchScan({ type: 'START_FAILED', notice: 'The server is offline or already being scanned.' });
      } else if (error instanceof ApiHttpError && error.status === 404) {
        dispatchScan({ type: 'START_FAILED', notice: 'Scan service not available' });
      } else if (error instanceof ApiUnavailableError) {
        dispatchScan({ type: 'START_FAILED', notice: 'Scan service not available' });
      } else {
        dispatchScan({
          type: 'START_FAILED',
          notice: error instanceof Error ? error.message : 'The scan could not be started.',
        });
      }
    }
  }, [servers, selectedServer, selectedServerId, scanView.phase, windowMinutes, accessToken, clearHoldQueue]);

  // Register Start Scan with the top-right Shell "Scan" button so both trigger the exact same handler
  useEffect(() => {
    const disabled = !selectedServer || selectedServer.status !== 'online' || scanRunning;
    const reason = scanRunning
      ? 'A scan is already running.'
      : selectedServer?.status !== 'online'
        ? 'Select an online server.'
        : 'Start a five-agent scan';
    registerHandler(() => { void startScan(); }, { disabled, reason, running: scanRunning });
    return () => registerHandler(null, { disabled: false, running: false });
  }, [registerHandler, selectedServer, scanRunning, startScan]);

  const newScan = () => {
    clearHoldQueue();
    setExpandedScanAgents(new Set());
    setResponseAction(null);
    dispatchScan({ type: 'RESET_TO_IDLE', serverId: selectedServerId || null, windowMinutes });
  };

  const cancelScan = async () => {
    if (!scanId) return;
    try {
      await apiRequest<{ scan_id: string; status: string }>(
        `/scans/${encodeURIComponent(scanId)}/cancel`,
        accessToken,
        { method: 'POST' },
      );
      dispatchScan({ type: 'SET_CANCELLED' });
    } catch (error) {
      dispatchScan({
        type: 'SET_NOTICE',
        notice: error instanceof Error ? error.message : 'The scan could not be cancelled.',
      });
    }
  };

  useEffect(() => {
    if (!pinnedIncidentId) {
      setPinnedArtifacts(null);
      return;
    }
    let cancelled = false;
    void fetchIncidentArtifacts(pinnedIncidentId, accessToken).then(([inv, resp, ver]) => {
      if (cancelled) return;
      setPinnedArtifacts({
        investigation: inv,
        responseAdvice: resp?.advice ?? null,
        lintReport: resp?.script_lint ?? null,
        verification: ver?.verification ?? null,
        integrityAudit: ver?.integrity_audit ?? null,
      });
    });
    return () => { cancelled = true; };
  }, [pinnedIncidentId, accessToken]);

  const scrollToContainer = (agentName: ScanAgentName) => {
    if (!['investigation', 'response', 'verification'].includes(agentName)) return;
    const id = `container-${agentName}`;
    setHighlightedContainer(agentName);
    window.document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    window.setTimeout(() => setHighlightedContainer((cur) => (cur === agentName ? null : cur)), 1800);
  };

  const toggleLoop = async () => {
    if (!selectedServer || loopBusy) return;
    setLoopBusy(true);
    setNotice(null);
    const isRunning = Boolean(loopStatusQuery.data?.running || loopStatusQuery.data?.enabled);
    try {
      await apiRequest(
        isRunning ? '/loop/pause' : '/loop/start',
        accessToken,
        { method: 'POST', body: JSON.stringify({ server_id: selectedServer.id }) },
      );
      await loopStatusQuery.refetch();
    } catch (error) {
      setNotice(error instanceof Error ? error.message : 'Could not update 24/7 watch loop.');
    } finally {
      setLoopBusy(false);
    }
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
              Scan Scope
              <select
                value={windowMinutes}
                onChange={(event) => setWindowMinutes(Number(event.target.value) as 0 | 5 | 15 | 60)}
                className="netops-input mt-1.5 h-10 w-full rounded-[8px] px-3 text-[13px]"
              >
                <option value={0}>Live (no timer)</option>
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
            <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-[#8E8E9E]">
              <div className="flex items-center gap-2">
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
              <div className="flex flex-wrap items-center gap-2.5 rounded-[8px] border border-[#22222E] bg-[#16161F] px-3 py-1.5">
                <span
                  className={`h-2 w-2 rounded-full ${
                    loopStatusQuery.data?.running ? 'animate-pulse bg-[#4ADE80]' : 'bg-[#7A7A8C]'
                  }`}
                />
                <span className="text-[#E4E4EC]">
                  {loopStatusQuery.data?.running
                    ? `24/7 Watch: Active (every ${loopStatusQuery.data.tick_interval_seconds}s)`
                    : '24/7 Watch: Paused'}
                </span>
                {(watchStrip || loopStatusQuery.data) && (
                  <span className="font-mono text-[11px] text-[#9E9EAE]">
                    cycle #{watchStrip?.cycleCount ?? loopStatusQuery.data?.live?.cycle_count ?? loopStatusQuery.data?.cycle_count ?? 0}
                    {` · new ${watchStrip?.newEvents ?? loopStatusQuery.data?.live?.strictly_new_events ?? 0}`}
                    {` · threats ${watchStrip?.threatsThisCycle ?? loopStatusQuery.data?.live?.threats_this_cycle ?? 0}`}
                  </span>
                )}
                <span className="rounded border border-[#2A2A3A] bg-[#121218] px-1.5 py-0.5 font-mono text-[10px] text-[#9E9EAE]">
                  last cycle {(() => {
                    const ms = watchStrip?.lastCycleMs ?? loopStatusQuery.data?.live?.cycle_duration_ms;
                    return typeof ms === 'number' ? `${(ms / 1000).toFixed(2)} s` : '—';
                  })()}
                </span>
                <span className="rounded border border-[#2A2A3A] bg-[#121218] px-1.5 py-0.5 font-mono text-[10px] text-[#9E9EAE]">
                  AI queue {watchStrip?.aiQueueDepth ?? loopStatusQuery.data?.ai_queue_depth ?? loopStatusQuery.data?.live?.ai_queue_depth ?? 0}
                </span>
                {!loopStatusQuery.data?.running && (
                  <span className="rounded border border-[#3E301F] bg-[#241B11] px-1.5 py-0.5 text-[10px] text-[#FBB064]">Paused</span>
                )}
                <button
                  type="button"
                  disabled={loopBusy}
                  onClick={() => void toggleLoop()}
                  className={`rounded-[6px] px-2.5 py-1 text-[11px] font-medium transition-colors disabled:opacity-50 ${
                    loopStatusQuery.data?.running
                      ? 'border border-[#3A282D] bg-[#24161A] text-[#F44E5E] hover:bg-[#2F1B20]'
                      : 'border border-[#1E4731] bg-[#13291E] text-[#4ADE80] hover:bg-[#193828]'
                  }`}
                >
                  {loopStatusQuery.data?.running ? 'Pause 24/7' : 'Start 24/7'}
                </button>
              </div>
            </div>
          )}

          {selectedServer && selectedServer.status !== 'online' && (
            <p role="status" className="mt-3 text-sm text-[#FBB064]">
              Start Scan is unavailable until the SentinelX agent on this server sends a recent heartbeat.
            </p>
          )}

          {(() => {
            const monResult = payloadRecord(
              scanProgress?.agents.find((agent) => agent.name === 'monitor')?.result,
            );
            const detResult = payloadRecord(
              scanProgress?.agents.find((agent) => agent.name === 'detection')?.result,
            );
            const win =
              payloadRecord(monResult?.window) ??
              payloadRecord(payloadRecord(detResult?.monitor)?.window);
            const startRaw = typeof win?.start_utc === 'string' ? win.start_utc : null;
            const endRaw = typeof win?.end_utc === 'string' ? win.end_utc : null;
            const mins = typeof win?.minutes === 'number' ? win.minutes : scanProgress?.windowMinutes;
            if (!startRaw || !endRaw) return null;
            const startText = new Date(startRaw).toLocaleString();
            const endText = new Date(endRaw).toLocaleString();
            const label = mins === 0 ? 'Scan scope (Live · no timer)' : `Scan window (${mins}m)`;
            return (
              <p className="mt-3 font-mono text-xs text-[#9E9EAE]" role="status">
                {label}: <span className="text-[#E4E4EC]">{startText}</span> → <span className="text-[#E4E4EC]">{endText}</span>
              </p>
            );
          })()}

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

      {!history && (() => {
        // The 5 cards belong strictly to the manual scan state machine (displayAgents).
        // Containers update immediately from scanView.agents (or explicitly pinned incident).
        const liveAgents = scanView.agents;
        const activeIncId = pinnedIncidentId ?? null;
        const invAgent = liveAgents.find((a) => a.name === 'investigation');
        const respAgent = liveAgents.find((a) => a.name === 'response');
        const verAgent = liveAgents.find((a) => a.name === 'verification');
        const respRec = payloadRecord(respAgent?.result);
        const verRec = payloadRecord(verAgent?.result);
        const invResultForContainer = pinnedIncidentId && pinnedArtifacts ? pinnedArtifacts.investigation : invAgent?.result;
        const respAdviceForContainer = pinnedIncidentId && pinnedArtifacts
          ? pinnedArtifacts.responseAdvice
          : (respRec?.response_advice ?? respRec?.ai_suggestions ?? null);
        const lintForContainer = pinnedIncidentId && pinnedArtifacts
          ? pinnedArtifacts.lintReport
          : (payloadRecord(invResultForContainer)?.script_lint ?? respRec?.script_lint ?? null);
        const scriptForContainer = typeof payloadRecord(invResultForContainer)?.suggested_bash_script === 'string'
          ? String(payloadRecord(invResultForContainer)?.suggested_bash_script)
          : (typeof respRec?.suggested_bash_script === 'string' ? respRec.suggested_bash_script : '');
        const verForContainer = pinnedIncidentId && pinnedArtifacts
          ? pinnedArtifacts.verification
          : (verRec?.response_advice_verification ?? verRec ?? null);
        const iaForContainer = pinnedIncidentId && pinnedArtifacts
          ? pinnedArtifacts.integrityAudit
          : (verRec?.integrity_audit ?? null);
        const rawEvents = liveEventsQuery.data?.items ?? [];
        const filteredEvents = eventIdFilter
          ? rawEvents.filter((e) => e.id === eventIdFilter || e.id.startsWith(eventIdFilter))
          : rawEvents;

        return (
        <>
          {scanProgress?.noThreatDetected && scanView.phase === 'COMPLETED' ? (
            <div className="rounded-[12px] border border-[#1E4731] bg-[#13291E] px-4 py-3 text-sm text-[#4ADE80]" role="status">
              No threats detected
            </div>
          ) : null}

          <section aria-label="Five-agent scan pipeline">
            <div className="grid items-stretch gap-3 md:grid-cols-2 xl:grid-cols-5">
              {SCAN_AGENT_ORDER.map((name, index) => {
                const agent = displayAgents.find((item) => item.name === name) ?? {
                  name,
                  state: 'waiting' as const,
                  lifecycleStatus: 'PENDING',
                };
                const arrowPulsing = pulsingArrowIndex === index;
                return (
                  <div key={name} className="relative h-full min-w-0">
                    <ScanAgentCard
                      agent={agent}
                      expanded={expandedScanAgents.has(name)}
                      onExpand={() => {
                        setExpandedScanAgents((current) => {
                          const next = new Set(current);
                          if (next.has(name)) next.delete(name);
                          else next.add(name);
                          return next;
                        });
                        scrollToContainer(name);
                      }}
                      responseAction={responseAction}
                      onApprove={(action) => setConfirmAction(action)}
                      onReject={(action) => setConfirmAction(action)}
                    />
                    {index < SCAN_AGENT_ORDER.length - 1 && (
                      <ChevronRight
                        className={`absolute -right-5 top-1/2 hidden -translate-y-1/2 xl:block ${
                          arrowPulsing ? 'scan-arrow-pulse' : 'text-[#323244]'
                        }`}
                        style={arrowPulsing ? { color: AGENT_META[name].color } : undefined}
                        aria-hidden="true"
                      />
                    )}
                  </div>
                );
              })}
            </div>
          </section>

          <IncidentFeedContainer
            incidents={incidentFeedQuery.data?.items ?? []}
            loading={incidentFeedQuery.isLoading}
            pinnedId={pinnedIncidentId}
            onPin={setPinnedIncidentId}
            onInvestigate={(inc) => { void startScan(inc.serverId); }}
            investigateDisabled={scanRunning}
          />

          <div className="grid gap-4 lg:grid-cols-2">
            <InvestigationContainer
              incidentId={activeIncId}
              agentState={invAgent?.state ?? 'waiting'}
              investigation={invResultForContainer}
              lintReport={lintForContainer}
              scriptText={scriptForContainer}
              accessToken={accessToken}
              onFilterEventId={(eid) => setEventIdFilter((cur) => (cur === eid ? null : eid))}
              highlighted={highlightedContainer === 'investigation'}
            />
            <ResponseContainer
              agentState={respAgent?.state ?? 'waiting'}
              responseAdvice={respAdviceForContainer}
              legacyAction={responseAction}
              onApprove={(action) => setConfirmAction(action)}
              onReject={(action) => setConfirmAction(action)}
              highlighted={highlightedContainer === 'response'}
            />
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <VerificationContainer
              verification={verForContainer}
              integrityAudit={iaForContainer}
              highlighted={highlightedContainer === 'verification'}
            />
            <ReportsContainer
              reports={reportsQuery.data?.items ?? []}
              severityFilter={reportSeverity}
              onSeverityFilter={setReportSeverity}
              accessToken={accessToken}
            />
          </div>

          <Panel
            title={`Live event logs (every sec · ${liveEventsQuery.data?.total ?? 0} total)`}
            actions={eventIdFilter ? (
              <button
                type="button"
                onClick={() => setEventIdFilter(null)}
                className="rounded border border-[#2A2A3A] bg-[#16161F] px-2 py-0.5 font-mono text-[10px] text-[#C4B5FD]"
              >
                Filter: {eventIdFilter.slice(0, 10)}… ×
              </button>
            ) : undefined}
          >
            {filteredEvents.length ? (
              <div className="netops-scrollbar max-h-60 overflow-auto">
                <table className="w-full text-left text-[12px]">
                  <thead className="sticky top-0 border-b border-[#22222E] bg-[#121218] text-[11px] uppercase tracking-[0.04em] text-[#7E7E90]">
                    <tr>
                      <th className="py-2 pr-3 font-medium">Time</th>
                      <th className="py-2 pr-3 font-medium">Type</th>
                      <th className="py-2 pr-3 font-medium">Source IP</th>
                      <th className="py-2 pr-3 font-medium">User</th>
                      <th className="py-2 font-medium">Details</th>
                    </tr>
                  </thead>
                  <tbody className="font-mono text-[#D8D8E4]">
                    {filteredEvents.map((ev) => (
                      <tr key={ev.id} className="border-b border-[#1D1D28] hover:bg-[#171721]">
                        <td className="whitespace-nowrap py-1.5 pr-3 text-[#9E9EAE]">{new Date(ev.timestampUtc).toLocaleTimeString()}</td>
                        <td className={`whitespace-nowrap py-1.5 pr-3 ${ev.type.includes('ssh_auth_failure') || ev.type.includes('ssh_invalid_user') ? 'text-[#F44E5E]' : ev.type.includes('anomaly') ? 'text-[#FBB064]' : 'text-[#C4B5FD]'}`}>{ev.type}</td>
                        <td className="whitespace-nowrap py-1.5 pr-3">{ev.sourceIp ?? '—'}</td>
                        <td className="whitespace-nowrap py-1.5 pr-3">{ev.username ?? '—'}</td>
                        <td className="max-w-xs truncate py-1.5 text-[#8E8E9E]">{ev.message}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState title="No events yet" detail={eventIdFilter ? 'No matching event in the latest 25 rows.' : 'Incoming agent events appear here every second as soon as they are collected.'} />
            )}
          </Panel>
        </>
        );
      })()}

      {history && (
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
