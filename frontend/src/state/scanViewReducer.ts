import type { ScanAgentName, ScanAgentProgress, ScanAgentState, ScanProgress } from '../types/contracts';

export const SCAN_AGENT_ORDER: readonly ScanAgentName[] = [
  'monitor',
  'detection',
  'investigation',
  'response',
  'verification',
];

export type ScanViewPhase =
  | 'IDLE'
  | 'STARTING'
  | 'RUNNING'
  | 'WAITING_FOR_APPROVAL'
  | 'COMPLETED'
  | 'FAILED'
  | 'CANCELLED';

export interface ScanViewState {
  phase: ScanViewPhase;
  scanId: string | null;
  serverId: string | null;
  windowMinutes: 0 | 5 | 15 | 60;
  lastSeq: number;
  needsRefetch: boolean;
  agents: ScanAgentProgress[];
  threatDetected: boolean | null;
  noThreatDetected: boolean | null;
  window: { minutes?: number; start_utc?: string; end_utc?: string } | null;
  updatedAtUtc: string | null;
  activeAgent: ScanAgentName | null;
  notice: string | null;
  /** Counter bumped on each accepted snapshot/event for the presentation queue. */
  revision: number;
}

export type ScanViewAction =
  | { type: 'RESET_TO_IDLE'; serverId?: string | null; windowMinutes?: 0 | 5 | 15 | 60 }
  | { type: 'START_REQUESTED'; serverId: string; windowMinutes: 0 | 5 | 15 | 60 }
  | { type: 'BIND_SNAPSHOT'; snapshot: unknown }
  | { type: 'APPLY_WS_MESSAGE'; message: unknown }
  | { type: 'CLEAR_REFETCH' }
  | { type: 'SET_NOTICE'; notice: string | null }
  | { type: 'SET_CANCELLED' }
  | { type: 'START_FAILED'; notice: string };

export function createWaitingAgents(): ScanAgentProgress[] {
  return SCAN_AGENT_ORDER.map((name) => ({
    name,
    state: 'waiting' as const,
    lifecycleStatus: 'PENDING',
  }));
}

export function createInitialScanViewState(
  serverId: string | null = null,
  windowMinutes: 0 | 5 | 15 | 60 = 0,
): ScanViewState {
  return {
    phase: 'IDLE',
    scanId: null,
    serverId,
    windowMinutes,
    lastSeq: 0,
    needsRefetch: false,
    agents: createWaitingAgents(),
    threatDetected: null,
    noThreatDetected: null,
    window: null,
    updatedAtUtc: null,
    activeAgent: null,
    notice: null,
    revision: 0,
  };
}

function asRec(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null ? (value as Record<string, unknown>) : null;
}

export function normalizeAgentState(raw: unknown): ScanAgentState {
  const s = String(raw ?? '').toLowerCase();
  if (s === 'needs_approval' || s === 'waiting_for_approval') return 'needs_approval';
  if (s === 'running') return 'running';
  if (s === 'completed' || s === 'verified') return 'completed';
  if (s === 'skipped' || s === 'not_applicable') return 'skipped';
  if (s === 'failed') return 'failed';
  return 'waiting';
}

export function normalizeAgentsList(rawAgents: unknown): ScanAgentProgress[] {
  const byName = new Map<ScanAgentName, ScanAgentProgress>();
  if (Array.isArray(rawAgents)) {
    for (const item of rawAgents) {
      const rec = asRec(item);
      if (!rec) continue;
      const rawName = String(rec.name ?? rec.agent_name ?? rec.agent ?? '').toLowerCase();
      if (!SCAN_AGENT_ORDER.includes(rawName as ScanAgentName)) continue;
      const name = rawName as ScanAgentName;
      const state = normalizeAgentState(rec.state ?? rec.status);
      const rawDur = rec.duration_ms ?? rec.durationMs;
      const durationMs = typeof rawDur === 'number' && Number.isFinite(rawDur) ? rawDur : undefined;
      byName.set(name, {
        name,
        state,
        lifecycleStatus: typeof rec.lifecycle_status === 'string'
          ? rec.lifecycle_status
          : typeof rec.lifecycleStatus === 'string'
            ? rec.lifecycleStatus
            : state.toUpperCase(),
        currentStep: typeof rec.current_step === 'string'
          ? rec.current_step
          : typeof rec.currentStep === 'string'
            ? rec.currentStep
            : undefined,
        skipReason: typeof rec.skip_reason === 'string'
          ? rec.skip_reason
          : typeof rec.skipReason === 'string'
            ? rec.skipReason
            : undefined,
        startedAtUtc: typeof rec.started_at === 'string'
          ? rec.started_at
          : typeof rec.startedAtUtc === 'string'
            ? rec.startedAtUtc
            : undefined,
        endedAtUtc: typeof rec.ended_at === 'string'
          ? rec.ended_at
          : typeof rec.endedAtUtc === 'string'
            ? rec.endedAtUtc
            : undefined,
        durationMs,
        result: rec.result,
        error: typeof rec.error === 'string' ? rec.error : undefined,
        responseActionId: typeof rec.response_action_id === 'string'
          ? rec.response_action_id
          : typeof rec.responseActionId === 'string'
            ? rec.responseActionId
            : undefined,
      });
    }
  }
  return SCAN_AGENT_ORDER.map(
    (name) => byName.get(name) ?? { name, state: 'waiting' as const, lifecycleStatus: 'PENDING' },
  );
}

export function statusToPhase(rawStatus: unknown): ScanViewPhase {
  const s = String(rawStatus ?? '').toLowerCase();
  if (s === 'waiting_for_approval') return 'WAITING_FOR_APPROVAL';
  if (s === 'completed') return 'COMPLETED';
  if (s === 'failed' || s === 'expired' || s === 'interrupted') return 'FAILED';
  if (s === 'cancelled') return 'CANCELLED';
  return 'RUNNING';
}

export function isActiveScanPhase(phase: ScanViewPhase): boolean {
  return phase === 'STARTING' || phase === 'RUNNING' || phase === 'WAITING_FOR_APPROVAL';
}

export function toScanProgressView(state: ScanViewState): ScanProgress | null {
  if (!state.scanId) return null;
  const status: ScanProgress['status'] =
    state.phase === 'WAITING_FOR_APPROVAL'
      ? 'waiting_for_approval'
      : state.phase === 'COMPLETED'
        ? 'completed'
        : state.phase === 'FAILED'
          ? 'failed'
          : state.phase === 'CANCELLED'
            ? 'cancelled'
            : 'running';
  return {
    scanId: state.scanId,
    serverId: state.serverId ?? '',
    windowMinutes: state.windowMinutes,
    status,
    runKind: 'scan',
    seq: state.lastSeq,
    threatDetected: state.threatDetected ?? undefined,
    noThreatDetected: state.noThreatDetected ?? undefined,
    agents: state.agents,
    updatedAtUtc: state.updatedAtUtc ?? undefined,
    window: state.window ?? undefined,
  };
}

export function scanViewReducer(state: ScanViewState, action: ScanViewAction): ScanViewState {
  switch (action.type) {
    case 'RESET_TO_IDLE':
      return createInitialScanViewState(
        action.serverId !== undefined ? action.serverId : state.serverId,
        action.windowMinutes !== undefined ? action.windowMinutes : state.windowMinutes,
      );

    case 'START_REQUESTED':
      return {
        ...createInitialScanViewState(action.serverId, action.windowMinutes),
        phase: 'STARTING',
        revision: state.revision + 1,
      };

    case 'START_FAILED':
      return {
        ...state,
        phase: 'IDLE',
        scanId: null,
        lastSeq: 0,
        needsRefetch: false,
        agents: createWaitingAgents(),
        notice: action.notice,
        revision: state.revision + 1,
      };

    case 'BIND_SNAPSHOT': {
      const rec = asRec(action.snapshot);
      if (!rec) return state;
      const incomingId = String(rec.scanId ?? rec.scan_id ?? '');
      if (!incomingId) return state;
      const incomingSeq = typeof rec.seq === 'number' && Number.isFinite(rec.seq) ? rec.seq : 0;
      const sameScan = state.scanId === incomingId;
      // Ignore stale snapshot if we already applied a newer event for this exact scan
      if (sameScan && incomingSeq > 0 && incomingSeq < state.lastSeq) {
        return state;
      }
      const nextPhase = statusToPhase(rec.status);
      const agents = normalizeAgentsList(rec.agents);
      const winObj = asRec(rec.window);
      const winMins = typeof rec.windowMinutes === 'number'
        ? rec.windowMinutes
        : typeof rec.window_minutes === 'number'
          ? rec.window_minutes
          : state.windowMinutes;
      const threat = typeof rec.threatDetected === 'boolean'
        ? rec.threatDetected
        : typeof rec.threat_detected === 'boolean'
          ? rec.threat_detected
          : null;
      const noThreat = typeof rec.noThreatDetected === 'boolean'
        ? rec.noThreatDetected
        : typeof rec.no_threat_detected === 'boolean'
          ? rec.no_threat_detected
          : null;
      return {
        phase: nextPhase,
        scanId: incomingId,
        serverId: typeof rec.serverId === 'string'
          ? rec.serverId
          : typeof rec.server_id === 'string'
            ? rec.server_id
            : state.serverId,
        windowMinutes: ([0, 5, 15, 60].includes(winMins) ? winMins : state.windowMinutes) as 0 | 5 | 15 | 60,
        lastSeq: Math.max(sameScan ? state.lastSeq : 0, incomingSeq),
        needsRefetch: false,
        agents,
        threatDetected: threat,
        noThreatDetected: noThreat,
        window: winObj
          ? {
            minutes: typeof winObj.minutes === 'number' ? winObj.minutes : undefined,
            start_utc: typeof winObj.start_utc === 'string' ? winObj.start_utc : undefined,
            end_utc: typeof winObj.end_utc === 'string' ? winObj.end_utc : undefined,
          }
          : state.window,
        updatedAtUtc: typeof rec.updatedAtUtc === 'string'
          ? rec.updatedAtUtc
          : typeof rec.updated_at === 'string'
            ? rec.updated_at
            : state.updatedAtUtc,
        activeAgent: agents.find((a) => a.state === 'running')?.name ?? null,
        notice: null,
        revision: state.revision + 1,
      };
    }

    case 'APPLY_WS_MESSAGE': {
      // Strictly ignore everything when no scan is bound
      if (!state.scanId) return state;
      const env = asRec(action.message);
      if (!env) return state;
      const msgType = String(env.type ?? '');
      // 24/7 watch.tick and any non-scan event must never touch the 5 cards
      if (msgType !== 'scan.updated') return state;
      const data = asRec(env.data) ?? env;
      // Enforce run_kind === 'scan'
      if (data.run_kind !== 'scan') return state;
      // Enforce strict scan_id match
      const incomingId = String(data.scan_id ?? data.scanId ?? '');
      if (!incomingId || incomingId !== state.scanId) return state;
      // Enforce strictly increasing per-scan seq
      const seq = data.seq;
      if (typeof seq !== 'number' || !Number.isFinite(seq)) return state;
      if (seq <= state.lastSeq) return state;

      // Detect gap in sequence numbers -> request a single snapshot refetch while applying nothing stale
      if (state.lastSeq > 0 && seq > state.lastSeq + 1) {
        return { ...state, needsRefetch: true };
      }

      const nextPhase = statusToPhase(data.status);
      const incomingAgents = normalizeAgentsList(data.agents);
      const rawActive = typeof data.agent === 'string' ? data.agent.toLowerCase() : '';
      const activeAgent = SCAN_AGENT_ORDER.includes(rawActive as ScanAgentName)
        ? (rawActive as ScanAgentName)
        : (incomingAgents.find((a) => a.state === 'running')?.name ?? null);
      const threat = typeof data.threat_detected === 'boolean'
        ? data.threat_detected
        : typeof data.threatDetected === 'boolean'
          ? data.threatDetected
          : state.threatDetected;
      const noThreat = typeof data.no_threat_detected === 'boolean'
        ? data.no_threat_detected
        : typeof data.noThreatDetected === 'boolean'
          ? data.noThreatDetected
          : state.noThreatDetected;
      const winFromAgent = asRec(asRec(incomingAgents.find((a) => a.name === 'monitor')?.result)?.window);
      return {
        ...state,
        phase: nextPhase,
        lastSeq: seq,
        needsRefetch: false,
        agents: incomingAgents,
        threatDetected: threat,
        noThreatDetected: noThreat,
        window: winFromAgent
          ? {
            minutes: typeof winFromAgent.minutes === 'number' ? winFromAgent.minutes : undefined,
            start_utc: typeof winFromAgent.start_utc === 'string' ? winFromAgent.start_utc : undefined,
            end_utc: typeof winFromAgent.end_utc === 'string' ? winFromAgent.end_utc : undefined,
          }
          : state.window,
        updatedAtUtc: typeof env.timestamp === 'string' ? env.timestamp : state.updatedAtUtc,
        activeAgent,
        revision: state.revision + 1,
      };
    }

    case 'CLEAR_REFETCH':
      return state.needsRefetch ? { ...state, needsRefetch: false } : state;

    case 'SET_CANCELLED':
      return {
        ...state,
        phase: 'CANCELLED',
        needsRefetch: false,
        notice: 'Scan cancelled.',
        revision: state.revision + 1,
      };

    case 'SET_NOTICE':
      return { ...state, notice: action.notice };

    default:
      return state;
  }
}

export interface WatchStripStats {
  cycleCount: number;
  newEvents: number;
  lastCycleMs: number | null;
  threatsThisCycle: number;
  aiQueueDepth: number;
  tickAtUtc: string | null;
}

export function extractWatchTick(message: unknown): WatchStripStats | null {
  const env = asRec(message);
  if (!env) return null;
  const msgType = String(env.type ?? '');
  if (msgType !== 'watch.tick' && msgType !== 'loop.tick') return null;
  const data = asRec(env.data);
  if (!data) return null;
  return {
    cycleCount: typeof data.cycle_count === 'number' ? data.cycle_count : 0,
    newEvents: typeof data.strictly_new_events === 'number' ? data.strictly_new_events : 0,
    lastCycleMs: typeof data.cycle_duration_ms === 'number' ? data.cycle_duration_ms : null,
    threatsThisCycle: typeof data.threats_this_cycle === 'number' ? data.threats_this_cycle : 0,
    aiQueueDepth: typeof data.ai_queue_depth === 'number' ? data.ai_queue_depth : 0,
    tickAtUtc: typeof data.tick_at_utc === 'string' ? data.tick_at_utc : null,
  };
}

/**
 * Pure FIFO presentation-hold scheduler for the 5 agent cards.
 *
 * Keeps fast backend transitions legible (up to HOLD_MS per card in strict order)
 * while always preserving real backend durations and dropping holds immediately
 * when the backlog exceeds BACKLOG_DROP_MS or reduced motion is enabled.
 */
export interface HoldQueueItem {
  agents: ScanAgentProgress[];
  phase: ScanViewPhase;
  enqueuedAtMs: number;
  changedAgent: ScanAgentName | null;
}

export interface HoldQueueDecision {
  display: HoldQueueItem;
  remaining: HoldQueueItem[];
  waitMs: number;
  droppedBacklog: boolean;
}

export const PRESENTATION_HOLD_MS = 700;
export const PRESENTATION_BACKLOG_DROP_MS = 3000;

export function enqueuePresentationFrame(
  queue: HoldQueueItem[],
  next: HoldQueueItem,
  reducedMotion: boolean,
): HoldQueueItem[] {
  if (reducedMotion || next.phase === 'IDLE') {
    return [next];
  }
  return [...queue, next];
}

export function stepPresentationQueue(
  queue: HoldQueueItem[],
  lastDisplayedAtMs: number,
  nowMs: number,
  reducedMotion: boolean,
  holdMs: number = PRESENTATION_HOLD_MS,
  backlogDropMs: number = PRESENTATION_BACKLOG_DROP_MS,
): HoldQueueDecision | null {
  if (queue.length === 0) return null;
  const newest = queue[queue.length - 1];
  const oldest = queue[0];
  if (reducedMotion || (nowMs - oldest.enqueuedAtMs) > backlogDropMs) {
    return {
      display: newest,
      remaining: [],
      waitMs: 0,
      droppedBacklog: !reducedMotion && queue.length > 1,
    };
  }
  const elapsed = nowMs - lastDisplayedAtMs;
  if (lastDisplayedAtMs <= 0 || elapsed >= holdMs) {
    return {
      display: oldest,
      remaining: queue.slice(1),
      waitMs: 0,
      droppedBacklog: false,
    };
  }
  return {
    display: oldest,
    remaining: queue,
    waitMs: Math.max(0, holdMs - elapsed),
    droppedBacklog: false,
  };
}
