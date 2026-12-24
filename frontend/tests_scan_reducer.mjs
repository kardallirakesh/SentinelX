import assert from 'node:assert/strict';
import * as mod from './src/state/scanViewReducer.ts';
const {
  createInitialScanViewState,
  scanViewReducer,
  extractWatchTick,
  enqueuePresentationFrame,
  stepPresentationQueue,
  PRESENTATION_HOLD_MS,
  PRESENTATION_BACKLOG_DROP_MS,
} = mod;

// 1. Server select -> strictly IDLE with 5 waiting/PENDING agents
let state = createInitialScanViewState('srv-1', 0);
assert.equal(state.phase, 'IDLE');
assert.equal(state.agents.length, 5);
assert.ok(state.agents.every((a) => a.state === 'waiting' && a.lifecycleStatus === 'PENDING'));

// 2. Start Scan -> binds POST /scans snapshot (seq 1), then ordered transitions
state = scanViewReducer(state, { type: 'START_REQUESTED', serverId: 'srv-1', windowMinutes: 5 });
assert.equal(state.phase, 'STARTING');

state = scanViewReducer(state, {
  type: 'BIND_SNAPSHOT',
  snapshot: {
    scan_id: 'scan-A',
    serverId: 'srv-1',
    windowMinutes: 5,
    status: 'running',
    seq: 1,
    agents: [
      { name: 'monitor', state: 'waiting', lifecycle_status: 'PENDING' },
      { name: 'detection', state: 'waiting', lifecycle_status: 'PENDING' },
    ],
  },
});
assert.equal(state.phase, 'RUNNING');
assert.equal(state.scanId, 'scan-A');
assert.equal(state.lastSeq, 1);
assert.equal(state.agents.length, 5);
assert.ok(state.agents.every((a) => a.state === 'waiting'));

state = scanViewReducer(state, {
  type: 'APPLY_WS_MESSAGE',
  message: {
    type: 'scan.updated',
    timestamp: '2026-01-01T00:00:01Z',
    data: {
      scan_id: 'scan-A',
      run_kind: 'scan',
      seq: 2,
      status: 'running',
      agent: 'monitor',
      agents: [
        { name: 'monitor', state: 'running', started_at: '2026-01-01T00:00:01Z' },
        { name: 'detection', state: 'waiting' },
        { name: 'investigation', state: 'waiting' },
        { name: 'response', state: 'waiting' },
        { name: 'verification', state: 'waiting' },
      ],
    },
  },
});
assert.equal(state.lastSeq, 2);
assert.equal(state.activeAgent, 'monitor');
assert.equal(state.agents[0].state, 'running');

// 3. Ignores wrong scan_id, watch.tick, missing run_kind, duplicate/older seq; flags gap
const beforeIgnored = state;
state = scanViewReducer(state, {
  type: 'APPLY_WS_MESSAGE',
  message: { type: 'scan.updated', data: { scan_id: 'scan-OTHER', run_kind: 'scan', seq: 3, status: 'completed', agents: [] } },
});
assert.equal(state, beforeIgnored);

state = scanViewReducer(state, {
  type: 'APPLY_WS_MESSAGE',
  message: { type: 'watch.tick', data: { run_kind: 'watch', cycle_count: 99, strictly_new_events: 4, threats_this_cycle: 1, ai_queue_depth: 2 } },
});
assert.equal(state, beforeIgnored);

state = scanViewReducer(state, {
  type: 'APPLY_WS_MESSAGE',
  message: { type: 'scan.updated', data: { scan_id: 'scan-A', seq: 3, status: 'completed', agents: [] } }, // missing run_kind
});
assert.equal(state, beforeIgnored);

state = scanViewReducer(state, {
  type: 'APPLY_WS_MESSAGE',
  message: { type: 'scan.updated', data: { scan_id: 'scan-A', run_kind: 'scan', seq: 2, status: 'completed', agents: [] } }, // duplicate seq
});
assert.equal(state, beforeIgnored);

state = scanViewReducer(state, {
  type: 'APPLY_WS_MESSAGE',
  message: { type: 'scan.updated', data: { scan_id: 'scan-A', run_kind: 'scan', seq: 5, status: 'completed', agents: [] } }, // gap!
});
assert.equal(state.needsRefetch, true);
assert.equal(state.lastSeq, 2);

// Stale snapshot with seq < lastSeq is ignored
state = scanViewReducer(state, {
  type: 'BIND_SNAPSHOT',
  snapshot: { scanId: 'scan-A', status: 'running', seq: 1, agents: [] },
});
assert.equal(state.lastSeq, 2);

// extractWatchTick parses watch.tick cleanly
const tick = extractWatchTick({
  type: 'watch.tick',
  data: { cycle_count: 42, strictly_new_events: 7, cycle_duration_ms: 123.4, threats_this_cycle: 1, ai_queue_depth: 2 },
});
assert.equal(tick.cycleCount, 42);
assert.equal(tick.newEvents, 7);
assert.equal(tick.threatsThisCycle, 1);
assert.equal(tick.aiQueueDepth, 2);
assert.equal(extractWatchTick({ type: 'scan.updated', data: {} }), null);

// 4. New Scan / server change resets cleanly to IDLE
state = scanViewReducer(state, { type: 'RESET_TO_IDLE', serverId: 'srv-2' });
assert.equal(state.phase, 'IDLE');
assert.equal(state.scanId, null);
assert.equal(state.serverId, 'srv-2');
assert.equal(state.lastSeq, 0);
assert.ok(state.agents.every((a) => a.state === 'waiting'));

// 5. PresentationHoldQueue: FIFO 700ms hold, 3s backlog drop, reduced-motion bypass, real durations kept
let q = [];
const f1 = { phase: 'RUNNING', changedAgent: 'monitor', enqueuedAtMs: 1000, agents: [{ name: 'monitor', state: 'running' }] };
const f2 = { phase: 'RUNNING', changedAgent: 'monitor', enqueuedAtMs: 1050, agents: [{ name: 'monitor', state: 'completed', durationMs: 42.7 }] };
q = enqueuePresentationFrame(q, f1, false);
q = enqueuePresentationFrame(q, f2, false);
const d1 = stepPresentationQueue(q, 0, 1060, false);
assert.equal(d1.display.agents[0].state, 'running');
assert.equal(d1.waitMs, 0);
// Immediately after displaying f1 at 1060, f2 waits until 1060 + 700
const dWait = stepPresentationQueue(d1.remaining, 1060, 1200, false);
assert.equal(dWait.waitMs, PRESENTATION_HOLD_MS - 140);
// After 700ms elapsed, f2 displays with its REAL backend durationMs intact
const d2 = stepPresentationQueue(d1.remaining, 1060, 1060 + PRESENTATION_HOLD_MS, false);
assert.equal(d2.display.agents[0].state, 'completed');
assert.equal(d2.display.agents[0].durationMs, 42.7);
assert.equal(d2.remaining.length, 0);

// Backlog > 3000ms drops intermediate frames and jumps straight to newest
const f3 = { phase: 'COMPLETED', changedAgent: 'verification', enqueuedAtMs: 5000, agents: [{ name: 'verification', state: 'completed', durationMs: 12.1 }] };
const qb = [f1, f2, f3];
const dDrop = stepPresentationQueue(qb, 1000, 1000 + PRESENTATION_BACKLOG_DROP_MS + 100, false);
assert.equal(dDrop.droppedBacklog, true);
assert.equal(dDrop.display.agents[0].name, 'verification');
assert.equal(dDrop.remaining.length, 0);

// Reduced motion bypasses holds completely
const qr = enqueuePresentationFrame([f1], f2, true);
assert.equal(qr.length, 1);
assert.equal(qr[0].agents[0].state, 'completed');

console.log('ALL 5 FRONTEND REDUCER & HOLD-QUEUE TEST SUITES PASSED');
