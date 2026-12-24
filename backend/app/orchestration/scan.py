"""Authoritative Five-Agent LangGraph StateGraph Orchestration for SentinelX.

Graph topology (``thread_id = scan_id`` with durable async SQLite checkpointer):
    START -> watchtower -> lookout
    lookout --no findings--> proof_checker  (detective SKIPPED, bouncer NOT_APPLICABLE)
    lookout --findings-----> detective -> bouncer
    bouncer --NO_ACTION / COLLECT_MORE_EVIDENCE / ESCALATE_TO_HUMAN--> proof_checker
    bouncer --needs approval--> wait_for_approval (interrupt)
    wait_for_approval --rejected or expired--> proof_checker
    wait_for_approval --approved--> execute_action -> await_vm_result (interrupt, watchdog) -> proof_checker
    proof_checker -> final_summary -> END

State is strictly typed, small, and JSON-serialisable (event IDs and counts
only — never full event lists copied into checkpoints). Every agent node runs
through one shared ``_run_node`` wrapper measuring monotonic duration with
``time.perf_counter()``, excluding human waiting time (``waiting_seconds``),
enforcing timeouts, updating ``execution_trace``, and emitting coalesced live
``scan.updated`` WebSocket transitions.
"""

from __future__ import annotations

import asyncio
import logging
import operator
import os
import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.agents.advisory import (
    build_manual_review_fallback,
    generate_response_suggestions,
    verify_response_advice,
    verify_response_v1_to_v6,
)
from app.agents.detection_agent import DetectionOutput, detect_window_findings
from app.agents.integrity import run_integrity_audit
from app.agents.investigation_agent import InvestigationInput, run_investigation
from app.agents.monitor import (
    build_monitor_stats_payload,
    detect_sequence_gaps,
    load_monitoring_evidence,
    monitor_metadata_summary,
)
from app.agents.registry import get_rule
from app.agents.reports import build_final_report
from app.agents.response_agent import ResponseInput, run_response, safety_gate
from app.agents.script_lint import extract_evidence_targets, lint_and_render_script
from app.agents.settings import AgentConfig, load_agent_config
from app.agents.tools import build_evidence_pack
from app.agents.verification_agent import VerificationInput, run_verification
from app.db.models import (
    AgentRun,
    Incident,
    IncidentEvent,
    Investigation,
    ResponseAction,
    Scan,
    SecurityEvent,
    Server,
    ServerMetric,
    VerificationLog,
)
from app.db.session import SessionLocal
from app.orchestration.checkpointer import AsyncSqliteCheckpointer, get_checkpointer
from app.orchestration.task_manager import scan_task_manager
from app.ws.hub import dashboard_hub

logger = logging.getLogger("sentinelx.scan")

# Existing UI-compatible internal agent IDs (in exact execution order)
SCAN_AGENTS = ("monitor", "detection", "investigation", "response", "verification")
NODE_TO_AGENT_ID = {
    "watchtower": "monitor",
    "lookout": "detection",
    "detective": "investigation",
    "bouncer": "response",
    "proof_checker": "verification",
}
VM_SUPPORTS_BLOCK_IP = True
VM_RESULT_TIMEOUT_SECONDS = float(os.getenv("VM_RESULT_TIMEOUT_SECONDS", "60"))
CHECKPOINT_DB_PATH: str | None = None


# --- Reducers for shared ScanState ---

def _merge_dict(left: dict[str, Any] | None, right: dict[str, Any] | None) -> dict[str, Any]:
    merged = dict(left or {})
    if right:
        merged.update(right)
    return merged


def _append_list(left: list[Any] | None, right: list[Any] | None) -> list[Any]:
    out = list(left or [])
    if right:
        out.extend(right)
    return out


def _append_unique(left: list[str] | None, right: list[str] | None) -> list[str]:
    out = list(left or [])
    seen = set(out)
    for item in (right or []):
        s = str(item)
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


# --- Pydantic contracts for each agent node ---

class WatchtowerOutput(BaseModel):
    window: dict[str, Any]
    event_counts_by_type: dict[str, int] = Field(default_factory=dict)
    present_telemetry_types: list[str] = Field(default_factory=list)
    absent_telemetry_count: int = 0
    absent_telemetry: list[dict[str, Any]] = Field(default_factory=list)
    metrics_summary: dict[str, Any] = Field(default_factory=dict)
    lane_status: dict[str, Any] = Field(default_factory=dict)
    seq_gaps: list[dict[str, Any]] = Field(default_factory=list)
    queue_depth: int | None = None
    audit_lost: int | None = None
    heartbeat_silence_detected: bool = False
    monitoring_degraded: bool = False
    degraded_reasons: list[str] = Field(default_factory=list)
    server: dict[str, Any] = Field(default_factory=dict)
    event_ids: list[str] = Field(default_factory=list)
    event_count: int = 0
    metric_count: int = 0


class LookoutOutput(BaseModel):
    threat_detected: bool
    risk_score: float = 0.0
    severity: str = "informational"
    incident_rule: str | None = None
    source_ip: str | None = None
    findings: list[dict[str, Any]] = Field(default_factory=list)
    category_states: list[dict[str, Any]] = Field(default_factory=list)
    unavailable_features: list[str] = Field(default_factory=list)
    no_threat_reason: str | None = None


class BouncerOutput(BaseModel):
    decision: str  # RESPOND_WITH_APPROVAL | RESPOND_AUTOMATICALLY | COLLECT_MORE_EVIDENCE | ESCALATE_TO_HUMAN | NO_ACTION
    recommendation: str = "none"
    selected_action: str = "alert_only"
    target_ip: str | None = None
    duration_seconds: int = 600
    approval_expiry_seconds: int = 1800
    utility: float = 0.0
    utility_table: dict[str, float] = Field(default_factory=dict)
    collateral_score: float = 0.0
    policy_error: str | None = None
    reason: str = ""
    permitted: bool = False
    idempotency_key: str | None = None
    action_id: str | None = None
    suggested_bash_script: str = ""
    ai_suggestions: dict[str, Any] | None = None


# --- Shared, small, JSON-serialisable LangGraph state ---

class ScanState(TypedDict, total=False):
    scan_id: str
    agent_id: str | None
    hostname: str | None
    server_id: str
    window: dict[str, Any]
    scan_started_at: str
    scan_completed_at: str | None
    telemetry_snapshot: dict[str, Any]
    collected_events: dict[str, Any]  # IDs and counts only — NEVER full event lists
    detection_findings: list[dict[str, Any]]
    detected_threats: bool
    incident_id: str | None
    investigation_result: dict[str, Any] | None
    risk_score: float
    response_decision: dict[str, Any] | None
    approval_status: str | None
    approval_record: dict[str, Any] | None
    executed_actions: Annotated[list[dict[str, Any]], _append_list]
    verification_result: dict[str, Any] | None
    integrity_result: dict[str, Any] | None
    agent_statuses: Annotated[dict[str, str], _merge_dict]
    agent_execution_times: Annotated[dict[str, dict[str, Any]], _merge_dict]
    errors: Annotated[list[str], _append_list]
    execution_trace: Annotated[list[dict[str, Any]], _append_list]
    idempotency_keys: Annotated[list[str], _append_unique]
    waiting_seconds: float
    cancel_requested: bool
    upstream_failed: bool
    final_scan_summary: dict[str, Any] | None
    # Internal routing helpers
    _next_after_lookout: str
    _next_after_bouncer: str
    _next_after_approval: str
    _vm_result: dict[str, Any] | None
    _response_action_id: str | None


# --- Utilities ---

def _utcnow() -> datetime:
    return datetime.utcnow()


def _utcnow_iso() -> str:
    return _utcnow().isoformat() + "Z"


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt
    except ValueError:
        return None


def _map_status_to_ui(status: str) -> str:
    s = str(status or "").upper()
    mapping = {
        "PENDING": "waiting",
        "RUNNING": "running",
        "COMPLETED": "completed",
        "FAILED": "failed",
        "SKIPPED": "skipped",
        "WAITING_FOR_APPROVAL": "needs_approval",
        "NOT_APPLICABLE": "skipped",
    }
    return mapping.get(s, "waiting")


def _trace_entry(state: ScanState, node: str, event: str, **extra: Any) -> dict[str, Any]:
    seq = len(state.get("execution_trace") or []) + 1
    return {"seq": seq, "node": node, "event": event, "utc_time": _utcnow_iso(), **extra}


def agent(name: str, state: str, **fields: Any) -> dict[str, Any]:
    return {"name": name, "state": state, **fields}


def _build_agents_list(
    statuses: dict[str, str],
    timings: dict[str, dict[str, Any]],
    *,
    results: dict[str, Any] | None = None,
    steps: dict[str, str] | None = None,
    errors_map: dict[str, str] | None = None,
    skip_reasons: dict[str, str] | None = None,
    action_id: str | None = None,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for ag_id in SCAN_AGENTS:
        st = statuses.get(ag_id, "PENDING")
        tm = timings.get(ag_id) or {}
        entry: dict[str, Any] = {
            "name": ag_id,
            "state": _map_status_to_ui(st),
            "lifecycle_status": st,
        }
        if tm.get("started_at"):
            entry["started_at"] = tm["started_at"]
        if tm.get("ended_at"):
            entry["ended_at"] = tm["ended_at"]
        if tm.get("duration_ms") is not None:
            entry["duration_ms"] = tm["duration_ms"]
        if steps and steps.get(ag_id):
            entry["current_step"] = steps[ag_id]
        if skip_reasons and skip_reasons.get(ag_id):
            entry["skip_reason"] = skip_reasons[ag_id]
        if errors_map and errors_map.get(ag_id):
            entry["error"] = errors_map[ag_id]
        if results and ag_id in results and results[ag_id] is not None:
            entry["result"] = results[ag_id]
        if ag_id == "response" and action_id:
            entry["response_action_id"] = action_id
        out.append(entry)
    return out


_SCAN_WS_SEQ: dict[str, int] = {}


def next_scan_seq(scan_id: str) -> int:
    val = _SCAN_WS_SEQ.get(scan_id, 0) + 1
    _SCAN_WS_SEQ[scan_id] = val
    return val


def reset_scan_seq(scan_id: str) -> None:
    _SCAN_WS_SEQ.pop(scan_id, None)


def build_initial_scan_state(
    scan_id: str,
    server_id: str,
    window_minutes: int,
    started_iso: str | None = None,
) -> ScanState:
    """Build a completely fresh, zero-carryover initial ScanState for one unique scan."""
    return {
        "scan_id": scan_id,
        "agent_id": None,
        "hostname": None,
        "server_id": server_id,
        "window": {"minutes": int(window_minutes)},
        "scan_started_at": started_iso or _utcnow_iso(),
        "scan_completed_at": None,
        "telemetry_snapshot": {},
        "collected_events": {},
        "detection_findings": [],
        "detected_threats": False,
        "incident_id": None,
        "investigation_result": None,
        "risk_score": 0.0,
        "response_decision": None,
        "approval_status": None,
        "approval_record": None,
        "verification_result": None,
        "integrity_result": None,
        "final_scan_summary": None,
        "agent_statuses": {ag: "PENDING" for ag in SCAN_AGENTS},
        "agent_execution_times": {},
        "errors": [],
        "execution_trace": [],
        "executed_actions": [],
        "idempotency_keys": [],
        "waiting_seconds": 0.0,
        "cancel_requested": False,
        "upstream_failed": False,
    }


async def broadcast_scan(
    scan_id: str,
    status: str,
    agents: list[dict[str, Any]],
    *,
    force: bool = False,
    active_agent: str | None = None,
    **extra: Any,
) -> int:
    seq = next_scan_seq(scan_id)
    payload = {
        "type": "scan.updated",
        "timestamp": _utcnow_iso(),
        "data": {
            "scan_id": scan_id,
            "run_kind": "scan",
            "seq": seq,
            "status": status,
            "agent": active_agent,
            "agents": agents,
            **extra,
        },
    }
    await scan_task_manager.ws_coalescer.send(
        scan_id,
        payload,
        dashboard_hub.broadcast_dashboard,
        force=force,
    )
    return seq


async def update_scan_record(scan_id: str, status: str, progress: dict[str, Any]) -> None:
    """Short, single-commit update of ``Scan.status`` and compact ``Scan.progress``."""
    async with SessionLocal() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            return
        scan.status = status
        scan.progress = progress
        scan.updated_at = _utcnow()
        await session.commit()


async def scan_is_cancelled(scan_id: str) -> bool:
    async with SessionLocal() as session:
        scan = await session.get(Scan, scan_id)
        return scan is None or scan.status in {"cancelled", "CANCELLED"}


async def _record_agent_run(
    *,
    incident_id: str | None,
    agent_name: str,
    status: str,
    step: str | None,
    input_data: dict[str, Any],
    output_data: dict[str, Any] | None,
    error: str | None = None,
    started_at: datetime | None = None,
    ended_at: datetime | None = None,
) -> None:
    if not incident_id:
        return
    try:
        async with SessionLocal() as session:
            session.add(AgentRun(
                incident_id=incident_id,
                agent=agent_name,
                status=status,
                step=step,
                input=input_data,
                output=output_data,
                error=error,
                started_at=started_at or _utcnow(),
                ended_at=ended_at or _utcnow(),
            ))
            await session.commit()
    except Exception:
        logger.exception("Failed to write agent_runs row for incident=%s agent=%s", incident_id, agent_name)


async def _load_events_by_ids(
    session: Any,
    server_id: str,
    event_ids: list[str],
    *,
    limit: int = 500,
) -> list[dict[str, Any]]:
    if not event_ids:
        return []
    capped = [str(e) for e in event_ids[:limit]]
    rows = (await session.execute(
        select(SecurityEvent)
        .where(SecurityEvent.server_id == server_id, SecurityEvent.event_id.in_(capped))
        .order_by(SecurityEvent.timestamp.asc())
    )).scalars().all()
    return [
        {
            "event_id": r.event_id,
            "server_id": r.server_id,
            "type": r.type,
            "timestamp": r.timestamp.isoformat() + "Z",
            "timestamp_dt": r.timestamp,
            "source_ip": r.source_ip,
            "username": r.username,
            "audit_event_id": r.audit_event_id,
            "fields": r.fields if isinstance(r.fields, dict) else {},
            "raw_message": r.raw_message or "",
        }
        for r in rows
    ]


async def _load_window_metrics(
    session: Any,
    server_id: str,
    start_dt: datetime,
    end_dt: datetime,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    metric_rows = (await session.execute(
        select(ServerMetric)
        .where(ServerMetric.server_id == server_id, ServerMetric.timestamp >= start_dt, ServerMetric.timestamp <= end_dt)
        .order_by(ServerMetric.timestamp.asc())
        .limit(500)
    )).scalars().all()
    baseline_rows = (await session.execute(
        select(ServerMetric)
        .where(ServerMetric.server_id == server_id, ServerMetric.timestamp < start_dt)
        .order_by(ServerMetric.timestamp.desc())
        .limit(200)
    )).scalars().all()

    def _ser(m: ServerMetric) -> dict[str, Any]:
        net = m.network if isinstance(m.network, dict) else {}
        return {
            "id": m.id,
            "server_id": m.server_id,
            "timestamp": m.timestamp.isoformat() + "Z",
            "timestamp_dt": m.timestamp,
            "cpu": m.cpu,
            "memory": m.memory,
            "disk": m.disk,
            "upload_bytes_per_second": net.get("upload_bytes_per_second"),
            "download_bytes_per_second": net.get("download_bytes_per_second"),
            "process_count": m.process_count,
        }

    return [_ser(r) for r in metric_rows], [_ser(r) for r in reversed(baseline_rows)]


async def _upsert_scan_incident(
    *,
    server_id: str,
    window_minutes: int,
    finding: dict[str, Any],
    status: str,
) -> Incident:
    source_ip = finding.get("source_ip")
    rule = str(finding.get("rule_id") or "scan_detected_telemetry")
    now = _utcnow()
    async with SessionLocal() as session:
        query = select(Incident).where(
            Incident.server_id == server_id,
            Incident.rule == rule,
            Incident.status.in_(["open", "investigating", "awaiting_approval", "responding"]),
        )
        query = query.where(Incident.source_ip.is_(None)) if source_ip is None else query.where(Incident.source_ip == source_ip)
        existing = (await session.execute(query)).scalar_one_or_none()
        if existing is None:
            incident = Incident(
                server_id=server_id,
                source_ip=source_ip,
                rule=rule,
                severity=str(finding.get("severity") or "medium"),
                risk_score=float(finding.get("risk_score") or 0.0),
                factors=dict(finding.get("detection_factors") or {}),
                status=status,
                first_seen=now - timedelta(minutes=window_minutes),
                last_seen=now,
            )
            session.add(incident)
            await session.flush()
        else:
            incident = existing
            incident.risk_score = float(finding.get("risk_score") or incident.risk_score)
            incident.severity = str(finding.get("severity") or incident.severity)
            incident.factors = dict(finding.get("detection_factors") or incident.factors)
            incident.last_seen = now
            incident.status = status
        existing_links = set((await session.execute(
            select(IncidentEvent.event_id).where(IncidentEvent.incident_id == incident.id)
        )).scalars().all())
        for eid in (finding.get("evidence_event_ids") or [])[:100]:
            if eid in existing_links:
                continue
            ev = await session.get(SecurityEvent, str(eid))
            if ev is not None and ev.server_id == server_id:
                session.add(IncidentEvent(incident_id=incident.id, event_id=ev.event_id))
        await session.commit()
        return incident


def _active_checkpointer(checkpointer: AsyncSqliteCheckpointer | None = None) -> AsyncSqliteCheckpointer:
    if checkpointer is not None:
        return checkpointer
    return get_checkpointer(CHECKPOINT_DB_PATH)


def _collect_skip_reasons(state: ScanState) -> dict[str, str]:
    reasons: dict[str, str] = {}
    statuses = state.get("agent_statuses") or {}
    resp_reason = str((state.get("response_decision") or {}).get("reason") or "")
    trace = state.get("execution_trace") or []
    node_to_agent = {
        "watchtower": "monitor",
        "lookout": "detection",
        "detective": "investigation",
        "bouncer": "response",
        "proof_checker": "verification",
    }
    for entry in trace:
        if entry.get("event") == "skipped" and entry.get("reason"):
            ag = node_to_agent.get(str(entry.get("node") or ""))
            if ag:
                reasons[ag] = str(entry["reason"])
    for ag, st in statuses.items():
        if st == "SKIPPED" and ag not in reasons:
            reasons[ag] = resp_reason or ("upstream failed" if state.get("upstream_failed") else "scan cancelled" if state.get("cancel_requested") else "No active detection rule matched telemetry in this window.")
        elif st == "NOT_APPLICABLE" and ag not in reasons:
            reasons[ag] = resp_reason or "Not applicable for this scan."
    return reasons


async def _persist_compact_progress(
    scan_id: str,
    status: str,
    state: ScanState,
    *,
    extra_results: dict[str, Any] | None = None,
    steps: dict[str, str] | None = None,
    errors_map: dict[str, str] | None = None,
    skip_reasons: dict[str, str] | None = None,
    active_agent: str | None = None,
    force_ws: bool = False,
) -> list[dict[str, Any]]:
    statuses = dict(state.get("agent_statuses") or {})
    timings = dict(state.get("agent_execution_times") or {})
    merged_skips = {**_collect_skip_reasons(state), **(skip_reasons or {})}
    merged_steps = dict(steps or {})
    for ag, r in merged_skips.items():
        if statuses.get(ag) in {"SKIPPED", "NOT_APPLICABLE"} and ag not in merged_steps:
            merged_steps[ag] = r
    agents = _build_agents_list(
        statuses,
        timings,
        results=extra_results,
        steps=merged_steps,
        errors_map=errors_map,
        skip_reasons=merged_skips,
        action_id=state.get("_response_action_id"),
    )
    threat = bool(state.get("detected_threats"))
    prog: dict[str, Any] = {
        "agents": agents,
        "threatDetected": threat if statuses.get("detection") in {"COMPLETED", "FAILED"} else None,
        "noThreatDetected": (not threat) if statuses.get("detection") in {"COMPLETED", "FAILED"} else None,
        "agentStatuses": statuses,
        "agentExecutionTimes": timings,
        "executionTrace": list(state.get("execution_trace") or [])[-40:],
        "waitingSeconds": round(float(state.get("waiting_seconds") or 0.0), 3),
        "window": state.get("window"),
    }
    if state.get("integrity_result") is not None:
        prog["integrityAudit"] = state["integrity_result"]
    if state.get("final_scan_summary") is not None:
        prog["finalSummary"] = state["final_scan_summary"]
    await update_scan_record(scan_id, status, prog)
    await broadcast_scan(
        scan_id,
        status,
        agents,
        force=force_ws,
        active_agent=active_agent,
        server_id=state.get("server_id"),
        window_minutes=(state.get("window") or {}).get("minutes"),
        threat_detected=prog["threatDetected"],
        no_threat_detected=prog["noThreatDetected"],
        agent_statuses=statuses,
        agent_execution_times=timings,
        waiting_seconds=round(float(state.get("waiting_seconds") or 0.0), 3),
        execution_trace=list(state.get("execution_trace") or [])[-10:],
    )
    return agents


def _extract_existing_results_from_state(state: ScanState) -> dict[str, Any]:
    snap = state.get("telemetry_snapshot") or {}
    res: dict[str, Any] = {}
    if snap:
        res["monitor"] = {
            "stage": "load_monitoring_evidence",
            "window": snap.get("window"),
            "server": snap.get("server"),
            "event_counts_by_type": snap.get("event_counts_by_type", {}),
            "present_telemetry_types": snap.get("present_telemetry_types", []),
            "absent_telemetry_count": snap.get("absent_telemetry_count", 0),
            "lane_status": snap.get("lane_status", {}),
            "seq_gaps": snap.get("seq_gaps", []),
            "queue_depth": snap.get("queue_depth"),
            "audit_lost": snap.get("audit_lost"),
            "monitoring_degraded": snap.get("monitoring_degraded", False),
            "degraded_reasons": snap.get("degraded_reasons", []),
        }
    if "detection" in (state.get("agent_statuses") or {}):
        col = state.get("collected_events") or {}
        res["detection"] = {
            "eventCount": col.get("event_count", 0),
            "metricCount": col.get("metric_count", 0),
            "threatDetected": bool(state.get("detected_threats")),
            "riskScore": float(state.get("risk_score") or 0.0),
            "severity": (state.get("detection_findings") or [{}])[0].get("severity", "informational") if state.get("detection_findings") else "informational",
            "findings": list(state.get("detection_findings") or [])[:10],
            "monitor": {"window": state.get("window")},
        }
    if state.get("investigation_result") is not None:
        res["investigation"] = state["investigation_result"]
    if state.get("response_decision") is not None:
        res["response"] = state["response_decision"]
    if state.get("verification_result") is not None:
        vr = dict(state["verification_result"])
        if state.get("integrity_result") is not None:
            vr["integrity_audit"] = state["integrity_result"]
        res["verification"] = vr
    return res


def _build_node_wrapper(
    node_name: str,
    timeout_seconds: float,
    work_fn: Callable[[ScanState], Awaitable[dict[str, Any]]],
    *,
    incident_id_getter: Callable[[ScanState, dict[str, Any]], str | None] | None = None,
) -> Callable[[ScanState], Awaitable[dict[str, Any]]]:
    """Single reusable node wrapper applied to all five agent nodes."""
    ag_id = NODE_TO_AGENT_ID[node_name]

    async def wrapped(state: ScanState) -> dict[str, Any]:
        scan_id = state["scan_id"]
        if state.get("cancel_requested") or await scan_is_cancelled(scan_id):
            now_iso = _utcnow_iso()
            return {
                "cancel_requested": True,
                "agent_statuses": {ag_id: "SKIPPED"},
                "agent_execution_times": {ag_id: {"started_at": now_iso, "ended_at": now_iso, "duration_ms": 0.0}},
                "execution_trace": [_trace_entry(state, node_name, "skipped", reason="scan cancelled")],
            }

        started_dt = _utcnow()
        started_iso = started_dt.isoformat() + "Z"
        t0 = time.perf_counter()

        # Emit scoped scan.updated RUNNING transition with monotonic seq (strictly tied to scan_id)
        running_statuses = {**(state.get("agent_statuses") or {}), ag_id: "RUNNING"}
        running_timings = {
            **(state.get("agent_execution_times") or {}),
            ag_id: {"started_at": started_iso},
        }
        running_state: ScanState = {
            **state,
            "agent_statuses": running_statuses,
            "agent_execution_times": running_timings,
        }
        await _persist_compact_progress(
            scan_id,
            "running",
            running_state,
            extra_results=_extract_existing_results_from_state(state),
            steps={ag_id: f"Running {node_name}…"},
            active_agent=ag_id,
            force_ws=True,
        )

        try:
            updates = await asyncio.wait_for(work_fn(state), timeout=max(0.1, float(timeout_seconds)))
            duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            ended_dt = _utcnow()
            ended_iso = ended_dt.isoformat() + "Z"
            node_status = (updates.get("agent_statuses") or {}).get(ag_id, "COMPLETED")
            merged_statuses = {**(state.get("agent_statuses") or {}), **(updates.get("agent_statuses") or {ag_id: node_status})}
            merged_timings = {
                **(state.get("agent_execution_times") or {}),
                ag_id: {"started_at": started_iso, "ended_at": ended_iso, "duration_ms": duration_ms},
                **(updates.get("agent_execution_times") or {}),
            }
            trace_ev = "completed" if node_status in {"COMPLETED", "NOT_APPLICABLE"} else node_status.lower()
            trace_items = list(updates.get("execution_trace") or [])
            if not any(t.get("node") == node_name and t.get("event") in {"completed", "failed", "skipped"} for t in trace_items):
                trace_items.append(_trace_entry(state, node_name, trace_ev, duration_ms=duration_ms))

            logger.info(
                "scan_id=%s agent=%s node=%s status=%s duration_ms=%.2f",
                scan_id, ag_id, node_name, node_status, duration_ms,
            )

            updates["agent_statuses"] = merged_statuses
            updates["agent_execution_times"] = merged_timings
            updates["execution_trace"] = [_trace_entry(state, node_name, "started")] + trace_items
            step_note = updates.get("_step_note")

            inc_id = incident_id_getter(state, updates) if incident_id_getter else state.get("incident_id")
            if inc_id:
                await _record_agent_run(
                    incident_id=inc_id,
                    agent_name=ag_id,
                    status=_map_status_to_ui(node_status),
                    step=(step_note or f"{node_name} {node_status.lower()}"),
                    input_data={"scan_id": scan_id, "node": node_name},
                    output_data=updates.get("_run_output"),
                    started_at=started_dt,
                    ended_at=ended_dt,
                )
            # Strip private non-state scratch keys before returning to LangGraph
            updates.pop("_step_note", None)
            updates.pop("_run_output", None)

            # Broadcast node completion with monotonic seq & exact duration_ms
            post_state: ScanState = {
                **state,
                **updates,
                "agent_statuses": merged_statuses,
                "agent_execution_times": merged_timings,
                "execution_trace": list(state.get("execution_trace") or []) + list(updates.get("execution_trace") or []),
            }
            next_scan_status = "waiting_for_approval" if node_status == "WAITING_FOR_APPROVAL" else "running"
            await _persist_compact_progress(
                scan_id,
                next_scan_status,
                post_state,
                extra_results=_extract_existing_results_from_state(post_state),
                steps={ag_id: str(step_note)} if step_note else None,
                active_agent=ag_id,
                force_ws=True,
            )
            return updates

        except asyncio.TimeoutError:
            duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            ended_iso = _utcnow_iso()
            err = f"{node_name} timed out after {timeout_seconds:.1f}s"
            logger.error("scan_id=%s agent=%s node=%s status=FAILED duration_ms=%.2f error=%s", scan_id, ag_id, node_name, duration_ms, err)
            fail_updates: dict[str, Any] = {
                "agent_statuses": {ag_id: "FAILED"},
                "agent_execution_times": {ag_id: {"started_at": started_iso, "ended_at": ended_iso, "duration_ms": duration_ms}},
                "errors": [err],
                "upstream_failed": True,
                "execution_trace": [
                    _trace_entry(state, node_name, "started"),
                    _trace_entry(state, node_name, "failed", error=err, duration_ms=duration_ms),
                ],
            }
            fail_state: ScanState = {
                **state,
                "agent_statuses": {**(state.get("agent_statuses") or {}), ag_id: "FAILED"},
                "agent_execution_times": {**(state.get("agent_execution_times") or {}), ag_id: {"started_at": started_iso, "ended_at": ended_iso, "duration_ms": duration_ms}},
                "upstream_failed": True,
            }
            await _persist_compact_progress(
                scan_id,
                "running",
                fail_state,
                extra_results=_extract_existing_results_from_state(fail_state),
                errors_map={ag_id: err},
                active_agent=ag_id,
                force_ws=True,
            )
            return fail_updates
        except Exception as exc:
            duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            ended_iso = _utcnow_iso()
            err = f"{node_name} failed: {exc}"
            logger.exception("scan_id=%s agent=%s node=%s status=FAILED duration_ms=%.2f", scan_id, ag_id, node_name, duration_ms)
            fail_updates = {
                "agent_statuses": {ag_id: "FAILED"},
                "agent_execution_times": {ag_id: {"started_at": started_iso, "ended_at": ended_iso, "duration_ms": duration_ms}},
                "errors": [err],
                "upstream_failed": True,
                "execution_trace": [
                    _trace_entry(state, node_name, "started"),
                    _trace_entry(state, node_name, "failed", error=err, duration_ms=duration_ms),
                ],
            }
            fail_state = {
                **state,
                "agent_statuses": {**(state.get("agent_statuses") or {}), ag_id: "FAILED"},
                "agent_execution_times": {**(state.get("agent_execution_times") or {}), ag_id: {"started_at": started_iso, "ended_at": ended_iso, "duration_ms": duration_ms}},
                "upstream_failed": True,
            }
            await _persist_compact_progress(
                scan_id,
                "running",
                fail_state,
                extra_results=_extract_existing_results_from_state(fail_state),
                errors_map={ag_id: err},
                active_agent=ag_id,
                force_ws=True,
            )
            return fail_updates

    return wrapped


# --- Authoritative Five-Agent LangGraph Builder ---

def build_scan_graph(
    config: AgentConfig | None = None,
    *,
    checkpointer: AsyncSqliteCheckpointer | None = None,
    llm_callable: Any | None = None,
):
    cfg = config or load_agent_config()
    cp = _active_checkpointer(checkpointer)

    # 1. Watchtower (Monitoring) — compact snapshot + event IDs only
    async def _watchtower_work(state: ScanState) -> dict[str, Any]:
        window = state.get("window") or {"minutes": 15}
        raw_minutes = window.get("minutes")
        window_minutes = int(raw_minutes) if raw_minutes is not None else 0
        now_dt = _utcnow()
        async with SessionLocal() as session:
            evidence = await load_monitoring_evidence(
                session,
                state["server_id"],
                window_minutes,
                config=cfg,
                now_utc=now_dt,
            )
        events = evidence.get("events") or []
        metrics = evidence.get("metrics") or []
        validated = WatchtowerOutput(
            window=evidence["window"],
            event_counts_by_type=evidence.get("event_counts_by_type", {}),
            present_telemetry_types=evidence.get("present_telemetry_types", []),
            absent_telemetry_count=len(evidence.get("absent_telemetry") or []),
            absent_telemetry=[
                {"rule_id": m.get("rule_id"), "category": m.get("category"), "status": m.get("status")}
                for m in (evidence.get("absent_telemetry") or [])
            ],
            metrics_summary=evidence.get("metrics_summary", {}),
            lane_status=evidence.get("lane_status", {}),
            seq_gaps=evidence.get("seq_gaps", []),
            queue_depth=evidence.get("queue_depth"),
            audit_lost=evidence.get("audit_lost"),
            heartbeat_silence_detected=bool(evidence.get("heartbeat_silence_detected")),
            monitoring_degraded=bool(evidence.get("monitoring_degraded")),
            degraded_reasons=list(evidence.get("degraded_reasons") or []),
            server=evidence.get("server", {}),
            event_ids=[str(e["event_id"]) for e in events if e.get("event_id")],
            event_count=len(events),
            metric_count=len(metrics),
        )
        snap = validated.model_dump(exclude={"event_ids"})
        srv = validated.server
        await dashboard_hub.broadcast_dashboard({
            "type": "monitor.stats",
            "timestamp": _utcnow_iso(),
            "data": build_monitor_stats_payload(evidence),
        })
        return {
            "agent_id": srv.get("agent_id"),
            "hostname": srv.get("hostname"),
            "window": validated.window,
            "telemetry_snapshot": snap,
            "collected_events": {
                "event_ids": validated.event_ids,
                "event_count": validated.event_count,
                "metric_count": validated.metric_count,
            },
            "agent_statuses": {"monitor": "COMPLETED"},
            "_step_note": "Telemetry loaded (degraded)" if validated.monitoring_degraded else "Telemetry & lane health ready",
            "_run_output": {"event_count": validated.event_count, "metric_count": validated.metric_count, "monitoring_degraded": validated.monitoring_degraded},
        }

    # 2. Lookout (Detection) — deterministic, reads events by ID from DB
    async def _lookout_work(state: ScanState) -> dict[str, Any]:
        if state.get("upstream_failed"):
            return {
                "agent_statuses": {"detection": "SKIPPED", "investigation": "SKIPPED", "response": "SKIPPED"},
                "detected_threats": False,
                "_next_after_lookout": "no_findings",
                "_step_note": "upstream failed",
            }
        snap = state.get("telemetry_snapshot")
        col = state.get("collected_events") or {}
        if not snap:
            raise ValueError("Lookout missing required telemetry_snapshot from Watchtower")
        win = state.get("window") or snap.get("window") or {}
        win_mins = int(win.get("minutes")) if win.get("minutes") is not None else 0
        start_dt = _parse_iso(win.get("start_utc")) or (_utcnow() - timedelta(minutes=win_mins if win_mins > 0 else 15))
        end_dt = _parse_iso(win.get("end_utc")) or _utcnow()

        async with SessionLocal() as session:
            events = await _load_events_by_ids(session, state["server_id"], list(col.get("event_ids") or []))
            metrics, baseline = await _load_window_metrics(session, state["server_id"], start_dt, end_dt)

        det: DetectionOutput = await asyncio.to_thread(
            detect_window_findings,
            events=events,
            metrics=metrics,
            baseline_metrics=baseline,
            server=snap.get("server") or {},
            heartbeat_silence_detected=bool(snap.get("heartbeat_silence_detected")),
            seq_gaps=snap.get("seq_gaps") or (),
            config=cfg,
        )
        validated = LookoutOutput(
            threat_detected=det.threat_detected,
            risk_score=det.risk_score,
            severity=det.severity,
            incident_rule=det.incident_rule,
            source_ip=det.source_ip,
            findings=det.findings,
            category_states=det.category_states,
            unavailable_features=det.unavailable_features,
            no_threat_reason=det.no_threat_reason,
        )
        incident_id: str | None = state.get("incident_id")
        if validated.threat_detected and validated.findings:
            top = max(validated.findings, key=lambda f: float(f.get("risk_score") or 0))
            inc = await _upsert_scan_incident(
                server_id=state["server_id"],
                window_minutes=win_mins,
                finding=top,
                status="investigating",
            )
            incident_id = inc.id
            return {
                "detection_findings": validated.findings,
                "detected_threats": True,
                "risk_score": validated.risk_score,
                "incident_id": incident_id,
                "agent_statuses": {"detection": "COMPLETED"},
                "_next_after_lookout": "findings",
                "_step_note": f"Detected {len(validated.findings)} finding(s)",
                "_run_output": validated.model_dump(exclude={"category_states"}),
            }

        reason = validated.no_threat_reason or "No active detection rule matched telemetry in this window."
        return {
            "detection_findings": [],
            "detected_threats": False,
            "risk_score": 0.0,
            "incident_id": None,
            "agent_statuses": {
                "detection": "COMPLETED",
                "investigation": "SKIPPED",
                "response": "NOT_APPLICABLE",
            },
            "execution_trace": [
                _trace_entry(state, "detective", "skipped", reason=reason),
                _trace_entry(state, "bouncer", "skipped", reason=reason),
            ],
            "response_decision": {
                "decision": "NO_ACTION",
                "selected_action": "alert_only",
                "policy": "no_findings",
                "reason": reason,
            },
            "_next_after_lookout": "no_findings",
            "_step_note": "No threats detected",
            "_run_output": {"threat_detected": False, "reason": reason},
        }

    # 3. Detective (Investigation) — ONLY when Lookout found something
    async def _detective_work(state: ScanState) -> dict[str, Any]:
        if state.get("upstream_failed"):
            return {
                "agent_statuses": {"investigation": "SKIPPED", "response": "SKIPPED"},
                "_step_note": "upstream failed",
            }
        findings = list(state.get("detection_findings") or [])
        if not findings:
            raise ValueError("Detective called without detection_findings from Lookout")
        top_finding = max(findings, key=lambda f: float(f.get("risk_score") or 0))
        snap = state.get("telemetry_snapshot") or {}
        rule_obj = get_rule(str(top_finding.get("rule_id") or ""))
        win = state.get("window") or snap.get("window") or {}

        # Fetch compact relevant events ONLY from DB
        rel_ids = list(top_finding.get("evidence_event_ids") or [])[: cfg.investigation_max_events]
        async with SessionLocal() as inv_session:
            rel_events = await _load_events_by_ids(inv_session, state["server_id"], rel_ids, limit=cfg.investigation_max_events)
            serial_events = [{k: v for k, v in e.items() if k != "timestamp_dt"} for e in rel_events]
            pack = build_evidence_pack(
                finding=top_finding,
                all_events=serial_events,
                metrics_summary=snap.get("metrics_summary") or {},
                server_info=snap.get("server") or {},
                window=win,
                absent_telemetry=snap.get("absent_telemetry") or [],
                rule_entry=rule_obj.to_dict() if rule_obj else None,
                config=cfg,
            )
            inv_out = await run_investigation(
                InvestigationInput(
                    evidence_bundle=pack,
                    stored_events=serial_events,
                    window_start_utc=win.get("start_utc"),
                    window_end_utc=win.get("end_utc"),
                    primary_source_ip=top_finding.get("source_ip"),
                ),
                config=cfg,
                llm_callable=llm_callable,
                session=inv_session if llm_callable is None else None,
                server_id=state["server_id"],
            )
            inc_id = state.get("incident_id")
            inv_rep = dict(inv_out.report)
            if llm_callable is None:
                ev_targets = extract_evidence_targets(top_finding, serial_events, snap.get("server") or {})
                s_plan = list(inv_rep.get("script_plan") or [])
                s_text, s_lint = lint_and_render_script(
                    s_plan,
                    incident_id=str(inc_id or state["scan_id"]),
                    rule_id=str(top_finding.get("rule_id") or "unknown"),
                    targets=ev_targets,
                    protected_ips=set(cfg.protected_ips),
                    allowlist=cfg.script_read_only_allowlist,
                    primary_ip=top_finding.get("source_ip"),
                    primary_user=top_finding.get("username"),
                )
                inv_rep["script_plan"] = s_plan
                inv_rep["script_lint"] = s_lint
                inv_rep["suggested_bash_script"] = s_text
            if inc_id:
                existing_inv = await inv_session.get(Investigation, inc_id)
                if existing_inv is None:
                    inv_session.add(Investigation(incident_id=inc_id, report=inv_rep, model=inv_out.model))
                else:
                    existing_inv.report = inv_rep
                    existing_inv.model = inv_out.model
                await inv_session.commit()

        return {
            "investigation_result": inv_rep,
            "agent_statuses": {"investigation": "COMPLETED"},
            "_step_note": f"Investigation complete ({inv_out.model})",
            "_run_output": inv_rep,
        }

    # 4. Bouncer (Response policy + layered Groq advisory — never blocks without approval, never fails scan)
    async def _bouncer_work(state: ScanState) -> dict[str, Any]:
        scan_id = state.get("scan_id", "unknown")
        findings = list(state.get("detection_findings") or [])
        top_finding = max(findings, key=lambda f: float(f.get("risk_score") or 0)) if findings else {}
        inv_report_raw = state.get("investigation_result")
        inv_status = (state.get("agent_statuses") or {}).get("investigation")
        inv_unavailable = (inv_status == "FAILED") or not isinstance(inv_report_raw, dict)
        inv_report = inv_report_raw if isinstance(inv_report_raw, dict) else {}
        snap = state.get("telemetry_snapshot") or {}
        server_info = snap.get("server") or {}
        server_ips = [server_info["ip"]] if server_info.get("ip") else []
        inc_id = state.get("incident_id")

        try:
            source_ip = top_finding.get("source_ip")
            rel_ids = list(top_finding.get("evidence_event_ids") or [])
            rel_events: list[dict[str, Any]] = []
            try:
                async with SessionLocal() as session:
                    rel_events = await _load_events_by_ids(session, state["server_id"], rel_ids, limit=100)
            except Exception:
                logger.exception("scan_id=%s response failed loading evidence events; continuing with finding only", scan_id)

            incident_ips = list({str(e.get("source_ip")) for e in rel_events if e.get("source_ip")})
            prior_ok = sum(1 for e in rel_events if e.get("type") == "ssh_auth_success" and source_ip and e.get("source_ip") == source_ip)
            bash_script = str(inv_report.get("suggested_bash_script") or "")

            # If Investigation failed or is missing, NEVER propose a block — escalate & still produce advice from Detection + playbook
            if inv_unavailable:
                pol_decision = "ESCALATE_TO_HUMAN"
                pol_reason = "Investigation was unavailable or failed; no automated block proposed."
                ai_suggestions: dict[str, Any] | None = None
                if llm_callable is None:
                    ai_suggestions = await generate_response_suggestions(
                        finding=top_finding,
                        investigation_report=None,
                        policy_decision=pol_decision,
                        policy_reason=pol_reason,
                        server_info=server_info,
                        events=rel_events,
                        config=cfg,
                        use_playbook_fallback=True,
                    )
                fallback_tag = f" ({ai_suggestions.get('label')})" if (isinstance(ai_suggestions, dict) and ai_suggestions.get("degraded")) else ""
                out = BouncerOutput(
                    decision=pol_decision,
                    recommendation="escalate_to_human",
                    selected_action="escalate_to_human",
                    target_ip=source_ip,
                    policy_error="investigation_failed",
                    reason=pol_reason + fallback_tag,
                    permitted=False,
                    suggested_bash_script=bash_script,
                    ai_suggestions=ai_suggestions,
                )
                return {
                    "response_decision": out.model_dump(),
                    "agent_statuses": {"response": "COMPLETED"},
                    "_next_after_bouncer": "no_action",
                    "_step_note": f"Escalated to human (no block){fallback_tag}",
                    "_run_output": out.model_dump(),
                }

            rec = str(inv_report.get("recommendation") or "none")
            ev_ok = bool(inv_report.get("evidence_sufficient_for_response", False)) and not bool(inv_report.get("low_evidence", False))

            resp = run_response(
                ResponseInput(
                    recommendation=rec,
                    source_ip=source_ip,
                    server_ips=server_ips,
                    incident_event_ips=incident_ips,
                    risk_score=float(state.get("risk_score") or 0.0),
                    confidence=float(inv_report.get("confidence") or 0.0),
                    evidence_sufficient_for_response=ev_ok,
                    prior_successful_logins=prior_ok,
                    incident_id=inc_id,
                    duration_seconds=cfg.block_duration_seconds,
                    vm_supports_block=VM_SUPPORTS_BLOCK_IP,
                ),
                config=cfg,
            )

            prelim_decision = (
                "RESPOND_WITH_APPROVAL"
                if (resp.permitted and rec == "block_ip" and source_ip)
                else "ESCALATE_TO_HUMAN"
                if (rec == "escalate_to_human" or resp.selected_action == "escalate_to_human")
                else "COLLECT_MORE_EVIDENCE"
                if (rec == "recommend_manual_action" or resp.selected_action == "recommend_manual_action")
                else "NO_ACTION"
            )
            policy_reason_txt = str(resp.policy_error or inv_report.get("recommendation_reason") or "")
            if not VM_SUPPORTS_BLOCK_IP and not policy_reason_txt:
                policy_reason_txt = "Remote VM does not support block_ip."

            ai_suggestions = None
            if llm_callable is None:
                ai_suggestions = await generate_response_suggestions(
                    finding=top_finding,
                    investigation_report=inv_report,
                    policy_decision=prelim_decision,
                    policy_reason=policy_reason_txt,
                    server_info=server_info,
                    events=rel_events,
                    config=cfg,
                    use_playbook_fallback=True,
                )

            is_degraded = isinstance(ai_suggestions, dict) and bool(ai_suggestions.get("degraded"))
            degraded_tag = f" · {ai_suggestions.get('label', 'Fallback advice')}" if is_degraded else ""

            # Blocks ALWAYS require human approval + valid allowlisted non-protected target
            if resp.permitted and rec == "block_ip" and source_ip:
                idem_key = f"{scan_id}:block_ip:{source_ip}"
                action_id: str | None = None
                try:
                    async with SessionLocal() as session:
                        existing_act = (await session.execute(
                            select(ResponseAction).where(
                                ResponseAction.incident_id == inc_id,
                                ResponseAction.type == "block_ip",
                                ResponseAction.target_ip == source_ip,
                                ResponseAction.status.in_(["proposed", "approved", "executed"]),
                            )
                        )).scalar_one_or_none()
                        if existing_act is not None:
                            action_id = existing_act.id
                        else:
                            inc = await session.get(Incident, inc_id) if inc_id else None
                            if inc is not None:
                                inc.status = "awaiting_approval"
                            new_act = ResponseAction(
                                incident_id=inc_id,
                                type="block_ip",
                                target_ip=source_ip,
                                duration=resp.duration_seconds,
                                status="proposed",
                                expires_at=_utcnow() + timedelta(seconds=cfg.approval_expiry_seconds),
                            )
                            session.add(new_act)
                            await session.commit()
                            action_id = new_act.id
                    if action_id:
                        await cp.link_action_to_scan(action_id, scan_id, inc_id)
                except Exception:
                    logger.exception("scan_id=%s failed persisting ResponseAction; continuing with advice only", scan_id)
                    action_id = None

                if action_id:
                    out = BouncerOutput(
                        decision="RESPOND_WITH_APPROVAL",
                        recommendation="block_ip",
                        selected_action="block_ip",
                        target_ip=source_ip,
                        duration_seconds=resp.duration_seconds,
                        approval_expiry_seconds=cfg.approval_expiry_seconds,
                        utility=resp.utility,
                        utility_table=resp.utility_table,
                        collateral_score=resp.collateral_score,
                        reason=f"Policy allows temporary SSH block pending explicit human approval.{degraded_tag}",
                        permitted=True,
                        idempotency_key=idem_key,
                        action_id=action_id,
                        suggested_bash_script=bash_script,
                        ai_suggestions=ai_suggestions,
                    )
                    return {
                        "response_decision": out.model_dump(),
                        "_response_action_id": action_id,
                        "idempotency_keys": [idem_key],
                        "approval_status": "WAITING_FOR_APPROVAL",
                        "agent_statuses": {"response": "WAITING_FOR_APPROVAL"},
                        "_next_after_bouncer": "needs_approval",
                        "_step_note": f"Awaiting human approval{degraded_tag}",
                        "_run_output": out.model_dump(),
                    }

            if rec == "escalate_to_human" or resp.selected_action == "escalate_to_human":
                decision, step_note = "ESCALATE_TO_HUMAN", "Escalated for human review"
            elif rec == "recommend_manual_action" or resp.selected_action == "recommend_manual_action":
                decision, step_note = "COLLECT_MORE_EVIDENCE", "Manual review / more evidence recommended"
            else:
                decision, step_note = "NO_ACTION", "No defensive action required"

            reason = policy_reason_txt or "No disruptive action justified by policy."
            if is_degraded:
                reason = f"{reason} ({ai_suggestions.get('label', 'fallback')}: {ai_suggestions.get('degraded_reason') or 'AI unavailable'})"
                step_note = f"{step_note}{degraded_tag}"

            base_idem = resp.idempotency_key or f"none:{source_ip or 'none'}"
            out = BouncerOutput(
                decision=decision,
                recommendation=rec,
                selected_action=resp.selected_action,
                target_ip=source_ip,
                utility=resp.utility,
                utility_table=resp.utility_table,
                collateral_score=resp.collateral_score,
                policy_error=resp.policy_error,
                reason=reason,
                permitted=False,
                idempotency_key=f"{scan_id}:{base_idem}",
                suggested_bash_script=bash_script,
                ai_suggestions=ai_suggestions,
            )
            return {
                "response_decision": out.model_dump(),
                "agent_statuses": {"response": "COMPLETED"},
                "_next_after_bouncer": "no_action",
                "_step_note": step_note,
                "_run_output": out.model_dump(),
            }
        except Exception as exc:
            logger.exception("scan_id=%s response node final guard caught unexpected error", scan_id)
            manual_adv = build_manual_review_fallback(
                top_finding,
                inv_report,
                reason=f"Unexpected response error: {exc}",
                model="deterministic",
                policy_decision="ESCALATE_TO_HUMAN",
                policy_reason="Internal error prevented automated policy/AI guidance; no block proposed.",
            )
            out = BouncerOutput(
                decision="ESCALATE_TO_HUMAN",
                recommendation="escalate_to_human",
                selected_action="escalate_to_human",
                target_ip=top_finding.get("source_ip") if isinstance(top_finding, dict) else None,
                policy_error=str(exc)[:200],
                reason=f"Manual review fallback (not AI advice): {str(exc)[:200]}",
                permitted=False,
                suggested_bash_script=str(inv_report.get("suggested_bash_script") or ""),
                ai_suggestions=manual_adv,
            )
            return {
                "response_decision": out.model_dump(),
                "agent_statuses": {"response": "COMPLETED"},
                "_next_after_bouncer": "no_action",
                "_step_note": "Manual review (fallback)",
                "_run_output": out.model_dump(),
            }

    # --- Human approval interrupt node (durable across backend restarts!) ---
    async def node_wait_for_approval(state: ScanState) -> dict[str, Any]:
        resp_dec = state.get("response_decision") or {}
        action_id = state.get("_response_action_id") or resp_dec.get("action_id")
        wait_started_iso = _utcnow_iso()
        wait_started_dt = _parse_iso(wait_started_iso) or _utcnow()

        # Persist waiting status BEFORE interrupt so restarts see it clearly as resumable
        await _persist_compact_progress(
            state["scan_id"],
            "waiting_for_approval",
            {**state, "agent_statuses": {**(state.get("agent_statuses") or {}), "response": "WAITING_FOR_APPROVAL"}},
            extra_results=_extract_existing_results_from_state(state),
            steps={"response": "Human approval required"},
            active_agent="response",
            force_ws=True,
        )
        await dashboard_hub.broadcast_dashboard({
            "type": "approval.pending",
            "timestamp": wait_started_iso,
            "data": {
                "scan_id": state["scan_id"],
                "incident_id": state.get("incident_id"),
                "action_id": action_id,
                "server_id": state["server_id"],
                "target_ip": resp_dec.get("target_ip"),
                "duration_seconds": resp_dec.get("duration_seconds"),
            },
        })

        decision_payload = interrupt({
            "type": "approval_required",
            "scan_id": state["scan_id"],
            "action_id": action_id,
            "target_ip": resp_dec.get("target_ip"),
            "duration_seconds": resp_dec.get("duration_seconds"),
            "proposed_rule": f"ufw insert 1 deny from {resp_dec.get('target_ip')} to any port 22 proto tcp",
        })

        resumed_dt = _utcnow()
        waited = max(0.0, (resumed_dt - wait_started_dt).total_seconds())
        decision = str((decision_payload or {}).get("decision") or "rejected").lower()
        operator_name = (decision_payload or {}).get("operator")
        reason = (decision_payload or {}).get("reason")
        rec = {
            "action_id": action_id,
            "decision": decision,
            "operator": operator_name,
            "reason": reason,
            "utc_time": (decision_payload or {}).get("utc_time") or resumed_dt.isoformat() + "Z",
            "waiting_seconds": round(waited, 3),
        }

        if decision == "approved":
            return {
                "approval_status": "APPROVED",
                "approval_record": rec,
                "waiting_seconds": float(state.get("waiting_seconds") or 0.0) + waited,
                "_next_after_approval": "approved",
                "agent_statuses": {"response": "RUNNING"},
                "execution_trace": [_trace_entry(state, "wait_for_approval", "resumed", decision="approved", waiting_seconds=round(waited, 3))],
            }
        final_dec = "expired" if decision == "expired" else "rejected"
        return {
            "approval_status": final_dec.upper(),
            "approval_record": rec,
            "waiting_seconds": float(state.get("waiting_seconds") or 0.0) + waited,
            "_next_after_approval": final_dec,
            "agent_statuses": {"response": "COMPLETED"},
            "execution_trace": [_trace_entry(state, "wait_for_approval", "resumed", decision=final_dec, waiting_seconds=round(waited, 3))],
        }

    # --- Execute approved action (re-checks safety gate + idempotency key) ---
    async def node_execute_action(state: ScanState) -> dict[str, Any]:
        resp_dec = state.get("response_decision") or {}
        action_id = state.get("_response_action_id") or resp_dec.get("action_id")
        target_ip = resp_dec.get("target_ip")
        idem_key = resp_dec.get("idempotency_key") or f"{state['scan_id']}:block_ip:{target_ip}"

        # Idempotency guard: never dispatch same action twice
        already_ran = any(a.get("idempotency_key") == idem_key and a.get("dispatched") for a in (state.get("executed_actions") or []))
        if already_ran:
            return {
                "execution_trace": [_trace_entry(state, "execute_action", "skipped", reason="already dispatched (idempotency)")],
            }

        async with SessionLocal() as session:
            action = await session.get(ResponseAction, action_id) if action_id else None
            server = await session.get(Server, state["server_id"])
            not_expired = action is None or action.expires_at > _utcnow()
            not_executed = action is None or action.status not in {"executed", "failed", "rejected", "expired"}
            allowed = safety_gate(
                policy_approved=bool(resp_dec.get("permitted")),
                human_approved=state.get("approval_status") == "APPROVED",
                target_is_valid=bool(target_ip),
                target_not_protected=target_ip not in cfg.protected_ips,
                action_is_allowed=resp_dec.get("recommendation") == "block_ip",
                not_expired=not_expired,
                not_already_executed=not_executed,
            )
            if not allowed or not server or not action:
                err = "Safety gate refused execution before dispatch"
                return {
                    "executed_actions": [{"action_id": action_id, "idempotency_key": idem_key, "dispatched": False, "success": False, "error": err}],
                    "_vm_result": {"timeout": False, "success": False, "error": err},
                    "agent_statuses": {"response": "FAILED"},
                    "errors": [err],
                    "execution_trace": [_trace_entry(state, "execute_action", "failed", error=err)],
                }

            action.dispatched_at = _utcnow()
            await session.commit()
            sent = await dashboard_hub.send_agent(server.agent_id, {
                "type": "command",
                "version": 1,
                "message_id": str(uuid.uuid4()),
                "data": {
                    "command_id": action.id,
                    "type": "block_ip",
                    "IP": action.target_ip,
                    "duration": action.duration,
                    "expiry": action.expires_at.isoformat() + "Z",
                    "idempotency_key": idem_key,
                },
            })

        return {
            "executed_actions": [{"action_id": action_id, "idempotency_key": idem_key, "target_ip": target_ip, "dispatched": sent, "success": None}],
            "execution_trace": [_trace_entry(state, "execute_action", "completed" if sent else "failed", dispatched=sent)],
        }

    # --- Wait for VM command_result / verification_result (with timeout watchdog) ---
    async def node_await_vm_result(state: ScanState) -> dict[str, Any]:
        resp_dec = state.get("response_decision") or {}
        action_id = state.get("_response_action_id") or resp_dec.get("action_id")
        last_exec = (state.get("executed_actions") or [{}])[-1]
        if not last_exec.get("dispatched"):
            return {
                "_vm_result": {"timeout": False, "success": False, "error": "Agent command could not be dispatched (agent offline)"},
                "agent_statuses": {"response": "FAILED"},
            }

        wait_start = _utcnow()
        scan_task_manager.start_watchdog(
            state["scan_id"],
            VM_RESULT_TIMEOUT_SECONDS,
            lambda sid=state["scan_id"], aid=action_id: resume_scan(sid, {"timeout": True, "action_id": aid}),
        )
        vm_payload = interrupt({
            "type": "await_vm_result",
            "scan_id": state["scan_id"],
            "action_id": action_id,
            "timeout_seconds": VM_RESULT_TIMEOUT_SECONDS,
        })
        scan_task_manager.cancel_watchdog(state["scan_id"])
        waited = max(0.0, (_utcnow() - wait_start).total_seconds())
        timed_out = bool((vm_payload or {}).get("timeout"))
        success = bool((vm_payload or {}).get("success")) and not timed_out
        return {
            "_vm_result": dict(vm_payload or {}),
            "waiting_seconds": float(state.get("waiting_seconds") or 0.0) + waited,
            "agent_statuses": {"response": "COMPLETED" if success else "FAILED"},
            "execution_trace": [_trace_entry(state, "await_vm_result", "resumed", timeout=timed_out, success=success)],
        }

    # 5. Proof Checker (Action verification + Pipeline integrity audit)
    async def _proof_checker_work(state: ScanState) -> dict[str, Any]:
        action_id = state.get("_response_action_id")
        vm_res = state.get("_vm_result")
        exec_actions = state.get("executed_actions") or []
        dispatched = any(a.get("dispatched") for a in exec_actions)

        ver_out: dict[str, Any]
        if not dispatched or not action_id:
            ver_out = {
                "status": "not_applicable",
                "detailed_status": "NOT_APPLICABLE",
                "score": None,
                "checks": {},
                "expected": {},
                "observed": {},
                "evidence": {},
                "action_verification_skipped": True,
                "action_verification_skip_reason": "No firewall action executed; verification marked NOT_APPLICABLE.",
                "timestampUtc": _utcnow_iso(),
            }
        elif vm_res and vm_res.get("timeout"):
            ver_out = {
                "status": "unverified",
                "detailed_status": "UNVERIFIED",
                "score": 0.0,
                "checks": {"c1_rule_exists": None, "c2_rule_correct": None, "c3_ufw_active": None, "c4_traffic_test": None},
                "expected": {},
                "observed": {"timeout": True},
                "evidence": {"reason": f"VM result timed out after {VM_RESULT_TIMEOUT_SECONDS}s"},
                "timestampUtc": _utcnow_iso(),
            }
        else:
            async with SessionLocal() as session:
                log = (await session.execute(
                    select(VerificationLog).where(VerificationLog.action_id == action_id).order_by(VerificationLog.timestamp.desc()).limit(1)
                )).scalar_one_or_none()
            if log is not None:
                obs = log.observed if isinstance(log.observed, dict) else {}
                parsed = run_verification(VerificationInput(
                    c1_rule_exists=obs.get("rule_exists"),
                    c2_rule_correct=obs.get("rule_correct"),
                    c3_ufw_active=obs.get("ufw_active"),
                    c4_traffic_test=obs.get("traffic_test"),
                    expected=log.expected or {},
                    observed=obs,
                    evidence=log.evidence or {},
                )).model_dump()
                ver_out = parsed
            else:
                obs = (vm_res or {}).get("observed") if isinstance(vm_res, dict) else {}
                ver_out = {
                    "status": "failed" if (vm_res and vm_res.get("success") is False) else "unverified",
                    "detailed_status": "FAILED" if (vm_res and vm_res.get("success") is False) else "UNVERIFIED",
                    "score": 0.0,
                    "checks": {},
                    "expected": (vm_res or {}).get("expected") or {},
                    "observed": obs or {},
                    "evidence": (vm_res or {}).get("evidence") or {},
                    "timestampUtc": _utcnow_iso(),
                }

        # Integrity audit across all stages (runs ALWAYS, even when no threat or upstream failed!)
        statuses = {**(state.get("agent_statuses") or {}), "verification": "COMPLETED"}
        timings = dict(state.get("agent_execution_times") or {})
        skip_reasons = _collect_skip_reasons({**state, "agent_statuses": statuses})
        agents_for_audit = _build_agents_list(statuses, timings, skip_reasons=skip_reasons)
        snap = state.get("telemetry_snapshot") or {}
        col = state.get("collected_events") or {}
        async with SessionLocal() as audit_session:
            audit_events = await _load_events_by_ids(audit_session, state["server_id"], list(col.get("event_ids") or []), limit=500)
        monitoring_for_audit = {
            "server": snap.get("server") or {},
            "metrics_summary": snap.get("metrics_summary") or {},
            "lane_status": snap.get("lane_status") or {},
            "seq_gaps": snap.get("seq_gaps") or [],
            "queue_depth": snap.get("queue_depth"),
            "audit_lost": snap.get("audit_lost"),
            "events": [{k: v for k, v in e.items() if k != "timestamp_dt"} for e in audit_events],
        }
        audit = run_integrity_audit(
            agents=agents_for_audit,
            server_id=state["server_id"],
            monitoring_evidence=monitoring_for_audit,
            findings=state.get("detection_findings") or [],
            investigation_report=state.get("investigation_result"),
            response_actions=[state["response_decision"]] if isinstance(state.get("response_decision"), dict) and state["response_decision"].get("action_id") else [],
            cancelled=bool(state.get("cancel_requested")),
            config=cfg,
        )
        # Verify Response Agent's AI guidance & Investigation bash script
        findings_list = list(state.get("detection_findings") or [])
        top_f = max(findings_list, key=lambda f: float(f.get("risk_score") or 0)) if findings_list else None
        resp_dec = state.get("response_decision") if isinstance(state.get("response_decision"), dict) else {}
        inv_rep = state.get("investigation_result") if isinstance(state.get("investigation_result"), dict) else {}
        resp_adv_ver = verify_response_v1_to_v6(
            finding=top_f,
            investigation_report=inv_rep if inv_rep else None,
            response_advice=resp_dec.get("ai_suggestions") if isinstance(resp_dec.get("ai_suggestions"), dict) else None,
            script_text=str(resp_dec.get("suggested_bash_script") or inv_rep.get("suggested_bash_script") or ""),
            lint_report=inv_rep.get("script_lint") if isinstance(inv_rep.get("script_lint"), dict) else None,
            events=[{k: v for k, v in e.items() if k != "timestamp_dt"} for e in audit_events],
            server_info=snap.get("server") or {},
            executed_action_result=ver_out if dispatched else None,
            config=cfg,
        ) if (inv_rep or resp_dec.get("ai_suggestions")) else verify_response_advice(
            finding=top_f,
            suggested_bash_script=str(resp_dec.get("suggested_bash_script") or inv_rep.get("suggested_bash_script") or ""),
            ai_suggestions=resp_dec.get("ai_suggestions") if isinstance(resp_dec.get("ai_suggestions"), dict) else None,
            server_info=snap.get("server") or {},
            config=cfg,
        )
        ver_out["response_advice_verification"] = resp_adv_ver
        ver_out["integrity_audit"] = audit
        # Build final report inside Proof Checker so clicking Verification shows the full report
        final_rep_json, final_rep_md = build_final_report(
            scan_id=state["scan_id"],
            monitoring_evidence=snap,
            detection_result={
                "threat_detected": bool(state.get("detected_threats")),
                "severity": (findings_list[0].get("severity", "informational") if findings_list else "informational"),
                "risk_score": float(state.get("risk_score") or 0.0),
                "findings": findings_list,
                "category_states": [],
            },
            investigation_report=state.get("investigation_result"),
            response_result=state.get("response_decision"),
            verification_result=ver_out,
            integrity_audit=audit,
            approval_record=state.get("approval_record"),
            response_advice_verification=resp_adv_ver,
            errors=state.get("errors") or [],
        )
        ver_out["final_report"] = {
            "executive_summary": final_rep_json.get("executive_summary"),
            "response_verification": resp_adv_ver,
            "integrity_status": audit.get("status"),
            "markdown": final_rep_md,
        }
        inc_id_art = state.get("incident_id")
        if inc_id_art and top_f:
            try:
                from app.orchestration.loop import loop_manager
                loop_manager.store.save_incident_artifacts(
                    incident_id=str(inc_id_art),
                    server_id=state["server_id"],
                    rule_id=top_f.get("rule_id"),
                    severity=top_f.get("severity"),
                    risk_score=top_f.get("risk_score"),
                    source_ip=top_f.get("source_ip"),
                    cycle_id=state["scan_id"],
                    investigation=inv_rep if inv_rep else None,
                    script_plan=inv_rep.get("script_plan") if isinstance(inv_rep.get("script_plan"), list) else None,
                    lint_report=inv_rep.get("script_lint") if isinstance(inv_rep.get("script_lint"), dict) else None,
                    script_text=str(inv_rep.get("suggested_bash_script") or ""),
                    response_advice=resp_dec.get("ai_suggestions") if isinstance(resp_dec.get("ai_suggestions"), dict) else None,
                    verification=ver_out,
                    integrity_audit=audit,
                    report_json=final_rep_json,
                    report_md=final_rep_md,
                    agent_states={k: str(v).lower() for k, v in statuses.items()},
                )
            except Exception:
                logger.exception("Failed persisting scan artifacts for incident_id=%s", inc_id_art)
        step_note = (
            f"Action: {ver_out.get('detailed_status', 'NOT_APPLICABLE')} | "
            f"AI Advice: {resp_adv_ver.get('status')} | "
            f"Integrity: {audit.get('status', 'UNKNOWN')}"
        )
        return {
            "verification_result": ver_out,
            "integrity_result": audit,
            "agent_statuses": {"verification": "COMPLETED"},
            "_step_note": step_note,
            "_run_output": ver_out,
        }

    # --- Final summary writer ---
    async def node_final_summary(state: ScanState) -> dict[str, Any]:
        completed_iso = _utcnow_iso()
        snap = state.get("telemetry_snapshot") or {}
        ver = state.get("verification_result") or {}
        audit = state.get("integrity_result") or {}
        app_status = str(state.get("approval_status") or "").upper()
        if state.get("cancel_requested"):
            final_status = "cancelled"
        elif app_status == "EXPIRED":
            final_status = "expired"
        elif state.get("upstream_failed") and not state.get("detected_threats"):
            final_status = "failed"
        else:
            final_status = "completed"

        report_json, _ = build_final_report(
            scan_id=state["scan_id"],
            monitoring_evidence=snap,
            detection_result={
                "threat_detected": bool(state.get("detected_threats")),
                "severity": (state.get("detection_findings") or [{}])[0].get("severity", "informational") if state.get("detection_findings") else "informational",
                "risk_score": float(state.get("risk_score") or 0.0),
                "findings": state.get("detection_findings") or [],
                "category_states": [],
            },
            investigation_report=state.get("investigation_result"),
            response_result=state.get("response_decision"),
            verification_result=ver,
            integrity_audit=audit,
            approval_record=state.get("approval_record"),
            response_advice_verification=ver.get("response_advice_verification") if isinstance(ver, dict) else None,
            errors=state.get("errors") or [],
        )
        summary = {
            "scan_id": state["scan_id"],
            "status": final_status,
            "scan_started_at": state.get("scan_started_at"),
            "scan_completed_at": completed_iso,
            "waiting_seconds": round(float(state.get("waiting_seconds") or 0.0), 3),
            "threat_detected": bool(state.get("detected_threats")),
            "risk_score": float(state.get("risk_score") or 0.0),
            "verification_status": ver.get("detailed_status", "NOT_APPLICABLE"),
            "integrity_status": audit.get("status", "UNKNOWN"),
            "agent_statuses": dict(state.get("agent_statuses") or {}),
            "errors": list(state.get("errors") or []),
            "executive_summary": report_json.get("executive_summary"),
        }
        updated_state: ScanState = {**state, "scan_completed_at": completed_iso, "final_scan_summary": summary}
        await _persist_compact_progress(
            state["scan_id"],
            final_status,
            updated_state,
            extra_results=_extract_existing_results_from_state(updated_state),
            force_ws=True,
        )
        return {"scan_completed_at": completed_iso, "final_scan_summary": summary}

    # --- Wire StateGraph edges ---
    graph = StateGraph(ScanState)
    graph.add_node("watchtower", _build_node_wrapper("watchtower", cfg.detection_timeout_seconds, _watchtower_work))
    graph.add_node("lookout", _build_node_wrapper("lookout", cfg.detection_timeout_seconds, _lookout_work))
    graph.add_node("detective", _build_node_wrapper("detective", cfg.groq_timeout_seconds * 3, _detective_work))
    graph.add_node("bouncer", _build_node_wrapper("bouncer", cfg.response_timeout_seconds, _bouncer_work))
    graph.add_node("wait_for_approval", node_wait_for_approval)
    graph.add_node("execute_action", node_execute_action)
    graph.add_node("await_vm_result", node_await_vm_result)
    graph.add_node("proof_checker", _build_node_wrapper("proof_checker", cfg.verification_timeout_seconds, _proof_checker_work))
    graph.add_node("final_summary", node_final_summary)

    graph.add_edge(START, "watchtower")
    graph.add_edge("watchtower", "lookout")
    graph.add_conditional_edges(
        "lookout",
        lambda s: "detective" if s.get("_next_after_lookout") == "findings" and not s.get("upstream_failed") else "proof_checker",
        {"detective": "detective", "proof_checker": "proof_checker"},
    )
    graph.add_edge("detective", "bouncer")
    graph.add_conditional_edges(
        "bouncer",
        lambda s: "wait_for_approval" if s.get("_next_after_bouncer") == "needs_approval" else "proof_checker",
        {"wait_for_approval": "wait_for_approval", "proof_checker": "proof_checker"},
    )
    graph.add_conditional_edges(
        "wait_for_approval",
        lambda s: "execute_action" if s.get("_next_after_approval") == "approved" else "proof_checker",
        {"execute_action": "execute_action", "proof_checker": "proof_checker"},
    )
    graph.add_edge("execute_action", "await_vm_result")
    graph.add_edge("await_vm_result", "proof_checker")
    graph.add_edge("proof_checker", "final_summary")
    graph.add_edge("final_summary", END)
    return graph.compile(checkpointer=cp)


# --- Runtime entry points ---

async def run_scan(
    scan_id: str,
    *,
    config: AgentConfig | None = None,
    checkpointer: AsyncSqliteCheckpointer | None = None,
    llm_callable: Any | None = None,
) -> dict[str, Any]:
    if await scan_is_cancelled(scan_id):
        return {"cancelled": True}
    async with SessionLocal() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            return {"error": "scan_not_found"}
        server_id = scan.server_id
        window_minutes = int(scan.window_minutes)

    started_iso = _utcnow_iso()
    initial_state = build_initial_scan_state(scan_id, server_id, window_minutes, started_iso)
    graph = build_scan_graph(config=config, checkpointer=checkpointer, llm_callable=llm_callable)
    thread_cfg = {"configurable": {"thread_id": scan_id}}
    return await graph.ainvoke(initial_state, config=thread_cfg)


async def resume_scan(
    scan_id: str,
    payload: dict[str, Any],
    *,
    config: AgentConfig | None = None,
    checkpointer: AsyncSqliteCheckpointer | None = None,
    llm_callable: Any | None = None,
) -> dict[str, Any]:
    """Idempotently resume a paused LangGraph scan waiting at ``interrupt()``."""
    cp = _active_checkpointer(checkpointer)
    graph = build_scan_graph(config=config, checkpointer=cp, llm_callable=llm_callable)
    thread_cfg = {"configurable": {"thread_id": scan_id}}
    try:
        snapshot = await graph.aget_state(thread_cfg)
        if snapshot is None or not snapshot.next:
            logger.warning("resume_scan conflict: scan=%s is not waiting at an interrupt", scan_id)
            return {"resumed": False, "conflict": True, "reason": "Scan is not waiting for resume"}
        result = await graph.ainvoke(Command(resume=payload), config=thread_cfg)
        return {"resumed": True, "conflict": False, "result": result}
    except Exception as exc:
        logger.exception("resume_scan failed for scan=%s payload_keys=%s", scan_id, list(payload.keys()))
        try:
            async with SessionLocal() as session:
                scan = await session.get(Scan, scan_id)
                if scan is not None:
                    prog = dict(scan.progress or {})
                    prog["resume_attempted"] = True
                    prog["resumed"] = False
                    prog["resume_error"] = str(exc)
                    scan.progress = prog
                    scan.updated_at = _utcnow()
                    await session.commit()
        except Exception:
            logger.exception("Failed persisting resume_error for scan=%s", scan_id)
        raise


async def resume_scan_after_approval(scan_id: str, action_id: str | None = None) -> dict[str, Any]:
    """Compatibility wrapper forwarding post-approval/verification resume into ``resume_scan``."""
    return await resume_scan(scan_id, {"action_id": action_id, "utc_time": _utcnow_iso()})


async def recover_interrupted_scans() -> list[str]:
    """On startup: leave waiting_for_approval scans resumable; mark mid-node scans interrupted."""
    interrupted_ids: list[str] = []
    async with SessionLocal() as session:
        rows = (await session.execute(
            select(Scan).where(Scan.status == "running")
        )).scalars().all()
        for scan in rows:
            scan.status = "interrupted"
            prog = dict(scan.progress or {})
            prog["interrupted_reason"] = "Backend restarted while scan was mid-node; not silently re-run to avoid duplicate actions."
            scan.progress = prog
            scan.updated_at = _utcnow()
            interrupted_ids.append(scan.id)
        if interrupted_ids:
            await session.commit()
    if interrupted_ids:
        logger.warning("Marked %d mid-node scan(s) as interrupted on startup: %s", len(interrupted_ids), interrupted_ids)
    return interrupted_ids
