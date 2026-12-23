"""Pipeline Integrity Audit (IC1–IC10).

Runs inside the Verification stage at the end of EVERY scan — even when no
threat was detected. Missing telemetry checks return ``None`` and are never
counted as healthy.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from app.agents.scoring import compute_integrity_result
from app.agents.settings import AgentConfig, load_agent_config


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo is not None else dt
    except ValueError:
        return None


def _check_entry(check_id: str, title: str, result: bool | None, evidence: str, critical: bool = False) -> dict[str, Any]:
    return {
        "check_id": check_id,
        "title": title,
        "result": result,
        "status": "PASS" if result is True else "FAIL" if result is False else "UNKNOWN",
        "critical": critical,
        "evidence": evidence,
    }


def run_integrity_audit(
    *,
    agents: Sequence[Mapping[str, Any]],
    server_id: str,
    monitoring_evidence: Mapping[str, Any] | None = None,
    findings: Sequence[Mapping[str, Any]] = (),
    investigation_report: Mapping[str, Any] | None = None,
    response_actions: Sequence[Mapping[str, Any]] = (),
    prometheus_reachable: bool | None = None,
    cancelled: bool = False,
    config: AgentConfig | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    cfg = config or load_agent_config()
    now = now_utc or datetime.utcnow()
    agent_map = {str(a.get("name")): dict(a) for a in agents}
    monitoring = dict(monitoring_evidence or {})
    server_info = dict(monitoring.get("server") or {})
    events = list(monitoring.get("events") or [])
    metrics_summary = dict(monitoring.get("metrics_summary") or {})

    checks: dict[str, bool | None] = {}
    details: list[dict[str, Any]] = []

    # IC1 (CRITICAL): Expected stage records exist, timestamps in order, valid skip reasons
    ic1_problems: list[str] = []
    expected_stages = ("detection", "investigation", "response", "verification")
    if "monitor" in agent_map:
        expected_stages = ("monitor",) + expected_stages
    for name in expected_stages:
        rec = agent_map.get(name)
        if rec is None:
            ic1_problems.append(f"Missing stage record: {name}")
            continue
        if str(rec.get("state") or "") == "skipped" and not (rec.get("skip_reason") or rec.get("current_step")):
            ic1_problems.append(f"Skipped stage '{name}' missing skip reason")
        started, ended = _parse_iso(rec.get("started_at")), _parse_iso(rec.get("ended_at"))
        if started and ended and ended < started:
            ic1_problems.append(f"Stage '{name}' ended before it started")
    ic1 = (not ic1_problems) if not cancelled else False
    checks["IC1"] = ic1
    details.append(_check_entry("IC1", "Stage execution order & records", ic1, "Scan was cancelled before all stages completed." if cancelled else ("All expected stages recorded in order with valid skip reasons." if ic1 else "; ".join(ic1_problems)), critical=True))

    # IC2: No stage exceeded its timeout or is stuck running
    timeout_map = {
        "detection": cfg.detection_timeout_seconds,
        "investigation": cfg.groq_timeout_seconds * (cfg.investigation_max_retries + 2),
        "response": cfg.response_timeout_seconds,
        "verification": cfg.verification_timeout_seconds,
    }
    ic2_problems: list[str] = []
    for name in ("detection", "investigation", "response"):
        rec = agent_map.get(name) or {}
        if str(rec.get("state") or "") == "running":
            ic2_problems.append(f"Stage '{name}' is still running")
        started, ended = _parse_iso(rec.get("started_at")), _parse_iso(rec.get("ended_at"))
        if started and ended:
            elapsed = (ended - started).total_seconds()
            if elapsed > timeout_map.get(name, 60.0):
                ic2_problems.append(f"Stage '{name}' exceeded timeout ({elapsed:.1f}s > {timeout_map.get(name, 60.0):.1f}s)")
    ic2 = not ic2_problems
    checks["IC2"] = ic2
    details.append(_check_entry("IC2", "Stage timeouts & stuck-running check", ic2, "No timeouts or stuck stages." if ic2 else "; ".join(ic2_problems)))

    # IC3 (CRITICAL): Metric samples & heartbeat continuity
    gaps = list(metrics_summary.get("gaps") or [])
    hb_age = server_info.get("heartbeat_age_seconds")
    hb_limit = max(cfg.expected_heartbeat_interval_seconds * cfg.metric_gap_multiplier, cfg.heartbeat_silence_seconds)
    if not metrics_summary and hb_age is None:
        ic3, ic3_ev = None, "No stored metric summary or heartbeat timestamp available."
    elif gaps or (isinstance(hb_age, (int, float)) and hb_age > hb_limit):
        ic3 = False
        parts = []
        if gaps:
            parts.append(f"{len(gaps)} metric gap(s) > {cfg.metric_gap_multiplier}x normal interval")
        if isinstance(hb_age, (int, float)) and hb_age > hb_limit:
            parts.append(f"heartbeat age {hb_age:.1f}s exceeds silence threshold")
        ic3_ev = "; ".join(parts)
    else:
        ic3, ic3_ev = True, "Metric spacing and heartbeat age within normal thresholds."
    checks["IC3"] = ic3
    details.append(_check_entry("IC3", "Metric & heartbeat continuity", ic3, ic3_ev, critical=True))

    # IC4 (CRITICAL): Agent connection & lane continuity
    lane_status = monitoring.get("lane_status") if isinstance(monitoring.get("lane_status"), dict) else {}
    lane_errors = [f"{ln}={info.get('status')}" for ln, info in lane_status.items() if isinstance(info, dict) and info.get("status") == "error"]
    if hb_age is None:
        ic4, ic4_ev = None, "Heartbeat history unavailable; cannot verify continuous connection."
    elif isinstance(hb_age, (int, float)) and hb_age > cfg.heartbeat_silence_seconds:
        ic4, ic4_ev = False, f"Agent heartbeat stale/disconnected ({hb_age:.1f}s since last heartbeat)."
    elif gaps:
        ic4, ic4_ev = False, f"Suspected connection interruption during window ({len(gaps)} telemetry gap(s))."
    elif lane_errors:
        ic4, ic4_ev = False, f"Collector lane error(s): {', '.join(lane_errors)}."
    else:
        ic4, ic4_ev = True, f"Agent heartbeat recent ({hb_age:.1f}s ago) with no telemetry gaps or lane errors."
    checks["IC4"] = ic4
    details.append(_check_entry("IC4", "Agent connection & lane continuity", ic4, ic4_ev, critical=True))

    # IC5 (CRITICAL): Event stream completeness (duplicates, server IDs, seq gaps, queue depth)
    seq_gaps = list(monitoring.get("seq_gaps") or [])
    queue_depth = monitoring.get("queue_depth")
    if not events:
        ic5, ic5_ev = None, "No events in window; event stream completeness checks unavailable."
    else:
        seen_ids: set[str] = set()
        dup_count = missing_server = future_count = 0
        for ev in events:
            eid = str(ev.get("event_id") or "")
            if eid in seen_ids:
                dup_count += 1
            seen_ids.add(eid)
            if not ev.get("server_id"):
                missing_server += 1
            ts = _parse_iso(ev.get("timestamp"))
            if ts and (ts - now).total_seconds() > cfg.clock_skew_max_seconds:
                future_count += 1
        queue_stuck = isinstance(queue_depth, int) and queue_depth > 0
        if dup_count or missing_server or future_count or seq_gaps or queue_stuck:
            ic5, ic5_ev = False, f"Anomalies: duplicates={dup_count}, missing_server_id={missing_server}, future_timestamps={future_count}, seq_gaps={len(seq_gaps)}, queue_depth={queue_depth}."
        else:
            ic5, ic5_ev = True, f"Checked {len(events)} event(s): no duplicates, missing server IDs, future timestamps, or sequence gaps."
    checks["IC5"] = ic5
    details.append(_check_entry("IC5", "Event stream completeness", ic5, ic5_ev, critical=True))

    # IC6 (CRITICAL): Audit-loss counters
    audit_lost_delta = monitoring.get("audit_lost_delta")
    audit_lost = monitoring.get("audit_lost")
    if isinstance(audit_lost_delta, int):
        ic6 = audit_lost_delta == 0
        ic6_ev = "No audit events lost in window." if ic6 else f"auditctl lost counter increased by {audit_lost_delta}."
    elif isinstance(audit_lost, int):
        ic6 = audit_lost == 0
        ic6_ev = "auditctl lost count is 0." if ic6 else f"auditctl reports {audit_lost} lost event(s)."
    else:
        ic6, ic6_ev = None, "Audit-loss counter not reported by host collector."
    checks["IC6"] = ic6
    details.append(_check_entry("IC6", "Audit-loss counters", ic6, ic6_ev, critical=True))

    # IC7: Optional Prometheus reachability
    if not cfg.prometheus_url:
        ic7, ic7_ev = None, "PROMETHEUS_URL not configured."
    else:
        ic7 = prometheus_reachable
        ic7_ev = "Prometheus reachable." if prometheus_reachable is True else "Prometheus unreachable." if prometheus_reachable is False else "Prometheus reachability not checked."
    checks["IC7"] = ic7
    details.append(_check_entry("IC7", "Optional Prometheus health", ic7, ic7_ev))

    # IC8: Clock sanity
    latest_ts: datetime | None = None
    for ev in events:
        ts = _parse_iso(ev.get("timestamp"))
        if ts and (latest_ts is None or ts > latest_ts):
            latest_ts = ts
    hb_dt = _parse_iso(server_info.get("last_heartbeat"))
    if hb_dt and (latest_ts is None or hb_dt > latest_ts):
        latest_ts = hb_dt
    if latest_ts is None:
        ic8, ic8_ev = None, "No event or heartbeat timestamps available to verify clock skew."
    else:
        skew = (latest_ts - now).total_seconds()
        ic8 = skew <= cfg.clock_skew_max_seconds
        ic8_ev = f"Clock delta within acceptable range ({skew:.1f}s vs backend UTC)." if ic8 else f"Latest telemetry timestamp is {skew:.1f}s ahead of backend clock."
    checks["IC8"] = ic8
    details.append(_check_entry("IC8", "Clock sanity", ic8, ic8_ev))

    # IC9: LLM call validity & tool budget compliance
    inv_rec = agent_map.get("investigation") or {}
    inv_state = str(inv_rec.get("state") or "")
    if inv_state == "skipped":
        ok_skip = bool(inv_rec.get("skip_reason") or inv_rec.get("current_step"))
        ic9, ic9_ev = ok_skip, f"Investigation legitimately skipped: {inv_rec.get('skip_reason') or inv_rec.get('current_step')}." if ok_skip else "Investigation skipped without a recorded reason."
    elif inv_state == "completed":
        rep = investigation_report or inv_rec.get("result") or {}
        tool_calls = int(rep.get("tool_calls_used") or 0) if isinstance(rep, dict) else 0
        required_keys = {"summary", "timeline", "evidence_event_ids", "attack_type", "severity", "confidence", "recommendation"}
        has_schema = isinstance(rep, dict) and required_keys.issubset(rep.keys())
        ic9 = has_schema and tool_calls <= cfg.investigation_max_tool_calls
        ic9_ev = f"Valid JSON report within tool budget ({tool_calls}/{cfg.investigation_max_tool_calls})." if ic9 else f"Report invalid or over budget (has_schema={has_schema}, tool_calls={tool_calls})."
    elif inv_state == "failed":
        ic9, ic9_ev = False, f"Investigation failed: {inv_rec.get('error') or 'unknown error'}."
    else:
        ic9, ic9_ev = None, f"Investigation state '{inv_state}' not finalized."
    checks["IC9"] = ic9
    details.append(_check_entry("IC9", "LLM output & tool-budget validity", ic9, ic9_ev))

    # IC10: Evidence ID ownership & duplicate action check
    known_ids = {str(ev.get("event_id")): str(ev.get("server_id") or "") for ev in events}
    ic10_problems: list[str] = []
    if events:
        cited_ids: set[str] = set()
        for f in findings:
            cited_ids.update(str(eid) for eid in (f.get("evidence_event_ids") or []))
        if isinstance(investigation_report, dict):
            cited_ids.update(str(eid) for eid in (investigation_report.get("evidence_event_ids") or []))
        for eid in cited_ids:
            owner = known_ids.get(eid)
            if owner is None:
                ic10_problems.append(f"Cited event_id not found in window: {eid}")
            elif owner != server_id:
                ic10_problems.append(f"Cited event_id belongs to another server: {eid}")
    seen_action_keys: set[str] = set()
    for act in response_actions:
        key = str(act.get("idempotency_key") or f"{act.get('incident_id')}:{act.get('action')}:{act.get('target_ip')}")
        if key in seen_action_keys:
            ic10_problems.append(f"Duplicate response action detected for key {key}")
        seen_action_keys.add(key)
    if not events and not findings and not response_actions:
        ic10, ic10_ev = None, "No findings, events, or actions to cross-check."
    else:
        ic10 = not ic10_problems
        ic10_ev = "All cited evidence IDs belong to this server and no duplicate actions exist." if ic10 else "; ".join(ic10_problems)
    checks["IC10"] = ic10
    details.append(_check_entry("IC10", "Evidence integrity & duplicate-action guard", ic10, ic10_ev))

    score, status, passed, performed, skipped_ids = compute_integrity_result(
        checks, critical_check_ids=("IC1", "IC3", "IC4", "IC5", "IC6")
    )
    return {
        "status": status,
        "score": score,
        "passed": passed,
        "performed": performed,
        "unknown_checks": skipped_ids,
        "checks": details,
        "audited_at_utc": now.isoformat() + "Z",
    }
