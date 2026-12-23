"""Agent 1: Monitor stage (The Watchtower).

Reads stored telemetry for a single server and time window (or incremental
cursor for the real-time loop) without calling any LLM. Summarises event
counts by type and lane (Network / tshark vs System logs), detects sequence
gaps, computes collector/lane health and redacted tails, and explicitly lists
absent telemetry sources so later agents report ``INSUFFICIENT TELEMETRY``
honestly.
"""

from __future__ import annotations

import statistics
from datetime import datetime, timedelta
from typing import Any, Mapping, Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.registry import list_missing_telemetry
from app.agents.scoring import compute_median_mad
from app.agents.settings import AgentConfig, load_agent_config
from app.agents.tools import redact_text
from app.db.models import SecurityEvent, Server, ServerMetric


NETWORK_EVENT_TYPES = frozenset({
    "flow_summary",
    "network_flow_summary",
    "dns_query",
    "network_dns_query",
    "dns_response",
    "syn_scan_indicator",
    "network_port_scan_indicator",
    "net_connection",
    "outbound_connection",
    "netflow",
    "firewall_drop",
    "port_scan_probe",
    "proxy_connection",
    "tunnel_detected",
    "network_counters",
})

SYSTEM_EVENT_TYPES = frozenset({
    "ssh_auth_failure",
    "ssh_invalid_user",
    "ssh_auth_success",
    "sudo_event",
    "su_event",
    "process_snapshot",
    "process_exec",
    "listening_port_added",
    "listening_port_removed",
    "listening_port_opened",
    "port_snapshot",
    "ufw_block",
    "journal_event",
    "syslog_event",
    "service_state_change",
})


def classify_event_lane(event: Mapping[str, Any]) -> str:
    """Return ``network`` or ``system`` for an event record."""
    fields = event.get("fields") if isinstance(event.get("fields"), dict) else {}
    src_type = str(fields.get("source_type") or event.get("source_type") or "").strip().lower()
    if src_type in {"network", "system"}:
        return src_type
    ev_type = str(event.get("type") or "").strip().lower()
    if ev_type in NETWORK_EVENT_TYPES or ev_type.startswith(("dns_", "flow_", "net_", "network_", "tshark_")):
        return "network"
    return "system"


def _metric_stats(values: Sequence[float | None]) -> dict[str, Any]:
    clean = sorted(float(v) for v in values if v is not None)
    if not clean:
        return {"count": 0, "min": None, "max": None, "mean": None, "p95": None, "median": None, "mad": None}
    p95_idx = min(len(clean) - 1, int(round(0.95 * (len(clean) - 1))))
    mm = compute_median_mad(clean)
    return {
        "count": len(clean),
        "min": round(clean[0], 2),
        "max": round(clean[-1], 2),
        "mean": round(statistics.fmean(clean), 2),
        "p95": round(clean[p95_idx], 2),
        "median": round(mm[0], 2) if mm else None,
        "mad": round(mm[1], 2) if mm else None,
    }


def detect_timestamp_gaps(
    timestamps: Sequence[datetime],
    expected_interval_seconds: float,
    multiplier: float = 3.0,
) -> list[dict[str, Any]]:
    if len(timestamps) < 2:
        return []
    ordered = sorted(timestamps)
    threshold = max(expected_interval_seconds * multiplier, 1.0)
    gaps: list[dict[str, Any]] = []
    for prev, curr in zip(ordered, ordered[1:]):
        delta = (curr - prev).total_seconds()
        if delta > threshold:
            gaps.append({
                "from_utc": prev.isoformat() + "Z",
                "to_utc": curr.isoformat() + "Z",
                "gap_seconds": round(delta, 2),
                "threshold_seconds": round(threshold, 2),
            })
    return gaps


def detect_sequence_gaps(events: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Detect missing per-agent monotonic ``seq`` numbers when present."""
    by_agent: dict[str, list[int]] = {}
    for ev in events:
        fields = ev.get("fields") if isinstance(ev.get("fields"), dict) else {}
        meta = fields.get("collection_metadata") if isinstance(fields.get("collection_metadata"), dict) else {}
        seq_val = ev.get("seq")
        if seq_val is None:
            seq_val = fields.get("seq", meta.get("seq"))
        if not isinstance(seq_val, int) or isinstance(seq_val, bool):
            continue
        agent_key = str(ev.get("agent_id") or fields.get("agent_id") or "default")
        by_agent.setdefault(agent_key, []).append(seq_val)

    gaps: list[dict[str, Any]] = []
    for agent_key, seqs in by_agent.items():
        ordered = sorted(set(seqs))
        for prev, curr in zip(ordered, ordered[1:]):
            if curr > prev + 1:
                gaps.append({
                    "agent_id": agent_key,
                    "expected_seq": prev + 1,
                    "observed_seq": curr,
                    "missing_count": curr - prev - 1,
                })
    return gaps


def estimate_normal_interval(timestamps: Sequence[datetime], fallback_seconds: float) -> float:
    if len(timestamps) < 3:
        return fallback_seconds
    ordered = sorted(timestamps)
    deltas = [(curr - prev).total_seconds() for prev, curr in zip(ordered, ordered[1:]) if (curr - prev).total_seconds() > 0]
    return max(1.0, float(statistics.median(deltas))) if deltas else fallback_seconds


def serialize_event(event: SecurityEvent) -> dict[str, Any]:
    fields = event.fields if isinstance(event.fields, dict) else {}
    meta = fields.get("collection_metadata") if isinstance(fields.get("collection_metadata"), dict) else {}
    return {
        "event_id": event.event_id,
        "server_id": event.server_id,
        "type": event.type,
        "source_type": str(fields.get("source_type") or "") or None,
        "seq": fields.get("seq", meta.get("seq")),
        "timestamp": event.timestamp.isoformat() + "Z",
        "timestamp_dt": event.timestamp,
        "source_ip": event.source_ip,
        "username": event.username,
        "audit_event_id": event.audit_event_id,
        "fields": fields,
        "raw_message": event.raw_message or "",
    }


def serialize_metric(metric: ServerMetric) -> dict[str, Any]:
    network = metric.network if isinstance(metric.network, dict) else {}
    return {
        "id": metric.id,
        "server_id": metric.server_id,
        "timestamp": metric.timestamp.isoformat() + "Z",
        "timestamp_dt": metric.timestamp,
        "cpu": metric.cpu,
        "memory": metric.memory,
        "disk": metric.disk,
        "upload_bytes_per_second": network.get("upload_bytes_per_second"),
        "download_bytes_per_second": network.get("download_bytes_per_second"),
        "process_count": metric.process_count,
    }


def _redacted_tail(events: Sequence[Mapping[str, Any]], limit: int = 5) -> list[dict[str, Any]]:
    tail: list[dict[str, Any]] = []
    for ev in events[-limit:]:
        tail.append({
            "event_id": str(ev.get("event_id") or ""),
            "type": str(ev.get("type") or ""),
            "timestamp": str(ev.get("timestamp") or ""),
            "source_ip": redact_text(str(ev.get("source_ip") or ""), 64) if ev.get("source_ip") else None,
            "summary": redact_text(str(ev.get("raw_message") or ev.get("type") or ""), 140),
        })
    return tail


def build_lane_health(
    events: Sequence[Mapping[str, Any]],
    window_seconds: float,
    server_inventory: Mapping[str, Any] | None = None,
    heartbeat_age_seconds: float | None = None,
    cfg: AgentConfig | None = None,
) -> dict[str, dict[str, Any]]:
    """Summarise live health for the Network (tshark) and System logs lanes."""
    active_cfg = cfg or load_agent_config()
    inv = dict(server_inventory or {})
    reported_lanes = inv.get("lanes") if isinstance(inv.get("lanes"), dict) else {}
    window_s = max(1.0, float(window_seconds))

    network_events = [e for e in events if classify_event_lane(e) == "network"]
    system_events = [e for e in events if classify_event_lane(e) == "system"]

    def _lane_entry(name: str, lane_events: list[Mapping[str, Any]]) -> dict[str, Any]:
        reported = reported_lanes.get(name) if isinstance(reported_lanes.get(name), dict) else {}
        capture_dropped = reported.get("capture_dropped")
        queue_depth = reported.get("queue_depth")
        audit_lost = reported.get("audit_lost")
        audit_backlog = reported.get("audit_backlog")
        last_error = reported.get("last_error")
        reported_status = str(reported.get("status") or "").strip().lower()

        if heartbeat_age_seconds is None or heartbeat_age_seconds > active_cfg.heartbeat_silence_seconds:
            status = "unavailable"
            reason = f"Heartbeat stale or missing ({heartbeat_age_seconds if heartbeat_age_seconds is not None else 'never'})"
        elif reported_status in {"available", "limited", "unavailable", "error"}:
            status = reported_status
            reason = str(reported.get("reason") or last_error or "")
        elif lane_events:
            status = "available"
            reason = ""
        elif name == "network":
            status = "unavailable"
            reason = "No network (tshark) events received in window."
        else:
            status = "limited"
            reason = "No system events observed in this window."

        last_ev_ts = lane_events[-1].get("timestamp") if lane_events else reported.get("last_event_time")
        return {
            "lane": name,
            "status": status,
            "reason": reason,
            "events_count": len(lane_events),
            "events_per_second": round(len(lane_events) / window_s, 3),
            "last_event_time": last_ev_ts,
            "capture_dropped": capture_dropped,
            "queue_depth": queue_depth,
            "audit_lost": audit_lost,
            "audit_backlog": audit_backlog,
            "last_error": last_error,
            "redacted_tail": _redacted_tail(lane_events, limit=5),
        }

    return {
        "network": _lane_entry("network", network_events),
        "system": _lane_entry("system", system_events),
    }


def _build_evidence_payload(
    *,
    server: Server,
    events: list[dict[str, Any]],
    metrics: list[dict[str, Any]],
    baseline_metrics: list[dict[str, Any]],
    cutoff: datetime,
    now: datetime,
    window_minutes: int,
    cfg: AgentConfig,
) -> dict[str, Any]:
    event_counts: dict[str, int] = {}
    for ev in events:
        event_counts[ev["type"]] = event_counts.get(ev["type"], 0) + 1

    present_types = set(event_counts.keys())
    if metrics:
        present_types.add("server_metrics")
    heartbeat_age = (now - server.last_heartbeat).total_seconds() if server.last_heartbeat is not None else None
    if heartbeat_age is not None and heartbeat_age <= cfg.heartbeat_silence_seconds:
        present_types.add("heartbeat")

    normal_interval = estimate_normal_interval(
        [m["timestamp_dt"] for m in (baseline_metrics[-30:] + metrics)],
        cfg.expected_metric_interval_seconds,
    )
    metric_gaps = detect_timestamp_gaps([m["timestamp_dt"] for m in metrics], normal_interval, cfg.metric_gap_multiplier)
    seq_gaps = detect_sequence_gaps(events)
    window_seconds = max(1.0, (now - cutoff).total_seconds())
    lane_status = build_lane_health(
        events,
        window_seconds,
        server_inventory=server.inventory if isinstance(server.inventory, dict) else {},
        heartbeat_age_seconds=heartbeat_age,
        cfg=cfg,
    )

    degraded_reasons: list[str] = []
    if heartbeat_age is None or heartbeat_age > cfg.heartbeat_silence_seconds:
        degraded_reasons.append(f"Heartbeat stale ({heartbeat_age:.1f}s)" if heartbeat_age is not None else "No heartbeat received")
    if metric_gaps:
        degraded_reasons.append(f"{len(metric_gaps)} metric gap(s) detected")
    if seq_gaps:
        degraded_reasons.append(f"{len(seq_gaps)} event sequence gap(s) detected")
    for lane_name, info in lane_status.items():
        if info.get("status") in {"error", "limited"}:
            degraded_reasons.append(f"Lane '{lane_name}' status is {info['status']}: {info.get('reason') or 'see collector health'}")
    monitoring_degraded = bool(degraded_reasons)

    inv = server.inventory if isinstance(server.inventory, dict) else {}
    reported_queue_depth = max(
        [int(info["queue_depth"]) for info in lane_status.values() if isinstance(info.get("queue_depth"), int)],
        default=None,
    )
    audit_lost = lane_status["system"].get("audit_lost")

    metrics_summary = {
        "sample_count": len(metrics),
        "baseline_sample_count": len(baseline_metrics),
        "normal_interval_seconds": round(normal_interval, 2),
        "cpu": _metric_stats([m["cpu"] for m in metrics]),
        "memory": _metric_stats([m["memory"] for m in metrics]),
        "disk": _metric_stats([m["disk"] for m in metrics]),
        "network_download": _metric_stats([m["download_bytes_per_second"] for m in metrics]),
        "network_upload": _metric_stats([m["upload_bytes_per_second"] for m in metrics]),
        "process_count": _metric_stats([m["process_count"] for m in metrics]),
        "baseline_cpu": _metric_stats([m["cpu"] for m in baseline_metrics]),
        "baseline_memory": _metric_stats([m["memory"] for m in baseline_metrics]),
        "baseline_network_download": _metric_stats([m["download_bytes_per_second"] for m in baseline_metrics]),
        "gaps": metric_gaps,
    }

    return {
        "server": {
            "id": server.id,
            "agent_id": server.agent_id,
            "hostname": server.hostname,
            "ip": server.ip,
            "os": server.os,
            "kernel": server.kernel,
            "criticality": server.criticality,
            "agent_version": server.agent_version,
            "last_heartbeat": server.last_heartbeat.isoformat() + "Z" if server.last_heartbeat else None,
            "heartbeat_age_seconds": round(heartbeat_age, 2) if heartbeat_age is not None else None,
            "last_event": server.last_event.isoformat() + "Z" if server.last_event else None,
        },
        "window": {
            "minutes": int(window_minutes),
            "mode": "live" if int(window_minutes) == 0 else "window",
            "start_utc": cutoff.isoformat() + "Z",
            "end_utc": now.isoformat() + "Z",
        },
        "event_counts_by_type": event_counts,
        "present_telemetry_types": sorted(present_types),
        "absent_telemetry": list_missing_telemetry(present_types),
        "metrics_summary": metrics_summary,
        "heartbeat_silence_detected": heartbeat_age is None or heartbeat_age > cfg.heartbeat_silence_seconds,
        "lane_status": lane_status,
        "seq_gaps": seq_gaps,
        "queue_depth": reported_queue_depth,
        "audit_lost": audit_lost if isinstance(audit_lost, int) else None,
        "audit_lost_delta": inv.get("audit_lost_delta") if isinstance(inv.get("audit_lost_delta"), int) else None,
        "monitoring_degraded": monitoring_degraded,
        "degraded_reasons": degraded_reasons,
        "prometheus_configured": bool(cfg.prometheus_url),
        "events": events,
        "metrics": metrics,
        "baseline_metrics": baseline_metrics,
        "loaded_at_utc": now.isoformat() + "Z",
        "llm_used": False,
    }


async def load_monitoring_evidence(
    session: AsyncSession,
    server_id: str,
    window_minutes: int,
    config: AgentConfig | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    cfg = config or load_agent_config()
    now = now_utc or datetime.utcnow()
    live_mode = int(window_minutes) == 0
    cutoff = None if live_mode else (now - timedelta(minutes=int(window_minutes)))

    server = await session.get(Server, server_id)
    if server is None:
        raise ValueError(f"Server not found: {server_id}")

    ev_query = select(SecurityEvent).where(
        SecurityEvent.server_id == server_id,
        SecurityEvent.timestamp <= now,
    )
    met_query = select(ServerMetric).where(
        ServerMetric.server_id == server_id,
        ServerMetric.timestamp <= now,
    )
    if cutoff is not None:
        ev_query = ev_query.where(SecurityEvent.timestamp >= cutoff)
        met_query = met_query.where(ServerMetric.timestamp >= cutoff)

    event_rows = list(reversed((await session.execute(
        ev_query.order_by(SecurityEvent.timestamp.desc()).limit(500)
    )).scalars().all()))
    metric_rows = list(reversed((await session.execute(
        met_query.order_by(ServerMetric.timestamp.desc()).limit(500)
    )).scalars().all()))

    if cutoff is None:
        oldest_candidates = []
        if event_rows:
            oldest_candidates.append(event_rows[0].timestamp)
        if metric_rows:
            oldest_candidates.append(metric_rows[0].timestamp)
        cutoff = min(oldest_candidates) if oldest_candidates else (now - timedelta(seconds=60))

    baseline_rows = (await session.execute(
        select(ServerMetric)
        .where(ServerMetric.server_id == server_id, ServerMetric.timestamp < cutoff)
        .order_by(ServerMetric.timestamp.desc())
        .limit(200)
    )).scalars().all()

    return _build_evidence_payload(
        server=server,
        events=[serialize_event(row) for row in event_rows],
        metrics=[serialize_metric(row) for row in metric_rows],
        baseline_metrics=[serialize_metric(row) for row in reversed(baseline_rows)],
        cutoff=cutoff,
        now=now,
        window_minutes=window_minutes,
        cfg=cfg,
    )


async def load_incremental_batch(
    session: AsyncSession,
    server_id: str,
    *,
    last_cursor_utc: datetime | None = None,
    lookback_seconds: int = 120,
    config: AgentConfig | None = None,
    now_utc: datetime | None = None,
) -> tuple[dict[str, Any], datetime, int]:
    """Read new events since ``last_cursor_utc`` plus rule lookback for the live loop.

    Returns ``(evidence_payload, new_cursor_utc, strictly_new_event_count)``.
    """
    cfg = config or load_agent_config()
    now = now_utc or datetime.utcnow()
    base_cursor = last_cursor_utc or (now - timedelta(seconds=max(10, lookback_seconds)))
    query_start = min(base_cursor, now - timedelta(seconds=max(10, lookback_seconds)))

    server = await session.get(Server, server_id)
    if server is None:
        raise ValueError(f"Server not found: {server_id}")

    event_rows = (await session.execute(
        select(SecurityEvent)
        .where(SecurityEvent.server_id == server_id, SecurityEvent.timestamp >= query_start, SecurityEvent.timestamp <= now)
        .order_by(SecurityEvent.timestamp.asc())
        .limit(500)
    )).scalars().all()
    metric_rows = (await session.execute(
        select(ServerMetric)
        .where(ServerMetric.server_id == server_id, ServerMetric.timestamp >= query_start, ServerMetric.timestamp <= now)
        .order_by(ServerMetric.timestamp.asc())
        .limit(200)
    )).scalars().all()
    baseline_rows = (await session.execute(
        select(ServerMetric)
        .where(ServerMetric.server_id == server_id, ServerMetric.timestamp < query_start)
        .order_by(ServerMetric.timestamp.desc())
        .limit(200)
    )).scalars().all()

    events = [serialize_event(row) for row in event_rows]
    strictly_new = sum(1 for ev in events if ev["timestamp_dt"] > base_cursor) if last_cursor_utc else len(events)
    new_cursor = events[-1]["timestamp_dt"] if events else now
    if last_cursor_utc and new_cursor < last_cursor_utc:
        new_cursor = last_cursor_utc

    window_minutes = max(1, int(round((now - query_start).total_seconds() / 60.0)))
    evidence = _build_evidence_payload(
        server=server,
        events=events,
        metrics=[serialize_metric(row) for row in metric_rows],
        baseline_metrics=[serialize_metric(row) for row in reversed(baseline_rows)],
        cutoff=query_start,
        now=now,
        window_minutes=window_minutes,
        cfg=cfg,
    )
    evidence["strictly_new_event_count"] = strictly_new
    evidence["cursor_from_utc"] = base_cursor.isoformat() + "Z"
    evidence["cursor_to_utc"] = new_cursor.isoformat() + "Z"
    return evidence, new_cursor, strictly_new


def build_monitor_stats_payload(evidence: Mapping[str, Any]) -> dict[str, Any]:
    """Build the lightweight ``monitor.stats`` dashboard WebSocket payload."""
    server = evidence.get("server") or {}
    return {
        "server_id": server.get("id"),
        "hostname": server.get("hostname"),
        "monitoring_degraded": bool(evidence.get("monitoring_degraded")),
        "degraded_reasons": list(evidence.get("degraded_reasons") or []),
        "lanes": evidence.get("lane_status") or {},
        "seq_gaps_count": len(evidence.get("seq_gaps") or []),
        "queue_depth": evidence.get("queue_depth"),
        "audit_lost": evidence.get("audit_lost"),
        "present_telemetry_types": list(evidence.get("present_telemetry_types") or []),
        "prometheus_configured": bool(evidence.get("prometheus_configured")),
        "loaded_at_utc": evidence.get("loaded_at_utc"),
    }


def monitor_metadata_summary(evidence: dict[str, Any]) -> dict[str, Any]:
    return {
        "stage": "load_monitoring_evidence",
        "server": evidence.get("server", {}),
        "window": evidence.get("window", {}),
        "event_counts_by_type": evidence.get("event_counts_by_type", {}),
        "present_telemetry_types": evidence.get("present_telemetry_types", []),
        "absent_telemetry_count": len(evidence.get("absent_telemetry", [])),
        "metrics_sample_count": evidence.get("metrics_summary", {}).get("sample_count", 0),
        "baseline_sample_count": evidence.get("metrics_summary", {}).get("baseline_sample_count", 0),
        "metric_gaps_count": len(evidence.get("metrics_summary", {}).get("gaps", [])),
        "seq_gaps_count": len(evidence.get("seq_gaps", [])),
        "monitoring_degraded": bool(evidence.get("monitoring_degraded", False)),
        "degraded_reasons": list(evidence.get("degraded_reasons", [])),
        "heartbeat_silence_detected": evidence.get("heartbeat_silence_detected", False),
        "loaded_at_utc": evidence.get("loaded_at_utc"),
        "llm_used": False,
    }
