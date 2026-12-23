"""Agent 1: Monitor stage (The Watchtower).

Reads stored telemetry for a single server and time window without calling any
LLM. Summarises event counts by type, metric statistics, metric/heartbeat gaps,
and explicitly lists absent telemetry sources so later agents report
``INSUFFICIENT TELEMETRY`` honestly. Recorded inside Detection's input metadata.
"""

from __future__ import annotations

import statistics
from datetime import datetime, timedelta
from typing import Any, Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.registry import list_missing_telemetry
from app.agents.scoring import compute_median_mad
from app.agents.settings import AgentConfig, load_agent_config
from app.db.models import SecurityEvent, Server, ServerMetric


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


def estimate_normal_interval(timestamps: Sequence[datetime], fallback_seconds: float) -> float:
    if len(timestamps) < 3:
        return fallback_seconds
    ordered = sorted(timestamps)
    deltas = [(curr - prev).total_seconds() for prev, curr in zip(ordered, ordered[1:]) if (curr - prev).total_seconds() > 0]
    return max(1.0, float(statistics.median(deltas))) if deltas else fallback_seconds


def serialize_event(event: SecurityEvent) -> dict[str, Any]:
    return {
        "event_id": event.event_id,
        "server_id": event.server_id,
        "type": event.type,
        "timestamp": event.timestamp.isoformat() + "Z",
        "timestamp_dt": event.timestamp,
        "source_ip": event.source_ip,
        "username": event.username,
        "audit_event_id": event.audit_event_id,
        "fields": event.fields if isinstance(event.fields, dict) else {},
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


async def load_monitoring_evidence(
    session: AsyncSession,
    server_id: str,
    window_minutes: int,
    config: AgentConfig | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    cfg = config or load_agent_config()
    now = now_utc or datetime.utcnow()
    cutoff = now - timedelta(minutes=int(window_minutes))

    server = await session.get(Server, server_id)
    if server is None:
        raise ValueError(f"Server not found: {server_id}")

    event_rows = (await session.execute(
        select(SecurityEvent)
        .where(SecurityEvent.server_id == server_id, SecurityEvent.timestamp >= cutoff)
        .order_by(SecurityEvent.timestamp.asc())
        .limit(500)
    )).scalars().all()
    metric_rows = (await session.execute(
        select(ServerMetric)
        .where(ServerMetric.server_id == server_id, ServerMetric.timestamp >= cutoff)
        .order_by(ServerMetric.timestamp.asc())
        .limit(500)
    )).scalars().all()
    baseline_rows = (await session.execute(
        select(ServerMetric)
        .where(ServerMetric.server_id == server_id, ServerMetric.timestamp < cutoff)
        .order_by(ServerMetric.timestamp.desc())
        .limit(200)
    )).scalars().all()

    events = [serialize_event(row) for row in event_rows]
    metrics = [serialize_metric(row) for row in metric_rows]
    baseline_metrics = [serialize_metric(row) for row in reversed(baseline_rows)]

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
            "start_utc": cutoff.isoformat() + "Z",
            "end_utc": now.isoformat() + "Z",
        },
        "event_counts_by_type": event_counts,
        "present_telemetry_types": sorted(present_types),
        "absent_telemetry": list_missing_telemetry(present_types),
        "metrics_summary": metrics_summary,
        "heartbeat_silence_detected": heartbeat_age is None or heartbeat_age > cfg.heartbeat_silence_seconds,
        "events": events,
        "metrics": metrics,
        "baseline_metrics": baseline_metrics,
        "loaded_at_utc": now.isoformat() + "Z",
        "llm_used": False,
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
        "heartbeat_silence_detected": evidence.get("heartbeat_silence_detected", False),
        "loaded_at_utc": evidence.get("loaded_at_utc"),
        "llm_used": False,
    }
