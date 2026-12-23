"""Optional Prometheus metrics exporter, incident correlator & Grafana integration.

Zero extra Python dependencies — emits standard Prometheus exposition text
(``text/plain; version=0.0.4``) directly from real database rows, queries
Prometheus HTTP API (``/api/v1/query`` and ``/api/v1/query_range``) for real
incident-window correlation, and posts non-blocking Grafana annotations.

If Prometheus or Grafana is disabled or unreachable, every helper degrades
honestly (returning ``unavailable`` / ``null`` / ``INSUFFICIENT_TELEMETRY``) and
never turns missing measurements into zero or breaks the five-agent loop.
"""

from __future__ import annotations

import logging
import os
import statistics
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlencode

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.settings import AgentConfig, load_agent_config
from app.db.models import AgentRun, Incident, ResponseAction, SecurityEvent, Server, ServerMetric

logger = logging.getLogger("sentinelx.observability")

GRAFANA_DASHBOARD_UID = "sentinelx-soc-main"
GRAFANA_DASHBOARD_SLUG = "sentinelx-soc-observability"


def metrics_endpoint_enabled(config: AgentConfig | None = None) -> bool:
    """Return True only when metrics export is explicitly enabled or PROMETHEUS_URL is set."""
    raw = os.getenv("ENABLE_METRICS", "").strip().lower()
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    cfg = config or load_agent_config()
    return bool(cfg.prometheus_url)


def _esc_label(value: Any) -> str:
    return str(value or "").replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _fmt_sample(name: str, value: float | int, labels: dict[str, str] | None = None) -> str:
    if not labels:
        return f"{name} {value}"
    encoded = ",".join(f'{k}="{_esc_label(v)}"' for k, v in sorted(labels.items()))
    return f"{name}{{{encoded}}} {value}"


def _to_utc_naive(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.utcnow()
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _iso_utc(dt: datetime) -> str:
    return _to_utc_naive(dt).isoformat() + "Z"


def _prom_escape(value: str) -> str:
    return str(value or "").replace("\\", "\\\\").replace('"', '\\"')


def build_grafana_incident_url(
    server_hostname: str | None,
    start_utc: datetime | None,
    end_utc: datetime | None,
    config: AgentConfig | None = None,
) -> str | None:
    """Build a direct Grafana dashboard deep link with host & incident time range."""
    cfg = config or load_agent_config()
    if not cfg.grafana_base_url:
        return None
    params: dict[str, str] = {"orgId": "1"}
    if server_hostname:
        params["var-host"] = str(server_hostname)
    if start_utc is not None:
        params["from"] = str(int(_to_utc_naive(start_utc).replace(tzinfo=timezone.utc).timestamp() * 1000))
    if end_utc is not None:
        params["to"] = str(int(_to_utc_naive(end_utc).replace(tzinfo=timezone.utc).timestamp() * 1000))
    base = cfg.grafana_base_url.rstrip("/")
    return f"{base}/d/{GRAFANA_DASHBOARD_UID}/{GRAFANA_DASHBOARD_SLUG}?{urlencode(params)}"


async def render_prometheus_metrics(session: AsyncSession) -> str:
    """Build real Prometheus exposition text from live SentinelX database tables."""
    now = datetime.utcnow()
    lines: list[str] = []

    servers = (await session.execute(select(Server))).scalars().all()
    online = sum(1 for s in servers if s.last_heartbeat and (now - s.last_heartbeat).total_seconds() <= 60)

    lines.extend([
        "# HELP sentinelx_servers_total Total registered monitored servers.",
        "# TYPE sentinelx_servers_total gauge",
        _fmt_sample("sentinelx_servers_total", len(servers)),
        "# HELP sentinelx_servers_online Monitored servers with heartbeat age <= 60s.",
        "# TYPE sentinelx_servers_online gauge",
        _fmt_sample("sentinelx_servers_online", online),
        "# HELP sentinelx_server_heartbeat_age_seconds Seconds since last agent heartbeat.",
        "# TYPE sentinelx_server_heartbeat_age_seconds gauge",
        "# HELP sentinelx_server_cpu_percent Latest reported CPU usage percent.",
        "# TYPE sentinelx_server_cpu_percent gauge",
        "# HELP sentinelx_server_memory_percent Latest reported memory usage percent.",
        "# TYPE sentinelx_server_memory_percent gauge",
        "# HELP sentinelx_server_disk_percent Latest reported disk usage percent.",
        "# TYPE sentinelx_server_disk_percent gauge",
        "# HELP sentinelx_server_network_rx_bytes_per_second Latest reported network receive rate.",
        "# TYPE sentinelx_server_network_rx_bytes_per_second gauge",
        "# HELP sentinelx_server_network_tx_bytes_per_second Latest reported network transmit rate.",
        "# TYPE sentinelx_server_network_tx_bytes_per_second gauge",
        "# HELP sentinelx_server_process_count Latest reported running process count.",
        "# TYPE sentinelx_server_process_count gauge",
    ])

    for srv in servers:
        host_lbl = {"server_id": srv.id, "hostname": srv.hostname}
        if srv.last_heartbeat:
            age = max(0.0, round((now - srv.last_heartbeat).total_seconds(), 2))
            lines.append(_fmt_sample("sentinelx_server_heartbeat_age_seconds", age, host_lbl))
        latest = (await session.execute(
            select(ServerMetric)
            .where(ServerMetric.server_id == srv.id)
            .order_by(ServerMetric.timestamp.desc())
            .limit(1)
        )).scalar_one_or_none()
        if latest is not None:
            if isinstance(latest.cpu, (int, float)):
                lines.append(_fmt_sample("sentinelx_server_cpu_percent", round(float(latest.cpu), 2), host_lbl))
            if isinstance(latest.memory, (int, float)):
                lines.append(_fmt_sample("sentinelx_server_memory_percent", round(float(latest.memory), 2), host_lbl))
            if isinstance(latest.disk, (int, float)):
                lines.append(_fmt_sample("sentinelx_server_disk_percent", round(float(latest.disk), 2), host_lbl))
            net = latest.network if isinstance(latest.network, dict) else {}
            if isinstance(net.get("download_bytes_per_second"), (int, float)):
                lines.append(_fmt_sample("sentinelx_server_network_rx_bytes_per_second", round(float(net["download_bytes_per_second"]), 2), host_lbl))
            if isinstance(net.get("upload_bytes_per_second"), (int, float)):
                lines.append(_fmt_sample("sentinelx_server_network_tx_bytes_per_second", round(float(net["upload_bytes_per_second"]), 2), host_lbl))
            if isinstance(latest.process_count, (int, float)):
                lines.append(_fmt_sample("sentinelx_server_process_count", int(latest.process_count), host_lbl))

    # Events by type
    ev_rows = (await session.execute(
        select(SecurityEvent.type, func.count()).group_by(SecurityEvent.type)
    )).all()
    lines.extend([
        "# HELP sentinelx_events_total Total stored security events by type.",
        "# TYPE sentinelx_events_total counter",
    ])
    for ev_type, count in ev_rows:
        lines.append(_fmt_sample("sentinelx_events_total", int(count), {"type": str(ev_type)}))

    # Incidents by severity and status
    inc_rows = (await session.execute(
        select(Incident.severity, Incident.status, func.count()).group_by(Incident.severity, Incident.status)
    )).all()
    lines.extend([
        "# HELP sentinelx_incidents_total Incidents grouped by severity and status.",
        "# TYPE sentinelx_incidents_total gauge",
    ])
    for sev, status, count in inc_rows:
        lines.append(_fmt_sample("sentinelx_incidents_total", int(count), {"severity": str(sev), "status": str(status)}))

    # Response actions by status
    act_rows = (await session.execute(
        select(ResponseAction.status, func.count()).group_by(ResponseAction.status)
    )).all()
    lines.extend([
        "# HELP sentinelx_response_actions_total Response actions grouped by status.",
        "# TYPE sentinelx_response_actions_total gauge",
    ])
    for status, count in act_rows:
        lines.append(_fmt_sample("sentinelx_response_actions_total", int(count), {"status": str(status)}))

    # Agent runs by agent and status
    run_rows = (await session.execute(
        select(AgentRun.agent, AgentRun.status, func.count()).group_by(AgentRun.agent, AgentRun.status)
    )).all()
    lines.extend([
        "# HELP sentinelx_agent_runs_total Agent runs grouped by agent and status.",
        "# TYPE sentinelx_agent_runs_total counter",
    ])
    for agent_name, status, count in run_rows:
        lines.append(_fmt_sample("sentinelx_agent_runs_total", int(count), {"agent": str(agent_name), "status": str(status)}))

    lines.append("")
    return "\n".join(lines)


def _extract_range_series(data: dict[str, Any]) -> list[tuple[float, float]]:
    results = data.get("result") or []
    if not results:
        return []
    values = results[0].get("values") or []
    points: list[tuple[float, float]] = []
    for pair in values:
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            continue
        try:
            ts = float(pair[0])
            val = float(pair[1])
            if val == val:  # exclude NaN
                points.append((ts, val))
        except (TypeError, ValueError):
            continue
    return points


async def _prom_query_range(
    client: Any,
    base_url: str,
    promql: str,
    start_dt: datetime,
    end_dt: datetime,
    step: str = "10s",
) -> tuple[list[tuple[float, float]] | None, str | None]:
    try:
        start_ts = _to_utc_naive(start_dt).replace(tzinfo=timezone.utc).timestamp()
        end_ts = _to_utc_naive(end_dt).replace(tzinfo=timezone.utc).timestamp()
        resp = await client.get(
            f"{base_url.rstrip('/')}/api/v1/query_range",
            params={"query": promql, "start": start_ts, "end": end_ts, "step": step},
        )
        resp.raise_for_status()
        payload = resp.json()
        if payload.get("status") != "success":
            return None, str(payload.get("error") or "Prometheus query failed")
        return _extract_range_series(payload.get("data") or {}), None
    except Exception as exc:
        return None, str(exc)


async def collect_incident_metric_evidence(
    server_hostname: str,
    detection_time_utc: datetime | None = None,
    *,
    before_minutes: int = 5,
    after_minutes: int = 5,
    baseline_minutes: int = 15,
    stale_threshold_seconds: float = 60.0,
    config: AgentConfig | None = None,
) -> dict[str, Any]:
    """Query real Prometheus HTTP API around an incident timestamp and pre-incident baseline.

    Never converts missing values to 0. Explicitly marks observations as
    ``confirmed``, ``stale``, ``UNAVAILABLE``, or ``INSUFFICIENT_TELEMETRY``.
    """
    cfg = config or load_agent_config()
    det_dt = _to_utc_naive(detection_time_utc)
    now_dt = datetime.utcnow()
    win_start = det_dt - timedelta(minutes=max(1, int(before_minutes)))
    win_end = min(now_dt, det_dt + timedelta(minutes=max(1, int(after_minutes))))
    base_start = win_start - timedelta(minutes=max(5, int(baseline_minutes)))
    base_end = win_start
    grafana_url = build_grafana_incident_url(server_hostname, win_start, win_end, config=cfg)

    if not cfg.prometheus_url:
        return {
            "status": "not_enabled",
            "server": server_hostname,
            "incident_window": {"start": _iso_utc(win_start), "end": _iso_utc(win_end)},
            "baseline_window": {"start": _iso_utc(base_start), "end": _iso_utc(base_end)},
            "observations": [],
            "missing_telemetry": ["PROMETHEUS_URL not configured; infrastructure metric correlation skipped."],
            "grafana_dashboard_url": grafana_url,
            "source": None,
        }

    host_esc = _prom_escape(server_hostname)
    node_queries = [
        ("cpu_usage_percent", "percent", f'100 - (avg(rate(node_cpu_seconds_total{{instance="{host_esc}",mode="idle"}}[1m])) * 100)'),
        ("memory_usage_percent", "percent", f'(1 - (node_memory_MemAvailable_bytes{{instance="{host_esc}"}} / node_memory_MemTotal_bytes{{instance="{host_esc}"}})) * 100'),
        ("memory_available_bytes", "bytes", f'node_memory_MemAvailable_bytes{{instance="{host_esc}"}}'),
        ("load_1m", "load", f'node_load1{{instance="{host_esc}"}}'),
        ("procs_running", "count", f'node_procs_running{{instance="{host_esc}"}}'),
        ("network_rx_bytes_per_sec", "bytes/s", f'sum(rate(node_network_receive_bytes_total{{instance="{host_esc}",device!="lo"}}[1m]))'),
        ("network_tx_bytes_per_sec", "bytes/s", f'sum(rate(node_network_transmit_bytes_total{{instance="{host_esc}",device!="lo"}}[1m]))'),
    ]
    watchtower_queries = [
        ("cpu_usage_percent", "percent", f'sentinelx_server_cpu_percent{{hostname="{host_esc}"}}'),
        ("memory_usage_percent", "percent", f'sentinelx_server_memory_percent{{hostname="{host_esc}"}}'),
        ("disk_usage_percent", "percent", f'sentinelx_server_disk_percent{{hostname="{host_esc}"}}'),
        ("process_count", "count", f'sentinelx_server_process_count{{hostname="{host_esc}"}}'),
        ("network_rx_bytes_per_sec", "bytes/s", f'sentinelx_server_network_rx_bytes_per_second{{hostname="{host_esc}"}}'),
        ("network_tx_bytes_per_sec", "bytes/s", f'sentinelx_server_network_tx_bytes_per_second{{hostname="{host_esc}"}}'),
        ("heartbeat_age_seconds", "seconds", f'sentinelx_server_heartbeat_age_seconds{{hostname="{host_esc}"}}'),
    ]

    observations: list[dict[str, Any]] = []
    missing_telemetry: list[str] = []
    source_used: str | None = None

    try:
        import httpx
    except ImportError:
        return {
            "status": "unavailable",
            "server": server_hostname,
            "incident_window": {"start": _iso_utc(win_start), "end": _iso_utc(win_end)},
            "observations": [],
            "missing_telemetry": ["httpx not installed; cannot query Prometheus HTTP API."],
            "grafana_dashboard_url": grafana_url,
            "source": None,
        }

    async with httpx.AsyncClient(timeout=cfg.investigation_tool_timeout_seconds) as client:
        # Check Prometheus health first
        try:
            health = await client.get(f"{cfg.prometheus_url.rstrip('/')}/-/healthy")
            if health.status_code != 200:
                return {
                    "status": "unavailable",
                    "server": server_hostname,
                    "incident_window": {"start": _iso_utc(win_start), "end": _iso_utc(win_end)},
                    "observations": [],
                    "missing_telemetry": [f"Prometheus unhealthy (HTTP {health.status_code})."],
                    "grafana_dashboard_url": grafana_url,
                    "source": None,
                }
        except Exception as exc:
            return {
                "status": "unavailable",
                "server": server_hostname,
                "incident_window": {"start": _iso_utc(win_start), "end": _iso_utc(win_end)},
                "observations": [],
                "missing_telemetry": [f"Prometheus unreachable: {exc}"],
                "grafana_dashboard_url": grafana_url,
                "source": None,
            }

        # Prefer node_exporter when it has samples for this host; fall back honestly to Watchtower /metrics
        probe_pts, _ = await _prom_query_range(client, cfg.prometheus_url, node_queries[0][2], win_start, win_end, step="15s")
        if probe_pts:
            active_queries = node_queries
            source_used = "Prometheus (node_exporter)"
        else:
            active_queries = watchtower_queries
            source_used = "Prometheus (sentinelx-backend)"
            missing_telemetry.append(
                f"node_exporter metrics not available for instance='{server_hostname}' (using Watchtower /metrics scraped by Prometheus)."
            )

        now_epoch = now_dt.replace(tzinfo=timezone.utc).timestamp()
        for metric_name, unit, promql in active_queries:
            pts, err = await _prom_query_range(client, cfg.prometheus_url, promql, win_start, win_end, step="15s")
            if err is not None:
                observations.append({
                    "metric": metric_name,
                    "value": None,
                    "baseline_mean": None,
                    "delta_vs_baseline": None,
                    "unit": unit,
                    "timestamp": None,
                    "server": server_hostname,
                    "source": source_used,
                    "query": promql,
                    "query_range": {"start": _iso_utc(win_start), "end": _iso_utc(win_end), "step": "15s"},
                    "sample_count": 0,
                    "freshness_seconds": None,
                    "evidence_status": "UNAVAILABLE",
                    "error": err,
                })
                missing_telemetry.append(f"Metric '{metric_name}' query failed: {err}")
                continue
            if not pts:
                observations.append({
                    "metric": metric_name,
                    "value": None,
                    "baseline_mean": None,
                    "delta_vs_baseline": None,
                    "unit": unit,
                    "timestamp": None,
                    "server": server_hostname,
                    "source": source_used,
                    "query": promql,
                    "query_range": {"start": _iso_utc(win_start), "end": _iso_utc(win_end), "step": "15s"},
                    "sample_count": 0,
                    "freshness_seconds": None,
                    "evidence_status": "INSUFFICIENT_TELEMETRY",
                })
                missing_telemetry.append(f"No Prometheus samples for '{metric_name}' in incident window.")
                continue

            base_pts, _ = await _prom_query_range(client, cfg.prometheus_url, promql, base_start, base_end, step="30s")
            values = [v for _, v in pts]
            latest_ts, latest_val = pts[-1]
            freshness = max(0.0, round(now_epoch - latest_ts, 1))
            baseline_mean = round(statistics.fmean([v for _, v in base_pts]), 2) if base_pts else None
            delta = round(latest_val - baseline_mean, 2) if baseline_mean is not None else None
            ev_status = "stale" if freshness > stale_threshold_seconds and (now_dt - det_dt).total_seconds() < stale_threshold_seconds else "confirmed"

            observations.append({
                "metric": metric_name,
                "value": round(latest_val, 2),
                "min": round(min(values), 2),
                "max": round(max(values), 2),
                "mean": round(statistics.fmean(values), 2),
                "baseline_mean": baseline_mean,
                "delta_vs_baseline": delta,
                "unit": unit,
                "timestamp": datetime.fromtimestamp(latest_ts, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
                "server": server_hostname,
                "source": source_used,
                "query": promql,
                "query_range": {"start": _iso_utc(win_start), "end": _iso_utc(win_end), "step": "15s"},
                "sample_count": len(pts),
                "freshness_seconds": freshness,
                "evidence_status": ev_status,
            })

    confirmed_count = sum(1 for o in observations if o["evidence_status"] == "confirmed")
    overall_status = "available" if confirmed_count > 0 else "insufficient_telemetry"
    return {
        "status": overall_status,
        "server": server_hostname,
        "source": source_used,
        "incident_window": {"start": _iso_utc(win_start), "end": _iso_utc(win_end)},
        "baseline_window": {"start": _iso_utc(base_start), "end": _iso_utc(base_end)},
        "observations": observations,
        "confirmed_observations": confirmed_count,
        "missing_telemetry": missing_telemetry,
        "grafana_dashboard_url": grafana_url,
    }


async def post_grafana_annotation(
    text: str,
    tags: list[str] | None = None,
    *,
    time_ms: int | None = None,
    config: AgentConfig | None = None,
) -> dict[str, Any]:
    """Post a non-blocking event annotation to Grafana if configured."""
    cfg = config or load_agent_config()
    if not cfg.grafana_base_url:
        return {"status": "not_enabled", "reason": "GRAFANA_BASE_URL not configured"}
    api_token = os.getenv("GRAFANA_API_TOKEN", "").strip()
    headers = {"Content-Type": "application/json"}
    if api_token:
        headers["Authorization"] = f"Bearer {api_token}"
    payload = {
        "time": time_ms or int(time.time() * 1000),
        "tags": list(tags or ["sentinelx"]),
        "text": str(text)[:500],
    }
    try:
        import httpx

        url = f"{cfg.grafana_base_url.rstrip('/')}/api/annotations"
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.post(url, json=payload, headers=headers)
            if resp.status_code >= 400:
                return {"status": "error", "http_status": resp.status_code, "reason": resp.text[:200]}
            return {"status": "ok", "http_status": resp.status_code}
    except Exception as exc:
        logger.debug("Grafana annotation skipped: %s", exc)
        return {"status": "unavailable", "reason": str(exc)}


async def check_observability_status(config: AgentConfig | None = None) -> dict[str, Any]:
    """Honestly report Prometheus & Grafana enablement and live reachability."""
    cfg = config or load_agent_config()
    result: dict[str, Any] = {
        "metrics_endpoint_enabled": metrics_endpoint_enabled(cfg),
        "prometheus": {
            "enabled": bool(cfg.prometheus_url),
            "url": cfg.prometheus_url,
            "status": "not enabled",
            "reachable": False,
        },
        "grafana": {
            "enabled": bool(cfg.grafana_base_url),
            "url": cfg.grafana_base_url,
            "status": "not enabled",
            "reachable": False,
        },
    }
    if not cfg.prometheus_url and not cfg.grafana_base_url:
        return result

    try:
        import httpx
    except ImportError:
        return result

    async with httpx.AsyncClient(timeout=2.5) as client:
        if cfg.prometheus_url:
            try:
                resp = await client.get(f"{cfg.prometheus_url.rstrip('/')}/-/healthy")
                ok = resp.status_code == 200
                result["prometheus"]["reachable"] = ok
                result["prometheus"]["status"] = "reachable" if ok else f"unhealthy ({resp.status_code})"
            except Exception as exc:
                result["prometheus"]["status"] = "unreachable"
                result["prometheus"]["error"] = str(exc)

        if cfg.grafana_base_url:
            try:
                resp = await client.get(f"{cfg.grafana_base_url.rstrip('/')}/api/health")
                ok = resp.status_code == 200
                result["grafana"]["reachable"] = ok
                result["grafana"]["status"] = "reachable" if ok else f"unhealthy ({resp.status_code})"
            except Exception as exc:
                result["grafana"]["status"] = "unreachable"
                result["grafana"]["error"] = str(exc)

    return result
