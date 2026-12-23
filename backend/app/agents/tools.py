"""Read-only, allowlisted, parameterised evidence tools & pack builder."""

from __future__ import annotations

import asyncio
import json
import re
import statistics
from datetime import datetime, timedelta
from typing import Any, Callable, Coroutine
from urllib.parse import urlencode

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.settings import AgentConfig, load_agent_config
from app.db.models import SecurityEvent, Server, ServerMetric


_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(authorization\s*:\s*)(?:bearer|basic|token)\s+[^\s,;\"']+"),
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-+/=]{12,}"),
    re.compile(r"(?i)(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*[^\s,;\"']+"),
    re.compile(r"(?i)((?:^|\s)-p\s+)[^\s\"']+"),
    re.compile(r"gsk_[A-Za-z0-9]{12,}"),
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
)

ALLOWED_METRIC_IDS = frozenset({
    "cpu", "memory", "disk", "process_count",
    "network_upload_bytes_per_second", "network_download_bytes_per_second",
})

PROMETHEUS_TEMPLATES: dict[str, str] = {
    "cpu_usage": '100 - (avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)',
    "memory_used_percent": "(1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100",
    "network_rx_bytes": "rate(node_network_receive_bytes_total[5m])",
    "network_tx_bytes": "rate(node_network_transmit_bytes_total[5m])",
}


def redact_text(value: str, max_chars: int = 240) -> str:
    text = str(value or "")
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    text = text.replace("\x00", "")
    return text[: max_chars - 3] + "..." if len(text) > max_chars else text


def sanitize_fields(fields: Any, max_keys: int = 10, max_val_chars: int = 120) -> dict[str, Any]:
    if not isinstance(fields, dict):
        return {}
    out: dict[str, Any] = {}
    for idx, (k, v) in enumerate(fields.items()):
        if idx >= max_keys:
            out["_truncated_keys"] = len(fields) - max_keys
            break
        key = str(k)[:48]
        if isinstance(v, (int, float, bool)) or v is None:
            out[key] = v
        elif isinstance(v, dict):
            out[key] = {str(sk)[:32]: redact_text(str(sv), 64) for sk, sv in list(v.items())[:5]}
        else:
            out[key] = redact_text(str(v), max_val_chars)
    return out


def sanitize_event_for_llm(event: dict[str, Any], max_msg_chars: int = 240) -> dict[str, Any]:
    return {
        "event_id": str(event.get("event_id") or ""),
        "type": str(event.get("type") or ""),
        "timestamp": str(event.get("timestamp") or ""),
        "source_ip": redact_text(str(event.get("source_ip") or ""), 64) if event.get("source_ip") else None,
        "username": redact_text(str(event.get("username") or ""), 64) if event.get("username") else None,
        "audit_event_id": str(event.get("audit_event_id") or "") or None,
        "raw_message_untrusted": redact_text(str(event.get("raw_message") or ""), max_msg_chars),
        "fields": sanitize_fields(event.get("fields")),
    }


def estimate_tokens(obj: Any) -> int:
    raw = json.dumps(obj, ensure_ascii=False, default=str)
    return max(1, (len(raw) + 3) // 4)


def select_relevant_events(
    events: list[dict[str, Any]],
    evidence_event_ids: list[str],
    max_events: int = 15,
) -> list[dict[str, Any]]:
    priority_ids = set(str(eid) for eid in evidence_event_ids)
    primary = [ev for ev in events if str(ev.get("event_id")) in priority_ids]
    secondary = [ev for ev in events if str(ev.get("event_id")) not in priority_ids]
    combined = primary[:max_events]
    remaining = max_events - len(combined)
    if remaining > 0:
        combined.extend(secondary[-remaining:])
    return combined[:max_events]


class ToolBudgetTracker:
    def __init__(self, max_calls: int = 6, timeout_seconds: float = 5.0, max_bytes: int = 4096) -> None:
        self.max_calls = max(0, int(max_calls))
        self.timeout_seconds = max(0.5, float(timeout_seconds))
        self.max_bytes = max(256, int(max_bytes))
        self.calls: list[dict[str, Any]] = []

    @property
    def used(self) -> int:
        return len(self.calls)

    async def call(self, name: str, args: dict[str, Any], fn: Callable[[], Coroutine[Any, Any, dict[str, Any]]]) -> dict[str, Any]:
        if len(self.calls) >= self.max_calls:
            return {"error": f"Tool budget exhausted ({self.max_calls} max)", "budget_exceeded": True}
        started = datetime.utcnow()
        try:
            result = await asyncio.wait_for(fn(), timeout=self.timeout_seconds)
            encoded = json.dumps(result, ensure_ascii=False, default=str)
            if len(encoded.encode("utf-8")) > self.max_bytes:
                result = {"truncated": True, "preview": encoded[: self.max_bytes - 64]}
            self.calls.append({"tool": name, "args": args, "status": "ok", "duration_ms": round((datetime.utcnow() - started).total_seconds() * 1000, 1)})
            return result
        except asyncio.TimeoutError:
            err = f"Tool '{name}' timed out after {self.timeout_seconds:.1f}s"
            self.calls.append({"tool": name, "args": args, "status": "timeout", "error": err})
            return {"error": err}
        except Exception as exc:
            err = f"Tool '{name}' failed: {exc}"
            self.calls.append({"tool": name, "args": args, "status": "error", "error": err})
            return {"error": err}


async def get_metric_summary(session: AsyncSession, server_id: str, metric_id: str, start: datetime, end: datetime) -> dict[str, Any]:
    if metric_id not in ALLOWED_METRIC_IDS:
        return {"error": f"Unsupported metric_id: {metric_id}", "allowed": sorted(ALLOWED_METRIC_IDS)}
    rows = (await session.execute(
        select(ServerMetric).where(ServerMetric.server_id == server_id, ServerMetric.timestamp >= start, ServerMetric.timestamp <= end).order_by(ServerMetric.timestamp.asc()).limit(500)
    )).scalars().all()
    values: list[float] = []
    for row in rows:
        val = getattr(row, metric_id) if metric_id in {"cpu", "memory", "disk", "process_count"} else (row.network or {}).get(metric_id)
        if isinstance(val, (int, float)):
            values.append(float(val))
    if not values:
        return {"metric_id": metric_id, "count": 0, "status": "insufficient_data"}
    ordered = sorted(values)
    p95_idx = min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))
    mid = max(1, len(values) // 2)
    first_avg = statistics.fmean(values[:mid])
    second_avg = statistics.fmean(values[mid:]) if len(values) > mid else first_avg
    trend = "rising" if second_avg > first_avg * 1.15 else "falling" if second_avg < first_avg * 0.85 else "stable"
    return {"metric_id": metric_id, "count": len(values), "min": round(ordered[0], 2), "max": round(ordered[-1], 2), "mean": round(statistics.fmean(values), 2), "p95": round(ordered[p95_idx], 2), "trend": trend}


async def get_events(session: AsyncSession, server_id: str, event_type: str | None = None, source_ip: str | None = None, username: str | None = None, start: datetime | None = None, end: datetime | None = None, limit: int = 15) -> dict[str, Any]:
    capped_limit = max(1, min(25, int(limit)))
    query = select(SecurityEvent).where(SecurityEvent.server_id == server_id)
    if event_type:
        query = query.where(SecurityEvent.type == str(event_type))
    if source_ip:
        query = query.where(SecurityEvent.source_ip == str(source_ip))
    if username:
        query = query.where(SecurityEvent.username == str(username))
    if start:
        query = query.where(SecurityEvent.timestamp >= start)
    if end:
        query = query.where(SecurityEvent.timestamp <= end)
    rows = (await session.execute(query.order_by(SecurityEvent.timestamp.desc()).limit(capped_limit))).scalars().all()
    items = [sanitize_event_for_llm({"event_id": r.event_id, "type": r.type, "timestamp": r.timestamp.isoformat() + "Z", "source_ip": r.source_ip, "username": r.username, "audit_event_id": r.audit_event_id, "raw_message": r.raw_message, "fields": r.fields}) for r in rows]
    return {"count": len(items), "events": items}


async def get_event_context(session: AsyncSession, server_id: str, event_id: str, neighbor_seconds: int = 15) -> dict[str, Any]:
    target = await session.get(SecurityEvent, str(event_id))
    if target is None or target.server_id != server_id:
        return {"error": "Event not found for this server"}
    neighbors = (await session.execute(
        select(SecurityEvent).where(SecurityEvent.server_id == server_id, SecurityEvent.timestamp >= target.timestamp - timedelta(seconds=neighbor_seconds), SecurityEvent.timestamp <= target.timestamp + timedelta(seconds=neighbor_seconds)).order_by(SecurityEvent.timestamp.asc()).limit(12)
    )).scalars().all()
    audit_group = (await session.execute(
        select(SecurityEvent).where(SecurityEvent.server_id == server_id, SecurityEvent.audit_event_id == target.audit_event_id).limit(10)
    )).scalars().all() if target.audit_event_id else []
    fmt = lambda r: sanitize_event_for_llm({"event_id": r.event_id, "type": r.type, "timestamp": r.timestamp.isoformat() + "Z", "source_ip": r.source_ip, "username": r.username, "audit_event_id": r.audit_event_id, "raw_message": r.raw_message, "fields": r.fields}, max_msg_chars=160)
    return {"target_event": fmt(target), "neighbors": [fmt(r) for r in neighbors], "audit_group": [fmt(r) for r in audit_group]}


async def get_server_context(session: AsyncSession, server_id: str) -> dict[str, Any]:
    server = await session.get(Server, server_id)
    if server is None:
        return {"error": "Server not found"}
    inv = server.inventory if isinstance(server.inventory, dict) else {}
    return {"id": server.id, "hostname": server.hostname, "ip": server.ip, "os": server.os, "kernel": server.kernel, "criticality": server.criticality, "agent_version": server.agent_version, "last_heartbeat": server.last_heartbeat.isoformat() + "Z" if server.last_heartbeat else None, "cpu_cores": inv.get("cpu_cores"), "total_ram_bytes": inv.get("total_ram_bytes"), "disk_size_bytes": inv.get("disk_size_bytes")}


async def get_prometheus_summary(template_id: str, start: datetime | None = None, end: datetime | None = None, config: AgentConfig | None = None) -> dict[str, Any]:
    cfg = config or load_agent_config()
    if not cfg.prometheus_url:
        return {"status": "unavailable", "reason": "PROMETHEUS_URL is not configured; stored database metrics are the primary evidence source."}
    query = PROMETHEUS_TEMPLATES.get(template_id)
    if query is None:
        return {"status": "invalid_template", "allowed_templates": sorted(PROMETHEUS_TEMPLATES.keys())}
    try:
        import httpx
        params: dict[str, Any] = {"query": query}
        endpoint = f"{cfg.prometheus_url.rstrip('/')}/api/v1/query"
        if start and end:
            endpoint = f"{cfg.prometheus_url.rstrip('/')}/api/v1/query_range"
            params.update({"start": start.timestamp(), "end": end.timestamp(), "step": "30s"})
        async with httpx.AsyncClient(timeout=cfg.investigation_tool_timeout_seconds) as client:
            resp = await client.get(endpoint, params=params)
            resp.raise_for_status()
            return {"status": "ok", "template_id": template_id, "data": resp.json().get("data", {})}
    except Exception as exc:
        return {"status": "unavailable", "reason": f"Prometheus query failed: {exc}"}


def get_grafana_link(server_hostname: str | None = None, start: datetime | None = None, end: datetime | None = None, config: AgentConfig | None = None) -> dict[str, Any]:
    cfg = config or load_agent_config()
    if not cfg.grafana_base_url:
        return {"status": "unavailable", "reason": "GRAFANA_BASE_URL is not configured."}
    params: dict[str, str] = {}
    if server_hostname:
        params["var-host"] = server_hostname
    if start:
        params["from"] = str(int(start.timestamp() * 1000))
    if end:
        params["to"] = str(int(end.timestamp() * 1000))
    url = cfg.grafana_base_url.rstrip("/")
    return {"status": "ok", "url": f"{url}?{urlencode(params)}" if params else url}


async def get_process_snapshot(session: AsyncSession, server_id: str, limit: int = 10) -> dict[str, Any]:
    return await get_events(session, server_id, event_type="process_snapshot", limit=limit)


async def get_connections(session: AsyncSession, server_id: str, source_ip: str | None = None, limit: int = 15) -> dict[str, Any]:
    capped = max(1, min(25, int(limit)))
    query = select(SecurityEvent).where(
        SecurityEvent.server_id == server_id,
        SecurityEvent.type.in_(["net_connection", "outbound_connection", "port_snapshot", "socket_snapshot"]),
    )
    if source_ip:
        query = query.where(SecurityEvent.source_ip == str(source_ip))
    rows = (await session.execute(query.order_by(SecurityEvent.timestamp.desc()).limit(capped))).scalars().all()
    items = [sanitize_event_for_llm({"event_id": r.event_id, "type": r.type, "timestamp": r.timestamp.isoformat() + "Z", "source_ip": r.source_ip, "username": r.username, "raw_message": r.raw_message, "fields": r.fields}, max_msg_chars=160) for r in rows]
    return {"count": len(items), "connections": items}


async def get_flow_summary(session: AsyncSession, server_id: str, source_ip: str | None = None, limit: int = 15) -> dict[str, Any]:
    capped = max(1, min(25, int(limit)))
    query = select(SecurityEvent).where(
        SecurityEvent.server_id == server_id,
        SecurityEvent.type.in_(["flow_summary", "network_flow_summary", "syn_scan_indicator", "network_port_scan_indicator", "netflow"]),
    )
    if source_ip:
        query = query.where(SecurityEvent.source_ip == str(source_ip))
    rows = (await session.execute(query.order_by(SecurityEvent.timestamp.desc()).limit(capped))).scalars().all()
    items = [sanitize_event_for_llm({"event_id": r.event_id, "type": r.type, "timestamp": r.timestamp.isoformat() + "Z", "source_ip": r.source_ip, "raw_message": r.raw_message, "fields": r.fields}, max_msg_chars=160) for r in rows]
    return {"count": len(items), "flows": items}


async def get_listening_changes(session: AsyncSession, server_id: str, limit: int = 15) -> dict[str, Any]:
    capped = max(1, min(25, int(limit)))
    rows = (await session.execute(
        select(SecurityEvent).where(
            SecurityEvent.server_id == server_id,
            SecurityEvent.type.in_(["listening_port_added", "listening_port_removed", "listening_port_opened", "port_snapshot"]),
        ).order_by(SecurityEvent.timestamp.desc()).limit(capped)
    )).scalars().all()
    items = [sanitize_event_for_llm({"event_id": r.event_id, "type": r.type, "timestamp": r.timestamp.isoformat() + "Z", "source_ip": r.source_ip, "raw_message": r.raw_message, "fields": r.fields}, max_msg_chars=160) for r in rows]
    return {"count": len(items), "changes": items}


async def get_firewall_blocks(session: AsyncSession, server_id: str, source_ip: str | None = None, limit: int = 15) -> dict[str, Any]:
    capped = max(1, min(25, int(limit)))
    query = select(SecurityEvent).where(
        SecurityEvent.server_id == server_id,
        SecurityEvent.type.in_(["ufw_block", "firewall_drop"]),
    )
    if source_ip:
        query = query.where(SecurityEvent.source_ip == str(source_ip))
    rows = (await session.execute(query.order_by(SecurityEvent.timestamp.desc()).limit(capped))).scalars().all()
    items = [sanitize_event_for_llm({"event_id": r.event_id, "type": r.type, "timestamp": r.timestamp.isoformat() + "Z", "source_ip": r.source_ip, "raw_message": r.raw_message, "fields": r.fields}, max_msg_chars=160) for r in rows]
    return {"count": len(items), "blocks": items}


async def get_dns_summary(session: AsyncSession, server_id: str, source_ip: str | None = None, limit: int = 15) -> dict[str, Any]:
    capped = max(1, min(25, int(limit)))
    query = select(SecurityEvent).where(
        SecurityEvent.server_id == server_id,
        SecurityEvent.type.in_(["dns_query", "network_dns_query", "dns_response"]),
    )
    if source_ip:
        query = query.where(SecurityEvent.source_ip == str(source_ip))
    rows = (await session.execute(query.order_by(SecurityEvent.timestamp.desc()).limit(capped))).scalars().all()
    items = [sanitize_event_for_llm({"event_id": r.event_id, "type": r.type, "timestamp": r.timestamp.isoformat() + "Z", "source_ip": r.source_ip, "raw_message": r.raw_message, "fields": r.fields}, max_msg_chars=160) for r in rows]
    nxdomain_count = sum(1 for r in rows if isinstance(r.fields, dict) and str(r.fields.get("rcode") or r.fields.get("dns_flags_rcode") or "").upper() in {"NXDOMAIN", "3"})
    return {"count": len(items), "nxdomain_count": nxdomain_count, "queries": items}


async def get_syscall_summary(session: AsyncSession, server_id: str, limit: int = 15) -> dict[str, Any]:
    capped = max(1, min(25, int(limit)))
    rows = (await session.execute(
        select(SecurityEvent).where(
            SecurityEvent.server_id == server_id,
            SecurityEvent.type.in_(["syscall_ptrace", "audit_ptrace", "syscall_module", "audit_kern_module", "syscall_setuid", "audit_priv_transition"]),
        ).order_by(SecurityEvent.timestamp.desc()).limit(capped)
    )).scalars().all()
    items = [sanitize_event_for_llm({"event_id": r.event_id, "type": r.type, "timestamp": r.timestamp.isoformat() + "Z", "source_ip": r.source_ip, "username": r.username, "raw_message": r.raw_message, "fields": r.fields}, max_msg_chars=160) for r in rows]
    return {"count": len(items), "syscalls": items}


GROQ_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {"type": "function", "function": {"name": "get_metric_summary", "description": "Get summary stats for a stored metric (cpu, memory, disk, process_count, network_upload_bytes_per_second, network_download_bytes_per_second).", "parameters": {"type": "object", "properties": {"metric_id": {"type": "string"}, "minutes": {"type": "integer", "minimum": 1, "maximum": 1440}}, "required": ["metric_id"]}}},
    {"type": "function", "function": {"name": "get_events", "description": "Fetch recent stored security events for this server filtered by optional event_type, source_ip, or username.", "parameters": {"type": "object", "properties": {"event_type": {"type": "string"}, "source_ip": {"type": "string"}, "username": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 25}}}}},
    {"type": "function", "function": {"name": "get_event_context", "description": "Fetch neighboring events and same audit_event_id group around an event_id.", "parameters": {"type": "object", "properties": {"event_id": {"type": "string"}}, "required": ["event_id"]}}},
    {"type": "function", "function": {"name": "get_process_snapshot", "description": "Fetch latest stored process snapshot events.", "parameters": {"type": "object", "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 25}}}}},
    {"type": "function", "function": {"name": "get_connections", "description": "Fetch recent connection/socket snapshot events.", "parameters": {"type": "object", "properties": {"source_ip": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 25}}}}},
    {"type": "function", "function": {"name": "get_flow_summary", "description": "Fetch recent tshark flow summary or SYN scan indicators.", "parameters": {"type": "object", "properties": {"source_ip": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 25}}}}},
    {"type": "function", "function": {"name": "get_listening_changes", "description": "Fetch recent listening port additions/removals.", "parameters": {"type": "object", "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 25}}}}},
    {"type": "function", "function": {"name": "get_firewall_blocks", "description": "Fetch recent UFW/firewall drop events.", "parameters": {"type": "object", "properties": {"source_ip": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 25}}}}},
    {"type": "function", "function": {"name": "get_dns_summary", "description": "Fetch recent DNS queries and NXDOMAIN count.", "parameters": {"type": "object", "properties": {"source_ip": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 25}}}}},
    {"type": "function", "function": {"name": "get_syscall_summary", "description": "Fetch recent ptrace/module/setuid syscall audit events.", "parameters": {"type": "object", "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 25}}}}},
    {"type": "function", "function": {"name": "get_grafana_link", "description": "Return a URL to Grafana for the server time window if configured (never fetches the page).", "parameters": {"type": "object", "properties": {"server_hostname": {"type": "string"}}}}},
]


async def execute_allowlisted_tool(
    session: AsyncSession,
    server_id: str,
    tool_name: str,
    args: dict[str, Any],
    tracker: ToolBudgetTracker,
    *,
    config: AgentConfig | None = None,
    default_hostname: str | None = None,
) -> dict[str, Any]:
    """Dispatch a single allowlisted read-only tool call under the budget tracker."""
    safe_args = args if isinstance(args, dict) else {}
    now = datetime.utcnow()

    if tool_name == "get_metric_summary":
        metric_id = str(safe_args.get("metric_id") or "")
        minutes = max(1, min(1440, int(safe_args.get("minutes") or 15)))
        return await tracker.call(tool_name, {"metric_id": metric_id, "minutes": minutes}, lambda: get_metric_summary(session, server_id, metric_id, now - timedelta(minutes=minutes), now))
    if tool_name == "get_events":
        return await tracker.call(tool_name, safe_args, lambda: get_events(session, server_id, event_type=safe_args.get("event_type"), source_ip=safe_args.get("source_ip"), username=safe_args.get("username"), limit=int(safe_args.get("limit") or 15)))
    if tool_name == "get_event_context":
        return await tracker.call(tool_name, safe_args, lambda: get_event_context(session, server_id, str(safe_args.get("event_id") or "")))
    if tool_name == "get_process_snapshot":
        return await tracker.call(tool_name, safe_args, lambda: get_process_snapshot(session, server_id, limit=int(safe_args.get("limit") or 10)))
    if tool_name == "get_connections":
        return await tracker.call(tool_name, safe_args, lambda: get_connections(session, server_id, source_ip=safe_args.get("source_ip"), limit=int(safe_args.get("limit") or 15)))
    if tool_name == "get_flow_summary":
        return await tracker.call(tool_name, safe_args, lambda: get_flow_summary(session, server_id, source_ip=safe_args.get("source_ip"), limit=int(safe_args.get("limit") or 15)))
    if tool_name == "get_listening_changes":
        return await tracker.call(tool_name, safe_args, lambda: get_listening_changes(session, server_id, limit=int(safe_args.get("limit") or 15)))
    if tool_name == "get_firewall_blocks":
        return await tracker.call(tool_name, safe_args, lambda: get_firewall_blocks(session, server_id, source_ip=safe_args.get("source_ip"), limit=int(safe_args.get("limit") or 15)))
    if tool_name == "get_dns_summary":
        return await tracker.call(tool_name, safe_args, lambda: get_dns_summary(session, server_id, source_ip=safe_args.get("source_ip"), limit=int(safe_args.get("limit") or 15)))
    if tool_name == "get_syscall_summary":
        return await tracker.call(tool_name, safe_args, lambda: get_syscall_summary(session, server_id, limit=int(safe_args.get("limit") or 15)))
    if tool_name == "get_grafana_link":
        return await tracker.call(tool_name, safe_args, lambda: asyncio.sleep(0, get_grafana_link(safe_args.get("server_hostname") or default_hostname, config=config)))
    return {"error": f"Tool '{tool_name}' is not in the read-only allowlist"}


def build_evidence_pack(
    finding: dict[str, Any],
    all_events: list[dict[str, Any]],
    metrics_summary: dict[str, Any],
    server_info: dict[str, Any],
    window: dict[str, Any],
    absent_telemetry: list[dict[str, Any]],
    rule_entry: dict[str, Any] | None = None,
    config: AgentConfig | None = None,
    max_events_override: int | None = None,
    max_msg_chars_override: int | None = None,
) -> dict[str, Any]:
    cfg = config or load_agent_config()
    max_events = max_events_override or cfg.investigation_max_events
    max_msg_chars = max_msg_chars_override or cfg.investigation_raw_msg_max_chars

    source_ip = finding.get("source_ip")
    cited_ids = list(finding.get("evidence_event_ids") or [])
    related_events = [ev for ev in all_events if (source_ip and ev.get("source_ip") == source_ip) or str(ev.get("event_id")) in cited_ids] or list(all_events)
    selected = select_relevant_events(related_events, cited_ids, max_events=max_events)
    sanitized_events = [sanitize_event_for_llm(ev, max_msg_chars=max_msg_chars) for ev in selected]
    usernames_tried = sorted({redact_text(str(ev.get("username")), 64) for ev in related_events if ev.get("username")})[:20]

    return {
        "server": {"id": server_info.get("id"), "hostname": server_info.get("hostname"), "ip": server_info.get("ip"), "criticality": server_info.get("criticality")},
        "window": window,
        "finding": {
            "rule_id": finding.get("rule_id"),
            "category": finding.get("category"),
            "mitre_technique": finding.get("mitre_technique"),
            "severity": finding.get("severity"),
            "risk_score": finding.get("risk_score"),
            "source_ip": source_ip,
            "username": finding.get("username"),
            "explanation": finding.get("explanation"),
            "detection_factors": finding.get("detection_factors"),
            "evidence_event_ids": cited_ids[:max_events],
        },
        "source_ip_summary": {
            "source_ip": source_ip,
            "related_event_count": len(related_events),
            "usernames_observed": usernames_tried,
            "timeline_preview": [{"timestamp": ev["timestamp"], "type": ev["type"], "source_ip": ev["source_ip"], "username": ev["username"], "event_id": ev["event_id"]} for ev in sanitized_events],
        },
        "events": sanitized_events,
        "metrics_summary": {
            "sample_count": metrics_summary.get("sample_count", 0),
            "cpu": metrics_summary.get("cpu"),
            "memory": metrics_summary.get("memory"),
            "disk": metrics_summary.get("disk"),
            "gaps_count": len(metrics_summary.get("gaps", [])),
        },
        "missing_telemetry": [{"rule_id": m.get("rule_id"), "category": m.get("category"), "status": m.get("status")} for m in absent_telemetry[:12]],
        "registry_rule": {"rule_id": rule_entry.get("rule_id"), "mitre_technique": rule_entry.get("mitre_technique"), "false_positive_notes": rule_entry.get("false_positive_notes"), "investigation_questions": rule_entry.get("investigation_questions")} if rule_entry else None,
        "integrations": {"prometheus": "configured" if cfg.prometheus_url else "unavailable", "grafana": "configured" if cfg.grafana_base_url else "unavailable"},
    }
