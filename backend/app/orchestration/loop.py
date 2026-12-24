"""Real-time two-graph five-agent LangGraph loop with durable SQLite state.

Architecture:
    watch_graph (continuous, never blocks on human approval):
        START -> monitor -> detection -> dispatch -> END

    incident_graph (one async task/thread per incident):
        START -> investigation -> response -> wait_for_approval ->
        execute -> verification -> integrity_audit -> final_report -> END

Features:
    - Incremental cursor-based monitoring (never re-detects old events forever).
    - Cheap empty cycles (no ``agent_runs`` rows and no DB noise when idle).
    - Groq cooldown (default 300s per (server, rule, source)) & hourly budget (default 20/hr).
    - Pending approval expiry sweep (default 30 min -> marked ``expired``, no execution).
    - Durable SQLite state store (zero extra pip dependencies) surviving restarts.
    - Non-blocking WebSocket broadcasts (``loop.tick``, ``monitor.stats``, ``agent.stage``,
      ``approval.pending``, ``report.ready``).
"""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph
from sqlalchemy import select

from app.agents.advisory import generate_response_suggestions, verify_response_v1_to_v6
from app.agents.detection_agent import DetectionOutput, detect_window_findings
from app.agents.integrity import run_integrity_audit
from app.agents.investigation_agent import InvestigationInput, run_investigation
from app.agents.monitor import (
    build_monitor_stats_payload,
    load_incremental_batch,
    monitor_metadata_summary,
)
from app.agents.registry import get_rule
from app.agents.reports import build_final_report
from app.agents.response_agent import ResponseInput, run_response
from app.agents.script_lint import extract_evidence_targets, lint_and_render_script
from app.agents.settings import AgentConfig, load_agent_config
from app.agents.tools import build_evidence_pack, get_prometheus_summary
from app.agents.verification_agent import VerificationInput, run_verification
from app.db.models import (
    AgentRun,
    Incident,
    IncidentEvent,
    Investigation,
    ResponseAction,
    SecurityEvent,
    VerificationLog,
)
from app.db.session import SessionLocal
from app.ws.hub import dashboard_hub

logger = logging.getLogger("sentinelx.loop")


def _utcnow() -> datetime:
    return datetime.utcnow()


def _iso(dt: datetime | None = None) -> str:
    return (dt or _utcnow()).isoformat() + "Z"


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt
    except ValueError:
        return None


class LoopStateStore:
    """Durable SQLite persistence for loop cursors, controls, Groq budgets & checkpoints."""

    def __init__(self, db_path: str | Path) -> None:
        self.path = Path(db_path)
        self._conn: sqlite3.Connection | None = None

    def _db(self) -> sqlite3.Connection:
        if self._conn is not None:
            return self._conn
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS loop_control (
                server_id TEXT PRIMARY KEY,
                enabled INTEGER NOT NULL DEFAULT 0,
                cursor_utc TEXT,
                cycle_count INTEGER NOT NULL DEFAULT 0,
                empty_cycle_count INTEGER NOT NULL DEFAULT 0,
                last_tick_utc TEXT,
                last_stage TEXT,
                last_error TEXT,
                updated_at_utc TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS groq_budget_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                server_id TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                source_key TEXT NOT NULL,
                called_at_utc TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS incident_checkpoints (
                incident_id TEXT PRIMARY KEY,
                server_id TEXT NOT NULL,
                status TEXT NOT NULL,
                state_json TEXT NOT NULL,
                updated_at_utc TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS incident_artifacts (
                incident_id TEXT PRIMARY KEY,
                server_id TEXT NOT NULL,
                rule_id TEXT,
                severity TEXT,
                risk_score REAL,
                source_ip TEXT,
                cycle_id TEXT,
                investigation_json TEXT,
                script_plan_json TEXT,
                lint_report_json TEXT,
                script_text TEXT,
                response_advice_json TEXT,
                verification_json TEXT,
                integrity_audit_json TEXT,
                report_json TEXT,
                report_md TEXT,
                agent_states_json TEXT,
                created_at_utc TEXT NOT NULL,
                updated_at_utc TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_incident_artifacts_server
                ON incident_artifacts(server_id, updated_at_utc DESC);
            """
        )
        conn.commit()
        self._conn = conn
        return conn

    def set_enabled(self, server_id: str, enabled: bool) -> None:
        now = _iso()
        conn = self._db()
        conn.execute(
            """
            INSERT INTO loop_control(server_id, enabled, updated_at_utc)
            VALUES (?, ?, ?)
            ON CONFLICT(server_id) DO UPDATE SET enabled=excluded.enabled, updated_at_utc=excluded.updated_at_utc
            """,
            (server_id, 1 if enabled else 0, now),
        )
        conn.commit()

    def get_control(self, server_id: str) -> dict[str, Any]:
        row = self._db().execute(
            "SELECT * FROM loop_control WHERE server_id = ?", (server_id,)
        ).fetchone()
        if row is None:
            return {
                "server_id": server_id,
                "enabled": False,
                "cursor_utc": None,
                "cycle_count": 0,
                "empty_cycle_count": 0,
                "last_tick_utc": None,
                "last_stage": "idle",
                "last_error": None,
            }
        return dict(row) | {"enabled": bool(row["enabled"])}

    def list_enabled_servers(self) -> list[str]:
        rows = self._db().execute("SELECT server_id FROM loop_control WHERE enabled = 1").fetchall()
        return [str(r["server_id"]) for r in rows]

    def update_tick(
        self,
        server_id: str,
        *,
        cursor_utc: datetime,
        empty: bool,
        last_stage: str,
        last_error: str | None = None,
    ) -> int:
        now = _iso()
        cur = self.get_control(server_id)
        cycle_count = int(cur.get("cycle_count") or 0) + 1
        empty_count = int(cur.get("empty_cycle_count") or 0) + (1 if empty else 0)
        conn = self._db()
        conn.execute(
            """
            INSERT INTO loop_control(server_id, enabled, cursor_utc, cycle_count, empty_cycle_count, last_tick_utc, last_stage, last_error, updated_at_utc)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(server_id) DO UPDATE SET
                cursor_utc=excluded.cursor_utc,
                cycle_count=excluded.cycle_count,
                empty_cycle_count=excluded.empty_cycle_count,
                last_tick_utc=excluded.last_tick_utc,
                last_stage=excluded.last_stage,
                last_error=excluded.last_error,
                updated_at_utc=excluded.updated_at_utc
            """,
            (server_id, 1 if cur.get("enabled") else 0, _iso(cursor_utc), cycle_count, empty_count, now, last_stage, last_error, now),
        )
        conn.commit()
        return cycle_count

    def can_call_groq(self, server_id: str, rule_id: str, source_ip: str | None, cfg: AgentConfig) -> tuple[bool, str | None]:
        now = _utcnow()
        source_key = str(source_ip or "none")
        cooldown_cutoff = _iso(now - timedelta(seconds=cfg.investigation_cooldown_seconds))
        hour_cutoff = _iso(now - timedelta(hours=1))
        conn = self._db()

        # Prune old rows (> 24h)
        conn.execute("DELETE FROM groq_budget_log WHERE called_at_utc < ?", (_iso(now - timedelta(hours=24)),))
        conn.commit()

        recent_same = conn.execute(
            """
            SELECT COUNT(*) FROM groq_budget_log
            WHERE server_id = ? AND rule_id = ? AND source_key = ? AND called_at_utc >= ?
            """,
            (server_id, rule_id, source_key, cooldown_cutoff),
        ).fetchone()[0]
        if recent_same > 0:
            return False, f"Cooldown active ({cfg.investigation_cooldown_seconds}s) for ({server_id}, {rule_id}, {source_key})"

        minute_cutoff = _iso(now - timedelta(minutes=1))
        minute_count = conn.execute(
            "SELECT COUNT(*) FROM groq_budget_log WHERE called_at_utc >= ?", (minute_cutoff,)
        ).fetchone()[0]
        if minute_count >= cfg.ai_per_minute_budget:
            return False, f"manual review: AI per-minute budget ({minute_count}/{cfg.ai_per_minute_budget} calls/min)"

        hourly_count = conn.execute(
            "SELECT COUNT(*) FROM groq_budget_log WHERE called_at_utc >= ?", (hour_cutoff,)
        ).fetchone()[0]
        if hourly_count >= cfg.investigation_hourly_budget:
            return False, f"manual review: AI budget ({hourly_count}/{cfg.investigation_hourly_budget} calls in last hour)"
        return True, None

    def record_groq_call(self, server_id: str, rule_id: str, source_ip: str | None) -> None:
        conn = self._db()
        conn.execute(
            "INSERT INTO groq_budget_log(server_id, rule_id, source_key, called_at_utc) VALUES (?, ?, ?, ?)",
            (server_id, rule_id, str(source_ip or "none"), _iso()),
        )
        conn.commit()

    def save_incident_checkpoint(self, incident_id: str, server_id: str, status: str, state: dict[str, Any]) -> None:
        encoded = json.dumps(state, default=str)
        conn = self._db()
        conn.execute(
            """
            INSERT INTO incident_checkpoints(incident_id, server_id, status, state_json, updated_at_utc)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(incident_id) DO UPDATE SET
                status=excluded.status,
                state_json=excluded.state_json,
                updated_at_utc=excluded.updated_at_utc
            """,
            (incident_id, server_id, status, encoded, _iso()),
        )
        conn.commit()

    def load_incident_checkpoint(self, incident_id: str) -> dict[str, Any] | None:
        row = self._db().execute(
            "SELECT * FROM incident_checkpoints WHERE incident_id = ?", (incident_id,)
        ).fetchone()
        if row is None:
            return None
        return {
            "incident_id": row["incident_id"],
            "server_id": row["server_id"],
            "status": row["status"],
            "state": json.loads(row["state_json"]),
            "updated_at_utc": row["updated_at_utc"],
        }

    def save_incident_artifacts(
        self,
        *,
        incident_id: str,
        server_id: str,
        rule_id: str | None = None,
        severity: str | None = None,
        risk_score: float | None = None,
        source_ip: str | None = None,
        cycle_id: str | None = None,
        investigation: dict[str, Any] | None = None,
        script_plan: list[dict[str, Any]] | None = None,
        lint_report: dict[str, Any] | None = None,
        script_text: str | None = None,
        response_advice: dict[str, Any] | None = None,
        verification: dict[str, Any] | None = None,
        integrity_audit: dict[str, Any] | None = None,
        report_json: dict[str, Any] | None = None,
        report_md: str | None = None,
        agent_states: dict[str, Any] | None = None,
    ) -> None:
        now = _iso()
        existing = self._db().execute(
            "SELECT created_at_utc FROM incident_artifacts WHERE incident_id = ?", (incident_id,)
        ).fetchone()
        created = existing["created_at_utc"] if existing else now
        conn = self._db()
        conn.execute(
            """
            INSERT INTO incident_artifacts(
                incident_id, server_id, rule_id, severity, risk_score, source_ip, cycle_id,
                investigation_json, script_plan_json, lint_report_json, script_text,
                response_advice_json, verification_json, integrity_audit_json,
                report_json, report_md, agent_states_json, created_at_utc, updated_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(incident_id) DO UPDATE SET
                rule_id=COALESCE(excluded.rule_id, rule_id),
                severity=COALESCE(excluded.severity, severity),
                risk_score=COALESCE(excluded.risk_score, risk_score),
                source_ip=COALESCE(excluded.source_ip, source_ip),
                cycle_id=COALESCE(excluded.cycle_id, cycle_id),
                investigation_json=COALESCE(excluded.investigation_json, investigation_json),
                script_plan_json=COALESCE(excluded.script_plan_json, script_plan_json),
                lint_report_json=COALESCE(excluded.lint_report_json, lint_report_json),
                script_text=COALESCE(excluded.script_text, script_text),
                response_advice_json=COALESCE(excluded.response_advice_json, response_advice_json),
                verification_json=COALESCE(excluded.verification_json, verification_json),
                integrity_audit_json=COALESCE(excluded.integrity_audit_json, integrity_audit_json),
                report_json=COALESCE(excluded.report_json, report_json),
                report_md=COALESCE(excluded.report_md, report_md),
                agent_states_json=COALESCE(excluded.agent_states_json, agent_states_json),
                updated_at_utc=excluded.updated_at_utc
            """,
            (
                incident_id, server_id, rule_id, severity, risk_score, source_ip, cycle_id,
                json.dumps(investigation, default=str) if investigation is not None else None,
                json.dumps(script_plan, default=str) if script_plan is not None else None,
                json.dumps(lint_report, default=str) if lint_report is not None else None,
                script_text,
                json.dumps(response_advice, default=str) if response_advice is not None else None,
                json.dumps(verification, default=str) if verification is not None else None,
                json.dumps(integrity_audit, default=str) if integrity_audit is not None else None,
                json.dumps(report_json, default=str) if report_json is not None else None,
                report_md,
                json.dumps(agent_states, default=str) if agent_states is not None else None,
                created, now,
            ),
        )
        conn.commit()

    def get_incident_artifacts(self, incident_id: str) -> dict[str, Any] | None:
        row = self._db().execute(
            "SELECT * FROM incident_artifacts WHERE incident_id = ?", (incident_id,)
        ).fetchone()
        if row is None:
            return None
        def _ld(v: str | None) -> Any:
            return json.loads(v) if v else None
        return {
            "incident_id": row["incident_id"],
            "server_id": row["server_id"],
            "rule_id": row["rule_id"],
            "severity": row["severity"],
            "risk_score": row["risk_score"],
            "source_ip": row["source_ip"],
            "cycle_id": row["cycle_id"],
            "investigation": _ld(row["investigation_json"]),
            "script_plan": _ld(row["script_plan_json"]),
            "lint_report": _ld(row["lint_report_json"]),
            "script_text": row["script_text"] or "",
            "response_advice": _ld(row["response_advice_json"]),
            "verification": _ld(row["verification_json"]),
            "integrity_audit": _ld(row["integrity_audit_json"]),
            "report_json": _ld(row["report_json"]),
            "report_md": row["report_md"] or "",
            "agent_states": _ld(row["agent_states_json"]) or {},
            "created_at_utc": row["created_at_utc"],
            "updated_at_utc": row["updated_at_utc"],
        }

    def list_reports(
        self,
        *,
        server_id: str | None = None,
        severity: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses = ["report_json IS NOT NULL"]
        params: list[Any] = []
        if server_id:
            clauses.append("server_id = ?")
            params.append(server_id)
        if severity:
            clauses.append("LOWER(severity) = LOWER(?)")
            params.append(severity)
        sql = f"""
            SELECT incident_id, server_id, rule_id, severity, risk_score, source_ip,
                   lint_report_json, verification_json, integrity_audit_json, updated_at_utc
            FROM incident_artifacts
            WHERE {' AND '.join(clauses)}
            ORDER BY updated_at_utc DESC
            LIMIT ?
        """
        params.append(int(limit))
        rows = self._db().execute(sql, tuple(params)).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            lint = json.loads(r["lint_report_json"]) if r["lint_report_json"] else {}
            ver = json.loads(r["verification_json"]) if r["verification_json"] else {}
            ia = json.loads(r["integrity_audit_json"]) if r["integrity_audit_json"] else {}
            out.append({
                "incident_id": r["incident_id"],
                "server_id": r["server_id"],
                "rule_id": r["rule_id"],
                "severity": r["severity"],
                "risk_score": r["risk_score"],
                "source_ip": r["source_ip"],
                "verification_status": ver.get("status") if isinstance(ver, dict) else None,
                "verification_score": ver.get("score") if isinstance(ver, dict) else None,
                "integrity_status": ia.get("status") if isinstance(ia, dict) else None,
                "script_available": bool(isinstance(lint, dict) and lint.get("passed") and not lint.get("withheld")),
                "updated_at_utc": r["updated_at_utc"],
            })
        return out

    def list_agent_states_by_incident(self, server_id: str | None = None) -> dict[str, dict[str, Any]]:
        if server_id:
            rows = self._db().execute(
                "SELECT incident_id, agent_states_json FROM incident_artifacts WHERE server_id = ?", (server_id,)
            ).fetchall()
        else:
            rows = self._db().execute("SELECT incident_id, agent_states_json FROM incident_artifacts").fetchall()
        return {r["incident_id"]: (json.loads(r["agent_states_json"]) if r["agent_states_json"] else {}) for r in rows}

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None


class WatchState(TypedDict, total=False):
    cycle_id: str
    server_id: str
    cursor_utc: datetime | None
    new_cursor_utc: datetime
    strictly_new_events: int
    monitoring_evidence: dict[str, Any]
    detection_output: dict[str, Any]
    findings_to_dispatch: list[dict[str, Any]]
    dispatched_incident_ids: list[str]
    errors: list[str]


class IncidentState(TypedDict, total=False):
    cycle_id: str
    incident_id: str
    server_id: str
    finding: dict[str, Any]
    monitoring_evidence: dict[str, Any]
    investigation_report: dict[str, Any] | None
    investigation_model: str | None
    investigation_skipped_reason: str | None
    investigation_failed: bool
    response_output: dict[str, Any] | None
    response_action_id: str | None
    approval_status: str | None
    approval_record: dict[str, Any] | None
    action_executed: bool
    verification_output: dict[str, Any] | None
    integrity_audit: dict[str, Any] | None
    final_report: dict[str, Any] | None
    final_report_markdown: str | None
    agents: list[dict[str, Any]]
    errors: list[str]


class FiveAgentLoopManager:
    """Manages continuous per-server watch loops and async incident pipelines."""

    def __init__(self, config: AgentConfig | None = None, store: LoopStateStore | None = None) -> None:
        self.config = config or load_agent_config()
        self.store = store or LoopStateStore(self.config.checkpoint_db_path)
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._incident_tasks: dict[str, asyncio.Task[None]] = {}
        self._live_status: dict[str, dict[str, Any]] = {}
        self._last_empty_persist: dict[str, float] = {}
        self._last_dispatch_at: dict[str, float] = {}
        self._last_dispatch_meta: dict[str, dict[str, Any]] = {}
        self._latest_pipeline: dict[str, dict[str, Any]] = {}
        self._latest_clean_agents: dict[str, list[dict[str, Any]]] = {}
        self._ai_sem = asyncio.Semaphore(self.config.ai_queue_concurrency)
        self._ai_queue_depth = 0
        self._recurrence_watches: dict[str, dict[str, Any]] = {}
        self._last_ws_emit: dict[str, float] = {}

    async def _broadcast_coalesced(self, msg_type: str, server_id: str, data: dict[str, Any], *, force: bool = False) -> None:
        key = f"{msg_type}:{server_id}"
        now_mono = time.perf_counter()
        if not force and (now_mono - self._last_ws_emit.get(key, -999.0)) < 0.1:
            return
        self._last_ws_emit[key] = now_mono
        await dashboard_hub.broadcast_dashboard({"type": msg_type, "timestamp": _iso(), "data": data})

    async def _broadcast_stage(self, server_id: str, stage: str, state: str, **extra: Any) -> None:
        # Strict isolation: 24/7 watch NEVER emits scan.updated, agent.run or agent.stage
        # so manual scan cards never flicker from background watch cycles.
        return None

    async def expire_stale_approvals(self) -> int:
        """Mark pending ResponseAction proposals past ``expires_at`` as ``expired``."""
        now = _utcnow()
        expired_count = 0
        async with SessionLocal() as session:
            rows = (await session.execute(
                select(ResponseAction).where(
                    ResponseAction.status == "proposed",
                    ResponseAction.expires_at <= now,
                )
            )).scalars().all()
            for action in rows:
                action.status = "expired"
                action.updated_at = now
                action.reason = action.reason or "Approval expired before human decision"
                expired_count += 1
            if expired_count:
                await session.commit()
        return expired_count

    async def _upsert_incident(self, server_id: str, finding: dict[str, Any], monitoring: dict[str, Any]) -> tuple[str, bool]:
        rule_id = str(finding.get("rule_id") or "unknown")
        source_ip = finding.get("source_ip")
        now = _utcnow()
        async with SessionLocal() as session:
            query = select(Incident).where(
                Incident.server_id == server_id,
                Incident.rule == rule_id,
                Incident.status.in_(["open", "investigating", "awaiting_approval", "responding"]),
            )
            query = query.where(Incident.source_ip.is_(None)) if source_ip is None else query.where(Incident.source_ip == source_ip)
            existing = (await session.execute(query)).scalar_one_or_none()
            is_new = existing is None
            if existing is None:
                inc = Incident(
                    server_id=server_id,
                    source_ip=source_ip,
                    rule=rule_id,
                    severity=str(finding.get("severity") or "medium"),
                    risk_score=float(finding.get("risk_score") or 0.0),
                    factors=dict(finding.get("detection_factors") or {}),
                    status="investigating",
                    first_seen=now,
                    last_seen=now,
                )
                session.add(inc)
                await session.flush()
            else:
                inc = existing
                inc.risk_score = max(float(inc.risk_score), float(finding.get("risk_score") or 0.0))
                inc.severity = str(finding.get("severity") or inc.severity)
                inc.factors = dict(finding.get("detection_factors") or inc.factors)
                inc.last_seen = now
            linked = set((await session.execute(select(IncidentEvent.event_id).where(IncidentEvent.incident_id == inc.id))).scalars().all())
            for eid in (finding.get("evidence_event_ids") or [])[:100]:
                if eid in linked:
                    continue
                ev = await session.get(SecurityEvent, str(eid))
                if ev is not None and ev.server_id == server_id:
                    session.add(IncidentEvent(incident_id=inc.id, event_id=ev.event_id))
            await session.commit()
            return inc.id, is_new

    def build_incident_graph(self):
        cfg = self.config

        async def node_investigation(state: IncidentState) -> dict[str, Any]:
            inc_id = state["incident_id"]
            server_id = state["server_id"]
            finding = state.get("finding") or {}
            monitoring = state.get("monitoring_evidence") or {}
            rule_id = str(finding.get("rule_id") or "")
            source_ip = finding.get("source_ip")
            agents = list(state.get("agents") or [])
            started_dt = _utcnow()
            t0 = time.perf_counter()

            allowed, budget_reason = self.store.can_call_groq(server_id, rule_id, source_ip, cfg)
            if not allowed:
                reason = budget_reason or "AI unavailable (rate limit/budget)"
                agents = [a for a in agents if a.get("name") != "investigation"]
                agents.append({"name": "investigation", "state": "skipped", "started_at": _iso(started_dt), "ended_at": _iso(), "duration_ms": 0.0, "skip_reason": reason})
                self.store.save_incident_checkpoint(inc_id, server_id, "manual_review_budget", {**state, "agents": agents, "investigation_skipped_reason": reason})
                self._persist_stage_artifact(inc_id, server_id, state.get("cycle_id"), finding, agents)
                self._update_latest_pipeline(server_id, inc_id, finding, agents, status="running")
                return {"investigation_report": None, "investigation_skipped_reason": reason, "investigation_failed": False, "agents": agents}

            # Bounded AI queue — loop keeps ticking at 1s while incident waits!
            self._ai_queue_depth += 1
            agents = [a for a in agents if a.get("name") != "investigation"]
            agents.append({"name": "investigation", "state": "queued", "started_at": _iso(started_dt), "current_step": f"Queued for Groq (+{self._ai_queue_depth})"})
            self._update_latest_pipeline(server_id, inc_id, finding, agents, status="queued")
            await self._broadcast_stage(server_id, "investigation", "queued", incident_id=inc_id, queue_depth=self._ai_queue_depth)

            try:
                async with self._ai_sem:
                    agents = [a for a in agents if a.get("name") != "investigation"]
                    agents.append({"name": "investigation", "state": "running", "started_at": _iso(), "current_step": "Investigating with Groq"})
                    self._update_latest_pipeline(server_id, inc_id, finding, agents, status="running")
                    await self._broadcast_stage(server_id, "investigation", "running", incident_id=inc_id)

                    rule_obj = get_rule(rule_id)
                    pack = build_evidence_pack(
                        finding=finding,
                        all_events=monitoring.get("events") or [],
                        metrics_summary=monitoring.get("metrics_summary") or {},
                        server_info=monitoring.get("server") or {},
                        window=monitoring.get("window") or {},
                        absent_telemetry=monitoring.get("absent_telemetry") or [],
                        rule_entry=rule_obj.to_dict() if rule_obj else None,
                        config=cfg,
                    )
                    self.store.record_groq_call(server_id, rule_id, source_ip)
                    async with SessionLocal() as session:
                        inv_out = await run_investigation(
                            InvestigationInput(
                                evidence_bundle=pack,
                                stored_events=[{k: v for k, v in ev.items() if k != "timestamp_dt"} for ev in (monitoring.get("events") or [])],
                                window_start_utc=(monitoring.get("window") or {}).get("start_utc"),
                                window_end_utc=(monitoring.get("window") or {}).get("end_utc"),
                                primary_source_ip=source_ip,
                            ),
                            config=cfg,
                            session=session,
                            server_id=server_id,
                        )
                        # Two-step safe script lint: ONLY structured script_plan is rendered & checked via bash -n
                        ev_targets = extract_evidence_targets(finding, monitoring.get("events") or [], monitoring.get("server") or {})
                        script_plan = list(inv_out.report.get("script_plan") or [])
                        rendered_script, lint_report = lint_and_render_script(
                            script_plan,
                            incident_id=inc_id,
                            rule_id=rule_id,
                            targets=ev_targets,
                            protected_ips=set(cfg.protected_ips),
                            allowlist=cfg.script_read_only_allowlist,
                            primary_ip=source_ip,
                            primary_user=finding.get("username"),
                        )
                        inv_report = dict(inv_out.report)
                        inv_report["suggested_bash_script"] = rendered_script
                        inv_report["script_lint"] = lint_report
                        inv_report["script_plan"] = script_plan
                        inv_report["incident_id"] = inc_id
                        inv_report["duration_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)

                        existing_inv = await session.get(Investigation, inc_id)
                        if existing_inv is None:
                            session.add(Investigation(incident_id=inc_id, report=inv_report, model=inv_out.model))
                        else:
                            existing_inv.report = inv_report
                            existing_inv.model = inv_out.model
                        session.add(AgentRun(
                            incident_id=inc_id, agent="investigation", status="completed",
                            step="Investigation complete", input={"rule_id": rule_id},
                            output=inv_report, started_at=started_dt, ended_at=_utcnow(),
                        ))
                        await session.commit()

                dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                agents = [a for a in agents if a.get("name") != "investigation"]
                agents.append({"name": "investigation", "state": "completed", "started_at": _iso(started_dt), "ended_at": _iso(), "duration_ms": dur_ms, "result": inv_report})
                self.store.save_incident_artifacts(
                    incident_id=inc_id, server_id=server_id, rule_id=rule_id,
                    severity=finding.get("severity"), risk_score=finding.get("risk_score"),
                    source_ip=source_ip, cycle_id=state.get("cycle_id"),
                    investigation=inv_report, script_plan=script_plan, lint_report=lint_report,
                    script_text=rendered_script,
                    agent_states={a["name"]: a["state"] for a in agents},
                )
                self._update_latest_pipeline(server_id, inc_id, finding, agents, status="running")
                await self._broadcast_stage(server_id, "investigation", "completed", incident_id=inc_id, duration_ms=dur_ms)
                await self._broadcast_coalesced("investigation.ready", server_id, {"incident_id": inc_id, "server_id": server_id, "lint": lint_report}, force=True)
                return {"investigation_report": inv_report, "investigation_model": inv_out.model, "investigation_failed": False, "agents": agents}
            except Exception as exc:
                dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                err = f"AI unavailable: {exc}"
                logger.exception("Incident %s investigation failed", inc_id)
                agents = [a for a in agents if a.get("name") != "investigation"]
                agents.append({"name": "investigation", "state": "failed", "started_at": _iso(started_dt), "ended_at": _iso(), "duration_ms": dur_ms, "error": err})
                self._persist_stage_artifact(inc_id, server_id, state.get("cycle_id"), finding, agents)
                self._update_latest_pipeline(server_id, inc_id, finding, agents, status="running")
                await self._broadcast_stage(server_id, "investigation", "failed", incident_id=inc_id, error=err)
                return {"investigation_report": None, "investigation_failed": True, "errors": list(state.get("errors") or []) + [err], "agents": agents}
            finally:
                self._ai_queue_depth = max(0, self._ai_queue_depth - 1)

        async def node_response(state: IncidentState) -> dict[str, Any]:
            inc_id = state["incident_id"]
            server_id = state["server_id"]
            finding = state.get("finding") or {}
            monitoring = state.get("monitoring_evidence") or {}
            report = state.get("investigation_report")
            agents = list(state.get("agents") or [])
            started_dt = _utcnow()

            if state.get("investigation_failed") or state.get("investigation_skipped_reason") or not isinstance(report, dict):
                reason = state.get("investigation_skipped_reason") or "AI investigation unavailable; no automated response proposed."
                resp_res = {"recommendation": "none", "targetIp": finding.get("source_ip"), "policy": "manual_review", "reason": reason}
                agents.append({"name": "response", "state": "skipped", "started_at": _iso(started_dt), "ended_at": _iso(), "skip_reason": reason, "result": resp_res})
                return {"response_output": resp_res, "response_action_id": None, "agents": agents}

            server_info = monitoring.get("server") or {}
            server_ips = [server_info["ip"]] if server_info.get("ip") else []
            all_events = monitoring.get("events") or []
            ev_ids = set(str(x) for x in (finding.get("evidence_event_ids") or []))
            incident_ips = list({str(e.get("source_ip")) for e in all_events if e.get("source_ip") and (not ev_ids or str(e.get("event_id")) in ev_ids)})
            source_ip = finding.get("source_ip")
            prior_ok = sum(1 for e in all_events if e.get("type") == "ssh_auth_success" and source_ip and e.get("source_ip") == source_ip)
            rec = str(report.get("recommendation") or "none")
            ev_ok = bool(report.get("evidence_sufficient_for_response", False)) and not bool(report.get("low_evidence", False))

            out = run_response(
                ResponseInput(
                    recommendation=rec, source_ip=source_ip, server_ips=server_ips,
                    incident_event_ips=incident_ips, risk_score=float(finding.get("risk_score") or 0.0),
                    confidence=float(report.get("confidence") or 0.0),
                    evidence_sufficient_for_response=ev_ok, prior_successful_logins=prior_ok,
                    incident_id=inc_id, duration_seconds=cfg.block_duration_seconds,
                ),
                config=cfg,
            )
            await self._broadcast_stage(server_id, "response", "running", incident_id=inc_id)
            t0_resp = time.perf_counter()
            agents = [a for a in agents if a.get("name") != "response"]
            agents.append({"name": "response", "state": "running", "started_at": _iso(started_dt), "current_step": "Generating Groq response guidance"})
            self._update_latest_pipeline(server_id, inc_id, finding, agents, status="running")

            bash_script = str(report.get("suggested_bash_script") or "")
            prelim_dec = "RESPOND_WITH_APPROVAL" if (out.permitted and rec == "block_ip" and source_ip) else str(out.selected_action or rec).upper()
            ai_suggestions = await generate_response_suggestions(
                finding=finding,
                investigation_report=report,
                policy_decision=prelim_dec,
                policy_reason=str(out.policy_error or report.get("recommendation_reason") or ""),
                server_info=server_info,
                events=all_events,
                config=cfg,
                use_playbook_fallback=True,
            )
            dur_resp = round((time.perf_counter() - t0_resp) * 1000.0, 2)
            resp_state_label = "completed"
            resp_res = {
                "recommendation": rec,
                "decision": prelim_dec,
                "selected_action": out.selected_action,
                "targetIp": source_ip,
                "policy": out.policy_error or "advisory_only",
                "reason": out.policy_error or str(report.get("recommendation_reason") or "Advisory guidance produced."),
                "utility": out.utility,
                "utility_table": out.utility_table,
                "suggested_bash_script": bash_script,
                "script_lint": report.get("script_lint"),
                "ai_suggestions": ai_suggestions,
                "response_advice": ai_suggestions,
                "duration_ms": dur_resp,
                "auto_executed": False,
            }
            agents = [a for a in agents if a.get("name") != "response"]
            agents.append({"name": "response", "state": resp_state_label, "started_at": _iso(started_dt), "ended_at": _iso(), "duration_ms": dur_resp, "result": resp_res})
            self.store.save_incident_artifacts(
                incident_id=inc_id, server_id=server_id, rule_id=finding.get("rule_id"),
                severity=finding.get("severity"), risk_score=finding.get("risk_score"),
                source_ip=source_ip, cycle_id=state.get("cycle_id"),
                response_advice=ai_suggestions,
                agent_states={a["name"]: a["state"] for a in agents},
            )
            self._update_latest_pipeline(server_id, inc_id, finding, agents, status="running")
            await self._broadcast_stage(server_id, "response", resp_state_label, incident_id=inc_id, duration_ms=dur_resp)
            await self._broadcast_coalesced("response.ready", server_id, {"incident_id": inc_id, "server_id": server_id, "source": ai_suggestions.get("source"), "status": ai_suggestions.get("status")}, force=True)
            return {"response_output": resp_res, "response_action_id": None, "agents": agents}

        async def node_integrity_and_report(state: IncidentState) -> dict[str, Any]:
            inc_id = state["incident_id"]
            server_id = state["server_id"]
            finding = state.get("finding") or {}
            monitoring = state.get("monitoring_evidence") or {}
            agents = list(state.get("agents") or [])
            resp_out = state.get("response_output") if isinstance(state.get("response_output"), dict) else {}
            inv_rep = state.get("investigation_report") if isinstance(state.get("investigation_report"), dict) else {}
            t0_ver = time.perf_counter()
            prom_ok: bool | None = None
            if cfg.prometheus_url:
                prom_ok = (await get_prometheus_summary("cpu_usage", config=cfg)).get("status") == "ok"

            await self._broadcast_stage(server_id, "verification", "running", incident_id=inc_id)
            agents = [a for a in agents if a.get("name") != "verification"]
            agents.append({"name": "verification", "state": "running", "started_at": _iso(), "current_step": "Verifying V1-V6 & integrity"})
            self._update_latest_pipeline(server_id, inc_id, finding, agents, status="running")

            # Start live recurrence watch (V5)
            started_watch = time.time()
            watch_secs = int(cfg.recurrence_watch_seconds)
            rec_state = {
                "incident_id": inc_id,
                "server_id": server_id,
                "rule_id": str(finding.get("rule_id") or ""),
                "source_ip": finding.get("source_ip"),
                "status": "watching",
                "started_at_epoch": started_watch,
                "watch_seconds": watch_secs,
                "seconds_remaining": watch_secs,
                "new_events_seen": 0,
            }
            self._recurrence_watches[inc_id] = rec_state

            ver_v1_v6 = verify_response_v1_to_v6(
                finding=finding,
                investigation_report=inv_rep if inv_rep else None,
                response_advice=resp_out.get("ai_suggestions") if isinstance(resp_out.get("ai_suggestions"), dict) else None,
                script_text=str(resp_out.get("suggested_bash_script") or inv_rep.get("suggested_bash_script") or ""),
                lint_report=inv_rep.get("script_lint") if isinstance(inv_rep.get("script_lint"), dict) else resp_out.get("script_lint"),
                events=monitoring.get("events") or [],
                server_info=monitoring.get("server") or {},
                recurrence=rec_state,
                config=cfg,
            )

            audit = run_integrity_audit(
                agents=agents, server_id=server_id, monitoring_evidence=monitoring,
                findings=[finding] if finding else [],
                investigation_report=state.get("investigation_report"),
                response_actions=[],
                prometheus_reachable=prom_ok, config=cfg,
            )
            rep_json, rep_md = build_final_report(
                scan_id=state.get("cycle_id") or inc_id,
                monitoring_evidence=monitoring,
                detection_result={"threat_detected": True, "severity": finding.get("severity", "medium"), "risk_score": finding.get("risk_score", 0.0), "findings": [finding] if finding else [], "category_states": []},
                investigation_report=state.get("investigation_report"),
                response_result=resp_out,
                verification_result=ver_v1_v6,
                integrity_audit=audit,
                approval_record=state.get("approval_record"),
                response_advice_verification=ver_v1_v6,
                errors=state.get("errors") or [],
            )
            dur_ver = round((time.perf_counter() - t0_ver) * 1000.0, 2)
            ver_result = {
                **ver_v1_v6,
                "detailed_status": ver_v1_v6["status"],
                "response_advice_verification": ver_v1_v6,
                "integrity_audit": audit,
                "duration_ms": dur_ver,
                "final_report": {
                    "executive_summary": rep_json.get("executive_summary"),
                    "response_verification": ver_v1_v6,
                    "integrity_status": audit.get("status"),
                    "markdown": rep_md,
                },
            }
            agents = [a for a in agents if a.get("name") != "verification"]
            agents.append({
                "name": "verification",
                "state": "completed",
                "started_at": _iso(),
                "ended_at": _iso(),
                "duration_ms": dur_ver,
                "current_step": f"{ver_v1_v6.get('status')} | Integrity: {audit.get('status')}",
                "result": ver_result,
            })
            self.store.save_incident_artifacts(
                incident_id=inc_id, server_id=server_id, rule_id=finding.get("rule_id"),
                severity=finding.get("severity"), risk_score=finding.get("risk_score"),
                source_ip=finding.get("source_ip"), cycle_id=state.get("cycle_id"),
                investigation=inv_rep if inv_rep else None,
                script_plan=inv_rep.get("script_plan") if isinstance(inv_rep.get("script_plan"), list) else None,
                lint_report=inv_rep.get("script_lint") if isinstance(inv_rep.get("script_lint"), dict) else None,
                script_text=str(inv_rep.get("suggested_bash_script") or ""),
                response_advice=resp_out.get("ai_suggestions") if isinstance(resp_out.get("ai_suggestions"), dict) else None,
                verification=ver_result,
                integrity_audit=audit,
                report_json=rep_json,
                report_md=rep_md,
                agent_states={a["name"]: a["state"] for a in agents},
            )
            self.store.save_incident_checkpoint(inc_id, server_id, "completed", {**state, "agents": agents, "integrity_audit": audit, "final_report": rep_json, "verification_output": ver_result})
            self._update_latest_pipeline(server_id, inc_id, finding, agents, status="completed", final_report=rep_json)
            await self._broadcast_stage(server_id, "verification", "completed", incident_id=inc_id, duration_ms=dur_ver)
            await self._broadcast_coalesced("verification.update", server_id, {"incident_id": inc_id, "server_id": server_id, "status": ver_v1_v6["status"], "recurrence": rec_state}, force=True)
            await self._broadcast_coalesced("report.ready", server_id, {"incident_id": inc_id, "server_id": server_id, "integrity_status": audit.get("status"), "response_verification_status": ver_v1_v6.get("status")}, force=True)
            return {"verification_output": ver_result, "integrity_audit": audit, "final_report": rep_json, "final_report_markdown": rep_md, "agents": agents}

        g = StateGraph(IncidentState)
        g.add_node("investigation", node_investigation)
        g.add_node("response", node_response)
        g.add_node("integrity_and_report", node_integrity_and_report)
        g.add_edge(START, "investigation")
        g.add_edge("investigation", "response")
        g.add_conditional_edges(
            "response",
            lambda s: END if s.get("approval_status") == "proposed" and s.get("response_action_id") else "integrity_and_report",
            {END: END, "integrity_and_report": "integrity_and_report"},
        )
        g.add_edge("integrity_and_report", END)
        return g.compile()

    def build_watch_graph(self):
        cfg = self.config

        async def node_monitor(state: WatchState) -> dict[str, Any]:
            server_id = state["server_id"]
            await self._broadcast_stage(server_id, "monitor", "running", cycle_id=state["cycle_id"])
            async with SessionLocal() as session:
                evidence, new_cursor, strictly_new = await load_incremental_batch(
                    session,
                    server_id,
                    last_cursor_utc=state.get("cursor_utc"),
                    lookback_seconds=max(cfg.ssh_spray_window_seconds, cfg.syn_scan_window_seconds),
                    config=cfg,
                )
            await dashboard_hub.broadcast_dashboard({
                "type": "monitor.stats",
                "timestamp": _iso(),
                "data": build_monitor_stats_payload(evidence),
            })
            return {
                "monitoring_evidence": evidence,
                "new_cursor_utc": new_cursor,
                "strictly_new_events": strictly_new,
            }

        async def node_detection(state: WatchState) -> dict[str, Any]:
            server_id = state["server_id"]
            monitoring = state.get("monitoring_evidence") or {}
            if state.get("strictly_new_events", 0) == 0 and not monitoring.get("heartbeat_silence_detected"):
                return {
                    "detection_output": {"threat_detected": False, "findings": []},
                    "findings_to_dispatch": [],
                }
            await self._broadcast_stage(server_id, "detection", "running", cycle_id=state["cycle_id"])
            det: DetectionOutput = await asyncio.to_thread(
                detect_window_findings,
                events=monitoring.get("events") or [],
                metrics=monitoring.get("metrics") or [],
                baseline_metrics=monitoring.get("baseline_metrics") or [],
                server=monitoring.get("server") or {},
                heartbeat_silence_detected=bool(monitoring.get("heartbeat_silence_detected")),
                seq_gaps=monitoring.get("seq_gaps") or (),
                config=cfg,
            )
            return {
                "detection_output": det.model_dump(),
                "findings_to_dispatch": list(det.findings) if det.threat_detected else [],
            }

        async def node_dispatch(state: WatchState) -> dict[str, Any]:
            server_id = state["server_id"]
            findings = state.get("findings_to_dispatch") or []
            monitoring = state.get("monitoring_evidence") or {}
            dispatched: list[str] = []
            now_mono = asyncio.get_running_loop().time()
            redispatch_cooldown = max(60.0, float(cfg.investigation_cooldown_seconds))
            sev_rank = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
            for finding in findings:
                inc_id, is_new = await self._upsert_incident(server_id, finding, monitoring)
                if not cfg.watch_auto_investigate:
                    # Incident persisted for Incident Feed & strip count only; never triggers AI or cards automatically
                    continue
                ev_count = len(finding.get("evidence_event_ids") or [])
                cur_sev = sev_rank.get(str(finding.get("severity") or "low").lower(), 1)
                if not is_new:
                    if inc_id in self._incident_tasks and not self._incident_tasks[inc_id].done():
                        continue
                    prev_meta = self._last_dispatch_meta.get(inc_id) or {}
                    last_disp = self._last_dispatch_at.get(inc_id)
                    sev_increased = cur_sev > int(prev_meta.get("sev_rank", -1))
                    ev_delta = (ev_count - int(prev_meta.get("ev_count", 0))) >= cfg.investigation_reinvestigate_event_delta
                    cooldown_passed = (last_disp is None) or ((now_mono - last_disp) >= redispatch_cooldown)
                    if not (sev_increased or ev_delta or cooldown_passed):
                        continue
                self._last_dispatch_at[inc_id] = now_mono
                self._last_dispatch_meta[inc_id] = {"sev_rank": cur_sev, "ev_count": ev_count}
                dispatched.append(inc_id)
                init_state: IncidentState = {
                    "cycle_id": state["cycle_id"],
                    "incident_id": inc_id,
                    "server_id": server_id,
                    "finding": finding,
                    "monitoring_evidence": monitoring,
                    "agents": [
                        {"name": "monitor", "state": "completed", "started_at": _iso(), "ended_at": _iso(), "result": monitor_metadata_summary(monitoring)},
                        {"name": "detection", "state": "completed", "started_at": _iso(), "ended_at": _iso(), "result": finding},
                    ],
                    "errors": [],
                }
                self._update_latest_pipeline(server_id, inc_id, finding, init_state["agents"], status="queued")
                inc_graph = self.build_incident_graph()
                self._incident_tasks[inc_id] = asyncio.create_task(inc_graph.ainvoke(init_state))
            return {"dispatched_incident_ids": dispatched}

        g = StateGraph(WatchState)
        g.add_node("monitor", node_monitor)
        g.add_node("detection", node_detection)
        g.add_node("dispatch", node_dispatch)
        g.add_edge(START, "monitor")
        g.add_edge("monitor", "detection")
        g.add_edge("detection", "dispatch")
        g.add_edge("dispatch", END)
        return g.compile()

    async def _update_recurrence_watches(self, server_id: str, monitoring: dict[str, Any], findings: list[dict[str, Any]]) -> None:
        now_ep = time.time()
        to_finish: list[str] = []
        for inc_id, rec in list(self._recurrence_watches.items()):
            if rec.get("server_id") != server_id or rec.get("status") != "watching":
                continue
            elapsed = max(0.0, now_ep - float(rec.get("started_at_epoch") or now_ep))
            remaining = max(0, int(round(float(rec.get("watch_seconds") or 120) - elapsed)))
            rec["seconds_remaining"] = remaining
            matching = [
                f for f in findings
                if str(f.get("rule_id") or "") == str(rec.get("rule_id") or "")
                and (not rec.get("source_ip") or f.get("source_ip") == rec.get("source_ip"))
            ]
            if matching:
                rec["new_events_seen"] = int(rec.get("new_events_seen") or 0) + sum(len(m.get("evidence_event_ids") or []) for m in matching)
                rec["status"] = "recurring"
                to_finish.append(inc_id)
            elif remaining <= 0:
                rec["status"] = "not_seen"
                to_finish.append(inc_id)
            else:
                await self._broadcast_coalesced("verification.update", server_id, {"incident_id": inc_id, "server_id": server_id, "recurrence": dict(rec)})
        for inc_id in to_finish:
            rec = self._recurrence_watches[inc_id]
            art = self.store.get_incident_artifacts(inc_id)
            if art and isinstance(art.get("verification"), dict):
                ver = dict(art["verification"])
                ver["recurrence"] = dict(rec)
                for chk in ver.get("checks") or []:
                    if chk.get("check_id") == "V5":
                        chk["result"] = False if rec["status"] == "recurring" else True
                        chk["status"] = "FAIL" if rec["status"] == "recurring" else "PASS"
                        chk["detail"] = (
                            f"Recurring: {rec['new_events_seen']} new matching event(s) arrived during watch."
                            if rec["status"] == "recurring"
                            else f"Not seen for {rec['watch_seconds']}s. No recurrence is not proof of remediation."
                        )
                self.store.save_incident_artifacts(incident_id=inc_id, server_id=server_id, verification=ver)
                lp = self._latest_pipeline.get(server_id)
                if lp and lp.get("incident_id") == inc_id:
                    for ag in lp.get("agents") or []:
                        if ag.get("name") == "verification":
                            ag["result"] = ver
            await self._broadcast_coalesced("verification.update", server_id, {"incident_id": inc_id, "server_id": server_id, "recurrence": dict(rec)}, force=True)

    async def run_single_cycle(self, server_id: str) -> dict[str, Any]:
        """Run one non-blocking tick of the watch graph for ``server_id``."""
        t_cycle = time.perf_counter()
        await self.expire_stale_approvals()
        ctrl = self.store.get_control(server_id)
        cursor_dt = _parse_iso(ctrl.get("cursor_utc"))
        cycle_id = f"cycle-{uuid.uuid4().hex[:12]}"
        graph = self.build_watch_graph()
        try:
            result = await graph.ainvoke({
                "cycle_id": cycle_id,
                "server_id": server_id,
                "cursor_utc": cursor_dt,
                "errors": [],
            })
            cycle_ms = round((time.perf_counter() - t_cycle) * 1000.0, 2)
            monitoring = result.get("monitoring_evidence") or {}
            det_out = result.get("detection_output") or {}
            findings = list(result.get("findings_to_dispatch") or [])
            dispatched = result.get("dispatched_incident_ids") or []
            new_cursor = result.get("new_cursor_utc") or _utcnow()
            strictly_new = int(result.get("strictly_new_events") or 0)
            empty = not dispatched

            await self._update_recurrence_watches(server_id, monitoring, findings)

            # Update lightweight in-memory clean-cycle agents so cards never sit stuck at "Waiting"
            now_iso = _iso()
            if empty:
                clean_reason = "No threat detected this cycle."
                self._latest_clean_agents[server_id] = [
                    {"name": "monitor", "state": "completed", "started_at": now_iso, "ended_at": now_iso, "duration_ms": cycle_ms, "result": monitor_metadata_summary(monitoring)},
                    {"name": "detection", "state": "completed", "started_at": now_iso, "ended_at": now_iso, "result": {**det_out, "findings": det_out.get("findings") or [], "severity": det_out.get("severity") or "informational"}},
                    {"name": "investigation", "state": "skipped", "current_step": clean_reason, "skip_reason": clean_reason},
                    {"name": "response", "state": "skipped", "current_step": clean_reason, "skip_reason": clean_reason},
                    {"name": "verification", "state": "skipped", "current_step": clean_reason, "skip_reason": clean_reason},
                ]

            now_mono = asyncio.get_running_loop().time()
            should_persist = (not empty) or (strictly_new > 0) or (now_mono - self._last_empty_persist.get(server_id, -999.0) >= self.config.loop_summary_persist_seconds)
            if should_persist:
                cycle_count = self.store.update_tick(
                    server_id,
                    cursor_utc=new_cursor,
                    empty=empty,
                    last_stage="dispatched" if dispatched else "idle",
                    last_error=None,
                )
                if empty and strictly_new == 0:
                    self._last_empty_persist[server_id] = now_mono
            else:
                prev_count = int((self._live_status.get(server_id) or {}).get("cycle_count") or ctrl.get("cycle_count") or 0)
                cycle_count = prev_count + 1
            status = {
                "server_id": server_id,
                "cycle_id": cycle_id,
                "cycle_count": cycle_count,
                "cycle_duration_ms": cycle_ms,
                "empty_cycle": empty,
                "strictly_new_events": strictly_new,
                "threats_this_cycle": len(findings),
                "ai_queue_depth": self._ai_queue_depth,
                "dispatched_incident_ids": dispatched,
                "monitoring_degraded": bool(monitoring.get("monitoring_degraded")),
                "cursor_utc": _iso(new_cursor),
                "tick_at_utc": now_iso,
            }
            self._live_status[server_id] = status
            watch_payload = {**status, "run_kind": "watch"}
            await self._broadcast_coalesced("watch.tick", server_id, watch_payload)
            return status
        except Exception as exc:
            logger.exception("Watch cycle failed for server %s", server_id)
            self.store.update_tick(server_id, cursor_utc=cursor_dt or _utcnow(), empty=True, last_stage="error", last_error=str(exc))
            raise

    async def _loop_runner(self, server_id: str) -> None:
        while self.store.get_control(server_id).get("enabled"):
            try:
                await self.run_single_cycle(server_id)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Loop tick error for server %s", server_id)
            await asyncio.sleep(self.config.loop_tick_seconds)

    def start_loop(self, server_id: str) -> dict[str, Any]:
        self.store.set_enabled(server_id, True)
        existing = self._tasks.get(server_id)
        if existing is None or existing.done():
            self._tasks[server_id] = asyncio.create_task(self._loop_runner(server_id))
        return self.get_loop_status(server_id)

    def pause_loop(self, server_id: str) -> dict[str, Any]:
        self.store.set_enabled(server_id, False)
        task = self._tasks.pop(server_id, None)
        if task is not None and not task.done():
            task.cancel()
        return self.get_loop_status(server_id)

    def _update_latest_pipeline(
        self,
        server_id: str,
        incident_id: str,
        finding: dict[str, Any],
        agents: list[dict[str, Any]],
        *,
        status: str,
        final_report: dict[str, Any] | None = None,
    ) -> None:
        ordered = ("monitor", "detection", "investigation", "response", "verification")
        by_name = {str(a.get("name")): a for a in agents if a.get("name")}
        full_agents = [by_name.get(name, {"name": name, "state": "waiting"}) for name in ordered]
        self._latest_pipeline[server_id] = {
            "incident_id": incident_id,
            "rule_id": finding.get("rule_id"),
            "severity": finding.get("severity"),
            "risk_score": finding.get("risk_score"),
            "status": status,
            "updated_at_utc": _iso(),
            "agents": full_agents,
            "final_report": final_report,
        }

    def _persist_stage_artifact(self, inc_id: str, server_id: str, cycle_id: str | None, finding: dict[str, Any], agents: list[dict[str, Any]]) -> None:
        self.store.save_incident_artifacts(
            incident_id=inc_id,
            server_id=server_id,
            rule_id=finding.get("rule_id"),
            severity=finding.get("severity"),
            risk_score=finding.get("risk_score"),
            source_ip=finding.get("source_ip"),
            cycle_id=cycle_id,
            agent_states={str(a.get("name")): str(a.get("state")) for a in agents if a.get("name")},
        )

    def get_latest_snapshot(self, server_id: str) -> dict[str, Any]:
        """Full snapshot for ``GET /api/v1/loop/latest`` and WS reconnect push."""
        status = self.get_loop_status(server_id)
        pipeline = self._latest_pipeline.get(server_id)
        clean_agents = self._latest_clean_agents.get(server_id)
        # Fallback to latest persisted artifact on restart so refresh never loses last run
        if pipeline is None:
            recent = self.store.list_reports(server_id=server_id, limit=1)
            if recent:
                art = self.store.get_incident_artifacts(recent[0]["incident_id"])
                if art:
                    st_map = art.get("agent_states") or {}
                    pipeline = {
                        "incident_id": art["incident_id"],
                        "rule_id": art["rule_id"],
                        "severity": art["severity"],
                        "risk_score": art["risk_score"],
                        "status": "completed",
                        "updated_at_utc": art["updated_at_utc"],
                        "agents": [
                            {"name": "monitor", "state": st_map.get("monitor", "completed")},
                            {"name": "detection", "state": st_map.get("detection", "completed"), "result": {"rule_id": art["rule_id"], "severity": art["severity"], "risk_score": art["risk_score"], "source_ip": art["source_ip"], "findings": [{}]}},
                            {"name": "investigation", "state": st_map.get("investigation", "completed"), "result": art["investigation"]},
                            {"name": "response", "state": st_map.get("response", "completed"), "result": {"ai_suggestions": art["response_advice"], "response_advice": art["response_advice"], "suggested_bash_script": art["script_text"], "script_lint": art["lint_report"]}},
                            {"name": "verification", "state": st_map.get("verification", "completed"), "result": art["verification"]},
                        ],
                        "final_report": art["report_json"],
                    }
                    self._latest_pipeline[server_id] = pipeline
        return {
            **status,
            "ai_queue_depth": self._ai_queue_depth,
            "latest_pipeline": pipeline,
            "clean_agents": clean_agents,
            "active_recurrence_watches": {
                k: v for k, v in self._recurrence_watches.items() if v.get("server_id") == server_id
            },
        }

    def get_loop_status(self, server_id: str) -> dict[str, Any]:
        ctrl = self.store.get_control(server_id)
        live = self._live_status.get(server_id) or {}
        running_task = self._tasks.get(server_id)
        return {
            **ctrl,
            "running": bool(running_task and not running_task.done()),
            "tick_interval_seconds": self.config.loop_tick_seconds,
            "live": live,
            "ai_queue_depth": self._ai_queue_depth,
            "active_incident_tasks": sum(1 for t in self._incident_tasks.values() if not t.done()),
            "latest_pipeline": self._latest_pipeline.get(server_id),
            "clean_agents": self._latest_clean_agents.get(server_id),
        }

    async def resume_persisted_loops(self) -> list[str]:
        started = []
        for server_id in self.store.list_enabled_servers():
            self.start_loop(server_id)
            started.append(server_id)
        return started

    async def shutdown(self) -> None:
        tasks = list(self._tasks.values()) + list(self._incident_tasks.values())
        self._tasks.clear()
        self._incident_tasks.clear()
        for t in tasks:
            if not t.done():
                t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self.store.close()


loop_manager = FiveAgentLoopManager()
