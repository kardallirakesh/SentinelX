"""LangGraph orchestration for SentinelX five-stage AI security scans.

Graph topology:
    START -> load_monitoring_evidence -> detection
    detection --no threat--> integrity_audit -> final_report -> END
    detection --threat-----> investigation -> response
    response --no action--> integrity_audit -> final_report -> END
    response --proposal---> wait_for_approval (persisted via ResponseAction + Scan.progress)
    wait_for_approval --denied--> integrity_audit -> final_report -> END
    wait_for_approval --approved--> execute_action -> verification -> integrity_audit -> final_report -> END

Preserves every existing REST, WebSocket (``scan.updated``), ``Scan.progress``,
and agent result key. Adds new fields strictly as optional extras. No schema changes.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph
from sqlalchemy import select

from app.agents.detection_agent import DetectionOutput, detect_window_findings
from app.agents.integrity import run_integrity_audit
from app.agents.investigation_agent import InvestigationInput, run_investigation
from app.agents.monitor import load_monitoring_evidence, monitor_metadata_summary
from app.agents.registry import get_rule
from app.agents.reports import build_final_report
from app.agents.response_agent import ResponseInput, run_response
from app.agents.settings import AgentConfig, load_agent_config
from app.agents.tools import build_evidence_pack, get_prometheus_summary
from app.agents.verification_agent import VerificationInput, run_verification
from app.db.models import (
    AgentRun,
    Incident,
    IncidentEvent,
    Investigation,
    ResponseAction,
    Scan,
    SecurityEvent,
    VerificationLog,
)
from app.db.session import SessionLocal
from app.ws.hub import dashboard_hub


SCAN_AGENTS = ("detection", "investigation", "response", "verification")

# Confirmed by inspecting ubuntu_agent/agent.py: accepts command type "block_ip"
# and executes sentinelx_helper block <ip>, returning command_result + verification_result.
VM_SUPPORTS_BLOCK_IP = True


class ScanGraphState(TypedDict, total=False):
    scan_id: str
    server_id: str
    window_minutes: int
    status: str
    cancelled: bool
    agents: list[dict[str, Any]]
    monitoring_evidence: dict[str, Any]
    detection_output: dict[str, Any]
    threat_detected: bool
    incident_id: str | None
    investigation_report: dict[str, Any] | None
    investigation_model: str | None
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
    skipped_stages: list[dict[str, Any]]
    errors: list[str]
    awaiting_approval: bool
    route_after_detection: str
    route_after_response: str
    route_after_approval: str


def _utcnow_iso() -> str:
    return datetime.utcnow().isoformat() + "Z"


def agent(name: str, state: str, **fields: Any) -> dict[str, Any]:
    return {"name": name, "state": state, **fields}


async def broadcast_scan(scan_id: str, status: str, agents: list[dict[str, Any]], **extra: Any) -> None:
    await dashboard_hub.broadcast_dashboard({
        "type": "scan.updated",
        "timestamp": _utcnow_iso(),
        "data": {"scan_id": scan_id, "status": status, "agents": agents, **extra},
    })


async def update_scan_record(scan_id: str, status: str, progress: dict[str, Any]) -> None:
    async with SessionLocal() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            return
        scan.status = status
        scan.progress = progress
        scan.updated_at = datetime.utcnow()
        await session.commit()


async def scan_is_cancelled(scan_id: str) -> bool:
    async with SessionLocal() as session:
        scan = await session.get(Scan, scan_id)
        return scan is None or scan.status != "running"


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
                incident_id=incident_id, agent=agent_name, status=status, step=step,
                input=input_data, output=output_data, error=error,
                started_at=started_at or datetime.utcnow(), ended_at=ended_at or datetime.utcnow(),
            ))
            await session.commit()
    except Exception:
        pass


async def _upsert_scan_incident(*, server_id: str, window_minutes: int, finding: dict[str, Any], status: str) -> Incident:
    source_ip = finding.get("source_ip")
    rule = str(finding.get("rule_id") or "scan_detected_telemetry")
    now = datetime.utcnow()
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
                server_id=server_id, source_ip=source_ip, rule=rule,
                severity=str(finding.get("severity") or "medium"),
                risk_score=float(finding.get("risk_score") or 0.0),
                factors=dict(finding.get("detection_factors") or {}),
                status=status, first_seen=now - timedelta(minutes=window_minutes), last_seen=now,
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
        existing_links = set((await session.execute(select(IncidentEvent.event_id).where(IncidentEvent.incident_id == incident.id))).scalars().all())
        for eid in (finding.get("evidence_event_ids") or [])[:100]:
            if eid in existing_links:
                continue
            ev = await session.get(SecurityEvent, str(eid))
            if ev is not None and ev.server_id == server_id:
                session.add(IncidentEvent(incident_id=incident.id, event_id=ev.event_id))
        await session.commit()
        return incident


def _replace_agent(agents: list[dict[str, Any]], updated: dict[str, Any]) -> list[dict[str, Any]]:
    out = list(agents)
    for idx, item in enumerate(out):
        if item.get("name") == updated.get("name"):
            out[idx] = updated
            return out
    out.append(updated)
    return out


def build_scan_graph(config: AgentConfig | None = None):
    cfg = config or load_agent_config()

    async def node_load_monitoring_evidence(state: ScanGraphState) -> dict[str, Any]:
        scan_id = state["scan_id"]
        agents = list(state.get("agents") or [agent(n, "waiting") for n in SCAN_AGENTS])
        if await scan_is_cancelled(scan_id):
            return {"cancelled": True, "agents": agents}
        started_iso = _utcnow_iso()
        agents = _replace_agent(agents, agent("detection", "running", started_at=started_iso, current_step="Reading server telemetry"))
        await broadcast_scan(scan_id, "running", agents)
        await update_scan_record(scan_id, "running", {"agents": agents})
        try:
            async with SessionLocal() as session:
                evidence = await load_monitoring_evidence(session, state["server_id"], state["window_minutes"], config=cfg)
            return {"monitoring_evidence": evidence, "agents": agents, "cancelled": False, "errors": list(state.get("errors") or []), "skipped_stages": list(state.get("skipped_stages") or [])}
        except Exception as exc:
            err = f"Monitoring evidence load failed: {exc}"
            agents = _replace_agent(agents, agent("detection", "failed", started_at=started_iso, ended_at=_utcnow_iso(), error=err))
            return {"agents": agents, "threat_detected": False, "errors": list(state.get("errors") or []) + [err], "route_after_detection": "no_threat"}

    async def node_detection(state: ScanGraphState) -> dict[str, Any]:
        scan_id = state["scan_id"]
        agents = list(state.get("agents") or [])
        if state.get("cancelled") or await scan_is_cancelled(scan_id):
            return {"cancelled": True, "route_after_detection": "no_threat", "agents": agents}
        monitoring = state.get("monitoring_evidence") or {}
        if not monitoring:
            return {"threat_detected": False, "route_after_detection": "no_threat", "detection_output": {"threat_detected": False, "findings": [], "category_states": []}}
        det_started = datetime.utcnow()
        det_started_iso = next((a.get("started_at") for a in agents if a.get("name") == "detection"), None) or _utcnow_iso()
        try:
            det: DetectionOutput = await asyncio.wait_for(
                asyncio.to_thread(
                    detect_window_findings,
                    events=monitoring.get("events") or [],
                    metrics=monitoring.get("metrics") or [],
                    baseline_metrics=monitoring.get("baseline_metrics") or [],
                    server=monitoring.get("server") or {},
                    heartbeat_silence_detected=bool(monitoring.get("heartbeat_silence_detected")),
                    config=cfg,
                ),
                timeout=cfg.detection_timeout_seconds,
            )
            det_dict = det.model_dump()
            events = monitoring.get("events") or []
            metrics = monitoring.get("metrics") or []
            det_result = {
                "eventCount": len(events),
                "metricCount": len(metrics),
                "threatDetected": det.threat_detected,
                "failureCount": sum(1 for ev in events if ev.get("type") in {"ssh_auth_failure", "ssh_invalid_user"}),
                "sensitiveChangeCount": sum(len(f.get("evidence_event_ids") or []) for f in det.findings if f.get("rule_id") == "R-CFG-001"),
                "riskScore": det.risk_score,
                "severity": det.severity,
                "findings": det.findings,
                "category_states": det.category_states,
                "unavailable_features": det.unavailable_features,
                "no_threat_reason": det.no_threat_reason,
                "monitor": monitor_metadata_summary(monitoring),
            }
            incident_id: str | None = None
            if det.threat_detected and det.findings:
                top_finding = max(det.findings, key=lambda f: float(f.get("risk_score") or 0))
                incident = await _upsert_scan_incident(server_id=state["server_id"], window_minutes=state["window_minutes"], finding=top_finding, status="investigating")
                incident_id = incident.id
                await _record_agent_run(incident_id=incident_id, agent_name="detection", status="completed", step="Detection complete", input_data=monitor_metadata_summary(monitoring), output_data=det_result, started_at=det_started, ended_at=datetime.utcnow())

            agents = _replace_agent(agents, agent("detection", "completed", started_at=det_started_iso, ended_at=_utcnow_iso(), current_step="Detection complete", result=det_result))
            skipped = list(state.get("skipped_stages") or [])
            if not det.threat_detected:
                reason = det.no_threat_reason or "No active detection rule matched telemetry in this window."
                agents = _replace_agent(agents, agent("investigation", "skipped", current_step=reason, skip_reason=reason))
                agents = _replace_agent(agents, agent("response", "skipped", current_step=reason, skip_reason=reason))
                skipped.extend([{"stage": "investigation", "reason": reason}, {"stage": "response", "reason": reason}])
            else:
                agents = _replace_agent(agents, agent("investigation", "waiting", current_step="Preparing bounded evidence pack for Groq"))

            await broadcast_scan(scan_id, "running", agents, threat_detected=det.threat_detected, no_threat_detected=not det.threat_detected)
            await update_scan_record(scan_id, "running", {"agents": agents, "threatDetected": det.threat_detected, "noThreatDetected": not det.threat_detected})
            return {"agents": agents, "detection_output": det_dict, "threat_detected": det.threat_detected, "incident_id": incident_id, "skipped_stages": skipped, "route_after_detection": "threat" if det.threat_detected else "no_threat"}
        except Exception as exc:
            err = f"Detection failed: {exc}"
            agents = _replace_agent(agents, agent("detection", "failed", started_at=det_started_iso, ended_at=_utcnow_iso(), error=err))
            agents = _replace_agent(agents, agent("investigation", "skipped", current_step="Skipped due to detection failure", skip_reason=err))
            agents = _replace_agent(agents, agent("response", "skipped", current_step="Skipped due to detection failure", skip_reason=err))
            return {"agents": agents, "threat_detected": False, "errors": list(state.get("errors") or []) + [err], "skipped_stages": list(state.get("skipped_stages") or []) + [{"stage": "investigation", "reason": err}, {"stage": "response", "reason": err}], "route_after_detection": "no_threat"}

    async def node_investigation(state: ScanGraphState) -> dict[str, Any]:
        scan_id = state["scan_id"]
        agents = list(state.get("agents") or [])
        if state.get("cancelled") or await scan_is_cancelled(scan_id):
            return {"cancelled": True, "agents": agents}
        monitoring = state.get("monitoring_evidence") or {}
        findings = list((state.get("detection_output") or {}).get("findings") or [])
        top_finding = max(findings, key=lambda f: float(f.get("risk_score") or 0)) if findings else {}
        rule_obj = get_rule(str(top_finding.get("rule_id") or ""))
        inv_started = datetime.utcnow()
        inv_started_iso = inv_started.isoformat() + "Z"
        agents = _replace_agent(agents, agent("investigation", "running", started_at=inv_started_iso, current_step=f"Sending bounded evidence to Groq {cfg.groq_model}"))
        await broadcast_scan(scan_id, "running", agents)
        await update_scan_record(scan_id, "running", {"agents": agents})

        pack = build_evidence_pack(finding=top_finding, all_events=monitoring.get("events") or [], metrics_summary=monitoring.get("metrics_summary") or {}, server_info=monitoring.get("server") or {}, window=monitoring.get("window") or {}, absent_telemetry=monitoring.get("absent_telemetry") or [], rule_entry=rule_obj.to_dict() if rule_obj else None, config=cfg)
        incident_id = state.get("incident_id")
        try:
            inv_out = await run_investigation(InvestigationInput(evidence_bundle=pack, stored_events=[{k: v for k, v in ev.items() if k != "timestamp_dt"} for ev in (monitoring.get("events") or [])], window_start_utc=(monitoring.get("window") or {}).get("start_utc"), window_end_utc=(monitoring.get("window") or {}).get("end_utc"), primary_source_ip=top_finding.get("source_ip")), config=cfg)
            report, model = inv_out.report, inv_out.model
            if incident_id:
                async with SessionLocal() as session:
                    existing_inv = await session.get(Investigation, incident_id)
                    if existing_inv is None:
                        session.add(Investigation(incident_id=incident_id, report=report, model=model))
                    else:
                        existing_inv.report, existing_inv.model = report, model
                    await session.commit()
                await _record_agent_run(incident_id=incident_id, agent_name="investigation", status="completed", step="Groq investigation complete", input_data={"rule_id": top_finding.get("rule_id"), "event_count": len(pack.get("events") or [])}, output_data=report, started_at=inv_started, ended_at=datetime.utcnow())
            agents = _replace_agent(agents, agent("investigation", "completed", started_at=inv_started_iso, ended_at=_utcnow_iso(), current_step="Groq investigation complete", result=report))
            await broadcast_scan(scan_id, "running", agents)
            await update_scan_record(scan_id, "running", {"agents": agents})
            return {"agents": agents, "investigation_report": report, "investigation_model": model, "investigation_failed": False}
        except Exception as exc:
            err = f"AI unavailable: {exc}"
            agents = _replace_agent(agents, agent("investigation", "failed", started_at=inv_started_iso, ended_at=_utcnow_iso(), error=err))
            await _record_agent_run(incident_id=incident_id, agent_name="investigation", status="failed", step="Groq investigation failed", input_data={"rule_id": top_finding.get("rule_id")}, output_data={"error": err}, error=err, started_at=inv_started, ended_at=datetime.utcnow())
            await broadcast_scan(scan_id, "running", agents)
            await update_scan_record(scan_id, "running", {"agents": agents})
            return {"agents": agents, "investigation_report": None, "investigation_model": None, "investigation_failed": True, "errors": list(state.get("errors") or []) + [err]}

    async def node_response(state: ScanGraphState) -> dict[str, Any]:
        scan_id = state["scan_id"]
        agents = list(state.get("agents") or [])
        if state.get("cancelled") or await scan_is_cancelled(scan_id):
            return {"cancelled": True, "route_after_response": "no_action", "agents": agents}
        resp_started = datetime.utcnow()
        resp_started_iso = resp_started.isoformat() + "Z"
        agents = _replace_agent(agents, agent("response", "running", started_at=resp_started_iso, current_step="Evaluating response policy & utility"))
        await broadcast_scan(scan_id, "running", agents)
        await update_scan_record(scan_id, "running", {"agents": agents})

        monitoring = state.get("monitoring_evidence") or {}
        det_out = state.get("detection_output") or {}
        findings = list(det_out.get("findings") or [])
        top_finding = max(findings, key=lambda f: float(f.get("risk_score") or 0)) if findings else {}
        report = state.get("investigation_report")
        server_info = monitoring.get("server") or {}
        server_ips = [server_info["ip"]] if server_info.get("ip") else []
        incident_id = state.get("incident_id")

        if state.get("investigation_failed") or not isinstance(report, dict):
            reason = "AI investigation unavailable; no automated response proposed."
            resp_result = {"recommendation": "none", "targetIp": top_finding.get("source_ip"), "policy": "investigation_failed", "utility": 0.0, "reason": reason}
            agents = _replace_agent(agents, agent("response", "skipped", started_at=resp_started_iso, ended_at=_utcnow_iso(), current_step=reason, skip_reason=reason, result=resp_result))
            await _record_agent_run(incident_id=incident_id, agent_name="response", status="completed", step=reason, input_data={"investigation_failed": True}, output_data=resp_result, started_at=resp_started, ended_at=datetime.utcnow())
            return {"agents": agents, "response_output": resp_result, "skipped_stages": list(state.get("skipped_stages") or []) + [{"stage": "response", "reason": reason}], "route_after_response": "no_action"}

        source_ip = top_finding.get("source_ip")
        all_events = monitoring.get("events") or []
        incident_event_ids = set(str(eid) for eid in (top_finding.get("evidence_event_ids") or []))
        incident_ips = list({str(ev.get("source_ip")) for ev in all_events if ev.get("source_ip") and (not incident_event_ids or str(ev.get("event_id")) in incident_event_ids)})
        prior_successes = sum(1 for ev in all_events if ev.get("type") == "ssh_auth_success" and source_ip and ev.get("source_ip") == source_ip)
        recommendation = str(report.get("recommendation") or "none")
        evidence_sufficient = bool(report.get("evidence_sufficient_for_response", False)) and not bool(report.get("low_evidence", False))

        resp_out = run_response(ResponseInput(recommendation=recommendation, source_ip=source_ip, server_ips=server_ips, incident_event_ips=incident_ips, risk_score=float(det_out.get("risk_score") or 0.0), confidence=float(report.get("confidence") or 0.0), evidence_sufficient_for_response=evidence_sufficient, prior_successful_logins=prior_successes, incident_id=incident_id, duration_seconds=cfg.block_duration_seconds, vm_supports_block=VM_SUPPORTS_BLOCK_IP), config=cfg)

        if not resp_out.permitted or recommendation != "block_ip" or not source_ip:
            resp_result = {"recommendation": recommendation, "selected_action": resp_out.selected_action, "targetIp": source_ip, "policy": resp_out.policy_error or "none", "utility": resp_out.utility, "utility_table": resp_out.utility_table, "collateral_score": resp_out.collateral_score, "idempotency_key": resp_out.idempotency_key}
            agents = _replace_agent(agents, agent("response", "completed", started_at=resp_started_iso, ended_at=_utcnow_iso(), current_step="No executable response proposed", result=resp_result))
            await _record_agent_run(incident_id=incident_id, agent_name="response", status="completed", step="No executable response proposed", input_data={"recommendation": recommendation, "source_ip": source_ip}, output_data=resp_result, started_at=resp_started, ended_at=datetime.utcnow())
            await broadcast_scan(scan_id, "running", agents)
            await update_scan_record(scan_id, "running", {"agents": agents})
            return {"agents": agents, "response_output": resp_result, "route_after_response": "no_action"}

        if incident_id is None:
            incident_id = (await _upsert_scan_incident(server_id=state["server_id"], window_minutes=state["window_minutes"], finding=top_finding, status="awaiting_approval")).id
        async with SessionLocal() as session:
            existing_action = (await session.execute(select(ResponseAction).where(ResponseAction.incident_id == incident_id, ResponseAction.type == "block_ip", ResponseAction.target_ip == source_ip, ResponseAction.status.in_(["proposed", "approved", "executed"])))).scalar_one_or_none()
            if existing_action is not None:
                action_id = existing_action.id
            else:
                inc = await session.get(Incident, incident_id)
                if inc is not None:
                    inc.status = "awaiting_approval"
                new_action = ResponseAction(incident_id=incident_id, type="block_ip", target_ip=source_ip, duration=resp_out.duration_seconds, status="proposed", expires_at=datetime.utcnow() + timedelta(seconds=resp_out.duration_seconds))
                session.add(new_action)
                await session.commit()
                action_id = new_action.id

        resp_result = {"action": "block_ip", "targetIp": source_ip, "durationSeconds": resp_out.duration_seconds, "policy": "permitted", "utility": resp_out.utility, "utility_table": resp_out.utility_table, "collateral_score": resp_out.collateral_score, "idempotency_key": resp_out.idempotency_key, "dry_run": resp_out.dry_run, "vm_supports_block": VM_SUPPORTS_BLOCK_IP}
        agents = _replace_agent(agents, agent("response", "needs_approval", started_at=resp_started_iso, current_step="Human approval required", result=resp_result, response_action_id=action_id))
        await _record_agent_run(incident_id=incident_id, agent_name="response", status="waiting_for_approval", step="Human approval required", input_data={"recommendation": recommendation, "source_ip": source_ip}, output_data=resp_result, started_at=resp_started, ended_at=datetime.utcnow())
        await broadcast_scan(scan_id, "running", agents)
        await update_scan_record(scan_id, "running", {"agents": agents})
        return {"agents": agents, "incident_id": incident_id, "response_output": resp_result, "response_action_id": action_id, "awaiting_approval": True, "route_after_response": "proposal"}

    async def node_wait_for_approval(state: ScanGraphState) -> dict[str, Any]:
        action_id = state.get("response_action_id")
        if not action_id:
            return {"route_after_approval": "denied", "approval_status": "missing"}
        async with SessionLocal() as session:
            action = await session.get(ResponseAction, action_id)
            if action is None:
                return {"route_after_approval": "denied", "approval_status": "missing"}
            if action.status in {"rejected", "expired"}:
                return {"route_after_approval": "denied", "approval_status": action.status, "approval_record": {"action_id": action.id, "status": action.status, "operator_name": action.operator_name, "reason": action.reason}}
            if action.status in {"approved", "executed"}:
                return {"route_after_approval": "approved", "approval_status": action.status, "approval_record": {"action_id": action.id, "status": action.status, "operator_name": action.operator_name}}
            return {"route_after_approval": "waiting", "approval_status": "proposed", "awaiting_approval": True}

    async def node_execute_action(state: ScanGraphState) -> dict[str, Any]:
        action_id = state.get("response_action_id")
        if not VM_SUPPORTS_BLOCK_IP or not action_id:
            return {"action_executed": False}
        async with SessionLocal() as session:
            action = await session.get(ResponseAction, action_id)
            return {"action_executed": bool(action and action.status == "executed")}

    async def node_verification(state: ScanGraphState) -> dict[str, Any]:
        action_id = state.get("response_action_id")
        agents = list(state.get("agents") or [])
        if not action_id or not state.get("action_executed"):
            return {"verification_output": None, "agents": agents}
        async with SessionLocal() as session:
            log = (await session.execute(select(VerificationLog).where(VerificationLog.action_id == action_id).order_by(VerificationLog.timestamp.desc()).limit(1))).scalar_one_or_none()
        if log is None:
            out = run_verification(VerificationInput()).model_dump()
        else:
            obs = log.observed if isinstance(log.observed, dict) else {}
            out = run_verification(VerificationInput(c1_rule_exists=obs.get("rule_exists"), c2_rule_correct=obs.get("rule_correct"), c3_ufw_active=obs.get("ufw_active"), c4_traffic_test=obs.get("traffic_test"), expected=log.expected or {}, observed=obs, evidence=log.evidence or {})).model_dump()
        return {"verification_output": out, "agents": agents}

    async def node_integrity_audit(state: ScanGraphState) -> dict[str, Any]:
        prom_ok: bool | None = None
        if cfg.prometheus_url:
            prom_ok = (await get_prometheus_summary("cpu_usage", config=cfg)).get("status") == "ok"
        agents = list(state.get("agents") or [])
        note = "No executable response action ran; integrity audit completed." if not state.get("action_executed") else "Action verification and integrity audit completed."
        agents = _replace_agent(agents, agent("verification", "completed", started_at=_utcnow_iso(), ended_at=_utcnow_iso(), current_step=note))
        resp_out = state.get("response_output")
        audit = run_integrity_audit(agents=agents, server_id=state["server_id"], monitoring_evidence=state.get("monitoring_evidence"), findings=(state.get("detection_output") or {}).get("findings") or [], investigation_report=state.get("investigation_report"), response_actions=[resp_out] if isinstance(resp_out, dict) and resp_out.get("action") else [], prometheus_reachable=prom_ok, cancelled=bool(state.get("cancelled")), config=cfg)
        return {"integrity_audit": audit, "agents": agents}

    async def node_final_report(state: ScanGraphState) -> dict[str, Any]:
        scan_id = state["scan_id"]
        agents = list(state.get("agents") or [])
        ver_out = state.get("verification_output")
        audit = state.get("integrity_audit") or {}
        report_json, report_md = build_final_report(scan_id=scan_id, monitoring_evidence=state.get("monitoring_evidence") or {}, detection_result=state.get("detection_output") or {}, investigation_report=state.get("investigation_report"), response_result=state.get("response_output"), verification_result=ver_out, integrity_audit=audit, approval_record=state.get("approval_record"), skipped_stages=state.get("skipped_stages") or [], errors=state.get("errors") or [])
        ver_payload = {
            "status": (ver_out or {}).get("status", "unknown") if isinstance(ver_out, dict) else "unknown",
            "expected": (ver_out or {}).get("expected", {}) if isinstance(ver_out, dict) else {},
            "observed": (ver_out or {}).get("observed", {}) if isinstance(ver_out, dict) else {},
            "evidence": (ver_out or {}).get("evidence", {}) if isinstance(ver_out, dict) else {},
            "timestampUtc": _utcnow_iso(),
            "detailed_status": (ver_out or {}).get("detailed_status", "UNKNOWN_OR_INCOMPLETE") if isinstance(ver_out, dict) else "UNKNOWN_OR_INCOMPLETE",
            "score": (ver_out or {}).get("score") if isinstance(ver_out, dict) else None,
            "checks": (ver_out or {}).get("checks", {}) if isinstance(ver_out, dict) else {},
            "rule_order_details": (ver_out or {}).get("rule_order_details") if isinstance(ver_out, dict) else None,
            "auto_removal_supported": False,
            "auto_removal_note": report_json.get("manual_removal", {}).get("note"),
            "manual_removal": report_json.get("manual_removal", {}),
            "action_verification_skipped": not bool(state.get("action_executed")),
            "action_verification_skip_reason": None if state.get("action_executed") else "No firewall action executed in this scan run.",
            "integrity_audit": audit,
            "final_report": report_json,
            "final_report_markdown": report_md,
        }
        existing_ver = next((a for a in agents if a.get("name") == "verification"), {})
        agents = _replace_agent(agents, agent("verification", "completed", started_at=existing_ver.get("started_at") or _utcnow_iso(), ended_at=_utcnow_iso(), current_step=f"Integrity audit: {audit.get('status', 'UNKNOWN')}", result=ver_payload))
        final_scan_status = "cancelled" if state.get("cancelled") else ("failed" if state.get("errors") and not state.get("threat_detected") else "completed")
        await _record_agent_run(incident_id=state.get("incident_id"), agent_name="verification", status="completed", step=f"Integrity audit: {audit.get('status', 'UNKNOWN')}", input_data={"scan_id": scan_id, "action_executed": bool(state.get("action_executed"))}, output_data=ver_payload)
        threat_detected = bool(state.get("threat_detected"))
        await broadcast_scan(scan_id, final_scan_status, agents, threat_detected=threat_detected, no_threat_detected=not threat_detected)
        await update_scan_record(scan_id, final_scan_status, {"agents": agents, "threatDetected": threat_detected, "noThreatDetected": not threat_detected, "integrityAudit": audit, "finalReport": report_json})
        return {"agents": agents, "status": final_scan_status, "final_report": report_json, "final_report_markdown": report_md}

    graph = StateGraph(ScanGraphState)
    graph.add_node("load_monitoring_evidence", node_load_monitoring_evidence)
    graph.add_node("detection", node_detection)
    graph.add_node("investigation", node_investigation)
    graph.add_node("response", node_response)
    graph.add_node("wait_for_approval", node_wait_for_approval)
    graph.add_node("execute_action", node_execute_action)
    graph.add_node("verification", node_verification)
    graph.add_node("integrity_audit", node_integrity_audit)
    graph.add_node("final_report", node_final_report)

    graph.add_edge(START, "load_monitoring_evidence")
    graph.add_edge("load_monitoring_evidence", "detection")
    graph.add_conditional_edges("detection", lambda s: "investigation" if s.get("route_after_detection") == "threat" else "integrity_audit", {"investigation": "investigation", "integrity_audit": "integrity_audit"})
    graph.add_edge("investigation", "response")
    graph.add_conditional_edges("response", lambda s: "wait_for_approval" if s.get("route_after_response") == "proposal" else "integrity_audit", {"wait_for_approval": "wait_for_approval", "integrity_audit": "integrity_audit"})
    graph.add_conditional_edges("wait_for_approval", lambda s: "execute_action" if s.get("route_after_approval") == "approved" else (END if s.get("route_after_approval") == "waiting" else "integrity_audit"), {"execute_action": "execute_action", "integrity_audit": "integrity_audit", END: END})
    graph.add_edge("execute_action", "verification")
    graph.add_edge("verification", "integrity_audit")
    graph.add_edge("integrity_audit", "final_report")
    graph.add_edge("final_report", END)
    return graph.compile()


async def run_scan(scan_id: str) -> None:
    if await scan_is_cancelled(scan_id):
        return
    async with SessionLocal() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            return
        server_id, window_minutes = scan.server_id, int(scan.window_minutes)
    initial_state: ScanGraphState = {
        "scan_id": scan_id, "server_id": server_id, "window_minutes": window_minutes,
        "status": "running", "cancelled": False, "agents": [agent(n, "waiting") for n in SCAN_AGENTS],
        "skipped_stages": [], "errors": [],
    }
    await build_scan_graph().ainvoke(initial_state)


async def resume_scan_after_approval(scan_id: str, action_id: str | None = None) -> dict[str, Any]:
    """Post-approval resumption helper (verification -> integrity_audit -> final_report)."""
    async with SessionLocal() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            raise ValueError(f"Scan not found: {scan_id}")
        progress = dict(scan.progress or {})
        agents = list(progress.get("agents") or [])
        server_id, window_minutes = scan.server_id, int(scan.window_minutes)
        if not action_id:
            action_id = next((a.get("response_action_id") for a in agents if a.get("name") == "response"), None)
        action = await session.get(ResponseAction, action_id) if action_id else None
        monitoring = await load_monitoring_evidence(session, server_id, window_minutes)
        inv = await session.get(Investigation, action.incident_id) if action else None
        log = (await session.execute(select(VerificationLog).where(VerificationLog.action_id == action_id).order_by(VerificationLog.timestamp.desc()).limit(1))).scalar_one_or_none() if (action and action.status == "executed") else None

    det_result = (next((a for a in agents if a.get("name") == "detection"), {})).get("result") or {}
    resp_result = (next((a for a in agents if a.get("name") == "response"), {})).get("result")
    ver_out = None
    if log is not None:
        obs = log.observed if isinstance(log.observed, dict) else {}
        ver_out = run_verification(VerificationInput(c1_rule_exists=obs.get("rule_exists"), c2_rule_correct=obs.get("rule_correct"), c3_ufw_active=obs.get("ufw_active"), c4_traffic_test=obs.get("traffic_test"), expected=log.expected or {}, observed=obs, evidence=log.evidence or {})).model_dump()
    cfg = load_agent_config()
    audit = run_integrity_audit(agents=agents, server_id=server_id, monitoring_evidence=monitoring, findings=det_result.get("findings") or [], investigation_report=inv.report if inv else None, response_actions=[resp_result] if isinstance(resp_result, dict) and resp_result.get("action") else [], cancelled=False, config=cfg)
    approval_record = {"action_id": action.id, "status": action.status, "operator_name": action.operator_name, "reason": action.reason} if action else None
    report_json, report_md = build_final_report(scan_id=scan_id, monitoring_evidence=monitoring, detection_result={"threat_detected": bool(det_result.get("threatDetected", True)), "severity": det_result.get("severity", "medium"), "risk_score": det_result.get("riskScore", 0.0), "findings": det_result.get("findings", []), "category_states": det_result.get("category_states", [])}, investigation_report=inv.report if inv else None, response_result=resp_result, verification_result=ver_out, integrity_audit=audit, approval_record=approval_record)
    ver_payload = {
        "status": (ver_out or {}).get("status", "unknown"),
        "expected": (ver_out or {}).get("expected", {}),
        "observed": (ver_out or {}).get("observed", {}),
        "evidence": (ver_out or {}).get("evidence", {}),
        "timestampUtc": _utcnow_iso(),
        "detailed_status": (ver_out or {}).get("detailed_status", "UNKNOWN_OR_INCOMPLETE"),
        "score": (ver_out or {}).get("score"),
        "checks": (ver_out or {}).get("checks", {}),
        "rule_order_details": (ver_out or {}).get("rule_order_details"),
        "auto_removal_supported": False,
        "auto_removal_note": report_json.get("manual_removal", {}).get("note"),
        "manual_removal": report_json.get("manual_removal", {}),
        "integrity_audit": audit,
        "final_report": report_json,
        "final_report_markdown": report_md,
    }
    agents = _replace_agent(agents, agent("verification", "completed", started_at=_utcnow_iso(), ended_at=_utcnow_iso(), current_step=f"Integrity audit: {audit.get('status')}", result=ver_payload))
    await broadcast_scan(scan_id, "completed", agents, threat_detected=True, no_threat_detected=False)
    await update_scan_record(scan_id, "completed", {**progress, "agents": agents, "integrityAudit": audit, "finalReport": report_json})
    return ver_payload
