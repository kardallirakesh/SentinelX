import asyncio
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select

from app.agents.investigation_agent import run_investigation, InvestigationInput
from app.agents.detection_agent import run_detection, DetectionInput
from app.agents.response_agent import run_response, ResponseInput
from app.config import get_settings
from app.db.models import Incident, ResponseAction, Scan, SecurityEvent, Server, ServerMetric
from app.db.session import SessionLocal
from app.response.policy import valid_block_target
from app.ws.hub import dashboard_hub


SCAN_AGENTS = ("detection", "investigation", "response", "verification")


async def broadcast_scan(scan_id: str, status: str, agents: list[dict[str, Any]], **extra: Any) -> None:
    now = datetime.utcnow()
    await dashboard_hub.broadcast_dashboard({
        "type": "scan.updated",
        "timestamp": now.isoformat() + "Z",
        "data": {
            "scan_id": scan_id,
            "status": status,
            "agents": agents,
            **extra,
        },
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


def agent(name: str, state: str, **fields: Any) -> dict[str, Any]:
    return {"name": name, "state": state, **fields}


async def scan_is_cancelled(scan_id: str) -> bool:
    async with SessionLocal() as session:
        scan = await session.get(Scan, scan_id)
        return scan is None or scan.status != "running"


async def run_scan(scan_id: str) -> None:
    if await scan_is_cancelled(scan_id):
        return
    settings = get_settings()
    async with SessionLocal() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            return
        server = await session.get(Server, scan.server_id)
        if server is None:
            await update_scan_record(scan_id, "failed", {"agents": [
                agent("detection", "failed", error="Server not found"),
                agent("investigation", "skipped"),
                agent("response", "skipped"),
                agent("verification", "skipped"),
            ]})
            return

    agents: list[dict[str, Any]] = [
        agent("detection", "running", started_at=datetime.utcnow().isoformat() + "Z", current_step="Reading server telemetry"),
        agent("investigation", "waiting"),
        agent("response", "waiting"),
        agent("verification", "waiting"),
    ]
    await broadcast_scan(scan_id, "running", agents)
    await update_scan_record(scan_id, "running", {"agents": agents})
    await asyncio.sleep(0.6)
    if await scan_is_cancelled(scan_id):
        return
    if await scan_is_cancelled(scan_id):
        return
    if await scan_is_cancelled(scan_id):
        return

    cutoff = datetime.utcnow() - timedelta(minutes=scan.window_minutes)
    async with SessionLocal() as session:
        event_result = await session.execute(
            select(SecurityEvent)
            .where(SecurityEvent.server_id == scan.server_id, SecurityEvent.timestamp >= cutoff)
            .order_by(SecurityEvent.timestamp.asc())
            .limit(100)
        )
        events = event_result.scalars().all()
        metric_result = await session.execute(
            select(ServerMetric)
            .where(ServerMetric.server_id == scan.server_id, ServerMetric.timestamp >= cutoff)
            .order_by(ServerMetric.timestamp.asc())
            .limit(100)
        )
        metrics = metric_result.scalars().all()

    failures = [event for event in events if event.type in {"ssh_auth_failure", "ssh_invalid_user"}]
    sensitive = [
        event for event in events
        if event.type.startswith("audit_")
        or str((event.fields or {}).get("key") or "") in {
            "sentinelx_identity",
            "sentinelx_sudoers",
            "sentinelx_ssh_config",
        }
    ]
    threat_events = failures + sensitive
    threat_detected = bool(threat_events)
    failure_count = len(failures)
    sensitive_count = len(sensitive)
    detection_factors = {
        "velocity": min(100, failure_count * 10),
        "authentication": 80 if failure_count else 0,
        "privilege": 100 if sensitive_count else 0,
        "baseline": 0,
        "asset_criticality": 50,
    }
    detection_result = run_detection(DetectionInput(
        factors=detection_factors,
        evidence={"failureCount": failure_count, "sensitiveChangeCount": sensitive_count},
    ))

    agents[0] = agent(
        "detection",
        "completed",
        started_at=agents[0].get("started_at"),
        ended_at=datetime.utcnow().isoformat() + "Z",
        current_step="Detection complete",
        result={
            "eventCount": len(events),
            "metricCount": len(metrics),
            "threatDetected": threat_detected,
            "failureCount": failure_count,
            "sensitiveChangeCount": sensitive_count,
            "riskScore": detection_result.risk_score,
            "severity": detection_result.severity,
        },
    )
    agents[1] = agent(
        "investigation",
        "waiting",
        current_step="Waiting for Gemini evidence analysis",
    )
    await broadcast_scan(
        scan_id,
        "running",
        agents,
        threat_detected=threat_detected,
        no_threat_detected=not threat_detected,
    )
    await update_scan_record(scan_id, "running", {
        "agents": agents,
        "threatDetected": threat_detected,
        "noThreatDetected": not threat_detected,
    })

    if not threat_detected:
        agents[1] = agent("investigation", "skipped")
        agents[2] = agent("response", "skipped")
        agents[3] = agent("verification", "skipped")
        await broadcast_scan(
            scan_id,
            "completed",
            agents,
            threat_detected=False,
            no_threat_detected=True,
        )
        await update_scan_record(scan_id, "completed", {
            "agents": agents,
            "threatDetected": False,
            "noThreatDetected": True,
        })
        return

    await asyncio.sleep(0.6)
    agents[1] = agent(
        "investigation",
        "running",
        started_at=datetime.utcnow().isoformat() + "Z",
        current_step=f"Sending bounded evidence to Gemini {settings.gemini_model}",
    )
    await broadcast_scan(scan_id, "running", agents)
    await update_scan_record(scan_id, "running", {"agents": agents})
    if await scan_is_cancelled(scan_id):
        return

    evidence = {
        "window_minutes": scan.window_minutes,
        "server": {
            "id": server.id,
            "hostname": server.hostname,
            "ip": server.ip,
        },
        "events": [
            {
                "event_id": event.event_id,
                "type": event.type,
                "timestamp": event.timestamp.isoformat(),
                "source_ip": event.source_ip,
                "username": event.username,
                "raw_message": event.raw_message,
                "fields": event.fields,
            }
            for event in threat_events[:100]
        ],
        "metrics": [
            {
                "timestamp": metric.timestamp.isoformat(),
                "cpu": metric.cpu,
                "memory": metric.memory,
                "disk": metric.disk,
                "process_count": metric.process_count,
            }
            for metric in metrics[:100]
        ],
    }

    try:
        investigation_output = await run_investigation(InvestigationInput(evidence_bundle=evidence))
        report = investigation_output.report
        model = investigation_output.model
        agents[1] = agent(
            "investigation",
            "completed",
            started_at=agents[1].get("started_at"),
            ended_at=datetime.utcnow().isoformat() + "Z",
            current_step="Gemini investigation complete",
            result=report,
        )
    except Exception as error:
        agents[1] = agent(
            "investigation",
            "failed",
            started_at=agents[1].get("started_at"),
            ended_at=datetime.utcnow().isoformat() + "Z",
            error=f"AI investigation unavailable: {error}",
        )
        agents[2] = agent("response", "skipped")
        agents[3] = agent("verification", "skipped")
        await broadcast_scan(scan_id, "failed", agents)
        await update_scan_record(scan_id, "failed", {"agents": agents})
        return

    await broadcast_scan(scan_id, "running", agents)
    await update_scan_record(scan_id, "running", {"agents": agents})
    await asyncio.sleep(0.6)
    if await scan_is_cancelled(scan_id):
        return

    agents[2] = agent(
        "response",
        "running",
        started_at=datetime.utcnow().isoformat() + "Z",
        current_step="Validating proposed defensive policy",
    )
    await broadcast_scan(scan_id, "running", agents)
    await update_scan_record(scan_id, "running", {"agents": agents})
    await asyncio.sleep(0.6)

    source_ip = next(
        (event.source_ip for event in threat_events if event.source_ip),
        None,
    )
    recommendation = report.get("recommendation")
    server_ips = {server.ip} if server.ip else set()
    valid, policy_error = valid_block_target(source_ip or "", server_ips)
    response_output = run_response(ResponseInput(
        recommendation=recommendation or "none",
        source_ip=source_ip,
        server_ips=list(server_ips),
        risk_score=detection_result.risk_score,
        confidence=float(report.get("confidence") or 0),
    ))
    if recommendation != "block_ip" or not source_ip or not valid:
        agents[2] = agent(
            "response",
            "completed",
            started_at=agents[2].get("started_at"),
            ended_at=datetime.utcnow().isoformat() + "Z",
            current_step="No executable response proposed",
            result={
                "recommendation": recommendation,
                "targetIp": source_ip,
                "policy": "none" if recommendation != "block_ip" else policy_error,
                "utility": response_output.utility,
            },
        )
        agents[3] = agent("verification", "skipped")
        await broadcast_scan(scan_id, "completed", agents)
        await update_scan_record(scan_id, "completed", {"agents": agents})
        return

    async with SessionLocal() as session:
        incident = Incident(
            server_id=server.id,
            source_ip=source_ip,
            rule="scan_detected_telemetry",
            severity=str(report.get("severity") or "medium"),
            risk_score=50.0,
            factors={},
            status="awaiting_approval",
            first_seen=datetime.utcnow() - timedelta(minutes=scan.window_minutes),
            last_seen=datetime.utcnow(),
        )
        session.add(incident)
        await session.flush()
        action = ResponseAction(
            incident_id=incident.id,
            type="block_ip",
            target_ip=source_ip,
            duration=settings.block_duration_seconds,
            status="proposed",
            expires_at=datetime.utcnow() + timedelta(seconds=settings.block_duration_seconds),
        )
        session.add(action)
        await session.commit()

    agents[2] = agent(
        "response",
        "needs_approval",
        started_at=agents[2].get("started_at"),
        current_step="Human approval required",
        result={
            "action": "block_ip",
            "targetIp": source_ip,
            "durationSeconds": settings.block_duration_seconds,
            "policy": "permitted",
            "utility": response_output.utility,
        },
        response_action_id=action.id,
    )
    await broadcast_scan(scan_id, "running", agents)
    await update_scan_record(scan_id, "running", {"agents": agents})
    return
