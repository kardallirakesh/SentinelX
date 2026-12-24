import ipaddress
import uuid
import asyncio
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select, func, or_
from sqlalchemy.ext.asyncio import AsyncSession
from app.config import get_settings
from app.db.models import (
    AuditLog, Incident, IncidentEvent, Investigation, ResponseAction, Scan,
    SecurityEvent, Server, ServerMetric, VerificationLog,
)
from app.db.session import get_db
from app.ws.hub import dashboard_hub

router = APIRouter(prefix="/api/v1")


def error(code: str, message: str, status: int = 400) -> HTTPException:
    return HTTPException(status_code=status, detail={"error": {"code": code, "message": message}})


@router.get("/health")
async def health(db: AsyncSession = Depends(get_db)):
    try:
        await db.execute(select(func.count()).select_from(Server))
        database = "connected"
    except Exception:
        database = "error"
    from app.agents.advisory import get_groq_health
    from app.agents.gemini_client import resolve_active_llm
    settings = get_settings()
    provider, api_key, model_name = resolve_active_llm(
        llm_provider=settings.llm_provider,
        gemini_api_key=settings.gemini_api_key,
        gemini_model=settings.gemini_model,
        groq_api_key=settings.groq_api_key,
        groq_model=settings.groq_model,
    )
    ai_health = get_groq_health(configured=bool(api_key))
    return {
        "status": "ok" if database == "connected" else "degraded",
        "database": database,
        "ai": {
            "provider": provider,
            "configured": bool(api_key),
            "model": model_name,
            "apiKeyConfigured": bool(api_key),
            "healthStatus": ai_health["status"],
            "lastCheckedUtc": ai_health["last_checked_utc"],
            "lastError": ai_health["last_error"],
        },
    }


@router.get("/observability/status")
async def observability_status():
    from app.agents.observability import check_observability_status
    return await check_observability_status()


@router.post("/ai/test")
async def ai_test():
    from app.agents.advisory import get_groq_health, record_groq_health
    from app.agents.gemini_client import AsyncGeminiClient, resolve_active_llm
    settings = get_settings()
    provider, api_key, model_name = resolve_active_llm(
        llm_provider=settings.llm_provider,
        gemini_api_key=settings.gemini_api_key,
        gemini_model=settings.gemini_model,
        groq_api_key=settings.groq_api_key,
        groq_model=settings.groq_model,
    )
    try:
        if not api_key:
            key_name = "GEMINI_API_KEY" if provider == "gemini" else "GROQ_API_KEY"
            record_groq_health("unconfigured", error=f"{key_name} is not configured")
            raise RuntimeError(f"{key_name} is not configured")
        from app.agents.investigation import extract_json

        if provider == "gemini":
            client: object = AsyncGeminiClient(api_key=api_key, timeout=15.0, max_retries=0)
        else:
            from groq import AsyncGroq
            client = AsyncGroq(api_key=api_key, timeout=15.0, max_retries=0)
        response = await asyncio.wait_for(
            client.chat.completions.create(  # type: ignore[attr-defined]
                model=model_name,
                messages=[{"role": "user", "content": f"Return only valid JSON with keys summary and status. Set summary to SentinelX {provider.capitalize()} test succeeded and status to ok."}],
                response_format={"type": "json_object"},
                temperature=0,
                max_tokens=200,
            ),
            timeout=15.0,
        )
        text = (response.choices[0].message.content or "{}") if response.choices else "{}"
        report = extract_json(text)
        record_groq_health("ready")
        return {
            "configured": True,
            "provider": provider,
            "model": model_name,
            "available": True,
            "healthStatus": "ready",
            "result": report,
        }
    except Exception as exc:
        st = getattr(exc, "status_code", None)
        low = str(exc).lower()
        if not api_key:
            h_status = "unconfigured"
        elif st == 401:
            h_status = "key_invalid"
        elif st == 429 or "429" in low or "rate limit" in low:
            h_status = "rate_limited"
        else:
            h_status = "unreachable"
        record_groq_health(h_status, error=str(exc), http_status=st if isinstance(st, int) else None)
        return {
            "configured": bool(api_key),
            "provider": provider,
            "model": model_name,
            "available": False,
            "healthStatus": h_status,
            "lastHealth": get_groq_health(configured=bool(api_key)),
            "error": str(exc),
        }


@router.post("/agents/enroll")
async def enroll_agent(payload: dict, db: AsyncSession = Depends(get_db)):
    name = str(payload.get("name") or "").strip()
    criticality = str(payload.get("criticality") or "medium").strip()
    if not name:
        raise error("name_required", "Server name is required")
    if criticality not in {"low", "medium", "high", "critical"}:
        raise error("invalid_criticality", "Criticality must be low, medium, high or critical")
    settings = get_settings()
    return {
        "command": (
            f"BACKEND_WS_URL={settings.agent_backend_url} "
            f"SENTINELX_AGENT_NAME={uuid.uuid4()} "
            "python3 agent.py"
        ),
        "name": name,
        "criticality": criticality,
        "backend_url": settings.agent_backend_url,
    }


@router.get("/servers")
async def servers(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Server).order_by(Server.hostname))
    rows = result.scalars().all()
    now = datetime.utcnow()
    output = []
    for server in rows:
        heartbeat = server.last_heartbeat
        age = (now - heartbeat).total_seconds() if heartbeat else None
        status = "offline" if age is None or age > 60 else "stale" if age > 20 else "online"
        output.append({
            "id": server.id,
            "hostname": server.hostname,
            "ipAddresses": [server.ip] if server.ip else [],
            "osName": server.os,
            "osVersion": server.inventory.get("os_version") if server.inventory else None,
            "kernel": server.kernel,
            "architecture": server.inventory.get("architecture") if server.inventory else None,
            "agentVersion": server.agent_version,
            "status": status,
            "cpuPercent": None,
            "ramPercent": None,
            "diskPercent": None,
            "openIncidentCount": None,
            "lastHeartbeatUtc": heartbeat.isoformat() + "Z" if heartbeat else None,
        })
    return output


@router.get("/servers/{server_id}")
async def server_detail(server_id: str, db: AsyncSession = Depends(get_db)):
    server = await db.get(Server, server_id)
    if server is None:
        raise error("server_not_found", "Server not found", 404)
    metric = (await db.execute(
        select(ServerMetric).where(ServerMetric.server_id == server_id).order_by(ServerMetric.timestamp.desc()).limit(1)
    )).scalar_one_or_none()
    inventory = server.inventory or {}
    heartbeat = server.last_heartbeat
    age = (datetime.utcnow() - heartbeat).total_seconds() if heartbeat else None
    status = "offline" if age is None or age > 60 else "stale" if age > 20 else "online"
    return {
        "id": server.id,
        "hostname": server.hostname,
        "ipAddresses": [server.ip] if server.ip else [],
        "osName": server.os,
        "osVersion": inventory.get("os_version"),
        "kernel": server.kernel,
        "architecture": inventory.get("architecture"),
        "uptimeSeconds": inventory.get("uptime_seconds"),
        "cpuCores": inventory.get("cpu_cores"),
        "totalRamBytes": inventory.get("total_ram_bytes"),
        "diskSizeBytes": inventory.get("disk_size_bytes"),
        "agentVersion": server.agent_version,
        "status": status,
        "cpuPercent": metric.cpu if metric else None,
        "ramPercent": metric.memory if metric else None,
        "diskPercent": metric.disk if metric else None,
        "openIncidentCount": None,
        "lastHeartbeatUtc": server.last_heartbeat.isoformat() + "Z" if server.last_heartbeat else None,
    }


@router.patch("/servers/{server_id}")
async def patch_server(server_id: str, payload: dict, db: AsyncSession = Depends(get_db)):
    server = await db.get(Server, server_id)
    if server is None:
        raise error("server_not_found", "Server not found", 404)
    criticality = payload.get("criticality")
    if criticality not in {"low", "medium", "high", "critical"}:
        raise error("invalid_criticality", "Criticality must be low, medium, high or critical")
    server.criticality = criticality
    await db.commit()
    return {"id": server.id, "criticality": criticality}


@router.get("/servers/{server_id}/inventory")
async def inventory(server_id: str, db: AsyncSession = Depends(get_db)):
    server = await db.get(Server, server_id)
    if server is None:
        raise error("server_not_found", "Server not found", 404)
    if server.inventory is None:
        raise HTTPException(status_code=200, detail={"available": False, "message": "Not available yet"})
    return server.inventory


@router.get("/events")
async def events(
    page: int = Query(1, ge=1),
    pageSize: int = Query(25, ge=1, le=100),
    type: str | None = None,
    source: str | None = None,
    severity: str | None = None,
    serverId: str | None = None,
    db: AsyncSession = Depends(get_db),
):
    query = select(SecurityEvent)

    if serverId:
        query = query.where(SecurityEvent.server_id == serverId)

    if type:
        query = query.where(SecurityEvent.type.ilike(f"%{type}%"))

    if source:
        query = query.where(SecurityEvent.source_ip == source)

    count_query = select(func.count()).select_from(query.subquery())
    total = (await db.execute(count_query)).scalar_one()

    result = await db.execute(
        query.order_by(SecurityEvent.timestamp.desc())
        .offset((page - 1) * pageSize)
        .limit(pageSize)
    )

    items = []

    for row in result.scalars():
        server = await db.get(Server, row.server_id)

        items.append({
            "id": row.event_id,
            "timestampUtc": row.timestamp.isoformat() + "Z",
            "type": row.type,
            "sourceIp": row.source_ip,
            "username": row.username,
            "serverId": row.server_id,
            "serverHostname": server.hostname if server else None,
            "severity": "info",
            "message": row.raw_message or row.type,
            "rawMessage": row.raw_message,
            "fields": row.fields or {},
            "auditEventId": row.audit_event_id,
        })

    return {
        "items": items,
        "total": total,
        "page": page,
        "pageSize": pageSize,
    }


@router.get("/metrics/latest")
async def metrics_latest(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(ServerMetric).order_by(ServerMetric.timestamp.desc()).limit(100))
    rows = list(reversed(result.scalars().all()))
    def series(field: str):
        return [{"timestampUtc": row.timestamp.isoformat() + "Z", "value": getattr(row, field) or 0} for row in rows]
    return {
        "cpu": series("cpu"),
        "ram": series("memory"),
        "networkDownload": [
            {"timestampUtc": row.timestamp.isoformat() + "Z", "value": (row.network or {}).get("download_bytes_per_second", 0)}
            for row in rows
        ],
        "networkUpload": [
            {"timestampUtc": row.timestamp.isoformat() + "Z", "value": (row.network or {}).get("upload_bytes_per_second", 0)}
            for row in rows
        ],
        "sshFailed": [],
        "sshSuccessful": [],
        "diskUsagePercent": rows[-1].disk if rows else None,
    }


@router.get("/metrics/history")
async def metrics_history(server_id: str | None = None, minutes: int = 60, db: AsyncSession = Depends(get_db)):
    cutoff = datetime.utcnow() - timedelta(minutes=minutes)
    query = select(ServerMetric).where(ServerMetric.timestamp >= cutoff)
    if server_id:
        query = query.where(ServerMetric.server_id == server_id)
    result = await db.execute(query.order_by(ServerMetric.timestamp.asc()))
    return [
        {
            "timestampUtc": row.timestamp.isoformat() + "Z",
            "serverId": row.server_id,
            "cpu": row.cpu,
            "memory": row.memory,
            "disk": row.disk,
            "network": row.network,
            "processCount": row.process_count,
        }
        for row in result.scalars()
    ]


@router.get("/dashboard/summary")
async def dashboard_summary(db: AsyncSession = Depends(get_db)):
    servers_count = (await db.execute(select(func.count()).select_from(Server))).scalar_one()
    events_count = (await db.execute(select(func.count()).select_from(SecurityEvent))).scalar_one()
    incidents_count = (await db.execute(
        select(func.count()).select_from(Incident).where(Incident.status.not_in(["closed", "rejected"]))
    )).scalar_one()
    return {
        "servers": servers_count,
        "events": events_count,
        "activeIncidents": incidents_count,
        "severity": {},
        "topSourceIps": [],
        "eventBuckets": [],
    }


@router.get("/incidents")
async def incidents(
    page: int = 1,
    pageSize: int = 100,
    server_id: str | None = None,
    db: AsyncSession = Depends(get_db),
):
    from app.orchestration.loop import loop_manager
    base_q = select(Incident)
    if server_id:
        base_q = base_q.where(Incident.server_id == server_id)
    count = (await db.execute(select(func.count()).select_from(base_q.subquery()))).scalar_one()
    result = await db.execute(base_q.order_by(Incident.last_seen.desc()).offset((page - 1) * pageSize).limit(pageSize))
    states_map = loop_manager.store.list_agent_states_by_incident(server_id)
    items = []
    for row in result.scalars():
        server = await db.get(Server, row.server_id)
        items.append({
            "id": row.id,
            "title": row.rule,
            "severity": row.severity,
            "riskScore": row.risk_score,
            "serverId": row.server_id,
            "serverHostname": server.hostname if server else None,
            "sourceIp": row.source_ip,
            "status": row.status,
            "detectedAtUtc": row.first_seen.isoformat() + "Z",
            "updatedAtUtc": row.last_seen.isoformat() + "Z",
            "ruleName": row.rule,
            "agentStates": states_map.get(row.id) or {},
        })
    return {"items": items, "total": count, "page": page, "pageSize": pageSize}


@router.get("/incidents/{incident_id}")
async def incident_detail(incident_id: str, db: AsyncSession = Depends(get_db)):
    incident = await db.get(Incident, incident_id)
    if incident is None:
        raise error("incident_not_found", "Incident not found", 404)
    links = (await db.execute(select(IncidentEvent).where(IncidentEvent.incident_id == incident_id))).scalars()
    events = []
    for link in links:
        event = await db.get(SecurityEvent, link.event_id)
        if event:
            events.append({
                "id": event.event_id,
                "timestampUtc": event.timestamp.isoformat() + "Z",
                "type": event.type,
                "sourceIp": event.source_ip,
                "username": event.username,
                "message": event.raw_message or event.type,
            })
    return {
        "id": incident.id,
        "title": incident.rule,
        "severity": incident.severity,
        "riskScore": incident.risk_score,
        "serverId": incident.server_id,
        "sourceIp": incident.source_ip,
        "status": incident.status,
        "detectedAtUtc": incident.first_seen.isoformat() + "Z",
        "ruleName": incident.rule,
        "factors": incident.factors,
        "events": events,
    }


@router.get("/incidents/{incident_id}/investigation")
async def investigation(incident_id: str, db: AsyncSession = Depends(get_db)):
    row = await db.get(Investigation, incident_id)
    if row is not None:
        return row.report
    from app.orchestration.loop import loop_manager
    art = loop_manager.store.get_incident_artifacts(incident_id)
    if art and art.get("investigation"):
        return art["investigation"]
    raise error("investigation_not_available", "Investigation not available", 404)


@router.get("/incidents/{incident_id}/response")
async def incident_response_advice(incident_id: str):
    from app.orchestration.loop import loop_manager
    art = loop_manager.store.get_incident_artifacts(incident_id)
    if not art or not art.get("response_advice"):
        raise error("response_not_available", "Response advice not available", 404)
    return {
        "incident_id": incident_id,
        "advice": art["response_advice"],
        "script_lint": art.get("lint_report"),
        "updated_at_utc": art.get("updated_at_utc"),
    }


@router.get("/incidents/{incident_id}/verification")
async def incident_verification(incident_id: str):
    from app.orchestration.loop import loop_manager
    art = loop_manager.store.get_incident_artifacts(incident_id)
    if not art or not art.get("verification"):
        raise error("verification_not_available", "Verification not available", 404)
    return {
        "incident_id": incident_id,
        "verification": art["verification"],
        "integrity_audit": art.get("integrity_audit"),
        "updated_at_utc": art.get("updated_at_utc"),
    }


@router.get("/incidents/{incident_id}/script")
async def download_incident_script(incident_id: str):
    from fastapi.responses import PlainTextResponse
    from app.orchestration.loop import loop_manager
    art = loop_manager.store.get_incident_artifacts(incident_id)
    if not art:
        raise error("script_not_found", "Incident script not found", 404)
    lint = art.get("lint_report") or {}
    if lint.get("withheld") or not lint.get("passed") or not art.get("script_text"):
        raise error(
            "script_withheld",
            str(lint.get("withhold_reason") or "Script withheld: failed safety lint"),
            409,
        )
    safe_id = "".join(c for c in incident_id if c.isalnum() or c in "-_")[:48]
    return PlainTextResponse(
        content=str(art["script_text"]),
        media_type="text/x-shellscript; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="sentinelx-script-{safe_id}.sh"'},
    )


@router.get("/incidents/{incident_id}/report")
async def download_incident_report(incident_id: str, format: str = Query("md")):
    from fastapi.responses import PlainTextResponse, Response as FastResponse
    import json as _json
    from app.orchestration.loop import loop_manager
    art = loop_manager.store.get_incident_artifacts(incident_id)
    if not art or (not art.get("report_json") and not art.get("report_md")):
        raise error("report_not_found", "Incident report not available", 404)
    safe_id = "".join(c for c in incident_id if c.isalnum() or c in "-_")[:48]
    ts_tag = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    if format.lower() == "json":
        return FastResponse(
            content=_json.dumps(art.get("report_json") or {}, indent=2, default=str),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="sentinelx-report-{safe_id}-{ts_tag}.json"'},
        )
    return PlainTextResponse(
        content=str(art.get("report_md") or ""),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="sentinelx-report-{safe_id}-{ts_tag}.md"'},
    )


@router.get("/reports")
async def list_reports(
    server_id: str | None = None,
    severity: str | None = None,
    limit: int = Query(50, ge=1, le=200),
):
    from app.orchestration.loop import loop_manager
    return {"items": loop_manager.store.list_reports(server_id=server_id, severity=severity, limit=limit)}


@router.get("/agents/runs")
async def agent_runs(incidentId: str | None = None, db: AsyncSession = Depends(get_db)):
    from app.db.models import AgentRun
    query = select(AgentRun).order_by(AgentRun.started_at.desc())
    if incidentId:
        query = query.where(AgentRun.incident_id == incidentId)
    rows = (await db.execute(query.limit(100))).scalars()
    return {"items": [
        {
            "id": row.id,
            "incidentId": row.incident_id,
            "status": row.status,
            "agent": row.agent,
            "step": row.step,
            "input": row.input,
            "output": row.output,
            "error": row.error,
            "startedAtUtc": row.started_at.isoformat() + "Z" if row.started_at else None,
            "endedAtUtc": row.ended_at.isoformat() + "Z" if row.ended_at else None,
        }
        for row in rows
    ]}


@router.get("/response-actions")
async def response_actions(incidentId: str | None = None, db: AsyncSession = Depends(get_db)):
    query = select(ResponseAction).order_by(ResponseAction.created_at.desc())
    if incidentId:
        query = query.where(ResponseAction.incident_id == incidentId)
    rows = (await db.execute(query.limit(100))).scalars()
    result = []
    for row in rows:
        incident = await db.get(Incident, row.incident_id)
        server = await db.get(Server, incident.server_id) if incident else None
        result.append({
            "id": row.id,
            "incidentId": row.incident_id,
            "serverId": incident.server_id if incident else "",
            "serverHostname": server.hostname if server else None,
            "sourceIp": row.target_ip,
            "durationSeconds": row.duration,
            "proposedRule": f"ufw insert 1 deny from {row.target_ip} to any port 22 proto tcp",
            "expectedImpact": "Block the target source IP on SSH port 22.",
            "approvalStatus": "pending" if row.status == "proposed" else row.status,
            "executionStatus": "executed" if row.status in {"executed", "rolled_back"} else "failed" if row.status == "failed" else "not_started",
            "verificationStatus": "unknown",
        })
    return {"items": result}


@router.get("/response-actions/{action_id}")
async def response_action(action_id: str, db: AsyncSession = Depends(get_db)):
    action = await db.get(ResponseAction, action_id)
    if action is None:
        raise error("action_not_found", "Response action not found", 404)
    incident = await db.get(Incident, action.incident_id)
    server = await db.get(Server, incident.server_id) if incident else None
    verification = await db.execute(
        select(VerificationLog)
        .where(VerificationLog.action_id == action.id)
        .order_by(VerificationLog.timestamp.desc())
        .limit(1)
    )
    verification_row = verification.scalar_one_or_none()
    return {
        "id": action.id,
        "incidentId": action.incident_id,
        "serverId": incident.server_id if incident else "",
        "serverHostname": server.hostname if server else None,
        "sourceIp": action.target_ip,
        "durationSeconds": action.duration,
        "proposedRule": f"ufw insert 1 deny from {action.target_ip} to any port 22 proto tcp",
        "expectedImpact": "Block the target source IP on SSH port 22.",
        "approvalStatus": action.status,
        "executionStatus": "executed" if action.status in {"executed", "rolled_back"} else "failed" if action.status == "failed" else "not_started",
        "verificationStatus": verification_row.result if verification_row else "unknown",
    }


@router.post("/response-actions/{action_id}/approve")
async def approve_action(action_id: str, payload: dict, db: AsyncSession = Depends(get_db)):
    action = await db.get(ResponseAction, action_id)
    if action is None:
        raise error("action_not_found", "Response action not found", 404)
    now = datetime.utcnow()
    if action.expires_at <= now:
        action.status = "expired"
        await db.commit()
        from app.orchestration.checkpointer import get_checkpointer
        from app.orchestration.scan import resume_scan
        linked_scan_id = await get_checkpointer().get_scan_for_action(action.id)
        if linked_scan_id:
            await resume_scan(linked_scan_id, {"decision": "expired", "operator": None, "utc_time": now.isoformat() + "Z"})
        raise error("action_expired", "Response action has expired", 409)
    if action.status != "proposed":
        raise error("invalid_action_state", f"Action cannot be approved from {action.status}", 409)
    operator_name = str(payload.get("operator_name") or "").strip()
    if not operator_name:
        raise error("operator_name_required", "operator_name is required")
    action.status = "approved"
    action.operator_name = operator_name
    action.updated_at = now
    db.add(AuditLog(actor=operator_name, action="approve", object=f"response_action:{action.id}", timestamp=now))
    await db.commit()

    from app.orchestration.checkpointer import get_checkpointer
    from app.orchestration.scan import resume_scan
    linked_scan_id = await get_checkpointer().get_scan_for_action(action.id)
    if linked_scan_id:
        res = await resume_scan(linked_scan_id, {
            "decision": "approved",
            "operator": operator_name,
            "utc_time": now.isoformat() + "Z",
        })
        broadcast_status = "dispatched" if res.get("resumed") else "approved"
    else:
        incident = await db.get(Incident, action.incident_id)
        server = await db.get(Server, incident.server_id) if incident else None
        sent = False
        if server:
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
                },
            })
        broadcast_status = "dispatched" if sent else "approved"
    await dashboard_hub.broadcast_dashboard({
        "type": "action.updated",
        "timestamp": now.isoformat() + "Z",
        "data": {"action_id": action.id, "status": broadcast_status},
    })
    return {"id": action.id, "status": broadcast_status}


@router.post("/response-actions/{action_id}/reject")
async def reject_action(action_id: str, payload: dict, db: AsyncSession = Depends(get_db)):
    action = await db.get(ResponseAction, action_id)
    if action is None:
        raise error("action_not_found", "Response action not found", 404)
    if action.status != "proposed":
        raise error("invalid_action_state", f"Action cannot be rejected from {action.status}", 409)
    operator_name = str(payload.get("operator_name") or "").strip()
    reason = str(payload.get("reason") or "").strip()
    if not operator_name:
        raise error("operator_name_required", "operator_name is required")
    if not reason:
        raise error("reason_required", "reason is required")
    now = datetime.utcnow()
    action.status = "rejected"
    action.operator_name = operator_name
    action.reason = reason
    action.updated_at = now
    db.add(AuditLog(actor=operator_name, action="reject", object=f"response_action:{action.id}", timestamp=now))
    await db.commit()
    from app.orchestration.checkpointer import get_checkpointer
    from app.orchestration.scan import resume_scan
    linked_scan_id = await get_checkpointer().get_scan_for_action(action.id)
    if linked_scan_id:
        await resume_scan(linked_scan_id, {
            "decision": "rejected",
            "operator": operator_name,
            "reason": reason,
            "utc_time": now.isoformat() + "Z",
        })
    await dashboard_hub.broadcast_dashboard({
        "type": "action.updated",
        "timestamp": now.isoformat() + "Z",
        "data": {"action_id": action.id, "status": "rejected"},
    })
    return {"id": action.id, "status": "rejected"}


@router.get("/verification/{action_id}")
async def verification(action_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(VerificationLog).where(VerificationLog.action_id == action_id).order_by(VerificationLog.timestamp.desc()).limit(1))
    row = result.scalar_one_or_none()
    if row is None:
        raise error("verification_not_available", "Verification not available", 404)
    return {
        "actionId": action_id,
        "checkType": row.check_type,
        "expected": row.expected,
        "observed": row.observed,
        "result": row.result,
        "evidence": row.evidence,
        "timestampUtc": row.timestamp.isoformat() + "Z",
    }


@router.get("/audit-logs")
async def audit_logs(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(AuditLog).order_by(AuditLog.timestamp.desc()).limit(100))
    return [
        {
            "actor": row.actor,
            "action": row.action,
            "object": row.object,
            "timestampUtc": row.timestamp.isoformat() + "Z",
        }
        for row in result.scalars()
    ]


@router.post("/scans")
async def start_scan(payload: dict, db: AsyncSession = Depends(get_db)):
    server_id = str(payload.get("server_id") or "")
    window_minutes = payload.get("window_minutes", 0)
    if window_minutes not in {0, 5, 15, 60}:
        raise error("invalid_window", "window_minutes must be 0 (live), 5, 15 or 60")
    server = await db.get(Server, server_id)
    if server is None:
        raise error("server_not_found", "Server not found", 404)
    heartbeat_age = None
    if server.last_heartbeat:
        heartbeat_age = (datetime.utcnow() - server.last_heartbeat).total_seconds()
    if heartbeat_age is None or heartbeat_age > 20:
        raise error("server_offline", "The server is offline or already being scanned", 409)
    from app.orchestration.scan import run_scan
    from app.orchestration.task_manager import scan_task_manager
    if scan_task_manager.active_scan_for_server(server_id):
        raise error("scan_in_progress", "The server is offline or already being scanned", 409)
    existing = await db.execute(
        select(Scan).where(Scan.server_id == server_id, Scan.status.in_(["running", "waiting_for_approval"]))
    )
    if existing.scalar_one_or_none():
        raise error("scan_in_progress", "The server is offline or already being scanned", 409)
    scan = Scan(
        server_id=server_id,
        window_minutes=int(window_minutes),
        status="running",
        progress={"agents": []},
    )
    db.add(scan)
    await db.commit()
    agents = [
        {"name": "monitor", "state": "waiting", "lifecycle_status": "PENDING"},
        {"name": "detection", "state": "waiting", "lifecycle_status": "PENDING"},
        {"name": "investigation", "state": "waiting", "lifecycle_status": "PENDING"},
        {"name": "response", "state": "waiting", "lifecycle_status": "PENDING"},
        {"name": "verification", "state": "waiting", "lifecycle_status": "PENDING"},
    ]
    scan.progress = {"agents": agents}
    await db.commit()
    from app.orchestration.scan import _SCAN_WS_SEQ, next_scan_seq, reset_scan_seq
    reset_scan_seq(scan.id)
    init_seq = next_scan_seq(scan.id)
    await dashboard_hub.broadcast_dashboard({
        "type": "scan.updated",
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "data": {
            "scan_id": scan.id,
            "run_kind": "scan",
            "seq": init_seq,
            "server_id": server_id,
            "window_minutes": int(window_minutes),
            "status": "running",
            "agents": agents,
        },
    })
    scan_task_manager.start_scan(scan.id, server_id, lambda sid=scan.id: run_scan(sid))
    return {
        "scan_id": scan.id,
        "scanId": scan.id,
        "serverId": server_id,
        "windowMinutes": int(window_minutes),
        "status": "running",
        "run_kind": "scan",
        "seq": init_seq,
        "agents": agents,
    }


@router.get("/scans/active")
async def get_active_scan(server_id: str, db: AsyncSession = Depends(get_db)):
    from app.orchestration.scan import _SCAN_WS_SEQ
    result = await db.execute(
        select(Scan)
        .where(Scan.server_id == server_id, Scan.status.in_(["running", "waiting_for_approval"]))
        .order_by(Scan.updated_at.desc())
        .limit(1)
    )
    scan = result.scalar_one_or_none()
    if scan is None:
        return {"scan": None}
    prog = dict(scan.progress or {})
    return {
        "scan": {
            "scanId": scan.id,
            "serverId": scan.server_id,
            "windowMinutes": scan.window_minutes,
            "status": scan.status,
            "run_kind": "scan",
            "seq": _SCAN_WS_SEQ.get(scan.id, 0),
            "threatDetected": prog.get("threatDetected"),
            "noThreatDetected": prog.get("noThreatDetected"),
            "agents": prog.get("agents", []),
            "updatedAtUtc": scan.updated_at.isoformat() + "Z",
            "window": prog.get("window"),
            "agentStatuses": prog.get("agentStatuses", {}),
            "agentExecutionTimes": prog.get("agentExecutionTimes", {}),
            "executionTrace": prog.get("executionTrace", []),
            "waitingSeconds": prog.get("waitingSeconds", 0.0),
            "integrityResult": prog.get("integrityAudit"),
            "finalSummary": prog.get("finalSummary"),
        }
    }


@router.get("/scans/{scan_id}")
async def get_scan(scan_id: str, db: AsyncSession = Depends(get_db)):
    from app.orchestration.scan import _SCAN_WS_SEQ
    scan = await db.get(Scan, scan_id)
    if scan is None:
        raise error("scan_not_found", "Scan not found", 404)
    prog = dict(scan.progress or {})
    return {
        "scanId": scan.id,
        "serverId": scan.server_id,
        "windowMinutes": scan.window_minutes,
        "status": scan.status,
        "run_kind": "scan",
        "seq": _SCAN_WS_SEQ.get(scan.id, 0),
        "threatDetected": prog.get("threatDetected"),
        "noThreatDetected": prog.get("noThreatDetected"),
        "agents": prog.get("agents", []),
        "updatedAtUtc": scan.updated_at.isoformat() + "Z",
        "window": prog.get("window"),
        "agentStatuses": prog.get("agentStatuses", {}),
        "agentExecutionTimes": prog.get("agentExecutionTimes", {}),
        "executionTrace": prog.get("executionTrace", []),
        "waitingSeconds": prog.get("waitingSeconds", 0.0),
        "integrityResult": prog.get("integrityAudit"),
        "finalSummary": prog.get("finalSummary"),
    }


@router.post("/scans/{scan_id}/cancel")
async def cancel_scan(scan_id: str, db: AsyncSession = Depends(get_db)):
    from app.orchestration.task_manager import scan_task_manager
    scan = await db.get(Scan, scan_id)
    if scan is None:
        raise error("scan_not_found", "Scan not found", 404)
    if scan.status not in {"running", "waiting_for_approval"}:
        raise error("scan_not_running", "Scan is not running", 409)
    scan.status = "cancelled"
    scan.updated_at = datetime.utcnow()
    scan.progress = {
        **scan.progress,
        "cancelled": True,
        "agents": scan.progress.get("agents", []),
    }
    await db.commit()
    scan_task_manager.cancel_scan(scan.id)
    from app.orchestration.scan import next_scan_seq
    cancel_seq = next_scan_seq(scan.id)
    await dashboard_hub.broadcast_dashboard({
        "type": "scan.updated",
        "timestamp": scan.updated_at.isoformat() + "Z",
        "data": {
            "scan_id": scan.id,
            "run_kind": "scan",
            "seq": cancel_seq,
            "server_id": scan.server_id,
            "window_minutes": scan.window_minutes,
            "status": "cancelled",
            "cancelled": True,
            "agents": scan.progress.get("agents", []),
        },
    })
    return {"scan_id": scan.id, "status": "cancelled", "run_kind": "scan", "seq": cancel_seq}


# --- Continuous 24/7 Five-Agent Live Loop controls ---

@router.post("/loop/start")
async def start_live_loop(payload: dict, db: AsyncSession = Depends(get_db)):
    from app.orchestration.loop import loop_manager
    server_id = str(payload.get("server_id") or "")
    server = await db.get(Server, server_id)
    if server is None:
        raise error("server_not_found", "Server not found", 404)
    return loop_manager.start_loop(server_id)


@router.post("/loop/pause")
async def pause_live_loop(payload: dict, db: AsyncSession = Depends(get_db)):
    from app.orchestration.loop import loop_manager
    server_id = str(payload.get("server_id") or "")
    server = await db.get(Server, server_id)
    if server is None:
        raise error("server_not_found", "Server not found", 404)
    return loop_manager.pause_loop(server_id)


@router.get("/loop/status")
async def get_live_loop_status(server_id: str):
    from app.orchestration.loop import loop_manager
    return loop_manager.get_loop_status(server_id)


@router.get("/loop/latest")
async def get_live_loop_latest(server_id: str):
    from app.orchestration.loop import loop_manager
    return loop_manager.get_latest_snapshot(server_id)
