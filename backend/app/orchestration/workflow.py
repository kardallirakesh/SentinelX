import logging
from datetime import datetime
from sqlalchemy import select
from app.agents.investigation_agent import (
    InvestigationInput,
    run_investigation as run_investigation_agent,
)
from app.agents.registry import get_rule
from app.agents.settings import load_agent_config
from app.agents.tools import build_evidence_pack
from app.db.models import AgentRun, Incident, IncidentEvent, Investigation, SecurityEvent, Server
from app.db.session import SessionLocal
from app.ws.hub import dashboard_hub

logger = logging.getLogger("sentinelx.workflow")


async def run_investigation(incident_id: str) -> None:
    """Run the Investigation agent for a single real-time incident."""
    cfg = load_agent_config()
    async with SessionLocal() as session:
        incident = await session.get(Incident, incident_id)
        if incident is None:
            return
        server = await session.get(Server, incident.server_id)
        run = AgentRun(
            incident_id=incident_id,
            agent="investigation",
            status="running",
            step="collecting evidence",
            input={"incident_id": incident_id},
            started_at=datetime.utcnow(),
        )
        session.add(run)
        incident.status = "investigating"
        await session.commit()
        await dashboard_hub.broadcast_dashboard({
            "type": "agent.run",
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "data": {"incident_id": incident_id, "agent": "investigation", "status": "running", "step": "collecting evidence"},
        })

        links = (await session.execute(
            select(IncidentEvent).where(IncidentEvent.incident_id == incident_id)
        )).scalars()
        event_ids = [link.event_id for link in links]
        events = []
        if event_ids:
            event_result = await session.execute(
                select(SecurityEvent)
                .where(SecurityEvent.event_id.in_(event_ids))
                .order_by(SecurityEvent.timestamp.asc())
            )
            events = list(event_result.scalars().all())

        serialized_events = [
            {
                "event_id": event.event_id,
                "server_id": event.server_id,
                "type": event.type,
                "timestamp": event.timestamp.isoformat() + "Z",
                "source_ip": event.source_ip,
                "username": event.username,
                "raw_message": event.raw_message or "",
                "audit_event_id": event.audit_event_id,
                "fields": event.fields if isinstance(event.fields, dict) else {},
            }
            for event in events[:100]
        ]

        rule_obj = get_rule(incident.rule)
        server_info = {
            "id": incident.server_id,
            "hostname": server.hostname if server else "unknown",
            "ip": server.ip if server else None,
            "criticality": server.criticality if server else "medium",
        }
        window = {
            "start_utc": incident.first_seen.isoformat() + "Z",
            "end_utc": incident.last_seen.isoformat() + "Z",
        }
        finding = {
            "rule_id": incident.rule,
            "category": rule_obj.category if rule_obj else "unknown",
            "mitre_technique": list(rule_obj.mitre_technique) if rule_obj else [],
            "severity": incident.severity,
            "risk_score": incident.risk_score,
            "source_ip": incident.source_ip,
            "detection_factors": incident.factors if isinstance(incident.factors, dict) else {},
            "evidence_event_ids": [ev["event_id"] for ev in serialized_events],
        }
        bundle = build_evidence_pack(
            finding=finding,
            all_events=serialized_events,
            metrics_summary={"sample_count": 0, "gaps": []},
            server_info=server_info,
            window=window,
            absent_telemetry=[],
            rule_entry=rule_obj.to_dict() if rule_obj else None,
            config=cfg,
        )
        bundle["incident"] = {
            "id": incident.id,
            "rule": incident.rule,
            "severity": incident.severity,
            "risk_score": incident.risk_score,
            "source_ip": incident.source_ip,
            "first_seen": window["start_utc"],
            "last_seen": window["end_utc"],
        }

        try:
            output = await run_investigation_agent(
                InvestigationInput(
                    evidence_bundle=bundle,
                    stored_events=serialized_events,
                    window_start_utc=window["start_utc"],
                    window_end_utc=window["end_utc"],
                    primary_source_ip=incident.source_ip,
                ),
                config=cfg,
                session=session,
                server_id=incident.server_id,
            )
            report = output.report
            model = output.model
            run.status = "completed"
            run.step = "report ready"
            run.output = report
            run.ended_at = datetime.utcnow()
            existing_inv = await session.get(Investigation, incident_id)
            if existing_inv is None:
                session.add(Investigation(incident_id=incident_id, report=report, model=model))
            else:
                existing_inv.report = report
                existing_inv.model = model
            await session.commit()
            await dashboard_hub.broadcast_dashboard({
                "type": "investigation.ready",
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "data": {"incident_id": incident_id, "model": model, "evidence_support_score": output.evidence_support_score},
            })
        except Exception as error:
            logger.exception("Real-time investigation failed for incident %s", incident_id)
            run.status = "failed"
            run.error = str(error)
            run.ended_at = datetime.utcnow()
            incident.status = "failed"
            await session.commit()
            await dashboard_hub.broadcast_dashboard({
                "type": "agent.run",
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "data": {"incident_id": incident_id, "agent": "investigation", "status": "failed", "error": str(error)},
            })
