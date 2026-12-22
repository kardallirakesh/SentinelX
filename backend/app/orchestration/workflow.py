import asyncio
from datetime import datetime
from sqlalchemy import select
from app.agents.investigation_agent import run_investigation, InvestigationInput
from app.db.models import AgentRun, Incident, IncidentEvent, Investigation, SecurityEvent
from app.db.session import SessionLocal
from app.ws.hub import dashboard_hub


async def run_investigation(incident_id: str) -> None:
    async with SessionLocal() as session:
        incident = await session.get(Incident, incident_id)
        if incident is None:
            return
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
        event_result = await session.execute(
            select(SecurityEvent).where(SecurityEvent.event_id.in_(event_ids)).order_by(SecurityEvent.timestamp.asc())
        )
        events = event_result.scalars().all()
        bundle = {
            "incident": {
                "id": incident.id,
                "rule": incident.rule,
                "severity": incident.severity,
                "risk_score": incident.risk_score,
                "source_ip": incident.source_ip,
                "first_seen": incident.first_seen.isoformat(),
                "last_seen": incident.last_seen.isoformat(),
            },
            "events": [
                {
                    "event_id": event.event_id,
                    "type": event.type,
                    "timestamp": event.timestamp.isoformat(),
                    "source_ip": event.source_ip,
                    "username": event.username,
                    "raw_message": event.raw_message,
                    "audit_event_id": event.audit_event_id,
                    "fields": event.fields,
                }
                for event in events[:100]
            ],
        }
        try:
            output = await run_investigation(InvestigationInput(evidence_bundle=bundle))
            report = output.report
            model = output.model
            run.status = "completed"
            run.step = "report ready"
            run.output = report
            run.ended_at = datetime.utcnow()
            session.add(Investigation(incident_id=incident_id, report=report, model=model))
            await session.commit()
            await dashboard_hub.broadcast_dashboard({
                "type": "investigation.ready",
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "data": {"incident_id": incident_id, "model": model},
            })
        except Exception as error:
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
