from datetime import datetime, timedelta
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.db.models import Incident, IncidentEvent, SecurityEvent, ServerMetric


CRITICALITY_SCORE = {
    "low": 20,
    "medium": 50,
    "high": 75,
    "critical": 100,
}


async def detect_event(session: AsyncSession, event: SecurityEvent, criticality: str) -> Incident | None:
    if event.type == "ssh_auth_failure":
        cutoff = event.timestamp - timedelta(seconds=60)
        result = await session.execute(
            select(SecurityEvent).where(
                SecurityEvent.server_id == event.server_id,
                SecurityEvent.type == "ssh_auth_failure",
                SecurityEvent.source_ip == event.source_ip,
                SecurityEvent.timestamp >= cutoff,
                SecurityEvent.timestamp <= event.timestamp,
            )
        )
        failures = list(result.scalars())
        if len(failures) < 5:
            return None

        invalid = any("invalid" in (row.raw_message or "").lower() for row in failures)
        velocity = min(100, len(failures) * 10)
        factors = {
            "velocity": velocity,
            "authentication": 80 if invalid else 60,
            "privilege": 0,
            "baseline": 0,
            "asset_criticality": CRITICALITY_SCORE.get(criticality, 50),
        }
        return await _upsert_incident(
            session, event, "ssh_brute_force", factors, "open",
        )

    if event.type == "ssh_auth_success":
        cutoff = event.timestamp - timedelta(seconds=60)
        result = await session.execute(
            select(SecurityEvent).where(
                SecurityEvent.server_id == event.server_id,
                SecurityEvent.type == "ssh_auth_failure",
                SecurityEvent.source_ip == event.source_ip,
                SecurityEvent.timestamp >= cutoff,
                SecurityEvent.timestamp <= event.timestamp,
            )
        )
        failures = list(result.scalars())
        if len(failures) < 5:
            return None
        factors = {
            "velocity": min(100, len(failures) * 10),
            "authentication": 100,
            "privilege": 0,
            "baseline": 0,
            "asset_criticality": CRITICALITY_SCORE.get(criticality, 50),
        }
        return await _upsert_incident(
            session, event, "ssh_success_after_failures", factors, "investigating",
        )

    fields = event.fields if isinstance(event.fields, dict) else {}
    key = str(fields.get("key") or "")
    if event.type.startswith("audit_") and key in {
        "sentinelx_identity",
        "sentinelx_sudoers",
        "sentinelx_ssh_config",
    }:
        factors = {
            "velocity": 0,
            "authentication": 0,
            "privilege": 100,
            "baseline": 0,
            "asset_criticality": CRITICALITY_SCORE.get(criticality, 50),
        }
        return await _upsert_incident(
            session, event, "sensitive_linux_change", factors, "open",
        )

    return None


async def _upsert_incident(
    session: AsyncSession,
    event: SecurityEvent,
    rule: str,
    factors: dict[str, int],
    status: str,
) -> Incident:
    result = await session.execute(
        select(Incident).where(
            Incident.server_id == event.server_id,
            Incident.source_ip == event.source_ip,
            Incident.rule == rule,
            Incident.status.in_(["open", "investigating", "awaiting_approval", "responding"]),
        )
    )
    incident = result.scalar_one_or_none()
    risk = (
        0.35 * factors["velocity"]
        + 0.25 * factors["authentication"]
        + 0.20 * factors["privilege"]
        + 0.10 * factors["baseline"]
        + 0.10 * factors["asset_criticality"]
    )
    if rule == "ssh_success_after_failures":
        risk = max(risk, 60)
    severity = "critical" if risk >= 80 else "high" if risk >= 60 else "medium" if risk >= 40 else "low" if risk >= 20 else "informational"

    if incident is None:
        incident = Incident(
            server_id=event.server_id,
            source_ip=event.source_ip,
            rule=rule,
            severity=severity,
            risk_score=round(risk, 2),
            factors=factors,
            status=status,
            first_seen=event.timestamp,
            last_seen=event.timestamp,
        )
        session.add(incident)
        await session.flush()
    else:
        incident.risk_score = round(risk, 2)
        incident.severity = severity
        incident.factors = factors
        incident.last_seen = event.timestamp

    link = IncidentEvent(incident_id=incident.id, event_id=event.event_id)
    session.add(link)
    await session.flush()
    return incident
