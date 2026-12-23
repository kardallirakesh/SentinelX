import ipaddress
import json
import logging
import uuid
import asyncio
from datetime import datetime, timezone
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.config import get_settings
from app.db.models import Server, SecurityEvent, ServerMetric, ResponseAction, Incident, Scan
from app.db.session import SessionLocal
from app.detection.detector import detect_event
from app.ws.hub import dashboard_hub

logger = logging.getLogger("sentinelx.ws.agent")
router = APIRouter()
settings = get_settings()


def utc_datetime(value: str | None) -> datetime:
    if not value:
        return datetime.utcnow()
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo:
            parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
        return parsed
    except ValueError:
        return datetime.utcnow()


def clean_res(value: object) -> object:
    if isinstance(value, str):
        return value.strip().strip("'").strip('"')
    return value


async def get_or_create_server(session: AsyncSession, agent_id: str, data: dict) -> Server:
    result = await session.execute(select(Server).where(Server.agent_id == agent_id))
    server = result.scalar_one_or_none()
    if server is None:
        server = Server(
            agent_id=agent_id,
            hostname=str(data.get("hostname") or "unknown"),
            os=data.get("OS") or data.get("os"),
            kernel=data.get("kernel"),
            ip=data.get("IP") or data.get("ip"),
            agent_version=data.get("agent_version") or data.get("agentVersion"),
            criticality="medium",
        )
        session.add(server)
        await session.flush()
    else:
        server.hostname = str(data.get("hostname") or server.hostname)
        server.os = data.get("OS") or data.get("os") or server.os
        server.kernel = data.get("kernel") or server.kernel
        server.ip = data.get("IP") or data.get("ip") or server.ip
        server.agent_version = data.get("agent_version") or data.get("agentVersion") or server.agent_version
    await session.commit()
    return server


async def update_running_scan_for_action(
    session: AsyncSession,
    action: ResponseAction,
    response_state: str,
    verification_state: str | None = None,
    verification_result: dict | None = None,
) -> str | None:
    """Locate the exact scan linked to ``action.id`` (never guessing by status)."""
    from app.orchestration.checkpointer import get_checkpointer

    incident = await session.get(Incident, action.incident_id)
    if incident is None:
        return None
    linked_scan_id = await get_checkpointer().get_scan_for_action(action.id)
    if not linked_scan_id:
        logger.warning("No linked scan_id found for action_id=%s (incident_id=%s)", action.id, action.incident_id)
        return None
    scan = await session.get(Scan, linked_scan_id)
    if scan is None:
        logger.warning("Linked scan_id=%s not found for action_id=%s", linked_scan_id, action.id)
        return None
    progress = dict(scan.progress or {})
    agents = list(progress.get("agents", []))
    agent_map = {str(item.get("name")): dict(item) for item in agents}
    ordered_names = ("monitor", "detection", "investigation", "response", "verification")
    if "monitor" in agent_map:
        agent_map["monitor"] = agent_map["monitor"]
    agent_map["detection"] = agent_map.get("detection", {"name": "detection", "state": "completed"})
    agent_map["investigation"] = agent_map.get("investigation", {"name": "investigation", "state": "completed"})
    agent_map["response"] = {
        "name": "response",
        "state": response_state,
        "current_step": "Response execution reported",
        "result": action.result or {},
        "response_action_id": action.id,
    }
    if verification_state is not None:
        agent_map["verification"] = {
            "name": "verification",
            "state": "completed" if verification_state == "verified" else "failed",
            "current_step": "Independent state verification complete",
            "result": verification_result or {"status": verification_state},
        }
    elif "verification" not in agent_map:
        agent_map["verification"] = {"name": "verification", "state": "waiting"}
    else:
        agent_map["verification"] = {
            "name": "verification",
            "state": "running",
            "current_step": "Waiting for independent firewall-state verification",
        }
    progress["agents"] = [
        agent_map[name] for name in ordered_names if name in agent_map
    ]
    if verification_state is not None:
        scan.status = "completed" if verification_state == "verified" else "failed"
    scan.progress = progress
    scan.updated_at = datetime.utcnow()
    await session.commit()
    await dashboard_hub.broadcast_dashboard({
        "type": "scan.updated",
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "data": {
            "scan_id": scan.id,
            "server_id": incident.server_id,
            "status": scan.status,
            "agents": progress["agents"],
        },
    })
    return scan.id


async def process_agent_message(
    session: AsyncSession,
    agent_id: str,
    message_type: str,
    data: dict,
) -> tuple[bool, str | None]:
    server_result = await session.execute(select(Server).where(Server.agent_id == agent_id))
    server = server_result.scalar_one_or_none()
    if message_type == "hello":
        server = await get_or_create_server(session, agent_id, data)
        server.last_heartbeat = datetime.utcnow()
        await session.commit()
        await dashboard_hub.broadcast_dashboard({
            "type": "server.status",
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "data": {"server_id": server.id, "status": "online"},
        })
        return True, None

    if server is None:
        return False, "Agent must send hello before this message"

    if message_type == "heartbeat":
        server.last_heartbeat = datetime.utcnow()
        await session.commit()
        await dashboard_hub.broadcast_dashboard({
            "type": "server.status",
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "data": {"server_id": server.id, "status": "online"},
        })
        return True, None

    if message_type == "inventory":
        server.inventory = data
        server.last_event = datetime.utcnow()
        await session.commit()
        return True, None

    if message_type == "event":
        event_id = str(data.get("event_id") or data.get("eventId") or "")
        if not event_id:
            return False, "event_id is required"
        existing = await session.get(SecurityEvent, event_id)
        if existing is not None:
            return True, None

        event_type = str(data.get("event_type") or data.get("type") or "")
        timestamp_value = data.get("event_timestamp") or data.get("timestamp")
        timestamp = utc_datetime(str(timestamp_value) if timestamp_value else None)
        fields = data.get("fields") or data
        if isinstance(fields, dict) and "res" in fields:
            fields = dict(fields)
            fields["res"] = clean_res(fields["res"])
        if "res" in data:
            fields = dict(fields)
            fields["res"] = clean_res(data["res"])

        audit_event_id = data.get("audit_event_id")
        if event_type == "server_metrics" or "metrics" in data:
            metrics = data.get("metrics") or data
            metric = ServerMetric(
                server_id=server.id,
                timestamp=timestamp,
                cpu=metrics.get("cpu_usage_percent") if isinstance(metrics, dict) else None,
                memory=metrics.get("memory_usage_percent") if isinstance(metrics, dict) else None,
                disk=metrics.get("disk_usage_percent") if isinstance(metrics, dict) else None,
                network={
                    "upload_bytes_per_second": metrics.get("network_upload_bytes_per_second"),
                    "download_bytes_per_second": metrics.get("network_download_bytes_per_second"),
                } if isinstance(metrics, dict) else {},
                process_count=metrics.get("process_count") if isinstance(metrics, dict) else None,
            )
            session.add(metric)
            server.last_event = timestamp
            await session.commit()
            await dashboard_hub.broadcast_dashboard({
                "type": "metrics.new",
                "timestamp": timestamp.isoformat() + "Z",
                "data": {"server_id": server.id, "metrics": metrics},
            })
            return True, None

        record = SecurityEvent(
            event_id=event_id,
            server_id=server.id,
            type=event_type,
            timestamp=timestamp,
            source_ip=data.get("source_ip"),
            username=data.get("username"),
            audit_event_id=str(audit_event_id) if audit_event_id else None,
            fields=fields if isinstance(fields, dict) else {},
            raw_message=data.get("raw_message") or data.get("raw_line"),
        )
        session.add(record)
        await session.flush()
        server.last_event = timestamp
        incident = await detect_event(session, record, server.criticality)
        await session.commit()
        await dashboard_hub.broadcast_dashboard({
            "type": "event.new",
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "data": {
                "event_id": event_id,
                "server_id": server.id,
                "type": event_type,
                "timestampUtc": timestamp.isoformat() + "Z",
                "source_ip": record.source_ip,
                "username": record.username,
                "message": (record.raw_message or event_type)[:200],
            },
        })
        if incident is not None:
            from app.orchestration.workflow import run_investigation
            asyncio.create_task(run_investigation(incident.id))
            await dashboard_hub.broadcast_dashboard({
                "type": "incident.created",
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "data": {
                    "incident_id": incident.id,
                    "server_id": server.id,
                    "rule": incident.rule,
                    "severity": incident.severity,
                    "risk_score": incident.risk_score,
                },
            })
        return True, None

    if message_type == "command_result":
        command_id = str(data.get("command_id") or "")
        action = await session.get(ResponseAction, command_id)
        if action is not None:
            action.status = "executed" if data.get("success") else "failed"
            action.executed_at = datetime.utcnow()
            action.result = data
            linked_scan_id = await update_running_scan_for_action(
                session,
                action,
                "completed" if data.get("success") else "failed",
            )
            await session.commit()
            await dashboard_hub.broadcast_dashboard({
                "type": "action.updated",
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "data": {"action_id": action.id, "status": action.status},
            })
            # If command failed (no verification_result will arrive), resume the paused graph now
            if linked_scan_id and not data.get("success"):
                from app.orchestration.scan import resume_scan
                try:
                    await resume_scan(linked_scan_id, {
                        "timeout": False,
                        "success": False,
                        "action_id": action.id,
                        "error": data.get("error") or "Agent command failed",
                    })
                except Exception:
                    logger.exception("Failed resuming scan_id=%s after failed command_result action_id=%s", linked_scan_id, action.id)
        return True, None

    if message_type == "verification_result":
        command_id = str(data.get("command_id") or "")
        action = await session.get(ResponseAction, command_id)
        if action is not None:
            result = str(data.get("result") or "unknown").lower()
            if result not in {"verified", "failed", "unknown"}:
                result = "unknown"
            from app.db.models import VerificationLog
            session.add(VerificationLog(
                action_id=action.id,
                check_type="ufw_state",
                expected=data.get("expected") or {},
                observed=data.get("observed") or {},
                result=result,
                evidence=data.get("evidence") or {},
            ))
            if result == "verified":
                action.status = "executed"
            elif result == "failed":
                action.status = "failed"
            linked_scan_id = await update_running_scan_for_action(
                session,
                action,
                "completed" if result == "verified" else "failed",
                verification_state=result,
                verification_result={
                    "status": result,
                    "expected": data.get("expected") or {},
                    "observed": data.get("observed") or {},
                    "evidence": data.get("evidence") or {},
                    "timestampUtc": datetime.utcnow().isoformat() + "Z",
                },
            )
            await session.commit()
            await dashboard_hub.broadcast_dashboard({
                "type": "verification.result",
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "data": {"action_id": action.id, "result": result},
            })
            if linked_scan_id:
                from app.orchestration.scan import resume_scan
                try:
                    await resume_scan(linked_scan_id, {
                        "timeout": False,
                        "success": result == "verified",
                        "action_id": action.id,
                        "verification_result": result,
                        "expected": data.get("expected") or {},
                        "observed": data.get("observed") or {},
                        "evidence": data.get("evidence") or {},
                    })
                except Exception:
                    logger.exception("Failed resuming scan_id=%s after verification_result action_id=%s", linked_scan_id, action.id)
        return True, None

    return False, f"Unsupported message type: {message_type}"



@router.websocket("/ws/agent")
async def agent_socket(websocket: WebSocket):
    await websocket.accept()
    agent_id: str | None = None

    try:
        while True:
            message = await websocket.receive()

            # Handle normal client disconnects.
            if message["type"] == "websocket.disconnect":
                break

            raw = message.get("text")

            if raw is None:
                continue

            if len(raw.encode("utf-8")) > 512_000:
                await websocket.send_json({
                    "type": "ack",
                    "version": 1,
                    "data": {
                        "accepted": False,
                        "reason": "message too large",
                    },
                })
                continue

            try:
                envelope = json.loads(raw)
            except json.JSONDecodeError:
                continue

            if not isinstance(envelope, dict):
                continue

            if envelope.get("version") != 1:
                continue

            agent_id = str(
                envelope.get("agent_id") or agent_id or ""
            )

            if not agent_id or len(agent_id) > 128:
                continue

            message_type = str(envelope.get("type") or "")
            data = envelope.get("data")

            if not isinstance(data, dict):
                continue

            async with SessionLocal() as session:
                accepted, reason = await process_agent_message(
                    session,
                    agent_id,
                    message_type,
                    data,
                )

            await websocket.send_json({
                "type": "ack",
                "version": 1,
                "message_id": envelope.get("message_id"),
                "data": {
                    "accepted": accepted,
                    "reason": reason,
                },
            })

            if accepted and message_type == "hello":
                await dashboard_hub.connect_agent(
                    agent_id,
                    websocket,
                )

    except WebSocketDisconnect:
        pass

    finally:
        if agent_id:
            dashboard_hub.disconnect_agent(
                agent_id,
                websocket,
            )
