from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select
from app.config import get_settings
from app.db.models import Scan
from app.db.session import SessionLocal
from app.ws.hub import dashboard_hub

router = APIRouter()
settings = get_settings()


@router.websocket("/ws/dashboard")
async def dashboard_socket(websocket: WebSocket):
    origin = websocket.headers.get("origin")
    if origin and origin not in settings.origins:
        await websocket.close(code=1008)
        return
    await dashboard_hub.connect_dashboard(websocket)
    # Send snapshot of any active or waiting scan immediately on connect/reconnect
    try:
        async with SessionLocal() as session:
            active_scans = (await session.execute(
                select(Scan)
                .where(Scan.status.in_(["running", "waiting_for_approval"]))
                .order_by(Scan.updated_at.desc())
                .limit(5)
            )).scalars().all()
            for scan in active_scans:
                prog = dict(scan.progress or {})
                await websocket.send_json({
                    "type": "scan.updated",
                    "timestamp": scan.updated_at.isoformat() + "Z",
                    "data": {
                        "scan_id": scan.id,
                        "server_id": scan.server_id,
                        "window_minutes": scan.window_minutes,
                        "status": scan.status,
                        "agents": prog.get("agents", []),
                        "agent_statuses": prog.get("agentStatuses", {}),
                        "agent_execution_times": prog.get("agentExecutionTimes", {}),
                        "execution_trace": prog.get("executionTrace", []),
                        "waiting_seconds": prog.get("waitingSeconds", 0.0),
                    },
                })
    except Exception:
        pass
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        dashboard_hub.disconnect_dashboard(websocket)
