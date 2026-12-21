from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from app.config import get_settings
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
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        dashboard_hub.disconnect_dashboard(websocket)
