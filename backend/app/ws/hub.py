import asyncio
from collections.abc import Iterable
from fastapi import WebSocket


class ConnectionHub:
    def __init__(self) -> None:
        self.dashboard: set[WebSocket] = set()
        self.agents: dict[str, WebSocket] = {}

    async def connect_dashboard(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.dashboard.add(websocket)

    def disconnect_dashboard(self, websocket: WebSocket) -> None:
        self.dashboard.discard(websocket)

    async def broadcast_dashboard(self, message: dict) -> None:
        dead: list[WebSocket] = []
        for websocket in tuple(self.dashboard):
            try:
                await websocket.send_json(message)
            except Exception:
                dead.append(websocket)
        for websocket in dead:
            self.disconnect_dashboard(websocket)

    async def connect_agent(self, agent_id: str, websocket: WebSocket) -> None:
        old = self.agents.get(agent_id)
        if old is not None and old is not websocket:
            try:
                await old.close(code=1001)
            except Exception:
                pass
        self.agents[agent_id] = websocket

    def disconnect_agent(self, agent_id: str, websocket: WebSocket) -> None:
        if self.agents.get(agent_id) is websocket:
            self.agents.pop(agent_id, None)

    async def send_agent(self, agent_id: str, message: dict) -> bool:
        websocket = self.agents.get(agent_id)
        if websocket is None:
            return False
        try:
            await websocket.send_json(message)
            return True
        except Exception:
            self.disconnect_agent(agent_id, websocket)
            return False


dashboard_hub = ConnectionHub()
