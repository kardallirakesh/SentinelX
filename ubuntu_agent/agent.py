import asyncio
import json
import os
import platform
import socket
import sqlite3
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import psutil
import websockets


BACKEND_WS_URL = os.getenv("BACKEND_WS_URL", "ws://192.168.118.1:8000/ws/agent")
AGENT_ID_PATH = Path(os.getenv("AGENT_ID_PATH", "~/.sentinelx_agent_id")).expanduser()
QUEUE_PATH = Path(os.getenv("QUEUE_PATH", "~/.sentinelx_queue.db")).expanduser()
AGENT_VERSION = "1.0.0"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_agent_id() -> str:
    AGENT_ID_PATH.parent.mkdir(parents=True, exist_ok=True)
    if AGENT_ID_PATH.exists():
        return AGENT_ID_PATH.read_text(encoding="utf-8").strip()
    agent_id = str(uuid.uuid4())
    AGENT_ID_PATH.write_text(agent_id, encoding="utf-8")
    return agent_id


def get_os_name() -> str:
    try:
        release = platform.freedesktop_os_release()
        name = release.get("PRETTY_NAME") or release.get("NAME")
        if name:
            return str(name)
    except (AttributeError, OSError):
        pass
    return "Ubuntu Linux"


def get_agent_ip() -> str | None:
    configured = os.getenv("SENTINELX_AGENT_IP")
    if configured:
        return configured
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.168.118.1", 8000))
            return sock.getsockname()[0]
    except OSError:
        return None


class MessageQueue:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS queue "
            "(message_id TEXT PRIMARY KEY, envelope TEXT NOT NULL)"
        )
        self.db.commit()

    def put(self, envelope: dict) -> None:
        self.db.execute(
            "INSERT OR IGNORE INTO queue(message_id, envelope) VALUES (?, ?)",
            (envelope["message_id"], json.dumps(envelope)),
        )
        self.db.commit()

    def pop_all(self) -> list[dict]:
        rows = self.db.execute(
            "SELECT envelope FROM queue ORDER BY rowid"
        ).fetchall()
        return [json.loads(row[0]) for row in rows]

    def acknowledge(self, message_id: str) -> None:
        self.db.execute("DELETE FROM queue WHERE message_id=?", (message_id,))
        self.db.commit()


def envelope(message_type: str, agent_id: str, data: dict) -> dict:
    return {
        "type": message_type,
        "version": 1,
        "message_id": str(uuid.uuid4()),
        "agent_id": agent_id,
        "sent_at": utc_now(),
        "data": data,
    }


def inventory() -> dict:
    memory = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    process_rows = []
    for process in psutil.process_iter(["pid", "name", "username", "cpu_percent", "memory_percent"]):
        try:
            process_rows.append(process.info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return {
        "os_version": get_os_name(),
        "architecture": os.uname().machine,
        "uptime_seconds": int(psutil.boot_time()),
        "cpu_cores": psutil.cpu_count(),
        "total_ram_bytes": memory.total,
        "disk_size_bytes": disk.total,
        "processes": process_rows[:500],
        "services": [],
        "ports": [],
        "users": [],
        "firewall": {"status": "Not available"},
    }


async def run() -> None:
    agent_id = get_agent_id()
    queue = MessageQueue(QUEUE_PATH)
    reconnect_delay = 1

    while True:
        try:
            async with websockets.connect(BACKEND_WS_URL, ping_interval=20) as websocket:
                reconnect_delay = 1
                await websocket.send(json.dumps(envelope("hello", agent_id, {
                    "hostname": os.uname().nodename,
                    "OS": get_os_name(),
                    "kernel": os.uname().release,
                    "IP": get_agent_ip(),
                    "agent_version": AGENT_VERSION,
                })))
                pending = {}

                async def heartbeat() -> None:
                    while True:
                        await asyncio.sleep(10)
                        await websocket.send(json.dumps(envelope("heartbeat", agent_id, {})))

                async def inventory_loop() -> None:
                    while True:
                        await asyncio.sleep(60)
                        await websocket.send(json.dumps(envelope("inventory", agent_id, inventory())))

                async def metrics_loop() -> None:
                    previous = psutil.net_io_counters()
                    while True:
                        await asyncio.sleep(5)
                        current = psutil.net_io_counters()
                        memory = psutil.virtual_memory()
                        disk = psutil.disk_usage("/")
                        message = envelope("event", agent_id, {
                            "event_id": str(uuid.uuid4()),
                            "event_type": "server_metrics",
                            "timestamp": utc_now(),
                            "hostname": os.uname().nodename,
                            "metrics": {
                                "cpu_usage_percent": psutil.cpu_percent(interval=None),
                                "memory_usage_percent": memory.percent,
                                "disk_usage_percent": disk.percent,
                                "network_upload_bytes_per_second": max(0, current.bytes_sent - previous.bytes_sent) / 5,
                                "network_download_bytes_per_second": max(0, current.bytes_recv - previous.bytes_recv) / 5,
                                "process_count": len(psutil.pids()),
                            },
                        })
                        queue.put(message)
                        await websocket.send(json.dumps(message))
                        previous = current

                async def receive() -> None:
                    async for raw in websocket:
                        payload = json.loads(raw)
                        if payload.get("type") == "ack":
                            message_id = payload.get("message_id")
                            if payload.get("data", {}).get("accepted") and message_id:
                                queue.acknowledge(str(message_id))

                tasks = [
                    asyncio.create_task(heartbeat()),
                    asyncio.create_task(inventory_loop()),
                    asyncio.create_task(metrics_loop()),
                    asyncio.create_task(receive()),
                ]
                await asyncio.gather(*tasks)
        except Exception as error:
            print(f"SentinelX agent reconnecting: {error}", file=sys.stderr)
            await asyncio.sleep(reconnect_delay)
            reconnect_delay = min(reconnect_delay * 2, 30)


if __name__ == "__main__":
    asyncio.run(run())
