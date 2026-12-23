import asyncio
import json
import os
import platform
import re
import socket
import sqlite3
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import psutil
import websockets


BACKEND_WS_URL = os.getenv("BACKEND_WS_URL", "ws://127.0.0.1:8000/ws/agent")
AGENT_ID_PATH = Path(os.getenv("AGENT_ID_PATH", "~/.sentinelx_agent_id")).expanduser()
QUEUE_PATH = Path(os.getenv("QUEUE_PATH", "~/.sentinelx_queue.db")).expanduser()
HELPER_PATH = os.getenv("SENTINELX_HELPER_PATH", "/usr/local/sbin/sentinelx_helper")
AUTH_LOG = os.getenv("SENTINELX_AUTH_LOG", "/var/log/auth.log")
AUDIT_LOG = os.getenv("SENTINELX_AUDIT_LOG", "/var/log/audit/audit.log")
AGENT_VERSION = "1.0.0"
METRICS_INTERVAL_SECONDS = max(1, int(os.getenv("METRICS_INTERVAL_SECONDS", "1")))
HEARTBEAT_INTERVAL_SECONDS = max(1, int(os.getenv("HEARTBEAT_INTERVAL_SECONDS", "5")))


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
        self.db.execute("CREATE TABLE IF NOT EXISTS queue (message_id TEXT PRIMARY KEY, envelope TEXT NOT NULL)")
        self.db.commit()

    def put(self, envelope: dict) -> None:
        self.db.execute(
            "INSERT OR IGNORE INTO queue(message_id, envelope) VALUES (?, ?)",
            (envelope["message_id"], json.dumps(envelope)),
        )
        self.db.commit()

    def pop_all(self) -> list[dict]:
        rows = self.db.execute("SELECT envelope FROM queue ORDER BY rowid").fetchall()
        return [json.loads(row[0]) for row in rows]

    def acknowledge(self, message_id: str) -> None:
        self.db.execute("DELETE FROM queue WHERE message_id=?", (message_id,),)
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
        "firewall": {"status": "Available"},
    }


def parse_auth_line(raw_line: str) -> dict | None:
    line = raw_line.strip()
    if not line:
        return None
    lower = line.lower()
    if "failed password" in lower:
        event_type = "ssh_invalid_user" if "invalid user" in lower else "ssh_auth_failure"
        ip_match = re.search(r"from\s+(\S+)", lower)
        user_match = re.search(r"for\s+(?:invalid user\s+)?(\S+)\s+from", lower)
        return {
            "event_type": event_type,
            "source_ip": ip_match.group(1) if ip_match else None,
            "username": user_match.group(1) if user_match else None,
            "raw_line": line,
        }
    if "accepted password" in lower or "accepted publickey" in lower:
        ip_match = re.search(r"from\s+(\S+)", lower)
        user_match = re.search(r"for\s+(\S+)\s+from", lower)
        return {
            "event_type": "ssh_auth_success",
            "source_ip": ip_match.group(1) if ip_match else None,
            "username": user_match.group(1) if user_match else None,
            "raw_line": line,
        }
    return None


def parse_audit_line(raw_line: str) -> dict:
    fields = {}
    for key, value in re.findall(r"(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=([^\s]+)", raw_line):
        fields[key] = value.strip('"').rstrip('"')
    return {
        "event_type": "audit_" + (str(fields.get("key") or fields.get("type") or "record")).lower(),
        "audit_event_id": fields.get("serial") or fields.get("msg") or None,
        "source_ip": fields.get("addr") or fields.get("rhost") or None,
        "username": fields.get("acct") or fields.get("auid") or None,
        "raw_line": raw_line.strip(),
        "fields": fields,
    }


def tail_lines(path: str):
    try:
        file_handle = open(path, "r", encoding="utf-8", errors="replace")
        file_handle.seek(0, os.SEEK_END)
        inode = os.fstat(file_handle.fileno()).st_ino
        while True:
            line = file_handle.readline()
            if line:
                yield line
                continue
            try:
                current = os.stat(path)
                if current.st_ino != inode:
                    file_handle.close()
                    file_handle = open(path, "r", encoding="utf-8", errors="replace")
                    inode = os.fstat(file_handle.fileno()).st_ino
            except FileNotFoundError:
                pass
            yield None
    except FileNotFoundError:
        return


def run_helper(action: str, ip: str) -> dict:
    command = ["sudo", "-n", HELPER_PATH, action, ip]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=20, check=False)
        if result.stdout.strip():
            try:
                payload = json.loads(result.stdout)
                payload["returncode"] = result.returncode
                return payload
            except json.JSONDecodeError:
                pass
        return {"success": result.returncode == 0, "output": result.stdout, "error": result.stderr, "returncode": result.returncode}
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"success": False, "output": "", "error": str(error), "returncode": None}


def ipaddress_in_firewall_status(status_output: str, ip: str) -> bool:
    return ip in status_output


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

                async def heartbeat() -> None:
                    while True:
                        await asyncio.sleep(HEARTBEAT_INTERVAL_SECONDS)
                        await websocket.send(json.dumps(envelope("heartbeat", agent_id, {})))

                async def inventory_loop() -> None:
                    while True:
                        await asyncio.sleep(60)
                        message = envelope("inventory", agent_id, inventory())
                        queue.put(message)
                        await websocket.send(json.dumps(message))

                async def metrics_loop() -> None:
                    previous = psutil.net_io_counters()
                    while True:
                        await asyncio.sleep(METRICS_INTERVAL_SECONDS)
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
                                "network_upload_bytes_per_second": max(0, current.bytes_sent - previous.bytes_sent) / METRICS_INTERVAL_SECONDS,
                                "network_download_bytes_per_second": max(0, current.bytes_recv - previous.bytes_recv) / METRICS_INTERVAL_SECONDS,
                                "process_count": len(psutil.pids()),
                            },
                        })
                        queue.put(message)
                        await websocket.send(json.dumps(message))
                        previous = current

                async def auth_loop() -> None:
                    for raw_line in tail_lines(AUTH_LOG):
                        if raw_line is None:
                            await asyncio.sleep(0.25)
                            continue
                        parsed = parse_auth_line(raw_line)
                        if parsed:
                            message = envelope("event", agent_id, {
                                "event_id": str(uuid.uuid4()),
                                "event_type": parsed["event_type"],
                                "timestamp": utc_now(),
                                "source_ip": parsed["source_ip"],
                                "username": parsed["username"],
                                "raw_line": parsed["raw_line"],
                                "fields": {"source": "auth.log"},
                            })
                            queue.put(message)
                            await websocket.send(json.dumps(message))

                async def audit_loop() -> None:
                    for raw_line in tail_lines(AUDIT_LOG):
                        if raw_line is None:
                            await asyncio.sleep(0.25)
                            continue
                        if not raw_line.strip():
                            continue
                        parsed = parse_audit_line(raw_line)
                        message = envelope("event", agent_id, {
                            "event_id": str(uuid.uuid4()),
                            "event_type": parsed["event_type"],
                            "timestamp": utc_now(),
                            "audit_event_id": parsed["audit_event_id"],
                            "source_ip": parsed["source_ip"],
                            "username": parsed["username"],
                            "raw_line": parsed["raw_line"],
                            "fields": parsed["fields"],
                        })
                        queue.put(message)
                        await websocket.send(json.dumps(message))

                async def receive() -> None:
                    async for raw in websocket:
                        payload = json.loads(raw)
                        if payload.get("type") == "ack":
                            message_id = payload.get("message_id")
                            if payload.get("data", {}).get("accepted") and message_id:
                                queue.acknowledge(str(message_id))
                            continue
                        if payload.get("type") != "command":
                            continue
                        data = payload.get("data") or {}
                        command_id = str(data.get("command_id") or "")
                        command_type = str(data.get("type") or "")
                        ip = str(data.get("IP") or "")
                        if command_type != "block_ip" or not command_id or not ip:
                            continue
                        result = await asyncio.to_thread(run_helper, "block", ip)
                        command_result = envelope("command_result", agent_id, {
                            "command_id": command_id,
                            "success": bool(result.get("success")),
                            "output": result.get("output", ""),
                            "error": result.get("error", ""),
                        })
                        queue.put(command_result)
                        await websocket.send(json.dumps(command_result))
                        if result.get("success"):
                            status = await asyncio.to_thread(run_helper, "status", ip)
                            status_output = str(status.get("output") or "")
                            rule_exists = ipaddress_in_firewall_status(status_output, ip)
                            ufw_active = "Status: active" in status_output
                            verification = envelope("verification_result", agent_id, {
                                "command_id": command_id,
                                "result": "verified" if rule_exists and ufw_active else "failed",
                                "expected": {"ip": ip, "port": 22, "protocol": "tcp", "action": "deny"},
                                "observed": {"ufw_status": status_output, "rule_exists": rule_exists, "ufw_active": ufw_active},
                                "evidence": {"check_type": "ufw_state", "rule_exists": rule_exists, "ufw_active": ufw_active},
                            })
                            queue.put(verification)
                            await websocket.send(json.dumps(verification))

                tasks = [
                    asyncio.create_task(heartbeat()),
                    asyncio.create_task(inventory_loop()),
                    asyncio.create_task(metrics_loop()),
                    asyncio.create_task(auth_loop()),
                    asyncio.create_task(audit_loop()),
                    asyncio.create_task(receive()),
                ]
                await asyncio.gather(*tasks)
        except Exception as error:
            print(f"SentinelX agent reconnecting: {error}", file=sys.stderr)
            await asyncio.sleep(reconnect_delay)
            reconnect_delay = min(reconnect_delay * 2, 30)


if __name__ == "__main__":
    asyncio.run(run())
