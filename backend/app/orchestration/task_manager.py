"""Background scan task manager, concurrency limits, watchdogs & WS coalescer.

Owns scan tasks independently of HTTP request or dashboard WebSocket lifetimes
so browser refreshes or disconnects never stop an active scan.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from collections.abc import Awaitable, Callable
from typing import Any

logger = logging.getLogger("sentinelx.task_manager")


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.getenv(name, str(default))))
    except ValueError:
        return default


class ScanWsCoalescer:
    """Coalesce bursts of dashboard WebSocket messages (~10 msgs/sec per scan)."""

    def __init__(self, min_interval_seconds: float = 0.1) -> None:
        self.min_interval = min_interval_seconds
        self._last_sent: dict[str, float] = {}

    async def send(
        self,
        scan_id: str,
        payload: dict[str, Any],
        sender: Callable[[dict[str, Any]], Awaitable[None]],
        *,
        force: bool = False,
    ) -> bool:
        now = time.monotonic()
        last = self._last_sent.get(scan_id, 0.0)
        if not force and (now - last) < self.min_interval:
            return False
        self._last_sent[scan_id] = now
        await sender(payload)
        return True

    def clear(self, scan_id: str) -> None:
        self._last_sent.pop(scan_id, None)


class ScanTaskManager:
    """Manages active scan tasks, one-active-scan-per-server isolation & watchdogs."""

    def __init__(self, max_concurrent_scans: int | None = None) -> None:
        self.max_concurrent_scans = max_concurrent_scans or _env_int("MAX_CONCURRENT_SCANS", 5)
        self._semaphore = asyncio.Semaphore(self.max_concurrent_scans)
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._server_active: dict[str, str] = {}
        self._watchdogs: dict[str, asyncio.Task[None]] = {}
        self.ws_coalescer = ScanWsCoalescer(min_interval_seconds=0.1)

    def active_scan_for_server(self, server_id: str) -> str | None:
        scan_id = self._server_active.get(server_id)
        if scan_id and scan_id in self._tasks and not self._tasks[scan_id].done():
            return scan_id
        if scan_id:
            self._server_active.pop(server_id, None)
        return None

    def active_scan_ids(self) -> list[str]:
        return [sid for sid, t in list(self._tasks.items()) if not t.done()]

    def start_scan(
        self,
        scan_id: str,
        server_id: str,
        coro_factory: Callable[[], Awaitable[Any]],
    ) -> asyncio.Task[None]:
        existing = self.active_scan_for_server(server_id)
        if existing and existing != scan_id:
            raise RuntimeError(f"Server {server_id} already has active scan {existing}")

        async def _runner() -> None:
            async with self._semaphore:
                try:
                    await coro_factory()
                except asyncio.CancelledError:
                    logger.info("Scan task %s cancelled cleanly", scan_id)
                    raise
                except Exception:
                    logger.exception("Scan task %s failed unexpectedly", scan_id)
                finally:
                    if self._server_active.get(server_id) == scan_id:
                        self._server_active.pop(server_id, None)
                    self._tasks.pop(scan_id, None)
                    self.ws_coalescer.clear(scan_id)

        task = asyncio.create_task(_runner(), name=f"sentinelx-scan-{scan_id}")
        self._tasks[scan_id] = task
        self._server_active[server_id] = scan_id
        return task

    def cancel_scan(self, scan_id: str) -> bool:
        task = self._tasks.get(scan_id)
        self.cancel_watchdog(scan_id)
        if task is not None and not task.done():
            task.cancel()
            return True
        return False

    def start_watchdog(
        self,
        scan_id: str,
        timeout_seconds: float,
        on_timeout: Callable[[], Awaitable[Any]],
    ) -> None:
        self.cancel_watchdog(scan_id)

        async def _watch() -> None:
            try:
                await asyncio.sleep(max(1.0, float(timeout_seconds)))
                logger.warning("Scan %s VM result watchdog fired after %.1fs", scan_id, timeout_seconds)
                await on_timeout()
            except asyncio.CancelledError:
                return
            except Exception:
                logger.exception("Watchdog callback failed for scan %s", scan_id)
            finally:
                self._watchdogs.pop(scan_id, None)

        self._watchdogs[scan_id] = asyncio.create_task(_watch(), name=f"sentinelx-watchdog-{scan_id}")

    def cancel_watchdog(self, scan_id: str) -> None:
        wd = self._watchdogs.pop(scan_id, None)
        if wd is not None and not wd.done():
            wd.cancel()

    async def shutdown(self) -> None:
        for sid in list(self._watchdogs.keys()):
            self.cancel_watchdog(sid)
        tasks = [t for t in self._tasks.values() if not t.done()]
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.clear()
        self._server_active.clear()


scan_task_manager = ScanTaskManager()
