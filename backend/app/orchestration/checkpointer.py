"""Durable async SQLite LangGraph checkpointer + action-to-scan link store.

Uses ``aiosqlite`` (already pinned in ``requirements.txt``) with
``langgraph==0.4.8``'s ``BaseCheckpointSaver`` interface — zero extra pip
dependencies required. Stores checkpoints in a dedicated SQLite file (WAL mode)
so checkpoint writes never contend with the main telemetry database.
"""

from __future__ import annotations

import logging
import os
import sqlite3
from collections.abc import AsyncIterator, Iterator, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

import aiosqlite
from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.base import (
    WRITES_IDX_MAP,
    BaseCheckpointSaver,
    ChannelVersions,
    Checkpoint,
    CheckpointMetadata,
    CheckpointTuple,
    get_checkpoint_id,
)

logger = logging.getLogger("sentinelx.checkpointer")

DEFAULT_CHECKPOINT_DB = "data/sentinelx_langgraph_checkpoints.db"


def resolve_checkpoint_db_path(override: str | Path | None = None) -> Path:
    raw = str(override) if override is not None else os.getenv("SENTINELX_CHECKPOINT_DB", DEFAULT_CHECKPOINT_DB)
    return Path(raw)


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS lg_checkpoints (
    thread_id TEXT NOT NULL,
    checkpoint_ns TEXT NOT NULL DEFAULT '',
    checkpoint_id TEXT NOT NULL,
    parent_checkpoint_id TEXT,
    type TEXT,
    checkpoint BLOB NOT NULL,
    metadata BLOB NOT NULL,
    PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id)
);
CREATE INDEX IF NOT EXISTS ix_lg_checkpoints_thread
    ON lg_checkpoints(thread_id, checkpoint_ns, checkpoint_id DESC);

CREATE TABLE IF NOT EXISTS lg_writes (
    thread_id TEXT NOT NULL,
    checkpoint_ns TEXT NOT NULL DEFAULT '',
    checkpoint_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    idx INTEGER NOT NULL,
    channel TEXT NOT NULL,
    type TEXT,
    value BLOB NOT NULL,
    PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id, task_id, idx)
);

CREATE TABLE IF NOT EXISTS action_scan_links (
    action_id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    incident_id TEXT,
    created_at_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_action_scan_links_scan
    ON action_scan_links(scan_id);
"""


class AsyncSqliteCheckpointer(BaseCheckpointSaver):
    """Lightweight durable SQLite checkpointer implementing LangGraph 0.4.8 async API."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        super().__init__()
        self.db_path = resolve_checkpoint_db_path(db_path)
        self._initialized = False
        self._aconn: aiosqlite.Connection | None = None
        self._aconn_loop: Any = None
        self._alock: Any = None

    async def _get_aconn(self) -> aiosqlite.Connection:
        import asyncio
        loop = asyncio.get_running_loop()
        if self._aconn is None or self._aconn_loop is not loop:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = await aiosqlite.connect(str(self.db_path), timeout=10.0)
            await conn.execute("PRAGMA journal_mode=WAL")
            await conn.execute("PRAGMA busy_timeout=10000")
            await conn.execute("PRAGMA synchronous=NORMAL")
            await conn.executescript(_SCHEMA_SQL)
            await conn.commit()
            self._aconn = conn
            self._aconn_loop = loop
            self._alock = asyncio.Lock()
            self._initialized = True
        return self._aconn

    async def aclose(self) -> None:
        if self._aconn is not None:
            try:
                await self._aconn.close()
            except Exception:
                pass
            self._aconn = None
            self._aconn_loop = None

    async def _connect(self) -> aiosqlite.Connection:
        return await self._get_aconn()

    def _connect_sync(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA synchronous=NORMAL")
        if not self._initialized:
            conn.executescript(_SCHEMA_SQL)
            conn.commit()
            self._initialized = True
        return conn

    # --- Action -> Scan link table (replaces guess-based Scan.status == "running" lookup) ---

    async def link_action_to_scan(self, action_id: str, scan_id: str, incident_id: str | None = None) -> None:
        now = datetime.utcnow().isoformat() + "Z"
        conn = await self._get_aconn()
        async with self._alock:
            await conn.execute(
                """
                INSERT INTO action_scan_links(action_id, scan_id, incident_id, created_at_utc)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(action_id) DO UPDATE SET
                    scan_id=excluded.scan_id,
                    incident_id=excluded.incident_id
                """,
                (str(action_id), str(scan_id), str(incident_id) if incident_id else None, now),
            )
            await conn.commit()

    async def get_scan_for_action(self, action_id: str) -> str | None:
        conn = await self._get_aconn()
        async with self._alock:
            cur = await conn.execute(
                "SELECT scan_id FROM action_scan_links WHERE action_id = ?",
                (str(action_id),),
            )
            row = await cur.fetchone()
            return str(row[0]) if row else None

    # --- LangGraph async methods ---

    async def aget_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        configurable = config.get("configurable", {})
        thread_id = str(configurable.get("thread_id", ""))
        checkpoint_ns = str(configurable.get("checkpoint_ns", ""))
        checkpoint_id = get_checkpoint_id(config)
        conn = await self._get_aconn()
        async with self._alock:
            if checkpoint_id:
                cur = await conn.execute(
                    """
                    SELECT checkpoint_id, parent_checkpoint_id, type, checkpoint, metadata
                    FROM lg_checkpoints
                    WHERE thread_id = ? AND checkpoint_ns = ? AND checkpoint_id = ?
                    """,
                    (thread_id, checkpoint_ns, checkpoint_id),
                )
            else:
                cur = await conn.execute(
                    """
                    SELECT checkpoint_id, parent_checkpoint_id, type, checkpoint, metadata
                    FROM lg_checkpoints
                    WHERE thread_id = ? AND checkpoint_ns = ?
                    ORDER BY checkpoint_id DESC
                    LIMIT 1
                    """,
                    (thread_id, checkpoint_ns),
                )
            row = await cur.fetchone()
            if not row:
                return None
            cid, parent_id, typ, raw_cp, raw_meta = row
            cp: Checkpoint = self.serde.loads_typed((typ or "msgpack", raw_cp))
            meta: CheckpointMetadata = self.serde.loads_typed(("msgpack", raw_meta)) if not isinstance(raw_meta, tuple) else self.serde.loads_typed(raw_meta)

            wcur = await conn.execute(
                """
                SELECT task_id, channel, type, value
                FROM lg_writes
                WHERE thread_id = ? AND checkpoint_ns = ? AND checkpoint_id = ?
                ORDER BY task_id ASC, idx ASC
                """,
                (thread_id, checkpoint_ns, cid),
            )
            write_rows = await wcur.fetchall()
            pending_writes = [
                (tid, ch, self.serde.loads_typed((wt or "msgpack", wval)))
                for tid, ch, wt, wval in write_rows
            ]
        return CheckpointTuple(
            config={
                "configurable": {
                    "thread_id": thread_id,
                    "checkpoint_ns": checkpoint_ns,
                    "checkpoint_id": cid,
                }
            },
            checkpoint=cp,
            metadata=meta,
            parent_config=(
                {
                    "configurable": {
                        "thread_id": thread_id,
                        "checkpoint_ns": checkpoint_ns,
                        "checkpoint_id": parent_id,
                    }
                }
                if parent_id
                else None
            ),
            pending_writes=pending_writes,
        )

    async def alist(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> AsyncIterator[CheckpointTuple]:
        cfg = (config or {}).get("configurable", {})
        thread_id = cfg.get("thread_id")
        checkpoint_ns = str(cfg.get("checkpoint_ns", ""))
        before_id = get_checkpoint_id(before) if before else None

        clauses: list[str] = []
        params: list[Any] = []
        if thread_id is not None:
            clauses.append("thread_id = ?")
            params.append(str(thread_id))
        if "checkpoint_ns" in cfg:
            clauses.append("checkpoint_ns = ?")
            params.append(checkpoint_ns)
        if before_id:
            clauses.append("checkpoint_id < ?")
            params.append(before_id)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        limit_sql = f"LIMIT {int(limit)}" if limit is not None else ""

        conn = await self._get_aconn()
        async with self._alock:
            cur = await conn.execute(
                f"""
                SELECT thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id, type, checkpoint, metadata
                FROM lg_checkpoints
                {where_sql}
                ORDER BY checkpoint_id DESC
                {limit_sql}
                """,
                tuple(params),
            )
            rows = await cur.fetchall()
        for tid, ns, cid, parent_id, typ, raw_cp, raw_meta in rows:
            meta = self.serde.loads_typed(("msgpack", raw_meta))
            if filter and any(meta.get(k) != v for k, v in filter.items()):
                continue
            cp = self.serde.loads_typed((typ or "msgpack", raw_cp))
            yield CheckpointTuple(
                config={"configurable": {"thread_id": tid, "checkpoint_ns": ns, "checkpoint_id": cid}},
                checkpoint=cp,
                metadata=meta,
                parent_config=(
                    {"configurable": {"thread_id": tid, "checkpoint_ns": ns, "checkpoint_id": parent_id}}
                    if parent_id
                    else None
                ),
                pending_writes=[],
            )

    async def aput(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        configurable = config.get("configurable", {})
        thread_id = str(configurable["thread_id"])
        checkpoint_ns = str(configurable.get("checkpoint_ns", ""))
        parent_id = configurable.get("checkpoint_id")
        cid = str(checkpoint["id"])
        cp_type, cp_bytes = self.serde.dumps_typed(checkpoint)
        _, meta_bytes = self.serde.dumps_typed(metadata)

        conn = await self._get_aconn()
        async with self._alock:
            await conn.execute(
                """
                INSERT OR REPLACE INTO lg_checkpoints(
                    thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id, type, checkpoint, metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (thread_id, checkpoint_ns, cid, parent_id, cp_type, cp_bytes, meta_bytes),
            )
            await conn.commit()
        return {
            "configurable": {
                "thread_id": thread_id,
                "checkpoint_ns": checkpoint_ns,
                "checkpoint_id": cid,
            }
        }

    async def aput_writes(
        self,
        config: RunnableConfig,
        writes: Sequence[tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        configurable = config.get("configurable", {})
        thread_id = str(configurable["thread_id"])
        checkpoint_ns = str(configurable.get("checkpoint_ns", ""))
        checkpoint_id = str(configurable["checkpoint_id"])

        conn = await self._get_aconn()
        async with self._alock:
            for idx, (channel, value) in enumerate(writes):
                mapped_idx = WRITES_IDX_MAP.get(channel, idx)
                val_type, val_bytes = self.serde.dumps_typed(value)
                sql = (
                    "INSERT OR REPLACE INTO lg_writes(thread_id, checkpoint_ns, checkpoint_id, task_id, idx, channel, type, value) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
                    if mapped_idx < 0
                    else "INSERT OR IGNORE INTO lg_writes(thread_id, checkpoint_ns, checkpoint_id, task_id, idx, channel, type, value) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
                )
                await conn.execute(sql, (thread_id, checkpoint_ns, checkpoint_id, task_id, mapped_idx, channel, val_type, val_bytes))
            await conn.commit()

    async def adelete_thread(self, thread_id: str) -> None:
        conn = await self._get_aconn()
        async with self._alock:
            await conn.execute("DELETE FROM lg_writes WHERE thread_id = ?", (str(thread_id),))
            await conn.execute("DELETE FROM lg_checkpoints WHERE thread_id = ?", (str(thread_id),))
            await conn.commit()

    # --- Minimal sync fallbacks (required by BaseCheckpointSaver contract) ---

    def get_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        configurable = config.get("configurable", {})
        thread_id = str(configurable.get("thread_id", ""))
        checkpoint_ns = str(configurable.get("checkpoint_ns", ""))
        checkpoint_id = get_checkpoint_id(config)
        conn = self._connect_sync()
        try:
            if checkpoint_id:
                row = conn.execute(
                    "SELECT checkpoint_id, parent_checkpoint_id, type, checkpoint, metadata FROM lg_checkpoints WHERE thread_id=? AND checkpoint_ns=? AND checkpoint_id=?",
                    (thread_id, checkpoint_ns, checkpoint_id),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT checkpoint_id, parent_checkpoint_id, type, checkpoint, metadata FROM lg_checkpoints WHERE thread_id=? AND checkpoint_ns=? ORDER BY checkpoint_id DESC LIMIT 1",
                    (thread_id, checkpoint_ns),
                ).fetchone()
            if not row:
                return None
            cid, parent_id, typ, raw_cp, raw_meta = row
            cp = self.serde.loads_typed((typ or "msgpack", raw_cp))
            meta = self.serde.loads_typed(("msgpack", raw_meta))
            wrows = conn.execute(
                "SELECT task_id, channel, type, value FROM lg_writes WHERE thread_id=? AND checkpoint_ns=? AND checkpoint_id=? ORDER BY task_id ASC, idx ASC",
                (thread_id, checkpoint_ns, cid),
            ).fetchall()
            pending = [(tid, ch, self.serde.loads_typed((wt or "msgpack", wval))) for tid, ch, wt, wval in wrows]
            return CheckpointTuple(
                config={"configurable": {"thread_id": thread_id, "checkpoint_ns": checkpoint_ns, "checkpoint_id": cid}},
                checkpoint=cp,
                metadata=meta,
                parent_config={"configurable": {"thread_id": thread_id, "checkpoint_ns": checkpoint_ns, "checkpoint_id": parent_id}} if parent_id else None,
                pending_writes=pending,
            )
        finally:
            conn.close()

    def list(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> Iterator[CheckpointTuple]:
        cfg = (config or {}).get("configurable", {})
        thread_id = cfg.get("thread_id")
        conn = self._connect_sync()
        try:
            sql = "SELECT thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id, type, checkpoint, metadata FROM lg_checkpoints"
            params: list[Any] = []
            if thread_id is not None:
                sql += " WHERE thread_id = ?"
                params.append(str(thread_id))
            sql += " ORDER BY checkpoint_id DESC"
            if limit is not None:
                sql += f" LIMIT {int(limit)}"
            for tid, ns, cid, parent_id, typ, raw_cp, raw_meta in conn.execute(sql, tuple(params)).fetchall():
                meta = self.serde.loads_typed(("msgpack", raw_meta))
                if filter and any(meta.get(k) != v for k, v in filter.items()):
                    continue
                cp = self.serde.loads_typed((typ or "msgpack", raw_cp))
                yield CheckpointTuple(
                    config={"configurable": {"thread_id": tid, "checkpoint_ns": ns, "checkpoint_id": cid}},
                    checkpoint=cp,
                    metadata=meta,
                    parent_config={"configurable": {"thread_id": tid, "checkpoint_ns": ns, "checkpoint_id": parent_id}} if parent_id else None,
                    pending_writes=[],
                )
        finally:
            conn.close()

    def put(self, config: RunnableConfig, checkpoint: Checkpoint, metadata: CheckpointMetadata, new_versions: ChannelVersions) -> RunnableConfig:
        configurable = config.get("configurable", {})
        thread_id = str(configurable["thread_id"])
        checkpoint_ns = str(configurable.get("checkpoint_ns", ""))
        parent_id = configurable.get("checkpoint_id")
        cid = str(checkpoint["id"])
        cp_type, cp_bytes = self.serde.dumps_typed(checkpoint)
        _, meta_bytes = self.serde.dumps_typed(metadata)
        conn = self._connect_sync()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO lg_checkpoints(thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id, type, checkpoint, metadata) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (thread_id, checkpoint_ns, cid, parent_id, cp_type, cp_bytes, meta_bytes),
            )
            conn.commit()
        finally:
            conn.close()
        return {"configurable": {"thread_id": thread_id, "checkpoint_ns": checkpoint_ns, "checkpoint_id": cid}}

    def put_writes(self, config: RunnableConfig, writes: Sequence[tuple[str, Any]], task_id: str, task_path: str = "") -> None:
        configurable = config.get("configurable", {})
        thread_id = str(configurable["thread_id"])
        checkpoint_ns = str(configurable.get("checkpoint_ns", ""))
        checkpoint_id = str(configurable["checkpoint_id"])
        conn = self._connect_sync()
        try:
            for idx, (channel, value) in enumerate(writes):
                mapped_idx = WRITES_IDX_MAP.get(channel, idx)
                val_type, val_bytes = self.serde.dumps_typed(value)
                sql = (
                    "INSERT OR REPLACE INTO lg_writes(thread_id, checkpoint_ns, checkpoint_id, task_id, idx, channel, type, value) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
                    if mapped_idx < 0
                    else "INSERT OR IGNORE INTO lg_writes(thread_id, checkpoint_ns, checkpoint_id, task_id, idx, channel, type, value) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
                )
                conn.execute(sql, (thread_id, checkpoint_ns, checkpoint_id, task_id, mapped_idx, channel, val_type, val_bytes))
            conn.commit()
        finally:
            conn.close()


_DEFAULT_SAVER: AsyncSqliteCheckpointer | None = None


def get_checkpointer(db_path: str | Path | None = None) -> AsyncSqliteCheckpointer:
    """Return a checkpointer for ``db_path``, or the shared default instance."""
    global _DEFAULT_SAVER
    if db_path is not None:
        return AsyncSqliteCheckpointer(db_path)
    resolved = resolve_checkpoint_db_path()
    if _DEFAULT_SAVER is None or _DEFAULT_SAVER.db_path != resolved:
        _DEFAULT_SAVER = AsyncSqliteCheckpointer(resolved)
    return _DEFAULT_SAVER
