"""Tests proving strict isolation between manual scans and the 24/7 watch loop."""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.agents.settings import load_agent_config
from app.api import routes as routes_mod
from app.db.models import Base, Scan, SecurityEvent, Server
from app.db import session as session_mod
from app.main import app
from app.orchestration import loop as loop_mod
from app.orchestration import scan as scan_mod
from app.orchestration.checkpointer import AsyncSqliteCheckpointer


@pytest.fixture
def isolated_env(tmp_path, monkeypatch):
    """Fully isolated SQLite DB + LangGraph checkpointer (never touches live DB)."""
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'test_iso.db'}"
    test_engine = create_async_engine(db_url, future=True)
    test_session = async_sessionmaker(test_engine, expire_on_commit=False)

    monkeypatch.setattr(session_mod, "engine", test_engine)
    monkeypatch.setattr(session_mod, "SessionLocal", test_session)
    monkeypatch.setattr(scan_mod, "SessionLocal", test_session)
    monkeypatch.setattr(loop_mod, "SessionLocal", test_session)
    monkeypatch.setattr(routes_mod, "SessionLocal", test_session, raising=False)

    async def _override_get_db():
        async with test_session() as s:
            yield s

    app.dependency_overrides[session_mod.get_db] = _override_get_db

    cp = AsyncSqliteCheckpointer(tmp_path / "lg_cp.db")
    monkeypatch.setattr(scan_mod, "CHECKPOINT_DB_PATH", str(tmp_path / "lg_cp.db"))

    async def _setup():
        async with test_engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    asyncio.run(_setup())
    yield cp, test_session
    app.dependency_overrides.pop(session_mod.get_db, None)

    async def _teardown():
        await cp.aclose()
        await test_engine.dispose()

    asyncio.run(_teardown())


async def _create_online_server(session_factory, suffix: str = "") -> str:
    srv_id = f"srv-iso-{uuid.uuid4().hex[:8]}{suffix}"
    async with session_factory() as session:
        session.add(Server(
            id=srv_id,
            agent_id=f"agt-{srv_id}",
            hostname=f"host-{srv_id}",
            ip="10.0.0.5",
            last_heartbeat=datetime.utcnow(),
        ))
        await session.commit()
    return srv_id


def test_build_initial_scan_state_resets_everything():
    s1 = scan_mod.build_initial_scan_state("scan-1", "srv-1", 5, "2026-01-01T00:00:00Z")
    s2 = scan_mod.build_initial_scan_state("scan-2", "srv-2", 15, "2026-01-01T00:05:00Z")
    assert s1["agent_statuses"] == {ag: "PENDING" for ag in scan_mod.SCAN_AGENTS}
    assert s2["agent_statuses"] == {ag: "PENDING" for ag in scan_mod.SCAN_AGENTS}
    assert s1["detected_threats"] is False
    assert s1["detection_findings"] == []
    assert s1["errors"] == []
    assert s1["execution_trace"] == []
    assert s1["agent_execution_times"] == {}
    # Mutating s1 never leaks into s2
    s1["agent_statuses"]["monitor"] = "COMPLETED"
    s1["errors"].append("boom")
    assert s2["agent_statuses"]["monitor"] == "PENDING"
    assert s2["errors"] == []


def test_watch_auto_investigate_defaults_false(monkeypatch):
    monkeypatch.delenv("WATCH_AUTO_INVESTIGATE", raising=False)
    cfg = load_agent_config()
    assert cfg.watch_auto_investigate is False


def test_watch_loop_never_emits_scan_messages(isolated_env, tmp_path):
    _cp, test_session = isolated_env

    async def _run():
        srv_id = await _create_online_server(test_session)
        emitted: list[dict] = []

        async def _capture(msg: dict):
            emitted.append(msg)

        mgr = loop_mod.FiveAgentLoopManager(
            config=load_agent_config(),
            store=loop_mod.LoopStateStore(tmp_path / "loop.db"),
        )
        with patch.object(loop_mod.dashboard_hub, "broadcast_dashboard", new=AsyncMock(side_effect=_capture)):
            await mgr._broadcast_stage(srv_id, "monitor", "running", cycle_id="c1")
            await mgr.run_single_cycle(srv_id)
        await mgr.shutdown()

        types = [m.get("type") for m in emitted]
        assert "scan.updated" not in types
        assert "agent.run" not in types
        assert "agent.stage" not in types
        assert "loop.tick" not in types
        watch_msgs = [m for m in emitted if m.get("type") == "watch.tick"]
        assert len(watch_msgs) == 1
        assert watch_msgs[0]["data"]["run_kind"] == "watch"
        assert watch_msgs[0]["data"]["server_id"] == srv_id

    asyncio.run(_run())


def test_consecutive_scans_have_unique_threads_and_monotonic_seq(isolated_env):
    isolated_db, test_session = isolated_env

    async def _run():
        srv_id = await _create_online_server(test_session)
        emitted: list[dict] = []

        async def _capture(msg: dict):
            if msg.get("type") == "scan.updated":
                emitted.append(msg)

        async def _create_scan() -> str:
            sid = f"scan-{uuid.uuid4().hex[:10]}"
            async with test_session() as session:
                session.add(Scan(
                    id=sid,
                    server_id=srv_id,
                    window_minutes=5,
                    status="running",
                    progress={"agents": [{"name": a, "state": "waiting", "lifecycle_status": "PENDING"} for a in scan_mod.SCAN_AGENTS]},
                ))
                await session.commit()
            scan_mod.reset_scan_seq(sid)
            await scan_mod.broadcast_scan(
                sid,
                "running",
                [{"name": a, "state": "waiting", "lifecycle_status": "PENDING"} for a in scan_mod.SCAN_AGENTS],
                force=True,
            )
            return sid

        with patch.object(scan_mod.dashboard_hub, "broadcast_dashboard", new=AsyncMock(side_effect=_capture)):
            s1 = await _create_scan()
            await scan_mod.run_scan(s1, checkpointer=isolated_db)
            s2 = await _create_scan()
            await scan_mod.run_scan(s2, checkpointer=isolated_db)

        assert s1 != s2
        for sid in (s1, s2):
            msgs = [m["data"] for m in emitted if m["data"].get("scan_id") == sid]
            assert len(msgs) >= 4
            assert all(m.get("run_kind") == "scan" for m in msgs)
            seqs = [m["seq"] for m in msgs]
            assert seqs == sorted(seqs)
            assert len(seqs) == len(set(seqs)), f"Duplicate seqs for {sid}: {seqs}"
            assert seqs[0] == 1
            # Clean scan skips investigation & marks response NOT_APPLICABLE/skipped
            final_agents = {a["name"]: a["state"] for a in msgs[-1]["agents"]}
            assert final_agents["monitor"] == "completed"
            assert final_agents["detection"] == "completed"
            assert final_agents["investigation"] == "skipped"
            assert final_agents["response"] == "skipped"
            assert final_agents["verification"] == "completed"

    asyncio.run(_run())


def test_post_scans_and_active_endpoint_contract(isolated_env):
    _cp, test_session = isolated_env

    async def _run():
        srv_id = await _create_online_server(test_session)
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # Before any scan: active returns null
            r_empty = await client.get(f"/api/v1/scans/active?server_id={srv_id}")
            assert r_empty.status_code == 200
            assert r_empty.json() == {"scan": None}

            # Start scan (mock background runner so we inspect exact initial snapshot)
            with patch("app.orchestration.task_manager.scan_task_manager.start_scan"):
                r_post = await client.post("/api/v1/scans", json={"server_id": srv_id, "window_minutes": 5})
                assert r_post.status_code == 200
                body = r_post.json()
                assert body["run_kind"] == "scan"
                assert body["seq"] == 1
                assert body["status"] == "running"
                assert len(body["agents"]) == 5
                assert all(a["state"] == "waiting" and a["lifecycle_status"] == "PENDING" for a in body["agents"])

                # Active endpoint returns the running scan
                r_act = await client.get(f"/api/v1/scans/active?server_id={srv_id}")
                assert r_act.status_code == 200
                assert r_act.json()["scan"]["scanId"] == body["scan_id"]
                assert r_act.json()["scan"]["run_kind"] == "scan"

                # Cancel returns scoped seq > 1
                r_can = await client.post(f"/api/v1/scans/{body['scan_id']}/cancel")
                assert r_can.status_code == 200
                assert r_can.json()["run_kind"] == "scan"
                assert r_can.json()["seq"] == 2

            # After cancel: active returns null
            r_after = await client.get(f"/api/v1/scans/active?server_id={srv_id}")
            assert r_after.status_code == 200
            assert r_after.json() == {"scan": None}

    asyncio.run(_run())


def test_upstream_failure_skips_downstream_cleanly(isolated_env):
    isolated_db, test_session = isolated_env

    async def _run():
        srv_id = await _create_online_server(test_session)
        sid = f"scan-fail-{uuid.uuid4().hex[:8]}"
        async with test_session() as session:
            session.add(Scan(id=sid, server_id=srv_id, window_minutes=5, status="running", progress={"agents": []}))
            await session.commit()

        emitted: list[dict] = []

        async def _capture(msg: dict):
            if msg.get("type") == "scan.updated" and msg.get("data", {}).get("scan_id") == sid:
                emitted.append(msg["data"])

        with (
            patch.object(scan_mod.dashboard_hub, "broadcast_dashboard", new=AsyncMock(side_effect=_capture)),
            patch.object(scan_mod, "load_monitoring_evidence", new=AsyncMock(side_effect=RuntimeError("db down"))),
        ):
            await scan_mod.run_scan(sid, checkpointer=isolated_db)

        assert emitted, "Expected scoped scan.updated broadcasts on failure"
        final_agents = {a["name"]: a["state"] for a in emitted[-1]["agents"]}
        assert final_agents["monitor"] == "failed"
        assert final_agents["detection"] == "skipped"
        assert final_agents["investigation"] == "skipped"
        assert final_agents["response"] == "skipped"

    asyncio.run(_run())
