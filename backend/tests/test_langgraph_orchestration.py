"""Comprehensive tests for the authoritative five-agent LangGraph StateGraph.

All tests run against a real compiled LangGraph graph, a real temporary SQLite
database file, and a real temporary AsyncSqliteCheckpointer file. Groq and the
remote VM agent are mocked (never hits real Groq or the live database).
"""

from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.agents.investigation import investigate
from app.agents.settings import AgentConfig
from app.db.base import Base
from app.db.models import ResponseAction, Scan, SecurityEvent, Server, ServerMetric, VerificationLog
from app.orchestration import scan as scan_mod
from app.orchestration.checkpointer import AsyncSqliteCheckpointer
from app.orchestration.task_manager import ScanTaskManager, ScanWsCoalescer
from app.ws.hub import dashboard_hub


def _cfg(**overrides) -> AgentConfig:
    defaults = dict(
        groq_api_key="test-key-synthetic",
        groq_timeout_seconds=2.0,
        investigation_backoff_seconds=0.01,
        investigation_max_retries=2,
        protected_ips={"127.0.0.1", "::1"},
        gateway_ips=set(),
        windows_host_ip="",
        lab_allowlist_ips={"203.0.113.10"},
        block_duration_seconds=600,
        approval_expiry_seconds=1800,
    )
    defaults.update(overrides)
    return AgentConfig(**defaults)


async def _make_env(tmp_path: Path):
    db_file = tmp_path / "test_sentinelx.db"
    cp_file = tmp_path / "test_checkpoints.db"
    eng = create_async_engine(f"sqlite+aiosqlite:///{db_file}", future=True)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(eng, expire_on_commit=False, class_=AsyncSession)
    cp = AsyncSqliteCheckpointer(cp_file)
    return eng, factory, cp, cp_file


async def _seed_server(factory, hostname: str = "ubuntu-lab", agent_id: str = "ag-1", *, brute_force: bool = True, source_ip: str = "203.0.113.10") -> tuple[str, str]:
    now = datetime.utcnow()
    async with factory() as s:
        srv = Server(
            agent_id=agent_id,
            hostname=hostname,
            ip="192.0.2.5",
            os="Ubuntu 22.04",
            kernel="6.8.0",
            criticality="medium",
            last_heartbeat=now,
            last_event=now,
        )
        s.add(srv)
        await s.flush()
        if brute_force:
            for i in range(6):
                s.add(SecurityEvent(
                    event_id=f"{hostname}-ssh-{i}",
                    server_id=srv.id,
                    type="ssh_auth_failure",
                    timestamp=now - timedelta(seconds=30 - i * 4),
                    source_ip=source_ip,
                    username="admin",
                    fields={"source_port": 41000 + i},
                    raw_message=f"Failed password for admin from {source_ip}",
                ))
        else:
            s.add(SecurityEvent(
                event_id=f"{hostname}-ok-0",
                server_id=srv.id,
                type="audit_process_activity",
                timestamp=now - timedelta(seconds=10),
                fields={"exe": "/usr/bin/ls", "res": "success"},
                raw_message="benign ls",
            ))
        for i in range(5):
            s.add(ServerMetric(
                server_id=srv.id,
                timestamp=now - timedelta(seconds=50 - i * 10),
                cpu=10.0,
                memory=40.0,
                disk=30.0,
                network={"upload_bytes_per_second": 100.0, "download_bytes_per_second": 200.0},
                process_count=100,
            ))
        scan = Scan(server_id=srv.id, window_minutes=15, status="running", progress={"agents": []})
        s.add(scan)
        await s.commit()
        return srv.id, scan.id


def _mock_llm(recommendation: str = "escalate_to_human", *, delay: float = 0.0, source_ip: str = "203.0.113.10", event_id: str = "ubuntu-lab-ssh-0"):
    async def _fn(model: str, sys_p: str, user_p: str) -> str:
        if delay:
            await asyncio.sleep(delay)
        return json.dumps({
            "summary": f"Observed 6 failed SSH attempts from {source_ip}.",
            "attack_type": "ssh_brute_force",
            "mitre_techniques": ["T1110.001"],
            "timeline": [],
            "evidence_event_ids": [event_id],
            "observed_facts": [f"6 failures from {source_ip}"],
            "inferences": ["Possible brute force"],
            "unknowns": ["Operator intent unknown"],
            "alternative_explanations": ["Typo loop"],
            "impact": "Possible unauthorized access",
            "severity": "high",
            "confidence": 90,
            "evidence_sufficient_for_response": True,
            "recommendation": recommendation,
            "recommendation_reason": "Policy check.",
            "factual_claims": [
                {"type": "source_ip", "parameters": {"source_ip": source_ip}, "event_ids": [event_id]}
            ],
        })
    return _fn


@pytest.mark.asyncio
async def test_1_and_2_five_nodes_run_in_order_and_handoff_state(tmp_path: Path):
    eng, factory, cp, _ = await _make_env(tmp_path)
    try:
        srv_id, scan_id = await _seed_server(factory, brute_force=True)
        ws_msgs: list[dict] = []

        async def capture(msg: dict):
            ws_msgs.append(msg)

        with patch.object(scan_mod, "SessionLocal", factory), \
             patch.object(dashboard_hub, "broadcast_dashboard", capture):
            res = await scan_mod.run_scan(scan_id, config=_cfg(), checkpointer=cp, llm_callable=_mock_llm("escalate_to_human"))

        # Verify strict execution order via execution_trace
        completed_nodes = [t["node"] for t in res["execution_trace"] if t["event"] == "completed"]
        assert completed_nodes == ["watchtower", "lookout", "detective", "bouncer", "proof_checker"], f"Unexpected order: {completed_nodes}"

        # Verify real data handoff across every node (not just node names)
        assert res["collected_events"]["event_count"] == 6
        assert res["detected_threats"] is True
        assert res["detection_findings"][0]["source_ip"] == "203.0.113.10"
        assert res["investigation_result"]["attack_type"] == "ssh_brute_force"
        assert res["response_decision"]["decision"] == "ESCALATE_TO_HUMAN"
        assert res["verification_result"]["detailed_status"] == "NOT_APPLICABLE"
        assert res["final_scan_summary"]["status"] == "completed"
        # Small state: no full event list inside collected_events
        assert "events" not in res["collected_events"]
        assert len(ws_msgs) > 0
    finally:
        await cp.aclose()
        await eng.dispose()


@pytest.mark.asyncio
async def test_3_no_finding_skips_detective_marks_bouncer_na_runs_integrity(tmp_path: Path):
    eng, factory, cp, _ = await _make_env(tmp_path)
    try:
        _, scan_id = await _seed_server(factory, brute_force=False)
        llm_called = {"n": 0}

        async def fail_if_called(m, s, u):
            llm_called["n"] += 1
            raise AssertionError("LLM must not be called on no-finding scan")

        with patch.object(scan_mod, "SessionLocal", factory), \
             patch.object(dashboard_hub, "broadcast_dashboard", AsyncMock()):
            res = await scan_mod.run_scan(scan_id, config=_cfg(), checkpointer=cp, llm_callable=fail_if_called)

        assert llm_called["n"] == 0
        assert res["agent_statuses"]["investigation"] == "SKIPPED"
        assert res["agent_statuses"]["response"] == "NOT_APPLICABLE"
        assert res["agent_statuses"]["verification"] == "COMPLETED"
        assert res["verification_result"]["detailed_status"] == "NOT_APPLICABLE"
        assert res["integrity_result"] is not None
    finally:
        await cp.aclose()
        await eng.dispose()


@pytest.mark.asyncio
async def test_4_5_6_approval_interrupt_restart_resume_conflict_and_vm_result(tmp_path: Path):
    eng, factory, cp, cp_file = await _make_env(tmp_path)
    cp_after_restart = None
    try:
        _, scan_id = await _seed_server(factory, brute_force=True)
        sent_commands: list[dict] = []

        async def fake_send_agent(agent_id: str, message: dict) -> bool:
            sent_commands.append(message)
            return True

        with patch.object(scan_mod, "SessionLocal", factory), \
             patch.object(dashboard_hub, "broadcast_dashboard", AsyncMock()), \
             patch.object(dashboard_hub, "send_agent", fake_send_agent):
            # 1. Start scan -> pauses at wait_for_approval interrupt()
            await scan_mod.run_scan(scan_id, config=_cfg(), checkpointer=cp, llm_callable=_mock_llm("block_ip"))
            async with factory() as s:
                scan = await s.get(Scan, scan_id)
                assert scan.status == "waiting_for_approval"
                action = (await s.execute(scan_mod.select(ResponseAction))).scalar_one()
                assert action.status == "proposed"
                linked = await cp.get_scan_for_action(action.id)
                assert linked == scan_id

            # 2. Simulate backend restart: brand-new checkpointer instance pointing at SAME file
            cp_after_restart = AsyncSqliteCheckpointer(cp_file)
            r_approve = await scan_mod.resume_scan(
                scan_id,
                {"decision": "approved", "operator": "analyst", "utc_time": datetime.utcnow().isoformat() + "Z"},
                config=_cfg(),
                checkpointer=cp_after_restart,
            )
            assert r_approve["resumed"] is True
            assert len(sent_commands) == 1

            # 3. Record real VerificationLog and resume await_vm_result
            async with factory() as s:
                s.add(VerificationLog(
                    action_id=action.id,
                    check_type="ufw_state",
                    expected={"ip": "203.0.113.10", "port": 22, "protocol": "tcp"},
                    observed={"rule_exists": True, "rule_correct": True, "ufw_active": True, "traffic_test": True},
                    result="verified",
                    evidence={"source": "test"},
                ))
                await s.commit()

            r_vm = await scan_mod.resume_scan(
                scan_id,
                {"timeout": False, "success": True, "action_id": action.id},
                config=_cfg(),
                checkpointer=cp_after_restart,
            )
            assert r_vm["resumed"] is True
            assert r_vm["result"]["verification_result"]["detailed_status"] == "VERIFIED_EFFECTIVE"
            assert r_vm["result"]["final_scan_summary"]["status"] == "completed"

            # 4. Second approve/resume MUST return conflict and send NO second command
            r_dup = await scan_mod.resume_scan(
                scan_id,
                {"decision": "approved", "operator": "analyst"},
                config=_cfg(),
                checkpointer=cp_after_restart,
            )
            assert r_dup["resumed"] is False and r_dup["conflict"] is True
            assert len(sent_commands) == 1
    finally:
        if cp_after_restart is not None:
            await cp_after_restart.aclose()
        await cp.aclose()
        await eng.dispose()


@pytest.mark.asyncio
async def test_6b_await_vm_result_timeout_marks_unverified(tmp_path: Path):
    eng, factory, cp, _ = await _make_env(tmp_path)
    try:
        _, scan_id = await _seed_server(factory, brute_force=True)
        with patch.object(scan_mod, "SessionLocal", factory), \
             patch.object(dashboard_hub, "broadcast_dashboard", AsyncMock()), \
             patch.object(dashboard_hub, "send_agent", AsyncMock(return_value=True)):
            await scan_mod.run_scan(scan_id, config=_cfg(), checkpointer=cp, llm_callable=_mock_llm("block_ip"))
            await scan_mod.resume_scan(scan_id, {"decision": "approved", "operator": "op"}, config=_cfg(), checkpointer=cp)
            r_to = await scan_mod.resume_scan(scan_id, {"timeout": True}, config=_cfg(), checkpointer=cp)
            assert r_to["resumed"] is True
            assert r_to["result"]["verification_result"]["detailed_status"] == "UNVERIFIED"
            assert r_to["result"]["agent_statuses"]["response"] == "FAILED"
    finally:
        await cp.aclose()
        await eng.dispose()


@pytest.mark.asyncio
async def test_8_detective_failure_escalates_never_blocks(tmp_path: Path):
    eng, factory, cp, _ = await _make_env(tmp_path)
    try:
        _, scan_id = await _seed_server(factory, brute_force=True)

        async def broken_llm(m, s, u):
            raise RuntimeError("HTTP 401 unauthorized")

        with patch.object(scan_mod, "SessionLocal", factory), \
             patch.object(dashboard_hub, "broadcast_dashboard", AsyncMock()):
            res = await scan_mod.run_scan(scan_id, config=_cfg(), checkpointer=cp, llm_callable=broken_llm)

        assert res["agent_statuses"]["investigation"] == "FAILED"
        assert res["response_decision"]["decision"] == "ESCALATE_TO_HUMAN"
        assert res["response_decision"]["permitted"] is False
        assert res["verification_result"]["detailed_status"] == "NOT_APPLICABLE"
    finally:
        await cp.aclose()
        await eng.dispose()


@pytest.mark.asyncio
async def test_9_groq_retry_policy_401_429_413_timeout_invalid_json():
    class _StatusErr(Exception):
        def __init__(self, msg, code, retry_after=None):
            super().__init__(msg)
            self.status_code = code
            self.response = type("R", (), {"status_code": code, "headers": {"Retry-After": str(retry_after)} if retry_after is not None else {}})()

    # 401: NEVER retry
    calls_401 = {"n": 0}

    async def fn_401(m, s, u):
        calls_401["n"] += 1
        raise _StatusErr("Unauthorized", 401)

    with pytest.raises(RuntimeError, match="non-retryable"):
        await investigate({"events": []}, config=_cfg(), llm_callable=fn_401)
    assert calls_401["n"] == 1

    # 429 with Retry-After: retries up to max_retries then succeeds
    calls_429 = {"n": 0}

    async def fn_429(m, s, u):
        calls_429["n"] += 1
        if calls_429["n"] == 1:
            raise _StatusErr("Rate limit", 429, retry_after=0.01)
        return await _mock_llm()(m, s, u)

    rep, _ = await investigate({"events": []}, config=_cfg(), llm_callable=fn_429)
    assert calls_429["n"] == 2 and rep["retry_attempts"] == 1

    # 413: shrinks once and retries
    calls_413 = {"n": 0}

    async def fn_413(m, s, u):
        calls_413["n"] += 1
        if calls_413["n"] == 1:
            raise _StatusErr("Payload too large", 413)
        return await _mock_llm()(m, s, u)

    rep2, _ = await investigate({"events": []}, config=_cfg(), llm_callable=fn_413)
    assert calls_413["n"] == 2 and rep2["prompt_shrunk_after_413"] is True

    # Timeout: clean RuntimeError
    async def fn_timeout(m, s, u):
        await asyncio.sleep(1.0)
        return "{}"

    with pytest.raises(RuntimeError, match="timed out"):
        await investigate({"events": []}, config=_cfg(groq_timeout_seconds=0.05), llm_callable=fn_timeout)

    # Invalid JSON: clean RuntimeError
    async def fn_bad(m, s, u):
        return "not json"

    with pytest.raises(RuntimeError, match="invalid JSON"):
        await investigate({"events": []}, config=_cfg(), llm_callable=fn_bad)


@pytest.mark.asyncio
async def test_10_multi_server_isolation_and_same_server_rejection():
    mgr = ScanTaskManager(max_concurrent_scans=4)

    async def slow():
        await asyncio.sleep(0.15)

    t1 = mgr.start_scan("scan-a", "srv-1", slow)
    t2 = mgr.start_scan("scan-b", "srv-2", slow)
    assert t1 is not t2
    with pytest.raises(RuntimeError, match="already has active scan"):
        mgr.start_scan("scan-c", "srv-1", slow)
    await asyncio.gather(t1, t2)
    assert mgr.active_scan_ids() == []


@pytest.mark.asyncio
async def test_12_and_13_ws_coalescer_and_monotonic_durations(tmp_path: Path):
    coal = ScanWsCoalescer(min_interval_seconds=0.2)
    sent: list[dict] = []

    async def capture(m):
        sent.append(m)

    assert await coal.send("s1", {"seq": 1}, capture) is True
    assert await coal.send("s1", {"seq": 2}, capture) is False
    assert await coal.send("s1", {"seq": 3}, capture, force=True) is True
    assert len(sent) == 2

    eng, factory, cp, _ = await _make_env(tmp_path)
    try:
        _, scan_id = await _seed_server(factory, brute_force=True)
        with patch.object(scan_mod, "SessionLocal", factory), \
             patch.object(dashboard_hub, "broadcast_dashboard", AsyncMock()):
            res = await scan_mod.run_scan(scan_id, config=_cfg(), checkpointer=cp, llm_callable=_mock_llm(delay=0.05))
        inv_ms = res["agent_execution_times"]["investigation"]["duration_ms"]
        assert inv_ms >= 40.0, f"Expected >= 40ms measured duration, got {inv_ms}"
        assert res["waiting_seconds"] == 0.0
    finally:
        await cp.aclose()
        await eng.dispose()


@pytest.mark.asyncio
async def test_14_no_existing_scan_fields_removed(tmp_path: Path):
    eng, factory, cp, _ = await _make_env(tmp_path)
    try:
        _, scan_id = await _seed_server(factory, brute_force=False)
        with patch.object(scan_mod, "SessionLocal", factory), \
             patch.object(dashboard_hub, "broadcast_dashboard", AsyncMock()):
            await scan_mod.run_scan(scan_id, config=_cfg(), checkpointer=cp, llm_callable=_mock_llm())
        async with factory() as s:
            scan = await s.get(Scan, scan_id)
            prog = scan.progress
            for key in ("agents", "threatDetected", "noThreatDetected"):
                assert key in prog
            assert [a["name"] for a in prog["agents"]] == ["monitor", "detection", "investigation", "response", "verification"]
    finally:
        await cp.aclose()
        await eng.dispose()
