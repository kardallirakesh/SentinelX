"""Tests for Groq Response advisory & independent bash/advice verification."""

from __future__ import annotations

import json

import pytest

from app.agents.advisory import generate_response_suggestions, verify_response_advice
from app.agents.settings import AgentConfig


def _cfg() -> AgentConfig:
    return AgentConfig(
        groq_api_key="test-key",
        groq_model="openai/gpt-oss-20b",
        groq_timeout_seconds=2.0,
        protected_ips={"127.0.0.1", "::1"},
    )


@pytest.mark.asyncio
async def test_generate_response_suggestions_and_verify_safe():
    async def mock_llm(model: str, sys_p: str, user_p: str) -> str:
        return json.dumps({
            "attack_summary": "Repeated SSH login failures from 203.0.113.10 targeting admin (R-AUTH-001).",
            "next_steps": ["Check auth.log for accepted logins from 203.0.113.10.", "Review sshd_config settings."],
            "how_to_tackle": ["Enable key-only auth.", "Rate-limit SSH with fail2ban after review."],
            "script_review": "Script only runs read-only checks and keeps the firewall rule commented out.",
            "rollback_steps": ["If blocked, remove rule via ufw delete deny from 203.0.113.10."],
            "warnings": ["Verify source IP is not your admin workstation before blocking."],
        })

    finding = {
        "rule_id": "R-AUTH-001",
        "category": "ssh_brute_force",
        "source_ip": "203.0.113.10",
        "severity": "high",
        "risk_score": 72.0,
        "explanation": "6 failed SSH attempts from 203.0.113.10",
    }
    safe_script = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "grep '203.0.113.10' /var/log/auth.log | tail -n 20\n"
        "# REVIEW BEFORE RUNNING:\n"
        "# sudo ufw insert 1 deny from 203.0.113.10 to any port 22 proto tcp\n"
    )
    adv = await generate_response_suggestions(
        finding=finding,
        investigation_report={"summary": "Brute force from 203.0.113.10", "suggested_bash_script": safe_script},
        policy_decision="RESPOND_WITH_APPROVAL",
        server_info={"hostname": "ubuntu-lab", "ip": "192.0.2.10"},
        config=_cfg(),
        llm_callable=mock_llm,
    )
    assert adv["status"] == "completed"
    assert adv["auto_executed"] is False

    ver = verify_response_advice(
        finding=finding,
        suggested_bash_script=safe_script,
        ai_suggestions=adv,
        server_info={"hostname": "ubuntu-lab", "ip": "192.0.2.10"},
        config=_cfg(),
    )
    assert ver["status"] == "VERIFIED", f"Unexpected verification: {ver}"


def test_verify_blocks_dangerous_commands_and_loopback_block():
    finding = {"rule_id": "R-AUTH-001", "source_ip": "127.0.0.1", "category": "ssh_brute_force"}
    bad_script = (
        "#!/usr/bin/env bash\n"
        "systemctl stop sshd\n"
        "ufw insert 1 deny from 127.0.0.1 to any port 22 proto tcp\n"
    )
    ver = verify_response_advice(
        finding=finding,
        suggested_bash_script=bad_script,
        ai_suggestions={"status": "completed", "model": "test", "attack_summary": "R-AUTH-001 test", "next_steps": ["x"], "warnings": ["y"], "auto_executed": False},
        server_info={"hostname": "ubuntu-lab", "ip": "192.0.2.10"},
        config=_cfg(),
    )
    assert ver["status"] == "FAILED"
    by_id = {c["check_id"]: c["status"] for c in ver["checks"]}
    assert by_id["RV3"] == "FAIL"
    assert by_id["RV4"] == "FAIL"


@pytest.mark.asyncio
async def test_missing_key_returns_unavailable_never_fabricates():
    cfg = AgentConfig(groq_api_key="", groq_model="openai/gpt-oss-20b")
    adv = await generate_response_suggestions(
        finding={"rule_id": "R-AUTH-001"},
        investigation_report={},
        policy_decision="NO_ACTION",
        config=cfg,
    )
    assert adv["status"] == "unavailable"
    assert adv["next_steps"] == []
    assert adv["auto_executed"] is False
