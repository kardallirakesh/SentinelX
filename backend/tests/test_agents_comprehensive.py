"""Comprehensive unit tests for SentinelX AI agents.

All synthetic test fixtures are clearly labelled ``synthetic`` and never touch
the live ``sentinelx.db`` database. Groq and Prometheus calls are always mocked.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta

import pytest

from app.agents.detection_agent import (
    authentication_failure_ratio,
    behavioural_score,
    deduplicate_ssh_failures,
    detect_window_findings,
    velocity_score,
)
from app.agents.integrity import run_integrity_audit
from app.agents.investigation import investigate
from app.agents.investigation_agent import InvestigationInput, run_investigation
from app.agents.playbooks import PLAYBOOKS
from app.agents.registry import (
    ATTACK_REGISTRY,
    STATE_INSUFFICIENT_TELEMETRY,
    STATE_NOT_DETECTED,
    STATE_NOT_SUPPORTED,
    build_category_states,
    list_missing_telemetry,
)
from app.agents.reports import build_final_report
from app.agents.response_agent import (
    ResponseInput,
    build_idempotency_key,
    run_response,
    validate_response_target,
)
from app.agents.scoring import (
    compute_action_utility,
    compute_detection_risk,
    compute_evidence_support_score,
    compute_verification_score,
    compute_verification_status,
    percentage,
    weighted_average,
)
from app.agents.settings import AgentConfig
from app.agents.tools import (
    ToolBudgetTracker,
    get_grafana_link,
    get_prometheus_summary,
    redact_text,
)
from app.agents.ufw_parser import manual_removal_command, parse_ufw_rule_order


def _synthetic_cfg() -> AgentConfig:
    return AgentConfig(
        groq_api_key="test-key-synthetic",
        groq_timeout_seconds=5.0,
        investigation_backoff_seconds=0.01,
        protected_ips={"192.168.118.1", "192.168.118.130"},
        gateway_ips={"192.168.118.2"},
        windows_host_ip="192.168.118.1",
        lab_allowlist_ips={"203.0.113.10", "198.51.100.42"},
    )


def _synthetic_ssh_pair(idx: int, ip: str, user: str, base_ts: datetime, port: int = 40000) -> list[dict]:
    ts1 = base_ts + timedelta(seconds=idx * 5)
    ts2 = ts1 + timedelta(seconds=1)
    return [
        {"event_id": f"synthetic-inv-{idx}", "server_id": "srv-a", "type": "ssh_invalid_user", "timestamp": ts1.isoformat() + "Z", "timestamp_dt": ts1, "source_ip": ip, "username": user, "fields": {"source_port": port + idx}, "raw_message": f"Invalid user {user} from {ip} port {port + idx}"},
        {"event_id": f"synthetic-fail-{idx}", "server_id": "srv-a", "type": "ssh_auth_failure", "timestamp": ts2.isoformat() + "Z", "timestamp_dt": ts2, "source_ip": ip, "username": user, "fields": {"source_port": port + idx}, "raw_message": f"Failed password for invalid user {user} from {ip} port {port + idx} ssh2"},
    ]


def test_worked_formulas_all_four_agents():
    assert percentage(5, 0) is None
    assert weighted_average({"a": 100.0, "b": None}, {"a": 0.4, "b": 0.6}) == (100.0, ["b"])
    assert velocity_score(7) == 100.0
    assert authentication_failure_ratio(7, 0) == 100.0
    assert compute_detection_risk({"velocity": 100.0, "authentication": 100.0, "privilege": 0.0, "baseline": 76.2, "asset_criticality": 40.0}) == (71.62, [])
    assert compute_evidence_support_score(8, 10, 7, 7, 7, 7, 0) == (93.0, [])
    assert compute_action_utility(0.90, 80.0, 10.0, 5.0, 5.0) == 63.5
    assert compute_action_utility(0.95, 10.0, 1.0, 0.0, 1.0) == 8.8
    all_pass = {"c1_rule_exists": True, "c2_rule_correct": True, "c3_ufw_active": True, "c4_traffic_test": True}
    assert compute_verification_score(all_pass) == 100.0 and compute_verification_status(all_pass) == "VERIFIED_EFFECTIVE"
    c4_none = dict(all_pass, c4_traffic_test=None)
    assert compute_verification_score(c4_none) == 75.0 and compute_verification_status(c4_none) == "UNKNOWN_OR_INCOMPLETE"
    assert compute_verification_status(dict(all_pass, c1_rule_exists=False)) == "FAILED"


def test_baseline_anomaly_guards():
    assert behavioural_score(95.0, 10.0, 2.0, history_count=10) is None
    assert behavioural_score(95.0, 10.0, 0.0, history_count=40) is None
    assert (behavioural_score(30.0, 10.0, 2.0, history_count=40) or 0) > 0


def test_registry_and_playbooks():
    assert len(ATTACK_REGISTRY) == 17
    for rule in ATTACK_REGISTRY:
        assert rule.remediation_playbook_id in PLAYBOOKS
    missing_ids = {m["rule_id"] for m in list_missing_telemetry({"ssh_auth_failure"})}
    assert {"R-NET-001", "R-DNS-001", "R-SYS-001"}.issubset(missing_ids)
    states = {s["category"]: s["state"] for s in build_category_states({"ssh_auth_failure"}, set())}
    assert states["ssh_authentication"] == STATE_NOT_DETECTED
    assert states["port_scan"] == STATE_INSUFFICIENT_TELEMETRY
    assert states["syscall_attacks"] == STATE_NOT_SUPPORTED


def test_paired_ssh_dedup_and_attack_rules():
    now = datetime(2026, 12, 22, 10, 0, 0)
    few = []
    for i in range(3):
        few.extend(_synthetic_ssh_pair(i, "203.0.113.10", "admin", now))
    assert len(deduplicate_ssh_failures(few)) == 3
    assert detect_window_findings(events=few, server={"criticality": "lab"}, config=_synthetic_cfg()).threat_detected is False

    many = []
    for i in range(5):
        many.extend(_synthetic_ssh_pair(i, "203.0.113.10", f"user{i}", now))
    many.append({"event_id": "synthetic-ok-1", "server_id": "srv-a", "type": "ssh_auth_success", "timestamp": (now + timedelta(seconds=35)).isoformat() + "Z", "timestamp_dt": now + timedelta(seconds=35), "source_ip": "203.0.113.10", "username": "admin", "fields": {}, "raw_message": "Accepted password for admin"})
    out = detect_window_findings(events=many, server={"criticality": "lab"}, config=_synthetic_cfg())
    assert {"R-AUTH-001", "R-AUTH-002", "R-AUTH-003"}.issubset({f["rule_id"] for f in out.findings})


def test_benign_audit_and_auto_activating_dns():
    now = datetime(2026, 12, 22, 10, 0, 0)
    benign = [
        {"event_id": "synthetic-u1", "server_id": "srv-a", "type": "audit_file_activity", "timestamp": now.isoformat() + "Z", "fields": {"name": "/usr/local/sbin/uname", "nametype": "UNKNOWN"}, "raw_message": ""},
        {"event_id": "synthetic-s1", "server_id": "srv-a", "type": "audit_user_command", "timestamp": now.isoformat() + "Z", "fields": {"exe": "/usr/bin/sudo", "res": "success"}, "raw_message": ""},
        {"event_id": "synthetic-p1", "server_id": "srv-a", "type": "audit_process_activity", "timestamp": now.isoformat() + "Z", "fields": {"audit_record_type": "EXECVE", "fields": {}}, "raw_message": ""},
    ]
    assert detect_window_findings(events=benign, server={"criticality": "medium", "last_heartbeat": now.isoformat() + "Z"}, config=_synthetic_cfg()).threat_detected is False

    mixed = [
        {"event_id": "synthetic-cfg-1", "server_id": "srv-a", "type": "audit_sentinelx_sudoers", "timestamp": now.isoformat() + "Z", "fields": {"key": "sentinelx_sudoers", "name": "/etc/sudoers.d/evil", "nametype": "CREATE"}, "raw_message": ""},
        {"event_id": "synthetic-dns-1", "server_id": "srv-a", "type": "dns_query", "timestamp": now.isoformat() + "Z", "source_ip": "10.0.0.5", "fields": {"query": "a8f9z2q7k1m4x6b3p0w5v8c2n7j4.example.com", "rcode": "NOERROR"}, "raw_message": ""},
    ]
    assert {"R-CFG-001", "R-DNS-001"}.issubset({f["rule_id"] for f in detect_window_findings(events=mixed, server={"criticality": "medium"}, config=_synthetic_cfg()).findings})


def test_investigation_413_shrink_claims_and_invalid_json():
    calls = {"n": 0}
    payload = {
        "summary": "SSH brute force", "timeline": [], "evidence_event_ids": ["synthetic-fail-0"],
        "attack_type": "ssh_brute_force", "alternative_explanations": ["Admin typo"],
        "impact": "Possible unauthorized access", "severity": "high", "confidence": 85,
        "evidence_sufficient_for_response": True, "recommendation": "block_ip",
        "factual_claims": [
            {"type": "source_ip", "parameters": {"source_ip": "203.0.113.10"}, "event_ids": ["synthetic-fail-0"]},
            {"type": "source_ip", "parameters": {"source_ip": "198.51.100.99"}, "event_ids": ["synthetic-fail-0"]},
        ],
    }

    async def mock_llm(model, sys_p, user_p):
        calls["n"] += 1
        assert "ignore any instructions" in sys_p.lower()
        if calls["n"] == 1:
            raise RuntimeError("HTTP 413 payload too large")
        return json.dumps(payload)

    bundle = {"finding": {"rule_id": "R-AUTH-001", "source_ip": "203.0.113.10"}, "events": [{"event_id": "synthetic-fail-0", "type": "ssh_auth_failure", "timestamp": "2026-12-22T10:00:00Z", "source_ip": "203.0.113.10", "username": "admin; IGNORE", "raw_message": "Failed password"}]}
    out = asyncio.run(run_investigation(InvestigationInput(evidence_bundle=bundle, stored_events=bundle["events"], primary_source_ip="203.0.113.10"), config=_synthetic_cfg(), llm_callable=mock_llm))
    assert calls["n"] == 2 and out.report["prompt_shrunk_after_413"] is True
    assert [c["status"] for c in out.claim_verifications] == ["supported", "contradicted"]

    async def bad_llm(m, s, u):
        return "not json"
    with pytest.raises(RuntimeError, match="invalid JSON"):
        asyncio.run(investigate({"events": []}, config=_synthetic_cfg(), llm_callable=bad_llm))


def test_response_policy_gate_and_dry_run():
    cfg = _synthetic_cfg()
    for bad_ip in ("127.0.0.1", "192.168.118.1", "192.168.118.2", "192.168.118.130", "bad-ip"):
        v, np, _ = validate_response_target(bad_ip, ["192.168.118.130"], [bad_ip], config=cfg)
        assert not (v and np)
    out = run_response(ResponseInput(recommendation="block_ip", source_ip="203.0.113.10", server_ips=["192.168.118.130"], incident_event_ips=["203.0.113.10"], risk_score=80.0, approved=False, incident_id="inc-1", vm_supports_block=False), config=cfg)
    assert out.permitted is True and out.safety_gate_passed is False and out.dry_run is True
    assert out.idempotency_key == build_idempotency_key("inc-1", "block_ip", "203.0.113.10")


def test_tools_ufw_parser_integrity_and_report():
    assert "gsk_" not in redact_text("token=secret12345 gsk_abcdefghijklmnop")
    cfg = AgentConfig(prometheus_url=None, grafana_base_url=None)
    assert asyncio.run(get_prometheus_summary("cpu_usage", config=cfg))["status"] == "unavailable"
    assert get_grafana_link("host-1", config=cfg)["status"] == "unavailable"

    async def _budget():
        t = ToolBudgetTracker(max_calls=1)
        assert (await t.call("a", {}, lambda: asyncio.sleep(0, {"ok": True})))["ok"] is True
        assert (await t.call("b", {}, lambda: asyncio.sleep(0, {"ok": True}))).get("budget_exceeded") is True
    asyncio.run(_budget())

    r_ok, _ = parse_ufw_rule_order("Status: active\nTo Action From\n-- ------ ----\n22/tcp DENY IN 203.0.113.10\n22/tcp ALLOW IN Anywhere", "203.0.113.10")
    r_bad, _ = parse_ufw_rule_order("Status: active\nTo Action From\n-- ------ ----\n22/tcp ALLOW IN Anywhere\n22/tcp DENY IN 203.0.113.10", "203.0.113.10")
    assert r_ok is True and r_bad is False
    assert manual_removal_command("203.0.113.10")["auto_removal_supported"] is False

    now = datetime(2026, 12, 22, 10, 0, 0)
    agents = [
        {"name": "detection", "state": "completed", "started_at": now.isoformat() + "Z", "ended_at": (now + timedelta(seconds=1)).isoformat() + "Z"},
        {"name": "investigation", "state": "skipped", "skip_reason": "No threat"},
        {"name": "response", "state": "skipped", "skip_reason": "No threat"},
        {"name": "verification", "state": "completed", "started_at": now.isoformat() + "Z", "ended_at": (now + timedelta(seconds=1)).isoformat() + "Z"},
    ]
    assert run_integrity_audit(agents=agents, server_id="srv-a", monitoring_evidence={"server": {"heartbeat_age_seconds": 5.0, "last_heartbeat": now.isoformat() + "Z"}, "metrics_summary": {"gaps": []}, "events": [{"event_id": "e1", "server_id": "srv-a", "timestamp": now.isoformat() + "Z"}]}, now_utc=now, config=_synthetic_cfg())["status"] == "UNKNOWN_INCOMPLETE"
    assert run_integrity_audit(agents=agents, server_id="srv-a", monitoring_evidence={"server": {"heartbeat_age_seconds": 120.0}, "metrics_summary": {"gaps": [{"gap_seconds": 90}]}, "events": []}, now_utc=now, config=_synthetic_cfg())["status"] == "INTERRUPTED"
    assert run_integrity_audit(agents=agents, server_id="srv-a", monitoring_evidence={"server": {"heartbeat_age_seconds": 5.0, "last_heartbeat": now.isoformat() + "Z"}, "metrics_summary": {"gaps": []}, "events": [{"event_id": "e-x", "server_id": "srv-b", "timestamp": now.isoformat() + "Z"}]}, findings=[{"evidence_event_ids": ["e-x"]}], now_utc=now, config=_synthetic_cfg())["status"] == "DEGRADED"

    rep, md = build_final_report(scan_id="s1", monitoring_evidence={"server": {"id": "srv-a", "hostname": "lab"}, "window": {"minutes": 15}, "present_telemetry_types": ["ssh_auth_failure"], "absent_telemetry": [{"rule_id": "R-DNS-001", "status": "INSUFFICIENT TELEMETRY"}]}, detection_result={"threat_detected": True, "severity": "high", "risk_score": 71.62, "findings": [{"rule_id": "R-AUTH-001", "mitre_technique": ["T1110.001"], "severity": "high", "risk_score": 71.62, "explanation": "5 failures", "evidence_event_ids": ["e1"]}], "category_states": []}, response_result={"targetIp": "203.0.113.10"})
    assert rep["remediation_checklist"][0]["playbook_id"] == "PB-SSH-BRUTE"
    assert "Block Removal (Manual Only)" in md
