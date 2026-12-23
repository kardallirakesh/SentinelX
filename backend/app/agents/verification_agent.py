"""Agent 5: Verification & Pipeline Integrity Audit (The Proof Checker)."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from pydantic import BaseModel, Field

from app.agents.common import verification_score
from app.agents.integrity import run_integrity_audit
from app.agents.scoring import (
    compute_verification_score as _compute_verification_score,
    compute_verification_status as _compute_verification_status,
    map_verification_to_ui,
)
from app.agents.settings import AgentConfig, load_agent_config
from app.agents.ufw_parser import (
    MANUAL_REMOVAL_NOTE,
    manual_removal_command,
    parse_ufw_rule_absent,
    parse_ufw_rule_order,
)


_CONTAINER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")


def validate_lab_probe_config(config: AgentConfig | None = None) -> tuple[bool, str]:
    """Validate optional C4 probe config without executing any shell command."""
    cfg = config or load_agent_config()
    if not cfg.lab_probe_container or not cfg.lab_probe_target_ip:
        return False, "LAB_PROBE_CONTAINER / LAB_PROBE_TARGET_IP not configured; C4 remains None."
    if not _CONTAINER_NAME_RE.match(cfg.lab_probe_container):
        return False, f"Invalid LAB_PROBE_CONTAINER name: {cfg.lab_probe_container!r}"
    try:
        ipaddress.ip_address(cfg.lab_probe_target_ip)
    except ValueError:
        return False, f"Invalid LAB_PROBE_TARGET_IP: {cfg.lab_probe_target_ip!r}"
    if not (1 <= int(cfg.lab_probe_port) <= 65535):
        return False, f"Invalid LAB_PROBE_PORT: {cfg.lab_probe_port}"
    return True, "Probe configuration valid."


def verify_rule_removed(ufw_status: str | None, target_ip: str | None, port: int = 22, protocol: str = "tcp") -> dict[str, Any]:
    """Verify an expired/unblocked UFW rule is actually absent from fresh status output."""
    absent, details = parse_ufw_rule_absent(ufw_status, target_ip, port=port, protocol=protocol)
    return {
        "rule_removed_after_expiry": absent,
        "status": "verified" if absent is True else "failed" if absent is False else "unknown",
        "details": details,
    }


class VerificationInput(BaseModel):
    passed_checks: int = 0
    total_checks: int = 0
    expected: dict[str, Any] = Field(default_factory=dict)
    observed: dict[str, Any] = Field(default_factory=dict)
    evidence: dict[str, Any] = Field(default_factory=dict)
    observed_at_utc: str | None = None
    failed: bool = False
    c1_rule_exists: bool | None = None
    c2_rule_correct: bool | None = None
    c3_ufw_active: bool | None = None
    c4_traffic_test: bool | None = None
    rule_removed_after_expiry: bool | None = None


class VerificationOutput(BaseModel):
    score: float
    status: str
    expected: dict[str, Any]
    observed: dict[str, Any]
    evidence: dict[str, Any]
    timestampUtc: str
    detailed_status: str = "UNKNOWN_OR_INCOMPLETE"
    checks: dict[str, bool | None] = Field(default_factory=dict)
    rule_order_details: dict[str, Any] | None = None
    rule_removed_after_expiry: bool | None = None
    auto_removal_supported: bool = False
    auto_removal_note: str = MANUAL_REMOVAL_NOTE
    manual_removal: dict[str, Any] = Field(default_factory=dict)
    integrity_audit: dict[str, Any] | None = None


def calculate_verification_score(checks: Mapping[str, bool | None]) -> float:
    return _compute_verification_score(checks)


def verification_status(checks: Mapping[str, bool | None]) -> str:
    return _compute_verification_status(checks)


def run_verification(payload: VerificationInput | Mapping[str, Any]) -> VerificationOutput:
    data = payload if isinstance(payload, VerificationInput) else VerificationInput.model_validate(payload)
    timestamp = data.observed_at_utc or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    target_ip = str(data.expected.get("ip") or data.observed.get("ip") or "").strip() or None
    port = int(data.expected.get("port") or 22)
    protocol = str(data.expected.get("protocol") or "tcp")
    removal_info = manual_removal_command(target_ip, port=port, protocol=protocol)

    c2_val = data.c2_rule_correct
    rule_order_details: dict[str, Any] | None = None
    ufw_status_text = data.observed.get("ufw_status") if isinstance(data.observed, dict) else None
    if c2_val is None and isinstance(ufw_status_text, str) and target_ip:
        c2_val, rule_order_details = parse_ufw_rule_order(ufw_status_text, target_ip, port=port, protocol=protocol)

    checks = {
        "c1_rule_exists": data.c1_rule_exists,
        "c2_rule_correct": c2_val,
        "c3_ufw_active": data.c3_ufw_active,
        "c4_traffic_test": data.c4_traffic_test,
    }

    if data.passed_checks or data.total_checks:
        score = verification_score(data.passed_checks, data.total_checks)
        if score == 100.0:
            status, detailed = "verified", "VERIFIED_EFFECTIVE"
        elif data.failed or score < 75.0:
            status, detailed = "failed", "FAILED"
        else:
            status, detailed = "inconclusive", "UNKNOWN_OR_INCOMPLETE"
        return VerificationOutput(
            score=score, status=status, expected=data.expected, observed=data.observed,
            evidence=data.evidence, timestampUtc=timestamp, detailed_status=detailed,
            checks=checks, rule_order_details=rule_order_details,
            rule_removed_after_expiry=data.rule_removed_after_expiry,
            auto_removal_supported=False, auto_removal_note=MANUAL_REMOVAL_NOTE, manual_removal=removal_info,
        )

    score = calculate_verification_score(checks)
    detailed = verification_status(checks)
    return VerificationOutput(
        score=score, status=map_verification_to_ui(detailed), expected=data.expected, observed=data.observed,
        evidence=data.evidence, timestampUtc=timestamp, detailed_status=detailed,
        checks=checks, rule_order_details=rule_order_details,
        rule_removed_after_expiry=data.rule_removed_after_expiry,
        auto_removal_supported=False, auto_removal_note=MANUAL_REMOVAL_NOTE, manual_removal=removal_info,
    )


def run_pipeline_integrity_audit(*, agents: Sequence[Mapping[str, Any]], server_id: str, monitoring_evidence: Mapping[str, Any] | None = None, findings: Sequence[Mapping[str, Any]] = (), investigation_report: Mapping[str, Any] | None = None, response_actions: Sequence[Mapping[str, Any]] = (), prometheus_reachable: bool | None = None, cancelled: bool = False) -> dict[str, Any]:
    return run_integrity_audit(agents=agents, server_id=server_id, monitoring_evidence=monitoring_evidence, findings=findings, investigation_report=investigation_report, response_actions=response_actions, prometheus_reachable=prometheus_reachable, cancelled=cancelled)


run = run_verification
calculate_score = verification_score
