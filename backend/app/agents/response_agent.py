"""Agent 4: Deterministic Response Policy & Utility Engine (The Bouncer)."""

from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Any, Mapping, Sequence

from pydantic import BaseModel, Field

from app.agents.common import response_utility
from app.agents.scoring import compute_action_utility
from app.agents.settings import AgentConfig, load_agent_config
from app.response.policy import valid_block_target


ALLOWED_ACTIONS = ("alert_only", "escalate_to_human", "recommend_manual_action", "block_ip")
DISRUPTION_RANK = {"alert_only": 0, "escalate_to_human": 1, "recommend_manual_action": 2, "block_ip": 3}


class ResponseInput(BaseModel):
    recommendation: str = "none"
    source_ip: str | None = None
    server_ips: list[str] = Field(default_factory=list)
    incident_event_ips: list[str] = Field(default_factory=list)
    risk_score: float = 0
    confidence: float = 0
    action_cost: float = 0
    approved: bool = False
    policy_approved: bool = False
    target_is_valid: bool = True
    target_not_protected: bool = True
    evidence_sufficient_for_response: bool = True
    prior_successful_logins: int = 0
    incident_id: str | None = None
    duration_seconds: int | None = None
    expires_at: datetime | None = None
    already_executed: bool = False
    vm_supports_block: bool = True


class ResponseOutput(BaseModel):
    recommendation: str
    utility: float
    permitted: bool
    policy_error: str | None = None
    action: str | None = None
    utility_table: dict[str, float] = Field(default_factory=dict)
    selected_action: str = "alert_only"
    duration_seconds: int = 600
    collateral_score: float = 0.0
    idempotency_key: str | None = None
    dry_run: bool = False
    safety_gate_passed: bool = False
    safety_gate_reasons: list[str] = Field(default_factory=list)


def action_utility(probability: float, risk_reduction: float, disruption: float, collateral: float, cost: float) -> float:
    return compute_action_utility(probability, risk_reduction, disruption, collateral, cost)


def compute_collateral_score(source_ip: str | None, base_collateral: float, prior_successful_logins: int = 0, protected_ips: set[str] | None = None) -> float:
    k = float(base_collateral)
    if prior_successful_logins > 0:
        k += min(40.0, float(prior_successful_logins) * 10.0)
    if source_ip and protected_ips:
        try:
            cand = ipaddress.ip_address(source_ip)
            if cand.is_private:
                for prot in protected_ips:
                    try:
                        p_ip = ipaddress.ip_address(prot)
                    except ValueError:
                        continue
                    if cand.version == 4 and p_ip.version == 4 and cand in ipaddress.ip_network(f"{prot}/24", strict=False) and cand != p_ip:
                        k += 10.0
                        break
        except ValueError:
            pass
    return round(k, 2)


def validate_response_target(source_ip: str | None, server_ips: Sequence[str], incident_event_ips: Sequence[str] | None = None, config: AgentConfig | None = None) -> tuple[bool, bool, str | None]:
    cfg = config or load_agent_config()
    if not source_ip:
        return False, True, "No source IP available for blocking"
    try:
        ip = ipaddress.ip_address(source_ip)
    except ValueError:
        return False, True, "Target IP is not a valid IP address"
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        return True, False, "Loopback, unspecified, multicast, or link-local addresses are protected"
    protected = {p for p in (set(cfg.protected_ips) | set(cfg.gateway_ips) | set(server_ips) | ({cfg.windows_host_ip} if cfg.windows_host_ip else set())) if p}
    if source_ip in protected:
        return True, False, f"Target IP {source_ip} is protected (host/gateway/server)"
    ok, err = valid_block_target(source_ip, protected)
    if not ok:
        return True, False, err
    if incident_event_ips is not None and len(incident_event_ips) > 0 and source_ip not in set(incident_event_ips):
        return False, True, f"Target IP {source_ip} was not observed in this incident's events"
    if not cfg.lab_allowlist_ips:
        return False, True, "LAB_ALLOWLIST_IPS is empty; configure allowed lab attacker IP(s) before proposing any block"
    if source_ip not in cfg.lab_allowlist_ips:
        return False, True, f"Target IP {source_ip} is not in configured LAB_ALLOWLIST_IPS"
    return True, True, None


def calculate_action_utilities(risk_score: float, collateral_damage: float = 0.0, *, source_ip: str | None = None, prior_successful_logins: int = 0, config: AgentConfig | None = None) -> dict[str, float]:
    cfg = config or load_agent_config()
    k_block = float(collateral_damage) if collateral_damage else compute_collateral_score(source_ip, cfg.response_block_collateral, prior_successful_logins, cfg.protected_ips)
    risk = max(0.0, float(risk_score))
    return {
        "block_ip": action_utility(cfg.response_block_reliability, min(risk, cfg.response_block_risk_reduction), cfg.response_block_disruption, k_block, cfg.response_block_cost),
        "recommend_manual_action": action_utility(cfg.response_manual_reliability, min(risk, cfg.response_manual_risk_reduction), cfg.response_manual_disruption, cfg.response_manual_collateral, cfg.response_manual_cost),
        "escalate_to_human": action_utility(cfg.response_escalate_reliability, min(risk, cfg.response_escalate_risk_reduction), cfg.response_escalate_disruption, cfg.response_escalate_collateral, cfg.response_escalate_cost),
        "alert_only": action_utility(cfg.response_alert_reliability, min(risk, cfg.response_alert_risk_reduction) if risk > 0 else cfg.response_alert_risk_reduction, cfg.response_alert_disruption, cfg.response_alert_collateral, cfg.response_alert_cost),
    }


def choose_action(utility_table: dict[str, float], config: AgentConfig | None = None) -> str:
    cfg = config or load_agent_config()
    candidates = [a for a in ALLOWED_ACTIONS if a in utility_table]
    if not candidates:
        return "alert_only"
    best = max(candidates, key=lambda a: (float(utility_table[a]), -DISRUPTION_RANK.get(a, 99)))
    return "alert_only" if float(utility_table[best]) < cfg.response_minimum_utility else best


def safety_gate(policy_approved: bool, human_approved: bool, target_is_valid: bool, target_not_protected: bool, action_is_allowed: bool, not_expired: bool = True, not_already_executed: bool = True) -> bool:
    return all((policy_approved, human_approved, target_is_valid, target_not_protected, action_is_allowed, not_expired, not_already_executed))


def build_idempotency_key(
    incident_id: str | None,
    action: str,
    target_ip: str | None,
    *,
    scan_id: str | None = None,
) -> str:
    if scan_id:
        return f"{scan_id}:{incident_id or 'none'}:{action}:{target_ip or 'none'}"
    return f"{incident_id or 'none'}:{action}:{target_ip or 'none'}"


def run_response(payload: ResponseInput | Mapping[str, Any], *, config: AgentConfig | None = None) -> ResponseOutput:
    cfg = config or load_agent_config()
    data = payload if isinstance(payload, ResponseInput) else ResponseInput.model_validate(payload)
    duration = max(60, min(int(data.duration_seconds or cfg.block_duration_seconds), cfg.max_block_duration_seconds))
    collateral = compute_collateral_score(data.source_ip, cfg.response_block_collateral, data.prior_successful_logins, cfg.protected_ips)
    utility_table = calculate_action_utilities(data.risk_score, collateral, source_ip=data.source_ip, prior_successful_logins=data.prior_successful_logins, config=cfg)
    selected = choose_action(utility_table, config=cfg)
    utility = utility_table.get(selected, utility_table.get("alert_only", 0.0))

    target_valid, target_not_protected, target_error = validate_response_target(data.source_ip, data.server_ips, data.incident_event_ips or None, config=cfg)
    permitted = False
    policy_error: str | None = None
    action: str | None = None
    gate_reasons: list[str] = []
    not_expired = data.expires_at is None or data.expires_at > datetime.utcnow()
    not_already_executed = not data.already_executed

    if data.recommendation not in {"block_ip", "alert_only", "escalate_to_human", "recommend_manual_action", "none"}:
        policy_error = f"Unsupported response recommendation: {data.recommendation}"
        gate_reasons.append(policy_error)
    elif data.recommendation == "block_ip" and selected == "block_ip":
        if not data.evidence_sufficient_for_response:
            policy_error = "Evidence insufficient for automated block proposal"
            selected = "escalate_to_human"
            gate_reasons.append(policy_error)
        elif not target_valid or not target_not_protected:
            policy_error = target_error
            selected = "alert_only"
            gate_reasons.append(policy_error or "Target validation failed")
        else:
            permitted = True
            if not data.approved:
                gate_reasons.append("Awaiting human approval")
            if not not_expired:
                gate_reasons.append("Proposal expired")
            if not not_already_executed:
                gate_reasons.append("Action already executed")
            if safety_gate(data.policy_approved or permitted, data.approved, target_valid and data.target_is_valid, target_not_protected and data.target_not_protected, True, not_expired, not_already_executed):
                action = "block_ip"
    elif selected != "block_ip" and data.recommendation == "block_ip":
        policy_error = f"Utility favored {selected} over block_ip"
        gate_reasons.append(policy_error)

    return ResponseOutput(
        recommendation=data.recommendation,
        utility=utility,
        permitted=permitted,
        policy_error=policy_error,
        action=action,
        utility_table=utility_table,
        selected_action=selected,
        duration_seconds=duration,
        collateral_score=collateral,
        idempotency_key=build_idempotency_key(data.incident_id, action or selected, data.source_ip),
        dry_run=bool(permitted and not data.vm_supports_block),
        safety_gate_passed=(action == "block_ip"),
        safety_gate_reasons=gate_reasons,
    )


run = run_response
calculate_utility = response_utility
