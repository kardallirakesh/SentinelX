from typing import Any, Mapping

from pydantic import BaseModel, Field

from app.agents.common import response_utility
from app.config import get_settings
from app.response.policy import valid_block_target


class ResponseInput(BaseModel):
    recommendation: str = "none"
    source_ip: str | None = None
    server_ips: list[str] = Field(default_factory=list)
    risk_score: float = 0
    confidence: float = 0
    action_cost: float = 0
    approved: bool = False
    policy_approved: bool = False
    target_is_valid: bool = True
    target_not_protected: bool = True


class ResponseOutput(BaseModel):
    recommendation: str
    utility: float
    permitted: bool
    policy_error: str | None = None
    action: str | None = None
    utility_table: dict[str, float] = Field(default_factory=dict)


def action_utility(
    probability: float,
    risk_reduction: float,
    disruption: float,
    collateral: float,
    cost: float,
) -> float:
    return round(
        float(probability) * float(risk_reduction)
        - 0.5 * float(disruption)
        - 0.5 * float(collateral)
        - 0.2 * float(cost),
        2,
    )


def calculate_action_utilities(risk_score: float, collateral_damage: float = 0.0) -> dict[str, float]:
    settings = get_settings()
    block_risk_reduction = min(float(risk_score), settings.response_block_risk_reduction)
    return {
        "block_ip": action_utility(
            settings.response_block_reliability,
            block_risk_reduction,
            settings.response_block_disruption,
            collateral_damage if collateral_damage else settings.response_block_collateral,
            settings.response_block_cost,
        ),
        "alert_only": action_utility(
            settings.response_alert_reliability,
            settings.response_alert_risk_reduction,
            settings.response_alert_disruption,
            settings.response_alert_collateral,
            settings.response_alert_cost,
        ),
    }


def choose_action(utility_table: dict[str, float]) -> str:
    settings = get_settings()
    block = float(utility_table.get("block_ip", float("-inf")))
    alert = float(utility_table.get("alert_only", float("-inf")))
    if block > alert:
        return "block_ip" if block >= settings.response_minimum_utility else "alert_only"
    if alert > block:
        return "alert_only" if alert >= settings.response_minimum_utility else "alert_only"
    return "alert_only"


def safety_gate(
    policy_approved: bool,
    human_approved: bool,
    target_is_valid: bool,
    target_not_protected: bool,
    action_is_allowed: bool,
) -> bool:
    return all(
        (policy_approved, human_approved, target_is_valid, target_not_protected, action_is_allowed)
    )


def run_response(payload: ResponseInput | Mapping[str, Any]) -> ResponseOutput:
    data = payload if isinstance(payload, ResponseInput) else ResponseInput.model_validate(payload)
    settings = get_settings()
    utility_table = calculate_action_utilities(data.risk_score)
    selected = choose_action(utility_table)
    utility = utility_table[selected]
    permitted = False
    policy_error = None
    action = None
    if selected == "block_ip" and data.recommendation == "block_ip" and data.source_ip:
        permitted, policy_error = valid_block_target(data.source_ip, set(data.server_ips))
        human_approved = data.approved or data.policy_approved
        gate = safety_gate(
            policy_approved=data.policy_approved,
            human_approved=human_approved,
            target_is_valid=permitted,
            target_not_protected=permitted,
            action_is_allowed=True,
        )
        if gate:
            action = "block_ip"
    elif selected == "alert_only" or data.recommendation == "none":
        policy_error = None
    elif data.recommendation not in {"block_ip", "none"}:
        policy_error = "Unsupported response recommendation"
    return ResponseOutput(
        recommendation=data.recommendation,
        utility=utility,
        permitted=permitted,
        policy_error=policy_error,
        action=action,
        utility_table=utility_table,
    )


run = run_response
calculate_utility = response_utility
