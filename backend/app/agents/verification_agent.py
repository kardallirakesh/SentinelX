from datetime import datetime, timezone
from typing import Any, Mapping

from pydantic import BaseModel, Field

from app.agents.common import verification_score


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


class VerificationOutput(BaseModel):
    score: float
    status: str
    expected: dict[str, Any]
    observed: dict[str, Any]
    evidence: dict[str, Any]
    timestampUtc: str


def calculate_verification_score(checks: Mapping[str, bool | None]) -> float:
    ordered = [
        checks.get("c1_rule_exists"),
        checks.get("c2_rule_correct"),
        checks.get("c3_ufw_active"),
        checks.get("c4_traffic_test"),
    ]
    score = sum(1.0 for value in ordered if value is True) / 4.0 * 100.0
    return round(score, 2)


def verification_status(checks: Mapping[str, bool | None]) -> str:
    c1 = checks.get("c1_rule_exists")
    c2 = checks.get("c2_rule_correct")
    c3 = checks.get("c3_ufw_active")
    c4 = checks.get("c4_traffic_test")
    if c1 is False or c2 is False or c3 is False:
        return "FAILED"
    if any(value is None for value in (c1, c2, c3, c4)):
        return "UNKNOWN_OR_INCOMPLETE"
    if c4 is False:
        return "NOT_EFFECTIVE"
    return "VERIFIED_EFFECTIVE"


def run_verification(payload: VerificationInput | Mapping[str, Any]) -> VerificationOutput:
    data = payload if isinstance(payload, VerificationInput) else VerificationInput.model_validate(payload)
    checks = {
        "c1_rule_exists": data.c1_rule_exists,
        "c2_rule_correct": data.c2_rule_correct,
        "c3_ufw_active": data.c3_ufw_active,
        "c4_traffic_test": data.c4_traffic_test,
    }
    if data.passed_checks or data.total_checks:
        score = verification_score(data.passed_checks, data.total_checks)
        if score == 100.0:
            status = "verified"
        elif data.failed or score < 75.0:
            status = "failed"
        else:
            status = "inconclusive"
        timestamp = data.observed_at_utc or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        return VerificationOutput(
            score=score,
            status=status,
            expected=data.expected,
            observed=data.observed,
            evidence=data.evidence,
            timestampUtc=timestamp,
        )
    else:
        score = calculate_verification_score(checks)
    raw_status = verification_status(checks)
    if raw_status == "VERIFIED_EFFECTIVE":
        status = "verified"
    elif raw_status == "FAILED" or raw_status == "NOT_EFFECTIVE":
        status = "failed"
    else:
        status = "inconclusive"
    timestamp = data.observed_at_utc or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return VerificationOutput(
        score=score,
        status=status,
        expected=data.expected,
        observed=data.observed,
        evidence=data.evidence,
        timestampUtc=timestamp,
    )


run = run_verification
calculate_score = verification_score
