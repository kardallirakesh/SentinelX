"""Pure mathematical scoring helpers for SentinelX agents.

All formulas are deterministic, dependency-free, and documented in plain
language. Scores are weighted indicators of risk or evidence quality — never
probabilities of attack.
"""

from __future__ import annotations

import statistics
from typing import Mapping, Sequence


def percentage(numerator: float, denominator: float) -> float | None:
    """Return ``numerator / denominator * 100``, or ``None`` if denominator is 0."""
    if denominator == 0:
        return None
    return (float(numerator) / float(denominator)) * 100.0


def clamp(value: float, minimum: float = 0.0, maximum: float = 100.0) -> float:
    """Bound ``value`` within ``[minimum, maximum]``."""
    return max(minimum, min(maximum, float(value)))


def weighted_average(
    scores: Mapping[str, float | None],
    weights: Mapping[str, float],
) -> tuple[float | None, list[str]]:
    """Compute weighted average ignoring ``None`` features and renormalising weights."""
    available: list[tuple[float, float]] = []
    unavailable: list[str] = []
    for name, weight in weights.items():
        value = scores.get(name)
        if value is None:
            unavailable.append(name)
            continue
        available.append((float(value), float(weight)))
    remaining = sum(weight for _, weight in available)
    if remaining == 0:
        return None, unavailable
    score = sum(value * weight for value, weight in available) / remaining
    return round(score, 2), unavailable


def severity_from_score(score: float) -> str:
    """Map a 0–100 risk score to SentinelX severity tier."""
    s = clamp(score)
    if s >= 85.0:
        return "critical"
    if s >= 70.0:
        return "high"
    if s >= 50.0:
        return "medium"
    if s >= 25.0:
        return "low"
    return "informational"


# --- Detection formula: R = 0.35V + 0.25F + 0.20P + 0.10B + 0.10C ---

DEFAULT_DETECTION_WEIGHTS: dict[str, float] = {
    "velocity": 0.35,
    "authentication": 0.25,
    "privilege": 0.20,
    "baseline": 0.10,
    "asset_criticality": 0.10,
}

PRIVILEGE_SCORES: dict[str, float] = {
    "none": 0.0,
    "unexpected_sudo": 50.0,
    "account_modification": 80.0,
    "suspicious_privileged_execution": 100.0,
}


def velocity_score(failed_attempts: int, threshold: int = 5) -> float:
    """Frequency indicator V = min(100, failures / threshold * 100)."""
    if failed_attempts <= 0 or threshold <= 0:
        return 0.0
    return round(min(100.0, float(failed_attempts) / float(threshold) * 100.0), 2)


def auth_failure_ratio(failed: int, successful: int) -> float | None:
    """Authentication failure ratio F = failed / (failed + successful) * 100."""
    pct = percentage(failed, failed + successful)
    return round(pct, 2) if pct is not None else None


def privilege_score_from_level(level: str) -> float:
    """Lookup privilege severity P from the highest observed indicator in the window."""
    return PRIVILEGE_SCORES.get(level, 0.0)


def compute_median_mad(samples: Sequence[float]) -> tuple[float, float] | None:
    """Return ``(median, MAD)`` for a sequence of numeric samples."""
    clean = [float(x) for x in samples if x is not None]
    if not clean:
        return None
    med = statistics.median(clean)
    abs_devs = [abs(x - med) for x in clean]
    mad = statistics.median(abs_devs)
    return med, mad


def robust_z_score(value: float, median: float, mad: float) -> float | None:
    """Compute modified z-score: Zr = 0.6745 * (x - median) / MAD."""
    if mad == 0:
        return None
    return 0.6745 * (float(value) - float(median)) / float(mad)


def baseline_anomaly_score(
    value: float,
    median: float,
    mad: float,
    history_count: int,
    min_samples: int = 30,
    scale: float = 12.5,
) -> float | None:
    """Baseline anomaly B = min(100, max(0, scale * (Zr - 2))).

    Returns ``None`` if MAD is 0 or ``history_count < min_samples``.
    """
    if history_count < min_samples:
        return None
    zr = robust_z_score(value, median, mad)
    if zr is None:
        return None
    return round(clamp(scale * (zr - 2.0)), 2)


def compute_detection_risk(
    features: Mapping[str, float | None],
    weights: Mapping[str, float] | None = None,
) -> tuple[float | None, list[str]]:
    """Evaluate R = 0.35V + 0.25F + 0.20P + 0.10B + 0.10C with weight renormalisation."""
    return weighted_average(features, weights or DEFAULT_DETECTION_WEIGHTS)


# --- Investigation formula: I = 0.35G + 0.25T + 0.25S + 0.15A ---

DEFAULT_INVESTIGATION_WEIGHTS: dict[str, float] = {
    "grounding": 0.35,
    "timeline": 0.25,
    "source": 0.25,
    "absence": 0.15,
}


def compute_evidence_support_score(
    supported_claims: int,
    total_claims: int,
    relevant_inside_window: int,
    relevant_events: int,
    primary_source_events: int,
    all_relevant_security_events: int,
    contradictory_claims: int,
    checked_claims: int | None = None,
) -> tuple[float | None, list[str]]:
    """Evaluate I = 0.35G + 0.25T + 0.25S + 0.15A (measures evidence quality, not probability)."""
    checked = total_claims if checked_claims is None else checked_claims
    g = percentage(supported_claims, total_claims)
    t = percentage(relevant_inside_window, relevant_events)
    s = percentage(primary_source_events, all_relevant_security_events)
    a = None if checked == 0 else (1.0 - (float(contradictory_claims) / float(checked))) * 100.0
    if a is not None:
        a = clamp(a)
    return weighted_average(
        {"grounding": g, "timeline": t, "source": s, "absence": a},
        DEFAULT_INVESTIGATION_WEIGHTS,
    )


# --- Response utility formula: U(a) = p * dR - 0.5D - 0.5K - 0.2C ---

def compute_action_utility(
    probability: float,
    risk_reduction: float,
    disruption: float,
    collateral: float,
    cost: float,
) -> float:
    """Compute U(a) = p * ΔR - 0.5*D - 0.5*K - 0.2*C."""
    return round(
        float(probability) * float(risk_reduction)
        - 0.5 * float(disruption)
        - 0.5 * float(collateral)
        - 0.2 * float(cost),
        2,
    )


# --- Verification formula: Vs = (C1 + C2 + C3 + C4) / 4 * 100 ---

def compute_verification_score(checks: Mapping[str, bool | None]) -> float:
    """Compute Vs = (C1 + C2 + C3 + C4) / 4 * 100; None never counts as a pass."""
    ordered = (
        checks.get("c1_rule_exists"),
        checks.get("c2_rule_correct"),
        checks.get("c3_ufw_active"),
        checks.get("c4_traffic_test"),
    )
    return round(sum(1.0 for value in ordered if value is True) / 4.0 * 100.0, 2)


def compute_verification_status(checks: Mapping[str, bool | None]) -> str:
    """Return VERIFIED_EFFECTIVE, NOT_EFFECTIVE, UNKNOWN_OR_INCOMPLETE, or FAILED."""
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


def map_verification_to_ui(raw_status: str) -> str:
    """Map internal verification status to the UI's existing values."""
    upper = raw_status.upper()
    if upper == "VERIFIED_EFFECTIVE":
        return "verified"
    if upper in {"FAILED", "NOT_EFFECTIVE"}:
        return "failed"
    return "unknown"


# --- Pipeline integrity score ---

def compute_integrity_result(
    checks: Mapping[str, bool | None],
    critical_check_ids: Sequence[str] = ("IC1", "IC3", "IC4"),
) -> tuple[float | None, str, int, int, list[str]]:
    """Return ``(score, status, passed, performed, skipped_ids)``."""
    passed = 0
    performed = 0
    skipped: list[str] = []
    any_critical_false = False
    any_false = False

    for check_id, result in checks.items():
        if result is None:
            skipped.append(check_id)
            continue
        performed += 1
        if result is True:
            passed += 1
        else:
            any_false = True
            if check_id in critical_check_ids:
                any_critical_false = True

    score = percentage(passed, performed)
    rounded_score = round(score, 2) if score is not None else None

    if any_critical_false:
        status = "INTERRUPTED"
    elif any_false:
        status = "DEGRADED"
    elif skipped:
        status = "UNKNOWN_INCOMPLETE"
    else:
        status = "HEALTHY"

    return rounded_score, status, passed, performed, skipped
