from typing import Any, Mapping

from pydantic import BaseModel, ConfigDict, Field

from app.agents.common import (
    percentage,
    severity_from_score,
    weighted_average,
    weighted_risk_score,
)
from app.config import get_settings


class DetectionInput(BaseModel):
    model_config = ConfigDict(extra="allow")
    factors: dict[str, float] = Field(default_factory=dict)
    evidence: dict[str, Any] = Field(default_factory=dict)


class DetectionOutput(BaseModel):
    risk_score: float
    severity: str
    factors: dict[str, float | None]
    unavailable_features: list[str] = Field(default_factory=list)
    threat_detected: bool
    incident_rule: str | None = None
    source_ip: str | None = None
    supporting_event_ids: list[str] = Field(default_factory=list)


def velocity_score(failed_attempts: int, threshold: int = 5) -> float:
    if failed_attempts <= 0:
        return 0.0
    return round(min(100.0, float(failed_attempts) / float(threshold) * 100.0), 2)


def authentication_failure_ratio(failed: int, successful: int) -> float | None:
    score = percentage(failed, failed + successful)
    return round(score, 2) if score is not None else None


def robust_z_score(value: float, median: float, mad: float) -> float | None:
    if mad == 0:
        return None
    return 0.6745 * (float(value) - float(median)) / float(mad)


def behavioural_score(value: float, median: float, mad: float, history_count: int) -> float | None:
    settings = get_settings()
    if history_count < settings.detection_baseline_min_samples:
        return None
    z_score = robust_z_score(value, median, mad)
    if z_score is None:
        return None
    score = settings.detection_baseline_scale * (z_score - 2.0)
    return round(min(100.0, max(0.0, score)), 2)


def criticality_score(criticality: str) -> float:
    return {
        "low": 20.0,
        "medium": 50.0,
        "high": 75.0,
        "critical": 100.0,
    }.get(criticality.lower(), 50.0)


def calculate_detection_score(features: Mapping[str, float | None]) -> tuple[float | None, list[str]]:
    settings = get_settings()
    weights = {
        "velocity": settings.detection_velocity_weight,
        "authentication": settings.detection_authentication_weight,
        "privilege": settings.detection_privilege_weight,
        "baseline": settings.detection_baseline_weight,
        "asset_criticality": settings.detection_asset_criticality_weight,
    }
    return weighted_average(features, weights)


def calculate_risk_score(factors: Mapping[str, float]) -> float:
    settings = get_settings()
    weights = {
        "velocity": settings.detection_velocity_weight,
        "authentication": settings.detection_authentication_weight,
        "privilege": settings.detection_privilege_weight,
        "baseline": settings.detection_baseline_weight,
        "asset_criticality": settings.detection_asset_criticality_weight,
    }
    return weighted_risk_score(factors, weights)


def run_detection(payload: DetectionInput | Mapping[str, Any]) -> DetectionOutput:
    data = payload if isinstance(payload, DetectionInput) else DetectionInput.model_validate(payload)
    scores = {key: (float(value) if value is not None else None) for key, value in data.factors.items()}
    risk, unavailable = calculate_detection_score(scores)
    if risk is None:
        risk = 0.0
    severity = severity_from_score(risk)
    evidence = data.evidence
    supporting_ids = [
        str(event_id)
        for event_id in evidence.get("supporting_event_ids", [])
        if event_id is not None
    ] if isinstance(evidence, dict) else []
    return DetectionOutput(
        risk_score=risk,
        severity=severity,
        factors=scores,
        unavailable_features=unavailable,
        threat_detected=bool(data.evidence) or risk >= 40,
        incident_rule=str(evidence.get("incident_rule")) if evidence.get("incident_rule") else None,
        source_ip=str(evidence.get("source_ip")) if evidence.get("source_ip") else None,
        supporting_event_ids=supporting_ids,
    )


run = run_detection
