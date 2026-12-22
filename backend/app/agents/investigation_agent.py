from typing import Any, Mapping

from pydantic import BaseModel, Field

from app.agents.common import percentage, weighted_average
from app.agents.investigation import investigate


class InvestigationInput(BaseModel):
    evidence_bundle: dict[str, Any] = Field(default_factory=dict)


class InvestigationOutput(BaseModel):
    report: dict[str, Any]
    model: str


class FactualClaim(BaseModel):
    type: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    event_ids: list[str] = Field(default_factory=list)


class ClaimVerification(BaseModel):
    claim: FactualClaim
    status: str


def calculate_investigation_score(
    supported_claims: int,
    total_claims: int,
    relevant_inside_window: int,
    relevant_events: int,
    primary_source_events: int,
    all_primary_source_relevant_events: int,
    contradictory_claims: int,
) -> tuple[float | None, list[str]]:
    g = percentage(supported_claims, total_claims)
    t = percentage(relevant_inside_window, relevant_events)
    s = percentage(primary_source_events, all_primary_source_relevant_events)
    a = None if total_claims == 0 else (1.0 - (contradictory_claims / total_claims)) * 100.0
    score, unavailable = weighted_average(
        {"grounding": g, "timeline": t, "source": s, "absence": a},
        {"grounding": 0.35, "timeline": 0.25, "source": 0.25, "absence": 0.15},
    )
    return score, unavailable


async def run_investigation(payload: InvestigationInput | Mapping[str, Any]) -> InvestigationOutput:
    data = payload if isinstance(payload, InvestigationInput) else InvestigationInput.model_validate(payload)
    report, model = await investigate(data.evidence_bundle)
    return InvestigationOutput(report=report, model=model)


async def run(payload: InvestigationInput | Mapping[str, Any]) -> InvestigationOutput:
    return await run_investigation(payload)
