"""Agent 3: Investigation Agent (The Detective)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from pydantic import BaseModel, Field

from app.agents.investigation import investigate
from app.agents.scoring import compute_evidence_support_score
from app.agents.settings import AgentConfig, load_agent_config


class InvestigationInput(BaseModel):
    evidence_bundle: dict[str, Any] = Field(default_factory=dict)
    stored_events: list[dict[str, Any]] = Field(default_factory=list)
    window_start_utc: str | None = None
    window_end_utc: str | None = None
    primary_source_ip: str | None = None


class InvestigationOutput(BaseModel):
    report: dict[str, Any]
    model: str
    evidence_support_score: float | None = None
    low_evidence: bool = False
    unavailable_features: list[str] = Field(default_factory=list)
    claim_verifications: list[dict[str, Any]] = Field(default_factory=list)


class FactualClaim(BaseModel):
    type: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    event_ids: list[str] = Field(default_factory=list)


class ClaimVerification(BaseModel):
    claim: FactualClaim
    status: str
    reason: str = ""


def _parse_iso(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).replace(tzinfo=None) if value.tzinfo else value
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt
    except ValueError:
        return None


def calculate_investigation_score(
    supported_claims: int,
    total_claims: int,
    relevant_inside_window: int,
    relevant_events: int,
    primary_source_events: int,
    all_primary_source_relevant_events: int,
    contradictory_claims: int,
) -> tuple[float | None, list[str]]:
    return compute_evidence_support_score(
        supported_claims=supported_claims,
        total_claims=total_claims,
        relevant_inside_window=relevant_inside_window,
        relevant_events=relevant_events,
        primary_source_events=primary_source_events,
        all_relevant_security_events=all_primary_source_relevant_events,
        contradictory_claims=contradictory_claims,
    )


def verify_factual_claims(
    claims: Sequence[Mapping[str, Any]],
    stored_events: Sequence[Mapping[str, Any]],
    *,
    primary_source_ip: str | None = None,
    window_start_utc: str | None = None,
    window_end_utc: str | None = None,
) -> tuple[list[ClaimVerification], dict[str, Any]]:
    events_by_id = {str(ev.get("event_id")): dict(ev) for ev in stored_events if ev.get("event_id")}
    results: list[ClaimVerification] = []
    supported = contradicted = 0

    for raw in claims:
        claim = FactualClaim(
            type=str(raw.get("type") or "unknown"),
            parameters=raw.get("parameters") if isinstance(raw.get("parameters"), dict) else {},
            event_ids=[str(eid) for eid in (raw.get("event_ids") or []) if eid is not None],
        )
        cited = [events_by_id[eid] for eid in claim.event_ids if eid in events_by_id]
        if not claim.event_ids or not cited:
            results.append(ClaimVerification(claim=claim, status="unsupported", reason="No cited event_ids exist in stored window telemetry."))
            continue
        params = claim.parameters
        ctype = claim.type.lower()
        if ctype in {"source_ip", "origin_ip", "attacker_ip"}:
            exp = str(params.get("source_ip") or params.get("ip") or "")
            if not exp:
                results.append(ClaimVerification(claim=claim, status="unsupported", reason="Missing source_ip parameter."))
            elif any(str(ev.get("source_ip") or "") == exp for ev in cited):
                supported += 1
                results.append(ClaimVerification(claim=claim, status="supported", reason=f"Cited event matches source_ip={exp}."))
            else:
                contradicted += 1
                results.append(ClaimVerification(claim=claim, status="contradicted", reason=f"Cited events do not match source_ip={exp}."))
        elif ctype in {"username", "target_user", "user"}:
            exp = str(params.get("username") or params.get("user") or "")
            if not exp:
                results.append(ClaimVerification(claim=claim, status="unsupported", reason="Missing username parameter."))
            elif any(str(ev.get("username") or "") == exp for ev in cited):
                supported += 1
                results.append(ClaimVerification(claim=claim, status="supported", reason=f"Cited event matches username={exp}."))
            else:
                contradicted += 1
                results.append(ClaimVerification(claim=claim, status="contradicted", reason=f"Cited events do not match username={exp}."))
        elif ctype in {"event_count", "failure_count", "count"}:
            exp_count = params.get("count")
            exp_type = params.get("event_type")
            matching = [ev for ev in cited if not exp_type or str(ev.get("type") or "") == str(exp_type)]
            if not isinstance(exp_count, (int, float)):
                results.append(ClaimVerification(claim=claim, status="unsupported", reason="Missing numeric count parameter."))
            elif len(matching) == int(exp_count):
                supported += 1
                results.append(ClaimVerification(claim=claim, status="supported", reason=f"Count verified: {len(matching)}."))
            else:
                contradicted += 1
                results.append(ClaimVerification(claim=claim, status="contradicted", reason=f"Claimed count {exp_count} != observed cited count {len(matching)}."))
        elif ctype in {"event_type", "login_failure", "sensitive_change"}:
            exp_type = str(params.get("event_type") or params.get("type") or "")
            if not exp_type:
                results.append(ClaimVerification(claim=claim, status="unsupported", reason="Missing event_type parameter."))
            elif any(str(ev.get("type") or "") == exp_type for ev in cited):
                supported += 1
                results.append(ClaimVerification(claim=claim, status="supported", reason=f"Event type '{exp_type}' verified."))
            else:
                contradicted += 1
                results.append(ClaimVerification(claim=claim, status="contradicted", reason=f"No cited event has type '{exp_type}'."))
        else:
            results.append(ClaimVerification(claim=claim, status="unsupported", reason=f"Claim type '{claim.type}' has no deterministic verifier."))

    w_start, w_end = _parse_iso(window_start_utc), _parse_iso(window_end_utc)
    relevant_inside = sum(
        1 for ev in stored_events
        if not (w_start and w_end) or ((ts := _parse_iso(ev.get("timestamp_dt") or ev.get("timestamp"))) is not None and w_start <= ts <= w_end)
    )
    sec_events = [ev for ev in stored_events if ev.get("source_ip")] if primary_source_ip else []
    primary_events = [ev for ev in sec_events if str(ev.get("source_ip")) == primary_source_ip] if primary_source_ip else []
    score, unavailable = calculate_investigation_score(supported, len(results), relevant_inside, len(stored_events), len(primary_events), len(sec_events), contradicted)
    return results, {
        "score": score,
        "unavailable_features": unavailable,
        "supported_claims": supported,
        "contradicted_claims": contradicted,
        "total_claims": len(results),
        "relevant_inside_window": relevant_inside,
        "relevant_events": len(stored_events),
        "primary_source_events": len(primary_events),
        "all_relevant_security_events": len(sec_events),
        "score_disclaimer": "Measures evidence quality, not attack probability.",
    }


async def run_investigation(
    payload: InvestigationInput | Mapping[str, Any],
    *,
    config: AgentConfig | None = None,
    llm_callable: Any | None = None,
    session: Any | None = None,
    server_id: str | None = None,
) -> InvestigationOutput:
    cfg = config or load_agent_config()
    data = payload if isinstance(payload, InvestigationInput) else InvestigationInput.model_validate(payload)
    resolved_server_id = server_id or (
        (data.evidence_bundle.get("server") or {}).get("id")
        if isinstance(data.evidence_bundle.get("server"), dict)
        else None
    )
    report, model = await investigate(
        data.evidence_bundle,
        config=cfg,
        llm_callable=llm_callable,
        session=session,
        server_id=str(resolved_server_id) if resolved_server_id else None,
    )
    stored_events = data.stored_events or list(data.evidence_bundle.get("events") or [])
    known_ids = {str(ev.get("event_id")) for ev in stored_events if ev.get("event_id")}
    if known_ids:
        report["evidence_event_ids"] = [eid for eid in report.get("evidence_event_ids", []) if eid in known_ids]
    primary_ip = data.primary_source_ip or (data.evidence_bundle.get("finding", {}).get("source_ip") if isinstance(data.evidence_bundle.get("finding"), dict) else None)
    verifications, support_summary = verify_factual_claims(report.get("factual_claims") or [], stored_events, primary_source_ip=primary_ip, window_start_utc=data.window_start_utc, window_end_utc=data.window_end_utc)
    score = support_summary["score"]
    low_evidence = score is None or score < cfg.investigation_low_evidence_threshold
    report["evidence_support"] = support_summary
    report["low_evidence"] = low_evidence
    report["claim_verifications"] = [v.model_dump() for v in verifications]
    if low_evidence:
        report["evidence_sufficient_for_response"] = False
    return InvestigationOutput(report=report, model=model, evidence_support_score=score, low_evidence=low_evidence, unavailable_features=support_summary["unavailable_features"], claim_verifications=[v.model_dump() for v in verifications])


async def run(payload: InvestigationInput | Mapping[str, Any]) -> InvestigationOutput:
    return await run_investigation(payload)
