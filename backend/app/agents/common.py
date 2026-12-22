from typing import Iterable, Mapping, Sequence


def percentage(numerator: float, denominator: float) -> float | None:
    if denominator == 0:
        return None
    return (float(numerator) / float(denominator)) * 100.0


def weighted_average(
    scores: Mapping[str, float | None],
    weights: Mapping[str, float],
) -> tuple[float | None, list[str]]:
    available: list[tuple[float, float]] = []
    unavailable: list[str] = []
    for name, weight in weights.items():
        score = scores.get(name)
        if score is None:
            unavailable.append(name)
            continue
        available.append((float(score), float(weight)))
    remaining_weight = sum(weight for _, weight in available)
    if remaining_weight == 0:
        return None, unavailable
    value = sum(score * weight for score, weight in available) / remaining_weight
    return round(value, 2), unavailable


def clamp(value: float, minimum: float = 0.0, maximum: float = 100.0) -> float:
    return max(minimum, min(maximum, float(value)))


def weighted_risk_score(factors: Mapping[str, float], weights: Mapping[str, float]) -> float:
    total = sum(clamp(float(factors.get(name, 0))) * float(weight) for name, weight in weights.items())
    return round(total, 2)


def severity_from_score(score: float) -> str:
    score = clamp(score)
    if score >= 85:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 50:
        return "medium"
    if score >= 25:
        return "low"
    return "informational"


def response_utility(risk: float, confidence: float, action_cost: float = 0.0) -> float:
    return round(clamp(risk) * 0.70 + clamp(confidence) * 0.30 - clamp(action_cost), 2)


def verification_score(passed: int, total: int) -> float:
    if total < 0:
        raise ValueError("total must be non-negative")
    if passed < 0 or passed > total:
        raise ValueError("passed must be between zero and total")
    if total == 0:
        return 0.0
    return round(clamp(passed * 100.0 / total), 2)


# Compatibility aliases for orchestration and direct formula tests.
calculate_risk_score = weighted_risk_score
calculate_response_utility = response_utility
calculate_verification_score = verification_score
