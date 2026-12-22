from app.agents.detection_agent import (
    authentication_failure_ratio,
    calculate_detection_score,
    velocity_score,
)
from app.agents.investigation_agent import calculate_investigation_score
from app.agents.response_agent import action_utility
from app.agents.verification_agent import (
    calculate_verification_score,
    verification_status,
)


def test_detection_worked_example():
    assert velocity_score(7) == 100.0
    assert authentication_failure_ratio(7, 0) == 100.0
    score, unavailable = calculate_detection_score({
        "velocity": 100.0,
        "authentication": 100.0,
        "privilege": 0.0,
        "baseline": 76.2,
        "asset_criticality": 40.0,
    })
    assert score == 71.62
    assert unavailable == []


def test_investigation_worked_example():
    score, unavailable = calculate_investigation_score(
        supported_claims=8,
        total_claims=10,
        relevant_inside_window=7,
        relevant_events=7,
        primary_source_events=7,
        all_primary_source_relevant_events=7,
        contradictory_claims=0,
    )
    assert score == 93.0
    assert unavailable == []


def test_response_worked_example():
    block = action_utility(
        probability=0.90,
        risk_reduction=80.0,
        disruption=10.0,
        collateral=5.0,
        cost=5.0,
    )
    alert = action_utility(
        probability=0.95,
        risk_reduction=10.0,
        disruption=1.0,
        collateral=0.0,
        cost=1.0,
    )
    assert block == 63.5
    assert alert == 8.8


def test_verification_worked_examples():
    all_passed = {
        "c1_rule_exists": True,
        "c2_rule_correct": True,
        "c3_ufw_active": True,
        "c4_traffic_test": True,
    }
    traffic_missing = dict(all_passed)
    traffic_missing["c4_traffic_test"] = None
    rule_missing = dict(all_passed)
    rule_missing["c1_rule_exists"] = False

    assert calculate_verification_score(all_passed) == 100.0
    assert verification_status(all_passed) == "VERIFIED_EFFECTIVE"
    assert calculate_verification_score(traffic_missing) == 75.0
    assert verification_status(traffic_missing) == "UNKNOWN_OR_INCOMPLETE"
    assert verification_status(rule_missing) == "FAILED"
