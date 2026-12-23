"""Agent configuration helper reading through the existing Settings mechanism.

All thresholds, weights, limits, and optional external integration URLs are
resolved dynamically from ``app.config.get_settings()`` and environment
variables so nothing is hardcoded inside agent functions and no edits to
database schemas or unrelated services are required.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from app.config import get_settings


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_csv(name: str, default: str = "") -> set[str]:
    raw = os.getenv(name, default)
    return {item.strip() for item in raw.split(",") if item.strip()}


def _env_opt_str(name: str) -> str | None:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return None
    return raw.strip()


@dataclass(frozen=True)
class AgentConfig:
    """Resolved runtime configuration for all five SentinelX agent stages."""

    # Detection thresholds & windows
    ssh_failure_threshold: int = 5
    ssh_window_seconds: int = 60
    ssh_spray_user_threshold: int = 5
    ssh_spray_window_seconds: int = 120
    ssh_pair_dedup_seconds: int = 3
    baseline_min_samples: int = 30
    baseline_scale: float = 12.5
    resource_z_threshold: float = 3.0
    resource_sustained_samples: int = 3
    heartbeat_silence_seconds: int = 60
    metric_gap_multiplier: float = 3.0
    expected_metric_interval_seconds: float = 15.0
    expected_heartbeat_interval_seconds: float = 10.0

    # Detection risk weights
    weight_velocity: float = 0.35
    weight_authentication: float = 0.25
    weight_privilege: float = 0.20
    weight_baseline: float = 0.10
    weight_asset_criticality: float = 0.10

    # Default criticality score mapping (test VM defaults to 40 when configured)
    lab_vm_criticality_score: float = 40.0

    # Agent timeouts (seconds)
    detection_timeout_seconds: float = 15.0
    groq_timeout_seconds: float = 45.0
    response_timeout_seconds: float = 10.0
    verification_timeout_seconds: float = 20.0

    # Investigation limits
    groq_model: str = "openai/gpt-oss-20b"
    groq_api_key: str = ""
    investigation_max_events: int = 15
    investigation_min_events: int = 10
    investigation_compact_events: int = 6
    investigation_raw_msg_max_chars: int = 240
    investigation_token_budget: int = 3500
    investigation_compact_token_budget: int = 1600
    investigation_max_tool_calls: int = 6
    investigation_tool_timeout_seconds: float = 5.0
    investigation_tool_max_bytes: int = 4096
    investigation_low_evidence_threshold: float = 50.0
    investigation_max_retries: int = 2
    investigation_backoff_seconds: float = 1.0

    # Response policy & utility parameters
    block_duration_seconds: int = 600
    max_block_duration_seconds: int = 3600
    protected_ips: set[str] = field(default_factory=lambda: {"192.168.118.1", "192.168.118.130"})
    lab_allowlist_ips: set[str] = field(default_factory=set)
    gateway_ips: set[str] = field(default_factory=lambda: {"192.168.118.2"})
    windows_host_ip: str = "192.168.118.1"
    response_block_reliability: float = 0.90
    response_alert_reliability: float = 0.95
    response_escalate_reliability: float = 0.85
    response_manual_reliability: float = 0.80
    response_block_risk_reduction: float = 80.0
    response_alert_risk_reduction: float = 10.0
    response_escalate_risk_reduction: float = 25.0
    response_manual_risk_reduction: float = 35.0
    response_block_disruption: float = 10.0
    response_alert_disruption: float = 1.0
    response_escalate_disruption: float = 2.0
    response_manual_disruption: float = 3.0
    response_block_collateral: float = 5.0
    response_alert_collateral: float = 0.0
    response_escalate_collateral: float = 0.0
    response_manual_collateral: float = 1.0
    response_block_cost: float = 5.0
    response_alert_cost: float = 1.0
    response_escalate_cost: float = 3.0
    response_manual_cost: float = 4.0
    response_minimum_utility: float = 0.0

    # Optional external telemetry integrations (inactive when unset)
    prometheus_url: str | None = None
    grafana_base_url: str | None = None

    # Integrity audit thresholds
    clock_skew_max_seconds: float = 120.0


def load_agent_config() -> AgentConfig:
    """Build an ``AgentConfig`` from existing ``Settings`` plus optional env vars."""
    settings = get_settings()
    protected = set(settings.protected_ip_set)
    protected.add(os.getenv("WINDOWS_HOST_IP", "192.168.118.1").strip())
    protected.update(_env_csv("VMWARE_GATEWAY_IPS", "192.168.118.2"))
    protected.update(_env_csv("PROTECTED_IPS"))

    return AgentConfig(
        ssh_failure_threshold=_env_int("SSH_FAILURE_THRESHOLD", settings.ssh_failure_threshold),
        ssh_window_seconds=_env_int("SSH_WINDOW_SECONDS", settings.ssh_window_seconds),
        ssh_spray_user_threshold=_env_int("SSH_SPRAY_USER_THRESHOLD", 5),
        ssh_spray_window_seconds=_env_int("SSH_SPRAY_WINDOW_SECONDS", 120),
        ssh_pair_dedup_seconds=_env_int("SSH_PAIR_DEDUP_SECONDS", 3),
        baseline_min_samples=settings.detection_baseline_min_samples,
        baseline_scale=settings.detection_baseline_scale,
        resource_z_threshold=_env_float("RESOURCE_Z_THRESHOLD", 3.0),
        resource_sustained_samples=_env_int("RESOURCE_SUSTAINED_SAMPLES", 3),
        heartbeat_silence_seconds=_env_int("HEARTBEAT_SILENCE_SECONDS", 60),
        metric_gap_multiplier=_env_float("METRIC_GAP_MULTIPLIER", 3.0),
        expected_metric_interval_seconds=_env_float("EXPECTED_METRIC_INTERVAL_SECONDS", 15.0),
        expected_heartbeat_interval_seconds=_env_float("EXPECTED_HEARTBEAT_INTERVAL_SECONDS", 10.0),
        weight_velocity=settings.detection_velocity_weight,
        weight_authentication=settings.detection_authentication_weight,
        weight_privilege=settings.detection_privilege_weight,
        weight_baseline=settings.detection_baseline_weight,
        weight_asset_criticality=settings.detection_asset_criticality_weight,
        lab_vm_criticality_score=_env_float("LAB_VM_CRITICALITY_SCORE", 40.0),
        detection_timeout_seconds=_env_float("DETECTION_TIMEOUT_SECONDS", 15.0),
        groq_timeout_seconds=max(5.0, float(settings.groq_timeout_seconds)),
        response_timeout_seconds=_env_float("RESPONSE_TIMEOUT_SECONDS", 10.0),
        verification_timeout_seconds=_env_float("VERIFICATION_TIMEOUT_SECONDS", 20.0),
        groq_model=settings.groq_model,
        groq_api_key=settings.groq_api_key,
        investigation_max_events=_env_int("INVESTIGATION_MAX_EVENTS", 15),
        investigation_min_events=_env_int("INVESTIGATION_MIN_EVENTS", 10),
        investigation_compact_events=_env_int("INVESTIGATION_COMPACT_EVENTS", 6),
        investigation_raw_msg_max_chars=_env_int("INVESTIGATION_RAW_MSG_MAX_CHARS", 240),
        investigation_token_budget=_env_int("INVESTIGATION_TOKEN_BUDGET", 3500),
        investigation_compact_token_budget=_env_int("INVESTIGATION_COMPACT_TOKEN_BUDGET", 1600),
        investigation_max_tool_calls=min(6, _env_int("INVESTIGATION_MAX_TOOL_CALLS", 6)),
        investigation_tool_timeout_seconds=_env_float("INVESTIGATION_TOOL_TIMEOUT_SECONDS", 5.0),
        investigation_tool_max_bytes=_env_int("INVESTIGATION_TOOL_MAX_BYTES", 4096),
        investigation_low_evidence_threshold=settings.investigation_low_evidence_threshold,
        investigation_max_retries=_env_int("INVESTIGATION_MAX_RETRIES", 2),
        investigation_backoff_seconds=_env_float("INVESTIGATION_BACKOFF_SECONDS", 1.0),
        block_duration_seconds=min(settings.block_duration_seconds, settings.max_block_duration_seconds),
        max_block_duration_seconds=settings.max_block_duration_seconds,
        protected_ips=protected,
        lab_allowlist_ips=_env_csv("LAB_ALLOWLIST_IPS"),
        gateway_ips=_env_csv("VMWARE_GATEWAY_IPS", "192.168.118.2"),
        windows_host_ip=os.getenv("WINDOWS_HOST_IP", "192.168.118.1").strip(),
        response_block_reliability=settings.response_block_reliability,
        response_alert_reliability=settings.response_alert_reliability,
        response_block_risk_reduction=settings.response_block_risk_reduction,
        response_alert_risk_reduction=settings.response_alert_risk_reduction,
        response_block_disruption=settings.response_block_disruption,
        response_alert_disruption=settings.response_alert_disruption,
        response_block_collateral=settings.response_block_collateral,
        response_alert_collateral=settings.response_alert_collateral,
        response_block_cost=settings.response_block_cost,
        response_alert_cost=settings.response_alert_cost,
        response_minimum_utility=settings.response_minimum_utility,
        prometheus_url=_env_opt_str("PROMETHEUS_URL"),
        grafana_base_url=_env_opt_str("GRAFANA_BASE_URL"),
        clock_skew_max_seconds=_env_float("CLOCK_SKEW_MAX_SECONDS", 120.0),
    )

