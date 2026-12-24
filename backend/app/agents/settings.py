"""Agent configuration helper reading through the existing Settings mechanism.

All thresholds, weights, limits, and optional external integration URLs are
resolved dynamically from ``app.config.get_settings()`` and environment
variables so nothing is hardcoded inside agent functions and no edits to
database schemas or unrelated services are required.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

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


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def discover_protected_ips(extra: set[str] | None = None) -> set[str]:
    """Compute protected addresses at runtime so the management path is never cut.

    Includes loopback, this host's own interface addresses, the default gateway,
    and Docker bridge gateway (when discoverable). Safe on Linux and Windows.
    """
    protected: set[str] = {"127.0.0.1", "::1"}

    # Hostname addresses
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            addr = info[4][0].split("%", 1)[0]
            if _is_valid_ip(addr):
                protected.add(addr)
    except OSError:
        pass

    # Primary outbound interface address (no packet is sent over UDP connect)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 80))
            addr = sock.getsockname()[0]
            if _is_valid_ip(addr):
                protected.add(addr)
    except OSError:
        pass

    # Linux /proc/net/route default gateway (destination 00000000)
    route_path = Path("/proc/net/route")
    if route_path.exists():
        try:
            for line in route_path.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 3 and parts[1] == "00000000":
                    gw_hex = parts[2]
                    if len(gw_hex) == 8:
                        octets = [str(int(gw_hex[i : i + 2], 16)) for i in (6, 4, 2, 0)]
                        gw_ip = ".".join(octets)
                        if _is_valid_ip(gw_ip) and gw_ip != "0.0.0.0":
                            protected.add(gw_ip)
        except OSError:
            pass

    # Optional Linux ip route / docker0 bridge discovery (non-fatal if absent)
    if os.name == "posix":
        for cmd in (
            ["ip", "-o", "addr", "show"],
            ["ip", "route", "show", "default"],
            ["ip", "-o", "-4", "addr", "show", "dev", "docker0"],
        ):
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=2, check=False)
                if proc.returncode != 0:
                    continue
                for token in proc.stdout.split():
                    candidate = token.split("/", 1)[0].split("%", 1)[0]
                    if _is_valid_ip(candidate) and candidate != "0.0.0.0":
                        protected.add(candidate)
            except (OSError, subprocess.SubprocessError):
                continue

    if extra:
        for item in extra:
            if _is_valid_ip(item):
                protected.add(item)
    return protected


@dataclass(frozen=True)
class AgentConfig:
    """Resolved runtime configuration for all five SentinelX agent stages."""

    # Real-time loop controls
    loop_tick_seconds: float = 1.0
    loop_summary_persist_seconds: float = 300.0
    watch_auto_investigate: bool = False
    investigation_cooldown_seconds: int = 300
    investigation_hourly_budget: int = 20
    ai_per_minute_budget: int = 10
    ai_queue_concurrency: int = 2
    investigation_reinvestigate_event_delta: int = 5
    recurrence_watch_seconds: int = 120
    approval_expiry_seconds: int = 1800
    checkpoint_db_path: str = "data/sentinelx_checkpoints.db"
    script_read_only_allowlist: frozenset[str] = field(default_factory=lambda: frozenset({
        "ss", "ip", "ps", "last", "lastb", "who", "w", "id", "getent",
        "journalctl", "grep", "awk", "sort", "uniq", "head", "tail", "wc",
        "cut", "date", "ufw", "iptables", "fail2ban-client", "systemctl",
        "ls", "stat", "cat", "lsof", "find", "uname", "uptime", "free", "df",
    }))

    # Detection thresholds & windows
    ssh_failure_threshold: int = 5
    ssh_window_seconds: int = 60
    ssh_spray_user_threshold: int = 5
    ssh_spray_window_seconds: int = 120
    ssh_pair_dedup_seconds: int = 3
    syn_scan_port_threshold: int = 15
    syn_scan_window_seconds: int = 30
    beaconing_min_flows: int = 8
    beaconing_max_cv: float = 0.15
    dns_entropy_threshold: float = 3.5
    dns_min_label_length: int = 12
    dns_nxdomain_min_queries: int = 20
    dns_nxdomain_window_seconds: int = 60
    dns_nxdomain_ratio_threshold: float = 0.5
    process_high_cpu_threshold: float = 80.0
    process_high_cpu_duration_seconds: float = 60.0
    baseline_min_samples: int = 30
    baseline_scale: float = 12.5
    resource_z_threshold: float = 3.0
    resource_sustained_samples: int = 3
    heartbeat_silence_seconds: int = 60
    monitor_lane_stall_seconds: int = 60
    metric_gap_multiplier: float = 3.0
    expected_metric_interval_seconds: float = 15.0
    expected_heartbeat_interval_seconds: float = 10.0

    # Detection risk weights
    weight_velocity: float = 0.35
    weight_authentication: float = 0.25
    weight_privilege: float = 0.20
    weight_baseline: float = 0.10
    weight_asset_criticality: float = 0.10

    # Default criticality score mapping (test/lab host defaults to 40 when configured)
    lab_vm_criticality_score: float = 40.0

    # Agent timeouts (seconds)
    detection_timeout_seconds: float = 15.0
    groq_timeout_seconds: float = 45.0
    response_groq_timeout_seconds: float = 30.0
    response_groq_max_retries: int = 2
    response_max_retry_wait_seconds: float = 15.0
    response_max_tokens: int = 2500
    response_timeout_seconds: float = 165.0
    verification_timeout_seconds: float = 20.0

    def response_retry_budget_seconds(self) -> float:
        """Total worst-case seconds for Response Groq calls (attempts + backoff + repair)."""
        attempts = max(1, int(self.response_groq_max_retries) + 1)
        # Allow up to `attempts` LLM calls + retry sleeps + 1 repair/length retry call
        return (
            float(self.response_groq_timeout_seconds) * (attempts + 1)
            + float(self.response_max_retry_wait_seconds) * max(1, attempts - 1)
            + 10.0
        )

    # Investigation / Response LLM limits (supports Gemini primary + Groq fallback)
    llm_provider: str = ""
    gemini_api_key: str = ""
    gemini_model: str = "gemini-3.5-flash-lite"
    groq_model: str = "openai/gpt-oss-20b"
    groq_api_key: str = ""
    investigation_enable_tool_calling: bool = True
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

    # Response policy & utility parameters (runtime-discovered; no hardcoded VMware IPs)
    block_duration_seconds: int = 600
    max_block_duration_seconds: int = 3600
    protected_ips: set[str] = field(default_factory=lambda: {"127.0.0.1", "::1"})
    lab_allowlist_ips: set[str] = field(default_factory=set)
    gateway_ips: set[str] = field(default_factory=set)
    windows_host_ip: str = ""
    known_external_allowlist: set[str] = field(default_factory=set)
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

    # Optional controlled C4 verification probe configuration
    lab_probe_container: str | None = None
    lab_probe_target_ip: str | None = None
    lab_probe_port: int = 22

    # Optional external telemetry integrations (inactive when unset)
    prometheus_url: str | None = None
    grafana_base_url: str | None = None

    # Integrity audit thresholds
    clock_skew_max_seconds: float = 120.0


def load_agent_config() -> AgentConfig:
    """Build an ``AgentConfig`` from existing ``Settings`` plus runtime discovery."""
    settings = get_settings()
    configured_host_ip = _env_opt_str("WINDOWS_HOST_IP") or ""
    configured_gateways = _env_csv("VMWARE_GATEWAY_IPS") | _env_csv("GATEWAY_IPS")
    configured_protected = _env_csv("PROTECTED_IPS")
    # Preserve any explicitly configured non-empty values from Settings without inventing 192.168.118.x
    if configured_protected:
        configured_protected.update(settings.protected_ip_set)
    elif os.getenv("PROTECTED_IPS") is None and settings.protected_ip_set:
        configured_protected.update(settings.protected_ip_set)

    extra_protected = set(configured_protected) | set(configured_gateways)
    if configured_host_ip:
        extra_protected.add(configured_host_ip)
    protected = discover_protected_ips(extra=extra_protected)

    resp_groq_timeout = max(5.0, _env_float("RESPONSE_GROQ_TIMEOUT_SECONDS", min(30.0, max(5.0, float(settings.groq_timeout_seconds)))))
    resp_groq_retries = max(0, min(4, _env_int("RESPONSE_GROQ_MAX_RETRIES", 2)))
    resp_max_retry_wait = max(1.0, min(30.0, _env_float("RESPONSE_MAX_RETRY_WAIT_SECONDS", 15.0)))
    resp_max_tokens = max(800, min(4096, _env_int("RESPONSE_MAX_TOKENS", 2500)))
    # Node timeout MUST exceed the full Groq retry budget so fallback runs instead of TimeoutError
    min_resp_node_timeout = (
        resp_groq_timeout * (resp_groq_retries + 2)
        + resp_max_retry_wait * max(1, resp_groq_retries)
        + 15.0
    )
    resp_node_timeout = max(min_resp_node_timeout, _env_float("RESPONSE_TIMEOUT_SECONDS", min_resp_node_timeout))

    return AgentConfig(
        loop_tick_seconds=max(1.0, _env_float("LOOP_TICK_SECONDS", 1.0)),
        loop_summary_persist_seconds=max(30.0, _env_float("LOOP_SUMMARY_PERSIST_SECONDS", 300.0)),
        watch_auto_investigate=_env_bool("WATCH_AUTO_INVESTIGATE", False),
        investigation_cooldown_seconds=max(0, _env_int("INVESTIGATION_COOLDOWN_SECONDS", 300)),
        investigation_hourly_budget=max(1, _env_int("INVESTIGATION_HOURLY_BUDGET", 20)),
        ai_per_minute_budget=max(1, _env_int("AI_PER_MINUTE_BUDGET", 10)),
        ai_queue_concurrency=max(1, _env_int("AI_QUEUE_CONCURRENCY", 2)),
        investigation_reinvestigate_event_delta=max(1, _env_int("INVESTIGATION_REINVESTIGATE_EVENT_DELTA", 5)),
        recurrence_watch_seconds=max(10, _env_int("RECURRENCE_WATCH_SECONDS", 120)),
        approval_expiry_seconds=max(60, _env_int("APPROVAL_EXPIRY_SECONDS", 1800)),
        checkpoint_db_path=os.getenv("SENTINELX_CHECKPOINT_DB", "data/sentinelx_checkpoints.db"),
        script_read_only_allowlist=frozenset(_env_csv("SCRIPT_READ_ONLY_ALLOWLIST")) if _env_csv("SCRIPT_READ_ONLY_ALLOWLIST") else frozenset({
            "ss", "ip", "ps", "last", "lastb", "who", "w", "id", "getent",
            "journalctl", "grep", "awk", "sort", "uniq", "head", "tail", "wc",
            "cut", "date", "ufw", "iptables", "fail2ban-client", "systemctl",
            "ls", "stat", "cat", "lsof", "find", "uname", "uptime", "free", "df",
        }),
        ssh_failure_threshold=_env_int("SSH_FAILURE_THRESHOLD", settings.ssh_failure_threshold),
        ssh_window_seconds=_env_int("SSH_WINDOW_SECONDS", settings.ssh_window_seconds),
        ssh_spray_user_threshold=_env_int("SSH_SPRAY_USER_THRESHOLD", 5),
        ssh_spray_window_seconds=_env_int("SSH_SPRAY_WINDOW_SECONDS", 120),
        ssh_pair_dedup_seconds=_env_int("SSH_PAIR_DEDUP_SECONDS", 3),
        syn_scan_port_threshold=_env_int("SYN_SCAN_PORT_THRESHOLD", 15),
        syn_scan_window_seconds=_env_int("SYN_SCAN_WINDOW_SECONDS", 30),
        beaconing_min_flows=_env_int("BEACONING_MIN_FLOWS", 8),
        beaconing_max_cv=_env_float("BEACONING_MAX_CV", 0.15),
        dns_entropy_threshold=_env_float("DNS_ENTROPY_THRESHOLD", 3.5),
        dns_min_label_length=_env_int("DNS_MIN_LABEL_LENGTH", 12),
        dns_nxdomain_min_queries=_env_int("DNS_NXDOMAIN_MIN_QUERIES", 20),
        dns_nxdomain_window_seconds=_env_int("DNS_NXDOMAIN_WINDOW_SECONDS", 60),
        dns_nxdomain_ratio_threshold=_env_float("DNS_NXDOMAIN_RATIO_THRESHOLD", 0.5),
        process_high_cpu_threshold=_env_float("PROCESS_HIGH_CPU_THRESHOLD", 80.0),
        process_high_cpu_duration_seconds=_env_float("PROCESS_HIGH_CPU_DURATION_SECONDS", 60.0),
        baseline_min_samples=settings.detection_baseline_min_samples,
        baseline_scale=settings.detection_baseline_scale,
        resource_z_threshold=_env_float("RESOURCE_Z_THRESHOLD", 3.0),
        resource_sustained_samples=_env_int("RESOURCE_SUSTAINED_SAMPLES", 3),
        heartbeat_silence_seconds=_env_int("HEARTBEAT_SILENCE_SECONDS", 60),
        monitor_lane_stall_seconds=_env_int("MONITOR_LANE_STALL_SECONDS", 60),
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
        response_groq_timeout_seconds=resp_groq_timeout,
        response_groq_max_retries=resp_groq_retries,
        response_max_retry_wait_seconds=resp_max_retry_wait,
        response_max_tokens=resp_max_tokens,
        response_timeout_seconds=resp_node_timeout,
        verification_timeout_seconds=_env_float("VERIFICATION_TIMEOUT_SECONDS", 20.0),
        llm_provider=settings.llm_provider,
        gemini_api_key=settings.gemini_api_key,
        gemini_model=settings.gemini_model,
        groq_model=settings.groq_model,
        groq_api_key=settings.groq_api_key,
        investigation_enable_tool_calling=_env_bool("INVESTIGATION_ENABLE_TOOL_CALLING", True),
        investigation_max_events=_env_int("INVESTIGATION_MAX_EVENTS", 15),
        investigation_min_events=_env_int("INVESTIGATION_MIN_EVENTS", 10),
        investigation_compact_events=_env_int("INVESTIGATION_COMPACT_EVENTS", 6),
        investigation_raw_msg_max_chars=_env_int("INVESTIGATION_RAW_MSG_MAX_CHARS", 240),
        investigation_token_budget=_env_int("INVESTIGATION_TOKEN_BUDGET", 3500),
        investigation_compact_token_budget=_env_int("INVESTIGATION_COMPACT_TOKEN_BUDGET", 1600),
        investigation_max_tool_calls=min(6, max(0, _env_int("INVESTIGATION_MAX_TOOL_CALLS", 6))),
        investigation_tool_timeout_seconds=_env_float("INVESTIGATION_TOOL_TIMEOUT_SECONDS", 5.0),
        investigation_tool_max_bytes=_env_int("INVESTIGATION_TOOL_MAX_BYTES", 4096),
        investigation_low_evidence_threshold=settings.investigation_low_evidence_threshold,
        investigation_max_retries=_env_int("INVESTIGATION_MAX_RETRIES", 2),
        investigation_backoff_seconds=_env_float("INVESTIGATION_BACKOFF_SECONDS", 1.0),
        block_duration_seconds=min(settings.block_duration_seconds, settings.max_block_duration_seconds),
        max_block_duration_seconds=settings.max_block_duration_seconds,
        protected_ips=protected,
        lab_allowlist_ips=_env_csv("LAB_ALLOWLIST_IPS"),
        gateway_ips=configured_gateways,
        windows_host_ip=configured_host_ip,
        known_external_allowlist=_env_csv("KNOWN_EXTERNAL_ALLOWLIST"),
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
        lab_probe_container=_env_opt_str("LAB_PROBE_CONTAINER"),
        lab_probe_target_ip=_env_opt_str("LAB_PROBE_TARGET_IP"),
        lab_probe_port=_env_int("LAB_PROBE_PORT", 22),
        prometheus_url=_env_opt_str("PROMETHEUS_URL"),
        grafana_base_url=_env_opt_str("GRAFANA_BASE_URL"),
        clock_skew_max_seconds=_env_float("CLOCK_SKEW_MAX_SECONDS", 120.0),
    )

