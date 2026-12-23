"""Agent 2: Deterministic Detection Engine (The Lookout).

No LLM calls. Evaluates every active rule in ``ATTACK_REGISTRY`` against real
stored telemetry for a single server and window, deduplicates paired SSH
invalid-user + failed-password lines, computes weighted risk indicator
``R = 0.35V + 0.25F + 0.20P + 0.10B + 0.10C``, and produces honest per-category
states. Preserves all existing exports and contract keys.
"""

from __future__ import annotations

import math
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field

from app.agents.common import (
    severity_from_score,
    weighted_average,
    weighted_risk_score,
)
from app.agents.registry import (
    ATTACK_REGISTRY,
    REGISTRY_BY_ID,
    build_category_states,
    get_rule,
)
from app.agents.scoring import (
    auth_failure_ratio,
    baseline_anomaly_score,
    compute_median_mad,
    privilege_score_from_level,
    robust_z_score as _robust_z_score,
    velocity_score as _velocity_score,
)
from app.agents.settings import AgentConfig, load_agent_config
from app.config import get_settings


class DetectionInput(BaseModel):
    model_config = ConfigDict(extra="allow")
    factors: dict[str, float | None] = Field(default_factory=dict)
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
    findings: list[dict[str, Any]] = Field(default_factory=list)
    category_states: list[dict[str, Any]] = Field(default_factory=list)
    no_threat_reason: str | None = None


def velocity_score(failed_attempts: int, threshold: int = 5) -> float:
    return _velocity_score(failed_attempts, threshold)


def authentication_failure_ratio(failed: int, successful: int) -> float | None:
    return auth_failure_ratio(failed, successful)


def robust_z_score(value: float, median: float, mad: float) -> float | None:
    return _robust_z_score(value, median, mad)


def behavioural_score(value: float, median: float, mad: float, history_count: int) -> float | None:
    settings = get_settings()
    return baseline_anomaly_score(value, median, mad, history_count, settings.detection_baseline_min_samples, settings.detection_baseline_scale)


def criticality_score(criticality: str) -> float:
    return {"low": 20.0, "medium": 50.0, "high": 75.0, "critical": 100.0}.get(str(criticality or "medium").lower(), 50.0)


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


def _parse_ts(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).replace(tzinfo=None) if value.tzinfo else value
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt
    except ValueError:
        return None


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = defaultdict(int)
    for ch in text:
        counts[ch] += 1
    length = float(len(text))
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def deduplicate_ssh_failures(events: Sequence[Mapping[str, Any]], pair_window_seconds: int = 3) -> list[dict[str, Any]]:
    candidates = [dict(ev) for ev in events if str(ev.get("type") or "").lower() in {"ssh_auth_failure", "ssh_invalid_user"}]
    candidates.sort(key=lambda e: _parse_ts(e.get("timestamp_dt") or e.get("timestamp")) or datetime.min)
    deduped: list[dict[str, Any]] = []
    for ev in candidates:
        ts = _parse_ts(ev.get("timestamp_dt") or ev.get("timestamp"))
        ip = str(ev.get("source_ip") or "")
        user = str(ev.get("username") or "")
        fields = ev.get("fields") if isinstance(ev.get("fields"), dict) else {}
        port = fields.get("source_port")
        ev_type = str(ev.get("type") or "").lower()
        paired = False
        for existing in reversed(deduped):
            ex_ts = _parse_ts(existing.get("timestamp_dt") or existing.get("timestamp"))
            ex_fields = existing.get("fields") if isinstance(existing.get("fields"), dict) else {}
            ex_port = ex_fields.get("source_port")
            same_session_port = port is not None and ex_port is not None and str(port) == str(ex_port)
            allowed_gap = max(pair_window_seconds, 15) if same_session_port else pair_window_seconds
            if ts and ex_ts and (ts - ex_ts).total_seconds() > max(pair_window_seconds, 15):
                break
            if (
                ip
                and str(existing.get("source_ip") or "") == ip
                and str(existing.get("username") or "") == user
                and str(existing.get("type") or "").lower() != ev_type
                and (port is None or ex_port in (None, port))
                and (ts is None or ex_ts is None or (ts - ex_ts).total_seconds() <= allowed_gap)
            ):
                ids = list(existing.get("_paired_event_ids") or [str(existing.get("event_id"))])
                ids.append(str(ev.get("event_id")))
                existing["_paired_event_ids"] = ids
                if ev_type == "ssh_auth_failure":
                    existing["event_id"] = ev.get("event_id")
                    existing["type"] = ev.get("type")
                paired = True
                break
        if not paired:
            item = dict(ev)
            item["_paired_event_ids"] = [str(ev.get("event_id"))]
            deduped.append(item)
    return deduped


def _flatten_evidence_ids(attempts: Sequence[Mapping[str, Any]]) -> list[str]:
    ids: list[str] = []
    seen: set[str] = set()
    for a in attempts:
        for eid in (a.get("_paired_event_ids") or [str(a.get("event_id"))]):
            if eid and eid not in seen:
                seen.add(eid)
                ids.append(eid)
    return ids


def _make_finding(
    *,
    rule_id: str,
    factors: dict[str, float | None],
    evidence_event_ids: list[str],
    source_ip: str | None,
    username: str | None,
    explanation: str,
    missing_information: str = "",
    confidence: float = 80.0,
    min_severity: str | None = None,
    min_score: float = 0.0,
) -> dict[str, Any]:
    rule = get_rule(rule_id)
    score, unavailable = calculate_detection_score(factors)
    risk = max(min_score, score if score is not None else 0.0)
    severity = severity_from_score(risk)
    order = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    if min_severity and order.get(severity, 0) < order.get(min_severity, 0):
        severity = min_severity
    return {
        "rule_id": rule_id,
        "category": rule.category if rule else "unknown",
        "mitre_technique": list(rule.mitre_technique) if rule else [],
        "severity": severity,
        "risk_score": round(risk, 2),
        "confidence": round(confidence, 1),
        "detection_factors": {k: (round(v, 2) if isinstance(v, (int, float)) else None) for k, v in factors.items()},
        "unavailable_features": unavailable,
        "evidence_event_ids": evidence_event_ids,
        "source_ip": source_ip,
        "username": username,
        "explanation": explanation,
        "false_positive_considerations": rule.false_positive_notes if rule else "",
        "missing_information": missing_information,
        "remediation_playbook_id": rule.remediation_playbook_id if rule else None,
        "score_disclaimer": "Weighted risk indicator, not probability of attack.",
    }


def _compute_baseline_feature(metrics: Sequence[Mapping[str, Any]], baseline_metrics: Sequence[Mapping[str, Any]], cfg: AgentConfig) -> tuple[float | None, dict[str, Any]]:
    if not metrics or len(baseline_metrics) < cfg.baseline_min_samples:
        return None, {"reason": f"Fewer than {cfg.baseline_min_samples} baseline samples"}
    best_b: float | None = None
    best_meta: dict[str, Any] = {}
    for field in ("cpu", "memory", "download_bytes_per_second"):
        hist = [float(m[field]) for m in baseline_metrics if isinstance(m.get(field), (int, float))]
        curr = [float(m[field]) for m in metrics if isinstance(m.get(field), (int, float))]
        if len(hist) < cfg.baseline_min_samples or not curr:
            continue
        mm = compute_median_mad(hist)
        if mm is None or mm[1] == 0:
            continue
        med, mad = mm
        recent = curr[-cfg.resource_sustained_samples:]
        valid_z = [z for z in (robust_z_score(v, med, mad) for v in recent) if z is not None]
        if not valid_z:
            continue
        peak = max(recent)
        b_score = baseline_anomaly_score(peak, med, mad, len(hist), cfg.baseline_min_samples, cfg.baseline_scale)
        sustained = len(valid_z) >= cfg.resource_sustained_samples and all(z >= cfg.resource_z_threshold for z in valid_z)
        if b_score is not None and (best_b is None or b_score > best_b):
            best_b = b_score
            best_meta = {"metric": field, "median": round(med, 2), "mad": round(mad, 2), "peak_value": round(peak, 2), "sustained_anomaly": sustained}
    return best_b, best_meta


def _extract_audit_path(ev: Mapping[str, Any]) -> str:
    fields = ev.get("fields") if isinstance(ev.get("fields"), dict) else {}
    inner = fields.get("fields") if isinstance(fields.get("fields"), dict) else {}
    for candidate in (fields.get("name"), fields.get("exe"), inner.get("name"), inner.get("exe")):
        if isinstance(candidate, str) and candidate:
            return candidate
    return ""


def _extract_audit_key(ev: Mapping[str, Any]) -> str:
    fields = ev.get("fields") if isinstance(ev.get("fields"), dict) else {}
    key = str(fields.get("key") or "")
    if key and key != "(null)":
        return key
    ev_type = str(ev.get("type") or "")
    return ev_type[len("audit_"):] if ev_type.startswith("audit_sentinelx_") else ""


def detect_window_findings(
    *,
    events: Sequence[Mapping[str, Any]],
    metrics: Sequence[Mapping[str, Any]] = (),
    baseline_metrics: Sequence[Mapping[str, Any]] = (),
    server: Mapping[str, Any] | None = None,
    heartbeat_silence_detected: bool = False,
    seq_gaps: Sequence[Mapping[str, Any]] = (),
    config: AgentConfig | None = None,
) -> DetectionOutput:
    cfg = config or load_agent_config()
    srv = dict(server or {})
    server_crit = str(srv.get("criticality") or "medium")
    c_score = cfg.lab_vm_criticality_score if server_crit.lower() == "lab" else criticality_score(server_crit)

    present_types = {str(ev.get("type") or "").lower() for ev in events if ev.get("type")}
    if metrics:
        present_types.add("server_metrics")
    if not heartbeat_silence_detected and srv.get("last_heartbeat"):
        present_types.add("heartbeat")

    baseline_b, baseline_meta = _compute_baseline_feature(metrics, baseline_metrics, cfg)
    findings: list[dict[str, Any]] = []
    matched_rules: set[str] = set()
    suspicious_rules: set[str] = set()

    # SSH rules
    dedup_failures = deduplicate_ssh_failures(events, pair_window_seconds=cfg.ssh_pair_dedup_seconds)
    successes = [ev for ev in events if str(ev.get("type") or "").lower() == "ssh_auth_success"]
    failures_by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in dedup_failures:
        ip = str(f.get("source_ip") or "").strip()
        if ip:
            failures_by_ip[ip].append(f)
    successes_by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for s in successes:
        ip = str(s.get("source_ip") or "").strip()
        if ip:
            successes_by_ip[ip].append(s)

    for ip, ip_failures in failures_by_ip.items():
        ip_failures.sort(key=lambda e: _parse_ts(e.get("timestamp_dt") or e.get("timestamp")) or datetime.min)
        burst: list[dict[str, Any]] = []
        for idx, ev in enumerate(ip_failures):
            ts = _parse_ts(ev.get("timestamp_dt") or ev.get("timestamp"))
            if ts is None:
                continue
            grp = [o for o in ip_failures[: idx + 1] if (_parse_ts(o.get("timestamp_dt") or o.get("timestamp")) or datetime.min) >= ts - timedelta(seconds=cfg.ssh_window_seconds)]
            if len(grp) > len(burst):
                burst = grp
        if len(burst) >= cfg.ssh_failure_threshold:
            users = sorted({str(e.get("username")) for e in burst if e.get("username")})
            matched_rules.add("R-AUTH-001")
            findings.append(_make_finding(
                rule_id="R-AUTH-001",
                factors={"velocity": velocity_score(len(burst), cfg.ssh_failure_threshold), "authentication": auth_failure_ratio(len(burst), len(successes_by_ip.get(ip, []))), "privilege": 0.0, "baseline": baseline_b, "asset_criticality": c_score},
                evidence_event_ids=_flatten_evidence_ids(burst),
                source_ip=ip,
                username=users[0] if users else None,
                explanation=f"{len(burst)} deduplicated failed SSH login attempts from {ip} within {cfg.ssh_window_seconds}s (threshold: {cfg.ssh_failure_threshold}).",
                missing_information="No ssh_auth_success events observed in window." if "ssh_auth_success" not in present_types else "",
                confidence=90.0,
            ))
        elif len(burst) >= 1:
            suspicious_rules.add("R-AUTH-001")

        spray_burst: list[dict[str, Any]] = []
        spray_users: set[str] = set()
        for idx, ev in enumerate(ip_failures):
            ts = _parse_ts(ev.get("timestamp_dt") or ev.get("timestamp"))
            if ts is None:
                continue
            grp = [o for o in ip_failures[: idx + 1] if (_parse_ts(o.get("timestamp_dt") or o.get("timestamp")) or datetime.min) >= ts - timedelta(seconds=cfg.ssh_spray_window_seconds)]
            distinct = {str(o.get("username")) for o in grp if o.get("username")}
            if len(distinct) > len(spray_users):
                spray_users, spray_burst = distinct, grp
        if len(spray_users) >= cfg.ssh_spray_user_threshold:
            matched_rules.add("R-AUTH-002")
            findings.append(_make_finding(
                rule_id="R-AUTH-002",
                factors={"velocity": velocity_score(len(spray_users), cfg.ssh_spray_user_threshold), "authentication": auth_failure_ratio(len(spray_burst), len(successes_by_ip.get(ip, []))), "privilege": 0.0, "baseline": baseline_b, "asset_criticality": c_score},
                evidence_event_ids=_flatten_evidence_ids(spray_burst),
                source_ip=ip,
                username=sorted(spray_users)[0],
                explanation=f"{len(spray_users)} distinct usernames targeted via SSH from {ip} within {cfg.ssh_spray_window_seconds}s (threshold: {cfg.ssh_spray_user_threshold}).",
                confidence=85.0,
            ))

        for succ in successes_by_ip.get(ip, []):
            succ_ts = _parse_ts(succ.get("timestamp_dt") or succ.get("timestamp"))
            if succ_ts is None:
                continue
            prior = [f for f in ip_failures if (fts := _parse_ts(f.get("timestamp_dt") or f.get("timestamp"))) is not None and succ_ts - timedelta(seconds=cfg.ssh_spray_window_seconds) <= fts <= succ_ts]
            if len(prior) >= cfg.ssh_failure_threshold:
                matched_rules.add("R-AUTH-003")
                findings.append(_make_finding(
                    rule_id="R-AUTH-003",
                    factors={"velocity": velocity_score(len(prior), cfg.ssh_failure_threshold), "authentication": auth_failure_ratio(len(prior), 1), "privilege": privilege_score_from_level("unexpected_sudo"), "baseline": baseline_b, "asset_criticality": c_score},
                    evidence_event_ids=_flatten_evidence_ids(prior) + [str(succ.get("event_id"))],
                    source_ip=ip,
                    username=str(succ.get("username") or "") or None,
                    explanation=f"Successful SSH login from {ip} for user '{succ.get('username') or 'unknown'}' after {len(prior)} prior failed attempts.",
                    confidence=95.0,
                    min_severity="high",
                    min_score=70.0,
                ))

    # R-CFG-001
    watched_keys = {"sentinelx_identity", "sentinelx_sudoers", "sentinelx_ssh_config"}
    watched_paths = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d")
    cfg_events = []
    for ev in events:
        if not str(ev.get("type") or "").lower().startswith("audit_"):
            continue
        key, path = _extract_audit_key(ev), _extract_audit_path(ev)
        fields = ev.get("fields") if isinstance(ev.get("fields"), dict) else {}
        nametype = str(fields.get("nametype") or "").upper()
        if key in watched_keys or (path and any(path == wp or path.startswith(wp + "/") for wp in watched_paths) and nametype != "UNKNOWN"):
            cfg_events.append(ev)
    if cfg_events:
        high_priv = any("sudoers" in _extract_audit_key(e) or "sudoers" in _extract_audit_path(e) or "sshd_config" in _extract_audit_path(e) for e in cfg_events)
        first = cfg_events[0]
        matched_rules.add("R-CFG-001")
        findings.append(_make_finding(
            rule_id="R-CFG-001",
            factors={"velocity": None, "authentication": None, "privilege": privilege_score_from_level("suspicious_privileged_execution" if high_priv else "account_modification"), "baseline": baseline_b, "asset_criticality": c_score},
            evidence_event_ids=[str(e.get("event_id")) for e in cfg_events[:20]],
            source_ip=str(first.get("source_ip")) if first.get("source_ip") else None,
            username=str(first.get("username")) if first.get("username") else None,
            explanation=f"{len(cfg_events)} audit event(s) touched sensitive identity, sudoers, or SSH config paths/keys.",
            missing_information="Audit key/path details may not specify exact file diff or change ticket.",
            confidence=85.0,
        ))

    # R-PROC-001
    susp_prefixes = ("/tmp/", "/var/tmp/", "/dev/shm/")
    proc_events = []
    for ev in events:
        ev_type = str(ev.get("type") or "").lower()
        if ev_type not in {"audit_process_activity", "audit_sentinelx_process_execution", "audit_execve", "process_exec", "process_snapshot"}:
            continue
        fields = ev.get("fields") if isinstance(ev.get("fields"), dict) else {}
        execve_args = fields.get("execve_args") if isinstance(fields.get("execve_args"), list) else []
        haystack = " ".join((
            _extract_audit_path(ev),
            str(fields.get("a0") or ""),
            str(fields.get("cmdline") or fields.get("command_line") or ""),
            " ".join(str(x) for x in execve_args[:6]),
            str(ev.get("raw_message") or ""),
        ))
        deleted_flag = bool(fields.get("deleted_executable")) or "(deleted)" in haystack.lower()
        if deleted_flag or any(p in haystack for p in susp_prefixes):
            proc_events.append(ev)
    if proc_events:
        first = proc_events[0]
        fields = first.get("fields") if isinstance(first.get("fields"), dict) else {}
        is_root = str(fields.get("uid") or "") == "0" or str(fields.get("auid") or "") == "0" or str(fields.get("euid") or "") == "0"
        matched_rules.add("R-PROC-001")
        findings.append(_make_finding(
            rule_id="R-PROC-001",
            factors={"velocity": None, "authentication": None, "privilege": privilege_score_from_level("suspicious_privileged_execution" if is_root else "unexpected_sudo"), "baseline": baseline_b, "asset_criticality": c_score},
            evidence_event_ids=[str(e.get("event_id")) for e in proc_events[:20]],
            source_ip=str(first.get("source_ip")) if first.get("source_ip") else None,
            username=str(first.get("username")) if first.get("username") else None,
            explanation=f"{len(proc_events)} execution record(s) referenced suspicious temporary paths or deleted executables.",
            missing_information="Full argv/parent process tree may be incomplete if audit EXECVE decoding is not enabled on the host.",
            confidence=75.0,
        ))

    # R-PRIV-001 (exclude raw sshd audit_authentication records; SSH failures are correlated by R-AUTH-001..003)
    flagged_kw = ("useradd", "usermod", "userdel", "passwd", "visudo", "chmod +s", "chown root")
    priv_events = []
    for ev in events:
        ev_type = str(ev.get("type") or "").lower()
        if ev_type not in {"audit_user_command", "audit_authentication", "audit_user_acct", "audit_user_cmd", "sudo_event", "su_event"}:
            continue
        fields = ev.get("fields") if isinstance(ev.get("fields"), dict) else {}
        res = str(fields.get("res") or fields.get("result") or "").strip().lower()
        exe = str(fields.get("exe") or "").strip().lower()
        cmd = str(fields.get("cmd") or fields.get("decoded_cmd") or fields.get("command_line") or "").lower()
        raw = str(ev.get("raw_message") or "").lower()
        has_keyword = any(kw in cmd or kw in raw for kw in flagged_kw)
        if ev_type == "audit_authentication" and exe.endswith("/sshd") and not has_keyword:
            continue
        if res in {"failed", "fail", "no"} or has_keyword:
            priv_events.append(ev)
    if priv_events:
        first = priv_events[0]
        matched_rules.add("R-PRIV-001")
        findings.append(_make_finding(
            rule_id="R-PRIV-001",
            factors={"velocity": None, "authentication": None, "privilege": privilege_score_from_level("account_modification"), "baseline": baseline_b, "asset_criticality": c_score},
            evidence_event_ids=[str(e.get("event_id")) for e in priv_events[:20]],
            source_ip=str(first.get("source_ip")) if first.get("source_ip") else None,
            username=str(first.get("username") or "") or None,
            explanation=f"{len(priv_events)} failed or sensitive privilege/account audit event(s) observed.",
            missing_information="Decoded sudo command arguments may not be present in stored fields.",
            confidence=75.0,
        ))

    # R-DEF-001 (audit tampering, audit_lost increase, seq gaps, heartbeat silence)
    def_events = [ev for ev in events if str(ev.get("type") or "").lower() in {"audit_config_change", "audit_daemon_end"} or "config_change" in str(ev.get("type") or "").lower()]
    audit_loss_events = [
        ev for ev in events
        if isinstance(ev.get("fields"), dict) and isinstance(ev["fields"].get("audit_lost_delta"), int) and ev["fields"]["audit_lost_delta"] > 0
    ]
    seq_gap_detected = bool(seq_gaps or srv.get("seq_gaps"))
    if def_events or audit_loss_events or heartbeat_silence_detected or seq_gap_detected:
        matched_rules.add("R-DEF-001")
        reasons = (
            ([f"{len(def_events)} audit config change/stop event(s)"] if def_events else [])
            + ([f"{len(audit_loss_events)} audit-loss counter increase event(s)"] if audit_loss_events else [])
            + ([f"heartbeat silence exceeded {cfg.heartbeat_silence_seconds}s"] if heartbeat_silence_detected else [])
            + (["event sequence gap detected"] if seq_gap_detected else [])
        )
        findings.append(_make_finding(
            rule_id="R-DEF-001",
            factors={"velocity": None, "authentication": None, "privilege": privilege_score_from_level("account_modification" if (def_events or audit_loss_events) else "unexpected_sudo"), "baseline": baseline_b, "asset_criticality": c_score},
            evidence_event_ids=[str(e.get("event_id")) for e in (def_events + audit_loss_events)[:20]],
            source_ip=None,
            username=None,
            explanation="Monitoring integrity warning: " + "; ".join(reasons) + ".",
            missing_information="Audit loss counters and heartbeat sequence numbers may be absent on older collectors.",
            confidence=80.0,
        ))

    # R-RES-001
    if baseline_b is not None and baseline_meta.get("sustained_anomaly"):
        matched_rules.add("R-RES-001")
        findings.append(_make_finding(
            rule_id="R-RES-001",
            factors={"velocity": None, "authentication": None, "privilege": None, "baseline": baseline_b, "asset_criticality": c_score},
            evidence_event_ids=[],
            source_ip=None,
            username=None,
            explanation=f"Sustained aggregate anomaly in {baseline_meta.get('metric')} (peak {baseline_meta.get('peak_value')} vs baseline median {baseline_meta.get('median')}). T1496 is only a possibility, never a conclusion.",
            missing_information="Cannot attribute load to a specific process without per-process metrics telemetry.",
            confidence=60.0,
        ))

    # Auto-activating telemetry rules (tshark / network / DNS / process / syscall)
    net_scan = [e for e in events if str(e.get("type") or "").lower() in {"net_connection", "firewall_drop", "port_scan_probe", "syn_scan_indicator", "network_port_scan_indicator", "flow_summary", "network_flow_summary"}]
    if net_scan:
        by_ip: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        for ev in net_scan:
            if ev.get("source_ip"):
                by_ip[str(ev["source_ip"])].append(ev)
        for ip, group in by_ip.items():
            # Explicit syn_scan_indicator or sliding SYN-only distinct destination ports
            ports: set[Any] = set()
            scan_ev_ids: list[str] = []
            for e in group:
                ef = e.get("fields") if isinstance(e.get("fields"), dict) else {}
                ev_type = str(e.get("type") or "").lower()
                dst_port = ef.get("dst_port", ef.get("destination_port"))
                if ev_type in {"syn_scan_indicator", "network_port_scan_indicator"}:
                    distinct = ef.get("distinct_dst_ports")
                    if isinstance(distinct, int) and distinct >= cfg.syn_scan_port_threshold:
                        ports.update(range(distinct))
                        scan_ev_ids.append(str(e.get("event_id")))
                elif ev_type in {"flow_summary", "network_flow_summary"}:
                    syn_only = int(ef.get("syn_only_count") or 0)
                    if syn_only > 0 and dst_port is not None:
                        ports.add(dst_port)
                        scan_ev_ids.append(str(e.get("event_id")))
                elif dst_port is not None:
                    ports.add(dst_port)
                    scan_ev_ids.append(str(e.get("event_id")))
            if len(ports) >= cfg.syn_scan_port_threshold:
                matched_rules.add("R-NET-001")
                findings.append(_make_finding(rule_id="R-NET-001", factors={"velocity": velocity_score(len(ports), cfg.syn_scan_port_threshold), "authentication": None, "privilege": None, "baseline": baseline_b, "asset_criticality": c_score}, evidence_event_ids=list(dict.fromkeys(scan_ev_ids or [str(e.get("event_id")) for e in group[:20]]))[:20], source_ip=ip, username=None, explanation=f"{len(ports)} distinct destination ports probed by {ip} (threshold: {cfg.syn_scan_port_threshold}).", confidence=85.0))

    # R-NET-004: Outbound beaconing (8+ flows to one external dst IP:port with CV < 0.15)
    flow_events = [e for e in events if str(e.get("type") or "").lower() in {"flow_summary", "network_flow_summary", "outbound_connection", "netflow"}]
    if flow_events:
        grouped_flows: dict[tuple[str, str], list[datetime]] = defaultdict(list)
        flow_ev_map: dict[tuple[str, str], list[str]] = defaultdict(list)
        for ev in flow_events:
            ef = ev.get("fields") if isinstance(ev.get("fields"), dict) else {}
            dst_ip = str(ef.get("dst_ip") or ef.get("destination_ip") or "").strip()
            dst_port = str(ef.get("dst_port") or ef.get("destination_port") or "").strip()
            ts = _parse_ts(ev.get("timestamp_dt") or ev.get("timestamp"))
            if not dst_ip or dst_ip in cfg.known_external_allowlist or ts is None:
                continue
            key = (dst_ip, dst_port)
            grouped_flows[key].append(ts)
            flow_ev_map[key].append(str(ev.get("event_id")))
        for (dst_ip, dst_port), timestamps in grouped_flows.items():
            if len(timestamps) < cfg.beaconing_min_flows:
                continue
            ordered = sorted(timestamps)
            intervals = [(b - a).total_seconds() for a, b in zip(ordered, ordered[1:]) if (b - a).total_seconds() > 0]
            if len(intervals) < cfg.beaconing_min_flows - 1:
                continue
            mean_iv = sum(intervals) / len(intervals)
            if mean_iv <= 0:
                continue
            variance = sum((x - mean_iv) ** 2 for x in intervals) / len(intervals)
            cv = math.sqrt(variance) / mean_iv
            if cv < cfg.beaconing_max_cv:
                matched_rules.add("R-NET-004")
                findings.append(_make_finding(
                    rule_id="R-NET-004",
                    factors={"velocity": velocity_score(len(timestamps), cfg.beaconing_min_flows), "authentication": None, "privilege": privilege_score_from_level("unexpected_sudo"), "baseline": baseline_b, "asset_criticality": c_score},
                    evidence_event_ids=flow_ev_map[(dst_ip, dst_port)][:20],
                    source_ip=dst_ip,
                    username=None,
                    explanation=f"Periodic outbound flow cadence to {dst_ip}:{dst_port or '?'} ({len(timestamps)} flows, interval CV={cv:.3f} < {cfg.beaconing_max_cv}).",
                    confidence=75.0,
                ))

    # R-DNS-001: High-entropy long labels (>3.5 on len>=12), NXDOMAIN burst, or long/TXT tunneling
    dns_events = [e for e in events if str(e.get("type") or "").lower() in {"dns_query", "network_dns_query", "dns_response"}]
    if dns_events:
        high_ent = []
        txt_long = []
        nxd = []
        for e in dns_events:
            ef = e.get("fields") if isinstance(e.get("fields"), dict) else {}
            qname = str(ef.get("query") or ef.get("dns_qry_name") or "")
            left_label = qname.split(".")[0] if qname else ""
            qtype = str(ef.get("qtype") or ef.get("dns_qry_type") or "").upper()
            rcode = str(ef.get("rcode") or ef.get("dns_flags_rcode") or "").upper()
            if len(left_label) >= cfg.dns_min_label_length and _shannon_entropy(left_label) >= cfg.dns_entropy_threshold:
                high_ent.append(e)
            if (qtype in {"TXT", "16"} or len(qname) >= 50) and len(left_label) >= cfg.dns_min_label_length:
                txt_long.append(e)
            if rcode in {"NXDOMAIN", "3"}:
                nxd.append(e)
        nxd_burst = len(nxd) >= cfg.dns_nxdomain_min_queries and (len(nxd) / max(1, len(dns_events))) > cfg.dns_nxdomain_ratio_threshold
        if high_ent or nxd_burst or len(txt_long) >= 5:
            flagged = high_ent or (nxd if nxd_burst else txt_long)
            matched_rules.add("R-DNS-001")
            findings.append(_make_finding(
                rule_id="R-DNS-001",
                factors={"velocity": velocity_score(len(flagged), cfg.dns_nxdomain_min_queries), "authentication": None, "privilege": None, "baseline": baseline_b, "asset_criticality": c_score},
                evidence_event_ids=[str(e.get("event_id")) for e in flagged[:20]],
                source_ip=str(flagged[0].get("source_ip")) if flagged[0].get("source_ip") else None,
                username=None,
                explanation=f"DNS anomaly: {len(high_ent)} high-entropy label(s), {len(nxd)}/{len(dns_events)} NXDOMAIN, {len(txt_long)} long/TXT query(ies).",
                confidence=75.0,
            ))

    proxy_ports = {1080, 3128, 8080, 9050}
    tunnel_keywords = ("ssh -d", "ssh -l", "ssh -r", "socat", "chisel")
    for rule_id, ev_types, msg in (
        ("R-NET-002", {"listening_port_opened", "listening_port_added", "listening_port_removed", "port_snapshot"}, "new listening port event(s) detected"),
        ("R-NET-003", {"proxy_connection", "tunnel_detected", "ssh_port_forward"}, "proxy/tunnel indicator event(s) detected"),
        ("R-PROC-002", {"process_exec", "process_snapshot"}, "suspicious/high-CPU process snapshot event(s) detected"),
        ("R-SYS-001", {"syscall_ptrace", "audit_ptrace"}, "ptrace syscall activity detected"),
        ("R-SYS-002", {"syscall_module", "audit_kern_module"}, "kernel module load activity detected"),
        ("R-SYS-003", {"syscall_setuid", "audit_priv_transition"}, "privilege transition syscall detected"),
    ):
        matched_ev = [e for e in events if str(e.get("type") or "").lower() in ev_types]
        if rule_id == "R-NET-002":
            # Only flag listening_port_removed as informational observation, not threat
            matched_ev = [e for e in matched_ev if str(e.get("type") or "").lower() != "listening_port_removed"]
        elif rule_id == "R-NET-003" and not matched_ev:
            # Also detect tunnel tools from audit/process command lines
            for e in events:
                ef = e.get("fields") if isinstance(e.get("fields"), dict) else {}
                cmd = (str(ef.get("command_line") or ef.get("cmd") or ef.get("cmdline") or "") + " " + str(e.get("raw_message") or "")).lower()
                port = ef.get("dst_port", ef.get("port", ef.get("local_port")))
                if any(kw in cmd for kw in tunnel_keywords) or (isinstance(port, int) and port in proxy_ports):
                    matched_ev.append(e)
        elif rule_id == "R-PROC-002":
            filtered = []
            for e in matched_ev:
                ef = e.get("fields") if isinstance(e.get("fields"), dict) else {}
                exe_path = str(ef.get("exe") or ef.get("executable") or "")
                cpu_pct = ef.get("cpu_percent")
                if any(p in exe_path for p in susp_prefixes) or (isinstance(cpu_pct, (int, float)) and cpu_pct >= cfg.process_high_cpu_threshold):
                    filtered.append(e)
            matched_ev = filtered
        if matched_ev:
            matched_rules.add(rule_id)
            findings.append(_make_finding(rule_id=rule_id, factors={"velocity": None, "authentication": None, "privilege": privilege_score_from_level("unexpected_sudo" if rule_id.startswith("R-NET") else "suspicious_privileged_execution"), "baseline": baseline_b, "asset_criticality": c_score}, evidence_event_ids=[str(e.get("event_id")) for e in matched_ev[:20]], source_ip=str(matched_ev[0].get("source_ip")) if matched_ev[0].get("source_ip") else None, username=str(matched_ev[0].get("username")) if matched_ev[0].get("username") else None, explanation=f"{len(matched_ev)} {msg}.", confidence=80.0))

    category_states = build_category_states(present_types, matched_rules, suspicious_rules)
    threat_detected = bool(findings)

    if threat_detected:
        top = max(findings, key=lambda f: float(f.get("risk_score") or 0))
        return DetectionOutput(
            risk_score=round(float(top["risk_score"]), 2),
            severity=str(top["severity"]),
            factors=dict(top["detection_factors"]),
            unavailable_features=list(top["unavailable_features"]),
            threat_detected=True,
            incident_rule=str(top["rule_id"]),
            source_ip=top.get("source_ip"),
            supporting_event_ids=list(dict.fromkeys(eid for f in findings for eid in f.get("evidence_event_ids", []))),
            findings=findings,
            category_states=category_states,
            no_threat_reason=None,
        )

    max_burst = 0
    for ip_failures in failures_by_ip.values():
        ip_failures.sort(key=lambda e: _parse_ts(e.get("timestamp_dt") or e.get("timestamp")) or datetime.min)
        for idx, ev in enumerate(ip_failures):
            ts = _parse_ts(ev.get("timestamp_dt") or ev.get("timestamp"))
            if ts is None:
                continue
            cnt = sum(1 for o in ip_failures[: idx + 1] if (_parse_ts(o.get("timestamp_dt") or o.get("timestamp")) or datetime.min) >= ts - timedelta(seconds=cfg.ssh_window_seconds))
            if cnt > max_burst:
                max_burst = cnt
    reason = (
        f"Observed {len(dedup_failures)} total SSH failure attempt(s) across window; max burst in {cfg.ssh_window_seconds}s was {max_burst} (threshold: {cfg.ssh_failure_threshold}); treated as observation, not an incident."
        if dedup_failures
        else "No active detection rule matched telemetry in this window."
    )
    factors = {"velocity": 0.0, "authentication": None, "privilege": 0.0, "baseline": baseline_b, "asset_criticality": c_score}
    return DetectionOutput(
        risk_score=0.0,
        severity="informational",
        factors=factors,
        unavailable_features=[k for k, v in factors.items() if v is None],
        threat_detected=False,
        findings=[],
        category_states=category_states,
        no_threat_reason=reason,
    )


def run_detection(payload: DetectionInput | Mapping[str, Any]) -> DetectionOutput:
    data = payload if isinstance(payload, DetectionInput) else DetectionInput.model_validate(payload)
    scores = {key: (float(value) if value is not None else None) for key, value in data.factors.items()}
    risk, unavailable = calculate_detection_score(scores)
    risk = 0.0 if risk is None else risk
    evidence = data.evidence if isinstance(data.evidence, dict) else {}
    return DetectionOutput(
        risk_score=risk,
        severity=severity_from_score(risk),
        factors=scores,
        unavailable_features=unavailable,
        threat_detected=bool(evidence) or risk >= 40,
        incident_rule=str(evidence.get("incident_rule")) if evidence.get("incident_rule") else None,
        source_ip=str(evidence.get("source_ip")) if evidence.get("source_ip") else None,
        supporting_event_ids=[str(eid) for eid in evidence.get("supporting_event_ids", []) if eid is not None],
    )


run = run_detection
__all__ = [
    "ATTACK_REGISTRY", "REGISTRY_BY_ID", "DetectionInput", "DetectionOutput",
    "authentication_failure_ratio", "behavioural_score", "calculate_detection_score",
    "calculate_risk_score", "criticality_score", "deduplicate_ssh_failures",
    "detect_window_findings", "robust_z_score", "run", "run_detection", "velocity_score",
]
