"""Attack registry defining SentinelX detection rules and honest telemetry coverage.

Each rule declares the exact stored event types it requires. Rules whose
telemetry does not arrive from the VM today are registered with coverage status
``INSUFFICIENT TELEMETRY`` (or ``NOT SUPPORTED``) and automatically activate
when the matching event types begin appearing in stored events.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable


STATE_DETECTED = "DETECTED"
STATE_SUSPICIOUS = "SUSPICIOUS"
STATE_NOT_DETECTED = "NOT DETECTED"
STATE_INSUFFICIENT_TELEMETRY = "INSUFFICIENT TELEMETRY"
STATE_NOT_SUPPORTED = "NOT SUPPORTED"


@dataclass(frozen=True)
class AttackRule:
    rule_id: str
    name: str
    category: str
    mitre_technique: tuple[str, ...]
    description: str
    required_event_types: tuple[str, ...]
    required_telemetry_source: str
    conditions: dict[str, Any]
    correlation: str
    severity_logic: str
    false_positive_notes: str
    investigation_questions: tuple[str, ...]
    remediation_playbook_id: str
    coverage_status: str
    missing_event_types_note: str = ""
    test_cases: tuple[str, ...] = field(default_factory=tuple)

    def has_telemetry(self, present_event_types: Iterable[str]) -> bool:
        present = {str(t).lower() for t in present_event_types}
        if self.rule_id == "R-RES-001":
            return "server_metrics" in present
        if self.rule_id == "R-DEF-001":
            return True
        return any(req.lower() in present for req in self.required_event_types)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "category": self.category,
            "mitre_technique": list(self.mitre_technique),
            "description": self.description,
            "required_event_types": list(self.required_event_types),
            "required_telemetry_source": self.required_telemetry_source,
            "conditions": dict(self.conditions),
            "correlation": self.correlation,
            "severity_logic": self.severity_logic,
            "false_positive_notes": self.false_positive_notes,
            "investigation_questions": list(self.investigation_questions),
            "remediation_playbook_id": self.remediation_playbook_id,
            "coverage_status": self.coverage_status,
            "missing_event_types_note": self.missing_event_types_note,
            "test_cases": list(self.test_cases),
        }


ATTACK_REGISTRY: tuple[AttackRule, ...] = (
    AttackRule(
        rule_id="R-AUTH-001",
        name="SSH Brute Force",
        category="ssh_authentication",
        mitre_technique=("T1110.001",),
        description="5 or more failed SSH login attempts from a single source IP within 60 seconds (deduplicating paired invalid-user and failed-password lines).",
        required_event_types=("ssh_auth_failure", "ssh_invalid_user"),
        required_telemetry_source="/var/log/auth.log",
        conditions={"min_failures": 5, "window_seconds": 60, "pair_dedup_seconds": 3},
        correlation="Group deduplicated SSH failures by (server_id, source_ip) within rolling window.",
        severity_logic="Weighted risk R = 0.35V + 0.25F + 0.20P + 0.10B + 0.10C; threshold mapping.",
        false_positive_notes="Authorized security testing, misconfigured SSH automation/scripts, or user mistyping passwords repeatedly.",
        investigation_questions=(
            "Is the source IP an authorized scanner, admin workstation, or unknown host?",
            "Were any targeted usernames real accounts on the server?",
            "Did any successful login occur before or after the failures?",
        ),
        remediation_playbook_id="PB-SSH-BRUTE",
        coverage_status="Implemented and tested",
        test_cases=("5 failures from same IP", "paired invalid-user+failure counted once", "single failure is observation only"),
    ),
    AttackRule(
        rule_id="R-AUTH-002",
        name="SSH Password Spraying / User Enumeration",
        category="ssh_spraying",
        mitre_technique=("T1110.003",),
        description="5 or more distinct usernames attempted from a single source IP within 120 seconds.",
        required_event_types=("ssh_auth_failure", "ssh_invalid_user"),
        required_telemetry_source="/var/log/auth.log",
        conditions={"min_distinct_users": 5, "window_seconds": 120},
        correlation="Count distinct usernames per (server_id, source_ip) within 120 s window.",
        severity_logic="Weighted risk R with velocity scaled by distinct usernames.",
        false_positive_notes="Automated inventory tools or vulnerability scanners probing default accounts.",
        investigation_questions=(
            "Are the usernames sequential/dictionary guesses or real local accounts?",
            "Did the source IP also appear in R-AUTH-001 or R-AUTH-003?",
        ),
        remediation_playbook_id="PB-SSH-BRUTE",
        coverage_status="Implemented and tested",
        test_cases=("5 distinct usernames within 120s", "4 distinct usernames ignored", "repeated same username does not fire spraying"),
    ),
    AttackRule(
        rule_id="R-AUTH-003",
        name="SSH Success After Repeated Failures",
        category="ssh_compromise",
        mitre_technique=("T1078",),
        description="Successful SSH login from a source IP following 5 or more failed logins in the preceding window (minimum severity: high).",
        required_event_types=("ssh_auth_success", "ssh_auth_failure", "ssh_invalid_user"),
        required_telemetry_source="/var/log/auth.log",
        conditions={"min_prior_failures": 5, "window_seconds": 120, "min_severity": "high"},
        correlation="Join ssh_auth_success with prior deduplicated failures from same (server_id, source_ip).",
        severity_logic="Weighted risk R, floored at 70.0 (high) when matched.",
        false_positive_notes="Legitimate admin eventually entering the right password after multiple typos or rotating SSH keys.",
        investigation_questions=(
            "Which account succeeded and what authentication method was used?",
            "Did privilege escalation or sensitive file changes follow immediately?",
        ),
        remediation_playbook_id="PB-SSH-BRUTE",
        coverage_status="Implemented and tested",
        missing_event_types_note="Fires only when ssh_auth_success events are present in the window.",
        test_cases=("5 failures then success -> high", "no success events -> not detected or insufficient"),
    ),
    AttackRule(
        rule_id="R-CFG-001",
        name="Sensitive Linux Identity/Config Modification",
        category="sensitive_config_change",
        mitre_technique=("T1098", "T1136.001", "T1548.003"),
        description="Audit events targeting /etc/passwd, /etc/shadow, /etc/group, /etc/gshadow, /etc/sudoers, or /etc/ssh/sshd_config.",
        required_event_types=("audit_file_activity", "audit_sentinelx_identity", "audit_sentinelx_sudoers", "audit_sentinelx_ssh_config"),
        required_telemetry_source="auditd (sentinelx_identity, sentinelx_sudoers, sentinelx_ssh_config)",
        conditions={
            "watched_keys": ["sentinelx_identity", "sentinelx_sudoers", "sentinelx_ssh_config"],
            "watched_paths": [
                "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
                "/etc/sudoers", "/etc/sudoers.d", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d",
            ],
        },
        correlation="Group audit records by audit_event_id or watched path/key.",
        severity_logic="Privilege factor P=80 (identity/group) or 100 (sudoers/sshd_config); read-only PATH lookups ignored.",
        false_positive_notes="Planned OS patching, package upgrades, or authorized admin user management.",
        investigation_questions=(
            "Is there a matching change ticket or planned maintenance window?",
            "Which uid/auid/exe performed the modification?",
        ),
        remediation_playbook_id="PB-CFG-TAMPER",
        coverage_status="Implemented and tested",
        test_cases=("sudoers write fires", "benign uname file lookup does not fire", "sshd_config key fires"),
    ),
    AttackRule(
        rule_id="R-PROC-001",
        name="Suspicious Process Execution (Audit)",
        category="suspicious_execution",
        mitre_technique=("T1059",),
        description="Audit execution records referencing suspicious paths (/tmp, /var/tmp, /dev/shm) or suspicious execution patterns using only existing fields.",
        required_event_types=("audit_process_activity", "audit_sentinelx_process_execution", "audit_execve"),
        required_telemetry_source="auditd (sentinelx_process_execution)",
        conditions={"suspicious_prefixes": ["/tmp/", "/var/tmp/", "/dev/shm/"]},
        correlation="Match fields.name, fields.exe, raw_message, or fields.a0 against suspicious prefixes.",
        severity_logic="Privilege factor P=100 if uid/auid=0 else 50.",
        false_positive_notes="Installers, compilers, or temp scripts executed by administrators during maintenance.",
        investigation_questions=("Which executable path and parent process were captured?",),
        remediation_playbook_id="PB-PROC-SUSP",
        coverage_status="Partially implemented",
        missing_event_types_note="Current audit_process_activity rows in stored DB often have empty nested fields; full cmdline/argv and parent tree require VM collector enrichment.",
        test_cases=("exec from /tmp/ fires", "benign /usr/bin/uname does not fire"),
    ),
    AttackRule(
        rule_id="R-PRIV-001",
        name="Privilege & Account Anomaly",
        category="privilege_account",
        mitre_technique=("T1548.003", "T1098"),
        description="Unexpected or failed sudo/USER_CMD or USER_ACCT audit records indicating privilege escalation attempts or account manipulation.",
        required_event_types=("audit_user_command", "audit_authentication", "audit_user_acct", "audit_user_cmd"),
        required_telemetry_source="auditd (USER_CMD, USER_ACCT)",
        conditions={"flagged_results": ["failed", "fail", "no"], "flagged_keywords": ["useradd", "usermod", "userdel", "passwd", "visudo", "chmod +s", "chown root"]},
        correlation="Inspect fields.res, fields.exe, fields.cmd, and raw_message.",
        severity_logic="Privilege factor P=50 (unexpected sudo) or 80 (account change).",
        false_positive_notes="Routine authorized sudo commands by system operators or monitoring helpers.",
        investigation_questions=("Was the sudo command authorized or failed?",),
        remediation_playbook_id="PB-PRIV-ANOM",
        coverage_status="Partially implemented",
        missing_event_types_note="Current audit_user_command records omit decoded command arguments (cmd).",
        test_cases=("failed sudo fires", "routine successful sudo without keywords does not fire"),
    ),
    AttackRule(
        rule_id="R-DEF-001",
        name="Monitoring Tampering / Telemetry Silence",
        category="monitoring_tampering",
        mitre_technique=("T1562.001",),
        description="Audit configuration modification events, heartbeat silence beyond threshold, or sustained metric collection gaps.",
        required_event_types=("audit_config_change", "audit_daemon_end", "heartbeat", "server_metrics"),
        required_telemetry_source="auditd + agent heartbeats + server_metrics",
        conditions={"heartbeat_silence_seconds": 60, "metric_gap_multiplier": 3.0},
        correlation="Check audit config change events and timestamp gaps in server_metrics / last_heartbeat.",
        severity_logic="Weighted risk R with privilege factor P=80 on config change, 50 on silence.",
        false_positive_notes="Intentional VM reboot, agent restart, or lab VM suspension.",
        investigation_questions=("Was the VM restarted or suspended intentionally?",),
        remediation_playbook_id="PB-DEF-EVASION",
        coverage_status="Partially implemented",
        missing_event_types_note="Full audit loss counters and agent sequence gap detection require VM collector additions.",
        test_cases=("audit_config_change fires", "heartbeat gap > 60s fires"),
    ),
    AttackRule(
        rule_id="R-RES-001",
        name="Resource Anomaly (Aggregate Metrics)",
        category="resource_anomaly",
        mitre_technique=("T1496",),
        description="Sustained high CPU, memory, or network throughput against the server's own historical baseline (cannot attribute to a specific process).",
        required_event_types=("server_metrics",),
        required_telemetry_source="server_metrics (CPU, memory, disk, network rates)",
        conditions={"min_baseline_samples": 30, "z_threshold": 3.0, "sustained_samples": 3},
        correlation="Compare latest window metrics against server median/MAD from prior history.",
        severity_logic="Weighted risk using baseline anomaly score B; T1496 noted only as a possibility, never a conclusion.",
        false_positive_notes="Backups, package builds, OS updates, or legitimate load spikes.",
        investigation_questions=("Which metric spiked (CPU, memory, or network)?",),
        remediation_playbook_id="PB-RES-ANOM",
        coverage_status="Implemented and tested",
        missing_event_types_note="Cannot name the responsible process without per-process metrics telemetry.",
        test_cases=("sustained high CPU over 30-sample baseline fires", "fewer than 30 samples -> baseline None"),
    ),
    # --- Telemetry-dependent rules (auto-activate when matching event types arrive) ---
    AttackRule(
        rule_id="R-NET-001",
        name="Port Scan Detection",
        category="port_scan",
        mitre_technique=("T1595",),
        description="Many distinct destination ports probed by one source IP within a short window.",
        required_event_types=("net_connection", "firewall_drop", "port_scan_probe", "syn_scan_indicator", "network_port_scan_indicator"),
        required_telemetry_source="Network/firewall connection telemetry (not collected today)",
        conditions={"min_distinct_ports": 15, "window_seconds": 60},
        correlation="Count distinct dst_port per source_ip within 60 s.",
        severity_logic="Weighted risk R once telemetry exists.",
        false_positive_notes="Authorized vulnerability scanners or monitoring probes.",
        investigation_questions=("Was this an authorized Nmap/vulnerability scan?",),
        remediation_playbook_id="PB-PORT-SCAN",
        coverage_status=STATE_INSUFFICIENT_TELEMETRY,
        missing_event_types_note="Requires VM collector emitting: net_connection, firewall_drop, or port_scan_probe.",
    ),
    AttackRule(
        rule_id="R-NET-002",
        name="New Listening Port",
        category="new_listeners",
        mitre_technique=("T1571",),
        description="A newly opened listening socket not present in baseline port inventory.",
        required_event_types=("listening_port_opened", "port_snapshot"),
        required_telemetry_source="Socket/port listener telemetry (not collected today)",
        conditions={"compare_against_baseline": True},
        correlation="Compare current listening sockets against baseline.",
        severity_logic="Elevated if non-standard high port or bound to 0.0.0.0.",
        false_positive_notes="Scheduled deployment of a new service.",
        investigation_questions=("Which process opened the port and is it authorized?",),
        remediation_playbook_id="PB-PORT-SCAN",
        coverage_status=STATE_INSUFFICIENT_TELEMETRY,
        missing_event_types_note="Requires VM collector emitting: listening_port_opened or port_snapshot.",
    ),
    AttackRule(
        rule_id="R-NET-003",
        name="Proxy / Tunnel Activity",
        category="proxy_tunnel",
        mitre_technique=("T1090", "T1572"),
        description="Indicators of reverse proxies, SSH dynamic port forwarding, or protocol tunnelling.",
        required_event_types=("proxy_connection", "tunnel_detected", "ssh_port_forward"),
        required_telemetry_source="Network/proxy/SSH forwarding telemetry (not collected today)",
        conditions={"detect_forwarding": True},
        correlation="Match forwarding/proxy events against approved admin bastion list.",
        severity_logic="High when outbound tunnel is unauthorized.",
        false_positive_notes="Authorized SSH jump host or VPN.",
        investigation_questions=("Is this tunnel authorized for remote access?",),
        remediation_playbook_id="PB-PROXY-TUNNEL",
        coverage_status=STATE_INSUFFICIENT_TELEMETRY,
        missing_event_types_note="Requires VM collector emitting: proxy_connection, tunnel_detected, or ssh_port_forward.",
    ),
    AttackRule(
        rule_id="R-NET-004",
        name="Outbound Beaconing / Exfiltration",
        category="beaconing_exfiltration",
        mitre_technique=("T1071",),
        description="Periodic outbound connections or unusual outbound byte volume to external IPs.",
        required_event_types=("outbound_connection", "netflow", "flow_summary", "network_flow_summary"),
        required_telemetry_source="Per-connection outbound telemetry (not collected today)",
        conditions={"min_periodic_connections": 6, "max_jitter_ratio": 0.2},
        correlation="Group outbound connections by (src, dst_ip, dst_port) and measure inter-arrival variance.",
        severity_logic="High when regular cadence targets unknown external host.",
        false_positive_notes="Legitimate polling agents, NTP, APT update checks.",
        investigation_questions=("What external domain/IP is receiving periodic traffic?",),
        remediation_playbook_id="PB-PROXY-TUNNEL",
        coverage_status=STATE_INSUFFICIENT_TELEMETRY,
        missing_event_types_note="Requires VM collector emitting: outbound_connection or netflow.",
    ),
    AttackRule(
        rule_id="R-DNS-001",
        name="DNS Entropy / NXDOMAIN / Tunnelling",
        category="dns_attacks",
        mitre_technique=("T1568.002", "T1071.004", "T1048"),
        description="High-entropy subdomains, NXDOMAIN bursts, or anomalous TXT query volume indicating DNS tunnelling or DGA.",
        required_event_types=("dns_query", "network_dns_query", "dns_response"),
        required_telemetry_source="DNS query/response telemetry (not collected today)",
        conditions={"entropy_threshold": 3.8, "nxdomain_threshold": 20, "window_seconds": 60},
        correlation="Compute Shannon entropy on queried subdomain labels and count NXDOMAIN responses.",
        severity_logic="Medium-to-high based on entropy and volume.",
        false_positive_notes="CDN subdomains, security telemetry lookups, or DKIM/SPF TXT queries.",
        investigation_questions=("Which process generated the DNS queries?",),
        remediation_playbook_id="PB-DNS-ANOM",
        coverage_status=STATE_INSUFFICIENT_TELEMETRY,
        missing_event_types_note="Requires VM collector emitting: dns_query or dns_response.",
    ),
    AttackRule(
        rule_id="R-PROC-002",
        name="Per-Process Execution from Temp Directory",
        category="per_process_telemetry",
        mitre_technique=("T1059",),
        description="Real-time per-process execution inventory (htop-style) detecting binaries launched from temporary directories.",
        required_event_types=("process_exec", "process_snapshot"),
        required_telemetry_source="Per-process collector telemetry (not collected today)",
        conditions={"suspicious_prefixes": ["/tmp/", "/var/tmp/", "/dev/shm/"]},
        correlation="Inspect exe/cmdline from per-process snapshot.",
        severity_logic="High for root execution from temp path.",
        false_positive_notes="Legitimate build scripts or self-extracting installers.",
        investigation_questions=("What binary hash and parent PID launched the process?",),
        remediation_playbook_id="PB-PROC-SUSP",
        coverage_status=STATE_INSUFFICIENT_TELEMETRY,
        missing_event_types_note="Requires VM collector emitting: process_exec or process_snapshot.",
    ),
    AttackRule(
        rule_id="R-SYS-001",
        name="Ptrace Process Injection",
        category="syscall_attacks",
        mitre_technique=("T1055.008",),
        description="Syscall audit or eBPF record indicating ptrace attachment to another process.",
        required_event_types=("syscall_ptrace", "audit_ptrace"),
        required_telemetry_source="Syscall/auditd ptrace telemetry (not collected today)",
        conditions={"syscall": "ptrace"},
        correlation="Flag non-debugger processes calling ptrace.",
        severity_logic="High when targeting privileged or daemon processes.",
        false_positive_notes="Authorized debugging with gdb/strace.",
        investigation_questions=("Was an engineer debugging a process?",),
        remediation_playbook_id="PB-SYSCALL",
        coverage_status=STATE_NOT_SUPPORTED,
        missing_event_types_note="Requires VM audit rule/collector emitting: syscall_ptrace or audit_ptrace.",
    ),
    AttackRule(
        rule_id="R-SYS-002",
        name="Kernel Module Load",
        category="syscall_attacks",
        mitre_technique=("T1547.006",),
        description="Syscall audit record indicating init_module / finit_module / kernel module load.",
        required_event_types=("syscall_module", "audit_kern_module"),
        required_telemetry_source="Syscall/auditd module load telemetry (not collected today)",
        conditions={"syscalls": ["init_module", "finit_module"]},
        correlation="Compare loaded module name against signed OS kernel modules.",
        severity_logic="Critical for unsigned or unexpected kernel modules.",
        false_positive_notes="Driver updates or VMware guest tools upgrades.",
        investigation_questions=("Is the module signed and part of a planned update?",),
        remediation_playbook_id="PB-SYSCALL",
        coverage_status=STATE_NOT_SUPPORTED,
        missing_event_types_note="Requires VM audit rule/collector emitting: syscall_module or audit_kern_module.",
    ),
    AttackRule(
        rule_id="R-SYS-003",
        name="Privilege Transition Syscall",
        category="syscall_attacks",
        mitre_technique=("T1548.001",),
        description="Unexpected setuid/setgid privilege transition syscall activity.",
        required_event_types=("syscall_setuid", "audit_priv_transition"),
        required_telemetry_source="Syscall/auditd setuid telemetry (not collected today)",
        conditions={"syscalls": ["setuid", "setgid", "setresuid"]},
        correlation="Match unexpected transitions from non-privileged accounts to uid=0.",
        severity_logic="High when caller is not an approved setuid binary.",
        false_positive_notes="Normal login/sudo/su execution.",
        investigation_questions=("Which binary initiated the uid transition?",),
        remediation_playbook_id="PB-SYSCALL",
        coverage_status=STATE_NOT_SUPPORTED,
        missing_event_types_note="Requires VM audit rule/collector emitting: syscall_setuid or audit_priv_transition.",
    ),
)

REGISTRY_BY_ID: dict[str, AttackRule] = {rule.rule_id: rule for rule in ATTACK_REGISTRY}


def get_rule(rule_id: str) -> AttackRule | None:
    return REGISTRY_BY_ID.get(rule_id)


def list_missing_telemetry(present_event_types: Iterable[str]) -> list[dict[str, Any]]:
    missing: list[dict[str, Any]] = []
    for rule in ATTACK_REGISTRY:
        if not rule.has_telemetry(present_event_types):
            missing.append({
                "rule_id": rule.rule_id,
                "category": rule.category,
                "mitre_technique": list(rule.mitre_technique),
                "status": STATE_NOT_SUPPORTED if rule.coverage_status == STATE_NOT_SUPPORTED else STATE_INSUFFICIENT_TELEMETRY,
                "required_event_types": list(rule.required_event_types),
                "note": rule.missing_event_types_note or rule.required_telemetry_source,
            })
    return missing


def build_category_states(
    present_event_types: Iterable[str],
    matched_rule_ids: Iterable[str],
    suspicious_rule_ids: Iterable[str] = (),
) -> list[dict[str, Any]]:
    matched = set(matched_rule_ids)
    suspicious = set(suspicious_rule_ids)
    categories: dict[str, dict[str, Any]] = {}
    priority = {
        STATE_DETECTED: 5,
        STATE_SUSPICIOUS: 4,
        STATE_NOT_DETECTED: 3,
        STATE_INSUFFICIENT_TELEMETRY: 2,
        STATE_NOT_SUPPORTED: 1,
    }
    for rule in ATTACK_REGISTRY:
        has_data = rule.has_telemetry(present_event_types)
        if rule.rule_id in matched:
            state = STATE_DETECTED
        elif rule.rule_id in suspicious:
            state = STATE_SUSPICIOUS
        elif has_data:
            state = STATE_NOT_DETECTED
        elif rule.coverage_status == STATE_NOT_SUPPORTED:
            state = STATE_NOT_SUPPORTED
        else:
            state = STATE_INSUFFICIENT_TELEMETRY

        existing = categories.get(rule.category)
        if existing is None or priority[state] > priority[existing["state"]]:
            categories[rule.category] = {
                "category": rule.category,
                "state": state,
                "rule_ids": (existing["rule_ids"] + [rule.rule_id]) if existing else [rule.rule_id],
                "reason": (
                    rule.missing_event_types_note
                    if state in {STATE_INSUFFICIENT_TELEMETRY, STATE_NOT_SUPPORTED}
                    else ""
                ),
            }
        else:
            existing["rule_ids"].append(rule.rule_id)
    return list(categories.values())
