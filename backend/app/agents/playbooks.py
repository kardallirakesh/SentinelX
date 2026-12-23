"""Curated remediation playbooks linked from the SentinelX attack registry.

Commands appear purely as suggested text for a human operator and are NEVER
executed by any agent.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from app.agents.registry import get_rule


@dataclass(frozen=True)
class RemediationPlaybook:
    playbook_id: str
    title: str
    owner_team: str
    effort: str
    priority: str
    immediate_containment: tuple[str, ...]
    investigate_further: tuple[str, ...]
    eradicate_and_recover: tuple[str, ...]
    harden: tuple[str, ...]
    verify_fix: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "playbook_id": self.playbook_id,
            "title": self.title,
            "owner_team": self.owner_team,
            "effort": self.effort,
            "priority": self.priority,
            "immediate_containment": list(self.immediate_containment),
            "investigate_further": list(self.investigate_further),
            "eradicate_and_recover": list(self.eradicate_and_recover),
            "harden": list(self.harden),
            "verify_fix": list(self.verify_fix),
        }


PLAYBOOKS: dict[str, RemediationPlaybook] = {
    "PB-SSH-BRUTE": RemediationPlaybook(
        playbook_id="PB-SSH-BRUTE",
        title="SSH Brute Force, Password Spraying & Post-Failure Login",
        owner_team="Infrastructure",
        effort="low",
        priority="high",
        immediate_containment=(
            "Review and approve temporary firewall block on the offending source IP (only if not protected).",
            "If a login succeeded after failures, suspend the affected user session and rotate its credentials/keys immediately.",
            "Suggested human check: verify active SSH sessions with `who` and `ss -tnp state established '( dport = :22 or sport = :22 )'`.",
        ),
        investigate_further=(
            "Correlate auth.log entries for the source IP over the past 24 hours.",
            "Check whether targeted usernames exist in /etc/passwd.",
            "Review auditd logs for any sudo or file modifications following the SSH window.",
        ),
        eradicate_and_recover=(
            "Rotate passwords and SSH authorized_keys for any account that authenticated after failures.",
            "Remove any unauthorized entries found in `~/.ssh/authorized_keys`.",
        ),
        harden=(
            "Enforce key-only SSH authentication (`PasswordAuthentication no`, `KbdInteractiveAuthentication no` in `/etc/ssh/sshd_config`).",
            "Restrict SSH access with `AllowUsers` / `AllowGroups` and disable direct root login (`PermitRootLogin no`).",
            "Restrict TCP/22 ingress by source IP/subnet at the firewall or VPN.",
            "Configure SSH rate limiting (e.g. `ufw limit 22/tcp` or fail2ban).",
        ),
        verify_fix=(
            "Confirm `sshd -t` succeeds and password login is rejected from a non-allowlisted test host.",
            "Confirm no further repeated failures from the blocked IP reach auth.log.",
        ),
    ),
    "PB-CFG-TAMPER": RemediationPlaybook(
        playbook_id="PB-CFG-TAMPER",
        title="Sensitive Linux Identity, Sudoers & SSH Config Modification",
        owner_team="SOC",
        effort="medium",
        priority="high",
        immediate_containment=(
            "Freeze further configuration changes on the affected server pending verification.",
            "Capture a read-only copy of the modified file(s) and relevant auditd records for forensic review.",
        ),
        investigate_further=(
            "Compare file diffs against approved change records, configuration management, and maintenance windows.",
            "Identify the uid, auid, and executable recorded by auditd.",
            "Check `/etc/passwd`, `/etc/group`, `/etc/sudoers.d/`, and `/etc/ssh/sshd_config` for unexpected entries.",
        ),
        eradicate_and_recover=(
            "Revert unauthorized edits from known-good backups or configuration management.",
            "Remove rogue accounts or sudoers grants and rotate affected SSH host/user keys.",
        ),
        harden=(
            "Manage identity, sudoers, and sshd_config declaratively via version-controlled config management.",
            "Validate sudoers changes with `visudo -c` and sshd changes with `sshd -t`.",
        ),
        verify_fix=(
            "Confirm file checksums match the baseline/CM repository and no unauthorized privileged accounts remain.",
        ),
    ),
    "PB-PROC-SUSP": RemediationPlaybook(
        playbook_id="PB-PROC-SUSP",
        title="Suspicious Process Execution",
        owner_team="SOC",
        effort="medium",
        priority="high",
        immediate_containment=(
            "Do not delete suspicious binaries before preserving hashes and metadata.",
            "Isolate the host from untrusted networks if active malicious execution is confirmed.",
        ),
        investigate_further=(
            "Review auditd execution records, parent process lineage, and user account context.",
            "Compute SHA-256 hash of the referenced binary if it still exists on disk.",
        ),
        eradicate_and_recover=(
            "Terminate confirmed unauthorized processes and remove persistence (cron, systemd units).",
        ),
        harden=(
            "Mount `/tmp`, `/var/tmp`, and `/dev/shm` with `noexec,nosuid,nodev` where workloads allow.",
        ),
        verify_fix=(
            "Confirm the suspicious path/binary is gone and no recurring execution events appear in audit logs.",
        ),
    ),
    "PB-PRIV-ANOM": RemediationPlaybook(
        playbook_id="PB-PRIV-ANOM",
        title="Privilege Escalation & Account Anomaly",
        owner_team="SOC",
        effort="medium",
        priority="high",
        immediate_containment=(
            "Temporarily lock or review the account that triggered unexpected or failed privilege escalation.",
        ),
        investigate_further=(
            "Inspect `USER_CMD` and `USER_ACCT` audit records around the timestamp.",
        ),
        eradicate_and_recover=(
            "Revoke unauthorized sudoers permissions or group memberships and reset compromised credentials.",
        ),
        harden=(
            "Enforce least-privilege sudoers policies avoiding `NOPASSWD: ALL`.",
        ),
        verify_fix=(
            "Confirm `sudo -l -U <user>` reflects only intended privileges.",
        ),
    ),
    "PB-DEF-EVASION": RemediationPlaybook(
        playbook_id="PB-DEF-EVASION",
        title="Monitoring Tampering & Telemetry Silence",
        owner_team="Infrastructure",
        effort="medium",
        priority="critical",
        immediate_containment=(
            "Check whether the server agent service is running or the VM was intentionally paused/restarted.",
            "Verify auditd daemon status (`systemctl status auditd`) and agent connectivity manually.",
        ),
        investigate_further=(
            "Identify who modified auditd configuration or stopped the agent service.",
        ),
        eradicate_and_recover=(
            "Restore auditd rules and restart `auditd` and the SentinelX monitoring agent.",
        ),
        harden=(
            "Set auditd rules immutable (`-e 2`) in production where appropriate.",
        ),
        verify_fix=(
            "Confirm fresh heartbeats, `server_metrics`, and audit events arrive continuously.",
        ),
    ),
    "PB-RES-ANOM": RemediationPlaybook(
        playbook_id="PB-RES-ANOM",
        title="Aggregate Resource Anomaly (CPU / Memory / Network)",
        owner_team="DevOps",
        effort="low",
        priority="medium",
        immediate_containment=(
            "Note: aggregate metrics cannot identify the responsible process. Inspect live host usage directly (`top`/`htop`, `free -h`, `ss -s`).",
        ),
        investigate_further=(
            "Correlate spike timestamps with cron jobs, deployments, backups, or authentication anomalies.",
        ),
        eradicate_and_recover=(
            "Stop runaway or unauthorized jobs once identified by a human operator.",
        ),
        harden=(
            "Configure systemd cgroup CPU/memory limits for critical services.",
        ),
        verify_fix=(
            "Confirm metrics return within the server's baseline MAD band over at least 3 consecutive intervals.",
        ),
    ),
    "PB-PORT-SCAN": RemediationPlaybook(
        playbook_id="PB-PORT-SCAN",
        title="Port Scanning & Unexpected Listening Ports",
        owner_team="Infrastructure",
        effort="low",
        priority="medium",
        immediate_containment=("Block unauthorized scanning source IPs at the firewall and verify any new listener (`ss -tulpn`).",),
        investigate_further=("Identify the binary and owner of any new listening socket.",),
        eradicate_and_recover=("Stop unauthorized services and close unused ports.",),
        harden=("Adopt default-deny inbound firewall rules exposing only required ports.",),
        verify_fix=("Confirm external port scan shows only expected services open.",),
    ),
    "PB-PROXY-TUNNEL": RemediationPlaybook(
        playbook_id="PB-PROXY-TUNNEL",
        title="Proxy, Tunnel & Outbound Beaconing",
        owner_team="SOC",
        effort="high",
        priority="high",
        immediate_containment=("Block unauthorized outbound destination IPs/ports pending investigation.",),
        investigate_further=("Check SSH config for unexpected `AllowTcpForwarding` or `GatewayPorts` settings.",),
        eradicate_and_recover=("Terminate unauthorized tunnels and remove persistence.",),
        harden=("Disable `AllowTcpForwarding` and `PermitTunnel` unless explicitly required.",),
        verify_fix=("Confirm periodic outbound connections and unauthorized listeners cease.",),
    ),
    "PB-DNS-ANOM": RemediationPlaybook(
        playbook_id="PB-DNS-ANOM",
        title="DNS Entropy, NXDOMAIN Bursts & Tunnelling",
        owner_team="SOC",
        effort="medium",
        priority="high",
        immediate_containment=("Block suspected malicious domains at the DNS resolver or firewall.",),
        investigate_further=("Capture queried domains, query types (especially TXT/NULL), and originating host/process.",),
        eradicate_and_recover=("Remediate the infected host or misconfigured software producing anomalous queries.",),
        harden=("Force all outbound DNS through monitored internal resolvers.",),
        verify_fix=("Confirm DNS entropy and NXDOMAIN rates return to baseline.",),
    ),
    "PB-SYSCALL": RemediationPlaybook(
        playbook_id="PB-SYSCALL",
        title="Suspicious Syscall / Kernel Activity",
        owner_team="SOC",
        effort="high",
        priority="critical",
        immediate_containment=("Isolate the host immediately if unauthorized ptrace, unsigned kernel module, or privilege transition is confirmed.",),
        investigate_further=("Verify kernel module signatures (`modinfo`) and caller binaries.",),
        eradicate_and_recover=("Rebuild compromised hosts from verified golden images.",),
        harden=("Enable Yama ptrace_scope and kernel module signing enforcement.",),
        verify_fix=("Confirm only signed modules load and no unauthorized ptrace or setuid transitions appear.",),
    ),
}


def get_playbook(playbook_id: str) -> RemediationPlaybook | None:
    return PLAYBOOKS.get(playbook_id)


def build_remediation_checklist(findings: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert matched findings into a deduplicated, prioritized team checklist."""
    priority_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    seen: set[str] = set()
    checklist: list[dict[str, Any]] = []

    for finding in findings:
        rule_id = str(finding.get("rule_id") or "")
        rule = get_rule(rule_id)
        if rule is None:
            continue
        pb_id = rule.remediation_playbook_id
        if pb_id in seen:
            continue
        pb = PLAYBOOKS.get(pb_id)
        if pb is None:
            continue
        seen.add(pb_id)
        entry = pb.to_dict()
        entry["linked_rules"] = [
            str(f.get("rule_id"))
            for f in findings
            if (get_rule(str(f.get("rule_id") or "")) is not None
                and get_rule(str(f.get("rule_id") or "")).remediation_playbook_id == pb_id)
        ]
        checklist.append(entry)

    checklist.sort(key=lambda item: priority_rank.get(item["priority"], 9))
    return checklist
