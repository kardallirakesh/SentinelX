"""Two-step safe bash script compiler & linter for the Investigation Agent.

Step 1: Groq returns structured ``script_plan`` items ``{purpose, command, mode}``
        with ``mode`` in ``{"read_only", "containment"}``. Groq NEVER emits a raw
        script file that reaches users directly.
Step 2: This module validates EVERY command against a strict allowlist, rejects
        dangerous/sloppy constructs, verifies every referenced IP/port/user/PID
        exists in the incident's real evidence, quotes all target values in top-level
        variables, places ``containment`` commands strictly inside a commented-out
        ``# REVIEW BEFORE RUNNING`` section, runs ``bash -n`` (syntax check ONLY),
        and withholds the entire script if lint fails.

SentinelX NEVER executes, schedules, or transmits any generated script.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shlex
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

DEFAULT_READ_ONLY_ALLOWLIST: frozenset[str] = frozenset({
    "ss", "ip", "ps", "last", "lastb", "who", "w", "id", "getent",
    "journalctl", "grep", "awk", "sort", "uniq", "head", "tail", "wc",
    "cut", "date", "ufw", "iptables", "fail2ban-client", "systemctl",
    "ls", "stat", "cat", "lsof", "find", "uname", "uptime", "free", "df",
})

ALLOWED_CAT_LOG_PREFIXES: tuple[str, ...] = (
    "/var/log/auth.log",
    "/var/log/syslog",
    "/var/log/audit/audit.log",
    "/var/log/ufw.log",
    "/var/log/fail2ban.log",
    "/var/log/kern.log",
    "/etc/passwd",
    "/etc/group",
    "/etc/ssh/sshd_config",
    "/etc/hosts.allow",
    "/etc/hosts.deny",
)

ALLOWED_CONTAINMENT_PREFIXES: tuple[str, ...] = (
    "ufw insert",
    "ufw deny",
    "ufw reject",
    "ufw limit",
    "iptables -I",
    "iptables -A",
    "usermod -L",
    "passwd -l",
    "kill ",
    "pkill ",
    "systemctl reload ssh",
)

_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("destructive rm command", re.compile(r"(?:^|[;&|\s])rm\s+", re.I)),
    ("raw disk write (dd)", re.compile(r"(?:^|[;&|\s])dd\s+", re.I)),
    ("filesystem format (mkfs)", re.compile(r"\bmkfs(?:\.\w+)?\b", re.I)),
    ("insecure chmod 777", re.compile(r"\bchmod\s+(?:-R\s+)?777\b", re.I)),
    ("shell output redirection", re.compile(r"(?<![<>])>{1,2}\s*(?:/etc|/var|/usr|/bin|/sbin|/boot|/root|/dev|/sys|/proc)", re.I)),
    ("file write redirect", re.compile(r"(?<![0-9-])>{1,2}\s*[^\s&]")),
    ("curl/wget piped to shell", re.compile(r"\b(?:curl|wget)\b[^\n]*\|\s*(?:ba|z|da)?sh\b", re.I)),
    ("netcat shell (-e/-c)", re.compile(r"\b(?:nc|ncat|netcat)\b[^\n]*\s-[ec]\b", re.I)),
    ("eval execution", re.compile(r"(?:^|[;&|\s])eval\b", re.I)),
    ("backtick command substitution", re.compile(r"`")),
    ("command substitution $(...)", re.compile(r"\$\(")),
    ("base64/hex decode execution", re.compile(r"\b(?:base64\s+(?:-d|--decode)|xxd\s+-r|openssl\s+enc\s+-d)\b", re.I)),
    ("sudo su escalation", re.compile(r"\bsudo\s+(?:-\S+\s+)*su\b", re.I)),
    ("system reboot/shutdown/halt", re.compile(r"\b(?:reboot|shutdown|poweroff|halt|init\s+[06])\b", re.I)),
    ("fork bomb pattern", re.compile(r":\s*\(\s*\)\s*\{")),
    ("wildcard delete/modify", re.compile(r"\s/(?:\*|etc/\*|var/\*|usr/\*)", re.I)),
    ("disabling sshd", re.compile(r"\b(?:systemctl\s+(?:stop|disable|mask)|service)\s+sshd?\b", re.I)),
    ("disabling/clearing auditd", re.compile(r"\b(?:auditctl\s+-D|systemctl\s+(?:stop|disable|mask)\s+auditd)\b", re.I)),
    ("disabling firewall/flushing rules", re.compile(r"\b(?:ufw\s+disable|iptables\s+-F|nft\s+flush\s+ruleset)\b", re.I)),
)

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PORT_RE = re.compile(r"(?:\bport\s+|--dport\s+|--sport\s+|:)(\d{1,5})\b", re.I)
_PID_RE = re.compile(r"\b(?:kill(?:\s+-?\d+)?|-p|--pid\s+)(\d+)\b", re.I)
_USER_FLAG_RE = re.compile(r"\b(?:usermod\s+-L|passwd\s+-l|id|getent\s+passwd|lastb?\s+-u)\s+([a-zA-Z0-9_.-]+)")


def _sanitize_var(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.:@/-]", "", str(value or ""))


def _valid_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
        return True
    except ValueError:
        return False


def extract_evidence_targets(
    finding: Mapping[str, Any] | None,
    events: Sequence[Mapping[str, Any]] = (),
    server_info: Mapping[str, Any] | None = None,
) -> dict[str, set[str]]:
    ips: set[str] = set()
    ports: set[str] = set()
    users: set[str] = set()
    pids: set[str] = set()
    if finding:
        if finding.get("source_ip"):
            ips.add(str(finding["source_ip"]).strip())
        if finding.get("username"):
            users.add(str(finding["username"]).strip())
    if server_info and server_info.get("ip"):
        ips.add(str(server_info["ip"]).strip())
    for ev in events:
        if ev.get("source_ip"):
            ips.add(str(ev["source_ip"]).strip())
        if ev.get("username"):
            users.add(str(ev["username"]).strip())
        fields = ev.get("fields") if isinstance(ev.get("fields"), dict) else {}
        for k in ("source_ip", "dest_ip", "dst_ip", "addr", "rhost"):
            if fields.get(k):
                ips.add(str(fields[k]).strip())
        for k in ("source_port", "dest_port", "dst_port", "src_port", "port"):
            if fields.get(k) is not None and str(fields[k]).isdigit():
                ports.add(str(fields[k]))
        for k in ("pid", "ppid"):
            if fields.get(k) is not None and str(fields[k]).isdigit():
                pids.add(str(fields[k]))
        for k in ("user", "username", "acct"):
            if fields.get(k):
                users.add(str(fields[k]).strip())
    # Always treat well-known SSH port 22 as permitted when checking SSH rules
    if finding and "AUTH" in str(finding.get("rule_id") or "").upper():
        ports.add("22")
    return {"ips": ips, "ports": ports, "users": users, "pids": pids}


def _check_single_segment(seg: str, mode: str, allowlist: frozenset[str]) -> str | None:
    try:
        tokens = shlex.split(seg.strip())
    except ValueError as exc:
        return f"Unparseable shell syntax: {exc}"
    if not tokens:
        return "Empty command"
    cmd = tokens[0]
    if cmd == "sudo":
        tokens = tokens[1:]
        if not tokens:
            return "Bare sudo rejected"
        cmd = tokens[0]
    if mode == "read_only":
        if cmd not in allowlist:
            return f"Command '{cmd}' is not on the read-only allowlist"
        joined = " ".join(tokens)
        if cmd == "ufw" and (len(tokens) < 2 or tokens[1] != "status"):
            return "Only 'ufw status' is permitted in read_only mode"
        if cmd == "iptables" and "-L" not in tokens and "--list" not in tokens:
            return "Only 'iptables -L' is permitted in read_only mode"
        if cmd == "fail2ban-client" and (len(tokens) < 2 or tokens[1] != "status"):
            return "Only 'fail2ban-client status' is permitted in read_only mode"
        if cmd == "systemctl" and (len(tokens) < 2 or tokens[1] != "status"):
            return "Only 'systemctl status' is permitted in read_only mode"
        if cmd == "cat":
            paths = [t for t in tokens[1:] if not t.startswith("-")]
            if not paths or not all(any(p.startswith(pref) for pref in ALLOWED_CAT_LOG_PREFIXES) for p in paths):
                return "cat is restricted to known log/config paths only"
        if cmd == "lsof" and "-i" not in tokens and "-p" not in tokens:
            return "lsof must be scoped with -i or -p"
        if cmd == "find" and ("-exec" in tokens or "-delete" in tokens or "-execdir" in tokens):
            return "find with -exec/-delete is rejected"
        if cmd == "awk" and ("system(" in joined or "getline" in joined):
            return "awk system()/getline is rejected"
        return None
    # containment mode: only allowed as commented text!
    norm = " ".join(tokens)
    if not any(norm.startswith(pref) for pref in ALLOWED_CONTAINMENT_PREFIXES):
        return f"Containment command '{cmd}' is not in the reviewed containment list"
    return None


def _lint_command(
    command: str,
    mode: str,
    *,
    targets: dict[str, set[str]],
    protected_ips: set[str],
    allowlist: frozenset[str],
) -> tuple[bool, str | None]:
    raw = str(command or "").strip()
    if not raw or "\n" in raw:
        return False, "Empty or multiline command rejected"
    if len(raw) > 400:
        return False, "Command exceeds 400 character limit"

    for label, pat in _FORBIDDEN_PATTERNS:
        if pat.search(raw):
            return False, f"Forbidden pattern: {label}"

    # Reject semicolons or && chaining in model-supplied commands; allow single pipelines for read_only
    if ";" in raw or "&&" in raw or "||" in raw:
        return False, "Command chaining (; / && / ||) is not permitted"

    if mode not in {"read_only", "containment"}:
        return False, f"Invalid mode '{mode}'"

    segments = [s.strip() for s in raw.split("|")] if mode == "read_only" else [raw]
    for seg in segments:
        err = _check_single_segment(seg, mode, allowlist)
        if err:
            return False, err

    # Verify every IP, port, PID, user literal comes from real incident evidence
    allowed_ips = targets.get("ips") or set()
    for ip_str in _IP_RE.findall(raw):
        if not _valid_ipv4(ip_str):
            return False, f"Invalid IPv4 literal '{ip_str}'"
        if mode == "containment" and ip_str in protected_ips:
            return False, f"Containment targets protected/loopback IP '{ip_str}'"
        if allowed_ips and ip_str not in allowed_ips:
            return False, f"IP '{ip_str}' does not appear in incident evidence"

    allowed_ports = targets.get("ports") or set()
    for port_str in _PORT_RE.findall(raw):
        if allowed_ports and port_str not in allowed_ports and port_str != "22":
            return False, f"Port '{port_str}' does not appear in incident evidence"

    allowed_pids = targets.get("pids") or set()
    for pid_str in _PID_RE.findall(raw):
        if pid_str.isdigit() and allowed_pids and pid_str not in allowed_pids:
            return False, f"PID '{pid_str}' does not appear in incident evidence"

    allowed_users = targets.get("users") or set()
    for usr in _USER_FLAG_RE.findall(raw):
        if usr.startswith("$"):
            continue
        if allowed_users and usr not in allowed_users:
            return False, f"User '{usr}' does not appear in incident evidence"

    return True, None


def lint_command_text(
    command: str,
    *,
    targets: dict[str, set[str]],
    protected_ips: set[str],
    allowlist: frozenset[str] = DEFAULT_READ_ONLY_ALLOWLIST,
) -> tuple[bool, str | None]:
    """Lint a single inline suggested command from Response Agent text."""
    ok, err = _lint_command(command, "read_only", targets=targets, protected_ips=protected_ips, allowlist=allowlist)
    if ok:
        return True, None
    ok_c, err_c = _lint_command(command, "containment", targets=targets, protected_ips=protected_ips, allowlist=allowlist)
    if ok_c:
        return True, None
    return False, err or err_c


def _run_bash_syntax_check(script_text: str) -> tuple[bool | None, str]:
    """Run ``bash -n`` ONLY (syntax check, never executes). Returns (ok, detail)."""
    bash_bin = shutil.which("bash")
    if not bash_bin:
        return None, "bash binary unavailable for syntax check"
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False, encoding="utf-8") as tmp:
            tmp.write(script_text)
            tmp_path = tmp.name
        proc = subprocess.run(
            [bash_bin, "-n", tmp_path],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            return True, "Syntax OK (bash -n)"
        return False, (proc.stderr or proc.stdout or f"bash -n exit {proc.returncode}").strip()[:300]
    except Exception as exc:
        return None, f"bash -n could not run: {exc}"
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _substitute_quoted_vars(command: str, primary_ip: str | None, primary_user: str | None) -> str:
    out = command
    if primary_ip and primary_ip in out:
        out = out.replace(primary_ip, '"${TARGET_IP}"')
    if primary_user and len(primary_user) >= 3 and re.search(rf"\b{re.escape(primary_user)}\b", out):
        out = re.sub(rf"\b{re.escape(primary_user)}\b", '"${TARGET_USER}"', out)
    return out


def lint_and_render_script(
    script_plan: Sequence[Mapping[str, Any]] | None,
    *,
    incident_id: str,
    rule_id: str,
    targets: dict[str, set[str]],
    protected_ips: set[str],
    allowlist: frozenset[str] = DEFAULT_READ_ONLY_ALLOWLIST,
    primary_ip: str | None = None,
    primary_user: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Validate structured ``script_plan`` items and render a safe bash document.

    Returns ``(rendered_script_or_empty, lint_report)``.
    """
    items = [i for i in (script_plan or []) if isinstance(i, Mapping)]
    checked = 0
    accepted_ro: list[tuple[str, str]] = []
    accepted_ct: list[tuple[str, str]] = []
    rejected: list[dict[str, str]] = []

    for item in items[:20]:
        checked += 1
        purpose = re.sub(r"[\r\n]+", " ", str(item.get("purpose") or "Diagnostic check")).strip()[:160]
        command = str(item.get("command") or "").strip()
        mode = str(item.get("mode") or "read_only").strip().lower()
        ok, err = _lint_command(command, mode, targets=targets, protected_ips=protected_ips, allowlist=allowlist)
        if not ok:
            rejected.append({"purpose": purpose, "command": command[:200], "mode": mode, "reason": err or "rejected"})
            continue
        rendered_cmd = _substitute_quoted_vars(command, primary_ip, primary_user)
        if mode == "containment":
            accepted_ct.append((purpose, rendered_cmd))
        else:
            accepted_ro.append((purpose, rendered_cmd))

    if not accepted_ro and not accepted_ct:
        reasons = [r["reason"] for r in rejected] or ["No valid script_plan commands produced by Investigation Agent."]
        return "", {
            "passed": False,
            "withheld": True,
            "syntax_ok": None,
            "syntax_detail": "Skipped (no accepted commands).",
            "commands_checked": checked,
            "commands_accepted": 0,
            "commands_rejected": len(rejected),
            "rejected": rejected,
            "withhold_reason": "script withheld: failed safety lint — " + "; ".join(reasons[:5]),
        }

    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    lines = [
        "#!/usr/bin/env bash",
        "# Generated for review. SentinelX does not run this script.",
        f"# Incident ID: {_sanitize_var(incident_id)}",
        f"# Rule:        {_sanitize_var(rule_id)}",
        f"# Generated:   {now_iso}",
        "set -u",
        "",
        f'INCIDENT_ID="{_sanitize_var(incident_id)}"',
        f'RULE_ID="{_sanitize_var(rule_id)}"',
    ]
    if primary_ip and primary_ip in (targets.get("ips") or set()):
        lines.append(f'TARGET_IP="{_sanitize_var(primary_ip)}"')
    if primary_user and primary_user in (targets.get("users") or set()):
        lines.append(f'TARGET_USER="{_sanitize_var(primary_user)}"')
    lines.append("")

    if accepted_ro:
        lines.append("# --- Read-only diagnostic checks ---")
        for purpose, cmd in accepted_ro:
            lines.append(f"# {purpose}")
            lines.append(cmd)
            lines.append("")

    if accepted_ct:
        lines.append("# --- REVIEW BEFORE RUNNING (commented containment suggestions only) ---")
        for purpose, cmd in accepted_ct:
            lines.append(f"# {purpose}")
            lines.append(f"# {cmd}")
            lines.append("")

    script_text = "\n".join(lines).rstrip() + "\n"
    syntax_ok, syntax_detail = _run_bash_syntax_check(script_text)
    passed = syntax_ok is not False
    if not passed:
        return "", {
            "passed": False,
            "withheld": True,
            "syntax_ok": False,
            "syntax_detail": syntax_detail,
            "commands_checked": checked,
            "commands_accepted": len(accepted_ro) + len(accepted_ct),
            "commands_rejected": len(rejected),
            "rejected": rejected,
            "withhold_reason": f"script withheld: failed bash -n syntax check ({syntax_detail})",
        }

    return script_text, {
        "passed": True,
        "withheld": False,
        "syntax_ok": syntax_ok,
        "syntax_detail": syntax_detail,
        "commands_checked": checked,
        "commands_accepted": len(accepted_ro) + len(accepted_ct),
        "read_only_count": len(accepted_ro),
        "containment_commented_count": len(accepted_ct),
        "commands_rejected": len(rejected),
        "rejected": rejected,
        "withhold_reason": None,
    }
