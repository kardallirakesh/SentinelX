"""Pure-Python parser for UFW status output (``ufw status verbose`` / ``numbered``).

Computes check **C2** (rule matches target IP, port, protocol, and is ordered
strictly above any matching ALLOW rule) directly from the raw ``ufw_status``
text returned by the VM agent, without modifying the VM.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any


MANUAL_REMOVAL_NOTE = (
    "Blocks cannot be auto-removed today: the VM agent only accepts 'block_ip' "
    "commands (it does not expose 'unblock_ip' over WebSocket) and no expiry "
    "scheduler runs removal automatically."
)

_RULE_LINE_RE = re.compile(
    r"^(?:\[\s*\d+\]\s+)?"
    r"(?P<to>\S+(?:\s+\(v6\))?)\s+"
    r"(?P<action>ALLOW|DENY|REJECT|LIMIT)(?:\s+(?P<dir>IN|OUT|FWD))?\s+"
    r"(?P<from>\S+(?:\s+\(v6\))?)"
    r"(?:\s+#\s*(?P<comment>.*))?$",
    re.IGNORECASE,
)


def manual_removal_command(
    target_ip: str | None,
    port: int = 22,
    protocol: str = "tcp",
    *,
    auto_removal_supported: bool = False,
) -> dict[str, Any]:
    note = (
        "Automatic expiry removal is enabled on the host agent; manual fallback commands are listed below."
        if auto_removal_supported
        else MANUAL_REMOVAL_NOTE
    )
    if not target_ip:
        return {
            "auto_removal_supported": bool(auto_removal_supported),
            "note": note,
            "command": None,
            "fallback_steps": ["sudo ufw status numbered", "sudo ufw delete <rule_number>"],
        }
    return {
        "auto_removal_supported": bool(auto_removal_supported),
        "note": note,
        "command": f"sudo ufw delete deny from {target_ip} to any port {port} proto {protocol}",
        "helper_command": f"sudo /usr/local/sbin/sentinelx_helper unblock {target_ip}",
        "fallback_steps": ["sudo ufw status numbered", f"sudo ufw delete <rule_number_for_{target_ip}>"],
    }


def parse_ufw_rule_absent(
    ufw_status: str | None,
    target_ip: str | None,
    port: int = 22,
    protocol: str = "tcp",
) -> tuple[bool | None, dict[str, Any]]:
    """Return True if no exact DENY rule remains for ``target_ip`` on ``port/protocol``."""
    exists, details = parse_ufw_rule_order(ufw_status, target_ip, port=port, protocol=protocol)
    if exists is None:
        return None, details
    matching = details.get("matching_rules") if isinstance(details, dict) else []
    has_deny = any(r.get("action") in {"DENY", "REJECT"} and r.get("exact_ip_match") for r in (matching or []))
    return (not has_deny), {
        **details,
        "rule_absent": not has_deny,
        "reason": f"No exact DENY rule remains for {target_ip} on {port}/{protocol}" if not has_deny else f"DENY rule still present for {target_ip} on {port}/{protocol}",
    }


def _strip_v6(token: str) -> tuple[str, bool]:
    if "(v6)" in token.lower():
        return token.replace("(v6)", "").replace("(V6)", "").strip(), True
    return token.strip(), False


def _port_proto_matches(to_token: str, port: int, protocol: str) -> bool:
    base, _ = _strip_v6(to_token)
    base_l = base.lower()
    if base_l in {"anywhere", "any"}:
        return True
    if base_l == "openssh" and port == 22 and protocol.lower() == "tcp":
        return True
    if "/" in base_l:
        port_part, proto_part = base_l.split("/", 1)
        if proto_part not in {protocol.lower(), "any"}:
            return False
    else:
        port_part = base_l
    if port_part in {str(port), "any", "anywhere"}:
        return True
    for piece in port_part.split(","):
        piece = piece.strip()
        if piece == str(port):
            return True
        if ":" in piece:
            parts = piece.split(":", 1)
            if parts[0].isdigit() and parts[1].isdigit() and int(parts[0]) <= port <= int(parts[1]):
                return True
    return False


def _source_matches(from_token: str, target_ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[bool, bool]:
    base, is_v6 = _strip_v6(from_token)
    if is_v6 and target_ip.version != 6:
        return False, False
    if base.lower() in {"anywhere", "any"}:
        return True, False
    if "/" in base:
        try:
            return target_ip in ipaddress.ip_network(base, strict=False), False
        except ValueError:
            return False, False
    try:
        ip = ipaddress.ip_address(base)
        return ip == target_ip, ip == target_ip
    except ValueError:
        return False, False


def parse_ufw_rule_order(
    ufw_status: str | None,
    target_ip: str | None,
    port: int = 22,
    protocol: str = "tcp",
) -> tuple[bool | None, dict[str, Any]]:
    if not ufw_status or not isinstance(ufw_status, str) or not ufw_status.strip():
        return None, {"reason": "ufw_status text is missing or empty"}
    if not target_ip:
        return None, {"reason": "target_ip is missing"}
    try:
        parsed_ip = ipaddress.ip_address(target_ip)
    except ValueError:
        return None, {"reason": f"Invalid target_ip: {target_ip}"}

    lines = [line.strip() for line in ufw_status.splitlines() if line.strip()]
    ufw_active: bool | None = None
    for line in lines:
        low = line.lower()
        if low.startswith("status:"):
            ufw_active = "active" in low and "inactive" not in low
            break

    table_started = False
    parsed_rules: list[dict[str, Any]] = []
    for line in lines:
        if line.startswith("--") or (line.lower().startswith("to") and "action" in line.lower() and "from" in line.lower()):
            table_started = True
            continue
        if not table_started:
            if line.startswith("[") and "]" in line:
                table_started = True
            else:
                continue
        match = _RULE_LINE_RE.match(line)
        if not match:
            continue
        direction = (match.group("dir") or "IN").upper()
        if direction not in {"IN", "FWD"}:
            continue
        if not _port_proto_matches(match.group("to"), port, protocol):
            continue
        matches_src, is_exact = _source_matches(match.group("from"), parsed_ip)
        if not matches_src:
            continue
        parsed_rules.append({
            "index": len(parsed_rules) + 1,
            "raw": line,
            "to": match.group("to"),
            "action": match.group("action").upper(),
            "direction": direction,
            "from": match.group("from"),
            "exact_ip_match": is_exact,
        })

    if not table_started:
        return None, {"reason": "Could not locate UFW rule table header in ufw_status output", "ufw_active": ufw_active}

    first_exact_deny_idx = next((i for i, r in enumerate(parsed_rules) if r["action"] in {"DENY", "REJECT"} and r["exact_ip_match"]), None)
    first_allow_idx = next((i for i, r in enumerate(parsed_rules) if r["action"] == "ALLOW"), None)

    if first_exact_deny_idx is None:
        return False, {"reason": f"No exact inbound DENY rule found for {target_ip} on {port}/{protocol}", "ufw_active": ufw_active, "matching_rules": parsed_rules}
    if first_allow_idx is not None and first_allow_idx < first_exact_deny_idx:
        return False, {
            "reason": f"ALLOW rule ({parsed_rules[first_allow_idx]['raw']}) precedes DENY rule ({parsed_rules[first_exact_deny_idx]['raw']})",
            "ufw_active": ufw_active,
            "deny_position": first_exact_deny_idx + 1,
            "allow_position": first_allow_idx + 1,
            "matching_rules": parsed_rules,
        }
    return True, {
        "reason": f"Exact DENY rule for {target_ip} on {port}/{protocol} is ordered above any matching ALLOW rule",
        "ufw_active": ufw_active,
        "deny_position": first_exact_deny_idx + 1,
        "allow_position": (first_allow_idx + 1) if first_allow_idx is not None else None,
        "matching_rules": parsed_rules,
    }
