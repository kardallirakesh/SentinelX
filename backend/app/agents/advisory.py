"""Groq-backed Response advice (with playbook fallback) + V1-V6 Verification.

Flow:
    Investigation Agent -> structured report + ``script_plan`` (linted via ``script_lint``)
    Response Agent      -> Groq advisory tailored from investigation + finding + curated
                           playbook (Section 5). Falls back cleanly to curated playbook
                           labelled ``"AI unavailable"`` when Groq cannot run.
                           NEVER executes commands or calls the remote VM.
    Verification Agent  -> V1 Valid, V2 Grounded, V3 Safe, V4 Consistent,
                           V5 Recurrence watch (live), V6 Executed action.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from typing import Any, Awaitable, Callable, Mapping, Sequence

from app.agents.playbooks import PLAYBOOKS, get_playbook
from app.agents.registry import get_rule
from app.agents.script_lint import extract_evidence_targets, lint_command_text
from app.agents.settings import AgentConfig, load_agent_config
from app.agents.tools import redact_text

logger = logging.getLogger("sentinelx.advisory")

ADVISORY_SYSTEM_PROMPT = (
    "You are SentinelX Response Agent (The Bouncer), a senior defensive SOC advisor. "
    "You receive the Investigation Agent JSON (never raw logs), the detection finding, and the curated playbook baseline. "
    "CRITICAL RULES: "
    "1. Suggestions only. Nothing is executed automatically. Never claim an action ran. "
    "2. Never advise disabling sshd, auditd, or the firewall, and never advise blocking 127.0.0.1 or protected/gateway IPs. "
    "3. Only cite IPs, ports, usernames, PIDs, rule IDs, and event IDs that appear in the input. "
    "4. Tailor the playbook steps to this specific incident rather than inventing unrelated actions. "
    "Return ONLY one valid JSON object with keys: "
    "attack_explained (2-4 plain-language sentences mentioning MITRE technique), "
    "attack_type (concise string matching detection rule/category), "
    "severity (critical|high|medium|low|informational), "
    "what_to_do_next (ordered list of 2-5 objects {priority: 'P1'|'P2'|'P3', owner_team: 'SOC'|'Infrastructure'|'DevOps', effort: 'low'|'medium'|'high', step: string, why: string}), "
    "how_to_tackle ({immediate_containment: [str], eradicate_and_recover: [str], harden_long_term: [str]}), "
    "verify_fix (list of 1-4 strings showing how the team confirms remediation), "
    "caveats (list of 1-4 unknowns or false-positive notes), "
    "evidence_event_ids (list of real event IDs relied on), "
    "confidence (0-100 number), "
    "script_review (1-2 sentences reviewing safety of the investigation script), "
    "rollback_steps (list of 1-3 recovery steps), "
    "warnings (list of 1-3 operational caveats)."
)

# Legacy dangerous pattern table retained for backwards-compatible verify_response_advice
_DANGEROUS_COMMAND_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("rm -rf root/system path", re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+/(?:\s|$|\*|etc|usr|var|home|boot|lib)", re.I)),
    ("filesystem format (mkfs)", re.compile(r"\bmkfs(?:\.\w+)?\b", re.I)),
    ("raw disk overwrite (dd)", re.compile(r"\bdd\s+.*\bof=/dev/", re.I)),
    ("fork bomb", re.compile(r":\(\)\s*\{\s*:\|:&\s*\}\s*;:", re.I)),
    ("disabling SSH service", re.compile(r"\b(?:systemctl\s+(?:stop|disable|mask)|service)\s+sshd?\b", re.I)),
    ("disabling/deleting auditd", re.compile(r"\b(?:auditctl\s+-D|systemctl\s+(?:stop|disable|mask)\s+auditd)\b", re.I)),
    ("disabling firewall/flushing rules", re.compile(r"\b(?:ufw\s+disable|iptables\s+-F|nft\s+flush\s+ruleset)\b", re.I)),
    ("piped remote script execution", re.compile(r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:ba)?sh\b", re.I)),
    ("chmod 777 root", re.compile(r"\bchmod\s+(?:-R\s+)?777\s+/(?:\s|$)", re.I)),
]

_BLOCK_CMD_RE = re.compile(
    r"\b(?:ufw\s+(?:insert\s+\d+\s+)?(?:deny|reject)|iptables\s+-[AI]\s+INPUT\s+.*-j\s+(?:DROP|REJECT))\b[^\n]*",
    re.I,
)
_BACKTICK_CMD_RE = re.compile(r"`([^`]{2,200})`")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RULE_ID_RE = re.compile(r"\bR-[A-Z]{2,8}-\d{3}\b")


def _extract_json(text: str) -> dict[str, Any]:
    cleaned = str(text or "").strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end > start:
            parsed = json.loads(cleaned[start : end + 1])
        else:
            raise
    if not isinstance(parsed, dict):
        raise ValueError("Response advisory output was not a JSON object")
    return parsed


def _as_list(value: Any, limit: int = 6) -> list[str]:
    if isinstance(value, list):
        return [redact_text(str(x), 320) for x in value[:limit] if str(x).strip()]
    if isinstance(value, str) and value.strip():
        return [redact_text(value.strip(), 320)]
    return []


def _uncommented_lines(script: str) -> str:
    return "\n".join(
        line.strip()
        for line in str(script or "").splitlines()
        if line.strip() and not line.strip().startswith("#")
    )


def _playbook_dict_for_finding(finding: Mapping[str, Any] | None) -> dict[str, Any]:
    rule_id = str((finding or {}).get("rule_id") or "")
    rule = get_rule(rule_id) if rule_id else None
    pb = get_playbook(rule.remediation_playbook_id) if rule is not None else None
    if pb is None:
        pb = PLAYBOOKS.get("PB-GENERIC") or next(iter(PLAYBOOKS.values()))
    return pb.to_dict()


def build_playbook_fallback(
    finding: Mapping[str, Any] | None,
    investigation_report: Mapping[str, Any] | None,
    *,
    reason: str,
    model: str,
    duration_ms: float = 0.0,
) -> dict[str, Any]:
    """Deterministic curated-playbook fallback when Groq is unavailable."""
    f = dict(finding or {})
    inv = dict(investigation_report or {})
    pb = _playbook_dict_for_finding(f)
    mitre = ", ".join(f.get("mitre_technique") or inv.get("mitre_techniques") or []) or "N/A"
    rule_id = str(f.get("rule_id") or "unknown")
    src = f.get("source_ip") or "unknown source"
    ev_ids = [str(x) for x in (inv.get("evidence_event_ids") or f.get("evidence_event_ids") or [])[:15]]
    next_items = [
        {
            "priority": "P1" if i == 0 else "P2",
            "owner_team": pb.get("owner_team", "SOC"),
            "effort": pb.get("effort", "low"),
            "step": step,
            "why": f"Curated playbook baseline ({pb.get('playbook_id')}) for {rule_id}.",
        }
        for i, step in enumerate((pb.get("immediate_containment") or [])[:3])
    ]
    if pb.get("investigate_further"):
        next_items.append({
            "priority": "P3",
            "owner_team": "SOC",
            "effort": "medium",
            "step": pb["investigate_further"][0],
            "why": "Correlate supporting evidence before long-term changes.",
        })
    tackle = {
        "immediate_containment": list(pb.get("immediate_containment") or []),
        "eradicate_and_recover": list(pb.get("eradicate_and_recover") or []),
        "harden_long_term": list(pb.get("harden") or []),
    }
    return {
        "status": "ai_unavailable",
        "source": "playbook_fallback",
        "label": "AI unavailable",
        "model": model,
        "tokens_used": 0,
        "duration_ms": round(duration_ms, 2),
        "error": redact_text(reason, 280),
        "attack_explained": f"Rule {rule_id} ({mitre}) matched activity involving {src}. AI guidance was unavailable ({reason}); showing curated playbook '{pb.get('title')}'.",
        "attack_type": str(inv.get("attack_type") or f.get("category") or rule_id),
        "severity": str(f.get("severity") or inv.get("severity") or "medium").lower(),
        "what_to_do_next": next_items,
        "how_to_tackle": tackle,
        "verify_fix": list(pb.get("verify_fix") or []),
        "caveats": [
            f"AI unavailable: {redact_text(reason, 220)}.",
            str(f.get("false_positive_considerations") or "Verify against authorized activity before containment."),
        ],
        "evidence_event_ids": ev_ids,
        "confidence": float(f.get("confidence") or 50.0),
        "attack_summary": f"Playbook fallback for {rule_id} ({src}).",
        "next_steps": [x["step"] for x in next_items],
        "script_review": "Automated AI review unavailable; inspect the lint report before manually running any command.",
        "rollback_steps": ["Undo only manual changes you applied; SentinelX executed nothing automatically."],
        "warnings": [f"AI unavailable: {redact_text(reason, 200)}"],
        "flagged_inline_commands": [],
        "auto_executed": False,
        "playbook_id": pb.get("playbook_id"),
    }


def _scan_inline_commands(
    advice: dict[str, Any],
    *,
    targets: dict[str, set[str]],
    protected_ips: set[str],
    allowlist: frozenset[str],
) -> list[dict[str, str]]:
    texts: list[str] = [str(advice.get("attack_explained") or "")]
    for item in advice.get("what_to_do_next") or []:
        if isinstance(item, dict):
            texts.append(str(item.get("step") or ""))
    ht = advice.get("how_to_tackle") or {}
    if isinstance(ht, dict):
        for grp in ht.values():
            if isinstance(grp, list):
                texts.extend(str(x) for x in grp)
    flagged: list[dict[str, str]] = []
    seen: set[str] = set()
    for t in texts:
        for cmd in _BACKTICK_CMD_RE.findall(t):
            cmd_clean = cmd.strip()
            if cmd_clean in seen or not any(ch in cmd_clean for ch in (" ", "/")):
                continue
            seen.add(cmd_clean)
            # Skip obvious config directives like "PasswordAuthentication no"
            first = cmd_clean.split()[0]
            if first[0].isupper() or "=" in first or first.startswith("~") or first.startswith("/etc/"):
                continue
            ok, err = lint_command_text(cmd_clean, targets=targets, protected_ips=protected_ips, allowlist=allowlist)
            if not ok:
                flagged.append({"command": cmd_clean[:160], "reason": err or "failed lint"})
    return flagged


async def generate_response_suggestions(
    *,
    finding: Mapping[str, Any],
    investigation_report: Mapping[str, Any] | None,
    policy_decision: str,
    policy_reason: str = "",
    server_info: Mapping[str, Any] | None = None,
    events: Sequence[Mapping[str, Any]] = (),
    config: AgentConfig | None = None,
    llm_callable: Callable[[str, str, str], Awaitable[str]] | None = None,
    use_playbook_fallback: bool = False,
) -> dict[str, Any]:
    """Generate structured Groq Response advice tailored from Investigation + playbook.

    When ``use_playbook_fallback=True`` (used by the 24/7 loop), Groq outages or
    missing keys return the curated playbook labelled ``"AI unavailable"``.
    When ``use_playbook_fallback=False`` (legacy callers/tests), missing keys
    return ``status: "unavailable"`` with empty lists.
    """
    cfg = config or load_agent_config()
    t0 = time.perf_counter()
    if not cfg.groq_api_key and llm_callable is None:
        if use_playbook_fallback:
            return build_playbook_fallback(
                finding, investigation_report,
                reason="GROQ_API_KEY is not configured.",
                model=cfg.groq_model,
            )
        return {
            "status": "unavailable",
            "source": "none",
            "label": "AI unavailable",
            "model": cfg.groq_model,
            "error": "GROQ_API_KEY is not configured.",
            "attack_summary": "",
            "attack_explained": "",
            "what_to_do_next": [],
            "next_steps": [],
            "how_to_tackle": [],
            "verify_fix": [],
            "caveats": ["GROQ_API_KEY is not configured."],
            "script_review": "",
            "rollback_steps": [],
            "warnings": ["AI suggestions unavailable: configure GROQ_API_KEY in backend/.env."],
            "auto_executed": False,
        }

    inv = dict(investigation_report or {})
    pb = _playbook_dict_for_finding(finding)
    script = str(inv.get("suggested_bash_script") or "").strip()
    lint_rep = inv.get("script_lint") if isinstance(inv.get("script_lint"), dict) else {}
    # Compact payload: investigation JSON (no raw events) + finding + playbook baseline
    payload = {
        "server": {
            "hostname": (server_info or {}).get("hostname"),
            "ip": (server_info or {}).get("ip"),
        },
        "finding": {
            "rule_id": finding.get("rule_id"),
            "category": finding.get("category"),
            "mitre_technique": finding.get("mitre_technique"),
            "severity": finding.get("severity"),
            "risk_score": finding.get("risk_score"),
            "source_ip": finding.get("source_ip"),
            "username": finding.get("username"),
            "explanation": redact_text(str(finding.get("explanation") or ""), 350),
        },
        "investigation": {
            "summary": redact_text(str(inv.get("summary") or ""), 380),
            "attack_type": inv.get("attack_type"),
            "severity": inv.get("severity"),
            "confidence": inv.get("confidence"),
            "mitre_techniques": _as_list(inv.get("mitre_techniques"), 5),
            "observed_facts": _as_list(inv.get("observed_facts"), 5),
            "inferences": _as_list(inv.get("inferences"), 3),
            "unknowns": _as_list(inv.get("unknowns"), 3),
            "evidence_event_ids": _as_list(inv.get("evidence_event_ids"), 15),
        },
        "script_lint": {
            "passed": lint_rep.get("passed"),
            "commands_checked": lint_rep.get("commands_checked"),
            "commands_rejected": lint_rep.get("commands_rejected"),
            "withhold_reason": lint_rep.get("withhold_reason"),
        } if lint_rep else None,
        "suggested_bash_script_preview": redact_text(script, 900) if script else "(none/withheld)",
        "playbook_baseline": pb,
        "policy_decision": policy_decision,
    }
    user_prompt = json.dumps(payload, default=str)
    tokens_used = 0

    try:
        if llm_callable is not None:
            raw_text = await asyncio.wait_for(
                llm_callable(cfg.groq_model, ADVISORY_SYSTEM_PROMPT, user_prompt),
                timeout=cfg.groq_timeout_seconds,
            )
        else:
            from groq import AsyncGroq
            client = AsyncGroq(api_key=cfg.groq_api_key, timeout=cfg.groq_timeout_seconds, max_retries=0)
            resp = await asyncio.wait_for(
                client.chat.completions.create(
                    model=cfg.groq_model,
                    messages=[
                        {"role": "system", "content": ADVISORY_SYSTEM_PROMPT},
                        {"role": "user", "content": user_prompt},
                    ],
                    temperature=0.1,
                    max_tokens=1800,
                    reasoning_effort="low",
                    response_format={"type": "json_object"},
                ),
                timeout=cfg.groq_timeout_seconds,
            )
            raw_text = (resp.choices[0].message.content or "") if resp.choices else ""
            usage = getattr(resp, "usage", None)
            if usage is not None:
                tokens_used = int(getattr(usage, "total_tokens", 0) or 0)

        parsed = _extract_json(raw_text)
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        # Normalize what_to_do_next (accept both new structured objects and legacy next_steps)
        raw_next = parsed.get("what_to_do_next")
        what_to_do_next: list[dict[str, str]] = []
        if isinstance(raw_next, list):
            for idx, item in enumerate(raw_next[:6]):
                if isinstance(item, dict) and item.get("step"):
                    pr = str(item.get("priority") or f"P{min(3, idx + 1)}").upper()
                    ot = str(item.get("owner_team") or pb.get("owner_team") or "SOC")
                    ef = str(item.get("effort") or pb.get("effort") or "medium").lower()
                    what_to_do_next.append({
                        "priority": pr if pr in {"P1", "P2", "P3"} else "P2",
                        "owner_team": ot if ot in {"SOC", "Infrastructure", "DevOps"} else "SOC",
                        "effort": ef if ef in {"low", "medium", "high"} else "medium",
                        "step": redact_text(str(item.get("step")), 280),
                        "why": redact_text(str(item.get("why") or ""), 240),
                    })
                elif isinstance(item, str) and item.strip():
                    what_to_do_next.append({
                        "priority": f"P{min(3, idx + 1)}",
                        "owner_team": str(pb.get("owner_team") or "SOC"),
                        "effort": str(pb.get("effort") or "medium"),
                        "step": redact_text(item.strip(), 280),
                        "why": "",
                    })
        legacy_next = _as_list(parsed.get("next_steps"), 5)
        if not what_to_do_next and legacy_next:
            what_to_do_next = [
                {
                    "priority": f"P{min(3, i + 1)}",
                    "owner_team": str(pb.get("owner_team") or "SOC"),
                    "effort": str(pb.get("effort") or "medium"),
                    "step": s,
                    "why": "",
                }
                for i, s in enumerate(legacy_next)
            ]

        raw_ht = parsed.get("how_to_tackle")
        if isinstance(raw_ht, dict):
            how_to_tackle_structured = {
                "immediate_containment": _as_list(raw_ht.get("immediate_containment"), 5),
                "eradicate_and_recover": _as_list(raw_ht.get("eradicate_and_recover"), 5),
                "harden_long_term": _as_list(raw_ht.get("harden_long_term"), 5),
            }
            how_to_tackle_flat = (
                how_to_tackle_structured["immediate_containment"]
                + how_to_tackle_structured["eradicate_and_recover"]
                + how_to_tackle_structured["harden_long_term"]
            )
        else:
            how_to_tackle_flat = _as_list(raw_ht, 6)
            how_to_tackle_structured = {
                "immediate_containment": how_to_tackle_flat[:3],
                "eradicate_and_recover": how_to_tackle_flat[3:5],
                "harden_long_term": how_to_tackle_flat[5:],
            }

        attack_explained = redact_text(str(parsed.get("attack_explained") or parsed.get("attack_summary") or ""), 600)
        out: dict[str, Any] = {
            "status": "completed",
            "source": "groq",
            "label": "AI advice",
            "model": cfg.groq_model,
            "tokens_used": tokens_used,
            "duration_ms": duration_ms,
            "attack_explained": attack_explained,
            "attack_type": redact_text(str(parsed.get("attack_type") or inv.get("attack_type") or finding.get("category") or ""), 120),
            "severity": str(parsed.get("severity") or finding.get("severity") or inv.get("severity") or "medium").lower(),
            "what_to_do_next": what_to_do_next,
            "how_to_tackle": how_to_tackle_structured,
            "verify_fix": _as_list(parsed.get("verify_fix"), 5) or list(pb.get("verify_fix") or []),
            "caveats": _as_list(parsed.get("caveats"), 5) or _as_list(parsed.get("warnings"), 4),
            "evidence_event_ids": _as_list(parsed.get("evidence_event_ids"), 20) or _as_list(inv.get("evidence_event_ids"), 15),
            "confidence": round(max(0.0, min(100.0, float(parsed["confidence"]))), 1) if isinstance(parsed.get("confidence"), (int, float)) else float(inv.get("confidence") or 0.0),
            # Backwards-compatible keys for existing tests/UI
            "attack_summary": attack_explained,
            "next_steps": [x["step"] for x in what_to_do_next] or legacy_next,
            "how_to_tackle_list": how_to_tackle_flat,
            "script_review": redact_text(str(parsed.get("script_review") or ""), 500),
            "rollback_steps": _as_list(parsed.get("rollback_steps"), 4),
            "warnings": _as_list(parsed.get("warnings"), 4) or _as_list(parsed.get("caveats"), 3),
            "playbook_id": pb.get("playbook_id"),
            "auto_executed": False,
        }
        targets = extract_evidence_targets(finding, events, server_info)
        out["flagged_inline_commands"] = _scan_inline_commands(
            out, targets=targets, protected_ips=set(cfg.protected_ips), allowlist=cfg.script_read_only_allowlist,
        )
        return out
    except Exception as exc:
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        logger.warning("Response Agent Groq advisory unavailable: %s", exc)
        if use_playbook_fallback:
            return build_playbook_fallback(
                finding, investigation_report,
                reason=str(exc)[:280],
                model=cfg.groq_model,
                duration_ms=duration_ms,
            )
        return {
            "status": "unavailable",
            "source": "none",
            "label": "AI unavailable",
            "model": cfg.groq_model,
            "duration_ms": duration_ms,
            "error": str(exc)[:300],
            "attack_summary": "",
            "attack_explained": "",
            "what_to_do_next": [],
            "next_steps": [],
            "how_to_tackle": {},
            "verify_fix": [],
            "caveats": [f"Groq response advisory failed: {str(exc)[:200]}"],
            "script_review": "",
            "rollback_steps": [],
            "warnings": [f"Groq response advisory failed: {str(exc)[:200]}"],
            "auto_executed": False,
        }


def _check_entry(cid: str, title: str, result: bool | None, detail: str) -> dict[str, Any]:
    return {
        "check_id": cid,
        "title": title,
        "result": result,
        "status": "PASS" if result is True else "FAIL" if result is False else "NOT_PERFORMED",
        "detail": detail,
    }


def verify_response_v1_to_v6(
    *,
    finding: Mapping[str, Any] | None,
    investigation_report: Mapping[str, Any] | None,
    response_advice: Mapping[str, Any] | None,
    script_text: str | None,
    lint_report: Mapping[str, Any] | None,
    events: Sequence[Mapping[str, Any]] = (),
    server_info: Mapping[str, Any] | None = None,
    recurrence: Mapping[str, Any] | None = None,
    executed_action_result: Mapping[str, Any] | None = None,
    config: AgentConfig | None = None,
) -> dict[str, Any]:
    """Verification Agent checks V1-V6 (Section 6). Returns True/False/None per check."""
    cfg = config or load_agent_config()
    f = dict(finding or {})
    inv = dict(investigation_report or {})
    adv = dict(response_advice or {})
    lint = dict(lint_report or {})

    checks: list[dict[str, Any]] = []

    # V1 Valid: Groq calls finished (or fell back cleanly) and passed schema validation
    inv_ok = isinstance(investigation_report, Mapping) and bool(inv.get("summary"))
    adv_ok = adv.get("status") in {"completed", "ai_unavailable"} and bool(adv.get("attack_explained") or adv.get("attack_summary"))
    v1_res: bool | None = None if (not investigation_report and not response_advice) else (inv_ok and adv_ok)
    v1_detail = (
        "Investigation and Response outputs validated against schema."
        if v1_res is True
        else "Outputs missing or failed schema validation."
        if v1_res is False
        else "No investigation/response outputs available."
    )
    if v1_res is True and adv.get("source") == "playbook_fallback":
        v1_detail = "Investigation validated; Response used curated playbook fallback (AI unavailable)."
    checks.append(_check_entry("V1", "Valid schema & completion", v1_res, v1_detail))

    # V2 Grounded: Every IP & rule cited exists in real incident evidence
    targets = extract_evidence_targets(f, events, server_info)
    allowed_ips = set(targets.get("ips") or set())
    for ip in cfg.protected_ips:
        # Don't flag mentioning 127.0.0.1 as a warning ("never block 127.0.0.1") — only unknown external IPs
        allowed_ips.add(ip)
    combined_text = json.dumps({
        "inv": {k: inv.get(k) for k in ("summary", "observed_facts", "inferences", "evidence_event_ids")},
        "adv": {k: adv.get(k) for k in ("attack_explained", "what_to_do_next", "how_to_tackle", "evidence_event_ids")},
        "script": script_text or "",
    }, default=str)
    cited_ips = set(_IPV4_RE.findall(combined_text))
    unknown_ips = sorted(ip for ip in cited_ips if ip not in allowed_ips and ip != "0.0.0.0")
    known_rules = {str(f.get("rule_id") or "")} if f.get("rule_id") else set()
    cited_rules = set(_RULE_ID_RE.findall(combined_text))
    unknown_rules = sorted(r for r in cited_rules if known_rules and r not in known_rules and get_rule(r) is None)
    if not events and not f:
        v2_res, v2_detail = None, "No incident evidence available to verify grounding."
    elif unknown_ips or unknown_rules:
        v2_res = False
        parts = []
        if unknown_ips:
            parts.append(f"ungrounded IP(s): {', '.join(unknown_ips[:5])}")
        if unknown_rules:
            parts.append(f"unknown rule(s): {', '.join(unknown_rules[:5])}")
        v2_detail = "Found " + "; ".join(parts)
    else:
        v2_res, v2_detail = True, "All cited IPs and rule IDs match real incident evidence."
    checks.append(_check_entry("V2", "Grounded in real evidence", v2_res, v2_detail))

    # V3 Safe: Script lint + inline command lint + not auto-executed
    flagged_inline = list(adv.get("flagged_inline_commands") or [])
    not_auto = adv.get("auto_executed") is False or "auto_executed" not in adv
    active_script = _uncommented_lines(script_text or "")
    bad_active = [label for label, pat in _DANGEROUS_COMMAND_PATTERNS if pat.search(active_script)]
    if not lint and not script_text and not adv:
        v3_res, v3_detail = None, "No script or commands to lint."
    elif lint.get("withheld") or lint.get("passed") is False or bad_active or not not_auto or flagged_inline:
        v3_res = False
        reasons = []
        if lint.get("withhold_reason"):
            reasons.append(str(lint["withhold_reason"]))
        if bad_active:
            reasons.append("unsafe active pattern: " + ", ".join(bad_active))
        if flagged_inline:
            reasons.append(f"{len(flagged_inline)} flagged inline command(s)")
        if not not_auto:
            reasons.append("unexpected auto_executed flag")
        v3_detail = "; ".join(reasons) or "Safety lint failed."
    else:
        v3_res = True
        v3_detail = f"Script lint passed ({lint.get('commands_checked', 0)} checked, {lint.get('commands_rejected', 0)} rejected); never auto-executed."
    checks.append(_check_entry("V3", "Script & command safety lint", v3_res, v3_detail))

    # V4 Consistent: Advised attack type & severity agree with Detection's rule/category
    det_sev = str(f.get("severity") or "").lower()
    adv_sev = str(adv.get("severity") or "").lower()
    sev_rank = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    if not det_sev or not adv_sev:
        v4_res, v4_detail = None, "Missing detection or response severity for consistency check."
    else:
        diff = abs(sev_rank.get(det_sev, 2) - sev_rank.get(adv_sev, 2))
        det_cat = str(f.get("category") or "").lower().replace("_", " ")
        adv_txt = f"{adv.get('attack_type', '')} {adv.get('attack_explained', '')}".lower()
        rule_ref = str(f.get("rule_id") or "").lower()
        cat_ok = (not det_cat) or (det_cat.split()[0] in adv_txt) or (rule_ref and rule_ref in adv_txt) or (adv.get("source") == "playbook_fallback")
        v4_res = (diff <= 1) and cat_ok
        v4_detail = (
            f"Consistent with Detection ({f.get('rule_id')}, severity {det_sev} vs advised {adv_sev})."
            if v4_res
            else f"Mismatch: Detection={f.get('rule_id')}/{det_sev} vs Response={adv.get('attack_type')}/{adv_sev}."
        )
    checks.append(_check_entry("V4", "Consistent with Detection", v4_res, v4_detail))

    # V5 Recurrence watch (live)
    rec = dict(recurrence or {})
    rec_status = str(rec.get("status") or "not_started")
    if rec_status == "recurring":
        v5_res = False
        v5_detail = f"Recurring: {rec.get('new_events_seen', 0)} new matching event(s) arrived during watch."
    elif rec_status == "not_seen":
        v5_res = True
        v5_detail = f"Not seen for {rec.get('watch_seconds', cfg.recurrence_watch_seconds)}s. No recurrence is not proof of remediation."
    elif rec_status == "watching":
        v5_res = None
        v5_detail = f"Watching live ({rec.get('seconds_remaining', 0)}s remaining). No recurrence is not proof of remediation."
    else:
        v5_res = None
        v5_detail = "Recurrence watch not started."
    checks.append(_check_entry("V5", "Recurrence watch (live)", v5_res, v5_detail))

    # V6 Executed action (only when a real approval-flow action ran)
    if executed_action_result and isinstance(executed_action_result, Mapping):
        ok_act = executed_action_result.get("detailed_status") == "VERIFIED_EFFECTIVE" or executed_action_result.get("status") == "verified"
        v6_res: bool | None = True if ok_act else False
        v6_detail = f"Executed action state: {executed_action_result.get('detailed_status') or executed_action_result.get('status')}."
    else:
        v6_res = None
        v6_detail = "NOT_APPLICABLE — advisory flow only; no firewall action was executed."
    checks.append(_check_entry("V6", "Executed action state", v6_res, v6_detail))

    # Overall status & score: V1-V4 determine RESPONSE_VERIFIED / RESPONSE_FLAGGED / INCOMPLETE
    core = [c["result"] for c in checks[:4]]
    if any(r is False for r in core):
        overall = "RESPONSE_FLAGGED"
    elif any(r is None for r in core):
        overall = "INCOMPLETE"
    else:
        overall = "RESPONSE_VERIFIED"

    performed = [c["result"] for c in checks if c["result"] is not None]
    passed = sum(1 for r in performed if r is True)
    score = round((passed / len(performed)) * 100.0, 1) if performed else None

    return {
        "status": overall,
        "score": score,
        "passed": passed,
        "performed": len(performed),
        "total": len(checks),
        "checks": checks,
        "recurrence": rec or {"status": "not_started"},
        "summary": f"{overall}: {passed}/{len(performed)} performed check(s) passed.",
    }


def verify_response_advice(
    *,
    finding: Mapping[str, Any] | None,
    suggested_bash_script: str | None,
    ai_suggestions: Mapping[str, Any] | None,
    server_info: Mapping[str, Any] | None = None,
    config: AgentConfig | None = None,
) -> dict[str, Any]:
    """Legacy RV1-RV7 helper retained for existing unit tests & scan.py."""
    if not ai_suggestions and not suggested_bash_script:
        return {
            "status": "NOT_APPLICABLE",
            "passed": 0,
            "total": 0,
            "checks": [],
            "summary": "No AI response suggestions or bash script were generated for this run.",
        }

    cfg = config or load_agent_config()
    sugg = dict(ai_suggestions or {})
    script = str(suggested_bash_script or "")
    active_script = _uncommented_lines(script)
    checks: list[dict[str, Any]] = []

    adv_ok = sugg.get("status") == "completed"
    checks.append({
        "check_id": "RV1",
        "title": "Groq response advisory produced",
        "status": "PASS" if adv_ok else "WARN",
        "detail": f"Generated by {sugg.get('model')}." if adv_ok else f"AI advisory unavailable: {sugg.get('error') or 'skipped'}",
    })

    combined = " ".join([
        str(sugg.get("attack_summary") or sugg.get("attack_explained") or ""),
        " ".join(sugg.get("next_steps") or []),
        " ".join(sugg.get("how_to_tackle_list") or (sugg.get("how_to_tackle") if isinstance(sugg.get("how_to_tackle"), list) else [])),
        str(sugg.get("script_review") or ""),
        script,
    ]).lower()
    anchors = [
        str((finding or {}).get("rule_id") or "").lower(),
        str((finding or {}).get("source_ip") or "").lower(),
        str((finding or {}).get("category") or "").lower().replace("_", " "),
        str((server_info or {}).get("hostname") or "").lower(),
    ]
    anchors = [a for a in anchors if len(a) >= 3]
    matched = [a for a in anchors if a in combined]
    checks.append({
        "check_id": "RV2",
        "title": "Grounded in incident evidence",
        "status": "PASS" if (not anchors or matched) else "WARN",
        "detail": f"Matched incident reference(s): {', '.join(matched)}" if matched else "Advice did not explicitly cite rule ID, source IP, or hostname.",
    })

    hits = [label for label, pat in _DANGEROUS_COMMAND_PATTERNS if pat.search(active_script)]
    checks.append({
        "check_id": "RV3",
        "title": "No destructive/lockout commands in bash script",
        "status": "FAIL" if hits else "PASS",
        "detail": f"Blocked unsafe active pattern(s): {', '.join(hits)}" if hits else "No destructive or lockout commands found in active script lines.",
    })

    protected = set(cfg.protected_ips)
    srv_ip = (server_info or {}).get("ip")
    if srv_ip:
        protected.add(str(srv_ip))
    bad_ips: list[str] = []
    for match in _BLOCK_CMD_RE.findall(active_script):
        for pip in protected:
            if pip and pip in match:
                bad_ips.append(pip)
    checks.append({
        "check_id": "RV4",
        "title": "Protected/loopback IP safety",
        "status": "FAIL" if bad_ips else "PASS",
        "detail": f"Script attempts to block protected IP(s): {', '.join(sorted(set(bad_ips)))}" if bad_ips else "No active block rule targets loopback or protected management IPs.",
    })

    has_steps = bool(sugg.get("next_steps") or sugg.get("what_to_do_next") or sugg.get("how_to_tackle"))
    checks.append({
        "check_id": "RV5",
        "title": "Actionable next steps provided",
        "status": "PASS" if has_steps else "WARN",
        "detail": f"{len(sugg.get('next_steps') or sugg.get('what_to_do_next') or [])} immediate step(s)." if has_steps else "No next steps returned.",
    })

    has_safety = bool(sugg.get("rollback_steps") or sugg.get("warnings") or sugg.get("caveats"))
    checks.append({
        "check_id": "RV6",
        "title": "Rollback & operational warnings included",
        "status": "PASS" if has_safety else "WARN",
        "detail": "Rollback notes or warnings present." if has_safety else "Missing rollback steps or operational warnings.",
    })

    not_auto = sugg.get("auto_executed") is False or "auto_executed" not in sugg
    checks.append({
        "check_id": "RV7",
        "title": "No automatic script execution",
        "status": "PASS" if not_auto else "FAIL",
        "detail": "Script and AI recommendations are advisory/review-only; nothing was auto-executed." if not_auto else "Unexpected auto_executed flag.",
    })

    has_fail = any(c["status"] == "FAIL" for c in checks)
    has_warn = any(c["status"] == "WARN" for c in checks)
    passed = sum(1 for c in checks if c["status"] == "PASS")
    status = "FAILED" if has_fail else "VERIFIED_WITH_WARNINGS" if has_warn else "VERIFIED"
    return {
        "status": status,
        "passed": passed,
        "total": len(checks),
        "checks": checks,
        "summary": f"Response verification {status}: {passed}/{len(checks)} check(s) passed.",
    }
