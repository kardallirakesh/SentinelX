"""Final incident & scan report builder (structured JSON + Markdown rendering)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping, Sequence

from app.agents.playbooks import build_remediation_checklist
from app.agents.ufw_parser import MANUAL_REMOVAL_NOTE, manual_removal_command


def build_final_report(
    *,
    scan_id: str,
    monitoring_evidence: Mapping[str, Any],
    detection_result: Mapping[str, Any],
    investigation_report: Mapping[str, Any] | None = None,
    response_result: Mapping[str, Any] | None = None,
    verification_result: Mapping[str, Any] | None = None,
    integrity_audit: Mapping[str, Any] | None = None,
    approval_record: Mapping[str, Any] | None = None,
    response_advice_verification: Mapping[str, Any] | None = None,
    skipped_stages: Sequence[Mapping[str, Any]] = (),
    errors: Sequence[str] = (),
) -> tuple[dict[str, Any], str]:
    server = dict(monitoring_evidence.get("server") or {})
    window = dict(monitoring_evidence.get("window") or {})
    findings = list(detection_result.get("findings") or [])
    absent_telemetry = list(monitoring_evidence.get("absent_telemetry") or [])
    checklist = build_remediation_checklist(findings)

    threat_detected = bool(detection_result.get("threat_detected"))
    if investigation_report and isinstance(investigation_report.get("summary"), str):
        exec_summary = str(investigation_report["summary"])
    elif threat_detected:
        top = findings[0] if findings else {}
        exec_summary = (
            f"Detection flagged {len(findings)} finding(s) on {server.get('hostname', 'unknown')} "
            f"(top rule: {top.get('rule_id', 'unknown')}, severity: {detection_result.get('severity', 'unknown')}, "
            f"risk indicator: {detection_result.get('risk_score', 0)}). "
            + ("AI investigation was unavailable." if errors else "See findings and remediation checklist below.")
        )
    else:
        win_mins = window.get("minutes", "?")
        scope_label = (
            "across live telemetry (no time-window limit)"
            if win_mins == 0 or window.get("mode") == "live"
            else f"within the {win_mins}-minute window"
        )
        exec_summary = (
            f"No threats detected on {server.get('hostname', 'unknown')} {scope_label} "
            f"based on available telemetry. "
            f"{len(absent_telemetry)} rule(s) lacked telemetry and were reported as INSUFFICIENT TELEMETRY or NOT SUPPORTED."
        )

    observed_facts: list[str] = []
    inferences: list[str] = []
    unknowns: list[str] = []
    for f in findings:
        observed_facts.append(f"[{f.get('rule_id')}] {f.get('explanation')} (evidence IDs: {len(f.get('evidence_event_ids') or [])})")
        if f.get("missing_information"):
            unknowns.append(f"[{f.get('rule_id')}] {f.get('missing_information')}")
    if isinstance(investigation_report, dict):
        observed_facts.extend(str(x) for x in (investigation_report.get("observed_facts") or []))
        inferences.extend(str(x) for x in (investigation_report.get("inferences") or []))
        unknowns.extend(str(x) for x in (investigation_report.get("unknowns") or []))
    if absent_telemetry:
        unknowns.append(
            f"{len(absent_telemetry)} registry rule(s) had no telemetry in this window: "
            + ", ".join(str(m.get("rule_id")) for m in absent_telemetry[:12])
        )

    target_ip_for_removal: str | None = None
    if isinstance(response_result, Mapping):
        target_ip_for_removal = str(response_result.get("targetIp") or "") or None
    if not target_ip_for_removal and isinstance(verification_result, Mapping):
        exp = verification_result.get("expected")
        if isinstance(exp, Mapping):
            target_ip_for_removal = str(exp.get("ip") or "") or None
    removal_info = manual_removal_command(target_ip_for_removal)

    limitations = [
        "Risk scores and evidence support scores are weighted indicators, not attack probabilities.",
        "Aggregate CPU/memory/network metrics cannot attribute load to a specific process without per-process collectors.",
        "Commands in the remediation checklist are suggested text for human operators and are never executed automatically.",
        MANUAL_REMOVAL_NOTE,
    ]
    if removal_info.get("command"):
        limitations.append(f"Manual block removal command: {removal_info['command']}")
    if errors:
        limitations.extend(str(e) for e in errors)

    report: dict[str, Any] = {
        "scan_id": scan_id,
        "generated_at_utc": datetime.utcnow().isoformat() + "Z",
        "executive_summary": exec_summary,
        "scope": {
            "server_id": server.get("id"),
            "hostname": server.get("hostname"),
            "ip": server.get("ip"),
            "window": window,
            "present_telemetry_types": monitoring_evidence.get("present_telemetry_types", []),
            "missing_telemetry": absent_telemetry,
        },
        "timeline": list(investigation_report.get("timeline") or []) if isinstance(investigation_report, dict) else [],
        "findings": findings,
        "category_states": list(detection_result.get("category_states") or []),
        "observed_facts": observed_facts,
        "inferences": inferences,
        "unknowns": unknowns,
        "alternative_explanations": list(investigation_report.get("alternative_explanations") or []) if isinstance(investigation_report, dict) else [],
        "evidence_support": investigation_report.get("evidence_support") if isinstance(investigation_report, dict) else None,
        "response_proposal": dict(response_result) if isinstance(response_result, Mapping) else None,
        "suggested_bash_script": str((investigation_report or {}).get("suggested_bash_script") or "") if isinstance(investigation_report, Mapping) else "",
        "script_lint": dict((investigation_report or {}).get("script_lint")) if isinstance(investigation_report, Mapping) and isinstance((investigation_report or {}).get("script_lint"), Mapping) else None,
        "ai_response_suggestions": dict(response_result.get("ai_suggestions")) if isinstance(response_result, Mapping) and isinstance(response_result.get("ai_suggestions"), Mapping) else (dict(response_result) if isinstance(response_result, Mapping) and response_result.get("what_to_do_next") else None),
        "response_verification": dict(response_advice_verification) if isinstance(response_advice_verification, Mapping) else None,
        "ai_usage": {
            "investigation_model": (investigation_report or {}).get("_model") if isinstance(investigation_report, Mapping) else None,
            "response_model": (response_result.get("ai_suggestions") or {}).get("model") if isinstance(response_result, Mapping) and isinstance(response_result.get("ai_suggestions"), Mapping) else None,
            "response_tokens": (response_result.get("ai_suggestions") or {}).get("tokens_used") if isinstance(response_result, Mapping) and isinstance(response_result.get("ai_suggestions"), Mapping) else None,
            "response_duration_ms": (response_result.get("ai_suggestions") or {}).get("duration_ms") if isinstance(response_result, Mapping) and isinstance(response_result.get("ai_suggestions"), Mapping) else None,
            "playbook_fallback_used": ((response_result.get("ai_suggestions") or {}).get("source") == "playbook_fallback") if isinstance(response_result, Mapping) and isinstance(response_result.get("ai_suggestions"), Mapping) else False,
        },
        "approval_record": dict(approval_record) if isinstance(approval_record, Mapping) else None,
        "footer": "Prototype. Suggestions only.",
        "verification": dict(verification_result) if isinstance(verification_result, Mapping) else None,
        "manual_removal": removal_info,
        "integrity_audit": dict(integrity_audit) if isinstance(integrity_audit, Mapping) else None,
        "remediation_checklist": checklist,
        "skipped_stages": [dict(s) for s in skipped_stages],
        "limitations": limitations,
    }
    return report, render_report_markdown(report)


def render_report_markdown(report: Mapping[str, Any]) -> str:
    scope = dict(report.get("scope") or {})
    integrity = dict(report.get("integrity_audit") or {})
    lines = [
        f"# SentinelX Scan Report — {scope.get('hostname') or scope.get('server_id') or 'Unknown Server'}",
        "",
        f"**Scan ID:** `{report.get('scan_id')}`  ",
        f"**Generated:** `{report.get('generated_at_utc')}`  ",
        f"**Window:** {scope.get('window', {}).get('minutes', '?')} minutes  ",
        f"**Integrity Status:** {integrity.get('status', 'UNKNOWN')} (score: {integrity.get('score', 'N/A')})",
        "",
        "## Executive Summary",
        str(report.get("executive_summary") or ""),
        "",
        "## Findings",
    ]
    findings = list(report.get("findings") or [])
    if not findings:
        lines.append("- No threats detected from available telemetry.")
    else:
        for f in findings:
            mitre = ", ".join(f.get("mitre_technique") or [])
            lines.append(f"- **{f.get('rule_id')}** ({mitre}) — severity: `{f.get('severity')}`, risk indicator: `{f.get('risk_score')}` — {f.get('explanation')}")

    lines.extend(["", "## Observed Facts"])
    for item in report.get("observed_facts") or ["None recorded."]:
        lines.append(f"- {item}")

    lines.extend(["", "## Inferences"])
    for item in report.get("inferences") or ["None."]:
        lines.append(f"- {item}")

    lines.extend(["", "## Unknowns & Telemetry Gaps"])
    for item in report.get("unknowns") or ["None recorded."]:
        lines.append(f"- {item}")

    if report.get("suggested_bash_script"):
        lint = report.get("script_lint") or {}
        lint_line = (
            f"Lint: syntax_ok={lint.get('syntax_ok')}, checked={lint.get('commands_checked', 0)}, rejected={lint.get('commands_rejected', 0)}"
            if isinstance(lint, Mapping) and lint else ""
        )
        lines.extend(["", "## Suggested Bash Script (Review Only — Never Auto-Executed)"])
        if lint_line:
            lines.append(lint_line)
        lines.extend(["```bash", str(report["suggested_bash_script"]), "```"])

    adv = report.get("ai_response_suggestions")
    if isinstance(adv, Mapping) and (adv.get("status") in {"completed", "ai_unavailable"} or adv.get("what_to_do_next")):
        lines.extend(["", f"## Response Advice ({adv.get('label') or adv.get('source') or 'Groq'})"])
        if adv.get("attack_explained") or adv.get("attack_summary"):
            lines.append(str(adv.get("attack_explained") or adv.get("attack_summary")))
        for item in adv.get("what_to_do_next") or []:
            if isinstance(item, Mapping):
                lines.append(f"- [ ] **[{item.get('priority', 'P2')} · {item.get('owner_team', 'SOC')} · {item.get('effort', 'medium')}]** {item.get('step')} — {item.get('why', '')}")
            else:
                lines.append(f"- [ ] {item}")
        ht = adv.get("how_to_tackle")
        if isinstance(ht, Mapping):
            for k, title in (("immediate_containment", "Immediate Containment"), ("eradicate_and_recover", "Eradicate & Recover"), ("harden_long_term", "Harden Long Term")):
                grp = ht.get(k) or []
                if grp:
                    lines.append(f"### {title}")
                    for step in grp:
                        lines.append(f"- {step}")
        elif isinstance(ht, list):
            for step in ht:
                lines.append(f"- {step}")
        for vf in adv.get("verify_fix") or []:
            lines.append(f"- **Verify fix:** {vf}")
        for w in adv.get("caveats") or adv.get("warnings") or []:
            lines.append(f"- **Caveat:** {w}")
        for r in adv.get("rollback_steps") or []:
            lines.append(f"- **Rollback:** {r}")

    rv = report.get("response_verification")
    if isinstance(rv, Mapping) and rv.get("status") != "NOT_APPLICABLE":
        lines.extend(["", f"## Verification ({rv.get('status')}, score: {rv.get('score', 'N/A')})"])
        lines.append(str(rv.get("summary") or ""))
        for chk in rv.get("checks") or []:
            lines.append(f"- **[{chk.get('status')}] {chk.get('check_id')} {chk.get('title')}:** {chk.get('detail') or chk.get('evidence') or ''}")

    checklist = list(report.get("remediation_checklist") or [])
    if checklist:
        lines.extend(["", "## Remediation Checklist (Human-Suggested Only)"])
        for pb in checklist:
            lines.append(f"### {pb.get('playbook_id')}: {pb.get('title')} (Owner: {pb.get('owner_team')}, Priority: {pb.get('priority')}, Effort: {pb.get('effort')})")
            for step in pb.get("immediate_containment") or []:
                lines.append(f"- [ ] **Contain:** {step}")
            for step in pb.get("harden") or []:
                lines.append(f"- [ ] **Harden:** {step}")

    removal = dict(report.get("manual_removal") or {})
    if removal:
        lines.extend(["", "## Block Removal (Manual Only)", f"- {removal.get('note', MANUAL_REMOVAL_NOTE)}"])
        if removal.get("command"):
            lines.append(f"- Manual removal command: `{removal['command']}`")
        if removal.get("helper_command"):
            lines.append(f"- Helper command (on VM): `{removal['helper_command']}`")

    lines.extend(["", "## Limitations"])
    for lim in report.get("limitations") or []:
        lines.append(f"- {lim}")
    lines.extend(["", "---", str(report.get("footer") or "Prototype. Suggestions only.")])
    return "\n".join(lines)
