# SentinelX — Shared Agent Instructions (`AGENTS.md`)

**Mandatory rule for all AI agents:** Read [SentinelX_VM_Implementation_Handoff.md](SentinelX_VM_Implementation_Handoff.md) in full before planning or implementing any frontend, backend, or Ubuntu VM changes. Do not invent endpoints, schemas, metrics, or test results that contradict the handoff document.

---

## 1. Project Overview

SentinelX is an AI-assisted Linux security monitoring, incident investigation, controlled response, and independent verification platform. It monitors a real Ubuntu 22.04.5 LTS server, correlates SSH authentication logs, Linux Audit (`auditd`) records, and host metrics in a FastAPI backend, assists operators with AI triage, enforces human approval before dispatching predefined defensive actions, and verifies the resulting Linux system state independently.

---

## 2. End-to-End Architecture

```text
Ubuntu 22.04.5 VM (Monitoring Agent: collect_logs.py + collect_metrics.py + collect_audit.py)
   │  Outbound authenticated WSS / HTTPS (FastAPI-only)
   ▼
FastAPI Backend (Detection + Correlation + Risk Scoring + AI Investigation + Policy/Approvals)
   │  REST + Dashboard WebSocket                  │  Supabase PostgreSQL
   ▼                                              ▼
React Frontend (Command Centre, Incidents, AI Investigation, Response & Verification Centre)
```

- Detection, AI Investigation (Gemini/Groq), Human Approval policy, and Orchestration run in **FastAPI**, not on the Ubuntu VM and not in React.
- The Ubuntu VM hosts only the Python monitoring agent and (later) the strictly allowlisted local command executor and read-only state verifier.

---

## 3. Team Responsibilities

- **Rakesh — Frontend & Frontend Integration**
  - React, TypeScript, Vite, Tailwind CSS v4, `@tanstack/react-query`.
  - Dashboard UI/UX, interactive visualisations, Response & Verification UI, and REST/WebSocket client integration against FastAPI's documented contracts.
- **Shrav — Ubuntu Infrastructure & Backend**
  - Ubuntu 22.04.5 VMware environment, `auditd` rules, and Python monitoring collectors (`agent.py`).
  - FastAPI backend, Supabase PostgreSQL persistence, detection rules, AI investigation workflow, response policy/approval state, and independent Linux state verification.

---

## 4. Existing Technology Stack

- **Frontend (`frontend/`):** Vite (`^8.4.3`), React (`^19.3.1`), TypeScript (`~7.0.2`), Tailwind CSS v4 (`^4.3.5` via `@tailwindcss/vite`), `@tanstack/react-query` (`^5.108.9`), `lucide-react` (`^1.94.0`), `recharts` (`^3.11.3`), `oxlint` (`^1.97.0`), `pnpm`.
- **Ubuntu VM Agent:** Python `3.10.12`, `psutil`, `websockets`, `httpx`, `python-dotenv`, `auditd`, `rsyslog`.
- **Backend / Persistence (planned/in progress by backend owner):** FastAPI, Supabase PostgreSQL, Gemini/Groq API.

---

## 5. Frontend Development Conventions

- Preserve the dark SOC design system (`frontend/src/index.css` Tailwind v4 `@theme` tokens: `Inter` UI typography, `IBM Plex Mono` for technical values, cyan `#66E6FF` and violet `#9B8CFF` accents, restrained semantic severity colors).
- Use `lucide-react` for UI icons; avoid unnecessary third-party UI or routing dependencies unless explicitly approved.
- Maintain strict TypeScript (`verbatimModuleSyntax`, `erasableSyntaxOnly`, `noUnusedLocals`, `noUnusedParameters`) and pass `pnpm lint` (`oxlint`) with **0 warnings and 0 errors** and `pnpm build` (`tsc -b && vite build`).
- Keep presentation components decoupled from data sources and backend transports (`frontend/src/services/`, `frontend/src/types/`, `frontend/src/data/`).
- Keep top-level navigation focused and non-redundant (`Command Centre` `#overview`, `Live Monitoring` `#threat-activity`, `Incidents` `#incidents`, `AI Investigation` `#ai-investigation`, `Response Centre` `#response-status`), keeping `Server Health` as a compact section inside `Command Centre` rather than a separate navigation link or page.
- **Never expose internal teammate names or personal development-machine identifiers** (e.g., teammate names or personal VM hostnames) in user-facing product UI or product mock data. Keep internal coordination details in documentation only.

---

## 6. Backend Integration Boundaries

- React must communicate **only** with FastAPI via documented REST APIs and dashboard WebSockets.
- React must **never** connect directly to the Ubuntu VM or directly to Supabase.
- The Ubuntu monitoring agent must communicate **only** with FastAPI, never directly with React or Supabase.
- Never place AI provider API keys (`Gemini`, `Groq`), Supabase service keys, or privileged credentials in frontend code or the VM agent.
- Do not invent FastAPI endpoint URLs, WebSocket paths, or payload schemas; document proposed contracts in `SentinelX_VM_Implementation_Handoff.md` and wait for backend confirmation before wiring.

---

## 7. Real-Data & Non-Fabrication Requirements

- All existing demonstration datasets (`frontend/src/data/mockCommandCentre.ts`, `frontend/src/data/mockIncidents.ts`) must remain explicitly labeled `DEMO DATA` and isolated from production service layers.
- Never silently promote demo datasets into production data sources.
- **Do not fabricate** live server connectivity, pending approval records, approve/reject transitions, execution results, verification evidence, or arbitrary risk/confidence percentages.
- When FastAPI is disconnected or an integration contract is unavailable, the UI must display an honest disconnected/unavailable state with disabled execution/approval controls.
- Preserve original collector fields across the pipeline: `event_id`, `audit_event_id`, `hostname`, UTC timestamps, log source paths, and raw log lines.

---

## 8. Security & Approval Constraints

- Never allow arbitrary AI-generated shell commands to execute on the VM.
- Only predefined, allowlisted defensive action types with validated parameters may be dispatched after FastAPI verifies explicit human approval.
- All defensive actions must protect the VM's management SSH access and backend communication routes, enforce short TTL/expiry where applicable, and define a rollback path.
- Never run the full monitoring agent as root merely to read `/var/log/auth.log` or `/var/log/audit/audit.log` (`adm` group access is sufficient); isolate any future privileged execution behind a narrowly scoped allowlisted executor.

---

## 9. Explainability & Independent Verification Requirements

- UI and investigation workflows must explicitly distinguish **Confirmed Telemetry Facts** (directly observed in logs/audit/metrics) from **AI Investigation Hypotheses** (inferred correlations requiring review). Never present AI hypotheses as confirmed facts.
- Risk assessments and confidence scores must present supporting rationale and contributing factors.
- **A successful command exit code (`0`) is never sufficient proof of containment.** Independent verification must inspect the actual Linux system state (e.g., read-only `ufw` / `nftables` state) and report `verified`, `failed`, or `inconclusive` alongside observed evidence and UTC timestamp.

---

## 10. Handoff & Documentation Discipline

- Update `SentinelX_VM_Implementation_Handoff.md` after every completed milestone with exact files created/modified, implemented behavior, demo-only boundaries, limitations, actual lint/build/test results, and remaining cross-team integration dependencies.
- Do not create duplicate handoff documents.
- Never mark planned or mocked work as live-tested or backend-verified.
