import { useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  Eye,
  MinusCircle,
  X,
  XCircle,
} from 'lucide-react';
import { apiDownload, apiRequest } from '../api/client';
import { Button, EmptyState, Panel, SeverityBadge } from './common';
import type { ResponseAction } from '../types/contracts';

const AGENT_DOT_COLORS: Array<{ key: string; label: string; color: string }> = [
  { key: 'monitor', label: 'Monitor', color: '#60A5FA' },
  { key: 'detection', label: 'Detection', color: '#22D3EE' },
  { key: 'investigation', label: 'Investigation', color: '#A78BFA' },
  { key: 'response', label: 'Response', color: '#FB923C' },
  { key: 'verification', label: 'Verification', color: '#34D399' },
];

export interface IncidentFeedItem {
  id: string;
  title: string;
  ruleName?: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'informational';
  riskScore: number;
  serverId: string;
  serverHostname?: string;
  sourceIp?: string;
  status: string;
  detectedAtUtc: string;
  updatedAtUtc?: string;
  agentStates?: Record<string, string>;
}

export interface ReportSummaryItem {
  incident_id: string;
  server_id: string;
  rule_id?: string | null;
  severity?: string | null;
  risk_score?: number | null;
  source_ip?: string | null;
  verification_status?: string | null;
  verification_score?: number | null;
  integrity_status?: string | null;
  script_available?: boolean;
  updated_at_utc?: string;
}

function asRec(v: unknown): Record<string, unknown> | null {
  return typeof v === 'object' && v !== null ? (v as Record<string, unknown>) : null;
}

function asStrList(v: unknown): string[] {
  return Array.isArray(v) ? v.map((x) => String(x)) : [];
}

function dotBg(state: string | undefined, activeColor: string): string {
  const s = String(state || '').toLowerCase();
  if (s === 'completed' || s === 'verified') return activeColor;
  if (s === 'failed') return '#F44E5E';
  if (s === 'running' || s === 'queued') return '#FBB064';
  return '#2A2A38';
}

export function IncidentFeedContainer({
  incidents,
  loading,
  pinnedId,
  onPin,
  onInvestigate,
  investigateDisabled,
}: {
  incidents: IncidentFeedItem[];
  loading: boolean;
  pinnedId: string | null;
  onPin: (id: string | null) => void;
  onInvestigate?: (inc: IncidentFeedItem) => void;
  investigateDisabled?: boolean;
}) {
  return (
    <Panel title={`Incident feed (${incidents.length})`}>
      {loading ? (
        <EmptyState title="Loading incidents" detail="Waiting for backend incident feed." />
      ) : !incidents.length ? (
        <EmptyState title="No threats detected" detail="No threats detected. The 24/7 watch is running." />
      ) : (
        <div className="netops-scrollbar max-h-56 overflow-auto">
          <table className="w-full text-left text-[12px]">
            <thead className="sticky top-0 border-b border-[#22222E] bg-[#121218] text-[11px] uppercase tracking-[0.04em] text-[#7E7E90]">
              <tr>
                <th className="py-2 pr-3 font-medium">Time</th>
                <th className="py-2 pr-3 font-medium">Severity</th>
                <th className="py-2 pr-3 font-medium">Rule</th>
                <th className="py-2 pr-3 font-medium">Source IP</th>
                <th className="py-2 pr-3 font-medium">Agents</th>
                <th className="py-2 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="text-[#D8D8E4]">
              {incidents.map((inc) => {
                const isPinned = pinnedId === inc.id;
                return (
                  <tr
                    key={inc.id}
                    onClick={() => onPin(isPinned ? null : inc.id)}
                    className={`cursor-pointer border-b border-[#1D1D28] transition-colors ${
                      isPinned ? 'bg-[#C4B5FD]/10' : 'hover:bg-[#171721]'
                    }`}
                  >
                    <td className="whitespace-nowrap py-2 pr-3 font-mono text-[#9E9EAE]">
                      {new Date(inc.updatedAtUtc || inc.detectedAtUtc).toLocaleTimeString()}
                    </td>
                    <td className="py-2 pr-3"><SeverityBadge severity={inc.severity} /></td>
                    <td className="whitespace-nowrap py-2 pr-3 font-mono text-white">{inc.ruleName ?? inc.title}</td>
                    <td className="whitespace-nowrap py-2 pr-3 font-mono">{inc.sourceIp ?? '—'}</td>
                    <td className="py-2 pr-3">
                      <div className="flex items-center gap-1.5" aria-label="Agent states">
                        {AGENT_DOT_COLORS.map((d) => (
                          <span
                            key={d.key}
                            title={`${d.label}: ${inc.agentStates?.[d.key] || 'waiting'}`}
                            className="h-2 w-2 rounded-full"
                            style={{ backgroundColor: dotBg(inc.agentStates?.[d.key], d.color) }}
                          />
                        ))}
                      </div>
                    </td>
                    <td className="py-2 text-right font-mono text-[11px]">
                      <div className="inline-flex items-center gap-2">
                        {onInvestigate && (
                          <button
                            type="button"
                            disabled={investigateDisabled}
                            onClick={(e) => {
                              e.stopPropagation();
                              onInvestigate(inc);
                            }}
                            title={investigateDisabled ? 'Wait for the active scan to finish' : 'Start a scan for this incident'}
                            className="rounded border border-[#2A2A3A] bg-[#16161F] px-2 py-0.5 text-[10.5px] text-[#C4B5FD] hover:border-[#C4B5FD]/60 disabled:cursor-not-allowed disabled:opacity-40"
                          >
                            Investigate
                          </button>
                        )}
                        <span className="text-[#C4B5FD]">{isPinned ? 'Pinned' : 'View'}</span>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

export function InvestigationContainer({
  incidentId,
  agentState,
  investigation,
  lintReport,
  scriptText,
  accessToken,
  onFilterEventId,
  highlighted,
}: {
  incidentId: string | null;
  agentState: string;
  investigation: unknown;
  lintReport: unknown;
  scriptText: string;
  accessToken?: string;
  onFilterEventId: (eid: string) => void;
  highlighted?: boolean;
}) {
  const [copied, setCopied] = useState(false);
  const [dlError, setDlError] = useState<string | null>(null);
  const inv = asRec(investigation);
  const lint = asRec(lintReport) ?? asRec(inv?.script_lint);
  const script = scriptText || (typeof inv?.suggested_bash_script === 'string' ? inv.suggested_bash_script : '');
  const withheld = Boolean(lint?.withheld) || lint?.passed === false;
  const model = typeof inv?._model === 'string' ? inv._model : null;
  const durMs = typeof inv?.duration_ms === 'number' ? `${Math.round(inv.duration_ms)} ms` : null;

  const copyScript = async () => {
    if (!script) return;
    try {
      await navigator.clipboard.writeText(script);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  };

  const downloadScript = async () => {
    if (!incidentId) return;
    setDlError(null);
    try {
      await apiDownload(`/incidents/${encodeURIComponent(incidentId)}/script`, `sentinelx-script-${incidentId}.sh`, accessToken);
    } catch (err) {
      setDlError(err instanceof Error ? err.message : 'Script download refused');
    }
  };

  return (
    <div id="container-investigation" className={highlighted ? 'rounded-[12px] ring-1 ring-[#A78BFA]/70' : ''}>
      <Panel
        title="Investigation · The Detective"
        actions={
          <div className="flex items-center gap-2 text-[11px]">
            {model && <span className="rounded-full border border-[#2A2A3A] bg-[#16161F] px-2 py-0.5 font-mono text-[#A78BFA]">{model}</span>}
            {durMs && <span className="font-mono text-[#8E8E9E]">{durMs}</span>}
          </div>
        }
      >
        {agentState === 'queued' ? (
          <EmptyState title="Queued for Groq" detail="Waiting for an available slot in the AI queue." />
        ) : agentState === 'running' ? (
          <div className="space-y-2 py-2">
            <div className="h-3 w-2/3 animate-pulse rounded bg-[#1F1F2B]" />
            <div className="h-3 w-full animate-pulse rounded bg-[#1F1F2B]" />
            <div className="h-3 w-4/5 animate-pulse rounded bg-[#1F1F2B]" />
          </div>
        ) : !inv ? (
          <EmptyState title="No investigation yet" detail="When Detection finds a threat, Groq investigates it and drafts a review-only bash script." />
        ) : (
          <div className="space-y-3 text-xs">
            <p className="text-[13px] text-[#E4E4EC]">{String(inv.summary || 'No summary reported.')}</p>
            <div className="flex flex-wrap items-center gap-1.5">
              {typeof inv.attack_type === 'string' && inv.attack_type && (
                <span className="rounded-full border border-[#A78BFA]/40 bg-[#A78BFA]/10 px-2.5 py-0.5 text-[11px] text-[#C4B5FD]">
                  {inv.attack_type}
                </span>
              )}
              {asStrList(inv.mitre_techniques).map((t) => (
                <span key={t} className="rounded-full border border-[#2A2A3A] bg-[#16161F] px-2 py-0.5 font-mono text-[11px] text-[#9E9EAE]">{t}</span>
              ))}
              {typeof inv.confidence === 'number' && (
                <span className="ml-auto font-mono text-[11px] text-[#9E9EAE]">Confidence: <span className="text-white">{inv.confidence}%</span></span>
              )}
              {asRec(inv.evidence_support)?.score !== undefined && (
                <span className="font-mono text-[11px] text-[#9E9EAE]">Evidence: <span className="text-white">{String(asRec(inv.evidence_support)?.score)}%</span></span>
              )}
            </div>

            <div className="grid gap-2 md:grid-cols-3">
              <div className="rounded-[8px] border border-[#22222E] bg-[#0B0B10] p-2.5">
                <p className="mb-1 text-[11px] font-medium text-[#4ADE80]">Observed facts</p>
                <ul className="space-y-1 text-[#D8D8E4]">
                  {asStrList(inv.observed_facts).length ? asStrList(inv.observed_facts).map((x, i) => <li key={i}>• {x}</li>) : <li className="text-[#7A7A8C]">None listed</li>}
                </ul>
              </div>
              <div className="rounded-[8px] border border-[#22222E] bg-[#0B0B10] p-2.5">
                <p className="mb-1 text-[11px] font-medium text-[#FBB064]">Inferences</p>
                <ul className="space-y-1 text-[#D8D8E4]">
                  {asStrList(inv.inferences).length ? asStrList(inv.inferences).map((x, i) => <li key={i}>• {x}</li>) : <li className="text-[#7A7A8C]">None listed</li>}
                </ul>
              </div>
              <div className="rounded-[8px] border border-[#22222E] bg-[#0B0B10] p-2.5">
                <p className="mb-1 text-[11px] font-medium text-[#9E9EAE]">Unknowns</p>
                <ul className="space-y-1 text-[#D8D8E4]">
                  {asStrList(inv.unknowns).length ? asStrList(inv.unknowns).map((x, i) => <li key={i}>• {x}</li>) : <li className="text-[#7A7A8C]">None listed</li>}
                </ul>
              </div>
            </div>

            {asStrList(inv.evidence_event_ids).length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] text-[#8E8E9E]">Evidence IDs:</span>
                {asStrList(inv.evidence_event_ids).slice(0, 8).map((eid) => (
                  <button
                    key={eid}
                    type="button"
                    onClick={() => onFilterEventId(eid)}
                    className="rounded border border-[#2A2A3A] bg-[#16161F] px-1.5 py-0.5 font-mono text-[10px] text-[#C4B5FD] hover:border-[#C4B5FD]/60"
                  >
                    {eid.slice(0, 12)}…
                  </button>
                ))}
              </div>
            )}

            <div className="space-y-1.5 rounded-[8px] border border-[#22222E] bg-[#0B0B10] p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium text-white">Investigation script</span>
                  {lint && (
                    <span className={`rounded-full px-2 py-0.5 font-mono text-[10px] ${
                      withheld ? 'border border-[#3A282D] bg-[#24161A] text-[#F44E5E]' : 'border border-[#1E4731] bg-[#13291E] text-[#4ADE80]'
                    }`}>
                      {withheld
                        ? 'Script withheld'
                        : `${lint.syntax_ok === true ? 'Syntax OK' : lint.syntax_ok === false ? 'Syntax FAIL' : 'Lint OK'} · ${String(lint.commands_checked ?? 0)} checked · ${String(lint.commands_rejected ?? 0)} rejected`}
                    </span>
                  )}
                </div>
                {!withheld && script && (
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => void copyScript()}
                      className="inline-flex items-center gap-1 rounded border border-[#2A2A3A] bg-[#16161F] px-2 py-1 text-[11px] text-[#E4E4EC] hover:border-[#3E3E52]"
                    >
                      <Copy className="h-3 w-3" />{copied ? 'Copied' : 'Copy'}
                    </button>
                    {incidentId && (
                      <button
                        type="button"
                        onClick={() => void downloadScript()}
                        className="inline-flex items-center gap-1 rounded border border-[#2A2A3A] bg-[#16161F] px-2 py-1 text-[11px] text-[#E4E4EC] hover:border-[#3E3E52]"
                      >
                        <Download className="h-3 w-3" />Download .sh
                      </button>
                    )}
                  </div>
                )}
              </div>
              <p className="text-[11px] text-[#8E8E9E]">Generated for review. SentinelX does not run this script.</p>
              {dlError && <p className="text-[11px] text-[#F44E5E]">{dlError}</p>}
              {withheld ? (
                <p className="text-[11px] text-[#F44E5E]">{String(lint?.withhold_reason || 'script withheld: failed safety lint')}</p>
              ) : script ? (
                <pre className="netops-scrollbar max-h-48 overflow-auto whitespace-pre rounded border border-[#1D1D28] bg-[#08080C] p-2.5 font-mono text-[11px] text-[#D8D8E4]">
                  {script}
                </pre>
              ) : (
                <p className="text-[11px] text-[#7A7A8C]">No script produced for this incident.</p>
              )}
            </div>
          </div>
        )}
      </Panel>
    </div>
  );
}

export function ResponseContainer({
  agentState,
  responseAdvice,
  legacyAction,
  onApprove,
  onReject,
  highlighted,
}: {
  agentState: string;
  responseAdvice: unknown;
  legacyAction: ResponseAction | null;
  onApprove: (a: ResponseAction) => void;
  onReject: (a: ResponseAction) => void;
  highlighted?: boolean;
}) {
  const [checked, setChecked] = useState<Record<number, boolean>>({});
  const [openGroup, setOpenGroup] = useState<string>('immediate_containment');
  const adv = asRec(responseAdvice);
  const ht = asRec(adv?.how_to_tackle);
  const model = typeof adv?.model === 'string' ? adv.model : null;
  const isFallback = adv?.source === 'playbook_fallback' || adv?.status === 'ai_unavailable';
  const nextSteps = Array.isArray(adv?.what_to_do_next) ? adv.what_to_do_next : [];

  return (
    <div id="container-response" className={highlighted ? 'rounded-[12px] ring-1 ring-[#FB923C]/70' : ''}>
      <Panel
        title="Response · The Bouncer"
        actions={
          <div className="flex items-center gap-2 text-[11px]">
            {isFallback && (
              <span className="rounded-full border border-[#3E301F] bg-[#241B11] px-2 py-0.5 text-[#FBB064]">AI unavailable</span>
            )}
            {model && !isFallback && (
              <span className="rounded-full border border-[#2A2A3A] bg-[#16161F] px-2 py-0.5 font-mono text-[#FB923C]">{model}</span>
            )}
          </div>
        }
      >
        <p className="mb-3 rounded-[8px] border border-[#22222E] bg-[#0B0B10] px-3 py-1.5 text-[11px] text-[#9E9EAE]">
          Suggestions only. Nothing is executed automatically.
        </p>
        {agentState === 'running' ? (
          <div className="space-y-2 py-2">
            <div className="h-3 w-1/2 animate-pulse rounded bg-[#1F1F2B]" />
            <div className="h-3 w-full animate-pulse rounded bg-[#1F1F2B]" />
          </div>
        ) : !adv ? (
          <EmptyState title="Waiting for investigation" detail="Attack-specific Groq suggestions appear here right after Investigation finishes." />
        ) : (
          <div className="space-y-3 text-xs">
            <div>
              <p className="mb-1 text-[11px] font-medium text-[#8E8E9E]">Attack explained</p>
              <p className="text-[13px] text-[#E4E4EC]">{String(adv.attack_explained || adv.attack_summary || '—')}</p>
            </div>

            {nextSteps.length > 0 && (
              <div>
                <p className="mb-1.5 text-[11px] font-medium text-[#8E8E9E]">What to do next</p>
                <ol className="space-y-1.5">
                  {nextSteps.map((raw, idx) => {
                    const it = asRec(raw);
                    const stepText = typeof raw === 'string' ? raw : String(it?.step ?? '');
                    return (
                      <li key={idx} className="flex items-start gap-2 rounded-[8px] border border-[#22222E] bg-[#0B0B10] p-2">
                        <input
                          type="checkbox"
                          checked={Boolean(checked[idx])}
                          onChange={() => setChecked((c) => ({ ...c, [idx]: !c[idx] }))}
                          className="mt-0.5 accent-[#CBC0FF]"
                        />
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {Boolean(it?.priority) && <span className="rounded border border-[#2A2A3A] bg-[#16161F] px-1.5 py-0.5 font-mono text-[10px] text-[#CBC0FF]">{String(it?.priority)}</span>}
                            {Boolean(it?.owner_team) && <span className="rounded border border-[#2A2A3A] bg-[#16161F] px-1.5 py-0.5 text-[10px] text-[#9E9EAE]">{String(it?.owner_team)}</span>}
                            {Boolean(it?.effort) && <span className="rounded border border-[#2A2A3A] bg-[#16161F] px-1.5 py-0.5 text-[10px] text-[#8E8E9E]">{String(it?.effort)}</span>}
                          </div>
                          <p className={`mt-1 ${checked[idx] ? 'line-through text-[#7A7A8C]' : 'text-[#E4E4EC]'}`}>{stepText}</p>
                          {Boolean(it?.why) && <p className="mt-0.5 text-[11px] text-[#8E8E9E]">{String(it?.why)}</p>}
                        </div>
                      </li>
                    );
                  })}
                </ol>
              </div>
            )}

            {ht && (
              <div className="space-y-1.5">
                <p className="text-[11px] font-medium text-[#8E8E9E]">How to tackle it</p>
                {([
                  ['immediate_containment', 'Immediate containment'],
                  ['eradicate_and_recover', 'Eradicate and recover'],
                  ['harden_long_term', 'Harden long term'],
                ] as const).map(([key, label]) => {
                  const items = asStrList(ht[key]);
                  if (!items.length) return null;
                  const open = openGroup === key;
                  return (
                    <div key={key} className="rounded-[8px] border border-[#22222E] bg-[#0B0B10]">
                      <button
                        type="button"
                        onClick={() => setOpenGroup(open ? '' : key)}
                        className="flex w-full items-center justify-between px-3 py-2 text-left text-[12px] text-[#E4E4EC]"
                      >
                        <span>{label} ({items.length})</span>
                        {open ? <ChevronDown className="h-3.5 w-3.5 text-[#8E8E9E]" /> : <ChevronRight className="h-3.5 w-3.5 text-[#8E8E9E]" />}
                      </button>
                      {open && (
                        <ul className="space-y-1 border-t border-[#1D1D28] px-3 py-2 text-[#D8D8E4]">
                          {items.map((x, i) => <li key={i}>• {x}</li>)}
                        </ul>
                      )}
                    </div>
                  );
                })}
              </div>
            )}

            {asStrList(adv.verify_fix).length > 0 && (
              <div>
                <p className="mb-1 text-[11px] font-medium text-[#8E8E9E]">How to verify the fix</p>
                <ul className="space-y-1 text-[#D8D8E4]">{asStrList(adv.verify_fix).map((x, i) => <li key={i}>• {x}</li>)}</ul>
              </div>
            )}

            {asStrList(adv.caveats).length > 0 && (
              <div>
                <p className="mb-1 text-[11px] font-medium text-[#FBB064]">Caveats</p>
                <ul className="space-y-1 text-[#9E9EAE]">{asStrList(adv.caveats).map((x, i) => <li key={i}>• {x}</li>)}</ul>
              </div>
            )}

            {legacyAction && legacyAction.approvalStatus === 'pending' && (
              <details className="rounded-[8px] border border-[#22222E] bg-[#0B0B10] p-2.5">
                <summary className="cursor-pointer text-[11px] text-[#8E8E9E]">Legacy action proposal ({legacyAction.sourceIp})</summary>
                <div className="mt-2 flex gap-2">
                  <Button variant="approve" onClick={() => onApprove(legacyAction)}>Approve</Button>
                  <Button variant="danger" onClick={() => onReject(legacyAction)}>Reject</Button>
                </div>
              </details>
            )}
          </div>
        )}
      </Panel>
    </div>
  );
}

export function VerificationContainer({
  verification,
  integrityAudit,
  highlighted,
}: {
  verification: unknown;
  integrityAudit: unknown;
  highlighted?: boolean;
}) {
  const ver = asRec(verification);
  const ia = asRec(integrityAudit) ?? asRec(ver?.integrity_audit);
  const checks = Array.isArray(ver?.checks) ? ver.checks : [];
  const rec = asRec(ver?.recurrence);
  const icChecks = Array.isArray(ia?.checks) ? [...ia.checks] : [];
  icChecks.sort((a, b) => {
    const sa = String(asRec(a)?.status || '');
    const sb = String(asRec(b)?.status || '');
    const rank = (s: string) => (s === 'FAIL' ? 0 : s === 'UNKNOWN' ? 1 : 2);
    return rank(sa) - rank(sb);
  });

  const icon = (st: string) =>
    st === 'PASS' ? <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#4ADE80]" /> :
    st === 'FAIL' ? <XCircle className="h-3.5 w-3.5 shrink-0 text-[#F44E5E]" /> :
    <MinusCircle className="h-3.5 w-3.5 shrink-0 text-[#8E8E9E]" />;

  return (
    <div id="container-verification" className={highlighted ? 'rounded-[12px] ring-1 ring-[#34D399]/70' : ''}>
      <Panel
        title="Verification · The Proof Checker"
        actions={
          ver?.score !== undefined && ver?.score !== null ? (
            <span className="rounded-full border border-[#2A2A3A] bg-[#16161F] px-2 py-0.5 font-mono text-[11px] text-[#E4E4EC]">
              Score {String(ver.score)}%
            </span>
          ) : null
        }
      >
        {!ver && !ia ? (
          <EmptyState title="No verification yet" detail="V1-V6 checks and the integrity audit appear here after Response finishes." />
        ) : (
          <div className="space-y-3 text-xs">
            {checks.length > 0 && (
              <div className="space-y-1.5">
                {checks.map((raw, i) => {
                  const c = asRec(raw);
                  const st = String(c?.status || 'NOT_PERFORMED');
                  return (
                    <div key={i} className="flex items-start gap-2 rounded-[8px] border border-[#22222E] bg-[#0B0B10] p-2">
                      {icon(st)}
                      <div className="min-w-0">
                        <p className="font-medium text-[#E4E4EC]">{String(c?.check_id || '')} {String(c?.title || '')} <span className="ml-1 font-mono text-[10px] text-[#8E8E9E]">{st}</span></p>
                        <p className="text-[11px] text-[#8E8E9E]">{String(c?.detail || '')}</p>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {rec && Boolean(rec.status) && rec.status !== 'not_started' ? (
              <p className="rounded-[8px] border border-[#22222E] bg-[#0B0B10] px-3 py-2 text-[11px] text-[#D8D8E4]">
                Recurrence watch:{' '}
                <span className={rec.status === 'recurring' ? 'text-[#F44E5E]' : rec.status === 'not_seen' ? 'text-[#4ADE80]' : 'text-[#FBB064]'}>
                  {rec.status === 'watching'
                    ? `watching (${String(rec.seconds_remaining ?? 0)}s remaining)`
                    : rec.status === 'recurring'
                      ? `recurring (${String(rec.new_events_seen ?? 0)} new)`
                      : `not seen for ${String(rec.watch_seconds ?? 120)}s`}
                </span>
                {' · '}No recurrence is not proof of remediation.
              </p>
            ) : null}

            {ia && (
              <div className="space-y-1">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-medium text-[#8E8E9E]">Integrity audit</span>
                  <span className={`rounded-full px-2 py-0.5 font-mono text-[10px] ${
                    ia.status === 'HEALTHY' ? 'bg-[#13291E] text-[#4ADE80]' : ia.status === 'INTERRUPTED' ? 'bg-[#24161A] text-[#F44E5E]' : 'bg-[#241B11] text-[#FBB064]'
                  }`}>
                    {String(ia.status || 'UNKNOWN')}
                  </span>
                </div>
                <div className="netops-scrollbar max-h-40 space-y-1 overflow-auto">
                  {icChecks.map((raw, i) => {
                    const c = asRec(raw);
                    const st = String(c?.status || 'UNKNOWN');
                    return (
                      <div key={i} className="flex items-start gap-2 text-[11px]">
                        {icon(st)}
                        <span className="text-[#9E9EAE]"><span className="text-[#E4E4EC]">{String(c?.check_id || '')}</span> {String(c?.evidence || '')}</span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        )}
      </Panel>
    </div>
  );
}

export function ReportsContainer({
  reports,
  severityFilter,
  onSeverityFilter,
  accessToken,
}: {
  reports: ReportSummaryItem[];
  severityFilter: string;
  onSeverityFilter: (v: string) => void;
  accessToken?: string;
}) {
  const [previewTitle, setPreviewTitle] = useState<string | null>(null);
  const [previewMd, setPreviewMd] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const openPreview = async (r: ReportSummaryItem) => {
    setErr(null);
    try {
      const resp = await fetch(`${window.location.origin}/api/v1/incidents/${encodeURIComponent(r.incident_id)}/report?format=md`, {
        headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : undefined,
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      setPreviewTitle(`${r.rule_id || 'Report'} · ${r.incident_id.slice(0, 8)}`);
      setPreviewMd(await resp.text());
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Preview unavailable');
    }
  };

  const dl = async (path: string, fallback: string) => {
    setErr(null);
    try {
      await apiDownload(path, fallback, accessToken);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Download failed');
    }
  };

  const latest = reports[0];

  return (
    <>
      <Panel
        title="Reports"
        actions={
          <div className="flex items-center gap-2">
            <select
              value={severityFilter}
              onChange={(e) => onSeverityFilter(e.target.value)}
              aria-label="Filter reports by severity"
              className="netops-input h-7 rounded-[6px] px-2 text-[11px]"
            >
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            {latest && (
              <button
                type="button"
                onClick={() => void dl(`/incidents/${encodeURIComponent(latest.incident_id)}/report?format=md`, `sentinelx-report-${latest.incident_id}.md`)}
                className="inline-flex h-7 items-center gap-1 rounded-[6px] bg-[#CBC0FF] px-2.5 text-[11px] font-semibold text-[#111018] hover:bg-[#DCD3FF]"
              >
                <Download className="h-3 w-3" />Download latest
              </button>
            )}
          </div>
        }
      >
        {err && <p className="mb-2 text-xs text-[#F44E5E]">{err}</p>}
        {!reports.length ? (
          <EmptyState title="No reports yet" detail="Reports appear here after a threat is investigated." />
        ) : (
          <div className="netops-scrollbar max-h-72 space-y-2 overflow-auto text-xs">
            {reports.map((r) => (
              <div key={r.incident_id} className="rounded-[8px] border border-[#22222E] bg-[#0B0B10] p-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={(['critical', 'high', 'medium', 'low', 'informational'].includes(String(r.severity || '').toLowerCase()) ? String(r.severity).toLowerCase() : 'informational') as 'critical' | 'high' | 'medium' | 'low' | 'informational'} />
                    <span className="font-mono text-white">{r.rule_id || 'Incident'}</span>
                    <span className="font-mono text-[10px] text-[#8E8E9E]">{r.incident_id.slice(0, 8)}</span>
                  </div>
                  <span className="font-mono text-[10px] text-[#8E8E9E]">
                    {r.updated_at_utc ? new Date(r.updated_at_utc).toLocaleTimeString() : ''}
                  </span>
                </div>
                <div className="mt-2 flex flex-wrap items-center gap-1.5">
                  {r.verification_status && (
                    <span className="rounded border border-[#2A2A3A] bg-[#16161F] px-1.5 py-0.5 font-mono text-[10px] text-[#9E9EAE]">{r.verification_status}</span>
                  )}
                  <div className="ml-auto flex flex-wrap gap-1">
                    <button type="button" onClick={() => void openPreview(r)} className="inline-flex items-center gap-1 rounded border border-[#2A2A3A] bg-[#16161F] px-2 py-1 text-[10px] text-[#E4E4EC] hover:border-[#3E3E52]"><Eye className="h-3 w-3" />Preview</button>
                    <button type="button" onClick={() => void dl(`/incidents/${encodeURIComponent(r.incident_id)}/report?format=md`, `sentinelx-report-${r.incident_id}.md`)} className="rounded border border-[#2A2A3A] bg-[#16161F] px-2 py-1 text-[10px] text-[#E4E4EC] hover:border-[#3E3E52]">.md</button>
                    <button type="button" onClick={() => void dl(`/incidents/${encodeURIComponent(r.incident_id)}/report?format=json`, `sentinelx-report-${r.incident_id}.json`)} className="rounded border border-[#2A2A3A] bg-[#16161F] px-2 py-1 text-[10px] text-[#E4E4EC] hover:border-[#3E3E52]">.json</button>
                    {r.script_available && (
                      <button type="button" onClick={() => void dl(`/incidents/${encodeURIComponent(r.incident_id)}/script`, `sentinelx-script-${r.incident_id}.sh`)} className="rounded border border-[#2A2A3A] bg-[#16161F] px-2 py-1 text-[10px] text-[#C4B5FD] hover:border-[#C4B5FD]/60">.sh</button>
                    )}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>

      {previewMd !== null && (
        <div role="dialog" aria-modal="true" aria-label="Report preview" className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-[2px]">
          <div className="flex max-h-[85vh] w-full max-w-3xl flex-col rounded-[12px] border border-[#2A2A3A] bg-[#121218] shadow-2xl">
            <div className="flex items-center justify-between border-b border-[#22222E] px-5 py-3">
              <h2 className="text-[14px] font-semibold text-white">{previewTitle}</h2>
              <button type="button" onClick={() => setPreviewMd(null)} className="rounded p-1 text-[#8E8E9E] hover:text-white"><X className="h-4 w-4" /></button>
            </div>
            <pre className="netops-scrollbar overflow-auto whitespace-pre-wrap p-5 font-mono text-xs text-[#D8D8E4]">{previewMd}</pre>
          </div>
        </div>
      )}
    </>
  );
}

export function fetchIncidentArtifacts(incidentId: string, accessToken?: string) {
  return Promise.all([
    apiRequest<Record<string, unknown>>(`/incidents/${encodeURIComponent(incidentId)}/investigation`, accessToken).catch(() => null),
    apiRequest<{ advice?: unknown; script_lint?: unknown }>(`/incidents/${encodeURIComponent(incidentId)}/response`, accessToken).catch(() => null),
    apiRequest<{ verification?: unknown; integrity_audit?: unknown }>(`/incidents/${encodeURIComponent(incidentId)}/verification`, accessToken).catch(() => null),
  ]);
}
