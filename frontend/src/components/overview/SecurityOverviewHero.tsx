import { FlaskConical } from 'lucide-react';
import type { SecurityPostureSummary } from '../../types/commandCentre';
import { CyberNetworkTopology } from './CyberNetworkTopology';

interface SecurityOverviewHeroProps {
  posture: SecurityPostureSummary;
}

const SCORE_RADIUS = 78;
const SCORE_CIRCUMFERENCE = 2 * Math.PI * SCORE_RADIUS;

/**
 * Hero overview presenting the simulated security posture score, connected server
 * status, active incident count, and the abstract cyber network topology.
 */
export function SecurityOverviewHero({ posture }: SecurityOverviewHeroProps) {
  const clampedScore = Math.max(0, Math.min(100, posture.score));
  const strokeDashoffset =
    SCORE_CIRCUMFERENCE * (1 - clampedScore / 100);

  return (
    <section
      id="overview"
      className="sx-reveal sx-delay-1 relative grid grid-cols-12 gap-gutter-xl items-center pb-gutter-lg"
    >
      {/* Left Column: Title, Demo Indicator, Posture Score & Core Metrics */}
      <div className="col-span-12 lg:col-span-6 flex flex-col gap-gutter-xl">
        <div className="flex flex-col gap-gutter-sm">
          {posture.isDemoData && (
            <div className="inline-flex items-center gap-2 self-start px-3 py-1 rounded-full bg-warning-container border border-outline-bright font-label text-label-sm text-on-warning-container">
              <FlaskConical className="w-3.5 h-3.5 text-warning shrink-0" aria-hidden="true" />
              <span>DEMO DATA · FastAPI Backend Not Connected</span>
            </div>
          )}

          <h1 className="font-display text-display-xl-mobile sm:text-display-xl text-on-background text-balance">
            Security Overview
          </h1>
          <p className="font-body text-body-md text-on-surface-muted max-w-prose text-pretty">
            Telemetry posture and monitored Linux infrastructure preview. Values below
            demonstrate the target FastAPI contract.
          </p>
        </div>

        {/* Security Score Gauge + Essential Posture Metrics */}
        <div className="flex flex-wrap sm:flex-nowrap items-center gap-gutter-xl">
          <div className="relative w-[184px] h-[184px] sm:w-[196px] sm:h-[196px] shrink-0 flex items-center justify-center">
            <svg
              viewBox="0 0 200 200"
              className="w-full h-full -rotate-90"
              role="img"
              aria-label={`Simulated security score ${posture.score} out of 100`}
            >
              <defs>
                <linearGradient
                  id="sxScoreGrad"
                  x1="0%"
                  y1="0%"
                  x2="100%"
                  y2="100%"
                >
                  <stop offset="0%" stopColor="#66E6FF" />
                  <stop offset="100%" stopColor="#9B8CFF" />
                </linearGradient>
              </defs>
              <circle
                cx="100"
                cy="100"
                r="92"
                fill="none"
                stroke="#1E2636"
                strokeWidth="1"
                strokeDasharray="2 6"
              />
              <circle
                cx="100"
                cy="100"
                r={SCORE_RADIUS}
                fill="none"
                stroke="#111722"
                strokeWidth="10"
              />
              <circle
                cx="100"
                cy="100"
                r={SCORE_RADIUS}
                fill="none"
                stroke="url(#sxScoreGrad)"
                strokeWidth="10"
                strokeLinecap="round"
                style={{
                  strokeDasharray: SCORE_CIRCUMFERENCE,
                  strokeDashoffset,
                  ['--sx-len' as string]: Math.round(SCORE_CIRCUMFERENCE),
                }}
                className="sx-draw-path"
              />
              <circle
                cx="100"
                cy="100"
                r="62"
                fill="none"
                stroke="#2D3952"
                strokeWidth="1"
                strokeDasharray="14 8"
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
              <span className="font-display text-display-lg-mobile sm:text-display-lg text-on-background tabular-nums leading-none">
                {posture.score.toFixed(1)}
              </span>
              <span className="font-label text-label-sm text-primary mt-1.5">
                {posture.postureLabel}
              </span>
            </div>
          </div>

          {/* Unboxed Posture Stack */}
          <div className="flex flex-col gap-gutter-lg pl-gutter-lg border-l border-outline">
            <div className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-on-surface-muted">
                Monitored Servers (Demo)
              </span>
              <div className="flex flex-wrap items-baseline gap-3">
                <span className="font-headline text-headline-lg text-on-background tabular-nums">
                  {posture.connectedServers} / {posture.totalServers}
                </span>
                <span className="font-mono text-mono-sm text-primary">
                  {posture.primaryHostname}
                </span>
              </div>
              <span className="font-mono text-mono-sm text-on-surface-muted">
                {posture.availabilityLabel} · awaiting FastAPI heartbeat
              </span>
            </div>

            <div className="flex flex-col gap-1.5">
              <span className="font-label text-label-sm text-on-surface-muted">
                Active Incidents (Demo)
              </span>
              <div className="flex items-center gap-3">
                <span className="font-headline text-headline-lg text-on-background tabular-nums">
                  {posture.activeIncidents}
                </span>
                {posture.criticalIncidents > 0 && (
                  <span
                    role="status"
                    className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-critical-container text-on-critical-container font-label text-label-sm"
                  >
                    <span className="w-1.5 h-1.5 rounded-full bg-critical" />
                    <span>{posture.criticalIncidents} Critical</span>
                  </span>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Right Column: Abstract Cyber Network */}
      <div className="col-span-12 lg:col-span-6">
        <CyberNetworkTopology primaryHostname={posture.primaryHostname} />
      </div>
    </section>
  );
}
