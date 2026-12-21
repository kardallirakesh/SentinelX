import { useRef, useState } from 'react';
import type {
  ThreatRangeDataset,
  ThreatTimeRange,
} from '../../types/commandCentre';

interface ThreatActivityChartProps {
  datasets: Record<ThreatTimeRange, ThreatRangeDataset>;
}

const TIME_RANGES: ThreatTimeRange[] = ['1h', '6h', '24h', '7d'];
const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'] as const;

function getYAtSvgX(pathEl: SVGPathElement | null, targetX: number): number {
  if (!pathEl) return 150;
  const totalLen = pathEl.getTotalLength();
  let lo = 0;
  let hi = totalLen;

  for (let i = 0; i < 14; i += 1) {
    const mid = (lo + hi) * 0.5;
    const pt = pathEl.getPointAtLength(mid);
    if (pt.x < targetX) {
      lo = mid;
    } else {
      hi = mid;
    }
  }

  return pathEl.getPointAtLength((lo + hi) * 0.5).y;
}

function formatEventsPerMin(svgY: number, maxEventsPerMin: number): string {
  const norm = Math.max(0.04, Math.min(1, (205 - svgY) / 175));
  return `${Math.round(norm * maxEventsPerMin).toLocaleString('en-US')} ev/m`;
}

function formatCursorTime(dataset: ThreatRangeDataset, pct: number): string {
  if (dataset.mode === 'week') {
    const dayIndex = Math.min(6, Math.floor(pct * 7));
    const hour = String(Math.floor(((pct * 7) % 1) * 24)).padStart(2, '0');
    return `${WEEKDAYS[dayIndex]} · ${hour}:00 UTC`;
  }

  const totalMins =
    (dataset.startMinutesUtc + Math.round(pct * dataset.spanMinutes)) % 1440;
  const hours = String(Math.floor(totalMins / 60)).padStart(2, '0');
  const mins = String(totalMins % 60).padStart(2, '0');
  return `${hours}:${mins} UTC`;
}

interface ScrubberSnapshot {
  svgX: number;
  yCyan: number;
  yViolet: number;
  tooltipLeft: number;
}

/**
 * Interactive dual-series Threat Activity waveform displaying simulated
 * baseline vs. suspicious event velocity with timeframe tabs and scrubber tooltip.
 */
export function ThreatActivityChart({ datasets }: ThreatActivityChartProps) {
  const [selectedRange, setSelectedRange] = useState<ThreatTimeRange>('24h');
  const [showBaseline, setShowBaseline] = useState(true);
  const [showSuspicious, setShowSuspicious] = useState(true);
  const [scrubber, setScrubber] = useState<ScrubberSnapshot | null>(null);

  const containerRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const cyanLineRef = useRef<SVGPathElement | null>(null);
  const violetLineRef = useRef<SVGPathElement | null>(null);

  const activeData = datasets[selectedRange];

  const inspectAtSvgX = (rawSvgX: number) => {
    const clamped = Math.max(0, Math.min(1280, rawSvgX));
    const yCyan = getYAtSvgX(cyanLineRef.current, clamped);
    const yViolet = getYAtSvgX(violetLineRef.current, clamped);
    const containerWidth =
      containerRef.current?.getBoundingClientRect().width ?? 900;
    const pixelX = (clamped / 1280) * containerWidth;
    const flipLeft = pixelX > containerWidth * 0.68;
    const tooltipLeft = flipLeft
      ? Math.max(16, pixelX - 236)
      : Math.min(Math.max(16, containerWidth - 236), pixelX + 18);

    setScrubber({
      svgX: clamped,
      yCyan,
      yViolet,
      tooltipLeft,
    });
  };

  const handleRangeChange = (range: ThreatTimeRange) => {
    setSelectedRange(range);
    setScrubber(null);
  };

  const handlePointerMove = (event: React.PointerEvent<SVGSVGElement>) => {
    const svg = svgRef.current;
    if (!svg) return;
    const rect = svg.getBoundingClientRect();
    if (!rect.width) return;

    const svgX = ((event.clientX - rect.left) / rect.width) * 1280;
    inspectAtSvgX(svgX);
  };

  const clampedX = scrubber?.svgX ?? 0;
  const yCyan = scrubber?.yCyan ?? 100;
  const yViolet = scrubber?.yViolet ?? 150;
  const tooltipLeft = scrubber?.tooltipLeft ?? 16;

  const nearCritical =
    scrubber !== null && Math.abs(clampedX - activeData.criticalMarker.x) < 26;
  const nearWarning =
    scrubber !== null &&
    !nearCritical &&
    Math.abs(clampedX - activeData.warningMarker.x) < 24;

  const activeMarker = nearCritical
    ? activeData.criticalMarker
    : nearWarning
      ? activeData.warningMarker
      : null;

  return (
    <section
      id="threat-activity"
      className="sx-reveal sx-delay-2 flex flex-col gap-gutter-lg"
    >
      <div className="flex flex-wrap items-end justify-between gap-gutter-md">
        <div className="flex flex-col gap-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="font-headline text-headline-lg text-on-background">
              Threat Activity
            </h2>
            <span className="font-mono text-mono-sm px-2 py-0.5 rounded bg-surface border border-outline text-on-surface-muted">
              DEMO DATA
            </span>
          </div>
          <p className="font-body text-body-sm text-on-surface-muted">
            Simulated baseline telemetry vs. suspicious SSH &amp; audit event velocity.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-gutter-lg">
          {/* Interactive Series Toggles */}
          <div className="flex items-center gap-gutter-md font-label text-label-sm text-on-surface-muted">
            <button
              type="button"
              aria-pressed={showBaseline}
              onClick={() => setShowBaseline((prev) => !prev)}
              className={`inline-flex items-center gap-1.5 transition-opacity duration-state-change hover:text-primary focus-visible:outline-2 focus-visible:outline-primary rounded-sm px-1 py-0.5 ${
                showBaseline ? 'text-on-surface opacity-100' : 'opacity-40'
              }`}
            >
              <span className="w-2.5 h-0.5 bg-primary" />
              <span>Baseline</span>
            </button>
            <button
              type="button"
              aria-pressed={showSuspicious}
              onClick={() => setShowSuspicious((prev) => !prev)}
              className={`inline-flex items-center gap-1.5 transition-opacity duration-state-change hover:text-secondary focus-visible:outline-2 focus-visible:outline-primary rounded-sm px-1 py-0.5 ${
                showSuspicious ? 'text-on-surface opacity-100' : 'opacity-40'
              }`}
            >
              <span className="w-2.5 h-0.5 bg-secondary" />
              <span>Suspicious</span>
            </button>
            <span className="inline-flex items-center gap-1.5 px-1 py-0.5">
              <span className="w-2 h-2 rounded-full bg-critical" />
              <span>Critical</span>
            </span>
          </div>

          {/* Timeframe Tabs */}
          <div
            role="tablist"
            aria-label="Threat activity time range"
            className="inline-flex items-center gap-1 p-1 rounded-[10px] bg-background-secondary border border-outline"
          >
            {TIME_RANGES.map((rangeKey) => {
              const item = datasets[rangeKey];
              const isSelected = selectedRange === rangeKey;
              return (
                <button
                  key={rangeKey}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  onClick={() => handleRangeChange(rangeKey)}
                  className={`px-3 py-1 rounded-sm font-mono text-mono-sm transition-colors duration-state-change ${
                    isSelected
                      ? 'bg-surface-elevated text-primary border border-outline-bright'
                      : 'text-on-surface-muted hover:text-on-surface border border-transparent'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Layered Waveform Band */}
      <div
        ref={containerRef}
        className="relative rounded-lg bg-background-secondary/80 border border-outline px-4 sm:px-gutter-lg pt-gutter-lg pb-gutter-md overflow-hidden select-none"
      >
        {/* Floating Telemetry Tooltip */}
        <div
          role="status"
          aria-live="polite"
          style={{ left: `${tooltipLeft}px` }}
          className={`pointer-events-none absolute top-4 z-20 rounded-[10px] bg-surface-elevated/95 backdrop-blur-md border border-outline-bright px-3 py-2.5 min-w-[212px] max-w-[260px] transition-opacity duration-150 ${
            scrubber !== null ? 'opacity-100' : 'opacity-0'
          }`}
        >
          <div className="flex items-center justify-between gap-3 pb-1.5 mb-1.5 border-b border-outline">
            <span className="font-mono text-mono-sm text-on-background tabular-nums">
              {activeMarker
                ? activeMarker.timeUtc
                : formatCursorTime(activeData, clampedX / 1280)}
            </span>
            {activeMarker && (
              <span
                className={`font-label text-[11px] px-1.5 py-0.5 rounded-full ${
                  activeMarker.severity === 'critical'
                    ? 'bg-critical-container text-on-critical-container'
                    : 'bg-warning-container text-on-warning-container'
                }`}
              >
                {activeMarker.severity === 'critical' ? 'Critical' : 'Warning'}
              </span>
            )}
          </div>

          <div className="flex flex-col gap-1">
            {showBaseline && (
              <div className="flex items-center justify-between gap-4">
                <span className="inline-flex items-center gap-1.5 font-label text-label-sm text-on-surface-muted">
                  <span className="w-2 h-0.5 bg-primary" />
                  <span>Baseline</span>
                </span>
                <span className="font-mono text-mono-sm text-primary tabular-nums">
                  {formatEventsPerMin(yCyan, activeData.maxEventsPerMin)}
                </span>
              </div>
            )}
            {showSuspicious && (
              <div className="flex items-center justify-between gap-4">
                <span className="inline-flex items-center gap-1.5 font-label text-label-sm text-on-surface-muted">
                  <span className="w-2 h-0.5 bg-secondary" />
                  <span>Suspicious</span>
                </span>
                <span className="font-mono text-mono-sm text-secondary tabular-nums">
                  {formatEventsPerMin(yViolet, activeData.maxEventsPerMin)}
                </span>
              </div>
            )}
          </div>

          {activeMarker && (
            <p
              className={`mt-1.5 pt-1.5 border-t border-outline font-body text-[12px] leading-4 ${
                activeMarker.severity === 'critical'
                  ? 'text-on-critical-container'
                  : 'text-on-warning-container'
              }`}
            >
              {activeMarker.note}
            </p>
          )}
        </div>

        <svg
          ref={svgRef}
          viewBox="0 0 1280 230"
          className="w-full h-[200px] sm:h-[230px] overflow-visible cursor-crosshair"
          aria-label="Interactive threat activity waveform chart"
          onPointerMove={handlePointerMove}
          onPointerLeave={() => setScrubber(null)}
        >
          <defs>
            <linearGradient id="sxCyanArea" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#66E6FF" stopOpacity="0.24" />
              <stop offset="100%" stopColor="#66E6FF" stopOpacity="0" />
            </linearGradient>
            <linearGradient id="sxVioletArea" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#9B8CFF" stopOpacity="0.28" />
              <stop offset="100%" stopColor="#9B8CFF" stopOpacity="0" />
            </linearGradient>
          </defs>

          {/* Horizontal Grid */}
          <g stroke="#1E2636" strokeWidth="1" strokeDasharray="3 5">
            <line x1="0" y1="30" x2="1280" y2="30" />
            <line x1="0" y1="80" x2="1280" y2="80" />
            <line x1="0" y1="130" x2="1280" y2="130" />
            <line x1="0" y1="180" x2="1280" y2="180" />
          </g>

          {/* Baseline Stream */}
          <g
            className="transition-opacity duration-state-change"
            style={{ opacity: showBaseline ? 1 : 0 }}
          >
            <path
              d={`${activeData.cyanPath} L1280 205 L0 205 Z`}
              fill="url(#sxCyanArea)"
            />
            <path
              ref={cyanLineRef}
              d={activeData.cyanPath}
              fill="none"
              stroke="#66E6FF"
              strokeWidth="2"
              style={{ ['--sx-len' as string]: 1400 }}
              className="sx-draw-path"
            />
          </g>

          {/* Suspicious Activity Stream */}
          <g
            className="transition-opacity duration-state-change"
            style={{ opacity: showSuspicious ? 1 : 0 }}
          >
            <path
              d={`${activeData.violetPath} L1280 205 L0 205 Z`}
              fill="url(#sxVioletArea)"
            />
            <path
              ref={violetLineRef}
              d={activeData.violetPath}
              fill="none"
              stroke="#9B8CFF"
              strokeWidth="2"
              style={{ ['--sx-len' as string]: 1400 }}
              className="sx-draw-path"
            />
          </g>

          {/* Event Markers */}
          <g
            className="cursor-pointer"
            role="button"
            tabIndex={0}
            aria-label={`Inspect critical marker at ${activeData.criticalMarker.timeUtc}`}
            onClick={() => inspectAtSvgX(activeData.criticalMarker.x)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                inspectAtSvgX(activeData.criticalMarker.x);
              }
            }}
          >
            <line
              x1={activeData.criticalMarker.x}
              y1="16"
              x2={activeData.criticalMarker.x}
              y2="205"
              stroke="#FF5364"
              strokeWidth="1"
              strokeDasharray="3 3"
            />
            <circle
              cx={activeData.criticalMarker.x}
              cy={activeData.criticalMarker.y}
              r="9"
              fill="#FF5364"
              fillOpacity="0.16"
              stroke="#FF5364"
              strokeWidth="1"
            />
            <circle
              cx={activeData.criticalMarker.x}
              cy={activeData.criticalMarker.y}
              r="4"
              fill="#FF5364"
            />
          </g>

          <g
            className="cursor-pointer"
            role="button"
            tabIndex={0}
            aria-label={`Inspect warning marker at ${activeData.warningMarker.timeUtc}`}
            onClick={() => inspectAtSvgX(activeData.warningMarker.x)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                inspectAtSvgX(activeData.warningMarker.x);
              }
            }}
          >
            <line
              x1={activeData.warningMarker.x}
              y1="90"
              x2={activeData.warningMarker.x}
              y2="205"
              stroke="#FFB85C"
              strokeWidth="1"
              strokeDasharray="3 3"
            />
            <circle
              cx={activeData.warningMarker.x}
              cy={activeData.warningMarker.y}
              r="4"
              fill="#FFB85C"
            />
          </g>

          {/* Interactive Scrubber */}
          <g
            opacity={scrubber !== null ? 1 : 0}
            className="pointer-events-none transition-opacity duration-100"
          >
            <line
              x1={clampedX}
              y1="12"
              x2={clampedX}
              y2="205"
              stroke="#2D3952"
              strokeWidth="1"
            />
            <circle
              cx={clampedX}
              cy={yCyan}
              r="4.5"
              fill="#050609"
              stroke="#66E6FF"
              strokeWidth="2"
              opacity={showBaseline ? 1 : 0}
            />
            <circle
              cx={clampedX}
              cy={yViolet}
              r="4.5"
              fill="#050609"
              stroke="#9B8CFF"
              strokeWidth="2"
              opacity={showSuspicious ? 1 : 0}
            />
          </g>

          {/* Time Axis */}
          <g
            fill="#8993A5"
            fontFamily="IBM Plex Mono, monospace"
            fontSize="11"
          >
            <text x="0" y="224">
              {activeData.axisLabels[0]}
            </text>
            <text x="256" y="224">
              {activeData.axisLabels[1]}
            </text>
            <text x="512" y="224">
              {activeData.axisLabels[2]}
            </text>
            <text x="768" y="224">
              {activeData.axisLabels[3]}
            </text>
            <text x="1024" y="224">
              {activeData.axisLabels[4]}
            </text>
            <text x="1232" y="224">
              {activeData.axisLabels[5]}
            </text>
          </g>
        </svg>
      </div>
    </section>
  );
}
