import type { ServerHealthSnapshot } from '../../types/commandCentre';

interface ServerHealthStripProps {
  health: ServerHealthSnapshot;
}

const HEALTH_RING_RADIUS = 24;
const HEALTH_RING_CIRCUMFERENCE = 2 * Math.PI * HEALTH_RING_RADIUS;

/**
 * Compact 3-metric strip displaying CPU, memory, and disk utilisation
 * aligned to the Ubuntu monitoring agent's server_metrics schema.
 */
export function ServerHealthStrip({ health }: ServerHealthStripProps) {
  const memoryDashOffset =
    HEALTH_RING_CIRCUMFERENCE * (1 - health.memoryPercent / 100);
  const diskDashOffset =
    HEALTH_RING_CIRCUMFERENCE * (1 - health.diskPercent / 100);

  return (
    <section
      id="server-health"
      className="sx-reveal sx-delay-3 flex flex-col gap-gutter-md"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <h2 className="font-headline text-headline-lg text-on-background">
            Server Health
          </h2>
          {health.isDemoData && (
            <span className="font-mono text-mono-sm px-2 py-0.5 rounded bg-surface border border-outline text-on-surface-muted">
              DEMO DATA
            </span>
          )}
        </div>
        <span className="font-mono text-mono-sm text-on-surface-muted">
          {health.hostname} · {health.processCount} processes
        </span>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 border-y border-outline divide-y md:divide-y-0 md:divide-x divide-outline bg-background-secondary/50">
        {/* CPU Utilisation */}
        <div className="py-gutter-md px-gutter-lg flex items-center justify-between gap-gutter-md">
          <div className="flex flex-col gap-0.5">
            <span className="font-label text-label-sm text-on-surface-muted">
              CPU Utilisation
            </span>
            <span className="font-display text-headline-lg text-on-background tabular-nums">
              {health.cpuPercent.toFixed(1)}%
            </span>
            <span className="font-mono text-mono-sm text-primary">
              {health.cpuDetail}
            </span>
          </div>
          <svg width="68" height="48" viewBox="0 0 68 48" aria-hidden="true">
            {health.cpuBars.map((height, index) => {
              const x = 4 + index * 9;
              const y = 44 - height;
              const fill =
                index < 2
                  ? '#1E2636'
                  : index === health.cpuBars.length - 1
                    ? '#9B8CFF'
                    : '#66E6FF';
              const opacity =
                index === 2 ? 0.5 : index === 3 ? 0.7 : index === 5 ? 0.8 : 1;

              return (
                <rect
                  key={x}
                  x={x}
                  y={y}
                  width="5"
                  height={height}
                  rx="2"
                  fill={fill}
                  fillOpacity={opacity}
                />
              );
            })}
          </svg>
        </div>

        {/* Memory Utilisation */}
        <div className="py-gutter-md px-gutter-lg flex items-center justify-between gap-gutter-md">
          <div className="flex flex-col gap-0.5">
            <span className="font-label text-label-sm text-on-surface-muted">
              Memory Utilisation
            </span>
            <span className="font-display text-headline-lg text-on-background tabular-nums">
              {health.memoryPercent.toFixed(1)}%
            </span>
            <span className="font-mono text-mono-sm text-secondary">
              {health.memoryDetail}
            </span>
          </div>
          <svg
            width="56"
            height="56"
            viewBox="0 0 64 64"
            className="-rotate-90"
            aria-hidden="true"
          >
            <circle
              cx="32"
              cy="32"
              r={HEALTH_RING_RADIUS}
              fill="none"
              stroke="#1E2636"
              strokeWidth="5"
            />
            <circle
              cx="32"
              cy="32"
              r={HEALTH_RING_RADIUS}
              fill="none"
              stroke="#9B8CFF"
              strokeWidth="5"
              strokeDasharray={HEALTH_RING_CIRCUMFERENCE}
              strokeDashoffset={memoryDashOffset}
              strokeLinecap="round"
            />
          </svg>
        </div>

        {/* Disk Utilisation */}
        <div className="py-gutter-md px-gutter-lg flex items-center justify-between gap-gutter-md">
          <div className="flex flex-col gap-0.5">
            <span className="font-label text-label-sm text-on-surface-muted">
              Disk Utilisation
            </span>
            <span className="font-display text-headline-lg text-on-background tabular-nums">
              {health.diskPercent.toFixed(1)}%
            </span>
            <span className="font-mono text-mono-sm text-on-surface-muted">
              {health.diskDetail}
            </span>
          </div>
          <svg
            width="56"
            height="56"
            viewBox="0 0 64 64"
            className="-rotate-90"
            aria-hidden="true"
          >
            <circle
              cx="32"
              cy="32"
              r={HEALTH_RING_RADIUS}
              fill="none"
              stroke="#1E2636"
              strokeWidth="5"
            />
            <circle
              cx="32"
              cy="32"
              r={HEALTH_RING_RADIUS}
              fill="none"
              stroke="#66E6FF"
              strokeWidth="5"
              strokeDasharray={HEALTH_RING_CIRCUMFERENCE}
              strokeDashoffset={diskDashOffset}
              strokeLinecap="round"
            />
            <circle
              cx="32"
              cy="32"
              r="15"
              fill="none"
              stroke="#2D3952"
              strokeWidth="2"
              strokeDasharray="4 4"
            />
          </svg>
        </div>
      </div>
    </section>
  );
}
