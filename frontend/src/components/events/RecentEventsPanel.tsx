import { useState } from 'react';
import { ChevronDown, ChevronUp, Terminal } from 'lucide-react';
import type {
  SecurityEventItem,
  SecurityEventSeverity,
} from '../../types/commandCentre';

interface RecentEventsPanelProps {
  events: SecurityEventItem[];
}

type SeverityFilter = 'all' | SecurityEventSeverity;

const FILTER_OPTIONS: { id: SeverityFilter; label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'critical', label: 'Critical' },
  { id: 'warning', label: 'Warning' },
  { id: 'info', label: 'Info' },
];

const SEVERITY_STYLES: Record<
  SecurityEventSeverity,
  {
    barClass: string;
    badgeClass: string;
    dotClass: string;
    label: string;
  }
> = {
  critical: {
    barClass: 'bg-critical',
    badgeClass: 'bg-critical-container text-on-critical-container',
    dotClass: 'bg-critical',
    label: 'Critical',
  },
  warning: {
    barClass: 'bg-warning',
    badgeClass: 'bg-warning-container text-on-warning-container',
    dotClass: 'bg-warning',
    label: 'Warning',
  },
  info: {
    barClass: 'bg-primary',
    badgeClass: 'bg-primary-container text-on-primary-container',
    dotClass: 'bg-primary',
    label: 'Info',
  },
};

/**
 * Displays recent SSH authentication and Linux audit events with severity
 * filtering and expandable collector telemetry details.
 */
export function RecentEventsPanel({ events }: RecentEventsPanelProps) {
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all');
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});

  const visibleEvents =
    severityFilter === 'all'
      ? events
      : events.filter((item) => item.severity === severityFilter);

  const toggleExpand = (eventId: string) => {
    setExpandedIds((prev) => ({
      ...prev,
      [eventId]: !prev[eventId],
    }));
  };

  return (
    <section
      id="recent-events"
      className="sx-reveal sx-delay-4 flex flex-col gap-gutter-md"
    >
      <div className="flex flex-wrap items-center justify-between gap-gutter-md">
        <div className="flex flex-wrap items-center gap-2.5">
          <h2 className="font-headline text-headline-lg text-on-background">
            Recent Security Events
          </h2>
          <span className="font-mono text-mono-sm px-2 py-0.5 rounded bg-surface border border-outline text-on-surface-muted">
            DEMO DATA
          </span>
        </div>

        {/* Severity Filter Tabs */}
        <div
          role="tablist"
          aria-label="Filter events by severity"
          className="inline-flex items-center gap-1 p-1 rounded-[10px] bg-background-secondary border border-outline"
        >
          {FILTER_OPTIONS.map((option) => {
            const isSelected = severityFilter === option.id;
            return (
              <button
                key={option.id}
                type="button"
                role="tab"
                aria-selected={isSelected}
                onClick={() => setSeverityFilter(option.id)}
                className={`px-2.5 py-1 rounded-sm font-label text-label-sm transition-colors duration-state-change ${
                  isSelected
                    ? 'bg-surface-elevated text-on-background border border-outline-bright'
                    : 'text-on-surface-muted hover:text-on-surface border border-transparent'
                }`}
              >
                {option.label}
              </button>
            );
          })}
        </div>
      </div>

      <div className="rounded-lg bg-background-secondary/60 border border-outline divide-y divide-outline overflow-hidden">
        {visibleEvents.length === 0 ? (
          <div className="px-gutter-lg py-gutter-xl text-center font-body text-body-sm text-on-surface-muted">
            No demonstration events match the selected severity filter.
          </div>
        ) : (
          visibleEvents.map((event) => {
            const style = SEVERITY_STYLES[event.severity];
            const isExpanded = Boolean(expandedIds[event.eventId]);

            return (
              <div
                key={event.eventId}
                className="transition-colors duration-state-change hover:bg-surface/60"
              >
                <button
                  type="button"
                  aria-expanded={isExpanded}
                  onClick={() => toggleExpand(event.eventId)}
                  className="w-full text-left px-gutter-lg py-gutter-md flex items-start justify-between gap-gutter-md focus-visible:outline-2 focus-visible:outline-primary"
                >
                  <div className="flex items-start gap-3 min-w-0">
                    <span
                      className={`w-1 self-stretch rounded-full shrink-0 mt-0.5 ${style.barClass}`}
                    />
                    <div className="flex flex-col gap-0.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-title text-title-sm text-on-background">
                          {event.title}
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full font-label text-[11px] ${style.badgeClass}`}
                        >
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${style.dotClass}`}
                          />
                          <span>{style.label}</span>
                        </span>
                      </div>
                      <p className="font-body text-body-sm text-on-surface-muted text-pretty">
                        {event.summary}
                      </p>
                    </div>
                  </div>

                  <div className="flex items-start gap-3 shrink-0">
                    <div className="hidden sm:flex flex-col items-end gap-0.5 text-right">
                      <span className="font-mono text-mono-sm text-primary">
                        {event.hostname}
                      </span>
                      <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
                        {event.timestampUtc}
                      </span>
                    </div>
                    <span className="mt-0.5 text-on-surface-muted">
                      {isExpanded ? (
                        <ChevronUp className="w-4 h-4" aria-hidden="true" />
                      ) : (
                        <ChevronDown className="w-4 h-4" aria-hidden="true" />
                      )}
                    </span>
                  </div>
                </button>

                {/* Mobile timestamp/host metadata */}
                <div className="sm:hidden px-gutter-lg pb-2 pl-[32px] flex items-center justify-between font-mono text-mono-sm text-on-surface-muted">
                  <span className="text-primary">{event.hostname}</span>
                  <span className="tabular-nums">{event.timestampUtc}</span>
                </div>

                {isExpanded && (
                  <div className="px-gutter-lg pb-gutter-md pt-3 ml-4 mr-4 border-t border-outline flex flex-col gap-3">
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                      <div>
                        <span className="block font-label text-label-sm text-on-surface-muted">
                          Source Log
                        </span>
                        <span className="font-mono text-mono-sm text-on-surface">
                          {event.source}
                        </span>
                      </div>
                      {event.evidenceFields.map((field) => (
                        <div key={field.label}>
                          <span className="block font-label text-label-sm text-on-surface-muted">
                            {field.label}
                          </span>
                          <span
                            className={`text-on-surface break-all ${
                              field.mono
                                ? 'font-mono text-mono-sm'
                                : 'font-body text-body-sm'
                            }`}
                          >
                            {field.value}
                          </span>
                        </div>
                      ))}
                    </div>

                    {event.rawMessage && (
                      <div className="flex items-start gap-2 rounded-sm bg-background border border-outline px-3 py-2">
                        <Terminal
                          className="w-3.5 h-3.5 text-primary shrink-0 mt-0.5"
                          aria-hidden="true"
                        />
                        <code className="font-mono text-mono-sm text-on-surface-muted break-all">
                          {event.rawMessage}
                        </code>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </section>
  );
}
