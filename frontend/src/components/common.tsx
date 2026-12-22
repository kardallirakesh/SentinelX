import type { ButtonHTMLAttributes, ReactNode } from 'react';
import { AlertTriangle, Grip, LoaderCircle, MoreVertical } from 'lucide-react';
import type { Severity } from '../types/contracts';

export function CardHeaderIcons() {
  return (
    <div className="flex shrink-0 items-center gap-1.5 text-[#5E5E70]" aria-hidden="true">
      <MoreVertical className="h-3.5 w-3.5" />
      <Grip className="h-3.5 w-3.5" />
    </div>
  );
}

export function Panel({
  title,
  unit,
  updatedAt,
  actions,
  rightMeta,
  showCardIcons = true,
  children,
  className = '',
  bodyClassName = 'p-5 pt-3',
}: {
  title: string;
  unit?: string;
  updatedAt?: string;
  actions?: ReactNode;
  rightMeta?: ReactNode;
  showCardIcons?: boolean;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section className={`rounded-[12px] border border-[#22222E] bg-[#121218] ${className}`}>
      <header className="flex min-h-[52px] items-center justify-between gap-3 px-5 pt-4 pb-1">
        <div className="min-w-0">
          <div className="flex flex-wrap items-baseline gap-2">
            <h2 className="text-[15px] font-medium tracking-tight text-[#F4F4F6]">{title}</h2>
            {unit && <span className="font-mono text-[11px] text-[#7E7E90]">{unit}</span>}
          </div>
          {updatedAt && <p className="mt-0.5 text-[11px] text-[#7A7A8C]">Updated {updatedAt}</p>}
        </div>
        <div className="flex shrink-0 items-center gap-3">
          {rightMeta}
          {actions}
          {!actions && !rightMeta && showCardIcons && <CardHeaderIcons />}
        </div>
      </header>
      <div className={bodyClassName}>{children}</div>
    </section>
  );
}

export function ResourceRing({
  label,
  valueText,
  percent,
  color,
}: {
  label: string;
  valueText: string;
  percent: number;
  color: string;
}) {
  const numeric = typeof percent === 'number' && Number.isFinite(percent) ? percent : 0;
  const clamped = Math.max(0, Math.min(100, numeric));
  const size = 48;
  const stroke = 3.5;
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;

  return (
    <div className="flex min-w-0 items-center gap-3">
      <div className="relative h-12 w-12 shrink-0">
        <svg viewBox={`0 0 ${size} ${size}`} className="h-12 w-12 -rotate-90">
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="#232330"
            strokeWidth={stroke}
          />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth={stroke}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            className="transition-[stroke-dashoffset] duration-500"
          />
        </svg>
        <span className="absolute inset-0 flex items-center justify-center font-mono text-[11px] font-medium text-white">
          {Math.round(clamped)}%
        </span>
      </div>
      <div className="min-w-0">
        <p className="truncate text-[11px] text-[#8E8E9E]">{label}</p>
        <p className="mt-0.5 truncate text-[13px] font-medium text-[#F4F4F6]">{valueText}</p>
      </div>
    </div>
  );
}

export function StatusPill({
  status,
  label,
}: {
  status: 'online' | 'stale' | 'offline' | 'active';
  label?: string;
}) {
  const safeStatus = status ?? 'offline';
  const styles =
    safeStatus === 'online' || safeStatus === 'active'
      ? 'border-[#1E4731] bg-[#13291E] text-[#4ADE80]'
      : safeStatus === 'stale'
        ? 'border-[#4A381D] bg-[#261D10] text-[#FBB064]'
        : 'border-[#2A2A38] bg-[#1A1A24] text-[#8E8E9E]';
  const text = label ?? (safeStatus.charAt(0).toUpperCase() + safeStatus.slice(1));
  return (
    <span className={`inline-flex items-center rounded-[6px] border px-2 py-0.5 text-[11px] font-medium ${styles}`}>
      {text}
    </span>
  );
}

export function EmptyState({ title, detail }: { title: string; detail: string }) {
  return (
    <div className="flex min-h-32 flex-col items-center justify-center rounded-[10px] border border-dashed border-[#262634] bg-[#0F0F15] px-6 py-6 text-center">
      <AlertTriangle className="mb-2.5 h-5 w-5 text-[#7E7E90]" aria-hidden="true" />
      <p className="text-[13.5px] font-medium text-[#E8E8F0]">{title}</p>
      <p className="mt-1 max-w-md text-[12px] text-[#8E8E9E]">{detail}</p>
    </div>
  );
}

type ButtonVariant = 'primary' | 'approve' | 'danger' | 'warning' | 'secondary' | 'ghost';

export function Button({
  variant = 'secondary',
  loading = false,
  disabledReason,
  children,
  className = '',
  disabled,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: ButtonVariant;
  loading?: boolean;
  disabledReason?: string;
}) {
  const styles: Record<ButtonVariant, string> = {
    primary: 'bg-[#CBC0FF] text-[#111018] hover:bg-[#DDD5FF] border border-transparent',
    approve: 'bg-[#2DD4BF] text-[#071A18] hover:bg-[#5EEAD4] border border-transparent',
    danger: 'bg-[#F44E5E] text-white hover:bg-[#F76A78] border border-transparent',
    warning: 'border border-[#FBB064]/45 bg-[#2A1F14] text-[#FBB064] hover:bg-[#38291A]',
    secondary: 'border border-[#262634] bg-[#16161F] text-[#E6E6EE] hover:border-[#363648] hover:bg-[#1C1C28]',
    ghost: 'text-[#8E8E9E] hover:bg-[#191924] hover:text-white border border-transparent',
  };
  return (
    <button
      {...props}
      disabled={disabled || loading}
      title={disabled ? disabledReason : props.title}
      className={`inline-flex h-9 items-center justify-center gap-2 rounded-[8px] px-3.5 text-[12.5px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C4B5FD] focus-visible:ring-offset-2 focus-visible:ring-offset-[#0B0B0F] disabled:cursor-not-allowed disabled:opacity-40 ${styles[variant]} ${className}`}
    >
      {loading && <LoaderCircle className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
      {children}
    </button>
  );
}

const severityStyles: Record<Severity, string> = {
  critical: 'border-[#F44E5E]/40 bg-[#F44E5E]/12 text-[#F44E5E]',
  high: 'border-[#FBB064]/40 bg-[#FBB064]/12 text-[#FBB064]',
  medium: 'border-[#C4B5FD]/40 bg-[#C4B5FD]/12 text-[#C4B5FD]',
  low: 'border-[#2DD4BF]/40 bg-[#2DD4BF]/12 text-[#2DD4BF]',
  informational: 'border-[#2E2E3E] bg-[#1A1A25] text-[#9E9EAE]',
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const safeSeverity = severity in severityStyles ? severity : 'informational';
  return (
    <span className={`inline-flex items-center rounded-[6px] border px-2 py-0.5 text-[11px] font-medium ${severityStyles[safeSeverity]}`}>
      <AlertTriangle className="mr-1 h-3 w-3" aria-hidden="true" />
      {safeSeverity.charAt(0).toUpperCase() + safeSeverity.slice(1)}
    </span>
  );
}
