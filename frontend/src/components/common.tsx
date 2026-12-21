import type { ButtonHTMLAttributes, ReactNode } from 'react';
import { AlertTriangle, LoaderCircle } from 'lucide-react';
import type { Severity } from '../types/contracts';

export function Panel({ title, unit, updatedAt, actions, children, className = '' }: {
  title: string;
  unit?: string;
  updatedAt?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`rounded-[8px] border border-[#1F2B45] bg-[#0D1424] ${className}`}>
      <header className="flex min-h-14 items-center justify-between gap-3 border-b border-[#1F2B45] px-4">
        <div className="min-w-0">
          <div className="flex items-baseline gap-2">
            <h2 className="font-semibold text-[#E6EDF7]">{title}</h2>
            {unit && <span className="font-mono text-xs text-[#8B98AD]">{unit}</span>}
          </div>
          {updatedAt && <p className="mt-0.5 text-xs text-[#8B98AD]">Updated {updatedAt}</p>}
        </div>
        {actions}
      </header>
      <div className="p-4">{children}</div>
    </section>
  );
}

export function EmptyState({ title, detail }: { title: string; detail: string }) {
  return (
    <div className="flex min-h-32 flex-col items-center justify-center rounded-[8px] border border-dashed border-[#1F2B45] px-6 text-center">
      <AlertTriangle className="mb-3 h-5 w-5 text-[#8B98AD]" aria-hidden="true" />
      <p className="font-medium text-[#E6EDF7]">{title}</p>
      <p className="mt-1 max-w-md text-sm text-[#8B98AD]">{detail}</p>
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
    primary: 'bg-[#22D3EE] text-[#04121A] hover:bg-[#67E8F9]',
    approve: 'bg-[#34D399] text-[#04160F] hover:bg-[#6EE7B7]',
    danger: 'bg-[#F43F5E] text-white hover:bg-[#FB7185]',
    warning: 'border border-[#FBBF24] text-[#FBBF24] hover:bg-[#FBBF241F]',
    secondary: 'border border-[#1F2B45] text-[#E6EDF7] hover:bg-[#141D31]',
    ghost: 'text-[#8B98AD] hover:text-[#E6EDF7]',
  };
  return (
    <button
      {...props}
      disabled={disabled || loading}
      title={disabled ? disabledReason : props.title}
      className={`inline-flex h-9 items-center justify-center gap-2 rounded-[6px] px-3 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22D3EE] focus-visible:ring-offset-2 focus-visible:ring-offset-[#070B14] disabled:cursor-not-allowed disabled:opacity-40 ${styles[variant]} ${className}`}
    >
      {loading && <LoaderCircle className="h-4 w-4 animate-spin" aria-hidden="true" />}
      {children}
    </button>
  );
}

const severityStyles: Record<Severity, string> = {
  critical: 'border-[#F43F5E] text-[#F43F5E]',
  high: 'border-[#FB923C] text-[#FB923C]',
  medium: 'border-[#FBBF24] text-[#FBBF24]',
  low: 'border-[#60A5FA] text-[#60A5FA]',
  informational: 'border-[#8B98AD] text-[#8B98AD]',
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`inline-flex items-center rounded-[6px] border px-2 py-1 text-xs font-medium ${severityStyles[severity]}`}>
      <AlertTriangle className="mr-1 h-3 w-3" aria-hidden="true" />
      {severity.charAt(0).toUpperCase() + severity.slice(1)}
    </span>
  );
}
