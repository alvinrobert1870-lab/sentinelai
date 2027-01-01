import React from 'react';

export function SeverityBadge({ severity, className = '' }) {
  const styles = {
    High: 'bg-rose-500/10 text-rose-300 border-rose-500/30',
    Critical: 'bg-rose-500/15 text-rose-200 border-rose-500/40',
    Medium: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
    Low: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30',
    Malicious: 'bg-rose-500/10 text-rose-300 border-rose-500/30',
    Suspicious: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
    Benign: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30',
    Info: 'bg-[#3B82F6]/10 text-[#93C5FD] border-[#3B82F6]/30',
  };
  const dotColors = {
    High: 'bg-rose-400',
    Critical: 'bg-rose-400',
    Medium: 'bg-amber-400',
    Low: 'bg-emerald-400',
    Malicious: 'bg-rose-400',
    Suspicious: 'bg-amber-400',
    Benign: 'bg-emerald-400',
    Info: 'bg-[#3B82F6]',
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] font-medium ${
        styles[severity] || 'border-[#26364B] bg-[#0B1220] text-slate-300'
      } ${className}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${dotColors[severity] || 'bg-slate-400'}`} />
      {severity}
    </span>
  );
}

export function StatusBadge({ status }) {
  const map = {
    online: { label: 'Online', cls: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30' },
    restricted: { label: 'Restricted', cls: 'bg-amber-500/10 text-amber-300 border-amber-500/30' },
    quarantined: { label: 'Quarantined', cls: 'bg-rose-500/10 text-rose-300 border-rose-500/30' },
    under_investigation: { label: 'Investigating', cls: 'bg-[#3B82F6]/10 text-[#93C5FD] border-[#3B82F6]/30' },
    open: { label: 'Open', cls: 'bg-rose-500/10 text-rose-300 border-rose-500/30' },
    contained: { label: 'Contained', cls: 'bg-[#3B82F6]/10 text-[#93C5FD] border-[#3B82F6]/30' },
    resolved: { label: 'Resolved', cls: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30' },
    dismissed: { label: 'Dismissed', cls: 'bg-slate-700/30 text-slate-300 border-[#26364B]' },
    active: { label: 'Active', cls: 'bg-rose-500/10 text-rose-300 border-rose-500/30' },
  };
  const info = map[status] || { label: status, cls: 'bg-[#0B1220] text-slate-300 border-[#26364B]' };
  return (
    <span className={`inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-medium ${info.cls}`}>
      {info.label}
    </span>
  );
}

export function RiskScorePill({ score }) {
  const num = Number(score || 0);
  const cls =
    num >= 71
      ? 'text-rose-300 bg-rose-500/10 border-rose-500/30'
      : num >= 31
      ? 'text-amber-300 bg-amber-500/10 border-amber-500/30'
      : 'text-emerald-300 bg-emerald-500/10 border-emerald-500/30';
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold ${cls}`}>
      {num}
      <span className="ml-0.5 text-[10px] opacity-60">/100</span>
    </span>
  );
}

export function StatCard({ title, value, subtitle, icon: Icon, accent = 'blue', trend }) {
  const accents = {
    blue: 'text-[#3B82F6] bg-[#3B82F6]/10 border-[#3B82F6]/25',
    cyan: 'text-[#3B82F6] bg-[#3B82F6]/10 border-[#3B82F6]/25',
    rose: 'text-rose-400 bg-rose-500/10 border-rose-500/25',
    emerald: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/25',
    amber: 'text-amber-400 bg-amber-500/10 border-amber-500/25',
    violet: 'text-indigo-400 bg-indigo-500/10 border-indigo-500/25',
  };
  return (
    <div className="rounded-md border border-[#26364B] bg-[#111C2E] px-4 py-3.5 transition-colors hover:border-[#354B66]">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="text-[11px] font-medium uppercase tracking-wider text-slate-400">{title}</p>
          <p className="mt-1.5 font-mono text-xl font-semibold tracking-tight text-white">{value}</p>
        </div>
        {Icon && (
          <div className={`rounded border p-1.5 ${accents[accent] || accents.blue}`}>
            <Icon className="h-4 w-4" />
          </div>
        )}
      </div>
      {(subtitle || trend) && (
        <div className="mt-2.5 flex items-center justify-between border-t border-[#26364B]/70 pt-2 text-[11px] text-slate-400">
          <span className="truncate">{subtitle}</span>
          {trend && <span className="ml-2 shrink-0 font-mono text-[10px] text-slate-300">{trend}</span>}
        </div>
      )}
    </div>
  );
}

export function PageHeader({ title, subtitle, actions, badge }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#26364B] pb-4">
      <div>
        <div className="flex items-center gap-2.5">
          <h1 className="text-lg font-semibold tracking-tight text-white">{title}</h1>
          {badge}
        </div>
        {subtitle && <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function LoadingState({ label = 'Loading telemetry...' }) {
  return (
    <div className="flex h-56 items-center justify-center rounded-md border border-[#26364B] bg-[#111C2E]">
      <div className="flex items-center gap-2.5 text-xs text-slate-400">
        <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-[#3B82F6] border-t-transparent" />
        <span>{label}</span>
      </div>
    </div>
  );
}

export function ErrorBanner({ message, onRetry }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-rose-500/35 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200">
      <span>{message}</span>
      {onRetry && (
        <button
          onClick={onRetry}
          className="rounded border border-rose-400/40 bg-rose-500/20 px-2.5 py-1 text-[11px] font-medium hover:bg-rose-500/30"
        >
          Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({ icon: Icon, title, description }) {
  return (
    <div className="flex flex-col items-center justify-center py-10 text-center">
      {Icon && (
        <div className="mb-2.5 rounded border border-[#26364B] bg-[#0B1220] p-2.5 text-slate-400">
          <Icon className="h-4 w-4" />
        </div>
      )}
      <p className="text-xs font-medium text-slate-200">{title}</p>
      {description && <p className="mt-1 max-w-sm text-[11px] text-slate-400">{description}</p>}
    </div>
  );
}
