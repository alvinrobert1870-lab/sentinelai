import React from 'react';

export function SeverityBadge({ severity, className = '' }) {
  const styles = {
    High: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
    Medium: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
    Low: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
    Malicious: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
    Suspicious: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
    Benign: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
    Info: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35',
  };
  const dotColors = {
    High: 'bg-rose-400',
    Medium: 'bg-amber-400',
    Low: 'bg-emerald-400',
    Malicious: 'bg-rose-400',
    Suspicious: 'bg-amber-400',
    Benign: 'bg-emerald-400',
    Info: 'bg-cyan-400',
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium tracking-wide ${
        styles[severity] || 'bg-slate-700/40 text-slate-300 border-slate-600'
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
    quarantined: { label: 'Quarantined', cls: 'bg-rose-500/15 text-rose-300 border-rose-500/40' },
    under_investigation: { label: 'Investigating', cls: 'bg-violet-500/15 text-violet-300 border-violet-500/35' },
    open: { label: 'Open', cls: 'bg-rose-500/15 text-rose-300 border-rose-500/35' },
    contained: { label: 'Contained', cls: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35' },
    resolved: { label: 'Resolved', cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35' },
    dismissed: { label: 'Dismissed', cls: 'bg-slate-700/40 text-slate-300 border-slate-600' },
    active: { label: 'Active', cls: 'bg-rose-500/15 text-rose-300 border-rose-500/35' },
  };
  const info = map[status] || { label: status, cls: 'bg-slate-700/40 text-slate-300 border-slate-600' };
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${info.cls}`}>
      {info.label}
    </span>
  );
}

export function RiskScorePill({ score }) {
  const num = Number(score || 0);
  const cls =
    num >= 71
      ? 'text-rose-300 bg-rose-500/15 border-rose-500/35'
      : num >= 31
      ? 'text-amber-300 bg-amber-500/15 border-amber-500/35'
      : 'text-emerald-300 bg-emerald-500/15 border-emerald-500/35';
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-xs font-semibold ${cls}`}>
      {num}
      <span className="ml-0.5 text-[10px] opacity-60">/100</span>
    </span>
  );
}

export function StatCard({ title, value, subtitle, icon: Icon, accent = 'cyan', trend }) {
  const accents = {
    cyan: 'text-cyan-400 bg-cyan-500/10 border-cyan-500/20',
    rose: 'text-rose-400 bg-rose-500/10 border-rose-500/20',
    emerald: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/20',
    amber: 'text-amber-400 bg-amber-500/10 border-amber-500/20',
    violet: 'text-violet-400 bg-violet-500/10 border-violet-500/20',
  };
  return (
    <div className="soc-panel rounded-xl p-4 transition-colors hover:border-slate-700">
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{title}</p>
          <p className="mt-2 font-mono text-2xl font-semibold tracking-tight text-slate-100">{value}</p>
        </div>
        {Icon && (
          <div className={`rounded-lg border p-2 ${accents[accent] || accents.cyan}`}>
            <Icon className="h-4 w-4" />
          </div>
        )}
      </div>
      {(subtitle || trend) && (
        <div className="mt-3 flex items-center justify-between text-xs text-slate-400">
          <span>{subtitle}</span>
          {trend && <span className="font-mono text-[11px] text-slate-300">{trend}</span>}
        </div>
      )}
    </div>
  );
}

export function LoadingState({ label = 'Loading telemetry...' }) {
  return (
    <div className="soc-panel flex h-64 items-center justify-center rounded-xl">
      <div className="flex items-center gap-3 text-sm text-slate-400">
        <span className="h-4 w-4 animate-spin rounded-full border-2 border-cyan-400 border-t-transparent" />
        <span>{label}</span>
      </div>
    </div>
  );
}

export function ErrorBanner({ message, onRetry }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
      <span>{message}</span>
      {onRetry && (
        <button
          onClick={onRetry}
          className="rounded-md border border-rose-400/40 bg-rose-500/20 px-3 py-1 text-xs font-medium hover:bg-rose-500/30"
        >
          Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({ icon: Icon, title, description }) {
  return (
    <div className="flex flex-col items-center justify-center py-12 text-center">
      {Icon && (
        <div className="mb-3 rounded-xl border border-slate-700/70 bg-slate-800/40 p-3 text-slate-400">
          <Icon className="h-5 w-5" />
        </div>
      )}
      <p className="text-sm font-medium text-slate-200">{title}</p>
      {description && <p className="mt-1 max-w-sm text-xs text-slate-400">{description}</p>}
    </div>
  );
}
