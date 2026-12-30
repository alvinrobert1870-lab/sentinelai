import React, { useState } from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  BrainCircuit,
  LayoutDashboard,
  ShieldAlert,
  ShieldCheck,
  Zap,
  ChevronDown,
  Loader2,
  Cpu,
  Menu,
  X,
} from 'lucide-react';
import { api } from '../services/api';

const NAV_ITEMS = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/monitoring', label: 'Network Monitor', icon: Activity },
  { to: '/threats', label: 'Threat Detection', icon: AlertTriangle },
  { to: '/investigation', label: 'AI Investigation', icon: BrainCircuit },
  { to: '/response', label: 'Response Centre', icon: ShieldAlert },
];

const QUICK_SCENARIOS = [
  { id: 'data_exfiltration', label: 'Data Exfiltration', color: 'text-rose-300' },
  { id: 'ddos_spike', label: 'DDoS Traffic Spike', color: 'text-rose-300' },
  { id: 'brute_force', label: 'Brute-Force Login', color: 'text-amber-300' },
  { id: 'port_scan', label: 'Internal Port Scan', color: 'text-amber-300' },
  { id: 'botnet_beacon', label: 'Botnet C2 Beacon', color: 'text-violet-300' },
  { id: 'normal_traffic', label: 'Normal Traffic Tick', color: 'text-emerald-300' },
];

export default function Layout({ children, health, onGlobalRefresh, notify }) {
  const [simOpen, setSimOpen] = useState(false);
  const [simulating, setSimulating] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const navigate = useNavigate();

  const triggerScenario = async (scenarioId) => {
    setSimOpen(false);
    setSimulating(true);
    try {
      const res = await api.simulate(scenarioId);
      const sev = res?.risk?.severity || 'Low';
      const cat = res?.ml_result?.attack_category || 'BENIGN';
      const score = res?.risk?.risk_score ?? 0;
      notify?.({
        type: sev === 'High' ? 'error' : sev === 'Medium' ? 'warning' : 'success',
        title: `Simulated ${cat} on ${res?.event?.device_id}`,
        message: `Risk score ${score}/100 (${sev})${res?.incident ? ` • Incident #${res.incident.id} opened` : ''}`,
      });
      onGlobalRefresh?.();
      if (res?.incident) {
        navigate(`/investigation?incident=${res.incident.id}`);
      }
    } catch (err) {
      notify?.({ type: 'error', title: 'Simulation failed', message: err.message });
    } finally {
      setSimulating(false);
    }
  };

  return (
    <div className="flex min-h-screen bg-obsidian soc-grid-bg text-slate-100">
      {/* Persistent Sidebar */}
      {/* Mobile backdrop */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-30 bg-black/60 md:hidden" onClick={() => setMobileNavOpen(false)} />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-40 flex h-screen w-60 shrink-0 flex-col border-r border-slate-800/80 bg-surface/95 backdrop-blur transition-transform duration-200 md:sticky md:top-0 md:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex items-center gap-2.5 border-b border-slate-800/80 px-5 py-4">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/40 bg-cyan-500/15 text-cyan-400">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-1.5">
              <span className="text-sm font-bold tracking-wide text-white">SentinelAI</span>
              <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase text-cyan-300">
                SOC
              </span>
            </div>
            <p className="text-[11px] text-slate-400">Zero-Trust Control</p>
          </div>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-4">
          <p className="mb-2 px-2.5 text-[10px] font-semibold uppercase tracking-widest text-slate-500">
            Control Modules
          </p>
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              onClick={() => setMobileNavOpen(false)}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-all ${
                  isActive
                    ? 'border border-cyan-500/30 bg-cyan-500/10 text-cyan-300 shadow-[inset_0_0_20px_rgba(34,211,238,0.06)]'
                    : 'border border-transparent text-slate-400 hover:bg-slate-800/50 hover:text-slate-100'
                }`
              }
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        {/* System Engine Status Card */}
        <div className="border-t border-slate-800/80 p-3">
          <div className="rounded-lg border border-slate-800 bg-obsidian/70 p-3 text-xs">
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-1.5 font-medium text-slate-200">
                <Cpu className="h-3.5 w-3.5 text-cyan-400" />
                ML Engine
              </span>
              <span className="flex items-center gap-1 text-[10px] font-medium text-emerald-400">
                <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" />
                Online
              </span>
            </div>
            <div className="mt-2 space-y-1 font-mono text-[10px] text-slate-400">
              <div className="flex justify-between">
                <span>RF Accuracy</span>
                <span className="text-slate-200">
                  {health?.ml_model?.accuracy ? `${(health.ml_model.accuracy * 100).toFixed(1)}%` : '—'}
                </span>
              </div>
              <div className="flex justify-between">
                <span>Investigator</span>
                <span className={health?.investigator?.mode === 'gemini_api' ? 'text-violet-300' : 'text-cyan-300'}>
                  {health?.investigator?.mode === 'gemini_api' ? 'Gemini API' : 'Local AI'}
                </span>
              </div>
            </div>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top Utility Bar */}
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between border-b border-slate-800/80 bg-obsidian/85 px-4 backdrop-blur md:px-6">
          <div className="flex items-center gap-3 text-xs text-slate-400">
            <button
              onClick={() => setMobileNavOpen((v) => !v)}
              className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-slate-700 bg-surface text-slate-200 md:hidden"
              aria-label="Toggle navigation"
            >
              {mobileNavOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>
            <span className="hidden items-center gap-1.5 rounded-full border border-emerald-500/30 sm:inline-flex bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-300">
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" />
              Telemetry Active
            </span>
            <span className="hidden font-mono text-[11px] md:inline">
              {health?.devices ?? 0} devices • {health?.events ?? 0} events analyzed
            </span>
          </div>

          <div className="flex items-center gap-3">
            {/* Attack Simulator Dropdown */}
            <div className="relative">
              <button
                onClick={() => setSimOpen((v) => !v)}
                disabled={simulating}
                className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-60"
              >
                {simulating ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Zap className="h-3.5 w-3.5" />}
                <span>{simulating ? 'Running Pipeline...' : 'Simulate Attack'}</span>
                <ChevronDown className="h-3.5 w-3.5 opacity-80" />
              </button>

              {simOpen && (
                <>
                  <div className="fixed inset-0 z-10" onClick={() => setSimOpen(false)} />
                  <div className="absolute right-0 z-20 mt-2 w-60 rounded-xl border border-slate-700 bg-surface p-1.5 shadow-2xl">
                    <p className="px-2.5 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      Trigger Live Scenario
                    </p>
                    {QUICK_SCENARIOS.map((sc) => (
                      <button
                        key={sc.id}
                        onClick={() => triggerScenario(sc.id)}
                        className="flex w-full items-center justify-between rounded-lg px-2.5 py-2 text-left text-xs font-medium text-slate-200 transition hover:bg-slate-800"
                      >
                        <span>{sc.label}</span>
                        <span className={`font-mono text-[10px] ${sc.color}`}>Run</span>
                      </button>
                    ))}
                  </div>
                </>
              )}
            </div>
          </div>
        </header>

        <main className="mx-auto w-full min-w-0 max-w-[1440px] flex-1 p-4 md:p-6">{children}</main>
      </div>
    </div>
  );
}
