import React, { useState } from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import {
  Activity,
  BrainCircuit,
  ChevronDown,
  FlaskConical,
  LayoutDashboard,
  Loader2,
  Menu,
  Network,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  Sliders,
  X,
  Zap,
} from 'lucide-react';
import { api } from '../services/api';

const NAV_GROUPS = [
  {
    label: 'Operations',
    items: [
      { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
      { to: '/monitoring', label: 'Threat Monitor', icon: Activity },
      { to: '/incidents', label: 'Incidents', icon: ShieldAlert },
      { to: '/devices', label: 'Network & Devices', icon: Network },
    ],
  },
  {
    label: 'Intelligence & Lab',
    items: [
      { to: '/investigation', label: 'Investigations', icon: BrainCircuit },
      { to: '/lab', label: 'Model & Agent Lab', icon: Sliders },
      { to: '/testing', label: 'Testing Lab', icon: FlaskConical },
    ],
  },
  {
    label: 'System',
    items: [{ to: '/settings', label: 'Settings', icon: Settings }],
  },
];

const QUICK_SCENARIOS = [
  { id: 'data_exfiltration', label: 'Data Exfiltration', tag: 'Exfil' },
  { id: 'ddos_spike', label: 'DDoS Traffic Spike', tag: 'Volumetric' },
  { id: 'brute_force', label: 'Brute-Force Login', tag: 'Credential' },
  { id: 'port_scan', label: 'Internal Port Scan', tag: 'Recon' },
  { id: 'botnet_beacon', label: 'Botnet C2 Beacon', tag: 'C2' },
  { id: 'normal_traffic', label: 'Normal Traffic Tick', tag: 'Benign' },
];

export default function Layout({ children, health, onGlobalRefresh, notify }) {
  const [simOpen, setSimOpen] = useState(false);
  const [simulating, setSimulating] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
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

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    const q = searchQuery.trim();
    if (!q) return;
    navigate(`/monitoring?q=${encodeURIComponent(q)}`);
  };

  return (
    <div className="flex min-h-screen bg-[#0B1220] text-[#F8FAFC]">
      {mobileNavOpen && (
        <div className="fixed inset-0 z-30 bg-black/60 md:hidden" onClick={() => setMobileNavOpen(false)} />
      )}

      {/* Left Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex h-screen w-56 shrink-0 flex-col border-r border-[#26364B] bg-[#0B1220] transition-transform duration-150 md:sticky md:top-0 md:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex h-12 items-center justify-between border-b border-[#26364B] px-4">
          <div className="flex items-center gap-2">
            <div className="flex h-6 w-6 items-center justify-center rounded border border-[#3B82F6]/40 bg-[#3B82F6]/15 text-[#3B82F6]">
              <Shield className="h-3.5 w-3.5" />
            </div>
            <span className="text-sm font-semibold tracking-tight text-white">DEFENDLY</span>
          </div>
          <span className="rounded border border-[#26364B] bg-[#111C2E] px-1.5 py-0.5 font-mono text-[9px] font-medium uppercase text-slate-400">
            SOC
          </span>
        </div>

        <nav className="flex-1 space-y-4 overflow-y-auto px-2.5 py-3">
          {NAV_GROUPS.map((group) => (
            <div key={group.label}>
              <p className="mb-1 px-2 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                {group.label}
              </p>
              <div className="space-y-0.5">
                {group.items.map(({ to, label, icon: Icon, end }) => (
                  <NavLink
                    key={to}
                    to={to}
                    end={end}
                    onClick={() => setMobileNavOpen(false)}
                    className={({ isActive }) =>
                      `flex items-center gap-2.5 rounded px-2.5 py-1.5 text-xs font-medium transition-colors ${
                        isActive
                          ? 'border border-[#3B82F6]/35 bg-[#3B82F6]/15 text-white'
                          : 'border border-transparent text-slate-400 hover:bg-[#111C2E] hover:text-slate-100'
                      }`
                    }
                  >
                    <Icon className="h-3.5 w-3.5 shrink-0" />
                    <span className="truncate">{label}</span>
                  </NavLink>
                ))}
              </div>
            </div>
          ))}
        </nav>

        {/* System Status Footer */}
        <div className="border-t border-[#26364B] p-2.5">
          <div className="rounded border border-[#26364B] bg-[#111C2E] p-2.5 text-[11px]">
            <div className="flex items-center justify-between">
              <span className="font-medium text-slate-200">Engine Status</span>
              <span className="flex items-center gap-1 font-mono text-[10px] text-emerald-400">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                ONLINE
              </span>
            </div>
            <div className="mt-2 space-y-1 border-t border-[#26364B]/70 pt-2 font-mono text-[10px] text-slate-400">
              <div className="flex justify-between">
                <span>RF Accuracy</span>
                <span className="text-slate-200">
                  {health?.ml_model?.accuracy ? `${(health.ml_model.accuracy * 100).toFixed(1)}%` : '—'}
                </span>
              </div>
              <div className="flex justify-between">
                <span>Investigator</span>
                <span className="text-[#93C5FD]">
                  {health?.investigator?.mode === 'gemini_api' ? 'Gemini API' : 'Local Engine'}
                </span>
              </div>
              <div className="flex justify-between">
                <span>Environment</span>
                <span className="text-amber-300">Simulated</span>
              </div>
            </div>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-12 items-center justify-between gap-3 border-b border-[#26364B] bg-[#0B1220] px-4 md:px-5">
          <div className="flex min-w-0 flex-1 items-center gap-3">
            <button
              onClick={() => setMobileNavOpen((v) => !v)}
              className="inline-flex h-7 w-7 items-center justify-center rounded border border-[#26364B] bg-[#111C2E] text-slate-200 md:hidden"
              aria-label="Toggle navigation"
            >
              {mobileNavOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>

            <form onSubmit={handleSearchSubmit} className="relative hidden w-64 sm:block lg:w-80">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search IP, device, attack type..."
                className="h-7 w-full rounded border border-[#26364B] bg-[#111C2E] pl-8 pr-2.5 text-xs text-slate-100 placeholder-slate-500 focus:border-[#3B82F6] focus:outline-none"
              />
            </form>

            <span className="hidden items-center gap-1.5 rounded border border-[#26364B] bg-[#111C2E] px-2 py-0.5 font-mono text-[10px] text-amber-300 lg:inline-flex">
              SIMULATED SOC
            </span>
            <span className="hidden font-mono text-[11px] text-slate-400 xl:inline">
              {health?.devices ?? 0} devices · {health?.events ?? 0} flows · {health?.incidents ?? 0} incidents
            </span>
          </div>

          <div className="flex items-center gap-2">
            <div className="relative">
              <button
                onClick={() => setSimOpen((v) => !v)}
                disabled={simulating}
                className="inline-flex h-7 items-center gap-1.5 rounded border border-[#3B82F6]/40 bg-[#3B82F6]/15 px-2.5 text-xs font-medium text-white transition-colors hover:bg-[#3B82F6]/25 disabled:opacity-60"
              >
                {simulating ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Zap className="h-3.5 w-3.5 text-[#3B82F6]" />}
                <span>{simulating ? 'Running...' : 'Simulate Scenario'}</span>
                <ChevronDown className="h-3 w-3 opacity-70" />
              </button>

              {simOpen && (
                <>
                  <div className="fixed inset-0 z-10" onClick={() => setSimOpen(false)} />
                  <div className="absolute right-0 z-20 mt-1.5 w-56 rounded-md border border-[#26364B] bg-[#111C2E] p-1 shadow-xl">
                    <p className="px-2 py-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      Simulated Attack Scenarios
                    </p>
                    {QUICK_SCENARIOS.map((sc) => (
                      <button
                        key={sc.id}
                        onClick={() => triggerScenario(sc.id)}
                        className="flex w-full items-center justify-between rounded px-2 py-1.5 text-left text-xs text-slate-200 hover:bg-[#16243A]"
                      >
                        <span>{sc.label}</span>
                        <span className="font-mono text-[10px] text-slate-400">{sc.tag}</span>
                      </button>
                    ))}
                  </div>
                </>
              )}
            </div>
          </div>
        </header>

        <main className="mx-auto w-full min-w-0 max-w-[1480px] flex-1 p-4 md:p-5">{children}</main>
      </div>
    </div>
  );
}
