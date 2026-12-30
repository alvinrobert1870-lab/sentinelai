import React, { useEffect, useState, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AreaChart,
  Area,
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from 'recharts';
import {
  Monitor,
  ShieldAlert,
  ShieldCheck,
  Activity,
  ArrowRight,
  Ban,
  Zap,
  AlertTriangle,
} from 'lucide-react';
import { api, formatDateTime, formatTime } from '../services/api';
import {
  StatCard,
  SeverityBadge,
  StatusBadge,
  RiskScorePill,
  LoadingState,
  ErrorBanner,
  EmptyState,
} from '../components/ui';

const RISK_COLORS = {
  Low: '#10B981',
  Medium: '#F59E0B',
  High: '#F43F5E',
};

const QUICK_SIM_BUTTONS = [
  { id: 'data_exfiltration', label: 'Data Exfiltration', sub: 'PC-04 → External' },
  { id: 'ddos_spike', label: 'DDoS Spike', sub: 'Gateway Flood' },
  { id: 'brute_force', label: 'Brute Force', sub: '48 Failed Logins' },
  { id: 'port_scan', label: 'Port Scan', sub: 'Subnet Sweep' },
];

const ChartTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-lg border border-slate-700 bg-obsidian/95 px-3 py-2 text-xs shadow-xl">
      <p className="mb-1 font-mono text-[10px] text-slate-400">{label}</p>
      {payload.map((entry) => (
        <p key={entry.dataKey} className="flex items-center justify-between gap-4 font-mono text-[11px]">
          <span style={{ color: entry.color }}>{entry.name}:</span>
          <span className="font-semibold text-slate-100">{entry.value}</span>
        </p>
      ))}
    </div>
  );
};

export default function OverviewPage({ refreshKey, onGlobalRefresh, notify }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [busySim, setBusySim] = useState(null);
  const navigate = useNavigate();

  const load = useCallback(async () => {
    try {
      setError('');
      const res = await api.overview();
      setData(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load, refreshKey]);

  const handleQuickSim = async (scenarioId) => {
    setBusySim(scenarioId);
    try {
      const res = await api.simulate(scenarioId);
      notify?.({
        type: res?.risk?.severity === 'High' ? 'error' : 'warning',
        title: `Attack Simulated: ${res?.ml_result?.attack_category}`,
        message: `${res?.event?.device_id} scored ${res?.risk?.risk_score}/100 (${res?.risk?.severity}).`,
      });
      await load();
      onGlobalRefresh?.();
    } catch (err) {
      notify?.({ type: 'error', title: 'Simulation error', message: err.message });
    } finally {
      setBusySim(null);
    }
  };

  if (loading && !data) return <LoadingState label="Loading SOC overview..." />;
  if (error && !data) return <ErrorBanner message={error} onRetry={load} />;

  const { posture, kpis, risk_distribution, attack_categories, timeline, recent_incidents } = data;

  const postureStyles = {
    Critical: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
    Elevated: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
    Guarded: 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200',
    Healthy: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
  };

  const chartTimeline = (timeline || []).map((t) => ({
    time: formatTime(t.timestamp),
    risk: t.risk_score,
    anomaly: t.anomaly_score,
    bytes: Math.round(t.bytes_out),
  }));

  return (
    <div className="space-y-6">
      {/* Header & Security Posture */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">Security Overview</h1>
          <p className="mt-1 text-sm text-slate-400">
            Real-time Zero-Trust posture across monitored endpoints, ML detections, and active incidents.
          </p>
        </div>
        <div
          className={`flex items-center gap-3 rounded-xl border px-4 py-2.5 text-xs font-medium ${
            postureStyles[posture.status] || postureStyles.Healthy
          }`}
        >
          {posture.status === 'Healthy' ? (
            <ShieldCheck className="h-4 w-4 shrink-0" />
          ) : (
            <AlertTriangle className="h-4 w-4 shrink-0" />
          )}
          <div>
            <p className="text-[10px] uppercase tracking-wider opacity-75">Network Posture: {posture.status}</p>
            <p className="font-semibold">{posture.label}</p>
          </div>
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={load} />}

      {/* KPI Grid */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          title="Connected Devices"
          value={kpis.total_devices}
          subtitle={`${kpis.quarantined_devices} quarantined • ${kpis.restricted_devices} restricted`}
          icon={Monitor}
          accent="cyan"
        />
        <StatCard
          title="Active Threats"
          value={kpis.active_threats}
          subtitle={`${kpis.high_risk_active} high-severity requiring action`}
          icon={ShieldAlert}
          accent={kpis.active_threats > 0 ? 'rose' : 'emerald'}
        />
        <StatCard
          title="Zero-Trust Score"
          value={`${kpis.avg_trust_score}%`}
          subtitle="Fleet-wide continuous trust avg"
          icon={ShieldCheck}
          accent="emerald"
        />
        <StatCard
          title="Traffic Split"
          value={`${kpis.suspicious_events}/${kpis.total_events}`}
          subtitle={`${kpis.normal_events} benign • ${kpis.blocked_ips} IPs blocked`}
          icon={Activity}
          accent="amber"
        />
      </div>

      {/* Interactive Demo Strip */}
      <div className="soc-panel rounded-xl p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Zap className="h-4 w-4 text-cyan-400" />
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
              Interactive Attack Simulation (Full Detection → Investigation Pipeline)
            </h2>
          </div>
          <span className="font-mono text-[10px] text-slate-500">All responses simulated locally</span>
        </div>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          {QUICK_SIM_BUTTONS.map((btn) => (
            <button
              key={btn.id}
              disabled={busySim !== null}
              onClick={() => handleQuickSim(btn.id)}
              className="group flex items-center justify-between rounded-lg border border-slate-800 bg-obsidian/70 px-3.5 py-2.5 text-left transition hover:border-cyan-500/40 hover:bg-card-hover disabled:opacity-60"
            >
              <div>
                <p className="text-xs font-semibold text-slate-100 group-hover:text-cyan-200">{btn.label}</p>
                <p className="text-[11px] text-slate-500">{btn.sub}</p>
              </div>
              <span className="font-mono text-[10px] font-semibold text-cyan-400">
                {busySim === btn.id ? '...' : 'Launch →'}
              </span>
            </button>
          ))}
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="soc-panel rounded-xl p-5 lg:col-span-8">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-white">Risk & Anomaly Timeline</h2>
              <p className="text-xs text-slate-400">Last 20 analyzed network telemetry flows</p>
            </div>
            <div className="flex items-center gap-4 text-[11px] text-slate-400">
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-rose-400" /> Risk Score
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-cyan-400" /> IF Anomaly
              </span>
            </div>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartTimeline} margin={{ top: 6, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="riskGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#F43F5E" stopOpacity={0.35} />
                    <stop offset="100%" stopColor="#F43F5E" stopOpacity={0.0} />
                  </linearGradient>
                  <linearGradient id="anomGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#22D3EE" stopOpacity={0.28} />
                    <stop offset="100%" stopColor="#22D3EE" stopOpacity={0.0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="time" stroke="#64748B" fontSize={10} tickLine={false} />
                <YAxis domain={[0, 100]} stroke="#64748B" fontSize={10} tickLine={false} />
                <Tooltip content={<ChartTooltip />} />
                <Area type="monotone" dataKey="risk" name="Risk" stroke="#F43F5E" strokeWidth={2} fill="url(#riskGrad)" />
                <Area type="monotone" dataKey="anomaly" name="Anomaly" stroke="#22D3EE" strokeWidth={2} fill="url(#anomGrad)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-panel rounded-xl p-5 lg:col-span-4">
          <h2 className="text-sm font-semibold text-white">Risk Distribution</h2>
          <p className="text-xs text-slate-400">Event breakdown by Zero-Trust threshold</p>
          <div className="h-48">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={risk_distribution}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={52}
                  outerRadius={76}
                  paddingAngle={4}
                  strokeWidth={0}
                >
                  {risk_distribution.map((entry) => (
                    <Cell key={entry.severity} fill={RISK_COLORS[entry.severity]} />
                  ))}
                </Pie>
                <Tooltip content={<ChartTooltip />} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-2 space-y-2">
            {risk_distribution.map((item) => (
              <div key={item.severity} className="flex items-center justify-between text-xs">
                <span className="flex items-center gap-2 text-slate-300">
                  <span className="h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: RISK_COLORS[item.severity] }} />
                  {item.name}
                </span>
                <span className="font-mono font-semibold text-slate-100">{item.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Bottom Row: Attack Categories & Recent Incidents */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="soc-panel rounded-xl p-5 lg:col-span-4">
          <h2 className="text-sm font-semibold text-white">Detected Attack Categories</h2>
          <p className="mb-4 text-xs text-slate-400">Random Forest threat classifications</p>
          {attack_categories.length === 0 ? (
            <EmptyState icon={ShieldCheck} title="No malicious traffic" description="Trigger a simulation to populate detections." />
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={attack_categories} layout="vertical" margin={{ left: 10, right: 16 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" horizontal={false} />
                  <XAxis type="number" allowDecimals={false} stroke="#64748B" fontSize={10} />
                  <YAxis type="category" dataKey="category" stroke="#94A3B8" fontSize={11} width={108} />
                  <Tooltip content={<ChartTooltip />} />
                  <Bar dataKey="count" name="Events" fill="#A78BFA" radius={[0, 6, 6, 0]} barSize={18} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="soc-panel rounded-xl p-5 lg:col-span-8">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-white">Recent Security Incidents</h2>
              <p className="text-xs text-slate-400">Click an incident to open its AI Investigation report</p>
            </div>
            <button
              onClick={() => navigate('/response')}
              className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              Response Centre <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          {recent_incidents.length === 0 ? (
            <EmptyState icon={Ban} title="No incidents logged" description="System telemetry is currently clean." />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500">
                    <th className="pb-2.5 pr-3">Device</th>
                    <th className="pb-2.5 pr-3">Category</th>
                    <th className="pb-2.5 pr-3">Risk</th>
                    <th className="pb-2.5 pr-3">Severity</th>
                    <th className="pb-2.5 pr-3">Status</th>
                    <th className="pb-2.5 text-right">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {recent_incidents.map((inc) => (
                    <tr
                      key={inc.id}
                      onClick={() => navigate(`/investigation?incident=${inc.id}`)}
                      className="cursor-pointer transition hover:bg-slate-800/40"
                    >
                      <td className="py-3 pr-3 font-mono font-medium text-slate-100">{inc.device_id}</td>
                      <td className="py-3 pr-3 text-slate-300">{inc.attack_category}</td>
                      <td className="py-3 pr-3">
                        <RiskScorePill score={inc.risk_score} />
                      </td>
                      <td className="py-3 pr-3">
                        <SeverityBadge severity={inc.severity} />
                      </td>
                      <td className="py-3 pr-3">
                        <StatusBadge status={inc.status} />
                      </td>
                      <td className="py-3 text-right font-mono text-[11px] text-slate-400">
                        {formatDateTime(inc.created_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
