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
  Activity,
  AlertTriangle,
  ArrowRight,
  Ban,
  CheckCircle2,
  Cpu,
  Monitor,
  Server,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { api, formatBytesMB, formatDateTime, formatTime } from '../services/api';
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  PageHeader,
  RiskScorePill,
  SeverityBadge,
  StatCard,
  StatusBadge,
} from '../components/ui';

const RISK_COLORS = {
  Low: '#10B981',
  Medium: '#F59E0B',
  High: '#EF4444',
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
    <div className="rounded border border-[#26364B] bg-[#0B1220] px-2.5 py-2 text-[11px] shadow-lg">
      <p className="mb-1 font-mono text-[10px] text-slate-400">{label}</p>
      {payload.map((entry) => (
        <p key={entry.dataKey} className="flex items-center justify-between gap-4 font-mono">
          <span style={{ color: entry.color }}>{entry.name}:</span>
          <span className="font-semibold text-white">{entry.value}</span>
        </p>
      ))}
    </div>
  );
};

export default function OverviewPage({ refreshKey, onGlobalRefresh, notify }) {
  const [data, setData] = useState(null);
  const [devices, setDevices] = useState([]);
  const [health, setHealth] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [busySim, setBusySim] = useState(null);
  const navigate = useNavigate();

  const load = useCallback(async () => {
    try {
      setError('');
      const [ov, devRes, healthRes] = await Promise.all([api.overview(), api.devices(), api.health()]);
      setData(ov);
      setDevices(devRes.devices || []);
      setHealth(healthRes);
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
        title: `Simulated ${res?.ml_result?.attack_category}`,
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

  if (loading && !data) return <LoadingState label="Loading security overview..." />;
  if (error && !data) return <ErrorBanner message={error} onRetry={load} />;

  const { posture, kpis, risk_distribution, attack_categories, timeline, recent_incidents } = data;

  const postureStyles = {
    Critical: 'border-rose-500/35 bg-rose-500/10 text-rose-200',
    Elevated: 'border-amber-500/35 bg-amber-500/10 text-amber-200',
    Guarded: 'border-[#3B82F6]/35 bg-[#3B82F6]/10 text-[#93C5FD]',
    Healthy: 'border-emerald-500/35 bg-emerald-500/10 text-emerald-200',
  };

  const chartTimeline = (timeline || []).map((t) => ({
    time: formatTime(t.timestamp),
    risk: t.risk_score,
    anomaly: t.anomaly_score,
    bytes: Math.round(t.bytes_out),
  }));

  return (
    <div className="space-y-4">
      <PageHeader
        title="Security Overview"
        subtitle="Zero-Trust posture across monitored endpoints, dual-model ML detections, and incident queues."
        badge={
          <span className="rounded border border-[#26364B] bg-[#111C2E] px-2 py-0.5 font-mono text-[10px] text-slate-400">
            SIMULATED TELEMETRY
          </span>
        }
        actions={
          <div className={`flex items-center gap-2 rounded border px-3 py-1.5 text-xs ${postureStyles[posture.status] || postureStyles.Healthy}`}>
            {posture.status === 'Healthy' ? (
              <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
            ) : (
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            )}
            <span className="font-semibold">{posture.status}:</span>
            <span className="opacity-90">{posture.label}</span>
          </div>
        }
      />

      {error && <ErrorBanner message={error} onRetry={load} />}

      {/* KPI Row */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          title="Monitored Devices"
          value={kpis.total_devices}
          subtitle={`${kpis.quarantined_devices} quarantined · ${kpis.restricted_devices} restricted`}
          icon={Monitor}
          accent="blue"
        />
        <StatCard
          title="Active Incidents"
          value={kpis.active_threats}
          subtitle={`${kpis.high_risk_active} high-severity open`}
          icon={ShieldAlert}
          accent={kpis.active_threats > 0 ? 'rose' : 'emerald'}
        />
        <StatCard
          title="Fleet Trust Score"
          value={`${kpis.avg_trust_score}%`}
          subtitle="Zero-Trust continuous average"
          icon={ShieldCheck}
          accent="emerald"
        />
        <StatCard
          title="Flagged Flows"
          value={`${kpis.suspicious_events}/${kpis.total_events}`}
          subtitle={`${kpis.normal_events} benign · ${kpis.blocked_ips} IPs blocked`}
          icon={Activity}
          accent="amber"
        />
      </div>

      {/* Charts Row: Traffic/Risk Trends + Severity Distribution */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="soc-panel rounded-md p-4 lg:col-span-8">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-[#26364B] pb-2.5">
            <div>
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                Network Risk & Anomaly Trends
              </h2>
              <p className="text-[11px] text-slate-400">Last 20 inspected telemetry flows (Risk Score vs Isolation Forest)</p>
            </div>
            <div className="flex items-center gap-4 text-[11px] text-slate-400">
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-sm bg-rose-500" /> Risk Score
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-sm bg-[#3B82F6]" /> IF Anomaly
              </span>
            </div>
          </div>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartTimeline} margin={{ top: 6, right: 8, left: -22, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E2D42" />
                <XAxis dataKey="time" stroke="#64748B" fontSize={10} tickLine={false} />
                <YAxis domain={[0, 100]} stroke="#64748B" fontSize={10} tickLine={false} />
                <Tooltip content={<ChartTooltip />} />
                <Area
                  type="monotone"
                  dataKey="risk"
                  name="Risk Score"
                  stroke="#EF4444"
                  strokeWidth={1.75}
                  fill="#EF4444"
                  fillOpacity={0.08}
                />
                <Area
                  type="monotone"
                  dataKey="anomaly"
                  name="IF Anomaly"
                  stroke="#3B82F6"
                  strokeWidth={1.75}
                  fill="#3B82F6"
                  fillOpacity={0.08}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-panel rounded-md p-4 lg:col-span-4">
          <div className="mb-3 border-b border-[#26364B] pb-2.5">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">Severity Distribution</h2>
            <p className="text-[11px] text-slate-400">Flow breakdown by Zero-Trust threshold</p>
          </div>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={risk_distribution}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={46}
                  outerRadius={68}
                  paddingAngle={2}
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
          <div className="mt-2 divide-y divide-[#26364B] border-t border-[#26364B]">
            {risk_distribution.map((item) => (
              <div key={item.severity} className="flex items-center justify-between py-1.5 text-xs">
                <span className="flex items-center gap-2 text-slate-300">
                  <span className="h-2 w-2 rounded-sm" style={{ backgroundColor: RISK_COLORS[item.severity] }} />
                  {item.name}
                </span>
                <span className="font-mono font-semibold text-white">{item.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Middle Row: Recent Incidents + Attack Categories */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="soc-panel rounded-md p-4 lg:col-span-8">
          <div className="mb-3 flex items-center justify-between border-b border-[#26364B] pb-2.5">
            <div>
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">Recent Security Incidents</h2>
              <p className="text-[11px] text-slate-400">Select any row to open the structured Investigation workspace</p>
            </div>
            <button
              onClick={() => navigate('/incidents')}
              className="inline-flex items-center gap-1 text-xs font-medium text-[#3B82F6] hover:text-[#60A5FA]"
            >
              View All Incidents <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          {recent_incidents.length === 0 ? (
            <EmptyState icon={Ban} title="No incidents logged" description="Telemetry is currently within baseline." />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#26364B] text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    <th className="pb-2 pr-3">ID</th>
                    <th className="pb-2 pr-3">Device</th>
                    <th className="pb-2 pr-3">Category</th>
                    <th className="pb-2 pr-3">Risk</th>
                    <th className="pb-2 pr-3">Severity</th>
                    <th className="pb-2 pr-3">Status</th>
                    <th className="pb-2 text-right">Detected</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#26364B]/70">
                  {recent_incidents.map((inc) => (
                    <tr
                      key={inc.id}
                      onClick={() => navigate(`/investigation?incident=${inc.id}`)}
                      className="cursor-pointer transition-colors hover:bg-[#16243A]"
                    >
                      <td className="py-2 pr-3 font-mono text-[11px] text-slate-400">#{inc.id}</td>
                      <td className="py-2 pr-3 font-mono font-medium text-white">{inc.device_id}</td>
                      <td className="py-2 pr-3 text-slate-300">{inc.attack_category}</td>
                      <td className="py-2 pr-3">
                        <RiskScorePill score={inc.risk_score} />
                      </td>
                      <td className="py-2 pr-3">
                        <SeverityBadge severity={inc.severity} />
                      </td>
                      <td className="py-2 pr-3">
                        <StatusBadge status={inc.status} />
                      </td>
                      <td className="py-2 text-right font-mono text-[11px] text-slate-400">
                        {formatDateTime(inc.created_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="soc-panel rounded-md p-4 lg:col-span-4">
          <div className="mb-3 border-b border-[#26364B] pb-2.5">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">Attack Classifications</h2>
            <p className="text-[11px] text-slate-400">Random Forest non-benign detections</p>
          </div>
          {attack_categories.length === 0 ? (
            <EmptyState icon={ShieldCheck} title="No malicious traffic" description="Run a simulation to populate detections." />
          ) : (
            <div className="h-52">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={attack_categories} layout="vertical" margin={{ left: 6, right: 14 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E2D42" horizontal={false} />
                  <XAxis type="number" allowDecimals={false} stroke="#64748B" fontSize={10} />
                  <YAxis type="category" dataKey="category" stroke="#94A3B8" fontSize={11} width={104} />
                  <Tooltip content={<ChartTooltip />} />
                  <Bar dataKey="count" name="Events" fill="#3B82F6" radius={[0, 3, 3, 0]} barSize={16} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Bottom Row: Device Activity + System Health + Simulation Triggers */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="soc-panel rounded-md p-4 lg:col-span-7">
          <div className="mb-3 flex items-center justify-between border-b border-[#26364B] pb-2.5">
            <div>
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">Device Activity Snapshot</h2>
              <p className="text-[11px] text-slate-400">Lowest trust endpoints and outbound volume</p>
            </div>
            <button
              onClick={() => navigate('/devices')}
              className="inline-flex items-center gap-1 text-xs font-medium text-[#3B82F6] hover:text-[#60A5FA]"
            >
              Network & Devices <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#26364B] text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  <th className="pb-2 pr-3">Device</th>
                  <th className="pb-2 pr-3">IP</th>
                  <th className="pb-2 pr-3">Status</th>
                  <th className="pb-2 pr-3">Trust</th>
                  <th className="pb-2 text-right">Outbound</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#26364B]/70">
                {devices.slice(0, 5).map((d) => (
                  <tr key={d.id} className="hover:bg-[#16243A]/60">
                    <td className="py-2 pr-3 font-mono font-medium text-white">{d.id}</td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-slate-400">{d.ip_address}</td>
                    <td className="py-2 pr-3">
                      <StatusBadge status={d.status} />
                    </td>
                    <td className="py-2 pr-3 font-mono text-slate-200">{d.trust_score}%</td>
                    <td className="py-2 text-right font-mono text-slate-300">{formatBytesMB(d.total_bytes_out)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="space-y-4 lg:col-span-5">
          {/* System Health */}
          <div className="soc-panel rounded-md p-4">
            <div className="mb-3 flex items-center justify-between border-b border-[#26364B] pb-2">
              <span className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-200">
                <Server className="h-3.5 w-3.5 text-[#3B82F6]" /> System Health
              </span>
              <span className="inline-flex items-center gap-1 font-mono text-[10px] text-emerald-400">
                <CheckCircle2 className="h-3 w-3" /> {health?.status?.toUpperCase() || 'HEALTHY'}
              </span>
            </div>
            <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
              <div className="soc-subpanel rounded p-2.5">
                <span className="block text-[10px] text-slate-500">ML Bundle</span>
                <span className="text-slate-100">{health?.ml_model?.version || 'sentinel-ml-1.0.0'}</span>
              </div>
              <div className="soc-subpanel rounded p-2.5">
                <span className="block text-[10px] text-slate-500">RF Accuracy</span>
                <span className="text-slate-100">
                  {health?.ml_model?.accuracy ? `${(health.ml_model.accuracy * 100).toFixed(2)}%` : '—'}
                </span>
              </div>
              <div className="soc-subpanel rounded p-2.5">
                <span className="block text-[10px] text-slate-500">SQLite Store</span>
                <span className="text-emerald-300">{health?.database || 'connected'}</span>
              </div>
              <div className="soc-subpanel rounded p-2.5">
                <span className="block text-[10px] text-slate-500">Investigator</span>
                <span className="text-[#93C5FD]">
                  {health?.investigator?.mode === 'gemini_api' ? 'Gemini API' : 'Local Engine'}
                </span>
              </div>
            </div>
          </div>

          {/* Quick Simulation Triggers */}
          <div className="soc-panel rounded-md p-4">
            <div className="mb-2.5 flex items-center justify-between">
              <span className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-200">
                <Zap className="h-3.5 w-3.5 text-[#3B82F6]" /> Simulated Attack Triggers
              </span>
              <span className="font-mono text-[10px] text-slate-500">Sandbox Only</span>
            </div>
            <div className="grid grid-cols-2 gap-2">
              {QUICK_SIM_BUTTONS.map((btn) => (
                <button
                  key={btn.id}
                  disabled={busySim !== null}
                  onClick={() => handleQuickSim(btn.id)}
                  className="flex items-center justify-between rounded border border-[#26364B] bg-[#0B1220] px-2.5 py-2 text-left transition-colors hover:border-[#3B82F6]/50 hover:bg-[#16243A] disabled:opacity-50"
                >
                  <div>
                    <p className="text-[11px] font-medium text-slate-100">{btn.label}</p>
                    <p className="text-[10px] text-slate-500">{btn.sub}</p>
                  </div>
                  <Cpu className="h-3 w-3 shrink-0 text-[#3B82F6]" />
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
