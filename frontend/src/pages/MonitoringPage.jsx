import React, { useEffect, useState, useCallback } from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from 'recharts';
import { Activity, Monitor, Pause, Play, RefreshCw, Server, Laptop } from 'lucide-react';
import { api, formatBytesMB, formatTime } from '../services/api';
import {
  SeverityBadge,
  StatusBadge,
  RiskScorePill,
  LoadingState,
  ErrorBanner,
} from '../components/ui';

export default function MonitoringPage({ refreshKey, onGlobalRefresh }) {
  const [devices, setDevices] = useState([]);
  const [events, setEvents] = useState([]);
  const [filterDevice, setFilterDevice] = useState('');
  const [filterPred, setFilterPred] = useState('');
  const [liveMode, setLiveMode] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      setError('');
      const [devRes, evRes] = await Promise.all([
        api.devices(),
        api.events({ limit: 45, device_id: filterDevice, prediction: filterPred }),
      ]);
      setDevices(devRes.devices || []);
      setEvents(evRes.events || []);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [filterDevice, filterPred]);

  useEffect(() => {
    load();
  }, [load, refreshKey]);

  // Optional live simulated corporate traffic feed.
  useEffect(() => {
    if (!liveMode) return undefined;
    const timer = setInterval(async () => {
      try {
        await api.simulate('normal_traffic');
        await load();
        onGlobalRefresh?.();
      } catch {
        setLiveMode(false);
      }
    }, 3500);
    return () => clearInterval(timer);
  }, [liveMode, load, onGlobalRefresh]);

  if (loading && devices.length === 0) return <LoadingState label="Loading network telemetry..." />;

  const deviceTrafficChart = devices.slice(0, 8).map((d) => ({
    device: d.id.replace('Employee-', 'Emp-'),
    outbound: Math.round(d.total_bytes_out),
    inbound: Math.round(d.total_bytes_in),
  }));

  const deviceIcon = (type) => {
    if (type === 'Server' || type === 'Database' || type === 'Gateway') return Server;
    if (type === 'Laptop') return Laptop;
    return Monitor;
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">Live Network Monitoring</h1>
          <p className="mt-1 text-sm text-slate-400">
            Connected endpoint inventory, traffic volume baselines, and streaming flow telemetry.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={() => setLiveMode((v) => !v)}
            className={`inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-semibold transition ${
              liveMode
                ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200 hover:bg-emerald-500/25'
                : 'border-slate-700 bg-surface text-slate-200 hover:border-cyan-500/40'
            }`}
          >
            {liveMode ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
            {liveMode ? 'Pause Live Feed' : 'Start Live Feed'}
          </button>
          <button
            onClick={load}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-surface px-3 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={load} />}

      {/* Device Cards */}
      <div>
        <h2 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
          Monitored Endpoints ({devices.length})
        </h2>
        <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-5">
          {devices.map((dev) => {
            const Icon = deviceIcon(dev.device_type);
            const selected = filterDevice === dev.id;
            const trustColor =
              dev.trust_score >= 70 ? 'bg-emerald-400' : dev.trust_score >= 40 ? 'bg-amber-400' : 'bg-rose-400';
            return (
              <button
                key={dev.id}
                onClick={() => setFilterDevice(selected ? '' : dev.id)}
                className={`soc-panel rounded-xl p-3.5 text-left transition ${
                  selected ? 'border-cyan-500/60 ring-1 ring-cyan-500/30' : 'hover:border-slate-600'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Icon className="h-4 w-4 shrink-0 text-cyan-400" />
                    <span className="truncate font-mono text-xs font-semibold text-white">{dev.id}</span>
                  </div>
                  <StatusBadge status={dev.status} />
                </div>
                <p className="mt-1.5 font-mono text-[10px] text-slate-400">
                  {dev.ip_address} • {dev.department}
                </p>
                <div className="mt-3">
                  <div className="mb-1 flex items-center justify-between text-[10px]">
                    <span className="text-slate-500">Zero-Trust</span>
                    <span className="font-mono font-semibold text-slate-200">{dev.trust_score}%</span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div className={`h-full rounded-full ${trustColor}`} style={{ width: `${dev.trust_score}%` }} />
                  </div>
                </div>
                <div className="mt-2.5 flex items-center justify-between font-mono text-[10px] text-slate-400">
                  <span>Out: {formatBytesMB(dev.total_bytes_out)}</span>
                  <span className={dev.alert_count > 0 ? 'text-rose-300' : 'text-slate-500'}>
                    {dev.alert_count} alerts
                  </span>
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Outbound vs Inbound Chart */}
      <div className="soc-panel rounded-xl p-5">
        <div className="mb-3 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-white">Data Transfer Volume by Device (MB)</h2>
            <p className="text-xs text-slate-400">Cumulative outbound vs inbound bytes observed</p>
          </div>
          <div className="flex items-center gap-4 text-[11px] text-slate-400">
            <span className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-sm bg-cyan-400" /> Outbound
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-sm bg-indigo-400" /> Inbound
            </span>
          </div>
        </div>
        <div className="h-56">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={deviceTrafficChart}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
              <XAxis dataKey="device" stroke="#94A3B8" fontSize={10} />
              <YAxis stroke="#64748B" fontSize={10} />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#060A12',
                  borderColor: '#334155',
                  borderRadius: '0.5rem',
                  fontSize: '11px',
                }}
              />
              <Bar dataKey="outbound" name="Outbound MB" fill="#22D3EE" radius={[4, 4, 0, 0]} />
              <Bar dataKey="inbound" name="Inbound MB" fill="#818CF8" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Event Stream Table */}
      <div className="soc-panel rounded-xl p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-white">Network Events Stream</h2>
            {liveMode && (
              <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                LIVE
              </span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={filterDevice}
              onChange={(e) => setFilterDevice(e.target.value)}
              className="rounded-lg border border-slate-700 bg-obsidian px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
            >
              <option value="">All Devices</option>
              {devices.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.id}
                </option>
              ))}
            </select>
            <select
              value={filterPred}
              onChange={(e) => setFilterPred(e.target.value)}
              className="rounded-lg border border-slate-700 bg-obsidian px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
            >
              <option value="">All Verdicts</option>
              <option value="Benign">Benign</option>
              <option value="Suspicious">Suspicious</option>
              <option value="Malicious">Malicious</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500">
                <th className="pb-2.5 pr-3">Time</th>
                <th className="pb-2.5 pr-3">Device</th>
                <th className="pb-2.5 pr-3">Source → Dest</th>
                <th className="pb-2.5 pr-3">Port</th>
                <th className="pb-2.5 pr-3">Out Vol</th>
                <th className="pb-2.5 pr-3">Conn/min</th>
                <th className="pb-2.5 pr-3">ML Verdict</th>
                <th className="pb-2.5 pr-3">Category</th>
                <th className="pb-2.5 text-right">Risk</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {events.map((ev) => (
                <tr key={ev.id} className="hover:bg-slate-800/35">
                  <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400">{formatTime(ev.timestamp)}</td>
                  <td className="py-2.5 pr-3 font-mono font-medium text-slate-100">{ev.device_id}</td>
                  <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-300">
                    {ev.src_ip} <span className="text-slate-600">→</span>{' '}
                    <span className={ev.external_ip_flag ? 'text-amber-300' : 'text-slate-300'}>{ev.dst_ip}</span>
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-slate-400">{ev.dst_port}</td>
                  <td className="py-2.5 pr-3 font-mono text-slate-200">{formatBytesMB(ev.bytes_out)}</td>
                  <td className="py-2.5 pr-3 font-mono text-slate-300">{ev.connection_freq}</td>
                  <td className="py-2.5 pr-3">
                    <SeverityBadge severity={ev.prediction} />
                  </td>
                  <td className="py-2.5 pr-3 text-slate-300">{ev.attack_category}</td>
                  <td className="py-2.5 text-right">
                    <RiskScorePill score={ev.risk_score} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
