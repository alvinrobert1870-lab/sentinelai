import React, { useEffect, useState, useCallback, useMemo } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Activity, ChevronDown, ChevronRight, Pause, Play, RefreshCw, Search } from 'lucide-react';
import { api, formatBytesMB, formatTime } from '../services/api';
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  PageHeader,
  RiskScorePill,
  SeverityBadge,
} from '../components/ui';

export default function MonitoringPage({ refreshKey, onGlobalRefresh }) {
  const [searchParams] = useSearchParams();
  const [devices, setDevices] = useState([]);
  const [events, setEvents] = useState([]);
  const [search, setSearch] = useState(searchParams.get('q') || '');
  const [filterDevice, setFilterDevice] = useState('');
  const [filterPred, setFilterPred] = useState('');
  const [filterSeverity, setFilterSeverity] = useState('');
  const [expandedId, setExpandedId] = useState(null);
  const [liveMode, setLiveMode] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    const q = searchParams.get('q');
    if (q !== null) setSearch(q);
  }, [searchParams]);

  const load = useCallback(async () => {
    try {
      setError('');
      const [devRes, evRes] = await Promise.all([
        api.devices(),
        api.events({ limit: 120, device_id: filterDevice, prediction: filterPred, severity: filterSeverity }),
      ]);
      setDevices(devRes.devices || []);
      setEvents(evRes.events || []);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [filterDevice, filterPred, filterSeverity]);

  useEffect(() => {
    load();
  }, [load, refreshKey]);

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

  const filteredEvents = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return events;
    return events.filter(
      (ev) =>
        ev.device_id?.toLowerCase().includes(q) ||
        ev.src_ip?.toLowerCase().includes(q) ||
        ev.dst_ip?.toLowerCase().includes(q) ||
        ev.protocol?.toLowerCase().includes(q) ||
        ev.attack_category?.toLowerCase().includes(q) ||
        ev.prediction?.toLowerCase().includes(q) ||
        String(ev.dst_port).includes(q)
    );
  }, [events, search]);

  if (loading && devices.length === 0) return <LoadingState label="Loading threat monitor..." />;

  return (
    <div className="space-y-4">
      <PageHeader
        title="Threat Monitor"
        subtitle="Dense network telemetry stream with ML verdicts, risk scores, and expandable feature deviations."
        badge={
          <span className="rounded border border-[#26364B] bg-[#111C2E] px-2 py-0.5 font-mono text-[10px] text-slate-400">
            {filteredEvents.length} EVENTS
          </span>
        }
        actions={
          <>
            <button
              onClick={() => setLiveMode((v) => !v)}
              className={`inline-flex h-8 items-center gap-1.5 rounded border px-3 text-xs font-medium transition-colors ${
                liveMode
                  ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200'
                  : 'border-[#26364B] bg-[#111C2E] text-slate-200 hover:border-[#3B82F6]/50'
              }`}
            >
              {liveMode ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
              {liveMode ? 'Pause Simulated Feed' : 'Start Simulated Feed'}
            </button>
            <button
              onClick={load}
              className="inline-flex h-8 items-center gap-1.5 rounded border border-[#26364B] bg-[#111C2E] px-3 text-xs font-medium text-slate-200 hover:bg-[#16243A]"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>
          </>
        }
      />

      {error && <ErrorBanner message={error} onRetry={load} />}

      {/* Filter Bar */}
      <div className="soc-panel flex flex-wrap items-center justify-between gap-2.5 rounded-md p-3">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by IP, device, port, protocol, or attack category..."
            className="h-8 w-full rounded border border-[#26364B] bg-[#0B1220] pl-8 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-[#3B82F6] focus:outline-none"
          />
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={filterDevice}
            onChange={(e) => setFilterDevice(e.target.value)}
            className="h-8 rounded border border-[#26364B] bg-[#0B1220] px-2.5 text-xs text-slate-200 focus:border-[#3B82F6] focus:outline-none"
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
            className="h-8 rounded border border-[#26364B] bg-[#0B1220] px-2.5 text-xs text-slate-200 focus:border-[#3B82F6] focus:outline-none"
          >
            <option value="">All Verdicts</option>
            <option value="Benign">Benign</option>
            <option value="Suspicious">Suspicious</option>
            <option value="Malicious">Malicious</option>
          </select>
          <select
            value={filterSeverity}
            onChange={(e) => setFilterSeverity(e.target.value)}
            className="h-8 rounded border border-[#26364B] bg-[#0B1220] px-2.5 text-xs text-slate-200 focus:border-[#3B82F6] focus:outline-none"
          >
            <option value="">All Severities</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>
        </div>
      </div>

      {/* Dense Event Table */}
      <div className="soc-panel overflow-hidden rounded-md">
        {filteredEvents.length === 0 ? (
          <EmptyState icon={Activity} title="No matching events" description="Adjust filters or run a simulated scenario." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#26364B] bg-[#0B1220]/70 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  <th className="w-8 px-3 py-2.5"></th>
                  <th className="px-3 py-2.5">Timestamp</th>
                  <th className="px-3 py-2.5">Device</th>
                  <th className="px-3 py-2.5">Source IP</th>
                  <th className="px-3 py-2.5">Dest IP</th>
                  <th className="px-3 py-2.5">Proto / Port</th>
                  <th className="px-3 py-2.5">Out Vol</th>
                  <th className="px-3 py-2.5">Verdict</th>
                  <th className="px-3 py-2.5">Category</th>
                  <th className="px-3 py-2.5">Severity</th>
                  <th className="px-3 py-2.5 text-right">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#26364B]">
                {filteredEvents.map((ev) => {
                  const isOpen = expandedId === ev.id;
                  const deviations = ev.feature_deviations || [];
                  const anomalies = ev.detected_anomalies || [];
                  return (
                    <React.Fragment key={ev.id}>
                      <tr
                        onClick={() => setExpandedId(isOpen ? null : ev.id)}
                        className={`cursor-pointer transition-colors ${isOpen ? 'bg-[#16243A]' : 'hover:bg-[#16243A]/70'}`}
                      >
                        <td className="px-3 py-2 text-slate-500">
                          {isOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-slate-400">{formatTime(ev.timestamp)}</td>
                        <td className="px-3 py-2 font-mono font-medium text-white">{ev.device_id}</td>
                        <td className="px-3 py-2 font-mono text-[11px] text-slate-300">{ev.src_ip}</td>
                        <td className="px-3 py-2 font-mono text-[11px]">
                          <span className={ev.external_ip_flag ? 'text-amber-300' : 'text-slate-300'}>{ev.dst_ip}</span>
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-slate-400">
                          {ev.protocol || 'TCP'}:{ev.dst_port}
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-slate-200">{formatBytesMB(ev.bytes_out)}</td>
                        <td className="px-3 py-2">
                          <SeverityBadge severity={ev.prediction} />
                        </td>
                        <td className="px-3 py-2 text-slate-200">{ev.attack_category}</td>
                        <td className="px-3 py-2">
                          <SeverityBadge severity={ev.severity} />
                        </td>
                        <td className="px-3 py-2 text-right">
                          <RiskScorePill score={ev.risk_score} />
                        </td>
                      </tr>

                      {isOpen && (
                        <tr className="bg-[#0B1220]">
                          <td colSpan={11} className="border-t border-[#26364B] px-5 py-4">
                            <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
                              <div className="lg:col-span-6">
                                <p className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                                  Feature Deviations vs Device Baseline
                                </p>
                                <div className="space-y-1.5">
                                  {deviations.slice(0, 5).map((dev) => {
                                    const widthPct = Math.min(100, Math.abs(dev.z_score) * 14);
                                    return (
                                      <div key={dev.feature} className="rounded border border-[#26364B] bg-[#111C2E] p-2">
                                        <div className="mb-1 flex items-center justify-between text-[11px]">
                                          <span className="font-medium text-slate-200">{dev.label}</span>
                                          <span className="font-mono text-slate-400">
                                            {dev.value} <span className="text-slate-600">vs {dev.baseline_mean}</span>{' '}
                                            <span className={Math.abs(dev.z_score) > 2 ? 'text-rose-300' : 'text-slate-400'}>
                                              ({dev.z_score > 0 ? '+' : ''}
                                              {dev.z_score}σ)
                                            </span>
                                          </span>
                                        </div>
                                        <div className="h-1 w-full rounded bg-[#0B1220]">
                                          <div
                                            className={`h-full rounded ${
                                              Math.abs(dev.z_score) >= 3
                                                ? 'bg-rose-500'
                                                : Math.abs(dev.z_score) >= 1.5
                                                ? 'bg-amber-500'
                                                : 'bg-[#3B82F6]'
                                            }`}
                                            style={{ width: `${Math.max(4, widthPct)}%` }}
                                          />
                                        </div>
                                      </div>
                                    );
                                  })}
                                </div>
                              </div>

                              <div className="lg:col-span-6">
                                <p className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                                  ML Telemetry & Evidence
                                </p>
                                <div className="mb-3 grid grid-cols-3 gap-2 font-mono text-[11px]">
                                  <div className="rounded border border-[#26364B] bg-[#111C2E] p-2">
                                    <span className="block text-[10px] text-slate-500">RF Confidence</span>
                                    <span className="text-white">{(ev.confidence * 100).toFixed(1)}%</span>
                                  </div>
                                  <div className="rounded border border-[#26364B] bg-[#111C2E] p-2">
                                    <span className="block text-[10px] text-slate-500">IF Anomaly</span>
                                    <span className="text-[#93C5FD]">{ev.anomaly_score}/100</span>
                                  </div>
                                  <div className="rounded border border-[#26364B] bg-[#111C2E] p-2">
                                    <span className="block text-[10px] text-slate-500">Conn / Failed</span>
                                    <span className="text-white">
                                      {ev.connection_freq}/m · {ev.failed_logins}
                                    </span>
                                  </div>
                                </div>
                                {anomalies.length > 0 ? (
                                  <ul className="space-y-1.5 text-xs text-slate-300">
                                    {anomalies.map((item, idx) => (
                                      <li key={idx} className="flex items-start gap-2 rounded border border-[#26364B] bg-[#111C2E] px-2.5 py-1.5">
                                        <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-rose-400" />
                                        <span>{item}</span>
                                      </li>
                                    ))}
                                  </ul>
                                ) : (
                                  <p className="text-xs text-slate-500">No anomalous indicators flagged for this flow.</p>
                                )}
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
