import React, { useEffect, useState, useCallback, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Ban,
  CheckCircle2,
  ClipboardList,
  Clock,
  Search,
  ShieldAlert,
  ShieldCheck,
  Unlock,
  UserX,
} from 'lucide-react';
import { api, formatDateTime } from '../services/api';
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

export default function ResponsePage({ refreshKey, onGlobalRefresh, notify }) {
  const [state, setState] = useState(null);
  const [tab, setTab] = useState('incidents');
  const [statusFilter, setStatusFilter] = useState('');
  const [search, setSearch] = useState('');
  const [selectedId, setSelectedId] = useState(null);
  const [busy, setBusy] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const navigate = useNavigate();

  const load = useCallback(async () => {
    try {
      setError('');
      const res = await api.responseState();
      setState(res);
      if (!selectedId && res.incidents?.length > 0) {
        setSelectedId(res.incidents[0].id);
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [selectedId]);

  useEffect(() => {
    load();
  }, [load, refreshKey]);

  const runAction = async (key, fn, successTitle, successMessage) => {
    setBusy(key);
    try {
      await fn();
      notify?.({ type: 'success', title: successTitle, message: successMessage });
      await load();
      onGlobalRefresh?.();
    } catch (err) {
      notify?.({ type: 'error', title: 'Action failed', message: err.message });
    } finally {
      setBusy('');
    }
  };

  const { incidents = [], blocked_ips = [], quarantined_devices = [], restricted_sessions = [], audit_logs = [] } =
    state || {};

  const filteredIncidents = useMemo(() => {
    const q = search.trim().toLowerCase();
    return incidents.filter((inc) => {
      if (statusFilter && inc.status !== statusFilter) return false;
      if (!q) return true;
      return (
        inc.device_id?.toLowerCase().includes(q) ||
        inc.attack_category?.toLowerCase().includes(q) ||
        inc.src_ip?.toLowerCase().includes(q) ||
        inc.dst_ip?.toLowerCase().includes(q) ||
        String(inc.id).includes(q)
      );
    });
  }, [incidents, statusFilter, search]);

  if (loading && !state) return <LoadingState label="Loading incident queue..." />;
  if (error && !state) return <ErrorBanner message={error} onRetry={load} />;

  const activeIncidents = incidents.filter((i) => i.status === 'open' || i.status === 'under_investigation');
  const selectedIncident = incidents.find((i) => i.id === selectedId) || filteredIncidents[0] || null;
  const incidentTimeline = selectedIncident
    ? audit_logs.filter((l) => l.incident_id === selectedIncident.id)
    : [];

  const tabs = [
    { id: 'incidents', label: `Incident Queue (${incidents.length})` },
    { id: 'quarantined', label: `Quarantined (${quarantined_devices.length})` },
    { id: 'blocked', label: `Blocked IPs (${blocked_ips.length})` },
    { id: 'restricted', label: `Restricted Sessions (${restricted_sessions.length})` },
    { id: 'audit', label: `Audit Log (${audit_logs.length})` },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Incidents & Response"
        subtitle="Prioritized incident queue, evidence timeline, and simulated containment controls."
        badge={
          <span className="rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 font-mono text-[10px] text-amber-300">
            SIMULATED CONTAINMENT · NO REAL FIREWALL CHANGES
          </span>
        }
      />

      {error && <ErrorBanner message={error} onRetry={load} />}

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard title="Active Incidents" value={activeIncidents.length} subtitle="Open / under investigation" icon={ShieldAlert} accent="rose" />
        <StatCard title="Quarantined Devices" value={quarantined_devices.length} subtitle="Isolated in simulation" icon={ShieldCheck} accent="amber" />
        <StatCard title="Blocked IPs" value={blocked_ips.length} subtitle="Simulated denylist rules" icon={Ban} accent="blue" />
        <StatCard title="Restricted Sessions" value={restricted_sessions.length} subtitle="Step-up auth enforced" icon={UserX} accent="violet" />
      </div>

      {/* Main Workspace */}
      <div className="soc-panel rounded-md p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-[#26364B] pb-3">
          <div className="flex flex-wrap gap-1.5">
            {tabs.map((t) => (
              <button
                key={t.id}
                onClick={() => setTab(t.id)}
                className={`rounded px-3 py-1.5 text-xs font-medium transition-colors ${
                  tab === t.id
                    ? 'border border-[#3B82F6]/40 bg-[#3B82F6]/15 text-white'
                    : 'border border-transparent text-slate-400 hover:bg-[#16243A] hover:text-slate-200'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          {tab === 'incidents' && (
            <div className="flex items-center gap-2">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3 w-3 -translate-y-1/2 text-slate-500" />
                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search queue..."
                  className="h-7 w-44 rounded border border-[#26364B] bg-[#0B1220] pl-7 pr-2 text-xs text-slate-100 placeholder-slate-500 focus:border-[#3B82F6] focus:outline-none"
                />
              </div>
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="h-7 rounded border border-[#26364B] bg-[#0B1220] px-2 text-xs text-slate-200 focus:border-[#3B82F6] focus:outline-none"
              >
                <option value="">All Statuses</option>
                <option value="under_investigation">Investigating</option>
                <option value="open">Open</option>
                <option value="contained">Contained</option>
                <option value="resolved">Resolved</option>
              </select>
            </div>
          )}
        </div>

        {/* Incident Queue + Detail Split */}
        {tab === 'incidents' && (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            <div className="overflow-x-auto lg:col-span-7">
              {filteredIncidents.length === 0 ? (
                <EmptyState icon={CheckCircle2} title="No matching incidents" description="Adjust filters or simulate a scenario." />
              ) : (
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#26364B] text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      <th className="pb-2 pr-3">ID</th>
                      <th className="pb-2 pr-3">Device</th>
                      <th className="pb-2 pr-3">Category</th>
                      <th className="pb-2 pr-3">Priority</th>
                      <th className="pb-2 pr-3">Risk</th>
                      <th className="pb-2">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#26364B]">
                    {filteredIncidents.map((inc) => {
                      const active = selectedIncident?.id === inc.id;
                      return (
                        <tr
                          key={inc.id}
                          onClick={() => setSelectedId(inc.id)}
                          className={`cursor-pointer transition-colors ${active ? 'bg-[#16243A]' : 'hover:bg-[#16243A]/60'}`}
                        >
                          <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400">#{inc.id}</td>
                          <td className="py-2.5 pr-3 font-mono font-medium text-white">{inc.device_id}</td>
                          <td className="py-2.5 pr-3 text-slate-300">{inc.attack_category}</td>
                          <td className="py-2.5 pr-3">
                            <SeverityBadge severity={inc.severity} />
                          </td>
                          <td className="py-2.5 pr-3">
                            <RiskScorePill score={inc.risk_score} />
                          </td>
                          <td className="py-2.5">
                            <StatusBadge status={inc.status} />
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>

            {/* Selected Incident Evidence & Response Panel */}
            <div className="soc-subpanel rounded-md p-4 lg:col-span-5">
              {selectedIncident ? (
                <div className="space-y-4">
                  <div className="flex items-start justify-between gap-2 border-b border-[#26364B] pb-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[11px] text-[#3B82F6]">INCIDENT #{selectedIncident.id}</span>
                        <SeverityBadge severity={selectedIncident.severity} />
                        <StatusBadge status={selectedIncident.status} />
                      </div>
                      <h3 className="mt-1 text-sm font-semibold text-white">{selectedIncident.title}</h3>
                      <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                        {selectedIncident.src_ip} → {selectedIncident.dst_ip}
                      </p>
                    </div>
                    <RiskScorePill score={selectedIncident.risk_score} />
                  </div>

                  <div>
                    <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                      Observed Evidence
                    </p>
                    {(selectedIncident.detected_anomalies || []).length > 0 ? (
                      <ul className="space-y-1 text-xs text-slate-300">
                        {selectedIncident.detected_anomalies.map((item, i) => (
                          <li key={i} className="flex items-start gap-2">
                            <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-rose-400" />
                            <span>{item}</span>
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p className="text-xs text-slate-500">No discrete anomalies attached.</p>
                    )}
                  </div>

                  <div>
                    <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                      Response Recommendation
                    </p>
                    <p className="rounded border border-[#26364B] bg-[#111C2E] p-2.5 text-xs text-slate-200">
                      {selectedIncident.recommended_action}
                    </p>
                  </div>

                  <div>
                    <p className="mb-1.5 flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                      <Clock className="h-3 w-3" /> Incident Timeline
                    </p>
                    <div className="space-y-1.5 border-l border-[#26364B] pl-3 text-[11px]">
                      <div>
                        <span className="font-mono text-slate-400">{formatDateTime(selectedIncident.created_at)}</span>
                        <p className="text-slate-200">Incident opened by detection pipeline</p>
                      </div>
                      {incidentTimeline.map((log) => (
                        <div key={log.id}>
                          <span className="font-mono text-slate-400">{formatDateTime(log.timestamp)}</span>
                          <p className="text-slate-300">
                            <span className="font-mono text-[#93C5FD]">{log.action_type}</span> — {log.details}
                          </p>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-2 border-t border-[#26364B] pt-3">
                    <button
                      onClick={() => navigate(`/investigation?incident=${selectedIncident.id}`)}
                      className="rounded border border-[#3B82F6]/40 bg-[#3B82F6]/15 px-2.5 py-1.5 text-[11px] font-medium text-white hover:bg-[#3B82F6]/25"
                    >
                      Open Investigation
                    </button>
                    <button
                      disabled={busy !== ''}
                      onClick={() =>
                        runAction(
                          `q-${selectedIncident.id}`,
                          () => api.quarantine(selectedIncident.device_id, selectedIncident.id, false),
                          'Device Quarantined (Simulated)',
                          `${selectedIncident.device_id} isolated.`
                        )
                      }
                      className="rounded border border-rose-500/35 bg-rose-500/15 px-2.5 py-1.5 text-[11px] font-medium text-rose-200 hover:bg-rose-500/25 disabled:opacity-50"
                    >
                      Quarantine
                    </button>
                    <button
                      disabled={busy !== ''}
                      onClick={() =>
                        runAction(
                          `b-${selectedIncident.id}`,
                          () => api.blockIp(selectedIncident.dst_ip, selectedIncident.id, false),
                          'IP Blocked (Simulated)',
                          `${selectedIncident.dst_ip} added to denylist.`
                        )
                      }
                      className="rounded border border-amber-500/35 bg-amber-500/15 px-2.5 py-1.5 text-[11px] font-medium text-amber-200 hover:bg-amber-500/25 disabled:opacity-50"
                    >
                      Block IP
                    </button>
                    {selectedIncident.status !== 'resolved' && (
                      <button
                        disabled={busy !== ''}
                        onClick={() =>
                          runAction(
                            `r-${selectedIncident.id}`,
                            () => api.resolveIncident(selectedIncident.id, 'resolved'),
                            'Incident Resolved',
                            `Incident #${selectedIncident.id} marked resolved.`
                          )
                        }
                        className="rounded border border-emerald-500/35 bg-emerald-500/15 px-2.5 py-1.5 text-[11px] font-medium text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50"
                      >
                        Resolve
                      </button>
                    )}
                  </div>
                </div>
              ) : (
                <EmptyState icon={ShieldCheck} title="Select an incident" description="Choose an incident from the queue to inspect evidence and actions." />
              )}
            </div>
          </div>
        )}

        {tab === 'quarantined' && (
          <div className="space-y-2.5">
            {quarantined_devices.length === 0 ? (
              <EmptyState icon={ShieldCheck} title="No devices quarantined" description="Simulated quarantined endpoints appear here." />
            ) : (
              quarantined_devices.map((dev) => (
                <div key={dev.id} className="flex items-center justify-between rounded border border-rose-500/30 bg-[#0B1220] p-3.5">
                  <div>
                    <p className="font-mono text-xs font-semibold text-white">{dev.id}</p>
                    <p className="text-[11px] text-slate-400">
                      {dev.ip_address} · {dev.department} · Owner: {dev.owner}
                    </p>
                  </div>
                  <button
                    disabled={busy !== ''}
                    onClick={() =>
                      runAction(
                        `rel-${dev.id}`,
                        () => api.quarantine(dev.id, null, true),
                        'Device Released',
                        `${dev.id} restored to online status.`
                      )
                    }
                    className="inline-flex items-center gap-1.5 rounded border border-emerald-500/35 bg-emerald-500/15 px-3 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/25"
                  >
                    <Unlock className="h-3.5 w-3.5" /> Release
                  </button>
                </div>
              ))
            )}
          </div>
        )}

        {tab === 'blocked' && (
          <div className="space-y-2.5">
            {blocked_ips.length === 0 ? (
              <EmptyState icon={Ban} title="No blocked IPs" description="Simulated firewall rules appear here." />
            ) : (
              blocked_ips.map((item) => (
                <div key={item.id} className="flex items-center justify-between rounded border border-[#26364B] bg-[#0B1220] p-3.5">
                  <div>
                    <p className="font-mono text-xs font-semibold text-rose-300">{item.ip_address}</p>
                    <p className="text-[11px] text-slate-400">{item.reason}</p>
                    <p className="mt-0.5 font-mono text-[10px] text-slate-500">
                      Blocked by {item.blocked_by} · {formatDateTime(item.created_at)}
                    </p>
                  </div>
                  <button
                    disabled={busy !== ''}
                    onClick={() =>
                      runAction(
                        `unb-${item.id}`,
                        () => api.blockIp(item.ip_address, item.incident_id, true),
                        'IP Unblocked',
                        `${item.ip_address} removed from simulated denylist.`
                      )
                    }
                    className="rounded border border-[#26364B] bg-[#111C2E] px-3 py-1.5 text-xs text-slate-200 hover:border-[#3B82F6]/50"
                  >
                    Unblock
                  </button>
                </div>
              ))
            )}
          </div>
        )}

        {tab === 'restricted' && (
          <div className="space-y-2.5">
            {restricted_sessions.length === 0 ? (
              <EmptyState icon={UserX} title="No restricted sessions" description="Sessions under step-up verification appear here." />
            ) : (
              restricted_sessions.map((item) => (
                <div key={item.id} className="rounded border border-amber-500/30 bg-[#0B1220] p-3.5">
                  <div className="flex items-center justify-between">
                    <p className="font-mono text-xs font-semibold text-white">
                      {item.device_id} <span className="text-slate-400">({item.user_name})</span>
                    </p>
                    <StatusBadge status={item.status} />
                  </div>
                  <p className="mt-1 text-[11px] text-slate-400">{item.reason}</p>
                  <p className="mt-0.5 font-mono text-[10px] text-slate-500">{formatDateTime(item.created_at)}</p>
                </div>
              ))
            )}
          </div>
        )}

        {tab === 'audit' && (
          <div className="overflow-x-auto">
            {audit_logs.length === 0 ? (
              <EmptyState icon={ClipboardList} title="No audit events" />
            ) : (
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#26364B] text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    <th className="pb-2 pr-3">Timestamp</th>
                    <th className="pb-2 pr-3">Actor</th>
                    <th className="pb-2 pr-3">Action</th>
                    <th className="pb-2 pr-3">Target</th>
                    <th className="pb-2 pr-3">Severity</th>
                    <th className="pb-2">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#26364B]/70">
                  {audit_logs.map((log) => (
                    <tr key={log.id} className="hover:bg-[#16243A]/60">
                      <td className="py-2 pr-3 font-mono text-[11px] text-slate-400">{formatDateTime(log.timestamp)}</td>
                      <td className="py-2 pr-3 font-mono text-[#93C5FD]">{log.actor}</td>
                      <td className="py-2 pr-3 font-mono text-[11px] font-medium text-slate-200">{log.action_type}</td>
                      <td className="py-2 pr-3 font-mono text-slate-300">{log.target}</td>
                      <td className="py-2 pr-3">
                        <SeverityBadge severity={log.severity} />
                      </td>
                      <td className="py-2 text-slate-400">{log.details}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
