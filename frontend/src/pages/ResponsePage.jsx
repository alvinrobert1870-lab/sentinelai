import React, { useEffect, useState, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ShieldAlert,
  Ban,
  UserX,
  CheckCircle2,
  ClipboardList,
  Unlock,
  ShieldCheck,
} from 'lucide-react';
import { api, formatDateTime } from '../services/api';
import {
  StatCard,
  SeverityBadge,
  StatusBadge,
  RiskScorePill,
  LoadingState,
  ErrorBanner,
  EmptyState,
} from '../components/ui';

export default function ResponsePage({ refreshKey, onGlobalRefresh, notify }) {
  const [state, setState] = useState(null);
  const [tab, setTab] = useState('incidents');
  const [busy, setBusy] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const navigate = useNavigate();

  const load = useCallback(async () => {
    try {
      setError('');
      const res = await api.responseState();
      setState(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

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

  if (loading && !state) return <LoadingState label="Loading response centre..." />;
  if (error && !state) return <ErrorBanner message={error} onRetry={load} />;

  const { incidents = [], blocked_ips = [], quarantined_devices = [], restricted_sessions = [], audit_logs = [] } =
    state;
  const activeIncidents = incidents.filter((i) => i.status === 'open' || i.status === 'under_investigation');

  const tabs = [
    { id: 'incidents', label: `Incidents (${incidents.length})` },
    { id: 'quarantined', label: `Quarantined (${quarantined_devices.length})` },
    { id: 'blocked', label: `Blocked IPs (${blocked_ips.length})` },
    { id: 'restricted', label: `Restricted Sessions (${restricted_sessions.length})` },
    { id: 'audit', label: `Audit Logs (${audit_logs.length})` },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">Response Centre</h1>
          <p className="mt-1 text-sm text-slate-400">
            Simulated incident containment, firewall IP blocking, device quarantine, and immutable security audit log.
          </p>
        </div>
        <span className="rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-1.5 font-mono text-[11px] font-medium text-amber-300">
          Simulation Mode • No Real Firewall Changes
        </span>
      </div>

      {error && <ErrorBanner message={error} onRetry={load} />}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard title="Active Incidents" value={activeIncidents.length} subtitle="Open / under investigation" icon={ShieldAlert} accent="rose" />
        <StatCard title="Quarantined Devices" value={quarantined_devices.length} subtitle="Isolated from simulation" icon={ShieldCheck} accent="amber" />
        <StatCard title="Blocked IPs" value={blocked_ips.length} subtitle="Simulated firewall rules" icon={Ban} accent="cyan" />
        <StatCard title="Restricted Sessions" value={restricted_sessions.length} subtitle="Step-up verification enforced" icon={UserX} accent="violet" />
      </div>

      {/* Tabs */}
      <div className="soc-panel rounded-xl p-5">
        <div className="mb-4 flex flex-wrap gap-2 border-b border-slate-800 pb-3">
          {tabs.map((t) => (
            <button
              key={t.id}
              onClick={() => setTab(t.id)}
              className={`rounded-lg px-3.5 py-1.5 text-xs font-medium transition ${
                tab === t.id
                  ? 'border border-cyan-500/40 bg-cyan-500/15 text-cyan-200'
                  : 'border border-transparent text-slate-400 hover:bg-slate-800 hover:text-slate-200'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        {/* Incidents Tab */}
        {tab === 'incidents' && (
          <div className="space-y-3">
            {incidents.length === 0 ? (
              <EmptyState icon={CheckCircle2} title="No security incidents" description="Your simulated network is clean." />
            ) : (
              incidents.map((inc) => (
                <div
                  key={inc.id}
                  className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-800 bg-obsidian/70 p-4"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs font-semibold text-white">{inc.device_id}</span>
                      <span className="text-xs text-slate-300">{inc.attack_category}</span>
                      <RiskScorePill score={inc.risk_score} />
                      <SeverityBadge severity={inc.severity} />
                      <StatusBadge status={inc.status} />
                    </div>
                    <p className="mt-1.5 font-mono text-[11px] text-slate-400">
                      #{inc.id} • {inc.src_ip} → {inc.dst_ip} • {formatDateTime(inc.created_at)}
                    </p>
                    <p className="mt-1 text-xs text-slate-400">{inc.recommended_action}</p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      onClick={() => navigate(`/investigation?incident=${inc.id}`)}
                      className="rounded-lg border border-violet-500/35 bg-violet-500/10 px-2.5 py-1.5 text-[11px] font-medium text-violet-200 hover:bg-violet-500/20"
                    >
                      Report
                    </button>
                    <button
                      disabled={busy !== ''}
                      onClick={() =>
                        runAction(
                          `q-${inc.id}`,
                          () => api.quarantine(inc.device_id, inc.id, false),
                          'Device Quarantined',
                          `${inc.device_id} isolated in simulation.`
                        )
                      }
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-500/35 bg-rose-500/15 px-2.5 py-1.5 text-[11px] font-medium text-rose-200 hover:bg-rose-500/25 disabled:opacity-50"
                    >
                      <ShieldAlert className="h-3 w-3" /> Quarantine
                    </button>
                    <button
                      disabled={busy !== ''}
                      onClick={() =>
                        runAction(
                          `b-${inc.id}`,
                          () => api.blockIp(inc.dst_ip, inc.id, false),
                          'IP Blocked',
                          `${inc.dst_ip} blocked in simulated firewall.`
                        )
                      }
                      className="inline-flex items-center gap-1 rounded-lg border border-amber-500/35 bg-amber-500/15 px-2.5 py-1.5 text-[11px] font-medium text-amber-200 hover:bg-amber-500/25 disabled:opacity-50"
                    >
                      <Ban className="h-3 w-3" /> Block IP
                    </button>
                    {inc.status !== 'resolved' && (
                      <button
                        disabled={busy !== ''}
                        onClick={() =>
                          runAction(
                            `r-${inc.id}`,
                            () => api.resolveIncident(inc.id, 'resolved'),
                            'Incident Resolved',
                            `Incident #${inc.id} marked resolved.`
                          )
                        }
                        className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/35 bg-emerald-500/15 px-2.5 py-1.5 text-[11px] font-medium text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50"
                      >
                        <CheckCircle2 className="h-3 w-3" /> Resolve
                      </button>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {/* Quarantined Devices Tab */}
        {tab === 'quarantined' && (
          <div className="space-y-3">
            {quarantined_devices.length === 0 ? (
              <EmptyState icon={ShieldCheck} title="No devices quarantined" description="Quarantined endpoints will appear here." />
            ) : (
              quarantined_devices.map((dev) => (
                <div key={dev.id} className="flex items-center justify-between rounded-xl border border-rose-500/25 bg-obsidian/70 p-4">
                  <div>
                    <p className="font-mono text-sm font-semibold text-white">{dev.id}</p>
                    <p className="text-xs text-slate-400">
                      {dev.ip_address} • {dev.department} • Owner: {dev.owner}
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
                    className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/35 bg-emerald-500/15 px-3 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/25"
                  >
                    <Unlock className="h-3.5 w-3.5" /> Release Device
                  </button>
                </div>
              ))
            )}
          </div>
        )}

        {/* Blocked IPs Tab */}
        {tab === 'blocked' && (
          <div className="space-y-3">
            {blocked_ips.length === 0 ? (
              <EmptyState icon={Ban} title="No blocked IPs" description="Simulated firewall rules will appear here." />
            ) : (
              blocked_ips.map((item) => (
                <div key={item.id} className="flex items-center justify-between rounded-xl border border-slate-800 bg-obsidian/70 p-4">
                  <div>
                    <p className="font-mono text-sm font-semibold text-rose-300">{item.ip_address}</p>
                    <p className="text-xs text-slate-400">{item.reason}</p>
                    <p className="mt-1 font-mono text-[10px] text-slate-500">
                      Blocked by {item.blocked_by} • {formatDateTime(item.created_at)}
                    </p>
                  </div>
                  <button
                    disabled={busy !== ''}
                    onClick={() =>
                      runAction(
                        `unb-${item.id}`,
                        () => api.blockIp(item.ip_address, item.incident_id, true),
                        'IP Unblocked',
                        `${item.ip_address} removed from simulated firewall.`
                      )
                    }
                    className="rounded-lg border border-slate-700 bg-surface px-3 py-1.5 text-xs text-slate-200 hover:border-cyan-500/40"
                  >
                    Unblock
                  </button>
                </div>
              ))
            )}
          </div>
        )}

        {/* Restricted Sessions Tab */}
        {tab === 'restricted' && (
          <div className="space-y-3">
            {restricted_sessions.length === 0 ? (
              <EmptyState icon={UserX} title="No restricted sessions" description="Sessions with Zero-Trust step-up checks appear here." />
            ) : (
              restricted_sessions.map((item) => (
                <div key={item.id} className="rounded-xl border border-amber-500/25 bg-obsidian/70 p-4">
                  <div className="flex items-center justify-between">
                    <p className="font-mono text-sm font-semibold text-white">
                      {item.device_id} <span className="text-slate-400">({item.user_name})</span>
                    </p>
                    <StatusBadge status={item.status} />
                  </div>
                  <p className="mt-1 text-xs text-slate-400">{item.reason}</p>
                  <p className="mt-1 font-mono text-[10px] text-slate-500">{formatDateTime(item.created_at)}</p>
                </div>
              ))
            )}
          </div>
        )}

        {/* Audit Logs Tab */}
        {tab === 'audit' && (
          <div className="overflow-x-auto">
            {audit_logs.length === 0 ? (
              <EmptyState icon={ClipboardList} title="No audit events" />
            ) : (
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-500">
                    <th className="pb-2.5 pr-3">Timestamp</th>
                    <th className="pb-2.5 pr-3">Actor</th>
                    <th className="pb-2.5 pr-3">Action</th>
                    <th className="pb-2.5 pr-3">Target</th>
                    <th className="pb-2.5 pr-3">Severity</th>
                    <th className="pb-2.5">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {audit_logs.map((log) => (
                    <tr key={log.id} className="hover:bg-slate-800/35">
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400">
                        {formatDateTime(log.timestamp)}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-cyan-300">{log.actor}</td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] font-medium text-slate-200">
                        {log.action_type}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-slate-300">{log.target}</td>
                      <td className="py-2.5 pr-3">
                        <SeverityBadge severity={log.severity} />
                      </td>
                      <td className="py-2.5 text-slate-400">{log.details}</td>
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
