import React, { useEffect, useState, useCallback } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  BrainCircuit,
  ShieldAlert,
  Ban,
  UserX,
  RefreshCw,
  CheckCircle2,
  Sparkles,
  FileSearch,
  Lock,
} from 'lucide-react';
import { api, formatDateTime } from '../services/api';
import {
  SeverityBadge,
  StatusBadge,
  RiskScorePill,
  LoadingState,
  ErrorBanner,
  EmptyState,
} from '../components/ui';

export default function InvestigationPage({ refreshKey, onGlobalRefresh, notify }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const [incidents, setIncidents] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(true);
  const [regenBusy, setRegenBusy] = useState(false);
  const [actionBusy, setActionBusy] = useState('');
  const [error, setError] = useState('');

  const loadList = useCallback(async () => {
    try {
      setError('');
      const res = await api.incidents();
      const list = res.incidents || [];
      setIncidents(list);
      const paramId = Number(searchParams.get('incident'));
      if (paramId && list.some((i) => i.id === paramId)) {
        setSelectedId(paramId);
      } else if (!selectedId && list.length > 0) {
        setSelectedId(list[0].id);
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [searchParams, selectedId]);

  const loadDetail = useCallback(async (id) => {
    if (!id) return;
    try {
      const res = await api.incidentDetail(id);
      setDetail(res);
    } catch (err) {
      setError(err.message);
    }
  }, []);

  useEffect(() => {
    loadList();
  }, [loadList, refreshKey]);

  useEffect(() => {
    if (selectedId) loadDetail(selectedId);
  }, [selectedId, loadDetail, refreshKey]);

  const handleSelect = (id) => {
    setSelectedId(id);
    setSearchParams({ incident: String(id) });
  };

  const handleRegenerate = async () => {
    if (!selectedId) return;
    setRegenBusy(true);
    try {
      await api.investigateIncident(selectedId);
      notify?.({
        type: 'success',
        title: 'AI Investigation Updated',
        message: `Generated fresh evidence-grounded report for Incident #${selectedId}.`,
      });
      await loadDetail(selectedId);
    } catch (err) {
      notify?.({ type: 'error', title: 'Investigation failed', message: err.message });
    } finally {
      setRegenBusy(false);
    }
  };

  const executeAction = async (action) => {
    if (!detail?.incident) return;
    const inc = detail.incident;
    setActionBusy(action.action_type);
    try {
      if (action.action_type === 'quarantine_device') {
        await api.quarantine(inc.device_id, inc.id, false);
        notify?.({ type: 'warning', title: 'Device Quarantined (Simulated)', message: `${inc.device_id} isolated.` });
      } else if (action.action_type === 'block_ip') {
        await api.blockIp(inc.dst_ip, inc.id, false);
        notify?.({ type: 'warning', title: 'IP Blocked (Simulated)', message: `${inc.dst_ip} added to firewall blocklist.` });
      } else if (action.action_type === 'restrict_session') {
        await api.restrictSession(inc.device_id, inc.id);
        notify?.({ type: 'warning', title: 'Session Restricted (Simulated)', message: `Step-up controls applied to ${inc.device_id}.` });
      }
      await loadDetail(inc.id);
      await loadList();
      onGlobalRefresh?.();
    } catch (err) {
      notify?.({ type: 'error', title: 'Action failed', message: err.message });
    } finally {
      setActionBusy('');
    }
  };

  if (loading && incidents.length === 0) return <LoadingState label="Loading AI investigations..." />;

  const inc = detail?.incident;
  const inv = detail?.investigation;
  const factors = inc?.risk_breakdown?.factors || [];
  const deviations = detail?.event?.feature_deviations || [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-white">AI Threat Investigation</h1>
        <p className="mt-1 text-sm text-slate-400">
          Evidence-grounded incident analysis explaining why alerts fired, Zero-Trust risk contributions, and recommended containment.
        </p>
      </div>

      {error && <ErrorBanner message={error} onRetry={loadList} />}

      {incidents.length === 0 ? (
        <div className="soc-panel rounded-xl">
          <EmptyState
            icon={FileSearch}
            title="No incidents awaiting investigation"
            description="Use 'Simulate Attack' in the top bar to generate an incident and inspect its AI investigation report."
          />
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          {/* Incident Queue */}
          <div className="soc-panel max-h-[760px] overflow-y-auto rounded-xl p-3 lg:col-span-4">
            <p className="mb-2 px-2 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
              Incidents ({incidents.length})
            </p>
            <div className="space-y-2">
              {incidents.map((item) => {
                const active = item.id === selectedId;
                return (
                  <button
                    key={item.id}
                    onClick={() => handleSelect(item.id)}
                    className={`w-full rounded-xl border p-3.5 text-left transition ${
                      active
                        ? 'border-violet-500/50 bg-violet-500/10'
                        : 'border-slate-800 bg-obsidian/60 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <p className="font-mono text-xs font-semibold text-white">{item.device_id}</p>
                        <p className="mt-0.5 text-xs text-slate-300">{item.attack_category}</p>
                      </div>
                      <RiskScorePill score={item.risk_score} />
                    </div>
                    <div className="mt-3 flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <SeverityBadge severity={item.severity} />
                        <StatusBadge status={item.status} />
                      </div>
                      <span className="font-mono text-[10px] text-slate-500">#{item.id}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Investigation Report Detail */}
          <div className="space-y-5 lg:col-span-8">
            {inc && (
              <>
                <div className="soc-panel rounded-xl p-6">
                  <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded-md bg-violet-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-violet-300">
                          Incident #{inc.id}
                        </span>
                        <SeverityBadge severity={inc.severity} />
                        <StatusBadge status={inc.status} />
                        {inv?.source && (
                          <span className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-obsidian px-2 py-0.5 font-mono text-[10px] text-slate-300">
                            <Sparkles className="h-3 w-3 text-violet-400" />
                            {inv.source === 'gemini_api' ? 'Gemini LLM' : 'Local Evidence Engine'}
                          </span>
                        )}
                      </div>
                      <h2 className="mt-2.5 text-xl font-semibold text-white">
                        {inv?.title || inc.title}
                      </h2>
                      <p className="mt-1 font-mono text-xs text-slate-400">
                        {inc.src_ip} → {inc.dst_ip} • Detected {formatDateTime(inc.created_at)}
                      </p>
                    </div>
                    <div className="flex items-center gap-2.5">
                      <RiskScorePill score={inc.risk_score} />
                      <button
                        onClick={handleRegenerate}
                        disabled={regenBusy}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-obsidian px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-violet-500/40 disabled:opacity-60"
                      >
                        <RefreshCw className={`h-3.5 w-3.5 ${regenBusy ? 'animate-spin' : ''}`} />
                        {regenBusy ? 'Generating...' : 'Regenerate'}
                      </button>
                    </div>
                  </div>

                  {/* AI Summary */}
                  {inv ? (
                    <div className="mt-5 space-y-5">
                      <div className="rounded-xl border border-violet-500/25 bg-violet-500/5 p-4">
                        <p className="mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-violet-300">
                          <BrainCircuit className="h-3.5 w-3.5" />
                          AI Executive Summary
                        </p>
                        <p className="text-sm leading-relaxed text-slate-200">{inv.executive_summary}</p>
                      </div>

                      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                        <div className="rounded-xl border border-slate-800 bg-obsidian/70 p-4">
                          <p className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                            Attack Scenario Analysis
                          </p>
                          <p className="text-xs leading-relaxed text-slate-300">{inv.attack_scenario_analysis}</p>
                        </div>
                        <div className="rounded-xl border border-slate-800 bg-obsidian/70 p-4">
                          <p className="mb-2 flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-cyan-400">
                            <Lock className="h-3 w-3" />
                            Zero-Trust Assessment
                          </p>
                          <p className="text-xs leading-relaxed text-slate-300">{inv.zero_trust_assessment}</p>
                        </div>
                      </div>

                      <div>
                        <p className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                          Supporting Evidence (Grounded in Telemetry)
                        </p>
                        <ul className="space-y-2">
                          {(inv.evidence_points || []).map((pt, i) => (
                            <li
                              key={i}
                              className="flex items-start gap-2.5 rounded-lg border border-slate-800/80 bg-obsidian/60 px-3.5 py-2.5 text-xs text-slate-200"
                            >
                              <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                              <span>{pt}</span>
                            </li>
                          ))}
                        </ul>
                        <p className="mt-2 font-mono text-[10px] text-slate-500">{inv.confidence_note}</p>
                      </div>
                    </div>
                  ) : (
                    <div className="mt-5">
                      <button
                        onClick={handleRegenerate}
                        className="rounded-lg border border-violet-500/40 bg-violet-500/15 px-4 py-2 text-xs font-semibold text-violet-200"
                      >
                        Generate AI Investigation Report
                      </button>
                    </div>
                  )}
                </div>

                {/* Risk Breakdown & Recommended Actions */}
                <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
                  <div className="soc-panel rounded-xl p-5">
                    <h3 className="text-sm font-semibold text-white">Zero-Trust Risk Breakdown</h3>
                    <p className="mb-4 text-xs text-slate-400">Exact point contribution across 5 risk factors</p>
                    <div className="space-y-3">
                      {factors.map((f) => {
                        const pct = Math.min(100, (f.score / f.max_score) * 100);
                        return (
                          <div key={f.key}>
                            <div className="mb-1 flex items-center justify-between text-xs">
                              <span className="font-medium text-slate-200">{f.label}</span>
                              <span className="font-mono text-slate-300">
                                {f.score} / {f.max_score}
                              </span>
                            </div>
                            <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                              <div
                                className={`h-full rounded-full ${
                                  pct >= 75 ? 'bg-rose-400' : pct >= 45 ? 'bg-amber-400' : 'bg-cyan-400'
                                }`}
                                style={{ width: `${pct}%` }}
                              />
                            </div>
                            <p className="mt-1 text-[10px] text-slate-500">{f.reason}</p>
                          </div>
                        );
                      })}
                    </div>
                  </div>

                  <div className="soc-panel rounded-xl p-5">
                    <h3 className="text-sm font-semibold text-white">Recommended Simulated Actions</h3>
                    <p className="mb-4 text-xs text-slate-400">
                      Execute containment directly inside the simulated SOC environment.
                    </p>
                    <div className="space-y-2.5">
                      {(inv?.recommended_actions || []).map((act, idx) => {
                        const Icon =
                          act.action_type === 'quarantine_device'
                            ? ShieldAlert
                            : act.action_type === 'block_ip'
                            ? Ban
                            : UserX;
                        const executable = act.action_type !== 'monitor';
                        return (
                          <div key={idx} className="rounded-xl border border-slate-800 bg-obsidian/70 p-3.5">
                            <div className="flex items-start justify-between gap-3">
                              <div className="flex items-start gap-2.5">
                                <Icon className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
                                <div>
                                  <p className="text-xs font-semibold text-slate-100">{act.label}</p>
                                  <p className="mt-0.5 text-[11px] text-slate-400">{act.rationale}</p>
                                </div>
                              </div>
                              <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[9px] uppercase text-slate-300">
                                {act.priority}
                              </span>
                            </div>
                            {executable && (
                              <button
                                disabled={actionBusy !== ''}
                                onClick={() => executeAction(act)}
                                className="mt-3 w-full rounded-lg border border-cyan-500/35 bg-cyan-500/15 py-1.5 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-50"
                              >
                                {actionBusy === act.action_type ? 'Executing...' : `Execute (Simulated): ${act.label}`}
                              </button>
                            )}
                          </div>
                        );
                      })}
                    </div>

                    {deviations.length > 0 && (
                      <div className="mt-4 border-t border-slate-800 pt-3">
                        <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                          Top Observed Deviations
                        </p>
                        <div className="flex flex-wrap gap-1.5">
                          {deviations.slice(0, 4).map((d) => (
                            <span
                              key={d.feature}
                              className="rounded border border-slate-700 bg-obsidian px-2 py-0.5 font-mono text-[10px] text-slate-300"
                            >
                              {d.label}: {d.value} ({d.z_score > 0 ? '+' : ''}
                              {d.z_score}σ)
                            </span>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
