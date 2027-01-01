import React, { useEffect, useState, useCallback } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Activity,
  Ban,
  BrainCircuit,
  CheckCircle2,
  FileSearch,
  Lock,
  Network,
  RefreshCw,
  ShieldAlert,
  UserCheck,
  UserX,
} from 'lucide-react';
import { api, formatBytesMB, formatDateTime } from '../services/api';
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  PageHeader,
  RiskScorePill,
  SeverityBadge,
  StatusBadge,
} from '../components/ui';

export default function InvestigationPage({ refreshKey, onGlobalRefresh, notify }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const [incidents, setIncidents] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [detail, setDetail] = useState(null);
  const [activeStage, setActiveStage] = useState('all');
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
        title: 'Investigation Re-evaluated',
        message: `Updated multi-agent findings for Incident #${selectedId}.`,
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
        notify?.({ type: 'warning', title: 'IP Blocked (Simulated)', message: `${inc.dst_ip} added to denylist.` });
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

  if (loading && incidents.length === 0) return <LoadingState label="Loading investigation workspace..." />;

  const inc = detail?.incident;
  const ev = detail?.event;
  const dev = detail?.device;
  const inv = detail?.investigation;
  const factors = inc?.risk_breakdown?.factors || [];
  const deviations = ev?.feature_deviations || [];

  const stages = [
    { id: 'all', label: 'All Stages (3)' },
    { id: 'network', label: '1. Network Analyst' },
    { id: 'behaviour', label: '2. Behaviour Analyst' },
    { id: 'coordinator', label: '3. Coordinator Assessment' },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Investigations Workspace"
        subtitle="Structured multi-agent triage pipeline: Network Analyst, Behaviour Analyst, and Coordinator synthesis."
        badge={
          <span className="rounded border border-[#26364B] bg-[#111C2E] px-2 py-0.5 font-mono text-[10px] text-[#93C5FD]">
            3-STAGE ANALYST PIPELINE
          </span>
        }
      />

      {error && <ErrorBanner message={error} onRetry={loadList} />}

      {incidents.length === 0 ? (
        <div className="soc-panel rounded-md">
          <EmptyState
            icon={FileSearch}
            title="No incidents awaiting investigation"
            description="Use 'Simulate Scenario' in the top bar to generate an incident for multi-agent analysis."
          />
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          {/* Left Queue */}
          <div className="soc-panel max-h-[820px] overflow-y-auto rounded-md p-2.5 lg:col-span-3">
            <p className="mb-2 px-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
              Incident Queue ({incidents.length})
            </p>
            <div className="space-y-1.5">
              {incidents.map((item) => {
                const active = item.id === selectedId;
                return (
                  <button
                    key={item.id}
                    onClick={() => handleSelect(item.id)}
                    className={`w-full rounded border p-2.5 text-left transition-colors ${
                      active
                        ? 'border-[#3B82F6]/60 bg-[#16243A]'
                        : 'border-[#26364B] bg-[#0B1220] hover:border-[#354B66]'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <p className="truncate font-mono text-xs font-semibold text-white">{item.device_id}</p>
                        <p className="truncate text-[11px] text-slate-400">{item.attack_category}</p>
                      </div>
                      <RiskScorePill score={item.risk_score} />
                    </div>
                    <div className="mt-2 flex items-center justify-between gap-1.5">
                      <div className="flex items-center gap-1">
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

          {/* Structured Analyst Workspace */}
          <div className="space-y-4 lg:col-span-9">
            {inc && (
              <>
                {/* Case Header */}
                <div className="soc-panel rounded-md p-4">
                  <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#26364B] pb-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded border border-[#3B82F6]/40 bg-[#3B82F6]/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#93C5FD]">
                          CASE #{inc.id}
                        </span>
                        <SeverityBadge severity={inc.severity} />
                        <StatusBadge status={inc.status} />
                        <span className="rounded border border-[#26364B] bg-[#0B1220] px-2 py-0.5 font-mono text-[10px] text-slate-300">
                          {inv?.source === 'gemini_api' ? 'Gemini LLM' : 'Local Evidence Engine'}
                        </span>
                      </div>
                      <h2 className="mt-2 text-base font-semibold text-white">{inv?.title || inc.title}</h2>
                      <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                        {inc.src_ip} → {inc.dst_ip}:{ev?.dst_port || 443} ({ev?.protocol || 'TCP'}) · Detected {formatDateTime(inc.created_at)}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <RiskScorePill score={inc.risk_score} />
                      <button
                        onClick={handleRegenerate}
                        disabled={regenBusy}
                        className="inline-flex h-7 items-center gap-1.5 rounded border border-[#26364B] bg-[#0B1220] px-2.5 text-xs font-medium text-slate-200 hover:border-[#3B82F6]/50 disabled:opacity-60"
                      >
                        <RefreshCw className={`h-3 w-3 ${regenBusy ? 'animate-spin' : ''}`} />
                        {regenBusy ? 'Running...' : 'Re-run Agents'}
                      </button>
                    </div>
                  </div>

                  {/* Stage Filter Tabs */}
                  <div className="mt-3 flex flex-wrap gap-1.5">
                    {stages.map((st) => (
                      <button
                        key={st.id}
                        onClick={() => setActiveStage(st.id)}
                        className={`rounded px-2.5 py-1 text-[11px] font-medium transition-colors ${
                          activeStage === st.id
                            ? 'border border-[#3B82F6]/40 bg-[#3B82F6]/15 text-white'
                            : 'border border-[#26364B] bg-[#0B1220] text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {st.label}
                      </button>
                    ))}
                  </div>
                </div>

                {/* Stage 1: Network Analyst */}
                {(activeStage === 'all' || activeStage === 'network') && (
                  <div className="soc-panel rounded-md p-4">
                    <div className="mb-3 flex items-center justify-between border-b border-[#26364B] pb-2.5">
                      <div className="flex items-center gap-2">
                        <Network className="h-4 w-4 text-[#3B82F6]" />
                        <div>
                          <h3 className="text-xs font-semibold uppercase tracking-wider text-white">
                            Stage 1 · Network Analyst Agent
                          </h3>
                          <p className="text-[11px] text-slate-400">Packet flow telemetry, protocol inspection, and RF signature match</p>
                        </div>
                      </div>
                      <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                        COMPLETED
                      </span>
                    </div>

                    <div className="mb-3 grid grid-cols-2 gap-2.5 font-mono text-[11px] sm:grid-cols-4">
                      <div className="soc-subpanel rounded p-2.5">
                        <span className="block text-[10px] text-slate-500">RF Classification</span>
                        <span className="font-semibold text-white">{inc.attack_category}</span>
                      </div>
                      <div className="soc-subpanel rounded p-2.5">
                        <span className="block text-[10px] text-slate-500">Model Confidence</span>
                        <span className="font-semibold text-[#93C5FD]">
                          {ev?.confidence != null ? `${(ev.confidence * 100).toFixed(1)}%` : '—'}
                        </span>
                      </div>
                      <div className="soc-subpanel rounded p-2.5">
                        <span className="block text-[10px] text-slate-500">Flow Volume (Out / In)</span>
                        <span className="text-slate-200">
                          {formatBytesMB(ev?.bytes_out)} / {formatBytesMB(ev?.bytes_in)}
                        </span>
                      </div>
                      <div className="soc-subpanel rounded p-2.5">
                        <span className="block text-[10px] text-slate-500">External Egress</span>
                        <span className={ev?.external_ip_flag ? 'text-amber-300' : 'text-emerald-300'}>
                          {ev?.external_ip_flag ? `YES (${inc.dst_ip})` : 'Internal'}
                        </span>
                      </div>
                    </div>

                    {inv?.attack_scenario_analysis && (
                      <div className="soc-subpanel rounded p-3 text-xs leading-relaxed text-slate-300">
                        <span className="mb-1 block text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                          Network Finding
                        </span>
                        {inv.attack_scenario_analysis}
                      </div>
                    )}
                  </div>
                )}

                {/* Stage 2: Behaviour Analyst */}
                {(activeStage === 'all' || activeStage === 'behaviour') && (
                  <div className="soc-panel rounded-md p-4">
                    <div className="mb-3 flex items-center justify-between border-b border-[#26364B] pb-2.5">
                      <div className="flex items-center gap-2">
                        <Activity className="h-4 w-4 text-[#3B82F6]" />
                        <div>
                          <h3 className="text-xs font-semibold uppercase tracking-wider text-white">
                            Stage 2 · Behaviour Analyst Agent
                          </h3>
                          <p className="text-[11px] text-slate-400">UEBA baseline comparison, z-score deviations, and Isolation Forest anomaly</p>
                        </div>
                      </div>
                      <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                        COMPLETED
                      </span>
                    </div>

                    <div className="mb-3 grid grid-cols-2 gap-2.5 font-mono text-[11px] sm:grid-cols-4">
                      <div className="soc-subpanel rounded p-2.5">
                        <span className="block text-[10px] text-slate-500">IF Anomaly Score</span>
                        <span className="font-semibold text-amber-300">{ev?.anomaly_score ?? '—'}/100</span>
                      </div>
                      <div className="soc-subpanel rounded p-2.5">
                        <span className="block text-[10px] text-slate-500">Device Baseline Out</span>
                        <span className="text-slate-200">{dev?.baseline_bytes_out ?? 10} MB</span>
                      </div>
                      <div className="soc-subpanel rounded p-2.5">
                        <span className="block text-[10px] text-slate-500">Failed Logins</span>
                        <span className={ev?.failed_logins >= 5 ? 'text-rose-300' : 'text-slate-200'}>
                          {ev?.failed_logins ?? 0}
                        </span>
                      </div>
                      <div className="soc-subpanel rounded p-2.5">
                        <span className="block text-[10px] text-slate-500">Off-Hours Flag</span>
                        <span className={ev?.off_hours_flag ? 'text-amber-300' : 'text-slate-300'}>
                          {ev?.off_hours_flag ? 'Off-Hours' : 'Business Hours'}
                        </span>
                      </div>
                    </div>

                    {deviations.length > 0 && (
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                        {deviations.slice(0, 4).map((d) => (
                          <div key={d.feature} className="soc-subpanel flex items-center justify-between rounded px-3 py-2 text-xs">
                            <span className="text-slate-300">{d.label}</span>
                            <span className="font-mono text-[11px]">
                              <span className="text-white">{d.value}</span>{' '}
                              <span className="text-slate-500">vs {d.baseline_mean}</span>{' '}
                              <span className={Math.abs(d.z_score) >= 2 ? 'text-rose-300' : 'text-slate-400'}>
                                ({d.z_score > 0 ? '+' : ''}
                                {d.z_score}σ)
                              </span>
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {/* Stage 3: Coordinator Agent */}
                {(activeStage === 'all' || activeStage === 'coordinator') && (
                  <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
                    <div className="soc-panel rounded-md p-4 lg:col-span-7">
                      <div className="mb-3 flex items-center justify-between border-b border-[#26364B] pb-2.5">
                        <div className="flex items-center gap-2">
                          <BrainCircuit className="h-4 w-4 text-[#3B82F6]" />
                          <div>
                            <h3 className="text-xs font-semibold uppercase tracking-wider text-white">
                              Stage 3 · Coordinator Assessment
                            </h3>
                            <p className="text-[11px] text-slate-400">Cross-correlated evidence & final Zero-Trust verdict</p>
                          </div>
                        </div>
                        <span className="rounded border border-[#3B82F6]/35 bg-[#3B82F6]/10 px-2 py-0.5 font-mono text-[10px] text-[#93C5FD]">
                          FINAL ASSESSMENT
                        </span>
                      </div>

                      {inv ? (
                        <div className="space-y-3">
                          <div className="rounded border border-[#3B82F6]/30 bg-[#3B82F6]/5 p-3">
                            <p className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-[#93C5FD]">
                              Final Executive Assessment
                            </p>
                            <p className="text-xs leading-relaxed text-slate-100">{inv.executive_summary}</p>
                          </div>

                          <div className="soc-subpanel rounded p-3">
                            <p className="mb-1 flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                              <Lock className="h-3 w-3 text-[#3B82F6]" /> Zero-Trust Posture
                            </p>
                            <p className="text-xs leading-relaxed text-slate-300">{inv.zero_trust_assessment}</p>
                          </div>

                          <div>
                            <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                              Evidence References
                            </p>
                            <ul className="space-y-1.5">
                              {(inv.evidence_points || []).map((pt, i) => (
                                <li key={i} className="soc-subpanel flex items-start gap-2 rounded px-2.5 py-2 text-xs text-slate-200">
                                  <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                                  <span>{pt}</span>
                                </li>
                              ))}
                            </ul>
                            <p className="mt-2 font-mono text-[10px] text-slate-500">{inv.confidence_note}</p>
                          </div>
                        </div>
                      ) : (
                        <button
                          onClick={handleRegenerate}
                          className="rounded border border-[#3B82F6]/40 bg-[#3B82F6]/15 px-3 py-1.5 text-xs font-medium text-white"
                        >
                          Generate Coordinator Assessment
                        </button>
                      )}
                    </div>

                    {/* Risk Breakdown & Simulated Actions */}
                    <div className="space-y-4 lg:col-span-5">
                      <div className="soc-panel rounded-md p-4">
                        <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-200">
                          Zero-Trust Risk Factors
                        </h3>
                        <div className="space-y-2.5">
                          {factors.map((f) => {
                            const pct = Math.min(100, (f.score / f.max_score) * 100);
                            return (
                              <div key={f.key}>
                                <div className="mb-1 flex items-center justify-between text-[11px]">
                                  <span className="font-medium text-slate-200">{f.label}</span>
                                  <span className="font-mono text-slate-300">
                                    {f.score}/{f.max_score}
                                  </span>
                                </div>
                                <div className="h-1.5 w-full rounded bg-[#0B1220]">
                                  <div
                                    className={`h-full rounded ${
                                      pct >= 75 ? 'bg-rose-500' : pct >= 45 ? 'bg-amber-500' : 'bg-[#3B82F6]'
                                    }`}
                                    style={{ width: `${pct}%` }}
                                  />
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      </div>

                      <div className="soc-panel rounded-md p-4">
                        <div className="mb-2.5 flex items-center justify-between">
                          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                            Containment Actions
                          </h3>
                          <span className="font-mono text-[10px] text-amber-300">Simulated</span>
                        </div>
                        <div className="space-y-2">
                          {(inv?.recommended_actions || []).map((act, idx) => {
                            const Icon =
                              act.action_type === 'quarantine_device'
                                ? ShieldAlert
                                : act.action_type === 'block_ip'
                                ? Ban
                                : act.action_type === 'restrict_session'
                                ? UserX
                                : UserCheck;
                            const executable = act.action_type !== 'monitor';
                            return (
                              <div key={idx} className="soc-subpanel rounded p-2.5">
                                <div className="flex items-start justify-between gap-2">
                                  <div className="flex items-start gap-2">
                                    <Icon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#3B82F6]" />
                                    <div>
                                      <p className="text-xs font-medium text-white">{act.label}</p>
                                      <p className="mt-0.5 text-[11px] text-slate-400">{act.rationale}</p>
                                    </div>
                                  </div>
                                  <span className="rounded border border-[#26364B] bg-[#111C2E] px-1.5 py-0.5 font-mono text-[9px] uppercase text-slate-300">
                                    {act.priority}
                                  </span>
                                </div>
                                {executable && (
                                  <button
                                    disabled={actionBusy !== ''}
                                    onClick={() => executeAction(act)}
                                    className="mt-2 w-full rounded border border-[#3B82F6]/40 bg-[#3B82F6]/15 py-1 text-[11px] font-medium text-white hover:bg-[#3B82F6]/25 disabled:opacity-50"
                                  >
                                    {actionBusy === act.action_type ? 'Executing...' : `Execute (Simulated): ${act.label}`}
                                  </button>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
